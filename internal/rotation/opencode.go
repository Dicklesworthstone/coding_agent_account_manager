package rotation

import (
	"context"
	"errors"
	"fmt"
	"time"

	caamdb "github.com/Dicklesworthstone/coding_agent_account_manager/internal/db"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/opencode"
)

// OpenCodeAccounts identifies one captured native or isolated account database.
// A selection never resolves a vault name or reaches into a different database.
type OpenCodeAccounts interface {
	List(context.Context) ([]opencode.Account, error)
	CooldownScope(string) string
}

type OpenCodeSelection struct {
	Current  opencode.Account
	Selected opencode.Account
}

// OpenCodeCurrent identifies the outgoing stored account. A login-required
// account may be replaced explicitly, but shared/environment/external selections
// cannot be independently rotated with the stored-account switch interface.
func OpenCodeCurrent(rows []opencode.Account, integration string) (opencode.Account, error) {
	var current opencode.Account
	for _, row := range rows {
		if row.Integration != integration {
			continue
		}
		if row.Shared {
			return opencode.Account{}, errors.New("shared OpenCode identities cannot be rotated independently")
		}
		if row.Active {
			if current.Integration != "" {
				return opencode.Account{}, opencode.ErrSelectionChanged
			}
			current = row
		}
	}
	if current.ID == "" || current.Method != "key" && current.Method != "oauth" {
		return opencode.Account{}, errors.New("OpenCode rotation requires an active local stored key or OAuth account; inspect caam opencode list")
	}
	return current, nil
}

// SelectNextOpenCode applies the same native order and eligibility rules to
// explicit rotation and automatic recovery. Expected, when supplied, binds the
// result to the account the caller observed before waiting. Nil means inspect
// the current selection now. No account state is changed by this function.
func SelectNextOpenCode(ctx context.Context, accounts OpenCodeAccounts, integration string, expected *opencode.Account, tried map[string]bool, db *caamdb.DB, ignoreCooldown bool) (*OpenCodeSelection, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rows, err := accounts.List(ctx)
	if err != nil {
		return nil, err
	}
	current, err := OpenCodeCurrent(rows, integration)
	if expected != nil && (err != nil || current != *expected) {
		return nil, opencode.ErrSelectionChanged
	}
	if err != nil {
		return nil, err
	}
	scope := accounts.CooldownScope(integration)
	for _, row := range rows {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if row.Integration != integration || row.Active || row.ID == "" || row.Shared || row.NeedsAuth || tried[row.ID] || row.Method != "key" && row.Method != "oauth" {
			continue
		}
		if db != nil && !ignoreCooldown {
			cooldown, err := db.ActiveCooldown(scope, row.ID, time.Now())
			if err != nil {
				return nil, fmt.Errorf("read OpenCode backup cooldown: %w", err)
			}
			if cooldown != nil {
				continue
			}
		}
		return &OpenCodeSelection{Current: current, Selected: row}, nil
	}
	return nil, nil
}
