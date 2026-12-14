package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	caamdb "github.com/Dicklesworthstone/coding_agent_account_manager/internal/db"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/opencode"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/rotation"
	"github.com/spf13/cobra"
)

type openCodeNextResult struct {
	Provider    string `json:"provider"`
	Integration string `json:"integration"`
	Profile     string `json:"profile,omitempty"`
	Current     string `json:"current"`
	Selected    string `json:"selected"`
	DryRun      bool   `json:"dry_run"`
	Switched    bool   `json:"switched"`
}

// runNextOpenCode never resolves a vault snapshot. The selected database owns
// its stored credentials, and only the requested integration is changed.
func runNextOpenCode(cmd *cobra.Command) error {
	integration, _ := cmd.Flags().GetString("integration")
	if !cmd.Flags().Changed("integration") || integration == "" || strings.TrimSpace(integration) != integration {
		return errors.New("OpenCode V2 rotation requires --integration with an exact nonempty integration ID")
	}
	for _, name := range []string{"algorithm", "policy", "usage-aware", "reload-daemon"} {
		if cmd.Flags().Changed(name) {
			return fmt.Errorf("--%s does not apply to OpenCode V2 rotation; stored accounts use native order and database-specific cooldowns", name)
		}
	}
	name, _ := cmd.Flags().GetString("profile")
	if cmd.Flags().Changed("profile") && strings.TrimSpace(name) == "" {
		return errors.New("expected a nonempty OpenCode profile name")
	}
	dryRun, _ := cmd.Flags().GetBool("dry-run")
	force, _ := cmd.Flags().GetBool("force")
	quiet, _ := cmd.Flags().GetBool("quiet")
	asJSON, _ := cmd.Flags().GetBool("json")
	parent := cmd.Context()
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}

	var history *caamdb.DB
	var err error
	if !force {
		if dryRun {
			history, err = caamdb.OpenReadOnlyAt(caamdb.DefaultPath())
			if errors.Is(err, os.ErrNotExist) {
				err = nil // An unused cooldown store has no recorded restrictions.
			}
			if history != nil {
				defer history.Close()
			}
		} else {
			history, err = getDB()
		}
		if err != nil {
			return fmt.Errorf("open database for OpenCode account cooldowns: %w", err)
		}
	}

	rotate := func(accounts *opencode.Accounts, native bool) error {
		selection, err := rotation.SelectNextOpenCode(ctx, accounts, integration, nil, nil, history, force)
		if err != nil {
			return err
		}
		if selection == nil {
			return fmt.Errorf("no eligible backup account for OpenCode integration %q; inspect 'caam opencode list' for login requirements or wait for cooldowns", integration)
		}
		if dryRun && history != nil {
			if err := history.CheckReadOnlyView(); err != nil {
				return fmt.Errorf("OpenCode cooldowns changed during preview: %w", err)
			}
		}
		if !dryRun {
			switchAccount := func() error {
				// Waiting for a managed mutation lease may outlive the observed
				// current account or backup eligibility. Recheck both before
				// invoking the backend's own guarded switch and verification.
				latest, err := rotation.SelectNextOpenCode(ctx, accounts, integration, &selection.Current, nil, history, force)
				if err != nil {
					return err
				}
				if latest == nil || latest.Selected != selection.Selected {
					return opencode.ErrSelectionChanged
				}
				return accounts.SwitchIfCurrent(ctx, integration, selection.Selected.ID, selection.Current.ID)
			}
			if native {
				managedVault := vault
				if managedVault == nil {
					managedVault = authfile.NewVault(authfile.DefaultVaultPath())
				}
				err = managedVault.WithMutationLockContext(ctx, switchAccount)
			} else {
				err = switchAccount()
			}
			if err != nil {
				return err
			}
		}
		result := openCodeNextResult{Provider: "opencode", Integration: integration, Profile: name,
			Current: selection.Current.ID, Selected: selection.Selected.ID, DryRun: dryRun, Switched: !dryRun}
		if asJSON {
			return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
		}
		if quiet {
			cmd.Println(result.Selected)
			return nil
		}
		source := "native database"
		if name != "" {
			source = "profile " + name
		}
		verb := "Switched"
		if dryRun {
			verb = "Would switch"
		}
		cmd.Printf("%s OpenCode %s in %s from %s to %s.\n", verb, integration, source, result.Current, result.Selected)
		return nil
	}
	if !cmd.Flags().Changed("profile") {
		accounts, err := opencode.NativeAccounts()
		if err != nil {
			return err
		}
		return rotate(accounts, true)
	}
	store := profileStore
	if store == nil {
		store = profile.NewStore(profile.DefaultStorePath())
	}
	return store.WithStoppedProfile(ctx, "opencode", name, func(p *profile.Profile, check func() error) error {
		accounts, err := opencode.ProfileAccounts(ctx, p, check)
		if err != nil {
			return err
		}
		return rotate(accounts, false)
	})
}
