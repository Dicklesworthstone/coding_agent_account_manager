package opencode

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
)

// An export is an in-memory transport, never a printable account. Keep the
// native value intact, including provider-specific OAuth metadata.
type credential struct {
	ID          string         `json:"id"`
	Integration string         `json:"integrationID"`
	Label       *string        `json:"label"`
	Active      *bool          `json:"active"`
	Value       map[string]any `json:"value"`
}

func (c credential) portable() bool {
	has := func(key string) bool {
		v, ok := c.Value[key].(string)
		return ok && strings.TrimSpace(v) != ""
	}
	switch c.Value["type"] {
	case "key":
		return has("key") && c.Value["access"] == nil && c.Value["refresh"] == nil
	case "oauth":
		expires, ok := c.Value["expires"].(json.Number)
		ms, err := expires.Int64()
		return ok && err == nil && ms >= 0 && c.Value["key"] == nil && has("methodID") && has("access") && has("refresh")
	default:
		return false
	}
}

type selection struct {
	active string
	byID   map[string]credential
}

// Inspect only the named integration. The export's stored selection must
// agree with the effective connection, including any shared identity.
func (a *Accounts) inspect(ctx context.Context, integration string) (selection, error) {
	var s selection
	if !accountID.MatchString(integration) {
		return s, errors.New("expected an exact OpenCode integration ID")
	}
	accounts, err := a.List(ctx)
	if err != nil {
		return s, err
	}
	local := make(map[string]Account)
	for _, row := range accounts {
		if row.Integration != integration {
			continue
		}
		if row.Shared {
			return s, errors.New("cannot independently transfer a shared OpenCode selection")
		}
		// Environment-only connections are not stored credentials. They
		// cannot supply a source, but an empty destination may have them.
		// OpenCode gives its stored connections precedence after import.
		if row.ID != "" {
			local[row.ID] = row
		}
	}
	data, err := a.run(ctx, nil, "export", integration)
	if err != nil {
		return s, err
	}
	var entries []credential
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	d.DisallowUnknownFields()
	if !validAccountJSON(data) || d.Decode(&entries) != nil || entries == nil || len(entries) != len(local) {
		return s, errInventory
	}
	s.byID = make(map[string]credential)
	for _, c := range entries {
		row, found := local[c.ID]
		if !found || c.Integration != integration || c.Label == nil || c.Active == nil ||
			row.Active != *c.Active || row.Method != c.Value["type"] || s.byID[c.ID].ID != "" {
			return s, errInventory
		}
		if row.Active {
			if row.NeedsAuth {
				return s, errors.New("selected OpenCode account needs login")
			}
			s.active = c.ID
		}
		s.byID[c.ID] = c
	}
	if len(entries) != 0 && s.active == "" {
		return s, errInventory
	}
	return s, nil
}

func (s selection) matches(c credential) bool {
	other, ok := s.byID[c.ID]
	return ok && other.Integration == c.Integration && reflect.DeepEqual(other.Value, c.Value)
}

func (s selection) preserves(prior selection) error {
	for key, c := range prior.byID {
		if !s.matches(c) {
			return fmt.Errorf("existing OpenCode account changed during transfer (%s)", key)
		}
	}
	return nil
}

// TransferSelected imports only the current credential and makes it active.
// OpenCode skips ID collisions, and import alone preserves the destination's
// previous selection. Verify both steps through the native API. Never use
// logout as a rollback: it can revoke the source's grant.
func TransferSelected(ctx context.Context, from, to *Accounts, integration string) (id string, err error) {
	return transferSelected(ctx, from, to, integration, nil)
}

// AccountSelection identifies the two selected stored accounts the operator
// saw. An empty DestinationID means no stored selection at the destination.
type AccountSelection struct {
	SourceID      string
	DestinationID string
}

// TransferIfCurrent rejects stale choices before either import or switch.
func TransferIfCurrent(ctx context.Context, from, to *Accounts, integration string, expected AccountSelection) (string, error) {
	if !accountID.MatchString(expected.SourceID) || expected.DestinationID != "" && !accountID.MatchString(expected.DestinationID) {
		return "", ErrSelectionChanged
	}
	return transferSelected(ctx, from, to, integration, &expected)
}

func transferSelected(ctx context.Context, from, to *Accounts, integration string, expected *AccountSelection) (id string, err error) {
	source, err := from.inspect(ctx, integration)
	if err != nil {
		return "", fmt.Errorf("inspect source: %w", err)
	}
	if expected != nil && source.active != expected.SourceID {
		return "", ErrSelectionChanged
	}
	selected, found := source.byID[source.active]
	if !found || !selected.portable() {
		return "", errors.New("select a stored OpenCode API key or OAuth login before transfer")
	}
	dest, err := to.inspect(ctx, integration)
	if err != nil {
		return "", fmt.Errorf("inspect destination: %w", err)
	}
	if expected != nil && dest.active != expected.DestinationID {
		return "", ErrSelectionChanged
	}
	_, exists := dest.byID[selected.ID]
	if exists && !dest.matches(selected) {
		return "", errors.New("OpenCode credential ID collision, destination preserved")
	}
	checkSource := func() error {
		current, err := from.inspect(ctx, integration)
		if err != nil {
			return err
		}
		if current.active != selected.ID || !current.matches(selected) {
			return ErrSelectionChanged
		}
		return nil
	}
	if err := checkSource(); err != nil {
		return "", err
	}
	modified := false
	defer func() {
		if err != nil && modified {
			err = fmt.Errorf("OpenCode destination may have changed, inspect both account lists before retrying: %w", err)
		}
	}()
	if !exists {
		// Exporting and checking the source can take several seconds. Avoid
		// importing into a destination that changed during that interval.
		before, err := to.inspect(ctx, integration)
		if err != nil {
			return "", err
		}
		if !reflect.DeepEqual(before, dest) {
			return "", ErrSelectionChanged
		}
		payload, err := json.Marshal([]credential{selected})
		if err != nil {
			return "", errInventory
		}
		modified = true
		if _, err := to.run(ctx, payload, "import"); err != nil {
			return "", err
		}
	}
	current, err := to.inspect(ctx, integration)
	if err != nil {
		return "", err
	}
	if !current.matches(selected) {
		return "", errors.New("OpenCode did not store the exact selected credential")
	}
	if err := current.preserves(dest); err != nil {
		return "", err
	}
	if current.active != selected.ID {
		if current.active != dest.active {
			return "", errors.New("OpenCode destination selection changed during transfer")
		}
		if err := checkSource(); err != nil {
			return "", err
		}
		modified = true
		if err := to.SwitchIfCurrent(ctx, integration, selected.ID, current.active); err != nil {
			return "", err
		}
		current, err = to.inspect(ctx, integration)
		if err != nil {
			return "", err
		}
		if current.active != selected.ID || !current.matches(selected) {
			return "", errors.New("OpenCode did not activate the exact selected credential")
		}
		if err := current.preserves(dest); err != nil {
			return "", err
		}
	}
	if err := checkSource(); err != nil {
		return "", err
	}
	return selected.ID, nil
}
