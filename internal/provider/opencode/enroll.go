package opencode

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
)

// CaptureNewProfile enrolls a single native OpenCode selection. Store.Import
// owns the unpublished directory and rejects an occupied name. No credential
// is removed from OpenCode on failure, since logout can revoke a shared grant.
func CaptureNewProfile(ctx context.Context, store *profile.Store, vault *authfile.Vault, integration, name string) (Account, error) {
	var result Account
	err := vault.WithMutationLockContext(ctx, func() error {
		_, err := store.Import(ctx, "opencode", name, "", false, func(p *profile.Profile) error {
			native, err := NativeAccounts()
			if err != nil {
				return err
			}
			source, err := native.inspect(ctx, integration)
			if err != nil {
				return fmt.Errorf("inspect native selection: %w", err)
			}
			selected, ok := source.byID[source.active]
			if !ok || !selected.portable() {
				return errors.New("select a stored OpenCode API key or OAuth login before capture")
			}
			method := selected.Value["type"].(string)
			isolated, _, err := stagingAccounts(ctx, p)
			if err != nil {
				return err
			}
			expected := AccountSelection{SourceID: selected.ID}
			if _, err := TransferIfCurrent(ctx, native, isolated, integration, expected); err != nil {
				return err
			}
			guardEnrollment(ctx, p, isolated, native, selected)
			result = Account{Integration: integration, ID: selected.ID, Method: method, Active: true}
			return nil
		})
		return err
	})
	if err != nil {
		return Account{}, enrollmentError(err)
	}
	return result, nil
}

func enrollmentError(err error) error {
	// The general import API suggests --force. Enrollment never replaces.
	if msg, found := strings.CutSuffix(err.Error(), " (use --force to overwrite)"); found {
		return errors.New(msg + ", choose a new profile name")
	}
	return err
}

// The store rewrites p.BasePath for profile.json before invoking publication
// guards. Keep the CLI bound to the original unpublished home.
func stagingAccounts(ctx context.Context, p *profile.Profile) (*Accounts, os.FileInfo, error) {
	home := p.HomePath()
	owned, err := os.Lstat(home)
	if err != nil || !owned.IsDir() {
		return nil, nil, errors.New("missing OpenCode staging directory")
	}
	a, err := ProfileAccounts(ctx, p, func() error {
		current, err := os.Lstat(home)
		if err != nil || !os.SameFile(owned, current) {
			return errors.New("OpenCode staging directory changed")
		}
		return ctx.Err()
	})
	return a, owned, err
}

func guardEnrollment(ctx context.Context, p *profile.Profile, isolated, native *Accounts, selected credential) {
	p.AuthMode = string(provider.AuthModeOAuth)
	if selected.Value["type"] == "key" {
		p.AuthMode = string(provider.AuthModeAPIKey)
	}
	p.GuardImportSource(func() error {
		staged, err := isolated.inspect(ctx, selected.Integration)
		if err != nil {
			return err
		}
		if len(staged.byID) != 1 || staged.active != selected.ID || !staged.matches(selected) {
			return errors.New("isolated OpenCode selection changed during enrollment")
		}
		if native != nil {
			current, err := native.inspect(ctx, selected.Integration)
			if err != nil {
				return err
			}
			if current.active != selected.ID || !current.matches(selected) {
				return errors.New("native OpenCode selection changed during enrollment")
			}
		}
		if err := isolated.check(); err != nil {
			return err
		}
		return checkEnrollmentDatabase(isolated.home)
	})
}

// Enrollment starts with an empty private database. When Native is nil the
// host database is never opened, including for the first account on a host.
type Enrollment struct {
	Name, Integration, Description string
	Tags                           []string
	Native                         *Accounts
	Before                         []Account
}

// Enroll signs in and publishes the isolated profile before optional host
// activation. A nonempty account on error means the new profile survived
// an activation failure and can be used without repeating the browser flow.
func (e Enrollment) Enroll(ctx context.Context, store *profile.Store, vault *authfile.Vault, in io.Reader, out, diagnostics io.Writer) (Account, error) {
	var added Account
	var home os.FileInfo
	imported, err := store.Import(ctx, "opencode", e.Name, "", false, func(p *profile.Profile) error {
		p.Description = strings.TrimSpace(e.Description)
		for _, tag := range e.Tags {
			if err := p.AddTag(tag); err != nil {
				return err
			}
		}
		isolated, owned, err := stagingAccounts(ctx, p)
		if err != nil {
			return err
		}
		home = owned
		added, err = isolated.Login(ctx, e.Integration, in, out, diagnostics)
		if err != nil {
			return err
		}
		source, err := isolated.inspect(ctx, added.Integration)
		if err != nil {
			return err
		}
		selected := source.byID[added.ID]
		if !added.Active || source.active != added.ID || !selected.portable() {
			return errors.New("new profile did not select the newly added stored login")
		}
		guardEnrollment(ctx, p, isolated, nil, selected)
		return nil
	})
	if err != nil {
		return Account{}, enrollmentError(err)
	}
	if e.Native == nil {
		return added, nil
	}
	expected := AccountSelection{SourceID: added.ID}
	for _, row := range e.Before {
		if row.Integration == added.Integration && row.Active {
			expected.DestinationID = row.ID
		}
	}
	err = store.WithStoppedProfile(ctx, "opencode", e.Name, func(p *profile.Profile, check func() error) error {
		isolated, err := ProfileAccounts(ctx, p, func() error {
			if err := check(); err != nil {
				return err
			}
			current, err := os.Lstat(p.HomePath())
			if err != nil || !os.SameFile(home, current) || !p.CreatedAt.Equal(imported.Profile.CreatedAt) {
				return ErrSelectionChanged
			}
			return nil
		})
		if err != nil {
			return err
		}
		return vault.WithMutationLockContext(ctx, func() error {
			_, err := TransferIfCurrent(ctx, isolated, e.Native, added.Integration, expected)
			return err
		})
	})
	return added, err
}

// A successful export alone cannot prove that the selection will move with
// the profile. Require a persistent channel database inside the verified home.
func checkEnrollmentDatabase(home string) error {
	files, err := os.ReadDir(filepath.Join(home, ".local", "share", "opencode"))
	if err != nil {
		return errors.New("missing isolated OpenCode data directory")
	}
	found := false
	for _, file := range files {
		name := file.Name()
		if name == "auth.json" {
			return errors.New("unexpected legacy OpenCode login in new profile")
		}
		if name == "opencode.db" || strings.HasPrefix(name, "opencode-") && strings.HasSuffix(name, ".db") {
			info, err := file.Info()
			if found || err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
				return errors.New("invalid or ambiguous isolated OpenCode database")
			}
			found = true
		}
	}
	if !found {
		return errors.New("OpenCode did not persist an isolated database")
	}
	return nil
}
