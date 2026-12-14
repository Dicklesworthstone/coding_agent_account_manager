package opencode

import (
	"context"
	"errors"
	"fmt"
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
			p.AuthMode = string(provider.AuthModeOAuth)
			if method == "key" {
				p.AuthMode = string(provider.AuthModeAPIKey)
			}

			// The store rewrites p.BasePath for profile.json before invoking
			// publication guards. Keep the CLI bound to the private home.
			home := p.HomePath()
			owned, err := os.Lstat(home)
			if err != nil || !owned.IsDir() {
				return errors.New("missing OpenCode staging directory")
			}
			isolated, err := ProfileAccounts(ctx, p, func() error {
				current, err := os.Lstat(home)
				if err != nil || !os.SameFile(owned, current) {
					return errors.New("OpenCode staging directory changed")
				}
				return ctx.Err()
			})
			if err != nil {
				return err
			}
			expected := AccountSelection{SourceID: selected.ID}
			if _, err := TransferIfCurrent(ctx, native, isolated, integration, expected); err != nil {
				return err
			}
			p.GuardImportSource(func() error {
				staged, err := isolated.inspect(ctx, integration)
				if err != nil {
					return err
				}
				if len(staged.byID) != 1 || staged.active != selected.ID || !staged.matches(selected) {
					return errors.New("isolated OpenCode selection changed during enrollment")
				}
				current, err := native.inspect(ctx, integration)
				if err != nil {
					return err
				}
				if current.active != selected.ID || !current.matches(selected) {
					return errors.New("native OpenCode selection changed during enrollment")
				}
				if err := isolated.check(); err != nil {
					return err
				}
				return checkEnrollmentDatabase(home)
			})
			result = Account{Integration: integration, ID: selected.ID, Method: method, Active: true}
			return nil
		})
		return err
	})
	if err != nil {
		// The general import API suggests --force. Enrollment never replaces.
		if msg, found := strings.CutSuffix(err.Error(), " (use --force to overwrite)"); found {
			return Account{}, errors.New(msg + ", choose a new profile name")
		}
		return Account{}, err
	}
	return result, nil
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
