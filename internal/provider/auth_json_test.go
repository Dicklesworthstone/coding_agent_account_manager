package provider_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/grok"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/opencode"
)

func TestOpenCodeIsolatesServerAndDatabase(t *testing.T) {
	p := opencode.New()
	base := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(base); err == nil {
		base = resolved
	}
	prof := &profile.Profile{Name: "work", Provider: p.ID(), BasePath: base}
	ctx := context.Background()
	if err := p.PrepareProfile(ctx, prof); err != nil {
		t.Fatal(err)
	}
	overrides := []string{"OPENCODE_DB", "OPENCODE_CONFIG_DIR", "OPENCODE_CONFIG", "OPENCODE_TEST_HOME",
		"OPENCODE_CONFIG_CONTENT", "OPENCODE_AUTH_CONTENT", "OPENCODE_PASSWORD", "OPENCODE_SERVER_PASSWORD"}
	for _, key := range overrides {
		t.Setenv(key, "host-override")
	}
	for _, key := range []string{"XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME"} {
		t.Setenv(key, t.TempDir())
	}
	native := provider.CredentialEnvironment(p.ID(), provider.AuthModeOAuth, nil)
	nativeEnv := provider.MergeEnvironment(os.Environ(), native, nil)
	for _, key := range overrides {
		if !slices.Contains(nativeEnv, key+"=host-override") {
			t.Fatalf("native OpenCode unexpectedly lost %s", key)
		}
	}
	for _, mode := range []provider.AuthMode{provider.AuthModeOAuth, provider.AuthModeAPIKey} {
		prof.AuthMode = string(mode)
		plan, err := provider.ProfileEnvironment(ctx, p, prof)
		if err != nil {
			t.Fatal(err)
		}
		child := provider.MergeEnvironment(os.Environ(), plan, nil)
		for _, key := range overrides {
			if !slices.Contains(plan.Unset, key) || slices.Contains(child, key+"=host-override") {
				t.Fatalf("%s profile retained %s", mode, key)
			}
		}
		for key, subdir := range map[string]string{
			"XDG_STATE_HOME": ".local/state", "XDG_CACHE_HOME": ".cache",
			"XDG_DATA_HOME": ".local/share", "XDG_CONFIG_HOME": ".config",
		} {
			if !slices.Contains(child, key+"="+filepath.Join(prof.HomePath(), subdir)) {
				t.Fatalf("%s profile did not isolate %s", mode, key)
			}
		}
	}
	if runtime.GOOS != "windows" {
		bin := t.TempDir()
		script := `#!/bin/sh
set -eu
test "$HOME" = "$EXPECTED_HOME"
test "$XDG_STATE_HOME" = "$HOME/.local/state"
test "$XDG_DATA_HOME" = "$HOME/.local/share"
test -z "${OPENCODE_DB+present}${OPENCODE_PASSWORD+present}${OPENCODE_CONFIG_DIR+present}"
if test "${CAAM_OPENCODE_LEGACY:-}" = 1; then test "$#" = 0; exit; fi
case "$*" in
  '--standalone auth list --format json')
    if test -e signed-in; then
      echo '[{"id":"ai","connections":[{"type":"credential","id":"new","method":"key"}]}]'
    else
      echo '[]'
    fi;;
  '--standalone auth login') test "$PWD" = "$HOME"; : > signed-in;;
  *) exit 1;;
esac
`
		if err := os.WriteFile(filepath.Join(bin, "opencode"), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", bin)
		t.Setenv("EXPECTED_HOME", prof.HomePath())
		t.Setenv("CAAM_OPENCODE_LEGACY", "")
		if err := prof.Save(); err != nil {
			t.Fatal(err)
		}
		if err := p.Login(ctx, prof); err != nil {
			t.Fatalf("login used the wrong OpenCode environment: %v", err)
		}
		if err := p.Login(ctx, prof); err == nil {
			t.Fatal("unchanged account was reported as a fresh sign-in")
		}
		t.Setenv("CAAM_OPENCODE_LEGACY", "1")
		if err := p.Login(ctx, prof); err != nil {
			t.Fatalf("explicit legacy login lost profile isolation: %v", err)
		}
	}
}

func TestSingleFileLoginAcrossProviderEntrypoints(t *testing.T) {
	for _, tc := range []struct {
		adapter provider.Provider
		env     string
		dir     string
		good    string
	}{
		{grok.New(), "GROK_HOME", ".grok", `{"issuer::client":{"key":"synthetic-key","email":"operator@example.test"}}`},
		{opencode.New(), "XDG_DATA_HOME", ".local/share/opencode", `{"a":{"type":"api","key":"synthetic-key"},"b":{"type":"oauth","access":"synthetic-access","refresh":"synthetic-refresh"}}`},
	} {
		t.Run(tc.adapter.ID(), func(t *testing.T) {
			ctx := context.Background()
			p := tc.adapter
			t.Setenv(tc.env, t.TempDir())
			target := &profile.Profile{Name: "work", Provider: p.ID(), BasePath: t.TempDir()}
			original := p.AuthFiles()[0].Path
			installed := filepath.Join(target.HomePath(), filepath.FromSlash(tc.dir), "auth.json")
			write := func(path, content string) {
				t.Helper()
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			for _, invalid := range []string{`null`, `{}`, `{"email":"synthetic-private-value"}`, `{"a":{"refresh":"synthetic-private-value"}}`} {
				write(original, invalid)
				detected, err := p.DetectExistingAuth()
				if err != nil || detected.Found || detected.Primary != nil || len(detected.Locations) != 1 || !detected.Locations[0].Exists || detected.Locations[0].ValidationError == "" {
					t.Fatalf("metadata-only detection = %+v, err=%v", detected, err)
				}
				write(installed, invalid)
				status, err := p.Status(ctx, target)
				if err != nil || status.LoggedIn || status.Error == "" {
					t.Fatalf("metadata-only status = %+v, err=%v", status, err)
				}
				validation, err := p.ValidateToken(ctx, target, true)
				if err != nil || validation.Valid || validation.Error == "" || strings.Contains(validation.Error+status.Error+detected.Locations[0].ValidationError, "synthetic-private-value") {
					t.Fatalf("invalid login produced incorrect or unredacted diagnostics")
				}
				write(installed, tc.good)
				if _, err := p.ImportAuth(ctx, original, target); err == nil {
					t.Fatal("imported a metadata-only source")
				}
				if got, err := os.ReadFile(installed); err != nil || string(got) != tc.good {
					t.Fatalf("failed import changed existing login: err=%v", err)
				}
			}

			src := filepath.Join(t.TempDir(), "exported-account.json")
			write(src, tc.good)
			write(installed, `{"key":"old-synthetic-key"}`)
			if err := os.Chmod(installed, 0644); err != nil {
				t.Fatal(err)
			}
			copied, err := p.ImportAuth(ctx, src, target)
			if err != nil || len(copied) != 1 || copied[0] != installed {
				t.Fatalf("explicit import = %v, err=%v; want %s", copied, err, installed)
			}
			info, err := os.Stat(installed)
			if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0600) {
				t.Fatalf("imported credentials not private: info=%v err=%v", info, err)
			}
			got, err := os.ReadFile(installed)
			if err != nil || !bytes.Equal(got, []byte(tc.good)) {
				t.Fatalf("import changed credential bytes: err=%v", err)
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(installed), filepath.Base(src))); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("import also saved a noncanonical credential: %v", err)
			}
			write(original, tc.good)
			detected, err := p.DetectExistingAuth()
			if err != nil || !detected.Found || detected.Primary == nil || !detected.Primary.IsValid {
				t.Fatalf("real credential shape not detected: %+v err=%v", detected, err)
			}
			for _, change := range []string{"unchanged", "staged substitute", "changed at publication", "redirected native home"} {
				t.Run(change, func(t *testing.T) {
					store := profile.NewStore(t.TempDir())
					write(original, tc.good)
					alternate := strings.Replace(tc.good, "synthetic-key", "other-key", 1)
					_, err := store.Import(ctx, p.ID(), "candidate", "oauth", false, func(staged *profile.Profile) error {
						if change == "staged substitute" {
							write(original, alternate)
						}
						if _, err := p.ImportAuth(ctx, original, staged); err != nil {
							return err
						}
						if change == "staged substitute" {
							write(original, tc.good)
						}
						if err := detected.GuardImport(staged); err != nil {
							return err
						}
						switch change {
						case "changed at publication":
							write(original, alternate)
						case "redirected native home":
							t.Setenv(tc.env, t.TempDir())
							write(p.AuthFiles()[0].Path, alternate)
						}
						return nil
					})
					if change == "unchanged" {
						if err != nil || !store.Exists(p.ID(), "candidate") {
							t.Fatalf("unchanged login import failed: %v", err)
						}
					} else if err == nil || !strings.Contains(err.Error(), "changed since detection") || store.Exists(p.ID(), "candidate") {
						t.Fatalf("published or failed to report a switched login: %v", err)
					}
				})
			}
			status, err := p.Status(ctx, target)
			if err != nil || !status.LoggedIn {
				t.Fatalf("imported login status = %+v, err=%v", status, err)
			}
			validation, err := p.ValidateToken(ctx, target, true)
			if err != nil || !validation.Valid || validation.Method != "passive" {
				t.Fatalf("imported login validation = %+v, err=%v", validation, err)
			}
			if result, err := p.ValidateToken(ctx, target, false); err == nil || result != nil {
				t.Fatalf("reported a provider probe without making one: %+v, err=%v", result, err)
			}
			if _, err := p.ImportAuth(ctx, src, nil); err == nil {
				t.Fatal("import succeeded without a destination profile")
			}
			if runtime.GOOS != "windows" {
				link := filepath.Join(t.TempDir(), "linked-source")
				if err := os.Symlink(src, link); err != nil {
					t.Fatal(err)
				}
				if _, err := p.ImportAuth(ctx, link, target); err == nil {
					t.Fatal("import followed a credential source symlink")
				}
			}
			if err := os.Truncate(original, authfile.MaxDiscoveryFileBytes+1); err != nil {
				t.Fatal(err)
			}
			detected, err = p.DetectExistingAuth()
			if err != nil || detected.Found || !strings.Contains(detected.Locations[0].ValidationError, "read limit") {
				t.Fatalf("oversize credential detection = %+v, err=%v", detected, err)
			}
			cancelled, cancel := context.WithCancel(ctx)
			cancel()
			if _, err := p.ImportAuth(cancelled, src, target); !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled import = %v", err)
			}
		})
	}
}
