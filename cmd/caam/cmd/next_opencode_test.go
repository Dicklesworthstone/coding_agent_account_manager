package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	caamdb "github.com/Dicklesworthstone/coding_agent_account_manager/internal/db"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/opencode"
	"github.com/spf13/cobra"
)

const openCodeNextFixture = `
test "$1" = --standalone && test "$2" = auth
shift 2
test "$PWD" = "$HOME"
if test -n "${CAAM_TEST_ISOLATED_HOME-}"; then
  test "$HOME" = "$CAAM_TEST_ISOLATED_HOME"
  test -f "$HOME/../.lock"
  test "$XDG_DATA_HOME" = "$HOME/.local/share"
  test "$XDG_STATE_HOME" = "$HOME/.local/state"
  test -z "${OPENCODE_DB+set}" && test -z "${OPENCODE_AUTH_CONTENT+set}"
else
  test "$HOME" = "$ORIGIN"
  test "$OPENCODE_DB" = "$ORIGIN/native.db"
fi
printf '%s\n' "$*" >> "$ORIGIN/next-calls"
case "$*" in
  'list --format json')
    count=0
    if test -f "$HOME/next-count"; then count=$(cat "$HOME/next-count"); fi
    count=$((count + 1))
    printf '%s' "$count" > "$HOME/next-count"
    mode=${CAAM_TEST_NEXT_MODE-normal}
    if test "$mode" = wait; then
      printf ready > "$ORIGIN/next-ready"
      exec sleep 20
    fi
    if test "$mode" = empty; then printf '[]'; exit 0; fi
    first=first; first_method=key; second=second; second_method=oauth
    if test -f "$HOME/next-selected"; then
      first=second; first_method=oauth; second=first; second_method=key
    fi
    first_type=credential; first_extra=''; second_extra=''
    case "$mode" in
      needs_auth)
        if test "$first" = first; then first_extra=',"status":{"status":"needs_auth"}'
        else second_extra=',"status":{"status":"needs_auth"}'; fi;;
      shared) first_extra=',"experimental":{"identity":"shared-login"}';;
      external) first_method=external;;
      environment) first_type=env;;
      unavailable_backup) second_extra=',"status":{"status":"needs_auth"}';;
      stale_current) if test "$count" -ge 2; then first=replacement; fi;;
      stale_method) if test "$count" -ge 2; then first_method=oauth; fi;;
      stale_backup) if test "$count" -ge 2; then second_extra=',"status":{"status":"needs_auth"}'; fi;;
      stale_registration) if test "$count" -eq 2; then printf '\n' >> "$HOME/../profile.json"; fi;;
    esac
    printf '[{"id":"openai","connections":[{"type":"%s","id":"%s","method":"%s","label":"SYNTHETIC-PRIVATE"%s},{"type":"credential","id":"%s","method":"%s"%s}]},{"id":"anthropic","connections":[{"type":"credential","id":"unrelated","method":"oauth"}]}]' "$first_type" "$first" "$first_method" "$first_extra" "$second" "$second_method" "$second_extra";;
  'switch openai second') printf second > "$HOME/next-selected";;
  *) echo SYNTHETIC-PRIVATE >&2; exit 89;;
esac
`

func setupOpenCodeNext(t *testing.T) (*cobra.Command, *bytes.Buffer, string) {
	t.Helper()
	_, out, root := setupOpenCodeRun(t, openCodeNextFixture)
	t.Setenv("CAAM_TEST_NEXT_MODE", "normal")
	t.Setenv("CAAM_TEST_ISOLATED_HOME", "")
	cmd := &cobra.Command{Use: "next <tool>", Aliases: []string{"rotate"}, Args: cobra.ExactArgs(1), RunE: runNext,
		SilenceUsage: true, SilenceErrors: true}
	addNextFlags(cmd)
	cmd.SetContext(t.Context())
	cmd.SetOut(out)
	cmd.SetErr(out)
	return cmd, out, root
}

func nextOpenCodeProfile(t *testing.T) *profile.Profile {
	t.Helper()
	p, err := profileStore.Create("opencode", "work", "oauth")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("CAAM_TEST_ISOLATED_HOME", p.HomePath())
	t.Setenv("OPENCODE_AUTH_CONTENT", "SYNTHETIC-AMBIENT-OVERRIDE")
	return p
}

func TestNextOpenCodeNativeAndIsolatedRecovery(t *testing.T) {
	for _, isolated := range []bool{false, true} {
		for _, mode := range []string{"normal", "needs_auth"} {
			t.Run(fmt.Sprintf("isolated=%v/%s", isolated, mode), func(t *testing.T) {
				cmd, out, root := setupOpenCodeNext(t)
				t.Setenv("CAAM_TEST_NEXT_MODE", mode)
				args := []string{"opencode", "--integration", "openai", "--quiet"}
				home := root
				var p *profile.Profile
				if isolated {
					p = nextOpenCodeProfile(t)
					home = p.HomePath()
					args = append(args, "--profile", p.Name)
				} else {
					profileStore = nil
				}
				// Keep the residual legacy store independent of the native DB
				// override, and visibly contained in this test's own directory.
				legacyData := t.TempDir()
				t.Setenv("XDG_DATA_HOME", legacyData)
				legacy := filepath.Join(legacyData, "opencode", "auth.json")
				if err := os.MkdirAll(filepath.Dir(legacy), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(legacy, []byte("invalid legacy authority"), 0600); err != nil {
					t.Fatal(err)
				}
				cmd.SetArgs(args)
				if err := cmd.Execute(); err != nil || out.String() != "second\n" {
					t.Fatalf("native rotation failed: %v, output=%q", err, out.String())
				}
				if data, err := os.ReadFile(filepath.Join(home, "next-selected")); err != nil || string(data) != "second" {
					t.Fatalf("requested database was not switched: %q, %v", data, err)
				}
				if data, err := os.ReadFile(legacy); err != nil || string(data) != "invalid legacy authority" {
					t.Fatal("native rotation consumed or overwrote legacy auth")
				}
				if p != nil {
					if p.IsLocked() {
						t.Fatal("rotation retained the stopped profile lease")
					}
					if _, err := os.Stat(filepath.Join(root, "next-selected")); !os.IsNotExist(err) {
						t.Fatal("isolated rotation switched the host database")
					}
				} else if profileStore != nil {
					t.Fatal("native rotation initialized the isolated store")
				}
			})
		}
	}
}

func TestNextOpenCodeCooldownForceAndPreview(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		cooldown, force, dryRun bool
		wantError               bool
	}{
		{"cooldown", true, false, false, true},
		{"force", true, true, false, false},
		{"preview", false, false, true, false},
		{"preview cooldown", true, false, true, true},
		{"forced preview", true, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd, out, root := setupOpenCodeNext(t)
			if tc.cooldown {
				history, err := getDB()
				if err != nil {
					t.Fatal(err)
				}
				accounts, err := opencode.NativeAccounts()
				if err != nil {
					t.Fatal(err)
				}
				if _, err := history.SetCooldown(accounts.CooldownScope("openai"), "second", time.Now(), time.Hour, "synthetic limit"); err != nil {
					t.Fatal(err)
				}
			}
			args := []string{"opencode", "--integration", "openai", "--json"}
			if tc.force {
				args = append(args, "--force")
			}
			if tc.dryRun {
				args = append(args, "--dry-run")
			}
			cmd.SetArgs(args)
			err := cmd.Execute()
			if (err != nil) != tc.wantError {
				t.Fatalf("cooldown selection: %v, output=%q", err, out.String())
			}
			if !tc.wantError {
				var result openCodeNextResult
				if err := json.Unmarshal(out.Bytes(), &result); err != nil || result.Current != "first" || result.Selected != "second" || result.DryRun != tc.dryRun || result.Switched == tc.dryRun {
					t.Fatalf("invalid public selection: %+v, %v", result, err)
				}
			}
			_, switched := os.Stat(filepath.Join(root, "next-selected"))
			if (switched == nil) != (!tc.dryRun && !tc.wantError) {
				t.Fatalf("unexpected native mutation: %v", switched)
			}
			if tc.dryRun && !tc.cooldown {
				if _, err := os.Stat(caamdb.DefaultPath()); !os.IsNotExist(err) || globalDB != nil {
					t.Fatal("preview initialized a cooldown database")
				}
				if _, err := os.Stat(vault.BasePath()); !os.IsNotExist(err) {
					t.Fatal("preview created the native mutation lock store")
				}
			}
			if strings.Contains(out.String(), "SYNTHETIC-PRIVATE") {
				t.Fatal("rotation output included native private metadata")
			}
		})
	}
}

func TestNextOpenCodeCooldownDoesNotCrossDatabases(t *testing.T) {
	cmd, out, _ := setupOpenCodeNext(t)
	p := nextOpenCodeProfile(t)
	history, err := getDB()
	if err != nil {
		t.Fatal(err)
	}
	native, err := opencode.NativeAccounts()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := history.SetCooldown(native.CooldownScope("openai"), "second", time.Now(), time.Hour, "host-only limit"); err != nil {
		t.Fatal(err)
	}
	cmd.SetArgs([]string{"opencode", "--integration", "openai", "--profile", p.Name, "--quiet"})
	if err := cmd.Execute(); err != nil || out.String() != "second\n" {
		t.Fatalf("host cooldown incorrectly blocked isolated account: %v, %q", err, out.String())
	}
}

func TestNextOpenCodeRechecksSelectionAndRegistration(t *testing.T) {
	for _, isolated := range []bool{false, true} {
		for _, mode := range []string{"stale_current", "stale_method", "stale_backup", "stale_registration"} {
			if !isolated && mode == "stale_registration" {
				continue
			}
			t.Run(fmt.Sprintf("isolated=%v/%s", isolated, mode), func(t *testing.T) {
				cmd, out, home := setupOpenCodeNext(t)
				args := []string{"opencode", "--integration", "openai", "--quiet", "--force"}
				var p *profile.Profile
				if isolated {
					p = nextOpenCodeProfile(t)
					home = p.HomePath()
					args = append(args, "--profile", p.Name)
				}
				t.Setenv("CAAM_TEST_NEXT_MODE", mode)
				cmd.SetArgs(args)
				err := cmd.Execute()
				if err == nil || out.Len() != 0 || mode != "stale_registration" && !errors.Is(err, opencode.ErrSelectionChanged) {
					t.Fatalf("changed source was accepted: %v, %q", err, out.String())
				}
				if _, err := os.Stat(filepath.Join(home, "next-selected")); !os.IsNotExist(err) || p != nil && p.IsLocked() {
					t.Fatal("stale selection switched or retained profile ownership")
				}
			})
		}
	}
}

func TestNextOpenCodeForcePreservesEligibilityAndSessionLocks(t *testing.T) {
	for _, mode := range []string{"shared", "external", "environment", "unavailable_backup", "empty", "locked"} {
		t.Run(mode, func(t *testing.T) {
			cmd, out, root := setupOpenCodeNext(t)
			t.Setenv("CAAM_TEST_NEXT_MODE", mode)
			args := []string{"opencode", "--integration", "openai", "--force", "--quiet"}
			if mode == "locked" {
				p := nextOpenCodeProfile(t)
				if err := p.Lock(); err != nil {
					t.Fatal(err)
				}
				defer p.Unlock()
				args = append(args, "--profile", p.Name)
			}
			cmd.SetArgs(args)
			if err := cmd.Execute(); err == nil || out.Len() != 0 {
				t.Fatalf("force bypassed native eligibility: %v, %q", err, out.String())
			}
			if mode == "locked" {
				if _, err := os.Stat(filepath.Join(root, "next-calls")); !os.IsNotExist(err) {
					t.Fatal("locked profile reached native command")
				}
			}
			if _, err := os.Stat(filepath.Join(root, "next-selected")); !os.IsNotExist(err) {
				t.Fatal("unsupported selection changed the native database")
			}
		})
	}
}

func TestNextOpenCodeRejectsUnsupportedFlagsBeforeDiscovery(t *testing.T) {
	for _, args := range [][]string{
		{"opencode"}, {"opencode", "--integration="}, {"opencode", "--integration", " "},
		{"opencode", "--integration", "openai", "--profile="},
		{"opencode", "--integration", "openai", "--algorithm", "round_robin"},
		{"opencode", "--integration", "openai", "--policy", "availability"},
		{"opencode", "--integration", "openai", "--usage-aware=false"},
		{"opencode", "--integration", "openai", "--reload-daemon=false"},
		{"codex", "--integration", "openai"}, {"claude", "--profile", "work"}, {"gemini", "--json"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			cmd, _, root := setupOpenCodeNext(t)
			cmd.SetArgs(args)
			if err := cmd.Execute(); err == nil || globalDB != nil {
				t.Fatalf("unsupported rotation options reached discovery: %v", err)
			}
			if _, err := os.Stat(filepath.Join(root, "next-calls")); !os.IsNotExist(err) {
				t.Fatal("invalid options launched native discovery")
			}
		})
	}
}

func TestNextOpenCodeCancellationStopsNativeDiscovery(t *testing.T) {
	cmd, out, root := setupOpenCodeNext(t)
	t.Setenv("CAAM_TEST_NEXT_MODE", "wait")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cmd.SetContext(ctx)
	cmd.SetArgs([]string{"opencode", "--integration", "openai", "--force", "--quiet"})
	done := make(chan error, 1)
	go func() { done <- cmd.Execute() }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(root, "next-ready")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("native discovery did not start")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) || out.Len() != 0 {
			t.Fatalf("native discovery ignored cancellation: %v, %q", err, out.String())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("canceled native discovery did not finish")
	}
	if _, err := os.Stat(filepath.Join(root, "next-selected")); !os.IsNotExist(err) {
		t.Fatal("canceled rotation switched native authentication")
	}
}

func TestNextOpenCodeRootStartupLeavesUnrelatedStoresUntouched(t *testing.T) {
	for _, invalid := range []bool{false, true} {
		t.Run(fmt.Sprintf("invalid=%v", invalid), func(t *testing.T) {
			cmd, out, fixture := setupOpenCodeNext(t)
			oldProject, oldHealth, oldConfig, oldRunner, oldRegistry := projectStore, healthStore, cfg, runner, registry
			t.Cleanup(func() {
				projectStore, healthStore, cfg, runner, registry = oldProject, oldHealth, oldConfig, oldRunner, oldRegistry
			})
			source := filepath.Join(config.LegacyDataPath(), "next-migration-marker")
			if err := os.MkdirAll(filepath.Dir(source), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(source, []byte("unrelated stored account"), 0600); err != nil {
				t.Fatal(err)
			}
			root := &cobra.Command{Use: "caam", PersistentPreRunE: rootCmd.PersistentPreRunE, SilenceUsage: true, SilenceErrors: true}
			root.AddCommand(cmd)
			root.SetOut(out)
			root.SetErr(out)
			args := []string{"rotate", "opencode", "--integration", "openai", "--dry-run", "--quiet"}
			if invalid {
				args = []string{"next", "opencode"}
			}
			root.SetArgs(args)
			err := root.Execute()
			if (err != nil) != invalid || !invalid && out.String() != "second\n" {
				t.Fatalf("native next startup failed: %v, %q", err, out.String())
			}
			if shouldShowWarnings(cmd) {
				t.Fatal("native rotation startup would inspect unrelated login tokens")
			}
			if _, err := os.Stat(filepath.Join(config.DefaultDataPath(), "next-migration-marker")); !os.IsNotExist(err) {
				t.Fatal("native rotation migrated unrelated legacy accounts")
			}
			if data, err := os.ReadFile(source); err != nil || string(data) != "unrelated stored account" {
				t.Fatal("native rotation modified the legacy source")
			}
			if _, err := os.Stat(filepath.Join(fixture, "next-selected")); !os.IsNotExist(err) {
				t.Fatal("preview changed the selected native account")
			}
			t.Setenv("CAAM_OPENCODE_LEGACY", "1")
			if isOpenCodeDatabaseCommand(cmd, cmd.Flags().Args()) {
				t.Fatal("explicit legacy rotation lost its vault startup path")
			}
		})
	}
}
