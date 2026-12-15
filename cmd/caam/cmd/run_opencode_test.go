package cmd

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	caamexec "github.com/Dicklesworthstone/coding_agent_account_manager/internal/exec"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/spf13/cobra"
)

func setupOpenCodeRun(t *testing.T, script string) (*cobra.Command, *bytes.Buffer, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX native CLI fixture")
	}
	root := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = resolved
	}
	oldStore, oldVault, oldDB, oldGetWd := profileStore, vault, globalDB, getWd
	t.Cleanup(func() {
		if globalDB != nil && globalDB != oldDB {
			globalDB.Close()
		}
		profileStore, vault, globalDB, getWd = oldStore, oldVault, oldDB, oldGetWd
	})
	profileStore = profile.NewStore(filepath.Join(root, "profiles"))
	vault = authfile.NewVault(filepath.Join(root, "vault"))
	globalDB = nil
	getWd = func() (string, error) { return root, nil }
	for key, value := range map[string]string{
		"HOME": root, "XDG_CONFIG_HOME": filepath.Join(root, "config"), "XDG_DATA_HOME": filepath.Join(root, "data"),
		"XDG_STATE_HOME": filepath.Join(root, "state"), "CAAM_HOME": filepath.Join(root, "caam"),
		"CAAM_OPENCODE_LEGACY": "", "OPENCODE_DB": filepath.Join(root, "native.db"), "ORIGIN": root,
	} {
		t.Setenv(key, value)
	}
	t.Setenv("PATH", root+string(os.PathListSeparator)+os.Getenv("PATH"))
	settings := config.DefaultConfig()
	settings.Wrap.InitialDelay, settings.Wrap.MaxDelay, settings.Wrap.Jitter = 0, 0, false
	if err := settings.Save(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "opencode"), []byte("#!/bin/sh\nset -eu\n"+script), 0700); err != nil {
		t.Fatal(err)
	}
	cmd := &cobra.Command{Use: "run <tool>", RunE: runWrap, SilenceErrors: true, SilenceUsage: true}
	addRunFlags(cmd)
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetIn(strings.NewReader("native input"))
	return cmd, &out, root
}

func TestRunOpenCodeV2NativeDoesNotRequireLegacyVaultOrProfile(t *testing.T) {
	cmd, out, root := setupOpenCodeRun(t, `
test "$1" = --standalone && test "$2" = run
test "$HOME" = "$ORIGIN" && test "$PWD" = "$ORIGIN"
test "$OPENCODE_DB" = "$ORIGIN/native.db"
cat
exit 17
`)
	// An unreadable legacy vault must not disable a native database launch.
	if err := os.WriteFile(vault.BasePath(), []byte("not a vault directory"), 0600); err != nil {
		t.Fatal(err)
	}
	profileStore = nil
	cmd.SetArgs([]string{"opencode", "--", "run", "prompt"})
	err := cmd.Execute()
	var exit *caamexec.ExitCodeError
	if !errors.As(err, &exit) || exit.Code != 17 || out.String() != "native input" || profileStore != nil || globalDB != nil {
		t.Fatalf("native result=%v output=%q profileStore=%v history=%v", err, out.String(), profileStore, globalDB)
	}
	if _, err := os.Stat(filepath.Join(root, "profiles")); !os.IsNotExist(err) {
		t.Fatalf("native run touched isolated profile store: %v", err)
	}
}

func TestRunOpenCodeV2UsesLockedIsolatedDatabase(t *testing.T) {
	cmd, out, root := setupOpenCodeRun(t, `
test "$1" = --standalone && test "$2" = run
test "$HOME" = "$EXPECTED_HOME" && test "$PWD" = "$ORIGIN"
test -z "${OPENCODE_DB+set}" && test -z "${OPENCODE_AUTH_CONTENT+set}"
test -f "$HOME/../.lock"
test "$XDG_DATA_HOME" = "$HOME/.local/share"
test "$XDG_STATE_HOME" = "$HOME/.local/state"
test -f "$XDG_DATA_HOME/opencode/opencode.db"
cat
`)
	p, err := profileStore.Create("opencode", "work", "oauth")
	if err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(p.HomePath(), ".local", "share", "opencode")
	if err := os.MkdirAll(data, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, "opencode.db"), []byte("synthetic database"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("EXPECTED_HOME", p.HomePath())
	t.Setenv("OPENCODE_AUTH_CONTENT", "native-credential-override")
	cmd.SetArgs([]string{"opencode", "--profile", "work", "--", "run", "prompt"})
	if err := cmd.Execute(); err != nil || out.String() != "native input" {
		t.Fatalf("isolated run=%v output=%q", err, out.String())
	}
	p, err = profileStore.Load("opencode", "work")
	if err != nil || p.IsLocked() || p.LastUsedAt.IsZero() {
		t.Fatalf("isolated lifecycle incomplete: %+v, %v", p, err)
	}
	if _, err := os.Stat(filepath.Join(root, "native.db")); !os.IsNotExist(err) {
		t.Fatalf("isolated run touched native database: %v", err)
	}
}

func TestRunOpenCodeV2ExistingLockAndEmptyProfilePreventLaunch(t *testing.T) {
	for _, name := range []string{"work", ""} {
		t.Run(name, func(t *testing.T) {
			cmd, out, _ := setupOpenCodeRun(t, "echo CHILD-STARTED\n")
			p, err := profileStore.Create("opencode", "work", "oauth")
			if err != nil {
				t.Fatal(err)
			}
			if err := p.Lock(); err != nil {
				t.Fatal(err)
			}
			defer p.Unlock()
			cmd.SetArgs([]string{"opencode", "--profile", name, "--", "run", "prompt"})
			if err := cmd.Execute(); err == nil || strings.Contains(out.String(), "CHILD-STARTED") || !p.IsLocked() {
				t.Fatalf("accepted locked or missing profile: %v, %q", err, out.String())
			}
		})
	}
}

func TestRunOpenCodeV2NativeRetryEndToEnd(t *testing.T) {
	cmd, out, root := setupOpenCodeRun(t, `
test "$1" = --standalone
shift
case "$1" in
  auth)
    shift
    case "$*" in
      'list --format json')
        first=first; second=second
        if test -f "$ORIGIN/switched"; then first=second; second=first; fi
        printf '[{"id":"openai","connections":[{"type":"credential","id":"%s","method":"key"},{"type":"credential","id":"%s","method":"key"}]},{"id":"anthropic","connections":[{"type":"credential","id":"other","method":"oauth"}]}]' "$first" "$second";;
      'switch openai second') : > "$ORIGIN/switched";;
      *) echo UNEXPECTED-AUTH >&2; exit 81;;
    esac;;
  run)
    test "$PWD" = "$ORIGIN"
    cat >> "$ORIGIN/inputs"
    if ! test -f "$ORIGIN/switched"; then echo '429 too many requests' >&2; exit 7; fi
    echo completed;;
  *) exit 82;;
esac
`)
	cmd.SetArgs([]string{"opencode", "--integration", "openai", "--", "run", "--model", "openai/test", "prompt"})
	if err := cmd.Execute(); err != nil || !strings.Contains(out.String(), "completed") {
		t.Fatalf("retry failed: %v output=%q", err, out.String())
	}
	data, err := os.ReadFile(filepath.Join(root, "inputs"))
	if err != nil || string(data) != "native inputnative input" {
		t.Fatalf("input not replayed exactly: %q, %v", data, err)
	}
}

func TestRunOpenCodeV2RejectsMismatchedRetryScopeBeforeNativeCommand(t *testing.T) {
	for _, args := range [][]string{
		{"opencode", "--integration", "openai", "--", "run", "--model", "anthropic/test"},
		{"opencode", "--integration", "openai", "--", "mini"},
		{"opencode", "--profile", "work", "--", "run", "--server=http://elsewhere.invalid"},
		{"codex", "--profile", "work"},
	} {
		cmd, out, _ := setupOpenCodeRun(t, "echo CHILD-STARTED\n")
		cmd.SetArgs(args)
		if err := cmd.Execute(); err == nil || strings.Contains(out.String(), "CHILD-STARTED") || globalDB != nil {
			t.Fatalf("accepted invalid managed scope: %q, %v, %q", args, err, out.String())
		}
	}
}
