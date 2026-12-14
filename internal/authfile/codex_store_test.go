package authfile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/codexconfig"
)

func TestNativeCodexOperationsRequireSelectedFileStore(t *testing.T) {
	const old = `{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-before"}`
	const next = `{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-next"}`
	// Resolve the native store through its public environment override, with
	// both the live credentials and saved accounts owned by this test.
	live := t.TempDir()
	t.Setenv("CODEX_HOME", live)
	set := CodexAuthFiles()
	v := NewVault(filepath.Join(t.TempDir(), "vault"))
	writeFixtureFile(t, filepath.Join(live, "auth.json"), old)
	if err := v.Backup(set, "before"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(live, "auth.json")
	writeFixtureFile(t, path, next)
	if err := v.Backup(set, "next"); err != nil {
		t.Fatal(err)
	}
	captured, err := CaptureLiveAuth(set)
	if err != nil {
		t.Fatal(err)
	}
	settings := filepath.Join(live, "config.toml")
	for _, tc := range []struct {
		name, config string
		nonFile      bool
	}{
		{"keyring", "cli_auth_credentials_store='keyring'", true},
		{"auto", "cli_auth_credentials_store='auto'", true},
		{"ephemeral", "cli_auth_credentials_store='ephemeral'", true},
		{"malformed", "cli_auth_credentials_store={", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeFixtureFile(t, settings, tc.config)
			check := func(op string, err error) {
				t.Helper()
				if err == nil || errors.Is(err, codexconfig.ErrNonFileStore) != tc.nonFile ||
					!strings.Contains(err.Error(), "caam setup codex-store") {
					t.Errorf("%s selected a residual file or lacked repair guidance: %v", op, err)
				}
			}
			active, err := v.ActiveProfile(set)
			check("active profile", err)
			current, err := v.CurrentProfile(set)
			check("current profile", err)
			if active != "" || current != "" || HasAuthFiles(set) || HasAuthFilesReadOnly(set) {
				t.Fatal("residual file was reported as the native account")
			}
			if err := captured.CheckUnchanged(set); err == nil {
				t.Fatal("a config-only backend change retained authority over the native login")
			}
			check("backup", v.Backup(set, "before"))
			check("restore", v.Restore(set, "before"))
			result, err := v.Switch(set, "before", SwitchOptions{BackupMode: "always", PreserveOriginal: true})
			check("switch", err)
			if result.RestoreStarted || result.AutoBackup != "" || result.KeptLive {
				t.Fatalf("inactive store produced switch effects: %+v", result)
			}
			check("logout", ClearAuthFiles(set))
			if err := v.ValidateProfileCredentials(set, "before"); err != nil {
				t.Fatalf("host configuration invalidated a saved grant: %v", err)
			}
			for path, want := range map[string]string{
				path: next, settings: tc.config, v.BackupPath("codex", "before", "auth.json"): old,
			} {
				if got := string(readBytes(t, path)); got != want {
					t.Errorf("%s changed during an operation on an inactive store", filepath.Base(path))
				}
			}
		})
	}
	writeFixtureFile(t, settings, "cli_auth_credentials_store='file'")
	if _, err := v.Switch(set, "before", SwitchOptions{}); err != nil {
		t.Fatalf("switch after selecting file storage: %v", err)
	}
	active, err := v.CurrentProfile(set)
	if err != nil || active != "before" || string(readBytes(t, path)) != old {
		t.Fatalf("file-backed switch did not activate saved account: %q, %v", active, err)
	}
}

func TestCodexRestoreRechecksStoreBeforeAtomicCopy(t *testing.T) {
	v, set, live := discoveryFixture(t, "codex", map[string]string{"auth.json": `{"OPENAI_API_KEY":"synthetic-installed"}`})
	if err := v.Backup(set, "saved"); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(live, "auth.json")
	const current = `{"OPENAI_API_KEY":"synthetic-current"}`
	writeFixtureFile(t, dest, current)
	err := copyFileWithGuard(v.BackupPath("codex", "saved", "auth.json"), dest, func() error {
		if err := os.WriteFile(filepath.Join(live, "config.toml"), []byte("cli_auth_credentials_store='keyring'"), 0600); err != nil {
			return err
		}
		return set.checkNativeStore()
	})
	if !errors.Is(err, codexconfig.ErrNonFileStore) || string(readBytes(t, dest)) != current {
		t.Fatalf("inactive backend accepted a staged restore: %v", err)
	}
}
