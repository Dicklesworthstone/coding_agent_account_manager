package profile

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
)

func TestVaultBackupCursorImportedSource(t *testing.T) {
	for _, tc := range []struct{ mode, auth string }{
		{"oauth", "{\n  \"accessToken\":\"synthetic-imported-session\", \"refreshToken\":\"synthetic-session-alias\", \"email\":\"imported@example.test\"\n}\n"},
		{"api-key", `{"apiKey":"synthetic-imported-key","accessToken":"synthetic-cached-session"}`},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			store := NewStore(filepath.Join(t.TempDir(), "profiles"))
			relative := filepath.Join(".config", "cursor", "auth.json")
			switch runtime.GOOS {
			case "darwin":
				relative = filepath.Join(".cursor", "auth.json")
			case "windows":
				relative = filepath.Join("AppData", "Roaming", "Cursor", "auth.json")
			}
			result, err := store.Import(context.Background(), "cursor", "source", tc.mode, false, func(p *Profile) error {
				path := filepath.Join(p.HomePath(), relative)
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					return err
				}
				return os.WriteFile(path, []byte(tc.auth), 0600)
			})
			if err != nil {
				t.Fatal(err)
			}
			source := result.Profile
			before, err := os.ReadFile(source.MetaPath())
			if err != nil {
				t.Fatal(err)
			}
			vault := authfile.NewVault(filepath.Join(t.TempDir(), "vault"))
			if err := source.Lock(); err != nil {
				t.Fatal(err)
			}
			if err := store.BackupToVault(vault, "cursor", "source", "saved"); err == nil {
				t.Fatal("running imported Cursor source was snapshotted")
			}
			if !source.IsLocked() {
				t.Fatal("snapshot cleared the source session lock")
			}
			if _, err := os.Lstat(vault.ProfilePath("cursor", "saved")); !os.IsNotExist(err) {
				t.Fatalf("busy Cursor source published a destination: %v", err)
			}
			if err := source.Unlock(); err != nil {
				t.Fatal(err)
			}
			if err := store.BackupToVault(vault, "cursor", "source", "saved"); err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{filepath.Join(source.HomePath(), relative), vault.BackupPath("cursor", "saved", "auth.json")} {
				if got, err := os.ReadFile(path); err != nil || string(got) != tc.auth {
					t.Fatalf("imported Cursor account did not survive the vault handoff: %v", err)
				}
			}
			if after, err := os.ReadFile(source.MetaPath()); err != nil || string(after) != string(before) {
				t.Fatalf("Cursor source registration changed during backup: %v", err)
			}
			if err := source.Lock(); err != nil {
				t.Fatalf("snapshot retained the source mutation lock: %v", err)
			}
			if err := source.Unlock(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestVaultBackupGrokRequiresStoppedRegisteredSource(t *testing.T) {
	store := NewStore(filepath.Join(t.TempDir(), "profiles"))
	source, err := store.Create("grok", "source", "oauth")
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(source.MetaPath())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(source.HomePath(), ".grok")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	const auth = `{"https://auth.x.ai::source":{"key":"synthetic-grok-access","auth_mode":"sso"}}`
	if err := os.WriteFile(filepath.Join(dir, "auth.json"), []byte(auth), 0600); err != nil {
		t.Fatal(err)
	}
	vault := authfile.NewVault(filepath.Join(t.TempDir(), "vault"))
	if err := source.Lock(); err != nil {
		t.Fatal(err)
	}
	if err := store.BackupToVault(vault, "grok", "source", "saved"); err == nil {
		t.Fatal("running Grok source was snapshotted")
	}
	if !source.IsLocked() {
		t.Fatal("snapshot cleared the source session lock")
	}
	if _, err := os.Lstat(vault.ProfilePath("grok", "saved")); !os.IsNotExist(err) {
		t.Fatalf("busy Grok source published a destination: %v", err)
	}
	if err := source.Unlock(); err != nil {
		t.Fatal(err)
	}
	if err := store.BackupToVault(vault, "grok", "source", "saved"); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(dir, "auth.json"), vault.BackupPath("grok", "saved", "auth.json")} {
		if got, err := os.ReadFile(path); err != nil || string(got) != auth {
			t.Fatalf("registered Grok source was not preserved: %v", err)
		}
	}
	if after, err := os.ReadFile(source.MetaPath()); err != nil || string(after) != string(before) {
		t.Fatalf("Grok source registration changed during backup: %v", err)
	}
	if err := source.Lock(); err != nil {
		t.Fatalf("snapshot retained the source mutation lock: %v", err)
	}
	if err := source.Unlock(); err != nil {
		t.Fatal(err)
	}
}

func TestVaultBackupHoldsSourceAgainstManagedWriters(t *testing.T) {
	store := NewStore(filepath.Join(t.TempDir(), "profiles"))
	source, err := store.Create("claude", "source", "oauth")
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(source.MetaPath())
	if err != nil {
		t.Fatal(err)
	}
	injected := errors.New("snapshot preparation failed")
	err = store.withVaultBackupSource("claude", "source", func(root string) error {
		if root != source.BasePath {
			t.Fatalf("wrong source path: %s", root)
		}
		if err := source.Lock(); err == nil {
			_ = source.Unlock()
			t.Error("session started while backup held the source")
		}
		if err := source.LockWithCleanup(); err == nil {
			_ = source.Unlock()
			t.Error("session cleanup bypassed backup lock")
		}
		if err := store.Delete("claude", "source"); err == nil {
			t.Error("source deleted during backup")
		}
		prepared := false
		if _, err := store.Import(context.Background(), "claude", "source", "oauth", true, func(*Profile) error {
			prepared = true
			return nil
		}); err == nil || prepared {
			t.Error("forced import started preparing a replacement during backup")
		}
		if _, err := store.Clone("claude", "source", "copy", CloneOptions{WithAuth: true}); err == nil {
			t.Error("source cloned during backup")
		}
		if err := store.withVaultBackupSource("claude", "source", func(string) error {
			t.Error("second backup entered the source")
			return nil
		}); err == nil {
			t.Error("second backup bypassed source lock")
		}
		// Unrelated accounts must remain usable throughout the handoff.
		other, err := store.Create("claude", "other", "oauth")
		if err != nil {
			t.Fatal(err)
		}
		if err := other.Lock(); err != nil {
			t.Fatalf("backup blocked an unrelated account: %v", err)
		}
		if err := other.Unlock(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(source.LockPath()); !os.IsNotExist(err) {
			t.Fatalf("backup wrote a source session lock: %v", err)
		}
		return injected
	})
	if !errors.Is(err, injected) {
		t.Fatalf("lost preparation failure: %v", err)
	}
	after, err := os.ReadFile(source.MetaPath())
	if err != nil || string(before) != string(after) {
		t.Fatalf("source metadata changed on failure: %v", err)
	}
	// Error unwinding must release exactly our mutation lock.
	if err := source.Lock(); err != nil {
		t.Fatalf("failed backup left the source locked: %v", err)
	}
	if err := source.Unlock(); err != nil {
		t.Fatal(err)
	}
	if err := store.withVaultBackupSource("claude", "source", func(string) error { return nil }); err != nil {
		t.Fatalf("subsequent backup failed: %v", err)
	}
}

func TestVaultBackupRejectsBusySourceBeforeCapture(t *testing.T) {
	store := NewStore(filepath.Join(t.TempDir(), "profiles"))
	for _, tool := range []string{"claude", "codex", "gemini", "agy", "grok", "cursor"} {
		t.Run(tool, func(t *testing.T) {
			unlock, err := store.lockMutation(tool, "source")
			if err != nil {
				t.Fatal(err)
			}
			defer unlock()
			entered := false
			if err := store.withVaultBackupSource(tool, "source", func(string) error {
				entered = true
				return nil
			}); err == nil || entered {
				t.Fatalf("busy source was read: entered=%v, error=%v", entered, err)
			}
		})
	}
}

func TestVaultBackupSourceLockAcrossProcesses(t *testing.T) {
	store := NewStore(filepath.Join(t.TempDir(), "profiles"))
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.withVaultBackupSource("claude", "source", func(string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		child := exec.CommandContext(ctx, exe, "-test.run=^TestVaultBackupSourceLockChild$", "-test.count=1")
		child.Env = append(os.Environ(), "CAAM_TEST_VAULT_BACKUP_LOCK_ROOT="+store.basePath)
		if output, err := child.CombinedOutput(); err != nil {
			t.Fatalf("cross-process lock check failed: %v\n%s", err, output)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestVaultBackupSourceLockChild(t *testing.T) {
	root := os.Getenv("CAAM_TEST_VAULT_BACKUP_LOCK_ROOT")
	if root == "" {
		return // Subprocess-only assertion, also safe in an ordinary test run.
	}
	store := NewStore(root)
	entered := false
	if err := store.withVaultBackupSource("claude", "source", func(string) error {
		entered = true
		return nil
	}); err == nil || entered {
		t.Fatalf("another process entered a locked backup source: %v", err)
	}
}
