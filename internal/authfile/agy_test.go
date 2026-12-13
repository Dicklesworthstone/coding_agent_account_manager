package authfile

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/keychain"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/testutil"
)

// NOTE: every fixture in this file is SYNTHETIC. No test reads, writes, or
// copies the real ~/.gemini credentials. "Tokens" here are non-secret literals.

const (
	agyFakeToken    = `{"auth_method":"oauth","token":"SYNTHETIC-AGY-TOKEN-NOT-REAL"}`
	agyFakeAccounts = `{"active":"work@example.com","old":["old@example.com"]}`
	agyFakeCreds    = `{"access_token":"synthetic","refresh_token":"synthetic"}`
	agySettings     = "{\n  \"permissions\": {\"allow\": [\"command(ls)\"]},\n  \"trustedWorkspaces\": [\"/work/project\"],\n  \"model\": \"chosen-model\",\n  \"telemetry\": false\n}\n"
)

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// agyFixtureHome lays down a synthetic agy auth tree under GEMINI_HOME and
// returns the file set + the token/accounts/creds paths.
func agyFixtureHome(t *testing.T) (AuthFileSet, string, string, string) {
	t.Helper()
	home := t.TempDir()
	gemHome := filepath.Join(home, ".gemini")
	t.Setenv("GEMINI_HOME", gemHome)

	antigravityDir := filepath.Join(gemHome, "antigravity-cli")
	if err := os.MkdirAll(antigravityDir, 0700); err != nil {
		t.Fatal(err)
	}

	tokenPath := filepath.Join(antigravityDir, "antigravity-oauth-token")
	accountsPath := filepath.Join(gemHome, "google_accounts.json")
	credsPath := filepath.Join(gemHome, "oauth_creds.json")

	if err := os.WriteFile(tokenPath, []byte(agyFakeToken), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(accountsPath, []byte(agyFakeAccounts), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(credsPath, []byte(agyFakeCreds), 0600); err != nil {
		t.Fatal(err)
	}

	return AntigravityAuthFiles(), tokenPath, accountsPath, credsPath
}

func TestAntigravityAuthFiles_Shape(t *testing.T) {
	t.Setenv("GEMINI_HOME", "/g/.gemini")
	fs := AntigravityAuthFiles()
	if fs.Tool != "agy" {
		t.Errorf("Tool = %q, want agy", fs.Tool)
	}
	if len(fs.Files) != 3 {
		t.Fatalf("auth file count = %d, want token, account identity and OAuth cache only", len(fs.Files))
	}
	if len(fs.Files) == 0 || !fs.Files[0].Required {
		t.Fatal("first file (token) must be required")
	}
	if filepath.Base(fs.Files[0].Path) != "antigravity-oauth-token" {
		t.Errorf("first file = %q, want antigravity-oauth-token", filepath.Base(fs.Files[0].Path))
	}
	// No basename collisions in the vault.
	seen := map[string]bool{}
	for _, f := range fs.Files {
		b := filepath.Base(f.Path)
		if seen[b] {
			t.Errorf("duplicate vault basename %q", b)
		}
		seen[b] = true
	}
	if seen["settings.json"] {
		t.Error("machine settings must not be part of the credential set")
	}
}

func TestGetAuthFileSet_AgyAlias(t *testing.T) {
	for _, name := range []string{"agy", "antigravity", "AGY"} {
		fs, ok := GetAuthFileSet(name)
		if !ok {
			t.Errorf("GetAuthFileSet(%q) not found", name)
			continue
		}
		if fs.Tool != "agy" {
			t.Errorf("GetAuthFileSet(%q).Tool = %q, want agy", name, fs.Tool)
		}
	}
}

// TestAgy_BackupRestoreRoundTrip is the core 14.2 round-trip: backup a synthetic
// agy auth tree to a vault, clear it, restore it, and assert every file is
// byte-identical. It compares SHA-256 hashes only; it never prints contents.
func TestAgy_BackupRestoreRoundTrip(t *testing.T) {
	fs, tokenPath, accountsPath, credsPath := agyFixtureHome(t)
	vaultDir := t.TempDir()
	v := NewVault(vaultDir)

	// Capture original hashes (no content printed).
	origHashes := map[string]string{}
	for _, p := range []string{tokenPath, accountsPath, credsPath} {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		origHashes[filepath.Base(p)] = sha256Hex(data)
	}

	// Backup.
	if err := v.Backup(fs, "work"); err != nil {
		t.Fatalf("Backup() error = %v", err)
	}

	// The vault should contain the token (required) and optional files.
	if _, err := os.Stat(v.BackupPath("agy", "work", "antigravity-oauth-token")); err != nil {
		t.Fatalf("token not backed up: %v", err)
	}

	// Clear current auth (simulate logout / account switch away).
	if err := ClearAuthFiles(fs); err != nil {
		t.Fatalf("ClearAuthFiles() error = %v", err)
	}
	if HasAuthFiles(fs) {
		t.Fatal("HasAuthFiles should be false after clear")
	}

	// Restore.
	if err := v.Restore(fs, "work"); err != nil {
		t.Fatalf("Restore() error = %v", err)
	}

	// Every restored file must be byte-identical (hash match).
	for _, p := range []string{tokenPath, accountsPath, credsPath} {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("restored read %s: %v", p, err)
		}
		if got := sha256Hex(data); got != origHashes[filepath.Base(p)] {
			t.Errorf("restored %s is NOT byte-identical (hash mismatch)", filepath.Base(p))
		}
		// Restored files must be 0600.
		info, _ := os.Stat(p)
		if info.Mode().Perm() != 0600 {
			t.Errorf("restored %s perms = %o, want 0600", filepath.Base(p), info.Mode().Perm())
		}
	}

	if !HasAuthFiles(fs) {
		t.Error("HasAuthFiles should be true after restore")
	}
}

// Settings are machine policy, including the permissions needed by headless
// agy runs. Logging out and saving a new login must leave that policy intact.
func TestAgy_SettingsSurviveClearAndReLogin(t *testing.T) {
	for _, override := range []bool{false, true} {
		name := "default home"
		if override {
			name = "GEMINI_HOME override"
		}
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)
			t.Setenv("CAAM_KEYCHAIN", "0")
			t.Setenv("GEMINI_HOME", "")
			gemHome := filepath.Join(home, ".gemini")
			if override {
				gemHome = t.TempDir()
				t.Setenv("GEMINI_HOME", gemHome)
			}
			dir := filepath.Join(gemHome, "antigravity-cli")
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			settingsPath := filepath.Join(dir, "settings.json")
			if err := os.WriteFile(settingsPath, []byte(agySettings), 0644); err != nil {
				t.Fatal(err)
			}
			settingsInfo, err := os.Stat(settingsPath)
			if err != nil {
				t.Fatal(err)
			}
			fs := AntigravityAuthFiles()
			v := NewVault(t.TempDir())
			for _, profile := range []string{"work", "fresh"} {
				// Simulate sign-in using an opaque synthetic token, as in #141.
				if err := os.WriteFile(filepath.Join(dir, "antigravity-oauth-token"), []byte(profile+"-synthetic-token"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := v.Backup(fs, profile); err != nil {
					t.Fatalf("Backup(%s): %v", profile, err)
				}
				if _, err := os.Lstat(v.BackupPath("agy", profile, "settings.json")); !os.IsNotExist(err) {
					t.Fatalf("Backup(%s) captured machine settings: %v", profile, err)
				}
				metaData, err := os.ReadFile(v.BackupPath("agy", profile, "meta.json"))
				if err != nil {
					t.Fatal(err)
				}
				var meta struct {
					Files         int      `json:"files"`
					OriginalPaths []string `json:"original_paths"`
				}
				if err := json.Unmarshal(metaData, &meta); err != nil {
					t.Fatal(err)
				}
				if meta.Files != 1 || len(meta.OriginalPaths) != 1 || meta.OriginalPaths[0] != filepath.Join(dir, "antigravity-oauth-token") {
					t.Fatalf("backup metadata must describe only the token, got %+v", meta)
				}
				if err := ClearAuthFiles(fs); err != nil {
					t.Fatalf("ClearAuthFiles: %v", err)
				}
				if HasAuthFiles(fs) || HasAuthFilesReadOnly(fs) {
					t.Fatal("settings alone must not count as a login")
				}
				data, err := os.ReadFile(settingsPath)
				if err != nil || string(data) != agySettings {
					t.Fatalf("settings changed after backup/clear of %s: %v", profile, err)
				}
				info, err := os.Stat(settingsPath)
				if err != nil || !os.SameFile(settingsInfo, info) || info.Mode() != settingsInfo.Mode() {
					t.Fatalf("settings file was replaced or its permissions changed: %v", err)
				}
			}
			if err := v.Backup(fs, "settings-only"); err == nil {
				t.Fatal("settings alone must not produce a credential backup")
			}
		})
	}
}

// Old vaults may contain settings snapshots. They are neither restored nor
// validated as credentials, even when missing live settings or malformed.
func TestAgy_RestoreAndSwitchIgnoreLegacySettings(t *testing.T) {
	for _, operation := range []string{"restore", "switch"} {
		for _, snapshot := range []struct{ name, data string }{
			{"token-only profile", ""},
			{"legacy settings", `{"permissions":{"allow":[]},"model":"old-model"}`},
			{"malformed legacy settings", "not a JSON object"},
		} {
			for _, liveSettings := range []bool{false, true} {
				name := operation + "/" + snapshot.name + "/missing live settings"
				if liveSettings {
					name = operation + "/" + snapshot.name + "/existing live settings"
				}
				t.Run(name, func(t *testing.T) {
					fs, tokenPath, _, _ := agyFixtureHome(t)
					t.Setenv("CAAM_KEYCHAIN", "0")
					settingsPath := filepath.Join(filepath.Dir(tokenPath), "settings.json")
					if liveSettings {
						if err := os.WriteFile(settingsPath, []byte(agySettings), 0600); err != nil {
							t.Fatal(err)
						}
					}
					v := NewVault(t.TempDir())
					profileDir := v.ProfilePath("agy", "legacy")
					if err := os.MkdirAll(profileDir, 0700); err != nil {
						t.Fatal(err)
					}
					const targetToken = "synthetic-target-token"
					if err := os.WriteFile(filepath.Join(profileDir, "antigravity-oauth-token"), []byte(targetToken), 0600); err != nil {
						t.Fatal(err)
					}
					if snapshot.data != "" {
						if err := os.WriteFile(filepath.Join(profileDir, "settings.json"), []byte(snapshot.data), 0600); err != nil {
							t.Fatal(err)
						}
					}
					var err error
					if operation == "restore" {
						err = v.Restore(fs, "legacy")
					} else {
						_, err = v.Switch(fs, "legacy", SwitchOptions{})
					}
					if err != nil {
						t.Fatalf("%s: %v", operation, err)
					}
					if data, err := os.ReadFile(tokenPath); err != nil || string(data) != targetToken {
						t.Fatalf("%s did not activate the target token: %v", operation, err)
					}
					if liveSettings {
						if data, err := os.ReadFile(settingsPath); err != nil || string(data) != agySettings {
							t.Fatalf("%s replaced current machine settings: %v", operation, err)
						}
					} else if _, err := os.Lstat(settingsPath); !os.IsNotExist(err) {
						t.Fatalf("%s created settings from a credential profile: %v", operation, err)
					}
					if snapshot.data != "" {
						if data, err := os.ReadFile(filepath.Join(profileDir, "settings.json")); err != nil || string(data) != snapshot.data {
							t.Fatalf("legacy snapshot was modified: %v", err)
						}
					}
				})
			}
		}
	}
}

// TestAgy_BackupRequiresToken proves the token file is genuinely required: a
// backup with only the optional files present must fail.
func TestAgy_BackupRequiresToken(t *testing.T) {
	home := t.TempDir()
	gemHome := filepath.Join(home, ".gemini")
	t.Setenv("GEMINI_HOME", gemHome)
	if err := os.MkdirAll(gemHome, 0700); err != nil {
		t.Fatal(err)
	}
	// Only the optional accounts file exists; no token.
	if err := os.WriteFile(filepath.Join(gemHome, "google_accounts.json"), []byte(agyFakeAccounts), 0600); err != nil {
		t.Fatal(err)
	}

	v := NewVault(t.TempDir())
	if err := v.Backup(AntigravityAuthFiles(), "broken"); err == nil {
		t.Error("Backup() should fail without the required token file")
	}
}

// TestAgy_ActiveProfile verifies account switching detection: after backing up
// two distinct accounts, restoring one makes ActiveProfile report that profile.
func TestAgy_ActiveProfile(t *testing.T) {
	fs, tokenPath, accountsPath, _ := agyFixtureHome(t)
	v := NewVault(t.TempDir())

	// Profile "work" = the current fixture.
	if err := v.Backup(fs, "work"); err != nil {
		t.Fatalf("Backup(work) error = %v", err)
	}

	// Mutate to a different account ("personal") and back that up too.
	personalToken := `{"auth_method":"oauth","token":"SYNTHETIC-PERSONAL-TOKEN"}`
	personalAccounts := `{"active":"me@personal.example","old":[]}`
	if err := os.WriteFile(tokenPath, []byte(personalToken), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(accountsPath, []byte(personalAccounts), 0600); err != nil {
		t.Fatal(err)
	}
	if err := v.Backup(fs, "personal"); err != nil {
		t.Fatalf("Backup(personal) error = %v", err)
	}

	// Switch back to "work" and confirm detection.
	if err := v.Restore(fs, "work"); err != nil {
		t.Fatalf("Restore(work) error = %v", err)
	}
	active, err := v.ActiveProfile(fs)
	if err != nil {
		t.Fatalf("ActiveProfile() error = %v", err)
	}
	if active != "work" {
		t.Errorf("ActiveProfile() = %q, want work", active)
	}

	// Switch to "personal" and confirm.
	if err := v.Restore(fs, "personal"); err != nil {
		t.Fatalf("Restore(personal) error = %v", err)
	}
	active, _ = v.ActiveProfile(fs)
	if active != "personal" {
		t.Errorf("ActiveProfile() = %q, want personal", active)
	}
}

// TestAgy_ProfileIdentity verifies account-identification parsing from a vault
// profile (the active Google email from google_accounts.json).
func TestAgy_ProfileIdentity(t *testing.T) {
	fs, _, _, _ := agyFixtureHome(t)
	v := NewVault(t.TempDir())
	if err := v.Backup(fs, "work"); err != nil {
		t.Fatalf("Backup() error = %v", err)
	}
	if got := v.ProfileIdentity("agy", "work"); got != "work@example.com" {
		t.Errorf("ProfileIdentity() = %q, want work@example.com", got)
	}
}

func TestAgy_ProfileIdentityPrefersTokenEmail(t *testing.T) {
	v := NewVault(t.TempDir())
	token := `{"auth_method":"oauth","id_token_email":"token@example.com","token":{"access_token":"synthetic-access","refresh_token":"synthetic-refresh","expiry":"2030-01-01T00:00:00Z"}}`
	writeSwitchProfile(t, v, "agy", "renamed", map[string]string{
		"antigravity-oauth-token": token,
		"google_accounts.json":    `{"active":"accounts@example.com"}`,
	})
	if got := v.ProfileIdentity("agy", "renamed"); got != "token@example.com" {
		t.Fatalf("ProfileIdentity() = %q, want token email", got)
	}
}

func TestAgy_ProfileIdentityDoesNotBorrowSharedCache(t *testing.T) {
	v := NewVault(t.TempDir())
	token, err := json.Marshal(map[string]interface{}{
		"auth_method": "oauth",
		"token": map[string]interface{}{
			"access_token":  discoveryJWT(t, map[string]interface{}{"account_id": "agy-account"}),
			"refresh_token": "synthetic-refresh",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	writeSwitchProfile(t, v, "agy", "renamed", map[string]string{
		"antigravity-oauth-token": string(token),
		"google_accounts.json":    `{"active":" accounts@example.com "}`,
	})
	if got := v.ProfileIdentity("agy", "renamed"); got != "agy-account" {
		t.Fatalf("ProfileIdentity() = %q, want the token account id", got)
	}
}

func TestAgy_ProfileIdentityDoesNotBorrowCacheWhenTokenIsUnreadable(t *testing.T) {
	v := NewVault(t.TempDir())
	dir := v.ProfilePath("agy", "blocked")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "antigravity-oauth-token"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "google_accounts.json"), []byte(`{"active":"other@example.com"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if got := v.ProfileIdentity("agy", "blocked"); got != "" {
		t.Fatalf("ProfileIdentity() = %q, want empty when the token cannot be read", got)
	}
}

func TestAgy_KeychainBackupSwitchRestoreClear(t *testing.T) {
	items := testutil.FakeKeychain(t)
	home := filepath.Join(t.TempDir(), "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("GEMINI_HOME", "")

	tokenWork := `{"auth_method":"oauth","token":"SYNTHETIC-WORK-KEYCHAIN-TOKEN"}`
	tokenPersonal := `{"auth_method":"oauth","token":"SYNTHETIC-PERSONAL-KEYCHAIN-TOKEN"}`
	encodedWork := "go-keyring-base64:" + base64.StdEncoding.EncodeToString([]byte(tokenWork))
	testutil.FakeKeychainStore(t, items, keychain.AgyService, keychain.AgyAccount, encodedWork)

	fs := AntigravityAuthFiles()
	v := NewVault(t.TempDir())

	// Read-only detection finds the keychain login without writing a disk mirror.
	if !HasAuthFilesReadOnly(fs) {
		t.Fatal("HasAuthFilesReadOnly() = false for keychain-only agy login")
	}
	tokenPath := filepath.Join(home, ".gemini", "antigravity-cli", "antigravity-oauth-token")
	if _, err := os.Stat(tokenPath); !os.IsNotExist(err) {
		t.Fatalf("HasAuthFilesReadOnly() created an on-disk mirror: %v", err)
	}

	// Backup captures the decoded keychain credential even with no on-disk token file.
	if err := v.Backup(fs, "work"); err != nil {
		t.Fatalf("Backup(work): %v", err)
	}
	savedWork, err := os.ReadFile(v.BackupPath("agy", "work", "antigravity-oauth-token"))
	if err != nil || string(savedWork) != tokenWork {
		t.Fatalf("vault work token = %q (err=%v), want %q", savedWork, err, tokenWork)
	}

	// Simulate signing in as a second account in the keychain and backing it up.
	encodedPersonal := "go-keyring-base64:" + base64.StdEncoding.EncodeToString([]byte(tokenPersonal))
	testutil.FakeKeychainStore(t, items, keychain.AgyService, keychain.AgyAccount, encodedPersonal)
	if err := v.Backup(fs, "personal"); err != nil {
		t.Fatalf("Backup(personal): %v", err)
	}

	active, err := v.ActiveProfile(fs)
	if err != nil || active != "personal" {
		t.Fatalf("ActiveProfile() = (%q, %v), want personal", active, err)
	}

	// Switch back to work: both disk mirror and macOS keychain item must update.
	if _, err := v.Switch(fs, "work", SwitchOptions{BackupMode: "smart"}); err != nil {
		t.Fatalf("Switch(work): %v", err)
	}
	rawKC, ok := testutil.FakeKeychainRead(t, items, keychain.AgyService)
	if !ok || !strings.HasPrefix(rawKC, "go-keyring-base64:") {
		t.Fatalf("keychain item after Switch = %q (present=%v), want go-keyring-base64:", rawKC, ok)
	}
	decodedKC, err := keychain.ReadAgy()
	if err != nil || string(decodedKC) != tokenWork {
		t.Fatalf("ReadAgy() after Switch = (%q, %v), want %q", decodedKC, err, tokenWork)
	}
	active, err = v.ActiveProfile(fs)
	if err != nil || active != "work" {
		t.Fatalf("ActiveProfile() after Switch = (%q, %v), want work", active, err)
	}

	// Logout clears both the mirror and the keychain item.
	if err := ClearAuthFiles(fs); err != nil {
		t.Fatalf("ClearAuthFiles(): %v", err)
	}
	if _, ok := testutil.FakeKeychainRead(t, items, keychain.AgyService); ok {
		t.Fatal("ClearAuthFiles() left agy item in keychain")
	}
	if HasAuthFiles(fs) {
		t.Fatal("HasAuthFiles() = true after ClearAuthFiles")
	}
}

func TestAgy_KeychainRespectsGeminiHomeOverrideAndLockedKeychain(t *testing.T) {
	items := testutil.FakeKeychain(t)
	home := filepath.Join(t.TempDir(), "home")
	override := filepath.Join(t.TempDir(), "isolated-gemini")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	testutil.FakeKeychainStore(t, items, keychain.AgyService, keychain.AgyAccount,
		"go-keyring-base64:"+base64.StdEncoding.EncodeToString([]byte(agyFakeToken)))

	// Explicit GEMINI_HOME (shallow/isolated profile) must ignore the host keychain.
	t.Setenv("GEMINI_HOME", override)
	v := NewVault(t.TempDir())
	if HasAuthFilesReadOnly(AntigravityAuthFiles()) {
		t.Fatal("GEMINI_HOME override leaked host keychain login")
	}
	if err := v.Backup(AntigravityAuthFiles(), "isolated"); err == nil {
		t.Fatal("Backup with GEMINI_HOME override backed up host keychain")
	}

	// Locked keychain must fail Backup loudly instead of silently reporting no auth.
	t.Setenv("GEMINI_HOME", "")
	t.Setenv("CAAM_FAKE_KEYCHAIN_LOCKED", "1")
	err := v.Backup(AntigravityAuthFiles(), "locked")
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "keychain") {
		t.Fatalf("Backup against locked keychain = %v, want keychain error", err)
	}
}

// A file-backed native login and a different desktop login can coexist.
func TestAgyForcedFileStoragePreservesBothAccounts(t *testing.T) {
	for _, locked := range []string{"0", "1"} {
		t.Run("locked="+locked, func(t *testing.T) {
			items := testutil.FakeKeychain(t)
			t.Setenv("HOME", t.TempDir())
			t.Setenv("GEMINI_HOME", "")
			t.Setenv("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "1")
			t.Setenv("CAAM_FAKE_KEYCHAIN_LOCKED", locked)
			const desktop = `{"token":"synthetic-desktop"}`
			testutil.FakeKeychainStore(t, items, keychain.AgyService, keychain.AgyAccount, desktop)

			fs := AntigravityAuthFiles()
			path := fs.Files[0].Path
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			writeFixtureFile(t, path, agyFakeToken)
			v := NewVault(t.TempDir())
			if err := v.Backup(fs, "file-account"); err != nil {
				t.Fatal(err)
			}
			if readFixtureFile(t, v.BackupPath("agy", "file-account", agyTokenFile)) != agyFakeToken || readFixtureFile(t, path) != agyFakeToken {
				t.Fatal("backup replaced the file-backed grant with another account")
			}
			if err := ClearAuthFiles(fs); err != nil {
				t.Fatal(err)
			}
			if HasAuthFilesReadOnly(fs) {
				t.Fatal("logged-out file account fell back to the desktop account")
			}
			if err := v.Restore(fs, "file-account"); err != nil {
				t.Fatal(err)
			}
			if readFixtureFile(t, path) != agyFakeToken {
				t.Fatal("restore did not publish the saved file account")
			}
			if got, ok := testutil.FakeKeychainRead(t, items, keychain.AgyService); !ok || got != desktop {
				t.Fatal("file-backed account operations modified the desktop login")
			}
		})
	}
}

func TestAgyFilePublicationRetainsCapturedAuthorityAndSources(t *testing.T) {
	for _, change := range []string{"native login", "saved target", "storage selection"} {
		t.Run(change, func(t *testing.T) {
			testutil.FakeKeychain(t)
			t.Setenv("HOME", t.TempDir())
			t.Setenv("GEMINI_HOME", "")
			t.Setenv("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "1")
			files := AntigravityAuthFiles()
			path := files.Files[0].Path
			const target = `{"token":"synthetic-target"}`
			const replacement = `{"token":"synthetic-independent"}`
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			writeFixtureFile(t, path, agyFakeToken)
			before, err := CaptureLiveAuth(files)
			if err != nil {
				t.Fatal(err)
			}
			v := NewVault(t.TempDir())
			writeSwitchProfile(t, v, "agy", "target", map[string]string{agyTokenFile: target})
			source, err := readSwitchState(files, v.ProfilePath("agy", "target"))
			if err != nil {
				t.Fatal(err)
			}
			installed, err := switchTargetSnapshot(files, before.state, source)
			if err != nil {
				t.Fatal(err)
			}
			if change == "storage selection" {
				// The newly selected keychain is empty, so both native reads
				// would yield identical disk bytes. Authority alone must differ.
				t.Setenv("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "0")
			}
			checks := 0
			err = v.WithMutationLock(func() error {
				return v.publishSelectedSwitch(files, before, installed, func() error {
					checks++
					if checks == 3 { // after staging the first file, before rename
						switch change {
						case "native login":
							writeFixtureFile(t, path, replacement)
						case "saved target":
							writeFixtureFile(t, v.BackupPath("agy", "target", agyTokenFile), replacement)
						}
					}
					return v.checkRecoveryProfile(files, "target", source)
				})
			})
			if err == nil {
				t.Fatal("publication accepted a changed account or storage selection")
			}
			wantChecks := 3
			if change == "storage selection" {
				wantChecks = 1
			}
			if checks != wantChecks {
				t.Fatalf("publication stopped at source check %d, want %d", checks, wantChecks)
			}
			want := agyFakeToken
			if change == "native login" {
				want = replacement
			}
			if readFixtureFile(t, path) != want {
				t.Fatal("refused publication overwrote native authentication")
			}
		})
	}
}

var _ = agyFakeCreds
