package agy

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/keychain"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/testutil"
)

// NOTE: All fixtures here are SYNTHETIC. No test reads, writes, or copies the
// real ~/.gemini credentials. The synthetic token bytes below are not real
// tokens and never contain anything sensitive.

const (
	fakeTokenJSON = `{"auth_method":"oauth","token":"SYNTHETIC-NOT-A-REAL-TOKEN"}`
	fakeAccounts  = `{"active":"tester@example.com","old":["prev@example.com"]}`
	fakeCreds     = `{"access_token":"synthetic-access","refresh_token":"synthetic-refresh"}`
	fakeSettings  = `{"permissions":{"allow":["Bash(ls:*)"]},"enableTelemetry":false,"model":"Gemini 3.1 Pro (High)"}`
)

// =============================================================================
// Provider Identity
// =============================================================================

func TestNew(t *testing.T) {
	if New() == nil {
		t.Fatal("New() returned nil")
	}
}

func TestProviderID(t *testing.T) {
	if got := New().ID(); got != "agy" {
		t.Errorf("ID() = %q, want %q", got, "agy")
	}
}

func TestProviderDisplayName(t *testing.T) {
	if got := New().DisplayName(); got == "" {
		t.Error("DisplayName() should not be empty")
	}
}

func TestProviderDefaultBin(t *testing.T) {
	if got := New().DefaultBin(); got != "agy" {
		t.Errorf("DefaultBin() = %q, want %q", got, "agy")
	}
}

func TestSupportedAuthModes(t *testing.T) {
	modes := New().SupportedAuthModes()
	if len(modes) != 1 || modes[0] != provider.AuthModeOAuth {
		t.Errorf("SupportedAuthModes() = %v, want [oauth]", modes)
	}
}

// =============================================================================
// AuthFiles
// =============================================================================

func TestAuthFiles(t *testing.T) {
	t.Run("token file is first and required", func(t *testing.T) {
		files := New().AuthFiles()
		if len(files) == 0 {
			t.Fatal("AuthFiles() returned no specs")
		}
		first := files[0]
		if filepath.Base(first.Path) != "antigravity-oauth-token" {
			t.Errorf("AuthFiles()[0] base = %q, want antigravity-oauth-token", filepath.Base(first.Path))
		}
		if !first.Required {
			t.Error("token file should be Required")
		}
	})

	t.Run("token lives under antigravity-cli", func(t *testing.T) {
		files := New().AuthFiles()
		want := filepath.Join("antigravity-cli", "antigravity-oauth-token")
		if filepath.Join(filepath.Base(filepath.Dir(files[0].Path)), filepath.Base(files[0].Path)) != want {
			t.Errorf("token path = %q, should end with %q", files[0].Path, want)
		}
	})

	t.Run("all basenames are unique (no vault collisions)", func(t *testing.T) {
		files := New().AuthFiles()
		seen := map[string]bool{}
		for _, f := range files {
			b := filepath.Base(f.Path)
			if seen[b] {
				t.Errorf("duplicate basename %q would collide in vault", b)
			}
			seen[b] = true
		}
	})

	t.Run("optional files are not required", func(t *testing.T) {
		files := New().AuthFiles()
		for _, f := range files[1:] {
			if f.Required {
				t.Errorf("file %q should be optional", filepath.Base(f.Path))
			}
		}
	})

	t.Run("configuration is excluded from credentials", func(t *testing.T) {
		want := map[string]bool{
			"antigravity-oauth-token": true,
			"google_accounts.json":    true,
			"oauth_creds.json":        true,
		}
		files := New().AuthFiles()
		if len(files) != len(want) {
			t.Fatalf("AuthFiles() returned %d files, want %d credential artifacts", len(files), len(want))
		}
		for _, file := range files {
			if !want[filepath.Base(file.Path)] {
				t.Errorf("non-credential file in AuthFiles(): %q", file.Path)
			}
		}
	})

	t.Run("respects GEMINI_HOME", func(t *testing.T) {
		t.Setenv("GEMINI_HOME", "/custom/gemini")
		files := New().AuthFiles()
		want := filepath.Join("/custom/gemini", "antigravity-cli", "antigravity-oauth-token")
		if files[0].Path != want {
			t.Errorf("AuthFiles()[0].Path = %q, want %q", files[0].Path, want)
		}
	})
}

// =============================================================================
// PrepareProfile / Env / ValidateProfile
// =============================================================================

func TestPrepareProfile(t *testing.T) {
	prof := &profile.Profile{Name: "test", Provider: "agy", BasePath: t.TempDir()}
	p := New()
	if err := p.PrepareProfile(context.Background(), prof); err != nil {
		t.Fatalf("PrepareProfile() error = %v", err)
	}
	dir := filepath.Join(prof.HomePath(), ".gemini", "antigravity-cli")
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		t.Fatalf("antigravity-cli dir not created: %v", err)
	}
	// idempotent
	if err := p.PrepareProfile(context.Background(), prof); err != nil {
		t.Errorf("second PrepareProfile() error = %v", err)
	}
}

func TestEnv(t *testing.T) {
	prof := &profile.Profile{Name: "test", Provider: "agy", BasePath: t.TempDir()}
	env, err := New().Env(context.Background(), prof)
	if err != nil {
		t.Fatalf("Env() error = %v", err)
	}
	if env["HOME"] != prof.HomePath() {
		t.Errorf("HOME = %q, want %q", env["HOME"], prof.HomePath())
	}
	if env["GEMINI_HOME"] != filepath.Join(prof.HomePath(), ".gemini") {
		t.Errorf("GEMINI_HOME = %q, want profile Gemini directory", env["GEMINI_HOME"])
	}
	if len(env) != 2 {
		t.Errorf("Env() returned %d vars, want 2", len(env))
	}
}

func TestValidateProfile(t *testing.T) {
	t.Run("valid when prepared", func(t *testing.T) {
		prof := &profile.Profile{Name: "test", Provider: "agy", BasePath: t.TempDir()}
		p := New()
		p.PrepareProfile(context.Background(), prof)
		if err := p.ValidateProfile(context.Background(), prof); err != nil {
			t.Errorf("ValidateProfile() error = %v", err)
		}
	})
	t.Run("invalid when home missing", func(t *testing.T) {
		prof := &profile.Profile{Name: "test", Provider: "agy", BasePath: t.TempDir()}
		if err := New().ValidateProfile(context.Background(), prof); err == nil {
			t.Error("ValidateProfile() should error when home missing")
		}
	})
}

// =============================================================================
// Status (auth-state detection)
// =============================================================================

func writeProfileToken(t *testing.T, prof *profile.Profile, content string) string {
	t.Helper()
	dir := filepath.Join(prof.HomePath(), ".gemini", "antigravity-cli")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "antigravity-oauth-token")
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeProfileAccounts(t *testing.T, prof *profile.Profile, content string) {
	t.Helper()
	dir := filepath.Join(prof.HomePath(), ".gemini")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "google_accounts.json"), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestStatus(t *testing.T) {
	t.Run("logged in when token present", func(t *testing.T) {
		prof := &profile.Profile{Name: "test", Provider: "agy", BasePath: t.TempDir()}
		p := New()
		p.PrepareProfile(context.Background(), prof)
		writeProfileToken(t, prof, fakeTokenJSON)

		status, err := p.Status(context.Background(), prof)
		if err != nil {
			t.Fatalf("Status() error = %v", err)
		}
		if !status.LoggedIn {
			t.Error("LoggedIn should be true when token present")
		}
	})

	t.Run("not logged in when token missing", func(t *testing.T) {
		prof := &profile.Profile{Name: "test", Provider: "agy", BasePath: t.TempDir()}
		p := New()
		p.PrepareProfile(context.Background(), prof)

		status, _ := p.Status(context.Background(), prof)
		if status.LoggedIn {
			t.Error("LoggedIn should be false when token missing")
		}
	})

	t.Run("reports active account email", func(t *testing.T) {
		prof := &profile.Profile{Name: "test", Provider: "agy", BasePath: t.TempDir()}
		p := New()
		p.PrepareProfile(context.Background(), prof)
		writeProfileToken(t, prof, fakeTokenJSON)
		writeProfileAccounts(t, prof, fakeAccounts)

		status, _ := p.Status(context.Background(), prof)
		if status.AccountID != "tester@example.com" {
			t.Errorf("AccountID = %q, want tester@example.com", status.AccountID)
		}
	})

	t.Run("token email outranks the shared account cache", func(t *testing.T) {
		prof := &profile.Profile{Name: "test", Provider: "agy", BasePath: t.TempDir()}
		p := New()
		p.PrepareProfile(context.Background(), prof)
		writeProfileToken(t, prof, `{"id_token_email":" token@example.com ","token":{"access_token":"synthetic-access","refresh_token":"synthetic-refresh","expiry":"2030-01-01T00:00:00Z"}}`)
		writeProfileAccounts(t, prof, fakeAccounts)

		status, err := p.Status(context.Background(), prof)
		if err != nil {
			t.Fatalf("Status() error = %v", err)
		}
		if !status.LoggedIn || status.AccountID != "token@example.com" {
			t.Fatalf("status = %+v, want the token email", status)
		}
	})

	t.Run("token account id outranks the shared account cache", func(t *testing.T) {
		prof := &profile.Profile{Name: "test", Provider: "agy", BasePath: t.TempDir()}
		p := New()
		p.PrepareProfile(context.Background(), prof)
		claims, err := json.Marshal(map[string]interface{}{"account_id": "agy-account"})
		if err != nil {
			t.Fatal(err)
		}
		token := "e30." + base64.RawURLEncoding.EncodeToString(claims) + ".synthetic-signature"
		writeProfileToken(t, prof, fmt.Sprintf(`{"auth_method":"oauth","token":{"access_token":%q,"refresh_token":"synthetic-refresh"}}`, token))
		writeProfileAccounts(t, prof, fakeAccounts)

		status, err := p.Status(context.Background(), prof)
		if err != nil {
			t.Fatalf("Status() error = %v", err)
		}
		if !status.LoggedIn || status.AccountID != "agy-account" {
			t.Fatalf("status = %+v, want the token account id", status)
		}
	})

	t.Run("reports lock file status", func(t *testing.T) {
		prof := &profile.Profile{Name: "test", Provider: "agy", BasePath: t.TempDir()}
		p := New()
		p.PrepareProfile(context.Background(), prof)

		status, _ := p.Status(context.Background(), prof)
		if status.HasLockFile {
			t.Error("HasLockFile should be false initially")
		}
		prof.Lock()
		defer prof.Unlock()
		status, _ = p.Status(context.Background(), prof)
		if !status.HasLockFile {
			t.Error("HasLockFile should be true when locked")
		}
	})
}

// =============================================================================
// ValidateToken
// =============================================================================

func TestValidateToken(t *testing.T) {
	t.Run("valid when token present and non-empty", func(t *testing.T) {
		prof := &profile.Profile{Name: "test", Provider: "agy", BasePath: t.TempDir()}
		p := New()
		p.PrepareProfile(context.Background(), prof)
		writeProfileToken(t, prof, fakeTokenJSON)

		res, err := p.ValidateToken(context.Background(), prof, true)
		if err != nil {
			t.Fatalf("ValidateToken() error = %v", err)
		}
		if !res.Valid {
			t.Errorf("ValidateToken() should be valid, got error %q", res.Error)
		}
		if res.Method != "passive" {
			t.Errorf("Method = %q, want passive", res.Method)
		}
		if active, err := p.ValidateToken(context.Background(), prof, false); err == nil || active != nil {
			t.Fatalf("active check = %+v, %v; want unsupported", active, err)
		}
	})

	t.Run("invalid when token empty", func(t *testing.T) {
		prof := &profile.Profile{Name: "test", Provider: "agy", BasePath: t.TempDir()}
		p := New()
		p.PrepareProfile(context.Background(), prof)
		writeProfileToken(t, prof, "")

		res, _ := p.ValidateToken(context.Background(), prof, true)
		if res.Valid {
			t.Error("ValidateToken() should be invalid for empty token")
		}
	})

	t.Run("invalid when token missing", func(t *testing.T) {
		prof := &profile.Profile{Name: "test", Provider: "agy", BasePath: t.TempDir()}
		p := New()
		p.PrepareProfile(context.Background(), prof)

		res, _ := p.ValidateToken(context.Background(), prof, true)
		if res.Valid {
			t.Error("ValidateToken() should be invalid when token missing")
		}
	})
}

// =============================================================================
// Logout
// =============================================================================

func TestLogout(t *testing.T) {
	prof := &profile.Profile{Name: "test", Provider: "agy", BasePath: t.TempDir()}
	p := New()
	if err := p.PrepareProfile(context.Background(), prof); err != nil {
		t.Fatal(err)
	}
	tokenPath := writeProfileToken(t, prof, fakeTokenJSON)
	writeProfileAccounts(t, prof, fakeAccounts)
	geminiDir := filepath.Join(prof.HomePath(), ".gemini")
	credsPath := filepath.Join(geminiDir, "oauth_creds.json")
	if err := os.WriteFile(credsPath, []byte(fakeCreds), 0600); err != nil {
		t.Fatal(err)
	}
	settingsPath := filepath.Join(geminiDir, "antigravity-cli", "settings.json")
	if err := os.WriteFile(settingsPath, []byte(fakeSettings), 0600); err != nil {
		t.Fatal(err)
	}

	if err := p.Logout(context.Background(), prof); err != nil {
		t.Fatalf("Logout() error = %v", err)
	}
	for _, path := range []string{tokenPath, filepath.Join(geminiDir, "google_accounts.json"), credsPath} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("credential %s should be removed after Logout: %v", filepath.Base(path), err)
		}
	}

	// Idempotent: logout on already-clean profile is fine.
	if err := p.Logout(context.Background(), prof); err != nil {
		t.Errorf("second Logout() error = %v", err)
	}
	if settings, err := os.ReadFile(settingsPath); err != nil || string(settings) != fakeSettings {
		t.Errorf("Logout changed machine settings: %q, error = %v", settings, err)
	}
}

// =============================================================================
// DetectExistingAuth (account-identification parsing)
// =============================================================================

func TestDetectExistingAuth(t *testing.T) {
	setup := func(t *testing.T) string {
		home := t.TempDir()
		// Point GEMINI_HOME at an isolated dir so we NEVER touch real creds.
		gemHome := filepath.Join(home, ".gemini")
		t.Setenv("GEMINI_HOME", gemHome)
		if err := os.MkdirAll(filepath.Join(gemHome, "antigravity-cli"), 0700); err != nil {
			t.Fatal(err)
		}
		return gemHome
	}

	t.Run("detects token as primary", func(t *testing.T) {
		gemHome := setup(t)
		tokPath := filepath.Join(gemHome, "antigravity-cli", "antigravity-oauth-token")
		if err := os.WriteFile(tokPath, []byte(fakeTokenJSON), 0600); err != nil {
			t.Fatal(err)
		}

		det, err := New().DetectExistingAuth()
		if err != nil {
			t.Fatalf("DetectExistingAuth() error = %v", err)
		}
		if !det.Found {
			t.Fatal("should have found auth")
		}
		if det.Primary == nil || det.Primary.Path != tokPath {
			t.Errorf("Primary = %v, want token path %q", det.Primary, tokPath)
		}
	})

	t.Run("parses active account from google_accounts.json", func(t *testing.T) {
		gemHome := setup(t)
		acctPath := filepath.Join(gemHome, "google_accounts.json")
		if err := os.WriteFile(acctPath, []byte(fakeAccounts), 0600); err != nil {
			t.Fatal(err)
		}

		det, err := New().DetectExistingAuth()
		if err != nil {
			t.Fatalf("DetectExistingAuth() error = %v", err)
		}
		found := false
		for _, loc := range det.Locations {
			if filepath.Base(loc.Path) == "google_accounts.json" {
				found = true
				if !loc.Exists || !loc.IsValid {
					t.Errorf("google_accounts.json should be valid, err=%q", loc.ValidationError)
				}
			}
		}
		if !found {
			t.Error("google_accounts.json location not reported")
		}
	})

	t.Run("rejects accounts file with no active account", func(t *testing.T) {
		gemHome := setup(t)
		acctPath := filepath.Join(gemHome, "google_accounts.json")
		if err := os.WriteFile(acctPath, []byte(`{"old":[]}`), 0600); err != nil {
			t.Fatal(err)
		}
		det, _ := New().DetectExistingAuth()
		for _, loc := range det.Locations {
			if filepath.Base(loc.Path) == "google_accounts.json" && loc.IsValid {
				t.Error("accounts file without active account should be invalid")
			}
		}
	})

	t.Run("not found when nothing present", func(t *testing.T) {
		setup(t)
		det, err := New().DetectExistingAuth()
		if err != nil {
			t.Fatalf("DetectExistingAuth() error = %v", err)
		}
		if det.Found {
			t.Error("should not find auth in empty home")
		}
	})

	t.Run("settings alone are not authentication", func(t *testing.T) {
		gemHome := setup(t)
		if err := os.WriteFile(filepath.Join(gemHome, "antigravity-cli", "settings.json"), []byte(fakeSettings), 0600); err != nil {
			t.Fatal(err)
		}
		det, err := New().DetectExistingAuth()
		if err != nil {
			t.Fatal(err)
		}
		if det.Found || det.Primary != nil {
			t.Fatal("machine settings must not be detected as authentication")
		}
		for _, loc := range det.Locations {
			if filepath.Base(loc.Path) == "settings.json" {
				t.Error("machine settings must not be offered as an auth import source")
			}
		}
	})
}

func TestActiveAccountEmail(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "google_accounts.json")
	if err := os.WriteFile(path, []byte(fakeAccounts), 0600); err != nil {
		t.Fatal(err)
	}
	if got := activeAccountEmail(path); got != "tester@example.com" {
		t.Errorf("activeAccountEmail() = %q, want tester@example.com", got)
	}
	if got := activeAccountEmail(filepath.Join(dir, "missing.json")); got != "" {
		t.Errorf("activeAccountEmail(missing) = %q, want empty", got)
	}
}

func TestOnlyNativeTokenCanEstablishAgyLogin(t *testing.T) {
	ctx := context.Background()
	p := New()
	for _, bad := range []string{"", "null", "{}", "[]", `{"token":null}`, `{"token":{}}`, `{"token":`} {
		t.Run("token="+bad, func(t *testing.T) {
			prof := &profile.Profile{Name: "test", Provider: "agy", BasePath: t.TempDir()}
			t.Setenv("GEMINI_HOME", filepath.Join(prof.HomePath(), ".gemini"))
			writeProfileAccounts(t, prof, fakeAccounts)
			if err := os.WriteFile(OAuthCredsPath(), []byte(fakeCreds), 0600); err != nil {
				t.Fatal(err)
			}
			if bad != "" {
				writeProfileToken(t, prof, bad)
			}
			det, err := p.DetectExistingAuth()
			if err != nil || det.Found || det.Primary != nil {
				t.Fatalf("detected login = %+v, %v", det, err)
			}
			status, err := p.Status(ctx, prof)
			if err != nil || status.LoggedIn || status.AccountID != "" {
				t.Fatalf("status = %+v, %v", status, err)
			}
			valid, err := p.ValidateToken(ctx, prof, true)
			if err != nil || valid.Valid || valid.Method != "passive" {
				t.Fatalf("validation = %+v, %v", valid, err)
			}
			dst := &profile.Profile{Name: "saved", Provider: "agy", BasePath: t.TempDir()}
			writeProfileToken(t, dst, fakeTokenJSON)
			if _, err := p.ImportAuth(ctx, TokenPath(), dst); err == nil {
				t.Fatal("missing/malformed source replaced a working login")
			}
			original, err := os.ReadFile(filepath.Join(dst.HomePath(), ".gemini", "antigravity-cli", tokenFilename))
			if err != nil || string(original) != fakeTokenJSON {
				t.Fatal("failed import changed existing credential")
			}
		})
	}
}

func TestAgyKeychainAuthorityAndExplicitHome(t *testing.T) {
	ctx := context.Background()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("GEMINI_HOME", "")
	items := testutil.FakeKeychain(t)
	save := func(value string) {
		testutil.FakeKeychainStore(t, items, keychain.AgyService, keychain.AgyAccount, string(keychain.EncodeGoKeyringSecret([]byte(value))))
	}
	save(fakeTokenJSON)
	p := New()
	det, err := p.DetectExistingAuth()
	if err != nil || !det.Found || det.Primary.Path != KeychainSource {
		t.Fatalf("keychain detection = %+v, %v", det, err)
	}
	prof := &profile.Profile{Name: "test", Provider: "agy", BasePath: t.TempDir()}
	files, err := p.ImportAuth(ctx, det.Primary.Path, prof)
	if err != nil || len(files) != 1 {
		t.Fatalf("import = %v, %v", files, err)
	}
	data, err := os.ReadFile(files[0])
	if err != nil || string(data) != fakeTokenJSON {
		t.Fatal("imported keychain bytes differ")
	}
	if _, err := os.Stat(TokenPath()); !os.IsNotExist(err) {
		t.Fatal("reading native keychain created a disk mirror")
	}

	if err := os.MkdirAll(filepath.Dir(TokenPath()), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(TokenPath(), []byte("synthetic-stale-mirror"), 0600); err != nil {
		t.Fatal(err)
	}
	save(`{"token":null}`)
	det, err = p.DetectExistingAuth()
	if err == nil || det.Found || det.Primary != nil {
		t.Fatal("malformed keychain credential fell through to stale mirror")
	}
	t.Setenv("CAAM_FAKE_KEYCHAIN_LOCKED", "1")
	det, err = p.DetectExistingAuth()
	if !errors.Is(err, keychain.ErrDenied) || det.Found || det.Primary != nil {
		t.Fatalf("denied keychain detection = %+v, %v", det, err)
	}
	if _, err := p.ImportAuth(ctx, TokenPath(), prof); !errors.Is(err, keychain.ErrDenied) {
		t.Fatalf("canonical import used stale mirror after keychain denial: %v", err)
	}
	t.Run("forced file storage", func(t *testing.T) {
		t.Setenv("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "YES")
		detected, err := p.DetectExistingAuth()
		if err != nil || !detected.Found || detected.Primary.Path != TokenPath() {
			t.Fatalf("file-backed detection failed: %v", err)
		}
		files, err := p.ImportAuth(ctx, detected.Primary.Path, prof)
		if err != nil || len(files) != 1 {
			t.Fatalf("file-backed import failed: %v", err)
		}
		if data, err := os.ReadFile(files[0]); err != nil || string(data) != "synthetic-stale-mirror" {
			t.Fatal("import did not preserve the selected file")
		}
		if _, err := p.ImportAuth(ctx, KeychainSource, prof); !errors.Is(err, keychain.ErrNoKeychain) {
			t.Fatalf("import with a keychain source bypassed forced file storage: %v", err)
		}
	})
	t.Setenv("GEMINI_HOME", filepath.Dir(filepath.Dir(TokenPath())))
	det, err = p.DetectExistingAuth()
	if err != nil || !det.Found || det.Primary.Path != TokenPath() {
		t.Fatalf("explicit file authority = %+v, %v", det, err)
	}
	if _, err := p.ImportAuth(ctx, KeychainSource, prof); !errors.Is(err, keychain.ErrNoKeychain) {
		t.Fatalf("explicit GEMINI_HOME permitted keychain import: %v", err)
	}
}

// =============================================================================
// ImportAuth (round-trip: import preserves bytes exactly)
// =============================================================================

func TestImportedAgyProfileCanSnapshotToVault(t *testing.T) {
	store := profile.NewStore(filepath.Join(t.TempDir(), "profiles"))
	source := filepath.Join(t.TempDir(), "antigravity-oauth-token")
	if err := os.WriteFile(source, []byte(fakeTokenJSON), 0600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	p := New()
	imported, err := store.Import(ctx, "agy", "imported", "oauth", false, func(prof *profile.Profile) error {
		if err := p.PrepareProfile(ctx, prof); err != nil {
			return err
		}
		_, err := p.ImportAuth(ctx, source, prof)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	registered := imported.Profile
	vault := authfile.NewVault(filepath.Join(t.TempDir(), "vault"))
	if err := store.BackupToVault(vault, "agy", registered.Name, "saved"); err != nil {
		t.Fatalf("imported Antigravity account could not enter vault: %v", err)
	}
	for _, path := range []string{source, filepath.Join(registered.HomePath(), ".gemini", "antigravity-cli", "antigravity-oauth-token"), vault.BackupPath("agy", "saved", "antigravity-oauth-token")} {
		if got, err := os.ReadFile(path); err != nil || string(got) != fakeTokenJSON {
			t.Fatalf("import-to-vault changed the selected grant: %v", err)
		}
	}
	if _, err := os.Lstat(registered.LockPath()); !os.IsNotExist(err) {
		t.Fatalf("snapshot left its isolated source locked: %v", err)
	}
}

func TestImportAuth(t *testing.T) {
	hashBytes := func(b []byte) string {
		h := sha256.Sum256(b)
		return hex.EncodeToString(h[:])
	}

	t.Run("imports token to antigravity-cli dir, byte-identical", func(t *testing.T) {
		prof := &profile.Profile{Name: "test", Provider: "agy", BasePath: t.TempDir()}
		p := New()
		p.PrepareProfile(context.Background(), prof)

		srcDir := filepath.Join(t.TempDir(), ".gemini", "antigravity-cli")
		os.MkdirAll(srcDir, 0700)
		srcPath := filepath.Join(srcDir, "antigravity-oauth-token")
		if err := os.WriteFile(srcPath, []byte(fakeTokenJSON), 0600); err != nil {
			t.Fatal(err)
		}

		copied, err := p.ImportAuth(context.Background(), srcPath, prof)
		if err != nil {
			t.Fatalf("ImportAuth() error = %v", err)
		}
		want := filepath.Join(prof.HomePath(), ".gemini", "antigravity-cli", "antigravity-oauth-token")
		if copied[0] != want {
			t.Errorf("copied to %q, want %q", copied[0], want)
		}
		got, _ := os.ReadFile(want)
		if hashBytes(got) != hashBytes([]byte(fakeTokenJSON)) {
			t.Error("imported token is not byte-identical")
		}
		// permissions enforced to 0600
		info, _ := os.Stat(want)
		if info.Mode().Perm() != 0600 {
			t.Errorf("imported token perms = %o, want 0600", info.Mode().Perm())
		}
	})

	for _, tc := range []struct {
		name string
		data string
	}{
		{"google_accounts.json", fakeAccounts},
		{"oauth_creds.json", fakeCreds},
	} {
		t.Run("imports "+tc.name+" to .gemini dir", func(t *testing.T) {
			prof := &profile.Profile{Name: "test", Provider: "agy", BasePath: t.TempDir()}
			p := New()
			if err := p.PrepareProfile(context.Background(), prof); err != nil {
				t.Fatal(err)
			}

			srcPath := filepath.Join(t.TempDir(), tc.name)
			if err := os.WriteFile(srcPath, []byte(tc.data), 0600); err != nil {
				t.Fatal(err)
			}

			copied, err := p.ImportAuth(context.Background(), srcPath, prof)
			if err != nil {
				t.Fatalf("ImportAuth() error = %v", err)
			}
			want := filepath.Join(prof.HomePath(), ".gemini", tc.name)
			if len(copied) != 1 || copied[0] != want {
				t.Errorf("copied files = %v, want [%s]", copied, want)
			}
			if got, err := os.ReadFile(want); err != nil || string(got) != tc.data {
				t.Errorf("imported credential differs from source: %q, error = %v", got, err)
			}
		})
	}

	for _, rel := range []string{"settings.json", "antigravity-cli/settings.json", "config.json"} {
		t.Run("rejects configuration "+rel, func(t *testing.T) {
			prof := &profile.Profile{Name: "test", Provider: "agy", BasePath: t.TempDir()}
			p := New()
			if err := p.PrepareProfile(context.Background(), prof); err != nil {
				t.Fatal(err)
			}
			source := filepath.Join(t.TempDir(), filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(source), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(source, []byte(`{"model":"old-model"}`), 0600); err != nil {
				t.Fatal(err)
			}
			destination := filepath.Join(prof.HomePath(), ".gemini", filepath.FromSlash(rel))
			if err := os.WriteFile(destination, []byte(fakeSettings), 0600); err != nil {
				t.Fatal(err)
			}

			copied, err := p.ImportAuth(context.Background(), source, prof)
			if err == nil || len(copied) != 0 {
				t.Fatalf("ImportAuth accepted configuration: files = %v, error = %v", copied, err)
			}
			if got, err := os.ReadFile(destination); err != nil || string(got) != fakeSettings {
				t.Errorf("ImportAuth changed machine settings: %q, error = %v", got, err)
			}
			if got, err := os.ReadFile(source); err != nil || string(got) != `{"model":"old-model"}` {
				t.Errorf("ImportAuth changed the rejected source: %q, error = %v", got, err)
			}
		})
	}
}

// =============================================================================
// Path helpers honor GEMINI_HOME
// =============================================================================

func TestPathHelpers(t *testing.T) {
	t.Setenv("GEMINI_HOME", "/x/.gemini")
	if got := TokenPath(); got != "/x/.gemini/antigravity-cli/antigravity-oauth-token" {
		t.Errorf("TokenPath() = %q", got)
	}
	if got := AccountsPath(); got != "/x/.gemini/google_accounts.json" {
		t.Errorf("AccountsPath() = %q", got)
	}
	if got := OAuthCredsPath(); got != "/x/.gemini/oauth_creds.json" {
		t.Errorf("OAuthCredsPath() = %q", got)
	}
	if got := SettingsPath(); got != "/x/.gemini/antigravity-cli/settings.json" {
		t.Errorf("SettingsPath() = %q", got)
	}
}

// =============================================================================
// Interface compliance
// =============================================================================

func TestProviderInterface(t *testing.T) {
	var _ provider.Provider = (*Provider)(nil)
}
