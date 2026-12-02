package authfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func isolatedGeminiFixture(t *testing.T, mode string, files map[string]string) (string, *Vault) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "profiles", "gemini", "isolated")
	meta, err := json.Marshal(map[string]string{"name": "isolated", "provider": "gemini", "auth_mode": mode, "base_path": root})
	if err != nil {
		t.Fatal(err)
	}
	putIsolatedTestFile(t, filepath.Join(root, "profile.json"), string(meta))
	if err := os.MkdirAll(filepath.Join(root, "home", ".gemini"), 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range files {
		putIsolatedTestFile(t, filepath.Join(root, "home", ".gemini", name), data)
	}
	return root, NewVault(filepath.Join(t.TempDir(), "vault"))
}

func TestIsolatedGeminiVaultHandoff(t *testing.T) {
	const grant = `{"access_token":"old-access","refresh_token":"renewable","expiry_date":1600000000000}`
	const account = `{"model":"gemini-pro","mcpServers":{"db":{"password":"local-only"}}}`
	for _, tc := range []struct {
		name, registration, method, grantName string
		files                                 map[string]string
	}{
		{"pinned-oauth", "oauth", "oauth-personal", "oauth_creds.json", map[string]string{
			"settings.json": account, "oauth_creds.json": grant, ".env": "GEMINI_API_KEY=unused-key\nOTHER=local-only\nGOOGLE_CLOUD_PROJECT=selected-project # local-only\n"}},
		{"inferred-key", "", "gemini-api-key", ".env", map[string]string{
			"settings.json": account, ".env": "OTHER=local-only\nexport GEMINI_API_KEY='key#value' # local-only\n", "oauth_creds.json": "invalid-dormant-cache"}},
		{"legacy-cache", "oauth", "oauth-personal", "oauth_credentials.json", map[string]string{"oauth_credentials.json": grant}},
		{"embedded", "", "oauth-personal", "settings.json", map[string]string{"settings.json": `{"oauth":{"accessToken":"old-access","refreshToken":"renewable","expiry":"2020-09-13T12:26:40Z","other":"local-only"},"mcpServers":{"password":"local-only"}}`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, vault := isolatedGeminiFixture(t, tc.registration, tc.files)
			live := t.TempDir()
			t.Setenv("GEMINI_HOME", live)
			putIsolatedTestFile(t, filepath.Join(live, "settings.json"), `{"theme":"host-theme"}`)
			putIsolatedTestFile(t, filepath.Join(live, ".env"), "LOCAL=host-local\nGEMINI_API_KEY=old-host-key\n")
			if err := vault.BackupIsolatedGemini(root, "work"); err != nil {
				t.Fatal(err)
			}
			// The operation must leave the source and native host as they were.
			for name, original := range tc.files {
				got, err := os.ReadFile(filepath.Join(root, "home", ".gemini", name))
				if err != nil || string(got) != original {
					t.Fatalf("source %s changed: %v", name, err)
				}
			}
			if got, _ := os.ReadFile(filepath.Join(live, ".env")); string(got) != "LOCAL=host-local\nGEMINI_API_KEY=old-host-key\n" {
				t.Fatal("capture touched host dotenv")
			}
			if err := vault.BackupIsolatedGemini(root, "work"); !errors.Is(err, os.ErrExist) {
				t.Fatalf("existing name overwritten: %v", err)
			}
			entries, err := os.ReadDir(vault.ProfilePath("gemini", "work"))
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				data, err := os.ReadFile(vault.BackupPath("gemini", "work", entry.Name()))
				if err != nil {
					t.Fatal(err)
				}
				if bytes.Contains(data, []byte("local-only")) || bytes.Contains(data, []byte("unused-key")) || bytes.Contains(data, []byte("invalid-dormant-cache")) {
					t.Fatalf("unselected data captured in %s", entry.Name())
				}
			}
			meta, err := os.ReadFile(vault.BackupPath("gemini", "work", "meta.json"))
			var provenance struct {
				Paths []string `json:"original_paths"`
			}
			if err != nil || json.Unmarshal(meta, &provenance) != nil {
				t.Fatalf("bad metadata: %v", err)
			}
			found := false
			for _, path := range provenance.Paths {
				found = found || path == filepath.Join(root, "home", ".gemini", tc.grantName)
			}
			if !found {
				t.Fatal("selected source missing from metadata")
			}
			if err := vault.Restore(GeminiAuthFiles(), "work"); err != nil {
				t.Fatal(err)
			}
			settings, err := os.ReadFile(filepath.Join(live, "settings.json"))
			if err != nil {
				t.Fatal(err)
			}
			method, err := GeminiSelectedAuthType(settings)
			if err != nil || method != tc.method || !strings.Contains(string(settings), "host-theme") {
				t.Fatalf("incorrect restored settings: method %q, error %v", method, err)
			}
			env, err := os.ReadFile(filepath.Join(live, ".env"))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(env), "LOCAL=host-local") || strings.Contains(string(env), "old-host-key") {
				t.Fatal("restored dotenv did not reconcile local and selected values")
			}
			nativeGrant, grantErr := os.ReadFile(filepath.Join(live, "oauth_creds.json"))
			if tc.method == "gemini-api-key" {
				if key, err := GeminiSelectedAPIKey(env); err != nil || key != "key#value" || !os.IsNotExist(grantErr) {
					t.Fatalf("selected key handoff failed: %v / %v", err, grantErr)
				}
			} else {
				var creds struct {
					Access  string `json:"access_token"`
					Refresh string `json:"refresh_token"`
					Expiry  int64  `json:"expiry_date"`
				}
				if grantErr != nil || json.Unmarshal(nativeGrant, &creds) != nil || creds.Access != "old-access" || creds.Refresh != "renewable" || creds.Expiry != 1600000000000 {
					t.Fatal("restored OAuth data unavailable in native format")
				}
				if tc.name == "pinned-oauth" && !strings.Contains(string(env), "GOOGLE_CLOUD_PROJECT=selected-project") {
					t.Fatal("missing account project")
				}
			}
		})
	}
}

func TestIsolatedGeminiVaultRefusesAmbiguousAndExternalSources(t *testing.T) {
	const grant = `{"access_token":"one"}`
	for _, tc := range []struct {
		name, mode string
		files      map[string]string
		cause      error
	}{
		{"registered-vertex", "vertex-adc", map[string]string{"oauth_creds.json": grant}, ErrGeminiExternalADC},
		{"implicit-vertex", "", map[string]string{"oauth_creds.json": grant, ".env": "GOOGLE_APPLICATION_CREDENTIALS=/external\n"}, ErrGeminiExternalADC},
		{"explicit-vertex", "", map[string]string{"settings.json": `{"selectedAuthType":"vertex-ai"}`}, ErrGeminiExternalADC},
		{"conflict", "oauth", map[string]string{"settings.json": `{"selectedAuthType":"gemini-api-key"}`, "oauth_creds.json": grant}, ErrInvalidCredentials},
		{"enforced", "oauth", map[string]string{"settings.json": `{"security":{"auth":{"enforcedType":"gemini-api-key"}}}`, "oauth_creds.json": grant}, ErrInvalidCredentials},
		{"external", "oauth", map[string]string{"settings.json": `{"security":{"auth":{"useExternal":true}}}`, "oauth_creds.json": grant}, ErrNoCredentials},
		{"wrong-key", "api-key", map[string]string{".env": "GEMINI_API_KEY=one\nGOOGLE_API_KEY=other\n"}, ErrInvalidCredentials},
		{"ambient-key", "api-key", nil, ErrInvalidCredentials},
		{"competing-grant", "oauth", map[string]string{"settings.json": `{"oauth":{"access_token":"two"}}`, "oauth_creds.json": grant}, ErrInvalidCredentials},
		{"malformed-authoritative", "oauth", map[string]string{"oauth_creds.json": "{", "oauth_credentials.json": grant}, ErrInvalidCredentials},
		{"expired-irrenewable", "oauth", map[string]string{"oauth_creds.json": `{"access_token":"one","expiry_date":1600000000000}`}, ErrInvalidCredentials},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GEMINI_API_KEY", "ambient-only")
			root, vault := isolatedGeminiFixture(t, tc.mode, tc.files)
			if err := vault.BackupIsolatedGemini(root, "work"); !errors.Is(err, tc.cause) {
				t.Fatalf("expected %v, got %v", tc.cause, err)
			}
			if _, err := os.Lstat(vault.ProfilePath("gemini", "work")); !os.IsNotExist(err) {
				t.Fatal("published a refused snapshot")
			}
		})
	}
}

func TestIsolatedGeminiVaultRechecksSelectedSource(t *testing.T) {
	for _, changed := range []string{"oauth_creds.json", "oauth_credentials.json", "settings.json", ".env"} {
		t.Run(changed, func(t *testing.T) {
			root, vault := isolatedGeminiFixture(t, "oauth", map[string]string{"oauth_credentials.json": `{"access_token":"selected"}`})
			err := vault.backupIsolated("gemini", root, "work", func(staged *Vault, files AuthFileSet, name string) error {
				if err := staged.BackupWithOptions(files, name, BackupOptions{}); err != nil {
					t.Fatal(err)
				}
				putIsolatedTestFile(t, filepath.Join(root, "home", ".gemini", changed), "replaced")
				return nil
			})
			if err == nil {
				t.Fatal("published after source changed")
			}
			if _, err := os.Lstat(vault.ProfilePath("gemini", "work")); !os.IsNotExist(err) {
				t.Fatal("leaked staged profile")
			}
		})
	}
}
