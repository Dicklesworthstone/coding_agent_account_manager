package authfile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
)

func isolatedClaudeFixture(t *testing.T) (string, *Vault, map[string]string) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "profiles", "claude", "new-account")
	metadata, err := json.Marshal(map[string]string{"name": "new-account", "provider": "claude", "base_path": root, "auth_mode": "oauth"})
	if err != nil {
		t.Fatal(err)
	}
	putIsolatedTestFile(t, filepath.Join(root, "profile.json"), string(metadata))
	files := map[string]string{
		".credentials.json": `{"claudeAiOauth":{"accessToken":"isolated-access","refreshToken":"isolated-refresh","expiresAt":1600000000000,"scopes":["user:inference"]}}`,
		".claude.json":      `{"oauthAccount":{"accountUuid":"new-id","emailAddress":"new@example.test"},"hasCompletedOnboarding":true,"numStartups":7}`,
		"settings.json":     `{"model":"opus","permissions":{"allow":["Read"]}}`,
		"auth.json":         `{"accessToken":"isolated-secondary","refreshToken":"isolated-secondary-refresh"}`,
	}
	for name, data := range files {
		putIsolatedTestFile(t, filepath.Join(root, "xdg_config", "claude-code", name), data)
	}
	return root, NewVault(filepath.Join(t.TempDir(), "vault")), files
}

func isolatedCodexFixture(t *testing.T, mode, auth string) (string, *Vault) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "profiles", "codex", "isolated")
	meta, err := json.Marshal(map[string]string{"name": "isolated", "provider": "codex", "auth_mode": mode, "base_path": root})
	if err != nil {
		t.Fatal(err)
	}
	putIsolatedTestFile(t, filepath.Join(root, "profile.json"), string(meta))
	putIsolatedTestFile(t, filepath.Join(root, "codex_home", "auth.json"), auth)
	return root, NewVault(filepath.Join(t.TempDir(), "vault"))
}

func isolatedAgyFixture(t *testing.T, token string) (string, *Vault) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "profiles", "agy", "isolated")
	metadata, err := json.Marshal(map[string]string{"name": "isolated", "provider": "agy", "auth_mode": "oauth", "base_path": root})
	if err != nil {
		t.Fatal(err)
	}
	putIsolatedTestFile(t, filepath.Join(root, "profile.json"), string(metadata))
	putIsolatedTestFile(t, filepath.Join(root, "home", ".gemini", "antigravity-cli", agyTokenFile), token)
	return root, NewVault(filepath.Join(t.TempDir(), "vault"))
}

func isolatedGrokFixture(t *testing.T, auth string) (string, *Vault) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "profiles", "grok", "isolated")
	metadata, err := json.Marshal(map[string]string{"name": "isolated", "provider": "grok", "auth_mode": "oauth", "base_path": root})
	if err != nil {
		t.Fatal(err)
	}
	putIsolatedTestFile(t, filepath.Join(root, "profile.json"), string(metadata))
	putIsolatedTestFile(t, filepath.Join(root, "home", ".grok", "auth.json"), auth)
	return root, NewVault(filepath.Join(t.TempDir(), "vault"))
}

func isolatedCursorFixture(t *testing.T, mode, auth string) (string, *Vault, string) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "profiles", "cursor", "isolated")
	metadata, err := json.Marshal(map[string]string{"name": "isolated", "provider": "cursor", "auth_mode": mode, "base_path": root})
	if err != nil {
		t.Fatal(err)
	}
	putIsolatedTestFile(t, filepath.Join(root, "profile.json"), string(metadata))
	path := filepath.Join(root, "home", ".config", "cursor", "auth.json")
	switch runtime.GOOS {
	case "darwin":
		path = filepath.Join(root, "home", ".cursor", "auth.json")
	case "windows":
		path = filepath.Join(root, "home", "AppData", "Roaming", "Cursor", "auth.json")
	}
	putIsolatedTestFile(t, path, auth)
	return root, NewVault(filepath.Join(t.TempDir(), "vault")), path
}

func TestCaptureIsolatedCredentialIsReadOnlyAndIndependent(t *testing.T) {
	for _, provider := range []string{"claude", "codex", "gemini", "cursor", "grok", "agy"} {
		t.Run(provider, func(t *testing.T) {
			ambient := t.TempDir()
			for _, key := range []string{"CAAM_HOME", "CODEX_HOME", "GEMINI_HOME", "GROK_HOME"} {
				t.Setenv(key, ambient)
			}
			t.Setenv("ANTHROPIC_API_KEY", "synthetic-ambient-secret")
			var root, selected string
			switch provider {
			case "claude":
				root, _, _ = isolatedClaudeFixture(t)
				selected = ".credentials.json"
			case "codex":
				root, _ = isolatedCodexFixture(t, "api-key", `{"OPENAI_API_KEY":"synthetic-isolated-key"}`)
				putIsolatedTestFile(t, filepath.Join(root, "codex_home", "config.toml"), "cli_auth_credentials_store = \"file\"\n")
				selected = "auth.json"
			case "gemini":
				root, _ = isolatedGeminiFixture(t, "oauth", map[string]string{
					"oauth_credentials.json": `{"access_token":"synthetic-isolated-access","refresh_token":"synthetic-isolated-refresh","expiry_date":1600000000000}`,
				})
				selected = "oauth_creds.json"
			case "cursor":
				root, _, _ = isolatedCursorFixture(t, "api-key", `{"apiKey":"synthetic-isolated-key"}`)
				selected = "auth.json"
			case "grok":
				root, _ = isolatedGrokFixture(t, `{"native":{"key":"synthetic-isolated-access","refresh_token":"synthetic-isolated-refresh"}}`)
				selected = "auth.json"
			case "agy":
				root, _ = isolatedAgyFixture(t, `{"token":{"access_token":"synthetic-isolated-access","refresh_token":"synthetic-isolated-refresh"}}`)
				selected = agyTokenFile
			}
			before := make(map[string]*isolatedSourceFile)
			if err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
				if err != nil || entry.IsDir() {
					return err
				}
				file, err := readIsolatedSourceFile(path, true, 1<<20)
				if err == nil {
					before[path] = file
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			captured, err := CaptureIsolatedCredential(provider, root)
			if err != nil {
				t.Fatal(err)
			}
			original := captured.Files()
			if len(original[selected]) == 0 || original["profile.json"] != nil {
				t.Fatal("capture must contain the selected credential and omit registration metadata")
			}
			switch provider {
			case "claude":
				if _, present := original["config.json"]; present {
					t.Fatal("absent optional files must not be materialized")
				}
			case "codex":
				if len(original["config.toml"]) == 0 {
					t.Fatal("captured credential-store selection was omitted")
				}
			case "gemini":
				if len(original["settings.json"]) == 0 || original["oauth_credentials.json"] != nil {
					t.Fatal("Gemini capture must project canonical selected settings and cache")
				}
			}
			mutable := captured.Files()
			for name, data := range mutable {
				for i := range data {
					data[i] = 0
				}
				delete(mutable, name)
			}
			if !reflect.DeepEqual(captured.Files(), original) {
				t.Fatal("caller mutation changed the captured generation")
			}
			var workers sync.WaitGroup
			failures := make(chan error, 8)
			for range 8 {
				workers.Add(1)
				go func() {
					defer workers.Done()
					files := captured.Files()
					files[selected][0] ^= 1
					failures <- captured.Check()
				}()
			}
			workers.Wait()
			close(failures)
			for err := range failures {
				if err != nil {
					t.Fatal(err)
				}
			}
			for _, file := range before {
				if err := file.unchanged(); err != nil {
					t.Fatal("read-only capture changed its source:", err)
				}
			}
			entries, err := os.ReadDir(ambient)
			if err != nil || len(entries) != 0 {
				t.Fatalf("capture initialized ambient stores: %v", err)
			}
			for _, value := range []any{captured, *captured} {
				for _, format := range []string{"%v", "%+v", "%#v"} {
					rendered := fmt.Sprintf(format, value)
					if strings.Contains(rendered, root) || strings.Contains(rendered, "synthetic-isolated") || strings.Contains(rendered, "isolated-access") {
						t.Fatal("default formatting disclosed a source path or credential")
					}
				}
			}
		})
	}
}

func TestCaptureIsolatedCredentialRequiresExactRegistration(t *testing.T) {
	for _, field := range []string{"name", "provider", "auth_mode", "base_path"} {
		for _, fault := range []string{"duplicate", "case-shadow", "null", "wrong-type"} {
			t.Run(field+"/"+fault, func(t *testing.T) {
				root, _ := isolatedCodexFixture(t, "api-key", `{"OPENAI_API_KEY":"synthetic-key"}`)
				values := map[string]any{"name": "isolated", "provider": "codex", "auth_mode": "api-key", "base_path": root, "note": "synthetic-private-metadata"}
				original := values[field]
				switch fault {
				case "case-shadow":
					values[strings.ToUpper(field)] = original
				case "null":
					values[field] = nil
				case "wrong-type":
					values[field] = []string{"synthetic-private-metadata"}
				}
				data, err := json.Marshal(values)
				if err != nil {
					t.Fatal(err)
				}
				if fault == "duplicate" {
					extra, err := json.Marshal(original)
					if err != nil {
						t.Fatal(err)
					}
					data = []byte(strings.TrimSuffix(string(data), "}") + fmt.Sprintf(",%q:%s}", field, extra))
				}
				putIsolatedTestFile(t, filepath.Join(root, "profile.json"), string(data))
				_, err = CaptureIsolatedCredential("codex", root)
				if err == nil || !strings.Contains(err.Error(), "registration") || strings.Contains(err.Error(), "synthetic-private-metadata") {
					t.Fatalf("ambiguous registration must fail without disclosing metadata: %v", err)
				}
			})
		}
	}
	for _, fault := range []string{"missing-mode", "unsupported-mode", "wrong-provider", "wrong-name", "relative-root", "relative-base", "wrong-base", "ambient-migration"} {
		t.Run(fault, func(t *testing.T) {
			root, _ := isolatedCodexFixture(t, "api-key", `{"OPENAI_API_KEY":"synthetic-key"}`)
			values := map[string]string{"name": "isolated", "provider": "codex", "auth_mode": "api-key", "base_path": root}
			switch fault {
			case "missing-mode":
				delete(values, "auth_mode")
			case "unsupported-mode":
				values["auth_mode"] = "device-code"
			case "wrong-provider":
				values["provider"] = "gemini"
			case "wrong-name":
				values["name"] = "different"
			case "relative-base":
				values["base_path"] = "isolated"
			case "wrong-base":
				values["base_path"] = filepath.Join(filepath.Dir(root), "different")
			case "ambient-migration":
				ambient := t.TempDir()
				t.Setenv("CAAM_HOME", ambient)
				root = filepath.Join(ambient, "data", "profiles", "codex", "isolated")
				values["base_path"] = filepath.Join(config.LegacyDataPath(), "profiles", "codex", "isolated")
				putIsolatedTestFile(t, filepath.Join(root, "codex_home", "auth.json"), `{"OPENAI_API_KEY":"synthetic-key"}`)
				if !MatchesIsolatedRegistrationPath(root, values["base_path"]) {
					t.Fatal("fixture does not exercise the ambient migration allowance")
				}
			}
			data, err := json.Marshal(values)
			if err != nil {
				t.Fatal(err)
			}
			putIsolatedTestFile(t, filepath.Join(root, "profile.json"), string(data))
			if fault == "relative-root" {
				root = "isolated"
			}
			if _, err := CaptureIsolatedCredential("codex", root); err == nil {
				t.Fatal("nonexplicit or mismatched registration was admitted")
			}
		})
	}
	for _, base := range []string{"absent", "empty", "clean-equivalent"} {
		t.Run(base, func(t *testing.T) {
			root, _ := isolatedCodexFixture(t, "api-key", `{"OPENAI_API_KEY":"synthetic-key"}`)
			values := map[string]string{"name": "isolated", "provider": "codex", "auth_mode": "api-key"}
			if base == "empty" {
				values["base_path"] = ""
			} else if base == "clean-equivalent" {
				values["base_path"] = root + string(filepath.Separator) + "."
			}
			data, err := json.Marshal(values)
			if err != nil {
				t.Fatal(err)
			}
			putIsolatedTestFile(t, filepath.Join(root, "profile.json"), string(data))
			if _, err := CaptureIsolatedCredential("codex", root); err != nil {
				t.Fatal("explicit same-root registration was rejected:", err)
			}
		})
	}
}

func TestMatchesIsolatedRegistrationPathCanonicalStoreParent(t *testing.T) {
	realParent := t.TempDir()
	realRoot := filepath.Join(realParent, "profiles")
	profileDir := filepath.Join(realRoot, "codex", "work")
	if err := os.MkdirAll(profileDir, 0700); err != nil {
		t.Fatal(err)
	}
	parentAlias := filepath.Join(t.TempDir(), "linked-parent")
	if err := os.Symlink(realParent, parentAlias); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	aliasProfile := filepath.Join(parentAlias, "profiles", "codex", "work")
	if !MatchesIsolatedRegistrationPath(aliasProfile, profileDir) {
		t.Fatalf("expected symlinked-ancestor store path %s to match recorded %s", aliasProfile, profileDir)
	}
	if !MatchesIsolatedRegistrationPath(profileDir, aliasProfile) {
		t.Fatalf("expected canonical store path %s to match symlinked-ancestor recorded %s", profileDir, aliasProfile)
	}

	// A symlink at the store root, provider, or profile component in recorded
	// metadata must still be rejected.
	linkedStore := filepath.Join(t.TempDir(), "linked-store")
	if err := os.Symlink(realRoot, linkedStore); err != nil {
		t.Fatal(err)
	}
	if MatchesIsolatedRegistrationPath(profileDir, filepath.Join(linkedStore, "codex", "work")) {
		t.Fatalf("accepted symlinked store root in recorded path: %s", linkedStore)
	}

	evilRoot := t.TempDir()
	evilProvider := filepath.Join(evilRoot, "codex")
	if err := os.MkdirAll(evilProvider, 0700); err != nil {
		t.Fatal(err)
	}
	evilProfile := filepath.Join(evilProvider, "work")
	if err := os.Symlink(profileDir, evilProfile); err != nil {
		t.Fatal(err)
	}
	if MatchesIsolatedRegistrationPath(profileDir, evilProfile) {
		t.Fatalf("accepted symlinked profile directory in recorded path: %s", evilProfile)
	}

	evilProviderRoot := t.TempDir()
	linkedProvider := filepath.Join(evilProviderRoot, "codex")
	if err := os.Symlink(filepath.Dir(profileDir), linkedProvider); err != nil {
		t.Fatal(err)
	}
	if MatchesIsolatedRegistrationPath(profileDir, filepath.Join(linkedProvider, "work")) {
		t.Fatalf("accepted symlinked provider directory in recorded path: %s", linkedProvider)
	}
}

func TestCaptureIsolatedCredentialGuardsObservedFileLinks(t *testing.T) {
	for _, target := range []string{"registration", "codex-credential", "codex-selector", "claude-credential", "claude-selector", "claude-proof", "claude-alternative", "claude-home-state"} {
		for _, afterCapture := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/after=%t", target, afterCapture), func(t *testing.T) {
				var root, provider, path string
				if strings.HasPrefix(target, "claude-") {
					var files map[string]string
					root, _, files = isolatedClaudeFixture(t)
					provider = "claude"
					configDir := filepath.Join(root, "xdg_config", "claude-code")
					cache, err := json.Marshal(map[string]any{"claude_identity": isolatedClaudeTeamBinding(t, files[".credentials.json"])})
					if err != nil {
						t.Fatal(err)
					}
					putIsolatedTestFile(t, filepath.Join(configDir, identity.ClaudeIdentityCacheFile), string(cache))
					putIsolatedTestFile(t, filepath.Join(root, "home", ".claude", "settings.json"), `{"model":"sonnet"}`)
					putIsolatedTestFile(t, filepath.Join(root, "home", ".claude.json"), `{"numStartups":7}`)
					switch target {
					case "claude-credential":
						path = filepath.Join(configDir, ".credentials.json")
					case "claude-selector":
						path = filepath.Join(configDir, "settings.json")
					case "claude-proof":
						path = filepath.Join(configDir, identity.ClaudeIdentityCacheFile)
					case "claude-alternative":
						path = filepath.Join(root, "home", ".claude", "settings.json")
					case "claude-home-state":
						path = filepath.Join(root, "home", ".claude.json")
					}
				} else {
					root, _ = isolatedCodexFixture(t, "api-key", `{"OPENAI_API_KEY":"synthetic-key"}`)
					provider = "codex"
					putIsolatedTestFile(t, filepath.Join(root, "codex_home", "config.toml"), "cli_auth_credentials_store = \"file\"\n")
					switch target {
					case "registration":
						path = filepath.Join(root, "profile.json")
					case "codex-credential":
						path = filepath.Join(root, "codex_home", "auth.json")
					case "codex-selector":
						path = filepath.Join(root, "codex_home", "config.toml")
					}
				}
				var captured *CapturedIsolatedCredential
				if afterCapture {
					var err error
					captured, err = CaptureIsolatedCredential(provider, root)
					if err != nil {
						t.Fatal(err)
					}
					if provider == "claude" && len(captured.Files()[identity.ClaudeIdentityCacheFile]) == 0 {
						t.Fatal("verified ownership proof was omitted from the read-only projection")
					}
				}
				if err := os.Link(path, filepath.Join(t.TempDir(), "foreign-alias")); err != nil {
					t.Skipf("hard links unavailable: %v", err)
				}
				if afterCapture {
					if err := captured.Check(); err == nil {
						t.Fatal("new alias of an observed file did not invalidate capture")
					}
				} else if _, err := CaptureIsolatedCredential(provider, root); err == nil {
					t.Fatal("linked observed file was admitted")
				}
			})
		}
	}
}

func TestCaptureIsolatedCredentialChecksRegistrationAndSession(t *testing.T) {
	for _, change := range []string{"session-start", "registration-replaced", "credential-replaced", "selector-created", "directory-replaced"} {
		t.Run(change, func(t *testing.T) {
			root, _ := isolatedCodexFixture(t, "api-key", `{"OPENAI_API_KEY":"synthetic-key"}`)
			captured, err := CaptureIsolatedCredential("codex", root)
			if err != nil {
				t.Fatal(err)
			}
			original := captured.Files()["auth.json"]
			switch change {
			case "session-start":
				putIsolatedTestFile(t, filepath.Join(root, ".lock"), "synthetic-running-session")
			case "registration-replaced", "credential-replaced":
				path := filepath.Join(root, "profile.json")
				if change == "credential-replaced" {
					path = filepath.Join(root, "codex_home", "auth.json")
				}
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				putIsolatedTestFile(t, path+".replacement", string(data))
				if err := os.Rename(path+".replacement", path); err != nil {
					t.Fatal(err)
				}
			case "selector-created":
				putIsolatedTestFile(t, filepath.Join(root, "codex_home", "config.toml"), "cli_auth_credentials_store = \"file\"\n")
			case "directory-replaced":
				if err := os.Rename(root, root+".previous"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(root, 0700); err != nil {
					t.Fatal(err)
				}
			}
			if err := captured.Check(); err == nil {
				t.Fatal("changed registration, selector, credential or session did not invalidate capture")
			}
			if !bytes.Equal(original, captured.Files()["auth.json"]) {
				t.Fatal("source replacement changed the retained file view")
			}
		})
	}
}

func TestCaptureIsolatedCredentialValidatesOriginalGeminiSelectors(t *testing.T) {
	for _, tc := range []struct {
		name, mode, settings, dotenv string
		allowed                      bool
	}{
		{"api-key-external-adc", "api-key", "", "GEMINI_API_KEY=synthetic-key\nGOOGLE_APPLICATION_CREDENTIALS=/external/credentials.json\n", false},
		{"api-key-external-store", "api-key", "", "GEMINI_API_KEY=synthetic-key\nCLOUDSDK_CONFIG=/external/store\n", false},
		{"api-key-external-route", "api-key", "", "GEMINI_API_KEY=synthetic-key\nGOOGLE_VERTEX_BASE_URL=https://external.invalid\n", false},
		{"api-key-case-shadow", "api-key", "", "GEMINI_API_KEY=synthetic-key\ngemini_api_key=synthetic-other-key\n", false},
		{"oauth-external-adc", "oauth", "", "GOOGLE_APPLICATION_CREDENTIALS=/external/credentials.json\n", false},
		{"explicit-selector-external-adc", "api-key", `{"selectedAuthType":"gemini-api-key"}`, "GEMINI_API_KEY=synthetic-key\nGOOGLE_APPLICATION_CREDENTIALS=/external/credentials.json\n", false},
		{"default-api-key", "api-key", "", "GEMINI_API_KEY=synthetic-key\n", true},
		{"default-oauth-with-unused-key", "oauth", "", "GEMINI_API_KEY=synthetic-unused-key\n", true},
		{"policy-without-selector", "api-key", `{"model":"gemini-pro","security":{"auth":{"enforcedType":"gemini-api-key","useExternal":false}}}`, "GEMINI_API_KEY=synthetic-key\n", true},
		{"explicit-api-key", "api-key", `{"security":{"auth":{"selectedType":"gemini-api-key"}}}`, "GEMINI_API_KEY=synthetic-key\n", true},
		{"explicit-oauth-with-unused-key", "oauth", `{"selectedAuthType":"oauth-personal"}`, "GEMINI_API_KEY=synthetic-unused-key\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{
				"oauth_creds.json": `{"access_token":"synthetic-selected-access","refresh_token":"synthetic-refresh"}`,
				".env":             tc.dotenv,
			}
			if tc.settings != "" {
				files["settings.json"] = tc.settings
			}
			root, _ := isolatedGeminiFixture(t, tc.mode, files)
			// These fixtures remain valid for backup's existing projection.
			// Only direct access admission applies the original-route check.
			backupSource, err := captureIsolatedGemini(root)
			if err != nil {
				t.Fatal("fixture must exercise the existing backup projection:", err)
			}
			captured, err := CaptureIsolatedCredential("gemini", root)
			if tc.allowed {
				if err != nil || captured == nil {
					t.Fatalf("explicit registered selection was rejected: %v", err)
				}
				_, method, _, err := ReadCapturedCredential("gemini", captured.Files())
				if err != nil || method != tc.mode {
					t.Fatalf("registration lost its selected method: %q, %v", method, err)
				}
			} else if !errors.Is(err, ErrInvalidCredentials) || captured != nil {
				t.Fatalf("original external or ambiguous selector was erased before admission: %v", err)
			}
			if err := backupSource.unchanged(); err != nil {
				t.Fatal("direct admission changed the captured original files:", err)
			}
		})
	}
}

func TestIsolatedCursorVaultHandoff(t *testing.T) {
	for _, tc := range []struct{ name, mode, auth string }{
		{"session", "oauth", "{\n  \"accessToken\":\"synthetic-selected-session\", \"refreshToken\":\"synthetic-session-alias\", \"email\":\"isolated@example.test\"\n}\n"},
		{"expired-session", "oauth", `{"accessToken":"synthetic-expired-session","expiresAt":"2020-01-01T00:00:00Z","apiKey":null}`},
		{"stored-key", "api-key", `{"apiKey":"synthetic-selected-key","accessToken":null}`},
		{"key-with-cache", "api-key", `{"apiKey":"synthetic-selected-key","accessToken":"synthetic-ignored-session","refreshToken":"synthetic-session-alias"}`},
	} {
		for _, legacy := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/legacy=%t", tc.name, legacy), func(t *testing.T) {
				root, vault, path := isolatedCursorFixture(t, tc.mode, tc.auth)
				legacyPath := filepath.Join(root, "home", ".cursor", "auth.json")
				if legacy && path != legacyPath {
					if err := os.Rename(path, path+".previous"); err != nil {
						t.Fatal(err)
					}
					putIsolatedTestFile(t, legacyPath, tc.auth)
					path = legacyPath
				} else if path != legacyPath {
					putIsolatedTestFile(t, legacyPath, `{"accessToken":"synthetic-unselected-legacy-session"}`)
				}
				config := filepath.Join(root, "home", ".cursor", "cli-config.json")
				settings := filepath.Join(root, "home", ".cursor", "settings.json")
				putIsolatedTestFile(t, config, `{"authInfo":{"email":"unrelated-keychain@example.test"},"model":"machine-model","permissions":{"allow":["Shell"]}}`)
				putIsolatedTestFile(t, settings, `{"theme":"machine-specific"}`)
				before := make(map[string][]byte)
				for _, file := range []string{path, legacyPath, config, settings, filepath.Join(root, "profile.json")} {
					data, err := os.ReadFile(file)
					if err != nil {
						t.Fatal(err)
					}
					before[file] = data
				}
				liveDir := t.TempDir()
				t.Setenv("HOME", liveDir)
				t.Setenv("USERPROFILE", liveDir)
				t.Setenv("XDG_CONFIG_HOME", filepath.Join(liveDir, "native-xdg"))
				t.Setenv("CURSOR_CONFIG_DIR", filepath.Join(liveDir, "native-config"))
				t.Setenv("APPDATA", filepath.Join(liveDir, "AppData", "Roaming"))
				t.Setenv("CURSOR_API_KEY", "synthetic-ambient-key")
				t.Setenv("CURSOR_AUTH_TOKEN", "synthetic-ambient-session")
				livePaths := ResolveCursorPaths(liveDir, runtime.GOOS, os.Getenv)
				liveAuth := livePaths.AuthFile
				putIsolatedTestFile(t, liveAuth, `{"accessToken":"synthetic-native-session"}`)
				nativeSettings := map[string]string{
					filepath.Join(livePaths.ConfigDir, "cli-config.json"): `{"authInfo":{"email":"native@example.test"},"model":"native-model"}`,
					filepath.Join(liveDir, ".cursor", "settings.json"):    `{"theme":"native-theme"}`,
				}
				for file, data := range nativeSettings {
					putIsolatedTestFile(t, file, data)
				}
				if err := vault.BackupIsolatedCursor(root, "saved"); err != nil {
					t.Fatal(err)
				}
				for file, data := range before {
					if got, err := os.ReadFile(file); err != nil || !bytes.Equal(got, data) {
						t.Fatalf("snapshot changed the isolated Cursor account: %v", err)
					}
				}
				if got, err := os.ReadFile(vault.BackupPath("cursor", "saved", "auth.json")); err != nil || string(got) != tc.auth {
					t.Fatalf("snapshot did not retain selected Cursor bytes: %v", err)
				}
				for _, name := range []string{"cli-config.json", "settings.json"} {
					if _, err := os.Lstat(vault.BackupPath("cursor", "saved", name)); !os.IsNotExist(err) {
						t.Fatalf("snapshot included unselected machine document %s: %v", name, err)
					}
				}
				if got, err := os.ReadFile(liveAuth); err != nil || string(got) != `{"accessToken":"synthetic-native-session"}` {
					t.Fatalf("snapshot changed native Cursor authentication: %v", err)
				}
				metadata, err := os.ReadFile(vault.BackupPath("cursor", "saved", "meta.json"))
				var provenance struct {
					Type  string   `json:"source_type"`
					Paths []string `json:"original_paths"`
				}
				if err != nil || json.Unmarshal(metadata, &provenance) != nil || provenance.Type != "isolated-profile" || !reflect.DeepEqual(provenance.Paths, []string{path}) {
					t.Fatalf("snapshot lost Cursor source provenance: %v", err)
				}
				if bytes.Contains(metadata, []byte("synthetic-")) {
					t.Fatal("snapshot metadata disclosed a Cursor credential")
				}
				if err := vault.BackupIsolatedCursor(root, "saved"); !errors.Is(err, os.ErrExist) {
					t.Fatalf("existing Cursor snapshot was not protected: %v", err)
				}
				set := CursorAuthFiles()
				if err := vault.Restore(set, "saved"); err != nil {
					t.Fatal(err)
				}
				if got, err := os.ReadFile(liveAuth); err != nil || string(got) != tc.auth {
					t.Fatalf("Cursor snapshot could not activate its selected credential: %v", err)
				}
				if active, err := vault.ActiveProfile(set); err != nil || active != "saved" {
					t.Fatalf("activated Cursor snapshot did not identify its account: %q, %v", active, err)
				}
				for file, data := range nativeSettings {
					if got, err := os.ReadFile(file); err != nil || string(got) != data {
						t.Fatalf("Cursor activation replaced native machine settings: %v", err)
					}
				}
			})
		}
	}
}

func TestIsolatedCursorSourcePlatformLayouts(t *testing.T) {
	for _, platform := range []struct{ name, relative string }{
		{"linux", filepath.Join(".config", "cursor", "auth.json")},
		{"darwin", filepath.Join(".cursor", "auth.json")},
		{"windows", filepath.Join("AppData", "Roaming", "Cursor", "auth.json")},
	} {
		t.Run(platform.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "profiles", "cursor", "isolated")
			putIsolatedTestFile(t, filepath.Join(root, "profile.json"), `{"name":"isolated","provider":"cursor","auth_mode":"oauth"}`)
			path := filepath.Join(root, "home", platform.relative)
			putIsolatedTestFile(t, path, `{"accessToken":"synthetic-platform-session"}`)
			legacy := filepath.Join(root, "home", ".cursor", "auth.json")
			if path != legacy {
				putIsolatedTestFile(t, legacy, `{"apiKey":"synthetic-unselected-legacy-key"}`)
			}
			source, err := captureIsolatedCursorForOS(root, platform.name)
			if err != nil {
				t.Fatal(err)
			}
			if len(source.files) != 1 || source.files[0].source != path || string(source.files[0].data) != `{"accessToken":"synthetic-platform-session"}` {
				t.Fatal("platform capture selected another credential")
			}
			if err := os.Rename(filepath.Dir(path), filepath.Dir(path)+".previous"); err != nil {
				t.Fatal(err)
			}
			putIsolatedTestFile(t, path, `{"accessToken":"synthetic-platform-session"}`)
			if err := source.unchanged(); err == nil {
				t.Fatal("platform capture accepted replacement of its credential directory")
			}
		})
	}
}

func TestIsolatedCursorVaultRejectsInvalidOrChangingSources(t *testing.T) {
	const auth = `{"accessToken":"synthetic-selected-session","refreshToken":"synthetic-session-alias"}`
	for _, fault := range []string{"missing-auth", "invalid-auth", "duplicate-key", "key-selected-as-oauth", "key-profile-with-session", "alias-key", "conflicting-key", "conflicting-access", "conflicting-refresh", "refresh-only", "wrong-mode", "wrong-registration", "external-registration", "locked", "linked-auth", "linked-directory", "nonregular-auth", "oversized-auth", "credential-whitespace", "vault-in-source", "auth-changed", "registration-changed", "directory-replaced", "session-started", "destination-created", "canonical-appeared", "canonical-directory-appeared"} {
		t.Run(fault, func(t *testing.T) {
			root, vault, path := isolatedCursorFixture(t, "oauth", auth)
			dir := filepath.Dir(path)
			metadata := filepath.Join(root, "profile.json")
			legacy := filepath.Join(root, "home", ".cursor", "auth.json")
			switch fault {
			case "missing-auth":
				if err := os.Rename(path, path+".previous"); err != nil {
					t.Fatal(err)
				}
				putIsolatedTestFile(t, filepath.Join(root, "home", ".cursor", "cli-config.json"), `{"authInfo":{"email":"keychain-only@example.test"}}`)
				putIsolatedTestFile(t, filepath.Join(root, "xdg_config", "cursor", "auth.json"), auth)
				t.Setenv("CURSOR_API_KEY", "synthetic-ambient-key")
				t.Setenv("CURSOR_AUTH_TOKEN", "synthetic-ambient-token")
			case "invalid-auth":
				putIsolatedTestFile(t, path, `{}`)
				if path != legacy {
					putIsolatedTestFile(t, legacy, auth)
				}
			case "duplicate-key":
				putIsolatedTestFile(t, path, `{"accessToken":"synthetic-first","accessToken":"synthetic-second"}`)
			case "key-selected-as-oauth":
				putIsolatedTestFile(t, path, `{"apiKey":"synthetic-selected-key","accessToken":"synthetic-cached-session"}`)
			case "key-profile-with-session":
				putIsolatedTestFile(t, metadata, `{"name":"isolated","provider":"cursor","auth_mode":"api-key"}`)
			case "alias-key":
				putIsolatedTestFile(t, path, `{"accessToken":"synthetic-session","api_key":"synthetic-other-key"}`)
			case "conflicting-key":
				putIsolatedTestFile(t, metadata, `{"name":"isolated","provider":"cursor","auth_mode":"api-key"}`)
				putIsolatedTestFile(t, path, `{"apiKey":"synthetic-selected-key","accessToken":"synthetic-cached-session","OPENAI_API_KEY":"synthetic-other-key"}`)
			case "conflicting-access":
				putIsolatedTestFile(t, path, `{"accessToken":"synthetic-session","access_token":"synthetic-other-session"}`)
			case "conflicting-refresh":
				putIsolatedTestFile(t, path, `{"accessToken":"synthetic-session","refreshToken":"synthetic-alias","refresh_token":"synthetic-other-alias"}`)
			case "refresh-only":
				putIsolatedTestFile(t, path, `{"refreshToken":"synthetic-session-alias"}`)
			case "wrong-mode":
				putIsolatedTestFile(t, metadata, `{"name":"isolated","provider":"cursor","auth_mode":"keychain"}`)
			case "wrong-registration":
				putIsolatedTestFile(t, metadata, `{"name":"another","provider":"cursor","auth_mode":"oauth"}`)
			case "external-registration":
				putIsolatedTestFile(t, metadata, `{"name":"isolated","provider":"cursor","auth_mode":"oauth","base_path":"/another/account"}`)
			case "locked":
				putIsolatedTestFile(t, filepath.Join(root, ".lock"), `{}`)
			case "linked-auth", "linked-directory":
				linked := path
				if fault == "linked-directory" {
					linked = dir
				}
				if err := os.Rename(linked, linked+".previous"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(linked+".previous", linked); err != nil {
					t.Skipf("symlinks unavailable: %v", err)
				}
			case "nonregular-auth":
				if err := os.Rename(path, path+".previous"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			case "oversized-auth":
				if err := os.Truncate(path, MaxDiscoveryFileBytes+1); err != nil {
					t.Fatal(err)
				}
			case "credential-whitespace":
				putIsolatedTestFile(t, path, `{"accessToken":"synthetic-session with-space"}`)
			case "vault-in-source":
				vault = NewVault(filepath.Join(dir, "vault"))
			case "canonical-appeared", "canonical-directory-appeared":
				if path == legacy {
					t.Skip("canonical and legacy Cursor paths coincide on this platform")
				}
				if fault == "canonical-directory-appeared" {
					if err := os.Rename(dir, dir+".previous"); err != nil {
						t.Fatal(err)
					}
				} else if err := os.Rename(path, path+".previous"); err != nil {
					t.Fatal(err)
				}
				putIsolatedTestFile(t, legacy, auth)
			}
			err := vault.backupIsolated("cursor", root, "saved", func(staged *Vault, files AuthFileSet, name string) error {
				if err := staged.BackupWithOptions(files, name, BackupOptions{}); err != nil {
					return err
				}
				switch fault {
				case "auth-changed", "canonical-appeared":
					putIsolatedTestFile(t, path, `{"accessToken":"synthetic-independent-login"}`)
				case "registration-changed":
					putIsolatedTestFile(t, metadata, `{"name":"isolated","provider":"cursor","auth_mode":"api-key"}`)
				case "directory-replaced":
					if err := os.Rename(dir, dir+".previous"); err != nil {
						t.Fatal(err)
					}
					putIsolatedTestFile(t, path, auth)
				case "canonical-directory-appeared":
					if err := os.MkdirAll(dir, 0700); err != nil {
						t.Fatal(err)
					}
				case "session-started":
					putIsolatedTestFile(t, filepath.Join(root, ".lock"), `{}`)
				case "destination-created":
					putIsolatedTestFile(t, vault.BackupPath("cursor", name, "auth.json"), "independent-destination")
				default:
					t.Fatalf("invalid Cursor source reached preparation: %s", fault)
				}
				return nil
			})
			if err == nil {
				t.Fatal("invalid or changed Cursor source was published")
			}
			if strings.Contains(err.Error(), "synthetic-") {
				t.Fatal("Cursor snapshot diagnostic disclosed a credential")
			}
			if fault == "destination-created" {
				if got, err := os.ReadFile(vault.BackupPath("cursor", "saved", "auth.json")); err != nil || string(got) != "independent-destination" {
					t.Fatalf("independent destination was overwritten: %v", err)
				}
			} else if _, err := os.Lstat(vault.ProfilePath("cursor", "saved")); !os.IsNotExist(err) {
				t.Fatalf("failed Cursor snapshot published a destination: %v", err)
			}
			if fault == "auth-changed" || fault == "canonical-appeared" {
				if got, err := os.ReadFile(path); err != nil || string(got) != `{"accessToken":"synthetic-independent-login"}` {
					t.Fatalf("snapshot rolled back an independent Cursor login: %v", err)
				}
			}
		})
	}
}

func TestIsolatedGrokVaultHandoff(t *testing.T) {
	for _, tc := range []struct{ name, auth string }{
		{"native-sso", "{\n  \"https://auth.x.ai::isolated\": {\"key\":\"synthetic-isolated-key\",\"auth_mode\":\"sso\",\"email\":\"isolated@example.test\",\"user_id\":\"isolated-user\"}\n}\n"},
		{"flat-access", `{"access_token":"synthetic-isolated-access","email":"isolated@example.test"}`},
		{"expired-renewable", `{"auth_mode":"oauth","accessToken":"synthetic-expired-access","refreshToken":"synthetic-isolated-refresh","expires_at":"2020-01-01T00:00:00Z"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, vault := isolatedGrokFixture(t, tc.auth)
			dir := filepath.Join(root, "home", ".grok")
			unselected := map[string]string{
				"config.toml":        "model = 'machine-specific'\n",
				"grok.db":            "community CLI data is not a Grok Build credential",
				"user-settings.json": `{"api_key":"synthetic-community-key"}`,
			}
			for name, data := range unselected {
				putIsolatedTestFile(t, filepath.Join(dir, name), data)
			}
			decoy := filepath.Join(root, "xdg_config", "grok", "auth.json")
			putIsolatedTestFile(t, decoy, `{"key":"synthetic-decoy-key"}`)
			liveDir := t.TempDir()
			t.Setenv("GROK_HOME", liveDir)
			t.Setenv("GROK_DEPLOYMENT_KEY", "synthetic-ambient-deployment-key")
			live := filepath.Join(liveDir, "auth.json")
			putIsolatedTestFile(t, live, `{"key":"synthetic-native-key"}`)
			putIsolatedTestFile(t, filepath.Join(liveDir, "config.toml"), "native config must not be read or changed")
			if err := vault.BackupIsolatedGrok(root, "saved"); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "auth.json")
			for _, source := range []string{path, vault.BackupPath("grok", "saved", "auth.json")} {
				if got, err := os.ReadFile(source); err != nil || string(got) != tc.auth {
					t.Fatalf("selected Grok credential was not preserved exactly: %v", err)
				}
			}
			for name, data := range unselected {
				if got, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(got) != data {
					t.Fatalf("unselected source %s was changed: %v", name, err)
				}
				if _, err := os.Lstat(vault.BackupPath("grok", "saved", name)); !os.IsNotExist(err) {
					t.Fatalf("unselected source %s was copied: %v", name, err)
				}
			}
			if got, err := os.ReadFile(live); err != nil || string(got) != `{"key":"synthetic-native-key"}` {
				t.Fatalf("snapshot changed native Grok login: %v", err)
			}
			if got, err := os.ReadFile(decoy); err != nil || string(got) != `{"key":"synthetic-decoy-key"}` {
				t.Fatalf("snapshot changed the unselected Grok store: %v", err)
			}
			metadata, err := os.ReadFile(vault.BackupPath("grok", "saved", "meta.json"))
			var provenance struct {
				Type  string   `json:"source_type"`
				Paths []string `json:"original_paths"`
			}
			if err != nil || json.Unmarshal(metadata, &provenance) != nil || provenance.Type != "isolated-profile" || !reflect.DeepEqual(provenance.Paths, []string{path}) {
				t.Fatalf("snapshot lost isolated Grok source provenance: %v", err)
			}
			if bytes.Contains(metadata, []byte("synthetic-")) {
				t.Fatal("snapshot metadata disclosed a Grok credential")
			}
			if err := vault.BackupIsolatedGrok(root, "saved"); !errors.Is(err, os.ErrExist) {
				t.Fatalf("existing Grok snapshot was not protected: %v", err)
			}
			if err := vault.Restore(GrokAuthFiles(), "saved"); err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(live); err != nil || string(got) != tc.auth {
				t.Fatalf("Grok snapshot could not activate its selected grant: %v", err)
			}
		})
	}
}

func TestIsolatedGrokVaultRejectsInvalidOrChangingSources(t *testing.T) {
	const auth = `{"https://auth.x.ai::isolated":{"key":"synthetic-isolated-key","auth_mode":"sso"}}`
	for _, fault := range []string{"missing-auth", "invalid-auth", "api-key", "mixed-api-key", "deployment-key", "wrong-native-mode", "multiple-grants", "mixed-grants", "conflicting-aliases", "duplicate-key", "duplicate-nested-key", "wrong-mode", "wrong-registration", "locked", "linked-auth", "linked-directory", "oversized-auth", "vault-in-source", "auth-changed", "registration-changed", "directory-replaced", "session-started", "destination-created"} {
		t.Run(fault, func(t *testing.T) {
			root, vault := isolatedGrokFixture(t, auth)
			dir := filepath.Join(root, "home", ".grok")
			path := filepath.Join(dir, "auth.json")
			metadata := filepath.Join(root, "profile.json")
			switch fault {
			case "missing-auth":
				if err := os.Rename(path, path+".previous"); err != nil {
					t.Fatal(err)
				}
				t.Setenv("GROK_HOME", t.TempDir())
				t.Setenv("GROK_DEPLOYMENT_KEY", "synthetic-ambient-key")
				putIsolatedTestFile(t, filepath.Join(os.Getenv("GROK_HOME"), "auth.json"), auth)
				putIsolatedTestFile(t, filepath.Join(root, "xdg_config", "grok", "auth.json"), auth)
				putIsolatedTestFile(t, filepath.Join(dir, "user-settings.json"), `{"api_key":"synthetic-community-key"}`)
			case "invalid-auth":
				putIsolatedTestFile(t, path, `{}`)
			case "api-key":
				putIsolatedTestFile(t, path, `{"api_key":"synthetic-api-key"}`)
			case "mixed-api-key":
				putIsolatedTestFile(t, path, `{"key":"synthetic-native-key","apiKey":"synthetic-api-key"}`)
			case "deployment-key":
				putIsolatedTestFile(t, path, `{"key":"synthetic-native-key","deployment_key":"synthetic-deployment-key"}`)
			case "wrong-native-mode":
				putIsolatedTestFile(t, path, `{"key":"synthetic-native-key","auth_mode":"api-key"}`)
			case "multiple-grants":
				putIsolatedTestFile(t, path, `{"https://auth.x.ai::one":{"key":"synthetic-one"},"https://auth.x.ai::two":{"key":"synthetic-two"}}`)
			case "mixed-grants":
				putIsolatedTestFile(t, path, `{"key":"synthetic-native-key","https://auth.x.ai::other":{"key":"synthetic-other"}}`)
			case "conflicting-aliases":
				putIsolatedTestFile(t, path, `{"key":"synthetic-one","access_token":"synthetic-two"}`)
			case "duplicate-key":
				putIsolatedTestFile(t, path, `{"key":"synthetic-one","key":"synthetic-two"}`)
			case "duplicate-nested-key":
				putIsolatedTestFile(t, path, `{"https://auth.x.ai::isolated":{"key":"synthetic-one","key":"synthetic-two"}}`)
			case "wrong-mode":
				putIsolatedTestFile(t, metadata, `{"name":"isolated","provider":"grok","auth_mode":"api-key"}`)
			case "wrong-registration":
				putIsolatedTestFile(t, metadata, `{"name":"other","provider":"grok","auth_mode":"oauth"}`)
			case "locked":
				putIsolatedTestFile(t, filepath.Join(root, ".lock"), `{}`)
			case "linked-auth", "linked-directory":
				linked := path
				if fault == "linked-directory" {
					linked = dir
				}
				if err := os.Rename(linked, linked+".previous"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(linked+".previous", linked); err != nil {
					t.Skipf("symlinks unavailable: %v", err)
				}
			case "oversized-auth":
				if err := os.Truncate(path, MaxDiscoveryFileBytes+1); err != nil {
					t.Fatal(err)
				}
			case "vault-in-source":
				vault = NewVault(filepath.Join(dir, "vault"))
			}
			err := vault.backupIsolated("grok", root, "saved", func(staged *Vault, files AuthFileSet, name string) error {
				if err := staged.BackupWithOptions(files, name, BackupOptions{}); err != nil {
					return err
				}
				switch fault {
				case "auth-changed":
					putIsolatedTestFile(t, path, `{"key":"synthetic-independent-renewal"}`)
				case "registration-changed":
					putIsolatedTestFile(t, metadata, `{"name":"isolated","provider":"grok","auth_mode":"api-key"}`)
				case "directory-replaced":
					if err := os.Rename(dir, dir+".previous"); err != nil {
						t.Fatal(err)
					}
					putIsolatedTestFile(t, path, auth)
				case "session-started":
					putIsolatedTestFile(t, filepath.Join(root, ".lock"), `{}`)
				case "destination-created":
					putIsolatedTestFile(t, vault.BackupPath("grok", name, "auth.json"), "independent-destination")
				default:
					t.Fatalf("invalid Grok source reached preparation: %s", fault)
				}
				return nil
			})
			if err == nil {
				t.Fatal("invalid or changed Grok source was published")
			}
			if strings.Contains(err.Error(), "synthetic-") {
				t.Fatal("invalid-source diagnostic disclosed a Grok credential")
			}
			if fault == "destination-created" {
				if got, err := os.ReadFile(vault.BackupPath("grok", "saved", "auth.json")); err != nil || string(got) != "independent-destination" {
					t.Fatalf("independent destination was overwritten: %v", err)
				}
			} else if _, err := os.Lstat(vault.ProfilePath("grok", "saved")); !os.IsNotExist(err) {
				t.Fatalf("failed snapshot published a destination: %v", err)
			}
			if fault == "auth-changed" {
				if got, err := os.ReadFile(path); err != nil || string(got) != `{"key":"synthetic-independent-renewal"}` {
					t.Fatalf("snapshot rolled back an independent renewal: %v", err)
				}
			}
			if fault == "vault-in-source" {
				if _, err := os.Lstat(vault.BasePath()); !os.IsNotExist(err) {
					t.Fatalf("snapshot wrote inside its source: %v", err)
				}
			}
		})
	}
}

func TestIsolatedAgyVaultHandoff(t *testing.T) {
	for _, token := range []string{
		`{"auth_method":"oauth","id_token_email":"isolated@example.test","token":{"access_token":"isolated-access","refresh_token":"isolated-refresh","expiry":"2020-01-01T00:00:00Z"}}`,
		`{"auth_method":"oauth-personal","id_token_email":"isolated@example.test","token":{"access_token":"isolated-access","refresh_token":"isolated-refresh"}}`,
		`{"auth_method":"oauth","token":"isolated-legacy-access"}`,
		"isolated-opaque-access",
	} {
		t.Run(fmt.Sprintf("format-%d", len(token)), func(t *testing.T) {
			root, vault := isolatedAgyFixture(t, token)
			geminiHome := filepath.Join(root, "home", ".gemini")
			unselected := map[string]string{
				"google_accounts.json":          `{"active":"different-gemini@example.test"}`,
				"oauth_creds.json":              "unrelated Gemini cache need not be readable as JSON",
				"antigravity-cli/settings.json": `{"permissions":{"allow":["command(ls)"]},"model":"local-model"}`,
			}
			for path, data := range unselected {
				putIsolatedTestFile(t, filepath.Join(geminiHome, path), data)
			}
			live := t.TempDir()
			t.Setenv("GEMINI_HOME", live)
			liveToken := filepath.Join(live, "antigravity-cli", agyTokenFile)
			putIsolatedTestFile(t, liveToken, "native-login")
			marker := filepath.Join(t.TempDir(), "keychain-called")
			if runtime.GOOS != "windows" {
				bin := filepath.Join(t.TempDir(), "security")
				putIsolatedTestFile(t, bin, "#!/bin/sh\nprintf called > \"$CAAM_AGY_SNAPSHOT_MARKER\"\nexit 36\n")
				if err := os.Chmod(bin, 0700); err != nil {
					t.Fatal(err)
				}
				t.Setenv("CAAM_KEYCHAIN", "1")
				t.Setenv("CAAM_KEYCHAIN_BIN", bin)
				t.Setenv("CAAM_AGY_SNAPSHOT_MARKER", marker)
			}
			if err := vault.BackupIsolatedAgy(root, "saved"); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(geminiHome, "antigravity-cli", agyTokenFile)
			for _, source := range []string{path, vault.BackupPath("agy", "saved", agyTokenFile)} {
				if got, err := os.ReadFile(source); err != nil || string(got) != token {
					t.Fatalf("selected token was not preserved: %v", err)
				}
			}
			for name, data := range unselected {
				if got, err := os.ReadFile(filepath.Join(geminiHome, name)); err != nil || string(got) != data {
					t.Fatalf("unselected source %s was modified: %v", name, err)
				}
				if _, err := os.Lstat(vault.BackupPath("agy", "saved", filepath.Base(name))); !os.IsNotExist(err) {
					t.Fatalf("unselected source %s was copied: %v", name, err)
				}
			}
			if got, err := os.ReadFile(liveToken); err != nil || string(got) != "native-login" {
				t.Fatalf("snapshot changed native login: %v", err)
			}
			if _, err := os.Lstat(marker); !os.IsNotExist(err) {
				t.Fatalf("snapshot consulted native keychain: %v", err)
			}
			metadata, err := os.ReadFile(vault.BackupPath("agy", "saved", "meta.json"))
			var provenance struct {
				Type  string   `json:"source_type"`
				Paths []string `json:"original_paths"`
			}
			if err != nil || json.Unmarshal(metadata, &provenance) != nil || provenance.Type != "isolated-profile" || !reflect.DeepEqual(provenance.Paths, []string{path}) {
				t.Fatalf("snapshot lost isolated source provenance: %v", err)
			}
			if bytes.Contains(metadata, []byte("different-gemini")) {
				t.Fatal("shared Gemini account relabelled the Antigravity grant")
			}
			if err := vault.BackupIsolatedAgy(root, "saved"); !errors.Is(err, os.ErrExist) {
				t.Fatalf("existing snapshot was not protected: %v", err)
			}
			if err := vault.Restore(AntigravityAuthFiles(), "saved"); err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(liveToken); err != nil || string(got) != token {
				t.Fatalf("snapshot could not activate its selected token: %v", err)
			}
		})
	}
}

func TestIsolatedAgyRejectsAmbiguousPortableGrants(t *testing.T) {
	for _, token := range []string{
		`{"token":"first","token":"second"}`,
		`{"token":{"access_token":"first","access_token":"second"}}`,
		`{"refreshToken":"first","token":{"access_token":"access","refresh_token":"second"}}`,
		`{"idToken":"first","token":{"access_token":"access"}}`,
		`{"auth_method":"api-key","token":"ignored"}`,
		`{"api_key":"selected","token":"ignored"}`,
		`{"token":{"apiKey":"selected","access_token":"ignored"}}`,
		"multiple opaque tokens",
	} {
		root, vault := isolatedAgyFixture(t, token)
		if err := vault.BackupIsolatedAgy(root, "saved"); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("ambiguous login was not rejected before publication: %v", err)
		}
		if _, err := os.Lstat(vault.ProfilePath("agy", "saved")); !os.IsNotExist(err) {
			t.Fatalf("ambiguous login published a vault entry: %v", err)
		}
	}
}

func TestIsolatedAgyVaultRejectsInvalidOrChangingSources(t *testing.T) {
	const token = `{"auth_method":"oauth","token":{"access_token":"isolated-access","refresh_token":"isolated-refresh"}}`
	for _, fault := range []string{"missing-token", "invalid-token", "conflicting-aliases", "wrong-mode", "wrong-registration", "locked", "linked-token", "linked-directory", "oversized-token", "vault-in-source", "token-changed", "registration-changed", "directory-replaced", "session-started", "destination-created"} {
		t.Run(fault, func(t *testing.T) {
			root, vault := isolatedAgyFixture(t, token)
			dir := filepath.Join(root, "home", ".gemini", "antigravity-cli")
			path := filepath.Join(dir, agyTokenFile)
			metadata := filepath.Join(root, "profile.json")
			switch fault {
			case "missing-token":
				if err := os.Rename(path, path+".previous"); err != nil {
					t.Fatal(err)
				}
				putIsolatedTestFile(t, filepath.Join(root, "home", ".gemini", "oauth_creds.json"), `{"access_token":"not-the-agy-login"}`)
			case "invalid-token":
				putIsolatedTestFile(t, path, `{}`)
			case "conflicting-aliases":
				putIsolatedTestFile(t, path, `{"token":{"access_token":"one","accessToken":"two"}}`)
			case "wrong-mode":
				putIsolatedTestFile(t, metadata, `{"name":"isolated","provider":"agy","auth_mode":"api-key"}`)
			case "wrong-registration":
				putIsolatedTestFile(t, metadata, `{"name":"other","provider":"agy","auth_mode":"oauth"}`)
			case "locked":
				putIsolatedTestFile(t, filepath.Join(root, ".lock"), `{}`)
			case "linked-token", "linked-directory":
				linked := path
				if fault == "linked-directory" {
					linked = dir
				}
				if err := os.Rename(linked, linked+".previous"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(linked+".previous", linked); err != nil {
					t.Skipf("symlinks unavailable: %v", err)
				}
			case "oversized-token":
				if err := os.Truncate(path, MaxDiscoveryFileBytes+1); err != nil {
					t.Fatal(err)
				}
			case "vault-in-source":
				vault = NewVault(filepath.Join(dir, "vault"))
			}
			err := vault.backupIsolated("agy", root, "saved", func(staged *Vault, files AuthFileSet, name string) error {
				if err := staged.BackupWithOptions(files, name, BackupOptions{}); err != nil {
					return err
				}
				switch fault {
				case "token-changed":
					putIsolatedTestFile(t, path, "independently-renewed-token")
				case "registration-changed":
					putIsolatedTestFile(t, metadata, `{"name":"isolated","provider":"agy","auth_mode":"api-key"}`)
				case "directory-replaced":
					if err := os.Rename(dir, dir+".previous"); err != nil {
						t.Fatal(err)
					}
					putIsolatedTestFile(t, path, token)
				case "session-started":
					putIsolatedTestFile(t, filepath.Join(root, ".lock"), `{}`)
				case "destination-created":
					putIsolatedTestFile(t, vault.BackupPath("agy", name, agyTokenFile), "independent-destination")
				default:
					t.Fatalf("invalid source reached preparation: %s", fault)
				}
				return nil
			})
			if err == nil {
				t.Fatal("invalid or changed source was published")
			}
			if fault == "destination-created" {
				if got, err := os.ReadFile(vault.BackupPath("agy", "saved", agyTokenFile)); err != nil || string(got) != "independent-destination" {
					t.Fatalf("independent destination was overwritten: %v", err)
				}
			} else if _, err := os.Lstat(vault.ProfilePath("agy", "saved")); !os.IsNotExist(err) {
				t.Fatalf("failed snapshot published a destination: %v", err)
			}
			if fault == "vault-in-source" {
				if _, err := os.Lstat(vault.BasePath()); !os.IsNotExist(err) {
					t.Fatalf("snapshot wrote inside its source: %v", err)
				}
			}
		})
	}
}

func TestIsolatedCodexVaultHandoff(t *testing.T) {
	const oauth = `{"auth_mode":"chatgpt","tokens":{"access_token":"isolated-access","refresh_token":"isolated-refresh","account_id":"isolated-team"}}`
	const key = `{"auth_mode":"apikey","OPENAI_API_KEY":"isolated-key"}`
	for _, tc := range []struct{ name, mode, credential string }{
		{"oauth", "oauth", oauth},
		{"device-code", "device-code", oauth},
		{"api-key", "api-key", key},
		{"native-oauth-after-api-key-login", "api-key", oauth},
		{"expired-renewable", "oauth", `{"tokens":{"access_token":"expired","refresh_token":"renewable","expires_at":1600000000}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, vault := isolatedCodexFixture(t, tc.mode, tc.credential)
			t.Setenv("CODEX_HOME", t.TempDir())
			live := filepath.Join(os.Getenv("CODEX_HOME"), "auth.json")
			putIsolatedTestFile(t, live, `{"OPENAI_API_KEY":"live-account"}`)
			before, err := readIsolatedSourceFile(live, true, MaxDiscoveryFileBytes)
			if err != nil {
				t.Fatal(err)
			}
			native := filepath.Join(root, "codex_home", "auth.json")
			source, err := readIsolatedSourceFile(native, true, MaxDiscoveryFileBytes)
			if err != nil {
				t.Fatal(err)
			}
			if err := vault.BackupIsolatedCodex(root, "work"); err != nil {
				t.Fatal(err)
			}
			if err := before.unchanged(); err != nil {
				t.Fatal("handoff changed the active native login", err)
			}
			if err := source.unchanged(); err != nil {
				t.Fatal("handoff changed the isolated account", err)
			}
			path := vault.BackupPath("codex", "work", "auth.json")
			saved, err := os.ReadFile(path)
			if err != nil || string(saved) != tc.credential {
				t.Fatalf("incorrect saved account: %v", err)
			}
			if err := vault.BackupIsolatedCodex(root, "work"); !errors.Is(err, os.ErrExist) {
				t.Fatalf("second handoff did not refuse existing name: %v", err)
			}
			if err := vault.Restore(CodexAuthFiles(), "work"); err != nil {
				t.Fatal(err)
			}
			activated, err := os.ReadFile(live)
			if err != nil || string(activated) != tc.credential {
				t.Fatalf("cannot activate saved account: %v", err)
			}
		})
	}
}

func TestIsolatedCodexVaultRejectsWrongAuthorityAndConcurrentChanges(t *testing.T) {
	const key = `{"OPENAI_API_KEY":"saved-key"}`
	for _, fault := range []string{"keyring", "wrong-registration", "locked", "invalid", "expired", "linked-auth", "linked-config", "vault-in-source", "grant-changed", "store-changed", "registration-changed"} {
		t.Run(fault, func(t *testing.T) {
			root, vault := isolatedCodexFixture(t, "api-key", key)
			home := filepath.Join(root, "codex_home")
			config := filepath.Join(home, "config.toml")
			auth := filepath.Join(home, "auth.json")
			switch fault {
			case "keyring":
				putIsolatedTestFile(t, config, "cli_auth_credentials_store = 'keyring'\n")
			case "wrong-registration":
				putIsolatedTestFile(t, filepath.Join(root, "profile.json"), `{"provider":"codex","name":"different-account","auth_mode":"api-key"}`)
			case "locked":
				putIsolatedTestFile(t, filepath.Join(root, ".lock"), "{}")
			case "invalid":
				putIsolatedTestFile(t, auth, "{}")
			case "expired":
				putIsolatedTestFile(t, auth, `{"tokens":{"access_token":"expired","expires_at":1600000000}}`)
			case "linked-auth", "linked-config":
				path, data := config, "cli_auth_credentials_store = 'file'\n"
				if fault == "linked-auth" {
					path, data = auth, key
					if err := os.Rename(auth, auth+".previous"); err != nil {
						t.Fatal(err)
					}
				}
				other := filepath.Join(t.TempDir(), "external")
				putIsolatedTestFile(t, other, data)
				if err := os.Symlink(other, path); err != nil {
					t.Skipf("symlinks unavailable: %v", err)
				}
			case "vault-in-source":
				vault = NewVault(filepath.Join(home, "vault"))
			}
			err := vault.backupIsolated("codex", root, "work", func(staging *Vault, files AuthFileSet, name string) error {
				if err := staging.BackupWithOptions(files, name, BackupOptions{}); err != nil {
					return err
				}
				switch fault {
				case "grant-changed":
					putIsolatedTestFile(t, auth, `{"OPENAI_API_KEY":"new-generation"}`)
				case "store-changed":
					putIsolatedTestFile(t, config, "cli_auth_credentials_store = 'auto'\n")
				case "registration-changed":
					putIsolatedTestFile(t, filepath.Join(root, "profile.json"), `{"provider":"codex","name":"other"}`)
				default:
					t.Fatalf("invalid source reached preparation: %s", fault)
				}
				return nil
			})
			if err == nil {
				t.Fatal("accepted an invalid or changing source")
			}
			if _, err := os.Lstat(vault.ProfilePath("codex", "work")); !os.IsNotExist(err) {
				t.Fatalf("failed handoff published a snapshot: %v", err)
			}
			if fault == "vault-in-source" {
				if _, err := os.Lstat(vault.BasePath()); !os.IsNotExist(err) {
					t.Fatalf("handoff modified source directory: %v", err)
				}
			}
		})
	}
}

func assertIsolatedUnchanged(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, want := range files {
		got, err := os.ReadFile(filepath.Join(root, "xdg_config", "claude-code", name))
		if err != nil || string(got) != want {
			t.Fatalf("source %s changed: %v", name, err)
		}
	}
}

func assertIsolatedSnapshot(t *testing.T, vault *Vault, profile string, files map[string]string, account *identity.Identity) {
	t.Helper()
	for name, source := range files {
		path := vault.BackupPath("claude", profile, name)
		saved, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("missing snapshot %s: %v", name, err)
		}
		if name == ".claude.json" {
			var want, got map[string]interface{}
			if err := json.Unmarshal([]byte(source), &want); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(saved, &got); err != nil {
				t.Fatal(err)
			}
			delete(want, "oauthAccount")
			if account != nil {
				want["oauthAccount"] = map[string]interface{}{
					"accountUuid": account.AccountID, "organizationUuid": account.OrganizationID,
					"emailAddress": account.Email, "organizationName": account.Organization,
				}
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatal("snapshot must use verified account labels and preserve all other Claude settings")
			}
		} else if string(saved) != source {
			t.Fatalf("incomplete snapshot %s", name)
		}
		info, err := os.Stat(path)
		if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0600) {
			t.Fatalf("insecure snapshot mode for %s: %v", name, err)
		}
	}
}

func isolatedClaudeTeamBinding(t *testing.T, credentials string) *identity.ClaudeIdentityBinding {
	t.Helper()
	fingerprint, err := identity.ClaudeCredentialFingerprint([]byte(credentials))
	if err != nil {
		t.Fatal(err)
	}
	return &identity.ClaudeIdentityBinding{
		Identity: identity.Identity{
			Provider: "claude", AccountID: "new-id", OrganizationID: "org-team",
			Email: "new@example.test", Organization: "Team",
		},
		CredentialFingerprint: fingerprint,
		VerifiedAt:            time.Now().UTC().Add(-24 * time.Hour),
	}
}

func assertIsolatedSavedBinding(t *testing.T, vault *Vault, profile string, expected *identity.ClaudeIdentityBinding) {
	t.Helper()
	// Reopen the vault so the assertions cannot depend on in-memory proof.
	reopened := NewVault(vault.BasePath())
	path := reopened.BackupPath("claude", profile, ".credentials.json")
	got, err := identity.ReadClaudeIdentityBinding(path)
	if err != nil || got == nil {
		t.Fatalf("saved proof missing after restart: %v", err)
	}
	if !identity.ClaudeSameAccount(&got.Identity, &expected.Identity) ||
		got.CredentialFingerprint != expected.CredentialFingerprint || !got.VerifiedAt.Equal(expected.VerifiedAt) {
		t.Fatal("saved proof does not belong to the captured account, organization, and credential generation")
	}
	account, err := identity.ExtractFromClaudeCredentials(path)
	if err != nil || account == nil || !account.Verified || account.OrganizationID != expected.Identity.OrganizationID {
		t.Fatalf("reopened snapshot lost verified organization identity: %v", err)
	}
}

func TestBackupIsolatedClaudePreservesLiveLoginAndActivates(t *testing.T) {
	root, vault, files := isolatedClaudeFixture(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("CAAM_KEYCHAIN", "0")
	liveCredential := filepath.Join(home, ".claude", ".credentials.json")
	liveSettings := filepath.Join(home, ".claude.json")
	livePolicy := filepath.Join(home, ".claude", "settings.json")
	putIsolatedTestFile(t, liveCredential, `{"claudeAiOauth":{"accessToken":"live-access","refreshToken":"live-refresh","expiresAt":1600000000000,"accountId":"live-id","email":"live@example.test"}}`)
	putIsolatedTestFile(t, liveSettings, `{"oauthAccount":{"accountUuid":"live-id","emailAddress":"live@example.test"},"numStartups":99}`)
	putIsolatedTestFile(t, livePolicy, `{"model":"sonnet"}`)

	// A reader continuously using the live login must not observe even a
	// temporary clear/replacement. After backup, verify inode and exact bytes.
	before, err := readIsolatedSourceFile(liveCredential, true, 4096)
	if err != nil {
		t.Fatal(err)
	}
	settingsBefore, _ := os.ReadFile(liveSettings)
	policyBefore, _ := os.ReadFile(livePolicy)
	stop, readerDone := make(chan struct{}), make(chan error, 1)
	go func() {
		for {
			data, err := os.ReadFile(liveCredential)
			if err != nil || !bytes.Equal(data, before.data) {
				readerDone <- fmt.Errorf("live agent lost its credential: %v", err)
				return
			}
			select {
			case <-stop:
				readerDone <- nil
				return
			default:
			}
		}
	}()
	err = vault.BackupIsolatedClaude(root, "saved")
	close(stop)
	if readerErr := <-readerDone; readerErr != nil {
		t.Fatal(readerErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := before.unchanged(); err != nil {
		t.Fatalf("live login was touched: %v", err)
	}
	for path, want := range map[string][]byte{liveSettings: settingsBefore, livePolicy: policyBefore} {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("live settings changed: %s: %v", path, err)
		}
	}
	assertIsolatedUnchanged(t, root, files)
	assertIsolatedSnapshot(t, vault, "saved", files, nil)
	names, err := vault.List("claude")
	if err != nil || !reflect.DeepEqual(names, []string{"saved"}) {
		t.Fatalf("vault listing: %v, %v", names, err)
	}
	data, err := os.ReadFile(vault.BackupPath("claude", "saved", "meta.json"))
	if err != nil {
		t.Fatal(err)
	}
	var metadata struct {
		Identity      string   `json:"identity"`
		IdentityKeys  []string `json:"identity_keys"`
		OriginalPaths []string `json:"original_paths"`
		SourceType    string   `json:"source_type"`
		SourceProfile string   `json:"source_profile"`
	}
	if err := json.Unmarshal(data, &metadata); err != nil {
		t.Fatal(err)
	}
	if metadata.Identity != "" || len(metadata.IdentityKeys) != 0 ||
		metadata.SourceType != "isolated-profile" || metadata.SourceProfile != "new-account" || len(metadata.OriginalPaths) != len(files) {
		t.Fatalf("wrong source metadata or unverified account labels: %+v", metadata)
	}
	for _, path := range metadata.OriginalPaths {
		if filepath.Dir(path) != filepath.Join(root, "xdg_config", "claude-code") {
			t.Fatalf("temporary or live source path leaked into metadata: %s", path)
		}
	}

	// Preserving an unverifiable credential does not make it safe to activate.
	// The expired fixture has no provider proof yet, so activation must leave
	// the current live login and settings intact.
	if _, err := vault.Switch(ClaudeAuthFiles(), "saved", SwitchOptions{BackupMode: "always"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("unverified saved login was allowed to activate: %v", err)
	}
	if err := before.unchanged(); err != nil {
		t.Fatalf("refused activation touched the live credential: %v", err)
	}
	for path, want := range map[string][]byte{liveSettings: settingsBefore, livePolicy: policyBefore} {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("refused activation changed live settings: %s: %v", path, err)
		}
	}

	// Recover a prior provider proof for this exact expired token generation.
	// Its account and organization are independent of the saved name and the
	// unverified labels originally observed in the isolated source.
	binding := isolatedClaudeTeamBinding(t, files[".credentials.json"])
	cache, err := json.Marshal(map[string]interface{}{"claude_identity": binding})
	if err != nil {
		t.Fatal(err)
	}
	putIsolatedTestFile(t, vault.BackupPath("claude", "saved", identity.ClaudeIdentityCacheFile), string(cache))

	// Activation uses the ordinary native destination fileset, not recorded
	// original_paths. It must install the captured token and its verified
	// identity while preserving the isolated source.
	if _, err := vault.Switch(ClaudeAuthFiles(), "saved", SwitchOptions{BackupMode: "always"}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(liveCredential)
	if err != nil || string(got) != files[".credentials.json"] {
		t.Fatalf("saved login was not activated: %v", err)
	}
	got, err = os.ReadFile(liveSettings)
	if err != nil {
		t.Fatal(err)
	}
	var state struct {
		OAuthAccount struct {
			AccountID      string `json:"accountUuid"`
			OrganizationID string `json:"organizationUuid"`
			Email          string `json:"emailAddress"`
		} `json:"oauthAccount"`
	}
	if err := json.Unmarshal(got, &state); err != nil {
		t.Fatal(err)
	}
	if state.OAuthAccount.AccountID != binding.Identity.AccountID || state.OAuthAccount.OrganizationID != binding.Identity.OrganizationID ||
		state.OAuthAccount.Email != binding.Identity.Email || bytes.Contains(got, []byte("live@example.test")) {
		t.Fatal("activation did not install the exact-token verified identity")
	}
	assertIsolatedUnchanged(t, root, files)
}

func TestBackupIsolatedClaudeOmitsConflictingUnverifiedLabels(t *testing.T) {
	root, vault, files := isolatedClaudeFixture(t)
	files[".claude.json"] = `{"oauthAccount":{"accountUuid":"other-id","organizationUuid":"other-org","emailAddress":"other@example.test"},"hasCompletedOnboarding":true,"numStartups":7}`
	putIsolatedTestFile(t, filepath.Join(root, "xdg_config", "claude-code", ".claude.json"), files[".claude.json"])
	if err := vault.BackupIsolatedClaude(root, "saved"); err != nil {
		t.Fatalf("an unverifiable label must not prevent preserving a complete credential: %v", err)
	}
	assertIsolatedSnapshot(t, vault, "saved", files, nil)
	assertIsolatedUnchanged(t, root, files)
	metadata, err := os.ReadFile(vault.BackupPath("claude", "saved", "meta.json"))
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(metadata, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"identity", "identity_keys", "claude_identity"} {
		if _, exists := decoded[name]; exists {
			t.Fatalf("unverified source label persisted as trusted %s", name)
		}
	}
}

func TestBackupIsolatedClaudeCachedExpiredIdentityStaysOffline(t *testing.T) {
	root, vault, files := isolatedClaudeFixture(t)
	configDir := filepath.Join(root, "xdg_config", "claude-code")
	// The same email belongs to Personal and Team organizations. The captured
	// token has expired, but its exact-generation proof still identifies Team.
	files[".claude.json"] = `{"oauthAccount":{"accountUuid":"new-id","organizationUuid":"org-personal","organizationName":"Personal","emailAddress":"new@example.test"},"hasCompletedOnboarding":true,"numStartups":7}`
	putIsolatedTestFile(t, filepath.Join(configDir, ".claude.json"), files[".claude.json"])
	binding := isolatedClaudeTeamBinding(t, files[".credentials.json"])
	cache, err := json.Marshal(map[string]interface{}{"claude_identity": binding})
	if err != nil {
		t.Fatal(err)
	}
	cachePath := filepath.Join(configDir, identity.ClaudeIdentityCacheFile)
	putIsolatedTestFile(t, cachePath, string(cache))
	cacheBefore, err := readIsolatedSourceFile(cachePath, true, 4096)
	if err != nil {
		t.Fatal(err)
	}
	verificationCalls := 0
	vault.ClaudeIdentityVerifier = func(context.Context, []byte) (*identity.ClaudeIdentityBinding, error) {
		verificationCalls++
		return nil, identity.ErrClaudeIdentityUnavailable
	}
	if err := vault.BackupIsolatedClaude(root, "saved"); err != nil {
		t.Fatal(err)
	}
	if verificationCalls != 0 {
		t.Fatalf("cached expired credential triggered %d online verification attempts", verificationCalls)
	}
	assertIsolatedSavedBinding(t, vault, "saved", binding)
	assertIsolatedSnapshot(t, vault, "saved", files, &binding.Identity)
	assertIsolatedUnchanged(t, root, files)
	if err := cacheBefore.unchanged(); err != nil {
		t.Fatalf("source identity cache was modified: %v", err)
	}
}

func TestBackupIsolatedClaudeUsesCallerVerifierForFreshSource(t *testing.T) {
	root, vault, files := isolatedClaudeFixture(t)
	configDir := filepath.Join(root, "xdg_config", "claude-code")
	files[".credentials.json"] = fmt.Sprintf(`{"claudeAiOauth":{"accessToken":"fresh-isolated-access","refreshToken":"fresh-isolated-refresh","expiresAt":%d,"scopes":["user:inference","user:profile"]}}`, time.Now().Add(time.Hour).UnixMilli())
	files[".claude.json"] = `{"oauthAccount":{"accountUuid":"new-id","organizationUuid":"org-personal","organizationName":"Personal","emailAddress":"new@example.test"},"hasCompletedOnboarding":true,"numStartups":7}`
	for _, name := range []string{".credentials.json", ".claude.json"} {
		putIsolatedTestFile(t, filepath.Join(configDir, name), files[name])
	}
	binding := isolatedClaudeTeamBinding(t, files[".credentials.json"])
	verificationCalls := 0
	vault.ClaudeIdentityVerifier = func(_ context.Context, captured []byte) (*identity.ClaudeIdentityBinding, error) {
		verificationCalls++
		if !bytes.Equal(captured, []byte(files[".credentials.json"])) {
			t.Fatal("prepared backup verified a different credential generation")
		}
		return binding, nil
	}
	if err := vault.BackupIsolatedClaude(root, "saved"); err != nil {
		t.Fatal(err)
	}
	if verificationCalls != 1 {
		t.Fatalf("isolated snapshot did not use the caller verifier exactly once: %d", verificationCalls)
	}
	assertIsolatedSavedBinding(t, vault, "saved", binding)
	assertIsolatedSnapshot(t, vault, "saved", files, &binding.Identity)
	assertIsolatedUnchanged(t, root, files)
	if _, err := os.Lstat(filepath.Join(configDir, identity.ClaudeIdentityCacheFile)); !os.IsNotExist(err) {
		t.Fatalf("import mutated the isolated source by writing an identity cache: %v", err)
	}
}

func TestBackupIsolatedClaudeNeedsNoLegacyAccountLabel(t *testing.T) {
	for _, legacy := range []string{"absent", "empty", "preferences"} {
		for _, verified := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/verified=%t", legacy, verified), func(t *testing.T) {
				root, vault, files := isolatedClaudeFixture(t)
				config := filepath.Join(root, "xdg_config", "claude-code")
				state := filepath.Join(config, ".claude.json")
				switch legacy {
				case "absent":
					if err := os.Rename(state, state+".previous"); err != nil {
						t.Fatal(err)
					}
					delete(files, ".claude.json")
				case "empty":
					files[".claude.json"] = `{}`
				case "preferences":
					files[".claude.json"] = `{"hasCompletedOnboarding":true,"numStartups":7}`
				}
				if legacy != "absent" {
					putIsolatedTestFile(t, state, files[".claude.json"])
				}
				var binding *identity.ClaudeIdentityBinding
				if verified {
					files[".credentials.json"] = fmt.Sprintf(`{"claudeAiOauth":{"accessToken":"unlabelled-access","refreshToken":"unlabelled-refresh","expiresAt":%d}}`, time.Now().Add(time.Hour).UnixMilli())
					putIsolatedTestFile(t, filepath.Join(config, ".credentials.json"), files[".credentials.json"])
					binding = isolatedClaudeTeamBinding(t, files[".credentials.json"])
				}
				verifications := 0
				vault.ClaudeIdentityVerifier = func(_ context.Context, data []byte) (*identity.ClaudeIdentityBinding, error) {
					verifications++
					if string(data) != files[".credentials.json"] {
						t.Fatal("verification did not use the selected unlabelled grant")
					}
					if !verified {
						// The injected strategy models the default verifier's local
						// expired-token result; no provider request can supply proof.
						return nil, identity.ErrClaudeTokenExpired
					}
					return binding, nil
				}
				before, err := readIsolatedSourceFile(state, false, MaxSettingsDocumentBytes)
				if err != nil {
					t.Fatal(err)
				}
				if err := vault.BackupIsolatedClaude(root, "saved"); err != nil {
					t.Fatalf("valid modern login required an unrelated account label: %v", err)
				}
				if err := before.unchanged(); err != nil {
					t.Fatalf("snapshot created or rewrote source legacy state: %v", err)
				}
				assertIsolatedUnchanged(t, root, files)
				if verified {
					if verifications != 1 {
						t.Fatalf("wanted one captured-grant verification, got %d", verifications)
					}
					assertIsolatedSavedBinding(t, vault, "saved", binding)
				} else {
					if verifications != 1 {
						t.Fatalf("unverified grant bypassed the shared verification strategy: %d calls", verifications)
					}
					data, err := os.ReadFile(vault.BackupPath("claude", "saved", "meta.json"))
					if err != nil {
						t.Fatal(err)
					}
					var metadata map[string]json.RawMessage
					if err := json.Unmarshal(data, &metadata); err != nil {
						t.Fatal(err)
					}
					for _, field := range []string{"identity", "identity_keys", "claude_identity"} {
						if _, present := metadata[field]; present {
							t.Fatalf("unverified grant acquired %s", field)
						}
					}
				}
			})
		}
	}
}

func TestBackupIsolatedClaudeStoredKeySelection(t *testing.T) {
	for _, layout := range []string{"xdg", "legacy"} {
		for _, document := range []string{"auth.json", "settings.json", ".claude.json"} {
			t.Run(layout+"/"+document, func(t *testing.T) {
				root := filepath.Join(t.TempDir(), "profiles", "claude", "source")
				putIsolatedTestFile(t, filepath.Join(root, "profile.json"), `{"provider":"claude","name":"source","auth_mode":"api-key"}`)
				config := filepath.Join(root, "xdg_config", "claude-code")
				if layout == "legacy" {
					config = filepath.Join(root, "home", ".claude")
				}
				key := `{"api_key":"synthetic-stored-key"}`
				if document == "settings.json" {
					key = `{"env":{"ANTHROPIC_API_KEY":"synthetic-stored-key"},"model":"opus"}`
				} else if document == ".claude.json" {
					key = `{"primaryApiKey":"synthetic-stored-key","numStartups":3}`
				}
				path := filepath.Join(config, document)
				if layout == "legacy" && document == ".claude.json" {
					path = filepath.Join(root, "home", ".claude.json")
				}
				putIsolatedTestFile(t, path, key)
				source, err := readIsolatedSourceFile(path, true, MaxSettingsDocumentBytes)
				if err != nil {
					t.Fatal(err)
				}
				t.Setenv("ANTHROPIC_API_KEY", "unrelated-ambient-key")
				vault := NewVault(filepath.Join(t.TempDir(), "vault"))
				vault.ClaudeIdentityVerifier = func(context.Context, []byte) (*identity.ClaudeIdentityBinding, error) {
					t.Fatal("API-key snapshot invoked OAuth identity verification")
					return nil, nil
				}
				if err := vault.BackupIsolatedClaude(root, "saved"); err != nil {
					t.Fatalf("stored key cannot enter the vault: %v", err)
				}
				if err := source.unchanged(); err != nil {
					t.Fatal(err)
				}
				data, err := os.ReadFile(vault.BackupPath("claude", "saved", document))
				if err != nil {
					t.Fatal(err)
				}
				selected, helper, err := ClaudeStoredAPIKey(map[string][]byte{document: data})
				if err != nil || helper || selected != "synthetic-stored-key" {
					t.Fatalf("snapshot did not preserve the selected stored key: helper=%t, error=%v", helper, err)
				}
			})
		}
	}
}

func TestBackupIsolatedClaudeStoredKeyRefusesUncapturedSelections(t *testing.T) {
	for _, fault := range []string{"helper", "helper-input", "ambient-only", "oauth-cache", "malformed-oauth-cache", "mixed-auth", "empty-primary", "conflicting-key", "route", "workspace", "lowercase-key", "credential-link"} {
		t.Run(fault, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "profiles", "claude", "source")
			putIsolatedTestFile(t, filepath.Join(root, "profile.json"), `{"provider":"claude","name":"source","auth_mode":"api-key"}`)
			config := filepath.Join(root, "xdg_config", "claude-code")
			settings := `{"env":{"ANTHROPIC_API_KEY":"synthetic-selected-key"}}`
			switch fault {
			case "helper":
				settings = `{"apiKeyHelper":"never-execute-synthetic-secret"}`
			case "helper-input":
				settings = `{"apiKeyHelper":"never-execute-synthetic-secret","env":{"ANTHROPIC_API_KEY":"synthetic-selected-key"}}`
			case "ambient-only":
				settings = `{}`
				t.Setenv("ANTHROPIC_API_KEY", "never-capture-synthetic-secret")
			case "oauth-cache":
				putIsolatedTestFile(t, filepath.Join(config, ".credentials.json"), `{"claudeAiOauth":{"accessToken":"unused-access","refreshToken":"unused-refresh"}}`)
			case "malformed-oauth-cache":
				putIsolatedTestFile(t, filepath.Join(config, ".credentials.json"), `{broken`)
			case "mixed-auth":
				putIsolatedTestFile(t, filepath.Join(config, "auth.json"), `{"accessToken":"unused-access","apiKey":"synthetic-selected-key"}`)
			case "empty-primary":
				putIsolatedTestFile(t, filepath.Join(config, "auth.json"), `{}`)
			case "conflicting-key":
				putIsolatedTestFile(t, filepath.Join(config, "auth.json"), `{"apiKey":"never-capture-synthetic-secret"}`)
			case "route":
				settings = `{"env":{"ANTHROPIC_API_KEY":"synthetic-selected-key","ANTHROPIC_BASE_URL":"https://unselected.example.invalid"}}`
			case "workspace":
				settings = `{"env":{"ANTHROPIC_API_KEY":"synthetic-selected-key","ANTHROPIC_WORKSPACE_ID":"other"}}`
			case "lowercase-key":
				settings = `{"env":{"anthropic_api_key":"never-capture-synthetic-secret"}}`
			}
			path := filepath.Join(config, "settings.json")
			putIsolatedTestFile(t, path, settings)
			if fault == "credential-link" {
				if err := os.Rename(path, path+".previous"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(path+".previous", path); err != nil {
					t.Skipf("symlinks unavailable: %v", err)
				}
			}
			vault := NewVault(filepath.Join(t.TempDir(), "vault"))
			err := vault.BackupIsolatedClaude(root, "saved")
			if err == nil {
				t.Fatal("snapshot accepted an unsupported or ambiguous account")
			}
			if strings.Contains(err.Error(), "synthetic-secret") || strings.Contains(err.Error(), "synthetic-selected-key") {
				t.Fatal("snapshot failure exposed saved or ambient credentials")
			}
			if _, err := os.Lstat(vault.ProfilePath("claude", "saved")); !os.IsNotExist(err) {
				t.Fatalf("rejected source published a vault account: %v", err)
			}
		})
	}
}

func TestBackupIsolatedClaudeStoredKeyGuardsPublication(t *testing.T) {
	for _, change := range []string{"key", "oauth-created", "legacy-state-created", "registration", "layout-replaced", "locked"} {
		t.Run(change, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "profiles", "claude", "source")
			putIsolatedTestFile(t, filepath.Join(root, "profile.json"), `{"provider":"claude","name":"source","auth_mode":"api-key"}`)
			config := filepath.Join(root, "xdg_config", "claude-code")
			putIsolatedTestFile(t, filepath.Join(config, "settings.json"), `{"env":{"ANTHROPIC_API_KEY":"selected-key"}}`)
			vault := NewVault(filepath.Join(t.TempDir(), "vault"))
			err := vault.backupIsolated("claude", root, "saved", func(prepared *Vault, files AuthFileSet, name string) error {
				if err := prepared.BackupWithOptions(files, name, BackupOptions{}); err != nil {
					return err
				}
				switch change {
				case "key":
					putIsolatedTestFile(t, filepath.Join(config, "settings.json"), `{"env":{"ANTHROPIC_API_KEY":"changed-key"}}`)
				case "oauth-created":
					putIsolatedTestFile(t, filepath.Join(config, ".credentials.json"), `{"claudeAiOauth":{"accessToken":"new-access","refreshToken":"new-refresh"}}`)
				case "legacy-state-created":
					putIsolatedTestFile(t, filepath.Join(config, ".claude.json"), `{"primaryApiKey":"different-key"}`)
				case "registration":
					putIsolatedTestFile(t, filepath.Join(root, "profile.json"), `{"provider":"claude","name":"source","auth_mode":"oauth"}`)
				case "layout-replaced":
					if err := os.Rename(config, config+".previous"); err != nil {
						return err
					}
					putIsolatedTestFile(t, filepath.Join(config, "settings.json"), `{"env":{"ANTHROPIC_API_KEY":"selected-key"}}`)
				case "locked":
					putIsolatedTestFile(t, filepath.Join(root, ".lock"), `{"pid":1}`)
				}
				return nil
			})
			if err == nil {
				t.Fatal("changed API-key source was published")
			}
			if _, err := os.Lstat(vault.ProfilePath("claude", "saved")); !os.IsNotExist(err) {
				t.Fatalf("source conflict left a published snapshot: %v", err)
			}
		})
	}
}

func TestBackupIsolatedClaudeRejectsInvalidSources(t *testing.T) {
	for _, fault := range []string{"missing-credentials", "malformed-credentials", "malformed-settings", "null-settings", "no-refresh", "locked", "metadata-redirect", "metadata-malformed", "credential-link", "identity-link", "directory-link"} {
		t.Run(fault, func(t *testing.T) {
			root, vault, _ := isolatedClaudeFixture(t)
			config := filepath.Join(root, "xdg_config", "claude-code")
			switch fault {
			case "missing-credentials":
				if err := os.Rename(filepath.Join(config, ".credentials.json"), filepath.Join(config, ".credentials.json.old")); err != nil {
					t.Fatal(err)
				}
			case "malformed-credentials":
				putIsolatedTestFile(t, filepath.Join(config, ".credentials.json"), "{")
			case "malformed-settings":
				putIsolatedTestFile(t, filepath.Join(config, "settings.json"), "[]")
			case "null-settings":
				putIsolatedTestFile(t, filepath.Join(config, "settings.json"), "null")
			case "no-refresh":
				putIsolatedTestFile(t, filepath.Join(config, ".credentials.json"), `{"claudeAiOauth":{"accessToken":"access"}}`)
			case "locked":
				putIsolatedTestFile(t, filepath.Join(root, ".lock"), `{"pid":1}`)
			case "metadata-redirect":
				putIsolatedTestFile(t, filepath.Join(root, "profile.json"), `{"provider":"claude","name":"new-account","base_path":"/somewhere/else"}`)
			case "metadata-malformed":
				putIsolatedTestFile(t, filepath.Join(root, "profile.json"), "{")
			case "credential-link", "identity-link", "directory-link":
				path := filepath.Join(config, ".credentials.json")
				if fault == "identity-link" {
					path = filepath.Join(config, ".claude.json")
				} else if fault == "directory-link" {
					path = config
				}
				if err := os.Rename(path, path+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(path+".old", path); err != nil {
					t.Skipf("symlinks unavailable: %v", err)
				}
			}
			if err := vault.BackupIsolatedClaude(root, "saved"); err == nil {
				t.Fatal("invalid source accepted")
			}
			if _, err := os.Lstat(vault.ProfilePath("claude", "saved")); !os.IsNotExist(err) {
				t.Fatalf("failed import published a profile: %v", err)
			}
		})
	}
}

func TestBackupIsolatedClaudeNoOverwrite(t *testing.T) {
	root, vault, files := isolatedClaudeFixture(t)
	if err := vault.BackupIsolatedClaude(root, "saved"); err != nil {
		t.Fatal(err)
	}
	before, err := readIsolatedSourceFile(vault.BackupPath("claude", "saved", ".credentials.json"), true, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.BackupIsolatedClaude(root, "saved"); !errors.Is(err, os.ErrExist) {
		t.Fatalf("duplicate did not fail with ErrExist: %v", err)
	}
	if err := before.unchanged(); err != nil {
		t.Fatal(err)
	}
	assertIsolatedUnchanged(t, root, files)
	for _, name := range []string{"", "../escape", "_original"} {
		if err := vault.BackupIsolatedClaude(root, name); err == nil {
			t.Fatalf("unsafe target accepted: %q", name)
		}
	}
}

func TestBackupIsolatedClaudePublicationRaces(t *testing.T) {
	for _, fault := range []string{"token-refresh", "account-change", "optional-created", "source-replaced", "source-locked", "destination-created", "prepare-failure"} {
		t.Run(fault, func(t *testing.T) {
			root, vault, _ := isolatedClaudeFixture(t)
			config := filepath.Join(root, "xdg_config", "claude-code")
			if fault == "optional-created" {
				if err := os.Rename(filepath.Join(config, "settings.json"), filepath.Join(config, "settings.json.old")); err != nil {
					t.Fatal(err)
				}
			}
			err := vault.backupIsolated("claude", root, "saved", func(prepared *Vault, files AuthFileSet, name string) error {
				if err := prepared.BackupWithOptions(files, name, BackupOptions{}); err != nil {
					return err
				}
				switch fault {
				case "token-refresh":
					putIsolatedTestFile(t, filepath.Join(config, ".credentials.json"), `{"claudeAiOauth":{"accessToken":"rotated","refreshToken":"rotated-renewal"}}`)
				case "account-change":
					putIsolatedTestFile(t, filepath.Join(config, ".claude.json"), `{"oauthAccount":{"emailAddress":"changed@example.test"}}`)
				case "optional-created":
					putIsolatedTestFile(t, filepath.Join(config, "settings.json"), `{"model":"sonnet"}`)
				case "source-replaced":
					if err := os.Rename(config, config+".old"); err != nil {
						return err
					}
					if err := os.Mkdir(config, 0700); err != nil {
						return err
					}
				case "source-locked":
					putIsolatedTestFile(t, filepath.Join(root, ".lock"), `{"pid":1}`)
				case "destination-created":
					if err := os.Mkdir(vault.ProfilePath("claude", "saved"), 0700); err != nil {
						return err
					}
				case "prepare-failure":
					return errors.New("injected preparation failure")
				}
				return nil
			})
			if err == nil {
				t.Fatal("racy source/destination was published")
			}
			if fault == "destination-created" {
				if !errors.Is(err, os.ErrExist) {
					t.Fatalf("concurrent target not protected: %v", err)
				}
				entries, err := os.ReadDir(vault.ProfilePath("claude", "saved"))
				if err != nil || len(entries) != 0 {
					t.Fatalf("concurrent empty destination replaced: %v", err)
				}
			} else if _, err := os.Lstat(vault.ProfilePath("claude", "saved")); !os.IsNotExist(err) {
				t.Fatalf("failed import published a destination: %v", err)
			}
		})
	}
}

func TestBackupIsolatedClaudeConcurrentImports(t *testing.T) {
	root, vault, files := isolatedClaudeFixture(t)
	var wg sync.WaitGroup
	errorsSeen := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errorsSeen <- NewVault(vault.BasePath()).BackupIsolatedClaude(root, "saved")
		}()
	}
	wg.Wait()
	close(errorsSeen)
	succeeded, existed := 0, 0
	for err := range errorsSeen {
		if err == nil {
			succeeded++
		} else if errors.Is(err, os.ErrExist) {
			existed++
		} else {
			t.Fatal(err)
		}
	}
	if succeeded != 1 || existed != 1 {
		t.Fatalf("expected one publication and one refusal, got %d/%d", succeeded, existed)
	}
	assertIsolatedUnchanged(t, root, files)
}
