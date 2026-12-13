// Package provider defines the interface and common types for AI CLI provider adapters.
package provider

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/keychain"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/testutil"
)

// testProvider is a minimal Provider implementation for testing the Registry.
type testProvider struct {
	id          string
	displayName string
	defaultBin  string
	envVars     map[string]string
	envErr      error
}

func (p *testProvider) ID() string                     { return p.id }
func (p *testProvider) DisplayName() string            { return p.displayName }
func (p *testProvider) DefaultBin() string             { return p.defaultBin }
func (p *testProvider) SupportedAuthModes() []AuthMode { return []AuthMode{AuthModeOAuth} }
func (p *testProvider) AuthFiles() []AuthFileSpec      { return nil }
func (p *testProvider) PrepareProfile(ctx context.Context, prof *profile.Profile) error {
	return nil
}
func (p *testProvider) Env(ctx context.Context, prof *profile.Profile) (map[string]string, error) {
	return p.envVars, p.envErr
}

func TestCredentialEnvironmentSelectsProviderAccount(t *testing.T) {
	for _, tc := range []struct {
		provider string
		mode     AuthMode
		removed  []string
		retained []string
	}{
		{"claude", AuthModeOAuth, []string{"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_SECURESTORAGE_CONFIG_DIR", "CLAUDE_CODE_USE_BEDROCK", "ANTHROPIC_PROFILE"}, []string{"OPENAI_API_KEY", "ANTHROPIC_MODEL", "HTTPS_PROXY"}},
		{"claude", AuthModeAPIKey, []string{"CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_SECURESTORAGE_CONFIG_DIR", "CLAUDE_CODE_USE_VERTEX"}, []string{"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL"}},
		{"codex", AuthModeOAuth, []string{"OPENAI_API_KEY", "CODEX_API_KEY", "OPENAI_BASE_URL", "CODEX_ACCESS_TOKEN", "OPENAI_FEDERATION_RULE_ID", "OPENAI_IDENTITY_TOKEN_FILE", "OPENAI_WORKLOAD_IDENTITY_CONTEXT"}, []string{"ANTHROPIC_API_KEY", "GEMINI_API_KEY", "HTTPS_PROXY"}},
		{"codex", AuthModeDeviceCode, []string{"OPENAI_API_KEY", "CODEX_API_KEY", "OPENAI_BASE_URL", "CODEX_ACCESS_TOKEN", "OPENAI_FEDERATION_RULE_ID", "OPENAI_IDENTITY_TOKEN_FILE", "OPENAI_WORKLOAD_IDENTITY_CONTEXT"}, []string{"ANTHROPIC_API_KEY", "GEMINI_API_KEY"}},
		{"codex", AuthModeAPIKey, []string{"CODEX_ACCESS_TOKEN", "OPENAI_FEDERATION_RULE_ID", "OPENAI_IDENTITY_TOKEN_FILE", "OPENAI_WORKLOAD_IDENTITY_CONTEXT"}, []string{"OPENAI_API_KEY", "CODEX_API_KEY", "OPENAI_BASE_URL"}},
		{"gemini", AuthModeOAuth, []string{"GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_APPLICATION_CREDENTIALS", "GOOGLE_GENAI_USE_VERTEXAI", "GOOGLE_GENAI_USE_GCA"}, []string{"ANTHROPIC_API_KEY", "GOOGLE_CLOUD_PROJECT"}},
		{"agy", AuthModeOAuth, []string{"GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_APPLICATION_CREDENTIALS", "GOOGLE_GENAI_USE_VERTEXAI", "GOOGLE_GENAI_USE_GCA"}, []string{"ANTHROPIC_API_KEY", "GOOGLE_CLOUD_PROJECT", "GEMINI_HOME"}},
		{"gemini", AuthModeAPIKey, []string{"GOOGLE_APPLICATION_CREDENTIALS", "GOOGLE_GENAI_USE_VERTEXAI", "GOOGLE_GENAI_USE_GCA"}, []string{"GEMINI_API_KEY", "GOOGLE_API_KEY"}},
		{"gemini", AuthModeVertexADC, []string{"GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_APPLICATION_CREDENTIALS", "GOOGLE_GENAI_USE_VERTEXAI", "GOOGLE_GENAI_USE_GCA"}, []string{"GOOGLE_CLOUD_PROJECT"}},
		{"grok", AuthModeOAuth, []string{"GROK_AUTH", "GROK_AUTH_PATH", "GROK_DEPLOYMENT_KEY", "XAI_API_KEY", "XAI_API_TOKEN"}, []string{"OPENAI_API_KEY", "ANTHROPIC_API_KEY"}},
		{"cursor", AuthModeOAuth, []string{"CURSOR_API_KEY", "CURSOR_AUTH_TOKEN"}, []string{"OPENAI_API_KEY", "ANTHROPIC_API_KEY"}},
		{"cursor", AuthModeAPIKey, []string{"CURSOR_AUTH_TOKEN"}, []string{"CURSOR_API_KEY"}},
		{"unknown", AuthModeOAuth, nil, []string{"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY"}},
	} {
		t.Run(tc.provider+"/"+string(tc.mode), func(t *testing.T) {
			inherited := []string{"PATH=/tool/path", "HOME=/host", "EDITOR=vim"}
			for _, key := range append(append([]string{}, tc.removed...), tc.retained...) {
				inherited = append(inherited, key+"=synthetic-ambient")
			}
			changes := credentialEnvironmentForOS(tc.provider, tc.mode, map[string]string{"HOME": "/selected"}, "linux")
			got := environmentTestMap(mergeEnvironmentForOS(inherited, changes, nil, "linux"))
			for _, key := range tc.removed {
				if _, exists := got[key]; exists {
					t.Errorf("inherited credential override %s survived", key)
				}
			}
			for _, key := range tc.retained {
				if got[key] != "synthetic-ambient" {
					t.Errorf("documented or unrelated input %s was removed", key)
				}
			}
			if got["HOME"] != "/selected" || got["EDITOR"] != "vim" || got["PATH"] != "/tool/path" {
				t.Fatalf("profile paths/tool environment changed: %+v", got)
			}
		})
	}
}

func TestAgyStorageSelectionFollowsTheChildHome(t *testing.T) {
	t.Setenv(AgyFileStorageEnv, "0")
	home := t.TempDir()
	for _, tc := range []struct {
		tool string
		set  map[string]string
		want string
	}{
		{"agy", map[string]string{"HOME": home, "GEMINI_HOME": filepath.Join(home, ".gemini")}, "1"},
		{"agy", nil, "0"},
		{"gemini", map[string]string{"HOME": home, "GEMINI_HOME": filepath.Join(home, ".gemini")}, "0"},
	} {
		changes := CredentialEnvironment(tc.tool, AuthModeOAuth, tc.set)
		child := environmentTestMap(MergeEnvironment(os.Environ(), changes, nil))
		if child[AgyFileStorageEnv] != tc.want {
			t.Fatalf("%s selected file storage %q, want %q", tc.tool, child[AgyFileStorageEnv], tc.want)
		}
	}
	if got := os.Getenv(AgyFileStorageEnv); got != "0" {
		t.Fatalf("parent storage selection changed to %q", got)
	}
}

func TestNativeAgyLaunchUsesSelectedTokenStorage(t *testing.T) {
	const fileToken = `{"auth_method":"oauth","id_token_email":"file@example.com","token":"synthetic-file-login"}`
	const desktopToken = `{"auth_method":"oauth","id_token_email":"desktop@example.com","token":"synthetic-desktop-login"}`
	for _, tc := range []struct {
		name         string
		homeOverride string
		disabled     bool
		forceFile    string
		wantKeychain bool
	}{
		{name: "explicit default home", homeOverride: "default", forceFile: "0"},
		{name: "explicit custom home", homeOverride: "custom", forceFile: "0"},
		{name: "bridge disabled", disabled: true, forceFile: "0"},
		{name: "forced file", forceFile: "1"},
		{name: "normalized true", forceFile: "  TrUe \t"},
		{name: "normalized yes", forceFile: "YeS"},
		{name: "normalized on", forceFile: " On "},
		{name: "default keychain", wantKeychain: true},
		{name: "file storage false", forceFile: "0", wantKeychain: true},
	} {
		for _, locked := range []bool{false, true} {
			if tc.wantKeychain && locked {
				continue
			}
			name := tc.name + "/readable keychain"
			if locked {
				name = tc.name + "/locked keychain"
			}
			t.Run(name, func(t *testing.T) {
				items := testutil.FakeKeychain(t)
				home := t.TempDir()
				t.Setenv("HOME", home)
				t.Setenv("GEMINI_HOME", "")
				t.Setenv(AgyFileStorageEnv, tc.forceFile)
				t.Setenv("EDITOR", "nano")
				geminiHome := filepath.Join(home, ".gemini")
				if tc.homeOverride == "custom" {
					geminiHome = filepath.Join(home, "custom-gemini")
				}
				if tc.homeOverride != "" {
					t.Setenv("GEMINI_HOME", geminiHome)
				}
				if tc.disabled {
					t.Setenv("CAAM_KEYCHAIN", "0")
				}
				if locked {
					t.Setenv("CAAM_FAKE_KEYCHAIN_LOCKED", "1")
				}
				storedDesktop := string(keychain.EncodeGoKeyringSecret([]byte(desktopToken)))
				testutil.FakeKeychainStore(t, items, keychain.AgyService, keychain.AgyAccount, storedDesktop)
				tokenPath := filepath.Join(geminiHome, "antigravity-cli", "antigravity-oauth-token")
				if err := os.MkdirAll(filepath.Dir(tokenPath), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(tokenPath, []byte(fileToken), 0600); err != nil {
					t.Fatal(err)
				}
				selected, err := authfile.CaptureLiveIdentity(authfile.AntigravityAuthFiles())
				if err != nil || selected == nil {
					t.Fatalf("capture selected native login: %v", err)
				}
				parent := os.Environ()
				for _, managed := range []bool{false, true} {
					var expected *authfile.AccountIdentity
					if managed {
						expected = selected
					}
					explicit := map[string]string{"EDITOR": "vim"}
					plan, err := NativeEnvironment(context.Background(), "agy", home, expected, explicit)
					if err != nil {
						t.Fatalf("native launch (managed=%v): %v", managed, err)
					}
					child := environmentTestMap(MergeEnvironment(parent, plan.Environment, explicit))
					wantFlag := "1"
					if tc.wantKeychain {
						wantFlag = tc.forceFile
					}
					if child[AgyFileStorageEnv] != wantFlag {
						t.Fatalf("native launch (managed=%v) selected child storage %q, want %q", managed, child[AgyFileStorageEnv], wantFlag)
					}
					if child["EDITOR"] != "vim" || child["HOME"] != home || child["GEMINI_HOME"] != os.Getenv("GEMINI_HOME") {
						t.Fatal("native storage selection changed the child home or lost unrelated caller input")
					}
					if plan.ExplicitOverride || managed && !selected.SameCredential(plan.Identity) || !managed && plan.Identity != nil {
						t.Fatal("native launch lost its account attribution")
					}
					if err := plan.CheckUnchanged(context.Background()); err != nil {
						t.Fatalf("unchanged native login refused: %v", err)
					}
				}
				if !reflect.DeepEqual(os.Environ(), parent) {
					t.Fatal("native launch changed the parent environment")
				}
				if data, err := os.ReadFile(tokenPath); err != nil || string(data) != fileToken {
					t.Fatal("native launch replaced the file login with desktop credentials")
				}
				if data, ok := testutil.FakeKeychainRead(t, items, keychain.AgyService); !ok || data != storedDesktop {
					t.Fatal("native launch modified the separate desktop login")
				}
			})
		}
	}
}

func TestNativeAgyStorageOverrideKeepsCallerPriorityWithoutAttribution(t *testing.T) {
	const token = `{"auth_method":"oauth","token":"synthetic-native-login"}`
	for _, tc := range []struct {
		name     string
		parent   string
		explicit string
	}{
		{name: "file to keychain", parent: "1", explicit: "0"},
		{name: "file to default", parent: "1", explicit: ""},
		{name: "keychain to file", parent: "", explicit: "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			items := testutil.FakeKeychain(t)
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("GEMINI_HOME", "")
			t.Setenv(AgyFileStorageEnv, tc.parent)
			stored := string(keychain.EncodeGoKeyringSecret([]byte(token)))
			testutil.FakeKeychainStore(t, items, keychain.AgyService, keychain.AgyAccount, stored)
			tokenPath := filepath.Join(home, ".gemini", "antigravity-cli", "antigravity-oauth-token")
			if err := os.MkdirAll(filepath.Dir(tokenPath), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(tokenPath, []byte(token), 0600); err != nil {
				t.Fatal(err)
			}
			selected, err := authfile.CaptureLiveIdentity(authfile.AntigravityAuthFiles())
			if err != nil || selected == nil {
				t.Fatalf("capture native login: %v", err)
			}
			// The explicit child selects its own backend. An unavailable native
			// backend must not block it or lend it the previous account's identity.
			t.Setenv("CAAM_FAKE_KEYCHAIN_LOCKED", "1")
			parent := os.Environ()
			explicit := map[string]string{AgyFileStorageEnv: tc.explicit, "EDITOR": "vim"}
			plan, err := NativeEnvironment(context.Background(), "agy", home, selected, explicit)
			if err != nil {
				t.Fatalf("explicit storage launch: %v", err)
			}
			if !plan.ExplicitOverride || plan.Identity != nil || plan.nativeSnapshot != nil {
				t.Fatal("explicit child storage was attributed to the native account")
			}
			child := environmentTestMap(MergeEnvironment(parent, plan.Environment, explicit))
			if value, present := child[AgyFileStorageEnv]; !present || value != tc.explicit || child["EDITOR"] != "vim" {
				t.Fatal("explicit child storage lost final priority")
			}
			if err := plan.CheckUnchanged(context.Background()); err != nil {
				t.Fatalf("explicit child was bound to the unavailable native keychain: %v", err)
			}
			if !reflect.DeepEqual(os.Environ(), parent) {
				t.Fatal("explicit launch changed the parent environment")
			}
			if data, err := os.ReadFile(tokenPath); err != nil || string(data) != token {
				t.Fatal("explicit storage selection modified native credentials")
			}
			if data, ok := testutil.FakeKeychainRead(t, items, keychain.AgyService); !ok || data != stored {
				t.Fatal("explicit storage selection modified the desktop login")
			}
		})
	}
}

func TestNativeAgyLaunchRejectsChangedStorageAuthority(t *testing.T) {
	testutil.FakeKeychain(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("GEMINI_HOME", "")
	t.Setenv(AgyFileStorageEnv, "1")
	const token = `{"auth_method":"oauth","token":"synthetic-selected-login"}`
	tokenPath := filepath.Join(home, ".gemini", "antigravity-cli", "antigravity-oauth-token")
	if err := os.MkdirAll(filepath.Dir(tokenPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokenPath, []byte(token), 0600); err != nil {
		t.Fatal(err)
	}
	selected, err := authfile.CaptureLiveIdentity(authfile.AntigravityAuthFiles())
	if err != nil || selected == nil {
		t.Fatalf("capture native login: %v", err)
	}
	plan, err := NativeEnvironment(context.Background(), "agy", home, selected, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The empty keychain falls back to identical file bytes, but it is a
	// different storage authority from the one captured for this launch.
	t.Setenv(AgyFileStorageEnv, "0")
	if err := plan.CheckUnchanged(context.Background()); err == nil {
		t.Fatal("native launch accepted a changed credential backend")
	}
	if data, err := os.ReadFile(tokenPath); err != nil || string(data) != token {
		t.Fatal("storage-change refusal modified the file credential")
	}
}

func TestNativeGeminiEnvironmentPreservesExplicitCallerPriority(t *testing.T) {
	root := t.TempDir()
	t.Setenv("GEMINI_HOME", "")
	t.Setenv("GEMINI_CLI_HOME", root)
	t.Setenv("GEMINI_CLI_SYSTEM_SETTINGS_PATH", filepath.Join(root, "system", "settings.json"))
	t.Setenv("GEMINI_CLI_SYSTEM_DEFAULTS_PATH", "")
	dir := filepath.Join(root, ".gemini")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("GEMINI_API_KEY=synthetic-selected\n"), 0600); err != nil {
		t.Fatal(err)
	}
	plan, err := NativeEnvironment(context.Background(), "gemini", root, nil, map[string]string{"EDITOR": "vim"})
	if err != nil {
		t.Fatal(err)
	}
	if plan.Identity == nil || plan.Gemini == nil || plan.ExplicitOverride {
		t.Fatal("unrelated caller input discarded the selected native account")
	}
	inherited := []string{"GEMINI_API_KEY=synthetic-ambient", "GOOGLE_CLOUD_ACCESS_TOKEN=synthetic-bearer", "ANTHROPIC_API_KEY=other-tool", "EDITOR=nano"}
	got := environmentTestMap(MergeEnvironment(inherited, plan.Environment, map[string]string{"EDITOR": "vim"}))
	if got["GEMINI_API_KEY"] != "synthetic-selected" || got["GOOGLE_CLOUD_ACCESS_TOKEN"] != "" || got["EDITOR"] != "vim" || got["ANTHROPIC_API_KEY"] != "other-tool" {
		t.Fatal("native launch did not preserve selected account and unrelated caller environment")
	}
	for _, key := range []string{"GEMINI_API_KEY", "GOOGLE_CLOUD_ACCESS_TOKEN", "GEMINI_CLI_HOME", "GEMINI_CLI_SYSTEM_SETTINGS_PATH", "GEMINI_FORCE_ENCRYPTED_FILE_STORAGE"} {
		t.Run(key, func(t *testing.T) {
			explicit := map[string]string{key: "synthetic-explicit"}
			plan, err := NativeEnvironment(context.Background(), "gemini", root, nil, explicit)
			if err != nil {
				t.Fatal(err)
			}
			if !plan.ExplicitOverride || plan.Identity != nil || plan.Gemini != nil {
				t.Fatal("explicit authentication override was attributed to the native saved account")
			}
			got := environmentTestMap(MergeEnvironment(inherited, plan.Environment, explicit))
			if got[key] != explicit[key] || got["ANTHROPIC_API_KEY"] != "other-tool" {
				t.Fatal("explicit caller input lost final priority")
			}
		})
	}
	if !GeminiExplicitAuthOverride(map[string]string{"GEMINI_API_KEY": ""}) {
		t.Fatal("empty explicit assignment lost its native dotenv significance")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := NativeEnvironment(ctx, "gemini", root, nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled launch resolved credentials: %v", err)
	}
}

func TestNativeManagedLaunchRetainsSelectedCredentialAuthority(t *testing.T) {
	for _, providerID := range []string{"claude", "codex"} {
		for _, change := range []string{"unchanged", "renewed credential", "missing credential", "changed home", "changed store"} {
			if change == "changed store" && providerID != "codex" {
				continue
			}
			t.Run(providerID+"/"+change, func(t *testing.T) {
				root := t.TempDir()
				t.Setenv("HOME", root)
				t.Setenv("CAAM_KEYCHAIN", "0")
				variable, filename := "CODEX_HOME", "auth.json"
				credential := []byte(`{"tokens":{"access_token":"synthetic-old","refresh_token":"synthetic-family","account_id":"workspace"}}`)
				renewed := []byte(`{"tokens":{"access_token":"synthetic-new","refresh_token":"synthetic-family","account_id":"workspace"}}`)
				if providerID == "claude" {
					variable, filename = "CLAUDE_CONFIG_DIR", ".credentials.json"
					credential = []byte(`{"claudeAiOauth":{"accessToken":"synthetic-old","refreshToken":"synthetic-family","expiresAt":2000000000000}}`)
					renewed = []byte(`{"claudeAiOauth":{"accessToken":"synthetic-new","refreshToken":"synthetic-family","expiresAt":2000003600000}}`)
				}
				t.Setenv(variable, root)
				path := filepath.Join(root, filename)
				if err := os.WriteFile(path, credential, 0600); err != nil {
					t.Fatal(err)
				}
				fileSet, _ := authfile.GetAuthFileSet(providerID)
				selected, err := authfile.CaptureLiveIdentity(fileSet)
				if err != nil || selected == nil {
					t.Fatalf("capture selected credential: %v", err)
				}
				plan, err := NativeEnvironment(context.Background(), providerID, root, selected, nil)
				if err != nil {
					t.Fatal(err)
				}
				if !selected.SameCredential(plan.Identity) {
					t.Fatal("launch plan did not retain the selected grant")
				}
				switch change {
				case "renewed credential":
					if err := os.WriteFile(path, renewed, 0600); err != nil {
						t.Fatal(err)
					}
				case "missing credential":
					if err := os.Rename(path, path+".previous"); err != nil {
						t.Fatal(err)
					}
				case "changed home":
					other := t.TempDir()
					if err := os.WriteFile(filepath.Join(other, filename), credential, 0600); err != nil {
						t.Fatal(err)
					}
					t.Setenv(variable, other)
				case "changed store":
					if err := os.WriteFile(filepath.Join(root, "config.toml"), []byte("cli_auth_credentials_store = 'keyring'\n"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				err = plan.CheckUnchanged(context.Background())
				if change == "unchanged" {
					if err != nil {
						t.Fatalf("unchanged native launch refused: %v", err)
					}
					return
				}
				if err == nil {
					t.Fatal("changed selected authority remained launchable")
				}
				if change == "renewed credential" {
					if _, err := NativeEnvironment(context.Background(), providerID, root, selected, nil); err == nil {
						t.Fatal("pre-capture grant replacement inherited the prior eligibility")
					}
					current, err := os.ReadFile(path)
					if err != nil || string(current) != string(renewed) {
						t.Fatal("launch refusal overwrote the independent native credential")
					}
				}
			})
		}
	}
}

func TestNativeUnmanagedLaunchDoesNotRequireSavedAuthentication(t *testing.T) {
	t.Setenv("CODEX_HOME", t.TempDir())
	plan, err := NativeEnvironment(context.Background(), "codex", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Identity != nil || plan.CheckUnchanged(context.Background()) != nil {
		t.Fatal("unmanaged native launch was attributed to a saved account")
	}
}

func TestClaudeSavedKeyEnvironmentRemovesInheritedRoutes(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "windows"} {
		t.Run(goos, func(t *testing.T) {
			set := map[string]string{"ANTHROPIC_API_KEY": "synthetic-selected-key"}
			changes := credentialEnvironmentForOS("claude", AuthModeAPIKey, set, goos)
			inherited := []string{"ANTHROPIC_API_KEY=synthetic-ambient-key", "OPENAI_API_KEY=synthetic-unrelated"}
			for _, key := range []string{"ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "ANTHROPIC_CUSTOM_HEADERS"} {
				inherited = append(inherited, key+"=synthetic-ambient")
			}
			got := environmentTestMap(mergeEnvironmentForOS(inherited, changes, nil, goos))
			if got["ANTHROPIC_API_KEY"] != "synthetic-selected-key" || got["OPENAI_API_KEY"] != "synthetic-unrelated" {
				t.Fatal("saved key or unrelated provider input was lost")
			}
			for _, key := range []string{"ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "ANTHROPIC_CUSTOM_HEADERS"} {
				if _, present := got[key]; present {
					t.Errorf("inherited %s could redirect the saved account", key)
				}
			}
			explicit := map[string]string{"ANTHROPIC_API_KEY": "synthetic-explicit-key", "ANTHROPIC_BASE_URL": "https://explicit.invalid"}
			got = environmentTestMap(mergeEnvironmentForOS(inherited, changes, explicit, goos))
			if got["ANTHROPIC_API_KEY"] != explicit["ANTHROPIC_API_KEY"] || got["ANTHROPIC_BASE_URL"] != explicit["ANTHROPIC_BASE_URL"] {
				t.Fatal("explicit caller inputs lost their final priority")
			}
		})
	}
}

func TestCodexSavedKeyEnvironmentRemovesInheritedRoutes(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "windows"} {
		for _, selected := range []string{"OPENAI_API_KEY", "CODEX_API_KEY"} {
			t.Run(goos+"/"+selected, func(t *testing.T) {
				changes := credentialEnvironmentForOS("codex", AuthModeAPIKey, map[string]string{selected: "synthetic-selected-key"}, goos)
				inherited := []string{
					"OPENAI_API_KEY=synthetic-ambient-interactive", "CODEX_API_KEY=synthetic-ambient-exec",
					"OPENAI_BASE_URL=https://ambient.invalid", "ANTHROPIC_API_KEY=synthetic-unrelated",
				}
				if goos == "windows" {
					inherited = append(inherited, "OpenAI_Base_Url=https://mixed-case.invalid", "Codex_Api_Key=synthetic-mixed-case")
				}
				got := environmentTestMap(mergeEnvironmentForOS(inherited, changes, nil, goos))
				if got[selected] != "synthetic-selected-key" || got["ANTHROPIC_API_KEY"] != "synthetic-unrelated" {
					t.Fatal("saved key or unrelated provider input was lost")
				}
				for _, key := range []string{"OPENAI_API_KEY", "CODEX_API_KEY", "OPENAI_BASE_URL"} {
					if key != selected {
						if _, present := got[key]; present {
							t.Errorf("inherited %s could redirect the saved account", key)
						}
					}
				}
				explicit := map[string]string{"OPENAI_API_KEY": "synthetic-explicit-interactive", "CODEX_API_KEY": "synthetic-explicit-exec", "OPENAI_BASE_URL": "https://explicit.invalid"}
				got = environmentTestMap(mergeEnvironmentForOS(inherited, changes, explicit, goos))
				for key, want := range explicit {
					if got[key] != want {
						t.Errorf("explicit caller input %s lost its final priority", key)
					}
				}
			})
		}
	}
}

func TestCodexCredentialEnvironmentExplicitOverrides(t *testing.T) {
	keys := []string{"CODEX_ACCESS_TOKEN", "CODEX_SQLITE_HOME", "OPENAI_FEDERATION_RULE_ID", "OPENAI_IDENTITY_TOKEN_FILE", "OPENAI_WORKLOAD_IDENTITY_CONTEXT"}
	for _, goos := range []string{"linux", "darwin", "windows"} {
		for _, mode := range []AuthMode{AuthModeOAuth, AuthModeDeviceCode, AuthModeAPIKey} {
			t.Run(goos+"/"+string(mode), func(t *testing.T) {
				inherited := []string{"CODEX_HOME=/ambient", "GEMINI_API_KEY=unrelated", "HTTPS_PROXY=http://local-proxy"}
				explicit := map[string]string{}
				for _, key := range keys {
					inherited = append(inherited, key+"=ambient")
					if goos == "windows" {
						// Native Windows lookup is case-insensitive, including
						// aliases whose inherited values happen to be empty.
						key = strings.ToLower(key)
						inherited = append(inherited, key+"=")
					}
					explicit[key] = "caller-selected"
				}
				changes := credentialEnvironmentForOS("codex", mode, map[string]string{"CODEX_HOME": "/selected"}, goos)
				got := environmentTestMap(mergeEnvironmentForOS(inherited, changes, nil, goos))
				for _, key := range keys {
					if _, present := got[key]; present {
						t.Errorf("inherited %s survived the selected profile", key)
					}
				}
				if got["CODEX_HOME"] != "/selected" || got["GEMINI_API_KEY"] != "unrelated" || got["HTTPS_PROXY"] != "http://local-proxy" {
					t.Fatal("selected directory or unrelated environment was changed")
				}
				got = environmentTestMap(mergeEnvironmentForOS(inherited, changes, explicit, goos))
				for _, key := range keys {
					if got[key] != "caller-selected" {
						t.Errorf("explicit %s lost its final priority", key)
					}
				}
			})
		}
	}
}

func TestProfileEnvironmentReadOnlyAndExplicitPriority(t *testing.T) {
	set := map[string]string{"HOME": "/selected", "CLAUDE_CONFIG_DIR": "/selected/config"}
	prov := &testProvider{id: "claude", envVars: set}
	prof := &profile.Profile{AuthMode: string(AuthModeOAuth)}
	changes, err := ProfileEnvironment(context.Background(), prov, prof)
	if err != nil {
		t.Fatal(err)
	}
	changes.Set["ADDED"] = "only-in-plan"
	if _, exists := set["ADDED"]; exists {
		t.Fatal("plan mutated provider's environment map")
	}
	got := environmentTestMap(MergeEnvironment([]string{"ANTHROPIC_API_KEY=ambient", "HOME=/host"}, changes,
		map[string]string{"ANTHROPIC_API_KEY": "explicit", "HOME": "/caller"}))
	if got["ANTHROPIC_API_KEY"] != "explicit" || got["HOME"] != "/caller" {
		t.Fatalf("explicit caller override lost priority: %+v", got)
	}
	wantErr := errors.New("invalid selected credential source")
	prov.envErr = wantErr
	if _, err := ProfileEnvironment(context.Background(), prov, prof); !errors.Is(err, wantErr) {
		t.Fatalf("provider resolution error lost: %v", err)
	}
}

func TestCredentialEnvironmentUnsetsEmptySecureStorageOverride(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "windows"} {
		for _, value := range []string{"", "/other-account"} {
			inherited := []string{"CLAUDE_SECURESTORAGE_CONFIG_DIR=" + value}
			if goos == "windows" {
				inherited = append(inherited, "Claude_SecureStorage_Config_Dir="+value)
			}
			changes := credentialEnvironmentForOS("claude", AuthModeOAuth, map[string]string{"CLAUDE_CONFIG_DIR": "/selected"}, goos)
			got := environmentTestMap(mergeEnvironmentForOS(inherited, changes, nil, goos))
			if _, present := got["CLAUDE_SECURESTORAGE_CONFIG_DIR"]; present {
				t.Fatalf("%s retained an independent credential store", goos)
			}
			if got["CLAUDE_CONFIG_DIR"] != "/selected" {
				t.Fatalf("%s lost the selected config directory", goos)
			}
		}
	}
}

func TestEnvironmentWindowsAliasesAndGlobalPaths(t *testing.T) {
	changes := credentialEnvironmentForOS("claude", AuthModeOAuth, map[string]string{"HOME": `C:\profiles\work`}, "windows")
	input := []string{"Path=C:\\bin", "HOME=C:\\host", "UserProfile=C:\\host", "HOMEDRIVE=C:", "HomePath=\\host", "anthropic_api_key=ambient", "Anthropic_Model=kept"}
	got := environmentTestMap(mergeEnvironmentForOS(input, changes, nil, "windows"))
	if got["HOME"] != `C:\profiles\work` || got["USERPROFILE"] != got["HOME"] || got["ANTHROPIC_MODEL"] != "kept" {
		t.Fatalf("Windows paths or unrelated setting: %+v", got)
	}
	for _, key := range []string{"ANTHROPIC_API_KEY", "HOMEDRIVE", "HOMEPATH"} {
		if _, exists := got[key]; exists {
			t.Errorf("Windows inherited alias %s survived", key)
		}
	}
	explicit := map[string]string{"anthropic_api_key": "caller"}
	merged := mergeEnvironmentForOS(input, changes, explicit, "windows")
	if environmentTestMap(merged)["ANTHROPIC_API_KEY"] != "caller" {
		t.Fatal("case-insensitive explicit credential override lost")
	}
	if !reflect.DeepEqual(merged, mergeEnvironmentForOS(input, changes, explicit, "windows")) {
		t.Fatal("environment merge is nondeterministic")
	}
	global := credentialEnvironmentForOS("claude", AuthModeOAuth, nil, "windows")
	globalEnv := environmentTestMap(mergeEnvironmentForOS(input, global, nil, "windows"))
	if globalEnv["HOME"] != `C:\host` || globalEnv["USERPROFILE"] != `C:\host` {
		t.Fatalf("global vault launch changed home: %+v", globalEnv)
	}
	if _, exists := globalEnv["ANTHROPIC_API_KEY"]; exists {
		t.Fatal("global vault launch kept ambient account override")
	}
}

func environmentTestMap(values []string) map[string]string {
	out := make(map[string]string, len(values))
	for _, value := range values {
		key, value, _ := strings.Cut(value, "=")
		out[key] = value
	}
	return out
}
func (p *testProvider) Login(ctx context.Context, prof *profile.Profile) error  { return nil }
func (p *testProvider) Logout(ctx context.Context, prof *profile.Profile) error { return nil }
func (p *testProvider) Status(ctx context.Context, prof *profile.Profile) (*ProfileStatus, error) {
	return nil, nil
}
func (p *testProvider) ValidateProfile(ctx context.Context, prof *profile.Profile) error {
	return nil
}
func (p *testProvider) DetectExistingAuth() (*AuthDetection, error) {
	return &AuthDetection{Provider: p.id, Found: false}, nil
}
func (p *testProvider) ImportAuth(ctx context.Context, sourcePath string, prof *profile.Profile) ([]string, error) {
	return nil, nil
}
func (p *testProvider) ValidateToken(ctx context.Context, prof *profile.Profile, passive bool) (*ValidationResult, error) {
	return &ValidationResult{
		Provider:  p.id,
		Profile:   prof.Name,
		Valid:     true,
		Method:    "passive",
		CheckedAt: time.Now(),
	}, nil
}

func TestAuthModeConstants(t *testing.T) {
	tests := []struct {
		mode AuthMode
		want string
	}{
		{AuthModeOAuth, "oauth"},
		{AuthModeAPIKey, "api-key"},
		{AuthModeDeviceCode, "device-code"},
		{AuthModeVertexADC, "vertex-adc"},
	}

	for _, tt := range tests {
		t.Run(string(tt.mode), func(t *testing.T) {
			if string(tt.mode) != tt.want {
				t.Errorf("AuthMode = %q, want %q", tt.mode, tt.want)
			}
		})
	}
}

func TestAuthFileSpec(t *testing.T) {
	spec := AuthFileSpec{
		Path:        "/home/user/.codex/auth.json",
		Description: "Codex CLI OAuth token",
		Required:    true,
	}

	if spec.Path != "/home/user/.codex/auth.json" {
		t.Errorf("Path = %q, want %q", spec.Path, "/home/user/.codex/auth.json")
	}

	if spec.Description != "Codex CLI OAuth token" {
		t.Errorf("Description = %q, want %q", spec.Description, "Codex CLI OAuth token")
	}

	if !spec.Required {
		t.Error("Required should be true")
	}
}

func TestProfileStatus(t *testing.T) {
	status := ProfileStatus{
		LoggedIn:    true,
		AccountID:   "user@example.com",
		ExpiresAt:   "2024-12-31",
		LastUsed:    "2024-01-15",
		HasLockFile: false,
		Error:       "",
	}

	if !status.LoggedIn {
		t.Error("LoggedIn should be true")
	}

	if status.AccountID != "user@example.com" {
		t.Errorf("AccountID = %q, want %q", status.AccountID, "user@example.com")
	}

	if status.HasLockFile {
		t.Error("HasLockFile should be false")
	}

	if status.Error != "" {
		t.Errorf("Error should be empty, got %q", status.Error)
	}
}

func TestNewRegistry(t *testing.T) {
	reg := NewRegistry()

	if reg == nil {
		t.Fatal("NewRegistry() returned nil")
	}

	if reg.providers == nil {
		t.Error("providers map should not be nil")
	}

	if len(reg.providers) != 0 {
		t.Errorf("providers should be empty, got %d entries", len(reg.providers))
	}
}

func TestRegistryRegister(t *testing.T) {
	reg := NewRegistry()

	provider := &testProvider{
		id:          "test",
		displayName: "Test Provider",
		defaultBin:  "test-cli",
	}

	reg.Register(provider)

	if len(reg.providers) != 1 {
		t.Errorf("providers len = %d, want 1", len(reg.providers))
	}

	// Verify it's retrievable
	p, ok := reg.Get("test")
	if !ok {
		t.Error("Get() should return true for registered provider")
	}

	if p.ID() != "test" {
		t.Errorf("ID() = %q, want %q", p.ID(), "test")
	}
}

func TestRegistryRegisterOverwrite(t *testing.T) {
	reg := NewRegistry()

	provider1 := &testProvider{
		id:          "test",
		displayName: "Test Provider 1",
		defaultBin:  "test1",
	}

	provider2 := &testProvider{
		id:          "test",
		displayName: "Test Provider 2",
		defaultBin:  "test2",
	}

	reg.Register(provider1)
	reg.Register(provider2)

	// Should overwrite
	if len(reg.providers) != 1 {
		t.Errorf("providers len = %d, want 1", len(reg.providers))
	}

	p, _ := reg.Get("test")
	if p.DisplayName() != "Test Provider 2" {
		t.Errorf("DisplayName() = %q, want %q", p.DisplayName(), "Test Provider 2")
	}
}

func TestRegistryGet(t *testing.T) {
	reg := NewRegistry()

	provider := &testProvider{
		id:          "codex",
		displayName: "Codex CLI",
		defaultBin:  "codex",
	}

	reg.Register(provider)

	t.Run("existing provider", func(t *testing.T) {
		p, ok := reg.Get("codex")
		if !ok {
			t.Error("Get() should return true for existing provider")
		}
		if p == nil {
			t.Error("Get() should return provider")
		}
		if p.ID() != "codex" {
			t.Errorf("ID() = %q, want %q", p.ID(), "codex")
		}
	})

	t.Run("non-existing provider", func(t *testing.T) {
		p, ok := reg.Get("nonexistent")
		if ok {
			t.Error("Get() should return false for non-existing provider")
		}
		if p != nil {
			t.Error("Get() should return nil for non-existing provider")
		}
	})
}

func TestRegistryAll(t *testing.T) {
	reg := NewRegistry()

	// Empty registry
	all := reg.All()
	if len(all) != 0 {
		t.Errorf("All() len = %d, want 0", len(all))
	}

	// Add providers
	providers := []*testProvider{
		{id: "codex", displayName: "Codex", defaultBin: "codex"},
		{id: "claude", displayName: "Claude", defaultBin: "claude"},
		{id: "gemini", displayName: "Gemini", defaultBin: "gemini"},
	}

	for _, p := range providers {
		reg.Register(p)
	}

	all = reg.All()
	if len(all) != 3 {
		t.Errorf("All() len = %d, want 3", len(all))
	}

	// Verify all providers are present (order may vary)
	ids := make(map[string]bool)
	for _, p := range all {
		ids[p.ID()] = true
	}

	for _, expected := range []string{"codex", "claude", "gemini"} {
		if !ids[expected] {
			t.Errorf("All() missing provider %q", expected)
		}
	}
}

func TestRegistryIDs(t *testing.T) {
	reg := NewRegistry()

	// Empty registry
	ids := reg.IDs()
	if len(ids) != 0 {
		t.Errorf("IDs() len = %d, want 0", len(ids))
	}

	// Add providers
	providers := []*testProvider{
		{id: "codex", displayName: "Codex", defaultBin: "codex"},
		{id: "claude", displayName: "Claude", defaultBin: "claude"},
	}

	for _, p := range providers {
		reg.Register(p)
	}

	ids = reg.IDs()
	if len(ids) != 2 {
		t.Errorf("IDs() len = %d, want 2", len(ids))
	}

	// Verify IDs (order may vary)
	idMap := make(map[string]bool)
	for _, id := range ids {
		idMap[id] = true
	}

	if !idMap["codex"] {
		t.Error("IDs() missing 'codex'")
	}

	if !idMap["claude"] {
		t.Error("IDs() missing 'claude'")
	}
}

func TestTestProviderImplementsInterface(t *testing.T) {
	// Compile-time check that testProvider implements Provider
	var _ Provider = (*testProvider)(nil)
}

func TestProviderInterfaceMethods(t *testing.T) {
	provider := &testProvider{
		id:          "test",
		displayName: "Test Provider",
		defaultBin:  "test-cli",
	}

	if provider.ID() != "test" {
		t.Errorf("ID() = %q, want %q", provider.ID(), "test")
	}

	if provider.DisplayName() != "Test Provider" {
		t.Errorf("DisplayName() = %q, want %q", provider.DisplayName(), "Test Provider")
	}

	if provider.DefaultBin() != "test-cli" {
		t.Errorf("DefaultBin() = %q, want %q", provider.DefaultBin(), "test-cli")
	}

	modes := provider.SupportedAuthModes()
	if len(modes) != 1 || modes[0] != AuthModeOAuth {
		t.Errorf("SupportedAuthModes() = %v, want [oauth]", modes)
	}
}

// ProviderMeta tests

func TestGetProviderMeta(t *testing.T) {
	tests := []struct {
		id          string
		wantOK      bool
		wantURL     string
		wantDisplay string
	}{
		{"codex", true, "https://platform.openai.com/account", "Codex (OpenAI)"},
		{"claude", true, "https://console.anthropic.com/", "Claude (Anthropic)"},
		{"gemini", true, "https://aistudio.google.com/", "Gemini (Google)"},
		{"unknown", false, "", ""},
	}

	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			meta, ok := GetProviderMeta(tt.id)
			if ok != tt.wantOK {
				t.Errorf("GetProviderMeta(%q) ok = %v, want %v", tt.id, ok, tt.wantOK)
			}
			if ok {
				if meta.AccountURL != tt.wantURL {
					t.Errorf("AccountURL = %q, want %q", meta.AccountURL, tt.wantURL)
				}
				if meta.DisplayName != tt.wantDisplay {
					t.Errorf("DisplayName = %q, want %q", meta.DisplayName, tt.wantDisplay)
				}
				if meta.ID != tt.id {
					t.Errorf("ID = %q, want %q", meta.ID, tt.id)
				}
			}
		})
	}
}

func TestAllProviderMeta(t *testing.T) {
	all := AllProviderMeta()

	if len(all) != 7 {
		t.Errorf("AllProviderMeta() len = %d, want 7", len(all))
	}

	// Verify all known providers are present
	ids := make(map[string]bool)
	for _, meta := range all {
		ids[meta.ID] = true
		// Verify each has required fields
		if meta.AccountURL == "" {
			t.Errorf("provider %q has empty AccountURL", meta.ID)
		}
		if meta.DisplayName == "" {
			t.Errorf("provider %q has empty DisplayName", meta.ID)
		}
		if meta.Description == "" {
			t.Errorf("provider %q has empty Description", meta.ID)
		}
	}

	for _, expected := range []string{"codex", "claude", "gemini", "agy", "grok", "opencode", "cursor"} {
		if !ids[expected] {
			t.Errorf("AllProviderMeta() missing %q", expected)
		}
	}
}

func TestKnownProviderIDs(t *testing.T) {
	ids := KnownProviderIDs()

	if len(ids) != 7 {
		t.Errorf("KnownProviderIDs() len = %d, want 7", len(ids))
	}

	// Verify all expected IDs are present
	idMap := make(map[string]bool)
	for _, id := range ids {
		idMap[id] = true
	}

	for _, expected := range []string{"codex", "claude", "gemini", "agy", "grok", "opencode", "cursor"} {
		if !idMap[expected] {
			t.Errorf("KnownProviderIDs() missing %q", expected)
		}
	}
}

func TestProviderMetaStruct(t *testing.T) {
	meta := ProviderMeta{
		ID:          "test",
		DisplayName: "Test Provider",
		AccountURL:  "https://test.example.com/account",
		Description: "Test account page",
	}

	if meta.ID != "test" {
		t.Errorf("ID = %q, want %q", meta.ID, "test")
	}
	if meta.DisplayName != "Test Provider" {
		t.Errorf("DisplayName = %q, want %q", meta.DisplayName, "Test Provider")
	}
	if meta.AccountURL != "https://test.example.com/account" {
		t.Errorf("AccountURL = %q, want %q", meta.AccountURL, "https://test.example.com/account")
	}
	if meta.Description != "Test account page" {
		t.Errorf("Description = %q, want %q", meta.Description, "Test account page")
	}
}


func TestGeminiSavedKeyEnvironmentFiltersInheritedRouting(t *testing.T) {
	for _, goos := range []string{"linux", "windows"} {
		for _, enrolled := range []bool{false, true} {
			t.Run(goos+"/"+map[bool]string{false: "enrollment", true: "saved"}[enrolled], func(t *testing.T) {
				inherited := []string{"GEMINI_API_KEY=SYNTHETIC-AMBIENT", "GOOGLE_CLOUD_ACCESS_TOKEN=SYNTHETIC-TOKEN",
					"GOOGLE_GEMINI_BASE_URL=https://ambient.invalid", "GOOGLE_CLOUD_PROJECT=ambient-project",
					"GEMINI_CLI_CUSTOM_HEADERS=SYNTHETIC-HEADERS", "OPENAI_API_KEY=unrelated"}
				if goos == "windows" {
					inherited = append(inherited, "gemini_api_key=SYNTHETIC-LOWERCASE", "google_gemini_base_url=https://lowercase.invalid")
				}
				set := map[string]string{"HOME": "/selected"}
				if enrolled {
					set["GEMINI_API_KEY"] = "SYNTHETIC-SAVED"
				}
				changes := credentialEnvironmentForOS("gemini", AuthModeAPIKey, set, goos)
				values := environmentTestMap(mergeEnvironmentForOS(inherited, changes, nil, goos))
				if values["OPENAI_API_KEY"] != "unrelated" {
					t.Fatal("unrelated provider credential was removed")
				}
				if enrolled {
					if values["GEMINI_API_KEY"] != "SYNTHETIC-SAVED" {
						t.Error("saved key lost its precedence")
					}
					for _, name := range []string{"GOOGLE_CLOUD_ACCESS_TOKEN", "GOOGLE_GEMINI_BASE_URL", "GOOGLE_CLOUD_PROJECT", "GEMINI_CLI_CUSTOM_HEADERS"} {
						if _, present := values[name]; present {
							t.Errorf("saved key retained inherited routing %s", name)
						}
					}
				} else if values["GEMINI_API_KEY"] == "" || values["GOOGLE_GEMINI_BASE_URL"] == "" {
					t.Error("unenrolled account lost its enrollment inputs")
				}
				override := environmentTestMap(mergeEnvironmentForOS(inherited, changes,
					map[string]string{"GEMINI_API_KEY": "SYNTHETIC-EXPLICIT", "GOOGLE_GEMINI_BASE_URL": "https://explicit.invalid"}, goos))
				if override["GEMINI_API_KEY"] != "SYNTHETIC-EXPLICIT" || override["GOOGLE_GEMINI_BASE_URL"] != "https://explicit.invalid" {
					t.Error("explicit override lost final priority")
				}
			})
		}
	}
}
