package authfile

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
)

func discoveryFixture(t *testing.T, tool string, files map[string]string) (*Vault, AuthFileSet, string) {
	t.Helper()
	base := t.TempDir()
	live := filepath.Join(base, "live")
	if err := os.Mkdir(live, 0700); err != nil {
		t.Fatal(err)
	}
	set, ok := GetAuthFileSet(tool)
	if !ok {
		t.Fatalf("unknown fixture provider %s", tool)
	}
	for i := range set.Files {
		set.Files[i].Path = filepath.Join(live, filepath.Base(set.Files[i].Path))
	}
	for name, content := range files {
		writeFixtureFile(t, filepath.Join(live, name), content)
	}
	return NewVault(filepath.Join(base, "vault")), set, live
}

func discoveryJWT(t *testing.T, claims map[string]interface{}) string {
	t.Helper()
	data, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return "e30." + base64.RawURLEncoding.EncodeToString(data) + ".synthetic-signature"
}

func TestDiscoveryOwnerCannotBorrowUnusedRefreshToken(t *testing.T) {
	old := time.Date(2026, 10, 8, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, liveKey, savedKey string
		want                    bool
	}{
		{"oauth-to-key", "", "synthetic-saved-key", false},
		{"key-to-oauth", "synthetic-live-key", "", false},
		{"different-keys", "synthetic-live-key", "synthetic-saved-key", false},
		{"same-key", "synthetic-same-key", "synthetic-same-key", true},
		{"opaque-oauth-continuity", "", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// No JWT identity exists, so OAuth ownership must exercise the
			// shared-refresh-token fallback rather than account matching.
			makeState := func(key string, stamp time.Time) switchState {
				auth := map[string]interface{}{
					"auth_mode": "chatgpt", "last_refresh": stamp.Format(time.RFC3339),
					"tokens": map[string]interface{}{"access_token": "synthetic-access-" + stamp.Format("15:04"), "refresh_token": "synthetic-shared-refresh"},
				}
				if key != "" {
					auth["auth_mode"], auth["OPENAI_API_KEY"] = "apikey", key
				}
				data, err := json.Marshal(auth)
				if err != nil {
					t.Fatal(err)
				}
				state := switchState{files: map[string][]byte{"auth.json": data}}
				state.identify(AuthFileSet{Tool: "codex"})
				return state
			}
			live := discoverySnapshot{state: makeState(tc.liveKey, old.Add(time.Hour))}
			saved := discoverySnapshot{state: makeState(tc.savedKey, old)}
			if got := sameDiscoveryOwner(live, saved); got != tc.want {
				t.Fatalf("shared unused OAuth refresh token changed ownership: got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCaptureDiscoveryPreservesSelectedKeyBesideUnusedOAuth(t *testing.T) {
	old := time.Date(2026, 10, 8, 12, 0, 0, 0, time.UTC)
	credential := func(key string, stamp time.Time) string {
		auth := map[string]interface{}{
			"auth_mode": "chatgpt", "last_refresh": stamp.Format(time.RFC3339),
			"tokens": map[string]interface{}{"access_token": "synthetic-access-" + stamp.Format("15:04"), "refresh_token": "synthetic-shared-refresh"},
		}
		if key != "" {
			auth["auth_mode"], auth["OPENAI_API_KEY"] = "apikey", key
		}
		data, err := json.Marshal(auth)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	saved := credential("synthetic-selected-key", old)
	live := credential("", old.Add(time.Hour))
	v, fs, liveDir := discoveryFixture(t, "codex", map[string]string{"auth.json": live})
	writeSwitchProfile(t, v, "codex", "api-account", map[string]string{"auth.json": saved})
	result, err := v.CaptureDiscovery(fs)
	if err != nil || !result.Created || result.Updated || result.Profile == "api-account" {
		t.Fatalf("discovery attributed unused OAuth rotation to selected key: %+v, %v", result, err)
	}
	if got := readFixtureFile(t, v.BackupPath("codex", "api-account", "auth.json")); got != saved {
		t.Fatal("discovery erased the named account's selected API key")
	}
	if got := readFixtureFile(t, v.BackupPath("codex", result.Profile, "auth.json")); got != live {
		t.Fatal("discovery did not retain the new OAuth login separately")
	}
	if got := readFixtureFile(t, filepath.Join(liveDir, "auth.json")); got != live {
		t.Fatal("discovery modified the native login")
	}
}

func TestCaptureDiscoveryUsesSelectedKeyAcrossUnusedOAuthChanges(t *testing.T) {
	old := time.Date(2026, 10, 8, 12, 0, 0, 0, time.UTC)
	for _, tool := range []string{"codex", "gemini"} {
		t.Run(tool, func(t *testing.T) {
			saved := selectedSwitchFiles(t, tool, "synthetic-selected-key", "old-cache@example.test", old)
			live := selectedSwitchFiles(t, tool, "synthetic-selected-key", "new-cache@example.test", old.Add(time.Hour))
			if tool == "gemini" {
				live["oauth_creds.json"] = "{"
			}
			v, fs, liveDir := discoveryFixture(t, tool, live)
			writeSwitchProfile(t, v, tool, "selected", saved)
			result, err := v.CaptureDiscovery(fs)
			if err != nil || !result.Unchanged || result.Updated || result.Created || result.Profile != "selected" {
				t.Fatalf("unused cache changed the selected key's discovery: %+v, %v", result, err)
			}
			if result.Identity == nil || result.Identity.Email != "" || result.Identity.AccountID != "" || !result.Identity.ExpiresAt.IsZero() {
				t.Fatalf("selected key borrowed an unused OAuth identity or deadline: %+v", result.Identity)
			}
			for file, want := range saved {
				if got := readFixtureFile(t, v.BackupPath(tool, "selected", file)); got != want {
					t.Fatalf("discovery rewrote saved %s for unused cache churn", file)
				}
			}
			for file, want := range live {
				if got := readFixtureFile(t, filepath.Join(liveDir, file)); got != want {
					t.Fatalf("discovery changed native %s", file)
				}
			}
		})
	}
}

func TestCaptureDiscoverySelectedGeminiKeyDoesNotRequireUnusedCache(t *testing.T) {
	files := map[string]string{
		"settings.json":    `{"selectedAuthType":"gemini-api-key"}`,
		".env":             "export GEMINI_API_KEY='synthetic-selected-key' # native comment\n",
		"oauth_creds.json": "{",
	}
	v, fs, liveDir := discoveryFixture(t, "gemini", files)
	result, err := v.CaptureDiscovery(fs)
	if err != nil || !result.Created {
		t.Fatalf("unused broken cache blocked selected key capture: %+v, %v", result, err)
	}
	for _, file := range []string{"settings.json", ".env"} {
		if got := readFixtureFile(t, v.BackupPath("gemini", result.Profile, file)); got != files[file] {
			t.Fatalf("selected %s was not saved exactly", file)
		}
	}
	for file, want := range files {
		if got := readFixtureFile(t, filepath.Join(liveDir, file)); got != want {
			t.Fatalf("capture changed native %s", file)
		}
	}
	if err := v.Restore(fs, result.Profile); err != nil {
		t.Fatalf("captured selected key is not restorable: %v", err)
	}
}

func TestCaptureDiscoveryGeminiSelectorOnlyChangeCreatesSeparateGrant(t *testing.T) {
	old := time.Date(2026, 10, 8, 12, 0, 0, 0, time.UTC)
	for _, selectedAPI := range []bool{false, true} {
		name := "key-to-oauth"
		beforeMode, afterMode := "gemini-api-key", "oauth-personal"
		if selectedAPI {
			name, beforeMode, afterMode = "oauth-to-key", "oauth-personal", "gemini-api-key"
		}
		t.Run(name, func(t *testing.T) {
			saved := selectedSwitchFiles(t, "gemini", "synthetic-selected-key", "oauth@example.test", old)
			saved[".env"] = "GEMINI_API_KEY=synthetic-selected-key\n"
			saved["settings.json"] = `{"selectedAuthType":"` + beforeMode + `"}`
			live := make(map[string]string)
			for file, data := range saved {
				live[file] = data
			}
			live["settings.json"] = `{"selectedAuthType":"` + afterMode + `"}`
			v, fs, _ := discoveryFixture(t, "gemini", live)
			writeSwitchProfile(t, v, "gemini", "previous-method", saved)
			result, err := v.CaptureDiscovery(fs)
			if err != nil || !result.Created || result.Unchanged || result.Updated || result.Profile == "previous-method" {
				t.Fatalf("selector-only change reused another selected method: %+v, %v", result, err)
			}
			for file, want := range saved {
				if got := readFixtureFile(t, v.BackupPath("gemini", "previous-method", file)); got != want {
					t.Fatalf("selector-only change modified previous %s", file)
				}
			}
			if got := readFixtureFile(t, v.BackupPath("gemini", result.Profile, "settings.json")); got != live["settings.json"] {
				t.Fatal("new discovery did not capture the selected native method")
			}
		})
	}
}

func TestCaptureDiscoveryRecognizesCompleteNativeSources(t *testing.T) {
	for _, test := range []struct {
		name, tool, primary, credential, profile string
	}{
		{"Claude OAuth", "claude", ".credentials.json", `{"claudeAiOauth":{"accessToken":"synthetic-access","refreshToken":"synthetic-refresh","email":"claude@example.com","accountId":"claude-user","expiresAt":1893456000000}}`, "claude@example.com"},
		{"Claude access only", "claude", ".credentials.json", `{"claudeAiOauth":{"accessToken":"synthetic-access"}}`, "auto-"},
		{"Claude helper", "claude", "settings.json", `{"apiKeyHelper":"synthetic-helper","permissions":{"allow":["Read"]}}`, "auto-"},
		{"Codex API key", "codex", "auth.json", `{"OPENAI_API_KEY":"synthetic-api-key","tokens":null}`, "auto-"},
		{"Codex native OAuth", "codex", "auth.json", `{"OPENAI_API_KEY":null,"tokens":{"access_token":"synthetic-access","refresh_token":"synthetic-refresh","account_id":"workspace-a"},"last_refresh":"2026-10-06T12:00:00Z"}`, "workspace-a"},
		{"Gemini OAuth", "gemini", "oauth_creds.json", `{"access_token":"synthetic-access","refresh_token":"synthetic-refresh","email":"gemini@example.com","expiry_date":1893456000000}`, "gemini@example.com"},
		{"Gemini API key", "gemini", ".env", "# test\nexport GEMINI_API_KEY='synthetic-key'\n", "auto-"},
		{"Grok native key", "grok", "auth.json", `{"key":"synthetic-access","refresh_token":"synthetic-refresh","expires_at":"2030-01-01T00:00:00Z","user_id":"grok-user","email":"grok@example.com"}`, "grok@example.com"},
		{"Grok keyed OAuth", "grok", "auth.json", `{"https://auth.x.ai::test-client":{"access_token":"synthetic-access","refresh_token":"synthetic-refresh","expires_at":"2030-01-01T00:00:00Z","user_id":"grok-user","email":"grok@example.com"}}`, "grok@example.com"},
		{"OpenCode OAuth", "opencode", "auth.json", `{"anthropic":{"type":"oauth","access":"synthetic-access","refresh":"synthetic-refresh","expires":1893456000000}}`, "auto-"},
		{"OpenCode API key", "opencode", "auth.json", `{"openai":{"type":"api","key":"synthetic-key"}}`, "auto-"},
		{"Cursor access", "cursor", "auth.json", `{"accessToken":"synthetic-access","refreshToken":"synthetic-refresh"}`, "auto-"},
		{"Cursor API key", "cursor", "auth.json", `{"apiKey":"synthetic-api-key"}`, "auto-"},
		{"Cursor API key null access", "cursor", "auth.json", `{"apiKey":"synthetic-api-key","accessToken":null}`, "auto-"},
		{"Cursor API key empty access", "cursor", "auth.json", `{"apiKey":"synthetic-api-key","accessToken":""}`, "auto-"},
		{"Cursor API key blank access", "cursor", "auth.json", `{"apiKey":"synthetic-api-key","accessToken":"  "}`, "auto-"},
		{"Cursor access null API key", "cursor", "auth.json", `{"accessToken":"synthetic-access","apiKey":null}`, "auto-"},
		{"Cursor API key with session alias", "cursor", "auth.json", `{"apiKey":"synthetic-api-key","refreshToken":"synthetic-session-alias"}`, "auto-"},
		{"Cursor API key null access with session alias", "cursor", "auth.json", `{"apiKey":"synthetic-api-key","accessToken":null,"refreshToken":"synthetic-session-alias"}`, "auto-"},
		{"Cursor API key empty access with session alias", "cursor", "auth.json", `{"apiKey":"synthetic-api-key","accessToken":"","refreshToken":"synthetic-session-alias"}`, "auto-"},
		{"Cursor API key blank access with session alias", "cursor", "auth.json", `{"apiKey":"synthetic-api-key","accessToken":"  ","refreshToken":"synthetic-session-alias"}`, "auto-"},
		{"Cursor API key empty refresh alias", "cursor", "auth.json", `{"apiKey":"synthetic-api-key","refreshToken":""}`, "auto-"},
		{"Cursor access empty refresh alias", "cursor", "auth.json", `{"accessToken":"synthetic-access","refreshToken":""}`, "auto-"},
		{"agy opaque", "agy", "antigravity-oauth-token", "synthetic-native-agy-token", "auto-"},
		{"agy JSON", "agy", "antigravity-oauth-token", agyFakeToken, "auto-"},
		{"agy legacy string beside another access alias", "agy", "antigravity-oauth-token", `{"auth_method":"oauth","token":"SYNTHETIC-AGY-TOKEN-NOT-REAL","access_token":"different-synthetic-access"}`, "auto-"},
		{"agy nested oauth", "agy", "antigravity-oauth-token", agyNestedToken("agy@example.com", "synthetic-access", "synthetic-refresh", "2030-01-01T00:00:00Z"), "agy@example.com"},
	} {
		t.Run(test.name, func(t *testing.T) {
			v, set, live := discoveryFixture(t, test.tool, map[string]string{test.primary: test.credential})
			if test.name == "Claude OAuth" {
				setClaudeFixtureIdentities(t, v, map[string]identity.Identity{
					test.credential: {AccountID: "claude-user", OrganizationID: "claude-org", Email: "claude@example.com"},
				})
			}
			result, err := v.CaptureDiscovery(set)
			if err != nil || result == nil || !result.Created || result.Updated || result.Unchanged {
				t.Fatalf("capture = %+v, %v", result, err)
			}
			if test.profile == "auto-" {
				if !strings.HasPrefix(result.Profile, test.profile) || IsSystemProfile(result.Profile) {
					t.Fatalf("anonymous login needs a normal user profile: %s", result.Profile)
				}
			} else if result.Profile != test.profile {
				t.Fatalf("profile = %q, want %q", result.Profile, test.profile)
			}
			if got := readFixtureFile(t, v.BackupPath(set.Tool, result.Profile, test.primary)); got != test.credential {
				t.Fatal("capture did not preserve the credential bytes")
			}
			if got := readFixtureFile(t, filepath.Join(live, test.primary)); got != test.credential {
				t.Fatal("discovery changed native credentials")
			}
			if err := v.ValidateProfileCredentials(set, result.Profile); err != nil {
				t.Fatalf("published profile is not restorable: %v", err)
			}
			again, err := v.CaptureDiscovery(set)
			if err != nil || !again.Unchanged || again.Profile != result.Profile {
				t.Fatalf("repeat capture = %+v, %v", again, err)
			}
			var meta map[string]interface{}
			if err := json.Unmarshal(readBytes(t, v.BackupPath(set.Tool, result.Profile, "meta.json")), &meta); err != nil || meta["type"] != "user" {
				t.Fatalf("discovery metadata must describe a user profile: %v, %v", meta, err)
			}
		})
	}
}

func TestCaptureDiscoveryRejectsIncompleteAndMalformedSources(t *testing.T) {
	for _, test := range []struct {
		name, tool string
		files      map[string]string
		want       error
	}{
		{"absent", "codex", nil, ErrNoCredentials},
		{"Claude settings only", "claude", map[string]string{"settings.json": `{"model":"sonnet","permissions":{"allow":["Read"]}}`, ".claude.json": `{"oauthAccount":{"emailAddress":"label@example.com"}}`}, ErrNoCredentials},
		{"Gemini settings only", "gemini", map[string]string{"settings.json": `{"email":"label@example.com","project_id":"test-project"}`}, ErrNoCredentials},
		{"Cursor label only", "cursor", map[string]string{"cli-config.json": `{"authInfo":{"email":"label@example.com"}}`}, ErrNoCredentials},
		{"agy Google cache only", "agy", map[string]string{"oauth_creds.json": agyFakeCreds, "google_accounts.json": agyFakeAccounts}, ErrNoCredentials},
		{"empty", "codex", map[string]string{"auth.json": ""}, ErrInvalidCredentials},
		{"null", "codex", map[string]string{"auth.json": `null`}, ErrInvalidCredentials},
		{"array", "codex", map[string]string{"auth.json": `[]`}, ErrInvalidCredentials},
		{"truncated", "codex", map[string]string{"auth.json": `{"tokens":`}, ErrInvalidCredentials},
		{"empty object", "codex", map[string]string{"auth.json": `{}`}, ErrInvalidCredentials},
		{"null tokens", "codex", map[string]string{"auth.json": `{"tokens":null}`}, ErrInvalidCredentials},
		{"wrong tokens type", "codex", map[string]string{"auth.json": `{"tokens":[]}`}, ErrInvalidCredentials},
		{"refresh without access", "codex", map[string]string{"auth.json": `{"tokens":{"refresh_token":"synthetic-refresh"}}`}, ErrInvalidCredentials},
		{"ID token without access", "codex", map[string]string{"auth.json": `{"id_token":"synthetic-id-token"}`}, ErrInvalidCredentials},
		{"wrong access type", "codex", map[string]string{"auth.json": `{"tokens":{"access_token":5}}`}, ErrInvalidCredentials},
		{"null refresh", "codex", map[string]string{"auth.json": `{"tokens":{"access_token":"synthetic-access","refresh_token":null}}`}, ErrInvalidCredentials},
		{"empty refresh", "claude", map[string]string{".credentials.json": `{"claudeAiOauth":{"accessToken":"synthetic-access","refreshToken":""}}`}, ErrInvalidCredentials},
		{"Claude legacy null refresh", "claude", map[string]string{"auth.json": `{"access_token":"synthetic-access","refresh_token":null}`}, ErrInvalidCredentials},
		{"Claude legacy malformed expiry", "claude", map[string]string{"auth.json": `{"access_token":"synthetic-access","expires_at":"broken"}`}, ErrInvalidCredentials},
		{"null OAuth", "claude", map[string]string{".credentials.json": `{"claudeAiOauth":null}`}, ErrInvalidCredentials},
		{"null expiry", "claude", map[string]string{".credentials.json": `{"claudeAiOauth":{"accessToken":"synthetic-access","expiresAt":null}}`}, ErrInvalidCredentials},
		{"fractional expiry", "claude", map[string]string{".credentials.json": `{"claudeAiOauth":{"accessToken":"synthetic-access","expiresAt":123.5}}`}, ErrInvalidCredentials},
		{"Gemini identity without access", "gemini", map[string]string{"oauth_creds.json": `{"email":"label@example.com"}`}, ErrInvalidCredentials},
		{"Gemini unset API key without a login", "gemini", map[string]string{".env": "GEMINI_API_KEY=\n"}, ErrNoCredentials},
		{"Gemini selected blank API key", "gemini", map[string]string{"settings.json": `{"selectedAuthType":"gemini-api-key"}`, ".env": "GEMINI_API_KEY=\n", "oauth_creds.json": `{"access_token":"unused-oauth","refresh_token":"unused-refresh"}`}, ErrInvalidCredentials},
		{"Gemini unfinished API key", "gemini", map[string]string{".env": "GEMINI_API_KEY='synthetic"}, ErrInvalidCredentials},
		{"Grok null entry", "grok", map[string]string{"auth.json": `{"issuer::client":null}`}, ErrInvalidCredentials},
		{"Grok incomplete key", "grok", map[string]string{"auth.json": `{"key":"","refresh_token":"synthetic-refresh"}`}, ErrInvalidCredentials},
		{"Grok malformed expiry", "grok", map[string]string{"auth.json": `{"key":"synthetic-key","expires_at":"invalid"}`}, ErrInvalidCredentials},
		{"Grok conflicting access aliases", "grok", map[string]string{"auth.json": `{"key":"synthetic-key-one","access_token":"synthetic-key-two"}`}, ErrInvalidCredentials},
		{"Cursor conflicting refresh aliases", "cursor", map[string]string{"auth.json": `{"accessToken":"synthetic-access","refreshToken":"synthetic-refresh-one","refresh_token":"synthetic-refresh-two"}`}, ErrInvalidCredentials},
		{"OpenCode incomplete entry", "opencode", map[string]string{"auth.json": `{"anthropic":{"type":"oauth","refresh":"synthetic-refresh"}}`}, ErrInvalidCredentials},
		{"Cursor empty auth", "cursor", map[string]string{"auth.json": `{}`, "cli-config.json": `{"authInfo":{"email":"label@example.com"}}`}, ErrInvalidCredentials},
		{"Cursor null slots", "cursor", map[string]string{"auth.json": `{"accessToken":null,"apiKey":null}`, "cli-config.json": `{"authInfo":{"email":"label@example.com"}}`}, ErrInvalidCredentials},
		{"Cursor refresh alias only", "cursor", map[string]string{"auth.json": `{"refreshToken":"synthetic-session-alias"}`, "cli-config.json": `{"authInfo":{"email":"label@example.com"}}`}, ErrInvalidCredentials},
		{"Cursor malformed access with API key", "cursor", map[string]string{"auth.json": `{"accessToken":{},"apiKey":"synthetic-api-key"}`, "cli-config.json": `{"authInfo":{"email":"label@example.com"}}`}, ErrInvalidCredentials},
		{"Cursor malformed API key with access", "cursor", map[string]string{"auth.json": `{"accessToken":"synthetic-access","apiKey":false}`, "cli-config.json": `{"authInfo":{"email":"label@example.com"}}`}, ErrInvalidCredentials},
		{"Cursor API key conflicting refresh aliases", "cursor", map[string]string{"auth.json": `{"apiKey":"synthetic-api-key","refreshToken":"synthetic-alias-one","refresh_token":"synthetic-alias-two"}`, "cli-config.json": `{"authInfo":{"email":"label@example.com"}}`}, ErrInvalidCredentials},
		{"Cursor API key mistyped refresh alias", "cursor", map[string]string{"auth.json": `{"apiKey":"synthetic-api-key","refreshToken":42}`, "cli-config.json": `{"authInfo":{"email":"label@example.com"}}`}, ErrInvalidCredentials},
		{"Cursor API key null refresh alias", "cursor", map[string]string{"auth.json": `{"apiKey":"synthetic-api-key","refreshToken":null}`, "cli-config.json": `{"authInfo":{"email":"label@example.com"}}`}, ErrInvalidCredentials},
		{"agy empty token", "agy", map[string]string{"antigravity-oauth-token": "  "}, ErrInvalidCredentials},
		{"agy incomplete JSON", "agy", map[string]string{"antigravity-oauth-token": `{"token":`}, ErrInvalidCredentials},
		{"agy nested refresh only", "agy", map[string]string{"antigravity-oauth-token": `{"token":{"refresh_token":"synthetic-refresh"}}`}, ErrInvalidCredentials},
		{"agy numeric token", "agy", map[string]string{"antigravity-oauth-token": `{"token":1}`}, ErrInvalidCredentials},
		{"agy blank nested access", "agy", map[string]string{"antigravity-oauth-token": `{"token":{"access_token":"   "}}`}, ErrInvalidCredentials},
	} {
		t.Run(test.name, func(t *testing.T) {
			v, set, _ := discoveryFixture(t, test.tool, test.files)
			writeSwitchProfile(t, v, set.Tool, "existing", map[string]string{"auth.json": `{"access_token":"do-not-replace"}`, "meta.json": `{"description":"keep this"}`})
			result, err := v.CaptureDiscovery(set)
			if !errors.Is(err, test.want) || result != nil {
				t.Fatalf("capture = %+v, %v, want %v", result, err, test.want)
			}
			profiles, err := v.List(set.Tool)
			if err != nil || len(profiles) != 1 || profiles[0] != "existing" {
				t.Fatalf("invalid capture published a profile: %v, %v", profiles, err)
			}
			if got := readFixtureFile(t, v.BackupPath(set.Tool, "existing", "auth.json")); got != `{"access_token":"do-not-replace"}` {
				t.Fatal("invalid capture replaced a saved credential")
			}
		})
	}
}

func TestCaptureDiscoveryRejectsMalformedOwnershipAndFreshness(t *testing.T) {
	for _, malformed := range []string{`null`, `123`, `{}`, `[]`} {
		for _, tool := range []string{"grok", "codex", "gemini"} {
			t.Run(tool+"/"+malformed, func(t *testing.T) {
				primary := "auth.json"
				var saved, changed string
				switch tool {
				case "grok":
					saved = `{"key":"synthetic-old","refresh_token":"synthetic-refresh-old","expires_at":"2030-01-01T00:00:00Z","user_id":"account-a","email":"shared@example.com"}`
					changed = fmt.Sprintf(`{"key":"synthetic-new","refresh_token":"synthetic-refresh-new","expires_at":"2031-01-01T00:00:00Z","user_id":%s,"email":"shared@example.com"}`, malformed)
				case "codex":
					id := discoveryJWT(t, map[string]interface{}{"email": "shared@example.com", "sub": "user", "iat": 1893459600})
					saved = fmt.Sprintf(`{"tokens":{"access_token":"synthetic-old","refresh_token":"synthetic-refresh-old","id_token":%q,"account_id":"account-a"},"last_refresh":"2030-01-01T00:00:00Z"}`, id)
					changed = fmt.Sprintf(`{"tokens":{"access_token":"synthetic-new","refresh_token":"synthetic-refresh-new","id_token":%q,"account_id":%s},"last_refresh":"2030-01-01T01:00:00Z"}`, id, malformed)
				case "gemini":
					primary = "oauth_creds.json"
					id := discoveryJWT(t, map[string]interface{}{"email": "shared@example.com", "sub": "user"})
					saved = fmt.Sprintf(`{"access_token":"synthetic-old","refresh_token":"synthetic-refresh-old","id_token":%q,"email":"shared@example.com","expiry_date":1000}`, id)
					changed = fmt.Sprintf(`{"access_token":"synthetic-new","refresh_token":"synthetic-refresh-new","id_token":%q,"email":%s,"expiry_date":2000}`, id, malformed)
				}
				v, set, _ := discoveryFixture(t, tool, map[string]string{primary: changed})
				writeSwitchProfile(t, v, tool, "shared@example.com", map[string]string{primary: saved})
				result, err := v.CaptureDiscovery(set)
				if !errors.Is(err, ErrInvalidCredentials) || result != nil {
					t.Fatalf("malformed ownership = %+v, %v", result, err)
				}
				if got := readFixtureFile(t, v.BackupPath(tool, "shared@example.com", primary)); got != saved {
					t.Fatal("malformed account metadata authorized an overwrite")
				}
			})
		}
	}
	for _, value := range []string{`null`, `123`, `"broken"`, `""`} {
		t.Run("Codex last_refresh/"+value, func(t *testing.T) {
			id := discoveryJWT(t, map[string]interface{}{"email": "shared@example.com", "sub": "user", "iat": 1893459600})
			credential := fmt.Sprintf(`{"tokens":{"access_token":"synthetic-access","refresh_token":"synthetic-refresh","id_token":%q},"last_refresh":%s}`, id, value)
			v, set, _ := discoveryFixture(t, "codex", map[string]string{"auth.json": credential})
			if _, err := v.CaptureDiscovery(set); !errors.Is(err, ErrInvalidCredentials) {
				t.Fatalf("malformed last_refresh = %v", err)
			}
		})
	}
	for _, claim := range []string{"sub", "email", "account_id", "iat", "exp"} {
		t.Run("JWT/"+claim, func(t *testing.T) {
			claims := map[string]interface{}{"email": "shared@example.com", "sub": "user", "iat": 1893459600}
			claims[claim] = nil
			credential := fmt.Sprintf(`{"tokens":{"access_token":"synthetic-access","refresh_token":"synthetic-refresh","id_token":%q}}`, discoveryJWT(t, claims))
			v, set, _ := discoveryFixture(t, "codex", map[string]string{"auth.json": credential})
			if _, err := v.CaptureDiscovery(set); !errors.Is(err, ErrInvalidCredentials) {
				t.Fatalf("malformed JWT claim = %v", err)
			}
		})
	}
}

func TestCaptureDiscoveryTracksNativeNestedGrokRotation(t *testing.T) {
	rotated := strings.NewReplacer("SYNTHETIC-GROK-TOKEN-NOT-REAL", "SYNTHETIC-ROTATED-ACCESS", "SYNTHETIC-REFRESH-NOT-REAL", "SYNTHETIC-ROTATED-REFRESH", "2099-01-01", "2099-02-01").Replace(grokFakeAuth)
	v, set, live := discoveryFixture(t, "grok", map[string]string{"auth.json": rotated, "config.toml": "native policy"})
	writeSwitchProfile(t, v, "grok", "renamed-grok", map[string]string{"auth.json": grokFakeAuth, "config.toml": grokFakeConfig})
	result, err := v.CaptureDiscovery(set)
	if err != nil || !result.Updated || result.Profile != "renamed-grok" {
		t.Fatalf("native Grok rotation = %+v, %v", result, err)
	}
	if got := readFixtureFile(t, v.BackupPath("grok", "renamed-grok", "auth.json")); got != rotated {
		t.Fatal("native key grant rotation was not saved")
	}
	if got := readFixtureFile(t, v.BackupPath("grok", "renamed-grok", "config.toml")); got != grokFakeConfig {
		t.Fatal("native token rotation changed saved Grok settings")
	}
	writeFixtureFile(t, filepath.Join(live, "auth.json"), grokFakeAuth)
	stale, err := v.CaptureDiscovery(set)
	if err != nil || !stale.KeptNewer || stale.Profile != "renamed-grok" {
		t.Fatalf("native Grok stale grant = %+v, %v", stale, err)
	}
}

func agyNestedToken(email, access, refresh, expiry string) string {
	return fmt.Sprintf(`{"auth_method":"oauth","id_token_email":%q,"token":{"access_token":%q,"refresh_token":%q,"expiry":%q,"token_type":"Bearer","expires_in":3600}}`, email, access, refresh, expiry)
}

func TestCaptureDiscoveryNamesNestedAgyFromTokenEmail(t *testing.T) {
	body := agyNestedToken("agy@example.com", "synthetic-access", "synthetic-refresh", "2030-01-01T00:00:00Z")
	v, set, live := discoveryFixture(t, "agy", map[string]string{
		"antigravity-oauth-token": body,
		"google_accounts.json":    `{"active":"other@example.com"}`,
	})
	if err := ValidateCredentialData("agy", "antigravity-oauth-token", []byte(body)); err != nil {
		t.Fatalf("nested agy token rejected: %v", err)
	}
	result, err := v.CaptureDiscovery(set)
	if err != nil || !result.Created || result.Profile != "agy@example.com" || result.Identity == nil || result.Identity.Email != "agy@example.com" {
		t.Fatalf("nested agy capture = %+v, %v", result, err)
	}
	if got := readFixtureFile(t, v.BackupPath("agy", result.Profile, "antigravity-oauth-token")); got != body {
		t.Fatal("nested agy capture did not preserve the credential bytes")
	}
	if got := readFixtureFile(t, filepath.Join(live, "antigravity-oauth-token")); got != body {
		t.Fatal("nested agy capture changed the native token")
	}
	var meta map[string]interface{}
	if err := json.Unmarshal(readBytes(t, v.BackupPath("agy", result.Profile, "meta.json")), &meta); err != nil || meta["identity"] != "agy@example.com" {
		t.Fatalf("discovery metadata identity = %v, %v", meta["identity"], err)
	}
	again, err := v.CaptureDiscovery(set)
	if err != nil || !again.Unchanged || again.Profile != result.Profile {
		t.Fatalf("repeat nested agy capture = %+v, %v", again, err)
	}
}

func TestCaptureDiscoveryTracksNestedAgyRotation(t *testing.T) {
	before := agyNestedToken("agy@example.com", "synthetic-old-access", "synthetic-same-refresh", "2030-01-01T00:00:00Z")
	after := agyNestedToken("agy@example.com", "synthetic-new-access", "synthetic-same-refresh", "2030-06-01T00:00:00Z")
	v, set, live := discoveryFixture(t, "agy", map[string]string{"antigravity-oauth-token": after})
	metadata := `{"description":"important account","tags":["work"],"unknown":{"preserve":true}}`
	writeSwitchProfile(t, v, "agy", "renamed-agy", map[string]string{
		"antigravity-oauth-token": before,
		"google_accounts.json":    `{"active":"agy@example.com"}`,
		"meta.json":               metadata,
	})
	result, err := v.CaptureDiscovery(set)
	if err != nil || !result.Updated || result.Profile != "renamed-agy" {
		t.Fatalf("nested agy rotation = %+v, %v", result, err)
	}
	if got := readFixtureFile(t, v.BackupPath("agy", "renamed-agy", "antigravity-oauth-token")); got != after {
		t.Fatal("nested agy rotation was not saved")
	}
	if got := readFixtureFile(t, v.BackupPath("agy", "renamed-agy", "meta.json")); got != metadata {
		t.Fatal("nested agy rotation changed profile metadata")
	}
	if got := readFixtureFile(t, v.BackupPath("agy", "renamed-agy", "google_accounts.json")); got != `{"active":"agy@example.com"}` {
		t.Fatal("nested agy rotation rewrote google_accounts.json")
	}
	writeFixtureFile(t, filepath.Join(live, "antigravity-oauth-token"), before)
	stale, err := v.CaptureDiscovery(set)
	if err != nil || !stale.KeptNewer || stale.Profile != "renamed-agy" {
		t.Fatalf("stale nested agy grant = %+v, %v", stale, err)
	}
	if got := readFixtureFile(t, v.BackupPath("agy", "renamed-agy", "antigravity-oauth-token")); got != after {
		t.Fatal("stale nested agy grant downgraded the saved token")
	}
}

func TestCaptureDiscoveryKeepsAnotherAgyAccount(t *testing.T) {
	saved := agyNestedToken("first@example.com", "synthetic-old-access", "synthetic-same-refresh", "2030-01-01T00:00:00Z")
	live := agyNestedToken("second@example.com", "synthetic-new-access", "synthetic-same-refresh", "2030-06-01T00:00:00Z")
	v, set, _ := discoveryFixture(t, "agy", map[string]string{"antigravity-oauth-token": live})
	writeSwitchProfile(t, v, "agy", "first@example.com", map[string]string{"antigravity-oauth-token": saved})
	result, err := v.CaptureDiscovery(set)
	if err != nil || !result.Created || result.Profile != "second@example.com" {
		t.Fatalf("different agy account = %+v, %v", result, err)
	}
	if got := readFixtureFile(t, v.BackupPath("agy", "first@example.com", "antigravity-oauth-token")); got != saved {
		t.Fatal("different agy account overwrote the saved profile")
	}
}

func TestCaptureDiscoveryIgnoresEmailLessAgyAccessClaims(t *testing.T) {
	access := discoveryJWT(t, map[string]interface{}{
		"account_id": "stranger-account", "sub": "stranger-subject", "plan_type": "pro",
	})
	body := agyNestedToken("agy@example.com", access, "synthetic-refresh", "2030-01-01T00:00:00Z")
	v, set, live := discoveryFixture(t, "agy", map[string]string{"antigravity-oauth-token": body})
	result, err := v.CaptureDiscovery(set)
	if err != nil || !result.Created || result.Profile != "agy@example.com" || result.Identity == nil {
		t.Fatalf("email-less agy access claims = %+v, %v", result, err)
	}
	if result.Identity.Email != "agy@example.com" || result.Identity.AccountID != "" || result.Identity.PlanType != "" || result.Identity.Organization != "" {
		t.Fatalf("discovery identity borrowed email-less JWT claims: %+v", result.Identity)
	}

	rotated := agyNestedToken("agy@example.com", discoveryJWT(t, map[string]interface{}{
		"account_id": "other-stranger", "sub": "other-subject", "plan_type": "ultra",
	}), "synthetic-refresh", "2030-06-01T00:00:00Z")
	writeFixtureFile(t, filepath.Join(live, "antigravity-oauth-token"), rotated)
	update, err := v.CaptureDiscovery(set)
	if err != nil || !update.Updated || update.Profile != "agy@example.com" {
		t.Fatalf("email-less claim rotation = %+v, %v", update, err)
	}
	if update.Identity == nil || update.Identity.AccountID != "" || update.Identity.PlanType != "" {
		t.Fatalf("rotated identity = %+v, want the mailbox without the new JWT claims", update.Identity)
	}
}

func TestCaptureDiscoveryRejectsConflictingAgyIdentity(t *testing.T) {
	jwt := discoveryJWT(t, map[string]interface{}{"email": "other@example.com", "sub": "user"})
	for _, body := range []string{
		`{"id_token_email":1,"token":{"access_token":"synthetic-access","refresh_token":"synthetic-refresh","expiry":"2030-01-01T00:00:00Z"}}`,
		fmt.Sprintf(`{"id_token_email":"agy@example.com","token":{"access_token":%q,"refresh_token":"synthetic-refresh","expiry":"2030-01-01T00:00:00Z"}}`, jwt),
		`{"id_token_email":"agy@example.com","access_token":"top-level-access","token":{"access_token":"nested-access","refresh_token":"synthetic-refresh","expiry":"2030-01-01T00:00:00Z"}}`,
	} {
		v, set, _ := discoveryFixture(t, "agy", map[string]string{"antigravity-oauth-token": body})
		writeSwitchProfile(t, v, "agy", "agy@example.com", map[string]string{
			"antigravity-oauth-token": agyNestedToken("agy@example.com", "synthetic-old-access", "synthetic-refresh", "2030-01-01T00:00:00Z"),
		})
		result, err := v.CaptureDiscovery(set)
		if !errors.Is(err, ErrInvalidCredentials) || result != nil {
			t.Fatalf("conflicting agy identity = %+v, %v\nbody: %s", result, err, body)
		}
		if got := readFixtureFile(t, v.BackupPath("agy", "agy@example.com", "antigravity-oauth-token")); !strings.Contains(got, "synthetic-old-access") {
			t.Fatal("conflicting agy identity overwrote the saved token")
		}
	}
}

func TestCaptureDiscoveryUpdatesRenamedAccountWithoutChangingMetadata(t *testing.T) {
	old := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	newer := old.Add(time.Hour)
	before := string(codexAuthBytes(t, "alice@example.com", old, &old))
	after := string(codexAuthBytes(t, "alice@example.com", newer, &newer))
	v, set, _ := discoveryFixture(t, "codex", map[string]string{"auth.json": after})
	metadata := `{"description":"important account","tags":["work"],"unknown":{"preserve":true}}`
	writeSwitchProfile(t, v, "codex", "renamed-work", map[string]string{"auth.json": before, "meta.json": metadata})
	result, err := v.CaptureDiscovery(set)
	if err != nil || !result.Updated || result.Profile != "renamed-work" {
		t.Fatalf("rotation = %+v, %v", result, err)
	}
	if got := readFixtureFile(t, v.BackupPath("codex", result.Profile, "auth.json")); got != after {
		t.Fatal("named account lost its newer rotated credential")
	}
	if got := readFixtureFile(t, v.BackupPath("codex", result.Profile, "meta.json")); got != metadata {
		t.Fatal("rotation changed unrelated profile metadata")
	}
}

func TestCaptureDiscoveryNeverOverwritesAnotherCodexWorkspace(t *testing.T) {
	for _, test := range []struct{ name, oldWorkspace, newWorkspace string }{
		{"different workspace", "workspace-old", "workspace-new"},
		{"missing workspace", "workspace-old", ""},
		{"new scoped workspace", "", "workspace-new"},
	} {
		t.Run(test.name, func(t *testing.T) {
			credential := func(workspace, access, lastRefresh string) string {
				idToken := discoveryJWT(t, map[string]interface{}{"email": "shared@example.com", "sub": "same-person"})
				return fmt.Sprintf(`{"tokens":{"access_token":%q,"refresh_token":"same-synthetic-refresh","account_id":%q,"id_token":%q},"last_refresh":%q}`, access, workspace, idToken, lastRefresh)
			}
			before := credential(test.oldWorkspace, "old-access", "2026-10-06T12:00:00Z")
			after := credential(test.newWorkspace, "new-access", "2026-10-06T13:00:00Z")
			v, set, _ := discoveryFixture(t, "codex", map[string]string{"auth.json": after})
			writeSwitchProfile(t, v, "codex", "shared@example.com", map[string]string{"auth.json": before})
			result, err := v.CaptureDiscovery(set)
			if err != nil || !result.Created || !strings.HasPrefix(result.Profile, "auto-") {
				t.Fatalf("workspace collision = %+v, %v", result, err)
			}
			if got := readFixtureFile(t, v.BackupPath("codex", "shared@example.com", "auth.json")); got != before {
				t.Fatal("email collision overwrote another workspace")
			}
		})
	}
}

func TestCaptureDiscoveryKeepsNewerSavedGrant(t *testing.T) {
	old := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	newer := old.Add(time.Hour)
	before := string(codexAuthBytes(t, "alice@example.com", newer, &newer))
	stale := string(codexAuthBytes(t, "alice@example.com", old, &old))
	v, set, _ := discoveryFixture(t, "codex", map[string]string{"auth.json": stale})
	writeSwitchProfile(t, v, "codex", "alice", map[string]string{"auth.json": before})
	result, err := v.CaptureDiscovery(set)
	if err != nil || !result.KeptNewer || !result.Unchanged || result.Profile != "alice" {
		t.Fatalf("stale capture = %+v, %v", result, err)
	}
	if got := readFixtureFile(t, v.BackupPath("codex", "alice", "auth.json")); got != before {
		t.Fatal("stale native credential downgraded saved grant")
	}
}

func TestCaptureDiscoveryPreservesVerifiedClaudeRotationAndNewLogin(t *testing.T) {
	initial := claudeRotationCreds("synthetic-access-one", "synthetic-stable-refresh", 1000)
	rotated := claudeRotationCreds("synthetic-access-two", "synthetic-stable-refresh", 2000)
	unproven := claudeRotationCreds("synthetic-other-access", "synthetic-other-refresh", 3000)
	v, set, live := discoveryFixture(t, "claude", map[string]string{claudeCredentialsFile: initial})
	account := identity.Identity{AccountID: "account-a", OrganizationID: "org-a"}
	setClaudeFixtureIdentities(t, v, map[string]identity.Identity{initial: account, rotated: account})
	first, err := v.CaptureDiscovery(set)
	if err != nil || !first.Created || first.Profile != "account-a" || first.Identity == nil || !first.Identity.Verified {
		t.Fatalf("verified capture = %+v, %v", first, err)
	}
	writeFixtureFile(t, filepath.Join(live, claudeCredentialsFile), rotated)
	second, err := v.CaptureDiscovery(set)
	if err != nil || !second.Updated || second.Profile != first.Profile {
		t.Fatalf("verified account-and-organization continuity = %+v, %v", second, err)
	}
	writeFixtureFile(t, filepath.Join(live, claudeCredentialsFile), unproven)
	third, err := v.CaptureDiscovery(set)
	if err != nil || !third.Created || third.Profile == first.Profile {
		t.Fatalf("unproven opaque login = %+v, %v", third, err)
	}
	if got := readFixtureFile(t, v.BackupPath("claude", first.Profile, claudeCredentialsFile)); got != rotated {
		t.Fatal("new anonymous login replaced the previous account")
	}
	// An unchanged refresh token cannot authorize substituting an access
	// token from another login, even when the file advertises a newer expiry.
	mismatched := claudeRotationCreds("synthetic-unverified-access", "synthetic-stable-refresh", 4000)
	writeFixtureFile(t, filepath.Join(live, claudeCredentialsFile), mismatched)
	fourth, err := v.CaptureDiscovery(set)
	if err != nil || !fourth.Created || fourth.Profile == first.Profile || fourth.Identity.Verified {
		t.Fatalf("unverified access substitution reused an account: %+v, %v", fourth, err)
	}
	if got := readFixtureFile(t, v.BackupPath("claude", first.Profile, claudeCredentialsFile)); got != rotated {
		t.Fatal("shared refresh token allowed an unverified access token to overwrite the saved account")
	}
}

func TestCaptureDiscoveryUnverifiedClaudeGrantsStaySeparateAndRepeatOffline(t *testing.T) {
	initial := claudeRotationCreds("unknown-access-one", "shared-refresh", 1000)
	replacement := claudeRotationCreds("unknown-access-two", "shared-refresh", 2000)
	v, set, live := discoveryFixture(t, "claude", map[string]string{claudeCredentialsFile: initial, claudeSettingsFile: aliceSettings(1)})
	setClaudeFixtureIdentities(t, v, nil)
	verify := v.ClaudeIdentityVerifier
	calls := 0
	v.ClaudeIdentityVerifier = func(ctx context.Context, data []byte) (*identity.ClaudeIdentityBinding, error) {
		calls++
		return verify(ctx, data)
	}
	first, err := v.CaptureDiscovery(set)
	if err != nil || !first.Created || !strings.HasPrefix(first.Profile, "auto-") || first.Identity.Email != "" {
		t.Fatalf("unverified initial capture: %+v, %v", first, err)
	}
	if readJSONMap(t, v.BackupPath("claude", first.Profile, claudeSettingsFile))["oauthAccount"] != nil {
		t.Fatal("unverified metadata mislabeled an automatic snapshot")
	}
	writeFixtureFile(t, filepath.Join(live, claudeSettingsFile), bobSettings(2))
	again, err := v.CaptureDiscovery(set)
	if err != nil || !again.Unchanged || again.Profile != first.Profile || calls != 1 {
		t.Fatalf("metadata churn retried verification or changed owner: %+v, %v, calls=%d", again, err, calls)
	}
	writeFixtureFile(t, filepath.Join(live, claudeCredentialsFile), replacement)
	second, err := v.CaptureDiscovery(set)
	if err != nil || !second.Created || second.Profile == first.Profile || calls != 2 {
		t.Fatalf("unverified shared-refresh substitution overwrote a grant: %+v, %v", second, err)
	}
	if got := readFixtureFile(t, v.BackupPath("claude", first.Profile, claudeCredentialsFile)); got != initial {
		t.Fatal("unverified snapshot's original credentials were overwritten")
	}
}

func TestCaptureDiscoverySeparatesClaudeOrganizationsAndPersistsProofs(t *testing.T) {
	personal := claudeRotationCreds("same-user-personal-access", "personal-refresh", 1000)
	team := claudeRotationCreds("same-user-team-access", "team-refresh", 2000)
	v, set, live := discoveryFixture(t, "claude", map[string]string{
		claudeCredentialsFile: personal,
		claudeSettingsFile:    aliceSettings(1),
	})
	setClaudeFixtureIdentities(t, v, map[string]identity.Identity{
		personal: {AccountID: "same-user", OrganizationID: "personal-org", Organization: "Personal", Email: "shared@example.com"},
		team:     {AccountID: "same-user", OrganizationID: "team-org", Organization: "Team", Email: "shared@example.com"},
	})
	first, err := v.CaptureDiscovery(set)
	if err != nil || !first.Created || first.Identity.OrganizationID != "personal-org" {
		t.Fatalf("personal discovery: %+v, %v", first, err)
	}
	// A second session selects Team but leaves the personal account block.
	writeFixtureFile(t, filepath.Join(live, claudeCredentialsFile), team)
	second, err := v.CaptureDiscovery(set)
	if err != nil || !second.Created || second.Profile == first.Profile || second.Identity.OrganizationID != "team-org" {
		t.Fatalf("Team discovery collapsed the shared email: %+v, %v", second, err)
	}
	for _, entry := range []struct {
		result       *DiscoveryResult
		credentials  string
		organization string
	}{{first, personal, "personal-org"}, {second, team, "team-org"}} {
		path := v.BackupPath("claude", entry.result.Profile, claudeCredentialsFile)
		if got := readFixtureFile(t, path); got != entry.credentials {
			t.Fatal("discovered organization contains another organization's credentials")
		}
		binding, err := identity.ReadClaudeIdentityBinding(path)
		if err != nil || binding == nil || binding.Identity.OrganizationID != entry.organization {
			t.Fatalf("discovery did not persist the matching organization proof: %v", err)
		}
		settings := readJSONMap(t, v.BackupPath("claude", entry.result.Profile, claudeSettingsFile))
		if settings["oauthAccount"].(map[string]interface{})["organizationUuid"] != entry.organization {
			t.Fatal("saved account block disagrees with the verified token identity")
		}
	}
	// New process state must identify a repeated grant from the persisted
	// proof even when verification is unavailable and the token has expired.
	restarted := NewVault(v.basePath)
	restarted.ClaudeIdentityVerifier = func(context.Context, []byte) (*identity.ClaudeIdentityBinding, error) {
		t.Fatal("repeated discovery contacted the identity endpoint")
		return nil, identity.ErrClaudeIdentityUnavailable
	}
	again, err := restarted.CaptureDiscovery(set)
	if err != nil || !again.Unchanged || again.Profile != second.Profile || !again.Identity.Verified || again.Identity.OrganizationID != "team-org" {
		t.Fatalf("restart lost exact-token organization identity: %+v, %v", again, err)
	}
}

func TestCaptureDiscoveryChecksConcurrentClaudeWriterAfterVerification(t *testing.T) {
	for _, replaceCredential := range []bool{false, true} {
		name := "stale-label-only"
		if replaceCredential {
			name = "new-token-generation"
		}
		t.Run(name, func(t *testing.T) {
			original := claudeRotationCreds("captured-access", "captured-refresh", 1000)
			replacement := claudeRotationCreds("concurrent-access", "concurrent-refresh", 2000)
			v, set, live := discoveryFixture(t, "claude", map[string]string{claudeCredentialsFile: original, claudeSettingsFile: aliceSettings(1)})
			setClaudeFixtureIdentities(t, v, map[string]identity.Identity{
				original: {AccountID: "captured-account", OrganizationID: "captured-org", Email: "captured@example.com"},
			})
			verify := v.ClaudeIdentityVerifier
			v.ClaudeIdentityVerifier = func(ctx context.Context, data []byte) (*identity.ClaudeIdentityBinding, error) {
				binding, err := verify(ctx, data)
				// Model an independently running Claude session writing during
				// the provider round trip. It does not share CAAM's vault lock.
				writeFixtureFile(t, filepath.Join(live, claudeSettingsFile), bobSettings(2))
				if replaceCredential {
					writeFixtureFile(t, filepath.Join(live, claudeCredentialsFile), replacement)
				}
				return binding, err
			}
			result, err := v.CaptureDiscovery(set)
			if replaceCredential {
				profiles, listErr := v.List("claude")
				if err == nil || result != nil || listErr != nil || len(profiles) != 0 {
					t.Fatalf("concurrent token replacement published an inconsistent snapshot: %+v, %v; profiles=%v, %v", result, err, profiles, listErr)
				}
				return
			}
			if err != nil || !result.Created || !result.Identity.Verified || result.Identity.OrganizationID != "captured-org" {
				t.Fatalf("stale concurrent label overrode the captured token identity: %+v, %v", result, err)
			}
			settings := readJSONMap(t, v.BackupPath("claude", result.Profile, claudeSettingsFile))
			account := settings["oauthAccount"].(map[string]interface{})
			if account["accountUuid"] != "captured-account" || account["organizationUuid"] != "captured-org" {
				t.Fatal("concurrent metadata mislabelled the saved credentials")
			}
		})
	}
}

func TestCaptureDiscoverySecondaryCredentialIsNeverLostToStalePrimary(t *testing.T) {
	id := discoveryJWT(t, map[string]interface{}{"email": "gemini@example.com", "sub": "google-user"})
	makeAuth := func(access string, expiry int64) string {
		return fmt.Sprintf(`{"access_token":%q,"refresh_token":"stable-synthetic-refresh","id_token":%q,"expiry_date":%d}`, access, id, expiry)
	}
	old := makeAuth("old-access", 1000)
	newer := makeAuth("newer-access", 2000)
	v, set, _ := discoveryFixture(t, "gemini", map[string]string{"oauth_creds.json": old, ".env": "GEMINI_API_KEY=changed-synthetic-key"})
	writeSwitchProfile(t, v, "gemini", "gemini@example.com", map[string]string{"oauth_creds.json": newer, ".env": "GEMINI_API_KEY=old-synthetic-key"})
	result, err := v.CaptureDiscovery(set)
	if err != nil || !result.Created || result.KeptNewer {
		t.Fatalf("independent API key change = %+v, %v", result, err)
	}
	if got := readFixtureFile(t, v.BackupPath("gemini", result.Profile, ".env")); got != "GEMINI_API_KEY=changed-synthetic-key" {
		t.Fatal("older OAuth suppressed a newly discovered API key")
	}
	if got := readFixtureFile(t, v.BackupPath("gemini", "gemini@example.com", "oauth_creds.json")); got != newer {
		t.Fatal("secondary credential capture downgraded the named OAuth profile")
	}
}

func TestCaptureDiscoveryRepairsStaleClaudeMetadataFromProviderProof(t *testing.T) {
	credential := `{"claudeAiOauth":{"accessToken":"synthetic-access","refreshToken":"synthetic-refresh","accountId":"new-account","email":"new@example.com","expiresAt":2000}}`
	settings := `{"oauthAccount":{"accountUuid":"old-account","emailAddress":"old@example.com"}}`
	v, set, live := discoveryFixture(t, "claude", map[string]string{claudeCredentialsFile: credential, claudeSettingsFile: settings})
	setClaudeFixtureIdentities(t, v, map[string]identity.Identity{
		credential: {AccountID: "new-account", OrganizationID: "new-org", Email: "new@example.com"},
	})
	result, err := v.CaptureDiscovery(set)
	if err != nil || !result.Created || result.Profile != "new@example.com" {
		t.Fatalf("provider-confirmed capture = %+v, %v", result, err)
	}
	saved := readJSONMap(t, v.BackupPath("claude", result.Profile, claudeSettingsFile))
	account, _ := saved["oauthAccount"].(map[string]interface{})
	if account["accountUuid"] != "new-account" || account["organizationUuid"] != "new-org" || account["emailAddress"] != "new@example.com" {
		t.Fatal("saved account metadata does not describe the verified tokens")
	}
	if readFixtureFile(t, filepath.Join(live, claudeSettingsFile)) != settings {
		t.Fatal("discovery modified shared native metadata")
	}
}

func TestCaptureDiscoveryIgnoresPolicyChurnButChecksCredentialAndIdentity(t *testing.T) {
	credential := `{"claudeAiOauth":{"accessToken":"synthetic-access","refreshToken":"synthetic-refresh","accountId":"account-a","email":"a@example.com","expiresAt":2000}}`
	settings := `{"oauthAccount":{"accountUuid":"account-a","emailAddress":"a@example.com"},"numStartups":1}`
	v, set, live := discoveryFixture(t, "claude", map[string]string{claudeCredentialsFile: credential, claudeSettingsFile: settings, "settings.json": `{"model":"old"}`})
	first, err := v.CaptureDiscovery(set)
	if err != nil {
		t.Fatal(err)
	}
	captured, err := readSwitchState(set, "")
	if err != nil {
		t.Fatal(err)
	}
	writeFixtureFile(t, filepath.Join(live, claudeSettingsFile), strings.Replace(settings, `"numStartups":1`, `"numStartups":42`, 1))
	writeFixtureFile(t, filepath.Join(live, "settings.json"), `{"model":"new"}`)
	if err := checkDiscoveryUnchanged(set, captured); err != nil {
		t.Fatalf("unrelated policy churn blocked a stable login: %v", err)
	}
	again, err := v.CaptureDiscovery(set)
	if err != nil || !again.Unchanged || again.Profile != first.Profile {
		t.Fatalf("policy-only capture = %+v, %v", again, err)
	}
	if got := readFixtureFile(t, v.BackupPath("claude", first.Profile, "settings.json")); got != `{"model":"old"}` {
		t.Fatal("policy churn overwrote saved settings")
	}
	writeFixtureFile(t, filepath.Join(live, claudeCredentialsFile), strings.Replace(credential, "synthetic-access", "synthetic-different-access", 1))
	if err := checkDiscoveryUnchanged(set, captured); err == nil {
		t.Fatal("credential race was not detected")
	}
}

func TestCaptureDiscoveryReadsAuthoritativeKeychainWithoutMirroring(t *testing.T) {
	f := newKeychainFixture(t)
	credential := keychainCreds("synthetic-authoritative-access")
	f.storeToken(credential)
	result, err := f.vault.CaptureDiscovery(f.fileSet)
	if err != nil || !result.Created {
		t.Fatalf("keychain capture = %+v, %v", result, err)
	}
	if _, err := os.Stat(f.credPath); !os.IsNotExist(err) {
		t.Fatal("discovery created a live keychain mirror")
	}
	if got := readFixtureFile(t, f.vault.BackupPath("claude", result.Profile, claudeCredentialsFile)); got != credential {
		t.Fatal("capture did not save authoritative keychain bytes")
	}
}

func TestCaptureDiscoveryExplicitClaudeConfigRemainsIsolatedAndRestorable(t *testing.T) {
	for _, legacyLocation := range []bool{false, true} {
		t.Run(fmt.Sprintf("legacy-location=%t", legacyLocation), func(t *testing.T) {
			f := newKeychainFixture(t)
			hostToken := keychainCreds("synthetic-host-keychain")
			f.storeToken(hostToken)
			configDir := filepath.Join(t.TempDir(), "selected-config")
			if legacyLocation {
				configDir = filepath.Dir(f.credPath)
			}
			if err := os.MkdirAll(configDir, 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("CLAUDE_CONFIG_DIR", configDir)
			set := ClaudeAuthFiles()
			credential := `{"claudeAiOauth":{"accessToken":"synthetic-selected-access","refreshToken":"synthetic-selected-refresh","accountId":"selected-account","email":"selected@example.com","expiresAt":2000}}`
			setClaudeFixtureIdentities(t, f.vault, map[string]identity.Identity{
				credential: {AccountID: "selected-account", OrganizationID: "selected-org", Email: "selected@example.com"},
			})
			session := `{"oauthAccount":{"accountUuid":"selected-account","emailAddress":"selected@example.com"},"projects":{"/synthetic-repo":{"history":["selected-history"],"lastSessionId":"selected-session","allowedTools":["Read"]}}}`
			settings := `{"apiKeyHelper":"selected-helper","env":{"PRIVATE_GATEWAY":"selected-gateway"},"model":"old-shared-model"}`
			for name, data := range map[string]string{claudeCredentialsFile: credential, claudeSettingsFile: session, "settings.json": settings} {
				writeFixtureFile(t, filepath.Join(configDir, name), data)
			}
			result, err := f.vault.CaptureDiscovery(set)
			if err != nil || !result.Created || result.Profile != "selected@example.com" {
				t.Fatalf("selected native store = %+v, %v", result, err)
			}
			if got := readFixtureFile(t, f.vault.BackupPath("claude", result.Profile, claudeCredentialsFile)); got != credential {
				t.Fatal("explicit config discovery borrowed the default keychain")
			}
			if _, err := os.Stat(f.vault.BackupPath("claude", result.Profile, "config.json")); !os.IsNotExist(err) {
				t.Fatal("explicit config discovery captured the host Desktop cache")
			}
			writeFixtureFile(t, filepath.Join(configDir, claudeCredentialsFile), `{"claudeAiOauth":{"accessToken":"synthetic-other-access","refreshToken":"synthetic-other-refresh","accountId":"other-account","email":"other@example.com","expiresAt":3000}}`)
			writeFixtureFile(t, filepath.Join(configDir, claudeSettingsFile), `{"oauthAccount":{"accountUuid":"other-account","emailAddress":"other@example.com"},"projects":{"/synthetic-repo":{"history":["other-history"],"lastSessionId":"other-session","allowedTools":["Bash"]}}}`)
			writeFixtureFile(t, filepath.Join(configDir, "settings.json"), `{"apiKeyHelper":"other-helper","env":{"PRIVATE_GATEWAY":"other-gateway"},"model":"new-shared-model"}`)
			if err := f.vault.Restore(set, result.Profile); err != nil {
				t.Fatalf("restore discovered native store: %v", err)
			}
			if got := readFixtureFile(t, filepath.Join(configDir, claudeCredentialsFile)); got != credential {
				t.Fatal("discovered profile did not restore the selected credential")
			}
			var restoredSettings struct {
				Helper string            `json:"apiKeyHelper"`
				Model  string            `json:"model"`
				Env    map[string]string `json:"env"`
			}
			if err := json.Unmarshal(readBytes(t, filepath.Join(configDir, "settings.json")), &restoredSettings); err != nil {
				t.Fatal(err)
			}
			if restoredSettings.Helper != "selected-helper" || restoredSettings.Env["PRIVATE_GATEWAY"] != "selected-gateway" || restoredSettings.Model != "new-shared-model" {
				t.Fatalf("account helper/private env or shared policy was lost: %+v", restoredSettings)
			}
			var restoredSession struct {
				Projects map[string]struct {
					History      []string `json:"history"`
					LastSession  string   `json:"lastSessionId"`
					AllowedTools []string `json:"allowedTools"`
				} `json:"projects"`
			}
			if err := json.Unmarshal(readBytes(t, filepath.Join(configDir, claudeSettingsFile)), &restoredSession); err != nil {
				t.Fatal(err)
			}
			project := restoredSession.Projects["/synthetic-repo"]
			if len(project.History) != 1 || project.History[0] != "selected-history" || project.LastSession != "selected-session" || len(project.AllowedTools) != 1 || project.AllowedTools[0] != "Bash" {
				t.Fatalf("restored project crossed account sessions or lost shared permissions: %+v", project)
			}
			if got, ok := f.storedToken(); !ok || got != hostToken {
				t.Fatal("explicit config capture/restore changed the default keychain")
			}
		})
	}
}

func TestCaptureDiscoveryTracksClaudePrivateSettingsUsingConfiguredPolicy(t *testing.T) {
	configHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configHome)
	if err := os.MkdirAll(filepath.Join(configHome, "caam"), 0700); err != nil {
		t.Fatal(err)
	}
	writeFixtureFile(t, filepath.Join(configHome, "caam", "config.json"), `{"claude_settings":{"shared_env_keys":["ANTHROPIC_MODEL"]}}`)
	credential := `{"claudeAiOauth":{"accessToken":"synthetic-access","refreshToken":"synthetic-refresh","email":"claude@example.com","expiresAt":2000}}`
	settings := `{"apiKeyHelper":"same-helper","env":{"PRIVATE_GATEWAY":"gateway-one","ANTHROPIC_BASE_URL":"https://first.invalid","ANTHROPIC_MODEL":"model-one"}}`
	v, set, live := discoveryFixture(t, "claude", map[string]string{claudeCredentialsFile: credential, "settings.json": settings})
	first, err := v.CaptureDiscovery(set)
	if err != nil {
		t.Fatal(err)
	}
	sharedChange := strings.Replace(settings, "model-one", "model-two", 1)
	writeFixtureFile(t, filepath.Join(live, "settings.json"), sharedChange)
	if DiscoveryFileFingerprint("claude", "settings.json", []byte(settings)) != DiscoveryFileFingerprint("claude", "settings.json", []byte(sharedChange)) {
		t.Fatal("explicitly shared environment policy changed the credential fingerprint")
	}
	again, err := v.CaptureDiscovery(set)
	if err != nil || !again.Unchanged || again.Profile != first.Profile {
		t.Fatalf("shared environment policy churn = %+v, %v", again, err)
	}
	privateChange := strings.Replace(sharedChange, "gateway-one", "gateway-two", 1)
	writeFixtureFile(t, filepath.Join(live, "settings.json"), privateChange)
	if DiscoveryFileFingerprint("claude", "settings.json", []byte(sharedChange)) == DiscoveryFileFingerprint("claude", "settings.json", []byte(privateChange)) {
		t.Fatal("private helper environment change was not observed")
	}
	changed, err := v.CaptureDiscovery(set)
	if err != nil || !changed.Created || changed.Profile == first.Profile {
		t.Fatalf("private helper environment change = %+v, %v", changed, err)
	}
	if got := readFixtureFile(t, v.BackupPath("claude", first.Profile, "settings.json")); got != settings {
		t.Fatal("private settings change overwrote the previous captured account state")
	}
	if got := readFixtureFile(t, v.BackupPath("claude", changed.Profile, "settings.json")); got != privateChange {
		t.Fatal("new private helper configuration was not preserved")
	}
}

func TestCaptureDiscoveryRejectsUnrestorableClaudeProjectState(t *testing.T) {
	for _, state := range []string{`{"projects":[]}`, `{"projects":"invalid"}`, `{"projects":{"/synthetic-repo":42}}`} {
		t.Run(state, func(t *testing.T) {
			v, set, _ := discoveryFixture(t, "claude", map[string]string{claudeCredentialsFile: keychainCreds("synthetic-access"), claudeSettingsFile: state})
			if _, err := v.CaptureDiscovery(set); !errors.Is(err, ErrInvalidCredentials) {
				t.Fatalf("unrestorable project state = %v", err)
			}
			profiles, _ := v.List("claude")
			if len(profiles) != 0 {
				t.Fatal("capture published a profile that Restore would reject")
			}
		})
	}
}

func TestCaptureDiscoveryRestoresClaudeNullProjectRevocation(t *testing.T) {
	credential := keychainCreds("synthetic-selected-access")
	state := `{"projects":null}`
	v, set, live := discoveryFixture(t, "claude", map[string]string{claudeCredentialsFile: credential, claudeSettingsFile: state})
	result, err := v.CaptureDiscovery(set)
	if err != nil || !result.Created {
		t.Fatalf("capture null-project revocation = %+v, %v", result, err)
	}
	if got := readFixtureFile(t, v.BackupPath("claude", result.Profile, claudeSettingsFile)); got != state {
		t.Fatal("discovery did not preserve the captured project revocation")
	}
	writeFixtureFile(t, filepath.Join(live, claudeCredentialsFile), keychainCreds("synthetic-other-access"))
	setClaudeFixtureIdentities(t, v, map[string]identity.Identity{
		credential: {AccountID: "verified-selected", OrganizationID: "verified-selected-org"},
	})
	if err := v.Restore(set, result.Profile); err != nil {
		t.Fatalf("restore null-project revocation: %v", err)
	}
	if got := readFixtureFile(t, filepath.Join(live, claudeCredentialsFile)); got != credential {
		t.Fatal("null-project state prevented credential restoration")
	}
	var restored map[string]json.RawMessage
	if err := json.Unmarshal(readBytes(t, filepath.Join(live, claudeSettingsFile)), &restored); err != nil {
		t.Fatal(err)
	}
	if raw, exists := restored["projects"]; exists && string(raw) != "null" && string(raw) != "{}" {
		t.Fatal("restoring captured revocation resurrected project policy")
	}
}

func TestCaptureDiscoveryPromotesSafetySnapshotToUserProfile(t *testing.T) {
	credential := `{"tokens":{"access_token":"synthetic-access","refresh_token":"synthetic-refresh","account_id":"workspace"}}`
	v, set, _ := discoveryFixture(t, "codex", map[string]string{"auth.json": credential})
	writeSwitchProfile(t, v, "codex", "_backup_saved", map[string]string{"auth.json": credential})
	result, err := v.CaptureDiscovery(set)
	if err != nil || !result.Created || IsSystemProfile(result.Profile) {
		t.Fatalf("discovered account only exists as a non-routable safety snapshot: %+v, %v", result, err)
	}
}

func TestCaptureDiscoveryConcurrentCallsPublishOneCompleteProfile(t *testing.T) {
	credential := `{"accessToken":"synthetic-access","refreshToken":"synthetic-refresh"}`
	v, set, _ := discoveryFixture(t, "cursor", map[string]string{"auth.json": credential})
	var wg sync.WaitGroup
	results := make(chan *DiscoveryResult, 8)
	errors := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			result, err := v.CaptureDiscovery(set)
			results <- result
			errors <- err
		}()
	}
	wg.Wait()
	close(results)
	close(errors)
	for err := range errors {
		if err != nil {
			t.Fatal(err)
		}
	}
	created := 0
	for result := range results {
		if result.Created {
			created++
		}
	}
	profiles, _ := v.List("cursor")
	if created != 1 || len(profiles) != 1 {
		t.Fatalf("concurrent discovery = %d creations, %v profiles", created, profiles)
	}
	if !bytes.Equal(readBytes(t, v.BackupPath("cursor", profiles[0], "auth.json")), []byte(credential)) {
		t.Fatal("concurrent capture published partial credential data")
	}
}

func TestDiscoveryFileFingerprintIgnoresPolicyButTracksAuth(t *testing.T) {
	before := []byte(`{"apiKeyHelper":"synthetic-helper","model":"a"}`)
	after := []byte(`{"apiKeyHelper":"synthetic-helper","model":"b"}`)
	if DiscoveryFileFingerprint("claude", "settings.json", before) != DiscoveryFileFingerprint("claude", "settings.json", after) {
		t.Fatal("model setting changes affected the authentication fingerprint")
	}
	if DiscoveryFileFingerprint("claude", "settings.json", before) == DiscoveryFileFingerprint("claude", "settings.json", []byte(`{"apiKeyHelper":"different-helper"}`)) {
		t.Fatal("changed authentication helper did not affect the fingerprint")
	}
	if DiscoveryFileFingerprint("codex", "auth.json", []byte(`null`)) == DiscoveryFileFingerprint("codex", "auth.json", []byte(`[]`)) {
		t.Fatal("different malformed states cannot be observed independently")
	}
}

func TestCaptureDiscoveryConsultsLiveCodexStoreAtPublication(t *testing.T) {
	v, set, live := discoveryFixture(t, "codex", map[string]string{"auth.json": `{"OPENAI_API_KEY":"synthetic-key"}`})
	captured, err := readSwitchStateLimited(set, "", MaxDiscoveryFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(live, "config.toml")
	for _, tc := range []struct {
		name, config string
		inactive     bool
	}{
		{"keyring", "cli_auth_credentials_store='keyring'", true},
		{"automatic", "cli_auth_credentials_store='auto'", true},
		{"ephemeral", "cli_auth_credentials_store='ephemeral'", true},
		{"malformed", "cli_auth_credentials_store={", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeFixtureFile(t, configPath, tc.config)
			if err := checkDiscoveryUnchanged(set, captured); err == nil {
				t.Fatal("a store change after credential capture allowed publication")
			}
			result, err := v.CaptureDiscovery(set)
			if result != nil || err == nil || errors.Is(err, ErrNoCredentials) != tc.inactive {
				t.Fatalf("capture from inactive or unreadable store = %+v, %v", result, err)
			}
			if _, err := os.Stat(v.BasePath()); !os.IsNotExist(err) {
				t.Fatalf("a skipped native credential initialized the vault: %v", err)
			}
		})
	}
	writeFixtureFile(t, configPath, "model='updated'\n[profiles.work]\ncli_auth_credentials_store='keyring'")
	if err := checkDiscoveryUnchanged(set, captured); err != nil {
		t.Fatalf("unrelated settings interrupted capture: %v", err)
	}
	result, err := v.CaptureDiscovery(set)
	if err != nil || !result.Created {
		t.Fatalf("file-backed capture = %+v, %v", result, err)
	}
	if _, err := os.Stat(v.BackupPath("codex", result.Profile, "config.toml")); !os.IsNotExist(err) {
		t.Fatalf("native policy was copied into the saved login: %v", err)
	}
}

func TestDiscoveryFingerprintTracksGeminiSelectorWithoutTreatingItAsCredential(t *testing.T) {
	oauth := []byte(`{"selectedAuthType":"oauth-personal","theme":"light"}`)
	key := []byte(`{"security":{"auth":{"selectedType":"gemini-api-key"}},"theme":"dark"}`)
	keyPolicy := []byte(`{"selectedAuthType":"gemini-api-key","theme":"light"}`)
	fingerprint := func(data []byte) string { return DiscoveryFileFingerprint("gemini", "settings.json", data) }
	if fingerprint(oauth) == "" || fingerprint(oauth) == fingerprint(key) {
		t.Fatal("changing only the selected auth method cannot trigger discovery")
	}
	if fingerprint(key) != fingerprint(keyPolicy) {
		t.Fatal("equivalent native selector or unrelated policy changed the auth fingerprint")
	}
	if fingerprint([]byte(`{"selectedAuthType":7}`)) == fingerprint([]byte(`{"selectedAuthType":8}`)) {
		t.Fatal("malformed selector changes cannot trigger a recovery attempt")
	}
	if err := ValidateCredentialData("gemini", "settings.json", key); !errors.Is(err, ErrNoCredentials) {
		t.Fatalf("a selector alone became an access credential: %v", err)
	}
}

func TestCaptureDiscoveryBoundsNativeCredentialReads(t *testing.T) {
	v, set, live := discoveryFixture(t, "codex", map[string]string{"auth.json": `{"access_token":"synthetic-small"}`})
	path := filepath.Join(live, "auth.json")
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(path, os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(MaxDiscoveryFileBytes + 1); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := v.CaptureDiscovery(set); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("oversized native credential = %v", err)
	}
	// Simulate the file growing after Lstat: the opened-file read must still
	// enforce the limit rather than trusting the earlier small size.
	if _, err := readSwitchSource(path, before, MaxDiscoveryFileBytes); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("credential grew after size check: %v", err)
	}
	profiles, _ := v.List("codex")
	if len(profiles) != 0 {
		t.Fatal("oversized credential published a profile")
	}
}

func TestCredentialFileSizeLimitScopesClaudeDocuments(t *testing.T) {
	for _, tc := range []struct {
		tool, filename string
		want           int64
	}{
		{"claude", "settings.json", MaxSettingsDocumentBytes},
		{"claude", filepath.Join("config", ".claude.json"), MaxSettingsDocumentBytes},
		{"claude", ".credentials.json", MaxDiscoveryFileBytes},
		{"claude", "auth.json", MaxDiscoveryFileBytes},
		{"claude", "imported-api-key-helper-settings.json", MaxDiscoveryFileBytes},
		{"claude", "settings.json.backup", MaxDiscoveryFileBytes},
		{"codex", "settings.json", MaxDiscoveryFileBytes},
		{"gemini", "settings.json", MaxDiscoveryFileBytes},
		{"grok", ".claude.json", MaxDiscoveryFileBytes},
	} {
		t.Run(tc.tool+"/"+tc.filename, func(t *testing.T) {
			if got := CredentialFileSizeLimit(tc.tool, tc.filename); got != tc.want {
				t.Fatalf("file size limit = %d, want %d", got, tc.want)
			}
		})
	}
}
