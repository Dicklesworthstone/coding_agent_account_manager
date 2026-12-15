package vaulttransfer

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
)

func writeProfileFile(t *testing.T, directory, name, contents string) {
	t.Helper()
	path := filepath.Join(directory, name)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
}

func requireProfileFile(t *testing.T, directory, name, expected string) {
	t.Helper()
	contents, err := os.ReadFile(filepath.Join(directory, name))
	if err != nil || string(contents) != expected {
		t.Fatalf("profile file %s did not retain its expected generation (read error: %v)", name, err)
	}
}

type memoryCredentialFiles struct {
	files map[string][]byte
}

func (m memoryCredentialFiles) Entries() []Entry {
	entries := make([]Entry, 0, len(m.files))
	for name, data := range m.files {
		entries = append(entries, Entry{Name: name, Mode: 0600, Size: int64(len(data))})
	}
	return entries
}

func (m memoryCredentialFiles) ReadFile(name string) ([]byte, bool, error) {
	data, ok := m.files[name]
	if !ok {
		return nil, false, nil
	}
	return append([]byte(nil), data...), true, nil
}

func captureTestProfile(t *testing.T, path string) *Snapshot {
	t.Helper()
	snapshot, err := Capture(path)
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func geminiTransferGrant(t *testing.T, access, refresh string, expiry time.Time, extra map[string]any) string {
	t.Helper()
	grant := map[string]any{"access_token": access}
	if refresh != "" {
		grant["refresh_token"] = refresh
	}
	if !expiry.IsZero() {
		grant["expiry_date"] = expiry.UnixMilli()
	}
	for key, value := range extra {
		grant[key] = value
	}
	data, err := json.Marshal(grant)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func geminiTransferID(subject string) string {
	claims, _ := json.Marshal(map[string]string{"sub": subject, "email": "shared@example.invalid"})
	return "e30." + base64.RawURLEncoding.EncodeToString(claims) + ".synthetic"
}

func TestGeminiTransferInspectsOnlySelectedCapturedCredentials(t *testing.T) {
	expiry := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	selected := geminiTransferGrant(t, "synthetic-selected", "synthetic-refresh", expiry, nil)
	ignored := geminiTransferGrant(t, "synthetic-ignored", "synthetic-other-refresh", expiry.Add(24*time.Hour), nil)
	for _, tc := range []struct {
		name   string
		files  map[string]string
		method string
		fail   bool
	}{
		{"native cache wins over legacy and settings", map[string]string{"oauth_creds.json": selected, "oauth_credentials.json": ignored, "settings.json": ignored}, "oauth", false},
		{"native cache without settings", map[string]string{"oauth_creds.json": selected}, "oauth", false},
		{"legacy cache remains read only", map[string]string{"oauth_credentials.json": selected}, "oauth", false},
		{"legacy settings grant", map[string]string{"settings.json": selected}, "oauth", false},
		{"explicit OAuth ignores dotenv key", map[string]string{"settings.json": `{"security":{"auth":{"selectedType":"oauth-personal"}}}`, ".env": "GEMINI_API_KEY=synthetic-ignored-key\n", "oauth_creds.json": selected}, "oauth", false},
		{"GCA dotenv selects OAuth", map[string]string{".env": "GOOGLE_GENAI_USE_GCA=true\nGEMINI_API_KEY=synthetic-ignored-key\n", "oauth_creds.json": selected}, "oauth", false},
		{"explicit API key ignores malformed cache", map[string]string{"settings.json": `{"security":{"auth":{"selectedType":"gemini-api-key"}}}`, ".env": "GEMINI_API_KEY=synthetic-selected-key\n", "oauth_creds.json": "not JSON"}, "api-key", false},
		{"dotenv API key ignores newer OAuth", map[string]string{".env": "GEMINI_API_KEY=synthetic-selected-key\n", "oauth_creds.json": ignored}, "api-key", false},
		{"present malformed native suppresses legacy", map[string]string{"oauth_creds.json": "not JSON", "oauth_credentials.json": selected, "settings.json": selected}, "", true},
		{"present empty native suppresses legacy", map[string]string{"oauth_creds.json": "", "oauth_credentials.json": selected}, "", true},
		{"present empty settings are not absent", map[string]string{"settings.json": "", "oauth_creds.json": selected}, "", true},
		{"present whitespace settings are not absent", map[string]string{"settings.json": " \n\t", "oauth_creds.json": selected}, "", true},
		{"malformed selector suppresses OAuth", map[string]string{"settings.json": `{"security":{"auth":{"selectedType":null}}}`, "oauth_creds.json": selected}, "", true},
		{"conflicting selectors", map[string]string{"settings.json": `{"selectedAuthType":"oauth-personal","security":{"auth":{"selectedType":"gemini-api-key"}}}`, "oauth_creds.json": selected}, "", true},
		{"selected API key missing", map[string]string{"settings.json": `{"selectedAuthType":"gemini-api-key"}`, "oauth_creds.json": selected}, "", true},
		{"Vertex settings ignore stale OAuth", map[string]string{"settings.json": `{"selectedAuthType":"vertex-ai"}`, "oauth_creds.json": selected}, "", true},
		{"Vertex dotenv ignores stale settings grant", map[string]string{"settings.json": selected, ".env": "GOOGLE_GENAI_USE_VERTEXAI=true\n"}, "", true},
		{"Vertex ADC pointer is not opened", map[string]string{".env": "GOOGLE_APPLICATION_CREDENTIALS=/nonexistent/private-adc.json\n", "oauth_creds.json": selected}, "", true},
		{"Vertex project without settings", map[string]string{".env": "GOOGLE_CLOUD_PROJECT=synthetic-project\nGOOGLE_CLOUD_LOCATION=us-central1\n", "oauth_creds.json": selected}, "", true},
		{"policy alone is not a login", map[string]string{"settings.json": `{"theme":"dark"}`}, "", true},
		{"noncanonical native filename", map[string]string{"OAUTH_CREDS.JSON": selected}, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, data := range tc.files {
				writeProfileFile(t, dir, name, data)
			}
			source := captureTestProfile(t, dir)
			observed, err := InspectGemini(source)
			if (err != nil) != tc.fail {
				t.Fatalf("selected-source inspection error = %v, want failure %v", err, tc.fail)
			}
			if !tc.fail {
				if observed.Method != tc.method {
					t.Fatalf("method = %q, want %q", observed.Method, tc.method)
				}
				if tc.method == "oauth" && !observed.ExpiresAt.Equal(expiry) {
					t.Fatal("expiry came from an ignored credential source")
				}
				if tc.method == "api-key" && (!observed.ExpiresAt.IsZero() || observed.fingerprint != geminiDigest("synthetic-selected-key")) {
					t.Fatal("selected API key inherited an ignored OAuth identity or expiry")
				}
			}
			if err := source.Check(); err != nil {
				t.Fatalf("read-only transfer inspection changed the source: %v", err)
			}
		})
	}
}

func TestGeminiTransferRejectsUncapturedAuthenticationRoutes(t *testing.T) {
	grant := geminiTransferGrant(t, "synthetic-selected", "synthetic-family", time.Now().Add(time.Hour), nil)
	for _, method := range []string{"oauth-personal", "gemini-api-key"} {
		for _, key := range []string{
			"GOOGLE_CLOUD_ACCESS_TOKEN", "GOOGLE_APPLICATION_CREDENTIALS", "CLOUDSDK_CONFIG",
			"GOOGLE_GEMINI_BASE_URL", "GOOGLE_VERTEX_BASE_URL", "CODE_ASSIST_ENDPOINT", "GEMINI_CLI_CUSTOM_HEADERS",
			"GEMINI_FORCE_ENCRYPTED_FILE_STORAGE", "CLOUD_SHELL", "GEMINI_CLI_USE_COMPUTE_ADC", "GEMINI_API_KEY_AUTH_MECHANISM",
		} {
			t.Run(method+"/"+key, func(t *testing.T) {
				value := "synthetic-external-authentication"
				if key == "GEMINI_FORCE_ENCRYPTED_FILE_STORAGE" || key == "CLOUD_SHELL" || key == "GEMINI_CLI_USE_COMPUTE_ADC" {
					value = "true"
				}
				if key == "GEMINI_API_KEY_AUTH_MECHANISM" {
					value = "bearer"
				}
				dir := t.TempDir()
				settings, _ := json.Marshal(map[string]any{"security": map[string]any{"auth": map[string]string{"selectedType": method}}})
				writeProfileFile(t, dir, "settings.json", string(settings))
				writeProfileFile(t, dir, "oauth_creds.json", grant)
				// The native direct-token branch treats the string "false"
				// as truthy. An explicit OAuth selector must not let that
				// route borrow ownership from its unused saved OAuth cache.
				writeProfileFile(t, dir, ".env", "GEMINI_API_KEY=synthetic-key\nGOOGLE_GENAI_USE_GCA=false\n"+key+"="+value+"\n")
				source := captureTestProfile(t, dir)
				if _, err := InspectGemini(source); err == nil {
					t.Fatal("uncaptured native authentication route inherited saved credential ownership")
				}
				if source.Check() != nil {
					t.Fatal("rejected native authentication route changed its saved files")
				}
			})
		}
	}
	for _, tc := range []struct {
		name, settings, env string
		fail                bool
	}{
		{"external enabled", `{"security":{"auth":{"selectedType":"oauth-personal","useExternal":true}}}`, "", true},
		{"external string is not a false boolean", `{"security":{"auth":{"selectedType":"oauth-personal","useExternal":"false"}}}`, "", true},
		{"external null is not a false boolean", `{"security":{"auth":{"selectedType":"oauth-personal","useExternal":null}}}`, "", true},
		{"enforced method conflicts", `{"security":{"auth":{"selectedType":"oauth-personal","enforcedType":"gemini-api-key"}}}`, "", true},
		{"unknown enforced method", `{"security":{"auth":{"enforcedType":"unknown"}}}`, "", true},
		{"null enforced method", `{"security":{"auth":{"enforcedType":null}}}`, "", true},
		{"malformed GCA boolean", `{"selectedAuthType":"oauth-personal"}`, "GOOGLE_GENAI_USE_GCA=1\n", true},
		{"malformed encrypted-store boolean", `{"selectedAuthType":"oauth-personal"}`, "GEMINI_FORCE_ENCRYPTED_FILE_STORAGE=yes\n", true},
		{"case-insensitive direct token alias", `{"selectedAuthType":"oauth-personal"}`, "GOOGLE_GENAI_USE_GCA=false\ngoogle_cloud_access_token=synthetic-other-account\n", true},
		{"case-insensitive API key alias", `{}`, "gemini_api_key=synthetic-other-account\n", true},
		{"explicit method still validates dotenv", `{"selectedAuthType":"oauth-personal"}`, "not-an-assignment\n", true},
		{"implicit OAuth matches enforced method", `{"security":{"auth":{"enforcedType":"oauth-personal","useExternal":false}}}`, "EDITOR=vim\n", false},
		{"explicit false routes preserve benign dotenv", `{"security":{"auth":{"selectedType":"oauth-personal","enforcedType":"oauth-personal","useExternal":false}}}`, "EDITOR=vim\nGOOGLE_GENAI_USE_GCA=false\nGOOGLE_GENAI_USE_VERTEXAI=false\nGEMINI_FORCE_ENCRYPTED_FILE_STORAGE=false\nCLOUD_SHELL=false\nGEMINI_CLI_USE_COMPUTE_ADC=false\nGEMINI_API_KEY_AUTH_MECHANISM=x-goog-api-key\nGOOGLE_CLOUD_ACCESS_TOKEN=\nGOOGLE_CLOUD_PROJECT=synthetic-project\nGOOGLE_CLOUD_LOCATION=us-central1\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeProfileFile(t, dir, "settings.json", tc.settings)
			writeProfileFile(t, dir, ".env", tc.env)
			writeProfileFile(t, dir, "oauth_creds.json", grant)
			source := captureTestProfile(t, dir)
			observed, err := InspectGemini(source)
			if (err != nil) != tc.fail {
				t.Fatalf("captured native route error = %v, want failure %v", err, tc.fail)
			}
			if !tc.fail && observed.Method != "oauth" {
				t.Fatal("benign dotenv or explicit false policy changed selected authentication")
			}
			if source.Check() != nil {
				t.Fatal("captured-route validation changed its source")
			}
		})
	}
}

func TestGeminiTransferPreservesNativeOptionalRefreshForms(t *testing.T) {
	expiry := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, tc := range []struct {
		name       string
		data       string
		wantExpiry time.Time
		fail       bool
	}{
		{"empty optional refresh", geminiTransferGrant(t, "synthetic-access", "", expiry, map[string]any{"refresh_token": ""}), expiry, false},
		{"empty optional alias beside populated refresh", geminiTransferGrant(t, "synthetic-access", "family", expiry, map[string]any{"refreshToken": ""}), expiry, false},
		{"refresh-only grant", `{"client_id":"client","client_secret":"secret","refresh_token":"family"}`, time.Time{}, false},
		{"refresh-only ignores leftover access expiry", `{"client_id":"client","client_secret":"secret","refresh_token":"family","expiry_date":1893553445000}`, time.Time{}, false},
		{"refresh-only missing client", `{"client_secret":"secret","refresh_token":"family"}`, time.Time{}, true},
		{"null optional refresh remains invalid", geminiTransferGrant(t, "synthetic-access", "", expiry, map[string]any{"refresh_token": nil}), time.Time{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeProfileFile(t, dir, "oauth_creds.json", tc.data)
			source := captureTestProfile(t, dir)
			observed, err := InspectGemini(source)
			if (err != nil) != tc.fail {
				t.Fatalf("native grant inspection error = %v, want failure %v", err, tc.fail)
			}
			if !tc.fail && !observed.ExpiresAt.Equal(tc.wantExpiry) {
				t.Fatal("native grant inspection assigned the wrong selected access deadline")
			}
			if source.Check() != nil {
				t.Fatal("native optional refresh inspection rewrote its source")
			}
		})
	}
}

func TestGeminiTransferReplacementRequiresGrantContinuity(t *testing.T) {
	expiry := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, tc := range []struct {
		name              string
		current, incoming map[string]any
		currentRefresh    string
		incomingRefresh   string
		incomingAccess    string
		fail              bool
	}{
		{name: "stable refresh permits renewal", currentRefresh: "family", incomingRefresh: "family", incomingAccess: "renewed"},
		{name: "exact access without refresh", incomingAccess: "current"},
		{name: "different access without continuity", incomingAccess: "renewed", fail: true},
		{name: "same subject cannot authorize a new refresh family", current: map[string]any{"id_token": geminiTransferID("owner")}, incoming: map[string]any{"id_token": geminiTransferID("owner")}, currentRefresh: "first", incomingRefresh: "second", incomingAccess: "renewed", fail: true},
		{name: "conflicting subjects override stable refresh", current: map[string]any{"id_token": geminiTransferID("first")}, incoming: map[string]any{"id_token": geminiTransferID("second")}, currentRefresh: "family", incomingRefresh: "family", incomingAccess: "renewed", fail: true},
		{name: "conflicting subjects override exact pair", current: map[string]any{"id_token": geminiTransferID("first")}, incoming: map[string]any{"id_token": geminiTransferID("second")}, currentRefresh: "family", incomingRefresh: "family", incomingAccess: "current", fail: true},
		{name: "same client scope", current: map[string]any{"client_id": "client", "client_secret": "secret"}, incoming: map[string]any{"client_id": "client", "client_secret": "secret"}, currentRefresh: "family", incomingRefresh: "family", incomingAccess: "renewed"},
		{name: "different client", current: map[string]any{"client_id": "first"}, incoming: map[string]any{"client_id": "second"}, currentRefresh: "family", incomingRefresh: "family", incomingAccess: "renewed", fail: true},
		{name: "explicit client cannot replace unknown client", incoming: map[string]any{"client_id": "second"}, currentRefresh: "family", incomingRefresh: "family", incomingAccess: "renewed", fail: true},
		{name: "different client secret", current: map[string]any{"client_id": "client", "client_secret": "first"}, incoming: map[string]any{"client_id": "client", "client_secret": "second"}, currentRefresh: "family", incomingRefresh: "family", incomingAccess: "renewed", fail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inspect := func(access, refresh string, extra map[string]any) *GeminiIdentity {
				dir := t.TempDir()
				writeProfileFile(t, dir, "oauth_creds.json", geminiTransferGrant(t, access, refresh, expiry, extra))
				observed, err := InspectGemini(captureTestProfile(t, dir))
				if err != nil {
					t.Fatal(err)
				}
				return observed
			}
			current := inspect("current", tc.currentRefresh, tc.current)
			incoming := inspect(tc.incomingAccess, tc.incomingRefresh, tc.incoming)
			if err := CheckGeminiReplacement(current, incoming); (err != nil) != tc.fail {
				t.Fatalf("grant continuity error = %v, want failure %v", err, tc.fail)
			}
		})
	}
	for _, otherKey := range []string{"same", "different"} {
		t.Run("API key "+otherKey, func(t *testing.T) {
			inspect := func(key string) *GeminiIdentity {
				dir := t.TempDir()
				writeProfileFile(t, dir, ".env", "GEMINI_API_KEY="+key+"\n")
				observed, err := InspectGemini(captureTestProfile(t, dir))
				if err != nil {
					t.Fatal(err)
				}
				return observed
			}
			if err := CheckGeminiReplacement(inspect("same"), inspect(otherKey)); (err != nil) != (otherKey == "different") {
				t.Fatalf("selected API key continuity error = %v", err)
			}
		})
	}
}

func TestGeminiTransferRejectsChangedAndOversizedSelectedFiles(t *testing.T) {
	for _, name := range []string{"settings.json", ".env", "oauth_creds.json", "oauth_credentials.json"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeProfileFile(t, dir, name, strings.Repeat(" ", int(authfile.MaxDiscoveryFileBytes)+1))
			if _, err := InspectGemini(captureTestProfile(t, dir)); err == nil || !strings.Contains(err.Error(), "supported size") {
				t.Fatalf("oversized source was not rejected before parsing: %v", err)
			}
		})
	}
	dir := t.TempDir()
	writeProfileFile(t, dir, "oauth_creds.json", geminiTransferGrant(t, "first", "family", time.Time{}, nil))
	source := captureTestProfile(t, dir)
	writeProfileFile(t, dir, "oauth_creds.json", geminiTransferGrant(t, "second", "family", time.Time{}, nil))
	if _, err := InspectGemini(source); err == nil {
		t.Fatal("transfer inspection accepted a changed captured credential")
	}
}

func codexTransferID(subject, workspace string, expiry time.Time) string {
	claims := map[string]any{"sub": subject, "email": "shared@example.invalid"}
	if workspace != "" {
		claims["https://api.openai.com/auth"] = map[string]string{"chatgpt_account_id": workspace}
	}
	if !expiry.IsZero() {
		claims["exp"] = expiry.Unix()
	}
	data, _ := json.Marshal(claims)
	return "e30." + base64.RawURLEncoding.EncodeToString(data) + ".synthetic"
}

func codexTransferGrant(access, refresh, workspace, subject string, expiry time.Time) string {
	tokens := map[string]any{"access_token": access}
	if refresh != "" {
		tokens["refresh_token"] = refresh
	}
	if workspace != "" {
		tokens["account_id"] = workspace
	}
	if subject != "" {
		tokens["id_token"] = codexTransferID(subject, workspace, time.Time{})
	}
	if !expiry.IsZero() {
		tokens["expires_at"] = expiry.Unix()
	}
	data, _ := json.Marshal(map[string]any{"auth_mode": "chatgpt", "tokens": tokens})
	return string(data)
}

func TestCodexTransferInspectsOnlySelectedCapturedCredentials(t *testing.T) {
	expiry := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	selected := codexTransferGrant("synthetic-selected", "synthetic-refresh", "workspace", "owner", expiry)
	selectedJWT := codexTransferID("owner", "workspace", expiry)
	ignoredJWT := codexTransferID("other-owner", "other-workspace", expiry.Add(24*time.Hour))
	withIgnoredRoot, _ := json.Marshal(map[string]any{
		"auth_mode": "chatgpt", "account_id": "unused-workspace", "id_token": ignoredJWT,
		"expires_at": expiry.Add(48 * time.Hour).Unix(),
		"tokens":     map[string]any{"access_token": selectedJWT, "refresh_token": "synthetic-refresh"},
	})
	// Saved transfer must never borrow the current machine's selected native
	// store or environment key when inspecting another saved login.
	native := t.TempDir()
	writeProfileFile(t, native, "config.toml", "cli_auth_credentials_store = \"keyring\"\n")
	t.Setenv("CODEX_HOME", native)
	t.Setenv("OPENAI_API_KEY", "synthetic-ambient-key")
	t.Setenv("CODEX_API_KEY", "synthetic-ambient-exec-key")
	for _, tc := range []struct {
		name   string
		files  map[string]string
		method string
		fail   bool
	}{
		{"native nested grant", map[string]string{"auth.json": selected}, "oauth", false},
		{"file store explicitly selected", map[string]string{"auth.json": selected, "config.toml": "cli_auth_credentials_store = \"file\"\n"}, "oauth", false},
		{"selected nested identity and access expiry", map[string]string{"auth.json": string(withIgnoredRoot)}, "oauth", false},
		{"explicit key ignores malformed OAuth", map[string]string{"auth.json": `{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-selected-key","tokens":"malformed-unused-cache","last_refresh":false}`}, "api-key", false},
		{"implicit key without OAuth", map[string]string{"auth.json": `{"OPENAI_API_KEY":"synthetic-selected-key","tokens":null}`}, "api-key", false},
		{"OAuth ignores unused API key", map[string]string{"auth.json": `{"auth_mode":"chatgpt","OPENAI_API_KEY":"synthetic-unused-key","access_token":"selected","expires_at":1798859045}`}, "oauth", false},
		{"keychain selection", map[string]string{"auth.json": selected, "config.toml": "cli_auth_credentials_store = \"keyring\"\n"}, "", true},
		{"automatic store selection", map[string]string{"auth.json": selected, "config.toml": "cli_auth_credentials_store = \"auto\"\n"}, "", true},
		{"ephemeral store selection", map[string]string{"auth.json": selected, "config.toml": "cli_auth_credentials_store = \"ephemeral\"\n"}, "", true},
		{"malformed store selector", map[string]string{"auth.json": selected, "config.toml": "cli_auth_credentials_store = false\n"}, "", true},
		{"missing selected auth", map[string]string{"config.toml": "cli_auth_credentials_store = \"file\"\n"}, "", true},
		{"empty selected auth", map[string]string{"auth.json": ""}, "", true},
		{"conflicting key aliases", map[string]string{"auth.json": `{"auth_mode":"apikey","OPENAI_API_KEY":"first","apiKey":"second"}`}, "", true},
		{"missing selected key", map[string]string{"auth.json": `{"auth_mode":"apikey","tokens":{"access_token":"unused"}}`}, "", true},
		{"ambiguous selected method", map[string]string{"auth.json": `{"OPENAI_API_KEY":"key","tokens":{"access_token":"oauth"}}`}, "", true},
		{"conflicting OAuth aliases", map[string]string{"auth.json": `{"tokens":{"access_token":"first","accessToken":"second"}}`}, "", true},
		{"conflicting credential generations", map[string]string{"auth.json": `{"access_token":"stale","tokens":{"access_token":"selected"}}`}, "", true},
		{"empty refresh generation", map[string]string{"auth.json": `{"tokens":{"access_token":"selected","refresh_token":""}}`}, "", true},
		{"unsupported native mode", map[string]string{"auth.json": `{"auth_mode":"external","access_token":"selected"}`}, "", true},
		{"auth filename case alias", map[string]string{"AUTH.JSON": selected}, "", true},
		{"config filename case alias", map[string]string{"auth.json": selected, "CONFIG.TOML": "cli_auth_credentials_store = \"keyring\"\n"}, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, data := range tc.files {
				writeProfileFile(t, dir, name, data)
			}
			source := captureTestProfile(t, dir)
			observed, err := InspectCodex(source)
			if (err != nil) != tc.fail {
				t.Fatalf("selected-source inspection error = %v, want failure %v", err, tc.fail)
			}
			if !tc.fail {
				if observed.Method != tc.method {
					t.Fatalf("method = %q, want %q", observed.Method, tc.method)
				}
				if tc.method == "oauth" && !observed.ExpiresAt.Equal(expiry) {
					t.Fatal("expiry came from an ignored credential source")
				}
				if tc.method == "api-key" && (!observed.ExpiresAt.IsZero() || observed.fingerprint != codexDigest("synthetic-selected-key")) {
					t.Fatal("selected API key inherited an ignored OAuth identity or expiry")
				}
			}
			if err != nil && strings.Contains(err.Error(), "synthetic-") {
				t.Fatal("inspection exposed credential material")
			}
			if err := source.Check(); err != nil {
				t.Fatalf("read-only transfer inspection changed the source: %v", err)
			}
		})
	}
}

func TestCodexTransferReplacementRequiresGrantAndWorkspaceContinuity(t *testing.T) {
	expiry := time.Now().Add(time.Hour)
	for _, tc := range []struct {
		name, access, refresh, workspace, subject string
		fail                                      bool
	}{
		{"exact grant", "current", "family", "workspace", "owner", false},
		{"stable refresh renewal", "renewed", "family", "workspace", "owner", false},
		{"matching unsigned claims cannot prove rotated family", "renewed", "rotated", "workspace", "owner", true},
		{"shared refresh cannot change workspace", "renewed", "family", "other-workspace", "owner", true},
		{"exact grant cannot change workspace", "current", "family", "other-workspace", "owner", true},
		{"unscoped grant cannot inherit workspace", "current", "family", "", "owner", true},
		{"shared refresh cannot change subject", "renewed", "family", "workspace", "other-owner", true},
		{"exact grant cannot change subject", "current", "family", "workspace", "other-owner", true},
		{"missing refresh cannot inherit ownership", "renewed", "", "workspace", "owner", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inspect := func(access, refresh, workspace, subject string) *CodexIdentity {
				dir := t.TempDir()
				writeProfileFile(t, dir, "auth.json", codexTransferGrant(access, refresh, workspace, subject, expiry))
				observed, err := InspectCodex(captureTestProfile(t, dir))
				if err != nil {
					t.Fatal(err)
				}
				return observed
			}
			current := inspect("current", "family", "workspace", "owner")
			incoming := inspect(tc.access, tc.refresh, tc.workspace, tc.subject)
			if err := CheckCodexReplacement(current, incoming); (err != nil) != tc.fail {
				t.Fatalf("selected grant continuity error = %v, want failure %v", err, tc.fail)
			}
		})
	}
	for _, otherKey := range []string{"same", "different"} {
		t.Run("API key/"+otherKey, func(t *testing.T) {
			inspect := func(key string) *CodexIdentity {
				dir := t.TempDir()
				data, _ := json.Marshal(map[string]any{"auth_mode": "apikey", "OPENAI_API_KEY": key, "tokens": "ignored"})
				writeProfileFile(t, dir, "auth.json", string(data))
				observed, err := InspectCodex(captureTestProfile(t, dir))
				if err != nil {
					t.Fatal(err)
				}
				return observed
			}
			if err := CheckCodexReplacement(inspect("same"), inspect(otherKey)); (err != nil) != (otherKey == "different") {
				t.Fatalf("selected key continuity error = %v", err)
			}
		})
	}
}

func TestCodexTransferRejectsMixedWorkspaceClaimsAndUnselectedFreshness(t *testing.T) {
	expiry := time.Now().Add(time.Hour).Truncate(time.Second)
	for _, tc := range []struct {
		name, access, id, workspace string
		fail                        bool
	}{
		{"contradictory selected workspace", codexTransferID("owner", "different", expiry), "", "workspace", true},
		{"contradictory selected user", codexTransferID("owner", "workspace", expiry), codexTransferID("other", "workspace", expiry), "workspace", true},
		{"unused ID token expiry", "opaque-selected-access", codexTransferID("owner", "workspace", expiry), "workspace", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			data, _ := json.Marshal(map[string]any{"tokens": map[string]any{"access_token": tc.access, "refresh_token": "family", "id_token": tc.id, "account_id": tc.workspace}, "last_refresh": expiry.Format(time.RFC3339)})
			writeProfileFile(t, dir, "auth.json", string(data))
			observed, err := InspectCodex(captureTestProfile(t, dir))
			if (err != nil) != tc.fail {
				t.Fatalf("mixed selected claims error = %v, want failure %v", err, tc.fail)
			}
			if !tc.fail && !observed.ExpiresAt.IsZero() {
				t.Fatal("ID-token expiry or last_refresh substituted for selected access expiry")
			}
		})
	}
}

func TestCodexTransferFreshnessBelongsToSelectedAccessGeneration(t *testing.T) {
	expiry := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	access := codexTransferID("owner", "workspace", expiry)
	for _, tc := range []struct {
		name string
		root map[string]any
		want time.Time
	}{
		{"outer expiry cannot override selected JWT", map[string]any{"tokens": map[string]any{"access_token": access}, "expires_at": expiry.Add(24 * time.Hour).Unix()}, expiry},
		{"selected JWT precedes selected expiry hint", map[string]any{"tokens": map[string]any{"access_token": access, "expires_at": expiry.Add(24 * time.Hour).Unix()}}, expiry},
		{"opaque nested token cannot borrow root expiry", map[string]any{"tokens": map[string]any{"access_token": "opaque"}, "expires_at": expiry.Unix()}, time.Time{}},
		{"opaque nested token has selected deadline", map[string]any{"tokens": map[string]any{"access_token": "opaque", "expires_at": expiry.Unix()}}, expiry},
		{"legacy flat token has selected deadline", map[string]any{"access_token": "opaque", "expires_at": expiry.Unix()}, expiry},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			data, _ := json.Marshal(tc.root)
			writeProfileFile(t, dir, "auth.json", string(data))
			observed, err := InspectCodex(captureTestProfile(t, dir))
			if err != nil || !observed.ExpiresAt.Equal(tc.want) {
				t.Fatalf("selected access deadline did not preserve its generation: %v", err)
			}
		})
	}
}

func TestCodexTransferUnusableJWTExpiryCannotBorrowSelectedHints(t *testing.T) {
	hint := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, tc := range []struct {
		name string
		exp  any
		want time.Time
	}{
		{"before Unix epoch", int64(-1), time.Time{}},
		{"Unix epoch remains a known expired deadline", int64(0), time.Unix(0, 0).UTC()},
		{"after supported year", int64(253402300800), time.Time{}},
		{"malformed string", "not-a-deadline", time.Time{}},
		{"null claim", nil, time.Time{}},
		{"fractional seconds", 1.5, time.Time{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims, _ := json.Marshal(map[string]any{"sub": "owner", "exp": tc.exp})
			access := "e30." + base64.RawURLEncoding.EncodeToString(claims) + ".synthetic"
			data, _ := json.Marshal(map[string]any{"tokens": map[string]any{"access_token": access, "expires_at": hint.Unix()}})
			dir := t.TempDir()
			writeProfileFile(t, dir, "auth.json", string(data))
			observed, err := InspectCodex(captureTestProfile(t, dir))
			if err != nil || !observed.ExpiresAt.Equal(tc.want) {
				t.Fatalf("unusable or expired JWT claim inherited a newer deadline: %v", err)
			}
		})
	}
}

func TestCodexTransferRejectsChangedAndOversizedSelectedFiles(t *testing.T) {
	for _, name := range []string{"auth.json", "config.toml"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeProfileFile(t, dir, "auth.json", `{"api_key":"synthetic-selected"}`)
			writeProfileFile(t, dir, name, strings.Repeat(" ", int(authfile.MaxDiscoveryFileBytes)+1))
			if _, err := InspectCodex(captureTestProfile(t, dir)); err == nil || !strings.Contains(err.Error(), "supported size") {
				t.Fatal("oversized captured artifact reached credential decoding")
			}
		})
	}
	for _, name := range []string{"auth.json", "config.toml"} {
		t.Run("changed/"+name, func(t *testing.T) {
			dir := t.TempDir()
			writeProfileFile(t, dir, "auth.json", `{"api_key":"synthetic-selected"}`)
			writeProfileFile(t, dir, "config.toml", "cli_auth_credentials_store = \"file\"\n")
			source := captureTestProfile(t, dir)
			writeProfileFile(t, dir, name, "changed after capture")
			if _, err := InspectCodex(source); err == nil {
				t.Fatal("changed captured selection was accepted")
			}
		})
	}
}

func TestCursorTransferInspectsOnlySelectedCapturedCredentials(t *testing.T) {
	for _, tc := range []struct {
		name, auth, method string
		files              map[string]string
	}{
		{name: "session", auth: `{"accessToken":"selected-session","refreshToken":"session-alias"}`, method: "oauth"},
		{name: "opaque session without alias", auth: `{"accessToken":"opaque-session"}`, method: "oauth"},
		{name: "null optional key", auth: `{"accessToken":"selected-session","apiKey":null}`, method: "oauth"},
		{name: "null optional access", auth: `{"apiKey":"selected-key","accessToken":null}`, method: "api-key"},
		{name: "saved key", auth: `{"apiKey":"selected-key"}`, method: "api-key"},
		{name: "key before expired cache", auth: `{"apiKey":"selected-key","accessToken":"expired-cache","expiresAt":1}`, method: "api-key"},
		{name: "matching key aliases", auth: `{"apiKey":"selected-key","api_key":"selected-key","OPENAI_API_KEY":"selected-key"}`, method: "api-key"},
		{name: "ignored case variants", auth: `{"apiKey":"selected-key","APIKEY":"ignored-key","AccessToken":"ignored-session"}`, method: "api-key"},
		{name: "keychain metadata only", files: map[string]string{"cli-config.json": `{"authInfo":{"email":"same@example.invalid"}}`}},
		{name: "metadata is not authority", files: map[string]string{"meta.json": `{"apiKey":"uncaptured-key","email":"same@example.invalid"}`}},
		{name: "malformed authoritative file", auth: `{"apiKey":`, files: map[string]string{"cli-config.json": `{"authInfo":{"email":"same@example.invalid"}}`}},
		{name: "empty object", auth: `{}`},
		{name: "refresh only", auth: `{"refreshToken":"session-alias"}`},
		{name: "array", auth: `[{"apiKey":"selected-key"}]`},
		{name: "null", auth: `null`},
		{name: "duplicate key", auth: `{"apiKey":"first-key","apiKey":"second-key"}`},
		{name: "duplicate unrelated field", auth: `{"apiKey":"selected-key","email":"one","email":"two"}`},
		{name: "trailing object", auth: `{"apiKey":"selected-key"} {}`},
		{name: "nonstring native key", auth: `{"apiKey":{},"accessToken":"selected-session"}`},
		{name: "nonstring native session", auth: `{"apiKey":"selected-key","accessToken":123}`},
		{name: "nonstring session alias", auth: `{"accessToken":"selected-session","refreshToken":[]}`},
		{name: "null session alias", auth: `{"accessToken":"selected-session","refreshToken":null}`},
		{name: "conflicting api key alias", auth: `{"apiKey":"selected-key","api_key":"another-key"}`},
		{name: "conflicting environment alias", auth: `{"apiKey":"selected-key","OPENAI_API_KEY":"another-key"}`},
		{name: "uncaptured alias authority", auth: `{"accessToken":"selected-session","OPENAI_API_KEY":"another-key"}`},
		{name: "nonstring alias", auth: `{"apiKey":"selected-key","api_key":true}`},
		{name: "whitespace key must not select cache", auth: `{"apiKey":" ","accessToken":"selected-session"}`},
		{name: "embedded key whitespace", auth: `{"apiKey":"selected key"}`},
		{name: "embedded session whitespace", auth: `{"accessToken":"selected\nsession"}`},
		{name: "embedded alias whitespace", auth: `{"accessToken":"selected-session","refreshToken":"session alias"}`},
		{name: "case variant credential file", files: map[string]string{"Auth.json": `{"apiKey":"selected-key"}`}},
		{name: "ambiguous native filename", auth: `{"apiKey":"selected-key"}`, files: map[string]string{"AUTH.JSON": `{"apiKey":"other-key"}`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.auth != "" {
				writeProfileFile(t, dir, "auth.json", tc.auth)
			}
			for name, data := range tc.files {
				writeProfileFile(t, dir, name, data)
			}
			snapshot := captureTestProfile(t, dir)
			var source CredentialFiles = snapshot
			if tc.name == "ambiguous native filename" {
				hasUpper := false
				for _, e := range snapshot.Entries() {
					if e.Name == "AUTH.JSON" {
						hasUpper = true
						break
					}
				}
				if !hasUpper {
					// On case-insensitive filesystems (e.g. macOS APFS), creating
					// both auth.json and AUTH.JSON collapses onto a single inode;
					// still verify InspectCursor rejects both entries together.
					source = memoryCredentialFiles{
						files: map[string][]byte{
							"auth.json": []byte(tc.auth),
							"AUTH.JSON": []byte(tc.files["AUTH.JSON"]),
						},
					}
				}
			}
			observed, err := InspectCursor(source)
			if tc.method == "" {
				if err == nil {
					t.Fatal("invalid or uncaptured native selection was admitted")
				}
			} else if err != nil || observed.Method != tc.method {
				t.Fatalf("selected native credential was not inspected: %v", err)
			}
			if snapshot.Check() != nil {
				t.Fatal("credential inspection changed its captured source")
			}
		})
	}
}

func TestCursorTransferRequiresExactSelectedCredential(t *testing.T) {
	sameSubject := geminiTransferID("same-subject")
	for _, tc := range []struct {
		name, current, incoming string
		matches                 bool
	}{
		{"same key with different cache", `{"apiKey":"selected-key","accessToken":"old-cache","refreshToken":"old-alias"}`, `{"apiKey":"selected-key","accessToken":"new-cache","refreshToken":"new-alias","expiresAt":9999999999}`, true},
		{"same canonical key ignores case variants", `{"apiKey":"selected-key","APIKEY":"first-decoy"}`, `{"apiKey":"selected-key","APIKEY":"second-decoy"}`, true},
		{"different canonical keys share case decoy", `{"apiKey":"first-key","APIKEY":"same-decoy"}`, `{"apiKey":"second-key","APIKEY":"same-decoy"}`, false},
		{"different keys share cached session", `{"apiKey":"first-key","accessToken":"same-cache"}`, `{"apiKey":"second-key","accessToken":"same-cache"}`, false},
		{"same complete session", `{"accessToken":"selected-session","refreshToken":"session-alias"}`, `{"accessToken":"selected-session","refreshToken":"session-alias","expiresAt":9999999999}`, true},
		{"session without alias", `{"accessToken":"selected-session"}`, `{"accessToken":"selected-session","refreshToken":""}`, true},
		{"new session with same unsigned subject", `{"accessToken":"` + sameSubject + `","refreshToken":"same-alias"}`, `{"accessToken":"` + sameSubject + `-new","refreshToken":"same-alias"}`, false},
		{"changed session alias", `{"accessToken":"selected-session","refreshToken":"first-alias"}`, `{"accessToken":"selected-session","refreshToken":"second-alias"}`, false},
		{"method switch", `{"accessToken":"same-material"}`, `{"apiKey":"same-material"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			currentDir, incomingDir := t.TempDir(), t.TempDir()
			writeProfileFile(t, currentDir, "auth.json", tc.current)
			writeProfileFile(t, incomingDir, "auth.json", tc.incoming)
			for _, dir := range []string{currentDir, incomingDir} {
				writeProfileFile(t, dir, "meta.json", `{"email":"same@example.invalid","account_id":"same-unverified-label"}`)
			}
			current, err := InspectCursor(captureTestProfile(t, currentDir))
			if err != nil {
				t.Fatal(err)
			}
			incoming, err := InspectCursor(captureTestProfile(t, incomingDir))
			if err != nil {
				t.Fatal(err)
			}
			if err := CheckCursorReplacement(current, incoming); (err == nil) != tc.matches {
				t.Fatalf("incorrect selected credential continuity: %v", err)
			}
			if strings.Contains(current.String(), current.fingerprint) || strings.Contains(current.GoString(), current.fingerprint) {
				t.Fatal("printable identity exposed its private credential fingerprint")
			}
		})
	}
}

func TestCursorTransferRejectsChangedAndOversizedSelection(t *testing.T) {
	dir := t.TempDir()
	writeProfileFile(t, dir, "auth.json", `{"apiKey":"captured-key"}`)
	source := captureTestProfile(t, dir)
	writeProfileFile(t, dir, "auth.json", `{"apiKey":"independent-key"}`)
	if _, err := InspectCursor(source); err == nil {
		t.Fatal("changed credential generation passed captured inspection")
	}
	writeProfileFile(t, dir, "auth.json", strings.Repeat(" ", int(authfile.MaxDiscoveryFileBytes)+1))
	if _, err := InspectCursor(captureTestProfile(t, dir)); err == nil || !strings.Contains(err.Error(), "supported size") {
		t.Fatal("oversized credential reached decoding")
	}
}

func TestPublicationSourceCheckRollsBackCompleteProfile(t *testing.T) {
	for _, existing := range []bool{false, true} {
		t.Run(map[bool]string{false: "new", true: "replacement"}[existing], func(t *testing.T) {
			root := t.TempDir()
			src, dst := filepath.Join(root, "incoming"), filepath.Join(root, "vault", "claude", "work")
			writeProfileFile(t, src, "auth.json", `{"api_key":"synthetic-incoming"}`)
			writeProfileFile(t, src, "meta.json", `{"description":"incoming"}`)
			if existing {
				writeProfileFile(t, dst, "auth.json", `{"api_key":"synthetic-old"}`)
				writeProfileFile(t, dst, "meta.json", `{"description":"old"}`)
				writeProfileFile(t, dst, "nested/private.json", `{"history":"old"}`)
			}
			source, destination := captureTestProfile(t, src), captureTestProfile(t, dst)
			published := false
			opts := &Options{Provider: "claude", Rename: func(from, to string) error {
				err := os.Rename(from, to)
				if err == nil && to == dst && strings.HasPrefix(filepath.Base(from), "_caam-vault-backup~import-") {
					published = true
				}
				return err
			}, CheckSource: func() error {
				if published {
					return errors.New("source lease changed")
				}
				return nil
			}}
			recovery, err := Publish(source, destination, opts)
			if err == nil || !published || recovery != "" {
				t.Fatalf("failed source check did not complete rollback: published=%v recovery=%q error=%v", published, recovery, err)
			}
			if err := destination.Check(); err != nil {
				t.Fatalf("complete prior profile or absence was not restored: %v", err)
			}
			if existing {
				requireProfileFile(t, dst, "nested/private.json", `{"history":"old"}`)
			}
		})
	}
}

func TestPublicationDoesNotRollbackConcurrentLogin(t *testing.T) {
	root := t.TempDir()
	src, dst := filepath.Join(root, "incoming"), filepath.Join(root, "vault", "claude", "work")
	writeProfileFile(t, src, "auth.json", `{"api_key":"synthetic-incoming"}`)
	writeProfileFile(t, dst, "auth.json", `{"api_key":"synthetic-old"}`)
	writeProfileFile(t, dst, "meta.json", `{"description":"old"}`)
	source, destination := captureTestProfile(t, src), captureTestProfile(t, dst)
	published := false
	recovery, err := Publish(source, destination, &Options{
		Provider: "claude",
		Rename: func(from, to string) error {
			err := os.Rename(from, to)
			if err == nil && to == dst && strings.HasPrefix(filepath.Base(from), "_caam-vault-backup~import-") {
				published = true
			}
			return err
		},
		CheckSource: func() error {
			if published {
				writeProfileFile(t, dst, "auth.json", `{"api_key":"synthetic-independent-login"}`)
				writeProfileFile(t, dst, "meta.json", `{"description":"independent"}`)
				return errors.New("source lease changed")
			}
			return nil
		},
	})
	if err == nil || recovery == "" {
		t.Fatalf("concurrent login was not preserved with recovery: %q, %v", recovery, err)
	}
	requireProfileFile(t, dst, "auth.json", `{"api_key":"synthetic-independent-login"}`)
	requireProfileFile(t, dst, "meta.json", `{"description":"independent"}`)
	if err := destination.CheckAt(recovery); err != nil {
		t.Fatalf("previous complete profile was not retained: %v", err)
	}
}

func TestSnapshotDetectsReplacementAndPortableDigest(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "profile")
	writeProfileFile(t, path, "auth.json", `{"api_key":"synthetic"}`)
	if err := os.MkdirAll(filepath.Join(path, "empty"), 0700); err != nil {
		t.Fatal(err)
	}
	before := captureTestProfile(t, path)
	clone, err := Prepare(before, filepath.Join(root, "copy"), "codex")
	if err != nil || clone.Digest() != before.Digest() {
		t.Fatalf("portable contents including empty directories changed: %v", err)
	}
	info, err := os.Stat(filepath.Join(path, "auth.json"))
	if err != nil {
		t.Fatal(err)
	}
	writeProfileFile(t, root, "replacement", `{"api_key":"synthetic"}`)
	if err := os.Chtimes(filepath.Join(root, "replacement"), info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(root, "replacement"), filepath.Join(path, "auth.json")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := before.ReadFile("auth.json"); err == nil {
		t.Fatal("replacement inode with identical bytes was accepted")
	}
	if err := before.Check(); err == nil {
		t.Fatal("replaced snapshot was accepted")
	}
}

func TestPublicationRejectsAbsentDestinationAncestorRebind(t *testing.T) {
	for _, component := range []string{"vault", "provider"} {
		t.Run(component, func(t *testing.T) {
			root := t.TempDir()
			src := filepath.Join(root, "incoming")
			vault, foreignVault := filepath.Join(root, "vault"), filepath.Join(root, "foreign")
			parent := filepath.Join(vault, "codex")
			dst := filepath.Join(parent, "work")
			writeProfileFile(t, src, "auth.json", `{"api_key":"synthetic-incoming"}`)
			for _, path := range []string{parent, filepath.Join(foreignVault, "codex")} {
				if err := os.MkdirAll(path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			source, destination := captureTestProfile(t, src), captureTestProfile(t, dst)
			var foreignStage, retainedStage string
			renameCalls := 0
			recovery, err := Publish(source, destination, &Options{
				Provider: "codex",
				BeforePublish: func(_, _ string) {
					entries, err := os.ReadDir(parent)
					if err != nil {
						t.Fatal(err)
					}
					var stageName string
					for _, entry := range entries {
						if strings.HasPrefix(entry.Name(), "_caam-vault-backup~import-") {
							stageName = entry.Name()
						}
					}
					if stageName == "" {
						t.Fatal("publication hook did not observe its prepared stage")
					}
					rebound, target := vault, foreignVault
					retained := filepath.Join(root, "retained")
					retainedStage = filepath.Join(retained, "codex", stageName)
					if component == "provider" {
						rebound, target = parent, filepath.Join(foreignVault, "codex")
						retainedStage = filepath.Join(retained, stageName)
					}
					if err := os.Rename(rebound, retained); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink(target, rebound); err != nil {
						t.Skipf("symlinks unavailable: %v", err)
					}
					// A path-only deferred RemoveAll would delete this other
					// writer's directory after the configured vault is rebound.
					foreignStage = filepath.Join(parent, stageName)
					writeProfileFile(t, foreignStage, "private.json", `{"owner":"independent"}`)
				},
				Rename: func(from, to string) error {
					renameCalls++
					return os.Rename(from, to)
				},
			})
			if err == nil || recovery != "" || renameCalls != 0 {
				t.Fatalf("absent destination crossed a rebound ancestor: recovery=%q renames=%d error=%v", recovery, renameCalls, err)
			}
			if _, err := os.Lstat(dst); !os.IsNotExist(err) {
				t.Fatalf("rejected publication created a profile in the foreign vault: %v", err)
			}
			requireProfileFile(t, foreignStage, "private.json", `{"owner":"independent"}`)
			requireProfileFile(t, retainedStage, "auth.json", `{"api_key":"synthetic-incoming"}`)
			if err := source.Check(); err != nil {
				t.Fatalf("rejected publication changed its source: %v", err)
			}
		})
	}
}

func TestSnapshotRejectsSourceAncestorRebind(t *testing.T) {
	root := t.TempDir()
	sourceRoot := filepath.Join(root, "source-vault")
	src := filepath.Join(sourceRoot, "codex", "work")
	writeProfileFile(t, src, "auth.json", `{"api_key":"synthetic-source"}`)
	source := captureTestProfile(t, src)
	retained := filepath.Join(root, "retained-vault")
	if err := os.Rename(sourceRoot, retained); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(retained, sourceRoot); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	// The alias reaches the exact same file inodes, but the configured source
	// vault no longer names the captured directory itself.
	if err := source.Check(); err == nil {
		t.Fatal("source root rebind was accepted with unchanged profile contents")
	}
	if data, _, err := source.ReadFile("auth.json"); err == nil || data != nil {
		t.Fatal("source root rebind returned credential bytes")
	}
	if err := source.CheckAt(filepath.Join(retained, "codex", "work")); err == nil {
		t.Fatal("recovery relocation discarded the original ancestor guards")
	}
	dst := filepath.Join(root, "destination", "codex", "work")
	if _, err := Publish(source, captureTestProfile(t, dst), &Options{Provider: "codex"}); err == nil {
		t.Fatal("rebound source was published")
	}
	if _, err := os.Lstat(dst); !os.IsNotExist(err) {
		t.Fatalf("rebound source changed the destination: %v", err)
	}
	requireProfileFile(t, filepath.Join(retained, "codex", "work"), "auth.json", `{"api_key":"synthetic-source"}`)
}

func TestSnapshotRejectsIdenticalContentsUnderReplacedAncestor(t *testing.T) {
	for _, alias := range []bool{false, true} {
		t.Run(map[bool]string{false: "real_directory", true: "trusted_host_alias"}[alias], func(t *testing.T) {
			root := t.TempDir()
			host := filepath.Join(root, "host")
			writeProfileFile(t, filepath.Join(host, "vault", "codex", "work"), "auth.json", `{"api_key":"synthetic-source"}`)
			selected := host
			if alias {
				selected = filepath.Join(root, "home")
				if err := os.Symlink(host, selected); err != nil {
					t.Skipf("symlinks unavailable: %v", err)
				}
			}
			path := filepath.Join(selected, "vault", "codex", "work")
			before := captureTestProfile(t, path)
			if err := before.Check(); err != nil {
				t.Fatalf("unchanged trusted host path was rejected: %v", err)
			}
			retained := filepath.Join(root, "retained-host")
			if err := os.Rename(host, retained); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(host, 0700); err != nil {
				t.Fatal(err)
			}
			// Preserve all lower file and directory inodes. For an alias its
			// lstat identity is unchanged too; only its target was replaced.
			if err := os.Rename(filepath.Join(retained, "vault"), filepath.Join(host, "vault")); err != nil {
				t.Fatal(err)
			}
			if after := captureTestProfile(t, path); after.Digest() != before.Digest() {
				t.Fatal("fixture changed portable profile contents")
			}
			if err := before.Check(); err == nil {
				t.Fatal("replacement ancestor with identical profile contents was accepted")
			}
			if _, _, err := before.ReadFile("auth.json"); err == nil {
				t.Fatal("replacement ancestor was ignored during a captured read")
			}
		})
	}
}

func TestSnapshotAllowsOwnedRelocationAndAncestorActivity(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "vault", "codex")
	path := filepath.Join(parent, "work")
	writeProfileFile(t, path, "auth.json", `{"api_key":"synthetic-source"}`)
	before := captureTestProfile(t, path)
	recovery := filepath.Join(parent, "_caam-vault-backup~recovery", "profile")
	if err := os.MkdirAll(filepath.Dir(recovery), 0700); err != nil {
		t.Fatal(err)
	}
	writeProfileFile(t, filepath.Join(parent, "sibling"), "meta.json", `{"owner":"another-profile"}`)
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(parent, old, old); err != nil {
		t.Fatal(err)
	}
	if err := before.Check(); err != nil {
		t.Fatalf("legitimate parent directory activity invalidated the profile: %v", err)
	}
	if err := os.Rename(path, recovery); err != nil {
		t.Fatal(err)
	}
	if err := before.CheckAt(recovery); err != nil {
		t.Fatalf("owned recovery rename lost captured identity: %v", err)
	}
	if err := os.Rename(recovery, path); err != nil {
		t.Fatal(err)
	}
	if err := before.Check(); err != nil {
		t.Fatalf("restoring an owned rename invalidated the original snapshot: %v", err)
	}
}

func TestSnapshotMissingAncestorsOnlyAllowRealDirectories(t *testing.T) {
	for _, alias := range []bool{false, true} {
		t.Run(map[bool]string{false: "created_directories", true: "new_alias"}[alias], func(t *testing.T) {
			root := t.TempDir()
			vault := filepath.Join(root, "vault")
			path := filepath.Join(vault, "codex", "work")
			before := captureTestProfile(t, path)
			if alias {
				outside := t.TempDir()
				if err := os.Mkdir(filepath.Join(outside, "codex"), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(outside, vault); err != nil {
					t.Skipf("symlinks unavailable: %v", err)
				}
			} else if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			if err := before.Check(); (err != nil) != alias {
				t.Fatalf("missing ancestor transition: alias=%v error=%v", alias, err)
			}
		})
	}
}

func TestPublicationCleanupPreservesReusedStageName(t *testing.T) {
	root := t.TempDir()
	src, dst := filepath.Join(root, "incoming"), filepath.Join(root, "vault", "codex", "work")
	writeProfileFile(t, src, "auth.json", `{"api_key":"synthetic-incoming"}`)
	var foreignStage string
	_, err := Publish(captureTestProfile(t, src), captureTestProfile(t, dst), &Options{
		Provider: "codex",
		Rename: func(from, to string) error {
			if err := os.Rename(from, to); err != nil {
				return err
			}
			if to == dst && strings.HasPrefix(filepath.Base(from), "_caam-vault-backup~import-") {
				foreignStage = from
				writeProfileFile(t, foreignStage, "private.json", `{"owner":"independent"}`)
			}
			return nil
		},
	})
	if err != nil || foreignStage == "" {
		t.Fatalf("publication did not reach stage name reuse: %v", err)
	}
	requireProfileFile(t, dst, "auth.json", `{"api_key":"synthetic-incoming"}`)
	requireProfileFile(t, foreignStage, "private.json", `{"owner":"independent"}`)
}

func TestClaudePrepareBindsExpiredCredentialsOffline(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "profile")
	credentials := `{"claudeAiOauth":{"accessToken":"synthetic-team-access","refreshToken":"synthetic-team-refresh","expiresAt":1}}`
	writeProfileFile(t, path, ".credentials.json", credentials)
	fingerprint, err := identity.ClaudeCredentialFingerprint([]byte(credentials))
	if err != nil {
		t.Fatal(err)
	}
	binding := identity.ClaudeIdentityBinding{
		Identity:              identity.Identity{Provider: "claude", AccountID: "same-account", OrganizationID: "team-org", Email: "shared@example.test"},
		CredentialFingerprint: fingerprint, VerifiedAt: time.Date(2026, 11, 1, 1, 2, 3, 0, time.UTC),
	}
	metadata, err := json.Marshal(map[string]any{"claude_identity": binding})
	if err != nil {
		t.Fatal(err)
	}
	writeProfileFile(t, path, identity.ClaudeIdentityCacheFile, string(metadata))
	writeProfileFile(t, path, ".claude.json", `{"oauthAccount":{"organizationUuid":"stale-personal-org","emailAddress":"shared@example.test"},"theme":"dark"}`)
	prepared, err := Prepare(captureTestProfile(t, path), filepath.Join(root, "staged"), "claude")
	if err != nil {
		t.Fatal(err)
	}
	proof, err := InspectClaude(prepared)
	if err != nil || proof.Binding == nil || proof.Binding.Identity.OrganizationID != "team-org" || proof.BindingFile != "meta.json" {
		t.Fatalf("expired exact grant lost offline proof: %v", err)
	}
	requireProfileFile(t, prepared.Path(), ".credentials.json", credentials)
	state, _, err := prepared.ReadFile(".claude.json")
	if err != nil || strings.Contains(string(state), "stale-personal-org") || !strings.Contains(string(state), "team-org") || !strings.Contains(string(state), "dark") {
		t.Fatalf("saved state was not normalized from proof: %v", err)
	}
	if _, exists, err := prepared.ReadFile(identity.ClaudeIdentityCacheFile); err != nil || exists {
		t.Fatalf("redundant native proof was retained: %v", err)
	}
	personal := *proof.Binding
	personal.Identity.OrganizationID = "personal-org"
	if err := CheckClaudeReplacement(&ClaudeIdentity{Binding: &personal, Fingerprint: fingerprint}, proof); err == nil {
		t.Fatal("same email and account authorized a different organization")
	}
	writeProfileFile(t, path, ".credentials.json", `{"claudeAiOauth":{"accessToken":"synthetic-other-access","refreshToken":"synthetic-team-refresh"}}`)
	if _, err := InspectClaude(captureTestProfile(t, path)); err == nil {
		t.Fatal("mismatched access token retained cached identity")
	}
}

func TestClaudeSettingsAuthorityDoesNotInheritIgnoredLegacyIdentity(t *testing.T) {
	const legacy = `{"oauthToken":{"accessToken":"synthetic-ignored-access","refreshToken":"synthetic-ignored-refresh"},"oauthAccount":{"accountUuid":"same-account","organizationUuid":"personal-org","emailAddress":"shared@example.test"},"theme":"dark"}`
	for _, test := range []struct {
		name     string
		settings string
	}{
		{"helper", `{"apiKeyHelper":"SYNTHETIC_VALUE","permissions":{"allow":["Read"]}}`},
		{"api_key_camel", `{"apiKey":"SYNTHETIC_VALUE"}`},
		{"api_key_snake", `{"api_key":"SYNTHETIC_VALUE"}`},
		{"environment_api_key", `{"env":{"ANTHROPIC_API_KEY":"SYNTHETIC_VALUE"}}`},
		{"environment_auth_token", `{"env":{"ANTHROPIC_AUTH_TOKEN":"SYNTHETIC_VALUE"}}`},
		{"environment_oauth_token", `{"env":{"CLAUDE_CODE_OAUTH_TOKEN":"SYNTHETIC_VALUE"}}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			var sources [2]*Snapshot
			var owners [2]*ClaudeIdentity
			for index, generation := range []string{"saved", "incoming"} {
				path := filepath.Join(root, generation)
				settings := strings.ReplaceAll(test.settings, "SYNTHETIC_VALUE", "synthetic-"+generation)
				writeProfileFile(t, path, "settings.json", settings)
				writeProfileFile(t, path, ".claude.json", legacy)
				sources[index] = captureTestProfile(t, path)
				owner, err := InspectClaude(sources[index])
				if err != nil || owner == nil {
					t.Fatalf("supported settings grant could not be inspected: %v", err)
				}
				if owner.Fingerprint != "" || owner.Binding != nil || owner.BindingFile != "" {
					t.Fatal("selected settings grant inherited ignored OAuth ownership")
				}
				owners[index] = owner
			}
			if err := CheckClaudeReplacement(owners[0], owners[1]); err == nil {
				t.Fatal("different settings grants were authorized by identical ignored OAuth credentials")
			}
			prepared, err := Prepare(sources[1], filepath.Join(root, "prepared"), "claude")
			if err != nil {
				t.Fatal(err)
			}
			requireProfileFile(t, prepared.Path(), "settings.json", strings.ReplaceAll(test.settings, "SYNTHETIC_VALUE", "synthetic-incoming"))
			state, exists, err := prepared.ReadFile(".claude.json")
			var saved map[string]json.RawMessage
			if err != nil || !exists || json.Unmarshal(state, &saved) != nil {
				t.Fatalf("prepared Claude state is unavailable: %v", err)
			}
			if _, exists := saved["oauthAccount"]; exists {
				t.Fatal("unverified account labels survived preparation")
			}
			if string(saved["theme"]) != `"dark"` || len(saved["oauthToken"]) == 0 {
				t.Fatal("preparation changed unrelated saved state")
			}
			if err := sources[1].Check(); err != nil {
				t.Fatalf("inspection or preparation modified the source: %v", err)
			}
		})
	}
}

func TestClaudeTransferObservationDistinguishesSelectedAuthFromEmptyProfiles(t *testing.T) {
	for _, tc := range []struct {
		name     string
		files    map[string]string
		selected bool
		fail     bool
	}{
		{"metadata alone", map[string]string{"meta.json": `{"tool":"claude","profile":"work","type":"user"}`}, false, false},
		{"policy alone", map[string]string{"settings.json": `{"theme":"dark"}`}, false, false},
		{"empty primary suppresses helper", map[string]string{"auth.json": `{}`, "settings.json": `{"apiKeyHelper":"ignored-helper"}`}, false, false},
		{"empty primary suppresses legacy", map[string]string{"auth.json": `{}`, ".claude.json": `{"oauthToken":"ignored-token"}`}, false, false},
		{"malformed primary suppresses helper", map[string]string{"auth.json": "malformed", "settings.json": `{"apiKeyHelper":"ignored-helper"}`}, false, true},
		{"selected helper route", map[string]string{"settings.json": `{"apiKeyHelper":"synthetic-configured-helper"}`}, true, false},
		{"selected environment key route", map[string]string{"settings.json": `{"env":{"ANTHROPIC_API_KEY":"synthetic-key"}}`}, true, false},
		{"selected legacy API key", map[string]string{"auth.json": `{"apiKey":"synthetic-key"}`}, true, false},
		{"selected legacy token", map[string]string{".claude.json": `{"oauthToken":"synthetic-token"}`}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, contents := range tc.files {
				writeProfileFile(t, dir, name, contents)
			}
			before := captureTestProfile(t, dir)
			observed, err := InspectClaude(before)
			if (err != nil) != tc.fail || err == nil && observed.HasSelectedAuth != tc.selected {
				t.Fatalf("selected authentication observation did not respect its primary source: %v", err)
			}
			if before.Check() != nil {
				t.Fatal("selected authentication observation changed captured files")
			}
		})
	}
}

func TestClaudeSettingsAuthorityRejectsIgnoredLegacyProof(t *testing.T) {
	credentials := `{"claudeAiOauth":{"accessToken":"synthetic-ignored-access","refreshToken":"synthetic-ignored-refresh"}}`
	fingerprint, err := identity.ClaudeCredentialFingerprint([]byte(credentials))
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := json.Marshal(map[string]any{"claude_identity": identity.ClaudeIdentityBinding{
		Identity:              identity.Identity{Provider: "claude", AccountID: "same-account", OrganizationID: "personal-org", Email: "shared@example.test"},
		CredentialFingerprint: fingerprint,
		VerifiedAt:            time.Date(2026, 11, 1, 1, 2, 3, 0, time.UTC),
	}})
	if err != nil {
		t.Fatal(err)
	}
	for _, proofFile := range []string{"meta.json", identity.ClaudeIdentityCacheFile} {
		t.Run(proofFile, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "incoming")
			writeProfileFile(t, path, "settings.json", `{"apiKeyHelper":"synthetic-selected-helper"}`)
			writeProfileFile(t, path, ".claude.json", `{"oauthToken":{"accessToken":"synthetic-ignored-access","refreshToken":"synthetic-ignored-refresh"}}`)
			writeProfileFile(t, path, proofFile, string(metadata))
			captured := captureTestProfile(t, path)
			if _, err := InspectClaude(captured); err == nil {
				t.Fatal("proof for ignored legacy credentials granted settings-based ownership")
			} else if strings.Contains(err.Error(), "synthetic-") {
				t.Fatal("inspection error disclosed credential material")
			}
			if _, err := Prepare(captured, filepath.Join(root, "prepared"), "claude"); err == nil {
				t.Fatal("mismatched selected-authority proof was prepared for publication")
			}
			if err := captured.Check(); err != nil {
				t.Fatalf("rejected proof changed its source: %v", err)
			}
		})
	}
}

func TestClaudeSettingsAuthorityPreservesPrimaryPrecedence(t *testing.T) {
	canonical := `{"claudeAiOauth":{"accessToken":"synthetic-primary-access","refreshToken":"synthetic-primary-refresh"}}`
	fingerprint, err := identity.ClaudeCredentialFingerprint([]byte(canonical))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name        string
		filename    string
		credentials string
		fingerprint string
	}{
		{"modern", ".credentials.json", canonical, fingerprint},
		{"legacy_auth", "auth.json", `{"access_token":"synthetic-primary-access","refresh_token":"synthetic-primary-refresh"}`, fingerprint},
		{"legacy_key", "auth.json", `{"api_key":"synthetic-primary-key"}`, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, settings := range []string{`{"env":{"ANTHROPIC_API_KEY":"synthetic-ignored-key"}}`, `{"apiKeyHelper":null}`, `{`} {
				path := t.TempDir()
				writeProfileFile(t, path, test.filename, test.credentials)
				writeProfileFile(t, path, "settings.json", settings)
				writeProfileFile(t, path, ".claude.json", `{"oauthToken":{"accessToken":"synthetic-ignored-access","refreshToken":"synthetic-ignored-refresh"}}`)
				owner, err := InspectClaude(captureTestProfile(t, path))
				if err != nil || owner == nil || owner.Fingerprint != test.fingerprint {
					t.Fatalf("unselected settings changed the primary credential authority: %v", err)
				}
			}
		})
	}
}

func TestClaudePolicyOnlySettingsPreserveLegacyProof(t *testing.T) {
	credentials := `{"claudeAiOauth":{"accessToken":"synthetic-legacy-access","refreshToken":"synthetic-legacy-refresh"}}`
	fingerprint, err := identity.ClaudeCredentialFingerprint([]byte(credentials))
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := json.Marshal(map[string]any{"claude_identity": identity.ClaudeIdentityBinding{
		Identity:              identity.Identity{Provider: "claude", AccountID: "same-account", OrganizationID: "team-org", Email: "shared@example.test"},
		CredentialFingerprint: fingerprint,
		VerifiedAt:            time.Date(2026, 11, 1, 1, 2, 3, 0, time.UTC),
	}})
	if err != nil {
		t.Fatal(err)
	}
	for _, settings := range []string{
		`{}`,
		`{"permissions":{"allow":["Read"]},"model":"claude-sonnet"}`,
		`{"apiKeyHelper":"","apiKey":" ","api_key":"","env":{"ANTHROPIC_BASE_URL":"https://example.invalid","ANTHROPIC_API_KEY":"","ANTHROPIC_AUTH_TOKEN":"","CLAUDE_CODE_OAUTH_TOKEN":""}}`,
	} {
		path := t.TempDir()
		writeProfileFile(t, path, "settings.json", settings)
		writeProfileFile(t, path, ".claude.json", `{"oauthToken":{"accessToken":"synthetic-legacy-access","refreshToken":"synthetic-legacy-refresh"}}`)
		writeProfileFile(t, path, "meta.json", string(metadata))
		owner, err := InspectClaude(captureTestProfile(t, path))
		if err != nil || owner == nil || owner.Fingerprint != fingerprint || owner.Binding == nil || owner.Binding.Identity.OrganizationID != "team-org" {
			t.Fatalf("policy-only settings displaced verified legacy authority: %v", err)
		}
	}
}

func TestClaudeMalformedSettingsCannotFallBackToLegacyIdentity(t *testing.T) {
	for _, settings := range []string{
		``, `{`, `null`, `[]`,
		`{"apiKeyHelper":null}`, `{"apiKey":23}`, `{"api_key":{}}`,
		`{"env":null}`, `{"env":[]}`,
		`{"env":{"ANTHROPIC_API_KEY":true}}`,
		`{"env":{"ANTHROPIC_AUTH_TOKEN":23}}`,
		`{"env":{"CLAUDE_CODE_OAUTH_TOKEN":null}}`,
	} {
		path := t.TempDir()
		writeProfileFile(t, path, "settings.json", settings)
		writeProfileFile(t, path, ".claude.json", `{"oauthToken":{"accessToken":"synthetic-ignored-access","refreshToken":"synthetic-ignored-refresh"}}`)
		if _, err := InspectClaude(captureTestProfile(t, path)); err == nil {
			t.Fatal("malformed selected settings inherited ignored legacy identity")
		} else if strings.Contains(err.Error(), "synthetic-") {
			t.Fatal("inspection error disclosed credential material")
		}
	}
}

func TestProfilePathRejectsAliasesAndReservedNames(t *testing.T) {
	for _, component := range []string{"vault", "provider", "profile"} {
		t.Run(component, func(t *testing.T) {
			root := t.TempDir()
			vault := filepath.Join(root, "vault")
			path := map[string]string{"vault": vault, "provider": filepath.Join(vault, "claude"), "profile": filepath.Join(vault, "claude", "work")}[component]
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			outside := t.TempDir()
			if err := os.Symlink(outside, path); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}
			if _, err := ProfilePath(vault, "claude", "work"); err == nil {
				t.Fatal("vault path alias was accepted")
			}
		})
	}
	for _, name := range []string{"../escape", "_original", "_caam-vault-backup~private", ".caam_import_partial", ".import_tmp_work_123"} {
		if err := ValidateProfileRef("claude", name); err == nil {
			t.Fatalf("reserved or escaping profile name accepted: %q", name)
		}
	}
	for _, name := range []string{
		"_caam-vault-backup~private", "_CAAM-VAULT-BACKUP~private",
		".caam_import_partial", ".CAAM_IMPORT_backup_partial", ".import_tmp_work_123", ".IMPORT_TMP_work_123",
	} {
		for _, component := range []string{"provider", "profile"} {
			t.Run(component+"/"+name, func(t *testing.T) {
				provider, profile := "claude", name
				if component == "provider" {
					provider, profile = name, "work"
				}
				root := t.TempDir()
				directory := filepath.Join(root, provider, profile)
				const credential = `{"access_token":"synthetic-private-transfer"}`
				writeProfileFile(t, directory, "auth.json", credential)
				if err := ValidateProfileRef(provider, profile); err == nil {
					t.Fatal("private transaction reference accepted")
				}
				if _, err := ProfilePath(root, provider, profile); err == nil {
					t.Fatal("private transaction resolved as a transferable profile")
				}
				requireProfileFile(t, directory, "auth.json", credential)
			})
		}
	}
	for _, name := range []string{".personal", ".caam-vault-backup-old", ".caam_import", ".import_tmp", "user+tag@example.com"} {
		if err := ValidateProfileRef("claude", name); err != nil {
			t.Fatalf("explicit ordinary profile reference was refused: %q: %v", name, err)
		}
	}
}

func TestClaudeTransferRejectsNativeFilenameCaseAliases(t *testing.T) {
	for _, name := range []string{".CREDENTIALS.JSON", "AUTH.JSON", ".CLAUDE.JSON", "SETTINGS.JSON", "META.JSON", ".CAAM-IDENTITY.JSON"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			source := filepath.Join(root, "incoming")
			writeProfileFile(t, source, name, `{"access_token":"synthetic-alias-owner"}`)
			captured := captureTestProfile(t, source)
			if _, err := InspectClaude(captured); err == nil {
				t.Fatal("noncanonical native authority was accepted for transfer")
			}
			destination := filepath.Join(root, "vault", "claude", "work")
			writeProfileFile(t, destination, "auth.json", `{"apiKey":"synthetic-existing-owner"}`)
			previous := captureTestProfile(t, destination)
			if _, err := Publish(captured, previous, &Options{Provider: "claude"}); err == nil {
				t.Fatal("ambiguous native authority was published")
			}
			if err := previous.Check(); err != nil {
				t.Fatalf("rejected alias changed the existing profile: %v", err)
			}
		})
	}
}

func TestClaudeTransferRejectsOversizedSelectedFilesBeforeDecode(t *testing.T) {
	for _, test := range []struct {
		name  string
		limit int64
	}{
		{".credentials.json", authfile.MaxDiscoveryFileBytes},
		{"auth.json", authfile.MaxDiscoveryFileBytes},
		{"meta.json", identity.MaxClaudeIdentityBytes},
		{identity.ClaudeIdentityCacheFile, identity.MaxClaudeIdentityBytes},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := t.TempDir()
			file, err := os.OpenFile(filepath.Join(path, test.name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if err != nil {
				t.Fatal(err)
			}
			truncateErr := file.Truncate(test.limit + 1)
			closeErr := file.Close()
			if truncateErr != nil || closeErr != nil {
				t.Fatalf("create oversized fixture: %v, %v", truncateErr, closeErr)
			}
			_, err = InspectClaude(captureTestProfile(t, path))
			if err == nil || !strings.Contains(err.Error(), "supported size") {
				t.Fatalf("oversized selected input reached JSON decoding: %v", err)
			}
		})
	}
}
