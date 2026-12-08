package codex

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/refresh"
)

func TestCodexSelectedCredentialValidation(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		valid      bool
	}{
		{"empty object", `{}`, false},
		{"null", `null`, false},
		{"unknown mode", `{"auth_mode":"unknown","access_token":"SYNTHETIC"}`, false},
		{"refresh only", `{"refresh_token":"SYNTHETIC"}`, false},
		{"identity only", `{"tokens":{"id_token":"SYNTHETIC","account_id":"account"}}`, false},
		{"native oauth null optional fields", `{"auth_mode":"chatgpt","OPENAI_API_KEY":null,"tokens":{"access_token":"SYNTHETIC-ACCESS","refresh_token":"SYNTHETIC-REFRESH","id_token":null,"account_id":null},"last_refresh":null}`, true},
		{"native key null optional fields", `{"auth_mode":"apikey","OPENAI_API_KEY":"SYNTHETIC-KEY","tokens":null,"last_refresh":null}`, true},
		{"selected key expired oauth", `{"auth_mode":"apikey","OPENAI_API_KEY":"SYNTHETIC-KEY","tokens":{"access_token":"SYNTHETIC-OLD","expires_at":1}}`, true},
		{"selected key malformed oauth", `{"auth_mode":"apikey","OPENAI_API_KEY":"SYNTHETIC-KEY","tokens":123,"last_refresh":false}`, true},
		{"selected oauth leftover key", `{"auth_mode":"chatgpt","OPENAI_API_KEY":"SYNTHETIC-KEY","tokens":null}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateCredentialData([]byte(tc.body)); (err == nil) != tc.valid {
				t.Fatalf("credential validation = %v, want valid=%v", err, tc.valid)
			}
			prof := &profile.Profile{Name: "work", Provider: "codex", AuthMode: "oauth", BasePath: t.TempDir()}
			if err := os.MkdirAll(prof.CodexHomePath(), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(prof.CodexHomePath(), "auth.json"), []byte(tc.body), 0600); err != nil {
				t.Fatal(err)
			}
			result, err := New().ValidateToken(context.Background(), prof, true)
			if err != nil || result.Valid != tc.valid {
				t.Fatalf("isolated validation = %+v, %v, want valid=%v", result, err, tc.valid)
			}
		})
	}
}

func TestCodexNumericCredentialExpiryIgnoresLocalTimezone(t *testing.T) {
	oldLocal := time.Local
	t.Cleanup(func() { time.Local = oldLocal })
	for _, zone := range []struct {
		name   string
		offset int
	}{
		{"west of UTC", -5 * 60 * 60},
		{"east of UTC", 14 * 60 * 60},
	} {
		t.Run(zone.name, func(t *testing.T) {
			time.Local = time.FixedZone(zone.name, zone.offset)
			for _, tc := range []struct {
				name, timestamp string
				seconds         int64
			}{
				{"epoch seconds", "1", 1},
				{"modern milliseconds", "1734480000000", 1734480000},
				{"last valid year seconds", "253402300799", 253402300799},
				{"last valid year milliseconds", "253402300799000", 253402300799},
			} {
				t.Run(tc.name, func(t *testing.T) {
					data := []byte(fmt.Sprintf(`{"access_token":"SYNTHETIC-ACCESS","refresh_token":"SYNTHETIC-REFRESH","expires_at":%s}`, tc.timestamp))
					credential, err := parseCodexCredential(data)
					if err != nil {
						t.Fatalf("valid Unix expiry rejected in %s: %v", zone.name, err)
					}
					if want := time.Unix(tc.seconds, 0).UTC(); !credential.expiresAt.Equal(want) {
						t.Fatalf("expiry = %s, want %s", credential.expiresAt, want)
					}
				})
			}
		})
	}
}

func setCodexVerificationEndpoints(t *testing.T, base string) {
	t.Helper()
	oldOAuth, oldKey, oldRefresh := refresh.CodexVerifyURL, refresh.CodexAPIKeyVerifyURL, refresh.CodexTokenURL
	refresh.CodexVerifyURL = base + "/oauth"
	refresh.CodexAPIKeyVerifyURL = base + "/models"
	refresh.CodexTokenURL = base + "/refresh-must-not-run"
	t.Cleanup(func() {
		refresh.CodexVerifyURL, refresh.CodexAPIKeyVerifyURL, refresh.CodexTokenURL = oldOAuth, oldKey, oldRefresh
	})
}

func TestCodexActiveVerificationUsesSelectedSavedCredential(t *testing.T) {
	expiry := time.Now().Add(time.Hour).Unix()
	claims, err := json.Marshal(map[string]any{
		"exp": expiry, "https://api.openai.com/auth": map[string]string{"chatgpt_account_id": "jwt-workspace", "user_id": "not-the-workspace"},
	})
	if err != nil {
		t.Fatal(err)
	}
	jwt := "e30." + base64.RawURLEncoding.EncodeToString(claims) + ".synthetic"
	for _, tc := range []struct {
		name, body, endpoint, token, account string
		mode                                 provider.AuthMode
	}{
		{"nested OAuth", fmt.Sprintf(`{"auth_mode":"chatgpt","OPENAI_API_KEY":"unused-key","tokens":{"access_token":"synthetic-access","refresh_token":"synthetic-refresh","account_id":"selected-workspace","expires_at":%d}}`, expiry), "/oauth", "synthetic-access", "selected-workspace", provider.AuthModeOAuth},
		{"flat OAuth", fmt.Sprintf(`{"access_token":"synthetic-flat","refresh_token":"synthetic-refresh","account_id":"flat-workspace","expires_at":%d}`, expiry), "/oauth", "synthetic-flat", "flat-workspace", provider.AuthModeOAuth},
		{"JWT workspace", fmt.Sprintf(`{"tokens":{"access_token":%q,"refresh_token":"synthetic-refresh"}}`, jwt), "/oauth", jwt, "jwt-workspace", provider.AuthModeOAuth},
		{"selected key ignores malformed OAuth", `{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-selected-key","tokens":123,"last_refresh":false}`, "/models", "synthetic-selected-key", "", provider.AuthModeAPIKey},
		{"implicit key", `{"OPENAI_API_KEY":"synthetic-implicit-key","tokens":null}`, "/models", "synthetic-implicit-key", "", provider.AuthModeAPIKey},
	} {
		for _, status := range []int{http.StatusOK, http.StatusUnauthorized, http.StatusForbidden} {
			t.Run(fmt.Sprintf("%s/%d", tc.name, status), func(t *testing.T) {
				prof := &profile.Profile{Name: "selected", Provider: "codex", AuthMode: "stale-profile-mode", BasePath: t.TempDir()}
				if err := os.MkdirAll(prof.CodexHomePath(), 0700); err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(prof.CodexHomePath(), "auth.json")
				if err := os.WriteFile(path, []byte(tc.body), 0600); err != nil {
					t.Fatal(err)
				}
				t.Setenv("OPENAI_API_KEY", "ambient-key-must-not-be-used")
				t.Setenv("CODEX_HOME", t.TempDir())
				var calls atomic.Int64
				received := make(chan time.Time, 4)
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					received <- time.Now()
					if r.Method != http.MethodGet || r.URL.Path != tc.endpoint || r.Header.Get("Authorization") != "Bearer "+tc.token || r.Header.Get("ChatGPT-Account-Id") != tc.account {
						t.Error("verification did not use only the selected saved credential and account")
					}
					w.WriteHeader(status)
					_, _ = io.WriteString(w, "response-must-not-be-disclosed")
				}))
				defer server.Close()
				setCodexVerificationEndpoints(t, server.URL)
				before := time.Now()
				result, err := New().VerifyCredential(context.Background(), prof)
				if err != nil || result == nil || calls.Load() != 1 || result.Attempts != 1 || result.StatusCode != status {
					t.Fatalf("missing real provider answer: %+v, %v, calls=%d", result, err, calls.Load())
				}
				wantOutcome := provider.VerificationAccepted
				if status == http.StatusUnauthorized {
					wantOutcome = provider.VerificationRejected
				} else if status == http.StatusForbidden {
					wantOutcome = provider.VerificationInconclusive
				}
				if result.Outcome != wantOutcome || result.AuthMode != tc.mode || result.AccessTokenOnly != (tc.mode == provider.AuthModeOAuth) {
					t.Fatalf("incorrect selected credential verdict: %+v", result)
				}
				info, err := health.ParseCodexCredentialExpiry([]byte(tc.body))
				if err != nil || info == nil || info.Fingerprint == "" || result.Fingerprint != info.Fingerprint {
					t.Fatalf("verdict fingerprint does not match selected health credential: %+v, %v", result, err)
				}
				if result.CheckedAt.Before(before) || result.CheckedAt.After(<-received) {
					t.Fatal("verification timestamp was not captured before the provider answered")
				}
				if tc.mode == provider.AuthModeAPIKey && (!result.ExpiresAt.IsZero() || result.HasRefreshToken || result.Code == "access_token_rejected") {
					t.Fatalf("API-key verdict inherited OAuth health: %+v", result)
				}
				if after, err := os.ReadFile(path); err != nil || string(after) != tc.body {
					t.Fatalf("read-only verification changed the saved credential: %v", err)
				}
				encoded, err := json.Marshal(result)
				if err != nil {
					t.Fatal(err)
				}
				for _, secret := range []string{tc.token, "synthetic-refresh", "ambient-key-must-not-be-used", "response-must-not-be-disclosed"} {
					if bytes.Contains(encoded, []byte(secret)) {
						t.Fatal("verification result disclosed credential or response content")
					}
				}
			})
		}
	}
}

func TestCodexActiveValidationDoesNotPromotePassiveSuccess(t *testing.T) {
	prof := &profile.Profile{Name: "selected", Provider: "codex", BasePath: t.TempDir()}
	if err := os.MkdirAll(prof.CodexHomePath(), 0700); err != nil {
		t.Fatal(err)
	}
	writeJSON(t, filepath.Join(prof.CodexHomePath(), "auth.json"), map[string]any{"access_token": "synthetic-access", "refresh_token": "synthetic-refresh"})
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()
	setCodexVerificationEndpoints(t, server.URL)
	passive, err := New().ValidateToken(context.Background(), prof, true)
	if err != nil || passive == nil || !passive.Valid || passive.Method != "passive" || calls.Load() != 0 {
		t.Fatalf("passive check performed network work or rejected a complete grant: %+v, %v", passive, err)
	}
	active, err := New().ValidateToken(context.Background(), prof, false)
	if err != nil || active == nil || active.Valid || active.Method != "active" || calls.Load() != 1 || !strings.Contains(active.Error, "refresh grant was not tested") {
		t.Fatalf("active validation claimed passive success: %+v, %v", active, err)
	}
	writeJSON(t, filepath.Join(prof.CodexHomePath(), "auth.json"), map[string]string{"auth_mode": "unsupported"})
	unsupported, err := New().ValidateToken(context.Background(), prof, false)
	if err != nil || unsupported == nil || unsupported.Valid || unsupported.Method != "passive" || calls.Load() != 1 {
		t.Fatalf("preflight failure was labeled an active provider answer: %+v, %v", unsupported, err)
	}
}

func TestCodexActiveVerificationRejectsChangedSources(t *testing.T) {
	for _, tc := range []struct{ name, before, after, token string }{
		{"access rotation", `{"access_token":"access-before","refresh_token":"refresh-before"}`, `{"access_token":"access-after","refresh_token":"refresh-before"}`, "access-before"},
		{"refresh rotation", `{"access_token":"access-before","refresh_token":"refresh-before"}`, `{"access_token":"access-before","refresh_token":"refresh-after"}`, "access-before"},
		{"workspace change", `{"tokens":{"access_token":"access-before","refresh_token":"refresh-before","account_id":"workspace-before"}}`, `{"tokens":{"access_token":"access-before","refresh_token":"refresh-before","account_id":"workspace-after"}}`, "access-before"},
		{"API-key replacement", `{"auth_mode":"apikey","OPENAI_API_KEY":"key-before","tokens":{"access_token":"unused-access","refresh_token":"unused-refresh"}}`, `{"auth_mode":"apikey","OPENAI_API_KEY":"key-after","tokens":{"access_token":"unused-access","refresh_token":"unused-refresh"}}`, "key-before"},
	} {
		for _, status := range []int{http.StatusOK, http.StatusUnauthorized} {
			t.Run(fmt.Sprintf("%s/%d", tc.name, status), func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "auth.json")
				if err := os.WriteFile(path, []byte(tc.before), 0600); err != nil {
					t.Fatal(err)
				}
				var calls atomic.Int64
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					if r.Header.Get("Authorization") != "Bearer "+tc.token {
						t.Error("probe sent a credential from a different source generation")
					}
					if err := os.WriteFile(path, []byte(tc.after), 0600); err != nil {
						t.Error(err)
					}
					w.WriteHeader(status)
				}))
				defer server.Close()
				setCodexVerificationEndpoints(t, server.URL)
				result, err := VerifyCredentialFile(context.Background(), path)
				if err != nil || result == nil || result.Outcome != provider.VerificationChanged || result.Code != "credential_changed" || calls.Load() != 1 {
					t.Fatalf("stale provider answer attached to replacement credentials: %+v, %v", result, err)
				}
				if current, err := os.ReadFile(path); err != nil || string(current) != tc.after {
					t.Fatalf("verification restored or changed replacement credentials: %v", err)
				}
			})
		}
	}
}

func TestIsolatedCredentialDiagnosticsFollowNativeStore(t *testing.T) {
	ctx := context.Background()
	p := New()
	prof := &profile.Profile{Name: "isolated", Provider: "codex", BasePath: t.TempDir()}
	if err := os.MkdirAll(prof.CodexHomePath(), 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(prof.CodexHomePath(), "auth.json")
	writeJSON(t, path, map[string]string{"OPENAI_API_KEY": "synthetic-selected-key"})
	config := filepath.Join(prof.CodexHomePath(), "config.toml")
	const keyring = "cli_auth_credentials_store = 'keyring'\n"
	if err := os.WriteFile(config, []byte(keyring), 0600); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		if err := os.WriteFile(config, []byte(keyring), 0600); err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()
	setCodexVerificationEndpoints(t, server.URL)

	if status, err := p.Status(ctx, prof); err != nil || status.LoggedIn || status.Error == "" {
		t.Fatalf("ignored auth.json reported as logged in: %+v, %v", status, err)
	}
	if err := p.ValidateProfile(ctx, prof); err == nil {
		t.Fatal("profile using keyring reported as correctly configured")
	}
	if result, err := p.ValidateToken(ctx, prof, true); err != nil || result.Valid || result.Error == "" {
		t.Fatalf("passive check accepted ignored auth.json: %+v, %v", result, err)
	}
	if result, err := p.VerifyCredential(ctx, prof); err != nil || result.Outcome != provider.VerificationInconclusive || calls.Load() != 0 {
		t.Fatalf("probed an unselected file: %+v, %v", result, err)
	}
	if err := os.WriteFile(config, []byte("cli_auth_credentials_store = 'file'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if result, err := p.VerifyCredential(ctx, prof); err != nil || result.Outcome != provider.VerificationChanged || calls.Load() != 1 {
		t.Fatalf("provider rejection applied after backend changed: %+v, %v", result, err)
	}
	// Explicit-file probes (including saved vault snapshots) keep their own
	// source contract and are independent of a native profile's config.
	if result, err := VerifyCredentialFile(ctx, path); err != nil || result.Outcome != provider.VerificationRejected || calls.Load() != 2 {
		t.Fatalf("explicit-file verification consulted native config: %+v, %v", result, err)
	}
}

func TestCodexActiveVerificationKeepsExpiryAndRenewalSeparate(t *testing.T) {
	for _, knownExpiry := range []bool{false, true} {
		t.Run(fmt.Sprintf("known-expiry=%v", knownExpiry), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "auth.json")
			body := map[string]any{"access_token": "synthetic-access", "refresh_token": "synthetic-refresh"}
			if knownExpiry {
				body["expires_at"] = time.Now().Add(-time.Hour).Unix()
			}
			writeJSON(t, path, body)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/oauth" {
					t.Error("verification attempted to renew or activate the login")
				}
				w.WriteHeader(http.StatusUnauthorized)
			}))
			defer server.Close()
			setCodexVerificationEndpoints(t, server.URL)
			result, err := VerifyCredentialFile(context.Background(), path)
			if err != nil || result == nil || result.Outcome != provider.VerificationRejected || !result.AccessTokenOnly || !result.HasRefreshToken {
				t.Fatalf("access rejection lost untested renewal state: %+v, %v", result, err)
			}
			if result.ExpiresAt.IsZero() == knownExpiry || (knownExpiry && result.Code != "access_token_expired") || (!knownExpiry && result.Code != "access_token_rejected") {
				t.Fatalf("known/unknown access expiry became account rejection evidence: %+v", result)
			}
		})
	}
}

func TestCodexActiveVerificationDoesNotTrustStaleFutureExpiry(t *testing.T) {
	expired := time.Now().Add(-time.Hour).Truncate(time.Second)
	claims := fmt.Sprintf(`{"exp":%d}`, expired.Unix())
	jwt := "e30." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".synthetic"
	path := filepath.Join(t.TempDir(), "auth.json")
	writeJSON(t, path, map[string]any{"access_token": jwt, "refresh_token": "synthetic-refresh", "expires_at": time.Now().Add(time.Hour).Unix()})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusUnauthorized) }))
	defer server.Close()
	setCodexVerificationEndpoints(t, server.URL)
	result, err := VerifyCredentialFile(context.Background(), path)
	if err != nil || result == nil || !result.ExpiresAt.Equal(expired) || result.Code != "access_token_expired" || !result.AccessTokenOnly || !result.HasRefreshToken {
		t.Fatalf("stale expiry metadata promoted an expired access token to account rejection: %+v, %v", result, err)
	}
}

func TestCodexActiveVerificationUnavailableIsNotRejected(t *testing.T) {
	for _, transportFailure := range []bool{false, true} {
		t.Run(fmt.Sprintf("transport-failure=%v", transportFailure), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "auth.json")
			writeJSON(t, path, map[string]string{"OPENAI_API_KEY": "synthetic-key"})
			var calls atomic.Int64
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.WriteHeader(http.StatusServiceUnavailable)
			}))
			defer server.Close()
			setCodexVerificationEndpoints(t, server.URL)
			if transportFailure {
				server.Close()
			}
			result, err := VerifyCredentialFile(context.Background(), path)
			if err != nil || result == nil || result.Outcome != provider.VerificationInconclusive || result.Fingerprint == "" {
				t.Fatalf("unavailable provider became a credential rejection: %+v, %v", result, err)
			}
			if transportFailure {
				if result.StatusCode != 0 || result.Attempts != 1 || calls.Load() != 0 {
					t.Fatalf("transport failure invented an HTTP answer: %+v", result)
				}
			} else if result.StatusCode != http.StatusServiceUnavailable || result.Attempts != 2 || calls.Load() != 2 || result.Code != "provider_unavailable" {
				t.Fatalf("transient answer lost its bounded retry: %+v, calls=%d", result, calls.Load())
			}
		})
	}
}

func TestCodexActiveVerificationPreflightsBeforeNetwork(t *testing.T) {
	for _, tc := range []struct{ name, body, outcome string }{
		{"missing", "", provider.VerificationInvalid},
		{"malformed", `{"tokens":123}`, provider.VerificationInvalid},
		{"selected key missing", `{"auth_mode":"apikey","tokens":{"access_token":"unused"}}`, provider.VerificationInvalid},
		{"unsupported mode", `{"auth_mode":"future-auth-mode","access_token":"unused"}`, provider.VerificationUnsupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "auth.json")
			if tc.body != "" {
				if err := os.WriteFile(path, []byte(tc.body), 0600); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("OPENAI_API_KEY", "ambient-key-must-not-be-used")
			var calls atomic.Int64
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
			defer server.Close()
			setCodexVerificationEndpoints(t, server.URL)
			result, err := VerifyCredentialFile(context.Background(), path)
			if err != nil || result == nil || result.Outcome != tc.outcome || result.Attempts != 0 || calls.Load() != 0 {
				t.Fatalf("unusable selected credential reached the network or became valid: %+v, %v", result, err)
			}
		})
	}
}

func TestCodexActiveVerificationContextPreservesAttemptEvidence(t *testing.T) {
	for _, beforeRequest := range []bool{false, true} {
		t.Run(fmt.Sprintf("cancel-before-request=%v", beforeRequest), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "auth.json")
			writeJSON(t, path, map[string]string{"OPENAI_API_KEY": "synthetic-key"})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var calls atomic.Int64
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				cancel()
				w.WriteHeader(http.StatusOK)
			}))
			defer server.Close()
			setCodexVerificationEndpoints(t, server.URL)
			if beforeRequest {
				cancel()
			}
			result, err := VerifyCredentialFile(ctx, path)
			wantCalls := 1
			if beforeRequest {
				wantCalls = 0
			}
			if !errors.Is(err, context.Canceled) || result == nil || result.Outcome != provider.VerificationInconclusive || result.Attempts != wantCalls || calls.Load() != int64(wantCalls) {
				t.Fatalf("canceled verification lost whether HTTP was attempted: %+v, %v, calls=%d", result, err, calls.Load())
			}
		})
	}
}

func TestLoginNativeEnvironmentHonorsSelectedProfile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture; Windows environment merging is tested in provider")
	}
	for _, mode := range []provider.AuthMode{provider.AuthModeOAuth, provider.AuthModeDeviceCode, provider.AuthModeAPIKey} {
		t.Run(string(mode), func(t *testing.T) {
			root := t.TempDir()
			prof := &profile.Profile{Name: "selected", Provider: "codex", AuthMode: string(mode), BasePath: filepath.Join(root, "profile")}
			binDir := filepath.Join(root, "bin")
			if err := os.MkdirAll(binDir, 0700); err != nil {
				t.Fatal(err)
			}
			script := `#!/bin/sh
test "$HOME" = "$CAAM_TEST_SELECTED_HOME" || exit 11
test "$CODEX_HOME" = "$CAAM_TEST_SELECTED_CODEX_HOME" || exit 12
test -z "${CODEX_SQLITE_HOME+present}" || exit 16
test "$ANTHROPIC_API_KEY" = unrelated || exit 13
if [ "$2" = --with-api-key ]; then
  test "$(cat)" = synthetic-api-input || exit 14
else
  test -z "$OPENAI_API_KEY$CODEX_API_KEY" || exit 15
fi
printf success > "$CAAM_TEST_LOGIN_MARKER"
`
			if err := os.WriteFile(filepath.Join(binDir, "codex"), []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Setenv("OPENAI_API_KEY", "synthetic-api-input")
			t.Setenv("CODEX_API_KEY", "synthetic-other-input")
			t.Setenv("ANTHROPIC_API_KEY", "unrelated")
			t.Setenv("CODEX_HOME", filepath.Join(root, "ignored-host"))
			t.Setenv("CODEX_SQLITE_HOME", filepath.Join(root, "host-state"))
			t.Setenv("CAAM_TEST_SELECTED_HOME", prof.HomePath())
			t.Setenv("CAAM_TEST_SELECTED_CODEX_HOME", prof.CodexHomePath())
			marker := filepath.Join(root, "login-ran")
			t.Setenv("CAAM_TEST_LOGIN_MARKER", marker)
			if err := New().Login(context.Background(), prof); err != nil {
				t.Fatal(err)
			}
			if content, err := os.ReadFile(marker); err != nil || string(content) != "success" {
				t.Fatalf("native login did not use selected environment: %q, %v", content, err)
			}
			config, err := os.ReadFile(filepath.Join(prof.CodexHomePath(), "config.toml"))
			if err != nil || !strings.Contains(string(config), `mcp_oauth_credentials_store = "file"`) {
				t.Fatalf("login did not prepare the private MCP store: %q, %v", config, err)
			}
		})
	}
}

func TestImportedAPIKeyOwnsMergedCodexEnvironment(t *testing.T) {
	for _, alias := range []string{"OPENAI_API_KEY", "api_key", "apiKey"} {
		t.Run(alias, func(t *testing.T) {
			root := t.TempDir()
			prof := &profile.Profile{Name: "selected", Provider: "codex", AuthMode: "oauth", BasePath: filepath.Join(root, "profile")}
			source := filepath.Join(root, "selected-auth.json")
			data, err := json.Marshal(map[string]string{alias: "synthetic-saved-key"})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(source, data, 0600); err != nil {
				t.Fatal(err)
			}
			p := New()
			if _, err := p.ImportAuth(context.Background(), source, prof); err != nil {
				t.Fatal(err)
			}
			if err := p.PrepareRun(context.Background(), prof); err != nil {
				t.Fatal(err)
			}
			changes, err := provider.ProfileEnvironment(context.Background(), p, prof)
			if err != nil {
				t.Fatal(err)
			}
			ambient := []string{"OPENAI_API_KEY=synthetic-other-interactive", "CODEX_API_KEY=synthetic-other-exec", "OPENAI_BASE_URL=https://other.invalid", "ANTHROPIC_API_KEY=unrelated"}
			merged := provider.MergeEnvironment(ambient, changes, nil)
			if !slices.Contains(merged, "OPENAI_API_KEY=synthetic-saved-key") || !slices.Contains(merged, "CODEX_API_KEY=synthetic-saved-key") {
				t.Fatal("imported key did not take precedence over both native ambient inputs")
			}
			if !slices.Contains(merged, "ANTHROPIC_API_KEY=unrelated") {
				t.Fatal("unrelated provider key was removed")
			}
			if slices.ContainsFunc(merged, func(entry string) bool { return strings.HasPrefix(entry, "OPENAI_BASE_URL=") }) {
				t.Fatal("imported key retained an inherited API endpoint")
			}
			explicit := provider.MergeEnvironment(ambient, changes, map[string]string{"CODEX_API_KEY": "synthetic-explicit", "OPENAI_BASE_URL": "https://explicit.invalid"})
			if !slices.Contains(explicit, "CODEX_API_KEY=synthetic-explicit") || !slices.Contains(explicit, "OPENAI_BASE_URL=https://explicit.invalid") {
				t.Fatal("explicit caller credential or endpoint lost its documented priority")
			}
			if runtime.GOOS != "windows" {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				child := exec.CommandContext(ctx, "sh", "-c", `
test "$OPENAI_API_KEY" = synthetic-saved-key || exit 11
test "$CODEX_API_KEY" = synthetic-saved-key || exit 12
test -z "${OPENAI_BASE_URL+present}" || exit 13
test "$ANTHROPIC_API_KEY" = unrelated || exit 14
`)
				child.Env = merged
				if output, err := child.CombinedOutput(); err != nil {
					t.Fatalf("saved account child environment: %v, %s", err, output)
				}
			}
			stored, err := os.ReadFile(filepath.Join(prof.CodexHomePath(), "auth.json"))
			if err != nil || !bytes.Equal(stored, data) {
				t.Fatal("environment resolution changed the imported credential")
			}
		})
	}

	t.Run("new profile retains ambient enrollment input", func(t *testing.T) {
		prof := &profile.Profile{Name: "new", Provider: "codex", AuthMode: "api-key", BasePath: t.TempDir()}
		if err := New().PrepareRun(context.Background(), prof); err != nil {
			t.Fatal(err)
		}
		changes, err := provider.ProfileEnvironment(context.Background(), New(), prof)
		if err != nil {
			t.Fatal(err)
		}
		ambient := []string{"OPENAI_API_KEY=synthetic-enrollment", "CODEX_API_KEY=synthetic-exec-enrollment", "OPENAI_BASE_URL=https://enrollment.invalid"}
		merged := provider.MergeEnvironment(ambient, changes, nil)
		for _, entry := range ambient {
			if !slices.Contains(merged, entry) {
				t.Fatal("new profile lost its ambient enrollment key or endpoint")
			}
		}
	})

	t.Run("native OAuth login supersedes API-key metadata", func(t *testing.T) {
		prof := &profile.Profile{Name: "changed", Provider: "codex", AuthMode: "api-key", BasePath: t.TempDir()}
		if err := os.MkdirAll(prof.CodexHomePath(), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(prof.CodexHomePath(), "auth.json"), []byte(`{"auth_mode":"chatgpt","tokens":{"access_token":"synthetic-oauth","refresh_token":"synthetic-renewal"}}`), 0600); err != nil {
			t.Fatal(err)
		}
		if err := New().PrepareRun(context.Background(), prof); err != nil {
			t.Fatal(err)
		}
		changes, err := provider.ProfileEnvironment(context.Background(), New(), prof)
		if err != nil {
			t.Fatal(err)
		}
		ambient := []string{"OPENAI_API_KEY=synthetic-other", "CODEX_API_KEY=synthetic-other", "OPENAI_BASE_URL=https://other.invalid"}
		merged := provider.MergeEnvironment(ambient, changes, nil)
		for _, key := range []string{"OPENAI_API_KEY", "CODEX_API_KEY", "OPENAI_BASE_URL"} {
			if !slices.Contains(merged, key+"=") {
				t.Fatalf("saved OAuth grant retained inherited override %s", key)
			}
		}
		if !slices.Contains(provider.MergeEnvironment(ambient, changes, map[string]string{"CODEX_API_KEY": "synthetic-explicit"}), "CODEX_API_KEY=synthetic-explicit") {
			t.Fatal("explicit caller credential lost priority over native OAuth selection")
		}
	})

	t.Run("invalid saved credential does not fall back to ambient account", func(t *testing.T) {
		prof := &profile.Profile{Name: "invalid", Provider: "codex", AuthMode: "api-key", BasePath: t.TempDir()}
		if err := os.MkdirAll(prof.CodexHomePath(), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(prof.CodexHomePath(), "auth.json"), []byte(`{"OPENAI_API_KEY":42}`), 0600); err != nil {
			t.Fatal(err)
		}
		if err := New().PrepareRun(context.Background(), prof); err != nil {
			t.Fatal(err)
		}
		if _, err := provider.ProfileEnvironment(context.Background(), New(), prof); err == nil {
			t.Fatal("malformed selected key was ignored")
		}
	})
}

// =============================================================================
// Provider Factory Tests
// =============================================================================

func TestNew(t *testing.T) {
	p := New()
	if p == nil {
		t.Fatal("New() returned nil")
	}
}

func TestReadAPIKeyFromStdin_NonTTY(t *testing.T) {
	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "key.txt")
	if err := os.WriteFile(keyPath, []byte("sk-test-123\n"), 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	f, err := os.Open(keyPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer f.Close()

	key, hidden, err := readAPIKeyFromStdin(f)
	if err != nil {
		t.Fatalf("readAPIKeyFromStdin: %v", err)
	}
	if hidden {
		t.Fatal("expected non-tty read to not be hidden")
	}
	if key != "sk-test-123" {
		t.Fatalf("key=%q, want %q", key, "sk-test-123")
	}
}

// =============================================================================
// Provider Identity Tests
// =============================================================================

func TestProviderID(t *testing.T) {
	p := New()
	if p.ID() != "codex" {
		t.Errorf("ID() = %q, want %q", p.ID(), "codex")
	}
}

func TestProviderDisplayName(t *testing.T) {
	p := New()
	expected := "Codex CLI (OpenAI GPT Pro)"
	if p.DisplayName() != expected {
		t.Errorf("DisplayName() = %q, want %q", p.DisplayName(), expected)
	}
}

func TestProviderDefaultBin(t *testing.T) {
	p := New()
	if p.DefaultBin() != "codex" {
		t.Errorf("DefaultBin() = %q, want %q", p.DefaultBin(), "codex")
	}
}

// =============================================================================
// Auth Mode Tests
// =============================================================================

func TestSupportedAuthModes(t *testing.T) {
	p := New()
	modes := p.SupportedAuthModes()

	if len(modes) != 3 {
		t.Fatalf("SupportedAuthModes() returned %d modes, want 3", len(modes))
	}

	hasOAuth := false
	hasDeviceCode := false
	hasAPIKey := false
	for _, mode := range modes {
		if mode == provider.AuthModeOAuth {
			hasOAuth = true
		}
		if mode == provider.AuthModeDeviceCode {
			hasDeviceCode = true
		}
		if mode == provider.AuthModeAPIKey {
			hasAPIKey = true
		}
	}

	if !hasOAuth {
		t.Error("SupportedAuthModes() should include OAuth")
	}
	if !hasDeviceCode {
		t.Error("SupportedAuthModes() should include DeviceCode")
	}
	if !hasAPIKey {
		t.Error("SupportedAuthModes() should include APIKey")
	}
}

// =============================================================================
// Auth Files Tests
// =============================================================================

func TestAuthFiles(t *testing.T) {
	t.Run("returns auth.json spec", func(t *testing.T) {
		p := New()
		files := p.AuthFiles()

		if len(files) != 1 {
			t.Fatalf("AuthFiles() returned %d files, want 1", len(files))
		}

		file := files[0]
		if !filepath.IsAbs(file.Path) {
			// May not be absolute if HOME is set oddly, just check it ends with auth.json
			if filepath.Base(file.Path) != "auth.json" {
				t.Errorf("AuthFiles()[0].Path = %q, should end with auth.json", file.Path)
			}
		}
		if !file.Required {
			t.Error("auth.json should be required")
		}
	})

	t.Run("uses CODEX_HOME if set", func(t *testing.T) {
		originalHome := os.Getenv("CODEX_HOME")
		defer os.Setenv("CODEX_HOME", originalHome)

		os.Setenv("CODEX_HOME", "/custom/codex/home")
		p := New()
		files := p.AuthFiles()

		if len(files) != 1 {
			t.Fatal("expected 1 auth file")
		}
		expected := "/custom/codex/home/auth.json"
		if files[0].Path != expected {
			t.Errorf("AuthFiles()[0].Path = %q, want %q", files[0].Path, expected)
		}
	})

	t.Run("uses default .codex if CODEX_HOME not set", func(t *testing.T) {
		originalHome := os.Getenv("CODEX_HOME")
		defer os.Setenv("CODEX_HOME", originalHome)

		os.Unsetenv("CODEX_HOME")
		p := New()
		files := p.AuthFiles()

		if len(files) != 1 {
			t.Fatal("expected 1 auth file")
		}
		homeDir, _ := os.UserHomeDir()
		expected := filepath.Join(homeDir, ".codex", "auth.json")
		if files[0].Path != expected {
			t.Errorf("AuthFiles()[0].Path = %q, want %q", files[0].Path, expected)
		}
	})
}

// =============================================================================
// PrepareProfile Tests
// =============================================================================

func TestPrepareProfile(t *testing.T) {
	t.Run("creates directories", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "codex",
			BasePath: tmpDir,
		}

		p := New()
		if err := p.PrepareProfile(context.Background(), prof); err != nil {
			t.Fatalf("PrepareProfile() error = %v", err)
		}

		// Check codex_home
		codexHomePath := prof.CodexHomePath()
		info, err := os.Stat(codexHomePath)
		if err != nil {
			t.Fatalf("codex_home not created: %v", err)
		}
		if !info.IsDir() {
			t.Error("codex_home should be a directory")
		}
		config, err := os.ReadFile(filepath.Join(codexHomePath, "config.toml"))
		if err != nil || !strings.Contains(string(config), `mcp_oauth_credentials_store = "file"`) {
			t.Fatalf("new profile's MCP store = %q, %v", config, err)
		}

		// Check home (pseudo-home for passthroughs)
		homePath := prof.HomePath()
		info, err = os.Stat(homePath)
		if err != nil {
			t.Fatalf("home not created: %v", err)
		}
		if !info.IsDir() {
			t.Error("home should be a directory")
		}
	})

	t.Run("sets secure permissions", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "codex",
			BasePath: tmpDir,
		}

		p := New()
		p.PrepareProfile(context.Background(), prof)

		codexHomePath := prof.CodexHomePath()
		info, err := os.Stat(codexHomePath)
		if err != nil {
			t.Fatal(err)
		}

		// Should be 0700 (user only)
		if info.Mode().Perm() != 0700 {
			t.Errorf("codex_home permissions = %o, want 0700", info.Mode().Perm())
		}
	})

	t.Run("idempotent - can be called multiple times", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "codex",
			BasePath: tmpDir,
		}

		p := New()
		p.PrepareProfile(context.Background(), prof)
		if err := p.PrepareProfile(context.Background(), prof); err != nil {
			t.Errorf("second PrepareProfile() error = %v", err)
		}
	})
}

func TestIsolatedCodexMCPStoreMigration(t *testing.T) {
	const rootPolicy = "model = 'local'\n"
	const server = "[mcp_servers.tools]\nurl = 'https://mcp.example'\n"
	for _, tc := range []struct {
		name, policy, want string
		needsMigration     bool
	}{
		{"missing", "", `mcp_oauth_credentials_store = "file"`, true},
		{"keyring", "mcp_oauth_credentials_store = 'keyring' # note\n", `mcp_oauth_credentials_store = "file" # note`, true},
		{"auto", "mcp_oauth_credentials_store = 'auto'\n", `mcp_oauth_credentials_store = "file"`, true},
		{"disabled", "'mcp_oauth_credentials_store' = 'disabled'\n", `'mcp_oauth_credentials_store' = 'disabled'`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			p := New()
			prof := &profile.Profile{Name: "work", Provider: "codex", BasePath: t.TempDir()}
			if err := os.MkdirAll(prof.CodexHomePath(), 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(prof.CodexHomePath(), "config.toml")
			original := rootPolicy + tc.policy + server
			if err := os.WriteFile(path, []byte(original), 0600); err != nil {
				t.Fatal(err)
			}
			_, err := provider.ProfileEnvironment(ctx, p, prof)
			if (err != nil) != tc.needsMigration {
				t.Fatalf("export err = %v, needs migration = %v", err, tc.needsMigration)
			}
			if data, err := os.ReadFile(path); err != nil || string(data) != original {
				t.Fatal("environment export changed the config")
			}
			if err := p.PrepareRun(ctx, prof); err != nil {
				t.Fatal(err)
			}
			config, err := os.ReadFile(path)
			if err != nil || !strings.Contains(string(config), tc.want) ||
				!strings.Contains(string(config), rootPolicy) || !strings.Contains(string(config), server) {
				t.Fatalf("updated config = %q, %v", config, err)
			}
			if _, err := provider.ProfileEnvironment(ctx, p, prof); err != nil {
				t.Fatalf("export after preparation: %v", err)
			}
			if err := p.PrepareRun(ctx, prof); err != nil {
				t.Fatal(err)
			}
			if data, err := os.ReadFile(path); err != nil || !bytes.Equal(config, data) {
				t.Fatal("repeat preparation changed the config")
			}
		})
	}
}

// =============================================================================
// Env Tests
// =============================================================================

func TestEnv(t *testing.T) {
	t.Run("sets env vars", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "codex",
			BasePath: tmpDir,
		}

		p := New()
		env, err := p.Env(context.Background(), prof)
		if err != nil {
			t.Fatalf("Env() error = %v", err)
		}

		if len(env) != 2 {
			t.Errorf("Env() returned %d vars, want 2", len(env))
		}

		// Check CODEX_HOME
		codexHome, ok := env["CODEX_HOME"]
		if !ok {
			t.Error("CODEX_HOME not set in env")
		}
		expectedCodexHome := prof.CodexHomePath()
		if codexHome != expectedCodexHome {
			t.Errorf("CODEX_HOME = %q, want %q", codexHome, expectedCodexHome)
		}

		// Check HOME
		home, ok := env["HOME"]
		if !ok {
			t.Error("HOME not set in env")
		}
		expectedHome := prof.HomePath()
		if home != expectedHome {
			t.Errorf("HOME = %q, want %q", home, expectedHome)
		}
	})
}

// =============================================================================
// Logout Tests
// =============================================================================

func TestLogout(t *testing.T) {
	t.Run("leaves login in linked host home alone", func(t *testing.T) {
		prof := &profile.Profile{Name: "adopted", Provider: "codex", BasePath: t.TempDir()}
		host := t.TempDir()
		path := filepath.Join(host, "auth.json")
		const login = `{"access_token":"synthetic-host-account"}`
		if err := os.WriteFile(path, []byte(login), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(host, prof.CodexHomePath()); err != nil {
			t.Skipf("directory symlinks unavailable: %v", err)
		}
		if err := New().Logout(context.Background(), prof); err == nil {
			t.Fatal("logout accepted a linked Codex home")
		}
		if data, err := os.ReadFile(path); err != nil || string(data) != login {
			t.Fatalf("host login changed: %q, %v", data, err)
		}
	})

	t.Run("removes auth.json", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "codex",
			BasePath: tmpDir,
		}

		p := New()
		p.PrepareProfile(context.Background(), prof)

		// Create auth.json
		authPath := filepath.Join(prof.CodexHomePath(), "auth.json")
		if err := os.WriteFile(authPath, []byte(`{"token":"test"}`), 0600); err != nil {
			t.Fatal(err)
		}
		// Clearing the login is independent of the MCP store in an existing
		// private profile. Logout must not migrate the config.
		configPath := filepath.Join(prof.CodexHomePath(), "config.toml")
		const legacyConfig = "mcp_oauth_credentials_store = 'auto'\n"
		if err := os.WriteFile(configPath, []byte(legacyConfig), 0600); err != nil {
			t.Fatal(err)
		}

		// Logout
		if err := p.Logout(context.Background(), prof); err != nil {
			t.Fatalf("Logout() error = %v", err)
		}

		// Verify removed
		if _, err := os.Stat(authPath); !os.IsNotExist(err) {
			t.Error("auth.json should be removed after Logout")
		}
		if data, err := os.ReadFile(configPath); err != nil || string(data) != legacyConfig {
			t.Fatal("logout changed the MCP configuration")
		}
	})

	t.Run("handles non-existent auth.json", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "codex",
			BasePath: tmpDir,
		}

		p := New()
		p.PrepareProfile(context.Background(), prof)

		// Don't create auth.json, just logout
		if err := p.Logout(context.Background(), prof); err != nil {
			t.Errorf("Logout() error = %v, should handle missing file", err)
		}
	})
}

// =============================================================================
// Status Tests
// =============================================================================

func TestStatus(t *testing.T) {
	t.Run("logged in when auth.json exists", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "codex",
			BasePath: tmpDir,
		}

		p := New()
		p.PrepareProfile(context.Background(), prof)

		// Create auth.json
		authPath := filepath.Join(prof.CodexHomePath(), "auth.json")
		if err := os.WriteFile(authPath, []byte(`{}`), 0600); err != nil {
			t.Fatal(err)
		}

		status, err := p.Status(context.Background(), prof)
		if err != nil {
			t.Fatalf("Status() error = %v", err)
		}
		if !status.LoggedIn {
			t.Error("LoggedIn should be true when auth.json exists")
		}
	})

	t.Run("not logged in when auth.json missing", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "codex",
			BasePath: tmpDir,
		}

		p := New()
		p.PrepareProfile(context.Background(), prof)

		status, err := p.Status(context.Background(), prof)
		if err != nil {
			t.Fatalf("Status() error = %v", err)
		}
		if status.LoggedIn {
			t.Error("LoggedIn should be false when auth.json missing")
		}
	})

	t.Run("reports lock file status", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "codex",
			BasePath: tmpDir,
		}

		p := New()

		// Initially not locked
		status, _ := p.Status(context.Background(), prof)
		if status.HasLockFile {
			t.Error("HasLockFile should be false initially")
		}

		// Lock the profile
		prof.Lock()
		defer prof.Unlock()

		status, _ = p.Status(context.Background(), prof)
		if !status.HasLockFile {
			t.Error("HasLockFile should be true when locked")
		}
	})
}

// =============================================================================
// ValidateProfile Tests
// =============================================================================

func TestValidateProfile(t *testing.T) {
	t.Run("valid when codex_home exists", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "codex",
			BasePath: tmpDir,
		}

		p := New()
		p.PrepareProfile(context.Background(), prof)

		if err := p.ValidateProfile(context.Background(), prof); err != nil {
			t.Errorf("ValidateProfile() error = %v", err)
		}
	})

	t.Run("invalid when codex_home missing", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "codex",
			BasePath: tmpDir,
		}

		p := New()
		// Don't call PrepareProfile

		err := p.ValidateProfile(context.Background(), prof)
		if err == nil {
			t.Error("ValidateProfile() should error when codex_home missing")
		}
	})
}

// =============================================================================
// Interface Compliance Tests
// =============================================================================

func TestProviderInterface(t *testing.T) {
	// Ensure Provider implements provider.Provider
	var _ provider.Provider = (*Provider)(nil)

	p := New()
	var iface provider.Provider = p

	// Test all interface methods exist
	_ = iface.ID()
	_ = iface.DisplayName()
	_ = iface.DefaultBin()
	_ = iface.SupportedAuthModes()
	_ = iface.AuthFiles()
}

// =============================================================================
// codexHome Helper Tests (via AuthFiles)
// =============================================================================

func TestCodexHomeHelper(t *testing.T) {
	// Test CODEX_HOME environment variable override
	originalHome := os.Getenv("CODEX_HOME")
	defer os.Setenv("CODEX_HOME", originalHome)

	t.Run("respects CODEX_HOME env var", func(t *testing.T) {
		os.Setenv("CODEX_HOME", "/test/codex")
		p := New()
		files := p.AuthFiles()
		if !hasPrefix(files[0].Path, "/test/codex") {
			t.Errorf("Path %q should use CODEX_HOME=/test/codex", files[0].Path)
		}
	})

	t.Run("falls back to ~/.codex", func(t *testing.T) {
		os.Unsetenv("CODEX_HOME")
		p := New()
		files := p.AuthFiles()
		homeDir, _ := os.UserHomeDir()
		expected := filepath.Join(homeDir, ".codex")
		if !hasPrefix(files[0].Path, expected) {
			t.Errorf("Path %q should use %s", files[0].Path, expected)
		}
	})
}

// hasPrefix checks if path starts with prefix.
func hasPrefix(path, prefix string) bool {
	return len(path) >= len(prefix) && path[:len(prefix)] == prefix
}

// =============================================================================
// Integration Test
// =============================================================================

func TestFullProfileLifecycle(t *testing.T) {
	tmpDir := t.TempDir()
	prof := &profile.Profile{
		Name:     "lifecycle-test",
		Provider: "codex",
		AuthMode: "oauth",
		BasePath: tmpDir,
	}

	p := New()

	// Prepare
	if err := p.PrepareProfile(context.Background(), prof); err != nil {
		t.Fatalf("PrepareProfile() error = %v", err)
	}

	// Validate (should pass now)
	if err := p.ValidateProfile(context.Background(), prof); err != nil {
		t.Fatalf("ValidateProfile() error = %v", err)
	}

	// Status (not logged in yet)
	status, _ := p.Status(context.Background(), prof)
	if status.LoggedIn {
		t.Error("should not be logged in before login")
	}

	// Simulate login by creating auth.json
	authPath := filepath.Join(prof.CodexHomePath(), "auth.json")
	os.WriteFile(authPath, []byte(`{"token":"test"}`), 0600)

	// Status (now logged in)
	status, _ = p.Status(context.Background(), prof)
	if !status.LoggedIn {
		t.Error("should be logged in after auth.json created")
	}

	// Get env
	env, _ := p.Env(context.Background(), prof)
	if env["CODEX_HOME"] == "" {
		t.Error("CODEX_HOME should be set")
	}

	// Logout
	if err := p.Logout(context.Background(), prof); err != nil {
		t.Fatalf("Logout() error = %v", err)
	}

	// Status (logged out)
	status, _ = p.Status(context.Background(), prof)
	if status.LoggedIn {
		t.Error("should not be logged in after logout")
	}
}

// =============================================================================
// DetectExistingAuth Tests
// =============================================================================

func TestNativeDiscoveryHonorsConfiguredStore(t *testing.T) {
	for _, tc := range []struct {
		name, config string
		usable       bool
	}{
		{"default", "", true},
		{"explicit file", "cli_auth_credentials_store='file'", true},
		{"quoted unicode", `"cli_auth_credentials_store"="fi\u006ce"`, true},
		{"multiline literal", "cli_auth_credentials_store='''\nfile'''", true},
		{"multiline basic", "cli_auth_credentials_store=\"\"\"fi\\\n  le\"\"\"", true},
		{"nested setting", "[profiles.work]\ncli_auth_credentials_store='keyring'", true},
		{"keyring", "cli_auth_credentials_store='keyring'", false},
		{"ephemeral", "cli_auth_credentials_store='ephemeral'", false},
		{"ambiguous auto", "cli_auth_credentials_store='auto'", false},
		{"unknown", "cli_auth_credentials_store='synthetic-secret-setting'", false},
		{"malformed", "cli_auth_credentials_store={", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("CODEX_HOME", home)
			auth := []byte(`{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-secret-key"}`)
			if err := os.WriteFile(filepath.Join(home, "auth.json"), auth, 0600); err != nil {
				t.Fatal(err)
			}
			configPath := filepath.Join(home, "config.toml")
			if err := os.WriteFile(configPath, []byte(tc.config), 0600); err != nil {
				t.Fatal(err)
			}
			d, err := New().DetectExistingAuth()
			if tc.usable {
				if err != nil || d == nil || !d.Found || d.Primary == nil {
					t.Fatalf("file-backed login unavailable: %+v, %v", d, err)
				}
			} else if err == nil || (d != nil && d.Found) || strings.Contains(err.Error(), "synthetic-secret") {
				t.Fatalf("non-file or ambiguous store selected a credential or exposed its contents: %+v, %v", d, err)
			}
			got, err := os.ReadFile(configPath)
			if err != nil || string(got) != tc.config {
				t.Fatalf("discovery changed configuration: %v", err)
			}
		})
	}
}

func TestNativeDiscoveryWithLinkedStoreConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("CODEX_HOME", home)
	if err := os.WriteFile(filepath.Join(home, "auth.json"), []byte(`{"OPENAI_API_KEY":"synthetic-key"}`), 0600); err != nil {
		t.Fatal(err)
	}
	check := func(wantFile bool) {
		t.Helper()
		d, err := New().DetectExistingAuth()
		if wantFile {
			if err != nil || d == nil || !d.Found {
				t.Fatalf("expected file-backed login: %+v, %v", d, err)
			}
		} else if err == nil || (d != nil && d.Found) {
			t.Fatalf("unavailable config selected a credential: %+v, %v", d, err)
		}
	}

	check(true) // No native settings file; Codex uses its default.
	target := filepath.Join(t.TempDir(), "dotfile.toml")
	if err := os.Symlink(target, filepath.Join(home, "config.toml")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink creation unavailable: %v", err)
		}
		t.Fatal(err)
	}
	check(false)
	if err := os.WriteFile(target, []byte("cli_auth_credentials_store='file'"), 0600); err != nil {
		t.Fatal(err)
	}
	check(true)
	if err := os.WriteFile(target, []byte("cli_auth_credentials_store='keyring'"), 0600); err != nil {
		t.Fatal(err)
	}
	check(false)
}

func TestDetectExistingAuth(t *testing.T) {
	setupEnv := func(t *testing.T) string {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("CODEX_HOME", "")
		return home
	}

	t.Run("detects ~/.codex/auth.json (default)", func(t *testing.T) {
		home := setupEnv(t)
		p := New()

		codexDir := filepath.Join(home, ".codex")
		os.MkdirAll(codexDir, 0700)
		authPath := filepath.Join(codexDir, "auth.json")

		data := map[string]interface{}{"access_token": "valid"}
		writeJSON(t, authPath, data)

		detection, err := p.DetectExistingAuth()
		if err != nil {
			t.Fatalf("DetectExistingAuth() error = %v", err)
		}

		if !detection.Found {
			t.Error("Should have found auth")
		}
		if detection.Primary == nil || detection.Primary.Path != authPath {
			t.Errorf("Primary path = %v, want %v", detection.Primary, authPath)
		}
	})

	t.Run("detects CODEX_HOME/auth.json", func(t *testing.T) {
		setupEnv(t) // just to be safe
		customHome := t.TempDir()
		t.Setenv("CODEX_HOME", customHome)
		p := New()

		authPath := filepath.Join(customHome, "auth.json")
		data := map[string]interface{}{"access_token": "valid"}
		writeJSON(t, authPath, data)

		detection, err := p.DetectExistingAuth()
		if err != nil {
			t.Fatalf("DetectExistingAuth() error = %v", err)
		}

		if !detection.Found {
			t.Error("Should have found auth")
		}
		if detection.Primary.Path != authPath {
			t.Errorf("Primary path = %v, want %v", detection.Primary.Path, authPath)
		}
	})

	t.Run("validates JSON fields", func(t *testing.T) {
		home := setupEnv(t)
		p := New()

		codexDir := filepath.Join(home, ".codex")
		os.MkdirAll(codexDir, 0700)
		authPath := filepath.Join(codexDir, "auth.json")

		// Invalid JSON
		os.WriteFile(authPath, []byte("{invalid"), 0600)
		detection, _ := p.DetectExistingAuth()
		if detection.Locations[0].IsValid {
			t.Error("Should be invalid (json error)")
		}

		// Valid JSON but missing token
		writeJSON(t, authPath, map[string]interface{}{"foo": "bar"})
		detection, _ = p.DetectExistingAuth()
		if detection.Locations[0].IsValid {
			t.Error("Should be invalid (missing token)")
		}

		// Valid fields
		validFields := []string{"access_token", "accessToken", "api_key", "token"}
		for _, field := range validFields {
			writeJSON(t, authPath, map[string]interface{}{field: "val"})
			detection, _ = p.DetectExistingAuth()
			if !detection.Locations[0].IsValid {
				t.Errorf("Should be valid with field %s", field)
			}
		}
	})

	t.Run("configured home wins over a newer default login", func(t *testing.T) {
		home := setupEnv(t)
		customHome := t.TempDir()
		t.Setenv("CODEX_HOME", customHome)
		p := New()

		// A different account in the default home must never override CODEX_HOME.
		defaultDir := filepath.Join(home, ".codex")
		os.MkdirAll(defaultDir, 0700)
		defaultPath := filepath.Join(defaultDir, "auth.json")
		writeJSON(t, defaultPath, map[string]interface{}{"token": "other-account"})
		os.Chtimes(defaultPath, time.Now(), time.Now())

		// The configured account is authoritative even when its file is older.
		customPath := filepath.Join(customHome, "auth.json")
		writeJSON(t, customPath, map[string]interface{}{"token": "configured-account"})
		os.Chtimes(customPath, time.Now().Add(-time.Hour), time.Now().Add(-time.Hour))

		detection, err := p.DetectExistingAuth()
		if err != nil {
			t.Fatal(err)
		}
		if detection.Primary == nil || detection.Primary.Path != customPath {
			t.Fatalf("primary=%+v, want configured home %s", detection.Primary, customPath)
		}
		if len(detection.Locations) != 1 || detection.Locations[0].Path != customPath {
			t.Fatalf("unconfigured account was scanned: %+v", detection.Locations)
		}
	})
}

func TestCodexDetectionDoesNotFallbackFromInvalidConfiguredHome(t *testing.T) {
	for _, body := range []string{"missing", `{`, `{"tokens":null}`, `{"access_token":false}`, "directory"} {
		t.Run(body, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			configured := t.TempDir()
			t.Setenv("CODEX_HOME", configured)
			defaultDir := filepath.Join(home, ".codex")
			if err := os.MkdirAll(defaultDir, 0700); err != nil {
				t.Fatal(err)
			}
			writeJSON(t, filepath.Join(defaultDir, "auth.json"), map[string]any{"access_token": "other-account"})
			configuredPath := filepath.Join(configured, "auth.json")
			if body == "directory" {
				if err := os.Mkdir(configuredPath, 0700); err != nil {
					t.Fatal(err)
				}
			} else if body != "missing" {
				if err := os.WriteFile(configuredPath, []byte(body), 0600); err != nil {
					t.Fatal(err)
				}
			}
			detection, err := New().DetectExistingAuth()
			if err != nil {
				t.Fatal(err)
			}
			if detection.Found || detection.Primary != nil {
				t.Fatalf("unconfigured account rescued invalid CODEX_HOME: %+v", detection)
			}
			if len(detection.Locations) != 1 || detection.Locations[0].Path != configuredPath {
				t.Fatalf("unexpected locations: %+v", detection.Locations)
			}
		})
	}
}

// =============================================================================
// ImportAuth Tests
// =============================================================================

func TestImportAuth(t *testing.T) {
	t.Run("imports auth.json", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "codex",
			BasePath: tmpDir,
		}
		p := New()
		p.PrepareProfile(context.Background(), prof)

		srcDir := t.TempDir()
		srcPath := filepath.Join(srcDir, "auth.json")
		writeJSON(t, srcPath, map[string]interface{}{"token": "val"})

		copied, err := p.ImportAuth(context.Background(), srcPath, prof)
		if err != nil {
			t.Fatalf("ImportAuth error: %v", err)
		}

		if len(copied) != 1 {
			t.Fatalf("Expected 1 file, got %d", len(copied))
		}
		expected := filepath.Join(prof.CodexHomePath(), "auth.json")
		if copied[0] != expected {
			t.Errorf("Copied to %s, want %s", copied[0], expected)
		}
		if _, err := os.Stat(expected); os.IsNotExist(err) {
			t.Error("Target file not created")
		}
	})

	t.Run("fails if source missing", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{Name: "test", BasePath: tmpDir}
		p := New()
		_, err := p.ImportAuth(context.Background(), "/missing", prof)
		if err == nil {
			t.Error("Should fail")
		}
	})
}

func TestCodexCredentialIntake(t *testing.T) {
	cases := []struct {
		name string
		body string
		mode provider.AuthMode
	}{
		{"modern nested OAuth", `{"auth_mode":"chatgpt","OPENAI_API_KEY":null,"tokens":{"access_token":"synthetic-access","refresh_token":"synthetic-refresh","id_token":"synthetic-id","account_id":"workspace"},"last_refresh":"2026-10-06T12:00:00Z"}`, provider.AuthModeOAuth},
		{"native API key", `{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-key","tokens":null,"last_refresh":null}`, provider.AuthModeAPIKey},
		{"flat access token", `{"access_token":"synthetic-access"}`, provider.AuthModeOAuth},
		{"flat camel case token", `{"accessToken":"synthetic-access"}`, provider.AuthModeOAuth},
		{"flat token alias", `{"token":"synthetic-access"}`, provider.AuthModeOAuth},
		{"flat API key", `{"api_key":"synthetic-key"}`, provider.AuthModeAPIKey},
		{"camel case API key", `{"apiKey":"synthetic-key"}`, provider.AuthModeAPIKey},
		{"matching access aliases", `{"access_token":"synthetic-access","accessToken":"synthetic-access"}`, provider.AuthModeOAuth},
		{"empty optional API key with OAuth", `{"OPENAI_API_KEY":"","tokens":{"access_token":"synthetic-access","refresh_token":"synthetic-refresh"}}`, provider.AuthModeOAuth},
		{"invalid JSON", `{`, ""},
		{"null document", `null`, ""},
		{"array document", `[]`, ""},
		{"empty object", `{}`, ""},
		{"settings only", `{"model":"gpt-5"}`, ""},
		{"null access", `{"access_token":null}`, ""},
		{"numeric access", `{"access_token":12}`, ""},
		{"empty access", `{"access_token":"  "}`, ""},
		{"refresh only", `{"refresh_token":"synthetic-refresh"}`, ""},
		{"identity only", `{"id_token":"synthetic-id"}`, ""},
		{"null API key only", `{"OPENAI_API_KEY":null}`, ""},
		{"numeric API key", `{"OPENAI_API_KEY":12}`, ""},
		{"null tokens only", `{"tokens":null}`, ""},
		{"array tokens", `{"tokens":[]}`, ""},
		{"string tokens", `{"tokens":"synthetic-access"}`, ""},
		{"empty tokens", `{"tokens":{}}`, ""},
		{"nested null access", `{"tokens":{"access_token":null,"refresh_token":"synthetic-refresh"}}`, ""},
		{"nested refresh only", `{"tokens":{"refresh_token":"synthetic-refresh"}}`, ""},
		{"null refresh", `{"access_token":"synthetic-access","refresh_token":null}`, ""},
		{"empty refresh", `{"access_token":"synthetic-access","refresh_token":""}`, ""},
		{"wrong refresh type", `{"access_token":"synthetic-access","refresh_token":{}}`, ""},
		{"conflicting access aliases", `{"access_token":"first","accessToken":"second"}`, ""},
		{"conflicting credential layouts", `{"access_token":"first","tokens":{"access_token":"second"}}`, ""},
		{"malformed flat token with valid nested login", `{"access_token":false,"tokens":{"access_token":"synthetic-access"}}`, ""},
		{"malformed identity", `{"tokens":{"access_token":"synthetic-access","account_id":[]}}`, ""},
		{"wrong nested fields with valid flat token", `{"access_token":"synthetic-access","tokens":{"access_token":false}}`, ""},
		{"wrong API key type with OAuth", `{"OPENAI_API_KEY":false,"tokens":{"access_token":"synthetic-access"}}`, ""},
		{"bad expiry", `{"access_token":"synthetic-access","expires_at":"tomorrow"}`, ""},
		{"null expiry", `{"access_token":"synthetic-access","expires_at":null}`, ""},
		{"out of range expiry", `{"access_token":"synthetic-access","expires_at":1e30}`, ""},
		{"bad last refresh", `{"tokens":{"access_token":"synthetic-access"},"last_refresh":false}`, ""},
		{"bad auth mode", `{"auth_mode":true,"access_token":"synthetic-access"}`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("CODEX_HOME", "")
			source := filepath.Join(home, ".codex", "auth.json")
			if err := os.MkdirAll(filepath.Dir(source), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(source, []byte(tc.body), 0600); err != nil {
				t.Fatal(err)
			}
			before, err := os.Stat(source)
			if err != nil {
				t.Fatal(err)
			}
			p := New()
			detection, err := p.DetectExistingAuth()
			if err != nil {
				t.Fatal(err)
			}
			valid := tc.mode != ""
			if detection.Found != valid || (detection.Primary != nil) != valid {
				t.Errorf("detection found=%v primary=%v, want valid=%v", detection.Found, detection.Primary != nil, valid)
			}
			if len(detection.Locations) != 1 || detection.Locations[0].IsValid != valid {
				t.Fatalf("unexpected detection locations: %+v", detection.Locations)
			}
			prof := &profile.Profile{Name: "imported", Provider: "codex", AuthMode: "unchanged", BasePath: filepath.Join(t.TempDir(), "target")}
			copied, err := p.ImportAuth(context.Background(), source, prof)
			if !valid {
				if err == nil {
					t.Fatal("malformed credential imported successfully")
				}
				if _, err := os.Lstat(prof.BasePath); !os.IsNotExist(err) {
					t.Fatalf("invalid import created a profile directory: %v", err)
				}
				if prof.AuthMode != "unchanged" {
					t.Fatalf("invalid import changed auth mode: %s", prof.AuthMode)
				}
				return
			}
			if err != nil {
				t.Fatalf("ImportAuth: %v", err)
			}
			target := filepath.Join(prof.CodexHomePath(), "auth.json")
			if len(copied) != 1 || copied[0] != target {
				t.Fatalf("copied=%v, want %s", copied, target)
			}
			data, err := os.ReadFile(target)
			if err != nil || !bytes.Equal(data, []byte(tc.body)) {
				t.Fatalf("import did not preserve credential bytes: %v", err)
			}
			if prof.AuthMode != string(tc.mode) {
				t.Errorf("auth mode=%s, want %s", prof.AuthMode, tc.mode)
			}
			validation, err := p.ValidateToken(context.Background(), prof, true)
			if err != nil || !validation.Valid {
				t.Errorf("imported credential fails passive validation: %+v, %v", validation, err)
			}
			after, err := os.Stat(source)
			if err != nil || before.Mode() != after.Mode() || !before.ModTime().Equal(after.ModTime()) {
				t.Fatalf("native source metadata changed: %v", err)
			}
			data, err = os.ReadFile(source)
			if err != nil || !bytes.Equal(data, []byte(tc.body)) {
				t.Fatalf("native source changed: %v", err)
			}
		})
	}
}

func TestCodexImportUsesCanonicalPathAndPreservesTargetOnFailure(t *testing.T) {
	source := filepath.Join(t.TempDir(), "exported-credentials.json")
	const native = `{"tokens":{"access_token":"synthetic-access","refresh_token":"synthetic-refresh"}}`
	if err := os.WriteFile(source, []byte(native), 0644); err != nil {
		t.Fatal(err)
	}
	prof := &profile.Profile{Name: "work", Provider: "codex", BasePath: t.TempDir()}
	target := filepath.Join(prof.CodexHomePath(), "auth.json")
	if _, err := New().ImportAuth(context.Background(), source, prof); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != native {
		t.Fatalf("canonical credential missing: %v", err)
	}
	if info, err := os.Stat(target); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("imported credential permissions are not private: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(prof.CodexHomePath(), filepath.Base(source))); !os.IsNotExist(err) {
		t.Fatalf("source basename was published as a credential path: %v", err)
	}
	if err := os.WriteFile(source, []byte(`{"tokens":null}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := New().ImportAuth(context.Background(), source, prof); err == nil {
		t.Fatal("invalid replacement succeeded")
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != native {
		t.Fatalf("failed replacement changed working credentials: %v", err)
	}
}

func TestCodexPassiveValidationUsesAccessExpiry(t *testing.T) {
	jwt := func(exp time.Time) string {
		claims, err := json.Marshal(map[string]any{"exp": exp.Unix()})
		if err != nil {
			t.Fatal(err)
		}
		return "e30." + base64.RawURLEncoding.EncodeToString(claims) + ".synthetic"
	}
	now := time.Now()
	prof := &profile.Profile{Name: "work", Provider: "codex", BasePath: t.TempDir()}
	if err := os.MkdirAll(prof.CodexHomePath(), 0700); err != nil {
		t.Fatal(err)
	}
	writeJSON(t, filepath.Join(prof.CodexHomePath(), "auth.json"), map[string]any{"tokens": map[string]any{
		"access_token": jwt(now.Add(time.Hour)), "id_token": jwt(now.Add(-time.Hour)), "refresh_token": "synthetic-refresh",
	}})
	result, err := New().ValidateToken(context.Background(), prof, true)
	if err != nil || !result.Valid || result.ExpiresAt.Unix() != now.Add(time.Hour).Unix() {
		t.Fatalf("access token did not control passive expiry: %+v, %v", result, err)
	}
	for _, refreshable := range []bool{false, true} {
		tokens := map[string]any{"access_token": jwt(now.Add(-time.Hour))}
		if refreshable {
			tokens["refresh_token"] = "synthetic-refresh"
		}
		writeJSON(t, filepath.Join(prof.CodexHomePath(), "auth.json"), map[string]any{"tokens": tokens})
		result, err = New().ValidateToken(context.Background(), prof, true)
		if err != nil || result.Valid != refreshable {
			t.Fatalf("expired access token with renewable=%v: %+v, %v", refreshable, result, err)
		}
	}
}

func TestCodexImportRejectsUnusableSourcesBeforeWriting(t *testing.T) {
	for _, kind := range []string{"directory", "oversized", "canceled"} {
		t.Run(kind, func(t *testing.T) {
			source := filepath.Join(t.TempDir(), "source")
			if kind == "directory" {
				if err := os.Mkdir(source, 0700); err != nil {
					t.Fatal(err)
				}
			} else {
				f, err := os.Create(source)
				if err != nil {
					t.Fatal(err)
				}
				if kind == "oversized" {
					err = f.Truncate(16<<20 + 1)
				} else {
					_, err = f.WriteString(`{"OPENAI_API_KEY":"synthetic-key"}`)
				}
				closeErr := f.Close()
				if err != nil || closeErr != nil {
					t.Fatalf("create source: %v, %v", err, closeErr)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if kind == "canceled" {
				cancel()
			}
			prof := &profile.Profile{Name: "work", Provider: "codex", BasePath: filepath.Join(t.TempDir(), "target")}
			if _, err := New().ImportAuth(ctx, source, prof); err == nil {
				t.Fatal("unusable source imported successfully")
			}
			if _, err := os.Lstat(prof.BasePath); !os.IsNotExist(err) {
				t.Fatalf("invalid import modified target: %v", err)
			}
		})
	}
}

func writeJSON(t *testing.T, path string, data interface{}) {
	t.Helper()
	b, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
}

// TestEnsureFileCredentialStore covers the #46 regression: when the config has
// no top-level cli_auth_credentials_store but DOES contain table sections (e.g.
// [mcp_servers.*]), the enforced key must land as a TOP-LEVEL key, not nested
// under the last table. Appending at end-of-file (the old behavior) would make
// it mcp_servers.<last>.cli_auth_credentials_store, silently failing to enforce
// the file store.
func TestEnsureFileCredentialStorePreservesTOML(t *testing.T) {
	const setting = "cli_auth_credentials_store = \"file\"\n"
	for _, tc := range []struct {
		name, input, want string
	}{
		{
			name:  "literal root value",
			input: "cli_auth_credentials_store = 'keychain' # native store\nmodel = 'synthetic-model'\n",
			want:  "cli_auth_credentials_store = \"file\" # native store\nmodel = 'synthetic-model'\n",
		},
		{
			name:  "quoted root key and literal value",
			input: "  \"cli_auth_credentials_store\"\t=\t'keychain'\r\n[features]\r\nfast = true\r\n",
			want:  "  \"cli_auth_credentials_store\"\t=\t\"file\"\r\n[features]\r\nfast = true\r\n",
		},
		{
			name:  "literal root key",
			input: "'cli_auth_credentials_store' = \"keychain\"",
			want:  "'cli_auth_credentials_store' = \"file\"",
		},
		{
			name:  "escaped root key",
			input: "\"cli_auth_credentials_stor\\u0065\" = \"keychain\"\n",
			want:  "\"cli_auth_credentials_stor\\u0065\" = \"file\"\n",
		},
		{
			name:  "already literal file",
			input: "cli_auth_credentials_store = 'file' # keep spelling\n",
			want:  "cli_auth_credentials_store = 'file' # keep spelling\n",
		},
		{
			name:  "already escaped file",
			input: "cli_auth_credentials_store = \"fi\\u006ce\"\n",
			want:  "cli_auth_credentials_store = \"fi\\u006ce\"\n",
		},
		{
			name:  "nested file value does not select root",
			input: "[profiles.work]\ncli_auth_credentials_store = \"file\"\n",
			want:  setting + "[profiles.work]\ncli_auth_credentials_store = \"file\"\n",
		},
		{
			name:  "nested keychain is not rewritten",
			input: "cli_auth_credentials_store = 'keychain'\n[profiles.work]\ncli_auth_credentials_store = \"keychain\"\n",
			want:  "cli_auth_credentials_store = \"file\"\n[profiles.work]\ncli_auth_credentials_store = \"keychain\"\n",
		},
		{
			name:  "dotted unrelated key",
			input: "profiles.work.cli_auth_credentials_store = 'keychain'\n",
			want:  setting + "profiles.work.cli_auth_credentials_store = 'keychain'\n",
		},
		{
			name:  "multiline literal string decoy",
			input: "instructions = '''\n[not_a_table]\ncli_auth_credentials_store = \"keychain\"\n'''\n",
			want:  setting + "instructions = '''\n[not_a_table]\ncli_auth_credentials_store = \"keychain\"\n'''\n",
		},
		{
			name:  "multiline basic escaped delimiter decoy",
			input: "instructions = \"\"\"\n\\\"\"\"\ncli_auth_credentials_store = \"keychain\"\n\"\"\"\n",
			want:  setting + "instructions = \"\"\"\n\\\"\"\"\ncli_auth_credentials_store = \"keychain\"\n\"\"\"\n",
		},
		{
			name:  "multiline target string",
			input: "cli_auth_credentials_store = '''keychain''' # select file\n",
			want:  "cli_auth_credentials_store = \"file\" # select file\n",
		},
		{
			name:  "array and inline table decoys",
			input: "mcp = [\n  { cli_auth_credentials_store = 'keychain' }, # keep\n  { arguments = [']', '#', '='] },\n]\n",
			want:  setting + "mcp = [\n  { cli_auth_credentials_store = 'keychain' }, # keep\n  { arguments = [']', '#', '='] },\n]\n",
		},
		{
			name:  "quoted table path",
			input: "[mcp_servers.\"odd]#=name\"]\ncommand = 'synthetic-command'\n",
			want:  setting + "[mcp_servers.\"odd]#=name\"]\ncommand = 'synthetic-command'\n",
		},
		{
			name:  "array table is not root",
			input: "[[profiles]]\ncli_auth_credentials_store = 'keychain'\n",
			want:  setting + "[[profiles]]\ncli_auth_credentials_store = 'keychain'\n",
		},
		{
			name:  "leading comments retained",
			input: "# native config\n\n[features]\nfast = true\n",
			want:  "# native config\n\n" + setting + "[features]\nfast = true\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			path := filepath.Join(home, "config.toml")
			if err := os.WriteFile(path, []byte(tc.input), 0600); err != nil {
				t.Fatal(err)
			}
			if err := EnsureFileCredentialStore(home); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.want {
				t.Fatalf("configuration mismatch\ngot:  %q\nwant: %q", got, tc.want)
			}
			before, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := EnsureFileCredentialStore(home); err != nil {
				t.Fatalf("repeat enforcement: %v", err)
			}
			after, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
				t.Fatal("idempotent enforcement rewrote the native config")
			}
			got, err = os.ReadFile(path)
			if err != nil || string(got) != tc.want {
				t.Fatalf("repeat enforcement changed contents: %q, %v", got, err)
			}
		})
	}
}

func TestEnsureFileCredentialStoreRejectsAmbiguousSource(t *testing.T) {
	for _, input := range []string{
		"cli_auth_credentials_store = 'keychain'\ncli_auth_credentials_store = \"file\"\n",
		"cli_auth_credentials_store = 'keychain'\n\"cli_auth_credentials_stor\\u0065\" = 'file'\n",
		"cli_auth_credentials_store =\n",
		"cli_auth_credentials_store = true\n",
		"cli_auth_credentials_store = 'keychain' trailing\n",
		"cli_auth_credentials_store = \"keychain\n",
		"cli_auth_credentials_store = '''keychain\n",
		"cli_auth_credentials_store = \"bad\\q\"\n",
		"cli_auth_credentials_store = \"bad\\uD800\"\n",
		"cli_auth_credentials_store = \"\"\"key\\ chain\"\"\"\n",
		"cli_auth_credentials_store.nested = 'keychain'\n",
		"[cli_auth_credentials_store]\nmode = 'keychain'\n",
		"cli_auth_credentials_store = 'file'\n[broken\n",
		"cli_auth_credentials_store = 'file'\n[broken] trailing\n",
		"cli_auth_credentials_store = 'file'\nargs = ['unfinished'\n",
		"cli_auth_credentials_store = 'file'\nargs = [}\n",
		"cli_auth_credentials_store = 'file'\nmodel =\n",
		"cli_auth_credentials_store = 'file'\nnot an assignment\n",
	} {
		t.Run(input, func(t *testing.T) {
			home := t.TempDir()
			path := filepath.Join(home, "config.toml")
			if err := os.WriteFile(path, []byte(input), 0640); err != nil {
				t.Fatal(err)
			}
			before, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := EnsureFileCredentialStore(home); err == nil {
				t.Fatal("malformed or ambiguous configuration accepted")
			}
			got, err := os.ReadFile(path)
			if err != nil || string(got) != input {
				t.Fatalf("rejected configuration changed: %q, %v", got, err)
			}
			after, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) || before.Mode() != after.Mode() {
				t.Fatal("rejected configuration was replaced or its metadata changed")
			}
		})
	}
}

func TestEnsureFileCredentialStore(t *testing.T) {
	const settingLine = `cli_auth_credentials_store = "file"`

	// firstTableIdx returns the byte offset of the first TOML table header, or -1.
	firstTableIdx := func(s string) int {
		offset := 0
		for _, line := range strings.Split(s, "\n") {
			if t := strings.TrimSpace(line); strings.HasPrefix(t, "[") {
				return offset
			}
			offset += len(line) + 1
		}
		return -1
	}

	write := func(t *testing.T, home, cfg string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(home, "config.toml"), []byte(cfg), 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(t *testing.T, home string) string {
		t.Helper()
		got, err := os.ReadFile(filepath.Join(home, "config.toml"))
		if err != nil {
			t.Fatal(err)
		}
		return string(got)
	}

	t.Run("inserts top-level key before mcp_servers table", func(t *testing.T) {
		home := t.TempDir()
		write(t, home, "[mcp_servers.tavily]\ncommand = \"npx\"\nargs = [\"-y\", \"tavily-mcp\"]\n")
		if err := EnsureFileCredentialStore(home); err != nil {
			t.Fatalf("EnsureFileCredentialStore error: %v", err)
		}
		out := read(t, home)
		settingIdx := strings.Index(out, settingLine)
		if settingIdx < 0 {
			t.Fatalf("setting line not written; got:\n%s", out)
		}
		tableIdx := firstTableIdx(out)
		if tableIdx < 0 {
			t.Fatalf("mcp_servers table lost; got:\n%s", out)
		}
		// The setting must appear BEFORE the first table header (top-level scope).
		if settingIdx > tableIdx {
			t.Errorf("setting nested under a table (idx %d > first table idx %d); got:\n%s", settingIdx, tableIdx, out)
		}
		if !strings.Contains(out, "[mcp_servers.tavily]") || !strings.Contains(out, `command = "npx"`) {
			t.Errorf("MCP config not preserved; got:\n%s", out)
		}
	})

	t.Run("replaces existing keychain value in place", func(t *testing.T) {
		home := t.TempDir()
		write(t, home, "cli_auth_credentials_store = \"keychain\"\n[mcp_servers.x]\ncommand = \"y\"\n")
		if err := EnsureFileCredentialStore(home); err != nil {
			t.Fatalf("EnsureFileCredentialStore error: %v", err)
		}
		out := read(t, home)
		if strings.Contains(out, "keychain") {
			t.Errorf("keychain not replaced; got:\n%s", out)
		}
		if !strings.Contains(out, settingLine) {
			t.Errorf("file store not set; got:\n%s", out)
		}
	})

	t.Run("preserves leading comment block", func(t *testing.T) {
		home := t.TempDir()
		write(t, home, "# my codex config\n\n[mcp_servers.x]\ncommand = \"y\"\n")
		if err := EnsureFileCredentialStore(home); err != nil {
			t.Fatalf("EnsureFileCredentialStore error: %v", err)
		}
		out := read(t, home)
		if strings.Index(out, settingLine) > firstTableIdx(out) {
			t.Errorf("setting not top-level; got:\n%s", out)
		}
		if !strings.Contains(out, "# my codex config") {
			t.Errorf("leading comment lost; got:\n%s", out)
		}
	})
}

func TestNativeStoreSetupRoundTrip(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, "config.toml")
	const original = "# Personal settings\ncli_auth_credentials_store = 'keyring' # native\n[projects.work]\ntrust_level = 'trusted'\n"
	if err := os.WriteFile(path, []byte(original), 0640); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	preview, err := ConfigureNativeStore(home, false, "")
	if err != nil || preview.Action != "update" || preview.Applied || preview.BackupID != "" {
		t.Fatalf("preview = %+v, %v", preview, err)
	}
	if _, err := os.Stat(filepath.Join(home, configHistory)); !os.IsNotExist(err) {
		t.Fatalf("preview created history: %v", err)
	}
	apply, err := ConfigureNativeStore(home, true, "")
	if err != nil || !apply.Applied || apply.BackupID == "" {
		t.Fatalf("apply = %+v, %v", apply, err)
	}
	historyFile := filepath.Join(home, configHistory, apply.BackupID)
	info, err := os.Stat(historyFile)
	if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0600) {
		t.Fatalf("backup permissions: %v, %v", info, err)
	}
	want := strings.Replace(original, "'keyring'", `"file"`, 1)
	after, err := readStoreConfig(path)
	if err != nil || string(after.Data) != want || after.Mode != before.Mode().Perm() {
		t.Fatalf("applied settings or mode changed unexpectedly: %v", err)
	}
	again, err := ConfigureNativeStore(home, true, "")
	if err != nil || again.Action != "unchanged" || again.Applied || again.BackupID != "" {
		t.Fatalf("second apply = %+v, %v", again, err)
	}
	changed := append(append([]byte{}, after.Data...), []byte("# later user edit\n")...)
	if err := os.WriteFile(path, changed, 0600); err != nil {
		t.Fatal(err)
	}
	for _, applyRollback := range []bool{false, true} {
		if _, err := ConfigureNativeStore(home, applyRollback, apply.BackupID); err == nil {
			t.Fatal("rollback accepted changed configuration")
		}
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, changed) {
		t.Fatal("refused rollback changed the config")
	}
	if err := os.WriteFile(path, after.Data, 0600); err != nil {
		t.Fatal(err)
	}
	for _, applyRollback := range []bool{false, true} {
		undo, err := ConfigureNativeStore(home, applyRollback, apply.BackupID)
		if err != nil || undo.Action != "restore" || undo.Applied != applyRollback {
			t.Fatalf("rollback = %+v, %v", undo, err)
		}
	}
	restored, err := readStoreConfig(path)
	if err != nil || string(restored.Data) != original || restored.Mode != before.Mode().Perm() {
		t.Fatalf("original config not restored: %v", err)
	}
	undo, err := ConfigureNativeStore(home, true, apply.BackupID)
	if err != nil || undo.Action != "unchanged" || undo.Applied {
		t.Fatalf("repeated rollback = %+v, %v", undo, err)
	}
}

func TestNativeStoreSetupMissingAndUnsafeFiles(t *testing.T) {
	home := filepath.Join(t.TempDir(), "new-home")
	result, err := ConfigureNativeStore(home, false, "")
	if err != nil || result.Action != "create" {
		t.Fatalf("preview = %+v, %v", result, err)
	}
	if _, err := os.Stat(home); !os.IsNotExist(err) {
		t.Fatalf("preview created home: %v", err)
	}
	result, err = ConfigureNativeStore(home, true, "")
	if err != nil || !result.Applied {
		t.Fatalf("create = %+v, %v", result, err)
	}
	undo, err := ConfigureNativeStore(home, true, result.BackupID)
	if err != nil || undo.Action != "remove" || !undo.Applied {
		t.Fatalf("remove = %+v, %v", undo, err)
	}
	if _, err := os.Stat(result.Path); !os.IsNotExist(err) {
		t.Fatalf("created config still exists: %v", err)
	}
	if _, err := ConfigureNativeStore(home, true, "../"+result.BackupID); err == nil {
		t.Fatal("accepted backup ID outside this home")
	}
	if err := os.WriteFile(result.Path, []byte("cli_auth_credentials_store = ["), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ConfigureNativeStore(home, true, ""); err == nil {
		t.Fatal("accepted malformed TOML")
	}
	if runtime.GOOS != "windows" {
		other := t.TempDir()
		if err := os.Symlink(result.Path, filepath.Join(other, "config.toml")); err != nil {
			t.Fatal(err)
		}
		if _, err := ConfigureNativeStore(other, true, ""); err == nil {
			t.Fatal("followed linked config")
		}
	}
}

func TestConcurrentNativeStoreSetupRetainsOneOriginal(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, "config.toml")
	const original = "cli_auth_credentials_store='auto'\n"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		result StoreSetupResult
		err    error
	}
	wake := make(chan struct{})
	done := make(chan outcome, 8)
	for i := 0; i < cap(done); i++ {
		go func() {
			<-wake
			result, err := ConfigureNativeStore(home, true, "")
			done <- outcome{result, err}
		}()
	}
	close(wake)
	changes := 0
	for i := 0; i < cap(done); i++ {
		got := <-done
		if got.err != nil {
			t.Fatalf("concurrent apply: %v", got.err)
		}
		if got.result.Applied {
			changes++
		}
	}
	backups, err := filepath.Glob(filepath.Join(home, configHistory, "change-*.json"))
	if err != nil || len(backups) != 1 || changes != 1 {
		t.Fatalf("backups = %v, changes = %d, err = %v", backups, changes, err)
	}
	if _, err := ConfigureNativeStore(home, true, filepath.Base(backups[0])); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != original {
		t.Fatalf("rollback after concurrent setup = %q, %v", got, err)
	}
}
