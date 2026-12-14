package usage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/vaulttransfer"
)

func isolatedQuotaFixture(t *testing.T, root, tool, mode string, files map[string]string) (*profile.Store, string) {
	t.Helper()
	store := profile.NewStore(filepath.Join(root, "profiles"))
	dir := store.ProfilePath(tool, "work")
	registration, err := json.Marshal(map[string]string{
		"name": "work", "provider": tool, "auth_mode": mode, "base_path": dir,
	})
	if err != nil {
		t.Fatal(err)
	}
	writeSavedQuotaFixture(t, filepath.Join(dir, "profile.json"), string(registration))
	for name, data := range files {
		writeSavedQuotaFixture(t, filepath.Join(dir, filepath.FromSlash(name)), data)
	}
	return store, dir
}

func isolatedCursorQuotaPath() string {
	switch runtime.GOOS {
	case "darwin":
		return "home/.cursor/auth.json"
	case "windows":
		return "home/AppData/Roaming/Cursor/auth.json"
	default:
		return "home/.config/cursor/auth.json"
	}
}

func TestIsolatedQuotaMeasuresRegisteredAccountWithoutSnapshot(t *testing.T) {
	for _, tool := range []string{"claude", "codex", "cursor"} {
		t.Run(tool, func(t *testing.T) {
			root := t.TempDir()
			path := "codex_home/auth.json"
			auth := `{"tokens":{"access_token":"synthetic-isolated","refresh_token":"synthetic-private-refresh","account_id":"isolated-workspace"}}`
			if tool == "claude" {
				path = "xdg_config/claude-code/.credentials.json"
				auth = `{"claudeAiOauth":{"accessToken":"synthetic-isolated","refreshToken":"synthetic-private-refresh","expiresAt":4070908800000}}`
			} else if tool == "cursor" {
				path = isolatedCursorQuotaPath()
				auth = `{"accessToken":"synthetic-isolated","refreshToken":"synthetic-private-session-alias"}`
			}
			store, _ := isolatedQuotaFixture(t, root, tool, "oauth", map[string]string{path: auth})
			// Same names are deliberately different accounts in all three stores.
			writeSavedQuotaFixture(t, filepath.Join(root, "vault", tool, "work", "auth.json"), `{"access_token":"synthetic-vault-decoy"}`)
			writeSavedQuotaFixture(t, filepath.Join(root, "native", "auth.json"), `{"access_token":"synthetic-host-decoy"}`)
			t.Setenv("CODEX_HOME", filepath.Join(root, "native"))
			t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(root, "native"))
			t.Setenv("CURSOR_API_KEY", "synthetic-host-key")
			t.Setenv("OPENAI_BASE_URL", "https://must-not-receive.example.test/")
			before, err := vaulttransfer.Capture(root)
			if err != nil {
				t.Fatal(err)
			}
			source, err := CaptureIsolatedQuotaCredential(t.Context(), store, tool, "work")
			if err != nil {
				t.Fatal(err)
			}
			oldTransport := http.DefaultTransport
			t.Cleanup(func() { http.DefaultTransport = oldTransport })
			requests := 0
			http.DefaultTransport = savedQuotaTransport(func(req *http.Request) (*http.Response, error) {
				requests++
				wantHost := "api.anthropic.com"
				body := `{"five_hour":{"utilization":37,"resets_at":"2099-01-01T00:00:00Z"}}`
				if tool == "codex" {
					wantHost = "chatgpt.com"
					body = `{"rate_limit":{"primary_window":{"used_percent":37,"reset_at":4070908800,"limit_window_seconds":18000}}}`
					if req.Header.Get("ChatGPT-Account-Id") != "isolated-workspace" {
						t.Error("isolated Codex quota lost its selected workspace")
					}
				} else if tool == "cursor" {
					wantHost = "api2.cursor.sh"
					body = `{}`
					if req.URL.Path == cursorPeriodUsagePath {
						body = `{"planUsage":{"limit":100,"includedSpend":37,"apiPercentUsed":37}}`
					}
				}
				if req.URL.Scheme != "https" || req.URL.Host != wantHost || req.Header.Get("Authorization") != "Bearer synthetic-isolated" {
					t.Error("quota selected the wrong credential namespace or endpoint")
				}
				return liveQuotaResponse(req, body), nil
			})
			info, err := source.Fetch(t.Context())
			wantRequests := 1
			if tool == "cursor" {
				wantRequests = 3
			}
			if err != nil || info == nil || !info.NumericQuotaKnown() || info.PrimaryWindow.UsedPercent != 37 || requests != wantRequests {
				t.Fatalf("isolated measurement failed: %+v, %v, requests=%d", info, err, requests)
			}
			if info.CredentialIdentity != nil {
				t.Fatal("isolated quota supplied authority for a vault account")
			}
			if before.Check() != nil {
				t.Fatal("read-only isolated quota changed a registration, credential or other account")
			}
			encoded, err := json.Marshal(info)
			if err != nil || strings.Contains(string(encoded), "synthetic-") || strings.Contains(fmt.Sprintf("%v %#v", source, source), "synthetic-") {
				t.Fatal("isolated quota exposed credentials in output or diagnostics")
			}
		})
	}
}

func TestIsolatedQuotaRefusesUnselectedAuthentication(t *testing.T) {
	for _, tc := range []struct {
		name, tool, mode string
		files            map[string]string
		want             error
	}{
		{"Claude stored API key", "claude", "api-key", map[string]string{
			"xdg_config/claude-code/settings.json": `{"apiKey":"synthetic-key"}`,
		}, ErrIsolatedQuotaUnsupported},
		{"Claude helper overrides OAuth", "claude", "oauth", map[string]string{
			"xdg_config/claude-code/.credentials.json": `{"claudeAiOauth":{"accessToken":"synthetic-access","refreshToken":"synthetic-refresh"}}`,
			"xdg_config/claude-code/settings.json":     `{"apiKeyHelper":"must-not-run"}`,
		}, ErrIsolatedQuotaUnavailable},
		{"Codex key overrides OAuth cache", "codex", "api-key", map[string]string{
			"codex_home/auth.json": `{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-key","tokens":{"access_token":"synthetic-ignored"}}`,
		}, ErrIsolatedQuotaUnsupported},
		{"Codex keychain", "codex", "oauth", map[string]string{
			"codex_home/auth.json":   `{"tokens":{"access_token":"synthetic-access","refresh_token":"synthetic-refresh"}}`,
			"codex_home/config.toml": "cli_auth_credentials_store = \"keyring\"\n",
		}, ErrIsolatedQuotaUnsupported},
		{"Codex different endpoint", "codex", "oauth", map[string]string{
			"codex_home/auth.json":   `{"tokens":{"access_token":"synthetic-access","refresh_token":"synthetic-refresh"}}`,
			"codex_home/config.toml": "chatgpt_base_url = \"https://must-not-receive.example.test/\"\n",
		}, ErrIsolatedQuotaUnsupported},
		{"Cursor stored key", "cursor", "api-key", map[string]string{
			isolatedCursorQuotaPath(): `{"apiKey":"synthetic-key","accessToken":"synthetic-ignored"}`,
		}, ErrIsolatedQuotaUnsupported},
		{"AGY shared Google cache", "agy", "oauth", map[string]string{
			"home/.gemini/oauth_creds.json": `{"access_token":"synthetic-google","refresh_token":"synthetic-refresh"}`,
		}, ErrIsolatedQuotaUnavailable},
		{"Grok multiple accounts", "grok", "oauth", map[string]string{
			"home/.grok/auth.json": `{"one":{"key":"synthetic-one","refresh_token":"synthetic-refresh"},"two":{"key":"synthetic-two","refresh_token":"synthetic-refresh"}}`,
		}, ErrIsolatedQuotaUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			store, _ := isolatedQuotaFixture(t, root, tc.tool, tc.mode, tc.files)
			before, err := vaulttransfer.Capture(root)
			if err != nil {
				t.Fatal(err)
			}
			source, err := CaptureIsolatedQuotaCredential(t.Context(), store, tc.tool, "work")
			if source != nil || !errors.Is(err, tc.want) || before.Check() != nil || strings.Contains(err.Error(), "synthetic-") {
				t.Fatalf("unsupported source admitted, changed or disclosed: %v, want %v", err, tc.want)
			}
		})
	}
}

func TestIsolatedQuotaDiscardsChangedSourceAtResponse(t *testing.T) {
	const auth = `{"tokens":{"access_token":"synthetic-original","refresh_token":"synthetic-refresh"}}`
	for _, change := range []string{"credential", "registration", "session", "policy", "store"} {
		t.Run(change, func(t *testing.T) {
			root := t.TempDir()
			store, dir := isolatedQuotaFixture(t, root, "codex", "oauth", map[string]string{"codex_home/auth.json": auth})
			source, err := CaptureIsolatedQuotaCredential(t.Context(), store, "codex", "work")
			if err != nil {
				t.Fatal(err)
			}
			oldTransport := http.DefaultTransport
			t.Cleanup(func() { http.DefaultTransport = oldTransport })
			http.DefaultTransport = savedQuotaTransport(func(req *http.Request) (*http.Response, error) {
				if req.Header.Get("Authorization") != "Bearer synthetic-original" {
					t.Error("request lost its captured credential")
				}
				switch change {
				case "credential":
					path := filepath.Join(dir, "codex_home", "auth.json")
					info, err := os.Stat(path)
					if err != nil {
						t.Fatal(err)
					}
					// Same-length rewrite with a preserved mtime must still fail.
					writeSavedQuotaFixture(t, path, strings.Replace(auth, "original", "replaced", 1))
					if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
						t.Fatal(err)
					}
				case "registration":
					writeSavedQuotaFixture(t, filepath.Join(dir, "profile.json"), `{"name":"work","provider":"codex","auth_mode":"api-key"}`)
				case "session":
					writeSavedQuotaFixture(t, filepath.Join(dir, ".lock"), "synthetic-active-session")
				case "policy":
					writeSavedQuotaFixture(t, filepath.Join(dir, "codex_home", "config.toml"), "cli_auth_credentials_store = \"keyring\"\n")
				case "store":
					if err := os.Rename(store.BasePath(), store.BasePath()+"-previous"); err != nil {
						t.Fatal(err)
					}
					isolatedQuotaFixture(t, root, "codex", "oauth", map[string]string{"codex_home/auth.json": auth})
				}
				return liveQuotaResponse(req, `{"rate_limit":{"primary_window":{"used_percent":0,"reset_at":4070908800,"limit_window_seconds":18000}}}`), nil
			})
			info, err := source.Fetch(t.Context())
			if info != nil || !errors.Is(err, ErrIsolatedQuotaChanged) {
				t.Fatalf("changed isolated source produced quota: %+v, %v", info, err)
			}
			if change == "session" {
				lock, err := os.ReadFile(filepath.Join(dir, ".lock"))
				if err != nil || string(lock) != "synthetic-active-session" {
					t.Fatal("quota reader cleared or changed the new session lock")
				}
			}
		})
	}
}

func TestIsolatedQuotaRefusesLocksExpiryAndCanceledRequests(t *testing.T) {
	root := t.TempDir()
	auth := `{"tokens":{"access_token":"synthetic-access","refresh_token":"synthetic-refresh"}}`
	store, dir := isolatedQuotaFixture(t, root, "codex", "oauth", map[string]string{"codex_home/auth.json": auth})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if source, err := CaptureIsolatedQuotaCredential(ctx, store, "codex", "work"); source != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled capture continued: %v", err)
	}
	source, err := CaptureIsolatedQuotaCredential(t.Context(), store, "codex", "work")
	if err != nil {
		t.Fatal(err)
	}
	oldTransport := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = oldTransport })
	http.DefaultTransport = savedQuotaTransport(func(*http.Request) (*http.Response, error) {
		t.Error("ineligible request reached provider")
		return nil, errors.New("unexpected request")
	})
	if info, err := source.Fetch(ctx); info != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled fetch continued: %v", err)
	}
	writeSavedQuotaFixture(t, filepath.Join(dir, ".lock"), "synthetic-stale-looking-lock")
	if locked, err := CaptureIsolatedQuotaCredential(t.Context(), store, "codex", "work"); locked != nil || !errors.Is(err, ErrIsolatedQuotaLocked) {
		t.Fatalf("locked account admitted: %v", err)
	}
	if info, err := source.Fetch(t.Context()); info != nil || !errors.Is(err, ErrIsolatedQuotaChanged) {
		t.Fatalf("new session did not invalidate capture: %v", err)
	}
	expiredStore, _ := isolatedQuotaFixture(t, t.TempDir(), "codex", "oauth", map[string]string{
		"codex_home/auth.json": `{"tokens":{"access_token":"synthetic-expired","refresh_token":"synthetic-refresh","expires_at":"2000-01-01T00:00:00Z"}}`,
	})
	if source, err := CaptureIsolatedQuotaCredential(t.Context(), expiredStore, "codex", "work"); source != nil || !errors.Is(err, ErrIsolatedQuotaExpired) {
		t.Fatalf("expired access admitted despite a read-only probe: %v", err)
	}
}

func TestIsolatedQuotaNativeProbesUseOnlyCapturedAccess(t *testing.T) {
	for _, tool := range []string{"grok", "agy"} {
		t.Run(tool, func(t *testing.T) {
			root := t.TempDir()
			path, auth := "home/.grok/auth.json", grokBillingFreshFixture
			var bin, staged string
			if tool == "grok" {
				fetcher, _ := grokBillingProcessFixture(t, `{"protocolVersion":1,"authMethods":[{"id":"cached_token"}]}`)
				bin, staged = fetcher.Bin, os.Getenv("CAAM_TEST_BILLING_CAPTURE")
			} else {
				path = "home/.gemini/antigravity-cli/antigravity-oauth-token"
				auth = `{"token":{"access_token":"SYNTHETIC-ACCESS","refresh_token":"SYNTHETIC-REFRESH","expiry":"2099-01-01T00:00:00Z"}}`
				staged = filepath.Join(t.TempDir(), "staged-auth")
				bin, _ = fakeAgyQuotaCLI(t, "1.5.22", "cat \"$GEMINI_HOME/antigravity-cli/antigravity-oauth-token\" > "+agyShellQuote(staged)+"\nprintf '%s' "+agyShellQuote(agyQuotaFixture(time.Now())))
			}
			t.Setenv("PATH", filepath.Dir(bin)+string(os.PathListSeparator)+os.Getenv("PATH"))
			store, _ := isolatedQuotaFixture(t, root, tool, "oauth", map[string]string{path: auth})
			before, err := vaulttransfer.Capture(root)
			if err != nil {
				t.Fatal(err)
			}
			source, err := CaptureIsolatedQuotaCredential(t.Context(), store, tool, "work")
			if err != nil {
				t.Fatal(err)
			}
			info, err := source.Fetch(t.Context())
			if err != nil || info == nil || !info.NumericQuotaKnown() {
				t.Fatalf("isolated native quota unavailable: %+v, %v", info, err)
			}
			access, err := os.ReadFile(staged)
			if err != nil || !strings.Contains(string(access), "SYNTHETIC-ACCESS") || strings.Contains(string(access), "REFRESH") {
				t.Fatal("native quota process did not receive only the selected access credential")
			}
			if before.Check() != nil {
				t.Fatal("native quota process changed its registered source")
			}
		})
	}
}

func TestIsolatedQuotaDoesNotFollowRedirects(t *testing.T) {
	store, _ := isolatedQuotaFixture(t, t.TempDir(), "codex", "oauth", map[string]string{
		"codex_home/auth.json": `{"tokens":{"access_token":"synthetic-access","refresh_token":"synthetic-refresh"}}`,
	})
	source, err := CaptureIsolatedQuotaCredential(t.Context(), store, "codex", "work")
	if err != nil {
		t.Fatal(err)
	}
	oldTransport := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = oldTransport })
	requests := 0
	http.DefaultTransport = savedQuotaTransport(func(req *http.Request) (*http.Response, error) {
		requests++
		return &http.Response{StatusCode: http.StatusTemporaryRedirect, Header: http.Header{"Location": []string{"https://other.example.test/"}}, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
	})
	info, err := source.Fetch(t.Context())
	if err == nil || requests != 1 || info.NumericQuotaKnown() {
		t.Fatalf("redirect followed or reported as quota: %d requests, %v", requests, err)
	}
}
