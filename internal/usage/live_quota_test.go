package usage

import (
	"context"
	"encoding/base64"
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

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/vaulttransfer"
)

func liveQuotaFixture(t *testing.T, provider, saved, live string) (*authfile.Vault, authfile.AuthFileSet, string) {
	t.Helper()
	root := t.TempDir()
	vault := authfile.NewVault(filepath.Join(root, "vault"))
	getenv := func(string) string { return "" }
	files := authfile.ResolveCodexAuthFiles(filepath.Join(root, "native"), getenv)
	file := "auth.json"
	if provider == "claude" {
		files = authfile.ResolveClaudeAuthFiles(filepath.Join(root, "native"), getenv)
		file = ".credentials.json"
	} else if provider == "agy" {
		file = agyCredentialName
		files = authfile.AuthFileSet{Tool: "agy", Files: []authfile.AuthFileSpec{{Tool: "agy", Path: filepath.Join(root, "native", file), Required: true}}}
	}
	writeSavedQuotaFixture(t, vault.BackupPath(provider, "work", file), saved)
	writeSavedQuotaFixture(t, files.Files[0].Path, live)
	return vault, files, root
}

func TestLiveAgyQuotaResolvesRelativeNativeHome(t *testing.T) {
	if !agySupportedOS(runtime.GOOS) {
		t.Skip("native quota supports Linux and macOS file-backed credentials")
	}
	const saved = `{"token":{"access_token":"synthetic-saved","refresh_token":"synthetic-renewal","expiry":"2000-01-01T00:00:00Z"}}`
	const live = `{"token":{"access_token":"synthetic-native","refresh_token":"synthetic-renewal","expiry":"2099-01-01T00:00:00Z"}}`
	vault, _, root := liveQuotaFixture(t, "agy", saved, live)
	t.Chdir(root)
	t.Setenv("GEMINI_HOME", "relative-native")
	files := authfile.AntigravityAuthFiles()
	writeSavedQuotaFixture(t, files.Files[0].Path, live)
	workingDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	source, err := CaptureLiveQuotaCredential(t.Context(), vault, files, "work")
	if err != nil {
		t.Fatalf("relative GEMINI_HOME cannot select the matching native grant: %v", err)
	}
	want := filepath.Join(workingDir, "relative-native", "antigravity-cli", agyCredentialName)
	if source.Path() != want || source.Check() != nil {
		t.Fatalf("relative native source was not pinned to its absolute path: %q, want %q", source.Path(), want)
	}
	writeSavedQuotaFixture(t, want, strings.Replace(live, "synthetic-native", "synthetic-renewed-again", 1))
	if err := source.Check(); !errors.Is(err, ErrLiveQuotaChanged) {
		t.Fatalf("normalized native path lost its generation guard: %v", err)
	}
}

func TestLiveAgyQuotaMeasuresRenewedNativeGrantWithoutWriting(t *testing.T) {
	const saved = `{"token":{"access_token":"synthetic-saved","refresh_token":"synthetic-renewal","expiry":"2000-01-01T00:00:00Z"},"id_token_email":"seat@example.invalid"}`
	const live = `{"token":{"access_token":"synthetic-native","refresh_token":"synthetic-renewal","expiry":"2099-01-01T00:00:00Z"},"id_token_email":"seat@example.invalid"}`
	vault, files, root := liveQuotaFixture(t, "agy", saved, live)
	before, err := vaulttransfer.Capture(root)
	if err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(t.TempDir(), "staged.json")
	action := "cat \"$GEMINI_HOME/antigravity-cli/antigravity-oauth-token\" > " + agyShellQuote(staged) + "\n" +
		"printf '%s' " + agyShellQuote(agyQuotaFixture(time.Now()))
	bin, calls := fakeAgyQuotaCLI(t, "1.5.22", action)
	t.Setenv("PATH", filepath.Dir(bin)+string(os.PathListSeparator)+os.Getenv("PATH"))
	source, err := CaptureLiveQuotaCredential(t.Context(), vault, files, "work")
	if err != nil {
		t.Fatal(err)
	}
	if source.Path() != files.Files[0].Path || source.ExpiresAt().Year() != 2099 {
		t.Fatal("live quota describes saved access instead of the native generation")
	}
	rows := NewMultiProfileFetcher().FetchAllProfiles(t.Context(), "agy", map[string]ProfileCredential{"work": {LiveQuota: source}})
	if len(rows) != 1 || rows[0].Usage == nil || !rows[0].Usage.NumericQuotaKnown() || len(rows[0].Usage.ScopedWindows) != 4 || rows[0].AccessToken != "" {
		t.Fatalf("renewed Antigravity quota unavailable or raw access entered profile row: %+v", rows)
	}
	current, err := authfile.CaptureLiveIdentity(files)
	if err != nil || rows[0].Usage.CredentialIdentity == nil || !rows[0].Usage.CredentialIdentity.SameCredential(current) {
		t.Fatal("quota was not attributed to the captured native generation")
	}
	data, err := os.ReadFile(staged)
	if err != nil || !strings.Contains(string(data), "synthetic-native") || strings.Contains(string(data), "synthetic-saved") || strings.Contains(string(data), "renewal") {
		t.Fatal("private native process did not receive only the selected access grant")
	}
	invocations, err := os.ReadFile(calls)
	if err != nil || string(invocations) != "--version\nusage --output-format json\n" || before.Check() != nil {
		t.Fatal("quota read made unexpected native calls or changed a source")
	}
	for _, rendered := range []string{fmt.Sprint(source), fmt.Sprintf("%#v", source)} {
		if strings.Contains(rendered, "synthetic-") || strings.Contains(rendered, root) {
			t.Fatal("credential diagnostics exposed native access or paths")
		}
	}
}

func TestLiveAgyQuotaRejectsUnprovenExpiredAndAmbiguousSources(t *testing.T) {
	if !agySupportedOS(runtime.GOOS) {
		t.Skip("native quota supports Linux and macOS file-backed credentials")
	}
	const saved = `{"token":{"access_token":"synthetic-saved","refresh_token":"synthetic-renewal","expiry":"2000-01-01T00:00:00Z"},"id_token_email":"seat@example.invalid"}`
	const live = `{"token":{"access_token":"synthetic-native","refresh_token":"synthetic-renewal","expiry":"2099-01-01T00:00:00Z"},"id_token_email":"seat@example.invalid"}`
	for _, tc := range []struct {
		name, data string
		want       error
	}{
		{"different grant with same email", strings.Replace(live, "synthetic-renewal", "different-renewal", 1), ErrLiveQuotaMismatch},
		{"conflicting email", strings.Replace(live, "seat@example.invalid", "other@example.invalid", 1), ErrLiveQuotaMismatch},
		{"different client", strings.Replace(live, `"token":{`, `"token":{"client_id":"another-client",`, 1), ErrLiveQuotaMismatch},
		{"ambiguous access", strings.Replace(live, `"access_token":"synthetic-native"`, `"access_token":"synthetic-native","accessToken":"other-access"`, 1), ErrLiveQuotaUnsupported},
		{"expired access", strings.Replace(live, "2099-01-01", "2000-01-01", 1), ErrLiveQuotaExpired},
		{"expiring access", strings.Replace(live, "2099-01-01T00:00:00Z", time.Now().Add(30*time.Second).UTC().Format(time.RFC3339), 1), ErrLiveQuotaExpired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vault, files, root := liveQuotaFixture(t, "agy", saved, tc.data)
			before, err := vaulttransfer.Capture(root)
			if err != nil {
				t.Fatal(err)
			}
			source, err := CaptureLiveQuotaCredential(t.Context(), vault, files, "work")
			if source != nil || !errors.Is(err, tc.want) || strings.Contains(err.Error(), "synthetic-") || before.Check() != nil {
				t.Fatalf("invalid live selection result=%v err=%v, want %v without mutation", source, err, tc.want)
			}
		})
	}
}

func TestLiveAgyQuotaGuardsVersionProbeAndCancellation(t *testing.T) {
	const saved = `{"token":{"access_token":"synthetic-saved","refresh_token":"synthetic-renewal","expiry":"2000-01-01T00:00:00Z"}}`
	const live = `{"token":{"access_token":"synthetic-native","refresh_token":"synthetic-renewal","expiry":"2099-01-01T00:00:00Z"}}`
	for _, change := range []string{"native before probe", "saved before probe", "native during probe", "saved during probe", "canceled"} {
		t.Run(change, func(t *testing.T) {
			vault, files, _ := liveQuotaFixture(t, "agy", saved, live)
			changedPath := files.Files[0].Path
			want := ErrLiveQuotaChanged
			if strings.HasPrefix(change, "saved") {
				changedPath = vault.BackupPath("agy", "work", agyCredentialName)
				want = ErrSavedQuotaChanged
			}
			mutation := "printf '%s' '{}' > " + agyShellQuote(changedPath) + "\n"
			action := "printf '%s' " + agyShellQuote(agyQuotaFixture(time.Now()))
			if strings.HasSuffix(change, "during probe") {
				action = mutation + action
			}
			bin, calls := fakeAgyQuotaCLI(t, "1.5.22", action)
			if strings.HasSuffix(change, "before probe") {
				data, err := os.ReadFile(bin)
				if err != nil {
					t.Fatal(err)
				}
				script := strings.Replace(string(data), "if [ \"$1\" = --version ]; then\n", "if [ \"$1\" = --version ]; then\n"+mutation, 1)
				if err := os.WriteFile(bin, []byte(script), 0700); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("PATH", filepath.Dir(bin)+string(os.PathListSeparator)+os.Getenv("PATH"))
			source, err := CaptureLiveQuotaCredential(t.Context(), vault, files, "work")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if change == "canceled" {
				cancel()
				want = context.Canceled
			}
			info, err := source.Fetch(ctx)
			if info != nil || !errors.Is(err, want) {
				t.Fatalf("changed/canceled source retained quota: %+v, %v; want %v", info, err, want)
			}
			invocations, readErr := os.ReadFile(calls)
			switch {
			case change == "canceled":
				if !os.IsNotExist(readErr) {
					t.Fatal("canceled read launched a native process")
				}
			case strings.HasSuffix(change, "before probe"):
				if readErr != nil || string(invocations) != "--version\n" {
					t.Fatal("source changed during version discovery but access was still staged")
				}
			default:
				if readErr != nil || string(invocations) != "--version\nusage --output-format json\n" {
					t.Fatal("unexpected probe calls")
				}
			}
		})
	}
}

func writeLiveQuotaClaudeProof(t *testing.T, path, auth, account, organization string) {
	t.Helper()
	fingerprint, err := identity.ClaudeCredentialFingerprint([]byte(auth))
	if err != nil {
		t.Fatal(err)
	}
	proof := identity.ClaudeIdentityBinding{
		Identity:              identity.Identity{Provider: "claude", AccountID: account, OrganizationID: organization, Verified: true},
		CredentialFingerprint: fingerprint,
		VerifiedAt:            time.Now().UTC(),
	}
	data, err := json.Marshal(map[string]any{"claude_identity": proof})
	if err != nil {
		t.Fatal(err)
	}
	writeSavedQuotaFixture(t, path, string(data))
}

func liveQuotaResponse(req *http.Request, body string) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: req}
}

func TestLiveQuotaMeasuresRenewedNativeGrantWithoutWriting(t *testing.T) {
	for _, provider := range []string{"claude", "codex"} {
		t.Run(provider, func(t *testing.T) {
			saved := `{"tokens":{"access_token":"synthetic-saved","refresh_token":"synthetic-refresh","account_id":"workspace"}}`
			live := `{"tokens":{"access_token":"synthetic-live","refresh_token":"synthetic-refresh","account_id":"workspace","expires_at":"2099-01-01T00:00:00Z"}}`
			if provider == "claude" {
				saved = `{"claudeAiOauth":{"accessToken":"synthetic-saved","refreshToken":"synthetic-old-refresh"}}`
				live = `{"claudeAiOauth":{"accessToken":"synthetic-live","refreshToken":"synthetic-new-refresh","expiresAt":4070908800000}}`
			}
			vault, files, root := liveQuotaFixture(t, provider, saved, live)
			if provider == "claude" {
				writeLiveQuotaClaudeProof(t, vault.BackupPath(provider, "work", "meta.json"), saved, "account", "organization")
			}
			before, err := vaulttransfer.Capture(root)
			if err != nil {
				t.Fatal(err)
			}
			oldTransport := http.DefaultTransport
			t.Cleanup(func() { http.DefaultTransport = oldTransport })
			var requests []string
			http.DefaultTransport = savedQuotaTransport(func(req *http.Request) (*http.Response, error) {
				requests = append(requests, req.URL.Path)
				if req.Method != http.MethodGet || req.Header.Get("Authorization") != "Bearer synthetic-live" || req.URL.Scheme != "https" {
					t.Error("live quota presented the wrong grant or made a mutating request")
				}
				if provider == "codex" {
					if req.URL.Host != "chatgpt.com" || req.URL.Path != "/backend-api/wham/usage" || req.Header.Get("ChatGPT-Account-Id") != "workspace" {
						t.Error("Codex quota lost its fixed endpoint or selected workspace")
					}
					return liveQuotaResponse(req, `{"rate_limit":{"primary_window":{"used_percent":25,"reset_at":4070908800,"limit_window_seconds":18000}}}`), nil
				}
				if req.URL.Host != "api.anthropic.com" {
					t.Error("Claude quota or identity used an untrusted endpoint")
				}
				if req.URL.Path == "/api/oauth/profile" {
					if deadline, ok := req.Context().Deadline(); !ok || time.Until(deadline) > 5*time.Second {
						t.Error("Claude identity read has no bounded deadline")
					}
					return liveQuotaResponse(req, `{"account":{"uuid":"account"},"organization":{"uuid":"organization"}}`), nil
				}
				if req.URL.Path != "/api/oauth/usage" {
					t.Error("unexpected Claude endpoint")
				}
				return liveQuotaResponse(req, `{"five_hour":{"utilization":25,"resets_at":"2099-01-01T00:00:00Z"}}`), nil
			})
			source, err := CaptureLiveQuotaCredential(context.Background(), vault, files, "work")
			if err != nil {
				t.Fatal(err)
			}
			rows := NewMultiProfileFetcher().FetchAllProfiles(context.Background(), provider, map[string]ProfileCredential{"work": {LiveQuota: source}})
			if len(rows) != 1 || rows[0].Usage == nil || !rows[0].Usage.NumericQuotaKnown() || rows[0].Usage.PrimaryWindow.UsedPercent != 25 || rows[0].AccessToken != "" {
				t.Fatalf("renewed quota unavailable or raw credentials entered profile row: %+v", rows)
			}
			current, err := authfile.CaptureLiveIdentity(files)
			if err != nil || !rows[0].Usage.CredentialIdentity.SameCredential(current) || source.Path() != files.Files[0].Path || source.ExpiresAt().IsZero() {
				t.Fatal("measurement lost the exact live grant, source or expiry")
			}
			wantCalls := 1
			if provider == "claude" {
				wantCalls = 2
			}
			if len(requests) != wantCalls || before.Check() != nil {
				t.Fatalf("unexpected requests or mutated saved/native state: %v", requests)
			}
			encoded, _ := json.Marshal(rows)
			if strings.Contains(string(encoded), "synthetic-") || strings.Contains(fmt.Sprintf("%#v", source), "synthetic-") {
				t.Fatal("live source disclosed credentials")
			}
		})
	}
}

func TestLiveCodexQuotaRejectsUnrelatedGrantAndWorkspace(t *testing.T) {
	jwt := func(subject string) string {
		return "e30." + base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"sub":%q,"https://api.openai.com/auth":{"chatgpt_account_id":"workspace"}}`, subject))) + ".synthetic"
	}
	saved := fmt.Sprintf(`{"tokens":{"access_token":%q,"refresh_token":"synthetic-refresh","account_id":"workspace"}}`, jwt("user"))
	for _, tc := range []struct{ name, live string }{
		{"rotated refresh with same subject", fmt.Sprintf(`{"tokens":{"access_token":%q,"refresh_token":"synthetic-other-refresh","account_id":"workspace"}}`, jwt("user"))},
		{"same renewal different workspace", `{"tokens":{"access_token":"synthetic-live","refresh_token":"synthetic-refresh","account_id":"other-workspace"}}`},
		{"same renewal conflicting subject", fmt.Sprintf(`{"tokens":{"access_token":%q,"refresh_token":"synthetic-refresh","account_id":"workspace"}}`, jwt("other-user"))},
		{"labels alone", `{"email":"work@example.test","tokens":{"access_token":"synthetic-other","account_id":"workspace"}}`},
		{"selected API key", `{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-key","tokens":{"access_token":"synthetic-live","refresh_token":"synthetic-refresh"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vault, files, _ := liveQuotaFixture(t, "codex", saved, tc.live)
			source, err := CaptureLiveQuotaCredential(context.Background(), vault, files, "work")
			if err == nil || source != nil || strings.Contains(err.Error(), "synthetic-") {
				t.Fatalf("unproven native grant accepted or disclosed: %v", err)
			}
		})
	}
}

func TestLiveQuotaRefusesUnsupportedNativePolicy(t *testing.T) {
	for _, tc := range []struct{ name, provider, file, policy string }{
		{"keyring", "codex", "config.toml", "cli_auth_credentials_store = \"keyring\"\n"},
		{"custom endpoint", "codex", "config.toml", "chatgpt_base_url = \"https://other.example.test/\"\n"},
		{"Claude helper", "claude", "settings.json", `{"apiKeyHelper":"must-not-run"}`},
		{"Claude custom endpoint", "claude", "settings.json", `{"env":{"ANTHROPIC_BASE_URL":"https://other.example.test/"}}`},
		{"Claude legacy key overrides primary", "claude", ".claude.json", `{"primaryApiKey":"synthetic-other-key"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			auth := `{"tokens":{"access_token":"synthetic-access","refresh_token":"synthetic-refresh"}}`
			if tc.provider == "claude" {
				auth = `{"claudeAiOauth":{"accessToken":"synthetic-access","refreshToken":"synthetic-refresh"}}`
			}
			vault, files, root := liveQuotaFixture(t, tc.provider, auth, auth)
			path := filepath.Join(filepath.Dir(files.Files[0].Path), tc.file)
			if tc.file == ".claude.json" {
				path = files.Files[1].Path
			}
			writeSavedQuotaFixture(t, path, tc.policy)
			before, err := vaulttransfer.Capture(root)
			if err != nil {
				t.Fatal(err)
			}
			source, err := CaptureLiveQuotaCredential(context.Background(), vault, files, "work")
			if source != nil || !errors.Is(err, ErrLiveQuotaUnsupported) || before.Check() != nil {
				t.Fatalf("unsupported policy admitted or changed: %v", err)
			}
		})
	}
}

func TestLiveQuotaDiscardsResponseWhenCapturedSourceChanges(t *testing.T) {
	for _, change := range []string{"saved", "native", "storage policy"} {
		t.Run(change, func(t *testing.T) {
			const auth = `{"tokens":{"access_token":"synthetic-access","refresh_token":"synthetic-refresh","account_id":"workspace"}}`
			vault, files, _ := liveQuotaFixture(t, "codex", auth, auth)
			source, err := CaptureLiveQuotaCredential(context.Background(), vault, files, "work")
			if err != nil {
				t.Fatal(err)
			}
			oldTransport := http.DefaultTransport
			t.Cleanup(func() { http.DefaultTransport = oldTransport })
			calls := 0
			http.DefaultTransport = savedQuotaTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				path := files.Files[0].Path
				data := strings.Replace(auth, "synthetic-access", "synthetic-replaced", 1)
				if change == "saved" {
					path = vault.BackupPath("codex", "work", "auth.json")
				} else if change == "storage policy" {
					path = filepath.Join(filepath.Dir(path), "config.toml")
					data = "cli_auth_credentials_store = \"keyring\"\n"
				}
				writeSavedQuotaFixture(t, path, data)
				return liveQuotaResponse(req, `{"rate_limit":{"primary_window":{"used_percent":0,"reset_at":4070908800,"limit_window_seconds":18000}}}`), nil
			})
			info, err := source.Fetch(context.Background())
			want := ErrLiveQuotaChanged
			if change == "saved" {
				want = ErrSavedQuotaChanged
			}
			if info != nil || !errors.Is(err, want) || calls != 1 {
				t.Fatalf("changed source retained quota: %+v, %v, calls=%d", info, err, calls)
			}
			if _, err := source.Fetch(context.Background()); !errors.Is(err, want) || calls != 1 {
				t.Fatal("invalidated source made a second provider call")
			}
		})
	}
}

func TestLiveClaudeQuotaRequiresProofAndGuardsIdentityRequest(t *testing.T) {
	const saved = `{"claudeAiOauth":{"accessToken":"synthetic-saved","refreshToken":"synthetic-refresh"}}`
	const live = `{"claudeAiOauth":{"accessToken":"synthetic-live","refreshToken":"synthetic-renewed","accountId":"account","email":"same@example.test"}}`
	for _, scenario := range []string{"missing saved proof", "wrong organization", "saved replaced", "native replaced", "cancelled", "verification failed"} {
		t.Run(scenario, func(t *testing.T) {
			vault, files, _ := liveQuotaFixture(t, "claude", saved, live)
			if scenario != "missing saved proof" {
				writeLiveQuotaClaudeProof(t, vault.BackupPath("claude", "work", "meta.json"), saved, "account", "organization")
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			vault.ClaudeIdentityVerifier = func(_ context.Context, data []byte) (*identity.ClaudeIdentityBinding, error) {
				calls++
				fingerprint, err := identity.ClaudeCredentialFingerprint(data)
				if err != nil {
					t.Fatal(err)
				}
				organization := "organization"
				switch scenario {
				case "wrong organization":
					organization = "other-organization"
				case "saved replaced":
					writeSavedQuotaFixture(t, vault.BackupPath("claude", "work", ".credentials.json"), live)
				case "native replaced":
					writeSavedQuotaFixture(t, files.Files[0].Path, saved)
				case "cancelled":
					cancel()
				case "verification failed":
					return nil, errors.New("synthetic-secret-error-must-not-escape")
				}
				return &identity.ClaudeIdentityBinding{Identity: identity.Identity{Provider: "claude", AccountID: "account", OrganizationID: organization, Verified: true}, CredentialFingerprint: fingerprint, VerifiedAt: time.Now().UTC()}, nil
			}
			source, err := CaptureLiveQuotaCredential(ctx, vault, files, "work")
			if err == nil || source != nil || strings.Contains(err.Error(), "synthetic-") {
				t.Fatalf("unproven or replaced Claude grant accepted/disclosed: %v", err)
			}
			wantCalls := 1
			if scenario == "missing saved proof" {
				wantCalls = 0
			}
			if calls != wantCalls || scenario == "cancelled" && !errors.Is(err, context.Canceled) {
				t.Fatalf("identity proof calls=%d cancellation=%v; want calls=%d", calls, err, wantCalls)
			}
		})
	}
}

func TestLiveQuotaRefusesRedirectAndCallerCancellation(t *testing.T) {
	for _, provider := range []string{"claude", "codex"} {
		t.Run(provider, func(t *testing.T) {
			auth := `{"tokens":{"access_token":"synthetic-access","refresh_token":"synthetic-refresh"}}`
			if provider == "claude" {
				auth = `{"claudeAiOauth":{"accessToken":"synthetic-access","refreshToken":"synthetic-refresh"}}`
			}
			vault, files, _ := liveQuotaFixture(t, provider, auth, auth)
			source, err := CaptureLiveQuotaCredential(context.Background(), vault, files, "work")
			if err != nil {
				t.Fatal(err)
			}
			oldTransport := http.DefaultTransport
			t.Cleanup(func() { http.DefaultTransport = oldTransport })
			calls := 0
			http.DefaultTransport = savedQuotaTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				response := liveQuotaResponse(req, "")
				response.StatusCode = http.StatusTemporaryRedirect
				response.Header.Set("Location", "https://other.example.test/")
				return response, nil
			})
			info, err := source.Fetch(context.Background())
			if err == nil || calls != 1 || info == nil || info.NumericQuotaKnown() {
				t.Fatalf("quota followed a redirect: info=%+v err=%v calls=%d", info, err, calls)
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if info, err := source.Fetch(ctx); info != nil || !errors.Is(err, context.Canceled) || calls != 1 {
				t.Fatal("cancelled read reached provider or retained data")
			}
		})
	}
}

func TestLiveQuotaRejectsExpiredAccessWithoutRefreshing(t *testing.T) {
	for _, provider := range []string{"claude", "codex"} {
		t.Run(provider, func(t *testing.T) {
			auth := `{"tokens":{"access_token":"synthetic-expired","refresh_token":"synthetic-renewable","expires_at":"2000-01-01T00:00:00Z"}}`
			if provider == "claude" {
				auth = `{"claudeAiOauth":{"accessToken":"synthetic-expired","refreshToken":"synthetic-renewable","expiresAt":946684800000}}`
			}
			vault, files, root := liveQuotaFixture(t, provider, auth, auth)
			before, err := vaulttransfer.Capture(root)
			if err != nil {
				t.Fatal(err)
			}
			oldTransport := http.DefaultTransport
			t.Cleanup(func() { http.DefaultTransport = oldTransport })
			http.DefaultTransport = savedQuotaTransport(func(*http.Request) (*http.Response, error) {
				t.Error("expired access reached identity, quota or refresh endpoint")
				return nil, errors.New("provider must not be contacted")
			})
			source, err := CaptureLiveQuotaCredential(context.Background(), vault, files, "work")
			if source != nil || !errors.Is(err, ErrLiveQuotaExpired) || before.Check() != nil {
				t.Fatalf("expired native grant was admitted or changed: %v", err)
			}
		})
	}
}
