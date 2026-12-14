package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	caamdb "github.com/Dicklesworthstone/coding_agent_account_manager/internal/db"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	caamsync "github.com/Dicklesworthstone/coding_agent_account_manager/internal/sync"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/usage"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/vaulttransfer"
	"github.com/fsnotify/fsnotify"
)

func TestQuotaRouteRequiresExplicitBoundedAuthorizedRequest(t *testing.T) {
	h := apiQuotaFixture(t, "codex", "work")
	setAPIQuotaTransport(t, func(*http.Request) (*http.Response, error) {
		t.Error("invalid live request attempted provider work")
		return nil, errors.New("unexpected provider request")
	})
	requests := 0
	h.quotaFetch = func(context.Context, *usage.SavedQuotaCredential) (*usage.UsageInfo, error) {
		requests++
		return &usage.UsageInfo{Provider: "codex", PrimaryWindow: &usage.UsageWindow{UsedPercent: 60, Utilization: .6}}, nil
	}
	server, err := NewServer(Config{TokenPath: filepath.Join(t.TempDir(), "api-token")}, h)
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, body string, authorized bool) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "/api/v1/actions/quota", strings.NewReader(body))
		if authorized {
			r.Header.Set("Authorization", "Bearer "+server.Token())
		}
		w := httptest.NewRecorder()
		server.handler().ServeHTTP(w, r)
		return w
	}
	valid := `{"source":"vault","tool":"codex","profiles":["work"]}`
	if got := request(http.MethodPost, valid, false); got.Code != http.StatusUnauthorized {
		t.Fatalf("unprotected quota: %d", got.Code)
	}
	if got := request(http.MethodGet, valid, true); got.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET triggered quota: %d", got.Code)
	}
	for _, body := range []string{
		`{"tool":"codex","profiles":["work"]}`,
		`{"source":"isolated","credential_source":"saved","tool":"codex","profiles":["work"]}`,
		`{"source":"isolated","credential_source":"live","tool":"codex","profiles":["work"]}`,
		`{"source":"vault","credential_source":"isolated","tool":"codex","profiles":["work"]}`,
		`{"source":"isolated","tool":"codex","profiles":["../work"]}`,
		`{"source":"isolated","tool":"codex","profiles":["work","work"]}`,
		`{"source":"isolated","tool":"gemini","profiles":["work"]}`,
		`{"source":"vault","tool":"gemini","profiles":["work"]}`,
		`{"source":"vault","tool":"codex","profiles":[]}`,
		`{"source":"vault","tool":"codex","profiles":["work","work"]}`,
		`{"source":"vault","tool":"codex","profiles":["../work"]}`,
		`{"source":"vault","tool":"codex","profiles":["_original"]}`,
		`{"source":"vault","tool":"codex","profiles":[".hidden"]}`,
		`{"source":"live","credential_source":"live","tool":"codex","profiles":["work"]}`,
		`{"source":"vault","credential_source":"ambient","tool":"codex","profiles":["work"]}`,
		`{"source":"vault","credential_source":true,"tool":"codex","profiles":["work"]}`,
		`{"source":"vault","credential_source":"live","tool":"codex","profiles":["work","other"]}`,
		`{"source":"vault","credential_source":"live","tool":"grok","profiles":["work"]}`,
		`{"source":"vault","credential_source":"live","tool":"cursor","profiles":["work"]}`,
		`{"source":"vault","credential_source":"live","tool":"agy","profiles":["work","other"]}`,
		`{"source":"vault","tool":"codex","profiles":["work"],"token":"synthetic-secret"}`,
		valid + ` {}`,
		`{"source":"vault","tool":"codex","profiles":["` + strings.Repeat("x", 17000) + `"]}`,
	} {
		if got := request(http.MethodPost, body, true); got.Code != http.StatusBadRequest || strings.Contains(got.Body.String(), "synthetic-secret") {
			t.Errorf("invalid quota request: status=%d, response=%s", got.Code, got.Body.String())
		}
	}
	names := make([]string, 33)
	for i := range names {
		names[i] = fmt.Sprintf("profile-%d", i)
	}
	tooMany, err := json.Marshal(QuotaRequest{Source: "vault", Tool: "codex", Profiles: names})
	if err != nil {
		t.Fatal(err)
	}
	if got := request(http.MethodPost, string(tooMany), true); got.Code != http.StatusBadRequest {
		t.Fatalf("unbounded batch admitted: %d", got.Code)
	}
	if requests != 0 {
		t.Fatalf("invalid requests performed %d provider probes", requests)
	}
	got := request(http.MethodPost, valid, true)
	var result QuotaResponse
	if got.Code != http.StatusOK || got.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(got.Body.Bytes(), &result) != nil || result.CredentialSource != "saved" || len(result.Results) != 1 || result.Results[0].HeadroomPercent == nil || *result.Results[0].HeadroomPercent != 40 || requests != 1 {
		t.Fatalf("valid quota route: status=%d body=%s requests=%d", got.Code, got.Body.String(), requests)
	}
	if len(server.eventCh) != 0 {
		t.Fatal("read-only quota falsely emitted a mutation event")
	}
}

func TestQuotaRouteUsesIsolatedStoreWithoutVault(t *testing.T) {
	h := apiIsolatedQuotaFixture(t, "codex", "work")
	h.vault = nil
	var calls int
	h.isolatedQuotaFetch = func(context.Context, *usage.IsolatedQuotaCredential) (*usage.UsageInfo, error) {
		calls++
		return &usage.UsageInfo{Provider: "codex", PrimaryWindow: &usage.UsageWindow{UsedPercent: 60, Utilization: .6}}, nil
	}
	server, err := NewServer(Config{TokenPath: filepath.Join(t.TempDir(), "api-token")}, h)
	if err != nil {
		t.Fatal(err)
	}
	for _, explicit := range []bool{false, true} {
		body := QuotaRequest{Source: "isolated", Tool: "codex", Profiles: []string{"work"}}
		if explicit {
			body.CredentialSource = "isolated"
		}
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/v1/actions/quota", bytes.NewReader(encoded))
		req.Header.Set("Authorization", "Bearer "+server.Token())
		got := httptest.NewRecorder()
		server.handler().ServeHTTP(got, req)
		var result QuotaResponse
		if got.Code != http.StatusOK || got.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(got.Body.Bytes(), &result) != nil || result.Source != "isolated" || result.CredentialSource != "isolated" || len(result.Results) != 1 || result.Results[0].HeadroomPercent == nil || *result.Results[0].HeadroomPercent != 40 {
			t.Fatalf("isolated quota route: status=%d body=%s", got.Code, got.Body.String())
		}
	}
	if calls != 2 || len(server.eventCh) != 0 {
		t.Fatal("isolated quota mixed namespaces, skipped a probe, or emitted a mutation event")
	}
}

func TestQuotaRouteUsesExplicitLiveCredentialAndRejectsMismatch(t *testing.T) {
	h, files := apiLiveQuotaFixture(t, "codex")
	server, err := NewServer(Config{TokenPath: filepath.Join(t.TempDir(), "api-token")}, h)
	if err != nil {
		t.Fatal(err)
	}
	requests := 0
	setAPIQuotaTransport(t, func(req *http.Request) (*http.Response, error) {
		requests++
		if req.Method != http.MethodGet || req.URL.String() != "https://chatgpt.com/backend-api/wham/usage" || req.Header.Get("Authorization") != "Bearer synthetic-live-access" || req.Header.Get("ChatGPT-Account-Id") != "saved-workspace" {
			t.Error("HTTP live quota request used an unrelated grant, endpoint, or account")
		}
		return apiQuotaHTTPResponse(req, `{"rate_limit":{"primary_window":{"used_percent":25,"reset_at":4070908800,"limit_window_seconds":18000}}}`), nil
	})
	for _, mismatch := range []bool{false, true} {
		if mismatch {
			writeAPIActivationFile(t, files.Files[0].Path, []byte(`{"auth_mode":"chatgpt","tokens":{"access_token":"synthetic-other-access","refresh_token":"synthetic-other-renewal","account_id":"saved-workspace"}}`))
		}
		before, err := vaulttransfer.Capture(filepath.Dir(h.vault.BasePath()))
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/api/v1/actions/quota", strings.NewReader(`{"source":"vault","credential_source":"live","tool":"codex","profiles":["work"]}`))
		r.Header.Set("Authorization", "Bearer "+server.Token())
		w := httptest.NewRecorder()
		server.handler().ServeHTTP(w, r)
		var result QuotaResponse
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Source != "vault" || result.CredentialSource != "live" || result.Tool != "codex" || len(result.Results) != 1 {
			t.Fatalf("HTTP live response lost source provenance: %d %s", w.Code, w.Body.String())
		}
		row := result.Results[0]
		if mismatch {
			if row.Status != "unavailable" || row.Code != "credential_mismatch" || row.HeadroomPercent != nil || len(row.Windows) != 0 {
				t.Fatalf("native account mismatch was not visible: %+v", row)
			}
		} else if row.Status != "ok" || row.HeadroomPercent == nil || *row.HeadroomPercent != 75 {
			t.Fatalf("renewed native quota missing from HTTP result: %+v", row)
		}
		if requests != 1 || len(server.eventCh) != 0 || strings.Contains(w.Body.String(), "synthetic-") || before.Check() != nil {
			t.Fatal("read-only HTTP quota wrote local state, leaked a grant, or fell back after mismatch")
		}
	}
}

func TestQuotaRoutePropagatesLiveRequestCancellation(t *testing.T) {
	h, _ := apiLiveQuotaFixture(t, "codex")
	server, err := NewServer(Config{TokenPath: filepath.Join(t.TempDir(), "api-token")}, h)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	requests := 0
	setAPIQuotaTransport(t, func(req *http.Request) (*http.Response, error) {
		requests++
		cancel()
		if req.Context().Err() != context.Canceled {
			t.Error("provider request did not inherit HTTP cancellation")
		}
		return apiQuotaHTTPResponse(req, `{"rate_limit":{"primary_window":{"used_percent":0,"reset_at":4070908800,"limit_window_seconds":18000}}}`), nil
	})
	r := httptest.NewRequest(http.MethodPost, "/api/v1/actions/quota", strings.NewReader(`{"source":"vault","credential_source":"live","tool":"codex","profiles":["work"]}`)).WithContext(ctx)
	r.Header.Set("Authorization", "Bearer "+server.Token())
	w := httptest.NewRecorder()
	server.handler().ServeHTTP(w, r)
	var result QuotaResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.CredentialSource != "live" || len(result.Results) != 1 || requests != 1 {
		t.Fatalf("canceled live response missing: %d %s, requests=%d", w.Code, w.Body.String(), requests)
	}
	row := result.Results[0]
	if row.Code != "quota_canceled" || row.Status != "unavailable" || row.HeadroomPercent != nil || len(row.Windows) != 0 || len(h.quotaSlots) != 0 || len(server.eventCh) != 0 {
		t.Fatalf("HTTP cancellation retained capacity or leaked work: %+v", row)
	}
}

func TestQuotaRouteMeasuresRenewedAntigravityAndRejectsMismatch(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("native Antigravity quota requires Linux or macOS file-backed credentials")
	}
	h, files := apiLiveQuotaFixture(t, "agy")
	h.quotaFetch = func(context.Context, *usage.SavedQuotaCredential) (*usage.UsageInfo, error) {
		t.Error("live Antigravity read fell back to saved access")
		return nil, errors.New("unexpected saved fetch")
	}
	binDir := t.TempDir()
	calls, captured := filepath.Join(t.TempDir(), "calls"), filepath.Join(t.TempDir(), "capture")
	t.Setenv("CAAM_API_QUOTA_CALLS", calls)
	t.Setenv("CAAM_API_QUOTA_CAPTURE", captured)
	t.Setenv("GEMINI_API_KEY", "synthetic-ambient-key")
	const script = `#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$CAAM_API_QUOTA_CALLS"
if [ "$1" = --version ]; then
  [ ! -e "$GEMINI_HOME/antigravity-cli/antigravity-oauth-token" ] || exit 81
  printf '%s\n' '1.5.22'
  exit 0
fi
[ "$*" = 'usage --output-format json' ] || exit 82
[ -z "${GEMINI_API_KEY-}" ] || exit 83
[ "${AGY_CLI_FORCE_FILE_TOKEN_STORAGE-}" = 1 ] || exit 84
cat "$GEMINI_HOME/antigravity-cli/antigravity-oauth-token" > "$CAAM_API_QUOTA_CAPTURE"
printf '%s\n' '{"status":"SUCCESS","num_turns":0,"usage":{"total_tokens":0},"command":{"data":{"groups":[{"name":"Gemini Models","buckets":[{"id":"gemini-5h","window":"5h","remaining_fraction":0.25,"reset_time":"2099-01-01T00:00:00Z"},{"id":"gemini-weekly","window":"weekly","remaining_fraction":0.1,"reset_time":"2099-01-08T00:00:00Z"}]}]}}}'
`
	if err := os.WriteFile(filepath.Join(binDir, "agy"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	// Shared Google state cannot supplement or select Antigravity's login.
	for _, spec := range files.Files[1:] {
		writeAPIActivationFile(t, spec.Path, []byte(`{"access_token":"synthetic-google-decoy"}`))
	}
	server, err := NewServer(Config{TokenPath: filepath.Join(t.TempDir(), "api-token")}, h)
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"measured", "mismatch", "canceled"} {
		if scenario == "mismatch" {
			writeAPIActivationFile(t, files.Files[0].Path, []byte(`{"token":{"access_token":"synthetic-other-access","refresh_token":"synthetic-other-renewal","expiry":"2099-01-01T00:00:00Z"},"id_token_email":"seat@example.invalid"}`))
		}
		before, err := vaulttransfer.Capture(filepath.Dir(h.vault.BasePath()))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		if scenario == "canceled" {
			cancel()
		}
		r := httptest.NewRequest(http.MethodPost, "/api/v1/actions/quota", strings.NewReader(`{"source":"vault","credential_source":"live","tool":"agy","profiles":["work"]}`)).WithContext(ctx)
		r.Header.Set("Authorization", "Bearer "+server.Token())
		w := httptest.NewRecorder()
		server.handler().ServeHTTP(w, r)
		cancel()
		var result QuotaResponse
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.CredentialSource != "live" || result.Tool != "agy" || len(result.Results) != 1 {
			t.Fatalf("Antigravity live route lost provenance: %d %s", w.Code, w.Body.String())
		}
		row := result.Results[0]
		if scenario == "measured" {
			if row.Status != "ok" || row.HeadroomPercent == nil || *row.HeadroomPercent != 10 || len(row.Windows) != 2 {
				t.Fatalf("Antigravity native quota was not measured: %+v", row)
			}
		} else {
			want := "credential_mismatch"
			if scenario == "canceled" {
				want = "quota_canceled"
			}
			if row.Status != "unavailable" || row.Code != want || row.HeadroomPercent != nil || len(row.Windows) != 0 {
				t.Fatalf("invalid live request retained quota: %+v", row)
			}
		}
		invocations, err := os.ReadFile(calls)
		if err != nil || string(invocations) != "--version\nusage --output-format json\n" || before.Check() != nil || len(server.eventCh) != 0 || len(h.quotaSlots) != 0 {
			t.Fatal("live request changed sources, probed a mismatch/canceled selection, or retained work")
		}
		if strings.Contains(w.Body.String(), "synthetic-") || strings.Contains(w.Body.String(), filepath.Dir(h.vault.BasePath())) {
			t.Fatal("HTTP quota response disclosed credentials or private paths")
		}
	}
	staged, err := os.ReadFile(captured)
	if err != nil || !strings.Contains(string(staged), "synthetic-live-access") || strings.Contains(string(staged), "renewal") || strings.Contains(string(staged), "decoy") {
		t.Fatal("Antigravity native probe received more than the selected access grant")
	}
}

func TestQuotaRouteSupportsNativeProviderSelections(t *testing.T) {
	for _, tool := range []string{"grok", "cursor", "agy"} {
		t.Run(tool, func(t *testing.T) {
			h := apiQuotaFixture(t, tool, "work")
			requests := 0
			h.quotaFetch = func(context.Context, *usage.SavedQuotaCredential) (*usage.UsageInfo, error) {
				requests++
				return &usage.UsageInfo{Provider: tool, QuotaStatus: usage.QuotaOK, PrimaryWindow: &usage.UsageWindow{UsedPercent: 100, Utilization: 1}}, nil
			}
			server, err := NewServer(Config{TokenPath: filepath.Join(t.TempDir(), "api-token")}, h)
			if err != nil {
				t.Fatal(err)
			}
			body := fmt.Sprintf(`{"source":"vault","tool":%q,"profiles":["work"]}`, tool)
			r := httptest.NewRequest(http.MethodPost, "/api/v1/actions/quota", strings.NewReader(body))
			r.Header.Set("Authorization", "Bearer "+server.Token())
			w := httptest.NewRecorder()
			server.handler().ServeHTTP(w, r)
			var result QuotaResponse
			if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &result) != nil ||
				result.Tool != tool || len(result.Results) != 1 || result.Results[0].HeadroomPercent == nil || *result.Results[0].HeadroomPercent != 0 || requests != 1 {
				t.Fatalf("native quota route failed: status=%d body=%s requests=%d", w.Code, w.Body.String(), requests)
			}
			if strings.Contains(w.Body.String(), "synthetic-") || len(server.eventCh) != 0 {
				t.Fatal("read-only quota leaked a grant or emitted a state mutation")
			}
		})
	}
}

func TestSplitPath(t *testing.T) {
	tests := []struct {
		input string
		want  []string
	}{
		{"claude/work", []string{"claude", "work"}},
		{"/claude/work/", []string{"claude", "work"}},
		{"codex/profile-1", []string{"codex", "profile-1"}},
		{"", []string{}},
		{"/", []string{}},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := splitPath(tt.input)
			if len(got) != len(tt.want) {
				t.Errorf("splitPath(%q) = %v, want %v", tt.input, got, tt.want)
				return
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("splitPath(%q)[%d] = %q, want %q", tt.input, i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestLoadOrGenerateToken(t *testing.T) {
	tmpDir := t.TempDir()
	tokenPath := filepath.Join(tmpDir, "subdir", ".api_token")

	s := &Server{tokenPath: tokenPath}

	// First call should generate
	token1, err := s.loadOrGenerateToken()
	if err != nil {
		t.Fatalf("loadOrGenerateToken() error = %v", err)
	}
	if len(token1) != 64 { // 32 bytes hex = 64 chars
		t.Errorf("token length = %d, want 64", len(token1))
	}

	// File should exist with restricted permissions
	info, err := os.Stat(tokenPath)
	if err != nil {
		t.Fatalf("token file not created: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("token file permissions = %o, want 0600", info.Mode().Perm())
	}

	// Second call should return same token
	token2, err := s.loadOrGenerateToken()
	if err != nil {
		t.Fatalf("loadOrGenerateToken() second call error = %v", err)
	}
	if token2 != token1 {
		t.Errorf("second call returned different token")
	}
}

func TestLoadOrGenerateTokenIgnoresWhitespace(t *testing.T) {
	tmpDir := t.TempDir()
	tokenPath := filepath.Join(tmpDir, "subdir", ".api_token")

	if err := os.MkdirAll(filepath.Dir(tokenPath), 0700); err != nil {
		t.Fatalf("mkdir token dir: %v", err)
	}
	if err := os.WriteFile(tokenPath, []byte("  \n\t"), 0600); err != nil {
		t.Fatalf("write whitespace token: %v", err)
	}

	s := &Server{tokenPath: tokenPath}
	token, err := s.loadOrGenerateToken()
	if err != nil {
		t.Fatalf("loadOrGenerateToken() error = %v", err)
	}
	if len(token) != 64 {
		t.Errorf("token length = %d, want 64", len(token))
	}

	data, err := os.ReadFile(tokenPath)
	if err != nil {
		t.Fatalf("read token file: %v", err)
	}
	if got := strings.TrimSpace(string(data)); got != token {
		t.Errorf("token file not updated, got %q want %q", got, token)
	}
}

func TestNewServerWithNilHandlers(t *testing.T) {
	cfg := DefaultConfig()
	if _, err := NewServer(cfg, nil); err == nil {
		t.Error("NewServer() expected error with nil handlers")
	}
}

func TestHealthEndpoint(t *testing.T) {
	tmpDir := t.TempDir()
	handlers := &Handlers{}

	cfg := DefaultConfig()
	cfg.TokenPath = filepath.Join(tmpDir, ".api_token")

	server, err := NewServer(cfg, handlers)
	if err != nil {
		t.Fatalf("NewServer() error = %v", err)
	}

	// Create test request
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	w := httptest.NewRecorder()

	server.handleHealth(w, req)

	// Check response
	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	if resp["status"] != "ok" {
		t.Errorf("status = %v, want 'ok'", resp["status"])
	}
}

func TestAuthMiddleware(t *testing.T) {
	tmpDir := t.TempDir()
	handlers := &Handlers{}

	cfg := DefaultConfig()
	cfg.TokenPath = filepath.Join(tmpDir, ".api_token")

	server, err := NewServer(cfg, handlers)
	if err != nil {
		t.Fatalf("NewServer() error = %v", err)
	}

	dummyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	})

	protectedHandler := server.authMiddleware(dummyHandler)

	tests := []struct {
		name       string
		authHeader string
		wantStatus int
	}{
		{
			name:       "no auth header",
			authHeader: "",
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "invalid format",
			authHeader: "Basic xyz",
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "wrong token",
			authHeader: "Bearer wrong-token",
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "valid token",
			authHeader: "Bearer " + server.Token(),
			wantStatus: http.StatusOK,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/test", nil)
			if tt.authHeader != "" {
				req.Header.Set("Authorization", tt.authHeader)
			}
			w := httptest.NewRecorder()

			protectedHandler(w, req)

			if w.Code != tt.wantStatus {
				t.Errorf("status = %d, want %d", w.Code, tt.wantStatus)
			}
		})
	}
}

func TestCORSMiddleware(t *testing.T) {
	tmpDir := t.TempDir()
	handlers := &Handlers{}

	cfg := DefaultConfig()
	cfg.TokenPath = filepath.Join(tmpDir, ".api_token")

	server, err := NewServer(cfg, handlers)
	if err != nil {
		t.Fatalf("NewServer() error = %v", err)
	}

	dummyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	corsHandler := server.corsMiddleware(dummyHandler)

	tests := []struct {
		name       string
		origin     string
		wantCORS   bool
		wantStatus int
	}{
		{
			name:       "localhost origin",
			origin:     "http://localhost:3000",
			wantCORS:   true,
			wantStatus: http.StatusOK,
		},
		{
			name:       "127.0.0.1 origin",
			origin:     "http://127.0.0.1:3000",
			wantCORS:   true,
			wantStatus: http.StatusOK,
		},
		{
			name:       "external origin",
			origin:     "http://example.com",
			wantCORS:   false,
			wantStatus: http.StatusOK,
		},
		{name: "IPv6 loopback", origin: "http://[::1]:3000", wantCORS: true, wantStatus: http.StatusOK},
		{name: "HTTPS localhost", origin: "https://localhost:3000", wantCORS: true, wantStatus: http.StatusOK},
		{name: "userinfo host confusion", origin: "http://localhost:3000@evil.example", wantStatus: http.StatusOK},
		{name: "loopback prefix", origin: "http://127.0.0.1.evil.example:3000", wantStatus: http.StatusOK},
		{name: "localhost suffix", origin: "http://localhost.evil.example", wantStatus: http.StatusOK},
		{name: "opaque origin", origin: "null", wantStatus: http.StatusOK},
		{name: "origin with path", origin: "http://localhost:3000/path", wantStatus: http.StatusOK},
		{name: "origin with query", origin: "http://localhost:3000?host=evil.example", wantStatus: http.StatusOK},
		{name: "origin with invalid port", origin: "http://localhost:not-a-port", wantStatus: http.StatusOK},
		{
			name:       "OPTIONS request",
			origin:     "http://localhost:3000",
			wantCORS:   true,
			wantStatus: http.StatusNoContent,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			method := http.MethodGet
			if strings.Contains(tt.name, "OPTIONS") {
				method = http.MethodOptions
			}

			req := httptest.NewRequest(method, "/test", nil)
			req.Header.Set("Origin", tt.origin)
			w := httptest.NewRecorder()

			corsHandler.ServeHTTP(w, req)

			if w.Code != tt.wantStatus {
				t.Errorf("status = %d, want %d", w.Code, tt.wantStatus)
			}

			corsHeader := w.Header().Get("Access-Control-Allow-Origin")
			if tt.wantCORS && corsHeader == "" {
				t.Error("expected CORS header, got none")
			}
			if !tt.wantCORS && corsHeader != "" {
				t.Errorf("unexpected CORS header: %s", corsHeader)
			}
		})
	}
}

func TestDashboardAPIUsesAuthenticatedRealDataAndActions(t *testing.T) {
	root := t.TempDir()
	t.Setenv("CODEX_HOME", filepath.Join(root, "codex"))
	t.Setenv("CAAM_HOME", filepath.Join(root, "caam"))
	vault := authfile.NewVault(filepath.Join(root, "vault"))
	live := []byte(`{"tokens":{"access_token":"synthetic-live-secret","refresh_token":"live-refresh"}}`)
	target := []byte(`{"tokens":{"access_token":"synthetic-target-secret","refresh_token":"target-refresh"}}`)
	writeAPIActivationFile(t, filepath.Join(root, "codex", "auth.json"), live)
	writeAPIActivationFile(t, vault.BackupPath("codex", "work", "auth.json"), target)
	d, err := caamdb.OpenAt(filepath.Join(root, "activity.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	if err := d.LogEvent(caamdb.Event{Timestamp: time.Now().Add(-time.Minute), Type: caamdb.EventActivate, Provider: "codex", ProfileName: "work"}); err != nil {
		t.Fatal(err)
	}
	server, err := NewServer(Config{TokenPath: filepath.Join(root, "api-token")}, NewHandlers(vault, nil, d, nil))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(server.handler())
	t.Cleanup(ts.Close)
	request := func(method, path, body string, authorized bool) (*http.Response, map[string]any) {
		t.Helper()
		req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", "http://localhost:3000")
		if authorized {
			req.Header.Set("Authorization", "Bearer "+server.Token())
		}
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var result map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
			t.Fatal(err)
		}
		if resp.Header.Get("Cache-Control") != "no-store" {
			t.Error("authenticated state may be cached")
		}
		if resp.Header.Get("Access-Control-Allow-Origin") != "http://localhost:3000" {
			t.Error("local dashboard origin cannot read response")
		}
		encoded, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{server.Token(), "synthetic-live-secret", "synthetic-target-secret"} {
			if bytes.Contains(encoded, []byte(secret)) {
				t.Errorf("API response exposed a credential on %s", path)
			}
		}
		return resp, result
	}
	resp, _ := request(http.MethodGet, "/api/v1/profiles", "", false)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated profiles status = %d", resp.StatusCode)
	}
	resp, profiles := request(http.MethodGet, "/api/v1/profiles", "", true)
	if resp.StatusCode != http.StatusOK || profiles["count"] != float64(1) {
		t.Fatalf("profiles = %v, status = %d", profiles, resp.StatusCode)
	}
	resp, usage := request(http.MethodGet, "/api/v1/usage?period=1h&tool=codex", "", true)
	rows, ok := usage["usage"].([]any)
	if resp.StatusCode != http.StatusOK || usage["available"] != true || !ok || len(rows) != 1 || rows[0].(map[string]any)["activations"] != float64(1) {
		t.Fatalf("actual usage = %v, status = %d", usage, resp.StatusCode)
	}
	for _, query := range []string{"period=invalid", "period=-1h", "period=24h&tool=unknown"} {
		resp, _ := request(http.MethodGet, "/api/v1/usage?"+query, "", true)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("query %q status = %d", query, resp.StatusCode)
		}
	}
	resp, backup := request(http.MethodPost, "/api/v1/actions/backup", `{"tool":"codex","profile":"work"}`, true)
	if resp.StatusCode != http.StatusOK || backup["success"] != false || len(server.eventCh) != 0 {
		t.Fatalf("unconfirmed backup = %v, events = %d", backup, len(server.eventCh))
	}
	resp, activation := request(http.MethodPost, "/api/v1/actions/activate", `{"tool":"codex","profile":"work"}`, false)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthorized activation accepted: %v", activation)
	}
	before, err := os.ReadFile(filepath.Join(root, "codex", "auth.json"))
	if err != nil || !bytes.Equal(before, live) {
		t.Fatalf("unauthorized request changed live credentials: err = %v", err)
	}
	resp, activation = request(http.MethodPost, "/api/v1/actions/activate", `{"tool":"codex","profile":"work"}`, true)
	if resp.StatusCode != http.StatusOK || activation["success"] != true {
		t.Fatalf("activation = %v, status = %d", activation, resp.StatusCode)
	}
	after, err := os.ReadFile(filepath.Join(root, "codex", "auth.json"))
	if err != nil || !bytes.Equal(after, target) {
		t.Fatalf("successful activation did not publish selected credential: err = %v", err)
	}
	stats, err := d.GetStats("codex", "work")
	if err != nil || stats.TotalActivations != 2 {
		t.Fatalf("API activation not recorded: %+v, err = %v", stats, err)
	}
	if len(server.eventCh) != 1 || (<-server.eventCh).Type != "profile_activated" {
		t.Fatal("successful activation did not emit the correct event")
	}
	resp, backup = request(http.MethodPost, "/api/v1/actions/backup", `{"tool":"codex","profile":"saved-current"}`, true)
	if resp.StatusCode != http.StatusOK || backup["success"] != true {
		t.Fatalf("new backup = %v, status = %d", backup, resp.StatusCode)
	}
	saved, err := os.ReadFile(vault.BackupPath("codex", "saved-current", "auth.json"))
	if err != nil || !bytes.Equal(saved, target) {
		t.Fatalf("backup did not preserve current credentials: err = %v", err)
	}
	if len(server.eventCh) != 1 || (<-server.eventCh).Type != "profile_backed_up" {
		t.Fatal("successful backup did not emit the correct event")
	}
}

func TestEmitAfterStopDoesNotPanic(t *testing.T) {
	tmpDir := t.TempDir()
	handlers := &Handlers{}

	cfg := DefaultConfig()
	cfg.TokenPath = filepath.Join(tmpDir, ".api_token")

	server, err := NewServer(cfg, handlers)
	if err != nil {
		t.Fatalf("NewServer() error = %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	if err := server.Stop(ctx); err != nil {
		t.Fatalf("Stop() error = %v", err)
	}

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("Emit() panicked after Stop(): %v", r)
		}
	}()

	server.Emit(Event{Type: "test", Timestamp: time.Now()})
}

func TestEventBroadcast(t *testing.T) {
	tmpDir := t.TempDir()
	handlers := &Handlers{}

	cfg := DefaultConfig()
	cfg.TokenPath = filepath.Join(tmpDir, ".api_token")

	server, err := NewServer(cfg, handlers)
	if err != nil {
		t.Fatalf("NewServer() error = %v", err)
	}

	// Register a client
	clientCh := make(chan Event, 10)
	server.sseMu.Lock()
	server.sseClients[clientCh] = struct{}{}
	server.sseMu.Unlock()

	// Start broadcaster
	done := make(chan struct{})
	go func() {
		defer close(done)
		server.broadcastEvents()
	}()
	defer func() {
		_ = server.Stop(context.Background())
		<-done
	}()

	// Emit an event
	testEvent := Event{
		Type:      "test_event",
		Timestamp: time.Now(),
		Data:      map[string]string{"key": "value"},
	}
	server.Emit(testEvent)

	// Wait for event
	select {
	case received := <-clientCh:
		if received.Type != testEvent.Type {
			t.Errorf("event type = %s, want %s", received.Type, testEvent.Type)
		}
	case <-time.After(100 * time.Millisecond):
		t.Error("timeout waiting for event")
	}

	// Cleanup
	server.sseMu.Lock()
	delete(server.sseClients, clientCh)
	server.sseMu.Unlock()
}

func TestDefaultTokenPath(t *testing.T) {
	// Test with CAAM_HOME set
	t.Setenv("CAAM_HOME", "/tmp/test-caam")
	path := defaultTokenPath()
	if path != "/tmp/test-caam/.api_token" {
		t.Errorf("with CAAM_HOME: path = %s, want /tmp/test-caam/.api_token", path)
	}

	// Test without CAAM_HOME (uses home directory)
	t.Setenv("CAAM_HOME", "")
	path = defaultTokenPath()
	if !strings.Contains(path, ".config/caam/.api_token") {
		t.Errorf("without CAAM_HOME: path = %s, expected .config/caam/.api_token", path)
	}
}

func TestActivityEndpointReportsEventsAndCooldowns(t *testing.T) {
	tmpDir := t.TempDir()
	db, err := caamdb.OpenAt(filepath.Join(tmpDir, "caam.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	now := time.Now()
	for _, e := range []caamdb.Event{
		{Type: caamdb.EventActivate, Provider: "claude", ProfileName: "work", Timestamp: now.Add(-2 * time.Minute)},
		{Type: caamdb.EventSwitch, Provider: "claude", ProfileName: "home", Timestamp: now.Add(-time.Minute),
			Details: map[string]any{"from": "work", "reason": "rate_limit", "access_token": "sk-secret", "authCode": "c0de"}},
	} {
		if err := db.LogEvent(e); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.SetCooldown("claude", "work", now, time.Hour, "session limit"); err != nil {
		t.Fatal(err)
	}

	cfg := DefaultConfig()
	cfg.TokenPath = filepath.Join(tmpDir, ".api_token")
	server, err := NewServer(cfg, NewHandlers(nil, nil, db, nil))
	if err != nil {
		t.Fatal(err)
	}
	handler := server.handler()
	get := func(token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/activity?limit=10", nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	if w := get(""); w.Code != http.StatusUnauthorized {
		t.Fatalf("without a token: %d", w.Code)
	}

	w := get(server.Token())
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("activity response must not be cached: %v", w.Header())
	}
	var body ActivityResponse
	if err := json.NewDecoder(w.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if !body.Available || len(body.Events) != 2 || body.Events[0].Type != caamdb.EventSwitch || body.Events[0].Profile != "home" {
		t.Fatalf("events = %+v, want newest first", body.Events)
	}
	details := body.Events[0].Details
	if details["from"] != "work" || details["reason"] != "rate_limit" {
		t.Fatalf("details = %v", details)
	}
	if _, ok := details["access_token"]; ok {
		t.Fatal("a token-named detail reached the API")
	}
	if _, ok := details["authCode"]; ok {
		t.Fatal("a code-named detail reached the API")
	}
	if len(body.Cooldowns) != 1 || body.Cooldowns[0].Profile != "work" || body.Cooldowns[0].Notes != "session limit" {
		t.Fatalf("cooldowns = %+v", body.Cooldowns)
	}
}

func TestActivityWithoutDatabaseIsEmpty(t *testing.T) {
	got, err := NewHandlers(nil, nil, nil, nil).GetActivity(0)
	if err != nil || got == nil || got.Available || got.Events == nil || len(got.Events) != 0 || got.Cooldowns == nil {
		t.Fatalf("GetActivity = %+v, %v; want empty lists", got, err)
	}
}

func TestActivityEndpointHidesDiagnosticText(t *testing.T) {
	const diagnostic = "synthetic-activity-sensitive-value"
	tmpDir := t.TempDir()
	db, err := caamdb.OpenAt(filepath.Join(tmpDir, "caam.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	now := time.Now().UTC().Truncate(time.Second)
	if err := db.LogEvent(caamdb.Event{
		Type: caamdb.EventError, Provider: "claude", ProfileName: "work", Timestamp: now,
		Details: map[string]any{
			"operation": "refresh", "reason": diagnostic, "from": diagnostic,
			"previous_profile": map[string]any{"profile": diagnostic},
			"switched_to":      []any{diagnostic},
			"selection_source": "rotation " + diagnostic, "algorithm": diagnostic,
			"error": "Bearer " + diagnostic, "message": "https://example.test/" + diagnostic,
			"context": map[string]any{"response": diagnostic}, "access_token": diagnostic,
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetCooldown("claude", "work", now, time.Hour, "session limit "+diagnostic); err != nil {
		t.Fatal(err)
	}
	beforeEvents, err := db.ListRecentEvents(10)
	if err != nil {
		t.Fatal(err)
	}
	beforeCooldowns, err := db.ListActiveCooldowns(now)
	if err != nil {
		t.Fatal(err)
	}
	before, err := json.Marshal([]any{beforeEvents, beforeCooldowns})
	if err != nil {
		t.Fatal(err)
	}

	cfg := DefaultConfig()
	cfg.TokenPath = filepath.Join(tmpDir, ".api_token")
	server, err := NewServer(cfg, NewHandlers(nil, nil, db, nil))
	if err != nil {
		t.Fatal(err)
	}
	get := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/activity", nil)
		req.Header.Set("Authorization", "Bearer "+server.Token())
		w := httptest.NewRecorder()
		server.handler().ServeHTTP(w, req)
		return w
	}
	w := get()
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), diagnostic) {
		t.Fatalf("unsafe activity response: status=%d body=%s", w.Code, w.Body)
	}
	var body ActivityResponse
	if err := json.NewDecoder(w.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if !body.Available || len(body.Events) != 1 || len(body.Events[0].Details) != 1 || body.Events[0].Details["operation"] != "refresh" {
		t.Fatalf("safe event context was lost: %+v", body)
	}
	if len(body.Cooldowns) != 1 || body.Cooldowns[0].Notes != "" || body.Cooldowns[0].Until != now.Add(time.Hour).Format(time.RFC3339) {
		t.Fatalf("cooldown timing must remain usable without diagnostic notes: %+v", body.Cooldowns)
	}
	afterEvents, err := db.ListRecentEvents(10)
	if err != nil {
		t.Fatal(err)
	}
	afterCooldowns, err := db.ListActiveCooldowns(now)
	if err != nil {
		t.Fatal(err)
	}
	after, err := json.Marshal([]any{afterEvents, afterCooldowns})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("GET /activity changed stored events or cooldowns")
	}

	// Database parsing failures can also include raw stored values. The HTTP
	// error must not echo them into the dashboard.
	if _, err := db.Conn().Exec("UPDATE activity_log SET timestamp = ?", diagnostic); err != nil {
		t.Fatal(err)
	}
	w = get()
	if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), diagnostic) || !strings.Contains(w.Body.String(), "activity data could not be read") {
		t.Fatalf("unsafe activity error: status=%d body=%s", w.Code, w.Body)
	}
}

// startSSETransportForTest uses real HTTP deadlines and a real broadcaster.
// It keeps a short ordinary response timeout so long-lived stream behavior is
// exercised without making the suite wait thirty seconds.
func startSSETransportForTest(t *testing.T) (*Server, *httptest.Server) {
	t.Helper()
	server, err := NewServer(Config{TokenPath: filepath.Join(t.TempDir(), "api-token")}, &Handlers{})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(server.handler())
	ts.Config.WriteTimeout = 50 * time.Millisecond
	server.httpServer = ts.Config
	ts.Start()
	done := make(chan struct{})
	go func() {
		defer close(done)
		server.broadcastEvents()
	}()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := server.Stop(ctx); err != nil {
			t.Errorf("Stop: %v", err)
		}
		ts.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("SSE broadcaster did not stop")
		}
	})
	return server, ts
}

func openSSETransportForTest(t *testing.T, server *Server, ts *httptest.Server) (*http.Response, *bufio.Reader) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	t.Cleanup(cancel)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+server.Token())
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("SSE status = %d", resp.StatusCode)
	}
	return resp, bufio.NewReader(resp.Body)
}

func readSSETransportFrame(reader *bufio.Reader) (string, []byte, error) {
	var eventType string
	var data []byte
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return "", nil, err
		}
		line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
		if line == "" {
			return eventType, data, nil
		}
		if value, ok := strings.CutPrefix(line, "event: "); ok {
			eventType = value
		}
		if value, ok := strings.CutPrefix(line, "data: "); ok {
			data = []byte(value)
		}
	}
}

func TestSSEAuthenticationAndResynchronization(t *testing.T) {
	server, ts := startSSETransportForTest(t)
	unauthorized, err := ts.Client().Get(ts.URL + "/api/v1/events")
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthorized.Body.Close()
	if unauthorized.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated stream status = %d", unauthorized.StatusCode)
	}
	server.sseMu.RLock()
	clients := len(server.sseClients)
	server.sseMu.RUnlock()
	if clients != 0 {
		t.Fatal("unauthenticated request registered an SSE client")
	}

	resp, reader := openSSETransportForTest(t, server, ts)
	if resp.Header.Get("Content-Type") != "text/event-stream" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("SSE response headers = %v", resp.Header)
	}
	kind, data, err := readSSETransportFrame(reader)
	var ping map[string]string
	if err != nil || kind != "ping" || json.Unmarshal(data, &ping) != nil || ping["time"] == "" {
		t.Fatalf("initial ping = %q, %s, %v", kind, data, err)
	}
	kind, data, err = readSSETransportFrame(reader)
	var resync struct {
		Type string `json:"type"`
		Data struct {
			Resources []string `json:"resources"`
		} `json:"data"`
	}
	if err != nil || kind != "resync" || json.Unmarshal(data, &resync) != nil || resync.Type != "resync" {
		t.Fatalf("initial resync = %q, %s, %v", kind, data, err)
	}
	if strings.Join(resync.Data.Resources, ",") != "status,profiles,usage,activity,coordinators" || bytes.Contains(data, []byte(server.Token())) {
		t.Fatalf("resync must contain only resource names: %s", data)
	}

	server.Emit(Event{Type: "profile_activated", Timestamp: time.Now(), Data: map[string]string{"tool": "codex", "profile": "work"}})
	kind, data, err = readSSETransportFrame(reader)
	var event Event
	if err != nil || kind != "profile_activated" || json.Unmarshal(data, &event) != nil || event.Type != kind {
		t.Fatalf("mutation event envelope = %q, %s, %v", kind, data, err)
	}
	payload, ok := event.Data.(map[string]any)
	if !ok || payload["tool"] != "codex" || payload["profile"] != "work" {
		t.Fatalf("mutation payload changed: %s", data)
	}
}

func TestSSESurvivesOrdinaryHTTPWriteDeadline(t *testing.T) {
	server, ts := startSSETransportForTest(t)
	_, reader := openSSETransportForTest(t, server, ts)
	if kind, _, err := readSSETransportFrame(reader); err != nil || kind != "ping" {
		t.Fatalf("initial ping = %q, %v", kind, err)
	}
	// No heartbeat or application write occurs during this interval.
	time.Sleep(2 * ts.Config.WriteTimeout)
	server.Emit(Event{Type: "after_deadline", Timestamp: time.Now()})
	for {
		kind, _, err := readSSETransportFrame(reader)
		if err != nil {
			t.Fatalf("stream died at the ordinary HTTP response deadline: %v", err)
		}
		if kind == "after_deadline" {
			break
		}
	}
}

func TestSSEStopClosesIdleStream(t *testing.T) {
	server, ts := startSSETransportForTest(t)
	resp, reader := openSSETransportForTest(t, server, ts)
	for _, want := range []string{"ping", "resync"} {
		if kind, _, err := readSSETransportFrame(reader); err != nil || kind != want {
			t.Fatalf("initial frame = %q, %v; want %s", kind, err, want)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := server.Stop(ctx); err != nil {
		t.Fatalf("idle SSE prevented HTTP shutdown: %v", err)
	}
	if _, err := io.ReadAll(resp.Body); err != nil {
		t.Fatalf("stream did not close cleanly on shutdown: %v", err)
	}
	server.sseMu.RLock()
	clients := len(server.sseClients)
	server.sseMu.RUnlock()
	if clients != 0 {
		t.Fatalf("shutdown retained %d SSE clients", clients)
	}

	// A handler mounted elsewhere must also refuse a new stream after Stop.
	w := httptest.NewRecorder()
	server.handleSSE(w, httptest.NewRequest(http.MethodGet, "/api/v1/events", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("stream accepted after shutdown: %d", w.Code)
	}
}

type failingSSETransportWriter struct {
	*httptest.ResponseRecorder
	failWrite bool
}

func (w *failingSSETransportWriter) Write(data []byte) (int, error) {
	if w.failWrite {
		return 0, io.ErrClosedPipe
	}
	return w.ResponseRecorder.Write(data)
}

func (w *failingSSETransportWriter) FlushError() error {
	return io.ErrClosedPipe
}

func TestSSEWriteOrFlushFailureReleasesClient(t *testing.T) {
	for _, failWrite := range []bool{true, false} {
		name := "flush"
		if failWrite {
			name = "write"
		}
		t.Run(name, func(t *testing.T) {
			server, err := NewServer(Config{TokenPath: filepath.Join(t.TempDir(), "api-token")}, &Handlers{})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			req := httptest.NewRequest(http.MethodGet, "/api/v1/events", nil).WithContext(ctx)
			w := &failingSSETransportWriter{ResponseRecorder: httptest.NewRecorder(), failWrite: failWrite}
			done := make(chan struct{})
			go func() {
				defer close(done)
				server.handleSSE(w, req)
			}()
			select {
			case <-done:
			case <-time.After(time.Second):
				cancel()
				<-done
				t.Fatal("stream ignored a failed write or flush")
			}
			server.sseMu.RLock()
			clients := len(server.sseClients)
			server.sseMu.RUnlock()
			if clients != 0 {
				t.Fatalf("failed stream retained %d clients", clients)
			}
		})
	}
}

func TestSSEProducerOverflowRequestsResync(t *testing.T) {
	server, err := NewServer(Config{TokenPath: filepath.Join(t.TempDir(), "api-token")}, &Handlers{})
	if err != nil {
		t.Fatal(err)
	}
	// Fill the producer queue before starting the broadcaster. The client
	// queue is deliberately larger so a client overflow cannot hide a lost
	// producer-overflow notification.
	for i := 0; i <= cap(server.eventCh); i++ {
		server.Emit(Event{Type: "update", Timestamp: time.Now()})
	}
	client := make(chan Event, cap(server.eventCh)+2)
	server.sseClients[client] = struct{}{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		server.broadcastEvents()
	}()
	defer func() {
		_ = server.Stop(context.Background())
		<-done
	}()
	timeout := time.NewTimer(time.Second)
	defer timeout.Stop()
	for {
		select {
		case event := <-client:
			if event.Type == "resync" {
				return
			}
		case <-timeout.C:
			t.Fatal("producer overflow silently lost the final update")
		}
	}
}

func TestSSESlowClientGetsResyncWithoutBlockingOthers(t *testing.T) {
	server, err := NewServer(Config{TokenPath: filepath.Join(t.TempDir(), "api-token")}, &Handlers{})
	if err != nil {
		t.Fatal(err)
	}
	slow, fast := make(chan Event, 2), make(chan Event, 2)
	server.sseClients[slow] = struct{}{}
	server.sseClients[fast] = struct{}{}
	for _, kind := range []string{"first", "second", "third"} {
		server.broadcast(Event{Type: kind, Timestamp: time.Now()})
		select {
		case event := <-fast:
			if event.Type != kind {
				t.Fatalf("fast client received %s, want %s", event.Type, kind)
			}
		default:
			t.Fatal("slow client blocked the fast client")
		}
	}
	if event := <-slow; event.Type != "resync" || len(slow) != 0 {
		t.Fatalf("overflow did not replace stale deltas with resync: %+v", event)
	}
	server.broadcast(Event{Type: "later", Timestamp: time.Now()})
	if event := <-slow; event.Type != "later" {
		t.Fatalf("client could not resume after resync: %+v", event)
	}
}

func TestSSERejectsFrameInjection(t *testing.T) {
	w := httptest.NewRecorder()
	if err := writeSSEFrame(w, "changed\nevent: injected", map[string]string{}); err == nil {
		t.Fatal("accepted an event type containing a frame delimiter")
	}
	if w.Body.Len() != 0 {
		t.Fatal("invalid event type wrote a partial frame")
	}
}

func stateNotificationServer(t *testing.T, handlers *Handlers) *Server {
	t.Helper()
	server, err := NewServer(Config{TokenPath: filepath.Join(t.TempDir(), "api-token")}, handlers)
	if err != nil {
		t.Fatal(err)
	}
	stop := server.watchStateChanges()
	t.Cleanup(func() {
		_ = server.Stop(context.Background())
		stop()
	})
	return server
}

func awaitStateResync(t *testing.T, server *Server) {
	t.Helper()
	select {
	case event := <-server.eventCh:
		if event.Type != "resync" {
			t.Fatalf("external change emitted %q, want resync", event.Type)
		}
		data, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{"synthetic-native-secret", "synthetic-agent-secret", server.Token()} {
			if bytes.Contains(data, []byte(secret)) {
				t.Fatal("state notification disclosed source contents or authentication")
			}
		}
		payload, ok := event.Data.(map[string]any)
		if !ok || len(payload) != 1 {
			t.Fatalf("state notification contains unexpected data: %T", event.Data)
		}
		resources, ok := payload["resources"].([]string)
		if !ok || strings.Join(resources, ",") != "status,profiles,usage,activity,coordinators" {
			t.Fatalf("unexpected invalidated resources: %v", payload["resources"])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("external state change produced no invalidation")
	}
}

func writeStateFixture(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestStateNotificationsDiscoverExternalProfile(t *testing.T) {
	root := filepath.Join(t.TempDir(), "vault")
	server := stateNotificationServer(t, NewHandlers(authfile.NewVault(root), nil, nil, nil))
	// The entire provider/profile tree appears after observation begins.
	writeStateFixture(t, filepath.Join(root, "codex", "work", "auth.json"),
		"{\"auth_mode\":\"apikey\",\"OPENAI_API_KEY\":\"synthetic-native-secret\"}")
	awaitStateResync(t, server)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/profiles?tool=codex", nil)
	req.Header.Set("Authorization", "Bearer "+server.Token())
	response := httptest.NewRecorder()
	server.handler().ServeHTTP(response, req)
	var profiles ProfilesResponse
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &profiles) != nil ||
		len(profiles.Profiles) != 1 || profiles.Profiles[0].Name != "work" {
		t.Fatalf("authoritative profile refetch missed the external profile: %d %s", response.Code, response.Body)
	}
}

func TestStateNotificationsRespectVaultEntryVisibility(t *testing.T) {
	for _, tc := range []struct {
		name      string
		profile   string
		wantEvent bool
	}{
		{name: "public profile beginning with a dot", profile: ".work", wantEvent: true},
		{name: "private backup staging", profile: "_caam-vault-backup~synthetic"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "vault")
			authPath := filepath.Join(root, "codex", tc.profile, "auth.json")
			// Create both layouts before observation, so a parent-directory
			// creation cannot conceal a missing or unwanted child watch.
			writeStateFixture(t, authPath, "{\"OPENAI_API_KEY\":\"synthetic-before\"}")
			vault := authfile.NewVault(root)
			profiles, err := vault.List("codex")
			if err != nil || (len(profiles) == 1) != tc.wantEvent {
				t.Fatalf("fixture does not match public vault visibility: %v, %v", profiles, err)
			}
			server := stateNotificationServer(t, NewHandlers(vault, nil, nil, nil))
			writeStateFixture(t, authPath, "{\"OPENAI_API_KEY\":\"synthetic-native-secret\"}")
			if tc.wantEvent {
				awaitStateResync(t, server)
				return
			}
			select {
			case event := <-server.eventCh:
				t.Fatalf("private staging content produced an invalidation: %+v", event)
			case <-time.After(250 * time.Millisecond):
			}
		})
	}
}

func TestStateNotificationsRearmNativeParentAndAtomicFiles(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "native", "codex")
	t.Setenv("CODEX_HOME", parent)
	server := stateNotificationServer(t, &Handlers{})

	auth := filepath.Join(parent, "auth.json")
	writeStateFixture(t, auth, "{\"OPENAI_API_KEY\":\"synthetic-native-secret\"}")
	awaitStateResync(t, server)

	// Finish any notification already queued by the first multi-step creation.
	time.Sleep(150 * time.Millisecond)
	for len(server.eventCh) > 0 {
		<-server.eventCh
	}
	// Replace the whole native home, preserving its previous contents.
	if err := os.Rename(parent, parent+"-previous"); err != nil {
		t.Fatal(err)
	}
	writeStateFixture(t, auth, "{\"OPENAI_API_KEY\":\"second-native-key\"}")
	awaitStateResync(t, server)
	time.Sleep(150 * time.Millisecond)
	for len(server.eventCh) > 0 {
		<-server.eventCh
	}

	// A later atomic replacement must still be observed through the new
	// directory identity, not the moved-away native home.
	staged := filepath.Join(parent, "pending-auth")
	writeStateFixture(t, staged, "{\"OPENAI_API_KEY\":\"third-native-key\"}")
	if err := os.Rename(staged, auth); err != nil {
		t.Fatal(err)
	}
	awaitStateResync(t, server)
}

func TestQuotaNativePolicyChangesInvalidateMeasurements(t *testing.T) {
	h, files := apiLiveQuotaFixture(t, "codex")
	requests := 0
	setAPIQuotaTransport(t, func(req *http.Request) (*http.Response, error) {
		requests++
		return apiQuotaHTTPResponse(req, `{"rate_limit":{"primary_window":{"used_percent":25,"reset_at":4070908800,"limit_window_seconds":18000}}}`), nil
	})
	req := QuotaRequest{Source: "vault", CredentialSource: "live", Tool: "codex", Profiles: []string{"work"}}
	result, err := h.QueryQuota(context.Background(), req)
	if err != nil || result == nil || len(result.Results) != 1 || result.Results[0].Status != "ok" {
		t.Fatalf("initial native quota was not measured: %+v, %v", result, err)
	}
	server := stateNotificationServer(t, h)
	writeStateFixture(t, filepath.Join(filepath.Dir(files.Files[0].Path), "config.toml"), "cli_auth_credentials_store = \"keyring\"\n")
	awaitStateResync(t, server)
	result, err = h.QueryQuota(context.Background(), req)
	if err != nil || result == nil || len(result.Results) != 1 || result.Results[0].Status != "unsupported" || result.Results[0].HeadroomPercent != nil || len(result.Results[0].Windows) != 0 || requests != 1 {
		t.Fatalf("changed native policy still measured the ignored file login: %+v, %v, requests=%d", result, err, requests)
	}
}

func TestStateNotificationsObserveHealthIdentityAndAgentConfig(t *testing.T) {
	for _, kind := range []string{"health", "identity", "agent"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			claude := filepath.Join(root, "claude")
			t.Setenv("CLAUDE_CONFIG_DIR", claude)
			if err := os.MkdirAll(claude, 0700); err != nil {
				t.Fatal(err)
			}
			healthPath := filepath.Join(root, "health.json")
			agentPath := filepath.Join(root, "agent.yaml")
			handlers := NewHandlers(nil, health.NewStorage(healthPath), nil, nil)
			handlers.agentConfigPath = agentPath
			server := stateNotificationServer(t, handlers)
			switch kind {
			case "health":
				writeStateFixture(t, healthPath, "{\"version\":1,\"profiles\":{}}")
			case "identity":
				writeStateFixture(t, filepath.Join(claude, identity.ClaudeIdentityCacheFile), "{}")
			case "agent":
				writeStateFixture(t, agentPath, "token: synthetic-agent-secret\nport: 1\n")
			}
			awaitStateResync(t, server)
		})
	}
}

func TestStateNotificationsObserveOtherDatabaseWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "caam.db")
	reader, err := caamdb.OpenAt(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	writer, err := caamdb.OpenAt(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = writer.Close() })
	server := stateNotificationServer(t, NewHandlers(nil, nil, reader, nil))

	if err := writer.LogEvent(caamdb.Event{
		Type: caamdb.EventActivate, Provider: "codex", ProfileName: "work", Timestamp: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	awaitStateResync(t, server)
	activity, err := server.handlers.GetActivity(10)
	if err != nil || len(activity.Events) != 1 || activity.Events[0].Profile != "work" {
		t.Fatalf("authoritative activity refetch missed the other writer: %+v %v", activity, err)
	}
	// Reading activity may change SQLite's shared-memory bookkeeping; it
	// must not produce a self-sustaining request/invalidation loop.
	time.Sleep(150 * time.Millisecond)
	for len(server.eventCh) > 0 {
		<-server.eventCh
	}
	if _, err := server.handlers.GetActivity(10); err != nil {
		t.Fatal(err)
	}
	select {
	case event := <-server.eventCh:
		t.Fatalf("read-only activity produced another notification: %+v", event)
	case <-time.After(250 * time.Millisecond):
	}
}

func TestStateNotificationsIgnoreUnrelatedFilesAndStop(t *testing.T) {
	root := t.TempDir()
	native := filepath.Join(root, "codex")
	t.Setenv("CODEX_HOME", native)
	writeStateFixture(t, filepath.Join(native, "auth.json"), "{}")
	server, err := NewServer(Config{TokenPath: filepath.Join(root, "api-token")}, &Handlers{})
	if err != nil {
		t.Fatal(err)
	}
	stop := server.watchStateChanges()
	t.Cleanup(stop)
	writeStateFixture(t, filepath.Join(native, "unrelated-log"), "synthetic-native-secret")
	select {
	case event := <-server.eventCh:
		t.Fatalf("unrelated file produced an invalidation: %+v", event)
	case <-time.After(250 * time.Millisecond):
	}
	_ = server.Stop(context.Background())
	done := make(chan struct{})
	go func() {
		stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("filesystem observer did not stop with the server")
	}
}

func TestStateWatcherRetargetFailureBoundsActualWatches(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires creating a directory symlink")
	}
	root := t.TempDir()
	first, second := filepath.Join(root, "first"), filepath.Join(root, "second")
	writeStateFixture(t, filepath.Join(first, "codex", "work", "auth.json"), "{}")
	for i := 0; i < 8; i++ {
		writeStateFixture(t, filepath.Join(second, "codex", fmt.Sprintf("profile-%d", i), "auth.json"), "{}")
	}
	link := filepath.Join(root, "vault")
	if err := os.Symlink(first, link); err != nil {
		t.Fatal(err)
	}
	watcher, err := newStateChangeWatcher([]stateChangeSource{{path: link, tree: true}})
	if err != nil {
		t.Fatal(err)
	}
	defer watcher.watcher.Close()
	watcher.limit = len(watcher.watcher.WatchList()) + 2
	replacement := filepath.Join(root, "next-vault")
	if err := os.Symlink(second, replacement); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, link); err != nil {
		t.Fatal(err)
	}
	if err := watcher.reconcile(); err == nil || !strings.Contains(err.Error(), "directory limit") {
		t.Fatalf("retargeting to a tree above the descriptor budget: %v", err)
	}
	watches := watcher.watcher.WatchList()
	if len(watches) > watcher.limit {
		t.Fatalf("failed reconciliation retained %d descriptors, limit %d", len(watches), watcher.limit)
	}
	for _, path := range watches {
		if withinStatePath(first, path) {
			t.Fatalf("failed retarget retained an obsolete watch: %s", path)
		}
	}
}

func TestIsolatedProfileRoutesRequireExplicitSourceAndAuthorization(t *testing.T) {
	h, _, sourcePath, credential := apiIsolatedFixture(t, "codex")
	server, err := NewServer(Config{TokenPath: filepath.Join(t.TempDir(), "api-token")}, h)
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body string, authorized bool) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if authorized {
			r.Header.Set("Authorization", "Bearer "+server.Token())
		}
		w := httptest.NewRecorder()
		server.handler().ServeHTTP(w, r)
		return w
	}
	for _, path := range []string{"/api/v1/isolated-profiles", "/api/v1/actions/backup-isolated"} {
		if got := request(http.MethodGet, path, "", false); got.Code != http.StatusUnauthorized {
			t.Fatalf("unprotected route %s: %d", path, got.Code)
		}
	}
	got := request(http.MethodGet, "/api/v1/isolated-profiles?tool=codex", "", true)
	var inventory IsolatedProfilesResponse
	if got.Code != http.StatusOK || json.Unmarshal(got.Body.Bytes(), &inventory) != nil || inventory.Count != 1 || inventory.Profiles[0].Source != "isolated" || got.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("isolated inventory response: %d %s", got.Code, got.Body.String())
	}
	for _, tc := range []struct {
		method, path, body string
		status             int
	}{
		{http.MethodPost, "/api/v1/isolated-profiles", `{}`, http.StatusMethodNotAllowed},
		{http.MethodGet, "/api/v1/isolated-profiles?tool=unsupported", "", http.StatusBadRequest},
		{http.MethodGet, "/api/v1/actions/backup-isolated", "", http.StatusMethodNotAllowed},
		{http.MethodPost, "/api/v1/actions/backup-isolated", `{"tool":"codex","source_profile":"work","profile":"saved"}`, http.StatusBadRequest},
		{http.MethodPost, "/api/v1/actions/backup-isolated", `{"source":"native","tool":"codex","source_profile":"work","profile":"saved"}`, http.StatusBadRequest},
		{http.MethodPost, "/api/v1/actions/backup-isolated", `{"source":"isolated","tool":"codex","source_profile":"work","profile":"saved","overwrite":true}`, http.StatusBadRequest},
		{http.MethodPost, "/api/v1/actions/backup-isolated", `{"source":"isolated","tool":"codex","source_profile":"work","profile":"saved"} {}`, http.StatusBadRequest},
	} {
		if got := request(tc.method, tc.path, tc.body, true); got.Code != tc.status {
			t.Fatalf("request %s %s: status=%d, body=%s", tc.method, tc.path, got.Code, got.Body.String())
		}
	}
	if _, err := os.Stat(h.vault.ProfilePath("codex", "saved")); !os.IsNotExist(err) {
		t.Fatalf("rejected request created a snapshot: %v", err)
	}
	got = request(http.MethodPost, "/api/v1/actions/backup-isolated", `{"source":"isolated","tool":"codex","source_profile":"work","profile":"saved"}`, true)
	var result IsolatedBackupResponse
	if got.Code != http.StatusOK || json.Unmarshal(got.Body.Bytes(), &result) != nil || !result.Success || !result.Published || result.SourceProfile != "work" || result.Profile != "saved" {
		t.Fatalf("isolated publication response: %d %s", got.Code, got.Body.String())
	}
	assertAPIActivationFile(t, h.vault.BackupPath("codex", "saved", "auth.json"), credential)
	assertAPIActivationFile(t, sourcePath, credential)
	select {
	case event := <-server.eventCh:
		if event.Type != "profile_backed_up" {
			t.Fatalf("wrong publication notification: %+v", event)
		}
	default:
		t.Fatal("publication did not invalidate profiles")
	}
	got = request(http.MethodPost, "/api/v1/actions/backup-isolated", `{"source":"isolated","tool":"codex","source_profile":"work","profile":"saved"}`, true)
	if got.Code != http.StatusOK || json.Unmarshal(got.Body.Bytes(), &result) != nil || result.Success || result.Published {
		t.Fatalf("existing destination was overwritten: %d %s", got.Code, got.Body.String())
	}
	assertAPIActivationFile(t, h.vault.BackupPath("codex", "saved", "auth.json"), credential)
}

func TestIsolatedCursorRoutesPublishSelectedAccount(t *testing.T) {
	for _, mode := range []string{"oauth", "api-key"} {
		t.Run(mode, func(t *testing.T) {
			h, registered, sourcePath, credential := apiIsolatedFixture(t, "cursor")
			if mode == "oauth" {
				registered.AuthMode = mode
				if err := registered.Save(); err != nil {
					t.Fatal(err)
				}
				credential = []byte(`{"accessToken":"synthetic-isolated-B-session","refreshToken":"synthetic-isolated-B-refresh"}`)
				writeAPIActivationFile(t, sourcePath, credential)
			}
			machine := caamsync.NewMachine("configured-peer", "localhost")
			if err := caamsync.UpdateSyncState(context.Background(), caamsync.SyncDataDir(), func(state *caamsync.SyncState) error {
				state.Pool.Enabled, state.Pool.AutoSync = true, true
				state.Pool.Machines[machine.ID] = machine
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			server, err := NewServer(Config{TokenPath: filepath.Join(t.TempDir(), "api-token")}, h)
			if err != nil {
				t.Fatal(err)
			}
			request := func(method, path, body string) *httptest.ResponseRecorder {
				r := httptest.NewRequest(method, path, strings.NewReader(body))
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("Authorization", "Bearer "+server.Token())
				w := httptest.NewRecorder()
				server.handler().ServeHTTP(w, r)
				return w
			}
			got := request(http.MethodGet, "/api/v1/isolated-profiles?tool=cursor", "")
			var inventory IsolatedProfilesResponse
			if got.Code != http.StatusOK || json.Unmarshal(got.Body.Bytes(), &inventory) != nil || inventory.Count != 1 || !inventory.Profiles[0].SnapshotAvailable || inventory.Profiles[0].Tool != "cursor" {
				t.Fatalf("Cursor isolated inventory failed: %d %s", got.Code, got.Body.String())
			}
			got = request(http.MethodPost, "/api/v1/actions/backup-isolated", `{"source":"isolated","tool":"cursor","source_profile":"work","profile":"saved"}`)
			var result IsolatedBackupResponse
			if got.Code != http.StatusOK || json.Unmarshal(got.Body.Bytes(), &result) != nil || !result.Success || !result.Published || result.Tool != "cursor" || result.SourceProfile != "work" || result.Profile != "saved" {
				t.Fatalf("Cursor snapshot route failed: %d %s", got.Code, got.Body.String())
			}
			if strings.Contains(got.Body.String(), "synthetic-") {
				t.Fatal("Cursor snapshot response disclosed a credential")
			}
			assertAPIActivationFile(t, h.vault.BackupPath("cursor", "saved", "auth.json"), credential)
			assertAPIActivationFile(t, sourcePath, credential)
			state, err := caamsync.ReadSyncState(context.Background(), caamsync.SyncDataDir())
			canonical, pathErr := filepath.EvalSymlinks(h.vault.BasePath())
			if err != nil || pathErr != nil || len(state.Queue.Entries) != 1 || state.Queue.Entries[0].Provider != "cursor" || state.Queue.Entries[0].Profile != "saved" || state.Queue.Entries[0].VaultPath != canonical {
				t.Fatalf("Cursor HTTP publication did not queue the saved account: %v, %v", err, pathErr)
			}
			select {
			case event := <-server.eventCh:
				if event.Type != "profile_backed_up" {
					t.Fatalf("Cursor publication notification = %+v", event)
				}
			default:
				t.Fatal("Cursor publication did not refresh saved profiles")
			}
		})
	}
}

func TestIsolatedRegistrationWatchesExcludePrivateHomes(t *testing.T) {
	root := filepath.Join(t.TempDir(), "profiles", "codex")
	writeStateFixture(t, filepath.Join(root, "work", "profile.json"), `{}`)
	for i := 0; i < 30; i++ {
		writeStateFixture(t, filepath.Join(root, "work", "home", ".cache", fmt.Sprintf("tree-%d", i), "nested", "state"), "private")
	}
	watcher, err := newStateChangeWatcher([]stateChangeSource{{path: root, registrations: true}})
	if err != nil {
		t.Fatal(err)
	}
	defer watcher.watcher.Close()
	watches := watcher.watcher.WatchList()
	for _, path := range watches {
		if withinStatePath(filepath.Join(root, "work", "home"), path) {
			t.Fatalf("isolated HOME consumed a watch: %s", path)
		}
	}
	watcher.limit = len(watches)
	writeStateFixture(t, filepath.Join(root, "work", "xdg_config", "deep", "cache", "state"), "private")
	if err := watcher.reconcile(); err != nil {
		t.Fatalf("private cache growth exhausted registration watchers: %v", err)
	}
	for _, tc := range []struct {
		path string
		want bool
	}{
		{filepath.Join(root, "work", "profile.json"), true},
		{filepath.Join(root, "work", ".lock"), true},
		{filepath.Join(root, "new-account"), true},
		{filepath.Join(root, "work", "home", "profile.json"), false},
		{filepath.Join(root, "work", "codex_home", "auth.json"), false},
		{filepath.Join(root, "work", "home"), false},
	} {
		if got := watcher.matches(fsnotify.Event{Name: tc.path, Op: fsnotify.Create}); got != tc.want {
			t.Errorf("registration event %s matched=%v, want %v", tc.path, got, tc.want)
		}
	}
	watcher.limit++
	writeStateFixture(t, filepath.Join(root, "new-account", "profile.json"), `{}`)
	if err := watcher.reconcile(); err != nil {
		t.Fatal(err)
	}
	if watcher.dirs[filepath.Join(root, "new-account")] == nil {
		t.Fatal("new registration directory was not watched")
	}
}

func TestIsolatedQuotaWatchesOnlyRegisteredCredentialCandidates(t *testing.T) {
	for _, tool := range []string{"claude", "codex", "grok", "cursor", "agy"} {
		t.Run(tool, func(t *testing.T) {
			h := apiIsolatedQuotaFixture(t, tool, "work")
			root := h.profiles.ProfilePath(tool, "")
			directory := h.profiles.ProfilePath(tool, "work")
			files := h.isolatedQuotaStateFiles(tool, "work")
			if len(files) == 0 {
				t.Fatal("registered quota source has no invalidation candidates")
			}
			for _, file := range files {
				// Invalid native contents are intentional: discovery must not
				// parse credentials or depend on a working login.
				writeStateFixture(t, filepath.Join(directory, file), "private-unparsed-credential")
			}
			cache := filepath.Join(directory, "home", ".cache", "nested", "state")
			orphan := filepath.Join(root, "unregistered", files[0])
			writeStateFixture(t, cache, "private-cache")
			writeStateFixture(t, orphan, "private-orphan")
			var sources []stateChangeSource
			for _, source := range h.stateChangeSources() {
				if source.registrations && source.path == root {
					sources = append(sources, source)
				}
			}
			watcher, err := newStateChangeWatcher(sources)
			if err != nil {
				t.Fatal(err)
			}
			defer watcher.watcher.Close()
			for _, file := range files {
				path := filepath.Join(directory, file)
				if !watcher.matches(fsnotify.Event{Name: path, Op: fsnotify.Write}) || watcher.dirs[filepath.Dir(path)] == nil {
					t.Fatalf("native candidate cannot invalidate quota: %s", file)
				}
			}
			for _, path := range []string{cache, orphan, filepath.Join(directory, "home", "history.json"), filepath.Join(directory, filepath.Dir(files[0]), "unrelated.json")} {
				if watcher.matches(fsnotify.Event{Name: path, Op: fsnotify.Write}) {
					t.Fatalf("private or unregistered state invalidated quota: %s", path)
				}
			}
			for path := range watcher.dirs {
				if withinStatePath(filepath.Join(directory, "home", ".cache"), path) || withinStatePath(filepath.Dir(orphan), path) {
					t.Fatalf("private or unregistered state consumed a watch: %s", path)
				}
			}
			writeStateFixture(t, filepath.Join(directory, "profile.json"), "invalid-registration")
			if err := watcher.reconcile(); err != nil {
				t.Fatal(err)
			}
			if watcher.matches(fsnotify.Event{Name: filepath.Join(directory, files[0]), Op: fsnotify.Write}) {
				t.Fatal("invalid registration retained private credential watches")
			}
		})
	}
	if runtime.GOOS != "windows" {
		h := apiIsolatedQuotaFixture(t, "codex", "work")
		root := h.profiles.BasePath()
		if err := os.Rename(root, root+"-retained"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(root+"-retained", root); err != nil {
			t.Fatal(err)
		}
		if files := h.isolatedQuotaStateFiles("codex", "work"); len(files) != 0 {
			t.Fatal("linked isolated store enabled credential observation")
		}
	}
}

func TestStateNotificationsInvalidateCompletedIsolatedQuota(t *testing.T) {
	h := apiIsolatedQuotaFixture(t, "codex", "work")
	var calls int
	h.isolatedQuotaFetch = func(context.Context, *usage.IsolatedQuotaCredential) (*usage.UsageInfo, error) {
		calls++
		return &usage.UsageInfo{Provider: "codex", PrimaryWindow: &usage.UsageWindow{UsedPercent: 20, Utilization: .2}}, nil
	}
	measured, err := h.QueryQuota(context.Background(), QuotaRequest{Source: "isolated", Tool: "codex", Profiles: []string{"work"}})
	if err != nil || measured == nil || len(measured.Results) != 1 || measured.Results[0].Status != "ok" {
		t.Fatalf("isolated quota = %+v, %v", measured, err)
	}
	server := stateNotificationServer(t, h)
	directory := h.profiles.ProfilePath("codex", "work")
	authPath := filepath.Join(directory, "codex_home", "auth.json")
	credential, err := os.ReadFile(authPath)
	if err != nil {
		t.Fatal(err)
	}
	// Even an in-place, same-sized replacement invalidates a finished read.
	writeStateFixture(t, authPath, strings.ReplaceAll(string(credential), "synthetic-isolated-access", "synthetic-replaced-access"))
	awaitStateResync(t, server)
	writeStateFixture(t, filepath.Join(directory, "codex_home", "config.toml"), "cli_auth_credentials_store = \"keyring\"\n")
	awaitStateResync(t, server)
	writeStateFixture(t, filepath.Join(directory, ".lock"), "private-session-owner")
	awaitStateResync(t, server)
	registered, err := h.profiles.Create("codex", "new-account", "oauth")
	if err != nil {
		t.Fatal(err)
	}
	awaitStateResync(t, server)
	writeStateFixture(t, filepath.Join(registered.CodexHomePath(), "auth.json"), "private-new-account-credential")
	awaitStateResync(t, server)
	if calls != 1 {
		t.Fatal("passive isolated state notifications queried a provider")
	}
}

func TestStateNotificationsDiscoverIsolatedRegistration(t *testing.T) {
	store := profile.NewStore(filepath.Join(t.TempDir(), "profiles"))
	h := NewHandlers(nil, nil, nil, store)
	server := stateNotificationServer(t, h)
	if _, err := store.Create("codex", "new-account", "api-key"); err != nil {
		t.Fatal(err)
	}
	awaitStateResync(t, server)
	got, err := h.GetIsolatedProfiles(context.Background(), "codex")
	if err != nil || len(got.Profiles) != 1 || got.Profiles[0].Name != "new-account" {
		t.Fatalf("new registration missing after notification: %+v, %v", got, err)
	}
}
