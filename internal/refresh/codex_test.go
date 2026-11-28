package refresh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// All exchanges use synthetic credentials and loopback servers. Exercise the
// actual entry points so adding a guard without wiring a caller cannot pass.
func callTokenEndpointForTest(t *testing.T, ctx context.Context, operation, endpoint string) error {
	t.Helper()
	switch operation {
	case "codex":
		old := CodexTokenURL
		CodexTokenURL = endpoint
		t.Cleanup(func() { CodexTokenURL = old })
		result, err := RefreshCodexToken(ctx, "synthetic-renewal")
		if err != nil && result != nil {
			t.Fatal("failed exchange returned a usable token response")
		}
		return err
	case "gemini":
		old := GeminiTokenURL
		GeminiTokenURL = endpoint
		t.Cleanup(func() { GeminiTokenURL = old })
		result, err := RefreshGeminiToken(ctx, "synthetic-client", "synthetic-secret", "synthetic-renewal")
		if err != nil && result != nil {
			t.Fatal("failed exchange returned a usable token response")
		}
		return err
	case "claude-helper":
		// The orchestration path remains disabled for Claude. Test its existing
		// low-level helper without enabling refresh or contacting a provider.
		old := ClaudeTokenURL
		ClaudeTokenURL = endpoint
		t.Cleanup(func() { ClaudeTokenURL = old })
		result, err := RefreshClaudeToken(ctx, "synthetic-renewal")
		if err != nil && result != nil {
			t.Fatal("failed exchange returned a usable token response")
		}
		return err
	case "codex-probe":
		old := CodexVerifyURL
		CodexVerifyURL = endpoint
		t.Cleanup(func() { CodexVerifyURL = old })
		return VerifyCodexToken(ctx, "synthetic-access")
	case "codex-api-key-probe":
		old := CodexAPIKeyVerifyURL
		CodexAPIKeyVerifyURL = endpoint
		t.Cleanup(func() { CodexAPIKeyVerifyURL = old })
		_, err := ProbeCodexAPIKey(ctx, "synthetic-access")
		return err
	default:
		t.Fatalf("unknown test operation %q", operation)
		return nil
	}
}

func TestTokenEndpointsDoNotFollowRedirects(t *testing.T) {
	for _, operation := range []string{"codex", "gemini", "claude-helper", "codex-probe", "codex-api-key-probe"} {
		for _, status := range []int{301, 302, 303, 307, 308} {
			for _, target := range []string{"same-origin", "other-origin", "other-host", "malformed"} {
				t.Run(fmt.Sprintf("%s/%d/%s", operation, status, target), func(t *testing.T) {
					var requests, redirected, disclosed atomic.Int64
					const marker = "redirect-location-must-not-be-logged"
					sink := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						redirected.Add(1)
						data, _ := io.ReadAll(r.Body)
						if strings.Contains(string(data), "synthetic-renewal") || r.Header.Get("Authorization") != "" {
							disclosed.Add(1)
						}
						_, _ = io.WriteString(w, `{"access_token":"unselected-response","expires_in":3600}`)
					})
					receiver := httptest.NewServer(sink)
					defer receiver.Close()
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.URL.Path != "/token" {
							sink.ServeHTTP(w, r)
							return
						}
						requests.Add(1)
						if operation == "codex-probe" || operation == "codex-api-key-probe" {
							if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer synthetic-access" {
								t.Error("probe did not exercise the selected access credential")
							}
						} else {
							data, err := io.ReadAll(r.Body)
							if err != nil || r.Method != http.MethodPost || !strings.Contains(string(data), "synthetic-renewal") {
								t.Error("exchange did not exercise the selected refresh credential")
							}
							if operation == "gemini" && !strings.Contains(string(data), "synthetic-secret") {
								t.Error("Gemini request omitted its test client secret")
							}
						}
						location := "/unselected?echo=" + marker
						if target == "other-origin" {
							location = receiver.URL + location
						} else if target == "other-host" {
							location = strings.Replace(receiver.URL, "127.0.0.1", "localhost", 1) + location
						} else if target == "malformed" {
							location = "://" + marker + "%zz"
						}
						w.Header().Set("Location", location)
						w.WriteHeader(status)
						_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
					}))
					defer server.Close()
					err := callTokenEndpointForTest(t, context.Background(), operation, server.URL+"/token")
					if requests.Load() != 1 || redirected.Load() != 0 || disclosed.Load() != 0 {
						t.Errorf("redirect crossed credential boundary: initial=%d redirected=%d sensitive=%d", requests.Load(), redirected.Load(), disclosed.Load())
					}
					if err == nil {
						t.Fatal("redirected endpoint was accepted as the selected token endpoint")
					}
					for _, secret := range []string{marker, "synthetic-renewal", "synthetic-secret", "synthetic-access"} {
						if strings.Contains(err.Error(), secret) {
							t.Error("redirect diagnostic disclosed response or credential data")
						}
					}
					if !strings.Contains(err.Error(), fmt.Sprint(status)) {
						t.Errorf("original redirect status lost: %v", err)
					}
					var rejection *RefreshRejectedError
					if errors.As(err, &rejection) || errors.Is(err, ErrRefreshTokenReused) {
						t.Error("redirect was classified as credential rejection")
					}
					if operation == "codex-probe" {
						var probe *TokenVerifyError
						if !errors.As(err, &probe) || probe.StatusCode != status || probe.Attempts != 1 || probe.Rejected() || probe.Transient() {
							t.Errorf("redirect was not an inconclusive, non-retried probe: %v", err)
						}
					}
				})
			}
		}
	}
}

func TestTokenEndpointsStillAcceptDirectResponses(t *testing.T) {
	for _, operation := range []string{"codex", "gemini", "claude-helper", "codex-probe"} {
		t.Run(operation, func(t *testing.T) {
			var requests atomic.Int64
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				_, _ = io.WriteString(w, `{"access_token":"direct-response","expires_in":3600}`)
			}))
			defer server.Close()
			if err := callTokenEndpointForTest(t, context.Background(), operation, server.URL); err != nil || requests.Load() != 1 {
				t.Fatalf("direct response failed: requests=%d error=%v", requests.Load(), err)
			}
		})
	}
}

func TestTokenEndpointsRefuseHTTPSDowngrade(t *testing.T) {
	for _, operation := range []string{"codex", "gemini", "claude-helper", "codex-probe"} {
		t.Run(operation, func(t *testing.T) {
			var redirected atomic.Int64
			receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				redirected.Add(1)
				_, _ = io.WriteString(w, `{"access_token":"unselected-response"}`)
			}))
			defer receiver.Close()
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", receiver.URL)
				w.WriteHeader(http.StatusTemporaryRedirect)
			}))
			defer server.Close()
			// Trust only the local test server's certificate. Production TLS
			// validation and the caller's selected transport are unchanged.
			old := http.DefaultTransport
			http.DefaultTransport = server.Client().Transport
			t.Cleanup(func() { http.DefaultTransport = old })
			err := callTokenEndpointForTest(t, context.Background(), operation, server.URL)
			if err == nil || redirected.Load() != 0 || !strings.Contains(err.Error(), "307") {
				t.Fatalf("HTTPS token request followed downgrade: redirected=%d error=%v", redirected.Load(), err)
			}
		})
	}
}

func TestRefreshCodexToken(t *testing.T) {
	// Mock server
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			t.Errorf("expected POST, got %s", r.Method)
		}
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("unexpected content type: %s", r.Header.Get("Content-Type"))
		}

		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)

		if body["grant_type"] != "refresh_token" {
			t.Errorf("expected grant_type refresh_token, got %s", body["grant_type"])
		}
		if body["refresh_token"] != "test-refresh-token" {
			t.Errorf("unexpected refresh token: %s", body["refresh_token"])
		}
		if body["client_id"] != CodexClientID {
			t.Errorf("unexpected client id: %s", body["client_id"])
		}

		resp := TokenResponse{
			AccessToken:  "new-access-token",
			RefreshToken: "new-refresh-token",
			ExpiresIn:    3600,
			TokenType:    "Bearer",
		}
		json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	// Override URL
	oldURL := CodexTokenURL
	CodexTokenURL = server.URL
	defer func() { CodexTokenURL = oldURL }()

	// Test
	resp, err := RefreshCodexToken(context.Background(), "test-refresh-token")
	if err != nil {
		t.Fatalf("RefreshCodexToken failed: %v", err)
	}

	if resp.AccessToken != "new-access-token" {
		t.Errorf("expected access token new-access-token, got %s", resp.AccessToken)
	}
	if resp.RefreshToken != "new-refresh-token" {
		t.Errorf("expected refresh token new-refresh-token, got %s", resp.RefreshToken)
	}
	if resp.ExpiresIn != 3600 {
		t.Errorf("expected expires in 3600, got %d", resp.ExpiresIn)
	}
}

func TestUpdateCodexAuth(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "auth.json")

	// Create initial auth file
	initialAuth := map[string]interface{}{
		"access_token":  "old-access",
		"refresh_token": "old-refresh",
		"expires_at":    1500000000,
		"token_type":    "Bearer",
	}
	data, _ := json.Marshal(initialAuth)
	os.WriteFile(path, data, 0600)

	// Update
	newResp := &TokenResponse{
		AccessToken:  "new-access",
		RefreshToken: "new-refresh",
		ExpiresIn:    3600,
	}

	if err := UpdateCodexAuth(path, newResp); err != nil {
		t.Fatalf("UpdateCodexAuth failed: %v", err)
	}

	// Verify
	updatedData, _ := os.ReadFile(path)
	var updatedAuth map[string]interface{}
	json.Unmarshal(updatedData, &updatedAuth)

	if updatedAuth["access_token"] != "new-access" {
		t.Errorf("access_token not updated")
	}
	if updatedAuth["refresh_token"] != "new-refresh" {
		t.Errorf("refresh_token not updated")
	}

	// Check expiry update (should be > initial)
	if val, ok := updatedAuth["expires_at"].(float64); !ok || val <= 1500000000 {
		t.Errorf("expires_at not updated correctly: %v", updatedAuth["expires_at"])
	}
}

func TestUpdateCodexAuth_TokensFormat(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "auth.json")

	initialAuth := map[string]interface{}{
		"tokens": map[string]interface{}{
			"access_token":  "old-access",
			"refresh_token": "old-refresh",
			"expires_at":    1500000000,
		},
		"other_field": "preserve-me",
	}
	data, _ := json.Marshal(initialAuth)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatalf("write auth.json: %v", err)
	}

	newResp := &TokenResponse{
		AccessToken:  "new-access",
		RefreshToken: "new-refresh",
		ExpiresIn:    3600,
	}

	if err := UpdateCodexAuth(path, newResp); err != nil {
		t.Fatalf("UpdateCodexAuth failed: %v", err)
	}

	updatedData, _ := os.ReadFile(path)
	var updatedAuth map[string]interface{}
	json.Unmarshal(updatedData, &updatedAuth)

	tokensRaw, ok := updatedAuth["tokens"]
	if !ok {
		t.Fatalf("tokens missing after update")
	}
	tokens, ok := tokensRaw.(map[string]interface{})
	if !ok {
		t.Fatalf("tokens has unexpected type")
	}

	if tokens["access_token"] != "new-access" {
		t.Errorf("access_token not updated")
	}
	if tokens["refresh_token"] != "new-refresh" {
		t.Errorf("refresh_token not updated")
	}
	if val, ok := tokens["expires_at"].(float64); !ok || val <= 1500000000 {
		t.Errorf("expires_at not updated correctly: %v", tokens["expires_at"])
	}
	if updatedAuth["other_field"] != "preserve-me" {
		t.Errorf("other_field not preserved")
	}
}

// =============================================================================
// RefreshCodexToken Error Path Tests
// =============================================================================

func TestRefreshCodexToken_EmptyRefreshToken(t *testing.T) {
	_, err := RefreshCodexToken(context.Background(), "")
	if err == nil {
		t.Error("RefreshCodexToken should error on empty refresh token")
	}
	if err.Error() != "refresh token is empty" {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestRefreshCodexToken_HTTPError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte("Unauthorized"))
	}))
	defer server.Close()

	oldURL := CodexTokenURL
	CodexTokenURL = server.URL
	defer func() { CodexTokenURL = oldURL }()

	_, err := RefreshCodexToken(context.Background(), "test-token")
	if err == nil {
		t.Error("RefreshCodexToken should error on HTTP 401")
	}
}

func TestRefreshCodexToken_InvalidJSON(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("not valid json"))
	}))
	defer server.Close()

	oldURL := CodexTokenURL
	CodexTokenURL = server.URL
	defer func() { CodexTokenURL = oldURL }()

	_, err := RefreshCodexToken(context.Background(), "test-token")
	if err == nil {
		t.Error("RefreshCodexToken should error on invalid JSON response")
	}
}

// =============================================================================
// VerifyCodexToken Tests
// =============================================================================

func TestVerifyCodexToken(t *testing.T) {
	// Issue #78: every non-200 answer used to collapse into one error that
	// doctor reported as "access token rejected by API". The probe must keep
	// the status, retry transient answers exactly once, and never retry a
	// definitive rejection.
	tests := []struct {
		name         string
		statuses     []int // answers in request order; the last one repeats
		wantErr      bool
		wantStatus   int
		wantAttempts int
		wantRejected bool
		wantTransit  bool
	}{
		{name: "200 accepted", statuses: []int{200}, wantAttempts: 1},
		{name: "204 accepted", statuses: []int{204}, wantAttempts: 1},
		{name: "401 rejected without retry", statuses: []int{401}, wantErr: true, wantStatus: 401, wantAttempts: 1, wantRejected: true},
		{name: "403 is inconclusive without retry", statuses: []int{403}, wantErr: true, wantStatus: 403, wantAttempts: 1},
		{name: "429 then 403 remains inconclusive", statuses: []int{429, 403}, wantErr: true, wantStatus: 403, wantAttempts: 2},
		{name: "429 then 200 recovers", statuses: []int{429, 200}, wantAttempts: 2},
		{name: "503 then 200 recovers", statuses: []int{503, 200}, wantAttempts: 2},
		{name: "500 twice is transient", statuses: []int{500, 500}, wantErr: true, wantStatus: 500, wantAttempts: 2, wantTransit: true},
		{name: "429 then 401 is rejected", statuses: []int{429, 401}, wantErr: true, wantStatus: 401, wantAttempts: 2, wantRejected: true},
		{name: "404 is neither", statuses: []int{404}, wantErr: true, wantStatus: 404, wantAttempts: 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls int
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Errorf("expected GET, got %s", r.Method)
				}
				if got := r.Header.Get("Authorization"); got != "Bearer test-token" {
					t.Errorf("unexpected auth header: %q", got)
				}
				if got := r.Header.Get("Accept"); got != "application/json" {
					t.Errorf("Accept = %q, want application/json", got)
				}
				idx := calls
				if idx >= len(tt.statuses) {
					idx = len(tt.statuses) - 1
				}
				calls++
				w.WriteHeader(tt.statuses[idx])
			}))
			defer server.Close()

			oldURL := CodexVerifyURL
			CodexVerifyURL = server.URL
			defer func() { CodexVerifyURL = oldURL }()

			err := VerifyCodexToken(context.Background(), "test-token")
			if calls != tt.wantAttempts {
				t.Errorf("expected %d request(s), server saw %d", tt.wantAttempts, calls)
			}
			if !tt.wantErr {
				if err != nil {
					t.Fatalf("expected success, got %v", err)
				}
				return
			}
			var verifyErr *TokenVerifyError
			if !errors.As(err, &verifyErr) {
				t.Fatalf("expected *TokenVerifyError, got %T: %v", err, err)
			}
			if verifyErr.StatusCode != tt.wantStatus {
				t.Errorf("StatusCode = %d, want %d", verifyErr.StatusCode, tt.wantStatus)
			}
			if verifyErr.Attempts != tt.wantAttempts {
				t.Errorf("Attempts = %d, want %d", verifyErr.Attempts, tt.wantAttempts)
			}
			if verifyErr.Rejected() != tt.wantRejected {
				t.Errorf("Rejected() = %v, want %v", verifyErr.Rejected(), tt.wantRejected)
			}
			if verifyErr.Transient() != tt.wantTransit {
				t.Errorf("Transient() = %v, want %v", verifyErr.Transient(), tt.wantTransit)
			}
			if !strings.Contains(err.Error(), fmt.Sprintf("status %d", tt.wantStatus)) {
				t.Errorf("error text should name the status: %q", err.Error())
			}
		})
	}
}

// Issue #127: a denied probe request is not proof that the same credential
// cannot run Codex. Keep the status, but never promote an edge HTML response,
// a permission error, or an arbitrary error message into a token verdict.
func TestVerifyCodexTokenForbiddenIsNotARejectedCredential(t *testing.T) {
	for _, body := range []string{
		"",
		"<html>Access denied: response-must-not-be-logged</html>",
		`{"error":{"code":"permission_denied","message":"response-must-not-be-logged"}}`,
		`{"error":{"message":"invalid token: response-must-not-be-logged"}}`,
	} {
		t.Run(fmt.Sprintf("body-length=%d", len(body)), func(t *testing.T) {
			var calls int
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(body))
			}))
			defer server.Close()
			oldURL := CodexVerifyURL
			CodexVerifyURL = server.URL
			defer func() { CodexVerifyURL = oldURL }()

			err := VerifyCodexToken(context.Background(), "synthetic-probe-credential")
			var denied *TokenVerifyError
			if !errors.As(err, &denied) || denied.StatusCode != http.StatusForbidden || denied.Attempts != 1 {
				t.Fatalf("lost denied-probe status: %v", err)
			}
			if denied.Rejected() || denied.Transient() || calls != 1 {
				t.Fatalf("403 became a credential verdict or retry: rejected=%v transient=%v calls=%d", denied.Rejected(), denied.Transient(), calls)
			}
			for _, secret := range []string{"synthetic-probe-credential", "response-must-not-be-logged"} {
				if strings.Contains(err.Error(), secret) {
					t.Fatal("probe error disclosed a credential or response body")
				}
			}
		})
	}
}

func TestProbeCodexAPIKeyUsesReadOnlyEndpointAndStructuredAnswers(t *testing.T) {
	for _, tc := range []struct {
		name     string
		statuses []int
		rejected bool
	}{
		{"accepted", []int{http.StatusNoContent}, false},
		{"rejected", []int{http.StatusUnauthorized}, true},
		{"permission denied is inconclusive", []int{http.StatusForbidden}, false},
		{"transient retry succeeds", []int{http.StatusTooManyRequests, http.StatusOK}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int64
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempt := int(calls.Add(1))
				if r.Method != http.MethodGet || r.URL.Path != "/v1/models" || r.Header.Get("Authorization") != "Bearer synthetic-api-key" {
					t.Error("probe did not send the selected API key to the read-only models endpoint")
				}
				if r.Header.Get("ChatGPT-Account-Id") != "" || !strings.Contains(r.UserAgent(), "coding_agent_account_manager") {
					t.Error("API-key probe borrowed ChatGPT account routing or an unrelated client identity")
				}
				if body, err := io.ReadAll(r.Body); err != nil || len(body) != 0 {
					t.Errorf("read-only probe sent a request body: %v", err)
				}
				if attempt > len(tc.statuses) {
					attempt = len(tc.statuses)
				}
				w.WriteHeader(tc.statuses[attempt-1])
				_, _ = io.WriteString(w, "response-body-must-not-be-disclosed")
			}))
			defer server.Close()
			old := CodexAPIKeyVerifyURL
			CodexAPIKeyVerifyURL = server.URL + "/v1/models"
			t.Cleanup(func() { CodexAPIKeyVerifyURL = old })

			answer, err := ProbeCodexAPIKey(context.Background(), "synthetic-api-key")
			status := tc.statuses[len(tc.statuses)-1]
			if answer == nil || answer.StatusCode != status || answer.Attempts != len(tc.statuses) || calls.Load() != int64(len(tc.statuses)) {
				t.Fatalf("lost actual answer or retry count: %+v, calls=%d", answer, calls.Load())
			}
			if status >= 200 && status < 300 {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			var denied *TokenVerifyError
			if !errors.As(err, &denied) || denied.Rejected() != tc.rejected {
				t.Fatalf("incorrect credential verdict: %v", err)
			}
			for _, secret := range []string{"synthetic-api-key", "response-body-must-not-be-disclosed"} {
				if strings.Contains(err.Error(), secret) {
					t.Fatal("probe disclosed a credential or response body")
				}
			}
		})
	}
}

func TestProbeCodexTokenPreservesSelectedAccount(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer synthetic-access" || r.Header.Get("ChatGPT-Account-Id") != "selected-workspace" {
			t.Error("probe lost the captured access token or selected workspace")
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	old := CodexVerifyURL
	CodexVerifyURL = server.URL
	t.Cleanup(func() { CodexVerifyURL = old })
	answer, err := ProbeCodexToken(context.Background(), "synthetic-access", "selected-workspace")
	if err != nil || answer == nil || answer.StatusCode != http.StatusOK || answer.Attempts != 1 {
		t.Fatalf("lost successful OAuth verification: %+v, %v", answer, err)
	}
}

func TestCodexAPIKeyProbeEndpointGuard(t *testing.T) {
	if CodexAPIKeyVerifyURL != "https://api.openai.com/v1/models" {
		t.Fatalf("unexpected default API-key endpoint: %q", CodexAPIKeyVerifyURL)
	}
	if err := validateTokenEndpoint(CodexAPIKeyVerifyURL, codexAPIKeyVerifyHosts); err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range []string{"https://chatgpt.com/backend-api/wham/usage", "http://api.openai.com/v1/models", "https://api.openai.com.untrusted.invalid/v1/models"} {
		t.Run(endpoint, func(t *testing.T) {
			old := CodexAPIKeyVerifyURL
			CodexAPIKeyVerifyURL = endpoint
			t.Cleanup(func() { CodexAPIKeyVerifyURL = old })
			answer, err := ProbeCodexAPIKey(context.Background(), "synthetic-api-key")
			if err == nil || answer == nil || answer.StatusCode != 0 || answer.Attempts != 0 {
				t.Fatalf("unsafe endpoint was attempted: %+v, %v", answer, err)
			}
		})
	}
}

func TestVerifyCodexToken_TransportFailureCarriesNoStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := server.URL
	server.Close() // connection refused from here on

	oldURL := CodexVerifyURL
	CodexVerifyURL = url
	defer func() { CodexVerifyURL = oldURL }()

	err := VerifyCodexToken(context.Background(), "test-token")
	if err == nil {
		t.Fatal("expected a transport error")
	}
	var verifyErr *TokenVerifyError
	if errors.As(err, &verifyErr) {
		t.Fatalf("transport failure must not be a TokenVerifyError: %v", err)
	}
	if !strings.HasPrefix(err.Error(), "request failed:") {
		t.Errorf("transport failures keep the 'request failed:' prefix, got %q", err.Error())
	}
}

func TestVerifyCodexToken_CancelledDuringBackoff(t *testing.T) {
	var calls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Retry-After", "3")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer server.Close()

	oldURL := CodexVerifyURL
	CodexVerifyURL = server.URL
	defer func() { CodexVerifyURL = oldURL }()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	start := time.Now()
	err := VerifyCodexToken(ctx, "test-token")
	if calls != 1 {
		t.Errorf("expected the retry to be abandoned, server saw %d requests", calls)
	}
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context deadline error, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("cancellation should cut the backoff short, took %s", elapsed)
	}
}

func TestVerifyCodexToken_RefusesNonAllowlistedHost(t *testing.T) {
	oldURL := CodexVerifyURL
	CodexVerifyURL = "https://evil.example.com/v1/me"
	defer func() { CodexVerifyURL = oldURL }()

	err := VerifyCodexToken(context.Background(), "test-token")
	if err == nil || !strings.Contains(err.Error(), "not allowlisted") {
		t.Fatalf("expected allowlist refusal, got %v", err)
	}
}

// Issue #127: the probe has to ask the service that accepts the access token
// of a Codex ChatGPT login. The API platform's /v1/me refuses every such
// token with 403 at its edge, so probing it could never confirm a working
// login (and, while 403 counted as a rejection, it told users to log in
// again). The default is the ChatGPT backend's read-only usage endpoint, it
// must pass the probe's own allowlist, and the old endpoint must not.
func TestCodexVerifyURLTargetsChatGPTBackend(t *testing.T) {
	u, err := url.Parse(CodexVerifyURL)
	if err != nil {
		t.Fatalf("parse CodexVerifyURL: %v", err)
	}
	if u.Scheme != "https" || u.Hostname() != "chatgpt.com" || u.Path != "/backend-api/wham/usage" || u.RawQuery != "" {
		t.Fatalf("CodexVerifyURL = %q, want https://chatgpt.com/backend-api/wham/usage", CodexVerifyURL)
	}
	if err := validateTokenEndpoint(CodexVerifyURL, codexVerifyHosts); err != nil {
		t.Fatalf("default verify endpoint refused by its own allowlist: %v", err)
	}
	if err := validateTokenEndpoint("https://api.openai.com/v1/me", codexVerifyHosts); err == nil {
		t.Fatal("the API platform endpoint, which refuses ChatGPT-login tokens, is still allowlisted for the probe")
	}
}

func TestCodexVerifyBackoff(t *testing.T) {
	tests := []struct {
		header string
		want   time.Duration
	}{
		{"", codexVerifyRetryDelay},
		{"garbage", codexVerifyRetryDelay},
		{"0", codexVerifyRetryDelay},
		{"-5", codexVerifyRetryDelay},
		{"1", time.Second},
		{" 2 ", 2 * time.Second},
		{"120", codexVerifyRetryMax},
		{"Wed, 21 Oct 2015 07:28:00 GMT", codexVerifyRetryDelay},
	}
	for _, tt := range tests {
		if got := codexVerifyBackoff(tt.header); got != tt.want {
			t.Errorf("codexVerifyBackoff(%q) = %s, want %s", tt.header, got, tt.want)
		}
	}
}

// =============================================================================
// UpdateCodexAuth Error Path Tests
// =============================================================================

func TestUpdateCodexAuth_MissingFile(t *testing.T) {
	resp := &TokenResponse{AccessToken: "token"}
	err := UpdateCodexAuth("/nonexistent/path/auth.json", resp)
	if err == nil {
		t.Error("UpdateCodexAuth should error on missing file")
	}
}

func TestUpdateCodexAuth_InvalidJSON(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "auth.json")

	if err := os.WriteFile(path, []byte("not valid json"), 0600); err != nil {
		t.Fatal(err)
	}

	resp := &TokenResponse{AccessToken: "token"}
	err := UpdateCodexAuth(path, resp)
	if err == nil {
		t.Error("UpdateCodexAuth should error on invalid JSON")
	}
}

func TestUpdateCodexAuth_InvalidTokensFormat(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "auth.json")

	// tokens is not a map
	initialAuth := map[string]interface{}{
		"tokens": "not a map",
	}
	data, _ := json.Marshal(initialAuth)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}

	resp := &TokenResponse{AccessToken: "token"}
	err := UpdateCodexAuth(path, resp)
	if err == nil {
		t.Error("UpdateCodexAuth should error on invalid tokens format")
	}
}

func TestUpdateCodexAuth_NoRefreshToken(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "auth.json")

	initialAuth := map[string]interface{}{
		"access_token":  "old-access",
		"refresh_token": "old-refresh",
	}
	data, _ := json.Marshal(initialAuth)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}

	// Response without refresh token
	resp := &TokenResponse{
		AccessToken: "new-access",
		ExpiresIn:   3600,
	}

	if err := UpdateCodexAuth(path, resp); err != nil {
		t.Fatalf("UpdateCodexAuth failed: %v", err)
	}

	updatedData, _ := os.ReadFile(path)
	var updatedAuth map[string]interface{}
	json.Unmarshal(updatedData, &updatedAuth)

	if updatedAuth["access_token"] != "new-access" {
		t.Errorf("access_token not updated")
	}
	if updatedAuth["refresh_token"] != "old-refresh" {
		t.Errorf("refresh_token should be preserved")
	}
}

func TestUpdateCodexAuth_NoExpiresIn(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "auth.json")

	initialAuth := map[string]interface{}{
		"access_token": "old-access",
		"expires_at":   1500000000,
	}
	data, _ := json.Marshal(initialAuth)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}

	// Response without ExpiresIn
	resp := &TokenResponse{
		AccessToken: "new-access",
	}

	if err := UpdateCodexAuth(path, resp); err != nil {
		t.Fatalf("UpdateCodexAuth failed: %v", err)
	}

	updatedData, _ := os.ReadFile(path)
	var updatedAuth map[string]interface{}
	json.Unmarshal(updatedData, &updatedAuth)

	if _, ok := updatedAuth["expires_at"]; ok {
		t.Error("new opaque token inherited the previous token's expiry")
	}
}
