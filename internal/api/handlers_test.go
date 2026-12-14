package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/agent"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	caamdb "github.com/Dicklesworthstone/coding_agent_account_manager/internal/db"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	claudeidentity "github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/keychain"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	caamsync "github.com/Dicklesworthstone/coding_agent_account_manager/internal/sync"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/testutil"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/usage"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/vaulttransfer"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/version"
)

func apiQuotaFixture(t *testing.T, tool string, names ...string) *Handlers {
	t.Helper()
	root := t.TempDir()
	vault := authfile.NewVault(filepath.Join(root, "vault"))
	for _, name := range names {
		path := vault.BackupPath(tool, name, "auth.json")
		body := []byte(`{"auth_mode":"chatgpt","tokens":{"access_token":"synthetic-saved-access","refresh_token":"synthetic-saved-renewal","account_id":"saved-workspace"}}`)
		switch tool {
		case "claude":
			path = vault.BackupPath(tool, name, ".credentials.json")
			body = apiActivationCredentials("saved-quota", time.Now().Add(time.Hour).UnixMilli())
		case "cursor":
			body = []byte(`{"accessToken":"synthetic-saved-access","refreshToken":"synthetic-saved-renewal"}`)
		case "grok":
			body = []byte(`{"key":"synthetic-saved-access","refresh_token":"synthetic-saved-renewal","expires_at":"2099-01-01T00:00:00Z"}`)
		case "agy":
			path = vault.BackupPath(tool, name, "antigravity-oauth-token")
			body = []byte(`{"token":{"access_token":"synthetic-saved-access","refresh_token":"synthetic-saved-renewal","expiry":"2099-01-01T00:00:00Z"}}`)
		}
		writeAPIActivationFile(t, path, body)
	}
	return NewHandlers(vault, health.NewStorage(filepath.Join(root, "health.json")), nil, profile.NewStore(filepath.Join(root, "profiles")))
}

func apiLiveQuotaFixture(t *testing.T, tool string) (*Handlers, authfile.AuthFileSet) {
	t.Helper()
	h := apiQuotaFixture(t, tool, "work")
	root := filepath.Join(filepath.Dir(h.vault.BasePath()), "native")
	t.Setenv("HOME", root)
	t.Setenv("USERPROFILE", root)
	t.Setenv("CODEX_HOME", filepath.Join(root, "codex"))
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(root, "claude"))
	t.Setenv("GEMINI_HOME", filepath.Join(root, "gemini"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "config"))
	files := tools[tool]()
	saved := []byte(`{"auth_mode":"chatgpt","tokens":{"access_token":"synthetic-saved-access","refresh_token":"synthetic-saved-renewal","account_id":"saved-workspace","expires_at":"2000-01-01T00:00:00Z"}}`)
	live := []byte(`{"auth_mode":"chatgpt","tokens":{"access_token":"synthetic-live-access","refresh_token":"synthetic-saved-renewal","account_id":"saved-workspace","expires_at":"2099-01-01T00:00:00Z"}}`)
	if tool == "claude" {
		saved = apiActivationCredentials("synthetic-saved-access", 946684800000)
		live = apiActivationCredentials("synthetic-live-access", 4070908800000)
		writeAPIActivationBinding(t, h.vault.BackupPath(tool, "work", "meta.json"), saved, "work")
	} else if tool == "agy" {
		saved = []byte(`{"token":{"access_token":"synthetic-saved-access","refresh_token":"synthetic-saved-renewal","expiry":"2000-01-01T00:00:00Z"},"id_token_email":"seat@example.invalid"}`)
		live = []byte(`{"token":{"access_token":"synthetic-live-access","refresh_token":"synthetic-saved-renewal","expiry":"2099-01-01T00:00:00Z"},"id_token_email":"seat@example.invalid"}`)
	}
	writeAPIActivationFile(t, h.vault.BackupPath(tool, "work", filepath.Base(files.Files[0].Path)), saved)
	writeAPIActivationFile(t, files.Files[0].Path, live)
	return h, files
}

type apiQuotaTransport func(*http.Request) (*http.Response, error)

func (f apiQuotaTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func setAPIQuotaTransport(t *testing.T, transport apiQuotaTransport) {
	t.Helper()
	previous := http.DefaultTransport
	http.DefaultTransport = transport
	t.Cleanup(func() { http.DefaultTransport = previous })
}

func apiQuotaHTTPResponse(req *http.Request, body string) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: req}
}

func TestQuotaLiveUsesRenewedGrantWithoutMutation(t *testing.T) {
	for _, tool := range []string{"claude", "codex"} {
		t.Run(tool, func(t *testing.T) {
			h, _ := apiLiveQuotaFixture(t, tool)
			isolated, err := h.profiles.Create(tool, "work", "api-key")
			if err != nil {
				t.Fatal(err)
			}
			writeAPIActivationFile(t, filepath.Join(isolated.BasePath, "auth.json"), []byte(`{"api_key":"synthetic-isolated-decoy"}`))
			h.quotaFetch = func(context.Context, *usage.SavedQuotaCredential) (*usage.UsageInfo, error) {
				t.Error("explicit native quota fell back to saved access")
				return nil, errors.New("unexpected saved fetch")
			}
			before, err := vaulttransfer.Capture(filepath.Dir(h.vault.BasePath()))
			if err != nil {
				t.Fatal(err)
			}
			var requests []string
			setAPIQuotaTransport(t, func(req *http.Request) (*http.Response, error) {
				requests = append(requests, req.URL.Path)
				if req.Method != http.MethodGet || req.URL.Scheme != "https" || req.Header.Get("Authorization") != "Bearer synthetic-live-access" {
					t.Error("quota did not use only the selected native access in a read-only request")
				}
				if deadline, ok := req.Context().Deadline(); !ok || time.Until(deadline) > quotaRequestTimeout {
					t.Error("identity or quota work escaped the request deadline")
				}
				if tool == "codex" {
					if req.URL.Host != "chatgpt.com" || req.URL.Path != "/backend-api/wham/usage" || req.Header.Get("ChatGPT-Account-Id") != "saved-workspace" {
						t.Error("native Codex quota lost its fixed endpoint or selected workspace")
					}
					return apiQuotaHTTPResponse(req, `{"rate_limit":{"primary_window":{"used_percent":25,"reset_at":4070908800,"limit_window_seconds":18000}}}`), nil
				}
				if req.URL.Host != "api.anthropic.com" {
					t.Error("native Claude quota used an untrusted endpoint")
				}
				if req.URL.Path == "/api/oauth/profile" {
					return apiQuotaHTTPResponse(req, `{"account":{"uuid":"account-work"},"organization":{"uuid":"organization-work"}}`), nil
				}
				if req.URL.Path != "/api/oauth/usage" {
					t.Error("native quota attempted an unexpected endpoint")
				}
				return apiQuotaHTTPResponse(req, `{"five_hour":{"utilization":25,"resets_at":"2099-01-01T00:00:00Z"}}`), nil
			})
			result, err := h.QueryQuota(context.Background(), QuotaRequest{Source: "vault", CredentialSource: "live", Tool: tool, Profiles: []string{"work"}})
			if err != nil || result == nil || result.Source != "vault" || result.CredentialSource != "live" || result.Tool != tool || len(result.Results) != 1 {
				t.Fatalf("native quota response lost its source: %+v, %v", result, err)
			}
			row := result.Results[0]
			if row.Profile != "work" || row.Status != "ok" || row.HeadroomPercent == nil || *row.HeadroomPercent != 75 || len(row.Windows) != 1 || row.Windows[0].UsedPercent == nil || *row.Windows[0].UsedPercent != 25 || row.Windows[0].ResetsAt == "" {
				t.Fatalf("renewed native quota was not measured: %+v", row)
			}
			wantCalls := 1
			if tool == "claude" {
				wantCalls = 2
			}
			if len(requests) != wantCalls || before.Check() != nil {
				t.Fatalf("quota contacted extra endpoints or wrote saved/native/health state: %v", requests)
			}
			encoded, err := json.Marshal(result)
			if err != nil || bytes.Contains(encoded, []byte("synthetic-")) || bytes.Contains(encoded, []byte("saved-workspace")) || bytes.Contains(encoded, []byte(h.vault.BasePath())) {
				t.Fatal("native quota response disclosed credentials or local paths")
			}
		})
	}
}

func TestQuotaLiveRejectsUnprovenOrUnsupportedNativeSources(t *testing.T) {
	for _, tc := range []struct {
		name, tool, change, status, code string
		identityCalls                    int
	}{
		{"different renewal grant", "codex", "renewal", "unavailable", "credential_mismatch", 0},
		{"different selected workspace", "codex", "workspace", "unavailable", "credential_mismatch", 0},
		{"Codex selected API key", "codex", "key", "unsupported", "authentication_unsupported", 0},
		{"Codex keyring policy", "codex", "keyring", "unsupported", "authentication_unsupported", 0},
		{"Codex custom backend", "codex", "endpoint", "unsupported", "authentication_unsupported", 0},
		{"Codex expired access", "codex", "expired", "unavailable", "credential_expired", 0},
		{"Claude selected API key", "claude", "key", "unsupported", "authentication_unsupported", 0},
		{"Claude credential helper", "claude", "helper", "unsupported", "authentication_unsupported", 0},
		{"Claude custom backend", "claude", "endpoint", "unsupported", "authentication_unsupported", 0},
		{"Claude expired access", "claude", "expired", "unavailable", "credential_expired", 0},
		{"Claude missing ownership proof", "claude", "proof", "unavailable", "credential_mismatch", 0},
		{"Claude different organization", "claude", "organization", "unavailable", "credential_mismatch", 1},
		{"missing native authority", "codex", "missing native", "unsupported", "authentication_unsupported", 0},
		{"isolated names cannot replace vault ownership", "codex", "missing saved", "unavailable", "credential_unavailable", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, files := apiLiveQuotaFixture(t, tc.tool)
			nativePath := files.Files[0].Path
			body, err := os.ReadFile(nativePath)
			if err != nil {
				t.Fatal(err)
			}
			switch tc.change {
			case "renewal":
				writeAPIActivationFile(t, nativePath, bytes.ReplaceAll(body, []byte("synthetic-saved-renewal"), []byte("synthetic-other-renewal")))
			case "workspace":
				writeAPIActivationFile(t, nativePath, bytes.ReplaceAll(body, []byte("saved-workspace"), []byte("different-workspace")))
			case "key":
				if tc.tool == "codex" {
					writeAPIActivationFile(t, nativePath, []byte(`{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-selected-key","tokens":{"access_token":"synthetic-ignored-cached-access","refresh_token":"synthetic-saved-renewal","account_id":"saved-workspace"}}`))
				} else {
					writeAPIActivationFile(t, filepath.Join(filepath.Dir(nativePath), "settings.json"), []byte(`{"env":{"ANTHROPIC_API_KEY":"synthetic-selected-key"}}`))
				}
			case "keyring":
				writeAPIActivationFile(t, filepath.Join(filepath.Dir(nativePath), "config.toml"), []byte("cli_auth_credentials_store = \"keyring\"\n"))
			case "helper":
				writeAPIActivationFile(t, filepath.Join(filepath.Dir(nativePath), "settings.json"), []byte(`{"apiKeyHelper":"must-not-run"}`))
			case "endpoint":
				if tc.tool == "codex" {
					writeAPIActivationFile(t, filepath.Join(filepath.Dir(nativePath), "config.toml"), []byte("chatgpt_base_url = \"https://untrusted.example.test\"\n"))
				} else {
					writeAPIActivationFile(t, filepath.Join(filepath.Dir(nativePath), "settings.json"), []byte(`{"env":{"ANTHROPIC_BASE_URL":"https://untrusted.example.test"}}`))
				}
			case "expired":
				if tc.tool == "codex" {
					writeAPIActivationFile(t, nativePath, bytes.ReplaceAll(body, []byte("2099-01-01"), []byte("2000-01-01")))
				} else {
					writeAPIActivationFile(t, nativePath, apiActivationCredentials("synthetic-live-access", 946684800000))
				}
			case "proof":
				writeAPIActivationFile(t, h.vault.BackupPath(tc.tool, "work", "meta.json"), []byte(`{}`))
			case "missing native":
				if err := os.Rename(nativePath, nativePath+".previous"); err != nil {
					t.Fatal(err)
				}
			case "missing saved":
				dir := filepath.Dir(h.vault.BackupPath(tc.tool, "work", "auth.json"))
				if err := os.Rename(dir, dir+"-previous"); err != nil {
					t.Fatal(err)
				}
				isolated, err := h.profiles.Create(tc.tool, "work", "oauth")
				if err != nil {
					t.Fatal(err)
				}
				writeAPIActivationFile(t, filepath.Join(isolated.BasePath, "codex_home", "auth.json"), body)
			}
			t.Setenv("OPENAI_API_KEY", "synthetic-ambient-key")
			t.Setenv("ANTHROPIC_API_KEY", "synthetic-ambient-key")
			t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "synthetic-ambient-access")
			before, err := vaulttransfer.Capture(filepath.Dir(h.vault.BasePath()))
			if err != nil {
				t.Fatal(err)
			}
			requests := 0
			setAPIQuotaTransport(t, func(req *http.Request) (*http.Response, error) {
				requests++
				if tc.change != "organization" || req.URL.Host != "api.anthropic.com" || req.URL.Path != "/api/oauth/profile" || req.Header.Get("Authorization") != "Bearer synthetic-live-access" {
					t.Error("unusable native source reached quota, refresh or unrelated identity work")
					return nil, errors.New("synthetic-provider-secret")
				}
				return apiQuotaHTTPResponse(req, `{"account":{"uuid":"account-work"},"organization":{"uuid":"another-organization"}}`), nil
			})
			h.quotaFetch = func(context.Context, *usage.SavedQuotaCredential) (*usage.UsageInfo, error) {
				t.Error("rejected native source fell back to the saved login")
				return nil, errors.New("synthetic-saved-secret")
			}
			result, err := h.QueryQuota(context.Background(), QuotaRequest{Source: "vault", CredentialSource: "live", Tool: tc.tool, Profiles: []string{"work"}})
			if err != nil || result == nil || result.CredentialSource != "live" || len(result.Results) != 1 {
				t.Fatalf("invalid native result: %+v, %v", result, err)
			}
			row := result.Results[0]
			if row.Status != tc.status || row.Code != tc.code || row.HeadroomPercent != nil || len(row.Windows) != 0 || requests != tc.identityCalls {
				t.Fatalf("native failure was not isolated: %+v, requests=%d", row, requests)
			}
			encoded, err := json.Marshal(result)
			if err != nil || bytes.Contains(encoded, []byte("synthetic-")) || before.Check() != nil {
				t.Fatal("rejected quota disclosed credentials or wrote native/saved state")
			}
		})
	}
}

func TestQuotaCredentialSourceNeverFallsBack(t *testing.T) {
	for _, source := range []string{"", "saved", "live"} {
		for _, status := range []int{http.StatusOK, http.StatusUnauthorized} {
			t.Run(fmt.Sprintf("source=%s/status=%d", source, status), func(t *testing.T) {
				h, _ := apiLiveQuotaFixture(t, "codex")
				before, err := vaulttransfer.Capture(filepath.Dir(h.vault.BasePath()))
				if err != nil {
					t.Fatal(err)
				}
				wantSource, wantToken := "saved", "Bearer synthetic-saved-access"
				if source == "live" {
					wantSource, wantToken = "live", "Bearer synthetic-live-access"
				}
				requests := 0
				setAPIQuotaTransport(t, func(req *http.Request) (*http.Response, error) {
					requests++
					if req.Method != http.MethodGet || req.URL.Host != "chatgpt.com" || req.URL.Path != "/backend-api/wham/usage" || req.Header.Get("Authorization") != wantToken {
						t.Error("quota used a different source or attempted renewal")
					}
					response := apiQuotaHTTPResponse(req, `{"rate_limit":{"primary_window":{"used_percent":60,"reset_at":4070908800,"limit_window_seconds":18000}}}`)
					if status != http.StatusOK {
						response = apiQuotaHTTPResponse(req, `{"error":"synthetic-provider-secret"}`)
					}
					response.StatusCode = status
					return response, nil
				})
				result, err := h.QueryQuota(context.Background(), QuotaRequest{Source: "vault", CredentialSource: source, Tool: "codex", Profiles: []string{"work"}})
				if err != nil || result == nil || result.Source != "vault" || result.CredentialSource != wantSource || len(result.Results) != 1 || requests != 1 {
					t.Fatalf("quota source was not explicit and stable: %+v, %v, requests=%d", result, err, requests)
				}
				row := result.Results[0]
				if status == http.StatusOK {
					if row.Status != "ok" || row.HeadroomPercent == nil || *row.HeadroomPercent != 40 {
						t.Fatalf("selected source not measured: %+v", row)
					}
				} else if row.Status != "unavailable" || row.HeadroomPercent != nil || len(row.Windows) != 0 {
					t.Fatalf("rejected access retained quota: %+v", row)
				}
				encoded, err := json.Marshal(result)
				if err != nil || bytes.Contains(encoded, []byte("synthetic-")) || before.Check() != nil {
					t.Fatal("selected source failure disclosed credentials or mutated stored state")
				}
			})
		}
	}
}

func TestQuotaLiveDiscardsChangedSourcesDuringIdentityAndQuota(t *testing.T) {
	for _, tool := range []string{"claude", "codex"} {
		for _, change := range []string{"saved credentials", "saved directory", "native credentials", "native policy"} {
			for _, phase := range []string{"identity", "quota"} {
				if tool == "codex" && phase == "identity" {
					continue
				}
				t.Run(tool+"/"+change+"/"+phase, func(t *testing.T) {
					h, files := apiLiveQuotaFixture(t, tool)
					requests := 0
					setAPIQuotaTransport(t, func(req *http.Request) (*http.Response, error) {
						requests++
						identityRequest := req.URL.Path == "/api/oauth/profile"
						if identityRequest == (phase == "identity") {
							path := files.Files[0].Path
							switch change {
							case "saved credentials":
								path = h.vault.BackupPath(tool, "work", filepath.Base(path))
								writeAPIActivationFile(t, path, []byte(`{"token":"synthetic-new-saved-account"}`))
							case "saved directory":
								dir := filepath.Dir(h.vault.BackupPath(tool, "work", filepath.Base(path)))
								if err := os.Rename(dir, dir+"-previous"); err != nil {
									return nil, err
								}
								writeAPIActivationFile(t, filepath.Join(dir, filepath.Base(path)), []byte(`{"token":"synthetic-new-saved-account"}`))
							case "native credentials":
								writeAPIActivationFile(t, path, []byte(`{"token":"synthetic-new-native-account"}`))
							case "native policy":
								if tool == "codex" {
									writeAPIActivationFile(t, filepath.Join(filepath.Dir(path), "config.toml"), []byte("cli_auth_credentials_store = \"keyring\"\n"))
								} else {
									writeAPIActivationFile(t, filepath.Join(filepath.Dir(path), "settings.json"), []byte(`{"apiKeyHelper":"must-not-run"}`))
								}
							}
						}
						if identityRequest {
							return apiQuotaHTTPResponse(req, `{"account":{"uuid":"account-work"},"organization":{"uuid":"organization-work"}}`), nil
						}
						if tool == "codex" {
							return apiQuotaHTTPResponse(req, `{"rate_limit":{"primary_window":{"used_percent":0,"reset_at":4070908800,"limit_window_seconds":18000}}}`), nil
						}
						return apiQuotaHTTPResponse(req, `{"five_hour":{"utilization":0,"resets_at":"2099-01-01T00:00:00Z"}}`), nil
					})
					result, err := h.QueryQuota(context.Background(), QuotaRequest{Source: "vault", CredentialSource: "live", Tool: tool, Profiles: []string{"work"}})
					if err != nil || result == nil || len(result.Results) != 1 {
						t.Fatalf("quota response missing: %+v, %v", result, err)
					}
					wantCalls := 1
					if tool == "claude" && phase == "quota" {
						wantCalls = 2
					}
					row := result.Results[0]
					if row.Status != "changed" || row.Code != "credential_changed" || row.HeadroomPercent != nil || len(row.Windows) != 0 || requests != wantCalls {
						t.Fatalf("changed source retained quota or continued after identity drift: %+v, requests=%d", row, requests)
					}
				})
			}
		}
	}
}

func TestQuotaLiveIdentitySharesSlotsAndQueuedCancellation(t *testing.T) {
	h, _ := apiLiveQuotaFixture(t, "claude")
	before, err := vaulttransfer.Capture(filepath.Dir(h.vault.BasePath()))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered := make(chan string, quotaConcurrency)
	var savedCalls, identityCalls, quotaCalls atomic.Int32
	h.quotaFetch = func(ctx context.Context, _ *usage.SavedQuotaCredential) (*usage.UsageInfo, error) {
		savedCalls.Add(1)
		entered <- "saved"
		<-ctx.Done()
		return nil, ctx.Err()
	}
	setAPIQuotaTransport(t, func(req *http.Request) (*http.Response, error) {
		if req.URL.Path != "/api/oauth/profile" {
			quotaCalls.Add(1)
			return nil, errors.New("quota must not run after canceled ownership verification")
		}
		identityCalls.Add(1)
		if deadline, ok := req.Context().Deadline(); !ok || time.Until(deadline) > 5*time.Second {
			t.Error("native identity verification lost its bounded context")
		}
		entered <- "live"
		<-req.Context().Done()
		return nil, req.Context().Err()
	})
	done := make(chan *QuotaResponse, quotaConcurrency)
	for _, source := range []string{"saved", "live", "saved", "live"} {
		go func(source string) {
			response, _ := h.QueryQuota(ctx, QuotaRequest{Source: "vault", CredentialSource: source, Tool: "claude", Profiles: []string{"work"}})
			done <- response
		}(source)
	}
	for range quotaConcurrency {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("saved and native requests did not fill shared slots")
		}
	}
	queued, cancelQueued := context.WithCancel(context.Background())
	defer cancelQueued()
	timer := time.AfterFunc(25*time.Millisecond, cancelQueued)
	defer timer.Stop()
	result, err := h.QueryQuota(queued, QuotaRequest{Source: "vault", CredentialSource: "live", Tool: "claude", Profiles: []string{"work"}})
	if err != nil || result == nil || result.CredentialSource != "live" || len(result.Results) != 1 || result.Results[0].Code != "quota_canceled" || result.Results[0].HeadroomPercent != nil {
		t.Fatalf("queued native request did not cancel: %+v, %v", result, err)
	}
	if savedCalls.Load() != 2 || identityCalls.Load() != 2 || quotaCalls.Load() != 0 || len(h.quotaSlots) != quotaConcurrency {
		t.Fatalf("native identity escaped shared slot limit: saved=%d identity=%d quota=%d slots=%d", savedCalls.Load(), identityCalls.Load(), quotaCalls.Load(), len(h.quotaSlots))
	}
	cancel()
	for range quotaConcurrency {
		select {
		case result := <-done:
			if result == nil || len(result.Results) != 1 || result.Results[0].Code != "quota_canceled" || result.Results[0].HeadroomPercent != nil || len(result.Results[0].Windows) != 0 {
				t.Fatalf("canceled identity/provider work retained a measurement: %+v", result)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("cancellation did not join native identity and saved provider work")
		}
	}
	if len(h.quotaSlots) != 0 || quotaCalls.Load() != 0 || before.Check() != nil {
		t.Fatal("cancellation leaked provider slots, continued to quota, or wrote source state")
	}
}

func TestQuotaMeasuresSelectedVaultWithoutMutation(t *testing.T) {
	for _, tool := range []string{"claude", "codex", "grok", "cursor", "agy"} {
		t.Run(tool, func(t *testing.T) {
			h := apiQuotaFixture(t, tool, "work")
			before, err := vaulttransfer.Capture(filepath.Dir(h.vault.BasePath()))
			if err != nil {
				t.Fatal(err)
			}
			h.quotaFetch = func(context.Context, *usage.SavedQuotaCredential) (*usage.UsageInfo, error) {
				return &usage.UsageInfo{Provider: tool, QuotaStatus: usage.QuotaOK, FetchedAt: time.Now(),
					PrimaryWindow:   &usage.UsageWindow{UsedPercent: 20, Utilization: .2},
					SecondaryWindow: &usage.UsageWindow{UsedPercent: 45, Utilization: .45},
					ScopedWindows:   []*usage.UsageWindow{{UsedPercent: 95, Utilization: .95, Label: "Opus", ModelID: "claude-opus", ResetsAt: time.Now().Add(time.Hour)}},
				}, nil
			}
			result, err := h.QueryQuota(context.Background(), QuotaRequest{Source: "vault", Tool: tool, Profiles: []string{"work"}})
			if err != nil || result.Source != "vault" || result.CredentialSource != "saved" || result.Tool != tool || len(result.Results) != 1 {
				t.Fatalf("quota = %+v, %v", result, err)
			}
			row := result.Results[0]
			if row.Status != "ok" || row.HeadroomPercent == nil || *row.HeadroomPercent != 5 || len(row.Windows) != 3 || row.Windows[2].UsedPercent == nil || *row.Windows[2].UsedPercent != 95 || row.Windows[2].ResetsAt == "" {
				t.Fatalf("scoped limit missing: %+v", row)
			}
			encoded, err := json.Marshal(result)
			if err != nil || bytes.Contains(encoded, []byte("synthetic-")) || bytes.Contains(encoded, []byte("saved-workspace")) {
				t.Fatal("quota response leaked credential data")
			}
			if err := before.Check(); err != nil {
				t.Fatalf("read-only quota mutated local state: %v", err)
			}
		})
	}
}

func apiIsolatedQuotaFixture(t *testing.T, tool string, names ...string) *Handlers {
	t.Helper()
	h := apiQuotaFixture(t, tool, names...)
	root := filepath.Dir(h.vault.BasePath())
	t.Setenv("HOME", filepath.Join(root, "native"))
	t.Setenv("USERPROFILE", filepath.Join(root, "native"))
	t.Setenv("CODEX_HOME", filepath.Join(root, "native", "codex"))
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(root, "native", "claude"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "native", "config"))
	t.Setenv("CAAM_KEYCHAIN", "0")
	for _, name := range names {
		registered, err := h.profiles.Create(tool, name, "oauth")
		if err != nil {
			t.Fatal(err)
		}
		var path string
		var data []byte
		switch tool {
		case "claude":
			path = filepath.Join(registered.XDGConfigPath(), "claude-code", ".credentials.json")
			data = apiActivationCredentials("synthetic-isolated-access", time.Now().Add(time.Hour).UnixMilli())
		case "codex":
			path = filepath.Join(registered.CodexHomePath(), "auth.json")
			data = []byte(`{"auth_mode":"chatgpt","tokens":{"access_token":"synthetic-isolated-access","refresh_token":"synthetic-isolated-renewal","account_id":"isolated-workspace","expires_at":"2099-01-01T00:00:00Z"}}`)
		case "cursor":
			home := registered.HomePath()
			path = authfile.ResolveCursorPaths(home, runtime.GOOS, func(key string) string {
				switch key {
				case "XDG_CONFIG_HOME":
					return filepath.Join(home, ".config")
				case "CURSOR_CONFIG_DIR":
					return filepath.Join(home, ".cursor")
				case "APPDATA":
					return filepath.Join(home, "AppData", "Roaming")
				}
				return ""
			}).AuthFile
			data = []byte(`{"accessToken":"synthetic-isolated-access","refreshToken":"synthetic-isolated-renewal"}`)
		case "grok":
			path = filepath.Join(registered.HomePath(), ".grok", "auth.json")
			data = []byte(`{"key":"synthetic-isolated-access","refresh_token":"synthetic-isolated-renewal","expires_at":"2099-01-01T00:00:00Z"}`)
		case "agy":
			path = filepath.Join(registered.HomePath(), ".gemini", "antigravity-cli", "antigravity-oauth-token")
			data = []byte(`{"token":{"access_token":"synthetic-isolated-access","refresh_token":"synthetic-isolated-renewal","expiry":"2099-01-01T00:00:00Z"}}`)
		default:
			t.Fatalf("unsupported isolated quota fixture %q", tool)
		}
		writeAPIActivationFile(t, path, data)
	}
	return h
}

func TestQuotaIsolatedUsesExplicitRegistrationWithoutMutation(t *testing.T) {
	for _, tool := range []string{"claude", "codex", "grok", "cursor", "agy"} {
		t.Run(tool, func(t *testing.T) {
			h := apiIsolatedQuotaFixture(t, tool, "work")
			before, err := vaulttransfer.Capture(filepath.Dir(h.vault.BasePath()))
			if err != nil {
				t.Fatal(err)
			}
			var isolatedCalls, savedCalls int
			h.isolatedQuotaFetch = func(ctx context.Context, source *usage.IsolatedQuotaCredential) (*usage.UsageInfo, error) {
				isolatedCalls++
				if err := source.Check(); err != nil {
					t.Errorf("isolated source invalid at fetch: %v", err)
				}
				if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > 15*time.Second {
					t.Error("isolated quota did not inherit the shared request deadline")
				}
				return &usage.UsageInfo{Provider: tool, QuotaStatus: usage.QuotaOK, Source: usage.SourceAPI, FetchedAt: time.Now(), PrimaryWindow: &usage.UsageWindow{UsedPercent: 25, Utilization: .25}}, nil
			}
			h.quotaFetch = func(context.Context, *usage.SavedQuotaCredential) (*usage.UsageInfo, error) {
				savedCalls++
				return &usage.UsageInfo{Provider: tool, QuotaStatus: usage.QuotaOK, Source: usage.SourceAPI, FetchedAt: time.Now(), PrimaryWindow: &usage.UsageWindow{UsedPercent: 80, Utilization: .8}}, nil
			}
			response, err := h.QueryQuota(context.Background(), QuotaRequest{Source: "isolated", Tool: tool, Profiles: []string{"work"}})
			if err != nil || response == nil || len(response.Results) != 1 {
				t.Fatalf("isolated quota = %+v, %v", response, err)
			}
			row := response.Results[0]
			if response.Source != "isolated" || response.CredentialSource != "isolated" || row.Profile != "work" || row.Status != "ok" || row.HeadroomPercent == nil || *row.HeadroomPercent != 75 || isolatedCalls != 1 || savedCalls != 0 {
				t.Fatalf("isolated request mixed source namespaces: %+v", response)
			}
			saved, err := h.QueryQuota(context.Background(), QuotaRequest{Source: "vault", Tool: tool, Profiles: []string{"work"}})
			if err != nil || saved == nil || len(saved.Results) != 1 || saved.Source != "vault" || saved.CredentialSource != "saved" || saved.Results[0].HeadroomPercent == nil || *saved.Results[0].HeadroomPercent != 20 || isolatedCalls != 1 || savedCalls != 1 {
				t.Fatalf("same-named saved quota was not independent: %+v, %v", saved, err)
			}
			if err := before.Check(); err != nil {
				t.Fatalf("quota changed registered or saved account state: %v", err)
			}
		})
	}
}

func TestQuotaIsolatedClaudeFetchesSelectedGrantAndResetCredits(t *testing.T) {
	h := apiIsolatedQuotaFixture(t, "claude", "work")
	writeAPIActivationFile(t, tools["claude"]().Files[0].Path, apiActivationCredentials("synthetic-native-decoy", time.Now().Add(time.Hour).UnixMilli()))
	before, err := vaulttransfer.Capture(filepath.Dir(h.vault.BasePath()))
	if err != nil {
		t.Fatal(err)
	}
	var calls int
	setAPIQuotaTransport(t, func(req *http.Request) (*http.Response, error) {
		calls++
		if req.Method != http.MethodGet || req.URL.Host != "api.anthropic.com" || req.URL.Path != "/api/oauth/usage" || req.Header.Get("Authorization") != "Bearer synthetic-isolated-access" {
			t.Error("isolated quota contacted the wrong endpoint or selected another account")
		}
		return apiQuotaHTTPResponse(req, `{"five_hour":{"utilization":30},"seven_day":{"utilization":50},"cedar_ember":{"eligible":true,"grants":[{"id":"private-reset-handle","resets_left":1,"paused":false,"clears":["five_hour"]}]}}`), nil
	})
	response, err := h.QueryQuota(context.Background(), QuotaRequest{Source: "isolated", CredentialSource: "isolated", Tool: "claude", Profiles: []string{"work"}})
	if err != nil || response == nil || len(response.Results) != 1 {
		t.Fatalf("isolated quota = %+v, %v", response, err)
	}
	row := response.Results[0]
	if row.Status != "ok" || row.HeadroomPercent == nil || *row.HeadroomPercent != 50 || row.ResetCredits == nil || row.ResetCredits.AvailableCount != 1 || calls != 1 {
		t.Fatalf("isolated quota did not preserve its measured windows and reset inventory: %+v", row)
	}
	encoded, err := json.Marshal(response)
	if err != nil || bytes.Contains(encoded, []byte("synthetic-")) || bytes.Contains(encoded, []byte("private-reset-handle")) || bytes.Contains(encoded, []byte(h.profiles.BasePath())) {
		t.Fatal("isolated quota exposed credentials, raw reset handles, or source paths")
	}
	if err := before.Check(); err != nil {
		t.Fatalf("isolated quota mutated local state: %v", err)
	}
}

func TestQuotaIsolatedNeverFallsBackAndRejectsMixedSources(t *testing.T) {
	for _, scenario := range []string{"missing registration", "missing credential", "locked", "expired", "API key", "no explicit store"} {
		t.Run(scenario, func(t *testing.T) {
			h := apiIsolatedQuotaFixture(t, "codex", "work")
			directory := h.profiles.ProfilePath("codex", "work")
			wantStatus, wantCode := "unavailable", "credential_unavailable"
			switch scenario {
			case "missing registration":
				writeAPIActivationFile(t, filepath.Join(directory, "profile.json"), []byte(`{"private":"invalid-registration"}`))
			case "missing credential":
				if err := os.Rename(filepath.Join(directory, "codex_home", "auth.json"), filepath.Join(directory, "retained-auth.json")); err != nil {
					t.Fatal(err)
				}
			case "locked":
				writeAPIActivationFile(t, filepath.Join(directory, ".lock"), []byte("private-session-owner"))
				wantCode = "credential_locked"
			case "expired":
				writeAPIActivationFile(t, filepath.Join(directory, "codex_home", "auth.json"), []byte(`{"auth_mode":"chatgpt","tokens":{"access_token":"synthetic-expired","refresh_token":"synthetic-renewal","account_id":"isolated-workspace","expires_at":"2000-01-01T00:00:00Z"}}`))
				wantCode = "credential_expired"
			case "API key":
				writeAPIActivationFile(t, filepath.Join(directory, "codex_home", "auth.json"), []byte(`{"auth_mode":"apikey","OPENAI_API_KEY":"private-key"}`))
				wantStatus, wantCode = "unsupported", "authentication_unsupported"
			case "no explicit store":
				h.profiles = nil
			}
			var fetches int
			h.quotaFetch = func(context.Context, *usage.SavedQuotaCredential) (*usage.UsageInfo, error) {
				fetches++
				return nil, errors.New("private-saved-fallback")
			}
			h.isolatedQuotaFetch = func(context.Context, *usage.IsolatedQuotaCredential) (*usage.UsageInfo, error) {
				fetches++
				return nil, errors.New("private-isolated-fetch")
			}
			response, err := h.QueryQuota(context.Background(), QuotaRequest{Source: "isolated", Tool: "codex", Profiles: []string{"work"}})
			if err != nil || response == nil || len(response.Results) != 1 {
				t.Fatalf("isolated quota = %+v, %v", response, err)
			}
			row := response.Results[0]
			if row.Status != wantStatus || row.Code != wantCode || row.HeadroomPercent != nil || row.ResetCredits != nil || len(row.Windows) != 0 || fetches != 0 {
				t.Fatalf("failed isolated capture used unrelated credentials or measurements: %+v, fetches=%d", row, fetches)
			}
			encoded, _ := json.Marshal(response)
			if bytes.Contains(encoded, []byte("private-")) || bytes.Contains(encoded, []byte("synthetic-")) || bytes.Contains(encoded, []byte(directory)) {
				t.Fatal("isolated source failure exposed private diagnostics")
			}
		})
	}
	h := apiIsolatedQuotaFixture(t, "codex", "work")
	for _, request := range []QuotaRequest{
		{Source: "isolated", CredentialSource: "saved", Tool: "codex", Profiles: []string{"work"}},
		{Source: "isolated", CredentialSource: "live", Tool: "codex", Profiles: []string{"work"}},
		{Source: "vault", CredentialSource: "isolated", Tool: "codex", Profiles: []string{"work"}},
		{CredentialSource: "isolated", Tool: "codex", Profiles: []string{"work"}},
		{Source: "isolated", Tool: "gemini", Profiles: []string{"work"}},
	} {
		if response, err := h.QueryQuota(context.Background(), request); !errors.Is(err, errInvalidQuotaRequest) || response != nil {
			t.Fatalf("mixed or unsupported namespace accepted: %+v => %+v, %v", request, response, err)
		}
	}
}

func TestQuotaIsolatedDiscardsChangesAndCanceledMeasurements(t *testing.T) {
	for _, scenario := range []string{"credential", "registration", "selector", "session lock", "canceled"} {
		t.Run(scenario, func(t *testing.T) {
			h := apiIsolatedQuotaFixture(t, "claude", "work")
			directory := h.profiles.ProfilePath("claude", "work")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			h.isolatedQuotaFetch = func(context.Context, *usage.IsolatedQuotaCredential) (*usage.UsageInfo, error) {
				switch scenario {
				case "credential":
					writeAPIActivationFile(t, filepath.Join(directory, "xdg_config", "claude-code", ".credentials.json"), apiActivationCredentials("synthetic-replaced", time.Now().Add(time.Hour).UnixMilli()))
				case "registration":
					writeAPIActivationFile(t, filepath.Join(directory, "profile.json"), []byte(`{"private":"registration-replaced"}`))
				case "selector":
					writeAPIActivationFile(t, filepath.Join(directory, "xdg_config", "claude-code", "settings.json"), []byte(`{"env":{"ANTHROPIC_API_KEY":"private-new-selector"}}`))
				case "session lock":
					writeAPIActivationFile(t, filepath.Join(directory, ".lock"), []byte("private-new-session"))
				case "canceled":
					cancel()
				}
				return &usage.UsageInfo{Provider: "claude", PrimaryWindow: &usage.UsageWindow{UsedPercent: 20, Utilization: .2}, ResetCredits: &usage.ResetCreditInfo{Eligible: true, Grants: []usage.ResetCreditGrant{{Kind: usage.ResetCreditFull, ResetsLeft: 1}}}}, nil
			}
			response, err := h.QueryQuota(ctx, QuotaRequest{Source: "isolated", Tool: "claude", Profiles: []string{"work"}})
			if err != nil || response == nil || len(response.Results) != 1 {
				t.Fatalf("isolated quota = %+v, %v", response, err)
			}
			row := response.Results[0]
			wantCode := "credential_changed"
			if scenario == "canceled" {
				wantCode = "quota_canceled"
			}
			if row.Code != wantCode || row.Status == "ok" || row.HeadroomPercent != nil || row.ResetCredits != nil || len(row.Windows) != 0 {
				t.Fatalf("isolated measurement survived its source or request: %+v", row)
			}
		})
	}
}

func TestQuotaIsolatedSharesSlotsAndQueuedCancellationWithVault(t *testing.T) {
	names := []string{"one", "two", "three", "four"}
	h := apiIsolatedQuotaFixture(t, "codex", names...)
	entered := make(chan struct{}, 4)
	release := make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	h.isolatedQuotaFetch = func(ctx context.Context, _ *usage.IsolatedQuotaCredential) (*usage.UsageInfo, error) {
		entered <- struct{}{}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-release:
			return &usage.UsageInfo{Provider: "codex", PrimaryWindow: &usage.UsageWindow{UsedPercent: 20, Utilization: .2}}, nil
		}
	}
	var savedCalls atomic.Int32
	h.quotaFetch = func(context.Context, *usage.SavedQuotaCredential) (*usage.UsageInfo, error) {
		savedCalls.Add(1)
		return &usage.UsageInfo{Provider: "codex", PrimaryWindow: &usage.UsageWindow{}}, nil
	}
	isolatedDone := make(chan *QuotaResponse, 1)
	go func() {
		response, _ := h.QueryQuota(context.Background(), QuotaRequest{Source: "isolated", Tool: "codex", Profiles: names})
		isolatedDone <- response
	}()
	for range names {
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("isolated quota did not fill shared concurrency slots")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	savedDone := make(chan *QuotaResponse, 1)
	go func() {
		response, _ := h.QueryQuota(ctx, QuotaRequest{Source: "vault", Tool: "codex", Profiles: []string{"one"}})
		savedDone <- response
	}()
	cancel()
	select {
	case response := <-savedDone:
		if response == nil || len(response.Results) != 1 || response.Results[0].Code != "quota_canceled" || response.Results[0].HeadroomPercent != nil || savedCalls.Load() != 0 {
			t.Fatalf("queued saved request bypassed shared isolated slots or cancellation: %+v", response)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("queued request did not honor cancellation while isolated quota occupied slots")
	}
	releaseOnce.Do(func() { close(release) })
	select {
	case response := <-isolatedDone:
		if response == nil || len(response.Results) != len(names) {
			t.Fatalf("isolated quota batch = %+v", response)
		}
		for _, row := range response.Results {
			if row.Status != "ok" || row.HeadroomPercent == nil || *row.HeadroomPercent != 80 {
				t.Fatalf("independent isolated batch was canceled by another client: %+v", row)
			}
		}
	case <-time.After(2 * time.Second):
		t.Fatal("isolated quota batch did not complete")
	}
}

func TestQuotaIsolatedRechecksCompletedRowsAtBatchBoundary(t *testing.T) {
	h := apiIsolatedQuotaFixture(t, "codex", "first", "second")
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	var calls atomic.Int32
	h.isolatedQuotaFetch = func(ctx context.Context, _ *usage.IsolatedQuotaCredential) (*usage.UsageInfo, error) {
		call := calls.Add(1)
		entered <- struct{}{}
		if call == 2 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-release:
			}
		}
		return &usage.UsageInfo{Provider: "codex", PrimaryWindow: &usage.UsageWindow{UsedPercent: 20, Utilization: .2}}, nil
	}
	done := make(chan *QuotaResponse, 1)
	go func() {
		response, _ := h.QueryQuota(context.Background(), QuotaRequest{Source: "isolated", Tool: "codex", Profiles: []string{"first", "second"}})
		done <- response
	}()
	for range 2 {
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("isolated batch did not reach both provider requests")
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for len(h.quotaSlots) != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(h.quotaSlots) != 1 {
		t.Fatal("first isolated measurement did not complete before the slower row")
	}
	for _, name := range []string{"first", "second"} {
		writeAPIActivationFile(t, filepath.Join(h.profiles.ProfilePath("codex", name), ".lock"), []byte("private-session-started"))
	}
	releaseOnce.Do(func() { close(release) })
	select {
	case response := <-done:
		if response == nil || len(response.Results) != 2 {
			t.Fatalf("isolated quota batch = %+v", response)
		}
		for _, row := range response.Results {
			if row.Status != "changed" || row.Code != "credential_changed" || row.HeadroomPercent != nil || row.ResetCredits != nil || len(row.Windows) != 0 {
				t.Fatalf("completed isolated row survived a session started before batch publication: %+v", row)
			}
		}
	case <-time.After(2 * time.Second):
		t.Fatal("isolated quota batch did not finish")
	}
}

func TestQuotaResetCreditsAreReadOnlyAndDoNotCreateHeadroom(t *testing.T) {
	for _, source := range []string{"saved", "live"} {
		t.Run(source, func(t *testing.T) {
			h := apiQuotaFixture(t, "claude", "work")
			wantToken := "saved-quota"
			if source == "live" {
				h, _ = apiLiveQuotaFixture(t, "claude")
				wantToken = "synthetic-live-access"
			}
			before, err := vaulttransfer.Capture(filepath.Dir(h.vault.BasePath()))
			if err != nil {
				t.Fatal(err)
			}
			var calls int
			setAPIQuotaTransport(t, func(req *http.Request) (*http.Response, error) {
				calls++
				if req.Method != http.MethodGet || req.URL.Scheme != "https" || req.URL.Host != "api.anthropic.com" || req.Header.Get("Authorization") != "Bearer "+wantToken {
					t.Error("reset inventory escaped the selected read-only quota request")
				}
				if source == "live" && req.URL.Path == "/api/oauth/profile" {
					return apiQuotaHTTPResponse(req, `{"account":{"uuid":"account-work"},"organization":{"uuid":"organization-work"}}`), nil
				}
				if req.URL.Path != "/api/oauth/usage" || req.URL.Query().Get("cedar_ember") != "1" {
					t.Error("reset inventory attempted an unexpected endpoint")
				}
				return apiQuotaHTTPResponse(req, `{"five_hour":{"utilization":100},"seven_day":{"utilization":100},"cedar_ember":{
					"eligible":true,"next_grant_id":"private-next-handle","event_props":{"secret":"private-event"},
					"grants":[
						{"id":"private-full-handle","label":"private-promotion","resets_left":2,"paused":false,"clears":["five_hour","seven_day"],"ends_at":"2099-01-01T00:00:00Z","usable_now":true,"gives_back_weekly":false},
						{"id":"private-fable-handle","resets_left":1,"paused":false,"clears":["seven_day_overage_included"]},
						{"id":"private-expired-handle","resets_left":20,"paused":false,"ends_at":"2020-01-01T00:00:00Z"}
					]}}`), nil
			})
			result, err := h.QueryQuota(context.Background(), QuotaRequest{Source: "vault", CredentialSource: source, Tool: "claude", Profiles: []string{"work"}})
			if err != nil || result == nil || len(result.Results) != 1 {
				t.Fatalf("quota = %+v, %v", result, err)
			}
			row := result.Results[0]
			credits := row.ResetCredits
			if row.Status != "ok" || row.HeadroomPercent == nil || *row.HeadroomPercent != 0 || len(row.Windows) != 2 {
				t.Fatalf("unused resets changed measured exhaustion: %+v", row)
			}
			if credits == nil || !credits.Eligible || credits.AvailableCount != 3 || len(credits.Grants) != 2 || len(credits.ByKind) != 2 || credits.ByKind["full"] != 2 || credits.ByKind["fable"] != 1 {
				t.Fatalf("display-safe reset inventory missing: %+v", credits)
			}
			full, scoped := credits.Grants[0], credits.Grants[1]
			if full.UsableNow == nil || !*full.UsableNow || full.GivesBackWeekly == nil || *full.GivesBackWeekly || full.EndsAt.Year() != 2099 || scoped.UsableNow != nil || scoped.GivesBackWeekly != nil || !scoped.EndsAt.IsZero() {
				t.Fatalf("reset conditions or unknown bounds changed: %+v", credits.Grants)
			}
			encoded, err := json.Marshal(result)
			if err != nil {
				t.Fatal(err)
			}
			for _, secret := range []string{"private-", "synthetic-", "saved-quota", "next_grant_id", "event_props", "cedar_ember", `"id"`, `"clears"`} {
				if bytes.Contains(encoded, []byte(secret)) {
					t.Errorf("quota response exposed non-display field %q", secret)
				}
			}
			wantCalls := 1
			if source == "live" {
				wantCalls = 2
			}
			if calls != wantCalls || before.Check() != nil {
				t.Fatalf("reset inventory contacted another endpoint or wrote local state: calls=%d", calls)
			}
		})
	}
}

func TestQuotaResetCreditsBoundOptionalInventory(t *testing.T) {
	valid := &usage.ResetCreditInfo{Eligible: true, Grants: []usage.ResetCreditGrant{{Kind: usage.ResetCreditFull, ResetsLeft: 2}}}
	oversized := make([]usage.ResetCreditGrant, 129)
	for i := range oversized {
		oversized[i] = valid.Grants[0]
	}
	for _, tc := range []struct {
		name, tool string
		credits    *usage.ResetCreditInfo
		present    bool
		reason     string
	}{
		{name: "unknown", tool: "claude"},
		{name: "known empty", tool: "claude", credits: &usage.ResetCreditInfo{Eligible: true, Grants: []usage.ResetCreditGrant{}}, present: true},
		{name: "missing grants", tool: "claude", credits: &usage.ResetCreditInfo{Eligible: true}},
		{name: "ineligible CLI version", tool: "claude", credits: &usage.ResetCreditInfo{IneligibleReason: "cli_version"}, present: true, reason: "cli_version"},
		{name: "private upstream explanation", tool: "claude", credits: &usage.ResetCreditInfo{IneligibleReason: "private-diagnostic\n\x1b[2J"}, present: true, reason: "provider_ineligible"},
		{name: "oversized", tool: "claude", credits: &usage.ResetCreditInfo{Eligible: true, Grants: oversized}},
		{name: "unexpected kind", tool: "claude", credits: &usage.ResetCreditInfo{Eligible: true, Grants: []usage.ResetCreditGrant{{Kind: "private-kind", ResetsLeft: 2}}}},
		{name: "invalid count", tool: "claude", credits: &usage.ResetCreditInfo{Eligible: true, Grants: []usage.ResetCreditGrant{{Kind: usage.ResetCreditFull, ResetsLeft: -1}}}},
		{name: "invalid expiry", tool: "claude", credits: &usage.ResetCreditInfo{Eligible: true, Grants: []usage.ResetCreditGrant{{Kind: usage.ResetCreditFull, ResetsLeft: 1, EndsAt: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}}}},
		{name: "another provider", tool: "codex", credits: valid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := apiQuotaFixture(t, tc.tool, "work")
			h.quotaFetch = func(context.Context, *usage.SavedQuotaCredential) (*usage.UsageInfo, error) {
				return &usage.UsageInfo{Provider: tc.tool, PrimaryWindow: &usage.UsageWindow{UsedPercent: 70, Utilization: .7}, ResetCredits: tc.credits}, nil
			}
			response, err := h.QueryQuota(context.Background(), QuotaRequest{Source: "vault", Tool: tc.tool, Profiles: []string{"work"}})
			if err != nil || response == nil || len(response.Results) != 1 {
				t.Fatalf("quota = %+v, %v", response, err)
			}
			row := response.Results[0]
			if row.Status != "ok" || row.HeadroomPercent == nil || *row.HeadroomPercent != 30 || (row.ResetCredits != nil) != tc.present {
				t.Fatalf("optional reset data changed quota: %+v", row)
			}
			if credits := row.ResetCredits; credits != nil && (credits.IneligibleReason != tc.reason || credits.AvailableCount != 0 || len(credits.ByKind) != 0 || len(credits.Grants) != 0) {
				t.Fatalf("empty/ineligible reset inventory was not preserved: %+v", credits)
			}
			encoded, err := json.Marshal(response)
			if err != nil || bytes.Contains(encoded, []byte("private-")) {
				t.Fatal("optional reset data disclosed upstream diagnostics or broke JSON")
			}
		})
	}

	h := apiQuotaFixture(t, "claude", "work")
	available := true
	valid.Grants[0].UsableNow = &available
	valid.ByKind = map[string]int{"private-summary": 99}
	valid.AvailableCount = 99
	h.quotaFetch = func(context.Context, *usage.SavedQuotaCredential) (*usage.UsageInfo, error) {
		return &usage.UsageInfo{Provider: "claude", QuotaStatus: usage.QuotaDegraded, ResetCredits: valid}, nil
	}
	response, err := h.QueryQuota(context.Background(), QuotaRequest{Source: "vault", Tool: "claude", Profiles: []string{"work"}})
	if err != nil || response == nil || len(response.Results) != 1 {
		t.Fatalf("quota = %+v, %v", response, err)
	}
	row := response.Results[0]
	if row.Status != "degraded" || row.HeadroomPercent != nil || row.ResetCredits == nil || row.ResetCredits.AvailableCount != 2 || len(row.ResetCredits.ByKind) != 1 || row.ResetCredits.ByKind["full"] != 2 {
		t.Fatalf("resets created unmeasured capacity or trusted unnormalized summaries: %+v", row)
	}
	available = false
	valid.Grants[0].ResetsLeft = 9
	if row.ResetCredits.Grants[0].ResetsLeft != 2 || !*row.ResetCredits.Grants[0].UsableNow {
		t.Fatal("published reset inventory retained mutable provider data")
	}
}

func TestQuotaResetCreditsDisappearAfterSourceChangeOrFailure(t *testing.T) {
	for _, scenario := range []string{"credential", "canceled", "provider failure"} {
		t.Run(scenario, func(t *testing.T) {
			h := apiQuotaFixture(t, "claude", "work")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			h.quotaFetch = func(context.Context, *usage.SavedQuotaCredential) (*usage.UsageInfo, error) {
				info := &usage.UsageInfo{Provider: "claude", PrimaryWindow: &usage.UsageWindow{}, ResetCredits: &usage.ResetCreditInfo{Eligible: true, Grants: []usage.ResetCreditGrant{{Kind: usage.ResetCreditFull, ResetsLeft: 1}}}}
				switch scenario {
				case "credential":
					writeAPIActivationFile(t, h.vault.BackupPath("claude", "work", ".credentials.json"), apiActivationCredentials("independent-login", time.Now().Add(time.Hour).UnixMilli()))
				case "canceled":
					cancel()
				case "provider failure":
					return info, errors.New("private-failed-request")
				}
				return info, nil
			}
			response, err := h.QueryQuota(ctx, QuotaRequest{Source: "vault", Tool: "claude", Profiles: []string{"work"}})
			if err != nil || response == nil || len(response.Results) != 1 {
				t.Fatalf("quota = %+v, %v", response, err)
			}
			row := response.Results[0]
			if row.Status == "ok" || row.Status == "degraded" || row.ResetCredits != nil || row.HeadroomPercent != nil || len(row.Windows) != 0 {
				t.Fatalf("failed measurement retained reset inventory: %+v", row)
			}
		})
	}
}

func TestQuotaNativeProvidersDiscardReplacedSources(t *testing.T) {
	for _, tool := range []string{"grok", "cursor", "agy"} {
		t.Run(tool, func(t *testing.T) {
			h := apiQuotaFixture(t, tool, "work")
			h.quotaFetch = func(context.Context, *usage.SavedQuotaCredential) (*usage.UsageInfo, error) {
				dir := filepath.Dir(h.vault.BackupPath(tool, "work", "auth.json"))
				if err := os.Rename(dir, dir+"-previous"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
				return &usage.UsageInfo{Provider: tool, PrimaryWindow: &usage.UsageWindow{UsedPercent: 0}}, nil
			}
			result, err := h.QueryQuota(context.Background(), QuotaRequest{Source: "vault", Tool: tool, Profiles: []string{"work"}})
			if err != nil || len(result.Results) != 1 || result.Results[0].Status != "changed" || result.Results[0].HeadroomPercent != nil || len(result.Results[0].Windows) != 0 {
				t.Fatalf("replaced source advertised capacity: %+v, %v", result, err)
			}
		})
	}
}

func TestQuotaKeepsIncompleteAndFailedMeasurementsDistinct(t *testing.T) {
	for _, tc := range []struct {
		name, status string
		info         *usage.UsageInfo
		err          error
		windows      int
	}{
		{"incomplete measured windows", "degraded", &usage.UsageInfo{Provider: "claude", QuotaStatus: usage.QuotaDegraded, Error: "synthetic-provider-secret", PrimaryWindow: &usage.UsageWindow{UsedPercent: 40, Utilization: .4}, ScopedWindows: []*usage.UsageWindow{{Label: "Opus", Unmeasured: true}}}, errors.New("synthetic-provider-secret"), 2},
		{"explicit zero measurement", "ok", &usage.UsageInfo{Provider: "claude", PrimaryWindow: &usage.UsageWindow{UsedPercent: 0}}, nil, 1},
		{"missing windows", "degraded", &usage.UsageInfo{Provider: "claude"}, nil, 0},
		{"provider failure", "unavailable", &usage.UsageInfo{Provider: "claude", Error: "synthetic-provider-secret", HTTPStatus: 401, PrimaryWindow: &usage.UsageWindow{}}, errors.New("synthetic-provider-secret"), 0},
		{"nil provider reply", "unavailable", nil, errors.New("synthetic-provider-secret"), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := apiQuotaFixture(t, "claude", "work")
			h.quotaFetch = func(context.Context, *usage.SavedQuotaCredential) (*usage.UsageInfo, error) { return tc.info, tc.err }
			result, err := h.QueryQuota(context.Background(), QuotaRequest{Source: "vault", Tool: "claude", Profiles: []string{"work"}})
			if err != nil || len(result.Results) != 1 {
				t.Fatalf("quota: %+v, %v", result, err)
			}
			row := result.Results[0]
			if row.Status != tc.status || len(row.Windows) != tc.windows || (row.HeadroomPercent != nil) != (tc.status == "ok") {
				t.Fatalf("incorrect measurement: %+v", row)
			}
			if tc.status == "degraded" && len(row.Windows) == 2 && row.Windows[1].UsedPercent != nil {
				t.Fatal("unknown model quota became zero usage")
			}
			data, err := json.Marshal(result)
			if err != nil || bytes.Contains(data, []byte("synthetic-provider-secret")) {
				t.Fatal("provider diagnostic escaped redaction")
			}
		})
	}
}

func TestQuotaRefusesChangedSourcesAndSameNamedDecoys(t *testing.T) {
	for _, change := range []string{"credential", "directory", "storage policy"} {
		t.Run(change, func(t *testing.T) {
			h := apiQuotaFixture(t, "codex", "work")
			path := h.vault.BackupPath("codex", "work", "auth.json")
			original, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			isolated, err := h.profiles.Create("codex", "work", "api-key")
			if err != nil {
				t.Fatal(err)
			}
			writeAPIActivationFile(t, filepath.Join(isolated.BasePath, "codex_home", "auth.json"), []byte(`{"OPENAI_API_KEY":"synthetic-isolated-decoy"}`))
			h.quotaFetch = func(context.Context, *usage.SavedQuotaCredential) (*usage.UsageInfo, error) {
				switch change {
				case "credential":
					if err := os.WriteFile(path, []byte(`{"OPENAI_API_KEY":"synthetic-independent-replacement"}`), 0600); err != nil {
						return nil, err
					}
				case "directory":
					if err := os.Rename(filepath.Dir(path), filepath.Dir(path)+"-retained"); err != nil {
						return nil, err
					}
					if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
						return nil, err
					}
					if err := os.WriteFile(path, original, 0600); err != nil {
						return nil, err
					}
				case "storage policy":
					if err := os.WriteFile(filepath.Join(filepath.Dir(path), "config.toml"), []byte("cli_auth_credentials_store = \"keyring\"\n"), 0600); err != nil {
						return nil, err
					}
				}
				return &usage.UsageInfo{Provider: "codex", PrimaryWindow: &usage.UsageWindow{UsedPercent: 10, Utilization: .1}}, nil
			}
			result, err := h.QueryQuota(context.Background(), QuotaRequest{Source: "vault", Tool: "codex", Profiles: []string{"work"}})
			if err != nil || result.Results[0].Status != "changed" || result.Results[0].HeadroomPercent != nil || len(result.Results[0].Windows) != 0 {
				t.Fatalf("changed source retained quota: %+v, %v", result, err)
			}
		})
	}
	h := apiQuotaFixture(t, "codex", "key-only")
	writeAPIActivationFile(t, h.vault.BackupPath("codex", "key-only", "auth.json"), []byte(`{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-saved-key","tokens":{"access_token":"unused-oauth"}}`))
	_, err := h.profiles.Create("codex", "isolated-only", "oauth")
	if err != nil {
		t.Fatal(err)
	}
	h.quotaFetch = func(context.Context, *usage.SavedQuotaCredential) (*usage.UsageInfo, error) {
		t.Error("unsupported or missing source reached provider")
		return nil, nil
	}
	result, err := h.QueryQuota(context.Background(), QuotaRequest{Source: "vault", Tool: "codex", Profiles: []string{"key-only", "isolated-only"}})
	if err != nil || result.Results[0].Status != "unsupported" || result.Results[1].Code != "credential_unavailable" {
		t.Fatalf("namespace/mode confusion: %+v, %v", result, err)
	}
}

func TestQuotaRechecksCompletedRowsBeforePublishingBatch(t *testing.T) {
	for _, change := range []string{"credential", "storage policy", "cancellation"} {
		t.Run(change, func(t *testing.T) {
			names := []string{"first", "second"}
			h := apiQuotaFixture(t, "codex", names...)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			entered := make(chan struct{}, 2)
			release := make(chan struct{})
			var released sync.Once
			unblock := func() { released.Do(func() { close(release) }) }
			defer unblock()
			var calls atomic.Int32
			h.quotaFetch = func(ctx context.Context, _ *usage.SavedQuotaCredential) (*usage.UsageInfo, error) {
				slow := calls.Add(1) == 2
				entered <- struct{}{}
				if slow {
					select {
					case <-release:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				return &usage.UsageInfo{Provider: "codex", PrimaryWindow: &usage.UsageWindow{UsedPercent: 10, Utilization: .1}}, nil
			}
			done := make(chan *QuotaResponse, 1)
			go func() {
				result, _ := h.QueryQuota(ctx, QuotaRequest{Source: "vault", Tool: "codex", Profiles: names})
				done <- result
			}()
			for range 2 {
				select {
				case <-entered:
				case <-time.After(5 * time.Second):
					t.Fatal("quota fetches did not start")
				}
			}
			// Both fetches entered. Only the slow one can still own a slot
			// once the fast row has passed its individual source recheck.
			deadline := time.Now().Add(5 * time.Second)
			for len(h.quotaSlots) != 1 {
				if time.Now().After(deadline) {
					t.Fatal("fast quota row did not finish")
				}
				time.Sleep(time.Millisecond)
			}
			wantStatus, wantCode := "changed", "credential_changed"
			if change == "cancellation" {
				cancel()
				wantStatus, wantCode = "unavailable", "quota_canceled"
			} else {
				for _, name := range names {
					path := h.vault.BackupPath("codex", name, "auth.json")
					body := []byte(`{"OPENAI_API_KEY":"synthetic-new-account"}`)
					if change == "storage policy" {
						path = filepath.Join(filepath.Dir(path), "config.toml")
						body = []byte("cli_auth_credentials_store = \"keyring\"\n")
					}
					writeAPIActivationFile(t, path, body)
				}
			}
			unblock()
			select {
			case result := <-done:
				if result == nil || len(result.Results) != len(names) {
					t.Fatalf("incomplete batch: %+v", result)
				}
				for _, row := range result.Results {
					if row.Status != wantStatus || row.Code != wantCode || row.HeadroomPercent != nil || len(row.Windows) != 0 {
						t.Fatalf("completed row retained stale capacity: %+v", row)
					}
				}
			case <-time.After(5 * time.Second):
				t.Fatal("quota batch did not finish")
			}
		})
	}
}

func TestQuotaConcurrencyAndCancellationAcrossRequests(t *testing.T) {
	names := []string{"one", "two", "three", "four", "five", "six"}
	h := apiQuotaFixture(t, "codex", names...)
	var active, maximum atomic.Int32
	entered := make(chan struct{}, len(names)*2)
	h.quotaFetch = func(ctx context.Context, _ *usage.SavedQuotaCredential) (*usage.UsageInfo, error) {
		now := active.Add(1)
		defer active.Add(-1)
		for old := maximum.Load(); now > old && !maximum.CompareAndSwap(old, now); old = maximum.Load() {
		}
		entered <- struct{}{}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan *QuotaResponse, 2)
	for range 2 {
		go func() {
			result, _ := h.QueryQuota(ctx, QuotaRequest{Source: "vault", Tool: "codex", Profiles: names})
			done <- result
		}()
	}
	for range quotaConcurrency {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("quota workers did not start")
		}
	}
	cancel()
	for range 2 {
		select {
		case result := <-done:
			if result == nil || len(result.Results) != len(names) {
				t.Fatalf("canceled batch incomplete: %+v", result)
			}
			for _, row := range result.Results {
				if row.Code != "quota_canceled" || row.HeadroomPercent != nil {
					t.Fatalf("canceled probe claimed quota: %+v", row)
				}
			}
		case <-time.After(5 * time.Second):
			t.Fatal("quota cancellation did not join workers")
		}
	}
	if maximum.Load() != quotaConcurrency || active.Load() != 0 || len(h.quotaSlots) != 0 {
		t.Fatalf("quota concurrency leaked or exceeded bound: max=%d active=%d slots=%d", maximum.Load(), active.Load(), len(h.quotaSlots))
	}
	h.quotaFetch = func(context.Context, *usage.SavedQuotaCredential) (*usage.UsageInfo, error) {
		return &usage.UsageInfo{Provider: "codex", PrimaryWindow: &usage.UsageWindow{}}, nil
	}
	result, err := h.QueryQuota(context.Background(), QuotaRequest{Source: "vault", Tool: "codex", Profiles: []string{"one"}})
	if err != nil || result.Results[0].Status != "ok" {
		t.Fatalf("canceled requests consumed later capacity: %+v, %v", result, err)
	}
}

func TestCursorAPIHealthReadsCurrentCustomVault(t *testing.T) {
	root := t.TempDir()
	vault := authfile.NewVault(filepath.Join(root, "custom-vault"))
	healthPath := filepath.Join(root, "metadata", "health.json")
	if err := os.MkdirAll(filepath.Dir(healthPath), 0700); err != nil {
		t.Fatal(err)
	}
	store := health.NewStorage(healthPath)
	if err := store.UpdateProfile("cursor", "work", &health.ProfileHealth{TokenExpiresAt: time.Now().Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(healthPath)
	if err != nil {
		t.Fatal(err)
	}
	// A same-named snapshot beside health.json must not supply the answer.
	writeAPIActivationFile(t, filepath.Join(root, "metadata", "vault", "cursor", "work", "auth.json"), []byte(`{"apiKey":"synthetic-decoy"}`))
	h := NewHandlers(vault, store, nil, nil)
	for _, tc := range []struct {
		name          string
		ttl           time.Duration
		apiKey        string
		body          string
		wantStatus    string
		wantRenewable bool
		wantLogin     *bool
		wantAdvice    bool
	}{
		{name: "long lead session", ttl: 5 * 24 * time.Hour, wantStatus: "warning", wantLogin: apiBool(false), wantAdvice: true},
		{name: "expired session", ttl: -time.Hour, wantStatus: "critical", wantLogin: apiBool(true), wantAdvice: true},
		{name: "renewable expired access", ttl: -time.Hour, apiKey: "synthetic-api-key", wantStatus: "healthy", wantRenewable: true, wantLogin: apiBool(false)},
		{name: "new distant session", ttl: 30 * 24 * time.Hour, wantStatus: "healthy", wantLogin: apiBool(false)},
		{name: "opaque replacement", body: `{"accessToken":"opaque-synthetic"}`, wantStatus: "warning"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := tc.body
			if body == "" {
				payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d}`, time.Now().Add(tc.ttl).Unix())))
				body = fmt.Sprintf(`{"accessToken":%q,"apiKey":%q}`, "e30."+payload+".synthetic", tc.apiKey)
			}
			writeAPIActivationFile(t, vault.BackupPath("cursor", "work", "auth.json"), []byte(body))
			result, err := h.GetProfile("cursor", "work")
			if err != nil || result == nil || result.Health == nil {
				t.Fatalf("GetProfile: result=%+v err=%v", result, err)
			}
			got := result.Health
			if got.Status != tc.wantStatus || got.Renewable != tc.wantRenewable {
				t.Errorf("health = %+v, want status=%s renewable=%v", got, tc.wantStatus, tc.wantRenewable)
			}
			if tc.wantLogin == nil {
				if got.LoginRequired != nil || got.LaunchUsable != nil || got.ExpiresAt != "" {
					t.Errorf("unknown credential retained previous facts: %+v", got)
				}
			} else if got.LoginRequired == nil || *got.LoginRequired != *tc.wantLogin ||
				got.LaunchUsable == nil || *got.LaunchUsable == *tc.wantLogin || got.RefreshDue == nil || *got.RefreshDue {
				t.Errorf("incorrect launch/login/refresh signals: %+v", got)
			}
			if (got.Recommendation != "") != tc.wantAdvice || strings.Contains(got.Recommendation, "caam refresh") {
				t.Errorf("incorrect recommendation: %q", got.Recommendation)
			}
			encoded, err := json.Marshal(result)
			if err != nil || !bytes.Contains(encoded, []byte(`"launch_usable":`)) {
				t.Fatalf("health signals missing from API JSON: %s, err=%v", encoded, err)
			}
		})
	}
	after, err := os.ReadFile(healthPath)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("read-only health changed stored metadata: err=%v", err)
	}
}

func apiBool(value bool) *bool { return &value }

func TestFormatDuration(t *testing.T) {
	tests := []struct {
		duration time.Duration
		want     string
	}{
		{30 * time.Second, "<1m"},
		{1 * time.Minute, "1m"},
		{5 * time.Minute, "5m"},
		{59 * time.Minute, "59m"},
		{1 * time.Hour, "1h 0m"},
		{1*time.Hour + 30*time.Minute, "1h 30m"},
		{2 * time.Hour, "2h 0m"},
		{2*time.Hour + 45*time.Minute, "2h 45m"},
	}

	for _, tt := range tests {
		t.Run(tt.duration.String(), func(t *testing.T) {
			got := formatDuration(tt.duration)
			if got != tt.want {
				t.Errorf("formatDuration(%v) = %q, want %q", tt.duration, got, tt.want)
			}
		})
	}
}

func TestNewHandlers(t *testing.T) {
	// Test with nil dependencies
	h := NewHandlers(nil, nil, nil, nil)
	if h == nil {
		t.Fatal("NewHandlers() returned nil")
	}
}

func TestGetStatusWithNilDeps(t *testing.T) {
	h := NewHandlers(nil, nil, nil, nil)

	// Should not panic with nil vault
	// Note: This will return empty tools since vault is nil
	status, err := h.GetStatus()
	if err != nil {
		t.Fatalf("GetStatus() error = %v", err)
	}
	if status == nil {
		t.Fatal("GetStatus() returned nil")
	}
	if status.Version == "" {
		t.Error("GetStatus() version is empty")
	}
	if status.Timestamp == "" {
		t.Error("GetStatus() timestamp is empty")
	}
}

func TestGetProfilesWithNilVault(t *testing.T) {
	h := NewHandlers(nil, nil, nil, nil)

	// With nil vault, should return error when trying to list
	_, err := h.GetProfiles("")
	if err == nil {
		t.Error("GetProfiles() expected error with nil vault")
	}
}

func TestGetProfilesWithUnknownTool(t *testing.T) {
	h := NewHandlers(nil, nil, nil, nil)

	_, err := h.GetProfiles("unknown-tool")
	if err == nil || !strings.Contains(err.Error(), "unknown tool") {
		t.Errorf("GetProfiles() expected unknown tool error, got %v", err)
	}
}

func apiIsolatedFixture(t *testing.T, tool string) (*Handlers, *profile.Profile, string, []byte) {
	t.Helper()
	root := t.TempDir()
	t.Setenv("HOME", filepath.Join(root, "home"))
	t.Setenv("CAAM_HOME", filepath.Join(root, "caam"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "config"))
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("CAAM_KEYCHAIN", "0")
	store := profile.NewStore(profile.DefaultStorePath())
	mode := "api-key"
	if tool == "claude" || tool == "agy" || tool == "grok" {
		mode = "oauth"
	}
	registered, err := store.Create(tool, "work", mode)
	if err != nil {
		t.Fatal(err)
	}
	registered.Description, registered.Tags = "Isolated account B", []string{"isolated"}
	if err := registered.Save(); err != nil {
		t.Fatal(err)
	}
	var path string
	var data []byte
	switch tool {
	case "claude":
		directory := filepath.Join(registered.XDGConfigPath(), "claude-code")
		path = filepath.Join(directory, ".credentials.json")
		data = apiActivationCredentials("isolated-B", 1600000000000)
		writeAPIActivationFile(t, filepath.Join(directory, "settings.json"), []byte(`{"model":"opus"}`))
		writeAPIActivationFile(t, filepath.Join(directory, ".claude.json"), []byte(`{"oauthAccount":{"accountUuid":"isolated-B-account","emailAddress":"isolated-B@example.test"},"hasCompletedOnboarding":true}`))
	case "codex":
		path = filepath.Join(registered.CodexHomePath(), "auth.json")
		data = []byte(`{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-isolated-B"}`)
	case "gemini":
		directory := filepath.Join(registered.HomePath(), ".gemini")
		path = filepath.Join(directory, ".env")
		data = []byte("GEMINI_API_KEY=synthetic-isolated-B\n")
		writeAPIActivationFile(t, filepath.Join(directory, "settings.json"), []byte(`{"security":{"auth":{"selectedType":"gemini-api-key"}}}`))
	case "agy":
		path = filepath.Join(registered.HomePath(), ".gemini", "antigravity-cli", "antigravity-oauth-token")
		data = []byte(`{"auth_method":"oauth-personal","token":{"access_token":"synthetic-isolated-B","refresh_token":"synthetic-isolated-B-refresh"}}`)
	case "grok":
		path = filepath.Join(registered.HomePath(), ".grok", "auth.json")
		data = []byte(`{"https://auth.x.ai::native":{"auth_mode":"sso","key":"synthetic-isolated-B","refresh_token":"synthetic-isolated-B-refresh","expires_at":"2099-01-01T00:00:00Z"}}`)
	case "cursor":
		path = authfile.ResolveCursorPaths(registered.HomePath(), runtime.GOOS, func(string) string { return "" }).AuthFile
		data = []byte(`{"apiKey":"synthetic-isolated-B","accessToken":"synthetic-unused-session"}`)
	default:
		t.Fatalf("unsupported fixture tool %q", tool)
	}
	writeAPIActivationFile(t, path, data)
	return NewHandlers(authfile.NewVault(filepath.Join(root, "vault")), nil, nil, store), registered, path, data
}

func TestIsolatedInventoryIsReadOnlyAndSeparateFromVault(t *testing.T) {
	h, registered, credentialPath, credential := apiIsolatedFixture(t, "codex")
	writeAPIActivationFile(t, h.vault.BackupPath("codex", "work", "auth.json"), []byte(`{"OPENAI_API_KEY":"synthetic-vault-C"}`))
	writeAPIActivationFile(t, h.vault.BackupPath("codex", "work", "meta.json"), []byte(`{"description":"Vault C","tags":["vault"]}`))
	if _, err := h.profiles.Create("unsupported", "other-provider", "api-key"); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(registered.MetaPath())
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := os.ReadFile(registered.MetaPath())
	if err != nil {
		t.Fatal(err)
	}
	isolated, err := h.GetIsolatedProfiles(context.Background(), "")
	if err != nil || !isolated.Available || isolated.Count != 1 || strings.Join(isolated.SupportedTools, ",") != "claude,codex,gemini,agy,grok,cursor" {
		t.Fatalf("isolated inventory = %+v, err = %v", isolated, err)
	}
	got := isolated.Profiles[0]
	if got.Source != "isolated" || got.Name != "work" || got.Description != registered.Description || strings.Join(got.Tags, ",") != "isolated" || !got.SnapshotAvailable || got.Locked {
		t.Fatalf("wrong isolated source: %+v", got)
	}
	encoded, err := json.Marshal(isolated)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"synthetic-isolated-B", "synthetic-vault-C", "Vault C", "\"health\"", "\"active\"", "\"identity\"", registered.BasePath} {
		if bytes.Contains(encoded, []byte(secret)) {
			t.Fatalf("isolated inventory disclosed unrelated state: %s", secret)
		}
	}
	after, err := os.Stat(registered.MetaPath())
	if err != nil || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		t.Fatalf("listing changed the registration: %v", err)
	}
	assertAPIActivationFile(t, registered.MetaPath(), metadata)
	assertAPIActivationFile(t, credentialPath, credential)
	if _, err := os.Lstat(registered.LockPath()); !os.IsNotExist(err) {
		t.Fatalf("listing created a session lock: %v", err)
	}
	vaultProfiles, err := h.GetProfiles("codex")
	if err != nil || len(vaultProfiles.Profiles) != 1 || vaultProfiles.Profiles[0].Description != "Vault C" {
		t.Fatalf("isolated registration changed vault inventory: %+v, %v", vaultProfiles, err)
	}
}

func TestIsolatedInventoryAvailability(t *testing.T) {
	for _, configured := range []bool{false, true} {
		t.Run(fmt.Sprintf("configured=%v", configured), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "absent-profiles")
			var store *profile.Store
			if configured {
				store = profile.NewStore(path)
			}
			got, err := NewHandlers(nil, nil, nil, store).GetIsolatedProfiles(context.Background(), "")
			if err != nil || got.Available != configured || got.Count != 0 || got.Profiles == nil {
				t.Fatalf("empty inventory = %+v, err = %v", got, err)
			}
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatalf("listing initialized an absent store: %v", err)
			}
		})
	}
	for _, scenario := range []string{"locked", "malformed registration", "redirected registration", "missing vault", "claude external", "gemini external", "agy external", "grok external", "cursor external"} {
		t.Run(scenario, func(t *testing.T) {
			tool := "codex"
			if scenario == "claude external" {
				tool = "claude"
			} else if scenario == "gemini external" {
				tool = "gemini"
			} else if scenario == "agy external" {
				tool = "agy"
			} else if scenario == "grok external" {
				tool = "grok"
			} else if scenario == "cursor external" {
				tool = "cursor"
			}
			h, registered, _, _ := apiIsolatedFixture(t, tool)
			switch scenario {
			case "locked":
				writeAPIActivationFile(t, registered.LockPath(), []byte(`{"pid":1}`))
			case "malformed registration":
				writeAPIActivationFile(t, registered.MetaPath(), []byte(`{"private":"synthetic-registration-secret"`))
			case "redirected registration":
				registered.BasePath = t.TempDir()
				data, err := json.Marshal(registered)
				if err != nil {
					t.Fatal(err)
				}
				writeAPIActivationFile(t, h.profiles.ProfilePath(tool, "work")+string(filepath.Separator)+"profile.json", data)
			case "missing vault":
				h.vault = nil
			case "claude external", "gemini external", "agy external", "grok external", "cursor external":
				registered.AuthMode = "external"
				if tool == "gemini" {
					registered.AuthMode = "vertex-adc"
				}
				if err := registered.Save(); err != nil {
					t.Fatal(err)
				}
			}
			got, err := h.GetIsolatedProfiles(context.Background(), tool)
			if err != nil || len(got.Profiles) != 1 || got.Profiles[0].SnapshotAvailable || got.Profiles[0].SnapshotReason == "" || got.Profiles[0].Locked != (scenario == "locked") {
				t.Fatalf("unavailable registration = %+v, err = %v", got, err)
			}
			encoded, _ := json.Marshal(got)
			if bytes.Contains(encoded, []byte("synthetic-registration-secret")) {
				t.Fatal("registration parse error disclosed metadata")
			}
		})
	}
}

func TestIsolatedEmptyRootNeverUsesWorkingDirectory(t *testing.T) {
	for _, root := range []string{"", " \t "} {
		t.Run(fmt.Sprintf("root=%q", root), func(t *testing.T) {
			working := t.TempDir()
			t.Chdir(working)
			metadata := []byte(`{"name":"decoy","provider":"codex","auth_mode":"api-key"}`)
			path := filepath.Join(working, "codex", "decoy", "profile.json")
			writeAPIActivationFile(t, path, metadata)
			h := NewHandlers(authfile.NewVault(filepath.Join(t.TempDir(), "vault")), nil, nil, profile.NewStore(root))
			got, err := h.GetIsolatedProfiles(context.Background(), "")
			if err != nil || got.Available || len(got.Profiles) != 0 {
				t.Fatalf("empty root enumerated cwd: %+v, %v", got, err)
			}
			for _, source := range h.stateChangeSources() {
				if source.registrations {
					t.Fatalf("empty root registered a watcher: %+v", source)
				}
			}
			result, err := h.BackupIsolated(context.Background(), IsolatedBackupRequest{Source: "isolated", Tool: "codex", SourceProfile: "decoy", Profile: "saved"})
			if err != nil || result.Success || result.Published || !strings.Contains(result.Message, "unavailable") {
				t.Fatalf("empty root attempted snapshot: %+v, %v", result, err)
			}
			assertAPIActivationFile(t, path, metadata)
			if _, err := os.Lstat(filepath.Join(working, ".imports")); !os.IsNotExist(err) {
				t.Fatalf("empty root initialized mutation state in cwd: %v", err)
			}
		})
	}
}

func TestIsolatedBackupUsesSelectedSourceAndQueuesDestination(t *testing.T) {
	for _, tool := range isolatedSnapshotTools {
		t.Run(tool, func(t *testing.T) {
			h, registered, sourcePath, credential := apiIsolatedFixture(t, tool)
			livePath := filepath.Join(t.TempDir(), "auth.json")
			t.Setenv("CODEX_HOME", filepath.Dir(livePath))
			live := []byte(`{"OPENAI_API_KEY":"synthetic-live-A"}`)
			writeAPIActivationFile(t, livePath, live)
			other := []byte("synthetic-same-name-vault-C")
			otherPath := h.vault.BackupPath(tool, "work", filepath.Base(sourcePath))
			writeAPIActivationFile(t, otherPath, other)
			metadata, err := os.ReadFile(registered.MetaPath())
			if err != nil {
				t.Fatal(err)
			}
			if tool == "agy" || tool == "grok" {
				// Explicit host-local policy must still queue only logical metadata.
				policy := config.DefaultConfig()
				policy.SyncPolicy.Providers = map[string]string{tool: "host-local"}
				if err := policy.Save(); err != nil {
					t.Fatal(err)
				}
			}
			machine := caamsync.NewMachine("configured-peer", "localhost")
			if err := caamsync.UpdateSyncState(context.Background(), caamsync.SyncDataDir(), func(state *caamsync.SyncState) error {
				state.Pool.Enabled, state.Pool.AutoSync = true, true
				state.Pool.Machines[machine.ID] = machine
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			result, err := h.BackupIsolated(context.Background(), IsolatedBackupRequest{Source: "isolated", Tool: tool, SourceProfile: "work", Profile: "new-snapshot"})
			if err != nil || result == nil || !result.Success || !result.Published || result.Source != "isolated" || result.SourceProfile != "work" || len(result.Warnings) == 0 {
				t.Fatalf("isolated backup = %+v, err = %v", result, err)
			}
			saved, err := os.ReadFile(h.vault.BackupPath(tool, "new-snapshot", filepath.Base(sourcePath)))
			if err != nil || !bytes.Contains(saved, []byte("isolated-B")) || bytes.Contains(saved, []byte("live-A")) || bytes.Contains(saved, []byte("vault-C")) {
				t.Fatalf("snapshot selected another account: %v", err)
			}
			assertAPIActivationFile(t, sourcePath, credential)
			assertAPIActivationFile(t, registered.MetaPath(), metadata)
			assertAPIActivationFile(t, livePath, live)
			assertAPIActivationFile(t, otherPath, other)
			state, err := caamsync.ReadSyncState(context.Background(), caamsync.SyncDataDir())
			canonical, pathErr := filepath.EvalSymlinks(h.vault.BasePath())
			if err != nil || pathErr != nil || len(state.Queue.Entries) != 1 || state.Queue.Entries[0].Profile != "new-snapshot" || state.Queue.Entries[0].Provider != tool || state.Queue.Entries[0].VaultPath != canonical {
				t.Fatalf("published target did not enter durable sync queue: %v, %v", err, pathErr)
			}
			encoded, _ := json.Marshal(result)
			if bytes.Contains(encoded, []byte("synthetic-")) {
				t.Fatal("snapshot response disclosed credentials")
			}
		})
	}
}

func TestIsolatedNativeSnapshotQueuesGuardedCredentialSync(t *testing.T) {
	for _, tool := range []string{"agy", "grok"} {
		t.Run(tool, func(t *testing.T) {
			h, registered, sourcePath, credential := apiIsolatedFixture(t, tool)
			machine := caamsync.NewMachine("configured-peer", "localhost")
			if err := caamsync.UpdateSyncState(context.Background(), caamsync.SyncDataDir(), func(state *caamsync.SyncState) error {
				state.Pool.Enabled, state.Pool.AutoSync = true, true
				state.Pool.Machines[machine.ID] = machine
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			result, err := h.BackupIsolated(context.Background(), IsolatedBackupRequest{Source: "isolated", Tool: tool, SourceProfile: registered.Name, Profile: "saved"})
			if err != nil || result == nil || !result.Success || !result.Published ||
				strings.Contains(strings.Join(result.Warnings, "\n"), "could not be queued") {
				t.Fatalf("isolated snapshot publication or guarded enqueue failed: %+v, %v", result, err)
			}
			state, err := caamsync.ReadSyncState(context.Background(), caamsync.SyncDataDir())
			root, pathErr := filepath.EvalSymlinks(h.vault.BasePath())
			if err != nil || pathErr != nil || len(state.Queue.Entries) != 1 || state.Queue.Entries[0].Provider != tool ||
				state.Queue.Entries[0].Profile != "saved" || state.Queue.Entries[0].VaultPath != root || state.Queue.Entries[0].Generation == "" {
				t.Fatalf("guarded automatic %s credential transfer was not queued: %v, %v", tool, err, pathErr)
			}
			assertAPIActivationFile(t, sourcePath, credential)
			assertAPIActivationFile(t, h.vault.BackupPath(tool, "saved", filepath.Base(sourcePath)), credential)
		})
	}
}

func TestIsolatedBackupRefusesUnsafeRequests(t *testing.T) {
	for _, scenario := range []string{"missing source", "wrong source", "unsupported provider", "locked", "invalid credential", "changed registration", "destination exists", "missing store", "missing vault", "cancelled"} {
		t.Run(scenario, func(t *testing.T) {
			h, registered, sourcePath, credential := apiIsolatedFixture(t, "codex")
			req := IsolatedBackupRequest{Source: "isolated", Tool: "codex", SourceProfile: "work", Profile: "destination"}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var existing []byte
			switch scenario {
			case "missing source":
				req.SourceProfile = "missing"
			case "wrong source":
				req.Source = "vault"
			case "unsupported provider":
				req.Tool = "unsupported"
			case "locked":
				writeAPIActivationFile(t, registered.LockPath(), []byte(`{}`))
			case "invalid credential":
				credential = []byte(`{}`)
				writeAPIActivationFile(t, sourcePath, credential)
			case "changed registration":
				writeAPIActivationFile(t, registered.MetaPath(), []byte(`{"provider":"codex","name":"other","auth_mode":"api-key"}`))
			case "destination exists":
				existing = []byte(`{"OPENAI_API_KEY":"independent-destination"}`)
				writeAPIActivationFile(t, h.vault.BackupPath("codex", "destination", "auth.json"), existing)
			case "missing store":
				h.profiles = nil
			case "missing vault":
				h.vault = nil
			case "cancelled":
				cancel()
			}
			result, err := h.BackupIsolated(ctx, req)
			if err == nil && (result == nil || result.Success || result.Published || result.Message == "") {
				t.Fatalf("unsafe backup accepted: %+v, %v", result, err)
			}
			assertAPIActivationFile(t, sourcePath, credential)
			if h.vault != nil {
				if existing != nil {
					assertAPIActivationFile(t, h.vault.BackupPath("codex", "destination", "auth.json"), existing)
				} else if _, err := os.Lstat(h.vault.ProfilePath("codex", "destination")); !os.IsNotExist(err) {
					t.Fatalf("refused backup published a destination: %v", err)
				}
			}
		})
	}
}

func TestIsolatedClaudeModernAndStoredKeyDashboardBridge(t *testing.T) {
	for _, mode := range []string{"oauth", "api-key"} {
		t.Run(mode, func(t *testing.T) {
			h, registered, credentialPath, credential := apiIsolatedFixture(t, "claude")
			configDir := filepath.Dir(credentialPath)
			registered.AuthMode = mode
			if err := registered.Save(); err != nil {
				t.Fatal(err)
			}
			writeAPIActivationFile(t, filepath.Join(configDir, ".claude.json"), []byte(`{"hasCompletedOnboarding":true}`))
			if mode == "api-key" {
				if err := os.Rename(credentialPath, credentialPath+".previous"); err != nil {
					t.Fatal(err)
				}
				credentialPath += ".previous"
				writeAPIActivationFile(t, filepath.Join(configDir, "settings.json"), []byte(`{"env":{"ANTHROPIC_API_KEY":"synthetic-isolated-key"}}`))
			}
			inventory, err := h.GetIsolatedProfiles(context.Background(), "claude")
			if err != nil || len(inventory.Profiles) != 1 || !inventory.Profiles[0].SnapshotAvailable {
				t.Fatalf("supported Claude source is not actionable: %+v, %v", inventory, err)
			}
			result, err := h.BackupIsolated(context.Background(), IsolatedBackupRequest{Source: "isolated", Tool: "claude", SourceProfile: "work", Profile: "saved"})
			if err != nil || !result.Success || !result.Published {
				t.Fatalf("dashboard bridge refused supported Claude source: %+v, %v", result, err)
			}
			assertAPIActivationFile(t, credentialPath, credential)
			if mode == "api-key" {
				assertAPIActivationFile(t, h.vault.BackupPath("claude", "saved", "settings.json"), []byte(`{"env":{"ANTHROPIC_API_KEY":"synthetic-isolated-key"}}`))
			} else {
				assertAPIActivationFile(t, h.vault.BackupPath("claude", "saved", ".credentials.json"), credential)
			}
			encoded, err := json.Marshal(result)
			if err != nil || bytes.Contains(encoded, []byte("synthetic-isolated-key")) || bytes.Contains(encoded, credential) {
				t.Fatal("dashboard snapshot response disclosed a credential")
			}
		})
	}
}

func TestIsolatedBackupRechecksSourceAndDestinationDuringPublication(t *testing.T) {
	for _, change := range []string{"credential", "registration", "session lock", "destination"} {
		t.Run(change, func(t *testing.T) {
			h, registered, sourcePath, _ := apiIsolatedFixture(t, "claude")
			writeAPIActivationFile(t, sourcePath, apiActivationCredentials("fresh-isolated-B", time.Now().Add(time.Hour).UnixMilli()))
			calls := 0
			h.vault.ClaudeIdentityVerifier = func(context.Context, []byte) (*claudeidentity.ClaudeIdentityBinding, error) {
				calls++
				switch change {
				case "credential":
					writeAPIActivationFile(t, sourcePath, apiActivationCredentials("independent-replacement", time.Now().Add(time.Hour).UnixMilli()))
				case "registration":
					registered.Description = "Changed during capture"
					if err := registered.Save(); err != nil {
						t.Fatal(err)
					}
				case "session lock":
					writeAPIActivationFile(t, registered.LockPath(), []byte(`{}`))
				case "destination":
					writeAPIActivationFile(t, h.vault.BackupPath("claude", "destination", "independent"), []byte("preserve independently created destination"))
				}
				return nil, claudeidentity.ErrClaudeIdentityUnavailable
			}
			result, err := h.BackupIsolated(context.Background(), IsolatedBackupRequest{Source: "isolated", Tool: "claude", SourceProfile: "work", Profile: "destination"})
			if calls != 1 || err != nil || result.Success || result.Published {
				t.Fatalf("changed source/destination was published: %+v, %v; verifier calls=%d", result, err, calls)
			}
			if change == "destination" {
				assertAPIActivationFile(t, h.vault.BackupPath("claude", "destination", "independent"), []byte("preserve independently created destination"))
			} else if _, err := os.Lstat(h.vault.ProfilePath("claude", "destination")); !os.IsNotExist(err) {
				t.Fatalf("source drift published a destination: %v", err)
			}
		})
	}
}

func TestIsolatedBackupReportsPublishedButUnconfirmed(t *testing.T) {
	result := &IsolatedBackupResponse{Source: "isolated", Tool: "codex", SourceProfile: "work", Profile: "saved"}
	completeIsolatedBackup(result, &authfile.SnapshotPublishedError{Path: "/synthetic/vault/codex/saved", Err: errors.New("directory sync failed")})
	if result.Success || !result.Published || !strings.Contains(result.Message, "durability could not be confirmed") || len(result.Warnings) == 0 {
		t.Fatalf("partial publication was misreported: %+v", result)
	}
}

func TestProfileEndpointsExposeOnlyUserLabelsFromMetadata(t *testing.T) {
	vault := authfile.NewVault(t.TempDir())
	metaPath := vault.BackupPath("codex", "work", "meta.json")
	meta := []byte(`{"description":"Client reporting","tags":["finance","monthly"],"private_field":"synthetic-private-value"}`)
	writeAPIActivationFile(t, metaPath, meta)
	h := NewHandlers(vault, nil, nil, nil)
	check := func(info ProfileInfo) {
		t.Helper()
		if info.Description != "Client reporting" || strings.Join(info.Tags, ",") != "finance,monthly" {
			t.Fatalf("incorrect profile labels: %+v", info)
		}
		data, err := json.Marshal(info)
		if err != nil || bytes.Contains(data, []byte("synthetic-private-value")) {
			t.Fatalf("unexpected profile payload: %s, err=%v", data, err)
		}
	}
	for _, tool := range []string{"", "codex"} {
		profiles, err := h.GetProfiles(tool)
		if err != nil || len(profiles.Profiles) != 1 {
			t.Fatalf("GetProfiles(%q) = %+v, err=%v", tool, profiles, err)
		}
		check(profiles.Profiles[0])
	}
	profile, err := h.GetProfile("codex", "work")
	if err != nil {
		t.Fatal(err)
	}
	check(*profile)
	assertAPIActivationFile(t, metaPath, meta)
}

func TestGetUsageWithNilDeps(t *testing.T) {
	h := NewHandlers(nil, nil, nil, nil)

	// Should return empty usage without error
	usage, err := h.GetUsage(context.Background(), "", "")
	if err != nil {
		t.Fatalf("GetUsage() error = %v", err)
	}
	if usage == nil {
		t.Fatal("GetUsage() returned nil")
	}
	if len(usage.Usage) != 0 {
		t.Errorf("GetUsage() with nil deps should return empty, got %d entries", len(usage.Usage))
	}
	if usage.Available {
		t.Fatal("missing database reported available activity")
	}
}

func TestGetUsageReadsActivityWithoutHealthOrVault(t *testing.T) {
	d, err := caamdb.OpenAt(filepath.Join(t.TempDir(), "activity.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	now := time.Now().UTC().Truncate(time.Second)
	for _, e := range []caamdb.Event{
		{Timestamp: now.Add(-2 * time.Hour), Type: caamdb.EventActivate, Provider: "grok", ProfileName: "work"},
		{Timestamp: now.Add(-30 * time.Minute), Type: caamdb.EventSwitch, Provider: "grok", ProfileName: "work"},
		{Timestamp: now.Add(-20 * time.Minute), Type: caamdb.EventError, Provider: "grok", ProfileName: "work", Details: map[string]any{"access_token": "synthetic-do-not-export"}},
		{Timestamp: now.Add(-10 * time.Minute), Type: caamdb.EventDeactivate, Provider: "grok", ProfileName: "work", Duration: 5 * time.Minute},
		{Timestamp: now.Add(-2 * time.Minute), Type: caamdb.EventActivate, Provider: "opencode", ProfileName: "personal"},
		{Timestamp: now.Add(-time.Minute), Type: caamdb.EventActivate, Provider: "grok", ProfileName: "_original"},
		{Timestamp: now.Add(-time.Minute), Type: caamdb.EventActivate, Provider: "unknown", ProfileName: "unsupported"},
	} {
		if err := d.LogEvent(e); err != nil {
			t.Fatal(err)
		}
	}
	h := NewHandlers(nil, nil, d, nil)
	got, err := h.GetUsage(context.Background(), "", "24h")
	if err != nil || got == nil || !got.Available || len(got.Usage) != 2 {
		t.Fatalf("usage = %+v, err = %v", got, err)
	}
	grok := got.Usage[0]
	if grok.Tool != "grok" || grok.Profile != "work" || grok.Activations != 2 || grok.ErrorCount != 1 || grok.ActiveSeconds != 300 || grok.LastActivity != now.Add(-10*time.Minute).Format(time.RFC3339) {
		t.Errorf("grok activity = %+v", grok)
	}
	if got.Usage[1].Tool != "opencode" || got.Usage[1].Activations != 1 {
		t.Errorf("OpenCode omitted from activity: %+v", got.Usage)
	}
	since, err := time.Parse(time.RFC3339, got.Since)
	if err != nil {
		t.Fatal(err)
	}
	until, err := time.Parse(time.RFC3339, got.Until)
	if err != nil || until.Sub(since) != 24*time.Hour {
		t.Fatalf("invalid interval: %+v, err = %v", got, err)
	}
	short, err := h.GetUsage(context.Background(), "grok", "1h")
	if err != nil || len(short.Usage) != 1 || short.Usage[0].Activations != 1 {
		t.Fatalf("time/provider filters = %+v, err = %v", short, err)
	}
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"synthetic-do-not-export", "access_token", "total_calls", "last_used"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Errorf("usage exposed %q: %s", forbidden, encoded)
		}
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := h.GetUsage(context.Background(), "", "24h"); err == nil {
		t.Fatal("database failure was reported as empty data")
	}
}

func TestGetUsageAvailableEmptyPeriod(t *testing.T) {
	d, err := caamdb.OpenAt(filepath.Join(t.TempDir(), "activity.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	h := NewHandlers(nil, nil, d, nil)
	for _, period := range []string{"", "1h", "24h", "7d", "30d"} {
		got, err := h.GetUsage(context.Background(), "", period)
		if err != nil || got == nil || !got.Available || got.Usage == nil || len(got.Usage) != 0 {
			t.Fatalf("period %q: %+v, err = %v", period, got, err)
		}
	}
}

func TestAPIIncludesEveryVaultProvider(t *testing.T) {
	vault := authfile.NewVault(filepath.Join(t.TempDir(), "vault"))
	writeAPIActivationFile(t, vault.BackupPath("agy", "work", "antigravity-oauth-token"), []byte("synthetic-private-value"))
	for _, tool := range []string{"grok", "opencode"} {
		writeAPIActivationFile(t, vault.BackupPath(tool, "work", "auth.json"), []byte(`{"access_token":"synthetic-private-value"}`))
	}
	h := NewHandlers(vault, nil, nil, nil)
	status, err := h.GetStatus()
	if err != nil || status.Version != version.Short() {
		t.Fatalf("status = %+v, err = %v", status, err)
	}
	var names []string
	for _, tool := range status.Tools {
		names = append(names, tool.Tool)
	}
	if strings.Join(names, ",") != "agy,claude,codex,cursor,gemini,grok,opencode" {
		t.Fatalf("provider status coverage/order = %v", names)
	}
	profiles, err := h.GetProfiles("")
	if err != nil || profiles.Count != 3 || profiles.Profiles[0].Tool != "agy" || profiles.Profiles[1].Tool != "grok" || profiles.Profiles[2].Tool != "opencode" {
		t.Fatalf("profiles = %+v, err = %v", profiles, err)
	}
	for _, tool := range []string{"agy", "grok", "opencode"} {
		if profile, err := h.GetProfile(tool, "work"); err != nil || profile.Tool != tool {
			t.Fatalf("provider %s: %+v, err = %v", tool, profile, err)
		}
	}
	encoded, err := json.Marshal(profiles)
	if err != nil || strings.Contains(string(encoded), "synthetic-private-value") {
		t.Fatalf("profile serialization leaked credentials: %s, err = %v", encoded, err)
	}
}

func TestAPIBackupRequiresExplicitOverwrite(t *testing.T) {
	root := t.TempDir()
	t.Setenv("CODEX_HOME", filepath.Join(root, "codex"))
	vault := authfile.NewVault(filepath.Join(root, "vault"))
	saved := []byte(`{"tokens":{"access_token":"synthetic-old","refresh_token":"old-refresh"}}`)
	live := []byte(`{"tokens":{"access_token":"synthetic-new","refresh_token":"new-refresh"}}`)
	writeAPIActivationFile(t, filepath.Join(root, "codex", "auth.json"), live)
	writeAPIActivationFile(t, vault.BackupPath("codex", "work", "auth.json"), saved)
	h := NewHandlers(vault, nil, nil, nil)
	result, err := h.Backup(BackupRequest{Tool: "codex", Profile: "work"})
	if err != nil || result.Success || !strings.Contains(result.Message, "already exists") {
		t.Fatalf("unconfirmed overwrite = %+v, err = %v", result, err)
	}
	got, err := os.ReadFile(vault.BackupPath("codex", "work", "auth.json"))
	if err != nil || !bytes.Equal(got, saved) {
		t.Fatalf("unconfirmed overwrite changed saved login: %s, err = %v", got, err)
	}
	result, err = h.Backup(BackupRequest{Tool: "codex", Profile: "work", Overwrite: true})
	if err != nil || !result.Success {
		t.Fatalf("confirmed backup = %+v, err = %v", result, err)
	}
	got, err = os.ReadFile(vault.BackupPath("codex", "work", "auth.json"))
	if err != nil || !bytes.Equal(got, live) {
		t.Fatalf("confirmed backup did not save current login: %s, err = %v", got, err)
	}
	if _, err := h.Backup(BackupRequest{Tool: "codex", Profile: "_original", Overwrite: true}); err == nil {
		t.Fatal("API allowed a system profile to be replaced")
	}

	var wg sync.WaitGroup
	results := make(chan bool, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Separate handlers/vault instances still share managed switch exclusion.
			other := NewHandlers(authfile.NewVault(vault.BasePath()), nil, nil, nil)
			r, err := other.Backup(BackupRequest{Tool: "codex", Profile: "new"})
			if err != nil {
				t.Errorf("concurrent backup: %v", err)
				results <- false
				return
			}
			results <- r.Success
		}()
	}
	wg.Wait()
	close(results)
	succeeded := 0
	for success := range results {
		if success {
			succeeded++
		}
	}
	if succeeded != 1 {
		t.Fatalf("concurrent unconfirmed backups succeeded %d times, want exactly one", succeeded)
	}
}

func TestGetCoordinators(t *testing.T) {
	h := NewHandlers(nil, nil, nil, nil)

	// Should return empty coordinators list
	coords, err := h.GetCoordinators()
	if err != nil {
		t.Fatalf("GetCoordinators() error = %v", err)
	}
	if coords == nil {
		t.Fatal("GetCoordinators() returned nil")
	}
	if coords.Coordinators == nil {
		t.Error("GetCoordinators() coordinators list is nil")
	}
}

func TestActivateWithUnknownTool(t *testing.T) {
	h := NewHandlers(nil, nil, nil, nil)

	req := ActivateRequest{
		Tool:    "unknown",
		Profile: "test",
	}

	_, err := h.Activate(req)
	if err == nil {
		t.Error("Activate() expected error for unknown tool")
	}
}

func TestActivateWithMissingProfile(t *testing.T) {
	h := NewHandlers(nil, nil, nil, nil)

	req := ActivateRequest{
		Tool:    "codex",
		Profile: "",
	}

	_, err := h.Activate(req)
	if err == nil || !strings.Contains(err.Error(), "profile is required") {
		t.Errorf("Activate() expected profile required error, got %v", err)
	}
}

func TestActivatePreservesOutgoingCredentials(t *testing.T) {
	for _, tc := range []struct {
		name       string
		liveOwner  string
		backupMode string
		malformed  bool
		wantNamed  bool
		wantBackup bool
	}{
		{name: "rotated named login", liveOwner: "alice", wantNamed: true},
		{name: "unmatched login", liveOwner: "carol", wantBackup: true},
		{name: "always backs up named login", liveOwner: "alice", backupMode: "always", wantNamed: true, wantBackup: true},
		{name: "never retains named login", liveOwner: "alice", backupMode: "never", wantNamed: true},
		{name: "never skips unnamed backup", liveOwner: "carol", backupMode: "never"},
		{name: "malformed target leaves named login intact", liveOwner: "alice", malformed: true},
		{name: "malformed target leaves unmatched login intact", liveOwner: "carol", malformed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			home := filepath.Join(root, "home")
			t.Setenv("HOME", home)
			t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
			t.Setenv("CLAUDE_CONFIG_DIR", "")
			t.Setenv("CAAM_HOME", filepath.Join(root, "caam"))
			t.Setenv("CAAM_KEYCHAIN", "0")
			cfg := config.DefaultSPMConfig()
			if tc.backupMode != "" {
				cfg.Safety.AutoBackupBeforeSwitch = tc.backupMode
			}
			if err := cfg.Save(); err != nil {
				t.Fatal(err)
			}

			vault := authfile.NewVault(filepath.Join(root, "vault"))
			oldAlice := apiActivationCredentials("alice-old", 2000000000000)
			live := apiActivationCredentials(tc.liveOwner+"-rotated", 2000003600000)
			bob := apiActivationCredentials("bob", 2000007200000)
			if tc.malformed {
				bob = []byte(`{"claudeAiOauth":{"accessToken":null}}`)
			}
			for name, credentials := range map[string][]byte{"alice": oldAlice, "bob": bob} {
				writeAPIActivationFile(t, vault.BackupPath("claude", name, ".credentials.json"), credentials)
				writeAPIActivationFile(t, vault.BackupPath("claude", name, ".claude.json"), apiActivationIdentity(name))
				if name != "bob" || !tc.malformed {
					writeAPIActivationBinding(t, vault.BackupPath("claude", name, "meta.json"), credentials, name)
				}
			}
			// A pre-existing recovery snapshot is immutable, even when its
			// account matches the live login.
			original := []byte(`{"claudeAiOauth":{"accessToken":"original-synthetic"}}`)
			writeAPIActivationFile(t, vault.BackupPath("claude", "_original", ".credentials.json"), original)
			livePath := filepath.Join(home, ".claude", ".credentials.json")
			identityPath := filepath.Join(home, ".claude.json")
			writeAPIActivationFile(t, livePath, live)
			writeAPIActivationFile(t, identityPath, apiActivationIdentity(tc.liveOwner))
			writeAPIActivationBinding(t, filepath.Join(filepath.Dir(livePath), claudeidentity.ClaudeIdentityCacheFile), live, tc.liveOwner)

			h := NewHandlers(vault, nil, nil, nil)
			result, err := h.Activate(ActivateRequest{Tool: "claude", Profile: "bob"})
			if tc.malformed {
				if err == nil || result != nil {
					t.Fatalf("malformed target accepted: result=%+v err=%v", result, err)
				}
				assertAPIActivationFile(t, livePath, live)
				assertAPIActivationFile(t, identityPath, apiActivationIdentity(tc.liveOwner))
			} else {
				if err != nil || result == nil || !result.Success {
					t.Fatalf("Activate failed: result=%+v err=%v", result, err)
				}
				assertAPIActivationFile(t, livePath, bob)
				if (result.ResnapshottedProfile == "alice") != tc.wantNamed {
					t.Errorf("resnapshotted profile = %q, want named preservation %v", result.ResnapshottedProfile, tc.wantNamed)
				}
				if (result.AutoBackup != "") != tc.wantBackup {
					t.Errorf("auto backup = %q, want backup %v", result.AutoBackup, tc.wantBackup)
				}
				if tc.wantBackup {
					if !authfile.IsSystemProfile(result.AutoBackup) {
						t.Fatalf("recovery copy is not a system profile: %q", result.AutoBackup)
					}
					assertAPIActivationFile(t, vault.BackupPath("claude", result.AutoBackup, ".credentials.json"), live)
				}
			}
			wantAlice := oldAlice
			if tc.wantNamed {
				wantAlice = live
			}
			assertAPIActivationFile(t, vault.BackupPath("claude", "alice", ".credentials.json"), wantAlice)
			assertAPIActivationFile(t, vault.BackupPath("claude", "bob", ".credentials.json"), bob)
			assertAPIActivationFile(t, vault.BackupPath("claude", "_original", ".credentials.json"), original)
			profiles, err := vault.List("claude")
			if err != nil {
				t.Fatal(err)
			}
			wantCount := 3
			if tc.wantBackup {
				wantCount++
			}
			if len(profiles) != wantCount {
				t.Errorf("profiles = %v, want %d after switch", profiles, wantCount)
			}
			if tc.wantNamed {
				if _, err := h.Activate(ActivateRequest{Tool: "claude", Profile: "alice"}); err != nil {
					t.Fatal(err)
				}
				assertAPIActivationFile(t, livePath, live)
			}
		})
	}
}

func TestAPIActivateUsesPersistedAccountCooldown(t *testing.T) {
	for _, scenario := range []string{"renamed account", "replacement account", "manual restriction", "closed database"} {
		t.Run(scenario, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("CAAM_HOME", filepath.Join(root, "caam"))
			t.Setenv("CODEX_HOME", filepath.Join(root, "codex"))
			if err := config.DefaultSPMConfig().Save(); err != nil {
				t.Fatal(err)
			}
			vault := authfile.NewVault(filepath.Join(root, "vault"))
			credential := func(name string) []byte {
				return []byte(fmt.Sprintf(`{"auth_mode":"apikey","OPENAI_API_KEY":%q}`, "synthetic-"+name))
			}
			livePath := filepath.Join(root, "codex", "auth.json")
			writeAPIActivationFile(t, livePath, credential("live"))
			writeAPIActivationFile(t, vault.BackupPath("codex", "original", "auth.json"), credential("limited"))
			writeAPIActivationFile(t, vault.BackupPath("codex", "renamed", "auth.json"), credential("limited"))
			account, err := vault.CaptureProfileIdentity(authfile.CodexAuthFiles(), "original")
			if err != nil || account == nil {
				t.Fatalf("capture limited account: %v", err)
			}
			path := filepath.Join(root, "caam.db")
			db, err := caamdb.OpenAt(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.SetAccountCooldown("codex", "original", time.Now(), time.Hour, "automatic", account); err != nil {
				t.Fatal(err)
			}
			writeAPIActivationFile(t, vault.BackupPath("codex", "original", "auth.json"), credential("replacement"))
			if scenario == "manual restriction" {
				if _, err := db.SetCooldown("codex", "original", time.Now(), time.Hour, "manual"); err != nil {
					t.Fatal(err)
				}
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			db, err = caamdb.OpenAt(path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if scenario == "closed database" {
				if err := db.Close(); err != nil {
					t.Fatal(err)
				}
			}
			name, want := "original", credential("replacement")
			if scenario == "renamed account" {
				name, want = "renamed", credential("limited")
			}
			h := NewHandlers(vault, nil, db, nil)
			result, err := h.Activate(ActivateRequest{Tool: "codex", Profile: name})
			if scenario == "replacement account" {
				if err != nil || result == nil || !result.Success {
					t.Fatalf("replacement inherited old account restriction: %+v, %v", result, err)
				}
				assertAPIActivationFile(t, livePath, want)
				return
			}
			if scenario == "closed database" {
				if err == nil || result != nil || !strings.Contains(err.Error(), "cooldown") {
					t.Fatalf("failed cooldown read admitted activation: %+v, %v", result, err)
				}
			} else if err != nil || result == nil || result.Success || !strings.Contains(result.Message, "cooldown") {
				t.Fatalf("restriction did not block activation: %+v, %v", result, err)
			}
			assertAPIActivationFile(t, livePath, credential("live"))
			result, err = h.Activate(ActivateRequest{Tool: "codex", Profile: name, Force: true})
			if err != nil || result == nil || !result.Success {
				t.Fatalf("explicit force failed: %+v, %v", result, err)
			}
			assertAPIActivationFile(t, livePath, want)
		})
	}
}

func TestActivateInvalidSafetyConfigDoesNotChangeLogin(t *testing.T) {
	root := t.TempDir()
	t.Setenv("CAAM_HOME", root)
	writeAPIActivationFile(t, config.SPMConfigPath(), []byte("safety:\n  auto_backup_before_switch: invalid\n"))
	vault := authfile.NewVault(filepath.Join(root, "vault"))
	h := NewHandlers(vault, nil, nil, nil)
	result, err := h.Activate(ActivateRequest{Tool: "claude", Profile: "bob"})
	if err == nil || result != nil || !strings.Contains(err.Error(), "safety settings") {
		t.Fatalf("invalid policy accepted: result=%+v err=%v", result, err)
	}
	if _, err := os.Stat(vault.BasePath()); !os.IsNotExist(err) {
		t.Fatalf("invalid policy mutated vault: %v", err)
	}
}

func TestActivateReportsKeptLiveCredentials(t *testing.T) {
	for _, tc := range []struct {
		name       string
		liveToken  string
		liveExpiry int64
	}{
		{name: "identical credentials", liveToken: "alice-saved", liveExpiry: 2000000000000},
		{name: "newer live credentials", liveToken: "alice-rotated", liveExpiry: 2000003600000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			home := filepath.Join(root, "home")
			t.Setenv("HOME", home)
			t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
			t.Setenv("CLAUDE_CONFIG_DIR", "")
			t.Setenv("CAAM_HOME", filepath.Join(root, "caam"))
			t.Setenv("CAAM_KEYCHAIN", "0")
			vault := authfile.NewVault(filepath.Join(root, "vault"))
			saved := apiActivationCredentials("alice-saved", 2000000000000)
			live := apiActivationCredentials(tc.liveToken, tc.liveExpiry)
			identity := apiActivationIdentity("alice")
			savedPath := vault.BackupPath("claude", "alice", ".credentials.json")
			livePath := filepath.Join(home, ".claude", ".credentials.json")
			writeAPIActivationFile(t, savedPath, saved)
			writeAPIActivationFile(t, vault.BackupPath("claude", "alice", ".claude.json"), identity)
			writeAPIActivationBinding(t, vault.BackupPath("claude", "alice", "meta.json"), saved, "alice")
			writeAPIActivationFile(t, livePath, live)
			writeAPIActivationFile(t, filepath.Join(home, ".claude.json"), identity)
			writeAPIActivationBinding(t, filepath.Join(filepath.Dir(livePath), claudeidentity.ClaudeIdentityCacheFile), live, "alice")
			h := NewHandlers(vault, nil, nil, nil)
			for attempt := 0; attempt < 2; attempt++ {
				result, err := h.Activate(ActivateRequest{Tool: "claude", Profile: "alice"})
				if err != nil || result == nil || !result.Success || !result.KeptLive {
					t.Fatalf("attempt %d: no-op response = %+v, err=%v", attempt, result, err)
				}
				if result.Message != "kept live credentials for claude/alice" {
					t.Errorf("attempt %d: misleading message %q", attempt, result.Message)
				}
				if result.AutoBackup != "" || result.ResnapshottedProfile != "" {
					t.Errorf("attempt %d: no-op reported preservation writes: %+v", attempt, result)
				}
				assertAPIActivationFile(t, livePath, live)
				assertAPIActivationFile(t, savedPath, saved)
			}
		})
	}
}

func apiActivationCredentials(token string, expires int64) []byte {
	return []byte(fmt.Sprintf(`{"claudeAiOauth":{"accessToken":%q,"refreshToken":%q,"expiresAt":%d}}`, token, "refresh-"+token, expires))
}

func apiActivationIdentity(account string) []byte {
	return []byte(fmt.Sprintf(`{"oauthAccount":{"accountUuid":%q,"emailAddress":%q},"userID":"shared-machine"}`, "account-"+account, account+"@example.com"))
}

func writeAPIActivationBinding(t *testing.T, path string, credentials []byte, account string) {
	t.Helper()
	fingerprint, err := claudeidentity.ClaudeCredentialFingerprint(credentials)
	if err != nil {
		t.Fatal(err)
	}
	// These synthetic grants have already been checked by the provider. Their
	// local oauthAccount labels alone must never authorize a rotated overwrite.
	binding := &claudeidentity.ClaudeIdentityBinding{
		Identity: claudeidentity.Identity{Provider: "claude", AccountID: "account-" + account,
			OrganizationID: "organization-" + account, Email: account + "@example.com"},
		CredentialFingerprint: fingerprint, VerifiedAt: time.Now().UTC(),
	}
	metadata, err := json.Marshal(map[string]any{"claude_identity": binding})
	if err != nil {
		t.Fatal(err)
	}
	writeAPIActivationFile(t, path, metadata)
}

func writeAPIActivationFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func assertAPIActivationFile(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("unexpected credential content at %s", path)
	}
}

func TestBackupWithUnknownTool(t *testing.T) {
	h := NewHandlers(nil, nil, nil, nil)

	req := BackupRequest{
		Tool:    "unknown",
		Profile: "test",
	}

	_, err := h.Backup(req)
	if err == nil {
		t.Error("Backup() expected error for unknown tool")
	}
}

func TestBackupWithMissingProfile(t *testing.T) {
	h := NewHandlers(nil, nil, nil, nil)

	req := BackupRequest{
		Tool:    "codex",
		Profile: "",
	}

	_, err := h.Backup(req)
	if err == nil || !strings.Contains(err.Error(), "profile is required") {
		t.Errorf("Backup() expected profile required error, got %v", err)
	}
}

func TestDeleteProfileWithUnknownTool(t *testing.T) {
	h := NewHandlers(nil, nil, nil, nil)

	err := h.DeleteProfile("unknown", "test")
	if err == nil || !strings.Contains(err.Error(), "unknown tool") {
		t.Errorf("DeleteProfile() expected unknown tool error, got %v", err)
	}
}

func TestDeleteProfileWithMissingProfile(t *testing.T) {
	h := NewHandlers(nil, nil, nil, nil)

	err := h.DeleteProfile("codex", "")
	if err == nil || !strings.Contains(err.Error(), "profile is required") {
		t.Errorf("DeleteProfile() expected profile required error, got %v", err)
	}
}

func TestDeleteProfileWithNilVault(t *testing.T) {
	h := NewHandlers(nil, nil, nil, nil)

	err := h.DeleteProfile("codex", "test")
	if err == nil {
		t.Error("DeleteProfile() expected error with nil vault")
	}
}

func TestGetProfileWithUnknownTool(t *testing.T) {
	h := NewHandlers(nil, nil, nil, nil)

	_, err := h.GetProfile("unknown-tool", "test")
	if err == nil || !strings.Contains(err.Error(), "unknown tool") {
		t.Errorf("GetProfile() expected unknown tool error, got %v", err)
	}
}

func TestGetProfileWithNilVault(t *testing.T) {
	h := NewHandlers(nil, nil, nil, nil)

	_, err := h.GetProfile("codex", "test")
	if err == nil {
		t.Error("GetProfile() expected error with nil vault")
	}
}

func TestGetProfileHealthWithNilStore(t *testing.T) {
	h := NewHandlers(nil, nil, nil, nil)

	// Should return nil without panic
	health := h.getProfileHealth("claude", "test")
	if health != nil {
		t.Errorf("getProfileHealth() with nil store should return nil, got %v", health)
	}
}

func TestGetProfileIdentityWithNilVault(t *testing.T) {
	h := NewHandlers(nil, nil, nil, nil)

	// Should return nil without panic
	id := h.getProfileIdentity("claude", "test")
	if id != nil {
		t.Errorf("getProfileIdentity() with nil vault should return nil, got %v", id)
	}
}

func TestToolsMapContainsExpectedTools(t *testing.T) {
	expectedTools := []string{"codex", "claude", "gemini"}

	for _, tool := range expectedTools {
		if _, ok := tools[tool]; !ok {
			t.Errorf("tools map missing %q", tool)
		}
	}
}

func TestGetCoordinatorsFromAgentConfig(t *testing.T) {
	var agentHits int
	agentSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agentHits++
		if r.URL.Path != "/coordinators" {
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode([]map[string]any{
			{"name": "csd", "is_healthy": true, "last_check": time.Now().UTC().Format(time.RFC3339)},
			{"name": "css", "is_healthy": false, "last_check": time.Now().UTC().Format(time.RFC3339), "last_error": "ssh tunnel 1.2.3.4: connection refused"},
			{"name": "new", "is_healthy": false},
		})
	}))
	defer agentSrv.Close()
	_, portStr, _ := net.SplitHostPort(agentSrv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	path := filepath.Join(t.TempDir(), "distributed-agent.json")
	fc := agent.FileConfig{
		Port: port,
		Coordinators: []*agent.CoordinatorEndpoint{
			{Name: "csd", DisplayName: "CSD", URL: "http://127.0.0.1:7890", Token: "secret-1", SSH: &agent.SSHTunnel{Host: "100.64.0.5"}},
			{Name: "css", URL: "http://127.0.0.1:7890", Token: "secret-2", SSH: &agent.SSHTunnel{Host: "1.2.3.4"}},
			{Name: "new", URL: "http://100.64.0.9:7890", Token: "secret-3"},
			{Name: "gone", URL: "http://127.0.0.1:7890"},
		},
	}
	if err := agent.WriteFileConfig(path, fc); err != nil {
		t.Fatal(err)
	}

	h := NewHandlers(nil, nil, nil, nil)
	h.agentConfigPath = path
	resp, err := h.GetCoordinators()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]CoordinatorStatus{}
	for _, c := range resp.Coordinators {
		got[c.ID] = c
	}
	if got["csd"].Status != "healthy" || got["csd"].Transport != "ssh" || got["csd"].Endpoint != "http://127.0.0.1:7890 via ssh 100.64.0.5" || got["csd"].LastSeen == "" {
		t.Errorf("csd = %+v", got["csd"])
	}
	if got["css"].Status != "unreachable" || !strings.Contains(got["css"].Error, "connection refused") {
		t.Errorf("css = %+v", got["css"])
	}
	if got["new"].Status != "pending" || got["new"].Transport != "direct" {
		t.Errorf("new = %+v", got["new"])
	}
	if got["gone"].Status != "unknown" {
		t.Errorf("gone = %+v", got["gone"])
	}
	data, _ := json.Marshal(resp)
	if strings.Contains(string(data), "secret-") {
		t.Fatalf("coordinator tokens leaked: %s", data)
	}

	// Agent down: entries remain, marked as such.
	agentSrv.Close()
	resp, err = h.GetCoordinators()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range resp.Coordinators {
		if c.Status != "agent_not_running" {
			t.Errorf("%s status = %q with the agent down", c.ID, c.Status)
		}
	}
}

func TestGetCoordinatorsWithoutAgentConfig(t *testing.T) {
	h := NewHandlers(nil, nil, nil, nil)
	h.agentConfigPath = filepath.Join(t.TempDir(), "missing.json")
	resp, err := h.GetCoordinators()
	if err != nil || resp == nil || resp.Coordinators == nil || len(resp.Coordinators) != 0 {
		t.Fatalf("resp = %+v, err = %v", resp, err)
	}

	single := filepath.Join(t.TempDir(), "agent.json")
	if err := agent.WriteFileConfig(single, agent.FileConfig{Port: 1, CoordinatorURL: "http://localhost:7890"}); err != nil {
		t.Fatal(err)
	}
	h.agentConfigPath = single
	resp, err = h.GetCoordinators()
	if err != nil || len(resp.Coordinators) != 1 || resp.Coordinators[0].Status != "agent_not_running" {
		t.Fatalf("single-coordinator resp = %+v, err = %v", resp, err)
	}

	bad := filepath.Join(t.TempDir(), "bad.json")
	os.WriteFile(bad, []byte("{"), 0o600)
	h.agentConfigPath = bad
	if _, err := h.GetCoordinators(); err == nil {
		t.Fatal("a corrupt agent config must be reported")
	}
}

func TestCoordinatorResponsesDoNotExposeURLOrTransportSecrets(t *testing.T) {
	endpoint := "http://synthetic-user:synthetic-password@localhost:7890/private-path?token=synthetic-query#synthetic-fragment"
	agentSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode([]map[string]any{{
			"name": "remote", "last_check": time.Now().UTC().Format(time.RFC3339),
			"last_error": "Get " + endpoint + ": connection refused; synthetic-bearer",
		}})
	}))
	defer agentSrv.Close()
	_, portText, _ := net.SplitHostPort(agentSrv.Listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	path := filepath.Join(t.TempDir(), "agent.json")
	h := NewHandlers(nil, nil, nil, nil)
	h.agentConfigPath = path
	for _, fc := range []agent.FileConfig{
		{Port: port, CoordinatorURL: endpoint},
		{Port: port, Coordinators: []*agent.CoordinatorEndpoint{{Name: "remote", URL: endpoint, Token: "synthetic-bearer"}}},
	} {
		if err := agent.WriteFileConfig(path, fc); err != nil {
			t.Fatal(err)
		}
		resp, err := h.GetCoordinators()
		if err != nil || len(resp.Coordinators) != 1 || resp.Coordinators[0].Endpoint != "http://localhost:7890" {
			t.Fatalf("coordinators = %+v, err = %v", resp, err)
		}
		body, err := json.Marshal(resp)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{"synthetic-", "private-path"} {
			if strings.Contains(string(body), secret) {
				t.Fatal("coordinator response exposed configured or transport credentials")
			}
		}
	}
	if got := coordinatorDisplayEndpoint("http://user:secret@host:invalid"); got != "invalid coordinator URL" {
		t.Fatalf("malformed endpoint was exposed: %q", got)
	}
	if got := coordinatorErrorSummary("upstream body contains synthetic-bearer"); strings.Contains(got, "synthetic-") {
		t.Fatal("unknown transport error was passed through")
	}
}

func TestProfileReadsLeaveGeminiLegacySnapshotsUntouched(t *testing.T) {
	for _, withCurrent := range []bool{false, true} {
		t.Run(fmt.Sprintf("current=%v", withCurrent), func(t *testing.T) {
			vault := authfile.NewVault(filepath.Join(t.TempDir(), "vault"))
			legacy := []byte(`{"email":"legacy@example.com","access_token":"synthetic-legacy"}`)
			current := []byte(`{"email":"current@example.com","access_token":"synthetic-current"}`)
			legacyPath := vault.BackupPath("gemini", "work", "oauth_credentials.json")
			currentPath := vault.BackupPath("gemini", "work", "oauth_creds.json")
			writeAPIActivationFile(t, legacyPath, legacy)
			if withCurrent {
				writeAPIActivationFile(t, currentPath, current)
			}
			h := NewHandlers(vault, nil, nil, nil)
			profile, err := h.GetProfile("gemini", "work")
			wantEmail := "legacy@example.com"
			if withCurrent {
				wantEmail = "current@example.com"
			}
			if err != nil || profile.Identity == nil || profile.Identity.Email != wantEmail {
				t.Fatalf("profile = %+v, err = %v", profile, err)
			}
			if _, err := h.GetProfiles(""); err != nil {
				t.Fatal(err)
			}
			assertAPIActivationFile(t, legacyPath, legacy)
			if withCurrent {
				assertAPIActivationFile(t, currentPath, current)
			} else if _, err := os.Lstat(currentPath); !os.IsNotExist(err) {
				t.Fatalf("GET migrated legacy snapshot: %v", err)
			}
		})
	}
}

func TestAPIReadsClaudeKeychainWithoutWritingMirror(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", filepath.Join(root, "home"))
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	items := testutil.FakeKeychain(t)
	credential := []byte(`{"claudeAiOauth":{"accessToken":"synthetic-keychain","refreshToken":"synthetic-refresh","expiresAt":1893456000000}}`)
	testutil.FakeKeychainStore(t, items, keychain.ClaudeService, keychain.LoginAccount(), string(credential))
	vault := authfile.NewVault(filepath.Join(root, "vault"))
	writeAPIActivationFile(t, vault.BackupPath("claude", "work", ".credentials.json"), credential)
	h := NewHandlers(vault, nil, nil, nil)
	status, err := h.GetStatus()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, tool := range status.Tools {
		if tool.Tool == "claude" {
			found = tool.LoggedIn && tool.ActiveProfile == "work"
		}
	}
	if !found {
		t.Fatalf("status did not recognize the authoritative keychain: %+v", status.Tools)
	}
	for _, tool := range []string{"", "claude"} {
		if _, err := h.GetProfiles(tool); err != nil {
			t.Fatal(err)
		}
	}
	profile, err := h.GetProfile("claude", "work")
	if err != nil || !profile.Active {
		t.Fatalf("profile = %+v, err = %v", profile, err)
	}
	if _, err := os.Lstat(filepath.Join(root, "home", ".claude", ".credentials.json")); !os.IsNotExist(err) {
		t.Fatalf("GET created a live keychain mirror: %v", err)
	}
	if got, ok := testutil.FakeKeychainRead(t, items, keychain.ClaudeService); !ok || got != string(credential) {
		t.Fatal("GET changed the authoritative keychain")
	}
	assertAPIActivationFile(t, vault.BackupPath("claude", "work", ".credentials.json"), credential)
}

func TestActivityMetadataDoesNotTrustDiagnosticValues(t *testing.T) {
	profiles := map[[2]string]bool{
		{"claude", "work"}:                   true,
		{"codex", "only-other-provider"}:     true,
		{"claude", strings.Repeat("x", 257)}: true,
	}
	for _, tc := range []struct {
		name  string
		key   string
		value any
		want  string
	}{
		{"known profile reference", "from", "work", "work"},
		{"profile syntax is not enough", "from", "synthetic-sensitive-value", ""},
		{"other provider is not enough", "previous_profile", "only-other-provider", ""},
		{"oversized profile is bounded", "switched_to", strings.Repeat("x", 257), ""},
		{"nested profile is not a reference", "from", map[string]any{"profile": "work"}, ""},
		{"known reason", "reason", "refresh_token_expired", "refresh_token_expired"},
		{"reason prefix is not enough", "reason", "refresh_token_expired_sensitive", ""},
		{"provider reason can be a credential", "reason", "synthetic-sensitive-value", ""},
		{"nested reason", "reason", []any{"rate_limit"}, ""},
		{"null operation", "operation", nil, ""},
		{"known algorithm", "algorithm", "smart", "smart"},
		{"arbitrary message", "message", "rate_limit", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := redactDetails(map[string]any{tc.key: tc.value}, "claude", profiles)
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("diagnostic metadata reached response: %v", got)
				}
			} else if len(got) != 1 || got[tc.key] != tc.want {
				t.Fatalf("safe metadata = %v, want %s=%q", got, tc.key, tc.want)
			}
		})
	}
}

func TestActivityDistinguishesEmptyAvailableDatabase(t *testing.T) {
	db, err := caamdb.OpenAt(filepath.Join(t.TempDir(), "caam.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	got, err := NewHandlers(nil, nil, db, nil).GetActivity(0)
	if err != nil || got == nil || !got.Available || got.Events == nil || len(got.Events) != 0 || got.Cooldowns == nil || len(got.Cooldowns) != 0 {
		t.Fatalf("GetActivity = %+v, %v; want available empty lists", got, err)
	}
}
