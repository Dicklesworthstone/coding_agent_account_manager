package usage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/logs"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/vaulttransfer"
)

type savedQuotaTransport func(*http.Request) (*http.Response, error)

func (f savedQuotaTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func writeSavedQuotaFixture(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestSavedQuotaUsesCapturedVaultCredentialAndFixedProviderEndpoint(t *testing.T) {
	for _, tool := range []string{"claude", "codex", "cursor"} {
		t.Run(tool, func(t *testing.T) {
			root := t.TempDir()
			vault := authfile.NewVault(filepath.Join(root, "vault"))
			auth := `{"tokens":{"access_token":"synthetic-saved-access","refresh_token":"synthetic-saved-renewal","account_id":"saved-workspace"}}`
			file := "auth.json"
			if tool == "claude" {
				file = ".credentials.json"
				auth = `{"claudeAiOauth":{"accessToken":"synthetic-saved-access","refreshToken":"synthetic-saved-renewal"}}`
			} else if tool == "cursor" {
				auth = `{"accessToken":"synthetic-saved-access","refreshToken":"synthetic-saved-renewal"}`
			}
			writeSavedQuotaFixture(t, vault.BackupPath(tool, "work", file), auth)
			liveHome := filepath.Join(root, "native-decoy")
			t.Setenv("CODEX_HOME", liveHome)
			t.Setenv("CURSOR_CONFIG_DIR", liveHome)
			t.Setenv("CURSOR_API_KEY", "synthetic-native-decoy")
			writeSavedQuotaFixture(t, filepath.Join(liveHome, "config.toml"), "chatgpt_base_url = \"https://must-not-receive.example.test/\"\n")
			writeSavedQuotaFixture(t, filepath.Join(liveHome, "auth.json"), `{"OPENAI_API_KEY":"synthetic-native-decoy"}`)
			snapshot, err := vaulttransfer.Capture(root)
			if err != nil {
				t.Fatal(err)
			}
			observed, err := CaptureSavedQuotaCredential(vault, tool, "work")
			if err != nil {
				t.Fatal(err)
			}
			oldTransport := http.DefaultTransport
			t.Cleanup(func() { http.DefaultTransport = oldTransport })
			requests := 0
			http.DefaultTransport = savedQuotaTransport(func(req *http.Request) (*http.Response, error) {
				requests++
				wantHost := "api.anthropic.com"
				body := `{"five_hour":{"utilization":40,"resets_at":"2027-01-01T10:00:00Z"}}`
				if tool == "codex" {
					wantHost = "chatgpt.com"
					body = `{"rate_limit":{"primary_window":{"used_percent":40,"reset_at":1798797600,"limit_window_seconds":18000}}}`
				} else if tool == "cursor" {
					wantHost = "api2.cursor.sh"
					body = `{}`
					if req.URL.Path == cursorPeriodUsagePath {
						body = `{"planUsage":{"limit":100,"includedSpend":40,"apiPercentUsed":40}}`
					}
				}
				if req.URL.Scheme != "https" || req.URL.Host != wantHost || req.Header.Get("Authorization") != "Bearer synthetic-saved-access" {
					t.Errorf("request used wrong source or endpoint: host=%s", req.URL.Host)
				}
				if tool == "codex" && req.Header.Get("ChatGPT-Account-Id") != "saved-workspace" {
					t.Error("selected Codex workspace was lost")
				}
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
			})
			info, err := observed.Fetch(context.Background())
			wantRequests := 1
			if tool == "cursor" {
				wantRequests = 3
			}
			if err != nil || !info.NumericQuotaKnown() || info.PrimaryWindow.UsedPercent != 40 || requests != wantRequests {
				t.Fatalf("saved measurement failed: %+v, %v, requests=%d", info, err, requests)
			}
			if err := snapshot.Check(); err != nil {
				t.Fatalf("quota mutated state: %v", err)
			}
			if strings.Contains(fmt.Sprintf("%#v", observed), "synthetic-") {
				t.Fatal("saved observation exposes credentials in diagnostics")
			}
		})
	}
}

func TestSavedQuotaRefusesUnsupportedSourcesAndChangedGeneration(t *testing.T) {
	for _, tc := range []struct {
		name, auth, config string
		want               error
	}{
		{"selected API key", `{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-key","tokens":{"access_token":"unused-oauth"}}`, "", ErrSavedQuotaUnsupported},
		{"external keyring", `{"tokens":{"access_token":"synthetic-access"}}`, "cli_auth_credentials_store = \"keyring\"\n", ErrSavedQuotaUnsupported},
		{"custom endpoint", `{"tokens":{"access_token":"synthetic-access"}}`, "chatgpt_base_url = \"https://custom.example.test/\"\n", ErrSavedQuotaUnsupported},
		{"malformed token", `{"tokens":{"access_token":5}}`, "", ErrSavedQuotaUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vault := authfile.NewVault(filepath.Join(t.TempDir(), "vault"))
			writeSavedQuotaFixture(t, vault.BackupPath("codex", "work", "auth.json"), tc.auth)
			if tc.config != "" {
				writeSavedQuotaFixture(t, vault.BackupPath("codex", "work", "config.toml"), tc.config)
			}
			if _, err := CaptureSavedQuotaCredential(vault, "codex", "work"); !errors.Is(err, tc.want) {
				t.Fatalf("capture error=%v, want=%v", err, tc.want)
			}
		})
	}
	vault := authfile.NewVault(filepath.Join(t.TempDir(), "vault"))
	path := vault.BackupPath("codex", "work", "auth.json")
	writeSavedQuotaFixture(t, path, `{"tokens":{"access_token":"synthetic-original","refresh_token":"synthetic-refresh"}}`)
	observed, err := CaptureSavedQuotaCredential(vault, "codex", "work")
	if err != nil {
		t.Fatal(err)
	}
	writeSavedQuotaFixture(t, path, `{"tokens":{"access_token":"synthetic-replaced","refresh_token":"synthetic-refresh"}}`)
	oldTransport := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = oldTransport })
	http.DefaultTransport = savedQuotaTransport(func(*http.Request) (*http.Response, error) {
		t.Error("changed source reached provider")
		return nil, errors.New("must not request")
	})
	if info, err := observed.Fetch(context.Background()); info != nil || !errors.Is(err, ErrSavedQuotaChanged) {
		t.Fatalf("changed source fetched: %+v, %v", info, err)
	}
}

func TestSavedQuotaDoesNotFollowProviderRedirect(t *testing.T) {
	vault := authfile.NewVault(filepath.Join(t.TempDir(), "vault"))
	writeSavedQuotaFixture(t, vault.BackupPath("codex", "work", "auth.json"), `{"tokens":{"access_token":"synthetic-access"}}`)
	observed, err := CaptureSavedQuotaCredential(vault, "codex", "work")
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
	info, err := observed.Fetch(context.Background())
	if err == nil || requests != 1 || info.NumericQuotaKnown() {
		t.Fatalf("redirect followed or mistaken for quota: requests=%d info=%+v err=%v", requests, info, err)
	}
}

func TestSavedQuotaNativeReadersUsePrivateCapturedAccess(t *testing.T) {
	for _, tc := range []struct{ tool, layout string }{{"grok", "flat"}, {"grok", "keyed"}, {"agy", "native"}} {
		t.Run(tc.tool+"/"+tc.layout, func(t *testing.T) {
			tool := tc.tool
			root := t.TempDir()
			vault := authfile.NewVault(filepath.Join(root, "vault"))
			file, auth := "auth.json", grokBillingFreshFixture
			if tc.layout == "keyed" {
				auth = `{"https://auth.x.ai::selected":` + auth + `}`
			}
			if tool == "agy" {
				file = agyCredentialName
				auth = `{"token":{"access_token":"SYNTHETIC-ACCESS","refresh_token":"SYNTHETIC-REFRESH","expiry":"2099-01-01T00:00:00Z"}}`
			}
			writeSavedQuotaFixture(t, vault.BackupPath(tool, "work", file), auth)
			decoy := filepath.Join(root, "native")
			writeSavedQuotaFixture(t, filepath.Join(decoy, file), `{"access_token":"SYNTHETIC-DECOY"}`)
			t.Setenv("GROK_HOME", decoy)
			t.Setenv("GEMINI_HOME", decoy)
			t.Setenv("CURSOR_API_KEY", "SYNTHETIC-DECOY")
			for _, key := range []string{"GROK_BASE_URL", "GROK_API_BASE_URL", "XAI_BASE_URL"} {
				t.Setenv(key, "https://must-not-receive.example.test")
			}
			var bin, calls, staged string
			if tool == "grok" {
				fetcher, log := grokBillingProcessFixture(t, `{"protocolVersion":1,"authMethods":[{"id":"cached_token"}]}`)
				bin, calls, staged = fetcher.Bin, log, os.Getenv("CAAM_TEST_BILLING_CAPTURE")
			} else {
				staged = filepath.Join(t.TempDir(), "staged-auth")
				action := "cat \"$GEMINI_HOME/antigravity-cli/antigravity-oauth-token\" > " + agyShellQuote(staged) + "\n" +
					"printf '%s' " + agyShellQuote(agyQuotaFixture(time.Now()))
				bin, calls = fakeAgyQuotaCLI(t, "1.5.22", action)
			}
			t.Setenv("PATH", filepath.Dir(bin)+string(os.PathListSeparator)+os.Getenv("PATH"))
			before, err := vaulttransfer.Capture(root)
			if err != nil {
				t.Fatal(err)
			}
			selected, err := CaptureSavedQuotaCredential(vault, tool, "work")
			if err != nil {
				t.Fatal(err)
			}
			info, err := selected.Fetch(context.Background())
			if err != nil || info == nil || info.Provider != tool || !info.NumericQuotaKnown() {
				t.Fatalf("saved native quota failed: %+v, %v", info, err)
			}
			access, err := os.ReadFile(staged)
			if err != nil || !strings.Contains(string(access), "SYNTHETIC-ACCESS") || strings.Contains(string(access), "REFRESH") || strings.Contains(string(access), "DECOY") {
				t.Fatal("native probe did not use only the captured access grant")
			}
			invocations, err := os.ReadFile(calls)
			want := "start\ninitialize\nauthenticate\nsession/new\n_x.ai/billing\n"
			if tool == "agy" {
				want = "--version\nusage --output-format json\n"
			}
			if err != nil || string(invocations) != want {
				t.Fatalf("unexpected native quota protocol: %q, %v", invocations, err)
			}
			if before.Check() != nil {
				t.Fatal("quota probe changed the vault or native account")
			}
			encoded, err := json.Marshal(info)
			if err != nil || strings.Contains(string(encoded), "SYNTHETIC-") || strings.Contains(fmt.Sprintf("%#v", selected), "SYNTHETIC-") {
				t.Fatal("quota result or captured-source diagnostic exposed credentials")
			}
		})
	}
}

func TestSavedQuotaNativeAuthenticationNeverFallsBack(t *testing.T) {
	for _, tc := range []struct {
		name, tool, file, data string
		want                   error
	}{
		{"Cursor selected key ignores cached session", "cursor", "auth.json", `{"apiKey":"synthetic-selected-key","accessToken":"synthetic-other-session"}`, ErrSavedQuotaUnsupported},
		{"Cursor keychain labels are not a grant", "cursor", "cli-config.json", `{"authInfo":{"email":"work@example.test"}}`, ErrSavedQuotaUnsupported},
		{"Cursor malformed selected credential", "cursor", "auth.json", `{"accessToken":42}`, ErrSavedQuotaUnavailable},
		{"Grok conflicting access aliases", "grok", "auth.json", `{"key":"synthetic-one","access_token":"synthetic-two","expires_at":"2099-01-01T00:00:00Z"}`, ErrSavedQuotaUnavailable},
		{"Grok ambiguous native grants", "grok", "auth.json", `{"https://auth.x.ai::one":` + grokBillingFreshFixture + `,"https://auth.x.ai::two":` + grokBillingFreshFixture + `}`, ErrSavedQuotaUnsupported},
		{"Grok selected API key with cached access", "grok", "auth.json", `{"api_key":"synthetic-api-key","key":"synthetic-access","expires_at":"2099-01-01T00:00:00Z"}`, ErrSavedQuotaUnsupported},
		{"Grok selected deployment key", "grok", "auth.json", `{"deployment_key":"synthetic-deployment","key":"synthetic-access","expires_at":"2099-01-01T00:00:00Z"}`, ErrSavedQuotaUnsupported},
		{"Grok unsupported native method", "grok", "auth.json", `{"auth_mode":"api_key","key":"synthetic-access","expires_at":"2099-01-01T00:00:00Z"}`, ErrSavedQuotaUnsupported},
		{"AGY Google OAuth is not Antigravity", "agy", "oauth_creds.json", `{"access_token":"synthetic-google","refresh_token":"synthetic-google-renewal"}`, ErrSavedQuotaUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			vault := authfile.NewVault(filepath.Join(root, "vault"))
			writeSavedQuotaFixture(t, vault.BackupPath(tc.tool, "work", tc.file), tc.data)
			// Neither a same-named isolated account nor ambient native auth can
			// rescue an unsupported authoritative saved credential.
			decoy := filepath.Join(root, "isolated", tc.tool, "work")
			writeSavedQuotaFixture(t, filepath.Join(decoy, "auth.json"), `{"accessToken":"synthetic-decoy","key":"synthetic-decoy"}`)
			t.Setenv("CURSOR_CONFIG_DIR", decoy)
			t.Setenv("GROK_HOME", decoy)
			t.Setenv("GEMINI_HOME", decoy)
			selected, err := CaptureSavedQuotaCredential(vault, tc.tool, "work")
			if selected != nil || !errors.Is(err, tc.want) {
				t.Fatalf("unsupported saved source admitted: %v, want %v", err, tc.want)
			}
		})
	}
}

func TestSavedCursorQuotaDiscardsChangesAndRetainsCapturedToken(t *testing.T) {
	for _, change := range []string{"credential", "directory"} {
		t.Run(change, func(t *testing.T) {
			vault := authfile.NewVault(filepath.Join(t.TempDir(), "vault"))
			path := vault.BackupPath("cursor", "work", "auth.json")
			writeSavedQuotaFixture(t, path, `{"accessToken":"synthetic-selected"}`)
			selected, err := CaptureSavedQuotaCredential(vault, "cursor", "work")
			if err != nil {
				t.Fatal(err)
			}
			previous := http.DefaultTransport
			t.Cleanup(func() { http.DefaultTransport = previous })
			requests := 0
			http.DefaultTransport = savedQuotaTransport(func(req *http.Request) (*http.Response, error) {
				requests++
				if req.URL.Host != "api2.cursor.sh" || req.Header.Get("Authorization") != "Bearer synthetic-selected" {
					t.Error("in-flight measurement changed account or endpoint")
				}
				if requests == 1 {
					if change == "directory" {
						if err := os.Rename(filepath.Dir(path), filepath.Dir(path)+"-previous"); err != nil {
							t.Fatal(err)
						}
					}
					writeSavedQuotaFixture(t, path, `{"accessToken":"synthetic-replacement"}`)
				}
				body := `{}`
				if req.URL.Path == cursorPeriodUsagePath {
					body = `{"planUsage":{"limit":100,"includedSpend":0,"apiPercentUsed":0}}`
				}
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
			})
			info, err := selected.Fetch(context.Background())
			if info != nil || !errors.Is(err, ErrSavedQuotaChanged) || requests != 3 {
				t.Fatalf("changed account produced a measurement: %+v, %v; requests=%d", info, err, requests)
			}
		})
	}
}

func TestSavedAgyQuotaChecksGenerationBeforeGrantDisclosure(t *testing.T) {
	vault := authfile.NewVault(filepath.Join(t.TempDir(), "vault"))
	path := vault.BackupPath("agy", "work", agyCredentialName)
	auth := `{"token":{"access_token":"synthetic-selected","expiry":"2099-01-01T00:00:00Z"}}`
	writeSavedQuotaFixture(t, path, auth)
	selected, err := CaptureSavedQuotaCredential(vault, "agy", "work")
	if err != nil {
		t.Fatal(err)
	}
	// Version discovery is credential-free. Replacing the saved account in
	// that process must prevent the subsequent credential-bearing command.
	bin, calls := fakeAgyQuotaCLI(t, "1.5.22", "exit 93")
	script := "#!/bin/sh\nset -eu\nprintf '%s\\n' \"$*\" >> " + agyShellQuote(calls) + "\n" +
		"[ \"$1\" = --version ] || exit 94\n" +
		"[ ! -e \"$GEMINI_HOME/antigravity-cli/antigravity-oauth-token\" ] || exit 95\n" +
		"printf '%s' '{\"token\":{\"access_token\":\"synthetic-replacement\"}}' > " + agyShellQuote(path) + "\n" +
		"printf '1.5.22\\n'\n"
	if err := os.WriteFile(bin, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", filepath.Dir(bin)+string(os.PathListSeparator)+os.Getenv("PATH"))
	info, err := selected.Fetch(context.Background())
	if info != nil || !errors.Is(err, ErrSavedQuotaChanged) {
		t.Fatalf("replaced saved account was measured: %+v, %v", info, err)
	}
	invocations, err := os.ReadFile(calls)
	if err != nil || string(invocations) != "--version\n" {
		t.Fatalf("changed source reached native quota: %q, %v", invocations, err)
	}
}

func TestUsageInfo_AvailabilityScore(t *testing.T) {
	tests := []struct {
		name     string
		info     *UsageInfo
		expected int
	}{
		{
			name:     "nil returns 0",
			info:     nil,
			expected: 0,
		},
		{
			name:     "error returns 0",
			info:     &UsageInfo{Error: "some error"},
			expected: 0,
		},
		{
			name:     "empty info has no measured capacity",
			info:     &UsageInfo{},
			expected: 0,
		},
		{
			name: "primary 50% used",
			info: &UsageInfo{
				PrimaryWindow: &UsageWindow{Utilization: 0.5},
			},
			expected: 75, // 100 - 50*0.5 = 75
		},
		{
			name: "primary 100% used",
			info: &UsageInfo{
				PrimaryWindow: &UsageWindow{Utilization: 1.0},
			},
			expected: 50, // 100 - 50*1.0 = 50
		},
		{
			name: "all windows at 50%",
			info: &UsageInfo{
				PrimaryWindow:   &UsageWindow{Utilization: 0.5},
				SecondaryWindow: &UsageWindow{Utilization: 0.5},
				TertiaryWindow:  &UsageWindow{Utilization: 0.5},
			},
			expected: 55, // 100 - 25 - 12.5 - 7.5 = 55
		},
		{
			name: "all at 100% with no credits",
			info: &UsageInfo{
				PrimaryWindow:   &UsageWindow{Utilization: 1.0},
				SecondaryWindow: &UsageWindow{Utilization: 1.0},
				TertiaryWindow:  &UsageWindow{Utilization: 1.0},
				Credits:         &CreditInfo{HasCredits: false, Unlimited: false},
			},
			expected: 0, // 100 - 50 - 25 - 15 - 10 = 0
		},
		{
			name: "uses UsedPercent when Utilization is 0",
			info: &UsageInfo{
				PrimaryWindow: &UsageWindow{UsedPercent: 50},
			},
			expected: 75,
		},
		{
			name: "unlimited credits don't penalize",
			info: &UsageInfo{
				PrimaryWindow: &UsageWindow{},
				Credits:       &CreditInfo{HasCredits: false, Unlimited: true},
			},
			expected: 100,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			score := tc.info.AvailabilityScore()
			if score != tc.expected {
				t.Errorf("AvailabilityScore() = %d, expected %d", score, tc.expected)
			}
		})
	}
}

func TestUsageInfo_IsNearLimit(t *testing.T) {
	threshold := 0.8

	tests := []struct {
		name     string
		info     *UsageInfo
		expected bool
	}{
		{
			name:     "nil returns false",
			info:     nil,
			expected: false,
		},
		{
			name:     "empty info returns false",
			info:     &UsageInfo{},
			expected: false,
		},
		{
			name: "primary below threshold",
			info: &UsageInfo{
				PrimaryWindow: &UsageWindow{Utilization: 0.7},
			},
			expected: false,
		},
		{
			name: "primary at threshold",
			info: &UsageInfo{
				PrimaryWindow: &UsageWindow{Utilization: 0.8},
			},
			expected: true,
		},
		{
			name: "secondary above threshold",
			info: &UsageInfo{
				PrimaryWindow:   &UsageWindow{Utilization: 0.5},
				SecondaryWindow: &UsageWindow{Utilization: 0.9},
			},
			expected: true,
		},
		{
			name: "tertiary above threshold",
			info: &UsageInfo{
				PrimaryWindow:  &UsageWindow{Utilization: 0.5},
				TertiaryWindow: &UsageWindow{Utilization: 0.85},
			},
			expected: true,
		},
		{
			name: "model window above threshold",
			info: &UsageInfo{
				PrimaryWindow: &UsageWindow{Utilization: 0.5},
				ModelWindows: map[string]*UsageWindow{
					"claude-3-opus": {Utilization: 0.95},
				},
			},
			expected: true,
		},
		{
			name: "all below threshold",
			info: &UsageInfo{
				PrimaryWindow:   &UsageWindow{Utilization: 0.5},
				SecondaryWindow: &UsageWindow{Utilization: 0.6},
				TertiaryWindow:  &UsageWindow{Utilization: 0.7},
				ModelWindows: map[string]*UsageWindow{
					"claude-3-opus": {Utilization: 0.5},
				},
			},
			expected: false,
		},
		{
			name: "uses UsedPercent when Utilization is 0",
			info: &UsageInfo{
				PrimaryWindow: &UsageWindow{UsedPercent: 85},
			},
			expected: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := tc.info.IsNearLimit(threshold)
			if result != tc.expected {
				t.Errorf("IsNearLimit(%v) = %v, expected %v", threshold, result, tc.expected)
			}
		})
	}
}

func TestUsageInfo_TimeUntilReset(t *testing.T) {
	now := time.Now()
	future1h := now.Add(time.Hour)
	future2h := now.Add(2 * time.Hour)
	future30m := now.Add(30 * time.Minute)
	past := now.Add(-time.Hour)

	tests := []struct {
		name        string
		info        *UsageInfo
		expectZero  bool
		expectRange [2]time.Duration // min, max expected
	}{
		{
			name:       "nil returns 0",
			info:       nil,
			expectZero: true,
		},
		{
			name:       "empty info returns 0",
			info:       &UsageInfo{},
			expectZero: true,
		},
		{
			name: "primary window only",
			info: &UsageInfo{
				PrimaryWindow: &UsageWindow{ResetsAt: future1h},
			},
			expectRange: [2]time.Duration{55 * time.Minute, 65 * time.Minute},
		},
		{
			name: "picks earliest window",
			info: &UsageInfo{
				PrimaryWindow:   &UsageWindow{ResetsAt: future2h},
				SecondaryWindow: &UsageWindow{ResetsAt: future1h},
			},
			expectRange: [2]time.Duration{55 * time.Minute, 65 * time.Minute},
		},
		{
			name: "tertiary is earliest",
			info: &UsageInfo{
				PrimaryWindow:  &UsageWindow{ResetsAt: future2h},
				TertiaryWindow: &UsageWindow{ResetsAt: future30m},
			},
			expectRange: [2]time.Duration{25 * time.Minute, 35 * time.Minute},
		},
		{
			name: "model window is earliest",
			info: &UsageInfo{
				PrimaryWindow: &UsageWindow{ResetsAt: future2h},
				ModelWindows: map[string]*UsageWindow{
					"opus": {ResetsAt: future30m},
				},
			},
			expectRange: [2]time.Duration{25 * time.Minute, 35 * time.Minute},
		},
		{
			name: "past reset returns 0",
			info: &UsageInfo{
				PrimaryWindow: &UsageWindow{ResetsAt: past},
			},
			expectZero: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := tc.info.TimeUntilReset()
			if tc.expectZero {
				if result != 0 {
					t.Errorf("TimeUntilReset() = %v, expected 0", result)
				}
			} else {
				if result < tc.expectRange[0] || result > tc.expectRange[1] {
					t.Errorf("TimeUntilReset() = %v, expected in range [%v, %v]",
						result, tc.expectRange[0], tc.expectRange[1])
				}
			}
		})
	}
}

func TestMultiProfileFetcher_NilFetcherDoesNotPanic(t *testing.T) {
	t.Run("nil receiver", func(t *testing.T) {
		var m *MultiProfileFetcher
		results := m.FetchAllProfiles(context.Background(), "claude", map[string]ProfileCredential{
			"work": {AccessToken: "token"},
		})
		if len(results) != 1 {
			t.Fatalf("results len = %d, want 1", len(results))
		}
		if results[0].Usage == nil {
			t.Fatal("results[0].Usage is nil")
		}
		if results[0].Usage.Error == "" {
			t.Fatal("results[0].Usage.Error is empty, want error")
		}
	})

	t.Run("claude nil fetcher", func(t *testing.T) {
		m := &MultiProfileFetcher{}
		results := m.FetchAllProfiles(context.Background(), "claude", map[string]ProfileCredential{
			"work": {AccessToken: "token"},
		})
		if len(results) != 1 {
			t.Fatalf("results len = %d, want 1", len(results))
		}
		if results[0].Usage == nil {
			t.Fatal("results[0].Usage is nil")
		}
		if results[0].Usage.Error == "" {
			t.Fatal("results[0].Usage.Error is empty, want error")
		}
	})

	t.Run("codex nil fetcher", func(t *testing.T) {
		m := &MultiProfileFetcher{}
		results := m.FetchAllProfiles(context.Background(), "codex", map[string]ProfileCredential{
			"work": {AccessToken: "token"},
		})
		if len(results) != 1 {
			t.Fatalf("results len = %d, want 1", len(results))
		}
		if results[0].Usage == nil {
			t.Fatal("results[0].Usage is nil")
		}
		if results[0].Usage.Error == "" {
			t.Fatal("results[0].Usage.Error is empty, want error")
		}
	})
}

type countingLogScanner struct {
	mu    sync.Mutex
	scans int
}

func (s *countingLogScanner) Scan(ctx context.Context, logDir string, since time.Time) (*logs.ScanResult, error) {
	s.mu.Lock()
	s.scans++
	s.mu.Unlock()
	now := time.Now()
	return &logs.ScanResult{Provider: "claude", Since: since, Until: now, Entries: []*logs.LogEntry{
		{Timestamp: now.Add(-3 * time.Hour), Model: "m", InputTokens: 600, OutputTokens: 400, TotalTokens: 1000},
		{Timestamp: now.Add(-2 * time.Hour), Model: "m", InputTokens: 600, OutputTokens: 400, TotalTokens: 1000},
		{Timestamp: now.Add(-time.Hour), Model: "m", InputTokens: 600, OutputTokens: 400, TotalTokens: 1000},
	}}, nil
}

func (s *countingLogScanner) LogDir() string { return "" }

// Local session logs carry no account identity, so they are read once per
// call and shared by every profile instead of once per profile.
func TestMultiProfileFetcherScansLogsOncePerCall(t *testing.T) {
	scanner := &countingLogScanner{}
	multi := logs.NewMultiScanner()
	multi.Register("claude", scanner)
	m := &MultiProfileFetcher{logScanner: multi}
	results := m.FetchAllProfiles(context.Background(), "claude", map[string]ProfileCredential{"a": {AccessToken: "t"}, "b": {AccessToken: "t"}, "c": {AccessToken: "t"}, "d": {AccessToken: "t"}})
	if len(results) != 4 {
		t.Fatalf("results = %d, want 4", len(results))
	}
	for _, r := range results {
		if r.Usage == nil || r.Usage.BurnRate == nil {
			t.Fatalf("%s has no burn rate: %+v", r.ProfileName, r.Usage)
		}
	}
	if scanner.scans != 1 {
		t.Fatalf("logs scanned %d times for 4 profiles, want once", scanner.scans)
	}
	if rows := (&MultiProfileFetcher{logScanner: multi}).FetchAllProfiles(context.Background(), "codex", map[string]ProfileCredential{"x": {AccessToken: "t"}}); rows[0].Usage.BurnRate != nil {
		t.Fatal("a provider without a scanner got another provider's burn rate")
	}
}

func TestCodexFetcher_Fetch_BalanceParsing(t *testing.T) {
	tests := []struct {
		name     string
		balance  string
		expected float64
		absent   bool
		invalid  bool
	}{
		{name: "numeric balance", balance: "12.34", expected: 12.34},
		{name: "string balance", balance: `"45.67"`, expected: 45.67},
		{name: "comma balance", balance: `"1,234.50"`, expected: 1234.50},
		{name: "zero balance", balance: "0", expected: 0},
		{name: "finite negative balance", balance: "-12.34", expected: -12.34},
		{name: "null balance", balance: "null", absent: true},
		{name: "empty string balance", balance: `""`, absent: true},
		{name: "blank string balance", balance: `"   "`, absent: true},
		{name: "NaN balance", balance: `"NaN"`, invalid: true},
		{name: "positive infinite balance", balance: `"+Inf"`, invalid: true},
		{name: "negative infinite balance", balance: `"-Inf"`, invalid: true},
		{name: "infinity balance", balance: `"Infinity"`, invalid: true},
		{name: "negative infinity balance", balance: `"-Infinity"`, invalid: true},
		{name: "numeric overflow", balance: "1e999", invalid: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// A response without a measured general window is degraded and
			// returns an error (see the quota-response tests), so carry one
			// here to test balance parsing on a successful fetch.
			payload := fmt.Sprintf(`{"plan_type":"pro","rate_limit":{"primary_window":{"used_percent":10,"reset_at":1900000000,"limit_window_seconds":18000}},"credits":{"has_credits":true,"unlimited":false,"balance":%s}}`, tc.balance)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != CodexUsagePath {
					t.Fatalf("unexpected path: %s", r.URL.Path)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, payload)
			}))
			defer server.Close()

			fetcher := NewCodexFetcher()
			fetcher.baseURL = server.URL

			info, err := fetcher.Fetch(context.Background(), "token")
			if tc.invalid {
				if err == nil || info == nil || info.Error == "" || info.QuotaStatus != QuotaUnavailable || info.NumericQuotaKnown() {
					t.Fatalf("invalid balance accepted as usable quota: info=%+v err=%v", info, err)
				}
				if data, marshalErr := json.Marshal(info); marshalErr != nil || !json.Valid(data) {
					t.Fatalf("invalid balance escaped into usage JSON: %q, %v", data, marshalErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Fetch() error = %v", err)
			}
			if info.Credits == nil || !info.NumericQuotaKnown() {
				t.Fatalf("valid balance lost credit metadata or measured quota: %+v", info)
			}
			if tc.absent {
				if info.Credits.Balance != nil {
					t.Fatalf("absent balance manufactured a number: %v", *info.Credits.Balance)
				}
				return
			}
			if info.Credits.Balance == nil {
				t.Fatalf("expected credits balance, got nil")
			}
			if got := *info.Credits.Balance; got != tc.expected {
				t.Fatalf("balance = %v, expected %v", got, tc.expected)
			}
		})
	}
}

func TestCodexBalanceNonFiniteErrorsDoNotRepeatInput(t *testing.T) {
	for _, raw := range []string{`"NaN"`, `"+Inf"`, `"-Infinity"`} {
		var balance codexBalance
		if err := json.Unmarshal([]byte(raw), &balance); err == nil || err.Error() != "credit balance must be finite" {
			t.Errorf("non-finite balance error must be bounded and omit provider input: %v", err)
		}
		if balance.Value != nil {
			t.Error("non-finite balance retained a numeric value")
		}
	}
}

// TestClaudeFetcher_Fetch_PercentScaling is a regression test for issue #52.
// The Claude OAuth usage API reports utilization on a 0-100 percent scale
// (1.0 == 1%, 4.0 == 4%, 100.0 == 100%). Earlier code treated any value
// <= 1.0 as a 0-1 fraction and multiplied by 100, so a fresh subscription at
// 1.0% weekly usage was mis-reported as 100%. Values must be taken as percents
// directly: UsedPercent == floor(apiValue) and Utilization == apiValue/100.
func TestClaudeFetcher_Fetch_PercentScaling(t *testing.T) {
	tests := []struct {
		name            string
		apiValue        float64
		wantUsedPercent int
		wantUtilization float64
	}{
		{name: "half percent", apiValue: 0.5, wantUsedPercent: 0, wantUtilization: 0.005},
		{name: "one percent boundary", apiValue: 1.0, wantUsedPercent: 1, wantUtilization: 0.01},
		{name: "four percent", apiValue: 4.0, wantUsedPercent: 4, wantUtilization: 0.04},
		{name: "full", apiValue: 100.0, wantUsedPercent: 100, wantUtilization: 1.0},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			payload := fmt.Sprintf(
				`{"five_hour":{"utilization":%g,"resets_at":""},"seven_day":{"utilization":%g,"resets_at":""},"opus":{"utilization":%g,"resets_at":""}}`,
				tc.apiValue, tc.apiValue, tc.apiValue,
			)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, payload)
			}))
			defer server.Close()

			fetcher := NewClaudeFetcher()
			fetcher.baseURL = server.URL

			info, err := fetcher.Fetch(context.Background(), "token")
			if err != nil {
				t.Fatalf("Fetch() error = %v", err)
			}

			for _, w := range []struct {
				label  string
				window *UsageWindow
			}{
				{"primary", info.PrimaryWindow},
				{"secondary", info.SecondaryWindow},
				{"tertiary", info.TertiaryWindow},
			} {
				if w.window == nil {
					t.Fatalf("%s window is nil", w.label)
				}
				if w.window.UsedPercent != tc.wantUsedPercent {
					t.Errorf("%s UsedPercent = %d, want %d (apiValue=%g)",
						w.label, w.window.UsedPercent, tc.wantUsedPercent, tc.apiValue)
				}
				if diff := w.window.Utilization - tc.wantUtilization; diff > 1e-9 || diff < -1e-9 {
					t.Errorf("%s Utilization = %g, want %g (apiValue=%g)",
						w.label, w.window.Utilization, tc.wantUtilization, tc.apiValue)
				}
			}
		})
	}
}

func TestUsageInfo_MostConstrainedWindow(t *testing.T) {
	tests := []struct {
		name     string
		info     *UsageInfo
		expected float64 // expected utilization of most constrained
	}{
		{
			name:     "nil returns nil",
			info:     nil,
			expected: -1, // signal for nil
		},
		{
			name:     "empty info returns nil",
			info:     &UsageInfo{},
			expected: -1,
		},
		{
			name: "primary is most constrained",
			info: &UsageInfo{
				PrimaryWindow:   &UsageWindow{Utilization: 0.9},
				SecondaryWindow: &UsageWindow{Utilization: 0.5},
			},
			expected: 0.9,
		},
		{
			name: "tertiary is most constrained",
			info: &UsageInfo{
				PrimaryWindow:  &UsageWindow{Utilization: 0.5},
				TertiaryWindow: &UsageWindow{Utilization: 0.95},
			},
			expected: 0.95,
		},
		{
			name: "model window is most constrained",
			info: &UsageInfo{
				PrimaryWindow: &UsageWindow{Utilization: 0.5},
				ModelWindows: map[string]*UsageWindow{
					"opus": {Utilization: 1.0},
				},
			},
			expected: 1.0,
		},
		{
			name: "uses UsedPercent when Utilization is 0",
			info: &UsageInfo{
				PrimaryWindow:   &UsageWindow{UsedPercent: 80},
				SecondaryWindow: &UsageWindow{UsedPercent: 50},
			},
			expected: 0.8,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := tc.info.MostConstrainedWindow()
			if tc.expected == -1 {
				if result != nil {
					t.Error("expected nil window")
				}
				return
			}

			if result == nil {
				t.Fatal("expected non-nil window")
			}

			util := result.Utilization
			if util == 0 && result.UsedPercent > 0 {
				util = float64(result.UsedPercent) / 100.0
			}

			if util != tc.expected {
				t.Errorf("MostConstrainedWindow().Utilization = %v, expected %v", util, tc.expected)
			}
		})
	}
}

func TestUsageInfoMostConstrainedWindowForModel(t *testing.T) {
	weekly := &UsageWindow{UsedPercent: 20, WindowDuration: 7 * 24 * time.Hour}
	fable := &UsageWindow{Label: "Fable", UsedPercent: 100} // Unknown duration still constrains usage.
	sonnetSession := &UsageWindow{Label: "Sonnet", Utilization: 0.4, UsedPercent: 10}
	sonnetWeekly := &UsageWindow{Label: "Sonnet", Utilization: 0.1, UsedPercent: 75}
	info := &UsageInfo{
		SecondaryWindow: weekly,
		ModelWindows:    map[string]*UsageWindow{"fable": fable, "sonnet": sonnetSession},
		ScopedWindows:   []*UsageWindow{sonnetSession, sonnetWeekly},
	}
	for _, tc := range []struct {
		model string
		want  *UsageWindow
	}{
		{"", fable},
		{"fable", fable},
		{"sonnet", sonnetWeekly},
		{"opus", weekly},
	} {
		if got := info.MostConstrainedWindowForModel(tc.model); got != tc.want {
			t.Errorf("model %q lost a general or overlapping restriction: got %+v, want %+v", tc.model, got, tc.want)
		}
	}

	weekly.UsedPercent = 90
	if got := info.MostConstrainedWindowForModel("sonnet"); got != weekly {
		t.Errorf("scoped selection hid the general weekly quota: %+v", got)
	}
	if got := (&UsageInfo{SecondaryWindow: weekly}).MostConstrainedWindowForModel("sonnet"); got != weekly {
		t.Errorf("weekly-only account lost its only general measurement: %+v", got)
	}
	var missing *UsageInfo
	if missing.MostConstrainedWindowForModel("sonnet") != nil {
		t.Error("missing quota manufactured a window")
	}
}

func TestReadClaudeCredentials(t *testing.T) {
	tmpDir := t.TempDir()

	credentialsPath := filepath.Join(tmpDir, "credentials.json")
	credentialsContent := `{"claudeAiOauth":{"accessToken":"tok-1","accountId":"acct-1"}}`
	if err := os.WriteFile(credentialsPath, []byte(credentialsContent), 0600); err != nil {
		t.Fatalf("write credentials.json: %v", err)
	}

	token, account, err := ReadClaudeCredentials(credentialsPath)
	if err != nil {
		t.Fatalf("ReadClaudeCredentials error: %v", err)
	}
	if token != "tok-1" || account != "acct-1" {
		t.Fatalf("unexpected token/account: %q/%q", token, account)
	}

	legacyPath := filepath.Join(tmpDir, "legacy.json")
	legacyContent := `{"oauthToken":"tok-legacy"}`
	if err := os.WriteFile(legacyPath, []byte(legacyContent), 0600); err != nil {
		t.Fatalf("write legacy.json: %v", err)
	}

	objectPath := filepath.Join(tmpDir, "legacy_object.json")
	objectContent := `{"oauthToken":{"access_token":"tok-object"}}`
	if err := os.WriteFile(objectPath, []byte(objectContent), 0600); err != nil {
		t.Fatalf("write legacy_object.json: %v", err)
	}

	token, account, err = ReadClaudeCredentials(objectPath)
	if err != nil {
		t.Fatalf("ReadClaudeCredentials legacy object error: %v", err)
	}
	if token != "tok-object" || account != "" {
		t.Fatalf("unexpected legacy object token/account: %q/%q", token, account)
	}

	token, account, err = ReadClaudeCredentials(legacyPath)
	if err != nil {
		t.Fatalf("ReadClaudeCredentials legacy error: %v", err)
	}
	if token != "tok-legacy" || account != "" {
		t.Fatalf("unexpected legacy token/account: %q/%q", token, account)
	}
}

func TestReadCodexCredentials(t *testing.T) {
	tmpDir := t.TempDir()

	rootPath := filepath.Join(tmpDir, "auth_root.json")
	rootContent := `{"access_token":"root-token","account_id":"acct"}`
	if err := os.WriteFile(rootPath, []byte(rootContent), 0600); err != nil {
		t.Fatalf("write auth_root.json: %v", err)
	}

	token, account, err := ReadCodexCredentials(rootPath)
	if err != nil {
		t.Fatalf("ReadCodexCredentials root error: %v", err)
	}
	if token != "root-token" || account != "acct" {
		t.Fatalf("unexpected root token/account: %q/%q", token, account)
	}

	tokensPath := filepath.Join(tmpDir, "auth_tokens.json")
	tokensContent := `{"tokens":{"access_token":"nested-token","account_id":"acct-2"}}`
	if err := os.WriteFile(tokensPath, []byte(tokensContent), 0600); err != nil {
		t.Fatalf("write auth_tokens.json: %v", err)
	}

	token, account, err = ReadCodexCredentials(tokensPath)
	if err != nil {
		t.Fatalf("ReadCodexCredentials tokens error: %v", err)
	}
	if token != "nested-token" || account != "acct-2" {
		t.Fatalf("unexpected tokens token/account: %q/%q", token, account)
	}

	apiKeyPath := filepath.Join(tmpDir, "auth_api_key.json")
	apiKeyContent := `{"OPENAI_API_KEY":"sk-test"}`
	if err := os.WriteFile(apiKeyPath, []byte(apiKeyContent), 0600); err != nil {
		t.Fatalf("write auth_api_key.json: %v", err)
	}

	token, account, err = ReadCodexCredentials(apiKeyPath)
	if err == nil {
		t.Fatal("ReadCodexCredentials api key expected error, got nil")
	}
	if token != "" || account != "" {
		t.Fatalf("unexpected api key token/account: %q/%q", token, account)
	}
}

func TestUsageInfo_WindowForModel(t *testing.T) {
	tertiaryWindow := &UsageWindow{Utilization: 0.7}
	opusWindow := &UsageWindow{Utilization: 0.9}

	tests := []struct {
		name       string
		info       *UsageInfo
		model      string
		expectNil  bool
		expectUtil float64
	}{
		{
			name:      "nil returns nil",
			info:      nil,
			model:     "opus",
			expectNil: true,
		},
		{
			name:      "empty info returns nil",
			info:      &UsageInfo{},
			model:     "opus",
			expectNil: true,
		},
		{
			name: "finds model-specific window",
			info: &UsageInfo{
				TertiaryWindow: tertiaryWindow,
				ModelWindows: map[string]*UsageWindow{
					"claude-3-opus": opusWindow,
				},
			},
			model:      "claude-3-opus",
			expectUtil: 0.9,
		},
		{
			name: "falls back to tertiary",
			info: &UsageInfo{
				TertiaryWindow: tertiaryWindow,
				ModelWindows: map[string]*UsageWindow{
					"claude-3-opus": opusWindow,
				},
			},
			model:      "claude-3-sonnet",
			expectUtil: 0.7,
		},
		{
			name: "returns nil if no match and no tertiary",
			info: &UsageInfo{
				ModelWindows: map[string]*UsageWindow{
					"claude-3-opus": opusWindow,
				},
			},
			model:     "claude-3-sonnet",
			expectNil: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := tc.info.WindowForModel(tc.model)
			if tc.expectNil {
				if result != nil {
					t.Error("expected nil window")
				}
				return
			}

			if result == nil {
				t.Fatal("expected non-nil window")
			}

			if result.Utilization != tc.expectUtil {
				t.Errorf("WindowForModel(%s).Utilization = %v, expected %v",
					tc.model, result.Utilization, tc.expectUtil)
			}
		})
	}
}

func TestUsageInfoScopedWindowsPreserveModelResetHorizons(t *testing.T) {
	now := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	short := &UsageWindow{
		Label: "Reasoning model", ModelID: "claude-fable-5", Kind: LimitKindSession,
		UsedPercent: 10, Utilization: 0.1, WindowDuration: 5 * time.Hour, ResetsAt: now.Add(2 * time.Hour),
	}
	long := &UsageWindow{
		Label: "Fable", Kind: LimitKindWeeklyScoped, UsedPercent: 80, Utilization: 0.8,
		WindowDuration: 7 * 24 * time.Hour, ResetsAt: now.Add(120 * time.Hour),
	}
	opus := &UsageWindow{Label: "Opus", UsedPercent: 30, ResetsAt: now.Add(5 * time.Minute)}
	for _, windows := range [][]*UsageWindow{{short, long}, {long, short}} {
		info := &UsageInfo{
			Provider: "claude", SecondaryWindow: &UsageWindow{UsedPercent: 20, ResetsAt: now.Add(24 * time.Hour)},
			TertiaryWindow: opus, ModelWindows: map[string]*UsageWindow{"Fable": long}, ScopedWindows: windows,
		}
		before, err := json.Marshal(info)
		if err != nil {
			t.Fatal(err)
		}
		for _, model := range []string{"fable", "claude-fable-5", "CLAUDE-FABLE-5-20261103"} {
			if got := info.EarliestResetForModel(model); !got.Equal(short.ResetsAt) {
				t.Fatalf("%s lost the less-used model session reset: %s", model, got)
			}
			if got := info.ScopedLimit(model); got != long || info.WindowForModel(model) != long {
				t.Fatalf("%s did not retain the binding weekly quota: %+v", model, got)
			}
			if got := GoverningWindow(info, model); got != long {
				t.Fatalf("%s did not retain the longest allowance: %+v", model, got)
			}
		}
		if got := info.EarliestResetForModel("sonnet"); !got.Equal(info.SecondaryWindow.ResetsAt) {
			t.Fatalf("Sonnet borrowed another model's reset: %s", got)
		}
		if info.ScopedLimit("sonnet") != nil || info.WindowForModel("sonnet") != nil {
			t.Fatal("Sonnet inherited an unrelated tertiary or scoped restriction")
		}
		if !info.EarliestReset().Equal(opus.ResetsAt) || !info.EarliestResetForModel("").Equal(opus.ResetsAt) {
			t.Fatal("unknown-model work omitted a reported restriction")
		}
		after, err := json.Marshal(info)
		if err != nil || string(before) != string(after) {
			t.Fatal("quota inspection mutated the provider's window order or measurements")
		}
		var restored UsageInfo
		if err := json.Unmarshal(before, &restored); err != nil {
			t.Fatal(err)
		}
		if len(restored.ScopedWindows) != 2 || restored.ModelWindows["Fable"].UsedPercent != 80 ||
			!restored.EarliestResetForModel("fable").Equal(short.ResetsAt) {
			t.Fatalf("normalized JSON lost the complete windows or existing projection: %+v", restored)
		}
	}
	if !(*UsageInfo)(nil).EarliestResetForModel("fable").IsZero() {
		t.Fatal("nil usage invented a model reset")
	}
}

func TestScopedWindowProjectionIsStableAndPreservesExhaustion(t *testing.T) {
	now := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name        string
		want, other *UsageWindow
	}{
		{
			name:  "integer exhaustion beats a larger fractional field",
			want:  &UsageWindow{Label: "Fable", UsedPercent: 100, Utilization: 0.2},
			other: &UsageWindow{Label: "Fable", UsedPercent: 95, Utilization: 0.95},
		},
		{
			name:  "fractional precision remains binding",
			want:  &UsageWindow{Label: "Fable", UsedPercent: 50, Utilization: 0.509},
			other: &UsageWindow{Label: "Fable", UsedPercent: 50, Utilization: 0.505},
		},
		{
			name:  "equal usage prefers a known longer allowance",
			want:  &UsageWindow{Label: "Fable", UsedPercent: 80, WindowDuration: 7 * 24 * time.Hour},
			other: &UsageWindow{Label: "Fable", UsedPercent: 80, WindowDuration: 5 * time.Hour},
		},
		{
			name:  "equal duration prefers later reset",
			want:  &UsageWindow{Label: "Fable", UsedPercent: 80, ResetsAt: now.Add(48 * time.Hour)},
			other: &UsageWindow{Label: "Fable", UsedPercent: 80, ResetsAt: now.Add(24 * time.Hour)},
		},
		{
			name:  "equal usage and horizons order by provider kind",
			want:  &UsageWindow{Label: "Fable", Kind: "a-scoped", UsedPercent: 80},
			other: &UsageWindow{Label: "Fable", Kind: "z-scoped", UsedPercent: 80},
		},
		{
			name:  "equal kinds order by provider model identifier",
			want:  &UsageWindow{Label: "Fable", ModelID: "model-a", UsedPercent: 80},
			other: &UsageWindow{Label: "Fable", ModelID: "model-z", UsedPercent: 80},
		},
		{
			name:  "equal identifiers order by display label",
			want:  &UsageWindow{Label: "Fable A", ModelID: "claude-fable-5", UsedPercent: 80},
			other: &UsageWindow{Label: "Fable Z", ModelID: "claude-fable-5", UsedPercent: 80},
		},
		{
			name:  "display-only scope cannot suppress a measurement",
			want:  &UsageWindow{Label: "Fable", UsedPercent: 20},
			other: &UsageWindow{Label: "Fable", Utilization: 1, Unmeasured: true},
		},
		{
			name:  "rolled scope cannot suppress a measured zero",
			want:  &UsageWindow{Label: "Fable"},
			other: &UsageWindow{Label: "Fable", Rolled: true, WindowDuration: 7 * 24 * time.Hour},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, windows := range [][]*UsageWindow{{tc.want, tc.other}, {tc.other, tc.want}} {
				info := &UsageInfo{PrimaryWindow: &UsageWindow{}, ScopedWindows: windows}
				if got := info.ScopedLimit("fable"); got != tc.want || info.WindowForModel("fable") != tc.want {
					t.Fatalf("scope projection depended on input order: got=%+v want=%+v", got, tc.want)
				}
				if tc.want.UsedPercent == 100 {
					if !info.IsNearLimitForModel(1, "fable") || info.MostConstrainedWindow() != tc.want || info.AvailabilityScoreForModel("fable") != 85 {
						t.Fatal("the stronger integer measurement disappeared from quota consumers")
					}
				}
			}
		})
	}
}

func TestCreditInfo(t *testing.T) {
	t.Run("has credits", func(t *testing.T) {
		info := &UsageInfo{
			PrimaryWindow: &UsageWindow{},
			Credits:       &CreditInfo{HasCredits: true},
		}
		// Should not penalize score
		score := info.AvailabilityScore()
		if score != 100 {
			t.Errorf("score with HasCredits=true = %d, expected 100", score)
		}
	})

	t.Run("no credits penalizes", func(t *testing.T) {
		info := &UsageInfo{
			PrimaryWindow: &UsageWindow{},
			Credits:       &CreditInfo{HasCredits: false, Unlimited: false},
		}
		score := info.AvailabilityScore()
		if score != 90 {
			t.Errorf("score with no credits = %d, expected 90", score)
		}
	})
}

func TestPredictDepletion(t *testing.T) {
	now := time.Now()
	future1h := now.Add(time.Hour)

	tests := []struct {
		name           string
		currentPercent float64
		burnRate       *BurnRateInfo
		window         *UsageWindow
		expectZero     bool
		expectRange    [2]time.Duration // min, max from now
	}{
		{
			name:           "nil burn rate returns zero",
			currentPercent: 50,
			burnRate:       nil,
			expectZero:     true,
		},
		{
			name:           "zero burn rate returns zero",
			currentPercent: 50,
			burnRate:       &BurnRateInfo{PercentPerHour: 0},
			expectZero:     true,
		},
		{
			name:           "already at 100% returns now",
			currentPercent: 100,
			burnRate:       &BurnRateInfo{PercentPerHour: 10},
			expectRange:    [2]time.Duration{-time.Second, time.Second}, // Allow slight timing variance
		},
		{
			name:           "50% at 10%/hr = 5 hours",
			currentPercent: 50,
			burnRate:       &BurnRateInfo{PercentPerHour: 10},
			expectRange:    [2]time.Duration{4*time.Hour + 55*time.Minute, 5*time.Hour + 5*time.Minute},
		},
		{
			name:           "80% at 20%/hr = 1 hour",
			currentPercent: 80,
			burnRate:       &BurnRateInfo{PercentPerHour: 20},
			expectRange:    [2]time.Duration{55 * time.Minute, 65 * time.Minute},
		},
		{
			name:           "caps at window reset",
			currentPercent: 10,
			burnRate:       &BurnRateInfo{PercentPerHour: 5}, // Would take 18 hours
			window:         &UsageWindow{ResetsAt: future1h}, // But resets in 1 hour
			expectRange:    [2]time.Duration{55 * time.Minute, 65 * time.Minute},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := PredictDepletion(tc.currentPercent, tc.burnRate, tc.window)

			if tc.expectZero {
				if !result.IsZero() {
					t.Errorf("expected zero time, got %v", result)
				}
				return
			}

			duration := time.Until(result)
			if duration < tc.expectRange[0] || duration > tc.expectRange[1] {
				t.Errorf("PredictDepletion() = %v from now, expected in range [%v, %v]",
					duration, tc.expectRange[0], tc.expectRange[1])
			}
		})
	}
}

func TestUsageInfo_UpdateDepletion(t *testing.T) {
	t.Run("nil info does nothing", func(t *testing.T) {
		var info *UsageInfo
		info.UpdateDepletion() // Should not panic
	})

	t.Run("no burn rate does nothing", func(t *testing.T) {
		info := &UsageInfo{
			PrimaryWindow: &UsageWindow{Utilization: 0.5},
		}
		info.UpdateDepletion()
		if !info.EstimatedDepletion.IsZero() {
			t.Error("expected zero depletion without burn rate")
		}
	})

	t.Run("calculates depletion correctly", func(t *testing.T) {
		info := &UsageInfo{
			PrimaryWindow: &UsageWindow{Utilization: 0.5}, // 50%
			BurnRate:      &BurnRateInfo{PercentPerHour: 10, Confidence: 0.8},
		}
		info.UpdateDepletion()

		// 50% remaining at 10%/hr = 5 hours
		ttd := info.TimeToDepletion()
		if ttd < 4*time.Hour+50*time.Minute || ttd > 5*time.Hour+10*time.Minute {
			t.Errorf("TimeToDepletion() = %v, expected ~5h", ttd)
		}

		if info.DepletionConfidence != 0.8 {
			t.Errorf("DepletionConfidence = %v, expected 0.8", info.DepletionConfidence)
		}
	})
}

func TestUsageInfo_TimeToDepletion(t *testing.T) {
	t.Run("nil returns 0", func(t *testing.T) {
		var info *UsageInfo
		if info.TimeToDepletion() != 0 {
			t.Error("expected 0 for nil")
		}
	})

	t.Run("zero depletion returns 0", func(t *testing.T) {
		info := &UsageInfo{}
		if info.TimeToDepletion() != 0 {
			t.Error("expected 0 for zero depletion")
		}
	})

	t.Run("past depletion returns 0", func(t *testing.T) {
		info := &UsageInfo{
			EstimatedDepletion: time.Now().Add(-time.Hour),
		}
		if info.TimeToDepletion() != 0 {
			t.Error("expected 0 for past depletion")
		}
	})

	t.Run("future depletion returns positive", func(t *testing.T) {
		info := &UsageInfo{
			EstimatedDepletion: time.Now().Add(time.Hour),
		}
		ttd := info.TimeToDepletion()
		if ttd < 55*time.Minute || ttd > 65*time.Minute {
			t.Errorf("TimeToDepletion() = %v, expected ~1h", ttd)
		}
	})
}

func TestUsageInfo_IsDepletionImminent(t *testing.T) {
	t.Run("nil returns false", func(t *testing.T) {
		var info *UsageInfo
		if info.IsDepletionImminent(10 * time.Minute) {
			t.Error("expected false for nil")
		}
	})

	t.Run("zero depletion returns false", func(t *testing.T) {
		info := &UsageInfo{}
		if info.IsDepletionImminent(10 * time.Minute) {
			t.Error("expected false for zero depletion")
		}
	})

	t.Run("imminent when within threshold", func(t *testing.T) {
		info := &UsageInfo{
			EstimatedDepletion: time.Now().Add(5 * time.Minute),
		}
		if !info.IsDepletionImminent(10 * time.Minute) {
			t.Error("expected true for 5min depletion with 10min threshold")
		}
	})

	t.Run("not imminent when beyond threshold", func(t *testing.T) {
		info := &UsageInfo{
			EstimatedDepletion: time.Now().Add(30 * time.Minute),
		}
		if info.IsDepletionImminent(10 * time.Minute) {
			t.Error("expected false for 30min depletion with 10min threshold")
		}
	})
}

func TestUsageInfo_DepletionWarningLevel(t *testing.T) {
	tests := []struct {
		name     string
		info     *UsageInfo
		expected int
	}{
		{
			name:     "nil returns 0",
			info:     nil,
			expected: 0,
		},
		{
			name:     "zero depletion returns 0",
			info:     &UsageInfo{},
			expected: 0,
		},
		{
			name: "imminent (<10min) returns 2",
			info: &UsageInfo{
				EstimatedDepletion: time.Now().Add(5 * time.Minute),
			},
			expected: 2,
		},
		{
			name: "approaching (<30min) returns 1",
			info: &UsageInfo{
				EstimatedDepletion: time.Now().Add(20 * time.Minute),
			},
			expected: 1,
		},
		{
			name: "none (>=30min) returns 0",
			info: &UsageInfo{
				EstimatedDepletion: time.Now().Add(time.Hour),
			},
			expected: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := tc.info.DepletionWarningLevel()
			if result != tc.expected {
				t.Errorf("DepletionWarningLevel() = %d, expected %d", result, tc.expected)
			}
		})
	}
}

// Issue #144: reset grants are an optional read-only inventory, not usable
// quota or bearer handles. The provider may label model-scoped grants "full";
// only their clears list establishes which allowance they can replenish.
const claudeResetCreditsFixture = `{
  "eligible": true, "next_grant_id": "private-next-handle", "event_props": {"secret": "private-event"},
  "grants": [
    {"id":"private-full-handle","label":"private-promotion","type":"scoped",
     "resets_left":2,"resets_total":2,"starts_at":"2020-01-01T00:00:00Z","ends_at":"2099-01-01T00:00:00Z",
     "paused":false,"usable_now":true,"gives_back_weekly":false,"clears":["five_hour","seven_day","seven_day_overage_included"]},
    {"id":"private-fable-handle","type":"full","resets_left":3,"resets_total":3,
     "ends_at":"2099-02-01T00:00:00Z","paused":false,"usable_now":false,"gives_back_weekly":true,
     "clears":["five_hour","seven_day_overage_included"]},
    {"resets_left":1,"ends_at":"2099-03-01T00:00:00Z","paused":false,"clears":["five_hour"]},
    {"resets_left":4,"ends_at":"2099-04-01T00:00:00Z","paused":false,"clears":["future_window"]},
    {"resets_left":20,"paused":true},
    {"resets_left":20,"paused":false,"ends_at":"2020-01-01T00:00:00Z"},
    {"resets_left":20,"paused":false,"starts_at":"2099-01-01T00:00:00Z"},
    {"resets_left":0,"paused":false}
  ]
}`

func claudeResetCreditsPayload(block string) string {
	return `{"five_hour":{"utilization":100},"seven_day":{"utilization":100},"cedar_ember":` + block + `}`
}

func assertClaudeResetCreditsFixture(t *testing.T, info *UsageInfo) {
	t.Helper()
	if info == nil {
		t.Fatal("reset inventory lost its usage response")
	}
	credits := info.ResetCredits
	if credits == nil || !credits.Eligible || credits.AvailableCount != 10 || len(credits.Grants) != 4 {
		t.Fatalf("reset inventory = %+v, want 10 resets in four active grants", credits)
	}
	wantKinds := map[string]int{"full": 2, "fable": 3, "session": 1, "other": 4}
	if !reflect.DeepEqual(credits.ByKind, wantKinds) {
		t.Errorf("ByKind = %v, want %v (classification must use clears)", credits.ByKind, wantKinds)
	}
	if credits.Grants[0].UsableNow == nil || !*credits.Grants[0].UsableNow ||
		credits.Grants[0].GivesBackWeekly == nil || *credits.Grants[0].GivesBackWeekly ||
		credits.Grants[1].UsableNow == nil || *credits.Grants[1].UsableNow ||
		credits.Grants[1].GivesBackWeekly == nil || !*credits.Grants[1].GivesBackWeekly {
		t.Errorf("grant flags lost explicit true/false: %+v", credits.Grants)
	}
	if credits.Grants[2].UsableNow != nil || credits.Grants[2].GivesBackWeekly != nil {
		t.Errorf("missing flags became known booleans: %+v", credits.Grants[2])
	}
	if !credits.Grants[0].EndsAt.Equal(time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("grant expiry lost: %+v", credits.Grants[0])
	}
	encoded, err := json.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"private-", "next_grant_id", "event_props", "cedar_ember", `"id"`, `"label"`, `"type"`} {
		if strings.Contains(string(encoded), forbidden) {
			t.Errorf("display JSON retained a non-display reset field %q", forbidden)
		}
	}
}

func TestClaudeResetCreditsFetchIsReadOnlyAndDoesNotCreateHeadroom(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet || req.URL.Path != "/usage" || req.URL.Query().Get("cedar_ember") != "1" ||
			req.URL.Query().Get("view") != "summary" {
			t.Errorf("unexpected inventory request: %s %s", req.Method, req.URL)
		}
		if req.Header.Get("Authorization") != "Bearer synthetic-reset-token" ||
			req.Header.Get("anthropic-beta") != ClaudeAPIBeta || req.Header.Get("User-Agent") != ClaudeUserAgent ||
			req.Header.Get("Cache-Control") != "no-store" {
			t.Error("inventory request changed authentication, client identity or no-store policy")
		}
		_, _ = io.WriteString(w, claudeResetCreditsPayload(claudeResetCreditsFixture))
	}))
	defer server.Close()
	fetcher := NewClaudeFetcher()
	fetcher.baseURL = server.URL + "/usage?view=summary"
	info, err := fetcher.Fetch(context.Background(), "synthetic-reset-token")
	if err != nil {
		t.Fatal(err)
	}
	assertClaudeResetCreditsFixture(t, info)
	if !info.NumericQuotaKnown() || !info.IsNearLimit(0.8) || info.PrimaryWindow.UsedPercent != 100 || info.SecondaryWindow.UsedPercent != 100 {
		t.Fatalf("reset inventory changed the exhausted quota: %+v", info)
	}
	withoutCredits := *info
	withoutCredits.ResetCredits = nil
	if info.AvailabilityScore() != withoutCredits.AvailabilityScore() {
		t.Error("unredeemed resets changed the account's availability score")
	}
}

func TestClaudeResetCreditsMalformedOptionalDataPreservesQuota(t *testing.T) {
	for name, block := range map[string]string{
		"null":              `null`,
		"empty":             `{}`,
		"string":            `"private-invalid-block"`,
		"array":             `[]`,
		"wrong eligibility": `{"eligible":"yes","grants":[]}`,
		"missing grants":    `{"eligible":true}`,
		"null grants":       `{"eligible":true,"grants":null}`,
		"wrong grant list":  `{"eligible":true,"grants":"private-invalid-list"}`,
		"invalid reason":    `{"eligible":false,"ineligible_reason":{},"grants":[]}`,
	} {
		t.Run(name, func(t *testing.T) {
			info, err := fetchClaudeFixtureResult(t, claudeResetCreditsPayload(block))
			if err != nil || info == nil || info.ResetCredits != nil || !info.NumericQuotaKnown() || info.PrimaryWindow.UsedPercent != 100 {
				t.Fatalf("bad optional inventory discarded normal quota: info=%+v err=%v", info, err)
			}
		})
	}
	for _, reason := range []string{"surface", "cli_version"} {
		info := fetchFixture(t, claudeResetCreditsPayload(`{"eligible":false,"ineligible_reason":"`+reason+`","grants":[]}`))
		if info.ResetCredits == nil || info.ResetCredits.Eligible || info.ResetCredits.IneligibleReason != reason ||
			info.ResetCredits.AvailableCount != 0 || len(info.ResetCredits.Grants) != 0 {
			t.Fatalf("ineligible inventory must retain its explanation: %+v", info.ResetCredits)
		}
	}
	empty := fetchFixture(t, claudeResetCreditsPayload(`{"eligible":true,"grants":[]}`))
	if empty.ResetCredits == nil || empty.ResetCredits.AvailableCount != 0 || empty.ResetCredits.ByKind == nil || empty.ResetCredits.Grants == nil {
		t.Fatalf("explicit empty inventory must remain distinguishable from unknown: %+v", empty.ResetCredits)
	}
}

func TestClaudeResetCreditsRejectMalformedOrUnavailableGrants(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	for name, grant := range map[string]string{
		"null":                   `null`,
		"empty":                  `{}`,
		"missing count":          `{"paused":false}`,
		"null count":             `{"resets_left":null,"paused":false}`,
		"negative count":         `{"resets_left":-1,"paused":false}`,
		"exhausted":              `{"resets_left":0,"paused":false}`,
		"fractional count":       `{"resets_left":1.5,"paused":false}`,
		"string count":           `{"resets_left":"1","paused":false}`,
		"overflowing count":      `{"resets_left":18446744073709551616,"paused":false}`,
		"contradictory total":    `{"resets_left":2,"resets_total":1,"paused":false}`,
		"malformed total":        `{"resets_left":1,"resets_total":"2","paused":false}`,
		"paused":                 `{"resets_left":1,"paused":true}`,
		"unknown pause state":    `{"resets_left":1}`,
		"null pause state":       `{"resets_left":1,"paused":null}`,
		"invalid pause state":    `{"resets_left":1,"paused":"false"}`,
		"expired":                `{"resets_left":1,"paused":false,"ends_at":"2020-01-01T00:00:00Z"}`,
		"expiry boundary":        `{"resets_left":1,"paused":false,"ends_at":"2026-12-02T12:00:00Z"}`,
		"future start":           `{"resets_left":1,"paused":false,"starts_at":"2026-12-02T12:00:01Z"}`,
		"invalid start":          `{"resets_left":1,"paused":false,"starts_at":"private-invalid-start"}`,
		"invalid expiry":         `{"resets_left":1,"paused":false,"ends_at":"private-invalid-expiry"}`,
		"empty expiry":           `{"resets_left":1,"paused":false,"ends_at":""}`,
		"invalid type of expiry": `{"resets_left":1,"paused":false,"ends_at":1}`,
		"invalid windows":        `{"resets_left":1,"paused":false,"clears":"seven_day"}`,
		"invalid optional flag":  `{"resets_left":1,"paused":false,"usable_now":"yes"}`,
	} {
		t.Run(name, func(t *testing.T) {
			// A malformed sibling must not hide this valid one or create a
			// phantom reset. IDs and arbitrary optional fields stay ignored.
			block := `{"eligible":true,"grants":[` + grant + `,{"resets_left":2,"paused":false,"clears":["five_hour"]}]}`
			credits := parseClaudeResetCredits([]byte(block), now)
			if credits == nil || credits.AvailableCount != 2 || len(credits.Grants) != 1 || credits.ByKind["session"] != 2 {
				t.Fatalf("malformed grant changed valid sibling: %+v", credits)
			}
		})
	}
	for _, bounds := range []string{``, `,"starts_at":null,"ends_at":null`, `,"starts_at":"2026-12-02T12:00:00Z"`} {
		credits := parseClaudeResetCredits([]byte(`{"eligible":true,"grants":[{"resets_left":1,"paused":false`+bounds+`}]}`), now)
		if credits == nil || credits.AvailableCount != 1 || !credits.Grants[0].EndsAt.IsZero() || credits.ByKind["other"] != 1 {
			t.Fatalf("open bounds or exact start lost valid reset: %+v", credits)
		}
		encoded, err := json.Marshal(credits)
		if err != nil || strings.Contains(string(encoded), "0001-") || strings.Contains(string(encoded), `"ends_at"`) {
			t.Fatalf("open expiry must not become a fabricated timestamp: %s %v", encoded, err)
		}
	}
	maxCount := int(^uint(0) >> 1)
	block := fmt.Sprintf(`{"eligible":true,"grants":[{"resets_left":%d,"paused":false},{"resets_left":1,"paused":false}]}`, maxCount)
	if credits := parseClaudeResetCredits([]byte(block), now); credits != nil {
		t.Fatalf("aggregate count overflow must be unknown, not wrapped or saturated: %+v", credits)
	}
}

func TestClaudeResetCreditsFallbackIsBoundedAndPreservesFinalStatus(t *testing.T) {
	for _, tc := range []struct {
		first, final, requests int
	}{
		{400, 200, 2}, {403, 200, 2}, {404, 200, 2}, {422, 200, 2},
		{401, 200, 1}, {429, 200, 1}, {500, 200, 1},
		{400, 400, 2}, {400, 401, 2}, {403, 403, 2}, {400, 429, 2}, {400, 500, 2},
	} {
		t.Run(fmt.Sprintf("%d_then_%d", tc.first, tc.final), func(t *testing.T) {
			requests := 0
			fetcher := NewClaudeFetcher()
			fetcher.baseURL = "https://fixture.invalid/usage?view=summary"
			fetcher.client = &http.Client{Transport: nativeQuotaTransport(func(req *http.Request) (*http.Response, error) {
				requests++
				status := tc.first
				wantQuery := "1"
				if requests == 2 {
					status, wantQuery = tc.final, ""
				}
				if req.Method != http.MethodGet || req.URL.Query().Get("cedar_ember") != wantQuery ||
					req.URL.Query().Get("view") != "summary" || req.Header.Get("Authorization") != "Bearer synthetic-fallback-token" ||
					req.Header.Get("User-Agent") != ClaudeUserAgent || req.Header.Get("Cache-Control") != "no-store" {
					t.Error("fallback changed request identity, unrelated parameters or read-only semantics")
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(`{"five_hour":{"utilization":23}}`))}, nil
			})}
			info, err := fetcher.Fetch(context.Background(), "synthetic-fallback-token")
			if requests != tc.requests {
				t.Fatalf("performed %d requests, want %d", requests, tc.requests)
			}
			status := tc.first
			if tc.requests == 2 {
				status = tc.final
			}
			if status == 200 {
				if err != nil || info == nil || info.PrimaryWindow == nil || info.PrimaryWindow.UsedPercent != 23 || info.ResetCredits != nil {
					t.Fatalf("fallback lost ordinary quota: %+v %v", info, err)
				}
			} else if err == nil || info == nil || info.HTTPStatus != status || info.Error == "" || info.NumericQuotaKnown() {
				t.Fatalf("fallback lost final failure status %d: %+v %v", status, info, err)
			}
		})
	}
}

func TestClaudeResetCreditsCancellationAndTransportErrorsDoNotRetry(t *testing.T) {
	for _, cancelAfterResponse := range []bool{false, true} {
		t.Run(fmt.Sprint(cancelAfterResponse), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			requests := 0
			transportErr := errors.New("synthetic transport failure")
			fetcher := NewClaudeFetcher()
			fetcher.client = &http.Client{Transport: nativeQuotaTransport(func(req *http.Request) (*http.Response, error) {
				requests++
				if !cancelAfterResponse {
					return nil, transportErr
				}
				cancel()
				return &http.Response{StatusCode: http.StatusBadRequest, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
			})}
			_, err := fetcher.Fetch(ctx, "synthetic-token")
			wantErr := transportErr
			if cancelAfterResponse {
				wantErr = context.Canceled
			}
			if requests != 1 || !errors.Is(err, wantErr) {
				t.Fatalf("unexpected retry or lost cancellation/transport error: requests=%d err=%v", requests, err)
			}
		})
	}
}
