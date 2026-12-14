package cmd

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/logs"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/shallow"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/usage"
)

type limitsCountingLogScanner struct{ scans atomic.Int32 }

func (s *limitsCountingLogScanner) Scan(_ context.Context, _ string, since time.Time) (*logs.ScanResult, error) {
	s.scans.Add(1)
	now := time.Now()
	return &logs.ScanResult{Since: since, Until: now, Entries: []*logs.LogEntry{
		{Timestamp: now.Add(-3 * time.Hour), TotalTokens: 1000},
		{Timestamp: now.Add(-2 * time.Hour), TotalTokens: 1000},
		{Timestamp: now.Add(-time.Hour), TotalTokens: 1000},
	}}, nil
}

func (*limitsCountingLogScanner) LogDir() string { return "" }

func limitsSourceFixture(t *testing.T) *namespaceFixture {
	t.Helper()
	f := newNamespaceFixture(t)
	f.vaultDir, f.lookup.VaultDir = getVaultDir(), getVaultDir()
	oldProfiles := profileStore
	profileStore = f.store
	t.Cleanup(func() { profileStore = oldProfiles })
	t.Setenv("CAAM_SHALLOW_HOMES_DIR", f.shallow.BaseDir())
	return f
}

// Create a listed profile without requiring it to hold a usable credential.
func limitsSourceCredentialPath(t *testing.T, f *namespaceFixture, provider, source, name string) string {
	t.Helper()
	var path string
	switch source {
	case credNamespaceVault:
		file := "auth.json"
		if provider == "claude" {
			file = ".credentials.json"
		} else if provider == "agy" {
			file = "antigravity-oauth-token"
		}
		path = filepath.Join(f.vaultDir, provider, name, file)
	case credNamespaceIsolated:
		p, err := f.store.Create(provider, name, "oauth")
		if err != nil {
			t.Fatal(err)
		}
		path = filepath.Join(p.CodexHomePath(), "auth.json")
		if provider == "claude" {
			path = filepath.Join(p.XDGConfigPath(), "claude-code", ".credentials.json")
		} else if provider == "agy" {
			path = filepath.Join(p.HomePath(), ".gemini", "antigravity-cli", "antigravity-oauth-token")
		}
	case credNamespaceShallow:
		if _, err := f.shallow.Create(name, shallow.CreateOptions{Provider: provider}); err != nil {
			t.Fatal(err)
		}
		var err error
		path, err = f.shallow.CredentialPath(name)
		if err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("unexpected fixture source %q", source)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLimitsCodexExplicitNamespacePreservesWorkspace(t *testing.T) {
	for _, source := range credNamespaces {
		t.Run(source, func(t *testing.T) {
			setupSubscriptionQuotaProfiles(t, "codex", nil)
			f := limitsSourceFixture(t)
			for _, namespace := range credNamespaces {
				for _, name := range []string{"alpha", "beta"} {
					path := limitsSourceCredentialPath(t, f, "codex", namespace, name)
					writeQuotaSelectionFile(t, path, fmt.Sprintf(`{"tokens":{"accessToken":"SYNTHETIC-SHARED","accountId":%q}}`, namespace+"-"+name))
				}
			}
			var requests, invalid atomic.Int32
			http.DefaultTransport = quotaTestTransport(func(req *http.Request) (*http.Response, error) {
				requests.Add(1)
				percent := 10
				switch req.Header.Get("ChatGPT-Account-Id") {
				case source + "-alpha":
				case source + "-beta":
					percent = 65
				default:
					invalid.Add(1)
				}
				if req.Header.Get("Authorization") != "Bearer SYNTHETIC-SHARED" {
					invalid.Add(1)
				}
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(subscriptionQuotaResponse("codex", percent))), Request: req}, nil
			})
			for _, name := range []string{"", "alpha"} {
				cmd := quotaAdviceCommand("", "", false)
				_ = cmd.Flags().Set("source", source)
				_ = cmd.Flags().Set("profile", name)
				var output bytes.Buffer
				cmd.SetOut(&output)
				if err := runLimitsWithFetcher(cmd, []string{"codex"}, usage.NewMultiProfileFetcher()); err != nil {
					t.Fatal(err)
				}
				var rows []usage.ProfileUsage
				wantRows := 2
				if name != "" {
					wantRows = 1
				}
				if err := json.Unmarshal(output.Bytes(), &rows); err != nil || len(rows) != wantRows {
					t.Fatalf("namespace quota output: rows=%d error=%v", len(rows), err)
				}
				for _, row := range rows {
					percent := 10
					if row.ProfileName == "beta" {
						percent = 65
					}
					if row.Usage == nil || !row.Usage.NumericQuotaKnown() || row.Usage.AccountID != source+"-"+row.ProfileName || row.Usage.SecondaryWindow == nil || row.Usage.SecondaryWindow.UsedPercent != percent {
						t.Fatalf("namespace selected another workspace: %+v", row.Usage)
					}
				}
			}
			if requests.Load() != 3 || invalid.Load() != 0 {
				t.Fatalf("namespace requests=%d invalid=%d", requests.Load(), invalid.Load())
			}
		})
	}
}

func TestLimitsCodexInvalidVaultDoesNotSelectAnotherNamespace(t *testing.T) {
	for _, tc := range []struct {
		name, credential string
	}{
		{"conflicting aliases", `{"tokens":{"access_token":"synthetic-first","accessToken":"synthetic-second","account_id":"saved-workspace"}}`},
		{"malformed JSON", `{"access_token":"synthetic-invalid"`},
		{"selected API key", `{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-key","tokens":{"access_token":"synthetic-unused-oauth"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupSubscriptionQuotaProfiles(t, "codex", nil)
			f := limitsSourceFixture(t)
			vaultPath := limitsSourceCredentialPath(t, f, "codex", credNamespaceVault, "work")
			isolatedPath := limitsSourceCredentialPath(t, f, "codex", credNamespaceIsolated, "work")
			writeQuotaSelectionFile(t, vaultPath, tc.credential)
			writeQuotaSelectionFile(t, isolatedPath, `{"tokens":{"access_token":"synthetic-isolated","account_id":"isolated-workspace"}}`)
			vaultBefore := captureQuotaSelectionTree(t, f.vaultDir)
			isolatedBefore := captureQuotaSelectionTree(t, f.root)
			var requests, invalid atomic.Int32
			http.DefaultTransport = quotaTestTransport(func(req *http.Request) (*http.Response, error) {
				requests.Add(1)
				if req.Header.Get("Authorization") != "Bearer synthetic-isolated" || req.Header.Get("ChatGPT-Account-Id") != "isolated-workspace" {
					invalid.Add(1)
				}
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(subscriptionQuotaResponse("codex", 17))), Request: req}, nil
			})
			candidate := f.lookup.inspect(credNamespaceVault, "codex", "work")
			if candidate.State != credStateInvalid || candidate.Err == nil || candidate.Found() || candidate.Token != "" || candidate.AccountID != "" {
				t.Fatal("invalid saved credential was treated as absent or fetchable")
			}
			for _, source := range []string{"", credNamespaceVault} {
				resolved, err := resolveProfileCredential(f.lookup, "codex", "work", source)
				if err == nil || resolved != nil || !strings.Contains(err.Error(), "selected vault Codex credential") || strings.Contains(err.Error(), "synthetic") {
					t.Fatalf("invalid saved source did not produce a safe refusal: %v", err)
				}
				for _, format := range []string{"json", "table"} {
					cmd := quotaAdviceCommand("", "", false)
					for flag, value := range map[string]string{"source": source, "profile": "work", "format": format} {
						if err := cmd.Flags().Set(flag, value); err != nil {
							t.Fatal(err)
						}
					}
					var output bytes.Buffer
					cmd.SetOut(&output)
					if err := runLimitsWithFetcher(cmd, []string{"codex"}, usage.NewMultiProfileFetcher()); err != nil {
						t.Fatal(err)
					}
					if format == "json" && strings.TrimSpace(output.String()) != "[]" ||
						format == "table" && !strings.Contains(output.String(), "selected vault Codex credential") ||
						requests.Load() != 0 || strings.Contains(output.String(), "synthetic") {
						t.Fatalf("source=%q format=%s borrowed another login or exposed credentials: requests=%d output=%s", source, format, requests.Load(), output.String())
					}
				}
			}
			// An explicit alternate source remains independent of the invalid
			// vault copy and must use that source's own token and workspace.
			cmd := quotaAdviceCommand("", "", false)
			if err := cmd.Flags().Set("source", credNamespaceIsolated); err != nil {
				t.Fatal(err)
			}
			if err := cmd.Flags().Set("profile", "work"); err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			cmd.SetOut(&output)
			if err := runLimitsWithFetcher(cmd, []string{"codex"}, usage.NewMultiProfileFetcher()); err != nil {
				t.Fatal(err)
			}
			var rows []usage.ProfileUsage
			if err := json.Unmarshal(output.Bytes(), &rows); err != nil || len(rows) != 1 {
				t.Fatalf("explicit isolated source lost its quota: rows=%d error=%v", len(rows), err)
			}
			row := rows[0]
			if requests.Load() != 1 || invalid.Load() != 0 || row.CredentialSource == nil || row.CredentialSource.Namespace != credNamespaceIsolated || !row.CredentialSource.Explicit || row.Usage == nil || !row.Usage.NumericQuotaKnown() || row.Usage.AccountID != "isolated-workspace" || row.Usage.SecondaryWindow == nil || row.Usage.SecondaryWindow.UsedPercent != 17 {
				t.Fatal("explicit alternate source did not preserve its independent credential and workspace")
			}
			if strings.Contains(output.String(), "synthetic") {
				t.Fatal("explicit source output exposed a credential")
			}
			assertQuotaSelectionTree(t, f.vaultDir, vaultBefore)
			assertQuotaSelectionTree(t, f.root, isolatedBefore)
		})
	}
}

func TestCodexCredentialSourceFallsThroughOnlyWhenAbsent(t *testing.T) {
	f := newNamespaceFixture(t)
	limitsSourceCredentialPath(t, f, "codex", credNamespaceVault, "work")
	path := limitsSourceCredentialPath(t, f, "codex", credNamespaceIsolated, "work")
	writeQuotaSelectionFile(t, path, `{"tokens":{"access_token":"synthetic-isolated","account_id":"isolated-workspace"}}`)
	before := captureQuotaSelectionTree(t, f.root)
	for _, source := range []string{"", credNamespaceIsolated} {
		resolved, err := resolveProfileCredential(f.lookup, "codex", "work", source)
		if err != nil || resolved == nil || resolved.Selected.Namespace != credNamespaceIsolated || resolved.Selected.Token != "synthetic-isolated" || resolved.Selected.AccountID != "isolated-workspace" || resolved.Explicit != (source != "") {
			t.Fatalf("absent vault source blocked the isolated login: %v", err)
		}
	}
	if resolved, err := resolveProfileCredential(f.lookup, "codex", "work", credNamespaceVault); err == nil || resolved != nil || !strings.Contains(err.Error(), "no vault credential") {
		t.Fatalf("explicit missing source borrowed another login: %v", err)
	}
	assertQuotaSelectionTree(t, f.root, before)
}

// Issue #139: batching inside MultiProfileFetcher is ineffective when limits
// invokes it separately for every profile in the selected namespace.
func TestLimitsNamespaceScansLogsOnce(t *testing.T) {
	for _, provider := range []string{"codex", "claude"} {
		for _, source := range credNamespaces {
			t.Run(provider+"/"+source, func(t *testing.T) {
				responses := make(map[string]string)
				for i := 0; i < 13; i++ {
					responses[fmt.Sprintf("seat-%02d", i)] = subscriptionQuotaResponse(provider, i*5)
				}
				responses["seat-12"] = "" // A failed API read must keep its diagnostic row.
				setupSubscriptionQuotaProfiles(t, provider, responses)
				f := limitsSourceFixture(t)
				credential := func(token string) string {
					if provider == "claude" {
						return fmt.Sprintf(`{"claudeAiOauth":{"accessToken":%q,"expiresAt":4102444800000}}`, token)
					}
					return fmt.Sprintf(`{"access_token":%q}`, token)
				}
				for name := range responses {
					path := limitsSourceCredentialPath(t, f, provider, source, name)
					writeQuotaSelectionFile(t, path, credential(name))
					if source != credNamespaceVault {
						// The same name in another namespace belongs to another login.
						other := limitsSourceCredentialPath(t, f, provider, credNamespaceVault, name)
						writeQuotaSelectionFile(t, other, credential("ignored-"+name))
					}
				}
				for _, name := range []string{"missing", "malformed"} {
					path := limitsSourceCredentialPath(t, f, provider, source, name)
					if name == "malformed" {
						writeQuotaSelectionFile(t, path, "{")
					}
					otherSource := credNamespaceVault
					if source == credNamespaceVault {
						otherSource = credNamespaceIsolated
					}
					other := limitsSourceCredentialPath(t, f, provider, otherSource, name)
					writeQuotaSelectionFile(t, other, credential("ignored-"+name))
				}
				transport := http.DefaultTransport
				var requests atomic.Int32
				http.DefaultTransport = quotaTestTransport(func(req *http.Request) (*http.Response, error) {
					requests.Add(1)
					return transport.RoundTrip(req)
				})
				scanner := &limitsCountingLogScanner{}
				fetcher := usage.NewMultiProfileFetcher(usage.WithLogScanner(scanner))
				for invocation, profileName := range []string{"", "seat-00"} {
					cmd := quotaAdviceCommand("", "", false)
					for flag, value := range map[string]string{"source": source, "profile": profileName} {
						if err := cmd.Flags().Set(flag, value); err != nil {
							t.Fatal(err)
						}
					}
					var output bytes.Buffer
					cmd.SetOut(&output)
					if err := runLimitsWithFetcher(cmd, []string{provider}, fetcher); err != nil {
						t.Fatal(err)
					}
					var rows []usage.ProfileUsage
					if err := json.Unmarshal(output.Bytes(), &rows); err != nil {
						t.Fatal(err)
					}
					wantRows := 13
					if profileName != "" {
						wantRows = 1
					}
					if len(rows) != wantRows || scanner.scans.Load() != int32(invocation+1) || requests.Load() != int32(13+invocation) {
						t.Fatalf("profile=%q: rows=%d scans=%d requests=%d; want %d rows, %d scans, %d requests",
							profileName, len(rows), scanner.scans.Load(), requests.Load(), wantRows, invocation+1, 13+invocation)
					}
					seen := make(map[string]bool)
					for _, row := range rows {
						if _, ok := responses[row.ProfileName]; !ok || seen[row.ProfileName] || row.Provider != provider || row.Usage == nil || row.Usage.ProfileName != row.ProfileName {
							t.Fatalf("lost profile identity or returned an unusable credential: %+v", row)
						}
						seen[row.ProfileName] = true
						if rate := row.Usage.BurnRate; rate == nil || rate.SampleSize != 3 || rate.TokensPerHour != 1500 {
							t.Fatalf("%s lost the shared burn-rate data: %+v", row.ProfileName, rate)
						}
						if row.ProfileName == "seat-12" {
							if !strings.Contains(row.Usage.Error, "503") {
								t.Fatalf("API failure lost its diagnostic: %+v", row.Usage)
							}
						} else {
							i, err := strconv.Atoi(strings.TrimPrefix(row.ProfileName, "seat-"))
							if err != nil || row.Usage.Error != "" || row.Usage.SecondaryWindow == nil || row.Usage.SecondaryWindow.UsedPercent != i*5 {
								t.Fatalf("%s read another profile's quota: %+v", row.ProfileName, row.Usage)
							}
						}
						if profileName != "" && (row.ProfileName != profileName || row.CredentialSource == nil || row.CredentialSource.Namespace != source) {
							t.Fatalf("named profile selection changed: %+v", row)
						}
					}
				}
			})
		}
	}
}

func TestLimitsCachedNamespacesDoNotFetchOrScan(t *testing.T) {
	for _, source := range append([]string{""}, credNamespaces...) {
		t.Run("source="+source, func(t *testing.T) {
			setupSubscriptionQuotaProfiles(t, "claude", nil)
			f := limitsSourceFixture(t)
			ns := source
			if ns == "" {
				ns = credNamespaceVault
			}
			fetchedAtMs := time.Now().Add(-time.Hour).UnixMilli()
			captured := make(map[string]string)
			for i := 0; i < 13; i++ {
				name := fmt.Sprintf("seat-%02d", i)
				limitsSourceCredentialPath(t, f, "claude", ns, name)
				path := f.lookup.claudeJSONPath(ns, "claude", name)
				var quota map[string]any
				if err := json.Unmarshal([]byte(subscriptionQuotaResponse("claude", i*5)), &quota); err != nil {
					t.Fatal(err)
				}
				quota["cedar_ember"] = map[string]any{
					"eligible": true, "next_grant_id": "synthetic-redemption-handle",
					"event_props": map[string]any{"private": "synthetic-event-data"},
					"grants": []any{map[string]any{
						"id": "synthetic-redemption-handle", "type": "full",
						"resets_left": i + 1, "paused": false, "usable_now": true,
						"gives_back_weekly": true, "starts_at": "2020-01-01T00:00:00Z",
						"ends_at": "2099-01-01T00:00:00Z",
						"clears":  []string{"five_hour", "seven_day_overage_included"},
					}},
				}
				cache, err := json.Marshal(map[string]any{"cachedUsageUtilization": map[string]any{
					"fetchedAtMs": fetchedAtMs, "accountUuid": name, "utilization": quota,
				}})
				if err != nil {
					t.Fatal(err)
				}
				writeQuotaSelectionFile(t, path, string(cache))
				captured[path] = string(cache)
			}
			var requests atomic.Int32
			http.DefaultTransport = quotaTestTransport(func(req *http.Request) (*http.Response, error) {
				requests.Add(1)
				return nil, fmt.Errorf("offline limits attempted an API request")
			})
			scanner := &limitsCountingLogScanner{}
			cmd := quotaAdviceCommand("", "", true)
			if err := cmd.Flags().Set("source", source); err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			cmd.SetOut(&output)
			if err := runLimitsWithFetcher(cmd, []string{"claude"}, usage.NewMultiProfileFetcher(usage.WithLogScanner(scanner))); err != nil {
				t.Fatal(err)
			}
			var rows []usage.ProfileUsage
			if err := json.Unmarshal(output.Bytes(), &rows); err != nil {
				t.Fatal(err)
			}
			if len(rows) != 13 || scanner.scans.Load() != 0 || requests.Load() != 0 {
				t.Fatalf("offline rows=%d scans=%d requests=%d; want 13, 0, 0", len(rows), scanner.scans.Load(), requests.Load())
			}
			for i, row := range rows {
				if row.ProfileName != fmt.Sprintf("seat-%02d", i) || row.Usage == nil || row.Usage.Error != "" || row.Usage.Source != usage.SourceCache || row.Usage.SecondaryWindow == nil || row.Usage.SecondaryWindow.UsedPercent != i*5 || row.Usage.BurnRate != nil {
					t.Fatalf("cached profile required credentials or lost its snapshot: %+v", row)
				}
				credits := row.Usage.ResetCredits
				if credits == nil || !credits.Eligible || credits.AvailableCount != i+1 ||
					credits.ByKind[usage.ResetCreditFable] != i+1 || len(credits.Grants) != 1 ||
					credits.Grants[0].Kind != usage.ResetCreditFable ||
					!row.Usage.FetchedAt.Equal(time.UnixMilli(fetchedAtMs)) {
					t.Fatalf("cached reset inventory lost scope, count or original age: %+v", row.Usage)
				}
			}
			for _, private := range []string{"synthetic-redemption-handle", "next_grant_id", "event_props", "synthetic-event-data"} {
				if strings.Contains(output.String(), private) {
					t.Fatalf("cached limits exposed private provider data %q", private)
				}
			}
			for path, before := range captured {
				after, err := os.ReadFile(path)
				if err != nil || string(after) != before {
					t.Fatalf("cached reset inspection changed source %s: %v", path, err)
				}
			}
		})
	}
}

func TestLimitsNamespaceWithoutUsableCredentialsDoesNotScan(t *testing.T) {
	for _, source := range credNamespaces {
		t.Run(source, func(t *testing.T) {
			setupSubscriptionQuotaProfiles(t, "codex", nil)
			f := limitsSourceFixture(t)
			scanner := &limitsCountingLogScanner{}
			for _, populated := range []bool{false, true} {
				if populated {
					limitsSourceCredentialPath(t, f, "codex", source, "missing")
					path := limitsSourceCredentialPath(t, f, "codex", source, "malformed")
					writeQuotaSelectionFile(t, path, "{")
				}
				cmd := quotaAdviceCommand("", "", false)
				if err := cmd.Flags().Set("source", source); err != nil {
					t.Fatal(err)
				}
				var output bytes.Buffer
				cmd.SetOut(&output)
				if err := runLimitsWithFetcher(cmd, []string{"codex"}, usage.NewMultiProfileFetcher(usage.WithLogScanner(scanner))); err != nil {
					t.Fatal(err)
				}
				if strings.TrimSpace(output.String()) != "[]" || scanner.scans.Load() != 0 {
					t.Fatalf("empty namespace fetched usage: output=%s scans=%d", output.String(), scanner.scans.Load())
				}
			}
		})
	}
}

func TestCachedVaultUsageFollowsActiveClaudeConfigDirectory(t *testing.T) {
	now := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	cache := func(account string, percent int) string {
		return fmt.Sprintf(`{"cachedUsageUtilization":{"fetchedAtMs":1792580400000,"accountUuid":%q,"utilization":{"five_hour":null,"seven_day":{"utilization":%d,"resets_at":"2099-01-05T00:00:00Z"}}}}`, account, percent)
	}
	for _, tc := range []struct {
		name                                  string
		explicit, ambient, missing, malformed bool
	}{
		{"injected explicit directory", true, false, false, false},
		{"ambient explicit directory", true, true, false, false},
		{"missing selected cache", true, false, true, false},
		{"malformed selected cache", true, false, false, true},
		{"default home state", false, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newNamespaceFixture(t)
			f.lookup.Now = now
			f.vaultClaude(t, "work", now.Add(time.Hour), true)
			f.vaultClaude(t, "inactive", now.Add(time.Hour), true)
			f.lookup.ActiveName = func(string) string { return "work" }
			dir := ""
			selected := filepath.Join(f.lookup.LiveHome, ".claude.json")
			if tc.explicit {
				dir = filepath.Join(f.root, "explicit-config")
				selected = filepath.Join(dir, ".claude.json")
				writeQuotaSelectionFile(t, filepath.Join(f.lookup.LiveHome, ".claude.json"), cache("unrelated-home", 0))
			}
			f.lookup.LiveEnv = func(key string) string {
				if key == "CLAUDE_CONFIG_DIR" {
					return dir
				}
				return ""
			}
			if tc.ambient {
				t.Setenv("CLAUDE_CONFIG_DIR", dir)
				f.lookup.LiveEnv = nil
			}
			if !tc.missing {
				body := cache("selected-account", 100)
				if tc.malformed {
					body = "{"
				}
				writeQuotaSelectionFile(t, selected, body)
			}
			writeQuotaSelectionFile(t, filepath.Join(f.vaultDir, "claude", "work", ".claude.json"), cache("saved-account", 25))
			inactive := filepath.Join(f.vaultDir, "claude", "inactive", ".claude.json")
			writeQuotaSelectionFile(t, inactive, cache("inactive-account", 50))
			before := captureQuotaSelectionTree(t, f.root)
			resolved, err := resolveProfileCredential(f.lookup, "claude", "work", credNamespaceVault)
			if err != nil {
				t.Fatal(err)
			}
			for source, path := range map[string]string{
				"named": resolved.Selected.ClaudeJSON,
				"bulk":  f.lookup.claudeJSONPath(credNamespaceVault, "claude", "work"),
			} {
				if path != selected {
					t.Fatalf("%s selected %s, want %s", source, path, selected)
				}
				row := cachedProfileUsage("claude", "work", path, now)
				if row.Usage == nil {
					t.Fatal("missing cached diagnostic row")
				}
				if tc.missing || tc.malformed {
					if row.Usage.Error == "" || row.Usage.NumericQuotaKnown() {
						t.Fatalf("%s borrowed unselected cache capacity: %+v", source, row.Usage)
					}
				} else if row.Usage.AccountID != "selected-account" || !row.Usage.NumericQuotaKnown() || !row.Usage.IsNearLimit(1) || row.Usage.PrimaryWindow != nil {
					t.Fatalf("%s read another account or lost the weekly-only cap: %+v", source, row.Usage)
				}
				var best bytes.Buffer
				if err := renderBestProfile(&best, "json", []usage.ProfileUsage{row}, 0.8, ""); err != nil || strings.TrimSpace(best.String()) != "null" {
					t.Fatalf("%s recommended an exhausted or unmeasured active account: %s, %v", source, best.String(), err)
				}
			}
			if got := f.lookup.claudeJSONPath(credNamespaceVault, "claude", "inactive"); got != inactive {
				t.Fatalf("inactive profile borrowed live state: %s", got)
			}
			assertQuotaSelectionTree(t, f.root, before)
		})
	}
}

func TestClaudeJSONPathExplicitDirectoryWithoutHome(t *testing.T) {
	root := t.TempDir()
	vaultDir := filepath.Join(root, "vault")
	selected := filepath.Join(root, "selected")
	lookup := credentialLookup{
		VaultDir: vaultDir,
		LiveEnv: func(key string) string {
			if key == "CLAUDE_CONFIG_DIR" {
				return selected
			}
			return ""
		},
		ActiveName: func(string) string { return "work" },
	}
	if got, want := lookup.claudeJSONPath(credNamespaceVault, "claude", "work"), filepath.Join(selected, ".claude.json"); got != want {
		t.Fatalf("explicit directory without HOME: got %q, want %q", got, want)
	}
	lookup.LiveEnv = func(string) string { return "" }
	if got, want := lookup.claudeJSONPath(credNamespaceVault, "claude", "work"), filepath.Join(vaultDir, "claude", "work", ".claude.json"); got != want {
		t.Fatalf("missing directory and HOME: got %q, want %q", got, want)
	}
}

// Issue #100: `caam limits --profile NAME` read <vault>/<provider>/<name> and
// said nothing about it, so a healthy Claude account whose isolated-profile
// credentials had just been refreshed by an in-app /login was reported as
// "unauthorized: token expired or invalid" from a stale vault copy.
//
// The acceptance criterion from the report: stale vault credentials and
// healthy XDG credentials under one name must make `limits` either select an
// explicit source or report the ambiguity, never present the vault result as
// the profile's state.

// claudeCreds writes a Claude credential file with the given expiry, and with
// or without a refresh token (a refresh token makes the credential renewable
// and therefore healthy even past its expiry — issue #102).
func claudeCreds(t *testing.T, path string, expires time.Time, refreshable bool) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	oauth := map[string]any{
		"accessToken": "SYNTHETIC-ACCESS-" + filepath.Base(filepath.Dir(path)),
		"expiresAt":   expires.UnixMilli(),
	}
	if refreshable {
		oauth["refreshToken"] = "SYNTHETIC-REFRESH"
	}
	data, err := json.Marshal(map[string]any{"claudeAiOauth": oauth})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// namespaceFixture builds a vault, an isolated profile store and a shallow
// base under one temp root, and returns a lookup over them.
type namespaceFixture struct {
	root     string
	vaultDir string
	store    *profile.Store
	shallow  *shallow.Manager
	lookup   credentialLookup
}

func newNamespaceFixture(t *testing.T) *namespaceFixture {
	t.Helper()
	root := t.TempDir()
	realHome := filepath.Join(root, "home")
	if err := os.MkdirAll(realHome, 0o700); err != nil {
		t.Fatal(err)
	}
	mgr, err := shallow.NewManager(filepath.Join(root, "orch-homes"), realHome)
	if err != nil {
		t.Fatalf("shallow.NewManager: %v", err)
	}
	f := &namespaceFixture{
		root:     root,
		vaultDir: filepath.Join(root, "vault"),
		store:    profile.NewStore(filepath.Join(root, "profiles")),
		shallow:  mgr,
	}
	f.lookup = credentialLookup{
		VaultDir: f.vaultDir,
		Profiles: f.store,
		Shallow:  f.shallow,
		LiveHome: realHome,
		LiveEnv:  func(string) string { return "" },
		Now:      time.Now(),
	}
	return f
}

func (f *namespaceFixture) vaultClaude(t *testing.T, name string, expires time.Time, refreshable bool) {
	t.Helper()
	claudeCreds(t, filepath.Join(f.vaultDir, "claude", name, ".credentials.json"), expires, refreshable)
}

// isolatedClaude writes credentials where an in-app /login under `caam exec`
// puts them: the profile's XDG config dir, not its pseudo-HOME.
func (f *namespaceFixture) isolatedClaude(t *testing.T, name string, expires time.Time, refreshable bool) {
	t.Helper()
	prof, err := f.store.Create("claude", name, "oauth")
	if err != nil {
		t.Fatalf("create isolated profile: %v", err)
	}
	claudeCreds(t, filepath.Join(prof.XDGConfigPath(), "claude-code", ".credentials.json"), expires, refreshable)
}

func (f *namespaceFixture) shallowClaude(t *testing.T, name string, expires time.Time, refreshable bool) {
	t.Helper()
	if _, err := f.shallow.Create(name, shallow.CreateOptions{Provider: "claude"}); err != nil {
		t.Fatalf("create shallow profile: %v", err)
	}
	path, err := f.shallow.CredentialPath(name)
	if err != nil {
		t.Fatal(err)
	}
	claudeCreds(t, path, expires, refreshable)
}

func TestResolveLiveCredentialUsesCanonicalPathsAndSavedIdentity(t *testing.T) {
	for _, tc := range []struct {
		name, provider, goos string
		env                  map[string]string
		path                 string
	}{
		{"grok default", "grok", "linux", nil, "home/.grok/auth.json"},
		{"grok override", "grok", "linux", map[string]string{"GROK_HOME": "grok-custom"}, "grok-custom/auth.json"},
		{"cursor linux default", "cursor", "linux", nil, "home/.config/cursor/auth.json"},
		{"cursor linux XDG", "cursor", "linux", map[string]string{"XDG_CONFIG_HOME": "xdg", "CURSOR_CONFIG_DIR": "metadata-only"}, "xdg/cursor/auth.json"},
		{"cursor macOS", "cursor", "darwin", map[string]string{"XDG_CONFIG_HOME": "xdg"}, "home/.cursor/auth.json"},
		{"cursor windows", "cursor", "windows", map[string]string{"APPDATA": "appdata"}, "appdata/Cursor/auth.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newNamespaceFixture(t)
			f.lookup.LiveOS = tc.goos
			f.lookup.LiveEnv = func(key string) string {
				if v := tc.env[key]; v != "" {
					return filepath.Join(f.root, v)
				}
				return ""
			}
			livePath := filepath.Join(f.root, filepath.FromSlash(tc.path))
			savedPath := filepath.Join(f.vaultDir, tc.provider, "work", "auth.json")
			auth := `{"user_id":"seat-A","access_token":"SYNTHETIC"}`
			if tc.provider == "cursor" {
				token := "e30." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"seat-A"}`)) + ".SYNTHETIC"
				auth = `{"accessToken":"` + token + `"}`
			}
			writeNativeTestCredential(t, savedPath, auth)
			writeNativeTestCredential(t, livePath, auth)
			res, err := resolveProfileCredential(f.lookup, tc.provider, "work", credNamespaceLive)
			if err != nil {
				t.Fatal(err)
			}
			if res.Selected.Namespace != credNamespaceLive || res.Selected.Path != livePath || !res.Explicit {
				t.Fatalf("selected live source = %+v", res.Selected)
			}
			report := res.report()
			if report.Namespace != "live" || report.Path != livePath || !report.Explicit {
				t.Fatalf("source report = %+v", report)
			}
			if len(report.Alternatives) != 1 || report.Alternatives[0].Namespace != credNamespaceVault {
				t.Fatalf("missing saved source metadata: %+v", report)
			}
			defaultSource, err := resolveProfileCredential(f.lookup, tc.provider, "work", "")
			if err != nil || defaultSource.Selected.Namespace != credNamespaceVault || len(defaultSource.Alternatives) != 0 {
				t.Fatalf("live source changed default resolution: %+v %v", defaultSource, err)
			}
		})
	}
}

func TestResolveLiveCredentialFailsClosed(t *testing.T) {
	f := newNamespaceFixture(t)
	writeNativeTestCredential(t, filepath.Join(f.vaultDir, "grok", "work", "auth.json"), `{"user_id":"seat-A"}`)
	writeNativeTestCredential(t, filepath.Join(f.lookup.LiveHome, ".grok", "auth.json"), `{"user_id":"seat-B"}`)
	for _, tc := range []struct{ provider, name, message string }{
		{"grok", "work", "does not match"},
		{"grok", "unsaved", "saved credential is missing"},
		{"grok", "", "requires a saved account"},
		{"grok", "_original", "requires a saved account"},
		{"claude", "work", "saved quota credential is unavailable"},
		{"codex", "work", "saved quota credential is unavailable"},
	} {
		t.Run(tc.provider+"/"+tc.name, func(t *testing.T) {
			_, err := resolveProfileCredential(f.lookup, tc.provider, tc.name, credNamespaceLive)
			if err == nil || !strings.Contains(err.Error(), tc.message) {
				t.Fatalf("error = %v, want %q", err, tc.message)
			}
		})
	}
	if _, err := namespaceProfileNames(f.lookup, credNamespaceLive, "grok"); err == nil {
		t.Fatal("live source listed unnamed or unverified accounts")
	}
}

func TestResolveLiveSubscriptionQuotaUsesNativeConfiguration(t *testing.T) {
	for _, tc := range []struct{ name, provider, variable, path string }{
		{"Claude default", "claude", "", "home/.claude/.credentials.json"},
		{"Claude explicit root", "claude", "CLAUDE_CONFIG_DIR", "native/.credentials.json"},
		{"Codex default", "codex", "", "home/.codex/auth.json"},
		{"Codex explicit root", "codex", "CODEX_HOME", "native/auth.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newNamespaceFixture(t)
			f.lookup.LiveEnv = func(key string) string {
				if tc.variable != "" && key == tc.variable {
					return filepath.Join(f.root, "native")
				}
				return ""
			}
			auth := `{"tokens":{"access_token":"synthetic-access","refresh_token":"synthetic-refresh","account_id":"workspace","expires_at":"2099-01-01T00:00:00Z"}}`
			file := "auth.json"
			if tc.provider == "claude" {
				file = ".credentials.json"
				auth = `{"claudeAiOauth":{"accessToken":"synthetic-access","refreshToken":"synthetic-refresh","expiresAt":4070908800000}}`
			}
			livePath := filepath.Join(f.root, filepath.FromSlash(tc.path))
			writeNativeTestCredential(t, livePath, auth)
			writeNativeTestCredential(t, filepath.Join(f.vaultDir, tc.provider, "work", file), auth)
			res, err := resolveProfileCredential(f.lookup, tc.provider, "work", credNamespaceLive)
			if err != nil {
				t.Fatal(err)
			}
			if res.Selected.LiveQuota == nil || res.Selected.Token != "" || res.Selected.Path != livePath || res.Selected.State != credStateHealthy || !res.Explicit {
				t.Fatalf("native source lost its guard, path or access state: %+v", res.report())
			}
			if len(res.Alternatives) != 1 || res.Alternatives[0].Namespace != credNamespaceVault {
				t.Fatalf("saved source disappeared from provenance: %+v", res.report())
			}
		})
	}
}

func TestResolveAgyLiveCredentialFollowsNativeHomeAndRenewal(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("native quota probes require Linux or macOS file-backed credential isolation")
	}
	for _, custom := range []bool{false, true} {
		t.Run(fmt.Sprintf("custom-home=%t", custom), func(t *testing.T) {
			f := newNamespaceFixture(t)
			f.lookup.LiveEnv = os.Getenv
			t.Setenv("HOME", f.lookup.LiveHome)
			t.Setenv("GEMINI_HOME", "")
			nativeHome := filepath.Join(f.lookup.LiveHome, ".gemini")
			if custom {
				nativeHome = filepath.Join(f.root, "custom-gemini")
				t.Setenv("GEMINI_HOME", nativeHome)
				// Neither another native root nor the shared Google account
				// cache may substitute for the selected Antigravity grant.
				writeNativeTestCredential(t, filepath.Join(f.lookup.LiveHome, ".gemini", "antigravity-cli", "antigravity-oauth-token"), `{"access_token":"synthetic-other"}`)
			}
			livePath := filepath.Join(nativeHome, "antigravity-cli", "antigravity-oauth-token")
			savedPath := filepath.Join(f.vaultDir, "agy", "work", "antigravity-oauth-token")
			saved := `{"token":{"access_token":"synthetic-old","refresh_token":"synthetic-renewal","expiry":"2000-01-01T00:00:00Z"}}`
			live := `{"token":{"access_token":"synthetic-fresh","refresh_token":"synthetic-renewal","expiry":"2099-01-01T00:00:00Z"}}`
			writeNativeTestCredential(t, savedPath, saved)
			writeNativeTestCredential(t, livePath, live)
			writeNativeTestCredential(t, filepath.Join(nativeHome, "google_accounts.json"), `{"active":"unrelated@example.invalid"}`)
			res, err := resolveProfileCredential(f.lookup, "agy", "work", credNamespaceLive)
			if err != nil {
				t.Fatal(err)
			}
			if res.Selected.Path != livePath || res.Selected.State != credStateHealthy || !res.Explicit || res.Selected.Namespace != credNamespaceLive {
				t.Fatalf("live source resolution lost the selected renewed grant: %+v", res.report())
			}
			if len(res.Alternatives) != 1 || res.Alternatives[0].Namespace != credNamespaceVault || res.Alternatives[0].State != credStateExpired {
				t.Fatalf("expired saved credential was not retained as separate source metadata: %+v", res.report())
			}
			defaultSource, err := resolveProfileCredential(f.lookup, "agy", "work", "")
			if err != nil || defaultSource.Selected.Namespace != credNamespaceVault || defaultSource.Selected.State != credStateExpired {
				t.Fatalf("live source changed default vault resolution: %+v %v", defaultSource, err)
			}
			for path, want := range map[string]string{savedPath: saved, livePath: live} {
				data, err := os.ReadFile(path)
				if err != nil || string(data) != want {
					t.Fatal("source selection changed a native or saved credential")
				}
			}
		})
	}
}

func TestResolveAgyLiveCredentialRejectsUnqualifiedPlatformsBeforeReading(t *testing.T) {
	f := newNamespaceFixture(t)
	f.lookup.LiveOS = "windows"
	_, err := resolveProfileCredential(f.lookup, "agy", "work", credNamespaceLive)
	if err == nil || !strings.Contains(err.Error(), "requires Linux or macOS") {
		t.Fatalf("windows attempted a missing credential or keychain read: %v", err)
	}
	if runtime.GOOS == "darwin" {
		// On macOS, when the native keychain is authoritative for the default
		// file path, live resolution must refuse to read the file mirror.
		t.Setenv("HOME", f.lookup.LiveHome)
		t.Setenv("GEMINI_HOME", "")
		t.Setenv("CAAM_KEYCHAIN", "1")
		t.Setenv("CAAM_KEYCHAIN_BIN", filepath.Join(f.root, "must-not-run"))
		t.Setenv("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "")
		f.lookup.LiveOS = "darwin"
		f.lookup.LiveEnv = os.Getenv
		_, err := resolveProfileCredential(f.lookup, "agy", "work", credNamespaceLive)
		if err == nil || !strings.Contains(err.Error(), "native keychain") {
			t.Fatalf("darwin with keychain authority should refuse default file mirror: %v", err)
		}
	}
}

func TestNativeCredentialSourceStateRequiresUnexpiredAccess(t *testing.T) {
	now := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	for _, provider := range []string{"grok", "cursor"} {
		for _, tc := range []struct {
			name, state string
			expires     time.Time
		}{
			{"expired", credStateExpired, now.Add(-time.Hour)},
			{"expiry boundary", credStateExpired, now},
			{"unexpired", credStateHealthy, now.Add(time.Hour)},
		} {
			t.Run(provider+"/"+tc.name, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "auth.json")
				auth := fmt.Sprintf(`{"key":"SYNTHETIC-ACCESS","refresh_token":"SYNTHETIC-REFRESH","expires_at":%q}`, tc.expires.Format(time.RFC3339))
				if provider == "cursor" {
					payload := fmt.Sprintf(`{"sub":"seat-A","exp":%d}`, tc.expires.Unix())
					token := "e30." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".SYNTHETIC"
					auth = fmt.Sprintf(`{"accessToken":%q,"apiKey":"SYNTHETIC-RENEWAL"}`, token)
				}
				writeNativeTestCredential(t, path, auth)
				state, expires := (credentialLookup{Now: now}).credentialState(provider, path)
				if state != tc.state || !expires.Equal(tc.expires) {
					t.Fatalf("source state=%s expiry=%v, want %s %v", state, expires, tc.state, tc.expires)
				}
			})
		}
	}
}

// TestResolveProfileCredentialRefusesTheStaleVaultCopy is the reported bug.
func TestResolveProfileCredentialRefusesTheStaleVaultCopy(t *testing.T) {
	f := newNamespaceFixture(t)
	past := time.Now().Add(-30 * 24 * time.Hour)
	future := time.Now().Add(4 * time.Hour)

	f.vaultClaude(t, "salim", past, false)     // stale, nothing to renew with
	f.isolatedClaude(t, "salim", future, true) // freshly logged in

	res, err := resolveProfileCredential(f.lookup, "claude", "salim", "")
	if err != nil {
		t.Fatalf("resolveProfileCredential: %v", err)
	}
	if res.Selected.Namespace != credNamespaceVault {
		t.Fatalf("default namespace = %q, want %q", res.Selected.Namespace, credNamespaceVault)
	}
	if res.Selected.State != credStateExpired {
		t.Errorf("vault state = %q, want %q", res.Selected.State, credStateExpired)
	}
	if len(res.Healthier) != 1 || res.Healthier[0].Namespace != credNamespaceIsolated {
		t.Fatalf("Healthier = %+v, want the isolated copy", res.Healthier)
	}

	// The refusal must name both namespaces and hand over the exact commands.
	msg := res.AmbiguityError("claude", "salim").Error()
	for _, want := range []string{
		"ambiguous", credNamespaceVault, credNamespaceIsolated,
		"caam limits claude --profile salim --source isolated",
		"caam limits claude --profile salim --source vault",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("ambiguity error missing %q:\n%s", want, msg)
		}
	}
}

// TestResolveProfileCredentialExplicitSource: --source is the override, and it
// suppresses the ambiguity refusal entirely.
func TestResolveProfileCredentialExplicitSource(t *testing.T) {
	f := newNamespaceFixture(t)
	past := time.Now().Add(-30 * 24 * time.Hour)
	future := time.Now().Add(4 * time.Hour)
	f.vaultClaude(t, "salim", past, false)
	f.isolatedClaude(t, "salim", future, true)

	res, err := resolveProfileCredential(f.lookup, "claude", "salim", credNamespaceIsolated)
	if err != nil {
		t.Fatalf("resolveProfileCredential: %v", err)
	}
	if res.Selected.Namespace != credNamespaceIsolated || res.Selected.State != credStateHealthy {
		t.Fatalf("selected = %+v, want a healthy isolated credential", res.Selected)
	}
	if !res.Explicit {
		t.Error("Explicit = false, want true")
	}
	if len(res.Healthier) != 0 {
		t.Errorf("Healthier = %+v, want none when the caller chose", res.Healthier)
	}
	if res.Selected.Token == "" {
		t.Error("no token read from the isolated namespace")
	}

	// Asking for a namespace that does not hold the name is an error that says
	// where it does live.
	if _, err := resolveProfileCredential(f.lookup, "claude", "salim", credNamespaceShallow); err == nil {
		t.Error("want an error for a namespace with no such profile")
	} else if !strings.Contains(err.Error(), credNamespaceVault) {
		t.Errorf("error should point at the namespaces that do hold it: %v", err)
	}

	if _, err := resolveProfileCredential(f.lookup, "claude", "salim", "nonsense"); err == nil {
		t.Error("want an error for an unknown --source")
	}
}

// TestResolveProfileCredentialNoAmbiguityWhenVaultIsFine: an alternative that
// is not strictly healthier must be reported but must not block the lookup.
func TestResolveProfileCredentialNoAmbiguityWhenVaultIsFine(t *testing.T) {
	f := newNamespaceFixture(t)
	future := time.Now().Add(4 * time.Hour)
	f.vaultClaude(t, "dual", future, true)
	f.shallowClaude(t, "dual", future, true)

	res, err := resolveProfileCredential(f.lookup, "claude", "dual", "")
	if err != nil {
		t.Fatalf("resolveProfileCredential: %v", err)
	}
	if len(res.Healthier) != 0 {
		t.Errorf("Healthier = %+v, want none: both copies are healthy", res.Healthier)
	}
	if len(res.Alternatives) != 1 || res.Alternatives[0].Namespace != credNamespaceShallow {
		t.Fatalf("Alternatives = %+v, want the shallow copy", res.Alternatives)
	}

	// The human line must name the namespace and path actually read, and the
	// alternative, so the operator can see which copy produced the numbers.
	desc := res.describe("claude", "dual")
	for _, want := range []string{"vault", "shallow", f.vaultDir, "--source"} {
		if !strings.Contains(desc, want) {
			t.Errorf("describe() missing %q:\n%s", want, desc)
		}
	}

	// The JSON contract carries the same facts.
	report := res.report()
	if report.Namespace != credNamespaceVault || report.State != credStateHealthy || report.Explicit {
		t.Errorf("report = %+v", report)
	}
	if len(report.Alternatives) != 1 || report.Alternatives[0].Healthier {
		t.Errorf("report alternatives = %+v", report.Alternatives)
	}
	if _, err := json.Marshal(report); err != nil {
		t.Fatalf("marshal credential source: %v", err)
	}
}

// TestResolveProfileCredentialUnknownName: with the name in no namespace, the
// error says so rather than reporting an expired credential.
func TestResolveProfileCredentialUnknownName(t *testing.T) {
	f := newNamespaceFixture(t)
	_, err := resolveProfileCredential(f.lookup, "claude", "ghost", "")
	if err == nil {
		t.Fatal("want an error for a name in no namespace")
	}
	for _, want := range []string{"ghost", "vault", "isolated", "shallow"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error missing %q: %v", want, err)
		}
	}
}

// TestNamespaceProfileNames backs `--source <ns>` without `--profile`.
func TestNamespaceProfileNames(t *testing.T) {
	f := newNamespaceFixture(t)
	future := time.Now().Add(4 * time.Hour)
	f.vaultClaude(t, "b", future, true)
	f.vaultClaude(t, "a", future, true)
	f.isolatedClaude(t, "iso", future, true)
	f.shallowClaude(t, "sh", future, true)
	for _, name := range []string{".personal", "_original"} {
		f.vaultClaude(t, name, future, true)
		f.isolatedClaude(t, name, future, true)
		f.shallowClaude(t, name, future, true)
	}

	got, err := namespaceProfileNames(f.lookup, credNamespaceVault, "claude")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Errorf("vault names = %v, want [a b] sorted", got)
	}

	if got, err = namespaceProfileNames(f.lookup, credNamespaceIsolated, "claude"); err != nil || len(got) != 1 || got[0] != "iso" {
		t.Errorf("isolated names = %v (err %v), want [iso]", got, err)
	}
	if got, err = namespaceProfileNames(f.lookup, credNamespaceShallow, "claude"); err != nil || len(got) != 1 || got[0] != "sh" {
		t.Errorf("shallow names = %v (err %v), want [sh]", got, err)
	}
	// A codex-shaped question must not sweep up claude shallow profiles.
	if got, err = namespaceProfileNames(f.lookup, credNamespaceShallow, "codex"); err != nil || len(got) != 0 {
		t.Errorf("shallow codex names = %v (err %v), want none", got, err)
	}
}

func TestResolveProfileCredentialRejectsPrivateNamesInEveryNamespace(t *testing.T) {
	f := newNamespaceFixture(t)
	for _, name := range []string{".caam_import_staged", ".IMPORT_TMP_old", "_CAAM-VAULT-BACKUP~saved"} {
		f.vaultClaude(t, name, time.Now().Add(time.Hour), true)
		for _, source := range append([]string{"", credNamespaceLive}, credNamespaces...) {
			t.Run(name+"/"+source, func(t *testing.T) {
				got, err := resolveProfileCredential(f.lookup, "claude", name, source)
				if err == nil || got != nil || !strings.Contains(err.Error(), "private vault transactions") {
					t.Fatalf("private credential resolved: result=%+v, err=%v", got, err)
				}
			})
		}
	}
}

func TestResolveProfileCredentialRejectsPathAliasesBeforeLookup(t *testing.T) {
	f := newNamespaceFixture(t)
	for _, name := range []string{".personal", "_original", ".caam_import_staged", ".import_tmp_old"} {
		writeNativeTestCredential(t, filepath.Join(f.vaultDir, "codex", name, "auth.json"), `{"access_token":"synthetic-access"}`)
	}
	for _, name := range []string{"./.caam_import_staged", "work/../.import_tmp_old", "../codex/.caam_import_staged", " .caam_import_staged", "./.personal"} {
		for _, source := range append([]string{"", credNamespaceLive}, credNamespaces...) {
			t.Run(name+"/"+source, func(t *testing.T) {
				result, err := resolveProfileCredential(f.lookup, "codex", name, source)
				if err == nil || result != nil || !strings.Contains(err.Error(), "invalid credential profile reference") {
					t.Fatalf("path alias reached credential lookup: result=%+v, err=%v", result, err)
				}
			})
		}
	}
	if result, err := resolveProfileCredential(f.lookup, "./codex", ".personal", credNamespaceVault); err == nil || result != nil {
		t.Fatalf("provider alias reached credential lookup: result=%+v, err=%v", result, err)
	}
	// Preserve exact-name diagnostics for ordinary hidden and system recovery
	// entries; neither is admitted to an automatic namespace inventory.
	for _, name := range []string{".personal", "_original"} {
		result, err := resolveProfileCredential(f.lookup, "codex", name, credNamespaceVault)
		if err != nil || result.Selected.Namespace != credNamespaceVault || result.Selected.Token != "synthetic-access" {
			t.Fatalf("exact saved credential cannot be inspected: name=%q, err=%v", name, err)
		}
	}
}

// Issue #88: the offline usage source. `caam limits --cached` reads the
// snapshot Claude Code writes into each account's own .claude.json, so the
// staleness the feature trades for has to be visible per row — and a profile
// with no snapshot must read "no cached data", never 0%.

func TestCachedProfileUsage(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 9, 4, 12, 0, 0, 0, time.UTC)
	fetched := now.Add(-3 * time.Hour)

	withCache := filepath.Join(dir, "with.json")
	body := `{"cachedUsageUtilization":{"fetchedAtMs":` +
		itoaMillis(fetched) +
		`,"accountUuid":"u","utilization":{"limits":[
		  {"kind":"session","group":"session","percent":53,"resets_at":"2099-01-01T00:00:00Z"},
		  {"kind":"weekly_all","group":"weekly","percent":11,"resets_at":"2099-01-05T00:00:00Z"}]}}}`
	if err := os.WriteFile(withCache, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	row := cachedProfileUsage("claude", "warm", withCache, now)
	if row.Usage == nil || row.Usage.Error != "" {
		t.Fatalf("row = %+v, want a clean cached row", row.Usage)
	}
	if row.Usage.PrimaryWindow.UsedPercent != 53 {
		t.Errorf("primary = %d%%, want 53", row.Usage.PrimaryWindow.UsedPercent)
	}
	if got := formatCacheAge(row.Usage, now); got != "3h0m ago" {
		t.Errorf("AS OF = %q, want %q", got, "3h0m ago")
	}

	// A profile Claude Code has never refreshed: "no cached data", and no
	// fabricated percentages anywhere on the row.
	cold := cachedProfileUsage("claude", "cold", filepath.Join(dir, "absent.json"), now)
	if cold.Usage == nil || cold.Usage.Error != usage.ErrNoCachedUsage.Error() {
		t.Fatalf("cold row = %+v, want the no-cached-data marker", cold.Usage)
	}
	if cold.Usage.PrimaryWindow != nil || cold.Usage.SecondaryWindow != nil {
		t.Error("a profile with no snapshot must have no windows, not zeroed ones")
	}
	if got := formatWindowPercent(cold.Usage.PrimaryWindow); got != "-" {
		t.Errorf("primary column = %q, want %q", got, "-")
	}
	if got := formatCacheAge(cold.Usage, now); got != "-" {
		t.Errorf("AS OF for an uncached profile = %q, want %q", got, "-")
	}

	// A namespace that cannot hold a .claude.json at all is the same story.
	none := cachedProfileUsage("claude", "none", "", now)
	if none.Usage.Error != usage.ErrNoCachedUsage.Error() {
		t.Errorf("empty path row = %+v", none.Usage)
	}
}

// Issue #133: an inapplicable session must not erase a usable weekly quota,
// and a decoded but unsafe snapshot must retain its evidence and real age.
// These are synthetic response shapes, not a captured verified-Ultra payload.
func TestCachedProfileUsagePreservesPartialQuotaEvidence(t *testing.T) {
	now := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	fetched := now.Add(-3 * time.Hour)
	for _, tc := range []struct {
		name, limits          string
		known, weekly, scoped bool
	}{
		{
			name: "null session with weekly and scoped quotas",
			limits: `[
				{"kind":"session","group":"session","percent":null,"resets_at":null},
				{"kind":"weekly_all","group":"weekly","percent":42,"resets_at":"2099-01-05T00:00:00Z"},
				{"kind":"weekly_scoped","group":"weekly","percent":100,"resets_at":"2099-01-05T00:00:00Z","scope":{"model":{"display_name":"Fable"}}}
			]`,
			known: true, weekly: true, scoped: true,
		},
		{
			name:   "only inapplicable quotas",
			limits: `[{"kind":"session","percent":null,"resets_at":null}]`,
		},
		{
			name: "only model scoped quota",
			limits: `[
				{"kind":"session","percent":null},
				{"kind":"weekly_scoped","group":"weekly","percent":100,"resets_at":"2099-01-05T00:00:00Z","scope":{"model":{"display_name":"Fable"}}}
			]`,
			scoped: true,
		},
		{
			name: "unknown restriction beside weekly quota",
			limits: `[
				{"kind":"weekly_all","group":"weekly","percent":42,"resets_at":"2099-01-05T00:00:00Z"},
				{"kind":"future_general_limit","group":"monthly","percent":100,"resets_at":"2099-02-01T00:00:00Z"}
			]`,
			weekly: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), ".claude.json")
			body := fmt.Sprintf(`{"cachedUsageUtilization":{"fetchedAtMs":%d,"accountUuid":"synthetic-account","utilization":{"limits":%s}}}`,
				fetched.UnixMilli(), tc.limits)
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			row := cachedProfileUsage("claude", "cached-seat", path, now)
			u := row.Usage
			if u == nil || u.Provider != "claude" || u.ProfileName != "cached-seat" ||
				u.Source != usage.SourceCache || u.AccountID != "synthetic-account" || !u.FetchedAt.Equal(fetched) {
				t.Fatalf("cached evidence lost its identity or timestamp: %+v", u)
			}
			if u.PrimaryWindow != nil || (u.SecondaryWindow != nil) != tc.weekly || (u.ScopedLimit("fable") != nil) != tc.scoped {
				t.Fatalf("cache fabricated a session or discarded measured windows: %+v", u)
			}
			if tc.weekly && u.SecondaryWindow.UsedPercent != 42 {
				t.Fatalf("weekly measurement changed: %+v", u.SecondaryWindow)
			}
			if tc.scoped && u.ScopedLimit("fable").UsedPercent != 100 {
				t.Fatalf("scoped measurement changed: %+v", u.ScopedLimit("fable"))
			}
			if u.NumericQuotaKnown() != tc.known || (u.Error == "") != tc.known {
				t.Fatalf("cached quota eligibility = %+v, want known=%v", u, tc.known)
			}
			if !tc.known && (u.QuotaStatus != usage.QuotaDegraded || u.QuotaNote == "" || u.AvailabilityScore() != 0) {
				t.Fatalf("unsafe snapshot was not explicitly degraded: %+v", u)
			}
			if got := formatCacheAge(u, now); got != "3h0m ago" {
				t.Fatalf("partial snapshot age = %q, want the original age", got)
			}

			rows := []usage.ProfileUsage{row}
			var output strings.Builder
			if err := renderLimits(&output, "json", rows, ""); err != nil {
				t.Fatal(err)
			}
			var decoded []usage.ProfileUsage
			if err := json.Unmarshal([]byte(output.String()), &decoded); err != nil {
				t.Fatal(err)
			}
			if len(decoded) != 1 || decoded[0].Usage == nil || decoded[0].Usage.PrimaryWindow != nil ||
				decoded[0].Usage.QuotaStatus != u.QuotaStatus || decoded[0].Usage.AccountID != u.AccountID ||
				!decoded[0].Usage.FetchedAt.Equal(fetched) || (decoded[0].Usage.SecondaryWindow != nil) != tc.weekly {
				t.Fatalf("JSON lost absent-window or degraded-evidence semantics: %s", output.String())
			}
			output.Reset()
			if err := renderBestProfile(&output, "json", rows, 0.8, "sonnet"); err != nil {
				t.Fatal(err)
			}
			if gotNull := strings.TrimSpace(output.String()) == "null"; gotNull == tc.known {
				t.Fatalf("best-profile selection ignored quota validity: %s", output.String())
			}
			for _, mode := range usage.RankModes {
				ranked := usage.RankProfiles(rows, usage.RankOptions{Mode: mode, Model: "sonnet", Now: now})
				if (ranked.Selected != nil) != tc.known {
					t.Fatalf("%s ranking ignored quota validity: %+v", mode, ranked)
				}
				if tc.scoped {
					forFable := usage.RankProfiles(rows, usage.RankOptions{Mode: mode, Model: "fable", Now: now})
					if forFable.Selected != nil {
						t.Fatalf("%s ranking ignored the exhausted scoped quota: %+v", mode, forFable)
					}
				}
			}
			adapted := toRotationUsageInfo("cached-seat", u, "fable")
			if (adapted.Error == "") != tc.known || (!tc.known && adapted.AvailScore != 0) {
				t.Fatalf("rotation adapter treated degraded data as measured: %+v", adapted)
			}
			if tc.known && (adapted.SecondaryPercent != 42 || adapted.ScopedPercent != 100 || adapted.ResetsAt == nil) {
				t.Fatalf("weekly-only rotation lost quota restrictions: %+v", adapted)
			}
		})
	}
}

// TestRenderLimitsCachedTable pins the offline table: the AS OF column, the
// "no cached data" status, and the rolled-window marker.
func TestRenderLimitsCachedTable(t *testing.T) {
	now := time.Now()
	rows := []usage.ProfileUsage{
		{
			Provider: "claude", ProfileName: "warm",
			Usage: &usage.UsageInfo{
				Provider: "claude", Source: usage.SourceCache, FetchedAt: now.Add(-90 * time.Minute),
				PrimaryWindow:   &usage.UsageWindow{UsedPercent: 0, Rolled: true},
				SecondaryWindow: &usage.UsageWindow{UsedPercent: 29},
			},
		},
		{
			Provider: "claude", ProfileName: "cold",
			Usage: &usage.UsageInfo{
				Provider: "claude", Source: usage.SourceCache,
				Error: usage.ErrNoCachedUsage.Error(),
			},
		},
	}

	var b strings.Builder
	if err := renderLimits(&b, "table", rows, ""); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"AS OF", "no cached data", "0% (rolled)", "1h30m ago", "no network"} {
		if !strings.Contains(out, want) {
			t.Errorf("cached table missing %q:\n%s", want, out)
		}
	}

	// A live table must not grow the column.
	live := []usage.ProfileUsage{{
		Provider: "claude", ProfileName: "x",
		Usage: &usage.UsageInfo{Provider: "claude", Source: usage.SourceAPI, FetchedAt: now},
	}}
	b.Reset()
	if err := renderLimits(&b, "table", live, ""); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "AS OF") {
		t.Errorf("live table grew an AS OF column:\n%s", b.String())
	}
}

func TestRenderLimitsResetCredits(t *testing.T) {
	usable, held := true, false
	expiry := time.Date(2099, 12, 10, 15, 30, 0, 0, time.UTC)
	credits := &usage.ResetCreditInfo{
		Eligible: true, AvailableCount: 5,
		ByKind: map[string]int{"full": 2, "fable": 2, "session": 1},
		Grants: []usage.ResetCreditGrant{
			{Kind: "full", ResetsLeft: 1, EndsAt: expiry.Add(24 * time.Hour), UsableNow: &held},
			{Kind: "full", ResetsLeft: 1, EndsAt: expiry, UsableNow: &usable, GivesBackWeekly: &usable},
			{Kind: "fable", ResetsLeft: 1, EndsAt: expiry.Add(48 * time.Hour), UsableNow: &usable},
			{Kind: "fable", ResetsLeft: 1}, // The provider did not report readiness or expiry.
			{Kind: "session", ResetsLeft: 1, UsableNow: &held},
		},
	}
	for _, source := range []string{usage.SourceAPI, usage.SourceCache} {
		t.Run(source, func(t *testing.T) {
			rows := []usage.ProfileUsage{{Provider: "claude", ProfileName: "work", Usage: &usage.UsageInfo{
				Provider: "claude", Source: source, FetchedAt: time.Now().Add(-time.Hour),
				PrimaryWindow: &usage.UsageWindow{UsedPercent: 100, Utilization: 1},
				ResetCredits:  credits,
			}}}
			var output strings.Builder
			if err := renderLimits(&output, "table", rows, ""); err != nil {
				t.Fatal(err)
			}
			readiness := "usable now"
			if source == usage.SourceCache {
				readiness = "usable at snapshot"
			}
			for _, want := range []string{
				"Claude reset credits", "redemption is manual", "claude/work:",
				"2 full (next expiry 2099-12-10 15:30 UTC; 1 " + readiness + ")",
				"2 fable (next expiry 2099-12-12 15:30 UTC; at least 1 " + readiness + ")",
				"1 session (0 " + readiness + ")", "100%",
			} {
				if !strings.Contains(output.String(), want) {
					t.Errorf("table missing %q:\n%s", want, output.String())
				}
			}
			if strings.Contains(output.String(), "AS OF") != (source == usage.SourceCache) {
				t.Errorf("reset inventory changed cache provenance:\n%s", output.String())
			}

			output.Reset()
			if err := renderLimits(&output, "json", rows, ""); err != nil {
				t.Fatal(err)
			}
			var decoded []usage.ProfileUsage
			if err := json.Unmarshal([]byte(output.String()), &decoded); err != nil {
				t.Fatal(err)
			}
			if len(decoded) != 1 || decoded[0].Usage.ResetCredits == nil ||
				decoded[0].Usage.ResetCredits.AvailableCount != 5 ||
				decoded[0].Usage.ResetCredits.ByKind["fable"] != 2 ||
				len(decoded[0].Usage.ResetCredits.Grants) != 5 {
				t.Fatalf("JSON lost display-safe credit inventory: %s", output.String())
			}
			if decoded[0].Usage.ResetCredits.Grants[3].UsableNow != nil {
				t.Fatalf("missing grant readiness became a boolean: %s", output.String())
			}

			// A stocked reset inventory does not make an exhausted account
			// usable until a user actually redeems a reset at the provider.
			output.Reset()
			if err := renderBestProfile(&output, "json", rows, 0.8, ""); err != nil {
				t.Fatal(err)
			}
			if strings.TrimSpace(output.String()) != "null" {
				t.Fatalf("unredeemed reset credits became usable headroom: %s", output.String())
			}
			if got := toRotationUsageInfo("work", rows[0].Usage, ""); got.PrimaryPercent != 100 {
				t.Fatalf("rotation adapter consumed reset credits: %+v", got)
			}
		})
	}
}

func TestResetCreditNotesDistinguishMissingEmptyAndIneligible(t *testing.T) {
	rows := []usage.ProfileUsage{
		{Provider: "claude", ProfileName: "unknown", Usage: &usage.UsageInfo{}},
		{Provider: "claude", ProfileName: "empty", Usage: &usage.UsageInfo{
			ResetCredits: &usage.ResetCreditInfo{Eligible: true},
		}},
		{Provider: "claude", ProfileName: "declined", Usage: &usage.UsageInfo{
			ResetCredits: &usage.ResetCreditInfo{IneligibleReason: "cli_version\n\x1b[2J"},
		}},
		{Provider: "codex", ProfileName: "unrelated", Usage: &usage.UsageInfo{
			ResetCredits: &usage.ResetCreditInfo{Eligible: true},
		}},
	}
	notes := claudeResetCreditNotes(rows)
	if len(notes) != 2 || notes[0] != "claude/empty: none available" ||
		notes[1] != `claude/declined: not eligible ("cli_version\n\x1b[2J")` {
		t.Fatalf("optional inventory lost semantics or emitted terminal controls: %q", notes)
	}
	var output strings.Builder
	if err := renderLimits(&output, "table", rows[:1], ""); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output.String(), "reset credits") || strings.Contains(output.String(), "none available") {
		t.Fatalf("missing inventory was presented as zero credits: %s", output.String())
	}
}

// TestCachedRowsAreNotOfferedAsBest: an account caam knows nothing about must
// never be recommended as the one with headroom.
func TestCachedRowsAreNotOfferedAsBest(t *testing.T) {
	rows := []usage.ProfileUsage{
		{Provider: "claude", ProfileName: "cold", Usage: &usage.UsageInfo{
			Provider: "claude", Source: usage.SourceCache, Error: usage.ErrNoCachedUsage.Error(),
		}},
		{Provider: "claude", ProfileName: "warm", Usage: &usage.UsageInfo{
			Provider: "claude", Source: usage.SourceCache, FetchedAt: time.Now(),
			PrimaryWindow: &usage.UsageWindow{UsedPercent: 40, Utilization: 0.4},
		}},
	}
	var b strings.Builder
	if err := renderBestProfile(&b, "table", rows, 0.8, ""); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "warm") || strings.Contains(b.String(), "cold") {
		t.Errorf("best profile = %q, want the profile that actually has data", b.String())
	}
}

func itoaMillis(t time.Time) string {
	return strconv.FormatInt(t.UnixMilli(), 10)
}
