package monitor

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
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	caamdb "github.com/Dicklesworthstone/coding_agent_account_manager/internal/db"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/usage"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/vaulttransfer"
)

func monitorLiveFixture(t *testing.T, provider string) (*authfile.Vault, authfile.AuthFileSet, string) {
	t.Helper()
	root := t.TempDir()
	native := filepath.Join(root, "native")
	t.Setenv("HOME", native)
	t.Setenv("USERPROFILE", native)
	t.Setenv("CODEX_HOME", filepath.Join(native, "codex"))
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(native, "claude"))
	t.Setenv("GEMINI_HOME", filepath.Join(native, "gemini"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(native, "config"))
	vault := authfile.NewVault(filepath.Join(root, "vault"))
	files, ok := authfile.GetAuthFileSet(provider)
	if !ok {
		t.Fatal("unsupported fixture provider")
	}
	saved := `{"tokens":{"access_token":"synthetic-saved","refresh_token":"synthetic-renewal","account_id":"workspace","expires_at":"2000-01-01T00:00:00Z"}}`
	live := `{"tokens":{"access_token":"synthetic-native","refresh_token":"synthetic-renewal","account_id":"workspace","expires_at":"2099-01-01T00:00:00Z"}}`
	if provider == "claude" {
		saved = `{"claudeAiOauth":{"accessToken":"synthetic-saved","refreshToken":"synthetic-old-renewal","expiresAt":946684800000}}`
		live = `{"claudeAiOauth":{"accessToken":"synthetic-native","refreshToken":"synthetic-new-renewal","expiresAt":4070908800000}}`
		fingerprint, err := identity.ClaudeCredentialFingerprint([]byte(saved))
		if err != nil {
			t.Fatal(err)
		}
		proof := identity.ClaudeIdentityBinding{
			Identity:              identity.Identity{Provider: "claude", AccountID: "account", OrganizationID: "organization", Verified: true},
			CredentialFingerprint: fingerprint, VerifiedAt: time.Now().UTC(),
		}
		data, err := json.Marshal(map[string]any{"claude_identity": proof})
		if err != nil {
			t.Fatal(err)
		}
		writeProfileFile(t, vault, provider, "work", "meta.json", string(data))
	} else if provider == "agy" {
		saved = `{"token":{"access_token":"synthetic-saved","refresh_token":"synthetic-renewal","expiry":"2000-01-01T00:00:00Z"}}`
		live = `{"token":{"access_token":"synthetic-native","refresh_token":"synthetic-renewal","expiry":"2099-01-01T00:00:00Z"}}`
	}
	writeProfileFile(t, vault, provider, "work", filepath.Base(files.Files[0].Path), saved)
	if err := os.MkdirAll(filepath.Dir(files.Files[0].Path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(files.Files[0].Path, []byte(live), 0600); err != nil {
		t.Fatal(err)
	}
	return vault, files, root
}

func TestMonitorLiveMeasuresRenewedGrantWithoutWriting(t *testing.T) {
	for _, provider := range []string{"claude", "codex"} {
		t.Run(provider, func(t *testing.T) {
			vault, _, root := monitorLiveFixture(t, provider)
			before, err := vaulttransfer.Capture(root)
			if err != nil {
				t.Fatal(err)
			}
			oldTransport := http.DefaultTransport
			t.Cleanup(func() { http.DefaultTransport = oldTransport })
			requests := 0
			http.DefaultTransport = monitorQuotaTransport(func(req *http.Request) (*http.Response, error) {
				requests++
				if req.Method != http.MethodGet || req.URL.Scheme != "https" || req.Header.Get("Authorization") != "Bearer synthetic-native" {
					t.Error("live monitor did not use captured native access in a read-only request")
				}
				if deadline, ok := req.Context().Deadline(); !ok || time.Until(deadline) > quotaRefreshTimeout {
					t.Error("identity or quota request escaped the refresh deadline")
				}
				body := `{"five_hour":{"utilization":25,"resets_at":"2099-01-01T00:00:00Z"}}`
				if provider == "codex" {
					if req.URL.Host != "chatgpt.com" || req.URL.Path != "/backend-api/wham/usage" || req.Header.Get("ChatGPT-Account-Id") != "workspace" {
						t.Error("Codex quota lost its selected workspace or fixed endpoint")
					}
					body = `{"rate_limit":{"primary_window":{"used_percent":25,"reset_at":4070908800,"limit_window_seconds":18000}}}`
				} else if req.URL.Host != "api.anthropic.com" {
					t.Error("Claude quota used an unexpected host")
				} else if req.URL.Path == "/api/oauth/profile" {
					body = `{"account":{"uuid":"account"},"organization":{"uuid":"organization"}}`
				} else if req.URL.Path != "/api/oauth/usage" {
					t.Error("live monitor attempted an unexpected Claude endpoint")
				}
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
			})
			mon := NewMonitor(WithVault(vault), WithProviders([]string{provider}), WithProfile("work"), WithCredentialSource(CredentialSourceLive),
				WithHealthStore(health.NewStorage(filepath.Join(root, "health.json"))), WithFetcher(monitorFetchFunc(func(context.Context, string, string, *usage.SavedQuotaCredential) (*usage.UsageInfo, error) {
					t.Error("live monitoring fell back to the saved fetcher")
					return nil, errors.New("unexpected saved fetch")
				})))
			if err := mon.Refresh(t.Context()); err != nil {
				t.Fatal(err)
			}
			row := mon.GetProfile(provider, "work")
			if row == nil || row.CredentialSource != CredentialSourceLive || row.Usage == nil || !row.Usage.NumericQuotaKnown() || row.Usage.PrimaryWindow.UsedPercent != 25 {
				t.Fatalf("renewed native quota was lost: %+v", row)
			}
			wantCalls := 1
			if provider == "claude" {
				wantCalls = 2
			}
			if requests != wantCalls || before.Check() != nil {
				t.Fatal("monitor made extra requests or changed native, vault, or health state")
			}
			encoded := NewJSONRenderer(false).Render(mon.GetState())
			if !strings.Contains(encoded, `"credential_source":"live"`) || strings.Contains(encoded, "synthetic-") || strings.Contains(encoded, root) || strings.Contains(encoded, "workspace") {
				t.Fatal("live JSON lost provenance or exposed private credential details")
			}
			if provider == "codex" && row.Usage.AccountID != "workspace" {
				t.Fatal("rendering changed the workspace bound to the live measurement")
			}
		})
	}
}

func TestMonitorLiveRejectsUnprovenOrUnsupportedNativeGrant(t *testing.T) {
	for _, change := range []string{"refresh token", "workspace", "keyring", "custom backend", "expired", "missing Claude proof"} {
		t.Run(change, func(t *testing.T) {
			provider := "codex"
			if change == "missing Claude proof" {
				provider = "claude"
			}
			vault, files, root := monitorLiveFixture(t, provider)
			livePath := files.Files[0].Path
			data, err := os.ReadFile(livePath)
			if err != nil {
				t.Fatal(err)
			}
			switch change {
			case "refresh token":
				data = []byte(strings.ReplaceAll(string(data), "synthetic-renewal", "synthetic-unrelated"))
			case "workspace":
				data = []byte(strings.ReplaceAll(string(data), "workspace", "different-workspace"))
			case "expired":
				data = []byte(strings.ReplaceAll(string(data), "2099-01-01", "2000-01-01"))
			case "keyring", "custom backend":
				config := `cli_auth_credentials_store = "keyring"`
				if change == "custom backend" {
					config = `chatgpt_base_url = "https://unexpected.example.test"`
				}
				if err := os.WriteFile(filepath.Join(filepath.Dir(livePath), "config.toml"), []byte(config), 0600); err != nil {
					t.Fatal(err)
				}
			case "missing Claude proof":
				writeProfileFile(t, vault, provider, "work", "meta.json", `{}`)
			}
			if err := os.WriteFile(livePath, data, 0600); err != nil {
				t.Fatal(err)
			}
			before, err := vaulttransfer.Capture(root)
			if err != nil {
				t.Fatal(err)
			}
			oldTransport := http.DefaultTransport
			t.Cleanup(func() { http.DefaultTransport = oldTransport })
			http.DefaultTransport = monitorQuotaTransport(func(*http.Request) (*http.Response, error) {
				t.Error("an unproven or unsupported grant reached the network")
				return nil, errors.New("unexpected request")
			})
			mon := NewMonitor(WithVault(vault), WithProviders([]string{provider}), WithProfile("work"), WithCredentialSource(CredentialSourceLive), WithHealthStore(nil))
			if err := mon.Refresh(t.Context()); err != nil {
				t.Fatal(err)
			}
			row := mon.GetProfile(provider, "work")
			if row == nil || row.CredentialSource != CredentialSourceLive || row.Usage == nil || row.Usage.NumericQuotaKnown() || row.Usage.Error == "" || row.Alert != nil || before.Check() != nil {
				t.Fatalf("unusable native account produced a measurement or mutation: %+v", row)
			}
		})
	}
}

func TestMonitorLiveDiscardsChangedOrCanceledMeasurement(t *testing.T) {
	for _, change := range []string{"native credential", "native policy", "saved credential", "cancel"} {
		t.Run(change, func(t *testing.T) {
			vault, files, _ := monitorLiveFixture(t, "codex")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			oldTransport := http.DefaultTransport
			t.Cleanup(func() { http.DefaultTransport = oldTransport })
			http.DefaultTransport = monitorQuotaTransport(func(req *http.Request) (*http.Response, error) {
				path, body := files.Files[0].Path, `{"tokens":{"access_token":"synthetic-replacement"}}`
				switch change {
				case "native policy":
					path, body = filepath.Join(filepath.Dir(path), "config.toml"), `cli_auth_credentials_store = "keyring"`
				case "saved credential":
					path = vault.BackupPath("codex", "work", "auth.json")
				case "cancel":
					cancel()
				}
				if change != "cancel" {
					if err := os.WriteFile(path, []byte(body), 0600); err != nil {
						t.Error(err)
					}
				}
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"rate_limit":{"primary_window":{"used_percent":100}}}`)), Request: req}, nil
			})
			mon := NewMonitor(WithVault(vault), WithProviders([]string{"codex"}), WithProfile("work"), WithCredentialSource(CredentialSourceLive), WithHealthStore(nil))
			if err := mon.Refresh(ctx); err != nil {
				t.Fatal(err)
			}
			row := mon.GetProfile("codex", "work")
			if row == nil || row.Usage == nil || row.Usage.NumericQuotaKnown() || row.Usage.PrimaryWindow != nil || row.Alert != nil || row.Usage.Error == "" {
				t.Fatalf("invalidated native quota survived publication: %+v", row)
			}
		})
	}
}

func TestMonitorSelectionValidationAndSavedFilter(t *testing.T) {
	for _, tc := range []struct {
		source, name string
		providers    []string
	}{
		{source: "unknown", providers: []string{"codex"}, name: "work"},
		{source: CredentialSourceLive, providers: []string{"codex"}},
		{source: CredentialSourceLive, providers: []string{"claude", "codex"}, name: "work"},
		{source: CredentialSourceLive, providers: []string{"codex", "codex"}, name: "work"},
		{source: CredentialSourceLive, providers: []string{"gemini"}, name: "work"},
		{source: CredentialSourceLive, name: "work"},
		{source: CredentialSourceSaved, name: ".hidden"},
		{source: CredentialSourceSaved, name: "_caam-vault-backup~private"},
		{source: CredentialSourceSaved, name: "../other"},
	} {
		mon := NewMonitor(WithVault(nil), WithCredentialSource(tc.source), WithProviders(tc.providers), WithProfile(tc.name), WithHealthStore(nil))
		if err := mon.Refresh(t.Context()); err == nil || strings.Contains(err.Error(), "vault is nil") {
			t.Fatalf("invalid selection reached vault access: %+v, %v", tc, err)
		}
	}
	vault := authfile.NewVault(t.TempDir())
	for _, name := range []string{"work", "other"} {
		writeProfileFile(t, vault, "codex", name, "auth.json", `{"tokens":{"access_token":"synthetic-saved"}}`)
	}
	var names []string
	mon := NewMonitor(WithVault(vault), WithProviders([]string{"codex"}), WithProfile("work"), WithHealthStore(nil), WithFetcher(monitorFetchFunc(func(_ context.Context, provider, name string, _ *usage.SavedQuotaCredential) (*usage.UsageInfo, error) {
		names = append(names, name)
		return &usage.UsageInfo{Provider: provider, PrimaryWindow: &usage.UsageWindow{UsedPercent: 25}}, nil
	})))
	if err := mon.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	row := mon.GetProfile("codex", "work")
	if len(names) != 1 || names[0] != "work" || len(mon.GetState().Profiles) != 1 || row == nil || row.CredentialSource != CredentialSourceSaved {
		t.Fatal("saved selection queried an unselected profile or lost default provenance")
	}
}

func TestMonitorCursorHealthTracksCredentialReplacement(t *testing.T) {
	root := t.TempDir()
	vault := authfile.NewVault(filepath.Join(root, "custom-vault"))
	store := health.NewStorage(filepath.Join(root, "other-metadata", "health.json"))
	mon := NewMonitor(WithVault(vault), WithHealthStore(store), WithProviders([]string{"cursor"}), WithFetcher(&fakeFetcher{}))
	for _, tc := range []struct {
		name   string
		ttl    time.Duration
		apiKey string
		want   health.HealthStatus
	}{
		{name: "session warning", ttl: 5 * 24 * time.Hour, want: health.StatusWarning},
		{name: "session expired", ttl: -time.Hour, want: health.StatusCritical},
		{name: "replaced with API key", ttl: -time.Hour, apiKey: "synthetic-key", want: health.StatusHealthy},
		{name: "new session", ttl: 30 * 24 * time.Hour, want: health.StatusHealthy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d}`, time.Now().Add(tc.ttl).Unix())))
			body := fmt.Sprintf(`{"accessToken":%q,"apiKey":%q}`, "e30."+payload+".synthetic", tc.apiKey)
			writeProfileFile(t, vault, "cursor", "work", "auth.json", body)
			if err := mon.Refresh(context.Background()); err != nil {
				t.Fatal(err)
			}
			state := mon.GetProfile("cursor", "work")
			if state == nil || state.Health != tc.want {
				t.Fatalf("monitor health=%+v, want %s", state, tc.want)
			}
		})
	}
	if _, err := os.Stat(store.Path()); !os.IsNotExist(err) {
		t.Errorf("monitor health read created metadata: %v", err)
	}
}

type fakeFetcher struct {
	usages map[string]*usage.UsageInfo
}

func (f *fakeFetcher) FetchProfile(ctx context.Context, provider, name string, source *usage.SavedQuotaCredential) (*usage.UsageInfo, error) {
	info := f.usages[provider+"/"+name]
	if info == nil {
		info = &usage.UsageInfo{
			Provider:    provider,
			ProfileName: name,
			Error:       "missing usage",
			FetchedAt:   time.Now(),
		}
	}
	return info, nil
}

func TestMonitorRefreshBuildsState(t *testing.T) {
	tmpDir := t.TempDir()
	vault := authfile.NewVault(tmpDir)

	writeProfileFile(t, vault, "claude", "alice", ".credentials.json", `{"claudeAiOauth":{"accessToken":"tok-claude"}}`)
	writeProfileFile(t, vault, "codex", "bob", "auth.json", `{"tokens":{"access_token":"tok-codex"}}`)

	fetcher := &fakeFetcher{
		usages: map[string]*usage.UsageInfo{
			"claude/alice": {
				Provider:    "claude",
				ProfileName: "alice",
				PrimaryWindow: &usage.UsageWindow{
					UsedPercent: 80,
				},
			},
			"codex/bob": {
				Provider:    "codex",
				ProfileName: "bob",
				PrimaryWindow: &usage.UsageWindow{
					UsedPercent: 20,
				},
			},
		},
	}

	mon := NewMonitor(
		WithVault(vault),
		WithFetcher(fetcher),
		WithProviders([]string{"claude", "codex"}),
		WithHealthStore(nil),
	)

	if err := mon.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh() error: %v", err)
	}

	state := mon.GetState()
	if state == nil {
		t.Fatal("GetState() returned nil")
	}
	if len(state.Profiles) != 2 {
		t.Fatalf("Profiles count = %d, want 2", len(state.Profiles))
	}

	claude := state.Profiles["claude/alice"]
	if claude == nil {
		t.Fatal("missing claude/alice profile")
	}
	if claude.Alert == nil || claude.Alert.Type != AlertWarning {
		t.Fatalf("claude alert = %v, want warning", claude.Alert)
	}

	codex := state.Profiles["codex/bob"]
	if codex == nil {
		t.Fatal("missing codex/bob profile")
	}
	if codex.Alert != nil {
		t.Fatalf("codex alert = %v, want nil", codex.Alert)
	}
}

func TestMonitorCodexWorkspaceQuotaAndCooldownFollowAccount(t *testing.T) {
	v := authfile.NewVault(t.TempDir())
	original := `{"access_token":"SYNTHETIC-SHARED","account_id":"workspace-a"}`
	for _, name := range []string{"work", "alias"} {
		writeProfileFile(t, v, "codex", name, "auth.json", original)
	}
	account, err := v.CaptureProfileIdentity(authfile.CodexAuthFiles(), "work")
	if err != nil || account == nil {
		t.Fatalf("capture account: %v", err)
	}
	db, err := caamdb.OpenAt(filepath.Join(t.TempDir(), "caam.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.SetAccountCooldown("codex", "work", time.Now(), time.Hour, "synthetic quota", account); err != nil {
		t.Fatal(err)
	}
	// The token is shared by two workspaces; only the selected workspace changes.
	writeProfileFile(t, v, "codex", "work", "auth.json", `{"access_token":"SYNTHETIC-SHARED","account_id":"workspace-b"}`)
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	var requests, invalid atomic.Int32
	http.DefaultTransport = monitorQuotaTransport(func(req *http.Request) (*http.Response, error) {
		requests.Add(1)
		percent := 10
		switch req.Header.Get("ChatGPT-Account-Id") {
		case "workspace-a":
			percent = 85
		case "workspace-b":
		default:
			invalid.Add(1)
		}
		if req.Header.Get("Authorization") != "Bearer SYNTHETIC-SHARED" {
			invalid.Add(1)
		}
		body := fmt.Sprintf(`{"rate_limit":{"primary_window":{"used_percent":%d}}}`, percent)
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	})
	mon := NewMonitor(WithVault(v), WithDB(db), WithProviders([]string{"codex"}), WithHealthStore(nil))
	if err := mon.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 2 || invalid.Load() != 0 {
		t.Fatal("monitor dropped or mixed a selected workspace")
	}
	for _, tc := range []struct {
		name, account string
		percent       int
		cooling       bool
	}{{"work", "workspace-b", 10, false}, {"alias", "workspace-a", 85, true}} {
		row := mon.GetProfile("codex", tc.name)
		if row == nil || row.Usage == nil || !row.Usage.NumericQuotaKnown() || row.Usage.AccountID != tc.account || row.Usage.PrimaryWindow.UsedPercent != tc.percent || row.InCooldown != tc.cooling {
			t.Fatalf("monitor attributed quota or cooldown to the wrong account: %+v", row)
		}
	}
}

type monitorQuotaTransport func(*http.Request) (*http.Response, error)

func (f monitorQuotaTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestMonitorRefreshNeverProbesHiddenOrPrivateAccounts(t *testing.T) {
	for _, provider := range []string{"claude", "codex"} {
		t.Run(provider, func(t *testing.T) {
			root := t.TempDir()
			home := filepath.Join(root, "home")
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)
			t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
			t.Setenv("CAAM_KEYCHAIN", "0")
			vault := authfile.NewVault(filepath.Join(root, "vault"))
			filename, body := "auth.json", `{"tokens":{"access_token":"synthetic-visible"}}`
			response := `{"rate_limit":{"primary_window":{"used_percent":10}}}`
			if provider == "claude" {
				filename, body = ".credentials.json", `{"claudeAiOauth":{"accessToken":"synthetic-visible"}}`
				response = `{"seven_day":{"utilization":10}}`
			}
			before := make(map[string]string)
			for _, name := range []string{"work", ".personal", ".staged-profile", ".CAAM_IMPORT_partial", ".IMPORT_TMP_work_123", "_caam-vault-backup~private", "_original", "invalid name"} {
				credential := body
				if name != "work" {
					credential = strings.ReplaceAll(body, "synthetic-visible", "synthetic-ineligible")
				}
				writeProfileFile(t, vault, provider, name, filename, credential)
				before[vault.BackupPath(provider, name, filename)] = credential
			}
			native := filepath.Join(home, "."+provider, filename)
			if err := os.MkdirAll(filepath.Dir(native), 0700); err != nil {
				t.Fatal(err)
			}
			before[native] = strings.ReplaceAll(body, "synthetic-visible", "synthetic-native")
			if err := os.WriteFile(native, []byte(before[native]), 0600); err != nil {
				t.Fatal(err)
			}
			infos := make(map[string]os.FileInfo)
			for path := range before {
				info, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				infos[path] = info
			}
			previous := http.DefaultTransport
			t.Cleanup(func() { http.DefaultTransport = previous })
			var requests, unexpected atomic.Int32
			http.DefaultTransport = monitorQuotaTransport(func(req *http.Request) (*http.Response, error) {
				requests.Add(1)
				if req.Method != http.MethodGet || req.Header.Get("Authorization") != "Bearer synthetic-visible" {
					unexpected.Add(1)
				}
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(response)), Request: req}, nil
			})
			mon := NewMonitor(WithVault(vault), WithProviders([]string{provider}), WithHealthStore(nil))
			if err := mon.Refresh(context.Background()); err != nil {
				t.Fatal(err)
			}
			if requests.Load() != 1 || unexpected.Load() != 0 {
				t.Fatalf("monitor issued credential probes outside the visible account: requests=%d unexpected=%d", requests.Load(), unexpected.Load())
			}
			state := mon.GetState()
			row := state.Profiles[provider+"/work"]
			if len(state.Profiles) != 1 || row == nil || row.Usage == nil || !row.Usage.NumericQuotaKnown() {
				t.Fatalf("monitor inventory diverged from the fetched account: %+v", state)
			}
			for path, want := range before {
				data, err := os.ReadFile(path)
				info, statErr := os.Stat(path)
				if err != nil || statErr != nil || string(data) != want || !os.SameFile(infos[path], info) || infos[path].Mode() != info.Mode() || !infos[path].ModTime().Equal(info.ModTime()) {
					t.Fatalf("monitor changed a saved or native credential at %s", filepath.Base(path))
				}
			}
		})
	}
}

// Exercise real fetcher errors and decoding through Refresh and every renderer.
// HTTP failures can return an Error without assigning a QuotaStatus; they must
// remain unknown just like malformed or incomplete successful responses.
func TestMonitorRefreshQuotaMeasurements(t *testing.T) {
	cases := []struct {
		name       string
		provider   string
		body       string
		status     int
		networkErr bool
		known      bool
		percent    float64
		model      bool
		credit     bool
	}{
		{name: "claude unauthorized", provider: "claude", status: http.StatusUnauthorized},
		{name: "claude unavailable", provider: "claude", status: http.StatusServiceUnavailable},
		{name: "claude network failure", provider: "claude", networkErr: true},
		{name: "codex unauthorized", provider: "codex", status: http.StatusUnauthorized},
		{name: "codex unavailable", provider: "codex", status: http.StatusServiceUnavailable},
		{name: "codex network failure", provider: "codex", networkErr: true},
		{name: "claude null document", provider: "claude", body: `null`},
		{name: "claude missing measurements", provider: "claude", body: `{}`},
		{name: "claude malformed measurement", provider: "claude", body: `{"seven_day":{"utilization":true}}`},
		{name: "claude model only", provider: "claude", body: `{"limits":[{"kind":"weekly_scoped","percent":100,"scope":{"model":{"display_name":"Fable"}}}]}`, model: true},
		{name: "claude weekly zero without session", provider: "claude", body: `{"seven_day":{"utilization":0}}`, known: true},
		{name: "claude null session", provider: "claude", body: `{"five_hour":null,"seven_day":{"utilization":52.5}}`, known: true, percent: 52.5},
		{name: "claude null session measurement", provider: "claude", body: `{"five_hour":{"utilization":null},"seven_day":{"utilization":100}}`, known: true, percent: 100},
		{name: "claude null session entry", provider: "claude", body: `{"limits":[{"kind":"session","percent":null},{"kind":"weekly_all","percent":0}]}`, known: true},
		{name: "claude session limited", provider: "claude", body: `{"five_hour":{"utilization":42},"seven_day":{"utilization":10}}`, known: true, percent: 42},
		{name: "claude unknown general limit", provider: "claude", body: `{"seven_day":{"utilization":0},"limits":[{"kind":"future_general","percent":50}]}`},
		{name: "claude measured model zero", provider: "claude", body: `{"seven_day":{"utilization":0},"limits":[{"kind":"weekly_scoped","percent":0,"scope":{"model":{"display_name":"Fable"}}}]}`, known: true, model: true},
		{name: "claude exhausted model", provider: "claude", body: `{"seven_day":{"utilization":0},"limits":[{"kind":"weekly_scoped","percent":100,"scope":{"model":{"display_name":"Fable"}}}]}`, known: true, percent: 100, model: true},
		{name: "codex null measurement", provider: "codex", body: `{"rate_limit":{"primary_window":{"used_percent":null}}}`},
		{name: "codex NaN credits", provider: "codex", body: `{"credits":{"has_credits":true,"balance":"NaN"}}`},
		{name: "codex infinite credits", provider: "codex", body: `{"credits":{"has_credits":true,"balance":"+Inf"}}`},
		{name: "codex negative infinite credits with quota", provider: "codex", body: `{"rate_limit":{"secondary_window":{"used_percent":0}},"credits":{"has_credits":true,"balance":"-Infinity"}}`},
		{name: "codex credits only", provider: "codex", body: `{"credits":{"has_credits":true,"balance":"12.50"}}`, credit: true},
		{name: "codex weekly zero with credits", provider: "codex", body: `{"rate_limit":{"secondary_window":{"used_percent":0,"limit_window_seconds":604800}},"credits":{"has_credits":true,"balance":"12.50"}}`, known: true, credit: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vault := authfile.NewVault(t.TempDir())
			if tc.provider == "claude" {
				writeProfileFile(t, vault, tc.provider, "work", ".credentials.json", `{"claudeAiOauth":{"accessToken":"tok-test"}}`)
			} else {
				writeProfileFile(t, vault, tc.provider, "work", "auth.json", `{"tokens":{"access_token":"tok-test"}}`)
			}

			previous := http.DefaultTransport
			t.Cleanup(func() { http.DefaultTransport = previous })
			requests := 0
			http.DefaultTransport = monitorQuotaTransport(func(req *http.Request) (*http.Response, error) {
				requests++
				if req.Method != http.MethodGet || req.Header.Get("Authorization") != "Bearer tok-test" {
					t.Errorf("unexpected usage request: method=%s authorization=%q", req.Method, req.Header.Get("Authorization"))
				}
				if tc.networkErr {
					return nil, fmt.Errorf("synthetic network failure")
				}
				status := tc.status
				if status == 0 {
					status = http.StatusOK
				}
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(tc.body)), Request: req}, nil
			})

			mon := NewMonitor(WithVault(vault), WithProviders([]string{tc.provider}), WithHealthStore(nil))
			if err := mon.Refresh(context.Background()); err != nil {
				t.Fatalf("Refresh: %v", err)
			}
			if requests != 1 {
				t.Fatalf("usage requests=%d, want 1", requests)
			}
			state := mon.GetState()
			profile := state.Profiles[tc.provider+"/work"]
			if profile == nil || profile.Usage == nil {
				t.Fatalf("missing fetched usage: %+v", profile)
			}
			if (profile.Usage.Error == "") != tc.known {
				t.Fatalf("usage error=%q, known=%v", profile.Usage.Error, tc.known)
			}
			if (tc.status != 0 || tc.networkErr) && profile.Usage.QuotaStatus != "" {
				t.Fatalf("expected the early-failure shape without quota status: %+v", profile.Usage)
			}

			brief := NewBriefRenderer().Render(state)
			table := NewTableRenderer().Render(state)
			if tc.known {
				if !strings.HasPrefix(brief, fmt.Sprintf("saved %s:%.0f%%", tc.provider, tc.percent)) || !strings.Contains(table, fmt.Sprintf("%3.0f%%", tc.percent)) {
					t.Errorf("measured percent=%v missing from brief=%q or table:\n%s", tc.percent, brief, table)
				}
			} else if brief != "saved "+tc.provider+":?" || !strings.Contains(table, "no usage:") || strings.Contains(table, "  0%") {
				t.Errorf("unknown quota misrepresented: brief=%q table:\n%s", brief, table)
			}

			var payload struct {
				Profiles []map[string]json.RawMessage `json:"profiles"`
			}
			if err := json.Unmarshal([]byte(NewJSONRenderer(false).Render(state)), &payload); err != nil {
				t.Fatalf("decode rendered JSON: %v", err)
			}
			if len(payload.Profiles) != 1 {
				t.Fatalf("JSON profiles=%d, want 1", len(payload.Profiles))
			}
			rawPercent, present := payload.Profiles[0]["usage_percent"]
			if present != tc.known {
				t.Fatalf("usage_percent present=%v (%s), known=%v", present, rawPercent, tc.known)
			}
			if tc.known {
				var percent float64
				if string(rawPercent) == "null" {
					t.Fatal("measured zero must be serialized as a number, not null")
				}
				if err := json.Unmarshal(rawPercent, &percent); err != nil || percent != tc.percent {
					t.Errorf("JSON percent=%v, error=%v; want %v", percent, err, tc.percent)
				}
			}
			var nested usage.UsageInfo
			if err := json.Unmarshal(payload.Profiles[0]["usage"], &nested); err != nil {
				t.Fatalf("decode nested usage: %v", err)
			}
			if nested.Error != profile.Usage.Error || (nested.SecondaryWindow == nil) != (profile.Usage.SecondaryWindow == nil) {
				t.Errorf("nested usage lost provider details: %+v", nested)
			}
			if tc.model && (nested.ModelWindows["Fable"] == nil || len(nested.ScopedWindows) == 0) {
				t.Errorf("nested usage lost model restrictions: %+v", nested)
			}
			if tc.credit {
				if nested.Credits == nil || nested.Credits.Balance == nil || *nested.Credits.Balance != 12.5 {
					t.Errorf("nested usage lost credit balance: %+v", nested.Credits)
				}
				if !tc.known && !strings.Contains(table, "Credit balance: 12.5") {
					t.Errorf("table lost credit balance:\n%s", table)
				}
			}
			alerts := NewAlertRenderer(80).Render(state)
			if tc.known && tc.percent == 100 {
				if profile.Alert == nil || profile.Alert.Type != AlertExhausted || !strings.Contains(alerts, "SWITCH RECOMMENDED") {
					t.Errorf("exhausted quota missing alert: %+v, %q", profile.Alert, alerts)
				}
			} else if profile.Alert != nil || alerts != "" {
				t.Errorf("unexpected quota alert: %+v, %q", profile.Alert, alerts)
			}
		})
	}
}

func TestMonitorRefreshUnsupportedProvider(t *testing.T) {
	tmpDir := t.TempDir()
	vault := authfile.NewVault(tmpDir)
	writeProfileDir(t, vault, "gemini", "carol")

	mon := NewMonitor(
		WithVault(vault),
		WithFetcher(&fakeFetcher{}),
		WithProviders([]string{"gemini"}),
		WithHealthStore(nil),
	)

	if err := mon.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh() error: %v", err)
	}

	state := mon.GetState()
	profile := state.Profiles["gemini/carol"]
	if profile == nil || profile.Usage == nil || profile.Usage.Error == "" {
		t.Fatalf("expected usage error for gemini profile, got %+v", profile)
	}
}

func TestMonitorRefreshClaudeFallbackAuth(t *testing.T) {
	tmpDir := t.TempDir()
	vault := authfile.NewVault(tmpDir)

	writeProfileFile(t, vault, "claude", "legacy", ".claude.json", `{"oauthToken":"tok-legacy"}`)

	fetcher := &fakeFetcher{
		usages: map[string]*usage.UsageInfo{
			"claude/legacy": {
				Provider:    "claude",
				ProfileName: "legacy",
				PrimaryWindow: &usage.UsageWindow{
					UsedPercent: 10,
				},
			},
		},
	}

	mon := NewMonitor(
		WithVault(vault),
		WithFetcher(fetcher),
		WithProviders([]string{"claude"}),
		WithHealthStore(nil),
	)

	if err := mon.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh() error: %v", err)
	}

	state := mon.GetState()
	profile := state.Profiles["claude/legacy"]
	if profile == nil || profile.Usage == nil || profile.Usage.Error != "" {
		t.Fatalf("expected legacy claude profile usage, got %+v", profile)
	}
}

func TestMonitorDiscardsQuotaWhenSavedAccountChanges(t *testing.T) {
	for _, change := range []string{"credential", "storage policy", "parent directory"} {
		t.Run(change, func(t *testing.T) {
			vault := authfile.NewVault(t.TempDir())
			writeProfileFile(t, vault, "codex", "work", "auth.json", `{"tokens":{"access_token":"synthetic-original"}}`)
			previous := http.DefaultTransport
			t.Cleanup(func() { http.DefaultTransport = previous })
			requests := 0
			http.DefaultTransport = monitorQuotaTransport(func(req *http.Request) (*http.Response, error) {
				requests++
				if req.Header.Get("Authorization") != "Bearer synthetic-original" {
					t.Error("monitor did not measure the captured login")
				}
				switch change {
				case "credential":
					writeProfileFile(t, vault, "codex", "work", "auth.json", `{"tokens":{"access_token":"synthetic-replacement"}}`)
				case "storage policy":
					writeProfileFile(t, vault, "codex", "work", "config.toml", `cli_auth_credentials_store = "keyring"`)
				case "parent directory":
					dir := vault.ProfilePath("codex", "work")
					if err := os.Rename(dir, dir+"-previous"); err != nil {
						t.Error(err)
					}
					writeProfileFile(t, vault, "codex", "work", "auth.json", `{"tokens":{"access_token":"synthetic-original"}}`)
				}
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"rate_limit":{"primary_window":{"used_percent":100}}}`)), Request: req}, nil
			})
			mon := NewMonitor(WithVault(vault), WithProviders([]string{"codex"}), WithHealthStore(nil))
			if err := mon.Refresh(context.Background()); err != nil {
				t.Fatal(err)
			}
			row := mon.GetProfile("codex", "work")
			if requests != 1 || row == nil || row.Usage.NumericQuotaKnown() || row.Alert != nil || row.Usage.Error != usage.ErrSavedQuotaChanged.Error() {
				t.Fatalf("changed account retained quota: requests=%d row=%+v", requests, row)
			}
			state := mon.GetState()
			if NewBriefRenderer().Render(state) != "saved codex:?" || NewAlertRenderer(80).Render(state) != "" || strings.Contains(NewJSONRenderer(false).Render(state), "usage_percent") {
				t.Fatal("changed account produced numeric headroom or a switch alert")
			}
		})
	}
}

func TestMonitorRefusesUnselectedOrExternalCredentials(t *testing.T) {
	for _, tc := range []struct {
		name, provider, body, config string
	}{
		{"Codex keychain authority", "codex", `{"tokens":{"access_token":"synthetic-ignored"}}`, `cli_auth_credentials_store = "keyring"`},
		{"Codex different endpoint", "codex", `{"tokens":{"access_token":"synthetic-ignored"}}`, `chatgpt_base_url = "https://other.example.test"`},
		{"Codex selected API key", "codex", `{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-key","tokens":{"access_token":"synthetic-ignored"}}`, ""},
		{"Cursor selected API key", "cursor", `{"apiKey":"synthetic-key","accessToken":"synthetic-ignored"}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vault := authfile.NewVault(t.TempDir())
			writeProfileFile(t, vault, tc.provider, "work", "auth.json", tc.body)
			if tc.config != "" {
				writeProfileFile(t, vault, tc.provider, "work", "config.toml", tc.config)
			}
			var calls atomic.Int32
			fetcher := monitorFetchFunc(func(context.Context, string, string, *usage.SavedQuotaCredential) (*usage.UsageInfo, error) {
				calls.Add(1)
				return &usage.UsageInfo{Provider: tc.provider, PrimaryWindow: &usage.UsageWindow{}}, nil
			})
			mon := NewMonitor(WithVault(vault), WithProviders([]string{tc.provider}), WithHealthStore(nil), WithFetcher(fetcher))
			if err := mon.Refresh(context.Background()); err != nil {
				t.Fatal(err)
			}
			row := mon.GetProfile(tc.provider, "work")
			if calls.Load() != 0 || row == nil || row.Usage.NumericQuotaKnown() || row.Usage.Error == "" {
				t.Fatal("ignored or externally selected credential was measured")
			}
			data, err := os.ReadFile(vault.BackupPath(tc.provider, "work", "auth.json"))
			if err != nil || string(data) != tc.body {
				t.Fatal("monitor changed the saved authentication")
			}
		})
	}
}

func TestMonitorBoundsAllProviderRequestsAndCancelsQueuedProfiles(t *testing.T) {
	vault := authfile.NewVault(t.TempDir())
	for i := 0; i < 16; i++ {
		writeProfileFile(t, vault, "codex", fmt.Sprintf("seat-%02d", i), "auth.json", `{"tokens":{"access_token":"synthetic-access"}}`)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{}, 16)
	var calls atomic.Int32
	fetcher := monitorFetchFunc(func(ctx context.Context, provider, _ string, _ *usage.SavedQuotaCredential) (*usage.UsageInfo, error) {
		calls.Add(1)
		started <- struct{}{}
		<-ctx.Done()
		// Even an otherwise valid result arriving after cancellation cannot
		// produce an alert or claim that the saved account has free capacity.
		return &usage.UsageInfo{Provider: provider, PrimaryWindow: &usage.UsageWindow{UsedPercent: 100}}, nil
	})
	mon := NewMonitor(WithVault(vault), WithProviders([]string{"codex", "codex"}), WithHealthStore(nil), WithFetcher(fetcher))
	done := make(chan error, 1)
	go func() { done <- mon.Refresh(ctx) }()
	for i := 0; i < 4; i++ {
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("monitor never filled its available provider slots")
		}
	}
	select {
	case <-started:
		t.Fatal("monitor exceeded four simultaneous quota requests")
	case <-time.After(30 * time.Millisecond):
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("canceling quota work did not release the refresh")
	}
	state := mon.GetState()
	if calls.Load() != 4 || len(state.Profiles) != 16 {
		t.Fatalf("queued accounts were lost or probed after cancellation: calls=%d profiles=%d", calls.Load(), len(state.Profiles))
	}
	for _, row := range state.Profiles {
		if row.Usage == nil || row.Usage.NumericQuotaKnown() || row.Usage.Error == "" || row.Alert != nil {
			t.Fatalf("canceled request retained a quota verdict: %+v", row)
		}
	}
}

func TestMonitorRechecksFinishedAccountsBeforePublishingBatch(t *testing.T) {
	for _, cancelBatch := range []bool{false, true} {
		t.Run(fmt.Sprintf("canceled=%t", cancelBatch), func(t *testing.T) {
			vault := authfile.NewVault(t.TempDir())
			for _, name := range []string{"fast", "slow"} {
				writeProfileFile(t, vault, "codex", name, "auth.json", `{"tokens":{"access_token":"synthetic-original"}}`)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			started := make(chan string, 2)
			release := make(chan struct{})
			fetcher := monitorFetchFunc(func(ctx context.Context, provider, name string, _ *usage.SavedQuotaCredential) (*usage.UsageInfo, error) {
				started <- name
				if name == "slow" {
					select {
					case <-release:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				return &usage.UsageInfo{Provider: provider, PrimaryWindow: &usage.UsageWindow{UsedPercent: 100}}, nil
			})
			mon := NewMonitor(WithVault(vault), WithProviders([]string{"codex"}), WithHealthStore(nil), WithFetcher(fetcher))
			done := make(chan error, 1)
			go func() { done <- mon.Refresh(ctx) }()
			for i := 0; i < 2; i++ {
				select {
				case <-started:
				case <-time.After(5 * time.Second):
					t.Fatal("quota requests did not start")
				}
			}
			// fetchProfile returns its concurrency slot only after its final source
			// check. The slow request owns the sole remaining slot at this boundary.
			deadline := time.Now().Add(5 * time.Second)
			for len(mon.slots) != 1 {
				if time.Now().After(deadline) {
					t.Fatal("fast quota request did not complete")
				}
				time.Sleep(time.Millisecond)
			}
			if cancelBatch {
				cancel()
			} else {
				writeProfileFile(t, vault, "codex", "fast", "auth.json", `{"tokens":{"access_token":"synthetic-replacement"}}`)
			}
			close(release)
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("quota batch did not complete")
			}
			fast := mon.GetProfile("codex", "fast")
			slow := mon.GetProfile("codex", "slow")
			wantError := usage.ErrSavedQuotaChanged.Error()
			if cancelBatch {
				wantError = context.Canceled.Error()
			}
			if fast == nil || fast.Usage.NumericQuotaKnown() || fast.Usage.PrimaryWindow != nil || fast.Alert != nil || fast.Usage.Error != wantError {
				t.Fatal("a completed measurement survived a changed login or canceled batch")
			}
			if cancelBatch {
				if slow == nil || slow.Usage.NumericQuotaKnown() || slow.Alert != nil {
					t.Fatal("canceled slow request retained numeric quota")
				}
			} else if slow == nil || !slow.Usage.NumericQuotaKnown() || slow.Alert == nil {
				t.Fatal("unchanged account lost its measured quota")
			}
		})
	}
}

func TestMonitorLiveIdentitySharesSlotsAndQueuedCancellation(t *testing.T) {
	vault, _, _ := monitorLiveFixture(t, "claude")
	mon := NewMonitor(WithVault(vault), WithProviders([]string{"claude"}), WithProfile("work"), WithCredentialSource(CredentialSourceLive), WithHealthStore(nil))
	oldTransport := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = oldTransport })
	started := make(chan struct{}, 5)
	var requests atomic.Int32
	http.DefaultTransport = monitorQuotaTransport(func(req *http.Request) (*http.Response, error) {
		requests.Add(1)
		if req.URL.Host != "api.anthropic.com" || req.URL.Path != "/api/oauth/profile" {
			t.Error("canceled identity request advanced to quota")
		}
		started <- struct{}{}
		<-req.Context().Done()
		return nil, req.Context().Err()
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 4)
	for i := 0; i < 4; i++ {
		go func() { done <- mon.Refresh(ctx) }()
	}
	for i := 0; i < 4; i++ {
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("identity reads did not fill the shared slots")
		}
	}
	queued, cancelQueued := context.WithCancel(t.Context())
	defer cancelQueued()
	queuedDone := make(chan error, 1)
	go func() { queuedDone <- mon.Refresh(queued) }()
	select {
	case <-started:
		t.Fatal("live identity read escaped the four-request bound")
	case <-time.After(30 * time.Millisecond):
	}
	cancelQueued()
	select {
	case err := <-queuedDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("queued live read did not cancel")
	}
	cancel()
	for i := 0; i < 4; i++ {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("canceled identity read did not finish")
		}
	}
	row := mon.GetProfile("claude", "work")
	if requests.Load() != 4 || row == nil || row.Usage.NumericQuotaKnown() || row.Alert != nil || row.CredentialSource != CredentialSourceLive {
		t.Fatal("canceled native work produced extra requests or lost provenance")
	}
}

func writeProfileFile(t *testing.T, vault *authfile.Vault, provider, profile, name, contents string) {
	t.Helper()
	dir := vault.ProfilePath(provider, profile)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
}

func writeProfileDir(t *testing.T, vault *authfile.Vault, provider, profile string) {
	t.Helper()
	dir := vault.ProfilePath(provider, profile)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
}
