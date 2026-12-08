package usage

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// codexTestJWT builds an unsigned JWT whose payload is claims.
func codexTestJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	return header + "." + base64.RawURLEncoding.EncodeToString(payload) + ".sig"
}

// scopedUsageServer mimics /wham/usage for a multi-workspace login: scoped to
// wantAccount it reports 43% used, unscoped (or scoped to anything else) it
// reports 86%. It records the header it saw.
func scopedUsageServer(t *testing.T, wantAccount string, seen *[]string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("chatgpt-account-id") // header names are case-insensitive
		*seen = append(*seen, got)
		used := 86
		if got != "" && got == wantAccount {
			used = 43
		}
		w.Header().Set("Content-Type", "application/json")
		body, _ := json.Marshal(map[string]any{
			"plan_type": "pro",
			"rate_limit": map[string]any{
				"primary_window": map[string]any{"used_percent": used, "reset_at": 1900000000, "limit_window_seconds": 18000},
			},
		})
		_, _ = io.WriteString(w, string(body))
	}))
}

func TestCodexFetcher_ScopesUsageToTokenAccount(t *testing.T) {
	const account = "11111111-2222-3333-4444-555555555555"
	token := codexTestJWT(t, map[string]any{
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": account,
			"chatgpt_user_id":    "user-abc",
			"user_id":            "user-abc",
		},
	})

	var seen []string
	server := scopedUsageServer(t, account, &seen)
	defer server.Close()

	f := NewCodexFetcher()
	f.baseURL = server.URL
	info, err := f.Fetch(context.Background(), token)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(seen) != 1 || seen[0] != account {
		t.Fatalf("ChatGPT-Account-Id sent = %q, want %q", seen, account)
	}
	if info.AccountID != account {
		t.Errorf("AccountID = %q, want %q", info.AccountID, account)
	}
	if info.PrimaryWindow == nil || info.PrimaryWindow.UsedPercent != 43 {
		t.Fatalf("primary window = %+v, want 43%% used as reported", info.PrimaryWindow)
	}
	if info.PrimaryWindow.Utilization != 0.43 {
		t.Errorf("Utilization = %v, want 0.43", info.PrimaryWindow.Utilization)
	}
}

func TestCodexFetcher_ExplicitAccountIDWins(t *testing.T) {
	token := codexTestJWT(t, map[string]any{
		"https://api.openai.com/auth": map[string]any{"chatgpt_account_id": "from-token"},
	})
	var seen []string
	server := scopedUsageServer(t, "explicit", &seen)
	defer server.Close()

	f := NewCodexFetcher()
	f.baseURL = server.URL
	info, err := f.FetchWithOptions(context.Background(), token, &CodexFetchOptions{AccountID: "  explicit \n"})
	if err != nil {
		t.Fatalf("FetchWithOptions: %v", err)
	}
	if len(seen) != 1 || seen[0] != "explicit" {
		t.Fatalf("ChatGPT-Account-Id sent = %q, want explicit", seen)
	}
	if info.AccountID != "explicit" {
		t.Errorf("AccountID = %q, want explicit", info.AccountID)
	}
}

func TestCodexFetcherRejectsInvalidExplicitWorkspace(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = fmt.Fprint(w, `{}`)
	}))
	defer server.Close()
	f := NewCodexFetcher()
	f.baseURL = server.URL
	token := codexTestJWT(t, map[string]any{
		"https://api.openai.com/auth": map[string]any{"chatgpt_account_id": "fallback-workspace"},
	})
	for _, accountID := range []string{"workspace\r\nX-Test: value", "work\x00space", "work\x7fspace", " \n\t"} {
		info, err := f.FetchWithOptions(context.Background(), token, &CodexFetchOptions{AccountID: accountID})
		if err == nil || info != nil {
			t.Fatal("invalid explicit workspace was accepted or silently replaced")
		}
		if strings.Contains(err.Error(), accountID) || strings.Contains(err.Error(), token) {
			t.Fatal("invalid workspace diagnostic exposed credential data")
		}
	}
	if requests.Load() != 0 {
		t.Fatal("invalid selected workspace made an unscoped request")
	}
}

func TestCodexCredentialClaimsSelectOneWorkspace(t *testing.T) {
	claim := func(account string) string {
		return codexTestJWT(t, map[string]any{
			"https://api.openai.com/auth": map[string]any{"chatgpt_account_id": account, "chatgpt_user_id": "same-person"},
		})
	}
	for _, tc := range []struct {
		name, body, account string
		valid               bool
	}{
		{"ID token only", fmt.Sprintf(`{"tokens":{"access_token":"synthetic-opaque","id_token":%q}}`, claim("workspace-a")), "workspace-a", true},
		{"access token only", fmt.Sprintf(`{"accessToken":%q}`, claim("workspace-a")), "workspace-a", true},
		{"matching explicit scope", fmt.Sprintf(`{"tokens":{"access_token":%q,"idToken":%q,"accountId":"workspace-a"}}`, claim("workspace-a"), claim("workspace-a")), "workspace-a", true},
		{"ID claim disagrees with scope", fmt.Sprintf(`{"tokens":{"access_token":"synthetic-opaque","id_token":%q,"account_id":"workspace-b"}}`, claim("workspace-a")), "", false},
		{"access claim disagrees with ID", fmt.Sprintf(`{"tokens":{"access_token":%q,"id_token":%q}}`, claim("workspace-a"), claim("workspace-b")), "", false},
		{"nested authority ignores root claim", fmt.Sprintf(`{"id_token":%q,"tokens":{"access_token":"synthetic-opaque","id_token":%q}}`, claim("workspace-b"), claim("workspace-a")), "workspace-a", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token, account, err := ParseCodexCredentials([]byte(tc.body))
			if tc.valid {
				if err != nil || token == "" || account != tc.account {
					t.Fatalf("native workspace selection was lost: account=%q error=%v", account, err)
				}
			} else if err == nil || token != "" || account != "" {
				t.Fatal("conflicting native identity supplied a quota credential")
			}
		})
	}
}

// One opaque token can select several workspaces. Loading, concurrent requests,
// and ranking must carry the account paired with each saved profile throughout.
func TestCodexLoadedBatchPreservesConcurrentWorkspaceScope(t *testing.T) {
	const sharedToken = "SYNTHETIC-SHARED-OPAQUE"
	vaultDir := t.TempDir()
	idToken := codexTestJWT(t, map[string]any{
		"https://api.openai.com/auth": map[string]any{"chatgpt_account_id": "workspace-c"},
	})
	fixtures := map[string]string{
		"alpha":    fmt.Sprintf(`{"tokens":{"access_token":%q,"account_id":"workspace-a"}}`, sharedToken),
		"beta":     fmt.Sprintf(`{"accessToken":%q,"accountId":"workspace-b"}`, sharedToken),
		"gamma":    fmt.Sprintf(`{"tokens":{"token":%q,"idToken":%q}}`, sharedToken, idToken),
		"conflict": fmt.Sprintf(`{"access_token":%q,"account_id":"workspace-a","accountId":"workspace-b"}`, sharedToken),
		"key":      fmt.Sprintf(`{"auth_mode":"apikey","OPENAI_API_KEY":"SYNTHETIC-KEY","tokens":{"access_token":%q,"account_id":"workspace-a"}}`, sharedToken),
	}
	for name, body := range fixtures {
		writeNativeLiveFixture(t, filepath.Join(vaultDir, "codex", name, "auth.json"), []byte(body))
	}
	credentials, err := LoadProfileCredentials(vaultDir, "codex")
	if err != nil || len(credentials) != 3 {
		t.Fatalf("selected quota credentials: count=%d error=%v", len(credentials), err)
	}
	wantAccount := map[string]string{"alpha": "workspace-a", "beta": "workspace-b", "gamma": "workspace-c"}
	wantPercent := map[string]int{"workspace-a": 85, "workspace-b": 10, "workspace-c": 40}
	for name, account := range wantAccount {
		if credentials[name] != (ProfileCredential{AccessToken: sharedToken, AccountID: account}) {
			t.Fatalf("loader dropped or mixed the workspace for %s", name)
		}
	}
	encoded, err := json.Marshal(credentials)
	if err != nil || strings.Contains(string(encoded), sharedToken) || strings.Contains(string(encoded), "workspace-") {
		t.Fatal("credential serialization exposed an access token or workspace")
	}
	var mu sync.Mutex
	seen := make(map[string]int)
	arrived := make(chan struct{}, len(credentials))
	release := make(chan struct{})
	var releaseOnce sync.Once
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		account := r.Header.Get("ChatGPT-Account-Id")
		mu.Lock()
		seen[account]++
		mu.Unlock()
		select {
		case arrived <- struct{}{}:
		default:
		}
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		percent, ok := wantPercent[account]
		if !ok || r.Header.Get("Authorization") != "Bearer "+sharedToken {
			http.Error(w, "unexpected selected account", http.StatusUnauthorized)
			return
		}
		_, _ = fmt.Fprintf(w, `{"plan_type":"pro","rate_limit":{"primary_window":{"used_percent":%d,"reset_at":1900000000,"limit_window_seconds":18000}}}`, percent)
	}))
	defer server.Close()
	defer releaseOnce.Do(func() { close(release) })
	fetcher := NewMultiProfileFetcher()
	fetcher.codexFetcher.baseURL = server.URL
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	completed := make(chan []ProfileUsage, 1)
	go func() { completed <- fetcher.FetchAllProfiles(ctx, "codex", credentials) }()
	for range credentials {
		select {
		case <-arrived:
		case <-ctx.Done():
			t.Fatal("workspace quota requests did not run concurrently")
		}
	}
	releaseOnce.Do(func() { close(release) })
	rows := <-completed
	if len(rows) != len(credentials) {
		t.Fatalf("batch returned %d rows, want %d", len(rows), len(credentials))
	}
	for _, row := range rows {
		account := wantAccount[row.ProfileName]
		if row.AccessToken != sharedToken || row.Usage == nil || row.Usage.Error != "" || row.Usage.AccountID != account || row.Usage.PrimaryWindow == nil || row.Usage.PrimaryWindow.UsedPercent != wantPercent[account] {
			t.Fatalf("%s quota came from the wrong workspace: %+v", row.ProfileName, row.Usage)
		}
	}
	mu.Lock()
	for _, account := range wantAccount {
		if seen[account] != 1 {
			t.Errorf("workspace %q received %d concurrent requests, want one", account, seen[account])
		}
	}
	mu.Unlock()
	if best := fetcher.GetBestProfile(ctx, "codex", credentials); best == nil || best.ProfileName != "beta" {
		t.Fatal("ranking lost the quota belonging to the selected workspace")
	}
	if available := fetcher.GetProfilesAboveThreshold(ctx, "codex", credentials, 0.5); len(available) != 2 {
		t.Fatal("threshold filtering lost the account paired with a credential")
	}
}

func TestCodexFetcher_NoAccountHeaderWithoutAnID(t *testing.T) {
	cases := map[string]string{
		"opaque token": "not-a-jwt",
		// user_id identifies the person, not the workspace; it must never be
		// sent as the account id.
		"user id only": codexTestJWT(t, map[string]any{
			"https://api.openai.com/auth": map[string]any{"user_id": "user-abc", "chatgpt_user_id": "user-abc"},
		}),
		"control characters": codexTestJWT(t, map[string]any{
			"https://api.openai.com/auth": map[string]any{"chatgpt_account_id": "acct\r\nX-Evil: 1"},
		}),
	}
	for name, token := range cases {
		t.Run(name, func(t *testing.T) {
			var seen []string
			server := scopedUsageServer(t, "irrelevant", &seen)
			defer server.Close()

			f := NewCodexFetcher()
			f.baseURL = server.URL
			info, err := f.Fetch(context.Background(), token)
			if err != nil {
				t.Fatalf("Fetch: %v", err)
			}
			if len(seen) != 1 || seen[0] != "" {
				t.Fatalf("ChatGPT-Account-Id sent = %q, want none", seen)
			}
			if info.AccountID != "" {
				t.Errorf("AccountID = %q, want empty", info.AccountID)
			}
		})
	}
}
