package monitor

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/usage"
)

type monitorFetchFunc func(context.Context, string, string, *usage.SavedQuotaCredential) (*usage.UsageInfo, error)

func (f monitorFetchFunc) FetchProfile(ctx context.Context, provider, name string, source *usage.SavedQuotaCredential) (*usage.UsageInfo, error) {
	return f(ctx, provider, name, source)
}

func TestClaudeMonitorRefreshUsesOnlySelectedCredentials(t *testing.T) {
	v := authfile.NewVault(t.TempDir())
	for name, files := range map[string]map[string]string{
		"selected":      {"auth.json": `{"access_token":"synthetic-selected-A"}`, ".claude.json": `{"oauthToken":"synthetic-ignored-B"}`},
		"broken":        {".credentials.json": `{"claudeAiOauth":{"accessToken":""}}`, ".claude.json": `{"oauthToken":"synthetic-ignored-B"}`},
		"legacy":        {"settings.json": `{"permissions":{"allow":[]}}`, ".claude.json": `{"oauthToken":"synthetic-legacy"}`},
		"legacy-object": {".claude.json": `{"oauthToken":{"access_token":"synthetic-invalid-legacy"}}`},
	} {
		for filename, body := range files {
			writeProfileFile(t, v, "claude", name, filename, body)
		}
	}
	seen := make(map[string]int)
	var mu sync.Mutex
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	http.DefaultTransport = monitorQuotaTransport(func(req *http.Request) (*http.Response, error) {
		mu.Lock()
		seen[req.Header.Get("Authorization")]++
		mu.Unlock()
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"seven_day":{"utilization":25}}`)), Request: req}, nil
	})
	m := NewMonitor(WithVault(v), WithProviders([]string{"claude"}), WithHealthStore(nil))
	if err := m.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 2 || seen["Bearer synthetic-selected-A"] != 1 || seen["Bearer synthetic-legacy"] != 1 {
		t.Fatal("monitor fetched an ignored credential or dropped a supported selected login")
	}
	// Saved quota follows the native restore contract. A legacy oauthToken
	// object is unsupported even if a permissive usage parser can read it.
	for _, name := range []string{"broken", "legacy-object"} {
		broken := m.GetProfile("claude", name)
		if broken == nil || broken.Usage == nil || broken.Usage.Error == "" || broken.Usage.NumericQuotaKnown() {
			t.Fatalf("invalid selected credential %s did not remain an unavailable diagnostic row", name)
		}
		if strings.Contains(broken.Usage.Error, "synthetic-") {
			t.Fatal("monitor diagnostic exposed credential contents")
		}
	}
	for _, name := range []string{"selected", "legacy"} {
		row := m.GetProfile("claude", name)
		if row == nil || row.Usage == nil || !row.Usage.NumericQuotaKnown() {
			t.Fatalf("selected %s quota was lost", name)
		}
	}
}
