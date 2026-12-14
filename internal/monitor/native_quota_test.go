package monitor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/usage"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/vaulttransfer"
)

func TestNativeMonitorUsesCanonicalCredential(t *testing.T) {
	v := authfile.NewVault(t.TempDir())
	dir := v.ProfilePath("cursor", "seat")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"auth.json", "xdg-auth.json"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(`{"accessToken":"SYNTHETIC"}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := usage.CaptureSavedQuotaCredential(v, "cursor", "seat")
	if err != nil || got == nil {
		t.Fatalf("capture monitor credential: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "auth.json"), []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if got.Check() == nil {
		t.Fatal("monitor retained quota eligibility for a replaced credential")
	}
	if _, err := usage.CaptureSavedQuotaCredential(v, "cursor", "seat"); err == nil {
		t.Fatal("monitor silently used a stale alternate credential")
	}
}

func TestNativeMonitorNeverDisplaysUnknownAsZero(t *testing.T) {
	for _, provider := range []string{"cursor", "grok", "agy"} {
		for _, row := range []*usage.UsageInfo{
			{Provider: provider, Error: "credential unavailable"},
			{Provider: provider, QuotaStatus: usage.QuotaDegraded, PrimaryWindow: &usage.UsageWindow{}},
			{Provider: provider, QuotaStatus: usage.QuotaOK, LimitStage: "HARD_BLOCK", PrimaryWindow: &usage.UsageWindow{}},
		} {
			if usagePercent(row) >= 0 || usageUnavailable(row) == "" {
				t.Errorf("unknown native row displayed as a measurement: %+v", row)
			}
		}
		known := &usage.UsageInfo{Provider: provider, QuotaStatus: usage.QuotaOK, PrimaryWindow: &usage.UsageWindow{}}
		if usagePercent(known) != 0 || usageUnavailable(known) != "" {
			t.Errorf("measured native zero lost: %+v", known)
		}
	}
}

func TestMonitorMeasuresAntigravityWithPrivateCapturedAccess(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("native Antigravity quota requires Linux file-backed credential isolation")
	}
	root := t.TempDir()
	vault := authfile.NewVault(filepath.Join(root, "vault"))
	const auth = `{"token":{"access_token":"synthetic-selected-access","refresh_token":"synthetic-private-renewal","expiry":"2099-01-01T00:00:00Z"}}`
	writeProfileFile(t, vault, "agy", "work", "antigravity-oauth-token", auth)
	native := filepath.Join(root, "native")
	if err := os.MkdirAll(native, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GEMINI_HOME", native)
	t.Setenv("GEMINI_API_KEY", "synthetic-ambient-key")
	t.Setenv("CAAM_MONITOR_CALLS", filepath.Join(root, "calls"))
	t.Setenv("CAAM_MONITOR_CAPTURE", filepath.Join(root, "captured-auth"))
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0700); err != nil {
		t.Fatal(err)
	}
	const script = `#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$CAAM_MONITOR_CALLS"
if [ "$1" = --version ]; then
  [ ! -e "$GEMINI_HOME/antigravity-cli/antigravity-oauth-token" ] || exit 81
  printf '%s\n' '1.5.22'
  exit 0
fi
[ "$*" = 'usage --output-format json' ] || exit 82
[ -z "${GEMINI_API_KEY-}" ] || exit 83
cat "$GEMINI_HOME/antigravity-cli/antigravity-oauth-token" > "$CAAM_MONITOR_CAPTURE"
printf '%s\n' '{"status":"SUCCESS","num_turns":0,"usage":{"total_tokens":0},"command":{"data":{"groups":[{"name":"Gemini Models","buckets":[{"id":"gemini-5h","window":"5h","remaining_fraction":0.25,"reset_time":"2099-01-01T00:00:00Z"},{"id":"gemini-weekly","window":"weekly","remaining_fraction":0.1,"reset_time":"2099-01-08T00:00:00Z"}]}]}}}'
`
	if err := os.WriteFile(filepath.Join(binDir, "agy"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	// Use the default inventory, not an explicit provider override, to prove
	// Antigravity participates in ordinary monitoring.
	mon := NewMonitor(WithVault(vault), WithHealthStore(nil))
	if err := mon.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	row := mon.GetProfile("agy", "work")
	if row == nil || row.Usage == nil || !row.Usage.NumericQuotaKnown() || usagePercent(row.Usage) != 90 || row.Alert == nil || row.Alert.Type != AlertCritical {
		t.Fatalf("Antigravity scoped quota was omitted or misreported: %+v", row)
	}
	state := mon.GetState()
	if NewBriefRenderer().Render(state) != "saved agy:90%^" || !strings.Contains(NewTableRenderer().Render(state), "90%") || !strings.Contains(NewJSONRenderer(false).Render(state), `"usage_percent":90`) {
		t.Fatal("Antigravity quota did not reach every monitor output")
	}
	captured, err := os.ReadFile(os.Getenv("CAAM_MONITOR_CAPTURE"))
	if err != nil || !strings.Contains(string(captured), "synthetic-selected-access") || strings.Contains(string(captured), "renewal") || strings.Contains(string(captured), "ambient") {
		t.Fatal("native quota did not receive only the selected access credential")
	}
	calls, err := os.ReadFile(os.Getenv("CAAM_MONITOR_CALLS"))
	if err != nil || string(calls) != "--version\nusage --output-format json\n" {
		t.Fatalf("unexpected native quota protocol: %q, %v", calls, err)
	}
	saved, err := os.ReadFile(vault.BackupPath("agy", "work", "antigravity-oauth-token"))
	if err != nil || string(saved) != auth {
		t.Fatal("monitor changed the saved Antigravity grant")
	}
	for _, output := range []string{NewBriefRenderer().Render(state), NewTableRenderer().Render(state), NewJSONRenderer(false).Render(state), NewAlertRenderer(80).Render(state)} {
		if strings.Contains(output, "synthetic-") {
			t.Fatal("monitor output exposed credential material")
		}
	}
}

func TestMonitorLiveAntigravityFollowsRenewalWithoutSavedFallback(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("native Antigravity quota requires Linux or macOS file-backed credentials")
	}
	vault, files, root := monitorLiveFixture(t, "agy")
	binDir := t.TempDir()
	calls, captured := filepath.Join(t.TempDir(), "calls"), filepath.Join(t.TempDir(), "captured")
	t.Setenv("CAAM_MONITOR_CALLS", calls)
	t.Setenv("CAAM_MONITOR_CAPTURE", captured)
	const script = `#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$CAAM_MONITOR_CALLS"
if [ "$1" = --version ]; then
  [ ! -e "$GEMINI_HOME/antigravity-cli/antigravity-oauth-token" ] || exit 81
  printf '%s\n' '1.5.22'
  exit 0
fi
[ "$*" = 'usage --output-format json' ] || exit 82
cat "$GEMINI_HOME/antigravity-cli/antigravity-oauth-token" > "$CAAM_MONITOR_CAPTURE"
printf '%s\n' '{"status":"SUCCESS","num_turns":0,"usage":{"total_tokens":0},"command":{"data":{"groups":[{"name":"Gemini Models","buckets":[{"id":"gemini-5h","window":"5h","remaining_fraction":0.25,"reset_time":"2099-01-01T00:00:00Z"},{"id":"gemini-weekly","window":"weekly","remaining_fraction":0.1,"reset_time":"2099-01-08T00:00:00Z"}]}]}}}'
`
	if err := os.WriteFile(filepath.Join(binDir, "agy"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	mon := NewMonitor(WithVault(vault), WithProviders([]string{"agy"}), WithProfile("work"), WithCredentialSource(CredentialSourceLive), WithHealthStore(nil),
		WithFetcher(monitorFetchFunc(func(context.Context, string, string, *usage.SavedQuotaCredential) (*usage.UsageInfo, error) {
			t.Error("live monitoring fell back to saved access")
			return nil, errors.New("unexpected saved fetch")
		})))
	for index, access := range []string{"synthetic-native", "synthetic-renewed-again", "synthetic-other-account"} {
		if index > 0 {
			renewal := "synthetic-renewal"
			if index == 2 {
				renewal = "synthetic-different-renewal"
			}
			body := `{"token":{"access_token":"` + access + `","refresh_token":"` + renewal + `","expiry":"2099-01-01T00:00:00Z"}}`
			if err := os.WriteFile(files.Files[0].Path, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
		}
		before, err := vaulttransfer.Capture(root)
		if err != nil {
			t.Fatal(err)
		}
		if err := mon.Refresh(t.Context()); err != nil {
			t.Fatal(err)
		}
		row := mon.GetProfile("agy", "work")
		if row == nil || row.CredentialSource != CredentialSourceLive || row.Usage == nil || before.Check() != nil {
			t.Fatal("live refresh lost the selected account or mutated credential state")
		}
		if index == 2 {
			if row.Usage.NumericQuotaKnown() || row.Usage.Error == "" || row.Alert != nil {
				t.Fatal("native account switch retained quota or an alert from its predecessor")
			}
		} else {
			if !row.Usage.NumericQuotaKnown() || usagePercent(row.Usage) != 90 || row.Alert == nil || NewBriefRenderer().Render(mon.GetState()) != "live agy:90%^" {
				t.Fatal("renewed native quota lost its model windows, alert, or source")
			}
			staged, err := os.ReadFile(captured)
			if err != nil || !strings.Contains(string(staged), access) || strings.Contains(string(staged), "renewal") {
				t.Fatal("monitor probed stale access or staged a renewal token")
			}
		}
		invocations, err := os.ReadFile(calls)
		want := 2
		if index > 0 {
			want = 4
		}
		if err != nil || strings.Count(string(invocations), "\n") != want {
			t.Fatal("monitor launched unexpected native work or probed an unrelated account")
		}
		encoded := NewJSONRenderer(false).Render(mon.GetState())
		if strings.Contains(encoded, "synthetic-") || strings.Contains(encoded, root) || !strings.Contains(encoded, `"credential_source":"live"`) {
			t.Fatal("monitor output lost provenance or exposed private authentication")
		}
	}
}
