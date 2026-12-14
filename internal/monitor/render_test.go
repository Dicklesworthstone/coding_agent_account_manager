package monitor

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authpool"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/usage"
)

func TestTableRendererOutput(t *testing.T) {
	state := buildTestState(42)

	renderer := NewTableRenderer()
	renderer.Width = 60
	renderer.ShowEmoji = true

	out := renderer.Render(state)
	if !strings.Contains(out, "LIVE USAGE MONITOR") {
		t.Fatalf("table output missing header: %q", out)
	}
	if !strings.Contains(out, "CLAUDE") {
		t.Fatalf("table output missing provider: %q", out)
	}
	if !strings.Contains(out, "alice") {
		t.Fatalf("table output missing profile name: %q", out)
	}
}

func TestBriefRendererLength(t *testing.T) {
	state := &MonitorState{
		UpdatedAt: time.Now(),
		Profiles: map[string]*ProfileState{
			"claude/alice": buildProfile("claude", "alice", 42),
			"codex/bob":    buildProfile("codex", "bob", 67),
			"gemini/carl":  buildProfile("gemini", "carl", 12),
		},
	}

	renderer := NewBriefRenderer()
	out := renderer.Render(state)
	if len(out) > 80 {
		t.Fatalf("brief output too long: %d", len(out))
	}
	if !strings.Contains(out, "claude:") {
		t.Fatalf("brief output missing provider: %q", out)
	}
}

func TestBriefRendererPreservesEveryProviderWithSource(t *testing.T) {
	state := &MonitorState{Profiles: make(map[string]*ProfileState)}
	providers := []string{"claude", "codex", "gemini", "grok", "opencode", "cursor", "agy"}
	for _, provider := range providers {
		row := buildProfile(provider, "work", 100)
		row.Usage.QuotaStatus = usage.QuotaOK
		state.Profiles[provider+"/work"] = row
	}
	output := NewBriefRenderer().Render(state)
	if len(output) > 80 || !strings.HasPrefix(output, "saved ") {
		t.Fatalf("brief output lost its compact source annotation: %q", output)
	}
	for _, provider := range providers {
		if !strings.Contains(output, provider+":100%") {
			t.Fatalf("brief output dropped %s: %q", provider, output)
		}
	}
}

func TestJSONRendererValid(t *testing.T) {
	state := buildTestState(55)
	renderer := NewJSONRenderer(false)

	out := renderer.Render(state)
	if !json.Valid([]byte(out)) {
		t.Fatalf("json output invalid: %s", out)
	}

	var payload struct {
		Profiles []map[string]interface{} `json:"profiles"`
	}
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("json unmarshal failed: %v", err)
	}
	if len(payload.Profiles) != 1 {
		t.Fatalf("profiles length = %d, want 1", len(payload.Profiles))
	}
	if payload.Profiles[0]["credential_source"] != CredentialSourceSaved {
		t.Fatal("default JSON omitted saved credential provenance")
	}
}

func TestMonitorRenderShowsCredentialSource(t *testing.T) {
	state := buildTestState(95)
	alerts := NewAlertRenderer(80)
	for _, source := range []string{CredentialSourceSaved, CredentialSourceLive} {
		state.Profiles["claude/alice"].CredentialSource = source
		if output := NewTableRenderer().Render(state); !strings.Contains(output, "CLAUDE ("+source+" credentials)") {
			t.Fatalf("table hid the credential source: %q", output)
		}
		if output := NewBriefRenderer().Render(state); !strings.HasPrefix(output, source+" ") {
			t.Fatalf("brief output hid the credential source: %q", output)
		}
		if output := alerts.Render(state); !strings.Contains(output, "("+source+" credentials)") {
			t.Fatalf("alert hid or deduplicated a different credential source: %q", output)
		}
		if output := NewJSONRenderer(false).Render(state); !strings.Contains(output, `"credential_source":"`+source+`"`) {
			t.Fatalf("JSON hid the credential source: %q", output)
		}
	}
}

func TestMonitorJSONOmitsAccountIdentityWithoutMutatingState(t *testing.T) {
	for _, source := range []string{CredentialSourceSaved, CredentialSourceLive} {
		t.Run(source, func(t *testing.T) {
			state := buildTestState(25)
			row := state.Profiles["claude/alice"]
			row.CredentialSource = source
			row.Usage.AccountID = "private-provider-account"
			original := row.Usage
			for _, pretty := range []bool{false, true} {
				output := NewJSONRenderer(pretty).Render(state)
				var payload struct {
					Profiles []struct {
						ProfileName      string          `json:"profile_name"`
						CredentialSource string          `json:"credential_source"`
						UsagePercent     float64         `json:"usage_percent"`
						Usage            usage.UsageInfo `json:"usage"`
					} `json:"profiles"`
				}
				if err := json.Unmarshal([]byte(output), &payload); err != nil {
					t.Fatal(err)
				}
				if len(payload.Profiles) != 1 || payload.Profiles[0].ProfileName != "alice" || payload.Profiles[0].CredentialSource != source || payload.Profiles[0].UsagePercent != 25 || !payload.Profiles[0].Usage.NumericQuotaKnown() {
					t.Fatalf("JSON lost the measured account or source: %s", output)
				}
				if strings.Contains(output, "account_id") || strings.Contains(output, "private-provider-account") {
					t.Fatal("monitor JSON exposed the provider account identity")
				}
				if row.Usage != original || row.Usage.AccountID != "private-provider-account" {
					t.Fatal("JSON rendering changed the bound in-memory observation")
				}
			}
		})
	}
}

func TestAlertRendererDedupes(t *testing.T) {
	state := buildTestState(86)
	renderer := NewAlertRenderer(80)

	first := renderer.Render(state)
	if strings.TrimSpace(first) == "" {
		t.Fatal("expected initial alert output")
	}

	second := renderer.Render(state)
	if strings.TrimSpace(second) != "" {
		t.Fatalf("expected deduped alert output, got %q", second)
	}

	state.Profiles["claude/alice"].Usage.PrimaryWindow.UsedPercent = 96
	third := renderer.Render(state)
	if strings.TrimSpace(third) == "" {
		t.Fatal("expected alert output after escalation")
	}
}

func buildTestState(percent int) *MonitorState {
	return &MonitorState{
		UpdatedAt: time.Now(),
		Profiles: map[string]*ProfileState{
			"claude/alice": buildProfile("claude", "alice", percent),
		},
	}
}

func buildProfile(provider, name string, percent int) *ProfileState {
	return &ProfileState{
		Provider:    provider,
		ProfileName: name,
		Usage: &usage.UsageInfo{
			Provider:    provider,
			ProfileName: name,
			PrimaryWindow: &usage.UsageWindow{
				UsedPercent: percent,
			},
		},
		Health:     health.StatusHealthy,
		PoolStatus: authpool.PoolStatusReady,
	}
}

// TestUsageUnavailable verifies issue #37: a profile with an errored/empty usage
// fetch reports a human reason instead of looking like genuine 0% usage.
func TestUsageUnavailable(t *testing.T) {
	if r := usageUnavailable(nil); r != "no usage data" {
		t.Errorf("nil info: got %q, want %q", r, "no usage data")
	}

	cases := []struct {
		errMsg string
		want   string
	}{
		{"token expired or invalid", "no usage: auth expired (re-login)"},
		{"401 Unauthorized", "no usage: auth expired (re-login)"},
		{"missing access token", "no usage: not logged in"},
		{"usage not yet supported for opencode", "no usage: usage not supported"},
	}
	for _, tc := range cases {
		got := usageUnavailable(&usage.UsageInfo{Error: tc.errMsg})
		if got != tc.want {
			t.Errorf("usageUnavailable(Error=%q) = %q, want %q", tc.errMsg, got, tc.want)
		}
	}

	// Real data present -> no reason (show the number instead).
	withWindow := &usage.UsageInfo{PrimaryWindow: &usage.UsageWindow{UsedPercent: 17}}
	if r := usageUnavailable(withWindow); r != "" {
		t.Errorf("with window: got %q, want empty", r)
	}
	// A balance alone never established a measured percentage. The previous
	// expectation accepted it as numeric data and fabricated a zero-usage bar.
	withCredits := &usage.UsageInfo{Credits: &usage.CreditInfo{HasCredits: true}}
	if r := usageUnavailable(withCredits); r != "no usage: numeric quota unavailable" {
		t.Errorf("with credits: got %q, want numeric quota unavailable", r)
	}
}

func TestMonitorRenderRejectsPartialAndProjectedMeasurements(t *testing.T) {
	for _, tc := range []struct {
		name string
		info *usage.UsageInfo
	}{
		{name: "nil"},
		{name: "empty", info: &usage.UsageInfo{}},
		{name: "error with window", info: &usage.UsageInfo{Error: "partial response", PrimaryWindow: &usage.UsageWindow{UsedPercent: 100}}},
		{name: "rolled cache", info: &usage.UsageInfo{PrimaryWindow: &usage.UsageWindow{Rolled: true}}},
		{name: "unmeasured model", info: &usage.UsageInfo{SecondaryWindow: &usage.UsageWindow{}, ModelWindows: map[string]*usage.UsageWindow{"Fable": {Unmeasured: true}}}},
		{name: "invalid percentage", info: &usage.UsageInfo{PrimaryWindow: &usage.UsageWindow{UsedPercent: 101}}},
		{name: "invalid fraction", info: &usage.UsageInfo{PrimaryWindow: &usage.UsageWindow{Utilization: -0.1}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := buildTestState(0)
			state.Profiles["claude/alice"].Usage = tc.info
			if got := NewBriefRenderer().Render(state); got != "saved claude:?" {
				t.Errorf("unknown measurement brief=%q", got)
			}
			if got := NewTableRenderer().Render(state); !strings.Contains(got, "no usage") || strings.Contains(got, "  0%") {
				t.Errorf("unknown measurement table:\n%s", got)
			}
			if got := NewJSONRenderer(false).Render(state); !json.Valid([]byte(got)) || strings.Contains(got, `"usage_percent"`) {
				t.Errorf("unknown measurement JSON=%q", got)
			}
			if got := NewAlertRenderer(80).Render(state); got != "" {
				t.Errorf("unknown measurement alert=%q", got)
			}
		})
	}
}

func TestMonitorRenderPreservesStricterMeasurement(t *testing.T) {
	state := buildTestState(100)
	state.Profiles["claude/alice"].Usage.PrimaryWindow.Utilization = 0.5
	state.Profiles["claude/unknown"] = &ProfileState{
		Provider: "claude", ProfileName: "unknown", Usage: &usage.UsageInfo{Provider: "claude", Error: "request failed"},
	}
	if got := NewBriefRenderer().Render(state); got != "saved claude:100%^" {
		t.Errorf("brief understated measured restriction: %q", got)
	}
	if got := NewTableRenderer().Render(state); !strings.Contains(got, "100%") || !strings.Contains(got, "no usage: request failed") {
		t.Errorf("table lost measured restriction or error reason:\n%s", got)
	}
	if got := NewAlertRenderer(80).Render(state); !strings.Contains(got, "claude/alice at 100%") || strings.Contains(got, "claude/unknown") {
		t.Errorf("alerts understated measured restriction: %q", got)
	}
}

func TestMonitorRenderCreditsWithoutNumericQuota(t *testing.T) {
	zero := 0.0
	for _, tc := range []struct {
		name    string
		credits *usage.CreditInfo
		want    string
	}{
		{name: "available", credits: &usage.CreditInfo{HasCredits: true}, want: "Credits: available"},
		{name: "unlimited", credits: &usage.CreditInfo{Unlimited: true}, want: "Credits: unlimited"},
		{name: "zero balance", credits: &usage.CreditInfo{Balance: &zero}, want: "Credit balance: 0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := buildTestState(0)
			state.Profiles["claude/alice"].Usage = &usage.UsageInfo{Credits: tc.credits}
			out := NewTableRenderer().Render(state)
			if !strings.Contains(out, tc.want) || !strings.Contains(out, "no usage:") || strings.Contains(out, "  0%") {
				t.Errorf("credit-only table:\n%s", out)
			}
		})
	}
}

// TestTableRendererShowsReasonNotZeroPercent verifies that the live table shows
// the unavailability reason rather than a misleading 0% bar for a logged-in
// account whose usage fetch failed (issue #37).
func TestTableRendererShowsReasonNotZeroPercent(t *testing.T) {
	state := &MonitorState{
		UpdatedAt: time.Now(),
		Profiles: map[string]*ProfileState{
			"claude/erroracct": {
				Provider:    "claude",
				ProfileName: "erroracct",
				Usage:       &usage.UsageInfo{Provider: "claude", Error: "401 Unauthorized"},
				Health:      health.StatusHealthy,
				PoolStatus:  authpool.PoolStatusReady,
			},
		},
	}

	r := NewTableRenderer()
	r.Width = 75
	r.ShowEmoji = false
	out := r.Render(state)

	if !strings.Contains(out, "no usage: auth expired (re-login)") {
		t.Fatalf("expected unavailability reason in output, got:\n%s", out)
	}
	if strings.Contains(out, "  0%") {
		t.Fatalf("errored account must not render a 0%% bar; got:\n%s", out)
	}
}
