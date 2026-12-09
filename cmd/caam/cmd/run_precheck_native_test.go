package cmd

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/rotation"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/usage"
)

func TestGrokPrecheckSwitchesToResetZero(t *testing.T) {
	setupGrokResetProfiles(t)
	files := authfile.GrokAuthFiles()
	if err := vault.Restore(files, "spent"); err != nil {
		t.Fatal(err)
	}
	if active, err := vault.ActiveProfile(files); err != nil || active != "spent" {
		t.Fatalf("could not establish spent profile as active: %q, %v", active, err)
	}
	if switched, err := runPrecheck(context.Background(), os.Stderr, "grok", 0.8, true, rotation.NewSelector(rotation.AlgorithmSmart, nil, nil), config.DefaultSPMConfig(), ""); err != nil || !switched {
		t.Fatalf("precheck did not switch from spent quota to the reset-zero account: %v", err)
	}
	if active, err := vault.ActiveProfile(files); err != nil || active != "fresh" {
		t.Fatalf("precheck did not activate the measured reset account: %q, %v", active, err)
	}
}

// Issue #79: `caam run grok|cursor --precheck` uses the native quota readers.
// They are fail-closed, so the precheck must tell "near the limit", "fine"
// and "could not measure" apart instead of reading an unmeasured row as 0%.
func TestPrecheckNearLimitNative(t *testing.T) {
	window := func(pct int) *usage.UsageWindow {
		return &usage.UsageWindow{UsedPercent: pct, Utilization: float64(pct) / 100}
	}
	for _, provider := range []string{"grok", "cursor"} {
		cases := []struct {
			name              string
			u                 *usage.UsageInfo
			wantNear, wantMsr bool
		}{
			{"measured low", &usage.UsageInfo{Provider: provider, QuotaStatus: usage.QuotaOK, PrimaryWindow: window(20)}, false, true},
			{"measured zero", &usage.UsageInfo{Provider: provider, QuotaStatus: usage.QuotaOK, PrimaryWindow: window(0)}, false, true},
			{"measured high", &usage.UsageInfo{Provider: provider, QuotaStatus: usage.QuotaOK, PrimaryWindow: window(95)}, true, true},
			{"limit stage without percentage", &usage.UsageInfo{Provider: provider, QuotaStatus: usage.QuotaDegraded, LimitStage: "hard_limit"}, true, true},
			{"degraded", &usage.UsageInfo{Provider: provider, QuotaStatus: usage.QuotaDegraded, PrimaryWindow: &usage.UsageWindow{Unmeasured: true}}, false, false},
			{"unavailable", &usage.UsageInfo{Provider: provider, QuotaStatus: usage.QuotaUnavailable, Error: "grok is not installed"}, false, false},
		}
		for _, tc := range cases {
			near, measured := precheckNearLimit(provider, tc.u, 0.8, "")
			if near != tc.wantNear || measured != tc.wantMsr {
				t.Errorf("%s/%s: got near=%v measured=%v, want near=%v measured=%v",
					provider, tc.name, near, measured, tc.wantNear, tc.wantMsr)
			}
		}
	}
}

// Claude and Codex distinguish an unreadable quota from a measured low quota,
// while a valid weekly-only account remains usable without a session window.
func TestPrecheckNearLimitSubscriptionQuotas(t *testing.T) {
	for _, provider := range []string{"claude", "codex"} {
		low := &usage.UsageInfo{Provider: provider, PrimaryWindow: &usage.UsageWindow{UsedPercent: 10, Utilization: 0.1}}
		if near, measured := precheckNearLimit(provider, low, 0.8, ""); near || !measured {
			t.Errorf("%s low: near=%v measured=%v", provider, near, measured)
		}
		high := &usage.UsageInfo{Provider: provider, PrimaryWindow: &usage.UsageWindow{UsedPercent: 90, Utilization: 0.9}}
		if near, measured := precheckNearLimit(provider, high, 0.8, ""); !near || !measured {
			t.Errorf("%s high: near=%v measured=%v", provider, near, measured)
		}
		failed := &usage.UsageInfo{Provider: provider, Error: "unauthorized: token expired or invalid"}
		if near, measured := precheckNearLimit(provider, failed, 0.8, ""); near || measured {
			t.Errorf("%s failed read: near=%v measured=%v", provider, near, measured)
		}
		for _, missing := range []*usage.UsageInfo{nil, {Provider: provider}} {
			if near, measured := precheckNearLimit(provider, missing, 0.8, ""); near || measured {
				t.Errorf("%s missing quota: near=%v measured=%v", provider, near, measured)
			}
		}
		for _, percent := range []int{0, 79, 80, 100} {
			weeklyOnly := &usage.UsageInfo{Provider: provider, SecondaryWindow: &usage.UsageWindow{UsedPercent: percent, Utilization: float64(percent) / 100}}
			if near, measured := precheckNearLimit(provider, weeklyOnly, 0.8, ""); !measured || near != (percent >= 80) {
				t.Errorf("%s weekly %d%%: near=%v measured=%v", provider, percent, near, measured)
			}
		}
	}
}

func TestSubscriptionPrecheckSwitchesOnlyToMeasuredBelowThreshold(t *testing.T) {
	for _, provider := range []string{"claude", "codex"} {
		for _, hasReady := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/ready=%t", provider, hasReady), func(t *testing.T) {
				responses := map[string]string{
					"current":  subscriptionQuotaResponse(provider, 90),
					"a-near":   subscriptionQuotaResponse(provider, 85),
					"b-spent":  subscriptionQuotaResponse(provider, 100),
					"c-failed": "",
				}
				if hasReady {
					responses["z-ready"] = subscriptionQuotaResponse(provider, 20)
					if provider == "claude" {
						// Synthetic compatibility case; no verified Ultra payload
						// establishes how an inapplicable session is represented.
						responses["z-ready"] = `{"five_hour":{"utilization":null},"seven_day":{"utilization":20}}`
					}
				}
				files, live := setupSubscriptionQuotaProfiles(t, provider, responses)
				if err := vault.Restore(files, "current"); err != nil {
					t.Fatal(err)
				}
				before, err := os.ReadFile(live)
				if err != nil {
					t.Fatal(err)
				}
				switched, err := runPrecheck(context.Background(), os.Stderr, provider, 0.8, true, rotation.NewSelector(rotation.AlgorithmRoundRobin, nil, nil), config.DefaultSPMConfig(), "")
				if err != nil || switched != hasReady {
					t.Fatalf("precheck switched=%v, want %v: %v", switched, hasReady, err)
				}
				want := "current"
				if hasReady {
					want = "z-ready"
				} else {
					requireSwitchCredential(t, live, string(before))
				}
				if active, err := vault.ActiveProfile(files); err != nil || active != want {
					t.Fatalf("precheck activated %q, want %q: %v", active, want, err)
				}
			})
		}
	}
}

func TestProactivePrecheckSkipsMalformedSibling(t *testing.T) {
	files, live := setupSubscriptionQuotaProfiles(t, "codex", map[string]string{
		"current": subscriptionQuotaResponse("codex", 95),
		"broken":  subscriptionQuotaResponse("codex", 0),
		"ready":   subscriptionQuotaResponse("codex", 20),
	})
	writeNativeTestCredential(t, vault.BackupPath("codex", "broken", "auth.json"), "{")
	if err := vault.Restore(files, "current"); err != nil {
		t.Fatal(err)
	}
	if switched, err := runPrecheck(context.Background(), os.Stderr, "codex", 0.8, true, rotation.NewSelector(rotation.AlgorithmRoundRobin, nil, nil), config.DefaultSPMConfig(), ""); err != nil || !switched {
		t.Fatalf("malformed sibling prevented a measured healthy backup from being selected: %v", err)
	}
	if active, err := vault.ActiveProfile(files); err != nil || active != "ready" {
		t.Fatalf("precheck did not choose healthy account: %q, %v", active, err)
	}
	requireSwitchCredential(t, live, `{"access_token":"ready"}`)
	requireSwitchCredential(t, vault.BackupPath("codex", "broken", "auth.json"), "{")
}

func TestRunQuotaRefresherClearsCanceledAndChangedCredentialEvidence(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	setupSubscriptionQuotaProfiles(t, "codex", map[string]string{"backup": subscriptionQuotaResponse("codex", 20)})
	selector := rotation.NewSelector(rotation.AlgorithmSmart, nil, nil)
	selector.SetVaultPath(vault.BasePath())
	refresh := newRunQuotaRefresher(vault.BasePath(), "codex", "", selector)
	if err := refresh(context.Background(), []string{"backup"}); err != nil {
		t.Fatal(err)
	}
	if err := selector.CheckExplicit("codex", "backup"); err != nil {
		t.Fatalf("initial measured account was not eligible: %v", err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := refresh(canceled, []string{"backup"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled refresh did not return cancellation: %v", err)
	}
	if err := selector.CheckExplicit("codex", "backup"); err == nil || !strings.Contains(err.Error(), "quota") {
		t.Fatalf("canceled refresh retained old eligibility: %v", err)
	}
	path := vault.BackupPath("codex", "backup", "auth.json")
	transport := http.DefaultTransport
	http.DefaultTransport = quotaTestTransport(func(req *http.Request) (*http.Response, error) {
		response, err := transport.RoundTrip(req)
		if err == nil {
			if writeErr := os.WriteFile(path, []byte(`{"access_token":"synthetic-replacement"}`), 0600); writeErr != nil {
				if response != nil && response.Body != nil {
					response.Body.Close()
				}
				return nil, writeErr
			}
		}
		return response, err
	})
	if err := refresh(context.Background(), []string{"backup"}); err != nil {
		t.Fatalf("one changed candidate should yield unavailable evidence: %v", err)
	}
	requireSwitchCredential(t, path, `{"access_token":"synthetic-replacement"}`)
	// The selector deliberately sanitizes detailed quota errors. Assert the
	// eligibility verdict, while the shared-helper tests check its diagnosis.
	if err := selector.CheckExplicit("codex", "backup"); err == nil || !strings.Contains(err.Error(), "measured available quota") {
		t.Fatalf("changed credential retained old quota eligibility: %v", err)
	}
}

func TestRunQuotaRefresherBindsCompletedMeasurementThroughActivation(t *testing.T) {
	for _, change := range []string{"token", "workspace"} {
		t.Run(change, func(t *testing.T) {
			files, live := setupSubscriptionQuotaProfiles(t, "codex", map[string]string{
				"current": subscriptionQuotaResponse("codex", 20),
				"backup":  subscriptionQuotaResponse("codex", 20),
			})
			if err := vault.Restore(files, "current"); err != nil {
				t.Fatal(err)
			}
			selector := rotation.NewSelector(rotation.AlgorithmRoundRobin, nil, nil)
			selector.SetVaultPath(vault.BasePath())
			refresh := newRunQuotaRefresher(vault.BasePath(), "codex", "", selector)
			if err := refresh(context.Background(), []string{"backup"}); err != nil {
				t.Fatal(err)
			}
			selected, err := selector.Select("codex", []string{"backup"}, "")
			if err != nil || selected == nil || selected.QuotaIdentity == nil {
				t.Fatalf("completed measurement lost its credential binding: %v", err)
			}
			replacement := `{"access_token":"synthetic-replacement"}`
			if change == "workspace" {
				replacement = `{"access_token":"backup","account_id":"synthetic-replacement-workspace"}`
			}
			path := vault.BackupPath("codex", "backup", "auth.json")
			writeNativeTestCredential(t, path, replacement)
			if next, err := selector.Select("codex", []string{"backup"}, ""); err == nil || next != nil {
				t.Fatalf("replacement inherited completed quota: selected=%+v error=%v", next, err)
			}
			// A subsequent refresh can clear the selector's mutable map. The
			// decision already returned to an activation must keep its guard.
			selector.SetUsageData(nil)
			switched, err := vault.Switch(files, "backup", authfile.SwitchOptions{
				BackupMode: "never", ExpectedIncoming: selected.QuotaIdentity,
			})
			if err == nil || !strings.Contains(err.Error(), "incoming credential changed") || switched != nil && switched.RestoreStarted {
				t.Fatalf("replacement was not refused before activation: %+v, %v", switched, err)
			}
			requireSwitchCredential(t, live, `{"access_token":"current"}`)
			requireSwitchCredential(t, path, replacement)
		})
	}
}

func TestClaudePrecheckRespectsModelQuotaDuringActivation(t *testing.T) {
	for _, model := range []string{"fable", "sonnet"} {
		t.Run(model, func(t *testing.T) {
			response := func(weekly, fable int) string {
				return fmt.Sprintf(`{"seven_day":{"utilization":%d},"limits":[{"kind":"weekly_scoped","percent":%d,"scope":{"model":{"display_name":"Fable"}}}]}`, weekly, fable)
			}
			files, _ := setupSubscriptionQuotaProfiles(t, "claude", map[string]string{
				"current": response(10, 100), "a-idle": response(0, 100), "z-ready": response(30, 20),
			})
			if err := vault.Restore(files, "current"); err != nil {
				t.Fatal(err)
			}
			switched, err := runPrecheck(context.Background(), os.Stderr, "claude", 0.8, true, rotation.NewSelector(rotation.AlgorithmRoundRobin, nil, nil), config.DefaultSPMConfig(), model)
			if err != nil {
				t.Fatal(err)
			}
			want := "current"
			if model == "fable" {
				want = "z-ready"
			}
			if switched != (model == "fable") {
				t.Fatalf("model %s switched=%v", model, switched)
			}
			if active, err := vault.ActiveProfile(files); err != nil || active != want {
				t.Fatalf("model %s activated %q, want %q: %v", model, active, want, err)
			}
		})
	}
}

func TestPrecheckPreservesNativeLoginChangedDuringQuotaProbe(t *testing.T) {
	for _, tc := range []struct {
		probe        string
		currentUsage int
	}{{"current", 10}, {"current", 95}, {"ready", 95}} {
		t.Run(fmt.Sprintf("%s/current-%d", tc.probe, tc.currentUsage), func(t *testing.T) {
			files, live := setupSubscriptionQuotaProfiles(t, "codex", map[string]string{
				"current": subscriptionQuotaResponse("codex", tc.currentUsage),
				"ready":   subscriptionQuotaResponse("codex", 10),
			})
			if err := vault.Restore(files, "current"); err != nil {
				t.Fatal(err)
			}
			const replacement = `{"access_token":"synthetic-native-login"}`
			transport := http.DefaultTransport
			http.DefaultTransport = quotaTestTransport(func(req *http.Request) (*http.Response, error) {
				if req.Header.Get("Authorization") == "Bearer "+tc.probe {
					if err := os.WriteFile(live, []byte(replacement), 0600); err != nil {
						return nil, err
					}
				}
				return transport.RoundTrip(req)
			})
			switched, err := runPrecheck(context.Background(), os.Stderr, "codex", 0.8, true, rotation.NewSelector(rotation.AlgorithmRoundRobin, nil, nil), config.DefaultSPMConfig(), "")
			if switched || err == nil || !strings.Contains(err.Error(), "authentication changed during quota precheck") {
				t.Fatalf("native login replacement did not stop the run: switched=%v err=%v", switched, err)
			}
			requireSwitchCredential(t, live, replacement)
			requireSwitchCredential(t, vault.BackupPath("codex", "current", "auth.json"), `{"access_token":"current"}`)
			requireSwitchCredential(t, vault.BackupPath("codex", "ready", "auth.json"), `{"access_token":"ready"}`)
		})
	}
}
