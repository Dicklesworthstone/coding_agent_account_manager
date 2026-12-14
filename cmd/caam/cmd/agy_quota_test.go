package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/rotation"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/usage"
)

func setupAgyQuotaProfiles(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("native quota probes require Linux or macOS file-backed credential isolation")
	}
	t.Setenv("CAAM_HOME", t.TempDir())
	oldVault, oldHealth := vault, healthStore
	vault, healthStore = authfile.NewVault(t.TempDir()), nil
	t.Cleanup(func() { vault, healthStore = oldVault, oldHealth })
	for _, name := range []string{"ready", "spent", "malformed"} {
		writeNativeTestCredential(t, filepath.Join(vault.ProfilePath("agy", name), "antigravity-oauth-token"),
			fmt.Sprintf(`{"token":{"access_token":%q,"refresh_token":"synthetic-renewal","expiry":"2099-01-01T00:00:00Z"},"id_token_email":%q}`, "synthetic-"+name, name+"@example.invalid"))
	}
	quota := func(remaining float64) string {
		return fmt.Sprintf(`{"status":"SUCCESS","num_turns":0,"usage":{"total_tokens":0},"command":{"data":{"groups":[
		{"name":"Gemini Models","buckets":[{"id":"gemini-5h","window":"5h","remaining_fraction":%g,"reset_time":"2099-01-01T03:00:00Z"},{"id":"gemini-weekly","window":"weekly","remaining_fraction":%g,"reset_time":"2099-01-06T00:00:00Z"}]},
		{"name":"Claude and GPT models","buckets":[{"id":"3p-5h","window":"5h","remaining_fraction":0,"reset_time":"2099-01-01T03:00:00Z"},{"id":"3p-weekly","window":"weekly","remaining_fraction":0,"reset_time":"2099-01-06T00:00:00Z"}]}]}}}`, remaining, remaining)
	}
	t.Setenv("CAAM_TEST_AGY_READY", quota(0.75))
	t.Setenv("CAAM_TEST_AGY_SPENT", quota(0))
	dir := t.TempDir()
	script := `#!/bin/sh
set -eu
if [ -n "${CAAM_TEST_AGY_PROBE_LOG:-}" ]; then
  printf '%s\n' "$1" >> "$CAAM_TEST_AGY_PROBE_LOG"
fi
change_source() {
  if [ "${CAAM_TEST_AGY_CHANGE_PHASE:-}" = "$1" ]; then
    printf '%s' "$CAAM_TEST_AGY_REPLACEMENT" > "$CAAM_TEST_AGY_CHANGE_PATH"
  fi
}
if [ "$1" = --version ]; then
  change_source version
  printf '1.5.22\n'
  exit 0
fi
[ "$*" = 'usage --output-format json' ] || exit 80
case "$(cat "$GEMINI_HOME/antigravity-cli/antigravity-oauth-token")" in
  *synthetic-ready*) change_source alternative; printf '%s' "$CAAM_TEST_AGY_READY" ;;
  *synthetic-spent*) change_source current; printf '%s' "$CAAM_TEST_AGY_SPENT" ;;
  *synthetic-malformed*) printf '{}' ;;
  *) exit 81 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "agy"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestLimitsAgyNativeQuotaAndModelSelection(t *testing.T) {
	setupAgyQuotaProfiles(t)
	cmd := quotaAdviceCommand("", "gemini", false)
	var output bytes.Buffer
	cmd.SetOut(&output)
	if err := runLimits(cmd, []string{"agy"}); err != nil {
		t.Fatal(err)
	}
	var rows []usage.ProfileUsage
	if err := json.Unmarshal(output.Bytes(), &rows); err != nil || len(rows) != 3 {
		t.Fatalf("native quota lost diagnostic rows: %s, %v", output.String(), err)
	}
	for _, row := range rows {
		if row.Usage == nil || row.Provider != "agy" {
			t.Fatalf("invalid native row: %+v", row)
		}
		if row.ProfileName == "malformed" {
			if row.Usage.NumericQuotaKnown() || row.Usage.Error == "" {
				t.Fatal("malformed native quota became available capacity")
			}
		} else if !row.Usage.NumericQuotaKnown() || len(row.Usage.ScopedWindows) != 4 {
			t.Fatalf("native quota windows were lost: %+v", row.Usage)
		}
	}
	if strings.Contains(output.String(), "synthetic-") {
		t.Fatal("quota JSON exposed credentials")
	}
	for _, tc := range []struct{ model, want string }{{"gemini", "ready"}, {"claude", ""}, {"", ""}, {"unknown-model", ""}} {
		output.Reset()
		cmd = quotaAdviceCommand("best", tc.model, false)
		cmd.SetOut(&output)
		if err := runLimits(cmd, []string{"agy"}); err != nil {
			t.Fatal(err)
		}
		var best *usage.ProfileUsage
		if err := json.Unmarshal(output.Bytes(), &best); err != nil {
			t.Fatal(err)
		}
		if tc.want == "" && best != nil || tc.want != "" && (best == nil || best.ProfileName != tc.want) {
			t.Fatalf("model %q selected %+v, want %q", tc.model, best, tc.want)
		}
	}
	output.Reset()
	if err := renderLimits(&output, "table", rows, "gemini"); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"Gemini models", "Claude and GPT models", "25.0% used", "100.0% used", "2099-01-06", "agy/malformed:"} {
		if !strings.Contains(output.String(), text) {
			t.Errorf("quota table omitted %q: %s", text, output.String())
		}
	}
}

func TestLimitsAgyLiveReadsRenewedNativeGrant(t *testing.T) {
	setupAgyQuotaProfiles(t)
	nativeHome := t.TempDir()
	t.Setenv("GEMINI_HOME", nativeHome)
	livePath := filepath.Join(nativeHome, "antigravity-cli", "antigravity-oauth-token")
	savedPath := filepath.Join(vault.ProfilePath("agy", "ready"), "antigravity-oauth-token")
	saved := `{"token":{"access_token":"synthetic-old-ready","refresh_token":"synthetic-renewal","expiry":"2000-01-01T00:00:00Z"},"id_token_email":"ready@example.invalid"}`
	live := `{"token":{"access_token":"synthetic-ready-renewed","refresh_token":"synthetic-renewal","expiry":"2099-01-01T00:00:00Z"},"id_token_email":"ready@example.invalid"}`
	writeNativeTestCredential(t, savedPath, saved)
	writeNativeTestCredential(t, livePath, live)
	cmd := quotaAdviceCommand("", "gemini", false)
	cmd.RunE = runLimits
	cmd.SetArgs([]string{"agy", "--profile", "ready", "--source", "live", "--format", "json"})
	var output bytes.Buffer
	cmd.SetOut(&output)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	var rows []usage.ProfileUsage
	if err := json.Unmarshal(output.Bytes(), &rows); err != nil || len(rows) != 1 {
		t.Fatalf("live CLI quota response = %s, %v", output.String(), err)
	}
	row := rows[0]
	if row.Provider != "agy" || row.ProfileName != "ready" || row.Usage == nil || !row.Usage.NumericQuotaKnown() || row.Usage.AvailabilityScoreForModel("gemini") != 75 {
		t.Fatalf("live CLI did not measure the renewed selected account: %+v", row)
	}
	if row.CredentialSource == nil || row.CredentialSource.Namespace != "live" || row.CredentialSource.Path != livePath || !row.CredentialSource.Explicit {
		t.Fatalf("live CLI omitted explicit credential source: %+v", row.CredentialSource)
	}
	if strings.Contains(output.String(), "synthetic-") || strings.Contains(output.String(), "agy-live:") {
		t.Fatal("live quota response disclosed credentials or the private source locator")
	}
	for path, want := range map[string]string{savedPath: saved, livePath: live} {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != want {
			t.Fatal("live quota command modified stored authentication")
		}
	}
}

func setupAgyRenewedCurrent(t *testing.T) (authfile.AuthFileSet, string, string) {
	t.Helper()
	setupAgyQuotaProfiles(t)
	t.Setenv("GEMINI_HOME", t.TempDir())
	livePath := filepath.Join(os.Getenv("GEMINI_HOME"), "antigravity-cli", "antigravity-oauth-token")
	savedPath := vault.BackupPath("agy", "spent", "antigravity-oauth-token")
	writeNativeTestCredential(t, savedPath, `{"token":{"access_token":"synthetic-spent-expired","refresh_token":"synthetic-renewal","expiry":"2000-01-01T00:00:00Z"},"id_token_email":"spent@example.invalid"}`)
	writeNativeTestCredential(t, livePath, `{"token":{"access_token":"synthetic-spent-renewed","refresh_token":"synthetic-renewal","expiry":"2099-01-01T00:00:00Z"},"id_token_email":"spent@example.invalid"}`)
	files := authfile.AntigravityAuthFiles()
	if active, err := vault.CurrentProfile(files); err != nil || active != "spent" {
		t.Fatalf("renewed native account lost its saved label: %q, %v", active, err)
	}
	return files, livePath, savedPath
}

func TestAgyCurrentQuotaBindsRenewedNativeCredential(t *testing.T) {
	files, livePath, savedPath := setupAgyRenewedCurrent(t)
	before := make(map[string][]byte)
	for _, path := range []string{livePath, savedPath} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		before[path] = data
	}
	original, err := authfile.CaptureLiveAuth(files)
	if err != nil {
		t.Fatal(err)
	}
	nativeIdentity, err := authfile.CaptureLiveIdentity(files)
	if err != nil {
		t.Fatal(err)
	}
	savedIdentity, err := vault.CaptureProfileIdentity(files, "spent")
	if err != nil {
		t.Fatal(err)
	}
	info, checkSaved := fetchAgyCurrentQuota(context.Background(), vault, files, "spent", original)
	if info == nil || !info.QuotaKnownForModel("gemini", time.Now()) || !info.IsNearLimitForModel(0.8, "gemini") {
		t.Fatalf("expired snapshot prevented measuring its renewed native grant: %+v", info)
	}
	if !info.CredentialIdentity.SameCredential(nativeIdentity) || info.CredentialIdentity.SameCredential(savedIdentity) {
		t.Fatal("current quota was attributed to the old saved grant instead of the measured native generation")
	}
	if err := original.CheckUnchanged(files); err != nil {
		t.Fatalf("quota inspection changed native authentication: %v", err)
	}
	if err := checkSaved(); err != nil {
		t.Fatalf("quota inspection changed the saved account: %v", err)
	}
	for path, want := range before {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("current quota read modified native or saved authentication")
		}
	}
	writeNativeTestCredential(t, savedPath, `{"token":{"access_token":"synthetic-independent","refresh_token":"synthetic-independent-renewal","expiry":"2099-01-01T00:00:00Z"},"id_token_email":"independent@example.invalid"}`)
	replacement, err := vault.CaptureProfileIdentity(files, "spent")
	if err != nil {
		t.Fatal(err)
	}
	if checkSaved() == nil || !info.CredentialIdentity.SameCredential(nativeIdentity) || info.CredentialIdentity.SameCredential(replacement) {
		t.Fatal("replacing the saved name rebound the measured native account or escaped its source guard")
	}
}

func TestAgyPrecheckUsesRenewedCurrentQuota(t *testing.T) {
	for _, exhausted := range []bool{false, true} {
		t.Run(fmt.Sprintf("exhausted=%t", exhausted), func(t *testing.T) {
			files, livePath, savedPath := setupAgyRenewedCurrent(t)
			if !exhausted {
				t.Setenv("CAAM_TEST_AGY_SPENT", os.Getenv("CAAM_TEST_AGY_READY"))
			}
			beforeLive, err := os.ReadFile(livePath)
			if err != nil {
				t.Fatal(err)
			}
			beforeSaved, err := os.ReadFile(savedPath)
			if err != nil {
				t.Fatal(err)
			}
			var stderr bytes.Buffer
			selector := rotation.NewSelector(rotation.AlgorithmRoundRobin, nil, nil)
			switched, err := runPrecheck(context.Background(), &stderr, "agy", 0.8, true, selector, config.DefaultSPMConfig(), "gemini")
			if err != nil || switched != exhausted || strings.Contains(stderr.String(), "could not measure") {
				t.Fatalf("renewed native quota did not drive precheck: switched=%v err=%v notice=%s", switched, err, stderr.String())
			}
			want := "spent"
			if exhausted {
				want = "ready"
			} else {
				requireSwitchCredential(t, livePath, string(beforeLive))
				requireSwitchCredential(t, savedPath, string(beforeSaved))
			}
			if active, err := vault.CurrentProfile(files); err != nil || active != want {
				t.Fatalf("precheck left account %q, want %q: %v", active, want, err)
			}
		})
	}
}

func TestAgyPrecheckDoesNotProbeUnrelatedLiveGrant(t *testing.T) {
	_, livePath, savedPath := setupAgyRenewedCurrent(t)
	// The native status label can match after renewal, but an equal email
	// cannot authorize a quota request for a different refresh-token family.
	saved := `{"token":{"access_token":"synthetic-spent-saved","refresh_token":"synthetic-renewal","expiry":"2099-01-01T00:00:00Z"},"id_token_email":"spent@example.invalid"}`
	live := `{"token":{"access_token":"synthetic-spent-unrelated","refresh_token":"synthetic-different-renewal","expiry":"2099-01-01T00:00:00Z"},"id_token_email":"spent@example.invalid"}`
	writeNativeTestCredential(t, savedPath, saved)
	writeNativeTestCredential(t, livePath, live)
	probeLog := filepath.Join(t.TempDir(), "native-probes")
	t.Setenv("CAAM_TEST_AGY_PROBE_LOG", probeLog)
	var stderr bytes.Buffer
	switched, err := runPrecheck(context.Background(), &stderr, "agy", 0.8, true, rotation.NewSelector(rotation.AlgorithmSmart, nil, nil), config.DefaultSPMConfig(), "gemini")
	if err != nil || switched || !strings.Contains(stderr.String(), "could not measure") {
		t.Fatalf("unrelated native grant was treated as measured quota: switched=%v err=%v notice=%s", switched, err, stderr.String())
	}
	if _, err := os.Stat(probeLog); !os.IsNotExist(err) {
		t.Fatal("a mismatched live grant reached the native quota process")
	}
	requireSwitchCredential(t, livePath, live)
	requireSwitchCredential(t, savedPath, saved)
	if strings.Contains(stderr.String(), "synthetic-") {
		t.Fatal("precheck diagnostics disclosed a credential")
	}
}

func TestAgyPrecheckStopsOnCapturedSourceChanges(t *testing.T) {
	for _, tc := range []struct{ source, phase string }{
		{"native", "version"},
		{"native", "current"},
		{"native", "alternative"},
		{"saved", "current"},
		{"saved", "alternative"},
	} {
		t.Run(tc.source+"/"+tc.phase, func(t *testing.T) {
			_, livePath, savedPath := setupAgyRenewedCurrent(t)
			changedPath, untouchedPath := livePath, savedPath
			if tc.source == "saved" {
				changedPath, untouchedPath = savedPath, livePath
			}
			untouched, err := os.ReadFile(untouchedPath)
			if err != nil {
				t.Fatal(err)
			}
			readyPath := vault.BackupPath("agy", "ready", "antigravity-oauth-token")
			ready, err := os.ReadFile(readyPath)
			if err != nil {
				t.Fatal(err)
			}
			replacement := `{"token":{"access_token":"synthetic-independent","refresh_token":"synthetic-independent-renewal","expiry":"2099-01-01T00:00:00Z"},"id_token_email":"independent@example.invalid"}`
			t.Setenv("CAAM_TEST_AGY_CHANGE_PHASE", tc.phase)
			t.Setenv("CAAM_TEST_AGY_CHANGE_PATH", changedPath)
			t.Setenv("CAAM_TEST_AGY_REPLACEMENT", replacement)
			var stderr bytes.Buffer
			switched, err := runPrecheck(context.Background(), &stderr, "agy", 0.8, true, rotation.NewSelector(rotation.AlgorithmRoundRobin, nil, nil), config.DefaultSPMConfig(), "gemini")
			if switched || err == nil || !strings.Contains(err.Error(), "quota precheck") {
				t.Fatalf("source replacement allowed rotation or advisory launch: switched=%v err=%v notice=%s", switched, err, stderr.String())
			}
			requireSwitchCredential(t, changedPath, replacement)
			requireSwitchCredential(t, untouchedPath, string(untouched))
			requireSwitchCredential(t, readyPath, string(ready))
			if strings.Contains(stderr.String()+err.Error(), "synthetic-") {
				t.Fatal("source-change diagnostics disclosed a credential")
			}
		})
	}
}

func TestAgyQuotaCredentialNamespacesAndExpiredGrant(t *testing.T) {
	f := limitsSourceFixture(t)
	t.Setenv("GEMINI_HOME", t.TempDir())
	for _, source := range credNamespaces {
		path := limitsSourceCredentialPath(t, f, "agy", source, "seat")
		body := fmt.Sprintf(`{"token":{"access_token":%q,"refresh_token":"synthetic-renewal","expiry":"2099-01-01T00:00:00Z"}}`, "synthetic-"+source)
		writeNativeTestCredential(t, path, body)
		selected, err := resolveProfileCredential(f.lookup, "agy", "seat", source)
		if err != nil || selected.Selected.Path != path || selected.Selected.Token != "agy-file:"+path {
			t.Fatalf("%s selected another credential namespace: %+v, %v", source, selected, err)
		}
		if data, err := os.ReadFile(path); err != nil || string(data) != body {
			t.Fatal("quota source inspection changed the credential")
		}
	}
	path := filepath.Join(f.vaultDir, "agy", "seat", "antigravity-oauth-token")
	writeNativeTestCredential(t, path, `{"token":{"access_token":"synthetic-expired","refresh_token":"still-renewable","expiry":"2000-01-01T00:00:00Z"}}`)
	if state, _ := f.lookup.credentialState("agy", path); state != credStateExpired {
		t.Fatalf("access-only quota inspection treated a refresh token as fresh access: %s", state)
	}
}

func TestAgyQuotaRotationNeverBorrowsAnotherModelGroup(t *testing.T) {
	u := &usage.UsageInfo{Provider: "agy", QuotaStatus: usage.QuotaOK, ScopedWindows: []*usage.UsageWindow{
		{ModelID: "gemini", Label: "Gemini models", Utilization: 0.25, UsedPercent: 25, WindowDuration: 5 * time.Hour},
		{ModelID: "gemini", Label: "Gemini models", Utilization: 0.5, UsedPercent: 50, WindowDuration: 7 * 24 * time.Hour},
		{ModelID: "3p", Label: "Claude and GPT models", Utilization: 1, UsedPercent: 100, WindowDuration: 7 * 24 * time.Hour},
	}}
	if info := toRotationUsageInfo("seat", u, "gemini"); info.Error != "" || info.ScopedPercent != 50 || info.AvailScore != 50 {
		t.Fatalf("Gemini headroom was lost: %+v", info)
	}
	if info := toRotationUsageInfo("seat", u, "claude"); info.ScopedPercent != 100 || info.AvailScore != 0 {
		t.Fatalf("exhausted Claude quota was lost: %+v", info)
	}
	if info := toRotationUsageInfo("seat", u, "unknown-model"); info.Error == "" || info.AvailScore != 0 {
		t.Fatalf("unknown model became available capacity: %+v", info)
	}
}

func TestAgyPrecheckRequiresMeasuredCurrentModel(t *testing.T) {
	for _, missing := range []bool{false, true} {
		t.Run(fmt.Sprintf("missing=%t", missing), func(t *testing.T) {
			setupAgyQuotaProfiles(t)
			t.Setenv("GEMINI_HOME", t.TempDir())
			files := authfile.AntigravityAuthFiles()
			if err := vault.Restore(files, "spent"); err != nil {
				t.Fatal(err)
			}
			if missing {
				// The current account only reports the third-party pool. The
				// replacement still reports ample Gemini quota in either case.
				t.Setenv("CAAM_TEST_AGY_SPENT", `{"status":"SUCCESS","num_turns":0,"usage":{"total_tokens":0},"command":{"data":{"groups":[
					{"name":"Claude and GPT models","buckets":[{"id":"3p-5h","window":"5h","remaining_fraction":0,"reset_time":"2099-01-01T03:00:00Z"},{"id":"3p-weekly","window":"weekly","remaining_fraction":0,"reset_time":"2099-01-06T00:00:00Z"}]}]}}}`)
			}
			var stderr bytes.Buffer
			selector := rotation.NewSelector(rotation.AlgorithmRoundRobin, nil, nil)
			selector.SetVaultPath(vault.BasePath())
			switched, err := runPrecheck(context.Background(), &stderr, "agy", 0.8, true, selector, config.DefaultSPMConfig(), "gemini")
			if err != nil || switched == missing {
				t.Fatalf("precheck switched=%v err=%v notice=%s", switched, err, stderr.String())
			}
			want := "ready"
			if missing {
				want = "spent"
				if !strings.Contains(stderr.String(), "model group unavailable") {
					t.Fatalf("missing model had no advisory notice: %s", stderr.String())
				}
			}
			if active, err := vault.CurrentProfile(files); err != nil || active != want {
				t.Fatalf("active account %q, want %q: %v", active, want, err)
			}
			if !missing {
				native, err := selector.SelectNative(context.Background(), files, "ready")
				if err != nil {
					t.Fatal(err)
				}
				synctest.Test(t, func(t *testing.T) {
					time.Sleep(time.Until(time.Date(2099, 1, 1, 3, 0, 0, 0, time.UTC)))
					if err := native.CheckUnchanged(files); err == nil || !strings.Contains(err.Error(), "quota reset") {
						t.Fatalf("first native launch lost its prechecked deadline: %v", err)
					}
				})
			}
		})
	}
}

func TestAgyQuotaResetBetweenSelectionAndActivation(t *testing.T) {
	setupAgyQuotaProfiles(t)
	t.Setenv("GEMINI_HOME", t.TempDir())
	files := authfile.AntigravityAuthFiles()
	if err := vault.Restore(files, "spent"); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		now := time.Now()
		modelReset := now.Add(2 * time.Hour)
		u := &usage.UsageInfo{Provider: "agy", QuotaStatus: usage.QuotaOK, FetchedAt: now, ScopedWindows: []*usage.UsageWindow{
			{ModelID: "gemini", ResetsAt: modelReset, UsedPercent: 20, Utilization: 0.2},
			{ModelID: "3p", ResetsAt: now.Add(time.Hour), UsedPercent: 40, Utilization: 0.4},
		}}
		selector := rotation.NewSelector(rotation.AlgorithmRoundRobin, nil, nil)
		info := toRotationUsageInfo("ready", u, "gemini")
		selector.SetUsageData(map[string]*rotation.UsageInfo{"ready": info})
		time.Sleep(time.Hour)
		selected, err := selector.Select("agy", []string{"ready"}, "")
		if err != nil || selected == nil || !selected.QuotaValidUntil.Equal(modelReset) {
			t.Fatalf("Gemini selection lost its own reset after the other pool rolled: %+v, %v", selected, err)
		}
		time.Sleep(time.Hour)
		var best bytes.Buffer
		rows := []usage.ProfileUsage{{Provider: "agy", ProfileName: "ready", Usage: u}}
		if err := renderBestProfile(&best, "json", rows, 0.8, "gemini"); err != nil || strings.TrimSpace(best.String()) != "null" {
			t.Fatalf("limits --best recommended a rolled window: %s, %v", best.String(), err)
		}
		if err := selector.CheckExplicit("agy", "ready"); err == nil {
			t.Fatal("quota from the previous Gemini window still authorized selection")
		}
		// Refreshing the selector cannot extend a decision already in flight.
		selector.SetUsageData(nil)
		switched, err := vault.Switch(files, "ready", authfile.SwitchOptions{
			BackupMode: "never", QuotaValidUntil: selected.QuotaValidUntil,
		})
		if err == nil || !strings.Contains(err.Error(), "quota crossed its reset") || switched == nil || switched.RestoreStarted {
			t.Fatalf("expired quota reached native publication: %+v, %v", switched, err)
		}
	})
	if active, err := vault.CurrentProfile(files); err != nil || active != "spent" {
		t.Fatalf("stale selection changed the active account: %q, %v", active, err)
	}
}
