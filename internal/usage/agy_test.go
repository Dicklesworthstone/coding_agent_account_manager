package usage

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Native /usage output, including independent Gemini and third-party pools.
func agyQuotaFixture(now time.Time) string {
	return fmt.Sprintf(`{"status":"SUCCESS","num_turns":0,"usage":{"total_tokens":0},"command":{"data":{"groups":[
	{"name":"Gemini Models","buckets":[
	{"id":"gemini-5h","window":"5h","remaining_fraction":0.75,"reset_time":%q},
	{"id":"gemini-weekly","window":"weekly","remaining_fraction":0.4,"reset_time":%q}]},
	{"name":"Claude and GPT models","buckets":[
	{"id":"3p-5h","window":"5h","remaining_fraction":1,"reset_time":"1970-01-01T00:00:00Z"},
	{"id":"3p-weekly","window":"weekly","remaining_fraction":0,"reset_time":%q}]}]}}}`,
		now.Add(3*time.Hour).Format(time.RFC3339), now.Add(5*24*time.Hour).Format(time.RFC3339), now.Add(104*time.Hour).Format(time.RFC3339))
}

func TestAgyQuotaIndependentModelPools(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	u := parseAgyQuota([]byte(agyQuotaFixture(now)), now)
	if !u.NumericQuotaKnown() || len(u.ScopedWindows) != 4 || u.PrimaryWindow != nil || u.SecondaryWindow != nil {
		t.Fatalf("quota groups were lost or invented a global allowance: %+v", u)
	}
	for _, tc := range []struct {
		model string
		score int
		spent bool
	}{
		{"gemini", 40, false}, {"gemini-3.5-pro", 40, false},
		{"claude-opus", 0, true}, {"gpt-6", 0, true}, {"3p", 0, true},
		{"", 0, true}, {"unreported-model", 0, true},
	} {
		if score := u.AvailabilityScoreForModel(tc.model); score != tc.score {
			t.Errorf("model %q score=%d, want %d", tc.model, score, tc.score)
		}
		if spent := u.IsNearLimitForModel(1, tc.model); spent != tc.spent {
			t.Errorf("model %q exhausted=%t, want %t", tc.model, spent, tc.spent)
		}
	}
	if u.ScopedWindows[2].ResetsAt != (time.Time{}) {
		t.Fatal("untouched epoch bucket was treated as a rolling reset")
	}
	if got := u.EarliestResetForModel("claude"); !got.Equal(now.Add(104 * time.Hour)) {
		t.Fatalf("Claude borrowed Gemini's reset: %s", got)
	}
	if u.ScopedLimit("unknown") != nil {
		t.Fatal("unknown model acquired another group's allowance")
	}
}

func TestAgyQuotaRejectsIncompleteOrNonReadOnlyResponses(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	good := agyQuotaFixture(now)
	for _, tc := range []struct{ name, from, to string }{
		{"missing percentage", `"remaining_fraction":0.75`, `"ignored":0.75`},
		{"null percentage", `"remaining_fraction":0.75`, `"remaining_fraction":null`},
		{"negative percentage", `"remaining_fraction":0.75`, `"remaining_fraction":-0.1`},
		{"excess percentage", `"remaining_fraction":0.75`, `"remaining_fraction":1.1`},
		{"string percentage", `"remaining_fraction":0.75`, `"remaining_fraction":"secret-provider-output"`},
		{"unknown window", `"window":"5h"`, `"window":"monthly"`},
		{"conflicting group", `"id":"gemini-weekly"`, `"id":"other-weekly"`},
		{"unsafe identity", `"id":"gemini-5h"`, `"id":"bad\u001b-5h"`},
		{"past reset", now.Add(3 * time.Hour).Format(time.RFC3339), now.Add(-time.Second).Format(time.RFC3339)},
		{"epoch on used quota", now.Add(3 * time.Hour).Format(time.RFC3339), "1970-01-01T00:00:00Z"},
		{"model turn", `"num_turns":0`, `"num_turns":1`},
		{"token consumption", `"total_tokens":0`, `"total_tokens":1`},
		{"missing turn count", `"num_turns":0`, `"ignored":0`},
		{"failed command", `"SUCCESS"`, `"ERROR"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := parseAgyQuota([]byte(strings.Replace(good, tc.from, tc.to, 1)), now)
			if u.Error == "" || u.NumericQuotaKnown() || u.AvailabilityScoreForModel("gemini") != 0 {
				t.Fatalf("unreliable quota became selectable: %+v", u)
			}
			if strings.Contains(u.Error, "secret-provider-output") {
				t.Fatal("provider data escaped through diagnostics")
			}
		})
	}
	for _, body := range []string{`{}`, `null`, good + `{}`, `{"status":"SUCCESS","num_turns":0,"usage":{"total_tokens":0},"command":{"data":{"groups":[{"buckets":[{"id":"gemini-5h","window":"5h","remaining_fraction":1,"reset_time":"1970-01-01T00:00:00Z"}]}]}}}`} {
		if u := parseAgyQuota([]byte(body), now); u.NumericQuotaKnown() || u.Error == "" {
			t.Fatalf("incomplete response became selectable: %+v", u)
		}
	}
}

func TestAgyQuotaVersionGateNeverSendsAnUnknownPrompt(t *testing.T) {
	linuxCases := []struct {
		version string
		want    []string
	}{
		{"1.1.10", nil}, {"0.9.0", nil}, {"unrecognized output", nil}, {"1.5.22-preview", nil},
		{"1.1.11", []string{"-p", "/usage", "--output-format", "json"}},
		{"Antigravity CLI 1.5.21", []string{"-p", "/usage", "--output-format", "json"}},
		{"agy version 1.5.22", []string{"usage", "--output-format", "json"}},
		{"v2.0.0", []string{"usage", "--output-format", "json"}},
	}
	for _, tc := range linuxCases {
		got, err := agyQuotaArgsForOS(tc.version, "linux")
		if !reflect.DeepEqual(got, tc.want) || (err != nil) != (tc.want == nil) {
			t.Errorf("linux version %q: %v, %v; want %v", tc.version, got, err, tc.want)
		}
	}

	// macOS requires agy >= 1.5.22 so AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1 and
	// `agy usage` are guaranteed supported and older binaries never touch the
	// login keychain.
	darwinCases := []struct {
		version string
		want    []string
	}{
		{"1.1.10", nil}, {"1.1.11", nil}, {"1.5.15", nil}, {"Antigravity CLI 1.5.21", nil},
		{"1.5.22-preview", nil}, {"unrecognized output", nil}, {"", nil},
		{"1.5.22", []string{"usage", "--output-format", "json"}},
		{"agy version 1.5.30", []string{"usage", "--output-format", "json"}},
		{"v2.0.0", []string{"usage", "--output-format", "json"}},
	}
	for _, tc := range darwinCases {
		got, err := agyQuotaArgsForOS(tc.version, "darwin")
		if !reflect.DeepEqual(got, tc.want) || (err != nil) != (tc.want == nil) {
			t.Errorf("darwin version %q: %v, %v; want %v", tc.version, got, err, tc.want)
		}
	}

	if got, err := agyQuotaArgsForOS("1.5.30", "windows"); got != nil || err == nil {
		t.Fatalf("windows should fail closed, got %v, %v", got, err)
	}
}

// agy leaves reset_time out of a bucket with no reset to report. That bucket
// must not discard the whole reading; a malformed or past reset still must.
func TestAgyQuotaBucketWithoutResetTime(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	good := agyQuotaFixture(now)
	untouched := `"remaining_fraction":1,"reset_time":"1970-01-01T00:00:00Z"`
	for _, remaining := range []string{"1", "0.09"} {
		doc := strings.Replace(good, untouched, `"remaining_fraction":`+remaining, 1)
		u := parseAgyQuota([]byte(doc), now)
		if !u.NumericQuotaKnown() || len(u.ScopedWindows) != 4 {
			t.Fatalf("remaining %s without reset_time discarded the reading: %+v", remaining, u)
		}
		w := u.ScopedWindows[2]
		if w.ModelID != "3p" || w.WindowDuration != 5*time.Hour || !w.ResetsAt.IsZero() {
			t.Fatalf("remaining %s without reset_time became %+v", remaining, w)
		}
		if score := u.AvailabilityScoreForModel("gemini"); score != 40 {
			t.Fatalf("remaining %s without reset_time changed the Gemini pool's score to %d", remaining, score)
		}
	}
	for name, doc := range map[string]string{
		"malformed": strings.Replace(good, "1970-01-01T00:00:00Z", "soon", 1),
		"past":      strings.Replace(good, untouched, `"remaining_fraction":0.5,"reset_time":"1970-01-01T00:00:00Z"`, 1),
	} {
		if u := parseAgyQuota([]byte(doc), now); u.NumericQuotaKnown() || u.Error == "" {
			t.Fatalf("%s reset_time was accepted: %+v", name, u)
		}
	}
}

// A unified login's marker survives staging, since agy refuses a unified
// grant without it. Only a boolean true is a marker.
func TestAgyQuotaStagingKeepsTheUnifiedMarker(t *testing.T) {
	now := time.Now()
	expiry := now.Add(time.Hour).Format(time.RFC3339)
	for _, tc := range []struct {
		marker string
		kept   bool
	}{{`true`, true}, {`false`, false}, {`"true"`, false}, {`{"secret":"not-copied"}`, false}} {
		input := fmt.Sprintf(`{"token":{"access_token":"synthetic-access","refresh_token":"synthetic-renewal","expiry":%q},"auth_method":"consumer","unified":%s}`, expiry, tc.marker)
		clean, err := agyAccessOnlyAuth([]byte(input), now)
		if err != nil {
			t.Fatalf("marker %s: %v", tc.marker, err)
		}
		var staged map[string]json.RawMessage
		if err := json.Unmarshal(clean, &staged); err != nil {
			t.Fatal(err)
		}
		got, present := staged["unified"]
		if present != tc.kept || (present && string(got) != "true") {
			t.Fatalf("marker %s staged as %s (present=%v), want kept=%v", tc.marker, got, present, tc.kept)
		}
		for _, forbidden := range []string{"renewal", "not-copied"} {
			if strings.Contains(string(clean), forbidden) {
				t.Fatalf("marker %s: staged auth contains %q: %s", tc.marker, forbidden, clean)
			}
		}
	}
}

func TestAgyQuotaStagesOnlyAccessGrant(t *testing.T) {
	now := time.Now()
	input := fmt.Sprintf(`{"token":{"access_token":"synthetic-access","refresh_token":"synthetic-renewal","client_secret":"synthetic-client","expiry":%q,"token":{"refresh_token":"hidden-renewal"},"idToken":{"refresh_token":"hidden-identity-renewal"}},"auth_method":"oauth-personal","id_token_email":"seat@example.invalid","hooks":{"secret":"not-copied"},"refreshToken":"outer-renewal"}`, now.Add(time.Hour).Format(time.RFC3339))
	clean, err := agyAccessOnlyAuth([]byte(input), now)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"refresh", "renewal", "client_secret", "synthetic-client", "hooks", "not-copied"} {
		if strings.Contains(string(clean), forbidden) {
			t.Errorf("staged auth contains forbidden %q", forbidden)
		}
	}
	if !strings.Contains(string(clean), "synthetic-access") || !strings.Contains(string(clean), "seat@example.invalid") || !strings.Contains(string(clean), "oauth-personal") {
		t.Fatal("selected native grant was not retained")
	}
	for _, body := range []string{`{}`, `{"token":null}`, `{"token":{"access_token":"first","accessToken":"different"}}`, fmt.Sprintf(`{"token":{"access_token":"synthetic-access","refresh_token":"renewal","expiry":%q}}`, now.Add(-time.Minute).Format(time.RFC3339))} {
		if _, err := agyAccessOnlyAuth([]byte(body), now); err == nil {
			t.Fatal("invalid or expired access grant was staged")
		}
	}
}

func agyShellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }

func fakeAgyQuotaCLI(t *testing.T, version, action string) (bin, calls string) {
	t.Helper()
	if !agySupportedOS(runtime.GOOS) {
		t.Skip("native quota probes require Linux or macOS file-backed credential isolation")
	}
	dir := t.TempDir()
	bin, calls = filepath.Join(dir, "agy"), filepath.Join(dir, "calls")
	script := "#!/bin/sh\nset -eu\nprintf '%s\\n' \"$*\" >> " + agyShellQuote(calls) + "\n" +
		"if [ \"$1\" = --version ]; then\n" +
		"  [ ! -e \"$GEMINI_HOME/antigravity-cli/antigravity-oauth-token\" ] || exit 81\n" +
		"  printf '%s\\n' " + agyShellQuote(version) + "\n  exit 0\nfi\n" + action + "\n"
	if err := os.WriteFile(bin, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	return bin, calls
}

func agyTestCredential(t *testing.T) (string, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), agyCredentialName)
	body := fmt.Sprintf(`{"token":{"access_token":"synthetic-access","refresh_token":"synthetic-renewal","expiry":%q},"id_token_email":"seat@example.invalid"}`, time.Now().Add(time.Hour).Format(time.RFC3339))
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return path, body
}

func TestAgyQuotaFetcherUsesPrivateSelectedCredential(t *testing.T) {
	path, original := agyTestCredential(t)
	t.Setenv("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "0")
	observed := filepath.Join(t.TempDir(), "staged.json")
	privateHome := filepath.Join(t.TempDir(), "home-path")
	for _, key := range []string{"GOOGLE_APPLICATION_CREDENTIALS", "GEMINI_API_KEY", "GEMINI_HOME", "AGY_AUTH_PATH", "CLOUDSDK_CONFIG", "DBUS_SESSION_BUS_ADDRESS"} {
		t.Setenv(key, "must-not-reach-child")
	}
	action := "[ -z \"${GOOGLE_APPLICATION_CREDENTIALS-}${GEMINI_API_KEY-}${AGY_AUTH_PATH-}${CLOUDSDK_CONFIG-}${DBUS_SESSION_BUS_ADDRESS-}\" ] || exit 82\n" +
		"[ \"${AGY_CLI_DISABLE_AUTO_UPDATE-}\" = true ] || exit 84\n" +
		"[ \"${AGY_CLI_FORCE_FILE_TOKEN_STORAGE-}\" = 1 ] || exit 85\n" +
		"[ \"$PWD\" = \"$HOME\" ] || exit 83\n" +
		"cat \"$GEMINI_HOME/antigravity-cli/antigravity-oauth-token\" > " + agyShellQuote(observed) + "\n" +
		"printf '%s' \"$HOME\" > " + agyShellQuote(privateHome) + "\n" +
		"printf '%s' 'native-changed' > \"$GEMINI_HOME/antigravity-cli/antigravity-oauth-token\"\n" +
		"printf '%s' " + agyShellQuote(agyQuotaFixture(time.Now()))
	bin, calls := fakeAgyQuotaCLI(t, "1.5.22", action)
	locator, err := NativeCredentialLocator("agy", path)
	if err != nil {
		t.Fatal(err)
	}
	u, err := (&AgyFetcher{Bin: bin}).Fetch(context.Background(), locator)
	if err != nil || !u.NumericQuotaKnown() {
		t.Fatalf("quota request failed: %+v, %v", u, err)
	}
	staged, err := os.ReadFile(observed)
	if err != nil || strings.Contains(string(staged), "renewal") || !strings.Contains(string(staged), "synthetic-access") {
		t.Fatalf("private access-only staging failed: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil || string(after) != original {
		t.Fatal("native quota command changed the selected saved credential")
	}
	home, err := os.ReadFile(privateHome)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(string(home)); !os.IsNotExist(err) {
		t.Fatalf("temporary credential home was retained: %v", err)
	}
	invocations, err := os.ReadFile(calls)
	if err != nil || string(invocations) != "--version\nusage --output-format json\n" {
		t.Fatalf("unexpected native commands: %q, %v", invocations, err)
	}
	encoded, err := json.Marshal(u)
	if err != nil || strings.Contains(string(encoded), "synthetic-") {
		t.Fatal("quota output exposed a credential")
	}
}

func TestAgyLiveQuotaFollowsRenewalWithoutUpdatingSavedCredential(t *testing.T) {
	if !agySupportedOS(runtime.GOOS) {
		t.Skip("native quota probes require Linux or macOS file-backed credential isolation")
	}
	dir := t.TempDir()
	savedPath, livePath := filepath.Join(dir, "saved", agyCredentialName), filepath.Join(dir, "live", agyCredentialName)
	saved := []byte(`{"token":{"access_token":"synthetic-old","refresh_token":"synthetic-renewal","expiry":"2000-01-01T00:00:00Z"},"id_token_email":"seat@example.invalid"}`)
	live := []byte(`{"token":{"access_token":"synthetic-initial","refresh_token":"synthetic-renewal","expiry":"2099-01-01T00:00:00Z"},"id_token_email":"seat@example.invalid"}`)
	writeNativeLiveFixture(t, savedPath, saved)
	writeNativeLiveFixture(t, livePath, live)
	locator, err := NativeLiveCredentialLocator("agy", livePath, savedPath)
	if err != nil {
		t.Fatal(err)
	}
	// A same-family renewal before capture is legitimate. The complete
	// selected generation is then fixed for this one native quota command.
	live = []byte(`{"token":{"access_token":"synthetic-renewed","refresh_token":"synthetic-renewal","expiry":"2099-01-01T00:00:00Z"},"id_token_email":"seat@example.invalid"}`)
	writeNativeLiveFixture(t, livePath, live)
	captured := filepath.Join(dir, "private-credential")
	action := "cat \"$GEMINI_HOME/antigravity-cli/antigravity-oauth-token\" > " + agyShellQuote(captured) + "\n" +
		"printf '%s' " + agyShellQuote(agyQuotaFixture(time.Now()))
	bin, calls := fakeAgyQuotaCLI(t, "1.5.22", action)
	info, err := (&AgyFetcher{Bin: bin}).Fetch(context.Background(), locator)
	if err != nil || !info.NumericQuotaKnown() || info.AvailabilityScoreForModel("gemini") != 40 {
		t.Fatalf("renewed native quota unavailable: %+v %v", info, err)
	}
	staged, err := os.ReadFile(captured)
	if err != nil || !strings.Contains(string(staged), "synthetic-renewed") ||
		strings.Contains(string(staged), "synthetic-old") || strings.Contains(string(staged), "synthetic-renewal") || strings.Contains(string(staged), "refresh") {
		t.Fatal("quota child did not receive only the captured renewed access credential")
	}
	for path, want := range map[string][]byte{savedPath: saved, livePath: live} {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != string(want) {
			t.Fatal("live quota read changed a native or saved credential")
		}
	}
	// A later account switch must stop before even probing the CLI version.
	writeNativeLiveFixture(t, livePath, []byte(`{"access_token":"synthetic-other","refresh_token":"synthetic-other-renewal","expiry":"2099-01-01T00:00:00Z"}`))
	info, err = (&AgyFetcher{Bin: bin}).Fetch(context.Background(), locator)
	if err != nil || info.NumericQuotaKnown() || !strings.Contains(info.Error, "does not match") {
		t.Fatalf("switched account was measured as the original: %+v %v", info, err)
	}
	invocations, err := os.ReadFile(calls)
	if err != nil || string(invocations) != "--version\nusage --output-format json\n" {
		t.Fatalf("native probe ran for an unbound account: %q %v", invocations, err)
	}
}

func TestAgyLiveQuotaRejectsSourceChangesThroughoutProbe(t *testing.T) {
	if !agySupportedOS(runtime.GOOS) {
		t.Skip("native quota probes require Linux or macOS file-backed credential isolation")
	}
	for _, phase := range []string{"version", "quota"} {
		for _, source := range []string{"saved", "live"} {
			t.Run(phase+"/"+source, func(t *testing.T) {
				dir := t.TempDir()
				savedPath, livePath := filepath.Join(dir, "saved", agyCredentialName), filepath.Join(dir, "live", agyCredentialName)
				original := []byte(`{"access_token":"synthetic-original","refresh_token":"synthetic-renewal","expiry":"2099-01-01T00:00:00Z"}`)
				writeNativeLiveFixture(t, savedPath, original)
				writeNativeLiveFixture(t, livePath, original)
				locator, err := NativeLiveCredentialLocator("agy", livePath, savedPath)
				if err != nil {
					t.Fatal(err)
				}
				changedPath := livePath
				if source == "saved" {
					changedPath = savedPath
				}
				// Even another generation of the same renewal family invalidates
				// an in-flight reading. The independent writer's bytes survive.
				replacement := `{"access_token":"synthetic-replacement","refresh_token":"synthetic-renewal","expiry":"2099-01-01T00:00:00Z"}`
				change := "printf '%s' " + agyShellQuote(replacement) + " > " + agyShellQuote(changedPath) + "\n"
				bin, calls := filepath.Join(dir, "agy"), filepath.Join(dir, "calls")
				script := "#!/bin/sh\nset -eu\nprintf '%s\\n' \"$*\" >> " + agyShellQuote(calls) + "\nif [ \"$1\" = --version ]; then\n"
				if phase == "version" {
					script += change
				}
				script += "printf '1.5.22\\n'\nexit 0\nfi\n"
				if phase == "quota" {
					script += change
				}
				script += "printf '%s' " + agyShellQuote(agyQuotaFixture(time.Now())) + "\n"
				if err := os.WriteFile(bin, []byte(script), 0700); err != nil {
					t.Fatal(err)
				}
				info, err := (&AgyFetcher{Bin: bin}).Fetch(context.Background(), locator)
				if err != nil || info.NumericQuotaKnown() || !strings.Contains(info.Error, "changed") {
					t.Fatalf("changed source retained measured quota: %+v %v", info, err)
				}
				wantCalls := "--version\n"
				if phase == "quota" {
					wantCalls += "usage --output-format json\n"
				}
				gotCalls, err := os.ReadFile(calls)
				if err != nil || string(gotCalls) != wantCalls {
					t.Fatalf("unsafe native probe order: %q %v", gotCalls, err)
				}
				got, err := os.ReadFile(changedPath)
				if err != nil || string(got) != replacement {
					t.Fatal("probe overwrote a concurrent credential update")
				}
			})
		}
	}
}

func TestAgyQuotaFetcherFailsClosed(t *testing.T) {
	for _, tc := range []struct{ name, version, action, want string }{
		{"old CLI", "1.1.10", "exit 91", "recognized agy version"},
		{"unknown CLI", "unknown", "exit 91", "recognized agy version"},
		{"provider failure", "1.5.22", "echo 'synthetic-private-error' >&2; exit 1", "command failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, original := agyTestCredential(t)
			bin, calls := fakeAgyQuotaCLI(t, tc.version, tc.action)
			u, err := (&AgyFetcher{Bin: bin}).Fetch(context.Background(), "agy-file:"+path)
			if err != nil || u.NumericQuotaKnown() || !strings.Contains(u.Error, tc.want) || strings.Contains(u.Error, "synthetic-private") {
				t.Fatalf("failure was not isolated: %+v, %v", u, err)
			}
			if tc.version != "1.5.22" {
				data, err := os.ReadFile(calls)
				if err != nil || string(data) != "--version\n" {
					t.Fatal("unsupported CLI received a potential model prompt")
				}
			}
			data, err := os.ReadFile(path)
			if err != nil || string(data) != original {
				t.Fatal("failure changed selected credentials")
			}
		})
	}
}

func TestAgyQuotaFetcherCancellationAndSourceChange(t *testing.T) {
	path, _ := agyTestCredential(t)
	bin, _ := fakeAgyQuotaCLI(t, "1.5.22", "exec sleep 10")
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	started := time.Now()
	u, err := (&AgyFetcher{Bin: bin}).Fetch(ctx, "agy-file:"+path)
	if err != nil || u.Error == "" || u.NumericQuotaKnown() || time.Since(started) > 3*time.Second {
		t.Fatalf("native process did not honor cancellation: %+v, %v", u, err)
	}
	bin, _ = fakeAgyQuotaCLI(t, "1.5.22", "printf '%s' '{\"token\":\"another-access\"}' > "+agyShellQuote(path)+"\nprintf '%s' "+agyShellQuote(agyQuotaFixture(time.Now())))
	u, err = (&AgyFetcher{Bin: bin}).Fetch(context.Background(), "agy-file:"+path)
	if err != nil || u.NumericQuotaKnown() || !strings.Contains(u.Error, "changed during") {
		t.Fatalf("concurrent account replacement was accepted: %+v, %v", u, err)
	}
}

func TestAgyQuotaOutputBound(t *testing.T) {
	var out agyQuotaOutput
	if n, err := out.Write(make([]byte, maxUsageResponseBytes)); err != nil || n != maxUsageResponseBytes {
		t.Fatalf("bounded output rejected exact maximum: %d, %v", n, err)
	}
	if _, err := out.Write([]byte("x")); err == nil || out.Len() != maxUsageResponseBytes {
		t.Fatal("native output exceeded its memory bound")
	}
}

func TestAgyQuotaExpiresAtTheApplicableGroupReset(t *testing.T) {
	fetched := time.Date(2026, 1, 12, 9, 0, 0, 0, time.UTC)
	u := parseAgyQuota([]byte(agyQuotaFixture(fetched)), fetched)
	reset := fetched.Add(3 * time.Hour)
	for _, tc := range []struct {
		model string
		at    time.Time
		known bool
	}{
		{"gemini-pro", reset.Add(-time.Nanosecond), true},
		{"gemini-pro", reset, false},
		{"", reset, false},
		{"claude-opus", reset, true},
		{"gpt-6", fetched.Add(104 * time.Hour), false},
		{"missing", fetched, false},
	} {
		if got := u.QuotaKnownForModel(tc.model, tc.at); got != tc.known {
			t.Errorf("model %q at %s: quota known = %v, want %v", tc.model, tc.at, got, tc.known)
		}
	}
	// The API's full, never-started bucket has no rolling reset at all.
	for _, w := range u.ScopedWindows {
		w.ResetsAt = time.Time{}
		w.Utilization, w.UsedPercent = 0, 0
	}
	if !u.QuotaValidUntil("gemini").IsZero() || !u.QuotaKnownForModel("gemini", fetched.Add(7*24*time.Hour)) {
		t.Fatal("untouched model group was assigned an invented reset")
	}
	codex := &UsageInfo{Provider: "codex", PrimaryWindow: &UsageWindow{ResetsAt: fetched}}
	if !codex.QuotaValidUntil("").IsZero() || !codex.QuotaKnownForModel("", reset) {
		t.Fatal("Antigravity's reset contract changed another quota reader")
	}
}

func TestAgyMacOSVersionGatedIsolatedProbeAndFailClosed(t *testing.T) {
	if !agySupportedOS(runtime.GOOS) {
		t.Skip("uses a POSIX test executable")
	}

	t.Run("supported_macos_probe_isolates_keychain", func(t *testing.T) {
		path, original := agyTestCredential(t)
		t.Setenv("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "0")
		t.Setenv("CAAM_KEYCHAIN", "1")
		t.Setenv("CAAM_KEYCHAIN_BIN", filepath.Join(t.TempDir(), "must-not-run-security"))
		observed := filepath.Join(t.TempDir(), "staged.json")
		action := "[ \"${AGY_CLI_FORCE_FILE_TOKEN_STORAGE-}\" = 1 ] || exit 85\n" +
			"[ \"${CAAM_KEYCHAIN-}\" = 0 ] || exit 86\n" +
			"[ -z \"${CAAM_KEYCHAIN_BIN-}\" ] || exit 87\n" +
			"[ \"${AGY_CLI_DISABLE_AUTO_UPDATE-}\" = true ] || exit 88\n" +
			"[ \"${CFFIXED_USER_HOME-}\" = \"$HOME\" ] || exit 89\n" +
			"[ \"$PWD\" = \"$HOME\" ] || exit 83\n" +
			"cat \"$GEMINI_HOME/antigravity-cli/antigravity-oauth-token\" > " + agyShellQuote(observed) + "\n" +
			"printf '%s' " + agyShellQuote(agyQuotaFixture(time.Now()))
		bin, calls := fakeAgyQuotaCLI(t, "1.5.30", action)
		u, err := (&AgyFetcher{Bin: bin, goos: "darwin"}).Fetch(context.Background(), "agy-file:"+path)
		if err != nil || !u.NumericQuotaKnown() || u.AvailabilityScoreForModel("gemini") != 40 {
			t.Fatalf("macOS isolated probe failed: %+v, %v", u, err)
		}
		staged, err := os.ReadFile(observed)
		if err != nil || !strings.Contains(string(staged), "synthetic-access") || strings.Contains(string(staged), "renewal") {
			t.Fatalf("macOS staged credential not access-only: %v", err)
		}
		invocations, err := os.ReadFile(calls)
		if err != nil || string(invocations) != "--version\nusage --output-format json\n" {
			t.Fatalf("unexpected macOS invocations: %q, %v", invocations, err)
		}
		after, err := os.ReadFile(path)
		if err != nil || string(after) != original {
			t.Fatal("macOS quota probe mutated saved credential")
		}
	})

	for _, tc := range []struct {
		name    string
		version string
	}{
		{"older_1_1_11", "1.1.11"},
		{"older_1_5_21", "1.5.21"},
		{"preview_1_5_22", "1.5.22-preview"},
		{"unrecognized_version", "custom-build"},
	} {
		t.Run("fails_closed_"+tc.name, func(t *testing.T) {
			path, original := agyTestCredential(t)
			bin, calls := fakeAgyQuotaCLI(t, tc.version, "exit 99")
			u, err := (&AgyFetcher{Bin: bin, goos: "darwin"}).Fetch(context.Background(), "agy-file:"+path)
			if err != nil || u.NumericQuotaKnown() || !strings.Contains(u.Error, "1.5.22") || !strings.Contains(u.Error, "AGY_CLI_FORCE_FILE_TOKEN_STORAGE") {
				t.Fatalf("macOS older/unrecognized version %q did not fail closed clearly: %+v, %v", tc.version, u, err)
			}
			invocations, err := os.ReadFile(calls)
			if err != nil || string(invocations) != "--version\n" {
				t.Fatalf("older macOS binary must stop after --version without probing quota: %q, %v", invocations, err)
			}
			after, err := os.ReadFile(path)
			if err != nil || string(after) != original {
				t.Fatal("failed macOS probe modified saved credential")
			}
		})
	}

	t.Run("missing_binary_fails_closed", func(t *testing.T) {
		path, _ := agyTestCredential(t)
		missing := filepath.Join(t.TempDir(), "nonexistent-agy")
		u, err := (&AgyFetcher{Bin: missing, goos: "darwin"}).Fetch(context.Background(), "agy-file:"+path)
		if err != nil || u.NumericQuotaKnown() || !strings.Contains(u.Error, "agy is not installed") {
			t.Fatalf("missing agy binary on macOS did not fail closed cleanly: %+v, %v", u, err)
		}
	})

	t.Run("windows_still_fails_closed", func(t *testing.T) {
		path, _ := agyTestCredential(t)
		bin, calls := fakeAgyQuotaCLI(t, "1.5.30", "exit 99")
		u, err := (&AgyFetcher{Bin: bin, goos: "windows"}).Fetch(context.Background(), "agy-file:"+path)
		if err != nil || u.NumericQuotaKnown() || !strings.Contains(u.Error, "native system keyring") {
			t.Fatalf("windows probe did not fail closed cleanly: %+v, %v", u, err)
		}
		if _, err := os.Stat(calls); !os.IsNotExist(err) {
			t.Fatalf("windows probe should fail closed before running agy: %v", err)
		}
	})
}
