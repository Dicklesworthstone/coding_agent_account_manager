package authfile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
)

func TestAccountIdentityUsesSelectedCredential(t *testing.T) {
	for _, tc := range []struct {
		name, tool  string
		first, next map[string]string
		match       bool
	}{
		{
			name: "Codex key ignores leftover OAuth", tool: "codex", match: true,
			first: map[string]string{"auth.json": `{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-key","tokens":{"access_token":"unused-one"}}`},
			next:  map[string]string{"auth.json": `{"auth_mode":"api-key","apiKey":"synthetic-key","tokens":"unused malformed slot","display":"renamed"}`},
		},
		{
			name: "Codex normalized aliases", tool: "codex", match: true,
			first: map[string]string{"auth.json": `{"access_token":"synthetic-access","refresh_token":"synthetic-refresh","account_id":"workspace"}`},
			next:  map[string]string{"auth.json": `{"tokens":{"accessToken":"synthetic-access","refreshToken":"synthetic-refresh","accountId":"workspace"},"last_refresh":"2026-12-03T12:00:00Z"}`},
		},
		{
			name: "Codex access refresh retains grant", tool: "codex", match: true,
			first: map[string]string{"auth.json": `{"access_token":"synthetic-first","refresh_token":"synthetic-refresh","account_id":"workspace"}`},
			next:  map[string]string{"auth.json": `{"access_token":"synthetic-second","refresh_token":"synthetic-refresh","account_id":"workspace"}`},
		},
		{
			name: "Codex workspace remains distinct", tool: "codex",
			first: map[string]string{"auth.json": `{"access_token":"synthetic-access","refresh_token":"synthetic-refresh","account_id":"one"}`},
			next:  map[string]string{"auth.json": `{"access_token":"synthetic-access","refresh_token":"synthetic-refresh","account_id":"two"}`},
		},
		{
			name: "Codex key cannot alias OAuth", tool: "codex",
			first: map[string]string{"auth.json": `{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-access"}`},
			next:  map[string]string{"auth.json": `{"access_token":"synthetic-access"}`},
		},
		{
			name: "Gemini access refresh retains grant", tool: "gemini", match: true,
			first: map[string]string{"oauth_creds.json": `{"access_token":"synthetic-first","refresh_token":"synthetic-refresh","expiry_date":1900000000000}`},
			next:  map[string]string{"oauth_creds.json": `{"accessToken":"synthetic-second","refreshToken":"synthetic-refresh","expiry_date":1900003600000}`},
		},
		{
			name: "Gemini selected key ignores cache", tool: "gemini", match: true,
			first: map[string]string{"settings.json": `{"selectedAuthType":"gemini-api-key"}`, ".env": "GEMINI_API_KEY=synthetic-key\n", "oauth_creds.json": `{"access_token":"unused-one"}`},
			next:  map[string]string{"settings.json": `{"security":{"auth":{"selectedType":"gemini-api-key"}},"theme":"dark"}`, ".env": "export GEMINI_API_KEY='synthetic-key' # saved alias\n", "oauth_creds.json": `broken unused cache`},
		},
		{
			name: "Claude legacy and modern exact pair", tool: "claude", match: true,
			first: map[string]string{claudeCredentialsFile: `{"claudeAiOauth":{"accessToken":"synthetic-access","refreshToken":"synthetic-refresh","expiresAt":1900000000000}}`},
			next:  map[string]string{"auth.json": `{"access_token":"synthetic-access","refresh_token":"synthetic-refresh","expires_at":1900003600,"display":"alias"}`},
		},
		{
			name: "Claude shared refresh alone is not ownership", tool: "claude",
			first: map[string]string{claudeCredentialsFile: `{"claudeAiOauth":{"accessToken":"synthetic-first","refreshToken":"synthetic-refresh"}}`},
			next:  map[string]string{claudeCredentialsFile: `{"claudeAiOauth":{"accessToken":"synthetic-second","refreshToken":"synthetic-refresh"}}`},
		},
		{
			name: "Claude helper is dynamic", tool: "claude",
			first: map[string]string{"settings.json": `{"apiKeyHelper":"get-current-account"}`},
			next:  map[string]string{"settings.json": `{"apiKeyHelper":"get-current-account"}`},
		},
		{
			name: "Cursor key ignores unused session", tool: "cursor", match: true,
			first: map[string]string{"auth.json": `{"apiKey":"synthetic-key","accessToken":"unused-one"}`},
			next:  map[string]string{"auth.json": `{"apiKey":"synthetic-key","accessToken":"unused-two","expiresAt":1900000000000}`},
		},
		{
			name: "Cursor metadata is not a grant", tool: "cursor",
			first: map[string]string{"cli-config.json": `{"authInfo":{"email":"shared@example.com"}}`},
			next:  map[string]string{"cli-config.json": `{"authInfo":{"email":"shared@example.com"}}`},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, fs, _ := discoveryFixture(t, tc.tool, tc.first)
			writeSwitchProfile(t, v, tc.tool, "renamed", tc.next)
			first, err := CaptureLiveIdentity(fs)
			if err != nil {
				t.Fatal(err)
			}
			next, err := v.CaptureProfileIdentity(fs, "renamed")
			if err != nil {
				t.Fatal(err)
			}
			if first.SameAccount(next) != tc.match || next.SameAccount(first) != tc.match {
				t.Fatalf("selected credential alias match = %v; want %v", first.SameAccount(next), tc.match)
			}
			if first != nil {
				data, err := first.MarshalBinary()
				if err != nil {
					t.Fatal(err)
				}
				for _, private := range []string{"synthetic", "unused", "example.com", "workspace"} {
					if bytes.Contains(data, []byte(private)) {
						t.Fatalf("persisted identity exposed private material %q", private)
					}
				}
				reopened, err := ParseAccountIdentity(tc.tool, data)
				if err != nil || !reopened.SameCredential(first) || reopened.SameAccount(next) != tc.match {
					t.Fatalf("persisted identity changed account comparison: %v", err)
				}
			}
		})
	}
}

func TestPersistedAccountIdentityRejectsMalformedRecords(t *testing.T) {
	_, fs, _ := discoveryFixture(t, "codex", map[string]string{"auth.json": `{"access_token":"SYNTHETIC-PRIVATE-TOKEN","refresh_token":"SYNTHETIC-REFRESH","account_id":"SYNTHETIC-WORKSPACE"}`})
	account, err := CaptureLiveIdentity(fs)
	if err != nil || account == nil {
		t.Fatalf("capture fixture account: %v", err)
	}
	data, err := account.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	valid := string(data)
	for _, invalid := range []string{
		"", "null", "{}", strings.Repeat("x", 1025),
		valid + `{}`, valid[:len(valid)-1] + `,"token":"SYNTHETIC-PRIVATE-TOKEN"}`,
		strings.Replace(valid, `"version":1`, `"version":2`, 1),
		strings.Replace(valid, `"version":1`, `"version":1,"version":1`, 1),
		strings.Replace(valid, `"method":"oauth"`, `"method":"unknown"`, 1),
		strings.Replace(valid, account.credential, "SYNTHETIC-PRIVATE-TOKEN", 1),
		strings.Replace(valid, account.credential, strings.ToUpper(account.credential), 1),
		strings.Replace(valid, account.credential, "", 1),
	} {
		if got, err := ParseAccountIdentity("codex", []byte(invalid)); err == nil || got != nil || strings.Contains(err.Error(), "SYNTHETIC") {
			t.Fatalf("malformed record accepted or disclosed: identity=%v err=%v", got, err)
		}
	}
	if _, err := ParseAccountIdentity("claude", data); err == nil {
		t.Fatal("persisted identity crossed providers")
	}
	if _, err := (*AccountIdentity)(nil).MarshalBinary(); err == nil {
		t.Fatal("unknown identity was persisted as a known account")
	}
}

func TestSameCredentialDistinguishesAccountRenewal(t *testing.T) {
	v, fs, _ := discoveryFixture(t, "codex", map[string]string{"auth.json": `{"access_token":"synthetic-before","refresh_token":"synthetic-refresh","account_id":"workspace"}`})
	first, err := CaptureLiveIdentity(fs)
	if err != nil {
		t.Fatal(err)
	}
	writeSwitchProfile(t, v, "codex", "renewed", map[string]string{"auth.json": `{"access_token":"synthetic-after","refresh_token":"synthetic-refresh","account_id":"workspace"}`})
	renewed, err := v.CaptureProfileIdentity(fs, "renewed")
	if err != nil {
		t.Fatal(err)
	}
	if !first.SameAccount(renewed) || first.SameCredential(renewed) || renewed.SameCredential(first) || first.SameCredential(nil) || (*AccountIdentity)(nil).SameCredential(first) {
		t.Fatal("quota evidence outlived its selected credential generation")
	}
}

func TestAccountIdentityFreezesAttemptAcrossProfileReplacement(t *testing.T) {
	v, fs, liveDir, prior, target := switchRecoveryFixture(t, "codex")
	attempted, err := CaptureLiveIdentity(fs)
	if err != nil {
		t.Fatal(err)
	}
	writeSwitchProfile(t, v, "codex", "alias", prior)
	writeSwitchProfile(t, v, "codex", "original", target)
	writeFixtureFile(t, filepath.Join(liveDir, "auth.json"), target["auth.json"])
	alias, err := v.CaptureProfileIdentity(fs, "alias")
	if err != nil {
		t.Fatal(err)
	}
	replacement, err := v.CaptureProfileIdentity(fs, "original")
	if err != nil {
		t.Fatal(err)
	}
	if !attempted.SameAccount(alias) || attempted.SameAccount(replacement) {
		t.Fatal("replacing a profile or native credential changed the earlier attempt")
	}
	encoded, err := json.Marshal(attempted)
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) != "{}" || fmt.Sprintf("%v %+v %#v", attempted, attempted, attempted) != "<account identity> <account identity> <account identity>" {
		t.Fatal("account observations exposed their internal material")
	}
	if attempted.SameAccount(nil) || (*AccountIdentity)(nil).SameAccount(attempted) {
		t.Fatal("unknown identities matched a known account")
	}
}

func TestAccountIdentityUsesBoundClaudeAccountAndOrganization(t *testing.T) {
	f := newClaudeRotationFixture(t)
	f.writeLive(aliceGen1, aliceSettings(1))
	first, err := CaptureLiveIdentity(f.fileSet)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, credentials string
		match             bool
	}{
		{"refreshed account", aliceGen2, true},
		{"different organization", aliceTeamGen1, false},
		{"different account", bobGen1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.writeProfile("candidate", tc.credentials, "")
			candidate, err := f.vault.CaptureProfileIdentity(f.fileSet, "candidate")
			if err != nil {
				t.Fatal(err)
			}
			if first.SameAccount(candidate) != tc.match {
				t.Fatalf("bound owner match = %v", first.SameAccount(candidate))
			}
		})
	}
	// Replacing only the grant must not let an old owner proof identify it.
	writeFixtureFile(t, f.profileFile("candidate", claudeCredentialsFile), aliceGen2)
	if _, err := f.vault.CaptureProfileIdentity(f.fileSet, "candidate"); err == nil {
		t.Fatal("stale binding identified a substituted credential")
	}
}

func TestConfirmLiveAccountChecksSelectedGrantWithoutMutation(t *testing.T) {
	const original = `{"access_token":"synthetic-first","refresh_token":"synthetic-refresh","account_id":"workspace-a"}`
	for _, tc := range []struct {
		name, credential string
		accepted         bool
	}{
		{"unchanged", original, true},
		{"access renewed", `{"access_token":"synthetic-renewed","refresh_token":"synthetic-refresh","account_id":"workspace-a"}`, true},
		{"same tokens different workspace", `{"access_token":"synthetic-first","refresh_token":"synthetic-refresh","account_id":"workspace-b"}`, false},
		{"unknown replacement", `{"access_token":"synthetic-other","refresh_token":"synthetic-other-refresh","account_id":"workspace-a"}`, false},
		{"no credential", `{}`, false},
		{"malformed credential", `{"access_token":`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, fs, liveDir := discoveryFixture(t, "codex", map[string]string{"auth.json": original})
			expected, err := CaptureLiveIdentity(fs)
			if err != nil || expected == nil {
				t.Fatalf("capture initial account: %v", err)
			}
			path := filepath.Join(liveDir, "auth.json")
			writeFixtureFile(t, path, tc.credential)
			before, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			observed, err := v.ConfirmLiveAccount(context.Background(), fs, expected)
			if (err == nil) != tc.accepted || (observed != nil) != tc.accepted {
				t.Fatalf("confirmation accepted=%v, identity present=%v; want %v", err == nil, observed != nil, tc.accepted)
			}
			if tc.accepted {
				current, captureErr := CaptureLiveIdentity(fs)
				if captureErr != nil || !observed.SameCredential(current) || !expected.SameAccount(observed) {
					t.Fatalf("confirmed identity did not describe the current same-account grant: %v", captureErr)
				}
			}
			after, statErr := os.Stat(path)
			if statErr != nil || readFixtureFile(t, path) != tc.credential || !os.SameFile(before, after) || before.Mode() != after.Mode() || !before.ModTime().Equal(after.ModTime()) {
				t.Fatalf("confirmation changed native authentication: %v", statErr)
			}
			if observed, err := v.ConfirmLiveAccount(context.Background(), fs, nil); err == nil || observed != nil {
				t.Fatal("unknown selected account authorized completion")
			}
		})
	}
}

func TestConfirmLiveAccountVerifiesRotatedClaudeOwnership(t *testing.T) {
	for _, scenario := range []string{
		"unchanged", "renewed", "cached renewal", "different account", "different organization",
		"unavailable", "wrong token proof", "cancelled", "source replaced", "proof replaced",
	} {
		t.Run(scenario, func(t *testing.T) {
			f := newClaudeRotationFixture(t)
			f.writeLive(aliceGen1, aliceSettings(1))
			expected, err := CaptureLiveIdentity(f.fileSet)
			if err != nil || expected == nil {
				t.Fatalf("capture original Claude account: %v", err)
			}
			next := aliceGen2
			switch scenario {
			case "unchanged":
				next = aliceGen1
			case "different account":
				next = bobGen1
			case "different organization":
				next = aliceTeamGen1
			}
			writeFixtureFile(t, f.liveCreds, next)
			if scenario == "cached renewal" {
				f.writeProfile("renewed-copy", next, "")
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			verify := f.vault.ClaudeIdentityVerifier
			calls := 0
			cachePath := filepath.Join(filepath.Dir(f.liveCreds), identity.ClaudeIdentityCacheFile)
			paths := []string{f.liveCreds, f.liveSettings, cachePath}
			type capturedFile struct {
				data string
				info os.FileInfo
			}
			capture := func() map[string]capturedFile {
				files := make(map[string]capturedFile)
				for _, path := range paths {
					info, err := os.Stat(path)
					if err != nil {
						t.Fatal(err)
					}
					files[path] = capturedFile{data: readFixtureFile(t, path), info: info}
				}
				return files
			}
			before := capture()
			f.vault.ClaudeIdentityVerifier = func(ctx context.Context, credential []byte) (*identity.ClaudeIdentityBinding, error) {
				calls++
				if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > 5*time.Second {
					t.Fatal("verification did not have a bounded deadline")
				}
				if string(credential) != next {
					t.Fatal("verification did not use the captured new grant")
				}
				binding, err := verify(ctx, credential)
				switch scenario {
				case "unavailable":
					return nil, fmt.Errorf("synthetic-private-token-must-not-escape")
				case "wrong token proof":
					return verify(ctx, []byte(aliceGen1))
				case "cancelled":
					cancel()
				case "source replaced":
					writeFixtureFile(t, f.liveCreds, bobGen1)
					before = capture()
				case "proof replaced":
					changed := *binding
					changed.Identity.OrganizationID = rotTeamOrg
					metadata, marshalErr := json.Marshal(map[string]any{"claude_identity": &changed})
					if marshalErr != nil {
						t.Fatal(marshalErr)
					}
					writeFixtureFile(t, cachePath, string(metadata))
					before = capture()
				}
				return binding, err
			}
			observed, err := f.vault.ConfirmLiveAccount(ctx, f.fileSet, expected)
			accepted := scenario == "unchanged" || scenario == "renewed" || scenario == "cached renewal"
			if (err == nil) != accepted || (observed != nil) != accepted {
				t.Fatalf("confirmation accepted=%v identity present=%v; want %v: %v", err == nil, observed != nil, accepted, err)
			}
			wantCalls := 1
			if scenario == "unchanged" || scenario == "cached renewal" {
				wantCalls = 0
			}
			if calls != wantCalls {
				t.Fatalf("provider calls=%d, want %d", calls, wantCalls)
			}
			if accepted && (!expected.SameAccount(observed) || scenario != "unchanged" && expected.SameCredential(observed)) {
				t.Fatal("confirmation lost the stable account or retained the old token generation")
			}
			if scenario == "cancelled" && !errors.Is(err, context.Canceled) {
				t.Fatalf("caller cancellation lost: %v", err)
			}
			if err != nil && strings.Contains(err.Error(), "synthetic-private-token") {
				t.Fatal("verifier error exposed credential diagnostics")
			}
			for path, want := range before {
				info, statErr := os.Stat(path)
				if statErr != nil || readFixtureFile(t, path) != want.data || !os.SameFile(info, want.info) || info.Mode() != want.info.Mode() || !info.ModTime().Equal(want.info.ModTime()) {
					t.Fatalf("confirmation rewrote credential or identity state at %s: %v", path, statErr)
				}
			}
		})
	}
}

func TestCodexAccountIdentityRejectsConflictingWorkspaceClaims(t *testing.T) {
	token := discoveryJWT(t, map[string]interface{}{"sub": "user", "https://api.openai.com/auth": map[string]interface{}{"chatgpt_account_id": "workspace-a"}})
	for _, auth := range []string{
		fmt.Sprintf(`{"account_id":"workspace-b","access_token":%q}`, token),
		fmt.Sprintf(`{"tokens":{"accountId":"workspace-b","accessToken":%q}}`, token),
		`{"tokens":{"account_id":"workspace-a","accountId":"workspace-b","access_token":"opaque"}}`,
	} {
		v, fs, _ := discoveryFixture(t, "codex", map[string]string{"auth.json": auth})
		writeSwitchProfile(t, v, "codex", "candidate", map[string]string{"auth.json": auth})
		if _, err := CaptureLiveIdentity(fs); err == nil {
			t.Fatal("conflicting native scope accepted")
		}
		if _, err := v.CaptureProfileIdentity(fs, "candidate"); err == nil {
			t.Fatal("conflicting saved scope accepted")
		}
	}
}

func TestAccountIdentityUsesSelectedNestedCodexIdentity(t *testing.T) {
	selected := discoveryJWT(t, map[string]interface{}{"sub": "selected-user", "https://api.openai.com/auth": map[string]interface{}{"chatgpt_account_id": "selected-workspace"}})
	stale := discoveryJWT(t, map[string]interface{}{"sub": "stale-user", "https://api.openai.com/auth": map[string]interface{}{"chatgpt_account_id": "stale-workspace"}})
	clean := fmt.Sprintf(`{"access_token":%q,"refresh_token":"synthetic-selected-refresh","account_id":"selected-workspace"}`, selected)
	for _, rootFields := range []string{
		fmt.Sprintf(`"account_id":"stale-workspace","id_token":%q`, stale),
		`"account_id":null,"accountId":"stale-workspace","id_token":{"unused":true}`,
	} {
		v, fs, _ := discoveryFixture(t, "codex", map[string]string{"auth.json": clean})
		// The selected token claims own the scope even without an account_id
		// mirror inside tokens. A root selector cannot lend it another scope.
		nested := fmt.Sprintf(`{%s,"tokens":{"access_token":%q,"refresh_token":"synthetic-selected-refresh"}}`, rootFields, selected)
		writeSwitchProfile(t, v, "codex", "alias", map[string]string{"auth.json": nested})
		first, err := CaptureLiveIdentity(fs)
		if err != nil {
			t.Fatal(err)
		}
		alias, err := v.CaptureProfileIdentity(fs, "alias")
		if err != nil {
			t.Fatal(err)
		}
		if !first.SameAccount(alias) {
			t.Fatal("unused root identity hid an exhausted selected-account alias")
		}
		parsed, err := ParseCodexCredential([]byte(nested))
		if err != nil || parsed.AccountID != "selected-workspace" || parsed.Subject != "selected-user" || parsed.RefreshToken != "synthetic-selected-refresh" {
			t.Fatalf("selected scope = %q, %v", parsed.AccountID, err)
		}
	}
}

func TestAccountIdentityScopesRotatedOAuthOwners(t *testing.T) {
	for _, tc := range []struct {
		name, tool, workspace, secondSubject, secondRefresh string
		match                                               bool
	}{
		{"Codex both tokens rotated", "codex", "workspace", "alice", "second-refresh", true},
		{"Codex different workspace member", "codex", "workspace", "bob", "first-refresh", false},
		{"Codex unknown workspace different user", "codex", "", "bob", "first-refresh", false},
		{"Gemini different user", "gemini", "", "bob", "first-refresh", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := func(subject, refresh string, generation int) map[string]string {
				claims := map[string]interface{}{"sub": subject, "iat": 1700000000 + generation}
				if tc.workspace != "" {
					claims["https://api.openai.com/auth"] = map[string]interface{}{"chatgpt_account_id": tc.workspace}
				}
				token := discoveryJWT(t, claims)
				name := "auth.json"
				if tc.tool == "gemini" {
					name = "oauth_creds.json"
				}
				return map[string]string{name: fmt.Sprintf(`{"access_token":%q,"refresh_token":%q,"id_token":%q}`, token, refresh, token)}
			}
			v, fs, _ := discoveryFixture(t, tc.tool, files("alice", "first-refresh", 1))
			writeSwitchProfile(t, v, tc.tool, "candidate", files(tc.secondSubject, tc.secondRefresh, 2))
			first, err := CaptureLiveIdentity(fs)
			if err != nil {
				t.Fatal(err)
			}
			second, err := v.CaptureProfileIdentity(fs, "candidate")
			if err != nil {
				t.Fatal(err)
			}
			if first.SameAccount(second) != tc.match {
				t.Fatalf("rotated owner match = %v", first.SameAccount(second))
			}
		})
	}
}

func TestSwitchExcludesAccountBeforePreservingOrInstalling(t *testing.T) {
	for _, tool := range []string{"codex", "gemini"} {
		t.Run(tool, func(t *testing.T) {
			v, fs, liveDir, prior, target := switchRecoveryFixture(t, tool)
			exhausted, err := v.CaptureProfileIdentity(fs, "target")
			if err != nil {
				t.Fatal(err)
			}
			writeSwitchProfile(t, v, tool, "renamed", target)
			result, err := v.Switch(fs, "renamed", SwitchOptions{BackupMode: "always", PreserveOriginal: true, ExcludedIdentities: []*AccountIdentity{exhausted}})
			if err == nil || !strings.Contains(err.Error(), "already attempted") {
				t.Fatalf("excluded switch = %+v, %v", result, err)
			}
			if result.RestoreStarted || result.AutoBackup != "" || result.OriginalBackup || result.InstalledIdentity != nil {
				t.Fatalf("excluded alias caused a mutation: %+v", result)
			}
			for name, want := range prior {
				if readFixtureFile(t, filepath.Join(liveDir, name)) != want {
					t.Fatal("excluded alias changed the native login")
				}
			}
			profiles, err := v.List(tool)
			if err != nil || len(profiles) != 3 {
				t.Fatalf("exclusion created a recovery profile: %v, %v", profiles, err)
			}
		})
	}
}

func TestSwitchExpectedIncomingRejectsChangedGrantBeforeMutation(t *testing.T) {
	for _, tool := range []string{"codex", "gemini"} {
		for _, mutation := range []string{"replacement", "renewal"} {
			t.Run(tool+"/"+mutation, func(t *testing.T) {
				v, fs, liveDir, prior, target := switchRecoveryFixture(t, tool)
				measured, err := v.CaptureProfileIdentity(fs, "target")
				if err != nil || measured == nil {
					t.Fatalf("capture measured target: %v", err)
				}
				changed := prior
				if mutation == "renewal" {
					changed = make(map[string]string, len(target))
					for name, data := range target {
						changed[name] = strings.ReplaceAll(data, "synthetic-target", "synthetic-renewed")
					}
				}
				writeSwitchProfile(t, v, tool, "target", changed)
				current, err := v.CaptureProfileIdentity(fs, "target")
				if err != nil || current == nil || measured.SameCredential(current) || measured.SameAccount(current) != (mutation == "renewal") {
					t.Fatalf("fixture did not change the expected account or grant: %v", err)
				}
				result, err := v.Switch(fs, "target", SwitchOptions{
					BackupMode: "always", PreserveOriginal: true, ExpectedIncoming: measured,
				})
				if err == nil || !strings.Contains(err.Error(), "incoming credential changed") || result == nil {
					t.Fatalf("changed grant inherited measured eligibility: %+v, %v", result, err)
				}
				if result.RestoreStarted || result.KeptLive || result.AutoBackup != "" || result.OriginalBackup || result.ResnapshottedProfile != "" || result.InstalledIdentity != nil {
					t.Fatalf("stale quota caused a preservation or activation mutation: %+v", result)
				}
				for name, want := range prior {
					if readFixtureFile(t, filepath.Join(liveDir, name)) != want || readFixtureFile(t, v.BackupPath(tool, "original", name)) != want {
						t.Fatalf("rejected switch changed the outgoing %s", name)
					}
				}
				for name, want := range changed {
					if readFixtureFile(t, v.BackupPath(tool, "target", name)) != want {
						t.Fatalf("rejected switch changed the incoming %s", name)
					}
				}
				if profiles, err := v.List(tool); err != nil || !reflect.DeepEqual(profiles, []string{"original", "target"}) {
					t.Fatalf("rejected switch created recovery profiles: %v, %v", profiles, err)
				}
				// A fresh measurement of the actual saved grant can authorize it.
				result, err = v.Switch(fs, "target", SwitchOptions{ExpectedIncoming: current})
				if err != nil || result == nil || !result.InstalledIdentity.SameCredential(current) {
					t.Fatalf("current measured grant could not activate: %+v, %v", result, err)
				}
			})
		}
	}
}

func TestSwitchInstalledIdentityDescribesKeptLiveGrant(t *testing.T) {
	old := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	saved := selectedSwitchFiles(t, "codex", "", "same@example.com", old)
	live := selectedSwitchFiles(t, "codex", "", "same@example.com", old.Add(time.Hour))
	saved["auth.json"] = strings.ReplaceAll(saved["auth.json"], "synthetic-shared-refresh", "old-refresh")
	v, fs, livePath := setupCodexRestore(t, []byte(saved["auth.json"]), []byte(live["auth.json"]))
	actual, err := CaptureLiveIdentity(fs)
	if err != nil {
		t.Fatal(err)
	}
	incoming, err := v.CaptureProfileIdentity(fs, "acct")
	if err != nil {
		t.Fatal(err)
	}
	if actual.SameAccount(incoming) {
		t.Fatal("fixture must lack enough owner proof to equate different grants")
	}
	result, err := v.Switch(fs, "acct", SwitchOptions{BackupMode: "always", ExcludedIdentities: []*AccountIdentity{actual}})
	if err == nil || result.RestoreStarted || result.InstalledIdentity != nil || result.AutoBackup != "" {
		t.Fatalf("kept exhausted live grant was not refused: %+v, %v", result, err)
	}
	if readFixtureFile(t, livePath) != live["auth.json"] {
		t.Fatal("refused kept-live account changed")
	}
	result, err = v.Switch(fs, "acct", SwitchOptions{BackupMode: "always", PreserveOriginal: true, ExpectedIncoming: incoming})
	if err == nil || !strings.Contains(err.Error(), "measured incoming account") || result.RestoreStarted || result.KeptLive || result.InstalledIdentity != nil || result.AutoBackup != "" || result.OriginalBackup {
		t.Fatalf("same display email lent quota to an unproven kept-live account: %+v, %v", result, err)
	}
	if readFixtureFile(t, livePath) != live["auth.json"] || readFixtureFile(t, v.BackupPath("codex", "acct", "auth.json")) != saved["auth.json"] {
		t.Fatal("refusing an unproven kept-live account changed credentials")
	}
	result, err = v.Switch(fs, "acct", SwitchOptions{})
	if err != nil || !result.KeptLive || !result.InstalledIdentity.SameAccount(actual) || result.InstalledIdentity.SameAccount(incoming) {
		t.Fatalf("kept-live identity described the stale saved grant: %+v, %v", result, err)
	}
}

func TestSwitchInstalledIdentityUsesCapturedFileTarget(t *testing.T) {
	for _, tc := range []struct{ tool, target, live string }{
		{"codex", `{"access_token":"synthetic-target","refresh_token":"target-refresh"}`, `{"access_token":"synthetic-original","refresh_token":"original-refresh"}`},
		{"grok", `{"access_token":"synthetic-target","refresh_token":"target-refresh"}`, `{"access_token":"synthetic-original","refresh_token":"original-refresh"}`},
		{"opencode", `{"openai":{"type":"api","key":"synthetic-target"}}`, `{"openai":{"type":"api","key":"synthetic-original"}}`},
		{"cursor", `{"apiKey":"synthetic-target"}`, `{"apiKey":"synthetic-original"}`},
	} {
		for _, emptyLive := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/empty=%v", tc.tool, emptyLive), func(t *testing.T) {
				initial := map[string]string{"auth.json": tc.live}
				if emptyLive {
					initial = nil
				}
				v, fs, liveDir := discoveryFixture(t, tc.tool, initial)
				writeSwitchProfile(t, v, tc.tool, "acct", map[string]string{"auth.json": tc.target})
				expected, err := v.CaptureProfileIdentity(fs, "acct")
				if err != nil {
					t.Fatal(err)
				}
				result, err := v.Switch(fs, "acct", SwitchOptions{})
				if err != nil || !result.InstalledIdentity.SameAccount(expected) || result.Recovery != nil {
					t.Fatalf("ordinary activation failed to capture installed target: %+v, %v", result, err)
				}
				if readFixtureFile(t, filepath.Join(liveDir, "auth.json")) != tc.target {
					t.Fatal("activation did not install selected bytes")
				}
				writeFixtureFile(t, v.BackupPath(tc.tool, "acct", "auth.json"), `{"access_token":"later-replacement"}`)
				if !result.InstalledIdentity.SameAccount(expected) {
					t.Fatal("installed observation changed after source replacement")
				}
			})
		}
	}
}

func TestHasAuthFilesReadOnlyFileSources(t *testing.T) {
	for _, tc := range []struct {
		name      string
		tool      string
		files     map[string]string
		directory string
		want      bool
	}{
		{name: "Claude helper without OAuth file", tool: "claude", files: map[string]string{"settings.json": `{"apiKeyHelper":"get-test-key"}`}, want: true},
		{name: "Claude policy is not auth", tool: "claude", files: map[string]string{"settings.json": `{"model":"opus"}`}},
		{name: "Claude empty primary overrides helper", tool: "claude", files: map[string]string{claudeCredentialsFile: `{}`, "settings.json": `{"apiKeyHelper":"get-test-key"}`}},
		{name: "Claude malformed optional settings", tool: "claude", files: map[string]string{claudeCredentialsFile: keychainCreds("live"), "settings.json": `{"env":null}`}},
		{name: "Cursor config-only keychain metadata", tool: "cursor", files: map[string]string{"cli-config.json": `{"authInfo":{"email":"cursor@example.com"}}`}, want: true},
		{name: "Cursor config-only policy", tool: "cursor", files: map[string]string{"cli-config.json": `{"model":"default"}`}},
		{name: "Cursor empty metadata", tool: "cursor", files: map[string]string{"cli-config.json": `{"authInfo":{}}`}},
		{name: "Cursor empty primary blocks metadata", tool: "cursor", files: map[string]string{"auth.json": `{}`, "cli-config.json": `{"authInfo":{"email":"old@example.com"}}`}},
		{name: "Cursor malformed primary blocks metadata", tool: "cursor", files: map[string]string{"auth.json": `{`, "cli-config.json": `{"authInfo":{"email":"old@example.com"}}`}},
		{name: "Cursor malformed access token", tool: "cursor", files: map[string]string{"auth.json": `{"accessToken":3}`}},
		{name: "Cursor refresh token alone", tool: "cursor", files: map[string]string{"auth.json": `{"refreshToken":"refresh"}`}},
		{name: "Cursor API key with null access slot", tool: "cursor", files: map[string]string{"auth.json": `{"apiKey":"synthetic-key","accessToken":null}`}, want: true},
		{name: "Cursor nonregular primary blocks metadata", tool: "cursor", directory: "auth.json", files: map[string]string{"cli-config.json": `{"authInfo":{"email":"old@example.com"}}`}},
		{name: "Codex credential", tool: "codex", files: map[string]string{"auth.json": `{"access_token":"synthetic-access"}`}, want: true},
		{name: "Codex empty credential", tool: "codex", files: map[string]string{"auth.json": "  \n"}},
		{name: "Codex nonregular source", tool: "codex", directory: "auth.json"},
		{name: "Grok credential", tool: "grok", files: map[string]string{"auth.json": `{"access_token":"synthetic-access"}`}, want: true},
		{name: "Grok config alone", tool: "grok", files: map[string]string{"config.toml": "model = 'grok'"}},
		{name: "OpenCode credential", tool: "opencode", files: map[string]string{"auth.json": `{"provider":{"key":"synthetic-key"}}`}, want: true},
		{name: "Gemini OAuth without settings", tool: "gemini", files: map[string]string{"oauth_creds.json": `{"access_token":"synthetic-access"}`}, want: true},
		{name: "Gemini empty sources", tool: "gemini", files: map[string]string{"settings.json": "", "oauth_creds.json": ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("CAAM_KEYCHAIN", "0")
			fs := AuthFileSet{Tool: tc.tool}
			add := func(name string, required bool) {
				fs.Files = append(fs.Files, AuthFileSpec{Tool: tc.tool, Path: filepath.Join(root, name), Required: required})
			}
			switch tc.tool {
			case "claude":
				add(claudeCredentialsFile, true)
				add("settings.json", false)
				fs.AllowOptionalOnly = true
			case "cursor":
				add("cli-config.json", false)
				add("auth.json", false)
				fs.AllowOptionalOnly = true
			case "gemini":
				add("settings.json", true)
				add("oauth_creds.json", false)
				fs.AllowOptionalOnly = true
			default:
				add("auth.json", true)
				if tc.tool == "grok" {
					add("config.toml", false)
				}
			}
			for name, data := range tc.files {
				writeFixtureFile(t, filepath.Join(root, name), data)
			}
			if tc.directory != "" {
				if err := os.Mkdir(filepath.Join(root, tc.directory), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if got := HasAuthFilesReadOnly(fs); got != tc.want {
				t.Fatalf("read-only presence = %v, want %v", got, tc.want)
			}
			for name, data := range tc.files {
				if got := readFixtureFile(t, filepath.Join(root, name)); got != data {
					t.Fatalf("read-only presence changed %s", name)
				}
			}
		})
	}
}

func TestClaudeProtectedActivationNeverRepairsRecoveryEvidence(t *testing.T) {
	for _, entry := range []string{"switch", "restore"} {
		for _, name := range []string{"_original", "_backup_historical"} {
			t.Run(entry+"/"+name, func(t *testing.T) {
				f := newClaudeRotationFixture(t)
				f.writeProfile(name, aliceTeamGen1, aliceSettings(19))
				writeFixtureFile(t, f.profileFile(name, "meta.json"), `{"type":"system","identity":"old-label@example.test"}`)
				f.writeLive(aliceGen1, aliceSettings(20))
				before := make(map[string][]byte)
				infos := make(map[string]os.FileInfo)
				for _, file := range []string{claudeCredentialsFile, claudeSettingsFile, "meta.json"} {
					path := f.profileFile(name, file)
					before[file] = readBytes(t, path)
					var err error
					infos[file], err = os.Stat(path)
					if err != nil {
						t.Fatal(err)
					}
				}
				for attempt := 0; attempt < 2; attempt++ {
					var err error
					if entry == "switch" {
						_, err = f.vault.Switch(f.fileSet, name, SwitchOptions{BackupMode: "never"})
					} else {
						err = f.vault.Restore(f.fileSet, name)
					}
					if err != nil {
						t.Fatalf("verified recovery activation failed: %v", err)
					}
					if readFixtureFile(t, f.liveCreds) != aliceTeamGen1 {
						t.Fatal("recovery activation did not install the selected token")
					}
					for file, expected := range before {
						info, err := os.Stat(f.profileFile(name, file))
						if err != nil || !bytes.Equal(readBytes(t, f.profileFile(name, file)), expected) ||
							!os.SameFile(info, infos[file]) || info.Mode() != infos[file].Mode() || !info.ModTime().Equal(infos[file].ModTime()) {
							t.Fatalf("activation repaired protected recovery evidence in %s: %v", file, err)
						}
					}
				}
			})
		}
	}
}

func TestSwitchPreservesRotatedCodexCredential(t *testing.T) {
	old := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	newer := old.Add(time.Hour)
	target := codexAuthBytes(t, "bob@example.com", old, &old)
	live := codexAuthBytes(t, "alice@example.com", newer, &newer)
	v, fs, livePath := setupCodexRestore(t, target, live)
	writeCodexAuth(t, v.BackupPath("codex", "alice", "auth.json"), "alice@example.com", old, &old)
	metadata := []byte(`{"description":"keep this description","tags":["work"]}`)
	metadataPath := v.BackupPath("codex", "alice", "meta.json")
	if err := os.WriteFile(metadataPath, metadata, 0600); err != nil {
		t.Fatal(err)
	}

	result, err := v.Switch(fs, "acct", SwitchOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if result.PreviousProfile != "alice" || result.ResnapshottedProfile != "alice" || result.AutoBackup != "" || !result.RestoreStarted {
		t.Fatalf("unexpected preservation result: %+v", result)
	}
	if !bytes.Equal(readBytes(t, v.BackupPath("codex", "alice", "auth.json")), live) {
		t.Fatal("outgoing account lost its rotated credential")
	}
	if !bytes.Equal(readBytes(t, metadataPath), metadata) {
		t.Fatal("saving the rotated credential changed user metadata")
	}
	if !bytes.Equal(readBytes(t, livePath), target) {
		t.Fatal("target account was not activated")
	}
}

// Both modes deliberately retain the same OAuth identity. Native selection,
// not the mere presence of that old cache, determines which grant is active.
func selectedSwitchFiles(t *testing.T, tool, key, email string, stamp time.Time) map[string]string {
	t.Helper()
	grant := map[string]interface{}{
		"access_token":  makeCodexJWT(t, email, stamp),
		"id_token":      makeCodexJWT(t, email, stamp),
		"refresh_token": "synthetic-shared-refresh",
	}
	files := make(map[string]string)
	if tool == "codex" {
		auth := map[string]interface{}{"auth_mode": "chatgpt", "tokens": grant, "last_refresh": stamp.Format(time.RFC3339)}
		if key != "" {
			auth["auth_mode"], auth["OPENAI_API_KEY"] = "apikey", key
		}
		data, err := json.Marshal(auth)
		if err != nil {
			t.Fatal(err)
		}
		files["auth.json"] = string(data)
	} else {
		grant["expiry_date"] = stamp.UnixMilli()
		data, err := json.Marshal(grant)
		if err != nil {
			t.Fatal(err)
		}
		files["oauth_creds.json"] = string(data)
		files["settings.json"] = `{"security":{"auth":{"selectedType":"oauth-personal"}}}`
		if key != "" {
			files["settings.json"] = `{"security":{"auth":{"selectedType":"gemini-api-key"}}}`
			files[".env"] = "export GEMINI_API_KEY='" + key + "' # selected grant\n"
		}
	}
	return files
}

func TestSwitchDoesNotOverwriteAnotherSelectedMethod(t *testing.T) {
	old := time.Date(2026, 10, 8, 12, 0, 0, 0, time.UTC)
	for _, tool := range []string{"codex", "gemini"} {
		for _, selectedLive := range []bool{false, true} {
			name := "oauth-live"
			liveKey, savedKey := "", "synthetic-saved-key"
			if selectedLive {
				name, liveKey, savedKey = "key-live", "synthetic-live-key", ""
			}
			t.Run(tool+"/"+name, func(t *testing.T) {
				live := selectedSwitchFiles(t, tool, liveKey, "shared@example.test", old.Add(time.Hour))
				saved := selectedSwitchFiles(t, tool, savedKey, "shared@example.test", old)
				target := selectedSwitchFiles(t, tool, "", "other@example.test", old)
				v, fs, liveDir := discoveryFixture(t, tool, live)
				writeSwitchProfile(t, v, tool, "saved", saved)
				writeSwitchProfile(t, v, tool, "target", target)
				result, err := v.Switch(fs, "target", SwitchOptions{})
				if err != nil || result.ResnapshottedProfile != "" || result.PreviousProfile != "" || result.AutoBackup == "" || !result.RestoreStarted {
					t.Fatalf("unused OAuth claimed ownership of another method: %+v, %v", result, err)
				}
				for file, want := range saved {
					if got := readFixtureFile(t, v.BackupPath(tool, "saved", file)); got != want {
						t.Fatalf("outgoing preservation overwrote saved %s", file)
					}
				}
				for file, want := range live {
					if got := readFixtureFile(t, v.BackupPath(tool, result.AutoBackup, file)); got != want {
						t.Fatalf("outgoing %s was not retained in recovery", file)
					}
				}
				for file, want := range target {
					if got := readFixtureFile(t, filepath.Join(liveDir, file)); got != want {
						t.Fatalf("requested %s was not activated", file)
					}
				}
			})
		}
	}
}

func TestSwitchActivatesSelectedMethodDespiteUnusedOAuthFreshness(t *testing.T) {
	old := time.Date(2026, 10, 8, 12, 0, 0, 0, time.UTC)
	for _, tool := range []string{"codex", "gemini"} {
		for _, tc := range []struct{ name, liveKey, targetKey string }{
			{"oauth-to-key", "", "synthetic-target-key"},
			{"key-to-oauth", "synthetic-live-key", ""},
			{"different-key", "synthetic-live-key", "synthetic-target-key"},
			{"same-key", "synthetic-same-key", "synthetic-same-key"},
		} {
			t.Run(tool+"/"+tc.name, func(t *testing.T) {
				live := selectedSwitchFiles(t, tool, tc.liveKey, "shared@example.test", old.Add(time.Hour))
				target := selectedSwitchFiles(t, tool, tc.targetKey, "shared@example.test", old)
				v, fs, liveDir := discoveryFixture(t, tool, live)
				writeSwitchProfile(t, v, tool, "target", target)
				result, err := v.Switch(fs, "target", SwitchOptions{})
				if err != nil || result.KeptLive || !result.RestoreStarted {
					t.Fatalf("unused OAuth suppressed requested method: %+v, %v", result, err)
				}
				for file, want := range target {
					if got := readFixtureFile(t, filepath.Join(liveDir, file)); got != want {
						t.Fatalf("selected target %s was not restored", file)
					}
				}
			})
		}
	}
}

func TestCurrentProfileMatchesSelectedKeyAcrossUnusedOAuthChurn(t *testing.T) {
	old := time.Date(2026, 10, 8, 12, 0, 0, 0, time.UTC)
	for _, tool := range []string{"codex", "gemini"} {
		t.Run(tool, func(t *testing.T) {
			live := selectedSwitchFiles(t, tool, "synthetic-selected-key", "new-cache@example.test", old.Add(time.Hour))
			v, fs, _ := discoveryFixture(t, tool, live)
			writeSwitchProfile(t, v, tool, "selected", selectedSwitchFiles(t, tool, "synthetic-selected-key", "old-cache@example.test", old))
			writeSwitchProfile(t, v, tool, "other-key", selectedSwitchFiles(t, tool, "synthetic-other-key", "new-cache@example.test", old.Add(time.Hour)))
			writeSwitchProfile(t, v, tool, "oauth", selectedSwitchFiles(t, tool, "", "new-cache@example.test", old.Add(time.Hour)))
			owner, err := v.CurrentProfile(fs)
			if err != nil || owner != "selected" {
				t.Fatalf("current profile follows unused cache rather than selected key: %q, %v", owner, err)
			}
		})
	}
}

func TestSwitchGeminiSelectedKeyIgnoresMalformedUnusedCache(t *testing.T) {
	old := time.Date(2026, 10, 8, 12, 0, 0, 0, time.UTC)
	live := selectedSwitchFiles(t, "gemini", "", "live@example.test", old.Add(time.Hour))
	target := selectedSwitchFiles(t, "gemini", "synthetic-selected-key", "unused@example.test", old)
	target["oauth_creds.json"] = "{"
	v, fs, liveDir := discoveryFixture(t, "gemini", live)
	writeSwitchProfile(t, v, "gemini", "target", target)
	result, err := v.Switch(fs, "target", SwitchOptions{})
	if err != nil || result.KeptLive || !result.RestoreStarted {
		t.Fatalf("unused malformed cache blocked a complete selected key: %+v, %v", result, err)
	}
	for file, want := range target {
		if got := readFixtureFile(t, filepath.Join(liveDir, file)); got != want {
			t.Fatalf("selected target %s was not restored", file)
		}
	}
}

func TestSwitchRetainsGenuineOAuthFreshnessProtection(t *testing.T) {
	old := time.Date(2026, 10, 8, 12, 0, 0, 0, time.UTC)
	for _, tool := range []string{"codex", "gemini"} {
		t.Run(tool, func(t *testing.T) {
			live := selectedSwitchFiles(t, tool, "", "shared@example.test", old.Add(time.Hour))
			v, fs, liveDir := discoveryFixture(t, tool, live)
			writeSwitchProfile(t, v, tool, "target", selectedSwitchFiles(t, tool, "", "shared@example.test", old))
			result, err := v.Switch(fs, "target", SwitchOptions{})
			if err != nil || !result.KeptLive || result.RestoreStarted {
				t.Fatalf("same-OAuth freshness protection was lost: %+v, %v", result, err)
			}
			for file, want := range live {
				if got := readFixtureFile(t, filepath.Join(liveDir, file)); got != want {
					t.Fatalf("newer native %s was replaced", file)
				}
			}
		})
	}
}

func TestSwitchRejectsSelectedKeyMissingItsCredential(t *testing.T) {
	old := time.Date(2026, 10, 8, 12, 0, 0, 0, time.UTC)
	for _, tool := range []string{"codex", "gemini"} {
		t.Run(tool, func(t *testing.T) {
			live := selectedSwitchFiles(t, tool, "", "live@example.test", old)
			target := selectedSwitchFiles(t, tool, "synthetic-key", "live@example.test", old)
			if tool == "codex" {
				var auth map[string]interface{}
				if err := json.Unmarshal([]byte(target["auth.json"]), &auth); err != nil {
					t.Fatal(err)
				}
				delete(auth, "OPENAI_API_KEY")
				data, err := json.Marshal(auth)
				if err != nil {
					t.Fatal(err)
				}
				target["auth.json"] = string(data)
			} else {
				delete(target, ".env")
			}
			v, fs, liveDir := discoveryFixture(t, tool, live)
			writeSwitchProfile(t, v, tool, "target", target)
			result, err := v.Switch(fs, "target", SwitchOptions{BackupMode: "always", PreserveOriginal: true})
			if err == nil || result.KeptLive || result.RestoreStarted || result.AutoBackup != "" || result.OriginalBackup {
				t.Fatalf("missing selected key borrowed unused OAuth: %+v, %v", result, err)
			}
			for file, want := range live {
				if got := readFixtureFile(t, filepath.Join(liveDir, file)); got != want {
					t.Fatalf("rejected target changed native %s", file)
				}
			}
		})
	}
}

func TestSwitchPreservesRotatedClaudeCredential(t *testing.T) {
	f := newClaudeRotationFixture(t)
	f.writeProfile("alice", aliceGen1, aliceSettings(1))
	f.writeProfile("bob", bobGen1, bobSettings(1))
	f.writeProfile("_backup_exact", aliceGen2, aliceSettings(9))
	f.writeLive(aliceGen2, aliceSettings(9))
	settingsBefore := readJSONMap(t, f.profileFile("alice", claudeSettingsFile))

	result, err := f.vault.Switch(f.fileSet, "bob", SwitchOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if result.PreviousProfile != "alice" || result.ResnapshottedProfile != "alice" || result.AutoBackup == "" {
		t.Fatalf("named owner should receive rotated auth despite a matching system backup: %+v", result)
	}
	if got := readFixtureFile(t, f.profileFile("alice", claudeCredentialsFile)); got != aliceGen2 {
		t.Fatal("outgoing Claude credential was not saved")
	}
	if got := readJSONMap(t, f.profileFile("alice", claudeSettingsFile)); !reflect.DeepEqual(got, settingsBefore) {
		t.Fatal("credential preservation changed saved Claude settings")
	}
	var expectedSettings map[string]interface{}
	if err := json.Unmarshal([]byte(aliceSettings(9)), &expectedSettings); err != nil {
		t.Fatal(err)
	}
	if got := readJSONMap(t, f.profileFile(result.AutoBackup, claudeSettingsFile)); !reflect.DeepEqual(got, expectedSettings) {
		t.Fatal("changed auxiliary files were not preserved in the recovery snapshot")
	}
	if got := readFixtureFile(t, f.liveCreds); got != bobGen1 {
		t.Fatal("target Claude credential was not activated")
	}
}

func TestSwitchPreservesNativeGrokCredential(t *testing.T) {
	old := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	makeAuth := func(id, access string, expiry time.Time) []byte {
		data, err := json.Marshal(map[string]interface{}{
			"https://auth.x.ai::client": map[string]interface{}{
				"user_id": id, "email": id + "@example.com", "access_token": access,
				"refresh_token": "synthetic-refresh-" + access, "expires_at": expiry.Format(time.RFC3339),
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	v, fs, livePath := setupCodexRestore(t, makeAuth("bob", "bob-old", old), makeAuth("alice", "alice-new", old.Add(time.Hour)))
	// Reuse the isolated fileset fixture with the native Grok parser.
	fs.Tool = "grok"
	for i := range fs.Files {
		fs.Files[i].Tool = "grok"
	}
	for name, data := range map[string][]byte{"acct": makeAuth("bob", "bob-old", old), "alice": makeAuth("alice", "alice-old", old)} {
		path := v.BackupPath("grok", name, "auth.json")
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	live := readBytes(t, livePath)
	result, err := v.Switch(fs, "acct", SwitchOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if result.ResnapshottedProfile != "alice" || !bytes.Equal(readBytes(t, v.BackupPath("grok", "alice", "auth.json")), live) {
		t.Fatalf("native Grok rotation was not preserved: %+v", result)
	}
}

func TestSwitchCreatesUniqueImmutableRecoverySnapshots(t *testing.T) {
	target := []byte(`{"access_token":"synthetic-target"}`)
	live := []byte(`{"access_token":"synthetic-unsaved-one"}`)
	v, fs, livePath := setupCodexRestore(t, target, live)
	first, err := v.Switch(fs, "acct", SwitchOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(first.AutoBackup, "_backup_") || first.PreviousProfile != "" {
		t.Fatalf("unknown live login needs a recovery snapshot: %+v", first)
	}
	firstPath := v.BackupPath("codex", first.AutoBackup, "auth.json")
	if !bytes.Equal(readBytes(t, firstPath), live) {
		t.Fatal("backup did not preserve exact outgoing credential bytes")
	}
	if err := os.WriteFile(livePath, []byte(`{"access_token":"synthetic-unsaved-two"}`), 0600); err != nil {
		t.Fatal(err)
	}
	second, err := v.Switch(fs, "acct", SwitchOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if second.AutoBackup == first.AutoBackup || second.AutoBackup == "" {
		t.Fatal("successive switches reused a system snapshot name")
	}
	if !bytes.Equal(readBytes(t, firstPath), live) {
		t.Fatal("a later switch overwrote immutable recovery material")
	}
	var meta map[string]interface{}
	if err := json.Unmarshal(readBytes(t, v.BackupPath("codex", first.AutoBackup, "meta.json")), &meta); err != nil {
		t.Fatal(err)
	}
	if meta["type"] != "system" || meta["created_by"] != "auto" {
		t.Fatalf("recovery metadata is not a system backup: %v", meta)
	}
	if err := v.Backup(fs, first.AutoBackup); err == nil {
		t.Fatal("recovery snapshot can be overwritten through Backup")
	}
}

func TestSwitchRejectsIncomingBeforePreservation(t *testing.T) {
	for _, malformed := range []string{"{", "null", `[]`, `"not an auth object"`} {
		t.Run(malformed, func(t *testing.T) {
			live := []byte(`{"access_token":"synthetic-current"}`)
			v, fs, livePath := setupCodexRestore(t, []byte(malformed), live)
			result, err := v.Switch(fs, "acct", SwitchOptions{BackupMode: "always", PreserveOriginal: true})
			if err == nil || result.RestoreStarted || result.AutoBackup != "" || result.OriginalBackup {
				t.Fatalf("invalid incoming data must fail before any preservation: result=%+v, err=%v", result, err)
			}
			if !bytes.Equal(readBytes(t, livePath), live) {
				t.Fatal("invalid target modified the live login")
			}
			profiles, err := v.List("codex")
			if err != nil || len(profiles) != 1 || profiles[0] != "acct" {
				t.Fatalf("invalid target changed the vault: %v, %v", profiles, err)
			}
		})
	}

	t.Run("malformed Claude settings", func(t *testing.T) {
		f := newClaudeRotationFixture(t)
		f.writeProfile("bob", bobGen1, `{"env":null}`)
		f.writeLive(aliceGen2, aliceSettings(9))
		if _, err := f.vault.Switch(f.fileSet, "bob", SwitchOptions{BackupMode: "always", PreserveOriginal: true}); err == nil {
			t.Fatal("malformed target settings should fail")
		}
		if got := readFixtureFile(t, f.liveCreds); got != aliceGen2 {
			t.Fatal("malformed settings changed the live credential")
		}
		profiles, err := f.vault.List("claude")
		if err != nil || len(profiles) != 1 {
			t.Fatalf("malformed settings caused backup side effects: %v, %v", profiles, err)
		}
	})
}

func TestSwitchKeepsNewerSameAccountBeforeAnyWrites(t *testing.T) {
	f := newClaudeRotationFixture(t)
	f.writeProfile("alice", aliceGen1, aliceSettings(1))
	f.writeLive(aliceGen2, aliceSettings(9))
	measured, err := f.vault.CaptureProfileIdentity(f.fileSet, "alice")
	if err != nil || measured == nil {
		t.Fatalf("capture measured Claude account: %v", err)
	}
	result, err := f.vault.Switch(f.fileSet, "alice", SwitchOptions{BackupMode: "always", PreserveOriginal: true, ExpectedIncoming: measured})
	if err != nil || !result.KeptLive || result.RestoreStarted || result.AutoBackup != "" || result.OriginalBackup {
		t.Fatalf("same-account stale target should be an untouched success: %+v, %v", result, err)
	}
	if !measured.SameAccount(result.InstalledIdentity) || measured.SameCredential(result.InstalledIdentity) {
		t.Fatal("kept-live result did not describe the proven renewed account")
	}
	if got := readFixtureFile(t, f.liveCreds); got != aliceGen2 {
		t.Fatal("stale activation rolled back native Claude credentials")
	}
	if got := readFixtureFile(t, f.liveSettings); got != aliceSettings(9) {
		t.Fatal("stale activation changed live settings before the freshness guard")
	}
	if got := readFixtureFile(t, f.profileFile("alice", claudeCredentialsFile)); got != aliceGen1 {
		t.Fatal("stale activation rewrote the incoming saved profile")
	}
}

func TestSwitchAccountIDOverridesSharedEmail(t *testing.T) {
	f := newClaudeRotationFixture(t)
	f.writeProfile("alice", aliceGen1, aliceSettings(1))
	f.writeProfile("bob", bobGen1, bobSettings(1))
	// The provider confirms Alice's email belongs to a different account for
	// this token pair. The assertion is independent of mutable local metadata.
	otherCredential := claudeRotationCreds("other-account-access", "other-account-refresh", 2000)
	fingerprint, err := identity.ClaudeCredentialFingerprint([]byte(otherCredential))
	if err != nil {
		t.Fatal(err)
	}
	f.proofs[fingerprint] = &identity.ClaudeIdentityBinding{
		Identity:              identity.Identity{Provider: "claude", AccountID: "other-account", OrganizationID: rotAliceOrg, Email: rotAliceEmail},
		CredentialFingerprint: fingerprint, VerifiedAt: time.Now().UTC(),
	}
	f.writeLive(otherCredential, claudeRotationSettings("other-account", rotAliceEmail, "", 9))
	result, err := f.vault.Switch(f.fileSet, "bob", SwitchOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if result.PreviousProfile != "" || result.ResnapshottedProfile != "" || result.AutoBackup == "" {
		t.Fatalf("conflicting account IDs must produce a separate recovery snapshot: %+v", result)
	}
	if got := readFixtureFile(t, f.profileFile("alice", claudeCredentialsFile)); got != aliceGen1 {
		t.Fatal("shared email overwrote a different account's saved credentials")
	}
}

func TestSwitchDoesNotWeakenNamedCredentials(t *testing.T) {
	for _, test := range []struct {
		name string
		live string
	}{
		{"missing refresh token", claudeRotationCreds("synthetic-incomplete", "", 3000)},
		{"older live token", claudeRotationCreds("synthetic-older", "synthetic-refresh", 500)},
		{"unknown freshness", `{"claudeAiOauth":{"accessToken":"synthetic-unknown","refreshToken":"synthetic-refresh"}}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newClaudeRotationFixture(t)
			f.writeProfile("alice", aliceGen1, aliceSettings(1))
			f.writeProfile("bob", bobGen1, bobSettings(1))
			f.writeLive(test.live, aliceSettings(9))
			result, err := f.vault.Switch(f.fileSet, "bob", SwitchOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if result.ResnapshottedProfile != "" || result.AutoBackup == "" {
				t.Fatalf("unproven live freshness must not update named credentials: %+v", result)
			}
			if got := readFixtureFile(t, f.profileFile("alice", claudeCredentialsFile)); got != aliceGen1 {
				t.Fatal("unproven outgoing credential weakened the named snapshot")
			}
			if got := readFixtureFile(t, f.profileFile(result.AutoBackup, claudeCredentialsFile)); got != test.live {
				t.Fatal("unproven outgoing material was not preserved separately")
			}
		})
	}
}

func TestSwitchBackupModesAndOriginal(t *testing.T) {
	for _, test := range []struct {
		name     string
		opts     SwitchOptions
		wantAuto bool
		wantOrig bool
	}{
		{"default smart", SwitchOptions{}, true, false},
		{"always", SwitchOptions{BackupMode: "always"}, true, false},
		{"never", SwitchOptions{BackupMode: "never"}, false, false},
		{"first activation", SwitchOptions{PreserveOriginal: true}, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			live := []byte(`{"access_token":"synthetic-unsaved"}`)
			v, fs, _ := setupCodexRestore(t, []byte(`{"access_token":"synthetic-target"}`), live)
			result, err := v.Switch(fs, "acct", test.opts)
			if err != nil || (result.AutoBackup != "") != test.wantAuto || result.OriginalBackup != test.wantOrig {
				t.Fatalf("unexpected backup policy outcome: %+v, %v", result, err)
			}
			if test.wantOrig && !bytes.Equal(readBytes(t, v.BackupPath("codex", "_original", "auth.json")), live) {
				t.Fatal("first activation did not preserve the original login")
			}
		})
	}
}

func TestSwitchPreservationFailureLeavesLiveUntouched(t *testing.T) {
	live := []byte(`{"access_token":"synthetic-unsaved"}`)
	v, fs, path := setupCodexRestore(t, []byte(`{"access_token":"synthetic-target"}`), live)
	// A file where the immutable original directory belongs is a deterministic
	// preservation failure, including when the test suite runs as root.
	if err := os.WriteFile(v.ProfilePath("codex", "_original"), []byte("do not replace"), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := v.Switch(fs, "acct", SwitchOptions{PreserveOriginal: true})
	if err == nil || result.RestoreStarted {
		t.Fatalf("failed required preservation must stop activation: %+v, %v", result, err)
	}
	if !bytes.Equal(readBytes(t, path), live) {
		t.Fatal("failed preservation still overwrote the live login")
	}
}

func writeSwitchProfile(t *testing.T, v *Vault, tool, name string, files map[string]string) {
	t.Helper()
	dir := v.ProfilePath(tool, name)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for filename, data := range files {
		if err := os.WriteFile(filepath.Join(dir, filename), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func writeConsumedRenewalFixture(t *testing.T, vault *Vault, tool, client, token string) {
	t.Helper()
	path, err := vault.RenewalReceiptPath(tool, client, token)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(ConsumedRenewalReceipt), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestConsumedRenewalBlocksSelectionSwitchAndRestore(t *testing.T) {
	for _, tool := range []string{"codex", "gemini"} {
		for _, operation := range []string{"selection", "restore", "switch", "handoff"} {
			t.Run(tool+"/"+operation, func(t *testing.T) {
				filename, client := "auth.json", CodexOAuthClientID
				incoming := `{"tokens":{"accessToken":"synthetic-saved-access","refreshToken":"synthetic-consumed"}}`
				live := `{"access_token":"synthetic-independent-access","refresh_token":"synthetic-independent-renewal"}`
				if tool == "gemini" {
					filename, client = "oauth_creds.json", "synthetic-client"
					incoming = `{"accessToken":"synthetic-saved-access","refreshToken":"synthetic-consumed","client_id":"synthetic-client","client_secret":"changed-secret"}`
				}
				v, fs, _ := discoveryFixture(t, tool, map[string]string{filename: live})
				writeSwitchProfile(t, v, tool, "old-alias", map[string]string{filename: incoming})
				writeConsumedRenewalFixture(t, v, tool, client, "synthetic-consumed")
				before, err := CaptureLiveAuth(fs)
				if err != nil {
					t.Fatal(err)
				}
				switch operation {
				case "selection":
					err = v.ValidateProfileForSelection(fs, "old-alias")
				case "restore":
					err = v.Restore(fs, "old-alias")
				default:
					_, err = v.Switch(fs, "old-alias", SwitchOptions{PreserveOriginal: true, CaptureRecovery: operation == "handoff"})
				}
				if !errors.Is(err, ErrConsumedRenewalToken) {
					t.Fatalf("consumed credential was admitted: %v", err)
				}
				if err := before.CheckUnchanged(fs); err != nil {
					t.Fatalf("refused admission changed independent native login: %v", err)
				}
				if got := readFixtureFile(t, v.BackupPath(tool, "old-alias", filename)); got != incoming {
					t.Fatal("refused admission rewrote the recoverable saved source")
				}
				profiles, err := v.List(tool)
				if err != nil || len(profiles) != 1 || profiles[0] != "old-alias" {
					t.Fatalf("refusal created preservation snapshots: %v, %v", profiles, err)
				}
				if _, _, _, err := v.ReadProfileCredential(fs, "old-alias"); err != nil {
					t.Fatalf("receipt blocked passive recovery inspection: %v", err)
				}
			})
		}
	}
}

func TestSelectedAPIKeyIgnoresConsumedUnusedRenewal(t *testing.T) {
	for _, tool := range []string{"codex", "gemini"} {
		t.Run(tool, func(t *testing.T) {
			client := CodexOAuthClientID
			files := map[string]string{"auth.json": `{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-selected-key","tokens":{"access_token":"synthetic-unused","refresh_token":"synthetic-consumed"}}`}
			if tool == "gemini" {
				client = "synthetic-client"
				files = map[string]string{
					"settings.json":    `{"selectedAuthType":"gemini-api-key"}`,
					".env":             "GEMINI_API_KEY=synthetic-selected-key\n",
					"oauth_creds.json": `{"access_token":"synthetic-unused","refresh_token":"synthetic-consumed","client_id":"synthetic-client","client_secret":"synthetic-secret"}`,
				}
			}
			v, fs, _ := discoveryFixture(t, tool, nil)
			writeSwitchProfile(t, v, tool, "selected", files)
			writeConsumedRenewalFixture(t, v, tool, client, "synthetic-consumed")
			if err := v.ValidateProfileForSelection(fs, "selected"); err != nil {
				t.Fatalf("unused renewal blocked selection: %v", err)
			}
			if err := v.Restore(fs, "selected"); err != nil {
				t.Fatalf("unused renewal blocked restore: %v", err)
			}
			current, err := CaptureLiveAuth(fs)
			if err != nil {
				t.Fatal(err)
			}
			if err := current.CheckRenewal(v); err != nil {
				t.Fatalf("unused renewal blocked native key: %v", err)
			}
		})
	}
}

func TestConsumedSavedRenewalKeepsOnlyAnUnconsumedNewerNativeGrant(t *testing.T) {
	for _, operation := range []string{"restore", "switch"} {
		t.Run(operation, func(t *testing.T) {
			old := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
			newer := old.Add(time.Hour)
			saved := codexAuthBytes(t, "synthetic@example.invalid", old, &old)
			live := codexAuthBytes(t, "synthetic@example.invalid", newer, &newer)
			vault, fileSet, livePath := setupCodexRestore(t, saved, live)
			prior, err := ParseCodexCredential(saved)
			if err != nil {
				t.Fatal(err)
			}
			current, err := ParseCodexCredential(live)
			if err != nil {
				t.Fatal(err)
			}
			writeConsumedRenewalFixture(t, vault, "codex", CodexOAuthClientID, prior.RefreshToken)
			activate := func() error {
				if operation == "restore" {
					return vault.Restore(fileSet, "acct")
				}
				result, err := vault.Switch(fileSet, "acct", SwitchOptions{})
				if err == nil && !result.KeptLive {
					t.Fatal("newer native grant was not retained")
				}
				return err
			}
			if err := activate(); err != nil {
				t.Fatalf("spent saved predecessor blocked the usable native successor: %v", err)
			}
			if !bytes.Equal(readBytes(t, livePath), live) || !bytes.Equal(readBytes(t, vault.BackupPath("codex", "acct", "auth.json")), saved) {
				t.Fatal("keep-newer-native activation changed either credential generation")
			}
			writeConsumedRenewalFixture(t, vault, "codex", CodexOAuthClientID, current.RefreshToken)
			if err := activate(); !errors.Is(err, ErrConsumedRenewalToken) {
				t.Fatalf("freshness overrode the native grant's own consumed receipt: %v", err)
			}
			if !bytes.Equal(readBytes(t, livePath), live) {
				t.Fatal("refused native admission changed the current login")
			}
		})
	}
}

func TestNativePublicationRechecksOnlyTheInstalledRenewal(t *testing.T) {
	for _, tool := range []string{"codex", "gemini"} {
		t.Run(tool, func(t *testing.T) {
			filename, client := "auth.json", CodexOAuthClientID
			incoming := `{"access_token":"synthetic-incoming","refresh_token":"synthetic-target-renewal"}`
			live := `{"access_token":"synthetic-outgoing","refresh_token":"synthetic-prior-renewal"}`
			if tool == "gemini" {
				filename, client = "oauth_creds.json", "synthetic-client"
				incoming = `{"access_token":"synthetic-incoming","refresh_token":"synthetic-target-renewal","client_id":"synthetic-client","client_secret":"synthetic-secret"}`
				live = `{"access_token":"synthetic-outgoing","refresh_token":"synthetic-prior-renewal","client_id":"synthetic-client","client_secret":"synthetic-secret"}`
			}
			v, fs, _ := discoveryFixture(t, tool, map[string]string{filename: live})
			writeSwitchProfile(t, v, tool, "target", map[string]string{filename: incoming})
			writeSwitchProfile(t, v, tool, "outgoing", map[string]string{filename: live})
			writeConsumedRenewalFixture(t, v, tool, client, "synthetic-prior-renewal")
			// A consumed outgoing grant is still legitimate preservation evidence.
			result, err := v.Switch(fs, "target", SwitchOptions{CaptureRecovery: true})
			if err != nil || result.Recovery == nil {
				t.Fatalf("outgoing receipt blocked a usable target: %v", err)
			}
			installed, err := CaptureLiveAuth(fs)
			if err != nil {
				t.Fatal(err)
			}
			if err := v.RecoverSwitch(fs, result.Recovery); !errors.Is(err, ErrConsumedRenewalToken) {
				t.Fatalf("recovery reinstalled a consumed predecessor: %v", err)
			}
			if err := installed.CheckUnchanged(fs); err != nil {
				t.Fatal("refused recovery changed the usable installed account")
			}
			// Receipt creation after capture must stop even a final guarded write.
			// The target snapshot intentionally retains outgoing account metadata;
			// admission must inspect its actual overlaid publication bytes.
			later := switchState{files: map[string][]byte{filename: []byte(strings.ReplaceAll(incoming, "synthetic-target-renewal", "synthetic-later-renewal"))}}
			later.identify(fs)
			after, err := switchTargetSnapshot(fs, installed.state, later)
			if err != nil {
				t.Fatal(err)
			}
			checks := 0
			err = v.WithMutationLock(func() error {
				return v.publishSelectedSwitch(fs, installed, after, func() error {
					checks++
					if checks == 3 {
						writeConsumedRenewalFixture(t, v, tool, client, "synthetic-later-renewal")
					}
					return nil
				})
			})
			if !errors.Is(err, ErrConsumedRenewalToken) || checks < 3 {
				t.Fatalf("late receipt was ignored: checks=%d err=%v", checks, err)
			}
			if err := installed.CheckUnchanged(fs); err != nil {
				t.Fatalf("late receipt refusal changed native files: %v", err)
			}
		})
	}
}

func TestSwitchPreservesEveryCredentialSource(t *testing.T) {
	for _, test := range []struct {
		name     string
		tool     string
		required string
		live     map[string]string
		saved    map[string]string
		target   map[string]string
	}{
		{
			name: "agy authoritative token", tool: "agy", required: "antigravity-oauth-token",
			live:   map[string]string{"antigravity-oauth-token": "new-native-token", "oauth_creds.json": `{"access_token":"shared-cache"}`},
			saved:  map[string]string{"antigravity-oauth-token": "old-native-token", "oauth_creds.json": `{"access_token":"shared-cache"}`},
			target: map[string]string{"antigravity-oauth-token": "target-native-token", "oauth_creds.json": `{"access_token":"target-cache"}`},
		},
		{
			name: "gemini optional API key only", tool: "gemini", required: "settings.json",
			live:   map[string]string{".env": "GEMINI_API_KEY=synthetic-unsaved"},
			target: map[string]string{".env": "GEMINI_API_KEY=synthetic-target"},
		},
		{
			name: "gemini independently changed secondary credential", tool: "gemini", required: "settings.json",
			live:   map[string]string{"settings.json": `{}`, "oauth_creds.json": `{"access_token":"unchanged-oauth"}`, ".env": "GEMINI_API_KEY=synthetic-new"},
			saved:  map[string]string{"settings.json": `{}`, "oauth_creds.json": `{"access_token":"unchanged-oauth"}`, ".env": "GEMINI_API_KEY=synthetic-old"},
			target: map[string]string{"settings.json": `{}`, "oauth_creds.json": `{"access_token":"target-oauth"}`, ".env": "GEMINI_API_KEY=synthetic-target"},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			base := t.TempDir()
			v := NewVault(filepath.Join(base, "vault"))
			liveDir := filepath.Join(base, "live")
			if err := os.Mkdir(liveDir, 0700); err != nil {
				t.Fatal(err)
			}
			fs := AuthFileSet{Tool: test.tool, AllowOptionalOnly: true}
			names := map[string]bool{test.required: true}
			for name := range test.target {
				names[name] = true
			}
			for name := range test.live {
				names[name] = true
			}
			for name := range names {
				fs.Files = append(fs.Files, AuthFileSpec{Tool: test.tool, Path: filepath.Join(liveDir, name), Required: name == test.required})
			}
			for name, data := range test.live {
				if err := os.WriteFile(filepath.Join(liveDir, name), []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			writeSwitchProfile(t, v, test.tool, "target", test.target)
			if test.saved != nil {
				writeSwitchProfile(t, v, test.tool, "saved", test.saved)
			}
			result, err := v.Switch(fs, "target", SwitchOptions{})
			if err != nil || result.AutoBackup == "" || result.KeptLive {
				t.Fatalf("unsaved credentials require a recovery snapshot: %+v, %v", result, err)
			}
			for name, want := range test.live {
				if got := readFixtureFile(t, v.BackupPath(test.tool, result.AutoBackup, name)); got != want {
					t.Fatalf("live %s was not preserved", name)
				}
			}
			for name, want := range test.target {
				if got := readFixtureFile(t, filepath.Join(liveDir, name)); got != want {
					t.Fatalf("target %s was not activated", name)
				}
			}
		})
	}
}

func TestSwitchRestoresSettingsWithIdenticalCredential(t *testing.T) {
	base := t.TempDir()
	v := NewVault(filepath.Join(base, "vault"))
	liveDir := filepath.Join(base, "live")
	if err := os.Mkdir(liveDir, 0700); err != nil {
		t.Fatal(err)
	}
	fs := AuthFileSet{Tool: "gemini", Files: []AuthFileSpec{
		{Path: filepath.Join(liveDir, "settings.json"), Required: true},
		{Path: filepath.Join(liveDir, "oauth_creds.json")},
	}}
	writeFixtureFile(t, fs.Files[0].Path, `{"model":"live-model"}`)
	writeFixtureFile(t, fs.Files[1].Path, `{"access_token":"same-token"}`)
	writeSwitchProfile(t, v, "gemini", "target", map[string]string{
		"settings.json": `{"model":"target-model"}`, "oauth_creds.json": `{"access_token":"same-token"}`,
	})
	result, err := v.Switch(fs, "target", SwitchOptions{})
	if err != nil || result.KeptLive || !result.RestoreStarted {
		t.Fatalf("identical credentials must not suppress a settings switch: %+v, %v", result, err)
	}
	if got := readFixtureFile(t, fs.Files[0].Path); got != `{"model":"target-model"}` {
		t.Fatal("requested settings were not restored")
	}
}

func TestSwitchRetentionKeepsCurrentRecoveryAfterClockRollback(t *testing.T) {
	live := []byte(`{"access_token":"synthetic-unsaved"}`)
	v, fs, _ := setupCodexRestore(t, []byte(`{"access_token":"synthetic-target"}`), live)
	writeSwitchProfile(t, v, "codex", "_backup_99991231_235959", map[string]string{"auth.json": `{"access_token":"future-backup"}`})
	result, err := v.Switch(fs, "acct", SwitchOptions{MaxAutoBackups: 1})
	if err != nil || result.AutoBackup == "" {
		t.Fatalf("switch failed: %+v, %v", result, err)
	}
	if !bytes.Equal(readBytes(t, v.BackupPath("codex", result.AutoBackup, "auth.json")), live) {
		t.Fatal("retention deleted the recovery material needed by this switch")
	}
	profiles, err := v.List("codex")
	if err != nil || len(profiles) != 2 {
		t.Fatalf("retention should keep the target and current recovery: %v, %v", profiles, err)
	}
}

func TestSwitchReadsKeychainWithoutMirroringBeforeStaleGuard(t *testing.T) {
	f := newKeychainFixture(t)
	account := identity.Identity{AccountID: rotAliceUUID, OrganizationID: rotAliceOrg, Email: rotAliceEmail}
	setClaudeFixtureIdentities(t, f.vault, map[string]identity.Identity{aliceGen1: account, aliceGen2: account})
	f.storeToken(aliceGen2)
	writeFixtureFile(t, f.statePath, aliceSettings(9))
	writeSwitchProfile(t, f.vault, "claude", "alice", map[string]string{
		claudeCredentialsFile: aliceGen1, claudeSettingsFile: aliceSettings(1),
	})
	// Previously verified generations survive restart without materializing
	// a file mirror or calling the provider during read-only owner detection.
	for path, credentials := range map[string]string{
		filepath.Join(filepath.Dir(f.credPath), identity.ClaudeIdentityCacheFile): aliceGen2,
		f.vault.BackupPath("claude", "alice", "meta.json"):                        aliceGen1,
	} {
		binding, err := f.vault.ClaudeIdentityVerifier(context.Background(), []byte(credentials))
		if err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(map[string]interface{}{"claude_identity": binding})
		if err != nil {
			t.Fatal(err)
		}
		writeFixtureFile(t, path, string(data))
	}
	owner, err := f.vault.CurrentProfile(f.fileSet)
	if err != nil || owner != "alice" {
		t.Fatalf("read-only owner = %q, %v", owner, err)
	}
	result, err := f.vault.Switch(f.fileSet, "alice", SwitchOptions{BackupMode: "always", PreserveOriginal: true})
	if err != nil || !result.KeptLive || result.AutoBackup != "" {
		t.Fatalf("newer keychain credential must be retained: %+v, %v", result, err)
	}
	if _, err := os.Stat(f.credPath); !os.IsNotExist(err) {
		t.Fatalf("read-only owner/freshness check created a keychain mirror: %v", err)
	}
	if got, ok := f.storedToken(); !ok || got != aliceGen2 {
		t.Fatal("same-account activation changed the authoritative keychain")
	}
}

func TestSwitchRestoreFailureNamesRecoveryCopy(t *testing.T) {
	f := newKeychainFixture(t)
	setClaudeFixtureIdentities(t, f.vault, map[string]identity.Identity{
		aliceGen2: {AccountID: rotAliceUUID, OrganizationID: rotAliceOrg},
		bobGen1:   {AccountID: rotBobUUID, OrganizationID: rotAliceOrg},
	})
	f.storeToken(aliceGen2)
	writeFixtureFile(t, f.statePath, aliceSettings(9))
	writeSwitchProfile(t, f.vault, "claude", "bob", map[string]string{
		claudeCredentialsFile: bobGen1, claudeSettingsFile: bobSettings(1),
	})
	// Delegate reads to the normal fake keychain, but fail the native write
	// after Restore has already applied files. No real keychain is involved.
	t.Setenv("CAAM_TEST_SECURITY_READER", os.Getenv("CAAM_KEYCHAIN_BIN"))
	wrapper := filepath.Join(t.TempDir(), "security-fail-write")
	script := "#!/bin/sh\nif [ \"$1\" = add-generic-password ]; then\n  echo 'security: write refused' >&2\n  exit 1\nfi\nexec \"$CAAM_TEST_SECURITY_READER\" \"$@\"\n"
	if err := os.WriteFile(wrapper, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CAAM_KEYCHAIN_BIN", wrapper)
	result, err := f.vault.Switch(f.fileSet, "bob", SwitchOptions{})
	if err == nil || !result.RestoreStarted || result.AutoBackup == "" || !strings.Contains(err.Error(), "claude/"+result.AutoBackup) {
		t.Fatalf("restore failure omitted its recovery reference: %+v, %v", result, err)
	}
	if got := readFixtureFile(t, f.vault.BackupPath("claude", result.AutoBackup, claudeCredentialsFile)); got != aliceGen2 {
		t.Fatal("restore failure lost the outgoing keychain credential")
	}
}

func TestSwitchRequiresExpectedLiveGeneration(t *testing.T) {
	for _, changedFile := range []string{"", "auth.json", "config.toml"} {
		name := changedFile
		if name == "" {
			name = "matching capture"
		}
		t.Run(name, func(t *testing.T) {
			t.Setenv("CAAM_KEYCHAIN", "0")
			live := map[string]string{
				"auth.json":   "{\"access_token\":\"synthetic-outgoing\"}",
				"config.toml": "model = 'grok-original'\n",
			}
			target := map[string]string{
				"auth.json":   "{\"access_token\":\"synthetic-target\"}",
				"config.toml": "model = 'grok-target'\n",
			}
			v, fs, liveDir := discoveryFixture(t, "grok", live)
			writeSwitchProfile(t, v, "grok", "target", target)
			expected, err := CaptureLiveAuth(fs)
			if err != nil {
				t.Fatal(err)
			}
			if changedFile != "" {
				replacement := "{\"access_token\":\"synthetic-independent\"}"
				if changedFile == "config.toml" {
					replacement = "model = 'grok-independent'\n"
				}
				writeFixtureFile(t, filepath.Join(liveDir, changedFile), replacement)
				live[changedFile] = replacement
			}
			result, err := v.Switch(fs, "target", SwitchOptions{ExpectedLive: expected})
			if changedFile == "" {
				if err != nil || !result.RestoreStarted {
					t.Fatalf("matching capture blocked switching: %+v, %v", result, err)
				}
				for file, want := range target {
					if got := readFixtureFile(t, filepath.Join(liveDir, file)); got != want {
						t.Fatalf("matching capture did not activate %s", file)
					}
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "native authentication changed") || result.RestoreStarted {
				t.Fatalf("stale capture authorized a switch: %+v, %v", result, err)
			}
			for file, want := range live {
				if got := readFixtureFile(t, filepath.Join(liveDir, file)); got != want {
					t.Fatalf("rejected switch changed native %s", file)
				}
			}
			for file, want := range target {
				if got := readFixtureFile(t, v.BackupPath("grok", "target", file)); got != want {
					t.Fatalf("rejected switch changed saved %s", file)
				}
			}
			profiles, err := v.List("grok")
			if err != nil || !reflect.DeepEqual(profiles, []string{"target"}) {
				t.Fatalf("rejected switch published an outgoing snapshot: %v, %v", profiles, err)
			}
		})
	}
}

func TestLiveAuthSnapshotBindsHiddenMirrorAndKeychainPresence(t *testing.T) {
	t.Run("same grant with different serialization", func(t *testing.T) {
		f := newKeychainFixture(t)
		f.storeToken(aliceGen1)
		var pretty bytes.Buffer
		if err := json.Indent(&pretty, []byte(aliceGen1), "", "  "); err != nil {
			t.Fatal(err)
		}
		writeFixtureFile(t, f.credPath, pretty.String())
		snapshot, err := CaptureLiveAuth(f.fileSet)
		if err != nil {
			t.Fatal(err)
		}
		if err := snapshot.Validate(); err != nil {
			t.Fatalf("serialization differences falsely imply another grant: %v", err)
		}
	})
	t.Run("mirror changes beneath unchanged authority", func(t *testing.T) {
		f := newKeychainFixture(t)
		f.storeToken(aliceGen1)
		writeFixtureFile(t, f.credPath, aliceGen1)
		expected, err := CaptureLiveAuth(f.fileSet)
		if err != nil {
			t.Fatal(err)
		}
		if err := expected.Validate(); err != nil {
			t.Fatalf("matching mirror is a valid captured login: %v", err)
		}
		writeFixtureFile(t, f.credPath, aliceGen2)
		if err := expected.CheckUnchanged(f.fileSet); err == nil {
			t.Fatal("unchanged selected keychain concealed a replaced native mirror")
		}
		if err := f.vault.BackupWithOptions(f.fileSet, "must-not-publish", BackupOptions{ExpectedLive: expected}); err == nil {
			t.Fatal("stale hidden mirror authorized snapshot publication")
		}
		if _, err := os.Stat(f.vault.ProfilePath("claude", "must-not-publish")); !os.IsNotExist(err) {
			t.Fatalf("guarded snapshot was published: %v", err)
		}
		if got := readFixtureFile(t, f.credPath); got != aliceGen2 {
			t.Fatal("rejected capture changed the independently replaced mirror")
		}
		conflicting, err := CaptureLiveAuth(f.fileSet)
		if err != nil {
			t.Fatal(err)
		}
		if err := conflicting.Validate(); err == nil || !strings.Contains(err.Error(), "mirror differs") {
			t.Fatalf("enrollment accepted a divergent grant it cannot preserve: %v", err)
		}
	})
	t.Run("same credential gains keychain authority", func(t *testing.T) {
		f := newKeychainFixture(t)
		if err := clearClaudeKeychain(f.fileSet); err != nil {
			t.Fatal(err)
		}
		writeFixtureFile(t, f.credPath, aliceGen1)
		expected, err := CaptureLiveAuth(f.fileSet)
		if err != nil {
			t.Fatal(err)
		}
		f.storeToken(aliceGen1)
		if err := expected.CheckUnchanged(f.fileSet); err == nil {
			t.Fatal("a newly selected keychain authority must change the capture")
		}
	})
}

func TestLiveAuthSnapshotValidatesCursorNativeFallback(t *testing.T) {
	for _, tc := range []struct {
		name     string
		files    map[string]string
		wantAuth bool
	}{
		{name: "keychain metadata", files: map[string]string{"cli-config.json": "{\"authInfo\":{\"email\":\"synthetic@example.test\"}}"}, wantAuth: true},
		{name: "policy only", files: map[string]string{"cli-config.json": "{\"model\":\"synthetic-model\"}"}},
		{name: "empty primary blocks stale metadata", files: map[string]string{"auth.json": "{}", "cli-config.json": "{\"authInfo\":{\"email\":\"old@example.test\"}}"}},
		{name: "file credential", files: map[string]string{"auth.json": "{\"apiKey\":\"synthetic-cursor-key\"}"}, wantAuth: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("CAAM_KEYCHAIN", "0")
			_, fs, _ := discoveryFixture(t, "cursor", tc.files)
			snapshot, err := CaptureLiveAuth(fs)
			if err != nil {
				t.Fatal(err)
			}
			if valid := snapshot.Validate() == nil; valid != tc.wantAuth {
				t.Fatalf("captured Cursor credential availability = %v, want %v", valid, tc.wantAuth)
			}
		})
	}
}

func TestGuardedRestoreRejectsMirrorChangeDuringVerification(t *testing.T) {
	f := newKeychainFixture(t)
	setClaudeFixtureIdentities(t, f.vault, map[string]identity.Identity{
		aliceGen1: {AccountID: rotAliceUUID, OrganizationID: rotAliceOrg, Email: rotAliceEmail},
		bobGen1:   {AccountID: rotBobUUID, OrganizationID: rotAliceOrg},
	})
	f.storeToken(bobGen1)
	writeFixtureFile(t, f.credPath, bobGen1)
	writeSwitchProfile(t, f.vault, "claude", "target", map[string]string{claudeCredentialsFile: aliceGen1})
	incoming, err := readSwitchState(f.fileSet, f.vault.ProfilePath("claude", "target"))
	if err != nil {
		t.Fatal(err)
	}
	binding, err := f.vault.ClaudeIdentityVerifier(context.Background(), []byte(aliceGen1))
	if err != nil {
		t.Fatal(err)
	}
	incoming.setClaudeIdentity(binding)
	expected, err := CaptureLiveAuth(f.fileSet)
	if err != nil {
		t.Fatal(err)
	}
	incoming.expectedLive = expected
	verify := f.vault.ClaudeIdentityVerifier
	replaced := false
	f.vault.ClaudeIdentityVerifier = func(ctx context.Context, data []byte) (*identity.ClaudeIdentityBinding, error) {
		if bytes.Equal(data, []byte(bobGen1)) {
			// Simulate a native writer during the inner restore's provider
			// verification. The selected keychain grant stays unchanged.
			writeFixtureFile(t, f.credPath, aliceGen2)
			replaced = true
		}
		return verify(ctx, data)
	}
	err = f.vault.restoreWithClaudeIdentity(f.fileSet, "target", &incoming)
	if !replaced {
		t.Fatal("fixture did not reach inner outgoing verification")
	}
	if err == nil || !strings.Contains(err.Error(), "native authentication changed") {
		t.Fatalf("inner restore accepted a newly replaced mirror: %v", err)
	}
	if got := readFixtureFile(t, f.credPath); got != aliceGen2 {
		t.Fatal("guarded restore mirrored over the independent credential")
	}
	current, readErr := readSwitchState(f.fileSet, "")
	if readErr != nil || !bytes.Equal(current.files[claudeCredentialsFile], []byte(bobGen1)) {
		t.Fatalf("guarded restore changed native keychain authority: %v", readErr)
	}
	if got := readFixtureFile(t, f.vault.BackupPath("claude", "target", claudeCredentialsFile)); got != aliceGen1 {
		t.Fatal("guarded restore changed the saved target")
	}
}

func TestCurrentProfileLegacyClaudeUsesCredentialMaterial(t *testing.T) {
	const saved = `{"sessionKey":"synthetic-legacy-session","oauthAccount":{"emailAddress":"old@example.test"},"model":"saved-model"}`
	for _, tc := range []struct {
		name      string
		live      string
		duplicate bool
		want      string
	}{
		{
			name: "restored JSON serialization",
			live: "{\n  \"sessionKey\": \"synthetic-legacy-session\",\n  \"oauthAccount\": {\"emailAddress\": \"old@example.test\"},\n  \"model\": \"saved-model\"\n}\n",
			want: "existing-account",
		},
		{
			name: "shared policy and unverified labels drift",
			live: `{"model":"live-model","sessionKey":"synthetic-legacy-session","oauthAccount":{"emailAddress":"unverified@example.test"},"projects":{"/repo":{"allowedTools":["Read"]}}}`,
			want: "existing-account",
		},
		{
			name: "matching labels cannot substitute another grant",
			live: `{"sessionKey":"synthetic-other-session","oauthAccount":{"emailAddress":"old@example.test"},"model":"saved-model"}`,
		},
		{
			name: "labels and policy without credentials",
			live: `{"oauthAccount":{"emailAddress":"old@example.test"},"model":"saved-model"}`,
		},
		{
			name:      "duplicate grants are ambiguous despite different policy",
			live:      `{"sessionKey":"synthetic-legacy-session","model":"live-model"}`,
			duplicate: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("CAAM_KEYCHAIN", "0")
			v, fs, liveDir := discoveryFixture(t, "claude", map[string]string{claudeSettingsFile: saved})
			writeSwitchProfile(t, v, "claude", "existing-account", map[string]string{claudeSettingsFile: saved})
			writeSwitchProfile(t, v, "claude", "_auto_backup_previous", map[string]string{claudeSettingsFile: saved})
			if tc.duplicate {
				writeSwitchProfile(t, v, "claude", "another-account", map[string]string{claudeSettingsFile: `{"sessionKey":"synthetic-legacy-session","model":"other-model"}`})
			}
			before, err := CaptureLiveAuth(fs)
			if err != nil {
				t.Fatal(err)
			}
			livePath := filepath.Join(liveDir, claudeSettingsFile)
			writeFixtureFile(t, livePath, tc.live)
			owner, err := v.CurrentProfile(fs)
			if err != nil || owner != tc.want {
				t.Fatalf("legacy owner = %q, want %q: %v", owner, tc.want, err)
			}
			if got := readFixtureFile(t, livePath); got != tc.live {
				t.Fatal("ownership detection changed native state")
			}
			if got := readFixtureFile(t, v.BackupPath("claude", "existing-account", claudeSettingsFile)); got != saved {
				t.Fatal("ownership detection rewrote the saved profile")
			}
			if err := before.CheckUnchanged(fs); err == nil {
				t.Fatal("semantic ownership matching weakened the raw generation fence")
			}
		})
	}
}

func switchRecoveryFixture(t *testing.T, tool string) (*Vault, AuthFileSet, string, map[string]string, map[string]string) {
	t.Helper()
	root := t.TempDir()
	liveDir := filepath.Join(root, "native")
	if err := os.MkdirAll(liveDir, 0700); err != nil {
		t.Fatal(err)
	}
	v := NewVault(filepath.Join(root, "vault"))
	fs := AuthFileSet{Tool: tool}
	add := func(name string, required bool) {
		fs.Files = append(fs.Files, AuthFileSpec{Tool: tool, Path: filepath.Join(liveDir, name), Required: required})
	}
	prior := map[string]string{
		"auth.json": `{"tokens":{"access_token":"synthetic-original","refresh_token":"original-refresh","account_id":"original"}}`,
	}
	target := map[string]string{
		"auth.json": `{"tokens":{"access_token":"synthetic-target","refresh_token":"target-refresh","account_id":"target"}}`,
	}
	if tool == "gemini" {
		fs.AllowOptionalOnly = true
		add("settings.json", true)
		add("oauth_creds.json", false)
		add(".env", false)
		prior = map[string]string{
			"settings.json":    `{"selectedAuthType":"oauth-personal","theme":"original"}`,
			"oauth_creds.json": `{"access_token":"synthetic-original","refresh_token":"original-refresh","email":"original@example.com"}`,
		}
		target = map[string]string{
			"settings.json":    `{"selectedAuthType":"oauth-personal","theme":"original","projectId":"target-project"}`,
			"oauth_creds.json": `{"access_token":"synthetic-target","refresh_token":"target-refresh","email":"target@example.com"}`,
			".env":             "GEMINI_API_KEY=synthetic-target-key\n",
		}
	} else {
		add("auth.json", true)
	}
	for name, data := range prior {
		writeFixtureFile(t, filepath.Join(liveDir, name), data)
	}
	writeSwitchProfile(t, v, tool, "original", prior)
	writeSwitchProfile(t, v, tool, "target", target)
	return v, fs, liveDir, prior, target
}

func TestCapturedAccountDoesNotFollowNativeLogin(t *testing.T) {
	_, files, liveDir, prior, target := switchRecoveryFixture(t, "codex")
	captured, err := CaptureLiveAuth(files)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(liveDir, "auth.json")
	writeFixtureFile(t, path, target["auth.json"])
	transient, err := CaptureLiveIdentity(files)
	if err != nil || transient == nil || captured.MatchesAccount(transient) {
		t.Fatalf("a transient native login matched the captured account: %v", err)
	}
	writeFixtureFile(t, path, prior["auth.json"])
	original, err := CaptureLiveIdentity(files)
	if err != nil || !captured.MatchesAccount(original) || captured.MatchesAccount(transient) {
		t.Fatalf("returning to the original account rebound the capture: %v", err)
	}
}

func TestSwitchRecoveryRestoresExactNativeState(t *testing.T) {
	var missing *SwitchRecovery
	if missing.PreviousIdentity() != nil || (&SwitchRecovery{}).PreviousIdentity() != nil {
		t.Fatal("empty recovery reported an account identity")
	}
	for _, tool := range []string{"codex", "gemini"} {
		for _, mode := range []string{"smart", "always", "never"} {
			t.Run(tool+"/"+mode, func(t *testing.T) {
				v, fs, liveDir, prior, target := switchRecoveryFixture(t, tool)
				previousIdentity, err := CaptureLiveIdentity(fs)
				if err != nil || previousIdentity == nil {
					t.Fatalf("capture outgoing identity: %v", err)
				}
				result, err := v.Switch(fs, "target", SwitchOptions{BackupMode: mode, CaptureRecovery: true})
				if err != nil || result.Recovery == nil || !result.RestoreStarted {
					t.Fatalf("switch did not prepare recovery: %v", err)
				}
				if !result.Recovery.PreviousIdentity().SameAccount(previousIdentity) || result.Recovery.PreviousIdentity().SameAccount(result.InstalledIdentity) {
					t.Fatal("recovery identity followed the installed login instead of the captured predecessor")
				}
				for name, want := range target {
					if got := readFixtureFile(t, filepath.Join(liveDir, name)); got != want {
						t.Fatalf("switch did not publish captured %s", name)
					}
				}
				data, err := json.Marshal(result)
				if err != nil || bytes.Contains(data, []byte("synthetic-")) || bytes.Contains(data, []byte("Recovery")) {
					t.Fatal("switch result serialized recovery credentials")
				}
				if err := v.RecoverSwitch(fs, result.Recovery); err != nil {
					t.Fatal(err)
				}
				for _, spec := range fs.Files {
					name := filepath.Base(spec.Path)
					if want, existed := prior[name]; existed {
						if got := readFixtureFile(t, spec.Path); got != want {
							t.Fatalf("recovery changed original %s", name)
						}
					} else if _, err := os.Stat(spec.Path); !os.IsNotExist(err) {
						t.Fatalf("recovery did not restore absence of %s: %v", name, err)
					}
				}
				owner, err := v.CurrentProfile(fs)
				if err != nil || owner != "original" {
					t.Fatalf("recovered owner = %q, %v", owner, err)
				}
				if err := v.RecoverSwitch(fs, result.Recovery); err == nil {
					t.Fatal("a consumed recovery reused the old installed generation")
				}
			})
		}
	}
}

func TestSwitchRecoveryRejectsChangedGeneration(t *testing.T) {
	for _, tool := range []string{"codex", "gemini"} {
		for _, change := range []string{"native credential", "same account renewal", "saved predecessor", "saved target", "saved recovery", "native absence", "native optional"} {
			if tool == "codex" && change == "native optional" {
				continue
			}
			t.Run(tool+"/"+change, func(t *testing.T) {
				v, fs, liveDir, _, target := switchRecoveryFixture(t, tool)
				result, err := v.Switch(fs, "target", SwitchOptions{BackupMode: "always", CaptureRecovery: true})
				if err != nil || result.Recovery == nil || result.AutoBackup == "" {
					t.Fatalf("switch did not prepare recovery: %v", err)
				}
				primary := "auth.json"
				if tool == "gemini" {
					primary = "oauth_creds.json"
				}
				path := filepath.Join(liveDir, primary)
				replacement := strings.ReplaceAll(target[primary], "target", "independent")
				switch change {
				case "same account renewal":
					replacement = strings.ReplaceAll(target[primary], "synthetic-target", "synthetic-renewed-target")
				case "saved predecessor":
					path = v.BackupPath(tool, "original", primary)
				case "saved target":
					path = v.BackupPath(tool, "target", primary)
				case "saved recovery":
					path = v.BackupPath(tool, result.AutoBackup, primary)
				case "native optional":
					path = filepath.Join(liveDir, ".env")
					replacement = "GEMINI_API_KEY=independent-optional-key\n"
				case "native absence":
					if err := os.Rename(path, filepath.Join(liveDir, "moved-credential.json")); err != nil {
						t.Fatal(err)
					}
				}
				if change != "native absence" {
					writeFixtureFile(t, path, replacement)
				}
				observed, err := CaptureLiveAuth(fs)
				if err != nil {
					t.Fatal(err)
				}
				for attempt := 0; attempt < 2; attempt++ {
					if err := v.RecoverSwitch(fs, result.Recovery); err == nil {
						t.Fatal("changed generation authorized automatic recovery")
					}
					if err := observed.CheckUnchanged(fs); err != nil {
						t.Fatalf("refused recovery changed native authentication: %v", err)
					}
				}
				if change != "native absence" && readFixtureFile(t, path) != replacement {
					t.Fatal("recovery overwrote the independent replacement")
				}
			})
		}
	}
}

func TestGuardedHandoffPublicationRejectsChangedSources(t *testing.T) {
	for _, source := range []string{"native", "saved target"} {
		for _, checkpoint := range []int{2, 3, 4} {
			name := source + "/before first write"
			if checkpoint == 3 {
				name = source + "/before first rename"
			} else if checkpoint == 4 {
				name = source + "/between writes"
			}
			t.Run(name, func(t *testing.T) {
				v, fs, liveDir, prior, target := switchRecoveryFixture(t, "gemini")
				live, err := readSwitchState(fs, "")
				if err != nil {
					t.Fatal(err)
				}
				incoming, err := readSwitchState(fs, v.ProfilePath("gemini", "target"))
				if err != nil {
					t.Fatal(err)
				}
				saved, err := readSwitchState(fs, v.ProfilePath("gemini", "original"))
				if err != nil {
					t.Fatal(err)
				}
				recovery, err := v.prepareSwitchRecovery(fs, live, incoming, "target", "original", &saved, "")
				if err != nil {
					t.Fatal(err)
				}
				primary := filepath.Join(liveDir, "oauth_creds.json")
				path := primary
				if source == "saved target" {
					path = v.BackupPath("gemini", "target", "oauth_creds.json")
				}
				replacement := strings.ReplaceAll(target["oauth_creds.json"], "target", "independent")
				checks := 0
				err = v.WithMutationLock(func() error {
					return publishGuardedSwitch(fs, recovery.previous, recovery.installed, func() error {
						checks++
						if checks == checkpoint {
							writeFixtureFile(t, path, replacement)
						}
						return recovery.checkProfiles(v, fs)
					})
				})
				if err == nil {
					t.Fatal("changed source did not stop captured publication")
				}
				wantPrimary := prior["oauth_creds.json"]
				if source == "native" {
					wantPrimary = replacement
				}
				if got := readFixtureFile(t, primary); got != wantPrimary {
					t.Fatal("publication adopted or overwrote a replaced credential")
				}
				wantSettings := prior["settings.json"]
				if checkpoint == 4 {
					wantSettings = target["settings.json"]
				}
				if got := readFixtureFile(t, filepath.Join(liveDir, "settings.json")); got != wantSettings {
					t.Fatal("publication did not stop at the changed generation")
				}
				if _, err := os.Stat(filepath.Join(liveDir, ".env")); !os.IsNotExist(err) {
					t.Fatal("publication continued past a changed source")
				}
			})
		}
	}
}

func TestSwitchRecoveryRejectsDifferentSelection(t *testing.T) {
	v, fs, liveDir, _, target := switchRecoveryFixture(t, "codex")
	result, err := v.Switch(fs, "target", SwitchOptions{CaptureRecovery: true})
	if err != nil || result.Recovery == nil {
		t.Fatalf("switch did not prepare recovery: %v", err)
	}
	other := NewVault(filepath.Join(t.TempDir(), "other-vault"))
	if err := other.RecoverSwitch(fs, result.Recovery); err == nil {
		t.Fatal("another vault accepted the recovery")
	}
	changed := fs
	changed.Files = append([]AuthFileSpec(nil), fs.Files...)
	changed.Files[0].Path = filepath.Join(t.TempDir(), "other-auth.json")
	if err := v.RecoverSwitch(changed, result.Recovery); err == nil {
		t.Fatal("different native paths accepted the recovery")
	}
	if got := readFixtureFile(t, filepath.Join(liveDir, "auth.json")); got != target["auth.json"] {
		t.Fatal("refused recovery changed the selected native account")
	}
}

func TestGeminiEnrollmentRecoveryRefusesChangedSources(t *testing.T) {
	for _, change := range []string{"post-login files", "saved predecessor"} {
		t.Run(change, func(t *testing.T) {
			v, fs, liveDir, _, enrolled := switchRecoveryFixture(t, "gemini")
			previous, err := CaptureLiveAuth(fs)
			if err != nil {
				t.Fatal(err)
			}
			for name, data := range enrolled {
				writeFixtureFile(t, filepath.Join(liveDir, name), data)
			}
			observed, err := CaptureLiveAuth(fs)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(liveDir, "oauth_creds.json")
			if change == "saved predecessor" {
				path = v.BackupPath("gemini", "original", "oauth_creds.json")
			}
			writeFixtureFile(t, path, `{"access_token":"synthetic-independent","refresh_token":"independent-refresh"}`)
			changed, err := CaptureLiveAuth(fs)
			if err != nil {
				t.Fatal(err)
			}
			backup, err := v.RecoverGeminiEnrollment(fs, previous, observed, "original")
			if err == nil || backup != "" {
				t.Fatalf("recovery accepted a changed source or made a backup: %q, %v", backup, err)
			}
			if err := changed.CheckUnchanged(fs); err != nil {
				t.Fatalf("refusal changed native files: %v", err)
			}
		})
	}
}

func TestGeminiActivationReplacesCredentialSelection(t *testing.T) {
	keyProfile := map[string]string{
		"settings.json": `{"security":{"auth":{"selectedType":"gemini-api-key"}}}`,
		".env":          "GEMINI_API_KEY=synthetic-key-account\n",
	}
	oauthProfile := map[string]string{
		"oauth_creds.json": `{"access_token":"synthetic-oauth-account","refresh_token":"synthetic-oauth-refresh"}`,
	}
	for _, operation := range []string{"restore", "activate", "handoff"} {
		for _, direction := range []string{"key to OAuth", "OAuth to key"} {
			t.Run(operation+"/"+direction, func(t *testing.T) {
				home := t.TempDir()
				t.Setenv("GEMINI_HOME", home)
				fs := GeminiAuthFiles()
				v := NewVault(t.TempDir())
				outgoing, incoming := keyProfile, oauthProfile
				if direction == "OAuth to key" {
					outgoing, incoming = oauthProfile, keyProfile
				}
				for name, data := range outgoing {
					writeFixtureFile(t, filepath.Join(home, name), data)
				}
				writeSwitchProfile(t, v, "gemini", "outgoing", outgoing)
				writeSwitchProfile(t, v, "gemini", "incoming", incoming)
				prior, err := CaptureLiveAuth(fs)
				if err != nil {
					t.Fatal(err)
				}
				var result *SwitchResult
				if operation == "restore" {
					err = v.Restore(fs, "incoming")
				} else {
					result, err = v.Switch(fs, "incoming", SwitchOptions{CaptureRecovery: operation == "handoff"})
				}
				if err != nil {
					t.Fatal(err)
				}
				for _, spec := range fs.Files {
					if want, present := incoming[filepath.Base(spec.Path)]; present {
						if got := readFixtureFile(t, spec.Path); got != want {
							t.Fatalf("unexpected contents of %s", filepath.Base(spec.Path))
						}
					} else if _, err := os.Stat(spec.Path); !os.IsNotExist(err) {
						t.Fatalf("outgoing %s survived activation", filepath.Base(spec.Path))
					}
				}
				owner, err := v.CurrentProfile(fs)
				if err != nil || owner != "incoming" {
					t.Fatalf("native owner = %q: %v", owner, err)
				}
				if operation == "handoff" {
					if err := v.RecoverSwitch(fs, result.Recovery); err != nil {
						t.Fatal(err)
					}
					if err := prior.CheckUnchanged(fs); err != nil {
						t.Fatalf("failed handoff did not recover outgoing account: %v", err)
					}
				}
			})
		}
	}
}

func TestGeminiActivationPreservesLocalPreferences(t *testing.T) {
	const localPolicy = `{"theme":"operator","security":{"trust":true,"auth":{"selectedType":"gemini-api-key"}}}`
	const localEnv = "# operator comment\nEDITOR=vim\nexport GEMINI_API_KEY='previous-key'\nGOOGLE_CLOUD_PROJECT=old-project\n"
	const oauth = `{"access_token":"synthetic-access","refresh_token":"synthetic-refresh"}`
	for _, operation := range []string{"restore", "activate", "handoff"} {
		for _, savedPolicy := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/target-documents-%t", operation, savedPolicy), func(t *testing.T) {
				home := t.TempDir()
				t.Setenv("GEMINI_HOME", home)
				fs, v := GeminiAuthFiles(), NewVault(t.TempDir())
				settings, env := filepath.Join(home, "settings.json"), filepath.Join(home, ".env")
				writeFixtureFile(t, settings, localPolicy)
				writeFixtureFile(t, env, localEnv)
				target := map[string]string{"oauth_creds.json": oauth}
				wantEnv := "# operator comment\nEDITOR=vim\n"
				if savedPolicy {
					target["settings.json"] = `{"theme":"old snapshot","security":{"auth":{"selectedType":"oauth-personal"}}}`
					target[".env"] = "EDITOR=nano\nexport GOOGLE_CLOUD_PROJECT='new-project'\n"
					wantEnv += "export GOOGLE_CLOUD_PROJECT='new-project'\n"
				}
				writeSwitchProfile(t, v, "gemini", "target", target)
				var result *SwitchResult
				var err error
				if operation == "restore" {
					err = v.Restore(fs, "target")
				} else {
					result, err = v.Switch(fs, "target", SwitchOptions{CaptureRecovery: operation == "handoff"})
				}
				if err != nil {
					t.Fatal(err)
				}
				raw := readFixtureFile(t, settings)
				var policy struct {
					Theme    string
					Security struct {
						Trust bool
						Auth  struct{ SelectedType string }
					}
				}
				if err := json.Unmarshal([]byte(raw), &policy); err != nil || policy.Theme != "operator" || !policy.Security.Trust {
					t.Fatalf("activation lost local settings: %v", err)
				}
				wantMode := ""
				if savedPolicy {
					wantMode = "oauth-personal"
				}
				if policy.Security.Auth.SelectedType != wantMode || readFixtureFile(t, env) != wantEnv {
					t.Fatal("activation failed to isolate selection and retain unrelated dotenv lines")
				}
				if operation == "handoff" {
					if err := v.RecoverSwitch(fs, result.Recovery); err != nil {
						t.Fatal(err)
					}
					if readFixtureFile(t, settings) != localPolicy || readFixtureFile(t, env) != localEnv {
						t.Fatal("handoff recovery did not restore the original mixed documents")
					}
				}
			})
		}
	}
}

func TestGeminiActivationChecksLocalAuthPolicy(t *testing.T) {
	const keyOnly = `{"security":{"auth":{"enforcedType":"gemini-api-key"}}}`
	const oauthOnly = `{"security":{"auth":{"enforcedType":"oauth-personal"}}}`
	key := map[string][]byte{".env": []byte("GEMINI_API_KEY=synthetic-key\n")}
	oauth := map[string][]byte{"oauth_creds.json": []byte(`{"access_token":"synthetic-token"}`)}
	for _, tc := range []struct {
		name, live string
		target     map[string][]byte
		wantError  bool
	}{
		{"enforced key blocks implicit OAuth", keyOnly, oauth, true},
		{"enforced OAuth blocks implicit key", oauthOnly, key, true},
		{"enforced key accepts implicit key", keyOnly, key, false},
		{"enforced OAuth accepts implicit OAuth", oauthOnly, oauth, false},
		{"null live settings", "null", oauth, true},
		{"null saved settings", oauthOnly, map[string][]byte{"settings.json": []byte("null")}, true},
		{"conflicting key assignments", keyOnly, map[string][]byte{".env": []byte("GEMINI_API_KEY=first\nGEMINI_API_KEY=second\n")}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			live := switchState{files: map[string][]byte{"settings.json": []byte(tc.live)}}
			_, err := switchTargetSnapshot(AuthFileSet{Tool: "gemini"}, live, switchState{files: tc.target})
			if (err != nil) != tc.wantError {
				t.Fatalf("selection policy error = %v, want error = %v", err, tc.wantError)
			}
		})
	}
}
