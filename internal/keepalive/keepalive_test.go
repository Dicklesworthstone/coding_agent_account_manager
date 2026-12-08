package keepalive

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/keychain"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/testutil"
)

var engineNow = time.Date(2026, 10, 6, 20, 0, 0, 0, time.UTC)

func engineAuth(provider string, expiry time.Time, access string) []byte {
	if provider == "claude" {
		return []byte(fmt.Sprintf(`{"claudeAiOauth":{"accessToken":%q,"refreshToken":"test-refresh","expiresAt":%d,"accountId":"test-account","email":"keepalive@example.invalid"}}`, access, expiry.UnixMilli()))
	}
	return []byte(fmt.Sprintf(`{"key":%q,"refresh_token":"test-refresh","expires_at":%q,"user_id":"test-account","email":"keepalive@example.invalid"}`, access, expiry.Format(time.RFC3339)))
}

func engineGrant(t *testing.T, provider string, expiry time.Time) Grant {
	t.Helper()
	home := t.TempDir()
	grant := Grant{Provider: provider, Kind: "host", Home: home, Env: map[string]string{"HOME": home}}
	if provider == "claude" {
		grant.AuthPath = filepath.Join(home, ".claude", ".credentials.json")
		grant.IdentityPath = filepath.Join(home, ".claude.json")
		grant.Scrub = []string{"CLAUDE_CONFIG_DIR"}
	} else {
		grant.AuthPath = filepath.Join(home, ".grok", "auth.json")
		grant.Env["GROK_HOME"] = filepath.Dir(grant.AuthPath)
	}
	if err := os.MkdirAll(filepath.Dir(grant.AuthPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(grant.AuthPath, engineAuth(provider, expiry, "test-access-before"), 0600); err != nil {
		t.Fatal(err)
	}
	if provider == "claude" {
		writeSyncBinding(t, grant.AuthPath, engineAuth(provider, expiry, "test-access-before"),
			AccountIdentity{AccountID: "test-account", OrganizationID: "test-organization", Email: "keepalive@example.invalid"}, true)
	}
	grant = inspectGrant(grant, []string{filepath.Join(home, "vault")})
	if grant.BlockedReason != "" {
		t.Fatalf("fixture grant blocked: %s", grant.BlockedReason)
	}
	return grant
}

func engineCLI(t *testing.T, script string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake native CLI uses a POSIX shell")
	}
	path := filepath.Join(t.TempDir(), "fake-native")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nset -eu\n"+script+"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	return path
}

func engineOptions(t *testing.T, provider, bin string) Options {
	t.Helper()
	opts := Options{StateDir: filepath.Join(t.TempDir(), "state"), Now: func() time.Time { return engineNow }, Timeout: 3 * time.Second}
	if provider == "claude" {
		opts.ClaudeBin = bin
	} else {
		opts.GrokBin = bin
	}
	return opts
}

func runEngine(t *testing.T, grant Grant, opts Options) Result {
	t.Helper()
	results, err := Run(context.Background(), []Grant{grant}, opts)
	if err != nil || len(results) != 1 {
		t.Fatalf("Run returned %d results, error %v", len(results), err)
	}
	return results[0]
}

type keepaliveIdentityTransport func(*http.Request) (*http.Response, error)

func (f keepaliveIdentityTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestRunClaudeVerificationBindsCapturedTokensAndCachesOffline(t *testing.T) {
	for _, behavior := range []string{"success", "endpoint unavailable", "concurrent replacement"} {
		t.Run(behavior, func(t *testing.T) {
			now := time.Now().UTC().Truncate(time.Second)
			grant := engineGrant(t, "claude", now.Add(6*time.Hour))
			// Simulate a native refresh: the old proof no longer binds either
			// token pair even though the old local account label remains.
			current := engineAuth("claude", now.Add(6*time.Hour), "rotated-access")
			writeSyncFile(t, grant.AuthPath, current)
			grant = inspectGrant(Grant{Provider: "claude", Kind: "host", Home: grant.Home, AuthPath: grant.AuthPath,
				IdentityPath: grant.IdentityPath, Env: grant.Env}, nil)
			opts := engineOptions(t, "claude", filepath.Join(t.TempDir(), "must-not-run"))
			opts.Now = func() time.Time { return now }
			calls, synchronized := 0, 0
			opts.IdentityClient = &http.Client{Transport: keepaliveIdentityTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				if req.URL.Scheme != "https" || req.URL.Host != "api.anthropic.com" || req.URL.Path != "/api/oauth/profile" || req.Header.Get("Authorization") != "Bearer rotated-access" {
					t.Error("verification did not use the captured access token at the fixed provider endpoint")
				}
				if behavior == "endpoint unavailable" {
					return nil, errors.New("transport diagnostic with rotated-access and test-refresh")
				}
				if behavior == "concurrent replacement" {
					writeSyncFile(t, grant.AuthPath, engineAuth("claude", now.Add(7*time.Hour), "other-organization"))
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"account":{"uuid":"test-account","email":"keepalive@example.invalid"},"organization":{"uuid":"team-organization","name":"Team"}}`)), Header: make(http.Header)}, nil
			})}
			opts.AfterRenew = func(_ context.Context, _ Grant, snapshot CredentialSnapshot) ([]SyncResult, error) {
				synchronized++
				if snapshot.claudeIdentity == nil || snapshot.Identity.OrganizationID != "team-organization" || !snapshot.claudeIdentity.MatchesCredentials(current) {
					t.Fatal("synchronization received an unbound organization identity")
				}
				return nil, nil
			}
			result := runEngine(t, grant, opts)
			if !result.Success || result.Attempted || calls != 1 {
				t.Fatalf("identity-only synchronization unexpectedly ran a native command: %+v, calls=%d", result, calls)
			}
			if behavior == "success" {
				if synchronized != 1 {
					t.Fatal("verified exact token pair did not reach synchronization")
				}
				// A new discovery simulates a process restart; it must use the
				// persisted proof even with the endpoint now unavailable.
				grant = inspectGrant(Grant{Provider: "claude", Kind: "host", Home: grant.Home, AuthPath: grant.AuthPath,
					IdentityPath: grant.IdentityPath, Env: grant.Env}, nil)
				opts.IdentityClient.Transport = keepaliveIdentityTransport(func(*http.Request) (*http.Response, error) {
					t.Fatal("cached identity introduced an unnecessary online dependency")
					return nil, nil
				})
				result = runEngine(t, grant, opts)
				if !result.Success || synchronized != 2 {
					t.Fatalf("restart lost verified identity: %+v", result)
				}
			} else if synchronized != 0 || len(result.Sync) != 1 || result.Sync[0].Status != "skipped" {
				t.Fatalf("uncertain identity allowed synchronization: %+v", result)
			}
			encoded, _ := json.Marshal(result)
			if strings.Contains(string(encoded), "rotated-access") || strings.Contains(string(encoded), "test-refresh") {
				t.Fatal("identity verification leaked a credential through diagnostics")
			}
		})
	}
}

func TestRunClaudeRefusesChangedCredentialsBehindStaleMetadata(t *testing.T) {
	grant := engineGrant(t, "claude", engineNow.Add(time.Hour))
	writeSyncFile(t, grant.AuthPath, engineAuth("claude", engineNow.Add(time.Hour), "another-access-token"))
	opts := engineOptions(t, "claude", filepath.Join(t.TempDir(), "must-not-run"))
	result := runEngine(t, grant, opts)
	if result.Attempted || result.Success || result.Reason != "account_changed_since_discovery" {
		t.Fatalf("stale metadata authorized a substituted token: %+v", result)
	}
}

func TestRunClaudeRenewsExpiredBoundTokenBeforeIdentityVerification(t *testing.T) {
	for _, unavailable := range []bool{false, true} {
		t.Run(fmt.Sprintf("endpoint_unavailable=%t", unavailable), func(t *testing.T) {
			now := time.Now().UTC().Truncate(time.Second)
			grant := engineGrant(t, "claude", now.Add(-time.Hour))
			next := filepath.Join(t.TempDir(), "renewed.json")
			writeSyncFile(t, next, engineAuth("claude", now.Add(6*time.Hour), "renewed-active"))
			t.Setenv("CAAM_TEST_RENEWED_CREDENTIAL", next)
			opts := engineOptions(t, "claude", engineCLI(t, `cp "$CAAM_TEST_RENEWED_CREDENTIAL" "$HOME/.claude/.credentials.json"`))
			opts.Now = func() time.Time { return now }
			calls, synchronized := 0, 0
			opts.IdentityClient = &http.Client{Transport: keepaliveIdentityTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				if req.Header.Get("Authorization") != "Bearer renewed-active" {
					t.Fatal("keepalive attempted online verification using the expired token")
				}
				if unavailable {
					return nil, errors.New("endpoint unavailable")
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"account":{"uuid":"test-account","email":"keepalive@example.invalid"},"organization":{"uuid":"test-organization"}}`)), Header: make(http.Header)}, nil
			})}
			opts.AfterRenew = func(context.Context, Grant, CredentialSnapshot) ([]SyncResult, error) {
				synchronized++
				return nil, nil
			}
			result := runEngine(t, grant, opts)
			if !result.Attempted || calls != 1 {
				t.Fatalf("expired bound token could not reach native renewal: %+v, requests=%d", result, calls)
			}
			if unavailable {
				if result.Success || result.Reason != "renewed_identity_unverified" || synchronized != 0 {
					t.Fatalf("unverified rotation reached saved credentials: %+v", result)
				}
			} else if !result.Success || result.Status != "rotated" || synchronized != 1 {
				t.Fatalf("verified native rotation did not complete: %+v", result)
			}
			if string(readSyncFile(t, grant.AuthPath)) != string(readSyncFile(t, next)) {
				t.Fatal("identity verification rewrote the native token generation")
			}
		})
	}
}

func TestRunClaudeKeychainRenewsOnlyTheVerifiedNativeAuthority(t *testing.T) {
	for _, behavior := range []string{"expired bound", "valid unbound", "expired unbound", "unavailable identity", "different organization", "changed before renewal", "changed during verification", "deleted item", "file-only renewal"} {
		t.Run(behavior, func(t *testing.T) {
			now := time.Now().UTC().Truncate(time.Second)
			expires := now.Add(-time.Hour)
			bound := behavior != "valid unbound" && behavior != "expired unbound" && behavior != "changed before renewal"
			if behavior == "valid unbound" || behavior == "changed before renewal" {
				expires = now.Add(time.Hour)
			}
			discovery, items, original := keychainDiscoveryFixture(t, expires, bound)
			grants, err := Discover(context.Background(), discovery)
			if err != nil {
				t.Fatal(err)
			}
			grant := findDiscoveryGrant(t, grants, "host:claude")
			owner := AccountIdentity{AccountID: "keychain-account", OrganizationID: "keychain-organization", Email: "keychain@example.test"}
			renewed := syncCredentialJSON(t, "claude", "renewed-keychain-access", AccountIdentity{}, now.Add(6*time.Hour))
			replaced := syncCredentialJSON(t, "claude", "concurrent-keychain-access", AccountIdentity{}, now.Add(8*time.Hour))
			next := filepath.Join(t.TempDir(), "renewed.json")
			writeSyncFile(t, next, renewed)
			t.Setenv("CAAM_TEST_RENEWED_CREDENTIAL", next)
			script := `cp "$CAAM_TEST_RENEWED_CREDENTIAL" "$CAAM_FAKE_KEYCHAIN_DIR/Claude_Code_credentials.secret"`
			if behavior == "deleted item" {
				// A stale usable file must not rescue an authority the native
				// client removed, even when the client exits successfully.
				writeSyncFile(t, grant.AuthPath, renewed)
				script = `mv "$CAAM_FAKE_KEYCHAIN_DIR/Claude_Code_credentials.secret" "$CAAM_FAKE_KEYCHAIN_DIR/retired.secret"`
			} else if behavior == "file-only renewal" {
				script = `cp "$CAAM_TEST_RENEWED_CREDENTIAL" "$HOME/.claude/.credentials.json"`
			}
			opts := engineOptions(t, "claude", engineCLI(t, script))
			opts.Now = func() time.Time { return now }
			calls, synchronized := 0, 0
			opts.IdentityClient = &http.Client{Transport: keepaliveIdentityTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				access := "Bearer renewed-keychain-access"
				if (behavior == "valid unbound" || behavior == "changed before renewal") && calls == 1 {
					access = "Bearer keychain-access"
				}
				if req.URL.Scheme != "https" || req.URL.Host != "api.anthropic.com" || req.URL.Path != "/api/oauth/profile" || req.Header.Get("Authorization") != access {
					t.Error("identity verification did not use the selected captured keychain token")
				}
				if behavior == "unavailable identity" {
					return nil, errors.New("renewed-keychain-access must never appear in diagnostics")
				}
				if behavior == "changed before renewal" || behavior == "changed during verification" {
					testutil.FakeKeychainStore(t, items, keychain.ClaudeService, keychain.LoginAccount(), string(replaced))
				}
				organization := owner.OrganizationID
				if behavior == "different organization" {
					organization = "another-organization"
				}
				body := fmt.Sprintf(`{"account":{"uuid":%q,"email":%q},"organization":{"uuid":%q}}`, owner.AccountID, owner.Email, organization)
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
			})}
			opts.AfterRenew = func(_ context.Context, _ Grant, snapshot CredentialSnapshot) ([]SyncResult, error) {
				synchronized++
				if !snapshot.Identity.Verified || snapshot.claudeIdentity == nil || !snapshot.claudeIdentity.MatchesCredentials(renewed) || !SameAccount(snapshot.Identity, owner) {
					t.Fatal("synchronization received unverified or unrelated keychain credentials")
				}
				return nil, nil
			}
			result := runEngine(t, grant, opts)
			wantCalls := 1
			switch behavior {
			case "expired bound", "valid unbound":
				if behavior == "valid unbound" {
					wantCalls = 2
				}
				if !result.Attempted || !result.Success || result.Status != "rotated" || synchronized != 1 {
					t.Fatalf("keychain renewal = %+v, syncs=%d", result, synchronized)
				}
				observed, err := ReadCredential(grant)
				if err != nil || observed.claudeIdentity == nil || !observed.Identity.Verified || !SameAccount(observed.Identity, owner) {
					t.Fatalf("renewed keychain proof was not cached: %v", err)
				}
			case "expired unbound":
				wantCalls = 0
				if result.Attempted || result.Success || result.Reason != "source_identity_unverified" || synchronized != 0 {
					t.Fatalf("expired unbound keychain was treated as proven: %+v", result)
				}
			case "unavailable identity":
				if result.Success || result.Reason != "renewed_identity_unverified" || synchronized != 0 {
					t.Fatalf("unverified renewal was published: %+v", result)
				}
			case "different organization":
				if result.Success || result.Reason != "account_changed" || synchronized != 0 {
					t.Fatalf("another organization inherited native ownership: %+v", result)
				}
			case "changed before renewal":
				if result.Attempted || result.Success || result.Reason != "credential_changed_before_renewal" || synchronized != 0 {
					t.Fatalf("changed keychain reached native renewal: %+v", result)
				}
				if _, err := os.Stat(filepath.Join(opts.StateDir, grantKey(grant)+".json")); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("unstarted keychain renewal consumed the minimum interval")
				}
			case "changed during verification":
				if result.Success || result.Reason != "credential_changed_after_renewal" || synchronized != 0 {
					t.Fatalf("verification of stale keychain bytes reached publication: %+v", result)
				}
			case "deleted item":
				wantCalls = 0
				if result.Success || result.Reason != "credential_invalid" || synchronized != 0 {
					t.Fatalf("exit-zero item deletion fell back to a file: %+v", result)
				}
			case "file-only renewal":
				wantCalls = 0
				if result.Success || result.Reason != "still_expired" || synchronized != 0 {
					t.Fatalf("a newer disk mirror impersonated keychain renewal: %+v", result)
				}
			}
			if calls != wantCalls {
				t.Fatalf("identity requests=%d, want %d", calls, wantCalls)
			}
			stored, present := testutil.FakeKeychainRead(t, items, keychain.ClaudeService)
			wantStored := renewed
			if behavior == "expired unbound" || behavior == "file-only renewal" {
				wantStored = original
			}
			if behavior == "changed before renewal" || behavior == "changed during verification" {
				wantStored = replaced
			}
			if behavior == "deleted item" {
				if present {
					t.Fatal("CAAM rewrote the removed native keychain item")
				}
			} else if !present || stored != string(wantStored) {
				t.Fatal("CAAM changed the native client's authoritative keychain generation")
			}
			if behavior == "deleted item" || behavior == "file-only renewal" {
				if string(readSyncFile(t, grant.AuthPath)) != string(renewed) {
					t.Fatal("CAAM changed the independent native disk file")
				}
			} else if _, err := os.Lstat(grant.AuthPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("native keepalive materialized a keychain credential mirror")
			}
			encoded, err := json.Marshal(result)
			if err != nil || strings.Contains(string(encoded), "renewed-keychain-access") || strings.Contains(string(encoded), "synthetic-refresh") {
				t.Fatal("keychain result disclosed credential material")
			}
		})
	}
}

func TestRunClaudeKeychainSharesLockAcrossIndependentStateRoots(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	discovery, _, _ := keychainDiscoveryFixture(t, now.Add(time.Hour), true)
	grants, err := Discover(context.Background(), discovery)
	if err != nil {
		t.Fatal(err)
	}
	grant := findDiscoveryGrant(t, grants, "host:claude")
	control := t.TempDir()
	started, release := filepath.Join(control, "started"), filepath.Join(control, "release")
	t.Setenv("CAAM_KEEPALIVE_STARTED", started)
	t.Setenv("CAAM_KEEPALIVE_RELEASE", release)
	bin := engineCLI(t, `printf started > "$CAAM_KEEPALIVE_STARTED"
while [ ! -f "$CAAM_KEEPALIVE_RELEASE" ]; do sleep 0.01; done`)
	opts := engineOptions(t, "claude", bin)
	opts.Now = func() time.Time { return now }
	t.Cleanup(func() { _ = os.WriteFile(release, []byte("release"), 0600) })
	type outcome struct {
		results []Result
		err     error
	}
	done := make(chan outcome, 1)
	go func() {
		results, err := Run(context.Background(), []Grant{grant}, opts)
		done <- outcome{results, err}
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(started); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("first native keychain renewal did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	other := opts
	other.StateDir = filepath.Join(t.TempDir(), "another-state-root")
	result := runEngine(t, grant, other)
	if result.Attempted || result.Reason != "already_running" {
		t.Fatalf("keychain renewal bypassed its live lock: %+v", result)
	}
	if err := os.WriteFile(release, []byte("release"), 0600); err != nil {
		t.Fatal(err)
	}
	if first := <-done; first.err != nil || len(first.results) != 1 || !first.results[0].Success {
		t.Fatalf("first native keychain renewal = %+v", first)
	}
	if _, err := os.Lstat(grant.AuthPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("concurrent keepalive created a keychain mirror")
	}
}

func TestRunNativeUsesLiveOwnerAndScrubsOverrides(t *testing.T) {
	for _, provider := range []string{"claude", "grok"} {
		t.Run(provider, func(t *testing.T) {
			grant := engineGrant(t, provider, engineNow.Add(-time.Hour))
			capture := filepath.Join(t.TempDir(), "capture")
			next := filepath.Join(t.TempDir(), "next.json")
			if err := os.WriteFile(next, engineAuth(provider, engineNow.Add(6*time.Hour), "test-access-after"), 0600); err != nil {
				t.Fatal(err)
			}
			if provider == "claude" {
				writeSyncBinding(t, next, readSyncFile(t, next), grant.Identity, true)
				t.Setenv("CAAM_KEEPALIVE_NEXT_BINDING", filepath.Join(filepath.Dir(next), identity.ClaudeIdentityCacheFile))
			}
			t.Setenv("CAAM_KEEPALIVE_CAPTURE", capture)
			t.Setenv("CAAM_KEEPALIVE_NEXT", next)
			for _, name := range []string{"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR", "CLAUDE_CODE_USE_BEDROCK", "GROK_AUTH", "GROK_AUTH_PATH", "GROK_API_KEY", "GROK_DEPLOYMENT_KEY", "XAI_API_KEY", "XAI_API_TOKEN"} {
				t.Setenv(name, "test-ambient-credential")
			}
			t.Setenv("GROK_HOME", filepath.Join(t.TempDir(), "wrong-grok"))
			t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(t.TempDir(), "wrong-claude"))
			t.Setenv("CLAUDE_SECURESTORAGE_CONFIG_DIR", filepath.Join(t.TempDir(), "wrong-securestorage"))
			script := `test -z "${ANTHROPIC_API_KEY:-}${ANTHROPIC_AUTH_TOKEN:-}${ANTHROPIC_BASE_URL:-}${CLAUDE_CODE_OAUTH_TOKEN:-}${CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR:-}${CLAUDE_CODE_USE_BEDROCK:-}${GROK_AUTH:-}${GROK_AUTH_PATH:-}${GROK_API_KEY:-}${GROK_DEPLOYMENT_KEY:-}${XAI_API_KEY:-}${XAI_API_TOKEN:-}"
test -z "${CLAUDE_SECURESTORAGE_CONFIG_DIR+present}"
test -z "$(ls -A .)"
printf '%s\n' "$HOME" "$PWD" "$@" > "$CAAM_KEEPALIVE_CAPTURE"
printf 'provider might echo test-access-before test-refresh\n'
printf 'provider might echo test-access-after test-refresh\n' >&2
`
			if provider == "claude" {
				script += `test -z "${CLAUDE_CONFIG_DIR:-}"
test "$CLAUDE_CODE_DISABLE_AGENT_VIEW" = 1
cp "$CAAM_KEEPALIVE_NEXT" "$HOME/.claude/.credentials.json"
cp "$CAAM_KEEPALIVE_NEXT_BINDING" "$HOME/.claude/.caam-identity.json"`
			} else {
				script += `test "$GROK_HOME" = "$HOME/.grok"
cp "$CAAM_KEEPALIVE_NEXT" "$GROK_HOME/auth.json"`
			}
			opts := engineOptions(t, provider, engineCLI(t, script))
			called := false
			opts.AfterRenew = func(_ context.Context, live Grant, after CredentialSnapshot) ([]SyncResult, error) {
				called = true
				if live.AuthPath != grant.AuthPath || !after.ExpiresAt.Equal(engineNow.Add(6*time.Hour)) {
					t.Errorf("sync received another source or an old credential")
				}
				return []SyncResult{{Profile: "same-account", Status: "synced"}}, nil
			}
			result := runEngine(t, grant, opts)
			if !result.Success || !result.Attempted || result.Status != "rotated" || !called || !reflect.DeepEqual(result.SyncedProfiles, []string{"same-account"}) {
				t.Fatalf("unexpected result: %+v, sync=%v", result, called)
			}
			data, err := os.ReadFile(capture)
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
			if len(lines) < 3 || lines[0] != grant.Home || lines[1] == grant.Home || !strings.Contains(filepath.Base(lines[1]), "caam-keepalive-") {
				t.Fatalf("native command did not use the live HOME and an empty workdir: %q", data)
			}
			expectedArgs := []string{"models"}
			if provider == "claude" {
				expectedArgs = []string{"-p", "ping", "--output-format", "json", "--model", "haiku", "--effort", "low",
					"--safe-mode", "--max-turns", "1",
					"--no-session-persistence", "--strict-mcp-config", "--mcp-config", `{"mcpServers":{}}`,
					"--setting-sources", "project", "--settings", `{"disableAllHooks":true,"disableClaudeAiConnectors":true}`,
					"--disallowedTools", "mcp__*",
					"--tools", "", "--disable-slash-commands", "--system-prompt", "Reply with one word."}
			}
			if !reflect.DeepEqual(lines[2:], expectedArgs) {
				t.Fatalf("native argv %q, want %q", lines[2:], expectedArgs)
			}
			encoded, err := json.Marshal(result)
			if err != nil {
				t.Fatal(err)
			}
			for _, secret := range []string{"test-access-before", "test-access-after", "test-refresh", "test-ambient-credential", "ANTHROPIC_API_KEY"} {
				if strings.Contains(string(encoded), secret) {
					t.Errorf("result leaked %q", secret)
				}
			}
		})
	}
}

func TestRunChecksCredentialsAfterNativeExit(t *testing.T) {
	tests := []struct {
		name, script, wantStatus, wantReason string
		validBefore, wantSuccess             bool
	}{
		{"removed with zero exit", `mv "$GROK_HOME/auth.json" "$GROK_HOME/rejected-auth.json"`, "failed", "credential_missing", false, false},
		{"malformed with zero exit", `printf 'invalid json' > "$GROK_HOME/auth.json"`, "failed", "credential_invalid", false, false},
		{"unchanged expired with zero exit", `exit 0`, "failed", "still_expired", false, false},
		{"unchanged valid with zero exit", `exit 0`, "still_valid", "", true, true},
		{"formatting change is not renewal", `printf '\n' >> "$GROK_HOME/auth.json"`, "still_valid", "", true, true},
		{"token change without longer lifetime", `printf '%s' '{"key":"changed-access","refresh_token":"new-refresh","expires_at":"2026-10-06T21:00:00Z","user_id":"test-account"}' > "$GROK_HOME/auth.json"`, "still_valid", "", true, true},
		{"expiry moved backwards", `printf '%s' '{"key":"changed-access","refresh_token":"new-refresh","expires_at":"2026-10-06T20:30:00Z","user_id":"test-account"}' > "$GROK_HOME/auth.json"`, "failed", "expiry_regressed", true, false},
		{"refresh credential removed", `printf '%s' '{"key":"changed-access","expires_at":"2026-10-07T20:00:00Z","user_id":"test-account"}' > "$GROK_HOME/auth.json"`, "failed", "refresh_credential_missing", true, false},
		{"unchanged valid with nonzero exit", `printf 'test-secret' >&2; exit 17`, "failed", "native_cli_failed", true, false},
		{"renewed before model failure", `printf '%s' '{"key":"new-access","refresh_token":"new-refresh","expires_at":"2026-10-07T20:00:00Z","user_id":"test-account"}' > "$GROK_HOME/auth.json"; exit 17`, "rotated", "native_cli_failed_after_rotation", false, true},
		{"different account", `printf '%s' '{"key":"other","refresh_token":"other-refresh","expires_at":"2026-10-07T20:00:00Z","user_id":"different-account"}' > "$GROK_HOME/auth.json"`, "failed", "account_changed", false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			expiry := engineNow.Add(-time.Minute)
			if tc.validBefore {
				expiry = engineNow.Add(time.Hour)
			}
			grant := engineGrant(t, "grok", expiry)
			opts := engineOptions(t, "grok", engineCLI(t, tc.script))
			called := false
			opts.AfterRenew = func(context.Context, Grant, CredentialSnapshot) ([]SyncResult, error) {
				called = true
				return nil, nil
			}
			result := runEngine(t, grant, opts)
			if !result.Attempted || result.Status != tc.wantStatus || result.Reason != tc.wantReason || result.Success != tc.wantSuccess {
				t.Fatalf("result %+v, want %s/%s success=%v", result, tc.wantStatus, tc.wantReason, tc.wantSuccess)
			}
			if called != tc.wantSuccess {
				t.Errorf("sync called=%v for native success=%v", called, tc.wantSuccess)
			}
		})
	}
}

func TestRunMinGapAndExpiredBypass(t *testing.T) {
	grant := engineGrant(t, "grok", engineNow.Add(20*time.Minute))
	marker := filepath.Join(t.TempDir(), "attempts")
	t.Setenv("CAAM_KEEPALIVE_ATTEMPTS", marker)
	opts := engineOptions(t, "grok", engineCLI(t, `printf 'attempt\n' >> "$CAAM_KEEPALIVE_ATTEMPTS"`))
	first := runEngine(t, grant, opts)
	if !first.Attempted || !first.Success {
		t.Fatalf("initial keepalive: %+v", first)
	}
	opts.Now = func() time.Time { return engineNow.Add(5 * time.Minute) }
	second := runEngine(t, grant, opts)
	if second.Attempted || second.Reason != "min_gap" || !second.Success || !second.NextEligibleAt.Equal(engineNow.Add(DefaultMinGap)) {
		t.Fatalf("repeated valid token was not throttled: %+v", second)
	}
	if err := os.WriteFile(grant.AuthPath, engineAuth("grok", engineNow.Add(-time.Minute), "test-access-before"), 0600); err != nil {
		t.Fatal(err)
	}
	third := runEngine(t, grant, opts)
	if !third.Attempted || third.Reason != "still_expired" {
		t.Fatalf("expired grant should bypass the recent attempt: %+v", third)
	}
	data, err := os.ReadFile(marker)
	if err != nil || strings.Count(string(data), "attempt\n") != 2 {
		t.Fatalf("attempt count = %q, error %v", data, err)
	}
	state, err := os.ReadFile(filepath.Join(opts.StateDir, grantKey(grant)+".json"))
	if err != nil || strings.Contains(string(state), "test-access") || strings.Contains(string(state), "test-refresh") {
		t.Fatalf("unsafe or unreadable state: %q, error %v", state, err)
	}
}

func TestRunNewAccountDoesNotInheritPreviousAccountMinimumGap(t *testing.T) {
	grant := engineGrant(t, "grok", engineNow.Add(time.Hour))
	opts := engineOptions(t, "grok", engineCLI(t, `exit 0`))
	if result := runEngine(t, grant, opts); !result.Success || !result.Attempted {
		t.Fatalf("initial account was not checked: %+v", result)
	}
	changed := strings.ReplaceAll(string(engineAuth("grok", engineNow.Add(time.Hour), "other-access")), "test-account", "other-account")
	if err := os.WriteFile(grant.AuthPath, []byte(changed), 0600); err != nil {
		t.Fatal(err)
	}
	// Rediscovery observes the native account switch in the same physical home.
	grant = inspectGrant(Grant{Provider: "grok", Kind: "host", Home: grant.Home, AuthPath: grant.AuthPath, Env: grant.Env}, nil)
	if result := runEngine(t, grant, opts); !result.Success || !result.Attempted {
		t.Fatalf("a new account inherited the previous account's throttle: %+v", result)
	}
	state, err := os.ReadFile(filepath.Join(opts.StateDir, grantKey(grant)+".json"))
	if err != nil || strings.Contains(string(state), "other-account") || strings.Contains(string(state), "other-access") {
		t.Fatalf("account history stored readable identity or credentials: %v", err)
	}
}

func TestRunSkippedValidGrantsRepairStaleVaultWithoutNativeRequest(t *testing.T) {
	for _, reason := range []string{"outside_ttl", "min_gap"} {
		t.Run(reason, func(t *testing.T) {
			now := time.Now().UTC().Truncate(time.Second)
			expiry := now.Add(6 * time.Hour)
			if reason == "min_gap" {
				expiry = now.Add(time.Hour)
			}
			grant := engineGrant(t, "grok", expiry)
			opts := engineOptions(t, "grok", engineCLI(t, `exit 0`))
			opts.Now = func() time.Time { return now }
			if reason == "min_gap" {
				if result := runEngine(t, grant, opts); !result.Attempted || !result.Success {
					t.Fatalf("could not establish recent native check: %+v", result)
				}
			}
			vault := authfile.NewVault(t.TempDir())
			saved := filepath.Join(vault.ProfilePath("grok", "saved-account"), "auth.json")
			if err := os.MkdirAll(filepath.Dir(saved), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(saved, engineAuth("grok", now.Add(-24*time.Hour), "stale-access"), 0600); err != nil {
				t.Fatal(err)
			}
			opts.GrokBin = filepath.Join(t.TempDir(), "must-not-run")
			opts.AfterRenew = func(ctx context.Context, live Grant, current CredentialSnapshot) ([]SyncResult, error) {
				return SyncVault(ctx, live, current, vault)
			}
			result := runEngine(t, grant, opts)
			if !result.Success || result.Attempted || result.Reason != reason || !reflect.DeepEqual(result.SyncedProfiles, []string{"saved-account"}) {
				t.Fatalf("skipped native check did not repair the vault: %+v", result)
			}
			live, _ := os.ReadFile(grant.AuthPath)
			stored, err := os.ReadFile(saved)
			if err != nil || string(stored) != string(live) {
				t.Fatalf("vault did not receive the current live credential: %v", err)
			}
		})
	}
}

func TestRunVaultSynchronizationIsBounded(t *testing.T) {
	grant := engineGrant(t, "grok", engineNow.Add(6*time.Hour))
	opts := engineOptions(t, "grok", filepath.Join(t.TempDir(), "must-not-run"))
	opts.Timeout = 40 * time.Millisecond
	opts.AfterRenew = func(ctx context.Context, _ Grant, _ CredentialSnapshot) ([]SyncResult, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("vault synchronization received an unbounded context")
			return nil, errors.New("missing synchronization deadline")
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	start := time.Now()
	result := runEngine(t, grant, opts)
	if !result.Success || result.Attempted || result.Reason != "vault_sync_failed" || len(result.Sync) == 0 {
		t.Fatalf("bounded sync lost the live health or failure diagnostic: %+v", result)
	}
	if time.Since(start) > time.Second {
		t.Fatal("vault synchronization did not respect the timeout")
	}
}

func TestRunDryRunAndOutsideTTLDoNotWrite(t *testing.T) {
	for _, dryRun := range []bool{false, true} {
		t.Run(fmt.Sprintf("dry_run_%v", dryRun), func(t *testing.T) {
			expiry := engineNow.Add(6 * time.Hour)
			if dryRun {
				expiry = engineNow.Add(-time.Minute)
			}
			grant := engineGrant(t, "grok", expiry)
			before, err := os.ReadFile(grant.AuthPath)
			if err != nil {
				t.Fatal(err)
			}
			opts := engineOptions(t, "grok", filepath.Join(t.TempDir(), "does-not-exist"))
			opts.DryRun = dryRun
			result := runEngine(t, grant, opts)
			if result.Attempted || !result.Success || (dryRun && result.Status != "dry_run") || (!dryRun && result.Reason != "outside_ttl") {
				t.Fatalf("unexpected read-only result: %+v", result)
			}
			for _, path := range []string{opts.StateDir, grant.AuthPath + ".caam-keepalive.lock"} {
				if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("read-only run created %s (error %v)", path, err)
				}
			}
			after, err := os.ReadFile(grant.AuthPath)
			if err != nil || string(after) != string(before) {
				t.Fatalf("read-only run changed credential, error %v", err)
			}
		})
	}
}

func TestRunOwnerDiagnosticDoesNotConsumeGrantKey(t *testing.T) {
	owner := engineGrant(t, "grok", engineNow.Add(time.Hour))
	alias := owner
	alias.Kind, alias.Name = "isolated", "same-file"
	alias = inspectGrant(alias, nil)
	alias.BlockedReason, alias.Owner = "another live reference owns this same physical credential file", owner.Ref()
	freezeGrant(&alias)
	for _, grants := range [][]Grant{{alias, owner}, {owner, alias}} {
		results, err := Run(context.Background(), grants, Options{DryRun: true, Now: func() time.Time { return engineNow }, StateDir: t.TempDir()})
		if err != nil || len(results) != 2 {
			t.Fatalf("unexpected results: %+v, error %v", results, err)
		}
		for _, result := range results {
			if !result.Success || result.Attempted {
				t.Fatalf("a diagnostic consumed the owner's runnable key: %+v", result)
			}
			if result.Ref == owner.Ref() && result.Status != "dry_run" {
				t.Fatalf("live owner lost eligibility: %+v", result)
			}
		}
	}
}

func TestRunDirectoryAliasSharesMinimumGap(t *testing.T) {
	owner := engineGrant(t, "grok", engineNow.Add(time.Hour))
	aliasHome := filepath.Join(t.TempDir(), "home-alias")
	if err := os.Symlink(owner.Home, aliasHome); err != nil {
		t.Skipf("directory symlinks are unavailable: %v", err)
	}
	alias := Grant{Provider: "grok", Kind: "host", Home: aliasHome,
		AuthPath: filepath.Join(aliasHome, ".grok", "auth.json"),
		Env:      map[string]string{"HOME": aliasHome, "GROK_HOME": filepath.Join(aliasHome, ".grok")}}
	alias = inspectGrant(alias, nil)
	opts := engineOptions(t, "grok", engineCLI(t, ":"))
	if result := runEngine(t, owner, opts); !result.Success || !result.Attempted {
		t.Fatalf("first attempt failed: %+v", result)
	}
	if result := runEngine(t, alias, opts); !result.Success || result.Attempted || result.Reason != "min_gap" {
		t.Fatalf("directory alias bypassed the live grant's minimum gap: %+v", result)
	}
}

func TestRunExplicitlyDisabledMinGap(t *testing.T) {
	grant := engineGrant(t, "grok", engineNow.Add(time.Hour))
	opts := engineOptions(t, "grok", engineCLI(t, `exit 0`))
	first := runEngine(t, grant, opts)
	if !first.Attempted || !first.Success {
		t.Fatalf("first attempt: %+v", first)
	}
	opts.DisableMinGap = true
	second := runEngine(t, grant, opts)
	if !second.Attempted || !second.Success {
		t.Fatalf("explicitly disabled min-gap still throttled: %+v", second)
	}
}

func TestRunNativeExecutableRelativeToCaller(t *testing.T) {
	grant := engineGrant(t, "grok", engineNow.Add(time.Hour))
	bin := engineCLI(t, `exit 0`)
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	relative, err := filepath.Rel(cwd, bin)
	if err != nil {
		t.Fatal(err)
	}
	result := runEngine(t, grant, engineOptions(t, "grok", relative))
	if !result.Attempted || !result.Success {
		t.Fatalf("native executable was resolved relative to the empty child cwd: %+v", result)
	}
}

func TestRunConcurrentCallsShareGrantLockAcrossStateDirs(t *testing.T) {
	grant := engineGrant(t, "grok", engineNow.Add(time.Hour))
	control := t.TempDir()
	started, release := filepath.Join(control, "started"), filepath.Join(control, "release")
	t.Setenv("CAAM_KEEPALIVE_STARTED", started)
	t.Setenv("CAAM_KEEPALIVE_RELEASE", release)
	bin := engineCLI(t, `printf started > "$CAAM_KEEPALIVE_STARTED"
while [ ! -f "$CAAM_KEEPALIVE_RELEASE" ]; do sleep 0.01; done`)
	opts := engineOptions(t, "grok", bin)
	t.Cleanup(func() { _ = os.WriteFile(release, []byte("release"), 0600) })
	type outcome struct {
		results []Result
		err     error
	}
	done := make(chan outcome, 1)
	go func() {
		results, err := Run(context.Background(), []Grant{grant}, opts)
		done <- outcome{results, err}
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(started); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("first native command did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	otherOpts := opts
	otherOpts.StateDir = filepath.Join(t.TempDir(), "another-state-root")
	second := runEngine(t, grant, otherOpts)
	if second.Attempted || second.Reason != "already_running" {
		t.Fatalf("concurrent call did not respect live grant lock: %+v", second)
	}
	if err := os.WriteFile(release, []byte("release"), 0600); err != nil {
		t.Fatal(err)
	}
	first := <-done
	if first.err != nil || len(first.results) != 1 || !first.results[0].Success {
		t.Fatalf("first call: %+v", first)
	}
}

func TestRunTimeoutIsBoundedAndDoesNotSync(t *testing.T) {
	grant := engineGrant(t, "grok", engineNow.Add(time.Hour))
	opts := engineOptions(t, "grok", engineCLI(t, `exec sleep 30`))
	opts.Timeout = 40 * time.Millisecond
	called := false
	opts.AfterRenew = func(context.Context, Grant, CredentialSnapshot) ([]SyncResult, error) {
		called = true
		return nil, nil
	}
	started := time.Now()
	result := runEngine(t, grant, opts)
	if result.Success || !result.Attempted || result.Reason != "native_cli_timeout" || called || result.NativeExitCode != nil {
		t.Fatalf("unexpected timeout result: %+v, sync=%v", result, called)
	}
	if time.Since(started) > time.Second {
		t.Fatal("native timeout did not bound the command")
	}
}

func TestRunSyncFailurePreservesRenewalSuccess(t *testing.T) {
	grant := engineGrant(t, "grok", engineNow.Add(time.Hour))
	opts := engineOptions(t, "grok", engineCLI(t, `exit 0`))
	opts.AfterRenew = func(context.Context, Grant, CredentialSnapshot) ([]SyncResult, error) {
		return nil, errors.New("a provider error might contain test-secret")
	}
	result := runEngine(t, grant, opts)
	if !result.Success || result.Status != "still_valid" || result.Reason != "vault_sync_failed" || len(result.Sync) != 1 || result.Sync[0].Status != "failed" {
		t.Fatalf("vault failure obscured successful native renewal: %+v", result)
	}
}

func TestRunTimeoutStopsDescendantBeforeReleasingGrant(t *testing.T) {
	grant := engineGrant(t, "grok", engineNow.Add(time.Hour))
	marker := filepath.Join(t.TempDir(), "descendant-write")
	t.Setenv("CAAM_KEEPALIVE_DESCENDANT_MARKER", marker)
	opts := engineOptions(t, "grok", engineCLI(t, `(sleep 0.2; printf escaped > "$CAAM_KEEPALIVE_DESCENDANT_MARKER") &
wait`))
	opts.Timeout = 40 * time.Millisecond
	result := runEngine(t, grant, opts)
	if result.Reason != "native_cli_timeout" {
		t.Fatalf("unexpected result: %+v", result)
	}
	time.Sleep(250 * time.Millisecond)
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("native descendant survived cancellation (stat error %v)", err)
	}
}

// A Claude request can fail inside the TTL window while the credential file
// still looks valid. The result must say why from Claude's JSON result
// without carrying its message text, and leave no temp files.
func TestRunReportsNativeFailureWithoutProviderText(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	grant := engineGrant(t, "claude", engineNow.Add(time.Hour))
	script := `printf '%s' '{"type":"result","subtype":"success","is_error":true,"api_error_status":401,"terminal_reason":"api_error","result":"API Error: Request rejected (401) test-access-before test-refresh"}'
printf 'stderr might echo test-access-before\n' >&2
exit 1`
	opts := engineOptions(t, "claude", engineCLI(t, script))
	result := runEngine(t, grant, opts)
	if result.Success || !result.Attempted || result.Status != "failed" || result.Reason != "native_cli_failed" {
		t.Fatalf("unexpected result: %+v", result)
	}
	if result.NativeExitCode == nil || *result.NativeExitCode != 1 || result.NativeAPIErrorStatus != 401 || result.NativeTerminalReason != "api_error" {
		t.Fatalf("native failure details missing: %+v", result)
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"native_exit_code":1`, `"native_api_error_status":401`, `"native_terminal_reason":"api_error"`} {
		if !strings.Contains(string(encoded), want) {
			t.Errorf("JSON result lacks %s: %s", want, encoded)
		}
	}
	for _, secret := range []string{"API Error", "Request rejected", "test-access-before", "test-refresh", "stderr might echo"} {
		if strings.Contains(string(encoded), secret) {
			t.Errorf("result leaked provider text %q: %s", secret, encoded)
		}
	}
	if entries, err := os.ReadDir(tmp); err != nil || len(entries) != 0 {
		t.Fatalf("native run left temporary files behind: %v, error %v", entries, err)
	}
}

// A 429 means the API accepted the login and refused only the request, so a
// credential that passes every check is healthy: rate_limited, success, and
// the usual vault sync (#129). A 429 never excuses a failed credential check.
func TestRunTreatsRateLimitedRequestAsHealthy(t *testing.T) {
	script := `printf '%s' '{"type":"result","is_error":true,"api_error_status":429,"terminal_reason":"api_error","result":"API Error: Request rejected (429)"}'
exit 1`
	grant := engineGrant(t, "claude", engineNow.Add(time.Hour))
	opts := engineOptions(t, "claude", engineCLI(t, script))
	synced := 0
	opts.AfterRenew = func(context.Context, Grant, CredentialSnapshot) ([]SyncResult, error) {
		synced++
		return []SyncResult{{Profile: "max100", Status: "synced"}}, nil
	}
	result := runEngine(t, grant, opts)
	if !result.Success || !result.Attempted || result.Status != "rate_limited" || result.Reason != "" || synced != 1 {
		t.Fatalf("rate-limited request with a valid credential: %+v (synced %d)", result, synced)
	}
	if result.NativeExitCode == nil || *result.NativeExitCode != 1 || result.NativeAPIErrorStatus != 429 {
		t.Fatalf("rate limit details missing: %+v", result)
	}

	expired := engineGrant(t, "claude", engineNow.Add(-time.Minute))
	if result := runEngine(t, expired, engineOptions(t, "claude", engineCLI(t, script))); result.Success || result.Status != "failed" || result.Reason != "still_expired" {
		t.Fatalf("a 429 excused an expired credential: %+v", result)
	}
}

func TestRunDropsUnverifiableNativeFailureFields(t *testing.T) {
	for _, tc := range []struct{ name, stdout string }{
		{"no output", ``},
		{"plain text", `API Error: 429 test-access-before`},
		{"not a result object", `{"type":"assistant","api_error_status":429,"terminal_reason":"api_error"}`},
		{"free text reason", `{"type":"result","api_error_status":600,"terminal_reason":"API Error test-access-before"}`},
		{"uppercase reason", `{"type":"result","api_error_status":99,"terminal_reason":"Api_Error"}`},
		{"overlong reason", `{"type":"result","api_error_status":"429","terminal_reason":"` + strings.Repeat("a", 65) + `"}`},
		{"fractional status", `{"type":"result","api_error_status":429.5,"terminal_reason":null}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			grant := engineGrant(t, "claude", engineNow.Add(time.Hour))
			stdout := filepath.Join(t.TempDir(), "stdout")
			if err := os.WriteFile(stdout, []byte(tc.stdout), 0600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("CAAM_KEEPALIVE_STDOUT", stdout)
			opts := engineOptions(t, "claude", engineCLI(t, `cat "$CAAM_KEEPALIVE_STDOUT"; exit 3`))
			result := runEngine(t, grant, opts)
			if result.Reason != "native_cli_failed" || result.NativeExitCode == nil || *result.NativeExitCode != 3 {
				t.Fatalf("exit code not reported: %+v", result)
			}
			if result.NativeAPIErrorStatus != 0 || result.NativeTerminalReason != "" {
				t.Fatalf("unverifiable native fields were reported: %+v", result)
			}
		})
	}
}

func TestRunNativeFailureDetailsOnlyForUnsuccessfulExit(t *testing.T) {
	grant := engineGrant(t, "claude", engineNow.Add(time.Hour))
	ok := engineCLI(t, `printf '%s' '{"type":"result","is_error":false,"terminal_reason":"completed","result":"pong"}'`)
	if result := runEngine(t, grant, engineOptions(t, "claude", ok)); !result.Success || result.Status != "still_valid" ||
		result.NativeExitCode != nil || result.NativeAPIErrorStatus != 0 || result.NativeTerminalReason != "" {
		t.Fatalf("successful native run reported failure details: %+v", result)
	}
	grok := engineGrant(t, "grok", engineNow.Add(time.Hour))
	failed := engineCLI(t, `printf '{"type":"result","api_error_status":401,"terminal_reason":"api_error"}'; exit 17`)
	result := runEngine(t, grok, engineOptions(t, "grok", failed))
	if result.Reason != "native_cli_failed" || result.NativeExitCode == nil || *result.NativeExitCode != 17 ||
		result.NativeAPIErrorStatus != 0 || result.NativeTerminalReason != "" {
		t.Fatalf("Grok failure should report only its exit code: %+v", result)
	}
}

func TestRunInvalidAndUndiscoveredGrantsNeverExecute(t *testing.T) {
	grant := engineGrant(t, "grok", engineNow.Add(-time.Minute))
	opts := engineOptions(t, "grok", filepath.Join(t.TempDir(), "does-not-exist"))
	for _, mutate := range []func(*Grant){
		func(g *Grant) { g.source = nil },
		func(g *Grant) { g.AuthPath = filepath.Join(g.Home, "vault", "grok", "snapshot", "auth.json") },
		func(g *Grant) { g.Env = map[string]string{"HOME": g.Home, "GROK_HOME": filepath.Join(g.Home, "vault")} },
	} {
		changed := grant
		mutate(&changed)
		result := runEngine(t, changed, opts)
		if result.Attempted || result.Success || result.Status != "blocked" {
			t.Fatalf("modified/undiscovered grant was eligible: %+v", result)
		}
	}
}
