package keepalive

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/keychain"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	claudeprovider "github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/claude"
	grokprovider "github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/grok"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/shallow"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/testutil"
)

func discoveryFixture(t *testing.T) DiscoverOptions {
	t.Helper()
	root := t.TempDir()
	opts := DiscoverOptions{Home: filepath.Join(root, "home"), ShallowBase: filepath.Join(root, "shallow"),
		ProfilesPath: filepath.Join(root, "profiles"), VaultPath: filepath.Join(root, "vault")}
	t.Setenv("HOME", opts.Home)
	t.Setenv("CAAM_HOME", filepath.Join(root, "caam"))
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("GROK_HOME", "")
	return opts
}

func writeDiscoveryFile(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
}

func writeDiscoveryClaude(t *testing.T, home, id, email, refresh string) {
	t.Helper()
	credentials := map[string]any{"claudeAiOauth": map[string]any{
		"accessToken": "synthetic-claude-access-" + refresh, "refreshToken": refresh, "expiresAt": time.Date(2026, 10, 6, 22, 0, 0, 0, time.UTC).UnixMilli(),
	}}
	data, err := json.Marshal(credentials)
	if err != nil {
		t.Fatal(err)
	}
	writeDiscoveryFile(t, filepath.Join(home, ".claude", ".credentials.json"), string(data))
	state, err := json.Marshal(map[string]any{"oauthAccount": map[string]string{"accountUuid": id, "emailAddress": email}})
	if err != nil {
		t.Fatal(err)
	}
	writeDiscoveryFile(t, filepath.Join(home, ".claude.json"), string(state))
}

func bindDiscoveryClaude(t *testing.T, home, account, organization, email string) {
	t.Helper()
	path := filepath.Join(home, ".claude", ".credentials.json")
	writeSyncBinding(t, path, readSyncFile(t, path), AccountIdentity{
		AccountID: account, OrganizationID: organization, Email: email,
	}, true)
}

func keychainDiscoveryFixture(t *testing.T, expiry time.Time, bound bool) (DiscoverOptions, string, []byte) {
	t.Helper()
	opts := discoveryFixture(t)
	opts.Provider = "claude"
	items := testutil.FakeKeychain(t)
	owner := AccountIdentity{AccountID: "keychain-account", OrganizationID: "keychain-organization", Email: "keychain@example.test"}
	credential := syncCredentialJSON(t, "claude", "keychain-access", owner, expiry)
	testutil.FakeKeychainStore(t, items, keychain.ClaudeService, keychain.LoginAccount(), string(credential))
	writeSyncFile(t, filepath.Join(opts.Home, ".claude.json"), syncIdentityJSON(t, owner))
	if bound {
		writeSyncBinding(t, filepath.Join(opts.Home, ".claude", ".credentials.json"), credential, owner, true)
	}
	return opts, items, credential
}

func TestDiscoverClaudeKeychainAndDryRunNeverMaterializeCredentials(t *testing.T) {
	for _, mirror := range []string{"", "stale", "malformed"} {
		t.Run("mirror="+mirror, func(t *testing.T) {
			now := time.Now().UTC().Truncate(time.Second)
			opts, items, credential := keychainDiscoveryFixture(t, now.Add(time.Hour), false)
			path := filepath.Join(opts.Home, ".claude", ".credentials.json")
			if mirror != "" {
				data := []byte(`{"claudeAiOauth":`)
				if mirror == "stale" {
					data = syncCredentialJSON(t, "claude", "stale-mirror-access", AccountIdentity{AccountID: "other-account"}, now.Add(8*time.Hour))
				}
				writeSyncFile(t, path, data)
			}
			before, keychainBefore := discoveryTree(t, filepath.Dir(opts.Home)), discoveryTree(t, items)
			grants, err := Discover(context.Background(), opts)
			if err != nil {
				t.Fatal(err)
			}
			grant := findDiscoveryGrant(t, grants, "host:claude")
			if grant.BlockedReason != "" || grant.CredentialSource != "keychain" || grant.Identity.Verified {
				t.Fatalf("keychain authority was not captured without inventing proof: %+v", grant)
			}
			observed, err := ReadCredential(grant)
			if err != nil || string(observed.data) != string(credential) {
				t.Fatalf("keychain capture selected an obsolete file: %v", err)
			}
			result := runEngine(t, grant, Options{DryRun: true, StateDir: filepath.Join(opts.Home, "uncreated-state"), Now: func() time.Time { return now },
				AfterRenew: func(context.Context, Grant, CredentialSnapshot) ([]SyncResult, error) {
					t.Fatal("dry run reached synchronization")
					return nil, nil
				}})
			if result.Status != "dry_run" || result.Attempted || result.CredentialSource != "keychain" {
				t.Fatalf("keychain dry run = %+v", result)
			}
			if !reflect.DeepEqual(before, discoveryTree(t, filepath.Dir(opts.Home))) || !reflect.DeepEqual(keychainBefore, discoveryTree(t, items)) {
				t.Fatal("discovery or dry run wrote a keychain mirror, cache, lock, or state")
			}
		})
	}
}

func TestReadClaudeKeychainNeverFallsBackToAnObsoleteMirror(t *testing.T) {
	for _, failure := range []string{"missing", "denied", "malformed", "disabled"} {
		t.Run(failure, func(t *testing.T) {
			now := time.Now().UTC().Truncate(time.Second)
			opts, items, _ := keychainDiscoveryFixture(t, now.Add(time.Hour), true)
			path := filepath.Join(opts.Home, ".claude", ".credentials.json")
			mirror := syncCredentialJSON(t, "claude", "obsolete-mirror", AccountIdentity{AccountID: "obsolete-account"}, now.Add(8*time.Hour))
			writeSyncFile(t, path, mirror)
			grants, err := Discover(context.Background(), opts)
			if err != nil {
				t.Fatal(err)
			}
			grant := findDiscoveryGrant(t, grants, "host:claude")
			switch failure {
			case "missing":
				if err := os.Rename(filepath.Join(items, "Claude_Code_credentials.secret"), filepath.Join(items, "retired.secret")); err != nil {
					t.Fatal(err)
				}
			case "denied":
				t.Setenv("CAAM_FAKE_KEYCHAIN_LOCKED", "1")
			case "malformed":
				testutil.FakeKeychainStore(t, items, keychain.ClaudeService, keychain.LoginAccount(), "private-malformed-credential")
			case "disabled":
				t.Setenv("CAAM_KEYCHAIN", "0")
			}
			if _, err := ReadCredential(grant); err == nil {
				t.Fatal("unavailable keychain was replaced by the disk mirror")
			}
			grants, err = Discover(context.Background(), opts)
			if err != nil {
				t.Fatal(err)
			}
			blocked := findDiscoveryGrant(t, grants, "host:claude")
			if blocked.BlockedReason == "" || strings.Contains(blocked.BlockedReason, "private-malformed-credential") {
				t.Fatal("unavailable keychain did not produce a safe blocked diagnostic")
			}
			if string(readSyncFile(t, path)) != string(mirror) {
				t.Fatal("keychain failure changed the native mirror")
			}
		})
	}
}

func TestClaudeKeychainGrantFreezesDefaultHostNamespace(t *testing.T) {
	for _, change := range []string{"home", "config", "binary", "authority"} {
		t.Run(change, func(t *testing.T) {
			opts, _, _ := keychainDiscoveryFixture(t, time.Now().Add(time.Hour), true)
			grants, err := Discover(context.Background(), opts)
			if err != nil {
				t.Fatal(err)
			}
			grant := findDiscoveryGrant(t, grants, "host:claude")
			switch change {
			case "home":
				t.Setenv("HOME", t.TempDir())
			case "config":
				t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(opts.Home, ".claude"))
			case "binary":
				t.Setenv("CAAM_KEYCHAIN_BIN", filepath.Join(t.TempDir(), "another-security"))
			case "authority":
				grant.CredentialSource = "file"
			}
			if _, err := ReadCredential(grant); err == nil {
				t.Fatal("changed native authority was accepted")
			}
		})
	}
	t.Run("explicit config cannot borrow default item", func(t *testing.T) {
		opts, _, _ := keychainDiscoveryFixture(t, time.Now().Add(time.Hour), true)
		t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(opts.Home, ".claude"))
		grants, err := Discover(context.Background(), opts)
		if err != nil {
			t.Fatal(err)
		}
		if grant := findDiscoveryGrant(t, grants, "host:claude"); grant.BlockedReason == "" || grant.CredentialSource == "keychain" {
			t.Fatalf("explicit namespace borrowed default keychain: %+v", grant)
		}
	})
}

func TestDiscoverClaudeKeychainResolvesCopiedLiveOwners(t *testing.T) {
	for _, extra := range []bool{false, true} {
		t.Run(fmt.Sprintf("second_shallow=%t", extra), func(t *testing.T) {
			opts, _, credential := keychainDiscoveryFixture(t, time.Now().Add(time.Hour), true)
			owner := AccountIdentity{AccountID: "keychain-account", OrganizationID: "keychain-organization", Email: "keychain@example.test"}
			names := []string{"work"}
			if extra {
				names = append(names, "another-copy")
			}
			for _, name := range names {
				home := filepath.Join(opts.ShallowBase, name)
				writeDiscoveryFile(t, filepath.Join(home, shallow.ProfileMetaFilename), `{"provider":"claude","name":"`+name+`"}`)
				writeSyncFile(t, filepath.Join(home, ".claude", ".credentials.json"), credential)
				writeSyncFile(t, filepath.Join(home, ".claude.json"), syncIdentityJSON(t, owner))
				writeSyncBinding(t, filepath.Join(home, ".claude", ".credentials.json"), credential, owner, true)
			}
			grants, err := Discover(context.Background(), opts)
			if err != nil {
				t.Fatal(err)
			}
			host := findDiscoveryGrant(t, grants, "host:claude")
			work := findDiscoveryGrant(t, grants, "shallow:claude/work")
			if extra {
				if host.Owner != "" || host.BlockedReason == "" || work.BlockedReason == "" {
					t.Fatal("multiple copied grant owners were accepted")
				}
			} else if host.Owner != work.Ref() || host.BlockedReason == "" || work.BlockedReason != "" || work.CredentialSource != "file" {
				t.Fatalf("keychain copy did not defer to its live shallow owner: host=%+v, work=%+v", host, work)
			}
		})
	}
}

func TestDiscoverClaudeKeychainIsNotTheFileAtItsMirrorPath(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	opts, _, _ := keychainDiscoveryFixture(t, now.Add(time.Hour), true)
	other := AccountIdentity{AccountID: "file-account", OrganizationID: "file-organization", Email: "file@example.test"}
	path := filepath.Join(opts.Home, ".claude", ".credentials.json")
	writeSyncFile(t, path, syncCredentialJSON(t, "claude", "file-only-access", other, now.Add(2*time.Hour)))
	home := filepath.Join(opts.ShallowBase, "file-owner")
	writeDiscoveryFile(t, filepath.Join(home, shallow.ProfileMetaFilename), `{"provider":"claude","name":"file-owner"}`)
	writeSyncFile(t, filepath.Join(home, ".claude.json"), syncIdentityJSON(t, other))
	if err := os.Symlink(filepath.Dir(path), filepath.Join(home, ".claude")); err != nil {
		t.Fatal(err)
	}
	grants, err := Discover(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	host := findDiscoveryGrant(t, grants, "host:claude")
	file := findDiscoveryGrant(t, grants, "shallow:claude/file-owner")
	if host.BlockedReason != "" || file.BlockedReason != "" || sameLiveAuthority(host, file) || grantKey(host) == grantKey(file) {
		t.Fatalf("keychain authority was collapsed into an independent file: host=%+v, file=%+v", host, file)
	}
	if host.CredentialFingerprint == file.CredentialFingerprint || host.CredentialSource != "keychain" || file.CredentialSource != "file" {
		t.Fatal("discovery did not distinguish the selected keychain from a stale mirror path")
	}
}

func writeDiscoveryGrok(t *testing.T, configDir, id, email, refresh string) {
	t.Helper()
	credentials := map[string]any{"synthetic-issuer::client": map[string]any{
		"key": "synthetic-grok-access-" + refresh, "refresh_token": refresh, "expires_at": "2026-10-06T22:00:00Z", "user_id": id, "email": email,
	}}
	data, err := json.Marshal(credentials)
	if err != nil {
		t.Fatal(err)
	}
	writeDiscoveryFile(t, filepath.Join(configDir, "auth.json"), string(data))
}

func writeDiscoveryShallow(t *testing.T, opts DiscoverOptions, name, id, email, refresh string) {
	t.Helper()
	home := filepath.Join(opts.ShallowBase, name)
	writeDiscoveryFile(t, filepath.Join(home, shallow.ProfileMetaFilename), `{"provider":"claude","name":"`+name+`"}`)
	writeDiscoveryClaude(t, home, id, email, refresh)
}

func findDiscoveryGrant(t *testing.T, grants []Grant, ref string) Grant {
	t.Helper()
	for _, grant := range grants {
		if grant.Ref() == ref {
			return grant
		}
	}
	t.Fatalf("missing grant %s in %+v", ref, grants)
	return Grant{}
}

func TestDiscoverOwnership(t *testing.T) {
	for _, tc := range []struct {
		name               string
		hostID             string
		hostEmail          string
		shallowID          string
		shallowEmail       string
		hostRefresh        string
		shallowRefresh     string
		verified           bool
		differentAccess    bool
		differentMetadata  bool
		secondShallow      bool
		wantHostBlocked    bool
		wantShallowBlocked bool
		wantOwner          string
	}{
		{name: "verified shallow owns copied host account", hostID: "a", hostEmail: "a@example.test", shallowID: "a", shallowEmail: "a@example.test", verified: true, wantHostBlocked: true, wantOwner: "shallow:claude/work"},
		{name: "different verified IDs keep same email independent", hostID: "a", hostEmail: "shared@example.test", shallowID: "b", shallowEmail: "shared@example.test", verified: true},
		{name: "email alone cannot choose a shallow owner", hostEmail: "Account@Example.test", shallowID: "a", shallowEmail: "account@example.test", wantHostBlocked: true, wantShallowBlocked: true},
		{name: "two shallow homes refuse duplicate grant", hostID: "a", hostEmail: "a@example.test", shallowID: "a", shallowEmail: "a@example.test", secondShallow: true, wantHostBlocked: true, wantShallowBlocked: true},
		{name: "same token pair overrides stale labels and metadata", hostID: "a", hostEmail: "a@example.test", shallowID: "b", shallowEmail: "b@example.test", hostRefresh: "same-family", shallowRefresh: "same-family", differentMetadata: true, wantHostBlocked: true, wantOwner: "shallow:claude/work"},
		{name: "matching refresh cannot identify a replaced access token", hostID: "a", hostEmail: "a@example.test", shallowID: "a", shallowEmail: "a@example.test", hostRefresh: "same-family", shallowRefresh: "same-family", differentAccess: true, wantHostBlocked: true, wantShallowBlocked: true},
		{name: "unknown home cannot hide competing family", hostID: "a", hostEmail: "a@example.test", wantHostBlocked: true, wantShallowBlocked: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := discoveryFixture(t)
			opts.Provider = "claude"
			hostRefresh, shallowRefresh := tc.hostRefresh, tc.shallowRefresh
			if hostRefresh == "" {
				hostRefresh = "host-family"
			}
			if shallowRefresh == "" {
				shallowRefresh = "shallow-family"
			}
			writeDiscoveryClaude(t, opts.Home, tc.hostID, tc.hostEmail, hostRefresh)
			writeDiscoveryShallow(t, opts, "work", tc.shallowID, tc.shallowEmail, shallowRefresh)
			shallowHome := filepath.Join(opts.ShallowBase, "work")
			if tc.differentAccess || tc.differentMetadata {
				path := filepath.Join(shallowHome, ".claude", ".credentials.json")
				var document map[string]map[string]any
				if err := json.Unmarshal(readSyncFile(t, path), &document); err != nil {
					t.Fatal(err)
				}
				if tc.differentAccess {
					document["claudeAiOauth"]["accessToken"] = "other-organization-access"
				}
				if tc.differentMetadata {
					document["claudeAiOauth"]["expiresAt"] = time.Date(2026, 10, 7, 22, 0, 0, 0, time.UTC).UnixMilli()
				}
				updated, err := json.Marshal(document)
				if err != nil {
					t.Fatal(err)
				}
				writeDiscoveryFile(t, path, string(updated))
			}
			if tc.verified {
				bindDiscoveryClaude(t, opts.Home, tc.hostID, "org-"+tc.hostID, tc.hostEmail)
				bindDiscoveryClaude(t, shallowHome, tc.shallowID, "org-"+tc.shallowID, tc.shallowEmail)
			}
			if tc.secondShallow {
				writeDiscoveryShallow(t, opts, "other", tc.shallowID, tc.shallowEmail, "third-family")
			}
			grants, err := Discover(context.Background(), opts)
			if err != nil {
				t.Fatal(err)
			}
			host := findDiscoveryGrant(t, grants, "host:claude")
			work := findDiscoveryGrant(t, grants, "shallow:claude/work")
			if (host.BlockedReason != "") != tc.wantHostBlocked || host.Owner != tc.wantOwner {
				t.Errorf("host blocked=%q owner=%q", host.BlockedReason, host.Owner)
			}
			if (work.BlockedReason != "") != tc.wantShallowBlocked {
				t.Errorf("shallow blocked=%q", work.BlockedReason)
			}
			if tc.secondShallow && findDiscoveryGrant(t, grants, "shallow:claude/other").BlockedReason == "" {
				t.Error("second competing home remained eligible")
			}
		})
	}
}

func TestDiscoverClaudeOwnershipRequiresTokenBoundOrganization(t *testing.T) {
	for _, tc := range []struct {
		name        string
		localOrg    string
		staleProof  bool
		verified    bool
		wantBlocked bool
	}{
		{name: "missing organization proof", wantBlocked: true},
		{name: "stale shared organization labels", localOrg: "personal", wantBlocked: true},
		{name: "proof belongs to previous token pair", localOrg: "personal", staleProof: true, wantBlocked: true},
		{name: "verified personal and Team remain independent", localOrg: "personal", verified: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := discoveryFixture(t)
			opts.Provider = "claude"
			writeDiscoveryClaude(t, opts.Home, "same-account", "shared@example.test", "personal-refresh")
			writeDiscoveryShallow(t, opts, "team", "same-account", "shared@example.test", "team-refresh")
			teamHome := filepath.Join(opts.ShallowBase, "team")
			state, err := json.Marshal(map[string]any{"oauthAccount": map[string]string{
				"accountUuid": "same-account", "emailAddress": "shared@example.test", "organizationUuid": tc.localOrg,
			}})
			if err != nil {
				t.Fatal(err)
			}
			before := make(map[string][]byte)
			for _, home := range []string{opts.Home, teamHome} {
				statePath := filepath.Join(home, ".claude.json")
				writeDiscoveryFile(t, statePath, string(state))
				authPath := filepath.Join(home, ".claude", ".credentials.json")
				before[statePath], before[authPath] = readSyncFile(t, statePath), readSyncFile(t, authPath)
				if tc.staleProof {
					old := []byte(`{"claudeAiOauth":{"accessToken":"previous-access","refreshToken":"previous-refresh"}}`)
					writeSyncBinding(t, authPath, old, AccountIdentity{
						AccountID: "same-account", OrganizationID: "personal", Email: "shared@example.test",
					}, true)
				}
			}
			if tc.verified {
				bindDiscoveryClaude(t, opts.Home, "same-account", "personal", "shared@example.test")
				bindDiscoveryClaude(t, teamHome, "same-account", "team", "shared@example.test")
			}
			grants, err := Discover(context.Background(), opts)
			if err != nil {
				t.Fatal(err)
			}
			for _, ref := range []string{"host:claude", "shallow:claude/team"} {
				grant := findDiscoveryGrant(t, grants, ref)
				if grant.Owner != "" || (grant.BlockedReason != "") != tc.wantBlocked {
					t.Fatalf("unproven organization delegated a distinct native grant: %+v", grant)
				}
				if grant.Identity.Verified != tc.verified {
					t.Fatal("stale metadata or previous tokens conferred verified ownership")
				}
				if tc.verified {
					wantOrg := "personal"
					if ref == "shallow:claude/team" {
						wantOrg = "team"
					}
					if grant.Identity.OrganizationID != wantOrg {
						t.Fatal("stale settings merged verified personal and Team organizations")
					}
				}
			}
			for path, expected := range before {
				if string(readSyncFile(t, path)) != string(expected) {
					t.Fatal("read-only ownership discovery modified native state")
				}
			}
		})
	}
}

func TestDiscoverNativeEnvironmentsAndNoMutation(t *testing.T) {
	opts := discoveryFixture(t)
	customClaude, customGrok := filepath.Join(opts.Home, "custom-claude"), filepath.Join(opts.Home, "custom-grok")
	t.Setenv("CLAUDE_CONFIG_DIR", customClaude)
	t.Setenv("GROK_HOME", customGrok)
	writeDiscoveryClaude(t, opts.Home, "unused-host", "unused@example.test", "unused-host")
	writeDiscoveryFile(t, filepath.Join(customClaude, ".credentials.json"), `{"claudeAiOauth":{"accessToken":"configured-access","refreshToken":"configured-refresh","expiresAt":1791324000000}}`)
	writeDiscoveryFile(t, filepath.Join(customClaude, ".claude.json"), `{"oauthAccount":{"accountUuid":"configured","emailAddress":"configured@example.test"}}`)
	writeDiscoveryGrok(t, customGrok, "grok-live", "grok@example.test", "grok-live")
	writeDiscoveryGrok(t, filepath.Join(opts.Home, ".grok"), "unused-grok", "unused@example.test", "unused-grok")
	writeDiscoveryShallow(t, opts, "parallel", "parallel", "parallel@example.test", "parallel-refresh")
	for _, providerID := range []string{"claude", "grok"} {
		prof := &profile.Profile{Provider: providerID, Name: "isolated", AuthMode: "oauth", BasePath: filepath.Join(opts.ProfilesPath, providerID, "isolated")}
		data, err := json.Marshal(prof)
		if err != nil {
			t.Fatal(err)
		}
		writeDiscoveryFile(t, filepath.Join(prof.BasePath, "profile.json"), string(data))
		if providerID == "claude" {
			config := filepath.Join(prof.XDGConfigPath(), "claude-code")
			writeDiscoveryFile(t, filepath.Join(config, ".credentials.json"), `{"claudeAiOauth":{"accessToken":"isolated-access","refreshToken":"isolated-refresh","expiresAt":1791324000000}}`)
			writeDiscoveryFile(t, filepath.Join(config, ".claude.json"), `{"oauthAccount":{"accountUuid":"isolated-claude","emailAddress":"isolated@example.test"}}`)
		} else {
			writeDiscoveryGrok(t, filepath.Join(prof.HomePath(), ".grok"), "isolated-grok", "isolated-grok@example.test", "isolated-grok-refresh")
		}
	}
	before := discoveryTree(t, filepath.Dir(opts.Home))
	grants, err := Discover(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if after := discoveryTree(t, filepath.Dir(opts.Home)); !reflect.DeepEqual(before, after) {
		t.Fatal("read-only discovery changed files, links, or directories")
	}
	if len(grants) != 5 {
		t.Fatalf("got %d grants, want 5", len(grants))
	}
	for _, grant := range grants {
		if grant.BlockedReason != "" {
			t.Errorf("%s blocked: %s", grant.Ref(), grant.BlockedReason)
		}
	}
	hostClaude := findDiscoveryGrant(t, grants, "host:claude")
	if hostClaude.AuthPath != filepath.Join(customClaude, ".credentials.json") || hostClaude.Identity.AccountID != "configured" {
		t.Fatalf("configured host source = %+v", hostClaude)
	}
	hostGrok := findDiscoveryGrant(t, grants, "host:grok")
	if hostGrok.AuthPath != filepath.Join(customGrok, "auth.json") || hostGrok.Identity.AccountID != "grok-live" {
		t.Fatalf("configured Grok source = %+v", hostGrok)
	}
	shallowGrant := findDiscoveryGrant(t, grants, "shallow:claude/parallel")
	wantEnv, wantScrub := shallow.SpawnEnv("claude", shallowGrant.Home, "parallel", false, false)
	wantScrub = append(wantScrub, "XDG_CONFIG_HOME")
	if !maps.Equal(shallowGrant.Env, wantEnv) || !reflect.DeepEqual(shallowGrant.Scrub, wantScrub) {
		t.Fatalf("keepalive shallow environment differs from shallow-spawn: %+v", shallowGrant)
	}
	for _, providerID := range []string{"claude", "grok"} {
		grant := findDiscoveryGrant(t, grants, "isolated:"+providerID+"/isolated")
		prof := &profile.Profile{BasePath: filepath.Join(opts.ProfilesPath, providerID, "isolated")}
		var expected map[string]string
		if providerID == "claude" {
			expected, err = claudeprovider.New().Env(context.Background(), prof)
		} else {
			expected, err = grokprovider.New().Env(context.Background(), prof)
		}
		if err != nil || !maps.Equal(grant.Env, expected) {
			t.Fatalf("isolated environment differs from native provider: %+v", grant.Env)
		}
	}
}

func discoveryTree(t *testing.T, root string) map[string]string {
	t.Helper()
	result := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		value := info.Mode().String() + ":" + info.ModTime().String()
		if d.Type()&os.ModeSymlink != 0 {
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			value += ":" + target
		} else if !d.IsDir() {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			value += ":" + fingerprint(data)
		}
		result[path] = value
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestDiscoverRejectsVaultAliases(t *testing.T) {
	opts := discoveryFixture(t)
	opts.Provider = "grok"
	vaultConfig := filepath.Join(opts.VaultPath, "grok", "saved")
	writeDiscoveryGrok(t, vaultConfig, "saved", "saved@example.test", "saved-refresh")
	if err := os.MkdirAll(opts.Home, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(vaultConfig, filepath.Join(opts.Home, ".grok")); err != nil {
		t.Fatal(err)
	}
	grants, err := Discover(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	grant := findDiscoveryGrant(t, grants, "host:grok")
	if !strings.Contains(grant.BlockedReason, "vault snapshots") {
		t.Fatalf("vault alias accepted: %+v", grant)
	}
	if _, err := ReadCredential(grant); err == nil {
		t.Fatal("vault alias became a readable live source")
	}
}

func TestDiscoverRejectsVaultHardLink(t *testing.T) {
	opts := discoveryFixture(t)
	opts.Provider = "grok"
	vaultConfig := filepath.Join(opts.VaultPath, "grok", "saved")
	writeDiscoveryGrok(t, vaultConfig, "saved", "saved@example.test", "saved-refresh")
	live := filepath.Join(opts.Home, ".grok", "auth.json")
	if err := os.MkdirAll(filepath.Dir(live), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(vaultConfig, "auth.json"), live); err != nil {
		t.Fatal(err)
	}
	grants, err := Discover(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	grant := findDiscoveryGrant(t, grants, "host:grok")
	if !strings.Contains(grant.BlockedReason, "vault snapshots") {
		t.Fatalf("hard-linked vault credential accepted: %+v", grant)
	}
}

func TestDiscoverRejectsNativeCredentialFileLinks(t *testing.T) {
	for _, tc := range []struct {
		name     string
		link     func(string, string) error
		want     string
		dangling bool
	}{
		{"file symlink", os.Symlink, "file symlink", false},
		{"dangling file symlink", os.Symlink, "file symlink", true},
		{"hard link outside discovered homes", os.Link, "multiple hard links", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := discoveryFixture(t)
			opts.Provider = "grok"
			original := filepath.Join(filepath.Dir(opts.Home), "independent-native-home")
			if !tc.dangling {
				writeDiscoveryGrok(t, original, "live", "live@example.test", "synthetic-refresh")
			}
			alias := filepath.Join(opts.Home, ".grok", "auth.json")
			if err := os.MkdirAll(filepath.Dir(alias), 0700); err != nil {
				t.Fatal(err)
			}
			if err := tc.link(filepath.Join(original, "auth.json"), alias); err != nil {
				t.Fatal(err)
			}
			grants, err := Discover(context.Background(), opts)
			if err != nil {
				t.Fatal(err)
			}
			grant := findDiscoveryGrant(t, grants, "host:grok")
			if !strings.Contains(grant.BlockedReason, tc.want) || grant.Owner != "" {
				t.Fatalf("linked native source not refused: %+v", grant)
			}
			if _, err := ReadCredential(grant); err == nil {
				t.Fatal("linked native file became a runnable source")
			}
		})
	}
}

func TestDiscoverRejectsHardlinkedLiveHomes(t *testing.T) {
	opts := discoveryFixture(t)
	opts.Provider = "grok"
	writeDiscoveryGrok(t, filepath.Join(opts.Home, ".grok"), "account", "account@example.test", "synthetic-family")
	prof := &profile.Profile{Provider: "grok", Name: "linked", AuthMode: "oauth", BasePath: filepath.Join(opts.ProfilesPath, "grok", "linked")}
	metadata, err := json.Marshal(prof)
	if err != nil {
		t.Fatal(err)
	}
	writeDiscoveryFile(t, filepath.Join(prof.BasePath, "profile.json"), string(metadata))
	alias := filepath.Join(prof.HomePath(), ".grok", "auth.json")
	if err := os.MkdirAll(filepath.Dir(alias), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(opts.Home, ".grok", "auth.json"), alias); err != nil {
		t.Fatal(err)
	}
	grants, err := Discover(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(grants) != 2 {
		t.Fatalf("got %d grants, want both linked homes", len(grants))
	}
	for _, grant := range grants {
		if grant.BlockedReason == "" || grant.Owner != "" {
			t.Fatalf("hardlinked homes must both refuse renewal: %+v", grant)
		}
	}
}

func TestDiscoverMissingHostAndRegisteredHomes(t *testing.T) {
	opts := discoveryFixture(t)
	grants, err := Discover(context.Background(), opts)
	if err != nil || len(grants) != 0 {
		t.Fatalf("unconfigured host should have no live grants: %+v err=%v", grants, err)
	}
	writeDiscoveryFile(t, filepath.Join(opts.ShallowBase, "not-logged-in", shallow.ProfileMetaFilename), `{"provider":"claude","name":"not-logged-in"}`)
	grants, err = Discover(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	grant := findDiscoveryGrant(t, grants, "shallow:claude/not-logged-in")
	if len(grants) != 1 || grant.BlockedReason == "" {
		t.Fatalf("registered missing credential should remain visible: %+v", grants)
	}
	if _, err := ReadCredential(grant); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing credential classification lost: %v", err)
	}
}

func TestDiscoverExcludesHiddenHomesBeforeOwnershipAndRenewal(t *testing.T) {
	for _, providerID := range []string{"claude", "grok"} {
		t.Run(providerID, func(t *testing.T) {
			opts := discoveryFixture(t)
			opts.Provider = providerID
			t.Setenv("CAAM_KEYCHAIN", "0")
			const account, email, refresh = "live-account", "live@example.test", "synthetic-shared-family"
			if providerID == "claude" {
				writeDiscoveryClaude(t, opts.Home, account, email, refresh)
			} else {
				writeDiscoveryGrok(t, filepath.Join(opts.Home, ".grok"), account, email, refresh)
			}
			for _, name := range []string{".personal", ".CAAM_IMPORT_partial", ".IMPORT_TMP_work_123", "_original", "_caam-vault-backup~private"} {
				if providerID == "claude" {
					writeDiscoveryShallow(t, opts, name, account, email, refresh)
				}
				prof := &profile.Profile{Provider: providerID, Name: name, AuthMode: "oauth", BasePath: filepath.Join(opts.ProfilesPath, providerID, name)}
				metadata, err := json.Marshal(prof)
				if err != nil {
					t.Fatal(err)
				}
				writeDiscoveryFile(t, filepath.Join(prof.BasePath, "profile.json"), string(metadata))
				if providerID == "claude" {
					writeDiscoveryClaude(t, prof.HomePath(), account, email, refresh)
				} else {
					writeDiscoveryGrok(t, filepath.Join(prof.HomePath(), ".grok"), account, email, refresh)
				}
			}
			before := discoveryTree(t, filepath.Dir(opts.Home))
			grants, err := Discover(context.Background(), opts)
			if err != nil {
				t.Fatal(err)
			}
			if len(grants) != 1 || grants[0].Ref() != "host:"+providerID || grants[0].BlockedReason != "" {
				t.Fatalf("hidden home became a renewal candidate or blocked the live owner: %+v", grants)
			}
			if after := discoveryTree(t, filepath.Dir(opts.Home)); !reflect.DeepEqual(before, after) {
				t.Fatal("candidate discovery changed native or hidden profile files")
			}
		})
	}
}

func TestDiscoverIsolatedClaudeRefusesMultipleCredentialLocations(t *testing.T) {
	opts := discoveryFixture(t)
	opts.Provider = "claude"
	prof := &profile.Profile{Provider: "claude", Name: "work", AuthMode: "oauth", BasePath: filepath.Join(opts.ProfilesPath, "claude", "work")}
	data, err := json.Marshal(prof)
	if err != nil {
		t.Fatal(err)
	}
	writeDiscoveryFile(t, filepath.Join(prof.BasePath, "profile.json"), string(data))
	writeDiscoveryClaude(t, prof.HomePath(), "legacy", "legacy@example.test", "legacy-refresh")
	configured := filepath.Join(prof.XDGConfigPath(), "claude-code")
	writeDiscoveryFile(t, filepath.Join(configured, ".credentials.json"), `{"claudeAiOauth":{"accessToken":"configured-access","refreshToken":"configured-refresh","expiresAt":1791324000000}}`)
	writeDiscoveryFile(t, filepath.Join(configured, ".claude.json"), `{"oauthAccount":{"accountUuid":"configured","emailAddress":"configured@example.test"}}`)
	grants, err := Discover(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	grant := findDiscoveryGrant(t, grants, "isolated:claude/work")
	if !strings.Contains(grant.BlockedReason, "conflicting accounts") {
		t.Fatalf("ambiguous native credential selection accepted: %+v", grant)
	}
}

func TestDiscoverIsolatedClaudeLegacyMetadataUsesSelectedStore(t *testing.T) {
	for _, state := range []string{"legacy metadata", "config metadata", "malformed config metadata"} {
		t.Run(state, func(t *testing.T) {
			opts := discoveryFixture(t)
			opts.Provider = "claude"
			prof := &profile.Profile{Provider: "claude", Name: "work", AuthMode: "oauth", BasePath: filepath.Join(opts.ProfilesPath, "claude", "work")}
			data, err := json.Marshal(prof)
			if err != nil {
				t.Fatal(err)
			}
			writeDiscoveryFile(t, filepath.Join(prof.BasePath, "profile.json"), string(data))
			writeDiscoveryClaude(t, prof.HomePath(), "old-location", "old@example.test", "private-refresh")
			wantState := filepath.Join(prof.HomePath(), ".claude.json")
			wantID := "old-location"
			if state != "legacy metadata" {
				wantState = filepath.Join(prof.HomePath(), ".claude", ".claude.json")
				wantID = "native-location"
				body := `{"oauthAccount":{"accountUuid":"native-location","emailAddress":"native@example.test"}}`
				if state == "malformed config metadata" {
					body = `{broken`
				}
				writeDiscoveryFile(t, wantState, body)
			}
			before := discoveryTree(t, filepath.Dir(opts.Home))
			grants, err := Discover(context.Background(), opts)
			if err != nil {
				t.Fatal(err)
			}
			grant := findDiscoveryGrant(t, grants, "isolated:claude/work")
			if grant.AuthPath != filepath.Join(prof.HomePath(), ".claude", ".credentials.json") || grant.IdentityPath != wantState {
				t.Fatalf("selected legacy paths changed: %+v", grant)
			}
			if state == "malformed config metadata" {
				if grant.BlockedReason == "" {
					t.Fatal("malformed selected metadata fell back to ignored legacy identity")
				}
			} else if grant.BlockedReason != "" || grant.Identity.AccountID != wantID {
				t.Fatalf("wrong selected identity: %+v", grant)
			}
			if after := discoveryTree(t, filepath.Dir(opts.Home)); !reflect.DeepEqual(before, after) {
				t.Fatal("discovery migrated metadata or changed a native credential")
			}
		})
	}
}

func TestDiscoverIsolatedClaudeDoesNotRenewIgnoredLegacyOAuth(t *testing.T) {
	for _, filename := range []string{"auth.json", "settings.json"} {
		t.Run(filename, func(t *testing.T) {
			opts := discoveryFixture(t)
			opts.Provider = "claude"
			prof := &profile.Profile{Provider: "claude", Name: "work", AuthMode: "oauth", BasePath: filepath.Join(opts.ProfilesPath, "claude", "work")}
			data, err := json.Marshal(prof)
			if err != nil {
				t.Fatal(err)
			}
			writeDiscoveryFile(t, filepath.Join(prof.BasePath, "profile.json"), string(data))
			writeDiscoveryClaude(t, prof.HomePath(), "ignored", "ignored@example.test", "ignored-refresh")
			selected := filepath.Join(prof.XDGConfigPath(), "claude-code")
			body := `{"accessToken":"native-selected-access"}`
			if filename == "settings.json" {
				body = `{"apiKeyHelper":"native-selected-helper"}`
			}
			writeDiscoveryFile(t, filepath.Join(selected, filename), body)
			before := discoveryTree(t, filepath.Dir(opts.Home))
			grants, err := Discover(context.Background(), opts)
			if err != nil {
				t.Fatal(err)
			}
			grant := findDiscoveryGrant(t, grants, "isolated:claude/work")
			if grant.BlockedReason == "" || grant.AuthPath != filepath.Join(selected, ".credentials.json") || grant.Env["CLAUDE_CONFIG_DIR"] != selected {
				t.Fatalf("missing native OAuth fell back to ignored legacy login: %+v", grant)
			}
			if after := discoveryTree(t, filepath.Dir(opts.Home)); !reflect.DeepEqual(before, after) {
				t.Fatal("discovery changed the selected or ignored store")
			}
		})
	}
}

func TestDiscoverPhysicalAliasesHaveOneOwner(t *testing.T) {
	opts := discoveryFixture(t)
	opts.Provider = "claude"
	writeDiscoveryClaude(t, opts.Home, "account", "account@example.test", "shared-refresh")
	workHome := filepath.Join(opts.ShallowBase, "work")
	writeDiscoveryFile(t, filepath.Join(workHome, shallow.ProfileMetaFilename), `{"provider":"claude","name":"work"}`)
	if err := os.Symlink(filepath.Join(opts.Home, ".claude"), filepath.Join(workHome, ".claude")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(opts.Home, ".claude.json"), filepath.Join(workHome, ".claude.json")); err != nil {
		t.Fatal(err)
	}
	grants, err := Discover(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	host := findDiscoveryGrant(t, grants, "host:claude")
	work := findDiscoveryGrant(t, grants, "shallow:claude/work")
	if host.Owner != work.Ref() || host.BlockedReason == "" || work.BlockedReason != "" {
		t.Fatalf("physical alias ownership: host=%+v work=%+v", host, work)
	}
}

func TestReadCredentialRejectsCallerMutation(t *testing.T) {
	opts := discoveryFixture(t)
	opts.Provider = "grok"
	writeDiscoveryGrok(t, filepath.Join(opts.Home, ".grok"), "live", "live@example.test", "live-refresh")
	grants, err := Discover(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	original := findDiscoveryGrant(t, grants, "host:grok")
	for _, tc := range []struct {
		name   string
		change func(*Grant)
	}{
		{"path", func(g *Grant) { g.AuthPath = filepath.Join(opts.VaultPath, "grok", "saved", "auth.json") }},
		{"provider", func(g *Grant) { g.Provider = "claude" }},
		{"home", func(g *Grant) { g.Home = opts.VaultPath }},
		{"environment", func(g *Grant) { g.Env["GROK_HOME"] = opts.VaultPath }},
		{"scrub", func(g *Grant) { g.Scrub = append(g.Scrub, "HOME") }},
		{"identity", func(g *Grant) { g.Identity.AccountID = "other" }},
		{"block reason", func(g *Grant) { g.BlockedReason = "different policy" }},
		{"owner", func(g *Grant) { g.Owner = "shallow:grok/fake" }},
		{"unbound", func(g *Grant) { g.source = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := original
			g.Env = maps.Clone(g.Env)
			tc.change(&g)
			if _, err := ReadCredential(g); err == nil {
				t.Fatal("mutated source accepted")
			}
		})
	}
	// A legitimate native atomic rewrite stays at the same source path.
	writeDiscoveryGrok(t, filepath.Join(opts.Home, ".grok"), "live", "live@example.test", "rotated-refresh")
	snapshot, err := ReadCredential(original)
	if err != nil || snapshot.RefreshFingerprint == original.RefreshFingerprint || !SameAccount(snapshot.Identity, original.Identity) {
		t.Fatalf("native token rotation rejected: %+v err=%v", snapshot, err)
	}
	serialized, err := json.Marshal(struct {
		Grant    Grant
		Snapshot CredentialSnapshot
	}{original, snapshot})
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"live-refresh", "rotated-refresh", original.RefreshFingerprint, original.CredentialFingerprint, "GROK_HOME"} {
		if strings.Contains(string(serialized), secret) {
			t.Errorf("serialized sensitive value %q", secret)
		}
	}
}

func TestReadCredentialMalformedControls(t *testing.T) {
	for _, tc := range []struct{ name, provider, credential, state string }{
		{"null object", "claude", `null`, ""},
		{"missing OAuth grant", "claude", `{}`, ""},
		{"null OAuth grant", "claude", `{"claudeAiOauth":null}`, ""},
		{"null access", "claude", `{"claudeAiOauth":{"accessToken":null,"refreshToken":"r"}}`, ""},
		{"empty access", "claude", `{"claudeAiOauth":{"accessToken":"","refreshToken":"r"}}`, ""},
		{"null refresh", "claude", `{"claudeAiOauth":{"accessToken":"a","refreshToken":null}}`, ""},
		{"null expiry", "claude", `{"claudeAiOauth":{"accessToken":"a","expiresAt":null}}`, ""},
		{"negative expiry", "claude", `{"claudeAiOauth":{"accessToken":"a","expiresAt":-1}}`, ""},
		{"fractional expiry", "claude", `{"claudeAiOauth":{"accessToken":"a","expiresAt":123.5}}`, ""},
		{"overflow expiry", "grok", `{"key":"a","expires_at":99999999999999999999999999}`, ""},
		{"malformed time", "grok", `{"key":"a","expires_at":"2026-99-99T12:00:00Z"}`, ""},
		{"conflicting expiry", "grok", `{"key":"a","expires_at":"2026-10-06T22:00:00Z","expiry":"2026-10-06T21:00:00Z"}`, ""},
		{"conflicting token aliases", "grok", `{"key":"a","access_token":"b"}`, ""},
		{"multiple native entries", "grok", `{"issuer1":{"key":"a","user_id":"a"},"issuer2":{"key":"b","user_id":"b"}}`, ""},
		{"null identity", "grok", `{"key":"a","user_id":null}`, ""},
		{"bad paired state", "claude", `{"claudeAiOauth":{"accessToken":"a"}}`, `{"oauthAccount":`},
		{"conflicting paired account", "claude", `{"claudeAiOauth":{"accessToken":"a","accountId":"a","email":"a@example.test"}}`, `{"oauthAccount":{"accountUuid":"b","emailAddress":"a@example.test"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			authPath, statePath := filepath.Join(root, "auth.json"), ""
			writeDiscoveryFile(t, authPath, tc.credential)
			if tc.state != "" {
				statePath = filepath.Join(root, ".claude.json")
				writeDiscoveryFile(t, statePath, tc.state)
			}
			if _, err := readCredentialFiles(tc.provider, authPath, statePath); err == nil {
				t.Fatal("malformed credential accepted")
			}
		})
	}
	if _, err := readCredentialFiles("grok", filepath.Join(t.TempDir(), "missing-auth.json"), ""); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file error loses classification: %v", err)
	}
}

func TestReadCredentialUsesPairedClaudeState(t *testing.T) {
	opts := discoveryFixture(t)
	opts.Provider = "claude"
	writeDiscoveryShallow(t, opts, "work", "actual", "actual@example.test", "actual-refresh")
	workHome := filepath.Join(opts.ShallowBase, "work")
	// This historical nested file may be shared by the shallow symlink farm.
	// Its identity must not outrank the shallow HOME's own account state.
	writeDiscoveryFile(t, filepath.Join(workHome, ".claude", ".claude.json"), `{"oauthAccount":{"accountUuid":"stale","emailAddress":"stale@example.test"}}`)
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(workHome, ".claude"))
	grants, err := Discover(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	work := findDiscoveryGrant(t, grants, "shallow:claude/work")
	if work.Identity.AccountID != "actual" {
		t.Fatalf("wrong paired state: %+v", work.Identity)
	}
}

func TestSameAccountAuthority(t *testing.T) {
	for _, tc := range []struct {
		name string
		a, b AccountIdentity
		want bool
	}{
		{"known IDs disagree", AccountIdentity{AccountID: "one", Email: "same@example.test"}, AccountIdentity{AccountID: "two", Email: "same@example.test"}, false},
		{"known ID survives email change", AccountIdentity{AccountID: "one", Email: "old@example.test"}, AccountIdentity{AccountID: "one", Email: "new@example.test"}, true},
		{"email fallback without provider organization", AccountIdentity{Email: "Same@Example.test"}, AccountIdentity{AccountID: "one", Email: "same@example.test"}, true},
		{"both unknown", AccountIdentity{}, AccountIdentity{}, false},
		{"one unknown", AccountIdentity{}, AccountIdentity{AccountID: "one", Email: "one@example.test"}, false},
		{"same account different organization", AccountIdentity{AccountID: "one", OrganizationID: "personal", Email: "same@example.test"}, AccountIdentity{AccountID: "one", OrganizationID: "team", Email: "same@example.test"}, false},
		{"organization cannot fall back to email", AccountIdentity{OrganizationID: "team", Email: "same@example.test"}, AccountIdentity{AccountID: "one", Email: "same@example.test"}, false},
		{"same account and organization", AccountIdentity{AccountID: "one", OrganizationID: "team", Email: "old@example.test"}, AccountIdentity{AccountID: "one", OrganizationID: "team", Email: "new@example.test"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if SameAccount(tc.a, tc.b) != tc.want {
				t.Fatal("wrong account comparison")
			}
		})
	}
}

func TestAccountThrottleDistinguishesSameEmailOrganizations(t *testing.T) {
	personal := AccountIdentity{AccountID: "same-account", OrganizationID: "personal", Email: "shared@example.test"}
	team := personal
	team.OrganizationID = "team"
	if accountStateKey(personal) == accountStateKey(team) {
		t.Fatal("personal and Team organization share a renewal throttle")
	}
	team.Email = "renamed@example.test"
	original := team
	original.Email = "shared@example.test"
	if accountStateKey(team) != accountStateKey(original) {
		t.Fatal("email rename changed the stable account-and-organization throttle")
	}
}

func TestDiscoverClaudePathAndNativeEnvironmentAgree(t *testing.T) {
	for _, kind := range []string{"host legacy", "host default XDG", "host explicit XDG", "shallow legacy", "isolated legacy"} {
		t.Run(kind, func(t *testing.T) {
			opts := discoveryFixture(t)
			opts.Provider = "claude"
			ref, home := "host:claude", opts.Home
			configured := ""
			switch kind {
			case "host default XDG", "host explicit XDG":
				xdg := filepath.Join(home, ".config")
				if kind == "host explicit XDG" {
					xdg = filepath.Join(filepath.Dir(home), "custom-xdg")
					t.Setenv("XDG_CONFIG_HOME", xdg)
				}
				configured = filepath.Join(xdg, "claude-code")
				writeDiscoveryFile(t, filepath.Join(configured, ".credentials.json"), `{"claudeAiOauth":{"accessToken":"native-access","refreshToken":"native-refresh","expiresAt":1791324000000}}`)
				writeDiscoveryFile(t, filepath.Join(configured, ".claude.json"), `{"oauthAccount":{"accountUuid":"owner","emailAddress":"owner@example.test"}}`)
			case "shallow legacy":
				ref = "shallow:claude/work"
				home = filepath.Join(opts.ShallowBase, "work")
				writeDiscoveryShallow(t, opts, "work", "owner", "owner@example.test", "native-refresh")
			case "isolated legacy":
				ref = "isolated:claude/work"
				prof := &profile.Profile{Provider: "claude", Name: "work", AuthMode: "oauth", BasePath: filepath.Join(opts.ProfilesPath, "claude", "work")}
				data, err := json.Marshal(prof)
				if err != nil {
					t.Fatal(err)
				}
				writeDiscoveryFile(t, filepath.Join(prof.BasePath, "profile.json"), string(data))
				home = prof.HomePath()
				writeDiscoveryClaude(t, home, "owner", "owner@example.test", "native-refresh")
			default:
				writeDiscoveryClaude(t, home, "owner", "owner@example.test", "native-refresh")
			}
			before := discoveryTree(t, filepath.Dir(opts.Home))
			grants, err := Discover(context.Background(), opts)
			if err != nil {
				t.Fatal(err)
			}
			grant := findDiscoveryGrant(t, grants, ref)
			if grant.BlockedReason != "" || grant.Identity.AccountID != "owner" {
				t.Fatalf("selected source is unusable: %+v", grant)
			}
			inherited := []string{"HOME=caller", "CLAUDE_CONFIG_DIR=caller-config", "XDG_CONFIG_HOME=caller-xdg", "PATH=keep-path"}
			env := discoveryEnvMap(nativeEnvForOS(grant, inherited, "linux"))
			wantAuth, wantIdentity := filepath.Join(home, ".claude", ".credentials.json"), filepath.Join(home, ".claude.json")
			if configured != "" {
				wantAuth, wantIdentity = filepath.Join(configured, ".credentials.json"), filepath.Join(configured, ".claude.json")
				if env["CLAUDE_CONFIG_DIR"] != configured || env["XDG_CONFIG_HOME"] != filepath.Dir(configured) {
					t.Fatalf("XDG source is not pinned: %+v", env)
				}
			} else if kind == "isolated legacy" {
				if env["CLAUDE_CONFIG_DIR"] != filepath.Join(home, ".claude") || env["XDG_CONFIG_HOME"] != filepath.Join(filepath.Dir(home), "xdg_config") {
					t.Fatalf("isolated legacy source differs from provider-selected config: %+v", env)
				}
			} else if env["CLAUDE_CONFIG_DIR"] != "" || env["XDG_CONFIG_HOME"] != "" {
				t.Fatalf("legacy source inherited a competing config directory: %+v", env)
			}
			if grant.AuthPath != wantAuth || grant.IdentityPath != wantIdentity || env["HOME"] != home || env["PATH"] != "keep-path" {
				t.Fatalf("native environment disagrees with selected source: %+v, %+v", grant, env)
			}
			if after := discoveryTree(t, filepath.Dir(opts.Home)); !reflect.DeepEqual(before, after) {
				t.Fatal("discovery or environment construction changed caller or profile files")
			}
		})
	}
}

func discoveryEnvMap(entries []string) map[string]string {
	values := make(map[string]string, len(entries))
	for _, entry := range entries {
		key, value, ok := strings.Cut(entry, "=")
		if ok {
			values[key] = value
		}
	}
	return values
}

func TestNativeEnvScrubsAuthenticationAndWindowsHomeAliases(t *testing.T) {
	for _, goos := range []string{"linux", "windows"} {
		t.Run(goos, func(t *testing.T) {
			grant := Grant{Provider: "claude", Env: map[string]string{"HOME": "selected-home", "GROK_HOME": "selected-grok"},
				Scrub: []string{"CLAUDE_CONFIG_DIR", "XDG_CONFIG_HOME"}}
			inherited := []string{"PATH=keep-path", "HOME=caller-home", "GROK_HOME=caller-grok", "CLAUDE_CONFIG_DIR=caller-config", "XDG_CONFIG_HOME=caller-xdg"}
			dropped := []string{"CLAUDE_CODE_SIMPLE", "CLAUDE_CODE_PLUGIN_DIRS", "CLAUDE_CODE_RETRY_WATCHDOG",
				"CLAUDE_SECURESTORAGE_CONFIG_DIR",
				"ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_CUSTOM_HEADERS", "ANTHROPIC_DEFAULT_HAIKU_MODEL", "ANTHROPIC_BASE_URL",
				"CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR", "CLAUDE_CODE_USE_ANTHROPIC_AWS", "CLAUDE_CODE_USE_MANTLE",
				"GROK_API_KEY", "GROK_AUTH_PATH", "GROK_BASE_URL", "XAI_BASE_URL"}
			for _, key := range dropped {
				inherited = append(inherited, key+"=ambient-override")
				if goos == "windows" {
					inherited = append(inherited, strings.ToLower(key)+"=mixed-case-override")
				}
			}
			if goos == "windows" {
				inherited = append(inherited, "Home=caller-alias", "Grok_Home=caller-alias", "UserProfile=caller-user", "HomeDrive=C:", "HomePath=caller-path", "Claude_Config_Dir=caller-config", "Xdg_Config_Home=caller-xdg")
			}
			env := discoveryEnvMap(nativeEnvForOS(grant, inherited, goos))
			for _, key := range dropped {
				if _, ok := env[key]; ok {
					t.Errorf("native environment kept %s", key)
				}
			}
			if env["HOME"] != "selected-home" || env["GROK_HOME"] != "selected-grok" || env["PATH"] != "keep-path" || env["CLAUDE_CONFIG_DIR"] != "" || env["XDG_CONFIG_HOME"] != "" {
				t.Fatalf("source environment was redirected: %+v", env)
			}
			if goos == "windows" {
				if env["USERPROFILE"] != "selected-home" || env["HOMEDRIVE"] != "" || env["HOMEPATH"] != "" {
					t.Fatalf("Windows home escaped selected source: %+v", env)
				}
				for key := range env {
					if key != strings.ToUpper(key) {
						t.Errorf("mixed-case Windows alias survived: %s", key)
					}
				}
			}
		})
	}
}

func TestDiscoverRefusesCompetingNativeClaudePaths(t *testing.T) {
	opts := discoveryFixture(t)
	opts.Provider = "claude"
	writeDiscoveryClaude(t, opts.Home, "legacy", "legacy@example.test", "legacy-refresh")
	xdg := filepath.Join(opts.Home, ".config", "claude-code")
	writeDiscoveryFile(t, filepath.Join(xdg, ".credentials.json"), `{"claudeAiOauth":{"accessToken":"xdg-access","refreshToken":"xdg-refresh","expiresAt":1791324000000,"accountId":"xdg"}}`)
	grants, err := Discover(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if reason := findDiscoveryGrant(t, grants, "host:claude").BlockedReason; !strings.Contains(reason, "both legacy and XDG") {
		t.Fatalf("competing native paths were silently selected: %q", reason)
	}
}

func TestDiscoverInvalidCredentialRetainsKnownOwnership(t *testing.T) {
	for _, providerID := range []string{"claude", "grok"} {
		for _, invalid := range []string{"expiry", "refresh"} {
			t.Run(providerID+"/"+invalid, func(t *testing.T) {
				opts := discoveryFixture(t)
				opts.Provider = providerID
				prof := &profile.Profile{Provider: providerID, Name: "duplicate", AuthMode: "oauth", BasePath: filepath.Join(opts.ProfilesPath, providerID, "duplicate")}
				data, err := json.Marshal(prof)
				if err != nil {
					t.Fatal(err)
				}
				writeDiscoveryFile(t, filepath.Join(prof.BasePath, "profile.json"), string(data))
				expires, refresh := `1791324000000`, `"old-refresh"`
				if invalid == "expiry" {
					expires = `"unreadable"`
				} else {
					refresh = `17`
				}
				if providerID == "claude" {
					writeDiscoveryClaude(t, opts.Home, "same-account", "same@example.test", "host-refresh")
					writeDiscoveryFile(t, filepath.Join(prof.HomePath(), ".claude", ".credentials.json"), `{"claudeAiOauth":{"accessToken":"old-access","refreshToken":`+refresh+`,"expiresAt":`+expires+`}}`)
					writeDiscoveryFile(t, filepath.Join(prof.HomePath(), ".claude.json"), `{"oauthAccount":{"accountUuid":"same-account","emailAddress":"same@example.test"}}`)
				} else {
					writeDiscoveryGrok(t, filepath.Join(opts.Home, ".grok"), "same-account", "same@example.test", "host-refresh")
					writeDiscoveryFile(t, filepath.Join(prof.HomePath(), ".grok", "auth.json"), `{"access_token":"old-access","refresh_token":`+refresh+`,"expires_at":`+expires+`,"user_id":"same-account","email":"same@example.test"}`)
				}
				grants, err := Discover(context.Background(), opts)
				if err != nil {
					t.Fatal(err)
				}
				for _, ref := range []string{"host:" + providerID, "isolated:" + providerID + "/duplicate"} {
					grant := findDiscoveryGrant(t, grants, ref)
					if grant.Identity.AccountID != "same-account" || !strings.Contains(grant.BlockedReason, "ambiguous live grant owners") {
						t.Fatalf("malformed duplicate hid its owner: %+v", grant)
					}
				}
			})
		}
	}
}

// A second, separate sign-in to the same account has its own token values, but
// discovery cannot tell it from a copy that rotated later. Both homes stay
// blocked, and the hint must say so instead of suggesting a separate sign-in.
func TestDiscoverSeparateSignInsToOneAccountStayAmbiguous(t *testing.T) {
	opts := discoveryFixture(t)
	opts.Provider = "claude"
	writeDiscoveryClaude(t, opts.Home, "shared-account", "shared@example.test", "host-family")
	for _, isolated := range []struct{ name, id, email, refresh string }{
		{"main", "shared-account", "shared@example.test", "separate-login-family"},
		{"other", "other-account", "other@example.test", "other-family"},
	} {
		prof := &profile.Profile{Provider: "claude", Name: isolated.name, AuthMode: "oauth", BasePath: filepath.Join(opts.ProfilesPath, "claude", isolated.name)}
		data, err := json.Marshal(prof)
		if err != nil {
			t.Fatal(err)
		}
		writeDiscoveryFile(t, filepath.Join(prof.BasePath, "profile.json"), string(data))
		writeDiscoveryClaude(t, prof.HomePath(), isolated.id, isolated.email, isolated.refresh)
	}
	grants, err := Discover(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{"host:claude", "isolated:claude/main"} {
		grant := findDiscoveryGrant(t, grants, ref)
		reason := grant.BlockedReason
		if !strings.Contains(reason, "ambiguous live grant owners: host:claude, isolated:claude/main;") ||
			!strings.Contains(reason, "one live home per account") || !strings.Contains(reason, "sign out of all but one") {
			t.Fatalf("%s was not blocked with the one-home-per-account hint: %q", ref, reason)
		}
		if strings.Contains(reason, "sign in independently") {
			t.Fatalf("%s hint still suggests a separate sign-in clears the block: %q", ref, reason)
		}
	}
	if other := findDiscoveryGrant(t, grants, "isolated:claude/other"); other.BlockedReason != "" || other.Owner != "" {
		t.Fatalf("a home outside the ambiguous group was blocked: %+v", other)
	}
}

func TestDiscoverInvalidHostStillYieldsToUniqueShallowOwner(t *testing.T) {
	opts := discoveryFixture(t)
	opts.Provider = "claude"
	writeDiscoveryClaude(t, opts.Home, "owner", "owner@example.test", "old-refresh")
	writeDiscoveryFile(t, filepath.Join(opts.Home, ".claude", ".credentials.json"), `{"claudeAiOauth":{"accessToken":"old-access","refreshToken":null,"expiresAt":"unreadable"}}`)
	writeDiscoveryShallow(t, opts, "work", "owner", "owner@example.test", "current-refresh")
	bindDiscoveryClaude(t, opts.Home, "owner", "org-owner", "owner@example.test")
	bindDiscoveryClaude(t, filepath.Join(opts.ShallowBase, "work"), "owner", "org-owner", "owner@example.test")
	grants, err := Discover(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if host := findDiscoveryGrant(t, grants, "host:claude"); host.Owner != "shallow:claude/work" || host.Identity.AccountID != "owner" {
		t.Fatalf("invalid host did not retain its known shallow owner: %+v", host)
	}
	if work := findDiscoveryGrant(t, grants, "shallow:claude/work"); work.BlockedReason != "" {
		t.Fatalf("unique valid shallow owner was blocked: %+v", work)
	}
}

func TestClaudeKeychainDetectionDoesNotTrustDisabledBridge(t *testing.T) {
	t.Setenv("CAAM_KEYCHAIN", "0")
	for _, name := range []string{"login.keychain-db", "login.keychain"} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			if hasClaudeKeychainForOS(home, "darwin") {
				t.Fatal("an empty file-backed home was treated as keychain-owned")
			}
			writeDiscoveryFile(t, filepath.Join(home, "Library", "Keychains", name), "synthetic keychain metadata only")
			if !hasClaudeKeychainForOS(home, "darwin") {
				t.Fatal("disabling CAAM's bridge hid Claude's native login keychain")
			}
			if hasClaudeKeychainForOS(home, "linux") {
				t.Fatal("non-macOS home was treated as a native keychain owner")
			}
		})
	}
}

func TestReadRegularRejectsFIFOWithoutOpeningIt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX FIFO regression")
	}
	bin, err := exec.LookPath("mkfifo")
	if err != nil {
		t.Skip("mkfifo is unavailable")
	}
	path := filepath.Join(t.TempDir(), "paired-state.json")
	if err := exec.Command(bin, path).Run(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := readRegular(path)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "regular file") {
			t.Fatalf("special credential input accepted: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("readRegular opened a FIFO and blocked before validating its type")
	}
}

func TestRunRechecksNewDuplicateOwnerAfterDiscovery(t *testing.T) {
	opts := discoveryFixture(t)
	opts.Provider = "claude"
	writeDiscoveryShallow(t, opts, "work", "owner", "owner@example.test", "current-refresh")
	grants, err := Discover(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	work := findDiscoveryGrant(t, grants, "shallow:claude/work")
	if work.BlockedReason != "" {
		t.Fatalf("initial grant blocked: %+v", work)
	}
	writeDiscoveryShallow(t, opts, "later-copy", "owner", "owner@example.test", "old-refresh")
	marker := filepath.Join(t.TempDir(), "native-started")
	t.Setenv("KEEPALIVE_TEST_MARKER", marker)
	result := runEngine(t, work, engineOptions(t, "claude", engineCLI(t, `printf started > "$KEEPALIVE_TEST_MARKER"`)))
	if result.Success || result.Attempted || result.Status != "blocked" || !strings.Contains(result.Reason, "ownership") {
		t.Fatalf("new duplicate owner was not rechecked under the grant lock: %+v", result)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("native command ran despite the new duplicate: %v", err)
	}
}
