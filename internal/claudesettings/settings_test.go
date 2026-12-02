package claudesettings

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func writeSettings(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
}

func assertJSON(t *testing.T, got []byte, want string) {
	t.Helper()
	decode := func(data []byte) interface{} {
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		var obj interface{}
		if err := dec.Decode(&obj); err != nil {
			t.Fatal(err)
		}
		return obj
	}
	if !reflect.DeepEqual(decode(got), decode([]byte(want))) {
		t.Fatalf("settings mismatch\ngot: %s\nwant: %s", got, want)
	}
}

func TestMergePolicyAndAuthentication(t *testing.T) {
	live := []byte(`{
		"permissions":{"allow":["Read","Bash(go test:*)"],"defaultMode":"auto"},
		"autoMode":{"allow":["Run tests"]},"model":"opus","effortLevel":"high",
		"mcpServers":{"local":{"command":"new-mcp"}},"hooks":{"Stop":[{"command":"new-hook"}]},
		"enabledPlugins":{"kept@local":true},"dialogAccepted":true,"futureCounter":9007199254740993,
		"apiKeyHelper":"alice-helper","awsAuthRefresh":"alice-sso",
		"forceLoginOrgUUID":"alice-org","env":{"ANTHROPIC_API_KEY":"alice-key","EDITOR":"new-editor"}
	}`)
	account := []byte(`{
		"permissions":{"allow":["Bash(*)"]},"autoMode":{"allow":["stale"]},"model":"stale",
		"mcpServers":{"stale":{}},"hooks":{"Stop":[]},"deletedFlag":true,
		"apiKeyHelper":"bob-helper","awsCredentialExport":"bob-export","forceLoginOrgUUID":"bob-org",
		"env":{"ANTHROPIC_API_KEY":"bob-key","AWS_PROFILE":"bob","EDITOR":"stale-editor"}
	}`)
	got, err := Merge(live, account, Policy{SharedEnvKeys: []string{"EDITOR"}})
	if err != nil {
		t.Fatal(err)
	}
	assertJSON(t, got, `{
		"permissions":{"allow":["Read","Bash(go test:*)"],"defaultMode":"auto"},
		"autoMode":{"allow":["Run tests"]},"model":"opus","effortLevel":"high",
		"mcpServers":{"local":{"command":"new-mcp"}},"hooks":{"Stop":[{"command":"new-hook"}]},
		"enabledPlugins":{"kept@local":true},"dialogAccepted":true,"futureCounter":9007199254740993,
		"apiKeyHelper":"bob-helper","awsCredentialExport":"bob-export","forceLoginOrgUUID":"bob-org",
		"env":{"ANTHROPIC_API_KEY":"bob-key","AWS_PROFILE":"bob","EDITOR":"new-editor"}
	}`)
}

func TestMergeMissingAndDeletedSettings(t *testing.T) {
	for _, tc := range []struct {
		name          string
		live, account []byte
		want          string
	}{
		{"empty live removes stale policy", []byte(`{}`), []byte(`{"permissions":{"allow":["Bash(*)"]},"apiKeyHelper":"bob"}`), `{"apiKeyHelper":"bob"}`},
		{"missing snapshot removes outgoing auth", []byte(`{"model":"opus","apiKeyHelper":"alice","env":{"ANTHROPIC_AUTH_TOKEN":"alice"}}`), nil, `{"model":"opus"}`},
		{"OAuth profile removes all prior helpers", []byte(`{"apiKeyHelper":"alice","awsAuthRefresh":"alice","awsCredentialExport":"alice","forceLoginMethod":"console","forceLoginOrgUUID":"alice","otelHeadersHelper":"alice","env":{"UNKNOWN_SECRET":"alice"},"hooks":{}}`), []byte(`{}`), `{"hooks":{}}`},
		{"bootstrap only when live missing", nil, []byte(`{"model":"backup","apiKeyHelper":"bob"}`), `{"model":"backup","apiKeyHelper":"bob"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Merge(tc.live, tc.account, Policy{})
			if err != nil {
				t.Fatal(err)
			}
			assertJSON(t, got, tc.want)
		})
	}
	got, err := Merge(nil, nil, Policy{})
	if err != nil || got != nil {
		t.Fatalf("absent files should remain absent: %q, %v", got, err)
	}
}

func TestPolicyOverrides(t *testing.T) {
	live := []byte(`{"model":"live","mcpServers":{"live":{}},"hooks":{"live":[]},"customAuth":"alice","env":{"EDITOR":"live"}}`)
	account := []byte(`{"model":"snapshot","mcpServers":{"bob":{}},"env":{"EDITOR":"snapshot","CUSTOM_ACCOUNT":"bob"}}`)
	got, err := Merge(live, account, Policy{ProfileKeys: []string{"mcpServers", "hooks", "customAuth"}})
	if err != nil {
		t.Fatal(err)
	}
	assertJSON(t, got, `{"model":"live","mcpServers":{"bob":{}},"env":{"EDITOR":"snapshot","CUSTOM_ACCOUNT":"bob"}}`)
	got, err = Merge(live, account, Policy{Mode: "per-profile"})
	if err != nil {
		t.Fatal(err)
	}
	assertJSON(t, got, string(account))
	// Explicitly shared env values honor deletions rather than reviving the snapshot.
	got, err = Merge([]byte(`{}`), account, Policy{SharedEnvKeys: []string{"EDITOR"}})
	if err != nil {
		t.Fatal(err)
	}
	assertJSON(t, got, `{"env":{"CUSTOM_ACCOUNT":"bob"}}`)
}

func TestPolicyRejectsUnsafeConfiguration(t *testing.T) {
	for _, mode := range []string{"global", "Shared", "", "shared", "per-profile"} {
		err := (Policy{Mode: mode}).Validate()
		wantError := mode == "global" || mode == "Shared"
		if (err != nil) != wantError {
			t.Fatalf("mode %q: %v", mode, err)
		}
	}
	for _, key := range []string{"ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL", "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CONFIG_DIR", "CLAUDE_SECURESTORAGE_CONFIG_DIR", "claude_securestorage_config_dir", "AWS_PROFILE", "GOOGLE_APPLICATION_CREDENTIALS", "AZURE_CLIENT_ID", "CUSTOM_AUTH", "CUSTOM_SECRET", "HTTP_PROXY", "CUSTOM_HEADERS", "", " spaced ", "A=B"} {
		if err := (Policy{SharedEnvKeys: []string{key}}).Validate(); err == nil {
			t.Fatalf("unsafe shared variable accepted: %q", key)
		}
	}
	for _, key := range []string{"", " spaced ", "env"} {
		if err := (Policy{ProfileKeys: []string{key}}).Validate(); err == nil {
			t.Fatalf("invalid profile key accepted: %q", key)
		}
	}
}

func TestManagedSettingsRejectSeparateCredentialStores(t *testing.T) {
	shared := []byte(`{"model":"current","env":{"CLAUDE_CONFIG_DIR":"host-config","CLAUDE_SECURESTORAGE_CONFIG_DIR":"host-credential-store"}}`)
	for _, key := range []string{"CLAUDE_CONFIG_DIR", "claude_config_dir", "CLAUDE_SECURESTORAGE_CONFIG_DIR", "claude_securestorage_config_dir"} {
		for _, value := range []any{"", "private-store-must-not-leak", nil, true} {
			account, err := json.Marshal(map[string]any{"env": map[string]any{key: value}})
			if err != nil {
				t.Fatal(err)
			}
			if err := CheckCredentialStoreOverride(account); err == nil {
				t.Fatalf("environment inspection accepted %s", key)
			} else if !strings.Contains(err.Error(), strings.ToUpper(key)) || strings.Contains(err.Error(), "private-store-must-not-leak") {
				t.Fatalf("override error must identify the key without its value: %v", err)
			}
			for _, mode := range []string{"shared", "per-profile"} {
				for _, merge := range []func([]byte, []byte, Policy) ([]byte, error){Merge, MergeLegacy} {
					if _, err := merge(shared, account, Policy{Mode: mode}); err == nil {
						t.Fatalf("%s accepted a separate credential store", mode)
					} else if strings.Contains(err.Error(), "private-store-must-not-leak") {
						t.Fatal("credential-store error disclosed the override value")
					}
				}
			}
			path := filepath.Join(t.TempDir(), "settings.json")
			writeSettings(t, path, string(account))
			if _, err := PreparePrivate(path); err == nil {
				t.Fatal("read-only/no-sync validation accepted an independent credential store")
			}
			if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, account) {
				t.Fatalf("rejection changed the private settings: %v", err)
			}
		}
	}
	// A host setting is account-scoped: sharing workflow policy must neither
	// copy it into another account nor prevent a clean account from launching.
	for _, merge := range []func([]byte, []byte, Policy) ([]byte, error){Merge, MergeLegacy} {
		got, err := merge(shared, []byte(`{}`), Policy{})
		if err != nil {
			t.Fatal(err)
		}
		assertJSON(t, got, `{"model":"current"}`)
	}
}

func TestMalformedSettingsFailClosed(t *testing.T) {
	for _, bad := range []string{"", "null", "[]", `"text"`, `{not json`, `{"env":null}`, `{"env":[]}`, `{"env":"secret"}`} {
		for _, side := range []string{"live", "profile"} {
			t.Run(side+":"+bad, func(t *testing.T) {
				live, account := []byte(`{"permissions":{"allow":["Read"]}}`), []byte(`{"apiKeyHelper":"bob"}`)
				if side == "live" {
					live = []byte(bad)
				} else {
					account = []byte(bad)
				}
				if _, err := Merge(live, account, Policy{}); err == nil {
					t.Fatal("accepted malformed settings")
				}
			})
		}
	}
}

func TestIdentityIgnoresPolicyButIncludesAuth(t *testing.T) {
	p := Policy{SharedEnvKeys: []string{"EDITOR"}, ProfileKeys: []string{"customAuth"}}
	a, err := Identity([]byte(`{"permissions":{},"model":"opus","apiKeyHelper":"helper","env":{"TOKEN":"x","EDITOR":"a"},"customAuth":{"a":1,"b":2}}`), p)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Identity([]byte(`{"hooks":{},"apiKeyHelper":"helper","env":{"EDITOR":"b","TOKEN":"x"},"customAuth":{"b":2, "a":1}}`), p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatalf("policy drift changed identity: %s vs %s", a, b)
	}
	for _, auth := range []string{`{"awsAuthRefresh":"other"}`, `{"awsCredentialExport":"other"}`, `{"forceLoginOrgUUID":"other"}`, `{"env":{"TOKEN":"other"}}`, `{"customAuth":"other"}`} {
		c, err := Identity([]byte(auth), p)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(a, c) {
			t.Fatal("different authentication must change identity")
		}
	}
	noAuth, err := Identity([]byte(`{"model":"opus","env":{"EDITOR":"a"}}`), p)
	if err != nil || string(noAuth) != "{}" {
		t.Fatalf("policy-only identity = %s: %v", noAuth, err)
	}
}

func TestThreeProfileLifecycle(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "live", "settings.json")
	profiles := map[string]string{
		"alice": `{"apiKeyHelper":"alice","model":"stale-a","permissions":{"allow":["Bash(*)"]}}`,
		"bob":   `{"env":{"ANTHROPIC_AUTH_TOKEN":"bob"},"model":"stale-b"}`,
		"oauth": `{"model":"stale-c","autoMode":{"allow":["stale"]}}`,
	}
	for name, body := range profiles {
		writeSettings(t, filepath.Join(dir, name, "settings.json"), body)
	}
	policy := `"permissions":{"allow":["Read"],"defaultMode":"auto"},"autoMode":{"allow":["tests"]},"mcpServers":{"fresh":{}},"hooks":{"Stop":[]},"model":"opus","effortLevel":"high"`
	writeSettings(t, live, `{`+policy+`,"apiKeyHelper":"alice"}`)
	for _, name := range []string{"bob", "oauth", "alice", "bob"} {
		u, err := PrepareRestore(filepath.Join(dir, name, "settings.json"), live, Policy{})
		if err != nil {
			t.Fatal(err)
		}
		if err := u.Apply(); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(live)
		if err != nil {
			t.Fatal(err)
		}
		auth := ""
		if name == "bob" {
			auth = `,"env":{"ANTHROPIC_AUTH_TOKEN":"bob"}`
		}
		if name == "alice" {
			auth = `,"apiKeyHelper":"alice"`
		}
		assertJSON(t, got, `{`+policy+auth+`}`)
		// Vault snapshots remain recovery artifacts, never overwritten by activation.
		before, _ := os.ReadFile(filepath.Join(dir, name, "settings.json"))
		if string(before) != profiles[name] {
			t.Fatal("activation changed snapshot")
		}
	}
	// Removing whole policy keys and rules remains authoritative on the next switch.
	writeSettings(t, live, `{"permissions":{"allow":[]},"env":{"ANTHROPIC_AUTH_TOKEN":"bob"}}`)
	u, err := PrepareRestore(filepath.Join(dir, "alice", "settings.json"), live, Policy{})
	if err != nil {
		t.Fatal(err)
	}
	if err := u.Apply(); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(live)
	assertJSON(t, got, `{"permissions":{"allow":[]},"apiKeyHelper":"alice"}`)
	if runtime.GOOS != "windows" {
		info, err := os.Stat(live)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Fatalf("settings permissions = %v", info.Mode())
		}
	}
}

func TestRefreshAndClearKeepAuthIsolated(t *testing.T) {
	dir := t.TempDir()
	shared, profile := filepath.Join(dir, "shared.json"), filepath.Join(dir, "profile.json")
	writeSettings(t, shared, `{"model":"latest","hooks":{"Stop":[]},"apiKeyHelper":"real-home","env":{"ANTHROPIC_API_KEY":"real-home","EDITOR":"vim"}}`)
	writeSettings(t, profile, `{"apiKeyHelper":"profile-helper","env":{"ANTHROPIC_API_KEY":"profile-key"},"model":"stale"}`)
	p := Policy{SharedEnvKeys: []string{"EDITOR"}}
	u, err := PrepareRefresh(shared, profile, p)
	if err != nil {
		t.Fatal(err)
	}
	if err := u.Apply(); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(profile)
	assertJSON(t, got, `{"model":"latest","hooks":{"Stop":[]},"apiKeyHelper":"profile-helper","env":{"ANTHROPIC_API_KEY":"profile-key","EDITOR":"vim"}}`)
	for _, mode := range []string{"shared", "per-profile"} {
		p.Mode = mode
		u, err := PrepareClear(profile, p)
		if err != nil {
			t.Fatal(err)
		}
		if err := u.Apply(); err != nil {
			t.Fatal(err)
		}
		got, _ := os.ReadFile(profile)
		assertJSON(t, got, `{"model":"latest","hooks":{"Stop":[]},"env":{"EDITOR":"vim"}}`)
	}
	newProfile := filepath.Join(dir, "new", "settings.json")
	u, err = PrepareRefresh(shared, newProfile, Policy{})
	if err != nil {
		t.Fatal(err)
	}
	if err := u.Apply(); err != nil {
		t.Fatal(err)
	}
	got, _ = os.ReadFile(newProfile)
	assertJSON(t, got, `{"model":"latest","hooks":{"Stop":[]}}`)
}

func TestPreparedUpdateRejectsConcurrentEdit(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "settings.json")
	writeSettings(t, live, `{"model":"before"}`)
	u, err := PrepareRestore("", live, Policy{})
	if err != nil {
		t.Fatal(err)
	}
	writeSettings(t, live, `{"model":"edited"}`)
	if err := u.Apply(); err == nil {
		t.Fatal("overwrote concurrent edit")
	}
	got, _ := os.ReadFile(live)
	assertJSON(t, got, `{"model":"edited"}`)
}

func TestReadErrorsAndInvalidPlansDoNotWrite(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "settings.json")
	writeSettings(t, live, `{"model":"kept"}`)
	if _, err := PrepareRestore(dir, live, Policy{}); err == nil {
		t.Fatal("directory accepted as snapshot")
	}
	if _, err := PrepareRefresh(dir, live, Policy{}); err == nil {
		t.Fatal("directory accepted as shared settings")
	}
	if _, err := PrepareRestore("", live, Policy{Mode: "typo"}); err == nil {
		t.Fatal("invalid policy accepted")
	}
	got, _ := os.ReadFile(live)
	assertJSON(t, got, `{"model":"kept"}`)
}

func TestSharedPathsHonorExplicitDirectoryWhenMissing(t *testing.T) {
	home := t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	settings, state := SharedPaths(home)
	if settings != filepath.Join(home, ".claude", "settings.json") || state != filepath.Join(home, ".claude.json") {
		t.Fatalf("default paths = %q, %q", settings, state)
	}
	explicit := filepath.Join(t.TempDir(), "not-created")
	t.Setenv("CLAUDE_CONFIG_DIR", explicit)
	settings, state = SharedPaths(home)
	if settings != filepath.Join(explicit, "settings.json") || state != filepath.Join(explicit, ".claude.json") {
		t.Fatalf("explicit missing directory lost authority: %q, %q", settings, state)
	}
}

func TestRepeatedRefreshDoesNotReplacePrivateSettings(t *testing.T) {
	dir := t.TempDir()
	shared, account := filepath.Join(dir, "shared.json"), filepath.Join(dir, "account.json")
	writeSettings(t, shared, `{"permissions":{"allow":["Read"]},"apiKeyHelper":"host"}`)
	writeSettings(t, account, `{"apiKeyHelper":"account"}`)
	update, err := PrepareRefresh(shared, account, Policy{})
	if err != nil {
		t.Fatal(err)
	}
	if !update.Changed() {
		t.Fatal("missing initial policy change")
	}
	if err := update.Apply(); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(account)
	if err != nil {
		t.Fatal(err)
	}
	update, err = PrepareRefresh(shared, account, Policy{})
	if err != nil || update.Changed() {
		t.Fatalf("second refresh should be unchanged: %v", err)
	}
	if err := update.Apply(); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(account)
	if err != nil || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		t.Fatalf("unchanged settings were replaced: %v", err)
	}
}

func TestLoggedOutRecoveryKeepsPrivatePolicyAndCurrentSharedPolicy(t *testing.T) {
	for _, tc := range []struct {
		name     string
		previous string
		current  string
		want     string
	}{
		{
			name:     "settings.json",
			previous: `{"model":"old","obsolete":true,"permissions":{"allow":["Bash"]},"hooks":{"Stop":["old-private"]},"forceLoginMethod":"claudeai","env":{"EDITOR":"old-editor","PRIVATE_MODE":"old-private"}}`,
			current:  `{"model":"new","permissions":{"allow":[]},"hooks":{"Stop":["new-private"]},"apiKeyHelper":"synthetic-new-helper","env":{"EDITOR":"new-editor","PRIVATE_MODE":"new-private","ANTHROPIC_API_KEY":"synthetic-new-key"},"futurePolicy":1}`,
			want:     `{"model":"new","permissions":{"allow":[]},"hooks":{"Stop":["old-private"]},"forceLoginMethod":"claudeai","env":{"EDITOR":"new-editor","PRIVATE_MODE":"old-private"},"futurePolicy":1}`,
		},
		{
			name:     ".claude.json",
			previous: `{"userID":"installation","model":"old","permissions":{"allow":["Bash"]},"hooks":{"Stop":["old-private"]},"env":{"EDITOR":"old-editor"},"unknownCache":"before-login"}`,
			current:  `{"model":"new","permissions":{"allow":[]},"hooks":{"Stop":["new-private"]},"env":{"EDITOR":"new-editor"},"sessionKey":"synthetic-new-session","oauthAccount":{"accountUuid":"new-account"}}`,
			want:     `{"userID":"installation","model":"new","permissions":{"allow":[]},"hooks":{"Stop":["old-private"]},"env":{"EDITOR":"old-editor"},"unknownCache":"before-login"}`,
		},
	} {
		for _, mode := range []string{"shared", "per-profile"} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), tc.name)
				writeSettings(t, path, tc.current)
				current, previous := []byte(tc.current), []byte(tc.previous)
				update, err := PrepareLoggedOutRecovery(path, current, previous,
					Policy{Mode: mode, ProfileKeys: []string{"hooks"}, SharedEnvKeys: []string{"EDITOR"}})
				if err != nil {
					t.Fatal(err)
				}
				// A prepared recovery owns its buffers, including the native
				// generation used by the check immediately before publication.
				for i := range current {
					current[i] = 'x'
				}
				for i := range previous {
					previous[i] = 'x'
				}
				if err := ApplyUpdates([]*Update{update}); err != nil {
					t.Fatal(err)
				}
				got, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				assertJSON(t, got, tc.want)
			})
		}
	}
}

func TestLoggedOutRecoveryDistinguishesMissingAndEmptySettings(t *testing.T) {
	const previous = `{"model":"before","permissions":{"allow":["Bash"]},"env":{"EDITOR":"vim"}}`
	for _, name := range []string{"settings.json", ".claude.json"} {
		for _, tc := range []struct {
			name     string
			current  []byte
			previous []byte
			want     string
		}{
			{name: "missing recovers original policy", previous: []byte(previous), want: previous},
			{name: "empty preserves shared deletions", current: []byte(`{}`), previous: []byte(previous), want: `{"env":{"EDITOR":"vim"}}`},
			{name: "both missing remain absent"},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), name)
				if tc.current != nil {
					writeSettings(t, path, string(tc.current))
				}
				update, err := PrepareLoggedOutRecovery(path, tc.current, tc.previous, Policy{})
				if err != nil {
					t.Fatal(err)
				}
				if err := ApplyUpdates([]*Update{update}); err != nil {
					t.Fatal(err)
				}
				got, err := os.ReadFile(path)
				if tc.want == "" {
					if !os.IsNotExist(err) {
						t.Fatalf("absent settings were created: %v", err)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				assertJSON(t, got, tc.want)
			})
		}
	}
}

func TestRefreshSemanticNoOpPreservesMissingFilesButDetachesLinks(t *testing.T) {
	for name, prepare := range map[string]func(string, string, Policy) (*Update, error){
		"settings": PrepareRefresh,
		"legacy":   PrepareLegacyRefresh,
	} {
		for _, linked := range []bool{false, true} {
			scenario := name + "/missing"
			if linked {
				scenario = name + "/dangling link"
			}
			t.Run(scenario, func(t *testing.T) {
				dir := t.TempDir()
				shared := filepath.Join(dir, "shared.json")
				profile := filepath.Join(dir, "profile.json")
				missing := filepath.Join(dir, "not-created.json")
				writeSettings(t, shared, `{}`)
				if linked {
					if err := os.Symlink(missing, profile); err != nil {
						t.Skipf("fixture symlinks unavailable: %v", err)
					}
				}
				update, err := prepare(shared, profile, Policy{})
				if err != nil {
					t.Fatal(err)
				}
				if update.Changed() != linked {
					t.Fatalf("wrong no-op/detachment result: changed=%v", update.Changed())
				}
				if err := update.Apply(); err != nil {
					t.Fatal(err)
				}
				info, err := os.Lstat(profile)
				if !linked {
					if !os.IsNotExist(err) {
						t.Fatalf("empty refresh created a private file: %v", err)
					}
					return
				}
				if err != nil || !info.Mode().IsRegular() {
					t.Fatalf("dangling settings link was not detached: %v", err)
				}
				data, err := os.ReadFile(profile)
				if err != nil {
					t.Fatal(err)
				}
				assertJSON(t, data, `{}`)
				if _, err := os.Lstat(missing); !os.IsNotExist(err) {
					t.Fatalf("refresh touched the dangling referent: %v", err)
				}
			})
		}
	}
}

func TestLoggedOutRecoveryRefusesMalformedOrChangedSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	const current = `{"model":"current","apiKeyHelper":"synthetic-current"}`
	writeSettings(t, path, current)
	for _, tc := range []struct {
		previous string
		policy   Policy
	}{
		{previous: `{broken`},
		{previous: `{"env":null}`},
		{previous: `{"env":{"CLAUDE_CONFIG_DIR":"different-store"}}`},
		{previous: `{}`, policy: Policy{Mode: "typo"}},
	} {
		if _, err := PrepareLoggedOutRecovery(path, []byte(current), []byte(tc.previous), tc.policy); err == nil {
			t.Fatal("invalid prior settings or policy accepted for recovery")
		}
	}
	if _, err := PrepareLoggedOutRecovery(filepath.Join(t.TempDir(), "auth.json"), nil, nil, Policy{}); err == nil {
		t.Fatal("raw credentials accepted as a mixed settings document")
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != current {
		t.Fatalf("failed preparation changed settings: %v", err)
	}
	update, err := PrepareLoggedOutRecovery(path, []byte(current), []byte(`{"env":{"EDITOR":"vim"}}`), Policy{})
	if err != nil {
		t.Fatal(err)
	}
	const edited = `{"model":"edited","apiKeyHelper":"synthetic-later"}`
	writeSettings(t, path, edited)
	if _, err := PrepareLoggedOutRecovery(path, []byte(current), nil, Policy{}); err == nil {
		t.Fatal("preparation adopted a native change after the caller's capture")
	}
	if err := ApplyUpdates([]*Update{update}); err == nil {
		t.Fatal("publication overwrote a native change after preparation")
	}
	got, err = os.ReadFile(path)
	if err != nil || string(got) != edited {
		t.Fatalf("failed recovery changed the newer settings: %v", err)
	}
}
