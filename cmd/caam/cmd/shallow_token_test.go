//go:build unix

package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	providerapi "github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
	"golang.org/x/sys/unix"
)

// A raw duplicate transfers ownership to the production reader without leaving
// an os.File finalizer that could close a subsequently reused descriptor.
func shallowTokenLaunchTestFD(t *testing.T, payload string) int {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := io.WriteString(w, payload); err != nil {
		w.Close()
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Dup(int(r.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	var original unix.Stat_t
	if err := unix.Fstat(fd, &original); err != nil {
		unix.Close(fd)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		var current unix.Stat_t
		if unix.Fstat(fd, &current) == nil && current.Dev == original.Dev && current.Ino == original.Ino {
			unix.Close(fd)
		}
	})
	return fd
}

func shallowTokenLaunchTestProfile(t *testing.T, name, tool string) {
	t.Helper()
	if _, _, err := runCmdCaptured(t, "shallow-profile", "create", name, "--tool", tool, "--json"); err != nil {
		t.Fatal(err)
	}
}

func shallowTokenLaunchTestEnvironment(env []string) map[string]string {
	values := make(map[string]string, len(env))
	for _, entry := range env {
		if key, value, ok := strings.Cut(entry, "="); ok {
			values[key] = value
		}
	}
	return values
}

func TestShallowTokenLaunchExplicitIsOneLaunchOnly(t *testing.T) {
	base, realHome := shallowEnv(t)
	shallowTokenLaunchTestProfile(t, "alice", "claude")
	shallowTokenLaunchTestProfile(t, "bob", "claude")
	credential := filepath.Join(base, "alice", ".claude", ".credentials.json")
	profileCredential := `{"claudeAiOauth":{"accessToken":"synthetic-profile-account","refreshToken":"synthetic-profile-refresh"}}`
	if err := os.WriteFile(credential, []byte(profileCredential), 0o600); err != nil {
		t.Fatal(err)
	}
	const ambient = "synthetic-inherited-account"
	const explicit = "synthetic-selected-setup-token"
	for _, key := range []string{"CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_SESSION_ACCESS_TOKEN"} {
		t.Setenv(key, ambient)
	}
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR", "987654")
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(realHome, ".claude"))
	t.Setenv("CAAM_TEST_WORKFLOW", "preserved")
	beforeProfiles := snapshotShallowTestTree(t, base)
	beforeHost := snapshotShallowTestTree(t, realHome)
	beforeVault := snapshotShallowTestTree(t, os.Getenv("CAAM_HOME"))
	beforeEnvironment := os.Environ()
	fd := shallowTokenLaunchTestFD(t, explicit+"\r\n")

	type launch struct {
		args []string
		env  map[string]string
	}
	var launches []launch
	oldExec := spawnExec
	spawnExec = func(_ string, args, env []string) error {
		if len(launches) == 0 {
			if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
				t.Fatalf("token descriptor was not closed before execution: %v", err)
			}
		}
		launches = append(launches, launch{slices.Clone(args), shallowTokenLaunchTestEnvironment(env)})
		return nil
	}
	t.Cleanup(func() { spawnExec = oldExec })

	stdout, stderr, err := runCmdCaptured(t, "shallow-spawn", "alice", "--no-sync-config", "--claude-oauth-token-fd", strconv.Itoa(fd), "--", "claude", "auth", "status", "--json")
	if err != nil {
		t.Fatalf("explicit launch: %v", err)
	}
	if len(launches) != 1 {
		t.Fatalf("executed %d launches, want 1", len(launches))
	}
	first := launches[0]
	if first.env["CLAUDE_CODE_OAUTH_TOKEN"] != explicit {
		t.Fatal("selected setup token did not reach the intended child")
	}
	if first.env["HOME"] != filepath.Join(base, "alice") || first.env["SHALLOW_PROFILE"] != "alice" || first.env["CAAM_TEST_WORKFLOW"] != "preserved" {
		t.Fatal("explicit credential changed the selected profile or workflow environment")
	}
	for _, key := range []string{"CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR", "CLAUDE_CODE_SESSION_ACCESS_TOKEN", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CONFIG_DIR"} {
		if _, present := first.env[key]; present {
			t.Errorf("explicit launch retained competing inherited %s", key)
		}
	}
	if !slices.Equal(first.args, []string{"claude", "auth", "status", "--json"}) {
		t.Fatal("token input changed the child arguments")
	}
	if strings.Contains(stdout+stderr+strings.Join(first.args, " "), explicit) {
		t.Fatal("setup token appeared in output or child arguments")
	}
	for _, name := range []string{"alice", "bob"} {
		if _, _, err := runCmdCaptured(t, "shallow-spawn", name, "--no-sync-config"); err != nil {
			t.Fatal(err)
		}
		if _, present := launches[len(launches)-1].env["CLAUDE_CODE_OAUTH_TOKEN"]; present {
			t.Fatalf("one-launch authorization carried into subsequent profile %s", name)
		}
	}
	if !slices.Equal(os.Environ(), beforeEnvironment) {
		t.Fatal("explicit launch mutated the parent environment")
	}
	if !maps.Equal(beforeProfiles, snapshotShallowTestTree(t, base)) || !maps.Equal(beforeHost, snapshotShallowTestTree(t, realHome)) || !maps.Equal(beforeVault, snapshotShallowTestTree(t, os.Getenv("CAAM_HOME"))) {
		t.Fatal("ephemeral credential launch changed profile, host, or vault files")
	}
}

func TestShallowTokenLaunchAmbientRejectedForEveryProvider(t *testing.T) {
	for _, tool := range []string{"claude", "codex", "agy"} {
		t.Run(tool, func(t *testing.T) {
			base, _ := shallowEnv(t)
			shallowTokenLaunchTestProfile(t, "seat", tool)
			t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "synthetic-outer-claude-seat")
			t.Setenv("CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR", "987654")
			oldExec, oldCheck := spawnExec, shallowCodexDaemonCheck
			t.Cleanup(func() { spawnExec, shallowCodexDaemonCheck = oldExec, oldCheck })
			shallowCodexDaemonCheck = func(string, bool, string) codexDaemonWarning { return codexDaemonWarning{} }
			called := false
			spawnExec = func(_ string, _ []string, env []string) error {
				called = true
				values := shallowTokenLaunchTestEnvironment(env)
				for _, key := range []string{"CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR"} {
					if _, present := values[key]; present {
						t.Errorf("%s shallow launch inherited the outer Claude %s", tool, key)
					}
				}
				if values["HOME"] != filepath.Join(base, "seat") {
					t.Error("selected profile HOME changed")
				}
				return nil
			}
			if _, _, err := runCmdCaptured(t, "shallow-spawn", "seat", "--no-sync-config"); err != nil {
				t.Fatal(err)
			}
			if !called {
				t.Fatal("launch did not execute")
			}
		})
	}
}

func TestShallowHostKeychainConfigurationPreservesSeat(t *testing.T) {
	base, realHome := shallowEnv(t)
	shallowTokenLaunchTestProfile(t, "seat", "claude")
	shallowTokenLaunchTestProfile(t, "codex", "codex")
	before := snapshotShallowTestTree(t, base)
	beforeHost := snapshotShallowTestTree(t, realHome)
	stdout, stderr, err := runCmdCaptured(t, "shallow-profile", "keychain", "seat", "--host-keychain", "--json")
	if err != nil {
		t.Fatalf("configure existing seat: %v; %s", err, stderr)
	}
	var result struct {
		HostKeychain bool `json:"host_keychain"`
		Changed      bool `json:"changed"`
	}
	if err := json.Unmarshal([]byte(stdout), &result); err != nil || !result.HostKeychain || !result.Changed {
		t.Fatalf("policy result does not report the recorded choice: %v %s", err, stdout)
	}
	after := snapshotShallowTestTree(t, base)
	metaPath := filepath.Join("seat", ".caam-shallow.json")
	for path, value := range before {
		if path != metaPath && after[path] != value {
			t.Fatalf("configuration modified %s", path)
		}
	}
	if len(after) != len(before) || !maps.Equal(beforeHost, snapshotShallowTestTree(t, realHome)) {
		t.Fatal("configuration changed the seat layout or native home")
	}
	for _, args := range [][]string{
		{"shallow-profile", "keychain", "seat", "--host-keychain", "--json"},
		{"shallow-profile", "keychain", "seat", "--json"},
	} {
		stdout, _, err := runCmdCaptured(t, args...)
		if err != nil || json.Unmarshal([]byte(stdout), &result) != nil || !result.HostKeychain || result.Changed {
			t.Fatalf("idempotent policy inspection: %v %s", err, stdout)
		}
		if !maps.Equal(after, snapshotShallowTestTree(t, base)) {
			t.Fatal("policy inspection or repeated configuration rewrote the seat")
		}
	}
	stdout, _, err = runCmdCaptured(t, "shallow-profile", "list", "--json")
	var listing shallowListOutput
	if err != nil || json.Unmarshal([]byte(stdout), &listing) != nil {
		t.Fatalf("list configured seat: %v", err)
	}
	found := false
	for _, item := range listing.Profiles {
		if item.Name == "seat" {
			found = item.HostKeychain
		}
	}
	if !found {
		t.Fatal("shallow list hid the recorded host-keychain choice")
	}
	if _, _, err := runCmdCaptured(t, "shallow-profile", "keychain", "codex", "--host-keychain"); err == nil {
		t.Fatal("host-keychain policy was applied to another provider")
	}
	if _, _, err := runCmdCaptured(t, "shallow-profile", "create", "new-seat", "--host-keychain", "--json"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(base, "new-seat", ".caam-shallow.json"))
	if err != nil || !strings.Contains(string(data), `"host_keychain": true`) {
		t.Fatalf("create did not persist the explicit choice: %v", err)
	}
}

func TestShallowHostKeychainRequiresTokenBeforePreparation(t *testing.T) {
	for _, token := range []string{"", " ", "synthetic\nsecond-line", strings.Repeat("x", shallowClaudeOAuthTokenMaxSize+1)} {
		t.Run(fmt.Sprintf("bytes-%d", len(token)), func(t *testing.T) {
			base, realHome := shallowEnv(t)
			if _, _, err := runCmdCaptured(t, "shallow-profile", "create", "seat", "--host-keychain", "--json"); err != nil {
				t.Fatal(err)
			}
			t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", token)
			t.Setenv("CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR", "987654")
			t.Setenv("ANTHROPIC_API_KEY", "synthetic-irrelevant-api-key")
			beforeProfile := snapshotShallowTestTree(t, base)
			beforeHost := snapshotShallowTestTree(t, realHome)
			oldExec := spawnExec
			spawnExec = func(string, []string, []string) error {
				t.Fatal("a host-keychain seat launched without its setup token")
				return nil
			}
			t.Cleanup(func() { spawnExec = oldExec })
			for _, extra := range [][]string{nil, {"--no-sync-config"}, {"--print-env"}, {"--print-env", "--json"}} {
				args := append([]string{"shallow-spawn", "seat"}, extra...)
				stdout, stderr, err := runCmdCaptured(t, args...)
				if err == nil || !strings.Contains(err.Error(), "setup token") {
					t.Fatalf("missing token did not refuse %v: %v", extra, err)
				}
				if len(token) > 1 && strings.Contains(stdout+stderr+err.Error(), token) {
					t.Fatal("invalid token appeared in output")
				}
				if strings.Contains(stdout, "export HOME") || strings.Contains(stdout, `"set"`) {
					t.Fatal("refused token emitted a usable environment")
				}
				if !maps.Equal(beforeProfile, snapshotShallowTestTree(t, base)) || !maps.Equal(beforeHost, snapshotShallowTestTree(t, realHome)) {
					t.Fatal("missing token changed profile or native resources")
				}
			}
		})
	}
}

func TestShallowHostKeychainRootAdmissionDoesNotMigrateStores(t *testing.T) {
	base, realHome := shallowEnv(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	legacyData := t.TempDir()
	t.Setenv("XDG_DATA_HOME", legacyData)
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "")
	legacyPath := filepath.Join(legacyData, "caam", "migration-marker.txt")
	if err := os.MkdirAll(filepath.Dir(legacyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyPath, []byte("preserve unrelated legacy data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realHome, ".claude", ".credentials.json"), []byte(`{"synthetic_native_state":"unchanged"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runCmdCaptured(t, "shallow-profile", "create", "seat", "--host-keychain", "--json"); err != nil {
		t.Fatal(err)
	}
	roots := []string{base, realHome, os.Getenv("CAAM_HOME"), legacyData}
	before := make([]map[string]string, len(roots))
	for i, path := range roots {
		before[i] = snapshotShallowTestTree(t, path)
	}
	for _, extra := range [][]string{nil, {"--no-sync-config"}, {"--print-env"}, {"--print-env", "--json"}} {
		args := append([]string{"shallow-spawn", "seat"}, extra...)
		stdout, stderr, err := runEnvironmentRoot(append(os.Environ(), "CAAM_TEST_ENV_ROOT=1"), args...)
		if err == nil || !strings.Contains(stderr, "setup token") || strings.Contains(stdout, "export HOME") || strings.Contains(stdout, `"set"`) {
			t.Fatalf("real-root token admission did not fail safely: %v; %s", err, stderr)
		}
	}
	for i, path := range roots {
		if !maps.Equal(before[i], snapshotShallowTestTree(t, path)) {
			t.Fatalf("refused real-root launch changed fixture tree %d", i)
		}
	}
}

func TestShallowHostKeychainTokenIsScopedToOptedInSeat(t *testing.T) {
	base, realHome := shallowEnv(t)
	if _, _, err := runCmdCaptured(t, "shallow-profile", "create", "seat", "--host-keychain", "--json"); err != nil {
		t.Fatal(err)
	}
	shallowTokenLaunchTestProfile(t, "ordinary", "claude")
	const ambient = "synthetic-explicit-seat-token"
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", ambient)
	t.Setenv("ANTHROPIC_API_KEY", "synthetic-other-api-key")
	t.Setenv("CLAUDE_CODE_SESSION_ACCESS_TOKEN", "synthetic-other-session")
	t.Setenv("CLAUDE_CODE_DISABLE_AGENT_VIEW", "0")
	beforeHost := snapshotShallowTestTree(t, realHome)
	beforeEnvironment := os.Environ()
	var launch map[string]string
	oldExec := spawnExec
	spawnExec = func(_ string, _ []string, env []string) error {
		launch = shallowTokenLaunchTestEnvironment(env)
		return nil
	}
	t.Cleanup(func() { spawnExec = oldExec })
	stdout, stderr, err := runCmdCaptured(t, "shallow-spawn", "seat", "--no-sync-config")
	if err != nil {
		t.Fatal(err)
	}
	if launch["CLAUDE_CODE_OAUTH_TOKEN"] != ambient || launch["HOME"] != filepath.Join(base, "seat") || launch["CLAUDE_CODE_DISABLE_AGENT_VIEW"] != "1" {
		t.Fatal("opted-in launch did not bind the selected setup token and home")
	}
	for _, key := range []string{"ANTHROPIC_API_KEY", "CLAUDE_CODE_SESSION_ACCESS_TOKEN"} {
		if _, ok := launch[key]; ok {
			t.Errorf("seat retained competing %s", key)
		}
	}
	if strings.Contains(stdout+stderr, ambient) {
		t.Fatal("seat setup token was printed")
	}
	fd := shallowTokenLaunchTestFD(t, "synthetic-descriptor-seat\n")
	if _, _, err := runCmdCaptured(t, "shallow-spawn", "seat", "--no-sync-config", "--claude-oauth-token-fd", strconv.Itoa(fd)); err != nil {
		t.Fatal(err)
	}
	if launch["CLAUDE_CODE_OAUTH_TOKEN"] != "synthetic-descriptor-seat" {
		t.Fatal("explicit descriptor did not override the inherited setup token")
	}
	if _, _, err := runCmdCaptured(t, "shallow-spawn", "ordinary", "--no-sync-config"); err != nil {
		t.Fatal(err)
	}
	if _, ok := launch["CLAUDE_CODE_OAUTH_TOKEN"]; ok {
		t.Fatal("ordinary profile inherited another seat's setup token")
	}
	if _, _, err := runCmdCaptured(t, "shallow-spawn", "seat", "--allow-agent-view"); err == nil {
		t.Fatal("host-keychain seat accepted an unbound supervisor")
	}
	if !slices.Equal(beforeEnvironment, os.Environ()) || !maps.Equal(beforeHost, snapshotShallowTestTree(t, realHome)) {
		t.Fatal("seat launch changed the parent environment or host files")
	}
	for _, value := range snapshotShallowTestTree(t, filepath.Join(base, "seat")) {
		if strings.Contains(value, ambient) || strings.Contains(value, "synthetic-descriptor-seat") {
			t.Fatal("seat launch persisted a setup token")
		}
	}
}

func TestShallowHostKeychainExportRetainsTokenWithoutDisclosure(t *testing.T) {
	base, realHome := shallowEnv(t)
	if _, _, err := runCmdCaptured(t, "shallow-profile", "create", "seat", "--host-keychain", "--json"); err != nil {
		t.Fatal(err)
	}
	const token = "synthetic-export-seat-token"
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", token)
	before := snapshotShallowTestTree(t, base)
	stdout, stderr, err := runCmdCaptured(t, "shallow-spawn", "seat", "--print-env", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var changes struct {
		providerapi.EnvironmentChanges
		RequiredEnvironment []string `json:"required_environment"`
	}
	if err := json.Unmarshal([]byte(stdout), &changes); err != nil {
		t.Fatal(err)
	}
	if _, present := changes.Set["CLAUDE_CODE_OAUTH_TOKEN"]; present || slices.Contains(changes.Unset, "CLAUDE_CODE_OAUTH_TOKEN") || !slices.Equal(changes.RequiredEnvironment, []string{"CLAUDE_CODE_OAUTH_TOKEN"}) {
		t.Fatal("JSON export did not preserve the required caller-owned token")
	}
	if strings.Contains(stdout+stderr, token) {
		t.Fatal("JSON export disclosed the token")
	}
	script, stderr, err := runCmdCaptured(t, "shallow-spawn", "seat", "--print-env")
	if err != nil || strings.Contains(script+stderr, token) {
		t.Fatalf("shell export failed or disclosed token: %v", err)
	}
	for _, tc := range []struct {
		name     string
		token    string
		local    bool
		accepted bool
	}{
		{"absent", "", false, false},
		{"exported", token, false, true},
		{"local variable", token, true, true},
		{"space", " ", true, false},
		{"newline", "synthetic\nother-line", true, false},
		{"non-ASCII", "synthetic-é", true, false},
		{"oversized", strings.Repeat("x", shallowClaudeOAuthTokenMaxSize+1), true, false},
	} {
		body := ""
		if tc.local {
			body = "CLAUDE_CODE_OAUTH_TOKEN=$CAAM_TEST_SETUP_TOKEN\nunset CAAM_TEST_SETUP_TOKEN\n"
		}
		body += script + "\ncode=$?\n"
		expectedHome := realHome
		if tc.accepted {
			expectedHome = filepath.Join(base, "seat")
			body += `[ "$code" -eq 0 ] && [ "$HOME" = "$1" ] && sh -c '[ "$CLAUDE_CODE_OAUTH_TOKEN" = "$CAAM_TEST_EXPECT_TOKEN" ]'`
		} else {
			body += `[ "$code" -ne 0 ] && [ "$HOME" = "$1" ]`
		}
		child := exec.Command("sh", "-c", body, "verify-export", expectedHome)
		child.Env = providerapi.MergeEnvironment(os.Environ(), providerapi.EnvironmentChanges{Unset: []string{"CLAUDE_CODE_OAUTH_TOKEN"}}, nil)
		child.Env = append(child.Env, "CAAM_TEST_EXPECT_TOKEN="+token, "CAAM_TEST_SETUP_TOKEN="+tc.token)
		if !tc.local && tc.token != "" {
			child.Env = append(child.Env, "CLAUDE_CODE_OAUTH_TOKEN="+tc.token)
		}
		output, err := child.CombinedOutput()
		if err != nil {
			t.Fatalf("export evaluation (%s): %v; %s", tc.name, err, output)
		}
		if strings.Contains(string(output), token) {
			t.Fatal("export evaluation printed its token")
		}
	}
	if !maps.Equal(before, snapshotShallowTestTree(t, base)) {
		t.Fatal("read-only export modified the seat")
	}
}

func TestShallowHostKeychainRefusesTokenClearingSettings(t *testing.T) {
	for _, body := range []string{
		`{"env":{"CLAUDE_CODE_OAUTH_TOKEN":""}}`,
		`{"env":{"claude_code_oauth_token":""}}`,
		`{"env":{"CLAUDE_CODE_DISABLE_AGENT_VIEW":"0"}}`,
	} {
		t.Run(body, func(t *testing.T) {
			base, realHome := shallowEnv(t)
			if _, _, err := runCmdCaptured(t, "shallow-profile", "create", "seat", "--host-keychain", "--json"); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(base, "seat", ".claude", "settings.json"), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "synthetic-admitted-seat")
			before := snapshotShallowTestTree(t, base)
			beforeHost := snapshotShallowTestTree(t, realHome)
			originalExec := spawnExec
			t.Cleanup(func() { spawnExec = originalExec })
			spawnExec = func(string, []string, []string) error {
				t.Fatal("settings that clear the required token reached a child")
				return nil
			}
			for _, extra := range [][]string{{"--no-sync-config"}, {"--print-env"}, {"--print-env", "--json"}} {
				stdout, stderr, err := runCmdCaptured(t, append([]string{"shallow-spawn", "seat"}, extra...)...)
				if err == nil || strings.Contains(stdout+stderr, "synthetic-admitted-seat") || strings.Contains(stdout, "export HOME") || strings.Contains(stdout, `"set"`) {
					t.Fatalf("unsafe settings admitted an environment: %v", err)
				}
			}
			if !maps.Equal(before, snapshotShallowTestTree(t, base)) || !maps.Equal(beforeHost, snapshotShallowTestTree(t, realHome)) {
				t.Fatal("settings refusal changed the seat or host")
			}
		})
	}
}

func TestShallowTokenLaunchRejectsWrongScopeWithoutReading(t *testing.T) {
	base, _ := shallowEnv(t)
	for _, tool := range []string{"claude", "codex", "agy"} {
		shallowTokenLaunchTestProfile(t, tool, tool)
	}
	oldExec := spawnExec
	spawnExec = func(string, []string, []string) error {
		t.Fatal("rejected token input executed a child")
		return nil
	}
	t.Cleanup(func() { spawnExec = oldExec })
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"codex-profile", []string{"codex", "--", "claude"}},
		{"agy-profile", []string{"agy", "--", "claude"}},
		{"codex-command", []string{"claude", "--", "codex"}},
		{"shell-wrapper", []string{"claude", "--", "sh", "-c", "exec claude"}},
		{"env-wrapper", []string{"claude", "--", "env", "claude"}},
		{"print-env", []string{"claude", "--print-env"}},
		{"print-env-create", []string{"missing", "--create", "--print-env"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const secret = "synthetic-unconsumed-token"
			fd := shallowTokenLaunchTestFD(t, secret)
			args := append([]string{"shallow-spawn", "--claude-oauth-token-fd", strconv.Itoa(fd)}, tc.args...)
			stdout, stderr, err := runCmdCaptured(t, args...)
			if err == nil {
				t.Fatal("accepted token input outside a direct Claude launch")
			}
			wantOutput := ""
			if strings.HasPrefix(tc.name, "print-env") {
				wantOutput = "false  # caam: failed to resolve profile environment — see error on stderr above\n"
			}
			if stdout != wantOutput || strings.Contains(stdout+stderr+err.Error(), secret) {
				t.Fatal("rejected token input printed an environment or secret")
			}
			buffer := make([]byte, len(secret)+1)
			n, readErr := unix.Read(fd, buffer)
			if readErr != nil || string(buffer[:n]) != secret {
				t.Fatalf("scope validation consumed or closed token descriptor: %v", readErr)
			}
			if _, err := os.Stat(filepath.Join(base, "missing")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("rejected --print-env created a profile")
			}
		})
	}
}

func TestShallowTokenLaunchRejectsInvalidDescriptorWithoutEchoingInput(t *testing.T) {
	shallowEnv(t)
	shallowTokenLaunchTestProfile(t, "alice", "claude")
	oldExec := spawnExec
	spawnExec = func(string, []string, []string) error {
		t.Fatal("invalid descriptor executed a child")
		return nil
	}
	t.Cleanup(func() { spawnExec = oldExec })
	for _, value := range []string{"", "-1", "0", "1", "2", "2147483648", "999999999999999999999999999", "synthetic-secret-mistaken-for-fd"} {
		t.Run("fd-"+strconv.Itoa(len(value))+"-"+strings.ReplaceAll(value, "synthetic-secret-mistaken-for-fd", "redacted"), func(t *testing.T) {
			stdout, stderr, err := runCmdCaptured(t, "shallow-spawn", "alice", "--claude-oauth-token-fd="+value)
			if err == nil {
				t.Fatal("accepted invalid descriptor input")
			}
			if stdout != "" || strings.Contains(stderr+err.Error(), "synthetic-secret-mistaken-for-fd") {
				t.Fatal("descriptor parser exposed the supplied secret")
			}
		})
	}
}

func TestShallowTokenLaunchFailuresKeepSecretsPrivate(t *testing.T) {
	for _, mode := range []string{"lookup", "exec", "malformed-token"} {
		t.Run(mode, func(t *testing.T) {
			base, realHome := shallowEnv(t)
			shallowTokenLaunchTestProfile(t, "alice", "claude")
			const secret = "synthetic-launch-failure-secret"
			payload := secret
			if mode == "malformed-token" {
				payload += "\nsecond-line"
			}
			fd := shallowTokenLaunchTestFD(t, payload)
			beforeProfiles := snapshotShallowTestTree(t, base)
			beforeHost := snapshotShallowTestTree(t, realHome)
			oldExec := spawnExec
			t.Cleanup(func() { spawnExec = oldExec })
			called := false
			spawnExec = func(string, []string, []string) error {
				called = true
				if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
					t.Fatalf("failed exec retained token descriptor: %v", err)
				}
				return unix.EACCES
			}
			command := "claude"
			if mode == "lookup" {
				command = filepath.Join(t.TempDir(), "claude")
			}
			stdout, stderr, err := runCmdCaptured(t, "shallow-spawn", "alice", "--no-sync-config", "--claude-oauth-token-fd", strconv.Itoa(fd), "--", command)
			if err == nil {
				t.Fatal("launch failure was swallowed")
			}
			if mode == "exec" && (!called || !errors.Is(err, unix.EACCES)) {
				t.Fatalf("exec error was not propagated: %v", err)
			}
			if mode != "exec" && called {
				t.Fatal("invalid launch reached exec")
			}
			if strings.Contains(stdout+stderr+err.Error(), secret) {
				t.Fatal("launch failure exposed token contents")
			}
			if !maps.Equal(beforeProfiles, snapshotShallowTestTree(t, base)) || !maps.Equal(beforeHost, snapshotShallowTestTree(t, realHome)) {
				t.Fatal("failed launch persisted or changed profile files")
			}
		})
	}
}

// Re-executing this package exercises the real syscall.Exec path while keeping
// the existing TestMain isolation guard. No actual provider or account is used.
func TestShallowTokenLaunchProcessHelper(t *testing.T) {
	if os.Getenv("CAAM_TEST_SHALLOW_TOKEN_PROCESS") != "1" {
		return
	}
	separator := slices.Index(os.Args, "--")
	if separator < 0 {
		os.Exit(91)
	}
	root := newShallowTestRoot()
	root.SetArgs(os.Args[separator+1:])
	root.SetIn(os.Stdin)
	root.SetOut(os.Stdout)
	root.SetErr(os.Stderr)
	if err := root.Execute(); err != nil {
		os.Exit(ExitCode(err))
	}
	os.Exit(92) // A successful spawn replaces this process and cannot return.
}

func TestShallowTokenLaunchChildHelper(t *testing.T) {
	if os.Getenv("CAAM_TEST_SHALLOW_TOKEN_PROCESS") != "1" {
		return
	}
	expected := os.Getenv("CAAM_TEST_EXPECT_TOKEN")
	token, present := os.LookupEnv("CLAUDE_CODE_OAUTH_TOKEN")
	if token != expected || present != (expected != "") {
		os.Exit(81)
	}
	for _, key := range []string{"CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CONFIG_DIR"} {
		if _, present := os.LookupEnv(key); present {
			os.Exit(82)
		}
	}
	if os.Getenv("HOME") != os.Getenv("CAAM_TEST_EXPECT_HOME") || os.Getenv("SHALLOW_PROFILE") != "alice" {
		os.Exit(83)
	}
	if os.Getenv("CAAM_TEST_HOST_KEYCHAIN") == "1" && os.Getenv("CLAUDE_CODE_DISABLE_AGENT_VIEW") != "1" {
		os.Exit(88)
	}
	for _, arg := range os.Args {
		if expected != "" && strings.Contains(arg, expected) {
			os.Exit(84)
		}
	}
	if expected != "" {
		// Runtime initialization may reuse the closed number; it must never
		// retain the inherited credential pipe itself.
		var current unix.Stat_t
		if unix.Fstat(3, &current) == nil && strconv.FormatUint(uint64(current.Ino), 10) == os.Getenv("CAAM_TEST_TOKEN_PIPE_INODE") && strconv.FormatUint(uint64(current.Dev), 10) == os.Getenv("CAAM_TEST_TOKEN_PIPE_DEVICE") {
			os.Exit(85)
		}
	}
	input, err := io.ReadAll(os.Stdin)
	if err != nil || string(input) != "independent interactive input\n" {
		os.Exit(86)
	}
	code, err := strconv.Atoi(os.Getenv("CAAM_TEST_CHILD_EXIT"))
	if err != nil {
		os.Exit(87)
	}
	fmt.Fprintln(os.Stdout, "synthetic child verified")
	os.Exit(code)
}

func TestShallowTokenLaunchRealProcess(t *testing.T) {
	base, realHome := shallowEnv(t)
	shallowTokenLaunchTestProfile(t, "alice", "claude")
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	claude := filepath.Join(t.TempDir(), "claude")
	if err := os.Symlink(executable, claude); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name         string
		explicit     bool
		hostKeychain bool
		exitCode     int
	}{
		{"explicit-success", true, false, 0},
		{"explicit-child-failure", true, false, 23},
		{"ambient-rejected", false, false, 0},
		{"host-environment-success", false, true, 0},
		{"host-environment-child-failure", false, true, 23},
		{"host-descriptor-success", true, true, 0},
		{"host-descriptor-child-failure", true, true, 23},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.hostKeychain {
				if _, _, err := runCmdCaptured(t, "shallow-profile", "keychain", "alice", "--host-keychain"); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			args := []string{"-test.run=^TestShallowTokenLaunchProcessHelper$", "--", "shallow-spawn", "alice", "--base", base, "--no-sync-config"}
			if tc.explicit {
				args = append(args, "--claude-oauth-token-fd", "3")
			}
			args = append(args, "--", claude, "-test.run=^TestShallowTokenLaunchChildHelper$")
			child := exec.CommandContext(ctx, executable, args...)
			expected := ""
			if tc.explicit {
				expected = "synthetic-real-process-seat"
			} else if tc.hostKeychain {
				expected = "synthetic-ambient-other-account"
			}
			child.Env = append(os.Environ(),
				"CAAM_TEST_SHALLOW_TOKEN_PROCESS=1",
				"CAAM_TEST_EXPECT_TOKEN="+expected,
				"CAAM_TEST_EXPECT_HOME="+filepath.Join(base, "alice"),
				"CAAM_TEST_CHILD_EXIT="+strconv.Itoa(tc.exitCode),
				"CLAUDE_CODE_OAUTH_TOKEN=synthetic-ambient-other-account",
				"CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR=987654",
				"CLAUDE_CODE_DISABLE_AGENT_VIEW=0",
				"ANTHROPIC_API_KEY=synthetic-ambient-api-key",
				"ANTHROPIC_AUTH_TOKEN=synthetic-ambient-bearer",
				"CLAUDE_CONFIG_DIR="+filepath.Join(realHome, ".claude"))
			if tc.hostKeychain {
				child.Env = append(child.Env, "CAAM_TEST_HOST_KEYCHAIN=1")
			}
			if tc.explicit {
				r, w, err := os.Pipe()
				if err != nil {
					t.Fatal(err)
				}
				defer r.Close()
				if _, err := io.WriteString(w, expected+"\n"); err != nil {
					w.Close()
					t.Fatal(err)
				}
				if err := w.Close(); err != nil {
					t.Fatal(err)
				}
				var original unix.Stat_t
				if err := unix.Fstat(int(r.Fd()), &original); err != nil {
					t.Fatal(err)
				}
				child.Env = append(child.Env,
					"CAAM_TEST_TOKEN_PIPE_INODE="+strconv.FormatUint(uint64(original.Ino), 10),
					"CAAM_TEST_TOKEN_PIPE_DEVICE="+strconv.FormatUint(uint64(original.Dev), 10))
				child.ExtraFiles = []*os.File{r}
			}
			child.Stdin = strings.NewReader("independent interactive input\n")
			output, err := child.CombinedOutput()
			if ctx.Err() != nil {
				t.Fatalf("launch did not complete: %v", ctx.Err())
			}
			var exitErr *exec.ExitError
			if tc.exitCode == 0 && err != nil || tc.exitCode != 0 && (!errors.As(err, &exitErr) || exitErr.ExitCode() != tc.exitCode) {
				t.Fatalf("child exit mismatch (want %d): %v; output: %s", tc.exitCode, err, output)
			}
			if !strings.Contains(string(output), "synthetic child verified") {
				t.Fatalf("child did not verify its environment: %s", output)
			}
			if expected != "" && strings.Contains(string(output), expected) || strings.Contains(string(output), "synthetic-ambient-other-account") {
				t.Fatal("process output disclosed a credential")
			}
		})
	}
}
