package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	caamsync "github.com/Dicklesworthstone/coding_agent_account_manager/internal/sync"
	"github.com/spf13/cobra"
)

func setupProfileBackupCommand(t *testing.T) (string, string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("CAAM_HOME", filepath.Join(home, "caam"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	source, err := profile.NewStore(profile.DefaultStorePath()).Create("claude", "isolated", "oauth")
	if err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(source.XDGConfigPath(), "claude-code")
	if err := os.MkdirAll(config, 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{
		// An expired opaque token is still preservable offline. Its local
		// account label is deliberately unverified and must not be asserted.
		".credentials.json": `{"claudeAiOauth":{"accessToken":"new-access","refreshToken":"new-refresh","expiresAt":1600000000000}}`,
		".claude.json":      `{"numStartups":3,"projects":{"/example":{"allowedTools":["Read"]}},"oauthAccount":{"accountUuid":"new-id","emailAddress":"new@example.test"}}`,
		"settings.json":     `{"model":"opus"}`,
	} {
		if err := os.WriteFile(filepath.Join(config, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	live := filepath.Join(home, ".claude", ".credentials.json")
	if err := os.MkdirAll(filepath.Dir(live), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(live, []byte("live credential must not even be probed"), 0600); err != nil {
		t.Fatal(err)
	}
	return config, live
}

func requireOfflineClaudeSnapshot(t *testing.T, name string, source, saved []byte) {
	t.Helper()
	if name != ".claude.json" {
		if !bytes.Equal(source, saved) {
			t.Fatalf("snapshot changed %s", name)
		}
		return
	}
	var want, got map[string]any
	if err := json.Unmarshal(source, &want); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(saved, &got); err != nil {
		t.Fatal(err)
	}
	delete(want, "oauthAccount")
	if !reflect.DeepEqual(got, want) {
		t.Fatal("offline snapshot must omit the unverified account label and preserve all other state")
	}
}

func executeProfileBackupTest(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	var out, stderr bytes.Buffer
	root := &cobra.Command{
		Use: "caam", SilenceErrors: true, SilenceUsage: true,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			return fmt.Errorf("unexpected live-login startup hook")
		},
	}
	parent := &cobra.Command{Use: "profile"}
	parent.AddCommand(newProfileBackupCommand())
	root.AddCommand(parent)
	root.SetOut(&out)
	root.SetErr(&stderr)
	root.SetArgs(append([]string{"profile", "backup"}, args...))
	err := root.Execute()
	return out.String(), stderr.String(), err
}

func TestProfileBackupAgySelectedIsolatedSource(t *testing.T) {
	for _, command := range []string{"profile-backup", "backup-from-profile"} {
		t.Run(command, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("CAAM_HOME", filepath.Join(home, "caam"))
			t.Setenv("GEMINI_HOME", filepath.Join(home, "native-gemini"))
			source, err := profile.NewStore(profile.DefaultStorePath()).Create("agy", "isolated", "oauth")
			if err != nil {
				t.Fatal(err)
			}
			tokenPath := filepath.Join(source.HomePath(), ".gemini", "antigravity-cli", "antigravity-oauth-token")
			if err := os.MkdirAll(filepath.Dir(tokenPath), 0700); err != nil {
				t.Fatal(err)
			}
			const token = `{"auth_method":"oauth","token":{"access_token":"synthetic-isolated-agy","refresh_token":"synthetic-isolated-refresh"}}`
			if err := os.WriteFile(tokenPath, []byte(token), 0600); err != nil {
				t.Fatal(err)
			}
			before, err := captureBackupTree(source.BasePath)
			if err != nil {
				t.Fatal(err)
			}
			var out, stderr string
			if command == "profile-backup" {
				out, stderr, err = executeProfileBackupTest(t, "agy", "isolated", "--as", "saved", "--json")
			} else {
				out, stderr, err = executeBackupSourceTest(t, "agy", "saved", "--from-profile", "isolated", "--json")
			}
			var result profileBackupResult
			if err != nil || json.Unmarshal([]byte(out), &result) != nil || !result.Success || !result.Published || result.Tool != "agy" || result.SourceProfile != "isolated" || stderr != "" {
				t.Fatalf("isolated Antigravity CLI backup failed: %v; %s; %s", err, out, stderr)
			}
			if got, err := os.ReadFile(filepath.Join(result.Path, "antigravity-oauth-token")); err != nil || string(got) != token {
				t.Fatalf("CLI saved the wrong Antigravity source: %v", err)
			}
			if strings.Contains(out, "synthetic-") || strings.Contains(stderr, "synthetic-") {
				t.Fatal("snapshot result disclosed a credential")
			}
			assertBackupTreeUnchanged(t, source.BasePath, before)
			if _, err := os.Lstat(os.Getenv("GEMINI_HOME")); !os.IsNotExist(err) {
				t.Fatalf("isolated backup initialized the native login: %v", err)
			}
		})
	}
}

func TestProfileBackupGrokSelectedIsolatedSource(t *testing.T) {
	for _, command := range []string{"profile-backup", "backup-from-profile"} {
		t.Run(command, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("CAAM_HOME", filepath.Join(home, "caam"))
			t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
			t.Setenv("XDG_DATA_HOME", filepath.Join(home, ".local", "share"))
			t.Setenv("GROK_HOME", filepath.Join(home, "native-grok"))
			t.Setenv("GROK_DEPLOYMENT_KEY", "synthetic-ambient-deployment-key")
			source, err := profile.NewStore(profile.DefaultStorePath()).Create("grok", "isolated", "oauth")
			if err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(source.HomePath(), ".grok")
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			const auth = `{"https://auth.x.ai::isolated":{"key":"synthetic-isolated-grok","auth_mode":"sso"}}`
			for name, data := range map[string]string{"auth.json": auth, "config.toml": "model = 'isolated-machine'\n"} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			before, err := captureBackupTree(source.BasePath)
			if err != nil {
				t.Fatal(err)
			}
			machine := caamsync.NewMachine("configured-peer", "localhost")
			if err := caamsync.UpdateSyncState(context.Background(), caamsync.SyncDataDir(), func(state *caamsync.SyncState) error {
				state.Pool.Enabled, state.Pool.AutoSync = true, true
				state.Pool.Machines[machine.ID] = machine
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			var out, stderr string
			if command == "profile-backup" {
				out, stderr, err = executeProfileBackupTest(t, "grok", "isolated", "--as", "saved", "--json")
			} else {
				out, stderr, err = executeBackupSourceTest(t, "grok", "saved", "--from-profile", "isolated", "--json")
			}
			var result profileBackupResult
			if err != nil || json.Unmarshal([]byte(out), &result) != nil || !result.Success || !result.Published || result.Tool != "grok" || result.SourceProfile != "isolated" || stderr != "" {
				t.Fatalf("isolated Grok CLI backup failed: %v; %s; %s", err, out, stderr)
			}
			if got, err := os.ReadFile(filepath.Join(result.Path, "auth.json")); err != nil || string(got) != auth {
				t.Fatalf("CLI saved the wrong Grok source: %v", err)
			}
			if _, err := os.Lstat(filepath.Join(result.Path, "config.toml")); !os.IsNotExist(err) {
				t.Fatalf("CLI copied machine configuration: %v", err)
			}
			if strings.Contains(out, "synthetic-") || strings.Contains(stderr, "synthetic-") {
				t.Fatal("snapshot result disclosed a Grok credential")
			}
			if strings.Contains(strings.Join(result.Warnings, " "), "automatic sync could not be queued") {
				t.Fatal("guarded Grok sync was refused")
			}
			state, err := caamsync.ReadSyncState(context.Background(), caamsync.SyncDataDir())
			root, pathErr := filepath.EvalSymlinks(filepath.Dir(filepath.Dir(result.Path)))
			if err != nil || pathErr != nil || len(state.Queue.Entries) != 1 || state.Queue.Entries[0].Provider != "grok" ||
				state.Queue.Entries[0].Profile != "saved" || state.Queue.Entries[0].VaultPath != root {
				t.Fatalf("published Grok credential was not queued in its vault: %v, %v", err, pathErr)
			}
			assertBackupTreeUnchanged(t, source.BasePath, before)
			if _, err := os.Lstat(os.Getenv("GROK_HOME")); !os.IsNotExist(err) {
				t.Fatalf("isolated Grok backup initialized the native login: %v", err)
			}
		})
	}
}

func TestProfileBackupCursorSelectedIsolatedSource(t *testing.T) {
	for _, mode := range []string{"oauth", "api-key"} {
		for _, command := range []string{"profile-backup", "backup-from-profile"} {
			t.Run(mode+"/"+command, func(t *testing.T) {
				home := t.TempDir()
				t.Setenv("HOME", home)
				t.Setenv("USERPROFILE", home)
				t.Setenv("CAAM_HOME", filepath.Join(home, "caam"))
				t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "native-config"))
				t.Setenv("XDG_DATA_HOME", filepath.Join(home, "native-data"))
				t.Setenv("APPDATA", filepath.Join(home, "native-appdata"))
				t.Setenv("CURSOR_CONFIG_DIR", filepath.Join(home, "native-cursor"))
				t.Setenv("CURSOR_API_KEY", "synthetic-ambient-cursor-key")
				t.Setenv("CURSOR_AUTH_TOKEN", "synthetic-ambient-cursor-session")
				source, err := profile.NewStore(profile.DefaultStorePath()).Create("cursor", "isolated", mode)
				if err != nil {
					t.Fatal(err)
				}
				path := authfile.ResolveCursorPaths(source.HomePath(), runtime.GOOS, func(string) string { return "" }).AuthFile
				auth := `{"accessToken":"synthetic-isolated-cursor-session","refreshToken":"synthetic-isolated-cursor-refresh"}`
				if mode == "api-key" {
					auth = `{"apiKey":"synthetic-isolated-cursor-key","accessToken":"synthetic-unused-cursor-session"}`
				}
				for name, content := range map[string]string{
					path: auth,
					filepath.Join(source.HomePath(), ".cursor", "cli-config.json"): `{"authInfo":{"email":"unverified@example.test"},"permissions":{"allow":["Shell(*)"]}}`,
					filepath.Join(source.HomePath(), ".cursor", "settings.json"):   `{"model":"isolated-machine-setting"}`,
				} {
					if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(name, []byte(content), 0600); err != nil {
						t.Fatal(err)
					}
				}
				before, err := captureBackupTree(source.BasePath)
				if err != nil {
					t.Fatal(err)
				}
				machine := caamsync.NewMachine("configured-peer", "localhost")
				if err := caamsync.UpdateSyncState(context.Background(), caamsync.SyncDataDir(), func(state *caamsync.SyncState) error {
					state.Pool.Enabled, state.Pool.AutoSync = true, true
					state.Pool.Machines[machine.ID] = machine
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				var out, stderr string
				if command == "profile-backup" {
					out, stderr, err = executeProfileBackupTest(t, "cursor", "isolated", "--as", "saved", "--json")
				} else {
					out, stderr, err = executeBackupSourceTest(t, "cursor", "saved", "--from-profile", "isolated", "--json")
				}
				var result profileBackupResult
				if err != nil || json.Unmarshal([]byte(out), &result) != nil || !result.Success || !result.Published || result.Tool != "cursor" || result.SourceProfile != "isolated" || stderr != "" {
					t.Fatalf("isolated Cursor CLI backup failed: %v; %s; %s", err, out, stderr)
				}
				if got, err := os.ReadFile(filepath.Join(result.Path, "auth.json")); err != nil || string(got) != auth {
					t.Fatalf("CLI saved the wrong Cursor account: %v", err)
				}
				for _, name := range []string{"cli-config.json", "settings.json"} {
					if _, err := os.Lstat(filepath.Join(result.Path, name)); !os.IsNotExist(err) {
						t.Fatalf("CLI copied Cursor machine configuration %s: %v", name, err)
					}
				}
				if strings.Contains(out, "synthetic-") || strings.Contains(stderr, "synthetic-") {
					t.Fatal("snapshot result disclosed a Cursor credential")
				}
				state, err := caamsync.ReadSyncState(context.Background(), caamsync.SyncDataDir())
				canonical, pathErr := filepath.EvalSymlinks(authfile.DefaultVaultPath())
				if err != nil || pathErr != nil || len(state.Queue.Entries) != 1 || state.Queue.Entries[0].Provider != "cursor" || state.Queue.Entries[0].Profile != "saved" || state.Queue.Entries[0].VaultPath != canonical || state.Queue.Entries[0].Trigger != "backup" {
					t.Fatalf("Cursor snapshot did not enter the durable replication queue: %v, %v", err, pathErr)
				}
				if strings.Contains(strings.Join(result.Warnings, "\n"), "automatic sync could not be queued") {
					t.Fatal("Cursor snapshot reported a failed replication handoff")
				}
				assertBackupTreeUnchanged(t, source.BasePath, before)
				native := authfile.ResolveCursorPaths(home, runtime.GOOS, os.Getenv)
				for _, name := range []string{native.AuthFile, filepath.Join(native.ConfigDir, "cli-config.json")} {
					if _, err := os.Lstat(name); !os.IsNotExist(err) {
						t.Fatalf("isolated snapshot initialized a native Cursor store: %v", err)
					}
				}
			})
		}
	}
}

func TestProfileBackupCommandNonDisruptiveJSON(t *testing.T) {
	config, live := setupProfileBackupCommand(t)
	marker := filepath.Join(t.TempDir(), "keychain-called")
	if runtime.GOOS != "windows" {
		bin := filepath.Join(t.TempDir(), "security")
		script := "#!/bin/sh\nprintf called > \"$CAAM_ISOLATED_TEST_MARKER\"\nexit 1\n"
		if err := os.WriteFile(bin, []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("CAAM_KEYCHAIN", "1")
		t.Setenv("CAAM_KEYCHAIN_BIN", bin)
		t.Setenv("CAAM_ISOLATED_TEST_MARKER", marker)
	}
	before, err := os.Stat(live)
	if err != nil {
		t.Fatal(err)
	}
	out, stderr, err := executeProfileBackupTest(t, "claude", "isolated", "--as", "saved", "--json")
	if err != nil {
		t.Fatalf("backup failed: %v; stdout=%s; stderr=%s", err, out, stderr)
	}
	var result profileBackupResult
	if err := json.Unmarshal([]byte(out), &result); err != nil || !result.Success || result.Profile != "saved" || result.SourceProfile != "isolated" || len(result.Warnings) == 0 {
		t.Fatalf("invalid JSON result: %s: %v", out, err)
	}
	if stderr != "" {
		t.Fatalf("JSON command emitted unstructured warnings: %s", stderr)
	}
	after, err := os.Stat(live)
	data, readErr := os.ReadFile(live)
	if err != nil || readErr != nil || !os.SameFile(before, after) || string(data) != "live credential must not even be probed" {
		t.Fatal("live credential was modified")
	}
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		t.Fatalf("isolated backup invoked the live keychain: %v", err)
	}
	for _, name := range []string{".credentials.json", ".claude.json", "settings.json"} {
		source, err := os.ReadFile(filepath.Join(config, name))
		if err != nil {
			t.Fatal(err)
		}
		saved, err := os.ReadFile(filepath.Join(result.Path, name))
		if err != nil {
			t.Fatalf("missing snapshot artifact %s: %v", name, err)
		}
		requireOfflineClaudeSnapshot(t, name, source, saved)
	}
}

func TestIsolatedBackupQueuesDestinationAndPreservesSource(t *testing.T) {
	for _, command := range []string{"profile-backup", "backup-from-profile"} {
		t.Run(command, func(t *testing.T) {
			source, live := setupProfileBackupCommand(t)
			sourceBefore, err := captureBackupTree(filepath.Dir(filepath.Dir(source)))
			if err != nil {
				t.Fatal(err)
			}
			liveBefore, err := os.ReadFile(live)
			if err != nil {
				t.Fatal(err)
			}
			machine := caamsync.NewMachine("configured-peer", "localhost")
			if err := caamsync.UpdateSyncState(context.Background(), caamsync.SyncDataDir(), func(state *caamsync.SyncState) error {
				state.Pool.Enabled, state.Pool.AutoSync = true, true
				state.Pool.Machines[machine.ID] = machine
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			var output string
			if command == "profile-backup" {
				output, _, err = executeProfileBackupTest(t, "claude", "isolated", "--as", "saved-destination", "--json")
			} else {
				output, _, err = executeBackupSourceTest(t, "claude", "saved-destination", "--from-profile", "isolated", "--json")
			}
			var result profileBackupResult
			if err != nil || json.Unmarshal([]byte(output), &result) != nil || !result.Success {
				t.Fatalf("isolated backup failed: %v", err)
			}
			state, err := caamsync.ReadSyncState(context.Background(), caamsync.SyncDataDir())
			canonical, pathErr := filepath.EvalSymlinks(authfile.DefaultVaultPath())
			if err != nil || pathErr != nil || len(state.Queue.Entries) != 1 || state.Queue.Entries[0].Profile != "saved-destination" || state.Queue.Entries[0].VaultPath != canonical || state.Queue.Entries[0].Trigger != "backup" {
				t.Fatal("isolated source name or a default namespace replaced the accepted target job")
			}
			assertBackupTreeUnchanged(t, filepath.Dir(filepath.Dir(source)), sourceBefore)
			liveAfter, err := os.ReadFile(live)
			if err != nil || !bytes.Equal(liveBefore, liveAfter) {
				t.Fatal("queueing isolated backup changed the native login")
			}
		})
	}
}

func TestProfileBackupClaudeModernAndStoredKeySources(t *testing.T) {
	for _, sourceKind := range []string{"oauth without labels", "oauth without legacy state", "stored api key"} {
		t.Run(sourceKind, func(t *testing.T) {
			configDir, live := setupProfileBackupCommand(t)
			statePath := filepath.Join(configDir, ".claude.json")
			switch sourceKind {
			case "oauth without labels":
				if err := os.WriteFile(statePath, []byte(`{"numStartups":3}`), 0600); err != nil {
					t.Fatal(err)
				}
			case "oauth without legacy state":
				if err := os.Rename(statePath, statePath+".previous"); err != nil {
					t.Fatal(err)
				}
			case "stored api key":
				credentialPath := filepath.Join(configDir, ".credentials.json")
				if err := os.Rename(credentialPath, credentialPath+".previous"); err != nil {
					t.Fatal(err)
				}
				store := profile.NewStore(profile.DefaultStorePath())
				registered, err := store.Load("claude", "isolated")
				if err != nil {
					t.Fatal(err)
				}
				registered.AuthMode = "api-key"
				if err := registered.Save(); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(configDir, "settings.json"), []byte(`{"env":{"ANTHROPIC_API_KEY":"synthetic-selected-isolated-key"},"model":"opus"}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			before, err := captureBackupTree(filepath.Dir(filepath.Dir(configDir)))
			if err != nil {
				t.Fatal(err)
			}
			out, stderr, err := executeProfileBackupTest(t, "claude", "isolated", "--as", "modern-snapshot", "--json")
			var result profileBackupResult
			if err != nil || json.Unmarshal([]byte(out), &result) != nil || !result.Success || !result.Published || stderr != "" {
				t.Fatalf("source %s did not publish through CLI: %v; %s; %s", sourceKind, err, out, stderr)
			}
			assertBackupTreeUnchanged(t, filepath.Dir(filepath.Dir(configDir)), before)
			liveAfter, err := os.ReadFile(live)
			if err != nil || string(liveAfter) != "live credential must not even be probed" {
				t.Fatalf("isolated backup changed native authentication: %v", err)
			}
			if strings.Contains(out, "synthetic-selected-isolated-key") || strings.Contains(out, "new-access") {
				t.Fatal("backup result disclosed the selected credential")
			}
			if sourceKind == "stored api key" {
				data, err := os.ReadFile(filepath.Join(result.Path, "settings.json"))
				if err != nil {
					t.Fatal(err)
				}
				key, helper, err := authfile.ClaudeStoredAPIKey(map[string][]byte{"settings.json": data})
				if err != nil || helper || key != "synthetic-selected-isolated-key" {
					t.Fatalf("snapshot lost the selected API key: %v", err)
				}
			} else {
				data, err := os.ReadFile(filepath.Join(result.Path, ".credentials.json"))
				if err != nil || !bytes.Contains(data, []byte("new-access")) {
					t.Fatalf("snapshot lost modern OAuth credentials: %v", err)
				}
			}
		})
	}
}

func TestProfileBackupCommandDefaultsAndFailures(t *testing.T) {
	_, _ = setupProfileBackupCommand(t)
	out, stderr, err := executeProfileBackupTest(t, "claude", "isolated")
	if err != nil || !strings.Contains(out, "vault claude/isolated") || !strings.Contains(stderr, "not an independent OAuth login") {
		t.Fatalf("default backup: %s; %s; %v", out, stderr, err)
	}
	v := authfile.NewVault(authfile.DefaultVaultPath())
	path := v.BackupPath("claude", "isolated", ".credentials.json")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"claude", "isolated", "--json"},
		{"claude", "missing", "--json"},
		{"claude", "../escape", "--json"},
		{"claude", "isolated", "--as", "../escape", "--json"},
		{"codex", "isolated", "--json"},
	} {
		out, _, err := executeProfileBackupTest(t, args...)
		var result profileBackupResult
		if err == nil || json.Unmarshal([]byte(out), &result) != nil || result.Success || result.Error == "" {
			t.Fatalf("failure did not produce JSON plus a nonzero exit: %v: %s: %v", args, out, err)
		}
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("failure damaged the existing vault account")
	}
}

func TestProfileBackupCommandRegistered(t *testing.T) {
	cmd, _, err := profileCmd.Find([]string{"backup"})
	if err != nil || cmd == profileCmd || cmd.Name() != "backup" {
		t.Fatalf("profile backup was not registered: %v", err)
	}
}

func TestProfileBackupCommandRejectsMetadataBeforeLoadingIdentity(t *testing.T) {
	for _, fault := range []string{"symlink", "oversized", "redirect"} {
		t.Run(fault, func(t *testing.T) {
			config, live := setupProfileBackupCommand(t)
			path := filepath.Join(filepath.Dir(filepath.Dir(config)), "profile.json")
			switch fault {
			case "symlink":
				if err := os.Rename(path, path+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(live, path); err != nil {
					t.Skipf("symlinks unavailable: %v", err)
				}
			case "oversized":
				if err := os.Truncate(path, authfile.MaxDiscoveryFileBytes+1); err != nil {
					t.Fatal(err)
				}
			case "redirect":
				data := `{"name":"isolated","provider":"claude","base_path":"/not/the/profile"}`
				if err := os.WriteFile(path, []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			out, _, err := executeProfileBackupTest(t, "claude", "isolated", "--json")
			var result profileBackupResult
			if err == nil || json.Unmarshal([]byte(out), &result) != nil || result.Success {
				t.Fatalf("accepted unsafe metadata: %s: %v", out, err)
			}
			v := authfile.NewVault(authfile.DefaultVaultPath())
			if _, err := os.Lstat(v.ProfilePath("claude", "isolated")); !os.IsNotExist(err) {
				t.Fatalf("failed backup published a destination: %v", err)
			}
		})
	}
}
