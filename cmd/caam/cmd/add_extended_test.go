package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/keychain"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/testutil"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Include every shared preference reported lost in #142, plus an unknown key
// so enrollment cannot silently reduce settings to a fixed allowlist.
const addClaudeWorkflowSettings = `{
  "skipDangerousModePermissionPrompt": true,
  "model": "opus",
  "effort": "high",
  "modelSettings": {"effort": "high"},
  "advisorModel": "sonnet",
  "enabledPlugins": {"review@example": true, "disabled@example": false},
  "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "./check-tools.sh"}]}]},
  "permissions": {"allow": ["Read"], "deny": ["Bash(rm *)"]},
  "futureWorkflowSetting": {"enabled": true, "values": ["alpha", "beta"]}
}`

// TestAddHelperProcess is the entry point for the mock process.
// It is called by execCommand when mocking is enabled.
func TestAddHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}

	// This code runs inside the "mocked" process (e.g., 'claude login')

	// Read where we should write the auth file
	authPath := os.Getenv("MOCK_AUTH_PATH")
	if authPath == "" {
		fmt.Fprintf(os.Stderr, "MOCK_AUTH_PATH not set\n")
		os.Exit(1)
	}

	// Verify we are supposed to be "claude" or whatever
	args := os.Args
	for len(args) > 0 {
		if args[0] == "--" {
			args = args[1:]
			break
		}
		args = args[1:]
	}
	if len(args) == 0 {
		fmt.Fprintf(os.Stderr, "No command provided\n")
		os.Exit(1)
	}

	cmdName := args[0]
	// Simulate login behavior based on command
	switch cmdName {
	case "claude":
		// Create the auth file that addCmd expects
		content := `{"sessionKey": "new-session-key"}`
		if err := os.WriteFile(authPath, []byte(content), 0600); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to write mock auth: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Mock login successful. Wrote to %s\n", authPath)
		os.Exit(0)
	default:
		fmt.Fprintf(os.Stderr, "Unknown mock command: %s\n", cmdName)
		os.Exit(1)
	}
}

func TestAddExtended(t *testing.T) {
	h := testutil.NewExtendedHarness(t)
	defer h.Close()

	// 1. Setup Test Environment
	h.StartStep("Setup", "Initialize temp directories and overrides")

	rootDir := h.TempDir
	homeDir := filepath.Join(rootDir, "home")
	vaultDir := filepath.Join(rootDir, "vault")
	require.NoError(t, os.MkdirAll(homeDir, 0755))
	require.NoError(t, os.MkdirAll(vaultDir, 0755))

	// Defines paths
	fakeAuthPath := filepath.Join(homeDir, ".claude.json")

	// Pre-create "old" auth file to test backup logic
	oldAuthContent := `{"sessionKey": "old-session-key"}`
	require.NoError(t, os.WriteFile(fakeAuthPath, []byte(oldAuthContent), 0600))
	h.LogDebug("Created initial auth file", "path", fakeAuthPath)

	// Save global state
	originalVault := vault
	originalTools := make(map[string]func() authfile.AuthFileSet)
	for k, v := range tools {
		originalTools[k] = v
	}
	originalExecCommand := execCommand
	defer func() {
		vault = originalVault
		tools = originalTools
		execCommand = originalExecCommand
	}()

	// Override globals
	vault = authfile.NewVault(vaultDir)
	tools["claude"] = func() authfile.AuthFileSet {
		return authfile.AuthFileSet{
			Tool: "claude",
			Files: []authfile.AuthFileSpec{
				{
					Path:        fakeAuthPath,
					Required:    true,
					Description: "Main auth token",
				},
			},
		}
	}

	// Override execCommand to call TestHelperProcess
	execCommand = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		cs := []string{"-test.run=TestAddHelperProcess", "--", name}
		cs = append(cs, args...)
		cmd := exec.CommandContext(ctx, os.Args[0], cs...)
		cmd.Env = append(os.Environ(),
			"GO_WANT_HELPER_PROCESS=1",
			"MOCK_AUTH_PATH="+fakeAuthPath,
		)
		return cmd
	}
	h.EndStep("Setup")

	// 2. Execute Command
	h.StartStep("Execute", "Run add command for claude")

	// We need to provide "claude" and "new-profile" as args
	// We also set --force to skip confirmation prompts
	// And --no-activate to simplify assertion
	cmd, _ := addEnrollmentCommand(t, context.Background(), true, 5*time.Second)
	err := runAdd(cmd, []string{"claude", "test-profile"})
	require.NoError(t, err)
	h.EndStep("Execute")

	// 3. Verify Results
	h.StartStep("Verify", "Check vault and backups")

	// Verify new profile exists in vault
	profiles, err := vault.List("claude")
	require.NoError(t, err)
	assert.Contains(t, profiles, "test-profile")

	// Verify backup was created (since we had existing auth)
	// It should start with _auto_backup_
	foundBackup := false
	for _, p := range profiles {
		if len(p) > 12 && p[:12] == "_auto_backup" {
			foundBackup = true
			break
		}
	}
	assert.True(t, foundBackup, "Should have created an auto backup")

	// Verify content of the new profile
	profilePath := vault.ProfilePath("claude", "test-profile")

	// Legacy sessionKey credentials belong in .claude.json. Backup preserves
	// that basename so the saved file can be recognized and restored.

	// Just check if the file exists inside the profile dir
	foundFile := false
	err = filepath.Walk(profilePath, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() && info.Name() == ".claude.json" {
			foundFile = true
			content, _ := os.ReadFile(path)
			assert.Contains(t, string(content), "new-session-key")
		}
		return nil
	})
	require.NoError(t, err)
	assert.True(t, foundFile, "New auth file should be in the vault profile")
	active, err := os.ReadFile(fakeAuthPath)
	require.NoError(t, err)
	assert.JSONEq(t, oldAuthContent, string(active), "--no-activate restores the prior native account")
	h.EndStep("Verify")
}

func TestAddCodexKeepsLoginWhenStoreSetupFails(t *testing.T) {
	home := t.TempDir()
	t.Setenv("CODEX_HOME", home)
	authPath := filepath.Join(home, "auth.json")
	original := []byte(`{"auth_mode":"apikey","OPENAI_API_KEY":"SYNTHETIC-ADD-KEY"}`)
	require.NoError(t, os.WriteFile(authPath, original, 0600))
	require.NoError(t, os.WriteFile(filepath.Join(home, "config.toml"), []byte("broken = ["), 0600))
	oldVault, oldExecCommand := vault, execCommand
	t.Cleanup(func() { vault, execCommand = oldVault, oldExecCommand })
	execCommand = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		// Preflight must succeed without requiring a native Codex installation.
		// The malformed store configuration stops enrollment before launch.
		return exec.CommandContext(ctx, os.Args[0], "-test.run=^$")
	}
	vault = authfile.NewVault(t.TempDir())
	cmd, _ := addEnrollmentCommand(t, context.Background(), false, 5*time.Second)

	err := runAdd(cmd, []string{"codex", "another"})
	require.ErrorContains(t, err, "configure codex credential store")
	got, err := os.ReadFile(authPath)
	require.NoError(t, err)
	require.Equal(t, original, got)
}

func addTestJSONEqual(a, b []byte) bool {
	var left, right interface{}
	return json.Unmarshal(a, &left) == nil && json.Unmarshal(b, &right) == nil && reflect.DeepEqual(left, right)
}

func TestAddEnrollmentHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	authPath := os.Getenv("CAAM_ADD_TEST_AUTH_PATH")
	if authPath == "" {
		os.Exit(21)
	}
	if policyPath := os.Getenv("CAAM_ADD_TEST_POLICY_PATH"); policyPath != "" {
		data, err := os.ReadFile(policyPath)
		if want := os.Getenv("CAAM_ADD_TEST_POLICY"); want == "" {
			if !os.IsNotExist(err) {
				os.Exit(22)
			}
		} else if err != nil || !addTestJSONEqual(data, []byte(want)) {
			os.Exit(22)
		}
	}
	mode := os.Getenv("CAAM_ADD_TEST_MODE")
	data := os.Getenv("CAAM_ADD_TEST_AUTH")
	if mode == "invalid" {
		data = "{}"
	}
	if os.Getenv("CAAM_ADD_TEST_PROVIDER") == "agy" && os.Getenv("GEMINI_HOME") != os.Getenv("CAAM_ADD_TEST_GEMINI_HOME") {
		os.Exit(27)
	}
	if os.Getenv("CAAM_ADD_TEST_EXPECT_LOGGED_OUT") == "1" {
		if _, err := os.Stat(authPath); !os.IsNotExist(err) {
			os.Exit(28)
		}
	}
	useClaudeKeychain := os.Getenv("CAAM_ADD_TEST_CLAUDE_KEYCHAIN") == "1"
	if useClaudeKeychain {
		if _, err := keychain.ReadClaude(); !errors.Is(err, keychain.ErrNotFound) {
			os.Exit(29)
		}
	}
	writeAuth := func() error {
		if mode == "empty" {
			return nil
		}
		if os.Getenv("CAAM_ADD_TEST_PROVIDER") == "agy" && os.Getenv("CAAM_ADD_TEST_AGY_KEYCHAIN") == "1" {
			return keychain.WriteAgy([]byte(data))
		}
		if useClaudeKeychain {
			return keychain.WriteClaude([]byte(data))
		}
		return os.WriteFile(authPath, []byte(data), 0600)
	}
	if err := writeAuth(); err != nil {
		os.Exit(23)
	}
	if policy := os.Getenv("CAAM_ADD_TEST_POLICY_AFTER"); policy != "" {
		if err := os.WriteFile(os.Getenv("CAAM_ADD_TEST_POLICY_PATH"), []byte(policy), 0600); err != nil {
			os.Exit(30)
		}
	}
	if marker := os.Getenv("CAAM_ADD_TEST_STARTED"); marker != "" {
		if err := os.WriteFile(marker, []byte("ready"), 0600); err != nil {
			os.Exit(24)
		}
	}
	if mode == "wait" {
		// The parent must kill and join this exact writer before restoring.
		// A merely abandoned goroutine would let this overwrite recovery.
		time.Sleep(30 * time.Second)
		if err := writeAuth(); err != nil {
			os.Exit(25)
		}
	}
	if mode == "fail" {
		os.Exit(26)
	}
	os.Exit(0)
}

func addEnrollmentCommand(t *testing.T, ctx context.Context, noActivate bool, timeout time.Duration) (*cobra.Command, *bytes.Buffer) {
	t.Helper()
	cmd := &cobra.Command{}
	cmd.SetContext(ctx)
	cmd.Flags().Bool("force", true, "")
	cmd.Flags().Bool("no-activate", noActivate, "")
	cmd.Flags().Bool("device-code", false, "")
	cmd.Flags().Duration("timeout", timeout, "")
	cmd.Flags().String("description", "", "")
	cmd.Flags().StringSlice("tag", nil, "")
	out := &bytes.Buffer{}
	cmd.SetOut(out)
	cmd.SetErr(out)
	cmd.SetIn(strings.NewReader(""))
	return cmd, out
}

func TestAddEnrollmentRecovery(t *testing.T) {
	for _, tc := range []struct {
		name       string
		mode       string
		noActivate bool
		cancel     bool
		timeout    time.Duration
		wantError  error
		wantText   string
		wantSaved  bool
	}{
		{name: "complete success", mode: "success", timeout: 5 * time.Second, wantSaved: true},
		{name: "save without activating", mode: "success", noActivate: true, timeout: 5 * time.Second, wantSaved: true},
		{name: "nonzero exit with credential", mode: "fail", timeout: 5 * time.Second, wantText: "login process failed"},
		{name: "zero exit without credential", mode: "invalid", timeout: 5 * time.Second, wantText: "complete local authentication source"},
		{name: "parent cancellation", mode: "wait", cancel: true, timeout: 10 * time.Second, wantError: context.Canceled},
		{name: "login timeout", mode: "wait", timeout: 2 * time.Second, wantError: context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("CAAM_KEYCHAIN", "0")
			authPath := filepath.Join(root, ".claude.json")
			policyPath := filepath.Join(root, "settings.json")
			oldAuth := []byte("{\"sessionKey\":\"synthetic-old-session\"}")
			newAuth := []byte("{\"sessionKey\":\"synthetic-new-session\"}")
			policy := []byte(addClaudeWorkflowSettings)
			require.NoError(t, os.WriteFile(authPath, oldAuth, 0600))
			require.NoError(t, os.WriteFile(policyPath, policy, 0600))
			fs := authfile.AuthFileSet{
				Tool: "claude",
				Files: []authfile.AuthFileSpec{
					{Tool: "claude", Path: authPath, Required: true},
					{Tool: "claude", Path: policyPath},
				},
			}
			oldVault, oldTools, oldCommand := vault, tools, execCommand
			t.Cleanup(func() { vault, tools, execCommand = oldVault, oldTools, oldCommand })
			vault = authfile.NewVault(filepath.Join(root, "vault"))
			tools = map[string]func() authfile.AuthFileSet{"claude": func() authfile.AuthFileSet { return fs }}
			require.NoError(t, vault.BackupWithOptions(fs, "existing-account", authfile.BackupOptions{}))
			started := filepath.Join(root, "started")
			var child *exec.Cmd
			execCommand = func(ctx context.Context, name string, args ...string) *exec.Cmd {
				if name != "claude" || strings.Join(args, " ") != "auth login" {
					t.Errorf("native login = %q %q, want claude auth login", name, args)
				}
				child = exec.CommandContext(ctx, os.Args[0], "-test.run=^TestAddEnrollmentHelperProcess$")
				child.Env = append(os.Environ(),
					"GO_WANT_HELPER_PROCESS=1",
					"CAAM_ADD_TEST_AUTH_PATH="+authPath,
					"CAAM_ADD_TEST_AUTH="+string(newAuth),
					"CAAM_ADD_TEST_POLICY_PATH="+policyPath,
					"CAAM_ADD_TEST_POLICY="+string(policy),
					"CAAM_ADD_TEST_MODE="+tc.mode,
					"CAAM_ADD_TEST_STARTED="+started,
				)
				return child
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var cancelledAfterWrite chan bool
			if tc.cancel {
				cancelledAfterWrite = make(chan bool, 1)
				go func() {
					ticker := time.NewTicker(10 * time.Millisecond)
					defer ticker.Stop()
					deadline := time.NewTimer(5 * time.Second)
					defer deadline.Stop()
					for {
						if _, err := os.Stat(started); err == nil {
							cancel()
							cancelledAfterWrite <- true
							return
						}
						select {
						case <-ticker.C:
						case <-deadline.C:
							cancel()
							cancelledAfterWrite <- false
							return
						}
					}
				}()
			}
			cmd, out := addEnrollmentCommand(t, ctx, tc.noActivate, tc.timeout)
			err := runAdd(cmd, []string{"claude", "new-account"})
			if tc.wantError != nil {
				require.ErrorIs(t, err, tc.wantError)
			} else if tc.wantText != "" {
				require.ErrorContains(t, err, tc.wantText)
			} else {
				require.NoError(t, err)
			}
			if tc.cancel {
				require.True(t, <-cancelledAfterWrite, "cancellation must follow the child's credential write")
			}
			require.NotNil(t, child)
			require.NotNil(t, child.ProcessState, "runAdd must join its native child before returning")
			require.Contains(t, out.String(), "Press Ctrl+C to cancel enrollment")
			require.NotContains(t, out.String(), "Press Ctrl+C after completing")
			gotPolicy, readErr := os.ReadFile(policyPath)
			require.NoError(t, readErr)
			require.JSONEq(t, string(policy), string(gotPolicy), "logout and recovery must preserve workflow policy")
			gotAuth, readErr := os.ReadFile(authPath)
			require.NoError(t, readErr)
			wantAuth := oldAuth
			if tc.wantSaved && !tc.noActivate {
				wantAuth = newAuth
			}
			require.JSONEq(t, string(wantAuth), string(gotAuth))
			active, activeErr := vault.CurrentProfile(fs)
			require.NoError(t, activeErr)
			wantActive := "existing-account"
			if tc.wantSaved && !tc.noActivate {
				wantActive = "new-account"
			}
			require.Equal(t, wantActive, active, "recovery must retain the visible account, not select a hidden backup")
			savedPath := vault.BackupPath("claude", "new-account", ".claude.json")
			if tc.wantSaved {
				saved, err := os.ReadFile(savedPath)
				require.NoError(t, err)
				require.JSONEq(t, string(newAuth), string(saved))
			} else {
				_, statErr := os.Stat(vault.ProfilePath("claude", "new-account"))
				require.True(t, os.IsNotExist(statErr), "failed login must not publish the requested profile")
				require.ErrorContains(t, err, "preceding authentication is retained at")
			}
			profiles, listErr := vault.List("claude")
			require.NoError(t, listErr)
			foundPrior := false
			for _, profile := range profiles {
				if !strings.HasPrefix(profile, "_auto_backup_") {
					continue
				}
				data, readErr := os.ReadFile(vault.BackupPath("claude", profile, ".claude.json"))
				require.NoError(t, readErr)
				if addTestJSONEqual(data, oldAuth) {
					foundPrior = true
				}
			}
			require.True(t, foundPrior, "the previous grant must remain independently recoverable")
		})
	}
}

func TestAddClaudeOAuthEnrollmentPreservesSettings(t *testing.T) {
	for _, source := range []string{"file", "keychain"} {
		for _, tc := range []struct {
			name       string
			noActivate bool
			sharedEnv  bool
		}{
			{name: "activate with private environment"},
			{name: "no activation with private environment", noActivate: true},
			{name: "activate with shared environment", sharedEnv: true},
			{name: "no activation with shared environment", noActivate: true, sharedEnv: true},
		} {
			t.Run(source+"/"+tc.name, func(t *testing.T) {
				root := t.TempDir()
				t.Setenv("HOME", root)
				t.Setenv("USERPROFILE", root)
				t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, ".config"))
				t.Setenv("CAAM_HOME", filepath.Join(root, "caam"))
				t.Setenv("CLAUDE_CONFIG_DIR", "")
				t.Setenv("CAAM_KEYCHAIN", "0")
				useKeychain := source == "keychain"
				if useKeychain {
					testutil.FakeKeychain(t)
				}
				fs := authfile.ClaudeAuthFiles()
				authPath := filepath.Join(root, ".claude", ".credentials.json")
				policyPath := filepath.Join(root, ".claude", "settings.json")
				var previous, enrolling map[string]json.RawMessage
				require.NoError(t, json.Unmarshal([]byte(addClaudeWorkflowSettings), &previous))
				require.NoError(t, json.Unmarshal([]byte(addClaudeWorkflowSettings), &enrolling))
				previous["apiKeyHelper"] = json.RawMessage(`"synthetic-old-helper"`)
				previous["env"] = json.RawMessage(`{"EDITOR":"vim","ANTHROPIC_MODEL":"opus","ANTHROPIC_AUTH_TOKEN":"SYNTHETIC-OLD-ENV","PRIVATE_GATEWAY":"old-gateway"}`)
				if tc.sharedEnv {
					writeNativeTestCredential(t, filepath.Join(root, ".config", "caam", "config.json"),
						`{"claude_settings":{"shared_env_keys":["EDITOR","ANTHROPIC_MODEL"]}}`)
					enrolling["env"] = json.RawMessage(`{"EDITOR":"vim","ANTHROPIC_MODEL":"opus"}`)
				}
				oldSettings, err := json.Marshal(previous)
				require.NoError(t, err)
				newSettings, err := json.Marshal(enrolling)
				require.NoError(t, err)
				writeNativeTestCredential(t, policyPath, string(oldSettings))
				expiresAt := time.Now().Add(3 * time.Hour).UnixMilli()
				oldAuth := []byte(fmt.Sprintf(`{"claudeAiOauth":{"accessToken":"SYNTHETIC-OLD-ACCESS","refreshToken":"SYNTHETIC-OLD-REFRESH","expiresAt":%d}}`, expiresAt))
				newAuth := []byte(fmt.Sprintf(`{"claudeAiOauth":{"accessToken":"SYNTHETIC-NEW-ACCESS","refreshToken":"SYNTHETIC-NEW-REFRESH","expiresAt":%d}}`, expiresAt))
				if useKeychain {
					// Start with a keychain-only login. Enrollment must capture it
					// before logout and clear the authority before the child runs.
					require.NoError(t, keychain.WriteClaude(oldAuth))
					require.NoFileExists(t, authPath)
				} else {
					writeNativeTestCredential(t, authPath, string(oldAuth))
				}
				oldVault, oldTools, oldCommand := vault, tools, execCommand
				t.Cleanup(func() { vault, tools, execCommand = oldVault, oldTools, oldCommand })
				vault = authfile.NewVault(filepath.Join(root, "vault"))
				tools = map[string]func() authfile.AuthFileSet{"claude": func() authfile.AuthFileSet { return fs }}
				vault.ClaudeIdentityVerifier = func(_ context.Context, data []byte) (*identity.ClaudeIdentityBinding, error) {
					for name, credential := range map[string][]byte{"preceding": oldAuth, "enrolled": newAuth} {
						if bytes.Equal(data, credential) {
							binding := claudeCLIIdentityBinding(t, data, "org-"+name, name)
							binding.Identity.AccountID = name
							return binding, nil
						}
					}
					return nil, errors.New("unexpected synthetic enrollment credential")
				}
				var child *exec.Cmd
				execCommand = func(ctx context.Context, name string, args ...string) *exec.Cmd {
					require.Equal(t, "claude", name)
					require.Equal(t, []string{"auth", "login"}, args)
					child = exec.CommandContext(ctx, os.Args[0], "-test.run=^TestAddEnrollmentHelperProcess$")
					child.Env = append(os.Environ(),
						"GO_WANT_HELPER_PROCESS=1",
						"CAAM_ADD_TEST_AUTH_PATH="+authPath,
						"CAAM_ADD_TEST_AUTH="+string(newAuth),
						"CAAM_ADD_TEST_POLICY_PATH="+policyPath,
						"CAAM_ADD_TEST_POLICY="+string(newSettings),
						"CAAM_ADD_TEST_EXPECT_LOGGED_OUT=1",
						"CAAM_ADD_TEST_MODE=success",
						"CAAM_ADD_TEST_PROVIDER=claude",
						"CAAM_ADD_TEST_CLAUDE_KEYCHAIN=0",
					)
					if useKeychain {
						child.Env = append(child.Env, "CAAM_ADD_TEST_CLAUDE_KEYCHAIN=1")
					}
					return child
				}
				cmd, _ := addEnrollmentCommand(t, context.Background(), tc.noActivate, 5*time.Second)
				require.NoError(t, runAdd(cmd, []string{"claude", "new-account"}))
				require.NotNil(t, child.ProcessState, "enrollment must join the native writer")
				wantAuth, wantSettings := newAuth, newSettings
				if tc.noActivate {
					wantAuth, wantSettings = oldAuth, oldSettings
				}
				// A keychain-only login need not materialize its optional mirror.
				gotAuth, err := os.ReadFile(authPath)
				if !useKeychain || !os.IsNotExist(err) {
					require.NoError(t, err)
					require.JSONEq(t, string(wantAuth), string(gotAuth))
				}
				gotSettings, err := os.ReadFile(policyPath)
				require.NoError(t, err)
				require.JSONEq(t, string(wantSettings), string(gotSettings))
				if useKeychain {
					selected, err := keychain.ReadClaude()
					require.NoError(t, err)
					require.JSONEq(t, string(wantAuth), string(selected))
				}
				savedAuth, err := os.ReadFile(vault.BackupPath("claude", "new-account", ".credentials.json"))
				require.NoError(t, err)
				require.JSONEq(t, string(newAuth), string(savedAuth))
				savedSettings, err := os.ReadFile(vault.BackupPath("claude", "new-account", "settings.json"))
				require.NoError(t, err)
				require.JSONEq(t, string(newSettings), string(savedSettings), "the new account must not inherit the preceding helper or private environment")
				profiles, err := vault.List("claude")
				require.NoError(t, err)
				foundPrior := false
				for _, profile := range profiles {
					if !strings.HasPrefix(profile, "_auto_backup_") {
						continue
					}
					credential, err := os.ReadFile(vault.BackupPath("claude", profile, ".credentials.json"))
					require.NoError(t, err)
					if !addTestJSONEqual(credential, oldAuth) {
						continue
					}
					settings, err := os.ReadFile(vault.BackupPath("claude", profile, "settings.json"))
					require.NoError(t, err)
					require.Equal(t, oldSettings, settings, "recovery must retain the complete original settings snapshot")
					foundPrior = true
				}
				require.True(t, foundPrior, "the preceding account and its settings must remain recoverable")
			})
		}
	}
}

func TestAddEnrollmentFirstLoginPolicy(t *testing.T) {
	const newGeminiSettings = `{"security":{"auth":{"selectedType":"oauth-personal"}},"model":{"name":"changed"}}`
	for _, tc := range []struct {
		name       string
		tool       string
		policy     string
		noActivate bool
		mode       string
		refused    bool
	}{
		{name: "Claude policy with no activation", tool: "claude", policy: addClaudeWorkflowSettings, noActivate: true, mode: "success"},
		{name: "empty Gemini home with no activation", tool: "gemini", noActivate: true, mode: "success"},
		{name: "Gemini policy with no activation", tool: "gemini", policy: "{\"model\":{\"name\":\"gemini-test\"}}", noActivate: true, mode: "success"},
		{name: "Gemini policy failed first login", tool: "gemini", policy: "{\"model\":{\"name\":\"gemini-test\"}}", mode: "fail"},
		{name: "Gemini externally managed Vertex login", tool: "gemini", policy: `{"security":{"auth":{"selectedType":"vertex-ai"}}}`, noActivate: true, refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("CAAM_KEYCHAIN", "0")
			authName, authData := "oauth_creds.json", "{\"access_token\":\"synthetic-new-access\",\"refresh_token\":\"synthetic-new-refresh\"}"
			if tc.tool == "claude" {
				authName, authData = ".claude.json", "{\"sessionKey\":\"synthetic-new-session\"}"
			}
			authPath, policyPath := filepath.Join(root, authName), filepath.Join(root, "settings.json")
			fs := authfile.AuthFileSet{Tool: tc.tool, AllowOptionalOnly: true, Files: []authfile.AuthFileSpec{
				{Tool: tc.tool, Path: authPath, Required: true},
				{Tool: tc.tool, Path: policyPath},
			}}
			if tc.policy != "" {
				require.NoError(t, os.WriteFile(policyPath, []byte(tc.policy), 0600))
			}
			oldVault, oldTools, oldCommand := vault, tools, execCommand
			t.Cleanup(func() { vault, tools, execCommand = oldVault, oldTools, oldCommand })
			vault = authfile.NewVault(filepath.Join(root, "vault"))
			tools = map[string]func() authfile.AuthFileSet{tc.tool: func() authfile.AuthFileSet { return fs }}
			var child *exec.Cmd
			execCommand = func(ctx context.Context, name string, args ...string) *exec.Cmd {
				child = exec.CommandContext(ctx, os.Args[0], "-test.run=^TestAddEnrollmentHelperProcess$")
				child.Env = append(os.Environ(), "GO_WANT_HELPER_PROCESS=1",
					"CAAM_ADD_TEST_AUTH_PATH="+authPath, "CAAM_ADD_TEST_AUTH="+authData,
					"CAAM_ADD_TEST_MODE="+tc.mode)
				if tc.policy != "" {
					child.Env = append(child.Env, "CAAM_ADD_TEST_POLICY_PATH="+policyPath, "CAAM_ADD_TEST_POLICY="+tc.policy)
					if tc.tool == "gemini" {
						child.Env = append(child.Env, "CAAM_ADD_TEST_POLICY_AFTER="+newGeminiSettings)
					}
				}
				return child
			}
			cmd, out := addEnrollmentCommand(t, context.Background(), tc.noActivate, 5*time.Second)
			err := runAdd(cmd, []string{tc.tool, "new-account"})
			if tc.refused {
				require.ErrorContains(t, err, "Vertex AI")
				require.Nil(t, child.Process, "policy-only preflight refusal must not start native login")
				_, statErr := os.Stat(vault.BasePath())
				require.True(t, os.IsNotExist(statErr), "refusal must precede vault mutations")
			} else if tc.mode == "fail" {
				require.ErrorContains(t, err, "login process failed")
				require.NotNil(t, child.ProcessState)
				require.NoFileExists(t, authPath, "failed login must restore the logged-out selection")
			} else {
				require.NoError(t, err)
				require.NotNil(t, child.ProcessState)
				loggedOut, captureErr := authfile.CaptureLiveAuth(fs)
				require.NoError(t, captureErr)
				require.ErrorIs(t, loggedOut.Validate(), authfile.ErrNoCredentials, "--no-activate must restore the logged-out state")
				saved, readErr := os.ReadFile(vault.BackupPath(tc.tool, "new-account", authName))
				require.NoError(t, readErr)
				require.JSONEq(t, authData, string(saved))
				if tc.tool == "gemini" && tc.policy != "" {
					settings, err := os.ReadFile(vault.BackupPath("gemini", "new-account", "settings.json"))
					require.NoError(t, err)
					require.JSONEq(t, newGeminiSettings, string(settings))
				}
			}
			if tc.policy != "" {
				got, readErr := os.ReadFile(policyPath)
				require.NoError(t, readErr)
				require.JSONEq(t, tc.policy, string(got))
			}
			if tc.tool == "gemini" && !tc.refused {
				require.Contains(t, out.String(), "use /quit to finish Gemini normally")
			}
		})
	}
}

func TestAddLoggedOutEnrollmentRecovery(t *testing.T) {
	const nativePolicy = `{"skipDangerousModePermissionPrompt":true,"model":"sonnet","newSharedSetting":"keep-native-edit","env":{"EDITOR":"emacs"},"forceLoginMethod":"console","hooks":{"Stop":[]}}`
	const restoredPolicy = `{"skipDangerousModePermissionPrompt":true,"model":"sonnet","newSharedSetting":"keep-native-edit","env":{"EDITOR":"vim"},"forceLoginMethod":"claudeai","forceLoginOrgUUID":"synthetic-org","hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"./check-tools.sh"}]}]}}`
	for _, tool := range []string{"claude", "gemini"} {
		for _, tc := range []struct {
			name       string
			mode       string
			noActivate bool
			cancel     bool
			timeout    time.Duration
			wantError  error
			wantText   string
			wantSaved  bool
		}{
			{name: "save without activating", mode: "success", noActivate: true, timeout: 5 * time.Second, wantSaved: true},
			{name: "nonzero exit with credential", mode: "fail", timeout: 5 * time.Second, wantText: "login process failed"},
			{name: "zero exit with invalid credential", mode: "invalid", timeout: 5 * time.Second, wantText: "complete local authentication source"},
			{name: "parent cancellation after write", mode: "wait", cancel: true, timeout: 10 * time.Second, wantError: context.Canceled},
			{name: "timeout after write", mode: "wait", timeout: 2 * time.Second, wantError: context.DeadlineExceeded},
		} {
			t.Run(tool+"/"+tc.name, func(t *testing.T) {
				root := t.TempDir()
				t.Setenv("HOME", root)
				t.Setenv("USERPROFILE", root)
				t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, ".config"))
				t.Setenv("CAAM_HOME", filepath.Join(root, "caam"))
				t.Setenv("CLAUDE_CONFIG_DIR", "")
				t.Setenv("GEMINI_HOME", "")
				t.Setenv("CAAM_KEYCHAIN", "0")
				fs := authfile.GeminiAuthFiles()
				authPath := filepath.Join(root, ".gemini", "oauth_creds.json")
				authData := []byte(`{"access_token":"SYNTHETIC-FIRST-ACCESS","refresh_token":"SYNTHETIC-FIRST-REFRESH"}`)
				policyPath := filepath.Join(root, ".claude", "settings.json")
				var originalPolicy []byte
				if tool == "claude" {
					fs = authfile.ClaudeAuthFiles()
					authPath = filepath.Join(root, ".claude", ".credentials.json")
					authData = []byte(fmt.Sprintf(`{"claudeAiOauth":{"accessToken":"SYNTHETIC-FIRST-ACCESS","refreshToken":"SYNTHETIC-FIRST-REFRESH","expiresAt":%d}}`, time.Now().Add(time.Hour).UnixMilli()))
					var policy map[string]json.RawMessage
					require.NoError(t, json.Unmarshal([]byte(addClaudeWorkflowSettings), &policy))
					policy["env"] = json.RawMessage(`{"EDITOR":"vim"}`)
					policy["forceLoginMethod"] = json.RawMessage(`"claudeai"`)
					policy["forceLoginOrgUUID"] = json.RawMessage(`"synthetic-org"`)
					var err error
					originalPolicy, err = json.Marshal(policy)
					require.NoError(t, err)
					writeNativeTestCredential(t, policyPath, string(originalPolicy))
					writeNativeTestCredential(t, filepath.Join(root, ".config", "caam", "config.json"), `{"claude_settings":{"profile_keys":["hooks"]}}`)
				}
				require.NoError(t, os.MkdirAll(filepath.Dir(authPath), 0700))
				oldVault, oldTools, oldCommand := vault, tools, execCommand
				t.Cleanup(func() { vault, tools, execCommand = oldVault, oldTools, oldCommand })
				vault = authfile.NewVault(filepath.Join(root, "vault"))
				tools = map[string]func() authfile.AuthFileSet{tool: func() authfile.AuthFileSet { return fs }}
				vault.ClaudeIdentityVerifier = func(_ context.Context, data []byte) (*identity.ClaudeIdentityBinding, error) {
					if !bytes.Equal(data, authData) {
						return nil, errors.New("unexpected synthetic first-login credential")
					}
					return claudeCLIIdentityBinding(t, data, "new-org", "New organization"), nil
				}
				started := filepath.Join(root, "started")
				var child *exec.Cmd
				execCommand = func(ctx context.Context, name string, args ...string) *exec.Cmd {
					require.Equal(t, tool, name)
					child = exec.CommandContext(ctx, os.Args[0], "-test.run=^TestAddEnrollmentHelperProcess$")
					child.Env = append(os.Environ(),
						"GO_WANT_HELPER_PROCESS=1",
						"CAAM_ADD_TEST_AUTH_PATH="+authPath,
						"CAAM_ADD_TEST_AUTH="+string(authData),
						"CAAM_ADD_TEST_MODE="+tc.mode,
						"CAAM_ADD_TEST_PROVIDER="+tool,
						"CAAM_ADD_TEST_CLAUDE_KEYCHAIN=0",
						"CAAM_ADD_TEST_EXPECT_LOGGED_OUT=1",
						"CAAM_ADD_TEST_STARTED="+started,
					)
					if tool == "claude" {
						// Model a native edit and deletion of shared policy during
						// login. Recovery restores private preferences without
						// resurrecting the shared preferences the native writer removed.
						child.Env = append(child.Env,
							"CAAM_ADD_TEST_POLICY_PATH="+policyPath,
							"CAAM_ADD_TEST_POLICY="+string(originalPolicy),
							"CAAM_ADD_TEST_POLICY_AFTER="+nativePolicy,
						)
					}
					return child
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				var cancelledAfterWrite chan bool
				if tc.cancel {
					cancelledAfterWrite = make(chan bool, 1)
					go func() {
						ticker := time.NewTicker(10 * time.Millisecond)
						defer ticker.Stop()
						deadline := time.NewTimer(5 * time.Second)
						defer deadline.Stop()
						for {
							if _, err := os.Stat(started); err == nil {
								cancel()
								cancelledAfterWrite <- true
								return
							}
							select {
							case <-ticker.C:
							case <-deadline.C:
								cancel()
								cancelledAfterWrite <- false
								return
							}
						}
					}()
				}
				cmd, _ := addEnrollmentCommand(t, ctx, tc.noActivate, tc.timeout)
				err := runAdd(cmd, []string{tool, "new-account"})
				if tc.wantError != nil {
					require.ErrorIs(t, err, tc.wantError)
				} else if tc.wantText != "" {
					require.ErrorContains(t, err, tc.wantText)
				} else {
					require.NoError(t, err)
				}
				if tc.cancel {
					require.True(t, <-cancelledAfterWrite, "cancellation must follow the child's writes")
				}
				require.NotNil(t, child.ProcessState, "recovery must join the native writer")
				require.FileExists(t, started, "every outcome must follow the child's writes, including timeout")
				loggedOut, err := authfile.CaptureLiveAuth(fs)
				require.NoError(t, err)
				require.ErrorIs(t, loggedOut.Validate(), authfile.ErrNoCredentials, "first-login recovery must restore the logged-out selection")
				require.NoFileExists(t, authPath, "new or incomplete credentials must not remain selected")
				if tool == "claude" {
					policy, err := os.ReadFile(policyPath)
					require.NoError(t, err)
					require.JSONEq(t, restoredPolicy, string(policy), "restore private preferences while keeping current shared edits and deletions")
				}
				if tc.wantSaved {
					saved, err := os.ReadFile(vault.BackupPath(tool, "new-account", filepath.Base(authPath)))
					require.NoError(t, err)
					require.JSONEq(t, string(authData), string(saved))
					if tool == "claude" {
						policy, err := os.ReadFile(vault.BackupPath(tool, "new-account", "settings.json"))
						require.NoError(t, err)
						require.JSONEq(t, nativePolicy, string(policy), "the enrolled profile keeps its own private settings")
					}
				} else {
					_, err := os.Stat(vault.ProfilePath(tool, "new-account"))
					require.True(t, os.IsNotExist(err), "failed enrollment must not publish the requested profile")
				}
			})
		}
	}
}

func TestAddAgyEnrollmentRecovery(t *testing.T) {
	for _, source := range []string{"file", "keychain"} {
		for _, tc := range []struct {
			name       string
			mode       string
			noActivate bool
			cancel     bool
			timeout    time.Duration
			wantError  error
			wantText   string
			wantSaved  bool
		}{
			{name: "complete success", mode: "success", timeout: 5 * time.Second, wantSaved: true},
			{name: "save without activating", mode: "success", noActivate: true, timeout: 5 * time.Second, wantSaved: true},
			{name: "nonzero exit with credential", mode: "fail", timeout: 5 * time.Second, wantText: "login process failed"},
			{name: "zero exit without credential", mode: "empty", timeout: 5 * time.Second, wantText: "complete local authentication source"},
			{name: "parent cancellation", mode: "wait", cancel: true, timeout: 10 * time.Second, wantError: context.Canceled},
			{name: "login timeout", mode: "wait", timeout: 2 * time.Second, wantError: context.DeadlineExceeded},
		} {
			t.Run(source+"/"+tc.name, func(t *testing.T) {
				root := t.TempDir()
				geminiHome := filepath.Join(root, ".gemini")
				useKeychain := source == "keychain"
				if useKeychain {
					testutil.FakeKeychain(t)
					t.Setenv("HOME", root)
					t.Setenv("GEMINI_HOME", "")
				} else {
					t.Setenv("CAAM_KEYCHAIN", "0")
					t.Setenv("GEMINI_HOME", geminiHome)
				}
				fs := authfile.AntigravityAuthFiles()
				authPath := filepath.Join(geminiHome, "antigravity-cli", "antigravity-oauth-token")
				policyPath := filepath.Join(geminiHome, "antigravity-cli", "settings.json")
				require.NoError(t, os.MkdirAll(filepath.Dir(authPath), 0700))
				oldAuth := []byte(`{"auth_method":"oauth","token":"SYNTHETIC-AGY-PRIOR"}`)
				newAuth := []byte(`{"auth_method":"oauth","token":"SYNTHETIC-AGY-ENROLLED"}`)
				policy := []byte(`{"permissions":{"allow":["Read"]},"enableTelemetry":false,"model":"synthetic-model"}`)
				require.NoError(t, os.WriteFile(policyPath, policy, 0600))
				if useKeychain {
					require.NoError(t, keychain.WriteAgy(oldAuth))
				} else {
					require.NoError(t, os.WriteFile(authPath, oldAuth, 0600))
				}
				companions := map[string][]byte{
					"google_accounts.json": []byte(`{"active":"prior@example.com","old":[]}`),
					"oauth_creds.json":     []byte(`{"access_token":"synthetic-prior-access","refresh_token":"synthetic-prior-refresh"}`),
				}
				for name, data := range companions {
					require.NoError(t, os.WriteFile(filepath.Join(geminiHome, name), data, 0600))
				}

				oldVault, oldTools, oldCommand := vault, tools, execCommand
				t.Cleanup(func() { vault, tools, execCommand = oldVault, oldTools, oldCommand })
				vault = authfile.NewVault(filepath.Join(root, "vault"))
				tools = map[string]func() authfile.AuthFileSet{"agy": func() authfile.AuthFileSet { return fs }}
				require.NoError(t, vault.BackupWithOptions(fs, "existing-account", authfile.BackupOptions{}))
				started := filepath.Join(root, "started")
				var child *exec.Cmd
				execCommand = func(ctx context.Context, name string, args ...string) *exec.Cmd {
					if name != "agy" || len(args) != 0 {
						t.Errorf("native login = %q %q, want plain agy", name, args)
					}
					child = exec.CommandContext(ctx, os.Args[0], "-test.run=^TestAddEnrollmentHelperProcess$")
					child.Env = append(os.Environ(),
						"GO_WANT_HELPER_PROCESS=1",
						"CAAM_ADD_TEST_PROVIDER=agy",
						"CAAM_ADD_TEST_GEMINI_HOME="+os.Getenv("GEMINI_HOME"),
						"CAAM_ADD_TEST_AGY_KEYCHAIN=0",
						"CAAM_ADD_TEST_AUTH_PATH="+authPath,
						"CAAM_ADD_TEST_AUTH="+string(newAuth),
						"CAAM_ADD_TEST_POLICY_PATH="+policyPath,
						"CAAM_ADD_TEST_POLICY="+string(policy),
						"CAAM_ADD_TEST_MODE="+tc.mode,
						"CAAM_ADD_TEST_STARTED="+started,
					)
					if useKeychain {
						child.Env = append(child.Env, "CAAM_ADD_TEST_AGY_KEYCHAIN=1")
					}
					return child
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				var cancelledAfterWrite chan bool
				if tc.cancel {
					cancelledAfterWrite = make(chan bool, 1)
					go func() {
						ticker := time.NewTicker(10 * time.Millisecond)
						defer ticker.Stop()
						deadline := time.NewTimer(5 * time.Second)
						defer deadline.Stop()
						for {
							if _, err := os.Stat(started); err == nil {
								cancel()
								cancelledAfterWrite <- true
								return
							}
							select {
							case <-ticker.C:
							case <-deadline.C:
								cancel()
								cancelledAfterWrite <- false
								return
							}
						}
					}()
				}
				cmd, out := addEnrollmentCommand(t, ctx, tc.noActivate, tc.timeout)
				err := runAdd(cmd, []string{"agy", "new-account"})
				if tc.wantError != nil {
					require.ErrorIs(t, err, tc.wantError)
				} else if tc.wantText != "" {
					require.ErrorContains(t, err, tc.wantText)
				} else {
					require.NoError(t, err)
				}
				if tc.cancel {
					require.True(t, <-cancelledAfterWrite, "cancellation must follow the child's credential write")
				}
				require.NotNil(t, child)
				require.NotNil(t, child.ProcessState, "runAdd must join the native writer before returning")
				require.Contains(t, out.String(), "exit Antigravity normally")
				gotPolicy, readErr := os.ReadFile(policyPath)
				require.NoError(t, readErr)
				require.Equal(t, policy, gotPolicy, "enrollment and recovery must preserve Antigravity machine policy")
				activated := tc.wantSaved && !tc.noActivate
				wantAuth, wantActive := oldAuth, "existing-account"
				if activated {
					wantAuth, wantActive = newAuth, "new-account"
				}
				var gotAuth []byte
				if useKeychain {
					gotAuth, readErr = keychain.ReadAgy()
				} else {
					gotAuth, readErr = os.ReadFile(authPath)
				}
				require.NoError(t, readErr)
				require.Equal(t, wantAuth, gotAuth, "the selected native credential must match the intended outcome")
				for name, before := range companions {
					got, companionErr := os.ReadFile(filepath.Join(geminiHome, name))
					if activated {
						require.True(t, os.IsNotExist(companionErr), "a token-only new login must not retain the preceding account's optional state")
					} else {
						require.NoError(t, companionErr)
						require.Equal(t, before, got, "recovery must restore optional native account state")
					}
				}
				active, activeErr := vault.CurrentProfile(fs)
				require.NoError(t, activeErr)
				require.Equal(t, wantActive, active)
				if tc.wantSaved {
					saved, savedErr := os.ReadFile(vault.BackupPath("agy", "new-account", "antigravity-oauth-token"))
					require.NoError(t, savedErr)
					require.Equal(t, newAuth, saved)
				} else {
					_, statErr := os.Stat(vault.ProfilePath("agy", "new-account"))
					require.True(t, os.IsNotExist(statErr), "failed, cancelled, or timed-out login must not publish the new profile")
					require.ErrorContains(t, err, "preceding authentication is retained at")
				}
			})
		}
	}
}

func TestAddRecoveryRefusesAnInterveningCredential(t *testing.T) {
	root := t.TempDir()
	t.Setenv("CAAM_KEYCHAIN", "0")
	authPath := filepath.Join(root, "auth.json")
	prior := []byte("{\"auth_mode\":\"apikey\",\"OPENAI_API_KEY\":\"synthetic-prior\"}")
	observedAuth := []byte("{\"auth_mode\":\"apikey\",\"OPENAI_API_KEY\":\"synthetic-observed\"}")
	independent := []byte("{\"auth_mode\":\"apikey\",\"OPENAI_API_KEY\":\"synthetic-independent\"}")
	fs := authfile.AuthFileSet{Tool: "codex", Files: []authfile.AuthFileSpec{{Tool: "codex", Path: authPath, Required: true}}}
	oldVault := vault
	t.Cleanup(func() { vault = oldVault })
	vault = authfile.NewVault(filepath.Join(root, "vault"))
	require.NoError(t, os.WriteFile(authPath, prior, 0600))
	require.NoError(t, vault.BackupWithOptions(fs, "prior", authfile.BackupOptions{}))
	require.NoError(t, os.WriteFile(authPath, observedAuth, 0600))
	observed, err := authfile.CaptureLiveAuth(fs)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(authPath, independent, 0600))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cmd, _ := addEnrollmentCommand(t, ctx, false, time.Second)
	err = restoreAddLogin(ctx, cmd, fs, "prior", nil, observed)
	require.ErrorContains(t, err, "native authentication changed")
	got, readErr := os.ReadFile(authPath)
	require.NoError(t, readErr)
	require.Equal(t, independent, got, "recovery cannot overwrite another native login")
	profiles, err := vault.List("codex")
	require.NoError(t, err)
	require.Equal(t, []string{"prior"}, profiles)
}

func TestRunToolLoginAgyUsesSelectedStorage(t *testing.T) {
	for _, tc := range []struct {
		name         string
		disable      bool
		explicitHome bool
		force        string
		want         string
	}{
		{name: "disabled bridge", disable: true, want: "present:1"},
		{name: "explicit home", explicitHome: true, want: "present:1"},
		{name: "forced file", force: "1", want: "present:1"},
		{name: "normalized forced file", force: " YES ", want: "present:1"},
		{name: "default keychain", want: ":"},
	} {
		for _, hasLogin := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/existing=%v", tc.name, hasLogin), func(t *testing.T) {
				root := t.TempDir()
				t.Setenv("HOME", root)
				t.Setenv("GEMINI_HOME", "")
				t.Setenv("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", tc.force)
				if tc.force == "" {
					require.NoError(t, os.Unsetenv("AGY_CLI_FORCE_FILE_TOKEN_STORAGE"))
				}
				items := testutil.FakeKeychain(t)
				if tc.disable {
					t.Setenv("CAAM_KEYCHAIN", "0")
				}
				if tc.explicitHome {
					t.Setenv("GEMINI_HOME", filepath.Join(root, ".gemini"))
				}
				// Login preparation must work without an existing credential,
				// and must not read or mirror a locked desktop login either.
				t.Setenv("CAAM_FAKE_KEYCHAIN_LOCKED", "1")
				const native = `{"token":"synthetic-existing-file-login"}`
				const desktop = `{"token":"synthetic-existing-desktop-login"}`
				path := authfile.AntigravityAuthFiles().Files[0].Path
				if hasLogin {
					require.NoError(t, os.MkdirAll(filepath.Dir(path), 0700))
					require.NoError(t, os.WriteFile(path, []byte(native), 0600))
					testutil.FakeKeychainStore(t, items, keychain.AgyService, keychain.AgyAccount, desktop)
				}
				reportPath := filepath.Join(root, "login-storage.txt")
				oldExec := execCommand
				t.Cleanup(func() { execCommand = oldExec })
				execCommand = func(ctx context.Context, name string, args ...string) *exec.Cmd {
					require.Equal(t, "agy", name)
					require.Empty(t, args)
					return exec.CommandContext(ctx, "sh", "-c", `printf '%s:%s' "${AGY_CLI_FORCE_FILE_TOKEN_STORAGE+present}" "${AGY_CLI_FORCE_FILE_TOKEN_STORAGE-}" > "$1"`, "agy-login-test", reportPath)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				require.NoError(t, runToolLogin(ctx, "agy", false))
				got, err := os.ReadFile(reportPath)
				require.NoError(t, err)
				require.Equal(t, tc.want, string(got), "native login chose a different credential store")
				value, present := os.LookupEnv("AGY_CLI_FORCE_FILE_TOKEN_STORAGE")
				require.Equal(t, tc.force, value, "login changed the parent storage selector")
				require.Equal(t, tc.force != "", present, "login changed whether the parent selector was present")
				stored, found := testutil.FakeKeychainRead(t, items, keychain.AgyService)
				if hasLogin {
					got, err := os.ReadFile(path)
					require.NoError(t, err)
					require.Equal(t, native, string(got), "login preparation changed the native token")
					require.True(t, found)
					require.Equal(t, desktop, stored, "login preparation changed the desktop token")
				} else {
					require.NoFileExists(t, path, "login preparation created a token before authentication")
					require.False(t, found)
				}
			})
		}
	}
}

func TestAddGeminiRestoresOriginalAuthenticationMethod(t *testing.T) {
	const oauth = `{"access_token":"synthetic-original-access","refresh_token":"synthetic-original-refresh"}`
	const apiKey = "GEMINI_API_KEY=synthetic-enrolled-key\n"
	const keySettings = `{"security":{"auth":{"selectedType":"gemini-api-key"}}}`
	for _, mode := range []string{"success", "fail"} {
		t.Run(mode, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("GEMINI_HOME", home)
			t.Setenv("CAAM_KEYCHAIN", "0")
			oauthPath := filepath.Join(home, "oauth_creds.json")
			keyPath := filepath.Join(home, ".env")
			settingsPath := filepath.Join(home, "settings.json")
			require.NoError(t, os.WriteFile(oauthPath, []byte(oauth), 0600))
			oldVault, oldExec := vault, execCommand
			t.Cleanup(func() { vault, execCommand = oldVault, oldExec })
			vault = authfile.NewVault(t.TempDir())
			fs := authfile.GeminiAuthFiles()
			require.NoError(t, vault.BackupWithOptions(fs, "oauth-account", authfile.BackupOptions{}))
			execCommand = func(ctx context.Context, name string, args ...string) *exec.Cmd {
				child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestAddEnrollmentHelperProcess$")
				child.Env = append(os.Environ(), "GO_WANT_HELPER_PROCESS=1",
					"CAAM_ADD_TEST_MODE="+mode, "CAAM_ADD_TEST_AUTH_PATH="+keyPath,
					"CAAM_ADD_TEST_AUTH="+apiKey, "CAAM_ADD_TEST_EXPECT_LOGGED_OUT=1",
					"CAAM_ADD_TEST_POLICY_PATH="+settingsPath, "CAAM_ADD_TEST_POLICY=",
					"CAAM_ADD_TEST_POLICY_AFTER="+keySettings)
				return child
			}
			cmd, _ := addEnrollmentCommand(t, context.Background(), mode == "success", 5*time.Second)
			err := runAdd(cmd, []string{"gemini", "key-account"})
			if mode == "success" {
				require.NoError(t, err)
				saved, err := os.ReadFile(vault.BackupPath("gemini", "key-account", ".env"))
				require.NoError(t, err)
				require.Equal(t, apiKey, string(saved))
			} else {
				require.ErrorContains(t, err, "login process failed")
				require.NoDirExists(t, vault.ProfilePath("gemini", "key-account"))
			}
			require.NoFileExists(t, keyPath)
			require.NoFileExists(t, settingsPath, "a stale selector would pick the new API key over the restored OAuth account")
			got, err := os.ReadFile(oauthPath)
			require.NoError(t, err)
			require.Equal(t, oauth, string(got))
			active, err := vault.CurrentProfile(fs)
			require.NoError(t, err)
			require.Equal(t, "oauth-account", active)
		})
	}
}
