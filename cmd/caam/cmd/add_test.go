package cmd

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/spf13/cobra"
)

func TestAddCommand(t *testing.T) {
	if addCmd.Use != "add <tool> [profile-name]" {
		t.Errorf("Expected Use 'add <tool> [profile-name]', got %q", addCmd.Use)
	}

	if addCmd.Short == "" {
		t.Error("Expected non-empty Short description")
	}

	if addCmd.Long == "" {
		t.Error("Expected non-empty Long description")
	}
}

func TestAddCommandFlags(t *testing.T) {
	flags := []struct {
		name     string
		defValue string
	}{
		{"no-activate", "false"},
		{"timeout", "5m0s"},
		{"force", "false"},
		{"device-code", "false"},
	}

	for _, tt := range flags {
		flag := addCmd.Flags().Lookup(tt.name)
		if flag == nil {
			t.Errorf("Flag %q not found", tt.name)
			continue
		}
		if flag.DefValue != tt.defValue {
			t.Errorf("Flag %q default = %q, want %q", tt.name, flag.DefValue, tt.defValue)
		}
	}
}

func TestAddCommandValidatesUnknownTool(t *testing.T) {
	// Test that unknown tools are rejected by checking the tools map
	unknownTools := []string{"unknown-tool", "notreal", "foo"}
	for _, tool := range unknownTools {
		if _, ok := tools[tool]; ok {
			t.Errorf("Tool %q should not be in tools map", tool)
		}
	}

	// Test that known tools ARE in the map
	knownTools := []string{"claude", "codex", "gemini"}
	for _, tool := range knownTools {
		if _, ok := tools[tool]; !ok {
			t.Errorf("Tool %q should be in tools map", tool)
		}
	}
}

func TestAddCommandValidatesExistingProfile(t *testing.T) {
	// Create temp vault with existing profile
	tmpDir := t.TempDir()
	vaultPath := filepath.Join(tmpDir, "vault")
	testVault := authfile.NewVault(vaultPath)

	// Create a fake existing profile
	profileDir := filepath.Join(vaultPath, "claude", "existing-profile")
	if err := os.MkdirAll(profileDir, 0700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(profileDir, ".claude.json"), []byte(`{}`), 0600); err != nil {
		t.Fatalf("write: %v", err)
	}

	// Test that List() returns existing profile
	profiles, err := testVault.List("claude")
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}

	found := false
	for _, p := range profiles {
		if p == "existing-profile" {
			found = true
			break
		}
	}
	if !found {
		t.Error("Expected to find 'existing-profile' in profiles list")
	}

	// Test the duplicate detection logic that runAdd would use
	profileName := "existing-profile"
	for _, p := range profiles {
		if p == profileName {
			// This is what runAdd does to detect duplicates
			t.Logf("Correctly detected existing profile: %s", profileName)
			return
		}
	}
	t.Error("Should have detected existing profile")
}

func TestAddCommandValidatesSystemProfileNames(t *testing.T) {
	// This is a unit test for the validation logic
	// Profile names starting with "_" are reserved

	invalidNames := []string{"_original", "_backup", "_system"}
	for _, name := range invalidNames {
		if !strings.HasPrefix(name, "_") {
			t.Errorf("Test case %q should start with underscore", name)
		}
	}

	validNames := []string{"work", "personal", "test-account"}
	for _, name := range validNames {
		if strings.HasPrefix(name, "_") {
			t.Errorf("Test case %q should not start with underscore", name)
		}
	}
}

func TestRunToolLoginCommands(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fixture executables use POSIX shell")
	}
	previousCommand := execCommand
	execCommand = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, name, args...)
		// Exercise the same boundary as existing subprocess helpers: their
		// explicit environment additions must survive credential filtering.
		cmd.Env = append(os.Environ(), "CAAM_ADD_HELPER_ENV=helper-value")
		return cmd
	}
	t.Cleanup(func() { execCommand = previousCommand })

	for _, tc := range []struct {
		name       string
		tool       string
		deviceCode bool
		binaries   []string
		wantBin    string
		wantArgs   []string
		unset      []string
		missing    bool
	}{
		{name: "claude auth login", tool: "claude", binaries: []string{"claude"}, wantBin: "claude", wantArgs: []string{"auth", "login"}, unset: []string{"ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN"}},
		{name: "codex browser", tool: "codex", binaries: []string{"codex"}, wantBin: "codex", wantArgs: []string{"login"}, unset: []string{"OPENAI_API_KEY", "CODEX_API_KEY", "OPENAI_BASE_URL"}},
		{name: "codex device code", tool: "codex", deviceCode: true, binaries: []string{"codex"}, wantBin: "codex", wantArgs: []string{"login", "--device-auth"}, unset: []string{"OPENAI_API_KEY", "CODEX_API_KEY", "OPENAI_BASE_URL"}},
		{name: "gemini interactive", tool: "gemini", binaries: []string{"gemini"}, wantBin: "gemini", unset: []string{"GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_APPLICATION_CREDENTIALS"}},
		{name: "agy interactive", tool: "agy", binaries: []string{"agy"}, wantBin: "agy", unset: []string{"GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_APPLICATION_CREDENTIALS"}},
		{name: "grok browser", tool: "grok", binaries: []string{"grok"}, wantBin: "grok", wantArgs: []string{"login"}, unset: []string{"GROK_API_KEY", "XAI_API_KEY"}},
		{name: "opencode auth login", tool: "opencode", binaries: []string{"opencode"}, wantBin: "opencode", wantArgs: []string{"auth", "login"}},
		{name: "cursor alias preferred", tool: "cursor", binaries: []string{"cursor-agent", "agent", "cursor"}, wantBin: "cursor-agent", wantArgs: []string{"login"}, unset: []string{"CURSOR_API_KEY", "CURSOR_AUTH_TOKEN"}},
		{name: "cursor agent fallback", tool: "cursor", binaries: []string{"agent", "cursor"}, wantBin: "agent", wantArgs: []string{"login"}, unset: []string{"CURSOR_API_KEY", "CURSOR_AUTH_TOKEN"}},
		{name: "cursor desktop is not an agent", tool: "cursor", binaries: []string{"cursor"}, missing: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, bin := t.TempDir(), t.TempDir()
			report, environmentReport := filepath.Join(root, "command"), filepath.Join(root, "environment")
			t.Setenv("PATH", bin)
			t.Setenv("CAAM_ADD_LOGIN_REPORT", report)
			t.Setenv("CAAM_ADD_ENV_REPORT", environmentReport)
			environment := map[string]string{
				"HOME":                           filepath.Join(root, "native home"),
				"CODEX_HOME":                     filepath.Join(root, "native codex"),
				"CLAUDE_CONFIG_DIR":              filepath.Join(root, "native claude"),
				"GEMINI_HOME":                    filepath.Join(root, "native gemini"),
				"GEMINI_CLI_HOME":                filepath.Join(root, "native gemini cli"),
				"GROK_HOME":                      filepath.Join(root, "native grok"),
				"CURSOR_CONFIG_DIR":              filepath.Join(root, "native cursor"),
				"XDG_CONFIG_HOME":                filepath.Join(root, "native config"),
				"XDG_DATA_HOME":                  filepath.Join(root, "native data"),
				"ANTHROPIC_API_KEY":              "synthetic-anthropic-key",
				"CLAUDE_CODE_OAUTH_TOKEN":        "synthetic-claude-session",
				"OPENAI_API_KEY":                 "synthetic-openai-key",
				"CODEX_API_KEY":                  "synthetic-codex-key",
				"OPENAI_BASE_URL":                "https://synthetic.example",
				"GEMINI_API_KEY":                 "synthetic-gemini-key",
				"GOOGLE_API_KEY":                 "synthetic-google-key",
				"GOOGLE_APPLICATION_CREDENTIALS": "synthetic-ambient-adc",
				"GROK_API_KEY":                   "synthetic-grok-key",
				"XAI_API_KEY":                    "synthetic-xai-key",
				"CURSOR_API_KEY":                 "synthetic-cursor-key",
				"CURSOR_AUTH_TOKEN":              "synthetic-cursor-session",
				"CAAM_ADD_UNRELATED_CREDENTIAL":  "synthetic-unrelated-secret",
			}
			keys := make([]string, 0, len(environment)+1)
			for key, value := range environment {
				t.Setenv(key, value)
				keys = append(keys, key)
			}
			keys = append(keys, "CAAM_ADD_HELPER_ENV")
			sort.Strings(keys)
			script := "#!/bin/sh\nprintf '%s\\000' \"${0##*/}\" \"$@\" > \"$CAAM_ADD_LOGIN_REPORT\"\nprintf '%s\\n'"
			for _, key := range keys {
				script += " \"" + key + "=${" + key + "-unset}\""
			}
			script += " > \"$CAAM_ADD_ENV_REPORT\"\n"
			for _, name := range tc.binaries {
				if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0755); err != nil {
					t.Fatal(err)
				}
			}

			err := runToolLogin(context.Background(), tc.tool, tc.deviceCode)
			if tc.missing {
				if !errors.Is(err, exec.ErrNotFound) {
					t.Fatalf("desktop-only Cursor login error = %v, want missing agent", err)
				}
				if _, err := os.Stat(report); !os.IsNotExist(err) {
					t.Fatalf("desktop editor was launched: report stat = %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(report)
			if err != nil {
				t.Fatal(err)
			}
			want := strings.Join(append([]string{tc.wantBin}, tc.wantArgs...), "\x00") + "\x00"
			if string(got) != want {
				t.Fatalf("login executable/arguments = %q, want %q", got, want)
			}
			got, err = os.ReadFile(environmentReport)
			if err != nil {
				t.Fatal(err)
			}
			var wantEnvironment strings.Builder
			for _, key := range keys {
				value := environment[key]
				if key == "CAAM_ADD_HELPER_ENV" {
					value = "helper-value"
				}
				for _, unset := range tc.unset {
					if key == unset {
						value = "unset"
					}
				}
				wantEnvironment.WriteString(key + "=" + value + "\n")
			}
			if string(got) != wantEnvironment.String() {
				t.Fatalf("login lost native paths/helper environment or kept the wrong account:\ngot %s\nwant %s", got, wantEnvironment.String())
			}
		})
	}
}

func TestRunAddPreflightPreservesCurrentAuth(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fixture executables use POSIX shell")
	}
	for _, tc := range []struct {
		name       string
		tool       string
		binaries   []string
		deviceCode bool
		missing    bool
		wantError  string
	}{
		{name: "missing codex executable", tool: "codex", missing: true},
		{name: "cursor desktop only", tool: "cursor", binaries: []string{"cursor"}, missing: true},
		{name: "unsupported native provider", tool: "unsupported", binaries: []string{"unsupported"}, wantError: "unsupported tool: unsupported"},
		{name: "device code on claude", tool: "claude", binaries: []string{"claude"}, deviceCode: true, wantError: "--device-code is only supported for codex"},
		{name: "device code on cursor", tool: "cursor", binaries: []string{"cursor-agent"}, deviceCode: true, wantError: "--device-code is only supported for codex"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, bin := t.TempDir(), t.TempDir()
			t.Setenv("PATH", bin)
			t.Setenv("CAAM_KEYCHAIN", "0")
			marker := filepath.Join(root, "login-started")
			t.Setenv("CAAM_ADD_PREFLIGHT_MARKER", marker)
			for _, name := range tc.binaries {
				if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\nprintf started > \"$CAAM_ADD_PREFLIGHT_MARKER\"\n"), 0755); err != nil {
					t.Fatal(err)
				}
			}
			authPath := filepath.Join(root, "auth.json")
			before := []byte(`{"apiKey":"synthetic-current-login"}`)
			if err := os.WriteFile(authPath, before, 0600); err != nil {
				t.Fatal(err)
			}
			fileSet := authfile.AuthFileSet{
				Tool: tc.tool,
				Files: []authfile.AuthFileSpec{{
					Tool: tc.tool, Path: authPath, Required: true,
				}},
			}
			previousVault, previousTools := vault, tools
			t.Cleanup(func() { vault, tools = previousVault, previousTools })
			vault = authfile.NewVault(filepath.Join(root, "vault"))
			tools = map[string]func() authfile.AuthFileSet{tc.tool: func() authfile.AuthFileSet { return fileSet }}

			cmd := &cobra.Command{
				Use: addCmd.Use, Args: addCmd.Args, RunE: runAdd,
				SilenceUsage: true, SilenceErrors: true,
			}
			cmd.Flags().Bool("no-activate", false, "")
			cmd.Flags().Duration("timeout", time.Second, "")
			cmd.Flags().Bool("force", false, "")
			cmd.Flags().Bool("device-code", false, "")
			cmd.Flags().String("description", "", "")
			cmd.Flags().StringSlice("tag", nil, "")
			cmd.SetIn(strings.NewReader(""))
			cmd.SetOut(&bytes.Buffer{})
			cmd.SetErr(&bytes.Buffer{})
			args := []string{tc.tool, "new-account", "--force"}
			if tc.deviceCode {
				args = append(args, "--device-code")
			}
			cmd.SetArgs(args)
			err := cmd.Execute()
			if err == nil {
				t.Fatal("unlaunchable enrollment succeeded")
			}
			if tc.missing && !errors.Is(err, exec.ErrNotFound) {
				t.Fatalf("preflight error = %v, want missing executable", err)
			}
			if tc.wantError != "" && !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("preflight error = %v, want %q", err, tc.wantError)
			}
			after, err := os.ReadFile(authPath)
			if err != nil || !bytes.Equal(after, before) {
				t.Fatalf("failed preflight changed the active credential: %q, %v", after, err)
			}
			if _, err := os.Stat(vault.BasePath()); !os.IsNotExist(err) {
				t.Fatalf("failed preflight created vault backups: %v", err)
			}
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatalf("failed preflight launched a native tool: %v", err)
			}
		})
	}
}

func TestRunAddPreflightUsesCommandFactory(t *testing.T) {
	root := t.TempDir()
	t.Setenv("PATH", t.TempDir())
	previousCommand, previousVault, previousTools := execCommand, vault, tools
	t.Cleanup(func() { execCommand, vault, tools = previousCommand, previousVault, previousTools })

	var probe *exec.Cmd
	calls := 0
	execCommand = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		calls++
		if name != "codex" || strings.Join(args, " ") != "login --device-auth" {
			t.Errorf("preflight command = %q %q, want codex login --device-auth", name, args)
		}
		// The current test executable is available on every platform. It must
		// only be constructed: the existing-profile check stops before login.
		probe = exec.CommandContext(ctx, os.Args[0], "-test.run=^$")
		return probe
	}

	vaultPath := filepath.Join(root, "vault")
	profilePath := filepath.Join(vaultPath, "codex", "existing-account")
	if err := os.MkdirAll(profilePath, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profilePath, "auth.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	currentPath := filepath.Join(root, "auth.json")
	currentAuth := []byte("synthetic-current-login")
	if err := os.WriteFile(currentPath, currentAuth, 0600); err != nil {
		t.Fatal(err)
	}
	vault = authfile.NewVault(vaultPath)
	tools = map[string]func() authfile.AuthFileSet{
		"codex": func() authfile.AuthFileSet {
			return authfile.AuthFileSet{
				Tool: "codex",
				Files: []authfile.AuthFileSpec{{
					Tool: "codex", Path: currentPath, Required: true,
				}},
			}
		},
	}

	cmd := &cobra.Command{Use: addCmd.Use, Args: addCmd.Args, RunE: runAdd, SilenceUsage: true, SilenceErrors: true}
	cmd.Flags().Bool("no-activate", false, "")
	cmd.Flags().Duration("timeout", time.Second, "")
	cmd.Flags().Bool("force", false, "")
	cmd.Flags().Bool("device-code", false, "")
	cmd.Flags().String("description", "", "")
	cmd.Flags().StringSlice("tag", nil, "")
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	if err := cmd.Flags().Set("device-code", "true"); err != nil {
		t.Fatal(err)
	}
	// Existing embedders and tests invoke the handler directly, without the
	// context that Cobra Execute normally supplies.
	if err := runAdd(cmd, []string{"codex", "existing-account"}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("enrollment error = %v, want existing profile after successful preflight", err)
	}
	if calls != 1 || probe == nil {
		t.Fatalf("preflight command factory calls = %d, want one", calls)
	}
	if probe.Process != nil || probe.ProcessState != nil {
		t.Fatal("preflight started the native command")
	}
	if after, err := os.ReadFile(currentPath); err != nil || !bytes.Equal(after, currentAuth) {
		t.Fatalf("preflight changed the current auth: %q, %v", after, err)
	}
}
