package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/claude"
	cursorprovider "github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/cursor"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/gemini"
	"github.com/spf13/cobra"
)

func TestGenerateBashInit(t *testing.T) {
	caamPath := "/usr/local/bin/caam"
	tools := []shellBinding{{Provider: "claude", Command: "claude"}, {Provider: "codex", Command: "codex"}, {Provider: "gemini", Command: "gemini"}}

	output := generateBashInit(caamPath, tools, false)

	// Check for wrapper functions
	if !strings.Contains(output, "claude()") {
		t.Error("Missing claude() function")
	}
	if !strings.Contains(output, "codex()") {
		t.Error("Missing codex() function")
	}
	if !strings.Contains(output, "gemini()") {
		t.Error("Missing gemini() function")
	}

	// Check for caam run usage
	if !strings.Contains(output, "caam run claude") {
		t.Error("Missing 'caam run claude' in wrapper")
	}

	// Check for completion
	if !strings.Contains(output, "_caam_completions") {
		t.Error("Missing completion function")
	}
	if !strings.Contains(output, "complete -F _caam_completions caam") {
		t.Error("Missing completion registration")
	}
}

func TestGenerateBashInit_NoWrap(t *testing.T) {
	caamPath := "/usr/local/bin/caam"
	tools := []shellBinding{{Provider: "claude", Command: "claude"}, {Provider: "codex", Command: "codex"}, {Provider: "gemini", Command: "gemini"}}

	output := generateBashInit(caamPath, tools, true)

	// Should NOT have wrapper functions
	if strings.Contains(output, "claude()") {
		t.Error("Should not have claude() function when noWrap=true")
	}

	// Should still have completions
	if !strings.Contains(output, "_caam_completions") {
		t.Error("Missing completion function even with noWrap=true")
	}
}

func TestGenerateBashInit_CustomTools(t *testing.T) {
	caamPath := "/usr/local/bin/caam"
	tools := []shellBinding{{Provider: "claude", Command: "claude"}}

	output := generateBashInit(caamPath, tools, false)

	if !strings.Contains(output, "claude()") {
		t.Error("Missing claude() function")
	}
	if strings.Contains(output, "codex()") {
		t.Error("Should not have codex() function")
	}
	if strings.Contains(output, "gemini()") {
		t.Error("Should not have gemini() function")
	}
}

func TestGenerateFishInit(t *testing.T) {
	caamPath := "/usr/local/bin/caam"
	tools := []shellBinding{{Provider: "claude", Command: "claude"}, {Provider: "codex", Command: "codex"}, {Provider: "gemini", Command: "gemini"}}

	output := generateFishInit(caamPath, tools, false)

	// Check for fish function syntax
	if !strings.Contains(output, "function claude") {
		t.Error("Missing claude function")
	}
	if !strings.Contains(output, "function codex") {
		t.Error("Missing codex function")
	}
	if !strings.Contains(output, "function gemini") {
		t.Error("Missing gemini function")
	}

	// Check for fish completion syntax
	if !strings.Contains(output, "complete -c caam") {
		t.Error("Missing fish completion")
	}
}

func TestGenerateFishInit_NoWrap(t *testing.T) {
	caamPath := "/usr/local/bin/caam"
	tools := []shellBinding{{Provider: "claude", Command: "claude"}}

	output := generateFishInit(caamPath, tools, true)

	// Should NOT have wrapper functions
	if strings.Contains(output, "function claude") {
		t.Error("Should not have claude function when noWrap=true")
	}

	// Should still have completions
	if !strings.Contains(output, "complete -c caam") {
		t.Error("Missing fish completion even with noWrap=true")
	}
}

func TestDetectShell(t *testing.T) {
	// This test just ensures detectShell returns a valid shell name
	shell := detectShell()

	validShells := map[string]bool{
		"bash": true,
		"zsh":  true,
		"fish": true,
		"sh":   true,
	}

	if !validShells[shell] {
		t.Errorf("detectShell() returned unexpected value: %s", shell)
	}
}

func TestShellInitCommand(t *testing.T) {
	// Test that the command exists and can be executed
	cmd := shellInitCmd

	if cmd.Use != "init" {
		t.Errorf("shellInitCmd.Use = %s, want 'init'", cmd.Use)
	}

	// Check flags exist
	if cmd.Flags().Lookup("fish") == nil {
		t.Error("Missing --fish flag")
	}
	if cmd.Flags().Lookup("bash") == nil {
		t.Error("Missing --bash flag")
	}
	if cmd.Flags().Lookup("zsh") == nil {
		t.Error("Missing --zsh flag")
	}
	if cmd.Flags().Lookup("no-wrap") == nil {
		t.Error("Missing --no-wrap flag")
	}
	if cmd.Flags().Lookup("tools") == nil {
		t.Error("Missing --tools flag")
	}
}

func TestShellCompletionCommand(t *testing.T) {
	cmd := shellCompletionCmd

	if cmd.Use != "completion [bash|zsh|fish|powershell]" {
		t.Errorf("shellCompletionCmd.Use = %s", cmd.Use)
	}

	// Check valid args
	validArgs := cmd.ValidArgs
	expected := []string{"bash", "zsh", "fish", "powershell"}

	if len(validArgs) != len(expected) {
		t.Errorf("ValidArgs length = %d, want %d", len(validArgs), len(expected))
	}

	for _, arg := range expected {
		found := false
		for _, v := range validArgs {
			if v == arg {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("Missing valid arg: %s", arg)
		}
	}
}

func TestShellInitOutput(t *testing.T) {
	// Capture stdout by running the command
	var buf bytes.Buffer
	cmd := shellInitCmd
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)

	// Reset flags
	cmd.Flags().Set("tools", "claude")
	cmd.Flags().Set("no-wrap", "false")

	// We can't easily test runShellInit directly since it writes to stdout,
	// but we can test the generators
}

func TestShellInitProfileBindings(t *testing.T) {
	setupInitImport(t)
	registry.Register(cursorprovider.New())
	bindings, err := shellBindings("codex,gemini", []string{"cursor/work", "codex/-personal"})
	if err != nil || !reflect.DeepEqual(bindings, []shellBinding{
		{Provider: "cursor", Command: "cursor-agent", Profile: "work"},
		{Provider: "codex", Command: "codex", Profile: "-personal"},
	}) {
		t.Fatalf("isolated bindings = %+v, %v", bindings, err)
	}
	for _, profiles := range [][]string{
		{"codex"}, {"codex/"}, {"codex/../other"}, {"codex/_private"},
		{"unknown/work"}, {"codex/work", "codex/personal"},
	} {
		if got, err := shellBindings("", profiles); err == nil || got != nil {
			t.Fatalf("invalid mapping accepted: %q => %+v, %v", profiles, got, err)
		}
	}
	bindings, err = shellBindings("codex,gemini,codex", nil)
	if err != nil || !reflect.DeepEqual(bindings, []shellBinding{
		{Provider: "codex", Command: "codex"}, {Provider: "gemini", Command: "gemini"},
	}) {
		t.Fatalf("default vault bindings changed: %+v, %v", bindings, err)
	}
}

func shellInitRootProcess(t *testing.T, args ...string) ([]byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	argv := append([]string{"-test.run=^TestEnvRootProcessHelper$", "--", "shell", "init"}, args...)
	child := exec.CommandContext(ctx, os.Args[0], argv...)
	child.Env = append(os.Environ(), "CAAM_TEST_ENV_ROOT=1")
	return child.CombinedOutput()
}

func TestShellInitMapsOnlySelectedCommands(t *testing.T) {
	setupInitImport(t)
	t.Setenv("SHELL", "/bin/fish")
	output, err := shellInitRootProcess(t, "--bash", "--profile", "codex/-work", "--profile", "cursor/personal")
	if err != nil || !bytes.Contains(output, []byte("codex()")) ||
		!bytes.Contains(output, []byte("cursor-agent()")) ||
		!bytes.Contains(output, []byte("exec -- codex -work")) ||
		!bytes.Contains(output, []byte("exec -- cursor personal")) ||
		bytes.Contains(output, []byte("gemini()")) || bytes.Contains(output, []byte("claude()")) ||
		bytes.Contains(output, []byte("\ncursor()")) || bytes.Contains(output, []byte("function codex")) {
		t.Fatalf("explicit bash mappings were not selected: %s, %v", output, err)
	}
	output, err = shellInitRootProcess(t, "--fish", "--profile", "gemini/work")
	if err != nil || !bytes.Contains(output, []byte("function gemini")) ||
		!bytes.Contains(output, []byte("exec -- gemini work $argv")) || bytes.Contains(output, []byte("function codex")) {
		t.Fatalf("fish isolated mapping = %s, %v", output, err)
	}
	for _, args := range [][]string{
		{"--profile", "codex/work", "--tools", "codex"},
		{"--profile", "codex/work", "--no-wrap"},
		{"--profile", "codex/work", "--profile", "codex/other"},
		{"--profile", "codex/_private"},
	} {
		output, err := shellInitRootProcess(t, args...)
		if err == nil || bytes.Contains(output, []byte("# caam shell integration")) {
			t.Fatalf("invalid mapping emitted shell code: %q: %s, %v", args, output, err)
		}
	}
}

// Exercise a fresh setup through the generated function, the real Cobra root,
// the isolated runner and a real native child. No vault account is present.
func TestShellMappedWrapperExecutesImportedAccount(t *testing.T) {
	for _, shell := range []string{"bash", "fish"} {
		t.Run(shell, func(t *testing.T) {
			if runtime.GOOS == "windows" {
				t.Skip("wrapper fixture uses a POSIX native child")
			}
			shellBin, err := exec.LookPath(shell)
			if err != nil {
				t.Skipf("%s is not installed", shell)
			}
			root := setupInitImport(t)
			t.Setenv("SHELL", shellBin)
			t.Setenv("BASH_ENV", "")
			t.Setenv("ENV", "")
			writeInitCredential(t, filepath.Join(os.Getenv("CODEX_HOME"), "auth.json"), initCodexCredential)
			setup := initImportCommand(context.Background())
			if err := setup.ParseFlags([]string{"--provider", "codex", "--name=-work", "--install-shell"}); err != nil {
				t.Fatal(err)
			}
			if _, err := captureStdout(t, func() error { return runInitWizard(setup, nil) }); err != nil {
				t.Fatal(err)
			}
			prof, err := profileStore.Load("codex", "-work")
			if err != nil {
				t.Fatal(err)
			}
			// An older isolated profile selects only the CLI file store.
			writeInitCredential(t, filepath.Join(prof.CodexHomePath(), "config.toml"), "cli_auth_credentials_store = 'file'\n")
			accounts, err := authfile.NewVault(authfile.DefaultVaultPath()).List("codex")
			if err != nil || len(accounts) != 0 {
				t.Fatalf("setup unexpectedly needs a vault account: %v, %v", accounts, err)
			}
			bin := filepath.Join(root, "bin with spaces 'literal'")
			if err := os.MkdirAll(bin, 0700); err != nil {
				t.Fatal(err)
			}
			caamPath := filepath.Join(bin, "caam")
			self, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			launcher := "#!/bin/sh\nexec " + shellQuote(self) + " -test.run=^TestEnvRootProcessHelper$ -- \"$@\"\n"
			if err := os.WriteFile(caamPath, []byte(launcher), 0700); err != nil {
				t.Fatal(err)
			}
			native := `#!/bin/sh
set -eu
test -f "$CODEX_HOME/../.lock" || exit 91
test -z "${OPENAI_API_KEY-}${OPENAI_BASE_URL-}" || exit 92
grep -Fqx 'mcp_oauth_credentials_store = "file"' "$CODEX_HOME/config.toml" || exit 93
cat "$CODEX_HOME/auth.json" > "$CAAM_SHELL_NATIVE_AUTH"
printf '%s\000' "$CODEX_HOME" "$HOME" "$@" > "$CAAM_SHELL_NATIVE_ARGS"
exit "$CAAM_SHELL_NATIVE_STATUS"
`
			if err := os.WriteFile(filepath.Join(bin, "codex"), []byte(native), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Setenv("CAAM_TEST_ENV_ROOT", "1")
			t.Setenv("CAAM_SHELL_NATIVE_AUTH", filepath.Join(root, "observed-auth"))
			t.Setenv("CAAM_SHELL_NATIVE_ARGS", filepath.Join(root, "observed-args"))
			t.Setenv("OPENAI_API_KEY", "synthetic-unselected-key")
			t.Setenv("OPENAI_BASE_URL", "https://unselected.invalid")
			bindings, err := shellBindings("", []string{"codex/-work"})
			if err != nil {
				t.Fatal(err)
			}
			script := generateBashInit(caamPath, bindings, false) + "\ncodex \"$@\"\n"
			if shell == "fish" {
				script = generateFishInit(caamPath, bindings, false) + "\ncodex $argv\n"
			}
			args := []string{"", "--no-lock", "--profile", "another account", "$(printf wrong)", "quote'\"", "line\nnext"}
			for _, status := range []string{"0", "37"} {
				t.Setenv("CAAM_SHELL_NATIVE_STATUS", status)
				argv := []string{"--noprofile", "--norc", "-c", script, "caam-test"}
				if shell == "fish" {
					argv = []string{"-c", script, "--"}
				}
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				child := exec.CommandContext(ctx, shellBin, append(argv, args...)...)
				output, err := child.CombinedOutput()
				cancel()
				if status == "0" && err != nil || status == "37" && (child.ProcessState == nil || child.ProcessState.ExitCode() != 37) {
					t.Fatalf("native exit %s was lost: %s, %v", status, output, err)
				}
				data, err := os.ReadFile(os.Getenv("CAAM_SHELL_NATIVE_AUTH"))
				if err != nil || string(data) != initCodexCredential {
					t.Fatalf("wrapper did not select imported auth: %v", err)
				}
				data, err = os.ReadFile(os.Getenv("CAAM_SHELL_NATIVE_ARGS"))
				want := strings.Join(append([]string{prof.CodexHomePath(), prof.HomePath()}, args...), "\x00") + "\x00"
				if err != nil || string(data) != want {
					t.Fatalf("wrapper changed account, arguments, or empty values: %q, %v", data, err)
				}
				if _, err := os.Lstat(prof.LockPath()); !os.IsNotExist(err) {
					t.Fatalf("finished wrapper retained its session lock: %v", err)
				}
			}
		})
	}
}

func TestShellQuote(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "simple path no quoting needed",
			input:    "/usr/local/bin/caam",
			expected: "/usr/local/bin/caam",
		},
		{
			name:     "path with spaces",
			input:    "/path with spaces/caam",
			expected: "'/path with spaces/caam'",
		},
		{
			name:     "path with single quote",
			input:    "/path'quote/caam",
			expected: "'/path'\"'\"'quote/caam'",
		},
		{
			name:     "path with dollar sign",
			input:    "/path$var/caam",
			expected: "'/path$var/caam'",
		},
		{
			name:     "path with backtick",
			input:    "/path`cmd`/caam",
			expected: "'/path`cmd`/caam'",
		},
		{
			name:     "path with semicolon (injection attempt)",
			input:    "/path; rm -rf /;/caam",
			expected: "'/path; rm -rf /;/caam'",
		},
		{
			name:     "path with pipe (injection attempt)",
			input:    "/path | cat /etc/passwd/caam",
			expected: "'/path | cat /etc/passwd/caam'",
		},
		{
			name:     "path with ampersand",
			input:    "/path && evil/caam",
			expected: "'/path && evil/caam'",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := shellQuote(tt.input)
			if got != tt.expected {
				t.Errorf("shellQuote(%q) = %q, want %q", tt.input, got, tt.expected)
			}
		})
	}
}

func TestFishQuote(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "empty argument",
			input:    "",
			expected: "''",
		},
		{
			name:     "backslash before quote",
			input:    "C:\\users\\owner's profile\\",
			expected: "'C:\\\\users\\\\owner\\'s profile\\\\'",
		},
		{
			name:     "consecutive backslashes",
			input:    `\\server\profiles`,
			expected: `'\\\\server\\profiles'`,
		},
		{
			name:     "simple path no quoting needed",
			input:    "/usr/local/bin/caam",
			expected: "/usr/local/bin/caam",
		},
		{
			name:     "path with spaces",
			input:    "/path with spaces/caam",
			expected: "'/path with spaces/caam'",
		},
		{
			name:     "path with single quote",
			input:    "/path'quote/caam",
			expected: "'/path\\'quote/caam'",
		},
		{
			name:     "path with dollar sign",
			input:    "/path$var/caam",
			expected: "'/path$var/caam'",
		},
		{
			name:     "path with semicolon",
			input:    "/path; rm -rf /;/caam",
			expected: "'/path; rm -rf /;/caam'",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := fishQuote(tt.input)
			if got != tt.expected {
				t.Errorf("fishQuote(%q) = %q, want %q", tt.input, got, tt.expected)
			}
		})
	}
}

func TestGenerateBashInit_PathWithSpaces(t *testing.T) {
	// This tests that paths with special characters are properly quoted
	caamPath := "/path with spaces/caam"
	tools := []shellBinding{{Provider: "claude", Command: "claude"}}

	output := generateBashInit(caamPath, tools, false)

	// Should use quoted path
	if !strings.Contains(output, "'/path with spaces/caam'") {
		t.Error("Path with spaces should be single-quoted in output")
	}
}

func TestGenerateFishInit_PathWithSpaces(t *testing.T) {
	// This tests that paths with special characters are properly quoted
	caamPath := "/path with spaces/caam"
	tools := []shellBinding{{Provider: "claude", Command: "claude"}}

	output := generateFishInit(caamPath, tools, false)

	// Should use quoted path
	if !strings.Contains(output, "'/path with spaces/caam'") {
		t.Error("Path with spaces should be single-quoted in output")
	}
}

func profileShellTestBash(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("requires a native POSIX shell")
	}
	path, err := exec.LookPath("bash")
	if err != nil {
		t.Skipf("bash unavailable: %v", err)
	}
	return path
}

func profileShellTestCommand(ctx context.Context, args ...string) (*cobra.Command, *bytes.Buffer, *bytes.Buffer) {
	cmd := newProfileShellCommand()
	cmd.SetContext(ctx)
	out, diagnostics := &bytes.Buffer{}, &bytes.Buffer{}
	cmd.SetOut(out)
	cmd.SetErr(diagnostics)
	cmd.SetIn(strings.NewReader(""))
	cmd.SetArgs(args)
	return cmd, out, diagnostics
}

func profileShellSnapshot(t *testing.T, base string) map[string]string {
	t.Helper()
	snapshot := map[string]string{}
	if err := filepath.WalkDir(base, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		snapshot[path] = "directory"
		if !entry.IsDir() {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			snapshot[path] = string(data)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func TestProfileShellRunsSelectedEnvironment(t *testing.T) {
	bash := profileShellTestBash(t)
	for _, tc := range []struct {
		tool string
		path string
		keys []string
	}{
		{"codex", "CODEX_HOME", []string{"OPENAI_API_KEY", "CODEX_API_KEY", "OPENAI_BASE_URL"}},
		{"claude", "CLAUDE_CONFIG_DIR", []string{"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_USE_BEDROCK"}},
		{"gemini", "GEMINI_CLI_HOME", []string{"GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_APPLICATION_CREDENTIALS", "GOOGLE_GENAI_USE_VERTEXAI"}},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			setupEnvCommandProfile(t, t.TempDir())
			registry.Register(claude.New())
			registry.Register(gemini.New())
			prof := createEnvironmentTestProfile(t, profileStore, tc.tool, "selected")
			for _, key := range tc.keys {
				t.Setenv(key, "synthetic-wrong-account")
			}
			t.Setenv(tc.path, "/wrong-account")
			t.Setenv("CAAM_SHELL_TEST_KEEP", "unrelated-value")
			before := profileShellSnapshot(t, prof.BasePath)
			script := "read -r line\nprintf '%s\\000' \"$HOME\" \"$" + tc.path + "\" \"$PWD\" \"$CAAM_SHELL_TEST_KEEP\" \"$line\"\n"
			for _, key := range tc.keys {
				if tc.tool == "gemini" && (key == "GEMINI_API_KEY" || key == "GOOGLE_API_KEY") {
					// Gemini pins these inputs to empty strings in OAuth mode.
					script += "test -z \"$" + key + "\" || exit 91\n"
					continue
				}
				if tc.tool == "gemini" && key == "GOOGLE_GENAI_USE_VERTEXAI" {
					script += "test \"$GOOGLE_GENAI_USE_VERTEXAI\" = false || exit 91\n"
					continue
				}
				script += "test -z \"${" + key + "+present}\" || exit 91\n"
			}
			cmd, out, diagnostics := profileShellTestCommand(context.Background(), tc.tool, prof.Name, "--shell", bash, "--no-rc", "--", "-c", script)
			cmd.SetIn(strings.NewReader("input preserved\n"))
			if err := cmd.Execute(); err != nil {
				t.Fatalf("shell failed: %v, %s", err, diagnostics)
			}
			selectedPath := prof.HomePath()
			switch tc.tool {
			case "codex":
				selectedPath = prof.CodexHomePath()
			case "claude":
				selectedPath = filepath.Join(prof.XDGConfigPath(), "claude-code")
			}
			cwd, err := os.Getwd()
			if err != nil {
				t.Fatal(err)
			}
			want := strings.Join([]string{prof.HomePath(), selectedPath, cwd, "unrelated-value", "input preserved", ""}, "\x00")
			if out.String() != want {
				t.Fatalf("wrong child environment or stdio: got %q, want %q", out.String(), want)
			}
			if !reflect.DeepEqual(before, profileShellSnapshot(t, prof.BasePath)) {
				t.Fatal("launching a shell changed profile metadata, contents, or lock state")
			}
			if os.Getenv(tc.path) != "/wrong-account" || os.Getenv(tc.keys[0]) != "synthetic-wrong-account" {
				t.Fatal("child environment changed the parent environment")
			}
		})
	}
}

func TestProfileShellAPIKeyModeKeepsExplicitInput(t *testing.T) {
	bash := profileShellTestBash(t)
	prof := setupEnvCommandProfile(t, t.TempDir())
	prof.AuthMode = "api-key"
	if err := prof.Save(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPENAI_API_KEY", "synthetic-explicit-key")
	cmd, out, diagnostics := profileShellTestCommand(context.Background(), "codex", prof.Name, "--shell", bash, "--no-rc", "--", "-c", `printf '%s' "$OPENAI_API_KEY"`)
	if err := cmd.Execute(); err != nil || out.String() != "synthetic-explicit-key" {
		t.Fatalf("API-key selection lost its input: %v, %q, %s", err, out.String(), diagnostics)
	}
}

func cursorShellProfile(t *testing.T, key string) (*profile.Profile, string) {
	t.Helper()
	setupEnvCommandProfile(t, t.TempDir())
	t.Setenv(environmentContextKey, "")
	if err := os.Unsetenv(environmentContextKey); err != nil {
		t.Fatal(err)
	}
	registry.Register(cursorprovider.New())
	prof, err := profileStore.Create("cursor", "selected", "api-key")
	if err != nil {
		t.Fatal(err)
	}
	environment, err := cursorprovider.New().Env(context.Background(), prof)
	if err != nil {
		t.Fatal(err)
	}
	path := authfile.ResolveCursorPaths(prof.HomePath(), runtime.GOOS, func(name string) string { return environment[name] }).AuthFile
	data, err := json.Marshal(map[string]string{"apiKey": key})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return prof, path
}

func TestCursorSavedAPIKeyFlowsThroughEnvironmentAndShell(t *testing.T) {
	bash := profileShellTestBash(t)
	const key = "SYNTHETIC-SAVED'$(false)"
	for _, mode := range []string{"env", "env-json", "shell", "shell-print", "shell-json"} {
		t.Run(mode, func(t *testing.T) {
			prof, _ := cursorShellProfile(t, key)
			t.Setenv("CURSOR_API_KEY", "SYNTHETIC-AMBIENT-DECOY")
			t.Setenv("CURSOR_AUTH_TOKEN", "SYNTHETIC-TOKEN-DECOY")
			t.Setenv("OPENAI_API_KEY", "unrelated")
			before := profileShellSnapshot(t, prof.BasePath)
			script := `printf '%s\000' "$CURSOR_API_KEY" "${CURSOR_AUTH_TOKEN-unset}" "$OPENAI_API_KEY" "$HOME"`
			var got []byte
			var err error
			if strings.HasPrefix(mode, "env") {
				cmd, out := envOutputCommand(t, false, mode == "env-json", false)
				if err := envCmd.RunE(cmd, []string{"cursor", prof.Name}); err != nil {
					t.Fatal(err)
				}
				if strings.Contains(out.String(), "SYNTHETIC-AMBIENT-DECOY") || strings.Contains(out.String(), "SYNTHETIC-TOKEN-DECOY") {
					t.Fatal("export copied an inherited credential")
				}
				child := exec.Command(bash, "--noprofile", "--norc", "-c", out.String()+"\n"+script)
				if mode == "env-json" {
					var changes provider.EnvironmentChanges
					if err := json.Unmarshal(out.Bytes(), &changes); err != nil {
						t.Fatal(err)
					}
					if strings.Contains(changes.Set[environmentContextKey], key) {
						t.Fatal("recovery context stored a credential value")
					}
					child = exec.Command(bash, "--noprofile", "--norc", "-c", script)
					child.Env = provider.MergeEnvironment(os.Environ(), changes, nil)
				}
				got, err = child.Output()
			} else {
				args := []string{"cursor", prof.Name, "--shell", bash, "--no-rc"}
				if mode == "shell-print" {
					args = append(args, "--print")
				} else if mode == "shell-json" {
					args = append(args, "--json")
				}
				args = append(args, "--", "-c", script)
				cmd, out, diagnostics := profileShellTestCommand(context.Background(), args...)
				if err := cmd.Execute(); err != nil {
					t.Fatalf("profile shell failed: %v, %s", err, diagnostics)
				}
				if mode == "shell" {
					got = out.Bytes()
				} else if mode == "shell-print" {
					got, err = exec.Command(bash, "--noprofile", "--norc", "-c", out.String()).Output()
				} else {
					var plan profileShellPlan
					if err := json.Unmarshal(out.Bytes(), &plan); err != nil {
						t.Fatal(err)
					}
					child := exec.Command(plan.Shell, plan.Args...)
					child.Env = provider.MergeEnvironment(os.Environ(), plan.Environment, nil)
					got, err = child.Output()
				}
			}
			want := strings.Join([]string{key, "unset", "unrelated", prof.HomePath(), ""}, "\x00")
			if err != nil || string(got) != want {
				t.Fatalf("%s did not execute with the saved account: %v", mode, err)
			}
			if !reflect.DeepEqual(before, profileShellSnapshot(t, prof.BasePath)) || os.Getenv("CURSOR_API_KEY") != "SYNTHETIC-AMBIENT-DECOY" {
				t.Fatal("read-only environment selection changed stored or parent credentials")
			}
		})
	}
}

type changingCursorEnvironment struct {
	*cursorprovider.Provider
	afterCapture func()
}

func (p *changingCursorEnvironment) CaptureEnvironment(ctx context.Context, prof *profile.Profile) (map[string]string, func() error, error) {
	env, check, err := p.Provider.CaptureEnvironment(ctx, prof)
	if err == nil {
		p.afterCapture()
	}
	return env, check, err
}

func TestCursorEnvironmentAndShellRefuseReplacedCapturedAccount(t *testing.T) {
	bash := profileShellTestBash(t)
	for _, mode := range []string{"env", "env-json", "shell", "shell-print", "shell-json"} {
		t.Run(mode, func(t *testing.T) {
			prof, path := cursorShellProfile(t, "SYNTHETIC-SELECTED-KEY")
			registry.Register(&changingCursorEnvironment{Provider: cursorprovider.New(), afterCapture: func() {
				if err := os.WriteFile(path, []byte(`{"apiKey":"SYNTHETIC-INDEPENDENT-LOGIN"}`), 0600); err != nil {
					t.Fatal(err)
				}
			}})
			var out *bytes.Buffer
			var err error
			marker := filepath.Join(t.TempDir(), "shell-started")
			if strings.HasPrefix(mode, "env") {
				var cmd *cobra.Command
				cmd, out = envOutputCommand(t, false, mode == "env-json", false)
				err = envCmd.RunE(cmd, []string{"cursor", prof.Name})
			} else {
				args := []string{"cursor", prof.Name, "--shell", bash, "--no-rc"}
				if mode == "shell-print" {
					args = append(args, "--print")
				} else if mode == "shell-json" {
					args = append(args, "--json")
				}
				args = append(args, "--", "-c", `printf started > "$1"`, "cursor-test", marker)
				var cmd *cobra.Command
				cmd, out, _ = profileShellTestCommand(context.Background(), args...)
				err = cmd.Execute()
			}
			if err == nil || !strings.Contains(err.Error(), "changed") {
				t.Fatalf("replacement was not refused: %v", err)
			}
			if strings.Contains(out.String(), "SYNTHETIC-") || strings.Contains(out.String(), "export ") || strings.Contains(out.String(), `"set"`) {
				t.Fatal("failed selection emitted credentials or a usable export")
			}
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatal("shell started after source replacement")
			}
			data, readErr := os.ReadFile(path)
			if readErr != nil || string(data) != `{"apiKey":"SYNTHETIC-INDEPENDENT-LOGIN"}` {
				t.Fatal("refusal overwrote the independent login")
			}
		})
	}
}

func TestCursorEnvironmentUnsetSurvivesInvalidSavedSource(t *testing.T) {
	for _, removed := range []bool{false, true} {
		t.Run(map[bool]string{false: "malformed", true: "removed"}[removed], func(t *testing.T) {
			prof, path := cursorShellProfile(t, "SYNTHETIC-DO-NOT-RESTORE")
			cmd, out := envOutputCommand(t, false, true, false)
			if err := envCmd.RunE(cmd, []string{"cursor", prof.Name}); err != nil {
				t.Fatal(err)
			}
			var selection provider.EnvironmentChanges
			if err := json.Unmarshal(out.Bytes(), &selection); err != nil {
				t.Fatal(err)
			}
			t.Setenv(environmentContextKey, selection.Set[environmentContextKey])
			if removed {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(path, []byte(`{"apiKey":`), 0600); err != nil {
				t.Fatal(err)
			}
			cmd, out = envOutputCommand(t, false, true, true)
			if err := envCmd.RunE(cmd, []string{"cursor", prof.Name}); err != nil {
				t.Fatal(err)
			}
			var cleanup provider.EnvironmentChanges
			if err := json.Unmarshal(out.Bytes(), &cleanup); err != nil || !slices.Contains(cleanup.Unset, "CURSOR_API_KEY") || strings.Contains(out.String(), "SYNTHETIC-") {
				t.Fatal("cleanup required or restored a saved key")
			}
		})
	}
}

func TestProfileShellNoRCPreventsStartupOverrides(t *testing.T) {
	bash := profileShellTestBash(t)
	prof := setupEnvCommandProfile(t, t.TempDir())
	startup := filepath.Join(t.TempDir(), "parent-startup.sh")
	for _, path := range []string{startup, filepath.Join(prof.HomePath(), ".bashrc"), filepath.Join(prof.HomePath(), ".bash_profile")} {
		if err := os.WriteFile(path, []byte("exit 79\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("BASH_ENV", startup)
	t.Setenv("ENV", startup)
	before := profileShellSnapshot(t, prof.BasePath)
	for _, mode := range []string{"-c", "-ic", "-lc"} {
		cmd, out, diagnostics := profileShellTestCommand(context.Background(), "codex", prof.Name, "--shell", bash, "--no-rc", "--", mode, `printf '%s' clean-startup`)
		if err := cmd.Execute(); err != nil || out.String() != "clean-startup" {
			t.Fatalf("%s loaded startup file: %v, %q, %s", mode, err, out.String(), diagnostics)
		}
	}
	// Prove the fixture really is selected by this shell when startup is enabled.
	cmd, _, _ := profileShellTestCommand(context.Background(), "codex", prof.Name, "--shell", bash, "--", "-c", "exit 0")
	if code := ExitCode(cmd.Execute()); code != 79 {
		t.Fatalf("startup control exited %d, want 79", code)
	}
	if !reflect.DeepEqual(before, profileShellSnapshot(t, prof.BasePath)) {
		t.Fatal("startup selection changed stored files")
	}
}

func TestProfileShellPreviewRoundTripsLiteralArguments(t *testing.T) {
	bash := profileShellTestBash(t)
	prof := setupEnvCommandProfile(t, filepath.Join(t.TempDir(), "profile '$HOME' `literal`"))
	t.Setenv("OPENAI_API_KEY", "synthetic-secret-must-not-be-printed")
	arguments := []string{"", "# comment", "~", "$(printf substituted)", "a'b\"c", "line\nnext", "two words"}
	shellArgs := append([]string{"-c", `printf '%s\000' "$HOME" "$@"`, "caam-test"}, arguments...)
	before := profileShellSnapshot(t, prof.BasePath)
	for _, mode := range []string{"--print", "--json"} {
		args := []string{"codex", prof.Name, "--shell", bash, "--no-rc", mode, "--"}
		cmd, out, diagnostics := profileShellTestCommand(context.Background(), append(args, shellArgs...)...)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("%s failed: %v, %s", mode, err, diagnostics)
		}
		if strings.Contains(out.String(), "synthetic-secret") {
			t.Fatal("preview disclosed an inherited credential")
		}
		if !reflect.DeepEqual(before, profileShellSnapshot(t, prof.BasePath)) {
			t.Fatal("preview changed profile contents")
		}
		var child *exec.Cmd
		if mode == "--print" {
			child = exec.Command("sh", "-c", out.String())
		} else {
			var plan profileShellPlan
			if err := json.Unmarshal(out.Bytes(), &plan); err != nil {
				t.Fatalf("invalid JSON preview: %v, %s", err, out)
			}
			child = exec.Command(plan.Shell, plan.Args...)
			child.Env = provider.MergeEnvironment(os.Environ(), plan.Environment, nil)
		}
		got, err := child.Output()
		if err != nil {
			t.Fatalf("execute %s plan: %v", mode, err)
		}
		want := prof.HomePath() + "\x00" + strings.Join(arguments, "\x00") + "\x00"
		if string(got) != want {
			t.Fatalf("%s changed literal arguments: got %q, want %q", mode, got, want)
		}
	}
}

func TestProfileShellExitStatusAndCancellation(t *testing.T) {
	bash := profileShellTestBash(t)
	prof := setupEnvCommandProfile(t, t.TempDir())
	cmd, _, _ := profileShellTestCommand(context.Background(), "codex", prof.Name, "--shell", bash, "--no-rc", "--", "-c", "exit 37")
	if code := ExitCode(cmd.Execute()); code != 37 || !cmd.SilenceUsage || !cmd.SilenceErrors {
		t.Fatalf("child exit was not preserved: code %d, silence usage/errors %v/%v", code, cmd.SilenceUsage, cmd.SilenceErrors)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	cmd, _, _ = profileShellTestCommand(ctx, "codex", prof.Name, "--shell", bash, "--no-rc", "--", "-c", "while :; do :; done")
	if err := cmd.Execute(); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("cancelled shell returned %v", err)
	}
	if _, err := os.Stat(prof.LockPath()); !os.IsNotExist(err) {
		t.Fatalf("cancelled shell left a lock: %v", err)
	}
}

func TestProfileShellRejectsInvalidPlansBeforeLaunching(t *testing.T) {
	bash := profileShellTestBash(t)
	prof := setupEnvCommandProfile(t, t.TempDir())
	for _, mode := range []string{"--print", "--json"} {
		for _, args := range [][]string{
			{"codex", "missing"},
			{"unknown", prof.Name},
			{"codex"},
			{"codex", prof.Name, "--shell", ""},
			{"codex", prof.Name, "--shell", bash + " -c 'exit 0'"},
			{"codex", prof.Name, "--shell", "sh", "--no-rc"},
			{"codex", prof.Name, "--shell", bash, "extra-argument-without-separator"},
		} {
			cmd, out, _ := profileShellTestCommand(context.Background(), append([]string{mode}, args...)...)
			if err := cmd.Execute(); err == nil {
				t.Fatalf("invalid %s plan accepted: %v", mode, args)
			}
			if mode == "--print" && !strings.HasPrefix(out.String(), "false ") {
				t.Fatalf("invalid shell plan would leave eval successful: %s", out)
			}
			if mode == "--json" && out.Len() != 0 {
				t.Fatalf("invalid JSON plan emitted shell text: %s", out)
			}
		}
	}
}

func TestProfileShellParseErrorsCannotBecomeSuccessfulEval(t *testing.T) {
	bash := profileShellTestBash(t)
	prof := setupEnvCommandProfile(t, t.TempDir())
	for _, extra := range [][]string{
		{"--unknown", "--print"},
		{"--print", "--unknown"},
		{"--print", "--json"},
		{"--json", "--print"},
	} {
		args := append([]string{"codex", prof.Name, "--shell", bash}, extra...)
		cmd, out, _ := profileShellTestCommand(context.Background(), args...)
		if err := cmd.Execute(); err == nil {
			t.Fatalf("invalid flags accepted: %v", extra)
		}
		if !strings.HasPrefix(out.String(), "false ") {
			t.Fatalf("parse failure omitted a failing shell command: %v: %s", extra, out)
		}
		if err := exec.Command("sh", "-c", out.String()).Run(); err == nil {
			t.Fatalf("parse failure evaluated successfully: %v", extra)
		}
	}
}

func TestCodexProfileEnvironmentHonorsChangedCredentialStore(t *testing.T) {
	for _, tc := range []struct{ name, config, wantError string }{
		{"CLI keyring", "cli_auth_credentials_store = 'keyring'\n", "file credential storage"},
		{"MCP keyring", "mcp_oauth_credentials_store = 'keyring'\n", "MCP OAuth"},
		{"legacy missing MCP setting", "cli_auth_credentials_store = 'file'\n", "MCP OAuth"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkChangedProfileStore(t, tc.config, tc.wantError)
		})
	}
}

func checkChangedProfileStore(t *testing.T, contents, wantError string) {
	t.Helper()
	prof := setupEnvCommandProfile(t, t.TempDir())
	export, exported := envOutputCommand(t, false, true, false)
	if err := envCmd.RunE(export, []string{"codex", prof.Name}); err != nil {
		t.Fatal(err)
	}
	var original provider.EnvironmentChanges
	if err := json.Unmarshal(exported.Bytes(), &original); err != nil {
		t.Fatal(err)
	}
	t.Setenv(environmentContextKey, original.Set[environmentContextKey])
	config := filepath.Join(prof.CodexHomePath(), "config.toml")
	if err := os.WriteFile(config, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	before := profileShellSnapshot(t, prof.BasePath)
	// Both shell previews and a normal launch must stop before executing
	// the supplied program or advertising the unusable environment.
	for _, mode := range []string{"--print", "--json", ""} {
		args := []string{"codex", prof.Name, "--shell", "missing-shell-that-must-not-be-resolved"}
		if mode != "" {
			args = append(args, mode)
		}
		cmd, out, _ := profileShellTestCommand(context.Background(), args...)
		if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), wantError) {
			t.Fatalf("profile shell %q did not reject the selected backend: %v", mode, err)
		}
		if mode == "--print" && !strings.HasPrefix(out.String(), "false ") || mode != "--print" && out.Len() != 0 {
			t.Fatalf("unexpected failure output for %q: %q", mode, out)
		}
	}
	cmd, out := envOutputCommand(t, false, true, false)
	if err := envCmd.RunE(cmd, []string{"codex", prof.Name}); err == nil || !strings.Contains(err.Error(), wantError) || out.Len() != 0 {
		t.Fatalf("caam env exported a non-file store: %v, %s", err, out)
	}
	cmd, out = envOutputCommand(t, false, true, true)
	if err := envCmd.RunE(cmd, []string{"codex", prof.Name}); err != nil {
		t.Fatalf("cannot leave environment after backend change: %v", err)
	}
	var reset provider.EnvironmentChanges
	if err := json.Unmarshal(out.Bytes(), &reset); err != nil || !slices.Contains(reset.Unset, environmentContextKey) {
		t.Fatalf("invalid reset plan: %v, %s", err, out)
	}
	if value, present := os.LookupEnv("HOME"); present && reset.Set["HOME"] != value {
		t.Fatal("leaving an unsuitable backend lost the original HOME")
	}
	if !reflect.DeepEqual(before, profileShellSnapshot(t, prof.BasePath)) {
		t.Fatal("store preflight modified the profile")
	}
}

func TestProfileShellClaudeStoreSelectionAndPreflight(t *testing.T) {
	bash := profileShellTestBash(t)
	setupEnvCommandProfile(t, t.TempDir())
	registry.Register(claude.New())
	prof, err := profileStore.Create("claude", "legacy", "oauth")
	if err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(prof.HomePath(), ".claude")
	if err := os.MkdirAll(legacy, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacy, ".credentials.json"), []byte(`{"claudeAiOauth":{"accessToken":"synthetic-token","refreshToken":"synthetic-refresh"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	cmd, out, _ := profileShellTestCommand(context.Background(), "claude", prof.Name, "--shell", bash, "--json")
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	var plan profileShellPlan
	if err := json.Unmarshal(out.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	if plan.Environment.Set["CLAUDE_CONFIG_DIR"] != legacy {
		t.Fatalf("shell selected a different account directory: %#v", plan.Environment.Set)
	}
	if err := os.WriteFile(filepath.Join(legacy, "settings.json"), []byte(`{"env":{"CLAUDE_CONFIG_DIR":"/foreign-account"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	before := profileShellSnapshot(t, prof.BasePath)
	cmd, out, _ = profileShellTestCommand(context.Background(), "claude", prof.Name, "--shell", bash, "--no-rc", "--", "-c", "printf launched")
	if err := cmd.Execute(); err == nil || out.Len() != 0 {
		t.Fatalf("invalid profile settings launched a shell: %v, %s", err, out)
	}
	if !reflect.DeepEqual(before, profileShellSnapshot(t, prof.BasePath)) {
		t.Fatal("preflight silently repaired profile settings")
	}
}

func TestProfileShellStartupDoesNotMigrateLegacyData(t *testing.T) {
	bash := profileShellTestBash(t)
	legacyData, caamHome := t.TempDir(), t.TempDir()
	t.Setenv("XDG_DATA_HOME", legacyData)
	t.Setenv("CAAM_HOME", caamHome)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	legacyPath := filepath.Join(legacyData, "caam", "migration-marker.txt")
	if err := os.MkdirAll(filepath.Dir(legacyPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyPath, []byte("keep in legacy store"), 0600); err != nil {
		t.Fatal(err)
	}
	prof := setupEnvCommandProfile(t, profile.DefaultStorePath())
	oldVault, oldProject, oldHealth, oldConfig, oldRunner := vault, projectStore, healthStore, cfg, runner
	t.Cleanup(func() {
		vault, projectStore, healthStore, cfg, runner = oldVault, oldProject, oldHealth, oldConfig, oldRunner
	})
	for _, mode := range []string{"--print", "--json", ""} {
		cmd, out, diagnostics := profileShellTestCommand(context.Background())
		group := &cobra.Command{Use: "profile"}
		group.AddCommand(cmd)
		root := &cobra.Command{Use: "caam", PersistentPreRunE: rootCmd.PersistentPreRunE}
		root.AddCommand(group)
		root.SetOut(out)
		root.SetErr(diagnostics)
		args := []string{"profile", "shell", "codex", prof.Name, "--shell", bash, "--no-rc"}
		if mode != "" {
			args = append(args, mode)
		}
		root.SetArgs(append(args, "--", "-c", ":"))
		if err := root.Execute(); err != nil {
			t.Fatalf("shell %s startup failed: %v, %s", mode, err, diagnostics)
		}
		if shouldShowWarnings(cmd) {
			t.Fatal("profile shell startup would inspect unrelated active credentials")
		}
		if _, err := os.Stat(filepath.Join(config.DefaultDataPath(), "migration-marker.txt")); !os.IsNotExist(err) {
			t.Fatalf("profile shell migrated legacy data: %v", err)
		}
	}
	if got, err := os.ReadFile(legacyPath); err != nil || string(got) != "keep in legacy store" {
		t.Fatalf("legacy source changed: %q, %v", got, err)
	}
}


func geminiShellProfile(t *testing.T, key string) (*profile.Profile, string) {
	t.Helper()
	setupEnvCommandProfile(t, t.TempDir())
	t.Setenv(environmentContextKey, "")
	if err := os.Unsetenv(environmentContextKey); err != nil {
		t.Fatal(err)
	}
	registry.Register(gemini.New())
	prof, err := profileStore.Create("gemini", "selected", "api-key")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(prof.HomePath(), ".gemini", ".env")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("GEMINI_API_KEY=\""+key+"\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return prof, path
}

func TestGeminiSavedAPIKeyFlowsThroughEnvironmentAndShell(t *testing.T) {
	bash := profileShellTestBash(t)
	const key = "SYNTHETIC-SAVED'$(false)#"
	for _, mode := range []string{"env", "env-json", "shell", "shell-print", "shell-json"} {
		t.Run(mode, func(t *testing.T) {
			prof, _ := geminiShellProfile(t, key)
			t.Setenv("GEMINI_API_KEY", "SYNTHETIC-AMBIENT-DECOY")
			t.Setenv("GOOGLE_CLOUD_ACCESS_TOKEN", "SYNTHETIC-TOKEN-DECOY")
			t.Setenv("GOOGLE_GEMINI_BASE_URL", "https://ambient.invalid")
			t.Setenv("OPENAI_API_KEY", "unrelated")
			before := profileShellSnapshot(t, prof.BasePath)
			script := "printf '%s\\000' \"$GEMINI_API_KEY\" \"$GOOGLE_GEMINI_BASE_URL\" \"$GOOGLE_CLOUD_ACCESS_TOKEN\" \"$OPENAI_API_KEY\" \"$HOME\""
			var got []byte
			var err error
			if strings.HasPrefix(mode, "env") {
				cmd, out := envOutputCommand(t, false, mode == "env-json", false)
				if err := envCmd.RunE(cmd, []string{"gemini", prof.Name}); err != nil {
					t.Fatal(err)
				}
				if strings.Contains(out.String(), "SYNTHETIC-AMBIENT-DECOY") || strings.Contains(out.String(), "SYNTHETIC-TOKEN-DECOY") {
					t.Fatal("export copied inherited credentials")
				}
				child := exec.Command(bash, "--noprofile", "--norc", "-c", out.String()+"\n"+script)
				if mode == "env-json" {
					var changes provider.EnvironmentChanges
					if err := json.Unmarshal(out.Bytes(), &changes); err != nil {
						t.Fatal(err)
					}
					if strings.Contains(changes.Set[environmentContextKey], key) {
						t.Fatal("environment recovery context stored a credential value")
					}
					child = exec.Command(bash, "--noprofile", "--norc", "-c", script)
					child.Env = provider.MergeEnvironment(os.Environ(), changes, nil)
				}
				got, err = child.Output()
			} else {
				args := []string{"gemini", prof.Name, "--shell", bash, "--no-rc"}
				if mode == "shell-print" {
					args = append(args, "--print")
				} else if mode == "shell-json" {
					args = append(args, "--json")
				}
				args = append(args, "--", "-c", script)
				cmd, out, diagnostics := profileShellTestCommand(context.Background(), args...)
				if err := cmd.Execute(); err != nil {
					t.Fatalf("profile shell failed: %v, %s", err, diagnostics)
				}
				if mode == "shell" {
					got = out.Bytes()
				} else if mode == "shell-print" {
					got, err = exec.Command(bash, "--noprofile", "--norc", "-c", out.String()).Output()
				} else {
					var plan profileShellPlan
					if err := json.Unmarshal(out.Bytes(), &plan); err != nil {
						t.Fatal(err)
					}
					child := exec.Command(plan.Shell, plan.Args...)
					child.Env = provider.MergeEnvironment(os.Environ(), plan.Environment, nil)
					got, err = child.Output()
				}
			}
			want := strings.Join([]string{key, "", "", "unrelated", prof.HomePath(), ""}, "\x00")
			if err != nil || string(got) != want {
				t.Fatalf("%s did not execute with the saved Gemini account: %v", mode, err)
			}
			if !reflect.DeepEqual(before, profileShellSnapshot(t, prof.BasePath)) ||
				os.Getenv("GEMINI_API_KEY") != "SYNTHETIC-AMBIENT-DECOY" {
				t.Fatal("read-only environment selection changed saved or parent credentials")
			}
		})
	}
}

type changingGeminiEnvironment struct {
	*gemini.Provider
	afterCapture func()
}

func (p *changingGeminiEnvironment) CaptureEnvironment(ctx context.Context, prof *profile.Profile) (map[string]string, func() error, error) {
	env, check, err := p.Provider.CaptureEnvironment(ctx, prof)
	if err == nil {
		p.afterCapture()
	}
	return env, check, err
}

func TestGeminiEnvironmentAndShellRefuseReplacedCapturedAccount(t *testing.T) {
	bash := profileShellTestBash(t)
	for _, mode := range []string{"env", "env-json", "shell", "shell-print", "shell-json"} {
		t.Run(mode, func(t *testing.T) {
			prof, path := geminiShellProfile(t, "SYNTHETIC-SELECTED-KEY")
			registry.Register(&changingGeminiEnvironment{Provider: gemini.New(), afterCapture: func() {
				if err := os.WriteFile(path, []byte("GEMINI_API_KEY=SYNTHETIC-INDEPENDENT-LOGIN\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}})
			var out *bytes.Buffer
			var err error
			marker := filepath.Join(t.TempDir(), "shell-started")
			if strings.HasPrefix(mode, "env") {
				var cmd *cobra.Command
				cmd, out = envOutputCommand(t, false, mode == "env-json", false)
				err = envCmd.RunE(cmd, []string{"gemini", prof.Name})
			} else {
				args := []string{"gemini", prof.Name, "--shell", bash, "--no-rc"}
				if mode == "shell-print" {
					args = append(args, "--print")
				} else if mode == "shell-json" {
					args = append(args, "--json")
				}
				args = append(args, "--", "-c", "printf started > \"$1\"", "gemini-test", marker)
				var cmd *cobra.Command
				cmd, out, _ = profileShellTestCommand(context.Background(), args...)
				err = cmd.Execute()
			}
			if err == nil || !strings.Contains(err.Error(), "changed") {
				t.Fatalf("replacement was not refused: %v", err)
			}
			if strings.Contains(out.String(), "SYNTHETIC-") || strings.Contains(out.String(), "export ") || strings.Contains(out.String(), "\"set\"") {
				t.Fatal("failed selection emitted credentials or a usable export")
			}
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatal("shell started after source replacement")
			}
			data, readErr := os.ReadFile(path)
			if readErr != nil || string(data) != "GEMINI_API_KEY=SYNTHETIC-INDEPENDENT-LOGIN\n" {
				t.Fatal("refusal overwrote the independent login")
			}
		})
	}
}

func TestGeminiEnvironmentUnsetSurvivesInvalidSavedSource(t *testing.T) {
	prof, path := geminiShellProfile(t, "SYNTHETIC-DO-NOT-RESTORE")
	cmd, out := envOutputCommand(t, false, true, false)
	if err := envCmd.RunE(cmd, []string{"gemini", prof.Name}); err != nil {
		t.Fatal(err)
	}
	var selection provider.EnvironmentChanges
	if err := json.Unmarshal(out.Bytes(), &selection); err != nil {
		t.Fatal(err)
	}
	t.Setenv(environmentContextKey, selection.Set[environmentContextKey])
	if err := os.WriteFile(path, []byte("malformed credential"), 0600); err != nil {
		t.Fatal(err)
	}
	cmd, out = envOutputCommand(t, false, true, true)
	if err := envCmd.RunE(cmd, []string{"gemini", prof.Name}); err != nil {
		t.Fatal(err)
	}
	var cleanup provider.EnvironmentChanges
	if err := json.Unmarshal(out.Bytes(), &cleanup); err != nil ||
		!slices.Contains(cleanup.Unset, "GEMINI_API_KEY") || !slices.Contains(cleanup.Unset, "GOOGLE_GEMINI_BASE_URL") ||
		strings.Contains(out.String(), "SYNTHETIC-") {
		t.Fatal("cleanup required or restored a saved credential")
	}
}
