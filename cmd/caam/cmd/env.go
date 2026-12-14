// Package cmd implements the CLI commands for caam.
package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	caamexec "github.com/Dicklesworthstone/coding_agent_account_manager/internal/exec"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
	"github.com/spf13/cobra"
)

var envCmd = &cobra.Command{
	Use:   "env <tool> <profile>",
	Short: "Print environment variables for shell eval",
	Long: `Prints environment variables that can be eval'd in your shell.

This allows you to set up the environment once and run multiple commands
with the same profile, instead of using 'caam exec' wrapper each time.

The output is valid shell syntax (bash/zsh compatible). It clears inherited
credentials that would override the selected profile's authentication mode.
Stored API keys select the saved account. Helper-based and unenrolled API-key
profiles keep the ambient key inputs supported by their provider.

Examples:
  # Set up environment for codex work profile
  eval "$(caam env codex work)"
  codex "implement feature X"
  codex "add tests"

  # Set up environment for claude personal profile
  eval "$(caam env claude personal)"
  claude

  # Unset the variables when done
  eval "$(caam env codex work --unset)"

In shell mode, on error (unknown provider, missing profile, etc.) this command writes a
diagnostic to stderr AND emits a failing shell command ('false') to stdout, so
'eval "$(caam env ...)"' aborts loudly instead of silently keeping the parent
shell's environment. With 'set -e' the script stops; otherwise check $? after
the eval.

Use --unset to restore the path variables from before the first selection.
Repeated selections share that original environment; unset the latest profile.
CAAM_ENV_CONTEXT carries original paths, the Antigravity file-storage flag
when selected, and variable names. Credentials are never recorded.
Keep it until --unset succeeds. API keys and tokens removed or replaced by a
selection are cleared rather than restored. Cleanup works even if the profile
is removed or its configuration becomes invalid. An untracked or mismatched
--unset fails.
Use --json to print a data-only object with set and unset fields. Record its
context before applying a selection; clear it only after restoration succeeds.
Use --export-prefix to change the export syntax (default: "export").`,
	Args: func(cmd *cobra.Command, args []string) error {
		if err := cobra.ExactArgs(2)(cmd, args); err != nil {
			if cmd != nil {
				emitEvalFailure(cmd)
			}
			return err
		}
		return nil
	},
	RunE: func(cmd *cobra.Command, args []string) (runErr error) {
		jsonOutput, _ := cmd.Flags().GetBool("json")
		defer func() {
			if runErr != nil {
				emitEvalFailure(cmd)
			}
		}()
		tool := strings.ToLower(args[0])
		name := strings.TrimSpace(args[1])
		unset, _ := cmd.Flags().GetBool("unset")
		scope, err := readEnvironmentContext()
		if err != nil {
			return err
		}
		var changes, captured provider.EnvironmentChanges
		if unset {
			if scope == nil || scope.Tool != tool || scope.Profile != name {
				return fmt.Errorf("--unset requires the matching active CAAM_ENV_CONTEXT; no environment changes were emitted")
			}
			changes = scope.restoreChanges()
			changes.Unset = append(changes.Unset, environmentContextKey)
		} else {
			restore, err := enterEnvironmentOrigin(scope)
			if err != nil {
				return err
			}
			defer restore()

			prov, ok := registry.Get(tool)
			if !ok {
				return fmt.Errorf("unknown provider: %s (supported: %s)", tool, supportedToolsList())
			}

			prof, err := profileStore.Load(tool, name)
			if err != nil {
				return err
			}
			changes, err = provider.ProfileEnvironment(cmd.Context(), prov, prof)
			if err != nil {
				return fmt.Errorf("get environment: %w", err)
			}
			captured = changes
			if scope == nil {
				scope, err = captureEnvironmentContext()
				if err != nil {
					return err
				}
			}
			changes, err = scope.selectProfile(tool, name, changes)
			if err != nil {
				return err
			}
		}

		exportPrefix, _ := cmd.Flags().GetString("export-prefix")
		fishMode, _ := cmd.Flags().GetBool("fish")
		if err := captured.CheckUnchanged(cmd.Context()); err != nil {
			return fmt.Errorf("profile environment changed before export: %w", err)
		}

		out := cmd.OutOrStdout()
		if jsonOutput {
			return json.NewEncoder(out).Encode(changes)
		}

		if err := writeEnvironmentChanges(out, changes, exportPrefix, fishMode); err != nil {
			return err
		}

		// Add a helpful comment
		if !unset {
			fmt.Fprintf(out, "# Environment set for %s profile '%s'\n", tool, name)
			fmt.Fprintf(out, "# Run 'eval \"$(caam env %s %s --unset)\"' to unset\n", tool, name)
		} else {
			fmt.Fprintf(out, "# Original paths restored after %s profile '%s'\n", tool, name)
		}

		return nil
	},
}

const environmentContextKey = "CAAM_ENV_CONTEXT"
const environmentContextVersion = 4
const maxEnvironmentContextBytes = 32 << 10

var openCodePathKeys = []string{"OPENCODE_DB", "OPENCODE_CONFIG", "OPENCODE_CONFIG_DIR", "OPENCODE_TEST_HOME"}
var geminiPolicyPathKeys = []string{"GEMINI_CLI_SYSTEM_SETTINGS_PATH", "GEMINI_CLI_SYSTEM_DEFAULTS_PATH"}

// This allowlist contains paths, never API keys, tokens, headers, or arbitrary
// inherited variables. Presence is separate from value so empty stays empty.
var environmentPathKeys = slices.Concat([]string{
	"HOME", "USERPROFILE", "CAAM_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
	"XDG_CACHE_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR", "APPDATA", "LOCALAPPDATA",
	"HOMEDRIVE", "HOMEPATH", "CODEX_HOME", "CODEX_SQLITE_HOME", "CLAUDE_CONFIG_DIR",
	"CLAUDE_SECURESTORAGE_CONFIG_DIR", "GEMINI_HOME", "GEMINI_CLI_HOME",
	"CURSOR_CONFIG_DIR", "GROK_HOME", "CLOUDSDK_CONFIG", "GOOGLE_APPLICATION_CREDENTIALS",
}, openCodePathKeys, geminiPolicyPathKeys)

type environmentPathValue struct {
	Present bool   `json:"present"`
	Value   string `json:"value,omitempty"`
}

type environmentContext struct {
	Version   int                             `json:"version"`
	Tool      string                          `json:"tool"`
	Profile   string                          `json:"profile"`
	Store     string                          `json:"store"`
	Directory string                          `json:"directory"`
	Paths     map[string]environmentPathValue `json:"paths"`
	Keys      []string                        `json:"keys"`
	// Nil restores absence. Older selections did not set the storage flag.
	AgyFileStorage *string `json:"agy_file_storage,omitempty"`
}

// Save only recognized non-secret selector values in shell context. The raw
// spelling is restored, including the difference between empty and absent.
func validAgyStorageFlag(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "0", "1", "false", "true", "no", "yes", "off", "on":
		return true
	}
	return false
}

func environmentAssignmentKey(key string) bool {
	if key == provider.AgyFileStorageEnv || slices.Contains(environmentPathKeys, key) {
		return true
	}
	// Only names are recorded for these assignments; their values can contain
	// secrets. Clearing a selection must never serialize an old credential.
	switch key {
	case "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "CODEX_API_KEY", "CURSOR_API_KEY", "OPENAI_BASE_URL", "GEMINI_API_KEY", "GOOGLE_API_KEY",
		"GOOGLE_GENAI_USE_VERTEXAI", "GOOGLE_GENAI_USE_GCA", "GOOGLE_CLOUD_PROJECT",
		"GOOGLE_CLOUD_PROJECT_ID", "GOOGLE_CLOUD_LOCATION", "GCLOUD_PROJECT", "CLOUDSDK_CORE_PROJECT",
		"GOOGLE_CLOUD_QUOTA_PROJECT", "GOOGLE_CLOUD_ACCESS_TOKEN", "GOOGLE_GEMINI_BASE_URL",
		"GOOGLE_VERTEX_BASE_URL", "CODE_ASSIST_ENDPOINT", "GEMINI_CLI_CUSTOM_HEADERS",
		"GEMINI_API_KEY_AUTH_MECHANISM", "GEMINI_FORCE_ENCRYPTED_FILE_STORAGE", "CLOUD_SHELL",
		"GEMINI_CLI_USE_COMPUTE_ADC":
		return true
	}
	return false
}

func validEnvironmentContext(scope *environmentContext) bool {
	if scope.Version != environmentContextVersion || !filepath.IsAbs(scope.Store) || !filepath.IsAbs(scope.Directory) ||
		strings.ContainsRune(scope.Store+scope.Directory, '\x00') || len(scope.Paths) != len(environmentPathKeys) ||
		scope.Profile == "" || scope.Profile == "." || scope.Profile == ".." {
		return false
	}
	switch scope.Tool {
	case "codex", "claude", "gemini", "agy", "grok", "opencode", "cursor":
	default:
		return false
	}
	for _, r := range scope.Profile {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.@+-", r) {
			return false
		}
	}
	for _, key := range environmentPathKeys {
		value, ok := scope.Paths[key]
		if !ok || (!value.Present && value.Value != "") || strings.ContainsRune(value.Value, '\x00') {
			return false
		}
	}
	seen := make(map[string]bool)
	for _, key := range scope.Keys {
		if !environmentAssignmentKey(key) || seen[key] {
			return false
		}
		seen[key] = true
	}
	return scope.AgyFileStorage == nil || seen[provider.AgyFileStorageEnv] && validAgyStorageFlag(*scope.AgyFileStorage)
}

func readEnvironmentContext() (*environmentContext, error) {
	raw, present := os.LookupEnv(environmentContextKey)
	if !present {
		return nil, nil
	}
	invalid := fmt.Errorf("invalid CAAM_ENV_CONTEXT; no environment changes were emitted")
	if len(raw) == 0 || len(raw) > maxEnvironmentContextBytes {
		return nil, invalid
	}
	var scope environmentContext
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&scope); err != nil {
		return nil, invalid // Decoder errors can include untrusted secret values.
	}
	// Older selections never touched these paths. Capture their live values
	// before a new selection can clear them in an already active shell.
	if scope.Version >= 1 && scope.Version < environmentContextVersion {
		missing := geminiPolicyPathKeys
		if scope.Version < 3 {
			missing = slices.Concat(openCodePathKeys, missing)
		}
		if scope.Version == 1 {
			missing = append([]string{"CODEX_SQLITE_HOME"}, missing...)
		}
		if len(scope.Paths) != len(environmentPathKeys)-len(missing) {
			return nil, invalid
		}
		for _, key := range missing {
			if _, recorded := scope.Paths[key]; recorded || slices.Contains(scope.Keys, key) {
				return nil, invalid
			}
			value, present := os.LookupEnv(key)
			scope.Paths[key] = environmentPathValue{Present: present, Value: value}
		}
		scope.Version = environmentContextVersion
	}
	if !validEnvironmentContext(&scope) {
		return nil, invalid
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, invalid
	}
	return &scope, nil
}

func captureEnvironmentContext() (*environmentContext, error) {
	store, err := filepath.Abs(profileStore.ProfilePath("", ""))
	if err != nil {
		return nil, fmt.Errorf("cannot resolve the original profile store")
	}
	directory, err := os.Getwd()
	if err != nil {
		return nil, fmt.Errorf("cannot resolve the original working directory")
	}
	scope := &environmentContext{Version: environmentContextVersion, Store: store, Directory: directory, Paths: make(map[string]environmentPathValue)}
	for _, key := range environmentPathKeys {
		value, present := os.LookupEnv(key)
		scope.Paths[key] = environmentPathValue{Present: present, Value: value}
	}
	return scope, nil
}

// Origin lookup is confined to this command process. Shell/JSON output still
// restores the literal original values, including relative or empty paths.
func enterEnvironmentOrigin(scope *environmentContext) (func(), error) {
	if scope == nil {
		return func() {}, nil
	}
	before := make(map[string]environmentPathValue)
	for _, key := range environmentPathKeys {
		value, present := os.LookupEnv(key)
		before[key] = environmentPathValue{Present: present, Value: value}
	}
	restore := func() {
		for key, value := range before {
			if value.Present {
				_ = os.Setenv(key, value.Value)
			} else {
				_ = os.Unsetenv(key)
			}
		}
	}
	for _, key := range environmentPathKeys {
		value := scope.Paths[key]
		var err error
		if value.Present {
			path := value.Value
			if path != "" && key != "HOMEDRIVE" && key != "HOMEPATH" && !filepath.IsAbs(path) {
				path = filepath.Join(scope.Directory, path)
			}
			err = os.Setenv(key, path)
		} else {
			err = os.Unsetenv(key)
		}
		if err != nil {
			restore()
			return nil, fmt.Errorf("cannot select the original environment paths")
		}
	}
	return restore, nil
}

func (scope *environmentContext) restoreChanges() provider.EnvironmentChanges {
	changes := provider.EnvironmentChanges{Set: make(map[string]string), Unset: []string{}}
	for _, key := range scope.Keys {
		if key == provider.AgyFileStorageEnv && scope.AgyFileStorage != nil {
			changes.Set[key] = *scope.AgyFileStorage
		} else if value, path := scope.Paths[key]; path && value.Present {
			changes.Set[key] = value.Value
		} else {
			changes.Unset = append(changes.Unset, key)
		}
	}
	sort.Strings(changes.Unset)
	return changes
}

func (scope *environmentContext) selectProfile(tool, name string, next provider.EnvironmentChanges) (provider.EnvironmentChanges, error) {
	changes := scope.restoreChanges()
	keys := make(map[string]bool)
	for _, key := range scope.Keys {
		keys[key] = true // Keep recovery possible if restoring an old assignment fails.
	}
	for _, key := range next.Unset {
		delete(changes.Set, key)
		changes.Unset = append(changes.Unset, key)
		if slices.Contains(environmentPathKeys, key) {
			keys[key] = true
		}
	}
	for key, value := range next.Set {
		if key == provider.AgyFileStorageEnv {
			if tool != "agy" || value != "1" {
				return provider.EnvironmentChanges{}, fmt.Errorf("unexpected Antigravity storage selector")
			}
			if !keys[key] {
				if original, present := os.LookupEnv(key); present {
					if !validAgyStorageFlag(original) {
						return provider.EnvironmentChanges{}, fmt.Errorf("cannot preserve %s in shell context: expected a boolean value", key)
					}
					scope.AgyFileStorage = &original
				}
			}
		}
		if !environmentAssignmentKey(key) {
			return provider.EnvironmentChanges{}, fmt.Errorf("profile returned an unsupported environment assignment")
		}
		changes.Set[key] = value
		keys[key] = true
	}
	scope.Tool, scope.Profile = tool, name
	scope.Keys = make([]string, 0, len(keys))
	for key := range keys {
		scope.Keys = append(scope.Keys, key)
	}
	sort.Strings(scope.Keys)
	if !validEnvironmentContext(scope) {
		return provider.EnvironmentChanges{}, fmt.Errorf("cannot record the profile environment context")
	}
	encoded, err := json.Marshal(scope)
	if err != nil || len(encoded) > maxEnvironmentContextBytes {
		return provider.EnvironmentChanges{}, fmt.Errorf("profile environment context exceeds its size limit")
	}
	changes.Set[environmentContextKey] = string(encoded)
	changes.Unset = slices.DeleteFunc(changes.Unset, func(key string) bool {
		_, assigned := changes.Set[key]
		return assigned
	})
	sort.Strings(changes.Unset)
	changes.Unset = slices.Compact(changes.Unset)
	return changes, nil
}

// writeEnvironmentChanges renders the complete isolation policy, including
// removals. Assignment-only output would leave ambient credentials active in
// shell wrappers even though MergeEnvironment removes them for direct launches.
func writeEnvironmentChanges(out io.Writer, changes provider.EnvironmentChanges, exportPrefix string, fishMode bool) error {
	var commands []string
	context, tracked := changes.Set[environmentContextKey]
	tracked = tracked || slices.Contains(changes.Unset, environmentContextKey)
	if context != "" {
		// Record recovery before changing even the first path or credential.
		if fishMode {
			commands = append(commands, fmt.Sprintf("set -gx %s %s", environmentContextKey, fishQuote(context)))
		} else {
			commands = append(commands, fmt.Sprintf("%s %s=%s", exportPrefix, environmentContextKey, shellQuote(context)))
		}
	}
	unsets := append([]string(nil), changes.Unset...)
	sort.Strings(unsets)
	clearContext := false
	for i, k := range unsets {
		if k == environmentContextKey {
			clearContext = true
			continue
		}
		if i > 0 && unsets[i-1] == k {
			continue
		}
		if fishMode && tracked {
			// Erasing an absent Fish variable returns false. Treat absence as
			// success while retaining real removal failures in the chain.
			commands = append(commands, fmt.Sprintf("if set -q %s\nset -e %s\nelse\ntrue\nend", k, k))
		} else if fishMode {
			commands = append(commands, fmt.Sprintf("set -e %s", k))
		} else {
			commands = append(commands, fmt.Sprintf("unset %s", k))
		}
	}
	keys := make([]string, 0, len(changes.Set))
	for k := range changes.Set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if k == environmentContextKey {
			continue
		}
		if fishMode {
			commands = append(commands, fmt.Sprintf("set -gx %s %s", k, fishQuote(changes.Set[k])))
		} else {
			commands = append(commands, fmt.Sprintf("%s %s=%s", exportPrefix, k, shellQuote(changes.Set[k])))
		}
	}
	if clearContext {
		if fishMode {
			commands = append(commands, "set -e "+environmentContextKey)
		} else {
			commands = append(commands, "unset "+environmentContextKey)
		}
	}
	if len(commands) == 0 {
		return nil
	}
	separator := "\n"
	if fishMode && tracked {
		separator = "\nand "
	} else if !fishMode {
		// A readonly ambient credential or HOME must make eval fail rather
		// than let a later successful assignment hide the isolation failure.
		separator = " &&\n"
	}
	script := strings.Join(commands, separator) + "\n"
	n, err := io.WriteString(out, script)
	if err == nil && n != len(script) {
		return io.ErrShortWrite
	}
	return err
}

// isEnvironmentExport also covers shallow exports so root initialization cannot
// migrate stores or mirror host credentials during a read-only inspection.
func isEnvironmentExport(cmd *cobra.Command) bool {
	if cmd.Name() == "env" {
		return true
	}
	if isProfileShell(cmd) {
		print, _ := cmd.Flags().GetBool("print")
		return print
	}
	printEnv, _ := cmd.Flags().GetBool("print-env")
	return cmd.Name() == "shallow-spawn" && printEnv
}

func isProfileShell(cmd *cobra.Command) bool {
	return cmd.Name() == "shell" && cmd.Parent() != nil && cmd.Parent().Name() == "profile"
}

// profileShellPlan contains explicit provider environment changes. As with
// `caam env`, an API-key profile can explicitly export its saved key. Never copy
// the inherited environment into a preview: it can contain unrelated secrets.
type profileShellPlan struct {
	Shell       string                      `json:"shell"`
	Args        []string                    `json:"args"`
	Environment provider.EnvironmentChanges `json:"environment"`
}

func newProfileShellCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:          "shell <tool> <profile> [-- shell-args...]",
		Short:        "Open a shell in an isolated profile's environment",
		SilenceUsage: true,
		Long: `Start a shell with the same profile paths and credential filtering as caam env.
The current directory and terminal are preserved. Run the selected tool normally
inside the shell, then exit to return to your original environment.

The shell is $SHELL (or /bin/sh on Unix, %COMSPEC% on Windows); --shell selects
one executable, without interpreting it as a command string. Arguments after --
are passed literally, so scripts can use the shell's own -c or -Command option.

CAAM does not prepare, refresh, lock, or rewrite this profile. The shell and the
commands you run can write their normal state. Normal shell startup files can
change credentials or install wrappers; --no-rc skips user startup files for
bash, zsh, and fish, and clears BASH_ENV, ENV, and ZDOTDIR. Zsh still reads its
system zshenv. Other shells are refused with --no-rc.

--print emits a quoted POSIX subshell command for review or eval; --json emits
the shell, arguments, and environment changes without launching anything.
Previews never print inherited credentials. --print requires a POSIX caller;
use --json from native Windows shells.

Examples:
  caam profile shell claude work --shell bash --no-rc
  caam profile shell codex work --shell bash --no-rc -- -c 'codex exec "$1"' caam 'fix the tests'
  caam profile shell gemini personal --json
  caam profile shell codex work --shell bash --no-rc --print`,
		Args: func(cmd *cobra.Command, args []string) error {
			err := cobra.MinimumNArgs(2)(cmd, args)
			if err == nil && ((len(args) > 2 && cmd.ArgsLenAtDash() != 2) || (cmd.ArgsLenAtDash() >= 0 && cmd.ArgsLenAtDash() != 2)) {
				err = fmt.Errorf("pass shell arguments after --, following the tool and profile")
			}
			print, _ := cmd.Flags().GetBool("print")
			asJSON, _ := cmd.Flags().GetBool("json")
			if err == nil && print && asJSON {
				// Validate here, before Cobra's flag-group gate, so a failed
				// preview can never turn into a successful empty eval.
				err = fmt.Errorf("--print and --json cannot be combined")
			}
			if err != nil {
				profileShellEvalFailure(cmd)
			}
			return err
		},
		RunE: runProfileShell,
	}
	cmd.Flags().String("shell", "", "shell executable (default: SHELL, or the platform shell)")
	cmd.Flags().Bool("no-rc", false, "skip user startup files for bash, zsh, or fish")
	cmd.Flags().Bool("print", false, "print a POSIX subshell launch without executing it")
	cmd.Flags().Bool("json", false, "print the launch plan as JSON without executing it")
	cmd.MarkFlagsMutuallyExclusive("print", "json")
	// Parsing may fail before a later --print is seen. The shared export
	// handler makes those failures evaluable too, unless JSON was selected.
	cmd.SetFlagErrorFunc(environmentFlagError)
	return cmd
}

func profileShellEvalFailure(cmd *cobra.Command) {
	if print, _ := cmd.Flags().GetBool("print"); print {
		cmd.SilenceUsage = true
		// --print takes precedence for invalid mixed-format requests: empty
		// output would make eval succeed even though no shell was launched.
		fmt.Fprintln(cmd.OutOrStdout(), "false  # caam: failed to resolve profile shell — see error on stderr above")
	}
}

func runProfileShell(cmd *cobra.Command, args []string) (runErr error) {
	defer func() {
		if runErr != nil {
			profileShellEvalFailure(cmd)
		}
	}()
	if err := cmd.Context().Err(); err != nil {
		return err
	}
	tool, name := strings.ToLower(args[0]), args[1]
	prov, ok := registry.Get(tool)
	if !ok {
		return fmt.Errorf("unknown provider: %s (supported: %s)", tool, supportedToolsList())
	}
	prof, err := profileStore.Load(tool, name)
	if err != nil {
		cmd.SilenceUsage = true
		return isolatedProfileLoadError(tool, name, err)
	}
	changes, err := provider.ProfileEnvironment(cmd.Context(), prov, prof)
	if err != nil {
		return fmt.Errorf("get profile environment: %w", err)
	}
	shell, _ := cmd.Flags().GetString("shell")
	if cmd.Flags().Changed("shell") && strings.TrimSpace(shell) == "" {
		return fmt.Errorf("--shell requires an executable")
	}
	if shell == "" {
		shell = os.Getenv("SHELL")
		if shell == "" {
			shell = "/bin/sh"
			if runtime.GOOS == "windows" {
				shell = os.Getenv("COMSPEC")
				if shell == "" {
					shell = "cmd.exe"
				}
			}
		}
	}
	shell, err = exec.LookPath(shell)
	if err != nil {
		return fmt.Errorf("find shell executable: %w", err)
	}
	shell, err = filepath.Abs(shell)
	if err != nil {
		return fmt.Errorf("resolve shell executable: %w", err)
	}
	changes.Set["SHELL"] = shell
	plan := profileShellPlan{Shell: shell, Args: []string{}, Environment: changes}
	noRC, _ := cmd.Flags().GetBool("no-rc")
	if noRC {
		switch strings.TrimSuffix(strings.ToLower(filepath.Base(shell)), ".exe") {
		case "bash":
			plan.Args = append(plan.Args, "--noprofile", "--norc")
		case "zsh":
			plan.Args = append(plan.Args, "-f")
		case "fish":
			plan.Args = append(plan.Args, "--no-config")
		default:
			return fmt.Errorf("--no-rc supports bash, zsh, and fish; select one with --shell")
		}
		plan.Environment.Unset = append(plan.Environment.Unset, "BASH_ENV", "ENV", "ZDOTDIR")
		sort.Strings(plan.Environment.Unset)
	}
	plan.Args = append(plan.Args, args[2:]...)
	if err := plan.Environment.CheckUnchanged(cmd.Context()); err != nil {
		return fmt.Errorf("profile environment changed before preparing shell: %w", err)
	}
	if asJSON, _ := cmd.Flags().GetBool("json"); asJSON {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(plan)
	}
	if print, _ := cmd.Flags().GetBool("print"); print {
		return printProfileShell(cmd.OutOrStdout(), plan)
	}

	child := exec.CommandContext(cmd.Context(), plan.Shell, plan.Args...)
	child.Env = provider.MergeEnvironment(os.Environ(), plan.Environment, nil)
	child.Stdin, child.Stdout, child.Stderr = cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr()
	// Bound pipe draining when cancellation kills a shell whose children still
	// hold an inherited output descriptor (e.g. a piped automation invocation).
	child.WaitDelay = 2 * time.Second
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	if err := plan.Environment.CheckUnchanged(cmd.Context()); err != nil {
		return fmt.Errorf("profile environment changed before starting shell: %w", err)
	}
	if err := child.Start(); err != nil {
		return fmt.Errorf("start profile shell: %w", err)
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case sig := <-signals:
				// Start has completed, so Process is immutable here.
				_ = child.Process.Signal(sig)
			case <-done:
				return
			}
		}
	}()
	err = child.Wait()
	if contextErr := cmd.Context().Err(); contextErr != nil {
		return contextErr
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		code := exitErr.ExitCode()
		if status, ok := exitErr.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			code = 128 + int(status.Signal())
		}
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		return &caamexec.ExitCodeError{Code: code}
	}
	if err != nil {
		return fmt.Errorf("wait for profile shell: %w", err)
	}
	return nil
}

// printProfileShell scopes exports to a subshell, so evaluating the plan cannot
// change the caller's profile. Quote every argument, including empty strings,
// rather than parsing user-supplied shell expressions in CAAM.
func printProfileShell(out io.Writer, plan profileShellPlan) error {
	var environment bytes.Buffer
	if err := writeEnvironmentChanges(&environment, plan.Environment, "export", false); err != nil {
		return err
	}
	var script bytes.Buffer
	script.WriteString("(\n")
	if environment.Len() > 0 {
		script.WriteString(strings.TrimSuffix(environment.String(), "\n"))
		script.WriteString(" &&\n")
	}
	script.WriteString("exec ")
	for i, word := range append([]string{plan.Shell}, plan.Args...) {
		if i > 0 {
			script.WriteByte(' ')
		}
		script.WriteString("'" + strings.ReplaceAll(word, "'", "'\"'\"'") + "'")
	}
	script.WriteString("\n)\n")
	n, err := out.Write(script.Bytes())
	if err == nil && n != script.Len() {
		return io.ErrShortWrite
	}
	return err
}

// emitEvalFailure prints a shell command that makes `eval "$(caam env ...)"`
// fail loudly instead of silently succeeding. Command substitution discards the
// child process's exit status, so an empty stdout on error is indistinguishable
// from `eval ""` (a no-op that returns 0) — which silently leaves the parent
// shell's HOME/CLAUDE_CONFIG_DIR/etc. in place and defeats profile isolation
// (issue #58). Emitting `false` (portable across bash/zsh/fish) propagates a
// non-zero status through the eval. The human-readable cause is still written
// to stderr by cobra. This mirrors how direnv/asdf/nvm behave at this boundary.
func emitEvalFailure(cmd *cobra.Command) {
	// Cobra prints usage through the root output writer; keep it out of both
	// evaluable shell output and data-only JSON errors.
	cmd.SilenceUsage = true
	if jsonOutput, _ := cmd.Flags().GetBool("json"); jsonOutput {
		return
	}
	fmt.Fprintln(cmd.OutOrStdout(), "false  # caam: failed to resolve profile environment — see error on stderr above")
}

// Flag parsing happens before Args and RunE. A parse error must also make eval
// fail, even when an invalid flag prevented a later --print-env from parsing.
func environmentFlagError(cmd *cobra.Command, err error) error {
	emitEvalFailure(cmd)
	return err
}

func init() {
	rootCmd.AddCommand(envCmd)
	profileCmd.AddCommand(newProfileShellCommand())
	envCmd.SetFlagErrorFunc(environmentFlagError)
	envCmd.Flags().Bool("unset", false, "restore paths from the matching tracked environment")
	envCmd.Flags().String("export-prefix", "export", "export syntax prefix (default: export)")
	envCmd.Flags().Bool("fish", false, "use fish shell syntax")
	envCmd.Flags().Bool("json", false, "print environment changes as JSON without shell commands")
}
