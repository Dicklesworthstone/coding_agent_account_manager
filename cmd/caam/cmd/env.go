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
API-key profiles keep the ambient key inputs supported by their provider.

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

Use --unset to clear the profile's path overrides; this does not restore the
previous environment or credentials removed when the profile was selected.
Use --json to print a data-only object with set and unset fields.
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
		name := args[1]

		prov, ok := registry.Get(tool)
		if !ok {
			return fmt.Errorf("unknown provider: %s (supported: %s)", tool, supportedToolsList())
		}

		prof, err := profileStore.Load(tool, name)
		if err != nil {
			return err
		}

		changes, err := provider.ProfileEnvironment(cmd.Context(), prov, prof)
		if err != nil {
			return fmt.Errorf("get environment: %w", err)
		}
		envVars := changes.Set

		unset, _ := cmd.Flags().GetBool("unset")
		exportPrefix, _ := cmd.Flags().GetString("export-prefix")
		fishMode, _ := cmd.Flags().GetBool("fish")

		// Sort keys for consistent output
		keys := make([]string, 0, len(envVars))
		for k := range envVars {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := cmd.OutOrStdout()
		if unset {
			changes.Set = map[string]string{}
			changes.Unset = keys
		}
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
			fmt.Fprintf(out, "# Environment unset for %s profile '%s'\n", tool, name)
		}

		return nil
	},
}

// writeEnvironmentChanges renders the complete isolation policy, including
// removals. Assignment-only output would leave ambient credentials active in
// shell wrappers even though MergeEnvironment removes them for direct launches.
func writeEnvironmentChanges(out io.Writer, changes provider.EnvironmentChanges, exportPrefix string, fishMode bool) error {
	var commands []string
	unsets := append([]string(nil), changes.Unset...)
	sort.Strings(unsets)
	for i, k := range unsets {
		if i > 0 && unsets[i-1] == k {
			continue
		}
		if fishMode {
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
		if fishMode {
			commands = append(commands, fmt.Sprintf("set -gx %s %s", k, fishQuote(changes.Set[k])))
		} else {
			commands = append(commands, fmt.Sprintf("%s %s=%s", exportPrefix, k, shellQuote(changes.Set[k])))
		}
	}
	if len(commands) == 0 {
		return nil
	}
	separator := "\n"
	if !fishMode {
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
	envCmd.Flags().Bool("unset", false, "print unset commands instead of export")
	envCmd.Flags().String("export-prefix", "export", "export syntax prefix (default: export)")
	envCmd.Flags().Bool("fish", false, "use fish shell syntax")
	envCmd.Flags().Bool("json", false, "print environment changes as JSON without shell commands")
}
