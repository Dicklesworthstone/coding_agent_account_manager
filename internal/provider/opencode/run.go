package opencode

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
)

// RunOptions starts a private native server in the caller's project. The
// Accounts instance supplies the captured native or isolated environment.
type RunOptions struct {
	Args     []string
	WorkDir  string
	Stdin    io.Reader
	Stdout   io.Writer
	Stderr   io.Writer
	Expected *Account
}

type RunResult struct {
	Started  bool
	ExitCode int
}

// PrepareRunCommand gives ordinary isolated execution (including profile-bound
// shell wrappers) the same private-server lifetime as caam run. Checking the
// prepared child environment preserves an explicit legacy-client override.
func (p *Provider) PrepareRunCommand(ctx context.Context, cmd *exec.Cmd) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if cmd == nil || len(cmd.Args) == 0 {
		return errors.New("missing OpenCode command")
	}
	for _, entry := range cmd.Environ() {
		key, value, _ := strings.Cut(entry, "=")
		if (key == "CAAM_OPENCODE_LEGACY" || runtime.GOOS == "windows" && strings.EqualFold(key, "CAAM_OPENCODE_LEGACY")) && value == "1" {
			return nil
		}
	}
	args, err := RunArgs(cmd.Args[1:])
	if err != nil {
		return err
	}
	cmd.Args = append([]string{cmd.Args[0]}, args...)
	configureRunCancellation(cmd)
	return nil
}

var _ provider.RunCommandPreparer = (*Provider)(nil)

// RunArgs ensures a managed launch cannot attach to a service with a different
// database or cached login. Tokens following -- are literal native input.
func RunArgs(args []string) ([]string, error) {
	for i, arg := range args {
		if arg == "--" {
			break
		}
		name, value, hasValue := strings.Cut(arg, "=")
		switch name {
		case "--server", "--attach", "--no-standalone":
			return nil, errors.New("managed OpenCode runs require a private server; omit server attachment options")
		case "--standalone":
			if !hasValue && i+1 < len(args) {
				if _, ok := nativeBooleanValue(args[i+1]); ok {
					value, hasValue = args[i+1], true
				}
			}
			if enabled, ok := nativeBooleanValue(value); hasValue && (!ok || !enabled) {
				return nil, errors.New("managed OpenCode runs require standalone mode")
			}
		}
	}
	if _, _, err := RunCommand(args); err != nil {
		return nil, err
	}
	return append([]string{"--standalone"}, args...), nil
}

// nativeBooleanValue matches Effect CLI's boolean literals, including the
// optional separate values accepted after a native boolean flag.
func nativeBooleanValue(value string) (enabled, ok bool) {
	switch value {
	case "true", "yes", "on", "1", "y":
		return true, true
	case "false", "no", "off", "0", "n":
		return false, true
	default:
		return false, false
	}
}

// RunCommand recognizes native session commands even when global flags come
// first. Unknown leading options are refused because guessing their arity can
// mistake a persistent service command for a project directory or prompt.
// Native run/mini flags and prompt arguments remain unchanged.
func RunCommand(args []string) (command string, index int, err error) {
	boolFlags := map[string]bool{
		"--help": true, "-h": true, "--version": true, "-v": true, "--wizard": true,
		"--print-logs": true, "--standalone": true, "--auto": true, "--yolo": true,
		"--dangerously-skip-permissions": true, "--continue": true, "-c": true, "--no-plugins": true,
	}
	valueFlags := map[string]bool{
		"--completions": true, "--log-level": true, "--session": true, "-s": true, "--prompt": true, "-p": true,
	}
	directory := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			return "", -1, nil
		}
		name, value, hasValue := strings.Cut(arg, "=")
		if valueFlags[name] {
			if !hasValue {
				i++
				if i == len(args) {
					return "", -1, errors.New("OpenCode leading option requires a value")
				}
			}
			continue
		}
		boolean := boolFlags[name] || strings.HasPrefix(name, "--no-") && boolFlags["--"+strings.TrimPrefix(name, "--no-")]
		if boolean {
			if !hasValue && i+1 < len(args) {
				if _, ok := nativeBooleanValue(args[i+1]); ok {
					i++
					value, hasValue = args[i], true
				}
			}
			enabled, valid := nativeBooleanValue(value)
			if name == "--no-standalone" || name == "--standalone" && hasValue && (!valid || !enabled) {
				return "", -1, errors.New("managed OpenCode runs require standalone mode")
			}
			continue
		}
		if strings.HasPrefix(arg, "-") {
			return "", -1, errors.New("unsupported leading OpenCode option; put run or mini before native session options")
		}
		switch arg {
		case "run", "mini":
			if directory {
				return "", -1, errors.New("put the OpenCode session command before its arguments")
			}
			return arg, i, nil
		case "attach", "serve", "service", "acp", "auth", "login", "logout", "session", "models", "mcp", "plugin", "stats", "pair", "reload", "machine", "api", "debug", "upgrade", "update", "uninstall":
			return "", -1, errors.New("CAAM manages OpenCode interactive or headless sessions; use its account commands or OpenCode directly for management and persistent servers")
		default:
			// Keep bare relative project directories usable, while continuing
			// to reject a management subcommand later in the argument list.
			directory = true
		}
	}
	return "", -1, nil
}

// Run joins the private native child before returning. It never reads legacy
// auth.json, copies a database, or changes the selected account itself.
func (a *Accounts) Run(ctx context.Context, opts RunOptions) (RunResult, error) {
	result := RunResult{ExitCode: 1}
	args, err := RunArgs(opts.Args)
	if err != nil {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if opts.Expected != nil {
		rows, err := a.List(ctx)
		if err != nil {
			return result, err
		}
		found := false
		for _, row := range rows {
			if row == *opts.Expected && row.Active {
				found = true
				break
			}
		}
		if !found {
			return result, ErrSelectionChanged
		}
	}
	if err := a.check(); err != nil {
		return result, err
	}
	cmd := exec.CommandContext(ctx, a.binary, args...)
	cmd.Dir, cmd.Env = opts.WorkDir, a.env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = opts.Stdin, opts.Stdout, opts.Stderr
	configureRunCancellation(cmd)
	if err := cmd.Start(); err != nil {
		return result, fmt.Errorf("start OpenCode: %w", err)
	}
	result.Started = true
	err = cmd.Wait()
	if checkErr := a.check(); checkErr != nil {
		return result, errors.Join(checkErr, ctx.Err())
	}
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	if err == nil {
		result.ExitCode = 0
		return result, nil
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		return result, fmt.Errorf("wait for OpenCode: %w", err)
	}
	result.ExitCode = exitErr.ExitCode()
	if status, ok := exitErr.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		result.ExitCode = 128 + int(status.Signal())
	}
	if result.ExitCode < 1 {
		result.ExitCode = 1
	}
	return result, nil
}

func configureRunCancellation(cmd *exec.Cmd) {
	// The standalone server owns a stdin lease held by its native client.
	// SIGTERM lets OpenCode cancel work and await its private server's exit
	// (including its three-second forced cleanup). SIGKILL skips that join,
	// and a process-group kill misses the Rust server's detached session.
	cmd.Cancel = func() error {
		err := cmd.Process.Signal(syscall.SIGTERM)
		if err == nil || errors.Is(err, os.ErrProcessDone) {
			return err
		}
		return cmd.Process.Kill() // Platforms without process signal support.
	}
	cmd.WaitDelay = 8 * time.Second
}

// CooldownScope keeps V2 account IDs separate from legacy vault names and
// accounts in other databases. It contains no credentials or raw paths.
func (a *Accounts) CooldownScope(integration string) string {
	paths := make(map[string]string)
	for _, entry := range a.env {
		key, value, _ := strings.Cut(entry, "=")
		paths[strings.ToUpper(key)] = value
	}
	hash := sha256.New()
	for _, key := range []string{"HOME", "XDG_DATA_HOME", "OPENCODE_DB", "OPENCODE_TEST_HOME"} {
		fmt.Fprintf(hash, "%s\x00%s\x00", key, paths[key])
	}
	return "opencode-v2/" + hex.EncodeToString(hash.Sum(nil)) + "/" + integration
}
