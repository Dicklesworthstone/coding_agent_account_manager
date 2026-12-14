package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/exec"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/opencode"
	"github.com/spf13/cobra"
)

func TestExecOpenCodeUsesManagedSessionAndCallerContext(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX native executable fixture")
	}
	for _, canceled := range []bool{false, true} {
		t.Run(fmt.Sprintf("canceled=%v", canceled), func(t *testing.T) {
			previousStore, previousRegistry, previousRunner := profileStore, registry, runner
			t.Cleanup(func() { profileStore, registry, runner = previousStore, previousRegistry, previousRunner })
			profileStore = profile.NewStore(t.TempDir())
			registry = provider.NewRegistry()
			registry.Register(opencode.New())
			runner = exec.NewRunner(registry)
			prof, err := profileStore.Create("opencode", "work", "api-key")
			if err != nil {
				t.Fatal(err)
			}
			bin, marker := t.TempDir(), filepath.Join(t.TempDir(), "native-args")
			script := `#!/bin/sh
set -eu
test -f "$HOME/../.lock"
printf '%s\n' "$@" > "$CAAM_TEST_EXEC_ARGS"
`
			if err := os.WriteFile(filepath.Join(bin, "opencode"), []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Setenv("CAAM_OPENCODE_LEGACY", "")
			t.Setenv("CAAM_TEST_EXEC_ARGS", marker)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if canceled {
				cancel()
			}
			command := &cobra.Command{}
			command.Flags().Bool("no-lock", false, "")
			command.SetContext(ctx)
			err = execCmd.RunE(command, []string{"opencode", prof.Name, "run", "literal prompt", ""})
			if canceled {
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("exec ignored caller cancellation: %v", err)
				}
				if _, err := os.Stat(marker); !os.IsNotExist(err) {
					t.Fatal("canceled exec launched the native child")
				}
			} else if data, readErr := os.ReadFile(marker); err != nil || readErr != nil || string(data) != "--standalone\nrun\nliteral prompt\n\n" {
				t.Fatalf("native session arguments changed: %q, run=%v read=%v", data, err, readErr)
			}
			if _, err := os.Stat(prof.LockPath()); !os.IsNotExist(err) {
				t.Fatal("exec left its profile session reserved")
			}
		})
	}
}

// TestExitCode verifies issue #36: a wrapped tool's real exit code is propagated
// to the process exit code, instead of being flattened to 1.
func TestExitCode(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"nil error", nil, 0},
		{"exit code 127", &exec.ExitCodeError{Code: 127}, 127},
		{"exit code 0 falls back to 1", &exec.ExitCodeError{Code: 0}, 1},
		{"wrapped exit code", fmt.Errorf("run: %w", &exec.ExitCodeError{Code: 42}), 42},
		{"generic error", errors.New("boom"), 1},
	}
	for _, tc := range cases {
		if got := ExitCode(tc.err); got != tc.want {
			t.Errorf("%s: ExitCode = %d, want %d", tc.name, got, tc.want)
		}
	}
}

// TestNonInteractiveExecExample verifies the per-tool non-interactive hint shown
// when an interactive session fails because stdin is not a TTY (issue #36).
func TestNonInteractiveExecExample(t *testing.T) {
	cases := []struct {
		tool    string
		profile string
		args    []string
		want    string
	}{
		{"codex", "me", []string{"PING"}, `caam exec codex me -- exec PING`},
		{"codex", "me", []string{"exec", "PING"}, `caam exec codex me -- exec PING`},
		{"codex", "me", []string{"e", "PING"}, `caam exec codex me -- e PING`},
		{"claude", "home", []string{"fix bug"}, `caam exec claude home -- -p "fix bug"`},
		{"gemini", "g", nil, `caam exec gemini g -- -p`},
		{"agy", "a", []string{"hello"}, `caam exec agy a -- -p hello`},
		{"unknown", "x", []string{"y"}, `caam exec unknown x -- <non-interactive flag> y`},
	}
	for _, tc := range cases {
		got := nonInteractiveExecExample(tc.tool, tc.profile, tc.args)
		if got != tc.want {
			t.Errorf("nonInteractiveExecExample(%q,%q,%v) = %q, want %q", tc.tool, tc.profile, tc.args, got, tc.want)
		}
	}
}
