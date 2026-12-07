package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/codexd"
	"github.com/spf13/cobra"
)

// checkCodexDaemon must never warn for non-codex tools, regardless of what is
// running on the host (claude/gemini swap different files and have no shared
// in-process daemon model here).
func TestCheckCodexDaemon_SkipsNonCodexTools(t *testing.T) {
	for _, tool := range []string{"claude", "gemini", "agy", "CLAUDE", ""} {
		w := checkCodexDaemon(authfile.AuthFileSet{Tool: tool}, false)
		if w.Detected {
			t.Errorf("tool %q: expected no detection for non-codex tool, got %+v", tool, w)
		}
		if w.Message != "" {
			t.Errorf("tool %q: expected empty message, got %q", tool, w.Message)
		}
	}
}

func TestAccountSwitchReloadsOnlyItsCodexDaemons(t *testing.T) {
	for _, command := range []string{"activate", "next"} {
		t.Run(command, func(t *testing.T) {
			_, cleanup := setupNextTestEnv(t)
			t.Cleanup(cleanup)
			switched := os.Getenv("CODEX_HOME")
			createTestProfiles(t, map[string]string{"a": "a", "b": "b"})
			writeNativeTestCredential(t, filepath.Join(switched, "auth.json"), `{"access_token":"a"}`)

			// The switch destination is selected by the live file set. The
			// ambient CODEX_HOME and a daemon with unreadable env are unrelated.
			set := authfile.CodexAuthFiles()
			oldFiles := tools["codex"]
			tools["codex"] = func() authfile.AuthFileSet { return set }
			t.Cleanup(func() { tools["codex"] = oldFiles })
			other := t.TempDir()
			t.Setenv("CODEX_HOME", other)

			oldDetect, oldSignal := detectCodexDaemons, signalCodexDaemon
			t.Cleanup(func() { detectCodexDaemons, signalCodexDaemon = oldDetect, oldSignal })
			detectCodexDaemons = func() ([]codexd.Process, bool) {
				return []codexd.Process{
					{PID: 11, EnvKnown: true, CodexHome: switched},
					{PID: 22, EnvKnown: true, CodexHome: other},
					{PID: 33, CodexHome: switched},
				}, true
			}
			var signaled []int
			signalCodexDaemon = func(pid int) error {
				signaled = append(signaled, pid)
				return nil
			}

			warning := checkCodexDaemon(set, false)
			if !slices.Equal(warning.PIDs, []int{11}) || warning.Reloaded || len(signaled) != 0 {
				t.Fatalf("warning = %+v, signaled = %v", warning, signaled)
			}
			if command == "activate" {
				out, err := runActivateJSONCommand(t, "codex", "b", "--reload-daemon")
				if err != nil || out.CodexDaemon == nil || !out.CodexDaemon.Reloaded || !slices.Equal(out.CodexDaemon.PIDs, []int{11}) {
					t.Fatalf("activate returned %+v, %v", out, err)
				}
			} else {
				cmd := &cobra.Command{}
				cmd.Flags().String("algorithm", "round_robin", "")
				cmd.Flags().Bool("reload-daemon", true, "")
				cmd.Flags().Bool("quiet", true, "")
				if err := runNext(cmd, []string{"codex"}); err != nil {
					t.Fatal(err)
				}
			}
			if !slices.Equal(signaled, []int{11}) {
				t.Fatalf("sent reload to %v, want [11]", signaled)
			}
			requireSwitchCredential(t, filepath.Join(switched, "auth.json"), `{"access_token":"b"}`)
		})
	}
}

// printCodexDaemonWarning is a no-op when nothing was detected, and writes a
// "Warning:" line to the supplied writer when a daemon was found.
func TestPrintCodexDaemonWarning(t *testing.T) {
	var buf bytes.Buffer

	// No detection -> nothing written.
	printCodexDaemonWarning(&buf, codexDaemonWarning{})
	if buf.Len() != 0 {
		t.Fatalf("expected no output for empty warning, got %q", buf.String())
	}

	// Detected, not reloaded -> "Warning:" prefix.
	buf.Reset()
	printCodexDaemonWarning(&buf, codexDaemonWarning{
		Detected: true,
		PIDs:     []int{4321},
		Message:  "a Codex daemon (app-server, pid 4321) is running",
	})
	got := buf.String()
	if !strings.HasPrefix(got, "Warning:") {
		t.Fatalf("expected 'Warning:' prefix, got %q", got)
	}
	if !strings.Contains(got, "4321") {
		t.Fatalf("expected pid in message, got %q", got)
	}

	// Reloaded -> "Codex daemon:" prefix (informational, not a warning).
	buf.Reset()
	printCodexDaemonWarning(&buf, codexDaemonWarning{
		Detected: true,
		Reloaded: true,
		Message:  "reloaded Codex daemon",
	})
	if got := buf.String(); !strings.HasPrefix(got, "Codex daemon:") {
		t.Fatalf("expected 'Codex daemon:' prefix when reloaded, got %q", got)
	}
}
