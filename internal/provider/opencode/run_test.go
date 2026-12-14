package opencode

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func fakeOpenCodeRun(t *testing.T, body string) *Accounts {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX test executable")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "opencode")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nset -eu\n"+body), 0700); err != nil {
		t.Fatal(err)
	}
	return &Accounts{binary: bin, home: dir, env: []string{"HOME=" + dir, "PATH=/bin:/usr/bin", "OPENCODE_DB=private.db"}, check: func() error { return nil }}
}

func TestManagedRunUsesCapturedDatabaseProjectAndStreams(t *testing.T) {
	a := fakeOpenCodeRun(t, `
test "$1" = --standalone
test "$2" = run
test "$3" = --model
test "$4" = openai/test
test "$OPENCODE_DB" = private.db
test "$PWD" != "$HOME"
cat
printf 'native diagnostic\n' >&2
`)
	var out, diagnostics bytes.Buffer
	result, err := a.Run(t.Context(), RunOptions{Args: []string{"run", "--model", "openai/test"}, WorkDir: t.TempDir(), Stdin: strings.NewReader("project input"), Stdout: &out, Stderr: &diagnostics})
	if err != nil || !result.Started || result.ExitCode != 0 || out.String() != "project input" || diagnostics.String() != "native diagnostic\n" {
		t.Fatalf("run result=%+v error=%v output=%q diagnostics=%q", result, err, out.String(), diagnostics.String())
	}
}

func TestManagedRunNativeExitAndOwnership(t *testing.T) {
	t.Run("child exit", func(t *testing.T) {
		a := fakeOpenCodeRun(t, "exit 17\n")
		result, err := a.Run(t.Context(), RunOptions{})
		if err != nil || !result.Started || result.ExitCode != 17 {
			t.Fatalf("result=%+v error=%v", result, err)
		}
	})
	t.Run("lease changed", func(t *testing.T) {
		a := fakeOpenCodeRun(t, "exit 0\n")
		checks := 0
		a.check = func() error {
			checks++
			if checks > 1 {
				return ErrSelectionChanged
			}
			return nil
		}
		result, err := a.Run(t.Context(), RunOptions{})
		if !result.Started || !errors.Is(err, ErrSelectionChanged) {
			t.Fatalf("result=%+v error=%v", result, err)
		}
	})
	t.Run("cancellation", func(t *testing.T) {
		a := fakeOpenCodeRun(t, "exec sleep 20\n")
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		started := time.Now()
		result, err := a.Run(ctx, RunOptions{})
		if !result.Started || !errors.Is(err, context.DeadlineExceeded) || time.Since(started) > 3*time.Second {
			t.Fatalf("result=%+v error=%v duration=%v", result, err, time.Since(started))
		}
	})
}

func TestManagedRunRechecksExactAccountBeforeChild(t *testing.T) {
	a := fakeOpenCodeRun(t, `
test "$1" = --standalone
test "$2" = auth
test "$3" = list
printf '[{"id":"openai","connections":[{"type":"credential","id":"replacement","method":"key"}]}]'
`)
	expected := &Account{Integration: "openai", ID: "old", Method: "key", Active: true}
	result, err := a.Run(t.Context(), RunOptions{Args: []string{"run", "prompt"}, Expected: expected})
	if result.Started || !errors.Is(err, ErrSelectionChanged) {
		t.Fatalf("launched changed login: %+v, %v", result, err)
	}
}

func TestManagedRunRejectsForeignServers(t *testing.T) {
	for _, args := range [][]string{
		{"run", "--server", "https://elsewhere.invalid"}, {"--server=http://elsewhere.invalid"},
		{"run", "--attach=http://elsewhere.invalid"}, {"--no-standalone"}, {"--standalone=false"},
		{"attach", "http://elsewhere.invalid"}, {"serve"}, {"service", "start"}, {"acp"},
		{"--print-logs", "service", "start"}, {"--log-level", "debug", "serve"},
		{"--prompt", "run", "service", "start"}, {"--standalone", "false"},
		{"--future-option", "value", "service", "start"}, {"project", "service", "start"},
	} {
		if _, err := RunArgs(args); err == nil {
			t.Fatalf("accepted foreign or persistent service: %q", args)
		}
	}
	args := []string{"run", "--", "--server=http://prompt.invalid"}
	want := append([]string{"--standalone"}, args...)
	got, err := RunArgs(args)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("literal native input changed: %q, %v", got, err)
	}
}

func TestManagedRunRecognizesSessionAfterGlobalOptions(t *testing.T) {
	for _, test := range []struct {
		args    []string
		command string
		index   int
	}{
		{[]string{"--print-logs", "run", "prompt"}, "run", 1},
		{[]string{"--print-logs", "off", "run", "prompt"}, "run", 2},
		{[]string{"--standalone", "yes", "mini"}, "mini", 2},
		{[]string{"--log-level", "debug", "run", "--model", "openai/test", "service"}, "run", 2},
		{[]string{"--log-level=debug", "mini"}, "mini", 1},
		{[]string{"--prompt", "service", "./project"}, "", -1},
		{[]string{"--", "service"}, "", -1},
	} {
		command, index, err := RunCommand(test.args)
		if err != nil || command != test.command || index != test.index {
			t.Fatalf("args=%q command=%q index=%d error=%v", test.args, command, index, err)
		}
		if _, err := RunArgs(test.args); err != nil {
			t.Fatalf("valid session rejected: %q, %v", test.args, err)
		}
	}
}

func TestManagedRunRequiresStandaloneBeforeLiteralInput(t *testing.T) {
	for _, command := range []string{"run", "mini"} {
		t.Run(command, func(t *testing.T) {
			for _, value := range []string{"false", "no", "off", "0", "n"} {
				for _, args := range [][]string{
					{command, "--standalone", value, "prompt"},
					{command, "--standalone=" + value, "prompt"},
					{"--standalone=true", command, "--standalone", value, "--", "literal"},
					{"--standalone", value, command, "prompt"},
				} {
					if _, err := RunArgs(args); err == nil {
						t.Fatalf("accepted disabled standalone mode: %q", args)
					}
				}
			}
			for _, value := range []string{"true", "yes", "on", "1", "y"} {
				for _, args := range [][]string{
					{command, "--standalone", value, "prompt"},
					{command, "--standalone=" + value, "prompt"},
					{"--standalone", value, command, "prompt"},
				} {
					got, err := RunArgs(args)
					want := append([]string{"--standalone"}, args...)
					if err != nil || !reflect.DeepEqual(got, want) {
						t.Fatalf("enabled native input changed: %q, %v", got, err)
					}
				}
			}
			args := []string{command, "--standalone", "--", "--standalone", "false", "--standalone=off", "--no-standalone", "--server=http://prompt.invalid"}
			got, err := RunArgs(args)
			want := append([]string{"--standalone"}, args...)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("literal native input changed: %q, %v", got, err)
			}
		})
	}
}

func TestManagedRunCancellationJoinsNativeServerCleanup(t *testing.T) {
	a := fakeOpenCodeRun(t, `
sleep 20 &
server=$!
cleanup() {
  sleep 0.05
  kill "$server" 2>/dev/null || true
  wait "$server" 2>/dev/null || true
  printf cleaned > "$HOME/cleaned"
  exit 0
}
trap cleanup TERM INT
printf ready > "$HOME/ready"
wait "$server"
`)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := a.Run(ctx, RunOptions{})
		done <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(a.home, "ready")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("native child did not start")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation not propagated: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("native cleanup did not complete")
	}
	if data, err := os.ReadFile(filepath.Join(a.home, "cleaned")); err != nil || string(data) != "cleaned" {
		t.Fatalf("returned before native server shutdown: %q, %v", data, err)
	}
}

func TestManagedRunCooldownScopeSeparatesDatabaseAndIntegration(t *testing.T) {
	a := &Accounts{env: []string{"HOME=/private/a", "OPENCODE_DB=one.db", "OPENAI_API_KEY=secret"}}
	b := &Accounts{env: []string{"OPENCODE_DB=one.db", "HOME=/private/a", "OPENAI_API_KEY=different-secret"}}
	if a.CooldownScope("openai") != b.CooldownScope("openai") || strings.Contains(a.CooldownScope("openai"), "secret") || strings.Contains(a.CooldownScope("openai"), "/private") {
		t.Fatal("scope depends on credentials or environment order, or exposes paths")
	}
	if a.CooldownScope("openai") == a.CooldownScope("anthropic") {
		t.Fatal("independent integrations share cooldowns")
	}
	b.env = []string{"HOME=/private/a", "OPENCODE_DB=other.db"}
	if a.CooldownScope("openai") == b.CooldownScope("openai") {
		t.Fatal("independent databases share cooldowns")
	}
}
