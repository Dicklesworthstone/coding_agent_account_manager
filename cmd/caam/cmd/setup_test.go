package cmd

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/agent"
)

func isolateDistributedSetup(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))
	t.Setenv("SSH_AUTH_SOCK", "")
	t.Setenv("SSH_AGENT_PID", "")
	return home
}

func TestSetupDistributedReturnsDeploymentFailures(t *testing.T) {
	home := isolateDistributedSetup(t)
	command := newSetupDistributedCommand()
	var output bytes.Buffer
	command.SetOut(&output)
	command.SetErr(&output)
	command.SetArgs([]string{"--host", "127.0.0.1:1", "--host", "127.0.0.2:1", "--yes", "--no-tailscale", "--wezterm-config", filepath.Join(home, "absent.lua")})
	// There are no SSH keys or agent in this isolated home, so real setup
	// refuses both hosts before attempting a network connection.
	err := command.ExecuteContext(context.Background())
	if err == nil || !strings.Contains(err.Error(), "127.0.0.1") || !strings.Contains(err.Error(), "127.0.0.2") ||
		!strings.Contains(err.Error(), "no authentication methods available") {
		t.Fatalf("setup did not return both deployment failures: %v", err)
	}
	if !strings.Contains(output.String(), "Errors: 2") || !strings.Contains(output.String(), "=== Setup Summary ===") ||
		strings.Contains(output.String(), "deployed successfully") {
		t.Fatalf("failure summary is misleading:\n%s", output.String())
	}
	if _, err := os.Stat(agent.DefaultConfigPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed setup wrote agent config: %v", err)
	}
}

func TestSetupDistributedDryRunStillSucceeds(t *testing.T) {
	home := isolateDistributedSetup(t)
	command := newSetupDistributedCommand()
	var output bytes.Buffer
	command.SetOut(&output)
	command.SetErr(&output)
	command.SetArgs([]string{"--host", "127.0.0.1:1", "--dry-run", "--no-tailscale", "--wezterm-config", filepath.Join(home, "absent.lua")})
	if err := command.ExecuteContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "Run without --dry-run") || strings.Contains(output.String(), "deployed successfully") {
		t.Fatalf("unexpected dry-run output:\n%s", output.String())
	}
	if _, err := os.Stat(agent.DefaultConfigPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dry run wrote agent config: %v", err)
	}
}

func TestSetupDistributedBlankConfirmationCancels(t *testing.T) {
	home := isolateDistributedSetup(t)
	command := newSetupDistributedCommand()
	var output bytes.Buffer
	command.SetOut(&output)
	command.SetErr(&output)
	command.SetIn(strings.NewReader("\n"))
	command.SetArgs([]string{"--host", "fixture.invalid", "--no-tailscale", "--wezterm-config", filepath.Join(home, "absent.lua")})
	if err := command.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("blank confirmation returned an error: %v", err)
	}
	if !strings.Contains(output.String(), "Cancelled") || strings.Contains(output.String(), "=== Setup Summary ===") {
		t.Fatalf("blank confirmation continued deployment:\n%s", output.String())
	}
	if _, err := os.Stat(agent.DefaultConfigPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("canceled confirmation wrote agent config: %v", err)
	}
}

func TestSetupDistributedCanceledBeforeDiscovery(t *testing.T) {
	isolateDistributedSetup(t)
	command := newSetupDistributedCommand()
	var output bytes.Buffer
	command.SetOut(&output)
	command.SetArgs([]string{"--host", "fixture.invalid", "--yes"})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := command.ExecuteContext(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled command = %v", err)
	}
	if strings.Contains(output.String(), "Discovering") {
		t.Fatal("canceled command started discovery")
	}
	if restarted, err := restartInstalledAgentService(ctx, filepath.Join(t.TempDir(), "agent.json")); restarted || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled local restart = %v, %v", restarted, err)
	}
}

func TestSetupDistributedCancellationStopsDiscovery(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fixture requires a POSIX shell")
	}
	home := isolateDistributedSetup(t)
	bin := t.TempDir()
	started := filepath.Join(t.TempDir(), "discovery-started")
	t.Setenv("CAAM_SETUP_DISCOVERY_STARTED", started)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	fixture := "#!/bin/sh\n: > \"$CAAM_SETUP_DISCOVERY_STARTED\"\nexec sleep 30\n"
	if err := os.WriteFile(filepath.Join(bin, "tailscale"), []byte(fixture), 0700); err != nil {
		t.Fatal(err)
	}
	command := newSetupDistributedCommand()
	var output bytes.Buffer
	command.SetOut(&output)
	command.SetErr(&output)
	command.SetArgs([]string{"--host", "fixture.invalid", "--yes", "--wezterm-config", filepath.Join(home, "absent.lua")})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- command.ExecuteContext(ctx) }()
	deadline := time.After(5 * time.Second)
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	waiting := true
	for waiting {
		select {
		case err := <-done:
			t.Fatalf("discovery exited before its fixture started: %v", err)
		case <-deadline:
			t.Fatal("discovery fixture did not start")
		case <-ticker.C:
			_, err := os.Stat(started)
			waiting = err != nil
		}
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "discovery failed") {
			t.Fatalf("discovery cancellation was swallowed: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("discovery ignored the caller's cancellation")
	}
	if strings.Contains(output.String(), "=== Setup Summary ===") {
		t.Fatal("canceled discovery continued into deployment")
	}
	if _, err := os.Stat(agent.DefaultConfigPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("canceled discovery wrote agent config: %v", err)
	}
}
