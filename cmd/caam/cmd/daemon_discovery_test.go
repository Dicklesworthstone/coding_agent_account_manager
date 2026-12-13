package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/daemon"
	"github.com/spf13/cobra"
)

func executeDaemonDiscovery(t *testing.T, ctx context.Context, args ...string) ([]byte, error) {
	t.Helper()
	var output bytes.Buffer
	root := &cobra.Command{Use: "caam", PersistentPreRunE: rootCmd.PersistentPreRunE}
	parent := &cobra.Command{Use: "daemon"}
	parent.AddCommand(newDaemonAutoDiscoverCommand())
	root.AddCommand(parent)
	root.SetOut(&output)
	root.SetErr(io.Discard)
	root.SetArgs(append([]string{"daemon", "auto-discover"}, args...))
	err := root.ExecuteContext(ctx)
	return output.Bytes(), err
}

func TestDaemonDiscoveryDefaultStatusIsReadOnly(t *testing.T) {
	home := filepath.Join(t.TempDir(), "unused-caam")
	t.Setenv("CAAM_HOME", home)
	output, err := executeDaemonDiscovery(t, context.Background(), "--json")
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Configured daemonDiscoverySettings `json:"configured"`
		Changed    bool                    `json:"changed"`
	}
	if err := json.Unmarshal(output, &result); err != nil {
		t.Fatalf("status JSON: %v\n%s", err, output)
	}
	if result.Changed || result.Configured.Enabled || !result.Configured.AllProviders || len(result.Configured.Providers) != 0 {
		t.Fatalf("unexpected default status: %+v", result)
	}
	if result.Configured.PollInterval != "2s" || result.Configured.DebounceInterval != "500ms" || result.Configured.AppliesOn != "daemon_start" {
		t.Fatalf("unexpected discovery schedule: %+v", result.Configured)
	}
	if _, err := os.Lstat(home); !os.IsNotExist(err) {
		t.Fatalf("status created CAAM_HOME: %v", err)
	}
}

func TestDaemonDiscoveryConfigureAndRestartPolicy(t *testing.T) {
	home := t.TempDir()
	t.Setenv("CAAM_HOME", home)
	initial := config.DefaultSPMConfig()
	initial.Analytics.RetentionDays = 42
	initial.Daemon.UpdateCheck.Enabled = true
	initial.Daemon.UpdateCheck.Interval = config.Duration(48 * time.Hour)
	if err := initial.Save(); err != nil {
		t.Fatal(err)
	}
	output, err := executeDaemonDiscovery(t, context.Background(), "--enable", "--provider", "Codex,CLAUDE", "--provider", "codex,Antigravity", "--poll-interval", "5s", "--debounce", "750ms", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Configured daemonDiscoverySettings `json:"configured"`
		Changed    bool                    `json:"changed"`
	}
	if err := json.Unmarshal(output, &result); err != nil {
		t.Fatalf("configuration JSON: %v\n%s", err, output)
	}
	wantProviders := []string{"agy", "claude", "codex"}
	if !result.Changed || !result.Configured.Enabled || result.Configured.AllProviders || !reflect.DeepEqual(result.Configured.Providers, wantProviders) || result.Configured.AppliesOn != "daemon_start" {
		t.Fatalf("configuration report = %+v", result)
	}
	loaded, err := config.LoadSPMConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.Daemon.Discovery.Enabled || !reflect.DeepEqual(loaded.Daemon.Discovery.Providers, wantProviders) || loaded.Daemon.Discovery.PollInterval.Duration() != 5*time.Second || loaded.Daemon.Discovery.DebounceInterval.Duration() != 750*time.Millisecond {
		t.Fatalf("saved discovery configuration = %+v", loaded.Daemon.Discovery)
	}
	if loaded.Analytics.RetentionDays != 42 || !loaded.Daemon.UpdateCheck.Enabled || loaded.Daemon.UpdateCheck.Interval.Duration() != 48*time.Hour {
		t.Fatalf("unrelated configuration changed: %+v", loaded)
	}
	before, err := os.Stat(config.SPMConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	output, err = executeDaemonDiscovery(t, context.Background(), "--enable", "--provider", "codex,antigravity,claude", "--poll-interval", "5s", "--debounce", "750ms", "--json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(output, &result); err != nil || result.Changed {
		t.Fatalf("idempotent apply = %s, %v", output, err)
	}
	after, err := os.Stat(config.SPMConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		t.Fatal("reapplying the same configuration rewrote the file")
	}
	output, err = executeDaemonDiscovery(t, context.Background(), "--disable")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(output), "configuration: disabled") || !strings.Contains(string(output), "restart") {
		t.Fatalf("disable output = %s", output)
	}
	loaded, err = config.LoadSPMConfig()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Daemon.Discovery.Enabled || !reflect.DeepEqual(loaded.Daemon.Discovery.Providers, wantProviders) || loaded.Daemon.Discovery.PollInterval.Duration() != 5*time.Second {
		t.Fatalf("disable discarded discovery settings: %+v", loaded.Daemon.Discovery)
	}
	if _, err := executeDaemonDiscovery(t, context.Background(), "--provider", "all"); err != nil {
		t.Fatal(err)
	}
	loaded, err = config.LoadSPMConfig()
	if err != nil || len(loaded.Daemon.Discovery.Providers) != 0 {
		t.Fatalf("resetting provider selection = %+v, %v", loaded, err)
	}
}

func TestDaemonDiscoveryInvalidChangesPreserveConfiguration(t *testing.T) {
	for _, args := range [][]string{
		{"--enable", "--disable"},
		{"--provider", "unknown"},
		{"--provider", ""},
		{"--provider", "claude, "},
		{"--provider", "all,codex"},
		{"--poll-interval", "0s"},
		{"--poll-interval", "-1s"},
		{"--debounce", "0s"},
		{"--disable", "--debounce", "-1s"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			t.Setenv("CAAM_HOME", t.TempDir())
			if err := config.DefaultSPMConfig().Save(); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(config.SPMConfigPath())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := executeDaemonDiscovery(t, context.Background(), args...); err == nil {
				t.Fatal("invalid discovery configuration accepted")
			}
			after, err := os.ReadFile(config.SPMConfigPath())
			if err != nil || !bytes.Equal(before, after) {
				t.Fatalf("rejected change rewrote configuration: %v", err)
			}
		})
	}
}

func TestDaemonDiscoveryRefusesMalformedExistingConfiguration(t *testing.T) {
	for _, content := range []string{
		"daemon: [",
		"health:\n  penalty_decay_rate: 2\n",
		"daemon:\n  discovery:\n    enabled: true\n    providers: [typo]\n",
		"daemon:\n  discovery:\n    enabled: true\n    poll_interval: 0s\n",
	} {
		t.Run(content, func(t *testing.T) {
			t.Setenv("CAAM_HOME", t.TempDir())
			if err := os.WriteFile(config.SPMConfigPath(), []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
			for _, args := range [][]string{{"--json"}, {"--disable"}, {"--enable", "--provider", "claude"}} {
				if _, err := executeDaemonDiscovery(t, context.Background(), args...); err == nil {
					t.Fatalf("malformed configuration accepted with %v", args)
				}
			}
			got, err := os.ReadFile(config.SPMConfigPath())
			if err != nil || string(got) != content {
				t.Fatalf("malformed configuration was overwritten: %q, %v", got, err)
			}
		})
	}
}

func TestDaemonDiscoveryCancellationDoesNotSave(t *testing.T) {
	home := filepath.Join(t.TempDir(), "unused-caam")
	t.Setenv("CAAM_HOME", home)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := executeDaemonDiscovery(t, ctx, "--enable"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled setup = %v", err)
	}
	if _, err := os.Lstat(home); !os.IsNotExist(err) {
		t.Fatalf("cancelled setup created CAAM_HOME: %v", err)
	}
}

func TestDaemonDiscoveryStartRejectsInvalidConfigBeforePIDMutation(t *testing.T) {
	t.Setenv("CAAM_HOME", t.TempDir())
	if err := os.WriteFile(config.SPMConfigPath(), []byte("daemon:\n  discovery:\n    enabled: true\n    poll_interval: 0s\n"), 0600); err != nil {
		t.Fatal(err)
	}
	oldPIDPath := daemon.PIDFilePath()
	pidPath := filepath.Join(t.TempDir(), "stale-daemon.pid")
	daemon.SetPIDFilePath(pidPath)
	t.Cleanup(func() { daemon.SetPIDFilePath(oldPIDPath) })
	if err := os.WriteFile(pidPath, []byte("-1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for name, start := range map[string]func() error{
		"preflight": func() error { return prepareDaemonStart(&cobra.Command{}, nil) },
		"start":     func() error { return runDaemonStart(&cobra.Command{}, nil) },
		"foreground": func() error {
			cmd := &cobra.Command{}
			cmd.Flags().Bool("fg", true, "")
			return runDaemonStart(cmd, nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := start(); err == nil || !strings.Contains(err.Error(), "discovery") {
				t.Fatalf("invalid configuration did not stop startup: %v", err)
			}
			data, err := os.ReadFile(pidPath)
			if err != nil || string(data) != "-1\n" {
				t.Fatalf("invalid startup mutated stale PID file: %q, %v", data, err)
			}
		})
	}
}

// Run a real daemon in the test process. A bare numeric PID left on disk
// after a crash has no live owner and cannot establish a running service.
func startDaemonForStatus(t *testing.T, path string) {
	t.Helper()
	old := daemon.PIDFilePath()
	daemon.SetPIDFilePath(path)
	t.Cleanup(func() { daemon.SetPIDFilePath(old) })
	d := daemon.New(authfile.NewVault(t.TempDir()), nil, daemon.DefaultConfig())
	exited := make(chan error, 1)
	go func() { exited <- d.Start() }()
	timeout := time.After(5 * time.Second)
	for {
		if pid, err := daemon.ReadPIDFile(); err == nil && pid == os.Getpid() {
			break
		}
		select {
		case err := <-exited:
			t.Fatalf("daemon exited before status test: %v", err)
		case <-timeout:
			_ = d.Stop()
			t.Fatal("timed out waiting for daemon registration")
		case <-time.After(5 * time.Millisecond):
		}
	}
	t.Cleanup(func() {
		if err := d.Stop(); err != nil {
			t.Error(err)
		}
		if err := <-exited; err != nil {
			t.Error(err)
		}
	})
}

func TestDaemonStatusLabelsDiscoveryAsSavedConfiguration(t *testing.T) {
	t.Setenv("CAAM_HOME", t.TempDir())
	cfg := config.DefaultSPMConfig()
	cfg.Daemon.Discovery.Enabled = true
	cfg.Daemon.Discovery.Providers = []string{"codex"}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	pidPath := filepath.Join(t.TempDir(), "daemon.pid")
	startDaemonForStatus(t, pidPath)
	var output bytes.Buffer
	cmd := &cobra.Command{}
	cmd.Flags().Bool("json", true, "")
	cmd.SetOut(&output)
	if err := runDaemonStatus(cmd, nil); err != nil {
		t.Fatal(err)
	}
	var status struct {
		Running                 bool                    `json:"running"`
		AutoDiscoveryConfigured daemonDiscoverySettings `json:"auto_discovery_configured"`
	}
	if err := json.Unmarshal(output.Bytes(), &status); err != nil {
		t.Fatalf("daemon status JSON: %v\n%s", err, output.String())
	}
	if !status.Running || !status.AutoDiscoveryConfigured.Enabled || status.AutoDiscoveryConfigured.AppliesOn != "daemon_start" || !reflect.DeepEqual(status.AutoDiscoveryConfigured.Providers, []string{"codex"}) {
		t.Fatalf("daemon status = %+v", status)
	}
}

func TestDaemonStatusFindsCustomPIDWithInvalidDiscovery(t *testing.T) {
	t.Setenv("CAAM_HOME", t.TempDir())
	pidPath := filepath.Join(t.TempDir(), "running-daemon.pid")
	startDaemonForStatus(t, pidPath)
	daemon.SetPIDFilePath(filepath.Join(t.TempDir(), "unused-default.pid"))
	pidData := []byte(fmt.Sprintln(os.Getpid()))
	configData := []byte(fmt.Sprintf("runtime:\n  pid_file_path: %q\ndaemon:\n  discovery:\n    enabled: true\n    providers: [unknown]\n", pidPath))
	if err := os.WriteFile(config.SPMConfigPath(), configData, 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	cmd := &cobra.Command{}
	cmd.Flags().Bool("json", true, "")
	cmd.SetOut(&output)
	if err := runDaemonStatus(cmd, nil); err != nil {
		t.Fatal(err)
	}
	var status struct {
		Running                 bool                     `json:"running"`
		PID                     int                      `json:"pid"`
		AutoDiscoveryConfigured *daemonDiscoverySettings `json:"auto_discovery_configured"`
		AutoDiscoveryError      string                   `json:"auto_discovery_error"`
	}
	if err := json.Unmarshal(output.Bytes(), &status); err != nil {
		t.Fatalf("daemon status JSON: %v\n%s", err, output.String())
	}
	if !status.Running || status.PID != os.Getpid() || status.AutoDiscoveryConfigured != nil || !strings.Contains(status.AutoDiscoveryError, "unknown provider") {
		t.Fatalf("invalid discovery hid the custom daemon PID: %+v", status)
	}
	for path, want := range map[string][]byte{pidPath: pidData, config.SPMConfigPath(): configData} {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("status changed %s: %q, %v", path, got, err)
		}
	}
}

func TestDaemonStatusRejectsUnknownPIDLocation(t *testing.T) {
	t.Setenv("CAAM_HOME", t.TempDir())
	if err := os.WriteFile(config.SPMConfigPath(), []byte("runtime: ["), 0600); err != nil {
		t.Fatal(err)
	}
	oldPIDPath := daemon.PIDFilePath()
	pidPath := filepath.Join(t.TempDir(), "default-daemon.pid")
	daemon.SetPIDFilePath(pidPath)
	t.Cleanup(func() { daemon.SetPIDFilePath(oldPIDPath) })
	if err := os.WriteFile(pidPath, []byte("-1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	cmd := &cobra.Command{}
	cmd.Flags().Bool("json", true, "")
	cmd.SetOut(&output)
	if err := runDaemonStatus(cmd, nil); err == nil || !strings.Contains(err.Error(), "locate daemon PID file") {
		t.Fatalf("unknown PID location was silently guessed: %v", err)
	}
	if output.Len() != 0 {
		t.Fatalf("status emitted an unproven running state: %s", output.String())
	}
	if data, err := os.ReadFile(pidPath); err != nil || string(data) != "-1\n" {
		t.Fatalf("status probed and removed default PID after malformed configuration: %q, %v", data, err)
	}
}
