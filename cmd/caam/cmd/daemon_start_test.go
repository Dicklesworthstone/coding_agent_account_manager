package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/daemon"
	"github.com/spf13/cobra"
)

func TestDaemonStartUsesSavedSettingsAndExplicitOverrides(t *testing.T) {
	t.Setenv("CAAM_HOME", t.TempDir())
	saved := config.DefaultSPMConfig()
	saved.Daemon.AuthPool.Enabled = true
	saved.Daemon.AuthPool.MaxConcurrentRefresh = 7
	saved.Daemon.CheckInterval = config.Duration(11 * time.Second)
	saved.Daemon.RefreshThreshold = config.Duration(77 * time.Minute)
	saved.Daemon.Verbose = true
	if err := saved.Save(); err != nil {
		t.Fatal(err)
	}
	cmd := &cobra.Command{}
	cmd.Flags().Duration("interval", daemon.DefaultCheckInterval, "")
	cmd.Flags().Duration("threshold", daemon.DefaultRefreshThreshold, "")
	cmd.Flags().Bool("verbose", false, "")
	cmd.Flags().Bool("pool", false, "")
	cfg, err := loadDaemonStartConfig(cmd)
	if err != nil || !reflect.DeepEqual(cfg.Daemon, saved.Daemon) {
		t.Fatalf("startup lost the saved schedule or auth pool settings: %+v, %v", cfg, err)
	}
	overrides := []string{"--interval=17s", "--verbose=false", "--pool=false"}
	if err := cmd.ParseFlags(overrides); err != nil {
		t.Fatal(err)
	}
	cfg, err = loadDaemonStartConfig(cmd)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Daemon.CheckInterval.Duration() != 17*time.Second || cfg.Daemon.RefreshThreshold != saved.Daemon.RefreshThreshold ||
		cfg.Daemon.AuthPool.Enabled || cfg.Daemon.Verbose || cfg.Daemon.AuthPool.MaxConcurrentRefresh != 7 {
		t.Fatalf("incorrect precedence for explicit flags: %+v", cfg.Daemon)
	}
	if got, want := daemonChildArgs(cmd), append([]string{"daemon", "start", "--fg"}, overrides...); !reflect.DeepEqual(got, want) {
		t.Fatalf("background child flags = %v, want %v", got, want)
	}
	onDisk, err := config.LoadSPMConfig()
	if err != nil || !reflect.DeepEqual(onDisk.Daemon, saved.Daemon) {
		t.Fatal("explicit overrides altered the persisted schedule")
	}
	if err := cmd.Flags().Set("threshold", "-1s"); err != nil {
		t.Fatal(err)
	}
	if _, err := loadDaemonStartConfig(cmd); err == nil {
		t.Fatal("negative refresh threshold passed startup validation")
	}
}

func TestDaemonStartChildProcess(t *testing.T) {
	switch os.Getenv("CAAM_TEST_START_CHILD") {
	case "exit":
		os.Exit(19)
	case "ready":
		if err := os.WriteFile(os.Getenv("CAAM_TEST_START_PID"), []byte(fmt.Sprintln(os.Getpid())), 0600); err != nil {
			t.Fatal(err)
		}
	case "wait":
	default:
		return
	}
	time.Sleep(20 * time.Second)
}

func TestDaemonWaitsForItsOwnPID(t *testing.T) {
	old := daemon.PIDFilePath()
	defer daemon.SetPIDFilePath(old)
	for _, mode := range []string{"exit", "wait", "ready"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "daemon.pid")
			daemon.SetPIDFilePath(path)
			// An already running unrelated process cannot establish readiness.
			if err := os.WriteFile(path, []byte(fmt.Sprintln(os.Getpid())), 0600); err != nil {
				t.Fatal(err)
			}
			child := exec.Command(os.Args[0], "-test.run=^TestDaemonStartChildProcess$")
			child.Env = append(os.Environ(), "CAAM_TEST_START_CHILD="+mode, "CAAM_TEST_START_PID="+path)
			if err := child.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = child.Process.Kill() })
			timeout := 5 * time.Second
			if mode == "wait" {
				timeout = 150 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			err := waitForDaemonStartup(ctx, child)
			switch mode {
			case "exit":
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 19 {
					t.Fatalf("lost startup failure: %v", err)
				}
			case "wait":
				if !errors.Is(err, context.DeadlineExceeded) || child.ProcessState == nil {
					t.Fatalf("timed-out child was not stopped and reaped: %v", err)
				}
			case "ready":
				if err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
