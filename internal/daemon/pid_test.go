package daemon

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
)

func TestUnrelatedPIDChild(t *testing.T) {
	if os.Getenv("CAAM_TEST_UNRELATED_PID") == "1" {
		time.Sleep(30 * time.Second)
	}
}

func TestStopDoesNotSignalReusedPID(t *testing.T) {
	old := PIDFilePath()
	path := filepath.Join(t.TempDir(), "daemon.pid")
	SetPIDFilePath(path)
	t.Cleanup(func() { SetPIDFilePath(old) })
	child := exec.Command(os.Args[0], "-test.run=^TestUnrelatedPIDChild$")
	child.Env = append(os.Environ(), "CAAM_TEST_UNRELATED_PID=1")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- child.Wait() }()
	t.Cleanup(func() {
		_ = child.Process.Kill()
		<-exited
	})
	if err := os.WriteFile(path, []byte(fmt.Sprintln(child.Process.Pid)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := StopDaemonByPID(child.Process.Pid); err == nil {
		t.Fatal("an unlocked, recycled PID allowed a stop signal")
	}
	select {
	case err := <-exited:
		exited <- err
		t.Fatalf("an unrelated process was stopped: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	running, _, err := GetDaemonStatus()
	if running || err != nil {
		t.Fatalf("stale registration reported a daemon: running=%v, err=%v", running, err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale registration left in place: %v", err)
	}
}

func TestStopPreservesSuccessorPIDRegistration(t *testing.T) {
	old := PIDFilePath()
	dir := t.TempDir()
	path := filepath.Join(dir, "daemon.pid")
	SetPIDFilePath(path)
	t.Cleanup(func() { SetPIDFilePath(old) })
	d := New(authfile.NewVault(dir), nil, DefaultConfig())
	stop := startDaemonForTest(t, d)
	if err := RemovePIDFile(); err == nil {
		t.Fatal("unowned cleanup succeeded while the daemon was running")
	}
	if err := os.Rename(path, filepath.Join(dir, "prior.pid")); err != nil {
		t.Fatal(err)
	}
	successor := New(authfile.NewVault(dir), nil, DefaultConfig())
	if err := successor.acquirePIDLock(); err != nil {
		t.Fatal(err)
	}
	defer successor.pidFile.Close()
	if err := successor.publishPID(); err != nil {
		t.Fatal(err)
	}
	stop()
	if running, pid, err := GetDaemonStatus(); err != nil || !running || pid != os.Getpid() {
		t.Fatalf("earlier daemon removed its successor: running=%v pid=%d err=%v", running, pid, err)
	}
}

func TestStatusWaitsForStalePIDToBeRetired(t *testing.T) {
	old := PIDFilePath()
	path := filepath.Join(t.TempDir(), "daemon.pid")
	SetPIDFilePath(path)
	t.Cleanup(func() { SetPIDFilePath(old) })
	if err := os.WriteFile(path, []byte(fmt.Sprintln(os.Getpid())), 0600); err != nil {
		t.Fatal(err)
	}
	registration, err := lockPIDRegistration(path, true)
	if err != nil {
		t.Fatal(err)
	}
	defer registration.Close()
	f, err := openPIDFile(path, true)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if ok, err := tryPIDLock(f); !ok || err != nil {
		t.Fatalf("take daemon lifetime lock: %v", err)
	}
	// This is the gap between the successor's lock and truncate. The old
	// positive PID is still in the file and the lifetime lock is already held.
	observed := make(chan error, 1)
	go func() {
		running, pid, err := GetDaemonStatus()
		if err == nil && (running || pid != 0) {
			err = fmt.Errorf("stale PID %d reported ready", pid)
		}
		observed <- err
	}()
	select {
	case err := <-observed:
		t.Fatalf("status bypassed the registration update: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	if err := f.Truncate(0); err != nil {
		t.Fatal(err)
	}
	if err := registration.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-observed; err != nil {
		t.Fatal(err)
	}
	if err := checkPIDFile(f); err != nil {
		t.Fatalf("status retired the successor's empty startup file: %v", err)
	}
}

func TestStartupWaitsForStaleRegistrationCleanup(t *testing.T) {
	old := PIDFilePath()
	dir := t.TempDir()
	path := filepath.Join(dir, "daemon.pid")
	SetPIDFilePath(path)
	t.Cleanup(func() { SetPIDFilePath(old) })
	if err := os.WriteFile(path, []byte("999999999\n"), 0600); err != nil {
		t.Fatal(err)
	}
	registration, err := lockPIDRegistration(path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer registration.Close()
	stale, err := openPIDFile(path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer stale.Close()
	if ok, err := tryPIDLock(stale); !ok || err != nil {
		t.Fatalf("take stale registration for cleanup: %v", err)
	}
	d := New(authfile.NewVault(dir), nil, DefaultConfig())
	claimed := make(chan error, 1)
	go func() { claimed <- d.acquirePIDLock() }()
	select {
	case err := <-claimed:
		t.Fatalf("startup opened or claimed the old registration during cleanup: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	if err := removeOwnedPIDFile(stale); err != nil {
		t.Fatal(err)
	}
	stale.Close()
	registration.Close()
	if err := <-claimed; err != nil {
		t.Fatal(err)
	}
	defer d.pidFile.Close()
	if err := d.publishPID(); err != nil {
		t.Fatal(err)
	}
	if running, pid, err := GetDaemonStatus(); !running || pid != os.Getpid() || err != nil {
		t.Fatalf("startup lost its registration during cleanup: running=%v pid=%d err=%v", running, pid, err)
	}
}
