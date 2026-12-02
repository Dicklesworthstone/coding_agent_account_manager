package daemon

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

// This stable lock serializes changes to the registration name and PID record.
// The daemon's lifetime lock is separate. In particular, a status probe cannot
// make a stale positive PID appear owned to another probe, and cleanup cannot
// unlink a PID file between a new daemon opening and locking it.
func lockPIDRegistration(path string, create bool) (*os.File, error) {
	if !create {
		if _, err := os.Lstat(path); err != nil {
			return nil, err
		}
	}
	f, err := openPIDHandle(path+".caam-lock", true)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		locked, err := tryPIDLock(f)
		if err != nil {
			f.Close()
			return nil, err
		}
		if locked {
			if err := checkPIDFile(f); err != nil {
				f.Close()
				return nil, err
			}
			return f, nil
		}
		if time.Now().After(deadline) {
			f.Close()
			return nil, fmt.Errorf("timed out waiting for daemon registration lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func openPIDFile(path string, create bool) (*os.File, error) {
	f, err := openPIDHandle(path, create)
	if err != nil {
		return nil, err
	}
	if err := checkPIDFile(f); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func checkPIDFile(f *os.File) error {
	opened, err := f.Stat()
	if err != nil {
		return err
	}
	current, err := os.Lstat(f.Name())
	if err != nil {
		return err
	}
	if !current.Mode().IsRegular() || !os.SameFile(opened, current) {
		return fmt.Errorf("daemon PID file was replaced or is not a regular file")
	}
	return nil
}

func readPID(f *os.File) (int, error) {
	data, err := io.ReadAll(io.LimitReader(f, 65))
	if err != nil {
		return 0, err
	}
	s := strings.TrimSpace(string(data))
	if s == "" {
		return 0, io.EOF
	}
	if len(data) > 64 {
		return 0, fmt.Errorf("invalid daemon PID record")
	}
	pid, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("invalid daemon PID record")
	}
	return pid, nil
}

// removeOwnedPIDFile is called while holding the exclusive lock. A successor
// cannot acquire the current file between this check and removal.
func removeOwnedPIDFile(f *os.File) error {
	if err := checkPIDFile(f); err != nil {
		return err
	}
	return os.Remove(f.Name())
}
