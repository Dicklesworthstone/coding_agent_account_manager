package authfile

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

func TestQuotaResetDuringNativePublication(t *testing.T) {
	for _, afterFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("after-first-write=%t", afterFirst), func(t *testing.T) {
			dir := t.TempDir()
			primary := filepath.Join(dir, "auth.json")
			companion := filepath.Join(dir, "companion.json")
			files := AuthFileSet{Tool: "codex", Files: []AuthFileSpec{
				{Tool: "codex", Path: primary, Required: true}, {Tool: "codex", Path: companion},
			}}
			const original = `{"access_token":"synthetic-original"}`
			const target = `{"access_token":"synthetic-target"}`
			writeFixtureFile(t, primary, original)
			writeFixtureFile(t, companion, "{}")
			before, err := CaptureLiveAuth(files)
			if err != nil {
				t.Fatal(err)
			}
			after := newLiveAuthSnapshot(files, before.state)
			for name, body := range map[string]string{"auth.json": target, "companion.json": `{"profile":"target"}`} {
				after.state.files[name] = []byte(body)
				after.state.nativeFiles[name] = []byte(body)
			}
			synctest.Test(t, func(t *testing.T) {
				expired := false
				opts := SwitchOptions{QuotaValidUntil: time.Now().Add(time.Hour)}
				checkSources := func() error {
					staged, err := filepath.Glob(filepath.Join(dir, ".caam-switch-*"))
					if err != nil || len(staged) == 0 || expired {
						return err
					}
					current, err := os.ReadFile(primary)
					if err != nil {
						return err
					}
					if (string(current) == target) == afterFirst {
						// Advance precisely between file staging and its atomic rename.
						time.Sleep(time.Hour)
						expired = true
					}
					return nil
				}
				err := publishGuardedSwitch(files, before, after, checkSources, opts.CheckQuotaDeadline)
				if !expired || (err == nil) != afterFirst {
					t.Fatalf("quota rollover at publication: reached=%t err=%v", expired, err)
				}
			})
			for path, want := range map[string]string{primary: original, companion: "{}"} {
				if afterFirst {
					want = string(after.state.files[filepath.Base(path)])
				}
				if data, err := os.ReadFile(path); err != nil || string(data) != want {
					t.Fatalf("unexpected file state after quota rollover: %s, %v", filepath.Base(path), err)
				}
			}
		})
	}
}
