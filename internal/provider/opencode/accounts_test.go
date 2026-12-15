package opencode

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
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/testutil"
)

func TestMain(m *testing.M) {
	os.Exit(testutil.IsolatedMain(m))
}

func TestOpenCodeLegacyFileCannotMasqueradeAsCurrentLogin(t *testing.T) {
	t.Setenv("CAAM_OPENCODE_LEGACY", "")
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("OPENCODE_DB", "custom.db")
	set := authfile.OpenCodeAuthFiles()
	vault := authfile.NewVault(t.TempDir())
	auth := set.Files[0].Path
	if err := os.MkdirAll(filepath.Dir(auth), 0700); err != nil {
		t.Fatal(err)
	}
	const legacy = `{"ai":{"type":"api","key":"synthetic-key"}}`
	if err := os.WriteFile(auth, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	if err := vault.Backup(set, "stale"); err == nil || !strings.Contains(err.Error(), "opencode list") {
		t.Fatalf("accepted stale file during native backup: %v", err)
	}
	if err := os.Unsetenv("OPENCODE_DB"); err != nil {
		t.Fatal(err)
	}
	if err := vault.Backup(set, "legacy"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(auth), "opencode-preview.db"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(auth, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := vault.Restore(set, "legacy"); err == nil {
		t.Fatal("legacy restore reported V2 activation")
	}
	if b, err := os.ReadFile(auth); err != nil || string(b) != "{}" {
		t.Fatal("legacy file changed despite ambiguous backend")
	}
	detection, err := New().DetectExistingAuth()
	if err != nil || detection.Found || detection.Warning == "" {
		t.Fatal("ambiguous native store presented for import")
	}
	t.Setenv("CAAM_OPENCODE_LEGACY", "1")
	if err := vault.Restore(set, "legacy"); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(auth); err != nil || string(b) != legacy {
		t.Fatal("explicit legacy restore failed")
	}
}

func fakeAccounts(t *testing.T, script string) *Accounts {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX test executable")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "opencode")
	body := `#!/bin/sh
set -eu
test "$1" = --standalone
test "$2" = auth
shift 2
` + script
	if err := os.WriteFile(bin, []byte(body), 0700); err != nil {
		t.Fatal(err)
	}
	return &Accounts{binary: bin, env: []string{"HOME=" + dir, "PATH=/bin:/usr/bin"}, home: dir, check: func() error { return nil }}
}

func TestAccountSelection(t *testing.T) {
	a := fakeAccounts(t, `
case "$*" in
  'list --format json')
    first=cred_old; second=cred_new
    if test -e switched; then first=cred_new; second=cred_old; fi
    printf '[{"id":"openai","connections":[{"type":"credential","id":"%s","method":"key","label":"PRIVATE"},{"type":"credential","id":"%s","method":"key"},{"type":"env","name":"PRIVATE"}]}]' "$first" "$second";;
  'switch openai cred_new')
    test ! -e switched
    echo PRIVATE >&2
    : > switched;;
  *) exit 1;;
esac`)
	ctx := t.Context()
	rows, err := a.List(ctx)
	if err != nil || len(rows) != 3 || rows[0].ID != "cred_old" || !rows[0].Active || rows[1].Active || rows[2].Method != "env" {
		t.Fatalf("unexpected inventory: %+v, %v", rows, err)
	}
	data, err := json.Marshal(rows)
	if err != nil || strings.Contains(string(data), "PRIVATE") {
		t.Fatal("account listing exposed private metadata")
	}
	for _, id := range []string{"PRIVATE", "--help", "missing", ""} {
		if err := a.Switch(ctx, "openai", id); err == nil {
			t.Fatal("accepted a label, option, or nonexistent credential")
		}
	}
	if err := a.SwitchIfCurrent(ctx, "openai", "cred_new", "different"); !errors.Is(err, ErrSelectionChanged) {
		t.Fatalf("accepted a stale active ID: %v", err)
	}
	if _, err := os.Stat(filepath.Join(a.home, "switched")); !os.IsNotExist(err) {
		t.Fatal("stale switch reached provider")
	}
	for range 2 {
		if err := a.Switch(ctx, "openai", "cred_new"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAccountSelectionRequiresConfirmation(t *testing.T) {
	for _, data := range []string{
		`null`, `{"key":"PRIVATE"}`, `[{"id":"openai","id":"other"}]`,
		`[{"id":"openai","connections":[{"type":"credential","id":"cred_new","id":"cred_old","method":"key"}]}]`,
		`[{"id":"openai","connections":[{"type":"credential","id":"cred_new","method":"oauth","status":{"status":"needs_auth"}}]}]`,
		`[{"id":"openai","connections":[{"type":"credential","id":"cred_new","method":"oauth","experimental":{"identity":"shared"}}]}]`,
		`[{"id":"openai","connections":[{"type":"credential","id":"cred_new","method":"key"},{"type":"credential","id":"another","method":"oauth","experimental":{"identity":"shared"}}]}]`,
		`[{"id":"openai","connections":[{"type":"credential","id":"cred_old","method":"key"},{"type":"credential","id":"cred_new","method":"key"}]}]`,
	} {
		a := fakeAccounts(t, "echo PRIVATE >&2\necho '"+data+"'\n")
		if err := a.Switch(t.Context(), "openai", "cred_new"); err == nil || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatalf("invalid, shared or unconfirmed selection: %v", err)
		}
	}
}

func TestSwitchRejectsCollateralChanges(t *testing.T) {
	a := fakeAccounts(t, `
case "$*" in
  'list --format json')
    if test -e switched; then
      echo '[{"id":"ai","connections":[{"type":"credential","id":"two","method":"key"},{"type":"credential","id":"one","method":"key"}]}]'
    else
      echo '[{"id":"ai","connections":[{"type":"credential","id":"one","method":"key"},{"type":"credential","id":"two","method":"key"}]},{"id":"other","connections":[{"type":"credential","id":"one","method":"key"}]}]'
    fi;;
  'switch ai two') : > switched;;
  *) exit 1;;
esac`)
	if err := a.Switch(t.Context(), "ai", "two"); err == nil || !strings.Contains(err.Error(), "another OpenCode account") {
		t.Fatalf("lost unrelated integration: %v", err)
	}
}

func TestProfileAccountsCheckOwnershipAndPaths(t *testing.T) {
	fixture := fakeAccounts(t, `
test "$PWD" = "$HOME"
test "$XDG_STATE_HOME" = "$HOME/.local/state"
test "$XDG_DATA_HOME" = "$HOME/.local/share"
test -z "${OPENCODE_DB+set}"
echo '[]'`)
	t.Setenv("PATH", fixture.home)
	t.Setenv("OPENCODE_DB", "/outside")
	base := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(base); err == nil {
		base = resolved
	}
	p := &profile.Profile{Name: "saved", Provider: "opencode", BasePath: base}
	if err := New().PrepareProfile(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	var leaseErr error
	a, err := ProfileAccounts(t.Context(), p, func() error { return leaseErr })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.List(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := a.List(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation lost: %v", err)
	}
	leaseErr = errors.New("profile replaced")
	if _, err := a.List(t.Context()); !errors.Is(err, leaseErr) {
		t.Fatal("lost registration ignored")
	}
	leaseErr = nil
	if err := os.Symlink(t.TempDir(), filepath.Join(p.HomePath(), ".local")); err != nil {
		t.Fatal(err)
	}
	if _, err := a.List(t.Context()); err == nil {
		t.Fatal("redirected database was accepted")
	}
}

func TestAccountCancellationJoinsNativeCleanupBeforeUnlock(t *testing.T) {
	for _, operation := range []string{"inventory", "login"} {
		t.Run(operation, func(t *testing.T) {
			// The native client must receive TERM and join its private server.
			// Keep that real child alive until the test permits cleanup, so a
			// successful assertion cannot depend on a short scheduling delay.
			fixture := fakeAccounts(t, `
case "$*" in
  'list --format json')
    if test -e "$HOME/login-only"; then printf '[]'; exit 0; fi;;
  'login openai') ;;
  *) exit 1;;
esac
(
  while ! test -e "$HOME/allow-cleanup"; do sleep 0.01; done
  printf cleaned > "$HOME/cleaned"
) &
server=$!
cleanup() {
  printf cleaning > "$HOME/cleanup-started"
  wait "$server"
  exit 0
}
trap cleanup TERM INT
printf ready > "$HOME/ready"
wait "$server"
`)
			t.Setenv("PATH", filepath.Dir(fixture.binary)+string(os.PathListSeparator)+os.Getenv("PATH"))
			store := profile.NewStore(t.TempDir())
			p, err := store.Create("opencode", "managed", "oauth")
			if err != nil {
				t.Fatal(err)
			}
			if err := New().PrepareProfile(t.Context(), p); err != nil {
				t.Fatal(err)
			}
			if operation == "login" {
				if err := os.WriteFile(filepath.Join(p.HomePath(), "login-only"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			guardReady := make(chan func() error, 1)
			done := make(chan struct{})
			var result error
			allowCleanup := filepath.Join(p.HomePath(), "allow-cleanup")
			t.Cleanup(func() {
				// Also release the fixture child on an assertion failure.
				if err := os.WriteFile(allowCleanup, nil, 0600); err != nil {
					t.Error(err)
				}
				cancel()
				select {
				case <-done:
				case <-time.After(10 * time.Second):
					t.Error("native credential operation did not stop")
				}
			})
			go func() {
				result = store.WithStoppedProfile(ctx, "opencode", p.Name, func(locked *profile.Profile, check func() error) error {
					a, err := ProfileAccounts(ctx, locked, check)
					if err != nil {
						return err
					}
					guardReady <- check
					if operation == "login" {
						_, err = a.Login(ctx, "openai", nil, io.Discard, io.Discard)
					} else {
						_, err = a.List(ctx)
					}
					return errors.Join(err, check())
				})
				close(done)
			}()
			var check func() error
			select {
			case check = <-guardReady:
			case <-done:
				t.Fatalf("could not reserve native profile: %v", result)
			case <-time.After(5 * time.Second):
				t.Fatal("profile reservation did not start")
			}
			waitFor := func(name string) {
				t.Helper()
				deadline := time.NewTimer(5 * time.Second)
				defer deadline.Stop()
				ticker := time.NewTicker(time.Millisecond)
				defer ticker.Stop()
				for {
					if _, err := os.Stat(filepath.Join(p.HomePath(), name)); err == nil {
						return
					}
					select {
					case <-done:
						t.Fatalf("native operation returned before %s: %v", name, result)
					case <-deadline.C:
						t.Fatalf("native operation did not reach %s", name)
					case <-ticker.C:
					}
				}
			}
			waitFor("ready")
			cancel()
			waitFor("cleanup-started")
			if err := check(); err != nil || !p.IsLocked() {
				t.Fatalf("profile reservation ended before native cleanup: %v", err)
			}
			select {
			case <-done:
				t.Fatalf("native cleanup was not joined: %v", result)
			default:
			}
			if err := os.WriteFile(allowCleanup, nil, 0600); err != nil {
				t.Fatal(err)
			}
			select {
			case <-done:
				if !errors.Is(result, context.Canceled) {
					t.Fatalf("cancellation not propagated: %v", result)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("native cleanup did not complete")
			}
			if data, err := os.ReadFile(filepath.Join(p.HomePath(), "cleaned")); err != nil || string(data) != "cleaned" {
				t.Fatalf("returned before private server exit: %q, %v", data, err)
			}
			if p.IsLocked() {
				t.Fatal("completed native cleanup retained the profile lock")
			}
		})
	}
}

func TestAccountCancellationBeforeStartDoesNotLaunchNativeProcess(t *testing.T) {
	for _, operation := range []string{"inventory", "login"} {
		t.Run(operation, func(t *testing.T) {
			a := fakeAccounts(t, "printf started > started\nprintf '[]'\n")
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			var err error
			if operation == "login" {
				_, err = a.Login(ctx, "openai", nil, io.Discard, io.Discard)
			} else {
				_, err = a.List(ctx)
			}
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("cancellation not propagated: %v", err)
			}
			if _, err := os.Stat(filepath.Join(a.home, "started")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("canceled operation launched a native process: %v", err)
			}
		})
	}
}

func TestTransferSelected(t *testing.T) {
	// The source also has an inactive login. The destination starts with
	// another account selected. Import should preserve that selection until
	// CAAM verifies the imported value and explicitly switches it.
	const source = `
case "$*" in
'list --format json')
  echo '[{"id":"ai","connections":[{"type":"credential","id":"new","method":"oauth"},{"type":"credential","id":"unused","method":"key"}]}]';;
'export ai')
  echo '[{"integrationID":"ai","id":"new","label":"work","active":true,"value":{"type":"oauth","methodID":"browser","access":"ACCESS","refresh":"REFRESH","expires":0,"metadata":{"tenant":"TEAM"}}},{"integrationID":"ai","id":"unused","label":"personal","active":false,"value":{"type":"key","key":"UNRELATED"}}]';;
*) exit 1;;
esac`
	const destination = `
case "$*" in
'list --format json')
  if test -e switched; then
    echo '[{"id":"ai","connections":[{"type":"credential","id":"new","method":"oauth"},{"type":"credential","id":"old","method":"key"}]}]'
  elif test -e imported; then
    echo '[{"id":"ai","connections":[{"type":"credential","id":"old","method":"key"},{"type":"credential","id":"new","method":"oauth"}]}]'
  else
    echo '[{"id":"ai","connections":[{"type":"credential","id":"old","method":"key"}]}]'
  fi;;
'export ai')
  old=true; new=false
  if test -e switched; then old=false; new=true; fi
  printf '[{"integrationID":"ai","id":"old","label":"old","active":%s,"value":{"type":"key","key":"OLD"}}' "$old"
  if test -e imported; then
    printf ',{"integrationID":"ai","id":"new","label":"work","active":%s,"value":{"type":"oauth","methodID":"browser","access":"ACCESS","refresh":"REFRESH","expires":0,"metadata":{"tenant":"TEAM"}}}' "$new"
  fi
  echo ']';;
import)
  test ! -e imported
  cat > input
  : > imported;;
'switch ai new')
  test -e imported
  test ! -e switched
  : > switched;;
*) exit 1;;
esac`
	from, to := fakeAccounts(t, source), fakeAccounts(t, destination)
	t.Run("prior key changed by switch", func(t *testing.T) {
		script := strings.Replace(destination, "old=true; new=false", "old=true; new=false; key=OLD", 1)
		script = strings.Replace(script, "old=false; new=true", "old=false; new=true; key=REPLACED", 1)
		script = strings.Replace(script, `"key":"OLD"}}' "$old"`, `"key":"%s"}}' "$old" "$key"`, 1)
		if _, err := TransferSelected(t.Context(), from, fakeAccounts(t, script), "ai"); err == nil ||
			!strings.Contains(err.Error(), "existing OpenCode account changed") || !strings.Contains(err.Error(), "may have changed") {
			t.Fatalf("failed to detect changed key after switch: %v", err)
		}
	})
	for _, stale := range []AccountSelection{
		{SourceID: "new"},
		{SourceID: "unused", DestinationID: "old"},
		{SourceID: "new", DestinationID: "different"},
	} {
		if _, err := TransferIfCurrent(t.Context(), from, to, "ai", stale); !errors.Is(err, ErrSelectionChanged) {
			t.Fatalf("accepted a stale transfer: %v", err)
		}
		if _, err := os.Stat(filepath.Join(to.home, "input")); !os.IsNotExist(err) {
			t.Fatal("stale transfer attempted import")
		}
	}
	t.Run("changed destination before import", func(t *testing.T) {
		script := strings.Replace(destination, "'list --format json')", `'list --format json')
  if test -e seen; then : > imported; fi
  : > seen`, 1)
		target := fakeAccounts(t, script)
		_, err := TransferIfCurrent(t.Context(), from, target, "ai", AccountSelection{SourceID: "new", DestinationID: "old"})
		if !errors.Is(err, ErrSelectionChanged) {
			t.Fatalf("accepted an intervening import: %v", err)
		}
	})
	for range 2 {
		id, err := TransferSelected(t.Context(), from, to, "ai")
		if err != nil || id != "new" {
			t.Fatalf("transfer: id=%q, err=%v", id, err)
		}
	}
	input, err := os.ReadFile(filepath.Join(to.home, "input"))
	var imported []credential
	if err != nil || json.Unmarshal(input, &imported) != nil || len(imported) != 1 ||
		imported[0].ID != "new" || !strings.Contains(string(input), "TEAM") ||
		!strings.Contains(string(input), "REFRESH") || strings.Contains(string(input), "UNRELATED") {
		t.Fatal("expected only the complete selected OAuth login on stdin")
	}
	for _, tc := range []struct {
		name, script string
	}{
		{"ID collision", ": > imported\n" + strings.ReplaceAll(destination, "ACCESS", "MISMATCH")},
		{"import silently skipped", strings.Replace(destination, ": > imported", ":", 1)},
		{"changed on import", strings.ReplaceAll(destination, "TEAM", "MISMATCH")},
		{"partial failure", strings.Replace(destination, ": > imported", ": > imported; echo ACCESS >&2; exit 2", 1)},
		{"unconfirmed switch", strings.Replace(destination, ": > switched", ":", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			to := fakeAccounts(t, tc.script)
			id, err := TransferSelected(t.Context(), from, to, "ai")
			if err == nil || id != "" || strings.Contains(err.Error(), "ACCESS") {
				t.Fatalf("reported success or exposed credentials: %v", err)
			}
			if _, err := os.Stat(filepath.Join(to.home, "switched")); !os.IsNotExist(err) {
				t.Fatal("selected an unverified credential")
			}
			if tc.name == "ID collision" {
				if _, err := os.Stat(filepath.Join(to.home, "input")); !os.IsNotExist(err) {
					t.Fatal("attempted to import a conflicting ID")
				}
			} else if !strings.Contains(err.Error(), "may have changed") {
				t.Fatal("missing partial failure warning")
			}
		})
	}
	t.Run("source changed before import", func(t *testing.T) {
		changing := strings.Replace(source, "'export ai')", "'export ai')\n  if test -e read; then echo '[]'; exit 0; fi\n  : > read", 1)
		to := fakeAccounts(t, destination)
		if _, err := TransferSelected(t.Context(), fakeAccounts(t, changing), to, "ai"); err == nil {
			t.Fatal("accepted replaced source")
		}
		if _, err := os.Stat(filepath.Join(to.home, "input")); !os.IsNotExist(err) {
			t.Fatal("published stale login")
		}
	})
}

func TestTransferToEnvironmentOnlyDestination(t *testing.T) {
	const stored = `
case "$*" in
  'list --format json') echo '[{"id":"ai","connections":[{"type":"credential","id":"key1","method":"key"},{"type":"env","name":"AI_KEY"}]}]';;
  'export ai') echo '[{"integrationID":"ai","id":"key1","label":"key","active":true,"value":{"type":"key","key":"SYNTHETIC"}}]';;
  *) exit 2;;
esac`
	const empty = `
if ! test -e input; then
  case "$*" in
    'list --format json') echo '[{"id":"ai","connections":[{"type":"env","name":"AI_KEY"}]}]';;
    'export ai') echo '[]';;
    'import') cat >input;;
    *) exit 1;;
  esac
  exit 0
fi
`
	source, target := fakeAccounts(t, stored), fakeAccounts(t, empty+stored)
	if _, err := TransferSelected(t.Context(), target, source, "ai"); err == nil {
		t.Fatal("transferred an environment-only login")
	}
	if id, err := TransferIfCurrent(t.Context(), source, target, "ai", AccountSelection{SourceID: "key1"}); err != nil || id != "key1" {
		t.Fatalf("could not seed the first stored account: %s %v", id, err)
	}
}

// This real child process implements only the native account API. Its fixture
// database is JSON, so copying source files rather than using import is caught
// by the required invocation trace and absence of the source's runtime files.
func TestOpenCodeCloneFixture(t *testing.T) {
	if os.Getenv("CAAM_TEST_OPENCODE_CLONE") != "1" {
		return
	}
	if err := runOpenCodeCloneFixture(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	os.Exit(0)
}

func runOpenCodeCloneFixture() error {
	args := os.Args
	for len(args) > 0 && args[0] != "--" {
		args = args[1:]
	}
	if len(args) < 4 || args[1] != "--standalone" || args[2] != "auth" {
		return errors.New("expected standalone native authentication")
	}
	args = args[3:]
	home := os.Getenv("HOME")
	origin := os.Getenv("CAAM_TEST_CLONE_SOURCE")
	if os.Getenv("XDG_STATE_HOME") != filepath.Join(home, ".local", "state") || os.Getenv("OPENCODE_DB") != "" {
		return errors.New("native clone escaped isolated environment")
	}
	trace := os.Getenv("CAAM_TEST_CLONE_TRACE")
	log, err := os.OpenFile(filepath.Join(trace, "calls"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, writeErr := fmt.Fprintln(log, strings.Join(args, " "))
	if err := errors.Join(writeErr, log.Close()); err != nil {
		return err
	}
	mode := os.Getenv("CAAM_TEST_CLONE_MODE")
	if mode == "changed-output" {
		files, err := filepath.Glob(filepath.Join(trace, ".caam-opencode-backup-*"))
		if err != nil {
			return err
		}
		for _, path := range files {
			if err := os.WriteFile(path, []byte("INDEPENDENT-OUTPUT"), 0600); err != nil {
				return err
			}
		}
	}
	db := filepath.Join(home, ".local", "share", "opencode", "opencode.db")
	var entries []credential
	if data, err := os.ReadFile(db); err == nil {
		if err := json.Unmarshal(data, &entries); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if home != origin {
		if _, err := os.Stat(filepath.Join(home, ".local", "state", "opencode", "service.json")); !errors.Is(err, os.ErrNotExist) {
			return errors.New("copied a source service registration")
		}
		if _, err := os.Stat(filepath.Join(home, ".config", "opencode", "service.json")); !errors.Is(err, os.ErrNotExist) {
			return errors.New("copied a source service environment")
		}
	}
	save := func() error {
		if err := os.MkdirAll(filepath.Dir(db), 0700); err != nil {
			return err
		}
		data, err := json.Marshal(entries)
		if err != nil {
			return err
		}
		return os.WriteFile(db, data, 0600)
	}
	switch args[0] {
	case "list":
		groups := make(map[string][]credential)
		for _, entry := range entries {
			groups[entry.Integration] = append(groups[entry.Integration], entry)
		}
		ids := make([]string, 0, len(groups))
		for id := range groups {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		rows := make([]map[string]any, 0, len(groups))
		for _, id := range ids {
			group := groups[id]
			sort.SliceStable(group, func(i, j int) bool { return *group[i].Active && !*group[j].Active })
			connections := make([]map[string]any, 0, len(group))
			for _, entry := range group {
				connection := map[string]any{"type": "credential", "id": entry.ID, "method": entry.Value["type"]}
				if mode == "shared" && home == origin {
					connection["experimental"] = map[string]string{"identity": "shared"}
				}
				connections = append(connections, connection)
			}
			rows = append(rows, map[string]any{"id": id, "connections": connections})
		}
		return json.NewEncoder(os.Stdout).Encode(rows)
	case "export":
		selected := make([]credential, 0)
		for _, entry := range entries {
			if entry.Integration == args[1] {
				selected = append(selected, entry)
			}
		}
		if mode == "changed-source" && home != origin {
			if _, err := os.Stat(filepath.Join(home, "..", "profile.json")); err == nil {
				path := filepath.Join(origin, ".local", "share", "opencode", "opencode.db")
				data, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				if err := os.WriteFile(path, []byte(strings.ReplaceAll(string(data), "SYNTHETIC-KEY", "REPLACED-KEY")), 0600); err != nil {
					return err
				}
			}
		}
		if mode == "changed-backup" && home != origin {
			if _, err := os.Stat(filepath.Join(home, "..", "profile.json")); err == nil {
				path := os.Getenv("CAAM_TEST_BACKUP_PATH")
				data, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				if err := os.WriteFile(path, append(data, '\n'), 0600); err != nil {
					return err
				}
			}
		}
		return json.NewEncoder(os.Stdout).Encode(selected)
	case "import":
		if home == origin || len(entries) != 0 {
			return errors.New("import overwrote an occupied source or destination")
		}
		data, err := io.ReadAll(os.Stdin)
		if err != nil || json.Unmarshal(data, &entries) != nil {
			return errors.New("invalid native import payload")
		}
		// Native import may select the first account. The caller must restore
		// the original selection instead of assuming import preserved it.
		seen := make(map[string]bool)
		for i := range entries {
			active := !seen[entries[i].Integration]
			seen[entries[i].Integration] = true
			entries[i].Active = &active
		}
		if mode == "altered-account" {
			entries[0].Value["key"] = "SUBSTITUTED-KEY"
		}
		if err := save(); err != nil {
			return err
		}
		if mode == "interrupted" {
			return errors.New("synthetic interrupted import")
		}
		return nil
	case "switch":
		if home == origin {
			return errors.New("clone switched the source account")
		}
		if mode == "wrong-selection" {
			return nil
		}
		for i := range entries {
			if entries[i].Integration == args[1] {
				active := entries[i].ID == args[2]
				entries[i].Active = &active
			}
		}
		return save()
	default:
		return errors.New("unexpected native mutation during clone")
	}
}

func TestCloneProfileUsesNativeAccounts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX helper executable")
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const inventory = `[{"id":"a_key","integrationID":"ai","label":"PRIVATE-A","active":false,"value":{"type":"key","key":"SYNTHETIC-KEY"}},{"id":"z_oauth","integrationID":"ai","label":"PRIVATE-B","active":true,"value":{"type":"oauth","methodID":"browser","access":"SYNTHETIC-ACCESS","refresh":"SYNTHETIC-REFRESH","expires":0}},{"id":"other","integrationID":"other","label":"PRIVATE-C","active":true,"value":{"type":"key","key":"SYNTHETIC-OTHER"}}]`
	for _, scenario := range []string{"success", "forced", "interrupted", "altered-account", "wrong-selection", "changed-source", "shared", "locked-source", "locked-target"} {
		t.Run(scenario, func(t *testing.T) {
			store := profile.NewStore(t.TempDir())
			source, err := store.Create("opencode", "source", "oauth")
			if err != nil {
				t.Fatal(err)
			}
			source.Tags = []string{"work"}
			source.BrowserCommand = "synthetic-browser"
			source.Metadata["purpose"] = "cloning"
			if err := source.Save(); err != nil {
				t.Fatal(err)
			}
			write := func(path, content string) {
				t.Helper()
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			sourceDB := filepath.Join(source.HomePath(), ".local", "share", "opencode", "opencode.db")
			write(sourceDB, inventory)
			for _, path := range []string{".local/state/opencode/service.json", ".config/opencode/service.json", ".local/share/opencode/opencode.db-wal", ".cache/opencode/private-cache"} {
				write(filepath.Join(source.HomePath(), filepath.FromSlash(path)), "SOURCE-RUNTIME-ONLY")
			}
			trace := t.TempDir()
			bin := t.TempDir()
			body := "#!/bin/sh\nexec '" + strings.ReplaceAll(executable, "'", "'\\''") + "' -test.run=^TestOpenCodeCloneFixture$ -- \"$@\"\n"
			if err := os.WriteFile(filepath.Join(bin, "opencode"), []byte(body), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Setenv("CAAM_TEST_OPENCODE_CLONE", "1")
			t.Setenv("CAAM_TEST_CLONE_SOURCE", source.HomePath())
			t.Setenv("CAAM_TEST_CLONE_TRACE", trace)
			t.Setenv("CAAM_TEST_CLONE_MODE", scenario)
			t.Setenv("OPENCODE_DB", "HOST-DATABASE")
			var previous *profile.Profile
			force := scenario != "success" && scenario != "locked-source"
			if force {
				previous, err = store.Create("opencode", "target", "api-key")
				if err != nil {
					t.Fatal(err)
				}
				write(filepath.Join(previous.HomePath(), "sentinel"), "PREVIOUS-PROFILE")
			}
			if scenario == "locked-source" {
				if err := source.Lock(); err != nil {
					t.Fatal(err)
				}
				defer source.Unlock()
			}
			if scenario == "locked-target" {
				if err := previous.Lock(); err != nil {
					t.Fatal(err)
				}
				defer previous.Unlock()
			}
			result, err := CloneProfile(t.Context(), store, "source", "target", profile.CloneOptions{WithAuth: true, Force: force, Description: "Independent database"})
			if err != nil && strings.Contains(err.Error(), "PRIVATE") {
				t.Fatal("exposed account label")
			}
			if scenario != "changed-source" {
				if data, readErr := os.ReadFile(sourceDB); readErr != nil || string(data) != inventory {
					t.Fatal("clone changed the source database")
				}
			}
			if scenario != "success" && scenario != "forced" {
				if err == nil || result != nil {
					t.Fatal("published incomplete or unsafe cloned accounts")
				}
				if previous != nil {
					if data, readErr := os.ReadFile(filepath.Join(previous.HomePath(), "sentinel")); readErr != nil || string(data) != "PREVIOUS-PROFILE" {
						t.Fatal("failed clone replaced the previous profile")
					}
				} else if store.Exists("opencode", "target") {
					t.Fatal("failed clone registered a destination")
				}
				return
			}
			if err != nil || result.Accounts != 3 || result.Profile.IsLocked() {
				t.Fatalf("native account clone failed: %+v, %v", result, err)
			}
			p, err := store.Load("opencode", "target")
			if err != nil || p.Description != "Independent database" || p.BrowserCommand != source.BrowserCommand || !reflect.DeepEqual(p.Tags, source.Tags) || !reflect.DeepEqual(p.Metadata, source.Metadata) {
				t.Fatal("clone lost profile configuration")
			}
			for _, path := range []string{".local/state/opencode/service.json", ".config/opencode/service.json", ".local/share/opencode/opencode.db-wal", ".cache/opencode/private-cache"} {
				if _, err := os.Stat(filepath.Join(p.HomePath(), filepath.FromSlash(path))); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("clone copied source runtime state")
				}
			}
			var want, got []credential
			data, err := os.ReadFile(filepath.Join(p.HomePath(), ".local", "share", "opencode", "opencode.db"))
			if err != nil || json.Unmarshal([]byte(inventory), &want) != nil || json.Unmarshal(data, &got) != nil || !reflect.DeepEqual(want, got) {
				t.Fatal("published account values or selections differ from the source")
			}
			calls, err := os.ReadFile(filepath.Join(trace, "calls"))
			if err != nil || strings.Count(string(calls), "import\n") != 1 || !strings.Contains(string(calls), "switch ai z_oauth\n") || strings.Contains(string(calls), "logout") {
				t.Fatal("clone did not use import and verified native selection")
			}
			if force {
				data, err := os.ReadFile(filepath.Join(result.BackupPath, "home", "sentinel"))
				if err != nil || string(data) != "PREVIOUS-PROFILE" {
					t.Fatal("forced clone did not retain the prior profile")
				}
			}
		})
	}
}

type accountBackupFixture struct {
	store     *profile.Store
	source    *profile.Profile
	root      string
	database  string
	backup    string
	inventory string
}

func newAccountBackupFixture(t *testing.T) accountBackupFixture {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX native account helper")
	}
	f := accountBackupFixture{root: t.TempDir()}
	f.store = profile.NewStore(filepath.Join(f.root, "profiles"))
	var err error
	f.source, err = f.store.Create("opencode", "source", "oauth")
	if err != nil {
		t.Fatal(err)
	}
	f.source.Description, f.source.Tags = "Portable work account", []string{"work"}
	f.source.BrowserCommand = "DO-NOT-TRANSFER"
	f.source.Metadata["local-script"] = "DO-NOT-TRANSFER"
	if err := f.source.Save(); err != nil {
		t.Fatal(err)
	}
	f.inventory = `[{"id":"a_key","integrationID":"ai","label":"PRIVATE-A","active":false,"value":{"type":"key","key":"SYNTHETIC-KEY"}},{"id":"z_oauth","integrationID":"ai","label":"PRIVATE-B","active":true,"value":{"type":"oauth","methodID":"browser","access":"SYNTHETIC-ACCESS","refresh":"SYNTHETIC-REFRESH","expires":1893456000000,"metadata":{"tenant":"PRIVATE-TENANT"}}},{"id":"other","integrationID":"other","label":"PRIVATE-C","active":true,"value":{"type":"key","key":"SYNTHETIC-OTHER"}}]`
	f.database = filepath.Join(f.source.HomePath(), ".local", "share", "opencode", "opencode.db")
	if err := os.MkdirAll(filepath.Dir(f.database), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.database, []byte(f.inventory), 0600); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	body := "#!/bin/sh\nexec '" + strings.ReplaceAll(executable, "'", "'\\''") + "' -test.run=^TestOpenCodeCloneFixture$ -- \"$@\"\n"
	if err := os.WriteFile(filepath.Join(f.root, "opencode"), []byte(body), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", f.root+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("CAAM_TEST_OPENCODE_CLONE", "1")
	t.Setenv("CAAM_TEST_CLONE_SOURCE", f.source.HomePath())
	t.Setenv("CAAM_TEST_CLONE_TRACE", f.root)
	t.Setenv("CAAM_TEST_CLONE_MODE", "success")
	t.Setenv("OPENCODE_DB", "HOST-DATABASE-MUST-STAY-CLOSED")
	f.backup = filepath.Join(f.root, "accounts.json")
	t.Setenv("CAAM_TEST_BACKUP_PATH", f.backup)
	return f
}

func TestAccountBackupRoundTrip(t *testing.T) {
	f := newAccountBackupFixture(t)
	count, err := ExportProfile(t.Context(), f.store, "source", f.backup, nil)
	if err != nil || count != 3 {
		t.Fatalf("export failed: %d %v", count, err)
	}
	info, err := os.Stat(f.backup)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("backup not private: %v", err)
	}
	data, err := os.ReadFile(f.backup)
	if err != nil || bytes.Contains(data, []byte("DO-NOT-TRANSFER")) || !bytes.Contains(data, []byte("SYNTHETIC-REFRESH")) {
		t.Fatal("backup lost credentials or copied executable profile settings")
	}
	other := profile.NewStore(filepath.Join(t.TempDir(), "profiles"))
	result, err := ImportProfile(t.Context(), other, "restored", f.backup, false, nil)
	if err != nil || result.Accounts != 3 || result.Profile.IsLocked() {
		t.Fatalf("restore failed: %+v %v", result, err)
	}
	restored, err := other.Load("opencode", "restored")
	if err != nil || restored.AuthMode != "oauth" || restored.Description != f.source.Description ||
		!reflect.DeepEqual(restored.Tags, f.source.Tags) || restored.BrowserCommand != "" || len(restored.Metadata) != 0 {
		t.Fatal("restore did not retain only portable metadata")
	}
	actual, err := os.ReadFile(filepath.Join(restored.HomePath(), ".local", "share", "opencode", "opencode.db"))
	var want, got []credential
	if err != nil || json.Unmarshal([]byte(f.inventory), &want) != nil || json.Unmarshal(actual, &got) != nil || !reflect.DeepEqual(want, got) {
		t.Fatal("restored database lost an inactive account, OAuth metadata or the original selection")
	}
	for _, path := range []string{f.database, f.backup} {
		current, err := os.ReadFile(path)
		expected := data
		if path == f.database {
			expected = []byte(f.inventory)
		}
		if err != nil || !bytes.Equal(current, expected) {
			t.Fatal("backup or restore modified its source")
		}
	}
	calls, err := os.ReadFile(filepath.Join(f.root, "calls"))
	if err != nil || strings.Count(string(calls), "import\n") != 1 || !strings.Contains(string(calls), "switch ai z_oauth\n") {
		t.Fatal("restore did not import and restore the native selection")
	}
}

func TestAccountBackupExportRefusesChangedSourcesAndOutput(t *testing.T) {
	for _, scenario := range []string{"existing", "claimed", "credential", "registration", "directory", "prepared-output", "canceled", "encoded-limit", "encoded-empty", "inside-store", "locked"} {
		t.Run(scenario, func(t *testing.T) {
			f := newAccountBackupFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if scenario == "existing" {
				if err := os.WriteFile(f.backup, []byte("PREVIOUS-BACKUP"), 0644); err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "inside-store" {
				f.backup = filepath.Join(f.source.HomePath(), "backup.json")
			}
			if scenario == "locked" {
				if err := f.source.Lock(); err != nil {
					t.Fatal(err)
				}
				defer f.source.Unlock()
			}
			if scenario == "directory" {
				parent := filepath.Join(f.root, "destination")
				if err := os.Mkdir(parent, 0700); err != nil {
					t.Fatal(err)
				}
				f.backup = filepath.Join(parent, "accounts.json")
			}
			if scenario == "prepared-output" {
				t.Setenv("CAAM_TEST_CLONE_MODE", "changed-output")
			}
			encode := func(data []byte) ([]byte, error) {
				switch scenario {
				case "claimed":
					return data, os.WriteFile(f.backup, []byte("PREVIOUS-BACKUP"), 0644)
				case "credential":
					return data, os.WriteFile(f.database, []byte(strings.ReplaceAll(f.inventory, "SYNTHETIC-KEY", "REPLACED-KEY")), 0600)
				case "registration":
					f.source.Description = "independent change"
					return data, f.source.Save()
				case "directory":
					parent := filepath.Dir(f.backup)
					if err := os.Rename(parent, parent+"-previous"); err != nil {
						return nil, err
					}
					return data, os.Mkdir(parent, 0700)
				case "canceled":
					cancel()
				case "encoded-limit":
					return make([]byte, accountBackupMaxFile+1), nil
				case "encoded-empty":
					return nil, nil
				}
				return data, nil
			}
			count, err := ExportProfile(ctx, f.store, "source", f.backup, encode)
			if err == nil || count != 0 || strings.Contains(err.Error(), "SYNTHETIC") || strings.Contains(err.Error(), "PRIVATE") {
				t.Fatalf("unsafe export accepted or leaked a credential: %d %v", count, err)
			}
			if scenario == "canceled" && !errors.Is(err, context.Canceled) {
				t.Fatalf("cancellation lost: %v", err)
			}
			data, readErr := os.ReadFile(f.backup)
			if scenario == "existing" || scenario == "claimed" {
				if readErr != nil || string(data) != "PREVIOUS-BACKUP" {
					t.Fatal("export replaced the existing output")
				}
			} else if !errors.Is(readErr, os.ErrNotExist) {
				t.Fatal("failed export published an output")
			}
			if scenario != "locked" && f.source.IsLocked() {
				t.Fatal("export left the source locked")
			}
		})
	}
}

func TestAccountBackupImportPreservesPreviousProfile(t *testing.T) {
	for _, scenario := range []string{"occupied", "forced", "locked", "interrupted", "altered-account", "wrong-selection", "changed-backup", "canceled"} {
		t.Run(scenario, func(t *testing.T) {
			f := newAccountBackupFixture(t)
			if _, err := ExportProfile(t.Context(), f.store, "source", f.backup, nil); err != nil {
				t.Fatal(err)
			}
			previous, err := f.store.Create("opencode", "target", "api-key")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(previous.HomePath(), "sentinel"), []byte("PREVIOUS-PROFILE"), 0600); err != nil {
				t.Fatal(err)
			}
			if scenario == "locked" {
				if err := previous.Lock(); err != nil {
					t.Fatal(err)
				}
				defer previous.Unlock()
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if scenario == "canceled" {
				cancel()
			}
			t.Setenv("CAAM_TEST_CLONE_MODE", scenario)
			result, err := ImportProfile(ctx, f.store, "target", f.backup, scenario != "occupied", nil)
			location := previous.HomePath()
			if scenario == "forced" {
				if err != nil || result.Accounts != 3 || result.BackupPath == "" || result.Profile.IsLocked() {
					t.Fatalf("forced restore failed: %+v %v", result, err)
				}
				location = filepath.Join(result.BackupPath, "home")
			} else if err == nil || result != nil || strings.Contains(err.Error(), "PRIVATE") || strings.Contains(err.Error(), "SYNTHETIC") {
				t.Fatalf("failed restore was published or exposed credentials: %+v %v", result, err)
			}
			data, err := os.ReadFile(filepath.Join(location, "sentinel"))
			if err != nil || string(data) != "PREVIOUS-PROFILE" {
				t.Fatal("restore lost the complete prior profile")
			}
		})
	}
}

func TestAccountBackupRejectsInvalidInputBeforeNativeWork(t *testing.T) {
	const valid = `{"format":"caam-opencode-accounts","version":1,"accounts":[{"id":"one","integrationID":"ai","label":"PRIVATE","active":true,"value":{"type":"key","key":"SYNTHETIC"}}]}`
	for name, input := range map[string]string{
		"not-json":         "PRIVATE",
		"empty":            "",
		"unsupported":      strings.Replace(valid, `"version":1`, `"version":2`, 1),
		"wrong-format":     strings.Replace(valid, `caam-opencode-accounts`, `native-export`, 1),
		"duplicate-field":  strings.Replace(valid, `"version":1`, `"version":1,"VERSION":1`, 1),
		"unknown-field":    strings.Replace(valid, `"version":1`, `"version":1,"command":"PRIVATE"`, 1),
		"empty-accounts":   `{"format":"caam-opencode-accounts","version":1,"accounts":[]}`,
		"duplicate-id":     strings.Replace(valid, `}]}`, `},{"id":"one","integrationID":"other","label":"PRIVATE","active":true,"value":{"type":"key","key":"OTHER"}}]}`, 1),
		"no-selection":     strings.Replace(valid, `"active":true`, `"active":false`, 1),
		"null-selection":   strings.Replace(valid, `"active":true`, `"active":null`, 1),
		"two-selections":   strings.Replace(valid, `}]}`, `},{"id":"two","integrationID":"ai","label":"PRIVATE","active":true,"value":{"type":"key","key":"OTHER"}}]}`, 1),
		"ambiguous-value":  strings.Replace(valid, `"key":"SYNTHETIC"`, `"key":"SYNTHETIC","KEY":"OTHER"`, 1),
		"external-account": strings.Replace(valid, `"type":"key"`, `"type":"external"`, 1),
		"option-id":        strings.Replace(valid, `"id":"one"`, `"id":"--help"`, 1),
		"invalid-tags":     strings.Replace(valid, `"version":1`, `"version":1,"tags":["invalid/tag"]`, 1),
		"duplicate-tags":   strings.Replace(valid, `"version":1`, `"version":1,"tags":["work","work"]`, 1),
		"plain-limit":      valid + strings.Repeat(" ", accountBackupMaxPlain),
		"file-limit":       valid + strings.Repeat(" ", accountBackupMaxFile),
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "input.json")
			if err := os.WriteFile(path, []byte(input), 0600); err != nil {
				t.Fatal(err)
			}
			store := profile.NewStore(filepath.Join(root, "profiles"))
			if result, err := ImportProfile(t.Context(), store, "restored", path, false, nil); err == nil || result != nil || strings.Contains(err.Error(), "PRIVATE") || strings.Contains(err.Error(), "SYNTHETIC") {
				t.Fatalf("invalid input accepted or exposed: %+v %v", result, err)
			}
			if _, err := os.Stat(store.BasePath()); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("invalid backup reached native work or profile preparation")
			}
		})
	}
}

func TestAccountBackupTransformHooksRemainBoundToSource(t *testing.T) {
	for _, scenario := range []string{"roundtrip", "file-change", "decoded-limit", "decode-error", "symlink"} {
		t.Run(scenario, func(t *testing.T) {
			f := newAccountBackupFixture(t)
			encode := func(data []byte) ([]byte, error) { return append([]byte("fixture-wrapper\n"), data...), nil }
			if _, err := ExportProfile(t.Context(), f.store, "source", f.backup, encode); err != nil {
				t.Fatal(err)
			}
			input := f.backup
			if scenario == "symlink" {
				input = filepath.Join(f.root, "linked.json")
				if err := os.Symlink(f.backup, input); err != nil {
					t.Fatal(err)
				}
			}
			decode := func(data []byte) ([]byte, error) {
				switch scenario {
				case "file-change":
					if err := os.WriteFile(f.backup, append(data, '\n'), 0600); err != nil {
						return nil, err
					}
				case "decoded-limit":
					return make([]byte, accountBackupMaxPlain+1), nil
				case "decode-error":
					return nil, errors.New("invalid wrapper")
				}
				return bytes.TrimPrefix(data, []byte("fixture-wrapper\n")), nil
			}
			result, err := ImportProfile(t.Context(), f.store, "target", input, false, decode)
			if scenario == "roundtrip" {
				if err != nil || result.Accounts != 3 {
					t.Fatalf("bounded transform failed: %+v %v", result, err)
				}
			} else if err == nil || result != nil || f.store.Exists("opencode", "target") {
				t.Fatalf("invalid transformed backup was published: %+v %v", result, err)
			}
		})
	}
}
