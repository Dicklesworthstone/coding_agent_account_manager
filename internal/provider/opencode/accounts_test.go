package opencode

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
)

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
		`[{"id":"openai","connections":[{"type":"credential","id":"cred_old","method":"key"},{"type":"credential","id":"cred_new","method":"key"}]}]`,
	} {
		a := fakeAccounts(t, "echo PRIVATE >&2\necho '"+data+"'\n")
		if err := a.Switch(t.Context(), "openai", "cred_new"); err == nil || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatalf("invalid, shared or unconfirmed selection: %v", err)
		}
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
	p := &profile.Profile{Name: "saved", Provider: "opencode", BasePath: t.TempDir()}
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
