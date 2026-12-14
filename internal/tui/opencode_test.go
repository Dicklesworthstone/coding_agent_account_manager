package tui

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/opencode"
	tea "github.com/charmbracelet/bubbletea"
)

const openCodeOldInventory = `[{"id":"openai","connections":[{"type":"credential","id":"one","method":"key","label":"PRIVATE LABEL"},{"type":"credential","id":"two","method":"key"}]}]`
const openCodeNewInventory = `[{"id":"openai","connections":[{"type":"credential","id":"two","method":"key"},{"type":"credential","id":"one","method":"key","label":"PRIVATE LABEL"}]}]`

func writeOpenCodeFixture(t *testing.T, home, name, data string) {
	t.Helper()
	if err := os.MkdirAll(home, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, name), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func openCodeFixture(t *testing.T) (Model, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX test executable")
	}
	home, bin := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, ".local", "share"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".local", "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("OPENCODE_DB", "fixture.db")
	t.Setenv("OPENCODE_CONFIG", "")
	t.Setenv("OPENCODE_CONFIG_DIR", "")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	// A stateful fake native CLI exercises the real account adapter. Secrets
	// and labels stay in the fake native store, never in a panel message.
	script := `#!/bin/sh
set -eu
test "$1" = --standalone
test "$2" = auth
case "$3" in
 list) cat "$HOME/accounts.json";;
 switch)
   printf '%s %s\n' "$4" "$5" >> "$HOME/switches"
   cp "$HOME/after-switch.json" "$HOME/accounts.json";;
 export) cat "$HOME/export.json";;
 import)
   cat > "$HOME/received.json"
   cp "$HOME/after-import.json" "$HOME/accounts.json"
   cp "$HOME/after-export.json" "$HOME/export.json";;
 *) echo PRIVATE-DIAGNOSTIC >&2; exit 1;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "opencode"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	writeOpenCodeFixture(t, home, "accounts.json", openCodeOldInventory)
	writeOpenCodeFixture(t, home, "after-switch.json", openCodeNewInventory)
	m := NewWithProviders([]string{"opencode"})
	m.openCodeStore = profile.NewStore(t.TempDir())
	m.width, m.height = 110, 30
	return m, home
}

func openCodeKey(m Model, key string) (Model, tea.Cmd) {
	msg := tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(key)}
	switch key {
	case "enter":
		msg = tea.KeyMsg{Type: tea.KeyEnter}
	case "esc":
		msg = tea.KeyMsg{Type: tea.KeyEsc}
	case "tab":
		msg = tea.KeyMsg{Type: tea.KeyTab}
	}
	model, cmd := m.Update(msg)
	return model.(Model), cmd
}

func completeOpenCodeCommand(t *testing.T, m Model, cmd tea.Cmd) Model {
	t.Helper()
	for cmd != nil {
		model, next := m.Update(cmd())
		m, cmd = model.(Model), next
	}
	return m
}

func loadOpenCodeFixture(t *testing.T, m Model) Model {
	t.Helper()
	m, cmd := openCodeKey(m, "O")
	if m.state != stateOpenCode || !m.openCode.busy || cmd == nil {
		t.Fatal("native accounts did not open asynchronously")
	}
	m = completeOpenCodeCommand(t, m, cmd)
	if m.openCode.view == nil {
		t.Fatalf("native inventory did not load: %s", m.openCode.status)
	}
	return m
}

func TestOpenCodePanelSwitchRequiresConfirmationAndVerifiedInventory(t *testing.T) {
	m, home := openCodeFixture(t)
	m = loadOpenCodeFixture(t, m)
	if rendered := m.View(); !strings.Contains(rendered, "openai / one") || strings.Contains(rendered, "PRIVATE") {
		t.Fatalf("incorrect public inventory: %s", rendered)
	}
	m, _ = openCodeKey(m, "j")
	m, cmd := openCodeKey(m, "enter")
	if m.openCode.pending == nil || cmd != nil {
		t.Fatal("switch did not require confirmation")
	}
	if _, err := os.Stat(filepath.Join(home, "switches")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("opening confirmation changed the native selection")
	}
	m, cmd = openCodeKey(m, "y")
	if !m.openCode.busy || m.openCode.view != nil || m.openCode.pending != nil || cmd == nil {
		t.Fatal("confirmed view was not consumed")
	}
	_, duplicate := openCodeKey(m, "enter")
	if duplicate != nil {
		t.Fatal("repeated confirmation scheduled another mutation")
	}
	m = completeOpenCodeCommand(t, m, cmd)
	if m.openCode.view == nil || openCodeActive(m.openCode.view.native, "openai") != "two" {
		t.Fatalf("switch was not verified and reloaded: %s", m.openCode.status)
	}
	data, err := os.ReadFile(filepath.Join(home, "switches"))
	if err != nil || string(data) != "openai two\n" {
		t.Fatalf("unexpected native mutation: %q, %v", data, err)
	}
}

func TestOpenCodePanelRejectsStaleConfirmationAndRedactsFailures(t *testing.T) {
	m, home := openCodeFixture(t)
	m = loadOpenCodeFixture(t, m)
	m, _ = openCodeKey(m, "j")
	m, _ = openCodeKey(m, "enter")
	writeOpenCodeFixture(t, home, "accounts.json", openCodeNewInventory)
	m, cmd := openCodeKey(m, "y")
	m = completeOpenCodeCommand(t, m, cmd)
	if m.openCode.view != nil || !strings.Contains(m.openCode.status, "Accounts changed") {
		t.Fatal("stale inventory stayed actionable")
	}
	if _, err := os.Stat(filepath.Join(home, "switches")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("stale confirmation reached native switch")
	}
	model, _ := m.Update(openCodeResultMsg{serial: m.openCode.serial, err: errors.New("PRIVATE-TOKEN private-path")})
	if strings.Contains(model.View(), "PRIVATE") || strings.Contains(model.View(), "private-path") {
		t.Fatal("native failure details escaped into the terminal")
	}
}

func TestOpenCodePanelProfilePickerAndReplacedRegistration(t *testing.T) {
	m, home := openCodeFixture(t)
	p, err := m.openCodeStore.Create("opencode", "work", "api-key")
	if err != nil {
		t.Fatal(err)
	}
	writeOpenCodeFixture(t, p.HomePath(), "accounts.json", openCodeOldInventory)
	writeOpenCodeFixture(t, p.HomePath(), "after-switch.json", openCodeNewInventory)
	m = loadOpenCodeFixture(t, m)
	m, cmd := openCodeKey(m, "tab")
	m = completeOpenCodeCommand(t, m, cmd)
	if m.openCode.view == nil || m.openCode.view.profile != "work" || len(m.openCode.view.isolated) != 2 {
		t.Fatalf("isolated inventory did not load: %s", m.openCode.status)
	}
	m.openCode.selected = 3
	m, _ = openCodeKey(m, "enter")
	// A same-named replacement must not inherit the user's confirmation even
	// when it happens to have the same public account IDs and settings bytes.
	meta, err := os.ReadFile(p.MetaPath())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(p.MetaPath(), p.MetaPath()+".previous"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.MetaPath(), meta, 0600); err != nil {
		t.Fatal(err)
	}
	m, cmd = openCodeKey(m, "y")
	m = completeOpenCodeCommand(t, m, cmd)
	if !strings.Contains(m.openCode.status, "Accounts changed") {
		t.Fatalf("replacement was not rejected: %s", m.openCode.status)
	}
	for _, dir := range []string{home, p.HomePath()} {
		if _, err := os.Stat(filepath.Join(dir, "switches")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("replacement changed an account")
		}
	}
}

func TestOpenCodePanelTransfersOnlySelectedNativeGrant(t *testing.T) {
	for _, action := range []string{"capture", "activate"} {
		t.Run(action, func(t *testing.T) {
			m, home := openCodeFixture(t)
			p, err := m.openCodeStore.Create("opencode", "work", "api-key")
			if err != nil {
				t.Fatal(err)
			}
			source, dest := home, p.HomePath()
			if action == "activate" {
				source, dest = dest, source
			}
			inventory := `[{"id":"openai","connections":[{"type":"credential","id":"one","method":"key"}]}]`
			exported := `[{"id":"one","integrationID":"openai","label":"PRIVATE LABEL","active":true,"value":{"type":"key","key":"SYNTHETIC-PRIVATE-KEY"}}]`
			writeOpenCodeFixture(t, source, "accounts.json", inventory)
			writeOpenCodeFixture(t, source, "export.json", exported)
			writeOpenCodeFixture(t, dest, "accounts.json", `[]`)
			writeOpenCodeFixture(t, dest, "export.json", `[]`)
			writeOpenCodeFixture(t, dest, "after-import.json", inventory)
			writeOpenCodeFixture(t, dest, "after-export.json", exported)
			m = loadOpenCodeFixture(t, m)
			m, cmd := openCodeKey(m, "tab")
			m = completeOpenCodeCommand(t, m, cmd)
			if m.openCode.view == nil {
				t.Fatal(m.openCode.status)
			}
			key := "c"
			if action == "activate" {
				key = "a"
			}
			m, _ = openCodeKey(m, key)
			if m.openCode.pending == nil || !strings.Contains(m.View(), "Both copies share") {
				t.Fatal("transfer did not explain shared login before confirmation")
			}
			m, cmd = openCodeKey(m, "y")
			m = completeOpenCodeCommand(t, m, cmd)
			data, err := os.ReadFile(filepath.Join(dest, "received.json"))
			if err != nil || !strings.Contains(string(data), "SYNTHETIC-PRIVATE-KEY") {
				t.Fatalf("selected grant was not transferred: %v; %s", err, m.openCode.status)
			}
			if !strings.Contains(m.openCode.status, "Transfer verified") || strings.Contains(m.View(), "PRIVATE") {
				t.Fatalf("incorrect transfer result: %s", m.View())
			}
			if _, err := os.Stat(filepath.Join(source, "received.json")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("transfer wrote to its source")
			}
		})
	}
}

func TestOpenCodePanelRejectsUnsafeRowsAndIgnoresLateResults(t *testing.T) {
	m, _ := openCodeFixture(t)
	m = loadOpenCodeFixture(t, m)
	for _, row := range []opencode.Account{
		{Integration: "openai", Method: "env", Active: true},
		{Integration: "openai", ID: "one", Method: "oauth", Shared: true},
		{Integration: "openai", ID: "one", Method: "oauth", NeedsAuth: true},
		{Integration: "openai", ID: "one", Method: "external"},
	} {
		view := openCodeAccountView{native: []opencode.Account{row}}
		if (openCodeAction{kind: "switch", account: row, view: view}).valid() {
			t.Fatalf("unsafe row was actionable: %+v", row)
		}
	}
	old := m.openCode.serial
	m, _ = openCodeKey(m, "esc")
	if m.state != stateList {
		t.Fatal("escape did not return to profiles")
	}
	model, cmd := m.Update(openCodeResultMsg{serial: old, view: &openCodeAccountView{}})
	m = model.(Model)
	if cmd != nil || m.openCode.view != nil {
		t.Fatal("late operation result reopened the dismissed account view")
	}
	// The gate survives closing and reopening; an old child must finish before
	// a new invocation can touch either database.
	m.openCodeGate.Lock()
	m, cmd = openCodeKey(m, "O")
	m = completeOpenCodeCommand(t, m, cmd)
	m.openCodeGate.Unlock()
	if m.openCode.view != nil || !strings.Contains(m.openCode.status, "Previous operation") {
		t.Fatal("reopened panel ignored the operation still stopping")
	}
}
