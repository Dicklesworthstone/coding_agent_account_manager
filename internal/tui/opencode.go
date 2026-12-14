package tui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/opencode"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
)

// A panel keeps only public selectors. Every mutation consumes the displayed
// inventory and reacquires the stopped-profile lease before checking it again.
type openCodePanel struct {
	profiles []string
	profile  string
	view     *openCodeAccountView
	selected int
	busy     bool
	serial   uint64
	cancel   context.CancelFunc
	pending  *openCodeAction
	status   string
}

// Closing the panel cancels its process, but teardown may still be in flight.
// Reopening must not start a second account operation before it has exited.
type openCodeOperationGate struct{ sync.Mutex }

var errOpenCodeBusy = errors.New("another OpenCode account operation is stopping")

type openCodeAccountView struct {
	profile          string
	native, isolated []opencode.Account
	meta, home       os.FileInfo
}

type openCodeAction struct {
	kind     string
	isolated bool
	account  opencode.Account
	view     openCodeAccountView
}

type openCodeResultMsg struct {
	serial   uint64
	profiles []string
	view     *openCodeAccountView
	action   string
	err      error
}

var openCodeProfileName = regexp.MustCompile(`^[a-zA-Z0-9_@+-][a-zA-Z0-9_.@+-]*$`)

// Registration discovery is passive: it does not start OpenCode, read its
// credentials, or create a database in a profile that has never been enrolled.
func openCodeProfileNames(store *profile.Store) ([]string, error) {
	entries, err := os.ReadDir(store.ProfilePath("opencode", ""))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	names := []string{""} // Native-only view is always available.
	for _, entry := range entries {
		if !entry.IsDir() || !openCodeProfileName.MatchString(entry.Name()) || authfile.IsPrivateVaultEntry(entry.Name()) {
			continue
		}
		p, check, err := store.LoadRegistration("opencode", entry.Name())
		if err == nil && p.Name == entry.Name() && check() == nil {
			names = append(names, p.Name)
		}
	}
	return names, nil
}

func withOpenCodeAccountView(ctx context.Context, store *profile.Store, name string, nativeMutation *authfile.Vault, use func(*opencode.Accounts, *opencode.Accounts, openCodeAccountView) error) error {
	native, err := opencode.NativeAccounts()
	if err != nil {
		return err
	}
	read := func(p *profile.Profile, isolated *opencode.Accounts) error {
		view := openCodeAccountView{profile: name}
		var err error
		view.native, err = native.List(ctx)
		if err != nil {
			return err
		}
		if p != nil {
			view.isolated, err = isolated.List(ctx)
			if err != nil {
				return err
			}
			view.meta, err = os.Lstat(p.MetaPath())
			if err != nil || !view.meta.Mode().IsRegular() {
				return opencode.ErrSelectionChanged
			}
			view.home, err = os.Lstat(p.HomePath())
			if err != nil || !view.home.IsDir() {
				return opencode.ErrSelectionChanged
			}
		}
		return use(native, isolated, view)
	}
	inspect := func(p *profile.Profile, isolated *opencode.Accounts) error {
		if nativeMutation != nil {
			return nativeMutation.WithMutationLockContext(ctx, func() error { return read(p, isolated) })
		}
		return read(p, isolated)
	}
	if name == "" {
		return inspect(nil, nil)
	}
	return store.WithStoppedProfile(ctx, "opencode", name, func(p *profile.Profile, check func() error) error {
		isolated, err := opencode.ProfileAccounts(ctx, p, check)
		if err != nil {
			return err
		}
		return inspect(p, isolated)
	})
}

func (view openCodeAccountView) same(prior openCodeAccountView) bool {
	if view.profile != prior.profile || !reflect.DeepEqual(view.native, prior.native) || !reflect.DeepEqual(view.isolated, prior.isolated) {
		return false
	}
	return view.profile == "" || view.meta != nil && prior.meta != nil && view.home != nil && prior.home != nil &&
		os.SameFile(view.meta, prior.meta) && view.meta.ModTime().Equal(prior.meta.ModTime()) && view.meta.Size() == prior.meta.Size() &&
		os.SameFile(view.home, prior.home)
}

func openCodeActive(rows []opencode.Account, integration string) string {
	for _, row := range rows {
		if row.Integration == integration && row.Active {
			return row.ID
		}
	}
	return ""
}

func (action openCodeAction) valid() bool {
	row := action.account
	if row.ID == "" || row.Shared || row.NeedsAuth || row.Method != "key" && row.Method != "oauth" {
		return false
	}
	rows := action.view.native
	if action.isolated {
		if action.view.profile == "" {
			return false
		}
		rows = action.view.isolated
	}
	found := false
	for _, candidate := range rows {
		if candidate == row {
			found = true
		}
		if candidate.Integration == row.Integration && candidate.Shared {
			return false
		}
	}
	if !found {
		return false
	}
	switch action.kind {
	case "switch":
		return !row.Active
	case "capture":
		return row.Active && !action.isolated && action.view.profile != ""
	case "activate":
		return row.Active && action.isolated
	}
	return false
}

func runOpenCodeAction(ctx context.Context, store *profile.Store, vaultPath string, action openCodeAction) error {
	if !action.valid() {
		return opencode.ErrSelectionChanged
	}
	var nativeMutation *authfile.Vault
	if action.kind != "switch" || !action.isolated {
		nativeMutation = authfile.NewVault(vaultPath)
	}
	return withOpenCodeAccountView(ctx, store, action.view.profile, nativeMutation, func(native, isolated *opencode.Accounts, current openCodeAccountView) error {
		if !current.same(action.view) {
			return opencode.ErrSelectionChanged
		}
		row := action.account
		switch action.kind {
		case "switch":
			accounts, rows := native, current.native
			if action.isolated {
				accounts, rows = isolated, current.isolated
			}
			return accounts.SwitchIfCurrent(ctx, row.Integration, row.ID, openCodeActive(rows, row.Integration))
		case "capture", "activate":
			from, to, target := native, isolated, current.isolated
			if action.isolated {
				from, to, target = isolated, native, current.native
			}
			_, err := opencode.TransferIfCurrent(ctx, from, to, row.Integration, opencode.AccountSelection{
				SourceID: row.ID, DestinationID: openCodeActive(target, row.Integration),
			})
			return err
		}
		return opencode.ErrSelectionChanged
	})
}

func (m Model) openOpenCodeAccounts() (tea.Model, tea.Cmd) {
	if m.openCodeStore == nil {
		m.openCodeStore = profile.NewStore(profile.DefaultStorePath())
	}
	if m.openCodeGate == nil {
		m.openCodeGate = &openCodeOperationGate{}
	}
	m.state = stateOpenCode
	m.openCode.status = ""
	return m.reloadOpenCodeAccounts()
}

func (m Model) reloadOpenCodeAccounts() (tea.Model, tea.Cmd) {
	if m.openCode.cancel != nil {
		m.openCode.cancel()
	}
	m.openCode.serial++
	m.openCode.busy, m.openCode.view, m.openCode.pending = true, nil, nil
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	m.openCode.cancel = cancel
	serial, store, name, gate := m.openCode.serial, m.openCodeStore, m.openCode.profile, m.openCodeGate
	return m, func() tea.Msg {
		defer cancel()
		result := openCodeResultMsg{serial: serial}
		if !gate.TryLock() {
			result.err = errOpenCodeBusy
			return result
		}
		defer gate.Unlock()
		result.profiles, result.err = openCodeProfileNames(store)
		if result.err != nil {
			return result
		}
		result.err = withOpenCodeAccountView(ctx, store, name, nil, func(_, _ *opencode.Accounts, view openCodeAccountView) error {
			result.view = &view
			return nil
		})
		return result
	}
}

func (m Model) handleOpenCodeResult(msg openCodeResultMsg) (tea.Model, tea.Cmd) {
	if m.state != stateOpenCode || msg.serial != m.openCode.serial {
		return m, nil
	}
	m.openCode.busy, m.openCode.cancel = false, nil
	if msg.profiles != nil {
		m.openCode.profiles = msg.profiles
	}
	if msg.err != nil {
		m.openCode.view = nil
		switch {
		case errors.Is(msg.err, errOpenCodeBusy):
			m.openCode.status = "Previous operation is stopping. Reload in a moment."
		case errors.Is(msg.err, opencode.ErrSelectionChanged):
			m.openCode.status = "Accounts changed. Reload before choosing again."
		case errors.Is(msg.err, context.DeadlineExceeded), errors.Is(msg.err, context.Canceled):
			m.openCode.status = "Operation stopped. Reload the accounts before retrying."
		case msg.action != "":
			m.openCode.status = "Change was not confirmed. Reload both accounts before retrying."
		default:
			m.openCode.status = "Cannot inspect accounts. Check OpenCode V2 and stop the selected profile."
		}
		return m, nil
	}
	if msg.action != "" {
		m.openCode.status = "Account change verified."
		if msg.action != "switch" {
			m.openCode.status = "Transfer verified. Both copies share this login."
		}
		return m.reloadOpenCodeAccounts()
	}
	m.openCode.view = msg.view
	if msg.view != nil {
		count := len(msg.view.native) + len(msg.view.isolated)
		m.openCode.selected = max(0, min(m.openCode.selected, count-1))
	}
	return m, nil
}

func (m Model) handleOpenCodeKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	panel := &m.openCode
	if msg.String() == "ctrl+c" {
		if panel.cancel != nil {
			panel.cancel()
		}
		if m.watcher != nil {
			_ = m.watcher.Close()
		}
		return m, tea.Quit
	}
	if panel.pending != nil {
		switch msg.String() {
		case "esc", "n", "q":
			panel.pending = nil
			panel.status = "Cancelled"
		case "enter", "y":
			action := *panel.pending
			panel.pending, panel.view, panel.busy = nil, nil, true
			panel.serial++
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			panel.cancel = cancel
			serial, store, gate, vaultPath := panel.serial, m.openCodeStore, m.openCodeGate, m.vaultPath
			return m, func() tea.Msg {
				defer cancel()
				if !gate.TryLock() {
					return openCodeResultMsg{serial: serial, action: action.kind, err: errOpenCodeBusy}
				}
				defer gate.Unlock()
				return openCodeResultMsg{serial: serial, action: action.kind, err: runOpenCodeAction(ctx, store, vaultPath, action)}
			}
		}
		return m, nil
	}
	if msg.String() == "esc" || msg.String() == "q" || msg.String() == "O" {
		if panel.cancel != nil {
			panel.cancel()
		}
		panel.serial++
		panel.view, panel.cancel, panel.busy = nil, nil, false
		m.state = stateList
		return m, nil
	}
	if panel.busy {
		return m, nil
	}
	switch msg.String() {
	case "r":
		panel.status = ""
		return m.reloadOpenCodeAccounts()
	case "tab", "shift+tab":
		if len(panel.profiles) == 0 {
			return m, nil
		}
		index := 0
		for i, name := range panel.profiles {
			if name == panel.profile {
				index = i
				break
			}
		}
		step := 1
		if msg.String() == "shift+tab" {
			step = -1
		}
		panel.profile = panel.profiles[(index+step+len(panel.profiles))%len(panel.profiles)]
		panel.selected, panel.status = 0, ""
		return m.reloadOpenCodeAccounts()
	}
	if panel.view == nil {
		return m, nil
	}
	view := panel.view
	count := len(view.native) + len(view.isolated)
	switch msg.String() {
	case "up", "k":
		panel.selected = max(0, panel.selected-1)
	case "down", "j":
		panel.selected = max(0, min(count-1, panel.selected+1))
	case "enter", "c", "a":
		if count == 0 {
			return m, nil
		}
		action := openCodeAction{kind: "switch", view: *view, isolated: panel.selected >= len(view.native)}
		if action.isolated {
			action.account = view.isolated[panel.selected-len(view.native)]
		} else {
			action.account = view.native[panel.selected]
		}
		if msg.String() == "c" {
			action.kind = "capture"
		} else if msg.String() == "a" {
			action.kind = "activate"
		}
		if !action.valid() {
			panel.status = "Choose an eligible stored account. Transfers require its active row and an isolated profile."
			return m, nil
		}
		panel.pending, panel.status = &action, ""
	}
	return m, nil
}

func (m Model) openCodeView() string {
	panel := m.openCode
	width := max(20, m.width-4)
	line := func(s string) string { return ansi.Truncate(s, width, "…") }
	lines := []string{m.styles.Header.Render("OpenCode accounts"), line("Native database and stopped isolated profiles")}
	name := panel.profile
	if name == "" {
		name = "native only"
	}
	lines = append(lines, line("Profile: "+name+"   [Tab: next / Shift+Tab: previous]"), "")
	if panel.busy {
		lines = append(lines, "Inspecting or updating accounts…  Esc: cancel and return")
	} else if panel.view != nil {
		view := panel.view
		rows := append(append([]opencode.Account{}, view.native...), view.isolated...)
		if len(rows) == 0 {
			lines = append(lines, "No connected integrations.", line("Enroll with: caam add opencode <name> --integration <id>"))
		}
		visible := max(1, m.height-13)
		start := max(0, panel.selected-visible+1)
		for i := start; i < len(rows) && i < start+visible; i++ {
			row, source := rows[i], "native"
			if i >= len(view.native) {
				source = "profile:" + view.profile
			}
			status := "stored"
			if row.Active {
				status = "active"
			}
			if row.Shared {
				status += ", shared"
			}
			if row.NeedsAuth {
				status += ", needs login"
			}
			prefix := "  "
			if i == panel.selected {
				prefix = "> "
			}
			id := row.ID
			if id == "" {
				id = "(environment)"
			}
			lines = append(lines, line(fmt.Sprintf("%s%s  %s / %s  %s  [%s]", prefix, source, row.Integration, id, row.Method, status)))
		}
		if len(rows) > visible {
			lines = append(lines, fmt.Sprintf("Account %d of %d", panel.selected+1, len(rows)))
		}
	}
	lines = append(lines, "", line(panel.status))
	if action := panel.pending; action != nil {
		source := "native database"
		if action.isolated {
			source = "profile " + action.view.profile
		}
		text := fmt.Sprintf("Select %s for %s in %s?", action.account.ID, action.account.Integration, source)
		if action.kind == "capture" {
			text = fmt.Sprintf("Copy active %s / %s into profile %s?", action.account.Integration, action.account.ID, action.view.profile)
		} else if action.kind == "activate" {
			text = fmt.Sprintf("Activate %s / %s from %s in the native database?", action.account.Integration, action.account.ID, source)
		}
		lines = append(lines, line(text), line("Stop other OpenCode sessions before confirming."))
		if action.kind != "switch" {
			lines = append(lines, line("Both copies share this login; OAuth renewal can invalidate the other copy."))
		}
		lines = append(lines, "y/Enter: confirm   n/Esc: cancel")
	} else {
		lines = append(lines, line("↑/↓: account   Enter: switch   c: capture   a: activate"), line("r: reload   Tab: profile   Esc: back"))
	}
	return strings.Join(lines, "\n")
}
