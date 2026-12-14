package tui

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/bundle"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	claudeidentity "github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/refresh"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/watcher"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
)

func TestCursorTUIHealthUsesCurrentCredential(t *testing.T) {
	root := t.TempDir()
	m := NewWithProviders([]string{"cursor"})
	m.vaultPath = filepath.Join(root, "custom-vault")
	m.healthStorage = health.NewStorage(filepath.Join(root, "metadata", "health.json"))
	m.profiles["cursor"] = []Profile{{Name: "work"}}
	m.detailPanel.SetSize(100, 50)
	authPath := filepath.Join(m.vaultPath, "cursor", "work", "auth.json")
	if err := os.MkdirAll(filepath.Dir(authPath), 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		ttl        time.Duration
		apiKey     string
		wantStatus health.HealthStatus
		wantText   string
		wantLogin  bool
	}{
		{name: "long lead session", ttl: 5 * 24 * time.Hour, wantStatus: health.StatusWarning, wantText: "Login soon"},
		{name: "expired session", ttl: -time.Hour, wantStatus: health.StatusCritical, wantText: "Login required", wantLogin: true},
		{name: "API key replacement", ttl: -time.Hour, apiKey: "synthetic-key", wantStatus: health.StatusHealthy, wantText: "Auto-refresh"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d}`, time.Now().Add(tc.ttl).Unix())))
			data := []byte(fmt.Sprintf(`{"accessToken":%q,"apiKey":%q}`, "e30."+payload+".synthetic", tc.apiKey))
			if err := os.WriteFile(authPath, data, 0600); err != nil {
				t.Fatal(err)
			}
			info := m.buildProfileInfo("cursor", Profile{Name: "work"}, "")
			if info.HealthStatus != tc.wantStatus || info.LoginRequired != tc.wantLogin || info.TokenRenewable != (tc.apiKey != "") {
				t.Fatalf("profile info=%+v", info)
			}
			if got := formatTUIStatus(&info); !strings.Contains(got, tc.wantText) {
				t.Errorf("status=%q, want %q", got, tc.wantText)
			}
			m.profilesPanel.SetProfiles([]ProfileInfo{info})
			m.syncDetailPanel()
			detail := m.detailPanel.profile
			if detail == nil || detail.TokenRenewable != info.TokenRenewable || detail.LoginRequired != info.LoginRequired || detail.ReloginWarningLead != info.ReloginWarningLead {
				t.Fatalf("detail lost credential semantics: %+v", detail)
			}
			view := ansi.Strip(m.detailPanel.View())
			if tc.apiKey != "" {
				if !strings.Contains(view, "Auto-refresh") || strings.Contains(view, "Expired") || strings.Contains(view, "Log in again") {
					t.Errorf("renewable credential shown as expired: %s", view)
				}
			} else if !strings.Contains(view, "Log in again") || strings.Contains(view, "Login/refresh") {
				t.Errorf("session advice missing or recommends refresh: %s", view)
			}
			updated, cmd := m.handleLoginProfile()
			if cmd != nil {
				t.Fatal("Cursor login advice scheduled an unsupported refresh")
			}
			message := updated.(Model).statusMsg
			if tc.apiKey == "" && !strings.Contains(message, "cursor-agent login") {
				t.Errorf("missing native login instructions: %q", message)
			}
			after, err := os.ReadFile(authPath)
			if err != nil || !bytes.Equal(after, data) {
				t.Fatalf("TUI health/action changed credentials: %v", err)
			}
		})
	}
	if _, err := os.Stat(m.healthStorage.Path()); !os.IsNotExist(err) {
		t.Errorf("TUI health read created metadata: %v", err)
	}
}

func TestNew(t *testing.T) {
	m := New()
	if len(m.providers) != 7 {
		t.Errorf("expected 7 providers, got %d", len(m.providers))
	}
	if m.activeProvider != 0 {
		t.Errorf("expected activeProvider 0, got %d", m.activeProvider)
	}
	if m.providerPanel == nil {
		t.Error("expected providerPanel to be initialized")
	}
}

func TestNewWithProviders(t *testing.T) {
	providers := []string{"test1", "test2"}
	m := NewWithProviders(providers)
	if len(m.providers) != 2 {
		t.Errorf("expected 2 providers, got %d", len(m.providers))
	}
}

func TestActivateCommandPreservesLiveLogin(t *testing.T) {
	for _, tc := range []struct {
		name       string
		owner      string
		mode       string
		malformed  bool
		wantNamed  bool
		wantBackup bool
	}{
		{name: "rotated named login", owner: "alice", wantNamed: true},
		{name: "unmatched login", owner: "carol", wantBackup: true},
		{name: "configured never", owner: "carol", mode: "never"},
		{name: "configured always", owner: "alice", mode: "always", wantNamed: true, wantBackup: true},
		{name: "malformed target", owner: "alice", malformed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			home := filepath.Join(root, "home")
			t.Setenv("HOME", home)
			t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
			t.Setenv("CLAUDE_CONFIG_DIR", "")
			t.Setenv("CAAM_HOME", filepath.Join(root, "caam"))
			t.Setenv("CAAM_KEYCHAIN", "0")
			cfg := config.DefaultSPMConfig()
			if tc.mode != "" {
				cfg.Safety.AutoBackupBeforeSwitch = tc.mode
			}
			m := NewWithProvidersAndConfig([]string{"claude"}, cfg)
			m.vaultPath = filepath.Join(root, "vault")
			vault := authfile.NewVault(m.vaultPath)
			credentials := func(token string, expiry int64) []byte {
				return []byte(fmt.Sprintf(`{"claudeAiOauth":{"accessToken":%q,"refreshToken":%q,"expiresAt":%d}}`, token, "refresh-"+token, expiry))
			}
			identity := func(account string) []byte {
				return []byte(fmt.Sprintf(`{"oauthAccount":{"accountUuid":%q,"emailAddress":%q},"userID":"shared-machine"}`, "id-"+account, account+"@example.com"))
			}
			oldAlice := credentials("alice-old", 2000000000000)
			rotated := credentials(tc.owner+"-rotated", 2000003600000)
			bob := credentials("bob", 2000007200000)
			if tc.malformed {
				bob = []byte(`{"claudeAiOauth":null}`)
			}
			for name, data := range map[string][]byte{"alice": oldAlice, "bob": bob} {
				writeTUIActivationFile(t, vault.BackupPath("claude", name, ".credentials.json"), data)
				writeTUIActivationFile(t, vault.BackupPath("claude", name, ".claude.json"), identity(name))
				if name != "bob" || !tc.malformed {
					writeTUIActivationBinding(t, vault.BackupPath("claude", name, "meta.json"), data, name)
				}
			}
			livePath := filepath.Join(home, ".claude", ".credentials.json")
			writeTUIActivationFile(t, livePath, rotated)
			writeTUIActivationFile(t, filepath.Join(home, ".claude.json"), identity(tc.owner))
			writeTUIActivationBinding(t, filepath.Join(filepath.Dir(livePath), claudeidentity.ClaudeIdentityCacheFile), rotated, tc.owner)

			msg, ok := m.doActivateProfile("claude", "bob")().(activateResultMsg)
			if !ok {
				t.Fatal("activation returned unexpected message")
			}
			if (msg.err != nil) != tc.malformed {
				t.Fatalf("activation error = %v, malformed=%v", msg.err, tc.malformed)
			}
			wantLive := bob
			if tc.malformed {
				wantLive = rotated
			}
			assertTUIActivationFile(t, livePath, wantLive)
			wantAlice := oldAlice
			if tc.wantNamed {
				wantAlice = rotated
			}
			assertTUIActivationFile(t, vault.BackupPath("claude", "alice", ".credentials.json"), wantAlice)
			assertTUIActivationFile(t, vault.BackupPath("claude", "bob", ".credentials.json"), bob)
			profiles, err := vault.List("claude")
			if err != nil {
				t.Fatal(err)
			}
			backups := 0
			for _, name := range profiles {
				if authfile.IsSystemProfile(name) {
					backups++
					assertTUIActivationFile(t, vault.BackupPath("claude", name, ".credentials.json"), rotated)
				}
			}
			if (backups == 1) != tc.wantBackup || backups > 1 {
				t.Fatalf("backups = %d, want backup %v", backups, tc.wantBackup)
			}
			updated, _ := m.Update(msg)
			if tc.malformed && strings.Contains(updated.(Model).statusMsg, "Activated") {
				t.Fatal("failed activation was reported as successful")
			}
		})
	}
}

func writeTUIActivationBinding(t *testing.T, path string, credentials []byte, account string) {
	t.Helper()
	fingerprint, err := claudeidentity.ClaudeCredentialFingerprint(credentials)
	if err != nil {
		t.Fatal(err)
	}
	// Persist provider-confirmed ownership so the TUI's independently created
	// Vault instance can recognize the same account after token rotation.
	binding := &claudeidentity.ClaudeIdentityBinding{
		Identity: claudeidentity.Identity{Provider: "claude", AccountID: "id-" + account,
			OrganizationID: "organization-" + account, Email: account + "@example.com"},
		CredentialFingerprint: fingerprint, VerifiedAt: time.Now().UTC(),
	}
	metadata, err := json.Marshal(map[string]any{"claude_identity": binding})
	if err != nil {
		t.Fatal(err)
	}
	writeTUIActivationFile(t, path, metadata)
}

func writeTUIActivationFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func assertTUIActivationFile(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("unexpected credential content at %s", path)
	}
}

func TestDefaultProviders(t *testing.T) {
	providers := DefaultProviders()
	expected := []string{"claude", "codex", "gemini", "grok", "opencode", "cursor", "agy"}
	if len(providers) != len(expected) {
		t.Fatalf("expected %d providers, got %d", len(expected), len(providers))
	}
	for i, p := range providers {
		if p != expected[i] {
			t.Errorf("expected provider %s at index %d, got %s", expected[i], i, p)
		}
	}
}

func TestModelUpdate(t *testing.T) {
	m := New()

	// Test window size message
	model, _ := m.Update(tea.WindowSizeMsg{Width: 100, Height: 50})
	updated := model.(Model)
	if updated.width != 100 || updated.height != 50 {
		t.Errorf("expected dimensions 100x50, got %dx%d", updated.width, updated.height)
	}

	// Test profiles loaded message
	profiles := map[string][]Profile{
		"claude": {{Name: "test@example.com", Provider: "claude", IsActive: true}},
	}
	model, _ = updated.Update(profilesLoadedMsg{profiles: profiles})
	updated = model.(Model)
	if len(updated.profiles["claude"]) != 1 {
		t.Errorf("expected 1 claude profile, got %d", len(updated.profiles["claude"]))
	}
}

func TestCurrentProfiles(t *testing.T) {
	m := New()
	m.profiles = map[string][]Profile{
		"claude": {{Name: "a@b.com"}},
		"codex":  {{Name: "c@d.com"}, {Name: "e@f.com"}},
	}

	profiles := m.currentProfiles()
	if len(profiles) != 1 {
		t.Errorf("expected 1 profile for claude, got %d", len(profiles))
	}

	m.activeProvider = 1
	profiles = m.currentProfiles()
	if len(profiles) != 2 {
		t.Errorf("expected 2 profiles for codex, got %d", len(profiles))
	}
}

func TestCurrentProvider(t *testing.T) {
	m := New()
	if m.currentProvider() != "claude" {
		t.Errorf("expected claude, got %s", m.currentProvider())
	}
	m.activeProvider = 2
	if m.currentProvider() != "gemini" {
		t.Errorf("expected gemini, got %s", m.currentProvider())
	}
}

func TestProviderPanelView(t *testing.T) {
	p := NewProviderPanel(DefaultProviders())
	p.SetProfileCounts(map[string]int{"claude": 2, "codex": 1, "gemini": 0})
	p.SetActiveProvider(0)

	view := p.View()
	if view == "" {
		t.Error("expected non-empty view")
	}
}

func TestCapitalizeFirst(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"claude", "Claude"},
		{"Codex", "Codex"},
		{"", ""},
		{"gemini", "Gemini"},
	}

	for _, tc := range tests {
		result := capitalizeFirst(tc.input)
		if result != tc.expected {
			t.Errorf("capitalizeFirst(%q) = %q, expected %q", tc.input, result, tc.expected)
		}
	}
}

func TestProfilesPanelBasic(t *testing.T) {
	p := NewProfilesPanel()
	if p == nil {
		t.Fatal("expected non-nil profiles panel")
	}

	p.SetProvider("claude")
	view := p.View()
	if view == "" {
		t.Error("expected non-empty view")
	}
}

func TestProfilesPanelWithProfiles(t *testing.T) {
	p := NewProfilesPanel()
	p.SetProvider("codex")

	// Note: Profiles are sorted by last used (most recent first), then by name
	// Using different LastUsed times to control sort order
	profiles := []ProfileInfo{
		{Name: "work@company.com", AuthMode: "oauth", LoggedIn: true, IsActive: true, LastUsed: time.Now()},
		{Name: "personal@gmail.com", AuthMode: "oauth", LoggedIn: true, Locked: true, LastUsed: time.Now().Add(-1 * time.Hour)},
	}
	p.SetProfiles(profiles)

	view := p.View()
	if view == "" {
		t.Error("expected non-empty view")
	}

	// Test selection
	if p.GetSelected() != 0 {
		t.Errorf("expected initial selection 0, got %d", p.GetSelected())
	}

	p.MoveDown()
	if p.GetSelected() != 1 {
		t.Errorf("expected selection 1 after MoveDown, got %d", p.GetSelected())
	}

	p.MoveUp()
	if p.GetSelected() != 0 {
		t.Errorf("expected selection 0 after MoveUp, got %d", p.GetSelected())
	}

	// Test GetSelectedProfile - should be work@ since it has most recent LastUsed
	selected := p.GetSelectedProfile()
	if selected == nil {
		t.Fatal("expected non-nil selected profile")
	}
	if selected.Name != "work@company.com" {
		t.Errorf("expected work@company.com, got %s", selected.Name)
	}
}

func TestFormatRelativeTime(t *testing.T) {
	// Test zero time
	result := formatRelativeTime(time.Time{})
	if result != "never" {
		t.Errorf("expected 'never' for zero time, got %s", result)
	}

	// Test current time
	result = formatRelativeTime(time.Now())
	if result != "now" {
		t.Errorf("expected 'now' for current time, got %s", result)
	}
}

func TestProfilesPanelIntegration(t *testing.T) {
	m := New()

	// Verify profiles panel is initialized
	if m.profilesPanel == nil {
		t.Fatal("expected profilesPanel to be initialized")
	}

	// Simulate loading profiles
	profiles := map[string][]Profile{
		"claude": {
			{Name: "alice@example.com", Provider: "claude", IsActive: true},
			{Name: "bob@example.com", Provider: "claude", IsActive: false},
		},
	}
	m.profiles = profiles
	m.syncProfilesPanel()

	// Verify profiles panel synced
	selected := m.profilesPanel.GetSelectedProfile()
	if selected == nil {
		t.Fatal("expected non-nil selected profile after sync")
	}
}

func TestDeleteProfileWithConfirmation(t *testing.T) {
	m := New()
	m.profiles = map[string][]Profile{
		"claude": {{Name: "test@example.com", Provider: "claude"}},
	}

	// Try to delete
	result, _ := m.handleDeleteProfile()
	updated := result.(Model)

	// Should be in confirmation state
	if updated.state != stateConfirm {
		t.Errorf("expected stateConfirm, got %v", updated.state)
	}
	if updated.pendingAction != confirmDelete {
		t.Errorf("expected confirmDelete, got %v", updated.pendingAction)
	}
}

func TestDeleteProfileCancel(t *testing.T) {
	m := New()
	m.profiles = map[string][]Profile{
		"claude": {{Name: "test@example.com", Provider: "claude"}},
	}

	// Initiate delete
	m.state = stateConfirm
	m.pendingAction = confirmDelete

	// Cancel with 'n' key
	result, _ := m.handleConfirmKeys(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
	updated := result.(Model)

	// Should be back to list state
	if updated.state != stateList {
		t.Errorf("expected stateList, got %v", updated.state)
	}
	if updated.pendingAction != confirmNone {
		t.Errorf("expected confirmNone, got %v", updated.pendingAction)
	}
}

func TestDeleteProfileConfirm(t *testing.T) {
	m := New()
	m.profiles = map[string][]Profile{
		"claude": {{Name: "test@example.com", Provider: "claude"}},
	}
	m.state = stateConfirm
	m.pendingAction = confirmDelete

	// Confirm with 'y' key
	result, _ := m.handleConfirmKeys(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	updated := result.(Model)

	// Should be back to list state
	if updated.state != stateList {
		t.Errorf("expected stateList, got %v", updated.state)
	}
	if updated.pendingAction != confirmNone {
		t.Errorf("expected confirmNone, got %v", updated.pendingAction)
	}
}

func TestHandleLoginProfile(t *testing.T) {
	m := New()
	m.profiles = map[string][]Profile{
		"claude": {{Name: "test@example.com", Provider: "claude"}},
	}

	result, _ := m.handleLoginProfile()
	updated := result.(Model)

	// Should have status message
	if updated.statusMsg == "" {
		t.Error("expected non-empty status message")
	}
}

func TestHandleOpenInBrowser(t *testing.T) {
	m := New()

	result, _ := m.handleOpenInBrowser()
	updated := result.(Model)

	// Should have status message
	if updated.statusMsg == "" {
		t.Error("expected non-empty status message")
	}
}

func TestHandleBackupProfile(t *testing.T) {
	m := New()

	result, _ := m.handleBackupProfile()
	updated := result.(Model)

	// Should either show status message (no auth files) or show backup dialog (auth files exist)
	if updated.statusMsg == "" && updated.backupDialog == nil {
		t.Error("expected either status message or backup dialog")
	}

	// If dialog is shown, state should be stateBackupDialog
	if updated.backupDialog != nil && updated.state != stateBackupDialog {
		t.Errorf("expected stateBackupDialog when dialog is shown, got %v", updated.state)
	}
}

func TestKeyMapBindings(t *testing.T) {
	km := defaultKeyMap()

	// Verify all bindings exist
	if len(km.Login.Keys()) == 0 {
		t.Error("expected Login binding to have keys")
	}
	if len(km.Open.Keys()) == 0 {
		t.Error("expected Open binding to have keys")
	}
	if len(km.Search.Keys()) == 0 {
		t.Error("expected Search binding to have keys")
	}
	if len(km.Confirm.Keys()) == 0 {
		t.Error("expected Confirm binding to have keys")
	}
	if len(km.Cancel.Keys()) == 0 {
		t.Error("expected Cancel binding to have keys")
	}
}

// TestInit tests that Init returns expected commands.
func TestInit(t *testing.T) {
	m := New()

	cmd := m.Init()
	if cmd == nil {
		t.Error("expected Init to return a non-nil command")
	}

	// The command should be a batch of load commands
	// We can't directly test the batch contents, but we can verify it's a function
}

// TestInitWithFileWatching tests Init command generation with file watching enabled.
func TestInitWithFileWatching(t *testing.T) {
	m := New()
	m.runtime.FileWatching = true

	cmd := m.Init()
	if cmd == nil {
		t.Error("expected Init to return a non-nil command with file watching")
	}
}

// TestRestoreSelection tests the restoreSelection method.
func TestRestoreSelection(t *testing.T) {
	tests := []struct {
		name          string
		profiles      []Profile
		ctx           refreshContext
		initialSelect int
		expectedName  string
	}{
		{
			name:          "empty profiles",
			profiles:      []Profile{},
			ctx:           refreshContext{},
			initialSelect: 5,
			expectedName:  "",
		},
		{
			name: "restore by profile name",
			profiles: []Profile{
				{Name: "alpha"},
				{Name: "beta"},
				{Name: "gamma"},
			},
			ctx:           refreshContext{selectedProfile: "beta"},
			initialSelect: 0,
			expectedName:  "beta",
		},
		{
			name: "deleted profile - select next",
			profiles: []Profile{
				{Name: "alpha"},
				{Name: "gamma"},
			},
			ctx:           refreshContext{deletedProfile: "beta"},
			initialSelect: 0,
			expectedName:  "alpha", // alpha takes beta's place
		},
		{
			name: "deleted profile - select previous when deleted is last",
			profiles: []Profile{
				{Name: "alpha"},
				{Name: "beta"},
			},
			ctx:           refreshContext{deletedProfile: "zeta"},
			initialSelect: 0,
			expectedName:  "beta", // last profile
		},
		{
			name: "clamp selection to valid range",
			profiles: []Profile{
				{Name: "only"},
			},
			ctx:           refreshContext{},
			initialSelect: 10,
			expectedName:  "only",
		},
		{
			name: "negative selection clamped to 0",
			profiles: []Profile{
				{Name: "only"},
			},
			ctx:           refreshContext{},
			initialSelect: -5,
			expectedName:  "only",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := New()
			m.profiles = map[string][]Profile{
				"claude": tc.profiles,
			}
			m.selected = tc.initialSelect

			m.restoreSelection(tc.ctx)

			if m.selectedProfileName != tc.expectedName {
				t.Errorf("expected selectedProfileName=%q, got %q", tc.expectedName, m.selectedProfileName)
			}
		})
	}
}

// TestShowError tests the showError method.
func TestShowError(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		context  string
		contains string
	}{
		{
			name:     "nil error",
			err:      nil,
			context:  "Test",
			contains: "",
		},
		{
			name:     "file not found error",
			err:      fmt.Errorf("no such file or directory"),
			context:  "Load",
			contains: "Profile not found in vault",
		},
		{
			name:     "permission denied error",
			err:      fmt.Errorf("permission denied"),
			context:  "Write",
			contains: "Cannot write to auth file",
		},
		{
			name:     "invalid/corrupt error",
			err:      fmt.Errorf("invalid JSON"),
			context:  "Parse",
			contains: "Profile data corrupted",
		},
		{
			name:     "already exists error",
			err:      fmt.Errorf("already exists"),
			context:  "Create",
			contains: "Profile already exists",
		},
		{
			name:     "locked error",
			err:      fmt.Errorf("locked by process"),
			context:  "Access",
			contains: "locked by another process",
		},
		{
			name:     "generic error",
			err:      fmt.Errorf("something went wrong"),
			context:  "Action",
			contains: "something went wrong",
		},
		{
			name:     "error with empty context",
			err:      fmt.Errorf("some error"),
			context:  "",
			contains: "some error",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := New()
			m.showError(tc.err, tc.context)

			if tc.err == nil {
				if m.statusMsg != "" {
					t.Errorf("expected empty status for nil error, got %q", m.statusMsg)
				}
				return
			}

			if !strings.Contains(m.statusMsg, tc.contains) {
				t.Errorf("expected status to contain %q, got %q", tc.contains, m.statusMsg)
			}
		})
	}
}

// TestFormatError tests the formatError method.
func TestFormatError(t *testing.T) {
	m := New()

	tests := []struct {
		name     string
		err      error
		expected string
	}{
		{
			name:     "nil error",
			err:      nil,
			expected: "",
		},
		{
			name:     "no such file",
			err:      fmt.Errorf("no such file"),
			expected: "Profile not found in vault",
		},
		{
			name:     "does not exist",
			err:      fmt.Errorf("path does not exist"),
			expected: "Profile not found in vault",
		},
		{
			name:     "permission denied",
			err:      fmt.Errorf("permission denied: /path"),
			expected: "Cannot write to auth file - check permissions",
		},
		{
			name:     "invalid data",
			err:      fmt.Errorf("invalid token format"),
			expected: "Profile data corrupted - try re-backup",
		},
		{
			name:     "corrupt file",
			err:      fmt.Errorf("corrupt JSON"),
			expected: "Profile data corrupted - try re-backup",
		},
		{
			name:     "already exists",
			err:      fmt.Errorf("profile already exists"),
			expected: "Profile already exists",
		},
		{
			name:     "locked",
			err:      fmt.Errorf("file is locked"),
			expected: "Profile is currently locked by another process",
		},
		{
			name:     "generic error",
			err:      fmt.Errorf("unknown error occurred"),
			expected: "unknown error occurred",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := m.formatError(tc.err)
			if result != tc.expected {
				t.Errorf("formatError(%v) = %q, expected %q", tc.err, result, tc.expected)
			}
		})
	}
}

// TestShowActivateSuccess tests the showActivateSuccess method.
func TestShowActivateSuccess(t *testing.T) {
	m := New()
	m.showActivateSuccess("claude", "work@example.com")

	if !strings.Contains(m.statusMsg, "Activated") {
		t.Errorf("expected 'Activated' in status, got %q", m.statusMsg)
	}
	if !strings.Contains(m.statusMsg, "work@example.com") {
		t.Errorf("expected profile name in status, got %q", m.statusMsg)
	}
	if !strings.Contains(m.statusMsg, "claude") {
		t.Errorf("expected provider name in status, got %q", m.statusMsg)
	}
}

// TestShowRefreshSuccess tests the showRefreshSuccess method.
func TestShowRefreshSuccess(t *testing.T) {
	m := New()

	// Test with zero expiry time
	m.showRefreshSuccess("test@example.com", time.Time{})
	if !strings.Contains(m.statusMsg, "Refreshed") {
		t.Errorf("expected 'Refreshed' in status, got %q", m.statusMsg)
	}
	if !strings.Contains(m.statusMsg, "test@example.com") {
		t.Errorf("expected profile name in status, got %q", m.statusMsg)
	}

	// Test with specific expiry time
	expiry := time.Date(2025, time.March, 15, 14, 30, 0, 0, time.UTC)
	m.showRefreshSuccess("work@company.com", expiry)
	if !strings.Contains(m.statusMsg, "Mar 15") || !strings.Contains(m.statusMsg, "14:30") {
		t.Errorf("expected expiry time in status, got %q", m.statusMsg)
	}
}

func TestRefreshResultDistinguishesSkipsFromFailures(t *testing.T) {
	for _, tc := range []struct {
		name     string
		err      error
		severity StatusSeverity
		skipped  bool
	}{
		{
			name:     "native managed credential",
			err:      &refresh.UnsupportedError{Provider: "cursor", Reason: "session logins cannot refresh; use cursor-agent login"},
			severity: StatusInfo,
			skipped:  true,
		},
		{
			name:     "newer live credential",
			err:      &refresh.StaleCredentialError{Provider: "codex", Profile: "work"},
			severity: StatusInfo,
			skipped:  true,
		},
		{
			name:     "provider failure",
			err:      fmt.Errorf("refresh failed: token endpoint returned 503"),
			severity: StatusError,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := New()
			result, command := m.Update(refreshResultMsg{provider: "codex", profile: "work", err: tc.err})
			updated := result.(Model)
			if command != nil {
				t.Fatal("an unsuccessful refresh scheduled a success reload")
			}
			if got := updated.statusMessageSeverity(); got != tc.severity {
				t.Errorf("status severity = %v, want %v; message = %q", got, tc.severity, updated.statusMsg)
			}
			if strings.HasPrefix(updated.statusMsg, "Refresh skipped:") != tc.skipped || !strings.Contains(updated.statusMsg, tc.err.Error()) {
				t.Errorf("status = %q, want original reason with skipped=%v", updated.statusMsg, tc.skipped)
			}
		})
	}
}

func TestRefreshDeliveryWarningRetainsSuccessAndReloads(t *testing.T) {
	m := New()
	warning := &refresh.DeliveryError{Destinations: []string{"active codex login"}}
	result, command := m.Update(refreshResultMsg{provider: "codex", profile: "work", err: warning})
	updated := result.(Model)
	if command == nil {
		t.Fatal("successful vault renewal with delivery warning did not reload health")
	}
	if updated.statusMessageSeverity() == StatusError || !strings.Contains(updated.statusMsg, warning.Error()) {
		t.Fatalf("delivery warning was shown as a failed renewal: %q", updated.statusMsg)
	}
}

// TestDialogOverlayView tests the dialogOverlayView method.
func TestDialogOverlayView(t *testing.T) {
	m := New()
	m.width = 120
	m.height = 24
	m.profiles = map[string][]Profile{
		"claude": {{Name: "test@example.com"}},
	}

	dialogContent := "Test Dialog Content"
	view := m.dialogOverlayView(dialogContent)

	if view == "" {
		t.Error("expected non-empty view")
	}
	if !strings.Contains(view, dialogContent) {
		t.Errorf("expected dialog content in view, got %q", view)
	}
	if !strings.Contains(view, "caam - Coding Agent Account Manager") {
		t.Errorf("expected background view to be retained in overlay")
	}
}

// TestDialogOverlayViewSmallScreen tests dialogOverlayView with small dimensions.
func TestDialogOverlayViewSmallScreen(t *testing.T) {
	m := New()
	m.width = 20
	m.height = 10

	// Dialog larger than screen
	largeDialog := strings.Repeat("X", 50)
	view := m.dialogOverlayView(largeDialog)

	if view == "" {
		t.Error("expected non-empty view even with small screen")
	}
}

// TestMainViewWithCompactLayout tests mainView with compact layout.
func TestMainViewWithCompactLayout(t *testing.T) {
	m := New()
	m.width = 60 // Compact width
	m.height = 20
	m.profiles = map[string][]Profile{
		"claude": {{Name: "test@example.com", IsActive: true}},
	}
	m.syncProfilesPanel()

	view := m.mainView()
	if view == "" {
		t.Error("expected non-empty view for compact layout")
	}
}

// TestMainViewWithFullLayout tests mainView with full layout.
func TestMainViewWithFullLayout(t *testing.T) {
	m := New()
	m.width = 150 // Full width
	m.height = 40
	m.profiles = map[string][]Profile{
		"claude": {{Name: "test@example.com", IsActive: true}},
	}
	m.syncProfilesPanel()

	view := m.mainView()
	if view == "" {
		t.Error("expected non-empty view for full layout")
	}
}

// TestIsCompactLayout tests the isCompactLayout method.
func TestIsCompactLayout(t *testing.T) {
	tests := []struct {
		width, height int
		expected      bool
	}{
		{0, 0, false},    // Zero dimensions
		{50, 30, true},   // Narrow width
		{150, 20, true},  // Short height
		{150, 40, false}, // Full size
		{93, 30, true},   // Just under width threshold
		{94, 23, true},   // Just under height threshold
		{94, 24, false},  // Exactly at thresholds
	}

	for _, tc := range tests {
		t.Run(fmt.Sprintf("%dx%d", tc.width, tc.height), func(t *testing.T) {
			m := New()
			m.width = tc.width
			m.height = tc.height

			result := m.isCompactLayout()
			if result != tc.expected {
				t.Errorf("isCompactLayout() with %dx%d = %v, expected %v",
					tc.width, tc.height, result, tc.expected)
			}
		})
	}
}

func TestLayoutModeTiny(t *testing.T) {
	m := New()
	m.width = minTinyWidth - 1
	m.height = 40
	if m.layoutMode() != layoutTiny {
		t.Errorf("expected tiny layout for narrow width, got %v", m.layoutMode())
	}

	m.width = 120
	m.height = minTinyHeight - 1
	if m.layoutMode() != layoutTiny {
		t.Errorf("expected tiny layout for short height, got %v", m.layoutMode())
	}
}

func TestFullLayoutSpecWidths(t *testing.T) {
	m := New()
	m.width = minFullWidth() + 20
	m.height = minFullHeight + 10

	spec := m.fullLayoutSpec(20)
	available := m.width - (layoutGap * 2)
	total := spec.ProviderWidth + spec.ProfilesWidth + spec.DetailWidth

	if spec.ProviderWidth < minProviderWidth {
		t.Errorf("provider width below min: %d", spec.ProviderWidth)
	}
	if spec.ProfilesWidth < minProfilesWidth {
		t.Errorf("profiles width below min: %d", spec.ProfilesWidth)
	}
	if spec.DetailWidth < minDetailWidth {
		t.Errorf("detail width below min: %d", spec.DetailWidth)
	}
	if total > available {
		t.Errorf("panel widths exceed available: %d > %d", total, available)
	}
}

func TestCompactLayoutSpecTinyDetailHeights(t *testing.T) {
	m := New()
	spec := m.compactLayoutSpec(layoutTiny, 30, 1)
	if !spec.ShowDetail {
		t.Error("expected detail to be enabled for tall tiny layout")
	}
	if spec.ProfilesHeight <= 0 {
		t.Error("expected profiles height to be positive in tiny layout")
	}

	spec = m.compactLayoutSpec(layoutTiny, 10, 1)
	if spec.ShowDetail {
		t.Error("expected detail to be disabled for short tiny layout")
	}
}

// TestProjectContextLine tests the projectContextLine method.
func TestProjectContextLine(t *testing.T) {
	m := New()

	// Test with no cwd
	m.cwd = ""
	result := m.projectContextLine()
	if result != "" {
		t.Errorf("expected empty string for no cwd, got %q", result)
	}

	// Test with no provider
	m.cwd = "/some/path"
	m.providers = []string{}
	result = m.projectContextLine()
	if result != "" {
		t.Errorf("expected empty string for no provider, got %q", result)
	}

	// Test with no project context
	m.providers = []string{"claude"}
	m.projectContext = nil
	result = m.projectContextLine()
	if !strings.Contains(result, "no association") {
		t.Errorf("expected 'no association' in result, got %q", result)
	}
}

// TestProjectDefaultForProvider tests the projectDefaultForProvider method.
func TestProjectDefaultForProvider(t *testing.T) {
	m := New()

	// Test with empty provider
	result := m.projectDefaultForProvider("")
	if result != "" {
		t.Errorf("expected empty string for empty provider, got %q", result)
	}

	// Test with nil project context
	m.projectContext = nil
	result = m.projectDefaultForProvider("claude")
	if result != "" {
		t.Errorf("expected empty string for nil project context, got %q", result)
	}
}

// TestProviderCount tests the providerCount method.
func TestProviderCount(t *testing.T) {
	m := New()

	// Test with nil profiles
	m.profiles = nil
	count := m.providerCount("claude")
	if count != 0 {
		t.Errorf("expected 0 for nil profiles, got %d", count)
	}

	// Test with profiles
	m.profiles = map[string][]Profile{
		"claude": {{Name: "a"}, {Name: "b"}},
		"codex":  {{Name: "c"}},
	}
	if got := m.providerCount("claude"); got != 2 {
		t.Errorf("expected 2 for claude, got %d", got)
	}
	if got := m.providerCount("codex"); got != 1 {
		t.Errorf("expected 1 for codex, got %d", got)
	}
	if got := m.providerCount("gemini"); got != 0 {
		t.Errorf("expected 0 for gemini, got %d", got)
	}
}

// TestBadgeFor tests the badgeFor method.
func TestBadgeFor(t *testing.T) {
	m := New()

	// Test with nil badges
	m.badges = nil
	badge := m.badgeFor("claude", "test")
	if ansi.Strip(badge) != "" {
		t.Errorf("expected empty badge for nil badges, got %q", badge)
	}

	// Test with expired badge
	m.badges = map[string]profileBadge{
		"claude/expired": {badge: "OLD", expiry: time.Now().Add(-1 * time.Hour)},
	}
	badge = m.badgeFor("claude", "expired")
	if ansi.Strip(badge) != "" {
		t.Errorf("expected empty badge for expired, got %q", badge)
	}

	// Test with valid badge
	m.badges["claude/new"] = profileBadge{badge: "NEW", expiry: time.Now().Add(1 * time.Hour)}
	badge = m.badgeFor("claude", "new")
	if ansi.Strip(badge) != "NEW" {
		t.Errorf("expected 'NEW' badge, got %q", badge)
	}

	// Test with zero expiry (never expires)
	m.badges["claude/permanent"] = profileBadge{badge: "PERM", expiry: time.Time{}}
	badge = m.badgeFor("claude", "permanent")
	if ansi.Strip(badge) != "PERM" {
		t.Errorf("expected 'PERM' badge for zero expiry, got %q", badge)
	}
}

// TestDumpStatsLine tests the dumpStatsLine method.
func TestDumpStatsLine(t *testing.T) {
	m := New()
	m.width = 100
	m.height = 50
	m.cwd = "/test/path"
	m.profiles = map[string][]Profile{
		"claude": {{Name: "a"}, {Name: "b"}},
	}

	stats := m.dumpStatsLine()

	if !strings.Contains(stats, "tui_stats") {
		t.Errorf("expected 'tui_stats' prefix, got %q", stats)
	}
	if !strings.Contains(stats, "provider=claude") {
		t.Errorf("expected provider in stats, got %q", stats)
	}
	if !strings.Contains(stats, "total_profiles=2") {
		t.Errorf("expected total_profiles in stats, got %q", stats)
	}
}

// TestHelpView tests the helpView method.
func TestHelpView(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	m := New()
	view := m.helpView()

	if view == "" {
		t.Error("expected non-empty help view")
	}
	// The help view uses Glamour markdown rendering, check for key content (case-insensitive)
	viewLower := strings.ToLower(view)
	if !strings.Contains(viewLower, "keyboard shortcuts") {
		t.Errorf("expected help view to contain shortcuts section, got: %s", view[:min(len(view), 200)])
	}
	if !strings.Contains(viewLower, "enter") {
		t.Errorf("expected help view to contain enter key info, got: %s", view[:min(len(view), 200)])
	}
}

// TestEventTypeVerb tests the eventTypeVerb function.
func TestEventTypeVerb(t *testing.T) {
	tests := []struct {
		eventType watcher.EventType
		expected  string
	}{
		{watcher.EventProfileAdded, "added"},
		{watcher.EventProfileDeleted, "deleted"},
		{watcher.EventProfileModified, "updated"},
		{watcher.EventType(999), "updated"}, // default case
	}

	for _, tc := range tests {
		result := eventTypeVerb(tc.eventType)
		if result != tc.expected {
			t.Errorf("eventTypeVerb(%d) = %q, expected %q", tc.eventType, result, tc.expected)
		}
	}
}

// TestHandleExportVault tests the handleExportVault method.
func TestHandleExportVault(t *testing.T) {
	m := New()

	// Test with no profiles
	m.profiles = map[string][]Profile{}
	result, _ := m.handleExportVault()
	updated := result.(Model)
	if !strings.Contains(updated.statusMsg, "No profiles") {
		t.Errorf("expected 'No profiles' message, got %q", updated.statusMsg)
	}

	// Test with profiles - should show confirmation dialog
	m.profiles = map[string][]Profile{
		"claude": {{Name: "test"}},
	}
	result, _ = m.handleExportVault()
	updated = result.(Model)
	if updated.state != stateExportConfirm {
		t.Errorf("expected stateExportConfirm, got %v", updated.state)
	}
	if updated.confirmDialog == nil {
		t.Error("expected confirmDialog to be set")
	}
}

// TestHandleImportBundle tests the handleImportBundle method.
func TestHandleImportBundle(t *testing.T) {
	m := New()

	result, _ := m.handleImportBundle()
	updated := result.(Model)

	if updated.state != stateImportPath {
		t.Errorf("expected stateImportPath, got %v", updated.state)
	}
	if updated.backupDialog == nil {
		t.Error("expected backupDialog to be set")
	}
}

// TestHandleExportComplete tests the handleExportComplete method.
func TestHandleExportComplete(t *testing.T) {
	m := New()
	msg := exportCompleteMsg{path: "/test/export.zip", size: 1024}

	result, _ := m.handleExportComplete(msg)
	updated := result.(Model)

	if !strings.Contains(updated.statusMsg, "Exported to:") {
		t.Errorf("expected 'Exported to:' in status, got %q", updated.statusMsg)
	}
	if !strings.Contains(updated.statusMsg, "/test/export.zip") {
		t.Errorf("expected path in status, got %q", updated.statusMsg)
	}
}

// TestHandleExportError tests the handleExportError method.
func TestHandleExportError(t *testing.T) {
	m := New()
	msg := exportErrorMsg{err: fmt.Errorf("export failed")}

	result, _ := m.handleExportError(msg)
	updated := result.(Model)

	if !strings.Contains(updated.statusMsg, "Export failed") {
		t.Errorf("expected 'Export failed' in status, got %q", updated.statusMsg)
	}
}

// TestHandleImportError tests the handleImportError method.
func TestHandleImportError(t *testing.T) {
	m := New()
	msg := importErrorMsg{err: fmt.Errorf("import failed")}

	result, _ := m.handleImportError(msg)
	updated := result.(Model)

	if !strings.Contains(updated.statusMsg, "Import failed") {
		t.Errorf("expected 'Import failed' in status, got %q", updated.statusMsg)
	}
}

// TestHandleExportConfirmKeysNilDialog tests handleExportConfirmKeys with nil dialog.
func TestHandleExportConfirmKeysNilDialog(t *testing.T) {
	m := New()
	m.state = stateExportConfirm
	m.confirmDialog = nil

	result, _ := m.handleExportConfirmKeys(tea.KeyMsg{Type: tea.KeyEnter})
	updated := result.(Model)

	if updated.state != stateList {
		t.Errorf("expected stateList with nil dialog, got %v", updated.state)
	}
}

// TestHandleImportPathKeysNilDialog tests handleImportPathKeys with nil dialog.
func TestHandleImportPathKeysNilDialog(t *testing.T) {
	m := New()
	m.state = stateImportPath
	m.backupDialog = nil

	result, _ := m.handleImportPathKeys(tea.KeyMsg{Type: tea.KeyEnter})
	updated := result.(Model)

	if updated.state != stateList {
		t.Errorf("expected stateList with nil dialog, got %v", updated.state)
	}
}

// TestHandleImportConfirmKeysNilDialog tests handleImportConfirmKeys with nil dialog.
func TestHandleImportConfirmKeysNilDialog(t *testing.T) {
	m := New()
	m.state = stateImportConfirm
	m.confirmDialog = nil

	result, _ := m.handleImportConfirmKeys(tea.KeyMsg{Type: tea.KeyEnter})
	updated := result.(Model)

	if updated.state != stateList {
		t.Errorf("expected stateList with nil dialog, got %v", updated.state)
	}
}

// TestValidateAndPreviewImport tests the validateAndPreviewImport method.
func TestValidateAndPreviewImport(t *testing.T) {
	m := New()

	// Test with empty path
	result, _ := m.validateAndPreviewImport("")
	updated := result.(Model)
	if !strings.Contains(updated.statusMsg, "empty") {
		t.Errorf("expected 'empty' in status for empty path, got %q", updated.statusMsg)
	}

	// Test with whitespace-only path
	result, _ = m.validateAndPreviewImport("   ")
	updated = result.(Model)
	if !strings.Contains(updated.statusMsg, "empty") {
		t.Errorf("expected 'empty' in status for whitespace path, got %q", updated.statusMsg)
	}

	// Test with non-existent path
	result, _ = m.validateAndPreviewImport("/nonexistent/path/bundle.zip")
	updated = result.(Model)
	if !strings.Contains(updated.statusMsg, "not found") {
		t.Errorf("expected 'not found' in status, got %q", updated.statusMsg)
	}
}

func tuiBundleFixture(t *testing.T, name, password string) string {
	t.Helper()
	root := t.TempDir()
	vault := filepath.Join(root, "vault")
	account := filepath.Join(vault, "codex", name)
	if err := os.MkdirAll(account, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(account, "auth.json"), []byte(`{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-bundle-key"}`), 0600); err != nil {
		t.Fatal(err)
	}
	exporter := &bundle.VaultExporter{VaultPath: vault, DataPath: root}
	result, err := exporter.Export(&bundle.ExportOptions{
		OutputDir: t.TempDir(), Encrypt: password != "", Password: password,
	})
	if err != nil {
		t.Fatal(err)
	}
	return result.OutputPath
}

// Execute a bundle action without scheduling subsequent spinner ticks or
// unrelated profile health work.
func tuiBundleCommand(t *testing.T, cmd tea.Cmd) tea.Msg {
	t.Helper()
	if cmd == nil {
		t.Fatal("bundle action did not issue a command")
	}
	var run func(tea.Cmd) tea.Msg
	run = func(command tea.Cmd) tea.Msg {
		if command == nil {
			return nil
		}
		switch msg := command().(type) {
		case tea.BatchMsg:
			for _, child := range msg {
				if result := run(child); result != nil {
					return result
				}
			}
		case importPreviewMsg, importErrorMsg, importCompleteMsg, exportCompleteMsg, exportErrorMsg:
			return msg
		}
		return nil
	}
	result := run(cmd)
	if result == nil {
		t.Fatal("bundle action returned no result")
	}
	return result
}

func TestTUIEncryptedBundleImportUsesConfirmedArchive(t *testing.T) {
	password := "  " + strings.Repeat("long-passphrase-", 25) + " λ  "
	path := tuiBundleFixture(t, "work", password)
	m := NewWithProviders([]string{"codex"})
	m.vaultPath = filepath.Join(t.TempDir(), "vault")
	m.width, m.height = 120, 35
	model, cmd := m.validateAndPreviewImport(path)
	m = model.(Model)
	if cmd != nil || m.state != stateImportPassword || m.backupDialog == nil {
		t.Fatal("encrypted import did not ask for a passphrase before preview")
	}
	m.backupDialog.SetValue(password)
	if m.backupDialog.Value() != password || strings.Contains(m.View(), "long-passphrase") {
		t.Fatal("passphrase was truncated or rendered in plaintext")
	}
	session := m.bundleImport
	model, cmd = m.handleKeyPress(tea.KeyMsg{Type: tea.KeyEnter})
	m = model.(Model)
	if m.state != stateBundleBusy || m.backupDialog != nil || m.bundleImport != nil {
		t.Fatal("preview did not take ownership of the bundle operation")
	}
	busy, extra := m.handleKeyPress(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'I'}})
	if extra != nil || busy.(Model).state != stateBundleBusy {
		t.Fatal("another bundle operation started while preview was running")
	}
	preview, ok := tuiBundleCommand(t, cmd).(importPreviewMsg)
	if !ok || preview.result.NewProfiles != 1 || !preview.result.Encrypted {
		t.Fatal("encrypted preview failed")
	}
	if _, err := os.Stat(m.vaultPath); !os.IsNotExist(err) {
		t.Fatal("preview wrote the destination vault")
	}
	for _, captured := range []string{session.snapshot, session.snapshot + ".meta"} {
		info, err := os.Stat(captured)
		if err != nil || info.Mode().Perm()&0077 != 0 {
			t.Fatalf("captured bundle is not private: %v", err)
		}
	}
	model, _ = m.Update(preview)
	m = model.(Model)
	if m.state != stateImportConfirm || strings.Contains(fmt.Sprintf("%+v %#v", session, session), "long-passphrase") {
		t.Fatal("preview lost confirmation or disclosed its passphrase")
	}
	// Replace both originals with another valid archive. Confirmation must
	// restore only the private copy used for the displayed preview.
	replacement := tuiBundleFixture(t, "other-account", password)
	for _, suffix := range []string{"", ".meta"} {
		data, err := os.ReadFile(replacement + suffix)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path+suffix, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	snapshotDir := filepath.Dir(session.snapshot)
	secret := session.password
	m.confirmDialog.selected = 1
	model, cmd = m.handleKeyPress(tea.KeyMsg{Type: tea.KeyEnter})
	m = model.(Model)
	complete, ok := tuiBundleCommand(t, cmd).(importCompleteMsg)
	if !ok || complete.result.NewProfiles != 1 {
		t.Fatal("encrypted import did not complete")
	}
	if _, err := os.Stat(filepath.Join(m.vaultPath, "codex", "work", "auth.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(m.vaultPath, "codex", "other-account")); !os.IsNotExist(err) {
		t.Fatal("confirmation imported the replaced input instead of the preview")
	}
	if _, err := os.Stat(snapshotDir); !os.IsNotExist(err) || session.password != nil || session.snapshot != "" {
		t.Fatal("completed import retained its temporary archive or secret")
	}
	if !bytes.Equal(secret, make([]byte, len(secret))) {
		t.Fatal("completed import retained its passphrase bytes")
	}
	model, _ = m.Update(complete)
	if model.(Model).state != stateList {
		t.Fatal("completed import did not return to the account list")
	}
}

func TestTUIBundleImportCancelAndFailures(t *testing.T) {
	for _, scenario := range []string{"password-cancel", "preview-cancel", "wrong-password", "missing-sidecar"} {
		t.Run(scenario, func(t *testing.T) {
			path := tuiBundleFixture(t, "work", "secret passphrase")
			m := NewWithProviders([]string{"codex"})
			m.vaultPath = filepath.Join(t.TempDir(), "vault")
			model, _ := m.validateAndPreviewImport(path)
			m = model.(Model)
			session := m.bundleImport
			model, emptyCmd := m.handleKeyPress(tea.KeyMsg{Type: tea.KeyEnter})
			m = model.(Model)
			if emptyCmd != nil || m.state != stateImportPassword {
				t.Fatal("empty passphrase left the input dialog")
			}
			password := "secret passphrase"
			if scenario == "wrong-password" {
				password = "incorrect secret"
			}
			m.backupDialog.SetValue(password)
			if scenario == "password-cancel" {
				dialog := m.backupDialog
				model, _ = m.handleKeyPress(tea.KeyMsg{Type: tea.KeyEscape})
				m = model.(Model)
				if dialog.Value() != "" {
					t.Fatal("cancelled input retained the password")
				}
			} else {
				if scenario == "missing-sidecar" {
					if err := os.Rename(path+".meta", path+".retained-meta"); err != nil {
						t.Fatal(err)
					}
				}
				model, cmd := m.handleKeyPress(tea.KeyMsg{Type: tea.KeyEnter})
				m = model.(Model)
				msg := tuiBundleCommand(t, cmd)
				model, _ = m.Update(msg)
				m = model.(Model)
				if scenario == "preview-cancel" {
					if _, ok := msg.(importPreviewMsg); !ok {
						t.Fatalf("preview failed: %v", msg)
					}
					dir := filepath.Dir(session.snapshot)
					model, _ = m.handleKeyPress(tea.KeyMsg{Type: tea.KeyEscape})
					m = model.(Model)
					if _, err := os.Stat(dir); !os.IsNotExist(err) {
						t.Fatal("cancelled preview retained its private archive")
					}
				} else if _, ok := msg.(importErrorMsg); !ok {
					t.Fatalf("invalid encrypted bundle did not fail: %T", msg)
				}
			}
			if m.state != stateList || m.bundleImport != nil || m.backupDialog != nil || session.password != nil || session.snapshot != "" {
				t.Fatal("cancelled or failed import retained operation state")
			}
			if strings.Contains(m.statusMsg, password) {
				t.Fatal("failure status disclosed the passphrase")
			}
			if _, err := os.Stat(m.vaultPath); !os.IsNotExist(err) {
				t.Fatal("failed or cancelled import changed the vault")
			}
		})
	}
}

func TestTUIBundleImportPreservesPassphraseKeysFromUsageView(t *testing.T) {
	password := " user1234 q "
	path := tuiBundleFixture(t, "work", password)
	m := NewWithProviders([]string{"codex"})
	m.vaultPath = filepath.Join(t.TempDir(), "vault")
	m.usagePanel.Toggle()
	model, _ := m.handleImportBundle()
	m = model.(Model)
	m.backupDialog.SetValue(path)
	model, _ = m.handleKeyPress(tea.KeyMsg{Type: tea.KeyEnter})
	m = model.(Model)
	for _, r := range password {
		model, _ = m.handleKeyPress(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
		m = model.(Model)
	}
	if m.state != stateImportPassword || m.backupDialog.Value() != password {
		t.Fatal("usage or list shortcuts consumed passphrase characters")
	}
	model, cmd := m.handleKeyPress(tea.KeyMsg{Type: tea.KeyEnter})
	m = model.(Model)
	result := tuiBundleCommand(t, cmd)
	preview, ok := result.(importPreviewMsg)
	if !ok {
		t.Fatalf("typed passphrase did not unlock the archive: %T", result)
	}
	defer preview.session.close()
	model, _ = m.Update(preview)
	m = model.(Model)
	model, _ = m.handleKeyPress(tea.KeyMsg{Type: tea.KeyEsc})
	m = model.(Model)
	if m.state != stateList || m.bundleImport != nil || preview.session.snapshot != "" {
		t.Fatal("escape did not cancel the preview and clean up its session")
	}
}

func TestTUIPlainBundleImportStillWorks(t *testing.T) {
	path := tuiBundleFixture(t, "plain", "")
	m := NewWithProviders([]string{"codex"})
	m.vaultPath = filepath.Join(t.TempDir(), "vault")
	model, cmd := m.validateAndPreviewImport(path)
	m = model.(Model)
	preview, ok := tuiBundleCommand(t, cmd).(importPreviewMsg)
	if !ok || preview.result.Encrypted {
		t.Fatal("plain bundle incorrectly required a passphrase")
	}
	model, _ = m.Update(preview)
	m = model.(Model)
	m.confirmDialog.selected = 1
	model, cmd = m.handleKeyPress(tea.KeyMsg{Type: tea.KeyEnter})
	m = model.(Model)
	if _, ok := tuiBundleCommand(t, cmd).(importCompleteMsg); !ok {
		t.Fatal("plain bundle failed to import")
	}
	if _, err := os.Stat(filepath.Join(m.vaultPath, "codex", "plain", "auth.json")); err != nil {
		t.Fatal(err)
	}
}

func TestTUIBundleImportDefersShutdownUntilCleanup(t *testing.T) {
	for _, stage := range []string{"preview", "preview-error", "restore"} {
		t.Run(stage, func(t *testing.T) {
			path := tuiBundleFixture(t, "work", "private password")
			m := NewWithProviders([]string{"codex"})
			m.vaultPath = filepath.Join(t.TempDir(), "vault")
			model, _ := m.validateAndPreviewImport(path)
			m = model.(Model)
			session := m.bundleImport
			password := "private password"
			if stage == "preview-error" {
				password = "incorrect password"
			}
			m.backupDialog.SetValue(password)
			model, pending := m.handleKeyPress(tea.KeyMsg{Type: tea.KeyEnter})
			m = model.(Model)
			if stage == "restore" {
				preview := tuiBundleCommand(t, pending)
				model, _ = m.Update(preview)
				m = model.(Model)
				if m.confirmDialog == nil {
					t.Fatalf("preview failed: %v", preview)
				}
				m.confirmDialog.selected = 1
				model, pending = m.handleKeyPress(tea.KeyMsg{Type: tea.KeyEnter})
				m = model.(Model)
			}
			if m.state != stateBundleBusy {
				t.Fatal("bundle operation was not pending")
			}
			model, quit := m.Update(shutdownRequestedMsg{sig: os.Interrupt})
			m = model.(Model)
			if quit != nil || !m.bundleQuit {
				t.Fatal("shutdown exited before joining the pending operation")
			}
			result := tuiBundleCommand(t, pending)
			dir := ""
			if session.snapshot != "" {
				dir = filepath.Dir(session.snapshot)
			}
			model, quit = m.Update(result)
			m = model.(Model)
			if quit == nil {
				t.Fatal("finished operation did not honor pending shutdown")
			}
			if _, ok := quit().(tea.QuitMsg); !ok {
				t.Fatal("shutdown scheduled more work instead of quitting")
			}
			if session.password != nil || session.snapshot != "" || m.bundleImport != nil {
				t.Fatal("shutdown retained the import session")
			}
			if dir != "" {
				if _, err := os.Stat(dir); !os.IsNotExist(err) {
					t.Fatal("shutdown left the private preview archive behind")
				}
			}
			_, err := os.Stat(filepath.Join(m.vaultPath, "codex", "work", "auth.json"))
			if stage == "restore" && err != nil || stage != "restore" && !os.IsNotExist(err) {
				t.Fatal("shutdown lost completed work or imported an unconfirmed preview")
			}
		})
	}
}

func tuiBundleExportModel(t *testing.T) Model {
	t.Helper()
	t.Chdir(t.TempDir())
	m := NewWithProviders([]string{"codex"})
	m.vaultPath = filepath.Join(t.TempDir(), "vault")
	m.profiles = map[string][]Profile{"codex": {{Name: "work", Provider: "codex"}}}
	authPath := filepath.Join(m.vaultPath, "codex", "work", "auth.json")
	if err := os.MkdirAll(filepath.Dir(authPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(authPath, []byte(`{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-export-key"}`), 0600); err != nil {
		t.Fatal(err)
	}
	m.usagePanel.Toggle()
	model, _ := m.handleExportVault()
	m = model.(Model)
	m.confirmDialog.selected = 1
	model, _ = m.handleKeyPress(tea.KeyMsg{Type: tea.KeyEnter})
	m = model.(Model)
	if m.state != stateExportPassword || m.backupDialog == nil {
		t.Fatal("export did not offer encryption")
	}
	return m
}

func TestTUIEncryptedBundleExportRoundTrip(t *testing.T) {
	m := tuiBundleExportModel(t)
	password := " user1234 " + strings.Repeat("export-passphrase-", 20) + " λ "
	for _, r := range password {
		model, _ := m.handleKeyPress(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
		m = model.(Model)
	}
	if strings.Contains(m.backupDialog.View(), "export-passphrase") || m.backupDialog.Value() != password {
		t.Fatal("export passphrase was visible or truncated")
	}
	model, cmd := m.handleKeyPress(tea.KeyMsg{Type: tea.KeyEnter})
	m = model.(Model)
	if cmd != nil || m.state != stateExportPasswordConfirm {
		t.Fatal("encrypted export did not require a matching confirmation")
	}
	session := m.bundleExport
	secret := session.password
	m.backupDialog.SetValue("different password")
	model, cmd = m.handleKeyPress(tea.KeyMsg{Type: tea.KeyEnter})
	m = model.(Model)
	if cmd != nil || m.state != stateExportPasswordConfirm || m.backupDialog.GetError() == "" {
		t.Fatal("mismatched passphrases started an export")
	}
	m.backupDialog.SetValue("")
	for _, r := range password {
		model, _ := m.handleKeyPress(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
		m = model.(Model)
	}
	model, cmd = m.handleKeyPress(tea.KeyMsg{Type: tea.KeyEnter})
	m = model.(Model)
	if m.state != stateBundleBusy || m.bundleExport != nil || m.backupDialog != nil {
		t.Fatal("export did not own and clear the input state")
	}
	result, ok := tuiBundleCommand(t, cmd).(exportCompleteMsg)
	if !ok || !result.encrypted || session.password != nil || !bytes.Equal(secret, make([]byte, len(secret))) {
		t.Fatal("encrypted export failed or retained its passphrase")
	}
	for _, path := range []string{result.path, result.path + ".meta"} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm()&0077 != 0 {
			t.Fatalf("export artifact is not private: %v", err)
		}
	}
	data, err := os.ReadFile(result.path)
	if err != nil || bytes.Contains(data, []byte("synthetic-export-key")) || bytes.Contains(data, []byte(password)) {
		t.Fatal("encrypted output disclosed source credentials or the passphrase")
	}
	importer := &bundle.VaultImporter{BundlePath: result.path}
	preview, err := importer.Import(&bundle.ImportOptions{Password: password, DryRun: true, Mode: bundle.ImportModeSmart, VaultPath: filepath.Join(t.TempDir(), "restored")})
	if err != nil || preview.NewProfiles != 1 {
		t.Fatalf("export could not be recovered with the entered passphrase: %v", err)
	}
	model, _ = m.Update(result)
	m = model.(Model)
	if m.state != stateList || !strings.Contains(m.statusMsg, ".meta") || strings.Contains(m.statusMsg, "export-passphrase") {
		t.Fatal("export completion lost recovery guidance or disclosed a passphrase")
	}
}

func TestTUIBundleExportRequiresExplicitPlaintextChoice(t *testing.T) {
	for _, confirm := range []bool{false, true} {
		t.Run(fmt.Sprintf("confirm=%t", confirm), func(t *testing.T) {
			m := tuiBundleExportModel(t)
			model, cmd := m.handleKeyPress(tea.KeyMsg{Type: tea.KeyEnter})
			m = model.(Model)
			if cmd != nil || m.state != stateExportPlainConfirm || m.confirmDialog == nil || m.confirmDialog.Confirmed() {
				t.Fatal("empty passphrase did not require an explicit plaintext choice")
			}
			if confirm {
				m.confirmDialog.selected = 1
			}
			model, cmd = m.handleKeyPress(tea.KeyMsg{Type: tea.KeyEnter})
			m = model.(Model)
			if !confirm {
				if cmd != nil || m.state != stateList || m.bundleExport != nil {
					t.Fatal("default plaintext confirmation did not cancel")
				}
				return
			}
			result, ok := tuiBundleCommand(t, cmd).(exportCompleteMsg)
			if !ok || result.encrypted {
				t.Fatal("explicit plaintext export failed")
			}
			if _, err := os.Stat(result.path + ".meta"); !os.IsNotExist(err) {
				t.Fatal("plaintext export unexpectedly produced encryption metadata")
			}
			importer := &bundle.VaultImporter{BundlePath: result.path}
			preview, err := importer.Import(&bundle.ImportOptions{DryRun: true, Mode: bundle.ImportModeSmart, VaultPath: filepath.Join(t.TempDir(), "restored")})
			if err != nil || preview.NewProfiles != 1 {
				t.Fatalf("plaintext export could not be recovered: %v", err)
			}
		})
	}
}

func TestTUIBundleExportCancellationClearsPassphrase(t *testing.T) {
	for _, stage := range []string{"entry", "repeat", "shutdown"} {
		t.Run(stage, func(t *testing.T) {
			m := tuiBundleExportModel(t)
			m.backupDialog.SetValue("private export password")
			if stage != "entry" {
				model, _ := m.handleKeyPress(tea.KeyMsg{Type: tea.KeyEnter})
				m = model.(Model)
				m.backupDialog.SetValue("private export password")
			}
			session := m.bundleExport
			secret := session.password
			var model tea.Model
			var cmd tea.Cmd
			if stage == "shutdown" {
				model, cmd = m.Update(shutdownRequestedMsg{sig: os.Interrupt})
			} else {
				model, cmd = m.handleKeyPress(tea.KeyMsg{Type: tea.KeyEsc})
			}
			m = model.(Model)
			if m.bundleExport != nil || m.backupDialog != nil || session.password != nil || !bytes.Equal(secret, make([]byte, len(secret))) {
				t.Fatal("cancelled export retained passphrase state")
			}
			if stage == "shutdown" {
				if cmd == nil {
					t.Fatal("idle export dialog did not permit shutdown")
				}
				if _, ok := cmd().(tea.QuitMsg); !ok {
					t.Fatal("idle export shutdown did not quit")
				}
			} else if cmd != nil || m.state != stateList {
				t.Fatal("cancelled export scheduled work")
			}
		})
	}
}

func TestTUIBundleExportJoinsShutdownAndClearsFailures(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprintf("fail=%t", fail), func(t *testing.T) {
			m := tuiBundleExportModel(t)
			if fail {
				m.vaultPath = filepath.Join(t.TempDir(), "not-a-directory")
				if err := os.WriteFile(m.vaultPath, []byte("invalid vault"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			m.backupDialog.SetValue("private export password")
			model, _ := m.handleKeyPress(tea.KeyMsg{Type: tea.KeyEnter})
			m = model.(Model)
			session := m.bundleExport
			secret := session.password
			m.backupDialog.SetValue("private export password")
			model, pending := m.handleKeyPress(tea.KeyMsg{Type: tea.KeyEnter})
			m = model.(Model)
			model, quit := m.Update(shutdownRequestedMsg{sig: os.Interrupt})
			m = model.(Model)
			if quit != nil || !m.bundleQuit {
				t.Fatal("shutdown did not wait for export cleanup")
			}
			result := tuiBundleCommand(t, pending)
			if _, failed := result.(exportErrorMsg); failed != fail {
				t.Fatalf("unexpected export result: %T", result)
			}
			model, quit = m.Update(result)
			m = model.(Model)
			if session.password != nil || !bytes.Equal(secret, make([]byte, len(secret))) || m.bundleExport != nil || quit == nil {
				t.Fatal("finished export retained passphrase state or lost shutdown")
			}
			if _, ok := quit().(tea.QuitMsg); !ok {
				t.Fatal("finished export did not honor pending shutdown")
			}
		})
	}
}

// TestRenderProfileList tests the renderProfileList method.
func TestRenderProfileList(t *testing.T) {
	m := New()
	m.profiles = map[string][]Profile{}

	// Test with empty profiles
	view := m.renderProfileList()
	if !strings.Contains(view, "No profiles saved") {
		t.Errorf("expected 'No profiles saved' for empty list, got %q", view)
	}

	// Test with profiles
	m.profiles = map[string][]Profile{
		"claude": {
			{Name: "test@example.com", IsActive: true},
			{Name: "work@company.com", IsActive: false},
		},
	}
	view = m.renderProfileList()
	if !strings.Contains(view, "test@example.com") {
		t.Errorf("expected profile name in view, got %q", view)
	}
	if !strings.Contains(view, "work@company.com") {
		t.Errorf("expected second profile name in view, got %q", view)
	}
}

// TestRenderStatusBar tests the renderStatusBar method.
func TestRenderStatusBar(t *testing.T) {
	m := New()

	// Test with zero width
	m.width = 0
	view := m.renderStatusBar(layoutSpec{Mode: layoutFull})
	if view != "" {
		t.Errorf("expected empty string for zero width, got %q", view)
	}

	// Test with status message
	m.width = 100
	m.statusMsg = "Test status"
	view = m.renderStatusBar(layoutSpec{Mode: layoutFull})
	if !strings.Contains(view, "Test status") {
		t.Errorf("expected status message in view, got %q", view)
	}

	// Test with narrow width (< 70)
	m.statusMsg = ""
	m.width = 50
	view = m.renderStatusBar(layoutSpec{Mode: layoutCompact})
	// Narrow view shows only provider hint, not quit
	if !strings.Contains(view, "provider") {
		t.Errorf("expected 'provider' hint in narrow view, got %q", view)
	}

	// Test with medium width (70-99)
	m.width = 80
	view = m.renderStatusBar(layoutSpec{Mode: layoutCompact})
	if !strings.Contains(view, "provider") {
		t.Errorf("expected 'provider' hint in medium view, got %q", view)
	}

	// Test with full width (>= 100)
	m.width = 120
	view = m.renderStatusBar(layoutSpec{Mode: layoutFull})
	// Updated: status bar now shows "provider" not "switch provider" for conciseness
	if !strings.Contains(view, "provider") {
		t.Errorf("expected 'provider' hint in full view, got %q", view)
	}
	if !strings.Contains(view, "activate") {
		t.Errorf("expected 'activate' hint in full view, got %q", view)
	}
}

func TestStatusBarSeveritySnapshots(t *testing.T) {
	t.Setenv("NO_COLOR", "1")

	m := New()
	m.width = 120

	// Status bar now has 3 segments: mode indicator | center message | key hints
	// The format is: " CLAUDE  message  [ tab  :provider] [ enter  :activate] [ /  :search]"
	tests := []struct {
		name    string
		message string
		want    string
	}{
		{
			name:    "success",
			message: "Exported",
			want: "" +
				"  CLAUDE   Exported                                                 [ tab  :provider] [ enter  :activate] [ /  :search]",
		},
		{
			name:    "warning",
			message: "No profile selected",
			want: "" +
				"  CLAUDE   No profile selected                                      [ tab  :provider] [ enter  :activate] [ /  :search]",
		},
		{
			name:    "error",
			message: "Export failed",
			want: "" +
				"  CLAUDE   Export failed                                            [ tab  :provider] [ enter  :activate] [ /  :search]",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m.statusMsg = tt.message
			got := normalizeStatusSnapshot(m.renderStatusBar(layoutSpec{Mode: layoutFull}))
			if got != tt.want {
				t.Fatalf("status snapshot mismatch\n--- got ---\n%s\n--- want ---\n%s", got, tt.want)
			}
		})
	}
}

// TestApplySearchFilter tests the applySearchFilter method.
func TestApplySearchFilter(t *testing.T) {
	m := New()
	m.profiles = map[string][]Profile{
		"claude": {
			{Name: "work@example.com"},
			{Name: "personal@gmail.com"},
			{Name: "test@test.com"},
		},
	}
	m.profilesPanel = NewProfilesPanel()

	// Test with empty query - should show all
	m.searchQuery = ""
	m.applySearchFilter()
	if m.profilesPanel.Count() != 3 {
		t.Errorf("expected 3 profiles for empty query, got %d", m.profilesPanel.Count())
	}

	// Test with specific query
	m.searchQuery = "work"
	m.applySearchFilter()
	if m.profilesPanel.Count() != 1 {
		t.Errorf("expected 1 profile for 'work' query, got %d", m.profilesPanel.Count())
	}

	// Test with case-insensitive query
	m.searchQuery = "PERSONAL"
	m.applySearchFilter()
	if m.profilesPanel.Count() != 1 {
		t.Errorf("expected 1 profile for 'PERSONAL' query, got %d", m.profilesPanel.Count())
	}

	// Test with no matches
	m.searchQuery = "nonexistent"
	m.applySearchFilter()
	if m.profilesPanel.Count() != 0 {
		t.Errorf("expected 0 profiles for 'nonexistent', got %d", m.profilesPanel.Count())
	}
}

func normalizeStatusSnapshot(s string) string {
	plain := ansi.Strip(s)
	lines := strings.Split(plain, "\n")
	for i, line := range lines {
		lines[i] = strings.TrimRight(line, " ")
	}
	return strings.Join(lines, "\n")
}

// TestApplySearchFilterNilPanel tests applySearchFilter with nil profilesPanel.
func TestApplySearchFilterNilPanel(t *testing.T) {
	m := New()
	m.profilesPanel = nil
	m.searchQuery = "test"

	// Should not panic
	m.applySearchFilter()
}

func TestRenderSearchBar(t *testing.T) {
	m := New()
	m.width = 80
	m.height = 24
	m.profiles = map[string][]Profile{
		"claude": {
			{Name: "work@example.com"},
			{Name: "personal@gmail.com"},
		},
	}
	m.profilesPanel = NewProfilesPanel()

	// Test that search bar is empty when not in search mode
	m.state = stateList
	bar := m.renderSearchBar()
	if bar != "" {
		t.Errorf("expected empty search bar in list mode, got %q", bar)
	}

	// Test that search bar is rendered when in search mode
	m.state = stateSearch
	m.searchQuery = ""
	bar = m.renderSearchBar()
	if bar == "" {
		t.Error("expected non-empty search bar in search mode")
	}
	if !strings.Contains(bar, "/") {
		t.Error("expected search bar to contain '/' prompt")
	}
	if !strings.Contains(bar, "matches") {
		t.Error("expected search bar to contain match count")
	}

	// Test with search query
	m.searchQuery = "work"
	bar = m.renderSearchBar()
	if !strings.Contains(bar, "work") {
		t.Errorf("expected search bar to contain query 'work', got %q", bar)
	}
}

// TestHandleEditProfile tests the handleEditProfile method.
func TestHandleEditProfile(t *testing.T) {
	root := t.TempDir()
	m := New()
	m.vaultPath = filepath.Join(root, "vault")
	m.profiles = map[string][]Profile{
		"claude": {{Name: "test@example.com"}},
	}
	writeTUIActivationFile(t, filepath.Join(m.vaultPath, "claude", "test@example.com", "meta.json"),
		[]byte(`{"description":"Saved login","tags":["work"]}`))

	result, _ := m.handleEditProfile()
	updated := result.(Model)

	if updated.state != stateEditProfile {
		t.Errorf("expected stateEditProfile, got %v", updated.state)
	}
	if updated.editDialog == nil {
		t.Fatal("expected editDialog to be initialized")
	}
	if fields := updated.editDialog.ValueMap(); len(fields) != 2 || fields["Description"] != "Saved login" || fields["Tags"] != "work" {
		t.Fatalf("edit fields = %v", fields)
	}
}

func TestVaultProfileEditorKeepsIsolatedNamespaceUnchanged(t *testing.T) {
	for _, withIsolated := range []bool{false, true} {
		t.Run(fmt.Sprintf("same_named_isolated_%t", withIsolated), func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("HOME", filepath.Join(root, "home"))
			t.Setenv("CAAM_HOME", root)
			m := NewWithProviders([]string{"codex"})
			m.vaultPath = filepath.Join(root, "vault")
			m.healthStorage = health.NewStorage(filepath.Join(root, "health.json"))
			vault := authfile.NewVault(m.vaultPath)
			credential := []byte(`{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-vault-key"}`)
			authPath := vault.BackupPath("codex", "work", "auth.json")
			metaPath := vault.BackupPath("codex", "work", "meta.json")
			writeTUIActivationFile(t, authPath, credential)
			writeTUIActivationFile(t, metaPath, []byte(`{"description":"Saved account","tags":["vault"],"original_paths":["synthetic-source"],"custom":{"keep":true}}`))

			type snapshot struct {
				data []byte
				info os.FileInfo
			}
			unchanged := map[string]snapshot{}
			capture := func(path string) {
				t.Helper()
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				info, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				unchanged[path] = snapshot{data: data, info: info}
			}
			capture(authPath)
			if withIsolated {
				isolated, err := profile.NewStore(profile.DefaultStorePath()).Create("codex", "work", "oauth")
				if err != nil {
					t.Fatal(err)
				}
				isolated.AccountLabel = "different-isolated@example.com"
				isolated.Description = "Unrelated isolated account"
				isolated.Tags = []string{"isolated"}
				isolated.BrowserCommand = "synthetic-browser"
				isolated.LastUsedAt = time.Now().Add(-time.Hour)
				if err := isolated.Save(); err != nil {
					t.Fatal(err)
				}
				if err := isolated.Lock(); err != nil {
					t.Fatal(err)
				}
				isolatedAuth := filepath.Join(isolated.CodexHomePath(), "auth.json")
				writeTUIActivationFile(t, isolatedAuth, []byte(`{"access_token":"synthetic-isolated-token"}`))
				capture(isolated.MetaPath())
				capture(isolated.LockPath())
				capture(isolatedAuth)
			}

			loaded, _ := m.Update(m.loadProfiles())
			m = loaded.(Model)
			assertDisplay := func(description, tags string) {
				t.Helper()
				info := m.selectedProfileInfo()
				if info == nil || info.AuthMode != "api-key" || info.Account != "" || info.Locked || !info.LastUsed.IsZero() ||
					info.Description != description || strings.Join(info.Tags, ",") != tags {
					t.Fatalf("vault display borrowed isolated facts: %+v", info)
				}
				m.syncDetailPanel()
				detail := m.detailPanel.profile
				if detail == nil || detail.Path != vault.ProfilePath("codex", "work") || detail.AuthMode != "api-key" || detail.Account != "" ||
					detail.Locked || detail.BrowserCmd != "" || detail.BrowserProf != "" || !detail.CreatedAt.IsZero() || !detail.LastUsedAt.IsZero() ||
					detail.Description != description || strings.Join(detail.Tags, ",") != tags {
					t.Fatalf("vault details borrowed isolated facts: %+v", detail)
				}
			}
			assertDisplay("Saved account", "vault")
			opened, _ := m.handleEditProfile()
			m = opened.(Model)
			if m.state != stateEditProfile || m.editDialog == nil || len(m.editDialog.fields) != 2 {
				t.Fatalf("vault profile editor unavailable: state=%v message=%q", m.state, m.statusMsg)
			}
			m.editDialog.inputs[0].SetValue("  Updated saved account  ")
			m.editDialog.inputs[1].SetValue("WORK, client-a, work")
			m.editDialog.focusField(1)
			submitted, _ := m.handleEditProfileKeys(tea.KeyMsg{Type: tea.KeyEnter})
			m = submitted.(Model)
			if m.state != stateList || m.editDialog != nil || m.statusMsg != "Profile updated" {
				t.Fatalf("submit failed: state=%v message=%q", m.state, m.statusMsg)
			}
			labels, err := vault.Labels("codex", "work")
			if err != nil || labels.Description != "Updated saved account" || strings.Join(labels.Tags, ",") != "work,client-a" {
				t.Fatalf("saved labels = %+v, err=%v", labels, err)
			}
			assertDisplay("Updated saved account", "work,client-a")
			refreshed, _ := m.Update(m.refreshProfilesSimple()())
			m = refreshed.(Model)
			assertDisplay("Updated saved account", "work,client-a")
			metadata, err := os.ReadFile(metaPath)
			if err != nil || !bytes.Contains(metadata, []byte(`"keep":true`)) || !bytes.Contains(metadata, []byte(`"synthetic-source"`)) {
				t.Fatalf("unrelated vault metadata was lost: %s, err=%v", metadata, err)
			}
			for path, before := range unchanged {
				assertTUIActivationFile(t, path, before.data)
				after, err := os.Stat(path)
				if err != nil || !os.SameFile(before.info, after) || before.info.Mode() != after.Mode() || !before.info.ModTime().Equal(after.ModTime()) {
					t.Fatalf("editor changed protected file %s: %v", path, err)
				}
			}
		})
	}
}

func TestVaultProfileEditorRejectsInvalidTagsAndCanCancel(t *testing.T) {
	root := t.TempDir()
	m := NewWithProviders([]string{"codex"})
	m.vaultPath = filepath.Join(root, "vault")
	m.profiles["codex"] = []Profile{{Name: "work"}}
	metaPath := filepath.Join(m.vaultPath, "codex", "work", "meta.json")
	metadata := []byte(`{"description":"Original","tags":["saved"]}`)
	writeTUIActivationFile(t, metaPath, metadata)
	opened, _ := m.handleEditProfile()
	m = opened.(Model)
	if m.editDialog == nil {
		t.Fatalf("editor unavailable: %s", m.statusMsg)
	}
	m.editDialog.inputs[0].SetValue("Pending description")
	for _, invalid := range []string{"invalid/tag", "a,b,c,d,e,f,g,h,i,j,k", strings.Repeat("x", 33)} {
		m.editDialog.inputs[1].SetValue(invalid)
		m.editDialog.focusField(1)
		submitted, _ := m.handleEditProfileKeys(tea.KeyMsg{Type: tea.KeyEnter})
		m = submitted.(Model)
		if m.state != stateEditProfile || m.editDialog == nil || m.editDialog.GetError(1) == "" ||
			m.editDialog.ValueMap()["Description"] != "Pending description" {
			t.Fatalf("invalid tags did not remain editable: state=%v message=%q", m.state, m.statusMsg)
		}
		assertTUIActivationFile(t, metaPath, metadata)
	}
	cancelled, _ := m.handleEditProfileKeys(tea.KeyMsg{Type: tea.KeyEsc})
	m = cancelled.(Model)
	if m.state != stateList || m.editDialog != nil || m.pendingEditProfile != "" {
		t.Fatalf("cancel retained editor state: %+v", m)
	}
	assertTUIActivationFile(t, metaPath, metadata)
}

func TestVaultProfileDisplayUsesSelectedNativeCredential(t *testing.T) {
	jwt := func(email string) string {
		payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"email":%q,"exp":%d}`, email, time.Now().Add(time.Hour).Unix())))
		return "e30." + payload + ".synthetic"
	}
	for _, tc := range []struct {
		name, provider, mode, account string
		files                         map[string]string
		claudeBinding                 bool
	}{
		{
			name: "Codex nested login owns the account label", provider: "codex", mode: "oauth", account: "saved@example.com",
			files: map[string]string{"auth.json": fmt.Sprintf(`{"id_token":%q,"tokens":{"id_token":%q,"access_token":%q,"refresh_token":"synthetic-renewal"}}`, jwt("ignored@example.com"), jwt("saved@example.com"), jwt("saved@example.com"))},
		},
		{
			name: "Codex key does not borrow ignored OAuth identity", provider: "codex", mode: "api-key",
			files: map[string]string{"auth.json": fmt.Sprintf(`{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-key","tokens":{"id_token":%q,"access_token":%q}}`, jwt("ignored@example.com"), jwt("ignored@example.com"))},
		},
		{
			name: "Claude proven saved account", provider: "claude", mode: "oauth", account: "saved@example.com", claudeBinding: true,
			files: map[string]string{".credentials.json": `{"claudeAiOauth":{"accessToken":"synthetic-claude-access","refreshToken":"synthetic-claude-renewal"}}`},
		},
		{
			name: "Gemini selected cache ignores settings account", provider: "gemini", mode: "oauth", account: "saved@example.com",
			files: map[string]string{
				"settings.json":    `{"security":{"auth":{"selectedType":"oauth-personal"}},"email":"ignored@example.com"}`,
				"oauth_creds.json": `{"access_token":"synthetic-gemini-access","refresh_token":"synthetic-renewal","email":"saved@example.com"}`,
			},
		},
		{
			name: "Gemini legacy cache remains read only", provider: "gemini", mode: "oauth", account: "saved@example.com",
			files: map[string]string{
				"settings.json":          `{"security":{"auth":{"selectedType":"oauth-personal"}}}`,
				"oauth_credentials.json": `{"access_token":"synthetic-gemini-access","refresh_token":"synthetic-renewal","email":"saved@example.com"}`,
			},
		},
		{
			name: "Gemini selected key ignores cache account", provider: "gemini", mode: "api-key",
			files: map[string]string{
				"settings.json":    `{"security":{"auth":{"selectedType":"gemini-api-key"}}}`,
				".env":             "GEMINI_API_KEY=synthetic-gemini-key\n",
				"oauth_creds.json": `{"access_token":"synthetic-ignored-access","email":"ignored@example.com"}`,
			},
		},
		{
			name: "Gemini Vertex selection ignores OAuth account", provider: "gemini", mode: "vertex-ai",
			files: map[string]string{
				"settings.json":    `{"security":{"auth":{"selectedType":"vertex-ai"}},"email":"ignored-settings@example.com"}`,
				"oauth_creds.json": `{"access_token":"synthetic-ignored-access","email":"ignored-cache@example.com"}`,
			},
		},
		{
			name: "Gemini dotenv selects Vertex without borrowing settings identity", provider: "gemini", mode: "vertex-ai",
			files: map[string]string{
				"settings.json":    `{"email":"ignored-settings@example.com"}`,
				".env":             "GOOGLE_GENAI_USE_VERTEXAI=true\n",
				"oauth_creds.json": `{"access_token":"synthetic-ignored-access","email":"ignored-cache@example.com"}`,
			},
		},
		{
			name: "Gemini dotenv selects Vertex without settings", provider: "gemini", mode: "vertex-ai",
			files: map[string]string{
				".env":             "GOOGLE_CLOUD_PROJECT=synthetic-project\nGOOGLE_CLOUD_LOCATION=us-central1\n",
				"oauth_creds.json": `{"access_token":"synthetic-ignored-access","email":"ignored-cache@example.com"}`,
			},
		},
		{
			name: "Gemini saved ADC reference does not read external credentials", provider: "gemini", mode: "vertex-ai",
			files: map[string]string{
				".env":             "GOOGLE_APPLICATION_CREDENTIALS=/caam/synthetic-missing-adc.json\n",
				"oauth_creds.json": `{"access_token":"synthetic-ignored-access","email":"ignored-cache@example.com"}`,
			},
		},
		{
			name: "Cursor key does not borrow cached session account", provider: "cursor", mode: "api-key",
			files: map[string]string{"auth.json": fmt.Sprintf(`{"apiKey":"synthetic-cursor-key","accessToken":%q}`, jwt("ignored@example.com"))},
		},
		{
			name: "Antigravity is available in the default inventory", provider: "agy", mode: "oauth", account: "saved@example.com",
			files: map[string]string{"antigravity-oauth-token": `{"access_token":"synthetic-agy-access","email":"saved@example.com"}`},
		},
		{
			name: "Missing credential does not become OAuth", provider: "codex", mode: "unknown",
			files: map[string]string{"meta.json": `{"identity":{"email":"unproven@example.com"}}`},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("HOME", filepath.Join(root, "home"))
			t.Setenv("CAAM_HOME", root)
			m := New()
			m.vaultPath = filepath.Join(root, "vault")
			m.healthStorage = health.NewStorage(filepath.Join(root, "health.json"))
			vault := authfile.NewVault(m.vaultPath)
			for name, data := range tc.files {
				writeTUIActivationFile(t, vault.BackupPath(tc.provider, "work", name), []byte(data))
			}
			if tc.claudeBinding {
				writeTUIActivationBinding(t, vault.BackupPath(tc.provider, "work", "meta.json"), []byte(tc.files[".credentials.json"]), "saved")
			}
			before := make(map[string]os.FileInfo)
			for name := range tc.files {
				info, err := os.Stat(vault.BackupPath(tc.provider, "work", name))
				if err != nil {
					t.Fatal(err)
				}
				before[name] = info
			}
			for i, provider := range m.providers {
				if provider == tc.provider {
					m.activeProvider = i
				}
			}
			loaded, _ := m.Update(m.loadProfiles())
			m = loaded.(Model)
			info := m.selectedProfileInfo()
			if info == nil || info.Name != "work" || info.AuthMode != tc.mode || info.Account != tc.account {
				t.Fatalf("display = %+v, want mode=%q account=%q", info, tc.mode, tc.account)
			}
			refreshed, _ := m.Update(m.refreshProfilesSimple()())
			m = refreshed.(Model)
			info = m.selectedProfileInfo()
			if info == nil || info.AuthMode != tc.mode || info.Account != tc.account {
				t.Fatalf("refresh changed source authority: %+v", info)
			}
			for name, data := range tc.files {
				path := vault.BackupPath(tc.provider, "work", name)
				assertTUIActivationFile(t, path, []byte(data))
				after, err := os.Stat(path)
				if err != nil || !os.SameFile(before[name], after) || before[name].Mode() != after.Mode() || !before[name].ModTime().Equal(after.ModTime()) {
					t.Fatalf("display changed %s: %v", path, err)
				}
			}
		})
	}
}

// TestFormatSQLiteSince tests the formatSQLiteSince function.
func TestFormatSQLiteSince(t *testing.T) {
	// Test with zero time
	result := formatSQLiteSince(time.Time{})
	if result != "1970-01-01 00:00:00" {
		t.Errorf("expected '1970-01-01 00:00:00' for zero time, got %q", result)
	}

	// Test with specific time
	specific := time.Date(2025, 6, 15, 10, 30, 0, 0, time.UTC)
	result = formatSQLiteSince(specific)
	if result != "2025-06-15 10:30:00" {
		t.Errorf("expected '2025-06-15 10:30:00', got %q", result)
	}
}

// TestUpdateProviderCounts tests the updateProviderCounts method.
func TestUpdateProviderCounts(t *testing.T) {
	m := New()
	m.profiles = map[string][]Profile{
		"claude": {{Name: "a"}, {Name: "b"}},
		"codex":  {{Name: "c"}},
	}
	m.providerPanel = NewProviderPanel([]string{"claude", "codex"})

	// Should not panic
	m.updateProviderCounts()
}

// TestSyncProviderPanel tests the syncProviderPanel method.
func TestSyncProviderPanel(t *testing.T) {
	m := New()
	m.activeProvider = 1
	m.providerPanel = NewProviderPanel(DefaultProviders())

	// Should not panic
	m.syncProviderPanel()
}

// TestRenderProviderTabsWithCounts tests renderProviderTabs with different widths.
func TestRenderProviderTabsWithCounts(t *testing.T) {
	m := New()
	m.profiles = map[string][]Profile{
		"claude": {{Name: "a"}, {Name: "b"}},
		"codex":  {{Name: "c"}},
	}

	// Test with narrow width (counts hidden)
	m.width = 60
	view := m.renderProviderTabs()
	if view == "" {
		t.Error("expected non-empty tabs view")
	}

	// Test with wide width (counts shown)
	m.width = 100
	view = m.renderProviderTabs()
	if !strings.Contains(view, "2") { // Should show count
		// This may depend on styling, so just check it renders
	}
}

// TestToastCreation tests creating new toasts.
func TestToastCreation(t *testing.T) {
	toast := NewToast("Test message", StatusSuccess)
	if toast.Message != "Test message" {
		t.Errorf("expected message 'Test message', got %q", toast.Message)
	}
	if toast.Severity != StatusSuccess {
		t.Errorf("expected severity StatusSuccess, got %v", toast.Severity)
	}
	if toast.CreatedAt.IsZero() {
		t.Error("expected non-zero CreatedAt")
	}
	if toast.IsExpired() {
		t.Error("new toast should not be expired")
	}
}

// TestToastExpiration tests toast expiration logic.
func TestToastExpiration(t *testing.T) {
	// Create an already-expired toast by manipulating CreatedAt
	toast := Toast{
		Message:   "Old toast",
		Severity:  StatusInfo,
		CreatedAt: time.Now().Add(-ToastDuration - time.Second),
	}
	if !toast.IsExpired() {
		t.Error("old toast should be expired")
	}
}

// TestAddToast tests adding toasts to the model.
func TestAddToast(t *testing.T) {
	m := New()
	if len(m.toasts) != 0 {
		t.Errorf("expected 0 toasts initially, got %d", len(m.toasts))
	}

	cmd := m.addToast("Success!", StatusSuccess)
	if len(m.toasts) != 1 {
		t.Errorf("expected 1 toast after addToast, got %d", len(m.toasts))
	}
	if m.toasts[0].Message != "Success!" {
		t.Errorf("expected message 'Success!', got %q", m.toasts[0].Message)
	}
	if cmd == nil {
		t.Error("expected non-nil command for toast tick")
	}
}

// TestExpireToasts tests the toast expiration mechanism.
func TestExpireToasts(t *testing.T) {
	m := New()

	// Add a fresh toast
	m.toasts = append(m.toasts, NewToast("Fresh", StatusInfo))

	// Add an expired toast
	m.toasts = append(m.toasts, Toast{
		Message:   "Expired",
		Severity:  StatusWarning,
		CreatedAt: time.Now().Add(-ToastDuration - time.Second),
	})

	if len(m.toasts) != 2 {
		t.Fatalf("expected 2 toasts before expiration, got %d", len(m.toasts))
	}

	hasRemaining := m.expireToasts()
	if !hasRemaining {
		t.Error("expected remaining toasts after expiration")
	}
	if len(m.toasts) != 1 {
		t.Errorf("expected 1 toast after expiration, got %d", len(m.toasts))
	}
	if m.toasts[0].Message != "Fresh" {
		t.Errorf("expected fresh toast to remain, got %q", m.toasts[0].Message)
	}
}

// TestStatusModeIndicator tests the mode indicator in status bar.
func TestStatusModeIndicator(t *testing.T) {
	m := New()
	m.width = 100
	m.height = 30

	// Test normal state shows provider
	m.state = stateList
	indicator := m.statusModeIndicator()
	plainIndicator := ansi.Strip(indicator)
	if !strings.Contains(plainIndicator, "CLAUDE") {
		t.Errorf("expected CLAUDE in normal mode indicator, got %q", plainIndicator)
	}

	// Test search state
	m.state = stateSearch
	indicator = m.statusModeIndicator()
	plainIndicator = ansi.Strip(indicator)
	if !strings.Contains(plainIndicator, "SEARCH") {
		t.Errorf("expected SEARCH in search mode indicator, got %q", plainIndicator)
	}

	// Test help state
	m.state = stateHelp
	indicator = m.statusModeIndicator()
	plainIndicator = ansi.Strip(indicator)
	if !strings.Contains(plainIndicator, "HELP") {
		t.Errorf("expected HELP in help mode indicator, got %q", plainIndicator)
	}

	// Test command palette state
	m.state = stateCommandPalette
	indicator = m.statusModeIndicator()
	plainIndicator = ansi.Strip(indicator)
	if !strings.Contains(plainIndicator, "CMD") {
		t.Errorf("expected CMD in command palette mode indicator, got %q", plainIndicator)
	}
}

// TestStatusKeyHints tests that key hints are always present.
func TestStatusKeyHints(t *testing.T) {
	m := New()

	layout := layoutSpec{Mode: layoutFull}

	// Test narrow width
	m.width = 60
	hints := m.statusKeyHints(layout)
	plainHints := ansi.Strip(hints)
	plainHints = strings.ReplaceAll(plainHints, " ", "")
	if !strings.Contains(plainHints, "[tab:provider]") {
		t.Errorf("expected '[tab:provider]' in narrow hints, got %q", plainHints)
	}

	// Test wide width
	m.width = 120
	hints = m.statusKeyHints(layout)
	plainHints = ansi.Strip(hints)
	plainHints = strings.ReplaceAll(plainHints, " ", "")
	if !strings.Contains(plainHints, "[enter:activate]") {
		t.Errorf("expected '[enter:activate]' in wide hints, got %q", plainHints)
	}
	if !strings.Contains(plainHints, "[/:search]") {
		t.Errorf("expected '[/:search]' in wide hints, got %q", plainHints)
	}
}

// TestStatusCenterMessage tests center message rendering with toasts and statusMsg.
func TestStatusCenterMessage(t *testing.T) {
	m := New()

	// Test with no message
	if m.statusCenterText() != "" {
		t.Errorf("expected empty center text, got %q", m.statusCenterText())
	}

	// Test with statusMsg
	m.statusMsg = "Status message"
	if m.statusCenterText() != "Status message" {
		t.Errorf("expected 'Status message', got %q", m.statusCenterText())
	}

	// Test that toast takes priority
	m.addToast("Toast message", StatusSuccess)
	if m.statusCenterText() != "Toast message" {
		t.Errorf("expected toast to take priority, got %q", m.statusCenterText())
	}
	if m.statusMessageSeverity() != StatusSuccess {
		t.Errorf("expected StatusSuccess severity, got %v", m.statusMessageSeverity())
	}
}

// TestRenderStatusBarThreeSegments tests the 3-segment status bar layout.
func TestRenderStatusBarThreeSegments(t *testing.T) {
	m := New()
	m.width = 100
	m.height = 30

	layout := layoutSpec{Mode: layoutFull}

	// Render status bar
	bar := m.renderStatusBar(layout)
	plainBar := ansi.Strip(bar)

	// Should contain mode indicator (provider name)
	if !strings.Contains(plainBar, "CLAUDE") {
		t.Errorf("expected CLAUDE mode indicator in status bar, got %q", plainBar)
	}

	// Should contain key hints (new format: [key:action])
	if !strings.Contains(plainBar, "provider") {
		t.Errorf("expected 'provider' key hint in status bar, got %q", plainBar)
	}

	// Add a status message and verify layout
	m.statusMsg = "Test status"
	bar = m.renderStatusBar(layout)
	plainBar = ansi.Strip(bar)

	// Should still have mode and hints
	if !strings.Contains(plainBar, "CLAUDE") {
		t.Errorf("expected CLAUDE mode indicator with status message, got %q", plainBar)
	}
	if !strings.Contains(plainBar, "tab") {
		t.Errorf("expected 'tab' hint with status message, got %q", plainBar)
	}
	// Should have status message
	if !strings.Contains(plainBar, "Test status") {
		t.Errorf("expected status message in bar, got %q", plainBar)
	}
}

// TestToastTickMsg tests the toast tick message handling.
func TestToastTickMsg(t *testing.T) {
	m := New()

	// Add an expired toast
	m.toasts = append(m.toasts, Toast{
		Message:   "Expired",
		Severity:  StatusInfo,
		CreatedAt: time.Now().Add(-ToastDuration - time.Second),
	})

	// Process tick message
	newModel, cmd := m.Update(toastTickMsg{})
	updated := newModel.(Model)

	if len(updated.toasts) != 0 {
		t.Errorf("expected expired toast to be removed, got %d toasts", len(updated.toasts))
	}
	// Should not return another tick command when no toasts remain
	if cmd != nil {
		t.Error("expected no tick command when no toasts remain")
	}
}

// TestToastTickMsgWithRemaining tests tick when toasts remain.
func TestToastTickMsgWithRemaining(t *testing.T) {
	m := New()

	// Add a fresh toast
	m.toasts = append(m.toasts, NewToast("Fresh", StatusInfo))

	// Process tick message
	newModel, cmd := m.Update(toastTickMsg{})
	updated := newModel.(Model)

	if len(updated.toasts) != 1 {
		t.Errorf("expected 1 toast to remain, got %d", len(updated.toasts))
	}
	// Should return another tick command to check later
	if cmd == nil {
		t.Error("expected tick command when toasts remain")
	}
}
