// Package profile contains tests for profile management.
package profile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/claudesettings"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
)

// =============================================================================
// Profile Methods Tests
// =============================================================================

func TestProfilePaths(t *testing.T) {
	prof := &Profile{
		Name:     "test-profile",
		Provider: "claude",
		BasePath: "/tmp/test-profiles/claude/test-profile",
	}

	tests := []struct {
		name     string
		method   func() string
		expected string
	}{
		{"HomePath", prof.HomePath, "/tmp/test-profiles/claude/test-profile/home"},
		{"XDGConfigPath", prof.XDGConfigPath, "/tmp/test-profiles/claude/test-profile/xdg_config"},
		{"CodexHomePath", prof.CodexHomePath, "/tmp/test-profiles/claude/test-profile/codex_home"},
		{"LockPath", prof.LockPath, "/tmp/test-profiles/claude/test-profile/.lock"},
		{"MetaPath", prof.MetaPath, "/tmp/test-profiles/claude/test-profile/profile.json"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.method()
			if got != tc.expected {
				t.Errorf("%s() = %q, want %q", tc.name, got, tc.expected)
			}
		})
	}
}

func TestHasBrowserConfig(t *testing.T) {
	tests := []struct {
		name           string
		browserCommand string
		browserProfile string
		expected       bool
	}{
		{"no config", "", "", false},
		{"command only", "chrome", "", true},
		{"profile only", "", "Profile 1", true},
		{"both set", "chrome", "Profile 1", true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			prof := &Profile{
				BrowserCommand:    tc.browserCommand,
				BrowserProfileDir: tc.browserProfile,
			}
			if got := prof.HasBrowserConfig(); got != tc.expected {
				t.Errorf("HasBrowserConfig() = %v, want %v", got, tc.expected)
			}
		})
	}
}

func TestBrowserDisplayName(t *testing.T) {
	tests := []struct {
		name           string
		profileName    string
		browserCmd     string
		browserProfile string
		expected       string
	}{
		{"custom name set", "My Chrome", "chrome", "Profile 1", "My Chrome"},
		{"profile only", "", "chrome", "Profile 1", "chrome (Profile 1)"},
		{"command only", "", "chrome", "", "chrome"},
		{"profile dir only", "", "", "Profile 1", "Profile 1"},
		{"nothing set", "", "", "", "system default"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			prof := &Profile{
				BrowserProfileName: tc.profileName,
				BrowserCommand:     tc.browserCmd,
				BrowserProfileDir:  tc.browserProfile,
			}
			if got := prof.BrowserDisplayName(); got != tc.expected {
				t.Errorf("BrowserDisplayName() = %q, want %q", got, tc.expected)
			}
		})
	}
}

// =============================================================================
// Lock Management Tests
// =============================================================================

func TestLockUnlock(t *testing.T) {
	tmpDir := t.TempDir()
	prof := &Profile{
		Name:     "test",
		Provider: "codex",
		BasePath: tmpDir,
	}

	// Initially not locked
	if prof.IsLocked() {
		t.Error("expected profile to be unlocked initially")
	}

	// Lock
	if err := prof.Lock(); err != nil {
		t.Fatalf("Lock() error = %v", err)
	}

	// Now locked
	if !prof.IsLocked() {
		t.Error("expected profile to be locked after Lock()")
	}

	// Lock again should fail
	if err := prof.Lock(); err == nil {
		t.Error("expected Lock() to fail when already locked")
	}

	// Unlock
	if err := prof.Unlock(); err != nil {
		t.Fatalf("Unlock() error = %v", err)
	}

	// Now unlocked
	if prof.IsLocked() {
		t.Error("expected profile to be unlocked after Unlock()")
	}

	// Unlock again should be safe (idempotent)
	if err := prof.Unlock(); err != nil {
		t.Errorf("Unlock() on unlocked profile error = %v", err)
	}
}

func TestLockAtomicity(t *testing.T) {
	// Test that Lock() uses atomic file creation (O_EXCL)
	tmpDir := t.TempDir()
	prof := &Profile{
		Name:     "test",
		Provider: "codex",
		BasePath: tmpDir,
	}

	// Create a pre-existing lock file manually
	lockPath := filepath.Join(tmpDir, ".lock")
	if err := os.WriteFile(lockPath, []byte("existing"), 0600); err != nil {
		t.Fatalf("failed to create pre-existing lock: %v", err)
	}

	// Lock should fail because file exists
	if err := prof.Lock(); err == nil {
		t.Error("expected Lock() to fail when lock file already exists")
	}
}

func TestGetLockInfo(t *testing.T) {
	tmpDir := t.TempDir()
	prof := &Profile{
		Name:     "test",
		Provider: "codex",
		BasePath: tmpDir,
	}

	// No lock file - should return nil, nil
	info, err := prof.GetLockInfo()
	if err != nil {
		t.Fatalf("GetLockInfo() error = %v", err)
	}
	if info != nil {
		t.Error("expected nil lock info when no lock exists")
	}

	// Create lock
	if err := prof.Lock(); err != nil {
		t.Fatalf("Lock() error = %v", err)
	}

	// Get lock info
	info, err = prof.GetLockInfo()
	if err != nil {
		t.Fatalf("GetLockInfo() error = %v", err)
	}
	if info == nil {
		t.Fatal("expected non-nil lock info")
	}

	if info.PID != os.Getpid() {
		t.Errorf("LockInfo.PID = %d, want %d", info.PID, os.Getpid())
	}
	if info.LockedAt.IsZero() {
		t.Error("expected non-zero LockedAt")
	}

	// Clean up
	prof.Unlock()
}

func TestIsLockStale(t *testing.T) {
	tmpDir := t.TempDir()
	prof := &Profile{
		Name:     "test",
		Provider: "codex",
		BasePath: tmpDir,
	}

	// No lock - not stale (no lock to be stale)
	stale, err := prof.IsLockStale()
	if err != nil {
		t.Fatalf("IsLockStale() error = %v", err)
	}
	if stale {
		t.Error("expected not stale when no lock exists")
	}

	// Create lock with current PID (not stale)
	if err := prof.Lock(); err != nil {
		t.Fatalf("Lock() error = %v", err)
	}

	stale, err = prof.IsLockStale()
	if err != nil {
		t.Fatalf("IsLockStale() error = %v", err)
	}
	if stale {
		t.Error("expected not stale when lock is from current process")
	}

	prof.Unlock()

	// Create lock with fake dead PID
	lockPath := filepath.Join(tmpDir, ".lock")
	fakePID := 99999999 // Unlikely to be a real process
	content := `{"pid": 99999999, "locked_at": "2025-01-01T00:00:00Z"}`
	if err := os.WriteFile(lockPath, []byte(content), 0600); err != nil {
		t.Fatalf("failed to write fake lock: %v", err)
	}

	stale, err = prof.IsLockStale()
	if err != nil {
		t.Fatalf("IsLockStale() error = %v (pid=%d)", err, fakePID)
	}
	if !stale {
		t.Error("expected stale when lock is from dead process")
	}
}

func TestCleanStaleLock(t *testing.T) {
	tmpDir := t.TempDir()
	prof := &Profile{
		Name:     "test",
		Provider: "codex",
		BasePath: tmpDir,
	}

	// No lock - should return false, nil
	cleaned, err := prof.CleanStaleLock()
	if err != nil {
		t.Fatalf("CleanStaleLock() error = %v", err)
	}
	if cleaned {
		t.Error("expected cleaned=false when no lock exists")
	}

	// Create stale lock
	lockPath := filepath.Join(tmpDir, ".lock")
	content := `{"pid": 99999999, "locked_at": "2025-01-01T00:00:00Z"}`
	if err := os.WriteFile(lockPath, []byte(content), 0600); err != nil {
		t.Fatalf("failed to write stale lock: %v", err)
	}

	cleaned, err = prof.CleanStaleLock()
	if err != nil {
		t.Fatalf("CleanStaleLock() error = %v", err)
	}
	if !cleaned {
		t.Error("expected cleaned=true for stale lock")
	}

	// Lock should be gone
	if prof.IsLocked() {
		t.Error("expected lock to be removed after CleanStaleLock")
	}
}

func TestLockWithCleanup(t *testing.T) {
	tmpDir := t.TempDir()
	prof := &Profile{
		Name:     "test",
		Provider: "codex",
		BasePath: tmpDir,
	}

	// Create stale lock first
	lockPath := filepath.Join(tmpDir, ".lock")
	content := `{"pid": 99999999, "locked_at": "2025-01-01T00:00:00Z"}`
	if err := os.WriteFile(lockPath, []byte(content), 0600); err != nil {
		t.Fatalf("failed to write stale lock: %v", err)
	}

	// LockWithCleanup should clean stale lock and acquire new lock
	if err := prof.LockWithCleanup(); err != nil {
		t.Fatalf("LockWithCleanup() error = %v", err)
	}

	// Should now be locked with current PID
	info, err := prof.GetLockInfo()
	if err != nil {
		t.Fatalf("GetLockInfo() error = %v", err)
	}
	if info.PID != os.Getpid() {
		t.Errorf("LockInfo.PID = %d, want %d", info.PID, os.Getpid())
	}

	prof.Unlock()
}

func TestIsProcessAlive(t *testing.T) {
	// Current process should be alive
	if !IsProcessAlive(os.Getpid()) {
		t.Error("expected current process to be alive")
	}

	// PID 0 is never a user process
	if IsProcessAlive(0) {
		t.Error("expected PID 0 to not be alive")
	}

	// Negative PID should not be alive
	if IsProcessAlive(-1) {
		t.Error("expected negative PID to not be alive")
	}

	// Very high PID unlikely to exist
	if IsProcessAlive(99999999) {
		t.Error("expected very high PID to not be alive")
	}
}

// =============================================================================
// Profile Save/Load Tests
// =============================================================================

func TestProfileSave(t *testing.T) {
	tmpDir := t.TempDir()
	basePath := filepath.Join(tmpDir, "claude", "test-profile")

	prof := &Profile{
		Name:         "test-profile",
		Provider:     "claude",
		AuthMode:     "oauth",
		BasePath:     basePath,
		AccountLabel: "test@example.com",
		CreatedAt:    time.Now(),
		Metadata:     map[string]string{"key": "value"},
	}

	// Save
	if err := prof.Save(); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	// Verify file exists
	metaPath := filepath.Join(basePath, "profile.json")
	data, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatalf("failed to read saved profile: %v", err)
	}

	// Parse and verify
	var loaded Profile
	if err := json.Unmarshal(data, &loaded); err != nil {
		t.Fatalf("failed to parse saved profile: %v", err)
	}

	if loaded.Name != prof.Name {
		t.Errorf("loaded.Name = %q, want %q", loaded.Name, prof.Name)
	}
	if loaded.Provider != prof.Provider {
		t.Errorf("loaded.Provider = %q, want %q", loaded.Provider, prof.Provider)
	}
	if loaded.AccountLabel != prof.AccountLabel {
		t.Errorf("loaded.AccountLabel = %q, want %q", loaded.AccountLabel, prof.AccountLabel)
	}
}

func TestProfileDescriptionPersistence(t *testing.T) {
	tmpDir := t.TempDir()
	basePath := filepath.Join(tmpDir, "claude", "with-description")

	prof := &Profile{
		Name:        "with-description",
		Provider:    "claude",
		AuthMode:    "oauth",
		BasePath:    basePath,
		Description: "Client X consulting project",
		CreatedAt:   time.Now(),
	}

	// Save
	if err := prof.Save(); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	// Load and verify Description persisted
	metaPath := filepath.Join(basePath, "profile.json")
	data, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatalf("failed to read saved profile: %v", err)
	}

	var loaded Profile
	if err := json.Unmarshal(data, &loaded); err != nil {
		t.Fatalf("failed to parse saved profile: %v", err)
	}

	if loaded.Description != "Client X consulting project" {
		t.Errorf("loaded.Description = %q, want %q", loaded.Description, "Client X consulting project")
	}
}

func TestProfileDescriptionOmitEmpty(t *testing.T) {
	tmpDir := t.TempDir()
	basePath := filepath.Join(tmpDir, "codex", "no-description")

	prof := &Profile{
		Name:     "no-description",
		Provider: "codex",
		AuthMode: "api-key",
		BasePath: basePath,
		// Description intentionally left empty
		CreatedAt: time.Now(),
	}

	// Save
	if err := prof.Save(); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	// Read raw JSON and verify "description" key is not present
	metaPath := filepath.Join(basePath, "profile.json")
	data, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatalf("failed to read saved profile: %v", err)
	}

	var raw map[string]interface{}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("failed to parse saved profile: %v", err)
	}

	if _, exists := raw["description"]; exists {
		t.Error("expected 'description' key to be omitted when empty")
	}
}

func TestUpdateLastUsed(t *testing.T) {
	tmpDir := t.TempDir()
	basePath := filepath.Join(tmpDir, "codex", "test")

	prof := &Profile{
		Name:     "test",
		Provider: "codex",
		BasePath: basePath,
	}

	// Initially zero
	if !prof.LastUsedAt.IsZero() {
		t.Error("expected LastUsedAt to be zero initially")
	}

	before := time.Now()
	if err := prof.UpdateLastUsed(); err != nil {
		t.Fatalf("UpdateLastUsed() error = %v", err)
	}
	after := time.Now()

	if prof.LastUsedAt.Before(before) || prof.LastUsedAt.After(after) {
		t.Errorf("LastUsedAt = %v, expected between %v and %v", prof.LastUsedAt, before, after)
	}
}

// =============================================================================
// Store Tests
// =============================================================================

func TestNewStore(t *testing.T) {
	store := NewStore("/tmp/test-profiles")
	if store == nil {
		t.Fatal("NewStore returned nil")
	}
	if store.basePath != "/tmp/test-profiles" {
		t.Errorf("basePath = %q, want %q", store.basePath, "/tmp/test-profiles")
	}
}

func TestStoreProfilePath(t *testing.T) {
	store := NewStore("/tmp/profiles")
	path := store.ProfilePath("claude", "work")
	expected := "/tmp/profiles/claude/work"
	if path != expected {
		t.Errorf("ProfilePath() = %q, want %q", path, expected)
	}
}

func TestStoreCreate(t *testing.T) {
	tmpDir := t.TempDir()
	store := NewStore(tmpDir)

	// Create profile
	prof, err := store.Create("codex", "test-profile", "oauth")
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	if prof.Name != "test-profile" {
		t.Errorf("Name = %q, want %q", prof.Name, "test-profile")
	}
	if prof.Provider != "codex" {
		t.Errorf("Provider = %q, want %q", prof.Provider, "codex")
	}
	if prof.AuthMode != "oauth" {
		t.Errorf("AuthMode = %q, want %q", prof.AuthMode, "oauth")
	}
	if prof.CreatedAt.IsZero() {
		t.Error("expected non-zero CreatedAt")
	}

	// Verify file exists
	metaPath := filepath.Join(tmpDir, "codex", "test-profile", "profile.json")
	if _, err := os.Stat(metaPath); os.IsNotExist(err) {
		t.Error("expected profile.json to exist")
	}

	// Create duplicate should fail
	_, err = store.Create("codex", "test-profile", "oauth")
	if err == nil {
		t.Error("expected Create() to fail for duplicate profile")
	}
}

func TestStoreAllowsPlusInName(t *testing.T) {
	tmpDir := t.TempDir()
	store := NewStore(tmpDir)

	prof, err := store.Create("codex", "work+tag", "oauth")
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	if prof.Name != "work+tag" {
		t.Errorf("Name = %q, want %q", prof.Name, "work+tag")
	}

	metaPath := filepath.Join(tmpDir, "codex", "work+tag", "profile.json")
	if _, err := os.Stat(metaPath); os.IsNotExist(err) {
		t.Error("expected profile.json to exist for work+tag")
	}
}

func TestStoreRejectsUnsafeSegments(t *testing.T) {
	tmpDir := t.TempDir()
	store := NewStore(tmpDir)

	cases := []struct {
		provider string
		name     string
	}{
		{provider: "/", name: "work"},
		{provider: "codex", name: "/"},
		{provider: "codex", name: ".."},
		{provider: "codex", name: "a/b"},
		{provider: "codex", name: "a\\b"},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.provider+"/"+tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := store.Create(tc.provider, tc.name, "oauth"); err == nil {
				t.Fatal("expected Create() to fail for unsafe provider/name")
			}
			if err := store.Delete(tc.provider, tc.name); err == nil {
				t.Fatal("expected Delete() to fail for unsafe provider/name")
			}
			if store.Exists(tc.provider, tc.name) {
				t.Fatal("expected Exists() to be false for unsafe provider/name")
			}
		})
	}
}

func TestStoreLoad(t *testing.T) {
	tmpDir := t.TempDir()
	store := NewStore(tmpDir)

	// Create first
	created, err := store.Create("claude", "work", "oauth")
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	created.AccountLabel = "work@company.com"
	created.Save()

	// Load
	loaded, err := store.Load("claude", "work")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if loaded.Name != "work" {
		t.Errorf("Name = %q, want %q", loaded.Name, "work")
	}
	if loaded.Provider != "claude" {
		t.Errorf("Provider = %q, want %q", loaded.Provider, "claude")
	}
	if loaded.AccountLabel != "work@company.com" {
		t.Errorf("AccountLabel = %q, want %q", loaded.AccountLabel, "work@company.com")
	}

	// Load non-existent should fail
	_, err = store.Load("claude", "nonexistent")
	if err == nil {
		t.Error("expected Load() to fail for non-existent profile")
	}
}

// Moved from the authfile package, whose tests may not import profile
// (profile imports authfile for the isolated-to-vault backup bridge).
func TestStoreLoadCorruptedProfileJSON(t *testing.T) {
	store := NewStore(t.TempDir())
	prof, err := store.Create("codex", "corrupt-test", "oauth")
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if err := os.WriteFile(filepath.Join(prof.BasePath, "profile.json"), []byte("{ invalid json"), 0600); err != nil {
		t.Fatalf("corrupt profile.json: %v", err)
	}
	if _, err := store.Load("codex", "corrupt-test"); err == nil {
		t.Fatal("expected Load() to fail for a corrupted profile.json")
	}
}

func TestLoadRegistrationBindsTheSelectedAccount(t *testing.T) {
	store := NewStore(t.TempDir())
	work, err := store.Create("codex", "work", "oauth")
	if err != nil {
		t.Fatal(err)
	}
	personal, err := store.Create("codex", "personal", "oauth")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, tool, path string }{
		{"personal", "codex", work.BasePath},
		{"work", "gemini", work.BasePath},
		{"work", "codex", personal.BasePath},
	} {
		metadata := *work
		metadata.Name, metadata.Provider, metadata.BasePath = tc.name, tc.tool, tc.path
		data, err := json.Marshal(metadata)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(work.MetaPath(), data, 0600); err != nil {
			t.Fatal(err)
		}
		if got, err := store.Load("codex", "work"); err == nil || got != nil {
			t.Fatalf("loaded mismatched registration %+v", tc)
		}
		list, err := store.List("codex")
		if err != nil || len(list) != 1 || list[0].Name != "personal" {
			t.Fatalf("routable accounts = %v, %v", list, err)
		}
	}
}

func TestLoadRegistrationKeepsMigratedProfilesInTheNewStore(t *testing.T) {
	xdg, home := t.TempDir(), t.TempDir()
	t.Setenv("XDG_DATA_HOME", xdg)
	t.Setenv("CAAM_HOME", home)
	store := NewStore(DefaultStorePath())
	work, err := store.Create("codex", "work", "oauth")
	if err != nil {
		t.Fatal(err)
	}
	for _, recorded := range []string{"", filepath.Join(xdg, "caam", "profiles", "codex", "work")} {
		metadata := *work
		metadata.BasePath = recorded
		data, err := json.Marshal(metadata)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(work.MetaPath(), data, 0600); err != nil {
			t.Fatal(err)
		}
		p, check, err := store.LoadRegistration("codex", "work")
		if err != nil || p.BasePath != work.BasePath {
			t.Fatalf("registered path = %v, %v", p, err)
		}
		replacement := work.MetaPath() + ".new"
		if err := os.WriteFile(replacement, data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(replacement, work.MetaPath()); err != nil {
			t.Fatal(err)
		}
		if check() == nil {
			t.Fatal("accepted a replacement registration with identical metadata")
		}
	}
}

func TestLoadRegistrationRejectsLinkedEntriesButAllowsLinkedStoreRoot(t *testing.T) {
	root := t.TempDir()
	store := NewStore(root)
	work, err := store.Create("codex", "work", "oauth")
	if err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(t.TempDir(), "accounts")
	if err := os.Symlink(root, alias); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	got, err := NewStore(alias).Load("codex", "work")
	if err != nil || got.BasePath != filepath.Join(alias, "codex", "work") {
		t.Fatalf("linked store = %v, %v", got, err)
	}
	for _, path := range []string{work.MetaPath(), work.BasePath, filepath.Dir(work.BasePath)} {
		t.Run(filepath.Base(path), func(t *testing.T) {
			if err := os.Rename(path, path+".original"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(path+".original", path); err != nil {
				t.Fatal(err)
			}
			if _, err := store.Load("codex", "work"); err == nil {
				t.Fatalf("accepted a link at %s", path)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(path+".original", path); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestStoreCreatedProfileLockRoundTrip(t *testing.T) {
	store := NewStore(t.TempDir())
	prof, err := store.Create("codex", "lock-test", "oauth")
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if err := prof.Lock(); err != nil {
		t.Fatalf("Lock() error = %v", err)
	}
	if !prof.IsLocked() {
		t.Fatal("profile should be locked")
	}
	info, err := prof.GetLockInfo()
	if err != nil || info == nil || info.PID != os.Getpid() {
		t.Fatalf("GetLockInfo() = %+v, %v; want this process", info, err)
	}
	if err := prof.Unlock(); err != nil {
		t.Fatalf("Unlock() error = %v", err)
	}
	if prof.IsLocked() {
		t.Fatal("profile should be unlocked")
	}
}

func TestStoreWithLockedProfileOwnsAccountUntilReturn(t *testing.T) {
	for _, outcome := range []string{"success", "failure", "cancellation"} {
		t.Run(outcome, func(t *testing.T) {
			store := NewStore(t.TempDir())
			prof := seedImportProfile(t, store, "work")
			before := snapshotImportProfile(t, prof.BasePath)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			nativeErr := errors.New("native login failed")
			called := false
			err := store.WithLockedProfile(ctx, "codex", "work", func(locked *Profile) error {
				called = true
				if locked.BasePath != prof.BasePath || locked.AuthMode != "api-key" || locked.BrowserCommand != "configured-browser" {
					t.Fatalf("operation received wrong registration: %+v", locked)
				}
				info, err := locked.GetLockInfo()
				if err != nil || info == nil || info.PID != os.Getpid() {
					t.Fatalf("operation does not own its session lock: %+v, %v", info, err)
				}
				if err := locked.LockWithCleanup(); err == nil {
					t.Fatal("a runner acquired the account during login")
				}
				prepared := false
				if _, err := store.Import(context.Background(), "codex", "work", "oauth", true, func(*Profile) error {
					prepared = true
					return nil
				}); err == nil || prepared {
					t.Fatal("forced import started while login owned the account")
				}
				if err := store.Delete("codex", "work"); err == nil {
					t.Fatal("account deleted while login owned it")
				}
				if _, err := store.Clone("codex", "work", "copy", CloneOptions{WithAuth: true}); err == nil {
					t.Fatal("credentials cloned during native login")
				}
				if _, err := store.Create("codex", "other", "oauth"); err != nil {
					t.Fatalf("unrelated account was blocked: %v", err)
				}
				switch outcome {
				case "cancellation":
					cancel()
					return nativeErr
				case "failure":
					return nativeErr
				default:
					return nil
				}
			})
			if !called {
				t.Fatalf("operation was not reached: %v", err)
			}
			if outcome == "success" && err != nil {
				t.Fatalf("successful operation: %v", err)
			}
			if outcome != "success" && !errors.Is(err, nativeErr) {
				t.Fatalf("lost native failure: %v", err)
			}
			if outcome == "cancellation" && !errors.Is(err, context.Canceled) {
				t.Fatalf("lost cancellation: %v", err)
			}
			if after := snapshotImportProfile(t, prof.BasePath); !reflect.DeepEqual(after, before) {
				t.Fatal("login ownership changed unrelated profile data or left a lock")
			}
			if err := prof.LockWithCleanup(); err != nil {
				t.Fatalf("session or mutation lock was not released: %v", err)
			}
			if err := prof.Unlock(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestStoreWithLockedProfileRejectsBeforeMutation(t *testing.T) {
	for _, reason := range []string{"missing", "canceled", "invalid registration", "live session"} {
		t.Run(reason, func(t *testing.T) {
			root := t.TempDir()
			store := NewStore(filepath.Join(root, "profiles"))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if reason != "missing" {
				prof := seedImportProfile(t, store, "work")
				switch reason {
				case "canceled":
					cancel()
				case "invalid registration":
					metadataPath := prof.MetaPath()
					prof.BasePath = filepath.Join(root, "another-account")
					data, err := json.Marshal(prof)
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(metadataPath, data, 0600); err != nil {
						t.Fatal(err)
					}
				case "live session":
					if err := prof.Lock(); err != nil {
						t.Fatal(err)
					}
				}
			}
			before := snapshotImportProfile(t, root)
			called := false
			err := store.WithLockedProfile(ctx, "codex", "work", func(*Profile) error {
				called = true
				return nil
			})
			if err == nil || called {
				t.Fatalf("unsafe login reached operation: called=%v, err=%v", called, err)
			}
			if reason == "missing" && !errors.Is(err, ErrNotFound) {
				t.Fatalf("missing account error = %v", err)
			}
			if reason == "canceled" && !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled operation error = %v", err)
			}
			if after := snapshotImportProfile(t, root); !reflect.DeepEqual(after, before) {
				t.Fatal("rejected login modified the filesystem")
			}
		})
	}
}

func TestStoreWithLockedProfileRecoversStaleSession(t *testing.T) {
	store := NewStore(t.TempDir())
	prof := seedImportProfile(t, store, "work")
	if err := os.WriteFile(prof.LockPath(), []byte(`{"pid":99999999,"locked_at":"2025-01-01T00:00:00Z"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := store.WithLockedProfile(context.Background(), "codex", "work", func(locked *Profile) error {
		info, err := locked.GetLockInfo()
		if err != nil || info == nil || info.PID != os.Getpid() {
			t.Fatalf("stale session was not replaced by owned lock: %+v, %v", info, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if prof.IsLocked() {
		t.Fatal("recovered session remained locked")
	}
}

func TestStoreWithStoppedProfilePreservesExistingLocks(t *testing.T) {
	for _, pid := range []int{os.Getpid(), 99999999} {
		t.Run(fmt.Sprintf("pid=%d", pid), func(t *testing.T) {
			store := NewStore(t.TempDir())
			prof := seedImportProfile(t, store, "work")
			data := []byte(fmt.Sprintf(`{"pid":%d,"locked_at":"2025-01-01T00:00:00Z"}`, pid))
			if err := os.WriteFile(prof.LockPath(), data, 0600); err != nil {
				t.Fatal(err)
			}
			before, err := os.Lstat(prof.LockPath())
			if err != nil {
				t.Fatal(err)
			}
			called := false
			err = store.WithStoppedProfile(context.Background(), "codex", "work", func(*Profile, func() error) error {
				called = true
				return nil
			})
			if err == nil || called {
				t.Fatal("stopped-profile operation took over an existing session")
			}
			after, err := os.Lstat(prof.LockPath())
			got, readErr := os.ReadFile(prof.LockPath())
			if err != nil || readErr != nil || !os.SameFile(before, after) || !bytes.Equal(got, data) {
				t.Fatal("stopped-profile operation replaced or cleared a preexisting lock")
			}
		})
	}
}

func TestStoreWithStoppedProfileBindsOwnershipGuard(t *testing.T) {
	store := NewStore(t.TempDir())
	prof := seedImportProfile(t, store, "work")
	replacement := []byte(`{"pid":99999999,"locked_at":"2025-01-01T00:00:00Z"}`)
	if err := store.WithStoppedProfile(context.Background(), "codex", "work", func(locked *Profile, check func() error) error {
		if err := check(); err != nil {
			t.Fatalf("new reservation has no valid ownership guard: %v", err)
		}
		if err := locked.LockWithCleanup(); err == nil {
			t.Fatal("a new managed session entered a stopped-profile operation")
		}
		if err := os.Rename(locked.LockPath(), locked.LockPath()+".preceding"); err != nil {
			return err
		}
		if err := os.WriteFile(locked.LockPath(), replacement, 0600); err != nil {
			return err
		}
		if err := check(); err == nil {
			t.Fatal("ownership guard accepted an independently replaced session lock")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(prof.LockPath()); err != nil || !bytes.Equal(got, replacement) {
		t.Fatal("reservation cleanup removed another owner's lock")
	}
	missing := store.ProfilePath("codex", "missing")
	if err := store.WithStoppedProfile(context.Background(), "codex", "missing", func(*Profile, func() error) error {
		t.Fatal("operation entered an unregistered profile")
		return nil
	}); err == nil {
		t.Fatal("missing registration was reserved")
	}
	if _, err := os.Lstat(missing); !os.IsNotExist(err) {
		t.Fatalf("reservation recreated a missing account directory: %v", err)
	}
}

func TestStoreWithLockedProfilePreservesReplacementLock(t *testing.T) {
	store := NewStore(t.TempDir())
	prof := seedImportProfile(t, store, "work")
	replacement := []byte(fmt.Sprintf(`{"pid":%d,"locked_at":"2025-01-01T00:00:00Z"}`, os.Getpid()))
	var replacementInfo os.FileInfo
	if err := store.WithLockedProfile(context.Background(), "codex", "work", func(locked *Profile) error {
		if err := os.Rename(locked.LockPath(), filepath.Join(t.TempDir(), "original.lock")); err != nil {
			return err
		}
		if err := os.WriteFile(locked.LockPath(), replacement, 0600); err != nil {
			return err
		}
		var err error
		replacementInfo, err = os.Lstat(locked.LockPath())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	current, err := os.Lstat(prof.LockPath())
	if err != nil || !os.SameFile(replacementInfo, current) {
		t.Fatalf("cleanup removed or replaced another owner's lock: %v", err)
	}
	data, err := os.ReadFile(prof.LockPath())
	if err != nil || !bytes.Equal(data, replacement) {
		t.Fatalf("replacement lock contents changed: %v", err)
	}
	unlock, err := store.lockMutation("codex", "work")
	if err != nil {
		t.Fatalf("mutation lock was retained: %v", err)
	}
	unlock()
}

func TestRegisteredLockDoesNotRecreateMissingProfile(t *testing.T) {
	prof := &Profile{Name: "missing", BasePath: filepath.Join(t.TempDir(), "missing")}
	if _, err := prof.createLockFile(false); err == nil {
		t.Fatal("locked a missing account directory")
	}
	if _, err := os.Lstat(prof.BasePath); !os.IsNotExist(err) {
		t.Fatalf("lock acquisition recreated the missing account: %v", err)
	}
}

func TestStoreDelete(t *testing.T) {
	tmpDir := t.TempDir()
	store := NewStore(tmpDir)

	// Create
	if _, err := store.Create("gemini", "personal", "oauth"); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// Delete
	if err := store.Delete("gemini", "personal"); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}

	// Should no longer exist
	if store.Exists("gemini", "personal") {
		t.Error("expected profile to not exist after Delete")
	}

	// Delete non-existent should fail
	if err := store.Delete("gemini", "personal"); err == nil {
		t.Error("expected Delete() to fail for non-existent profile")
	}
}

func TestStoreDeleteLockedFails(t *testing.T) {
	tmpDir := t.TempDir()
	store := NewStore(tmpDir)

	// Create and lock
	prof, err := store.Create("codex", "locked-profile", "oauth")
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if err := prof.Lock(); err != nil {
		t.Fatalf("Lock() error = %v", err)
	}
	defer prof.Unlock()

	// Delete should fail
	if err := store.Delete("codex", "locked-profile"); err == nil {
		t.Error("expected Delete() to fail for locked profile")
	}
}

func TestStoreList(t *testing.T) {
	tmpDir := t.TempDir()
	store := NewStore(tmpDir)

	// Create some profiles
	store.Create("claude", "work", "oauth")
	store.Create("claude", "personal", "oauth")
	store.Create("codex", "main", "api-key")

	// List claude profiles
	profiles, err := store.List("claude")
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(profiles) != 2 {
		t.Errorf("len(profiles) = %d, want 2", len(profiles))
	}

	// List codex profiles
	profiles, err = store.List("codex")
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(profiles) != 1 {
		t.Errorf("len(profiles) = %d, want 1", len(profiles))
	}

	// List non-existent provider
	profiles, err = store.List("gemini")
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(profiles) != 0 {
		t.Errorf("len(profiles) = %d, want 0", len(profiles))
	}
}

func TestStoreListAll(t *testing.T) {
	tmpDir := t.TempDir()
	store := NewStore(tmpDir)

	// Create profiles for multiple providers
	store.Create("claude", "a", "oauth")
	store.Create("claude", "b", "oauth")
	store.Create("codex", "c", "api-key")

	allProfiles, err := store.ListAll()
	if err != nil {
		t.Fatalf("ListAll() error = %v", err)
	}

	if len(allProfiles) != 2 {
		t.Errorf("len(allProfiles) = %d, want 2", len(allProfiles))
	}
	if len(allProfiles["claude"]) != 2 {
		t.Errorf("len(allProfiles[claude]) = %d, want 2", len(allProfiles["claude"]))
	}
	if len(allProfiles["codex"]) != 1 {
		t.Errorf("len(allProfiles[codex]) = %d, want 1", len(allProfiles["codex"]))
	}
}

func TestStoreExists(t *testing.T) {
	tmpDir := t.TempDir()
	store := NewStore(tmpDir)

	// Doesn't exist yet
	if store.Exists("claude", "test") {
		t.Error("expected Exists() = false before creation")
	}

	// Create
	store.Create("claude", "test", "oauth")

	// Now exists
	if !store.Exists("claude", "test") {
		t.Error("expected Exists() = true after creation")
	}
}

// =============================================================================
// DefaultStorePath Tests
// =============================================================================

func TestDefaultStorePath(t *testing.T) {
	originalCaamHome := os.Getenv("CAAM_HOME")
	// Test with XDG_DATA_HOME set
	originalXDG := os.Getenv("XDG_DATA_HOME")
	defer os.Setenv("CAAM_HOME", originalCaamHome)
	defer os.Setenv("XDG_DATA_HOME", originalXDG)

	os.Setenv("CAAM_HOME", "/custom/caam")
	os.Setenv("XDG_DATA_HOME", "/custom/data")
	path := DefaultStorePath()
	expected := "/custom/caam/data/profiles"
	if path != expected {
		t.Errorf("DefaultStorePath() with CAAM_HOME = %q, want %q", path, expected)
	}

	os.Unsetenv("CAAM_HOME")
	os.Setenv("XDG_DATA_HOME", "/custom/data")
	path = DefaultStorePath()
	expected = "/custom/data/caam/profiles"
	if path != expected {
		t.Errorf("DefaultStorePath() with XDG = %q, want %q", path, expected)
	}

	// Test without XDG_DATA_HOME (uses home dir)
	os.Unsetenv("XDG_DATA_HOME")
	path = DefaultStorePath()
	// Should contain ".local/share/caam/profiles" relative to home
	if !filepath.IsAbs(path) {
		// If path is relative, it means UserHomeDir failed - that's the fallback
		expected := ".local/share/caam/profiles"
		if path != expected {
			t.Errorf("DefaultStorePath() fallback = %q, want %q", path, expected)
		}
	}
}

// =============================================================================
// Clone Tests
// =============================================================================

func TestStoreClone(t *testing.T) {
	tmpDir := t.TempDir()
	store := NewStore(tmpDir)

	// Create source profile
	source, err := store.Create("claude", "source", "oauth")
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	source.Description = "Original profile"
	source.BrowserCommand = "chrome"
	source.BrowserProfileDir = "Profile 1"
	source.Metadata = map[string]string{"key": "value"}
	if err := source.Save(); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	// Clone without auth
	cloned, err := store.Clone("claude", "source", "target", CloneOptions{})
	if err != nil {
		t.Fatalf("Clone() error = %v", err)
	}

	if cloned.Name != "target" {
		t.Errorf("Name = %q, want %q", cloned.Name, "target")
	}
	if cloned.Provider != "claude" {
		t.Errorf("Provider = %q, want %q", cloned.Provider, "claude")
	}
	if cloned.AuthMode != "oauth" {
		t.Errorf("AuthMode = %q, want %q", cloned.AuthMode, "oauth")
	}
	if cloned.Description != "Cloned from source" {
		t.Errorf("Description = %q, want %q", cloned.Description, "Cloned from source")
	}
	if cloned.BrowserCommand != "chrome" {
		t.Errorf("BrowserCommand = %q, want %q", cloned.BrowserCommand, "chrome")
	}
	if cloned.BrowserProfileDir != "Profile 1" {
		t.Errorf("BrowserProfileDir = %q, want %q", cloned.BrowserProfileDir, "Profile 1")
	}
	if cloned.Metadata["key"] != "value" {
		t.Errorf("Metadata[key] = %q, want %q", cloned.Metadata["key"], "value")
	}

	// Verify cloned profile exists on disk
	if !store.Exists("claude", "target") {
		t.Error("expected cloned profile to exist")
	}
}

func TestStoreCloneWithCustomDescription(t *testing.T) {
	tmpDir := t.TempDir()
	store := NewStore(tmpDir)

	// Create source
	if _, err := store.Create("codex", "src", "api-key"); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// Clone with custom description
	cloned, err := store.Clone("codex", "src", "dst", CloneOptions{
		Description: "Custom description",
	})
	if err != nil {
		t.Fatalf("Clone() error = %v", err)
	}

	if cloned.Description != "Custom description" {
		t.Errorf("Description = %q, want %q", cloned.Description, "Custom description")
	}
}

func TestStoreCloneWithAuth(t *testing.T) {
	tmpDir := t.TempDir()
	store := NewStore(tmpDir)

	// Create source and add auth file
	source, err := store.Create("claude", "with-auth", "oauth")
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// Create home directory (Store.Create doesn't create subdirs)
	if err := os.MkdirAll(source.HomePath(), 0700); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}

	// Create mock auth file in home directory
	authPath := filepath.Join(source.HomePath(), "auth.json")
	authContent := []byte(`{"token": "secret123"}`)
	if err := os.WriteFile(authPath, authContent, 0600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	// Clone with auth
	cloned, err := store.Clone("claude", "with-auth", "cloned-auth", CloneOptions{
		WithAuth: true,
	})
	if err != nil {
		t.Fatalf("Clone() error = %v", err)
	}

	// Verify auth file was copied
	clonedAuthPath := filepath.Join(cloned.HomePath(), "auth.json")
	data, err := os.ReadFile(clonedAuthPath)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	if string(data) != string(authContent) {
		t.Errorf("auth file content = %q, want %q", string(data), string(authContent))
	}
}

func TestStoreCloneWithoutAuth(t *testing.T) {
	tmpDir := t.TempDir()
	store := NewStore(tmpDir)

	// Create source and add auth file
	source, err := store.Create("claude", "has-auth", "oauth")
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// Create home directory (Store.Create doesn't create subdirs)
	if err := os.MkdirAll(source.HomePath(), 0700); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}

	authPath := filepath.Join(source.HomePath(), "auth.json")
	if err := os.WriteFile(authPath, []byte("secret"), 0600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	// Clone without auth (default)
	cloned, err := store.Clone("claude", "has-auth", "no-auth", CloneOptions{})
	if err != nil {
		t.Fatalf("Clone() error = %v", err)
	}

	// Verify auth file was NOT copied
	clonedAuthPath := filepath.Join(cloned.HomePath(), "auth.json")
	if _, err := os.Stat(clonedAuthPath); !os.IsNotExist(err) {
		t.Error("expected auth file to NOT be copied when WithAuth=false")
	}
}

func TestStoreCloneOpenCodeNeverCopiesRuntimeState(t *testing.T) {
	for _, scenario := range []string{"legacy", "database", "explicit-legacy"} {
		t.Run(scenario, func(t *testing.T) {
			t.Setenv("CAAM_OPENCODE_LEGACY", "")
			if scenario == "explicit-legacy" {
				t.Setenv("CAAM_OPENCODE_LEGACY", "1")
			}
			store := NewStore(t.TempDir())
			source, err := store.Create("opencode", "source", "api-key")
			if err != nil {
				t.Fatal(err)
			}
			const login = `{"ai":{"type":"api","key":"synthetic-key"}}`
			files := map[string]string{
				".local/share/opencode/auth.json":    login,
				".local/state/opencode/service.json": `{"url":"http://source.invalid","password":"SOURCE-ONLY"}`,
				".config/opencode/service.json":      `{"env":{"OPENCODE_DB":"/source/database"}}`,
				".cache/opencode/private-cache":      "SOURCE-CACHE",
			}
			if scenario != "legacy" {
				files[".local/share/opencode/opencode.db"] = "SOURCE-DATABASE"
				files[".local/share/opencode/opencode.db-wal"] = "SOURCE-WAL"
			}
			for name, content := range files {
				path := filepath.Join(source.HomePath(), filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			cloned, err := store.Clone("opencode", "source", "target", CloneOptions{WithAuth: true})
			if scenario == "database" {
				if !errors.Is(err, ErrOpenCodeNativeClone) || store.Exists("opencode", "target") {
					t.Fatalf("raw database clone was not refused before publication: %v", err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				for name := range files {
					data, err := os.ReadFile(filepath.Join(cloned.HomePath(), filepath.FromSlash(name)))
					if strings.HasSuffix(name, "/auth.json") {
						if err != nil || string(data) != login {
							t.Fatal("legacy clone lost selected credentials")
						}
					} else if !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("legacy clone inherited runtime state: %s", name)
					}
				}
			}
			for name, content := range files {
				data, err := os.ReadFile(filepath.Join(source.HomePath(), filepath.FromSlash(name)))
				if err != nil || string(data) != content {
					t.Fatalf("source changed during clone: %s", name)
				}
			}
			if source.IsLocked() {
				t.Fatal("clone leaked the source reservation")
			}
		})
	}
}

func TestStoreCloneClaudePolicyWithoutAuthentication(t *testing.T) {
	for _, mode := range []string{"shared", "per-profile"} {
		for _, layout := range []string{"legacy", "xdg"} {
			t.Run(mode+"/"+layout, func(t *testing.T) {
				t.Setenv("HOME", t.TempDir())
				t.Setenv("XDG_CONFIG_HOME", t.TempDir())
				writeClaudeCloneFile(t, claudesettings.CAAMConfigPath(), fmt.Sprintf(`{"claude_settings":{"mode":%q,"profile_keys":["hooks","privateOption"],"shared_env_keys":["LANG"]}}`, mode))
				writeClaudeCloneFile(t, filepath.Join(os.Getenv("HOME"), ".claude", "settings.json"), `{"model":"native-account-policy","env":{"ANTHROPIC_API_KEY":"synthetic-native-key"}}`)
				store := NewStore(t.TempDir())
				source, err := store.Create("claude", "source", "oauth")
				if err != nil {
					t.Fatal(err)
				}
				selected := filepath.Join(source.XDGConfigPath(), "claude-code")
				ignored := filepath.Join(source.HomePath(), ".claude")
				state := filepath.Join(selected, ".claude.json")
				if layout == "legacy" {
					selected, ignored = ignored, selected
					state = filepath.Join(source.HomePath(), ".claude.json")
				}
				writeClaudeCloneFile(t, filepath.Join(ignored, "settings.json"), `{"model":"ignored-store-policy"}`)
				writeClaudeCloneFile(t, filepath.Join(selected, ".credentials.json"), `{"claudeAiOauth":{"accessToken":"synthetic-source-token","refreshToken":"synthetic-source-refresh"}}`)
				writeClaudeCloneFile(t, filepath.Join(selected, "settings.json"), `{"model":"source-model","permissions":{"deny":["Bash(rm *)"]},"apiKeyHelper":"private-helper","forceLoginOrgUUID":"private-org","hooks":{"Stop":["private-command"]},"privateOption":"private-value","env":{"ANTHROPIC_API_KEY":"synthetic-private-key","PRIVATE_VALUE":"private","LANG":"C.UTF-8"},"futureWorkflow":9007199254740993}`)
				writeClaudeCloneFile(t, state, `{"oauthAccount":{"accountUuid":"private-account"},"oauthToken":"synthetic-private-token","cachedUsageUtilization":{"used":99},"unknownAccountCache":"private","userID":"source-installation","theme":"dark","lspRecommendationDisabled":false,"lspRecommendationIgnoredCount":0,"lspRecommendationNeverPlugins":[],"hooks":{"Stop":["private-command"]},"projects":{"/repo":{"allowedTools":["Read"],"hasTrustDialogAccepted":true,"lastSessionId":"private-session","lastCost":123}}}`)
				beforeSource := snapshotImportProfile(t, source.BasePath)
				beforeNative := snapshotImportProfile(t, os.Getenv("HOME"))
				cloned, err := store.Clone("claude", "source", "new-account", CloneOptions{})
				if err != nil {
					t.Fatal(err)
				}
				targetDir := filepath.Join(cloned.XDGConfigPath(), "claude-code")
				if dir, err := cloned.ClaudeConfigDir(); err != nil || dir != targetDir {
					t.Fatalf("clone policy is not in its selected native store: %q, %v", dir, err)
				}
				assertClaudeCloneJSON(t, filepath.Join(targetDir, "settings.json"), `{"model":"source-model","permissions":{"deny":["Bash(rm *)"]},"env":{"LANG":"C.UTF-8"},"futureWorkflow":9007199254740993}`)
				assertClaudeCloneJSON(t, filepath.Join(targetDir, ".claude.json"), `{"theme":"dark","lspRecommendationDisabled":false,"lspRecommendationIgnoredCount":0,"lspRecommendationNeverPlugins":[],"projects":{"/repo":{"allowedTools":["Read"],"hasTrustDialogAccepted":true}}}`)
				for _, path := range []string{filepath.Join(targetDir, ".credentials.json"), filepath.Join(targetDir, "auth.json"), filepath.Join(cloned.BasePath, "api_key_helper.sh")} {
					if _, err := os.Lstat(path); !os.IsNotExist(err) {
						t.Fatalf("credential-free clone copied an account artifact %s: %v", path, err)
					}
				}
				if got := snapshotImportProfile(t, source.BasePath); !reflect.DeepEqual(got, beforeSource) {
					t.Fatal("cloning workflow policy changed the source account")
				}
				if got := snapshotImportProfile(t, os.Getenv("HOME")); !reflect.DeepEqual(got, beforeNative) {
					t.Fatal("cloning workflow policy changed the native account")
				}
			})
		}
	}
}

func TestStoreCloneClaudeManagedAPIKeyHelper(t *testing.T) {
	for _, withAuth := range []bool{false, true} {
		t.Run(fmt.Sprintf("with_auth=%t", withAuth), func(t *testing.T) {
			t.Setenv("XDG_CONFIG_HOME", t.TempDir())
			store := NewStore(t.TempDir())
			source, err := store.Create("claude", "source", "api-key")
			if err != nil {
				t.Fatal(err)
			}
			helperPath := filepath.Join(source.BasePath, "api_key_helper.sh")
			helperBytes := claudesettings.APIKeyHelperScript(source.Name)
			if err := os.WriteFile(helperPath, helperBytes, 0700); err != nil {
				t.Fatal(err)
			}
			sourceDir := filepath.Join(source.XDGConfigPath(), "claude-code")
			settings, err := json.Marshal(map[string]interface{}{"apiKeyHelper": helperPath, "model": "source-model", "env": map[string]string{"ANTHROPIC_API_KEY": "synthetic-account-key"}})
			if err != nil {
				t.Fatal(err)
			}
			writeClaudeCloneFile(t, filepath.Join(sourceDir, "settings.json"), string(settings))
			writeClaudeCloneFile(t, filepath.Join(sourceDir, ".credentials.json"), `{"claudeAiOauth":{"accessToken":"synthetic-preserved-fallback"}}`)
			before := snapshotImportProfile(t, source.BasePath)
			cloned, err := store.Clone("claude", "source", "new-account", CloneOptions{WithAuth: withAuth})
			if err != nil {
				t.Fatal(err)
			}
			clonedHelper := filepath.Join(cloned.BasePath, "api_key_helper.sh")
			gotHelper, err := os.ReadFile(clonedHelper)
			if err != nil {
				t.Fatalf("clone lacks its own helper: %v", err)
			}
			account := cloned.Name
			if withAuth {
				account = source.Name
				if !bytes.Equal(gotHelper, helperBytes) {
					t.Fatal("same-account clone changed the selected helper's account lookup")
				}
			} else if bytes.Equal(gotHelper, helperBytes) {
				t.Fatal("new-account clone retained the source keychain lookup")
			}
			want := map[string]interface{}{"apiKeyHelper": clonedHelper, "model": "source-model"}
			if withAuth {
				want["env"] = map[string]string{"ANTHROPIC_API_KEY": "synthetic-account-key"}
			}
			wantJSON, err := json.Marshal(want)
			if err != nil {
				t.Fatal(err)
			}
			assertClaudeCloneJSON(t, filepath.Join(cloned.XDGConfigPath(), "claude-code", "settings.json"), string(wantJSON))
			credentialPath := filepath.Join(cloned.XDGConfigPath(), "claude-code", ".credentials.json")
			if credential, err := os.ReadFile(credentialPath); withAuth {
				if err != nil || string(credential) != `{"claudeAiOauth":{"accessToken":"synthetic-preserved-fallback"}}` {
					t.Fatalf("same-account clone changed its raw credential: %q, %v", credential, err)
				}
			} else if !os.IsNotExist(err) {
				t.Fatalf("new-account clone copied raw authentication: %v", err)
			}
			if got := snapshotImportProfile(t, source.BasePath); !reflect.DeepEqual(got, before) {
				t.Fatal("cloning changed source files")
			}
			// The copied helper must remain usable after its source directory
			// becomes unavailable. A fixture keychain returns only its selected
			// account name; the real keychain and credentials are never queried.
			if err := os.Rename(source.BasePath, source.BasePath+".moved"); err != nil {
				t.Fatal(err)
			}
			if runtime.GOOS != "windows" {
				bin := t.TempDir()
				mock := "#!/bin/sh\nwhile [ \"$#\" -gt 0 ]; do\n  if [ \"$1\" = -a ]; then printf '%s' \"$2\"; exit 0; fi\n  shift\ndone\nexit 1\n"
				if err := os.WriteFile(filepath.Join(bin, "security"), []byte(mock), 0700); err != nil {
					t.Fatal(err)
				}
				command := exec.Command("/bin/bash", clonedHelper)
				command.Env = []string{"HOME=" + t.TempDir(), "PATH=" + bin}
				output, err := command.CombinedOutput()
				if err != nil || strings.TrimSpace(string(output)) != "caam-claude-"+account {
					t.Fatalf("independent helper selected a different account: %q, %v", output, err)
				}
			}
		})
	}
}

func TestStoreCloneClaudeFailurePreservesExistingTarget(t *testing.T) {
	for _, failure := range []string{"malformed legacy state", "malformed settings", "missing managed helper", "empty managed helper"} {
		t.Run(failure, func(t *testing.T) {
			t.Setenv("XDG_CONFIG_HOME", t.TempDir())
			store := NewStore(t.TempDir())
			source, err := store.Create("claude", "source", "api-key")
			if err != nil {
				t.Fatal(err)
			}
			target, err := store.Create("claude", "target", "oauth")
			if err != nil {
				t.Fatal(err)
			}
			writeClaudeCloneFile(t, filepath.Join(target.HomePath(), ".claude", ".credentials.json"), `{"claudeAiOauth":{"accessToken":"synthetic-original-target"}}`)
			helper := filepath.Join(source.BasePath, "api_key_helper.sh")
			settings, _ := json.Marshal(map[string]string{"model": "source-model", "apiKeyHelper": helper})
			dir := filepath.Join(source.XDGConfigPath(), "claude-code")
			writeClaudeCloneFile(t, filepath.Join(dir, "settings.json"), string(settings))
			writeClaudeCloneFile(t, filepath.Join(dir, ".claude.json"), `{"theme":"dark"}`)
			withAuth := strings.Contains(failure, "helper")
			switch failure {
			case "malformed legacy state":
				writeClaudeCloneFile(t, filepath.Join(dir, ".claude.json"), `{"projects":{"/repo":true}}`)
			case "malformed settings":
				writeClaudeCloneFile(t, filepath.Join(dir, "settings.json"), `{"env":[]}`)
			case "empty managed helper":
				writeClaudeCloneFile(t, helper, "")
			}
			beforeTarget := snapshotImportProfile(t, target.BasePath)
			beforeSource := snapshotImportProfile(t, source.BasePath)
			if _, err := store.Clone("claude", "source", "target", CloneOptions{Force: true, WithAuth: withAuth}); err == nil {
				t.Fatal("clone published an invalid policy or broken managed helper")
			}
			if got := snapshotImportProfile(t, target.BasePath); !reflect.DeepEqual(got, beforeTarget) {
				t.Fatal("failed clone changed the existing target")
			}
			if got := snapshotImportProfile(t, source.BasePath); !reflect.DeepEqual(got, beforeSource) {
				t.Fatal("failed clone changed the source account")
			}
		})
	}
}

func TestStoreCloneClaudeExternalHelperRemainsExternal(t *testing.T) {
	store := NewStore(t.TempDir())
	source, err := store.Create("claude", "source", "api-key")
	if err != nil {
		t.Fatal(err)
	}
	body := "{\n  \"apiKeyHelper\": \"external-helper --account explicitly-selected\",\n  \"model\": \"source-model\"\n}\n"
	relative := filepath.Join("xdg_config", "claude-code", "settings.json")
	writeClaudeCloneFile(t, filepath.Join(source.BasePath, relative), body)
	cloned, err := store.Clone("claude", "source", "target", CloneOptions{WithAuth: true})
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(cloned.BasePath, relative))
	if err != nil || string(got) != body {
		t.Fatalf("clone rewrote a custom external helper command: %q, %v", got, err)
	}
	if _, err := os.Lstat(filepath.Join(cloned.BasePath, "api_key_helper.sh")); !os.IsNotExist(err) {
		t.Fatalf("clone guessed a replacement for an external helper: %v", err)
	}
}

func TestClaudeCloneRejectsChangedSourcesBeforePublication(t *testing.T) {
	for _, change := range []string{"settings", "state", "policy", "selected store", "helper"} {
		t.Run(change, func(t *testing.T) {
			t.Setenv("XDG_CONFIG_HOME", t.TempDir())
			store := NewStore(t.TempDir())
			source, err := store.Create("claude", "source", "api-key")
			if err != nil {
				t.Fatal(err)
			}
			target, err := store.Create("claude", "target", "oauth")
			if err != nil {
				t.Fatal(err)
			}
			writeClaudeCloneFile(t, filepath.Join(target.HomePath(), "keep.json"), `{"account":"existing"}`)
			before := snapshotImportProfile(t, target.BasePath)
			dir := filepath.Join(source.HomePath(), ".claude")
			helper := filepath.Join(source.BasePath, "api_key_helper.sh")
			settings, _ := json.Marshal(map[string]string{"model": "source-model", "apiKeyHelper": helper})
			writeClaudeCloneFile(t, filepath.Join(dir, "settings.json"), string(settings))
			writeClaudeCloneFile(t, filepath.Join(source.HomePath(), ".claude.json"), `{"theme":"dark"}`)
			writeClaudeCloneFile(t, helper, string(claudesettings.APIKeyHelperScript("source")))
			_, err = store.Import(context.Background(), "claude", "target", "api-key", true, func(prepared *Profile) error {
				withAuth := change == "helper"
				if withAuth {
					if err := copyAuthFiles(source, prepared); err != nil {
						return err
					}
				}
				if err := cloneClaudeConfiguration(source, prepared, target.BasePath, withAuth); err != nil {
					return err
				}
				switch change {
				case "settings":
					writeClaudeCloneFile(t, filepath.Join(dir, "settings.json"), `{"model":"changed-policy"}`)
				case "state":
					writeClaudeCloneFile(t, filepath.Join(source.HomePath(), ".claude.json"), `{"theme":"light"}`)
				case "policy":
					writeClaudeCloneFile(t, claudesettings.CAAMConfigPath(), `{"claude_settings":{"profile_keys":["model"]}}`)
				case "selected store":
					writeClaudeCloneFile(t, filepath.Join(source.XDGConfigPath(), "claude-code", ".credentials.json"), `{"claudeAiOauth":{"accessToken":"synthetic-new-store"}}`)
				case "helper":
					writeClaudeCloneFile(t, helper, string(claudesettings.APIKeyHelperScript("different-account")))
				}
				return nil
			})
			if err == nil || !strings.Contains(err.Error(), "source changed") {
				t.Fatalf("changed source did not stop final clone publication: %v", err)
			}
			if got := snapshotImportProfile(t, target.BasePath); !reflect.DeepEqual(got, before) {
				t.Fatal("source-change rejection altered the existing target")
			}
		})
	}
}

func writeClaudeCloneFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func assertClaudeCloneJSON(t *testing.T, path, want string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	decode := func(data []byte) interface{} {
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.UseNumber()
		var result interface{}
		if err := decoder.Decode(&result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	if !reflect.DeepEqual(decode(data), decode([]byte(want))) {
		t.Fatalf("unexpected cloned policy in %s: %s", path, data)
	}
}

// TestStoreCloneWithAuthSymlinkedCodexHome reproduces issue #60: when a
// profile's codex_home is a symlink (the layout caam creates when it adopts a
// pre-existing account), `clone --with-auth` used to silently produce an empty
// profile because filepath.Walk does not follow a symlinked root. The clone must
// follow the symlink and copy the real auth files.
func TestStoreCloneWithAuthSymlinkedCodexHome(t *testing.T) {
	tmpDir := t.TempDir()
	store := NewStore(tmpDir)

	source, err := store.Create("codex", "adopted", "oauth")
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// Simulate an adopted account: codex_home is a symlink to the real dir
	// (e.g. ~/.codex) rather than a regular directory.
	realCodex := filepath.Join(t.TempDir(), "dot-codex")
	if err := os.MkdirAll(realCodex, 0700); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}
	authContent := []byte(`{"tokens":{"access_token":"live-token"}}`)
	if err := os.WriteFile(filepath.Join(realCodex, "auth.json"), authContent, 0600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	const sourceConfig = "sqlite_home = '/source/database'\nmodel = 'codex'\n"
	if err := os.WriteFile(filepath.Join(realCodex, "config.toml"), []byte(sourceConfig), 0600); err != nil {
		t.Fatal(err)
	}
	runtimeFiles := []string{"state_5.sqlite", "memories_v2_1.sqlite-wal", "thread_history_1.sqlite-journal", "LOGS_42.sqlite-SHM", ".codex-nfs-migration.lock"}
	for _, name := range append(runtimeFiles, "plugin.sqlite") {
		if err := os.WriteFile(filepath.Join(realCodex, name), []byte("source"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	runtimeDirs := []string{"app-server-control", "app-server-daemon", "MCP-OAUTH-LOCKS", "db-backups", "state_5.sqlite_wal_migration_backup"}
	for _, name := range runtimeDirs {
		dir := filepath.Join(realCodex, name)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "running.lock"), []byte("source"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	// Some older layouts link IPC to a live runtime directory outside the home.
	if err := os.Symlink(t.TempDir(), filepath.Join(realCodex, "ipc")); err != nil {
		t.Fatal(err)
	}

	codexHome := source.CodexHomePath()
	_ = os.RemoveAll(codexHome)
	if err := os.Symlink(realCodex, codexHome); err != nil {
		t.Fatalf("Symlink() error = %v", err)
	}

	cloned, err := store.Clone("codex", "adopted", "clone-target", CloneOptions{WithAuth: true})
	if err != nil {
		t.Fatalf("Clone() error = %v", err)
	}

	got, err := os.ReadFile(filepath.Join(cloned.CodexHomePath(), "auth.json"))
	if err != nil {
		t.Fatalf("cloned auth.json was not copied through the symlink (issue #60): %v", err)
	}
	if string(got) != string(authContent) {
		t.Errorf("cloned auth content = %q, want %q", string(got), string(authContent))
	}
	cfg, err := os.ReadFile(filepath.Join(cloned.CodexHomePath(), "config.toml"))
	if err != nil || !strings.Contains(string(cfg), "model = 'codex'") || strings.Contains(string(cfg), "sqlite_home") {
		t.Fatalf("cloned config = %q: %v", cfg, err)
	}
	if cfg, err := os.ReadFile(filepath.Join(realCodex, "config.toml")); err != nil || string(cfg) != sourceConfig {
		t.Fatal("clone changed the source database location")
	}
	if data, err := os.ReadFile(filepath.Join(cloned.CodexHomePath(), "plugin.sqlite")); err != nil || string(data) != "source" {
		t.Fatal("clone lost an unrelated plugin file")
	}
	for _, name := range append(append(runtimeDirs, "ipc"), runtimeFiles...) {
		if _, err := os.Lstat(filepath.Join(cloned.CodexHomePath(), name)); !os.IsNotExist(err) {
			t.Errorf("cloned source runtime entry %q: %v", name, err)
		}
		if _, err := os.Lstat(filepath.Join(realCodex, name)); err != nil {
			t.Errorf("lost source runtime entry %q: %v", name, err)
		}
	}

	if n := cloned.CountAuthFiles(); n == 0 {
		t.Errorf("CountAuthFiles() = 0, want > 0 after copying auth through symlink")
	}
}

func TestStoreCloneWithAuthHandlesInteriorPassthroughs(t *testing.T) {
	store := NewStore(t.TempDir())
	source, err := store.Create("claude", "source", "oauth")
	if err != nil {
		t.Fatal(err)
	}
	shared := t.TempDir()
	if err := os.WriteFile(filepath.Join(shared, "unrelated-secret"), []byte("synthetic-tool-credential"), 0600); err != nil {
		t.Fatal(err)
	}
	links := []string{
		filepath.Join(source.HomePath(), ".ssh"),
		filepath.Join(source.HomePath(), ".cargo"),
		filepath.Join(source.HomePath(), ".config", "gh"),
		filepath.Join(source.HomePath(), ".local", "share", "atuin"),
		filepath.Join(source.HomePath(), ".local", "state", "tool"),
		filepath.Join(source.HomePath(), ".claude", "skills"),
		filepath.Join(source.XDGConfigPath(), "gh"),
		filepath.Join(source.XDGConfigPath(), "claude-code", "plugins"),
	}
	for _, link := range links {
		if err := os.MkdirAll(filepath.Dir(link), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(shared, link); err != nil {
			t.Fatal(err)
		}
	}
	credential := filepath.Join(t.TempDir(), "credential.json")
	want := `{"claudeAiOauth":{"accessToken":"synthetic-clone-token"}}`
	if err := os.WriteFile(credential, []byte(want), 0644); err != nil {
		t.Fatal(err)
	}
	relCredential := filepath.Join("xdg_config", "claude-code", ".credentials.json")
	if err := os.Symlink(credential, filepath.Join(source.BasePath, relCredential)); err != nil {
		t.Fatal(err)
	}
	privatePath := filepath.Join("home", ".config", "cursor", "auth.json")
	if err := os.MkdirAll(filepath.Dir(filepath.Join(source.BasePath, privatePath)), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source.BasePath, privatePath), []byte("synthetic-private-config"), 0600); err != nil {
		t.Fatal(err)
	}
	before := snapshotImportProfile(t, source.BasePath)
	if _, err := store.Create("claude", "copy", "oauth"); err != nil {
		t.Fatal(err)
	}
	cloned, err := store.Clone("claude", "source", "copy", CloneOptions{WithAuth: true, Force: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := snapshotImportProfile(t, source.BasePath); !reflect.DeepEqual(got, before) {
		t.Fatal("cloning changed the source profile")
	}
	for _, link := range links {
		rel, err := filepath.Rel(source.BasePath, link)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(filepath.Join(cloned.BasePath, rel)); !os.IsNotExist(err) {
			t.Fatalf("ambient passthrough %s was copied into the credential snapshot: %v", rel, err)
		}
	}
	path := filepath.Join(cloned.BasePath, relCredential)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatalf("cloned credential is not a private regular file: %v, %v", info, err)
	}
	if err := os.WriteFile(credential, []byte("changed original credential"), 0600); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != want {
		t.Fatalf("clone shares the original credential: %q, %v", data, err)
	}
	data, err = os.ReadFile(filepath.Join(cloned.BasePath, privatePath))
	if err != nil || string(data) != "synthetic-private-config" {
		t.Fatalf("private XDG provider data was skipped: %q, %v", data, err)
	}
}

func TestStoreClonePreparationFailurePreservesTarget(t *testing.T) {
	for _, failure := range []string{"directory link", "provider directory link", "dangling link", "dangling root", "file root", "redirected source"} {
		for _, existing := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/existing=%t", failure, existing), func(t *testing.T) {
				store := NewStore(t.TempDir())
				source := seedImportProfile(t, store, "source")
				targetPath := store.ProfilePath("codex", "target")
				var before map[string]importProfileEntry
				if existing {
					target := seedImportProfile(t, store, "target")
					before = snapshotImportProfile(t, target.BasePath)
				}
				badPath := filepath.Join(source.XDGConfigPath(), "codex", "nested")
				if err := os.MkdirAll(filepath.Dir(badPath), 0700); err != nil {
					t.Fatal(err)
				}
				switch failure {
				case "directory link":
					if err := os.Symlink(t.TempDir(), badPath); err != nil {
						t.Fatal(err)
					}
				case "provider directory link":
					if err := os.Symlink(t.TempDir(), filepath.Join(source.HomePath(), ".claude")); err != nil {
						t.Fatal(err)
					}
				case "dangling link":
					if err := os.Symlink(filepath.Join(t.TempDir(), "missing"), badPath); err != nil {
						t.Fatal(err)
					}
				case "dangling root", "file root":
					if err := os.RemoveAll(source.CodexHomePath()); err != nil {
						t.Fatal(err)
					}
					if failure == "dangling root" {
						if err := os.Symlink(filepath.Join(t.TempDir(), "missing"), source.CodexHomePath()); err != nil {
							t.Fatal(err)
						}
					} else if err := os.WriteFile(source.CodexHomePath(), []byte("not a credential directory"), 0600); err != nil {
						t.Fatal(err)
					}
				case "redirected source":
					redirected := *source
					redirected.BasePath = t.TempDir()
					data, err := json.Marshal(redirected)
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(source.MetaPath(), data, 0600); err != nil {
						t.Fatal(err)
					}
				}
				sourceBefore := snapshotImportProfile(t, source.BasePath)
				if _, err := store.Clone("codex", "source", "target", CloneOptions{WithAuth: true, Force: true}); err == nil {
					t.Fatal("clone accepted an unusable credential source")
				}
				if got := snapshotImportProfile(t, source.BasePath); !reflect.DeepEqual(got, sourceBefore) {
					t.Fatal("failed clone changed the source profile")
				}
				if existing {
					if got := snapshotImportProfile(t, targetPath); !reflect.DeepEqual(got, before) {
						t.Fatal("failed force clone changed the existing target")
					}
				} else if _, err := os.Lstat(targetPath); !os.IsNotExist(err) {
					t.Fatalf("failed clone published a partial target: %v", err)
				}
				if _, err := os.Lstat(source.LockPath()); !os.IsNotExist(err) {
					t.Fatalf("failed clone left its source locked: %v", err)
				}
			})
		}
	}
}

func TestStoreCloneForceRetainsPreviousAndHonorsLocks(t *testing.T) {
	for _, locked := range []string{"", "source", "target"} {
		t.Run("locked="+locked, func(t *testing.T) {
			store := NewStore(t.TempDir())
			source := seedImportProfile(t, store, "source")
			target := seedImportProfile(t, store, "target")
			if err := os.WriteFile(filepath.Join(source.CodexHomePath(), "auth.json"), []byte(`{"OPENAI_API_KEY":"synthetic-new-key"}`), 0600); err != nil {
				t.Fatal(err)
			}
			if locked != "" {
				p := source
				if locked == "target" {
					p = target
				}
				if err := p.Lock(); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = p.Unlock() })
			}
			before := snapshotImportProfile(t, target.BasePath)
			cloned, err := store.Clone("codex", "source", "target", CloneOptions{WithAuth: true, Force: true})
			if locked != "" {
				if err == nil {
					t.Fatal("clone ignored an active profile lock")
				}
				if got := snapshotImportProfile(t, target.BasePath); !reflect.DeepEqual(got, before) {
					t.Fatal("clone changed a locked profile's target")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			backups, err := filepath.Glob(filepath.Join(store.basePath, ".imports", "codex-target-*", "previous"))
			if err != nil || len(backups) != 1 {
				t.Fatalf("previous target was not retained: %v, %v", backups, err)
			}
			if got := snapshotImportProfile(t, backups[0]); !reflect.DeepEqual(got, before) {
				t.Fatal("retained target lost credentials or metadata")
			}
			data, err := os.ReadFile(filepath.Join(cloned.CodexHomePath(), "auth.json"))
			if err != nil || string(data) != `{"OPENAI_API_KEY":"synthetic-new-key"}` {
				t.Fatalf("clone did not publish the source credential: %q, %v", data, err)
			}
			profiles, err := store.List("codex")
			if err != nil || len(profiles) != 2 {
				t.Fatalf("recovery entered profile listing: %v, %v", profiles, err)
			}
		})
	}
}

func TestStoreCloneWithVertexADC(t *testing.T) {
	store := NewStore(t.TempDir())
	source, err := store.Create("gemini", "vertex", "vertex-adc")
	if err != nil {
		t.Fatal(err)
	}
	adcDir := filepath.Join(source.BasePath, "gcloud")
	if err := os.MkdirAll(adcDir, 0700); err != nil {
		t.Fatal(err)
	}
	want := `{"type":"authorized_user","client_id":"synthetic-client","refresh_token":"synthetic-refresh"}`
	if err := os.WriteFile(filepath.Join(adcDir, "application_default_credentials.json"), []byte(want), 0600); err != nil {
		t.Fatal(err)
	}
	cloned, err := store.Clone("gemini", "vertex", "copy", CloneOptions{WithAuth: true})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(cloned.BasePath, "gcloud", "application_default_credentials.json"))
	if err != nil || string(data) != want {
		t.Fatalf("clone lost Vertex ADC credentials: %q, %v", data, err)
	}
}

func TestStoreCloneErrors(t *testing.T) {
	tmpDir := t.TempDir()
	store := NewStore(tmpDir)

	// Create source
	if _, err := store.Create("claude", "existing", "oauth"); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// Clone non-existent source
	_, err := store.Clone("claude", "nonexistent", "target", CloneOptions{})
	if err == nil {
		t.Error("expected Clone() to fail for non-existent source")
	}

	// Clone to same name
	_, err = store.Clone("claude", "existing", "existing", CloneOptions{})
	if err == nil {
		t.Error("expected Clone() to fail when source == target")
	}

	// Clone to existing target without --force
	store.Create("claude", "target", "oauth")
	_, err = store.Clone("claude", "existing", "target", CloneOptions{})
	if err == nil {
		t.Error("expected Clone() to fail when target exists without Force")
	}

	// Clone to existing target WITH --force
	_, err = store.Clone("claude", "existing", "target", CloneOptions{Force: true})
	if err != nil {
		t.Errorf("Clone() with Force=true error = %v", err)
	}
}

func TestStoreCloneIndependence(t *testing.T) {
	tmpDir := t.TempDir()
	store := NewStore(tmpDir)

	// Create source
	source, err := store.Create("codex", "source", "oauth")
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	source.Description = "Original"
	source.Save()

	// Clone
	_, err = store.Clone("codex", "source", "clone", CloneOptions{})
	if err != nil {
		t.Fatalf("Clone() error = %v", err)
	}

	// Modify source
	source.Description = "Modified"
	source.Save()

	// Load clone and verify it's unchanged
	clone, err := store.Load("codex", "clone")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if clone.Description != "Cloned from source" {
		t.Errorf("clone Description = %q, expected it to be independent of source modification", clone.Description)
	}
}

// =============================================================================
// Tag Tests
// =============================================================================

func TestValidateTag(t *testing.T) {
	tests := []struct {
		tag     string
		wantErr bool
	}{
		{"work", false},
		{"project-x", false},
		{"testing123", false},
		{"my-long-tag-name", false},
		{"", true},          // Empty
		{"   ", true},       // Whitespace only
		{"Work", true},      // Uppercase
		{"PROJECT", true},   // All uppercase
		{"project_x", true}, // Underscore not allowed
		{"project.x", true}, // Period not allowed
		{"project x", true}, // Space not allowed
		{"abcdefghijklmnopqrstuvwxyz0123456789", true}, // Too long (36 chars)
	}

	for _, tc := range tests {
		t.Run(tc.tag, func(t *testing.T) {
			err := ValidateTag(tc.tag)
			if (err != nil) != tc.wantErr {
				t.Errorf("ValidateTag(%q) error = %v, wantErr %v", tc.tag, err, tc.wantErr)
			}
		})
	}
}

func TestNormalizeTag(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"work", "work"},
		{"Work", "work"},
		{"WORK", "work"},
		{"  work  ", "work"},
		{"Project-X", "project-x"},
	}

	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			got := NormalizeTag(tc.input)
			if got != tc.expected {
				t.Errorf("NormalizeTag(%q) = %q, want %q", tc.input, got, tc.expected)
			}
		})
	}
}

func TestProfileHasTag(t *testing.T) {
	prof := &Profile{
		Name:     "test",
		Provider: "claude",
		Tags:     []string{"work", "project-x"},
	}

	tests := []struct {
		tag      string
		expected bool
	}{
		{"work", true},
		{"project-x", true},
		{"personal", false},
		{"Work", true},      // Should match case-insensitively
		{"PROJECT-X", true}, // Should match case-insensitively
	}

	for _, tc := range tests {
		t.Run(tc.tag, func(t *testing.T) {
			if got := prof.HasTag(tc.tag); got != tc.expected {
				t.Errorf("HasTag(%q) = %v, want %v", tc.tag, got, tc.expected)
			}
		})
	}
}

func TestProfileAddTag(t *testing.T) {
	t.Run("add valid tag", func(t *testing.T) {
		prof := &Profile{Name: "test", Provider: "claude"}
		if err := prof.AddTag("work"); err != nil {
			t.Fatalf("AddTag() error = %v", err)
		}
		if !prof.HasTag("work") {
			t.Error("expected profile to have tag 'work'")
		}
	})

	t.Run("add duplicate tag is no-op", func(t *testing.T) {
		prof := &Profile{Name: "test", Provider: "claude", Tags: []string{"work"}}
		if err := prof.AddTag("work"); err != nil {
			t.Fatalf("AddTag() error = %v", err)
		}
		if len(prof.Tags) != 1 {
			t.Errorf("len(Tags) = %d, want 1 (no duplicate)", len(prof.Tags))
		}
	})

	t.Run("uppercase tag gets normalized", func(t *testing.T) {
		prof := &Profile{Name: "test", Provider: "claude"}
		// AddTag normalizes to lowercase before adding, so this should succeed
		if err := prof.AddTag("WORK"); err != nil {
			t.Fatalf("AddTag() error = %v", err)
		}
		// Should be stored as lowercase
		if !prof.HasTag("work") {
			t.Error("expected profile to have tag 'work' (normalized from 'WORK')")
		}
		if prof.Tags[0] != "work" {
			t.Errorf("tag stored as %q, want 'work'", prof.Tags[0])
		}
	})

	t.Run("invalid characters fail", func(t *testing.T) {
		prof := &Profile{Name: "test", Provider: "claude"}
		// Underscore is not allowed even after normalization
		if err := prof.AddTag("invalid_tag"); err == nil {
			t.Error("expected AddTag() to fail for tag with underscore")
		}
	})

	t.Run("max tags limit", func(t *testing.T) {
		prof := &Profile{Name: "test", Provider: "claude"}
		// Add max tags
		for i := 0; i < MaxTagCount; i++ {
			if err := prof.AddTag("tag" + string(rune('a'+i))); err != nil {
				t.Fatalf("AddTag() error = %v at tag %d", err, i)
			}
		}
		// Adding one more should fail
		if err := prof.AddTag("overflow"); err == nil {
			t.Error("expected AddTag() to fail when max tags exceeded")
		}
	})
}

func TestProfileRemoveTag(t *testing.T) {
	t.Run("remove existing tag", func(t *testing.T) {
		prof := &Profile{Name: "test", Provider: "claude", Tags: []string{"work", "personal"}}
		if !prof.RemoveTag("work") {
			t.Error("expected RemoveTag() to return true for existing tag")
		}
		if prof.HasTag("work") {
			t.Error("expected tag 'work' to be removed")
		}
		if len(prof.Tags) != 1 {
			t.Errorf("len(Tags) = %d, want 1", len(prof.Tags))
		}
	})

	t.Run("remove non-existing tag", func(t *testing.T) {
		prof := &Profile{Name: "test", Provider: "claude", Tags: []string{"work"}}
		if prof.RemoveTag("personal") {
			t.Error("expected RemoveTag() to return false for non-existing tag")
		}
		if len(prof.Tags) != 1 {
			t.Errorf("len(Tags) = %d, want 1", len(prof.Tags))
		}
	})

	t.Run("case insensitive removal", func(t *testing.T) {
		prof := &Profile{Name: "test", Provider: "claude", Tags: []string{"work"}}
		if !prof.RemoveTag("Work") {
			t.Error("expected RemoveTag() to work case-insensitively")
		}
	})
}

func TestProfileClearTags(t *testing.T) {
	prof := &Profile{Name: "test", Provider: "claude", Tags: []string{"work", "personal", "project-x"}}
	prof.ClearTags()
	if len(prof.Tags) != 0 {
		t.Errorf("len(Tags) = %d after ClearTags(), want 0", len(prof.Tags))
	}
}

func TestTagsPersistence(t *testing.T) {
	tmpDir := t.TempDir()
	basePath := filepath.Join(tmpDir, "claude", "with-tags")

	prof := &Profile{
		Name:      "with-tags",
		Provider:  "claude",
		AuthMode:  "oauth",
		BasePath:  basePath,
		Tags:      []string{"work", "project-x", "testing"},
		CreatedAt: time.Now(),
	}

	// Save
	if err := prof.Save(); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	// Load and verify Tags persisted
	metaPath := filepath.Join(basePath, "profile.json")
	data, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatalf("failed to read saved profile: %v", err)
	}

	var loaded Profile
	if err := json.Unmarshal(data, &loaded); err != nil {
		t.Fatalf("failed to parse saved profile: %v", err)
	}

	if len(loaded.Tags) != 3 {
		t.Errorf("len(loaded.Tags) = %d, want 3", len(loaded.Tags))
	}
	if !loaded.HasTag("work") {
		t.Error("expected loaded profile to have tag 'work'")
	}
	if !loaded.HasTag("project-x") {
		t.Error("expected loaded profile to have tag 'project-x'")
	}
}

func TestTagsOmitEmpty(t *testing.T) {
	tmpDir := t.TempDir()
	basePath := filepath.Join(tmpDir, "codex", "no-tags")

	prof := &Profile{
		Name:      "no-tags",
		Provider:  "codex",
		AuthMode:  "api-key",
		BasePath:  basePath,
		CreatedAt: time.Now(),
		// Tags intentionally left empty
	}

	// Save
	if err := prof.Save(); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	// Read raw JSON and verify "tags" key is not present
	metaPath := filepath.Join(basePath, "profile.json")
	data, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatalf("failed to read saved profile: %v", err)
	}

	var raw map[string]interface{}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("failed to parse saved profile: %v", err)
	}

	if _, exists := raw["tags"]; exists {
		t.Error("expected 'tags' key to be omitted when empty")
	}
}

func TestStoreListByTag(t *testing.T) {
	tmpDir := t.TempDir()
	store := NewStore(tmpDir)

	// Create profiles with tags
	p1, _ := store.Create("claude", "work1", "oauth")
	p1.Tags = []string{"work", "client-a"}
	p1.Save()

	p2, _ := store.Create("claude", "work2", "oauth")
	p2.Tags = []string{"work", "client-b"}
	p2.Save()

	p3, _ := store.Create("claude", "personal", "oauth")
	p3.Tags = []string{"personal"}
	p3.Save()

	// List by "work" tag
	workProfiles, err := store.ListByTag("claude", "work")
	if err != nil {
		t.Fatalf("ListByTag() error = %v", err)
	}
	if len(workProfiles) != 2 {
		t.Errorf("len(workProfiles) = %d, want 2", len(workProfiles))
	}

	// List by "personal" tag
	personalProfiles, err := store.ListByTag("claude", "personal")
	if err != nil {
		t.Fatalf("ListByTag() error = %v", err)
	}
	if len(personalProfiles) != 1 {
		t.Errorf("len(personalProfiles) = %d, want 1", len(personalProfiles))
	}

	// List by non-existent tag
	noProfiles, err := store.ListByTag("claude", "nonexistent")
	if err != nil {
		t.Fatalf("ListByTag() error = %v", err)
	}
	if len(noProfiles) != 0 {
		t.Errorf("len(noProfiles) = %d, want 0", len(noProfiles))
	}
}

func TestStoreListAllByTag(t *testing.T) {
	tmpDir := t.TempDir()
	store := NewStore(tmpDir)

	// Create profiles across providers
	p1, _ := store.Create("claude", "work", "oauth")
	p1.Tags = []string{"work"}
	p1.Save()

	p2, _ := store.Create("codex", "work", "api-key")
	p2.Tags = []string{"work"}
	p2.Save()

	p3, _ := store.Create("claude", "personal", "oauth")
	p3.Tags = []string{"personal"}
	p3.Save()

	// List all by "work" tag
	workProfiles, err := store.ListAllByTag("work")
	if err != nil {
		t.Fatalf("ListAllByTag() error = %v", err)
	}
	if len(workProfiles) != 2 {
		t.Errorf("len(workProfiles) = %d, want 2 providers", len(workProfiles))
	}
	if len(workProfiles["claude"]) != 1 {
		t.Errorf("len(workProfiles[claude]) = %d, want 1", len(workProfiles["claude"]))
	}
	if len(workProfiles["codex"]) != 1 {
		t.Errorf("len(workProfiles[codex]) = %d, want 1", len(workProfiles["codex"]))
	}
}

func TestStoreAllTags(t *testing.T) {
	tmpDir := t.TempDir()
	store := NewStore(tmpDir)

	// Create profiles with various tags
	p1, _ := store.Create("claude", "p1", "oauth")
	p1.Tags = []string{"work", "client-a"}
	p1.Save()

	p2, _ := store.Create("claude", "p2", "oauth")
	p2.Tags = []string{"work", "client-b"}
	p2.Save()

	p3, _ := store.Create("claude", "p3", "oauth")
	p3.Tags = []string{"personal"}
	p3.Save()

	tags, err := store.AllTags("claude")
	if err != nil {
		t.Fatalf("AllTags() error = %v", err)
	}

	// Should have 4 unique tags: work, client-a, client-b, personal
	if len(tags) != 4 {
		t.Errorf("len(tags) = %d, want 4", len(tags))
	}

	// Verify expected tags are present
	tagSet := make(map[string]bool)
	for _, tag := range tags {
		tagSet[tag] = true
	}
	for _, expected := range []string{"work", "client-a", "client-b", "personal"} {
		if !tagSet[expected] {
			t.Errorf("expected tag %q to be present", expected)
		}
	}
}

// =============================================================================
// LoadIdentity Tests (issue #70)
// =============================================================================

// writeClaudeCredentials writes a minimal Claude .credentials.json at path.
func writeClaudeCredentials(t *testing.T, path, subscriptionType string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	payload := map[string]interface{}{
		"claudeAiOauth": map[string]interface{}{
			"accessToken":      "sk-test",
			"subscriptionType": subscriptionType,
		},
	}
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

// TestLoadIdentity_ClaudeXDGCredentials is a regression test for issue #70:
// XDG-aware Claude Code builds write credentials under
// xdg_config/claude-code/.credentials.json (the CLAUDE_CONFIG_DIR the profile
// env sets), not the legacy home/.claude/ path. LoadIdentity probed only the
// legacy path, so a fully authenticated profile carried no identity.
func TestLoadIdentity_ClaudeXDGCredentials(t *testing.T) {
	t.Run("XDG-side credentials only", func(t *testing.T) {
		prof := &Profile{
			Name:     "second",
			Provider: "claude",
			BasePath: t.TempDir(),
		}
		writeClaudeCredentials(t,
			filepath.Join(prof.XDGConfigPath(), "claude-code", ".credentials.json"), "max")

		prof.LoadIdentity()
		if prof.Identity == nil {
			t.Fatal("Identity should be loaded from XDG-side credentials (issue #70)")
		}
		if prof.Identity.PlanType != "max" {
			t.Errorf("PlanType = %q, want %q", prof.Identity.PlanType, "max")
		}
	})

	t.Run("selected XDG credentials win when both exist", func(t *testing.T) {
		prof := &Profile{
			Name:     "second",
			Provider: "claude",
			BasePath: t.TempDir(),
		}
		writeClaudeCredentials(t,
			filepath.Join(prof.HomePath(), ".claude", ".credentials.json"), "legacy-plan")
		writeClaudeCredentials(t,
			filepath.Join(prof.XDGConfigPath(), "claude-code", ".credentials.json"), "xdg-plan")

		prof.LoadIdentity()
		if prof.Identity == nil {
			t.Fatal("Identity should be loaded")
		}
		if prof.Identity.PlanType != "xdg-plan" {
			t.Errorf("PlanType = %q, want the selected XDG store", prof.Identity.PlanType)
		}
	})
}

// =============================================================================
// LoadIdentity Precedence Tests (issue #72)
// =============================================================================

// writeClaudeCredentialsExpiring writes a Claude .credentials.json at path
// with the given subscriptionType and expiresAt (epoch millis; <= 0 omits).
func writeClaudeCredentialsExpiring(t *testing.T, path, subscriptionType string, expiresAtMillis int64) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	oauth := map[string]interface{}{
		"accessToken":      "sk-test",
		"subscriptionType": subscriptionType,
	}
	if expiresAtMillis > 0 {
		oauth["expiresAt"] = expiresAtMillis
	}
	data, err := json.Marshal(map[string]interface{}{"claudeAiOauth": oauth})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

// TestLoadIdentity_ClaudeStaleLegacyPrecedence is a regression test for issue
// #72: a stale legacy home/.claude/.credentials.json must not shadow the
// selected XDG-side credentials. Native selection also remains authoritative
// when the ignored legacy token happens to have the later expiry (issue #132).
func TestLoadIdentity_ClaudeStaleLegacyPrecedence(t *testing.T) {
	legacyPath := func(prof *Profile) string {
		return filepath.Join(prof.HomePath(), ".claude", ".credentials.json")
	}
	xdgPath := func(prof *Profile) string {
		return filepath.Join(prof.XDGConfigPath(), "claude-code", ".credentials.json")
	}
	newProf := func(t *testing.T) *Profile {
		return &Profile{Name: "precedence", Provider: "claude", BasePath: t.TempDir()}
	}
	now := time.Now()
	past := now.Add(-2 * time.Hour).UnixMilli()
	future := now.Add(4 * time.Hour).UnixMilli()
	fresher := now.Add(8 * time.Hour).UnixMilli()

	t.Run("expired legacy falls through to fresh XDG", func(t *testing.T) {
		prof := newProf(t)
		writeClaudeCredentialsExpiring(t, legacyPath(prof), "legacy-plan", past)
		writeClaudeCredentialsExpiring(t, xdgPath(prof), "xdg-plan", future)

		prof.LoadIdentity()
		if prof.Identity == nil {
			t.Fatal("Identity should be loaded")
		}
		if prof.Identity.PlanType != "xdg-plan" {
			t.Errorf("PlanType = %q, want fresh XDG identity to win over expired legacy (issue #72)", prof.Identity.PlanType)
		}
	})

	t.Run("corrupt legacy falls through to valid XDG", func(t *testing.T) {
		prof := newProf(t)
		if err := os.MkdirAll(filepath.Dir(legacyPath(prof)), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(legacyPath(prof), []byte("{not json"), 0600); err != nil {
			t.Fatal(err)
		}
		writeClaudeCredentialsExpiring(t, xdgPath(prof), "xdg-plan", future)

		prof.LoadIdentity()
		if prof.Identity == nil {
			t.Fatal("Identity should be loaded")
		}
		if prof.Identity.PlanType != "xdg-plan" {
			t.Errorf("PlanType = %q, want XDG identity when legacy file is corrupt", prof.Identity.PlanType)
		}
	})

	t.Run("both valid: XDG selection wins regardless of expiry", func(t *testing.T) {
		prof := newProf(t)
		writeClaudeCredentialsExpiring(t, legacyPath(prof), "legacy-plan", future)
		writeClaudeCredentialsExpiring(t, xdgPath(prof), "xdg-plan", fresher)

		prof.LoadIdentity()
		if prof.Identity == nil {
			t.Fatal("Identity should be loaded")
		}
		if prof.Identity.PlanType != "xdg-plan" {
			t.Errorf("PlanType = %q, want the fresher-expiry (XDG) identity", prof.Identity.PlanType)
		}

		// A later legacy expiry must not change which account is reported.
		prof2 := newProf(t)
		writeClaudeCredentialsExpiring(t, legacyPath(prof2), "legacy-plan", fresher)
		writeClaudeCredentialsExpiring(t, xdgPath(prof2), "xdg-plan", future)

		prof2.LoadIdentity()
		if prof2.Identity == nil {
			t.Fatal("Identity should be loaded")
		}
		if prof2.Identity.PlanType != "xdg-plan" {
			t.Errorf("PlanType = %q, want the selected XDG identity", prof2.Identity.PlanType)
		}
	})
}

func writeBoundProfileClaudeCredential(t *testing.T, path, org string, expires time.Time) []byte {
	t.Helper()
	data, err := json.Marshal(map[string]interface{}{
		"claudeAiOauth": map[string]interface{}{
			"accessToken": "synthetic-access-" + org, "refreshToken": "synthetic-refresh-" + org,
			"expiresAt": expires.UnixMilli(), "subscriptionType": org,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := identity.ClaudeCredentialFingerprint(data)
	if err != nil {
		t.Fatal(err)
	}
	binding := &identity.ClaudeIdentityBinding{
		Identity: identity.Identity{Provider: "claude", AccountID: "shared-account", OrganizationID: org,
			Organization: org, Email: "same@example.com", Verified: true},
		CredentialFingerprint: fingerprint, VerifiedAt: time.Unix(1700000000, 0),
	}
	metadata, err := json.Marshal(map[string]interface{}{"claude_identity": binding})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string][]byte{path: data, filepath.Join(filepath.Dir(path), identity.ClaudeIdentityCacheFile): metadata} {
		if err := os.WriteFile(name, body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return data
}

func TestLoadIdentityClaudeUsesSelectedOrganizationAcrossRestart(t *testing.T) {
	store := NewStore(t.TempDir())
	prof, err := store.Create("claude", "team", "oauth")
	if err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour).Truncate(time.Second)
	xdg := filepath.Join(prof.XDGConfigPath(), "claude-code", ".credentials.json")
	legacy := filepath.Join(prof.HomePath(), ".claude", ".credentials.json")
	writeBoundProfileClaudeCredential(t, xdg, "team-org", past)
	writeBoundProfileClaudeCredential(t, legacy, "personal-org", time.Now().Add(8*time.Hour))
	prof.Identity = &identity.Identity{Provider: "claude", OrganizationID: "cached-wrong-org", Verified: true}
	if err := prof.Save(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		loaded, err := store.Load("claude", "team")
		if err != nil {
			t.Fatal(err)
		}
		id := loaded.Identity
		if id == nil || !id.Verified || id.OrganizationID != "team-org" || id.AccountID != "shared-account" ||
			id.Email != "same@example.com" || !id.ExpiresAt.Equal(past) {
			t.Fatalf("load did not preserve the selected expired Team identity: %+v", id)
		}
		if dir, err := loaded.ClaudeConfigDir(); err != nil || dir != filepath.Dir(xdg) {
			t.Fatalf("identity disagrees with native source: %q, %v", dir, err)
		}
		if err := loaded.Save(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLoadIdentityClaudeDoesNotReviveIgnoredOrPersistedIdentity(t *testing.T) {
	for _, changed := range []string{"stale cache", "invalid cache", "malformed credential", "selected helper"} {
		t.Run(changed, func(t *testing.T) {
			prof := &Profile{Name: "team", Provider: "claude", BasePath: t.TempDir(),
				Identity: &identity.Identity{Provider: "claude", AccountID: "cached-account", OrganizationID: "cached-org", Verified: true}}
			xdg := filepath.Join(prof.XDGConfigPath(), "claude-code", ".credentials.json")
			legacy := filepath.Join(prof.HomePath(), ".claude", ".credentials.json")
			writeBoundProfileClaudeCredential(t, legacy, "personal-org", time.Now().Add(8*time.Hour))
			if err := os.MkdirAll(filepath.Dir(xdg), 0700); err != nil {
				t.Fatal(err)
			}
			if changed == "selected helper" {
				if err := os.WriteFile(filepath.Join(filepath.Dir(xdg), "settings.json"), []byte(`{"apiKeyHelper":"selected-helper"}`), 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				writeBoundProfileClaudeCredential(t, xdg, "team-org", time.Now().Add(-time.Hour))
				path, replacement := xdg, []byte(`{"claudeAiOauth":{"accessToken":"replacement","refreshToken":"replacement-refresh"}}`)
				switch changed {
				case "invalid cache":
					path, replacement = filepath.Join(filepath.Dir(xdg), identity.ClaudeIdentityCacheFile), []byte(`{"claude_identity":`)
				case "malformed credential":
					replacement = []byte(`{"claudeAiOauth":`)
				}
				if err := os.WriteFile(path, replacement, 0600); err != nil {
					t.Fatal(err)
				}
			}
			prof.LoadIdentity()
			if id := prof.Identity; id != nil && (id.Verified || id.AccountID != "" || id.OrganizationID != "" || id.Email != "") {
				t.Fatalf("reported another generation's identity: %+v", id)
			}
			if dir, err := prof.ClaudeConfigDir(); err != nil || dir != filepath.Dir(xdg) {
				t.Fatalf("ignored legacy login replaced the selected source: %q, %v", dir, err)
			}
		})
	}
}

// TestProfileEnsureLayout covers issue #104: a profile whose profile.json
// exists but whose provider home does not is a dead end — the tool refuses to
// log in against a missing CODEX_HOME and `profile add` refuses the name.
func TestProfileEnsureLayout(t *testing.T) {
	t.Run("create publishes the full layout", func(t *testing.T) {
		store := NewStore(t.TempDir())
		prof, err := store.Create("codex", "fresh", "oauth")
		if err != nil {
			t.Fatalf("Create() error = %v", err)
		}
		for _, dir := range []string{prof.HomePath(), prof.XDGConfigPath(), prof.CodexHomePath()} {
			info, err := os.Stat(dir)
			if err != nil {
				t.Fatalf("stat %s: %v", dir, err)
			}
			if !info.IsDir() {
				t.Errorf("%s is not a directory", dir)
			}
			if perm := info.Mode().Perm(); perm != 0700 {
				t.Errorf("%s mode = %o, want 0700", dir, perm)
			}
		}
	})

	t.Run("repairs a metadata-only profile without touching credentials", func(t *testing.T) {
		store := NewStore(t.TempDir())
		prof, err := store.Create("codex", "stuck", "oauth")
		if err != nil {
			t.Fatalf("Create() error = %v", err)
		}
		// Seed a credential, then simulate the reported state: only the
		// pseudo-HOME survives, codex_home is gone.
		authPath := filepath.Join(prof.HomePath(), "keep.json")
		if err := os.WriteFile(authPath, []byte(`{"keep":true}`), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.RemoveAll(prof.CodexHomePath()); err != nil {
			t.Fatal(err)
		}

		if err := prof.EnsureLayout(); err != nil {
			t.Fatalf("EnsureLayout() error = %v", err)
		}
		if info, err := os.Stat(prof.CodexHomePath()); err != nil || !info.IsDir() {
			t.Fatalf("codex_home not repaired: info=%v err=%v", info, err)
		}
		body, err := os.ReadFile(authPath)
		if err != nil || string(body) != `{"keep":true}` {
			t.Errorf("existing credential disturbed: %q err=%v", body, err)
		}

		// Idempotent: a second call changes nothing and still succeeds.
		if err := prof.EnsureLayout(); err != nil {
			t.Errorf("second EnsureLayout() error = %v", err)
		}
	})

	t.Run("reports a non-directory in the way", func(t *testing.T) {
		store := NewStore(t.TempDir())
		prof, err := store.Create("codex", "blocked", "oauth")
		if err != nil {
			t.Fatalf("Create() error = %v", err)
		}
		if err := os.RemoveAll(prof.CodexHomePath()); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(prof.CodexHomePath(), []byte("not a dir"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := prof.EnsureLayout(); err == nil {
			t.Error("EnsureLayout() = nil, want an error when a file blocks the layout")
		}
	})
}

func TestStoreImportPublishesCompleteFinalPaths(t *testing.T) {
	store := NewStore(t.TempDir())
	var staged string
	result, err := store.Import(context.Background(), "codex", "work", "oauth", false, func(p *Profile) error {
		staged = p.BasePath
		p.AuthMode = "api-key"
		p.Description = "Imported work account"
		p.Metadata["purpose"] = "development"
		if err := os.WriteFile(filepath.Join(p.CodexHomePath(), "auth.json"), []byte(`{"OPENAI_API_KEY":"synthetic-import"}`), 0600); err != nil {
			return err
		}
		// Even a provider that writes metadata during preparation must remain
		// invisible until the complete prepared directory is published.
		if err := p.Save(); err != nil {
			return err
		}
		all, err := store.ListAll()
		if err != nil {
			return err
		}
		if len(all) != 0 || store.Exists("codex", "work") {
			t.Errorf("staged import is already routable: %v", all)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	target, err := filepath.Abs(store.ProfilePath("codex", "work"))
	if err != nil {
		t.Fatal(err)
	}
	if result.Profile.BasePath != target || result.BackupPath != "" {
		t.Fatalf("unexpected import result: %+v", result)
	}
	loaded, err := store.Load("codex", "work")
	if err != nil {
		t.Fatal(err)
	}
	if loaded.BasePath != target || loaded.AuthMode != "api-key" || loaded.Description != "Imported work account" || loaded.Metadata["purpose"] != "development" {
		t.Fatalf("final metadata was not published: %+v", loaded)
	}
	if loaded.IsLocked() {
		t.Fatal("published profile remained locked after import")
	}
	for _, path := range []string{loaded.BasePath, loaded.HomePath(), loaded.XDGConfigPath(), loaded.CodexHomePath()} {
		info, err := os.Stat(path)
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
			t.Fatalf("profile directory is not private: %s, %v", path, err)
		}
	}
	if data, err := os.ReadFile(filepath.Join(loaded.CodexHomePath(), "auth.json")); err != nil || string(data) != `{"OPENAI_API_KEY":"synthetic-import"}` {
		t.Fatalf("published credential is unavailable at final path: %v", err)
	}
	if _, err := os.Lstat(staged); !os.IsNotExist(err) {
		t.Fatalf("prepared profile remained behind: %v", err)
	}
	all, err := store.ListAll()
	if err != nil || len(all) != 1 || len(all["codex"]) != 1 || all["codex"][0].Name != "work" {
		t.Fatalf("published profile listing: %v, %v", all, err)
	}
}

func TestStoreImportFailurePreservesProfiles(t *testing.T) {
	for _, existing := range []bool{false, true} {
		name := "new"
		if existing {
			name = "existing"
		}
		for _, failure := range []string{"prepare", "canceled before import", "canceled during preparation", "changed identity"} {
			t.Run(name+"/"+failure, func(t *testing.T) {
				store := NewStore(t.TempDir())
				target := store.ProfilePath("codex", "work")
				var previous map[string]importProfileEntry
				if existing {
					seedImportProfile(t, store, "work")
					previous = snapshotImportProfile(t, target)
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if failure == "canceled before import" {
					cancel()
				}
				called := false
				preparationFailure := errors.New("synthetic import failure")
				_, err := store.Import(ctx, "codex", "work", "oauth", existing, func(p *Profile) error {
					called = true
					if err := os.WriteFile(filepath.Join(p.CodexHomePath(), "auth.json"), []byte("incomplete"), 0600); err != nil {
						return err
					}
					if err := p.Save(); err != nil {
						return err
					}
					visible, err := store.List("codex")
					if err != nil {
						return err
					}
					want := 0
					if existing {
						want = 1
					}
					if len(visible) != want {
						t.Errorf("preparation changed routable profile count: %d, want %d", len(visible), want)
					}
					switch failure {
					case "prepare":
						return preparationFailure
					case "canceled during preparation":
						cancel()
					case "changed identity":
						p.Name = "other"
					}
					return nil
				})
				if err == nil {
					t.Fatal("failed preparation published a profile")
				}
				if failure == "prepare" && !errors.Is(err, preparationFailure) {
					t.Fatalf("preparation error was lost: %v", err)
				}
				if failure == "canceled before import" && called {
					t.Fatal("canceled import called the provider")
				}
				if existing {
					if after := snapshotImportProfile(t, target); !reflect.DeepEqual(previous, after) {
						t.Fatal("failed forced import changed the existing profile")
					}
				} else {
					if _, err := os.Lstat(target); !os.IsNotExist(err) {
						t.Fatalf("failed import left a destination: %v", err)
					}
					all, err := store.ListAll()
					if err != nil || len(all) != 0 {
						t.Fatalf("failed import remained listed: %v, %v", all, err)
					}
				}
			})
		}
	}
}

func TestStoreImportForceRetainsCompletePreviousProfile(t *testing.T) {
	store := NewStore(t.TempDir())
	previous := seedImportProfile(t, store, "work")
	before := snapshotImportProfile(t, previous.BasePath)
	result, err := store.Import(context.Background(), "codex", "work", "oauth", true, func(p *Profile) error {
		p.Description = "Replacement account"
		return os.WriteFile(filepath.Join(p.CodexHomePath(), "auth.json"), []byte(`{"access_token":"synthetic-replacement"}`), 0600)
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.BackupPath == "" || result.BackupPath == result.Profile.BasePath {
		t.Fatalf("previous profile has no recovery directory: %+v", result)
	}
	if after := snapshotImportProfile(t, result.BackupPath); !reflect.DeepEqual(before, after) {
		t.Fatal("replacement did not retain complete previous metadata, history, settings and credentials")
	}
	loaded, err := store.Load("codex", "work")
	if err != nil || loaded.Description != "Replacement account" || loaded.IsLocked() {
		t.Fatalf("replacement not ready: %+v, %v", loaded, err)
	}
	if data, err := os.ReadFile(filepath.Join(loaded.CodexHomePath(), "auth.json")); err != nil || string(data) != `{"access_token":"synthetic-replacement"}` {
		t.Fatalf("replacement credential not published: %v", err)
	}
	all, err := store.ListAll()
	if err != nil || len(all) != 1 || len(all["codex"]) != 1 {
		t.Fatalf("recovery copy became a routable account: %v, %v", all, err)
	}
}

func TestStoreImportPreservesLockedProfile(t *testing.T) {
	store := NewStore(t.TempDir())
	previous := seedImportProfile(t, store, "work")
	if err := previous.Lock(); err != nil {
		t.Fatal(err)
	}
	defer previous.Unlock()
	before := snapshotImportProfile(t, previous.BasePath)
	called := false
	_, err := store.Import(context.Background(), "codex", "work", "oauth", true, func(*Profile) error {
		called = true
		return nil
	})
	if err == nil || called {
		t.Fatalf("locked profile reached preparation: called=%v, err=%v", called, err)
	}
	if after := snapshotImportProfile(t, previous.BasePath); !reflect.DeepEqual(before, after) {
		t.Fatal("failed import modified an in-use profile or its lock")
	}
}

func TestStoreImportSerializesCompetingMutationsAndRunners(t *testing.T) {
	for _, existing := range []bool{false, true} {
		name := "new"
		if existing {
			name = "existing"
		}
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			store := NewStore(base)
			seedImportProfile(t, store, "source")
			if existing {
				seedImportProfile(t, store, "work")
			}
			started, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			t.Cleanup(unblock)
			done := make(chan error, 1)
			go func() {
				_, err := store.Import(context.Background(), "codex", "work", "oauth", existing, func(p *Profile) error {
					close(started)
					<-release
					return os.WriteFile(filepath.Join(p.CodexHomePath(), "auth.json"), []byte(`{"access_token":"synthetic-import"}`), 0600)
				})
				done <- err
			}()
			select {
			case <-started:
			case err := <-done:
				t.Fatalf("import never reached preparation: %v", err)
			case <-time.After(5 * time.Second):
				t.Fatal("import preparation timed out")
			}
			other := NewStore(base)
			runner := &Profile{Name: "work", Provider: "codex", BasePath: store.ProfilePath("codex", "work")}
			attempts := []struct {
				name string
				run  func() error
			}{
				{"create", func() error { _, err := other.Create("codex", "work", "oauth"); return err }},
				{"delete", func() error { return other.Delete("codex", "work") }},
				{"clone", func() error { _, err := other.Clone("codex", "source", "work", CloneOptions{Force: true}); return err }},
				{"import", func() error {
					_, err := other.Import(context.Background(), "codex", "work", "oauth", true, func(*Profile) error { return nil })
					return err
				}},
				{"runner lock", runner.Lock},
				{"runner stale-lock cleanup", runner.LockWithCleanup},
			}
			for _, attempt := range attempts {
				if err := attempt.run(); err == nil {
					t.Errorf("competing %s succeeded during import", attempt.name)
				}
			}
			if !existing {
				if _, err := os.Lstat(runner.BasePath); !os.IsNotExist(err) {
					t.Errorf("runner or competing mutation recreated unpublished destination: %v", err)
				}
			}
			if _, err := other.Create("codex", "unrelated", "oauth"); err != nil {
				t.Errorf("import blocked an unrelated profile: %v", err)
			}
			unblock()
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("original import failed after contention: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("import failed to finish")
			}
			if err := runner.Lock(); err != nil {
				t.Fatalf("finished import left runner blocked: %v", err)
			}
			if err := runner.Unlock(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestStoreImportRejectsChangedDestinationWithoutRemovingOtherLock(t *testing.T) {
	store := NewStore(t.TempDir())
	previous := seedImportProfile(t, store, "work")
	before := snapshotImportProfile(t, previous.BasePath)
	moved := filepath.Join(t.TempDir(), "moved-original")
	const competingLock = "synthetic lock belonging to another writer"
	_, err := store.Import(context.Background(), "codex", "work", "oauth", true, func(*Profile) error {
		if err := os.Rename(previous.BasePath, moved); err != nil {
			return err
		}
		replacement := &Profile{Name: "work", Provider: "codex", BasePath: previous.BasePath}
		if err := replacement.EnsureLayout(); err != nil {
			return err
		}
		if err := replacement.Save(); err != nil {
			return err
		}
		// Simulate an external writer replacing the directory. It does not use
		// CAAM's mutation gate, so identity checks must preserve its lock.
		return os.WriteFile(replacement.LockPath(), []byte(competingLock), 0600)
	})
	if err == nil {
		t.Fatal("changed destination was overwritten")
	}
	if data, err := os.ReadFile(previous.LockPath()); err != nil || string(data) != competingLock {
		t.Fatalf("cleanup removed or changed the other writer's lock: %v", err)
	}
	after := snapshotImportProfile(t, moved)
	delete(after, ".lock") // The outside writer moved the original lock with its directory.
	if !reflect.DeepEqual(before, after) {
		t.Fatal("changed-destination handling lost original profile data")
	}
}

func TestStoreImportRechecksDestinationAfterPublicationGuard(t *testing.T) {
	for _, change := range []string{"target replaced", "parent replaced", "lock replaced", "lock removed", "canceled"} {
		t.Run(change, func(t *testing.T) {
			store := NewStore(t.TempDir())
			previous := seedImportProfile(t, store, "work")
			before := snapshotImportProfile(t, previous.BasePath)
			preserved := previous.BasePath
			var independent map[string]importProfileEntry
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			const competingLock = "independent writer's session lock"
			guardCalled := false
			result, err := store.Import(ctx, "codex", "work", "api-key", true, func(p *Profile) error {
				staged := p.BasePath
				if err := os.WriteFile(filepath.Join(p.CodexHomePath(), "auth.json"), []byte(`{"OPENAI_API_KEY":"synthetic-restored-key"}`), 0600); err != nil {
					return err
				}
				p.GuardImportSource(func() error {
					guardCalled = true
					if _, err := os.Stat(filepath.Join(staged, "profile.json")); err != nil {
						return fmt.Errorf("expected final publication guard: %w", err)
					}
					switch change {
					case "canceled":
						cancel()
						return nil
					case "lock replaced", "lock removed":
						if err := os.Rename(previous.LockPath(), filepath.Join(previous.BasePath, ".held-lock")); err != nil {
							return err
						}
						if change == "lock replaced" {
							return os.WriteFile(previous.LockPath(), []byte(competingLock), 0600)
						}
						return nil
					case "target replaced":
						preserved = filepath.Join(store.BasePath(), "moved-original")
						if err := os.Rename(previous.BasePath, preserved); err != nil {
							return err
						}
					case "parent replaced":
						parent := filepath.Dir(previous.BasePath)
						moved := filepath.Join(store.BasePath(), "moved-provider")
						preserved = filepath.Join(moved, previous.Name)
						if err := os.Rename(parent, moved); err != nil {
							return err
						}
					}
					// Model an independent native login that does not use CAAM's
					// mutation gate while final source verification is running.
					replacement := &Profile{Name: "work", Provider: "codex", AuthMode: "api-key", BasePath: previous.BasePath}
					if err := replacement.EnsureLayout(); err != nil {
						return err
					}
					if err := replacement.Save(); err != nil {
						return err
					}
					if err := os.WriteFile(filepath.Join(replacement.CodexHomePath(), "auth.json"), []byte(`{"OPENAI_API_KEY":"synthetic-independent-key"}`), 0600); err != nil {
						return err
					}
					if err := os.WriteFile(replacement.LockPath(), []byte(competingLock), 0600); err != nil {
						return err
					}
					independent = snapshotImportProfile(t, replacement.BasePath)
					return nil
				})
				return nil
			})
			if !guardCalled || err == nil || result != nil {
				t.Fatalf("changed publication destination was accepted: guard=%v result=%+v err=%v", guardCalled, result, err)
			}
			if change == "canceled" && !errors.Is(err, context.Canceled) {
				t.Fatalf("publication cancellation was lost: %v", err)
			}
			if independent != nil && !reflect.DeepEqual(independent, snapshotImportProfile(t, previous.BasePath)) {
				t.Fatal("failed restore changed or relocated the independent login")
			}
			if change == "lock replaced" {
				if data, err := os.ReadFile(previous.LockPath()); err != nil || string(data) != competingLock {
					t.Fatal("failed restore removed the independent writer's lock")
				}
			}
			after := snapshotImportProfile(t, preserved)
			delete(after, ".lock")
			delete(after, ".held-lock")
			if !reflect.DeepEqual(before, after) {
				t.Fatal("failed publication lost the complete previous profile")
			}
		})
	}
}

func TestStoreImportRejectsUnsafeDestinationPaths(t *testing.T) {
	for _, kind := range []string{"target file", "target symlink", "provider symlink"} {
		t.Run(kind, func(t *testing.T) {
			store := NewStore(t.TempDir())
			outside := t.TempDir()
			sentinel := filepath.Join(outside, "keep")
			if err := os.WriteFile(sentinel, []byte("unrelated native data"), 0600); err != nil {
				t.Fatal(err)
			}
			parent := filepath.Dir(store.ProfilePath("codex", "work"))
			if kind == "provider symlink" {
				if err := os.Symlink(outside, parent); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.MkdirAll(parent, 0700); err != nil {
					t.Fatal(err)
				}
				target := store.ProfilePath("codex", "work")
				if kind == "target file" {
					if err := os.WriteFile(target, []byte("existing unrelated file"), 0600); err != nil {
						t.Fatal(err)
					}
				} else if err := os.Symlink(outside, target); err != nil {
					t.Fatal(err)
				}
			}
			before := snapshotImportProfile(t, outside)
			blocked := store.ProfilePath("codex", "work")
			if kind == "provider symlink" {
				blocked = parent
			}
			blockedBefore := snapshotImportProfile(t, blocked)
			called := false
			_, err := store.Import(context.Background(), "codex", "work", "oauth", true, func(*Profile) error { called = true; return nil })
			if err == nil || called {
				t.Fatalf("unsafe destination reached preparation: called=%v, err=%v", called, err)
			}
			if after := snapshotImportProfile(t, outside); !reflect.DeepEqual(before, after) {
				t.Fatal("unsafe import modified unrelated native files")
			}
			if after := snapshotImportProfile(t, blocked); !reflect.DeepEqual(blockedBefore, after) {
				t.Fatal("unsafe import replaced the blocking file or symlink")
			}
		})
	}
}

type importProfileEntry struct {
	Mode    os.FileMode
	Data    string
	Link    string
	ModTime int64
}

func snapshotImportProfile(t *testing.T, root string) map[string]importProfileEntry {
	t.Helper()
	result := make(map[string]importProfileEntry)
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		entry := importProfileEntry{Mode: info.Mode()}
		if info.Mode()&os.ModeSymlink != 0 {
			entry.Link, err = os.Readlink(path)
		} else if info.Mode().IsRegular() {
			var data []byte
			data, err = os.ReadFile(path)
			entry.Data, entry.ModTime = string(data), info.ModTime().UnixNano()
		}
		result[rel] = entry
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func seedImportProfile(t *testing.T, store *Store, name string) *Profile {
	t.Helper()
	p, err := store.Create("codex", name, "api-key")
	if err != nil {
		t.Fatal(err)
	}
	p.Description = "Existing account with important state"
	p.Tags = []string{"work"}
	p.Metadata["custom"] = "retained setting"
	p.BrowserCommand = "configured-browser"
	if err := p.Save(); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		filepath.Join(p.CodexHomePath(), "auth.json"):  `{"OPENAI_API_KEY":"synthetic-old-key"}`,
		filepath.Join(p.HomePath(), "session.json"):    `{"history":["important work"]}`,
		filepath.Join(p.XDGConfigPath(), "settings"):   "private account settings",
		filepath.Join(p.BasePath, "unknown-state.bin"): "unknown metadata must survive",
	}
	for path, data := range files {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return p
}
