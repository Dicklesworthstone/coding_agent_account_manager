// Package cmd implements the CLI commands for caam.
package cmd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/codex"
	"github.com/spf13/cobra"
)

func TestProfileCloneOpenCodeUsesNativeAccounts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX native account fixture")
	}
	for _, canceled := range []bool{false, true} {
		name := "success"
		if canceled {
			name = "canceled"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("HOME", root)
			t.Setenv("CAAM_OPENCODE_LEGACY", "")
			priorStore := profileStore
			profileStore = profile.NewStore(filepath.Join(root, "profiles"))
			t.Cleanup(func() { profileStore = priorStore })
			source, err := profileStore.Create("opencode", "source", "api-key")
			if err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(source.HomePath(), ".local", "share", "opencode")
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "opencode.db"), []byte("SOURCE-DATABASE"), 0600); err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{".local/share/opencode/auth.json", ".local/state/opencode/service.json", ".config/opencode/service.json"} {
				path = filepath.Join(source.HomePath(), filepath.FromSlash(path))
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("SOURCE-ONLY"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("SOURCE_HOME", source.HomePath())
			t.Setenv("PATH", root+string(os.PathListSeparator)+os.Getenv("PATH"))
			const script = `#!/bin/sh
set -eu
test "$1" = --standalone && test "$2" = auth
shift 2
db="$HOME/.local/share/opencode/opencode.db"
if test "$HOME" = "$SOURCE_HOME" || test -f "$db"; then
  case "$*" in
    'list --format json') echo '[{"id":"ai","connections":[{"type":"credential","id":"key1","method":"key"}]}]';;
    'export ai') echo '[{"id":"key1","integrationID":"ai","label":"PRIVATE-LABEL","active":true,"value":{"type":"key","key":"PRIVATE-KEY"}}]';;
    *) exit 2;;
  esac
else
  case "$*" in
    'list --format json') echo '[]';;
    import) mkdir -p "${db%/*}"; cat > "$db";;
    *) exit 2;;
  esac
fi
`
			if err := os.WriteFile(filepath.Join(root, "opencode"), []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			command := &cobra.Command{}
			command.Flags().Bool("with-auth", true, "")
			command.Flags().Bool("force", false, "")
			command.Flags().String("description", "", "")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			command.SetContext(ctx)
			if canceled {
				cancel()
			}
			output, err := captureStdout(t, func() error {
				return profileCloneCmd.RunE(command, []string{"opencode", "source", "target"})
			})
			if canceled {
				if !errors.Is(err, context.Canceled) || profileStore.Exists("opencode", "target") {
					t.Fatalf("canceled clone published a profile: %v", err)
				}
				return
			}
			if err != nil || !strings.Contains(output, "selections verified (1 account(s))") || strings.Contains(output, "none found") || strings.Contains(output, "caam login") || strings.Contains(output, "PRIVATE") {
				t.Fatalf("native clone report is inaccurate: %s, %v", output, err)
			}
			cloned, err := profileStore.Load("opencode", "target")
			if err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{".local/share/opencode/auth.json", ".local/state/opencode/service.json", ".config/opencode/service.json"} {
				if _, err := os.Lstat(filepath.Join(cloned.HomePath(), filepath.FromSlash(path))); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("V2 clone copied legacy credentials or source service identity")
				}
			}
			data, err := os.ReadFile(filepath.Join(cloned.HomePath(), ".local", "share", "opencode", "opencode.db"))
			if err != nil || string(data) == "SOURCE-DATABASE" || !strings.Contains(string(data), "PRIVATE-KEY") {
				t.Fatal("clone did not persist imported accounts in a new native database")
			}
		})
	}
}

// TestProfileCommandStructure tests the profile parent command.
func TestProfileCommandStructure(t *testing.T) {
	if profileCmd.Use != "profile" {
		t.Errorf("Expected Use 'profile', got %q", profileCmd.Use)
	}

	if profileCmd.Short == "" {
		t.Error("Expected non-empty Short description")
	}

	if profileCmd.Long == "" {
		t.Error("Expected non-empty Long description")
	}
}

// TestProfileSubcommands tests profile subcommands are registered.
func TestProfileSubcommands(t *testing.T) {
	subcommands := profileCmd.Commands()

	expectedCmds := map[string]bool{
		"add":    false,
		"ls":     false,
		"delete": false,
		"status": false,
		"unlock": false,
	}

	for _, cmd := range subcommands {
		// Get the first word of Use as the command name
		parts := strings.Fields(cmd.Use)
		if len(parts) > 0 {
			expectedCmds[parts[0]] = true
		}
	}

	for name, found := range expectedCmds {
		if !found {
			t.Errorf("Expected subcommand %q not found", name)
		}
	}
}

// TestProfileAddCommand tests profile add command structure.
func TestProfileAddCommand(t *testing.T) {
	// Check Use contains expected pattern
	if !strings.HasPrefix(profileAddCmd.Use, "add") {
		t.Errorf("Expected Use to start with 'add', got %q", profileAddCmd.Use)
	}

	// Check required flags exist
	flags := []string{"auth-mode", "browser", "browser-profile", "browser-name"}
	for _, name := range flags {
		flag := profileAddCmd.Flags().Lookup(name)
		if flag == nil {
			t.Errorf("Expected flag --%s", name)
		}
	}

	// Check auth-mode default
	authModeFlag := profileAddCmd.Flags().Lookup("auth-mode")
	if authModeFlag.DefValue != "oauth" {
		t.Errorf("Expected auth-mode default 'oauth', got %q", authModeFlag.DefValue)
	}

	// Test arg validation
	err := profileAddCmd.Args(profileAddCmd, []string{"codex", "work"})
	if err != nil {
		t.Errorf("Expected no error for valid args: %v", err)
	}

	err = profileAddCmd.Args(profileAddCmd, []string{"codex"})
	if err == nil {
		t.Error("Expected error for single arg")
	}
}

// TestProfileLsCommand tests profile ls command structure.
func TestProfileLsCommand(t *testing.T) {
	if !strings.HasPrefix(profileLsCmd.Use, "ls") {
		t.Errorf("Expected Use to start with 'ls', got %q", profileLsCmd.Use)
	}

	// Check alias
	found := false
	for _, alias := range profileLsCmd.Aliases {
		if alias == "list" {
			found = true
			break
		}
	}
	if !found {
		t.Error("Expected 'list' alias")
	}

	// Test arg validation - accepts 0 or 1 args
	err := profileLsCmd.Args(profileLsCmd, []string{})
	if err != nil {
		t.Errorf("Expected no error for 0 args: %v", err)
	}

	err = profileLsCmd.Args(profileLsCmd, []string{"codex"})
	if err != nil {
		t.Errorf("Expected no error for 1 arg: %v", err)
	}
}

// TestProfileDeleteCommand tests profile delete command structure.
func TestProfileDeleteCommand(t *testing.T) {
	if !strings.HasPrefix(profileDeleteCmd.Use, "delete") {
		t.Errorf("Expected Use to start with 'delete', got %q", profileDeleteCmd.Use)
	}

	// Check alias
	found := false
	for _, alias := range profileDeleteCmd.Aliases {
		if alias == "rm" {
			found = true
			break
		}
	}
	if !found {
		t.Error("Expected 'rm' alias")
	}

	// Check force flag
	flag := profileDeleteCmd.Flags().Lookup("force")
	if flag == nil {
		t.Error("Expected --force flag")
	}

	// Test arg validation
	err := profileDeleteCmd.Args(profileDeleteCmd, []string{"codex", "work"})
	if err != nil {
		t.Errorf("Expected no error for valid args: %v", err)
	}
}

// TestProfileStatusCommand tests profile status command structure.
func TestProfileStatusCommand(t *testing.T) {
	if !strings.HasPrefix(profileStatusCmd.Use, "status") {
		t.Errorf("Expected Use to start with 'status', got %q", profileStatusCmd.Use)
	}

	// Test arg validation - requires exactly 2 args
	err := profileStatusCmd.Args(profileStatusCmd, []string{"codex", "work"})
	if err != nil {
		t.Errorf("Expected no error for valid args: %v", err)
	}

	err = profileStatusCmd.Args(profileStatusCmd, []string{"codex"})
	if err == nil {
		t.Error("Expected error for single arg")
	}
}

// TestProfileUnlockCommand tests profile unlock command structure.
func TestProfileUnlockCommand(t *testing.T) {
	if !strings.HasPrefix(profileUnlockCmd.Use, "unlock") {
		t.Errorf("Expected Use to start with 'unlock', got %q", profileUnlockCmd.Use)
	}

	// Check force flag with shorthand
	flag := profileUnlockCmd.Flags().Lookup("force")
	if flag == nil {
		t.Error("Expected --force flag")
	}
	if flag.Shorthand != "f" {
		t.Errorf("Expected shorthand 'f', got %q", flag.Shorthand)
	}

	// Test arg validation - requires exactly 2 args
	err := profileUnlockCmd.Args(profileUnlockCmd, []string{"codex", "work"})
	if err != nil {
		t.Errorf("Expected no error for valid args: %v", err)
	}
}

// TestProfileStore tests basic profile store operations.
func TestProfileStore(t *testing.T) {
	tmpDir := t.TempDir()
	store := profile.NewStore(tmpDir)

	// Test create profile
	prof, err := store.Create("codex", "work", "oauth")
	if err != nil {
		t.Fatalf("Create profile failed: %v", err)
	}

	if prof.Provider != "codex" {
		t.Errorf("Expected provider 'codex', got %q", prof.Provider)
	}

	if prof.Name != "work" {
		t.Errorf("Expected name 'work', got %q", prof.Name)
	}

	if prof.AuthMode != "oauth" {
		t.Errorf("Expected auth mode 'oauth', got %q", prof.AuthMode)
	}

	// Test load profile
	loaded, err := store.Load("codex", "work")
	if err != nil {
		t.Fatalf("Load profile failed: %v", err)
	}

	if loaded.Name != "work" {
		t.Errorf("Loaded profile name mismatch: %q", loaded.Name)
	}
}

// TestProfileStoreList tests profile store list operations.
func TestProfileStoreList(t *testing.T) {
	tmpDir := t.TempDir()
	store := profile.NewStore(tmpDir)

	// Create multiple profiles
	profiles := []struct {
		provider string
		name     string
	}{
		{"codex", "work"},
		{"codex", "personal"},
		{"claude", "main"},
	}

	for _, p := range profiles {
		if _, err := store.Create(p.provider, p.name, "oauth"); err != nil {
			t.Fatalf("Create profile %s/%s failed: %v", p.provider, p.name, err)
		}
	}

	// List codex profiles
	codexProfiles, err := store.List("codex")
	if err != nil {
		t.Fatalf("List codex profiles failed: %v", err)
	}

	if len(codexProfiles) != 2 {
		t.Errorf("Expected 2 codex profiles, got %d", len(codexProfiles))
	}

	// List claude profiles
	claudeProfiles, err := store.List("claude")
	if err != nil {
		t.Fatalf("List claude profiles failed: %v", err)
	}

	if len(claudeProfiles) != 1 {
		t.Errorf("Expected 1 claude profile, got %d", len(claudeProfiles))
	}

	// List all profiles
	allProfiles, err := store.ListAll()
	if err != nil {
		t.Fatalf("ListAll failed: %v", err)
	}

	totalCount := 0
	for _, profileList := range allProfiles {
		totalCount += len(profileList)
	}

	if totalCount != len(profiles) {
		t.Errorf("Expected %d total profiles, got %d", len(profiles), totalCount)
	}
}

// TestProfileStoreDelete tests profile store delete operations.
func TestProfileStoreDelete(t *testing.T) {
	tmpDir := t.TempDir()
	store := profile.NewStore(tmpDir)

	// Create a profile
	if _, err := store.Create("codex", "to-delete", "oauth"); err != nil {
		t.Fatalf("Create profile failed: %v", err)
	}

	// Verify it exists
	profiles, _ := store.List("codex")
	if len(profiles) != 1 {
		t.Fatalf("Expected 1 profile, got %d", len(profiles))
	}

	// Delete the profile
	if err := store.Delete("codex", "to-delete"); err != nil {
		t.Fatalf("Delete profile failed: %v", err)
	}

	// Verify it's gone
	profiles, _ = store.List("codex")
	if len(profiles) != 0 {
		t.Errorf("Expected 0 profiles after delete, got %d", len(profiles))
	}
}

// TestProfileLocking tests profile lock/unlock operations.
func TestProfileLocking(t *testing.T) {
	tmpDir := t.TempDir()
	store := profile.NewStore(tmpDir)

	// Create a profile
	prof, err := store.Create("codex", "locktest", "oauth")
	if err != nil {
		t.Fatalf("Create profile failed: %v", err)
	}

	// Initially not locked
	if prof.IsLocked() {
		t.Error("Profile should not be locked initially")
	}

	// Lock the profile
	if err := prof.Lock(); err != nil {
		t.Fatalf("Lock failed: %v", err)
	}

	// Now locked
	if !prof.IsLocked() {
		t.Error("Profile should be locked after Lock()")
	}

	// Get lock info
	info, err := prof.GetLockInfo()
	if err != nil {
		t.Fatalf("GetLockInfo failed: %v", err)
	}

	if info.PID != os.Getpid() {
		t.Errorf("Expected PID %d, got %d", os.Getpid(), info.PID)
	}

	// Unlock
	if err := prof.Unlock(); err != nil {
		t.Fatalf("Unlock failed: %v", err)
	}

	// Now unlocked
	if prof.IsLocked() {
		t.Error("Profile should be unlocked after Unlock()")
	}
}

// TestProfileIsLockStale tests stale lock detection.
func TestProfileIsLockStale(t *testing.T) {
	tmpDir := t.TempDir()
	store := profile.NewStore(tmpDir)

	// Create a profile
	prof, err := store.Create("codex", "staletest", "oauth")
	if err != nil {
		t.Fatalf("Create profile failed: %v", err)
	}

	// Lock with current process
	if err := prof.Lock(); err != nil {
		t.Fatalf("Lock failed: %v", err)
	}

	// Current process lock should not be stale
	stale, err := prof.IsLockStale()
	if err != nil {
		t.Fatalf("IsLockStale failed: %v", err)
	}

	if stale {
		t.Error("Current process lock should not be stale")
	}

	// Clean up
	prof.Unlock()
}

// TestProfileHomePath tests home path generation.
func TestProfileHomePath(t *testing.T) {
	tmpDir := t.TempDir()
	store := profile.NewStore(tmpDir)

	prof, err := store.Create("codex", "pathtest", "oauth")
	if err != nil {
		t.Fatalf("Create profile failed: %v", err)
	}

	homePath := prof.HomePath()

	// Should be within profile base path
	if !strings.HasPrefix(homePath, prof.BasePath) {
		t.Errorf("HomePath %q should be within BasePath %q", homePath, prof.BasePath)
	}

	// Should contain "home" in the path
	if !strings.Contains(homePath, "home") {
		t.Errorf("HomePath %q should contain 'home'", homePath)
	}
}

// TestProfileBrowserConfig tests browser configuration.
func TestProfileBrowserConfig(t *testing.T) {
	tmpDir := t.TempDir()
	store := profile.NewStore(tmpDir)

	prof, err := store.Create("codex", "browsertest", "oauth")
	if err != nil {
		t.Fatalf("Create profile failed: %v", err)
	}

	// Initially no browser config
	if prof.HasBrowserConfig() {
		t.Error("Should not have browser config initially")
	}

	// Set browser config
	prof.BrowserCommand = "chrome"
	prof.BrowserProfileDir = "/path/to/profile"
	prof.BrowserProfileName = "Work Profile"

	// Now has browser config
	if !prof.HasBrowserConfig() {
		t.Error("Should have browser config after setting")
	}

	// Test display name
	displayName := prof.BrowserDisplayName()
	if displayName == "" {
		t.Error("BrowserDisplayName should not be empty")
	}

	// Save and reload
	if err := prof.Save(); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	loaded, err := store.Load("codex", "browsertest")
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if loaded.BrowserCommand != "chrome" {
		t.Errorf("Expected browser command 'chrome', got %q", loaded.BrowserCommand)
	}

	if loaded.BrowserProfileDir != "/path/to/profile" {
		t.Errorf("Expected browser profile dir, got %q", loaded.BrowserProfileDir)
	}
}

// TestProfileAuthModes tests different auth modes.
func TestProfileAuthModes(t *testing.T) {
	tmpDir := t.TempDir()
	store := profile.NewStore(tmpDir)

	authModes := []string{"oauth", "api-key"}

	for _, mode := range authModes {
		t.Run(mode, func(t *testing.T) {
			prof, err := store.Create("codex", "authmode-"+mode, mode)
			if err != nil {
				t.Fatalf("Create profile failed: %v", err)
			}

			if prof.AuthMode != mode {
				t.Errorf("Expected auth mode %q, got %q", mode, prof.AuthMode)
			}
		})
	}
}

// TestLoginCommand tests the login command structure.
func TestLoginCommand(t *testing.T) {
	if loginCmd.Use != "login <tool> <profile>" {
		t.Errorf("Unexpected Use: %q", loginCmd.Use)
	}

	if loginCmd.Short == "" {
		t.Error("Expected non-empty Short description")
	}

	// Test arg validation
	err := loginCmd.Args(loginCmd, []string{"codex", "work"})
	if err != nil {
		t.Errorf("Expected no error for valid args: %v", err)
	}

	err = loginCmd.Args(loginCmd, []string{"codex"})
	if err == nil {
		t.Error("Expected error for single arg")
	}
}

// TestLoginCommand_ClaudeUnsupported is a regression test for issue #53:
// `caam login claude <profile>` must return a clear, provider-specific message
// pointing users at Claude Code's built-in /login flow, rather than the
// misleading generic "profile not found"/token-expired error.
func TestLoginCommand_ClaudeUnsupported(t *testing.T) {
	err := loginCmd.RunE(loginCmd, []string{"claude", "home"})
	if err == nil {
		t.Fatal("expected an error for `login claude`, got nil")
	}
	msg := err.Error()
	if !strings.Contains(msg, "not supported for the claude provider") {
		t.Errorf("expected claude-specific message, got: %q", msg)
	}
	if !strings.Contains(msg, "/login") {
		t.Errorf("expected message to mention the /login flow, got: %q", msg)
	}

	// Case-insensitive: the provider arg is lowercased before the check.
	if err := loginCmd.RunE(loginCmd, []string{"Claude", "home"}); err == nil ||
		!strings.Contains(err.Error(), "not supported for the claude provider") {
		t.Errorf("expected claude guard to fire for %q, got: %v", "Claude", err)
	}

	// Other providers must NOT hit the claude-specific short-circuit. They may
	// still fail for unrelated reasons (missing profile, etc.), but never with
	// the claude message. Set up an isolated registry + empty profile store so
	// codex reaches its normal path (and fails on the missing profile, proving
	// it flowed past the claude guard).
	origRegistry := registry
	origStore := profileStore
	t.Cleanup(func() {
		registry = origRegistry
		profileStore = origStore
	})
	registry = provider.NewRegistry()
	registry.Register(codex.New())
	profileStore = profile.NewStore(t.TempDir())

	if err := loginCmd.RunE(loginCmd, []string{"codex", "work"}); err != nil &&
		strings.Contains(err.Error(), "not supported for the claude provider") {
		t.Errorf("codex login must not trigger the claude guard, got: %q", err.Error())
	}
}

// TestExecCommand tests the exec command structure.
func TestExecCommand(t *testing.T) {
	if !strings.HasPrefix(execCmd.Use, "exec") {
		t.Errorf("Expected Use to start with 'exec', got %q", execCmd.Use)
	}

	// Check no-lock flag
	flag := execCmd.Flags().Lookup("no-lock")
	if flag == nil {
		t.Error("Expected --no-lock flag")
	}
	if flag.DefValue != "false" {
		t.Errorf("Expected default false, got %q", flag.DefValue)
	}

	// Test arg validation - requires at least 2 args
	err := execCmd.Args(execCmd, []string{"codex", "work"})
	if err != nil {
		t.Errorf("Expected no error for 2 args: %v", err)
	}

	err = execCmd.Args(execCmd, []string{"codex", "work", "--", "some", "command"})
	if err != nil {
		t.Errorf("Expected no error for args with --: %v", err)
	}
}

// TestProfileEnvironmentSetup tests profile environment configuration.
func TestProfileEnvironmentSetup(t *testing.T) {
	tmpDir := t.TempDir()
	store := profile.NewStore(tmpDir)

	providers := []string{"codex", "claude", "gemini"}

	for _, prov := range providers {
		t.Run(prov, func(t *testing.T) {
			prof, err := store.Create(prov, "envtest", "oauth")
			if err != nil {
				t.Fatalf("Create profile failed: %v", err)
			}

			// Verify base path is created
			if prof.BasePath == "" {
				t.Error("BasePath should not be empty")
			}

			if _, err := os.Stat(prof.BasePath); err != nil {
				t.Errorf("BasePath should exist: %v", err)
			}

			// Home path should be set
			homePath := prof.HomePath()
			if homePath == "" {
				t.Error("HomePath should not be empty")
			}

			// Clean up for next iteration
			store.Delete(prov, "envtest")
		})
	}
}

// TestProfileStoreNonExistent tests loading non-existent profile.
func TestProfileStoreNonExistent(t *testing.T) {
	tmpDir := t.TempDir()
	store := profile.NewStore(tmpDir)

	_, err := store.Load("codex", "nonexistent")
	if err == nil {
		t.Error("Expected error loading non-existent profile")
	}
}

// TestProfileDirectoryStructure tests profile directory creation.
func TestProfileDirectoryStructure(t *testing.T) {
	tmpDir := t.TempDir()
	store := profile.NewStore(tmpDir)

	prof, err := store.Create("codex", "dirtest", "oauth")
	if err != nil {
		t.Fatalf("Create profile failed: %v", err)
	}

	// Check base path contains expected structure
	expectedPath := filepath.Join(tmpDir, "codex", "dirtest")
	if prof.BasePath != expectedPath {
		t.Errorf("Expected BasePath %q, got %q", expectedPath, prof.BasePath)
	}

	// Verify directory exists
	if _, err := os.Stat(prof.BasePath); err != nil {
		t.Errorf("Profile directory should exist: %v", err)
	}

	// Check profile.json exists
	profileFile := filepath.Join(prof.BasePath, "profile.json")
	if _, err := os.Stat(profileFile); err != nil {
		t.Errorf("profile.json should exist: %v", err)
	}
}
