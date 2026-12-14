// Package profile manages individual account profiles for AI coding tools.
//
// Each profile represents a complete, isolated authentication context for
// a specific account. Profiles contain:
//   - Pseudo-HOME directory for context isolation
//   - Auth file storage (either in pseudo-HOME or provider-specific location)
//   - Configuration metadata
//   - Lock files for preventing concurrent access
package profile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/claudesettings"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/codexconfig"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/passthrough"
)

// Profile represents a single account profile for an AI coding tool.
type Profile struct {
	// Name is the unique identifier for this profile (e.g., "work", "personal").
	Name string `json:"name"`

	// Provider is the tool provider ID (codex, claude, gemini).
	Provider string `json:"provider"`

	// AuthMode is the authentication method (oauth, api-key, vertex-adc).
	AuthMode string `json:"auth_mode"`

	// BasePath is the root directory for this profile's data.
	// Structure: ~/.local/share/caam/profiles/<provider>/<name>/
	BasePath string `json:"base_path"`

	// AccountLabel is a human-friendly label (e.g., email address).
	AccountLabel string `json:"account_label,omitempty"`

	// Description is free-form notes about the profile's purpose.
	// Examples: "Client X project", "Free tier for testing", "Team shared account"
	Description string `json:"description,omitempty"`

	// Tags are user-defined labels for categorizing profiles.
	// Unlike favorites (which are ordered), tags are unordered categories.
	// Examples: "work", "personal", "project-x", "testing"
	// Constraints: lowercase, alphanumeric + hyphens, max 32 chars each, max 10 tags.
	Tags []string `json:"tags,omitempty"`

	// CreatedAt is when this profile was created.
	CreatedAt time.Time `json:"created_at"`

	// LastUsedAt is when this profile was last used.
	LastUsedAt time.Time `json:"last_used_at,omitempty"`

	// LastSessionID is the most recent Codex session ID observed for this profile.
	// This enables 'caam resume codex <profile>' to resume without manually copy/pasting.
	LastSessionID string `json:"last_session_id,omitempty"`

	// LastSessionTS is when LastSessionID was last observed.
	LastSessionTS time.Time `json:"last_session_ts,omitempty"`

	// Metadata stores provider-specific configuration.
	Metadata map[string]string `json:"metadata,omitempty"`

	// Identity contains extracted account details (email, plan type).
	Identity *identity.Identity `json:"identity,omitempty"`

	// BrowserCommand is the browser executable to use for OAuth flows.
	// Examples: "google-chrome", "firefox", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
	// If empty, uses system default browser.
	BrowserCommand string `json:"browser_command,omitempty"`

	// BrowserProfileDir is the browser profile directory or name.
	// For Chrome: "Profile 1", "Default", or full path to profile directory
	// For Firefox: profile name as shown in about:profiles
	// If empty, uses browser's default profile.
	BrowserProfileDir string `json:"browser_profile_dir,omitempty"`

	// BrowserProfileName is a human-friendly label for the browser profile.
	// Examples: "Work Google", "Personal GitHub"
	// Used for display purposes only.
	BrowserProfileName string `json:"browser_profile_name,omitempty"`

	// Import source guards belong only to an unpublished preparation. They
	// prevent a later validation step from publishing a snapshot after its
	// native source has changed and are never persisted in profile.json.
	importSourceGuards []func() error
}

// HomePath returns the pseudo-HOME directory for this profile.
// This is where tools that use HOME for auth storage will look.
func (p *Profile) HomePath() string {
	return filepath.Join(p.BasePath, "home")
}

// XDGConfigPath returns the pseudo-XDG_CONFIG_HOME directory.
// Used by tools like Claude Code that respect XDG conventions.
func (p *Profile) XDGConfigPath() string {
	return filepath.Join(p.BasePath, "xdg_config")
}

// CodexHomePath returns the CODEX_HOME directory for this profile.
// Codex CLI specifically uses this for auth.json.
func (p *Profile) CodexHomePath() string {
	return filepath.Join(p.BasePath, "codex_home")
}

// ClaudeConfigDir selects the same native credential store for execution and
// identity reporting. A present XDG store owns the profile even when its token
// is expired or malformed; a newer ignored legacy token cannot replace it.
func (p *Profile) ClaudeConfigDir() (string, error) {
	xdg := filepath.Join(p.XDGConfigPath(), "claude-code")
	legacy := filepath.Join(p.HomePath(), ".claude")
	legacyState := filepath.Join(legacy, ".claude.json")
	if _, err := os.Lstat(legacyState); os.IsNotExist(err) {
		legacyState = filepath.Join(p.HomePath(), ".claude.json")
	}
	xdgAuth, err := ClaudeDirectoryHasAuth(xdg, filepath.Join(xdg, ".claude.json"))
	if err != nil {
		return "", err
	}
	legacyAuth, err := ClaudeDirectoryHasAuth(legacy, legacyState)
	if err != nil {
		return "", err
	}
	if xdgAuth && legacyAuth {
		xdgID, legacyID := ClaudeDirectoryAccountID(xdg), ClaudeDirectoryAccountID(legacy)
		if xdgID != "" && legacyID != "" && xdgID != legacyID {
			return "", fmt.Errorf("claude profile contains conflicting accounts in legacy and XDG config directories")
		}
	}
	if xdgAuth || !legacyAuth {
		return xdg, nil
	}
	return legacy, nil
}

// ClaudeDirectoryHasAuth recognizes an installed authentication source rather
// than an account label or workflow policy. Malformed selected documents retain
// their authority so later validation cannot revive an ignored login.
func ClaudeDirectoryHasAuth(dir, statePath string) (bool, error) {
	for _, filename := range []string{".credentials.json", "auth.json"} {
		if _, err := os.Lstat(filepath.Join(dir, filename)); err == nil {
			return true, nil
		} else if !os.IsNotExist(err) {
			return false, fmt.Errorf("inspect Claude auth: %w", err)
		}
	}
	for _, path := range []string{filepath.Join(dir, "settings.json"), statePath} {
		data, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return true, nil
		}
		if err := authfile.ValidateCredentialData("claude", filepath.Base(path), data); !errors.Is(err, authfile.ErrNoCredentials) {
			return true, nil
		}
		// Discovery intentionally ignores malformed mixed policy documents.
		// They still select this native store. Only the no-credential case
		// needs this syntax check; do not decode a large credential-bearing
		// settings document twice just to decide its source directory.
		trimmed := bytes.TrimSpace(data)
		if len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(trimmed) {
			return true, nil
		}
	}
	return false, nil
}

// ClaudeDirectoryAccountID is only a conflict hint for legacy layouts. It may
// be unverified and must never authorize account matching or credential writes.
func ClaudeDirectoryAccountID(dir string) string {
	if id, err := identity.ExtractFromClaudeCredentials(filepath.Join(dir, ".credentials.json")); err == nil {
		return id.AccountID
	}
	path := filepath.Join(dir, ".claude.json")
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) && filepath.Base(dir) == ".claude" {
		data, err = os.ReadFile(filepath.Join(filepath.Dir(dir), ".claude.json"))
	}
	if err != nil {
		return ""
	}
	var state struct {
		Account struct {
			ID string `json:"accountUuid"`
		} `json:"oauthAccount"`
	}
	if json.Unmarshal(data, &state) != nil {
		return ""
	}
	return strings.TrimSpace(state.Account.ID)
}

// GuardImportSource adds a read-only guard for the final directory publication.
// Providers also check their captured sources while writing the prepared files.
func (p *Profile) GuardImportSource(check func() error) {
	if check != nil {
		p.importSourceGuards = append(p.importSourceGuards, check)
	}
}

func (p *Profile) checkImportSources() error {
	for _, check := range p.importSourceGuards {
		if err := check(); err != nil {
			return fmt.Errorf("import source changed before publication: %w", err)
		}
	}
	return nil
}

// EnsureLayout creates the profile's directory structure if any of it is
// missing, with 0700 on every directory.
//
// A profile whose profile.json exists but whose provider home does not is a
// dead end: `caam login` fails inside the tool ("CODEX_HOME points to ..., but
// that path does not exist") while `caam profile add` refuses because the name
// is already registered, so neither repairing nor recreating the profile is
// possible (issue #104). This is called both when a profile is created and as
// a login preflight, so the layout is repaired in place.
//
// It only ever creates empty directories. Existing directories and every file
// inside them, credentials included, are left untouched, and a path that
// exists but is not a directory is reported rather than replaced.
func (p *Profile) EnsureLayout() error {
	if p == nil || strings.TrimSpace(p.BasePath) == "" {
		return fmt.Errorf("profile has no base path")
	}
	for _, dir := range []string{
		p.BasePath,
		p.HomePath(),
		p.XDGConfigPath(),
		p.CodexHomePath(),
	} {
		switch info, err := os.Stat(dir); {
		case err == nil && !info.IsDir():
			return fmt.Errorf("profile path %s exists but is not a directory", dir)
		case err == nil:
			continue
		case !os.IsNotExist(err):
			return fmt.Errorf("stat %s: %w", dir, err)
		}
		if err := os.MkdirAll(dir, 0700); err != nil {
			return fmt.Errorf("create directory %s: %w", dir, err)
		}
	}
	return nil
}

// LockPath returns the path to the lock file.
func (p *Profile) LockPath() string {
	return filepath.Join(p.BasePath, ".lock")
}

// MetaPath returns the path to the profile metadata file.
func (p *Profile) MetaPath() string {
	return filepath.Join(p.BasePath, "profile.json")
}

// LoadIdentity loads identity information from this profile's auth files.
// Errors are ignored to keep identity extraction best-effort.
//
// The identity is always re-derived from the live auth files when they can be
// read. Except for Claude's token-bound identity, a previously cached value in
// profile.json is used only when live extraction yields nothing. Short-circuiting
// on a non-nil cached identity pinned stale plan_type/expires_at forever
// with no way to refresh them (issue #60): the health/status display kept
// showing a warning for a credential that was in fact healthy.
func (p *Profile) LoadIdentity() {
	if p == nil {
		return
	}

	var id *identity.Identity
	switch strings.ToLower(p.Provider) {
	case "codex":
		id = loadIdentityFromPaths([]string{
			filepath.Join(p.CodexHomePath(), "auth.json"),
		}, identity.ExtractFromCodexAuth)
	case "claude":
		// Stored profile.json labels are not bound to the current token. Do
		// not revive them if the selected store is missing or unreadable.
		p.Identity = nil
		// The extractor below only understands modern credentials. When
		// neither store has that file, scanning potentially large policy or
		// helper documents cannot supply an identity and does no useful work.
		_, xdgErr := os.Lstat(filepath.Join(p.XDGConfigPath(), "claude-code", ".credentials.json"))
		_, legacyErr := os.Lstat(filepath.Join(p.HomePath(), ".claude", ".credentials.json"))
		if os.IsNotExist(xdgErr) && os.IsNotExist(legacyErr) {
			return
		}
		configDir, err := p.ClaudeConfigDir()
		if err != nil {
			return
		}
		id, _ = identity.ExtractFromClaudeCredentials(filepath.Join(configDir, ".credentials.json"))
	case "gemini":
		candidates := []string{
			filepath.Join(p.HomePath(), ".gemini", "settings.json"),
			filepath.Join(p.HomePath(), ".gemini", "oauth_creds.json"),
		}
		if strings.EqualFold(p.AuthMode, "vertex-adc") {
			candidates = append(candidates, filepath.Join(p.BasePath, "gcloud", "application_default_credentials.json"))
		}
		id = loadIdentityFromPaths(candidates, identity.ExtractFromGeminiConfig)
	case "grok":
		id = loadIdentityFromPaths([]string{
			filepath.Join(p.HomePath(), ".grok", "auth.json"),
		}, identity.ExtractFromGrokAuth)
	case "opencode":
		id = loadIdentityFromPaths([]string{
			filepath.Join(p.HomePath(), ".local", "share", "opencode", "auth.json"),
		}, identity.ExtractFromGenericAuth)
	case "cursor":
		id = loadIdentityFromPaths([]string{
			filepath.Join(p.HomePath(), ".cursor", "cli-config.json"),
			filepath.Join(p.HomePath(), ".cursor", "auth.json"),
			// Linux cursor-agent keeps file-backed credentials under XDG config.
			filepath.Join(p.HomePath(), ".config", "cursor", "auth.json"),
		}, identity.ExtractFromGenericAuth)
	}

	// Prefer freshly extracted live identity; keep any cached value only as a
	// fallback so profiles whose live auth is momentarily unreadable still show
	// their last-known identity.
	if id != nil {
		p.Identity = id
	}
}

// CountAuthFiles returns the number of regular files present under this
// profile's auth-bearing directories (pseudo-HOME, xdg_config, codex_home).
// Symlinked directories are followed. It is used to report truthfully whether a
// clone actually captured any credentials.
func (p *Profile) CountAuthFiles() int {
	if p == nil {
		return 0
	}
	count := 0
	for _, root := range []string{p.HomePath(), p.XDGConfigPath(), p.CodexHomePath()} {
		if info, err := os.Stat(root); err != nil || !info.IsDir() {
			continue
		}
		real := root
		if resolved, rerr := filepath.EvalSymlinks(root); rerr == nil {
			real = resolved
		}
		_ = filepath.Walk(real, func(_ string, info os.FileInfo, err error) error {
			if err != nil {
				return nil
			}
			if info.Mode().IsRegular() {
				count++
			}
			return nil
		})
	}
	return count
}

func loadIdentityFromPaths(paths []string, extractor func(string) (*identity.Identity, error)) *identity.Identity {
	for _, path := range paths {
		if strings.TrimSpace(path) == "" {
			continue
		}
		id, err := extractor(path)
		if err != nil {
			continue
		}
		if id != nil {
			return id
		}
	}
	return nil
}

// HasBrowserConfig returns true if browser configuration is set.
func (p *Profile) HasBrowserConfig() bool {
	return p.BrowserCommand != "" || p.BrowserProfileDir != ""
}

// BrowserDisplayName returns a display name for the browser profile.
// Returns BrowserProfileName if set, otherwise a generated description.
func (p *Profile) BrowserDisplayName() string {
	if p.BrowserProfileName != "" {
		return p.BrowserProfileName
	}
	if p.BrowserCommand != "" && p.BrowserProfileDir != "" {
		return fmt.Sprintf("%s (%s)", p.BrowserCommand, p.BrowserProfileDir)
	}
	if p.BrowserCommand != "" {
		return p.BrowserCommand
	}
	if p.BrowserProfileDir != "" {
		return p.BrowserProfileDir
	}
	return "system default"
}

// IsLocked checks if the profile is currently locked (in use).
func (p *Profile) IsLocked() bool {
	_, err := os.Stat(p.LockPath())
	return err == nil
}

// Lock creates a lock file to indicate the profile is in use.
// Uses O_EXCL for atomic creation to prevent race conditions.
func (p *Profile) Lock() error {
	return p.lockWithMutation(false)
}

func (p *Profile) lockWithMutation(cleanStale bool) error {
	// A previously loaded profile can be launched while a forced import is
	// publishing its replacement. Share the store's mutation lock so that a
	// runner cannot recreate the destination between the two directory moves.
	base := filepath.Clean(p.BasePath)
	if p.Provider != "" && filepath.Base(base) == p.Name && filepath.Base(filepath.Dir(base)) == p.Provider {
		store := NewStore(filepath.Dir(filepath.Dir(base)))
		unlock, err := store.lockMutation(p.Provider, p.Name)
		if err != nil {
			return err
		}
		defer unlock()
	}
	if cleanStale {
		if _, err := p.CleanStaleLock(); err != nil {
			return fmt.Errorf("check stale lock: %w", err)
		}
	}
	return p.lockFile()
}

// lockFile is used when the caller already owns the store mutation lock, or
// when locking a private staging directory outside the registered layout.
func (p *Profile) lockFile() error {
	_, err := p.createLockFile(true)
	return err
}

// Registered-account operations must not recreate a deleted profile directory.
// Return the opened lock's identity so cleanup cannot remove a replacement.
func (p *Profile) createLockFile(createParent bool) (os.FileInfo, error) {
	lockPath := p.LockPath()

	// Ensure the parent directory exists (for transient profiles that may not
	// have been formally created via Profile.Save())
	if createParent && p.BasePath != "" {
		if err := os.MkdirAll(p.BasePath, 0700); err != nil {
			return nil, fmt.Errorf("create profile dir for lock: %w", err)
		}
	}

	// Use O_EXCL to atomically check and create - prevents TOCTOU race
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		if os.IsExist(err) {
			return nil, fmt.Errorf("profile %s is already locked", p.Name)
		}
		return nil, fmt.Errorf("create lock file: %w", err)
	}
	defer f.Close()
	owned, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("inspect created lock: %w", err)
	}

	// Write lock file with PID
	content := fmt.Sprintf(`{"pid": %d, "locked_at": %q}`, os.Getpid(), time.Now().Format(time.RFC3339))
	if _, err := f.WriteString(content); err != nil {
		// Clean up on failure
		unlockImportedProfile(p, owned)
		return nil, fmt.Errorf("write lock file: %w", err)
	}

	// Sync to disk to ensure durability before releasing file
	if err := f.Sync(); err != nil {
		unlockImportedProfile(p, owned)
		return nil, fmt.Errorf("sync lock file: %w", err)
	}

	return owned, nil
}

// Unlock removes the lock file.
func (p *Profile) Unlock() error {
	lockPath := p.LockPath()
	if err := os.Remove(lockPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// LockInfo contains information about a lock file.
type LockInfo struct {
	PID      int       `json:"pid"`
	LockedAt time.Time `json:"locked_at"`
}

// GetLockInfo reads and parses the lock file.
// Returns nil, nil if no lock file exists.
func (p *Profile) GetLockInfo() (*LockInfo, error) {
	lockPath := p.LockPath()
	data, err := os.ReadFile(lockPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read lock file: %w", err)
	}

	var info LockInfo
	if err := json.Unmarshal(data, &info); err != nil {
		return nil, fmt.Errorf("parse lock file: %w", err)
	}

	return &info, nil
}

// IsProcessAlive checks if a process with the given PID is still running.
// On Unix, this sends signal 0 to check if the process exists.
func IsProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}

	process, err := os.FindProcess(pid)
	if err != nil {
		return false
	}

	// On Unix, Signal(0) checks if the process exists without actually sending a signal
	err = process.Signal(syscall.Signal(0))
	if err == nil {
		return true
	}

	// If we get EPERM, the process exists but we can't signal it (it's alive).
	// Only ESRCH means it doesn't exist.
	if errors.Is(err, syscall.EPERM) {
		return true
	}

	return false
}

// IsLockStale checks if the lock file is from a dead process.
// Returns true if the lock exists but the owning process is no longer running.
// Returns false if no lock exists, or if the lock owner is still alive.
func (p *Profile) IsLockStale() (bool, error) {
	info, err := p.GetLockInfo()
	if err != nil {
		return false, err
	}
	if info == nil {
		// No lock file exists
		return false, nil
	}

	// Check if the process is still running
	if IsProcessAlive(info.PID) {
		return false, nil
	}

	return true, nil
}

// CleanStaleLock removes a stale lock file if the owning process is dead.
// Returns true if a stale lock was cleaned, false if no action was taken.
// Returns an error if there's a valid lock or an I/O error.
//
// This function is safe against TOCTOU races: it re-verifies the lock file's
// PID before removal to ensure we don't accidentally remove a lock that was
// created by another process between our check and removal.
func (p *Profile) CleanStaleLock() (bool, error) {
	// Read lock info to get the PID
	info, err := p.GetLockInfo()
	if err != nil {
		return false, err
	}
	if info == nil {
		// No lock file exists
		return false, nil
	}

	// Check if the process is still running
	if IsProcessAlive(info.PID) {
		// Lock is valid, not stale
		return false, nil
	}

	// Lock appears stale. Re-read the lock file to protect against TOCTOU race:
	// Between our check and now, another process could have:
	// 1. Noticed the stale lock and removed it
	// 2. Created a new lock with its own PID
	// If we just call Unlock(), we'd remove the new valid lock.
	infoNow, err := p.GetLockInfo()
	if err != nil {
		return false, err
	}
	if infoNow == nil {
		// Lock was already cleaned by another process
		return false, nil
	}

	// Only remove if the PID still matches what we observed as stale
	if infoNow.PID != info.PID {
		// A different process now owns the lock - don't remove it
		return false, nil
	}

	// Re-verify the PID is still dead (paranoid check)
	if IsProcessAlive(infoNow.PID) {
		// Process came back alive (unlikely but possible with PID reuse)
		return false, nil
	}

	// Safe to remove: we've verified the same stale PID is still in the lock file
	if err := p.Unlock(); err != nil {
		return false, fmt.Errorf("remove stale lock: %w", err)
	}

	return true, nil
}

// LockWithCleanup attempts to acquire a lock, cleaning stale locks first.
// This is the recommended method for acquiring locks.
func (p *Profile) LockWithCleanup() error {
	return p.lockWithMutation(true)
}

// Save persists the profile metadata to disk.
func (p *Profile) Save() error {
	return p.saveAt(p.BasePath)
}

// saveAt lets a prepared profile record its final runtime path while its
// metadata is still being written inside the unpublished staging directory.
func (p *Profile) saveAt(basePath string) error {
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal profile: %w", err)
	}

	if err := os.MkdirAll(basePath, 0700); err != nil {
		return fmt.Errorf("create profile dir: %w", err)
	}

	// Atomic write: write to temp file then rename
	metaPath := filepath.Join(basePath, "profile.json")
	tmpPath := metaPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("create temp profile file: %w", err)
	}

	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmpPath)
		return fmt.Errorf("write temp profile file: %w", err)
	}

	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmpPath)
		return fmt.Errorf("sync temp profile file: %w", err)
	}

	if err := f.Close(); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("close temp profile file: %w", err)
	}

	if err := os.Rename(tmpPath, metaPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename temp profile file: %w", err)
	}

	return nil
}

// UpdateLastUsed updates the last used timestamp and saves.
func (p *Profile) UpdateLastUsed() error {
	p.LastUsedAt = time.Now()
	return p.Save()
}

// Store manages profile storage and retrieval.
type Store struct {
	basePath string // ~/.local/share/caam/profiles
}

// NewStore creates a new profile store.
func NewStore(basePath string) *Store {
	return &Store{basePath: basePath}
}

// BasePath returns the configured registration root without initializing it.
func (s *Store) BasePath() string {
	return s.basePath
}

// DefaultStorePath returns the default profiles directory.
// Falls back to current directory if home directory cannot be determined.
func DefaultStorePath() string {
	if caamHome := os.Getenv("CAAM_HOME"); caamHome != "" {
		return filepath.Join(caamHome, "data", "profiles")
	}
	if xdgData := os.Getenv("XDG_DATA_HOME"); xdgData != "" {
		return filepath.Join(xdgData, "caam", "profiles")
	}
	homeDir, err := os.UserHomeDir()
	if err != nil {
		// Fallback to current directory - unusual but handles edge cases
		return filepath.Join(".local", "share", "caam", "profiles")
	}
	return filepath.Join(homeDir, ".local", "share", "caam", "profiles")
}

// ProfilePath returns the path to a specific profile.
func (s *Store) ProfilePath(provider, name string) string {
	return filepath.Join(s.basePath, provider, name)
}

func validateStoreSegment(kind, val string) (string, error) {
	val = strings.TrimSpace(val)
	if val == "" {
		return "", fmt.Errorf("%s cannot be empty", kind)
	}
	if val == "." || val == ".." {
		return "", fmt.Errorf("invalid %s: %q", kind, val)
	}
	// Only allow safe characters: alphanumeric, underscore, hyphen, period, @, and +.
	// This prevents shell injection when profile names are used in shell scripts
	// (e.g., claude.go's setupAPIKeyHelper embeds profile name in bash script).
	// The @ and + characters are safe (no special shell meaning) and useful for email-based profile names.
	// Also prevents filesystem issues and unexpected behavior.
	for _, r := range val {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' || r == '@' || r == '+') {
			return "", fmt.Errorf("invalid %s: %q (only alphanumeric, underscore, hyphen, period, @, and + allowed)", kind, val)
		}
	}
	if filepath.IsAbs(val) || filepath.VolumeName(val) != "" {
		return "", fmt.Errorf("invalid %s: %q", kind, val)
	}
	return val, nil
}

// Create creates a new profile.
func (s *Store) Create(provider, name, authMode string) (*Profile, error) {
	if s == nil || strings.TrimSpace(s.basePath) == "" {
		return nil, fmt.Errorf("profile store base path is empty")
	}
	var err error
	provider, err = validateStoreSegment("provider", provider)
	if err != nil {
		return nil, err
	}
	name, err = validateStoreSegment("name", name)
	if err != nil {
		return nil, err
	}
	authMode = strings.TrimSpace(authMode)
	unlock, err := s.lockMutation(provider, name)
	if err != nil {
		return nil, err
	}
	defer unlock()

	profilePath := s.ProfilePath(provider, name)

	// Check if already exists
	if _, err := os.Stat(profilePath); err == nil {
		return nil, fmt.Errorf("profile %s/%s already exists", provider, name)
	}

	profile := &Profile{
		Name:      name,
		Provider:  provider,
		AuthMode:  authMode,
		BasePath:  profilePath,
		CreatedAt: time.Now(),
		Metadata:  make(map[string]string),
	}

	// The layout comes first and profile.json last, so a failure part-way
	// through cannot leave a registered profile with no provider home — the
	// state that blocks both `caam login` and `caam profile add` (issue #104).
	if err := profile.EnsureLayout(); err != nil {
		os.RemoveAll(profilePath)
		return nil, err
	}
	if err := profile.Save(); err != nil {
		os.RemoveAll(profilePath)
		return nil, err
	}

	return profile, nil
}

// ImportResult describes a published isolated profile. BackupPath is populated
// when an existing profile was replaced; that complete directory is retained
// outside the routable profile layout so a forced import never erases it.
type ImportResult struct {
	Profile    *Profile
	BackupPath string
}

// lockMutation serializes creation, import, deletion and cloning of one name
// across Store instances and processes. The lock lives outside that profile,
// so publishing a prepared directory cannot replace the lock itself.
func (s *Store) lockMutation(provider, name string) (func(), error) {
	lock := &Profile{
		Name:     provider + "/" + name,
		BasePath: filepath.Join(s.basePath, ".imports", "locks", provider, name),
	}
	if err := lock.LockWithCleanup(); err != nil {
		return nil, fmt.Errorf("profile %s/%s is being modified: %w", provider, name, err)
	}
	owned, err := os.Lstat(lock.LockPath())
	if err != nil {
		return nil, fmt.Errorf("inspect mutation lock: %w", err)
	}
	return func() { unlockImportedProfile(lock, owned) }, nil
}

func unlockImportedProfile(p *Profile, owned os.FileInfo) {
	// A concurrent directory replacement must never make cleanup remove a
	// different process's lock. Rename preserves the identity of our lock.
	if current, err := os.Lstat(p.LockPath()); err == nil && os.SameFile(owned, current) {
		_ = p.Unlock()
	}
}

// Import prepares and validates a new isolated profile before publishing it.
// The callback must write only into the supplied profile and reject unusable
// credentials. Existing profiles remain in place throughout preparation, and
// an in-use profile cannot be replaced. A successful forced replacement keeps
// the complete previous directory; a failed publish restores it.
func (s *Store) Import(ctx context.Context, provider, name, authMode string, force bool, prepare func(*Profile) error) (*ImportResult, error) {
	if s == nil || strings.TrimSpace(s.basePath) == "" {
		return nil, fmt.Errorf("profile store base path is empty")
	}
	if prepare == nil {
		return nil, fmt.Errorf("profile import requires preparation and validation")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var err error
	provider, err = validateStoreSegment("provider", provider)
	if err != nil {
		return nil, err
	}
	name, err = validateStoreSegment("name", name)
	if err != nil {
		return nil, err
	}
	unlock, err := s.lockMutation(provider, name)
	if err != nil {
		return nil, err
	}
	defer unlock()

	target, err := filepath.Abs(s.ProfilePath(provider, name))
	if err != nil {
		return nil, err
	}
	parent := filepath.Dir(target)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return nil, fmt.Errorf("create provider directory: %w", err)
	}
	parentInfo, err := os.Lstat(parent)
	if err != nil || !parentInfo.IsDir() {
		return nil, fmt.Errorf("provider directory must be a private directory")
	}
	previousInfo, err := os.Lstat(target)
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("inspect existing profile: %w", err)
	}
	var previousLock *Profile
	var previousOwned os.FileInfo
	if err == nil {
		if !force {
			return nil, fmt.Errorf("profile %s/%s already exists (use --force to overwrite)", provider, name)
		}
		if !previousInfo.IsDir() {
			return nil, fmt.Errorf("existing profile must be a private directory")
		}
		previousLock = &Profile{Name: name, Provider: provider, BasePath: target}
		if err := previousLock.lockFile(); err != nil {
			return nil, fmt.Errorf("cannot replace profile in use: %w", err)
		}
		owned, err := os.Lstat(previousLock.LockPath())
		if err != nil {
			return nil, fmt.Errorf("inspect existing profile lock: %w", err)
		}
		previousOwned = owned
		defer func() { unlockImportedProfile(previousLock, owned) }()
	}

	// Neither List nor ListAll can see a profile.json at this nesting level.
	// Keeping staging on the store filesystem also permits directory renames.
	transactions, err := filepath.Abs(filepath.Join(s.basePath, ".imports"))
	if err != nil {
		return nil, err
	}
	work, err := os.MkdirTemp(transactions, provider+"-"+name+"-")
	if err != nil {
		return nil, fmt.Errorf("create import staging directory: %w", err)
	}
	retainPrevious := false
	defer func() {
		if !retainPrevious {
			_ = os.RemoveAll(work)
		}
	}()
	staging := filepath.Join(work, "prepared")
	prepared := &Profile{
		Name: name, Provider: provider, AuthMode: strings.TrimSpace(authMode),
		BasePath: staging, CreatedAt: time.Now(), Metadata: make(map[string]string),
	}
	if err := prepared.EnsureLayout(); err != nil {
		return nil, fmt.Errorf("prepare profile layout: %w", err)
	}
	if err := prepare(prepared); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if prepared.BasePath != staging || prepared.Name != name || prepared.Provider != provider {
		return nil, fmt.Errorf("profile identity or staging path changed during import")
	}
	prepared.LoadIdentity()
	// Block a runner until publication and lock cleanup are both complete.
	preparedLock := &Profile{Name: name, Provider: provider, BasePath: staging}
	if err := preparedLock.lockFile(); err != nil {
		return nil, fmt.Errorf("lock prepared profile: %w", err)
	}
	owned, err := os.Lstat(preparedLock.LockPath())
	if err != nil {
		return nil, fmt.Errorf("inspect prepared profile lock: %w", err)
	}
	defer func() { unlockImportedProfile(preparedLock, owned) }()
	prepared.BasePath = target
	if err := prepared.saveAt(staging); err != nil {
		return nil, fmt.Errorf("save prepared profile: %w", err)
	}

	currentParent, err := os.Lstat(parent)
	if err != nil || !os.SameFile(parentInfo, currentParent) {
		return nil, fmt.Errorf("provider directory changed during import; retry")
	}
	current, err := os.Lstat(target)
	if previousInfo == nil {
		if err == nil || !os.IsNotExist(err) {
			return nil, fmt.Errorf("profile destination changed during import; retry")
		}
	} else if err != nil || !os.SameFile(previousInfo, current) {
		return nil, fmt.Errorf("existing profile changed during import; retry")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := prepared.checkImportSources(); err != nil {
		return nil, err
	}
	// Source guards may invoke a native provider and take several seconds.
	// A destination checked before that work may now be another login, or
	// cancellation may have arrived while its credentials were being checked.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	currentParent, err = os.Lstat(parent)
	if err != nil || !os.SameFile(parentInfo, currentParent) {
		return nil, fmt.Errorf("provider directory changed during import; retry")
	}
	current, err = os.Lstat(target)
	if previousInfo == nil {
		if err == nil || !os.IsNotExist(err) {
			return nil, fmt.Errorf("profile destination changed during import; retry")
		}
	} else if err != nil || !os.SameFile(previousInfo, current) {
		return nil, fmt.Errorf("existing profile changed during import; retry")
	}
	if previousLock != nil {
		currentLock, err := os.Lstat(previousLock.LockPath())
		if err != nil || !currentLock.Mode().IsRegular() || !os.SameFile(previousOwned, currentLock) {
			return nil, fmt.Errorf("existing profile lock changed during import; retry")
		}
	}

	result := &ImportResult{Profile: prepared}
	if previousLock != nil {
		result.BackupPath = filepath.Join(work, "previous")
		if err := os.Rename(target, result.BackupPath); err != nil {
			return nil, fmt.Errorf("preserve previous profile: %w", err)
		}
		retainPrevious = true
		previousLock.BasePath = result.BackupPath
	}
	if err := os.Rename(staging, target); err != nil {
		if previousLock != nil {
			if restoreErr := os.Rename(result.BackupPath, target); restoreErr != nil {
				return nil, fmt.Errorf("publish profile: %v; restore previous profile: %v; previous profile retained at %s", err, restoreErr, result.BackupPath)
			}
			previousLock.BasePath = target
			retainPrevious = false
		}
		return nil, fmt.Errorf("publish imported profile: %w", err)
	}
	preparedLock.BasePath = target
	prepared.importSourceGuards = nil
	return result, nil
}

// Load retrieves a profile from disk.
func (s *Store) Load(provider, name string) (*Profile, error) {
	p, check, err := s.LoadRegistration(provider, name)
	if err != nil {
		return nil, err
	}
	p.LoadIdentity()
	if err := check(); err != nil {
		return nil, err
	}
	return p, nil
}

// LoadRegistration checks the requested account before any provider credential
// is inspected. Call the returned check after an operation whose result depends
// on this particular registration, such as a remote credential probe.
func (s *Store) LoadRegistration(provider, name string) (*Profile, func() error, error) {
	if s == nil || strings.TrimSpace(s.basePath) == "" {
		return nil, nil, fmt.Errorf("profile store base path is empty")
	}
	var err error
	provider, err = validateStoreSegment("provider", provider)
	if err != nil {
		return nil, nil, err
	}
	name, err = validateStoreSegment("name", name)
	if err != nil {
		return nil, nil, err
	}

	profilePath := s.ProfilePath(provider, name)
	data, check, err := authfile.CaptureIsolatedRegistration(profilePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, fmt.Errorf("profile %s/%s %w", provider, name, ErrNotFound)
		}
		return nil, nil, fmt.Errorf("read profile: %w", err)
	}

	var profile Profile
	if err := json.Unmarshal(data, &profile); err != nil {
		return nil, nil, fmt.Errorf("parse profile: %w", err)
	}
	if profile.Provider != provider || profile.Name != name {
		return nil, nil, fmt.Errorf("profile metadata does not identify the requested %s/%s account", provider, name)
	}
	if !authfile.MatchesIsolatedRegistrationPath(profilePath, profile.BasePath) {
		return nil, nil, fmt.Errorf("profile metadata points outside the store location for %s/%s", provider, name)
	}
	profile.BasePath = profilePath
	return &profile, check, nil
}

// WithLockedProfile owns a registered account for an operation that can change
// its credentials, such as native login. Both the session lock and the named
// mutation lock remain held until use returns; use must join any native child
// before returning and must not call another Store mutation for this account.
func (s *Store) WithLockedProfile(ctx context.Context, provider, name string, use func(*Profile) error) error {
	return s.WithLoginProfile(ctx, provider, name, func(p *Profile, _ func() error) error {
		return use(p)
	})
}

// WithLoginProfile also exposes the ownership check between interactive
// login steps. Like WithLockedProfile it can recover stale session locks.
func (s *Store) WithLoginProfile(ctx context.Context, provider, name string, use func(*Profile, func() error) error) error {
	return s.withLockedProfile(ctx, provider, name, true, use)
}

// WithStoppedProfile reserves a registered account for a credential operation
// only when no session or login owns it. It never removes an existing lock,
// including a stale-looking one. The callback's guard checks the captured
// registration and owned lock again before publishing a remote result.
func (s *Store) WithStoppedProfile(ctx context.Context, provider, name string, use func(*Profile, func() error) error) error {
	return s.withLockedProfile(ctx, provider, name, false, use)
}

func (s *Store) withLockedProfile(ctx context.Context, provider, name string, cleanStale bool, use func(*Profile, func() error) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	// Reject missing or invalid registrations before creating any lock paths.
	selected, _, err := s.LoadRegistration(provider, name)
	if err != nil {
		return err
	}
	provider, name = selected.Provider, selected.Name
	unlock, err := s.lockMutation(provider, name)
	if err != nil {
		return fmt.Errorf("hold profile for login: %w", err)
	}
	defer unlock()
	if err := ctx.Err(); err != nil {
		return err
	}

	// A replacement may have completed between preflight and acquisition.
	// Load the registration again while all Store mutations are excluded.
	selected, checkRegistration, err := s.LoadRegistration(provider, name)
	if err != nil {
		return err
	}
	if cleanStale {
		if _, err := selected.CleanStaleLock(); err != nil {
			return fmt.Errorf("check profile lock: %w", err)
		}
	}
	if err := checkRegistration(); err != nil {
		return err
	}
	owned, err := selected.createLockFile(false)
	if err != nil {
		return fmt.Errorf("lock profile: %w", err)
	}
	defer unlockImportedProfile(selected, owned)
	if err := checkRegistration(); err != nil {
		return err
	}

	// Pass the current, store-bound registration to the caller, never the
	// unchecked metadata or identity loaded before ownership was acquired.
	locked, checkLocked, err := s.LoadRegistration(provider, name)
	if err != nil {
		return err
	}
	currentLock, err := os.Lstat(selected.LockPath())
	if err != nil || !os.SameFile(owned, currentLock) {
		return fmt.Errorf("profile lock changed before login")
	}
	locked.LoadIdentity()
	if err := checkLocked(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	checkOwnership := func() error {
		if err := checkLocked(); err != nil {
			return err
		}
		current, err := os.Lstat(locked.LockPath())
		if err != nil || !current.Mode().IsRegular() || !os.SameFile(owned, current) {
			return fmt.Errorf("profile lock changed during credential operation")
		}
		// Cancellation stops new work, but does not revoke a held lease.
		// A completed token exchange may need to publish its successor even
		// after the request context was cancelled.
		return nil
	}
	return errors.Join(use(locked, checkOwnership), ctx.Err())
}

// ErrNotFound is returned (wrapped) by Store.Load when no isolated profile
// with that name exists.
var ErrNotFound = errors.New("not found")

// Delete removes a profile and all its data.
func (s *Store) Delete(provider, name string) error {
	if s == nil || strings.TrimSpace(s.basePath) == "" {
		return fmt.Errorf("profile store base path is empty")
	}
	var err error
	provider, err = validateStoreSegment("provider", provider)
	if err != nil {
		return err
	}
	name, err = validateStoreSegment("name", name)
	if err != nil {
		return err
	}
	unlock, err := s.lockMutation(provider, name)
	if err != nil {
		return err
	}
	defer unlock()

	profilePath := s.ProfilePath(provider, name)

	// Check if profile exists
	if _, err := os.Stat(profilePath); os.IsNotExist(err) {
		return fmt.Errorf("profile %s/%s not found; run 'caam profile ls %s' to see available profiles", provider, name, provider)
	}

	// Check if locked
	lockPath := filepath.Join(profilePath, ".lock")
	if _, err := os.Stat(lockPath); err == nil {
		return fmt.Errorf("cannot delete locked profile %s/%s; unlock it first or stop the process using it", provider, name)
	}

	return os.RemoveAll(profilePath)
}

// List returns all profiles for a provider.
func (s *Store) List(provider string) ([]*Profile, error) {
	if s == nil || strings.TrimSpace(s.basePath) == "" {
		return nil, fmt.Errorf("profile store base path is empty")
	}
	var err error
	provider, err = validateStoreSegment("provider", provider)
	if err != nil {
		return nil, err
	}

	providerPath := filepath.Join(s.basePath, provider)

	entries, err := os.ReadDir(providerPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}

	var profiles []*Profile
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}

		profile, err := s.Load(provider, entry.Name())
		if err != nil {
			continue // Skip invalid profiles
		}
		profiles = append(profiles, profile)
	}

	return profiles, nil
}

// ListAll returns all profiles for all providers.
func (s *Store) ListAll() (map[string][]*Profile, error) {
	result := make(map[string][]*Profile)

	entries, err := os.ReadDir(s.basePath)
	if err != nil {
		if os.IsNotExist(err) {
			return result, nil
		}
		return nil, err
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}

		profiles, err := s.List(entry.Name())
		if err != nil {
			continue
		}
		if len(profiles) > 0 {
			result[entry.Name()] = profiles
		}
	}

	return result, nil
}

// CloneOptions configures profile cloning behavior.
type CloneOptions struct {
	// WithAuth copies auth files from source to target.
	WithAuth bool
	// Description overrides the default "Cloned from <source>" description.
	Description string
	// Force allows overwriting an existing target profile.
	Force bool
}

// ErrOpenCodeNativeClone requires the caller to transfer V2 accounts through
// OpenCode's native API rather than copying its database or service state.
var ErrOpenCodeNativeClone = errors.New("OpenCode database credentials require native account cloning")

// Clone creates a new profile by cloning an existing one.
// By default, copies configuration but not auth files.
func (s *Store) Clone(provider, sourceName, targetName string, opts CloneOptions) (*Profile, error) {
	if s == nil || strings.TrimSpace(s.basePath) == "" {
		return nil, fmt.Errorf("profile store base path is empty")
	}
	var err error
	provider, err = validateStoreSegment("provider", provider)
	if err != nil {
		return nil, err
	}
	sourceName, err = validateStoreSegment("name", sourceName)
	if err != nil {
		return nil, fmt.Errorf("source profile: %w", err)
	}
	targetName, err = validateStoreSegment("name", targetName)
	if err != nil {
		return nil, fmt.Errorf("target profile: %w", err)
	}

	if sourceName == targetName {
		return nil, fmt.Errorf("source and target profile names cannot be the same")
	}
	// Hold the source stable while Import owns the destination transaction.
	// Import acquires the target mutation lock itself.
	unlock, err := s.lockMutation(provider, sourceName)
	if err != nil {
		return nil, err
	}
	defer unlock()

	// Load source profile
	source, checkRegistration, err := s.LoadRegistration(provider, sourceName)
	if err != nil {
		return nil, fmt.Errorf("load source profile: %w", err)
	}

	sourcePath, err := filepath.Abs(s.ProfilePath(provider, sourceName))
	if err != nil {
		return nil, err
	}
	storedPath, err := filepath.Abs(source.BasePath)
	if err != nil || storedPath != sourcePath {
		return nil, fmt.Errorf("source profile path does not match its store location")
	}
	sourceInfo, err := os.Lstat(sourcePath)
	if err != nil || !sourceInfo.IsDir() {
		return nil, fmt.Errorf("source profile must be a private directory")
	}
	source.BasePath = sourcePath
	if opts.WithAuth {
		if err := source.lockFile(); err != nil {
			return nil, fmt.Errorf("cannot clone credentials from a profile in use: %w", err)
		}
		owned, err := os.Lstat(source.LockPath())
		if err != nil {
			return nil, fmt.Errorf("inspect source profile lock: %w", err)
		}
		defer unlockImportedProfile(source, owned)
		if provider == "opencode" {
			if err := authfile.CheckOpenCodeLegacyStore(filepath.Join(source.HomePath(), ".local", "share", "opencode"), false); err != nil {
				return nil, fmt.Errorf("%w; use 'caam profile clone opencode %s %s --with-auth': %v", ErrOpenCodeNativeClone, sourceName, targetName, err)
			}
		}
	}

	result, err := s.Import(context.Background(), provider, targetName, source.AuthMode, opts.Force, func(target *Profile) error {
		target.GuardImportSource(checkRegistration)
		target.BrowserCommand = source.BrowserCommand
		target.BrowserProfileDir = source.BrowserProfileDir
		target.BrowserProfileName = source.BrowserProfileName
		target.Description = opts.Description
		if target.Description == "" {
			target.Description = fmt.Sprintf("Cloned from %s", sourceName)
		}
		for k, v := range source.Metadata {
			target.Metadata[k] = v
		}
		if opts.WithAuth {
			if err := copyAuthFiles(source, target); err != nil {
				return fmt.Errorf("copy auth files: %w", err)
			}
		}
		if provider == "claude" {
			destination, err := filepath.Abs(s.ProfilePath(provider, targetName))
			if err != nil {
				return err
			}
			if err := cloneClaudeConfiguration(source, target, destination, opts.WithAuth); err != nil {
				return fmt.Errorf("copy Claude configuration: %w", err)
			}
		}
		current, err := os.Lstat(sourcePath)
		if err != nil || !os.SameFile(sourceInfo, current) {
			return fmt.Errorf("source profile changed during clone; retry")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result.Profile, nil
}

// Clone policy is an explicit template choice, independent of automatic shared
// policy refresh. The existing merge classification still excludes credentials,
// private env and profile_keys. A credential-free target uses the default XDG
// store, even when the source's selected store was the legacy directory.
func cloneClaudeConfiguration(source, target *Profile, destination string, withAuth bool) error {
	if withAuth {
		return cloneClaudeHelpers(source, target, destination)
	}
	policy, err := claudesettings.LoadPolicy()
	if err != nil {
		return err
	}
	policyPath := claudesettings.CAAMConfigPath()
	capturedPolicy, err := json.Marshal(policy)
	if err != nil {
		return err
	}
	target.GuardImportSource(func() error {
		current, err := claudesettings.LoadPolicy()
		if err != nil {
			return err
		}
		data, err := json.Marshal(current)
		if err != nil || claudesettings.CAAMConfigPath() != policyPath || !bytes.Equal(data, capturedPolicy) {
			return fmt.Errorf("Claude clone settings policy changed; retry")
		}
		return nil
	})
	configDir, statePath, err := claudeCloneSourcePaths(source)
	if err != nil {
		return err
	}
	target.GuardImportSource(func() error {
		currentDir, currentState, err := claudeCloneSourcePaths(source)
		if err != nil {
			return err
		}
		if currentDir != configDir || currentState != statePath {
			return fmt.Errorf("Claude clone source selection changed; retry")
		}
		return nil
	})
	policy.Mode = "shared"
	targetDir := filepath.Join(target.XDGConfigPath(), "claude-code")
	for _, document := range []struct {
		source string
		name   string
		merge  func([]byte, []byte, claudesettings.Policy) ([]byte, error)
	}{
		{filepath.Join(configDir, "settings.json"), "settings.json", claudesettings.Merge},
		{statePath, ".claude.json", claudesettings.MergeLegacy},
	} {
		data, check, err := authfile.CaptureIsolatedFile(document.source, authfile.MaxSettingsDocumentBytes)
		if err != nil {
			return err
		}
		target.GuardImportSource(check)
		after, err := document.merge(data, nil, policy)
		if err != nil {
			return fmt.Errorf("prepare %s: %w", document.name, err)
		}
		if after == nil {
			continue
		}
		if err := os.MkdirAll(targetDir, 0700); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(targetDir, document.name), after, 0600); err != nil {
			return err
		}
	}
	if target.AuthMode == "api-key" {
		// This is a new account, so its generated helper must select its own
		// keychain name. No secret or source-account helper is copied.
		helper := claudesettings.APIKeyHelperScript(target.Name)
		if err := os.WriteFile(filepath.Join(target.BasePath, "api_key_helper.sh"), helper, 0700); err != nil {
			return err
		}
		update, err := claudesettings.PrepareAPIKeyHelper(filepath.Join(targetDir, "settings.json"), filepath.Join(destination, "api_key_helper.sh"))
		if err != nil {
			return err
		}
		if err := update.Apply(); err != nil {
			return err
		}
	}
	return nil
}

func claudeCloneSourcePaths(source *Profile) (string, string, error) {
	dir, err := source.ClaudeConfigDir()
	if err != nil {
		return "", "", err
	}
	state := filepath.Join(dir, ".claude.json")
	if dir == filepath.Join(source.HomePath(), ".claude") {
		if _, err := os.Lstat(state); os.IsNotExist(err) {
			state = filepath.Join(source.HomePath(), ".claude.json")
		} else if err != nil {
			return "", "", err
		}
	}
	return dir, state, nil
}

// --with-auth intentionally duplicates the same account. Rebase only a direct
// reference to the source profile's managed helper. Copying that helper's bytes
// retains its explicit external keychain account; deleting a profile directory
// does not delete the keychain item. Custom external commands remain external.
func cloneClaudeHelpers(source, target *Profile, destination string) error {
	sourceHelper := filepath.Join(source.BasePath, "api_key_helper.sh")
	helperCopied := false
	for _, relative := range []string{
		filepath.Join("home", ".claude", "settings.json"),
		filepath.Join("xdg_config", "claude-code", "settings.json"),
		filepath.Join("home", ".claude.json"),
		filepath.Join("home", ".claude", ".claude.json"),
		filepath.Join("xdg_config", "claude-code", ".claude.json"),
	} {
		data, check, err := authfile.CaptureIsolatedFile(filepath.Join(source.BasePath, relative), authfile.MaxSettingsDocumentBytes)
		if err != nil {
			return err
		}
		target.GuardImportSource(check)
		if data == nil {
			continue
		}
		var document map[string]json.RawMessage
		if json.Unmarshal(data, &document) != nil || document == nil {
			return fmt.Errorf("Claude clone settings must contain a JSON object: %s", relative)
		}
		var helper string
		if raw, exists := document["apiKeyHelper"]; exists {
			if err := json.Unmarshal(raw, &helper); err != nil {
				return fmt.Errorf("Claude clone apiKeyHelper must be a string: %s", relative)
			}
		}
		if helper != sourceHelper {
			continue
		}
		path := filepath.Join(target.BasePath, relative)
		copied, err := claudesettings.Read(path)
		if err != nil || !bytes.Equal(copied, data) {
			return fmt.Errorf("Claude clone settings changed while copying: %s", relative)
		}
		if !helperCopied {
			helperData, checkHelper, err := authfile.CaptureIsolatedFile(sourceHelper, authfile.MaxDiscoveryFileBytes)
			if err != nil {
				return err
			}
			if len(helperData) == 0 {
				return fmt.Errorf("Claude clone references a missing or empty managed API key helper")
			}
			target.GuardImportSource(checkHelper)
			if err := os.WriteFile(filepath.Join(target.BasePath, "api_key_helper.sh"), helperData, 0700); err != nil {
				return err
			}
			helperCopied = true
		}
		update, err := claudesettings.PrepareAPIKeyHelper(path, filepath.Join(destination, "api_key_helper.sh"))
		if err != nil {
			return err
		}
		if err := update.Apply(); err != nil {
			return err
		}
	}
	return nil
}

// copyAuthFiles copies auth files from source to target profile.
func copyAuthFiles(source, target *Profile) error {
	if source.Provider == "opencode" {
		// A legacy credential clone must not inherit a background server
		// endpoint, password, database override, or SQLite/WAL files. Modern
		// databases use the native account transfer instead of this path.
		sourceDir := filepath.Join(source.HomePath(), ".local", "share", "opencode")
		path := filepath.Join(sourceDir, "auth.json")
		data, check, err := authfile.CaptureIsolatedFile(path, authfile.MaxDiscoveryFileBytes)
		if err != nil {
			return err
		}
		target.GuardImportSource(func() error {
			if err := check(); err != nil {
				return err
			}
			return authfile.CheckOpenCodeLegacyStore(sourceDir, false)
		})
		if data == nil {
			return nil
		}
		validated, err := authfile.ReadAuthJSON("opencode", path)
		if err != nil {
			return err
		}
		if !bytes.Equal(data, validated) {
			return fmt.Errorf("OpenCode source authentication changed during clone")
		}
		destination := filepath.Join(target.HomePath(), ".local", "share", "opencode")
		if err := os.MkdirAll(destination, 0700); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(destination, "auth.json"), data, 0600)
	}
	// Copy home directory contents
	if err := copyDir(source.HomePath(), target.HomePath(), "home"); err != nil {
		return fmt.Errorf("copy home: %w", err)
	}

	// Copy xdg_config directory contents
	if err := copyDir(source.XDGConfigPath(), target.XDGConfigPath(), "xdg_config"); err != nil {
		return fmt.Errorf("copy xdg_config: %w", err)
	}

	// Copy codex_home directory contents
	if err := copyDir(source.CodexHomePath(), target.CodexHomePath(), "codex_home"); err != nil {
		return fmt.Errorf("copy codex_home: %w", err)
	}
	if source.Provider == "gemini" && source.AuthMode == "vertex-adc" {
		if err := copyDir(filepath.Join(source.BasePath, "gcloud"), filepath.Join(target.BasePath, "gcloud"), "gcloud"); err != nil {
			return fmt.Errorf("copy gcloud: %w", err)
		}
	}

	return nil
}

// copyDir copies contents from src to dst directory recursively.
//
// If src is a symlink to a directory (the layout caam creates when it adopts a
// pre-existing account, e.g. profiles/codex/<name>/codex_home -> ~/.codex), the
// symlink is resolved first. filepath.Walk does NOT follow a symlinked root: it
// lstat's the root, sees a symlink (not a directory), and returns immediately
// without descending — which silently produced an empty clone (issue #60).
// Resolving to the real path makes Walk traverse the actual tree.
func copyDir(src, dst, root string) error {
	_, err := os.Lstat(src)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // Source doesn't exist, nothing to copy.
		}
		return err
	}
	info, err := os.Stat(src)
	if err != nil {
		return err // A dangling root is not an absent optional directory.
	}
	if !info.IsDir() {
		return fmt.Errorf("credential root is not a directory: %s", src)
	}

	// Resolve any symlinks in src so Walk traverses the real directory.
	src, err = filepath.EvalSymlinks(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dst, 0700); err != nil {
		return err
	}

	return filepath.WalkDir(src, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}

		// Calculate relative path
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}

		if rel == "." {
			return nil
		}
		// An adopted home may be serving live sessions during a clone. Leave
		// their endpoints and process state entirely in the source home.
		if root == "codex_home" && (codexconfig.IsSQLiteStateFile(rel) || codexconfig.IsSQLiteMigrationDir(rel) ||
			slices.Contains(codexconfig.RuntimeDirs(), strings.ToLower(rel))) {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		targetPath := filepath.Join(dst, rel)
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			// Provider preparation recreates these ambient tooling links. Never
			// copy shared SSH/cloud trees or preserve a provider credential link.
			if clonePassthroughLink(root, filepath.ToSlash(rel)) {
				return nil
			}
			info, err = os.Stat(path)
			if err != nil {
				return fmt.Errorf("resolve %s: %w", path, err)
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("unsupported credential symlink: %s", path)
			}
		}

		if info.IsDir() {
			return os.MkdirAll(targetPath, 0700)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("unsupported credential file: %s", path)
		}

		// Copy file
		var data []byte
		if root == "codex_home" && strings.EqualFold(rel, "config.toml") {
			// A clone must not reopen its source's SQLite home via a copied
			// config override. Capture the same bounded file that Codex reads.
			resolved, err := filepath.EvalSymlinks(path)
			if err != nil {
				return err
			}
			raw, _, err := codexconfig.ReadRegularFile(resolved, codexconfig.MaxConfigBytes)
			if err != nil {
				return err
			}
			data, err = codexconfig.WithoutSQLiteHome(raw)
			if err != nil {
				return fmt.Errorf("prepare cloned Codex config: %w", err)
			}
		} else {
			data, err = os.ReadFile(path)
		}
		if err != nil {
			return fmt.Errorf("read %s: %w", path, err)
		}

		if err := os.WriteFile(targetPath, data, 0600|info.Mode().Perm()&0100); err != nil {
			return fmt.Errorf("write %s: %w", targetPath, err)
		}

		return nil
	})
}

// clonePassthroughLink recognizes only the individual non-account links that
// CAAM's provider preparation installs; their containing roots stay private.
func clonePassthroughLink(root, rel string) bool {
	if root == "home" {
		for _, path := range passthrough.DefaultPassthroughs {
			if rel == path {
				return true
			}
		}
		for _, prefix := range []string{".config/", ".local/share/", ".local/state/"} {
			if name, ok := strings.CutPrefix(rel, prefix); ok && !strings.Contains(name, "/") {
				return !passthrough.IsIsolatedXDGEntry(name)
			}
		}
	}
	if root == "xdg_config" && !strings.Contains(rel, "/") {
		return !passthrough.IsIsolatedXDGEntry(rel)
	}
	asset := ""
	switch root {
	case "home":
		if name, ok := strings.CutPrefix(rel, ".claude/"); ok {
			asset = name
		}
	case "xdg_config":
		if name, ok := strings.CutPrefix(rel, "claude-code/"); ok {
			asset = name
		}
	}
	switch asset {
	case "skills", "plugins", "commands", "agents":
		return true
	}
	return false
}

// Exists checks if a profile exists.
func (s *Store) Exists(provider, name string) bool {
	if s == nil || strings.TrimSpace(s.basePath) == "" {
		return false
	}
	var err error
	provider, err = validateStoreSegment("provider", provider)
	if err != nil {
		return false
	}
	name, err = validateStoreSegment("name", name)
	if err != nil {
		return false
	}

	profilePath := s.ProfilePath(provider, name)
	_, err = os.Stat(profilePath)
	return err == nil
}

// Tag constraints
const (
	MaxTagLength = 32
	MaxTagCount  = 10
)

// ValidateTag checks if a tag conforms to the allowed format.
// Tags must be lowercase, alphanumeric + hyphens, max 32 characters.
func ValidateTag(tag string) error {
	tag = strings.TrimSpace(tag)
	if tag == "" {
		return fmt.Errorf("tag cannot be empty")
	}
	if len(tag) > MaxTagLength {
		return fmt.Errorf("tag exceeds maximum length of %d characters", MaxTagLength)
	}
	for _, r := range tag {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-') {
			return fmt.Errorf("tag %q contains invalid character %q (only lowercase letters, numbers, and hyphens allowed)", tag, string(r))
		}
	}
	return nil
}

// NormalizeTag normalizes a tag to lowercase and trims whitespace.
func NormalizeTag(tag string) string {
	return strings.ToLower(strings.TrimSpace(tag))
}

// HasTag checks if the profile has a specific tag.
func (p *Profile) HasTag(tag string) bool {
	tag = NormalizeTag(tag)
	for _, t := range p.Tags {
		if NormalizeTag(t) == tag {
			return true
		}
	}
	return false
}

// AddTag adds a tag to the profile if not already present.
// Returns an error if the tag is invalid or max tags exceeded.
func (p *Profile) AddTag(tag string) error {
	tag = NormalizeTag(tag)
	if err := ValidateTag(tag); err != nil {
		return err
	}
	if p.HasTag(tag) {
		return nil // Already present, no-op
	}
	if len(p.Tags) >= MaxTagCount {
		return fmt.Errorf("cannot add tag: maximum of %d tags allowed", MaxTagCount)
	}
	p.Tags = append(p.Tags, tag)
	return nil
}

// RemoveTag removes a tag from the profile.
// Returns true if the tag was removed, false if it wasn't present.
func (p *Profile) RemoveTag(tag string) bool {
	tag = NormalizeTag(tag)
	for i, t := range p.Tags {
		if NormalizeTag(t) == tag {
			p.Tags = append(p.Tags[:i], p.Tags[i+1:]...)
			return true
		}
	}
	return false
}

// ClearTags removes all tags from the profile.
func (p *Profile) ClearTags() {
	p.Tags = nil
}

// ListByTag returns all profiles for a provider that have a specific tag.
func (s *Store) ListByTag(provider, tag string) ([]*Profile, error) {
	profiles, err := s.List(provider)
	if err != nil {
		return nil, err
	}

	tag = NormalizeTag(tag)
	var filtered []*Profile
	for _, p := range profiles {
		if p.HasTag(tag) {
			filtered = append(filtered, p)
		}
	}
	return filtered, nil
}

// ListAllByTag returns all profiles across all providers that have a specific tag.
func (s *Store) ListAllByTag(tag string) (map[string][]*Profile, error) {
	all, err := s.ListAll()
	if err != nil {
		return nil, err
	}

	tag = NormalizeTag(tag)
	result := make(map[string][]*Profile)
	for provider, profiles := range all {
		var filtered []*Profile
		for _, p := range profiles {
			if p.HasTag(tag) {
				filtered = append(filtered, p)
			}
		}
		if len(filtered) > 0 {
			result[provider] = filtered
		}
	}
	return result, nil
}

// AllTags returns all unique tags used across all profiles for a provider.
func (s *Store) AllTags(provider string) ([]string, error) {
	profiles, err := s.List(provider)
	if err != nil {
		return nil, err
	}

	tagSet := make(map[string]struct{})
	for _, p := range profiles {
		for _, tag := range p.Tags {
			tagSet[NormalizeTag(tag)] = struct{}{}
		}
	}

	tags := make([]string, 0, len(tagSet))
	for tag := range tagSet {
		tags = append(tags, tag)
	}
	return tags, nil
}
