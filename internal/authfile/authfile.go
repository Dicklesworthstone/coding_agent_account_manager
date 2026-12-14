// Package authfile manages auth file backup/restore for instant account switching.
//
// The core insight: AI coding tools store OAuth tokens in specific files.
// Instead of logging in/out (slow, requires browser), we can:
//  1. Backup the auth file after logging in once
//  2. Label it with the account name
//  3. Restore it instantly when we need to switch
//
// This enables sub-second account switching for "all you can eat" subscriptions
// like GPT Pro, Claude Max, and Gemini Ultra when hitting usage limits.
package authfile

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/claudesettings"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/codexconfig"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/fsutil"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
)

// AuthFileSpec defines where a tool stores its auth credentials.
type AuthFileSpec struct {
	// Tool is the tool identifier (codex, claude, gemini).
	Tool string

	// Path is the absolute path to the auth file.
	Path string

	// Description is a human-readable description.
	Description string

	// Required indicates if this file must exist for auth to work.
	Required bool
}

// AuthFileSet is a collection of auth files that together represent
// a complete authentication state for a tool.
type AuthFileSet struct {
	Tool  string
	Files []AuthFileSpec
	// AllowOptionalOnly permits auth states that rely solely on optional files
	// (e.g., API key or helper-based auth that doesn't create OAuth artifacts).
	AllowOptionalOnly bool
}

// checkNativeStore checks the live directory identified by the caller's file
// set. A vault snapshot is always file-backed, independent of this setting.
func (s AuthFileSet) checkNativeStore() error {
	if s.Tool == "opencode" {
		for _, spec := range s.Files {
			if filepath.Base(spec.Path) == "auth.json" {
				return CheckOpenCodeLegacyStore(filepath.Dir(spec.Path), true)
			}
		}
	}
	if s.Tool == "codex" {
		for _, spec := range s.Files {
			if filepath.Base(spec.Path) == "auth.json" {
				home := filepath.Dir(spec.Path)
				if err := codexconfig.CheckFileStore(home); err != nil {
					return fmt.Errorf("%w in %s; inspect file storage with 'caam setup codex-store'", err, home)
				}
			}
		}
	}
	return nil
}

// ErrOpenCodeDatabase means that auth.json cannot establish the live selection.
var ErrOpenCodeDatabase = errors.New("OpenCode database detected, auth.json is legacy only. Use 'caam opencode list' for V2 or set CAAM_OPENCODE_LEGACY=1 for a verified file-backed client")

// CheckOpenCodeLegacyStore keeps legacy snapshots separate from native V2
// selections. A database can also belong to a V1 client, so its presence
// means ambiguity, not proof of a V2 login. Never run a binary or migrate
// the database during passive discovery. Isolated launches clear OPENCODE_DB.
func CheckOpenCodeLegacyStore(dir string, native bool) error {
	if os.Getenv("CAAM_OPENCODE_LEGACY") == "1" {
		return nil
	}
	if _, set := os.LookupEnv("OPENCODE_DB"); native && set {
		return ErrOpenCodeDatabase
	}
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect OpenCode storage: %w", err)
	}
	for _, entry := range entries {
		name := strings.ToLower(entry.Name())
		if name == "opencode.db" || strings.HasPrefix(name, "opencode-") && strings.HasSuffix(name, ".db") {
			return ErrOpenCodeDatabase
		}
	}
	return nil
}

// CodexAuthFiles returns the auth files for Codex CLI.
// Codex stores auth in $CODEX_HOME/auth.json (default ~/.codex/auth.json).
func CodexAuthFiles() AuthFileSet {
	homeDir, _ := os.UserHomeDir()
	return ResolveCodexAuthFiles(homeDir, os.Getenv)
}

// ResolveCodexAuthFiles resolves native credential paths without changing the
// process environment. The supplied home is the user's HOME, not CODEX_HOME.
func ResolveCodexAuthFiles(homeDir string, getenv func(string) string) AuthFileSet {
	home := getenv("CODEX_HOME")
	if home == "" {
		home = filepath.Join(homeDir, ".codex")
	}

	return AuthFileSet{
		Tool: "codex",
		Files: []AuthFileSpec{
			{
				Tool:        "codex",
				Path:        filepath.Join(home, "auth.json"),
				Description: "Codex CLI OAuth token (GPT Pro subscription)",
				Required:    true,
			},
		},
	}
}

// ClaudeAuthFiles returns the auth files for Claude Code.
// An explicit CLAUDE_CONFIG_DIR owns credentials, settings and session state;
// it never falls back to the host's legacy files or Desktop credential cache.
// Without that override, Claude Code stores OAuth credentials in:
//   - ~/.claude/.credentials.json (primary - contains claudeAiOauth with tokens)
//   - ~/.claude.json (settings file - not auth, but backed up for completeness)
//   - ~/.config/claude-code/auth.json (auth credentials; or $CLAUDE_CONFIG_DIR/auth.json)
//   - ~/.claude/settings.json (user settings)
//   - ~/Library/Application Support/Claude/config.json (macOS: Claude Desktop's
//     encrypted OAuth token cache; only its oauth:tokenCache* fields are tracked)
func ClaudeAuthFiles() AuthFileSet {
	homeDir, _ := os.UserHomeDir()
	return ResolveClaudeAuthFiles(homeDir, os.Getenv)
}

// ResolveClaudeAuthFiles shares native path selection with read-only callers
// whose HOME and configuration roots are supplied explicitly.
func ResolveClaudeAuthFiles(homeDir string, getenv func(string) string) AuthFileSet {
	claudeConfigDir := getenv("CLAUDE_CONFIG_DIR")
	userConfigDir := filepath.Join(homeDir, ".claude")
	statePath := filepath.Join(homeDir, ".claude.json")
	explicitConfigDir := claudeConfigDir != ""
	if claudeConfigDir == "" {
		xdgConfig := getenv("XDG_CONFIG_HOME")
		if xdgConfig == "" {
			xdgConfig = filepath.Join(homeDir, ".config")
		}
		claudeConfigDir = filepath.Join(xdgConfig, "claude-code")
	} else {
		userConfigDir = claudeConfigDir
		statePath = filepath.Join(claudeConfigDir, ".claude.json")
	}

	fileSet := AuthFileSet{
		Tool: "claude",
		Files: []AuthFileSpec{
			{
				Tool:        "claude",
				Path:        filepath.Join(userConfigDir, ".credentials.json"),
				Description: "Claude Code OAuth credentials (Claude Max subscription)",
				Required:    true,
			},
			{
				Tool:        "claude",
				Path:        statePath,
				Description: "Claude Code settings and session state",
				Required:    false, // This is a settings file, not strictly required for auth
			},
			{
				Tool:        "claude",
				Path:        filepath.Join(claudeConfigDir, "auth.json"),
				Description: "Claude Code auth credentials",
				Required:    false,
			},
			{
				Tool:        "claude",
				Path:        filepath.Join(userConfigDir, "settings.json"),
				Description: "Claude Code user settings (apiKeyHelper / API key mode)",
				Required:    false,
			},
		},
		AllowOptionalOnly: true,
	}
	if !explicitConfigDir {
		fileSet.Files = append(fileSet.Files, AuthFileSpec{
			Tool:        "claude",
			Path:        claudeDesktopConfigPath(homeDir),
			Description: "Claude Desktop encrypted OAuth token cache (macOS)",
			Required:    false,
		})
	}
	return fileSet
}

// claudeDesktopConfigPath is the macOS Claude Desktop config that holds the
// encrypted OAuth token cache recent Claude Code builds can rehydrate from.
func claudeDesktopConfigPath(homeDir string) string {
	return filepath.Join(homeDir, "Library", "Application Support", "Claude", "config.json")
}

// GeminiHome resolves the native Gemini CLI settings and credential directory.
// GEMINI_HOME names the directory itself, while GEMINI_CLI_HOME names its parent.
func GeminiHome() string {
	if dir := os.Getenv("GEMINI_HOME"); dir != "" {
		return dir
	}
	if home := os.Getenv("GEMINI_CLI_HOME"); home != "" {
		return filepath.Join(home, ".gemini")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".gemini")
}

// GeminiAuthFiles returns the auth files for the current Gemini CLI home.
func GeminiAuthFiles() AuthFileSet {
	geminiHome := GeminiHome()
	return AuthFileSet{
		Tool: "gemini",
		Files: []AuthFileSpec{
			{
				Tool:        "gemini",
				Path:        filepath.Join(geminiHome, "settings.json"),
				Description: "Gemini CLI settings with Google OAuth state (Gemini Ultra subscription)",
				Required:    true,
			},
			// Additional auth files that may store tokens
			{
				Tool:        "gemini",
				Path:        filepath.Join(geminiHome, "oauth_creds.json"),
				Description: "Gemini CLI OAuth credentials cache",
				Required:    false,
			},
			{
				Tool:        "gemini",
				Path:        filepath.Join(geminiHome, ".env"),
				Description: "Gemini API key (.env file)",
				Required:    false,
			},
		},
		AllowOptionalOnly: true,
	}
}

// AntigravityAuthFiles returns the auth files for the Antigravity CLI (agy),
// Google's successor to the legacy Gemini CLI (gmi).
//
// agy is authenticated solely by an on-disk OAuth token at
// ~/.gemini/antigravity-cli/antigravity-oauth-token (this file alone is
// sufficient; it is NOT device-bound). The active Google account email is
// recorded in ~/.gemini/google_accounts.json, and the shared Google OAuth creds
// cache lives at ~/.gemini/oauth_creds.json. The antigravity-cli settings.json
// contains machine configuration (permissions, trusted workspaces, model and
// telemetry), not credentials. Keep it outside this set so backup, restore,
// switch and clear never capture, replace or remove it, including when an older
// vault profile still contains a settings snapshot.
//
// Keyring note: agy does NOT use the OS keyring (libsecret) on Linux — the token
// file is the authoritative credential, so caam backs up files only.
//
// Every basename here is unique, so files from the two directories
// (~/.gemini and ~/.gemini/antigravity-cli) never collide in the vault.
func AntigravityAuthFiles() AuthFileSet {
	homeDir, _ := os.UserHomeDir()

	geminiHome := os.Getenv("GEMINI_HOME")
	if geminiHome == "" {
		geminiHome = filepath.Join(homeDir, ".gemini")
	}
	antigravityHome := filepath.Join(geminiHome, "antigravity-cli")

	return AuthFileSet{
		Tool: "agy",
		Files: []AuthFileSpec{
			{
				Tool:        "agy",
				Path:        filepath.Join(antigravityHome, "antigravity-oauth-token"),
				Description: "Antigravity CLI OAuth token (authoritative agy credential)",
				Required:    true,
			},
			{
				Tool:        "agy",
				Path:        filepath.Join(geminiHome, "google_accounts.json"),
				Description: "Active Google account for Antigravity (google_accounts.json)",
				Required:    false,
			},
			{
				Tool:        "agy",
				Path:        filepath.Join(geminiHome, "oauth_creds.json"),
				Description: "Shared Google OAuth credentials cache (oauth_creds.json)",
				Required:    false,
			},
		},
		// The token file is required; AllowOptionalOnly is left false so a backup
		// without the token correctly fails (an account snapshot is meaningless
		// without the authoritative credential).
	}
}

// GrokAuthFiles returns the auth files for xAI's official Grok CLI ("Grok Build").
//
// The CLI stores its login credential in $GROK_HOME/auth.json (default
// ~/.grok/auth.json), written by `grok login`, alongside config.toml in the
// same directory. Both paths and the GROK_HOME override ("Override config
// directory (default: ~/.grok)") are confirmed from the official installer
// (https://x.ai/cli/install.sh) and the CLI's bundled documentation.
//
// Disambiguation: an unaffiliated community CLI (superagent-ai/grok-cli, npm
// grok-dev) also uses ~/.grok/ but stores its state in grok.db and
// user-settings.json. caam deliberately touches ONLY auth.json and
// config.toml — the official Grok Build files — so the two CLIs can coexist
// without caam clobbering community-CLI state.
func GrokAuthFiles() AuthFileSet {
	home := os.Getenv("GROK_HOME")
	if home == "" {
		homeDir, _ := os.UserHomeDir()
		home = filepath.Join(homeDir, ".grok")
	}

	return AuthFileSet{
		Tool: "grok",
		Files: []AuthFileSpec{
			{
				Tool:        "grok",
				Path:        filepath.Join(home, "auth.json"),
				Description: "Grok Build CLI login credential (written by 'grok login')",
				Required:    true,
			},
			{
				Tool:        "grok",
				Path:        filepath.Join(home, "config.toml"),
				Description: "Grok Build CLI configuration",
				Required:    false,
			},
		},
	}
}

// OpenCodeAuthFiles describes legacy file-backed clients only.
func OpenCodeAuthFiles() AuthFileSet {
	homeDir, _ := os.UserHomeDir()

	dataHome := os.Getenv("XDG_DATA_HOME")
	if dataHome == "" {
		dataHome = filepath.Join(homeDir, ".local", "share")
	}

	return AuthFileSet{
		Tool: "opencode",
		Files: []AuthFileSpec{
			{
				Tool:        "opencode",
				Path:        filepath.Join(dataHome, "opencode", "auth.json"),
				Description: "Legacy OpenCode auth credentials",
				Required:    true,
			},
		},
	}
}

// CursorPaths holds the locations the Cursor Agent CLI (cursor-agent) uses
// for its config and its file-backed credentials.
type CursorPaths struct {
	// ConfigDir holds cli-config.json (settings plus authInfo metadata).
	ConfigDir string
	// AuthFile is the file-backed credential store (accessToken,
	// refreshToken, apiKey). On macOS the CLI prefers the login keychain and
	// only falls back to this file.
	AuthFile string
}

// ResolveCursorPaths mirrors cursor-agent's own path resolution for a given
// home directory, target OS and environment lookup:
//
//   - config dir: $CURSOR_CONFIG_DIR, else $XDG_CONFIG_HOME/cursor, else
//     <home>/.cursor (all platforms; blank values are ignored)
//   - credentials: Linux and other Unix $XDG_CONFIG_HOME/cursor/auth.json
//     (default <home>/.config/cursor/auth.json); macOS <home>/.cursor/auth.json;
//     Windows %APPDATA%\Cursor\auth.json.
//
// Before this was resolved, caam backed up <home>/.cursor/auth.json on Linux,
// a file current cursor-agent releases never read there, so switching did not
// change the live login.
func ResolveCursorPaths(home, goos string, getenv func(string) string) CursorPaths {
	var p CursorPaths
	switch {
	case strings.TrimSpace(getenv("CURSOR_CONFIG_DIR")) != "":
		p.ConfigDir = getenv("CURSOR_CONFIG_DIR")
	case strings.TrimSpace(getenv("XDG_CONFIG_HOME")) != "":
		p.ConfigDir = filepath.Join(getenv("XDG_CONFIG_HOME"), "cursor")
	default:
		p.ConfigDir = filepath.Join(home, ".cursor")
	}

	switch goos {
	case "windows":
		appData := getenv("APPDATA")
		if appData == "" {
			appData = filepath.Join(home, "AppData", "Roaming")
		}
		p.AuthFile = filepath.Join(appData, "Cursor", "auth.json")
	case "darwin":
		p.AuthFile = filepath.Join(home, ".cursor", "auth.json")
	default:
		configHome := getenv("XDG_CONFIG_HOME")
		if configHome == "" {
			configHome = filepath.Join(home, ".config")
		}
		p.AuthFile = filepath.Join(configHome, "cursor", "auth.json")
	}
	return p
}

// CursorAuthFiles returns the auth files for Cursor CLI, resolved the way
// cursor-agent resolves them for the current user (see ResolveCursorPaths).
func CursorAuthFiles() AuthFileSet {
	homeDir, _ := os.UserHomeDir()
	paths := ResolveCursorPaths(homeDir, runtime.GOOS, os.Getenv)

	return AuthFileSet{
		Tool: "cursor",
		Files: []AuthFileSpec{
			{
				Tool:        "cursor",
				Path:        filepath.Join(paths.ConfigDir, "cli-config.json"),
				Description: "Cursor CLI auth (authInfo)",
				Required:    false,
			},
			{
				Tool:        "cursor",
				Path:        paths.AuthFile,
				Description: "Cursor CLI auth credentials",
				Required:    false,
			},
			{
				Tool:        "cursor",
				Path:        filepath.Join(homeDir, ".cursor", "settings.json"),
				Description: "Cursor CLI settings",
				Required:    false,
			},
		},
		AllowOptionalOnly: true,
	}
}

// GetAuthFileSet returns the AuthFileSet for the given provider name.
func GetAuthFileSet(provider string) (AuthFileSet, bool) {
	switch strings.ToLower(provider) {
	case "claude":
		return ClaudeAuthFiles(), true
	case "codex":
		return CodexAuthFiles(), true
	case "gemini":
		return GeminiAuthFiles(), true
	case "agy", "antigravity":
		return AntigravityAuthFiles(), true
	case "grok", "grok-build":
		return GrokAuthFiles(), true
	case "opencode", "oc":
		return OpenCodeAuthFiles(), true
	case "cursor", "cur":
		return CursorAuthFiles(), true
	default:
		return AuthFileSet{}, false
	}
}

// Vault manages stored auth file backups.
type Vault struct {
	basePath string // ~/.local/share/caam/vault
	// ClaudeIdentityVerifier verifies a captured credential generation. Nil uses
	// the bounded provider verifier. Read-only discovery never invokes it.
	ClaudeIdentityVerifier func(context.Context, []byte) (*identity.ClaudeIdentityBinding, error)
}

const originalProfileName = "_original"

// IsSystemProfile reports whether a profile name is reserved for system-managed
// profiles (created automatically by caam safety features).
//
// Convention: profile names starting with '_' are system profiles.
func IsSystemProfile(name string) bool {
	return strings.HasPrefix(strings.TrimSpace(name), "_")
}

const vaultBackupPrefix = "_caam-vault-backup~"

// IsPrivateVaultEntry identifies current and historical vault transaction
// directories. These entries are never profiles, including for explicit
// activation or recovery. Ordinary dot-prefixed profile names remain valid.
func IsPrivateVaultEntry(name string) bool {
	name = strings.ToLower(name)
	return strings.HasPrefix(name, vaultBackupPrefix) ||
		strings.HasPrefix(name, ".caam_import_") || strings.HasPrefix(name, ".import_tmp_")
}

// IsUserProfile reports whether a name identifies a user account rather than a
// system recovery snapshot or private transaction. Ordinary dot-prefixed names
// are valid for explicit use. Names must match their canonical spelling exactly.
func IsUserProfile(name string) bool {
	validated, err := validateVaultSegment("profile", name)
	return err == nil && validated == name && !IsSystemProfile(name)
}

// IsAutoSelectableProfile reports whether a name may enter automatic account
// selection. Hidden user profiles require explicit selection; system recovery
// snapshots and private transaction names cannot become automatic candidates.
func IsAutoSelectableProfile(name string) bool {
	return IsUserProfile(name) && !strings.HasPrefix(name, ".")
}

var errProtectedSystemProfile = fmt.Errorf("protected system profile")

// ErrNoCredentials means a profile has no complete, locally restorable auth
// source. Account identity and settings alone are not credentials.
var ErrNoCredentials = errors.New("no usable credentials")

// ErrInvalidCredentials means a stored auth file is unreadable or malformed.
// Callers must not interpret this as an unknown token expiry.
var ErrInvalidCredentials = errors.New("invalid credential data")

// NewVault creates a new vault at the given path.
func NewVault(basePath string) *Vault {
	return &Vault{basePath: basePath}
}

// BasePath returns the on-disk path to the vault root directory.
func (v *Vault) BasePath() string {
	return v.basePath
}

// DefaultVaultPath returns the default vault location.
// Falls back to current directory if home directory cannot be determined.
func DefaultVaultPath() string {
	if caamHome := os.Getenv("CAAM_HOME"); caamHome != "" {
		return filepath.Join(caamHome, "data", "vault")
	}
	if xdgData := os.Getenv("XDG_DATA_HOME"); xdgData != "" {
		return filepath.Join(xdgData, "caam", "vault")
	}
	homeDir, err := os.UserHomeDir()
	if err != nil {
		// Fallback to current directory - unusual but handles edge cases
		return filepath.Join(".local", "share", "caam", "vault")
	}
	return filepath.Join(homeDir, ".local", "share", "caam", "vault")
}

// ProfilePath returns the path to a profile's backup directory.
// Structure: vault/<tool>/<profile>/
func (v *Vault) ProfilePath(tool, profile string) string {
	return filepath.Join(v.basePath, tool, profile)
}

// BackupPath returns the path where a specific auth file is backed up.
// Structure: vault/<tool>/<profile>/<filename>
func (v *Vault) BackupPath(tool, profile, filename string) string {
	return filepath.Join(v.ProfilePath(tool, profile), filename)
}

// BackupOptions controls deliberate replacement of a saved profile.
type BackupOptions struct {
	Overwrite bool
	// ExpectedLive compares the captured native state under the mutation
	// lock before any new snapshot is staged. Nil keeps ordinary backup.
	ExpectedLive *LiveAuthSnapshot
}

// BackupWithOptions serializes a requested backup with other managed switches
// and discoveries in this process. The default refuses to replace any existing
// destination, so browser actions must explicitly authorize an overwrite.
func (v *Vault) BackupWithOptions(fileSet AuthFileSet, profile string, opts BackupOptions) error {
	switchMu.Lock()
	defer switchMu.Unlock()
	release, err := v.lockMutation()
	if err != nil {
		return err
	}
	defer release()
	return v.backup(fileSet, profile, opts.Overwrite, opts.ExpectedLive)
}

// Backup publishes an exact snapshot of the current auth files. Replacing a
// named snapshot retains the complete previous directory in private recovery
// storage; absent live credentials never survive in the new snapshot.
func (v *Vault) Backup(fileSet AuthFileSet, profile string) error {
	return v.BackupWithOptions(fileSet, profile, BackupOptions{Overwrite: true})
}

func (v *Vault) backup(fileSet AuthFileSet, profile string, overwrite bool, expected *LiveAuthSnapshot) error {
	profileDir, err := v.safeProfileDir(fileSet.Tool, profile)
	if err != nil {
		return err
	}

	tool := strings.TrimSpace(fileSet.Tool)
	profile = strings.TrimSpace(profile)

	previous, err := os.Lstat(profileDir)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("inspect previous snapshot: %w", err)
	}
	if previous != nil {
		if !overwrite {
			return fmt.Errorf("profile %s/%s already exists: %w", tool, profile, os.ErrExist)
		}
		if !previous.IsDir() || previous.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("profile path is not a regular directory: %s", profileDir)
		}
		if IsSystemProfile(profile) {
			return fmt.Errorf("%w: refusing to overwrite %s/%s", errProtectedSystemProfile, tool, profile)
		}
	}
	meta, err := backupOperatorMetadata(profileDir)
	if err != nil {
		return err
	}
	// Guarded enrollment must not materialize or replace a native mirror
	// before checking the caller's capture. Ordinary backups retain their
	// historical mirroring behavior. Captured settings are validated again
	// after staging, alongside credential shape and completeness checks.
	if expected != nil {
		if err := validateClaudeBackupSettingsReadOnly(fileSet); err != nil {
			return err
		}
	} else if _, err := readClaudeSettingsForBackup(fileSet); err != nil {
		return err
	}

	captured, err := readSwitchStateLimited(fileSet, "", MaxDiscoveryFileBytes)
	if err != nil {
		return fmt.Errorf("capture %s credentials: %w", tool, err)
	}
	if expected != nil {
		if err := expected.checkCaptured(fileSet, captured); err != nil {
			return err
		}
	}
	capturedSource := captured
	if _, err := v.verifyClaudeState(fileSet, "", &captured); err != nil {
		return err
	}
	var savedClaude *switchState
	var savedClaudeIdentity *claudeProfileIdentitySnapshot
	if previous != nil && tool == "claude" && captured.credentialName == claudeCredentialsFile {
		savedClaudeIdentity, err = captureClaudeProfileIdentity(profileDir)
		if err != nil {
			return err
		}
		defer savedClaudeIdentity.directory.Close()
		saved, err := readSwitchState(fileSet, profileDir)
		if err != nil {
			return err
		}
		// The existing label is not ownership evidence. Verify an older
		// profile's captured token before permitting a new token generation
		// to replace it, even when both labels contain the same email.
		if _, err := v.verifyClaudeState(fileSet, profileDir, &saved); err != nil {
			return err
		}
		if captured.claudeIdentity == nil {
			captured.setClaudeIdentity(saved.claudeIdentity)
		}
		if err := checkClaudeCredentialIdentityAgreement(captured, saved); err != nil {
			return err
		}
		savedClaude = &saved
		expected, err := readStoredClaudeBinding(profileDir)
		if err != nil {
			return err
		}
		if expected != nil && (captured.claudeIdentity == nil || !identity.ClaudeSameAccount(&expected.Identity, &captured.claudeIdentity.Identity)) {
			return fmt.Errorf("%w: cannot replace the saved Claude account and organization", ErrInvalidCredentials)
		}
		if !captured.sameCredential(saved) && !captured.sameAccount(saved) {
			return fmt.Errorf("%w: cannot replace a Claude profile without proving the same account and organization; save the login under a new name", ErrInvalidCredentials)
		}
	}
	if captured.identityConflict {
		return fmt.Errorf("%w: captured credentials contain conflicting account identities", ErrInvalidCredentials)
	}
	toolDir := filepath.Dir(profileDir)
	if err := os.MkdirAll(toolDir, 0700); err != nil {
		return fmt.Errorf("create vault directory: %w", err)
	}
	parent, err := os.Lstat(toolDir)
	if err != nil || !parent.IsDir() || parent.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("vault provider path is not a regular directory")
	}
	// Keep atomic renames on the provider's filesystem, even when the vault is
	// a mount point or a symlink to another volume. Private entries are excluded
	// from profile discovery, bundle export and sync, and cannot be activated.
	work, err := os.MkdirTemp(toolDir, vaultBackupPrefix+"*")
	if err != nil {
		return fmt.Errorf("create snapshot transaction: %w", err)
	}
	retainPrevious := false
	defer func() {
		if !retainPrevious {
			_ = os.RemoveAll(work)
		}
	}()
	stage := filepath.Join(work, "prepared")
	if err := os.Mkdir(stage, 0700); err != nil {
		return fmt.Errorf("create prepared snapshot: %w", err)
	}
	stagedSet := fileSet
	stagedSet.Files = make([]AuthFileSpec, 0, len(fileSet.Files))
	var originalPaths []string
	seen := make(map[string]bool)
	for _, spec := range fileSet.Files {
		name := filepath.Base(spec.Path)
		if name == "meta.json" || name == "." || name == string(filepath.Separator) || seen[name] {
			return fmt.Errorf("invalid or duplicate snapshot filename: %s", name)
		}
		seen[name] = true
		stagedSpec := spec
		stagedSpec.Path = filepath.Join(stage, name)
		stagedSet.Files = append(stagedSet.Files, stagedSpec)
		data, present := captured.files[name]
		if !present {
			continue
		}
		if name == claudeSettingsFile && tool == "claude" {
			data, err = claudeSnapshotSettings(data, captured)
			if err != nil {
				return fmt.Errorf("prepare captured Claude identity: %w", err)
			}
		}
		// Project captured bytes while the original path still identifies Desktop
		// configuration. The flattened staging path cannot identify that source.
		if isClaudeDesktopConfig(fileSet.Tool, spec.Path) {
			data, err = projectClaudeBackupSource(data, claudeDesktopTokenKeys)
			if err != nil {
				return fmt.Errorf("%w: captured Claude Desktop configuration: %v", ErrInvalidCredentials, err)
			}
			if data == nil {
				continue
			}
		}
		if err := writeSwitchFile(stagedSpec.Path, data, true); err != nil {
			return fmt.Errorf("stage %s: %w", spec.Path, err)
		}
		originalPaths = append(originalPaths, spec.Path)
	}
	if expected != nil {
		if err := validateClaudeBackupSettingsReadOnly(stagedSet); err != nil {
			return err
		}
	} else if _, err := readClaudeSettingsForBackup(stagedSet); err != nil {
		return err
	}
	if err := validateCredentialFiles(fileSet, stage); err != nil {
		return fmt.Errorf("cannot back up %s/%s: %w", tool, profile, err)
	}

	meta["tool"], meta["profile"] = tool, profile
	meta["backed_up_at"] = time.Now().UTC().Format(time.RFC3339Nano)
	meta["files"], meta["original_paths"] = len(originalPaths), originalPaths
	meta["type"], meta["created_by"] = "user", "user"
	// Derive account metadata only from the captured new source. Operator
	// preferences may survive replacement; the previous account's identity may not.
	if tool == "claude" {
		addClaudeIdentityMetadata(meta, captured.claudeIdentity)
	}
	if IsSystemProfile(profile) {
		meta["type"], meta["created_by"] = "system", "auto"
		if profile == originalProfileName {
			meta["created_by"] = "first-activate"
		}
	}
	previousPath := filepath.Join(work, "previous")
	if previous != nil {
		meta["previous_snapshot"] = previousPath
	}
	if err := writeJSONFileAtomic(filepath.Join(stage, "meta.json"), meta, 0600); err != nil {
		return fmt.Errorf("stage snapshot metadata: %w", err)
	}
	current, err := readSwitchStateLimited(fileSet, "", MaxDiscoveryFileBytes)
	if err != nil || !sameSwitchFiles(captured.files, current.files) {
		return fmt.Errorf("native %s files changed during backup; retry after the CLI finishes writing", tool)
	}
	if tool == "claude" && captured.credentialName == claudeCredentialsFile && !sameClaudeSelectionIdentity(capturedSource, current) {
		return fmt.Errorf("native Claude identity evidence changed during backup; retry")
	}
	if expected != nil {
		if err := expected.checkCaptured(fileSet, current); err != nil {
			return err
		}
	}
	currentParent, err := os.Lstat(toolDir)
	if err != nil || !os.SameFile(parent, currentParent) {
		return fmt.Errorf("vault provider directory changed during backup; retry")
	}
	if savedClaude != nil {
		if err := savedClaudeIdentity.check(true); err != nil {
			return err
		}
		current, err := readSwitchState(fileSet, profileDir)
		if err != nil || !sameSwitchFiles(savedClaude.files, current.files) {
			return fmt.Errorf("saved Claude profile changed during backup; retry")
		}
		expected, err := readStoredClaudeBinding(profileDir)
		if err != nil || expected != nil && (captured.claudeIdentity == nil ||
			!identity.ClaudeSameAccount(&expected.Identity, &captured.claudeIdentity.Identity)) {
			return fmt.Errorf("saved Claude ownership changed during backup; retry")
		}
	}
	rename := os.Rename
	if !overwrite {
		// Keep the whole prepared snapshot atomic without replacing even an
		// empty directory created after our final destination check.
		rename = fsutil.RenameNoReplace
	}
	if err := publishBackupSnapshot(stage, profileDir, previousPath, previous, rename); err != nil {
		// A failed rollback must retain the only complete previous snapshot.
		_, retainedErr := os.Lstat(previousPath)
		retainPrevious = retainedErr == nil || !os.IsNotExist(retainedErr)
		return err
	}
	retainPrevious = previous != nil
	return nil
}

// validateClaudeBackupSettingsReadOnly validates shared policy without pulling
// a keychain into a native or staged path. Credential artifacts are separately
// checked from the captured bytes by the normal staging/validation boundary.
func validateClaudeBackupSettingsReadOnly(fileSet AuthFileSet) error {
	if fileSet.Tool != "claude" {
		return nil
	}
	policy, err := claudeSettingsPolicy()
	if err != nil {
		return err
	}
	for _, spec := range fileSet.Files {
		if !isClaudeSettingsDocument(fileSet.Tool, spec.Path) {
			continue
		}
		if _, err := readClaudeSettingsSnapshot(spec.Path, policy); err != nil {
			return err
		}
	}
	return nil
}

// Preserve deliberate preferences, not stale identity, token or activity caches.
// Unknown files and metadata remain recoverable in the previous directory.
func backupOperatorMetadata(profileDir string) (map[string]interface{}, error) {
	meta := make(map[string]interface{})
	path := filepath.Join(profileDir, "meta.json")
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return meta, nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("previous snapshot metadata is not a regular file")
	}
	data, err := readSwitchSource(path, info, MaxDiscoveryFileBytes)
	if err != nil {
		return nil, fmt.Errorf("read previous snapshot metadata: %w", err)
	}
	var previous map[string]json.RawMessage
	if err := json.Unmarshal(data, &previous); err != nil || previous == nil {
		return nil, fmt.Errorf("previous snapshot metadata must contain a JSON object")
	}
	for _, key := range []string{"description", "tags", "notes", "alias", "aliases", "browser", "browser_command", "browser_profile", "browser_profile_dir", "browser_profile_name"} {
		if value, exists := previous[key]; exists {
			meta[key] = value
		}
	}
	return meta, nil
}

func publishBackupSnapshot(stage, destination, previousPath string, expected os.FileInfo, rename func(string, string) error) error {
	current, err := os.Lstat(destination)
	if expected == nil {
		if err == nil {
			return fmt.Errorf("snapshot destination appeared during backup: %w", os.ErrExist)
		}
		if !os.IsNotExist(err) {
			return fmt.Errorf("inspect snapshot destination before publication: %w", err)
		}
	} else {
		if err != nil || !os.SameFile(expected, current) {
			return fmt.Errorf("previous snapshot changed during backup; retry")
		}
		if err := rename(destination, previousPath); err != nil {
			return fmt.Errorf("retain previous snapshot: %w", err)
		}
	}
	if err := rename(stage, destination); err != nil {
		if expected != nil {
			// Never replace an independently recreated target while rolling back.
			if _, currentErr := os.Lstat(destination); !os.IsNotExist(currentErr) {
				return fmt.Errorf("publish snapshot: %v; destination changed; previous snapshot retained at %s", err, previousPath)
			}
			if restoreErr := rename(previousPath, destination); restoreErr != nil {
				return fmt.Errorf("publish snapshot: %v; restore previous snapshot: %v; previous snapshot retained at %s", err, restoreErr, previousPath)
			}
		}
		return fmt.Errorf("publish snapshot: %w", err)
	}
	return nil
}

// HasOriginalBackup reports whether the system-managed `_original` profile exists
// for the given tool.
func (v *Vault) HasOriginalBackup(tool string) (bool, error) {
	profileDir, err := v.safeProfileDir(tool, originalProfileName)
	if err != nil {
		return false, err
	}
	st, err := os.Stat(profileDir)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("stat original profile dir: %w", err)
	}
	if !st.IsDir() {
		return false, fmt.Errorf("original profile path is not a directory: %s", profileDir)
	}
	return true, nil
}

// BackupCurrent creates a timestamped backup of the current auth state.
// Returns the backup profile name (e.g., "_backup_20251217_143022") if created,
// or empty string if there was nothing to back up.
func (v *Vault) BackupCurrent(fileSet AuthFileSet) (string, error) {
	// Only back up when at least one auth file exists.
	if !HasAuthFiles(fileSet) {
		return "", nil
	}

	// Generate timestamped backup name
	timestamp := time.Now().Format("20060102_150405")
	backupName := "_backup_" + timestamp

	if err := v.Backup(fileSet, backupName); err != nil {
		return "", fmt.Errorf("backup current: %w", err)
	}

	return backupName, nil
}

// ResnapshotOutgoing re-captures the live auth files of the currently-active
// profile back into its own vault directory BEFORE a switch overwrites them.
//
// Rationale (Codex/ChatGPT refresh-token rotation): while a profile is active,
// the tool silently rotates its OAuth tokens in place. The vault snapshot taken
// at backup/login time goes stale the moment the first rotation lands. If we
// switch away (clobbering the live file) without re-snapshotting, the stale
// vault copy now holds an already-consumed refresh_token; the NEXT time that
// profile is restored, presenting it trips the IdP's reuse detection and
// revokes the whole token family.
//
// Guards (all skip silently, returning nil):
//   - empty/missing outgoing profile (unknown live state)
//   - system profiles (_original, _backup_*, _auto_backup_* — immutable)
//   - the target profile we are about to switch TO (would be pointless/racey)
//   - no live auth files present
//
// Errors are returned to the caller but are intended to be treated as
// NON-FATAL (a failed re-snapshot must never block a switch).
func (v *Vault) ResnapshotOutgoing(fileSet AuthFileSet, outgoing, target string) error {
	outgoing = strings.TrimSpace(outgoing)
	target = strings.TrimSpace(target)

	if outgoing == "" || outgoing == target {
		return nil
	}
	if IsSystemProfile(outgoing) {
		return nil // immutable safety artifacts; never rewrite
	}
	if !HasAuthFiles(fileSet) {
		return nil // nothing live to capture
	}
	// Claude: a live credentials file that lost its refresh token is the
	// residue of a failed refresh (seen in the #73 field data). Re-snapshotting
	// it would overwrite a possibly still-valid vault copy with a dead one, so
	// leave the vault alone and let the switch proceed.
	if fileSet.Tool == "claude" && claudeLiveCredentialsIncomplete(fileSet) {
		return nil
	}

	// Only re-snapshot if the outgoing profile still actually exists in the
	// vault (don't resurrect a deleted profile).
	profileDir, err := v.safeProfileDir(fileSet.Tool, outgoing)
	if err != nil {
		return err
	}
	if st, err := os.Stat(profileDir); err != nil || !st.IsDir() {
		return nil
	}

	return v.Backup(fileSet, outgoing)
}

// RotateAutoBackups removes old auto-backup profiles to stay within the limit.
// Backups are sorted by timestamp (oldest first) and oldest are deleted.
// A maxBackups of 0 means unlimited (no rotation).
func (v *Vault) RotateAutoBackups(tool string, maxBackups int) error {
	return v.rotateAutoBackups(tool, maxBackups, "")
}

// keep protects the recovery copy needed by an in-progress switch or its
// rollback, even when existing filenames carry future wall-clock timestamps.
func (v *Vault) rotateAutoBackups(tool string, maxBackups int, keep string) error {
	if maxBackups <= 0 {
		return nil // Unlimited
	}

	profiles, err := v.List(tool)
	if err != nil {
		return fmt.Errorf("list profiles: %w", err)
	}

	// Filter to auto-backup profiles only
	var backups []string
	for _, p := range profiles {
		if strings.HasPrefix(p, "_backup_") {
			backups = append(backups, p)
		}
	}

	// Already within limit?
	if len(backups) <= maxBackups {
		return nil
	}

	// Sort by name (which includes timestamp, so oldest first)
	// _backup_20251217_143022 sorts lexicographically by date/time
	sort.Strings(backups)

	// Delete oldest until we're within limit
	toDelete := len(backups) - maxBackups
	deleted := 0
	for _, name := range backups {
		if deleted >= toDelete {
			break
		}
		if name == keep {
			continue
		}
		if err := v.DeleteForce(tool, name); err != nil {
			return fmt.Errorf("delete old backup %s: %w", name, err)
		}
		deleted++
	}

	return nil
}

// BackupOriginal creates the system-managed `_original` profile for a tool if
// needed. This is intended to preserve a user's pre-caam auth state.
//
// Behavior:
// - No-op if `_original` already exists
// - No-op if no current auth files exist
// - No-op if current auth already matches an existing vault profile
// - Otherwise backups current auth as `_original`
//
// It returns true if a backup was created.
func (v *Vault) BackupOriginal(fileSet AuthFileSet) (bool, error) {
	exists, err := v.HasOriginalBackup(fileSet.Tool)
	if err != nil {
		return false, err
	}
	if exists {
		return false, nil
	}

	// Only back up when at least one auth file exists.
	if !HasAuthFiles(fileSet) {
		return false, nil
	}

	var active string
	if fileSet.Tool == "agy" {
		// A display identity after native renewal does not prove that the
		// current grant is preserved in a saved snapshot.
		var observed *AgyAuthStatus
		observed, err = v.ObserveAgyAuth(fileSet)
		if err == nil && observed.MatchBasis == "credential" {
			active = observed.ActiveProfile
		}
	} else {
		active, err = v.ActiveProfile(fileSet)
	}
	if err != nil {
		return false, fmt.Errorf("detect active profile: %w", err)
	}
	if active != "" {
		return false, nil
	}

	if err := v.Backup(fileSet, originalProfileName); err != nil {
		return false, err
	}
	return true, nil
}

// MigrateGeminiVaultDir renames oauth_credentials.json to oauth_creds.json in a
// vault profile directory if the old name exists and the new name does not.
// CAAM previously stored "oauth_credentials.json" but Gemini CLI reads "oauth_creds.json".
// This is a no-op if the directory already has the new name or has no OAuth file.
func MigrateGeminiVaultDir(dir string) error {
	oldName := filepath.Join(dir, "oauth_credentials.json")
	newName := filepath.Join(dir, "oauth_creds.json")
	if _, err := os.Stat(oldName); err != nil {
		if os.IsNotExist(err) {
			return nil // old file doesn't exist, nothing to migrate
		}
		return err // permission or I/O error
	}
	if _, err := os.Stat(newName); err == nil {
		// New file already exists; remove legacy file to avoid confusion.
		_ = os.Remove(oldName)
		return nil
	}
	if err := os.Rename(oldName, newName); err != nil {
		// Handle race: another process may have completed the migration.
		if _, statErr := os.Stat(newName); statErr == nil {
			return nil
		}
		return err
	}
	return nil
}

// ValidateProfileCredentials checks that a profile contains a complete local
// auth source. It never writes files, migrates snapshots, reads a live keychain,
// runs a helper, or contacts a provider. It does not prove remote validity or
// require a known expiry: an opaque access token can still be a usable source.
func (v *Vault) ValidateProfileCredentials(fileSet AuthFileSet, profile string) error {
	profileDir, err := v.safeProfileDir(fileSet.Tool, profile)
	if err != nil {
		return err
	}
	info, err := os.Stat(profileDir)
	if os.IsNotExist(err) {
		return fmt.Errorf("%w: profile %s/%s not found in vault; run 'caam ls %s' to see available profiles", ErrNoCredentials, fileSet.Tool, profile, fileSet.Tool)
	}
	if err != nil {
		return fmt.Errorf("%w: inspect profile %s/%s: %v", ErrInvalidCredentials, fileSet.Tool, profile, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: profile %s/%s is not a directory", ErrInvalidCredentials, fileSet.Tool, profile)
	}
	if err := validateCredentialFiles(fileSet, profileDir); err != nil {
		return fmt.Errorf("profile %s/%s: %w", fileSet.Tool, profile, err)
	}
	return nil
}

// ReadProfileCredential reads the selected, bounded source from a saved
// vault profile. It never consults native files, keychains, isolated profiles or
// ambient credentials, and does not migrate legacy filenames. The returned
// filename is canonical; data contains the captured saved bytes. Method is the
// effective authentication method established from those files, when known.
// Vertex returns its selected method even without settings bytes, because its
// ADC grant is external. Reading for display does not establish activation
// eligibility and never reads that external grant.
func (v *Vault) ReadProfileCredential(fileSet AuthFileSet, profile string) (name, method string, data []byte, err error) {
	profileDir, err := v.safeProfileDir(fileSet.Tool, profile)
	if err != nil {
		return "", "", nil, err
	}
	state, err := readSwitchStateLimited(fileSet, profileDir, MaxDiscoveryFileBytes)
	if err != nil {
		return "", "", nil, err
	}
	if fileSet.Tool == "gemini" && state.authMethod == "vertex-ai" {
		return state.credentialName, state.authMethod, state.credential, nil
	}
	if err := validateSelectionState(fileSet, state); err != nil {
		return "", "", nil, err
	}
	if state.credentialName == "" || len(state.credential) == 0 {
		return "", "", nil, ErrNoCredentials
	}
	return state.credentialName, state.authMethod, state.credential, nil
}

// validateCredentialFiles applies file-set completeness before restore can
// mutate anything. An empty profileDir checks live files (after a caller has
// explicitly handled any keychain mirror). Other providers keep their existing
// file formats; Claude's mixed settings/identity files require content checks.
func validateCredentialFiles(fileSet AuthFileSet, profileDir string) error {
	if profileDir == "" {
		if err := fileSet.checkNativeStore(); err != nil {
			return err
		}
	}
	if fileSet.Tool == "cursor" {
		return validateCursorCredentialFiles(fileSet, profileDir)
	}
	required, optional := false, false
	var missingRequired string
	for _, spec := range fileSet.Files {
		path := spec.Path
		if profileDir != "" {
			path = filepath.Join(profileDir, filepath.Base(spec.Path))
		}
		info, err := os.Stat(path)
		// Validation must recognize the existing Gemini filename without doing
		// Restore's migration or changing a read-only command's snapshot.
		if os.IsNotExist(err) && profileDir != "" && fileSet.Tool == "gemini" && filepath.Base(path) == "oauth_creds.json" {
			path = filepath.Join(profileDir, "oauth_credentials.json")
			info, err = os.Stat(path)
		}
		if os.IsNotExist(err) {
			if spec.Required && missingRequired == "" {
				missingRequired = path
			}
			continue
		}
		if err != nil {
			return fmt.Errorf("%w: inspect %s: %v", ErrInvalidCredentials, path, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%w: %s is not a regular file", ErrInvalidCredentials, path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("%w: read %s: %v", ErrInvalidCredentials, path, err)
		}
		hasAuth := len(strings.TrimSpace(string(data))) > 0
		if fileSet.Tool == "claude" {
			hasAuth, err = ClaudeCredentialMaterial(data, filepath.Base(spec.Path))
			if err != nil {
				return fmt.Errorf("%w: %s: %v", ErrInvalidCredentials, path, err)
			}
			// An explicitly empty primary auth artifact must not be rescued by
			// an unrelated settings/helper file the CLI might never consult.
			if !hasAuth && (filepath.Base(spec.Path) == claudeCredentialsFile || filepath.Base(spec.Path) == "auth.json") {
				return fmt.Errorf("%w: %s contains no access credential", ErrNoCredentials, path)
			}
		}
		if !hasAuth {
			if spec.Required && missingRequired == "" {
				missingRequired = path
			}
			continue
		}
		if spec.Required {
			required = true
		} else {
			optional = true
		}
	}
	if missingRequired != "" && !(fileSet.AllowOptionalOnly && !required && optional) {
		return fmt.Errorf("%w: required auth source missing: %s", ErrNoCredentials, missingRequired)
	}
	if !required && !optional {
		return fmt.Errorf("%w: no complete %s auth source", ErrNoCredentials, fileSet.Tool)
	}
	return nil
}

// CursorCredentialMaterial checks the file-backed Cursor credential shape.
// Its refreshToken is a session alias, not an independent login source. Opaque
// access tokens are accepted without claiming a known expiry or provider proof.
func CursorCredentialMaterial(data []byte) (bool, error) {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(data, &root); err != nil || root == nil {
		return false, fmt.Errorf("expected a JSON object")
	}
	// Optional credential slots may be null in native JSON. They carry no
	// credential but must not invalidate the other nonempty slot.
	for _, key := range []string{"accessToken", "apiKey"} {
		if strings.TrimSpace(string(root[key])) == "null" {
			delete(root, key)
		}
	}
	return nonemptyCredentialString(root, "accessToken", "apiKey")
}

// CursorConfigAuthInfo recognizes Cursor's metadata-only native-keychain
// layout. It is a fallback only when the credential file is genuinely absent;
// settings, model selections, and empty authInfo objects are not login evidence.
func CursorConfigAuthInfo(data []byte) (bool, error) {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(data, &root); err != nil || root == nil {
		return false, fmt.Errorf("expected a JSON object")
	}
	raw, exists := root["authInfo"]
	if !exists {
		return false, nil
	}
	var info map[string]json.RawMessage
	if err := json.Unmarshal(raw, &info); err != nil {
		return false, fmt.Errorf("authInfo must be an object")
	}
	return len(info) > 0, nil
}

// ValidateCursorAuthFile validates a canonical credential without consulting
// metadata or another account. Only a genuinely absent path returns a filesystem
// not-exist error; a dangling symlink, unreadable file, or nonregular source is
// invalid and must not trigger fallback. Regular adoption symlinks are supported.
func ValidateCursorAuthFile(path string) error {
	data, err := readCursorAuthSource(path)
	if err != nil {
		return err
	}
	hasAuth, err := CursorCredentialMaterial(data)
	if err != nil {
		return fmt.Errorf("%w: %s: %v", ErrInvalidCredentials, path, err)
	}
	if !hasAuth {
		return fmt.Errorf("%w: %s contains no accessToken or apiKey", ErrNoCredentials, path)
	}
	return nil
}

func readCursorAuthSource(path string) ([]byte, error) {
	if _, err := os.Lstat(path); err != nil {
		if os.IsNotExist(err) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: inspect %s: %v", ErrInvalidCredentials, path, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("%w: inspect %s: %v", ErrInvalidCredentials, path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrInvalidCredentials, path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: read %s: %v", ErrInvalidCredentials, path, err)
	}
	return data, nil
}

func validateCursorCredentialFiles(fileSet AuthFileSet, profileDir string) error {
	pathFor := func(spec AuthFileSpec) string {
		if profileDir != "" {
			return filepath.Join(profileDir, filepath.Base(spec.Path))
		}
		return spec.Path
	}
	// auth.json is authoritative even when stale cli-config metadata exists.
	for _, spec := range fileSet.Files {
		if filepath.Base(spec.Path) == "auth.json" {
			if err := ValidateCursorAuthFile(pathFor(spec)); !os.IsNotExist(err) {
				return err
			}
		}
	}
	for _, spec := range fileSet.Files {
		if filepath.Base(spec.Path) != "cli-config.json" {
			continue
		}
		data, err := readCursorAuthSource(pathFor(spec))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		hasAuth, err := CursorConfigAuthInfo(data)
		if err != nil {
			return fmt.Errorf("%w: %s: %v", ErrInvalidCredentials, pathFor(spec), err)
		}
		if hasAuth {
			return nil
		}
	}
	return fmt.Errorf("%w: no complete Cursor auth source", ErrNoCredentials)
}

// ClaudeCredentialMaterial distinguishes an installed authentication source
// from account labels and workflow policy. Keep this list tied to supported
// Claude file formats; arbitrary fields named "token" are not evidence of auth.
// It inspects only the supplied bytes and never reads configuration or executes
// a credential helper.
func ClaudeCredentialMaterial(data []byte, filename string) (bool, error) {
	if data == nil {
		return false, nil
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(data, &root); err != nil || root == nil {
		return false, fmt.Errorf("expected a JSON object")
	}
	switch filename {
	case claudeCredentialsFile:
		raw, exists := root["claudeAiOauth"]
		if !exists {
			return false, nil
		}
		var oauth map[string]json.RawMessage
		if err := json.Unmarshal(raw, &oauth); err != nil || oauth == nil {
			return false, fmt.Errorf("claudeAiOauth must be an object")
		}
		if _, err := nonemptyCredentialString(oauth, "refreshToken"); err != nil {
			return false, err
		}
		if raw, exists := oauth["expiresAt"]; exists {
			var expiry float64
			if string(raw) == "null" || json.Unmarshal(raw, &expiry) != nil || expiry < 0 || expiry >= float64(1<<63-1) {
				return false, fmt.Errorf("expiresAt must be a nonnegative Unix timestamp in milliseconds")
			}
		}
		return nonemptyCredentialString(oauth, "accessToken")
	case claudeSettingsFile:
		return nonemptyCredentialString(root, "oauthToken", "sessionKey", "apiKey", "api_key", "primaryApiKey")
	case "auth.json":
		return nonemptyCredentialString(root, "access_token", "accessToken", "apiKey", "api_key")
	case "settings.json":
		hasAuth, err := nonemptyCredentialString(root, "apiKeyHelper", "apiKey", "api_key")
		if err != nil {
			return false, err
		}
		if raw, exists := root["env"]; exists {
			var env map[string]json.RawMessage
			if err := json.Unmarshal(raw, &env); err != nil || env == nil {
				return false, fmt.Errorf("env must be an object")
			}
			envAuth, err := nonemptyCredentialString(env, "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN")
			if err != nil {
				return false, err
			}
			hasAuth = hasAuth || envAuth
		}
		return hasAuth, nil
	case "config.json":
		return nonemptyCredentialString(root, claudeDesktopTokenKeys...)
	default:
		return false, nil
	}
}

func nonemptyCredentialString(obj map[string]json.RawMessage, keys ...string) (bool, error) {
	found := false
	for _, key := range keys {
		raw, exists := obj[key]
		if !exists {
			continue
		}
		var value string
		if string(raw) == "null" || json.Unmarshal(raw, &value) != nil {
			return false, fmt.Errorf("%s must be a string", key)
		}
		found = found || strings.TrimSpace(value) != ""
	}
	return found, nil
}

// Restore copies backed-up auth files to their original locations.
func (v *Vault) Restore(fileSet AuthFileSet, profile string) error {
	switchMu.Lock()
	defer switchMu.Unlock()
	release, err := v.lockMutation()
	if err != nil {
		return err
	}
	defer release()
	return v.restoreWithClaudeIdentity(fileSet, profile, nil)
}

func (v *Vault) restoreWithClaudeIdentity(fileSet AuthFileSet, profile string, selected *switchState) error {
	if err := fileSet.checkNativeStore(); err != nil {
		return err
	}
	var expectedLive *LiveAuthSnapshot
	if selected != nil {
		expectedLive = selected.expectedLive
	}
	// Fail before settings are scrubbed, the live keychain is mirrored, or a
	// partial snapshot is copied. A failed activation must preserve the login.
	if err := v.ValidateProfileCredentials(fileSet, profile); err != nil {
		return err
	}
	profileDir, err := v.safeProfileDir(fileSet.Tool, profile)
	if err != nil {
		return err
	}
	var liveClaude *switchState
	var selectedIdentity *claudeProfileIdentitySnapshot
	if fileSet.Tool == "claude" {
		incoming, err := readSwitchState(fileSet, profileDir)
		if err != nil {
			return err
		}
		if incoming.credentialName == claudeCredentialsFile {
			selectedIdentity, err = captureClaudeProfileIdentity(profileDir)
			if err != nil {
				return err
			}
			defer selectedIdentity.directory.Close()
		}
		if selected != nil {
			if !sameSwitchFiles(selected.files, incoming.files) {
				return fmt.Errorf("incoming Claude profile changed after identity verification")
			}
			incoming.setClaudeIdentity(selected.claudeIdentity)
		} else if _, err := v.verifyClaudeState(fileSet, profileDir, &incoming); err != nil {
			return err
		}
		if selectedIdentity != nil {
			if err := selectedIdentity.check(true); err != nil {
				return err
			}
			expected, err := readStoredClaudeBinding(profileDir)
			if err != nil || expected != nil && (incoming.claudeIdentity == nil ||
				!identity.ClaudeSameAccount(&expected.Identity, &incoming.claudeIdentity.Identity)) {
				return fmt.Errorf("%w: selected Claude ownership changed before activation", ErrInvalidCredentials)
			}
		}
		selected = &incoming
		live, err := readSwitchState(fileSet, "")
		if err != nil {
			return err
		}
		if expectedLive != nil {
			if err := expectedLive.checkCaptured(fileSet, live); err != nil {
				return err
			}
			live.expectedLive = expectedLive
		}
		if err := checkClaudeCredentialIdentityAgreement(incoming, live); err != nil {
			return err
		}
		if live.claudeIdentity == nil {
			live.setClaudeIdentity(incoming.claudeIdentity)
		}
		if _, err := v.verifyClaudeState(fileSet, "", &live); err != nil {
			return err
		}
		if incoming.claudeIdentity == nil {
			incoming.setClaudeIdentity(live.claudeIdentity)
		}
		if live.sameAccount(incoming) && live.complete && !live.freshness.IsZero() &&
			!incoming.freshness.IsZero() && live.freshness.After(incoming.freshness) {
			current, err := readSwitchState(fileSet, profileDir)
			if err != nil || !sameSwitchFiles(incoming.files, current.files) {
				return fmt.Errorf("incoming Claude profile changed during identity verification")
			}
			if err := selectedIdentity.check(true); err != nil {
				return err
			}
			if err := v.persistClaudeKeptIdentity(fileSet, profileDir, incoming, live); err != nil {
				return err
			}
			return checkClaudeActivation(fileSet, live)
		}
		liveClaude = &live
	}

	// Publish the captured grant while rechecking its local renewal receipt.
	// Gemini also replaces the complete selected file set, including absences,
	// so a leftover selector cannot keep the outgoing account active.
	if fileSet.Tool == "gemini" || fileSet.Tool == "codex" {
		incoming, err := readSwitchStateLimited(fileSet, profileDir, MaxDiscoveryFileBytes)
		if err != nil {
			return err
		}
		if selected != nil && !sameSwitchFiles(selected.files, incoming.files) {
			return fmt.Errorf("incoming %s profile changed before activation", fileSet.Tool)
		}
		if expectedLive == nil {
			expectedLive, err = CaptureLiveAuth(fileSet)
			if err != nil {
				return err
			}
		}
		if fileSet.Tool == "codex" {
			live := expectedLive.state
			if live.sameAccount(incoming) && !live.freshness.IsZero() &&
				!incoming.freshness.IsZero() && live.freshness.After(incoming.freshness) {
				if err := v.checkSelectedRenewalState(live); err != nil {
					return err
				}
				return expectedLive.CheckUnchanged(fileSet)
			}
		}
		if err := v.checkSelectedRenewalState(incoming); err != nil {
			return err
		}
		if fileSet.Tool == "gemini" {
			if err := MigrateGeminiVaultDir(profileDir); err != nil {
				return fmt.Errorf("vault migration (oauth_credentials.json -> oauth_creds.json): %w", err)
			}
		}
		target, err := switchTargetSnapshot(fileSet, expectedLive.state, incoming)
		if err != nil {
			return err
		}
		return v.publishSelectedSwitch(fileSet, expectedLive, target, func() error {
			return v.checkRecoveryProfile(fileSet, profile, incoming)
		})
	}

	settingsPlans, err := prepareClaudeSettingsRestoreIdentity(fileSet, profileDir, selected, liveClaude)
	if err != nil {
		return err
	}

	// Verification and settings preparation can take time. Refuse a changed
	// native generation before the first restore write; never adopt a fresh
	// read as a replacement for the caller's expected capture.
	if expectedLive != nil {
		if err := expectedLive.CheckUnchanged(fileSet); err != nil {
			return err
		}
		if liveClaude != nil {
			// Mirroring intentionally changes raw disk presence/serialization.
			// The selected-credential guard below still checks the captured
			// authority and settings after that controlled publication.
			liveClaude.expectedLive = nil
		}
	}
	// Mirror the login keychain onto disk first: on macOS it, not the file, is
	// what the freshness guard below must compare the snapshot against, and a
	// keychain caam cannot read is one it cannot write either — better to stop
	// than to report a switch that did not happen (issue #98).
	if err := pullClaudeKeychain(fileSet); err != nil {
		return err
	}
	if err := pullAgyKeychain(fileSet); err != nil {
		return err
	}

	// Apply validated settings before credential swaps. This also handles a
	// target with no settings snapshot, removing outgoing auth but not policy.
	if liveClaude != nil {
		if err := liveClaude.checkUnchanged(fileSet); err != nil {
			return err
		}
	}
	if selectedIdentity != nil {
		if err := selectedIdentity.check(true); err != nil {
			return err
		}
	}
	for _, spec := range fileSet.Files {
		if plan, ok := settingsPlans[spec.Path]; ok {
			if err := plan.update.Apply(); err != nil {
				return fmt.Errorf("restore %s: %w", spec.Path, err)
			}
		}
	}

	restored := 0
	requiredFound := false
	optionalFound := false
	var missingRequired []string
	for _, spec := range fileSet.Files {
		filename := filepath.Base(spec.Path)
		srcPath := filepath.Join(profileDir, filename)
		if plan, ok := settingsPlans[spec.Path]; ok {
			if plan.hasAuth {
				restored++
				if spec.Required {
					requiredFound = true
				} else {
					optionalFound = true
				}
			}
			continue
		}

		// Check if backup exists
		if _, err := os.Stat(srcPath); os.IsNotExist(err) {
			if spec.Required {
				missingRequired = append(missingRequired, srcPath)
			}
			continue // Skip optional files
		}

		// Claude Desktop config: MERGE the snapshot's oauth:tokenCache* fields
		// into the live desktop config (replacing any stale cache) while leaving
		// unrelated desktop settings intact, so switching the CAAM profile also
		// swaps the account the desktop cache would otherwise reassert (PR #44).
		if isClaudeDesktopConfig(fileSet.Tool, spec.Path) {
			if err := restoreClaudeDesktopTokenCache(srcPath, spec.Path); err != nil {
				return err
			}
			restored++
			optionalFound = true
			continue
		}

		// Ensure parent directory exists
		if err := os.MkdirAll(filepath.Dir(spec.Path), 0700); err != nil {
			return fmt.Errorf("create parent dir for %s: %w", spec.Path, err)
		}

		// Claude twin of the captured Codex freshness guard above (issue #73). Claude
		// Code rotates both tokens in place while a profile is active; if the
		// LIVE credentials belong to the SAME account as this snapshot and are
		// strictly fresher, restoring the snapshot would replace working tokens
		// with an expired access token and an already-consumed refresh token
		// (Anthropic then forces an interactive /login). Keep the live file.
		if fileSet.Tool == "claude" && filename == claudeCredentialsFile &&
			v.claudeLiveIsNewer(spec.Path, srcPath) {
			restored++
			if spec.Required {
				requiredFound = true
			} else {
				optionalFound = true
			}
			continue
		}

		// Copy from vault to original location
		if err := copyFileWithGuard(srcPath, spec.Path, fileSet.checkNativeStore); err != nil {
			return fmt.Errorf("restore %s: %w", spec.Path, err)
		}
		restored++
		if spec.Required {
			requiredFound = true
		} else {
			optionalFound = true
		}
	}

	if restored == 0 {
		return fmt.Errorf("no auth files restored for %s/%s", fileSet.Tool, profile)
	}
	if len(missingRequired) > 0 {
		if !(fileSet.AllowOptionalOnly && !requiredFound && optionalFound) {
			return fmt.Errorf("required backup not found: %s", missingRequired[0])
		}
	}

	// The restored file only becomes the account Claude Code uses once it is
	// back in the login keychain (issue #98).
	if err := pushClaudeKeychain(fileSet); err != nil {
		return err
	}
	// On macOS, desktop agy reads its OAuth token from the login keychain (issue #140).
	if err := pushAgyKeychain(fileSet); err != nil {
		return err
	}
	if selected != nil {
		if err := checkClaudeActivation(fileSet, *selected); err != nil {
			return err
		}
	}

	return nil
}

// List returns all administrative profiles stored for a tool, including hidden
// names and system recovery snapshots, but never private transaction entries.
func (v *Vault) List(tool string) ([]string, error) {
	toolDir, err := v.safeToolDir(tool)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(toolDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}

	var profiles []string
	for _, e := range entries {
		if e.IsDir() && !IsPrivateVaultEntry(e.Name()) {
			profiles = append(profiles, e.Name())
		}
	}
	return profiles, nil
}

// ListCandidates returns the profiles available for automatic account selection.
// Use List when an operator needs to inspect or explicitly restore a hidden
// profile or system recovery snapshot.
func (v *Vault) ListCandidates(tool string) ([]string, error) {
	profiles, err := v.List(tool)
	if err != nil {
		return nil, err
	}
	var candidates []string
	for _, profile := range profiles {
		if IsAutoSelectableProfile(profile) {
			candidates = append(candidates, profile)
		}
	}
	return candidates, nil
}

// ListAll returns all profiles for all tools.
func (v *Vault) ListAll() (map[string][]string, error) {
	result := make(map[string][]string)

	entries, err := os.ReadDir(v.basePath)
	if err != nil {
		if os.IsNotExist(err) {
			return result, nil
		}
		return nil, err
	}

	for _, e := range entries {
		if e.IsDir() && !IsPrivateVaultEntry(e.Name()) {
			profiles, err := v.List(e.Name())
			if err != nil {
				continue
			}
			result[e.Name()] = profiles
		}
	}

	return result, nil
}

// Delete removes a profile from the vault.
func (v *Vault) Delete(tool, profile string) error {
	if IsSystemProfile(profile) {
		return fmt.Errorf("%w: refusing to delete %s/%s without force", errProtectedSystemProfile, tool, profile)
	}
	return v.DeleteForce(tool, profile)
}

// DeleteForce removes a profile from the vault, including system profiles.
// Prefer Delete unless the caller has an explicit reason to remove protected
// profiles.
func (v *Vault) DeleteForce(tool, profile string) error {
	profileDir, err := v.safeProfileDir(tool, profile)
	if err != nil {
		return err
	}
	return os.RemoveAll(profileDir)
}

// CopyProfile creates a copy of a profile with a new name.
// This is a non-destructive operation: the source profile remains unchanged.
// Returns an error if the source doesn't exist or the destination already exists.
func (v *Vault) CopyProfile(tool, srcProfile, dstProfile string) error {
	srcDir, err := v.safeProfileDir(tool, srcProfile)
	if err != nil {
		return fmt.Errorf("invalid source profile: %w", err)
	}
	dstDir, err := v.safeProfileDir(tool, dstProfile)
	if err != nil {
		return fmt.Errorf("invalid destination profile: %w", err)
	}

	// Verify source exists
	if _, err := os.Stat(srcDir); os.IsNotExist(err) {
		return fmt.Errorf("source profile %s/%s not found", tool, srcProfile)
	}

	// Verify destination doesn't exist
	if _, err := os.Stat(dstDir); err == nil {
		return fmt.Errorf("destination profile %s/%s already exists", tool, dstProfile)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("check destination: %w", err)
	}

	// Create destination directory
	if err := os.MkdirAll(dstDir, 0700); err != nil {
		return fmt.Errorf("create destination dir: %w", err)
	}

	// Copy all files from source to destination
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		os.RemoveAll(dstDir) // Cleanup on failure
		return fmt.Errorf("read source dir: %w", err)
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue // Skip subdirectories
		}

		srcPath := filepath.Join(srcDir, entry.Name())
		dstPath := filepath.Join(dstDir, entry.Name())

		if err := copyFile(srcPath, dstPath); err != nil {
			os.RemoveAll(dstDir) // Cleanup on failure
			return fmt.Errorf("copy %s: %w", entry.Name(), err)
		}
	}

	// Update meta.json with new profile name
	metaPath := filepath.Join(dstDir, "meta.json")
	if _, err := os.Stat(metaPath); err == nil {
		// Read and update meta.json
		data, err := os.ReadFile(metaPath)
		if err == nil {
			var meta map[string]interface{}
			if json.Unmarshal(data, &meta) == nil {
				meta["profile"] = dstProfile
				meta["copied_from"] = srcProfile
				meta["copied_at"] = time.Now().Format(time.RFC3339)
				if updated, err := json.MarshalIndent(meta, "", "  "); err == nil {
					// Atomic write for meta.json
					tmpPath := metaPath + ".tmp"
					if err := os.WriteFile(tmpPath, updated, 0600); err == nil {
						os.Rename(tmpPath, metaPath)
					}
				}
			}
		}
	}

	return nil
}

// ActiveProfile returns which profile is currently active (if any).
// It compares the current auth files with vault backups using stable identity
// hashing. For tools like Claude and Codex, only identity-bearing fields are
// hashed so that volatile metadata (e.g., changelogLastFetched, numStartups)
// does not break profile detection.
func (v *Vault) ActiveProfile(fileSet AuthFileSet) (string, error) {
	if fileSet.Tool == "agy" {
		// Native renewal changes token bytes. Read-only display can use the
		// selected credential's unambiguous embedded account identity.
		status, err := v.ObserveAgyAuth(fileSet)
		return status.ActiveProfile, err
	}
	if fileSet.Tool == "gemini" {
		// settings.json is a required historical artifact but can contain
		// identical preferences for two completely different accounts.
		return v.CurrentProfile(fileSet)
	}
	if err := fileSet.checkNativeStore(); err != nil {
		return "", err
	}
	if fileSet.Tool == "claude" {
		live, err := readSwitchState(fileSet, "")
		if err != nil {
			return "", err
		}
		if live.credentialName == claudeCredentialsFile {
			return v.currentProfile(fileSet, live)
		}
	}
	// Best-effort: on macOS the live token is in the keychain, so without the
	// mirror the hash comparison below has nothing to compare (issue #98).
	// A refused keychain leaves detection where it was before the bridge.
	_ = pullClaudeKeychain(fileSet)
	_ = pullAgyKeychain(fileSet)
	if (fileSet.Tool == "claude" || fileSet.Tool == "cursor") && validateCredentialFiles(fileSet, "") != nil {
		return "", nil
	}

	profiles, err := v.List(fileSet.Tool)
	if err != nil {
		return "", err
	}

	// Hash the current auth files using stable identity extraction.
	// Prefer required files for matching; optional files can change frequently
	// (e.g., settings/session files) and should not break profile detection.
	currentHashes := make(map[string]string)
	optionalHashes := make(map[string]string)
	matchingFiles := fileSet.Files
	cursorAuthMissing := false
	if fileSet.Tool == "cursor" {
		for _, spec := range fileSet.Files {
			if filepath.Base(spec.Path) != "auth.json" {
				continue
			}
			if _, err := os.Stat(spec.Path); os.IsNotExist(err) {
				cursorAuthMissing = true
			} else {
				// File-backed Cursor credentials identify the login on their own.
				// cli-config.json and settings.json change during normal CLI use
				// and must not hide an otherwise matching active profile (#118).
				// Require this file only for matching, preserving config-only
				// keychain backups. An unreadable auth file must not fall back
				// to matching shared settings.
				spec.Required = true
				matchingFiles = []AuthFileSpec{spec}
			}
			break
		}
	}
	requiredFound := false
	for _, spec := range matchingFiles {
		// A Claude Desktop config with no token cache carries no identity; skip it
		// so unrelated desktop settings never drive profile detection (PR #44).
		if isClaudeDesktopConfig(fileSet.Tool, spec.Path) {
			if _, ok, err := claudeDesktopTokenCache(spec.Path); err != nil || !ok {
				continue
			}
		}
		if isClaudeSettingsDocument(fileSet.Tool, spec.Path) && !hasClaudeUserSettingsAuth(spec.Path) {
			continue
		}
		if _, err := os.Stat(spec.Path); os.IsNotExist(err) {
			continue
		}
		hash, err := stableFileHash(fileSet.Tool, spec.Path)
		if err != nil {
			continue
		}
		base := filepath.Base(spec.Path)
		if spec.Required {
			requiredFound = true
			currentHashes[base] = hash
			continue
		}
		optionalHashes[base] = hash
	}

	if !requiredFound {
		if fileSet.AllowOptionalOnly {
			currentHashes = optionalHashes
		}
	}

	if len(currentHashes) == 0 {
		return "", nil // No relevant auth files present
	}

	// Compare with each profile.
	// Prefer user-named profiles over system profiles (_backup_*, _original,
	// _auto_backup_*). System profiles can share the same identity as a named
	// profile (same account re-authenticated), and because they sort
	// alphabetically before most user names (underscore < lowercase letters),
	// they would otherwise shadow the intended named profile.
	var systemMatch string
	for _, profile := range profiles {
		profileDir := v.ProfilePath(fileSet.Tool, profile)
		if (fileSet.Tool == "claude" || fileSet.Tool == "cursor") && v.ValidateProfileCredentials(fileSet, profile) != nil {
			continue
		}
		if cursorAuthMissing {
			// A file-backed login is no longer active when its credentials
			// disappear, even if its old cli-config.json still matches. Only
			// config-only snapshots can use the keychain fallback.
			if _, err := os.Stat(filepath.Join(profileDir, "auth.json")); !os.IsNotExist(err) {
				continue
			}
		}
		matches := true

		for filename, currentHash := range currentHashes {
			backupPath := filepath.Join(profileDir, filename)
			backupHash, err := stableFileHash(fileSet.Tool, backupPath)
			if err != nil {
				matches = false
				break
			}
			if currentHash != backupHash {
				matches = false
				break
			}
		}

		if matches {
			if !IsSystemProfile(profile) {
				return profile, nil // Prefer user-named profiles
			}
			if systemMatch == "" {
				systemMatch = profile // Remember first system match as fallback
			}
		}
	}

	// Claude rotates both OAuth tokens in place while a profile is active, so
	// the token hash above stops matching the profile's own snapshot after the
	// first refresh. Fall back to the account identity carried by
	// ~/.claude.json (and recorded in meta.json at backup time) — issue #73.
	if fileSet.Tool == "claude" {
		identityMatch := v.claudeActiveProfileByIdentity(fileSet, profiles)
		if identityMatch != "" && !IsSystemProfile(identityMatch) {
			return identityMatch, nil
		}
		if systemMatch == "" {
			systemMatch = identityMatch
		}
	}

	return systemMatch, nil
}

// HasAuthFiles checks if the tool currently has auth files present.
func HasAuthFiles(fileSet AuthFileSet) bool {
	if fileSet.checkNativeStore() != nil {
		return false
	}
	// Best-effort mirror: a macOS Claude/agy login lives in the keychain, and
	// reporting "not logged in" for it would send callers down the login path
	// (issues #98, #140).
	_ = pullClaudeKeychain(fileSet)
	_ = pullAgyKeychain(fileSet)
	if fileSet.Tool == "claude" || fileSet.Tool == "cursor" {
		return validateCredentialFiles(fileSet, "") == nil
	}

	optionalFound := false
	for _, spec := range fileSet.Files {
		if isClaudeSettingsDocument(fileSet.Tool, spec.Path) {
			hasAuth := hasClaudeUserSettingsAuth(spec.Path)
			if spec.Required && hasAuth {
				return true
			}
			optionalFound = optionalFound || hasAuth
			continue
		}
		// The Claude Desktop config only counts as auth when it holds a token
		// cache (the file also exists for token-less desktop installs).
		if isClaudeDesktopConfig(fileSet.Tool, spec.Path) {
			if _, ok, err := claudeDesktopTokenCache(spec.Path); err == nil && ok {
				optionalFound = true
			}
			continue
		}
		if _, err := os.Stat(spec.Path); err == nil {
			if spec.Required {
				return true
			}
			optionalFound = true
		}
	}
	if fileSet.AllowOptionalOnly && optionalFound {
		return true
	}
	return false
}

// ClearAuthFiles removes all auth files for a tool (logout).
func ClearAuthFiles(fileSet AuthFileSet) error {
	if err := fileSet.checkNativeStore(); err != nil {
		return err
	}
	if err := clearClaudeUserSettings(fileSet); err != nil {
		return err
	}
	return clearAuthFilesAfterSettings(fileSet)
}

// Mixed Claude settings must already have been scrubbed or recovered. Keep
// this phase separate so enrollment recovery does not scrub restored policy a
// second time. As in ordinary logout, a later raw-file/keychain failure can
// leave a partial clear; this is not a transaction with the settings batch.
func clearAuthFilesAfterSettings(fileSet AuthFileSet) error {
	for _, spec := range fileSet.Files {
		if isClaudeSettingsDocument(fileSet.Tool, spec.Path) {
			continue // Auth was scrubbed above; keep live workflow policy.
		}
		// For the Claude Desktop config, scrub only the oauth:tokenCache* keys so
		// logout does not destroy the user's unrelated desktop settings (PR #44).
		if isClaudeDesktopConfig(fileSet.Tool, spec.Path) {
			if err := scrubClaudeDesktopTokenCache(spec.Path); err != nil {
				return err
			}
			continue
		}
		if err := os.Remove(spec.Path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove %s: %w", spec.Path, err)
		}
	}

	// Removing the mirror is not a logout while the keychain still holds the
	// token the CLI prefers (issues #98, #140).
	if err := clearClaudeKeychain(fileSet); err != nil {
		return err
	}
	return clearAgyKeychain(fileSet)
}

// --- Claude Desktop OAuth token cache (macOS) -------------------------------
//
// Recent Claude Code builds on macOS can refresh ~/.claude.json from Claude
// Desktop's encrypted OAuth token cache at
// ~/Library/Application Support/Claude/config.json. If caam swaps only the
// dotfiles, that cache silently reasserts the previous account on the next
// launch (reported in PR #44). caam therefore tracks ONLY the oauth cache
// fields: it captures them on backup, merges them back on restore, and scrubs
// only them on clear — never touching the unrelated Claude Desktop settings
// stored in the same file. The values are opaque encrypted blobs; caam moves
// them verbatim, which is valid for the same-machine backup/restore it performs.
const (
	claudeDesktopTokenKey   = "oauth:tokenCache"
	claudeDesktopTokenKeyV2 = "oauth:tokenCacheV2"
)

var claudeDesktopTokenKeys = []string{claudeDesktopTokenKey, claudeDesktopTokenKeyV2}

// --- Claude Code user settings (~/.claude/settings.json) ---------------------
//
// Shared policy and profile authentication follow internal/claudesettings for
// restore, backup, logout and identity detection (issues #55 and #115).

// isClaudeUserSettings reports whether spec.Path is Claude Code's user
// settings file (~/.claude/settings.json), which needs key-scoped merge
// handling on restore rather than a whole-file copy.
func isClaudeUserSettings(tool, path string) bool {
	return tool == "claude" && filepath.Base(path) == "settings.json"
}

// isClaudeDesktopConfig reports whether spec.Path is the macOS Claude Desktop
// config.json, which needs field-scoped handling rather than whole-file copy.
func isClaudeDesktopConfig(tool, path string) bool {
	return tool == "claude" &&
		filepath.Base(path) == "config.json" &&
		strings.Contains(filepath.ToSlash(path), "/Library/Application Support/Claude/")
}

// claudeDesktopTokenCache reads path and returns just its oauth:tokenCache*
// fields. ok is false when the file is absent or carries no token cache.
func claudeDesktopTokenCache(path string) (fields map[string]interface{}, ok bool, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("read Claude desktop config: %w", err)
	}
	var root map[string]interface{}
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, false, fmt.Errorf("parse Claude desktop config %s: %w", path, err)
	}
	fields = map[string]interface{}{}
	for _, k := range claudeDesktopTokenKeys {
		if v, exists := root[k]; exists {
			fields[k] = v
		}
	}
	return fields, len(fields) > 0, nil
}

// restoreClaudeDesktopTokenCache merges the token-cache fields captured in the
// vault snapshot (vaultPath) into the live desktop config (livePath), replacing
// any stale cache and preserving every other setting. The live file is created
// if it does not yet exist.
func restoreClaudeDesktopTokenCache(vaultPath, livePath string) error {
	fields, ok, err := claudeDesktopTokenCache(vaultPath)
	if err != nil {
		return err
	}
	if !ok {
		return nil // snapshot has nothing to restore
	}
	live := map[string]interface{}{}
	if data, rerr := os.ReadFile(livePath); rerr == nil {
		if uerr := json.Unmarshal(data, &live); uerr != nil {
			return fmt.Errorf("parse live Claude desktop config %s: %w", livePath, uerr)
		}
	} else if !os.IsNotExist(rerr) {
		return fmt.Errorf("read live Claude desktop config: %w", rerr)
	}
	// Drop any stale cache, then apply the snapshot's fields.
	for _, k := range claudeDesktopTokenKeys {
		delete(live, k)
	}
	for k, v := range fields {
		live[k] = v
	}
	if err := os.MkdirAll(filepath.Dir(livePath), 0700); err != nil {
		return fmt.Errorf("create Claude desktop config dir: %w", err)
	}
	if err := writeJSONFileAtomic(livePath, live, 0600); err != nil {
		return fmt.Errorf("write Claude desktop config: %w", err)
	}
	return nil
}

// scrubClaudeDesktopTokenCache deletes only the oauth:tokenCache* keys from the
// live desktop config, leaving all other settings intact. A missing file or a
// file with no token cache is a no-op.
func scrubClaudeDesktopTokenCache(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read Claude desktop config: %w", err)
	}
	var root map[string]interface{}
	if err := json.Unmarshal(data, &root); err != nil {
		return fmt.Errorf("parse Claude desktop config %s: %w", path, err)
	}
	changed := false
	for _, k := range claudeDesktopTokenKeys {
		if _, ok := root[k]; ok {
			delete(root, k)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	if err := writeJSONFileAtomic(path, root, 0600); err != nil {
		return fmt.Errorf("write Claude desktop config: %w", err)
	}
	return nil
}

// hashClaudeDesktopConfig hashes ONLY the oauth:tokenCache* fields, so unrelated
// desktop settings never perturb active-profile detection.
func hashClaudeDesktopConfig(path string) (string, error) {
	fields, ok, err := claudeDesktopTokenCache(path)
	if err != nil {
		return "", err
	}
	if !ok {
		h := sha256.New()
		h.Write([]byte("claude:desktop:no-token"))
		return hex.EncodeToString(h.Sum(nil)), nil
	}
	canonical, err := json.Marshal(fields)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte("claude:desktop:"))
	h.Write(canonical)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// writeJSONFileAtomic marshals v (indented) and writes it to path atomically.
func writeJSONFileAtomic(path string, v interface{}, perm os.FileMode) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, filepath.Base(path)+".tmp.*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(perm); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Helper functions

func copyFile(src, dst string) error {
	return copyFileWithGuard(src, dst, nil)
}

func copyFileWithGuard(src, dst string, guard func() error) error {
	// Ensure parent directory exists
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}

	srcFile, err := os.Open(src)
	if err != nil {
		return err
	}
	defer srcFile.Close()

	// Create temp file for atomic write using CreateTemp to avoid races
	// Pattern: filename.tmp.RANDOM
	dstFile, err := os.CreateTemp(dir, filepath.Base(dst)+".tmp.*")
	if err != nil {
		return err
	}
	tmpPath := dstFile.Name()

	// Ensure cleanup of temp file if something goes wrong.
	// If rename succeeds, this removal will fail (which is fine).
	defer os.Remove(tmpPath)

	if _, err := io.Copy(dstFile, srcFile); err != nil {
		dstFile.Close()
		return err
	}

	// Enforce 0600 permissions for all auth files
	if err := dstFile.Chmod(0600); err != nil {
		dstFile.Close()
		return err
	}

	if err := dstFile.Sync(); err != nil {
		dstFile.Close()
		return err
	}

	if err := dstFile.Close(); err != nil {
		return err
	}

	if guard != nil {
		if err := guard(); err != nil {
			return err
		}
	}
	return os.Rename(tmpPath, dst)
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}

	return hex.EncodeToString(h.Sum(nil)), nil
}

// hashBytes returns a SHA-256 hex digest of raw bytes. Used as a fallback
// when identity extraction fails but we already have the file data in memory,
// avoiding a second disk read (TOCTOU race) that hashFile would require.
func hashBytes(data []byte) string {
	h := sha256.New()
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

// stableFileHash returns a hash of only the identity-bearing fields in an auth
// file, ignoring volatile metadata that tools write after activation. This
// prevents profile detection from breaking when tools modify non-auth fields.
//
// Falls back to whole-file hashing if identity extraction fails or is not
// implemented for the given tool.
func stableFileHash(tool, path string) (string, error) {
	switch tool {
	case "claude":
		return stableClaudeHash(path)
	case "codex":
		return stableCodexHash(path)
	default:
		return hashFile(path)
	}
}

// stableClaudeHash extracts identity-bearing fields from Claude auth files and
// hashes only those fields. This handles two file types:
//
//   - .credentials.json: contains claudeAiOauth with accessToken and
//     refreshToken (the actual auth identity)
//   - .claude.json: settings file with oauthAccount (identity) mixed with
//     volatile fields like changelogLastFetched, numStartups, tipsHistory
//
// For .credentials.json, we hash the accessToken and refreshToken.
// For .claude.json, we hash its known account/session fields only.
// For settings.json, we hash the account-scoped fields from the same policy
// used by restore, excluding shared settings and explicitly shared env keys.
// For other files (auth.json), we fall back to whole-file hash.
func stableClaudeHash(path string) (string, error) {
	base := filepath.Base(path)

	switch base {
	case ".credentials.json":
		return hashClaudeCredentials(path)
	case ".claude.json":
		return hashClaudeSettings(path)
	case "settings.json":
		return hashClaudeUserSettings(path)
	case "config.json":
		// The Claude Desktop config.json: hash only its oauth:tokenCache* fields.
		return hashClaudeDesktopConfig(path)
	default:
		return hashFile(path)
	}
}

// hashClaudeCredentials hashes the accessToken and refreshToken from
// claudeAiOauth in Claude's .credentials.json. Volatile fields like expiresAt
// are excluded. Note that the tokens themselves are rotated in place by
// Claude Code every few hours of use, so this hash identifies a particular
// token generation, not the account: ActiveProfile treats it as the
// exact-snapshot match and falls back to the account identity carried by
// ~/.claude.json when it no longer matches (issue #73).
func hashClaudeCredentials(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}

	var root map[string]interface{}
	if err := json.Unmarshal(data, &root); err != nil {
		// Not valid JSON; fall back to hashing the bytes we already read
		return hashBytes(data), nil
	}

	oauth, ok := root["claudeAiOauth"].(map[string]interface{})
	if !ok {
		// No claudeAiOauth section; fall back to hashing the bytes we already read
		return hashBytes(data), nil
	}

	// Extract stable identity fields: accessToken and refreshToken uniquely
	// identify the authenticated session/account.
	identityFields := map[string]interface{}{}
	for _, key := range []string{"accessToken", "refreshToken"} {
		if v, exists := oauth[key]; exists {
			identityFields[key] = v
		}
	}

	if len(identityFields) == 0 {
		return hashBytes(data), nil
	}

	// Deterministic JSON serialization for hashing
	canonical, err := json.Marshal(identityFields)
	if err != nil {
		return hashBytes(data), nil
	}

	h := sha256.New()
	h.Write([]byte("claude:credentials:"))
	h.Write(canonical)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// hashClaudeSettings hashes only the identity-bearing account/session fields from
// Claude's .claude.json settings file. This file contains many volatile fields
// (changelogLastFetched, numStartups, tipsHistory, etc.) that change
// frequently and would break profile detection if included in the hash.
func hashClaudeSettings(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	canonical, err := claudesettings.LegacyIdentity(data)
	if err != nil {
		return hashBytes(data), nil
	}
	if string(canonical) == "{}" {
		return hashBytes([]byte("claude:settings:no-identity")), nil
	}
	return hashBytes(append([]byte("claude:settings:"), canonical...)), nil
}

// hashClaudeUserSettings hashes only the auth-bearing fields of Claude's
// ~/.claude/settings.json using the restore-time classification (issue #115).
// Shared policy edits must not prevent outgoing credential resnapshotting.
func hashClaudeUserSettings(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}

	policy, err := claudeSettingsPolicy()
	if err != nil {
		return "", err
	}
	canonical, err := claudesettings.Identity(data, policy)
	if err != nil {
		return hashBytes(data), nil
	}
	if string(canonical) == "{}" {
		// No auth-bearing fields: purely workflow settings. Fixed sentinel so
		// settings drift never breaks profile detection (matches the
		// .claude.json no-identity convention above).
		h := sha256.New()
		h.Write([]byte("claude:user-settings:no-identity"))
		return hex.EncodeToString(h.Sum(nil)), nil
	}

	h := sha256.New()
	h.Write([]byte("claude:user-settings:"))
	h.Write(canonical)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// stableCodexHash extracts a stable identity from Codex auth files by parsing
// JWT tokens and hashing the identity claims (email, account_id, organization).
// This solves the dedup problem where multiple named profiles with different
// token strings (due to refresh) actually represent the same OpenAI account.
//
// Falls back to whole-file hash if JWT parsing fails.
func stableCodexHash(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}

	var auth map[string]interface{}
	if err := json.Unmarshal(data, &auth); err != nil {
		return hashBytes(data), nil
	}

	// Try to extract stable identity from JWT tokens.
	// Codex stores tokens in various fields; check all candidates.
	identity := extractCodexIdentity(auth)
	if identity != "" {
		h := sha256.New()
		h.Write([]byte("codex:identity:"))
		h.Write([]byte(identity))
		return hex.EncodeToString(h.Sum(nil)), nil
	}

	// JWT parsing failed; fall back to hashing bytes we already read
	return hashBytes(data), nil
}

// extractCodexIdentity extracts a stable identity string from Codex auth data
// by decoding JWT tokens and extracting email/account claims. Returns empty
// string if no identity can be determined.
func extractCodexIdentity(auth map[string]interface{}) string {
	// Ordered by preference: id_token has richer claims than access_token
	tokenFields := []string{"id_token", "idToken"}
	nestedTokenFields := []string{"id_token", "idToken", "access_token", "accessToken"}

	// Check top-level token fields
	for _, field := range tokenFields {
		if token := jsonString(auth, field); token != "" {
			if id := identityFromJWT(token); id != "" {
				return id
			}
		}
	}

	// Check nested tokens object
	if tokens, ok := auth["tokens"].(map[string]interface{}); ok {
		for _, field := range nestedTokenFields {
			if token := jsonString(tokens, field); token != "" {
				if id := identityFromJWT(token); id != "" {
					return id
				}
			}
		}
	}

	// Check top-level access tokens as last resort
	for _, field := range []string{"access_token", "accessToken", "token"} {
		if token := jsonString(auth, field); token != "" {
			if id := identityFromJWT(token); id != "" {
				return id
			}
		}
	}

	return ""
}

// identityFromJWT decodes a JWT token (without signature verification) and
// extracts a stable identity string from its claims. Returns empty string if
// the token is not a valid JWT or contains no identity claims.
func identityFromJWT(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[1] == "" {
		return ""
	}

	// Decode the payload segment
	payload, err := decodeBase64Segment(parts[1])
	if err != nil {
		return ""
	}

	var claims map[string]interface{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return ""
	}

	// Build stable identity from claims, checking known namespaces too.
	// OpenAI/Codex tokens nest some claims under "https://api.openai.com/auth".
	claimMaps := []map[string]interface{}{claims}
	for _, ns := range []string{"https://api.openai.com/auth", "https://api.openai.com/profile"} {
		if nested, ok := claims[ns].(map[string]interface{}); ok {
			claimMaps = append(claimMaps, nested)
		}
	}

	var email, accountID, org string
	for _, m := range claimMaps {
		if email == "" {
			for _, key := range []string{"email", "preferred_username", "upn"} {
				if v := jsonString(m, key); v != "" {
					email = v
					break
				}
			}
		}
		if accountID == "" {
			for _, key := range []string{"sub", "account_id", "accountId", "user_id", "userId"} {
				if v := jsonString(m, key); v != "" {
					accountID = v
					break
				}
			}
		}
		if org == "" {
			for _, key := range []string{"organization", "org", "org_name"} {
				if v := jsonString(m, key); v != "" {
					org = v
					break
				}
			}
		}
	}

	// Build a canonical identity string from whatever we found.
	// At minimum we need email or accountID to have a useful identity.
	if email == "" && accountID == "" {
		return ""
	}

	// Deterministic format: "email|accountID|org"
	return email + "|" + accountID + "|" + org
}

// decodeBase64Segment decodes a base64url-encoded JWT segment, handling
// missing padding.
func decodeBase64Segment(s string) ([]byte, error) {
	// Add padding if needed
	switch len(s) % 4 {
	case 2:
		s += "=="
	case 3:
		s += "="
	}

	// Try URL encoding first (standard for JWTs), then standard encoding
	if decoded, err := base64DecodeURL(s); err == nil {
		return decoded, nil
	}
	return base64DecodeStd(s)
}

// jsonString extracts a string value from a map, returning empty string if
// the key doesn't exist or isn't a string.
func jsonString(m map[string]interface{}, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return s
}

func base64DecodeURL(s string) ([]byte, error) {
	return base64.URLEncoding.DecodeString(s)
}

func base64DecodeStd(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(s)
}

func (v *Vault) safeToolDir(tool string) (string, error) {
	if v == nil || strings.TrimSpace(v.basePath) == "" {
		return "", fmt.Errorf("vault base path is empty")
	}
	tool, err := validateVaultSegment("tool", tool)
	if err != nil {
		return "", err
	}

	baseAbs, err := filepath.Abs(v.basePath)
	if err != nil {
		return "", fmt.Errorf("vault base absolute path: %w", err)
	}

	return filepath.Join(baseAbs, tool), nil
}

func (v *Vault) safeProfileDir(tool, profile string) (string, error) {
	if v == nil || strings.TrimSpace(v.basePath) == "" {
		return "", fmt.Errorf("vault base path is empty")
	}
	tool, err := validateVaultSegment("tool", tool)
	if err != nil {
		return "", err
	}
	profile, err = validateVaultSegment("profile", profile)
	if err != nil {
		return "", err
	}

	baseAbs, err := filepath.Abs(v.basePath)
	if err != nil {
		return "", fmt.Errorf("vault base absolute path: %w", err)
	}

	full := filepath.Join(baseAbs, tool, profile)
	fullAbs, err := filepath.Abs(full)
	if err != nil {
		return "", fmt.Errorf("vault profile absolute path: %w", err)
	}

	baseAbs = filepath.Clean(baseAbs)
	if fullAbs != baseAbs && !strings.HasPrefix(fullAbs, baseAbs+string(os.PathSeparator)) {
		return "", fmt.Errorf("vault profile path escapes base directory")
	}

	return fullAbs, nil
}

func validateVaultSegment(kind, val string) (string, error) {
	val = strings.TrimSpace(val)
	if val == "" {
		return "", fmt.Errorf("%s cannot be empty", kind)
	}
	if val == "." || val == ".." {
		return "", fmt.Errorf("invalid %s: %q", kind, val)
	}
	if IsPrivateVaultEntry(val) {
		return "", fmt.Errorf("invalid %s: %q is reserved for private vault transactions", kind, val)
	}
	// Only allow safe characters: alphanumeric, underscore, hyphen, period, and @.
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

// ProfileIdentity returns an account comparison key for duplicate diagnostics.
// Claude requires a verified account-and-organization pair; other providers
// use identity-bearing credential claims. Unknown ownership returns empty.
//
// This is used by the doctor command to detect when a named profile and a
// system/backup profile share the same underlying account.
func (v *Vault) ProfileIdentity(tool, profile string) string {
	profileDir := v.ProfilePath(tool, profile)

	switch tool {
	case "codex":
		return v.codexProfileIdentity(profileDir)
	case "claude":
		return v.claudeProfileIdentity(profileDir)
	case "gemini":
		return v.geminiProfileIdentity(profileDir)
	case "agy":
		return v.agyProfileIdentity(profileDir)
	default:
		return ""
	}
}

// agyProfileIdentity extracts the Antigravity account comparison key. A token
// that identifies an account is authoritative, even when it has an account id
// and no email. google_accounts.json is shared with the legacy Gemini CLI and
// is consulted only when the token file is absent or does not identify an
// account. An unreadable token file is not labeled with that shared cache.
func (v *Vault) agyProfileIdentity(profileDir string) string {
	data, readErr := os.ReadFile(filepath.Join(profileDir, agyTokenFile))
	if readErr == nil {
		if id, err := identity.ParseAgyIdentity(data); err == nil && id != nil {
			if email := strings.TrimSpace(id.Email); email != "" {
				return email
			}
			return strings.TrimSpace(id.AccountID)
		}
	} else if !os.IsNotExist(readErr) {
		return ""
	}
	accountsPath := filepath.Join(profileDir, "google_accounts.json")
	data, err := os.ReadFile(accountsPath)
	if err != nil {
		return ""
	}
	var parsed struct {
		Active string `json:"active"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return ""
	}
	return strings.TrimSpace(parsed.Active)
}

// codexProfileIdentity extracts identity from a Codex vault profile by parsing
// JWT tokens in auth.json and extracting email/account claims.
func (v *Vault) codexProfileIdentity(profileDir string) string {
	authPath := filepath.Join(profileDir, "auth.json")
	data, err := os.ReadFile(authPath)
	if err != nil {
		return ""
	}

	var auth map[string]interface{}
	if err := json.Unmarshal(data, &auth); err != nil {
		return ""
	}

	return extractCodexIdentity(auth)
}

// codexFreshness returns a "how recently were these tokens refreshed" timestamp
// for a Codex auth.json blob, and whether a usable timestamp was found.
//
// ChatGPT/Codex OAuth uses refresh-token rotation with reuse detection: each
// refresh mints a new refresh_token and invalidates the previous one. The live
// ~/.codex/auth.json is therefore the authoritative copy of the current token
// family; a vault snapshot taken before a rotation holds an already-consumed
// refresh_token. Presenting that stale token revokes the whole family and
// bricks the account until interactive re-login.
//
// We derive freshness from, in order of preference:
//  1. the top-level "last_refresh" field that the Codex CLI writes (RFC3339), and
//  2. the maximum JWT "iat" (issued-at) claim across the id_token/access_token.
//
// Returns (zeroTime, false) when no timestamp can be parsed, so callers treat
// an unparseable file as "unknown" and fall back to the normal copy.
func codexFreshness(data []byte) (time.Time, bool) {
	var auth map[string]interface{}
	if err := json.Unmarshal(data, &auth); err != nil {
		return time.Time{}, false
	}

	best := time.Time{}
	found := false

	// 1. Top-level last_refresh (the field the Codex CLI updates on rotation).
	if ts := jsonString(auth, "last_refresh"); ts != "" {
		if t, err := time.Parse(time.RFC3339, ts); err == nil {
			best = t
			found = true
		} else if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
			best = t
			found = true
		}
	}

	// 2. JWT iat claims from whatever tokens are present.
	tokenSources := []map[string]interface{}{auth}
	if tokens, ok := auth["tokens"].(map[string]interface{}); ok {
		tokenSources = append(tokenSources, tokens)
	}
	for _, src := range tokenSources {
		for _, field := range []string{"id_token", "idToken", "access_token", "accessToken"} {
			token := jsonString(src, field)
			if token == "" {
				continue
			}
			if iat, ok := jwtIssuedAt(token); ok {
				if !found || iat.After(best) {
					best = iat
					found = true
				}
			}
		}
	}

	return best, found
}

// jwtIssuedAt decodes a JWT (without signature verification) and returns its
// "iat" (issued-at) claim as a time.Time. Returns (zeroTime, false) if the
// token is malformed or has no numeric iat claim.
func jwtIssuedAt(token string) (time.Time, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[1] == "" {
		return time.Time{}, false
	}
	payload, err := decodeBase64Segment(parts[1])
	if err != nil {
		return time.Time{}, false
	}
	var claims map[string]interface{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return time.Time{}, false
	}
	iat, ok := claims["iat"]
	if !ok {
		return time.Time{}, false
	}
	// JSON numbers decode to float64; some encoders may emit a string.
	switch v := iat.(type) {
	case float64:
		return time.Unix(int64(v), 0).UTC(), true
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return time.Unix(n, 0).UTC(), true
		}
	case string:
		if n, err := time.Parse(time.RFC3339, v); err == nil {
			return n, true
		}
	}
	return time.Time{}, false
}

// CodexLiveIsNewer reports whether the live Codex auth file at livePath holds
// the same OpenAI identity as the incoming vault snapshot AND was refreshed
// strictly more recently. When true, callers must neither overwrite the live
// file nor refresh the snapshot: either action could replay a consumed refresh
// token and trigger reuse detection, revoking the whole token family.
//
// Conservative by construction: any uncertainty (missing/unreadable live file,
// different identity, equal-or-older live timestamp, or an unparseable
// timestamp on either side) returns false. It does not prove an unknown token
// is safe, and does not coordinate concurrent refreshes with the native CLI.
// Real cross-account switches (different identity) and first-time restores
// (no live file) are therefore never blocked.
func CodexLiveIsNewer(livePath, snapshotPath string) bool {
	liveData, err := os.ReadFile(livePath)
	if err != nil {
		return false // no live file (or unreadable) -> safe to copy
	}
	snapData, err := os.ReadFile(snapshotPath)
	if err != nil {
		return false // no snapshot -> nothing to compare; let copy fail/handle
	}

	// Only guard when it is unambiguously the SAME account. A different identity
	// is a genuine switch and must overwrite.
	live := switchState{files: map[string][]byte{"auth.json": liveData}}
	snapshot := switchState{files: map[string][]byte{"auth.json": snapData}}
	live.identify(AuthFileSet{Tool: "codex"})
	snapshot.identify(AuthFileSet{Tool: "codex"})
	if !live.sameAccount(snapshot) {
		return false
	}

	liveTS, snapTS := live.freshness, snapshot.freshness
	if liveTS.IsZero() || snapTS.IsZero() {
		return false // can't compare -> normal copy
	}

	// Preserve the live file only when it is STRICTLY newer.
	return liveTS.After(snapTS)
}

// Claude account identity (issues #73 and #132).
//
// Tokens rotate, while the same email can belong to multiple organizations.
// Neither a shared email nor separately rewritten .claude.json metadata proves
// the owner of opaque OAuth tokens. Ownership comparisons below require a
// provider-verified account-and-organization binding to each token generation.

const (
	claudeSettingsFile    = ".claude.json"
	claudeCredentialsFile = ".credentials.json"
)

// claudeIdentityKeys describes local metadata for enrollment diagnostics. It
// does not authenticate token ownership and must not select or update profiles.
func claudeIdentityKeys(root map[string]interface{}) []string {
	var keys []string
	switch acct := root["oauthAccount"].(type) {
	case map[string]interface{}:
		if uuid := strings.ToLower(strings.TrimSpace(jsonString(acct, "accountUuid"))); uuid != "" {
			keys = append(keys, "uuid:"+uuid)
		}
		if uuid := strings.ToLower(strings.TrimSpace(jsonString(acct, "organizationUuid"))); uuid != "" {
			keys = append(keys, "org:"+uuid)
		}
		if email := strings.ToLower(strings.TrimSpace(jsonString(acct, "emailAddress"))); email != "" {
			keys = append(keys, "email:"+email)
		}
	case string:
		// Legacy shape: a bare account string.
		if acct = strings.ToLower(strings.TrimSpace(acct)); acct != "" {
			keys = append(keys, "account:"+acct)
		}
	}
	return keys
}

// identityKeysIntersect reports whether two key sets share any key.
func identityKeysIntersect(a, b []string) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	seen := make(map[string]struct{}, len(a))
	for _, key := range a {
		seen[key] = struct{}{}
	}
	for _, key := range b {
		if _, ok := seen[key]; ok {
			return true
		}
	}
	return false
}

// claudeFileSetPath returns the live path registered in fileSet for the named
// Claude file (by base name), or "" when the set does not include it.
func claudeFileSetPath(fileSet AuthFileSet, name string) string {
	for _, spec := range fileSet.Files {
		if filepath.Base(spec.Path) == name {
			return spec.Path
		}
	}
	return ""
}

// claudeLiveIdentityKeys derives one indivisible account-and-organization key
// from a matching cached proof. It performs no network or metadata fallback.
func claudeLiveIdentityKeys(fileSet AuthFileSet) []string {
	credentialsPath := claudeFileSetPath(fileSet, claudeCredentialsFile)
	if credentialsPath == "" {
		return nil
	}
	binding, err := identity.ReadClaudeIdentityBinding(credentialsPath)
	if err != nil || binding == nil {
		return nil
	}
	return []string{claudeBoundIdentityKey(binding)}
}

// claudeProfileIdentityKeys excludes legacy labels that were never associated
// with the profile's current token generation by the provider.
func (v *Vault) claudeProfileIdentityKeys(profileDir string) []string {
	binding, err := identity.ReadClaudeIdentityBinding(filepath.Join(profileDir, claudeCredentialsFile))
	if err != nil || binding == nil {
		return nil
	}
	return []string{claudeBoundIdentityKey(binding)}
}

func claudeBoundIdentityKey(binding *identity.ClaudeIdentityBinding) string {
	// JSON framing keeps the pair unambiguous even for unexpected identifier
	// punctuation. Email and mutable organization labels cannot merge owners.
	pair, _ := json.Marshal([]string{binding.Identity.AccountID, binding.Identity.OrganizationID})
	return "claude:" + string(pair)
}

// ProfileLabels are user-assigned labels on a vault profile. They live in the
// profile's meta.json and are carried across backups of the same profile.
type ProfileLabels struct {
	Description string   `json:"description,omitempty"`
	Tags        []string `json:"tags,omitempty"`
}

// readProfileLabels reads the labels from a meta.json (zero when absent or
// unreadable).
func readProfileLabels(metaPath string) ProfileLabels {
	var labels ProfileLabels
	data, err := os.ReadFile(metaPath)
	if err != nil {
		return labels
	}
	_ = json.Unmarshal(data, &labels)
	return labels
}

// Labels returns the labels of a vault profile.
func (v *Vault) Labels(tool, profile string) (ProfileLabels, error) {
	profileDir, err := v.existingProfileDir(tool, profile)
	if err != nil {
		return ProfileLabels{}, err
	}
	return readProfileLabels(filepath.Join(profileDir, "meta.json")), nil
}

// SetLabels replaces the labels of a vault profile, keeping every other
// meta.json field. Callers validate tag syntax.
func (v *Vault) SetLabels(tool, profile string, labels ProfileLabels) error {
	// Serialize metadata edits with Backup's snapshot capture and publication.
	switchMu.Lock()
	defer switchMu.Unlock()
	release, err := v.lockMutation()
	if err != nil {
		return err
	}
	defer release()

	profileDir, err := v.existingProfileDir(tool, profile)
	if err != nil {
		return err
	}
	metaPath := filepath.Join(profileDir, "meta.json")

	meta := map[string]any{}
	data, err := os.ReadFile(metaPath)
	switch {
	case err == nil:
		if err := json.Unmarshal(data, &meta); err != nil {
			return fmt.Errorf("parse %s: %w", metaPath, err)
		}
	case os.IsNotExist(err):
		meta["tool"], meta["profile"] = strings.TrimSpace(tool), strings.TrimSpace(profile)
	default:
		return fmt.Errorf("read profile metadata: %w", err)
	}

	if desc := strings.TrimSpace(labels.Description); desc != "" {
		meta["description"] = desc
	} else {
		delete(meta, "description")
	}
	if len(labels.Tags) > 0 {
		meta["tags"] = labels.Tags
	} else {
		delete(meta, "tags")
	}

	raw, err := json.Marshal(meta)
	if err != nil {
		return fmt.Errorf("marshal profile metadata: %w", err)
	}
	// Atomic temp-file + rename replacement (mode 0600).
	return writeSwitchFile(metaPath, raw, false)
}

// existingProfileDir resolves a vault profile directory that must exist.
func (v *Vault) existingProfileDir(tool, profile string) (string, error) {
	profileDir, err := v.safeProfileDir(tool, profile)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(profileDir)
	if err != nil {
		if os.IsNotExist(err) {
			return "", fmt.Errorf("vault profile %s/%s: %w", tool, profile, os.ErrNotExist)
		}
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("vault profile %s/%s is not a directory", tool, profile)
	}
	return profileDir, nil
}

// claudeActiveProfileByIdentity recognizes a rotated account only when both
// generations have provider-confirmed ownership. Multiple named owners remain
// ambiguous; a shared email never resolves the ambiguity.
func (v *Vault) claudeActiveProfileByIdentity(fileSet AuthFileSet, profiles []string) string {
	liveKeys := claudeLiveIdentityKeys(fileSet)
	if len(liveKeys) == 0 {
		return ""
	}

	systemMatch, namedMatch := "", ""
	ambiguous := false
	for _, profile := range profiles {
		if v.ValidateProfileCredentials(fileSet, profile) != nil {
			continue
		}
		profileKeys := v.claudeProfileIdentityKeys(v.ProfilePath(fileSet.Tool, profile))
		if !identityKeysIntersect(liveKeys, profileKeys) {
			continue
		}
		if !IsSystemProfile(profile) {
			if namedMatch != "" {
				ambiguous = true
			}
			namedMatch = profile
			continue
		}
		if systemMatch == "" {
			systemMatch = profile
		}
	}
	if ambiguous {
		return ""
	}
	if namedMatch != "" {
		return namedMatch
	}
	return systemMatch
}

// readClaudeOAuth returns the claudeAiOauth object of a Claude credentials
// file, or ok=false when the file is unreadable, unparseable, or has no
// OAuth block (API-key mode).
func readClaudeOAuth(path string) (oauth map[string]interface{}, ok bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	var root map[string]interface{}
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, false
	}
	oauth, ok = root["claudeAiOauth"].(map[string]interface{})
	return oauth, ok
}

// claudeLiveCredentialsIncomplete reports whether the live Claude
// credentials carry an OAuth block that is missing its access or refresh
// token — the residue of a failed refresh. A file without any OAuth block
// (API-key mode) is not considered incomplete.
func claudeLiveCredentialsIncomplete(fileSet AuthFileSet) bool {
	credsPath := claudeFileSetPath(fileSet, claudeCredentialsFile)
	if credsPath == "" {
		return false
	}
	oauth, ok := readClaudeOAuth(credsPath)
	if !ok {
		return false
	}
	return jsonString(oauth, "accessToken") == "" || jsonString(oauth, "refreshToken") == ""
}

// claudeLiveIsNewer reports whether the LIVE Claude credentials at livePath
// belong to the SAME account and organization as the vault snapshot at
// snapshotPath AND were refreshed strictly more recently. Local settings keys
// are deliberately ignored: they are not proof of opaque-token ownership. When true,
// Restore must not clobber the live file: doing so would replay an expired
// access token plus an already-consumed refresh token and force an
// interactive /login (issue #73).
//
// Conservative by construction — any uncertainty (missing/unparseable file,
// unknown identity on either side, different identity, a live file missing a
// token, equal-or-older live expiry) returns false so the normal verbatim
// copy proceeds. Cross-account switches and first-time restores are never
// blocked.
func (v *Vault) claudeLiveIsNewer(livePath, snapshotPath string) bool {
	liveData, err := os.ReadFile(livePath)
	if err != nil {
		return false
	}
	snapshotData, err := os.ReadFile(snapshotPath)
	if err != nil {
		return false
	}
	liveBinding, err := identity.ReadClaudeIdentityBindingForCredentials(livePath, liveData)
	if err != nil || liveBinding == nil {
		return false
	}
	snapshotBinding, err := identity.ReadClaudeIdentityBindingForCredentials(snapshotPath, snapshotData)
	if err != nil || snapshotBinding == nil || !identity.ClaudeSameAccount(&liveBinding.Identity, &snapshotBinding.Identity) {
		return false
	}
	live := switchState{files: map[string][]byte{claudeCredentialsFile: liveData}}
	snapshot := switchState{files: map[string][]byte{claudeCredentialsFile: snapshotData}}
	live.identify(AuthFileSet{Tool: "claude"})
	snapshot.identify(AuthFileSet{Tool: "claude"})
	return live.complete && snapshot.complete && !live.freshness.IsZero() &&
		!snapshot.freshness.IsZero() && live.freshness.After(snapshot.freshness)
}

// claudeProfileIdentity is a stable duplicate-detection key, not an email
// label. An unverified profile has no account key, even if .claude.json claims
// a familiar email. Different organizations of one account remain distinct.
func (v *Vault) claudeProfileIdentity(profileDir string) string {
	if keys := v.claudeProfileIdentityKeys(profileDir); len(keys) == 1 {
		return keys[0]
	}
	return ""
}

// geminiProfileIdentity extracts identity from a Gemini vault profile by
// reading settings.json or oauth_creds.json for email/account information.
func (v *Vault) geminiProfileIdentity(profileDir string) string {
	// Try settings.json
	settingsPath := filepath.Join(profileDir, "settings.json")
	if data, err := os.ReadFile(settingsPath); err == nil {
		var root map[string]interface{}
		if err := json.Unmarshal(data, &root); err == nil {
			// Gemini stores identity in various fields depending on version
			for _, key := range []string{"email", "account", "user_email"} {
				if val := jsonString(root, key); val != "" {
					return val
				}
			}
			// Check nested auth object
			if auth, ok := root["auth"].(map[string]interface{}); ok {
				for _, key := range []string{"email", "account"} {
					if val := jsonString(auth, key); val != "" {
						return val
					}
				}
			}
		}
	}

	// Try oauth_creds.json
	credsPath := filepath.Join(profileDir, "oauth_creds.json")
	if data, err := os.ReadFile(credsPath); err == nil {
		var root map[string]interface{}
		if err := json.Unmarshal(data, &root); err == nil {
			for _, key := range []string{"email", "account", "client_email"} {
				if val := jsonString(root, key); val != "" {
					return val
				}
			}
			// Check for JWT id_token
			if token := jsonString(root, "id_token"); token != "" {
				if id := identityFromJWT(token); id != "" {
					return id
				}
			}
		}
	}

	return ""
}

// ReadCapturedCredential selects authentication from caller-captured saved
// files without reading paths, consulting native stores or changing the input.
// It uses the same selector and shape checks as ReadProfileCredential for
// Claude, Codex, Gemini and Cursor, and the strict single-grant validators for
// Grok and Antigravity. The caller owns source-generation and
// account-ownership checks; selection alone does not verify either one.
//
// Keys must be basenames. Gemini's older OAuth filename is normalized only
// when its canonical cache is absent. The returned selected bytes are copied.
// A selected Vertex method is reported without opening its external ADC.
func ReadCapturedCredential(tool string, files map[string][]byte) (name, method string, data []byte, err error) {
	switch tool {
	case "claude", "codex", "gemini", "cursor", "grok", "agy":
	default:
		return "", "", nil, ErrInvalidCredentials
	}
	captured := make(map[string][]byte, len(files))
	for name, data := range files {
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\") ||
			int64(len(data)) > CredentialFileSizeLimit(tool, name) {
			return "", "", nil, ErrInvalidCredentials
		}
		captured[name] = data
	}
	// These providers have one authoritative native artifact. Machine
	// configuration and shared Google caches cannot supply a missing grant or
	// select between several accounts. Share the same strict shape checks as
	// isolated snapshots and guarded peer transfer.
	if tool == "grok" || tool == "agy" {
		name, validate := "auth.json", ValidateGrokOAuthGrant
		if tool == "agy" {
			name, validate = agyTokenFile, ValidateAgyGrant
		}
		data, present := captured[name]
		if !present {
			return "", "", nil, ErrNoCredentials
		}
		if err := validate(data); err != nil {
			return "", "", nil, fmt.Errorf("%w: invalid captured native grant", ErrInvalidCredentials)
		}
		return name, "oauth", append([]byte(nil), data...), nil
	}
	if tool == "gemini" {
		if _, present := captured["oauth_creds.json"]; !present {
			if legacy, exists := captured["oauth_credentials.json"]; exists {
				captured["oauth_creds.json"] = legacy
			}
		}
	}
	names := make([]string, 0, len(captured))
	for name := range captured {
		names = append(names, name)
	}
	sort.Strings(names)
	fileSet := AuthFileSet{Tool: tool, AllowOptionalOnly: true}
	for _, name := range names {
		fileSet.Files = append(fileSet.Files, AuthFileSpec{Tool: tool, Path: name})
	}
	state := switchState{files: captured}
	state.identify(fileSet)
	if tool != "gemini" || state.authMethod != "vertex-ai" {
		if err := validateSelectionState(fileSet, state); err != nil {
			return "", "", nil, err
		}
		if state.credentialName == "" || len(state.credential) == 0 {
			return "", "", nil, ErrNoCredentials
		}
	}
	return state.credentialName, state.authMethod, append([]byte(nil), state.credential...), nil
}
