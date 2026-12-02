// Package claude implements the provider adapter for Anthropic Claude Code CLI.
//
// Authentication mechanics (from research):
// - First use: run `claude`, then authenticate via `/login` inside the interactive session.
// - `/login` is also the documented way to switch accounts.
// - Auth state stored in:
//   - ~/.claude/.credentials.json (primary OAuth credentials)
//   - ~/.claude.json (legacy OAuth session state)
//   - ~/.config/claude-code/auth.json (auth credentials; or $CLAUDE_CONFIG_DIR/auth.json)
//   - ~/.claude/settings.json (user settings)
//   - Project .claude/* files
//
// Context isolation for caam:
// - Set HOME to pseudo-home directory
// - Set XDG_CONFIG_HOME to pseudo-xdg_config directory
// - Set CLAUDE_CONFIG_DIR to profile-scoped claude-code config dir
// - This makes these become profile-scoped:
//   - ${XDG_CONFIG_HOME}/claude-code/auth.json
//   - ${CLAUDE_CONFIG_DIR}/auth.json
//   - ${CLAUDE_CONFIG_DIR}/.credentials.json (XDG-aware builds; issue #70)
//   - ${HOME}/.claude.json
//   - ${HOME}/.claude/settings.json
//
// Auth file swapping (PRIMARY use case):
// - Backup ~/.claude.json and ~/.config/claude-code/auth.json (or $CLAUDE_CONFIG_DIR/auth.json) after logging in
// - Restore to instantly switch Claude Max accounts without /login flows
//
// API key mode (secondary):
// - Supports apiKeyHelper hook in settings.json that returns auth value
// - Claude Code sends this as X-Api-Key and Authorization: Bearer headers
package claude

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/browser"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/claudeassets"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/claudesettings"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/passthrough"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
)

// Provider implements the Claude Code CLI adapter.
type Provider struct{}

// New creates a new Claude provider.
func New() *Provider {
	return &Provider{}
}

// ID returns the provider identifier.
func (p *Provider) ID() string {
	return "claude"
}

// DisplayName returns the human-friendly name.
func (p *Provider) DisplayName() string {
	return "Claude Code (Anthropic Claude Max)"
}

// DefaultBin returns the default binary name.
func (p *Provider) DefaultBin() string {
	return "claude"
}

// SupportedAuthModes returns the authentication modes supported by Claude.
func (p *Provider) SupportedAuthModes() []provider.AuthMode {
	return []provider.AuthMode{
		provider.AuthModeOAuth,  // Browser-based login via /login (Claude Max subscription)
		provider.AuthModeAPIKey, // API key via apiKeyHelper
	}
}

// xdgConfigHome returns the XDG config directory.
func xdgConfigHome() string {
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return xdg
	}
	homeDir, _ := os.UserHomeDir()
	return filepath.Join(homeDir, ".config")
}

// claudeConfigDir returns the Claude config directory for the current user.
// If CLAUDE_CONFIG_DIR is set, it takes precedence; otherwise fallback to
// XDG_CONFIG_HOME/claude-code.
func claudeConfigDir() string {
	if cfg := os.Getenv("CLAUDE_CONFIG_DIR"); cfg != "" {
		return cfg
	}
	return filepath.Join(xdgConfigHome(), "claude-code")
}

func claudeConfigDirForProfile(prof *profile.Profile) string {
	return filepath.Join(prof.XDGConfigPath(), "claude-code")
}

func claudeAuthPathForProfile(prof *profile.Profile) string {
	return filepath.Join(claudeConfigDirForProfile(prof), "auth.json")
}

// claudeXDGCredentialsPathForProfile returns the XDG-side credentials file for
// a profile. XDG-aware Claude Code builds honor the XDG_CONFIG_HOME /
// CLAUDE_CONFIG_DIR the profile env sets and write .credentials.json under
// xdg_config/claude-code/ instead of the legacy home/.claude/ — every probe of
// the legacy path must also probe this one, or a working, authenticated
// profile reads as logged out (issue #70).
func claudeXDGCredentialsPathForProfile(prof *profile.Profile) string {
	return filepath.Join(claudeConfigDirForProfile(prof), ".credentials.json")
}

// claudeLegacyDirForProfile returns the legacy home/.claude directory, which
// is where Claude Code builds that ignore CLAUDE_CONFIG_DIR keep everything.
func claudeLegacyDirForProfile(prof *profile.Profile) string {
	return filepath.Join(prof.HomePath(), ".claude")
}

// claudeConfigDirsForProfile returns every directory a Claude Code build may
// treat as its user config dir inside the profile: the legacy home/.claude
// and the CLAUDE_CONFIG_DIR the profile env sets (xdg_config/claude-code).
// Modern builds resolve settings, skills, plugins, commands and agents from
// CLAUDE_CONFIG_DIR only, so anything caam lays down for the CLI to read has
// to land in both (issues #70, #90).
func claudeConfigDirsForProfile(prof *profile.Profile) []string {
	return []string{
		claudeLegacyDirForProfile(prof),
		claudeConfigDirForProfile(prof),
	}
}

// claudeSettingsPathsForProfile returns the profile-scoped settings.json
// locations, one per config dir candidate.
func claudeSettingsPathsForProfile(prof *profile.Profile) []string {
	dirs := claudeConfigDirsForProfile(prof)
	paths := make([]string, 0, len(dirs))
	for _, dir := range dirs {
		paths = append(paths, filepath.Join(dir, "settings.json"))
	}
	return paths
}

func legacyClaudeStatePath(prof *profile.Profile) string {
	path := filepath.Join(claudeLegacyDirForProfile(prof), ".claude.json")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		return path
	}
	return filepath.Join(prof.HomePath(), ".claude.json")
}

// AuthFiles returns the auth file specifications for Claude Code.
// This is the key method for auth file backup/restore.
func (p *Provider) AuthFiles() []provider.AuthFileSpec {
	homeDir, _ := os.UserHomeDir()
	settingsPath, statePath := claudesettings.SharedPaths(homeDir)
	credentialsPath := filepath.Join(filepath.Dir(settingsPath), ".credentials.json")

	return []provider.AuthFileSpec{
		{
			Path:        credentialsPath,
			Description: "Claude Code OAuth credentials (Claude Max subscription)",
			Required:    true,
		},
		{
			Path:        statePath,
			Description: "Claude Code OAuth session state (legacy location)",
			Required:    false,
		},
		{
			Path:        filepath.Join(claudeConfigDir(), "auth.json"),
			Description: "Claude Code auth credentials (CLAUDE_CONFIG_DIR or XDG_CONFIG_HOME)",
			Required:    false, // May not exist in all setups
		},
		{
			Path:        settingsPath,
			Description: "Claude Code settings (apiKeyHelper / API key mode)",
			Required:    false,
		},
	}
}

// PrepareProfile sets up the profile directory structure.
func (p *Provider) PrepareProfile(ctx context.Context, prof *profile.Profile) error {
	if err := checkClaudeProfileDirectories(prof); err != nil {
		return err
	}
	// Create pseudo-home directory
	homePath := prof.HomePath()
	if err := os.MkdirAll(homePath, 0700); err != nil {
		return fmt.Errorf("create home: %w", err)
	}

	// Create pseudo-XDG_CONFIG_HOME directory
	xdgConfig := prof.XDGConfigPath()
	if err := os.MkdirAll(xdgConfig, 0700); err != nil {
		return fmt.Errorf("create xdg_config: %w", err)
	}

	// Create claude-code directory under xdg_config
	claudeCodeDir := claudeConfigDirForProfile(prof)
	if err := os.MkdirAll(claudeCodeDir, 0700); err != nil {
		return fmt.Errorf("create claude-code dir: %w", err)
	}

	// Create .claude directory under home
	claudeDir := filepath.Join(homePath, ".claude")
	if err := os.MkdirAll(claudeDir, 0700); err != nil {
		return fmt.Errorf("create .claude dir: %w", err)
	}

	// Set up passthrough symlinks
	mgr, err := passthrough.NewManager()
	if err != nil {
		return fmt.Errorf("create passthrough manager: %w", err)
	}

	if err := mgr.SetupPassthroughs(homePath); err != nil {
		return fmt.Errorf("setup passthroughs: %w", err)
	}

	// Pass through XDG config/data/state entries so XDG-based CLIs (gh,
	// vercel, atuin, ...) keep their credentials inside the profile. Provider
	// auth dirs are deny-listed and stay isolated (issue #69).
	if err := mgr.SetupXDGPassthroughs(homePath, prof.XDGConfigPath()); err != nil {
		return fmt.Errorf("setup xdg passthroughs: %w", err)
	}

	// Apply required settings and the explicit shared-items policy.
	if err := p.PrepareRun(ctx, prof); err != nil {
		return err
	}

	// If using API key mode, set up the apiKeyHelper configuration
	if provider.AuthMode(prof.AuthMode) == provider.AuthModeAPIKey {
		if err := p.setupAPIKeyHelper(prof); err != nil {
			return fmt.Errorf("setup apiKeyHelper: %w", err)
		}
	}

	return nil
}

// shareClaudeUserAssetsForProfile applies the explicit shared-items policy to
// both config directories read by supported Claude Code builds (issue #90).
// Reconciliation failures are also enforced by PrepareRun before launch.
func shareClaudeUserAssetsForProfile(realHome string, prof *profile.Profile) error {
	if err := checkClaudeProfileDirectories(prof); err != nil {
		return err
	}
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load Claude shared-items policy: %w", err)
	}
	directories := claudeConfigDirsForProfile(prof)
	for _, dir := range directories {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return fmt.Errorf("create %s: %w", dir, err)
		}
	}
	if _, err := claudeassets.Reconcile(realHome, directories, cfg.Claude); err != nil {
		return fmt.Errorf("reconcile Claude shared items: %w", err)
	}
	return nil
}

// checkClaudeProfileDirectories rejects aliases inside the profile boundary;
// an existing home/XDG symlink must not redirect asset writes into another account.
func checkClaudeProfileDirectories(prof *profile.Profile) error {
	if prof == nil {
		return fmt.Errorf("Claude profile is required")
	}
	paths := append([]string{prof.BasePath, prof.HomePath(), prof.XDGConfigPath()}, claudeConfigDirsForProfile(prof)...)
	for _, path := range paths {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("Claude profile directory must be private: %s", path)
		}
	}
	return nil
}

// RefreshProfile reconciles explicitly shared tooling for existing isolated
// profiles. PrepareRun repeats the required check so a best-effort refresh
// failure cannot leave stale links in a launched process.
func (p *Provider) RefreshProfile(ctx context.Context, prof *profile.Profile) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	mgr, err := passthrough.NewManager()
	if err != nil {
		return fmt.Errorf("create passthrough manager: %w", err)
	}
	if filepath.Clean(prof.HomePath()) == filepath.Clean(mgr.RealHome()) {
		return nil // Global (non-isolated) profile: nothing to mirror.
	}
	return shareClaudeUserAssetsForProfile(mgr.RealHome(), prof)
}

// setupAPIKeyHelper creates the settings.json with apiKeyHelper configuration.
func (p *Provider) setupAPIKeyHelper(prof *profile.Profile) error {
	// Create a helper script path
	helperPath := filepath.Join(prof.BasePath, "api_key_helper.sh")
	configDir, err := prof.ClaudeConfigDir()
	if err != nil {
		return err
	}
	update, err := claudesettings.PrepareAPIKeyHelper(filepath.Join(configDir, "settings.json"), helperPath)
	if err != nil {
		return fmt.Errorf("prepare API key settings: %w", err)
	}

	if err := atomicWriteFile(helperPath, claudesettings.APIKeyHelperScript(prof.Name), 0700); err != nil {
		return fmt.Errorf("write helper script: %w", err)
	}

	// Change only the effective store's helper, preserving workflow policy.
	if err := update.Apply(); err != nil {
		return fmt.Errorf("write settings: %w", err)
	}

	return nil
}

// Env returns the environment variables for running Claude in this profile's context.
func (p *Provider) Env(ctx context.Context, prof *profile.Profile) (map[string]string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	if prof == nil {
		return nil, fmt.Errorf("Claude profile is required")
	}
	if filepath.Clean(prof.HomePath()) != filepath.Clean(home) {
		if err := checkClaudeProfileDirectories(prof); err != nil {
			return nil, err
		}
		cfg, err := config.Load()
		if err != nil {
			return nil, err
		}
		if err := claudeassets.Check(home, claudeConfigDirsForProfile(prof), cfg.Claude); err != nil {
			return nil, fmt.Errorf("%w; run caam exec claude %q to reconcile this profile before exporting its environment", err, prof.Name)
		}
	}
	configDir, err := prof.ClaudeConfigDir()
	if err != nil {
		return nil, err
	}
	// Shell exports bypass PrepareRun. Inspect only this profile's existing
	// documents so settings cannot redirect the exported credential store;
	// do not refresh policy, create files, or consult the live host settings.
	paths := append(claudeSettingsPathsForProfile(prof), filepath.Join(prof.HomePath(), ".claude.json"))
	for _, dir := range claudeConfigDirsForProfile(prof) {
		paths = append(paths, filepath.Join(dir, ".claude.json"))
	}
	for _, path := range paths {
		data, err := claudesettings.Read(path)
		if err != nil {
			return nil, fmt.Errorf("inspect Claude profile settings %s: %w", path, err)
		}
		if err := claudesettings.CheckCredentialStoreOverride(data); err != nil {
			return nil, fmt.Errorf("inspect Claude profile settings %s: %w", path, err)
		}
	}
	env := map[string]string{
		"HOME":              prof.HomePath(),
		"XDG_CONFIG_HOME":   prof.XDGConfigPath(),
		"CLAUDE_CONFIG_DIR": configDir,
	}
	if provider.AuthMode(prof.AuthMode) == provider.AuthModeAPIKey {
		statePath := filepath.Join(configDir, ".claude.json")
		if configDir == claudeLegacyDirForProfile(prof) {
			statePath = legacyClaudeStatePath(prof)
		}
		key, err := claudeAPIKeyForLaunch(configDir, statePath)
		if err != nil {
			return nil, err
		}
		if key != "" {
			// A saved account owns its launch even when the parent shell has a
			// different key. Helpers and unenrolled profiles retain ambient input.
			env["ANTHROPIC_API_KEY"] = key
		}
	}
	return env, nil
}

func claudeAPIKeyForLaunch(configDir, statePath string) (string, error) {
	files := make(map[string][]byte)
	var unchanged []func() error
	for _, name := range []string{".credentials.json", "auth.json", "settings.json", ".claude.json"} {
		path := filepath.Join(configDir, name)
		if name == ".claude.json" {
			path = statePath
		}
		data, check, err := authfile.CaptureIsolatedFile(path, authfile.CredentialFileSizeLimit("claude", name))
		if err != nil {
			return "", fmt.Errorf("inspect selected Claude API-key source: %w", err)
		}
		unchanged = append(unchanged, check)
		if data != nil {
			files[name] = data
		}
	}
	if _, present := files[".credentials.json"]; present {
		return "", errors.New("Claude API-key profile selects an OAuth credential store; re-import the selected login")
	}
	if data, present := files["auth.json"]; present {
		key, _, err := claudeStoredAPIKey(map[string][]byte{"auth.json": data})
		if err != nil || key == "" {
			return "", errors.New("selected Claude auth.json contains no valid API key; re-import the selected login")
		}
	}
	key, helper, err := claudeStoredAPIKey(files)
	if err != nil {
		return "", err
	}
	for name, data := range files {
		var object map[string]json.RawMessage
		// claudeStoredAPIKey already required an object for every document.
		_ = json.Unmarshal(data, &object)
		if key != "" && helper {
			for _, field := range []string{"apiKey", "api_key", "primaryApiKey"} {
				if field == "primaryApiKey" && name != ".claude.json" {
					continue
				}
				var inline string
				_ = json.Unmarshal(object[field], &inline)
				if inline != "" {
					return "", errors.New("Claude settings select both a stored API key and a credential helper")
				}
			}
			var command string
			_ = json.Unmarshal(object["apiKeyHelper"], &command)
			var env map[string]json.RawMessage
			_ = json.Unmarshal(object["env"], &env)
			var input string
			_ = json.Unmarshal(env["ANTHROPIC_API_KEY"], &input)
			if input != "" && (name != "settings.json" || strings.TrimSpace(command) == "") {
				return "", errors.New("Claude credential helper conflicts with a key from another saved source")
			}
		}
		for _, field := range []string{"accessToken", "access_token", "oauthToken", "sessionKey", "claudeAiOauth"} {
			if raw, exists := object[field]; exists && string(bytes.TrimSpace(raw)) != `""` && string(bytes.TrimSpace(raw)) != "null" {
				return "", errors.New("Claude API-key profile also selects an OAuth credential; re-import the selected login")
			}
		}
		if key != "" && !helper {
			var env map[string]json.RawMessage
			_ = json.Unmarshal(object["env"], &env)
			for name, raw := range env {
				switch strings.ToUpper(name) {
				case "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_SESSION_ACCESS_TOKEN",
					"CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR", "CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR":
					if string(bytes.TrimSpace(raw)) != `""` && string(bytes.TrimSpace(raw)) != "null" {
						return "", errors.New("Claude stored API key conflicts with another saved credential override")
					}
				}
			}
		}
	}
	for _, check := range unchanged {
		if err := check(); err != nil {
			return "", err
		}
	}
	if helper {
		// settings.env can supply input to apiKeyHelper. Let the native CLI
		// load that environment and invoke the selected helper; exporting the
		// input as a direct key would bypass the helper's credential choice.
		return "", nil
	}
	return key, nil
}

// Login initiates the authentication flow.
func (p *Provider) Login(ctx context.Context, prof *profile.Profile) error {
	switch provider.AuthMode(prof.AuthMode) {
	case provider.AuthModeAPIKey:
		return p.loginWithAPIKey(ctx, prof)
	default:
		return p.loginWithOAuth(ctx, prof)
	}
}

// loginWithOAuth launches Claude Code for interactive /login.
func (p *Provider) loginWithOAuth(ctx context.Context, prof *profile.Profile) error {
	if err := p.PrepareRun(ctx, prof); err != nil {
		return err
	}
	env, err := provider.ProfileEnvironment(ctx, p, prof)
	if err != nil {
		return err
	}

	fmt.Println("Launching Claude Code for authentication...")
	fmt.Println("Once inside, run /login to authenticate.")

	cmd := exec.CommandContext(ctx, "claude")
	cmd.Env = provider.MergeEnvironment(os.Environ(), env, nil)

	// Set up URL detection and capture if browser profile is configured
	var capture *browser.OutputCapture
	if prof.HasBrowserConfig() {
		launcher := browser.NewLauncher(&browser.Config{
			Command:    prof.BrowserCommand,
			ProfileDir: prof.BrowserProfileDir,
		})
		fmt.Printf("Using browser profile: %s\n", prof.BrowserDisplayName())

		capture = browser.NewOutputCapture(os.Stdout, os.Stderr)
		capture.OnURL = func(url, source string) {
			// Open detected URLs with our configured browser
			if err := launcher.Open(url); err != nil {
				fmt.Fprintf(os.Stderr, "Warning: failed to open browser: %v\n", err)
			}
		}
		cmd.Stdout = capture.StdoutWriter()
		cmd.Stderr = capture.StderrWriter()
	} else {
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		fmt.Println("Press Ctrl+C when done.")
	}

	cmd.Stdin = os.Stdin

	err = cmd.Run()
	if capture != nil {
		capture.Flush()
	}
	return err
}

// loginWithAPIKey prompts for API key and stores it.
func (p *Provider) loginWithAPIKey(ctx context.Context, prof *profile.Profile) error {
	fmt.Println("API key mode is configured.")
	fmt.Println("Set ANTHROPIC_API_KEY environment variable or store in system keychain.")
	fmt.Printf("For macOS: security add-generic-password -a \"caam-claude-%s\" -s \"anthropic-api-key\" -w\n", prof.Name)
	fmt.Printf("For Linux: secret-tool store --label \"caam claude %s\" service caam-claude account %s\n", prof.Name, prof.Name)
	return nil
}

// Logout clears authentication credentials.
func (p *Provider) Logout(ctx context.Context, prof *profile.Profile) error {
	policy, err := claudesettings.LoadPolicy()
	if err != nil {
		return err
	}
	var updates []*claudesettings.Update
	for _, path := range claudeSettingsPathsForProfile(prof) {
		update, err := claudesettings.PrepareClear(path, policy)
		if err != nil {
			return fmt.Errorf("prepare Claude logout: %w", err)
		}
		updates = append(updates, update)
	}
	for _, path := range []string{
		filepath.Join(prof.HomePath(), ".claude.json"),
		filepath.Join(claudeLegacyDirForProfile(prof), ".claude.json"),
		filepath.Join(claudeConfigDirForProfile(prof), ".claude.json"),
	} {
		update, err := claudesettings.PrepareLegacyClear(path, policy)
		if err != nil {
			return fmt.Errorf("prepare Claude session logout: %w", err)
		}
		updates = append(updates, update)
	}
	for _, update := range updates {
		if err := update.Apply(); err != nil {
			return fmt.Errorf("clear Claude authentication settings: %w", err)
		}
	}
	// Credentials are private artifacts; mixed settings retain workflow policy.
	authPaths := []string{
		claudeAuthPathForProfile(prof),
		claudeXDGCredentialsPathForProfile(prof),
		filepath.Join(claudeLegacyDirForProfile(prof), "auth.json"),
		filepath.Join(prof.HomePath(), ".claude", ".credentials.json"),
	}

	for _, path := range authPaths {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove %s: %w", path, err)
		}
	}

	return nil
}

// Status checks the current authentication state.
func (p *Provider) Status(ctx context.Context, prof *profile.Profile) (*provider.ProfileStatus, error) {
	status := &provider.ProfileStatus{
		HasLockFile: prof.IsLocked(),
	}

	configDir, err := prof.ClaudeConfigDir()
	if err != nil {
		return nil, err
	}
	statePath := filepath.Join(configDir, ".claude.json")
	if configDir == claudeLegacyDirForProfile(prof) {
		statePath = legacyClaudeStatePath(prof)
	}
	for _, path := range []string{filepath.Join(configDir, ".credentials.json"), filepath.Join(configDir, "auth.json"), statePath, filepath.Join(configDir, "settings.json")} {
		hasAuth, err := claudeDocumentHasAuth(path)
		if err != nil {
			status.LoggedIn = false
			status.Error = fmt.Sprintf("invalid Claude auth: %v", err)
			return status, nil
		}
		status.LoggedIn = status.LoggedIn || hasAuth
	}

	return status, nil
}

// ValidateProfile checks if the profile is correctly configured.
func (p *Provider) ValidateProfile(ctx context.Context, prof *profile.Profile) error {
	// Check home exists
	homePath := prof.HomePath()
	if _, err := os.Stat(homePath); os.IsNotExist(err) {
		return fmt.Errorf("home directory missing")
	}

	// Check xdg_config exists
	xdgConfig := prof.XDGConfigPath()
	if _, err := os.Stat(xdgConfig); os.IsNotExist(err) {
		return fmt.Errorf("xdg_config directory missing")
	}

	// Check passthrough symlinks
	mgr, err := passthrough.NewManager()
	if err != nil {
		return fmt.Errorf("create passthrough manager: %w", err)
	}

	statuses, err := mgr.VerifyPassthroughs(homePath)
	if err != nil {
		return fmt.Errorf("verify passthroughs: %w", err)
	}

	for _, s := range statuses {
		if s.SourceExists && !s.LinkValid {
			return fmt.Errorf("passthrough %s is invalid: %s", s.Path, s.Error)
		}
	}

	return nil
}

// DetectExistingAuth detects existing Claude authentication files in standard locations.
// Locations checked:
// - ~/.claude/.credentials.json (primary OAuth credentials)
// - ~/.claude.json (legacy OAuth session state)
// - ~/.config/claude-code/auth.json (current auth credentials; or $CLAUDE_CONFIG_DIR/auth.json)
func (p *Provider) DetectExistingAuth() (*provider.AuthDetection, error) {
	detection := &provider.AuthDetection{
		Provider:  p.ID(),
		Locations: []provider.AuthLocation{},
	}

	// Capture native authority without creating a keychain mirror. The shared
	// reader also keeps an explicit CLAUDE_CONFIG_DIR isolated from the default
	// login keychain and refuses to substitute a stale mirror after a denied read.
	files := p.AuthFiles()
	credentialName, credential, captureErr := authfile.ReadLiveCredential(authfile.ClaudeAuthFiles())

	// Define locations to check
	locations := []struct {
		path        string
		description string
	}{
		{
			path:        files[0].Path,
			description: "Claude Code OAuth credentials (primary location)",
		},
		{
			path:        files[1].Path,
			description: "Claude Code OAuth session state (legacy location)",
		},
		{
			path:        files[2].Path,
			description: "Claude Code auth credentials (CLAUDE_CONFIG_DIR or XDG_CONFIG_HOME)",
		},
		{
			path:        files[3].Path,
			description: "Claude Code settings (apiKeyHelper / API key mode)",
		},
	}

	for _, loc := range locations {
		authLoc := provider.AuthLocation{
			Path:        loc.path,
			Description: loc.description,
		}

		info, err := os.Stat(loc.path)
		if err != nil {
			if !os.IsNotExist(err) {
				authLoc.ValidationError = fmt.Sprintf("stat error: %v", err)
			}
		} else {
			authLoc.Exists = true
			authLoc.LastModified = info.ModTime()
			authLoc.FileSize = info.Size()
		}

		selected := captureErr == nil && filepath.Base(loc.path) == credentialName
		if selected || authLoc.Exists {
			var hasAuth bool
			if selected {
				// Exists refers to the captured source here: a keychain-only
				// login can be imported through this canonical path without a
				// mirror ever being materialized by discovery.
				if !authLoc.Exists {
					authLoc.Description += " (captured from native credential store)"
				}
				authLoc.Exists = true
				authLoc.FileSize = int64(len(credential))
				hasAuth, err = claudeDocumentBytesHaveAuth(credentialName, credential)
			} else {
				hasAuth, err = claudeDocumentHasAuth(loc.path)
			}
			authLoc.IsValid = err == nil && hasAuth
			if err != nil {
				authLoc.ValidationError = fmt.Sprintf("invalid auth: %v", err)
			} else if !hasAuth {
				authLoc.ValidationError = "no credential material in document"
			}
		}
		detection.Locations = append(detection.Locations, authLoc)

		// Native precedence, rather than unrelated file mtimes, determines
		// which account is live. An invalid primary cannot revive a stale login.
		if selected && authLoc.IsValid {
			detection.Found = true
			locCopy := authLoc
			detection.Primary = &locCopy
		}
	}

	if captureErr != nil && !errors.Is(captureErr, authfile.ErrNoCredentials) {
		return detection, fmt.Errorf("capture native Claude authentication: %w", captureErr)
	}

	// Set warning if multiple valid auth files found
	validCount := 0
	for _, loc := range detection.Locations {
		if loc.Exists && loc.IsValid {
			validCount++
		}
	}
	if validCount > 1 {
		detection.Warning = "multiple auth files found; using the native credential source"
	}

	return detection, nil
}

type claudeImportFile struct {
	path  string
	data  []byte
	entry os.FileInfo
	file  os.FileInfo
	limit int64
}

// Capture both the directory entry and the opened file so replacing a source
// with identical bytes still invalidates this particular import generation.
func readClaudeImportFile(path string, limit int64) (claudeImportFile, error) {
	snapshot := claudeImportFile{path: path, limit: limit}
	entry, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return snapshot, nil
	}
	if err != nil {
		return snapshot, fmt.Errorf("inspect Claude import source: %w", err)
	}
	f, err := os.Open(path)
	if err != nil {
		return snapshot, fmt.Errorf("read Claude import source: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return snapshot, fmt.Errorf("claude import source must be a bounded regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return snapshot, fmt.Errorf("cannot read bounded Claude import source")
	}
	current, err := os.Lstat(path)
	opened, fileErr := os.Stat(path)
	if err != nil || fileErr != nil || !os.SameFile(entry, current) || !os.SameFile(info, opened) ||
		info.Size() != opened.Size() || !info.ModTime().Equal(opened.ModTime()) {
		return snapshot, fmt.Errorf("claude import source changed while reading; retry")
	}
	snapshot.data, snapshot.entry, snapshot.file = data, entry, info
	return snapshot, nil
}

func (source claudeImportFile) checkUnchanged() error {
	current, err := readClaudeImportFile(source.path, source.limit)
	if err != nil {
		return err
	}
	if (source.entry == nil) != (current.entry == nil) || !bytes.Equal(source.data, current.data) {
		return fmt.Errorf("claude import source changed; retry")
	}
	if source.entry != nil && (!os.SameFile(source.entry, current.entry) || !os.SameFile(source.file, current.file) ||
		!source.file.ModTime().Equal(current.file.ModTime())) {
		return fmt.Errorf("claude import source generation changed; retry")
	}
	return nil
}

type claudeImportSource struct {
	credentials []byte
	binding     *identity.ClaudeIdentityBinding
	files       []claudeImportFile
	native      *authfile.AuthFileSet
}

func captureClaudeImportSource(sourcePath string, native *authfile.AuthFileSet) (*claudeImportSource, error) {
	path, err := filepath.Abs(sourcePath)
	if err != nil {
		return nil, err
	}
	file, err := readClaudeImportFile(path, authfile.MaxDiscoveryFileBytes)
	if err != nil {
		return nil, err
	}
	source := &claudeImportSource{credentials: file.data, files: []claudeImportFile{file}, native: native}
	if native != nil {
		name, data, err := authfile.ReadLiveCredential(*native)
		if err != nil {
			return nil, fmt.Errorf("capture native Claude authentication: %w", err)
		}
		if name != ".credentials.json" {
			return nil, fmt.Errorf("native Claude primary credential is unavailable")
		}
		source.credentials = data
	}
	if err := authfile.ValidateCredentialData("claude", ".credentials.json", source.credentials); err != nil {
		return nil, fmt.Errorf("claude import source does not contain usable OAuth credentials")
	}
	if hasAuth, err := claudeDocumentBytesHaveAuth(".credentials.json", source.credentials); err != nil || !hasAuth {
		return nil, fmt.Errorf("claude import source does not contain usable OAuth credentials")
	}
	var identityMetadata [2][]byte
	for index, name := range []string{"meta.json", identity.ClaudeIdentityCacheFile} {
		metadata, err := readClaudeImportFile(filepath.Join(filepath.Dir(path), name), 1<<20)
		if err != nil {
			return nil, err
		}
		source.files = append(source.files, metadata)
		identityMetadata[index] = metadata.data
	}
	// Capture both ownership records before choosing a proof. Importing a
	// valid primary record must not erase conflicting secondary evidence.
	assessment, err := identity.InspectClaudeIdentitySources(identityMetadata[0], identityMetadata[1], source.credentials)
	if err != nil {
		return nil, fmt.Errorf("cannot import Claude identity metadata: %w", err)
	}
	primary, err := identity.InspectClaudeIdentityBinding(identityMetadata[0], source.credentials)
	if err != nil {
		return nil, fmt.Errorf("cannot import Claude identity metadata: %w", err)
	}
	if primary.State == identity.ClaudeIdentityCredentialChanged {
		return nil, fmt.Errorf("saved Claude credential no longer matches its verified account and organization; repair it before importing")
	}
	source.binding = assessment.Binding
	return source, source.checkUnchanged(context.Background())
}

func (source *claudeImportSource) checkUnchanged(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, file := range source.files {
		if err := file.checkUnchanged(); err != nil {
			return err
		}
	}
	if source.native != nil {
		name, data, err := authfile.ReadLiveCredential(*source.native)
		if err != nil || name != ".credentials.json" || !bytes.Equal(data, source.credentials) {
			return fmt.Errorf("native Claude credential changed during import; retry")
		}
	}
	return nil
}

func (source *claudeImportSource) checkDestination(configDir string, prof *profile.Profile) error {
	base, err := filepath.Abs(prof.BasePath)
	if err != nil {
		return err
	}
	dir, err := filepath.Abs(configDir)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(base, dir)
	if err != nil || !filepath.IsLocal(rel) {
		return fmt.Errorf("claude import destination is outside its profile")
	}
	for current := dir; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if err == nil && (!info.IsDir() || info.Mode()&os.ModeSymlink != 0) {
			return fmt.Errorf("claude import requires private profile directories")
		}
		if current == base {
			break
		}
	}
	privateDir, privateErr := os.Stat(dir)
	for _, file := range source.files {
		sharedDir, sharedErr := os.Stat(filepath.Dir(file.path))
		if privateErr == nil && sharedErr == nil && os.SameFile(privateDir, sharedDir) {
			return fmt.Errorf("claude import destination aliases the source directory")
		}
		for _, name := range []string{".credentials.json", identity.ClaudeIdentityCacheFile, ".claude.json"} {
			if err := claudesettings.CheckPrivate(filepath.Join(dir, name), file.path); err != nil {
				return err
			}
		}
	}
	return nil
}

func (source *claudeImportSource) publish(ctx context.Context, configDir string, prof *profile.Profile) ([]string, error) {
	checkSource := func() error { return source.checkUnchanged(ctx) }
	if err := checkSource(); err != nil {
		return nil, err
	}
	if err := source.checkDestination(configDir, prof); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(configDir, 0700); err != nil {
		return nil, fmt.Errorf("create Claude config dir: %w", err)
	}
	if err := source.checkDestination(configDir, prof); err != nil {
		return nil, err
	}
	// A private staged copy lets the guarded batch use the same captured
	// generation when the native authority is keychain-only or differs from
	// an old file mirror. The original source is rechecked at each write.
	selected, err := os.CreateTemp(configDir, ".caam-import-credential-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(selected.Name())
	if _, err := selected.Write(source.credentials); err != nil {
		selected.Close()
		return nil, err
	}
	if err := selected.Close(); err != nil {
		return nil, err
	}
	target := filepath.Join(configDir, ".credentials.json")
	before, err := claudesettings.Read(target)
	if err != nil {
		return nil, err
	}
	check := func() error {
		if err := checkSource(); err != nil {
			return err
		}
		if err := source.checkDestination(configDir, prof); err != nil {
			return err
		}
		current, err := prof.ClaudeConfigDir()
		if err != nil {
			return err
		}
		if current != configDir {
			return fmt.Errorf("selected Claude config directory changed during import; retry")
		}
		return nil
	}
	credential, err := claudesettings.PrepareCredentialReplacement(selected.Name(), target, before, source.credentials,
		map[string][]byte{selected.Name(): source.credentials}, check)
	if err != nil {
		return nil, err
	}
	updates := []*claudesettings.Update{credential}
	copied := []string{target}
	cachePath := filepath.Join(configDir, identity.ClaudeIdentityCacheFile)
	cache, err := claudesettings.Read(cachePath)
	if err != nil {
		return nil, err
	}
	if source.binding != nil || cache != nil {
		update, err := claudesettings.PrepareIdentityMetadata(cachePath, target, cache, source.credentials, source.binding, check)
		if err != nil {
			return nil, err
		}
		updates, copied = append(updates, update), append(copied, cachePath)
	}
	statePath := filepath.Join(configDir, ".claude.json")
	state, err := claudesettings.Read(statePath)
	if err != nil {
		return nil, err
	}
	var account json.RawMessage
	if source.binding != nil {
		owner := source.binding.Identity
		account, err = json.Marshal(map[string]string{
			"accountUuid": owner.AccountID, "organizationUuid": owner.OrganizationID,
			"emailAddress": owner.Email, "organizationName": owner.Organization,
		})
		if err != nil {
			return nil, err
		}
	}
	stateUpdate, err := claudesettings.PrepareOAuthAccount(statePath, state, account, check)
	if err != nil {
		return nil, err
	}
	updates = append(updates, stateUpdate)
	if stateUpdate.Changed() {
		copied = append(copied, statePath)
	}
	if err := claudesettings.ApplyUpdatesWithFinalizer(updates, nil, check); err != nil {
		return nil, fmt.Errorf("publish captured Claude authentication: %w", err)
	}
	prof.GuardImportSource(checkSource)
	return copied, nil
}

// ImportAuth imports detected auth files into a profile directory.
func (p *Provider) ImportAuth(ctx context.Context, sourcePath string, prof *profile.Profile) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// The canonical native primary follows native authority, including a
	// keychain-only login. Arbitrary explicit files remain file-only imports.
	var captured *claudeImportSource
	if filepath.Base(sourcePath) == ".credentials.json" {
		var native *authfile.AuthFileSet
		files := authfile.ClaudeAuthFiles()
		if filepath.Clean(sourcePath) == filepath.Clean(files.Files[0].Path) {
			native = &files
		}
		var err error
		captured, err = captureClaudeImportSource(sourcePath, native)
		if err != nil {
			return nil, err
		}
	} else {
		info, err := os.Stat(sourcePath)
		if err != nil {
			return nil, fmt.Errorf("source auth file not found: %w", err)
		}
		if info.IsDir() {
			return nil, fmt.Errorf("source path is a directory, not a file")
		}
	}
	configDir, err := prof.ClaudeConfigDir()
	if err != nil {
		return nil, err
	}
	policy, err := claudesettings.LoadPolicy()
	if err != nil {
		return nil, err
	}
	realHome, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	sharedSettings, sharedState := claudesettings.SharedPaths(realHome)

	var copiedFiles []string

	// Determine target based on source file type
	basename := filepath.Base(sourcePath)
	if basename == ".credentials.json" || basename == "auth.json" || basename == "settings.json" || basename == ".claude.json" {
		if captured == nil {
			hasAuth, err := claudeDocumentHasAuth(sourcePath)
			if err != nil || !hasAuth {
				return nil, fmt.Errorf("source does not contain usable Claude authentication: %s", basename)
			}
		}
		ignoredDir, ignoredState := claudeLegacyDirForProfile(prof), legacyClaudeStatePath(prof)
		if configDir == ignoredDir {
			ignoredDir = claudeConfigDirForProfile(prof)
			ignoredState = filepath.Join(ignoredDir, ".claude.json")
		}
		ignoredAuth, err := profile.ClaudeDirectoryHasAuth(ignoredDir, ignoredState)
		if err != nil {
			return nil, err
		}
		sourceID, ignoredID := profile.ClaudeDirectoryAccountID(filepath.Dir(sourcePath)), profile.ClaudeDirectoryAccountID(ignoredDir)
		if captured != nil {
			creds, _ := parseClaudeCredentials(captured.credentials)
			sourceID = creds.ClaudeAiOauth.AccountID
			if captured.binding != nil {
				sourceID = captured.binding.Identity.AccountID
			}
		}
		if ignoredAuth && sourceID != "" && ignoredID != "" && sourceID != ignoredID {
			return nil, fmt.Errorf("import would create conflicting Claude accounts in legacy and XDG config directories")
		}
	}
	switch basename {
	case ".credentials.json":
		// Import one native credential store. Duplicating a rotating token
		// into the ignored directory would leave another stale generation.
		return captured.publish(ctx, configDir, prof)

	case ".claude.json":
		targetPath := filepath.Join(configDir, ".claude.json")
		update, err := claudesettings.PrepareLegacyImport(sharedState, sourcePath, targetPath, policy)
		if err != nil {
			return nil, fmt.Errorf("prepare imported Claude session settings: %w", err)
		}
		if err := update.Apply(); err != nil {
			return nil, fmt.Errorf("import .claude.json: %w", err)
		}
		copiedFiles = append(copiedFiles, targetPath)

	case "settings.json":
		targetPath := filepath.Join(configDir, "settings.json")
		update, err := claudesettings.PrepareImport(sharedSettings, sourcePath, targetPath, policy)
		if err != nil {
			return nil, fmt.Errorf("prepare imported Claude settings: %w", err)
		}
		if err := update.Apply(); err != nil {
			return nil, fmt.Errorf("import settings.json: %w", err)
		}
		copiedFiles = append(copiedFiles, targetPath)

	case "auth.json":
		if err := os.MkdirAll(configDir, 0700); err != nil {
			return nil, fmt.Errorf("create Claude config dir: %w", err)
		}
		targetPath := filepath.Join(configDir, "auth.json")
		if err := copyFile(sourcePath, targetPath); err != nil {
			return nil, fmt.Errorf("copy auth.json: %w", err)
		}
		copiedFiles = append(copiedFiles, targetPath)

	default:
		// Try to copy to a reasonable location based on the source
		if filepath.Base(filepath.Dir(sourcePath)) == "claude-code" {
			// Source is from claude-code directory
			targetDir := claudeConfigDirForProfile(prof)
			if err := os.MkdirAll(targetDir, 0700); err != nil {
				return nil, fmt.Errorf("create claude-code dir: %w", err)
			}
			targetPath := filepath.Join(targetDir, basename)
			if err := copyFile(sourcePath, targetPath); err != nil {
				return nil, fmt.Errorf("copy %s: %w", basename, err)
			}
			copiedFiles = append(copiedFiles, targetPath)
		} else {
			// Default: copy to home as is
			targetPath := filepath.Join(prof.HomePath(), basename)
			if err := copyFile(sourcePath, targetPath); err != nil {
				return nil, fmt.Errorf("copy %s: %w", basename, err)
			}
			copiedFiles = append(copiedFiles, targetPath)
		}
	}

	// Legacy key documents are legitimate native account sources too. Infer
	// their registration only when they own the selected store; importing a
	// secondary state file must not relabel an existing OAuth primary.
	if (basename == "auth.json" || basename == ".claude.json" || basename == "settings.json") &&
		!fileExists(filepath.Join(configDir, ".credentials.json")) &&
		(basename == "auth.json" || !fileExists(filepath.Join(configDir, "auth.json"))) {
		usesAPIKey, err := claudeDocumentUsesAPIKey(filepath.Join(configDir, basename))
		if err != nil {
			return nil, fmt.Errorf("inspect imported API key credential: %w", err)
		}
		if usesAPIKey {
			prof.AuthMode = string(provider.AuthModeAPIKey)
		}
	}

	return copiedFiles, nil
}

// atomicWriteFile writes data to a file atomically using temp file + fsync + rename.
func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create directory: %w", err)
	}

	tmpFile, err := os.CreateTemp(dir, filepath.Base(path)+".tmp.*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath) // Clean up on error; no-op after successful rename

	if _, err := tmpFile.Write(data); err != nil {
		tmpFile.Close()
		return fmt.Errorf("write temp file: %w", err)
	}

	if err := tmpFile.Chmod(perm); err != nil {
		tmpFile.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}

	if err := tmpFile.Sync(); err != nil {
		tmpFile.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}

	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}

	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename temp file: %w", err)
	}

	return nil
}

// copyFile copies a file from src to dst with fsync for durability.
func copyFile(src, dst string) error {
	srcFile, err := os.Open(src)
	if err != nil {
		return err
	}
	defer srcFile.Close()

	// Get source file info for permissions
	srcInfo, err := srcFile.Stat()
	if err != nil {
		return err
	}

	// Write to temp file first for atomicity
	tmpPath := dst + ".tmp"
	dstFile, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, srcInfo.Mode()&0600)
	if err != nil {
		return err
	}

	_, err = io.Copy(dstFile, srcFile)
	if err != nil {
		dstFile.Close()
		os.Remove(tmpPath)
		return err
	}

	// Sync to disk
	if err := dstFile.Sync(); err != nil {
		dstFile.Close()
		os.Remove(tmpPath)
		return err
	}

	if err := dstFile.Close(); err != nil {
		os.Remove(tmpPath)
		return err
	}

	// Atomic rename
	return os.Rename(tmpPath, dst)
}

// ValidateToken validates that the authentication token works.
// For passive validation: checks file existence, format, and expiry timestamps.
// Active validation uses a read-only provider request for a supported stored
// credential. It never refreshes a grant, runs a helper, or borrows ambient auth.
func (p *Provider) ValidateToken(ctx context.Context, prof *profile.Profile, passive bool) (*provider.ValidationResult, error) {
	result := &provider.ValidationResult{
		Provider:  p.ID(),
		Profile:   prof.Name,
		CheckedAt: timeNow(),
	}

	if passive {
		return p.validateTokenPassive(ctx, prof, result)
	}
	return p.validateTokenActive(ctx, prof, result)
}

// validateTokenPassive performs passive validation without network calls.
func (p *Provider) validateTokenPassive(ctx context.Context, prof *profile.Profile, result *provider.ValidationResult) (*provider.ValidationResult, error) {
	result.Method = "passive"
	configDir, err := prof.ClaudeConfigDir()
	if err != nil {
		result.Error = err.Error()
		return result, nil
	}
	claudeJsonPath := filepath.Join(configDir, ".claude.json")
	if configDir == claudeLegacyDirForProfile(prof) {
		claudeJsonPath = legacyClaudeStatePath(prof)
	}
	authJsonPath := filepath.Join(configDir, "auth.json")
	// Validate the exact store selected for native execution. An ignored
	// legacy credential cannot rescue an expired or malformed XDG login.
	credentials := readClaudeCredentialCandidate(filepath.Join(configDir, ".credentials.json"))
	settingsPath := filepath.Join(configDir, "settings.json")
	claudeJsonHasAuth, err := claudeDocumentHasAuth(claudeJsonPath)
	if err != nil {
		result.Error = fmt.Sprintf("invalid .claude.json: %v", err)
		return result, nil
	}
	authJsonHasAuth, err := claudeDocumentHasAuth(authJsonPath)
	if err != nil {
		result.Error = fmt.Sprintf("invalid auth.json: %v", err)
		return result, nil
	}
	authJsonExists := fileExists(authJsonPath)
	credentialsExists := credentials != nil
	settingsExists := fileExists(settingsPath)

	if !claudeJsonHasAuth && !authJsonHasAuth && !credentialsExists {
		if settingsExists || provider.AuthMode(prof.AuthMode) == provider.AuthModeAPIKey {
			hasKey, err := claudeSettingsHasAPIKey(settingsPath)
			if err != nil && settingsExists {
				result.Valid = false
				result.Error = fmt.Sprintf("invalid settings.json: %v", err)
				return result, nil
			}
			if hasKey {
				result.Valid = true
				return result, nil
			}
			result.Valid = false
			result.Error = "no API key settings found"
			return result, nil
		}

		result.Valid = false
		result.Error = "no auth files found"
		return result, nil
	}
	if !credentialsExists && authJsonExists && !authJsonHasAuth {
		result.Error = "no access credential in auth.json"
		return result, nil
	}

	// Check the selected .credentials.json candidate if any exists.
	if credentialsExists {
		if credentials.parseErr != nil {
			result.Valid = false
			result.Error = fmt.Sprintf("invalid .credentials.json: %v", credentials.parseErr)
			return result, nil
		}
		if credentials.expiresAt != nil {
			result.ExpiresAt = *credentials.expiresAt
			// Claude renews a complete grant itself. Preserve the access
			// expiry for reporting without requiring another browser login.
			if !result.ExpiresAt.After(result.CheckedAt) && !credentials.hasRefresh {
				result.Valid = false
				result.Error = "token has expired"
				return result, nil
			}
		}
	}

	// A present .credentials.json or auth.json is authoritative for token
	// expiry. Retain the structural checks above for every document, but
	// never let a secondary grant overwrite that primary's deadline or
	// renewal capability. An unknown primary expiry must remain unknown.
	// Only use legacy state expiry when neither primary file is present.
	if !credentialsExists && !authJsonExists && claudeJsonHasAuth {
		data, err := os.ReadFile(claudeJsonPath)
		if err != nil {
			result.Valid = false
			result.Error = fmt.Sprintf("cannot read .claude.json: %v", err)
			return result, nil
		}

		var claudeData map[string]interface{}
		if err := json.Unmarshal(data, &claudeData); err != nil {
			result.Valid = false
			result.Error = fmt.Sprintf("invalid JSON in .claude.json: %v", err)
			return result, nil
		}

		// Check for expiry if present
		if expiresAt, ok := claudeData["expiresAt"]; ok {
			if expStr, ok := expiresAt.(string); ok {
				if exp, err := parseExpiryTime(expStr); err == nil {
					result.ExpiresAt = exp
					if exp.Before(timeNow()) {
						result.Valid = false
						result.Error = "token has expired"
						return result, nil
					}
				}
			} else if expFloat, ok := expiresAt.(float64); ok {
				// Unix timestamp in seconds or milliseconds
				exp := parseUnixTime(expFloat)
				result.ExpiresAt = exp
				if exp.Before(timeNow()) {
					result.Valid = false
					result.Error = "token has expired"
					return result, nil
				}
			}
		}

		// No further validation needed; different versions may use different field names.
	}

	// auth.json supplies expiry only when the modern primary is absent.
	if !credentialsExists && authJsonExists {
		data, err := os.ReadFile(authJsonPath)
		if err != nil {
			result.Valid = false
			result.Error = fmt.Sprintf("cannot read auth.json: %v", err)
			return result, nil
		}

		var authData map[string]interface{}
		if err := json.Unmarshal(data, &authData); err != nil {
			result.Valid = false
			result.Error = fmt.Sprintf("invalid JSON in auth.json: %v", err)
			return result, nil
		}

		// Check for expiry in auth.json
		if expiresAt, ok := authData["expires_at"]; ok {
			if expStr, ok := expiresAt.(string); ok {
				if exp, err := parseExpiryTime(expStr); err == nil {
					result.ExpiresAt = exp
					if exp.Before(timeNow()) {
						result.Valid = false
						result.Error = "token has expired"
						return result, nil
					}
				}
			}
		}
	}

	// Generated settings may contain only shared policy while the selected
	// key lives in auth.json or legacy state. Never borrow that key from a
	// secondary document when a modern or auth.json primary owns the store.
	if provider.AuthMode(prof.AuthMode) == provider.AuthModeAPIKey && settingsExists {
		hasKey, err := claudeSettingsHasAPIKey(settingsPath)
		if err != nil {
			result.Valid = false
			result.Error = fmt.Sprintf("invalid settings.json: %v", err)
			return result, nil
		}
		if !hasKey && !credentialsExists {
			selected := claudeJsonPath
			if authJsonExists {
				selected = authJsonPath
			}
			hasKey, err = claudeDocumentUsesAPIKey(selected)
			if err != nil {
				result.Error = fmt.Sprintf("invalid selected API key credential: %v", err)
				return result, nil
			}
		}
		if !hasKey {
			result.Valid = false
			result.Error = "no API key configured in selected Claude credentials"
			return result, nil
		}
	}

	// If we got here, passive validation passed
	result.Valid = true
	return result, nil
}

// validateTokenActive performs active validation with network calls.
func (p *Provider) validateTokenActive(ctx context.Context, prof *profile.Profile, result *provider.ValidationResult) (*provider.ValidationResult, error) {
	verification, err := p.VerifyCredential(ctx, prof)
	result.Method = "passive"
	if verification.Attempts > 0 {
		result.Method = "active"
	}
	result.Valid = verification.Outcome == provider.VerificationAccepted
	result.Error = verification.Error
	result.CheckedAt, result.ExpiresAt = verification.CheckedAt, verification.ExpiresAt
	return result, err
}

// VerifyCredentialDirectory verifies one flattened saved Claude profile. Every
// credential, selector, and identity document is captured before the request and
// checked again afterward, including files that were absent. No live settings,
// keychain, helpers, native CLI, or refresh endpoint participate.
func VerifyCredentialDirectory(ctx context.Context, dir string) (*provider.CredentialVerification, error) {
	result := newClaudeVerification()
	if err := ctx.Err(); err != nil {
		return failClaudeVerification(result, provider.VerificationInconclusive, "canceled", "Claude verification was canceled"), err
	}
	if strings.TrimSpace(dir) == "" {
		return failClaudeVerification(result, provider.VerificationInvalid, "invalid_source", "Claude credential directory is required"), nil
	}
	source, err := captureClaudeVerification([]string{dir})
	if err != nil {
		return failClaudeVerification(result, provider.VerificationInvalid, "invalid_source", err.Error()), nil
	}
	return verifyClaudeDocuments(ctx, source.documents(dir, filepath.Join(dir, ".claude.json")), "", source.unchanged, result)
}

// VerifyCredential applies the same probe to the directory native execution
// selects for an isolated profile. The other native layout is guarded so a new
// XDG login cannot turn a legacy token's answer into evidence for another login.
func (p *Provider) VerifyCredential(ctx context.Context, prof *profile.Profile) (*provider.CredentialVerification, error) {
	result := newClaudeVerification()
	if err := ctx.Err(); err != nil {
		return failClaudeVerification(result, provider.VerificationInconclusive, "canceled", "Claude verification was canceled"), err
	}
	if prof == nil {
		return failClaudeVerification(result, provider.VerificationInvalid, "invalid_source", "Claude profile is required"), nil
	}
	profilePath := filepath.Join(prof.BasePath, "profile.json")
	legacyState := filepath.Join(prof.HomePath(), ".claude.json")
	source, err := captureClaudeVerification(claudeConfigDirsForProfile(prof), legacyState, profilePath)
	if err != nil {
		return failClaudeVerification(result, provider.VerificationInvalid, "invalid_source", err.Error()), nil
	}
	if captured := source.files[profilePath]; captured.info != nil {
		var metadata struct {
			Name     string `json:"name"`
			Provider string `json:"provider"`
			AuthMode string `json:"auth_mode"`
			BasePath string `json:"base_path"`
		}
		if json.Unmarshal(captured.data, &metadata) != nil {
			return failClaudeVerification(result, provider.VerificationInvalid, "invalid_source", "Claude profile metadata is malformed"), nil
		}
		if metadata.Name != prof.Name || metadata.Provider != p.ID() || metadata.AuthMode != prof.AuthMode ||
			!authfile.MatchesIsolatedRegistrationPath(prof.BasePath, metadata.BasePath) {
			return failClaudeVerification(result, provider.VerificationChanged, "credential_changed", "Claude profile selection changed; reload it and retry"), nil
		}
	}
	// Select from the bounded capture instead of Env, whose ordinary shell
	// inspection reads native files directly. Every path that could change
	// this choice is already included in the capture's generation guard.
	legacyDir, xdgDir := claudeLegacyDirForProfile(prof), claudeConfigDirForProfile(prof)
	legacyStatePath := filepath.Join(legacyDir, ".claude.json")
	if source.files[legacyStatePath].info == nil {
		legacyStatePath = legacyState
	}
	legacy := source.documents(legacyDir, legacyStatePath)
	xdg := source.documents(xdgDir, filepath.Join(xdgDir, ".claude.json"))
	for path, captured := range source.files {
		if name := filepath.Base(path); name == "settings.json" || name == ".claude.json" {
			if err := claudesettings.CheckCredentialStoreOverride(captured.data); err != nil {
				return failClaudeVerification(result, provider.VerificationInvalid, "invalid_selection", "Claude profile settings redirect the selected credential store"), nil
			}
		}
	}
	xdgAuth, legacyAuth := claudeVerificationHasAuth(xdg), claudeVerificationHasAuth(legacy)
	if xdgAuth && legacyAuth {
		xdgID, legacyID := claudeVerificationAccountID(xdg), claudeVerificationAccountID(legacy)
		if xdgID != "" && legacyID != "" && xdgID != legacyID {
			return failClaudeVerification(result, provider.VerificationInvalid, "invalid_selection", "Claude profile contains conflicting accounts in legacy and XDG stores"), nil
		}
	}
	selected := xdg
	if !xdgAuth && legacyAuth {
		selected = legacy
	}
	mode := provider.AuthMode(prof.AuthMode)
	if mode == "" {
		mode = provider.AuthModeOAuth
	}
	if mode == provider.AuthModeOAuth {
		if data, present := selected[".claude.json"]; present {
			if err := authfile.ValidateClaudeOAuthSettings(data); err != nil {
				return failClaudeVerification(result, provider.VerificationUnsupported, "unsupported_auth_selection", err.Error()), nil
			}
		}
	}
	return verifyClaudeDocuments(ctx, selected, mode, source.unchanged, result)
}

// Presence, including malformed selected documents, owns native source
// selection. A usable legacy login cannot hide a broken XDG login. This is
// Profile.ClaudeDirectoryHasAuth applied to already bounded captured bytes.
func claudeVerificationHasAuth(files map[string][]byte) bool {
	for _, name := range []string{".credentials.json", "auth.json"} {
		if _, present := files[name]; present {
			return true
		}
	}
	for _, name := range []string{"settings.json", ".claude.json"} {
		data, present := files[name]
		if !present {
			continue
		}
		if err := authfile.ValidateCredentialData("claude", name, data); !errors.Is(err, authfile.ErrNoCredentials) {
			return true
		}
		trimmed := bytes.TrimSpace(data)
		if len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(trimmed) {
			return true
		}
	}
	return false
}

// The account is only a conflict hint for native layout selection. Metadata
// that no longer binds this grant must not revive an old descriptive label.
func claudeVerificationAccountID(files map[string][]byte) string {
	if credentials, present := files[".credentials.json"]; present {
		if parsed, err := identity.ParseClaudeIdentity(credentials, files[".claude.json"]); err == nil {
			assessment, err := identity.InspectClaudeIdentitySources(files["meta.json"], files[identity.ClaudeIdentityCacheFile], credentials)
			if err != nil || assessment.State == identity.ClaudeIdentityCredentialChanged {
				return ""
			}
			if assessment.Binding != nil {
				return assessment.Binding.Identity.AccountID
			}
			return parsed.AccountID
		}
	}
	var state struct {
		Account struct {
			ID string `json:"accountUuid"`
		} `json:"oauthAccount"`
	}
	if json.Unmarshal(files[".claude.json"], &state) != nil {
		return ""
	}
	return strings.TrimSpace(state.Account.ID)
}

func newClaudeVerification() *provider.CredentialVerification {
	return &provider.CredentialVerification{CheckedAt: timeNow().UTC(), IdentityState: identity.ClaudeIdentityUnknown}
}

func failClaudeVerification(result *provider.CredentialVerification, outcome, code, message string) *provider.CredentialVerification {
	result.Outcome, result.Code, result.Error = outcome, code, message
	return result
}

var claudeVerificationNames = []string{".credentials.json", "auth.json", "settings.json", ".claude.json", "meta.json", identity.ClaudeIdentityCacheFile}

type claudeVerificationFile struct {
	info os.FileInfo
	data []byte
}

type claudeVerificationCapture struct {
	dirs  map[string]os.FileInfo
	files map[string]claudeVerificationFile
}

func captureClaudeVerification(dirs []string, extraPaths ...string) (*claudeVerificationCapture, error) {
	source := &claudeVerificationCapture{dirs: make(map[string]os.FileInfo), files: make(map[string]claudeVerificationFile)}
	paths := append([]string(nil), extraPaths...)
	for _, dir := range dirs {
		for _, name := range claudeVerificationNames {
			paths = append(paths, filepath.Join(dir, name))
		}
	}
	for _, path := range paths {
		dir := filepath.Dir(path)
		if _, seen := source.dirs[dir]; !seen {
			info, err := os.Lstat(dir)
			if err != nil && !os.IsNotExist(err) {
				return nil, errors.New("cannot inspect Claude credential directory")
			}
			if info != nil && (!info.IsDir() || info.Mode()&os.ModeSymlink != 0) {
				return nil, errors.New("Claude credential directory must not be a symlink")
			}
			source.dirs[dir] = info
		}
		file, err := readClaudeVerificationFile(path)
		if err != nil {
			return nil, err
		}
		source.files[path] = file
	}
	return source, nil
}

func readClaudeVerificationFile(path string) (claudeVerificationFile, error) {
	var file claudeVerificationFile
	before, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return file, nil
	}
	if err != nil {
		return file, errors.New("cannot read Claude credential source")
	}
	limit := authfile.CredentialFileSizeLimit("claude", filepath.Base(path))
	if name := filepath.Base(path); name == "meta.json" || name == identity.ClaudeIdentityCacheFile || name == "profile.json" {
		limit = identity.MaxClaudeIdentityBytes
	}
	if !before.Mode().IsRegular() || before.Size() > limit {
		return file, errors.New("Claude credential source must be a bounded regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return file, errors.New("cannot open Claude credential source")
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !sameClaudeVerificationFile(before, opened) {
		return file, errors.New("Claude credential source changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return file, errors.New("cannot read bounded Claude credential source")
	}
	after, err := f.Stat()
	current, pathErr := os.Lstat(path)
	if err != nil || pathErr != nil || !sameClaudeVerificationFile(opened, after) || !sameClaudeVerificationFile(opened, current) || int64(len(data)) != opened.Size() {
		return file, errors.New("Claude credential source changed while reading")
	}
	return claudeVerificationFile{info: opened, data: data}, nil
}

func sameClaudeVerificationFile(a, b os.FileInfo) bool {
	return a != nil && b != nil && a.Mode().IsRegular() && b.Mode().IsRegular() && os.SameFile(a, b) &&
		a.Mode() == b.Mode() && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

func (s *claudeVerificationCapture) unchanged() bool {
	for path, before := range s.dirs {
		after, err := os.Lstat(path)
		if before == nil && os.IsNotExist(err) {
			continue
		}
		if err != nil || before == nil || !after.IsDir() || after.Mode()&os.ModeSymlink != 0 || !os.SameFile(before, after) {
			return false
		}
	}
	for path, before := range s.files {
		after, err := readClaudeVerificationFile(path)
		if err != nil {
			return false
		}
		if before.info == nil && after.info == nil {
			continue
		}
		if !sameClaudeVerificationFile(before.info, after.info) || !bytes.Equal(before.data, after.data) {
			return false
		}
	}
	return true
}

func (s *claudeVerificationCapture) documents(dir, statePath string) map[string][]byte {
	files := make(map[string][]byte)
	for _, name := range claudeVerificationNames {
		path := filepath.Join(dir, name)
		if name == ".claude.json" {
			path = statePath
		}
		if file := s.files[path]; file.info != nil {
			files[name] = file.data
		}
	}
	return files
}

type claudeVerificationCredential struct {
	oauth   []byte
	apiKey  string
	binding *identity.ClaudeIdentityBinding
}

func verifyClaudeDocuments(ctx context.Context, files map[string][]byte, mode provider.AuthMode, unchanged func() bool, result *provider.CredentialVerification) (*provider.CredentialVerification, error) {
	selected := selectClaudeVerificationCredential(files, mode, result)
	if selected == nil {
		return result, nil
	}
	if err := ctx.Err(); err != nil {
		return failClaudeVerification(result, provider.VerificationInconclusive, "canceled", "Claude verification was canceled"), err
	}
	if !unchanged() {
		return failClaudeVerification(result, provider.VerificationChanged, "credential_changed", "Claude credential selection changed before verification; retry"), nil
	}
	transport := &claudeVerificationTransport{base: http.DefaultTransport}
	var probeErr error
	if selected.apiKey != "" {
		probeErr = probeClaudeAPIKey(ctx, selected.apiKey, transport, result)
	} else {
		var verified *identity.ClaudeIdentityBinding
		verified, probeErr = identity.VerifyClaudeCredentials(ctx, selected.oauth, &http.Client{Transport: transport})
		switch {
		case probeErr == nil && verified != nil:
			if selected.binding != nil && !identity.ClaudeSameAccount(&selected.binding.Identity, &verified.Identity) {
				result.IdentityState = "conflict"
				failClaudeVerification(result, provider.VerificationInvalid, "identity_conflict", "Claude provider identity does not match the saved account and organization")
			} else {
				result.Outcome, result.Code, result.Error = provider.VerificationAccepted, "accepted", ""
			}
		case errors.Is(probeErr, identity.ErrClaudeTokenRejected):
			failClaudeVerification(result, provider.VerificationRejected, "access_token_rejected", "Claude rejected the captured access token; its refresh capability was not checked")
		case errors.Is(probeErr, identity.ErrClaudeTokenExpired):
			failClaudeVerification(result, provider.VerificationInconclusive, "access_token_expired", "Claude access token is expired; renew it through Claude and retry verification")
		default:
			failClaudeVerification(result, provider.VerificationInconclusive, "provider_unavailable", "Claude provider acceptance could not be established")
		}
	}
	result.Attempts, result.StatusCode = transport.attempts, transport.status
	if ctx.Err() != nil {
		return failClaudeVerification(result, provider.VerificationInconclusive, "canceled", "Claude verification was canceled"), ctx.Err()
	}
	if errors.Is(probeErr, context.Canceled) || errors.Is(probeErr, context.DeadlineExceeded) {
		cause := context.Canceled
		if errors.Is(probeErr, context.DeadlineExceeded) {
			cause = context.DeadlineExceeded
		}
		return failClaudeVerification(result, provider.VerificationInconclusive, "request_interrupted", "Claude verification did not complete"), cause
	}
	if !unchanged() {
		return failClaudeVerification(result, provider.VerificationChanged, "credential_changed", "Claude credential selection changed during verification; no verdict applies to the current login"), nil
	}
	return result, nil
}

func selectClaudeVerificationCredential(files map[string][]byte, mode provider.AuthMode, result *provider.CredentialVerification) *claudeVerificationCredential {
	if mode != "" && mode != provider.AuthModeOAuth && mode != provider.AuthModeAPIKey {
		failClaudeVerification(result, provider.VerificationUnsupported, "unsupported_auth_mode", "Claude active verification does not support this authentication mode")
		return nil
	}
	key, helper, err := claudeStoredAPIKey(files)
	if err != nil {
		failClaudeVerification(result, provider.VerificationInvalid, "invalid_selection", err.Error())
		return nil
	}
	if mode == provider.AuthModeAPIKey || key != "" || helper {
		result.AuthMode = provider.AuthModeAPIKey
		if helper || key == "" {
			failClaudeVerification(result, provider.VerificationUnsupported, "credential_helper_unsupported", "Active verification requires a stored API key; helpers and ambient credentials are not executed or read")
			return nil
		}
		if _, hasOAuth := files[".credentials.json"]; hasOAuth || mode == provider.AuthModeOAuth {
			failClaudeVerification(result, provider.VerificationUnsupported, "ambiguous_auth_selection", "Claude settings and stored credentials do not select one unambiguous authentication mode")
			return nil
		}
		if err := validateClaudeAPIKeySelection(files); err != nil {
			failClaudeVerification(result, provider.VerificationUnsupported, "unsupported_auth_selection", err.Error())
			return nil
		}
		digest := sha256.Sum256([]byte("caam:claude-api-key:v1:" + key))
		result.Fingerprint = fmt.Sprintf("%x", digest)
		return &claudeVerificationCredential{apiKey: key}
	}
	result.AuthMode, result.AccessTokenOnly = provider.AuthModeOAuth, true
	for _, name := range []string{"settings.json", "auth.json", ".claude.json"} {
		data, present := files[name]
		if !present {
			continue
		}
		validate := authfile.ValidateClaudeOAuthSettings
		if name == ".claude.json" {
			validate = authfile.ValidateClaudeOAuthState
		}
		if err := validate(data); err != nil {
			failClaudeVerification(result, provider.VerificationUnsupported, "unsupported_auth_selection", err.Error())
			return nil
		}
	}
	data, present := files[".credentials.json"]
	if !present {
		failClaudeVerification(result, provider.VerificationUnsupported, "unsupported_credential_layout", "Active Claude OAuth verification requires a stored .credentials.json grant; legacy and keychain-only logins are not probed")
		return nil
	}
	credentials, err := parseClaudeCredentials(data)
	if err != nil || credentials.ClaudeAiOauth == nil || strings.TrimSpace(credentials.ClaudeAiOauth.AccessToken) == "" ||
		strings.ContainsAny(credentials.ClaudeAiOauth.AccessToken, "\r\n") {
		failClaudeVerification(result, provider.VerificationInvalid, "invalid_credential", "Claude credentials contain no valid OAuth access token")
		return nil
	}
	info, err := health.ParseClaudeCredentialExpiry(".credentials.json", data)
	if err != nil || info == nil || info.Fingerprint == "" {
		failClaudeVerification(result, provider.VerificationInvalid, "invalid_credential", "Claude credential expiry or renewal metadata is invalid")
		return nil
	}
	result.ExpiresAt, result.HasRefreshToken, result.Fingerprint = info.ExpiresAt, info.HasRefreshToken, info.Fingerprint
	assessment, err := identity.InspectClaudeIdentitySources(files["meta.json"], files[identity.ClaudeIdentityCacheFile], data)
	result.IdentityState = assessment.State
	if err != nil {
		failClaudeVerification(result, provider.VerificationInvalid, "identity_invalid_metadata", "Claude saved identity metadata is invalid or conflicts; repair it before verification")
		return nil
	}
	if assessment.State == identity.ClaudeIdentityCredentialChanged {
		failClaudeVerification(result, provider.VerificationChanged, "identity_credential_changed", "Claude saved identity belongs to another credential; verify the intended account before retrying")
		return nil
	}
	if !result.ExpiresAt.IsZero() && !result.ExpiresAt.After(timeNow()) {
		failClaudeVerification(result, provider.VerificationInconclusive, "access_token_expired", "Claude access token is expired; renew it through Claude and retry verification")
		return nil
	}
	return &claudeVerificationCredential{oauth: data, binding: assessment.Binding}
}

// A direct key must be explicitly stored in the selected documents. Recognize
// the same key fields as passive validation, but never execute apiKeyHelper or
// resolve a key from the process environment. Disagreeing declarations are not
// resolved by guessing which native Claude version would prefer them.
func claudeStoredAPIKey(files map[string][]byte) (key string, helper bool, err error) {
	add := func(raw json.RawMessage) error {
		var value *string
		if json.Unmarshal(raw, &value) != nil || value == nil {
			return errors.New("Claude stored API-key selector must be a string")
		}
		if *value == "" {
			return nil
		}
		if strings.TrimSpace(*value) != *value || strings.ContainsAny(*value, "\r\n") {
			return errors.New("Claude stored API key has an invalid format")
		}
		if key != "" && key != *value {
			return errors.New("Claude documents contain conflicting stored API keys")
		}
		key = *value
		return nil
	}
	for _, name := range []string{"settings.json", "auth.json", ".claude.json"} {
		data, present := files[name]
		if !present {
			continue
		}
		var object map[string]json.RawMessage
		if json.Unmarshal(data, &object) != nil || object == nil {
			return "", false, errors.New("Claude credential settings must contain JSON objects")
		}
		if raw, exists := object["apiKeyHelper"]; exists {
			var command *string
			if json.Unmarshal(raw, &command) != nil || command == nil {
				return "", false, errors.New("Claude apiKeyHelper must be a string")
			}
			helper = helper || strings.TrimSpace(*command) != ""
		}
		for _, field := range []string{"apiKey", "api_key", "primaryApiKey"} {
			if field == "primaryApiKey" && name != ".claude.json" {
				continue
			}
			if raw, exists := object[field]; exists {
				if err := add(raw); err != nil {
					return "", false, err
				}
			}
		}
		if raw, exists := object["env"]; exists {
			var env map[string]json.RawMessage
			if json.Unmarshal(raw, &env) != nil || env == nil {
				return "", false, errors.New("Claude settings env must contain a JSON object")
			}
			for field, raw := range env {
				if strings.EqualFold(field, "ANTHROPIC_API_KEY") {
					if field != "ANTHROPIC_API_KEY" {
						return "", false, errors.New("Claude stored API-key selector must use its canonical spelling")
					}
					if err := add(raw); err != nil {
						return "", false, err
					}
				}
			}
		}
	}
	return key, helper, nil
}

func validateClaudeAPIKeySelection(files map[string][]byte) error {
	for _, name := range []string{"settings.json", "auth.json", ".claude.json"} {
		data, present := files[name]
		if !present {
			continue
		}
		var object map[string]json.RawMessage
		if json.Unmarshal(data, &object) != nil || object == nil {
			return errors.New("Claude credential settings must contain JSON objects")
		}
		for _, field := range []string{"accessToken", "access_token", "oauthToken", "sessionKey", "claudeAiOauth"} {
			if raw, exists := object[field]; exists && string(bytes.TrimSpace(raw)) != `""` && string(bytes.TrimSpace(raw)) != "null" {
				return errors.New("Claude API-key selection also declares another authentication source")
			}
		}
		for _, field := range []string{"apiKey", "api_key", "primaryApiKey"} {
			if field == "primaryApiKey" && name != ".claude.json" {
				continue
			}
			delete(object, field)
		}
		if raw, exists := object["forceLoginMethod"]; exists {
			var method string
			if json.Unmarshal(raw, &method) != nil || (method != "" && method != "console") {
				return errors.New("Claude forceLoginMethod does not select a direct API key")
			}
			delete(object, "forceLoginMethod")
		}
		if raw, exists := object["env"]; exists {
			var env map[string]json.RawMessage
			if json.Unmarshal(raw, &env) != nil || env == nil {
				return errors.New("Claude settings env must contain a JSON object")
			}
			for field := range env {
				if strings.EqualFold(field, "ANTHROPIC_WORKSPACE_ID") {
					return errors.New("Claude workspace overrides are not supported by stored-key verification")
				}
			}
			delete(env, "ANTHROPIC_API_KEY")
			object["env"], _ = json.Marshal(env)
		}
		// Only the positively selected key fields are removed from this
		// in-memory view. Reuse the existing routing/secure-storage guard for
		// everything else; the original saved files remain byte-for-byte intact.
		filtered, _ := json.Marshal(object)
		if err := authfile.ValidateClaudeOAuthSettings(filtered); err != nil {
			return err
		}
	}
	return nil
}

type claudeVerificationTransport struct {
	base     http.RoundTripper
	status   int
	attempts int
}

func (t *claudeVerificationTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.attempts++
	resp, err := t.base.RoundTrip(req)
	if resp != nil {
		t.status = resp.StatusCode
	}
	return resp, err
}

func probeClaudeAPIKey(ctx context.Context, key string, transport http.RoundTripper, result *provider.CredentialVerification) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	// Models listing is read-only and does not send a billable inference.
	// The fixed endpoint and disabled redirects keep the selected key from
	// following settings-provided URLs, redirect targets, or ambient auth.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.anthropic.com/v1/models?limit=1", nil)
	if err != nil {
		failClaudeVerification(result, provider.VerificationInconclusive, "request_failed", "Claude verification request could not be created")
		return nil
	}
	req.Header.Set("X-Api-Key", key)
	req.Header.Set("anthropic-version", "2023-06-01")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "coding_agent_account_manager (+https://github.com/Dicklesworthstone/coding_agent_account_manager)")
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		failClaudeVerification(result, provider.VerificationInconclusive, "request_failed", "Claude provider acceptance could not be established")
		return ctx.Err()
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		failClaudeVerification(result, provider.VerificationRejected, "api_key_rejected", "Claude rejected the captured API key")
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		failClaudeVerification(result, provider.VerificationInconclusive, "provider_unavailable", "Claude provider acceptance could not be established")
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, identity.MaxClaudeIdentityBytes+1))
	if err != nil || len(data) > identity.MaxClaudeIdentityBytes {
		failClaudeVerification(result, provider.VerificationInconclusive, "invalid_response", "Claude verification response could not be read")
		return ctx.Err()
	}
	var models struct {
		Data *[]struct {
			ID   string `json:"id"`
			Type string `json:"type"`
		} `json:"data"`
		HasMore *bool `json:"has_more"`
	}
	if json.Unmarshal(data, &models) != nil || models.Data == nil || models.HasMore == nil {
		failClaudeVerification(result, provider.VerificationInconclusive, "invalid_response", "Claude models response did not establish provider acceptance")
		return nil
	}
	for _, model := range *models.Data {
		if model.ID == "" || model.Type != "model" {
			failClaudeVerification(result, provider.VerificationInconclusive, "invalid_response", "Claude models response did not establish provider acceptance")
			return nil
		}
	}
	result.Outcome, result.Code, result.Error = provider.VerificationAccepted, "accepted", ""
	return nil
}

// Helper functions

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func claudeSettingsHasAPIKey(path string) (bool, error) {
	return claudeDocumentHasAuth(path)
}

func claudeDocumentUsesAPIKey(path string) (bool, error) {
	data, err := claudesettings.Read(path)
	if err != nil {
		return false, err
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(data, &obj); err != nil {
		return false, err
	}
	fields := []string{"apiKeyHelper", "apiKey", "api_key"}
	if filepath.Base(path) == ".claude.json" {
		fields = append(fields, "primaryApiKey")
	}
	found, err := nonemptyClaudeFields(obj, fields...)
	if err != nil {
		return false, err
	}
	if raw, ok := obj["env"]; ok {
		var env map[string]json.RawMessage
		if err := json.Unmarshal(raw, &env); err != nil {
			return false, err
		}
		envKey, err := nonemptyClaudeFields(env, "ANTHROPIC_API_KEY")
		return found || envKey, err
	}
	return found, nil
}

// Mixed policy documents are not proof of a login. Accept only supported,
// nonempty credential fields, including settings-based environment credentials.
func claudeDocumentHasAuth(path string) (bool, error) {
	data, err := claudesettings.Read(path)
	if err != nil || data == nil {
		return false, err
	}
	return claudeDocumentBytesHaveAuth(filepath.Base(path), data)
}

func claudeDocumentBytesHaveAuth(name string, data []byte) (bool, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(data, &obj); err != nil || obj == nil {
		return false, fmt.Errorf("%s must contain a JSON object", name)
	}
	switch name {
	case ".credentials.json":
		creds, err := parseClaudeCredentials(data)
		if err != nil {
			return false, err
		}
		return creds.ClaudeAiOauth != nil && strings.TrimSpace(creds.ClaudeAiOauth.AccessToken) != "", nil
	case ".claude.json":
		return nonemptyClaudeFields(obj, "oauthToken", "sessionKey", "apiKey", "api_key", "primaryApiKey")
	case "auth.json":
		return nonemptyClaudeFields(obj, "accessToken", "access_token", "apiKey", "api_key")
	case "settings.json":
		found, err := nonemptyClaudeFields(obj, "apiKeyHelper", "apiKey", "api_key")
		if err != nil {
			return false, err
		}
		if raw, ok := obj["env"]; ok {
			var env map[string]json.RawMessage
			if json.Unmarshal(raw, &env) != nil || env == nil {
				return false, fmt.Errorf("settings env must contain a JSON object")
			}
			envAuth, err := nonemptyClaudeFields(env, "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN")
			return found || envAuth, err
		}
		return found, nil
	}
	return false, nil
}

func nonemptyClaudeFields(obj map[string]json.RawMessage, keys ...string) (bool, error) {
	found := false
	for _, key := range keys {
		if raw, ok := obj[key]; ok {
			var value string
			if string(raw) == "null" || json.Unmarshal(raw, &value) != nil {
				return false, fmt.Errorf("%s must be a string", key)
			}
			found = found || strings.TrimSpace(value) != ""
		}
	}
	return found, nil
}

type claudeCredentials struct {
	ClaudeAiOauth *claudeOAuth `json:"claudeAiOauth"`
}

type claudeOAuth struct {
	AccessToken  string  `json:"accessToken"`
	RefreshToken string  `json:"refreshToken"`
	ExpiresAt    float64 `json:"expiresAt"`
	AccountID    string  `json:"accountId"`
}

func parseClaudeCredentials(data []byte) (*claudeCredentials, error) {
	var creds claudeCredentials
	if err := json.Unmarshal(data, &creds); err != nil {
		return nil, err
	}
	if creds.ClaudeAiOauth != nil {
		// A missing refresh token is an access-only grant, but a present
		// null, empty or malformed token must not make a grant renewable.
		var raw struct {
			OAuth map[string]json.RawMessage `json:"claudeAiOauth"`
		}
		if err := json.Unmarshal(data, &raw); err != nil {
			return nil, err
		}
		for _, key := range []string{"accessToken", "refreshToken"} {
			if value, exists := raw.OAuth[key]; exists {
				var token string
				if json.Unmarshal(value, &token) != nil || strings.TrimSpace(token) == "" {
					return nil, fmt.Errorf("%s must be a nonempty string", key)
				}
			}
		}
		if _, exists := raw.OAuth["expiresAt"]; exists {
			expiry := creds.ClaudeAiOauth.ExpiresAt
			if expiry <= 0 || expiry >= float64(math.MaxInt64) || math.Trunc(expiry) != expiry {
				return nil, fmt.Errorf("expiresAt must be a positive millisecond timestamp")
			}
		}
	}
	return &creds, nil
}

func (c *claudeCredentials) hasToken() bool {
	if c == nil || c.ClaudeAiOauth == nil {
		return false
	}
	return c.ClaudeAiOauth.AccessToken != "" || c.ClaudeAiOauth.RefreshToken != ""
}

type credentialsInfo struct {
	expiresAt  *time.Time
	hasRefresh bool
}

func loadClaudeCredentials(path string) (*credentialsInfo, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	creds, err := parseClaudeCredentials(data)
	if err != nil {
		return nil, err
	}
	if creds.ClaudeAiOauth == nil || strings.TrimSpace(creds.ClaudeAiOauth.AccessToken) == "" {
		return nil, fmt.Errorf("no access credential in .credentials.json")
	}

	info := &credentialsInfo{hasRefresh: strings.TrimSpace(creds.ClaudeAiOauth.RefreshToken) != ""}
	if creds.ClaudeAiOauth != nil && creds.ClaudeAiOauth.ExpiresAt > 0 {
		exp := time.UnixMilli(int64(creds.ClaudeAiOauth.ExpiresAt))
		info.expiresAt = &exp
	}
	return info, nil
}

// claudeCredCandidate is one probed .credentials.json candidate.
type claudeCredCandidate struct {
	path       string
	parseErr   error
	expiresAt  *time.Time
	hasRefresh bool
}

func readClaudeCredentialCandidate(path string) *claudeCredCandidate {
	if !fileExists(path) {
		return nil
	}
	candidate := &claudeCredCandidate{path: path}
	if info, err := loadClaudeCredentials(path); err != nil {
		candidate.parseErr = err
	} else {
		candidate.expiresAt = info.expiresAt
		candidate.hasRefresh = info.hasRefresh
	}
	return candidate
}

func parseExpiryTime(s string) (time.Time, error) {
	// Try common formats
	formats := []string{
		time.RFC3339,
		time.RFC3339Nano,
		"2006-01-02T15:04:05Z",
		"2006-01-02T15:04:05-07:00",
	}
	for _, format := range formats {
		if t, err := time.Parse(format, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("cannot parse time: %s", s)
}

func parseUnixTime(f float64) time.Time {
	// If value is > 1e12, it's likely milliseconds
	if f > 1e12 {
		return time.UnixMilli(int64(f))
	}
	return time.Unix(int64(f), 0)
}

// timeNow is a variable for testing
var timeNow = time.Now

// Ensure Provider implements the interface.
var _ provider.Provider = (*Provider)(nil)
