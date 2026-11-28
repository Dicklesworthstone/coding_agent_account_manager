// Package grok implements the provider adapter for xAI's official Grok CLI
// ("Grok Build").
//
// Authentication mechanics (confirmed from the official installer at
// https://x.ai/cli/install.sh and the CLI's bundled documentation):
//   - `grok login` writes the account credential to $GROK_HOME/auth.json
//     (default ~/.grok/auth.json).
//   - config.toml in the same directory carries CLI configuration.
//   - GROK_HOME overrides the config directory (default ~/.grok), which makes
//     per-profile isolation possible.
//   - Binary name: grok (installed to ~/.grok/bin/grok).
//
// Auth file swapping (PRIMARY use case):
//   - Backup auth.json (+ config.toml) after logging in with each account
//   - Restore to instantly switch accounts without browser login flows
//
// Note: the enterprise GROK_DEPLOYMENT_KEY environment variable takes
// precedence over auth.json in the official installer's auth flow; when it is
// set, a swapped auth.json is ignored by the CLI.
//
// Disambiguation: the unaffiliated community CLI superagent-ai/grok-cli also
// uses ~/.grok/ (grok.db, user-settings.json); this adapter touches only the
// official Grok Build files (auth.json, config.toml).
package grok

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
)

// Provider implements the Grok Build CLI adapter.
type Provider struct{}

// New creates a new Grok provider.
func New() *Provider {
	return &Provider{}
}

// ID returns the provider identifier.
func (p *Provider) ID() string {
	return "grok"
}

// DisplayName returns the human-friendly name.
func (p *Provider) DisplayName() string {
	return "Grok Build (xAI)"
}

// DefaultBin returns the default binary name.
func (p *Provider) DefaultBin() string {
	return "grok"
}

// SupportedAuthModes returns the authentication modes supported by Grok Build.
func (p *Provider) SupportedAuthModes() []provider.AuthMode {
	return []provider.AuthMode{
		provider.AuthModeOAuth,
	}
}

// grokHome returns the Grok config directory ($GROK_HOME, default ~/.grok).
func grokHome() string {
	if home := os.Getenv("GROK_HOME"); home != "" {
		return home
	}
	homeDir, _ := os.UserHomeDir()
	return filepath.Join(homeDir, ".grok")
}

// profileGrokHome returns the Grok config directory inside a profile's
// isolated HOME.
func profileGrokHome(prof *profile.Profile) string {
	return filepath.Join(prof.HomePath(), ".grok")
}

// AuthFiles returns the auth file specifications for Grok Build.
func (p *Provider) AuthFiles() []provider.AuthFileSpec {
	home := grokHome()
	return []provider.AuthFileSpec{
		{
			Path:        filepath.Join(home, "auth.json"),
			Description: "Grok Build CLI login credential (written by 'grok login')",
			Required:    true,
		},
		{
			Path:        filepath.Join(home, "config.toml"),
			Description: "Grok Build CLI configuration",
			Required:    false,
		},
	}
}

// PrepareProfile sets up the profile directory structure.
func (p *Provider) PrepareProfile(ctx context.Context, prof *profile.Profile) error {
	// Create home directory for isolated context
	homePath := prof.HomePath()
	if err := os.MkdirAll(homePath, 0700); err != nil {
		return fmt.Errorf("create home: %w", err)
	}
	if err := os.MkdirAll(profileGrokHome(prof), 0700); err != nil {
		return fmt.Errorf("create grok home: %w", err)
	}
	return nil
}

// Env returns the environment variables for running Grok Build in this
// profile's context. GROK_HOME is pinned explicitly (documented CLI override
// for the config directory) in addition to HOME.
func (p *Provider) Env(ctx context.Context, prof *profile.Profile) (map[string]string, error) {
	env := map[string]string{
		"HOME":      prof.HomePath(),
		"GROK_HOME": profileGrokHome(prof),
	}
	return env, nil
}

// Login initiates the authentication flow (`grok login`, browser OIDC).
func (p *Provider) Login(ctx context.Context, prof *profile.Profile) error {
	env, err := provider.ProfileEnvironment(ctx, p, prof)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "grok", "login")
	cmd.Env = provider.MergeEnvironment(os.Environ(), env, nil)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	fmt.Println("Starting Grok Build login flow...")
	fmt.Println("Complete the login in the browser window that opens.")

	return cmd.Run()
}

// Logout clears authentication credentials.
func (p *Provider) Logout(ctx context.Context, prof *profile.Profile) error {
	authPath := filepath.Join(profileGrokHome(prof), "auth.json")
	if err := os.Remove(authPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove auth.json: %w", err)
	}
	return nil
}

// Status checks the current authentication state.
func (p *Provider) Status(ctx context.Context, prof *profile.Profile) (*provider.ProfileStatus, error) {
	status := &provider.ProfileStatus{
		HasLockFile: prof.IsLocked(),
	}

	authPath := filepath.Join(profileGrokHome(prof), "auth.json")
	data, err := authfile.ReadAuthJSON(p.ID(), authPath)
	if err == nil {
		status.LoggedIn = true
		// Best-effort identity extraction for display.
		if id, err := identity.ParseGrokAuth(data); err == nil && id != nil {
			status.AccountID = id.Email
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		status.Error = err.Error()
	}

	return status, nil
}

// ValidateProfile checks if the profile is correctly configured.
func (p *Provider) ValidateProfile(ctx context.Context, prof *profile.Profile) error {
	homePath := prof.HomePath()
	if _, err := os.Stat(homePath); os.IsNotExist(err) {
		return fmt.Errorf("home directory missing")
	}
	return nil
}

// DetectExistingAuth detects existing Grok Build authentication files.
func (p *Provider) DetectExistingAuth() (*provider.AuthDetection, error) {
	spec := p.AuthFiles()[0]
	return provider.DetectAuthJSON(p.ID(), spec.Path, spec.Description), nil
}

// ImportAuth imports detected auth files into a profile directory.
func (p *Provider) ImportAuth(ctx context.Context, sourcePath string, prof *profile.Profile) ([]string, error) {
	if prof == nil || prof.Provider != p.ID() || strings.TrimSpace(prof.BasePath) == "" {
		return nil, fmt.Errorf("invalid Grok import profile")
	}
	return authfile.ImportAuthJSON(ctx, p.ID(), sourcePath, profileGrokHome(prof))
}

// ValidateToken checks the saved credential locally.
func (p *Provider) ValidateToken(ctx context.Context, prof *profile.Profile, passive bool) (*provider.ValidationResult, error) {
	authPath := filepath.Join(profileGrokHome(prof), "auth.json")
	return provider.ValidateAuthJSON(ctx, p.ID(), prof.Name, authPath, passive)
}

// Ensure Provider implements the interface.
var _ provider.Provider = (*Provider)(nil)
