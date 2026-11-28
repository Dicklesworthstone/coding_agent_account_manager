// Package opencode implements the provider adapter for OpenCode CLI.
//
// Authentication mechanics:
// - OpenCode stores auth in $XDG_DATA_HOME/opencode/auth.json (default ~/.local/share/opencode/auth.json).
// - Binary name: opencode
//
// Auth file swapping (PRIMARY use case):
// - Backup auth.json after logging in with each account
// - Restore to instantly switch accounts without browser login flows
package opencode

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
)

// Provider implements the OpenCode CLI adapter.
type Provider struct{}

// New creates a new OpenCode provider.
func New() *Provider {
	return &Provider{}
}

// ID returns the provider identifier.
func (p *Provider) ID() string {
	return "opencode"
}

// DisplayName returns the human-friendly name.
func (p *Provider) DisplayName() string {
	return "OpenCode"
}

// DefaultBin returns the default binary name.
func (p *Provider) DefaultBin() string {
	return "opencode"
}

// SupportedAuthModes returns the authentication modes supported by OpenCode.
func (p *Provider) SupportedAuthModes() []provider.AuthMode {
	return []provider.AuthMode{
		provider.AuthModeOAuth,
		provider.AuthModeAPIKey,
	}
}

// opencodeDataHome returns the OpenCode data directory.
func opencodeDataHome() string {
	dataHome := os.Getenv("XDG_DATA_HOME")
	if dataHome == "" {
		homeDir, _ := os.UserHomeDir()
		dataHome = filepath.Join(homeDir, ".local", "share")
	}
	return filepath.Join(dataHome, "opencode")
}

// AuthFiles returns the auth file specifications for OpenCode.
func (p *Provider) AuthFiles() []provider.AuthFileSpec {
	return []provider.AuthFileSpec{
		{
			Path:        filepath.Join(opencodeDataHome(), "auth.json"),
			Description: "OpenCode auth credentials",
			Required:    true,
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
	return nil
}

// Env returns the environment variables for running OpenCode in this profile's context.
func (p *Provider) Env(ctx context.Context, prof *profile.Profile) (map[string]string, error) {
	env := map[string]string{
		"HOME":            prof.HomePath(),
		"XDG_DATA_HOME":   filepath.Join(prof.HomePath(), ".local", "share"),
		"XDG_CONFIG_HOME": filepath.Join(prof.HomePath(), ".config"),
	}
	return env, nil
}

// Login initiates the authentication flow.
func (p *Provider) Login(ctx context.Context, prof *profile.Profile) error {
	env, err := provider.ProfileEnvironment(ctx, p, prof)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "opencode")
	cmd.Env = provider.MergeEnvironment(os.Environ(), env, nil)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	fmt.Println("Starting OpenCode login flow...")
	fmt.Println("Complete the login in the interactive session.")

	return cmd.Run()
}

// Logout clears authentication credentials.
func (p *Provider) Logout(ctx context.Context, prof *profile.Profile) error {
	authPath := filepath.Join(prof.HomePath(), ".local", "share", "opencode", "auth.json")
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

	authPath := filepath.Join(prof.HomePath(), ".local", "share", "opencode", "auth.json")
	if _, err := authfile.ReadAuthJSON(p.ID(), authPath); err == nil {
		status.LoggedIn = true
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

// DetectExistingAuth detects existing OpenCode authentication files.
func (p *Provider) DetectExistingAuth() (*provider.AuthDetection, error) {
	spec := p.AuthFiles()[0]
	return provider.DetectAuthJSON(p.ID(), spec.Path, spec.Description), nil
}

// ImportAuth imports detected auth files into a profile directory.
func (p *Provider) ImportAuth(ctx context.Context, sourcePath string, prof *profile.Profile) ([]string, error) {
	if prof == nil || prof.Provider != p.ID() || strings.TrimSpace(prof.BasePath) == "" {
		return nil, fmt.Errorf("invalid OpenCode import profile")
	}
	dataDir := filepath.Join(prof.HomePath(), ".local", "share", "opencode")
	return authfile.ImportAuthJSON(ctx, p.ID(), sourcePath, dataDir)
}

// ValidateToken checks the saved credential locally.
func (p *Provider) ValidateToken(ctx context.Context, prof *profile.Profile, passive bool) (*provider.ValidationResult, error) {
	authPath := filepath.Join(prof.HomePath(), ".local", "share", "opencode", "auth.json")
	return provider.ValidateAuthJSON(ctx, p.ID(), prof.Name, authPath, passive)
}

// Ensure Provider implements the interface.
var _ provider.Provider = (*Provider)(nil)
