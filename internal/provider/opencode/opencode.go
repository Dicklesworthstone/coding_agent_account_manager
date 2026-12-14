// Package opencode implements the provider adapter for OpenCode CLI.
//
// OpenCode V2 stores accounts in the server's database and discovers a
// running server via its state directory. File operations on auth.json
// below refer only to the legacy credential format.
package opencode

import (
	"context"
	"encoding/json"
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
			Description: "Legacy OpenCode auth credentials",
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
	if prof == nil || prof.Provider != p.ID() || strings.TrimSpace(prof.BasePath) == "" {
		return nil, fmt.Errorf("invalid OpenCode profile")
	}
	// OpenCode's server may start in another working directory. Relative XDG
	// paths can also be ignored, allowing a fallback to the user's service.
	home, err := filepath.Abs(prof.HomePath())
	if err != nil {
		return nil, fmt.Errorf("resolve OpenCode home: %w", err)
	}
	env := map[string]string{
		"HOME":            home,
		"XDG_DATA_HOME":   filepath.Join(home, ".local", "share"),
		"XDG_CONFIG_HOME": filepath.Join(home, ".config"),
		"XDG_STATE_HOME":  filepath.Join(home, ".local", "state"),
		"XDG_CACHE_HOME":  filepath.Join(home, ".cache"),
	}
	return env, nil
}

// Login initiates the authentication flow.
func (p *Provider) Login(ctx context.Context, prof *profile.Profile) error {
	if os.Getenv("CAAM_OPENCODE_LEGACY") != "1" {
		if prof == nil || prof.Provider != p.ID() || prof.BasePath == "" {
			return errors.New("invalid OpenCode profile")
		}
		data, check, err := authfile.CaptureIsolatedRegistration(prof.BasePath)
		if err != nil {
			return err
		}
		var registered profile.Profile
		if json.Unmarshal(data, &registered) != nil || registered.Provider != p.ID() || registered.Name != prof.Name ||
			registered.AuthMode != prof.AuthMode || !authfile.MatchesIsolatedRegistrationPath(prof.BasePath, registered.BasePath) {
			return errors.New("OpenCode profile registration changed before login")
		}
		a, err := ProfileAccounts(ctx, prof, check)
		if err != nil {
			return err
		}
		_, err = a.Login(ctx, "", os.Stdin, os.Stdout, os.Stderr)
		return err
	}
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
	if err := authfile.CheckOpenCodeLegacyStore(profileDataHome(prof), false); err != nil {
		return err
	}
	authPath := filepath.Join(profileDataHome(prof), "auth.json")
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
	if err := authfile.CheckOpenCodeLegacyStore(profileDataHome(prof), false); err != nil {
		status.Error = "Inspect this profile with 'caam opencode list --profile " + prof.Name + "'. " + err.Error()
		return status, nil
	}

	authPath := filepath.Join(profileDataHome(prof), "auth.json")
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

func profileDataHome(prof *profile.Profile) string {
	return filepath.Join(prof.HomePath(), ".local", "share", "opencode")
}

// HasAccountDatabase is passive. Only an explicit request should invoke the
// CLI to inspect a database, since opening one may perform a migration.
func HasAccountDatabase(prof *profile.Profile) bool {
	return errors.Is(authfile.CheckOpenCodeLegacyStore(profileDataHome(prof), false), authfile.ErrOpenCodeDatabase)
}

// DetectExistingAuth detects existing OpenCode authentication files.
func (p *Provider) DetectExistingAuth() (*provider.AuthDetection, error) {
	if err := authfile.CheckOpenCodeLegacyStore(opencodeDataHome(), true); err != nil {
		return &provider.AuthDetection{Provider: p.ID(), Warning: err.Error()}, nil
	}
	detection := provider.DetectAuthJSON(p, profileDataHome)
	if guard := detection.GuardImport; guard != nil {
		detection.GuardImport = func(prof *profile.Profile) error {
			if err := guard(prof); err != nil {
				return err
			}
			prof.GuardImportSource(func() error {
				return authfile.CheckOpenCodeLegacyStore(opencodeDataHome(), true)
			})
			return nil
		}
	}
	return detection, nil
}

// ImportAuth imports detected auth files into a profile directory.
func (p *Provider) ImportAuth(ctx context.Context, sourcePath string, prof *profile.Profile) ([]string, error) {
	if prof == nil || prof.Provider != p.ID() || strings.TrimSpace(prof.BasePath) == "" {
		return nil, fmt.Errorf("invalid OpenCode import profile")
	}
	if err := authfile.CheckOpenCodeLegacyStore(filepath.Dir(sourcePath), true); err != nil {
		return nil, err
	}
	if err := authfile.CheckOpenCodeLegacyStore(profileDataHome(prof), false); err != nil {
		return nil, err
	}
	return authfile.ImportAuthJSON(ctx, p.ID(), sourcePath, profileDataHome(prof))
}

// ValidateToken checks the saved credential locally.
func (p *Provider) ValidateToken(ctx context.Context, prof *profile.Profile, passive bool) (*provider.ValidationResult, error) {
	if err := authfile.CheckOpenCodeLegacyStore(profileDataHome(prof), false); err != nil {
		return nil, err
	}
	authPath := filepath.Join(profileDataHome(prof), "auth.json")
	return provider.ValidateAuthJSON(ctx, p.ID(), prof.Name, authPath, passive)
}

// Ensure Provider implements the interface.
var _ provider.Provider = (*Provider)(nil)
