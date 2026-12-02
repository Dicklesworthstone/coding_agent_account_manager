// Package agy implements the provider adapter for the Antigravity CLI (`agy`),
// Google's successor to the retired Gemini CLI (`gmi`).
//
// Authentication mechanics (verified against a live, authenticated agy install):
//   - agy is authenticated entirely by an on-disk OAuth token file:
//     ~/.gemini/antigravity-cli/antigravity-oauth-token (mode 0600).
//     Its JSON token field is either a string or an object with access_token,
//     refresh_token, and expiry. id_token_email names the Google account.
//     Copying ONLY this file to another machine authenticates agy there; the
//     token is NOT device-bound. This file is therefore the authoritative,
//     required auth artifact.
//   - When id_token_email is absent, the active Google account identity is
//     recorded in ~/.gemini/google_accounts.json:
//     {"active": "<email>", "old": [<emails>...]}.
//     This file is shared with the legacy Gemini CLI (gmi).
//   - ~/.gemini/oauth_creds.json is the shared Google OAuth credentials cache
//     (also used by gmi).
//   - ~/.gemini/antigravity-cli/settings.json holds machine configuration:
//     permission rules, trusted workspaces, the default model and telemetry.
//     It is not a credential and is never imported or swapped as account auth.
//
// Keyring behavior:
//   - On Linux over SSH (and in containers/WSL/missing D-Bus), agy falls back
//     to the on-disk token file ~/.gemini/antigravity-cli/antigravity-oauth-token.
//   - On macOS desktop sessions, agy stores its credential in the login Keychain
//     via go-keyring (service "gemini", account "antigravity", prefixed with
//     "go-keyring-base64:") and does not write the token file. caam bridges that
//     Keychain item to/from the token file when GEMINI_HOME is unset (issue #140).
//
// Auth file swapping (PRIMARY use case for caam):
//   - Backup the antigravity-oauth-token + google_accounts.json + oauth_creds.json
//     after authenticating once.
//   - Restore to instantly switch the active Antigravity (Google) account without
//     re-running the browser OAuth flow.
//
// Relationship to the gemini provider: the legacy `gemini`/`gmi` provider is kept
// intact as a separate adapter. `agy` is additive and operates on the
// Antigravity-specific token file plus the shared Google account files.
package agy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/browser"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/keychain"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/passthrough"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
)

// Provider implements the Antigravity CLI (agy) adapter.
type Provider struct{}

// KeychainSource identifies the native macOS credential without making a mirror.
const KeychainSource = "keychain:" + keychain.AgyService + "/" + keychain.AgyAccount

const tokenFilename = "antigravity-oauth-token"

// New creates a new Antigravity (agy) provider.
func New() *Provider {
	return &Provider{}
}

// ID returns the provider identifier.
func (p *Provider) ID() string {
	return "agy"
}

// DisplayName returns the human-friendly name.
func (p *Provider) DisplayName() string {
	return "Antigravity CLI (Google)"
}

// DefaultBin returns the default binary name.
func (p *Provider) DefaultBin() string {
	return "agy"
}

// SupportedAuthModes returns the authentication modes supported by agy.
// agy authenticates via Google OAuth (the antigravity-oauth-token file).
func (p *Provider) SupportedAuthModes() []provider.AuthMode {
	return []provider.AuthMode{
		provider.AuthModeOAuth,
	}
}

// geminiHome returns the base ~/.gemini directory that agy shares with the
// legacy Gemini CLI. Honors GEMINI_HOME for parity with the gemini provider.
func geminiHome() string {
	if home := os.Getenv("GEMINI_HOME"); home != "" {
		return home
	}
	homeDir, _ := os.UserHomeDir()
	return filepath.Join(homeDir, ".gemini")
}

// antigravityDir returns the antigravity-cli subdirectory under ~/.gemini.
func antigravityDir() string {
	return filepath.Join(geminiHome(), "antigravity-cli")
}

// TokenPath returns the absolute path to the authoritative agy OAuth token file.
func TokenPath() string {
	return filepath.Join(antigravityDir(), "antigravity-oauth-token")
}

// IsNativeSource identifies the currently selected login, which may be
// available through the keychain even when the canonical file is missing.
func IsNativeSource(path string) bool {
	if path == KeychainSource {
		return true
	}
	source, err := filepath.Abs(path)
	native, nativeErr := filepath.Abs(TokenPath())
	return err == nil && nativeErr == nil && source == native
}

// AccountsPath returns the absolute path to the shared Google accounts file.
func AccountsPath() string {
	return filepath.Join(geminiHome(), "google_accounts.json")
}

// OAuthCredsPath returns the absolute path to the shared Google OAuth creds cache.
func OAuthCredsPath() string {
	return filepath.Join(geminiHome(), "oauth_creds.json")
}

// SettingsPath returns the absolute path to the antigravity-cli settings file
// (permissions, trusted workspaces, default model and telemetry). This machine
// configuration is separate from AuthFiles.
func SettingsPath() string {
	return filepath.Join(antigravityDir(), "settings.json")
}

// AuthFiles returns the auth file specifications for the Antigravity CLI.
// This is the key method for auth file backup/restore.
//
// The antigravity-oauth-token is the only REQUIRED file: it alone authenticates
// agy. google_accounts.json and oauth_creds.json preserve the active email and
// shared Google credentials cache, but their absence does not break a restore.
// settings.json is machine configuration and must survive account changes.
//
// NOTE: every basename here is unique (antigravity-oauth-token,
// google_accounts.json, oauth_creds.json) so they never collide
// in the vault, even though they live in two different directories.
func (p *Provider) AuthFiles() []provider.AuthFileSpec {
	return []provider.AuthFileSpec{
		{
			Path:        TokenPath(),
			Description: "Antigravity CLI OAuth token (authoritative agy credential)",
			Required:    true,
		},
		{
			Path:        AccountsPath(),
			Description: "Active Google account for Antigravity/Gemini (google_accounts.json)",
			Required:    false,
		},
		{
			Path:        OAuthCredsPath(),
			Description: "Shared Google OAuth credentials cache (oauth_creds.json)",
			Required:    false,
		},
	}
}

// PrepareProfile sets up the profile directory structure for an isolated agy run.
func (p *Provider) PrepareProfile(ctx context.Context, prof *profile.Profile) error {
	homePath := prof.HomePath()
	if err := os.MkdirAll(homePath, 0700); err != nil {
		return fmt.Errorf("create home: %w", err)
	}

	// agy stores its token under ~/.gemini/antigravity-cli and shared files
	// under ~/.gemini; pre-create both inside the isolated home.
	if err := os.MkdirAll(filepath.Join(homePath, ".gemini", "antigravity-cli"), 0700); err != nil {
		return fmt.Errorf("create .gemini/antigravity-cli dir: %w", err)
	}

	mgr, err := passthrough.NewManager()
	if err != nil {
		return fmt.Errorf("create passthrough manager: %w", err)
	}
	if err := mgr.SetupPassthroughs(homePath); err != nil {
		return fmt.Errorf("setup passthroughs: %w", err)
	}

	// With HOME redirected, XDG config/data/state default to paths inside the
	// profile; pass through the real entries so XDG-based CLIs keep their
	// credentials (issue #69).
	if err := mgr.SetupXDGPassthroughs(homePath, filepath.Join(homePath, ".config")); err != nil {
		return fmt.Errorf("setup xdg passthroughs: %w", err)
	}

	return nil
}

// Env returns the environment variables for running agy in this profile's context.
func (p *Provider) Env(ctx context.Context, prof *profile.Profile) (map[string]string, error) {
	return map[string]string{
		"HOME":        prof.HomePath(),
		"GEMINI_HOME": filepath.Join(prof.HomePath(), ".gemini"),
	}, nil
}

// Login initiates the Antigravity authentication flow (browser OAuth).
func (p *Provider) Login(ctx context.Context, prof *profile.Profile) error {
	env, err := provider.ProfileEnvironment(ctx, p, prof)
	if err != nil {
		return err
	}

	fmt.Println("Launching Antigravity CLI (agy) for Google authentication...")
	fmt.Println("Complete the Google login when prompted.")

	cmd := exec.CommandContext(ctx, p.DefaultBin())
	cmd.Env = provider.MergeEnvironment(os.Environ(), env, nil)

	var capture *browser.OutputCapture
	if prof.HasBrowserConfig() {
		launcher := browser.NewLauncher(&browser.Config{
			Command:    prof.BrowserCommand,
			ProfileDir: prof.BrowserProfileDir,
		})
		fmt.Printf("Using browser profile: %s\n", prof.BrowserDisplayName())

		capture = browser.NewOutputCapture(os.Stdout, os.Stderr)
		capture.OnURL = func(url, source string) {
			if err := launcher.Open(url); err != nil {
				fmt.Fprintf(os.Stderr, "Warning: failed to open browser: %v\n", err)
			}
		}
		cmd.Stdout = capture.StdoutWriter()
		cmd.Stderr = capture.StderrWriter()
	} else {
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		fmt.Println("A browser window will open. Complete the login there.")
	}

	cmd.Stdin = os.Stdin

	err = cmd.Run()
	if capture != nil {
		capture.Flush()
	}
	return err
}

// Logout clears agy authentication credentials from the profile.
func (p *Provider) Logout(ctx context.Context, prof *profile.Profile) error {
	geminiDir := filepath.Join(prof.HomePath(), ".gemini")
	paths := []string{
		filepath.Join(geminiDir, "antigravity-cli", "antigravity-oauth-token"),
		filepath.Join(geminiDir, "google_accounts.json"),
		filepath.Join(geminiDir, "oauth_creds.json"),
	}
	for _, path := range paths {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove %s: %w", filepath.Base(path), err)
		}
	}
	return nil
}

// Status checks the current authentication state of the profile.
// agy is logged in when its token file is present. The token's own email, or
// its account id when it has no email, is the account. google_accounts.json
// is consulted only for an older opaque token that carries no identity.
func (p *Provider) Status(ctx context.Context, prof *profile.Profile) (*provider.ProfileStatus, error) {
	status := &provider.ProfileStatus{
		HasLockFile: prof.IsLocked(),
	}

	geminiDir := filepath.Join(prof.HomePath(), ".gemini")
	tokenPath := filepath.Join(geminiDir, "antigravity-cli", "antigravity-oauth-token")
	accountsPath := filepath.Join(geminiDir, "google_accounts.json")

	if data, err := readTokenFile(tokenPath); err == nil {
		status.LoggedIn = true
		status.AccountID = agyAccountID(data, accountsPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		status.Error = err.Error()
	}

	return status, nil
}

// agyAccountID reports the account named by the token. A parsed token wins
// even when its email is empty, so the shared Google account cache cannot
// label this login as a different CLI's active account.
func agyAccountID(token []byte, accountsPath string) string {
	if id, err := identity.ParseAgyIdentity(token); err == nil && id != nil {
		if email := strings.TrimSpace(id.Email); email != "" {
			return email
		}
		return strings.TrimSpace(id.AccountID)
	}
	return activeAccountEmail(accountsPath)
}

// ValidateProfile checks if a profile is correctly configured.
func (p *Provider) ValidateProfile(ctx context.Context, prof *profile.Profile) error {
	homePath := prof.HomePath()
	if _, err := os.Stat(homePath); os.IsNotExist(err) {
		return fmt.Errorf("home directory missing")
	}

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

// DetectExistingAuth detects existing Antigravity authentication in the standard
// system locations. Detection is read-only and never modifies original files,
// and never reads or exposes the raw token bytes beyond size/validity metadata.
func (p *Provider) DetectExistingAuth() (*provider.AuthDetection, error) {
	detection := &provider.AuthDetection{
		Provider:  p.ID(),
		Locations: []provider.AuthLocation{},
	}

	type spec struct {
		path        string
		description string
		validator   func(data []byte) (bool, string)
	}

	specs := []spec{
		{
			path:        TokenPath(),
			description: "Antigravity CLI OAuth token (authoritative agy credential)",
			validator: func(data []byte) (bool, string) {
				if err := authfile.ValidateCredentialData("agy", tokenFilename, data); err != nil {
					return false, err.Error()
				}
				return true, ""
			},
		},
		{
			path:        AccountsPath(),
			description: "Active Google account (google_accounts.json)",
			validator: func(data []byte) (bool, string) {
				var parsed map[string]interface{}
				if err := json.Unmarshal(data, &parsed); err != nil {
					return false, fmt.Sprintf("invalid JSON: %v", err)
				}
				if active, ok := parsed["active"].(string); ok && active != "" {
					return true, ""
				}
				return false, "no active account"
			},
		},
		{
			path:        OAuthCredsPath(),
			description: "Shared Google OAuth credentials cache (oauth_creds.json)",
			validator: func(data []byte) (bool, string) {
				var parsed map[string]interface{}
				if err := json.Unmarshal(data, &parsed); err != nil {
					return false, fmt.Sprintf("invalid JSON: %v", err)
				}
				if _, ok := parsed["access_token"]; ok {
					return true, ""
				}
				if _, ok := parsed["refresh_token"]; ok {
					return true, ""
				}
				return false, "missing expected OAuth fields"
			},
		},
	}

	var primary *provider.AuthLocation
	for _, s := range specs {
		authLoc := provider.AuthLocation{
			Path:        s.path,
			Description: s.description,
		}

		info, err := os.Stat(s.path)
		if err != nil {
			if !os.IsNotExist(err) {
				authLoc.ValidationError = fmt.Sprintf("stat error: %v", err)
			}
			detection.Locations = append(detection.Locations, authLoc)
			continue
		}

		authLoc.Exists = true
		authLoc.LastModified = info.ModTime()
		authLoc.FileSize = info.Size()

		data, err := readAgyFile(s.path)
		if err != nil {
			authLoc.ValidationError = fmt.Sprintf("read error: %v", err)
		} else {
			valid, verr := s.validator(data)
			authLoc.IsValid = valid
			authLoc.ValidationError = verr
		}

		detection.Locations = append(detection.Locations, authLoc)

		if authLoc.IsValid && filepath.Base(authLoc.Path) == tokenFilename {
			locCopy := authLoc
			primary = &locCopy
		}
	}

	if os.Getenv("GEMINI_HOME") == "" && keychain.Enabled() {
		kcLoc := provider.AuthLocation{
			Path:        KeychainSource,
			Description: "Antigravity CLI OAuth token (macOS login keychain)",
		}
		blob, err := readKeychainToken()
		switch {
		case err == nil:
			kcLoc.Exists = true
			kcLoc.IsValid = true
			kcLoc.FileSize = int64(len(blob))
			detection.Locations = append(detection.Locations, kcLoc)
			locCopy := kcLoc
			primary = &locCopy
		case errors.Is(err, keychain.ErrNoKeychain) || errors.Is(err, keychain.ErrNotFound):
			// No keychain item present; fall back to on-disk detection.
		default:
			kcLoc.Exists = true
			kcLoc.ValidationError = err.Error()
			detection.Locations = append(detection.Locations, kcLoc)
			return detection, fmt.Errorf("inspect native Antigravity keychain credential: %w", err)
		}
	}

	detection.Primary = primary
	detection.Found = primary != nil
	return detection, nil
}

// ImportAuth imports a detected agy auth file into a profile directory.
// Files keep their original relative location under the profile's pseudo-home so
// that a subsequent agy run (with HOME pointed at the profile) finds them.
// Only credential artifacts are accepted; settings remain machine configuration.
func (p *Provider) ImportAuth(ctx context.Context, sourcePath string, prof *profile.Profile) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if prof == nil || prof.BasePath == "" {
		return nil, errors.New("profile has no base path")
	}

	basename := filepath.Base(sourcePath)
	var targetPath string
	var data []byte
	var err error
	switch {
	case IsNativeSource(sourcePath):
		basename = tokenFilename
		data, err = readKeychainToken()
		if sourcePath != KeychainSource && (errors.Is(err, keychain.ErrNotFound) || errors.Is(err, keychain.ErrNoKeychain)) {
			data, err = readTokenFile(sourcePath)
		}
		targetPath = filepath.Join(prof.HomePath(), ".gemini", "antigravity-cli", tokenFilename)
	case basename == tokenFilename:
		data, err = readTokenFile(sourcePath)
		targetPath = filepath.Join(prof.HomePath(), ".gemini", "antigravity-cli", tokenFilename)
	case basename == "google_accounts.json" || basename == "oauth_creds.json":
		data, err = readAgyFile(sourcePath)
		targetPath = filepath.Join(prof.HomePath(), ".gemini", basename)
	default:
		return nil, fmt.Errorf("%s is not an Antigravity credential file", basename)
	}

	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := writeCapturedFile(targetPath, data); err != nil {
		return nil, fmt.Errorf("import %s: %w", basename, err)
	}

	return []string{targetPath}, nil
}

// ValidateToken validates that the agy authentication token is usable.
// Only the isolated token is inspected. This adapter has no network probe.
func (p *Provider) ValidateToken(ctx context.Context, prof *profile.Profile, passive bool) (*provider.ValidationResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !passive {
		return nil, errors.New("active agy validation is unsupported")
	}
	result := &provider.ValidationResult{
		Provider:  p.ID(),
		Profile:   prof.Name,
		CheckedAt: time.Now(),
		Method:    "passive",
	}
	tokenPath := filepath.Join(prof.HomePath(), ".gemini", "antigravity-cli", tokenFilename)
	if _, err := readTokenFile(tokenPath); err != nil {
		result.Error = err.Error()
		return result, nil
	}

	result.Valid = true
	return result, nil
}

// activeAccountEmail reads google_accounts.json and returns the active account
// email, or "" if it cannot be determined. It never returns token material.
func activeAccountEmail(accountsPath string) string {
	data, err := readAgyFile(accountsPath)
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

func readKeychainToken() ([]byte, error) {
	if os.Getenv("GEMINI_HOME") != "" || !keychain.Enabled() {
		return nil, keychain.ErrNoKeychain
	}
	data, err := keychain.ReadAgy()
	if err != nil {
		return nil, err
	}
	return data, authfile.ValidateCredentialData("agy", tokenFilename, data)
}

func readTokenFile(path string) ([]byte, error) {
	data, err := readAgyFile(path)
	if err != nil {
		return nil, err
	}
	return data, authfile.ValidateCredentialData("agy", tokenFilename, data)
}

func readAgyFile(path string) ([]byte, error) {
	limit := authfile.CredentialFileSizeLimit("agy", path)
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("Antigravity source must be a regular file of at most %d bytes", limit)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, errors.New("Antigravity source changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(data)) > limit {
		return nil, errors.New("Antigravity source exceeds the credential size limit")
	}
	return data, err
}

func writeCapturedFile(dst string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
		return err
	}

	tmpFile, err := os.CreateTemp(filepath.Dir(dst), filepath.Base(dst)+".tmp.*")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	if _, err := tmpFile.Write(data); err != nil {
		tmpFile.Close()
		return err
	}
	if err := tmpFile.Chmod(0600); err != nil {
		tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, dst)
}

// Ensure Provider implements the interface.
var _ provider.Provider = (*Provider)(nil)
