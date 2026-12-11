// Package cursor implements the provider adapter for Cursor CLI.
//
// Authentication mechanics:
//   - cli-config.json (authInfo metadata) lives in $CURSOR_CONFIG_DIR, else
//     $XDG_CONFIG_HOME/cursor, else ~/.cursor.
//   - File-backed credentials (auth.json) live in $XDG_CONFIG_HOME/cursor on
//     Linux (default ~/.config/cursor), ~/.cursor on macOS (where the login
//     keychain is preferred) and %APPDATA%\Cursor on Windows.
//     See authfile.ResolveCursorPaths.
//   - The agent CLI runs as cursor-agent or agent; cursor launches the editor.
//
// Auth file swapping (PRIMARY use case):
// - Backup auth files after logging in with each account
// - Restore to instantly switch accounts without browser login flows
package cursor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
)

// Provider implements the Cursor CLI adapter.
type Provider struct{}

// New creates a new Cursor provider.
func New() *Provider {
	return &Provider{}
}

// ID returns the provider identifier.
func (p *Provider) ID() string {
	return "cursor"
}

// DisplayName returns the human-friendly name.
func (p *Provider) DisplayName() string {
	return "Cursor"
}

// DefaultBin returns the default binary name.
func (p *Provider) DefaultBin() string {
	// Prefer the unambiguous alias when both official entrypoints are
	// installed. The desktop editor's "cursor" command does not run agents.
	if _, err := exec.LookPath("cursor-agent"); err == nil {
		return "cursor-agent"
	}
	if _, err := exec.LookPath("agent"); err == nil {
		return "agent"
	}
	return "cursor-agent"
}

// SupportedAuthModes returns the authentication modes supported by Cursor.
func (p *Provider) SupportedAuthModes() []provider.AuthMode {
	return []provider.AuthMode{
		provider.AuthModeOAuth,
		provider.AuthModeAPIKey,
	}
}

// goos is the platform whose Cursor path layout is used. Tests override it.
var goos = runtime.GOOS

// userPaths returns the Cursor paths for the current user's real home.
func userPaths() authfile.CursorPaths {
	homeDir, _ := os.UserHomeDir()
	return authfile.ResolveCursorPaths(homeDir, goos, os.Getenv)
}

// profileEnv pins every variable cursor-agent uses to locate its config and
// credentials, so an XDG_CONFIG_HOME or CURSOR_CONFIG_DIR inherited from the
// caller cannot point a profile at the machine-global login. The pinned
// values equal cursor-agent's defaults for that HOME, so existing profile
// layouts keep working.
func profileEnv(prof *profile.Profile) map[string]string {
	home := prof.HomePath()
	env := map[string]string{
		"HOME":              home,
		"XDG_CONFIG_HOME":   filepath.Join(home, ".config"),
		"CURSOR_CONFIG_DIR": filepath.Join(home, ".cursor"),
	}
	if goos == "windows" {
		// Windows credentials live under %APPDATA%, which HOME does not move.
		env["APPDATA"] = filepath.Join(home, "AppData", "Roaming")
	}
	return env
}

// profilePaths returns the Cursor paths cursor-agent uses inside a profile.
func profilePaths(prof *profile.Profile) authfile.CursorPaths {
	env := profileEnv(prof)
	lookup := func(k string) string {
		return env[k]
	}
	return authfile.ResolveCursorPaths(prof.HomePath(), goos, lookup)
}

// legacyAuthPath is where older caam versions and older cursor-agent
// releases kept auth.json inside a profile.
func legacyAuthPath(prof *profile.Profile) string {
	return filepath.Join(prof.HomePath(), ".cursor", "auth.json")
}

// AuthFiles returns the auth file specifications for Cursor, resolved the
// way cursor-agent resolves them (see authfile.ResolveCursorPaths).
func (p *Provider) AuthFiles() []provider.AuthFileSpec {
	set := authfile.CursorAuthFiles()
	specs := make([]provider.AuthFileSpec, 0, len(set.Files))
	for _, f := range set.Files {
		specs = append(specs, provider.AuthFileSpec{
			Path:        f.Path,
			Description: f.Description,
			Required:    f.Required,
		})
	}
	return specs
}

// hasAuthInfo reports whether the file at path is a Cursor cli-config.json that
// contains a non-empty "authInfo" object. The cli-config.json file also holds
// non-secret permission/config data, so merely being valid JSON is not enough
// to consider the account "logged in".
func hasAuthInfo(path string) bool {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	valid, err := authfile.CursorConfigAuthInfo(data)
	return err == nil && valid
}

// PrepareProfile sets up the profile directory structure.
func (p *Provider) PrepareProfile(ctx context.Context, prof *profile.Profile) error {
	homePath := prof.HomePath()
	if err := os.MkdirAll(homePath, 0700); err != nil {
		return fmt.Errorf("create home: %w", err)
	}
	return nil
}

// Env returns the environment variables for running Cursor in this profile's context.
func (p *Provider) Env(ctx context.Context, prof *profile.Profile) (map[string]string, error) {
	env, _, err := p.CaptureEnvironment(ctx, prof)
	return env, err
}

// UnsetEnvironment clears names only. Cleanup must remain available after a
// saved credential is removed, corrupted, or no longer matches its registration.
func (p *Provider) UnsetEnvironment(ctx context.Context, prof *profile.Profile) (provider.EnvironmentChanges, error) {
	if err := ctx.Err(); err != nil {
		return provider.EnvironmentChanges{}, err
	}
	if prof == nil {
		return provider.EnvironmentChanges{}, fmt.Errorf("Cursor profile is required")
	}
	changes := provider.EnvironmentChanges{Set: map[string]string{}, Unset: []string{"CURSOR_API_KEY", "CURSOR_AUTH_TOKEN"}}
	for key := range profileEnv(prof) {
		changes.Unset = append(changes.Unset, key)
	}
	if runtime.GOOS == "windows" {
		changes.Unset = append(changes.Unset, "USERPROFILE", "HOMEDRIVE", "HOMEPATH")
	}
	sort.Strings(changes.Unset)
	return changes, nil
}

// CaptureEnvironment selects a saved API key before considering ambient
// enrollment input. A present canonical credential always owns the selection;
// older profiles use the legacy file only when the canonical file is absent.
// The returned check retains that choice through launch or environment export.
func (p *Provider) CaptureEnvironment(ctx context.Context, prof *profile.Profile) (map[string]string, func() error, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if prof == nil || strings.TrimSpace(prof.BasePath) == "" {
		return nil, nil, fmt.Errorf("Cursor profile directory is required")
	}
	if provider.AuthMode(prof.AuthMode) != provider.AuthModeAPIKey {
		return profileEnv(prof), nil, nil
	}
	root, err := filepath.Abs(prof.BasePath)
	if err != nil {
		return nil, nil, err
	}
	selected := *prof
	selected.BasePath = root
	env := profileEnv(&selected)
	var directories, files []func() error
	seen := make(map[string]bool)
	capture := func(path string) ([]byte, error) {
		rel, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return nil, fmt.Errorf("Cursor credential source is outside the selected profile")
		}
		var parents []string
		for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
			parents = append(parents, dir)
			if dir == root {
				break
			}
		}
		for i := len(parents) - 1; i >= 0; i-- {
			dir := parents[i]
			if seen[dir] {
				continue
			}
			check, err := captureCursorDirectory(dir, dir == root)
			if err != nil {
				return nil, err
			}
			seen[dir] = true
			directories = append(directories, check)
		}
		data, check, err := authfile.CaptureIsolatedFile(path, authfile.MaxDiscoveryFileBytes)
		if err != nil {
			return nil, fmt.Errorf("inspect selected Cursor credential: %w", err)
		}
		files = append(files, check)
		return data, nil
	}
	metadata, err := capture(selected.MetaPath())
	if err != nil {
		return nil, nil, err
	}
	if metadata == nil && filepath.Base(root) == selected.Name && filepath.Base(filepath.Dir(root)) == p.ID() {
		return nil, nil, fmt.Errorf("isolated Cursor registration disappeared before selection")
	}
	if metadata != nil {
		data, check, err := authfile.CaptureIsolatedRegistration(root)
		if err != nil {
			return nil, nil, err
		}
		var registered profile.Profile
		if json.Unmarshal(data, &registered) != nil || registered.Provider != p.ID() || registered.Name != selected.Name ||
			registered.AuthMode != selected.AuthMode || !authfile.MatchesIsolatedRegistrationPath(root, registered.BasePath) {
			return nil, nil, fmt.Errorf("isolated Cursor registration no longer matches the selected account")
		}
		files = append(files, check)
	}
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		for _, checks := range [][]func() error{directories, files, directories} {
			for _, unchanged := range checks {
				if err := unchanged(); err != nil {
					return err
				}
			}
		}
		return ctx.Err()
	}
	paths := profilePaths(&selected)
	for _, path := range uniquePaths(paths.AuthFile, legacyAuthPath(&selected)) {
		data, err := capture(path)
		if err != nil {
			return nil, nil, err
		}
		if data == nil {
			continue
		}
		key, err := cursorStoredAPIKey(data)
		if err != nil {
			return nil, nil, err
		}
		env["CURSOR_API_KEY"] = key
		if err := check(); err != nil {
			return nil, nil, err
		}
		return env, check, nil
	}
	// Metadata can describe a native-keychain login, but cannot supply the key
	// owned by this API-key profile. Do not relabel that account using an
	// unrelated parent-shell key or export an ambiguous enrollment context.
	config, err := capture(filepath.Join(paths.ConfigDir, "cli-config.json"))
	if err != nil {
		return nil, nil, err
	}
	if config != nil {
		hasAuth, err := authfile.CursorConfigAuthInfo(config)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid selected Cursor configuration: %w", err)
		}
		if hasAuth {
			return nil, nil, fmt.Errorf("Cursor API-key profile has native login metadata but no saved API key; import or enroll its own key first")
		}
	}
	if err := check(); err != nil {
		return nil, nil, err
	}
	return env, check, nil
}

// Empty directories may be created by normal runner preparation, but existing
// parents cannot be replaced or redirected. File checks separately retain
// absence so a newly enrolled canonical login cannot replace a legacy choice.
func captureCursorDirectory(path string, required bool) (func() error, error) {
	before, err := os.Lstat(path)
	if err != nil && (!os.IsNotExist(err) || required) {
		return nil, fmt.Errorf("inspect Cursor profile directory: %w", err)
	}
	if before != nil && !before.IsDir() {
		return nil, fmt.Errorf("Cursor API-key profile requires private, non-symlink directories")
	}
	return func() error {
		current, err := os.Lstat(path)
		if before == nil && os.IsNotExist(err) {
			return nil
		}
		if err != nil || !current.IsDir() || before != nil && !os.SameFile(before, current) {
			return fmt.Errorf("Cursor profile directory changed before launch")
		}
		return nil
	}, nil
}

func cursorStoredAPIKey(data []byte) (string, error) {
	if err := authfile.ValidateCredentialData("cursor", "auth.json", data); err != nil {
		return "", fmt.Errorf("invalid selected Cursor credential: %w", err)
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(data, &fields) // The shared validator required an object.
	var key string
	if json.Unmarshal(fields["apiKey"], &key) != nil || strings.TrimSpace(key) == "" {
		return "", fmt.Errorf("selected Cursor credential has no saved API key; re-import the selected login with its correct authentication mode")
	}
	if strings.ContainsAny(key, " \t\r\n\x00") {
		return "", fmt.Errorf("selected Cursor API key contains invalid whitespace or control bytes")
	}
	// The native apiKey slot is authoritative. Recognized alternate spellings
	// cannot silently supply another account beside a cached access token.
	for _, name := range []string{"api_key", "OPENAI_API_KEY"} {
		raw, present := fields[name]
		if !present || strings.TrimSpace(string(raw)) == "null" {
			continue
		}
		var alias string
		if json.Unmarshal(raw, &alias) != nil || alias != "" && alias != key {
			return "", fmt.Errorf("selected Cursor API key conflicts with another saved key field")
		}
	}
	return key, nil
}

// Login initiates the authentication flow.
func (p *Provider) Login(ctx context.Context, prof *profile.Profile) error {
	env, err := provider.ProfileEnvironment(ctx, p, prof)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, p.DefaultBin(), "login")
	cmd.Env = provider.MergeEnvironment(os.Environ(), env, nil)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	fmt.Println("Starting Cursor login flow...")
	fmt.Println("Complete the login in your browser.")

	if err := env.CheckUnchanged(ctx); err != nil {
		return fmt.Errorf("Cursor profile changed before login: %w", err)
	}
	return cmd.Run()
}

// Logout clears authentication credentials.
func (p *Provider) Logout(ctx context.Context, prof *profile.Profile) error {
	// Metadata is fallback login evidence when auth.json is absent. Remove
	// only that evidence, preserving model choices, permissions, and settings.
	configPath := filepath.Join(profilePaths(prof).ConfigDir, "cli-config.json")
	if info, err := os.Stat(configPath); err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("Cursor config is not a regular file: %s", configPath)
		}
		data, err := os.ReadFile(configPath)
		if err != nil {
			return fmt.Errorf("read Cursor config: %w", err)
		}
		var config map[string]json.RawMessage
		if err := json.Unmarshal(data, &config); err != nil || config == nil {
			return fmt.Errorf("Cursor config must be a JSON object")
		}
		if _, exists := config["authInfo"]; exists {
			delete(config, "authInfo")
			data, err = json.MarshalIndent(config, "", "  ")
			if err != nil {
				return err
			}
			if err := writePrivateConfig(configPath, data); err != nil {
				return fmt.Errorf("clear Cursor authInfo: %w", err)
			}
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect Cursor config: %w", err)
	}
	for _, authPath := range uniquePaths(profilePaths(prof).AuthFile, legacyAuthPath(prof)) {
		if err := os.Remove(authPath); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove %s: %w", authPath, err)
		}
	}
	return nil
}

func writePrivateConfig(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".cursor-config-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// uniquePaths returns the non-empty paths in order without duplicates.
func uniquePaths(paths ...string) []string {
	out := make([]string, 0, len(paths))
	seen := make(map[string]bool, len(paths))
	for _, p := range paths {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

// Status checks the current authentication state.
func (p *Provider) Status(ctx context.Context, prof *profile.Profile) (*provider.ProfileStatus, error) {
	validation, err := p.ValidateToken(ctx, prof, true)
	if err != nil {
		return nil, err
	}
	status := &provider.ProfileStatus{
		HasLockFile: prof.IsLocked(),
		LoggedIn:    validation.Valid,
		Error:       validation.Error,
	}
	if !validation.ExpiresAt.IsZero() {
		status.ExpiresAt = validation.ExpiresAt.UTC().Format(time.RFC3339)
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

// DetectExistingAuth detects existing Cursor authentication files.
func (p *Provider) DetectExistingAuth() (*provider.AuthDetection, error) {
	detection := &provider.AuthDetection{
		Provider:  p.ID(),
		Locations: []provider.AuthLocation{},
	}

	paths := userPaths()

	// cli-config metadata is useful for a native-keychain login only when
	// the canonical file-backed credential is absent.
	cliConfigPath := filepath.Join(paths.ConfigDir, "cli-config.json")
	cliLoc := provider.AuthLocation{
		Path:        cliConfigPath,
		Description: "Cursor CLI auth (authInfo)",
	}
	if info, err := os.Stat(cliConfigPath); err != nil {
		if !os.IsNotExist(err) {
			cliLoc.ValidationError = fmt.Sprintf("stat error: %v", err)
		}
	} else {
		cliLoc.Exists = true
		cliLoc.LastModified = info.ModTime()
		cliLoc.FileSize = info.Size()
		if hasAuthInfo(cliConfigPath) {
			cliLoc.IsValid = true
		} else {
			cliLoc.ValidationError = "no non-empty authInfo object"
		}
	}
	detection.Locations = append(detection.Locations, cliLoc)
	// A present canonical file takes precedence, including a broken source.
	authPath := paths.AuthFile
	authLoc := provider.AuthLocation{
		Path:        authPath,
		Description: "Cursor CLI auth credentials",
	}
	authAbsent := false
	if info, err := os.Lstat(authPath); err != nil {
		authAbsent = os.IsNotExist(err)
		if !os.IsNotExist(err) {
			authLoc.ValidationError = fmt.Sprintf("stat error: %v", err)
		}
	} else {
		authLoc.Exists = true
		authLoc.LastModified = info.ModTime()
		authLoc.FileSize = info.Size()
		if err := authfile.ValidateCursorAuthFile(authPath); err != nil {
			authLoc.ValidationError = err.Error()
		} else {
			authLoc.IsValid = true
		}
	}
	detection.Locations = append(detection.Locations, authLoc)
	if authLoc.Exists && authLoc.IsValid && detection.Primary == nil {
		detection.Found = true
		locCopy := authLoc
		detection.Primary = &locCopy
	} else if authAbsent && cliLoc.IsValid {
		detection.Found = true
		locCopy := cliLoc
		detection.Primary = &locCopy
	}

	return detection, nil
}

// ImportAuth imports detected auth files into a profile directory.
func (p *Provider) ImportAuth(ctx context.Context, sourcePath string, prof *profile.Profile) ([]string, error) {
	info, err := os.Stat(sourcePath)
	if err != nil {
		return nil, fmt.Errorf("source auth file not found: %w", err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("source path is a directory, not a file")
	}

	// Place each file where cursor-agent reads it inside the profile.
	paths := profilePaths(prof)
	basename := filepath.Base(sourcePath)
	var targetPath string
	switch basename {
	case "auth.json":
		targetPath = paths.AuthFile
	case "cli-config.json":
		targetPath = filepath.Join(paths.ConfigDir, basename)
	default:
		targetPath = filepath.Join(prof.HomePath(), ".cursor", basename)
	}
	if err := copyFile(sourcePath, targetPath); err != nil {
		return nil, fmt.Errorf("copy %s: %w", basename, err)
	}

	return []string{targetPath}, nil
}

// ValidateToken validates that the authentication token works.
func (p *Provider) ValidateToken(ctx context.Context, prof *profile.Profile, passive bool) (*provider.ValidationResult, error) {
	if !passive {
		return nil, fmt.Errorf("active Cursor validation is not supported; use passive credential checks")
	}
	result := &provider.ValidationResult{
		Provider:  p.ID(),
		Profile:   prof.Name,
		Method:    "passive",
		CheckedAt: time.Now(),
	}

	paths := profilePaths(prof)

	for _, authPath := range uniquePaths(paths.AuthFile, legacyAuthPath(prof)) {
		if err := authfile.ValidateCursorAuthFile(authPath); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			result.Error = err.Error()
			return result, nil
		}
		info, err := health.ParseCursorExpiry(authPath)
		if err != nil && !errors.Is(err, health.ErrNoExpiry) {
			result.Error = fmt.Sprintf("read Cursor expiry: %v", err)
			return result, nil
		}
		if info != nil && !info.Renewable {
			result.ExpiresAt = info.ExpiresAt
			if !info.ExpiresAt.After(result.CheckedAt) {
				result.Error = fmt.Sprintf("Cursor session expired; log in again with 'caam login cursor %s'", prof.Name)
				return result, nil
			}
		}
		// A stored API key can re-mint its cached JWT, so that JWT's deadline
		// is not a login expiry. An opaque access token has unknown expiry.
		result.Valid = true
		return result, nil
	}

	result.Valid = hasAuthInfo(filepath.Join(paths.ConfigDir, "cli-config.json"))
	if !result.Valid {
		result.Error = "no Cursor credentials or native-keychain authInfo found; log in again"
	}
	return result, nil
}

// copyFile copies a file from src to dst atomically.
func copyFile(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}

	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}

	tmpPath := dst + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0600); err != nil {
		return err
	}

	return os.Rename(tmpPath, dst)
}

// Ensure Provider implements the interface.
var _ provider.Provider = (*Provider)(nil)
var _ provider.ProfileEnvironmentCapturer = (*Provider)(nil)
