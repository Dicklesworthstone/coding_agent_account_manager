// Package gemini implements the provider adapter for Google Gemini CLI.
//
// Authentication mechanics (from research):
// - Interactive mode presents three auth paths:
//  1. Login with Google (recommended for AI Pro/Ultra) - browser OAuth via localhost redirect
//  2. Gemini API key (GEMINI_API_KEY)
//  3. Vertex AI (ADC / service account / Google API key)
//
// - "Login with Google" opens browser and uses localhost redirect; credentials cached locally.
// - Gemini CLI auto-loads env vars from first .env found searching upward, then ~/.gemini/.env.
// - For Vertex AI: supports gcloud auth application-default login, service account JSON, etc.
//
// Context isolation for caam:
// - Set HOME to pseudo-home directory to isolate cached Google login tokens.
// - For Vertex AI profiles, also set CLOUDSDK_CONFIG for gcloud credential isolation.
//
// Auth file swapping (PRIMARY use case):
// - Backup ~/.gemini/settings.json and oauth files after logging in
// - Restore to instantly switch Gemini Ultra accounts without browser login flows
package gemini

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/browser"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/passthrough"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
)

// Provider implements the Gemini CLI adapter.
type Provider struct{}

// New creates a new Gemini provider.
func New() *Provider {
	return &Provider{}
}

// ID returns the provider identifier.
func (p *Provider) ID() string {
	return "gemini"
}

// DisplayName returns the human-friendly name.
func (p *Provider) DisplayName() string {
	return "Gemini CLI (Google Gemini Ultra)"
}

// DefaultBin returns the default binary name.
func (p *Provider) DefaultBin() string {
	return "gemini"
}

// SupportedAuthModes returns the authentication modes supported by Gemini.
func (p *Provider) SupportedAuthModes() []provider.AuthMode {
	return []provider.AuthMode{
		provider.AuthModeOAuth,     // Login with Google (Gemini Ultra subscription)
		provider.AuthModeAPIKey,    // Gemini API key
		provider.AuthModeVertexADC, // Vertex AI with Application Default Credentials
	}
}

// geminiHome returns the Gemini home directory.
func geminiHome() string {
	return authfile.GeminiHome()
}

// AuthFiles returns the auth file specifications for Gemini CLI.
// This is the key method for auth file backup/restore.
func (p *Provider) AuthFiles() []provider.AuthFileSpec {
	return []provider.AuthFileSpec{
		{
			Path:        filepath.Join(geminiHome(), "settings.json"),
			Description: "Gemini CLI settings with Google OAuth state (Gemini Ultra subscription)",
			Required:    true,
		},
		{
			Path:        filepath.Join(geminiHome(), "oauth_creds.json"),
			Description: "Gemini CLI OAuth credentials cache",
			Required:    false,
		},
		{
			Path:        filepath.Join(geminiHome(), ".env"),
			Description: "Gemini API key (.env file)",
			Required:    false,
		},
	}
}

// PrepareProfile sets up the profile directory structure.
func (p *Provider) PrepareProfile(ctx context.Context, prof *profile.Profile) error {
	// Create pseudo-home directory
	homePath := prof.HomePath()
	if err := os.MkdirAll(homePath, 0700); err != nil {
		return fmt.Errorf("create home: %w", err)
	}

	// Create .gemini directory under home (for .env if needed)
	geminiDir := filepath.Join(homePath, ".gemini")
	if err := os.MkdirAll(geminiDir, 0700); err != nil {
		return fmt.Errorf("create .gemini dir: %w", err)
	}

	// For Vertex AI mode, create gcloud config directory
	if provider.AuthMode(prof.AuthMode) == provider.AuthModeVertexADC {
		gcloudDir := filepath.Join(prof.BasePath, "gcloud")
		if err := os.MkdirAll(gcloudDir, 0700); err != nil {
			return fmt.Errorf("create gcloud dir: %w", err)
		}
	}

	// Set up passthrough symlinks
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

// Env returns the environment variables for running Gemini in this profile's context.
func (p *Provider) Env(ctx context.Context, prof *profile.Profile) (map[string]string, error) {
	env, _, err := p.CaptureEnvironment(ctx, prof)
	return env, err
}

// CaptureEnvironment binds a saved API key and its selection to the registered
// account until process startup or environment export. An unenrolled profile
// can still receive its key from the caller's environment; a present, invalid
// saved source cannot silently fall back to that unrelated key.
func (p *Provider) CaptureEnvironment(ctx context.Context, prof *profile.Profile) (map[string]string, func() error, error) {
	return p.CaptureEnvironmentInDir(ctx, prof, "")
}

// CaptureEnvironmentInDir binds the saved account to the settings Gemini will
// read in the child's working directory, which can differ from CAAM's own.
func (p *Provider) CaptureEnvironmentInDir(ctx context.Context, prof *profile.Profile, workDir string) (map[string]string, func() error, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if prof == nil || strings.TrimSpace(prof.BasePath) == "" {
		return nil, nil, fmt.Errorf("Gemini profile directory is required")
	}
	if provider.AuthMode(prof.AuthMode) != provider.AuthModeAPIKey {
		env, err := geminiProfileEnvironment(prof)
		return env, nil, err
	}
	return p.captureAPIKey(ctx, prof, &workDir)
}

// captureAPIKey always validates registration and the selected files. A nil
// workDir verifies the account independently of any launch workspace.
func (p *Provider) captureAPIKey(ctx context.Context, prof *profile.Profile, workDir *string) (map[string]string, func() error, error) {
	if strings.TrimSpace(prof.BasePath) == "" || prof.Provider != p.ID() {
		return nil, nil, fmt.Errorf("selected profile is not a Gemini account")
	}
	root, err := filepath.Abs(prof.BasePath)
	if err != nil {
		return nil, nil, err
	}
	selected := *prof
	selected.BasePath = root
	env, err := geminiProfileEnvironment(&selected)
	if err != nil {
		return nil, nil, err
	}
	var directories, files []func() error
	for _, path := range []string{root, selected.HomePath(), env["GEMINI_HOME"]} {
		check, err := captureGeminiDirectory(path, path == root)
		if err != nil {
			return nil, nil, err
		}
		directories = append(directories, check)
	}
	capture := func(path string) ([]byte, error) {
		data, check, err := authfile.CaptureIsolatedFile(path, authfile.MaxDiscoveryFileBytes)
		if err != nil {
			return nil, err
		}
		files = append(files, check)
		return data, nil
	}
	metadata, err := capture(selected.MetaPath())
	if err != nil {
		return nil, nil, err
	}
	if metadata == nil && filepath.Base(root) == selected.Name && filepath.Base(filepath.Dir(root)) == p.ID() {
		return nil, nil, fmt.Errorf("isolated Gemini registration disappeared before selection")
	}
	if metadata != nil {
		data, check, err := authfile.CaptureIsolatedRegistration(root)
		if err != nil {
			return nil, nil, err
		}
		var registered profile.Profile
		if json.Unmarshal(data, &registered) != nil || registered.Name != selected.Name || registered.Provider != p.ID() ||
			registered.AuthMode != selected.AuthMode || !authfile.MatchesIsolatedRegistrationPath(root, registered.BasePath) {
			return nil, nil, fmt.Errorf("isolated Gemini registration no longer matches the selected account")
		}
		files = append(files, check)
	}
	settings, err := capture(filepath.Join(env["GEMINI_HOME"], "settings.json"))
	if err != nil {
		return nil, nil, err
	}
	dotenv, err := capture(filepath.Join(env["GEMINI_HOME"], ".env"))
	if err != nil {
		return nil, nil, err
	}
	method, err := authfile.GeminiSelectedAuthType(settings)
	if err != nil || method != "" && method != "gemini-api-key" {
		return nil, nil, fmt.Errorf("Gemini settings conflict with the registered API-key account")
	}
	// The registration chooses API-key mode even before native settings have
	// recorded it. Supply that choice only to the read-only policy validator;
	// keep the captured source bytes intact for the generation check.
	validationSettings := settings
	if settings != nil && method == "" {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(settings, &fields); err != nil {
			return nil, nil, fmt.Errorf("invalid Gemini account settings")
		}
		fields["selectedAuthType"] = json.RawMessage("\"gemini-api-key\"")
		validationSettings, err = json.Marshal(fields)
		if err != nil {
			return nil, nil, fmt.Errorf("cannot inspect Gemini account settings")
		}
	}
	method, err = authfile.ValidateGeminiCapturedAuth(validationSettings, dotenv)
	if err != nil || method != "" && method != "gemini-api-key" {
		return nil, nil, fmt.Errorf("Gemini account settings or dotenv select unsupported authentication")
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
	if dotenv != nil {
		key, err := authfile.GeminiSelectedAPIKey(dotenv)
		if err != nil {
			return nil, nil, fmt.Errorf("selected Gemini dotenv has no unambiguous saved API key")
		}
		values, err := authfile.ParseGeminiEnv(dotenv)
		if err != nil {
			return nil, nil, fmt.Errorf("selected Gemini dotenv is malformed")
		}
		env["GEMINI_API_KEY"] = key
		// Define these variables, including absent values. Gemini's project
		// dotenv loads before the home dotenv and can reintroduce an account,
		// gateway, or billing project when a variable was merely unset.
		for _, name := range []string{
			"GOOGLE_CLOUD_ACCESS_TOKEN", "GOOGLE_APPLICATION_CREDENTIALS", "CLOUDSDK_CONFIG",
			"GOOGLE_GEMINI_BASE_URL", "GOOGLE_VERTEX_BASE_URL", "CODE_ASSIST_ENDPOINT", "GEMINI_CLI_CUSTOM_HEADERS",
		} {
			env[name] = ""
		}
		for _, name := range []string{"GEMINI_FORCE_ENCRYPTED_FILE_STORAGE", "CLOUD_SHELL", "GEMINI_CLI_USE_COMPUTE_ADC"} {
			env[name] = "false"
		}
		env["GEMINI_API_KEY_AUTH_MECHANISM"] = "x-goog-api-key"
		for _, name := range []string{
			"GOOGLE_CLOUD_PROJECT", "GOOGLE_CLOUD_PROJECT_ID", "GCLOUD_PROJECT", "CLOUDSDK_CORE_PROJECT",
			"GOOGLE_CLOUD_QUOTA_PROJECT", "GOOGLE_CLOUD_LOCATION",
		} {
			env[name] = values[name]
		}
		if workDir != nil {
			paths, guard, err := authfile.CaptureGeminiAPIKeyPolicy(*workDir, env["GEMINI_HOME"], settings)
			if err != nil {
				return nil, nil, err
			}
			maps.Copy(env, paths)
			files = append(files, guard)
		}
	}
	if err := check(); err != nil {
		return nil, nil, err
	}
	return env, check, nil
}

// Normal launch preparation may create absent directories. Existing source
// directories must stay private and retain their identities; file checks keep
// absence authoritative even when an empty parent is created.
func captureGeminiDirectory(path string, required bool) (func() error, error) {
	before, err := os.Lstat(path)
	if err != nil && (!os.IsNotExist(err) || required) {
		return nil, fmt.Errorf("inspect Gemini account directory: %w", err)
	}
	if before != nil && !before.IsDir() {
		return nil, fmt.Errorf("Gemini API-key account requires private, non-symlink directories")
	}
	return func() error {
		current, err := os.Lstat(path)
		if before == nil && os.IsNotExist(err) {
			return nil
		}
		if err != nil || !current.IsDir() || before != nil && !os.SameFile(before, current) {
			return fmt.Errorf("Gemini account directory changed before launch")
		}
		return nil
	}, nil
}

// UnsetEnvironment needs no credential reads: damaged or removed saved keys
// must not prevent leaving an exported profile. Recovery records names only.
func (p *Provider) UnsetEnvironment(ctx context.Context, prof *profile.Profile) (provider.EnvironmentChanges, error) {
	if err := ctx.Err(); err != nil {
		return provider.EnvironmentChanges{}, err
	}
	if prof == nil {
		return provider.EnvironmentChanges{}, fmt.Errorf("Gemini profile is required")
	}
	keys := []string{"HOME", "GEMINI_HOME", "GEMINI_CLI_HOME"}
	switch provider.AuthMode(prof.AuthMode) {
	case provider.AuthModeAPIKey:
		keys = append(keys, "GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_GENAI_USE_VERTEXAI", "GOOGLE_GENAI_USE_GCA",
			"GEMINI_CLI_SYSTEM_SETTINGS_PATH", "GEMINI_CLI_SYSTEM_DEFAULTS_PATH",
			"GOOGLE_APPLICATION_CREDENTIALS", "CLOUDSDK_CONFIG", "GOOGLE_CLOUD_ACCESS_TOKEN",
			"GOOGLE_GEMINI_BASE_URL", "GOOGLE_VERTEX_BASE_URL", "CODE_ASSIST_ENDPOINT", "GEMINI_CLI_CUSTOM_HEADERS",
			"GEMINI_API_KEY_AUTH_MECHANISM", "GEMINI_FORCE_ENCRYPTED_FILE_STORAGE", "CLOUD_SHELL", "GEMINI_CLI_USE_COMPUTE_ADC",
			"GOOGLE_CLOUD_PROJECT", "GOOGLE_CLOUD_PROJECT_ID", "GCLOUD_PROJECT", "CLOUDSDK_CORE_PROJECT",
			"GOOGLE_CLOUD_QUOTA_PROJECT", "GOOGLE_CLOUD_LOCATION")
	case provider.AuthModeOAuth:
		keys = append(keys, "GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_GENAI_USE_VERTEXAI", "GOOGLE_GENAI_USE_GCA")
	case provider.AuthModeVertexADC:
		keys = append(keys, "GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_GENAI_USE_VERTEXAI", "GOOGLE_GENAI_USE_GCA",
			"GOOGLE_APPLICATION_CREDENTIALS", "CLOUDSDK_CONFIG", "GOOGLE_CLOUD_PROJECT", "GOOGLE_CLOUD_PROJECT_ID", "GOOGLE_CLOUD_LOCATION")
	}
	if runtime.GOOS == "windows" {
		keys = append(keys, "USERPROFILE", "HOMEDRIVE", "HOMEPATH")
	}
	sort.Strings(keys)
	return provider.EnvironmentChanges{Set: map[string]string{}, Unset: keys}, nil
}

// geminiProfileEnvironment selects the isolated paths and authentication mode.
func geminiProfileEnvironment(prof *profile.Profile) (map[string]string, error) {
	env := map[string]string{
		"HOME":            prof.HomePath(),
		"GEMINI_HOME":     filepath.Join(prof.HomePath(), ".gemini"),
		"GEMINI_CLI_HOME": prof.HomePath(),
	}

	// For Vertex AI mode, also set CLOUDSDK_CONFIG for gcloud isolation
	if provider.AuthMode(prof.AuthMode) == provider.AuthModeVertexADC {
		env["CLOUDSDK_CONFIG"] = filepath.Join(prof.BasePath, "gcloud")
		env["GOOGLE_APPLICATION_CREDENTIALS"] = filepath.Join(prof.BasePath, "gcloud", "application_default_credentials.json")
		env["GOOGLE_GENAI_USE_VERTEXAI"] = "true"
		env["GOOGLE_GENAI_USE_GCA"] = "false"
		env["GEMINI_API_KEY"] = ""
		env["GOOGLE_API_KEY"] = ""
		data, err := readGeminiImportFile(filepath.Join(prof.HomePath(), ".gemini", ".env"))
		if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		if err == nil {
			values, err := parseGeminiEnv(data)
			if err != nil {
				return nil, err
			}
			if err := validateGeminiEnvMode(values, provider.AuthModeVertexADC); err != nil {
				return nil, err
			}
			for _, key := range []string{"GOOGLE_CLOUD_PROJECT", "GOOGLE_CLOUD_PROJECT_ID", "GOOGLE_CLOUD_LOCATION"} {
				if values[key] != "" {
					env[key] = values[key]
				}
			}
		}
	} else if provider.AuthMode(prof.AuthMode) == provider.AuthModeAPIKey {
		env["GOOGLE_GENAI_USE_VERTEXAI"] = "false"
		env["GOOGLE_GENAI_USE_GCA"] = "false"
		env["GOOGLE_API_KEY"] = ""
	} else if provider.AuthMode(prof.AuthMode) == provider.AuthModeOAuth {
		env["GOOGLE_GENAI_USE_GCA"] = "true"
		env["GOOGLE_GENAI_USE_VERTEXAI"] = "false"
		env["GEMINI_API_KEY"] = ""
		env["GOOGLE_API_KEY"] = ""
	}

	return env, nil
}

// Login initiates the authentication flow.
func (p *Provider) Login(ctx context.Context, prof *profile.Profile) error {
	switch provider.AuthMode(prof.AuthMode) {
	case provider.AuthModeAPIKey:
		return p.loginWithAPIKey(ctx, prof)
	case provider.AuthModeVertexADC:
		return p.loginWithVertexADC(ctx, prof)
	default:
		return p.loginWithOAuth(ctx, prof)
	}
}

// loginWithOAuth launches Gemini CLI for Google login.
func (p *Provider) loginWithOAuth(ctx context.Context, prof *profile.Profile) error {
	env, err := provider.ProfileEnvironment(ctx, p, prof)
	if err != nil {
		return err
	}

	fmt.Println("Launching Gemini CLI for Google authentication...")
	fmt.Println("Select 'Login with Google' when prompted.")

	cmd := exec.CommandContext(ctx, "gemini")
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
		fmt.Println("A browser window will open. Complete the login there.")
	}

	cmd.Stdin = os.Stdin

	err = cmd.Run()
	if capture != nil {
		capture.Flush()
	}
	return err
}

// loginWithAPIKey guides user to set up GEMINI_API_KEY.
func (p *Provider) loginWithAPIKey(ctx context.Context, prof *profile.Profile) error {
	envPath := filepath.Join(prof.HomePath(), ".gemini", ".env")

	fmt.Println("Gemini API key mode.")
	fmt.Println("You can either:")
	fmt.Println("  1. Set GEMINI_API_KEY environment variable")
	fmt.Printf("  2. Create %s with: GEMINI_API_KEY=your_key\n", envPath)

	// Prompt for key
	fmt.Print("\nEnter Gemini API key (or press Enter to skip): ")
	var apiKey string
	fmt.Scanln(&apiKey)

	if apiKey != "" {
		// Write to .gemini/.env atomically
		content := fmt.Sprintf("GEMINI_API_KEY=%s\n", apiKey)
		if err := atomicWriteFile(envPath, []byte(content), 0600); err != nil {
			return fmt.Errorf("write .env: %w", err)
		}
		fmt.Printf("API key saved to %s\n", envPath)
	}

	return nil
}

// loginWithVertexADC guides user through gcloud ADC login.
func (p *Provider) loginWithVertexADC(ctx context.Context, prof *profile.Profile) error {
	env, err := provider.ProfileEnvironment(ctx, p, prof)
	if err != nil {
		return err
	}

	fmt.Println("Vertex AI mode with Application Default Credentials.")
	fmt.Println("Running: gcloud auth application-default login")

	cmd := exec.CommandContext(ctx, "gcloud", "auth", "application-default", "login")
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
		fmt.Println("A browser window will open. Complete the Google login there.")
	}

	cmd.Stdin = os.Stdin

	err = cmd.Run()
	if capture != nil {
		capture.Flush()
	}
	if err != nil {
		return fmt.Errorf("gcloud auth: %w", err)
	}

	fmt.Println("\nYou may also need to set a default project:")
	fmt.Println("  gcloud config set project YOUR_PROJECT_ID")

	return nil
}

// Logout clears authentication credentials.
func (p *Provider) Logout(ctx context.Context, prof *profile.Profile) error {
	geminiDir := filepath.Join(prof.HomePath(), ".gemini")
	paths := []string{
		filepath.Join(geminiDir, ".env"),
		filepath.Join(geminiDir, "settings.json"),
		filepath.Join(geminiDir, "oauth_creds.json"),
		filepath.Join(geminiDir, "oauth_credentials.json"), // legacy CAAM filename
	}
	for _, path := range paths {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove %s: %w", filepath.Base(path), err)
		}
	}

	// For Vertex mode, revoke ADC
	if provider.AuthMode(prof.AuthMode) == provider.AuthModeVertexADC {
		env, _ := p.Env(ctx, prof)
		cmd := exec.CommandContext(ctx, "gcloud", "auth", "application-default", "revoke", "--quiet")
		cmd.Env = os.Environ()
		for k, v := range env {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
		cmd.Run() // Ignore errors
	}

	return nil
}

// Status checks the current authentication state.
func (p *Provider) Status(ctx context.Context, prof *profile.Profile) (*provider.ProfileStatus, error) {
	status := &provider.ProfileStatus{
		HasLockFile: prof.IsLocked(),
	}

	switch provider.AuthMode(prof.AuthMode) {
	case provider.AuthModeAPIKey:
		validation, err := p.ValidateToken(ctx, prof, true)
		if err != nil {
			return nil, err
		}
		status.LoggedIn, status.Error = validation.Valid, validation.Error
	case provider.AuthModeVertexADC:
		// Check for ADC credentials
		adcPath := filepath.Join(prof.BasePath, "gcloud", "application_default_credentials.json")
		if _, err := os.Stat(adcPath); err == nil {
			status.LoggedIn = true
		}
	default:
		// Check for cached Google login tokens
		settingsPath := filepath.Join(prof.HomePath(), ".gemini", "settings.json")
		oauthPath := filepath.Join(prof.HomePath(), ".gemini", "oauth_creds.json")
		if _, err := os.Stat(settingsPath); err == nil {
			status.LoggedIn = true
		} else if _, err := os.Stat(oauthPath); err == nil {
			status.LoggedIn = true
		}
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

	// For Vertex mode, check gcloud directory
	if provider.AuthMode(prof.AuthMode) == provider.AuthModeVertexADC {
		gcloudDir := filepath.Join(prof.BasePath, "gcloud")
		if _, err := os.Stat(gcloudDir); os.IsNotExist(err) {
			return fmt.Errorf("gcloud config directory missing")
		}
	}

	return nil
}

// xdgConfigHome returns the XDG config directory.
func xdgConfigHome() string {
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return xdg
	}
	homeDir, _ := os.UserHomeDir()
	return filepath.Join(homeDir, ".config")
}

// DetectExistingAuth inspects the selected native login without mixing homes or
// choosing an unrelated account because its settings were modified more recently.
func (p *Provider) DetectExistingAuth() (*provider.AuthDetection, error) {
	detection := &provider.AuthDetection{
		Provider:  p.ID(),
		Locations: []provider.AuthLocation{},
	}

	dir, err := filepath.Abs(geminiHome())
	if err != nil {
		return nil, fmt.Errorf("resolve Gemini home: %w", err)
	}

	paths := []string{
		filepath.Join(dir, "settings.json"),
		filepath.Join(dir, "oauth_creds.json"),
		filepath.Join(dir, "oauth_credentials.json"),
		filepath.Join(dir, ".env"),
		geminiADCPath(nil),
	}
	bundle, bundleErr := loadGeminiDirectory(dir, "")
	if bundleErr == nil {
		for _, file := range bundle.files {
			if !slices.Contains(paths, file.source) {
				paths = append(paths, file.source)
			}
		}
	}
	for _, path := range paths {
		authLoc := provider.AuthLocation{
			Path:        path,
			Description: "Gemini native " + filepath.Base(path),
		}

		info, err := os.Stat(path)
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

		if bundleErr == nil {
			for _, file := range bundle.files {
				if file.source == path {
					authLoc.IsValid = true
				}
			}
			if path == bundle.primary {
				detection.Found = true
				primary := authLoc
				detection.Primary = &primary
				detection.GuardImport = bundle.detectedImportGuard(dir)
			}
		} else {
			authLoc.ValidationError = bundleErr.Error()
		}
		detection.Locations = append(detection.Locations, authLoc)
	}
	if bundleErr != nil {
		detection.Warning = bundleErr.Error()
	}

	return detection, nil
}

// ImportAuth validates and reads the entire selected grant before writing any
// destination. The caller publishes the prepared profile transactionally.
func (p *Provider) ImportAuth(ctx context.Context, sourcePath string, prof *profile.Profile) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if prof == nil || prof.Provider != p.ID() || strings.TrimSpace(prof.BasePath) == "" {
		return nil, fmt.Errorf("invalid Gemini import profile")
	}
	bundle, err := loadGeminiImport(sourcePath)
	if err != nil {
		return nil, fmt.Errorf("validate Gemini auth source: %w", err)
	}
	copied := make([]string, 0, len(bundle.files))
	for _, file := range bundle.files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		target := geminiImportTarget(prof, file.name)
		if err := atomicWriteFile(target, file.data, 0600); err != nil {
			return nil, fmt.Errorf("write imported %s: %w", file.name, err)
		}
		copied = append(copied, target)
	}
	prof.AuthMode = string(bundle.mode)
	return copied, nil
}

type geminiImportFile struct {
	source string
	name   string
	data   []byte
}

type geminiImportBundle struct {
	mode    provider.AuthMode
	primary string
	files   []geminiImportFile
}

func geminiImportTarget(prof *profile.Profile, name string) string {
	if name == "application_default_credentials.json" {
		return filepath.Join(prof.BasePath, "gcloud", name)
	}
	return filepath.Join(prof.HomePath(), ".gemini", name)
}

type geminiImportStamp struct {
	source string
	digest [sha256.Size]byte
}

func (b *geminiImportBundle) stamps() map[string]geminiImportStamp {
	result := make(map[string]geminiImportStamp, len(b.files))
	for _, file := range b.files {
		result[file.name] = geminiImportStamp{file.source, sha256.Sum256(file.data)}
	}
	return result
}

// A detected Gemini login may depend on several files, including settings
// selecting the auth mode and a project-specific .env alongside external ADC.
// Compare the staged files and re-resolve the native selection at publication.
func (b *geminiImportBundle) detectedImportGuard(dir string) func(*profile.Profile) error {
	want, mode, primary := b.stamps(), b.mode, b.primary
	changed := errors.New("Gemini login changed since detection; retry import")
	return func(prof *profile.Profile) error {
		if prof.AuthMode != string(mode) {
			return changed
		}
		for _, name := range []string{"oauth_creds.json", ".env", "settings.json", "application_default_credentials.json"} {
			stamp, selected := want[name]
			data, err := readGeminiImportFile(geminiImportTarget(prof, name))
			if !selected && os.IsNotExist(err) {
				continue
			}
			if !selected || err != nil || sha256.Sum256(data) != stamp.digest {
				return changed
			}
		}
		prof.GuardImportSource(func() error {
			currentDir, err := filepath.Abs(geminiHome())
			if err != nil || currentDir != dir {
				return changed
			}
			current, err := loadGeminiDirectory(dir, "")
			if err != nil || current.mode != mode || current.primary != primary || !maps.Equal(current.stamps(), want) {
				return changed
			}
			return nil
		})
		return nil
	}
}

// Credential reads are bounded, including a source that grows after Stat.
func readGeminiImportFile(path string) ([]byte, error) {
	const maxBytes = 16 << 20
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, fmt.Errorf("%s must be a regular file no larger than 16 MiB", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, fmt.Errorf("%s must be a regular file no larger than 16 MiB", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err == nil && len(data) > maxBytes {
		err = fmt.Errorf("%s exceeds 16 MiB", path)
	}
	return data, err
}

func geminiADCPath(values map[string]string) string {
	path := os.Getenv("GOOGLE_APPLICATION_CREDENTIALS")
	if path == "" {
		path = values["GOOGLE_APPLICATION_CREDENTIALS"]
	}
	if path == "" {
		dir := os.Getenv("CLOUDSDK_CONFIG")
		if dir == "" {
			dir = values["CLOUDSDK_CONFIG"]
		}
		if dir == "" {
			dir = filepath.Join(xdgConfigHome(), "gcloud")
		}
		path = filepath.Join(dir, "application_default_credentials.json")
	}
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return path
}

func loadGeminiDirectory(dir string, explicitMode provider.AuthMode) (*geminiImportBundle, error) {
	settingsPath := filepath.Join(dir, "settings.json")
	settings, err := readGeminiImportFile(settingsPath)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	mode, embedded, err := parseGeminiSettings(settings)
	if err != nil {
		return nil, fmt.Errorf("invalid settings.json: %w", err)
	}
	if explicitMode != "" {
		if mode != "" && mode != explicitMode {
			return nil, fmt.Errorf("settings.json selects a different auth method")
		}
		mode = explicitMode
	}
	envPath := filepath.Join(dir, ".env")
	var envData []byte
	var envValues map[string]string
	if mode != provider.AuthModeOAuth {
		envData, err = readGeminiImportFile(envPath)
		if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		if err == nil {
			envValues, err = parseGeminiEnv(envData)
			if err != nil {
				return nil, fmt.Errorf("invalid .env: %w", err)
			}
		}
		if mode == "" {
			// Native settings select the method first. Otherwise the CLI
			// checks GCA, Vertex, then an API key in its loaded environment.
			if geminiAuthEnv(envValues, "GOOGLE_GENAI_USE_GCA") == "true" {
				mode = provider.AuthModeOAuth
			} else if geminiAuthEnv(envValues, "GOOGLE_GENAI_USE_VERTEXAI") == "true" {
				mode = provider.AuthModeVertexADC
			} else if geminiAuthEnv(envValues, "GEMINI_API_KEY") != "" {
				mode = provider.AuthModeAPIKey
			}
		}
	}
	var candidates []*geminiImportBundle
	if mode == "" || mode == provider.AuthModeOAuth {
		for _, name := range []string{"oauth_creds.json", "oauth_credentials.json"} {
			path := filepath.Join(dir, name)
			data, err := readGeminiImportFile(path)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if _, err := authfile.ParseGeminiOAuth(data); err != nil {
				return nil, fmt.Errorf("invalid %s: %w", name, err)
			}
			if embedded != nil && !authfile.SameGeminiGrant(embedded, data) {
				return nil, fmt.Errorf("settings.json and %s contain different OAuth grants", name)
			}
			candidates = append(candidates, &geminiImportBundle{mode: provider.AuthModeOAuth, primary: path,
				files: []geminiImportFile{{path, "oauth_creds.json", data}}})
			break // A present cache is authoritative, including when malformed.
		}
		if len(candidates) == 0 && embedded != nil {
			candidates = append(candidates, &geminiImportBundle{mode: provider.AuthModeOAuth, primary: settingsPath,
				files: []geminiImportFile{{settingsPath, "oauth_creds.json", embedded}}})
		}
	}
	if mode == provider.AuthModeAPIKey {
		// File import must not silently select a different account from a
		// shell-provided key. Only an exact saved match can be imported.
		if geminiAuthEnv(envValues, "GEMINI_API_KEY") != envValues["GEMINI_API_KEY"] {
			return nil, fmt.Errorf("selected Gemini API key does not match the saved .env credential")
		}
		if envValues["GEMINI_API_KEY"] != "" {
			if err := validateGeminiEnvMode(envValues, provider.AuthModeAPIKey); err != nil {
				return nil, err
			}
			candidates = append(candidates, &geminiImportBundle{mode: provider.AuthModeAPIKey, primary: envPath,
				files: []geminiImportFile{{envPath, ".env", envData}}})
		}
	}
	if mode == provider.AuthModeVertexADC || (mode == "" && len(candidates) == 0) {
		path := geminiADCPath(envValues)
		data, err := readGeminiImportFile(path)
		if err == nil {
			if err := validateGeminiADC(data); err != nil {
				return nil, fmt.Errorf("invalid ADC: %w", err)
			}
			primary := path
			if settings != nil {
				// Importing the selected settings path retains Vertex settings
				// and the configured ADC source as one bundle.
				primary = settingsPath
			}
			candidates = append(candidates, &geminiImportBundle{mode: provider.AuthModeVertexADC, primary: primary,
				files: []geminiImportFile{{path, "application_default_credentials.json", data}}})
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no complete credentials for the selected Gemini auth method")
	}
	bundle := candidates[0]
	if embedded != nil && bundle.mode != provider.AuthModeOAuth {
		return nil, fmt.Errorf("settings.json contains OAuth credentials for a different auth method")
	}
	if settings != nil {
		bundle.files = append(bundle.files, geminiImportFile{settingsPath, "settings.json", settings})
	}
	if bundle.mode == provider.AuthModeVertexADC && envData != nil {
		if err := validateGeminiEnvMode(envValues, bundle.mode); err != nil {
			return nil, err
		}
		if settings != nil || geminiEnvSelectsADC(envValues) {
			bundle.files = append(bundle.files, geminiImportFile{envPath, ".env", envData})
			if settings == nil {
				// The entry point must retain both the selected ADC and its
				// project context on a later detect-to-import call.
				bundle.primary = envPath
			}
		}
	}
	return bundle, nil
}

func loadGeminiImport(sourcePath string) (*geminiImportBundle, error) {
	path, err := filepath.Abs(sourcePath)
	if err != nil {
		return nil, err
	}
	data, err := readGeminiImportFile(path)
	if err != nil {
		return nil, err
	}
	bundle := &geminiImportBundle{primary: path}
	var obj map[string]json.RawMessage
	if json.Unmarshal(data, &obj) == nil && obj != nil {
		if _, exists := obj["type"]; exists {
			if err := validateGeminiADC(data); err != nil {
				return nil, err
			}
			bundle.mode = provider.AuthModeVertexADC
			bundle.files = []geminiImportFile{{path, "application_default_credentials.json", data}}
			return bundle, nil
		}
		if filepath.Base(path) == "settings.json" {
			return loadGeminiDirectory(filepath.Dir(path), "")
		}
		if _, err := authfile.ParseGeminiOAuth(data); err != nil {
			return nil, err
		}
		bundle.mode = provider.AuthModeOAuth
		bundle.files = []geminiImportFile{{path, "oauth_creds.json", data}}
	} else {
		values, err := parseGeminiEnv(data)
		if err != nil {
			return nil, fmt.Errorf("source has no unambiguous OAuth, API key, or ADC credential")
		}
		if values["GEMINI_API_KEY"] == "" {
			if filepath.Base(path) == ".env" && geminiEnvSelectsADC(values) {
				// This explicit .env selects its ADC bundle even when the
				// importing shell is currently configured for another method.
				selected, err := loadGeminiDirectory(filepath.Dir(path), provider.AuthModeVertexADC)
				if err != nil {
					return nil, err
				}
				if selected.mode == provider.AuthModeVertexADC {
					return selected, nil
				}
			}
			return nil, fmt.Errorf("source has no selected API key or ADC credential")
		}
		if err := validateGeminiEnvMode(values, provider.AuthModeAPIKey); err != nil {
			return nil, err
		}
		bundle.mode = provider.AuthModeAPIKey
		bundle.files = []geminiImportFile{{path, ".env", data}}
	}
	settingsPath := filepath.Join(filepath.Dir(path), "settings.json")
	settings, err := readGeminiImportFile(settingsPath)
	if os.IsNotExist(err) {
		return bundle, nil
	}
	if err != nil {
		return nil, err
	}
	mode, embedded, err := parseGeminiSettings(settings)
	if err != nil {
		return nil, fmt.Errorf("invalid companion settings.json: %w", err)
	}
	if mode != "" && mode != bundle.mode {
		return nil, fmt.Errorf("companion settings.json selects a different auth method")
	}
	if embedded != nil && (bundle.mode != provider.AuthModeOAuth || !authfile.SameGeminiGrant(embedded, data)) {
		return nil, fmt.Errorf("companion settings.json contains a different OAuth grant")
	}
	bundle.files = append(bundle.files, geminiImportFile{settingsPath, "settings.json", settings})
	return bundle, nil
}

func geminiJSONObject(data []byte) (map[string]json.RawMessage, error) {
	var obj map[string]json.RawMessage
	if json.Unmarshal(data, &obj) != nil || obj == nil {
		return nil, fmt.Errorf("expected a JSON object")
	}
	return obj, nil
}

func parseGeminiSettings(data []byte) (provider.AuthMode, []byte, error) {
	selected, err := authfile.GeminiSelectedAuthType(data)
	if err != nil {
		return "", nil, err
	}
	var mode provider.AuthMode
	switch selected {
	case "oauth-personal":
		mode = provider.AuthModeOAuth
	case "gemini-api-key":
		mode = provider.AuthModeAPIKey
	case "vertex-ai":
		mode = provider.AuthModeVertexADC
	}
	embedded, err := authfile.GeminiEmbeddedOAuth(data)
	if err != nil {
		return "", nil, err
	}
	return mode, embedded, nil
}

func parseGeminiEnv(data []byte) (map[string]string, error) {
	values := make(map[string]string)
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		key, value, ok := strings.Cut(line, "=")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if !ok || key == "" || strings.ContainsAny(key, " \t\r\x00") {
			return nil, fmt.Errorf("expected a dotenv assignment")
		}
		if len(value) > 0 && (value[0] == '\'' || value[0] == '"') {
			quote := value[0]
			end := strings.IndexByte(value[1:], quote)
			if end < 0 {
				return nil, fmt.Errorf("unterminated dotenv value")
			}
			end++
			tail := strings.TrimSpace(value[end+1:])
			if tail != "" && !strings.HasPrefix(tail, "#") {
				return nil, fmt.Errorf("unexpected text after dotenv value")
			}
			value = value[1:end]
		} else if comment := strings.IndexByte(value, '#'); comment >= 0 {
			value = strings.TrimSpace(value[:comment])
		}
		if strings.ContainsAny(value, "\r\n\x00") {
			return nil, fmt.Errorf("invalid dotenv value")
		}
		if key == "GEMINI_API_KEY" && (strings.TrimSpace(value) == "" || strings.ContainsAny(value, " \t")) {
			return nil, fmt.Errorf("GEMINI_API_KEY is empty or contains whitespace")
		}
		values[key] = value
	}
	return values, nil
}

func validateGeminiEnvMode(values map[string]string, mode provider.AuthMode) error {
	if values["GOOGLE_API_KEY"] != "" || values["GOOGLE_GENAI_USE_GCA"] == "true" ||
		(mode == provider.AuthModeAPIKey && values["GOOGLE_GENAI_USE_VERTEXAI"] == "true") ||
		(mode == provider.AuthModeVertexADC && values["GEMINI_API_KEY"] != "") {
		return fmt.Errorf(".env contains credentials or selection for a different auth method")
	}
	return nil
}

func geminiAuthEnv(values map[string]string, key string) string {
	// Gemini's dotenv loader never overwrites a shell-defined variable,
	// including an explicitly empty value or a false mode selector.
	if value, exists := os.LookupEnv(key); exists {
		return value
	}
	return values[key]
}

func geminiEnvSelectsADC(values map[string]string) bool {
	return values["GOOGLE_GENAI_USE_VERTEXAI"] == "true" ||
		values["GOOGLE_APPLICATION_CREDENTIALS"] != "" || values["CLOUDSDK_CONFIG"] != "" ||
		((values["GOOGLE_CLOUD_PROJECT"] != "" || values["GOOGLE_CLOUD_PROJECT_ID"] != "") && values["GOOGLE_CLOUD_LOCATION"] != "")
}

func validateGeminiADC(data []byte) error {
	obj, err := geminiJSONObject(data)
	if err != nil {
		return err
	}
	kind, err := authfile.GeminiCredentialString(obj, "type")
	if err != nil {
		return err
	}
	var required []string
	switch kind {
	case "authorized_user":
		required = []string{"client_id", "client_secret", "refresh_token"}
	case "service_account":
		required = []string{"client_email", "private_key", "token_uri"}
	default:
		return fmt.Errorf("unsupported or missing ADC type")
	}
	for _, key := range required {
		value, err := authfile.GeminiCredentialString(obj, key)
		if err != nil || value == "" {
			return fmt.Errorf("ADC requires a nonempty %s", key)
		}
	}
	if kind == "service_account" {
		key, _ := authfile.GeminiCredentialString(obj, "private_key")
		block, rest := pem.Decode([]byte(key))
		if block == nil || len(bytes.TrimSpace(rest)) != 0 {
			return fmt.Errorf("service account private_key is not a PEM private key")
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			parsed, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		}
		if _, ok := parsed.(*rsa.PrivateKey); err != nil || !ok {
			return fmt.Errorf("service account private_key is not an RSA private key")
		}
		uri, _ := authfile.GeminiCredentialString(obj, "token_uri")
		endpoint, err := url.Parse(uri)
		if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil {
			return fmt.Errorf("service account token_uri must be an HTTPS endpoint")
		}
	}
	return nil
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

// ValidateToken validates that the authentication token works.
// For passive validation: checks file existence, format, and expiry timestamps.
// For active validation: attempts minimal API call to Google.
func (p *Provider) ValidateToken(ctx context.Context, prof *profile.Profile, passive bool) (*provider.ValidationResult, error) {
	if prof == nil {
		return nil, fmt.Errorf("profile is nil")
	}
	result := &provider.ValidationResult{
		Provider:  p.ID(),
		Profile:   prof.Name,
		CheckedAt: time.Now(),
	}

	if passive {
		return p.validateTokenPassive(ctx, prof, result)
	}
	return p.validateTokenActive(ctx, prof, result)
}

// validateTokenPassive performs passive validation without network calls.
func (p *Provider) validateTokenPassive(ctx context.Context, prof *profile.Profile, result *provider.ValidationResult) (*provider.ValidationResult, error) {
	result.Method = "passive"
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	authMode := provider.AuthMode(prof.AuthMode)
	dir := filepath.Join(prof.HomePath(), ".gemini")
	var source string
	switch authMode {
	case provider.AuthModeAPIKey:
		env, _, err := p.captureAPIKey(ctx, prof, nil)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			result.Error = "invalid Gemini API-key profile or saved credential"
			return result, nil
		}
		// Enrollment may use the ambient key only when no saved dotenv
		// exists. A malformed or redirected source failed capture above.
		result.Valid = env["GEMINI_API_KEY"] != "" || strings.TrimSpace(os.Getenv("GEMINI_API_KEY")) != ""
		if !result.Valid {
			result.Error = "no Gemini API key found"
		}
		return result, nil
	case provider.AuthModeVertexADC:
		source = filepath.Join(prof.BasePath, "gcloud", "application_default_credentials.json")
	case provider.AuthModeOAuth, "":
		authMode = provider.AuthModeOAuth
		for _, name := range []string{"oauth_creds.json", "oauth_credentials.json", "settings.json"} {
			path := filepath.Join(dir, name)
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				source = path
				break
			}
		}
	default:
		result.Error = "unsupported Gemini profile auth mode"
		return result, nil
	}
	if source == "" {
		result.Error = "no auth files found"
		return result, nil
	}
	bundle, err := loadGeminiImport(source)
	if err != nil {
		result.Error = err.Error()
		return result, nil
	}
	if bundle.mode != authMode {
		result.Error = "credential does not match the profile auth mode"
		return result, nil
	}
	if authMode == provider.AuthModeOAuth {
		var grant map[string]json.RawMessage
		for _, file := range bundle.files {
			if file.name == "oauth_creds.json" {
				grant, _ = authfile.ParseGeminiOAuth(file.data) // Already validated by the loader.
			}
		}
		for _, key := range authfile.GeminiExpiryKeys {
			raw, exists := grant[key]
			if !exists {
				continue
			}
			result.ExpiresAt, _ = authfile.GeminiCredentialExpiry(key, raw)
			break
		}
		refresh, _ := authfile.GeminiCredentialString(grant, "refresh_token", "refreshToken")
		// The native CLI can renew a complete cached grant. Preserve expiry
		// for health reporting without forcing that account to log in again.
		if !result.ExpiresAt.IsZero() && !result.ExpiresAt.After(time.Now()) && refresh == "" {
			result.Error = "access token has expired and has no refresh token"
			return result, nil
		}
	}
	result.Valid = true
	return result, nil
}

// validateTokenActive performs active validation with network calls.
func (p *Provider) validateTokenActive(ctx context.Context, prof *profile.Profile, result *provider.ValidationResult) (*provider.ValidationResult, error) {
	result.Method = "passive"
	verification, err := p.VerifyCredential(ctx, prof)
	if verification != nil {
		if verification.Attempts > 0 {
			result.Method = "active"
		}
		result.Valid = verification.Outcome == provider.VerificationAccepted
		result.ExpiresAt = verification.ExpiresAt
		result.CheckedAt = verification.CheckedAt
		result.Error = verification.Error
	}
	return result, err
}

// VerifyCredentialDirectory probes only a saved directory's selected credential.
// OAuth uses the same read-only userinfo endpoint as Gemini CLI; stored API keys
// use models.list, which neither generates content nor proves model entitlement.
// Neither path exchanges refresh tokens, executes helpers, or reads ambient keys.
func VerifyCredentialDirectory(ctx context.Context, dir string) (*provider.CredentialVerification, error) {
	return verifyGeminiCredential(ctx, dir, nil)
}

// VerifyCredential probes the isolated profile without preparing or changing it.
func (p *Provider) VerifyCredential(ctx context.Context, prof *profile.Profile) (*provider.CredentialVerification, error) {
	if prof == nil || strings.TrimSpace(prof.BasePath) == "" || prof.Provider != p.ID() {
		return geminiVerificationFailure(newGeminiVerification(), provider.VerificationInvalid, "invalid_source", "Gemini profile is required"), nil
	}
	return verifyGeminiCredential(ctx, filepath.Join(prof.HomePath(), ".gemini"), prof)
}

func newGeminiVerification() *provider.CredentialVerification {
	return &provider.CredentialVerification{Outcome: provider.VerificationInvalid, Code: "invalid_credential", CheckedAt: time.Now()}
}

func geminiVerificationFailure(result *provider.CredentialVerification, outcome, code, message string) *provider.CredentialVerification {
	result.Outcome, result.Code, result.Error = outcome, code, message
	return result
}

type geminiVerificationFile struct {
	info os.FileInfo
	data []byte
}

type geminiVerificationCapture struct {
	dirs  map[string]os.FileInfo
	files map[string]geminiVerificationFile
}

// Capture absent selectors as well as existing files: installing a new current
// cache or changing settings while an older token is in flight changes its owner.
func captureGeminiVerification(dir string, prof *profile.Profile) (*geminiVerificationCapture, error) {
	source := &geminiVerificationCapture{dirs: map[string]os.FileInfo{}, files: map[string]geminiVerificationFile{}}
	paths := []string{filepath.Join(dir, "settings.json"), filepath.Join(dir, ".env")}
	dirs := []string{dir}
	if prof != nil {
		paths = append(paths, prof.MetaPath())
		// Check the registration parent and pseudo-home before opening any
		// file. A symlink at either level can redirect the entire account.
		dirs = []string{filepath.Dir(prof.BasePath), prof.BasePath, prof.HomePath(), dir}
	}
	for _, path := range dirs {
		info, err := os.Lstat(path)
		if err != nil && !os.IsNotExist(err) {
			return nil, errors.New("cannot inspect Gemini credential directory")
		}
		if info != nil && !info.IsDir() {
			return nil, errors.New("Gemini credential directory must not be a symlink")
		}
		source.dirs[path] = info
	}
	capture := func(path string) error {
		file, err := readGeminiVerificationFile(path)
		if err != nil {
			return err
		}
		source.files[path] = file
		return nil
	}
	for _, path := range paths {
		if err := capture(path); err != nil {
			return nil, err
		}
	}
	// A selected API key has no dependency on the OAuth cache. Do not
	// open it or discard an API-key verdict when an unused cache changes.
	if prof != nil && provider.AuthMode(prof.AuthMode) == provider.AuthModeAPIKey {
		return source, nil
	}
	if prof == nil || prof.AuthMode == "" {
		method, err := authfile.GeminiEffectiveAuthType(source.files[paths[0]].data, source.files[paths[1]].data)
		if err == nil && method == "gemini-api-key" {
			return source, nil
		}
	}
	for _, name := range []string{"oauth_creds.json", "oauth_credentials.json"} {
		if err := capture(filepath.Join(dir, name)); err != nil {
			return nil, err
		}
	}
	return source, nil
}

func readGeminiVerificationFile(path string) (geminiVerificationFile, error) {
	const limit = 16 << 20
	var file geminiVerificationFile
	before, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return file, nil
	}
	if err != nil || !before.Mode().IsRegular() || before.Size() > limit {
		return file, errors.New("Gemini credential source must be a bounded regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return file, errors.New("cannot open Gemini credential source")
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !sameGeminiVerificationFile(before, opened) {
		return file, errors.New("Gemini credential source changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) > limit {
		return file, errors.New("cannot read bounded Gemini credential source")
	}
	after, err := f.Stat()
	current, pathErr := os.Lstat(path)
	if err != nil || pathErr != nil || !sameGeminiVerificationFile(opened, after) || !sameGeminiVerificationFile(opened, current) || int64(len(data)) != opened.Size() {
		return file, errors.New("Gemini credential source changed while reading")
	}
	return geminiVerificationFile{info: opened, data: data}, nil
}

func sameGeminiVerificationFile(a, b os.FileInfo) bool {
	return a != nil && b != nil && a.Mode().IsRegular() && b.Mode().IsRegular() && os.SameFile(a, b) &&
		a.Mode() == b.Mode() && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

func (s *geminiVerificationCapture) unchanged() bool {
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
		after, err := readGeminiVerificationFile(path)
		if err != nil {
			return false
		}
		if before.info == nil && after.info == nil {
			continue
		}
		if !sameGeminiVerificationFile(before.info, after.info) || !bytes.Equal(before.data, after.data) {
			return false
		}
	}
	return true
}

func verifyGeminiCredential(ctx context.Context, dir string, prof *profile.Profile) (*provider.CredentialVerification, error) {
	result := newGeminiVerification()
	if err := ctx.Err(); err != nil {
		return geminiVerificationFailure(result, provider.VerificationInconclusive, "canceled", "Gemini verification was canceled"), err
	}
	if strings.TrimSpace(dir) == "" {
		return geminiVerificationFailure(result, provider.VerificationInvalid, "invalid_source", "Gemini credential directory is required"), nil
	}
	source, err := captureGeminiVerification(dir, prof)
	if err != nil {
		return geminiVerificationFailure(result, provider.VerificationInvalid, "invalid_source", err.Error()), nil
	}
	var mode provider.AuthMode
	if prof != nil {
		mode = provider.AuthMode(prof.AuthMode)
		if source.files[prof.MetaPath()].info == nil && filepath.Base(prof.BasePath) == prof.Name && filepath.Base(filepath.Dir(prof.BasePath)) == "gemini" {
			return geminiVerificationFailure(result, provider.VerificationChanged, "credential_changed", "Gemini profile registration disappeared before verification"), nil
		}
		if captured := source.files[prof.MetaPath()]; captured.info != nil {
			var metadata struct {
				Name     string `json:"name"`
				Provider string `json:"provider"`
				AuthMode string `json:"auth_mode"`
				BasePath string `json:"base_path"`
			}
			if json.Unmarshal(captured.data, &metadata) != nil {
				return geminiVerificationFailure(result, provider.VerificationInvalid, "invalid_source", "Gemini profile metadata is malformed"), nil
			}
			if metadata.Name != prof.Name || metadata.Provider != "gemini" || metadata.AuthMode != prof.AuthMode ||
				!authfile.MatchesIsolatedRegistrationPath(prof.BasePath, metadata.BasePath) {
				return geminiVerificationFailure(result, provider.VerificationChanged, "credential_changed", "Gemini profile selection changed; reload it and retry"), nil
			}
		}
	}
	token := selectGeminiVerificationCredential(source, dir, mode, result)
	if token == "" {
		return result, nil
	}
	if !source.unchanged() {
		return geminiVerificationFailure(result, provider.VerificationChanged, "credential_changed", "Gemini credential selection changed before verification; retry"), nil
	}
	result.CheckedAt = time.Now()
	err = probeGeminiCredential(ctx, token, source.unchanged, result)
	if ctx.Err() != nil {
		return geminiVerificationFailure(result, provider.VerificationInconclusive, "canceled", "Gemini verification was canceled"), ctx.Err()
	}
	if !source.unchanged() {
		return geminiVerificationFailure(result, provider.VerificationChanged, "credential_changed", "Gemini credential selection changed during verification; no verdict applies to the current login"), nil
	}
	return result, err
}

func selectGeminiVerificationCredential(source *geminiVerificationCapture, dir string, mode provider.AuthMode, result *provider.CredentialVerification) string {
	invalid := func(message string) string {
		geminiVerificationFailure(result, provider.VerificationInvalid, "invalid_selection", message)
		return ""
	}
	if mode != "" && mode != provider.AuthModeOAuth && mode != provider.AuthModeAPIKey && mode != provider.AuthModeVertexADC {
		geminiVerificationFailure(result, provider.VerificationUnsupported, "unsupported_auth_mode", "Gemini active verification does not support this authentication mode")
		return ""
	}
	settings := source.files[filepath.Join(dir, "settings.json")].data
	selected, err := authfile.GeminiSelectedAuthType(settings)
	if err != nil {
		return invalid("Gemini settings do not select a valid authentication method")
	}
	settingsMode := map[string]provider.AuthMode{"oauth-personal": provider.AuthModeOAuth, "gemini-api-key": provider.AuthModeAPIKey, "vertex-ai": provider.AuthModeVertexADC}[selected]
	if mode != "" && settingsMode != "" && mode != settingsMode {
		return invalid("Gemini profile and settings select different authentication methods")
	}
	if settingsMode != "" {
		mode = settingsMode
	}
	envData := source.files[filepath.Join(dir, ".env")].data
	if mode == "" {
		selection, err := authfile.GeminiEffectiveAuthType(settings, envData)
		if err != nil {
			return invalid("Gemini saved environment is malformed")
		}
		switch selection {
		case "gemini-api-key":
			mode = provider.AuthModeAPIKey
		case "vertex-ai":
			mode = provider.AuthModeVertexADC
		default:
			mode = provider.AuthModeOAuth
		}
	}
	result.AuthMode = mode
	if mode == provider.AuthModeVertexADC {
		geminiVerificationFailure(result, provider.VerificationUnsupported, "adc_verification_unsupported", "Read-only Gemini verification does not exchange or mint Vertex ADC credentials")
		return ""
	}
	var token, refresh string
	if mode == provider.AuthModeAPIKey {
		if method, err := authfile.ValidateGeminiCapturedAuth(settings, envData); err != nil || method != "gemini-api-key" {
			return invalid("Gemini saved settings or dotenv conflict with API-key authentication")
		}
		token, err = authfile.GeminiSelectedAPIKey(envData)
		if err != nil {
			return invalid("Gemini selected API key is missing, malformed, or conflicts with another authentication method")
		}
	} else {
		_, embedded, settingsErr := parseGeminiSettings(settings)
		if settingsErr != nil {
			return invalid("Gemini settings contain malformed or conflicting OAuth credentials")
		}
		data := embedded
		for _, name := range []string{"oauth_creds.json", "oauth_credentials.json"} {
			if file := source.files[filepath.Join(dir, name)]; file.info != nil {
				data = file.data
				break // A present current cache cannot fall back to an older login.
			}
		}
		grant, parseErr := authfile.ParseGeminiOAuth(data)
		if parseErr != nil {
			return invalid("Gemini selected OAuth credential is missing or malformed")
		}
		if embedded != nil && !authfile.SameGeminiGrant(embedded, data) {
			return invalid("Gemini settings and selected cache contain different OAuth grants")
		}
		token, _ = authfile.GeminiCredentialString(grant, "access_token", "accessToken")
		refresh, _ = authfile.GeminiCredentialString(grant, "refresh_token", "refreshToken")
		result.AccessTokenOnly, result.HasRefreshToken = true, refresh != ""
		for _, key := range authfile.GeminiExpiryKeys {
			if raw, present := grant[key]; present {
				result.ExpiresAt, _ = authfile.GeminiCredentialExpiry(key, raw)
				break
			}
		}
	}
	if strings.ContainsAny(token, " \t\r\n\x00") {
		return invalid("Gemini selected credential contains invalid whitespace or control characters")
	}
	// Normalize aliases through the shared renewal-first fingerprint scheme so
	// evidence matches health parsing without rereading any credential files.
	normalized, _ := json.Marshal(map[string]string{"access_token": token, "refresh_token": refresh})
	result.Fingerprint = health.CodexCredentialFingerprint(normalized)
	if result.AccessTokenOnly && !result.ExpiresAt.IsZero() && !result.ExpiresAt.After(result.CheckedAt) {
		geminiVerificationFailure(result, provider.VerificationInconclusive, "access_token_expired", "Gemini access token is expired; renew it through Gemini and retry verification; the refresh grant was not tested")
		return ""
	}
	return token
}

func probeGeminiCredential(ctx context.Context, token string, unchanged func() bool, result *provider.CredentialVerification) error {
	// Fixed HTTPS endpoints prevent profile settings or shell overrides from
	// redirecting credentials. Google documents models.list at
	// https://ai.google.dev/api/models; Gemini CLI itself calls this userinfo URL:
	// https://github.com/google-gemini/gemini-cli/blob/main/packages/core/src/code_assist/oauth2.ts
	endpoint := "https://www.googleapis.com/oauth2/v2/userinfo"
	if result.AuthMode == provider.AuthModeAPIKey {
		endpoint = "https://generativelanguage.googleapis.com/v1beta/models?pageSize=1"
	}
	probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	client := &http.Client{Transport: http.DefaultTransport, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	for attempt := 1; attempt <= 2; attempt++ {
		if err := probeCtx.Err(); err != nil {
			geminiVerificationFailure(result, provider.VerificationInconclusive, "canceled", "Gemini verification did not complete")
			return err
		}
		if !unchanged() {
			geminiVerificationFailure(result, provider.VerificationChanged, "credential_changed", "Gemini credential selection changed before a verification request; retry")
			return nil
		}
		req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, endpoint, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "coding_agent_account_manager (+https://github.com/Dicklesworthstone/coding_agent_account_manager)")
		if result.AuthMode == provider.AuthModeAPIKey {
			req.Header.Set("x-goog-api-key", token)
		} else {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		result.Attempts, result.StatusCode = attempt, 0
		resp, requestErr := client.Do(req)
		if requestErr != nil {
			geminiVerificationFailure(result, provider.VerificationInconclusive, "provider_unavailable", "Gemini provider verification could not complete")
			return probeCtx.Err()
		}
		result.StatusCode = resp.StatusCode
		const maxBody = 64 << 10
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
		_ = resp.Body.Close()
		if readErr != nil || len(body) > maxBody {
			geminiVerificationFailure(result, provider.VerificationInconclusive, "invalid_response", "Gemini provider returned an unreadable or oversized verification response")
			return probeCtx.Err()
		}
		if (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500) && attempt < 2 {
			delay := 750 * time.Millisecond
			if seconds, err := strconv.ParseInt(strings.TrimSpace(resp.Header.Get("Retry-After")), 10, 64); err == nil && seconds >= 0 {
				delay = time.Duration(min(seconds, 3)) * time.Second
			}
			timer := time.NewTimer(delay)
			select {
			case <-probeCtx.Done():
				timer.Stop()
				geminiVerificationFailure(result, provider.VerificationInconclusive, "provider_unavailable", "Gemini verification did not complete its bounded retry")
				return probeCtx.Err()
			case <-timer.C:
			}
			continue
		}
		classifyGeminiVerification(result, body)
		return nil
	}
	return nil
}

func classifyGeminiVerification(result *provider.CredentialVerification, body []byte) {
	geminiVerificationFailure(result, provider.VerificationInconclusive, "provider_unavailable", "Gemini provider acceptance could not be established")
	if result.StatusCode == http.StatusOK {
		var response struct {
			ID     string            `json:"id"`
			Models []json.RawMessage `json:"models"`
			Error  json.RawMessage   `json:"error"`
		}
		if json.Unmarshal(body, &response) != nil || response.Error != nil || (result.AuthMode != provider.AuthModeAPIKey && strings.TrimSpace(response.ID) == "") ||
			(result.AuthMode == provider.AuthModeAPIKey && response.Models == nil) {
			geminiVerificationFailure(result, provider.VerificationInconclusive, "invalid_response", "Gemini provider returned an unexpected verification response")
			return
		}
		result.Outcome, result.Code, result.Error = provider.VerificationAccepted, "accepted", ""
		return
	}
	if result.StatusCode >= 300 && result.StatusCode < 400 {
		geminiVerificationFailure(result, provider.VerificationInconclusive, "redirect_refused", "Gemini provider redirected verification; credentials were not forwarded")
		return
	}
	if result.AuthMode == provider.AuthModeAPIKey {
		// Google may use 400 for an invalid key. A generic 400/401/403 also
		// describes API restrictions or unavailable authentication methods, so
		// only the structured invalid/expired-key reasons prove rejection.
		var response struct {
			Error struct {
				Details []struct {
					Type   string `json:"@type"`
					Reason string `json:"reason"`
					Domain string `json:"domain"`
				} `json:"details"`
			} `json:"error"`
		}
		if (result.StatusCode == http.StatusBadRequest || result.StatusCode == http.StatusUnauthorized || result.StatusCode == http.StatusForbidden) && json.Unmarshal(body, &response) == nil {
			for _, detail := range response.Error.Details {
				if detail.Type == "type.googleapis.com/google.rpc.ErrorInfo" && detail.Domain == "googleapis.com" &&
					(detail.Reason == "API_KEY_INVALID" || detail.Reason == "API_KEY_EXPIRED") {
					geminiVerificationFailure(result, provider.VerificationRejected, "api_key_rejected", "Google rejected the selected Gemini API key")
					return
				}
			}
		}
	} else if result.StatusCode == http.StatusUnauthorized {
		geminiVerificationFailure(result, provider.VerificationRejected, "access_token_rejected", "Google rejected the selected Gemini access token; the refresh grant was not tested")
		return
	}
	if result.StatusCode == http.StatusForbidden || result.StatusCode == http.StatusUnauthorized {
		geminiVerificationFailure(result, provider.VerificationInconclusive, "permission_denied", "Google refused the verification request; credential validity is unconfirmed")
	}
}

// Ensure Provider implements the interface.
var _ provider.Provider = (*Provider)(nil)
var _ provider.ProfileEnvironmentCapturer = (*Provider)(nil)
var _ provider.CredentialVerifier = (*Provider)(nil)
