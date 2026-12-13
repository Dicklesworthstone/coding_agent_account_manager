// Package codex implements the provider adapter for OpenAI Codex CLI.
//
// Authentication mechanics (from research):
// - ChatGPT login is browser/OAuth via localhost:1455 during setup.
// - After login, credentials stored in $CODEX_HOME/auth.json (default ~/.codex/auth.json).
// - API key alternative: printenv OPENAI_API_KEY | codex login --with-api-key
// - Config defaults from ~/.codex/config.toml, supports --profile flag.
//
// Context isolation for caam:
// - Set CODEX_HOME to point to the profile's codex_home directory.
// - This is the cleanest provider since CODEX_HOME is the official anchor for auth.json.
//
// Auth file swapping (PRIMARY use case):
// - Backup ~/.codex/auth.json after logging in with each GPT Pro account
// - Restore to instantly switch accounts without browser login flows
package codex

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/browser"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/codexconfig"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/passthrough"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/refresh"
	"golang.org/x/term"
)

// Provider implements the Codex CLI adapter.
type Provider struct{}

// New creates a new Codex provider.
func New() *Provider {
	return &Provider{}
}

// ID returns the provider identifier.
func (p *Provider) ID() string {
	return "codex"
}

// DisplayName returns the human-friendly name.
func (p *Provider) DisplayName() string {
	return "Codex CLI (OpenAI GPT Pro)"
}

// DefaultBin returns the default binary name.
func (p *Provider) DefaultBin() string {
	return "codex"
}

// SupportedAuthModes returns the authentication modes supported by Codex.
func (p *Provider) SupportedAuthModes() []provider.AuthMode {
	return []provider.AuthMode{
		provider.AuthModeOAuth,      // Browser-based ChatGPT login (GPT Pro subscription)
		provider.AuthModeDeviceCode, // Device code flow (codex login --device-auth)
		provider.AuthModeAPIKey,     // OpenAI API key
	}
}

// codexHome returns the Codex home directory.
func codexHome() string {
	if home := os.Getenv("CODEX_HOME"); home != "" {
		return home
	}
	homeDir, _ := os.UserHomeDir()
	return filepath.Join(homeDir, ".codex")
}

// ResolveHome returns the current Codex home directory.
func ResolveHome() string {
	return codexHome()
}

// EnsureFileCredentialStore ensures Codex uses file-based credential storage.
// This is required for CAAM to manage auth.json reliably.
func EnsureFileCredentialStore(home string) error {
	home = strings.TrimSpace(home)
	if home == "" {
		return fmt.Errorf("codex home is empty")
	}

	configPath := filepath.Join(home, "config.toml")
	current, err := readStoreConfig(configPath)
	if err != nil {
		return err
	}
	updated, err := codexconfig.WithFileStore(current.Data, current.Exists)
	if err != nil || bytes.Equal(updated, current.Data) {
		return err
	}
	if len(updated) > maxStoreConfigBytes {
		return errors.New("updated Codex config would exceed size limit")
	}
	return atomicWriteFile(configPath, updated, 0600)
}

type profileStoreAction int

const (
	checkStores profileStoreAction = iota
	migrateMCPStore
	setupStores
)

// CheckProfileCredentialStore validates both stores before exporting an
// isolated environment. A read-only export cannot migrate an older profile.
func (p *Provider) CheckProfileCredentialStore(prof *profile.Profile) error {
	return prepareProfileStores(prof, checkStores)
}

// PrepareRun migrates the MCP store before an isolated child starts. An
// existing CLI keyring selection still requires an explicit setup or login.
func (p *Provider) PrepareRun(ctx context.Context, prof *profile.Profile) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return prepareProfileStores(prof, migrateMCPStore)
}

func prepareProfileStores(prof *profile.Profile, action profileStoreAction) error {
	if err := checkProfileMCPPaths(prof); err != nil {
		return err
	}
	home := prof.CodexHomePath()
	path := filepath.Join(home, "config.toml")
	current, err := readStoreConfig(path)
	if err != nil {
		return err
	}
	data := current.Data
	if action == setupStores {
		data, err = codexconfig.WithFileStore(data, current.Exists)
	} else {
		err = codexconfig.CheckFileStoreData(data)
	}
	if err != nil {
		return profileCLIStoreError(home, err)
	}
	updated, err := codexconfig.WithPrivateMCPStore(data, nil)
	if err != nil || bytes.Equal(current.Data, updated) {
		return err
	}
	if action == checkStores {
		return fmt.Errorf("Codex profile %q requires a private MCP OAuth store; run caam exec codex <profile> -- --version once before exporting", prof.Name)
	}
	return atomicWriteFileGuarded(path, updated, 0600, func() error {
		if err := checkProfileMCPPaths(prof); err != nil {
			return err
		}
		live, err := readStoreConfig(path)
		if err != nil {
			return err
		}
		if !live.equal(current) && !bytes.Equal(live.Data, updated) {
			return errors.New("Codex profile config changed during credential store preparation; retry")
		}
		return nil
	})
}

func profileCLIStoreError(home string, err error) error {
	if errors.Is(err, codexconfig.ErrNonFileStore) {
		return fmt.Errorf("%w in %s; preview 'caam setup codex-store' with CODEX_HOME set to this profile directory", err, home)
	}
	return err
}

// AuthFiles returns the auth file specifications for Codex.
// This is the key method for auth file backup/restore.
func (p *Provider) AuthFiles() []provider.AuthFileSpec {
	return []provider.AuthFileSpec{
		{
			Path:        filepath.Join(codexHome(), "auth.json"),
			Description: "Codex CLI OAuth token (GPT Pro subscription)",
			Required:    true,
		},
	}
}

// PrepareProfile sets up the profile directory structure.
func (p *Provider) PrepareProfile(ctx context.Context, prof *profile.Profile) error {
	if err := prepareProfileStores(prof, setupStores); err != nil {
		return fmt.Errorf("configure codex credential store: %w", err)
	}

	// Create pseudo-home directory
	homePath := prof.HomePath()
	if err := os.MkdirAll(homePath, 0700); err != nil {
		return fmt.Errorf("create home: %w", err)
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
	// credentials (issue #69). Codex does not override XDG_CONFIG_HOME, so
	// the effective config dir is $HOME/.config inside the pseudo-home.
	if err := mgr.SetupXDGPassthroughs(homePath, filepath.Join(homePath, ".config")); err != nil {
		return fmt.Errorf("setup xdg passthroughs: %w", err)
	}

	return nil
}

// Env returns the environment variables for running Codex in this profile's context.
func (p *Provider) Env(ctx context.Context, prof *profile.Profile) (map[string]string, error) {
	env := map[string]string{
		"CODEX_HOME": prof.CodexHomePath(),
		"HOME":       prof.HomePath(),
	}
	if provider.AuthMode(prof.AuthMode) == provider.AuthModeAPIKey {
		data, err := readCodexCredentialSource(filepath.Join(prof.CodexHomePath(), "auth.json"))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return env, nil // A new profile may enroll using the ambient API key.
			}
			return nil, err
		}
		credential, err := parseCodexCredential(data)
		if err != nil {
			return nil, fmt.Errorf("invalid selected Codex credential: %w", err)
		}
		if credential.mode == provider.AuthModeAPIKey {
			// Interactive Codex and codex exec consult different key inputs.
			// Both must select the saved account; explicit runner overrides
			// are still applied after this environment by the caller.
			env["OPENAI_API_KEY"] = credential.apiKey
			env["CODEX_API_KEY"] = credential.apiKey
		} else {
			// Native login can change the saved method before profile metadata
			// catches up. Its OAuth grant still owns this launch.
			env["OPENAI_API_KEY"] = ""
			env["CODEX_API_KEY"] = ""
			env["OPENAI_BASE_URL"] = ""
		}
	}
	return env, nil
}

// Login initiates the authentication flow.
func (p *Provider) Login(ctx context.Context, prof *profile.Profile) error {
	if provider.AuthMode(prof.AuthMode) == provider.AuthModeDeviceCode {
		return p.LoginWithDeviceCode(ctx, prof)
	}
	if err := prepareProfileStores(prof, setupStores); err != nil {
		return fmt.Errorf("configure codex credential store: %w", err)
	}
	switch provider.AuthMode(prof.AuthMode) {
	case provider.AuthModeAPIKey:
		return p.loginWithAPIKey(ctx, prof)
	default:
		return p.loginWithOAuth(ctx, prof)
	}
}

func (p *Provider) SupportsDeviceCode() bool {
	return true
}

func (p *Provider) LoginWithDeviceCode(ctx context.Context, prof *profile.Profile) error {
	if err := prepareProfileStores(prof, setupStores); err != nil {
		return fmt.Errorf("configure codex credential store: %w", err)
	}
	env, err := provider.ProfileEnvironment(ctx, p, prof)
	if err != nil {
		return err
	}

	cmd := exec.CommandContext(ctx, "codex", "login", "--device-auth")
	cmd.Env = provider.MergeEnvironment(os.Environ(), env, nil)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin

	fmt.Println("Starting Codex device code login flow...")
	fmt.Println("Follow the prompts to authenticate in your browser.")

	return cmd.Run()
}

// loginWithOAuth runs the browser-based login flow.
func (p *Provider) loginWithOAuth(ctx context.Context, prof *profile.Profile) error {
	env, err := provider.ProfileEnvironment(ctx, p, prof)
	if err != nil {
		return err
	}

	cmd := exec.CommandContext(ctx, "codex", "login")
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
	}

	cmd.Stdin = os.Stdin

	fmt.Println("Starting Codex OAuth login flow...")
	if prof.HasBrowserConfig() {
		fmt.Println("Browser will open with configured profile.")
	} else {
		fmt.Println("A browser window will open. Complete the login there.")
	}

	err = cmd.Run()
	if capture != nil {
		capture.Flush()
	}
	return err
}

func readAPIKeyFromStdin(stdin *os.File) (key string, hidden bool, err error) {
	if stdin == nil {
		return "", false, fmt.Errorf("stdin is nil")
	}

	if term.IsTerminal(int(stdin.Fd())) {
		b, err := term.ReadPassword(int(stdin.Fd()))
		if err != nil {
			return "", false, fmt.Errorf("read API key: %w", err)
		}
		return strings.TrimSpace(string(b)), true, nil
	}

	reader := bufio.NewReader(stdin)
	line, err := reader.ReadString('\n')
	if err != nil && err != io.EOF {
		return "", false, fmt.Errorf("read API key: %w", err)
	}
	return strings.TrimSpace(line), false, nil
}

// loginWithAPIKey prompts for and stores an API key.
func (p *Provider) loginWithAPIKey(ctx context.Context, prof *profile.Profile) error {
	env, err := provider.ProfileEnvironment(ctx, p, prof)
	if err != nil {
		return err
	}

	// Check for OPENAI_API_KEY environment variable first
	apiKey := os.Getenv("OPENAI_API_KEY")
	if apiKey == "" {
		fmt.Print("Enter OpenAI API key: ")
		key, hidden, err := readAPIKeyFromStdin(os.Stdin)
		if hidden {
			fmt.Println()
		}
		if err != nil {
			return err
		}
		apiKey = key
	}

	if apiKey == "" {
		return fmt.Errorf("API key is required")
	}

	// Use codex login --with-api-key via stdin (safer than argv)
	cmd := exec.CommandContext(ctx, "codex", "login", "--with-api-key")
	cmd.Env = provider.MergeEnvironment(os.Environ(), env, nil)
	cmd.Stdin = strings.NewReader(apiKey)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	return cmd.Run()
}

// Logout clears authentication credentials.
func (p *Provider) Logout(ctx context.Context, prof *profile.Profile) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := checkProfileMCPPaths(prof); err != nil {
		return err
	}
	// Contain removal inside the selected profile even if its Codex home
	// is replaced between the layout check and the unlink.
	base, err := os.OpenRoot(prof.BasePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer base.Close()
	authPath := filepath.Join(filepath.Base(prof.CodexHomePath()), "auth.json")
	if err := base.Remove(authPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove auth.json: %w", err)
	}
	return nil
}

// Status checks the current authentication state.
func (p *Provider) Status(ctx context.Context, prof *profile.Profile) (*provider.ProfileStatus, error) {
	status := &provider.ProfileStatus{
		HasLockFile: prof.IsLocked(),
	}
	if err := checkProfileCLIStore(prof); err != nil {
		status.Error = err.Error()
		return status, nil
	}

	// Check if auth.json exists
	authPath := filepath.Join(prof.CodexHomePath(), "auth.json")
	if _, err := os.Stat(authPath); err == nil {
		status.LoggedIn = true
	}

	return status, nil
}

// Passive account checks inspect the CLI login backend without migrating the
// MCP configuration or requiring an adopted native home to be writable.
func checkProfileCLIStore(prof *profile.Profile) error {
	home := prof.CodexHomePath()
	return profileCLIStoreError(home, codexconfig.CheckFileStore(home))
}

// ValidateProfile checks if the profile is correctly configured.
func (p *Provider) ValidateProfile(ctx context.Context, prof *profile.Profile) error {
	// Check codex_home exists
	codexHomePath := prof.CodexHomePath()
	if _, err := os.Stat(codexHomePath); os.IsNotExist(err) {
		return fmt.Errorf("codex_home directory missing")
	}
	if err := p.CheckProfileCredentialStore(prof); err != nil {
		return err
	}

	// Check passthrough symlinks if profile has a home directory
	homePath := prof.HomePath()
	if _, err := os.Stat(homePath); err == nil {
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
	}

	return nil
}

// DetectExistingAuth inspects the credential store Codex actually uses. An
// explicit CODEX_HOME is authoritative, including when its credential is absent
// or invalid; a different account in ~/.codex must never rescue that failure.
func (p *Provider) DetectExistingAuth() (*provider.AuthDetection, error) {
	detection := &provider.AuthDetection{
		Provider:  p.ID(),
		Locations: []provider.AuthLocation{},
	}
	home := os.Getenv("CODEX_HOME")
	description := "Codex CLI credentials (CODEX_HOME)"
	if home == "" {
		homeDir, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("get home dir: %w", err)
		}
		home = filepath.Join(homeDir, ".codex")
		description = "Codex CLI credentials (default location)"
	}
	path, err := filepath.Abs(filepath.Join(home, "auth.json"))
	if err != nil {
		return nil, fmt.Errorf("resolve Codex credential path: %w", err)
	}
	if err := codexconfig.CheckFileStore(filepath.Dir(path)); err != nil {
		if errors.Is(err, codexconfig.ErrNonFileStore) {
			return nil, fmt.Errorf("%w; preview 'caam setup codex-store' or use 'caam auth import codex --source <file>' for an explicitly chosen login", err)
		}
		return nil, err
	}
	loc := provider.AuthLocation{Path: path, Description: description}
	info, err := os.Lstat(path)
	if err != nil {
		if !os.IsNotExist(err) {
			loc.ValidationError = fmt.Sprintf("inspect credential: %v", err)
		}
	} else {
		loc.Exists = true
		loc.LastModified, loc.FileSize = info.ModTime(), info.Size()
		data, err := readCodexCredentialSource(path)
		if err == nil {
			_, err = parseCodexCredential(data)
		}
		if err != nil {
			loc.ValidationError = err.Error()
		} else {
			loc.IsValid = true
			detection.Found = true
			detection.Primary = &loc
			detection.GuardImport = detectedImportGuard(path, sha256.Sum256(data))
		}
	}
	detection.Locations = append(detection.Locations, loc)
	return detection, nil
}

// Bind an automatic import to the observed file. The staged bytes must
// match even if the native source switches away and back during capture.
func detectedImportGuard(path string, fingerprint [sha256.Size]byte) func(*profile.Profile) error {
	checkCredential := func(file string) error {
		current, err := readCodexCredentialSource(file)
		if err != nil {
			return err
		}
		if sha256.Sum256(current) != fingerprint {
			return errors.New("Codex credential changed since detection; retry import")
		}
		return nil
	}
	return func(prof *profile.Profile) error {
		if err := checkCredential(filepath.Join(prof.CodexHomePath(), "auth.json")); err != nil {
			return err
		}
		prof.GuardImportSource(func() error {
			if err := codexconfig.CheckFileStore(filepath.Dir(path)); err != nil {
				return err
			}
			return checkCredential(path)
		})
		return nil
	}
}

// ImportAuth validates one captured source and publishes its original bytes at
// the canonical Codex path. A later source rotation cannot change the bytes
// between validation and copying, and invalid imports leave the target intact.
func (p *Provider) ImportAuth(ctx context.Context, sourcePath string, prof *profile.Profile) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if prof == nil || strings.TrimSpace(prof.BasePath) == "" {
		return nil, fmt.Errorf("profile has no base path")
	}
	if err := checkProfileMCPPaths(prof); err != nil {
		return nil, err
	}
	data, err := readCodexCredentialSource(sourcePath)
	if err != nil {
		return nil, err
	}
	credential, err := parseCodexCredential(data)
	if err != nil {
		return nil, fmt.Errorf("invalid Codex credential: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	targetPath := filepath.Join(prof.CodexHomePath(), "auth.json")
	if sourceInfo, err := os.Stat(sourcePath); err == nil {
		if targetInfo, err := os.Stat(targetPath); err == nil && os.SameFile(sourceInfo, targetInfo) {
			return nil, fmt.Errorf("source and destination refer to the same credential file")
		}
	}
	if err := atomicWriteFileGuarded(targetPath, data, 0600, func() error {
		return checkProfileMCPPaths(prof)
	}); err != nil {
		return nil, fmt.Errorf("write imported auth.json: %w", err)
	}
	prof.AuthMode = string(credential.mode)
	return []string{targetPath}, nil
}

const maxCodexCredentialBytes int64 = 16 << 20

// readCodexCredentialSource is shared by detection, import and passive checks.
// It never modifies a native file and rejects nonregular sources before opening.
func readCodexCredentialSource(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect Codex credential: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() > maxCodexCredentialBytes {
		return nil, fmt.Errorf("Codex credential must be a regular file no larger than %d bytes", maxCodexCredentialBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open Codex credential: %w", err)
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil {
		return nil, fmt.Errorf("inspect open Codex credential: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() > maxCodexCredentialBytes {
		return nil, fmt.Errorf("Codex credential must be a regular file no larger than %d bytes", maxCodexCredentialBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxCodexCredentialBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read Codex credential: %w", err)
	}
	if int64(len(data)) > maxCodexCredentialBytes {
		return nil, fmt.Errorf("Codex credential exceeds %d bytes", maxCodexCredentialBytes)
	}
	return data, nil
}

type codexCredential struct {
	mode        provider.AuthMode
	apiKey      string
	accessToken string
	accountID   string
	expiresAt   time.Time
	hasRefresh  bool
}

// ValidateCredentialData checks a saved native credential without changing it
// or contacting the provider. It uses the same rules as isolated validation.
func ValidateCredentialData(data []byte) error {
	_, err := authfile.ParseCodexCredential(data)
	return err
}

// parseCodexCredential adapts the shared native credential to provider types.
func parseCodexCredential(data []byte) (codexCredential, error) {
	credential, err := authfile.ParseCodexCredential(data)
	return codexCredential{
		mode:        provider.AuthMode(credential.Mode),
		apiKey:      credential.APIKey,
		accessToken: credential.AccessToken,
		accountID:   credential.AccountID,
		expiresAt:   credential.ExpiresAt,
		hasRefresh:  credential.HasRefresh,
	}, err
}

// atomicWriteFile writes data to a file atomically using temp file + fsync + rename.
func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	return atomicWriteFileGuarded(path, data, perm, nil)
}

func atomicWriteFileGuarded(path string, data []byte, perm os.FileMode, beforeRename func() error) error {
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

	if beforeRename != nil {
		if err := beforeRename(); err != nil {
			return err
		}
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename temp file: %w", err)
	}

	return nil
}

// VerifyCredentialFile checks the credential selected by one captured auth.json
// against its provider endpoint. It never refreshes, activates, or rewrites the
// credential, and never consults ambient keys. A provider answer is usable only
// while the complete source document still matches the bytes that were sent.
// Context cancellation is returned as an error; all other outcomes are explicit
// in the result so an unavailable probe cannot become a credential rejection.
func VerifyCredentialFile(ctx context.Context, path string) (*provider.CredentialVerification, error) {
	result := &provider.CredentialVerification{
		Outcome: provider.VerificationInvalid, Code: "invalid_credential", CheckedAt: time.Now(),
	}
	if err := ctx.Err(); err != nil {
		result.Outcome = provider.VerificationInconclusive
		result.Code, result.Error = "verification_canceled", err.Error()
		return result, err
	}
	data, err := readCodexCredentialSource(path)
	if err != nil {
		result.Code = "credential_unavailable"
		result.Error = err.Error()
		return result, nil
	}
	credential, err := parseCodexCredential(data)
	if err != nil {
		if errors.Is(err, authfile.ErrUnsupportedCodexAuthMode) {
			result.Outcome = provider.VerificationUnsupported
			result.Code = "unsupported_auth_mode"
		}
		result.Error = err.Error()
		return result, nil
	}
	result.AuthMode = credential.mode
	result.AccessTokenOnly = credential.mode != provider.AuthModeAPIKey
	result.ExpiresAt = credential.expiresAt
	result.HasRefreshToken = credential.hasRefresh
	// A cached future timestamp must not turn an already expired access JWT
	// into evidence of account rejection. Use the earlier known lifetime for
	// this live probe without changing passive/native renewal behavior.
	if result.AccessTokenOnly {
		if id, err := identity.ExtractFromJWT(credential.accessToken); err == nil && !id.ExpiresAt.IsZero() &&
			(result.ExpiresAt.IsZero() || id.ExpiresAt.Before(result.ExpiresAt)) {
			result.ExpiresAt = id.ExpiresAt
		}
	}
	if credential.mode == provider.AuthModeAPIKey {
		// Health keys API-key evidence on the selected key, never on an unused
		// OAuth slot that happens to remain in the same native document.
		if info, err := health.ParseCodexCredentialExpiry(data); err == nil && info != nil {
			result.Fingerprint = info.Fingerprint
		}
	} else {
		result.Fingerprint = health.CodexCredentialFingerprint(data)
	}
	result.CheckedAt = time.Now()
	var answer *refresh.TokenVerifyResult
	var verifyErr error
	if credential.mode == provider.AuthModeAPIKey {
		answer, verifyErr = refresh.ProbeCodexAPIKey(ctx, credential.apiKey)
	} else {
		answer, verifyErr = refresh.ProbeCodexToken(ctx, credential.accessToken, credential.accountID)
	}
	if answer != nil {
		result.StatusCode, result.Attempts = answer.StatusCode, answer.Attempts
	}
	if err := ctx.Err(); err != nil {
		result.Outcome = provider.VerificationInconclusive
		result.Code, result.Error = "verification_canceled", err.Error()
		return result, err
	}
	current, sourceErr := readCodexCredentialSource(path)
	if sourceErr != nil || !bytes.Equal(data, current) {
		result.Outcome = provider.VerificationChanged
		result.Code = "credential_changed"
		result.Error = "credential changed during verification; verify the current login again"
		return result, nil
	}
	if verifyErr == nil {
		result.Outcome = provider.VerificationAccepted
		result.Code = "accepted"
		return result, nil
	}
	result.Outcome = provider.VerificationInconclusive
	result.Code = "verification_unavailable"
	result.Error = "could not complete provider verification; credential validity is unconfirmed"
	var denied *refresh.TokenVerifyError
	if !errors.As(verifyErr, &denied) {
		return result, nil
	}
	switch {
	case denied.Rejected():
		result.Outcome = provider.VerificationRejected
		if credential.mode == provider.AuthModeAPIKey {
			result.Code = "api_key_rejected"
			result.Error = "provider rejected the selected API key"
		} else {
			result.Code = "access_token_rejected"
			result.Error = "provider rejected the selected access token; the refresh grant was not tested"
			if !result.ExpiresAt.IsZero() && !result.ExpiresAt.After(result.CheckedAt) {
				result.Code = "access_token_expired"
				result.Error = "the selected access token has expired; the refresh grant was not tested"
			}
		}
	case denied.StatusCode == http.StatusForbidden:
		result.Code = "permission_denied"
		result.Error = "provider refused the verification request; credential validity is unconfirmed"
	case denied.Transient():
		result.Code = "provider_unavailable"
		result.Error = "provider verification remained unavailable after a bounded retry"
	case denied.StatusCode >= 300 && denied.StatusCode < 400:
		result.Code = "redirect_refused"
		result.Error = "provider redirected the verification request; credential was not forwarded"
	}
	return result, nil
}

// VerifyCredential verifies the selected isolated profile without preparing
// its environment, refreshing a grant, or launching the native CLI.
func (p *Provider) VerifyCredential(ctx context.Context, prof *profile.Profile) (*provider.CredentialVerification, error) {
	if err := ctx.Err(); err != nil {
		return &provider.CredentialVerification{
			Outcome: provider.VerificationInconclusive, Code: "verification_canceled", Error: err.Error(), CheckedAt: time.Now(),
		}, err
	}
	if err := checkProfileCLIStore(prof); err != nil {
		return &provider.CredentialVerification{
			Outcome: provider.VerificationInconclusive, Code: "credential_store_unavailable", Error: err.Error(), CheckedAt: time.Now(),
		}, nil
	}
	result, err := VerifyCredentialFile(ctx, filepath.Join(prof.CodexHomePath(), "auth.json"))
	if err == nil && result.Attempts > 0 {
		// Identical auth.json bytes no longer identify the running account
		// when the native config selects a different backend mid-request.
		if storeErr := checkProfileCLIStore(prof); storeErr != nil {
			result.Outcome, result.Code = provider.VerificationChanged, "credential_store_changed"
			result.Error = "Codex credential store changed during verification; verify the current login again"
		}
	}
	return result, err
}

// ValidateToken validates that the authentication token works.
// For passive validation: checks file existence, format, and expiry timestamps.
// For active validation: attempts minimal API call to OpenAI.
func (p *Provider) ValidateToken(ctx context.Context, prof *profile.Profile, passive bool) (*provider.ValidationResult, error) {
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
	if err := checkProfileCLIStore(prof); err != nil {
		result.Error = err.Error()
		return result, nil
	}
	data, err := readCodexCredentialSource(filepath.Join(prof.CodexHomePath(), "auth.json"))
	if err != nil {
		result.Error = err.Error()
		return result, nil
	}
	credential, err := parseCodexCredential(data)
	if err != nil {
		result.Error = err.Error()
		return result, nil
	}
	result.ExpiresAt = credential.expiresAt
	// A complete refresh grant remains usable after access-token expiry. The
	// native CLI can renew it; passive validation must not require a new login.
	if !credential.expiresAt.IsZero() && !credential.expiresAt.After(result.CheckedAt) && !credential.hasRefresh {
		result.Error = "token has expired"
		return result, nil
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

// Ensure Provider implements the interface.
var _ provider.Provider = (*Provider)(nil)
var _ provider.DeviceCodeProvider = (*Provider)(nil)
var _ provider.CredentialVerifier = (*Provider)(nil)
