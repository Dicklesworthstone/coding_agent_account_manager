// Package provider defines the interface and common types for AI CLI provider adapters.
package provider

import (
	"context"
	"crypto/sha256"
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
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/keychain"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
)

// AuthMode represents the authentication method used by a profile.
type AuthMode string

const (
	AuthModeOAuth      AuthMode = "oauth"       // Browser-based OAuth flow (subscriptions)
	AuthModeAPIKey     AuthMode = "api-key"     // API key authentication
	AuthModeDeviceCode AuthMode = "device-code" // OAuth device code flow (RFC 8628)
	AuthModeVertexADC  AuthMode = "vertex-adc"  // Vertex AI Application Default Credentials
)

// EnvironmentChanges describes a profile's environment without mutating the
// caller's environment or credentials. Unset applies only to inherited values;
// explicit caller overrides may still supply a different credential.
type EnvironmentChanges struct {
	Set            map[string]string `json:"set"`
	Unset          []string          `json:"unset"`
	checkUnchanged func() error
}

// CheckUnchanged binds a captured profile environment to its source until the
// caller starts a process or emits an export. The guard stays private: JSON
// exports contain only the explicit set/unset contract, never captured files.
func (e EnvironmentChanges) CheckUnchanged(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if e.checkUnchanged != nil {
		if err := e.checkUnchanged(); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// ProfileEnvironmentCapturer supplies a coherent environment and a read-only
// source check for providers that select a stored credential into that
// environment. Callers retain the check through command construction.
type ProfileEnvironmentCapturer interface {
	CaptureEnvironment(context.Context, *profile.Profile) (map[string]string, func() error, error)
}

// RunCommandPreparer applies a provider's managed-session policy after the
// caller has selected the environment and directory, but before process start.
// Implementations may prepare arguments, cancellation and cleanup deadlines.
// They must not start a process, modify credentials, or replace the captured
// environment. Shell/environment exports deliberately do not use this hook.
type RunCommandPreparer interface {
	PrepareRunCommand(context.Context, *exec.Cmd) error
}

// NativeLaunchPlan binds a managed native launch to its captured credential
// source. Gemini also needs the selected grant in its process environment so
// a project's dotenv cannot replace the account selected by CAAM.
type NativeLaunchPlan struct {
	Environment      EnvironmentChanges
	Identity         *authfile.AccountIdentity
	Gemini           *authfile.GeminiLaunchPlan
	ExplicitOverride bool
	nativeProvider   string
	nativeSnapshot   *authfile.LiveAuthSnapshot
}

func (p *NativeLaunchPlan) String() string   { return "<native launch plan>" }
func (p *NativeLaunchPlan) GoString() string { return p.String() }

// NativeEnvironment resolves the managed native login without changing files
// or the parent environment. Explicit caller authentication overrides retain
// final priority; those launches do not claim the captured native account.
func NativeEnvironment(ctx context.Context, providerID, workDir string, expected *authfile.AccountIdentity, explicit map[string]string) (*NativeLaunchPlan, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	plan := &NativeLaunchPlan{Environment: CredentialEnvironment(providerID, AuthModeOAuth, nil)}
	if providerID == "agy" {
		if AgyExplicitAuthOverride(explicit) {
			plan.ExplicitOverride = true
			return plan, nil
		}
		// Native capture treats an explicit home or disabled bridge as file
		// storage too. AGY needs its own selector in the child environment;
		// otherwise it can still use a different desktop keychain account.
		if !keychain.AgyEnabled() {
			plan.Environment.Set[AgyFileStorageEnv] = "1"
		}
	}
	if providerID != "gemini" {
		// A plain global-environment execution has no selected vault grant.
		// When a caller did select one, capture its actual native authority
		// after activation and retain it through command construction. Matching
		// account labels or renewed tokens do not preserve grant-specific quota
		// and health evidence; require the exact selected credential.
		if expected == nil {
			return plan, nil
		}
		fileSet, ok := authfile.GetAuthFileSet(providerID)
		if !ok {
			return nil, fmt.Errorf("unknown native provider for managed launch")
		}
		snapshot, err := authfile.CaptureLiveAuth(fileSet)
		if err != nil {
			return nil, fmt.Errorf("capture native %s authentication before launch: %w", providerID, err)
		}
		observed, err := authfile.CaptureLiveIdentity(fileSet)
		if err != nil {
			return nil, fmt.Errorf("read native %s credential before launch: %w", providerID, err)
		}
		if !expected.SameCredential(observed) {
			return nil, fmt.Errorf("native %s credential no longer matches the selected grant", providerID)
		}
		if err := snapshot.CheckUnchanged(fileSet); err != nil {
			return nil, fmt.Errorf("native %s authentication changed while preparing launch: %w", providerID, err)
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		plan.Identity, plan.nativeProvider, plan.nativeSnapshot = observed, providerID, snapshot
		return plan, nil
	}
	if GeminiExplicitAuthOverride(explicit) {
		plan.ExplicitOverride = true
		return plan, nil
	}
	captured, err := authfile.CaptureGeminiLaunchPlan(authfile.GeminiAuthFiles(), workDir, expected)
	if err != nil {
		return nil, fmt.Errorf("resolve native Gemini launch: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	plan.Environment = CredentialEnvironment(providerID, AuthModeOAuth, captured.Environment())
	plan.Identity, plan.Gemini = captured.Identity(), captured
	return plan, nil
}

// CheckUnchanged is called immediately before starting the native process,
// after command construction and explicit environment merging are complete.
func (p *NativeLaunchPlan) CheckUnchanged(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p != nil && p.Gemini != nil {
		if err := p.Gemini.CheckUnchanged(authfile.GeminiAuthFiles()); err != nil {
			return err
		}
	}
	if p != nil && p.nativeSnapshot != nil {
		// Re-resolve native paths as well as bytes: a changed HOME/config-dir
		// or credential-store selection can redirect an otherwise unchanged
		// auth file to another login.
		fileSet, ok := authfile.GetAuthFileSet(p.nativeProvider)
		if !ok {
			return fmt.Errorf("native authentication provider changed before launch")
		}
		if err := p.nativeSnapshot.CheckUnchanged(fileSet); err != nil {
			return fmt.Errorf("native %s authentication changed before launch: %w", p.nativeProvider, err)
		}
	}
	return ctx.Err()
}

// GeminiExplicitAuthOverride recognizes both credentials and paths that can
// redirect the child away from a managed native login. Empty assignments also
// matter to dotenv precedence. Unrelated tool and workflow variables do not.
func GeminiExplicitAuthOverride(explicit map[string]string) bool {
	for key := range explicit {
		if runtime.GOOS == "windows" {
			key = strings.ToUpper(key)
		}
		switch key {
		case "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "GEMINI_HOME", "GEMINI_CLI_HOME",
			"GEMINI_CLI_SYSTEM_SETTINGS_PATH", "GEMINI_CLI_SYSTEM_DEFAULTS_PATH",
			"GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_GENAI_USE_GCA", "GOOGLE_GENAI_USE_VERTEXAI",
			"GOOGLE_CLOUD_ACCESS_TOKEN", "GOOGLE_APPLICATION_CREDENTIALS", "GEMINI_FORCE_ENCRYPTED_FILE_STORAGE",
			"GOOGLE_GEMINI_BASE_URL", "GOOGLE_VERTEX_BASE_URL", "CODE_ASSIST_ENDPOINT",
			"GEMINI_CLI_CUSTOM_HEADERS", "GEMINI_API_KEY_AUTH_MECHANISM", "CLOUD_SHELL", "GEMINI_CLI_USE_COMPUTE_ADC",
			"CLOUDSDK_CONFIG", "GOOGLE_CLOUD_PROJECT", "GOOGLE_CLOUD_PROJECT_ID", "GCLOUD_PROJECT",
			"CLOUDSDK_CORE_PROJECT", "GOOGLE_CLOUD_QUOTA_PROJECT", "GOOGLE_CLOUD_LOCATION":
			return true
		}
	}
	return false
}

// AgyExplicitAuthOverride identifies child authentication that cannot be
// attributed to the captured native account. Even an empty storage selector
// can switch a file-backed parent to the desktop keychain in the child.
func AgyExplicitAuthOverride(explicit map[string]string) bool {
	for key := range explicit {
		if runtime.GOOS == "windows" {
			key = strings.ToUpper(key)
		}
		switch key {
		case AgyFileStorageEnv, "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH",
			"XDG_CONFIG_HOME", "GEMINI_HOME", "GEMINI_CLI_HOME", "GEMINI_API_KEY", "GOOGLE_API_KEY",
			"GOOGLE_APPLICATION_CREDENTIALS", "GOOGLE_GENAI_USE_VERTEXAI", "GOOGLE_GENAI_USE_GCA":
			return true
		}
	}
	return false
}

// ProfileEnvironment resolves the selected profile's paths and credential
// policy. Like Provider.Env, this is read-only; launch preparation is separate.
func ProfileEnvironment(ctx context.Context, prov Provider, prof *profile.Profile) (EnvironmentChanges, error) {
	return ProfileEnvironmentInDir(ctx, prov, prof, "")
}

// ProfileEnvironmentInDir resolves launch policy from the child's working
// directory. An empty workDir inherits the current directory, like exec.Cmd.
func ProfileEnvironmentInDir(ctx context.Context, prov Provider, prof *profile.Profile, workDir string) (EnvironmentChanges, error) {
	if checker, ok := prov.(interface{ CheckProfileCredentialStore(*profile.Profile) error }); ok {
		if err := checker.CheckProfileCredentialStore(prof); err != nil {
			return EnvironmentChanges{}, err
		}
	}
	return profileEnvironmentChanges(ctx, prov, prof, workDir)
}

// UnsetProfileEnvironment clears exported assignments even when a later
// config change has made the credential backend unsuitable for a new launch.
func UnsetProfileEnvironment(ctx context.Context, prov Provider, prof *profile.Profile) (EnvironmentChanges, error) {
	if cleaner, ok := prov.(interface {
		UnsetEnvironment(context.Context, *profile.Profile) (EnvironmentChanges, error)
	}); ok {
		return cleaner.UnsetEnvironment(ctx, prof)
	}
	changes, err := profileEnvironmentChanges(ctx, prov, prof, "")
	if err != nil {
		return EnvironmentChanges{}, err
	}
	reset := EnvironmentChanges{Set: map[string]string{}, Unset: []string{}}
	for key := range changes.Set {
		reset.Unset = append(reset.Unset, key)
	}
	sort.Strings(reset.Unset)
	return reset, nil
}

func profileEnvironmentChanges(ctx context.Context, prov Provider, prof *profile.Profile, workDir string) (EnvironmentChanges, error) {
	var env map[string]string
	var check func() error
	var err error
	// With no child-specific directory, keep the normal capture dispatch.
	// A provider wrapper may add checks around CaptureEnvironment.
	if scoped, ok := prov.(interface {
		CaptureEnvironmentInDir(context.Context, *profile.Profile, string) (map[string]string, func() error, error)
	}); ok && workDir != "" {
		env, check, err = scoped.CaptureEnvironmentInDir(ctx, prof, workDir)
	} else if captured, ok := prov.(ProfileEnvironmentCapturer); ok {
		env, check, err = captured.CaptureEnvironment(ctx, prof)
	} else {
		env, err = prov.Env(ctx, prof)
	}
	if err != nil {
		return EnvironmentChanges{}, err
	}
	changes := CredentialEnvironment(prov.ID(), AuthMode(prof.AuthMode), env)
	changes.checkUnchanged = check
	return changes, nil
}

// AgyFileStorageEnv selects Antigravity's file-backed OAuth token store.
const AgyFileStorageEnv = "AGY_CLI_FORCE_FILE_TOKEN_STORAGE"

// CredentialEnvironment removes inherited overrides for the selected
// provider, leaving other providers' keys available to tools. API-key profiles
// retain their documented ambient key inputs unless a saved key was selected.
// Callers selecting a saved vault credential use OAuth mode here even if that
// file itself contains an API key:
// the saved file, rather than an ambient key, is the selected account.
// set may be nil for a global-home launch or contain shallow/isolated paths.
func CredentialEnvironment(providerID string, mode AuthMode, set map[string]string) EnvironmentChanges {
	return credentialEnvironmentForOS(providerID, mode, set, runtime.GOOS)
}

func credentialEnvironmentForOS(providerID string, mode AuthMode, set map[string]string, goos string) EnvironmentChanges {
	changes := EnvironmentChanges{Set: make(map[string]string, len(set)), Unset: []string{}}
	for key, value := range set {
		changes.Set[key] = value
	}
	var unset []string
	apiKey := mode == AuthModeAPIKey
	switch providerID {
	case "claude":
		unset = append(unset, "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR",
			"CLAUDE_CODE_SESSION_ACCESS_TOKEN", "CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR",
			"CLAUDE_SECURESTORAGE_CONFIG_DIR",
			"CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY",
			"ANTHROPIC_PROFILE", "ANTHROPIC_FEDERATION_RULE_ID", "ANTHROPIC_ORGANIZATION_ID",
			"ANTHROPIC_IDENTITY_TOKEN_FILE")
		_, savedKey := changes.Set["ANTHROPIC_API_KEY"]
		if !apiKey || savedKey {
			// Imported direct keys select an account. Ambient bearer tokens,
			// endpoints, or headers must not redirect that saved credential.
			// Helpers and unenrolled API-key profiles still keep ambient input.
			unset = append(unset, "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "ANTHROPIC_CUSTOM_HEADERS")
		}
	case "codex":
		// Codex stores thread state and daemon enrollment in SQLite. Let an
		// isolated CODEX_HOME select its database as well as its credentials.
		if changes.Set["CODEX_HOME"] != "" {
			unset = append(unset, "CODEX_SQLITE_HOME")
		}
		// A selected profile must not inherit an access token or workload
		// identity from another account. Clear workload audit context too;
		// explicit caller overrides are still applied by MergeEnvironment.
		unset = append(unset, "CODEX_ACCESS_TOKEN", "OPENAI_FEDERATION_RULE_ID",
			"OPENAI_IDENTITY_TOKEN_FILE", "OPENAI_WORKLOAD_IDENTITY_CONTEXT")
		_, savedOpenAIKey := changes.Set["OPENAI_API_KEY"]
		_, savedCodexKey := changes.Set["CODEX_API_KEY"]
		if !apiKey || savedOpenAIKey || savedCodexKey {
			// A saved key selects the account and must not inherit another
			// endpoint or a competing key for interactive or exec mode.
			unset = append(unset, "OPENAI_API_KEY", "CODEX_API_KEY", "OPENAI_BASE_URL")
		}
	case "gemini", "agy":
		// GEMINI_HOME selects the profile directory, but a desktop keyring
		// can still select the host account unless agy uses its token file.
		if providerID == "agy" && changes.Set["GEMINI_HOME"] != "" {
			changes.Set[AgyFileStorageEnv] = "1"
		}
		unset = append(unset, "GOOGLE_APPLICATION_CREDENTIALS", "GOOGLE_GENAI_USE_VERTEXAI", "GOOGLE_GENAI_USE_GCA")
		if !apiKey {
			unset = append(unset, "GEMINI_API_KEY", "GOOGLE_API_KEY")
		}
		if providerID == "gemini" && apiKey && changes.Set["GEMINI_API_KEY"] != "" {
			// A stored Gemini key selects its account and route. Keep ambient
			// enrollment inputs only until the profile has a saved key; apply
			// captured routing defaults before explicit caller overrides.
			unset = append(unset, "GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_CLOUD_ACCESS_TOKEN", "CLOUDSDK_CONFIG",
				"GOOGLE_GEMINI_BASE_URL", "GOOGLE_VERTEX_BASE_URL", "CODE_ASSIST_ENDPOINT", "GEMINI_CLI_CUSTOM_HEADERS",
				"GEMINI_API_KEY_AUTH_MECHANISM", "GEMINI_FORCE_ENCRYPTED_FILE_STORAGE", "CLOUD_SHELL", "GEMINI_CLI_USE_COMPUTE_ADC",
				"GOOGLE_CLOUD_PROJECT", "GOOGLE_CLOUD_PROJECT_ID", "GCLOUD_PROJECT", "CLOUDSDK_CORE_PROJECT",
				"GOOGLE_CLOUD_QUOTA_PROJECT", "GOOGLE_CLOUD_LOCATION")
		}
	case "opencode":
		// Let OpenCode select its channel's database under the private data
		// root. A host override can redirect even a standalone server. Keep
		// native launches on the user's own service and database.
		if changes.Set["XDG_DATA_HOME"] != "" {
			unset = append(unset, "OPENCODE_DB", "OPENCODE_TEST_HOME", "OPENCODE_CONFIG_DIR", "OPENCODE_CONFIG",
				"OPENCODE_CONFIG_CONTENT", "OPENCODE_AUTH_CONTENT", "OPENCODE_PASSWORD", "OPENCODE_SERVER_PASSWORD")
		}
	case "grok":
		unset = append(unset, "GROK_AUTH", "GROK_AUTH_PATH", "GROK_API_KEY", "GROK_DEPLOYMENT_KEY",
			"XAI_API_KEY", "XAI_API_TOKEN", "GROK_BASE_URL", "GROK_API_BASE_URL", "XAI_BASE_URL")
	case "cursor":
		// The direct session-token override bypasses both the saved login
		// and API-key mode. Only an explicit caller override may supply it.
		unset = append(unset, "CURSOR_AUTH_TOKEN")
		_, savedKey := changes.Set["CURSOR_API_KEY"]
		if !apiKey || savedKey {
			unset = append(unset, "CURSOR_API_KEY")
		}
	}
	if goos == "windows" {
		// Node and native Windows programs can prefer USERPROFILE to HOME.
		// Override it alongside an isolated HOME and discard legacy aliases.
		for key, value := range changes.Set {
			if strings.EqualFold(key, "HOME") && value != "" {
				changes.Set["USERPROFILE"] = value
				unset = append(unset, "HOMEDRIVE", "HOMEPATH")
				break
			}
		}
	}
	sort.Strings(unset)
	changes.Unset = append(changes.Unset, unset...)
	return changes
}

// MergeEnvironment applies inherited values, the selected profile's removals
// and settings, then explicit caller overrides. Sorting makes shell/process
// plans deterministic, and Windows names are compared case-insensitively.
func MergeEnvironment(inherited []string, changes EnvironmentChanges, explicit map[string]string) []string {
	return mergeEnvironmentForOS(inherited, changes, explicit, runtime.GOOS)
}

func mergeEnvironmentForOS(inherited []string, changes EnvironmentChanges, explicit map[string]string, goos string) []string {
	normalize := func(key string) string {
		if goos == "windows" {
			return strings.ToUpper(key)
		}
		return key
	}
	values := make(map[string]string, len(inherited)+len(changes.Set)+len(explicit))
	for _, entry := range inherited {
		key, value, ok := strings.Cut(entry, "=")
		if ok && key != "" {
			values[normalize(key)] = value
		}
	}
	for _, key := range changes.Unset {
		delete(values, normalize(key))
	}
	apply := func(env map[string]string) {
		keys := make([]string, 0, len(env))
		for key := range env {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			values[normalize(key)] = env[key]
		}
	}
	apply(changes.Set)
	apply(explicit)
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, key := range keys {
		out = append(out, key+"="+values[key])
	}
	return out
}

// AuthFileSpec describes where a tool stores authentication credentials.
type AuthFileSpec struct {
	Path        string // Absolute path to the auth file
	Description string // Human-readable description
	Required    bool   // Whether this file must exist for auth to work
}

// AuthLocation represents a detected auth file location with metadata.
type AuthLocation struct {
	Path            string    // Absolute path to auth file
	Exists          bool      // File exists
	LastModified    time.Time // Modification time
	FileSize        int64     // Size in bytes
	IsValid         bool      // Basic format validation passed
	ValidationError string    // If IsValid=false, why
	Description     string    // Human-readable description of this auth file
}

// AuthDetection represents detected existing auth in the system.
type AuthDetection struct {
	Provider  string         // e.g., "claude", "codex", "gemini"
	Found     bool           // Whether any auth was detected
	Locations []AuthLocation // All detected auth file locations
	Primary   *AuthLocation  // Recommended/most recent location
	Warning   string         // Any issues (e.g., "multiple auth files found")
	// GuardImport verifies that a staged automatic import represents the
	// detected login and can register a final source check before publication.
	GuardImport func(*profile.Profile) error `json:"-"`
}

// DetectAuthJSON describes a native, single-file login, including an invalid
// file so the caller can distinguish it from a missing login. These adapters
// put the native auth.json first in AuthFiles and import it into profileDir.
func DetectAuthJSON(p Provider, profileDir func(*profile.Profile) string) *AuthDetection {
	spec := p.AuthFiles()[0]
	path := spec.Path
	detection := &AuthDetection{Provider: p.ID(), Locations: []AuthLocation{{Path: path, Description: spec.Description}}}
	location := &detection.Locations[0]
	info, err := os.Lstat(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			location.ValidationError = err.Error()
		}
		return detection
	}
	location.Exists, location.LastModified, location.FileSize = true, info.ModTime(), info.Size()
	data, err := authfile.ReadAuthJSON(p.ID(), path)
	if err != nil {
		location.ValidationError = err.Error()
		return detection
	}
	location.IsValid, detection.Found, detection.Primary = true, true, location
	want := sha256.Sum256(data)
	check := func(file string) error {
		current, err := authfile.ReadAuthJSON(p.ID(), file)
		if err != nil || sha256.Sum256(current) != want {
			return fmt.Errorf("%s login changed since detection; retry import", p.DisplayName())
		}
		return nil
	}
	detection.GuardImport = func(prof *profile.Profile) error {
		if err := check(filepath.Join(profileDir(prof), "auth.json")); err != nil {
			return err
		}
		prof.GuardImportSource(func() error {
			if p.AuthFiles()[0].Path != path {
				return fmt.Errorf("%s credential directory changed since detection; retry import", p.DisplayName())
			}
			return check(path)
		})
		return nil
	}
	return detection
}

// ValidationResult represents the result of token validation.
type ValidationResult struct {
	Provider  string    // Provider ID (e.g., "claude", "codex", "gemini")
	Profile   string    // Profile name
	Valid     bool      // Whether the token is valid
	Method    string    // "passive" (no network) or "active" (API call)
	ExpiresAt time.Time // When token expires (if known)
	Error     string    // If validation failed, the reason why
	CheckedAt time.Time // When this validation was performed
}

// ValidateAuthJSON checks local credential material without a provider probe.
func ValidateAuthJSON(ctx context.Context, tool, name, path string, passive bool) (*ValidationResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !passive {
		return nil, fmt.Errorf("active %s validation is unsupported", tool)
	}
	result := &ValidationResult{Provider: tool, Profile: name, Method: "passive", CheckedAt: time.Now()}
	_, err := authfile.ReadAuthJSON(tool, path)
	switch {
	case err == nil:
		result.Valid = true
	case errors.Is(err, os.ErrNotExist):
		result.Error = "auth.json not found"
	default:
		result.Error = err.Error()
	}
	return result, nil
}

const (
	VerificationAccepted     = "accepted"
	VerificationRejected     = "rejected"
	VerificationInconclusive = "inconclusive"
	VerificationUnsupported  = "unsupported"
	VerificationChanged      = "changed"
	VerificationInvalid      = "invalid"
)

// CredentialVerification describes an explicit provider probe of one captured
// credential. An inconclusive, unsupported, or changed result says nothing about
// whether the current login is usable. It must not be recorded as a rejection.
// CheckedAt is captured before the request so delayed responses cannot supersede
// newer evidence. Fingerprint is non-reversible; this result never contains the
// access token, refresh token, API key, or provider response body.
type CredentialVerification struct {
	Outcome         string
	Code            string
	Error           string
	StatusCode      int
	Attempts        int
	CheckedAt       time.Time
	Fingerprint     string
	AuthMode        AuthMode
	AccessTokenOnly bool
	ExpiresAt       time.Time
	HasRefreshToken bool
	IdentityState   string
}

// CredentialVerifier opts a provider into read-only active verification of an
// isolated profile. Providers without this capability must be reported as
// unsupported rather than returning a passive result for an active request.
type CredentialVerifier interface {
	VerifyCredential(ctx context.Context, prof *profile.Profile) (*CredentialVerification, error)
}

// DeviceCodeProvider extends Provider with device code flow support.
// Providers that do not support this flow do not need to implement this interface.
type DeviceCodeProvider interface {
	Provider

	// SupportsDeviceCode returns true if this provider supports device code flow.
	SupportsDeviceCode() bool
	// LoginWithDeviceCode initiates device code authentication.
	LoginWithDeviceCode(ctx context.Context, p *profile.Profile) error
}

// ProfileRefresher is an optional extension for providers whose isolated
// profile layout mirrors parts of the real home (shared skills, plugins,
// slash commands, ...). The runner calls RefreshProfile best-effort before
// every isolated run so profiles created by an older caam, or before the user
// installed new tooling, are healed in place instead of requiring re-creation.
// Implementations must be idempotent and must never touch account state.
type ProfileRefresher interface {
	RefreshProfile(ctx context.Context, p *profile.Profile) error
}

// ProfileStatus represents the current authentication state of a profile.
type ProfileStatus struct {
	LoggedIn    bool   // Whether the profile has valid auth credentials
	AccountID   string // Account identifier (email, API key prefix, etc.)
	ExpiresAt   string // Expiration time if applicable
	LastUsed    string // Last time this profile was used
	HasLockFile bool   // Whether a session is currently active
	Error       string // Error message if status check failed
}

// Provider defines the interface that all AI CLI adapters must implement.
// Each provider manages authentication, environment setup, and execution
// for a specific AI CLI tool (Codex, Claude, Gemini).
type Provider interface {
	// ID returns the unique identifier for this provider (e.g., "codex", "claude", "gemini").
	ID() string

	// DisplayName returns a human-friendly name for the provider.
	DisplayName() string

	// DefaultBin returns the default binary name for the CLI (e.g., "codex", "claude", "gemini").
	DefaultBin() string

	// SupportedAuthModes returns the authentication modes this provider supports.
	SupportedAuthModes() []AuthMode

	// AuthFiles returns the auth file specifications for this provider.
	// This is the key method for auth file backup/restore functionality.
	AuthFiles() []AuthFileSpec

	// PrepareProfile sets up the profile directory structure with necessary files and symlinks.
	// This is called when a new profile is created.
	PrepareProfile(ctx context.Context, p *profile.Profile) error

	// Env returns the environment variables needed to run the CLI in this profile's context.
	// The returned map should contain all necessary overrides (HOME, XDG_CONFIG_HOME, etc.).
	Env(ctx context.Context, p *profile.Profile) (map[string]string, error)

	// Login initiates the authentication flow for the profile.
	// For OAuth flows, this may open a browser. For API key mode, it prompts for input.
	Login(ctx context.Context, p *profile.Profile) error

	// Logout clears authentication credentials for the profile.
	// Not all providers support explicit logout.
	Logout(ctx context.Context, p *profile.Profile) error

	// Status checks the current authentication state of the profile.
	Status(ctx context.Context, p *profile.Profile) (*ProfileStatus, error)

	// ValidateProfile checks if a profile is correctly configured.
	ValidateProfile(ctx context.Context, p *profile.Profile) error

	// DetectExistingAuth detects existing authentication files in standard system locations.
	// This is used for first-run experience to discover and import existing credentials.
	// Detection is read-only and never modifies original files.
	DetectExistingAuth() (*AuthDetection, error)

	// ImportAuth imports detected auth files into a profile directory.
	// The sourcePath specifies which auth file to import (should be from DetectExistingAuth).
	// The targetProfile is the profile to import into (its directories should already exist).
	// Returns list of files copied and any error.
	ImportAuth(ctx context.Context, sourcePath string, targetProfile *profile.Profile) ([]string, error)

	// ValidateToken validates that the authentication token actually works.
	// If passive=true, only checks token expiry and format (no network calls).
	// If passive=false, makes a minimal API call to verify the token is valid.
	// Active validation may incur minimal API costs.
	ValidateToken(ctx context.Context, p *profile.Profile, passive bool) (*ValidationResult, error)
}

// Registry holds all registered providers.
type Registry struct {
	providers map[string]Provider
}

// NewRegistry creates a new provider registry.
func NewRegistry() *Registry {
	return &Registry{
		providers: make(map[string]Provider),
	}
}

// Register adds a provider to the registry.
func (r *Registry) Register(p Provider) {
	r.providers[p.ID()] = p
}

// Get retrieves a provider by ID.
func (r *Registry) Get(id string) (Provider, bool) {
	p, ok := r.providers[id]
	return p, ok
}

// All returns all registered providers.
func (r *Registry) All() []Provider {
	result := make([]Provider, 0, len(r.providers))
	for _, p := range r.providers {
		result = append(result, p)
	}
	return result
}

// IDs returns the IDs of all registered providers.
func (r *Registry) IDs() []string {
	result := make([]string, 0, len(r.providers))
	for id := range r.providers {
		result = append(result, id)
	}
	return result
}

// ProviderMeta holds static metadata about a provider.
// This is separate from the Provider interface to allow access without
// instantiating a provider (e.g., for TUI display, open command).
type ProviderMeta struct {
	ID          string // Provider identifier (e.g., "codex", "claude", "gemini")
	DisplayName string // Human-friendly name
	AccountURL  string // URL to the provider's account/console page
	Description string // Short description of the account page
}

// providerMetaRegistry holds static metadata for all known providers.
var providerMetaRegistry = map[string]ProviderMeta{
	"codex": {
		ID:          "codex",
		DisplayName: "Codex (OpenAI)",
		AccountURL:  "https://platform.openai.com/account",
		Description: "OpenAI Platform account settings",
	},
	"claude": {
		ID:          "claude",
		DisplayName: "Claude (Anthropic)",
		AccountURL:  "https://console.anthropic.com/",
		Description: "Anthropic Console dashboard",
	},
	"gemini": {
		ID:          "gemini",
		DisplayName: "Gemini (Google)",
		AccountURL:  "https://aistudio.google.com/",
		Description: "Google AI Studio dashboard",
	},
	"agy": {
		ID:          "agy",
		DisplayName: "Antigravity (Google)",
		AccountURL:  "https://antigravity.google/",
		Description: "Google Antigravity account",
	},
	"grok": {
		ID:          "grok",
		DisplayName: "Grok Build (xAI)",
		AccountURL:  "https://console.x.ai/",
		Description: "xAI Console",
	},
	"opencode": {
		ID:          "opencode",
		DisplayName: "OpenCode",
		AccountURL:  "https://opencode.ai/",
		Description: "OpenCode dashboard",
	},
	"cursor": {
		ID:          "cursor",
		DisplayName: "Cursor",
		AccountURL:  "https://cursor.com/settings",
		Description: "Cursor account settings",
	},
}

// GetProviderMeta returns metadata for a provider by ID.
// Returns the metadata and true if found, or zero value and false if not.
func GetProviderMeta(id string) (ProviderMeta, bool) {
	meta, ok := providerMetaRegistry[id]
	return meta, ok
}

// AllProviderMeta returns metadata for all known providers.
func AllProviderMeta() []ProviderMeta {
	result := make([]ProviderMeta, 0, len(providerMetaRegistry))
	for _, meta := range providerMetaRegistry {
		result = append(result, meta)
	}
	return result
}

// KnownProviderIDs returns the IDs of all known providers.
func KnownProviderIDs() []string {
	result := make([]string, 0, len(providerMetaRegistry))
	for id := range providerMetaRegistry {
		result = append(result, id)
	}
	return result
}
