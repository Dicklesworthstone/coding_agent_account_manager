// Package cmd implements the CLI commands for caam.
package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/spf13/cobra"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/claude"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/codex"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/gemini"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/vaulttransfer"
)

var validateCmd = &cobra.Command{
	Use:   "validate [tool] [profile]",
	Short: "Validate authentication tokens",
	Long: `Check saved authentication credentials and their known expiry.

By default, performs passive validation (no network calls):
  - Check auth file existence
  - Check token format/structure
  - Check expiry timestamps

Use --active to ask the provider whether the saved credential is accepted.
Supported sources are stored Claude and Codex OAuth credentials/API keys,
and Gemini OAuth credentials/API keys. Unsupported providers or credential
layouts are reported explicitly, as are unavailable or inconclusive probes.
An expired access token does not by itself establish that its refresh grant
is invalid. Each probe is bounded by --timeout and can be canceled.

Validation reads the selected vault snapshot; it never activates a profile,
refreshes tokens, executes credential helpers, or changes saved credentials
or health metadata. A credential changed during verification gets no verdict.
To verify an isolated login used by 'caam exec', use 'caam profile verify'.
To persist verified Claude account and organization metadata, use
'caam verify identity claude <profile> --repair'.

Examples:
  caam validate                    # Validate all profiles (passive)
  caam validate claude             # Validate all Claude profiles
  caam validate claude work        # Validate specific profile
  caam validate claude work --json # JSON output
  caam validate codex work --active --json # Verify saved credentials online`,
	Args:              cobra.MaximumNArgs(2),
	PersistentPreRunE: initializeValidationStores,
	RunE:              runValidate,
}

var (
	validateActive  bool
	validateJSON    bool
	validateAll     bool
	validateTimeout time.Duration
)

func init() {
	validateCmd.Flags().BoolVar(&validateActive, "active", false, "Verify the saved credential with its provider (read-only; unsupported sources fail)")
	validateCmd.Flags().DurationVar(&validateTimeout, "timeout", 15*time.Second, "Maximum time for each active provider verification")
	validateCmd.Flags().BoolVar(&validateJSON, "json", false, "Output in JSON format")
	validateCmd.Flags().BoolVar(&validateAll, "all", false, "Validate all profiles (default behavior)")
	rootCmd.AddCommand(validateCmd)
	profileCmd.AddCommand(newProfileVerifyCommand())
}

func newProfileVerifyCommand() *cobra.Command {
	var asJSON bool
	var timeout time.Duration
	cmd := &cobra.Command{
		Use:     "verify <tool> <profile-name>",
		Short:   "Ask the provider to verify an isolated login",
		Long:    "Verify the named isolated Claude, Codex, or Gemini credential used by caam exec. This makes a read-only provider request. The exit status is zero only when the provider accepts the selected credential. OAuth verification checks the access token.",
		Example: "  caam profile verify codex work --timeout 10s --json",
		Args:    cobra.ExactArgs(2),
		// Inspection must not migrate the store or trigger live-account warnings.
		PersistentPreRunE: func(*cobra.Command, []string) error { return nil },
		SilenceUsage:      true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if _, ok := tools[args[0]]; !ok {
				return fmt.Errorf("unknown tool: %s (supported: %s)", args[0], supportedToolsList())
			}
			if timeout <= 0 {
				return fmt.Errorf("--timeout must be greater than zero")
			}
			out := verifyIsolatedProfile(cmd.Context(), args[0], args[1], timeout)
			results := []ValidationOutput{out}
			var err error
			if asJSON {
				err = outputJSON(cmd.OutOrStdout(), results)
			} else {
				err = outputHuman(cmd.OutOrStdout(), results)
			}
			if err != nil {
				return err
			}
			if err := cmd.Context().Err(); err != nil {
				return err
			}
			if !out.Valid {
				return fmt.Errorf("isolated %s/%s verification: %s", out.Provider, out.Profile, out.Code)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output a JSON array with the selected profile's result")
	cmd.Flags().DurationVar(&timeout, "timeout", 15*time.Second, "Maximum duration of the provider request")
	return cmd
}

func verifyIsolatedProfile(ctx context.Context, tool, name string, timeout time.Duration) ValidationOutput {
	out := ValidationOutput{Provider: tool, Profile: name, Method: "active", Source: "isolated", CheckedAt: time.Now()}
	if err := ctx.Err(); err != nil {
		return finishActiveValidation(out, nil, err, ctx, nil)
	}
	if !authfile.IsUserProfile(name) {
		out.Outcome, out.Code, out.Error = provider.VerificationInvalid, "invalid_source", "select a registered user profile"
		return out
	}
	prof, check, err := profile.NewStore(profile.DefaultStorePath()).LoadRegistration(tool, name)
	if err != nil {
		out.Outcome, out.Code, out.Error = provider.VerificationInvalid, "invalid_source", "cannot read the selected isolated profile registration"
		if errors.Is(err, profile.ErrNotFound) {
			out.Code, out.Error = "profile_not_found", "isolated profile was not found"
		}
		return out
	}
	var verifier provider.CredentialVerifier
	switch tool {
	case "claude":
		verifier = claude.New()
	case "codex":
		verifier = codex.New()
	case "gemini":
		verifier = gemini.New()
	default:
		out.Outcome, out.Code, out.Error = provider.VerificationUnsupported, "provider_unsupported", "read-only active verification is not supported for this provider"
		return out
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	verification, err := verifier.VerifyCredential(probeCtx, prof)
	return finishActiveValidation(out, verification, err, probeCtx, check)
}

// initializeValidationStores overrides root initialization so inspection does
// not migrate legacy data, emit startup warnings, or initialize writable stores.
func initializeValidationStores(cmd *cobra.Command, args []string) error {
	if ctx := cmd.Context(); ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	vault = authfile.NewVault(authfile.DefaultVaultPath())
	healthStore = health.NewStorage("")
	healthStore.SetVaultPath(vault.BasePath())
	return nil
}

// ValidationOutput represents the JSON output for validation results.
type ValidationOutput struct {
	Provider        string    `json:"provider"`
	Profile         string    `json:"profile"`
	Valid           bool      `json:"valid"`
	Method          string    `json:"method"`
	ExpiresAt       string    `json:"expires_at,omitempty"`
	Error           string    `json:"error,omitempty"`
	CheckedAt       time.Time `json:"checked_at"`
	Recommendation  string    `json:"recommendation,omitempty"`
	IdentityState   string    `json:"identity_state,omitempty"`
	Outcome         string    `json:"outcome,omitempty"`
	Code            string    `json:"code,omitempty"`
	HTTPStatus      int       `json:"http_status,omitempty"`
	Attempts        int       `json:"attempts,omitempty"`
	AuthMode        string    `json:"auth_mode,omitempty"`
	AccessTokenOnly bool      `json:"access_token_only,omitempty"`
	Source          string    `json:"source,omitempty"`
	health.Signals
}

func runValidate(cmd *cobra.Command, args []string) error {
	// Ensure the vault is initialized (PersistentPreRunE normally does this, but
	// keep validate robust when invoked directly, e.g. in tests).
	if vault == nil {
		vault = authfile.NewVault(authfile.DefaultVaultPath())
	}

	// validate operates on the SAME saved-profile source of truth as backup,
	// activate, and ls: the vault. Previously it read the isolated profile.Store,
	// so it reported missing/invalid credentials for normal vault-backed profiles
	// (issue #23).
	var toolFilter, profileFilter string
	switch len(args) {
	case 1:
		toolFilter = args[0]
	case 2:
		toolFilter = args[0]
		profileFilter = args[1]
	}

	if toolFilter != "" {
		if _, ok := tools[toolFilter]; !ok {
			return fmt.Errorf("unknown tool: %s (supported: %s)", toolFilter, supportedToolsList())
		}
	}

	if validateActive && validateTimeout <= 0 {
		return fmt.Errorf("--timeout must be greater than zero")
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}

	results := []ValidationOutput{}
	listProfiles := vault.ListCandidates
	if profileFilter != "" {
		// Explicit user profiles, including ordinary hidden names, remain
		// inspectable without admitting them to bulk credential probes.
		listProfiles = vault.List
	}

	for _, tool := range supportedTools() {
		if toolFilter != "" && tool != toolFilter {
			continue
		}

		profiles, err := listProfiles(tool)
		if err != nil {
			return fmt.Errorf("list %s profiles: %w", tool, err)
		}
		sort.Strings(profiles)

		for _, profileName := range profiles {
			if authfile.IsSystemProfile(profileName) {
				continue // Skip _original / _backup_* system profiles
			}
			if profileFilter != "" && profileName != profileFilter {
				continue
			}
			var result ValidationOutput
			if validateActive {
				result = validateVaultProfileActive(ctx, tool, profileName, validateTimeout)
			} else {
				result, _ = validateVaultProfile(tool, profileName)
			}
			results = append(results, result)
			if ctx.Err() != nil {
				break
			}
		}
		if ctx.Err() != nil {
			break
		}
	}
	if profileFilter != "" && len(results) == 0 {
		return fmt.Errorf("saved profile %s/%s not found", toolFilter, profileFilter)
	}

	// Output results. Encode empty results as [] (not null) for agent parsing.
	var outputErr error
	if validateJSON {
		outputErr = outputJSON(cmd.OutOrStdout(), results)
	} else {
		outputErr = outputHuman(cmd.OutOrStdout(), results)
	}
	if outputErr != nil {
		return outputErr
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, result := range results {
		if !result.Valid {
			if validateActive {
				return fmt.Errorf("one or more saved profiles could not be verified with their provider; inspect each outcome")
			}
			return fmt.Errorf("one or more saved profiles failed passive validation")
		}
	}
	return nil
}

// validateVaultProfileActive uses each provider's flattened-source verifier.
// The surrounding capture binds its answer to the vault generation, including
// directory replacement and changes to metadata that the provider may not use.
// Neither a same-named isolated profile nor the ambient native login participates.
func validateVaultProfileActive(ctx context.Context, tool, name string, timeout time.Duration) ValidationOutput {
	out := ValidationOutput{
		Provider: tool, Profile: name, Method: "active", Source: "vault",
		CheckedAt: time.Now(), Outcome: provider.VerificationInconclusive,
	}
	if err := ctx.Err(); err != nil {
		out.Code, out.Error = "verification_canceled", "provider verification was canceled"
		return out
	}

	var probe func(context.Context, string) (*provider.CredentialVerification, error)
	switch tool {
	case "claude":
		probe = claude.VerifyCredentialDirectory
	case "codex":
		probe = func(ctx context.Context, dir string) (*provider.CredentialVerification, error) {
			return codex.VerifyCredentialFile(ctx, filepath.Join(dir, "auth.json"))
		}
	case "gemini":
		probe = gemini.VerifyCredentialDirectory
	default:
		out.Outcome, out.Code = provider.VerificationUnsupported, "provider_unsupported"
		out.Error = "read-only active verification is not supported for this provider"
		out.Recommendation = "Use passive validation to inspect saved credential structure and expiry."
		return out
	}

	dir, err := vaulttransfer.ProfilePath(vault.BasePath(), tool, name)
	if err != nil {
		out.Outcome, out.Code = provider.VerificationInvalid, "invalid_source"
		out.Error = "saved profile must be a regular directory within the vault"
		return out
	}
	source, err := vaulttransfer.Capture(dir)
	if err != nil || !source.Exists() {
		out.Outcome, out.Code = provider.VerificationInvalid, "invalid_source"
		out.Error = "cannot capture the saved profile for verification"
		return out
	}
	if err := source.Check(); err != nil {
		out.Outcome, out.Code = provider.VerificationChanged, "credential_changed"
		out.Error = "saved profile changed before verification; retry against the current snapshot"
		return out
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	verification, probeErr := probe(probeCtx, dir)
	return finishActiveValidation(out, verification, probeErr, probeCtx, source.Check)
}

func finishActiveValidation(out ValidationOutput, verification *provider.CredentialVerification, probeErr error, probeCtx context.Context, check func() error) ValidationOutput {
	if verification != nil {
		out.Outcome, out.Code, out.Error = verification.Outcome, verification.Code, verification.Error
		out.CheckedAt, out.HTTPStatus, out.Attempts = verification.CheckedAt, verification.StatusCode, verification.Attempts
		out.AuthMode, out.AccessTokenOnly = string(verification.AuthMode), verification.AccessTokenOnly
		out.IdentityState = verification.IdentityState
	}
	if probeErr != nil || probeCtx.Err() != nil || verification == nil {
		out.Outcome = provider.VerificationInconclusive
		out.Code, out.Error = "verification_unavailable", "provider verification did not complete"
		if errors.Is(probeErr, context.DeadlineExceeded) || errors.Is(probeCtx.Err(), context.DeadlineExceeded) {
			out.Code, out.Error = "verification_timeout", "provider verification exceeded its time limit"
		} else if errors.Is(probeErr, context.Canceled) || errors.Is(probeCtx.Err(), context.Canceled) {
			out.Code, out.Error = "verification_canceled", "provider verification was canceled"
		}
	}
	if check != nil && check() != nil {
		out.Outcome, out.Code = provider.VerificationChanged, "credential_changed"
		out.Error = "selected profile changed during verification; repeat the check on the current credential"
	}
	if out.Outcome == provider.VerificationChanged || out.Outcome == provider.VerificationInvalid || out.Outcome == provider.VerificationUnsupported {
		out.Recommendation = "Inspect the saved profile and retry; no provider acceptance was established."
		return out
	}

	out.Valid = out.Outcome == provider.VerificationAccepted
	// Report captured provider evidence without inferring launch readiness or
	// refresh-grant health from an access-token or API-key probe.
	if verification != nil && !verification.ExpiresAt.IsZero() {
		out.ExpiresAt = verification.ExpiresAt.UTC().Format(time.RFC3339)
	}
	switch out.Outcome {
	case provider.VerificationAccepted:
		if out.AccessTokenOnly {
			out.Recommendation = "The provider accepted the saved access token; its refresh capability was not tested."
		} else {
			out.Recommendation = "The provider accepted the saved API key."
		}
	case provider.VerificationRejected:
		out.Recommendation = "Replace the saved credential after authenticating again."
		if verification != nil && verification.AccessTokenOnly && verification.HasRefreshToken {
			out.Recommendation = "Renew the saved access token through the provider's supported flow, then retry; the refresh grant was not tested."
		}
	default:
		out.Recommendation = "Retry active verification when the provider is available; credential acceptance remains unconfirmed."
	}
	return out
}

// readVaultProfileHealth checks the saved credential before reading its expiry.
// An identity file, settings file, or stale health record cannot establish that
// a profile contains credentials. The saved files are also the source used by
// activation; a different live or isolated login must not validate this copy.
func readVaultProfileHealth(tool, profileName string) (*health.ProfileHealth, error) {
	ph := &health.ProfileHealth{}
	if healthStore != nil {
		stored, err := healthStore.GetProfile(tool, profileName)
		if err != nil {
			return ph, fmt.Errorf("read profile health: %w", err)
		}
		if stored != nil {
			ph = stored
		}
	}
	// Expiry and renewal capability belong to the current credential, even if
	// it has no expiry. Retain only persisted error and verification metadata.
	applyExpiryInfo(ph, &health.ExpiryInfo{})
	fileSet, ok := tools[tool]
	if !ok {
		return ph, fmt.Errorf("unknown tool: %s", tool)
	}
	if err := vault.ValidateProfileForSelection(fileSet(), profileName); err != nil {
		return ph, err
	}

	dir := vault.ProfilePath(tool, profileName)
	// Keep provider-specific diagnostics alongside the native-source
	// eligibility shared with automatic selection.
	credentialFile := ""
	switch tool {
	case "agy":
		credentialFile = "antigravity-oauth-token"
	case "codex", "grok", "opencode":
		credentialFile = "auth.json"
	}
	if credentialFile != "" {
		if err := validateCredentialFile(tool, filepath.Join(dir, credentialFile)); err != nil {
			return ph, err
		}
	}
	var info *health.ExpiryInfo
	var err error
	switch tool {
	case "agy":
		info, err = health.ParseAgyExpiry(filepath.Join(dir, "antigravity-oauth-token"))
	case "claude":
		info, err = health.ParseClaudeExpiry(dir)
	case "codex":
		info, err = health.ParseCodexExpiry(filepath.Join(dir, "auth.json"))
	case "gemini":
		info, err = health.ParseGeminiExpiry(dir)
	case "grok":
		info, err = health.ParseGrokExpiry(filepath.Join(dir, "auth.json"))
	case "cursor":
		info, err = health.ParseCursorExpiry(filepath.Join(dir, "auth.json"))
	}
	// A supported credential may have no expiry parser (for example, a legacy
	// Claude API key). Presence was established above, independently of expiry.
	if err != nil && !errors.Is(err, health.ErrNoExpiry) && !errors.Is(err, health.ErrNoAuthFile) {
		return ph, err
	}
	if info != nil {
		applyExpiryInfo(ph, info)
	}
	return ph, nil
}

// validateCredentialFile reads only a bounded regular native credential file.
// It never runs helpers, writes credentials, or performs a provider request.
func validateCredentialFile(tool, path string) error {
	limit := authfile.CredentialFileSizeLimit(tool, path)
	before, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !before.Mode().IsRegular() || before.Size() > limit {
		return fmt.Errorf("credential must be a regular file no larger than %d bytes", limit)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil {
		return err
	}
	if !after.Mode().IsRegular() || after.Size() > limit || !os.SameFile(before, after) {
		return fmt.Errorf("credential changed while opening it or exceeds its size limit")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return err
	}
	if int64(len(data)) > limit {
		return fmt.Errorf("credential exceeds %d bytes", limit)
	}
	if tool == "codex" {
		return codex.ValidateCredentialData(data)
	}
	return authfile.ValidateCredentialData(tool, filepath.Base(path), data)
}

func invalidCredentialSignals() health.Signals {
	no, yes := false, true
	return health.Signals{RefreshDue: &no, LaunchUsable: &no, LoginRequired: &yes}
}

func claudeIdentitySignals(state string) health.Signals {
	if state == "invalid_credentials" {
		return invalidCredentialSignals()
	}
	no := false
	// A broken binding may be a legitimate rotation; it does not establish
	// that the user must log in again or that refreshing this grant is safe.
	return health.Signals{LaunchUsable: &no}
}

func claudeIdentityRecommendation(profileName, state string) string {
	if state == "invalid_credentials" {
		return fmt.Sprintf("log in with claude, then run 'caam backup claude %s' to save the credentials", profileName)
	}
	if state == identity.ClaudeIdentityInvalidMetadata {
		return "restore the saved profile's identity metadata from a trusted backup before using it"
	}
	return fmt.Sprintf("run 'caam verify identity claude %s --repair' to verify the saved account and organization without activation", profileName)
}

// validateVaultProfile is shared by the human and robot validation surfaces.
// Valid describes a passive local check, not a successful provider probe. An
// expired access token remains valid when the credential is renewable, unless
// the provider has already rejected that same credential.
func validateVaultProfile(tool, profileName string) (ValidationOutput, *health.ProfileHealth) {
	out := ValidationOutput{
		Provider:  tool,
		Profile:   profileName,
		Method:    "passive",
		CheckedAt: time.Now(),
	}
	if tool == "claude" {
		inspection, err := vault.ClaudeProfileIdentity(context.Background(), profileName, authfile.ClaudeProfileIdentityOptions{})
		out.IdentityState = inspection.State
		if err != nil {
			out.Error = inspection.Detail
			out.Signals = claudeIdentitySignals(inspection.State)
			out.Recommendation = claudeIdentityRecommendation(profileName, inspection.State)
			return out, &health.ProfileHealth{}
		}
	}

	ph, err := readVaultProfileHealth(tool, profileName)
	if err != nil {
		out.Error = err.Error()
		out.Signals = invalidCredentialSignals()
		out.Recommendation = fmt.Sprintf("log in with %s, then run 'caam backup %s %s' to save the credentials", tool, tool, profileName)
		return out, ph
	}
	out.Signals = health.CredentialSignals(ph, health.DefaultHealthConfig())
	out.Recommendation = health.FormatRecommendation(tool, profileName, ph)
	if ph.ProviderRejected() {
		out.Error = "provider rejected credential; log in again"
		return out, ph
	}

	expired := !ph.TokenExpiresAt.IsZero() && time.Until(ph.TokenExpiresAt) <= 0
	switch {
	case expired && ph.CredentialRenewable():
		// Refreshable: short-lived access token expired but a refresh token
		// remains. Considered valid/refreshable, not hard-expired. Avoid
		// presenting the access-token expiry as account expiry (issue #22).
		out.Valid = true
		out.ExpiresAt = "refreshable"
	case expired:
		out.Valid = false
		out.Error = "token expired and no refresh token available"
		out.ExpiresAt = "expired"
	default:
		out.Valid = true
		if !ph.TokenExpiresAt.IsZero() {
			out.ExpiresAt = formatExpiryTime(ph.TokenExpiresAt)
		}
	}

	return out, ph
}

func formatExpiryTime(t time.Time) string {
	now := time.Now()
	diff := t.Sub(now)

	if diff < 0 {
		return "expired"
	}

	if diff < time.Hour {
		return fmt.Sprintf("in %d minutes", int(diff.Minutes()))
	}
	if diff < 24*time.Hour {
		return fmt.Sprintf("in %d hours", int(diff.Hours()))
	}
	return fmt.Sprintf("in %d days", int(diff.Hours()/24))
}

func outputJSON(w io.Writer, results []ValidationOutput) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(results)
}

func outputHuman(w io.Writer, results []ValidationOutput) error {
	if len(results) == 0 {
		fmt.Fprintln(w, "No profiles to validate.")
		return nil
	}

	fmt.Fprintln(w, "Token Validation Results")
	fmt.Fprintln(w, "========================")
	fmt.Fprintln(w)

	validCount := 0
	invalidCount := 0

	for _, r := range results {
		status := "✓"
		statusColor := "\033[32m" // Green
		if !r.Valid {
			status = "✗"
			statusColor = "\033[31m" // Red
			invalidCount++
		} else {
			validCount++
		}

		// Print result line
		fmt.Fprintf(w, "%s%s\033[0m %s/%s", statusColor, status, r.Provider, r.Profile)

		if r.Method == "active" {
			fmt.Fprintf(w, " - %s", r.Outcome)
			if r.Error != "" {
				fmt.Fprintf(w, ": %s", r.Error)
			}
			if r.ExpiresAt != "" {
				fmt.Fprintf(w, " (saved access expiry: %s)", r.ExpiresAt)
			}
		} else if r.Valid {
			if r.ExpiresAt != "" {
				fmt.Fprintf(w, " (expires %s)", r.ExpiresAt)
			} else {
				fmt.Fprint(w, " (valid)")
			}
		} else {
			fmt.Fprintf(w, " - %s", r.Error)
		}
		fmt.Fprintln(w)
		if r.Method == "active" && r.Recommendation != "" {
			fmt.Fprintf(w, "  %s\n", r.Recommendation)
		}
	}

	fmt.Fprintln(w)
	if results[0].Method == "active" {
		fmt.Fprintf(w, "Summary: %d provider accepted, %d not confirmed (method: active)\n", validCount, invalidCount)
	} else {
		fmt.Fprintf(w, "Summary: %d valid, %d invalid (method: passive)\n", validCount, invalidCount)
	}
	return nil
}
