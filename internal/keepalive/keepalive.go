package keepalive

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
)

const (
	DefaultTTL     = 2 * time.Hour
	DefaultMinGap  = 25 * time.Minute
	DefaultTimeout = 2 * time.Minute
)

// Options controls a bounded native renewal of discovered live grants. The
// native CLI always runs against its owning home; no credential is staged.
type Options struct {
	TTL           time.Duration
	MinGap        time.Duration
	DisableMinGap bool
	Timeout       time.Duration
	DryRun        bool
	StateDir      string
	Now           func() time.Time
	ClaudeBin     string
	GrokBin       string
	// IdentityClient may supply a transport for the fixed Claude profile
	// endpoint. It never changes the endpoint or redirect policy.
	IdentityClient *http.Client

	// AfterRenew runs under the keepalive lock after a live credential is
	// verified, including valid grants skipped by TTL or minimum gap. It may
	// acquire the native lock to repair older matching vault snapshots without
	// another native request. Its context is bounded by Timeout.
	AfterRenew func(context.Context, Grant, CredentialSnapshot) ([]SyncResult, error)
}

// Result deliberately excludes provider output, tokens, credential hashes, and
// the child environment. Ref identifies the actual live owner for automation.
//
// When the native CLI exits unsuccessfully, the Native* fields describe why
// without carrying provider text: the exit code, and for Claude the HTTP
// status of a rejected API request and Claude's own terminal reason, both
// read from its JSON result and validated against fixed formats.
type Result struct {
	Provider             string       `json:"provider"`
	Profile              string       `json:"profile"`
	Kind                 string       `json:"kind"`
	Ref                  string       `json:"ref"`
	AuthPath             string       `json:"auth_path"`
	CredentialSource     string       `json:"credential_source,omitempty"`
	Status               string       `json:"status"`
	Reason               string       `json:"reason,omitempty"`
	Success              bool         `json:"success"`
	Attempted            bool         `json:"attempted"`
	ExpiresBefore        time.Time    `json:"expires_before,omitempty"`
	ExpiresAfter         time.Time    `json:"expires_after,omitempty"`
	NextEligibleAt       time.Time    `json:"next_eligible_at,omitempty"`
	NativeExitCode       *int         `json:"native_exit_code,omitempty"`
	NativeAPIErrorStatus int          `json:"native_api_error_status,omitempty"`
	NativeTerminalReason string       `json:"native_terminal_reason,omitempty"`
	SyncedProfiles       []string     `json:"synced_profiles,omitempty"`
	Sync                 []SyncResult `json:"sync,omitempty"`
}

var (
	errLockBusy      = errors.New("keepalive already running for this live grant")
	errNativeCleanup = errors.New("native process cleanup could not be confirmed")
)

type attemptState struct {
	Version     int       `json:"version"`
	LastAttempt time.Time `json:"last_attempt"`
	AccountKey  string    `json:"account_key,omitempty"`
}

// Run processes live grants independently, retaining a result for every grant.
// Operational failures appear in Results; the returned error is reserved for
// invalid options and cancellation of the overall run.
func Run(ctx context.Context, grants []Grant, opts Options) ([]Result, error) {
	if opts.TTL < 0 || opts.MinGap < 0 || opts.Timeout < 0 {
		return nil, errors.New("keepalive durations must not be negative")
	}
	if opts.TTL == 0 {
		opts.TTL = DefaultTTL
	}
	if opts.MinGap == 0 && !opts.DisableMinGap {
		opts.MinGap = DefaultMinGap
	}
	if opts.Timeout == 0 {
		opts.Timeout = DefaultTimeout
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.StateDir == "" {
		opts.StateDir = filepath.Join(config.DefaultDataPath(), "keepalive")
	}
	results := make([]Result, 0, len(grants))
	seen := make(map[string]bool, len(grants))
	for _, grant := range grants {
		if err := ctx.Err(); err != nil {
			return results, err
		}
		if grant.BlockedReason != "" {
			// A diagnostic reference can share the owner's exact path. It
			// must not consume the runnable owner's deduplication key.
			results = append(results, runGrant(ctx, grant, opts))
			continue
		}
		key := grantKey(grant)
		if seen[key] {
			result := grantResult(grant)
			result.Status, result.Reason = "blocked", "duplicate_live_grant"
			results = append(results, result)
			continue
		}
		seen[key] = true
		results = append(results, runGrant(ctx, grant, opts))
	}
	return results, ctx.Err()
}

func grantResult(grant Grant) Result {
	return Result{
		Provider: grant.Provider, Profile: grant.Name, Kind: grant.Kind,
		Ref: grant.Ref(), AuthPath: grant.AuthPath, CredentialSource: grant.CredentialSource,
	}
}

func runGrant(ctx context.Context, grant Grant, opts Options) Result {
	result := grantResult(grant)
	if grant.BlockedReason != "" {
		result.Status, result.Reason = "blocked", grant.BlockedReason
		if grant.Owner != "" && grant.source != nil {
			result.Status, result.Success = "skipped", true
		}
		return result
	}
	before, err := ReadCredential(grant)
	if err != nil {
		result.Status, result.Reason = "blocked", credentialReadReason(err)
		return result
	}
	result.ExpiresBefore = before.ExpiresAt
	if !sameDiscoveredAccount(grant, before) {
		result.Status, result.Reason = "blocked", "account_changed_since_discovery"
		return result
	}
	if before.ExpiresAt.IsZero() {
		result.Status, result.Reason = "blocked", "expiry_unknown"
		return result
	}
	if !before.HasRefreshToken {
		result.Status, result.Reason = "blocked", "refresh_credential_missing"
		return result
	}
	if before.ExpiresAt.Sub(opts.Now()) > opts.TTL && (opts.DryRun || opts.AfterRenew == nil) {
		result.Status, result.Reason, result.Success = "skipped", "outside_ttl", true
		return result
	}

	statePath := filepath.Join(opts.StateDir, grantKey(grant)+".json")
	// A dry run is read-only, including the state/lock directory. It describes
	// eligibility at this instant; a real run repeats these checks under lock.
	if opts.DryRun {
		if applyMinGap(&result, before, statePath, opts) {
			return result
		}
		result.Status, result.Reason, result.Success = "dry_run", "would_run", true
		return result
	}
	if err := os.MkdirAll(opts.StateDir, 0700); err != nil {
		result.Status, result.Reason = "failed", "state_directory_unavailable"
		return result
	}
	if grant.CredentialSource == "keychain" {
		// A keychain-only login need not have a .claude directory yet. A
		// real run may create the private lock/cache directory, never a token
		// mirror; dry runs returned before any filesystem mutation.
		if err := prepareKeychainLockDirectory(grant); err != nil {
			result.Status, result.Reason = "failed", "lock_unavailable"
			return result
		}
	}
	// Keep the lock with the grant, independently of CAAM_HOME/StateDir. A
	// manual call and a timer using different state roots still share it.
	lockPath := grant.AuthPath + ".caam-keepalive.lock"
	if info, err := os.Lstat(lockPath); (err != nil && !errors.Is(err, os.ErrNotExist)) || (err == nil && !info.Mode().IsRegular()) {
		result.Status, result.Reason = "failed", "lock_unavailable"
		return result
	}
	lock, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		result.Status, result.Reason = "failed", "lock_unavailable"
		return result
	}
	defer lock.Close()
	if err := tryFileLock(lock); err != nil {
		result.Status, result.Reason = "failed", "lock_unavailable"
		if errors.Is(err, errLockBusy) {
			result.Status, result.Reason = "skipped", "already_running"
			result.Success = true
		}
		return result
	}
	defer unlockFile(lock)
	if !credentialLockIsCurrent(lock, lockPath) {
		result.Status, result.Reason = "failed", "lock_changed"
		return result
	}
	if err := recheckGrantOwnership(ctx, grant); err != nil {
		result.Status, result.Reason = "blocked", err.Error()
		return result
	}

	// A different keepalive may have rotated this grant while this caller was
	// discovering it. Re-read instead of executing from the old snapshot.
	before, err = ReadCredential(grant)
	if err != nil {
		result.Status, result.Reason = "blocked", credentialReadReason(err)
		return result
	}
	result.ExpiresBefore = before.ExpiresAt
	if !sameDiscoveredAccount(grant, before) {
		result.Status, result.Reason = "blocked", "account_changed_since_discovery"
		return result
	}
	if before.ExpiresAt.IsZero() {
		result.Status, result.Reason = "blocked", "expiry_unknown"
		return result
	}
	if !before.HasRefreshToken {
		result.Status, result.Reason = "blocked", "refresh_credential_missing"
		return result
	}
	if before.ExpiresAt.Sub(opts.Now()) > opts.TTL {
		result.Status, result.Reason, result.Success = "skipped", "outside_ttl", true
		return synchronizeResult(ctx, grant, before, opts, result)
	}
	if applyMinGap(&result, before, statePath, opts) {
		if result.Success {
			return synchronizeResult(ctx, grant, before, opts, result)
		}
		return result
	}
	if err := ctx.Err(); err != nil {
		result.Status, result.Reason = "failed", "cancelled"
		return result
	}
	if grant.CredentialSource == "keychain" && before.claudeIdentity == nil {
		// Native labels cannot establish which organization owns a keychain
		// grant. An expired grant needs a previously bound proof; a still-valid
		// generation can establish that proof before the native client renews.
		binding, verifyErr := identity.VerifyClaudeCredentials(ctx, before.data, opts.IdentityClient)
		if verifyErr != nil {
			result.Status, result.Reason = "blocked", "source_identity_unverified"
			return result
		}
		before.claudeIdentity = binding
		before.Identity = accountIdentityFromClaude(binding.Identity)
		if err := cacheClaudeIdentity(grant, before); err != nil {
			result.Status, result.Reason = "blocked", "credential_changed_before_renewal"
			return result
		}
		// Correcting a stale label may reveal a competing live owner. The
		// new proof must participate in discovery before native execution.
		if err := recheckGrantOwnership(ctx, grant); err != nil {
			result.Status, result.Reason = "blocked", err.Error()
			return result
		}
	}

	bin, args, err := nativeCommand(grant.Provider, opts)
	if err != nil {
		result.Status, result.Reason = "failed", "native_cli_unavailable"
		return result
	}
	workDir, err := os.MkdirTemp("", "caam-keepalive-")
	if err != nil {
		result.Status, result.Reason = "failed", "working_directory_unavailable"
		return result
	}
	defer os.RemoveAll(workDir)
	// Provider errors can contain opaque credentials. Discard stderr, and use
	// files rather than copy pipes that a native wrapper's descendants could
	// retain. Claude's JSON result goes to a private file outside the empty
	// working directory; only validated, non-secret fields are read back.
	discard, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		result.Status, result.Reason = "failed", "native_output_unavailable"
		return result
	}
	defer discard.Close()
	stdout := discard
	resultPath := ""
	if grant.Provider == "claude" {
		resultFile, err := os.CreateTemp("", "caam-keepalive-result-")
		if err != nil {
			result.Status, result.Reason = "failed", "native_output_unavailable"
			return result
		}
		resultPath = resultFile.Name()
		defer os.Remove(resultPath)
		defer resultFile.Close()
		stdout = resultFile
	}
	if grant.CredentialSource == "keychain" {
		current, readErr := ReadCredential(grant)
		if readErr != nil || !sameCredentialSnapshot(before, current) {
			result.Status, result.Reason = "blocked", "credential_changed_before_renewal"
			return result
		}
		if err := ctx.Err(); err != nil {
			result.Status, result.Reason = "failed", "cancelled"
			return result
		}
	}
	if err := writeAttemptState(statePath, opts.Now(), before.Identity); err != nil {
		result.Status, result.Reason = "failed", "state_write_failed"
		return result
	}
	// Keychain reads have the bridge's own timeout. Start the native budget
	// only after its final source check, so an access prompt cannot consume it.
	cctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, args...)
	cmd.Dir = workDir
	cmd.Env = nativeEnv(grant, os.Environ())
	cmd.Stdout, cmd.Stderr = stdout, discard
	result.Attempted = true
	runErr := runNativeCommand(cctx, cmd)
	if errors.Is(runErr, errNativeCleanup) {
		result.Status, result.Reason = "failed", "native_cleanup_failed"
		return result
	}
	if runErr != nil && cctx.Err() == nil {
		// After a timeout or cancellation the exit status is keepalive's own
		// kill (on Windows, the job's exit code 1), not the CLI's failure.
		recordNativeFailure(&result, runErr, resultPath)
	}
	// Always inspect the authority, including nonzero exit and timeout. Grok can
	// delete a rejected auth.json yet return exit status zero.
	after, readErr := ReadCredential(grant)
	if readErr != nil {
		result.Status, result.Reason = "failed", credentialReadReason(readErr)
		return result
	}
	result.ExpiresAfter = after.ExpiresAt
	if grant.Provider == "claude" && after.claudeIdentity == nil && (before.claudeIdentity != nil || grant.CredentialSource == "keychain") {
		binding, verifyErr := identity.VerifyClaudeCredentials(ctx, after.data, opts.IdentityClient)
		if verifyErr != nil {
			result.Status, result.Reason = "failed", "renewed_identity_unverified"
			return result
		}
		after.claudeIdentity = binding
		after.Identity = accountIdentityFromClaude(binding.Identity)
		if err := cacheClaudeIdentity(grant, after); err != nil {
			result.Status, result.Reason = "failed", "credential_changed_after_renewal"
			return result
		}
	}
	if !SameAccount(before.Identity, after.Identity) {
		result.Status, result.Reason = "failed", "account_changed"
		return result
	}
	if after.ExpiresAt.IsZero() {
		result.Status, result.Reason = "failed", "expiry_unknown"
		return result
	}
	if !after.HasRefreshToken {
		result.Status, result.Reason = "failed", "refresh_credential_missing"
		return result
	}
	if after.ExpiresAt.Before(before.ExpiresAt) {
		result.Status, result.Reason = "failed", "expiry_regressed"
		return result
	}
	if !after.ExpiresAt.After(opts.Now()) {
		result.Status, result.Reason = "failed", "still_expired"
		return result
	}
	// Formatting, metadata, or token changes without an extended lifetime are
	// not proof of renewal. The native CLI may legitimately defer renewal.
	renewed := after.ExpiresAt.After(before.ExpiresAt)
	if runErr != nil && !renewed && cctx.Err() == nil && result.NativeAPIErrorStatus == http.StatusTooManyRequests {
		// The API accepted the login and refused only the request. The
		// credential passed every check above, which is what keepalive
		// verifies, so report the rate limit without failing (#129).
		result.Status, result.Success = "rate_limited", true
		return synchronizeResult(ctx, grant, after, opts, result)
	}
	if runErr != nil && !renewed {
		result.Status, result.Reason = "failed", "native_cli_failed"
		if cctx.Err() != nil {
			result.Reason = "native_cli_timeout"
			if ctx.Err() != nil {
				result.Reason = "cancelled"
			}
		}
		return result
	}
	result.Status, result.Success = "still_valid", true
	if renewed {
		result.Status = "rotated"
	}
	if runErr != nil {
		// The native client can rotate successfully and then fail its model
		// request (for example, on quota). A new, extended, valid credential
		// proves that renewal succeeded independently of that request.
		result.Reason = "native_cli_failed_after_rotation"
	}
	return synchronizeResult(ctx, grant, after, opts, result)
}

func prepareKeychainLockDirectory(grant Grant) error {
	if err := validateGrantSource(grant); err != nil {
		return err
	}
	dir := filepath.Dir(grant.AuthPath)
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := regularSnapshotDirectory(dir); err != nil {
		return err
	}
	return validateGrantSource(grant)
}

func synchronizeResult(ctx context.Context, grant Grant, current CredentialSnapshot, opts Options, result Result) Result {
	if opts.AfterRenew != nil && !opts.DryRun {
		syncCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
		defer cancel()
		var err error
		if grant.Provider == "claude" && current.claudeIdentity == nil {
			binding, verifyErr := identity.VerifyClaudeCredentials(syncCtx, current.data, opts.IdentityClient)
			if verifyErr != nil {
				result.Sync = syncSkipped("source_identity_unverified", "Claude token identity could not be verified; saved credentials were left unchanged")
				return result
			}
			current.claudeIdentity = binding
			current.Identity = accountIdentityFromClaude(binding.Identity)
			if err := cacheClaudeIdentity(grant, current); err != nil {
				result.Sync = syncSkipped("source_changed", "Claude credentials changed during identity verification; saved credentials were left unchanged")
				return result
			}
		}
		result.Sync, err = opts.AfterRenew(syncCtx, grant, current)
		for _, syncResult := range result.Sync {
			if syncResult.Status == "synced" {
				result.SyncedProfiles = append(result.SyncedProfiles, syncResult.Profile)
			}
		}
		if err != nil {
			// Renewal succeeded even if a newer or unrecognizable vault copy
			// could not be updated. Do not tell automation the live grant is
			// still expired merely because snapshot synchronization failed.
			result.Reason = "vault_sync_failed"
			result.Sync = append(result.Sync, SyncResult{Status: "failed", Reason: "vault_sync_failed"})
		}
	}
	return result
}

func sameDiscoveredAccount(grant Grant, current CredentialSnapshot) bool {
	if grant.Provider != "claude" {
		return SameAccount(grant.Identity, current.Identity)
	}
	// A stale .claude.json cannot authorize a different token generation.
	// Exact captured bytes remain usable offline, including an expired grant
	// that the native CLI must renew. A changed generation needs bound IDs.
	if grant.CredentialFingerprint != "" && grant.CredentialFingerprint == current.Fingerprint {
		return true
	}
	return grant.Identity.Verified && current.Identity.Verified && SameAccount(grant.Identity, current.Identity)
}

func applyMinGap(result *Result, snapshot CredentialSnapshot, statePath string, opts Options) bool {
	// Expired access credentials must be retried even after a recent failed
	// keepalive. Applying the throttle here is what stranded idle accounts.
	if opts.DisableMinGap || !snapshot.ExpiresAt.After(opts.Now()) {
		return false
	}
	state, err := readAttemptState(statePath)
	if err != nil {
		result.Status, result.Reason = "failed", "state_invalid"
		return true
	}
	if state.LastAttempt.IsZero() || state.AccountKey != accountStateKey(snapshot.Identity) {
		return false
	}
	next := state.LastAttempt.Add(opts.MinGap)
	if opts.Now().Before(next) {
		result.Status, result.Reason, result.Success = "skipped", "min_gap", true
		result.NextEligibleAt = next
		return true
	}
	return false
}

func credentialReadReason(err error) string {
	if errors.Is(err, os.ErrNotExist) {
		return "credential_missing"
	}
	return "credential_invalid"
}

// Claude's terminal reasons are short snake_case identifiers such as
// "api_error". Anything else could be free text and is not reported.
var nativeTerminalReasonFormat = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// recordNativeFailure explains an unsuccessful native exit without provider
// text: the process exit code (absent when a signal ended it) and, for
// Claude, two validated fields of its JSON result.
func recordNativeFailure(result *Result, runErr error, resultPath string) {
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) {
		if code := exitErr.ExitCode(); code >= 0 {
			result.NativeExitCode = &code
		}
	}
	if resultPath != "" {
		result.NativeAPIErrorStatus, result.NativeTerminalReason = readClaudeFailure(resultPath)
	}
}

// readClaudeFailure reads only api_error_status and terminal_reason from a
// Claude --output-format json result. The result text and every other field
// are ignored, and a missing, malformed, or out-of-range value is dropped.
func readClaudeFailure(path string) (int, string) {
	data, err := readRegular(path)
	if err != nil {
		return 0, ""
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil {
		return 0, ""
	}
	var kind string
	if json.Unmarshal(fields["type"], &kind) != nil || kind != "result" {
		return 0, ""
	}
	var status int
	if json.Unmarshal(fields["api_error_status"], &status) != nil || status < 100 || status > 599 {
		status = 0
	}
	var reason string
	if json.Unmarshal(fields["terminal_reason"], &reason) != nil || !nativeTerminalReasonFormat.MatchString(reason) {
		reason = ""
	}
	return status, reason
}

func grantKey(grant Grant) string {
	authPath := filepath.Clean(grant.AuthPath)
	if grant.source != nil {
		// Directory aliases share both a lock and their minimum-gap history.
		authPath = grant.source.canonicalAuth
	}
	if grant.CredentialSource == "keychain" {
		// The canonical path anchors the existing native lock/cache namespace,
		// but an obsolete disk mirror is not this grant or its attempt history.
		authPath = "keychain\x00" + authPath
	}
	sum := sha256.Sum256([]byte(grant.Provider + "\x00" + authPath))
	return hex.EncodeToString(sum[:])
}

func readAttemptState(path string) (attemptState, error) {
	var state attemptState
	// Reject special files before opening: opening a FIFO for reading could
	// block before the native timeout or the later descriptor check applies.
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	if !info.Mode().IsRegular() {
		return state, errors.New("invalid keepalive state")
	}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil {
		return state, err
	}
	if !info.Mode().IsRegular() || info.Size() > 4096 {
		return state, errors.New("invalid keepalive state")
	}
	dec := json.NewDecoder(io.LimitReader(f, 4097))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&state); err != nil {
		return state, err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return state, errors.New("invalid keepalive state")
	}
	if state.Version != 1 || state.LastAttempt.IsZero() {
		return state, errors.New("invalid keepalive state")
	}
	return state, nil
}

func accountStateKey(identity AccountIdentity) string {
	key := "id:" + identity.AccountID
	if identity.AccountID == "" {
		key = "email:" + strings.ToLower(identity.Email)
	}
	if identity.OrganizationID != "" {
		key += "\x00organization:" + identity.OrganizationID
	}
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

func writeAttemptState(path string, now time.Time, identity AccountIdentity) error {
	data, err := json.Marshal(attemptState{Version: 1, LastAttempt: now.UTC(), AccountKey: accountStateKey(identity)})
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".keepalive-state-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func nativeCommand(provider string, opts Options) (string, []string, error) {
	var bin string
	var args []string
	switch provider {
	case "claude":
		bin = opts.ClaudeBin
		// JSON output reports an API rejection's HTTP status in a structured
		// field, so a failure can be explained without echoing provider text.
		args = []string{"-p", "ping", "--output-format", "json", "--model", "haiku", "--effort", "low",
			"--safe-mode", "--max-turns", "1",
			"--no-session-persistence", "--strict-mcp-config", "--mcp-config", `{"mcpServers":{}}`,
			"--setting-sources", "project", "--settings", `{"disableAllHooks":true,"disableClaudeAiConnectors":true}`,
			"--disallowedTools", "mcp__*",
			"--tools", "", "--disable-slash-commands", "--system-prompt", "Reply with one word."}
	case "grok":
		bin = opts.GrokBin
		args = []string{"models"}
	default:
		return "", nil, errors.New("provider has no native keepalive")
	}
	if bin == "" {
		bin = provider
	}
	resolved, err := exec.LookPath(bin)
	if err != nil {
		return "", nil, err
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return "", nil, err
	}
	return resolved, args, nil
}

func nativeEnv(grant Grant, inherited []string) []string {
	return nativeEnvForOS(grant, inherited, runtime.GOOS)
}

func nativeEnvForOS(grant Grant, inherited []string, goos string) []string {
	normalize := func(key string) string {
		if goos == "windows" {
			return strings.ToUpper(key)
		}
		return key
	}
	values := make(map[string]string, len(inherited)+len(grant.Env))
	drop := map[string]bool{
		"GROK_AUTH": true, "GROK_AUTH_PATH": true, "GROK_API_KEY": true,
		"GROK_DEPLOYMENT_KEY": true, "XAI_API_KEY": true, "XAI_API_TOKEN": true,
		"GROK_BASE_URL": true, "GROK_API_BASE_URL": true, "XAI_BASE_URL": true,
		"CLAUDE_CODE_SESSION_ACCESS_TOKEN": true, "CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR": true,
		"CLAUDE_SECURESTORAGE_CONFIG_DIR": true,
		"CLAUDE_CODE_SIMPLE":              true, "CLAUDE_CODE_PLUGIN_DIRS": true, "CLAUDE_CODE_RETRY_WATCHDOG": true,
	}
	if goos == "windows" {
		// Windows environment keys are case insensitive. Remove host-home
		// aliases before pinning USERPROFILE, which Node's os.homedir uses.
		drop["USERPROFILE"], drop["HOMEDRIVE"], drop["HOMEPATH"] = true, true, true
	}
	for _, key := range grant.Scrub {
		drop[normalize(key)] = true
	}
	for _, entry := range inherited {
		key, value, ok := strings.Cut(entry, "=")
		key = normalize(key)
		if !ok || drop[key] || strings.HasPrefix(key, "ANTHROPIC_") ||
			strings.HasPrefix(key, "CLAUDE_CODE_OAUTH_TOKEN") || strings.HasPrefix(key, "CLAUDE_CODE_USE_") {
			continue
		}
		values[key] = value
	}
	for key, value := range grant.Env {
		values[normalize(key)] = value
	}
	if goos == "windows" {
		values["USERPROFILE"] = values["HOME"]
	}
	if grant.Provider == "claude" {
		values["CLAUDE_CODE_DISABLE_AGENT_VIEW"] = "1"
		values["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	env := make([]string, 0, len(keys))
	for _, key := range keys {
		env = append(env, fmt.Sprintf("%s=%s", key, values[key]))
	}
	return env
}
