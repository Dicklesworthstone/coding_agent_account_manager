package authfile

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/keychain"
)

// SwitchOptions controls preservation of the outgoing login. Named profiles
// always receive a proven newer credential; BackupMode controls additional
// immutable recovery copies of live state that is not already safely saved.
type SwitchOptions struct {
	BackupMode       string
	MaxAutoBackups   int
	PreserveOriginal bool

	// CaptureRecovery prepares returned-error recovery for a Codex or Gemini
	// handoff. Recovery is bound to the exact files this switch installs and
	// never adopts credentials subsequently written by a native login process.
	CaptureRecovery bool

	// ExpectedLive binds an explicit restore to a previously captured native
	// state. It is compared to the outgoing state captured under the mutation
	// lock, before preservation or publication. Nil keeps ordinary switching.
	ExpectedLive *LiveAuthSnapshot

	// ExpectedIncoming binds quota or other credential-specific eligibility
	// to the saved generation inspected by the caller. Check it under the
	// mutation lock before preserving or installing any credentials. Nil
	// retains ordinary switching without a measured-generation constraint.
	ExpectedIncoming *AccountIdentity

	// QuotaValidUntil is the first reset that invalidates the quota decision.
	// A zero deadline leaves ordinary credential activation unchanged.
	QuotaValidUntil time.Time

	// GeminiHandoff binds a saved Gemini target to the fixed authentication
	// environment of an already-running child. Check its full captured source,
	// including project context, before any native credential is replaced.
	GeminiHandoff *GeminiHandoffConstraint

	// ExcludedIdentities are immutable account observations from exhausted
	// attempts. Check them under the mutation lock before preserving or
	// installing credentials, including when keeping a fresher live grant.
	ExcludedIdentities []*AccountIdentity
}

// AccountIdentity is a read-only observation used to exclude another attempt
// of the same account. It retains digests, not credentials or account labels,
// and is independent of a profile name or its later replacement. It does not
// authorize credential publication or prove that a token remains usable.
type AccountIdentity struct {
	provider   string
	method     string
	scope      string
	credential string
	refresh    string
	principal  string
	subject    string
}

// SameAccount reports matching selected credentials or a known stable owner.
// Unknown identities and email labels cannot establish an account match.
func (a *AccountIdentity) SameAccount(b *AccountIdentity) bool {
	if a == nil || b == nil || a.provider != b.provider || a.method != b.method || a.scope != b.scope {
		return false
	}
	if a.principal != "" && b.principal != "" && a.principal != b.principal {
		return false
	}
	if a.subject != "" && b.subject != "" && a.subject != b.subject {
		return false // A leftover refresh token cannot merge known different users.
	}
	return a.credential != "" && a.credential == b.credential ||
		a.refresh != "" && a.refresh == b.refresh ||
		a.principal != "" && a.principal == b.principal
}

// SameCredential requires the same selected grant, not only a renewed login
// for the same owner. It binds read-only evidence to an observed generation.
func (a *AccountIdentity) SameCredential(b *AccountIdentity) bool {
	return a.SameAccount(b) && a.credential != "" && a.credential == b.credential
}

// String keeps account observations out of diagnostics, including fmt's
// default rendering of a switch result or options containing these values.
func (a *AccountIdentity) String() string { return "<account identity>" }

func (a *AccountIdentity) GoString() string { return a.String() }

// accountIdentityRecord is a private persistence format. Only provider/method
// names and SHA-256 digests enter a cooldown row, never credentials or labels.
type accountIdentityRecord struct {
	Version    int    `json:"version"`
	Provider   string `json:"provider"`
	Method     string `json:"method"`
	Scope      string `json:"scope,omitempty"`
	Credential string `json:"credential"`
	Refresh    string `json:"refresh,omitempty"`
	Principal  string `json:"principal,omitempty"`
	Subject    string `json:"subject,omitempty"`
}

// MarshalBinary persists an observation for cooldown comparison only. It does
// not authorize credential publication or expose a raw account identifier.
func (a *AccountIdentity) MarshalBinary() ([]byte, error) {
	if a == nil {
		return nil, fmt.Errorf("account identity is unavailable")
	}
	record := accountIdentityRecord{1, a.provider, a.method, a.scope, a.credential, a.refresh, a.principal, a.subject}
	if err := record.validate(a.provider); err != nil {
		return nil, err
	}
	return json.Marshal(record)
}

// ParseAccountIdentity validates a bounded, versioned cooldown observation.
// Errors deliberately exclude persisted contents, even for corrupted records.
func ParseAccountIdentity(provider string, data []byte) (*AccountIdentity, error) {
	if len(data) == 0 || len(data) > 1024 {
		return nil, fmt.Errorf("invalid persisted account identity")
	}
	var record accountIdentityRecord
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&record); err != nil {
		return nil, fmt.Errorf("invalid persisted account identity")
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return nil, fmt.Errorf("invalid persisted account identity")
	}
	if err := record.validate(provider); err != nil {
		return nil, err
	}
	// Accept only the representation written above. Besides disallowing
	// unknown fields, this rejects duplicate keys hidden by JSON decoding.
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(bytes.TrimSpace(data), canonical) {
		return nil, fmt.Errorf("invalid persisted account identity")
	}
	return &AccountIdentity{record.Provider, record.Method, record.Scope, record.Credential, record.Refresh, record.Principal, record.Subject}, nil
}

func (r accountIdentityRecord) validate(provider string) error {
	invalid := fmt.Errorf("invalid persisted account identity")
	if r.Version != 1 || r.Provider != provider {
		return invalid
	}
	var methods []string
	switch r.Provider {
	case "claude":
		methods = []string{"oauth", "api-key", "auth.json", "settings.json", claudeSettingsFile, "config.json"}
	case "codex", "gemini":
		methods = []string{"oauth", "api-key"}
	case "cursor":
		methods = []string{"api-key", "session"}
	case "agy":
		methods = []string{"antigravity-oauth-token"}
	case "grok", "opencode":
		methods = []string{"auth.json"}
	default:
		return invalid
	}
	methodOK := false
	for _, method := range methods {
		methodOK = methodOK || r.Method == method
	}
	if !methodOK || r.Credential == "" {
		return invalid
	}
	for _, digest := range []string{r.Scope, r.Credential, r.Refresh, r.Principal, r.Subject} {
		if digest == "" {
			continue
		}
		if len(digest) != 64 || strings.ToLower(digest) != digest {
			return invalid
		}
		if _, err := hex.DecodeString(digest); err != nil {
			return invalid
		}
	}
	return nil
}

// CaptureLiveIdentity observes the selected native credential without creating
// mirrors, changing health, or consulting a same-named saved profile.
func CaptureLiveIdentity(fileSet AuthFileSet) (*AccountIdentity, error) {
	state, err := readSwitchStateLimited(fileSet, "", MaxDiscoveryFileBytes)
	if err != nil {
		return nil, err
	}
	if err := validateSelectionState(fileSet, state); err != nil {
		return nil, err
	}
	return accountIdentity(state), nil
}

// ConfirmLiveAccount checks the native credential after a reported login. An
// unchanged grant or known stable owner can be confirmed offline. A new opaque
// Claude grant requires token-bound account and organization proof; terminal
// success text and mutable account labels cannot supply that proof. The result
// describes the captured native files, not credentials held inside a process.
// No credentials, settings, or identity cache are written by this check.
func (v *Vault) ConfirmLiveAccount(ctx context.Context, fileSet AuthFileSet, expected *AccountIdentity) (*AccountIdentity, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if expected == nil || expected.provider != fileSet.Tool || !expected.SameCredential(expected) {
		return nil, fmt.Errorf("selected account identity is unavailable after login")
	}
	live, err := CaptureLiveAuth(fileSet)
	if err != nil || validateSelectionState(fileSet, live.state) != nil {
		return nil, fmt.Errorf("native authentication cannot be confirmed after login")
	}
	observed := accountIdentity(live.state)
	if !expected.SameAccount(observed) && fileSet.Tool == "claude" &&
		live.state.credentialName == claudeCredentialsFile && live.state.claudeIdentity == nil && expected.principal != "" {
		binding, err := v.findClaudeCredentialBinding(live.state.credential, nil, nil)
		if err != nil {
			return nil, fmt.Errorf("native Claude ownership conflicts with saved identity evidence")
		}
		if binding == nil {
			verify := v.ClaudeIdentityVerifier
			if verify == nil {
				verify = func(ctx context.Context, data []byte) (*identity.ClaudeIdentityBinding, error) {
					return identity.VerifyClaudeCredentials(ctx, data, nil)
				}
			}
			verificationContext, cancel := context.WithTimeout(ctx, 5*time.Second)
			binding, err = verify(verificationContext, bytes.Clone(live.state.credential))
			verificationErr := verificationContext.Err()
			cancel()
			if verificationErr != nil {
				return nil, verificationErr
			}
			if err != nil || binding == nil || !binding.MatchesCredentials(live.state.credential) {
				return nil, identity.ErrClaudeIdentityUnavailable
			}
		}
		if _, err := v.findClaudeCredentialBinding(live.state.credential, nil, binding); err != nil {
			return nil, fmt.Errorf("native Claude ownership conflicts with saved identity evidence")
		}
		// Enrich only a copy. The original snapshot still records the exact
		// native cache observed before verification for the generation check.
		confirmed := live.state
		confirmed.setClaudeIdentity(binding)
		observed = accountIdentity(confirmed)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !expected.SameAccount(observed) {
		return nil, fmt.Errorf("native login does not match the selected account")
	}
	if err := live.CheckUnchanged(fileSet); err != nil {
		return nil, fmt.Errorf("native authentication changed while confirming login")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return observed, nil
}

// CaptureProfileIdentity reads one bounded saved credential generation. A nil
// identity with no error means the supported login has no comparable captured
// credential, such as a dynamic helper or a metadata-only native keychain login.
func (v *Vault) CaptureProfileIdentity(fileSet AuthFileSet, name string) (*AccountIdentity, error) {
	dir, err := v.safeProfileDir(fileSet.Tool, name)
	if err != nil {
		return nil, err
	}
	state, err := readSwitchStateLimited(fileSet, dir, MaxDiscoveryFileBytes)
	if err != nil {
		return nil, err
	}
	if err := validateSelectionState(fileSet, state); err != nil {
		return nil, err
	}
	return accountIdentity(state), nil
}

func accountIdentity(state switchState) *AccountIdentity {
	if state.identityConflict || !state.hasAuth() {
		return nil
	}
	a := &AccountIdentity{provider: state.provider, method: state.authMethod}
	if state.selectedKey != "" {
		a.credential = state.selectedKey
		return a
	}
	// Canonicalize the native OAuth and key formats independently of expiry,
	// display labels, serialization, and unrelated policy.
	switch state.provider {
	case "claude":
		if state.credentialName == claudeCredentialsFile {
			fingerprint, err := identity.ClaudeCredentialFingerprint(state.credential)
			if err != nil {
				return nil
			}
			a.method, a.credential = "oauth", fingerprint
			if binding := state.claudeIdentity; binding != nil && binding.MatchesCredentials(state.credential) &&
				binding.Identity.AccountID != "" && binding.Identity.OrganizationID != "" {
				a.principal = accountIdentityDigest(binding.Identity.AccountID, binding.Identity.OrganizationID)
			}
			return a
		}
		// A helper command is not the credential it returns. Identical helper
		// text cannot establish that two executions use the same account.
		fields, err := discoveryObject(state.credential)
		if err != nil {
			return nil
		}
		helper, err := codexCredentialAliases(fields, true, "apiKeyHelper")
		if err != nil || helper != "" {
			return nil
		}
		if state.credentialName == "auth.json" {
			access, accessErr := codexCredentialAliases(fields, true, "access_token", "accessToken")
			refresh, refreshErr := codexCredentialAliases(fields, true, "refresh_token", "refreshToken")
			key, keyErr := codexCredentialAliases(fields, true, "apiKey", "api_key")
			if accessErr != nil || refreshErr != nil || keyErr != nil || access != "" && key != "" {
				return nil // The selected grant is ambiguous.
			}
			if access != "" {
				// Use the modern token-pair fingerprint so legacy serialization
				// does not make an exact grant eligible for another retry.
				canonical, _ := json.Marshal(map[string]any{"claudeAiOauth": map[string]string{"accessToken": access, "refreshToken": refresh}})
				a.method = "oauth"
				a.credential, _ = identity.ClaudeCredentialFingerprint(canonical)
				return a
			}
			if key != "" {
				a.method, a.credential = "api-key", accountIdentityDigest(key)
				return a
			}
		}
		// Mixed settings can select several credential or routing mechanisms.
		// Their captured authentication material remains the conservative
		// comparison boundary; a helper is deliberately unknown above.
	case "codex":
		credential, err := ParseCodexCredential(state.credential)
		if err != nil {
			return nil
		}
		a.method = credential.Mode
		if credential.Mode == "api-key" {
			a.credential = accountIdentityDigest(credential.APIKey)
			return a
		}
		// Workspace and user jointly scope Codex ownership. An unscoped
		// credential or a shared email cannot alias a different workspace.
		a.scope = accountIdentityDigest(credential.AccountID)
		if state.account.subject != "" {
			a.subject = accountIdentityDigest(state.account.subject)
		}
		var root map[string]json.RawMessage
		_ = json.Unmarshal(state.credential, &root) // ParseCodexCredential checked it.
		entry := root
		if raw := root["tokens"]; len(raw) != 0 && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			entry = nil
			_ = json.Unmarshal(raw, &entry)
		}
		refresh, err := codexCredentialAliases(entry, false, "refresh_token", "refreshToken")
		if err != nil {
			return nil
		}
		a.credential = accountIdentityDigest(credential.AccessToken, refresh)
		if refresh != "" {
			a.refresh = accountIdentityDigest(refresh)
		}
		if credential.AccountID != "" && state.account.subject != "" {
			a.principal = accountIdentityDigest(credential.AccountID, state.account.subject)
		}
		return a
	case "gemini":
		if state.authMethod == "vertex-ai" {
			return nil // External ADC is not captured by this file set.
		}
		fields, err := discoveryObject(state.credential)
		if err != nil {
			return nil
		}
		access, accessErr := codexCredentialAliases(fields, true, "access_token", "accessToken")
		refresh, refreshErr := codexCredentialAliases(fields, true, "refresh_token", "refreshToken")
		if accessErr != nil || refreshErr != nil || access == "" && refresh == "" {
			return nil
		}
		a.credential = accountIdentityDigest(access, refresh)
		if state.account.subject != "" {
			a.subject = accountIdentityDigest(state.account.subject)
		}
		if refresh != "" {
			a.refresh = accountIdentityDigest(refresh)
		}
		return a
	case "cursor":
		if state.credentialName != "auth.json" {
			return nil // Cached account labels are not a native keychain grant.
		}
		fields, err := discoveryObject(state.credential)
		if err != nil {
			return nil
		}
		key, keyErr := codexCredentialAliases(fields, true, "apiKey")
		access, accessErr := codexCredentialAliases(fields, true, "accessToken")
		if keyErr != nil || accessErr != nil {
			return nil
		}
		if key != "" {
			a.method, a.credential = "api-key", accountIdentityDigest(key)
		} else if access != "" {
			a.method, a.credential = "session", accountIdentityDigest(access)
		} else {
			return nil
		}
		return a
	}
	material, err := discoveryMaterial(state.provider, state.credentialName, state.credential)
	if err != nil || len(material) == 0 {
		return nil
	}
	a.method = state.credentialName
	a.credential = hashBytes(material)
	return a
}

func accountIdentityDigest(parts ...string) string {
	data, _ := json.Marshal(parts) // Strings always have a JSON representation.
	return hashBytes(data)
}

func checkExcludedIdentity(selected *AccountIdentity, excluded []*AccountIdentity) error {
	for _, attempted := range excluded {
		if attempted.SameAccount(selected) {
			return fmt.Errorf("selected profile belongs to an account already attempted; refusing another retry")
		}
	}
	return nil
}

// LiveAuthSnapshot is an opaque, read-only capture of the selected native
// credential authority and every configured artifact. It contains credentials
// and must never be logged. It is not a remotely verified account identity.
type LiveAuthSnapshot struct {
	fileSet          AuthFileSet
	state            switchState
	claudeKeychain   string
	antigravityStore string
}

// CaptureLiveAuth observes native state without mirroring keychains, creating
// files, or exchanging tokens. Missing credentials are a valid capture; Validate
// distinguishes that state from a complete local authentication source.
func CaptureLiveAuth(fileSet AuthFileSet) (*LiveAuthSnapshot, error) {
	capturedSet := fileSet
	capturedSet.Files = append([]AuthFileSpec(nil), fileSet.Files...)
	state, err := readSwitchStateLimited(capturedSet, "", MaxDiscoveryFileBytes)
	if err != nil {
		return nil, err
	}
	return newLiveAuthSnapshot(capturedSet, state), nil
}

func newLiveAuthSnapshot(fileSet AuthFileSet, state switchState) *LiveAuthSnapshot {
	capturedSet := fileSet
	capturedSet.Files = append([]AuthFileSpec(nil), fileSet.Files...)
	state.files = cloneSwitchFiles(state.files)
	state.nativeFiles = cloneSwitchFiles(state.nativeFiles)
	state.keychainCredentials = cloneSwitchFiles(state.keychainCredentials)
	return &LiveAuthSnapshot{
		fileSet: capturedSet, state: state,
		claudeKeychain:   claudeKeychainPath(capturedSet),
		antigravityStore: agyKeychainPath(capturedSet),
	}
}

func cloneSwitchFiles(files map[string][]byte) map[string][]byte {
	cloned := make(map[string][]byte, len(files))
	for name, data := range files {
		// Captured bytes remain immutable; only the predicted map advances.
		cloned[name] = data
	}
	return cloned
}

// Validate checks captured local credential material, not a child exit status
// or remote identity. Cursor's existing metadata-only native-keychain fallback
// remains available; it does not prove that a keychain token is usable.
func (s *LiveAuthSnapshot) Validate() error {
	if s == nil {
		return fmt.Errorf("native authentication snapshot is unavailable")
	}
	// Backup exports the selected keychain authority. It cannot recover a
	// separate grant hidden in the on-disk mirror, so enrollment must not
	// clear that divergent mirror merely because the selected login is valid.
	for name, authority := range s.state.keychainCredentials {
		mirror, present := s.state.nativeFiles[name]
		if !present || bytes.Equal(mirror, authority) {
			continue
		}
		if s.fileSet.Tool == "claude" {
			mirrorFingerprint, mirrorErr := identity.ClaudeCredentialFingerprint(mirror)
			authorityFingerprint, authorityErr := identity.ClaudeCredentialFingerprint(authority)
			if mirrorErr == nil && authorityErr == nil && mirrorFingerprint != "" && mirrorFingerprint == authorityFingerprint {
				continue // Same token pair with harmless serialization differences.
			}
		}
		return fmt.Errorf("%w: native %s credential mirror differs from the authoritative keychain; reconcile native authentication before enrollment", ErrInvalidCredentials, s.fileSet.Tool)
	}
	if s.fileSet.Tool == "cursor" {
		if data, present := s.state.files["auth.json"]; present {
			return ValidateCredentialData("cursor", "auth.json", data)
		}
		if data, present := s.state.files["cli-config.json"]; present {
			ok, err := CursorConfigAuthInfo(data)
			if err != nil {
				return fmt.Errorf("%w: invalid Cursor authentication metadata", ErrInvalidCredentials)
			}
			if ok {
				return nil
			}
		}
		return ErrNoCredentials
	}
	_, err := inspectDiscovery(s.fileSet, s.state)
	return err
}

// CheckRenewal checks the captured native grant against this vault's local
// consumed-token evidence. It never substitutes the named saved credential for
// the current login, and it does not write health or provider-rejection state.
func (s *LiveAuthSnapshot) CheckRenewal(vault *Vault) error {
	if s == nil || vault == nil {
		return fmt.Errorf("native renewal admission is unavailable")
	}
	return vault.checkSelectedRenewalState(s.state)
}

// MatchesAccount compares an observed account to the selected credentials in
// this capture. A later native login cannot change which account it identifies.
func (s *LiveAuthSnapshot) MatchesAccount(account *AccountIdentity) bool {
	return s != nil && account != nil && validateSelectionState(s.fileSet, s.state) == nil &&
		account.SameAccount(accountIdentity(s.state))
}

// ReadOAuthCredential returns the captured Claude/Codex subscription source,
// including its actual authority. It does not re-open a mutable path or create
// a keychain mirror. The caller owns the returned copy and must parse it before
// using it; account proof and source-generation checks remain separate steps.
func (s *LiveAuthSnapshot) ReadOAuthCredential() (name, path string, data []byte, err error) {
	if s == nil {
		return "", "", nil, ErrNoCredentials
	}
	if err := validateSelectionState(s.fileSet, s.state); err != nil {
		return "", "", nil, err
	}
	switch s.fileSet.Tool {
	case "claude":
		if settings, present := s.state.files["settings.json"]; present {
			if err := ValidateClaudeOAuthSettings(settings); err != nil {
				return "", "", nil, err
			}
		}
		if legacy, present := s.state.files[".claude.json"]; present {
			if err := ValidateClaudeOAuthState(legacy); err != nil {
				return "", "", nil, err
			}
		}
	case "codex":
		selected, err := ParseCodexCredential(s.state.credential)
		if err != nil || selected.Mode != "oauth" {
			return "", "", nil, fmt.Errorf("selected Codex authentication is not subscription OAuth")
		}
	default:
		return "", "", nil, fmt.Errorf("subscription credential capture does not support %s", s.fileSet.Tool)
	}
	name = s.state.credentialName
	if _, selected := s.state.keychainCredentials[name]; selected {
		path = "keychain:" + s.fileSet.Tool
	} else {
		for _, spec := range s.fileSet.Files {
			if filepath.Base(spec.Path) == name {
				path = spec.Path
				break
			}
		}
	}
	return name, path, bytes.Clone(s.state.credential), nil
}

// HasFiles includes policy-only artifacts, so enrollment can avoid deleting
// an existing configuration when no restorable login was captured.
func (s *LiveAuthSnapshot) HasFiles() bool {
	return s != nil && len(s.state.files) != 0
}

// CheckUnchanged is intended for a short read/check/clear operation under
// WithMutationLock. Native clients do not take that lock; callers must still
// use the captured-state ExpectedLive guard for later backup or restoration.
func (s *LiveAuthSnapshot) CheckUnchanged(fileSet AuthFileSet) error {
	if err := s.checkSelection(fileSet); err != nil {
		return err
	}
	if fileSet.Tool == "gemini" {
		if err := checkGeminiEnrollmentFiles(fileSet); err != nil {
			return err
		}
	}
	current, err := readSwitchStateLimited(fileSet, "", MaxDiscoveryFileBytes)
	if err != nil {
		return fmt.Errorf("cannot confirm unchanged native authentication: %w", err)
	}
	return s.checkCaptured(fileSet, current)
}

func (s *LiveAuthSnapshot) checkCaptured(fileSet AuthFileSet, current switchState) error {
	if err := s.checkSelection(fileSet); err != nil {
		return err
	}
	if !sameSwitchFiles(s.state.files, current.files) ||
		!sameSwitchFiles(s.state.nativeFiles, current.nativeFiles) ||
		!sameSwitchFiles(s.state.keychainCredentials, current.keychainCredentials) ||
		(s.fileSet.Tool == "claude" && !sameClaudeSelectionIdentity(s.state, current)) {
		return fmt.Errorf("native authentication changed; refusing enrollment mutation")
	}
	return nil
}

func (s *LiveAuthSnapshot) checkSelection(fileSet AuthFileSet) error {
	if s == nil || s.fileSet.Tool != fileSet.Tool ||
		s.fileSet.AllowOptionalOnly != fileSet.AllowOptionalOnly ||
		len(s.fileSet.Files) != len(fileSet.Files) ||
		s.claudeKeychain != claudeKeychainPath(fileSet) ||
		s.antigravityStore != agyKeychainPath(fileSet) {
		return fmt.Errorf("native authentication selection changed; refusing enrollment mutation")
	}
	for i, spec := range fileSet.Files {
		before := s.fileSet.Files[i]
		if before.Tool != spec.Tool || before.Path != spec.Path || before.Required != spec.Required {
			return fmt.Errorf("native authentication paths changed; refusing enrollment mutation")
		}
	}
	return nil
}

// CheckQuotaDeadline checks time-sensitive quota evidence at activation or launch.
func (opts SwitchOptions) CheckQuotaDeadline() error {
	if !opts.QuotaValidUntil.IsZero() && !time.Now().Before(opts.QuotaValidUntil) {
		return fmt.Errorf("measured quota crossed its reset time; refresh quota before activation")
	}
	return nil
}

// SwitchResult describes preservation and activation without exposing secrets.
// A non-nil result is also returned on failure so a caller can locate a recovery
// copy if RestoreStarted is true and restoring the target subsequently fails.
type SwitchResult struct {
	PreviousProfile      string             `json:"previous_profile,omitempty"`
	AutoBackup           string             `json:"auto_backup,omitempty"`
	ResnapshottedProfile string             `json:"resnapshotted_profile,omitempty"`
	OriginalBackup       bool               `json:"original_backup,omitempty"`
	KeptLive             bool               `json:"kept_live,omitempty"`
	RestoreStarted       bool               `json:"restore_started,omitempty"`
	Warnings             []string           `json:"warnings,omitempty"`
	Identity             *identity.Identity `json:"identity,omitempty"`
	// InstalledIdentity describes the captured credential actually kept or
	// installed by a successful switch, never a later live-store reread.
	InstalledIdentity *AccountIdentity `json:"-"`
	// Recovery contains credentials and must never be logged or serialized.
	// It is present only after a requested recovery capture verifies the exact
	// installed generation. Kept-live and partially failed switches omit it.
	Recovery *SwitchRecovery `json:"-"`
}

// SwitchRecovery retains the immutable native predecessor of a completed
// Codex/Gemini switch. Its installed generation and saved-profile checks are
// fixed at publication; neither a login result nor a later read can rebind it.
// This is in-process returned-error recovery, not a crash-recovery journal.
type SwitchRecovery struct {
	vaultPath string
	previous  *LiveAuthSnapshot
	installed *LiveAuthSnapshot
	profiles  map[string]switchState
}

// PreviousIdentity identifies the captured outgoing native account without
// reading live files or saved profile names. The observation contains only
// digests; nil means that the recovery has no comparable account identity.
func (recovery *SwitchRecovery) PreviousIdentity() *AccountIdentity {
	if recovery == nil || recovery.previous == nil {
		return nil
	}
	return accountIdentity(recovery.previous.state)
}

// Serialize switches performed by different Vault instances in the same
// process (notably concurrent API requests). Native CLI writes are additionally
// checked against the captured bytes immediately before preservation/restore.
var switchMu sync.Mutex

// Switch validates an incoming profile, preserves the outgoing grant, then
// restores the target. All account-switching callers should use this operation;
// Restore remains the lower-level operation for deliberate snapshot recovery.
// No refresh token is exchanged here and an unproven live identity is never
// permission to overwrite a named profile.
func (v *Vault) Switch(fileSet AuthFileSet, target string, opts SwitchOptions) (result *SwitchResult, err error) {
	result = &SwitchResult{}
	var recoveryProfile string
	defer func() {
		if err != nil && recoveryProfile != "" {
			err = fmt.Errorf("%w; outgoing auth is saved in %s/%s", err, fileSet.Tool, recoveryProfile)
		}
	}()
	mode := strings.TrimSpace(opts.BackupMode)
	if mode == "" {
		mode = "smart"
	}
	if mode != "smart" && mode != "always" && mode != "never" {
		return result, fmt.Errorf("invalid switch backup mode: %s", mode)
	}
	if opts.MaxAutoBackups < 0 {
		return result, fmt.Errorf("maximum automatic backups cannot be negative")
	}
	if opts.CaptureRecovery && fileSet.Tool != "codex" && fileSet.Tool != "gemini" {
		return result, fmt.Errorf("guarded switch recovery is not supported for %s", fileSet.Tool)
	}

	switchMu.Lock()
	defer switchMu.Unlock()
	release, err := v.lockMutation()
	if err != nil {
		return result, err
	}
	defer release()

	if err := opts.CheckQuotaDeadline(); err != nil {
		return result, err
	}
	// Validate the target before even mirroring a keychain or creating a
	// recovery directory. Preparing Claude settings is read-only.
	if err := v.ValidateProfileCredentials(fileSet, target); err != nil {
		return result, err
	}
	targetDir, err := v.safeProfileDir(fileSet.Tool, target)
	if err != nil {
		return result, err
	}
	incoming, err := readSwitchState(fileSet, targetDir)
	if err != nil {
		return result, err
	}
	var targetIdentity *claudeProfileIdentitySnapshot
	if fileSet.Tool == "claude" && incoming.credentialName == claudeCredentialsFile {
		targetIdentity, err = captureClaudeProfileIdentity(targetDir)
		if err != nil {
			return result, err
		}
		defer targetIdentity.directory.Close()
	}
	if warning, err := v.verifyClaudeState(fileSet, targetDir, &incoming); err != nil {
		return result, err
	} else if warning != "" {
		result.Warnings = append(result.Warnings, warning)
	}
	if incoming.identityConflict {
		return result, fmt.Errorf("%w: incoming credential has conflicting account identities", ErrInvalidCredentials)
	}
	if targetIdentity != nil {
		if err := targetIdentity.check(true); err != nil {
			return result, err
		}
	}
	for name, data := range incoming.files {
		if fileSet.Tool == "gemini" && name == "oauth_creds.json" &&
			(incoming.authMethod == "api-key" || incoming.authMethod == "vertex-ai") {
			continue // Native selection ignores this cache, including malformed leftovers.
		}
		if filepath.Ext(name) == ".json" {
			var obj map[string]json.RawMessage
			if json.Unmarshal(data, &obj) != nil || obj == nil {
				return result, fmt.Errorf("%w: incoming %s must be a JSON object", ErrInvalidCredentials, name)
			}
		}
	}
	if _, err := prepareClaudeSettingsRestore(fileSet, targetDir); err != nil {
		return result, err
	}
	live, err := readSwitchState(fileSet, "")
	if err != nil {
		return result, fmt.Errorf("read outgoing auth: %w", err)
	}
	// Freeze observed native state before verification enriches the in-memory
	// account with proof from the vault or provider. That proof need not exist
	// in the native cache and must not look like a concurrent file mutation.
	nativeBefore := newLiveAuthSnapshot(fileSet, live)
	if opts.ExpectedLive != nil {
		if err := opts.ExpectedLive.checkCaptured(fileSet, live); err != nil {
			return result, err
		}
		live.expectedLive = opts.ExpectedLive
	}
	if err := checkClaudeCredentialIdentityAgreement(incoming, live); err != nil {
		return result, err
	}
	if live.claudeIdentity == nil {
		// An exact copy of the just-verified target needs no second request.
		live.setClaudeIdentity(incoming.claudeIdentity)
	}
	if warning, err := v.verifyClaudeState(fileSet, "", &live); err != nil {
		return result, err
	} else if warning != "" && len(result.Warnings) == 0 {
		result.Warnings = append(result.Warnings, warning)
	}
	if incoming.claudeIdentity == nil {
		incoming.setClaudeIdentity(live.claudeIdentity)
	}
	if fileSet.Tool == "claude" && incoming.claudeIdentity != nil && live.claudeIdentity != nil {
		result.Warnings = nil // An exact native proof may resolve legacy target uncertainty.
	}
	if err := live.checkUnchanged(fileSet); err != nil {
		return result, err
	}
	verifiedTarget, err := readSwitchState(fileSet, targetDir)
	if err != nil || !sameSwitchFiles(incoming.files, verifiedTarget.files) {
		return result, fmt.Errorf("incoming profile changed during identity verification")
	}
	if targetIdentity != nil {
		if err := targetIdentity.check(true); err != nil {
			return result, err
		}
	}
	if incoming.claudeIdentity != nil {
		confirmed := incoming.claudeIdentity.Identity
		confirmed.Verified = true
		result.Identity = &confirmed
	}
	incomingIdentity := accountIdentity(incoming)
	if err := opts.CheckQuotaDeadline(); err != nil {
		return result, err
	}
	if opts.ExpectedIncoming != nil && !opts.ExpectedIncoming.SameCredential(incomingIdentity) {
		return result, fmt.Errorf("incoming credential changed since eligibility was checked; refusing activation")
	}
	if opts.GeminiHandoff != nil {
		if err := opts.GeminiHandoff.checkIncoming(fileSet, targetDir, incoming); err != nil {
			return result, err
		}
		if err := opts.GeminiHandoff.checkPrepared(fileSet, live, incoming); err != nil {
			return result, err
		}
	}
	if err := checkExcludedIdentity(incomingIdentity, opts.ExcludedIdentities); err != nil {
		return result, err
	}

	// Keep fresher credentials and keychain state unchanged. Retain both
	// verified generations so offline activation still recognizes freshness.
	if live.sameAccount(incoming) && live.complete && !live.freshness.IsZero() &&
		!incoming.freshness.IsZero() && live.freshness.After(incoming.freshness) {
		if err := v.checkSelectedRenewalState(live); err != nil {
			return result, err
		}
		if opts.GeminiHandoff != nil {
			if err := opts.GeminiHandoff.checkEnvironment(fileSet, live); err != nil {
				return result, err
			}
		}
		installed := accountIdentity(live)
		if opts.ExpectedIncoming != nil && !opts.ExpectedIncoming.SameAccount(installed) {
			return result, fmt.Errorf("live credential does not belong to the measured incoming account; refusing activation")
		}
		if err := checkExcludedIdentity(installed, opts.ExcludedIdentities); err != nil {
			return result, err
		}
		if err := v.persistClaudeKeptIdentity(fileSet, targetDir, incoming, live); err != nil {
			return result, err
		}
		if err := checkClaudeActivation(fileSet, live); err != nil {
			return result, err
		}
		result.PreviousProfile = target
		if err := opts.CheckQuotaDeadline(); err != nil {
			return result, err
		}
		result.KeptLive = true
		result.InstalledIdentity = installed
		if fileSet.Tool == "agy" {
			if err := v.rememberAgyActivation(fileSet, target, live); err != nil {
				result.Warnings = append(result.Warnings, fmt.Sprintf("record selected Antigravity account for status: %v", err))
			}
		}
		return result, nil
	}

	if err := v.checkSelectedRenewalState(incoming); err != nil {
		return result, err
	}
	outgoing, saved, err := v.switchOwner(fileSet, live)
	if err != nil {
		return result, err
	}
	result.PreviousProfile = outgoing
	preserved := saved != nil && sameSwitchFiles(live.files, saved.files)
	if preserved {
		recoveryProfile = outgoing
	}
	if outgoing == target && preserved {
		if err := v.checkSelectedRenewalState(live); err != nil {
			return result, err
		}
		if opts.GeminiHandoff != nil {
			if err := opts.GeminiHandoff.checkEnvironment(fileSet, live); err != nil {
				return result, err
			}
		}
		installed := accountIdentity(live)
		if opts.ExpectedIncoming != nil && !opts.ExpectedIncoming.SameAccount(installed) {
			return result, fmt.Errorf("live credential does not belong to the measured incoming account; refusing activation")
		}
		if err := checkExcludedIdentity(installed, opts.ExcludedIdentities); err != nil {
			return result, err
		}
		if err := v.persistClaudeKeptIdentity(fileSet, targetDir, incoming, live); err != nil {
			return result, err
		}
		if err := checkClaudeActivation(fileSet, incoming); err != nil {
			return result, err
		}
		if err := opts.CheckQuotaDeadline(); err != nil {
			return result, err
		}
		result.KeptLive = true
		result.InstalledIdentity = installed
		return result, nil
	}

	if live.hasAuth() {
		if err := live.checkUnchanged(fileSet); err != nil {
			return result, err
		}
		if opts.PreserveOriginal && outgoing == "" {
			exists, err := v.HasOriginalBackup(fileSet.Tool)
			if err != nil {
				return result, err
			}
			if !exists {
				if _, err := v.saveSwitchRecovery(fileSet, live, originalProfileName); err != nil {
					return result, fmt.Errorf("preserve original auth: %w", err)
				}
				result.OriginalBackup = true
				recoveryProfile = originalProfileName
				preserved = true
			}
		}

		// Update the credential and its proven account metadata together.
		// Unrelated settings and user metadata stay as saved. A partial,
		// older, or unmeasured live credential goes into a separate recovery
		// snapshot instead of weakening a possibly working named profile.
		if outgoing != "" && outgoing != target && !IsSystemProfile(outgoing) && !preserved &&
			saved != nil && live.sameAccount(*saved) && live.complete && saved.complete &&
			!live.freshness.IsZero() && !saved.freshness.IsZero() && live.freshness.After(saved.freshness) {
			outgoingDir, err := v.safeProfileDir(fileSet.Tool, outgoing)
			if err != nil {
				return result, err
			}
			current, err := readSwitchState(fileSet, outgoingDir)
			if err != nil || !sameSwitchFiles(saved.files, current.files) {
				return result, fmt.Errorf("outgoing saved profile changed before preservation")
			}
			if err := live.checkUnchanged(fileSet); err != nil {
				return result, err
			}
			var preserveErr error
			if fileSet.Tool == "claude" && live.credentialName == claudeCredentialsFile {
				preserveErr = v.syncClaudeCredentials(outgoing, saved.credential, live.credential, live.claudeIdentity, func() error {
					return live.checkUnchanged(fileSet)
				})
			} else {
				preserveErr = writeSwitchFile(filepath.Join(outgoingDir, live.credentialName), live.credential, false)
			}
			if preserveErr != nil {
				return result, fmt.Errorf("preserve outgoing profile %s: %w", outgoing, preserveErr)
			}
			result.ResnapshottedProfile = outgoing
			recoveryProfile = outgoing
			// Auxiliary credentials and session state can change independently.
			// Canonicalizing a verified account label alone does not require an
			// additional recovery snapshot of the same saved credential.
			saved.files[live.credentialName] = live.credential
			preserved = samePreservedSwitchFiles(live, *saved)
		}

		if mode == "always" || (mode == "smart" && !preserved) {
			name, err := v.saveSwitchRecovery(fileSet, live, "")
			if err != nil {
				return result, fmt.Errorf("preserve outgoing auth: %w", err)
			}
			result.AutoBackup = name
			recoveryProfile = name
		}
	}

	// Do not clobber a login or target that changed while it was being saved.
	// Successful preservation stays available when this check stops the switch.
	if err := live.checkUnchanged(fileSet); err != nil {
		return result, err
	}
	currentTarget, err := readSwitchState(fileSet, targetDir)
	if err != nil || !sameSwitchFiles(incoming.files, currentTarget.files) {
		return result, fmt.Errorf("incoming profile changed before activation")
	}
	if opts.GeminiHandoff != nil {
		if err := opts.GeminiHandoff.checkIncoming(fileSet, targetDir, currentTarget); err != nil {
			return result, err
		}
	}
	if targetIdentity != nil {
		if err := targetIdentity.check(true); err != nil {
			return result, err
		}
	}
	var recovery *SwitchRecovery
	if opts.CaptureRecovery {
		recovery, err = v.prepareSwitchRecovery(fileSet, live, incoming, target, outgoing, saved, result.AutoBackup)
		if err != nil {
			return result, err
		}
	}
	if err := opts.CheckQuotaDeadline(); err != nil {
		return result, err
	}
	if err := nativeBefore.checkSelection(fileSet); err != nil {
		return result, err
	}
	result.RestoreStarted = true
	if recovery != nil {
		// Publish the captured bytes while checking the captured native
		// generation before every write. A late source replacement must not
		// become either the installed account or our later recovery guard.
		if err := v.publishSelectedSwitch(fileSet, recovery.previous, recovery.installed, func() error {
			if err := recovery.checkProfiles(v, fileSet); err != nil {
				return err
			}
			if opts.GeminiHandoff != nil {
				return opts.GeminiHandoff.checkIncoming(fileSet, targetDir, incoming)
			}
			return nil
		}); err != nil {
			return result, fmt.Errorf("restore handoff target: %w", err)
		}
		result.Recovery = recovery
	} else if fileSet.Tool == "codex" || fileSet.Tool == "grok" || fileSet.Tool == "opencode" || fileSet.Tool == "cursor" ||
		(fileSet.Tool == "agy" && nativeBefore.antigravityStore == "") {
		// File-backed activation also publishes the captured target. Reopening
		// a profile here could install an excluded alias after the check and
		// return an identity belonging to the previously observed account.
		installed, err := switchTargetSnapshot(fileSet, live, incoming)
		if err != nil {
			return result, err
		}
		if err := v.publishSelectedSwitch(fileSet, nativeBefore, installed, func() error {
			return v.checkRecoveryProfile(fileSet, target, incoming)
		}, opts.CheckQuotaDeadline); err != nil {
			return result, fmt.Errorf("restore target: %w", err)
		}
	} else {
		incoming.expectedLive = opts.ExpectedLive
		if (fileSet.Tool == "gemini" || fileSet.Tool == "claude") && incoming.expectedLive == nil {
			incoming.expectedLive = nativeBefore
		}
		if err := v.restoreWithClaudeIdentity(fileSet, target, &incoming); err != nil {
			return result, fmt.Errorf("restore target: %w", err)
		}
	}
	if result.AutoBackup != "" && opts.MaxAutoBackups > 0 {
		if err := v.rotateAutoBackups(fileSet.Tool, opts.MaxAutoBackups, result.AutoBackup); err != nil {
			result.Warnings = append(result.Warnings, fmt.Sprintf("rotate automatic backups: %v", err))
		}
	}
	result.InstalledIdentity = incomingIdentity
	if fileSet.Tool == "agy" {
		if err := v.rememberAgyActivation(fileSet, target, incoming); err != nil {
			result.Warnings = append(result.Warnings, fmt.Sprintf("record selected Antigravity account for status: %v", err))
		}
	}
	return result, nil
}

func (v *Vault) prepareSwitchRecovery(fileSet AuthFileSet, live, incoming switchState, target, outgoing string, saved *switchState, backup string) (*SwitchRecovery, error) {
	previous := newLiveAuthSnapshot(fileSet, live)
	if err := previous.Validate(); err != nil {
		return nil, fmt.Errorf("outgoing native authentication cannot be recovered: %w", err)
	}
	installed, err := switchTargetSnapshot(fileSet, live, incoming)
	if err != nil {
		return nil, err
	}
	recovery := &SwitchRecovery{
		vaultPath: v.basePath, previous: previous, installed: installed,
		profiles: map[string]switchState{target: incoming},
	}
	if outgoing != "" && saved != nil {
		recovery.profiles[outgoing] = *saved
	}
	if backup != "" {
		recovery.profiles[backup] = live
	}
	if err := recovery.checkProfiles(v, fileSet); err != nil {
		return nil, err
	}
	return recovery, nil
}

// Gemini selects between OAuth and API keys across multiple files. An absent
// selector, cache or dotenv file belongs to the target generation just as a
// present file does. Overlaying a cache onto a previous API-key selection
// would leave that previous account active.
func switchTargetSnapshot(fileSet AuthFileSet, live, incoming switchState) (*LiveAuthSnapshot, error) {
	if fileSet.Tool == "gemini" {
		target := newLiveAuthSnapshot(fileSet, incoming)
		for name, merge := range map[string]func([]byte, []byte) ([]byte, error){
			"settings.json": mergeGeminiAccountSettings,
			".env":          mergeGeminiAccountEnv,
		} {
			data, err := merge(live.files[name], incoming.files[name])
			if err != nil {
				return nil, fmt.Errorf("prepare Gemini %s: %w", name, err)
			}
			if data == nil {
				delete(target.state.files, name)
			} else {
				target.state.files[name] = data
			}
		}
		if err := checkGeminiEnforcedAuth(target.state.files); err != nil {
			return nil, err
		}
		target.state.nativeFiles = cloneSwitchFiles(target.state.files)
		return target, nil
	}
	target := newLiveAuthSnapshot(fileSet, live)
	for name, data := range incoming.files {
		target.state.files[name] = data
		target.state.nativeFiles[name] = data
	}
	return target, nil
}

func (recovery *SwitchRecovery) checkProfiles(v *Vault, fileSet AuthFileSet) error {
	for name, expected := range recovery.profiles {
		if err := v.checkRecoveryProfile(fileSet, name, expected); err != nil {
			return err
		}
	}
	return nil
}

func (v *Vault) checkRecoveryProfile(fileSet AuthFileSet, name string, expected switchState) error {
	dir, err := v.safeProfileDir(fileSet.Tool, name)
	if err != nil {
		return err
	}
	current, err := readSwitchStateLimited(fileSet, dir, MaxDiscoveryFileBytes)
	if err != nil || !sameSwitchFiles(expected.files, current.files) {
		return fmt.Errorf("saved profile %s changed; refusing recovery", name)
	}
	return nil
}

// RecoverGeminiEnrollment restores the exact authenticated predecessor, including
// absent files. A normal profile activation can leave optional files behind.
// Here an OAuth cache, API key or auth-method selector created by the login child
// must never survive merely because the predecessor had no file at that path.
func (v *Vault) RecoverGeminiEnrollment(fileSet AuthFileSet, previous, observed *LiveAuthSnapshot, previousProfile string) (string, error) {
	if fileSet.Tool != "gemini" || observed == nil || previousProfile == "" {
		return "", fmt.Errorf("Gemini enrollment recovery requires a captured login and its saved predecessor")
	}
	if err := previous.checkSelection(fileSet); err != nil {
		return "", err
	}
	if err := previous.Validate(); err != nil {
		return "", err
	}
	var outgoingBackup string
	err := v.WithMutationLock(func() error {
		checkSources := func() error {
			if err := v.checkRecoveryProfile(fileSet, previousProfile, previous.state); err != nil {
				return err
			}
			if outgoingBackup != "" {
				return v.checkRecoveryProfile(fileSet, outgoingBackup, observed.state)
			}
			return nil
		}
		if err := checkSources(); err != nil {
			return err
		}
		if err := observed.CheckUnchanged(fileSet); err != nil {
			return err
		}
		if observed.HasFiles() && !sameSwitchFiles(previous.state.files, observed.state.files) {
			// A failed child can leave an incomplete grant. Keep those bytes
			// independently recoverable before removing any native artifact.
			name, err := v.saveSwitchRecovery(fileSet, observed.state, "")
			if err != nil {
				return fmt.Errorf("preserve post-login Gemini files: %w", err)
			}
			outgoingBackup = name
		}
		return v.publishSelectedSwitch(fileSet, observed, previous, checkSources)
	})
	return outgoingBackup, err
}

// RecoverSwitch restores the captured native predecessor only while both the
// installed generation and the saved profiles remain unchanged. In particular,
// a native token renewal, partial login write, user switch or replaced snapshot
// is never treated as permission to overwrite the new generation. Callers must
// fall back to manual recovery after any such change.
func (v *Vault) RecoverSwitch(fileSet AuthFileSet, recovery *SwitchRecovery) error {
	if recovery == nil || recovery.previous == nil || recovery.installed == nil || recovery.vaultPath != v.basePath {
		return fmt.Errorf("guarded handoff recovery is unavailable")
	}
	if fileSet.Tool != "codex" && fileSet.Tool != "gemini" {
		return fmt.Errorf("guarded switch recovery is not supported for %s", fileSet.Tool)
	}
	switchMu.Lock()
	defer switchMu.Unlock()
	release, err := v.lockMutation()
	if err != nil {
		return err
	}
	defer release()

	return v.publishSelectedSwitch(fileSet, recovery.installed, recovery.previous, func() error {
		return recovery.checkProfiles(v, fileSet)
	})
}

// Only the credential being installed is subject to admission. Saved outgoing
// evidence can legitimately contain a consumed predecessor and must remain
// available for inspection or preservation while switching to another account.
func (v *Vault) publishSelectedSwitch(fileSet AuthFileSet, before, after *LiveAuthSnapshot, checkSources func() error, beforeFirstWrite ...func() error) error {
	// switchTargetSnapshot can overlay captured files on an outgoing snapshot.
	// Derive selection from the bytes actually being published, not its retained
	// account metadata or the path of an earlier saved-file observation.
	return publishGuardedSwitch(fileSet, before, after, func() error {
		if err := checkSources(); err != nil {
			return err
		}
		return v.CheckSelectedRenewal(fileSet.Tool, after.state.files)
	}, beforeFirstWrite...)
}

// The caller holds the managed vault mutation lock. Native clients do not use
// it, so every publication still checks the complete expected file generation.
// This intentionally does not promise a transaction across multiple files.
func publishGuardedSwitch(fileSet AuthFileSet, before, after *LiveAuthSnapshot, checkSources func() error, beforeFirstWrite ...func() error) error {
	// Preserve the captured authority and paths as well as the bytes. A
	// fresh snapshot constructor would reselect the current native store.
	expected := *before
	expected.state.files = cloneSwitchFiles(before.state.files)
	expected.state.nativeFiles = cloneSwitchFiles(before.state.nativeFiles)
	check := func() error {
		if err := checkSources(); err != nil {
			return err
		}
		if err := expected.CheckUnchanged(fileSet); err != nil {
			return err
		}
		for _, guard := range beforeFirstWrite {
			if err := guard(); err != nil {
				return err
			}
		}
		return nil
	}
	if err := check(); err != nil {
		return err
	}
	for _, spec := range fileSet.Files {
		name := filepath.Base(spec.Path)
		desired, existed := after.state.nativeFiles[name]
		current, present := expected.state.nativeFiles[name]
		if existed == present && bytes.Equal(desired, current) {
			continue
		}
		// Prior writes intentionally change the generation. Advance only the
		// predicted bytes we wrote, checking the full remaining state before
		// every subsequent publication; never recapture a native replacement.
		if err := check(); err != nil {
			return err
		}
		if existed {
			if err := os.MkdirAll(filepath.Dir(spec.Path), 0700); err != nil {
				return fmt.Errorf("create authentication directory: %w", err)
			}
			if err := writeSwitchFileWithGuard(spec.Path, desired, false, check); err != nil {
				return fmt.Errorf("publish %s: %w", name, err)
			}
			expected.state.files[name] = desired
			expected.state.nativeFiles[name] = desired
		} else {
			if err := os.Remove(spec.Path); err != nil {
				return fmt.Errorf("restore absence of %s: %w", name, err)
			}
			delete(expected.state.files, name)
			delete(expected.state.nativeFiles, name)
		}
		// The first native change committed this activation. Complete its
		// companion files even if the measured quota rolls over mid-copy.
		beforeFirstWrite = nil
	}
	return check()
}

// CurrentProfile identifies the captured live credential without writing a
// keychain mirror, migrating files, or changing the vault. It can read the
// authoritative keychain where configured. An unproven owner returns an empty
// name; callers must not use an identity hint as permission to overwrite it.
func (v *Vault) CurrentProfile(fileSet AuthFileSet) (string, error) {
	if fileSet.Tool == "gemini" {
		live, err := readSwitchStateLimited(fileSet, "", MaxDiscoveryFileBytes)
		if err != nil {
			return "", err
		}
		owner, _, err := v.switchOwnerLimited(fileSet, live, MaxDiscoveryFileBytes)
		if err != nil || owner == "" {
			return owner, err
		}
		current, err := readSwitchStateLimited(fileSet, "", MaxDiscoveryFileBytes)
		if err != nil || !live.sameCredential(current) {
			return "", fmt.Errorf("live Gemini credentials changed during profile selection; retry")
		}
		return owner, nil
	}
	live, err := readSwitchState(fileSet, "")
	if err != nil {
		return "", err
	}
	return v.currentProfile(fileSet, live)
}

func (v *Vault) currentProfile(fileSet AuthFileSet, live switchState) (string, error) {
	owner, _, err := v.switchOwner(fileSet, live)
	if err != nil {
		return "", err
	}
	if fileSet.Tool == "claude" && (live.credentialName == claudeCredentialsFile || live.credentialName == claudeSettingsFile) {
		// A native login can change while the vault is being scanned. A
		// credential or proof change invalidates the result; independently
		// rewritten .claude.json labels never choose an active account.
		current, readErr := readSwitchState(fileSet, "")
		if readErr != nil || !sameClaudeSelectionIdentity(live, current) {
			return "", fmt.Errorf("live Claude credentials or verified identity changed during profile selection; retry")
		}
	}
	return owner, err
}

func sameClaudeSelectionIdentity(before, current switchState) bool {
	if before.provider != current.provider || before.authMethod != current.authMethod ||
		before.credentialName != current.credentialName || before.identityConflict != current.identityConflict ||
		!bytes.Equal(before.credential, current.credential) {
		return false
	}
	if before.claudeIdentity == nil || current.claudeIdentity == nil {
		return before.claudeIdentity == nil && current.claudeIdentity == nil
	}
	return before.claudeIdentity.CredentialFingerprint == current.claudeIdentity.CredentialFingerprint &&
		identity.ClaudeSameAccount(&before.claudeIdentity.Identity, &current.claudeIdentity.Identity)
}

// ReadLiveCredential captures the current credential without creating keychain
// mirrors, migrating files, or consulting a saved profile. Reads are bounded like
// unattended discovery. The returned name is the artifact's base name; callers
// must parse its contents before treating it as credential or expiry evidence.
func ReadLiveCredential(fileSet AuthFileSet) (name string, data []byte, err error) {
	live, err := readSwitchStateLimited(fileSet, "", MaxDiscoveryFileBytes)
	if err != nil {
		return "", nil, err
	}
	// A present primary artifact owns the result even when empty or malformed.
	// Identification can skip empty bytes, but a health reader must not revive
	// another login from optional settings in that case.
	var primary []string
	switch fileSet.Tool {
	case "claude":
		primary = []string{claudeCredentialsFile, "auth.json"}
	case "codex", "cursor", "grok":
		primary = []string{"auth.json"}
	case "gemini":
		selected, err := GeminiEffectiveAuthType(live.files["settings.json"], live.files[".env"])
		if err != nil {
			return "", nil, fmt.Errorf("%w: Gemini settings: %v", ErrInvalidCredentials, err)
		}
		if selected == "gemini-api-key" {
			data, present := live.files[".env"]
			if !present {
				return "", nil, fmt.Errorf("%w: selected Gemini API key has no .env credential", ErrInvalidCredentials)
			}
			return ".env", data, nil
		}
		if selected == "vertex-ai" {
			// ADC is outside this captured file set. Keep the selected method
			// unknown rather than attribute an unused OAuth cache's deadline.
			return "", nil, ErrGeminiExternalADC
		}
		primary = []string{"oauth_creds.json"}
	}
	for _, name := range primary {
		if data, present := live.files[name]; present {
			return name, data, nil
		}
	}
	if !live.hasAuth() {
		return "", nil, ErrNoCredentials
	}
	return live.credentialName, live.credential, nil
}

// CodexSelectedAPIKey resolves the stored key selected by native auth.json.
// Explicit key mode ignores leftover OAuth fields; an implicit key-only record
// also selects the key. Callers must not attribute unused OAuth identity or
// freshness to the returned credential.
func CodexSelectedAPIKey(data []byte) (string, bool, error) {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(data, &root); err != nil {
		return "", false, err
	}
	readAliases := func(object map[string]json.RawMessage, names ...string) (string, error) {
		var selected string
		for _, name := range names {
			var value string
			if raw, ok := object[name]; ok {
				if err := json.Unmarshal(raw, &value); err != nil {
					return "", fmt.Errorf("Codex %s must be a string or null", name)
				}
			}
			value = strings.TrimSpace(value)
			if selected != "" && value != "" && selected != value {
				return "", fmt.Errorf("Codex credential aliases conflict")
			}
			if value != "" {
				selected = value
			}
		}
		return selected, nil
	}
	key, err := readAliases(root, "OPENAI_API_KEY", "api_key", "apiKey")
	if err != nil {
		return "", false, err
	}
	mode, err := readAliases(root, "auth_mode")
	if err != nil {
		return "", false, err
	}
	switch strings.ToLower(mode) {
	case "apikey", "api-key":
		if key == "" {
			return "", false, fmt.Errorf("Codex API-key auth mode has no API key")
		}
		return key, true, nil
	case "":
		if key == "" {
			return "", false, nil
		}
		var tokens map[string]json.RawMessage
		if raw, ok := root["tokens"]; ok {
			if err := json.Unmarshal(raw, &tokens); err != nil {
				return "", false, fmt.Errorf("Codex tokens must be an object or null")
			}
		}
		for _, object := range []map[string]json.RawMessage{root, tokens} {
			access, err := readAliases(object, "access_token", "accessToken", "token")
			if err != nil {
				return "", false, err
			}
			if access != "" {
				return "", false, nil
			}
		}
		return key, true, nil
	default:
		return "", false, nil
	}
}

// GeminiSelectedAPIKey resolves a selected API key from captured native dotenv
// bytes without consulting ambient credentials or an unused OAuth cache.
func GeminiSelectedAPIKey(data []byte) (string, error) {
	values, err := ParseGeminiEnv(data)
	if err != nil {
		return "", err
	}
	key := values["GEMINI_API_KEY"]
	if key == "" || strings.ContainsAny(key, " \t") || values["GOOGLE_API_KEY"] != "" || values["GOOGLE_GENAI_USE_GCA"] == "true" || values["GOOGLE_GENAI_USE_VERTEXAI"] == "true" {
		return "", fmt.Errorf("%w: selected Gemini API key is absent or conflicts with another auth method", ErrInvalidCredentials)
	}
	return key, nil
}

// ParseGeminiEnv reads Gemini dotenv assignments without loading process environment variables.
func ParseGeminiEnv(data []byte) (map[string]string, error) {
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
			return nil, fmt.Errorf("%w: expected a Gemini dotenv assignment", ErrInvalidCredentials)
		}
		if len(value) > 0 && (value[0] == '\'' || value[0] == '"') {
			quote := value[0]
			end := strings.IndexByte(value[1:], quote)
			if end < 0 {
				return nil, fmt.Errorf("%w: unterminated Gemini dotenv value", ErrInvalidCredentials)
			}
			end++
			tail := strings.TrimSpace(value[end+1:])
			if tail != "" && !strings.HasPrefix(tail, "#") {
				return nil, fmt.Errorf("%w: unexpected text after Gemini dotenv value", ErrInvalidCredentials)
			}
			value = value[1:end]
		} else if comment := strings.IndexByte(value, '#'); comment >= 0 {
			value = strings.TrimSpace(value[:comment])
		}
		if strings.ContainsAny(value, "\r\n\x00") {
			return nil, fmt.Errorf("%w: invalid Gemini dotenv value", ErrInvalidCredentials)
		}
		// An empty assignment leaves an implicit OAuth login selected. An
		// explicitly selected API-key login still requires a key of its own.
		if key == "GEMINI_API_KEY" && strings.ContainsAny(value, " \t") {
			return nil, fmt.Errorf("%w: Gemini API key contains whitespace", ErrInvalidCredentials)
		}
		if previous, ok := values[key]; ok && geminiAccountEnv(key) && previous != value {
			return nil, fmt.Errorf("%w: conflicting Gemini dotenv assignments for %s", ErrInvalidCredentials, key)
		}
		values[key] = value
	}
	return values, nil
}

// Native Gemini settings select the credential method before the OAuth cache.
// Read the same legacy/current selectors as the provider's directory importer,
// using only the settings bytes already captured with the live credential.
// GeminiSelectedAuthType reads the native authentication selector from captured
// settings. A nil slice means no settings file; conflicting selectors or invalid
// settings are errors so callers cannot silently use another credential method.
func GeminiSelectedAuthType(data []byte) (string, error) {
	if data == nil {
		return "", nil
	}
	obj, err := discoveryObject(data)
	if err != nil {
		return "", err
	}
	read := func(obj map[string]json.RawMessage, key string) (string, error) {
		raw, present := obj[key]
		if !present {
			return "", nil
		}
		var value string
		if json.Unmarshal(raw, &value) != nil || strings.TrimSpace(value) == "" {
			return "", fmt.Errorf("%s must be a nonempty string", key)
		}
		return value, nil
	}
	selected, err := read(obj, "selectedAuthType")
	if err != nil {
		return "", err
	}
	if raw, present := obj["security"]; present {
		security, err := discoveryObject(raw)
		if err != nil {
			return "", fmt.Errorf("security must be an object")
		}
		if raw, present := security["auth"]; present {
			auth, err := discoveryObject(raw)
			if err != nil {
				return "", fmt.Errorf("security.auth must be an object")
			}
			current, err := read(auth, "selectedType")
			if err != nil {
				return "", err
			}
			if selected != "" && current != "" && selected != current {
				return "", fmt.Errorf("conflicting selected auth types")
			}
			if current != "" {
				selected = current
			}
		}
	}
	switch selected {
	case "", "oauth-personal", "gemini-api-key", "vertex-ai":
		return selected, nil
	default:
		return "", fmt.Errorf("unsupported Gemini selected auth type")
	}
}

// GeminiExpiryKeys lists the access-token deadline fields a Gemini OAuth cache
// may carry, in precedence order. Gemini CLI (google-auth-library) writes
// expiry_date; the others come from hand-written and older caches.
var GeminiExpiryKeys = []string{"expiry_date", "expires_at", "expiresAt", "expiry", "token_expiry", "expires"}

// GeminiCredentialExpiry parses one Gemini OAuth expiry field. It is the single
// definition shared by import validation and passive health, so the two can
// never disagree about when a cached grant lapses (issue #123).
//
// expiry_date is always Unix milliseconds, as google-auth-library stores it.
// Other numeric fields are Unix seconds, or milliseconds when larger than
// 1e12. Strings are RFC 3339 timestamps. Non-integral, non-positive and
// post-9999 values are errors rather than a guessed deadline.
func GeminiCredentialExpiry(key string, raw json.RawMessage) (time.Time, error) {
	// This is the final millisecond of year 9999. Bounding before converting
	// to int64 also rejects values rounded up to 2^63 by JSON float decoding.
	const maxUnixMillis = 253402300799999
	var expires time.Time
	var number float64
	if json.Unmarshal(raw, &number) == nil && number > 0 && number <= maxUnixMillis && math.Trunc(number) == number {
		switch {
		case key == "expiry_date", number > 1e12:
			expires = time.UnixMilli(int64(number))
		default:
			expires = time.Unix(int64(number), 0)
		}
	} else {
		var stamp string
		if json.Unmarshal(raw, &stamp) == nil {
			// The Nano layout also accepts stamps without fractional seconds.
			expires, _ = time.Parse(time.RFC3339Nano, stamp)
		}
	}
	if !expires.After(time.Unix(0, 0)) || expires.UTC().Year() > 9999 {
		return time.Time{}, fmt.Errorf("%s is not a valid credential expiry", key)
	}
	return expires, nil
}

// HasAuthFilesReadOnly checks live credential presence without creating a
// keychain mirror, migrating filenames, or changing native settings. It applies
// the same credential validation as restore, not an online provider check.
func HasAuthFilesReadOnly(fileSet AuthFileSet) bool {
	if fileSet.Tool == "agy" && agyKeychainPath(fileSet) != "" {
		live, err := readSwitchState(fileSet, "")
		if err != nil {
			return false
		}
		_, err = inspectDiscovery(fileSet, live)
		return err == nil
	}
	if fileSet.Tool != "claude" {
		// Cursor's validator preserves its native metadata-only fallback, but
		// only when the authoritative auth.json is genuinely absent.
		return validateCredentialFiles(fileSet, "") == nil
	}

	// Captured keychain bytes override an existing mirror. A denied read is
	// not permission to report an older on-disk credential as the live login.
	live, err := readSwitchState(fileSet, "")
	if err != nil {
		return false
	}
	required, optional, missingRequired := false, false, false
	for _, spec := range fileSet.Files {
		name := filepath.Base(spec.Path)
		data, present := live.files[name]
		hasAuth, err := ClaudeCredentialMaterial(data, name)
		if err != nil {
			return false
		}
		// An explicitly empty primary artifact cannot be rescued by settings
		// or helpers, matching validateCredentialFiles's authority rules.
		if present && !hasAuth && (name == claudeCredentialsFile || name == "auth.json") {
			return false
		}
		if !hasAuth {
			missingRequired = missingRequired || spec.Required
			continue
		}
		if spec.Required {
			required = true
		} else {
			optional = true
		}
	}
	return (required || optional) && (!missingRequired || (fileSet.AllowOptionalOnly && !required && optional))
}

type switchAccount struct {
	account      string
	organization string
	subject      string
	email        string
}

func (a switchAccount) matches(b switchAccount) bool {
	// A shared email must never override a conflicting account/workspace ID.
	if a.account != "" && b.account != "" && a.account != b.account {
		return false
	}
	if a.organization != "" || b.organization != "" {
		return a.organization != "" && a.organization == b.organization &&
			a.account != "" && a.account == b.account
	}
	if a.subject != "" && b.subject != "" && a.subject != b.subject {
		return false
	}
	return (a.account != "" && a.account == b.account) ||
		(a.subject != "" && a.subject == b.subject) ||
		(a.email != "" && b.email != "" && strings.EqualFold(a.email, b.email))
}

type switchState struct {
	// The selected/exported files may overlay a native mirror with keychain
	// authority. Keep the raw stores separately for opt-in enrollment guards.
	nativeFiles         map[string][]byte
	keychainCredentials map[string][]byte
	expectedLive        *LiveAuthSnapshot
	files               map[string][]byte
	provider            string
	authMethod          string
	selectedKey         string
	credentialName      string
	credential          []byte
	account             switchAccount
	freshness           time.Time
	complete            bool
	identityConflict    bool
	claudeIdentity      *identity.ClaudeIdentityBinding
}

func (s switchState) hasAuth() bool { return len(bytes.TrimSpace(s.credential)) != 0 }

func (s switchState) sameCredential(other switchState) bool {
	if s.identityConflict || other.identityConflict || s.provider != other.provider || s.authMethod != other.authMethod {
		return false
	}
	if s.selectedKey != "" || other.selectedKey != "" {
		return s.selectedKey != "" && s.selectedKey == other.selectedKey
	}
	if s.provider == "gemini" {
		if s.authMethod == "vertex-ai" || s.credentialName == "" || s.credentialName != other.credentialName {
			return false
		}
		// A legacy settings file mixes access material with UI preferences.
		// Compare the grant independently of those preferences and formatting.
		a, err := discoveryMaterial("gemini", s.credentialName, s.credential)
		b, otherErr := discoveryMaterial("gemini", other.credentialName, other.credential)
		return err == nil && otherErr == nil && len(a) != 0 && bytes.Equal(a, b)
	}
	if s.provider == "claude" && s.credentialName == claudeCredentialsFile && other.credentialName == claudeCredentialsFile {
		a, err := identity.ClaudeCredentialFingerprint(s.credential)
		b, otherErr := identity.ClaudeCredentialFingerprint(other.credential)
		return err == nil && otherErr == nil && a != "" && a == b
	}
	if s.provider == "claude" && s.credentialName == claudeSettingsFile && other.credentialName == claudeSettingsFile {
		// Restoring the legacy mixed document preserves workflow policy and
		// normalizes JSON. Only its validated authentication material proves
		// credential equality; policy and unverified account labels do not.
		// Generation and publication guards still compare the complete bytes.
		a, err := discoveryMaterial("claude", claudeSettingsFile, s.credential)
		b, otherErr := discoveryMaterial("claude", claudeSettingsFile, other.credential)
		return err == nil && otherErr == nil && len(a) != 0 && bytes.Equal(a, b)
	}
	if s.account != (switchAccount{}) && other.account != (switchAccount{}) && !s.account.matches(other.account) {
		return false
	}
	return s.hasAuth() && s.credentialName == other.credentialName && bytes.Equal(s.credential, other.credential)
}

func (s switchState) sameAccount(other switchState) bool {
	if s.provider != other.provider || s.authMethod != other.authMethod {
		return false
	}
	if s.selectedKey != "" || other.selectedKey != "" {
		return s.sameCredential(other)
	}
	if s.provider == "claude" {
		return s.claudeIdentity != nil && other.claudeIdentity != nil &&
			s.claudeIdentity.MatchesCredentials(s.credential) && other.claudeIdentity.MatchesCredentials(other.credential) &&
			identity.ClaudeSameAccount(&s.claudeIdentity.Identity, &other.claudeIdentity.Identity)
	}
	// OpenAI's subject identifies a person, not their selected workspace.
	// A workspace-scoped grant cannot match an unscoped snapshot by email.
	if s.provider == "codex" && (s.account.account != "" || other.account.account != "") &&
		(s.account.account == "" || other.account.account == "" || s.account.account != other.account.account) {
		return false
	}
	return !s.identityConflict && !other.identityConflict && s.credentialName != "" &&
		s.credentialName == other.credentialName && s.account.matches(other.account)
}

func (s switchState) checkUnchanged(fileSet AuthFileSet) error {
	current, err := readSwitchState(fileSet, "")
	if err != nil || !sameSwitchFiles(s.files, current.files) {
		return fmt.Errorf("live auth changed during switch; retry after the native CLI finishes updating it")
	}
	if s.expectedLive != nil {
		if err := s.expectedLive.checkCaptured(fileSet, current); err != nil {
			return err
		}
	}
	return checkClaudeCredentialIdentityAgreement(s, current)
}

func sameSwitchFiles(a, b map[string][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for name, data := range a {
		other, exists := b[name]
		if !exists || !bytes.Equal(data, other) {
			return false
		}
	}
	return true
}

// samePreservedSwitchFiles is used only after preserving a proven newer grant.
// Native Claude can rewrite its account label without retaining CAAM's verified
// fields. Compare that label in its normalized form while requiring every other
// captured value to be preserved. Concurrency guards still compare exact bytes.
func samePreservedSwitchFiles(live, saved switchState) bool {
	if sameSwitchFiles(live.files, saved.files) {
		return true
	}
	if live.provider != "claude" || !live.sameAccount(saved) || len(live.files) != len(saved.files) {
		return false
	}
	for name, data := range live.files {
		other, exists := saved.files[name]
		if !exists {
			return false
		}
		if bytes.Equal(data, other) {
			continue
		}
		if name != claudeSettingsFile {
			return false
		}
		normalizedLive, liveErr := claudeSnapshotSettings(data, live)
		normalizedSaved, savedErr := claudeSnapshotSettings(other, live)
		if liveErr != nil || savedErr != nil || !bytes.Equal(normalizedLive, normalizedSaved) {
			return false
		}
	}
	return true
}

// readSwitchState captures exact bytes without migrations or keychain mirrors.
func readSwitchState(fileSet AuthFileSet, profileDir string) (switchState, error) {
	return readSwitchStateLimited(fileSet, profileDir, 0)
}

// readSwitchStateLimited also bounds unattended discovery reads. A positive
// limit is enforced on the opened file, including growth after the size check.
func readSwitchStateLimited(fileSet AuthFileSet, profileDir string, maxFileBytes int64) (switchState, error) {
	state := switchState{files: make(map[string][]byte)}
	if profileDir == "" {
		if err := fileSet.checkNativeStore(); err != nil {
			return state, err
		}
	} else {
		for _, dir := range []string{filepath.Dir(profileDir), profileDir} {
			info, err := os.Lstat(dir)
			if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				return state, fmt.Errorf("saved auth directory is not a regular directory: %s", dir)
			}
		}
	}
	for _, spec := range fileSet.Files {
		name := filepath.Base(spec.Path)
		path := spec.Path
		if profileDir != "" {
			path = filepath.Join(profileDir, name)
		}
		info, err := os.Lstat(path)
		if os.IsNotExist(err) && profileDir != "" && fileSet.Tool == "gemini" && name == "oauth_creds.json" {
			path = filepath.Join(profileDir, "oauth_credentials.json")
			info, err = os.Lstat(path)
		}
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return state, fmt.Errorf("inspect auth file: %w", err)
		}
		if info.Mode()&os.ModeSymlink != 0 && profileDir == "" {
			info, err = os.Stat(path)
			if err != nil {
				return state, fmt.Errorf("inspect live auth link: %w", err)
			}
		}
		if !info.Mode().IsRegular() {
			return state, fmt.Errorf("auth source is not a regular file: %s", path)
		}
		limit := maxFileBytes
		if limit > 0 && isClaudeSettingsDocument(fileSet.Tool, spec.Path) {
			limit = MaxSettingsDocumentBytes
		}
		data, err := readSwitchSource(path, info, limit)
		if err != nil {
			return state, fmt.Errorf("read auth file: %w", err)
		}
		if _, exists := state.files[name]; exists {
			return state, fmt.Errorf("auth file set contains duplicate filename: %s", name)
		}
		state.files[name] = data
	}
	if profileDir == "" {
		state.nativeFiles = make(map[string][]byte, len(state.files))
		for name, data := range state.files {
			state.nativeFiles[name] = data
		}
		state.keychainCredentials = make(map[string][]byte)
	}
	if profileDir == "" && claudeKeychainPath(fileSet) != "" {
		data, err := keychain.ReadClaude()
		if err == nil {
			if maxFileBytes > 0 && int64(len(data)) > maxFileBytes {
				return state, fmt.Errorf("%w: Claude keychain credential exceeds discovery size limit", ErrInvalidCredentials)
			}
			state.files[claudeCredentialsFile] = data
			state.keychainCredentials[claudeCredentialsFile] = data
		} else if !errors.Is(err, keychain.ErrNoKeychain) && !errors.Is(err, keychain.ErrNotFound) {
			return state, fmt.Errorf("read outgoing Claude keychain: %w", err)
		}
	}
	if profileDir == "" && agyKeychainPath(fileSet) != "" {
		data, err := keychain.ReadAgy()
		if err == nil {
			if maxFileBytes > 0 && int64(len(data)) > maxFileBytes {
				return state, fmt.Errorf("%w: Antigravity keychain credential exceeds discovery size limit", ErrInvalidCredentials)
			}
			state.files[agyTokenFile] = data
			state.keychainCredentials[agyTokenFile] = data
		} else if !errors.Is(err, keychain.ErrNoKeychain) && !errors.Is(err, keychain.ErrNotFound) {
			return state, fmt.Errorf("read outgoing Antigravity keychain: %w", err)
		}
	}
	state.identify(fileSet)
	if fileSet.Tool == "claude" && state.credentialName == claudeCredentialsFile {
		path := claudeFileSetPath(fileSet, claudeCredentialsFile)
		if profileDir != "" {
			path = filepath.Join(profileDir, claudeCredentialsFile)
		}
		var binding *identity.ClaudeIdentityBinding
		var err error
		if profileDir != "" {
			binding, err = readStoredClaudeBinding(profileDir)
		} else {
			binding, err = identity.ReadClaudeIdentityBindingForCredentials(path, state.credential)
		}
		if err != nil {
			return state, fmt.Errorf("%w: read Claude identity binding: %w", ErrInvalidCredentials, err)
		}
		state.setClaudeIdentity(binding)
		if profileDir != "" && binding != nil && !binding.MatchesCredentials(state.credential) {
			// A named profile whose proof no longer covers its token pair must
			// not become active merely because the same substituted bytes are
			// now live. Mutation paths can reverify against the expected owner.
			state.identityConflict = true
		}
	}
	return state, nil
}

func readSwitchSource(path string, info os.FileInfo, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return os.ReadFile(path)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("%w: %s exceeds the %d MiB read limit", ErrInvalidCredentials, path, maxBytes>>20)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: %s exceeds the %d MiB read limit", ErrInvalidCredentials, path, maxBytes>>20)
	}
	return data, nil
}

func (s *switchState) identify(fileSet AuthFileSet) {
	s.provider = fileSet.Tool
	names := []string{"auth.json", "oauth_creds.json", "antigravity-oauth-token"}
	if fileSet.Tool == "claude" {
		names = []string{claudeCredentialsFile, "auth.json", "settings.json", claudeSettingsFile, "config.json"}
	} else if fileSet.Tool == "agy" {
		names = []string{"antigravity-oauth-token"}
	}
	for _, name := range names {
		data := s.files[name]
		if len(bytes.TrimSpace(data)) == 0 {
			continue
		}
		if fileSet.Tool == "claude" && name != claudeCredentialsFile && name != "auth.json" {
			if ok, _ := ClaudeCredentialMaterial(data, name); !ok {
				continue
			}
		}
		s.credentialName, s.credential = name, data
		break
	}
	if s.credentialName == "" && fileSet.Tool != "claude" {
		// Opaque provider formats can still be preserved and matched exactly;
		// they never qualify for a rotation-based named snapshot update.
		for _, required := range []bool{true, false} {
			for _, spec := range fileSet.Files {
				if data := s.files[filepath.Base(spec.Path)]; spec.Required == required && len(data) > 0 {
					s.credentialName, s.credential = filepath.Base(spec.Path), data
					break
				}
			}
			if s.credentialName != "" {
				break
			}
		}
	}
	// A selected key and its leftover OAuth cache are different grants. Keep
	// the exact artifact for recovery, but derive ownership solely from the key
	// and leave OAuth freshness unset so it cannot authorize a named overwrite.
	switch fileSet.Tool {
	case "codex":
		s.authMethod = "oauth"
		if data, present := s.files["auth.json"]; present {
			key, selected, err := CodexSelectedAPIKey(data)
			if err != nil {
				s.identityConflict = true
				return
			}
			if selected {
				s.authMethod = "api-key"
				s.selectedKey = hashBytes([]byte("codex:api-key:" + key))
				s.credentialName, s.credential, s.complete = "auth.json", data, true
				return
			}
		}
	case "gemini":
		s.authMethod = "oauth"
		selected, err := GeminiEffectiveAuthType(s.files["settings.json"], s.files[".env"])
		if err != nil {
			s.identityConflict = true
			return
		}
		switch selected {
		case "gemini-api-key":
			s.authMethod = "api-key"
			s.credentialName, s.credential = ".env", s.files[".env"]
			key, err := GeminiSelectedAPIKey(s.credential)
			if err != nil {
				s.identityConflict = true
				return
			}
			s.selectedKey = hashBytes([]byte("gemini:api-key:" + key))
			s.complete = true
			return
		case "vertex-ai":
			// The captured fileset has no ADC grant. Its OAuth cache cannot
			// identify or refresh the account selected by Vertex settings.
			s.authMethod = "vertex-ai"
			s.credentialName, s.credential = "settings.json", s.files["settings.json"]
			return
		}
		// Prefer the native OAuth cache. An unselected dotenv key or a
		// settings file containing only policy cannot identify an OAuth login.
		if cache, present := s.files["oauth_creds.json"]; present {
			s.credentialName, s.credential = "oauth_creds.json", cache
		} else {
			settings := s.files["settings.json"]
			material, err := discoveryMaterial("gemini", "settings.json", settings)
			if err != nil {
				s.identityConflict = true
				return
			}
			if len(material) == 0 || (selected == "oauth-personal" && validateGeminiSelectionOAuth(settings) != nil) {
				s.credentialName, s.credential = "", nil
				return
			}
			s.credentialName, s.credential = "settings.json", settings
		}
	}
	var root map[string]interface{}
	if json.Unmarshal(s.credential, &root) != nil || root == nil {
		return
	}
	entry := root
	switch fileSet.Tool {
	case "claude":
		if s.credentialName != claudeCredentialsFile {
			return
		}
		entry, _ = root["claudeAiOauth"].(map[string]interface{})
		var identityOK bool
		s.account, identityOK = claudeSwitchAccount(entry, nil)
		s.identityConflict = !identityOK
		s.complete = jsonString(entry, "accessToken") != "" && jsonString(entry, "refreshToken") != ""
		s.freshness = switchExpiry(entry["expiresAt"], true)
		return
	case "codex":
		if nested, ok := root["tokens"].(map[string]interface{}); ok {
			entry = nested
		}
		credential, err := ParseCodexCredential(s.credential)
		if err != nil {
			s.identityConflict = true
			return
		}
		s.account = switchAccount{account: credential.AccountID}
		for _, name := range []string{"id_token", "idToken", "access_token", "accessToken", "token"} {
			if account, ok := switchJWTAccount(jsonString(entry, name)); ok {
				var consistent bool
				s.account, consistent = mergeSwitchAccount(s.account, account)
				if !consistent {
					s.identityConflict = true
					return
				}
			}
		}
		s.complete = jsonString(entry, "access_token") != "" && jsonString(entry, "refresh_token") != ""
		s.freshness, _ = codexFreshness(s.credential)
		return
	case "grok":
		if jsonString(entry, "access_token") == "" {
			entry = nil
			for _, value := range root {
				candidate, ok := value.(map[string]interface{})
				if !ok || jsonString(candidate, "access_token") == "" {
					continue
				}
				if entry != nil {
					return // Multiple grants have no single proven owner.
				}
				entry = candidate
			}
		}
		s.account = switchAccount{account: jsonString(entry, "user_id"), email: jsonString(entry, "email")}
		s.complete = jsonString(entry, "access_token") != "" && jsonString(entry, "refresh_token") != ""
		s.freshness = switchExpiry(entry["expires_at"], false)
		return
	case "agy":
		grant, email, conflict := agyGrant(root)
		if conflict {
			s.identityConflict = true
			return
		}
		if grant == nil {
			return
		}
		s.account = switchAccount{email: email}
		access := agyAccessString(grant)
		if account, ok := switchJWTAccount(access); ok {
			account.email = strings.TrimSpace(account.email)
			account.account = strings.TrimSpace(account.account)
			account.subject = strings.TrimSpace(account.subject)
			// The named mailbox owns this grant. A JWT with a different email
			// still conflicts. A JWT with no email must not donate its account
			// id or subject, or a later rotation looks like another account.
			if email != "" && !strings.EqualFold(account.email, email) {
				if account.email != "" {
					s.identityConflict = true
					return
				}
			} else {
				var consistent bool
				s.account, consistent = mergeSwitchAccount(s.account, account)
				if !consistent {
					s.identityConflict = true
					return
				}
			}
		}
		refresh := strings.TrimSpace(jsonString(grant, "refresh_token"))
		if refresh == "" {
			refresh = strings.TrimSpace(jsonString(grant, "refreshToken"))
		}
		s.complete = access != "" && refresh != ""
		s.freshness = switchExpiry(grant["expiry"], false)
		if s.freshness.IsZero() {
			s.freshness = switchExpiry(grant["expires_at"], false)
		}
		return
	case "gemini":
		if s.credentialName != "oauth_creds.json" {
			return
		}
		s.account, _ = switchJWTAccount(jsonString(entry, "id_token"))
		s.complete = jsonString(entry, "access_token") != "" && jsonString(entry, "refresh_token") != ""
		s.freshness = switchExpiry(entry["expiry_date"], true)
	}
}

func mergeSwitchAccount(a, b switchAccount) (switchAccount, bool) {
	if (a.account != "" && b.account != "" && a.account != b.account) ||
		(a.subject != "" && b.subject != "" && a.subject != b.subject) ||
		(a.email != "" && b.email != "" && !strings.EqualFold(a.email, b.email)) {
		return switchAccount{}, false
	}
	if a.account == "" {
		a.account = b.account
	}
	if a.subject == "" {
		a.subject = b.subject
	}
	if a.email == "" {
		a.email = b.email
	}
	return a, true
}

// Claude's paired settings and embedded token metadata must agree before
// either may identify the owner of a rotated opaque credential.
func claudeSwitchAccount(oauth map[string]interface{}, paired []string) (switchAccount, bool) {
	var account switchAccount
	for _, key := range []string{"accountId", "email"} {
		if value, exists := oauth[key]; exists {
			if _, ok := value.(string); !ok {
				return switchAccount{}, false
			}
		}
	}
	account.account, account.email = jsonString(oauth, "accountId"), jsonString(oauth, "email")
	for _, key := range paired {
		var other switchAccount
		if value, ok := strings.CutPrefix(key, "uuid:"); ok {
			other.account = value
		} else if value, ok := strings.CutPrefix(key, "email:"); ok {
			other.email = value
		}
		var consistent bool
		account, consistent = mergeSwitchAccount(account, other)
		if !consistent {
			return switchAccount{}, false
		}
	}
	return account, true
}

func switchJWTAccount(token string) (switchAccount, bool) {
	var account switchAccount
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return account, false
	}
	data, err := decodeBase64Segment(parts[1])
	if err != nil {
		return account, false
	}
	var claims map[string]interface{}
	if json.Unmarshal(data, &claims) != nil || claims == nil {
		return account, false
	}
	account.subject, account.email = jsonString(claims, "sub"), jsonString(claims, "email")
	account.account = jsonString(claims, "account_id")
	if nested, ok := claims["https://api.openai.com/auth"].(map[string]interface{}); ok {
		if id := jsonString(nested, "chatgpt_account_id"); id != "" {
			account.account = id
		}
	}
	if account.email == "" {
		if nested, ok := claims["https://api.openai.com/profile"].(map[string]interface{}); ok {
			account.email = jsonString(nested, "email")
		}
	}
	return account, account.account != "" || account.subject != "" || account.email != ""
}

func switchExpiry(raw interface{}, milliseconds bool) time.Time {
	if value, ok := raw.(string); ok {
		parsed, _ := time.Parse(time.RFC3339Nano, value)
		return parsed
	}
	value, ok := raw.(float64)
	if !ok || math.IsNaN(value) || math.IsInf(value, 0) || value <= 0 || value >= float64(1<<63-1) || math.Trunc(value) != value {
		return time.Time{}
	}
	if milliseconds {
		return time.UnixMilli(int64(value))
	}
	return time.Unix(int64(value), 0)
}

func (v *Vault) switchOwner(fileSet AuthFileSet, live switchState) (string, *switchState, error) {
	return v.switchOwnerLimited(fileSet, live, 0)
}

func (v *Vault) switchOwnerLimited(fileSet AuthFileSet, live switchState, maxFileBytes int64) (string, *switchState, error) {
	profiles, err := v.List(fileSet.Tool)
	if err != nil {
		return "", nil, err
	}
	// Prefer exact credentials over an identity-only match, and named profiles
	// over safety artifacts. Scan all Claude matches: neither alphabetical
	// order nor a copied token can resolve contradictory ownership proofs.
	sort.SliceStable(profiles, func(i, j int) bool { return !IsSystemProfile(profiles[i]) && IsSystemProfile(profiles[j]) })
	modernClaude := fileSet.Tool == "claude" && live.credentialName == claudeCredentialsFile
	legacyClaude := fileSet.Tool == "claude" && live.credentialName == claudeSettingsFile
	var exactOwner string
	var exactSaved *switchState
	exactAmbiguous := false
	exactBinding := live.claudeIdentity
	var owner string
	var saved *switchState
	var systemOwner string
	var systemSaved *switchState
	var systemIdentityOwner string
	var systemIdentitySaved *switchState
	ambiguous := false
	for _, name := range profiles {
		dir, err := v.safeProfileDir(fileSet.Tool, name)
		if err != nil {
			continue
		}
		candidate, err := readSwitchStateLimited(fileSet, dir, maxFileBytes)
		if err != nil {
			// Reading an optional artifact or parsing identity can fail after
			// the primary credential was captured, even before identify ran.
			// Do not hide contradictory or malformed ownership for this exact
			// token behind another valid copy. Unrelated broken profiles do not
			// prevent selection of a separate account.
			if modernClaude {
				liveFingerprint, liveErr := identity.ClaudeCredentialFingerprint(live.credential)
				savedFingerprint, savedErr := identity.ClaudeCredentialFingerprint(candidate.files[claudeCredentialsFile])
				if liveErr == nil && savedErr == nil && liveFingerprint == savedFingerprint {
					return "", nil, fmt.Errorf("%w: current Claude credentials have invalid or conflicting saved identity metadata", ErrInvalidCredentials)
				}
			}
			continue
		}
		if live.sameCredential(candidate) {
			if modernClaude && candidate.claudeIdentity != nil {
				if exactBinding != nil && !identity.ClaudeSameAccount(&exactBinding.Identity, &candidate.claudeIdentity.Identity) {
					return "", nil, fmt.Errorf("%w: current Claude credentials have conflicting verified account or organization bindings", ErrInvalidCredentials)
				}
				exactBinding = candidate.claudeIdentity
			}
			if !IsSystemProfile(name) {
				if !modernClaude && !legacyClaude && fileSet.Tool != "gemini" {
					return name, &candidate, nil
				}
				if exactOwner != "" {
					exactAmbiguous = true
				} else {
					exactOwner, exactSaved = name, &candidate
				}
			}
			if IsSystemProfile(name) && systemOwner == "" {
				systemOwner, systemSaved = name, &candidate
			}
		}
		if !IsSystemProfile(name) && live.sameAccount(candidate) {
			if owner != "" {
				ambiguous = true
			}
			owner, saved = name, &candidate
		}
		if IsSystemProfile(name) && systemIdentityOwner == "" && live.sameAccount(candidate) {
			systemIdentityOwner, systemIdentitySaved = name, &candidate
		}
	}
	finish := func(name string, saved *switchState) (string, *switchState, error) {
		if (modernClaude || legacyClaude || fileSet.Tool == "gemini") && saved != nil {
			dir, err := v.safeProfileDir(fileSet.Tool, name)
			if err != nil {
				return "", nil, err
			}
			current, err := readSwitchStateLimited(fileSet, dir, maxFileBytes)
			if fileSet.Tool == "gemini" {
				if err != nil || !saved.sameCredential(current) {
					return "", nil, fmt.Errorf("saved Gemini credential changed during profile selection; retry")
				}
			} else if err != nil || !sameClaudeSelectionIdentity(*saved, current) {
				return "", nil, fmt.Errorf("saved Claude credentials or verified identity changed during profile selection; retry")
			}
		}
		return name, saved, nil
	}
	if exactAmbiguous {
		return "", nil, nil
	}
	if exactOwner != "" {
		return finish(exactOwner, exactSaved)
	}
	if ambiguous {
		return finish(systemOwner, systemSaved)
	}
	if owner == "" {
		if systemOwner == "" {
			return finish(systemIdentityOwner, systemIdentitySaved)
		}
		return finish(systemOwner, systemSaved)
	}
	return finish(owner, saved)
}

// saveSwitchRecovery writes the bytes already inspected, not a second backup
// read that could capture a different account. Exclusive directory creation
// ensures even two switches within a single clock tick cannot overwrite a
// safety artifact. Partial failures retain their bytes and stop activation.
func (v *Vault) saveSwitchRecovery(fileSet AuthFileSet, state switchState, name string) (string, error) {
	toolDir, err := v.safeToolDir(fileSet.Tool)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(toolDir, 0700); err != nil {
		return "", err
	}
	info, err := os.Lstat(toolDir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("recovery directory is not a regular directory")
	}
	if name == "" {
		var suffix [8]byte
		if _, err := rand.Read(suffix[:]); err != nil {
			return "", err
		}
		name = "_backup_" + time.Now().Format("20060102_150405.000000000") + "_" + hex.EncodeToString(suffix[:])
	}
	dir, err := v.safeProfileDir(fileSet.Tool, name)
	if err != nil {
		return "", err
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return "", fmt.Errorf("create immutable recovery snapshot: %w", err)
	}
	var paths []string
	for _, spec := range fileSet.Files {
		filename := filepath.Base(spec.Path)
		data, exists := state.files[filename]
		if !exists {
			continue
		}
		if fileSet.Tool == "claude" && filename == claudeSettingsFile {
			data, err = claudeSnapshotSettings(data, state)
			if err != nil {
				return "", err
			}
		}
		if isClaudeDesktopConfig(fileSet.Tool, spec.Path) {
			var root map[string]json.RawMessage
			if err := json.Unmarshal(data, &root); err != nil {
				return "", fmt.Errorf("parse outgoing desktop auth: %w", err)
			}
			fields := make(map[string]json.RawMessage)
			for _, key := range claudeDesktopTokenKeys {
				if value, ok := root[key]; ok {
					fields[key] = value
				}
			}
			if len(fields) == 0 {
				continue
			}
			data, err = json.Marshal(fields)
			if err != nil {
				return "", err
			}
		}
		if err := writeSwitchFile(filepath.Join(dir, filename), data, true); err != nil {
			return "", err
		}
		paths = append(paths, spec.Path)
	}
	createdBy := "auto"
	if name == originalProfileName {
		createdBy = "first-activate"
	}
	meta := map[string]interface{}{
		"tool": fileSet.Tool, "profile": name, "type": "system", "created_by": createdBy,
		"backed_up_at": time.Now().Format(time.RFC3339Nano), "files": len(paths), "original_paths": paths,
	}
	if fileSet.Tool == "claude" {
		addClaudeIdentityMetadata(meta, state.claudeIdentity)
	}
	data, err := json.Marshal(meta)
	if err != nil {
		return "", err
	}
	if err := writeSwitchFile(filepath.Join(dir, "meta.json"), data, true); err != nil {
		return "", err
	}
	return name, nil
}

func writeSwitchFile(path string, data []byte, exclusive bool) error {
	return writeSwitchFileWithGuard(path, data, exclusive, nil)
}

// The guard runs after writing and syncing the private temporary file, as close
// as possible to publication. Native writers still do not share our lock: the
// final comparison and rename cannot be made atomic with those processes.
func writeSwitchFileWithGuard(path string, data []byte, exclusive bool, guard func() error) error {
	var file *os.File
	var err error
	if exclusive {
		file, err = os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	} else {
		file, err = os.CreateTemp(filepath.Dir(path), ".caam-switch-*")
	}
	if err != nil {
		return err
	}
	if !exclusive {
		defer os.Remove(file.Name())
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if !exclusive {
		if guard != nil {
			if err := guard(); err != nil {
				return err
			}
		}
		return os.Rename(file.Name(), path)
	}
	return nil
}
