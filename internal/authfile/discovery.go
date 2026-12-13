package authfile

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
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
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/claudesettings"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/codexconfig"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
)

// MaxDiscoveryFileBytes bounds unattended reads of each native auth artifact.
// Watchers use the same limit while fingerprinting file changes.
const MaxDiscoveryFileBytes int64 = 16 << 20

// CodexOAuthClientID identifies the native OAuth renewal client. Refresh and
// admission share it so both address the same persistent consumed-token receipt.
const CodexOAuthClientID = "app_EMoamEEZ73f0CkXaXp7hrann"

// MaxSettingsDocumentBytes bounds reads of Claude's settings and state
// documents (~/.claude.json, settings.json). ~/.claude.json keeps per-project
// state and grows with use; the credential limit above refused large but valid
// ones in backup, add and run (#120). Credential artifacts keep the 16 MiB cap.
const MaxSettingsDocumentBytes int64 = 256 << 20

// CredentialFileSizeLimit returns the native artifact limit used by discovery
// and profile import. Only Claude's mixed settings/state documents receive the
// larger allowance; token files and other providers retain the credential cap.
// Executable helpers always use MaxDiscoveryFileBytes, regardless of name.
func CredentialFileSizeLimit(tool, filename string) int64 {
	if isClaudeSettingsDocument(tool, filename) {
		return MaxSettingsDocumentBytes
	}
	return MaxDiscoveryFileBytes
}

// ValidateCredentialData checks the credential material in one native auth
// artifact without reading or modifying its source. Callers that import a
// complete bundle must also validate the provider's selected runtime layout.
func ValidateCredentialData(tool, filename string, data []byte) error {
	if int64(len(data)) > CredentialFileSizeLimit(tool, filename) {
		return fmt.Errorf("%w: credential file exceeds size limit", ErrInvalidCredentials)
	}
	material, err := discoveryMaterial(tool, filepath.Base(filename), data)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrInvalidCredentials, err)
	}
	if len(material) == 0 {
		return ErrNoCredentials
	}
	return nil
}

// ErrUnsupportedCodexAuthMode identifies a native auth method that caam cannot
// validate or launch as an OAuth or API-key profile.
var ErrUnsupportedCodexAuthMode = errors.New("unsupported Codex auth_mode")

// CodexCredential describes the selected native login after structural checks.
// Mode is "oauth" or "api-key"; unused native credential slots are ignored.
type CodexCredential struct {
	Mode         string
	APIKey       string
	AccessToken  string
	RefreshToken string
	AccountID    string
	// Subject is an offline token claim, not verified ownership evidence.
	Subject   string
	ExpiresAt time.Time
	// AccessExpiresAt belongs to the selected access token, never an ignored
	// root or ID-token sibling. Its JWT deadline takes precedence when known.
	AccessExpiresAt time.Time
	HasRefresh      bool
}

// ParseCodexCredential checks one captured native credential without changing
// it or contacting the provider. It is shared by isolated validation and saved
// account selection so nullable slots, aliases, and mode precedence agree.
func ParseCodexCredential(data []byte) (CodexCredential, error) {
	var result CodexCredential
	if int64(len(data)) > MaxDiscoveryFileBytes {
		return result, fmt.Errorf("Codex credential exceeds %d bytes", MaxDiscoveryFileBytes)
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(data, &root); err != nil || root == nil {
		return result, fmt.Errorf("expected a JSON object")
	}
	// An explicitly selected API key is independent of unused OAuth fields.
	// A stale token or malformed leftover OAuth slot must not invalidate it.
	selectedKey, selected, err := CodexSelectedAPIKey(data)
	if err != nil {
		return result, err
	}
	if selected {
		return CodexCredential{Mode: "api-key", APIKey: selectedKey}, nil
	}
	apiKey, err := codexCredentialAliases(root, true, "OPENAI_API_KEY", "api_key", "apiKey")
	if err != nil {
		return result, err
	}
	authMode, err := codexCredentialAliases(root, true, "auth_mode")
	if err != nil {
		return result, err
	}
	if raw, exists := root["last_refresh"]; exists && strings.TrimSpace(string(raw)) != "null" {
		var stamp string
		if json.Unmarshal(raw, &stamp) != nil {
			return result, fmt.Errorf("last_refresh must be a timestamp")
		}
		if _, err := time.Parse(time.RFC3339Nano, stamp); err != nil {
			return result, fmt.Errorf("last_refresh must be a timestamp")
		}
	}
	entry := root
	if raw, exists := root["tokens"]; exists && strings.TrimSpace(string(raw)) != "null" {
		var tokens map[string]json.RawMessage
		if err := json.Unmarshal(raw, &tokens); err != nil || tokens == nil {
			return result, fmt.Errorf("tokens must be an object")
		}
		entry = tokens
	}
	access, err := codexCredentialAliases(entry, false, "access_token", "accessToken", "token")
	if err != nil {
		return result, err
	}
	refresh, err := codexCredentialAliases(entry, false, "refresh_token", "refreshToken")
	if err != nil {
		return result, err
	}
	for _, key := range []string{"refresh_token", "refreshToken"} {
		if _, exists := entry[key]; exists && refresh == "" {
			return result, fmt.Errorf("refresh credential is empty")
		}
	}
	if refresh != "" && access == "" {
		return result, fmt.Errorf("access credential is missing")
	}
	if _, nested := root["tokens"]; nested {
		flatAccess, err := codexCredentialAliases(root, false, "access_token", "accessToken", "token")
		if err != nil {
			return result, err
		}
		flatRefresh, err := codexCredentialAliases(root, false, "refresh_token", "refreshToken")
		if err != nil {
			return result, err
		}
		if (flatAccess != "" && flatAccess != access) || (flatRefresh != "" && flatRefresh != refresh) {
			return result, fmt.Errorf("flat and nested credentials conflict")
		}
	}
	// Native nested credentials own their identity. Root identity fields can
	// be stale mirrors from a previous login and do not select its workspace.
	if _, err := codexCredentialAliases(entry, true, "id_token", "idToken"); err != nil {
		return result, err
	}
	result.AccountID, err = codexCredentialAliases(entry, true, "account_id", "accountId")
	if err != nil {
		return result, err
	}
	switch strings.ToLower(authMode) {
	case "apikey", "api-key":
		if apiKey == "" {
			return result, fmt.Errorf("API-key auth mode has no API key")
		}
		result.Mode = "api-key"
	case "chatgpt", "oauth", "chatgptauthtokens":
		if access == "" {
			return result, fmt.Errorf("ChatGPT auth mode has no access token")
		}
		result.Mode = "oauth"
	case "":
		if access != "" && apiKey != "" {
			return result, fmt.Errorf("multiple authentication methods require an auth_mode")
		}
		if access != "" {
			result.Mode = "oauth"
		} else if apiKey != "" {
			result.Mode = "api-key"
		} else {
			return result, fmt.Errorf("credential has no access token or API key")
		}
	default:
		return result, ErrUnsupportedCodexAuthMode
	}
	if result.Mode == "api-key" {
		result.APIKey = apiKey
		return result, nil
	}
	result.AccessToken = access
	// Explicit workspace identifiers and token claims within the selected
	// grant must agree; never combine them with an ignored sibling's subject.
	account := switchAccount{account: result.AccountID}
	for _, key := range []string{"access_token", "accessToken", "token", "id_token", "idToken"} {
		var token string
		_ = json.Unmarshal(entry[key], &token)
		if claims, ok := switchJWTAccount(token); ok {
			var consistent bool
			account, consistent = mergeSwitchAccount(account, claims)
			if !consistent {
				return result, fmt.Errorf("credential account identities conflict")
			}
		}
	}
	result.AccountID = account.account
	result.Subject = account.subject
	result.RefreshToken = refresh
	result.HasRefresh = refresh != ""
	for index, obj := range []map[string]json.RawMessage{root, entry} {
		for _, key := range []string{"expires_at", "expiresAt", "expires"} {
			if raw, exists := obj[key]; exists {
				var value any
				if err := json.Unmarshal(raw, &value); err != nil {
					return result, fmt.Errorf("credential expiry is malformed")
				}
				var expiry time.Time
				switch v := value.(type) {
				case string:
					expiry, _ = parseCodexExpiryTime(v)
				case float64:
					expiry = parseCodexUnixTime(v)
				}
				if expiry.IsZero() || expiry.Year() < 1970 || expiry.Year() > 9999 {
					return result, fmt.Errorf("credential expiry is malformed")
				}
				if !result.ExpiresAt.IsZero() && !result.ExpiresAt.Equal(expiry) {
					return result, fmt.Errorf("credential expiry fields conflict")
				}
				result.ExpiresAt = expiry
				if index == 1 {
					result.AccessExpiresAt = expiry
				}
			}
		}
	}
	if id, err := identity.ExtractFromJWT(access); err == nil {
		if result.ExpiresAt.IsZero() {
			result.ExpiresAt = id.ExpiresAt
		}
		if !id.ExpiresAt.IsZero() {
			result.AccessExpiresAt = time.Time{}
			if id.ExpiresAt.Year() >= 1970 && id.ExpiresAt.Year() <= 9999 {
				result.AccessExpiresAt = id.ExpiresAt
			}
		} else {
			// The shared JWT reader reports both missing and malformed exp
			// as zero. A present unusable claim must not borrow a later hint.
			parts := strings.Split(access, ".")
			payload, err := decodeBase64Segment(parts[1]) // The reader checked three parts.
			var claims map[string]json.RawMessage
			if err != nil || json.Unmarshal(payload, &claims) != nil || claims == nil {
				result.AccessExpiresAt = time.Time{}
			} else if _, present := claims["exp"]; present {
				result.AccessExpiresAt = time.Time{}
			}
		}
	}
	return result, nil
}

func codexCredentialAliases(obj map[string]json.RawMessage, allowNull bool, keys ...string) (string, error) {
	var selected string
	for _, key := range keys {
		raw, exists := obj[key]
		if !exists {
			continue
		}
		if strings.TrimSpace(string(raw)) == "null" {
			if allowNull {
				continue
			}
			return "", fmt.Errorf("%s must be a string", key)
		}
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return "", fmt.Errorf("%s must be a string", key)
		}
		value = strings.TrimSpace(value)
		if selected != "" && value != "" && selected != value {
			return "", fmt.Errorf("credential aliases conflict")
		}
		if value != "" {
			selected = value
		}
	}
	return selected, nil
}

func parseCodexExpiryTime(s string) (time.Time, error) {
	formats := []string{
		time.RFC3339,
		time.RFC3339Nano,
		"2006-01-02T15:04:05Z",
		"2006-01-02T15:04:05-07:00",
	}
	for _, format := range formats {
		if t, err := time.Parse(format, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("cannot parse time: %s", s)
}

func parseCodexUnixTime(f float64) time.Time {
	if math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 || f >= float64(math.MaxInt64) || math.Trunc(f) != f {
		return time.Time{}
	}
	// Unix timestamps are absolute. Keep their year bounds independent of the
	// machine's local zone, including timestamps near the beginning of 1970.
	if f > 1e12 {
		return time.UnixMilli(int64(f)).UTC()
	}
	return time.Unix(int64(f), 0).UTC()
}

// ValidateProfileForSelection checks the captured native authentication that a
// selected account would restore. A profile directory or cached health entry
// alone is not a login. The read is bounded and offline: it never migrates
// snapshots, consults the live keychain, runs helpers, or renews tokens.
// Expired renewable grants and opaque credentials remain valid local sources;
// expiry and provider rejection are separate selection constraints.
func (v *Vault) ValidateProfileForSelection(fileSet AuthFileSet, profile string) error {
	dir, err := v.safeProfileDir(fileSet.Tool, profile)
	if err != nil {
		return err
	}
	state, err := readSwitchStateLimited(fileSet, dir, MaxDiscoveryFileBytes)
	if err != nil {
		return fmt.Errorf("%w: read saved %s authentication: %v", ErrInvalidCredentials, fileSet.Tool, err)
	}
	if err := validateSelectionState(fileSet, state); err != nil {
		return err
	}
	return v.checkSelectedRenewalState(state)
}

// CheckSelectedRenewal checks immutable, caller-captured native files for local
// consumed-token evidence. Callers own source bounds, generation/registration
// checks and the child environment that selects these files. Missing credential
// material carries no renewal evidence and is allowed for an initial login;
// ordinary selection must validate source completeness separately.
func (v *Vault) CheckSelectedRenewal(tool string, files map[string][]byte) error {
	state := switchState{files: files}
	state.identify(AuthFileSet{Tool: tool})
	return v.checkSelectedRenewalState(state)
}

// checkSelectedRenewalState applies local consumption evidence to the captured
// source that will actually execute. Unused OAuth caches cannot disable a
// selected API key or an external Vertex grant. An ordinary native Gemini cache
// without a client ID cannot be attributed to an ADC renewal receipt.
func (v *Vault) checkSelectedRenewalState(state switchState) error {
	if (state.provider == "codex" || state.provider == "gemini") && state.identityConflict {
		return fmt.Errorf("selected renewal identity is conflicting")
	}
	if state.selectedKey != "" || state.authMethod == "api-key" || state.authMethod == "vertex-ai" {
		return nil
	}
	var clientID, token string
	switch state.provider {
	case "codex":
		if len(bytes.TrimSpace(state.credential)) == 0 {
			return nil
		}
		grant, err := ParseCodexCredential(state.credential)
		if err != nil {
			return fmt.Errorf("inspect selected renewal identity: %w", err)
		}
		if grant.Mode != "oauth" || grant.RefreshToken == "" {
			return nil
		}
		clientID, token = CodexOAuthClientID, grant.RefreshToken
	case "gemini":
		if len(state.credential) == 0 {
			return nil
		}
		fields, err := discoveryObject(state.credential)
		if err != nil {
			return fmt.Errorf("inspect selected renewal identity: invalid Gemini credential")
		}
		// ADC renewal sends client_id verbatim. Do not trim it here: even an
		// accepted identifier with surrounding spaces has an existing receipt
		// under those exact bytes. Secret changes do not affect that identity.
		if raw := bytes.TrimSpace(fields["client_id"]); len(raw) > 0 && !bytes.Equal(raw, []byte("null")) {
			err = json.Unmarshal(raw, &clientID)
		}
		if err != nil {
			return fmt.Errorf("inspect selected renewal identity: invalid Gemini client")
		}
		token, err = codexCredentialAliases(fields, false, "refresh_token", "refreshToken")
		if err != nil {
			return fmt.Errorf("inspect selected renewal identity: conflicting Gemini renewal credentials")
		}
		if strings.TrimSpace(clientID) == "" || token == "" {
			return nil
		}
	default:
		return nil
	}
	return v.CheckRenewalReceipt(state.provider, clientID, token)
}

// validateSelectionState checks the captured generation so callers can derive
// an account observation without rereading a potentially replaced profile.
func validateSelectionState(fileSet AuthFileSet, state switchState) error {
	if state.identityConflict {
		return fmt.Errorf("%w: saved %s authentication selection or identity conflicts", ErrInvalidCredentials, fileSet.Tool)
	}
	if state.selectedKey != "" {
		// Native selection was checked while reading the snapshot. An unused
		// OAuth cache cannot invalidate the selected API key.
		return nil
	}
	switch fileSet.Tool {
	case "codex":
		_, err := ParseCodexCredential(state.files["auth.json"])
		return err
	case "claude":
		// Match the native restore contract, including legacy/helper modes
		// and access tokens with a blank optional refresh token. Import's
		// stricter complete-grant rules must not replace expiry eligibility.
		hasCredential := false
		for _, spec := range fileSet.Files {
			name := filepath.Base(spec.Path)
			data, present := state.files[name]
			if !present {
				continue
			}
			hasAuth, err := ClaudeCredentialMaterial(data, name)
			if err != nil {
				return fmt.Errorf("%w: saved Claude %s: %v", ErrInvalidCredentials, name, err)
			}
			if !hasAuth && (name == claudeCredentialsFile || name == "auth.json") {
				return fmt.Errorf("%w: saved Claude %s contains no access credential", ErrNoCredentials, name)
			}
			hasCredential = hasCredential || hasAuth
		}
		if !hasCredential {
			return ErrNoCredentials
		}
		return nil
	case "cursor":
		// The native metadata fallback is supported only when auth.json is
		// absent. A malformed primary must not revive the ignored login.
		if data, present := state.files["auth.json"]; present {
			return ValidateCredentialData("cursor", "auth.json", data)
		}
		hasAuth, err := CursorConfigAuthInfo(state.files["cli-config.json"])
		if err != nil {
			return fmt.Errorf("%w: invalid saved Cursor authentication", ErrInvalidCredentials)
		}
		if !hasAuth {
			return ErrNoCredentials
		}
		return nil
	case "gemini":
		if state.authMethod == "vertex-ai" {
			// Ambient ADC is not part of this saved account. Its old OAuth
			// cache cannot make this selected method restorable.
			return fmt.Errorf("%w: selected Vertex ADC is outside the saved file set", ErrNoCredentials)
		}
		if data, present := state.files["oauth_creds.json"]; present {
			// The native OAuth cache is authoritative even when malformed;
			// never borrow a superseded grant from settings or .env.
			return validateGeminiSelectionOAuth(data)
		}
		selected, err := GeminiEffectiveAuthType(state.files["settings.json"], state.files[".env"])
		if err != nil {
			return fmt.Errorf("%w: invalid saved Gemini authentication selection", ErrInvalidCredentials)
		}
		if selected == "oauth-personal" {
			// Settings-only OAuth profiles predate the separate cache. An
			// API key in settings or .env cannot satisfy an OAuth choice.
			return validateGeminiSelectionOAuth(state.files["settings.json"])
		}
		if fields, err := discoveryObject(state.files["settings.json"]); err == nil &&
			discoveryHasFields(fields, "access_token", "accessToken", "refresh_token", "refreshToken") {
			return validateGeminiSelectionOAuth(state.files["settings.json"])
		}
	}
	_, err := inspectDiscovery(fileSet, state)
	return err
}

// validateGeminiSelectionOAuth checks the chosen OAuth source without borrowing
// API keys. Empty optional refresh slots do not invalidate an access token;
// health decides whether that token can still launch or needs another login.
func validateGeminiSelectionOAuth(data []byte) error {
	fields, err := discoveryObject(data)
	if err != nil {
		return fmt.Errorf("%w: invalid saved Gemini OAuth source", ErrInvalidCredentials)
	}
	if completeGeminiRefreshGrant(fields) {
		return nil
	}
	for _, key := range []string{"refresh_token", "refreshToken"} {
		if raw, present := fields[key]; present {
			var value string
			if json.Unmarshal(raw, &value) == nil && strings.TrimSpace(value) == "" && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
				delete(fields, key)
			}
		}
	}
	hasAuth, err := discoveryGrant(fields, []string{"access_token", "accessToken"}, []string{"refresh_token", "refreshToken"}, nil)
	if err != nil {
		return fmt.Errorf("%w: invalid saved Gemini OAuth grant: %v", ErrInvalidCredentials, err)
	}
	if !hasAuth {
		return fmt.Errorf("%w: saved Gemini OAuth source has no access credential", ErrNoCredentials)
	}
	return nil
}

func completeGeminiRefreshGrant(fields map[string]json.RawMessage) bool {
	for _, key := range []string{"access_token", "accessToken"} {
		if _, present := fields[key]; present {
			return false
		}
	}
	for _, key := range []string{"client_id", "client_secret", "refresh_token"} {
		var value string
		if json.Unmarshal(fields[key], &value) != nil || strings.TrimSpace(value) == "" {
			return false
		}
	}
	return true
}

// ReadAuthJSON captures and checks a single-file native login. An explicit
// import source may have any name; the provider consumes it as auth.json.
func ReadAuthJSON(tool, path string) ([]byte, error) {
	source, err := readIsolatedSourceFile(path, true, CredentialFileSizeLimit(tool, "auth.json"))
	if err != nil {
		return nil, err
	}
	if err := ValidateCredentialData(tool, "auth.json", source.data); err != nil {
		return nil, err
	}
	return source.data, nil
}

// ImportAuthJSON publishes the captured bytes at the provider's canonical
// filename, using a private temporary file in the destination directory.
func ImportAuthJSON(ctx context.Context, tool, sourcePath, targetDir string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	data, err := ReadAuthJSON(tool, sourcePath)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(targetDir, 0700); err != nil {
		return nil, err
	}
	path := filepath.Join(targetDir, "auth.json")
	if err := writeSwitchFile(path, data, false); err != nil {
		return nil, err
	}
	return []string{path}, nil
}

// DiscoveryResult describes a native login captured without changing live
// files. Identity is extracted from the credential bytes that were saved;
// profile names and unrelated settings are never proof of account ownership.
type DiscoveryResult struct {
	Profile   string             `json:"profile"`
	Identity  *identity.Identity `json:"identity,omitempty"`
	Created   bool               `json:"created,omitempty"`
	Updated   bool               `json:"updated,omitempty"`
	Unchanged bool               `json:"unchanged,omitempty"`
	KeptNewer bool               `json:"kept_newer,omitempty"`
	Warnings  []string           `json:"warnings,omitempty"`
}

type discoverySnapshot struct {
	state           switchState
	material        map[string][]byte
	identity        *identity.Identity
	observedAccount switchAccount
}

// CaptureDiscovery saves a complete native authentication source, or a proven
// newer rotation of an existing source. It does not mirror keychains, execute
// helpers, refresh tokens, or change native files. Missing identity is normal:
// an unproven login receives its own user profile instead of replacing another
// account whose label happens to match. Absent credentials return
// ErrNoCredentials; present malformed or incomplete credentials return
// ErrInvalidCredentials and leave the vault untouched.
func (v *Vault) CaptureDiscovery(fileSet AuthFileSet) (*DiscoveryResult, error) {
	switchMu.Lock()
	defer switchMu.Unlock()

	if err := checkDiscoveryStore(fileSet); err != nil {
		return nil, err
	}
	liveState, err := readSwitchStateLimited(fileSet, "", MaxDiscoveryFileBytes)
	if err != nil {
		return nil, fmt.Errorf("read native %s credentials: %w", fileSet.Tool, err)
	}
	live, err := inspectDiscovery(fileSet, liveState)
	if err != nil {
		return nil, err
	}
	// An observation without a complete grant is read-only, including an
	// absent vault. Only a real discovery mutation needs a persistent lock.
	release, err := v.lockMutation()
	if err != nil {
		return nil, err
	}
	defer release()
	result := &DiscoveryResult{Identity: live.identity}

	// Reuse switch ownership to prioritize known named profiles. Inspecting
	// the captured candidates below additionally handles alternate credential
	// sources and ignores policy-only changes inside mixed settings files.
	preferred, _, err := v.switchOwnerLimited(fileSet, live.state, MaxDiscoveryFileBytes)
	if err != nil {
		return nil, err
	}
	profiles, err := v.List(fileSet.Tool)
	if err != nil {
		return nil, err
	}
	sort.SliceStable(profiles, func(i, j int) bool {
		if IsSystemProfile(profiles[i]) != IsSystemProfile(profiles[j]) {
			return !IsSystemProfile(profiles[i])
		}
		return profiles[i] == preferred && profiles[j] != preferred
	})
	var owner string
	var saved discoverySnapshot
	ambiguous := false
	type savedCandidate struct {
		name     string
		snapshot discoverySnapshot
	}
	candidates := make([]savedCandidate, 0, len(profiles))
	for _, profile := range profiles {
		dir, err := v.safeProfileDir(fileSet.Tool, profile)
		if err != nil {
			continue
		}
		state, err := readSwitchStateLimited(fileSet, dir, MaxDiscoveryFileBytes)
		if err != nil {
			continue
		}
		candidate, err := inspectDiscovery(fileSet, state)
		if err != nil {
			continue
		}
		// Repeated watcher observations of a previously saved token pair need
		// no online dependency. A changed local expiry or label cannot turn the
		// same exact opaque tokens into a different account or a new grant.
		sameClaudeTokens := fileSet.Tool == "claude" && live.state.credentialName == claudeCredentialsFile &&
			live.state.sameCredential(candidate.state) && onlyDiscoveryPrimaryChanged(live, candidate)
		if !IsSystemProfile(profile) && live.state.authMethod == candidate.state.authMethod &&
			live.state.selectedKey == candidate.state.selectedKey && (sameSwitchFiles(live.material, candidate.material) || sameClaudeTokens) {
			if sameClaudeTokens && candidate.state.claudeIdentity != nil {
				live.state.setClaudeIdentity(candidate.state.claudeIdentity)
				if err := discoveryIdentity(&live); err != nil {
					return nil, err
				}
				result.Identity = live.identity
			}
			result.Profile, result.Unchanged = profile, true
			return result, nil
		}
		candidates = append(candidates, savedCandidate{name: profile, snapshot: candidate})
	}
	// Initial imports and actual rotations may need one provider check. The
	// verifier first reuses exact cached proofs, including expired tokens.
	// Native files remain untouched; unknown ownership is a separate snapshot.
	if fileSet.Tool == "claude" && live.state.credentialName == claudeCredentialsFile && live.state.selectedKey == "" {
		if warning, err := v.verifyClaudeState(fileSet, "", &live.state); err != nil {
			return nil, err
		} else if warning != "" {
			result.Warnings = append(result.Warnings, warning)
		}
		if err := discoveryIdentity(&live); err != nil {
			return nil, fmt.Errorf("inspect verified discovery identity: %w", err)
		}
		result.Identity = live.identity
		liveState = live.state
	}
	for _, entry := range candidates {
		profile, candidate := entry.name, entry.snapshot
		if !IsSystemProfile(profile) && sameDiscoveryOwner(live, candidate) {
			if owner != "" {
				// Multiple named accounts can intentionally share credentials.
				// A fresh native grant must not silently choose one to replace.
				ambiguous = true
			}
			owner, saved = profile, candidate
		}
	}
	if owner != "" && !ambiguous {
		newerKnown := !saved.state.freshness.IsZero() && !live.state.freshness.IsZero()
		if newerKnown && saved.state.freshness.After(live.state.freshness) && onlyDiscoveryPrimaryChanged(live, saved) {
			result.Profile, result.Unchanged, result.KeptNewer = owner, true, true
			return result, nil
		}
		if newerKnown && live.state.freshness.After(saved.state.freshness) &&
			live.state.complete && saved.state.complete && onlyDiscoveryPrimaryChanged(live, saved) {
			dir, err := v.safeProfileDir(fileSet.Tool, owner)
			if err != nil {
				return nil, err
			}
			current, err := readSwitchStateLimited(fileSet, dir, MaxDiscoveryFileBytes)
			if err != nil || !sameSwitchFiles(current.files, saved.state.files) {
				return nil, fmt.Errorf("saved %s profile changed during discovery; retry", fileSet.Tool)
			}
			if err := checkDiscoveryUnchanged(fileSet, liveState); err != nil {
				return nil, err
			}
			// Claude's token and provider proof must advance together. Other
			// providers retain their existing single-file publication path.
			var publishErr error
			if fileSet.Tool == "claude" && live.state.credentialName == claudeCredentialsFile {
				publishErr = v.syncClaudeCredentials(owner, saved.state.credential, live.state.credential, live.state.claudeIdentity, func() error {
					return checkDiscoveryUnchanged(fileSet, liveState)
				})
			} else {
				publishErr = writeSwitchFile(filepath.Join(dir, live.state.credentialName), live.state.credential, false)
			}
			if publishErr != nil {
				return nil, fmt.Errorf("save discovered %s rotation: %w", fileSet.Tool, publishErr)
			}
			result.Profile, result.Updated = owner, true
			return result, nil
		}
	}
	if err := checkDiscoveryUnchanged(fileSet, liveState); err != nil {
		return nil, err
	}
	profile, err := v.saveDiscovery(fileSet, liveState, live.identity)
	if err != nil {
		return nil, err
	}
	result.Profile, result.Created = profile, true
	return result, nil
}

// DiscoveryFileFingerprint lets a watcher coalesce authentication changes
// without being kept busy by unrelated settings writes. Malformed credential
// states retain a fingerprint so changing bad input can be retried. This is an
// observation hint, never a substitute for CaptureDiscovery validation.
func DiscoveryFileFingerprint(tool, filename string, data []byte) string {
	filename = filepath.Base(filename)
	material, err := discoveryMaterial(tool, filename, data)
	if tool == "claude" && filename == "settings.json" && err == nil {
		material, err = discoveryClaudeSettingsMaterial(data)
	}
	if tool == "claude" && filename == claudeSettingsFile && err == nil {
		if obj, parseErr := discoveryObject(data); parseErr == nil {
			if raw, exists := obj["oauthAccount"]; exists {
				selected := map[string]json.RawMessage{"credential": material, "oauthAccount": raw}
				if len(material) == 0 {
					delete(selected, "credential")
				}
				material, _ = json.Marshal(selected)
			}
		}
	}
	if tool == "gemini" && filename == "settings.json" && err == nil {
		var selected string
		selected, err = GeminiSelectedAuthType(data)
		if err == nil && selected != "" {
			mode, _ := json.Marshal(selected)
			fields := map[string]json.RawMessage{"selectedAuthType": mode}
			if len(material) > 0 {
				fields["credential"] = material
			}
			material, err = json.Marshal(fields)
		}
	}
	if tool == "gemini" && filename == ".env" && err == nil {
		// Changing the route alone can make an unchanged OAuth cache active.
		var mode string
		mode, err = GeminiEffectiveAuthType(nil, data)
		if err == nil && mode != "" {
			material = append([]byte(mode+"\x00"), material...)
		}
	}
	if err != nil {
		material = data
	}
	if len(material) == 0 && err == nil {
		return ""
	}
	hash := sha256.Sum256(material)
	return hex.EncodeToString(hash[:])
}

func onlyDiscoveryPrimaryChanged(live, saved discoverySnapshot) bool {
	if live.state.credentialName != saved.state.credentialName || len(live.material) != len(saved.material) {
		return false
	}
	for name, material := range live.material {
		if name == live.state.credentialName {
			continue
		}
		if !bytes.Equal(material, saved.material[name]) {
			return false
		}
	}
	return true
}

func sameDiscoveryOwner(live, saved discoverySnapshot) bool {
	if live.state.authMethod != saved.state.authMethod || live.state.selectedKey != saved.state.selectedKey {
		return false // An unused OAuth refresh token cannot identify a selected key.
	}
	if live.state.provider == "claude" {
		// The access token can be replaced independently of an unchanged
		// refresh token. Only exact credentials or provider-confirmed account
		// AND organization ownership can authorize a Claude profile update.
		return live.state.sameCredential(saved.state) || live.state.sameAccount(saved.state)
	}
	if discoveryAccountsConflict(live.observedAccount, saved.observedAccount) {
		return false
	}
	if live.state.sameAccount(saved.state) {
		return true
	}
	if live.state.credentialName != saved.state.credentialName || live.state.provider != saved.state.provider ||
		live.state.identityConflict || saved.state.identityConflict || discoveryAccountsConflict(live.state.account, saved.state.account) {
		return false
	}
	if live.state.provider == "codex" && live.state.account.account != saved.state.account.account {
		return false // A shared person or refresh token does not change workspace scope.
	}
	// Some native CLIs replace only the access token and expiry. A stable
	// nonempty refresh token proves grant continuity even when tokens are
	// opaque and the account has no discoverable email or ID.
	refresh := discoveryRefreshToken(live.state)
	return refresh != "" && refresh == discoveryRefreshToken(saved.state)
}

func discoveryAccountsConflict(a, b switchAccount) bool {
	return (a.account != "" && b.account != "" && a.account != b.account) ||
		(a.subject != "" && b.subject != "" && a.subject != b.subject) ||
		(a.email != "" && b.email != "" && !strings.EqualFold(a.email, b.email))
}

func discoveryRefreshToken(state switchState) string {
	var root map[string]interface{}
	if json.Unmarshal(state.credential, &root) != nil {
		return ""
	}
	entry := root
	if state.provider == "claude" && state.credentialName == claudeCredentialsFile {
		entry, _ = root["claudeAiOauth"].(map[string]interface{})
	} else if state.provider == "codex" {
		if nested, ok := root["tokens"].(map[string]interface{}); ok {
			entry = nested
		}
	} else if state.provider == "grok" && jsonString(root, "key") == "" && jsonString(root, "access_token") == "" && jsonString(root, "accessToken") == "" {
		entry = nil
		for _, value := range root {
			if nested, ok := value.(map[string]interface{}); ok {
				if entry != nil {
					return ""
				}
				entry = nested
			}
		}
	} else if state.provider == "agy" {
		grant, _, conflict := agyGrant(root)
		if conflict || grant == nil {
			return ""
		}
		entry = grant
	}
	for _, key := range []string{"refresh_token", "refreshToken", "refresh"} {
		if token := jsonString(entry, key); strings.TrimSpace(token) != "" {
			return token
		}
	}
	return ""
}

// agyAuthoritativeToken accepts the Antigravity token file. Older builds store
// token as a nonempty string. Current builds store token as an object whose
// access_token, accessToken, or token string is the access credential.
// Comparison material stays the original object; this only accepts or rejects.
func agyAuthoritativeToken(obj map[string]json.RawMessage) error {
	raw, exists := obj["token"]
	if !exists || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return agyRequireRawAccess(obj, "access_token", "accessToken")
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var value string
		if json.Unmarshal(trimmed, &value) != nil || strings.TrimSpace(value) == "" {
			return agyRequireRawAccess(obj, "access_token", "accessToken")
		}
		// A legacy string token stays valid beside a different top-level
		// access_token. Those two strings were never required to match.
		return nil
	}
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return fmt.Errorf("authoritative token object has no usable token")
	}
	nested, err := discoveryObject(trimmed)
	if err != nil {
		return fmt.Errorf("authoritative token object has no usable token")
	}
	access, err := agyRawAccess(nested, "access_token", "accessToken", "token")
	if err != nil || access == "" {
		return fmt.Errorf("authoritative token object has no usable token")
	}
	top, err := agyRawAccess(obj, "access_token", "accessToken")
	if err != nil {
		return err
	}
	if top != "" && top != access {
		return fmt.Errorf("authoritative token conflicts with access_token")
	}
	return nil
}

func agyRequireRawAccess(obj map[string]json.RawMessage, keys ...string) error {
	access, err := agyRawAccess(obj, keys...)
	if err != nil || access == "" {
		return fmt.Errorf("authoritative token object has no usable token")
	}
	return nil
}

// agyRawAccess returns the first nonempty trimmed string among keys.
// A present non-string value is an error. Absent, null, and blank values are skipped.
func agyRawAccess(obj map[string]json.RawMessage, keys ...string) (string, error) {
	for _, key := range keys {
		raw, exists := obj[key]
		if !exists || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			continue
		}
		var value string
		if json.Unmarshal(raw, &value) != nil {
			return "", fmt.Errorf("%s must be a string", key)
		}
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value), nil
		}
	}
	return "", nil
}

// agyGrant returns the object that holds the Antigravity access credential.
// A nested token object is that grant. A legacy string token keeps the root.
// conflict is set when id_token_email or token has a type that cannot name an
// account, or when a nested access token disagrees with a top-level one.
func agyGrant(root map[string]interface{}) (grant map[string]interface{}, email string, conflict bool) {
	if root == nil {
		return nil, "", false
	}
	if raw, exists := root["id_token_email"]; exists && raw != nil {
		value, ok := raw.(string)
		if !ok {
			return nil, "", true
		}
		email = strings.TrimSpace(value)
	}
	raw, exists := root["token"]
	if !exists || raw == nil {
		if agyAccessString(root) == "" {
			return nil, email, false
		}
		return root, email, false
	}
	switch token := raw.(type) {
	case string:
		if strings.TrimSpace(token) == "" && agyAccessString(root) == "" {
			return nil, email, false
		}
		return root, email, false
	case map[string]interface{}:
		nested := agyAccessString(token)
		if nested == "" {
			return nil, email, false
		}
		if top := agyAccessString(root); top != "" && top != nested {
			return nil, email, true
		}
		return token, email, false
	default:
		return nil, email, true
	}
}

func agyAccessString(values map[string]interface{}) string {
	for _, key := range []string{"access_token", "accessToken", "token"} {
		if value := strings.TrimSpace(jsonString(values, key)); value != "" {
			return value
		}
	}
	return ""
}

// A residual Codex auth.json can contain a valid grant for a different login
// after native configuration moves authentication to the keyring. Consult the
// configuration beside the captured file, including at publication time.
func checkDiscoveryStore(fileSet AuthFileSet) error {
	if fileSet.Tool != "codex" {
		return nil
	}
	for _, spec := range fileSet.Files {
		if filepath.Base(spec.Path) == "auth.json" {
			err := codexconfig.CheckFileStore(filepath.Dir(spec.Path))
			if errors.Is(err, codexconfig.ErrNonFileStore) {
				return fmt.Errorf("%w: %v", ErrNoCredentials, err)
			}
			return err
		}
	}
	return fmt.Errorf("%w: no native Codex auth path", ErrNoCredentials)
}

func checkDiscoveryUnchanged(fileSet AuthFileSet, captured switchState) error {
	if err := checkDiscoveryStore(fileSet); err != nil {
		return fmt.Errorf("native %s store changed during discovery: %w", fileSet.Tool, err)
	}
	current, err := readSwitchStateLimited(fileSet, "", MaxDiscoveryFileBytes)
	if err != nil {
		return fmt.Errorf("native %s credentials changed during discovery; retry after the CLI finishes writing", fileSet.Tool)
	}
	before, beforeErr := inspectDiscovery(fileSet, captured)
	after, afterErr := inspectDiscovery(fileSet, current)
	if beforeErr != nil || afterErr != nil || before.observedAccount != after.observedAccount || !sameSwitchFiles(before.material, after.material) {
		return fmt.Errorf("native %s credentials changed during discovery; retry after the CLI finishes writing", fileSet.Tool)
	}
	return nil
}

func inspectDiscovery(fileSet AuthFileSet, state switchState) (discoverySnapshot, error) {
	snapshot := discoverySnapshot{state: state, material: make(map[string][]byte), observedAccount: state.account}
	if fileSet.Tool == "claude" {
		// A token replacement is observed in material. Separate settings labels
		// and cached-proof availability are not a native credential generation.
		snapshot.observedAccount = switchAccount{}
	}
	if state.identityConflict {
		return snapshot, fmt.Errorf("%w: %s credential identity conflicts with its captured account state", ErrInvalidCredentials, fileSet.Tool)
	}
	if state.selectedKey != "" {
		// Native selection was validated while identifying the captured state.
		// An unused cache is neither this key's identity nor a second grant
		// whose rotation can authorize replacing the selected account.
		snapshot.material[state.credentialName] = []byte(state.selectedKey)
		snapshot.identity = &identity.Identity{Provider: fileSet.Tool}
		return snapshot, nil
	}
	if state.authMethod == "vertex-ai" {
		return snapshot, fmt.Errorf("%w: selected Vertex ADC is outside the captured Gemini file set", ErrNoCredentials)
	}
	for _, spec := range fileSet.Files {
		name := filepath.Base(spec.Path)
		if fileSet.Tool == "gemini" && name != state.credentialName {
			continue // Only the selected credential establishes a login.
		}
		data, exists := state.files[name]
		if !exists {
			continue
		}
		material, err := discoveryMaterial(fileSet.Tool, name, data)
		if err != nil {
			return snapshot, fmt.Errorf("%w: %s %s: %v", ErrInvalidCredentials, fileSet.Tool, name, err)
		}
		if len(material) != 0 {
			snapshot.material[name] = material
		}
	}
	if len(snapshot.material) == 0 {
		return snapshot, fmt.Errorf("%w: no complete native %s authentication source", ErrNoCredentials, fileSet.Tool)
	}
	if fileSet.Tool == "claude" {
		// Private helper/routing/environment state belongs to the selected
		// account even when OAuth is the primary credential. Settings alone
		// still cannot establish a login: completeness was checked above.
		if data, exists := state.files["settings.json"]; exists {
			material, err := discoveryClaudeSettingsMaterial(data)
			if err != nil {
				return snapshot, fmt.Errorf("%w: Claude account settings: %v", ErrInvalidCredentials, err)
			}
			if len(material) > 0 {
				snapshot.material["settings.json"] = material
			}
		}
	}
	// settings.json is required by the historic Gemini fileset, but OAuth or
	// .env API keys authenticate independently. For agy the shared Google
	// cache never substitutes for the authoritative Antigravity token.
	if fileSet.Tool == "agy" && len(snapshot.material["antigravity-oauth-token"]) == 0 {
		return snapshot, fmt.Errorf("%w: Antigravity token is missing", ErrNoCredentials)
	}
	if len(snapshot.material[state.credentialName]) == 0 {
		for _, name := range []string{claudeCredentialsFile, "auth.json", "antigravity-oauth-token", "oauth_creds.json", ".env", "settings.json", claudeSettingsFile, "config.json"} {
			if len(snapshot.material[name]) > 0 {
				snapshot.state.credentialName, snapshot.state.credential = name, state.files[name]
				break
			}
		}
	}
	if err := discoveryIdentity(&snapshot); err != nil {
		return snapshot, fmt.Errorf("%w: %s credential identity is conflicting or malformed", ErrInvalidCredentials, fileSet.Tool)
	}
	return snapshot, nil
}

// discoveryMaterial returns only authentication material. Policy and display
// identity alone are never evidence of a login, including in required files.
func discoveryMaterial(tool, name string, data []byte) ([]byte, error) {
	if tool == "agy" {
		if name != "antigravity-oauth-token" {
			return nil, nil
		}
		trimmed := bytes.TrimSpace(data)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			return nil, fmt.Errorf("authoritative token is empty")
		}
		if trimmed[0] != '{' && trimmed[0] != '[' {
			return trimmed, nil // The native file can be an opaque token.
		}
		obj, err := discoveryObject(data)
		if err != nil {
			return nil, err
		}
		if err := agyAuthoritativeToken(obj); err != nil {
			return nil, err
		}
		return json.Marshal(obj)
	}
	if tool == "gemini" && name == ".env" {
		return discoveryEnvMaterial(data)
	}
	primary := name == "auth.json" || name == claudeCredentialsFile || name == "oauth_creds.json"
	if !primary && !(tool == "claude" && (name == "settings.json" || name == claudeSettingsFile || name == "config.json")) &&
		!(tool == "gemini" && name == "settings.json") {
		return nil, nil
	}
	obj, err := discoveryObject(data)
	if err != nil {
		if !primary {
			return nil, nil // A partially written policy file is not a login.
		}
		return nil, err
	}
	if tool == "cursor" {
		ok, err := CursorCredentialMaterial(data)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("credential source has no access credential")
		}
		// Native Cursor can leave either optional slot null or empty. A
		// stored API key still authenticates without a cached access token.
		// Normalize only the comparison material; capture saves original bytes.
		for _, key := range []string{"accessToken", "apiKey"} {
			var value string
			_ = json.Unmarshal(obj[key], &value) // Types were checked above.
			if strings.TrimSpace(value) == "" {
				delete(obj, key)
			}
		}
	}
	if tool == "claude" {
		ok, err := ClaudeCredentialMaterial(data, name)
		if err != nil {
			return nil, err
		}
		if !ok {
			if primary {
				return nil, fmt.Errorf("credential source has no access credential")
			}
			return nil, nil
		}
		if name == claudeCredentialsFile {
			oauth, err := discoveryObject(obj["claudeAiOauth"])
			if err != nil {
				return nil, err
			}
			if _, err := discoveryGrant(oauth, []string{"accessToken"}, []string{"refreshToken"}, nil); err != nil {
				return nil, err
			}
		} else if name == "auth.json" {
			if _, err := discoveryGrant(obj, []string{"access_token", "accessToken"}, []string{"refresh_token", "refreshToken"}, []string{"apiKey", "api_key"}); err != nil {
				return nil, err
			}
		}
		if name == "settings.json" || name == claudeSettingsFile || name == "config.json" {
			if name == "settings.json" {
				return discoveryClaudeSettingsMaterial(data)
			}
			keys := []string{"apiKeyHelper", "apiKey", "api_key", "primaryApiKey", "oauthToken", "sessionKey"}
			if name == "config.json" {
				keys = claudeDesktopTokenKeys
			}
			material := discoveryFields(obj, keys...)
			return json.Marshal(material)
		}
		return json.Marshal(obj)
	}
	entry := obj
	if tool == "codex" {
		if raw, exists := obj["last_refresh"]; exists {
			var stamp string
			if json.Unmarshal(raw, &stamp) != nil {
				return nil, fmt.Errorf("last_refresh must be a timestamp")
			}
			if _, err := time.Parse(time.RFC3339Nano, stamp); err != nil {
				return nil, fmt.Errorf("last_refresh must be a timestamp")
			}
		}
		if raw, exists := obj["tokens"]; exists && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			entry, err = discoveryObject(raw)
			if err != nil {
				return nil, fmt.Errorf("tokens must be an object")
			}
		} else if ok, _ := nonemptyCredentialString(obj, "OPENAI_API_KEY"); ok {
			return json.Marshal(obj)
		}
	}
	access := []string{"access_token", "accessToken"}
	refresh := []string{"refresh_token", "refreshToken"}
	apiKeys := []string{"api_key", "apiKey", "OPENAI_API_KEY"}
	if tool == "cursor" {
		// Cursor's refreshToken is a session alias, not an OAuth refresh grant.
		// Keep malformed or conflicting aliases invalid without requiring an
		// access token alongside a stored API key.
		if _, err := discoveryCredentialAliases(obj, refresh); err != nil {
			return nil, err
		}
		refresh = nil
	}
	if tool == "opencode" || tool == "grok" {
		if tool == "grok" {
			access = []string{"key", "access_token", "accessToken"}
			apiKeys = []string{"api_key", "apiKey"}
		}
		if tool == "opencode" {
			access, refresh, apiKeys = []string{"access", "access_token", "accessToken"}, []string{"refresh", "refresh_token", "refreshToken"}, []string{"key", "api_key", "apiKey"}
		}
		if discoveryHasFields(obj, append(append(append([]string{}, access...), refresh...), apiKeys...)...) {
			ok, err := discoveryGrant(obj, access, refresh, apiKeys)
			if err != nil || !ok {
				return nil, fmt.Errorf("incomplete credential entry")
			}
			return json.Marshal(obj)
		}
		found := false
		for _, raw := range obj {
			candidate, err := discoveryObject(raw)
			if err != nil {
				return nil, fmt.Errorf("credential entry must be an object")
			}
			ok, err := discoveryGrant(candidate, access, refresh, apiKeys)
			if err != nil || !ok {
				return nil, fmt.Errorf("incomplete credential entry")
			}
			found = true
		}
		if !found {
			return nil, fmt.Errorf("credential source is empty")
		}
		return json.Marshal(obj)
	}
	// Native authorized-user credentials can contain a complete renewable
	// grant before their first access-token exchange.
	if tool == "gemini" && completeGeminiRefreshGrant(obj) {
		if _, err := discoveryCredentialAliases(obj, refresh); err != nil {
			return nil, err
		}
		return json.Marshal(discoveryFields(obj, "client_id", "client_secret", "refresh_token"))
	}
	ok, err := discoveryGrant(entry, access, refresh, apiKeys)
	if err != nil {
		return nil, err
	}
	if !ok {
		if primary {
			return nil, fmt.Errorf("credential source has no access credential")
		}
		return nil, nil
	}
	if tool == "gemini" && name == "settings.json" {
		return json.Marshal(discoveryFields(obj, append(append(access, refresh...), apiKeys...)...))
	}
	return json.Marshal(obj)
}

func discoveryClaudeSettingsMaterial(data []byte) ([]byte, error) {
	if _, err := discoveryObject(data); err != nil {
		return nil, nil // Unfinished optional policy is not a credential change.
	}
	policy, err := claudeSettingsPolicy()
	if err != nil {
		return nil, err
	}
	material, err := claudesettings.Identity(data, policy)
	if err != nil {
		return nil, err
	}
	if bytes.Equal(material, []byte("{}")) {
		return nil, nil
	}
	return material, nil
}

func discoveryObject(data []byte) (map[string]json.RawMessage, error) {
	var obj map[string]json.RawMessage
	if json.Unmarshal(data, &obj) != nil || obj == nil {
		return nil, fmt.Errorf("expected a JSON object")
	}
	return obj, nil
}

func discoveryFields(obj map[string]json.RawMessage, keys ...string) map[string]json.RawMessage {
	selected := make(map[string]json.RawMessage)
	for _, key := range keys {
		if raw, exists := obj[key]; exists {
			selected[key] = raw
		}
	}
	return selected
}

// ValidateAgyGrant admits one file-backed Antigravity login for offline
// capture. Shared Gemini caches and machine settings cannot supply missing
// fields. Reject ambiguous native objects before another host parses them.
func ValidateAgyGrant(data []byte) error {
	account, err := agyStatusAccount(data)
	if err != nil {
		return err
	}
	trimmed := bytes.TrimSpace(data)
	if account.Method == "opaque" && trimmed[0] != '{' {
		if bytes.ContainsAny(trimmed, " \t\r\n\x00") {
			return fmt.Errorf("invalid opaque Antigravity token")
		}
		return nil
	}
	if account.Method != "oauth" && account.Method != "oauth-personal" {
		return fmt.Errorf("unsupported Antigravity authentication method")
	}
	root, err := strictCredentialObject(data)
	if err != nil || discoveryHasFields(root, "apiKey", "api_key", "GEMINI_API_KEY") {
		return fmt.Errorf("invalid Antigravity credential object")
	}
	if token := bytes.TrimSpace(root["token"]); len(token) > 0 && token[0] == '{' {
		grant, err := strictCredentialObject(token)
		if err != nil || discoveryHasFields(grant, "apiKey", "api_key", "GEMINI_API_KEY") {
			return fmt.Errorf("invalid Antigravity token object")
		}
		// agyStatusAccount already checks nested and top-level access.
		// A second renewal or identity token must not travel alongside it.
		for _, keys := range [][]string{{"refresh_token", "refreshToken"}, {"id_token", "idToken"}} {
			top, topErr := codexCredentialAliases(root, true, keys...)
			selected, selectedErr := codexCredentialAliases(grant, true, keys...)
			if topErr != nil || selectedErr != nil || top != "" && top != selected {
				return fmt.Errorf("conflicting Antigravity credential fields")
			}
		}
	}
	return nil
}

// ValidateGrokOAuthGrant validates one unambiguous native Grok OAuth grant.
// Callers that exclude machine configuration cannot safely select between
// multiple account entries or supplement a grant with API/deployment keys.
// Expiry is validated structurally; offline snapshots may preserve an expired
// grant, while quota readers must separately require a usable access lifetime.
func ValidateGrokOAuthGrant(data []byte) error {
	if int64(len(data)) > MaxDiscoveryFileBytes {
		return fmt.Errorf("Grok credential exceeds size limit")
	}
	entry, err := strictCredentialObject(data)
	if err != nil {
		return fmt.Errorf("auth.json must contain a credential object")
	}
	accessKeys := []string{"key", "access_token", "accessToken"}
	refreshKeys := []string{"refresh_token", "refreshToken"}
	credentialKeys := []string{"key", "access_token", "accessToken", "refresh_token", "refreshToken", "api_key", "apiKey"}
	if !discoveryHasFields(entry, credentialKeys...) {
		if len(entry) != 1 {
			return fmt.Errorf("auth.json must select exactly one native OAuth grant")
		}
		for _, raw := range entry {
			entry, err = strictCredentialObject(raw)
			if err != nil {
				return fmt.Errorf("auth.json must contain a native OAuth grant")
			}
		}
	}
	if discoveryHasFields(entry, "api_key", "apiKey", "deployment_key", "deploymentKey", "GROK_DEPLOYMENT_KEY") {
		return fmt.Errorf("API and deployment keys are not native OAuth grants")
	}
	if raw, present := entry["auth_mode"]; present {
		var mode string
		if json.Unmarshal(raw, &mode) != nil || (mode != "sso" && mode != "oauth") {
			return fmt.Errorf("auth.json selects an unsupported authentication method")
		}
	}
	for key, raw := range entry {
		other, err := discoveryObject(raw)
		if strings.Contains(key, "::") || (err == nil && discoveryHasFields(other, credentialKeys...)) {
			return fmt.Errorf("auth.json contains another credential grant")
		}
	}
	ok, err := discoveryGrant(entry, accessKeys, refreshKeys, nil)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("auth.json is missing the native OAuth access credential")
	}
	return nil
}

// Decode the selected objects strictly: a native JSON reader must not be
// able to select a different grant by resolving duplicate keys differently.
func strictCredentialObject(data []byte) (map[string]json.RawMessage, error) {
	invalid := fmt.Errorf("invalid credential object")
	decoder := json.NewDecoder(bytes.NewReader(data))
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return nil, invalid
	}
	fields := make(map[string]json.RawMessage)
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return nil, invalid
		}
		if _, exists := fields[key]; exists {
			return nil, invalid
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return nil, invalid
		}
		fields[key] = value
	}
	if _, err := decoder.Token(); err != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return nil, invalid
	}
	return fields, nil
}

func discoveryHasFields(obj map[string]json.RawMessage, keys ...string) bool {
	for _, key := range keys {
		if _, exists := obj[key]; exists {
			return true
		}
	}
	return false
}

func discoveryGrant(obj map[string]json.RawMessage, accessKeys, refreshKeys, apiKeys []string) (bool, error) {
	if _, err := nonemptyCredentialString(obj, "account_id", "accountId", "user_id", "email", "user_email", "client_email", "id_token", "idToken"); err != nil {
		return false, err
	}
	for _, key := range []string{"id_token", "idToken", "access_token", "accessToken", "access", "key"} {
		var token string
		_ = json.Unmarshal(obj[key], &token)
		if err := validateDiscoveryJWTIdentity(token); err != nil {
			return false, err
		}
	}
	access, err := discoveryCredentialAliases(obj, accessKeys)
	if err != nil {
		return false, err
	}
	refresh, err := discoveryCredentialAliases(obj, refreshKeys)
	if err != nil {
		return false, err
	}
	if discoveryHasFields(obj, refreshKeys...) && !refresh {
		return false, fmt.Errorf("refresh credential is empty")
	}
	if access {
		for _, key := range []string{"expiresAt", "expires_at", "expiry_date", "expires"} {
			if raw, exists := obj[key]; exists {
				var value interface{}
				if json.Unmarshal(raw, &value) != nil || switchExpiry(value, false).IsZero() {
					return false, fmt.Errorf("credential expiry is malformed")
				}
			}
		}
		return true, nil
	}
	if refresh || discoveryHasFields(obj, accessKeys...) {
		return false, fmt.Errorf("access credential is missing")
	}
	return discoveryCredentialAliases(obj, apiKeys)
}

func discoveryCredentialAliases(obj map[string]json.RawMessage, keys []string) (bool, error) {
	var selected string
	for _, key := range keys {
		raw, exists := obj[key]
		if !exists {
			continue
		}
		var value string
		if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || json.Unmarshal(raw, &value) != nil {
			return false, fmt.Errorf("%s must be a string", key)
		}
		value = strings.TrimSpace(value)
		if selected != "" && value != "" && value != selected {
			return false, fmt.Errorf("credential aliases contain conflicting values")
		}
		if value != "" {
			selected = value
		}
	}
	return selected != "", nil
}

func validateDiscoveryJWTIdentity(token string) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil // Opaque credentials need not have JWT identity metadata.
	}
	data, err := decodeBase64Segment(parts[1])
	if err != nil {
		return nil
	}
	claims, err := discoveryObject(data)
	if err != nil {
		return nil
	}
	if _, err := nonemptyCredentialString(claims, "sub", "account_id", "email"); err != nil {
		return fmt.Errorf("token identity field is malformed")
	}
	for _, key := range []string{"iat", "exp"} {
		if raw, exists := claims[key]; exists {
			var stamp float64
			if json.Unmarshal(raw, &stamp) != nil || switchExpiry(stamp, false).IsZero() {
				return fmt.Errorf("token timestamp is malformed")
			}
		}
	}
	for _, namespace := range []string{"https://api.openai.com/auth", "https://api.openai.com/profile"} {
		if raw, exists := claims[namespace]; exists {
			nested, err := discoveryObject(raw)
			if err != nil {
				return fmt.Errorf("token identity namespace is malformed")
			}
			if _, err := nonemptyCredentialString(nested, "chatgpt_account_id", "email"); err != nil {
				return fmt.Errorf("token identity field is malformed")
			}
		}
	}
	return nil
}

func discoveryEnvMaterial(data []byte) ([]byte, error) {
	keys := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "export "))
		key, value, found := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if key != "GEMINI_API_KEY" && key != "GOOGLE_API_KEY" {
			continue
		}
		value = strings.TrimSpace(value)
		if !found || value == "" {
			return nil, fmt.Errorf("API key assignment is empty")
		}
		if value[0] == '\'' || value[0] == '"' {
			if len(value) < 2 || value[len(value)-1] != value[0] {
				return nil, fmt.Errorf("API key assignment has an unterminated quote")
			}
			value = value[1 : len(value)-1]
		} else if i := strings.Index(value, " #"); i >= 0 {
			value = strings.TrimSpace(value[:i])
		}
		if strings.TrimSpace(value) == "" {
			return nil, fmt.Errorf("API key assignment is empty")
		}
		keys[key] = value
	}
	if len(keys) == 0 {
		return nil, nil
	}
	return json.Marshal(keys)
}

func discoveryIdentity(snapshot *discoverySnapshot) error {
	s := &snapshot.state
	var root map[string]interface{}
	_ = json.Unmarshal(s.credential, &root)
	entry := root
	if s.provider == "codex" {
		if nested, ok := root["tokens"].(map[string]interface{}); ok {
			entry = nested
		}
	}
	if s.provider == "claude" {
		// Embedded and paired labels can both outlive a native token change.
		// Only a proof bound to the selected token pair provides ownership.
		s.account, s.identityConflict = switchAccount{}, false
		if s.credentialName == claudeCredentialsFile {
			entry, _ = root["claudeAiOauth"].(map[string]interface{})
			if s.claudeIdentity != nil && s.claudeIdentity.MatchesCredentials(s.credential) {
				s.setClaudeIdentity(s.claudeIdentity)
			}
		}
	}
	if s.provider == "gemini" {
		// Legacy settings may contain an actual credential and its own
		// identity. Separate settings never label an OAuth or .env source.
		if s.credentialName == "settings.json" || s.credentialName == "oauth_creds.json" {
			for _, key := range []string{"email", "user_email", "client_email"} {
				if email := jsonString(entry, key); email != "" {
					var valid bool
					s.account, valid = mergeSwitchAccount(s.account, switchAccount{email: email})
					if !valid {
						return fmt.Errorf("conflicting account fields")
					}
				}
			}
		}
	}
	if s.provider == "cursor" {
		for _, key := range []string{"accessToken", "access_token"} {
			if account, ok := switchJWTAccount(jsonString(entry, key)); ok {
				var valid bool
				s.account, valid = mergeSwitchAccount(s.account, account)
				if !valid {
					return fmt.Errorf("conflicting account fields")
				}
			}
		}
		s.complete = (jsonString(entry, "accessToken") != "" || jsonString(entry, "access_token") != "") &&
			(jsonString(entry, "refreshToken") != "" || jsonString(entry, "refresh_token") != "")
	}
	if s.provider == "grok" {
		// Native Grok versions use both key and access_token for access
		// credentials, in flat and dynamically keyed credential objects.
		if jsonString(root, "key") == "" && jsonString(root, "access_token") == "" && jsonString(root, "accessToken") == "" {
			entry = nil
			for _, value := range root {
				candidate, ok := value.(map[string]interface{})
				if !ok {
					continue
				}
				if entry != nil {
					entry = nil
					break // Multiple grants have no single proven owner.
				}
				entry = candidate
			}
		}
		s.account = switchAccount{account: jsonString(entry, "user_id"), email: jsonString(entry, "email")}
		s.complete = (jsonString(entry, "key") != "" || jsonString(entry, "access_token") != "" || jsonString(entry, "accessToken") != "") &&
			(jsonString(entry, "refresh_token") != "" || jsonString(entry, "refreshToken") != "")
		s.freshness = switchExpiry(entry["expires_at"], false)
	}
	if s.provider == "agy" {
		grant, email, conflict := agyGrant(root)
		if conflict {
			return fmt.Errorf("conflicting account fields")
		}
		if email != "" {
			var valid bool
			s.account, valid = mergeSwitchAccount(s.account, switchAccount{email: email})
			if !valid {
				return fmt.Errorf("conflicting account fields")
			}
		}
		if grant != nil {
			entry = grant
			if s.freshness.IsZero() {
				s.freshness = switchExpiry(grant["expiry"], false)
			}
			if s.freshness.IsZero() {
				s.freshness = switchExpiry(grant["expires_at"], false)
			}
		}
	}
	if s.identityConflict {
		return fmt.Errorf("conflicting account fields")
	}
	id := &identity.Identity{Provider: s.provider, Email: s.account.email, AccountID: s.account.account}
	if id.AccountID == "" {
		id.AccountID = s.account.subject
	}
	if s.provider == "claude" {
		if s.claudeIdentity != nil && s.claudeIdentity.MatchesCredentials(s.credential) {
			verified := s.claudeIdentity.Identity
			id = &verified
			id.Verified = true
		}
		id.PlanType = jsonString(entry, "subscriptionType")
		id.ExpiresAt = switchExpiry(entry["expiresAt"], true)
	}
	for _, key := range []string{"id_token", "idToken", "access_token", "accessToken"} {
		tokenID, err := identity.ExtractFromJWT(jsonString(entry, key))
		if err != nil || tokenID == nil {
			continue
		}
		// Antigravity already named the mailbox. An access token that does
		// not repeat that mailbox must not supply the plan watch prints.
		if s.provider == "agy" && id.Email != "" && !strings.EqualFold(strings.TrimSpace(tokenID.Email), id.Email) {
			continue
		}
		if id.PlanType == "" {
			id.PlanType = tokenID.PlanType
		}
		if id.Organization == "" {
			id.Organization = tokenID.Organization
		}
		if id.ExpiresAt.IsZero() {
			id.ExpiresAt = tokenID.ExpiresAt
		}
	}
	if s.provider == "cursor" {
		s.freshness = id.ExpiresAt
	}
	snapshot.identity = id
	return nil
}

func (v *Vault) saveDiscovery(fileSet AuthFileSet, state switchState, ident *identity.Identity) (string, error) {
	toolDir, err := v.safeToolDir(fileSet.Tool)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(toolDir, 0700); err != nil {
		return "", fmt.Errorf("create discovery vault: %w", err)
	}
	info, err := os.Lstat(toolDir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("discovery vault is not a regular directory")
	}
	// Build next to the vault, outside List/ListAll's visible profile tree.
	// Rename publishes a complete directory on every supported platform.
	stage, err := os.MkdirTemp(filepath.Dir(filepath.Dir(toolDir)), ".caam-discovery-*")
	if err != nil {
		return "", fmt.Errorf("stage discovered profile: %w", err)
	}
	defer os.RemoveAll(stage)
	var paths []string
	for _, spec := range fileSet.Files {
		name := filepath.Base(spec.Path)
		data, exists := state.files[name]
		if !exists {
			continue
		}
		if filepath.Ext(name) == ".json" {
			obj, err := discoveryObject(data)
			if err != nil {
				continue // Ignore unfinished optional policy already vetted above.
			}
			if isClaudeDesktopConfig(fileSet.Tool, spec.Path) {
				fields := discoveryFields(obj, claudeDesktopTokenKeys...)
				if len(fields) == 0 {
					continue
				}
				data, _ = json.Marshal(fields)
			}
			if fileSet.Tool == "claude" && name == claudeSettingsFile {
				policy, err := claudeSettingsPolicy()
				if err != nil {
					return "", err
				}
				// Validate against the same merge semantics Restore will use,
				// including project maps and account/session field isolation.
				if _, err := claudesettings.MergeLegacy(data, data, policy); err != nil {
					return "", fmt.Errorf("%w: captured Claude session state: %v", ErrInvalidCredentials, err)
				}
				data, err = claudeSnapshotSettings(data, state)
				if err != nil {
					return "", fmt.Errorf("prepare discovered Claude identity: %w", err)
				}
			}
		}
		if err := writeSwitchFile(filepath.Join(stage, name), data, true); err != nil {
			return "", fmt.Errorf("stage discovered credential: %w", err)
		}
		paths = append(paths, spec.Path)
	}
	if err := validateCredentialFiles(fileSet, stage); err != nil {
		return "", fmt.Errorf("validate discovered profile: %w", err)
	}
	name := strings.TrimSpace(ident.Email)
	if name == "" {
		name = strings.TrimSpace(ident.AccountID)
	}
	if _, err := validateVaultSegment("profile", name); err != nil || IsSystemProfile(name) || len(name) > 200 {
		name = ""
	}
	for attempts := 0; attempts < 5; attempts++ {
		if name == "" {
			var suffix [8]byte
			if _, err := rand.Read(suffix[:]); err != nil {
				return "", err
			}
			name = "auto-" + time.Now().UTC().Format("20060102-150405.000000000") + "-" + hex.EncodeToString(suffix[:])
		}
		dest, err := v.safeProfileDir(fileSet.Tool, name)
		if err != nil {
			return "", err
		}
		if _, err := os.Lstat(dest); err == nil {
			name = ""
			continue
		} else if !os.IsNotExist(err) {
			return "", fmt.Errorf("inspect discovered profile destination: %w", err)
		}
		meta := map[string]interface{}{
			"tool": fileSet.Tool, "profile": name, "type": "user", "created_by": "auto",
			"backed_up_at": time.Now().UTC().Format(time.RFC3339Nano), "files": len(paths), "original_paths": paths,
		}
		if ident.Email != "" {
			meta["identity"] = ident.Email
		}
		if fileSet.Tool == "claude" {
			addClaudeIdentityMetadata(meta, state.claudeIdentity)
		}
		data, err := json.Marshal(meta)
		if err != nil {
			return "", err
		}
		if err := writeSwitchFile(filepath.Join(stage, "meta.json"), data, false); err != nil {
			return "", fmt.Errorf("stage discovery metadata: %w", err)
		}
		if err := checkDiscoveryUnchanged(fileSet, state); err != nil {
			return "", err
		}
		if err := os.Rename(stage, dest); err != nil {
			return "", fmt.Errorf("publish discovered profile: %w", err)
		}
		return name, nil
	}
	return "", fmt.Errorf("cannot allocate a unique discovered profile name")
}
