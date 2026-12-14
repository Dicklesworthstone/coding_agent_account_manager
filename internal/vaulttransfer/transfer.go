package vaulttransfer

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/claudesettings"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/codexconfig"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
)

// CredentialFiles is the read-only file view consumed by credential
// inspectors. It may describe a captured vault tree or an immutable projection
// of a registered isolated account. Callers own generation checks; inspection
// never writes, publishes, or resolves an external credential location.
type CredentialFiles interface {
	Entries() []Entry
	ReadFile(string) ([]byte, bool, error)
}

// ClaudeIdentity assesses the selected native credential source offline. A
// fingerprint compares the complete access/refresh pair, never email or labels.
type ClaudeIdentity struct {
	Fingerprint string
	Binding     *identity.ClaudeIdentityBinding
	BindingFile string
	// HasSelectedAuth records selected credential material or a helper/key
	// route, not provider verification or proof that a helper will succeed.
	HasSelectedAuth bool
}

// InspectClaude selects the same credential authority as the native runtime.
// Canonical vault ownership takes precedence over a redundant native cache.
// Expiry does not invalidate previously verified ownership of an exact pair.
func InspectClaude(snapshot CredentialFiles) (*ClaudeIdentity, error) {
	// Native lookups may be case-insensitive on the receiving machine. A
	// differently cased auth/proof filename must not silently become a new
	// authoritative source after inspection on another platform.
	for _, entry := range snapshot.Entries() {
		name := entry.Name
		for _, canonical := range []string{".credentials.json", "auth.json", ".claude.json", "settings.json", "meta.json", identity.ClaudeIdentityCacheFile} {
			if name != canonical && strings.EqualFold(name, canonical) {
				return nil, fmt.Errorf("claude account file has noncanonical filename casing")
			}
		}
	}
	result := &ClaudeIdentity{}
	credentials, present, err := readClaudeFile(snapshot, ".credentials.json")
	if err != nil {
		return nil, err
	}
	if present {
		if err := authfile.ValidateCredentialData("claude", ".credentials.json", credentials); err != nil {
			return nil, fmt.Errorf("invalid primary Claude credentials")
		}
		result.HasSelectedAuth = true
	} else {
		for _, name := range []string{"auth.json", "settings.json", ".claude.json"} {
			data, exists, err := readClaudeFile(snapshot, name)
			if err != nil {
				return nil, err
			}
			if !exists {
				continue
			}
			if name == "settings.json" {
				hasAuth, err := authfile.ClaudeCredentialMaterial(data, name)
				if err != nil || len(data) == 0 {
					return nil, fmt.Errorf("invalid selected Claude settings")
				}
				if hasAuth {
					// Helpers, API keys and environment grants own this login,
					// but do not supply a verifiable OAuth account/org pair.
					// Never inherit ownership from ignored legacy credentials.
					result.HasSelectedAuth = true
					break
				}
				continue // Policy alone does not replace the legacy authority.
			}
			var legacy struct {
				AccessToken  string          `json:"access_token"`
				RefreshToken string          `json:"refresh_token"`
				CamelAccess  string          `json:"accessToken"`
				CamelRefresh string          `json:"refreshToken"`
				OAuthToken   json.RawMessage `json:"oauthToken"`
			}
			if json.Unmarshal(data, &legacy) != nil {
				return nil, fmt.Errorf("invalid legacy Claude credentials")
			}
			if name == ".claude.json" && len(legacy.OAuthToken) > 0 && legacy.OAuthToken[0] == '{' {
				if json.Unmarshal(legacy.OAuthToken, &legacy) != nil {
					return nil, fmt.Errorf("invalid legacy Claude OAuth credentials")
				}
			}
			if legacy.AccessToken == "" {
				legacy.AccessToken = legacy.CamelAccess
			}
			if legacy.RefreshToken == "" {
				legacy.RefreshToken = legacy.CamelRefresh
			}
			if strings.TrimSpace(legacy.AccessToken) == "" {
				hasAuth, materialErr := authfile.ClaudeCredentialMaterial(data, name)
				result.HasSelectedAuth = materialErr == nil && hasAuth
				if result.HasSelectedAuth && name == "auth.json" {
					result.HasSelectedAuth = authfile.ValidateCredentialData("claude", name, data) == nil
				}
				if name == "auth.json" {
					break // A present selected primary never falls back to legacy.
				}
				continue
			}
			credentials, err = json.Marshal(map[string]any{"claudeAiOauth": map[string]string{
				"accessToken": legacy.AccessToken, "refreshToken": legacy.RefreshToken,
			}})
			if err != nil {
				return nil, fmt.Errorf("cannot inspect legacy Claude credentials")
			}
			result.HasSelectedAuth = name != "auth.json" || authfile.ValidateCredentialData("claude", name, data) == nil
			break
		}
	}
	result.Fingerprint, _ = identity.ClaudeCredentialFingerprint(credentials)
	for _, name := range []string{"meta.json", identity.ClaudeIdentityCacheFile} {
		metadata, exists, err := readClaudeFile(snapshot, name)
		if err != nil {
			return nil, err
		}
		if !exists {
			continue
		}
		assessment, err := identity.InspectClaudeIdentityBinding(metadata, credentials)
		if err != nil {
			return nil, fmt.Errorf("invalid Claude identity binding in %s", name)
		}
		if assessment.State == identity.ClaudeIdentityCredentialChanged {
			return nil, fmt.Errorf("claude identity binding in %s does not match its credential pair", name)
		}
		if assessment.Binding == nil {
			continue
		}
		result.Binding = assessment.Binding
		result.BindingFile = name
		return result, nil
	}
	return result, nil
}

func readClaudeFile(snapshot CredentialFiles, name string) ([]byte, bool, error) {
	limit := authfile.MaxDiscoveryFileBytes
	switch name {
	case ".claude.json", "settings.json":
		limit = authfile.MaxSettingsDocumentBytes
	case "meta.json", identity.ClaudeIdentityCacheFile:
		limit = identity.MaxClaudeIdentityBytes
	}
	return readCredentialFile(snapshot, "claude", name, limit)
}

// CheckClaudeReplacement authorizes unattended replacement by account and
// organization, or an exact complete credential pair. An explicit archive
// replacement can use a separate user-authorized policy while retaining the
// previous profile, but automatic synchronization must apply this boundary.
func CheckClaudeReplacement(current, incoming *ClaudeIdentity) error {
	if current == nil || incoming == nil {
		return fmt.Errorf("claude ownership is unavailable")
	}
	samePair := incoming.Fingerprint != "" && incoming.Fingerprint == current.Fingerprint
	sameOwner := current.Binding != nil && incoming.Binding != nil &&
		identity.ClaudeSameAccount(&current.Binding.Identity, &incoming.Binding.Identity)
	if current.Binding != nil && incoming.Binding != nil && !sameOwner {
		return fmt.Errorf("claude account or organization differs; use a separate profile name")
	}
	if !samePair && !sameOwner {
		return fmt.Errorf("claude ownership is unverified for different credentials")
	}
	if current.Binding != nil && incoming.Binding == nil {
		return fmt.Errorf("transfer would discard verified Claude account and organization")
	}
	return nil
}

// GeminiIdentity describes only the authentication selected by a captured
// profile. Private digests establish grant continuity without retaining keys
// or tokens. An ID-token subject can reject a conflict, never authorize a new
// refresh family; cached account labels are not ownership evidence.
type GeminiIdentity struct {
	Method    string
	ExpiresAt time.Time

	fingerprint string
	refresh     string
	clientScope string
	subject     string
}

func (g *GeminiIdentity) String() string   { return "<Gemini transfer identity>" }
func (g *GeminiIdentity) GoString() string { return g.String() }

// InspectGemini resolves the native selector using only captured saved files.
// A present native OAuth cache is authoritative even when malformed. Vertex
// cannot be replicated as a credential because the saved files exclude ADC.
func InspectGemini(snapshot CredentialFiles) (*GeminiIdentity, error) {
	for _, entry := range snapshot.Entries() {
		name := entry.Name
		for _, canonical := range []string{"settings.json", ".env", "oauth_creds.json", "oauth_credentials.json"} {
			if name != canonical && strings.EqualFold(name, canonical) {
				return nil, fmt.Errorf("gemini account file has noncanonical filename casing")
			}
		}
	}
	settings, settingsPresent, err := readGeminiFile(snapshot, "settings.json")
	if err != nil {
		return nil, err
	}
	if settingsPresent && len(bytes.TrimSpace(settings)) == 0 {
		return nil, fmt.Errorf("invalid saved Gemini authentication settings")
	}
	env, _, err := readGeminiFile(snapshot, ".env")
	if err != nil {
		return nil, err
	}
	method, err := authfile.ValidateGeminiCapturedAuth(settings, env)
	if err != nil {
		return nil, fmt.Errorf("invalid saved Gemini authentication selection")
	}
	switch method {
	case "vertex-ai":
		return nil, fmt.Errorf("selected Gemini Vertex credentials are outside the saved profile")
	case "gemini-api-key":
		key, err := authfile.GeminiSelectedAPIKey(env)
		if err != nil {
			return nil, fmt.Errorf("invalid selected Gemini API key")
		}
		return &GeminiIdentity{Method: "api-key", fingerprint: geminiDigest(key)}, nil
	}

	credentials, present, err := readGeminiFile(snapshot, "oauth_creds.json")
	if err != nil {
		return nil, err
	}
	if !present {
		credentials, present, err = readGeminiFile(snapshot, "oauth_credentials.json")
		if err != nil {
			return nil, err
		}
	}
	if !present {
		// Native legacy settings store the grant at the document root. A
		// policy-only document or a nested unselected cache is not a login.
		credentials = settings
	}
	fields, err := geminiTransferOAuth(credentials)
	if err != nil {
		return nil, fmt.Errorf("invalid selected Gemini OAuth credentials")
	}
	access, _ := authfile.GeminiCredentialString(fields, "access_token", "accessToken")
	refresh, _ := authfile.GeminiCredentialString(fields, "refresh_token", "refreshToken")
	clientID, _ := authfile.GeminiCredentialString(fields, "client_id")
	clientSecret, _ := authfile.GeminiCredentialString(fields, "client_secret")
	idToken, err := authfile.GeminiCredentialString(fields, "id_token", "idToken")
	if err != nil {
		return nil, fmt.Errorf("conflicting selected Gemini identity tokens")
	}
	result := &GeminiIdentity{
		Method: "oauth", fingerprint: geminiDigest(access, refresh),
		clientScope: geminiDigest(clientID, clientSecret), subject: geminiSubject(idToken),
	}
	if refresh != "" {
		result.refresh = geminiDigest(refresh)
	}
	for _, key := range authfile.GeminiExpiryKeys {
		if raw, exists := fields[key]; exists {
			expires, err := authfile.GeminiCredentialExpiry(key, raw)
			if err != nil {
				return nil, fmt.Errorf("invalid selected Gemini credential expiry")
			}
			if access != "" && result.ExpiresAt.IsZero() {
				result.ExpiresAt = expires
			}
		}
	}
	return result, nil
}

func geminiTransferOAuth(credentials []byte) (map[string]json.RawMessage, error) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(credentials, &fields) != nil || fields == nil {
		return nil, fmt.Errorf("invalid Gemini OAuth object")
	}
	// Native saved selection permits empty optional refresh slots. Normalize
	// comparison material only; publication retains the captured file bytes.
	for _, key := range []string{"refresh_token", "refreshToken"} {
		if raw, present := fields[key]; present {
			var value string
			if json.Unmarshal(raw, &value) == nil && strings.TrimSpace(value) == "" && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
				delete(fields, key)
			}
		}
	}
	normalized, _ := json.Marshal(fields)
	if parsed, err := authfile.ParseGeminiOAuth(normalized); err == nil {
		return parsed, nil
	}
	// A complete authorized-user grant can precede its first exchange. It
	// is transferable to an absent destination, but has no access deadline
	// with which to order replacement of an existing account.
	if _, present := fields["access_token"]; present {
		return nil, fmt.Errorf("invalid Gemini access token")
	}
	if _, present := fields["accessToken"]; present {
		return nil, fmt.Errorf("invalid Gemini access token")
	}
	if err := authfile.ValidateCredentialData("gemini", "oauth_creds.json", normalized); err != nil {
		return nil, fmt.Errorf("invalid Gemini refresh-only grant")
	}
	for _, key := range []string{"client_id", "client_secret", "refresh_token"} {
		value, err := authfile.GeminiCredentialString(fields, key)
		if err != nil || value == "" {
			return nil, fmt.Errorf("incomplete Gemini refresh-only grant")
		}
	}
	return fields, nil
}

func readGeminiFile(snapshot CredentialFiles, name string) ([]byte, bool, error) {
	return readCredentialFile(snapshot, "gemini", name, authfile.MaxDiscoveryFileBytes)
}

func geminiDigest(parts ...string) string {
	data, _ := json.Marshal(parts)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func geminiSubject(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	data, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		data, err = base64.URLEncoding.DecodeString(parts[1])
	}
	var claims struct {
		Subject string `json:"sub"`
	}
	if err != nil || json.Unmarshal(data, &claims) != nil || strings.TrimSpace(claims.Subject) == "" {
		return ""
	}
	return geminiDigest(claims.Subject)
}

// CheckGeminiReplacement requires the same selected key or OAuth grant, or a
// renewal carrying the same stable refresh token and client credentials. A
// matching subject alone cannot authorize replacement of another refresh
// family. Callers separately require strictly newer known OAuth expiry.
func CheckGeminiReplacement(current, incoming *GeminiIdentity) error {
	if current == nil || incoming == nil || current.Method != incoming.Method || current.clientScope != incoming.clientScope {
		return fmt.Errorf("gemini authentication method or OAuth client differs")
	}
	if current.subject != "" && incoming.subject != "" && current.subject != incoming.subject {
		return fmt.Errorf("gemini account subjects differ; use a separate profile name")
	}
	if current.fingerprint != "" && current.fingerprint == incoming.fingerprint {
		return nil
	}
	if current.Method == "oauth" && current.refresh != "" && current.refresh == incoming.refresh {
		return nil
	}
	return fmt.Errorf("gemini ownership is unverified for different credentials")
}

// CodexIdentity describes the credential selected by a captured auth.json.
// Offline account and subject claims can reject a conflict, but cannot prove
// ownership of a different refresh family. Private digests retain no tokens.
type CodexIdentity struct {
	Method    string
	ExpiresAt time.Time

	fingerprint string
	refresh     string
	workspace   string
	subject     string
}

func (c *CodexIdentity) String() string   { return "<Codex transfer identity>" }
func (c *CodexIdentity) GoString() string { return c.String() }

// InspectCodex reads only the captured saved profile. A saved keychain, auto
// or ephemeral store cannot lend its identity to an unused auth.json file;
// missing config selects the native file-store default. Host config and
// environment variables never participate in inspecting a peer's snapshot.
func InspectCodex(snapshot CredentialFiles) (*CodexIdentity, error) {
	for _, entry := range snapshot.Entries() {
		name := entry.Name
		for _, canonical := range []string{"auth.json", "config.toml"} {
			if name != canonical && strings.EqualFold(name, canonical) {
				return nil, fmt.Errorf("codex account file has noncanonical filename casing")
			}
		}
	}
	config, _, err := readCodexFile(snapshot, "config.toml")
	if err != nil {
		return nil, err
	}
	if err := codexconfig.CheckFileStoreData(config); err != nil {
		return nil, fmt.Errorf("selected Codex credential store is not a captured file store")
	}
	data, present, err := readCodexFile(snapshot, "auth.json")
	if err != nil {
		return nil, err
	}
	if !present {
		return nil, fmt.Errorf("selected Codex auth.json is missing")
	}
	credential, err := authfile.ParseCodexCredential(data)
	if err != nil {
		return nil, fmt.Errorf("invalid selected Codex credentials")
	}
	result := &CodexIdentity{Method: credential.Mode}
	if credential.Mode == "api-key" {
		result.fingerprint = codexDigest(credential.APIKey)
		return result, nil
	}
	result.fingerprint = codexDigest(credential.AccessToken, credential.RefreshToken)
	result.workspace = codexDigest(credential.AccountID)
	result.ExpiresAt = credential.AccessExpiresAt
	if credential.RefreshToken != "" {
		result.refresh = codexDigest(credential.RefreshToken)
	}
	if credential.Subject != "" {
		result.subject = codexDigest(credential.Subject)
	}
	return result, nil
}

func readCodexFile(snapshot CredentialFiles, name string) ([]byte, bool, error) {
	limit := authfile.MaxDiscoveryFileBytes
	if name == "config.toml" {
		limit = codexconfig.MaxConfigBytes
	}
	return readCredentialFile(snapshot, "codex", name, limit)
}

func readCredentialFile(snapshot CredentialFiles, provider, name string, limit int64) ([]byte, bool, error) {
	for _, entry := range snapshot.Entries() {
		if entry.Name != name {
			continue
		}
		if entry.Dir || !entry.Mode.IsRegular() || entry.Size < 0 {
			return nil, true, fmt.Errorf("%s account file is not a regular file: %s", provider, name)
		}
		if entry.Size > limit {
			return nil, true, fmt.Errorf("%s account file exceeds its supported size: %s", provider, name)
		}
	}
	data, present, err := snapshot.ReadFile(name)
	if err == nil && present && int64(len(data)) > limit {
		return nil, true, fmt.Errorf("%s account file exceeds its supported size: %s", provider, name)
	}
	return data, present, err
}

func codexDigest(parts ...string) string {
	data, _ := json.Marshal(parts)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// CheckCodexReplacement requires the same selected key or OAuth grant, or an
// unchanged refresh credential scoped to the same workspace. Unsigned JWT
// claims and email labels cannot authorize a new refresh family. Callers must
// separately require a strictly later, known selected access-token expiry.
func CheckCodexReplacement(current, incoming *CodexIdentity) error {
	if current == nil || incoming == nil || current.Method != incoming.Method {
		return fmt.Errorf("codex authentication methods differ")
	}
	if current.workspace != incoming.workspace {
		return fmt.Errorf("codex account or workspace differs; use a separate profile name")
	}
	if current.subject != "" && incoming.subject != "" && current.subject != incoming.subject {
		return fmt.Errorf("codex account subjects differ; use a separate profile name")
	}
	if current.fingerprint != "" && current.fingerprint == incoming.fingerprint {
		return nil
	}
	if current.Method == "oauth" && current.refresh != "" && current.refresh == incoming.refresh {
		return nil
	}
	return fmt.Errorf("codex ownership is unverified for different credentials")
}

// CursorIdentity identifies the selected saved key or complete session grant.
// Cursor session tokens do not establish a renewable family. Account labels,
// unsigned JWT claims and a cached access token beside an API key cannot prove
// ownership of a different selected credential.
type CursorIdentity struct {
	Method string

	fingerprint string
}

func (c *CursorIdentity) String() string   { return "<Cursor transfer identity>" }
func (c *CursorIdentity) GoString() string { return c.String() }

// InspectCursor admits only the captured native auth.json credential. Native
// keychain metadata and machine configuration cannot supply a transferable
// login. A saved apiKey owns the selection even beside a cached accessToken.
func InspectCursor(snapshot CredentialFiles) (*CursorIdentity, error) {
	saved, isSnapshot := snapshot.(*Snapshot)
	if snapshot == nil || isSnapshot && saved == nil {
		return nil, fmt.Errorf("cursor credential snapshot is unavailable")
	}
	for _, entry := range snapshot.Entries() {
		name := entry.Name
		for _, canonical := range []string{"auth.json", "cli-config.json", "settings.json", "meta.json"} {
			if name != canonical && strings.EqualFold(name, canonical) {
				return nil, fmt.Errorf("cursor account file has noncanonical filename casing")
			}
		}
	}
	data, present, err := readCredentialFile(snapshot, "cursor", "auth.json", authfile.MaxDiscoveryFileBytes)
	if err != nil {
		return nil, err
	}
	if !present {
		return nil, fmt.Errorf("selected Cursor auth.json is missing; native keychain metadata cannot be transferred")
	}
	fields, err := cursorTransferObject(data)
	if err != nil || authfile.ValidateCredentialData("cursor", "auth.json", data) != nil {
		return nil, fmt.Errorf("invalid selected Cursor credentials")
	}
	var credential struct {
		Access  string
		Refresh string
		Key     string
	}
	// Native property selection is case sensitive. Decoding into a tagged
	// struct would let an ignored APIKEY or AccessToken field choose an owner.
	for name, selected := range map[string]*string{
		"accessToken": &credential.Access, "refreshToken": &credential.Refresh, "apiKey": &credential.Key,
	} {
		raw, exists := fields[name]
		if exists && json.Unmarshal(raw, selected) != nil {
			return nil, fmt.Errorf("invalid selected Cursor credential fields")
		}
	}
	for _, name := range []string{"api_key", "OPENAI_API_KEY"} {
		raw, exists := fields[name]
		if !exists || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			continue
		}
		var value string
		if json.Unmarshal(raw, &value) != nil || value != "" && value != credential.Key {
			return nil, fmt.Errorf("saved Cursor API key fields conflict with the selected native credential")
		}
	}
	method, selected := "oauth", credential.Access
	if credential.Key != "" {
		method, selected = "api-key", credential.Key
	}
	if selected == "" || strings.ContainsAny(selected, " \t\r\n\x00") {
		return nil, fmt.Errorf("selected Cursor credential is empty or contains invalid whitespace")
	}
	parts := []string{method, selected}
	if method == "oauth" {
		if strings.ContainsAny(credential.Refresh, " \t\r\n\x00") {
			return nil, fmt.Errorf("saved Cursor session alias contains invalid whitespace")
		}
		parts = append(parts, credential.Refresh)
	}
	material, _ := json.Marshal(parts)
	digest := sha256.Sum256(material)
	return &CursorIdentity{Method: method, fingerprint: hex.EncodeToString(digest[:])}, nil
}

// Native JSON object keys have one selection meaning. Reject duplicate fields
// before decoding rather than letting a different parser select another key.
func cursorTransferObject(data []byte) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return nil, fmt.Errorf("invalid Cursor credential object")
	}
	fields := make(map[string]json.RawMessage)
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok {
			return nil, fmt.Errorf("invalid Cursor credential object")
		}
		if _, exists := fields[name]; exists {
			return nil, fmt.Errorf("duplicate Cursor credential field")
		}
		var raw json.RawMessage
		if decoder.Decode(&raw) != nil {
			return nil, fmt.Errorf("invalid Cursor credential object")
		}
		fields[name] = raw
	}
	end, err := decoder.Token()
	if err != nil || end != json.Delim('}') || decoder.Decode(&struct{}{}) != io.EOF {
		return nil, fmt.Errorf("invalid Cursor credential object")
	}
	return fields, nil
}

// CheckCursorReplacement requires an exact selected key or session grant.
// A new browser login is independent even if its labels or JWT subject match.
// This check proves continuity only; it does not order otherwise equal keys or
// grants by unrelated file timestamps, metadata or cached-session expiry.
func CheckCursorReplacement(current, incoming *CursorIdentity) error {
	if current == nil || incoming == nil || current.Method != incoming.Method {
		return fmt.Errorf("cursor authentication methods differ")
	}
	if current.fingerprint != "" && current.fingerprint == incoming.fingerprint {
		return nil
	}
	return fmt.Errorf("cursor selected credentials differ; use a separate profile name")
}

// Prepare copies a captured profile into an empty private directory and binds
// its account labels to the selected credentials. It never contacts a provider
// or changes either token. Callers own the staging directory's lifetime.
func Prepare(source *Snapshot, destination, provider string) (*Snapshot, error) {
	if !source.Exists() {
		return nil, fmt.Errorf("source profile is missing")
	}
	if pathsOverlap(source.Path(), destination) {
		return nil, fmt.Errorf("profile staging overlaps its source")
	}
	if err := validateDirectory(destination, true); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(destination, 0700); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(destination)
	if err != nil {
		return nil, err
	}
	if len(entries) != 0 {
		return nil, fmt.Errorf("profile staging directory is not empty")
	}
	if err := os.Chmod(destination, 0700); err != nil {
		return nil, err
	}
	if err := source.Check(); err != nil {
		return nil, err
	}
	var claude *ClaudeIdentity
	omittedFile := ""
	if strings.EqualFold(provider, "claude") {
		claude, err = InspectClaude(source)
		if err != nil {
			return nil, err
		}
		if claude.Binding != nil {
			omittedFile = identity.ClaudeIdentityCacheFile
		}
	}
	if err := source.copyTo(destination, omittedFile); err != nil {
		return nil, fmt.Errorf("copy profile: %w", err)
	}
	if claude != nil {
		if err := prepareClaudeMetadata(source, destination, claude); err != nil {
			return nil, err
		}
	}
	if err := source.Check(); err != nil {
		return nil, err
	}
	return Capture(destination)
}

func prepareClaudeMetadata(source *Snapshot, destination string, claude *ClaudeIdentity) error {
	if claude.Binding != nil && claude.BindingFile != "meta.json" {
		metadata, exists, err := readClaudeFile(source, "meta.json")
		if err != nil {
			return err
		}
		var envelope map[string]json.RawMessage
		if exists {
			if json.Unmarshal(metadata, &envelope) != nil || envelope == nil {
				return fmt.Errorf("invalid Claude identity metadata")
			}
		} else {
			envelope = make(map[string]json.RawMessage)
		}
		envelope["claude_identity"], err = json.Marshal(claude.Binding)
		if err != nil {
			return fmt.Errorf("encode Claude identity binding")
		}
		metadata, err = json.MarshalIndent(envelope, "", "  ")
		if err != nil {
			return fmt.Errorf("encode Claude identity metadata")
		}
		if err := writeBytes(filepath.Join(destination, "meta.json"), metadata); err != nil {
			return err
		}
	}
	settings, exists, err := readClaudeFile(source, ".claude.json")
	if err != nil || !exists {
		return err
	}
	var account json.RawMessage
	if claude.Binding != nil {
		account, err = json.Marshal(struct {
			AccountID      string `json:"accountUuid"`
			OrganizationID string `json:"organizationUuid"`
			Email          string `json:"emailAddress,omitempty"`
			Organization   string `json:"organizationName,omitempty"`
		}{claude.Binding.Identity.AccountID, claude.Binding.Identity.OrganizationID,
			claude.Binding.Identity.Email, claude.Binding.Identity.Organization})
		if err != nil {
			return fmt.Errorf("encode verified Claude account")
		}
	}
	settings, err = claudesettings.WithOAuthAccount(settings, account)
	if err != nil {
		return fmt.Errorf("invalid Claude account settings")
	}
	return writeBytes(filepath.Join(destination, ".claude.json"), settings)
}

// Options configures one complete profile publication. Callers must already
// hold the destination vault mutation lock and authorize replacement. Hooks
// also let remote peers guard the source held under their separate vault lock.
type Options struct {
	Provider      string
	CheckSource   func() error
	BeforePublish func(source, destination string)
	Rename        func(source, destination string) error
}

// Publish stages, normalizes, and publishes one captured profile. A replacement
// retains the complete previous generation outside selectable profile names.
// On failure, rollback only touches a generation still owned by this operation;
// an independently changed login stays in place, with the old recovery retained.
func Publish(source, destination *Snapshot, opts *Options) (string, error) {
	if opts == nil {
		return "", fmt.Errorf("profile transfer options are required")
	}
	src, dst := source.Path(), destination.Path()
	if pathsOverlap(src, dst) {
		return "", fmt.Errorf("profile transfer source and destination overlap")
	}
	if err := destination.Check(); err != nil {
		return "", err
	}
	parent := filepath.Dir(dst)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return "", fmt.Errorf("create profile parent: %w", err)
	}
	if err := destination.checkAncestors(); err != nil {
		return "", err
	}
	parentInfo, err := os.Lstat(parent)
	if err != nil || !parentInfo.IsDir() {
		return "", changed(parent)
	}
	parentRoot, err := os.OpenRoot(parent)
	if err != nil {
		return "", fmt.Errorf("open profile parent: %w", err)
	}
	defer parentRoot.Close()
	openedParent, err := parentRoot.Stat(".")
	if err != nil || !sameObject(parentInfo, openedParent) {
		return "", changed(parent)
	}
	checkParent := func() error {
		if err := destination.checkAncestors(); err != nil {
			return err
		}
		current, err := os.Lstat(parent)
		if err != nil || !sameObject(parentInfo, current) {
			return changed(parent)
		}
		return nil
	}
	if err := checkParent(); err != nil {
		return "", err
	}
	tmpDir, err := os.MkdirTemp(parent, "_caam-vault-backup~import-*")
	if err != nil {
		return "", fmt.Errorf("create profile stage: %w", err)
	}
	stageName := filepath.Base(tmpDir)
	stageInfo, err := os.Lstat(tmpDir)
	if err != nil || !stageInfo.IsDir() {
		return "", changed(tmpDir)
	}
	ownedStage, err := parentRoot.Lstat(stageName)
	if err != nil || !sameObject(stageInfo, ownedStage) {
		// The parent changed while the name was reserved; preserve any stage
		// whose ownership cannot be established through the captured parent.
		return "", changed(parent)
	}
	keepStage := false
	defer func() {
		if keepStage || checkParent() != nil {
			return
		}
		current, err := parentRoot.Lstat(stageName)
		if err == nil && sameObject(ownedStage, current) {
			// Never remove an independent directory that reused this stage name.
			parentRoot.RemoveAll(stageName)
		}
	}()
	if err := checkParent(); err != nil {
		return "", err
	}
	prepared, err := Prepare(source, tmpDir, opts.Provider)
	if err != nil {
		return "", err
	}
	if opts.BeforePublish != nil {
		opts.BeforePublish(src, dst)
	}
	checkSource := func() error {
		if err := source.Check(); err != nil {
			return err
		}
		if opts.CheckSource != nil {
			return opts.CheckSource()
		}
		return nil
	}
	if err := checkSource(); err != nil {
		return "", err
	}
	if err := destination.Check(); err != nil {
		return "", err
	}
	if err := prepared.Check(); err != nil {
		return "", err
	}
	rename := opts.Rename
	if rename == nil {
		rename = os.Rename
	}
	var backupDir, backupPath string
	if destination.Exists() {
		backupDir, err = os.MkdirTemp(parent, "_caam-vault-backup~bundle-*")
		if err != nil {
			return "", fmt.Errorf("reserve previous profile: %w", err)
		}
		backupPath = filepath.Join(backupDir, "profile")
		if err := rename(dst, backupPath); err != nil {
			os.Remove(backupDir)
			return "", fmt.Errorf("preserve previous profile: %w", err)
		}
	}
	restore := func(cause error) (string, error) {
		if backupPath != "" {
			if _, err := os.Lstat(dst); !os.IsNotExist(err) {
				return backupPath, fmt.Errorf("%w; destination changed; previous profile preserved at %s", cause, backupPath)
			}
			if err := rename(backupPath, dst); err != nil {
				return backupPath, fmt.Errorf("%w; restore failed: %v; previous profile preserved at %s", cause, err, backupPath)
			}
			os.Remove(backupDir)
		}
		return "", cause
	}
	if backupPath != "" {
		if err := destination.CheckAt(backupPath); err != nil {
			return restore(err)
		}
	}
	if err := checkSource(); err != nil {
		return restore(err)
	}
	if err := prepared.Check(); err != nil {
		return restore(err)
	}
	if _, err := os.Lstat(dst); !os.IsNotExist(err) {
		return restore(fmt.Errorf("destination changed before profile publication; retry"))
	}
	if err := rename(tmpDir, dst); err != nil {
		return restore(fmt.Errorf("publish profile: %w", err))
	}
	rollback := func(cause error) (string, error) {
		if err := prepared.CheckAt(dst); err != nil {
			return backupPath, fmt.Errorf("%w; destination changed independently; previous profile retained", cause)
		}
		if err := rename(dst, tmpDir); err != nil {
			return backupPath, fmt.Errorf("%w; cannot withdraw prepared profile: %v", cause, err)
		}
		// A writer racing the previous check may have installed its own login.
		// Restore that generation instead of deleting it during rollback.
		if err := prepared.CheckAt(tmpDir); err != nil {
			if _, statErr := os.Lstat(dst); os.IsNotExist(statErr) {
				if renameErr := rename(tmpDir, dst); renameErr == nil {
					return backupPath, fmt.Errorf("%w; concurrent destination preserved", cause)
				}
			}
			keepStage = true
			return backupPath, fmt.Errorf("%w; concurrent profile preserved at %s", cause, tmpDir)
		}
		return restore(cause)
	}
	if err := prepared.CheckAt(dst); err != nil {
		return backupPath, err
	}
	if err := checkSource(); err != nil {
		return rollback(err)
	}
	if backupPath != "" {
		if err := destination.CheckAt(backupPath); err != nil {
			return rollback(err)
		}
	}
	if err := prepared.CheckAt(dst); err != nil {
		return backupPath, err
	}
	return backupPath, nil
}

func pathsOverlap(a, b string) bool {
	a, errA := filepath.Abs(a)
	b, errB := filepath.Abs(b)
	if errA != nil || errB != nil {
		return true
	}
	return a == b || strings.HasPrefix(a, b+string(os.PathSeparator)) || strings.HasPrefix(b, a+string(os.PathSeparator))
}

func writeBytes(path string, data []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".caam-transfer-*")
	if err != nil {
		return err
	}
	tmp := file.Name()
	defer os.Remove(tmp)
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
