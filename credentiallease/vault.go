package credentiallease

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/vaulttransfer"
)

// VaultAccount is a trusted host's mapping from its own opaque account ID to
// one saved account. Requesting callers must not construct these mappings.
type VaultAccount struct {
	Provider string
	Profile  string
}

type vaultSource struct {
	root       string
	rootInfo   os.FileInfo
	vault      *authfile.Vault
	accounts   map[string]VaultAccount
	healthPath string
}

// NewVaultSource constructs a read-only source for explicitly authorized,
// flat saved profiles. root must be absolute and already exist. A nonempty
// healthPath must be absolute; an empty path disables persisted provider
// rejection checks rather than reading the invoking user's health store.
// The account map is copied and never expanded by directory discovery.
//
// Supported sources are Claude's canonical .credentials.json OAuth grant and
// unambiguous directly stored API keys,
// Codex OAuth and API keys, Gemini saved OAuth and API keys, and Cursor's
// auth.json sessions and API keys. Grok's single native OAuth grant and
// Antigravity's saved native token are also supported. Helpers, external ADC,
// native keychains, legacy Claude OAuth sources and OpenCode are unsupported.
//
// Credential.Bytes contains normalized JSON with api_key, or access_token
// and an optional account_id for Codex workspace routing. It never contains
// refresh tokens, ID tokens, labels, settings or ignored credential slots.
// Method is api-key, oauth, or session. Unknown access expiry remains unknown;
// local inspection does not establish that a provider will accept the grant.
// Known expired access is refused even when a renewal token is present.
//
// No source operation activates, renews, changes process environment, writes
// health, or changes either the vault or native home. CLI cooldowns are not
// read from the usage database; hosts report limits to their scoped provider.
func NewVaultSource(root string, accounts map[string]VaultAccount, healthPath string) (Source, error) {
	if !filepath.IsAbs(root) || root == "" || len(accounts) == 0 || len(accounts) > 1024 ||
		healthPath != "" && !filepath.IsAbs(healthPath) {
		return nil, ErrInvalidRequest
	}
	root = filepath.Clean(root)
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() {
		return nil, ErrUnavailable
	}
	source := &vaultSource{
		root: root, rootInfo: info, vault: authfile.NewVault(root),
		accounts: make(map[string]VaultAccount, len(accounts)), healthPath: healthPath,
	}
	for id, account := range accounts {
		if !validID(id) {
			return nil, ErrInvalidRequest
		}
		switch account.Provider {
		case "claude", "codex", "gemini", "cursor", "grok", "agy":
		default:
			return nil, ErrInvalidRequest
		}
		if vaulttransfer.ValidateProfileRef(account.Provider, account.Profile) != nil {
			return nil, ErrInvalidRequest
		}
		source.accounts[id] = account
	}
	return source, nil
}

func (s *vaultSource) String() string   { return "<saved credential source>" }
func (s *vaultSource) GoString() string { return s.String() }

func (s *vaultSource) checkRoot() error {
	info, err := os.Lstat(s.root)
	if err != nil || !info.IsDir() || !os.SameFile(s.rootInfo, info) {
		return ErrStale
	}
	return nil
}

func (s *vaultSource) Capture(ctx context.Context, accountID string) (Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	account, ok := s.accounts[accountID]
	if !ok {
		return nil, ErrUnavailable
	}
	if err := s.checkRoot(); err != nil {
		return nil, err
	}
	dir, err := vaulttransfer.ProfilePath(s.root, account.Provider, account.Profile)
	if err != nil {
		return nil, ErrUnavailable
	}
	if err := checkVaultFiles(ctx, dir, account.Provider); err != nil {
		return nil, err
	}
	tree, err := vaulttransfer.Capture(dir)
	if err != nil || !tree.Exists() {
		return nil, ErrUnavailable
	}
	files, err := readCapturedVaultFiles(tree, account.Provider)
	if err != nil {
		return nil, err
	}
	name, method, data, err := authfile.ReadCapturedCredential(account.Provider, files)
	if err != nil {
		return nil, ErrUnavailable
	}
	credential, expiry, fingerprint, err := selectedVaultCredential(account.Provider, name, method, data, files, tree)
	if err != nil {
		return nil, ErrUnavailable
	}
	info, err := health.ParseCapturedExpiry(account.Provider, name, data)
	if err != nil && !errors.Is(err, health.ErrNoExpiry) {
		return nil, ErrUnavailable
	}
	result := &vaultSnapshot{
		source: s, account: account, tree: tree,
		credential: credential, expiry: expiry,
	}
	if info != nil {
		result.fingerprint = info.Fingerprint
	}
	if fingerprint != "" {
		result.fingerprint = fingerprint
	}
	if err := result.Check(ctx); err != nil {
		return nil, err
	}
	return result, nil
}

// Only a bounded flat native snapshot participates. Reject links before
// capture so an authorized profile cannot acquire another source by alias.
func checkVaultFiles(ctx context.Context, dir, tool string) error {
	file, err := os.Open(dir)
	if err != nil {
		return ErrUnavailable
	}
	entries, readErr := file.ReadDir(65)
	closeErr := file.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(entries) > 64 {
		return ErrUnavailable
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() ||
			info.Size() > authfile.CredentialFileSizeLimit(tool, entry.Name()) ||
			authfile.CheckSingleFileLink(filepath.Join(dir, entry.Name()), info) != nil {
			return ErrUnavailable
		}
	}
	return nil
}

// Every selected byte and selector setting comes from the captured digest.
// Native HOME, keychain and mutable path selection never participates. The
// legacy Gemini filename maps to its canonical cache only when it is absent.
func readCapturedVaultFiles(tree *vaulttransfer.Snapshot, tool string) (map[string][]byte, error) {
	var names []string
	switch tool {
	case "claude":
		names = []string{".credentials.json", ".claude.json", "auth.json", "settings.json", "config.json"}
	case "codex":
		names = []string{"auth.json"}
	case "gemini":
		names = []string{"settings.json", "oauth_creds.json", ".env"}
	case "cursor":
		names = []string{"auth.json", "cli-config.json"}
	case "grok":
		names = []string{"auth.json"}
	case "agy":
		names = []string{"antigravity-oauth-token"}
	}
	if tool == "grok" || tool == "agy" {
		for _, entry := range tree.Entries() {
			if strings.EqualFold(entry.Name, names[0]) && entry.Name != names[0] {
				return nil, ErrUnavailable
			}
		}
	}
	files := make(map[string][]byte, len(names))
	for _, name := range names {
		data, present, err := tree.ReadFile(name)
		if err == nil && !present && tool == "gemini" && name == "oauth_creds.json" {
			data, present, err = tree.ReadFile("oauth_credentials.json")
		}
		if err != nil {
			return nil, ErrStale
		}
		if present {
			files[name] = data
		}
	}
	return files, nil
}

type vaultSnapshot struct {
	source      *vaultSource
	account     VaultAccount
	tree        *vaulttransfer.Snapshot
	credential  Credential
	expiry      time.Time
	fingerprint string
}

func (s *vaultSnapshot) String() string         { return "<saved credential snapshot>" }
func (s *vaultSnapshot) GoString() string       { return s.String() }
func (s *vaultSnapshot) Credential() Credential { return s.credential }
func (s *vaultSnapshot) ExpiresAt() time.Time   { return s.expiry }

func (s *vaultSnapshot) Check(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.source.checkRoot() != nil || s.tree.Check() != nil {
		return ErrStale
	}
	if !s.expiry.IsZero() && !time.Now().Before(s.expiry) {
		return ErrExpired
	}
	// Receipt evidence is checked against captured bytes, never a fresh
	// mutable path that might temporarily contain a different renewal grant.
	if s.account.Provider == "codex" || s.account.Provider == "gemini" {
		files, err := readCapturedVaultFiles(s.tree, s.account.Provider)
		if err != nil {
			return err
		}
		if s.source.vault.CheckSelectedRenewal(s.account.Provider, files) != nil {
			return ErrUnavailable
		}
	}
	if s.source.healthPath != "" {
		if err := checkVaultRejection(s.source.healthPath, s.account, s.fingerprint); err != nil {
			return err
		}
	}
	if s.source.checkRoot() != nil || s.tree.Check() != nil {
		return ErrStale
	}
	return ctx.Err()
}

// Persisted rejection evidence is optional, but a configured unreadable or
// corrupt store is not evidence of recovery. Avoid Storage's recovery reader:
// it deliberately logs private paths and substitutes an empty store on errors.
func checkVaultRejection(path string, account VaultAccount, fingerprint string) error {
	const maxHealthBytes int64 = 8 << 20
	before, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !before.Mode().IsRegular() || before.Size() > maxHealthBytes ||
		authfile.CheckSingleFileLink(path, before) != nil {
		return ErrUnavailable
	}
	file, err := os.Open(path)
	if err != nil {
		return ErrUnavailable
	}
	opened, statErr := file.Stat()
	if statErr != nil || !sameVaultHealthFile(before, opened) ||
		authfile.CheckSingleFileLink(path, opened) != nil {
		file.Close()
		return ErrUnavailable
	}
	data, readErr := io.ReadAll(io.LimitReader(file, maxHealthBytes+1))
	after, statErr := file.Stat()
	closeErr := file.Close()
	current, pathErr := os.Lstat(path)
	if readErr != nil || statErr != nil || closeErr != nil || pathErr != nil ||
		int64(len(data)) > maxHealthBytes || !sameVaultHealthFile(before, after) ||
		!sameVaultHealthFile(before, current) || authfile.CheckSingleFileLink(path, current) != nil {
		return ErrUnavailable
	}
	return checkVaultHealthData(data, account, fingerprint)
}

func sameVaultHealthFile(before, after os.FileInfo) bool {
	return before != nil && after != nil && after.Mode().IsRegular() &&
		os.SameFile(before, after) && before.Mode() == after.Mode() &&
		before.Size() == after.Size() && before.ModTime().Equal(after.ModTime())
}

func checkVaultHealthData(data []byte, account VaultAccount, fingerprint string) error {
	root, err := vaultJSONObject(data)
	if err != nil || vaultShadowedFields(root, "version", "profiles", "updated_at") {
		return ErrUnavailable
	}
	if raw, present := root["version"]; present {
		var version int
		if json.Unmarshal(raw, &version) != nil {
			return ErrUnavailable
		}
	}
	if raw, present := root["updated_at"]; present {
		var updated time.Time
		if json.Unmarshal(raw, &updated) != nil {
			return ErrUnavailable
		}
	}
	profiles, err := vaultJSONObject(root["profiles"])
	if err != nil {
		return ErrUnavailable
	}
	raw, present := profiles[account.Provider+"/"+account.Profile]
	if !present {
		return nil
	}
	// Decode only this authorized account. A malformed typed record for
	// another scope must not expose its details or disable this credential.
	fields, err := vaultJSONObject(raw)
	if err != nil || vaultShadowedFields(fields, "provider_rejected_at", "provider_rejection",
		"rejected_fingerprint", "last_verified_at", "verified_fingerprint") {
		return ErrUnavailable
	}
	var current health.ProfileHealth
	if json.Unmarshal(raw, &current) != nil {
		return ErrUnavailable
	}
	current.CredentialFingerprint = fingerprint
	if current.ProviderRejected() {
		return ErrUnavailable
	}
	return nil
}

// Go's struct decoder accepts case variants and null values. Neither may
// shadow the canonical fields that carry a provider's rejection decision.
func vaultShadowedFields(fields map[string]json.RawMessage, names ...string) bool {
	for key, value := range fields {
		for _, name := range names {
			if strings.EqualFold(key, name) &&
				(key != name || bytes.Equal(bytes.TrimSpace(value), []byte("null"))) {
				return true
			}
		}
	}
	return false
}

// Reject duplicate keys and trailing values before decoding an evidence
// object. Nested profile objects are checked separately for the selected row.
func vaultJSONObject(data []byte) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return nil, ErrUnavailable
	}
	fields := make(map[string]json.RawMessage)
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return nil, ErrUnavailable
		}
		if _, duplicate := fields[key]; duplicate {
			return nil, ErrUnavailable
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return nil, ErrUnavailable
		}
		fields[key] = value
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return nil, ErrUnavailable
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrUnavailable
	}
	return fields, nil
}

func selectedVaultCredential(tool, name, method string, data []byte, files map[string][]byte, tree vaulttransfer.CredentialFiles) (Credential, time.Time, string, error) {
	var expiry time.Time
	var key, access, accountID, fingerprint string
	switch tool {
	case "claude":
		var err error
		key, err = selectedVaultClaudeKey(files)
		if err != nil {
			return Credential{}, expiry, "", ErrUnavailable
		}
		if _, err := vaulttransfer.InspectClaude(tree); err != nil {
			return Credential{}, expiry, "", ErrUnavailable
		}
		if key != "" {
			method = "api-key"
			fingerprint = health.ClaudeAPIKeyFingerprint(key)
			break
		}
		if name != ".credentials.json" {
			return Credential{}, expiry, "", ErrUnavailable
		}
		var fields map[string]json.RawMessage
		var grant map[string]json.RawMessage
		if json.Unmarshal(data, &fields) != nil || json.Unmarshal(fields["claudeAiOauth"], &grant) != nil ||
			json.Unmarshal(grant["accessToken"], &access) != nil {
			return Credential{}, expiry, "", ErrUnavailable
		}
		info, err := health.ParseClaudeCredentialExpiry(name, data)
		if err != nil && !errors.Is(err, health.ErrNoExpiry) {
			return Credential{}, expiry, "", ErrUnavailable
		}
		if info != nil {
			expiry = info.ExpiresAt
		}
		method = "oauth"
	case "codex":
		if name != "auth.json" {
			return Credential{}, expiry, "", ErrUnavailable
		}
		if _, err := vaulttransfer.InspectCodex(tree); err != nil {
			return Credential{}, expiry, "", ErrUnavailable
		}
		selected, err := authfile.ParseCodexCredential(data)
		if err != nil || method != selected.Mode {
			return Credential{}, expiry, "", ErrUnavailable
		}
		key, access, accountID = selected.APIKey, selected.AccessToken, selected.AccountID
		expiry = selected.AccessExpiresAt
	case "gemini":
		selected, err := vaulttransfer.InspectGemini(tree)
		if err != nil || selected.Method != method {
			return Credential{}, expiry, "", ErrUnavailable
		}
		if method == "api-key" {
			key, err = authfile.GeminiSelectedAPIKey(data)
		} else {
			var fields map[string]json.RawMessage
			if json.Unmarshal(data, &fields) != nil {
				return Credential{}, expiry, "", ErrUnavailable
			}
			access, err = authfile.GeminiCredentialString(fields, "access_token", "accessToken")
		}
		if err != nil {
			return Credential{}, expiry, "", ErrUnavailable
		}
		expiry = selected.ExpiresAt
	case "cursor":
		if name != "auth.json" {
			return Credential{}, expiry, "", ErrUnavailable
		}
		selected, err := vaulttransfer.InspectCursor(tree)
		if err != nil {
			return Credential{}, expiry, "", ErrUnavailable
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(data, &fields) != nil {
			return Credential{}, expiry, "", ErrUnavailable
		}
		if selected.Method == "api-key" {
			method = "api-key"
			if json.Unmarshal(fields["apiKey"], &key) != nil {
				return Credential{}, expiry, "", ErrUnavailable
			}
		} else {
			method = "session"
			if json.Unmarshal(fields["accessToken"], &access) != nil {
				return Credential{}, expiry, "", ErrUnavailable
			}
			if claims, err := identity.ExtractFromJWT(access); err == nil {
				expiry = claims.ExpiresAt
			}
		}
	case "grok", "agy":
		var err error
		access, expiry, err = selectedVaultNativeAccess(tool, data)
		if err != nil {
			return Credential{}, expiry, "", ErrUnavailable
		}
		method = "oauth"
	default:
		return Credential{}, expiry, "", ErrUnavailable
	}
	values := make(map[string]string)
	if method == "api-key" {
		if strings.TrimSpace(key) == "" {
			return Credential{}, expiry, "", ErrUnavailable
		}
		values["api_key"] = key
	} else {
		if strings.TrimSpace(access) == "" {
			return Credential{}, expiry, "", ErrUnavailable
		}
		values["access_token"] = access
		if accountID != "" {
			values["account_id"] = accountID
		}
	}
	normalized, err := json.Marshal(values)
	if err != nil {
		return Credential{}, expiry, "", ErrUnavailable
	}
	return NewCredential(tool, method, normalized), expiry, fingerprint, nil
}

// Selection has already passed the native single-grant validator. Interpret
// only that grant, never Grok configuration, sibling Google credentials, or an
// identity token. Health applies its strict case checks separately before the
// resulting snapshot can be returned to a caller.
func selectedVaultNativeAccess(tool string, data []byte) (string, time.Time, error) {
	trimmed := bytes.TrimSpace(data)
	if tool == "agy" && len(trimmed) > 0 && trimmed[0] != '{' {
		access := string(trimmed)
		expiry, err := vaultNativeAccessExpiry(nil, access)
		return access, expiry, err
	}
	root, err := vaultJSONObject(data)
	if err != nil {
		return "", time.Time{}, err
	}
	grant := root
	keys := []string{"access_token", "accessToken", "token"}
	if tool == "grok" {
		keys = []string{"key", "access_token", "accessToken"}
		flat := false
		for _, key := range keys {
			if _, present := root[key]; present {
				flat = true
			}
		}
		if !flat {
			if len(root) != 1 {
				return "", time.Time{}, ErrUnavailable
			}
			for _, raw := range root {
				grant, err = vaultJSONObject(raw)
			}
		}
	} else if raw := bytes.TrimSpace(root["token"]); len(raw) > 0 && raw[0] == '{' {
		grant, err = vaultJSONObject(raw)
	}
	if err != nil {
		return "", time.Time{}, err
	}
	var access string
	for _, key := range keys {
		raw, present := grant[key]
		if !present || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			continue
		}
		var value string
		if json.Unmarshal(raw, &value) != nil {
			return "", time.Time{}, ErrUnavailable
		}
		value = strings.TrimSpace(value)
		if value != "" {
			if access != "" && access != value {
				return "", time.Time{}, ErrUnavailable
			}
			access = value
		}
	}
	if access == "" {
		return "", time.Time{}, ErrUnavailable
	}
	expiry, err := vaultNativeAccessExpiry(grant, access)
	return access, expiry, err
}

// Access-only leases cannot rely on a native CLI renewing the grant. Each
// declared absolute access deadline and the access JWT may shorten the lease;
// an expired alias cannot be hidden behind a later one. Relative lifetimes
// count only with a captured issuance timestamp, never with the read time.
func vaultNativeAccessExpiry(grant map[string]json.RawMessage, access string) (time.Time, error) {
	var expiry time.Time
	bound := func(candidate time.Time) {
		if !candidate.IsZero() && (expiry.IsZero() || candidate.Before(expiry)) {
			expiry = candidate
		}
	}
	for _, key := range []string{"expires_at", "expiresAt", "expires", "expiry_date", "expiry"} {
		if raw, present := grant[key]; present {
			candidate, err := vaultNativeAbsoluteExpiry(key, raw)
			if err != nil {
				return time.Time{}, err
			}
			bound(candidate)
		}
	}
	var issued time.Time
	for _, key := range []string{"issued_at", "issuedTime"} {
		if raw, present := grant[key]; present {
			candidate, err := vaultNativeAbsoluteExpiry(key, raw)
			if err != nil {
				return time.Time{}, err
			}
			if issued.IsZero() || candidate.Before(issued) {
				issued = candidate
			}
		}
	}
	for _, key := range []string{"expires_in", "expiresIn"} {
		if raw, present := grant[key]; present {
			var number json.Number
			if json.Unmarshal(raw, &number) != nil {
				return time.Time{}, ErrUnavailable
			}
			seconds, err := number.Int64()
			const maxLifetime = int64((1<<63 - 1) / time.Second)
			if err != nil || seconds <= 0 || seconds > maxLifetime {
				return time.Time{}, ErrUnavailable
			}
			if !issued.IsZero() {
				candidate := issued.Add(time.Duration(seconds) * time.Second)
				if candidate.UTC().Year() > 9999 {
					return time.Time{}, ErrUnavailable
				}
				bound(candidate)
			}
		}
	}
	jwtExpiry, err := vaultNativeJWTExpiry(access)
	if err != nil {
		return time.Time{}, err
	}
	bound(jwtExpiry)
	return expiry, nil
}

func vaultNativeAbsoluteExpiry(key string, raw json.RawMessage) (time.Time, error) {
	// Native Grok also writes numeric strings. Normalize their representation
	// before using the shared bounded seconds/milliseconds parser.
	var text string
	if json.Unmarshal(raw, &text) == nil {
		text = strings.TrimSpace(text)
		if number, err := strconv.ParseInt(text, 10, 64); err == nil {
			raw = []byte(strconv.FormatInt(number, 10))
		} else {
			raw, _ = json.Marshal(text)
		}
	}
	expiry, err := authfile.GeminiCredentialExpiry(key, raw)
	if err != nil {
		return time.Time{}, ErrUnavailable
	}
	return expiry, nil
}

func vaultNativeJWTExpiry(access string) (time.Time, error) {
	parts := strings.Split(access, ".")
	if len(parts) != 3 {
		return time.Time{}, nil
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		payload, err = base64.URLEncoding.DecodeString(parts[1])
	}
	if err != nil || !bytes.HasPrefix(bytes.TrimSpace(payload), []byte("{")) {
		return time.Time{}, nil // Dots alone do not make an opaque token a JWT.
	}
	claims, err := vaultJSONObject(payload)
	if err != nil || vaultShadowedFields(claims, "exp") {
		return time.Time{}, ErrUnavailable
	}
	raw, present := claims["exp"]
	if !present {
		return time.Time{}, nil
	}
	var number json.Number
	if json.Unmarshal(raw, &number) != nil {
		return time.Time{}, ErrUnavailable
	}
	seconds, err := number.Int64()
	if err != nil || seconds <= 0 || seconds > 253402300799 {
		return time.Time{}, ErrUnavailable
	}
	return time.Unix(seconds, 0), nil
}

// A primary OAuth file does not override Claude's preserved settings. Share the
// saved-key and route validators used by active verification and isolated
// execution, while checking only the immutable captured documents. No helper,
// ambient key, alternate endpoint, or conflicting key can lend an ignored OAuth
// grant to the authorized account.
func selectedVaultClaudeKey(files map[string][]byte) (string, error) {
	for _, name := range []string{"settings.json", "auth.json", ".claude.json"} {
		data, present := files[name]
		if !present {
			continue
		}
		fields, err := vaultJSONObject(data)
		if err != nil || vaultShadowedFields(fields,
			"apiKeyHelper", "apiKey", "api_key", "primaryApiKey", "oauthToken", "sessionKey",
			"forceLoginGatewayUrl", "forceLoginMethod", "env", "access_token", "accessToken",
			"refresh_token", "refreshToken", "claudeAiOauth") {
			return "", ErrUnavailable
		}
		if env, present := fields["env"]; present {
			if _, err := vaultJSONObject(env); err != nil {
				return "", ErrUnavailable
			}
		}
	}
	key, helper, err := authfile.ClaudeStoredAPIKey(files)
	if err != nil || helper {
		return "", ErrUnavailable
	}
	if key != "" {
		if _, hasOAuth := files[".credentials.json"]; hasOAuth || authfile.ValidateClaudeAPIKeySelection(files) != nil {
			return "", ErrUnavailable
		}
		return key, nil
	}
	for _, name := range []string{"settings.json", "auth.json", ".claude.json"} {
		data, present := files[name]
		if !present {
			continue
		}
		validate := authfile.ValidateClaudeOAuthSettings
		if name == ".claude.json" {
			validate = authfile.ValidateClaudeOAuthState
		}
		if validate(data) != nil {
			return "", ErrUnavailable
		}
	}
	return "", nil
}
