// Package health provides token expiry parsing for all supported providers.
//
// Each provider stores OAuth tokens differently. This file contains parsers
// that extract token expiration times from auth files.
package health

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/keychain"
)

// ErrNoExpiry indicates that expiry information could not be determined.
var ErrNoExpiry = errors.New("expiry not found in auth file")

// ErrNoAuthFile indicates that the auth file does not exist.
var ErrNoAuthFile = errors.New("auth file not found")

// CursorReloginLead gives operators time to replace a non-renewable Cursor
// session login before its hard deadline interrupts unattended work.
const CursorReloginLead = 7 * 24 * time.Hour

// ExpiryInfo contains parsed token expiry information.
type ExpiryInfo struct {
	// ExpiresAt is when the token expires.
	ExpiresAt time.Time

	// HasRefreshToken indicates that a usable refresh token is available.
	// Cursor leaves it false: its refreshToken field cannot renew the login.
	HasRefreshToken bool

	// SelfRefreshing reports that the provider's own CLI renews this access
	// token in place from the refresh token stored beside it, and that caam
	// neither can nor should refresh it. Claude Code works this way (see
	// refresh.ClaudeRefreshDisabled): its access tokens live only a few
	// hours and are renewed on next use, so a short TTL is routine lifecycle
	// rather than a fault to warn about (PR #84).
	//
	// It answers only "must caam stay out of the way?". Cursor API-key logins
	// also qualify: cursor-agent re-mints their tokens from the stored API
	// key. So do Gemini CLI's native OAuth caches, which only the CLI's
	// built-in OAuth client can renew (issue #123). Whether a lapsed token
	// needs a human is the separate Renewable question below.
	SelfRefreshing bool

	// Renewable reports that an expired or expiring access token here can be
	// renewed WITHOUT a human re-authenticating: a refresh token is stored
	// beside it, or the provider's CLI renews the credential in place.
	//
	// This is deliberately distinct from SelfRefreshing (issue #102). The two
	// answer different questions and Codex answers them differently:
	//
	//   - "Does this credential need a refresh soon?" — SelfRefreshing says
	//     caam must not act. For Codex the answer is yes: caam
	//     has a Codex refresher and a pool refresher that both run off the
	//     expiry signal, so the warning must survive.
	//   - "Is this account unusable until someone logs in again?" — Renewable
	//     says no. A Codex profile whose access token lapsed but whose refresh
	//     token is present is live; the CLI renews it on next use. Reporting
	//     it as expired made healthy profiles look dead in `caam ls` and had
	//     controllers route around working accounts.
	//
	// OAuth providers set it from HasRefreshToken. Cursor sets it only from
	// a stored apiKey, never from its misleading refreshToken field. A
	// self-refreshing credential is renewable by construction.
	Renewable bool

	// ReloginWarningLead widens the warning window for credentials that need a human
	// login to replace them. It is derived from the credential at report time,
	// never persisted, and ignored for renewable credentials.
	ReloginWarningLead time.Duration `json:"-"`

	// Fingerprint identifies the credential that was parsed (see
	// CodexCredentialFingerprint). Cursor uses it to warn once per login.
	// It is derived from credential material, never unrelated configuration.
	Fingerprint string

	// Source describes where the expiry was parsed from.
	Source string
}

// ParseLiveExpiry reads only the credential captured from the supplied native
// file set. It never creates a keychain mirror or borrows a saved profile,
// isolated profile, or ambient API key. Unknown expiry remains unknown; a
// readable grant still carries its fingerprint for provider-verdict matching.
func ParseLiveExpiry(fileSet authfile.AuthFileSet) (*ExpiryInfo, error) {
	name, data, err := authfile.ReadLiveCredential(fileSet)
	if err != nil {
		if errors.Is(err, authfile.ErrGeminiExternalADC) {
			return nil, ErrNoExpiry
		}
		if errors.Is(err, authfile.ErrNoCredentials) {
			return nil, ErrNoAuthFile
		}
		return nil, err
	}
	info, err := ParseCredentialExpiry(fileSet.Tool, name, data)
	if err != nil {
		return nil, err
	}
	for _, spec := range fileSet.Files {
		if filepath.Base(spec.Path) == name {
			info.Source = spec.Path
			break
		}
	}
	return info, nil
}

// ParseCredentialExpiry derives expiry, renewal policy and a fingerprint from
// one captured selected credential. Callers resolve and validate native or
// saved authentication selection before supplying these bytes. No files,
// keychain items, ambient credentials or sibling grants are consulted here.
// A readable opaque token retains its fingerprint even with unknown expiry,
// so a provider verdict can still be bound to that exact credential.
func ParseCredentialExpiry(provider, name string, data []byte) (*ExpiryInfo, error) {
	if provider == "claude" || provider == "codex" || provider == "cursor" || provider == "grok" || (provider == "gemini" && name != ".env") {
		var object map[string]json.RawMessage
		if err := json.Unmarshal(data, &object); err != nil || object == nil {
			return nil, fmt.Errorf("%w: %s credential must be a JSON object", authfile.ErrInvalidCredentials, provider)
		}
	}
	var info *ExpiryInfo
	var err error
	switch provider {
	case "claude":
		info, err = ParseClaudeCredentialExpiry(name, data)
	case "codex":
		if key, selected, modeErr := authfile.CodexSelectedAPIKey(data); modeErr != nil {
			return nil, modeErr
		} else if selected {
			info = &ExpiryInfo{Renewable: true, SelfRefreshing: true, Fingerprint: credentialFingerprint("codex-api-key\x00" + key)}
			break
		}
		info, err = parseCodexAuthJSON(data)
		fingerprint := CodexCredentialFingerprint(data)
		if errors.Is(err, ErrNoExpiry) && fingerprint != "" {
			info, err = &ExpiryInfo{}, nil
		}
		if info != nil {
			info.Fingerprint = fingerprint
		}
	case "cursor":
		if name != "auth.json" {
			// Metadata-only native-keychain logins have no readable grant.
			if _, err := authfile.CursorConfigAuthInfo(data); err != nil {
				return nil, err
			}
			return nil, ErrNoExpiry
		}
		if ok, shapeErr := authfile.CursorCredentialMaterial(data); shapeErr != nil || !ok {
			return nil, fmt.Errorf("%w: Cursor auth has no valid accessToken or apiKey", authfile.ErrInvalidCredentials)
		}
		info, err = parseCursorAuthJSON(data)
	case "gemini":
		if name == ".env" {
			info, err = parseLiveGeminiAPIKey(data)
		} else {
			info, err = parseLiveOAuthJSON(data)
			if info != nil {
				info.SelfRefreshing = geminiCLIRenews(data, info)
			}
		}
	case "grok":
		info, err = parseLiveGrokJSON(data)
	case "agy":
		info, err = ParseAgyToken(data)
	default:
		return nil, ErrNoExpiry
	}
	if err != nil {
		return nil, err
	}
	if info == nil {
		return nil, ErrNoExpiry
	}
	if provider != "cursor" {
		info.Renewable = info.Renewable || info.HasRefreshToken
		info.SelfRefreshing = info.SelfRefreshing || (provider == "claude" && info.HasRefreshToken)
	}
	info.Source = name
	return info, nil
}

// ParseClaudeCredentialExpiry inspects one captured Claude credential. The
// filename determines the selected grant. It never searches siblings, reads the
// keychain, or infers a saved grant's issue time from the inspection time.
func ParseClaudeCredentialExpiry(path string, data []byte) (*ExpiryInfo, error) {
	var root map[string]json.RawMessage
	if json.Unmarshal(data, &root) != nil || root == nil {
		return nil, fmt.Errorf("invalid selected Claude credential document")
	}
	name := filepath.Base(path)
	if name == "auth.json" || name == ".claude.json" {
		// A key/session credential cannot inherit an OAuth deadline left in
		// the same document. Ambiguous mixed modes also have no proven TTL.
		for _, key := range []string{"apiKey", "api_key", "primaryApiKey", "sessionKey", "apiKeyHelper"} {
			if raw, present := root[key]; present {
				var value string
				if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || json.Unmarshal(raw, &value) != nil {
					return nil, fmt.Errorf("invalid selected Claude credential metadata")
				}
				if strings.TrimSpace(value) != "" {
					return nil, ErrNoExpiry
				}
			}
		}
	}
	var info *ExpiryInfo
	var err error
	switch name {
	case ".credentials.json":
		if ok, shapeErr := authfile.ClaudeCredentialMaterial(data, ".credentials.json"); shapeErr != nil || !ok {
			return nil, fmt.Errorf("invalid selected Claude OAuth credentials")
		}
		// Modern credentials use explicit Unix milliseconds.
		info, err = parseClaudeCredentialsJSON(data)
	case "auth.json":
		info, err = parseSavedClaudeOAuth(data)
	case ".claude.json":
		raw, exists := root["oauthToken"]
		if !exists {
			// Older saved profiles stored the OAuth grant at the document
			// root. Preserve that layout without taking expiry metadata from
			// a sibling grant or from settings-only documents.
			info, err = parseSavedClaudeOAuth(data)
			break
		}
		var token string
		if json.Unmarshal(raw, &token) == nil {
			if strings.TrimSpace(token) == "" {
				return nil, ErrNoExpiry
			}
			// A bare legacy token carries no bound expiry or refresh grant.
			info = &ExpiryInfo{Fingerprint: credentialFingerprint(token)}
		} else {
			info, err = parseSavedClaudeOAuth(raw)
		}
	default:
		return nil, ErrNoExpiry
	}
	if err != nil {
		if errors.Is(err, ErrNoExpiry) {
			return nil, ErrNoExpiry
		}
		return nil, fmt.Errorf("invalid selected Claude credential metadata")
	}
	if info == nil {
		return nil, ErrNoExpiry
	}
	info.Renewable, info.SelfRefreshing = info.HasRefreshToken, info.HasRefreshToken
	info.Source = path
	return info, nil
}

// Metadata belongs only to this grant: an auth.json root cannot inherit nested
// claudeAiOauth metadata, and an oauthToken object cannot inherit its parent's.
func parseSavedClaudeOAuth(grant []byte) (*ExpiryInfo, error) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(grant, &fields) != nil || fields == nil {
		return nil, fmt.Errorf("invalid selected Claude OAuth grant")
	}
	// JSON null otherwise decodes silently into an empty Go string. A
	// malformed access or renewal field is not evidence of a usable grant.
	for _, keys := range [][]string{{"access_token", "accessToken"}, {"refresh_token", "refreshToken"}} {
		var selected string
		for _, key := range keys {
			if raw, present := fields[key]; present {
				var value string
				if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || json.Unmarshal(raw, &value) != nil {
					return nil, fmt.Errorf("invalid selected Claude OAuth grant")
				}
				value = strings.TrimSpace(value)
				if selected != "" && value != "" && selected != value {
					return nil, fmt.Errorf("conflicting selected Claude OAuth aliases")
				}
				if value != "" {
					selected = value
				}
			}
		}
	}
	var oauth oauthJSON
	if json.Unmarshal(grant, &oauth) != nil {
		return nil, fmt.Errorf("invalid selected Claude OAuth grant")
	}
	if strings.TrimSpace(oauth.AccessToken) == "" && strings.TrimSpace(oauth.AccessTokenCamel) == "" {
		return nil, ErrNoExpiry
	}
	info := &ExpiryInfo{
		HasRefreshToken: strings.TrimSpace(oauth.RefreshToken) != "" || strings.TrimSpace(oauth.RefreshTokenCamel) != "",
		Fingerprint: credentialFingerprint(oauth.RefreshToken, oauth.RefreshTokenCamel,
			oauth.AccessToken, oauth.AccessTokenCamel),
	}
	for _, value := range []any{oauth.ExpiresAt, oauth.ExpiresAtCamel, oauth.Expiry} {
		if expiry := parseExpiryField(value); !expiry.IsZero() {
			info.ExpiresAt = expiry
			return info, nil
		}
	}
	info.ExpiresAt = oauth.relativeExpiry()
	return info, nil
}

// A lifetime in a saved grant starts when the provider issued it. Inspection
// time (or the file's modification time after a copy) cannot supply that date.
func (oauth oauthJSON) relativeExpiry() time.Time {
	issued := parseExpiryField(oauth.IssuedAt)
	if issued.IsZero() {
		issued = parseExpiryField(oauth.IssuedTime)
	}
	if issued.IsZero() {
		return time.Time{}
	}
	const maxLifetimeSeconds int64 = (1<<63 - 1) / int64(time.Second)
	for _, raw := range []any{oauth.ExpiresIn, oauth.ExpiresInCamel} {
		seconds := parseExpiresIn(raw)
		if seconds > 0 && seconds <= maxLifetimeSeconds {
			return issued.Add(time.Duration(seconds) * time.Second)
		}
	}
	return time.Time{}
}

// Parse only the captured .env, following Gemini's stored-key syntax and mode
// conflicts. Ambient keys and unrelated dotenv entries cannot identify a grant.
func parseLiveGeminiAPIKey(data []byte) (*ExpiryInfo, error) {
	key, err := authfile.GeminiSelectedAPIKey(data)
	if err != nil {
		return nil, err
	}
	return &ExpiryInfo{Renewable: true, SelfRefreshing: true, Fingerprint: credentialFingerprint(key)}, nil
}

// Preserve opaque access-token fingerprints without changing the saved-file
// parsers' existing ErrNoExpiry contract.
func parseLiveOAuthJSON(data []byte) (*ExpiryInfo, error) {
	info, err := parseOAuthJSON(data)
	if !errors.Is(err, ErrNoExpiry) {
		return info, err
	}
	var oauth oauthJSON
	if err := json.Unmarshal(data, &oauth); err != nil {
		return nil, fmt.Errorf("parse JSON: %w", err)
	}
	fingerprint := credentialFingerprint(oauth.RefreshToken, oauth.RefreshTokenCamel, oauth.AccessToken, oauth.AccessTokenCamel, oauth.Key)
	if fingerprint == "" {
		return nil, ErrNoExpiry
	}
	return &ExpiryInfo{Fingerprint: fingerprint}, nil
}

func parseLiveGrokJSON(data []byte) (*ExpiryInfo, error) {
	if info, err := parseGrokAuthJSON(data); !errors.Is(err, ErrNoExpiry) {
		return info, err
	}
	if info, err := parseLiveOAuthJSON(data); err == nil {
		return info, nil
	}
	var entries map[string]json.RawMessage
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("parse JSON: %w", err)
	}
	keys := make([]string, 0, len(entries))
	for key := range entries {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		info, err := parseLiveOAuthJSON(entries[key])
		if err == nil {
			return info, nil
		}
		if !errors.Is(err, ErrNoExpiry) {
			return nil, err
		}
	}
	return nil, ErrNoExpiry
}

// ParseClaudeExpiry extracts token expiry from Claude Code auth files.
//
// Claude Code stores OAuth credentials in:
//   - ~/.claude/.credentials.json (primary - contains claudeAiOauth object)
//
// The credentials file structure:
//
//	{
//	  "claudeAiOauth": {
//	    "accessToken": "...",
//	    "refreshToken": "...",
//	    "expiresAt": 1768042451877,  // Unix milliseconds
//	    "rateLimitTier": "default_claude_max_20x",
//	    "subscriptionType": "max",
//	    "scopes": [...]
//	  }
//	}
func ParseClaudeExpiry(authDir string) (*ExpiryInfo, error) {
	info, err := parseClaudeExpiryFiles(authDir)
	if err != nil {
		return nil, err
	}
	// Claude Code renews its own access token from the refresh token, and
	// caam's Claude refresh is disabled, so a credential that carries a
	// refresh token is self-refreshing — and therefore also renewable.
	info.SelfRefreshing = info.HasRefreshToken
	info.Renewable = info.HasRefreshToken
	return info, nil
}

// parseClaudeExpiryFiles locates and parses the Claude credential file for
// authDir ("" means the live locations under HOME / CLAUDE_CONFIG_DIR).
func parseClaudeExpiryFiles(authDir string) (*ExpiryInfo, error) {
	if authDir == "" {
		// Resolve the same bounded, captured native authority as live health
		// checks. An explicit config directory owns this login; absent or
		// malformed credentials there cannot borrow another account's TTL.
		// The keychain remains authoritative when applicable, but passive
		// expiry inspection must never create or overwrite its disk mirror.
		return ParseLiveExpiry(authfile.ClaudeAuthFiles())
	}

	// Saved profiles have their own authority. A present primary owns the
	// result even when it is empty, malformed, or has no expiry; a stale
	// sibling must never lend it another account's deadline or refresh grant.
	// The nested layout is supported only when no flat credential is selected.
	found := false
	for _, relative := range []string{".credentials.json", "auth.json", "settings.json", ".claude.json", "config.json", filepath.Join("claude-code", "auth.json")} {
		path := filepath.Join(authDir, relative)
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			continue
		} else if err != nil {
			return nil, err
		}
		found = true
		name := filepath.Base(path)
		data, err := readBoundedAuthFile(path, authfile.CredentialFileSizeLimit("claude", name))
		if err != nil {
			return nil, err
		}
		if name == ".credentials.json" || name == "auth.json" {
			return ParseClaudeCredentialExpiry(path, data)
		}
		if name == ".claude.json" {
			info, err := ParseClaudeCredentialExpiry(path, data)
			if !errors.Is(err, ErrNoExpiry) {
				return info, err
			}
		}
		hasAuth, err := authfile.ClaudeCredentialMaterial(data, name)
		if err != nil {
			return nil, fmt.Errorf("invalid selected Claude %s: %w", name, err)
		}
		if hasAuth {
			// Settings helpers and API/session keys carry no bound OAuth TTL.
			// Passive inspection must neither run a helper nor read live auth.
			return nil, ErrNoExpiry
		}
	}
	if found {
		return nil, ErrNoExpiry
	}
	return nil, ErrNoAuthFile
}

// claudeCredentialsJSON represents the Claude Code credentials file structure.
type claudeCredentialsJSON struct {
	ClaudeAiOauth *claudeOAuthJSON `json:"claudeAiOauth"`
}

// claudeOAuthJSON represents the OAuth data within the credentials file.
type claudeOAuthJSON struct {
	AccessToken      string   `json:"accessToken"`
	RefreshToken     string   `json:"refreshToken"`
	ExpiresAt        float64  `json:"expiresAt"` // Unix milliseconds
	RateLimitTier    string   `json:"rateLimitTier"`
	SubscriptionType string   `json:"subscriptionType"`
	Scopes           []string `json:"scopes"`
}

// parseClaudeCredentialsFile parses the Claude Code credentials file format.
func parseClaudeCredentialsFile(path string) (*ExpiryInfo, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseClaudeCredentialsJSON(data)
}

func parseClaudeCredentialsJSON(data []byte) (*ExpiryInfo, error) {
	var creds claudeCredentialsJSON
	if err := json.Unmarshal(data, &creds); err != nil {
		return nil, fmt.Errorf("parse JSON: %w", err)
	}

	if creds.ClaudeAiOauth == nil {
		return nil, ErrNoExpiry
	}

	oauth := creds.ClaudeAiOauth
	info := &ExpiryInfo{
		HasRefreshToken: strings.TrimSpace(oauth.RefreshToken) != "",
		Fingerprint:     credentialFingerprint(oauth.RefreshToken, oauth.AccessToken),
	}

	// Parse expiresAt (Unix milliseconds)
	if oauth.ExpiresAt > 0 {
		info.ExpiresAt = time.UnixMilli(int64(oauth.ExpiresAt))
	}

	// If we have expiry info, return successfully
	if !info.ExpiresAt.IsZero() || info.HasRefreshToken {
		return info, nil
	}

	// If we have an access token but no expiry, still return valid
	if oauth.AccessToken != "" {
		return info, nil
	}

	return nil, ErrNoExpiry
}

// ParseCodexExpiry extracts token expiry from Codex CLI auth file.
//
// Codex stores auth in $CODEX_HOME/auth.json (default ~/.codex/auth.json).
//
// Two layouts exist. The flat OAuth layout carries an explicit expiry:
//
//	{
//	  "access_token": "...",
//	  "refresh_token": "...",
//	  "expires_at": 1734451200,  // Unix timestamp (seconds)
//	  "token_type": "Bearer"
//	}
//
// ChatGPT-mode logins (the common case for Codex subscriptions) nest JWTs
// under "tokens" and record no expiry field at all; the lifetimes live in
// the JWT "exp" claims:
//
//	{
//	  "auth_mode": "chatgpt",
//	  "tokens": {"id_token": "<jwt>", "access_token": "<jwt>", "refresh_token": "..."},
//	  "last_refresh": "2026-08-28T03:25:03Z"
//	}
//
// For that layout the expiry is the access token's: it is what Codex sends
// with API requests and refreshes from the refresh token. The id_token only
// carries identity claims and routinely sits expired for days during a
// working session, so its exp must not drive health.
func ParseCodexExpiry(authPath string) (*ExpiryInfo, error) {
	if authPath == "" {
		codexHome := os.Getenv("CODEX_HOME")
		if codexHome == "" {
			homeDir, _ := os.UserHomeDir()
			codexHome = filepath.Join(homeDir, ".codex")
		}
		authPath = filepath.Join(codexHome, "auth.json")
	}

	data, err := os.ReadFile(authPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNoAuthFile
		}
		return nil, err
	}

	info, err := ParseCodexCredentialExpiry(data)
	if info != nil {
		info.Source = authPath
	}
	return info, err
}

// ParseCodexCredentialExpiry derives health from one captured auth document.
// A network probe must classify the access token it sent, not a replacement
// login that happens to occupy the same path when the provider replies.
func ParseCodexCredentialExpiry(data []byte) (*ExpiryInfo, error) {
	if key, selected, err := authfile.CodexSelectedAPIKey(data); err != nil {
		return nil, fmt.Errorf("%w: %v", authfile.ErrInvalidCredentials, err)
	} else if selected {
		return &ExpiryInfo{
			Renewable: true, SelfRefreshing: true,
			Fingerprint: credentialFingerprint("codex-api-key\x00" + key),
		}, nil
	}

	info, err := parseCodexAuthJSON(data)
	if err != nil {
		return nil, err
	}

	// SelfRefreshing stays unset: caam DOES refresh Codex (internal/refresh
	// /codex.go plus the pool refresher), so the expiry signal those
	// subsystems run on must keep flowing. Renewable is what tells `caam ls`
	// and rotation that a lapsed access token here does not mean the account
	// needs a human (issue #102).
	info.Renewable = info.HasRefreshToken
	info.Fingerprint = CodexCredentialFingerprint(data)

	return info, nil
}

// codexTokensJSON is the nested "tokens" block of a ChatGPT-mode Codex
// auth.json. CAAM also persists expires_at from the refresh response so opaque
// access tokens retain their known lifetime.
type codexTokensJSON struct {
	IDToken           string `json:"id_token"`
	IDTokenCamel      string `json:"idToken"`
	AccessToken       string `json:"access_token"`
	AccessTokenCamel  string `json:"accessToken"`
	Token             string `json:"token"`
	RefreshToken      string `json:"refresh_token"`
	RefreshTokenCamel string `json:"refreshToken"`
	ExpiresAt         any    `json:"expires_at"`
	ExpiresAtCamel    any    `json:"expiresAt"`
	Expires           any    `json:"expires"`
}

// codexAuthJSON is the subset of a Codex auth.json needed to locate JWTs in
// either layout (nested under "tokens", or flat at the top level).
type codexAuthJSON struct {
	IDToken          string          `json:"id_token"`
	IDTokenCamel     string          `json:"idToken"`
	AccessToken      string          `json:"access_token"`
	AccessTokenCamel string          `json:"accessToken"`
	Token            string          `json:"token"`
	Expires          any             `json:"expires"`
	Tokens           codexTokensJSON `json:"tokens"`
}

// parseCodexAuthJSON extracts expiry info from the contents of a Codex
// auth.json in either layout. An explicit expiry field (flat layout, and
// Grok's auth.json which reuses this parser) always wins; otherwise the
// expiry is the access token's exp claim, then its stored nested expires_at,
// falling back to the id_token only when neither describes the access token.
func parseCodexAuthJSON(data []byte) (*ExpiryInfo, error) {
	info, err := parseOAuthJSON(data)
	if err != nil {
		if !errors.Is(err, ErrNoExpiry) {
			return nil, err
		}
		// Flat fields yielded nothing usable; the JWTs below may still.
		info = &ExpiryInfo{}
	}

	var auth codexAuthJSON
	if err := json.Unmarshal(data, &auth); err != nil {
		return nil, fmt.Errorf("parse JSON: %w", err)
	}

	if strings.TrimSpace(auth.Tokens.RefreshToken) != "" || strings.TrimSpace(auth.Tokens.RefreshTokenCamel) != "" {
		info.HasRefreshToken = true
	}

	if info.ExpiresAt.IsZero() {
		info.ExpiresAt = parseExpiryField(auth.Expires)
	}
	if info.ExpiresAt.IsZero() {
		// A native rotation can retain old CAAM metadata. The current access
		// token's own expiry takes precedence over that cached timestamp.
		for _, token := range []string{auth.Tokens.AccessToken, auth.Tokens.AccessTokenCamel, auth.Tokens.Token, auth.AccessToken, auth.AccessTokenCamel, auth.Token} {
			if exp := jwtExpiry(token); !exp.IsZero() {
				info.ExpiresAt = exp
				break
			}
		}
	}
	if info.ExpiresAt.IsZero() {
		for _, expiry := range []any{auth.Tokens.ExpiresAt, auth.Tokens.ExpiresAtCamel, auth.Tokens.Expires} {
			if parsed := parseExpiryField(expiry); !parsed.IsZero() {
				info.ExpiresAt = parsed
				break
			}
		}
	}
	if info.ExpiresAt.IsZero() {
		for _, token := range []string{auth.Tokens.IDToken, auth.Tokens.IDTokenCamel, auth.IDToken, auth.IDTokenCamel} {
			if exp := jwtExpiry(token); !exp.IsZero() {
				info.ExpiresAt = exp
				break
			}
		}
	}

	if info.ExpiresAt.IsZero() && !info.HasRefreshToken {
		return nil, ErrNoExpiry
	}

	return info, nil
}

// jwtExpiry returns the exp claim of a JWT without validating it, or the
// zero time when the token is empty, malformed, or carries no exp.
func jwtExpiry(token string) time.Time {
	if token == "" {
		return time.Time{}
	}
	id, err := identity.ExtractFromJWT(token)
	if err != nil {
		return time.Time{}
	}
	return id.ExpiresAt
}

// ParseCursorExpiry reads the accessToken JWT expiry from Cursor's auth.json.
// An empty path resolves the live credential through ResolveCursorPaths, so
// Linux XDG, macOS and Windows use the same paths as backup and activation.
//
// A browser/session login cannot refresh, even when refreshToken is present
// (it is normally the same JWT as accessToken). Only a stored apiKey lets
// cursor-agent exchange the key for new tokens without another login. Ambient
// CURSOR_API_KEY is deliberately not applied to saved profiles: it belongs to
// the current process, not necessarily the account in the snapshot.
func ParseCursorExpiry(authPath string) (*ExpiryInfo, error) {
	if authPath == "" {
		homeDir, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		authPath = authfile.ResolveCursorPaths(homeDir, runtime.GOOS, os.Getenv).AuthFile
	}

	data, err := os.ReadFile(authPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNoAuthFile
		}
		return nil, err
	}
	info, err := parseCursorAuthJSON(data)
	if err != nil {
		return nil, err
	}
	if info.ExpiresAt.IsZero() && !info.Renewable {
		return nil, ErrNoExpiry
	}
	info.Source = authPath
	return info, nil
}

func parseCursorAuthJSON(data []byte) (*ExpiryInfo, error) {
	var auth struct {
		AccessToken string `json:"accessToken"`
		APIKey      string `json:"apiKey"`
	}
	if err := json.Unmarshal(data, &auth); err != nil {
		return nil, fmt.Errorf("parse Cursor auth JSON: %w", err)
	}

	renewable := strings.TrimSpace(auth.APIKey) != ""
	info := &ExpiryInfo{
		ExpiresAt:      jwtExpiry(auth.AccessToken),
		Renewable:      renewable,
		SelfRefreshing: renewable,
	}

	credential := "cursor-session\x00" + auth.AccessToken
	if renewable {
		credential = "cursor-api-key\x00" + auth.APIKey
	} else {
		info.ReloginWarningLead = CursorReloginLead
	}
	digest := sha256.Sum256([]byte(credential))
	info.Fingerprint = fmt.Sprintf("%x", digest)
	return info, nil
}

// ParseGrokExpiry extracts token expiry from Grok Build's auth.json.
//
// Grok does not use either Codex layout. Its file is a JSON object keyed by a
// dynamic credential key of the form "<oidc-issuer>::<client-id>", and the
// entry object holds the token material:
//
//	{
//	  "https://auth.x.ai::<uuid>": {
//	    "key": "<access token>",
//	    "auth_mode": "sso",
//	    "refresh_token": "...",
//	    "expires_at": "2026-12-31T00:00:00Z"
//	  }
//	}
//
// Reusing ParseCodexExpiry on this shape found neither an expiry nor a refresh
// token, so a live, working Grok profile scored as "unknown expiry" and every
// such profile was reported as a warning forever (issue #101). Top-level keys
// are treated as opaque and scanned, mirroring identity.ExtractFromGrokAuth;
// a flat layout is accepted first so this keeps working if a future CLI
// version flattens the file.
//
// The entry with the latest expiry wins, so a file carrying several credential
// entries reports the one that actually keeps the CLI working.
//
// SelfRefreshing is deliberately left unset, matching Codex: caam is free to
// refresh Grok, so the expiry signal must keep reaching the refresh paths.
// Renewable is set from the entry's refresh token, which is what keeps a
// live Grok profile out of the "needs re-login" bucket (issue #102).
func ParseGrokExpiry(authPath string) (*ExpiryInfo, error) {
	if authPath == "" {
		homeDir, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		authPath = filepath.Join(homeDir, ".grok", "auth.json")
	}

	data, err := os.ReadFile(authPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNoAuthFile
		}
		return nil, err
	}

	info, err := parseGrokAuthJSON(data)
	if err != nil {
		return nil, err
	}
	info.Renewable = info.HasRefreshToken
	info.Source = authPath
	return info, nil
}

// ParseAgyExpiry extracts token expiry from an Antigravity OAuth token.
// An empty path reads the live credential: the macOS login keychain when
// the native keychain bridge is selected, otherwise the token file under GEMINI_HOME or
// ~/.gemini/antigravity-cli. The current agy CLI nests the grant under
// token. Older files store token as an opaque string, and a deadline is
// then an absolute field on the file. A nested refresh token is renewed by
// agy itself, so a short access TTL is not a fault. caam does not refresh agy.
func ParseAgyExpiry(path string) (*ExpiryInfo, error) {
	if path == "" && keychain.AgyEnabled() {
		data, err := keychain.ReadAgy()
		if err == nil {
			info, parseErr := ParseAgyToken(data)
			if parseErr != nil {
				return nil, parseErr
			}
			account, accountErr := keychain.ActiveAgyAccount()
			if accountErr != nil {
				return nil, accountErr
			}
			info.Source = "keychain:" + keychain.AgyService + "/" + account
			return info, nil
		}
		if !errors.Is(err, keychain.ErrNotFound) && !errors.Is(err, keychain.ErrNoKeychain) {
			return nil, err
		}
	}
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		geminiHome := os.Getenv("GEMINI_HOME")
		if geminiHome == "" {
			geminiHome = filepath.Join(home, ".gemini")
		}
		path = filepath.Join(geminiHome, "antigravity-cli", "antigravity-oauth-token")
	}
	data, err := readBoundedAuthFile(path, authfile.MaxDiscoveryFileBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNoAuthFile
		}
		return nil, err
	}
	info, err := ParseAgyToken(data)
	if err != nil {
		return nil, err
	}
	info.Source = path
	return info, nil
}

// ParseAgyToken extracts expiry from Antigravity token bytes. A nested token
// object is parsed as the OAuth grant. An opaque or legacy string token has
// no expiry unless the file itself carries an absolute deadline.
// expires_in is the lifetime at issuance, not a deadline: reading it back
// later would report now+expires_in and disagree with discovery.
func ParseAgyToken(data []byte) (*ExpiryInfo, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || trimmed[0] != '{' {
		return nil, ErrNoExpiry
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &root); err != nil || root == nil {
		return nil, fmt.Errorf("parse JSON: %w", err)
	}
	grant := trimmed
	legacy := false
	if raw, ok := root["token"]; ok {
		token := bytes.TrimSpace(raw)
		if len(token) > 0 && token[0] == '{' {
			grant = token
		} else {
			// Legacy string, null, or a non-object token. Top-level OAuth
			// fields still count; otherwise there is no deadline to report.
			legacy = true
		}
	}
	info, err := parseOAuthJSON(agyDropRelativeLifetime(grant))
	if err != nil {
		if legacy {
			return nil, ErrNoExpiry
		}
		return nil, err
	}
	if info.Fingerprint == "" {
		// Antigravity also accepts "token" as the access-token field of
		// the selected grant. Bind its deadline to that credential.
		var alias struct {
			Token string `json:"token"`
		}
		if json.Unmarshal(grant, &alias) == nil {
			info.Fingerprint = credentialFingerprint(alias.Token)
		}
	}
	if info.HasRefreshToken {
		info.Renewable = true
		info.SelfRefreshing = true
	}
	return info, nil
}

// agyDropRelativeLifetime removes expires_in and expiresIn before the shared
// OAuth parser runs. The saved bytes are never rewritten from this copy.
func agyDropRelativeLifetime(data []byte) []byte {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(data, &obj); err != nil || obj == nil {
		return data
	}
	if _, snake := obj["expires_in"]; !snake {
		if _, camel := obj["expiresIn"]; !camel {
			return data
		}
	}
	delete(obj, "expires_in")
	delete(obj, "expiresIn")
	encoded, err := json.Marshal(obj)
	if err != nil {
		return data
	}
	return encoded
}

// parseGrokAuthJSON extracts expiry info from the contents of a Grok
// auth.json in either the flat or the dynamic-key layout.
func parseGrokAuthJSON(data []byte) (*ExpiryInfo, error) {
	// Flat layout: OAuth fields directly at the top level.
	if info, err := parseOAuthJSON(data); err == nil {
		return info, nil
	}

	var entries map[string]json.RawMessage
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("parse JSON: %w", err)
	}

	// Keys are scanned in sorted order so a tie between two entries with the
	// same expiry resolves deterministically.
	keys := make([]string, 0, len(entries))
	for key := range entries {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	var best *ExpiryInfo
	for _, key := range keys {
		entry, err := parseOAuthJSON(entries[key])
		if err != nil {
			continue
		}
		if best == nil {
			best = entry
			continue
		}
		// Prefer the entry that is usable for longest: a later expiry, or a
		// known expiry over an unknown one.
		if best.ExpiresAt.IsZero() || entry.ExpiresAt.After(best.ExpiresAt) {
			best = entry
		}
	}
	if best == nil {
		return nil, ErrNoExpiry
	}
	return best, nil
}

// ParseGeminiExpiry extracts token expiry from Gemini CLI auth files.
//
// Gemini CLI stores auth in:
//   - ~/.gemini/settings.json
//   - ~/.gemini/oauth_creds.json (optional)
//
// Note: Google OAuth tokens via ADC may not include expiry in the file itself.
// The expiry is typically short-lived and requires refresh.
//
// Renewable follows the stored refresh token, so an ADC credential — which
// carries a refresh token and no expiry at all — is never mistaken for one
// that needs a re-login (issue #102). SelfRefreshing is set only for an OAuth
// cache that caam cannot renew itself (see geminiCLIRenews).
func ParseGeminiExpiry(authDir string) (*ExpiryInfo, error) {
	checkSystem := authDir == ""
	if checkSystem {
		authDir = authfile.GeminiHome()
	}

	// The selected method owns health. Old OAuth caches commonly remain after
	// switching to an API key or Vertex and must not supply that method's TTL.
	settingsPath := filepath.Join(authDir, "settings.json")
	settings, settingsErr := readBoundedAuthFile(settingsPath, authfile.MaxDiscoveryFileBytes)
	if settingsErr != nil && !os.IsNotExist(settingsErr) {
		return nil, settingsErr
	}
	selected, err := GeminiAuthMethod(authDir, settings)
	if err != nil {
		return nil, fmt.Errorf("%w: Gemini auth selection: %v", authfile.ErrInvalidCredentials, err)
	}
	switch selected {
	case "gemini-api-key":
		path := filepath.Join(authDir, ".env")
		data, err := readBoundedAuthFile(path, authfile.MaxDiscoveryFileBytes)
		if err != nil {
			return nil, fmt.Errorf("%w: selected Gemini API key: %v", authfile.ErrInvalidCredentials, err)
		}
		info, err := parseLiveGeminiAPIKey(data)
		if info != nil {
			info.Source = path
		}
		return info, err
	case "vertex-ai":
		if checkSystem {
			return systemGeminiADC(authDir, settings)
		}
		// The vault does not capture Vertex ADC. Do not borrow a different
		// account's OAuth credential or the invoking user's ambient ADC.
		return nil, ErrNoExpiry
	}

	// The current credential cache is authoritative. Settings can contain
	// unrelated policy or an older access token; never combine that token's
	// expiry with a different cache's refresh token. A present but invalid
	// cache must not resurrect a superseded login from a fallback file.
	oauthPath := filepath.Join(authDir, "oauth_creds.json")
	// Older vault snapshots used this filename. Passive readers must inspect
	// it in place rather than migrate the snapshot just to learn its expiry.
	legacyOAuthPath := filepath.Join(authDir, "oauth_credentials.json")
	for _, path := range []string{oauthPath, legacyOAuthPath} {
		fi, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err == nil && fi.Mode()&os.ModeSymlink != 0 {
			fi, err = os.Stat(path)
		}
		if err != nil {
			return nil, err
		}
		if !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("gemini credential source is not a regular file")
		}
		info, err := parseGeminiOAuthFile(path)
		if err != nil {
			return nil, err
		}
		info.Source = path
		return info, nil
	}

	// Settings-only OAuth profiles predate the separate credential cache.
	info, err := parseGeminiOAuthFile(settingsPath)
	if err == nil {
		info.Source = settingsPath
		return info, nil
	}

	// Try gcloud ADC format (only if checking system state)
	adcPath := ""
	if checkSystem {
		adcPath = getADCPath()
		info, err = parseADCFile(adcPath)
		if err == nil {
			info.Renewable = info.HasRefreshToken
			info.Source = adcPath
			return info, nil
		}
	}

	// Report ErrNoAuthFile only when *none* of the supported auth files exist.
	_, settingsErr = os.Stat(settingsPath)
	_, oauthErr := os.Stat(oauthPath)
	_, legacyOAuthErr := os.Stat(legacyOAuthPath)
	adcExists := false
	if checkSystem && adcPath != "" {
		if _, err := os.Stat(adcPath); err == nil {
			adcExists = true
		}
	}
	if os.IsNotExist(settingsErr) && os.IsNotExist(oauthErr) && os.IsNotExist(legacyOAuthErr) && !adcExists {
		return nil, ErrNoAuthFile
	}

	return nil, ErrNoExpiry
}

// GeminiAuthMethod resolves the account's captured settings and native dotenv.
// Explicit settings take precedence, so an unrelated or unreadable dotenv
// cannot prevent a selected OAuth grant from being inspected or renewed.
func GeminiAuthMethod(authDir string, settings []byte) (string, error) {
	selected, err := authfile.GeminiEffectiveAuthType(settings, nil)
	if err != nil || selected != "" {
		return selected, err
	}
	dotenv, err := readGeminiDotenv(authDir)
	if err != nil {
		return "", err
	}
	return authfile.GeminiEffectiveAuthType(settings, dotenv)
}

func readGeminiDotenv(authDir string) ([]byte, error) {
	path := filepath.Join(authDir, ".env")
	dotenv, err := readBoundedAuthFile(path, authfile.MaxDiscoveryFileBytes)
	if os.IsNotExist(err) {
		// A dangling link is a configured source, not proof of an empty home.
		if _, linkErr := os.Lstat(path); os.IsNotExist(linkErr) {
			return nil, nil
		}
	}
	if err != nil {
		return nil, fmt.Errorf("read Gemini dotenv selection: %w", err)
	}
	return dotenv, nil
}

// Only a native system query may follow an external ADC reference. Dotenv
// paths are subject to Gemini's process-environment precedence, including
// explicitly empty environment variables. Never guess the native CLI's cwd.
func systemGeminiADC(authDir string, settings []byte) (*ExpiryInfo, error) {
	dotenv, err := readGeminiDotenv(authDir)
	if err != nil {
		return nil, err
	}
	if mode, err := authfile.GeminiEffectiveAuthType(settings, dotenv); err != nil || mode != "vertex-ai" {
		return nil, ErrNoExpiry
	}
	values, err := authfile.ParseGeminiEnv(dotenv)
	if err != nil {
		return nil, fmt.Errorf("%w: Gemini ADC configuration: %v", authfile.ErrInvalidCredentials, err)
	}
	path := resolveADCPath(func(key string) string {
		if value, ok := os.LookupEnv(key); ok {
			return value
		}
		return values[key]
	})
	if !filepath.IsAbs(path) {
		return nil, ErrNoExpiry
	}
	info, err := parseADCFile(path)
	if err != nil {
		return nil, ErrNoExpiry
	}
	info.Renewable = info.HasRefreshToken
	info.Source = path
	return info, nil
}

// parseGeminiOAuthFile parses a Gemini OAuth cache, or the grant in a legacy
// settings-only profile, and records who renews it.
func parseGeminiOAuthFile(path string) (*ExpiryInfo, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	info, err := parseOAuthJSON(data)
	if err != nil {
		return nil, err
	}
	info.Renewable = info.HasRefreshToken
	info.SelfRefreshing = geminiCLIRenews(data, info)
	return info, nil
}

// geminiCLIRenews reports a refreshable grant that only Gemini CLI can renew:
// the CLI refreshes its cache in place with the OAuth client built into it,
// and the cache it writes carries no client_id/client_secret. caam renews a
// Gemini grant only when the cache holds its own client credentials
// (refresh.ReadADC), so for the native shape the access token's one-hour TTL
// is routine lifecycle, as for Claude (PR #84): recommending or scheduling
// "caam refresh" for it would only fail (issue #123).
func geminiCLIRenews(data []byte, info *ExpiryInfo) bool {
	if info == nil || !info.HasRefreshToken {
		return false
	}
	var client struct {
		ID     string `json:"client_id"`
		Secret string `json:"client_secret"`
	}
	if json.Unmarshal(data, &client) != nil {
		return false
	}
	return client.ID == "" || client.Secret == ""
}

// readBoundedAuthFile reads a regular credential or settings file within the
// native size limit for that artifact.
func readBoundedAuthFile(path string, limit int64) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > limit {
		return nil, fmt.Errorf("%w: credential source must be a bounded regular file", authfile.ErrInvalidCredentials)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: credential source is too large", authfile.ErrInvalidCredentials)
	}
	return data, nil
}

func getADCPath() string {
	return resolveADCPath(os.Getenv)
}

func resolveADCPath(getenv func(string) string) string {
	if path := getenv("GOOGLE_APPLICATION_CREDENTIALS"); path != "" {
		return path
	}

	if configDir := getenv("CLOUDSDK_CONFIG"); configDir != "" {
		return filepath.Join(configDir, "application_default_credentials.json")
	}

	// Windows support
	if runtime.GOOS == "windows" {
		if appData := os.Getenv("APPDATA"); appData != "" {
			return filepath.Join(appData, "gcloud", "application_default_credentials.json")
		}
	}

	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "gcloud", "application_default_credentials.json")
}

// oauthJSON represents common OAuth token response structures.
// Different providers use different field naming conventions.
type oauthJSON struct {
	// Snake case (common in OAuth specs)
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresAt    any    `json:"expires_at"`
	ExpiresIn    any    `json:"expires_in"`

	// Camel case (some providers)
	AccessTokenCamel  string `json:"accessToken"`
	RefreshTokenCamel string `json:"refreshToken"`
	ExpiresAtCamel    any    `json:"expiresAt"`
	ExpiresInCamel    any    `json:"expiresIn"`

	// Gemini CLI's google-auth-library cache stores the access-token deadline
	// here, in Unix milliseconds (issue #123).
	ExpiryDate json.RawMessage `json:"expiry_date"`

	// Other common fields
	Expiry     string `json:"expiry"`
	Key        string `json:"key"` // Grok dynamic credential entries
	TokenType  string `json:"token_type"`
	IssuedAt   any    `json:"issued_at"`
	IssuedTime any    `json:"issuedTime"`
}

// parseOAuthFile reads an OAuth token file and extracts expiry info.
func parseOAuthFile(path string) (*ExpiryInfo, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseOAuthJSON(data)
}

// parseOAuthJSON extracts expiry info from the contents of an OAuth token
// file in the flat layout described by oauthJSON.
func parseOAuthJSON(data []byte) (*ExpiryInfo, error) {
	var oauth oauthJSON
	if err := json.Unmarshal(data, &oauth); err != nil {
		return nil, fmt.Errorf("parse JSON: %w", err)
	}

	info := &ExpiryInfo{
		HasRefreshToken: strings.TrimSpace(oauth.RefreshToken) != "" || strings.TrimSpace(oauth.RefreshTokenCamel) != "",
		Fingerprint:     credentialFingerprint(oauth.RefreshToken, oauth.RefreshTokenCamel, oauth.AccessToken, oauth.AccessTokenCamel, oauth.Key),
	}

	// Try to extract expiry from various fields. expiry_date goes first, in
	// the same precedence and with the same parser as Gemini's import
	// validation, so health and import agree on when a grant lapses.
	if len(oauth.ExpiryDate) > 0 {
		if expiry, err := authfile.GeminiCredentialExpiry("expiry_date", oauth.ExpiryDate); err == nil {
			info.ExpiresAt = expiry
			return info, nil
		}
	}
	if expiry := parseExpiryField(oauth.ExpiresAt); !expiry.IsZero() {
		info.ExpiresAt = expiry
		return info, nil
	}
	if expiry := parseExpiryField(oauth.ExpiresAtCamel); !expiry.IsZero() {
		info.ExpiresAt = expiry
		return info, nil
	}
	if expiry := parseExpiryField(oauth.Expiry); !expiry.IsZero() {
		info.ExpiresAt = expiry
		return info, nil
	}

	if expiry := oauth.relativeExpiry(); !expiry.IsZero() {
		info.ExpiresAt = expiry
		return info, nil
	}

	// If we have a refresh token but no expiry, that's still useful info
	if info.HasRefreshToken {
		return info, nil
	}

	return nil, ErrNoExpiry
}

// adcJSON represents Google Application Default Credentials format.
type adcJSON struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	RefreshToken string `json:"refresh_token"`
	Type         string `json:"type"`
}

// parseADCFile reads Google ADC credentials.
// ADC files don't contain expiry - they contain refresh tokens.
func parseADCFile(path string) (*ExpiryInfo, error) {
	data, err := readBoundedAuthFile(path, authfile.MaxDiscoveryFileBytes)
	if err != nil {
		return nil, err
	}

	var adc adcJSON
	if err := json.Unmarshal(data, &adc); err != nil {
		return nil, fmt.Errorf("parse JSON: %w", err)
	}

	if adc.RefreshToken == "" {
		return nil, ErrNoExpiry
	}

	// ADC with refresh token = valid but unknown expiry
	return &ExpiryInfo{
		HasRefreshToken: true,
	}, nil
}

// parseExpiryField attempts to parse an expiry value from various formats.
func parseExpiryField(v any) time.Time {
	if v == nil {
		return time.Time{}
	}

	switch val := v.(type) {
	case string:
		val = strings.TrimSpace(val)
		if val == "" {
			return time.Time{}
		}
		// Try ISO8601 / RFC3339
		if t, err := time.Parse(time.RFC3339, val); err == nil {
			return t
		}
		// Try RFC3339Nano
		if t, err := time.Parse(time.RFC3339Nano, val); err == nil {
			return t
		}
		// Try common date formats
		formats := []string{
			"2006-01-02T15:04:05Z07:00",
			"2006-01-02T15:04:05",
			"2006-01-02 15:04:05",
		}
		for _, format := range formats {
			if t, err := time.Parse(format, val); err == nil {
				return t
			}
		}

		// Try numeric strings (unix seconds or milliseconds).
		if isNumericString(val) {
			if num, err := strconv.ParseFloat(val, 64); err == nil {
				if num > 1e12 {
					return time.UnixMilli(int64(num))
				}
				return time.Unix(int64(num), 0)
			}
		}

	case float64:
		// Unix timestamp (seconds or milliseconds)
		if val > 1e12 {
			// Likely milliseconds
			return time.UnixMilli(int64(val))
		}
		return time.Unix(int64(val), 0)

	case int64:
		if val > 1e12 {
			return time.UnixMilli(val)
		}
		return time.Unix(val, 0)

	case int:
		if val > 1e12 {
			return time.UnixMilli(int64(val))
		}
		return time.Unix(int64(val), 0)
	}

	return time.Time{}
}

func isNumericString(s string) bool {
	if s == "" {
		return false
	}
	hasDigit := false
	for i, r := range s {
		if r >= '0' && r <= '9' {
			hasDigit = true
			continue
		}
		if r == '.' {
			continue
		}
		if (r == '-' || r == '+') && i == 0 {
			continue
		}
		return false
	}
	return hasDigit
}

// parseExpiresIn extracts seconds from an expires_in field.
func parseExpiresIn(v any) int64 {
	if v == nil {
		return 0
	}

	switch val := v.(type) {
	case float64:
		if val == float64(int64(val)) {
			return int64(val)
		}
	case int64:
		return val
	case int:
		return int64(val)
	case string:
		// Sometimes expires_in is a string number
		if n, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64); err == nil {
			return n
		}
	}

	return 0
}

// ParseAllExpiry attempts to parse expiry for all providers and returns combined results.
func ParseAllExpiry() map[string]*ExpiryInfo {
	results := make(map[string]*ExpiryInfo)

	if info, err := ParseClaudeExpiry(""); err == nil {
		results["claude"] = info
	}
	if info, err := ParseCodexExpiry(""); err == nil {
		results["codex"] = info
	}
	if info, err := ParseGeminiExpiry(""); err == nil {
		results["gemini"] = info
	}
	if info, err := ParseCursorExpiry(""); err == nil {
		results["cursor"] = info
	}

	return results
}

// TTL returns the time until expiry, or 0 if expired or unknown.
func (e *ExpiryInfo) TTL() time.Duration {
	if e == nil || e.ExpiresAt.IsZero() {
		return 0
	}
	ttl := time.Until(e.ExpiresAt)
	if ttl < 0 {
		return 0
	}
	return ttl
}

// IsExpired returns true if the token is expired.
func (e *ExpiryInfo) IsExpired() bool {
	if e == nil || e.ExpiresAt.IsZero() {
		return false // Unknown expiry is not treated as expired
	}
	return time.Now().After(e.ExpiresAt)
}

// NeedsRefresh returns true if the token should be refreshed.
// Default threshold is 10 minutes before expiry.
func (e *ExpiryInfo) NeedsRefresh(threshold time.Duration) bool {
	if threshold == 0 {
		threshold = 10 * time.Minute
	}
	if e == nil || e.ExpiresAt.IsZero() {
		return false // Unknown expiry - can't determine if refresh needed
	}
	if e.SelfRefreshing || (e.ReloginWarningLead > 0 && !e.Renewable) {
		return false // The provider renews it, or only another login can replace it.
	}
	return time.Until(e.ExpiresAt) < threshold
}

// ParseCapturedExpiry validates one already selected credential document before
// deriving health with ParseCredentialExpiry. This strict boundary prevents a
// typed JSON decoder from attaching another grant's fingerprint or expiry to
// access material selected by exact native field names. The caller owns source
// selection, shape validation and generation checks.
//
// Expiry retains the health package's existing provider semantics. Callers
// enforcing an access-token deadline must use their selected source's strict
// access expiry where it differs from descriptive health metadata.
func ParseCapturedExpiry(provider, name string, data []byte) (*ExpiryInfo, error) {
	switch provider {
	case "claude":
		if name != ".credentials.json" {
			return nil, ErrNoExpiry
		}
		root, err := capturedExpiryObject(data, "claudeAiOauth")
		if err != nil {
			return nil, err
		}
		if _, err := capturedExpiryObject(root["claudeAiOauth"],
			"accessToken", "refreshToken", "expiresAt", "rateLimitTier", "subscriptionType", "scopes"); err != nil {
			return nil, err
		}
	case "codex":
		if name != "auth.json" {
			return nil, ErrNoExpiry
		}
		if _, err := capturedExpiryObject(data, "auth_mode", "OPENAI_API_KEY", "api_key", "apiKey"); err != nil {
			return nil, err
		}
		_, selectedKey, selectionErr := authfile.CodexSelectedAPIKey(data)
		if selectionErr != nil {
			return nil, fmt.Errorf("%w: invalid captured Codex authentication selection", authfile.ErrInvalidCredentials)
		}
		// A selected API key never inherits metadata from its unused OAuth
		// cache. Only an OAuth selection needs to inspect that cache's shape.
		if !selectedKey {
			root, err := capturedExpiryObject(data, "tokens", "id_token", "idToken",
				"access_token", "accessToken", "token", "refresh_token", "refreshToken",
				"expires_at", "expiresAt", "expires", "expiry_date", "expiry", "expires_in",
				"expiresIn", "issued_at", "issuedTime", "token_type", "key")
			if err != nil {
				return nil, err
			}
			if nested, present := root["tokens"]; present && !bytes.Equal(bytes.TrimSpace(nested), []byte("null")) {
				if _, err := capturedExpiryObject(nested, "id_token", "idToken", "access_token",
					"accessToken", "token", "refresh_token", "refreshToken", "expires_at", "expiresAt", "expires"); err != nil {
					return nil, err
				}
			}
		}
	case "gemini":
		switch name {
		case ".env":
			// The native dotenv format has its own strict selection parser.
		case "oauth_creds.json", "oauth_credentials.json", "settings.json":
			if _, err := capturedExpiryObject(data, "access_token", "accessToken", "refresh_token",
				"refreshToken", "expires_at", "expiresAt", "expires_in", "expiresIn", "expiry_date",
				"expiry", "key", "token_type", "issued_at", "issuedTime", "client_id", "client_secret"); err != nil {
				return nil, err
			}
		default:
			return nil, ErrNoExpiry
		}
	case "cursor":
		if name != "auth.json" {
			return nil, ErrNoExpiry
		}
		if _, err := capturedExpiryObject(data, "accessToken", "apiKey"); err != nil {
			return nil, err
		}
	case "grok":
		if name != "auth.json" {
			return nil, ErrNoExpiry
		}
		if authfile.ValidateGrokOAuthGrant(data) != nil {
			return nil, fmt.Errorf("%w: invalid captured Grok grant", authfile.ErrInvalidCredentials)
		}
		root, err := capturedNativeExpiryObject(data)
		if err != nil {
			return nil, err
		}
		_, key := root["key"]
		_, snake := root["access_token"]
		_, camel := root["accessToken"]
		if !key && !snake && !camel {
			// Validation above established exactly one dynamic native entry.
			for _, grant := range root {
				if _, err := capturedNativeExpiryObject(grant); err != nil {
					return nil, err
				}
			}
		}
	case "agy":
		if name != "antigravity-oauth-token" {
			return nil, ErrNoExpiry
		}
		if authfile.ValidateAgyGrant(data) != nil {
			return nil, fmt.Errorf("%w: invalid captured Antigravity grant", authfile.ErrInvalidCredentials)
		}
		if bytes.TrimSpace(data)[0] != '{' {
			// Native opaque grants have no health fingerprint today. Keep it
			// unknown so existing rejection evidence remains conservative.
			return nil, ErrNoExpiry
		}
		root, err := capturedNativeExpiryObject(data)
		if err != nil {
			return nil, err
		}
		if grant := bytes.TrimSpace(root["token"]); len(grant) > 0 && grant[0] == '{' {
			if _, err := capturedNativeExpiryObject(grant); err != nil {
				return nil, err
			}
		}
	default:
		return nil, ErrNoExpiry
	}
	return ParseCredentialExpiry(provider, name, data)
}

func capturedNativeExpiryObject(data []byte) (map[string]json.RawMessage, error) {
	return capturedExpiryObject(data, "key", "access_token", "accessToken", "token",
		"refresh_token", "refreshToken", "id_token", "idToken", "auth_mode", "auth_method",
		"api_key", "apiKey", "deployment_key", "deploymentKey", "GROK_DEPLOYMENT_KEY", "GEMINI_API_KEY",
		"expires_at", "expiresAt", "expires", "expiry_date", "expiry", "expires_in", "expiresIn",
		"issued_at", "issuedTime", "token_type", "tokenType", "client_id", "clientId", "client_secret",
		"clientSecret", "id_token_email", "email", "user_id", "account_id", "accountId")
}

// Typed JSON decoders accept case variants and merge duplicate objects. Native
// selection uses exact property names, so neither may supply another grant's
// fingerprint or expiry. Unknown properties remain ignored, and every exact
// supported alias is allowed even when another alias folds to the same name.
func capturedExpiryObject(data []byte, canonical ...string) (map[string]json.RawMessage, error) {
	invalid := fmt.Errorf("%w: ambiguous captured credential object", authfile.ErrInvalidCredentials)
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return nil, invalid
	}
	fields := make(map[string]json.RawMessage)
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return nil, invalid
		}
		if _, duplicate := fields[key]; duplicate {
			return nil, invalid
		}
		exact := false
		for _, expected := range canonical {
			if key == expected {
				exact = true
				break
			}
		}
		if !exact {
			for _, expected := range canonical {
				if strings.EqualFold(key, expected) {
					return nil, invalid
				}
			}
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return nil, invalid
		}
		fields[key] = value
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return nil, invalid
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, invalid
	}
	return fields, nil
}
