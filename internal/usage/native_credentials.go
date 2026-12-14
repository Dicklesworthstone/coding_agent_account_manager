package usage

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/keychain"
)

// NativeCredentialLocator validates the selected credential file and returns
// an opaque locator for a read-only native quota fetch. It never searches a
// different file or namespace and never returns credential contents.
func NativeCredentialLocator(provider, authPath string) (string, error) {
	switch provider {
	case "agy":
		if filepath.Base(authPath) != agyCredentialName {
			return "", fmt.Errorf("agy credential must be antigravity-oauth-token")
		}
		data, _, err := authfile.CaptureIsolatedFile(authPath, authfile.MaxDiscoveryFileBytes)
		if err != nil || authfile.ValidateCredentialData(provider, agyCredentialName, data) != nil {
			return "", fmt.Errorf("agy access credential is missing, invalid, or unreadable")
		}
		return "agy-file:" + authPath, nil
	case "cursor":
		if !fileHasCursorAccessToken(authPath) {
			return "", fmt.Errorf("cursor access token is missing or unreadable")
		}
		return "cursor-root:" + authPath, nil
	case "grok":
		// GROK_HOME is the directory containing this exact auth.json.
		// Reject arbitrary filenames rather than silently reading a sibling.
		if filepath.Base(authPath) != "auth.json" {
			return "", fmt.Errorf("grok credential must be auth.json")
		}
		st, err := os.Stat(authPath)
		if err != nil || !st.Mode().IsRegular() {
			return "", fmt.Errorf("grok auth.json is missing or unreadable")
		}
		return "grok-home:" + filepath.Dir(authPath), nil
	default:
		return "", fmt.Errorf("native quota credential unsupported for %s", provider)
	}
}

// nativeLiveCredential binds the selected live file to the saved account.
// Locators contain paths and identity metadata only, never access tokens.
type nativeLiveCredential struct {
	Provider string                `json:"provider"`
	AuthPath string                `json:"auth_path"`
	Identity nativeAccountIdentity `json:"identity"`
}

type nativeAccountIdentity struct {
	AccountID string `json:"account_id,omitempty"`
	Email     string `json:"email,omitempty"`
}

const nativeLivePrefix = "native-live:"

// NativeLiveCredentialLocator selects a live credential only if it belongs
// to the account in vaultAuthPath. The fetcher repeats the identity check on
// the exact bytes it uses, allowing token rotation but refusing account
// switches between source selection and the request. Neither file is changed.
func NativeLiveCredentialLocator(provider, authPath, vaultAuthPath string) (string, error) {
	if provider == "agy" {
		return newAgyLiveCredentialLocator(authPath, vaultAuthPath)
	}
	if _, err := NativeCredentialLocator(provider, authPath); err != nil {
		return "", err
	}
	saved, err := os.ReadFile(vaultAuthPath)
	if err != nil {
		return "", fmt.Errorf("cannot verify live account: saved credential is missing or unreadable")
	}
	expected, err := nativeCredentialIdentity(provider, saved)
	if err != nil {
		return "", fmt.Errorf("cannot verify live account: saved credential identity is missing, malformed, or ambiguous")
	}
	live := nativeLiveCredential{Provider: provider, AuthPath: authPath, Identity: expected}
	if _, err := live.read(provider); err != nil {
		return "", err
	}
	encoded, err := json.Marshal(live)
	if err != nil {
		return "", fmt.Errorf("encode live credential source")
	}
	return nativeLivePrefix + base64.RawURLEncoding.EncodeToString(encoded), nil
}

// AGY's opaque access tokens do not carry a verified account identity. Bind a
// live read to the saved generation and require the exact selected grant or
// continuity of its renewal token. Display labels and unsigned JWT claims can
// reject a conflict, but cannot establish ownership of a different grant.
type agyLiveCredential struct {
	AuthPath    string `json:"auth_path"`
	SavedPath   string `json:"saved_path"`
	SavedDigest string `json:"saved_digest"`
}

const agyLivePrefix = "agy-live:"

func newAgyLiveCredentialLocator(authPath, savedPath string) (string, error) {
	if err := agyLiveFileAuthority(authPath); err != nil {
		return "", err
	}
	authPath, err := filepath.Abs(authPath)
	if err != nil {
		return "", fmt.Errorf("cannot resolve live agy credential path")
	}
	savedPath, err = filepath.Abs(savedPath)
	if err != nil || filepath.Base(authPath) != agyCredentialName || filepath.Base(savedPath) != agyCredentialName {
		return "", fmt.Errorf("agy live quota requires the selected native and saved Antigravity credential files")
	}
	saved, savedCheck, err := authfile.CaptureIsolatedFile(savedPath, authfile.MaxDiscoveryFileBytes)
	if err != nil || saved == nil {
		return "", fmt.Errorf("cannot verify live agy account: saved credential is missing or unreadable")
	}
	selected := agyLiveCredential{AuthPath: authPath, SavedPath: savedPath, SavedDigest: fmt.Sprintf("%x", sha256.Sum256(saved))}
	_, check, err := selected.capture()
	if err != nil {
		return "", err
	}
	if savedCheck() != nil || check() != nil {
		return "", fmt.Errorf("live agy credential source changed during selection; retry")
	}
	encoded, err := json.Marshal(selected)
	if err != nil {
		return "", fmt.Errorf("encode live agy credential source")
	}
	return agyLivePrefix + base64.RawURLEncoding.EncodeToString(encoded), nil
}

func agyLiveFileAuthority(authPath string) error {
	// Reject unsupported native platforms before reading a keychain or its
	// potentially stale mirror. Private quota processes support Linux and
	// version-gated macOS file-backed storage.
	if !agySupportedOS(runtime.GOOS) {
		return fmt.Errorf("agy live quota inspection requires Linux or macOS file-backed credentials; use /usage inside the selected agy account")
	}
	home, err := os.UserHomeDir()
	if err != nil || (keychain.AgyEnabled() && filepath.Clean(authPath) == filepath.Join(home, ".gemini", "antigravity-cli", agyCredentialName)) {
		return fmt.Errorf("agy live quota cannot read a file mirror selected by the native keychain")
	}
	return nil
}

func captureAgyLiveCredential(locator string) ([]byte, func() error, error) {
	if !strings.HasPrefix(locator, agyLivePrefix) || len(locator) > 32768 {
		return nil, nil, fmt.Errorf("invalid live agy credential source")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(locator, agyLivePrefix))
	var source agyLiveCredential
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err != nil || decoder.Decode(&source) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return nil, nil, fmt.Errorf("invalid live agy credential source")
	}
	return source.capture()
}

func (s agyLiveCredential) capture() ([]byte, func() error, error) {
	if !filepath.IsAbs(s.AuthPath) || !filepath.IsAbs(s.SavedPath) ||
		filepath.Base(s.AuthPath) != agyCredentialName || filepath.Base(s.SavedPath) != agyCredentialName ||
		strings.ContainsAny(s.AuthPath+s.SavedPath, "\r\n\x00") || len(s.SavedDigest) != sha256.Size*2 {
		return nil, nil, fmt.Errorf("invalid live agy credential source")
	}
	if err := agyLiveFileAuthority(s.AuthPath); err != nil {
		return nil, nil, err
	}
	saved, savedCheck, err := authfile.CaptureIsolatedFile(s.SavedPath, authfile.MaxDiscoveryFileBytes)
	if err != nil || saved == nil || fmt.Sprintf("%x", sha256.Sum256(saved)) != s.SavedDigest {
		return nil, nil, fmt.Errorf("saved agy credential changed after live source selection; retry")
	}
	live, liveCheck, err := captureAgyNativeQuota(s.AuthPath, saved)
	if err != nil {
		return nil, nil, err
	}
	check := func() error {
		if savedCheck() != nil {
			return ErrSavedQuotaChanged
		}
		return liveCheck()
	}
	if err := check(); err != nil {
		return nil, nil, err
	}
	return live, check, nil
}

// captureAgyNativeQuota is shared by native CLI locators and explicit
// dashboard/monitor reads. The saved bytes establish grant continuity; mutable
// account labels never authorize a different renewal token. The returned
// credential is immutable and its guard covers native authority and paths.
func captureAgyNativeQuota(authPath string, saved []byte) ([]byte, func() error, error) {
	if !filepath.IsAbs(authPath) || filepath.Base(authPath) != agyCredentialName || strings.ContainsAny(authPath, "\r\n\x00") {
		return nil, nil, ErrLiveQuotaUnsupported
	}
	if err := agyLiveFileAuthority(authPath); err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrLiveQuotaUnsupported, err)
	}
	selected := authfile.AuthFileSet{Tool: "agy", Files: []authfile.AuthFileSpec{{Tool: "agy", Path: authPath, Required: true}}}
	authority, err := authfile.CaptureLiveAuth(selected)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: cannot capture the selected live agy credential authority", ErrLiveQuotaUnsupported)
	}
	expected, err := parseAgyLiveGrant(saved)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: saved agy credential is invalid or ambiguous", ErrSavedQuotaUnsupported)
	}
	live, liveCheck, err := authfile.CaptureIsolatedFile(authPath, authfile.MaxDiscoveryFileBytes)
	if err != nil || live == nil {
		return nil, nil, fmt.Errorf("%w: live agy credential is missing or unreadable", ErrLiveQuotaUnsupported)
	}
	observed, err := parseAgyLiveGrant(live)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: native agy credential is invalid or ambiguous", ErrLiveQuotaUnsupported)
	}
	if !expected.matches(observed) {
		return nil, nil, fmt.Errorf("%w: live agy grant does not match the requested saved profile; save the intended native login before querying it", ErrLiveQuotaMismatch)
	}
	check := func() error {
		if agyLiveFileAuthority(authPath) != nil || authority.CheckUnchanged(selected) != nil || liveCheck() != nil {
			return ErrLiveQuotaChanged
		}
		return nil
	}
	if err := check(); err != nil {
		return nil, nil, err
	}
	return live, check, nil
}

type agyLiveGrant struct {
	access, refresh, method, client, email, subject string
}

func (a agyLiveGrant) matches(b agyLiveGrant) bool {
	if a.access == "" || b.access == "" || a.method != b.method || a.client != b.client ||
		(a.email != "" && b.email != "" && !strings.EqualFold(a.email, b.email)) ||
		(a.subject != "" && b.subject != "" && a.subject != b.subject) {
		return false
	}
	return a.access == b.access && a.refresh == b.refresh || a.refresh != "" && a.refresh == b.refresh
}

func parseAgyLiveGrant(data []byte) (agyLiveGrant, error) {
	var result agyLiveGrant
	invalid := fmt.Errorf("invalid or conflicting Antigravity credential")
	if authfile.ValidateCredentialData("agy", agyCredentialName, data) != nil {
		return result, invalid
	}
	root, err := agyCredentialObject(data)
	if err != nil {
		return result, invalid
	}
	grant := root
	nested := bytes.HasPrefix(bytes.TrimSpace(root["token"]), []byte("{"))
	if nested {
		grant, err = agyCredentialObject(root["token"])
		if err != nil {
			return result, invalid
		}
	}
	access, err := agyCredentialAliases(grant, "access_token", "accessToken", "token")
	if err != nil || access == "" {
		return result, invalid
	}
	refresh, err := agyCredentialAliases(grant, "refresh_token", "refreshToken")
	if err != nil {
		return result, invalid
	}
	if nested {
		for _, field := range []struct {
			keys []string
			want string
		}{
			{[]string{"access_token", "accessToken"}, access},
			{[]string{"refresh_token", "refreshToken"}, refresh},
		} {
			value, err := agyCredentialAliases(root, field.keys...)
			if err != nil || value != "" && value != field.want {
				return result, invalid
			}
		}
	}
	// Preserve selected OAuth method/client continuity, and use local identity
	// fields only to reject contradictory evidence. They never approve a match.
	for _, fields := range []map[string]json.RawMessage{root, grant} {
		for _, field := range []struct {
			keys   []string
			target *string
		}{
			{[]string{"auth_method"}, &result.method},
			{[]string{"client_id", "clientId"}, &result.client},
			{[]string{"id_token_email"}, &result.email},
			{[]string{"email"}, &result.email},
		} {
			value, err := agyCredentialAliases(fields, field.keys...)
			if field.target == &result.email {
				value = strings.ToLower(strings.TrimSpace(value))
			}
			if field.target == &result.method && value != "" {
				switch value {
				case "oauth", "oauth-personal":
					value = "oauth"
				default:
					return result, invalid
				}
			}
			if err != nil || (*field.target != "" && value != "" && *field.target != value) {
				return result, invalid
			}
			if value != "" {
				*field.target = value
			}
		}
	}
	if result.method == "" {
		result.method = "oauth"
	}
	idToken, err := agyCredentialAliases(grant, "id_token", "idToken")
	if err != nil {
		return result, invalid
	}
	if nested {
		outer, err := agyCredentialAliases(root, "id_token", "idToken")
		if err != nil || outer != "" && idToken != "" && outer != idToken {
			return result, invalid
		}
		if idToken == "" {
			idToken = outer
		}
	}
	for index, token := range []string{access, idToken} {
		if token == "" {
			continue
		}
		parts := strings.Split(token, ".")
		if len(parts) != 3 {
			if index == 0 {
				continue // Google's access tokens normally are opaque.
			}
			return result, invalid
		}
		header, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[0], "="))
		if err == nil {
			_, err = agyCredentialObject(header)
		}
		if err != nil {
			if index == 0 {
				continue // An opaque access token may contain dots.
			}
			return result, invalid
		}
		body, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
		if err != nil {
			return result, invalid
		}
		claims, err := agyCredentialObject(body)
		if err != nil {
			return result, invalid
		}
		email, emailErr := agyCredentialAliases(claims, "email")
		subject, subjectErr := agyCredentialAliases(claims, "sub")
		if emailErr != nil || subjectErr != nil ||
			(result.email != "" && email != "" && !strings.EqualFold(result.email, email)) ||
			(result.subject != "" && subject != "" && result.subject != subject) {
			return result, invalid
		}
		if result.email == "" {
			result.email = email
		}
		if result.subject == "" {
			result.subject = subject
		}
	}
	result.access = fmt.Sprintf("%x", sha256.Sum256([]byte(access)))
	if refresh != "" {
		result.refresh = fmt.Sprintf("%x", sha256.Sum256([]byte(refresh)))
	}
	return result, nil
}

// Decode each selected object without allowing duplicate keys to hide a
// competing credential or identity claim from a differently ordered reader.
func agyCredentialObject(data []byte) (map[string]json.RawMessage, error) {
	invalid := fmt.Errorf("invalid Antigravity credential object")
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

func agyCredentialAliases(fields map[string]json.RawMessage, keys ...string) (string, error) {
	var selected string
	for _, key := range keys {
		raw, exists := fields[key]
		if !exists || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			continue
		}
		var value string
		if json.Unmarshal(raw, &value) != nil || (selected != "" && value != "" && selected != value) {
			return "", fmt.Errorf("invalid or conflicting Antigravity credential fields")
		}
		if value != "" {
			selected = value
		}
	}
	return selected, nil
}

// readNativeLiveCredential distinguishes identity-bound live locators from
// ordinary saved-profile locators. Invalid live locators never fall back.
func readNativeLiveCredential(provider, locator string) (string, []byte, bool, error) {
	if !strings.HasPrefix(locator, nativeLivePrefix) {
		return "", nil, false, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(locator, nativeLivePrefix))
	var live nativeLiveCredential
	if err != nil || json.Unmarshal(raw, &live) != nil {
		return "", nil, true, fmt.Errorf("invalid live credential source")
	}
	data, err := live.read(provider)
	return live.AuthPath, data, true, err
}

func (l nativeLiveCredential) read(provider string) ([]byte, error) {
	if l.Provider != provider || l.AuthPath == "" || strings.ContainsAny(l.AuthPath, "\r\n") {
		return nil, fmt.Errorf("invalid live credential source")
	}
	data, err := os.ReadFile(l.AuthPath)
	if err != nil {
		return nil, fmt.Errorf("live %s credential is missing or unreadable", provider)
	}
	id, err := nativeCredentialIdentity(provider, data)
	if err != nil {
		return nil, fmt.Errorf("cannot verify live account: live credential identity is missing, malformed, or ambiguous")
	}
	if !sameNativeAccount(l.Identity, id) {
		return nil, fmt.Errorf("live %s account does not match the requested saved profile", provider)
	}
	return data, nil
}

// A known account ID is authoritative. Email is a fallback only when one
// side lacks an ID, and only when it is carried by the credential itself.
// Cursor's separate cli-config.json can outlive a login and is a label only.
func sameNativeAccount(a, b nativeAccountIdentity) bool {
	if a.AccountID != "" && b.AccountID != "" {
		return a.AccountID == b.AccountID
	}
	return a.Email != "" && b.Email != "" && strings.EqualFold(a.Email, b.Email)
}

func nativeCredentialIdentity(provider string, data []byte) (nativeAccountIdentity, error) {
	var root map[string]json.RawMessage
	if json.Unmarshal(data, &root) != nil || root == nil {
		return nativeAccountIdentity{}, fmt.Errorf("invalid credential")
	}
	switch provider {
	case "cursor":
		token, err := cursorAccessToken(data)
		if err != nil {
			return nativeAccountIdentity{}, fmt.Errorf("missing access token")
		}
		parts := strings.Split(token, ".")
		if len(parts) != 3 {
			return nativeAccountIdentity{}, fmt.Errorf("missing token identity")
		}
		payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
		var claims map[string]json.RawMessage
		if err != nil || json.Unmarshal(payload, &claims) != nil || claims == nil {
			return nativeAccountIdentity{}, fmt.Errorf("invalid token identity")
		}
		return nativeIdentityFields(claims, "sub")
	case "grok":
		var entries []map[string]json.RawMessage
		if grokCredentialEntry(root) {
			entries = append(entries, root)
		}
		keys := make([]string, 0, len(root))
		for key := range root {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			var entry map[string]json.RawMessage
			if json.Unmarshal(root[key], &entry) == nil && grokCredentialEntry(entry) {
				entries = append(entries, entry)
			}
		}
		var selected nativeAccountIdentity
		for i, entry := range entries {
			id, err := nativeIdentityFields(entry, "user_id")
			if err != nil || (i > 0 && !sameNativeAccount(selected, id)) {
				return nativeAccountIdentity{}, fmt.Errorf("missing or conflicting account identity")
			}
			if selected.AccountID == "" {
				selected.AccountID = id.AccountID
			}
			if selected.Email == "" {
				selected.Email = id.Email
			}
		}
		if len(entries) > 0 {
			return selected, nil
		}
	}
	return nativeAccountIdentity{}, fmt.Errorf("missing account identity")
}

func grokCredentialEntry(entry map[string]json.RawMessage) bool {
	for _, key := range []string{"user_id", "email", "access_token", "accessToken", "refresh_token", "refreshToken", "token"} {
		if _, ok := entry[key]; ok {
			return true
		}
	}
	return false
}

func nativeIdentityFields(fields map[string]json.RawMessage, idKey string) (nativeAccountIdentity, error) {
	var id nativeAccountIdentity
	for key, target := range map[string]*string{idKey: &id.AccountID, "email": &id.Email} {
		if raw, ok := fields[key]; ok {
			if strings.TrimSpace(string(raw)) == "null" || json.Unmarshal(raw, target) != nil {
				return nativeAccountIdentity{}, fmt.Errorf("invalid identity field")
			}
			*target = strings.TrimSpace(*target)
		}
	}
	if !strings.Contains(id.Email, "@") || len(id.Email) > 200 {
		id.Email = ""
	}
	if id.AccountID == "" && id.Email == "" {
		return nativeAccountIdentity{}, fmt.Errorf("missing identity fields")
	}
	return id, nil
}
