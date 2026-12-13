package authfile

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

func captureIsolatedGemini(profileRoot string) (*isolatedBackupSource, error) {
	s, err := readIsolatedBackupRegistration(profileRoot)
	if err != nil {
		return nil, err
	}
	mode, err := isolatedRegistrationMode(s.metadata.data, s.root, "gemini")
	if err != nil {
		return nil, err
	}
	home := filepath.Join(s.root, "home")
	s.configDir = filepath.Join(home, ".gemini")
	for _, path := range []string{home, s.configDir} {
		dir, err := inspectIsolatedSourceDir(path)
		if err != nil {
			return nil, err
		}
		s.dirs = append(s.dirs, dir)
	}
	read := func(name string) (*isolatedSourceFile, error) {
		f, err := readIsolatedSourceFile(filepath.Join(s.configDir, name), false, MaxDiscoveryFileBytes)
		if err == nil {
			s.observed = append(s.observed, f)
		}
		return f, err
	}
	settings, err := read("settings.json")
	if err != nil {
		return nil, err
	}
	env, err := read(".env")
	if err != nil {
		return nil, err
	}
	method, err := isolatedGeminiMethod(mode, settings.data, env.data)
	if err != nil {
		return nil, err
	}
	accountSettings, err := isolatedGeminiSettings(method, settings.data)
	if err != nil {
		return nil, err
	}
	provenance := ""
	if settings.info != nil {
		provenance = settings.path
	}
	s.files = append(s.files, isolatedSnapshotFile{"settings.json", provenance, accountSettings})
	accountEnv, err := isolatedGeminiEnv(method, env.data)
	if err != nil {
		return nil, err
	}
	if len(accountEnv) > 0 {
		s.files = append(s.files, isolatedSnapshotFile{".env", env.path, accountEnv})
	}
	if method == "oauth-personal" {
		embedded, err := GeminiEmbeddedOAuth(settings.data)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid isolated Gemini settings grant: %v", ErrInvalidCredentials, err)
		}
		source, data := settings.path, embedded
		embeddedOnly := true
		for _, name := range []string{"oauth_creds.json", "oauth_credentials.json"} {
			cache, err := read(name)
			if err != nil {
				return nil, err
			}
			if cache.info != nil {
				if embedded != nil && !SameGeminiGrant(cache.data, embedded) {
					return nil, fmt.Errorf("%w: isolated Gemini settings and selected cache contain different OAuth grants", ErrInvalidCredentials)
				}
				source, data, embeddedOnly = cache.path, cache.data, false
				break
			}
		}
		grant, err := isolatedGeminiGrant(data, embeddedOnly)
		if err != nil {
			return nil, err
		}
		s.files = append(s.files, isolatedSnapshotFile{"oauth_creds.json", source, grant})
	}
	if err := s.unchanged(); err != nil {
		return nil, err
	}
	return s, nil
}

// The isolated launcher sets the registered method in its environment. Pin
// that choice in native settings so activating the snapshot selects it too.
func isolatedGeminiMethod(mode string, settings, env []byte) (string, error) {
	selected, err := GeminiSelectedAuthType(settings)
	if err != nil {
		return "", fmt.Errorf("%w: isolated Gemini settings: %v", ErrInvalidCredentials, err)
	}
	registered := map[string]string{"oauth": "oauth-personal", "api-key": "gemini-api-key", "vertex-adc": "vertex-ai"}[mode]
	if mode != "" && registered == "" {
		return "", fmt.Errorf("%w: unsupported isolated Gemini authentication mode", ErrInvalidCredentials)
	}
	if selected != "" && registered != "" && selected != registered {
		return "", fmt.Errorf("%w: isolated Gemini registration and settings select different methods", ErrInvalidCredentials)
	}
	if selected == "" {
		selected = registered
	}
	if selected == "" {
		selected, err = GeminiEffectiveAuthType(settings, env)
		if err != nil {
			return "", err
		}
	}
	if selected == "vertex-ai" {
		return "", ErrGeminiExternalADC
	}
	if selected == "" {
		selected = "oauth-personal"
	}
	return selected, nil
}

func isolatedGeminiSettings(method string, data []byte) ([]byte, error) {
	var settings map[string]json.RawMessage
	if data != nil {
		if err := json.Unmarshal(data, &settings); err != nil {
			return nil, err
		}
		var policy struct {
			Security struct {
				Auth struct {
					EnforcedType json.RawMessage
					UseExternal  json.RawMessage
				}
			}
		}
		if err := json.Unmarshal(data, &policy); err != nil {
			return nil, err
		}
		if raw := policy.Security.Auth.EnforcedType; raw != nil {
			var enforced string
			if json.Unmarshal(raw, &enforced) != nil || enforced != method {
				return nil, fmt.Errorf("%w: isolated Gemini enforced auth type conflicts with the selected method", ErrInvalidCredentials)
			}
		}
		if raw := policy.Security.Auth.UseExternal; raw != nil && string(raw) != "false" {
			return nil, fmt.Errorf("%w: isolated Gemini selects external authentication", ErrNoCredentials)
		}
	}
	account := discoveryFields(settings, "model", "projectId", "project", "quota_project_id")
	security, err := json.Marshal(map[string]map[string]string{"auth": {"selectedType": method}})
	if err != nil {
		return nil, err
	}
	account["security"] = security
	return json.MarshalIndent(account, "", "  ")
}

func isolatedGeminiEnv(method string, data []byte) ([]byte, error) {
	if _, err := ParseGeminiEnv(data); err != nil {
		return nil, err
	}
	if method == "gemini-api-key" {
		if _, err := GeminiSelectedAPIKey(data); err != nil {
			return nil, err
		}
	}
	// Keep quoting on selected assignments, including quoted # characters.
	// Comments and unrelated secrets are outside the account snapshot.
	var account strings.Builder
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		key, value, ok := strings.Cut(strings.TrimPrefix(line, "export "), "=")
		key = strings.TrimSpace(key)
		if !ok || !geminiAccountEnv(key) {
			continue
		}
		switch key {
		case "GOOGLE_API_KEY", "GOOGLE_GENAI_USE_VERTEXAI", "GOOGLE_GENAI_USE_GCA", "GOOGLE_APPLICATION_CREDENTIALS", "CLOUDSDK_CONFIG", "GOOGLE_VERTEX_BASE_URL":
			continue
		case "GEMINI_API_KEY", "GOOGLE_GEMINI_BASE_URL":
			if method != "gemini-api-key" {
				continue
			}
		case "CODE_ASSIST_ENDPOINT":
			if method != "oauth-personal" {
				continue
			}
		}
		value = strings.TrimSpace(value)
		if len(value) > 0 && (value[0] == '\'' || value[0] == '"') {
			value = value[:strings.IndexByte(value[1:], value[0])+2]
		} else {
			value, _, _ = strings.Cut(value, "#")
			value = strings.TrimSpace(value)
		}
		fmt.Fprintf(&account, "%s=%s\n", key, value)
	}
	return []byte(account.String()), nil
}

func isolatedGeminiGrant(data []byte, embedded bool) ([]byte, error) {
	if data == nil {
		return nil, fmt.Errorf("%w: isolated Gemini OAuth cache is missing; finish login first", ErrNoCredentials)
	}
	grant, err := ParseGeminiOAuth(data)
	if err != nil {
		return nil, fmt.Errorf("%w: isolated Gemini OAuth cache: %v", ErrInvalidCredentials, err)
	}
	access, _ := GeminiCredentialString(grant, "access_token", "accessToken")
	refresh, _ := GeminiCredentialString(grant, "refresh_token", "refreshToken")
	if strings.ContainsAny(access+refresh, " \t\r\n\x00") {
		return nil, fmt.Errorf("%w: isolated Gemini token contains whitespace or control characters", ErrInvalidCredentials)
	}
	// Legacy settings can contain arbitrary machine configuration alongside
	// the grant. Transfer just credential fields and normalize native aliases.
	normalize := embedded || discoveryHasFields(grant, "accessToken", "refreshToken", "idToken")
	var expiry time.Time
	for _, key := range GeminiExpiryKeys {
		if raw, ok := grant[key]; ok {
			expiry, _ = GeminiCredentialExpiry(key, raw) // ParseGeminiOAuth checked each field.
			normalize = normalize || key != "expiry_date"
			break
		}
	}
	if !expiry.IsZero() && !expiry.After(time.Now()) && refresh == "" {
		return nil, fmt.Errorf("%w: isolated Gemini access token has expired and cannot be renewed", ErrInvalidCredentials)
	}
	if !normalize {
		return data, nil
	}
	normalized := discoveryFields(grant, "token_type", "scope", "client_id", "client_secret", "email", "user_email", "client_email", "account_id", "quota_project_id")
	for _, aliases := range [][]string{{"access_token", "accessToken"}, {"refresh_token", "refreshToken"}, {"id_token", "idToken"}} {
		for _, key := range aliases {
			if raw, ok := grant[key]; ok {
				normalized[aliases[0]] = raw
				break
			}
		}
	}
	if !expiry.IsZero() {
		normalized["expiry_date"], _ = json.Marshal(expiry.UnixMilli())
	}
	return json.Marshal(normalized)
}
