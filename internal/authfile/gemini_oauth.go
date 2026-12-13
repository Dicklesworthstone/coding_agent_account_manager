package authfile

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// ValidateGeminiCapturedAuth resolves captured native selection and rejects
// additional routes that could make OAuth/API-key files describe a different
// login from the one the native client uses. It never loads process environment,
// external credential stores or settings files. Callers still validate the
// selected credential itself and decide whether they support explicit Vertex.
func ValidateGeminiCapturedAuth(settings, dotenv []byte) (string, error) {
	method, err := GeminiEffectiveAuthType(settings, dotenv)
	if err != nil {
		return "", fmt.Errorf("invalid captured Gemini authentication selection")
	}
	values, err := ParseGeminiEnv(dotenv)
	if err != nil {
		return "", fmt.Errorf("invalid captured Gemini dotenv")
	}
	// A profile can cross operating systems. Windows environment lookups
	// are case-insensitive; a lowercase selector ignored here must not become
	// a different credential source when this profile reaches that host.
	for key := range values {
		for _, canonical := range []string{
			"GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_GENAI_USE_GCA", "GOOGLE_GENAI_USE_VERTEXAI",
			"GOOGLE_CLOUD_ACCESS_TOKEN", "GOOGLE_APPLICATION_CREDENTIALS", "CLOUDSDK_CONFIG",
			"GOOGLE_GEMINI_BASE_URL", "GOOGLE_VERTEX_BASE_URL", "CODE_ASSIST_ENDPOINT", "GEMINI_CLI_CUSTOM_HEADERS",
			"GEMINI_FORCE_ENCRYPTED_FILE_STORAGE", "CLOUD_SHELL", "GEMINI_CLI_USE_COMPUTE_ADC", "GEMINI_API_KEY_AUTH_MECHANISM",
			"GOOGLE_CLOUD_PROJECT", "GOOGLE_CLOUD_PROJECT_ID", "GOOGLE_CLOUD_LOCATION",
		} {
			if key != canonical && strings.EqualFold(key, canonical) {
				return "", fmt.Errorf("captured Gemini authentication selector has noncanonical casing")
			}
		}
	}
	for _, key := range []string{
		"GOOGLE_CLOUD_ACCESS_TOKEN", "GOOGLE_APPLICATION_CREDENTIALS", "CLOUDSDK_CONFIG",
		"GOOGLE_GEMINI_BASE_URL", "GOOGLE_VERTEX_BASE_URL", "CODE_ASSIST_ENDPOINT",
		"GEMINI_CLI_CUSTOM_HEADERS",
	} {
		if values[key] != "" {
			return "", fmt.Errorf("captured Gemini dotenv selects %s outside its saved authentication", key)
		}
	}
	for _, key := range []string{
		"GOOGLE_GENAI_USE_GCA", "GOOGLE_GENAI_USE_VERTEXAI",
		"GEMINI_FORCE_ENCRYPTED_FILE_STORAGE", "CLOUD_SHELL", "GEMINI_CLI_USE_COMPUTE_ADC",
	} {
		value := values[key]
		if value != "" && value != "true" && value != "false" {
			return "", fmt.Errorf("captured Gemini %s must be true or false", key)
		}
		if value == "true" && key != "GOOGLE_GENAI_USE_GCA" && key != "GOOGLE_GENAI_USE_VERTEXAI" {
			return "", fmt.Errorf("captured Gemini dotenv selects %s outside its saved authentication", key)
		}
	}
	if mechanism := values["GEMINI_API_KEY_AUTH_MECHANISM"]; mechanism != "" && mechanism != "x-goog-api-key" {
		return "", fmt.Errorf("captured Gemini API-key authentication mechanism is unsupported")
	}
	if settings == nil {
		return method, nil
	}
	object, err := discoveryObject(settings)
	if err != nil {
		return "", fmt.Errorf("invalid captured Gemini settings")
	}
	raw, present := object["security"]
	if !present {
		return method, nil
	}
	security, err := discoveryObject(raw)
	if err != nil {
		return "", fmt.Errorf("invalid captured Gemini security settings")
	}
	raw, present = security["auth"]
	if !present {
		return method, nil
	}
	auth, err := discoveryObject(raw)
	if err != nil {
		return "", fmt.Errorf("invalid captured Gemini authentication settings")
	}
	if raw, present := auth["useExternal"]; present {
		var external bool
		if json.Unmarshal(raw, &external) != nil || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return "", fmt.Errorf("captured Gemini security.auth.useExternal must be a boolean")
		}
		if external {
			return "", fmt.Errorf("captured Gemini settings select authentication outside its saved files")
		}
	}
	if raw, present := auth["enforcedType"]; present {
		var enforced string
		if json.Unmarshal(raw, &enforced) != nil || strings.TrimSpace(enforced) == "" {
			return "", fmt.Errorf("captured Gemini enforced authentication type must be a nonempty string")
		}
		selected := method
		if selected == "" {
			selected = "oauth-personal"
		}
		if enforced != selected {
			return "", fmt.Errorf("captured Gemini authentication conflicts with its enforced type")
		}
	}
	return method, nil
}

// GeminiCredentialString validates a token or identity field and its native aliases.
func GeminiCredentialString(obj map[string]json.RawMessage, keys ...string) (string, error) {
	var selected string
	for _, key := range keys {
		raw, exists := obj[key]
		if !exists {
			continue
		}
		var value string
		if json.Unmarshal(raw, &value) != nil || strings.TrimSpace(value) == "" {
			return "", fmt.Errorf("%s must be a nonempty string", key)
		}
		if selected != "" && value != selected {
			return "", fmt.Errorf("credential aliases contain conflicting values")
		}
		selected = value
	}
	return selected, nil
}

// ParseGeminiOAuth validates an isolated Gemini OAuth grant without consulting host state.
func ParseGeminiOAuth(data []byte) (map[string]json.RawMessage, error) {
	obj, err := discoveryObject(data)
	if err != nil {
		return nil, err
	}
	access, err := GeminiCredentialString(obj, "access_token", "accessToken")
	if err != nil || access == "" {
		return nil, fmt.Errorf("OAuth access token is missing or malformed")
	}
	if _, err := GeminiCredentialString(obj, "refresh_token", "refreshToken"); err != nil {
		return nil, err
	}
	for _, key := range []string{"id_token", "idToken", "email", "user_email", "client_email", "client_id", "client_secret"} {
		if _, err := GeminiCredentialString(obj, key); err != nil {
			return nil, err
		}
	}
	for _, key := range GeminiExpiryKeys {
		raw, exists := obj[key]
		if !exists {
			continue
		}
		if _, err := GeminiCredentialExpiry(key, raw); err != nil {
			return nil, err
		}
	}
	return obj, nil
}

// SameGeminiGrant checks whether two native sources represent the same OAuth login.
func SameGeminiGrant(a, b []byte) bool {
	left, leftErr := ParseGeminiOAuth(a)
	right, rightErr := ParseGeminiOAuth(b)
	if leftErr != nil || rightErr != nil {
		return false
	}
	for _, keys := range [][]string{{"access_token", "accessToken"}, {"refresh_token", "refreshToken"}} {
		l, _ := GeminiCredentialString(left, keys...)
		r, _ := GeminiCredentialString(right, keys...)
		if l != r {
			return false
		}
	}
	for _, keys := range [][]string{{"id_token", "idToken"}, {"email", "user_email", "client_email"}} {
		l, lerr := GeminiCredentialString(left, keys...)
		r, rerr := GeminiCredentialString(right, keys...)
		if lerr != nil || rerr != nil || (l != "" && r != "" && l != r) {
			return false
		}
	}
	return true
}

// GeminiEmbeddedOAuth validates all legacy OAuth locations in a settings document.
func GeminiEmbeddedOAuth(data []byte) ([]byte, error) {
	if data == nil {
		return nil, nil
	}
	obj, err := discoveryObject(data)
	if err != nil {
		return nil, err
	}
	var embedded []byte
	for _, key := range []string{"oauth", "credentials", "googleOAuth"} {
		if raw, exists := obj[key]; exists {
			if _, err := ParseGeminiOAuth(raw); err != nil {
				return nil, fmt.Errorf("%s contains incomplete OAuth credentials", key)
			}
			if embedded != nil && !SameGeminiGrant(embedded, raw) {
				return nil, fmt.Errorf("settings contain conflicting OAuth grants")
			}
			embedded = raw
		}
	}
	for _, key := range []string{"access_token", "accessToken", "refresh_token", "refreshToken"} {
		if _, exists := obj[key]; exists {
			if _, err := ParseGeminiOAuth(data); err != nil {
				return nil, err
			}
			if embedded != nil && !SameGeminiGrant(embedded, data) {
				return nil, fmt.Errorf("settings contain conflicting OAuth grants")
			}
			embedded = data
			break
		}
	}
	return embedded, nil
}
