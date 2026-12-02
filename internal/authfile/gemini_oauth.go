package authfile

import (
	"encoding/json"
	"fmt"
	"strings"
)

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
