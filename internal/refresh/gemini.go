package refresh

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
)

// Gemini Constants
var (
	GeminiTokenURL = "https://oauth2.googleapis.com/token"
)

var ErrADCIncomplete = errors.New("ADC file missing required fields")

// ADC represents Google Application Default Credentials.
type ADC struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	RefreshToken string `json:"refresh_token"`
	Type         string `json:"type"`
}

// GoogleTokenResponse represents the Google OAuth token response.
type GoogleTokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token,omitempty"`
	IDToken      string `json:"id_token,omitempty"`
	ExpiresIn    int    `json:"expires_in"` // Seconds
	Scope        string `json:"scope"`
	TokenType    string `json:"token_type"`
}

// RefreshGeminiToken refreshes the OAuth token for Google Gemini.
var RefreshGeminiToken = func(ctx context.Context, clientID, clientSecret, refreshToken string) (*GoogleTokenResponse, error) {
	if refreshToken == "" {
		return nil, fmt.Errorf("refresh token is empty")
	}

	if err := validateTokenEndpoint(GeminiTokenURL, []string{"oauth2.googleapis.com"}); err != nil {
		return nil, err
	}

	form := url.Values{}
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)

	req, err := http.NewRequestWithContext(ctx, "POST", GeminiTokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	client := newTokenHTTPClient(30 * time.Second)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("gemini refresh failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		// Use bounded read to prevent memory exhaustion from large error responses
		body, err := readLimitedBody(resp.Body)
		if err != nil {
			return nil, fmt.Errorf("gemini refresh error %d (failed to read body: %v)", resp.StatusCode, err)
		}
		if code, rejected := classifyRefreshRejection(resp.StatusCode, body); rejected {
			return nil, &RefreshRejectedError{Provider: "gemini", StatusCode: resp.StatusCode, Code: code}
		}
		return nil, fmt.Errorf("gemini refresh error %d", resp.StatusCode)
	}

	// Token responses are small. Reject truncated, oversized or malformed
	// documents without copying credential values into diagnostics.
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodySize+1))
	if err != nil || len(body) > maxErrorBodySize {
		return nil, fmt.Errorf("read Gemini token response: invalid or oversized body")
	}
	var tokenResp GoogleTokenResponse
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &tokenResp) != nil || json.Unmarshal(body, &fields) != nil || fields == nil {
		return nil, fmt.Errorf("decode response: invalid Gemini token response")
	}
	// Missing/null optional tokens keep their previous generation. A supplied
	// empty token is a malformed replacement, not permission to erase one.
	for _, key := range []string{"refresh_token", "id_token"} {
		raw, present := fields[key]
		if !present || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			continue
		}
		var value string
		if json.Unmarshal(raw, &value) != nil || strings.TrimSpace(value) == "" {
			return nil, fmt.Errorf("decode response: invalid optional Gemini token")
		}
	}
	if err := validateGeminiRefreshResponse(&tokenResp); err != nil {
		return nil, err
	}

	return &tokenResp, nil
}

// ReadADC reads the ADC file to get credentials.
func ReadADC(path string) (*ADC, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read ADC file: %w", err)
	}

	return parseADC(data)
}

func parseADC(data []byte) (*ADC, error) {
	var adc ADC
	if err := json.Unmarshal(data, &adc); err != nil {
		return nil, fmt.Errorf("parse ADC file: %w", err)
	}

	if strings.TrimSpace(adc.ClientID) == "" || strings.TrimSpace(adc.ClientSecret) == "" || strings.TrimSpace(adc.RefreshToken) == "" {
		return nil, fmt.Errorf("%w (need client_id, client_secret, refresh_token)", ErrADCIncomplete)
	}
	if strings.TrimSpace(adc.RefreshToken) != adc.RefreshToken {
		return nil, fmt.Errorf("invalid Gemini refresh token")
	}
	// Selection and renewal must agree about aliases and source structure.
	// This also accepts client_id/client_secret/refresh_token without access.
	if err := authfile.ValidateCredentialData("gemini", "oauth_creds.json", data); err != nil {
		return nil, fmt.Errorf("invalid Gemini OAuth credential")
	}
	// A canonical refresh-only ADC has no access token yet. Its special
	// acceptance path does not check optional identity fields. Validate those
	// separately, using the same parser's credentialless settings path, so a
	// malformed retained identity cannot invalidate the renewed login. Blank
	// optional strings keep their existing native meaning.
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil || fields == nil {
		return nil, fmt.Errorf("invalid Gemini OAuth credential")
	}
	retained := make(map[string]json.RawMessage)
	for _, key := range []string{"account_id", "accountId", "user_id", "email", "user_email", "client_email", "id_token", "idToken"} {
		if value, present := fields[key]; present {
			retained[key] = value
		}
	}
	metadata, _ := json.Marshal(retained)
	if err := authfile.ValidateCredentialData("gemini", "settings.json", metadata); err != nil && !errors.Is(err, authfile.ErrNoCredentials) {
		return nil, fmt.Errorf("invalid retained Gemini identity metadata")
	}
	var nativeID, aliasID string
	_ = json.Unmarshal(fields["id_token"], &nativeID)
	_ = json.Unmarshal(fields["idToken"], &aliasID)
	if strings.TrimSpace(nativeID) != "" && strings.TrimSpace(aliasID) != "" && nativeID != aliasID {
		return nil, fmt.Errorf("conflicting saved Gemini ID token aliases")
	}

	return &adc, nil
}

// UpdateGeminiAuth updates Gemini auth settings with a refreshed access token and expiry.
func UpdateGeminiAuth(path string, resp *GoogleTokenResponse) error {
	source, err := readCredentialSnapshot(path)
	if err != nil {
		return fmt.Errorf("read auth file: %w", err)
	}
	data, err := updatedGeminiAuth(source.data, resp, false, time.Now().UTC())
	if err != nil {
		return err
	}
	return source.publish(data)
}

func updatedGeminiAuth(data []byte, resp *GoogleTokenResponse, flatADC bool, refreshedAt time.Time) ([]byte, error) {
	if err := validateGeminiRefreshResponse(resp); err != nil {
		return nil, err
	}
	var auth map[string]interface{}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&auth); err != nil || auth == nil {
		return nil, fmt.Errorf("auth file must contain a JSON object")
	}

	// Legacy direct updates may target a nested grant. ADC renewal always
	// updates the flat grant it actually sent to the provider.
	tokens := auth
	if oauth, ok := auth["oauth"].(map[string]interface{}); ok && !flatADC {
		tokens = oauth
	} else if creds, ok := auth["credentials"].(map[string]interface{}); ok && !flatADC {
		tokens = creds
	}
	if resp.IDToken != "" {
		if err := checkGeminiRefreshIDToken(tokens, resp); err != nil {
			return nil, err
		}
	}
	updateGeminiTokenMap(tokens, resp, refreshedAt)
	// In particular, adding the first access token must not promote a
	// refresh-only ADC into a malformed saved login. Validate the actual
	// successor before either credentials or acceptance evidence are written.
	candidate, err := json.Marshal(tokens)
	if err != nil || authfile.ValidateCredentialData("gemini", "oauth_creds.json", candidate) != nil {
		return nil, fmt.Errorf("refreshed Gemini credential is invalid")
	}

	return json.MarshalIndent(auth, "", "  ")
}

func updateGeminiTokenMap(m map[string]interface{}, resp *GoogleTokenResponse, refreshedAt time.Time) {
	setGeminiRefreshedToken(m, "access_token", "accessToken", resp.AccessToken)
	if resp.RefreshToken != "" {
		setGeminiRefreshedToken(m, "refresh_token", "refreshToken", resp.RefreshToken)
	}
	if resp.IDToken != "" {
		setGeminiRefreshedToken(m, "id_token", "idToken", resp.IDToken)
	}
	if resp.Scope != "" {
		m["scope"] = resp.Scope
	}
	if resp.TokenType != "" {
		setGeminiRefreshedToken(m, "token_type", "tokenType", resp.TokenType)
	}

	// Prefer the existing spelling, but never attach an older generation's
	// deadline to a new opaque token when its response carries no lifetime.
	// Every Gemini deadline spelling is cleared: health reads expiry_date
	// first (Gemini CLI's own field, Unix milliseconds), so leaving a stale
	// one beside a fresh "expiry" would report the renewed token as lapsed
	// and schedule the same refresh on every daemon tick (issue #123).
	expiryKey := "expiry"
	for _, key := range []string{"expiry_date", "expiry", "expires_at", "expiresAt"} {
		if _, ok := m[key]; ok {
			expiryKey = key
			break
		}
	}
	clearCredentialExpiry(m)
	for _, key := range authfile.GeminiExpiryKeys {
		delete(m, key)
	}
	if resp.ExpiresIn > 0 {
		// Share the native millisecond deadline across every captured delivery.
		deadline := refreshedAt.UTC().Truncate(time.Millisecond).Add(time.Duration(resp.ExpiresIn) * time.Second)
		if expiryKey == "expiry_date" {
			m[expiryKey] = deadline.UnixMilli()
		} else {
			m[expiryKey] = deadline.Format(time.RFC3339Nano)
		}
	}
}

func validateGeminiRefreshResponse(resp *GoogleTokenResponse) error {
	const maxLifetimeSeconds int64 = (1<<63 - 1) / int64(time.Second)
	if resp == nil || resp.AccessToken == "" || strings.TrimSpace(resp.AccessToken) != resp.AccessToken ||
		resp.ExpiresIn < 0 || int64(resp.ExpiresIn) > maxLifetimeSeconds {
		return fmt.Errorf("refresh returned an invalid access credential")
	}
	for _, token := range []string{resp.RefreshToken, resp.IDToken} {
		if token != "" && strings.TrimSpace(token) != token {
			return fmt.Errorf("refresh returned an invalid optional credential")
		}
	}
	if resp.IDToken != "" {
		if _, err := geminiRefreshSubject(resp.IDToken); err != nil {
			return fmt.Errorf("refresh returned an invalid ID token")
		}
	}
	return nil
}

// Publish the native spelling and keep any existing alias on the same token
// generation. An ignored stale alias must not make the successor unselectable.
func setGeminiRefreshedToken(tokens map[string]interface{}, primary, alias, value string) {
	tokens[primary] = value
	if _, present := tokens[alias]; present {
		tokens[alias] = value
	}
}

// The HTTPS token endpoint answered the selected refresh request. These local
// checks only prevent inconsistent identity claims from changing its account;
// they do not verify JWT signatures or establish a new ownership proof. Google
// uses sub as the stable identity; an account's email can legitimately change.
func checkGeminiRefreshIDToken(tokens map[string]interface{}, resp *GoogleTokenResponse) error {
	subject, err := geminiRefreshSubject(resp.IDToken)
	if err != nil {
		return fmt.Errorf("refresh returned an invalid ID token")
	}
	for _, key := range []string{"id_token", "idToken", "access_token", "accessToken"} {
		previous, _ := tokens[key].(string)
		if other, err := geminiRefreshSubject(previous); err == nil && other != subject {
			return fmt.Errorf("refresh returned an ID token for a different account")
		}
	}
	if other, err := geminiRefreshSubject(resp.AccessToken); err == nil && other != subject {
		return fmt.Errorf("refresh returned conflicting token identities")
	}
	return nil
}

func geminiRefreshSubject(token string) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" || strings.TrimSpace(token) != token {
		return "", fmt.Errorf("invalid token claims")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("invalid token claims")
	}
	var claims *struct {
		Subject string `json:"sub"`
	}
	if json.Unmarshal(payload, &claims) != nil || claims == nil || claims.Subject == "" || strings.TrimSpace(claims.Subject) != claims.Subject {
		return "", fmt.Errorf("invalid token claims")
	}
	return claims.Subject, nil
}

// UpdateGeminiHealth updates the health metadata with the new expiry.
// We do NOT update the ADC file itself as it is managed by gcloud.
func UpdateGeminiHealth(store *health.Storage, provider, profile string, resp *GoogleTokenResponse) error {
	healthData, err := store.GetProfile(provider, profile)
	if err != nil {
		return err
	}
	if healthData == nil {
		healthData = &health.ProfileHealth{}
	}

	if resp.ExpiresIn > 0 {
		healthData.TokenExpiresAt = time.Now().Add(time.Duration(resp.ExpiresIn) * time.Second)
		healthData.LastChecked = time.Now()
	}

	return store.UpdateProfile(provider, profile, healthData)
}
