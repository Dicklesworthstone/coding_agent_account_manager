package refresh

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
)

// Codex Constants
var (
	CodexTokenURL = "https://auth.openai.com/oauth/token"
)

const (
	CodexClientID = "app_EMoamEEZ73f0CkXaXp7hrann"
	CodexScopes   = "openid profile email"
)

// RefreshCodexToken refreshes the OAuth token for OpenAI Codex.
var RefreshCodexToken = func(ctx context.Context, refreshToken string) (*TokenResponse, error) {
	if refreshToken == "" {
		return nil, fmt.Errorf("refresh token is empty")
	}

	if err := validateTokenEndpoint(CodexTokenURL, []string{"auth.openai.com"}); err != nil {
		return nil, err
	}

	body := map[string]string{
		"client_id":     CodexClientID,
		"grant_type":    "refresh_token",
		"refresh_token": refreshToken,
		"scope":         CodexScopes,
	}

	jsonBody, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, "POST", CodexTokenURL, bytes.NewReader(jsonBody))
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	client := newTokenHTTPClient(30 * time.Second)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("codex refresh failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		// Use bounded read to prevent memory exhaustion from large error responses
		body, err := readLimitedBody(resp.Body)
		if err != nil {
			return nil, fmt.Errorf("codex refresh error %d (failed to read body: %v)", resp.StatusCode, err)
		}
		// Detect refresh_token_reused and return a structured error with
		// actionable guidance instead of a raw API dump.
		if resp.StatusCode == http.StatusUnauthorized && IsRefreshTokenReused(string(body)) {
			return nil, ErrRefreshTokenReused
		}
		// A definitive refusal of the refresh token (revoked, expired,
		// invalid) gets a structured error without the raw body, so callers
		// can record that the account needs a new login (issue #108).
		if code, rejected := classifyRefreshRejection(resp.StatusCode, body); rejected {
			return nil, &RefreshRejectedError{Provider: "codex", StatusCode: resp.StatusCode, Code: code}
		}
		return nil, fmt.Errorf("codex refresh error %d", resp.StatusCode)
	}

	var tokenResp TokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}

	return &tokenResp, nil
}

// UpdateCodexAuth updates the auth file with the new token.
func UpdateCodexAuth(path string, resp *TokenResponse) error {
	source, err := readCredentialSnapshot(path)
	if err != nil {
		return fmt.Errorf("read auth file: %w", err)
	}
	data, err := updatedCodexAuth(source.data, resp, time.Now().UTC())
	if err != nil {
		return err
	}
	return source.publish(data)
}

func updatedCodexAuth(data []byte, resp *TokenResponse, refreshedAt time.Time) ([]byte, error) {
	if resp == nil || strings.TrimSpace(resp.AccessToken) == "" || resp.ExpiresIn < 0 {
		return nil, fmt.Errorf("refresh returned an invalid access credential")
	}
	selected, err := authfile.ParseCodexCredential(data)
	if err != nil || selected.Mode != "oauth" {
		return nil, fmt.Errorf("refresh requires a valid selected Codex OAuth credential")
	}
	var auth map[string]interface{}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&auth); err != nil || auth == nil {
		return nil, fmt.Errorf("auth file must contain a JSON object")
	}
	clearCredentialExpiry(auth)
	delete(auth, "expires")

	// Prefer updating nested tokens if present (newer format).
	tokens := auth
	if rawTokens, ok := auth["tokens"]; ok && rawTokens != nil {
		var ok bool
		tokens, ok = rawTokens.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("invalid tokens format")
		}
	}

	// Codex persists the complete returned token generation and the time of
	// its renewal. Leaving last_refresh stale can trigger another native
	// refresh and makes an opaque renewed grant look no newer than a spent
	// snapshot to CAAM's restore guard. Reuse one timestamp for every delivery.
	if resp.IDToken != "" {
		if err := checkCodexRefreshIDToken(tokens, selected.AccountID, resp); err != nil {
			return nil, err
		}
		setCodexRefreshedToken(auth, tokens, "id_token", resp.IDToken, "idToken")
	}
	setCodexRefreshedToken(auth, tokens, "access_token", resp.AccessToken, "accessToken", "token")
	if resp.RefreshToken != "" {
		setCodexRefreshedToken(auth, tokens, "refresh_token", resp.RefreshToken, "refreshToken")
	}
	clearCredentialExpiry(tokens)
	delete(tokens, "expires")
	if resp.ExpiresIn > 0 {
		tokens["expires_at"] = refreshedAt.Add(time.Duration(resp.ExpiresIn) * time.Second).Unix()
	}
	auth["last_refresh"] = refreshedAt.UTC().Format(time.RFC3339Nano)

	return json.MarshalIndent(auth, "", "  ")
}

// Accepted native aliases and duplicate flat/nested fields must describe the
// same new generation. Retain their existing layout, but do not leave an old
// credential beside a newly refreshed primary field. Unrelated fields stay put.
func setCodexRefreshedToken(auth, tokens map[string]interface{}, primary, value string, aliases ...string) {
	tokens[primary] = value
	for _, fields := range []map[string]interface{}{auth, tokens} {
		if _, exists := fields[primary]; exists {
			fields[primary] = value
		}
		for _, key := range aliases {
			if _, exists := fields[key]; exists {
				fields[key] = value
			}
		}
	}
}

// The ID token came from the selected refresh endpoint, but its local claims
// must still agree with the captured login. These are consistency checks, not
// signature verification or authority to change the selected account_id.
// Missing response ID tokens retain the previous ID token, as native Codex does.
func checkCodexRefreshIDToken(tokens map[string]interface{}, selectedAccount string, resp *TokenResponse) error {
	subject, account, err := codexRefreshClaims(resp.IDToken)
	if err != nil {
		return fmt.Errorf("refresh returned an invalid ID token")
	}
	conflicts := func(otherSubject, otherAccount string) bool {
		return subject != "" && otherSubject != "" && subject != otherSubject ||
			account != "" && otherAccount != "" && account != otherAccount
	}
	if conflicts("", selectedAccount) {
		return fmt.Errorf("refresh returned an ID token for a different account")
	}
	// Nested tokens select the login. Unused legacy identity fields at the
	// document root must not overrule that selection or block its renewal.
	for _, key := range []string{"id_token", "idToken", "access_token", "accessToken", "token"} {
		previous, _ := tokens[key].(string)
		otherSubject, otherAccount, parseErr := codexRefreshClaims(previous)
		if parseErr == nil && conflicts(otherSubject, otherAccount) {
			return fmt.Errorf("refresh returned an ID token for a different account")
		}
	}
	if otherSubject, otherAccount, err := codexRefreshClaims(resp.AccessToken); err == nil && conflicts(otherSubject, otherAccount) {
		return fmt.Errorf("refresh returned conflicting token identities")
	}
	return nil
}

func codexRefreshClaims(token string) (subject, account string, err error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" || strings.TrimSpace(token) != token {
		return "", "", fmt.Errorf("invalid token claims")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", "", fmt.Errorf("invalid token claims")
	}
	var claims *struct {
		Subject   string `json:"sub"`
		AccountID string `json:"account_id"`
		OpenAI    *struct {
			AccountID string `json:"chatgpt_account_id"`
		} `json:"https://api.openai.com/auth"`
	}
	if json.Unmarshal(payload, &claims) != nil || claims == nil {
		return "", "", fmt.Errorf("invalid token claims")
	}
	account = claims.AccountID
	if claims.OpenAI != nil && claims.OpenAI.AccountID != "" {
		if account != "" && account != claims.OpenAI.AccountID {
			return "", "", fmt.Errorf("conflicting token account claims")
		}
		account = claims.OpenAI.AccountID
	}
	return claims.Subject, account, nil
}

// CodexVerifyURL is the authenticated endpoint VerifyCodexToken probes. It is
// a variable (like CodexTokenURL) so tests can point it at a local server.
//
// The access token of a ChatGPT login (auth_mode "chatgpt", the only Codex
// credential the probe sees: API-key logins are skipped) is accepted by the
// ChatGPT backend that Codex itself talks to. This read-only usage endpoint,
// which `caam limits codex` already reads, answers 200 for a working token and
// 401 for an invalid one. The API platform's /v1/me, probed before,
// refuses every ChatGPT-login token with 403 at its edge ("route
// authentication policy does not accept this credential"), so it could
// neither confirm nor reject such a login (issue #127).
var CodexVerifyURL = "https://chatgpt.com/backend-api/wham/usage"

// codexVerifyHosts is the allowlist for CodexVerifyURL.
var codexVerifyHosts = []string{"chatgpt.com"}

// CodexAPIKeyVerifyURL lists available models without creating an inference
// request. API keys use the API platform, not the ChatGPT OAuth endpoint.
// See https://developers.openai.com/api/reference/resources/models/methods/list.
var CodexAPIKeyVerifyURL = "https://api.openai.com/v1/models"

var codexAPIKeyVerifyHosts = []string{"api.openai.com"}

const (
	// codexVerifyAttempts bounds the probe to one retry: a second attempt is
	// made only after a transient answer (429 or 5xx), never after a 401/403.
	codexVerifyAttempts = 2
	// codexVerifyRetryDelay is the pause before the retry when the provider
	// does not send a usable Retry-After header.
	codexVerifyRetryDelay = 750 * time.Millisecond
	// codexVerifyRetryMax caps a Retry-After value so a doctor run cannot be
	// stalled by an aggressive server hint.
	codexVerifyRetryMax = 3 * time.Second
)

// TokenVerifyError reports a non-2xx answer from the token verification
// endpoint. Preserve the distinction between an access-token rejection (401),
// an inconclusive refusal of the request (403), and a retryable failure
// (429/5xx). A failed probe is not necessarily a failed credential.
type TokenVerifyError struct {
	StatusCode int
	// Attempts is how many requests were made before giving up (1 or 2).
	Attempts int
}

func (e *TokenVerifyError) Error() string {
	if e.Attempts > 1 {
		return fmt.Sprintf("token verification failed with status %d after %d attempts", e.StatusCode, e.Attempts)
	}
	return fmt.Sprintf("token verification failed with status %d", e.StatusCode)
}

// Rejected reports an authentication refusal by the verification endpoint.
// A 403 can be a permission, policy, or edge-proxy denial for a working Codex
// login (issue #127). It is neither proof of token rejection nor acceptance,
// and must not trigger re-login advice or overwrite saved verification state.
// Even a 401 only exercises the access token, never the refresh grant.
func (e *TokenVerifyError) Rejected() bool {
	return e.StatusCode == http.StatusUnauthorized
}

// Transient reports whether the probe may be retried: rate limiting or a
// server-side error. An inconclusive 403 is deliberately not retryable.
func (e *TokenVerifyError) Transient() bool {
	return e.StatusCode == http.StatusTooManyRequests || e.StatusCode >= 500
}

// TokenVerifyResult describes the actual HTTP answer, including successful
// retries. A zero status means no response was received from the endpoint.
type TokenVerifyResult struct {
	StatusCode int
	Attempts   int
}

// VerifyCodexToken probes whether an access token is accepted by the ChatGPT
// backend at CodexVerifyURL. It is a single read-only GET that never touches
// the refresh token.
//
// A nil return means the token was accepted (2xx). Any other status is
// returned as a *TokenVerifyError carrying that status; transient statuses
// (429, 5xx) are retried once after a short, bounded delay before being
// reported. Transport failures and context cancellation are returned wrapped
// as "request failed: ..." and carry no status.
func VerifyCodexToken(ctx context.Context, token string) error {
	_, err := ProbeCodexToken(ctx, token, "")
	return err
}

// ProbeCodexToken verifies one captured ChatGPT access token. accountID is
// the optional selected workspace, never an account inferred from host state.
func ProbeCodexToken(ctx context.Context, token, accountID string) (*TokenVerifyResult, error) {
	return probeCodexCredential(ctx, CodexVerifyURL, codexVerifyHosts, token, accountID)
}

// ProbeCodexAPIKey verifies a captured API key with a read-only models request.
// It uses the same endpoint, redirect, timeout, and retry guards as OAuth probes.
func ProbeCodexAPIKey(ctx context.Context, key string) (*TokenVerifyResult, error) {
	return probeCodexCredential(ctx, CodexAPIKeyVerifyURL, codexAPIKeyVerifyHosts, key, "")
}

func probeCodexCredential(ctx context.Context, endpoint string, hosts []string, token, accountID string) (*TokenVerifyResult, error) {
	result := &TokenVerifyResult{}
	if err := ctx.Err(); err != nil {
		return result, fmt.Errorf("request failed: %w", err)
	}
	if strings.TrimSpace(token) == "" {
		return result, fmt.Errorf("credential is empty")
	}
	if err := validateTokenEndpoint(endpoint, hosts); err != nil {
		return result, err
	}

	client := newTokenHTTPClient(10 * time.Second)
	var last *TokenVerifyError
	for attempt := 1; attempt <= codexVerifyAttempts; attempt++ {
		result.Attempts = attempt
		status, retryAfter, err := codexVerifyOnce(ctx, client, endpoint, token, accountID)
		result.StatusCode = status
		if err != nil {
			return result, fmt.Errorf("request failed: %w", err)
		}
		if status >= 200 && status < 300 {
			return result, nil
		}
		last = &TokenVerifyError{StatusCode: status, Attempts: attempt}
		if !last.Transient() || attempt == codexVerifyAttempts {
			return result, last
		}
		if err := sleepContext(ctx, codexVerifyBackoff(retryAfter)); err != nil {
			return result, fmt.Errorf("request failed: %w", err)
		}
	}
	return result, last
}

// codexVerifyOnce performs a single probe and returns the HTTP status plus the
// raw Retry-After header. The body is discarded: the probe only needs the
// status, and reading a bounded prefix lets the connection be reused.
func codexVerifyOnce(ctx context.Context, client *http.Client, endpoint, token, accountID string) (int, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "coding_agent_account_manager (+https://github.com/Dicklesworthstone/coding_agent_account_manager)")
	if accountID != "" {
		req.Header.Set("ChatGPT-Account-Id", accountID)
	}

	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, resp.Header.Get("Retry-After"), nil
}

// codexVerifyBackoff turns a Retry-After header into the delay before the
// single retry. Only the delay-seconds form is honored (an HTTP-date would
// need clock comparison for a one-shot retry and is not worth it); anything
// unparseable or non-positive falls back to the default, and every value is
// capped so the probe stays bounded.
func codexVerifyBackoff(retryAfter string) time.Duration {
	delay := codexVerifyRetryDelay
	if secs, err := strconv.Atoi(strings.TrimSpace(retryAfter)); err == nil && secs > 0 {
		delay = time.Duration(secs) * time.Second
	}
	if delay > codexVerifyRetryMax {
		delay = codexVerifyRetryMax
	}
	return delay
}

// sleepContext waits for d or until ctx is done, whichever comes first.
func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
