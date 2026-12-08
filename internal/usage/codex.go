package usage

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
)

// Codex API constants.
const (
	CodexDefaultBaseURL = "https://chatgpt.com/backend-api"
	CodexUsagePath      = "/wham/usage"
	CodexUserAgent      = "caam/1.0"
	codexTimeout        = 30 * time.Second
)

// CodexFetcher fetches usage data from Codex/ChatGPT API.
type CodexFetcher struct {
	client  *http.Client
	baseURL string // Overridable for testing or custom endpoints
}

// NewCodexFetcher creates a new Codex usage fetcher.
func NewCodexFetcher() *CodexFetcher {
	return &CodexFetcher{
		client: &http.Client{Timeout: codexTimeout},
	}
}

// codexUsageResponse represents the Codex usage API response.
type codexUsageResponse struct {
	PlanType  string           `json:"plan_type"`
	RateLimit *codexRateLimit  `json:"rate_limit"`
	Credits   *codexCreditInfo `json:"credits"`
}

type codexRateLimit struct {
	PrimaryWindow   *codexWindow `json:"primary_window"`
	SecondaryWindow *codexWindow `json:"secondary_window"`
}

type codexWindow struct {
	UsedPercent        int `json:"used_percent"`
	ResetAt            int `json:"reset_at"`             // Unix timestamp (seconds)
	LimitWindowSeconds int `json:"limit_window_seconds"` // Window size in seconds
}

func (w *codexWindow) UnmarshalJSON(data []byte) error {
	if err := requireUsagePercent(data, "used_percent"); err != nil {
		return err
	}
	type plain codexWindow
	return json.Unmarshal(data, (*plain)(w))
}

type codexCreditInfo struct {
	HasCredits bool         `json:"has_credits"`
	Unlimited  bool         `json:"unlimited"`
	Balance    codexBalance `json:"balance,omitempty"` // Sometimes string, sometimes number
}

type codexBalance struct {
	Value *float64
}

func (b *codexBalance) UnmarshalJSON(data []byte) error {
	raw := strings.TrimSpace(string(data))
	if raw == "" || raw == "null" {
		b.Value = nil
		return nil
	}

	// Quoted string path.
	if len(raw) >= 2 && (raw[0] == '"' || raw[0] == '\'') {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return fmt.Errorf("parse balance string: %w", err)
		}
		s = strings.TrimSpace(s)
		if s == "" {
			b.Value = nil
			return nil
		}
		s = strings.ReplaceAll(s, ",", "")
		val, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return fmt.Errorf("parse balance string %q: %w", s, err)
		}
		if math.IsNaN(val) || math.IsInf(val, 0) {
			return fmt.Errorf("credit balance must be finite")
		}
		b.Value = &val
		return nil
	}

	// Number path.
	var val float64
	if err := json.Unmarshal(data, &val); err != nil {
		return fmt.Errorf("parse balance number: %w", err)
	}
	if math.IsNaN(val) || math.IsInf(val, 0) {
		return fmt.Errorf("credit balance must be finite")
	}
	b.Value = &val
	return nil
}

// ErrorUnauthorized is the UsageInfo.Error a usage fetch reports when the
// provider answered 401 or 403 for the access token.
const ErrorUnauthorized = "unauthorized: token expired or invalid"

// CodexFetchOptions provides optional parameters for fetching.
type CodexFetchOptions struct {
	AccountID string // ChatGPT-Account-Id header
}

// Fetch retrieves usage data from Codex/ChatGPT API.
func (f *CodexFetcher) Fetch(ctx context.Context, accessToken string) (*UsageInfo, error) {
	return f.FetchWithOptions(ctx, accessToken, nil)
}

// FetchWithOptions retrieves usage data with optional parameters.
func (f *CodexFetcher) FetchWithOptions(ctx context.Context, accessToken string, opts *CodexFetchOptions) (*UsageInfo, error) {
	if accessToken == "" {
		return nil, fmt.Errorf("access token is empty")
	}
	accountID := codexAccountID(accessToken, opts)
	if opts != nil && opts.AccountID != "" && (strings.TrimSpace(opts.AccountID) == "" || accountID == "") {
		// Dropping a selected workspace would query another quota scope. Do
		// not turn an invalid explicit identifier into an unscoped request.
		return nil, fmt.Errorf("invalid explicit Codex account ID")
	}

	url := f.resolveUsageURL()

	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("User-Agent", CodexUserAgent)
	req.Header.Set("Accept", "application/json")

	if accountID != "" {
		req.Header.Set("ChatGPT-Account-Id", accountID)
	}

	resp, err := f.client.Do(req)
	if err != nil {
		return &UsageInfo{
			Provider:  "codex",
			AccountID: accountID,
			FetchedAt: time.Now(),
			Error:     fmt.Sprintf("request failed: %v", err),
		}, err
	}
	defer resp.Body.Close()

	info := &UsageInfo{
		Provider:  "codex",
		AccountID: accountID,
		Source:    SourceAPI,
		FetchedAt: time.Now(),
	}

	switch resp.StatusCode {
	case http.StatusOK:
		// Success - parse response
	case http.StatusUnauthorized, http.StatusForbidden:
		info.HTTPStatus = resp.StatusCode
		info.Error = ErrorUnauthorized
		return info, fmt.Errorf("unauthorized: status %d", resp.StatusCode)
	default:
		info.HTTPStatus = resp.StatusCode
		info.Error = fmt.Sprintf("API error: status %d", resp.StatusCode)
		return info, fmt.Errorf("API error: status %d", resp.StatusCode)
	}

	var usage codexUsageResponse
	if err := decodeUsageResponse(resp.Body, &usage); err != nil {
		info.QuotaStatus = QuotaUnavailable
		info.Error, info.QuotaNote = err.Error(), err.Error()
		return info, fmt.Errorf("decode response: %w", err)
	}

	// Convert to UsageInfo
	info.PlanType = usage.PlanType

	if usage.RateLimit != nil {
		if usage.RateLimit.PrimaryWindow != nil {
			w := usage.RateLimit.PrimaryWindow
			info.PrimaryWindow = &UsageWindow{
				Utilization:    float64(w.UsedPercent) / 100.0,
				UsedPercent:    w.UsedPercent,
				ResetsAt:       time.Unix(int64(w.ResetAt), 0),
				WindowDuration: time.Duration(w.LimitWindowSeconds) * time.Second,
			}
		}

		if usage.RateLimit.SecondaryWindow != nil {
			w := usage.RateLimit.SecondaryWindow
			info.SecondaryWindow = &UsageWindow{
				Utilization:    float64(w.UsedPercent) / 100.0,
				UsedPercent:    w.UsedPercent,
				ResetsAt:       time.Unix(int64(w.ResetAt), 0),
				WindowDuration: time.Duration(w.LimitWindowSeconds) * time.Second,
			}
		}
	}

	if usage.Credits != nil {
		info.Credits = &CreditInfo{
			HasCredits: usage.Credits.HasCredits,
			Unlimited:  usage.Credits.Unlimited,
		}
		if usage.Credits.Balance.Value != nil {
			info.Credits.Balance = usage.Credits.Balance.Value
		}
	}

	if info.PrimaryWindow == nil && info.SecondaryWindow == nil {
		info.QuotaStatus = QuotaDegraded
		info.Error = "Codex response did not include a measured general quota"
		info.QuotaNote = info.Error
		return info, fmt.Errorf("%s", info.Error)
	}
	return info, nil
}

// codexAccountID picks the ChatGPT account a usage read is scoped to. The
// Codex CLI always sends ChatGPT-Account-Id with its rate-limit request; when
// the header is missing, /wham/usage can answer for a different scope than
// the one Codex shows (GH #111). An explicit id wins; otherwise the id comes
// from the access token's chatgpt_account_id claim, which is where Codex
// itself derives tokens.account_id at login. An opaque token with no explicit
// id sends no header.
func codexAccountID(accessToken string, opts *CodexFetchOptions) string {
	id := ""
	if opts != nil {
		id = strings.TrimSpace(opts.AccountID)
	}
	if id == "" {
		id = identity.ChatGPTAccountID(accessToken)
	}
	// A header value with control characters would make the request itself
	// fail; an unusable id is the same as no id.
	for _, r := range id {
		if r < 0x20 || r == 0x7f {
			return ""
		}
	}
	return id
}

// resolveUsageURL determines the correct usage API URL.
// Checks for custom config in ~/.codex/config.toml.
func (f *CodexFetcher) resolveUsageURL() string {
	if f.baseURL != "" {
		return f.baseURL + CodexUsagePath
	}

	// Try to read custom base URL from config
	baseURL := f.resolveChatGPTBaseURL()
	return baseURL + CodexUsagePath
}

// resolveChatGPTBaseURL reads the base URL from config or returns default.
func (f *CodexFetcher) resolveChatGPTBaseURL() string {
	configPath := f.getConfigPath()
	if configPath == "" {
		return CodexDefaultBaseURL
	}

	contents, err := os.ReadFile(configPath)
	if err != nil {
		return CodexDefaultBaseURL
	}

	baseURL := parseChatGPTBaseURL(string(contents))
	if baseURL == "" {
		return CodexDefaultBaseURL
	}

	return normalizeChatGPTBaseURL(baseURL)
}

// getConfigPath returns the path to the Codex config file.
func (f *CodexFetcher) getConfigPath() string {
	codexHome := os.Getenv("CODEX_HOME")
	if codexHome == "" {
		homeDir, err := os.UserHomeDir()
		if err != nil {
			return ""
		}
		codexHome = filepath.Join(homeDir, ".codex")
	}
	return filepath.Join(codexHome, "config.toml")
}

// parseChatGPTBaseURL extracts chatgpt_base_url from TOML config.
func parseChatGPTBaseURL(contents string) string {
	for _, line := range strings.Split(contents, "\n") {
		// Remove comments
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}

		key := strings.TrimSpace(parts[0])
		if key != "chatgpt_base_url" {
			continue
		}

		value := strings.TrimSpace(parts[1])
		// Remove quotes
		value = strings.Trim(value, "\"'")
		return value
	}
	return ""
}

// normalizeChatGPTBaseURL normalizes the base URL.
func normalizeChatGPTBaseURL(url string) string {
	url = strings.TrimSpace(url)
	if url == "" {
		return CodexDefaultBaseURL
	}

	// Remove trailing slashes
	for strings.HasSuffix(url, "/") {
		url = url[:len(url)-1]
	}

	// Add /backend-api if needed for standard ChatGPT URLs
	if (strings.HasPrefix(url, "https://chatgpt.com") || strings.HasPrefix(url, "https://chat.openai.com")) &&
		!strings.Contains(url, "/backend-api") {
		url += "/backend-api"
	}

	return url
}
