package usage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/codexconfig"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/logs"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/vaulttransfer"
)

var (
	ErrSavedQuotaUnsupported = errors.New("selected authentication does not support subscription quota")
	ErrSavedQuotaUnavailable = errors.New("saved quota credential is unavailable")
	ErrSavedQuotaChanged     = errors.New("saved quota credential changed")
)

// SavedQuotaCredential owns one read-only subscription measurement. It pins the
// complete saved profile, including its storage policy and parent directories;
// a same-named isolated registration or current native login never participates.
// Credential bytes are private and must never be returned to dashboard clients.
type SavedQuotaCredential struct {
	provider   string
	request    ProfileCredential
	identity   *authfile.AccountIdentity
	nativeFile string
	snapshot   *vaulttransfer.Snapshot
}

func (s *SavedQuotaCredential) String() string   { return "<saved quota credential>" }
func (s *SavedQuotaCredential) GoString() string { return s.String() }

// SupportsSavedQuota reports providers with a read-only, vault-bound quota
// reader. Individual authentication modes and native platforms may still be
// unavailable; they never fall back to another credential source.
func SupportsSavedQuota(tool string) bool {
	switch tool {
	case "claude", "codex", "grok", "cursor", "agy":
		return true
	default:
		return false
	}
}

// CaptureSavedQuotaCredential shares the selectors used by saved-account
// activation and CLI quota reads. It does not activate, renew, run helpers,
// consult a keychain, or persist a provider verdict.
func CaptureSavedQuotaCredential(vault *authfile.Vault, tool, name string) (*SavedQuotaCredential, error) {
	if !SupportsSavedQuota(tool) {
		return nil, ErrSavedQuotaUnsupported
	}
	if vault == nil || strings.TrimSpace(vault.BasePath()) == "" || !authfile.IsAutoSelectableProfile(name) {
		return nil, ErrSavedQuotaUnavailable
	}
	dir, err := vaulttransfer.ProfilePath(vault.BasePath(), tool, name)
	if err != nil {
		return nil, ErrSavedQuotaUnavailable
	}
	snapshot, err := vaulttransfer.Capture(dir)
	if err != nil || !snapshot.Exists() {
		return nil, ErrSavedQuotaUnavailable
	}
	result := &SavedQuotaCredential{provider: tool, snapshot: snapshot}
	for _, entry := range snapshot.Entries() {
		if !entry.Dir && entry.Size > authfile.CredentialFileSizeLimit(tool, filepath.Base(entry.Name)) {
			return nil, ErrSavedQuotaUnavailable
		}
	}
	if tool == "codex" {
		config, _, err := snapshot.ReadFile("config.toml")
		if err != nil {
			return nil, ErrSavedQuotaUnavailable
		}
		if err := codexconfig.CheckFileStoreData(config); err != nil {
			if errors.Is(err, codexconfig.ErrNonFileStore) {
				return nil, ErrSavedQuotaUnsupported
			}
			return nil, ErrSavedQuotaUnavailable
		}
		if endpoint := parseChatGPTBaseURL(string(config)); endpoint != "" && normalizeChatGPTBaseURL(endpoint) != CodexDefaultBaseURL {
			return nil, ErrSavedQuotaUnsupported
		}
	}
	files, ok := authfile.GetAuthFileSet(tool)
	if !ok || vault.ValidateProfileForSelection(files, name) != nil {
		return nil, ErrSavedQuotaUnavailable
	}
	identity, err := vault.CaptureProfileIdentity(files, name)
	if err != nil {
		return nil, ErrSavedQuotaUnavailable
	}
	if identity == nil {
		return nil, ErrSavedQuotaUnsupported
	}
	result.identity = identity
	switch tool {
	case "claude":
		selected, err := ReadClaudeProfileCredentials(dir)
		if err != nil {
			return nil, ErrSavedQuotaUnsupported
		}
		result.request = ProfileCredential{AccessToken: selected.AccessToken, AccountID: selected.AccountID}
	case "codex":
		data, present, err := snapshot.ReadFile("auth.json")
		if err != nil || !present {
			return nil, ErrSavedQuotaUnavailable
		}
		selected, err := authfile.ParseCodexCredential(data)
		if err != nil {
			return nil, ErrSavedQuotaUnavailable
		}
		if selected.Mode != "oauth" {
			return nil, ErrSavedQuotaUnsupported
		}
		result.request = ProfileCredential{AccessToken: selected.AccessToken, AccountID: selected.AccountID}
	case "cursor", "grok", "agy":
		file := "auth.json"
		if tool == "agy" {
			file = agyCredentialName
		}
		data, present, err := snapshot.ReadFile(file)
		if err != nil || !present || authfile.ValidateCredentialData(tool, file, data) != nil {
			return nil, ErrSavedQuotaUnavailable
		}
		if tool == "grok" && authfile.ValidateGrokOAuthGrant(data) != nil {
			// A private probe omits machine-specific config. It must not
			// choose among several grants or a selected deployment key.
			return nil, ErrSavedQuotaUnsupported
		}
		if tool == "cursor" {
			// Native Cursor selects apiKey before accessToken. An ignored
			// cached session must not measure another account's subscription.
			var selected struct {
				APIKey      string `json:"apiKey"`
				AccessToken string `json:"accessToken"`
			}
			if json.Unmarshal(data, &selected) != nil {
				return nil, ErrSavedQuotaUnavailable
			}
			if strings.TrimSpace(selected.APIKey) != "" {
				return nil, fmt.Errorf("%w: Cursor API-key quota is unavailable", ErrSavedQuotaUnsupported)
			}
			result.request.AccessToken = selected.AccessToken
		} else {
			// Keep the snapshot's generation and checksum, not an entire
			// credential document for every account waiting for a probe.
			result.nativeFile = file
		}
	}
	if strings.TrimSpace(result.request.AccessToken) == "" && result.nativeFile == "" {
		return nil, ErrSavedQuotaUnavailable
	}
	if err := result.Check(); err != nil {
		return nil, err
	}
	return result, nil
}

func (s *SavedQuotaCredential) Check() error {
	if s == nil || s.snapshot == nil || s.snapshot.Check() != nil {
		return ErrSavedQuotaChanged
	}
	return nil
}

// Fetch uses fixed provider endpoints or an access-only private native probe,
// never ambient account configuration or an endpoint supplied by the browser.
// A quota observation is discarded if its captured source changes in flight.
func (s *SavedQuotaCredential) Fetch(ctx context.Context) (*UsageInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := s.Check(); err != nil {
		return nil, err
	}
	var auth []byte
	if s.nativeFile != "" {
		// ReadFile checks the original file identity AND content digest.
		// No mutable path or saved-profile name reaches the native reader.
		data, present, err := s.snapshot.ReadFile(s.nativeFile)
		if err != nil || !present {
			return nil, ErrSavedQuotaChanged
		}
		auth = data
	}
	info, err := fetchCapturedQuota(ctx, s.provider, s.request, auth, s.Check)
	if info != nil {
		// Selection and activation must compare the exact credential used
		// for this read, never a fresh lookup by the saved profile name.
		info.CredentialIdentity = s.identity
	}
	return info, err
}

// Both saved and isolated quota sources use the same fixed endpoints and
// private native probes. The caller supplies immutable access material and
// a generation check; this function never resolves an account by name.
func fetchCapturedQuota(ctx context.Context, tool string, request ProfileCredential, auth []byte, check func() error) (*UsageInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := check(); err != nil {
		return nil, err
	}
	var info *UsageInfo
	var err error
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	switch tool {
	case "claude":
		fetcher := NewClaudeFetcher()
		fetcher.client.CheckRedirect = noRedirect
		info, err = fetcher.Fetch(ctx, request.AccessToken)
	case "codex":
		fetcher := NewCodexFetcher()
		fetcher.baseURL = CodexDefaultBaseURL
		fetcher.client.CheckRedirect = noRedirect
		info, err = fetcher.FetchWithOptions(ctx, request.AccessToken, &CodexFetchOptions{AccountID: request.AccountID})
	case "cursor":
		fetcher := NewCursorFetcher()
		// The API needs no native version discovery or ambient CLI process.
		fetcher.ClientVersion = "cli-caam"
		info, err = fetcher.fetchAccessToken(ctx, request.AccessToken)
	case "grok":
		info, err = NewGrokFetcher().fetchCaptured(ctx, auth)
	case "agy":
		info, err = NewAgyFetcher().fetchCaptured(ctx, auth, check)
	default:
		return nil, ErrSavedQuotaUnsupported
	}
	if checkErr := check(); checkErr != nil {
		return nil, checkErr
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if info != nil {
		markIncompleteNativeQuota(info)
	}
	return info, err
}

// Older consumers use Error as their eligibility check. Keep the precise
// native status and display metadata, but never imply unmeasured capacity.
func markIncompleteNativeQuota(info *UsageInfo) {
	switch info.Provider {
	case "grok", "cursor", "agy":
		if !info.NumericQuotaKnown() && info.Error == "" {
			info.Error = info.QuotaNote
			if info.Error == "" {
				info.Error = "numeric quota unavailable"
			}
		}
	}
}

// ProfileCredential keeps the selected workspace paired with its access token
// for one quota request. Native provider locators occupy AccessToken as before;
// neither request credential nor workspace routing is serialized as profile data.
type ProfileCredential struct {
	AccessToken string `json:"-"`
	AccountID   string `json:"-"`
	// LiveQuota carries its own immutable access credential and source guards.
	// Raw tokens from this source are never placed in a profile row.
	LiveQuota *LiveQuotaCredential `json:"-"`
}

// ProfileUsage combines usage info with profile metadata.
type ProfileUsage struct {
	Provider    string     `json:"provider"`
	ProfileName string     `json:"profile_name"`
	Usage       *UsageInfo `json:"usage"`
	AccessToken string     `json:"-"` // Not serialized

	// CredentialSource names which of caam's credential namespaces this row
	// was actually read from, and what else holds the same profile name.
	// One name can exist in the vault, in an isolated profile and in a
	// shallow profile at once, holding different (and differently fresh)
	// credentials; without this a caller cannot tell which copy produced the
	// verdict (issue #100). Populated for single-profile lookups.
	CredentialSource *CredentialSource `json:"credential_source,omitempty"`
}

// CredentialSource describes the credential namespace a row was read from.
type CredentialSource struct {
	// Namespace is "vault", "isolated", "shallow" or explicit "live".
	Namespace string `json:"namespace"`
	// Path is the credential file (or, for an offline read, the .claude.json)
	// that was actually opened, or keychain:claude for that native authority.
	Path string `json:"path"`
	// State is caam's offline read of that credential: "healthy", "expired",
	// "unknown", or "missing".
	State string `json:"state"`
	// Explicit reports whether the caller named the namespace (--source)
	// rather than taking the default.
	Explicit bool `json:"explicit"`
	// Alternatives lists the other namespaces holding the same profile name.
	// Credentials are never copied between them implicitly.
	Alternatives []CredentialAlternative `json:"alternatives,omitempty"`
}

// CredentialAlternative is one namespace that also holds the profile name.
type CredentialAlternative struct {
	Namespace string `json:"namespace"`
	Path      string `json:"path"`
	State     string `json:"state"`
	// Healthier reports that this copy is in a strictly better state than the
	// one that was read.
	Healthier bool `json:"healthier"`
}

// MultiProfileFetcher fetches usage data for multiple profiles concurrently.
type MultiProfileFetcher struct {
	claudeFetcher *ClaudeFetcher
	codexFetcher  *CodexFetcher
	grokFetcher   *GrokFetcher
	cursorFetcher *CursorFetcher
	agyFetcher    *AgyFetcher
	logScanner    logs.Scanner // Optional scanner for burn rate calculation
}

// burnRateWindow is how much recent log history feeds a profile's burn rate.
const burnRateWindow = 24 * time.Hour

// FetcherOption configures the MultiProfileFetcher.
type FetcherOption func(*MultiProfileFetcher)

// WithLogScanner sets the log scanner for burn rate calculation.
func WithLogScanner(scanner logs.Scanner) FetcherOption {
	return func(m *MultiProfileFetcher) {
		m.logScanner = scanner
	}
}

// NewMultiProfileFetcher creates a new multi-profile fetcher.
func NewMultiProfileFetcher(opts ...FetcherOption) *MultiProfileFetcher {
	m := &MultiProfileFetcher{
		claudeFetcher: NewClaudeFetcher(),
		codexFetcher:  NewCodexFetcher(),
		grokFetcher:   NewGrokFetcher(),
		cursorFetcher: NewCursorFetcher(),
		agyFetcher:    NewAgyFetcher(),
	}
	for _, opt := range opts {
		opt(m)
	}
	return m
}

// FetchAllProfiles fetches usage for all profiles of a given provider.
// profiles pairs each profile name with its selected credential and workspace.
func (m *MultiProfileFetcher) FetchAllProfiles(ctx context.Context, provider string, profiles map[string]ProfileCredential) []ProfileUsage {
	if m == nil {
		m = &MultiProfileFetcher{}
	}

	var wg sync.WaitGroup
	results := make([]ProfileUsage, 0, len(profiles))
	var mu sync.Mutex
	// Native startup is costly; bound simultaneous AGY processes while
	// retaining the caller's deadline for profiles waiting their turn.
	agySlots := make(chan struct{}, 2)

	// The logs are the same for every profile, and a busy machine has many
	// megabytes of recent transcripts, so read them once per call rather than
	// once per profile.
	var burnOnce sync.Once
	var burnScan []*logs.LogEntry
	burnEntries := func() []*logs.LogEntry {
		burnOnce.Do(func() {
			scanner := m.logScanner
			if ms, ok := scanner.(*logs.MultiScanner); ok {
				scanner = ms.Scanner(provider)
			}
			if scanner == nil {
				return
			}
			if res, err := scanner.Scan(ctx, "", time.Now().Add(-burnRateWindow)); err == nil && res != nil {
				burnScan = res.Entries
			}
		})
		return burnScan
	}

	for name, credential := range profiles {
		wg.Add(1)
		go func(name string, credential ProfileCredential) {
			defer wg.Done()
			token := credential.AccessToken

			var info *UsageInfo
			var err error

			if credential.LiveQuota != nil {
				if credential.LiveQuota.saved == nil || credential.LiveQuota.saved.provider != provider {
					err = ErrLiveQuotaUnsupported
				} else {
					info, err = credential.LiveQuota.Fetch(ctx)
				}
			} else {
				switch provider {
				case "claude":
					if m.claudeFetcher == nil {
						info = &UsageInfo{
							Provider:  provider,
							FetchedAt: time.Now(),
							Error:     "claude fetcher unavailable",
						}
					} else {
						info, err = m.claudeFetcher.Fetch(ctx, token)
					}
				case "codex":
					if m.codexFetcher == nil {
						info = &UsageInfo{
							Provider:  provider,
							FetchedAt: time.Now(),
							Error:     "codex fetcher unavailable",
						}
					} else {
						info, err = m.codexFetcher.FetchWithOptions(ctx, token, &CodexFetchOptions{AccountID: credential.AccountID})
					}
				case "grok":
					if m.grokFetcher == nil {
						info = &UsageInfo{
							Provider:    provider,
							FetchedAt:   time.Now(),
							QuotaStatus: QuotaUnavailable,
							Error:       "grok fetcher unavailable",
						}
					} else {
						info, err = m.grokFetcher.Fetch(ctx, token)
					}
				case "cursor":
					if m.cursorFetcher == nil {
						info = &UsageInfo{
							Provider:    provider,
							FetchedAt:   time.Now(),
							QuotaStatus: QuotaUnavailable,
							Error:       "cursor fetcher unavailable",
						}
					} else {
						info, err = m.cursorFetcher.Fetch(ctx, token)
					}
				case "agy":
					if m.agyFetcher == nil {
						info = &UsageInfo{Provider: provider, FetchedAt: time.Now(), QuotaStatus: QuotaUnavailable, Error: "agy fetcher unavailable"}
					} else {
						select {
						case agySlots <- struct{}{}:
							info, err = m.agyFetcher.Fetch(ctx, token)
							<-agySlots
						case <-ctx.Done():
							info = &UsageInfo{Provider: provider, FetchedAt: time.Now(), QuotaStatus: QuotaUnavailable, Error: "agy quota request was canceled"}
						}
					}
				default:
					info = &UsageInfo{
						Provider:  provider,
						FetchedAt: time.Now(),
						Error:     fmt.Sprintf("unsupported provider: %s", provider),
					}
				}
			}

			if info == nil {
				errMsg := "usage fetcher returned no data"
				if err != nil {
					errMsg = err.Error()
				}
				info = &UsageInfo{
					Provider:  provider,
					FetchedAt: time.Now(),
					Error:     errMsg,
				}
			} else if err != nil && info.Error == "" {
				info.Error = err.Error()
			}
			markIncompleteNativeQuota(info)

			if info != nil {
				info.ProfileName = name

				// Burn rate comes from the provider's local session logs. They
				// carry no account identity, so every profile of the provider
				// gets the machine's recent rate; see burnEntries.
				if entries := burnEntries(); len(entries) > 0 {
					if burnRate := CalculateBurnRate(entries, burnRateWindow, DefaultBurnRateOptions()); burnRate != nil {
						info.BurnRate = burnRate
						info.UpdateDepletion()
					}
				}
			}

			mu.Lock()
			results = append(results, ProfileUsage{
				Provider:    provider,
				ProfileName: name,
				Usage:       info,
				AccessToken: token,
			})
			mu.Unlock()
		}(name, credential)
	}

	wg.Wait()

	// Sort by availability score (highest first)
	sort.Slice(results, func(i, j int) bool {
		scoreI := 0
		scoreJ := 0
		if results[i].Usage != nil {
			scoreI = results[i].Usage.AvailabilityScore()
		}
		if results[j].Usage != nil {
			scoreJ = results[j].Usage.AvailabilityScore()
		}
		if scoreI == scoreJ {
			return results[i].ProfileName < results[j].ProfileName
		}
		return scoreI > scoreJ
	})

	return results
}

// GetBestProfile returns the highest-scoring profile with usable quota below
// its limits, or nil when every fetch failed or every account is exhausted.
func (m *MultiProfileFetcher) GetBestProfile(ctx context.Context, provider string, profiles map[string]ProfileCredential) *ProfileUsage {
	results := m.GetProfilesAboveThreshold(ctx, provider, profiles, 1)
	if len(results) > 0 {
		return &results[0]
	}
	return nil
}

// GetProfilesAboveThreshold returns profiles with usage below the threshold.
// threshold is the maximum utilization (e.g., 0.8 for 80%).
func (m *MultiProfileFetcher) GetProfilesAboveThreshold(ctx context.Context, provider string, profiles map[string]ProfileCredential, threshold float64) []ProfileUsage {
	return profilesBelowThreshold(m.FetchAllProfiles(ctx, provider, profiles), threshold)
}

// A failed fetch is not an unused account. Apply the existing quota-validity
// contract to every provider, not only native quota sources. Preserve the
// fetcher's ranked order and diagnostic rows; selection must not rewrite them.
func profilesBelowThreshold(results []ProfileUsage, threshold float64) []ProfileUsage {
	available := make([]ProfileUsage, 0, len(results))
	for _, p := range results {
		if !p.Usage.QuotaKnownForModel("", time.Now()) {
			continue
		}
		if !p.Usage.IsNearLimit(threshold) {
			available = append(available, p)
		}
	}

	return available
}

// ReadClaudeCredentials reads the access token from Claude credentials file.
func ReadClaudeCredentials(path string) (accessToken string, accountID string, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", "", err
	}
	return parseClaudeAccessToken(data)
}

func parseClaudeAccessToken(data []byte) (accessToken string, accountID string, err error) {
	var creds struct {
		ClaudeAiOauth *struct {
			AccessToken string `json:"accessToken"`
			AccountID   string `json:"accountId"`
		} `json:"claudeAiOauth"`
		OAuthToken  json.RawMessage `json:"oauthToken"`
		AccessToken string          `json:"access_token"`
		AccessCamel string          `json:"accessToken"`
	}

	if err := json.Unmarshal(data, &creds); err != nil {
		return "", "", err
	}

	if creds.ClaudeAiOauth != nil {
		return creds.ClaudeAiOauth.AccessToken, creds.ClaudeAiOauth.AccountID, nil
	}

	if len(creds.OAuthToken) > 0 {
		var token string
		if err := json.Unmarshal(creds.OAuthToken, &token); err == nil && token != "" {
			return token, "", nil
		}

		var oauth struct {
			AccessToken string `json:"access_token"`
			AccessCamel string `json:"accessToken"`
		}
		if err := json.Unmarshal(creds.OAuthToken, &oauth); err == nil {
			if oauth.AccessToken != "" {
				return oauth.AccessToken, "", nil
			}
			if oauth.AccessCamel != "" {
				return oauth.AccessCamel, "", nil
			}
		}
	}
	if creds.AccessToken != "" {
		return creds.AccessToken, "", nil
	}
	if creds.AccessCamel != "" {
		return creds.AccessCamel, "", nil
	}

	return "", "", fmt.Errorf("no access token found in credentials")
}

// ClaudeProfileCredential describes the single saved authority selected for
// a quota read. Expiry belongs to the same captured bytes as the access token;
// descriptive account fields are not proof of credential ownership.
type ClaudeProfileCredential struct {
	Path        string
	AccessToken string `json:"-"`
	AccountID   string
	ExpiresAt   time.Time
	Renewable   bool
}

// ReadClaudeProfileCredentials follows the saved Claude authority used by
// activation: modern credentials, auth.json, then legacy state. Only a genuinely
// absent primary permits another source. Settings must also permit subscription
// OAuth, even when a primary exists: activation preserves their auth overrides.
// Policy-only settings do not select a login. No live files, keychain, or
// credential helpers are consulted or changed.
//
// A present invalid source retains its path in the result. os.ErrNotExist with
// an empty result means that no supported credential authority was present.
func ReadClaudeProfileCredentials(profileDir string) (ClaudeProfileCredential, error) {
	settingsPath := filepath.Join(profileDir, "settings.json")
	if data, present, err := readClaudeProfileFile(settingsPath); present {
		selected := ClaudeProfileCredential{Path: settingsPath}
		if err != nil {
			return selected, fmt.Errorf("read Claude settings: %w", err)
		}
		if err := authfile.ValidateClaudeOAuthSettings(data); err != nil {
			return selected, fmt.Errorf("Claude settings do not select an unambiguous subscription OAuth login: %w", err)
		}
	}
	// Legacy state also carries settings that activation preserves. Capture it
	// once so its selectors are checked even when a modern credential wins.
	legacyPath := filepath.Join(profileDir, ".claude.json")
	legacyData, legacyPresent, err := readClaudeProfileFile(legacyPath)
	if legacyPresent {
		selected := ClaudeProfileCredential{Path: legacyPath}
		if err != nil {
			return selected, fmt.Errorf("read Claude legacy state: %w", err)
		}
		if err := authfile.ValidateClaudeOAuthState(legacyData); err != nil {
			return selected, fmt.Errorf("Claude legacy state does not select an unambiguous subscription OAuth login: %w", err)
		}
	}
	for _, name := range []string{".credentials.json", "auth.json", ".claude.json"} {
		path := filepath.Join(profileDir, name)
		data, present, err := legacyData, legacyPresent, error(nil)
		if name != ".claude.json" {
			data, present, err = readClaudeProfileFile(path)
		}
		if !present {
			continue
		}
		selected := ClaudeProfileCredential{Path: path}
		if err != nil {
			return selected, fmt.Errorf("read selected Claude %s: %w", name, err)
		}
		if name != ".claude.json" {
			material, err := authfile.ClaudeCredentialMaterial(data, name)
			if err != nil {
				return selected, fmt.Errorf("selected Claude %s has invalid authentication data", name)
			}
			if !material {
				return selected, fmt.Errorf("selected Claude %s has no supported access credential", name)
			}
		}
		token, accountID, err := parseSelectedClaudeAccessToken(data, name)
		if name == ".claude.json" && errors.Is(err, authfile.ErrNoCredentials) {
			continue // Account labels and cached usage alone do not select a login.
		}
		if err != nil || strings.TrimSpace(token) == "" {
			return selected, fmt.Errorf("selected Claude %s has no valid subscription access token", name)
		}
		selected.AccessToken, selected.AccountID = token, accountID
		if expiry, err := health.ParseClaudeCredentialExpiry(path, data); err == nil && expiry != nil {
			selected.ExpiresAt, selected.Renewable = expiry.ExpiresAt, expiry.Renewable
		}
		return selected, nil
	}
	return ClaudeProfileCredential{}, os.ErrNotExist
}

// Select within the document by its supported native layout, not by whichever
// token-shaped field a generic decoder happens to prefer. Expiry parsing uses
// the same grant selection in health.ParseClaudeCredentialExpiry.
func parseSelectedClaudeAccessToken(data []byte, name string) (string, string, error) {
	var root map[string]json.RawMessage
	if json.Unmarshal(data, &root) != nil || root == nil {
		return "", "", authfile.ErrInvalidCredentials
	}
	// API keys and session keys do not prove that an accompanying OAuth cache
	// is the selected subscription login. Refuse the ambiguous combination.
	if name != ".credentials.json" {
		for _, key := range []string{"apiKey", "api_key", "primaryApiKey", "sessionKey", "apiKeyHelper"} {
			if raw, present := root[key]; present {
				var value string
				if json.Unmarshal(raw, &value) != nil || string(raw) == "null" || strings.TrimSpace(value) != "" {
					return "", "", authfile.ErrInvalidCredentials
				}
			}
		}
	}
	grant := data
	switch name {
	case ".credentials.json":
		var oauth struct {
			AccessToken string `json:"accessToken"`
			AccountID   string `json:"accountId"`
		}
		if json.Unmarshal(root["claudeAiOauth"], &oauth) != nil {
			return "", "", authfile.ErrInvalidCredentials
		}
		return oauth.AccessToken, oauth.AccountID, nil
	case ".claude.json":
		var present bool
		grant, present = root["oauthToken"]
		if !present {
			material, err := authfile.ClaudeCredentialMaterial(data, name)
			if err != nil || material {
				return "", "", authfile.ErrInvalidCredentials
			}
			return "", "", authfile.ErrNoCredentials
		}
		var token string
		if json.Unmarshal(grant, &token) == nil {
			return token, "", nil
		}
	}
	var oauth struct {
		AccessToken string `json:"access_token"`
		AccessCamel string `json:"accessToken"`
	}
	if json.Unmarshal(grant, &oauth) != nil {
		return "", "", authfile.ErrInvalidCredentials
	}
	if strings.TrimSpace(oauth.AccessToken) != "" {
		return oauth.AccessToken, "", nil
	}
	return oauth.AccessCamel, "", nil
}

// Probe existence separately from reading so dangling links, nonregular files,
// denied reads, and a disappearing selected file never enable a legacy login.
func readClaudeProfileFile(path string) ([]byte, bool, error) {
	before, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, err
	}
	if !before.Mode().IsRegular() {
		return nil, true, fmt.Errorf("credential must be a regular file")
	}
	limit := authfile.CredentialFileSizeLimit("claude", filepath.Base(path))
	if before.Size() > limit {
		return nil, true, fmt.Errorf("credential exceeds its size limit")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, true, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, true, err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(before, opened) {
		return nil, true, fmt.Errorf("credential changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, true, err
	}
	if int64(len(data)) > limit {
		return nil, true, fmt.Errorf("credential exceeds its size limit")
	}
	return data, true, nil
}

// ReadCodexCredentials reads the selected OAuth access token from Codex auth.
// API-key logins cannot supply subscription quota, even if an older OAuth
// cache remains in the file. Share the selector used by restore and health.
func ReadCodexCredentials(path string) (accessToken string, accountID string, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", "", err
	}
	return ParseCodexCredentials(data)
}

// ParseCodexCredentials selects an OAuth access token from one captured auth
// document. Callers can bind a provider request and its verdict to these same
// bytes even when a native login replaces the file during the request.
func ParseCodexCredentials(data []byte) (accessToken string, accountID string, err error) {
	selected, err := authfile.ParseCodexCredential(data)
	if err != nil {
		return "", "", fmt.Errorf("invalid Codex credential selection")
	}
	if selected.Mode != "oauth" {
		return "", "", fmt.Errorf("API key auth does not support usage fetch")
	}
	return selected.AccessToken, selected.AccountID, nil
}

// LoadProfileCredentials loads credentials for all profiles of a provider from the vault.
func LoadProfileCredentials(vaultDir, provider string) (map[string]ProfileCredential, error) {
	providerDir := filepath.Join(vaultDir, provider)
	entries, err := os.ReadDir(providerDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil // No profiles
		}
		return nil, err
	}

	credentials := make(map[string]ProfileCredential)

	for _, entry := range entries {
		profileName := entry.Name()
		if !entry.IsDir() || !authfile.IsAutoSelectableProfile(profileName) {
			continue
		}

		profileDir := filepath.Join(providerDir, profileName)

		var credential ProfileCredential
		var readErr error

		switch provider {
		case "claude":
			selected, err := ReadClaudeProfileCredentials(profileDir)
			credential.AccessToken, credential.AccountID, readErr = selected.AccessToken, selected.AccountID, err
		case "codex":
			authPath := filepath.Join(profileDir, "auth.json")
			credential.AccessToken, credential.AccountID, readErr = ReadCodexCredentials(authPath)
		case "grok", "cursor":
			authPath := filepath.Join(profileDir, "auth.json")
			credential.AccessToken, readErr = NativeCredentialLocator(provider, authPath)
		case "agy":
			authPath := filepath.Join(profileDir, agyCredentialName)
			credential.AccessToken, readErr = NativeCredentialLocator(provider, authPath)
		}

		if readErr != nil {
			continue // Skip profiles with invalid credentials
		}

		if credential.AccessToken != "" {
			credentials[profileName] = credential
		}
	}

	return credentials, nil
}
