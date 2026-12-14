package usage

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/codexconfig"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/vaulttransfer"
)

var (
	ErrIsolatedQuotaUnsupported = errors.New("isolated authentication does not support subscription quota")
	ErrIsolatedQuotaUnavailable = errors.New("isolated quota credential is unavailable")
	ErrIsolatedQuotaChanged     = errors.New("isolated quota source changed")
	ErrIsolatedQuotaLocked      = errors.New("isolated quota account has a session lock")
	ErrIsolatedQuotaExpired     = errors.New("isolated access credential expired; renew it in its owning CLI")
)

// IsolatedQuotaCredential measures the selected login of an explicitly named,
// stopped registration. Captured files stay in memory; no vault snapshot,
// profile lock, renewal, health update or native credential change is made.
// A same-named vault account and the host login never participate.
type IsolatedQuotaCredential struct {
	provider string
	root     string
	rootInfo os.FileInfo
	captured *authfile.CapturedIsolatedCredential
	request  ProfileCredential
	auth     []byte
	expiry   time.Time
}

func (s *IsolatedQuotaCredential) String() string   { return "<isolated quota credential>" }
func (s *IsolatedQuotaCredential) GoString() string { return s.String() }

// CaptureIsolatedQuotaCredential follows the same selected registration,
// native layout and authentication policy as isolated credential capture.
// Existing session locks are refused, including stale-looking locks; a new
// session or a changed registration, selector or grant invalidates the read.
// Known expired access is unavailable even if a renewal token is present.
func CaptureIsolatedQuotaCredential(ctx context.Context, store *profile.Store, tool, name string) (*IsolatedQuotaCredential, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !SupportsSavedQuota(tool) {
		return nil, ErrIsolatedQuotaUnsupported
	}
	if store == nil || strings.TrimSpace(store.BasePath()) == "" || !authfile.IsAutoSelectableProfile(name) {
		return nil, ErrIsolatedQuotaUnavailable
	}
	root, err := filepath.Abs(store.BasePath())
	if err != nil {
		return nil, ErrIsolatedQuotaUnavailable
	}
	rootInfo, err := os.Lstat(root)
	if err != nil || !rootInfo.IsDir() {
		return nil, ErrIsolatedQuotaUnavailable
	}
	dir, err := vaulttransfer.ProfilePath(root, tool, name)
	if err != nil {
		return nil, ErrIsolatedQuotaUnavailable
	}
	if _, err := os.Lstat(filepath.Join(dir, ".lock")); err == nil {
		return nil, ErrIsolatedQuotaLocked
	} else if !os.IsNotExist(err) {
		return nil, ErrIsolatedQuotaUnavailable
	}
	captured, err := authfile.CaptureIsolatedCredential(tool, dir)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		if errors.Is(err, codexconfig.ErrNonFileStore) {
			return nil, ErrIsolatedQuotaUnsupported
		}
		return nil, ErrIsolatedQuotaUnavailable
	}
	files := captured.Files()
	file, method, data, err := authfile.ReadCapturedCredential(tool, files)
	if err != nil {
		return nil, ErrIsolatedQuotaUnavailable
	}
	if method == "api-key" || method == "vertex-ai" {
		return nil, ErrIsolatedQuotaUnsupported
	}
	result := &IsolatedQuotaCredential{provider: tool, root: root, rootInfo: rootInfo, captured: captured}
	expiry, err := health.ParseCapturedExpiry(tool, file, data)
	if err != nil && !errors.Is(err, health.ErrNoExpiry) {
		return nil, ErrIsolatedQuotaUnavailable
	}
	if expiry != nil {
		result.expiry = expiry.ExpiresAt
	}
	switch tool {
	case "claude":
		if file != ".credentials.json" {
			return nil, ErrIsolatedQuotaUnsupported
		}
		access, account, err := parseSelectedClaudeAccessToken(data, file)
		if err != nil {
			return nil, ErrIsolatedQuotaUnavailable
		}
		result.request = ProfileCredential{AccessToken: access, AccountID: account}
	case "codex":
		config := files["config.toml"]
		if endpoint := parseChatGPTBaseURL(string(config)); endpoint != "" && normalizeChatGPTBaseURL(endpoint) != CodexDefaultBaseURL {
			return nil, ErrIsolatedQuotaUnsupported
		}
		selected, err := authfile.ParseCodexCredential(data)
		if err != nil {
			return nil, ErrIsolatedQuotaUnavailable
		}
		if selected.Mode != "oauth" {
			return nil, ErrIsolatedQuotaUnsupported
		}
		result.request = ProfileCredential{AccessToken: selected.AccessToken, AccountID: selected.AccountID}
		// Descriptive health may include an ID-token deadline. Quota uses
		// the selected access token's own expiry and workspace routing.
		result.expiry = selected.AccessExpiresAt
	case "cursor":
		var selected struct {
			APIKey string `json:"apiKey"`
		}
		if json.Unmarshal(data, &selected) != nil {
			return nil, ErrIsolatedQuotaUnavailable
		}
		if strings.TrimSpace(selected.APIKey) != "" {
			return nil, ErrIsolatedQuotaUnsupported
		}
		result.request.AccessToken, err = cursorAccessToken(data)
		if err != nil {
			return nil, ErrIsolatedQuotaUnavailable
		}
	case "grok", "agy":
		// The shared capture validates one native grant. Each subprocess
		// reader projects only its access credential into a private home.
		result.auth = data
	}
	if result.auth == nil && strings.TrimSpace(result.request.AccessToken) == "" {
		return nil, ErrIsolatedQuotaUnavailable
	}
	if err := result.Check(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

// Check binds the observation to its original isolated account through batch
// publication. It never clears a session lock or borrows vault health evidence.
func (s *IsolatedQuotaCredential) Check() error {
	if s == nil || s.captured == nil {
		return ErrIsolatedQuotaChanged
	}
	info, err := os.Lstat(s.root)
	if err != nil || !info.IsDir() || !os.SameFile(s.rootInfo, info) || s.captured.Check() != nil {
		return ErrIsolatedQuotaChanged
	}
	if !s.expiry.IsZero() && !s.expiry.After(time.Now()) {
		return ErrIsolatedQuotaExpired
	}
	return nil
}

// Fetch uses the same bounded provider endpoints and access-only native probes
// as saved quota. It returns no measurement if the selected source changes.
func (s *IsolatedQuotaCredential) Fetch(ctx context.Context) (*UsageInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := s.Check(); err != nil {
		return nil, err
	}
	return fetchCapturedQuota(ctx, s.provider, s.request, s.auth, s.Check)
}
