package usage

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/codexconfig"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
)

var (
	ErrLiveQuotaUnsupported = errors.New("native authentication does not support a read-only subscription quota check")
	ErrLiveQuotaMismatch    = errors.New("native login does not match the saved account's proven grant")
	ErrLiveQuotaChanged     = errors.New("native quota source changed; finish native login or renewal and retry")
	ErrLiveQuotaExpired     = errors.New("native access credential is expired or too close to expiry; renew it in the owning CLI and retry the quota read")
)

// LiveQuotaCredential binds one native subscription measurement to a saved
// account. It owns immutable request credentials and guards both sources; it
// never publishes a native renewal into the vault or persists provider health.
type LiveQuotaCredential struct {
	saved       *SavedQuotaCredential
	live        *authfile.LiveAuthSnapshot
	files       authfile.AuthFileSet
	request     ProfileCredential
	identity    *authfile.AccountIdentity
	configCheck func() error
	nativeAuth  []byte
	nativeCheck func() error
	path        string
	expiresAt   time.Time
}

func (s *LiveQuotaCredential) String() string   { return "<live quota credential>" }
func (s *LiveQuotaCredential) GoString() string { return s.String() }

// Path reports the captured file, or keychain:claude when the native keychain
// supplied the credential. A stale on-disk mirror is never named as its source.
func (s *LiveQuotaCredential) Path() string { return s.path }

// ExpiresAt describes the access credential used for this read. The presence
// of a refresh token does not make expired access usable: this reader never
// refreshes, exchanges, or copies credentials.
func (s *LiveQuotaCredential) ExpiresAt() time.Time { return s.expiresAt }

// SupportsLiveQuota identifies providers with a grant-bound native quota
// reader. Individual authentication modes and native platforms can still be
// unsupported; callers must name exactly one saved account for this source.
func SupportsLiveQuota(tool string) bool {
	return tool == "claude" || tool == "codex" || tool == "agy"
}

// CaptureLiveQuotaCredential admits only an explicitly selected saved account.
// Claude renewal requires exact-token-bound account and organization proof;
// Codex requires the same exact grant or unchanged nonempty refresh token and
// selected workspace. Antigravity uses its exact token pair or unchanged
// renewal token with consistent method, client and identity evidence.
// Descriptive labels and unsigned claims cannot authorize
// an unrelated grant, even when they name the same user.
func CaptureLiveQuotaCredential(ctx context.Context, vault *authfile.Vault, files authfile.AuthFileSet, name string) (*LiveQuotaCredential, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !SupportsLiveQuota(files.Tool) {
		return nil, ErrLiveQuotaUnsupported
	}
	saved, err := CaptureSavedQuotaCredential(vault, files.Tool, name)
	if err != nil {
		return nil, err
	}
	source := &LiveQuotaCredential{saved: saved, files: files}
	source.files.Files = append([]authfile.AuthFileSpec(nil), files.Files...)
	if files.Tool == "agy" {
		return source.captureAgy(ctx)
	}
	if files.Tool == "codex" {
		var authPath string
		for _, spec := range files.Files {
			if filepath.Base(spec.Path) == "auth.json" {
				authPath = spec.Path
				break
			}
		}
		if authPath == "" {
			return nil, ErrLiveQuotaUnsupported
		}
		config, check, err := authfile.CaptureIsolatedFile(filepath.Join(filepath.Dir(authPath), "config.toml"), codexconfig.MaxConfigBytes)
		if err != nil || codexconfig.CheckFileStoreData(config) != nil {
			return nil, fmt.Errorf("%w: Codex requires inspectable file credential storage", ErrLiveQuotaUnsupported)
		}
		if endpoint := parseChatGPTBaseURL(string(config)); endpoint != "" && normalizeChatGPTBaseURL(endpoint) != CodexDefaultBaseURL {
			return nil, fmt.Errorf("%w: Codex custom ChatGPT backends cannot supply saved subscription quota", ErrLiveQuotaUnsupported)
		}
		source.configCheck = check
	}
	source.live, err = authfile.CaptureLiveAuth(source.files)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot capture the selected native authority", ErrLiveQuotaUnsupported)
	}
	artifact, path, data, err := source.live.ReadOAuthCredential()
	if err != nil {
		return nil, fmt.Errorf("%w: native settings and credentials must select subscription OAuth", ErrLiveQuotaUnsupported)
	}
	source.path = path
	switch files.Tool {
	case "claude":
		token, account, err := parseSelectedClaudeAccessToken(data, artifact)
		if err != nil || strings.TrimSpace(token) == "" {
			return nil, ErrLiveQuotaUnsupported
		}
		source.request = ProfileCredential{AccessToken: token, AccountID: account}
		if expiry, err := health.ParseClaudeCredentialExpiry(artifact, data); err == nil && expiry != nil {
			source.expiresAt = expiry.ExpiresAt
		}
		// Check both original captures immediately before the identity-only
		// request, then again after it. ConfirmLiveAccount never writes proof.
		if err := source.Check(); err != nil {
			return nil, err
		}
		source.identity, err = vault.ConfirmLiveAccount(ctx, source.files, saved.identity)
		if checkErr := source.Check(); checkErr != nil {
			return nil, checkErr
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, fmt.Errorf("%w: Claude needs matching token-bound account and organization evidence; inspect the saved proof with caam verify identity claude <profile>", ErrLiveQuotaMismatch)
		}
	case "codex":
		selected, err := authfile.ParseCodexCredential(data)
		if err != nil || selected.Mode != "oauth" {
			return nil, ErrLiveQuotaUnsupported
		}
		savedData, present, err := saved.snapshot.ReadFile("auth.json")
		if err != nil || !present {
			return nil, ErrSavedQuotaChanged
		}
		expected, err := authfile.ParseCodexCredential(savedData)
		if err != nil || !sameCodexQuotaGrant(expected, selected) {
			return nil, fmt.Errorf("%w: Codex requires the same selected workspace and an unchanged refresh token or exact token pair; a rotated refresh token needs a new explicit backup", ErrLiveQuotaMismatch)
		}
		source.request = ProfileCredential{AccessToken: selected.AccessToken, AccountID: selected.AccountID}
		source.expiresAt = selected.AccessExpiresAt
		source.identity, err = authfile.CaptureLiveIdentity(source.files)
		if err != nil || source.identity == nil {
			return nil, ErrLiveQuotaUnsupported
		}
	}
	if err := source.Check(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return source, nil
}

func (s *LiveQuotaCredential) captureAgy(ctx context.Context) (*LiveQuotaCredential, error) {
	// Only the native Antigravity credential selects this login. Shared Gemini
	// caches and machine settings cannot supplement it, including on macOS
	// when the login keychain owns the default file mirror.
	var selected []authfile.AuthFileSpec
	for _, spec := range s.files.Files {
		if filepath.Base(spec.Path) == agyCredentialName {
			selected = append(selected, authfile.AuthFileSpec{Tool: "agy", Path: spec.Path, Required: true})
		}
	}
	if len(selected) != 1 {
		return nil, ErrLiveQuotaUnsupported
	}
	path, err := filepath.Abs(selected[0].Path)
	if err != nil {
		return nil, ErrLiveQuotaUnsupported
	}
	selected[0].Path = path
	s.files = authfile.AuthFileSet{Tool: "agy", Files: selected}
	s.path = s.files.Files[0].Path
	saved, present, err := s.saved.snapshot.ReadFile(agyCredentialName)
	if err != nil || !present {
		return nil, ErrSavedQuotaChanged
	}
	s.nativeAuth, s.nativeCheck, err = captureAgyNativeQuota(s.path, saved)
	if err != nil {
		return nil, err
	}
	expiry, err := health.ParseAgyToken(s.nativeAuth)
	if err != nil && !errors.Is(err, health.ErrNoExpiry) {
		return nil, ErrLiveQuotaUnsupported
	}
	if expiry != nil {
		s.expiresAt = expiry.ExpiresAt
	}
	s.identity, err = authfile.CaptureLiveIdentity(s.files)
	if err != nil || s.identity == nil {
		return nil, ErrLiveQuotaUnsupported
	}
	if err := s.Check(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s, nil
}

func sameCodexQuotaGrant(saved, live authfile.CodexCredential) bool {
	if saved.Mode != "oauth" || live.Mode != "oauth" || saved.AccountID != live.AccountID ||
		(saved.Subject != "" && live.Subject != "" && saved.Subject != live.Subject) {
		return false
	}
	return saved.AccessToken != "" && saved.AccessToken == live.AccessToken && saved.RefreshToken == live.RefreshToken ||
		saved.RefreshToken != "" && saved.RefreshToken == live.RefreshToken
}

// Check invalidates a measurement when either saved ownership, native storage
// policy, credential authority or captured live generation has changed.
func (s *LiveQuotaCredential) Check() error {
	if s == nil || s.saved == nil {
		return ErrLiveQuotaChanged
	}
	if err := s.saved.Check(); err != nil {
		return err
	}
	if s.nativeCheck != nil {
		if err := s.nativeCheck(); err != nil {
			return err
		}
	} else if s.live == nil || s.live.CheckUnchanged(s.files) != nil {
		return ErrLiveQuotaChanged
	}
	if s.configCheck != nil && s.configCheck() != nil {
		return ErrLiveQuotaChanged
	}
	deadline := time.Now()
	if s.saved.provider == "agy" {
		// Match the native probe's one-minute safety margin without attempting
		// renewal or silently using an older saved access credential.
		deadline = deadline.Add(time.Minute)
	}
	if !s.expiresAt.IsZero() && !s.expiresAt.After(deadline) {
		return ErrLiveQuotaExpired
	}
	return nil
}

// Fetch presents only captured access to a fixed provider endpoint or private
// native quota process, without refresh, health updates or publication.
func (s *LiveQuotaCredential) Fetch(ctx context.Context) (*UsageInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := s.Check(); err != nil {
		return nil, err
	}
	var info *UsageInfo
	var err error
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	switch s.saved.provider {
	case "claude":
		fetcher := NewClaudeFetcher()
		fetcher.client.CheckRedirect = noRedirect
		info, err = fetcher.Fetch(ctx, s.request.AccessToken)
	case "codex":
		fetcher := NewCodexFetcher()
		fetcher.baseURL = CodexDefaultBaseURL
		fetcher.client.CheckRedirect = noRedirect
		info, err = fetcher.FetchWithOptions(ctx, s.request.AccessToken, &CodexFetchOptions{AccountID: s.request.AccountID})
	case "agy":
		info, err = NewAgyFetcher().fetchCaptured(ctx, s.nativeAuth, s.Check)
	default:
		return nil, ErrLiveQuotaUnsupported
	}
	if checkErr := s.Check(); checkErr != nil {
		return nil, checkErr
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if info != nil {
		info.CredentialIdentity = s.identity
	}
	return info, err
}
