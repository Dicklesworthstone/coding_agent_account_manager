package credentiallease

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/vaulttransfer"
)

// IsolatedAccount is a trusted host's mapping from an opaque account ID to
// one registered isolated account. It belongs to the profile-store namespace,
// independently of any equally named account in the saved vault.
type IsolatedAccount struct {
	Provider string
	Profile  string
}

type isolatedSource struct {
	root         string
	rootInfo     os.FileInfo
	accounts     map[string]IsolatedAccount
	renewalRoot  string
	renewalInfo  os.FileInfo
	renewalVault *authfile.Vault
}

// NewIsolatedSource captures explicitly authorized, stopped registrations
// directly from an existing absolute profile-store root. Each registration is
// at root/provider/profile/profile.json. The account map is copied; callers
// cannot expand it through requests or cause another store to be discovered.
//
// File-backed Claude, Codex, Gemini, Cursor, Grok and Antigravity registrations
// use their existing isolated-account selection and source-generation checks.
// Native keychains, external credential helpers, Vertex ADC and OpenCode are
// unsupported. A session lock, including a stale-looking one, refuses capture.
// No lock is acquired or cleared. Native writers remain responsible for their
// own coordination; a changed source invalidates its captured generation.
//
// A nonempty renewalVaultRoot explicitly enables Codex/Gemini consumed-token
// receipt checks from that existing absolute vault root. An empty argument
// disables those checks without reading a default vault. No saved health row
// is inferred from an equal profile name: isolated and vault accounts have
// separate identities. Hosts report cooldown and revocation to their pool.
//
// Selected files stay in memory. Credential.Bytes uses the same access-only
// JSON as NewVaultSource, excluding refresh tokens, ID tokens, settings and
// labels. Known expired access is refused even when its native CLI could renew
// it. This source never activates, renews, runs a CLI, writes a temporary
// credential file, changes the environment, or mutates either account store.
func NewIsolatedSource(root string, accounts map[string]IsolatedAccount, renewalVaultRoot string) (Source, error) {
	if root == "" || !filepath.IsAbs(root) || len(accounts) == 0 || len(accounts) > 1024 ||
		renewalVaultRoot != "" && !filepath.IsAbs(renewalVaultRoot) {
		return nil, ErrInvalidRequest
	}
	root = filepath.Clean(root)
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() {
		return nil, ErrUnavailable
	}
	source := &isolatedSource{
		root: root, rootInfo: info, accounts: make(map[string]IsolatedAccount, len(accounts)),
	}
	if renewalVaultRoot != "" {
		renewalVaultRoot = filepath.Clean(renewalVaultRoot)
		info, err := os.Lstat(renewalVaultRoot)
		if err != nil || !info.IsDir() {
			return nil, ErrUnavailable
		}
		source.renewalRoot, source.renewalInfo = renewalVaultRoot, info
		source.renewalVault = authfile.NewVault(renewalVaultRoot)
	}
	for id, account := range accounts {
		if !validID(id) {
			return nil, ErrInvalidRequest
		}
		switch account.Provider {
		case "claude", "codex", "gemini", "cursor", "grok", "agy":
		default:
			return nil, ErrInvalidRequest
		}
		if vaulttransfer.ValidateProfileRef(account.Provider, account.Profile) != nil {
			return nil, ErrInvalidRequest
		}
		source.accounts[id] = account
	}
	return source, nil
}

func (s *isolatedSource) String() string   { return "<isolated credential source>" }
func (s *isolatedSource) GoString() string { return s.String() }

func (s *isolatedSource) checkRoots() error {
	info, err := os.Lstat(s.root)
	if err != nil || !info.IsDir() || !os.SameFile(s.rootInfo, info) {
		return ErrStale
	}
	if s.renewalVault != nil {
		info, err := os.Lstat(s.renewalRoot)
		if err != nil || !info.IsDir() || !os.SameFile(s.renewalInfo, info) {
			return ErrStale
		}
	}
	return nil
}

func (s *isolatedSource) Capture(ctx context.Context, accountID string) (Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	account, ok := s.accounts[accountID]
	if !ok {
		return nil, ErrUnavailable
	}
	if err := s.checkRoots(); err != nil {
		return nil, err
	}
	root, err := vaulttransfer.ProfilePath(s.root, account.Provider, account.Profile)
	if err != nil {
		return nil, ErrUnavailable
	}
	captured, err := authfile.CaptureIsolatedCredential(account.Provider, root)
	if canceled := ctx.Err(); canceled != nil {
		return nil, canceled
	}
	if err != nil || captured == nil {
		return nil, ErrUnavailable
	}
	files, err := isolatedFiles(account.Provider, captured.Files())
	if err != nil {
		return nil, err
	}
	name, method, data, err := authfile.ReadCapturedCredential(account.Provider, files.files)
	if err != nil {
		return nil, ErrUnavailable
	}
	credential, expiry, _, err := selectedVaultCredential(account.Provider, name, method, data, files.files, files)
	if err != nil {
		return nil, ErrUnavailable
	}
	if _, err := health.ParseCapturedExpiry(account.Provider, name, data); err != nil && !errors.Is(err, health.ErrNoExpiry) {
		return nil, ErrUnavailable
	}
	result := &isolatedSnapshot{
		source: s, account: account, captured: captured, credential: credential, expiry: expiry,
	}
	if s.renewalVault != nil && credential.Method() == "oauth" && (account.Provider == "codex" || account.Provider == "gemini") {
		result.renewalFiles = files.files
		result.renewalDir = filepath.Join(s.renewalRoot, account.Provider)
		info, err := os.Lstat(result.renewalDir)
		if err != nil && !os.IsNotExist(err) || err == nil && !info.IsDir() {
			return nil, ErrUnavailable
		}
		result.renewalDirInfo = info
	}
	if err := result.Check(ctx); err != nil {
		return nil, err
	}
	return result, nil
}

type isolatedSnapshot struct {
	source         *isolatedSource
	account        IsolatedAccount
	captured       *authfile.CapturedIsolatedCredential
	renewalFiles   map[string][]byte
	renewalDir     string
	renewalDirInfo os.FileInfo
	credential     Credential
	expiry         time.Time
}

func (s *isolatedSnapshot) String() string         { return "<isolated credential snapshot>" }
func (s *isolatedSnapshot) GoString() string       { return s.String() }
func (s *isolatedSnapshot) Credential() Credential { return s.credential }
func (s *isolatedSnapshot) ExpiresAt() time.Time   { return s.expiry }

func (s *isolatedSnapshot) Check(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.source.checkRoots() != nil || s.captured.Check() != nil {
		return ErrStale
	}
	if !s.expiry.IsZero() && !time.Now().Before(s.expiry) {
		return ErrExpired
	}
	if s.renewalFiles != nil {
		if err := s.checkRenewalDirectory(); err != nil {
			return err
		}
		if s.source.renewalVault.CheckSelectedRenewal(s.account.Provider, s.renewalFiles) != nil {
			return ErrUnavailable
		}
		if err := s.checkRenewalDirectory(); err != nil {
			return err
		}
	}
	if s.source.checkRoots() != nil || s.captured.Check() != nil {
		return ErrStale
	}
	return ctx.Err()
}

// The receipt reader can resolve native vault aliases. An isolated source
// authorizes only its explicit receipt store, so pin the direct provider
// directory (including its absence) around each read. Replacing the directory
// cannot hide consumption evidence from an already captured generation.
func (s *isolatedSnapshot) checkRenewalDirectory() error {
	info, err := os.Lstat(s.renewalDir)
	if s.renewalDirInfo == nil && os.IsNotExist(err) {
		return nil
	}
	if err != nil || s.renewalDirInfo == nil || !info.IsDir() || !os.SameFile(s.renewalDirInfo, info) {
		return ErrStale
	}
	return nil
}

// isolatedCredentialFiles owns the independent projection returned by Files.
// It supplies the same inspectors as a disk vault snapshot without creating a
// filesystem projection. ReadFile and Entries never expose its retained state.
type isolatedCredentialFiles struct {
	files   map[string][]byte
	entries []vaulttransfer.Entry
}

func isolatedFiles(provider string, files map[string][]byte) (*isolatedCredentialFiles, error) {
	if len(files) == 0 || len(files) > 64 {
		return nil, ErrUnavailable
	}
	names := make([]string, 0, len(files))
	for name, data := range files {
		if strings.ContainsAny(name, "/\\") || vaulttransfer.ValidatePathSegment(name) != nil ||
			int64(len(data)) > authfile.CredentialFileSizeLimit(provider, name) {
			return nil, ErrUnavailable
		}
		names = append(names, name)
	}
	sort.Strings(names)
	view := &isolatedCredentialFiles{files: files, entries: make([]vaulttransfer.Entry, 0, len(names))}
	for _, name := range names {
		view.entries = append(view.entries, vaulttransfer.Entry{Name: name, Mode: 0600, Size: int64(len(files[name]))})
	}
	return view, nil
}

func (s *isolatedCredentialFiles) String() string   { return "<isolated credential files>" }
func (s *isolatedCredentialFiles) GoString() string { return s.String() }

func (s *isolatedCredentialFiles) ReadFile(name string) ([]byte, bool, error) {
	data, present := s.files[name]
	return append([]byte(nil), data...), present, nil
}

func (s *isolatedCredentialFiles) Entries() []vaulttransfer.Entry {
	return append([]vaulttransfer.Entry(nil), s.entries...)
}
