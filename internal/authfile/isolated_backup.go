package authfile

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/codexconfig"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/fsutil"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
)

// CapturedIsolatedCredential holds one immutable projection of a stopped,
// explicitly registered account. It does not reserve the profile: Check must
// be repeated before and after consuming its files. Starting a managed session
// or changing any captured selector, credential or registration invalidates it.
type CapturedIsolatedCredential struct {
	registration *isolatedBackupSource
	source       *isolatedBackupSource
	files        map[string][]byte
}

func (CapturedIsolatedCredential) String() string     { return "<captured isolated credential>" }
func (c CapturedIsolatedCredential) GoString() string { return c.String() }

// CaptureIsolatedCredential reads an explicitly selected absolute profile
// directory without creating a snapshot, lock, identity proof or native store.
// It reuses isolated backup's provider selection while requiring an exact
// registration; ambient CAAM_HOME migration rules cannot authorize another
// path. Claude, Codex, Gemini and Cursor admit explicit OAuth or stored-key
// profiles; Grok and Antigravity admit explicit OAuth profiles only.
//
// Files are canonical/projected saved-account documents. Their selected access
// expiry and upstream acceptance remain the caller's responsibility. External
// helpers, keychains and ADC are not captured, and no login or renewal occurs.
func CaptureIsolatedCredential(provider, absoluteProfileRoot string) (*CapturedIsolatedCredential, error) {
	switch provider {
	case "claude", "codex", "gemini", "cursor", "grok", "agy":
	default:
		return nil, fmt.Errorf("unsupported isolated credential provider")
	}
	if !filepath.IsAbs(absoluteProfileRoot) {
		return nil, fmt.Errorf("isolated credential root must be absolute")
	}
	root := filepath.Clean(absoluteProfileRoot)
	registration, err := readIsolatedBackupRegistration(root)
	if err != nil {
		return nil, err
	}
	if err := validateCapturedIsolatedRegistration(registration.metadata.data, root, provider); err != nil {
		return nil, err
	}
	if err := checkCapturedIsolatedLinks(registration); err != nil {
		return nil, err
	}
	var source *isolatedBackupSource
	switch provider {
	case "claude":
		source, err = captureIsolatedClaude(root)
	case "codex":
		source, err = captureIsolatedCodex(root)
	case "gemini":
		source, err = captureIsolatedGemini(root)
	case "cursor":
		source, err = captureIsolatedCursor(root)
	case "grok":
		source, err = captureIsolatedGrok(root)
	case "agy":
		source, err = captureIsolatedAgy(root)
	}
	if err != nil {
		return nil, err
	}
	// A temporary registration replacement cannot lend its mode to the
	// captured grant, even if the original metadata returns before Check.
	if !sameIsolatedFileInfo(registration.metadata.info, source.metadata.info) ||
		!bytes.Equal(registration.metadata.data, source.metadata.data) {
		return nil, fmt.Errorf("isolated registration changed during credential capture")
	}
	if provider == "gemini" {
		if err := validateCapturedIsolatedGeminiSelection(source); err != nil {
			return nil, err
		}
	}
	captured := &CapturedIsolatedCredential{
		registration: registration, source: source, files: make(map[string][]byte),
	}
	for _, file := range source.files {
		if file.data != nil {
			captured.files[file.name] = file.data
		}
	}
	if provider == "codex" {
		for _, file := range source.observed {
			if filepath.Base(file.path) == "config.toml" && file.info != nil {
				captured.files["config.toml"] = file.data
			}
		}
	}
	// Preserve present ownership evidence even when it no longer binds this
	// grant. The shared inspector must reject that mismatch instead of seeing
	// the changed grant as an account with no previous ownership evidence.
	if source.identityCache != nil && source.identityCache.info != nil {
		captured.files[identity.ClaudeIdentityCacheFile] = source.identityCache.data
	}
	if err := captured.Check(); err != nil {
		return nil, err
	}
	return captured, nil
}

// Files returns independent copies. Mutating either the map or its bytes does
// not alter later reads or the private generation retained by Check.
func (c *CapturedIsolatedCredential) Files() map[string][]byte {
	if c == nil {
		return nil
	}
	files := make(map[string][]byte, len(c.files))
	for name, data := range c.files {
		files[name] = bytes.Clone(data)
	}
	return files
}

// Check is safe to call concurrently. It reads only captured locations and
// refuses linked credentials, replaced sources and a newly started session.
func (c *CapturedIsolatedCredential) Check() error {
	if c == nil || c.source == nil || c.registration == nil {
		return fmt.Errorf("isolated credential capture is unavailable")
	}
	if err := c.registration.unchanged(); err != nil {
		return err
	}
	if err := checkCapturedIsolatedLinks(c.source); err != nil {
		return err
	}
	if err := c.source.unchanged(); err != nil {
		return err
	}
	return c.registration.unchanged()
}

func validateCapturedIsolatedRegistration(data []byte, root, provider string) error {
	invalid := fmt.Errorf("invalid or ambiguous isolated credential registration")
	if !utf8.Valid(data) {
		return invalid
	}
	fields, err := strictCredentialObject(data)
	if err != nil {
		return invalid
	}
	values := make(map[string]string, 4)
	for _, name := range []string{"name", "provider", "auth_mode", "base_path"} {
		for key := range fields {
			if key != name && strings.EqualFold(key, name) {
				return invalid
			}
		}
		raw, present := fields[name]
		if !present && name == "base_path" {
			continue
		}
		var value *string
		if !present || json.Unmarshal(raw, &value) != nil || value == nil {
			return invalid
		}
		values[name] = *value
	}
	basePath := values["base_path"]
	if values["provider"] != provider || values["name"] != filepath.Base(root) ||
		basePath != "" && (!filepath.IsAbs(basePath) || filepath.Clean(basePath) != root) {
		return invalid
	}
	mode := values["auth_mode"]
	if mode != "oauth" && (mode != "api-key" || provider == "grok" || provider == "agy") {
		return invalid
	}
	return nil
}

// Backup projection can omit external routes and machine configuration. A
// direct credential read must validate the original captured selectors before
// that projection hides them. The registration supplies an absent selector,
// as it does for an isolated launch; no source file is modified.
func validateCapturedIsolatedGeminiSelection(source *isolatedBackupSource) error {
	invalid := fmt.Errorf("%w: isolated Gemini source selects unsupported authentication", ErrInvalidCredentials)
	var registration struct {
		AuthMode string `json:"auth_mode"`
	}
	if json.Unmarshal(source.metadata.data, &registration) != nil {
		return invalid
	}
	registered := map[string]string{"oauth": "oauth-personal", "api-key": "gemini-api-key"}[registration.AuthMode]
	if registered == "" {
		return invalid
	}
	var settings, dotenv []byte
	for _, file := range source.observed {
		switch filepath.Base(file.path) {
		case "settings.json":
			settings = file.data
		case ".env":
			dotenv = file.data
		}
	}
	selected, err := GeminiSelectedAuthType(settings)
	if err != nil {
		return invalid
	}
	if selected == "" {
		fields := make(map[string]json.RawMessage)
		if settings != nil {
			fields, err = discoveryObject(settings)
			if err != nil {
				return invalid
			}
		}
		fields["selectedAuthType"], _ = json.Marshal(registered)
		settings, err = json.Marshal(fields)
		if err != nil {
			return invalid
		}
	}
	selected, err = ValidateGeminiCapturedAuth(settings, dotenv)
	if err != nil || selected != registered {
		return invalid
	}
	return nil
}

func checkCapturedIsolatedLinks(source *isolatedBackupSource) error {
	files := []*isolatedSourceFile{source.metadata, source.identityCache}
	files = append(files, source.observed...)
	for _, layout := range source.layouts {
		files = append(files, layout.files...)
		files = append(files, layout.guards...)
	}
	for _, file := range files {
		if file == nil || file.info == nil {
			continue // Absence is guarded by the source's unchanged check.
		}
		if err := CheckSingleFileLink(file.path, file.info); err != nil {
			return err
		}
	}
	return nil
}

// BackupIsolatedClaude saves a registered isolated OAuth login or stored API key to a NEW vault
// name. It never reads the native login, changes environment
// variables, refreshes tokens, or modifies the isolated profile. Stop the source
// session first; two copies of an OAuth grant are not independent logins.
//
// Only the directory selected by caam exec's CLAUDE_CONFIG_DIR is authoritative.
// Legacy-only logins are supported, but never mixed into a newer XDG login.
// Existing destinations (including empty directories) are never replaced.
func (v *Vault) BackupIsolatedClaude(profileRoot, target string) error {
	return v.backupIsolated("claude", profileRoot, target, func(prepared *Vault, files AuthFileSet, name string) error {
		return prepared.BackupWithOptions(files, name, BackupOptions{})
	})
}

// BackupIsolatedCodex snapshots the selected file-backed login of a stopped
// Codex profile. The native login and the profile's config remain untouched.
func (v *Vault) BackupIsolatedCodex(profileRoot, target string) error {
	return v.backupIsolated("codex", profileRoot, target, func(prepared *Vault, files AuthFileSet, name string) error {
		return prepared.BackupWithOptions(files, name, BackupOptions{})
	})
}

// BackupIsolatedGemini saves the selected file-backed method of a stopped
// isolated Gemini profile. Vertex ADC is outside the vault's native file set.
func (v *Vault) BackupIsolatedGemini(profileRoot, target string) error {
	return v.backupIsolated("gemini", profileRoot, target, func(prepared *Vault, files AuthFileSet, name string) error {
		return prepared.BackupWithOptions(files, name, BackupOptions{})
	})
}

// BackupIsolatedAgy saves the authoritative file-backed Antigravity login of
// a stopped isolated profile. Managed profiles force file storage, so neither
// the native keychain nor the shared Gemini credential cache is a source.
func (v *Vault) BackupIsolatedAgy(profileRoot, target string) error {
	return v.backupIsolated("agy", profileRoot, target, func(prepared *Vault, files AuthFileSet, name string) error {
		return prepared.BackupWithOptions(files, name, BackupOptions{})
	})
}

// BackupIsolatedGrok saves the single native OAuth grant of a stopped isolated
// Grok profile. Machine configuration and ambient deployment keys are not
// credential sources, and the original auth.json bytes are preserved.
func (v *Vault) BackupIsolatedGrok(profileRoot, target string) error {
	return v.backupIsolated("grok", profileRoot, target, func(prepared *Vault, files AuthFileSet, name string) error {
		return prepared.BackupWithOptions(files, name, BackupOptions{})
	})
}

// BackupIsolatedCursor saves the selected file-backed session or API key of a
// stopped Cursor profile. Native keychain metadata and machine settings cannot
// supply or relabel that credential, and existing vault names are preserved.
func (v *Vault) BackupIsolatedCursor(profileRoot, target string) error {
	return v.backupIsolated("cursor", profileRoot, target, func(prepared *Vault, files AuthFileSet, name string) error {
		return prepared.BackupWithOptions(files, name, BackupOptions{})
	})
}

// Preparation is injected for deterministic failure/concurrent-write tests.
// Production always uses BackupWithOptions: credential validation, account
// conflict checks, metadata generation and snapshot format have one owner.
func (v *Vault) backupIsolated(tool, profileRoot, target string, prepare func(*Vault, AuthFileSet, string) error) error {
	target = strings.TrimSpace(target)
	destination, err := v.safeProfileDir(tool, target)
	if err != nil {
		return err
	}
	if IsSystemProfile(target) {
		return fmt.Errorf("%w: choose a user vault name", errProtectedSystemProfile)
	}
	if _, err := os.Lstat(destination); err == nil {
		return fmt.Errorf("vault profile %s/%s already exists; choose a new name with --as: %w", tool, target, os.ErrExist)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect vault destination: %w", err)
	}

	var source *isolatedBackupSource
	switch tool {
	case "claude":
		source, err = captureIsolatedClaude(profileRoot)
	case "codex":
		source, err = captureIsolatedCodex(profileRoot)
	case "gemini":
		source, err = captureIsolatedGemini(profileRoot)
	case "agy":
		source, err = captureIsolatedAgy(profileRoot)
	case "grok":
		source, err = captureIsolatedGrok(profileRoot)
	case "cursor":
		source, err = captureIsolatedCursor(profileRoot)
	default:
		return fmt.Errorf("isolated backup does not support %q", tool)
	}
	if err != nil {
		return err
	}
	toolDir := filepath.Dir(destination)
	ancestor, err := existingIsolatedBackupAncestor(toolDir)
	if err != nil {
		return err
	}
	sourceDir, err := filepath.EvalSymlinks(source.root)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(sourceDir, ancestor.path)
	if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("vault destination is inside the isolated source")
	}
	if err := os.MkdirAll(toolDir, 0700); err != nil {
		return fmt.Errorf("create vault directory: %w", err)
	}
	parent, err := inspectIsolatedSourceDir(toolDir)
	if err != nil {
		return err
	}
	work, err := os.MkdirTemp(toolDir, vaultBackupPrefix+"isolated-*")
	if err != nil {
		return fmt.Errorf("prepare isolated backup: %w", err)
	}
	workDir, err := inspectIsolatedSourceDir(work)
	if err != nil {
		return err
	}
	defer func() {
		// A replaced parent must not redirect cleanup into somebody else's
		// directory. Leave the private transaction in place in that case.
		if parent.unchanged() == nil && workDir.unchanged() == nil {
			_ = os.RemoveAll(work)
		}
	}()

	// Freeze checked bytes, not source paths. The ordinary backup reader may
	// follow native adoption links and consult the default keychain; neither
	// behavior is appropriate for an isolated source. A private preparation
	// vault reuses the existing snapshot engine without exposing partial work.
	captureDir := filepath.Join(work, "source")
	if err := os.Mkdir(captureDir, 0700); err != nil {
		return err
	}
	files := AuthFileSet{Tool: tool, AllowOptionalOnly: tool == "claude"}
	var originalPaths []string
	for _, file := range source.files {
		name := file.name
		path := filepath.Join(captureDir, name)
		files.Files = append(files.Files, AuthFileSpec{
			Tool: tool, Path: path, Required: tool == "codex" || tool == "grok" || tool == "cursor" || name == claudeCredentialsFile || (tool == "gemini" && name == "settings.json") || (tool == "agy" && name == agyTokenFile),
		})
		if file.data != nil {
			if err := writeSwitchFile(path, file.data, true); err != nil {
				return fmt.Errorf("prepare isolated %s: %w", name, err)
			}
			if file.source != "" && !slices.Contains(originalPaths, file.source) {
				originalPaths = append(originalPaths, file.source)
			}
		}
	}
	prepared := NewVault(filepath.Join(work, "vault"))
	prepared.ClaudeIdentityVerifier = v.ClaudeIdentityVerifier
	if source.binding != nil {
		data, err := json.Marshal(map[string]interface{}{"claude_identity": source.binding})
		if err != nil {
			return err
		}
		if err := writeSwitchFile(filepath.Join(captureDir, identity.ClaudeIdentityCacheFile), data, true); err != nil {
			return fmt.Errorf("capture isolated identity proof: %w", err)
		}
	}
	if err := prepare(prepared, files, target); err != nil {
		return fmt.Errorf("prepare isolated vault snapshot: %w", err)
	}
	stage := prepared.ProfilePath(tool, target)
	metadataPath := filepath.Join(stage, "meta.json")
	data, err := os.ReadFile(metadataPath)
	if err != nil {
		return fmt.Errorf("read prepared metadata: %w", err)
	}
	var metadata map[string]interface{}
	if err := json.Unmarshal(data, &metadata); err != nil || metadata == nil {
		return fmt.Errorf("invalid prepared snapshot metadata")
	}
	// Keep the engine's derived identity and identity_keys, but record the
	// real source paths rather than the short-lived frozen input directory.
	metadata["original_paths"] = originalPaths
	metadata["source_type"] = "isolated-profile"
	metadata["source_profile"] = filepath.Base(source.root)
	metadata["source_profile_path"] = source.root
	metadata["source_config_dir"] = source.configDir
	if err := writeJSONFileAtomic(metadataPath, metadata, 0600); err != nil {
		return fmt.Errorf("prepare source metadata: %w", err)
	}

	// Serialize final publication with in-process switches/backups. Native
	// writers do not take this lock, so recheck every captured source artifact,
	// absent optional file, directory identity and the isolated session lock.
	switchMu.Lock()
	defer switchMu.Unlock()
	release, err := v.lockMutation()
	if err != nil {
		return err
	}
	defer release()
	return publishIsolatedBackupDurably(stage, destination, ancestor, func() error {
		// Flushing may block long enough for a native source writer to finish.
		// Recheck AFTER flushing, immediately before the no-replace rename.
		if err := source.unchanged(); err != nil {
			return err
		}
		if err := parent.unchanged(); err != nil {
			return fmt.Errorf("vault directory changed during isolated backup: %w", err)
		}
		if err := workDir.unchanged(); err != nil {
			return fmt.Errorf("snapshot transaction changed during isolated backup: %w", err)
		}
		return publishBackupSnapshot(stage, destination, "", nil, fsutil.RenameNoReplace)
	})
}

// A projected file may use a canonical name different from its source (e.g.
// Gemini's older OAuth cache), or be synthesized from the registered method.
type isolatedSnapshotFile struct {
	name   string
	source string
	data   []byte
}

type isolatedBackupSource struct {
	root          string
	configDir     string
	dirs          []isolatedSourceDir
	metadata      *isolatedSourceFile
	observed      []*isolatedSourceFile
	files         []isolatedSnapshotFile
	layouts       []*isolatedClaudeLayout
	identityCache *isolatedSourceFile
	binding       *identity.ClaudeIdentityBinding
}

func readIsolatedBackupRegistration(profileRoot string) (*isolatedBackupSource, error) {
	if strings.TrimSpace(profileRoot) == "" {
		return nil, fmt.Errorf("isolated profile path is empty")
	}
	root, err := filepath.Abs(profileRoot)
	if err != nil {
		return nil, err
	}
	s := &isolatedBackupSource{root: root}
	for _, path := range []string{filepath.Dir(root), root} {
		dir, err := inspectIsolatedSourceDir(path)
		if err != nil {
			return nil, err
		}
		s.dirs = append(s.dirs, dir)
	}
	if err := s.checkSessionStopped(); err != nil {
		return nil, err
	}
	s.metadata, err = readIsolatedSourceFile(filepath.Join(root, "profile.json"), true, MaxDiscoveryFileBytes)
	if err != nil {
		return nil, err
	}
	return s, nil
}

func captureIsolatedCodex(profileRoot string) (*isolatedBackupSource, error) {
	s, err := readIsolatedBackupRegistration(profileRoot)
	if err != nil {
		return nil, err
	}
	if _, err := isolatedRegistrationMode(s.metadata.data, s.root, "codex"); err != nil {
		return nil, err
	}
	s.configDir = filepath.Join(s.root, "codex_home")
	home, err := inspectIsolatedSourceDir(s.configDir)
	if err != nil {
		return nil, err
	}
	s.dirs = append(s.dirs, home)
	storeConfig, err := readIsolatedSourceFile(filepath.Join(s.configDir, "config.toml"), false, codexconfig.MaxConfigBytes)
	if err != nil {
		return nil, err
	}
	if err := codexconfig.CheckFileStoreData(storeConfig.data); err != nil {
		return nil, fmt.Errorf("isolated Codex credential store: %w", err)
	}
	auth, err := readIsolatedSourceFile(filepath.Join(s.configDir, "auth.json"), true, MaxDiscoveryFileBytes)
	if err != nil {
		return nil, err
	}
	selected, err := ParseCodexCredential(auth.data)
	if err != nil {
		return nil, fmt.Errorf("%w: isolated Codex credential: %w", ErrInvalidCredentials, err)
	}
	// Codex can change login methods before profile.json is updated. Its
	// active file selects the credential, as it does for isolated launches.
	// An expired access token is usable only when the CLI can renew it.
	if !selected.ExpiresAt.IsZero() && !selected.ExpiresAt.After(time.Now()) && !selected.HasRefresh {
		return nil, fmt.Errorf("%w: isolated Codex access token has expired and cannot be renewed", ErrInvalidCredentials)
	}
	s.observed = []*isolatedSourceFile{storeConfig, auth}
	s.files = []isolatedSnapshotFile{{"auth.json", auth.path, auth.data}}
	if err := s.unchanged(); err != nil {
		return nil, err
	}
	return s, nil
}

func captureIsolatedAgy(profileRoot string) (*isolatedBackupSource, error) {
	s, err := readIsolatedBackupRegistration(profileRoot)
	if err != nil {
		return nil, err
	}
	mode, err := isolatedRegistrationMode(s.metadata.data, s.root, "agy")
	if err != nil {
		return nil, err
	}
	if mode != "oauth" {
		return nil, fmt.Errorf("isolated Antigravity source must explicitly select OAuth")
	}
	home := filepath.Join(s.root, "home")
	geminiHome := filepath.Join(home, ".gemini")
	s.configDir = filepath.Join(geminiHome, "antigravity-cli")
	for _, path := range []string{home, geminiHome, s.configDir} {
		dir, err := inspectIsolatedSourceDir(path)
		if err != nil {
			return nil, err
		}
		s.dirs = append(s.dirs, dir)
	}
	token, err := readIsolatedSourceFile(filepath.Join(s.configDir, agyTokenFile), true, MaxDiscoveryFileBytes)
	if err != nil {
		return nil, err
	}
	if err := ValidateAgyGrant(token.data); err != nil {
		return nil, fmt.Errorf("%w: isolated Antigravity credential: %w", ErrInvalidCredentials, err)
	}
	// This token alone authenticates agy. The shared google_accounts.json and
	// oauth_creds.json may belong to a separate Gemini login; settings.json is
	// machine policy. None can supply, relabel, or supplement this grant.
	s.observed = []*isolatedSourceFile{token}
	s.files = []isolatedSnapshotFile{{agyTokenFile, token.path, token.data}}
	if err := s.unchanged(); err != nil {
		return nil, err
	}
	return s, nil
}

func captureIsolatedGrok(profileRoot string) (*isolatedBackupSource, error) {
	s, err := readIsolatedBackupRegistration(profileRoot)
	if err != nil {
		return nil, err
	}
	mode, err := isolatedRegistrationMode(s.metadata.data, s.root, "grok")
	if err != nil {
		return nil, err
	}
	if mode != "oauth" {
		return nil, fmt.Errorf("isolated Grok source must explicitly select OAuth")
	}
	home := filepath.Join(s.root, "home")
	s.configDir = filepath.Join(home, ".grok")
	for _, path := range []string{home, s.configDir} {
		dir, err := inspectIsolatedSourceDir(path)
		if err != nil {
			return nil, err
		}
		s.dirs = append(s.dirs, dir)
	}
	auth, err := readIsolatedSourceFile(filepath.Join(s.configDir, "auth.json"), true, MaxDiscoveryFileBytes)
	if err != nil {
		return nil, err
	}
	if err := ValidateGrokOAuthGrant(auth.data); err != nil {
		return nil, fmt.Errorf("%w: isolated Grok credential: %w", ErrInvalidCredentials, err)
	}
	// Config, community CLI stores and inherited deployment keys cannot supply
	// or select this grant. Preserve the native file alone, including expired
	// access credentials that the owning Grok session can renew later.
	s.observed = []*isolatedSourceFile{auth}
	s.files = []isolatedSnapshotFile{{"auth.json", auth.path, auth.data}}
	if err := s.unchanged(); err != nil {
		return nil, err
	}
	return s, nil
}

func captureIsolatedCursor(profileRoot string) (*isolatedBackupSource, error) {
	return captureIsolatedCursorForOS(profileRoot, runtime.GOOS)
}

func captureIsolatedCursorForOS(profileRoot, goos string) (*isolatedBackupSource, error) {
	s, err := readIsolatedBackupRegistration(profileRoot)
	if err != nil {
		return nil, err
	}
	mode, err := isolatedRegistrationMode(s.metadata.data, s.root, "cursor")
	if err != nil {
		return nil, err
	}
	if mode != "oauth" && mode != "api-key" {
		return nil, fmt.Errorf("isolated Cursor source must explicitly select OAuth or a stored API key")
	}
	home := filepath.Join(s.root, "home")
	homeDir, err := inspectIsolatedSourceDir(home)
	if err != nil {
		return nil, err
	}
	s.dirs = append(s.dirs, homeDir)
	// Match the provider's pinned environment, never the caller's native
	// HOME, XDG_CONFIG_HOME, CURSOR_CONFIG_DIR or APPDATA selection.
	paths := ResolveCursorPaths(home, goos, func(key string) string {
		switch key {
		case "XDG_CONFIG_HOME":
			return filepath.Join(home, ".config")
		case "CURSOR_CONFIG_DIR":
			return filepath.Join(home, ".cursor")
		case "APPDATA":
			return filepath.Join(home, "AppData", "Roaming")
		}
		return ""
	})
	seen := map[string]bool{home: true}
	for _, path := range []string{paths.AuthFile, filepath.Join(home, ".cursor", "auth.json")} {
		if len(s.observed) > 0 && s.observed[0].path == path {
			continue // macOS already uses the legacy location as canonical.
		}
		var parents []string
		for dir := filepath.Dir(path); dir != home; dir = filepath.Dir(dir) {
			parents = append(parents, dir)
		}
		for i := len(parents) - 1; i >= 0; i-- {
			dir := parents[i]
			if seen[dir] {
				continue
			}
			captured, err := inspectOptionalIsolatedSourceDir(dir)
			if err != nil {
				return nil, err
			}
			s.dirs = append(s.dirs, captured)
			seen[dir] = true
		}
		auth, err := readIsolatedSourceFile(path, false, MaxDiscoveryFileBytes)
		if err != nil {
			return nil, err
		}
		s.observed = append(s.observed, auth)
		if auth.info == nil {
			continue
		}
		if err := validateIsolatedCursorSelection(auth.data, mode); err != nil {
			return nil, fmt.Errorf("%w: isolated Cursor credential: %w", ErrInvalidCredentials, err)
		}
		s.configDir = filepath.Dir(path)
		s.files = []isolatedSnapshotFile{{"auth.json", auth.path, auth.data}}
		if err := s.unchanged(); err != nil {
			return nil, err
		}
		return s, nil
	}
	return nil, fmt.Errorf("%w: isolated Cursor profile has no file-backed credential; native keychain metadata and ambient keys cannot be snapshotted", ErrNoCredentials)
}

func validateIsolatedCursorSelection(data []byte, mode string) error {
	fields, err := strictCredentialObject(data)
	if err != nil {
		return err
	}
	if err := ValidateCredentialData("cursor", "auth.json", data); err != nil {
		return err
	}
	var access, key string
	_ = json.Unmarshal(fields["accessToken"], &access)
	_ = json.Unmarshal(fields["apiKey"], &key)
	// apiKey wins over a cached accessToken in native Cursor. Never export
	// that cached session as an OAuth account or substitute an alternate key.
	for _, alias := range []string{"api_key", "OPENAI_API_KEY"} {
		raw, present := fields[alias]
		if !present || strings.TrimSpace(string(raw)) == "null" {
			continue
		}
		var value string
		if json.Unmarshal(raw, &value) != nil || value != "" && value != key {
			return fmt.Errorf("saved API key fields conflict with the selected native credential")
		}
	}
	selected := access
	if mode == "api-key" {
		selected = key
	} else if strings.TrimSpace(key) != "" {
		return fmt.Errorf("OAuth registration selects a stored API key; re-import the selected login")
	}
	if strings.TrimSpace(selected) == "" {
		return fmt.Errorf("saved credential does not match the registered authentication mode")
	}
	if strings.ContainsAny(selected, " \t\r\n\x00") {
		return fmt.Errorf("selected credential contains invalid whitespace or control bytes")
	}
	return nil
}

func captureIsolatedClaude(profileRoot string) (*isolatedBackupSource, error) {
	s, err := readIsolatedBackupRegistration(profileRoot)
	if err != nil {
		return nil, err
	}
	if err := validateIsolatedClaudeMetadata(s.metadata.data, s.root); err != nil {
		return nil, err
	}
	mode, err := isolatedRegistrationMode(s.metadata.data, s.root, "claude")
	if err != nil {
		return nil, err
	}
	selected, layouts, err := selectIsolatedClaudeLayout(s.root, MaxDiscoveryFileBytes, MaxSettingsDocumentBytes, mode)
	if err != nil {
		return nil, fmt.Errorf("%w: capture isolated Claude source: %w", ErrInvalidCredentials, err)
	}
	s.configDir, s.layouts = selected.configDir, layouts
	state := switchState{files: make(map[string][]byte)}
	for _, file := range selected.files {
		name := filepath.Base(file.path)
		s.files = append(s.files, isolatedSnapshotFile{name, file.path, file.data})
		if file.info == nil {
			if mode == "oauth" && name == claudeCredentialsFile {
				return nil, fmt.Errorf("%w: selected isolated Claude source is missing %s; finish /login first", ErrNoCredentials, name)
			}
			continue
		}
		var object map[string]json.RawMessage
		if json.Unmarshal(file.data, &object) != nil || object == nil {
			return nil, fmt.Errorf("%w: isolated %s must contain a JSON object", ErrInvalidCredentials, name)
		}
		state.files[name] = file.data
	}
	if mode == "api-key" {
		key, helper, err := ClaudeStoredAPIKey(state.files)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidCredentials, err)
		}
		if helper {
			return nil, fmt.Errorf("isolated Claude snapshots require a stored API key; credential helpers are not executed or transferred")
		}
		if key == "" {
			return nil, fmt.Errorf("%w: isolated Claude API-key profile has no stored key; ambient and keychain credentials are not captured", ErrNoCredentials)
		}
		if data, present := state.files["auth.json"]; present {
			selectedKey, _, err := ClaudeStoredAPIKey(map[string][]byte{"auth.json": data})
			if err != nil || selectedKey == "" {
				return nil, fmt.Errorf("%w: selected isolated Claude auth.json contains no valid API key", ErrInvalidCredentials)
			}
		}
		if err := s.unchanged(); err != nil {
			return nil, err
		}
		return s, nil
	}
	state.identify(AuthFileSet{Tool: "claude"})
	s.identityCache, err = readIsolatedSourceFile(filepath.Join(s.configDir, identity.ClaudeIdentityCacheFile), false, MaxDiscoveryFileBytes)
	if err != nil {
		return nil, err
	}
	if s.identityCache.info != nil {
		s.binding, err = identity.DecodeClaudeIdentityBinding(s.identityCache.data, state.credential)
		if err != nil {
			return nil, err
		}
	}
	if state.identityConflict {
		return nil, fmt.Errorf("%w: isolated credentials and account identity conflict", ErrInvalidCredentials)
	}
	if !state.complete {
		return nil, fmt.Errorf("%w: isolated Claude login needs both access and refresh tokens; finish /login first", ErrNoCredentials)
	}
	// Modern opaque grants need no independently mutable legacy account label.
	// The ordinary backup engine below verifies ownership or preserves the
	// unverified grant without promoting settings to account identity evidence.
	if err := s.unchanged(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *isolatedBackupSource) checkSessionStopped() error {
	if _, err := os.Lstat(filepath.Join(s.root, ".lock")); err == nil {
		return fmt.Errorf("isolated profile is locked; exit its caam exec/login session before backing it up (the live session may keep running)")
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect isolated session lock: %w", err)
	}
	return nil
}

func (s *isolatedBackupSource) unchanged() error {
	if err := s.checkSessionStopped(); err != nil {
		return err
	}
	for _, dir := range s.dirs {
		if err := dir.unchanged(); err != nil {
			return err
		}
	}
	if err := s.metadata.unchanged(); err != nil {
		return err
	}
	for _, file := range s.observed {
		if err := file.unchanged(); err != nil {
			return err
		}
	}
	if s.identityCache != nil {
		if err := s.identityCache.unchanged(); err != nil {
			return err
		}
	}
	for _, layout := range s.layouts {
		if err := layout.unchanged(); err != nil {
			return err
		}
	}
	// A parent can be replaced while the individual files are being checked.
	for _, dir := range s.dirs {
		if err := dir.unchanged(); err != nil {
			return err
		}
	}
	return s.checkSessionStopped()
}
