package authfile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/claudesettings"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
)

// All vault callers (CLI, robot, API, TUI, wrap, workspace and smart runner)
// resolve the same policy here, rather than opting into it at each call site.
func claudeSettingsPolicy() (claudesettings.Policy, error) {
	return claudesettings.LoadPolicy()
}

// ClaudeSettingsRefreshChange describes policy changes without exposing values
// from mixed settings documents, which may also contain credentials.
type ClaudeSettingsRefreshChange struct {
	File string   `json:"file"`
	Keys []string `json:"keys"`
}

type ClaudeSettingsRefreshResult struct {
	Tool    string                        `json:"tool"`
	Profile string                        `json:"profile"`
	DryRun  bool                          `json:"dry_run"`
	Applied bool                          `json:"applied"`
	Changed bool                          `json:"changed"`
	Changes []ClaudeSettingsRefreshChange `json:"changes"`
}

// RefreshClaudeSettings refreshes shared policy in an existing vault snapshot
// without activating it. Raw credentials, identity metadata and the native
// keychain are never consulted. Account fields in the mixed settings documents
// remain owned by the selected snapshot.
//
// Preparation and previews are read-only. Apply serializes with managed vault
// writers, rechecks captured inputs after waiting, and uses the existing
// recoverable settings batch. This is returned-error recovery, not crash-atomic
// publication across both documents or exclusion of unmanaged native writers.
func (v *Vault) RefreshClaudeSettings(ctx context.Context, profile string, apply bool) (*ClaudeSettingsRefreshResult, error) {
	plan, err := v.prepareClaudeSettingsRefresh(ctx, profile)
	if err != nil {
		return nil, err
	}
	plan.result.DryRun = !apply
	if !apply {
		return plan.result, nil
	}
	if err := v.WithMutationLock(plan.apply); err != nil {
		return nil, err
	}
	plan.result.Applied = true
	return plan.result, nil
}

type claudeSettingsRefreshPlan struct {
	result  *ClaudeSettingsRefreshResult
	updates []*claudesettings.Update
	guard   func() error
}

func (plan *claudeSettingsRefreshPlan) apply() error {
	if err := plan.guard(); err != nil {
		return err
	}
	return claudesettings.ApplyUpdatesWithFinalizer(plan.updates, nil, plan.guard)
}

// Native settings may use dotfiles symlinks. Pin their resolved destinations
// and parent identities as well as the logical selection, including absence.
type claudeSettingsRefreshSource struct {
	logical  string
	resolved string
	file     *isolatedSourceFile
	dirs     []isolatedSourceDir
}

func resolveClaudeSettingsRefreshPath(path string) (string, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	current := path
	var tail []string
	for {
		resolved, err := filepath.EvalSymlinks(current)
		if err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return resolved, nil
		}
		if !errors.Is(err, os.ErrNotExist) || filepath.Dir(current) == current {
			return "", fmt.Errorf("resolve Claude settings path: %w", err)
		}
		tail = append(tail, filepath.Base(current))
		current = filepath.Dir(current)
	}
}

func captureClaudeSettingsRefreshSource(path string, limit int64) (*claudeSettingsRefreshSource, error) {
	logical, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	resolved, err := resolveClaudeSettingsRefreshPath(logical)
	if err != nil {
		return nil, err
	}
	source := &claudeSettingsRefreshSource{logical: logical, resolved: resolved}
	for dir := filepath.Dir(resolved); ; dir = filepath.Dir(dir) {
		captured, err := inspectOptionalIsolatedSourceDir(dir)
		if err != nil {
			return nil, err
		}
		source.dirs = append(source.dirs, captured)
		if filepath.Dir(dir) == dir {
			break
		}
	}
	source.file, err = readIsolatedSourceFile(resolved, false, limit)
	if err != nil {
		return nil, err
	}
	return source, source.unchanged()
}

func (source *claudeSettingsRefreshSource) unchanged() error {
	resolved, err := resolveClaudeSettingsRefreshPath(source.logical)
	if err != nil || resolved != source.resolved {
		return fmt.Errorf("Claude settings source selection changed; retry")
	}
	for _, dir := range source.dirs {
		if err := dir.unchanged(); err != nil {
			return err
		}
	}
	return source.file.unchanged()
}

func (v *Vault) prepareClaudeSettingsRefresh(ctx context.Context, profile string) (*claudeSettingsRefreshPlan, error) {
	if ctx == nil {
		return nil, fmt.Errorf("Claude settings refresh requires a context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !IsUserProfile(profile) {
		return nil, fmt.Errorf("Claude settings refresh requires an exact user profile name")
	}
	destination, err := v.safeProfileDir("claude", profile)
	if err != nil {
		return nil, err
	}
	// Resolve the operator-selected vault root, just as the mutation lock
	// does. Everything below it must be a direct, non-symlink directory.
	configuredRoot := filepath.Dir(filepath.Dir(destination))
	vaultRoot, err := filepath.EvalSymlinks(configuredRoot)
	if err != nil {
		return nil, err
	}
	canonicalDestination := filepath.Join(vaultRoot, "claude", profile)
	var destinations []isolatedSourceDir
	for _, path := range []string{vaultRoot, filepath.Dir(canonicalDestination), canonicalDestination} {
		dir, err := inspectIsolatedSourceDir(path)
		if err != nil {
			return nil, err
		}
		destinations = append(destinations, dir)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	sharedSettings, sharedLegacy := claudesettings.SharedPaths(home)
	policyPath := claudesettings.CAAMConfigPath()
	var sources []*claudeSettingsRefreshSource
	for i, path := range []string{sharedSettings, sharedLegacy, policyPath} {
		limit := MaxSettingsDocumentBytes
		if i == 2 {
			limit = MaxDiscoveryFileBytes
		}
		source, err := captureClaudeSettingsRefreshSource(path, limit)
		if err != nil {
			return nil, err
		}
		rel, err := filepath.Rel(vaultRoot, source.resolved)
		if err != nil || rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))) {
			return nil, fmt.Errorf("shared Claude settings must be outside the vault")
		}
		sources = append(sources, source)
	}
	var capturedPolicy struct {
		ClaudeSettings claudesettings.Policy `json:"claude_settings"`
	}
	if data := sources[2].file.data; data != nil {
		if err := json.Unmarshal(data, &capturedPolicy); err != nil {
			return nil, fmt.Errorf("parse Claude settings policy: %w", err)
		}
	}
	policy := capturedPolicy.ClaudeSettings
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	guard := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		currentHome, err := os.UserHomeDir()
		if err != nil || currentHome != home || claudesettings.CAAMConfigPath() != policyPath {
			return fmt.Errorf("Claude settings configuration selection changed; retry")
		}
		settings, legacy := claudesettings.SharedPaths(currentHome)
		if settings != sharedSettings || legacy != sharedLegacy {
			return fmt.Errorf("Claude shared settings selection changed; retry")
		}
		resolved, err := filepath.EvalSymlinks(configuredRoot)
		if err != nil || resolved != vaultRoot {
			return fmt.Errorf("Claude vault root selection changed; retry")
		}
		for _, dir := range destinations {
			if err := dir.unchanged(); err != nil {
				return err
			}
		}
		for _, source := range sources {
			if err := source.unchanged(); err != nil {
				return err
			}
		}
		return nil
	}
	plan := &claudeSettingsRefreshPlan{
		result: &ClaudeSettingsRefreshResult{Tool: "claude", Profile: profile, DryRun: true, Changes: []ClaudeSettingsRefreshChange{}},
		guard:  guard,
	}
	for i, filename := range []string{"settings.json", ".claude.json"} {
		path := filepath.Join(canonicalDestination, filename)
		for _, source := range sources {
			if err := claudesettings.CheckPrivate(path, source.resolved); err != nil {
				return nil, err
			}
		}
		other := "settings.json"
		if i == 0 {
			other = ".claude.json"
		}
		if err := claudesettings.CheckPrivate(path, filepath.Join(canonicalDestination, other)); err != nil {
			return nil, err
		}
		captured, err := readIsolatedSourceFile(path, false, MaxSettingsDocumentBytes)
		if err != nil {
			return nil, err
		}
		// Comparing only known source paths cannot detect a hardlink to
		// another profile or raw credential. Require a private target before
		// interpreting this mixed document as the selected account's state.
		if captured.info != nil {
			if err := CheckSingleFileLink(path, captured.info); err != nil {
				return nil, err
			}
		}
		prepare := claudesettings.PrepareRefresh
		if filename == ".claude.json" {
			prepare = claudesettings.PrepareLegacyRefresh
		}
		update, err := prepare(sources[i].resolved, path, policy)
		if err != nil {
			return nil, err
		}
		if err := update.AddGuard(func() error {
			if err := guard(); err != nil {
				return err
			}
			if err := captured.unchanged(); err != nil {
				return err
			}
			// A new hardlink leaves the captured bytes and inode unchanged.
			// Recheck ownership even when the update itself is a no-op.
			if captured.info != nil {
				return CheckSingleFileLink(path, captured.info)
			}
			return nil
		}); err != nil {
			return nil, err
		}
		keys, err := update.ChangedKeys()
		if err != nil {
			return nil, err
		}
		if len(keys) > 0 {
			plan.result.Changes = append(plan.result.Changes, ClaudeSettingsRefreshChange{File: filename, Keys: keys})
		}
		plan.result.Changed = plan.result.Changed || update.Changed()
		plan.updates = append(plan.updates, update)
	}
	return plan, guard()
}

func isClaudeSettingsDocument(tool, path string) bool {
	return isClaudeUserSettings(tool, path) || (tool == "claude" && filepath.Base(path) == ".claude.json")
}

type claudeSettingsSnapshot struct {
	data    []byte
	hasAuth bool
}

func readClaudeSettingsSnapshot(path string, policy claudesettings.Policy) (claudeSettingsSnapshot, error) {
	data, err := claudesettings.Read(path)
	if err != nil {
		return claudeSettingsSnapshot{}, err
	}
	_, err = claudesettings.Identity(data, policy)
	if filepath.Base(path) == ".claude.json" {
		_, err = claudesettings.LegacyIdentity(data)
	}
	if err != nil {
		return claudeSettingsSnapshot{}, fmt.Errorf("parse Claude settings %s: %w", path, err)
	}
	hasAuth, err := ClaudeCredentialMaterial(data, filepath.Base(path))
	if err != nil {
		return claudeSettingsSnapshot{}, fmt.Errorf("parse Claude settings %s: %w", path, err)
	}
	return claudeSettingsSnapshot{data: data, hasAuth: hasAuth}, nil
}

// readClaudeSettingsForBackup classifies every Claude source, including absence,
// before Backup changes the vault. Otherwise updating an OAuth profile after
// switching it to helper/env auth would retain its obsolete OAuth snapshots.
// Mixed settings are validated before touching the keychain mirror. The mirror
// is pulled before raw credentials are captured, so keychain-only logins are
// never mistaken for an absent source and removed from an existing backup.
func readClaudeSettingsForBackup(fileSet AuthFileSet) (map[string]claudeSettingsSnapshot, error) {
	if fileSet.Tool != "claude" {
		return nil, nil
	}
	policy, err := claudeSettingsPolicy()
	if err != nil {
		return nil, err
	}
	result := make(map[string]claudeSettingsSnapshot)
	for _, spec := range fileSet.Files {
		if !isClaudeSettingsDocument(fileSet.Tool, spec.Path) {
			continue
		}
		snapshot, err := readClaudeSettingsSnapshot(spec.Path, policy)
		if err != nil {
			return nil, err
		}
		result[spec.Path] = snapshot
	}
	if err := pullClaudeKeychain(fileSet); err != nil {
		return nil, err
	}
	for _, spec := range fileSet.Files {
		filename := filepath.Base(spec.Path)
		var fields []string
		switch {
		case filename == claudeCredentialsFile || filename == "auth.json":
			// Validate the complete raw credential, not just its access token.
		case isClaudeDesktopConfig(fileSet.Tool, spec.Path):
			fields = claudeDesktopTokenKeys
		default:
			continue
		}
		data, err := readClaudeBackupSource(spec.Path, fields)
		if err != nil {
			return nil, fmt.Errorf("%w: capture Claude backup source %s: %w", ErrInvalidCredentials, spec.Path, err)
		}
		hasAuth, err := ClaudeCredentialMaterial(data, filename)
		if err != nil {
			return nil, fmt.Errorf("validate Claude backup source %s: %w", spec.Path, err)
		}
		if data != nil && !hasAuth {
			return nil, fmt.Errorf("%w: %s contains no access credential", ErrNoCredentials, spec.Path)
		}
		if fields == nil && data != nil {
			// Existing raw sources retain Backup's verbatim copy path, including
			// refreshed keychain bytes. Only their absence needs a new plan.
			continue
		}
		// A nil snapshot deliberately removes the previous vault file through
		// Backup's existing snapshot branch, rather than skipping that file.
		result[spec.Path] = claudeSettingsSnapshot{data: data, hasAuth: hasAuth}
	}
	return result, nil
}

type claudeSettingsRestore struct {
	// All planned files share one batch; hasAuth remains specific to this file
	// for Restore's required/optional-source accounting.
	update  interface{ Apply() error }
	hasAuth bool
}

// resolveLiveParent follows symlinks in the directory part of one of the
// host's live Claude paths. The user's own ~/.claude may be a symlink (GNU
// stow, a dotfiles checkout), which v0.1.22 restored through (#120). The
// private-path checks stay strict for vault profiles and still see the final
// file itself, so a symlinked credential file is still refused.
func resolveLiveParent(path string) string {
	dir, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return path
	}
	return filepath.Join(dir, filepath.Base(path))
}

// prepareClaudeSettingsRestore runs before credentials or keychain mirrors are
// changed. Both present and absent raw credentials participate in the same
// recoverable batch as mixed settings and Desktop caches. Source generations,
// including the identity used by the existing freshness guard, stay captured.
func prepareClaudeSettingsRestore(fileSet AuthFileSet, profileDir string) (map[string]claudeSettingsRestore, error) {
	return prepareClaudeSettingsRestoreIdentity(fileSet, profileDir, nil, nil)
}

func prepareClaudeSettingsRestoreIdentity(fileSet AuthFileSet, profileDir string, selected, live *switchState) (map[string]claudeSettingsRestore, error) {
	if fileSet.Tool != "claude" {
		return nil, nil
	}
	policy, err := claudeSettingsPolicy()
	if err != nil {
		return nil, err
	}
	identitySources := make(map[string][]byte)
	liveState := claudeFileSetPath(fileSet, claudeSettingsFile)
	if liveState != "" {
		// Keyed like the batch destinations, which resolve parent symlinks.
		liveState = resolveLiveParent(liveState)
	}
	identityPaths := []string{liveState, filepath.Join(profileDir, claudeSettingsFile), filepath.Join(profileDir, "meta.json"), filepath.Join(profileDir, identity.ClaudeIdentityCacheFile)}
	if credential := claudeFileSetPath(fileSet, claudeCredentialsFile); credential != "" {
		identityPaths = append(identityPaths, filepath.Join(filepath.Dir(resolveLiveParent(credential)), identity.ClaudeIdentityCacheFile))
	}
	for _, path := range identityPaths {
		if path == "" {
			continue
		}
		data, err := claudesettings.Read(path)
		if err != nil {
			return nil, fmt.Errorf("capture Claude restore identity: %w", err)
		}
		identitySources[path] = data
	}
	// The cached-proof freshness check is read-only; this view never creates
	// or modifies any vault directory.
	identityVault := NewVault(filepath.Dir(filepath.Dir(profileDir)))
	var result map[string]claudeSettingsRestore
	for _, spec := range fileSet.Files {
		filename := filepath.Base(spec.Path)
		snapshotPath := filepath.Join(profileDir, filename)
		livePath := resolveLiveParent(spec.Path)
		var plan claudeSettingsRestore
		switch {
		case isClaudeSettingsDocument(fileSet.Tool, spec.Path):
			prepare := claudesettings.PrepareRestore
			if filename == ".claude.json" {
				prepare = claudesettings.PrepareLegacyRestore
			}
			var update *claudesettings.Update
			var err error
			if filename == claudeSettingsFile && selected != nil && selected.credentialName == claudeCredentialsFile {
				update, err = claudesettings.PrepareLegacyRestoreAccount(snapshotPath, livePath, policy, claudeOAuthAccount(selected.claudeIdentity))
			} else {
				update, err = prepare(snapshotPath, livePath, policy)
			}
			if err != nil {
				return nil, fmt.Errorf("prepare Claude settings restore: %w", err)
			}
			snapshot, err := readClaudeSettingsSnapshot(snapshotPath, policy)
			if err != nil {
				return nil, err
			}
			plan = claudeSettingsRestore{update: update, hasAuth: snapshot.hasAuth}
		case filename == claudeCredentialsFile || filename == "auth.json":
			mirror := claudeRetirementMirror(fileSet, spec.Path)
			retirement, err := prepareClaudeCredentialRetirement(snapshotPath, livePath, mirror)
			if err != nil {
				return nil, fmt.Errorf("prepare Claude credential retirement: %w", err)
			}
			if retirement != nil {
				plan.update = retirement
				break
			}
			var keepLive func() bool
			if filename == claudeCredentialsFile {
				keepLive = func() bool {
					if selected != nil && live != nil {
						return live.sameAccount(*selected) && live.complete &&
							!selected.freshness.IsZero() && live.freshness.After(selected.freshness)
					}
					return identityVault.claudeLiveIsNewer(livePath, snapshotPath)
				}
			}
			replacement, err := prepareClaudeCredentialRestore(snapshotPath, livePath, identitySources, mirror, keepLive)
			if err != nil {
				return nil, fmt.Errorf("prepare Claude credential replacement: %w", err)
			}
			if selected != nil && filename == selected.credentialName && !bytes.Equal(replacement.target, selected.credential) {
				return nil, fmt.Errorf("claude snapshot changed after identity verification")
			}
			hasAuth, err := ClaudeCredentialMaterial(replacement.target, filename)
			if err != nil {
				return nil, fmt.Errorf("%w: Claude credential snapshot %s: %v", ErrInvalidCredentials, snapshotPath, err)
			}
			if !hasAuth {
				return nil, fmt.Errorf("%w: Claude credential snapshot %s contains no access credential", ErrNoCredentials, snapshotPath)
			}
			plan = claudeSettingsRestore{update: replacement, hasAuth: true}
		case isClaudeDesktopConfig(fileSet.Tool, spec.Path):
			update, err := claudesettings.PrepareFieldsRestore(snapshotPath, livePath, claudeDesktopTokenKeys)
			if err != nil {
				return nil, fmt.Errorf("prepare Claude Desktop cache restore: %w", err)
			}
			_, hasAuth, err := claudeDesktopTokenCache(snapshotPath)
			if err != nil {
				return nil, err
			}
			plan = claudeSettingsRestore{update: update, hasAuth: hasAuth}
		default:
			continue
		}
		if result == nil {
			result = make(map[string]claudeSettingsRestore)
		}
		result[spec.Path] = plan
	}
	if len(result) == 0 {
		return result, nil
	}

	// Do not scrub the outgoing account for an empty/incomplete target. Shared
	// policy alone is not an optional-only authentication artifact.
	required, optional := false, false
	var missingRequired string
	for _, spec := range fileSet.Files {
		path := filepath.Join(profileDir, filepath.Base(spec.Path))
		info, err := os.Stat(path)
		if os.IsNotExist(err) {
			if spec.Required && missingRequired == "" {
				missingRequired = path
			}
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("stat snapshot %s: %w", path, err)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("snapshot is not a regular file: %s", path)
		}
		if plan, ok := result[spec.Path]; ok && !plan.hasAuth {
			if spec.Required && missingRequired == "" {
				missingRequired = path
			}
			continue
		}
		if isClaudeDesktopConfig(fileSet.Tool, spec.Path) {
			if _, ok, err := claudeDesktopTokenCache(path); err != nil {
				return nil, err
			} else if !ok {
				continue
			}
		}
		if spec.Required {
			required = true
		} else {
			optional = true
		}
	}
	if missingRequired != "" && !(fileSet.AllowOptionalOnly && !required && optional) {
		return nil, fmt.Errorf("required backup not found: %s", missingRequired)
	}
	if !required && !optional {
		return nil, fmt.Errorf("no auth files restored for %s", fileSet.Tool)
	}
	// Restore visits plans in file-set order. Stage every participant once,
	// and publish the authoritative keychain while recovery is still possible.
	authority, err := prepareClaudeKeychainPublication(fileSet)
	if err != nil {
		return nil, err
	}
	batch := &claudeRestoreBatch{authority: authority}
	if selected != nil && selected.claudeIdentity != nil {
		credential := resolveLiveParent(claudeFileSetPath(fileSet, claudeCredentialsFile))
		cachePath := filepath.Join(filepath.Dir(credential), identity.ClaudeIdentityCacheFile)
		update, err := claudesettings.PrepareIdentityCache(filepath.Join(profileDir, claudeCredentialsFile), credential, cachePath, selected.claudeIdentity)
		if err != nil {
			return nil, fmt.Errorf("prepare Claude identity cache: %w", err)
		}
		batch.updates = append(batch.updates, update)
	}
	for _, spec := range fileSet.Files {
		plan, ok := result[spec.Path]
		if !ok {
			continue
		}
		switch update := plan.update.(type) {
		case *claudesettings.Update:
			batch.updates = append(batch.updates, update)
		case *claudeCredentialRestore:
			batch.credentials = append(batch.credentials, update)
		case *claudeCredentialRetirement:
			batch.retirements = append(batch.retirements, update)
		default:
			return nil, fmt.Errorf("unsupported Claude restore plan for %s", spec.Path)
		}
		plan.update = batch
		result[spec.Path] = plan
	}
	if selected != nil && selected.claudeIdentity != nil && !IsSystemProfile(filepath.Base(profileDir)) {
		// Recovery snapshots are immutable evidence, even when activated.
		// Persist a first-time verification with a user profile's generation so the
		// next activation and post-restart matching can remain offline. These
		// updates follow native publication preparation; all source documents
		// are still guarded until the same recoverable batch installs them.
		credential := filepath.Join(profileDir, claudeCredentialsFile)
		metadata, err := claudesettings.PrepareIdentityCache(credential, credential, filepath.Join(profileDir, "meta.json"), selected.claudeIdentity)
		if err != nil {
			return nil, fmt.Errorf("prepare saved Claude identity: %w", err)
		}
		batch.updates = append(batch.updates, metadata)
		snapshotState := filepath.Join(profileDir, claudeSettingsFile)
		stateUpdate, err := claudesettings.PrepareLegacyRestoreAccount(snapshotState, snapshotState, policy, claudeOAuthAccount(selected.claudeIdentity))
		if err != nil {
			return nil, fmt.Errorf("prepare saved Claude account state: %w", err)
		}
		batch.updates = append(batch.updates, stateUpdate)
	}
	return result, nil
}

func clearClaudeUserSettings(fileSet AuthFileSet) error {
	var updates []*claudesettings.Update
	for _, spec := range fileSet.Files {
		if !isClaudeSettingsDocument(fileSet.Tool, spec.Path) {
			continue
		}
		policy, err := claudeSettingsPolicy()
		if err != nil {
			return err
		}
		prepare := claudesettings.PrepareClear
		if filepath.Base(spec.Path) == ".claude.json" {
			prepare = claudesettings.PrepareLegacyClear
		}
		update, err := prepare(spec.Path, policy)
		if err != nil {
			return fmt.Errorf("prepare Claude settings logout: %w", err)
		}
		updates = append(updates, update)
	}
	return claudesettings.ApplyUpdates(updates)
}

// SupportsLoggedOutRecovery identifies native stores that enrollment can
// restore after a first login. The caller must still validate the snapshot.
func (s *LiveAuthSnapshot) SupportsLoggedOutRecovery() bool {
	if s == nil {
		return false
	}
	return !s.HasFiles() || s.fileSet.Tool == "claude" || (s.fileSet.Tool == "gemini" &&
		len(s.state.nativeFiles) == 1 && s.state.nativeFiles["settings.json"] != nil)
}

// ValidateLoggedOutRecovery is the read-only enrollment preflight for a
// captured installation without a login. Empty homes and eligible Claude and
// Gemini policy-only homes can be recovered this way. Incomplete raw artifacts
// and hidden alternate grants are not permission to delete the preceding state.
func (s *LiveAuthSnapshot) ValidateLoggedOutRecovery() error {
	if s == nil {
		return fmt.Errorf("preceding native authentication snapshot is unavailable")
	}
	if err := s.checkSelection(s.fileSet); err != nil {
		return err
	}
	if err := s.Validate(); err == nil {
		return fmt.Errorf("logged-out recovery requires a preceding installation without credentials")
	} else if !errors.Is(err, ErrNoCredentials) {
		return fmt.Errorf("preceding native authentication cannot be safely recovered: %w", err)
	}
	if len(s.state.keychainCredentials) != 0 {
		return fmt.Errorf("logged-out recovery cannot discard a preceding keychain item")
	}
	if s.fileSet.Tool == "gemini" {
		// Vertex can be logged in using ADC outside our managed files. Its
		// ErrNoCredentials means we cannot capture it, not that it is logged out.
		if s.state.authMethod == "vertex-ai" {
			return fmt.Errorf("the selected Vertex AI login uses credentials outside the Gemini file set")
		}
		if !s.SupportsLoggedOutRecovery() {
			return fmt.Errorf("Gemini logged-out recovery requires an empty or settings-only installation")
		}
		return checkGeminiEnrollmentFiles(s.fileSet)
	}
	if s.fileSet.Tool != "claude" {
		if s.HasFiles() {
			return fmt.Errorf("logged-out recovery cannot restore existing %s configuration", s.fileSet.Tool)
		}
		return nil
	}
	policy, err := claudeSettingsPolicy()
	if err != nil {
		return err
	}
	policy.Mode = "shared"
	for _, spec := range s.fileSet.Files {
		name := filepath.Base(spec.Path)
		data, present := s.state.files[name]
		if !present {
			continue
		}
		if !isClaudeSettingsDocument("claude", spec.Path) && !isClaudeDesktopConfig("claude", spec.Path) {
			return fmt.Errorf("logged-out recovery cannot discard preceding %s; reconcile incomplete native authentication before enrollment", name)
		}
		hasAuth, err := ClaudeCredentialMaterial(data, name)
		if err != nil {
			return fmt.Errorf("validate preceding %s: %w", name, err)
		}
		if hasAuth {
			return fmt.Errorf("preceding %s contains an alternate credential", name)
		}
		if !isClaudeSettingsDocument("claude", spec.Path) {
			continue // Desktop preferences are preserved by the canonical scrub.
		}
		// Legacy state can carry helpers/environment as well as its native
		// token fields; inspecting only its primary format would miss them.
		hasAuth, err = ClaudeCredentialMaterial(data, "settings.json")
		if err != nil {
			return fmt.Errorf("validate preceding %s account settings: %w", name, err)
		}
		if hasAuth {
			return fmt.Errorf("preceding %s contains an alternate credential or helper", name)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(data, &fields); err != nil {
			return fmt.Errorf("validate preceding %s: %w", name, err)
		}
		if helper, err := nonemptyCredentialString(fields, "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper"); err != nil {
			return fmt.Errorf("validate preceding %s helpers: %w", name, err)
		} else if helper {
			return fmt.Errorf("preceding %s contains an authentication helper", name)
		}
		merge := claudesettings.Merge
		if name == ".claude.json" {
			merge = claudesettings.MergeLegacy
		}
		if _, err := merge(data, data, policy); err != nil {
			return fmt.Errorf("validate preceding %s policy: %w", name, err)
		}
	}
	return nil
}

// RestoreLoggedOutAuth restores an eligible credentialless predecessor after
// enrollment. The caller must hold Vault.WithMutationLock and join the native
// child before capturing expected. A changed generation is refused. Claude's
// prior account-scoped policy is merged with current shared policy before the
// normal raw-file/Desktop/keychain clear. Settings use their existing recovery
// batch; later clear failures may leave partial native state, as in logout.
// Native clients do not take the lock: these are optimistic edit checks, not
// a transaction across settings, credential files and external keychains.
func RestoreLoggedOutAuth(fileSet AuthFileSet, previous, expected *LiveAuthSnapshot) error {
	if err := previous.ValidateLoggedOutRecovery(); err != nil {
		return err
	}
	if err := previous.checkSelection(fileSet); err != nil {
		return err
	}
	if expected == nil {
		return fmt.Errorf("native authentication snapshot is unavailable")
	}
	if fileSet.Tool == "gemini" {
		// Restore the actual bytes of the preceding policy and the absence of
		// a token, even when the login child rewrote settings or produced a
		// partial grant. The guard also rejects later native replacements.
		return publishGuardedSwitch(fileSet, expected, previous, func() error {
			return checkGeminiEnrollmentFiles(fileSet)
		})
	}
	if err := expected.CheckUnchanged(fileSet); err != nil {
		return err
	}
	if fileSet.Tool == "claude" {
		policy, err := claudeSettingsPolicy()
		if err != nil {
			return err
		}
		var updates []*claudesettings.Update
		for _, spec := range fileSet.Files {
			if !isClaudeSettingsDocument(fileSet.Tool, spec.Path) {
				continue
			}
			name := filepath.Base(spec.Path)
			update, err := claudesettings.PrepareLoggedOutRecovery(spec.Path,
				expected.state.nativeFiles[name], previous.state.nativeFiles[name], policy)
			if err != nil {
				return fmt.Errorf("prepare logged-out Claude policy recovery: %w", err)
			}
			updates = append(updates, update)
		}
		if err := expected.CheckUnchanged(fileSet); err != nil {
			return err
		}
		if err := claudesettings.ApplyUpdates(updates); err != nil {
			return err
		}
	}
	return clearAuthFilesAfterSettings(fileSet)
}

// Recovery publishes regular files by rename. A native login can write
// through a shared link, whose target is not recovered by replacing the link.
func checkGeminiEnrollmentFiles(fileSet AuthFileSet) error {
	for _, spec := range fileSet.Files {
		info, err := os.Lstat(spec.Path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if err := CheckSingleFileLink(spec.Path, info); err != nil {
			return fmt.Errorf("Gemini enrollment recovery: %w", err)
		}
	}
	return nil
}

func hasClaudeUserSettingsAuth(path string) bool {
	policy, err := claudeSettingsPolicy()
	if err != nil {
		return false
	}
	snapshot, err := readClaudeSettingsSnapshot(path, policy)
	return err == nil && snapshot.hasAuth
}
