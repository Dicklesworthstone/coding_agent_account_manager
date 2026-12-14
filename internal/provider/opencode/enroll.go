package opencode

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/fsutil"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
)

// CaptureNewProfile enrolls a single native OpenCode selection. Store.Import
// owns the unpublished directory and rejects an occupied name. No credential
// is removed from OpenCode on failure, since logout can revoke a shared grant.
func CaptureNewProfile(ctx context.Context, store *profile.Store, vault *authfile.Vault, integration, name string) (Account, error) {
	var result Account
	err := vault.WithMutationLockContext(ctx, func() error {
		_, err := store.Import(ctx, "opencode", name, "", false, func(p *profile.Profile) error {
			native, err := NativeAccounts()
			if err != nil {
				return err
			}
			source, err := native.inspect(ctx, integration)
			if err != nil {
				return fmt.Errorf("inspect native selection: %w", err)
			}
			selected, ok := source.byID[source.active]
			if !ok || !selected.portable() {
				return errors.New("select a stored OpenCode API key or OAuth login before capture")
			}
			method := selected.Value["type"].(string)
			isolated, _, err := stagingAccounts(ctx, p)
			if err != nil {
				return err
			}
			expected := AccountSelection{SourceID: selected.ID}
			if _, err := TransferIfCurrent(ctx, native, isolated, integration, expected); err != nil {
				return err
			}
			guardEnrollment(ctx, p, isolated, native, selected)
			result = Account{Integration: integration, ID: selected.ID, Method: method, Active: true}
			return nil
		})
		return err
	})
	if err != nil {
		return Account{}, enrollmentError(err)
	}
	return result, nil
}

func enrollmentError(err error) error {
	// The general import API suggests --force. Enrollment never replaces.
	if msg, found := strings.CutSuffix(err.Error(), " (use --force to overwrite)"); found {
		return errors.New(msg + ", choose a new profile name")
	}
	return err
}

// The store rewrites p.BasePath for profile.json before invoking publication
// guards. Keep the CLI bound to the original unpublished home.
func stagingAccounts(ctx context.Context, p *profile.Profile) (*Accounts, os.FileInfo, error) {
	home := p.HomePath()
	owned, err := os.Lstat(home)
	if err != nil || !owned.IsDir() {
		return nil, nil, errors.New("missing OpenCode staging directory")
	}
	a, err := ProfileAccounts(ctx, p, func() error {
		current, err := os.Lstat(home)
		if err != nil || !os.SameFile(owned, current) {
			return errors.New("OpenCode staging directory changed")
		}
		return ctx.Err()
	})
	return a, owned, err
}

func guardEnrollment(ctx context.Context, p *profile.Profile, isolated, native *Accounts, selected credential) {
	p.AuthMode = string(provider.AuthModeOAuth)
	if selected.Value["type"] == "key" {
		p.AuthMode = string(provider.AuthModeAPIKey)
	}
	p.GuardImportSource(func() error {
		staged, err := isolated.inspect(ctx, selected.Integration)
		if err != nil {
			return err
		}
		if len(staged.byID) != 1 || staged.active != selected.ID || !staged.matches(selected) {
			return errors.New("isolated OpenCode selection changed during enrollment")
		}
		if native != nil {
			current, err := native.inspect(ctx, selected.Integration)
			if err != nil {
				return err
			}
			if current.active != selected.ID || !current.matches(selected) {
				return errors.New("native OpenCode selection changed during enrollment")
			}
		}
		if err := isolated.check(); err != nil {
			return err
		}
		return checkEnrollmentDatabase(isolated.home)
	})
}

// Enrollment starts with an empty private database. When Native is nil the
// host database is never opened, including for the first account on a host.
type Enrollment struct {
	Name, Integration, Description string
	Tags                           []string
	Native                         *Accounts
	Before                         []Account
}

// Enroll signs in and publishes the isolated profile before optional host
// activation. A nonempty account on error means the new profile survived
// an activation failure and can be used without repeating the browser flow.
func (e Enrollment) Enroll(ctx context.Context, store *profile.Store, vault *authfile.Vault, in io.Reader, out, diagnostics io.Writer) (Account, error) {
	var added Account
	var home os.FileInfo
	imported, err := store.Import(ctx, "opencode", e.Name, "", false, func(p *profile.Profile) error {
		p.Description = strings.TrimSpace(e.Description)
		for _, tag := range e.Tags {
			if err := p.AddTag(tag); err != nil {
				return err
			}
		}
		isolated, owned, err := stagingAccounts(ctx, p)
		if err != nil {
			return err
		}
		home = owned
		added, err = isolated.Login(ctx, e.Integration, in, out, diagnostics)
		if err != nil {
			return err
		}
		source, err := isolated.inspect(ctx, added.Integration)
		if err != nil {
			return err
		}
		selected := source.byID[added.ID]
		if !added.Active || source.active != added.ID || !selected.portable() {
			return errors.New("new profile did not select the newly added stored login")
		}
		guardEnrollment(ctx, p, isolated, nil, selected)
		return nil
	})
	if err != nil {
		return Account{}, enrollmentError(err)
	}
	if e.Native == nil {
		return added, nil
	}
	expected := AccountSelection{SourceID: added.ID}
	for _, row := range e.Before {
		if row.Integration == added.Integration && row.Active {
			expected.DestinationID = row.ID
		}
	}
	err = store.WithStoppedProfile(ctx, "opencode", e.Name, func(p *profile.Profile, check func() error) error {
		isolated, err := ProfileAccounts(ctx, p, func() error {
			if err := check(); err != nil {
				return err
			}
			current, err := os.Lstat(p.HomePath())
			if err != nil || !os.SameFile(home, current) || !p.CreatedAt.Equal(imported.Profile.CreatedAt) {
				return ErrSelectionChanged
			}
			return nil
		})
		if err != nil {
			return err
		}
		return vault.WithMutationLockContext(ctx, func() error {
			_, err := TransferIfCurrent(ctx, isolated, e.Native, added.Integration, expected)
			return err
		})
	})
	return added, err
}

// CloneResult describes the accounts published in a new, independent database.
// BackupPath retains a complete previous profile when --force was requested.
type CloneResult struct {
	Profile    *profile.Profile
	BackupPath string
	Accounts   int
}

// CloneProfile copies stored V2 accounts through the native API. Copying the
// profile's SQLite files or service registration can produce a torn database
// or reconnect the clone to the source's still-running background service.
// The new database contains only verified credentials and their selections;
// process state, sessions and service configuration stay with the source.
func CloneProfile(ctx context.Context, store *profile.Store, sourceName, targetName string, opts profile.CloneOptions) (*CloneResult, error) {
	if !opts.WithAuth {
		return nil, errors.New("native OpenCode cloning requires --with-auth")
	}
	if strings.TrimSpace(sourceName) == strings.TrimSpace(targetName) {
		return nil, errors.New("source and target profile names cannot be the same")
	}
	var result *CloneResult
	err := store.WithStoppedProfile(ctx, "opencode", sourceName, func(source *profile.Profile, checkSource func() error) error {
		if err := checkPersistentDatabase(source.HomePath(), true); err != nil {
			return fmt.Errorf("OpenCode native cloning requires an existing private database: %w", err)
		}
		from, err := ProfileAccounts(ctx, source, checkSource)
		if err != nil {
			return err
		}
		captured, err := from.portableInventory(ctx)
		if err != nil {
			return fmt.Errorf("inspect OpenCode clone source: %w", err)
		}
		if len(captured) == 0 {
			return errors.New("OpenCode source has no stored accounts to clone")
		}
		credentials := inventoryCredentials(captured)
		payload, err := json.Marshal(credentials)
		if err != nil || len(payload) > 2<<20 {
			return errors.New("OpenCode clone account inventory is too large or invalid")
		}
		unchangedSource := func() error {
			current, err := from.portableInventory(ctx)
			if err != nil {
				return err
			}
			if !reflect.DeepEqual(current, captured) {
				return ErrSelectionChanged
			}
			return checkSource()
		}
		published, err := store.Import(ctx, "opencode", targetName, source.AuthMode, opts.Force, func(target *profile.Profile) error {
			target.BrowserCommand = source.BrowserCommand
			target.BrowserProfileDir = source.BrowserProfileDir
			target.BrowserProfileName = source.BrowserProfileName
			target.Tags = append([]string(nil), source.Tags...)
			target.Description = opts.Description
			if target.Description == "" {
				target.Description = fmt.Sprintf("Cloned from %s", source.Name)
			}
			for key, value := range source.Metadata {
				target.Metadata[key] = value
			}

			return restoreInventory(ctx, target, captured, payload, unchangedSource)
		})
		if err != nil {
			return err
		}
		result = &CloneResult{Profile: published.Profile, BackupPath: published.BackupPath, Accounts: len(credentials)}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// portableInventory includes every stored account, including inactive accounts.
// Environment-only integrations are not saved credentials. Shared identities
// and external commands cannot be cloned independently and fail before import.
func (a *Accounts) portableInventory(ctx context.Context) (map[string]selection, error) {
	rows, err := a.List(ctx)
	if err != nil {
		return nil, err
	}
	integrations := make(map[string]bool)
	for _, row := range rows {
		if row.ID != "" {
			integrations[row.Integration] = true
		}
	}
	result := make(map[string]selection, len(integrations))
	for integration := range integrations {
		selected, err := a.inspect(ctx, integration)
		if err != nil {
			return nil, err
		}
		for _, account := range selected.byID {
			if !account.portable() {
				return nil, errors.New("OpenCode transfer requires stored API keys or OAuth logins; external accounts cannot be copied")
			}
		}
		result[integration] = selected
	}
	current, err := a.List(ctx)
	if err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(rows, current) {
		return nil, ErrSelectionChanged
	}
	return result, nil
}

func inventoryCredentials(captured map[string]selection) []credential {
	integrations := make([]string, 0, len(captured))
	for integration := range captured {
		integrations = append(integrations, integration)
	}
	sort.Strings(integrations)
	var credentials []credential
	for _, integration := range integrations {
		ids := make([]string, 0, len(captured[integration].byID))
		for id := range captured[integration].byID {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			credentials = append(credentials, captured[integration].byID[id])
		}
	}
	return credentials
}

// restoreInventory is shared by cloning and portable restores. Import alone
// does not preserve the selected ID, so every integration is checked and its
// original selection restored before the unpublished profile can be registered.
func restoreInventory(ctx context.Context, target *profile.Profile, captured map[string]selection, payload []byte, checkSource func() error) error {
	to, _, err := stagingAccounts(ctx, target)
	if err != nil {
		return err
	}
	existing, err := to.List(ctx)
	if err != nil {
		return err
	}
	for _, account := range existing {
		if account.ID != "" {
			return errors.New("OpenCode restore destination already contains accounts")
		}
	}
	if err := checkSource(); err != nil {
		return err
	}
	if _, err := to.run(ctx, payload, "import"); err != nil {
		return err
	}
	for _, account := range inventoryCredentials(captured) {
		if !*account.Active {
			continue
		}
		current, err := to.inspect(ctx, account.Integration)
		if err != nil {
			return err
		}
		if current.active != account.ID {
			if err := to.SwitchIfCurrent(ctx, account.Integration, account.ID, current.active); err != nil {
				return err
			}
		}
	}
	verify := func() error {
		current, err := to.portableInventory(ctx)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(current, captured) {
			return errors.New("OpenCode did not restore the exact stored accounts and selections")
		}
		if err := checkSource(); err != nil {
			return err
		}
		return checkEnrollmentDatabase(to.home)
	}
	target.GuardImportSource(verify)
	return verify()
}

const (
	accountBackupFormat   = "caam-opencode-accounts"
	accountBackupMaxPlain = 2 << 20
	accountBackupMaxFile  = 4 << 20
)

// The portable format contains credentials, never database pages, service
// registrations, executable configuration, cached identities or machine paths.
type accountBackup struct {
	Format      string       `json:"format"`
	Version     int          `json:"version"`
	Description string       `json:"description,omitempty"`
	Tags        []string     `json:"tags,omitempty"`
	Accounts    []credential `json:"accounts"`
}

func decodeAccountBackup(data []byte) (*accountBackup, map[string]selection, error) {
	invalid := errors.New("invalid or unsupported OpenCode account backup")
	if len(data) == 0 || len(data) > accountBackupMaxPlain || !validAccountJSON(data) {
		return nil, nil, invalid
	}
	var saved accountBackup
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	d.DisallowUnknownFields()
	if d.Decode(&saved) != nil || saved.Format != accountBackupFormat || saved.Version != 1 ||
		len(saved.Accounts) == 0 || len(saved.Accounts) > 1024 || len(saved.Tags) > profile.MaxTagCount {
		return nil, nil, invalid
	}
	tags := make(map[string]bool)
	for _, tag := range saved.Tags {
		if profile.ValidateTag(tag) != nil || tags[tag] {
			return nil, nil, invalid
		}
		tags[tag] = true
	}
	captured := make(map[string]selection)
	ids := make(map[string]bool)
	for _, c := range saved.Accounts {
		if !accountID.MatchString(c.ID) || !accountID.MatchString(c.Integration) || ids[c.ID] ||
			c.Label == nil || c.Active == nil || !c.portable() {
			return nil, nil, invalid
		}
		ids[c.ID] = true
		selected := captured[c.Integration]
		if selected.byID == nil {
			selected.byID = make(map[string]credential)
		}
		selected.byID[c.ID] = c
		if *c.Active {
			if selected.active != "" {
				return nil, nil, invalid
			}
			selected.active = c.ID
		}
		captured[c.Integration] = selected
	}
	for _, selected := range captured {
		if selected.active == "" {
			return nil, nil, invalid
		}
	}
	return &saved, captured, nil
}

// ExportProfile writes a complete native-account backup to an unused explicit
// path. encode may encrypt the bounded JSON before publication; it receives
// reusable credentials and must never log them. Nil preserves plaintext JSON.
// No source database, service state or native selection is modified by CAAM.
func ExportProfile(ctx context.Context, store *profile.Store, name, output string, encode func([]byte) ([]byte, error)) (int, error) {
	path, checkLocation, err := accountBackupLocation(store, output)
	if err != nil {
		return 0, err
	}
	if _, err := os.Lstat(path); err == nil {
		return 0, errors.New("OpenCode backup output already exists; choose a new file")
	} else if !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	count := 0
	err = store.WithStoppedProfile(ctx, "opencode", name, func(source *profile.Profile, checkSource func() error) error {
		if err := checkPersistentDatabase(source.HomePath(), true); err != nil {
			return err
		}
		from, err := ProfileAccounts(ctx, source, checkSource)
		if err != nil {
			return err
		}
		captured, err := from.portableInventory(ctx)
		if err != nil {
			return err
		}
		accounts := inventoryCredentials(captured)
		data, err := json.Marshal(accountBackup{
			Format: accountBackupFormat, Version: 1, Description: source.Description,
			Tags: source.Tags, Accounts: accounts,
		})
		if err != nil {
			return errors.New("could not prepare OpenCode account backup")
		}
		if _, _, err := decodeAccountBackup(data); err != nil {
			return err
		}
		if encode != nil {
			data, err = encode(data)
			if err != nil {
				return err
			}
		}
		if len(data) == 0 || len(data) > accountBackupMaxFile {
			return errors.New("encoded OpenCode backup exceeds the 4 MiB limit or is empty")
		}
		check := func() error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := checkLocation(); err != nil {
				return err
			}
			current, err := from.portableInventory(ctx)
			if err != nil {
				return err
			}
			if !reflect.DeepEqual(current, captured) {
				return ErrSelectionChanged
			}
			return checkSource()
		}
		if err := publishAccountBackup(path, data, checkLocation, check); err != nil {
			return err
		}
		count = len(accounts)
		return nil
	})
	return count, err
}

// ImportProfile restores every account and selection into a fresh private
// database. The entire backup is checked before any native CLI is started.
// decode may decrypt a captured bounded file and must not log its contents.
// A forced replacement retains the complete previous profile in BackupPath.
func ImportProfile(ctx context.Context, store *profile.Store, name, input string, force bool, decode func([]byte) ([]byte, error)) (*CloneResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	path, checkLocation, err := accountBackupLocation(store, input)
	if err != nil {
		return nil, err
	}
	data, checkFile, err := authfile.CaptureIsolatedFile(path, accountBackupMaxFile)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, errors.New("OpenCode account backup is missing or empty")
	}
	if decode != nil {
		data, err = decode(data)
		if err != nil {
			return nil, err
		}
	}
	saved, captured, err := decodeAccountBackup(data)
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(inventoryCredentials(captured))
	if err != nil || len(payload) > accountBackupMaxPlain {
		return nil, errors.New("OpenCode backup account inventory is too large or invalid")
	}
	checkSource := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := checkLocation(); err != nil {
			return err
		}
		return checkFile()
	}
	if err := checkSource(); err != nil {
		return nil, err
	}
	mode := string(provider.AuthModeAPIKey)
	for _, account := range saved.Accounts {
		if account.Value["type"] == "oauth" {
			mode = string(provider.AuthModeOAuth)
		}
	}
	published, err := store.Import(ctx, "opencode", name, mode, force, func(target *profile.Profile) error {
		target.Description = saved.Description
		target.Tags = append([]string(nil), saved.Tags...)
		return restoreInventory(ctx, target, captured, payload, checkSource)
	})
	if err != nil {
		return nil, err
	}
	return &CloneResult{Profile: published.Profile, BackupPath: published.BackupPath, Accounts: len(saved.Accounts)}, nil
}

// Keep a user-selected file's resolved parent chain stable for the entire
// operation. Parent symlinks are allowed only while they keep the same target;
// the credential file itself is never followed through a symlink.
func accountBackupLocation(store *profile.Store, path string) (string, func() error, error) {
	if store == nil || strings.TrimSpace(store.BasePath()) == "" || strings.TrimSpace(path) == "" || path == "-" {
		return "", nil, errors.New("OpenCode account backup requires a profile store and an explicit file path")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", nil, err
	}
	logicalParent := filepath.Dir(abs)
	parent, err := filepath.EvalSymlinks(logicalParent)
	if err != nil {
		return "", nil, fmt.Errorf("resolve backup directory: %w", err)
	}
	resolved := filepath.Join(parent, filepath.Base(abs))
	base, err := filepath.EvalSymlinks(store.BasePath())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", nil, err
	}
	if err == nil {
		base, err = filepath.Abs(base)
		if err != nil {
			return "", nil, err
		}
		if strings.EqualFold(filepath.VolumeName(base), filepath.VolumeName(resolved)) {
			rel, err := filepath.Rel(base, resolved)
			if err != nil {
				return "", nil, err
			}
			if rel == "." || rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
				return "", nil, errors.New("OpenCode backup file must be outside the profile store")
			}
		}
	}
	dirs := make(map[string]os.FileInfo)
	for dir := parent; ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() {
			return "", nil, errors.New("OpenCode backup parent must be an existing directory")
		}
		dirs[dir] = info
		if filepath.Dir(dir) == dir {
			break
		}
	}
	check := func() error {
		current, err := filepath.EvalSymlinks(logicalParent)
		if err != nil || current != parent {
			return errors.New("OpenCode backup directory changed")
		}
		for dir, original := range dirs {
			info, err := os.Lstat(dir)
			if err != nil || !info.IsDir() || !os.SameFile(original, info) {
				return errors.New("OpenCode backup directory changed")
			}
		}
		return nil
	}
	return resolved, check, check()
}

func publishAccountBackup(path string, data []byte, checkLocation, checkSource func() error) error {
	if err := checkLocation(); err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".caam-opencode-backup-")
	if err != nil {
		return err
	}
	owned, err := temp.Stat()
	if err != nil {
		temp.Close()
		return err
	}
	defer func() {
		if current, err := os.Lstat(temp.Name()); err == nil && os.SameFile(owned, current) && checkLocation() == nil {
			_ = os.Remove(temp.Name())
		}
	}()
	_, writeErr := temp.Write(data)
	if writeErr == nil {
		writeErr = temp.Sync()
	}
	if err := errors.Join(writeErr, temp.Close()); err != nil {
		return err
	}
	if err := checkSource(); err != nil {
		return err
	}
	current, err := os.Lstat(temp.Name())
	if err != nil || !os.SameFile(owned, current) || !current.Mode().IsRegular() ||
		runtime.GOOS != "windows" && current.Mode().Perm() != 0600 || authfile.CheckSingleFileLink(temp.Name(), current) != nil {
		return errors.New("prepared OpenCode backup file changed")
	}
	prepared, _, err := authfile.CaptureIsolatedFile(temp.Name(), accountBackupMaxFile)
	if err != nil || !bytes.Equal(prepared, data) {
		return errors.New("prepared OpenCode backup contents changed")
	}
	if err := checkLocation(); err != nil {
		return err
	}
	if err := fsutil.RenameNoReplace(temp.Name(), path); err != nil {
		return fmt.Errorf("publish OpenCode account backup without replacing an existing file: %w", err)
	}
	// Windows does not support syncing a directory handle; the file itself
	// has already been synced on every platform before publication.
	if runtime.GOOS != "windows" {
		dir, err := os.Open(filepath.Dir(path))
		if err == nil {
			err = errors.Join(dir.Sync(), dir.Close())
		}
		if err != nil {
			return fmt.Errorf("OpenCode backup published at %s but directory sync failed: %w", path, err)
		}
	}
	return nil
}

// A successful export alone cannot prove that the selection will move with
// the profile. Require a persistent channel database inside the verified home.
func checkEnrollmentDatabase(home string) error {
	return checkPersistentDatabase(home, false)
}

func checkPersistentDatabase(home string, allowLegacy bool) error {
	files, err := os.ReadDir(filepath.Join(home, ".local", "share", "opencode"))
	if err != nil {
		return errors.New("missing isolated OpenCode data directory")
	}
	found := false
	for _, file := range files {
		name := file.Name()
		if name == "auth.json" && !allowLegacy {
			return errors.New("unexpected legacy OpenCode login in new profile")
		}
		if name == "opencode.db" || strings.HasPrefix(name, "opencode-") && strings.HasSuffix(name, ".db") {
			info, err := file.Info()
			if found || err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
				return errors.New("invalid or ambiguous isolated OpenCode database")
			}
			found = true
		}
	}
	if !found {
		return errors.New("OpenCode did not persist an isolated database")
	}
	return nil
}
