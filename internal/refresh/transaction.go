package refresh

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/codexconfig"
	caamdb "github.com/Dicklesworthstone/coding_agent_account_manager/internal/db"
	profilepkg "github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
)

// RefreshOption supplies the isolated profile store used by the caller.
type RefreshOption func(*refreshOptions)

type refreshOptions struct {
	profiles *profilepkg.Store
	// activity receives refresh outcomes; nil uses the default database.
	activity caamdb.EventLogger
}

// WithActivityLog records refresh outcomes in the given log instead of the
// default activity database.
func WithActivityLog(log caamdb.EventLogger) RefreshOption {
	return func(options *refreshOptions) { options.activity = log }
}

// recordActivity appends a refresh outcome to the activity log so history
// and usage reports show refreshes and their failures. Best-effort: the log
// must never fail or delay a refresh beyond opening the database.
func (o refreshOptions) recordActivity(event caamdb.Event) {
	if o.activity != nil {
		_ = o.activity.Log(event)
		return
	}
	db, err := caamdb.Open()
	if err != nil {
		return
	}
	defer db.Close()
	_ = db.Log(event)
}

func clearCredentialExpiry(auth map[string]interface{}) {
	for _, field := range []string{"expires_at", "expiresAt", "expiry", "expires_in", "expiresIn"} {
		delete(auth, field)
	}
}

func WithProfileStore(store *profilepkg.Store) RefreshOption {
	return func(options *refreshOptions) { options.profiles = store }
}

// credentialSnapshot binds a request and its publication to one file generation.
// The logical path is retained to detect changed symlinks; publication follows
// the originally selected regular file instead of replacing an adoption link.
type credentialSnapshot struct {
	path, canonical string
	data            []byte
	info            os.FileInfo
	// Refresh publication must still target the selected auth method. For
	// Gemini the selector lives in a sibling settings file, not this token file.
	provider string
	// Native Codex destinations may switch backends without touching auth.json.
	// The saved grant in the vault has no native store selection.
	nativeCodex bool
	// A matching isolated token does not authorize writes after its account
	// registration, authentication mode, or owning directory has changed.
	registrationCheck func() error
}

func readCredentialSnapshot(path string) (*credentialSnapshot, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	canonical, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(canonical)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("credential source is not a regular file")
	}
	f, err := os.Open(canonical)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return nil, ErrCredentialChanged
	}
	links, err := refreshFileLinkCount(f, opened)
	if err != nil || links > 1 {
		return nil, fmt.Errorf("credential source must be a private regular file")
	}
	const maxCredentialSize = 4 * 1024 * 1024
	data, err := io.ReadAll(io.LimitReader(f, maxCredentialSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxCredentialSize {
		return nil, fmt.Errorf("credential source exceeds size limit")
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(data, &object) != nil || object == nil {
		return nil, fmt.Errorf("credential source must contain a JSON object")
	}
	return &credentialSnapshot{path: abs, canonical: canonical, data: data, info: opened}, nil
}

func (s *credentialSnapshot) unchanged() error {
	if s.registrationCheck != nil && s.registrationCheck() != nil {
		return ErrCredentialChanged
	}
	if s.nativeCodex && codexconfig.CheckFileStore(filepath.Dir(s.path)) != nil {
		return ErrCredentialChanged
	}
	current, err := readCredentialSnapshot(s.path)
	if err != nil || current.canonical != s.canonical || !os.SameFile(current.info, s.info) ||
		current.info.Mode() != s.info.Mode() || !bytes.Equal(current.data, s.data) {
		return ErrCredentialChanged
	}
	if s.provider != "" {
		return checkRefreshSource(s.provider, filepath.Dir(s.path), s)
	}
	return nil
}

// publish stages exactly the checked snapshot's successor. It never rereads a
// replacement login as the base document, and checks again after fsync. Native
// writers do not share CAAM's lock; these checks detect intervening changes,
// rather than claiming a filesystem-wide transaction with arbitrary writers.
func (s *credentialSnapshot) publish(data []byte) error {
	if err := s.unchanged(); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(s.canonical), ".caam-refresh-*")
	if err != nil {
		return err
	}
	temp := f.Name()
	defer os.Remove(temp)
	if err := f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := s.unchanged(); err != nil {
		return err
	}
	return os.Rename(temp, s.canonical)
}

var errRefreshLockBusy = errors.New("credential refresh already in progress")

func acquireRefreshLocks(ctx context.Context, source *credentialSnapshot, deliveries []refreshDelivery) (func(), error) {
	sources := []*credentialSnapshot{source}
	for _, delivery := range deliveries {
		sources = append(sources, delivery.source)
	}
	// A destination can itself be another invocation's source. A stable order
	// avoids holding A while waiting for B as that invocation waits for A.
	sort.Slice(sources, func(i, j int) bool { return sources[i].canonical < sources[j].canonical })
	var held []func()
	release := func() {
		for i := len(held) - 1; i >= 0; i-- {
			held[i]()
		}
	}
	for _, snapshot := range sources {
		unlock, err := acquireRefreshLock(ctx, snapshot)
		if err != nil {
			release()
			return nil, err
		}
		held = append(held, unlock)
	}
	return release, nil
}

func acquireRefreshLock(ctx context.Context, source *credentialSnapshot) (func(), error) {
	lock, err := acquireRefreshPathLock(ctx, source.canonical+".caam-refresh.lock")
	if err != nil {
		return nil, err
	}
	return lock.release, nil
}

type heldRefreshLock struct {
	file        *os.File
	path        string
	parent      string
	parentInfo  os.FileInfo
	fileInfo    os.FileInfo
	releaseOnce sync.Once
}

func acquireRefreshPathLock(ctx context.Context, path string) (_ *heldRefreshLock, resultErr error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	parentInfo, err := os.Stat(parent)
	if err != nil || !parentInfo.IsDir() {
		return nil, fmt.Errorf("refresh lock directory is unavailable")
	}
	before, err := os.Lstat(path)
	if err == nil && !before.Mode().IsRegular() {
		return nil, fmt.Errorf("refresh lock is not a regular file")
	} else if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	lock := &heldRefreshLock{file: f, path: path, parent: parent, parentInfo: parentInfo}
	defer func() {
		if resultErr != nil {
			lock.release()
		}
	}()
	lock.fileInfo, err = f.Stat()
	if err != nil || (before != nil && !os.SameFile(before, lock.fileInfo)) {
		return nil, fmt.Errorf("refresh lock changed while opening")
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := lock.unchanged(); err != nil {
			return nil, err
		}
		if err := tryRefreshLock(f); err == nil {
			if err := lock.unchanged(); err != nil {
				return nil, err
			}
			return lock, nil
		} else if !errors.Is(err, errRefreshLockBusy) {
			return nil, err
		}
		timer := time.NewTimer(20 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

func (lock *heldRefreshLock) unchanged() error {
	parent, err := filepath.EvalSymlinks(filepath.Dir(lock.path))
	if err != nil || parent != lock.parent {
		return fmt.Errorf("refresh lock directory changed")
	}
	parentInfo, err := os.Stat(parent)
	if err != nil || !os.SameFile(parentInfo, lock.parentInfo) {
		return fmt.Errorf("refresh lock directory changed")
	}
	current, err := os.Lstat(lock.path)
	opened, openedErr := lock.file.Stat()
	if err != nil || openedErr != nil || !current.Mode().IsRegular() ||
		!os.SameFile(lock.fileInfo, current) || !os.SameFile(lock.fileInfo, opened) {
		return fmt.Errorf("refresh lock changed")
	}
	links, err := refreshFileLinkCount(lock.file, opened)
	if err != nil || links != 1 {
		return fmt.Errorf("refresh lock must be a private regular file")
	}
	return nil
}

func (lock *heldRefreshLock) release() {
	lock.releaseOnce.Do(func() {
		_ = unlockRefreshFile(lock.file)
		_ = lock.file.Close()
	})
}

const spentRefreshReceipt = "{\"version\":1,\"consumed\":true}\n"

// A nonsecret, persistent receipt fences a selected renewal token once CAAM
// has observed its replacement. The digest groups copied grants even when
// their access tokens, JSON layout, or profile names differ. It does not prove
// ownership or authorize delivery; credentialGeneration is stricter.
func refreshGrantDigest(provider string, data []byte) (string, error) {
	var renewal map[string]string
	switch provider {
	case "codex":
		token, err := codexRefreshToken(data)
		if err != nil {
			return "", err
		}
		renewal = map[string]string{"provider": provider, "client_id": CodexClientID, "refresh_token": token}
	case "gemini":
		adc, err := parseADC(data)
		if err != nil {
			return "", err
		}
		// Client-secret changes do not create a new renewal token. They
		// remain an exact-delivery exclusion in credentialGeneration, but
		// must not evade serialization or a consumed-token receipt.
		renewal = map[string]string{"provider": provider, "client_id": adc.ClientID, "refresh_token": adc.RefreshToken}
	default:
		return "", fmt.Errorf("unsupported refresh provider")
	}
	encoded, _ := json.Marshal(renewal)
	digest := sha256.Sum256(encoded)
	return fmt.Sprintf("%x", digest), nil
}

func refreshGrantLockPath(vault *authfile.Vault, provider string, data []byte) (string, error) {
	digest, err := refreshGrantDigest(provider, data)
	if err != nil {
		return "", err
	}
	parent, err := filepath.EvalSymlinks(filepath.Join(vault.BasePath(), provider))
	if err != nil {
		return "", err
	}
	// A regular file, rather than another profile directory, keeps the receipt
	// out of vault inventories, backup candidates, transfer, and discovery.
	return filepath.Join(parent, ".caam-refresh-"+digest+".lock"), nil
}

func readSpentRefreshReceipt(file *os.File) (bool, error) {
	data, err := io.ReadAll(io.NewSectionReader(file, 0, int64(len(spentRefreshReceipt)+1)))
	if err != nil {
		return false, fmt.Errorf("read refresh receipt: %w", err)
	}
	if len(data) == 0 {
		return false, nil
	}
	if string(data) != spentRefreshReceipt {
		return false, fmt.Errorf("refresh receipt is invalid; refusing an uncertain renewal token")
	}
	return true, nil
}

func (lock *heldRefreshLock) markRefreshSpent() error {
	if err := lock.unchanged(); err != nil {
		return err
	}
	if _, err := lock.file.WriteAt([]byte(spentRefreshReceipt), 0); err != nil {
		return fmt.Errorf("record consumed refresh token: %w", err)
	}
	if err := lock.file.Sync(); err != nil {
		return fmt.Errorf("flush consumed-token receipt: %w", err)
	}
	directory, err := os.Open(lock.parent)
	if err != nil {
		return fmt.Errorf("open consumed-token receipt directory: %w", err)
	}
	defer directory.Close()
	opened, err := directory.Stat()
	if err != nil || !os.SameFile(opened, lock.parentInfo) {
		return fmt.Errorf("consumed-token receipt directory changed")
	}
	// A freshly created lock inode is also the durable receipt. Sync its
	// directory entry; platforms/filesystems that cannot do so report a
	// delivery warning while the accepted successor is still published.
	if err := directory.Sync(); err != nil {
		return fmt.Errorf("flush consumed-token receipt directory: %w", err)
	}
	return lock.unchanged()
}

// Preflight reads existing receipts without creating files or waiting on a
// running exchange. RefreshProfile repeats this under the actual grant lock.
func checkSpentRefresh(vault *authfile.Vault, provider, profile string, data []byte) error {
	path, err := refreshGrantLockPath(vault, provider, data)
	if err != nil {
		return err
	}
	before, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !before.Mode().IsRegular() {
		return fmt.Errorf("refresh receipt is not a private regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	opened, err := file.Stat()
	current, statErr := os.Lstat(path)
	if err != nil || statErr != nil || !current.Mode().IsRegular() || !os.SameFile(before, opened) || !os.SameFile(opened, current) {
		return fmt.Errorf("refresh receipt changed while opening")
	}
	links, err := refreshFileLinkCount(file, opened)
	if err != nil || links != 1 {
		return fmt.Errorf("refresh receipt must be a private regular file")
	}
	spent, err := readSpentRefreshReceipt(file)
	if err != nil {
		return err
	}
	if spent {
		return &SpentCredentialError{Provider: provider, Profile: profile}
	}
	return nil
}

// credentialGeneration ignores unrelated configuration and JSON formatting,
// but includes both access and renewal tokens: a shared refresh token alone
// does not prove that an access token has not since rotated.
func credentialGeneration(provider string, data []byte) []byte {
	var raw map[string]json.RawMessage
	if json.Unmarshal(data, &raw) != nil {
		return nil
	}
	selected := make(map[string]string)
	switch provider {
	case "codex":
		credential, err := authfile.ParseCodexCredential(data)
		if err != nil || credential.Mode != "oauth" {
			return nil
		}
		if tokens, ok := raw["tokens"]; ok && strings.TrimSpace(string(tokens)) != "null" {
			var nested map[string]json.RawMessage
			if json.Unmarshal(tokens, &nested) != nil {
				return nil
			}
			raw = nested
		}
		selected["access_token"], selected["refresh_token"] = credential.AccessToken, credential.RefreshToken
		selected["account_id"], selected["subject"] = credential.AccountID, credential.Subject
	case "gemini":
		adc, err := parseADC(data)
		if err != nil {
			return nil
		}
		selected["access_token"] = refreshAlias(raw, "access_token", "accessToken", "token")
		selected["refresh_token"] = adc.RefreshToken
		selected["client_id"], selected["client_secret"] = adc.ClientID, adc.ClientSecret
		selected["account_id"] = refreshAlias(raw, "account_id", "accountId")
	default:
		return nil
	}
	selected["id_token"] = refreshAlias(raw, "id_token", "idToken")
	encoded, _ := json.Marshal(selected)
	return encoded
}

// Call only after provider-specific structural validation has rejected
// conflicting aliases. Empty/null optional fields have no selected value.
func refreshAlias(fields map[string]json.RawMessage, keys ...string) string {
	for _, key := range keys {
		var value string
		if json.Unmarshal(fields[key], &value) == nil && strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

type refreshDelivery struct {
	source *credentialSnapshot
	label  string
	// Only accepted publication to a named vault account records a health
	// verdict or synchronization task. Native and isolated copies have none.
	vaultProfile string
}

var errRefreshSessionActive = errors.New("a matching isolated profile is in use")

type refreshProfileOwner struct {
	profile           *profilepkg.Profile
	registrationCheck func() error
	ownershipCheck    func() error
}

func (owner *refreshProfileOwner) unchanged() error {
	if err := owner.registrationCheck(); err != nil {
		return err
	}
	if owner.ownershipCheck != nil {
		return owner.ownershipCheck()
	}
	if _, err := os.Lstat(owner.profile.LockPath()); !os.IsNotExist(err) {
		return errRefreshSessionActive
	}
	return nil
}

func withRefreshProfileOwners(ctx context.Context, store *profilepkg.Store, owners []*refreshProfileOwner, operation func() error) error {
	sort.Slice(owners, func(i, j int) bool { return owners[i].profile.Name < owners[j].profile.Name })
	var reserve func(int) error
	reserve = func(index int) error {
		if index == len(owners) {
			return operation()
		}
		owner := owners[index]
		if err := owner.unchanged(); err != nil {
			return fmt.Errorf("%w: matching isolated profile %s is no longer available", ErrCredentialChanged, owner.profile.Name)
		}
		entered := false
		err := store.WithStoppedProfile(ctx, owner.profile.Provider, owner.profile.Name, func(locked *profilepkg.Profile, check func() error) error {
			entered = true
			if err := owner.registrationCheck(); err != nil || locked.AuthMode != "oauth" {
				return ErrCredentialChanged
			}
			owner.ownershipCheck = check
			defer func() { owner.ownershipCheck = nil }()
			return reserve(index + 1)
		})
		if err != nil && !entered {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("%w: could not reserve matching isolated profile %s: %v", ErrCredentialChanged, owner.profile.Name, err)
		}
		return err
	}
	return reserve(0)
}

func addRefreshRegistrationCheck(snapshot *credentialSnapshot, check func() error) {
	if check == nil {
		return
	}
	previous := snapshot.registrationCheck
	snapshot.registrationCheck = func() error {
		if previous != nil {
			if err := previous(); err != nil {
				return err
			}
		}
		return check()
	}
}

func captureRefreshDeliveries(provider, name string, vault *authfile.Vault, source *credentialSnapshot, options refreshOptions) ([]refreshDelivery, []*refreshProfileOwner, error) {
	var candidates []refreshDelivery
	var owners []*refreshProfileOwner
	var ownershipErr error
	generation := credentialGeneration(provider, source.data)
	add := func(path, label, vaultProfile string, owner *refreshProfileOwner) {
		var checkRegistration func() error
		if owner != nil {
			checkRegistration = owner.unchanged
		}
		if provider == "codex" && vaultProfile == "" {
			if err := codexconfig.CheckFileStore(filepath.Dir(path)); err != nil {
				return
			}
		}
		target, err := readCredentialSnapshot(path)
		if err != nil {
			return
		}
		if len(generation) == 0 || !bytes.Equal(generation, credentialGeneration(provider, target.data)) {
			return
		}
		target.provider = provider
		target.nativeCodex = provider == "codex" && vaultProfile == ""
		target.registrationCheck = checkRegistration
		if checkRegistration != nil && errors.Is(checkRegistration(), errRefreshSessionActive) {
			ownershipErr = &UnsupportedError{Provider: provider, Reason: label + " holds the same credential in an active session; let the native client renew it or finish that session before CAAM refresh"}
			return
		}
		if err := target.unchanged(); err != nil {
			return
		}
		if owner != nil {
			owners = append(owners, owner)
		}
		if target.canonical == source.canonical || os.SameFile(target.info, source.info) {
			addRefreshRegistrationCheck(source, checkRegistration)
			return
		}
		for i := range candidates {
			if os.SameFile(candidates[i].source.info, target.info) {
				addRefreshRegistrationCheck(candidates[i].source, checkRegistration)
				return
			}
		}
		candidates = append(candidates, refreshDelivery{source: target, label: label, vaultProfile: vaultProfile})
	}
	names, err := vault.ListCandidates(provider)
	if err != nil {
		return nil, nil, fmt.Errorf("list matching saved credentials: %w", err)
	}
	for _, candidate := range names {
		if candidate == name {
			continue
		}
		if path, err := refreshSourcePath(provider, vault.ProfilePath(provider, candidate)); err == nil {
			add(path, "vault/"+candidate, candidate, nil)
		}
	}
	if files, ok := authfile.GetAuthFileSet(provider); ok {
		for _, spec := range files.Files {
			if provider == "codex" && filepath.Base(spec.Path) == "auth.json" {
				add(spec.Path, "active", "", nil)
			} else if provider == "gemini" && filepath.Base(spec.Path) == "settings.json" {
				if _, selected, err := readGeminiADC(filepath.Dir(spec.Path)); err == nil {
					add(selected, "active", "", nil)
				}
			}
		}
	}
	if options.profiles != nil {
		profiles, err := options.profiles.List(provider)
		if err != nil {
			return nil, nil, fmt.Errorf("list matching isolated credentials: %w", err)
		}
		for _, listed := range profiles {
			if listed.Name != name && !authfile.IsAutoSelectableProfile(listed.Name) {
				continue
			}
			prof, checkRegistration, err := options.profiles.LoadRegistration(provider, listed.Name)
			if err != nil || prof.AuthMode != "oauth" {
				continue
			}
			owner := &refreshProfileOwner{profile: prof, registrationCheck: checkRegistration}
			label := "isolated/" + prof.Name
			switch provider {
			case "codex":
				add(filepath.Join(prof.CodexHomePath(), "auth.json"), label, "", owner)
			case "gemini":
				if _, selected, err := readGeminiADC(filepath.Join(prof.HomePath(), ".gemini")); err == nil {
					add(selected, label, "", owner)
				}
			}
		}
	}
	if ownershipErr != nil {
		return nil, nil, ownershipErr
	}
	return candidates, owners, nil
}
