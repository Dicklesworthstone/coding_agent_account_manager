// Package daemon backup provides automatic vault backup scheduling.
package daemon

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/bundle"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	caamdb "github.com/Dicklesworthstone/coding_agent_account_manager/internal/db"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/fsutil"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/project"
	syncstate "github.com/Dicklesworthstone/coding_agent_account_manager/internal/sync"
)

// BackupState tracks the state of automatic backups.
type BackupState struct {
	// LastBackup is when the last automatic backup was created.
	LastBackup time.Time `json:"last_backup,omitempty"`

	// LastBackupPath is the path to the last backup created.
	LastBackupPath string `json:"last_backup_path,omitempty"`

	// BackupCount is the total number of backups created.
	BackupCount int64 `json:"backup_count"`

	// LastError is the last error encountered during backup.
	LastError string `json:"last_error,omitempty"`

	// LastErrorTime is when the last error occurred.
	LastErrorTime time.Time `json:"last_error_time,omitempty"`

	// OwnedBackups records archives successfully published by this scheduler.
	// Legacy archives without a record are never eligible for retention.
	OwnedBackups []BackupRecord `json:"owned_backups,omitempty"`
}

// BackupRecord binds automatic-backup ownership to exact, verified file bytes.
type BackupRecord struct {
	Path           string    `json:"path"`
	CreatedAt      time.Time `json:"created_at"`
	Size           int64     `json:"size"`
	SHA256         string    `json:"sha256"`
	Encrypted      bool      `json:"encrypted,omitempty"`
	MetadataSize   int64     `json:"metadata_size,omitempty"`
	MetadataSHA256 string    `json:"metadata_sha256,omitempty"`
}

const automaticBackupPrefix = "caam_auto_backup_"
const automaticBackupTimeFormat = "20060102T150405.000000000Z"
const encryptedBackupFilename = automaticBackupPrefix + "bundle.enc.zip"

// BackupScheduler manages automatic backup scheduling.
type BackupScheduler struct {
	config *config.BackupConfig
	vault  string // Path to the vault to backup
	state  BackupState
	mu     sync.RWMutex // Protects state
	// Serialize creation and retention so concurrent calls cannot prune the
	// recovery copy while another backup is still being prepared.
	operationMu sync.Mutex
	logger      interface {
		Printf(format string, v ...interface{})
		Println(v ...interface{})
	}
}

// NewBackupScheduler creates a new backup scheduler.
func NewBackupScheduler(cfg *config.BackupConfig, vaultPath string, logger interface {
	Printf(format string, v ...interface{})
	Println(v ...interface{})
}) *BackupScheduler {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	return &BackupScheduler{
		config: cfg,
		vault:  vaultPath,
		logger: logger,
	}
}

// BackupStatus summarizes scheduled backups for display outside the daemon.
type BackupStatus struct {
	Enabled         bool          `json:"enabled"`
	Interval        time.Duration `json:"-"`
	IntervalText    string        `json:"interval"`
	IntervalSeconds int64         `json:"interval_seconds"`
	KeepLast        int           `json:"keep_last"`
	Location        string        `json:"location"`
	Encrypted       bool          `json:"encrypted"`
	PasswordEnv     string        `json:"password_env,omitempty"`
	LastBackup      time.Time     `json:"last_backup,omitzero"`
	LastBackupPath  string        `json:"last_backup_path,omitempty"`
	BackupCount     int64         `json:"backup_count"`
	NextBackup      time.Time     `json:"next_backup,omitzero"`
	LastError       string        `json:"last_error,omitempty"`
	LastErrorTime   time.Time     `json:"last_error_time,omitzero"`
}

// formatBackupInterval renders whole days or hours compactly ("7d", "12h").
func formatBackupInterval(d time.Duration) string {
	switch {
	case d >= 24*time.Hour && d%(24*time.Hour) == 0:
		return fmt.Sprintf("%dd", d/(24*time.Hour))
	case d >= time.Hour && d%time.Hour == 0:
		return fmt.Sprintf("%dh", d/time.Hour)
	default:
		return d.String()
	}
}

// ReadBackupStatus reports the backup schedule from cfg and the state the
// daemon persisted, without needing a running daemon.
func ReadBackupStatus(cfg config.BackupConfig) (BackupStatus, error) {
	s := NewBackupScheduler(&cfg, "", nil)
	err := s.LoadState()
	state := s.GetState()
	status := BackupStatus{
		Enabled:         cfg.IsEnabled(),
		Interval:        cfg.GetInterval(),
		IntervalText:    formatBackupInterval(cfg.GetInterval()),
		IntervalSeconds: int64(cfg.GetInterval() / time.Second),
		KeepLast:        cfg.GetKeepLast(),
		Location:        cfg.GetLocation(),
		Encrypted:       cfg.Encrypt,
		PasswordEnv:     cfg.PasswordEnv,
		LastBackup:      state.LastBackup,
		LastBackupPath:  state.LastBackupPath,
		BackupCount:     state.BackupCount,
		LastError:       state.LastError,
		LastErrorTime:   state.LastErrorTime,
	}
	if status.Enabled {
		status.NextBackup = s.NextBackupTime()
	}
	return status, err
}

// LoadState loads the backup state from disk.
func (s *BackupScheduler) LoadState() error {
	statePath := s.statePath()
	data, err := os.ReadFile(statePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // No state file yet, start fresh
		}
		return fmt.Errorf("read backup state: %w", err)
	}

	var state BackupState
	if err := json.Unmarshal(data, &state); err != nil {
		return fmt.Errorf("parse backup state: %w", err)
	}
	s.mu.Lock()
	s.state = state
	s.mu.Unlock()

	return nil
}

// SaveState persists the backup state to disk.
func (s *BackupScheduler) SaveState() error {
	statePath := s.statePath()

	// Ensure directory exists
	if err := os.MkdirAll(filepath.Dir(statePath), 0700); err != nil {
		return fmt.Errorf("create backup state dir: %w", err)
	}

	s.mu.RLock()
	data, err := json.MarshalIndent(s.state, "", "  ")
	s.mu.RUnlock()
	if err != nil {
		return fmt.Errorf("marshal backup state: %w", err)
	}

	// Atomic write
	f, err := os.CreateTemp(filepath.Dir(statePath), ".backup_state_*")
	if err != nil {
		return fmt.Errorf("create temp backup state file: %w", err)
	}
	tmpPath := f.Name()
	defer os.Remove(tmpPath)

	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmpPath)
		return fmt.Errorf("write temp backup state file: %w", err)
	}

	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmpPath)
		return fmt.Errorf("sync temp backup state file: %w", err)
	}

	if err := f.Close(); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("close temp backup state file: %w", err)
	}

	if err := os.Rename(tmpPath, statePath); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("rename backup state file: %w", err)
	}

	return syncBackupDirectory(filepath.Dir(statePath))
}

// statePath returns the path to the state file.
func (s *BackupScheduler) statePath() string {
	return filepath.Join(config.DefaultDataPath(), "backup_state.json")
}

// ShouldBackup returns true if a backup should be created now.
func (s *BackupScheduler) ShouldBackup() bool {
	if !s.config.IsEnabled() {
		return false
	}

	s.mu.RLock()
	lastBackup := s.state.LastBackup
	s.mu.RUnlock()

	// No previous backup - should create one
	if lastBackup.IsZero() {
		return true
	}

	// Check if interval has elapsed
	elapsed := time.Since(lastBackup)
	return elapsed >= s.config.GetInterval()
}

// NextBackupTime returns when the next backup is scheduled.
// Returns zero time if backups are disabled.
func (s *BackupScheduler) NextBackupTime() time.Time {
	if !s.config.IsEnabled() {
		return time.Time{}
	}

	s.mu.RLock()
	lastBackup := s.state.LastBackup
	s.mu.RUnlock()

	if lastBackup.IsZero() {
		return time.Now() // Immediately
	}

	return lastBackup.Add(s.config.GetInterval())
}

// TimeUntilNextBackup returns the duration until the next backup.
// Returns 0 if a backup should happen now.
// Returns -1 if backups are disabled.
func (s *BackupScheduler) TimeUntilNextBackup() time.Duration {
	if !s.config.IsEnabled() {
		return -1
	}

	next := s.NextBackupTime()
	if next.IsZero() {
		return 0
	}

	remaining := time.Until(next)
	if remaining < 0 {
		return 0
	}
	return remaining
}

// CreateBackup creates a new backup if needed.
// Returns the backup path if created, empty string if not needed.
func (s *BackupScheduler) CreateBackup() (string, error) {
	s.operationMu.Lock()
	defer s.operationMu.Unlock()

	if !s.ShouldBackup() {
		return "", nil
	}
	backupConfig := *s.config
	password, err := backupConfig.EncryptionPassword()
	if err != nil {
		s.recordError(err)
		return "", err
	}

	location := backupConfig.GetLocation()

	// Ensure backup directory exists
	if err := os.MkdirAll(location, 0700); err != nil {
		s.recordError(fmt.Errorf("create backup dir: %w", err))
		return "", fmt.Errorf("create backup dir: %w", err)
	}
	location, err = filepath.EvalSymlinks(location)
	if err == nil {
		location, err = filepath.Abs(location)
	}
	if err != nil {
		s.recordError(fmt.Errorf("resolve backup dir: %w", err))
		return "", fmt.Errorf("resolve backup dir: %w", err)
	}

	// The exporter retains its ordinary manual-export naming and overwrite
	// semantics only inside this private directory. Nothing in the user's
	// backup directory can be replaced by export or failed assembly.
	staging, err := os.MkdirTemp(location, ".caam-auto-backup-*")
	if err != nil {
		s.recordError(fmt.Errorf("create backup staging dir: %w", err))
		return "", fmt.Errorf("create backup staging dir: %w", err)
	}
	defer os.RemoveAll(staging)

	// Create the backup using the bundle package
	exporter := &bundle.VaultExporter{
		VaultPath:    s.vault,
		DataPath:     config.DefaultDataPath(),
		ConfigPath:   config.ConfigPath(),
		ProjectsPath: project.DefaultPath(),
		HealthPath:   health.DefaultHealthPath(),
		DatabasePath: caamdb.DefaultPath(),
		SyncPath:     syncstate.SyncDataDir(),
	}

	opts := bundle.DefaultExportOptions()
	opts.OutputDir = staging
	opts.IncludeConfig = true
	opts.IncludeProjects = true
	opts.IncludeHealth = true
	opts.IncludeDatabase = true
	opts.IncludeSyncConfig = true
	opts.Encrypt = backupConfig.Encrypt
	opts.Password = password

	result, err := exporter.Export(opts)
	if err != nil {
		s.recordError(fmt.Errorf("create backup: %w", err))
		return "", fmt.Errorf("create backup: %w", err)
	}

	checksum, err := bundle.ComputeFileChecksum(result.OutputPath, bundle.AlgorithmSHA256)
	if err != nil {
		s.recordError(fmt.Errorf("checksum backup: %w", err))
		return "", fmt.Errorf("checksum backup: %w", err)
	}
	created := time.Now().UTC()
	record := BackupRecord{Path: result.OutputPath, CreatedAt: created, Size: result.CompressedSize, SHA256: checksum, Encrypted: opts.Encrypt}
	if opts.Encrypt {
		metadata, metaErr := os.Stat(result.OutputPath + ".meta")
		if metaErr == nil {
			record.MetadataSize = metadata.Size()
			record.MetadataSHA256, metaErr = bundle.ComputeFileChecksum(result.OutputPath+".meta", bundle.AlgorithmSHA256)
		}
		if metaErr != nil {
			s.recordError(fmt.Errorf("checksum backup metadata: %w", metaErr))
			return "", fmt.Errorf("checksum backup metadata: %w", metaErr)
		}
	}
	prepared := verifiedBackup{record: record}
	prepared.info, err = verifyBackupArtifact(record.Path, record.Size, record.SHA256)
	if err == nil && record.Encrypted {
		prepared.meta, err = verifyBackupArtifact(record.Path+".meta", record.MetadataSize, record.MetadataSHA256)
	}
	if err != nil {
		s.recordError(fmt.Errorf("capture prepared backup: %w", err))
		return "", fmt.Errorf("capture prepared backup: %w", err)
	}
	// Authenticate the exact captured bytes before publication; recovery must
	// succeed without modifying any real destination. File identities and
	// digests stay bound through publication, including the required sidecar.
	if err := verifyBackupRecovery(result.OutputPath, staging, password); err != nil {
		s.recordError(fmt.Errorf("verify backup: %w", err))
		return "", fmt.Errorf("verify backup: %w", err)
	}
	if err := prepared.checkArtifacts(); err != nil {
		s.recordError(fmt.Errorf("prepared backup changed: %w", err))
		return "", fmt.Errorf("prepared backup changed: %w", err)
	}
	var backupPath string
	if opts.Encrypt {
		backupPath, err = publishEncryptedScheduledBackup(result.OutputPath, location, created, rand.Reader)
	} else {
		backupPath, err = publishScheduledBackup(result.OutputPath, location, created, rand.Reader)
	}
	if err != nil {
		s.recordError(fmt.Errorf("publish backup: %w", err))
		return backupPath, fmt.Errorf("publish backup: %w", err)
	}
	record.Path = backupPath
	prepared.record = record
	if record.Encrypted {
		prepared.dir, err = inspectEncryptedBackupDirectory(backupPath)
	}
	if err == nil {
		err = prepared.checkUnchanged()
	}
	if err != nil {
		s.recordError(fmt.Errorf("published backup changed: %w", err))
		return backupPath, fmt.Errorf("published backup changed: %w", err)
	}

	// Update state
	s.mu.Lock()
	previous := s.state
	s.state.LastBackup = created
	s.state.LastBackupPath = backupPath
	s.state.BackupCount++
	s.state.LastError = ""
	s.state.LastErrorTime = time.Time{}
	s.state.OwnedBackups = append(s.state.OwnedBackups, record)
	s.mu.Unlock()

	if err := s.SaveState(); err != nil {
		// Keep the published archive, but never prune after a failed ownership
		// commit. A lost state file leaves extra archives, not missing recovery.
		s.mu.Lock()
		s.state = previous
		s.mu.Unlock()
		s.recordError(fmt.Errorf("save backup ownership: %w", err))
		return backupPath, fmt.Errorf("save backup ownership: %w", err)
	}

	s.logger.Printf("Created automatic backup: %s", backupPath)

	// Rotate old backups
	if err := s.rotateBackups(password); err != nil {
		s.recordError(fmt.Errorf("rotate backups: %w", err))
		s.logger.Printf("Warning: failed to rotate backups: %v", err)
	}

	return backupPath, nil
}

// Publish ciphertext and its required decryption metadata together. A private
// directory rename is the publication boundary: observers can never discover
// a completed archive whose sidecar has not landed. Keep the ordinary bundle
// filename inside it so existing import commands need no new archive format.
func publishEncryptedScheduledBackup(stagedPath, location string, created time.Time, entropy io.Reader) (string, error) {
	prepared, err := os.MkdirTemp(location, ".caam-auto-encrypted-*")
	if err != nil {
		return "", err
	}
	owned, err := os.Lstat(prepared)
	if err != nil {
		return "", err
	}
	if !owned.IsDir() {
		return "", errors.New("encrypted backup staging directory changed")
	}
	cleanup := true
	defer func() {
		if !cleanup {
			return
		}
		current, err := os.Lstat(prepared)
		if err == nil && current.IsDir() && os.SameFile(owned, current) {
			_ = os.RemoveAll(prepared)
		}
	}()
	for _, suffix := range []string{"", ".meta"} {
		if err := os.Link(stagedPath+suffix, filepath.Join(prepared, encryptedBackupFilename)+suffix); err != nil {
			return "", fmt.Errorf("prepare encrypted backup: %w", err)
		}
	}
	if err := syncBackupDirectory(prepared); err != nil {
		return "", err
	}
	for attempt := 0; attempt < 16; attempt++ {
		var id [16]byte
		if _, err := io.ReadFull(entropy, id[:]); err != nil {
			return "", fmt.Errorf("generate backup name: %w", err)
		}
		current, err := os.Lstat(prepared)
		if err != nil || !current.IsDir() || !os.SameFile(owned, current) {
			return "", errors.New("encrypted backup staging directory changed")
		}
		name := automaticBackupPrefix + created.UTC().Format(automaticBackupTimeFormat) + "_" + hex.EncodeToString(id[:])
		destination := filepath.Join(location, name)
		if err := fsutil.RenameNoReplace(prepared, destination); err != nil {
			if os.IsExist(err) {
				continue
			}
			return "", err
		}
		cleanup = false // The old temporary name no longer belongs to this operation.
		path := filepath.Join(destination, encryptedBackupFilename)
		if err := syncBackupDirectory(location); err != nil {
			// The whole pair stays recoverable, but an unacknowledged publication
			// must not gain ownership or authorize retention of older backups.
			return path, err
		}
		return path, nil
	}
	return "", errors.New("cannot reserve an unused encrypted backup name")
}

// publishScheduledBackup atomically creates a new name for a completed archive.
// A hard link is an exclusive publication operation: unlike Rename, it cannot
// replace an existing file, directory, or symlink. Staging is on the destination
// filesystem; unsupported filesystems fail closed without pruning old backups.
func publishScheduledBackup(stagedPath, location string, created time.Time, entropy io.Reader) (string, error) {
	for attempt := 0; attempt < 16; attempt++ {
		var id [16]byte
		if _, err := io.ReadFull(entropy, id[:]); err != nil {
			return "", fmt.Errorf("generate backup name: %w", err)
		}
		name := automaticBackupPrefix + created.UTC().Format(automaticBackupTimeFormat) + "_" + hex.EncodeToString(id[:]) + ".zip"
		path := filepath.Join(location, name)
		if err := os.Link(stagedPath, path); err != nil {
			if os.IsExist(err) {
				continue
			}
			return "", err
		}
		if err := syncBackupDirectory(location); err != nil {
			// This complete but unrecorded file is deliberately left untouched.
			return "", fmt.Errorf("sync published backup: %w", err)
		}
		return path, nil
	}
	return "", fmt.Errorf("could not allocate an unused automatic backup name")
}

func syncBackupDirectory(path string) error {
	// Windows does not support Sync on directory handles. The completed
	// archive and state files have already been synced before publication.
	if runtime.GOOS == "windows" {
		return nil
	}
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func verifyBackupRecovery(path, staging, password string) error {
	_, err := (&bundle.VaultImporter{BundlePath: path}).Import(&bundle.ImportOptions{
		DryRun:       true,
		Password:     password,
		Mode:         bundle.ImportModeReplace,
		VaultPath:    filepath.Join(staging, "verify", "vault"),
		ConfigPath:   filepath.Join(staging, "verify", "config.json"),
		ProjectsPath: filepath.Join(staging, "verify", "projects.json"),
		HealthPath:   filepath.Join(staging, "verify", "health.json"),
		DatabasePath: filepath.Join(staging, "verify", "caam.db"),
		SyncPath:     filepath.Join(staging, "verify", "sync"),
	})
	return err
}

// recordError records an error in the backup state.
func (s *BackupScheduler) recordError(err error) {
	s.mu.Lock()
	s.state.LastError = err.Error()
	s.state.LastErrorTime = time.Now()
	s.mu.Unlock()
	if saveErr := s.SaveState(); saveErr != nil {
		s.logger.Printf("Warning: failed to save backup state: %v", saveErr)
	}
}

// RotateBackups removes only unchanged, recorded automatic backups. Archives
// without trustworthy ownership records do not count toward keep_last.
func (s *BackupScheduler) RotateBackups() error {
	s.operationMu.Lock()
	defer s.operationMu.Unlock()
	password, err := s.config.EncryptionPassword()
	if err != nil {
		return err
	}
	return s.rotateBackups(password)
}

func (s *BackupScheduler) rotateBackups(password string) error {
	keepLast := s.config.GetKeepLast()
	backups, err := s.verifiedBackups(password)
	if err != nil {
		return err
	}
	if len(backups) <= keepLast {
		return nil
	}

	removed := make(map[string]bool)
	var failures []error
	for i := len(backups) - 1; i >= keepLast; i-- {
		backup := backups[i]
		if err := backup.checkUnchanged(); err != nil {
			// A missing or replaced path is no longer ours to remove.
			continue
		}
		for _, retained := range backups[:keepLast] {
			if err := retained.checkUnchanged(); err != nil {
				return errors.Join(append(failures, fmt.Errorf("retained recovery backup changed; stopping retention: %w", err))...)
			}
		}
		if err := backup.checkGeneration(); err != nil {
			continue
		}
		if err := os.Remove(backup.record.Path); err != nil {
			failures = append(failures, fmt.Errorf("remove %s: %w", filepath.Base(backup.record.Path), err))
			continue
		}
		if backup.record.Encrypted {
			if err := os.Remove(backup.record.Path + ".meta"); err != nil {
				failures = append(failures, fmt.Errorf("remove backup metadata: %w", err))
				continue
			}
			// Remove only the now-empty owned directory, never a recursively
			// traversed path that could contain an independently added file.
			if err := os.Remove(filepath.Dir(backup.record.Path)); err != nil {
				failures = append(failures, fmt.Errorf("remove backup directory: %w", err))
			}
		}
		removed[backup.record.Path] = true
		s.logger.Printf("Deleted old automatic backup: %s", filepath.Base(backup.record.Path))
	}

	if len(removed) > 0 {
		s.mu.Lock()
		retained := make([]BackupRecord, 0, len(s.state.OwnedBackups))
		for _, record := range s.state.OwnedBackups {
			if !removed[record.Path] {
				retained = append(retained, record)
			}
		}
		s.state.OwnedBackups = retained
		s.mu.Unlock()
		if err := s.SaveState(); err != nil {
			failures = append(failures, fmt.Errorf("save retained backups: %w", err))
		}
	}
	return errors.Join(failures...)
}

// GetState returns a copy of the current backup state.
func (s *BackupScheduler) GetState() BackupState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	state := s.state
	state.OwnedBackups = append([]BackupRecord(nil), s.state.OwnedBackups...)
	return state
}

// ListBackups returns verified automatic backups owned by this scheduler.
// Legacy and manual archives remain on disk but are outside retention.
func (s *BackupScheduler) ListBackups() ([]BackupInfo, error) {
	password, err := s.config.EncryptionPassword()
	if err != nil {
		return nil, err
	}
	verified, err := s.verifiedBackups(password)
	if err != nil {
		return nil, err
	}
	backups := make([]BackupInfo, 0, len(verified))
	for _, backup := range verified {
		backups = append(backups, BackupInfo{
			Name:      filepath.Base(backup.record.Path),
			Path:      backup.record.Path,
			Size:      backup.record.Size,
			CreatedAt: backup.record.CreatedAt,
			Encrypted: backup.record.Encrypted,
		})
	}
	return backups, nil
}

type verifiedBackup struct {
	record BackupRecord
	info   os.FileInfo
	meta   os.FileInfo
	dir    os.FileInfo
}

func (s *BackupScheduler) verifiedBackups(password string) ([]verifiedBackup, error) {
	location, err := filepath.EvalSymlinks(s.config.GetLocation())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("resolve backup directory: %w", err)
	}
	location, err = filepath.Abs(location)
	if err != nil {
		return nil, err
	}

	records := s.GetState().OwnedBackups
	counts := make(map[string]int, len(records))
	for _, record := range records {
		counts[record.Path]++
	}
	var backups []verifiedBackup
	// Records are appended only after successful publication. Use that durable
	// order even when clock resolution produces ties or the clock moves back.
	for index := len(records) - 1; index >= 0; index-- {
		record := records[index]
		// Duplicate or conflicting ownership records are ambiguous.
		if counts[record.Path] != 1 || !validBackupRecord(record, location) {
			continue
		}
		backup, err := verifyBackupRecord(record, password)
		if err != nil {
			s.logger.Printf("Preserving unverified automatic backup %s: %v", filepath.Base(record.Path), err)
			continue
		}
		backups = append(backups, backup)
	}

	return backups, nil
}

func validBackupRecord(record BackupRecord, location string) bool {
	if !filepath.IsAbs(record.Path) || filepath.Clean(record.Path) != record.Path || record.Size <= 0 || record.CreatedAt.IsZero() {
		return false
	}
	name := filepath.Base(record.Path)
	if record.Encrypted {
		if name != encryptedBackupFilename || filepath.Dir(filepath.Dir(record.Path)) != location || record.MetadataSize <= 0 || record.MetadataSize > 16<<10 {
			return false
		}
		checksum, err := hex.DecodeString(record.MetadataSHA256)
		if err != nil || len(checksum) != sha256.Size {
			return false
		}
		name = filepath.Base(filepath.Dir(record.Path))
	} else {
		if filepath.Dir(record.Path) != location || !strings.HasSuffix(name, ".zip") || record.MetadataSize != 0 || record.MetadataSHA256 != "" {
			return false
		}
		name = strings.TrimSuffix(name, ".zip")
	}
	if !strings.HasPrefix(name, automaticBackupPrefix) {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(name, automaticBackupPrefix), "_")
	if len(parts) != 2 || len(parts[1]) != 32 {
		return false
	}
	created, err := time.Parse(automaticBackupTimeFormat, parts[0])
	if err != nil || !created.Equal(record.CreatedAt) {
		return false
	}
	if _, err := hex.DecodeString(parts[1]); err != nil {
		return false
	}
	checksum, err := hex.DecodeString(record.SHA256)
	return err == nil && len(checksum) == sha256.Size
}

func verifyBackupRecord(record BackupRecord, password string) (verifiedBackup, error) {
	backup := verifiedBackup{record: record}
	var err error
	if record.Encrypted {
		if password == "" {
			return backup, errors.New("encrypted archive requires its original password")
		}
		backup.dir, err = inspectEncryptedBackupDirectory(record.Path)
		if err != nil {
			return backup, err
		}
		backup.meta, err = verifyBackupArtifact(record.Path+".meta", record.MetadataSize, record.MetadataSHA256)
		if err != nil {
			return backup, fmt.Errorf("encryption metadata: %w", err)
		}
	}
	backup.info, err = verifyBackupArtifact(record.Path, record.Size, record.SHA256)
	if err != nil {
		return backup, err
	}
	staging, err := os.MkdirTemp("", "caam-backup-verify-*")
	if err != nil {
		return backup, err
	}
	defer os.RemoveAll(staging)
	if err := verifyBackupRecovery(record.Path, staging, password); err != nil {
		return backup, fmt.Errorf("archive is not recoverable: %w", err)
	}
	if err := backup.checkUnchanged(); err != nil {
		return backup, err
	}
	return backup, nil
}

// Refuse redirected or extended pair directories. Retention never owns files
// that an operator placed alongside an automatic encrypted backup.
func inspectEncryptedBackupDirectory(path string) (os.FileInfo, error) {
	dir := filepath.Dir(path)
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errors.New("encrypted backup directory changed")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	if len(entries) != 2 || entries[0].Name() != encryptedBackupFilename || entries[1].Name() != encryptedBackupFilename+".meta" {
		return nil, errors.New("encrypted backup directory contains unexpected files")
	}
	after, err := os.Lstat(dir)
	if err != nil || !after.IsDir() || !os.SameFile(info, after) {
		return nil, errors.New("encrypted backup directory changed")
	}
	return after, nil
}

func (backup verifiedBackup) checkUnchanged() error {
	if err := backup.checkArtifacts(); err != nil {
		return err
	}
	return backup.checkGeneration()
}

// Repeat cheap path-generation checks after hashing either a candidate or the
// retained recovery set. A replaced directory or file never inherits deletion
// authority merely because an earlier read saw matching bytes.
func (backup verifiedBackup) checkGeneration() error {
	if backup.record.Encrypted {
		dir, err := inspectEncryptedBackupDirectory(backup.record.Path)
		if err != nil || backup.dir == nil || !os.SameFile(backup.dir, dir) {
			return errors.New("encrypted backup directory changed")
		}
		meta, err := os.Lstat(backup.record.Path + ".meta")
		if err != nil || !sameBackupFile(backup.meta, meta) {
			return errors.New("encryption metadata changed")
		}
	}
	info, err := os.Lstat(backup.record.Path)
	if err != nil || !sameBackupFile(backup.info, info) {
		return errors.New("file changed since backup verification")
	}
	return nil
}

func (backup verifiedBackup) checkArtifacts() error {
	if backup.record.Encrypted {
		meta, err := verifyBackupArtifact(backup.record.Path+".meta", backup.record.MetadataSize, backup.record.MetadataSHA256)
		if err != nil || !sameBackupFile(backup.meta, meta) {
			return errors.New("encryption metadata changed")
		}
	}
	info, err := verifyBackupArtifact(backup.record.Path, backup.record.Size, backup.record.SHA256)
	if err != nil || !sameBackupFile(backup.info, info) {
		return errors.New("file changed since backup verification")
	}
	return nil
}

func verifyBackupArtifact(path string, size int64, checksum string) (os.FileInfo, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() || before.Size() != size {
		return nil, fmt.Errorf("file type or size changed")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !sameBackupFile(before, opened) {
		return nil, fmt.Errorf("file changed before verification")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil {
		return nil, err
	}
	if hex.EncodeToString(hash.Sum(nil)) != checksum {
		return nil, fmt.Errorf("file changed since backup publication")
	}
	after, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !sameBackupFile(before, after) {
		return nil, fmt.Errorf("file changed since backup publication")
	}
	return after, nil
}

func sameBackupFile(before, after os.FileInfo) bool {
	return before != nil && after != nil && after.Mode().IsRegular() && os.SameFile(before, after) && before.Size() == after.Size() && before.ModTime().Equal(after.ModTime())
}

// BackupInfo contains information about a backup file.
type BackupInfo struct {
	Name      string    `json:"name"`
	Path      string    `json:"path"`
	Size      int64     `json:"size"`
	CreatedAt time.Time `json:"created_at"`
	Encrypted bool      `json:"encrypted"`
}
