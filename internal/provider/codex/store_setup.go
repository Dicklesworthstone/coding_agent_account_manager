package codex

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/codexconfig"
)

const configHistory = ".caam-store-history"
const maxStoreConfigBytes = codexconfig.MaxConfigBytes

// StoreSetupResult describes an edit without exposing any of the native config.
type StoreSetupResult struct {
	Path     string `json:"path"`
	Action   string `json:"action"`
	Applied  bool   `json:"applied"`
	BackupID string `json:"backup_id,omitempty"`
}

type storeConfig struct {
	Exists bool        `json:"exists"`
	Mode   os.FileMode `json:"mode"`
	Data   []byte      `json:"data"`
}

func (s storeConfig) equal(other storeConfig) bool {
	return s.Exists == other.Exists && s.Mode == other.Mode && bytes.Equal(s.Data, other.Data)
}

func readStoreConfig(path string) (storeConfig, error) {
	data, mode, err := codexconfig.ReadRegularFile(path, maxStoreConfigBytes)
	if errors.Is(err, os.ErrNotExist) {
		return storeConfig{}, nil
	}
	return storeConfig{Exists: err == nil, Mode: mode, Data: data}, err
}

// ReadStoreConfigFile reads a bounded regular config file for a managed profile.
func ReadStoreConfigFile(path string) ([]byte, error) {
	data, _, err := codexconfig.ReadRegularFile(path, maxStoreConfigBytes)
	return data, err
}

// WithFileCredentialStore edits only the root store selection. Callers can
// compare the result with the input to validate a read-only launch, or check
// a candidate configuration before publishing it.
func WithFileCredentialStore(data []byte) ([]byte, error) {
	if len(data) > maxStoreConfigBytes {
		return nil, errors.New("Codex config exceeds size limit")
	}
	updated, err := codexconfig.WithFileStore(data, true)
	if len(updated) > maxStoreConfigBytes {
		return nil, errors.New("updated Codex config would exceed size limit")
	}
	return updated, err
}

type storeBackup struct {
	Version    int         `json:"version"`
	ConfigPath string      `json:"config_path"`
	Before     storeConfig `json:"before"`
	BeforeHash [32]byte    `json:"before_sha256"`
	AfterHash  [32]byte    `json:"after_sha256"`
	AfterMode  os.FileMode `json:"after_mode"`
}

func privateHistory(dir string, create bool) error {
	if create {
		if err := os.MkdirAll(filepath.Dir(dir), 0700); err != nil {
			return err
		}
		if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
			return err
		}
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
		return fmt.Errorf("%s must be a private directory", dir)
	}
	return nil
}

func (b *storeBackup) save(dir string) (string, error) {
	f, err := os.CreateTemp(dir, "change-"+time.Now().UTC().Format("20060102T150405Z")+"-*.json")
	if err != nil {
		return "", err
	}
	err = json.NewEncoder(f).Encode(b)
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		return "", err
	}
	return filepath.Base(f.Name()), nil
}

func loadStoreBackup(dir, id, configPath string) (*storeBackup, error) {
	if filepath.Base(id) != id || strings.ContainsAny(id, `/\`) || !strings.HasPrefix(id, "change-") || !strings.HasSuffix(id, ".json") {
		return nil, errors.New("invalid Codex store backup ID")
	}
	if err := privateHistory(dir, false); err != nil {
		return nil, err
	}
	data, _, err := codexconfig.ReadRegularFile(filepath.Join(dir, id), 2*maxStoreConfigBytes)
	if err != nil {
		return nil, err
	}
	var b storeBackup
	if err := json.Unmarshal(data, &b); err != nil || b.Version != 1 || b.ConfigPath != configPath ||
		len(b.Before.Data) > maxStoreConfigBytes || sha256.Sum256(b.Before.Data) != b.BeforeHash ||
		b.Before.Mode != b.Before.Mode.Perm() || (!b.Before.Exists && (b.Before.Mode != 0 || len(b.Before.Data) != 0)) {
		return nil, errors.New("invalid backup for this Codex config")
	}
	return &b, nil
}

// ConfigureNativeStore previews or applies the native file-store setting, or
// restores a preceding setup by its backup ID. Only operator-owned homes need
// this history; disposable/staged profiles use EnsureFileCredentialStore.
func ConfigureNativeStore(home string, apply bool, rollbackID string) (StoreSetupResult, error) {
	var result StoreSetupResult
	if strings.TrimSpace(home) == "" {
		return result, errors.New("codex home is empty")
	}
	path, err := filepath.Abs(filepath.Join(home, "config.toml"))
	if err != nil {
		return result, err
	}
	dir := filepath.Join(filepath.Dir(path), configHistory)
	result.Path = path
	current, err := readStoreConfig(path)
	if err != nil {
		return result, err
	}

	var next storeConfig
	if rollbackID == "" {
		updated, err := codexconfig.WithFileStore(current.Data, current.Exists)
		if err != nil {
			return result, err
		}
		if len(updated) > maxStoreConfigBytes {
			return result, errors.New("updated Codex config would exceed size limit")
		}
		next = storeConfig{Exists: true, Mode: current.Mode, Data: updated}
		result.Action = "update"
		if !current.Exists {
			next.Mode, result.Action = 0600, "create"
		}
	} else {
		backup, err := loadStoreBackup(dir, rollbackID, path)
		if err != nil {
			return result, err
		}
		next = backup.Before
		result.BackupID, result.Action = rollbackID, "restore"
		if !next.Exists {
			result.Action = "remove"
		}
		if !current.equal(next) && (!current.Exists || current.Mode != backup.AfterMode || sha256.Sum256(current.Data) != backup.AfterHash) {
			return result, errors.New("Codex config has changed since setup; refusing rollback")
		}
	}
	if current.equal(next) {
		result.Action = "unchanged"
		return result, nil
	}
	if !apply {
		return result, nil
	}
	if err := privateHistory(dir, true); err != nil {
		return result, err
	}
	// Serialize cooperating setup/login processes. Native Codex writers do
	// not take this lock, so recheck the captured contents before publication.
	err = authfile.NewVault(dir).WithMutationLock(func() error {
		live, err := readStoreConfig(path)
		if err != nil {
			return err
		}
		if next.equal(live) {
			result.Action = "unchanged"
			return nil
		}
		if !current.equal(live) {
			return errors.New("Codex config changed during setup; retry with a fresh preview")
		}
		if rollbackID == "" {
			afterMode := next.Mode
			if runtime.GOOS == "windows" && !current.Exists {
				// Native Windows reports a newly created writable file as 0666.
				afterMode = 0666
			}
			backup := storeBackup{
				Version: 1, ConfigPath: path, Before: current,
				BeforeHash: sha256.Sum256(current.Data),
				AfterHash:  sha256.Sum256(next.Data), AfterMode: afterMode,
			}
			id, err := backup.save(dir)
			if err != nil {
				return fmt.Errorf("save Codex config backup: %w", err)
			}
			result.BackupID = id
		}
		checkCurrent := func() error {
			live, err := readStoreConfig(path)
			if err != nil {
				return err
			}
			if !current.equal(live) {
				return errors.New("Codex config changed during setup; retry with a fresh preview")
			}
			return nil
		}
		if !next.Exists {
			if err := checkCurrent(); err != nil {
				return err
			}
			return os.Remove(path)
		}
		return atomicWriteFileGuarded(path, next.Data, next.Mode, checkCurrent)
	})
	result.Applied = err == nil && result.Action != "unchanged"
	return result, err
}
