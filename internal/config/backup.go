// Package config backup configuration for automatic backup scheduling.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

// BackupConfig holds configuration for automatic backup scheduling.
type BackupConfig struct {
	// Enabled controls whether automatic backups are enabled.
	// Default: false (opt-in)
	Enabled bool `json:"enabled"`

	// Interval is how often to create automatic backups.
	// Default: 7 days (168h)
	Interval Duration `json:"interval"`

	// KeepLast is the number of backups to retain.
	// Older backups are deleted when this limit is exceeded.
	// Default: 5
	KeepLast int `json:"keep_last"`

	// Location is the directory where backups are stored.
	// Default: ~/.caam-backups
	Location string `json:"location,omitempty"`

	// Encrypt protects scheduled archives with the existing bundle format.
	// PasswordEnv names a variable in the daemon's environment, never its value.
	Encrypt     bool   `json:"encrypt,omitempty"`
	PasswordEnv string `json:"password_env,omitempty"`
}

var backupPasswordEnvironment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// ValidateEncryption checks saved configuration without reading a secret. It
// can be configured before the variable is supplied to the daemon service.
func (c *BackupConfig) ValidateEncryption() error {
	if c.PasswordEnv != "" && !backupPasswordEnvironment.MatchString(c.PasswordEnv) {
		return fmt.Errorf("backup password_env must be an environment variable name")
	}
	if c.Encrypt && c.PasswordEnv == "" {
		return fmt.Errorf("encrypted scheduled backups require password_env")
	}
	return nil
}

// EncryptionPassword resolves the secret for one operation. Never persist or
// log the returned value, and never fall back to plaintext when it is missing.
func (c *BackupConfig) EncryptionPassword() (string, error) {
	if err := c.ValidateEncryption(); err != nil {
		return "", err
	}
	if !c.Encrypt {
		return "", nil
	}
	password := os.Getenv(c.PasswordEnv)
	if password == "" {
		return "", fmt.Errorf("encrypted scheduled backups require a nonempty %s in the daemon environment", c.PasswordEnv)
	}
	return password, nil
}

// DefaultBackupConfig returns a BackupConfig with sensible defaults.
func DefaultBackupConfig() BackupConfig {
	return BackupConfig{
		Enabled:  false,
		Interval: Duration(7 * 24 * time.Hour), // 7 days
		KeepLast: 5,
		Location: defaultBackupLocation(),
	}
}

// defaultBackupLocation returns the default backup directory.
func defaultBackupLocation() string {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(".caam-backups")
	}
	return filepath.Join(homeDir, ".caam-backups")
}

// GetLocation returns the backup location, using the default if not set.
func (c *BackupConfig) GetLocation() string {
	if c.Location == "" {
		return defaultBackupLocation()
	}
	return c.Location
}

// GetInterval returns the backup interval as time.Duration.
func (c *BackupConfig) GetInterval() time.Duration {
	if c.Interval <= 0 {
		return 7 * 24 * time.Hour // Default 7 days
	}
	return c.Interval.Duration()
}

// GetKeepLast returns the number of backups to keep.
func (c *BackupConfig) GetKeepLast() int {
	if c.KeepLast <= 0 {
		return 5 // Default
	}
	return c.KeepLast
}

// IsEnabled returns whether automatic backups are enabled.
func (c *BackupConfig) IsEnabled() bool {
	return c.Enabled
}
