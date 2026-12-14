package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	"github.com/spf13/cobra"
)

func newAutoBackupCmd(t *testing.T, out *bytes.Buffer) *cobra.Command {
	t.Helper()
	c := &cobra.Command{RunE: runDaemonAutoBackup}
	c.Flags().AddFlagSet(daemonAutoBackupCmd.Flags())
	c.SetOut(out)
	// Flags are package-level; reset what a previous call set.
	t.Cleanup(func() {
		for _, name := range []string{"enable", "disable", "interval", "keep", "location", "encrypt", "password-env"} {
			f := daemonAutoBackupCmd.Flags().Lookup(name)
			f.Value.Set(f.DefValue)
			f.Changed = false
		}
	})
	return c
}

func TestDaemonAutoBackupConfiguresSchedule(t *testing.T) {
	root := t.TempDir()
	t.Setenv("CAAM_HOME", root)

	var out bytes.Buffer
	c := newAutoBackupCmd(t, &out)
	location := filepath.Join(root, "archives")
	if err := c.ParseFlags([]string{"--enable", "--interval", "24h", "--keep", "3", "--location", location}); err != nil {
		t.Fatal(err)
	}
	if err := c.RunE(c, nil); err != nil {
		t.Fatalf("auto-backup: %v", err)
	}
	if !strings.Contains(out.String(), "every 1d, keeping 3, in "+location) {
		t.Fatalf("output = %q", out.String())
	}

	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Backup.Enabled || cfg.Backup.GetKeepLast() != 3 || cfg.Backup.GetLocation() != location || cfg.Backup.GetInterval().Hours() != 24 {
		t.Fatalf("saved backup config = %+v", cfg.Backup)
	}

	// Status JSON reflects the saved schedule.
	out.Reset()
	statusCmd := &cobra.Command{}
	statusCmd.Flags().Bool("json", true, "")
	statusCmd.SetOut(&out)
	if err := runDaemonStatus(statusCmd, nil); err != nil {
		t.Fatal(err)
	}
	var status struct {
		Running    bool `json:"running"`
		AutoBackup struct {
			Enabled  bool   `json:"enabled"`
			Interval string `json:"interval"`
		} `json:"auto_backup"`
	}
	if err := json.Unmarshal(out.Bytes(), &status); err != nil {
		t.Fatalf("status JSON: %v\n%s", err, out.String())
	}
	if status.Running || !status.AutoBackup.Enabled || status.AutoBackup.Interval != "1d" {
		t.Fatalf("status = %+v", status)
	}
	if strings.Contains(out.String(), "0001-01-01") {
		t.Fatalf("zero timestamps must be omitted: %s", out.String())
	}
}

func TestDaemonAutoBackupRejectsBadValues(t *testing.T) {
	t.Setenv("CAAM_HOME", t.TempDir())
	for _, args := range [][]string{
		{"--enable", "--disable"},
		{"--interval", "5m"},
		{"--keep", "0"},
		{"--encrypt"},
		{"--password-env", "CAAM_TEST_BACKUP_PASSWORD"},
		{"--encrypt", "--password-env", "VALUE=secret"},
		{"--encrypt", "--password-env", ""},
		{"--encrypt=false", "--password-env", "CAAM_TEST_BACKUP_PASSWORD"},
	} {
		var out bytes.Buffer
		c := newAutoBackupCmd(t, &out)
		if err := c.ParseFlags(args); err != nil {
			t.Fatal(err)
		}
		if err := c.RunE(c, nil); err == nil {
			t.Errorf("args %v accepted", args)
		}
		for _, name := range []string{"enable", "disable", "interval", "keep", "location", "encrypt", "password-env"} {
			f := daemonAutoBackupCmd.Flags().Lookup(name)
			f.Value.Set(f.DefValue)
			f.Changed = false
		}
	}
}

func TestDaemonAutoBackupConfiguresEncryptionWithoutSavingSecret(t *testing.T) {
	t.Setenv("CAAM_HOME", t.TempDir())
	const secret = "synthetic-daemon-passphrase-not-for-config"
	t.Setenv("CAAM_TEST_BACKUP_PASSWORD", secret)
	var out bytes.Buffer
	c := newAutoBackupCmd(t, &out)
	if err := c.ParseFlags([]string{"--enable", "--encrypt", "--password-env", "CAAM_TEST_BACKUP_PASSWORD"}); err != nil {
		t.Fatal(err)
	}
	if err := c.RunE(c, nil); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load()
	if err != nil || !cfg.Backup.Encrypt || cfg.Backup.PasswordEnv != "CAAM_TEST_BACKUP_PASSWORD" {
		t.Fatalf("encryption settings missing: %v", err)
	}
	saved, err := os.ReadFile(config.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(saved, []byte(secret)) || strings.Contains(out.String(), secret) {
		t.Fatal("passphrase leaked through configuration or output")
	}
	if !strings.Contains(out.String(), "AES-256-GCM") || !strings.Contains(out.String(), "CAAM_TEST_BACKUP_PASSWORD") {
		t.Fatalf("encryption status missing: %s", out.String())
	}
	// A status read reports saved settings without requiring a service secret.
	t.Setenv("CAAM_TEST_BACKUP_PASSWORD", "")
	out.Reset()
	status := &cobra.Command{}
	status.Flags().Bool("json", true, "")
	status.SetOut(&out)
	if err := runDaemonStatus(status, nil); err != nil {
		t.Fatal(err)
	}
	var result struct {
		AutoBackup struct {
			Encrypted   bool   `json:"encrypted"`
			PasswordEnv string `json:"password_env"`
		} `json:"auto_backup"`
	}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil || !result.AutoBackup.Encrypted || result.AutoBackup.PasswordEnv != "CAAM_TEST_BACKUP_PASSWORD" {
		t.Fatalf("saved encryption status missing: %s (%v)", out.String(), err)
	}
	// Turning encryption off is explicit, and clears the unused secret name.
	for _, name := range []string{"enable", "encrypt", "password-env"} {
		flag := c.Flags().Lookup(name)
		flag.Value.Set(flag.DefValue)
		flag.Changed = false
	}
	if err := c.ParseFlags([]string{"--encrypt=false"}); err != nil {
		t.Fatal(err)
	}
	if err := c.RunE(c, nil); err != nil {
		t.Fatal(err)
	}
	cfg, err = config.Load()
	if err != nil || cfg.Backup.Encrypt || cfg.Backup.PasswordEnv != "" {
		t.Fatalf("explicit encryption disable did not persist: %v", err)
	}
}
