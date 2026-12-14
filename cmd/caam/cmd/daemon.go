package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/daemon"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/update"
)

var daemonCmd = &cobra.Command{
	Use:   "daemon <command>",
	Short: "Manage background token refresh, account discovery, and backups",
	Long: `Start, stop, and monitor the background daemon for proactive token management.

The daemon runs in the background and automatically refreshes tokens before they expire,
ensuring your AI tools always have valid authentication.

Examples:
  caam daemon start          # Start the daemon in the background
  caam daemon start --fg     # Start the daemon in the foreground
  caam daemon stop           # Stop the running daemon
  caam daemon status         # Check if daemon is running
  caam daemon auto-discover --enable  # Save native logins automatically
  caam daemon logs           # View daemon logs`,
}

var daemonStartCmd = &cobra.Command{
	Use:   "start",
	Short: "Start the background daemon",
	Long: `Start the background token refresh daemon.

The daemon will periodically check all profiles and refresh tokens before they expire.
By default, it runs in the background. Use --fg to run in the foreground (useful for debugging).
Enable automatic account capture with 'caam daemon auto-discover --enable'.`,
	PersistentPreRunE: prepareDaemonStart,
	RunE:              runDaemonStart,
}

var daemonStopCmd = &cobra.Command{
	Use:   "stop",
	Short: "Stop the running daemon",
	RunE:  runDaemonStop,
}

var daemonStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Check daemon status",
	RunE:  runDaemonStatus,
}

var daemonLogsCmd = &cobra.Command{
	Use:   "logs",
	Short: "View daemon logs",
	RunE:  runDaemonLogs,
}

func init() {
	rootCmd.AddCommand(daemonCmd)
	daemonCmd.AddCommand(daemonStartCmd)
	daemonCmd.AddCommand(daemonStopCmd)
	daemonCmd.AddCommand(daemonStatusCmd)
	daemonCmd.AddCommand(daemonLogsCmd)
	daemonCmd.AddCommand(daemonAutoBackupCmd)
	daemonCmd.AddCommand(newDaemonAutoDiscoverCommand())

	daemonStatusCmd.Flags().Bool("json", false, "output status as JSON")

	daemonAutoBackupCmd.Flags().Bool("enable", false, "enable scheduled backups")
	daemonAutoBackupCmd.Flags().Bool("disable", false, "disable scheduled backups")
	daemonAutoBackupCmd.Flags().Duration("interval", 7*24*time.Hour, "time between backups (minimum 1h)")
	daemonAutoBackupCmd.Flags().Int("keep", 5, "number of backups to keep")
	daemonAutoBackupCmd.Flags().String("location", "", "directory for backup archives (default ~/.caam-backups)")
	daemonAutoBackupCmd.Flags().Bool("encrypt", false, "encrypt scheduled archives (use --encrypt=false to disable)")
	daemonAutoBackupCmd.Flags().String("password-env", "", "name of the daemon environment variable containing the backup passphrase")

	// Start flags
	daemonStartCmd.Flags().Bool("fg", false, "run in foreground (don't daemonize)")
	daemonStartCmd.Flags().Duration("interval", daemon.DefaultCheckInterval, "check interval")
	daemonStartCmd.Flags().Duration("threshold", daemon.DefaultRefreshThreshold, "refresh threshold (how long before expiry to refresh)")
	daemonStartCmd.Flags().BoolP("verbose", "v", false, "verbose logging")
	daemonStartCmd.Flags().Bool("pool", false, "enable auth pool for proactive token monitoring")

	// Logs flags
	daemonLogsCmd.Flags().IntP("lines", "n", 50, "number of lines to show")
	daemonLogsCmd.Flags().BoolP("follow", "f", false, "follow log output")
}

// Discovery settings must be valid before the root pre-run migrates a store,
// checks credentials, or starts any other work on behalf of the daemon.
func prepareDaemonStart(cmd *cobra.Command, args []string) error {
	if _, err := loadDaemonStartConfig(cmd); err != nil {
		return err
	}
	return rootCmd.PersistentPreRunE(cmd, args)
}

func loadDaemonStartConfig(cmd *cobra.Command) (*config.SPMConfig, error) {
	cfg, err := loadDaemonSPMConfig()
	if err != nil {
		return nil, err
	}
	flags := cmd.Flags()
	if flags.Changed("pool") {
		cfg.Daemon.AuthPool.Enabled, _ = flags.GetBool("pool")
	}
	if flags.Changed("verbose") {
		cfg.Daemon.Verbose, _ = flags.GetBool("verbose")
	}
	if flags.Changed("interval") {
		interval, _ := flags.GetDuration("interval")
		cfg.Daemon.CheckInterval = config.Duration(interval)
	}
	if flags.Changed("threshold") {
		threshold, _ := flags.GetDuration("threshold")
		cfg.Daemon.RefreshThreshold = config.Duration(threshold)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid daemon start settings: %w", err)
	}
	if cfg.Daemon.CheckInterval == 0 {
		cfg.Daemon.CheckInterval = config.Duration(daemon.DefaultCheckInterval)
	}
	if cfg.Daemon.RefreshThreshold == 0 {
		cfg.Daemon.RefreshThreshold = config.Duration(daemon.DefaultRefreshThreshold)
	}
	return cfg, nil
}

func loadDaemonSPMConfig() (*config.SPMConfig, error) {
	return normalizedDaemonConfig(config.LoadSPMConfig())
}

func normalizedDaemonConfig(cfg *config.SPMConfig, err error) (*config.SPMConfig, error) {
	if err != nil {
		return nil, fmt.Errorf("load daemon configuration: %w", err)
	}
	if len(cfg.Daemon.Discovery.Providers) != 0 {
		providers, err := watchProviderNames(cfg.Daemon.Discovery.Providers)
		if err != nil {
			return nil, fmt.Errorf("daemon discovery: %w", err)
		}
		slices.Sort(providers)
		cfg.Daemon.Discovery.Providers = providers
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid daemon configuration: %w", err)
	}
	return cfg, nil
}

func runDaemonStart(cmd *cobra.Command, args []string) error {
	foreground, _ := cmd.Flags().GetBool("fg")

	// Validate before GetDaemonStatus, which may remove a stale PID file.
	spmCfg, err := loadDaemonStartConfig(cmd)
	if err != nil {
		return err
	}
	if spmCfg.Runtime.PIDFilePath != "" {
		daemon.SetPIDFilePath(spmCfg.Runtime.PIDFilePath)
	}

	// Check if daemon is already running
	running, pid, err := daemon.GetDaemonStatus()
	if err != nil {
		return fmt.Errorf("check daemon status: %w", err)
	}
	if running {
		return fmt.Errorf("daemon already running (pid %d)", pid)
	}

	if foreground {
		return runDaemonForeground(spmCfg)
	}

	return runDaemonBackground(cmd, spmCfg.Daemon)
}

func runDaemonForeground(spmCfg *config.SPMConfig) error {
	fmt.Println("Starting daemon in foreground mode...")
	if spmCfg.Daemon.AuthPool.Enabled {
		fmt.Println("Auth pool enabled")
	}
	fmt.Println("Press Ctrl+C to stop")

	// Initialize vault and health store
	v := authfile.NewVault(authfile.DefaultVaultPath())
	hs := health.NewStorage(health.DefaultHealthPath())

	cfg := &daemon.Config{
		CheckInterval:          spmCfg.Daemon.CheckInterval.Duration(),
		RefreshThreshold:       spmCfg.Daemon.RefreshThreshold.Duration(),
		Verbose:                spmCfg.Daemon.Verbose,
		UseAuthPool:            spmCfg.Daemon.AuthPool.Enabled,
		MaxConcurrentRefreshes: spmCfg.Daemon.AuthPool.MaxConcurrentRefresh,
		Discovery:              spmCfg.Daemon.Discovery,
	}
	// The daemon's own output is its log; alerts go to the configured
	// desktop and webhook channels.
	cfg.Notifier = configuredNotifier(spmCfg, notifierChannels{External: true})
	cfg.UpdateChecker, cfg.UpdateCheckInterval = daemonUpdateChecker(spmCfg.Daemon.UpdateCheck)

	d := daemon.New(v, hs, cfg)

	return d.Start()
}

// The foreground child loads and validates the saved configuration for itself.
// Forward explicit overrides, including false boolean values.
func daemonChildArgs(cmd *cobra.Command) []string {
	args := []string{"daemon", "start", "--fg"}
	for _, name := range []string{"interval", "threshold", "verbose", "pool"} {
		if flag := cmd.Flags().Lookup(name); flag != nil && flag.Changed {
			args = append(args, "--"+name+"="+flag.Value.String())
		}
	}
	return args
}

func runDaemonBackground(start *cobra.Command, settings config.DaemonConfig) error {
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("get executable path: %w", err)
	}

	cmd := exec.Command(executable, daemonChildArgs(start)...)

	// Redirect output to log file
	logPath := daemon.LogFilePath()
	if err := os.MkdirAll(filepath.Dir(logPath), 0700); err != nil {
		return fmt.Errorf("create log directory: %w", err)
	}

	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("open log file: %w", err)
	}

	cmd.Stdout = logFile
	cmd.Stderr = logFile

	// Detach from current process group
	cmd.SysProcAttr = getSysProcAttr()

	if err := cmd.Start(); err != nil {
		logFile.Close()
		return fmt.Errorf("start daemon: %w", err)
	}

	logFile.Close()

	ctx, cancel := context.WithTimeout(start.Context(), 15*time.Second)
	defer cancel()
	if err := waitForDaemonStartup(ctx, cmd); err != nil {
		return fmt.Errorf("start background daemon (see %s): %w", logPath, err)
	}
	out := start.OutOrStdout()
	fmt.Fprintf(out, "Daemon started (pid %d)\n", cmd.Process.Pid)
	fmt.Fprintf(out, "Logs: %s\n", logPath)
	fmt.Fprintf(out, "Check interval: %v\n", settings.CheckInterval.Duration())
	fmt.Fprintf(out, "Refresh threshold: %v before expiry\n", settings.RefreshThreshold.Duration())
	return nil
}

// The child publishes its own PID only after it has acquired the daemon lock.
// Never accept an existing competitor's PID. Reap failed children and stop a
// launch that outlives its caller's deadline, so it cannot start unexpectedly.
func waitForDaemonStartup(ctx context.Context, cmd *exec.Cmd) error {
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case err := <-exited:
			if err == nil {
				return fmt.Errorf("child exited before acquiring the daemon PID file")
			}
			return fmt.Errorf("child exited before startup: %w", err)
		case <-ctx.Done():
			if err := cmd.Process.Kill(); err == nil {
				<-exited
			}
			return ctx.Err()
		case <-ticker.C:
			if pid, err := daemon.ReadPIDFile(); err == nil && pid == cmd.Process.Pid {
				return nil
			}
		}
	}
}

func runDaemonStop(cmd *cobra.Command, args []string) error {
	// Later edits to unrelated daemon settings cannot change which running
	// process the operator intends to stop. An unreadable PID location must
	// not silently redirect a stop to the default daemon.
	pidPath, err := readDaemonStatusPIDPath()
	if err != nil {
		return fmt.Errorf("locate daemon PID file: %w", err)
	}
	if pidPath != "" {
		daemon.SetPIDFilePath(pidPath)
	}

	running, pid, err := daemon.GetDaemonStatus()
	if err != nil {
		return fmt.Errorf("check daemon status: %w", err)
	}

	if !running {
		fmt.Println("Daemon is not running")
		return nil
	}

	fmt.Printf("Stopping daemon (pid %d)...\n", pid)

	if err := daemon.StopDaemonByPID(pid); err != nil {
		return fmt.Errorf("stop daemon: %w", err)
	}

	// Wait for this registration to be relinquished. A new daemon may
	// already own the path; only that owner may remove its registration.
	for i := 0; i < 30; i++ {
		time.Sleep(100 * time.Millisecond)
		running, current, err := daemon.GetDaemonStatus()
		if err != nil {
			return fmt.Errorf("check stopping daemon: %w", err)
		}
		if !running || current != pid {
			fmt.Println("Daemon stopped")
			return nil
		}
	}
	return fmt.Errorf("daemon (pid %d) is still stopping after 3 seconds", pid)
}

func runDaemonStatus(cmd *cobra.Command, args []string) error {
	// Load global config to check for PID file setting
	spmCfg, discoveryErr := loadDaemonSPMConfig()
	if discoveryErr == nil {
		if spmCfg.Runtime.PIDFilePath != "" {
			daemon.SetPIDFilePath(spmCfg.Runtime.PIDFilePath)
		}
	} else {
		// A later invalid discovery edit must not hide a daemon that already
		// owns a custom PID path. The runtime path does not depend on whether
		// the remaining settings could be used to start a new daemon.
		pidPath, err := readDaemonStatusPIDPath()
		if err != nil {
			return fmt.Errorf("locate daemon PID file: %w", err)
		}
		daemon.SetPIDFilePath(pidPath)
	}

	running, pid, err := daemon.GetDaemonStatus()
	if err != nil {
		return fmt.Errorf("check daemon status: %w", err)
	}

	backup, backupErr := loadAutoBackupStatus()
	jsonOutput, _ := cmd.Flags().GetBool("json")
	out := cmd.OutOrStdout()

	if jsonOutput {
		status := struct {
			Running                 bool                     `json:"running"`
			PID                     int                      `json:"pid,omitempty"`
			LogFile                 string                   `json:"log_file"`
			AutoBackup              *daemon.BackupStatus     `json:"auto_backup,omitempty"`
			Error                   string                   `json:"auto_backup_error,omitempty"`
			AutoDiscoveryConfigured *daemonDiscoverySettings `json:"auto_discovery_configured,omitempty"`
			AutoDiscoveryError      string                   `json:"auto_discovery_error,omitempty"`
		}{Running: running, LogFile: daemon.LogFilePath()}
		if running {
			status.PID = pid
		}
		if backupErr != nil {
			status.Error = backupErr.Error()
		} else {
			status.AutoBackup = &backup
		}
		if discoveryErr != nil {
			status.AutoDiscoveryError = discoveryErr.Error()
		} else {
			configured := daemonDiscoveryConfiguration(spmCfg.Daemon.Discovery)
			status.AutoDiscoveryConfigured = &configured
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(status)
	}

	if running {
		fmt.Fprintf(out, "Daemon is running (pid %d)\n", pid)
		fmt.Fprintf(out, "Log file: %s\n", daemon.LogFilePath())
	} else {
		fmt.Fprintln(out, "Daemon is not running")
	}
	fmt.Fprintln(out)
	if backupErr != nil {
		fmt.Fprintf(out, "Auto-backup: unknown (%v)\n", backupErr)
	} else {
		printAutoBackupStatus(out, backup, running)
	}
	fmt.Fprintln(out)
	if discoveryErr != nil {
		fmt.Fprintf(out, "Auto-discovery configuration: unknown (%v)\n", discoveryErr)
	} else {
		printDaemonDiscoveryConfiguration(out, daemonDiscoveryConfiguration(spmCfg.Daemon.Discovery))
	}
	return nil
}

// readDaemonStatusPIDPath recovers only the configured PID location when full
// SPM validation fails. Malformed or unreadable YAML leaves the location unknown
// and must be reported instead of silently probing the default PID path.
func readDaemonStatusPIDPath() (string, error) {
	data, err := os.ReadFile(config.SPMConfigPath())
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var stored struct {
		Runtime struct {
			PIDFilePath string `yaml:"pid_file_path"`
		} `yaml:"runtime"`
	}
	if err := yaml.Unmarshal(data, &stored); err != nil {
		return "", fmt.Errorf("parse runtime configuration: %w", err)
	}
	return stored.Runtime.PIDFilePath, nil
}

// loadAutoBackupStatus reads the backup schedule and the daemon's persisted
// backup state.
func loadAutoBackupStatus() (daemon.BackupStatus, error) {
	cfg, err := config.Load()
	if err != nil {
		return daemon.BackupStatus{}, fmt.Errorf("load config: %w", err)
	}
	return daemon.ReadBackupStatus(cfg.Backup)
}

func printAutoBackupStatus(out io.Writer, st daemon.BackupStatus, daemonRunning bool) {
	if !st.Enabled {
		fmt.Fprintln(out, "Auto-backup: disabled")
		fmt.Fprintln(out, "  Enable with: caam daemon auto-backup --enable [--interval 24h] [--keep 5]")
		return
	}
	fmt.Fprintf(out, "Auto-backup: every %s, keeping %d, in %s\n", st.IntervalText, st.KeepLast, st.Location)
	if st.Encrypted {
		fmt.Fprintf(out, "  Encryption: AES-256-GCM (passphrase from daemon environment variable %s)\n", st.PasswordEnv)
	} else {
		fmt.Fprintln(out, "  Encryption: disabled")
	}
	if st.LastBackup.IsZero() {
		fmt.Fprintln(out, "  Last backup: never")
	} else {
		fmt.Fprintf(out, "  Last backup: %s (%s ago)\n", st.LastBackup.Format(time.RFC3339), time.Since(st.LastBackup).Round(time.Minute))
		if st.LastBackupPath != "" {
			fmt.Fprintf(out, "  Last file:   %s\n", st.LastBackupPath)
		}
	}
	switch {
	case !daemonRunning:
		fmt.Fprintln(out, "  Next backup: when the daemon runs (caam daemon start)")
	case !st.NextBackup.After(time.Now()):
		fmt.Fprintln(out, "  Next backup: due at the daemon's next check")
	default:
		fmt.Fprintf(out, "  Next backup: %s (in %s)\n", st.NextBackup.Format(time.RFC3339), time.Until(st.NextBackup).Round(time.Minute))
	}
	fmt.Fprintf(out, "  Backups created: %d\n", st.BackupCount)
	if st.LastError != "" {
		fmt.Fprintf(out, "  Last error: %s (%s)\n", st.LastError, st.LastErrorTime.Format(time.RFC3339))
	}
}

var daemonAutoBackupCmd = &cobra.Command{
	Use:   "auto-backup",
	Short: "Show or configure the daemon's scheduled vault backups",
	Long: `Show or change the daemon's scheduled vault backups.

While the daemon runs, it archives the vault on a schedule and keeps the most
recent archives. With no flags, prints the current schedule and history.

Examples:
  caam daemon auto-backup                         # Show status
  caam daemon auto-backup --enable                # Weekly, keep 5
  caam daemon auto-backup --enable --interval 24h --keep 7
  caam daemon auto-backup --enable --encrypt --password-env CAAM_BACKUP_PASSWORD
  caam daemon auto-backup --location ~/Backups/caam
  caam daemon auto-backup --disable

Encryption stores only the environment variable's name. Supply its nonempty
value to the daemon process before starting it. Missing passphrases stop backup
creation and retention; the daemon never falls back to plaintext. Each encrypted
archive and its required .meta sidecar are published together in a private
directory. Keep both files when moving a backup for recovery. Archives encrypted
with an earlier passphrase are preserved when the current one cannot open them.

A running daemon picks up changes when restarted:
  caam daemon stop && caam daemon start`,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         runDaemonAutoBackup,
}

func runDaemonAutoBackup(cmd *cobra.Command, args []string) error {
	enable, _ := cmd.Flags().GetBool("enable")
	disable, _ := cmd.Flags().GetBool("disable")
	if enable && disable {
		return fmt.Errorf("--enable and --disable are mutually exclusive")
	}

	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	changed := false
	if enable || disable {
		cfg.Backup.Enabled = enable
		changed = true
	}
	if cmd.Flags().Changed("interval") {
		interval, _ := cmd.Flags().GetDuration("interval")
		if interval < time.Hour {
			return fmt.Errorf("--interval must be at least 1h, got %s", interval)
		}
		cfg.Backup.Interval = config.Duration(interval)
		changed = true
	}
	if cmd.Flags().Changed("keep") {
		keep, _ := cmd.Flags().GetInt("keep")
		if keep < 1 {
			return fmt.Errorf("--keep must be at least 1, got %d", keep)
		}
		cfg.Backup.KeepLast = keep
		changed = true
	}
	if cmd.Flags().Changed("location") {
		location, _ := cmd.Flags().GetString("location")
		location = strings.TrimSpace(location)
		if strings.HasPrefix(location, "~/") {
			if home, err := os.UserHomeDir(); err == nil {
				location = filepath.Join(home, location[2:])
			}
		}
		if location != "" && !filepath.IsAbs(location) {
			abs, err := filepath.Abs(location)
			if err != nil {
				return fmt.Errorf("resolve --location: %w", err)
			}
			location = abs
		}
		cfg.Backup.Location = location
		changed = true
	}
	if cmd.Flags().Changed("encrypt") {
		cfg.Backup.Encrypt, _ = cmd.Flags().GetBool("encrypt")
		if !cfg.Backup.Encrypt && !cmd.Flags().Changed("password-env") {
			cfg.Backup.PasswordEnv = ""
		}
		changed = true
	}
	if cmd.Flags().Changed("password-env") {
		if !cfg.Backup.Encrypt {
			return fmt.Errorf("--password-env requires encrypted backups; use --encrypt")
		}
		cfg.Backup.PasswordEnv, _ = cmd.Flags().GetString("password-env")
		changed = true
	}

	if changed {
		if err := cfg.Backup.ValidateEncryption(); err != nil {
			return fmt.Errorf("invalid backup encryption settings: %w", err)
		}
		if err := cfg.Save(); err != nil {
			return fmt.Errorf("save config: %w", err)
		}
	}

	running, _, _ := daemon.GetDaemonStatus()
	st, err := daemon.ReadBackupStatus(cfg.Backup)
	if err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	printAutoBackupStatus(out, st, running)
	if changed && running {
		fmt.Fprintln(out, "\nRestart the daemon to apply: caam daemon stop && caam daemon start")
	}
	return nil
}

// daemonDiscoverySettings describes the saved configuration, not the state of
// an already-running process. Discovery configuration is read at daemon start.
type daemonDiscoverySettings struct {
	Enabled          bool     `json:"enabled"`
	Providers        []string `json:"providers"`
	AllProviders     bool     `json:"all_providers"`
	PollInterval     string   `json:"poll_interval"`
	DebounceInterval string   `json:"debounce_interval"`
	AppliesOn        string   `json:"applies_on"`
}

func daemonDiscoveryConfiguration(cfg config.DiscoveryConfig) daemonDiscoverySettings {
	return daemonDiscoverySettings{
		Enabled:          cfg.Enabled,
		Providers:        append([]string{}, cfg.Providers...),
		AllProviders:     len(cfg.Providers) == 0,
		PollInterval:     cfg.PollInterval.Duration().String(),
		DebounceInterval: cfg.DebounceInterval.Duration().String(),
		AppliesOn:        "daemon_start",
	}
}

func printDaemonDiscoveryConfiguration(out io.Writer, configured daemonDiscoverySettings) {
	if !configured.Enabled {
		fmt.Fprintln(out, "Auto-discovery configuration: disabled")
		fmt.Fprintln(out, "  Enable with: caam daemon auto-discover --enable [--provider claude,codex]")
	} else {
		providers := strings.Join(configured.Providers, ", ")
		if configured.AllProviders {
			providers = "all supported providers"
		}
		fmt.Fprintf(out, "Auto-discovery configuration: enabled for %s\n", providers)
	}
	fmt.Fprintf(out, "  Credential checks: every %s; settle writes for %s\n", configured.PollInterval, configured.DebounceInterval)
	fmt.Fprintln(out, "  Applies at daemon start; restart an already-running daemon to use these settings.")
}

func newDaemonAutoDiscoverCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "auto-discover",
		Short: "Show or configure automatic capture of native logins",
		Long: `Automatically save accounts when you log into coding CLIs normally.

Discovery is disabled by default. When enabled, the daemon checks existing native
credentials at startup and captures later changes into the vault, using the same
account discovery as 'caam watch'. With no flags, this command only reads settings.

Examples:
  caam daemon auto-discover --enable
  caam daemon auto-discover --enable --provider claude,codex
  caam daemon auto-discover --poll-interval 5s --debounce 750ms
  caam daemon auto-discover --provider all
  caam daemon auto-discover --json
  caam daemon auto-discover --disable

Settings apply when the daemon starts. Restart an already-running daemon after
changes: caam daemon stop && caam daemon start. Saved configuration does not report
whether a running daemon has loaded it.`,
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		// Neither inspection nor a settings edit needs legacy-store migration,
		// credential reads, token warnings, or daemon/PID mutations.
		PersistentPreRunE: func(*cobra.Command, []string) error { return nil },
		RunE:              runDaemonAutoDiscover,
	}
	cmd.Flags().Bool("enable", false, "enable automatic account capture on the next daemon start")
	cmd.Flags().Bool("disable", false, "disable automatic account capture on the next daemon start")
	cmd.Flags().StringSlice("provider", nil, "providers to capture (repeatable or comma-separated); all resets the selection")
	cmd.Flags().Duration("poll-interval", 2*time.Second, "time between credential checks (must be positive)")
	cmd.Flags().Duration("debounce", 500*time.Millisecond, "wait for credential changes to settle (must be positive)")
	cmd.Flags().Bool("json", false, "print saved configuration and whether it changed as JSON")
	cmd.MarkFlagsMutuallyExclusive("enable", "disable")
	return cmd
}

func runDaemonAutoDiscover(cmd *cobra.Command, _ []string) error {
	if cmd.Flags().Changed("enable") && cmd.Flags().Changed("disable") {
		return fmt.Errorf("--enable and --disable are mutually exclusive")
	}
	if err := cmd.Context().Err(); err != nil {
		return err
	}
	cfg, err := normalizedDaemonConfig(config.LoadStoredSPMConfig())
	if err != nil {
		return err
	}
	next := cfg.Daemon.Discovery
	if cmd.Flags().Changed("enable") {
		next.Enabled, _ = cmd.Flags().GetBool("enable")
	}
	if cmd.Flags().Changed("disable") {
		disabled, _ := cmd.Flags().GetBool("disable")
		next.Enabled = !disabled
	}
	if cmd.Flags().Changed("provider") {
		requested, _ := cmd.Flags().GetStringSlice("provider")
		if len(requested) == 0 {
			return fmt.Errorf("--provider requires a provider name or all")
		}
		if len(requested) == 1 && strings.EqualFold(strings.TrimSpace(requested[0]), "all") {
			next.Providers = nil
		} else {
			next.Providers, err = watchProviderNames(requested)
			if err != nil {
				return err
			}
			slices.Sort(next.Providers)
		}
	}
	if cmd.Flags().Changed("poll-interval") {
		interval, _ := cmd.Flags().GetDuration("poll-interval")
		if interval <= 0 {
			return fmt.Errorf("--poll-interval must be greater than zero")
		}
		next.PollInterval = config.Duration(interval)
	}
	if cmd.Flags().Changed("debounce") {
		interval, _ := cmd.Flags().GetDuration("debounce")
		if interval <= 0 {
			return fmt.Errorf("--debounce must be greater than zero")
		}
		next.DebounceInterval = config.Duration(interval)
	}
	changed, err := updateDaemonDiscovery(cmd.Context(), cfg, next, true)
	if err != nil {
		return err
	}
	configured := daemonDiscoveryConfiguration(next)
	if asJSON, _ := cmd.Flags().GetBool("json"); asJSON {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(struct {
			Configured daemonDiscoverySettings `json:"configured"`
			Changed    bool                    `json:"changed"`
		}{Configured: configured, Changed: changed})
	}
	printDaemonDiscoveryConfiguration(cmd.OutOrStdout(), configured)
	if changed {
		fmt.Fprintln(cmd.OutOrStdout(), "Saved. Start the daemon with 'caam daemon start', or restart it with 'caam daemon stop && caam daemon start'.")
	}
	return nil
}

// updateDaemonDiscovery uses the same validation and change detection for
// standalone configuration and the first-run wizard's preview and apply.
func updateDaemonDiscovery(ctx context.Context, cfg *config.SPMConfig, next config.DiscoveryConfig, apply bool) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	previous := cfg.Daemon.Discovery
	cfg.Daemon.Discovery = next
	if err := cfg.Validate(); err != nil {
		return false, fmt.Errorf("invalid daemon configuration: %w", err)
	}
	changed := previous.Enabled != next.Enabled ||
		previous.PollInterval != next.PollInterval ||
		previous.DebounceInterval != next.DebounceInterval ||
		!slices.Equal(previous.Providers, next.Providers)
	if apply && changed {
		if err := cfg.Save(); err != nil {
			return false, fmt.Errorf("save daemon configuration: %w", err)
		}
	}
	return changed, nil
}

func runDaemonLogs(cmd *cobra.Command, _ []string) error {
	lines, _ := cmd.Flags().GetInt("lines")
	follow, _ := cmd.Flags().GetBool("follow")

	logPath := daemon.LogFilePath()

	// Check if log file exists
	if _, err := os.Stat(logPath); os.IsNotExist(err) {
		fmt.Println("No daemon logs found")
		fmt.Printf("Expected at: %s\n", logPath)
		return nil
	}

	// Use tail to show logs
	tailArgs := []string{"-n", fmt.Sprintf("%d", lines)}
	if follow {
		tailArgs = append(tailArgs, "-f")
	}
	tailArgs = append(tailArgs, logPath)

	tailCmd := exec.Command("tail", tailArgs...)
	tailCmd.Stdout = os.Stdout
	tailCmd.Stderr = os.Stderr

	return tailCmd.Run()
}

// daemonUpdateChecker returns the release checker for an enabled
// daemon.update_check setting, or nil when checks are off.
func daemonUpdateChecker(uc config.UpdateCheckConfig) (daemon.UpdateChecker, time.Duration) {
	if !uc.Enabled {
		return nil, 0
	}
	cfg := update.DefaultConfig()
	if uc.Channel == "beta" {
		cfg.Channel = update.ChannelBeta
	} else {
		cfg.Channel = update.ChannelStable
	}
	return update.New(cfg), uc.Interval.Duration()
}
