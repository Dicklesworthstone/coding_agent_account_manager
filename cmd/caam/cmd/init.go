// Package cmd implements the CLI commands for caam.
package cmd

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	osexec "os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/browser"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/discovery"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
)

var initCmd = &cobra.Command{
	Use:   "init",
	Short: "Initialize caam with interactive setup wizard",
	Long: `Interactive setup wizard that discovers existing AI tool sessions and guides
you through first-time setup.

The wizard will:
  1. Discover credentials for the selected providers (all by default)
  2. Import each selected login into an isolated profile
  3. Optionally wrap the selected isolated profiles in your shell

This transforms a 10-minute manual setup into a 2-minute guided experience.

Examples:
  caam init           # Interactive wizard (recommended)
  caam init --quick   # Import discovered sessions without prompts or shell edits
  caam init --quick --provider codex --provider gemini
  caam init --yes --provider codex --name work  # Save a second account under its own name
  caam init --quick --provider codex --auto-discover  # Also capture future Codex logins when the daemon runs
  caam init --dry-run --provider codex --json  # Preview an unattended import
  caam init --quick --install-shell  # Also add shell integration without prompting
  caam init --no-shell  # Skip shell integration step`,
	RunE: runInitWizard,
}

func init() {
	rootCmd.AddCommand(initCmd)
	initFlags(initCmd)
}

func initFlags(cmd *cobra.Command) {
	cmd.Flags().Bool("quiet", false, "non-interactive mode, just create directories")
	cmd.Flags().Bool("quick", false, "import discovered sessions without reading input or configuring the browser")
	cmd.Flags().Bool("yes", false, "run unattended setup (alias for --quick)")
	cmd.Flags().String("name", "default", "profile name for each selected provider's import")
	cmd.Flags().StringSlice("provider", nil, "only discover and import these providers (repeatable or comma-separated)")
	cmd.Flags().Bool("dry-run", false, "preview unattended imports without creating directories, profiles, or shell configuration")
	cmd.Flags().Bool("json", false, "emit the dry-run plan as JSON")
	cmd.Flags().Bool("no-shell", false, "skip shell integration step")
	cmd.Flags().Bool("install-shell", false, "add shell integration to the detected shell startup file without prompting")
	cmd.Flags().Bool("auto-discover", false, "configure daemon capture for future logins (use --provider to set its scope, otherwise keep the configured selection)")
	cmd.MarkFlagsMutuallyExclusive("no-shell", "install-shell")
	cmd.MarkFlagsMutuallyExclusive("quiet", "install-shell")
	cmd.MarkFlagsMutuallyExclusive("quiet", "dry-run")
	cmd.MarkFlagsMutuallyExclusive("quiet", "auto-discover")
	cmd.MarkFlagsMutuallyExclusive("quiet", "name")
}

func runInitWizard(cmd *cobra.Command, args []string) error {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	quiet, _ := cmd.Flags().GetBool("quiet")
	quick, _ := cmd.Flags().GetBool("quick")
	yes, _ := cmd.Flags().GetBool("yes")
	quick = quick || yes
	noShell, _ := cmd.Flags().GetBool("no-shell")
	installShell, _ := cmd.Flags().GetBool("install-shell")
	autoDiscover, _ := cmd.Flags().GetBool("auto-discover")
	dryRun, _ := cmd.Flags().GetBool("dry-run")
	asJSON, _ := cmd.Flags().GetBool("json")
	if asJSON && !dryRun {
		return fmt.Errorf("--json requires --dry-run for caam %s", cmd.Name())
	}
	defaultName, _ := cmd.Flags().GetString("name")
	defaultName = strings.TrimSpace(defaultName)
	if err := validateAddProfileName(defaultName); err != nil {
		return fmt.Errorf("--name: %w", err)
	}
	ids, _ := cmd.Flags().GetStringSlice("provider")
	if cmd.Flags().Changed("provider") && len(ids) == 0 {
		return fmt.Errorf("--provider requires a provider name")
	}
	providers, err := initProviders(ids)
	if err != nil {
		return err
	}
	var discoveryPlan *initDiscoveryPlan
	if autoDiscover {
		// Validate before any imports; do not save settings until setup succeeds.
		discoveryPlan, err = configureInitDiscovery(ctx, ids, false)
		if err != nil {
			return err
		}
	}
	if dryRun {
		cmd.SilenceUsage = true
		return previewInit(ctx, cmd.OutOrStdout(), providers, defaultName, installShell, asJSON, discoveryPlan)
	}
	if _, err := config.MigrateDataToCAAMHome(); err != nil {
		return fmt.Errorf("migrate legacy accounts before setup: %w", err)
	}

	// Quiet mode: just create directories
	if quiet {
		return createDirectories(true)
	}

	// Print welcome banner
	printWelcomeBanner()

	// Phase 1: Create directories
	if err := createDirectories(false); err != nil {
		return err
	}

	// Phase 2: Detect tools
	detectTools(providers)

	// Phase 3: Provider-based auth detection
	providerDetections := detectProviderAuth(providers)
	printProviderDetectionResults(providerDetections)

	// Phase 4: Every provider uses the same validated import transaction.
	// A rejected native credential must never be resurrected by legacy backup.
	var prompts *wizardPrompts
	if !quick {
		prompts = &wizardPrompts{reader: bufio.NewReader(cmd.InOrStdin())}
	}
	importedCount, selectedProfiles, importErr := importDetectedAuth(ctx, providerDetections, defaultName, prompts)
	if err := ctx.Err(); err != nil {
		return errors.Join(importErr, err)
	}
	// Phase 5: Browser configuration (optional)
	browserConfigured := false
	if !quick {
		if prompts.err != nil {
			return errors.Join(importErr, prompts.err)
		}
		browserConfigured = setupBrowserConfiguration(prompts)
		if prompts.err != nil {
			return errors.Join(importErr, prompts.err)
		}
	}

	// Phase 6: Shell integration (optional)
	if installShell || (!quick && !noShell && prompts.yesNo("Set up shell integration for seamless usage?", true)) {
		if err := setupShellIntegration(prompts, installShell, selectedProfiles); err != nil {
			return errors.Join(importErr, err)
		}
	}
	if prompts != nil && prompts.err != nil {
		return errors.Join(importErr, prompts.err)
	}

	if autoDiscover && importErr == nil {
		// The interactive steps may take time. Re-read the current configuration
		// so other settings changed during setup are retained.
		saved, err := configureInitDiscovery(ctx, ids, true)
		if err != nil {
			return err
		}
		printDaemonDiscoveryConfiguration(cmd.OutOrStdout(), saved.Configured)
		fmt.Fprintln(cmd.OutOrStdout(), "Start capture with 'caam daemon start', or restart a running daemon with 'caam daemon stop && caam daemon start'.")
	}

	// Phase 7: Print summary; successful imports remain available if another fails.
	printSetupSummaryV2(providerDetections, importedCount, browserConfigured)

	return importErr
}

func printWelcomeBanner() {
	fmt.Println()
	fmt.Println("  ============================================================")
	fmt.Println("          CAAM - Coding Agent Account Manager")
	fmt.Println("        Instant switching for AI coding tools")
	fmt.Println("  ============================================================")
	fmt.Println()
}

func printDiscoveryResults(result *discovery.ScanResult) {
	fmt.Println()
	fmt.Println("Scanning for existing AI tool sessions...")
	fmt.Println()

	if len(result.Found) == 0 {
		fmt.Println("  No existing sessions found.")
		fmt.Println()
		fmt.Println("  To get started:")
		fmt.Println("    1. Log in to your AI tool (claude, codex, or gemini)")
		fmt.Println("    2. Run: caam backup <tool> <profile-name>")
		fmt.Println()
		return
	}

	fmt.Println("  Found:")
	for _, auth := range result.Found {
		status := "logged in"
		if auth.Identity != "" {
			status = fmt.Sprintf("logged in as %s", auth.Identity)
		}
		fmt.Printf("    [OK] %-8s %s (%s)\n", auth.Tool, auth.Path, status)
	}

	for _, tool := range result.NotFound {
		fmt.Printf("    [--] %-8s not found or not logged in\n", tool)
	}
	fmt.Println()
}

func suggestProfileName(auth discovery.DiscoveredAuth) string {
	if auth.Identity != "" {
		// Use email prefix or full identity
		if idx := strings.Index(auth.Identity, "@"); idx > 0 {
			return auth.Identity[:idx]
		}
		// Clean up identity for use as profile name
		name := strings.ReplaceAll(auth.Identity, " ", "_")
		name = strings.ReplaceAll(name, "/", "_")
		if len(name) > 20 {
			name = name[:20]
		}
		return name
	}
	return "main"
}

func getAuthFileSetForTool(tool string) *authfile.AuthFileSet {
	set, ok := authfile.GetAuthFileSet(tool)
	if !ok {
		return nil
	}
	return &set
}

func setupShellIntegration(prompts *wizardPrompts, install bool, profiles map[string]string) error {
	if len(profiles) == 0 {
		return fmt.Errorf("no selected isolated profiles are available for shell integration; import a login or use 'caam shell init' for existing vault accounts")
	}
	fmt.Println()
	fmt.Println("------------------------------------------------------------")
	fmt.Println("  STEP 2: Shell Integration")
	fmt.Println("------------------------------------------------------------")
	fmt.Println()
	fmt.Println("  Shell integration runs each selected isolated profile when")
	fmt.Println("  you invoke its native CLI. Each wrapper keeps that profile's")
	fmt.Println("  environment and session lock; it does not rotate vault accounts.")
	fmt.Println()

	// Detect shell
	shell := detectCurrentShell()
	if shell == "" {
		return fmt.Errorf("shell integration requires SHELL to identify bash, zsh, or fish")
	}
	fmt.Printf("  Detected shell: %s\n", shell)

	// Get the init command
	initLine := getShellInitLine(shell, profiles)
	rcFile := getShellRCFile(shell)

	fmt.Println()
	fmt.Println("  Add this line to your shell config:")
	fmt.Printf("    %s\n", initLine)
	fmt.Println()

	if rcFile == "" {
		return fmt.Errorf("could not locate startup file for %s", shell)
	}
	if install || prompts.yesNo(fmt.Sprintf("  Add to %s now?", rcFile), true) {
		configured, err := appendToShellRC(rcFile, initLine)
		if err != nil {
			return fmt.Errorf("configure shell startup file %s: %w", rcFile, err)
		}
		if !configured {
			fmt.Printf("  [--] Kept existing shell integration in %s.\n", rcFile)
			fmt.Println("  To use these isolated profiles, replace its initialization command with the line above.")
			return nil
		}
		fmt.Printf("  [OK] Configured selected isolated profiles in %s\n", rcFile)
		fmt.Println()
		fmt.Println("  Run this to activate now:")
		fmt.Printf("    source %s\n", rcFile)
	}
	fmt.Println()
	return nil
}

func detectCurrentShell() string {
	shell := os.Getenv("SHELL")
	if shell != "" {
		base := filepath.Base(shell)
		switch base {
		case "fish":
			return "fish"
		case "zsh":
			return "zsh"
		case "bash":
			return "bash"
		}
	}
	return ""
}

func getShellInitLine(shell string, profiles map[string]string) string {
	command := "caam shell init"
	quote := shellQuote
	if shell == "fish" {
		command += " --fish"
		quote = fishQuote
	}
	providers := make([]string, 0, len(profiles))
	for id := range profiles {
		providers = append(providers, id)
	}
	slices.Sort(providers)
	for _, id := range providers {
		command += " --profile " + quote(id+"/"+profiles[id])
	}
	if shell == "fish" {
		return command + " | source"
	}
	return `eval "$(` + command + `)"`
}

func getShellRCFile(shell string) string {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return ""
	}

	switch shell {
	case "fish":
		configDir := os.Getenv("XDG_CONFIG_HOME")
		if !filepath.IsAbs(configDir) {
			configDir = filepath.Join(homeDir, ".config")
		}
		return filepath.Join(configDir, "fish", "config.fish")
	case "zsh":
		if zDotDir := os.Getenv("ZDOTDIR"); filepath.IsAbs(zDotDir) {
			return filepath.Join(zDotDir, ".zshrc")
		}
		return filepath.Join(homeDir, ".zshrc")
	case "bash":
		// Check if .bashrc exists, otherwise .bash_profile
		bashrc := filepath.Join(homeDir, ".bashrc")
		if _, err := os.Stat(bashrc); err == nil {
			return bashrc
		}
		return filepath.Join(homeDir, ".bash_profile")
	default:
		return filepath.Join(homeDir, ".bashrc")
	}
}

func appendToShellRC(rcFile, line string) (bool, error) {
	// Check if line already exists
	content, err := os.ReadFile(rcFile)
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	for _, existing := range strings.Split(string(content), "\n") {
		existing = strings.TrimSpace(existing)
		if !strings.HasPrefix(existing, "#") && strings.Contains(existing, "caam shell init") {
			// Preserve customized or older integration, but do not claim it
			// installs this setup's selected isolated profiles.
			return existing == line, nil
		}
	}

	if err := os.MkdirAll(filepath.Dir(rcFile), 0700); err != nil {
		return false, err
	}
	// Append to file
	f, err := os.OpenFile(rcFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return false, err
	}
	defer f.Close()

	// Add a newline and comment before the init line
	_, err = f.WriteString(fmt.Sprintf("\n# caam shell integration\n%s\n", line))
	return err == nil, err
}

func setupBrowserConfiguration(prompts *wizardPrompts) bool {
	browsers := browser.DetectBrowsers()
	if len(browsers) == 0 {
		return false
	}

	fmt.Println()
	fmt.Println("------------------------------------------------------------")
	fmt.Println("  STEP 2: Browser Profile Configuration (Optional)")
	fmt.Println("------------------------------------------------------------")
	fmt.Println()
	fmt.Println("  Configure browser profiles to automatically use the right")
	fmt.Println("  account during OAuth login (Google, GitHub, etc.).")
	fmt.Println()

	// Show detected browsers
	fmt.Println("  Detected browsers:")
	for i, b := range browsers {
		profileCount := len(b.Profiles)
		fmt.Printf("    [%d] %s (%d profile(s))\n", i+1, b.Name, profileCount)
	}
	fmt.Println("    [0] Skip browser configuration")
	fmt.Println()

	if !prompts.yesNo("Would you like to configure browser profiles?", false) {
		fmt.Println("  Skipping browser configuration.")
		fmt.Println()
		return false
	}

	fmt.Println()

	// Let user select a browser
	browserIdx := prompts.number("  Select browser number:", 0, len(browsers))
	if browserIdx == 0 {
		fmt.Println("  Skipping browser configuration.")
		fmt.Println()
		return false
	}

	selectedBrowser := browsers[browserIdx-1]

	// Show profiles for selected browser
	if len(selectedBrowser.Profiles) == 0 {
		fmt.Printf("  No profiles found in %s.\n", selectedBrowser.Name)
		fmt.Println()
		return false
	}

	fmt.Println()
	fmt.Printf("  Profiles in %s:\n", selectedBrowser.Name)
	for i, p := range selectedBrowser.Profiles {
		displayName := p.Name
		if p.Email != "" {
			displayName = fmt.Sprintf("%s (%s)", p.Name, p.Email)
		}
		if p.IsDefault {
			displayName += " [default]"
		}
		fmt.Printf("    [%d] %s\n", i+1, displayName)
	}
	fmt.Println("    [0] Cancel")
	fmt.Println()

	profileIdx := prompts.number("  Select profile number:", 0, len(selectedBrowser.Profiles))
	if profileIdx == 0 {
		fmt.Println("  Cancelled.")
		fmt.Println()
		return false
	}

	selectedProfile := selectedBrowser.Profiles[profileIdx-1]

	// Save to global config
	fmt.Println()
	fmt.Printf("  Browser: %s\n", selectedBrowser.Name)
	fmt.Printf("  Profile: %s\n", selectedProfile.Name)
	if selectedProfile.Email != "" {
		fmt.Printf("  Account: %s\n", selectedProfile.Email)
	}
	fmt.Println()

	fmt.Printf("  [OK] Configured %s with profile '%s'\n", selectedBrowser.Name, selectedProfile.Name)
	fmt.Println()
	fmt.Println("  This will be used during OAuth logins to automatically")
	fmt.Println("  open the correct browser profile.")
	fmt.Println()

	// Store in global config
	cfg, err := config.Load()
	if err != nil {
		fmt.Printf("  Warning: could not load config: %v\n", err)
		return false
	}

	cfg.BrowserCommand = selectedBrowser.Command
	cfg.BrowserProfileDir = selectedProfile.ID
	cfg.BrowserProfileName = selectedProfile.Name

	if err := cfg.Save(); err != nil {
		fmt.Printf("  Warning: could not save browser config: %v\n", err)
		return false
	}

	return true
}

func (p *wizardPrompts) number(prompt string, min, max int) int {
	for {
		input := p.read(prompt + " ")

		if input == "" {
			return min
		}

		var num int
		if _, err := fmt.Sscanf(input, "%d", &num); err != nil {
			fmt.Printf("  Please enter a number between %d and %d.\n", min, max)
			continue
		}

		if num < min || num > max {
			fmt.Printf("  Please enter a number between %d and %d.\n", min, max)
			continue
		}

		return num
	}
}

func printSetupSummary(result *discovery.ScanResult, savedCount int, browserConfigured bool) {
	fmt.Println()
	fmt.Println("============================================================")
	fmt.Println("  Setup Complete!")
	fmt.Println("============================================================")
	fmt.Println()

	if savedCount > 0 {
		fmt.Printf("  Saved %d profile(s) to vault.\n", savedCount)
	}

	if browserConfigured {
		fmt.Println("  Browser profiles configured for OAuth logins.")
	}
	fmt.Println()

	fmt.Println("  Quick commands:")
	fmt.Println("    caam status      - Show current profiles and status")
	fmt.Println("    caam ls          - List all saved profiles")
	fmt.Println("    caam activate <tool> <profile> - Switch to a profile")
	fmt.Println("    caam run <tool>  - Run with automatic rate limit handling")
	fmt.Println()

	if len(result.NotFound) > 0 {
		fmt.Println("  To add more accounts:")
		for _, tool := range result.NotFound {
			fmt.Printf("    1. Log in to %s\n", tool)
			fmt.Printf("    2. Run: caam backup %s <profile-name>\n", tool)
		}
		fmt.Println()
	}

	fmt.Println("  Happy coding!")
	fmt.Println()
}

func printSetupSummaryV2(detections []ProviderAuthDetection, savedCount int, browserConfigured bool) {
	fmt.Println()
	fmt.Println("============================================================")
	fmt.Println("  Setup Complete!")
	fmt.Println("============================================================")
	fmt.Println()

	if savedCount > 0 {
		fmt.Printf("  Created %d profile(s).\n", savedCount)
	}

	if browserConfigured {
		fmt.Println("  Browser profiles configured for OAuth logins.")
	}
	fmt.Println()

	fmt.Println("  Quick commands:")
	fmt.Println("    caam profile ls  - List isolated profiles")
	fmt.Println("    caam status      - Show current status")
	fmt.Println("    caam exec <tool> <profile> -- [args...]  - Run the tool with its isolated profile")
	fmt.Println()

	// Show providers without auth
	missingAuth := []string{}
	for _, d := range detections {
		if d.Error != nil || d.Detection == nil || !d.Detection.Found {
			missingAuth = append(missingAuth, d.ProviderID)
		}
	}

	if len(missingAuth) > 0 {
		fmt.Println("  To add more accounts:")
		for _, tool := range missingAuth {
			fmt.Printf("    After logging in to %s, run: caam auth import %s\n", tool, tool)
		}
		fmt.Println()
	}

	fmt.Println("  Happy coding!")
	fmt.Println()
}

// createDirectories creates the necessary data directories.
func createDirectories(quiet bool) error {
	if !quiet {
		fmt.Println("Creating directories...")
	}

	dataDir := config.DefaultDataPath()
	configDir := filepath.Dir(config.ConfigPath())

	dirs := []struct {
		path string
		name string
	}{
		{dataDir, "caam data directory"},
		{authfile.DefaultVaultPath(), "vault directory"},
		{profile.DefaultStorePath(), "profiles directory"},
		{configDir, "config directory"},
	}

	for _, dir := range dirs {
		// Check if exists
		if info, err := os.Stat(dir.path); err == nil && info.IsDir() {
			if !quiet {
				fmt.Printf("  [OK] %s already exists\n", dir.name)
			}
			continue
		}

		// Create directory
		if err := os.MkdirAll(dir.path, 0700); err != nil {
			return fmt.Errorf("create %s: %w", dir.name, err)
		}

		if !quiet {
			fmt.Printf("  [OK] Created %s\n", dir.name)
		}
	}

	if !quiet {
		fmt.Println()
	}

	return nil
}

// initProviders resolves the entire selection before probing any native login.
func initProviders(ids []string) ([]provider.Provider, error) {
	if len(ids) == 0 {
		ids = registry.IDs()
	}
	ids = slices.Clone(ids)
	slices.Sort(ids)
	var providers []provider.Provider
	for _, id := range slices.Compact(ids) {
		prov, ok := registry.Get(id)
		if !ok {
			available := registry.IDs()
			slices.Sort(available)
			return nil, fmt.Errorf("unknown provider %q (available: %s)", id, strings.Join(available, ", "))
		}
		providers = append(providers, prov)
	}
	return providers, nil
}

// detectTools checks for installed CLI tools corresponding to selected providers.
func detectTools(providers []provider.Provider) {
	fmt.Println("Detecting CLI tools...")
	for _, prov := range providers {
		path, err := osexec.LookPath(prov.DefaultBin())
		if err == nil {
			fmt.Printf("  [OK] %s found at %s\n", prov.ID(), path)
		} else {
			fmt.Printf("  [--] %s not found\n", prov.ID())
		}
	}
	fmt.Println()
}

type wizardPrompts struct {
	reader *bufio.Reader
	err    error
}

func (p *wizardPrompts) read(prompt string) string {
	if p.err != nil {
		return ""
	}
	fmt.Print(prompt)
	line, err := p.reader.ReadString('\n')
	if err != nil && !(errors.Is(err, io.EOF) && len(line) > 0) {
		p.err = fmt.Errorf("read setup response (use --quick for non-interactive import): %w", err)
		return ""
	}
	return strings.TrimSpace(line)
}

func (p *wizardPrompts) yesNo(prompt string, defaultYes bool) bool {
	suffix := " [Y/n]: "
	if !defaultYes {
		suffix = " [y/N]: "
	}

	input := strings.ToLower(p.read(prompt + suffix))
	if p.err != nil {
		return false
	}

	if input == "" {
		return defaultYes
	}
	return input == "y" || input == "yes"
}

// ProviderAuthDetection holds detection results for a single provider.
type ProviderAuthDetection struct {
	ProviderID  string
	DisplayName string
	Detection   *provider.AuthDetection
	Error       error
}

func (d ProviderAuthDetection) importSource() (*provider.AuthLocation, error) {
	if d.Error != nil {
		return nil, fmt.Errorf("detect %s auth: %w", d.ProviderID, d.Error)
	}
	if d.Detection == nil || d.Detection.Provider != d.ProviderID {
		return nil, fmt.Errorf("%s returned an inconsistent auth detection result", d.ProviderID)
	}
	if !d.Detection.Found {
		return nil, nil
	}
	loc := d.Detection.Primary
	if loc == nil || !loc.Exists || !loc.IsValid || strings.TrimSpace(loc.Path) == "" {
		return nil, fmt.Errorf("%s reported an incomplete or invalid auth source", d.ProviderID)
	}
	return loc, nil
}

type initPlanRow struct {
	Provider    string `json:"provider"`
	Profile     string `json:"profile"`
	Action      string `json:"action"`
	Source      string `json:"source,omitempty"`
	Destination string `json:"destination"`
	Error       string `json:"error,omitempty"`
}

type initPlan struct {
	SchemaVersion int                `json:"schema_version"`
	DataDirectory string             `json:"data_directory"`
	MigrateFrom   string             `json:"migrate_from,omitempty"`
	ShellRC       string             `json:"shell_startup_file,omitempty"`
	ShellInit     string             `json:"shell_init,omitempty"`
	Profiles      []initPlanRow      `json:"profiles"`
	AutoDiscovery *initDiscoveryPlan `json:"auto_discovery,omitempty"`
}

type initDiscoveryPlan struct {
	Path       string                  `json:"path"`
	Changed    bool                    `json:"changed"`
	Configured daemonDiscoverySettings `json:"configured"`
}

func configureInitDiscovery(ctx context.Context, ids []string, apply bool) (*initDiscoveryPlan, error) {
	cfg, err := normalizedDaemonConfig(config.LoadStoredSPMConfig())
	if err != nil {
		return nil, err
	}
	next := cfg.Daemon.Discovery
	next.Enabled = true
	if len(ids) != 0 {
		next.Providers, err = watchProviderNames(ids)
		if err != nil {
			return nil, err
		}
		slices.Sort(next.Providers)
	}
	changed, err := updateDaemonDiscovery(ctx, cfg, next, apply)
	if err != nil {
		return nil, err
	}
	return &initDiscoveryPlan{Path: config.SPMConfigPath(), Changed: changed, Configured: daemonDiscoveryConfiguration(next)}, nil
}

func previewInit(ctx context.Context, out io.Writer, providers []provider.Provider, name string, installShell, asJSON bool, discoveryPlan *initDiscoveryPlan) error {
	legacy, err := config.DataMigrationSource()
	if err != nil {
		return err
	}
	plan := initPlan{SchemaVersion: 1, DataDirectory: config.DefaultDataPath(), MigrateFrom: legacy, Profiles: []initPlanRow{}, AutoDiscovery: discoveryPlan}
	if installShell {
		shell := detectCurrentShell()
		if shell == "" {
			return fmt.Errorf("shell integration requires SHELL to identify bash, zsh, or fish")
		}
		plan.ShellRC = getShellRCFile(shell)
		if plan.ShellRC == "" {
			return fmt.Errorf("could not locate startup file for %s", shell)
		}
	}
	var failures []error
	shellProfiles := make(map[string]string)
	for _, prov := range providers {
		if err := ctx.Err(); err != nil {
			return err
		}
		detection, detectErr := prov.DetectExistingAuth()
		d := ProviderAuthDetection{ProviderID: prov.ID(), Detection: detection, Error: detectErr}
		loc, err := d.importSource()
		row := initPlanRow{Provider: prov.ID(), Profile: name, Destination: profileStore.ProfilePath(prov.ID(), name)}
		switch {
		case err != nil:
			row.Action = "error"
			row.Error = fmt.Sprintf("Could not inspect native credentials. Run 'caam auth detect %s' for details.", prov.ID())
			failures = append(failures, fmt.Errorf("%s: %s", prov.ID(), row.Error))
		case loc == nil:
			row.Action = "no_usable_login"
		default:
			row.Source = loc.Path
			row.Action = "attempt_import"
			paths := []string{row.Destination}
			if legacy != "" {
				paths = append(paths, filepath.Join(legacy, "profiles", prov.ID(), name))
			}
			for _, path := range paths {
				_, statErr := os.Lstat(path)
				if statErr == nil {
					store := profile.NewStore(filepath.Dir(filepath.Dir(path)))
					_, check, loadErr := store.LoadRegistration(prov.ID(), name)
					if loadErr == nil {
						loadErr = check()
					}
					if loadErr != nil {
						row.Action, row.Error = "error", loadErr.Error()
						failures = append(failures, loadErr)
					} else {
						row.Action = "keep_existing"
					}
					break
				}
				if !os.IsNotExist(statErr) {
					row.Action, row.Error = "error", statErr.Error()
					failures = append(failures, statErr)
					break
				}
			}
		}
		plan.Profiles = append(plan.Profiles, row)
		if row.Action == "attempt_import" || row.Action == "keep_existing" {
			shellProfiles[prov.ID()] = name
		}
	}
	if installShell {
		if len(shellProfiles) == 0 {
			failures = append(failures, fmt.Errorf("no selected isolated profiles are available for shell integration"))
		} else {
			plan.ShellInit = getShellInitLine(detectCurrentShell(), shellProfiles)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if asJSON {
		err = json.NewEncoder(out).Encode(plan)
	} else {
		var report strings.Builder
		fmt.Fprintf(&report, "Unattended setup preview for %s\n", plan.DataDirectory)
		if legacy != "" {
			fmt.Fprintf(&report, "Legacy data to migrate on setup: %s\n", legacy)
		}
		for _, row := range plan.Profiles {
			fmt.Fprintf(&report, "  %s/%s: %s", row.Provider, row.Profile, row.Action)
			if row.Source != "" {
				fmt.Fprintf(&report, " (%s -> %s)", row.Source, row.Destination)
			}
			if row.Error != "" {
				fmt.Fprintf(&report, " (%s)", row.Error)
			}
			report.WriteByte('\n')
		}
		if plan.ShellRC != "" {
			fmt.Fprintf(&report, "Configure shell integration in %s\n", plan.ShellRC)
			if plan.ShellInit != "" {
				fmt.Fprintf(&report, "  %s\n", plan.ShellInit)
			}
		}
		if plan.AutoDiscovery != nil {
			if plan.AutoDiscovery.Changed {
				fmt.Fprintf(&report, "Would update daemon configuration in %s\n", plan.AutoDiscovery.Path)
			} else {
				fmt.Fprintf(&report, "Keep existing daemon configuration in %s\n", plan.AutoDiscovery.Path)
			}
			printDaemonDiscoveryConfiguration(&report, plan.AutoDiscovery.Configured)
		}
		report.WriteString("Run with --quick in place of --dry-run to validate and import the selected logins.\n")
		_, err = io.WriteString(out, report.String())
	}
	return errors.Join(append(failures, err)...)
}

// detectProviderAuth uses the new provider-based detection system.
func detectProviderAuth(providers []provider.Provider) []ProviderAuthDetection {
	var results []ProviderAuthDetection

	for _, prov := range providers {
		detection, err := prov.DetectExistingAuth()
		results = append(results, ProviderAuthDetection{
			ProviderID:  prov.ID(),
			DisplayName: prov.DisplayName(),
			Detection:   detection,
			Error:       err,
		})
	}

	return results
}

// printProviderDetectionResults shows detection results with detailed info.
func printProviderDetectionResults(detections []ProviderAuthDetection) {
	fmt.Println()
	fmt.Println("Checking for existing auth credentials...")
	fmt.Println()

	foundCount := 0
	for _, d := range detections {
		if d.Error != nil {
			fmt.Printf("  [!] %s: error checking (%v)\n", d.DisplayName, d.Error)
			continue
		}

		if d.Detection == nil || !d.Detection.Found {
			fmt.Printf("  [--] %s: no existing auth detected\n", d.DisplayName)
			continue
		}
		if d.Detection.Primary == nil || !d.Detection.Primary.Exists || !d.Detection.Primary.IsValid || d.Detection.Primary.Path == "" {
			fmt.Printf("  [!] %s: detected source is not a complete usable credential\n", d.DisplayName)
			continue
		}

		foundCount++
		if d.Detection.Primary != nil {
			loc := d.Detection.Primary
			status := "valid"
			if !loc.IsValid {
				status = loc.ValidationError
			}
			modTime := ""
			if !loc.LastModified.IsZero() {
				modTime = fmt.Sprintf(" (modified %s)", formatTimeAgo(loc.LastModified))
			}
			fmt.Printf("  [OK] %s: %s%s\n", d.DisplayName, shortenHomePath(loc.Path), modTime)
			fmt.Printf("       Status: %s\n", status)
		}

		if d.Detection.Warning != "" {
			fmt.Printf("       Warning: %s\n", d.Detection.Warning)
		}
	}
	fmt.Println()

	if foundCount == 0 {
		fmt.Println("  No existing auth credentials found.")
		fmt.Println()
		fmt.Println("  To get started:")
		fmt.Println("    1. Log in to the provider CLI.")
		fmt.Println("    2. Run: caam auth import <tool>")
		fmt.Println()
	}
}

// importDetectedAuth imports detected auth credentials into profiles.
func importDetectedAuth(ctx context.Context, detections []ProviderAuthDetection, defaultName string, prompts *wizardPrompts) (int, map[string]string, error) {
	if err := ctx.Err(); err != nil {
		return 0, nil, err
	}
	if registry == nil || profileStore == nil {
		return 0, nil, fmt.Errorf("provider registry or profile store is unavailable")
	}
	fmt.Println("------------------------------------------------------------")
	fmt.Println("  IMPORT: Create Profiles from Detected Auth")
	fmt.Println("------------------------------------------------------------")
	fmt.Println()
	fmt.Println("  Import detected credentials to create profiles that you")
	fmt.Println("  can switch between without re-authenticating.")
	fmt.Println()

	importedCount := 0
	selectedProfiles := make(map[string]string)
	var failures []error

	for _, d := range detections {
		if err := ctx.Err(); err != nil {
			return importedCount, selectedProfiles, errors.Join(append(failures, err)...)
		}
		loc, err := d.importSource()
		if err != nil {
			failures = append(failures, err)
			continue
		}
		if loc == nil {
			continue
		}

		prov, ok := registry.Get(d.ProviderID)
		if !ok {
			failures = append(failures, fmt.Errorf("unknown detected provider %s", d.ProviderID))
			continue
		}

		// Check if profile already exists
		profileName := defaultName
		if prompts != nil {
			if !prompts.yesNo(fmt.Sprintf("  Import %s auth as a profile?", d.DisplayName), true) {
				if prompts.err != nil {
					break
				}
				fmt.Println("  Skipped.")
				continue
			}
			if answer := prompts.read(fmt.Sprintf("  Profile name [%s]: ", defaultName)); answer != "" {
				profileName = answer
			}
			if prompts.err != nil {
				break
			}
		}

		if err := validateAddProfileName(profileName); err != nil {
			failures = append(failures, fmt.Errorf("invalid %s profile name: %w", d.ProviderID, err))
			continue
		}
		if profileStore.Exists(d.ProviderID, profileName) {
			_, check, loadErr := profileStore.LoadRegistration(d.ProviderID, profileName)
			if loadErr == nil {
				loadErr = check()
			}
			if loadErr != nil {
				failures = append(failures, fmt.Errorf("inspect existing %s/%s: %w", d.ProviderID, profileName, loadErr))
				continue
			}
			fmt.Printf("  [--] %s: profile '%s' already exists, skipping\n", d.DisplayName, profileName)
			selectedProfiles[d.ProviderID] = profileName
			continue
		}
		fmt.Printf("  Importing %s auth as '%s'...\n", d.DisplayName, profileName)
		_, err = importAuthProfile(ctx, prov, profileName, loc.Path, "Imported during caam init", false, guardDetectedImport(d.Detection))
		if err != nil {
			fmt.Printf("  [!] Error importing auth: %v\n", err)
			failures = append(failures, fmt.Errorf("import %s auth: %w", d.ProviderID, err))
			continue
		}

		fmt.Printf("  [OK] Created %s/%s\n", d.ProviderID, profileName)
		selectedProfiles[d.ProviderID] = profileName
		importedCount++
	}

	fmt.Println()
	return importedCount, selectedProfiles, errors.Join(failures...)
}

// shortenHomePath replaces home directory with ~.
func shortenHomePath(path string) string {
	home, err := os.UserHomeDir()
	if err != nil {
		return path
	}
	if strings.HasPrefix(path, home) {
		return "~" + path[len(home):]
	}
	return path
}
