// Package cmd implements the CLI commands for caam.
package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/agent"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/deploy"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/keychain"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/agy"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/claude"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/codex"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/cursor"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/gemini"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/grok"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/opencode"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/refresh"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/usage"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/version"
)

// CheckResult represents the result of a single diagnostic check.
type CheckResult struct {
	Name    string `json:"name"`
	Status  string `json:"status"` // "pass", "warn", "fail", "fixed"
	Message string `json:"message"`
	Details string `json:"details,omitempty"`
}

// DoctorReport contains all diagnostic check results.
type DoctorReport struct {
	Timestamp       string        `json:"timestamp"`
	OverallOK       bool          `json:"overall_ok"`
	PassCount       int           `json:"pass_count"`
	WarnCount       int           `json:"warn_count"`
	FailCount       int           `json:"fail_count"`
	FixedCount      int           `json:"fixed_count"`
	CLITools        []CheckResult `json:"cli_tools"`
	Dependencies    []CheckResult `json:"dependencies"`
	Directories     []CheckResult `json:"directories"`
	Config          []CheckResult `json:"config"`
	Profiles        []CheckResult `json:"profiles"`
	Locks           []CheckResult `json:"locks"`
	AuthFiles       []CheckResult `json:"auth_files"`
	TokenValidation []CheckResult `json:"token_validation,omitempty"`
	Distributed     []CheckResult `json:"distributed,omitempty"`
}

// DependencySpec defines an optional external dependency with install hints.
type DependencySpec struct {
	// Name is the dependency name (for display).
	Name string

	// Binaries are the executable names to search for in PATH.
	Binaries []string

	// Description explains what this dependency enables.
	Description string

	// Required means caam won't work properly without it.
	Required bool

	// Feature describes which caam feature needs this dependency.
	Feature string

	// InstallLinux is the command to install on Linux.
	InstallLinux string

	// InstallMacOS is the command to install on macOS.
	InstallMacOS string

	// InstallWindows is the command to install on Windows.
	InstallWindows string

	// CustomCheck allows for special validation logic (e.g., checking playwright browsers).
	CustomCheck func() (bool, string)
}

var doctorCmd = &cobra.Command{
	Use:   "doctor",
	Short: "Diagnose setup issues and check dependencies",
	Long: `Runs diagnostic checks on your caam installation and reports any issues.

Checks performed:
  - CLI tools: Are codex, claude, gemini installed and in PATH?
  - Dependencies: Are optional tools (gum, wezterm, tailscale, playwright, etc.) available?
  - Data directories: Do vault/profiles directories exist with correct permissions?
  - Config: Is the configuration valid?
  - Profiles: Are all isolated profiles valid? Any broken symlinks?
  - Locks: Are there any stale lock files from crashed processes?
  - Auth files: Do auth files exist for each provider?
  - Token validation (with --validate): Check saved vault and isolated credentials and known expiry

Flags:
  --fix       Attempt to fix issues (create directories, clean stale locks)
  --json      Output results in JSON format for scripting
  --validate  Add passive checks of saved vault and isolated credentials (does not prove provider acceptance)
  --auto      Automatically install missing optional dependencies (prompts for confirmation unless --yes)
  --yes       Skip confirmation prompts when using --auto`,
	RunE: func(cmd *cobra.Command, args []string) error {
		fix, _ := cmd.Flags().GetBool("fix")
		jsonOutput, _ := cmd.Flags().GetBool("json")
		validate, _ := cmd.Flags().GetBool("validate")
		autoInstall, _ := cmd.Flags().GetBool("auto")
		skipConfirm, _ := cmd.Flags().GetBool("yes")

		report := runDoctorChecks(fix, validate, autoInstall, skipConfirm)

		if jsonOutput {
			data, err := json.MarshalIndent(report, "", "  ")
			if err != nil {
				return err
			}
			fmt.Println(string(data))
			return nil
		}

		printDoctorReport(report, validate)

		if !report.OverallOK {
			return fmt.Errorf("found %d issues (%d warnings, %d failures)",
				report.WarnCount+report.FailCount, report.WarnCount, report.FailCount)
		}
		return nil
	},
}

func init() {
	rootCmd.AddCommand(doctorCmd)
	doctorCmd.Flags().Bool("fix", false, "attempt to fix issues")
	doctorCmd.Flags().Bool("json", false, "output in JSON format")
	doctorCmd.Flags().Bool("validate", false, "passively validate saved vault and isolated credentials")
	doctorCmd.Flags().Bool("auto", false, "automatically install missing optional dependencies")
	doctorCmd.Flags().BoolP("yes", "y", false, "skip confirmation prompts when using --auto")
}

func runDoctorChecks(fix bool, validate bool, autoInstall bool, skipConfirm bool) *DoctorReport {
	report := &DoctorReport{
		Timestamp: time.Now().Format(time.RFC3339),
	}

	// Check CLI tools
	report.CLITools = checkCLITools()

	// Check external dependencies
	report.Dependencies = checkDependencies(autoInstall, skipConfirm)

	// Check directories
	report.Directories = checkDirectories(fix)

	// Check config
	report.Config = checkConfig()

	// Check profiles
	report.Profiles = checkProfiles(fix)

	// Check locks
	report.Locks = checkLocks(fix)

	// Check auth files
	report.AuthFiles = checkAuthFiles()

	// Check distributed auth recovery (only when this machine runs the agent)
	report.Distributed = checkDistributed(context.Background(), agent.DefaultConfigPath())

	// Check token validation (if requested)
	if validate {
		report.TokenValidation = checkTokenValidation()
	}

	// Calculate totals
	allChecks := append(report.CLITools, report.Dependencies...)
	allChecks = append(allChecks, report.Directories...)
	allChecks = append(allChecks, report.Config...)
	allChecks = append(allChecks, report.Profiles...)
	allChecks = append(allChecks, report.Locks...)
	allChecks = append(allChecks, report.AuthFiles...)
	allChecks = append(allChecks, report.TokenValidation...)
	allChecks = append(allChecks, report.Distributed...)

	for _, check := range allChecks {
		switch check.Status {
		case "pass":
			report.PassCount++
		case "warn":
			report.WarnCount++
		case "fail":
			report.FailCount++
		case "fixed":
			report.FixedCount++
			report.PassCount++
		}
	}

	report.OverallOK = report.FailCount == 0

	return report
}

func checkCLITools() []CheckResult {
	var results []CheckResult

	toolBinaries := map[string][]string{
		"codex":  {"codex"},
		"claude": {"claude"},
		"gemini": {"gemini"},
	}

	for tool, binaries := range toolBinaries {
		found := false
		var foundPath string

		for _, bin := range binaries {
			path, err := osexec.LookPath(bin)
			if err == nil {
				found = true
				foundPath = path
				break
			}
		}

		if found {
			results = append(results, CheckResult{
				Name:    tool,
				Status:  "pass",
				Message: fmt.Sprintf("found at %s", foundPath),
			})
		} else {
			results = append(results, CheckResult{
				Name:    tool,
				Status:  "warn",
				Message: "not found in PATH",
				Details: fmt.Sprintf("Install %s to use caam with this tool", tool),
			})
		}
	}

	return results
}

// getDependencySpecs returns the list of optional dependencies to check.
func getDependencySpecs() []DependencySpec {
	return []DependencySpec{
		{
			Name:           "gum",
			Binaries:       []string{"gum"},
			Description:    "Charm's tool for glamorous shell scripts (enhanced TUI prompts)",
			Required:       false,
			Feature:        "enhanced interactive prompts",
			InstallLinux:   "sudo mkdir -p /etc/apt/keyrings && curl -fsSL https://repo.charm.sh/apt/gpg.key | sudo gpg --dearmor -o /etc/apt/keyrings/charm.gpg && echo 'deb [signed-by=/etc/apt/keyrings/charm.gpg] https://repo.charm.sh/apt/ * *' | sudo tee /etc/apt/sources.list.d/charm.list && sudo apt update && sudo apt install gum",
			InstallMacOS:   "brew install gum",
			InstallWindows: "scoop install charm-gum",
		},
		{
			Name:           "wezterm",
			Binaries:       []string{"wezterm"},
			Description:    "WezTerm terminal emulator CLI for session management",
			Required:       false,
			Feature:        "session recovery and batch login automation (caam wezterm recover)",
			InstallLinux:   "# See https://wezfurlong.org/wezterm/install/linux.html",
			InstallMacOS:   "brew install --cask wezterm",
			InstallWindows: "scoop install wezterm",
		},
		{
			Name:           "tailscale",
			Binaries:       []string{"tailscale"},
			Description:    "Mesh VPN for secure distributed setup",
			Required:       false,
			Feature:        "distributed auth coordination across machines",
			InstallLinux:   "curl -fsSL https://tailscale.com/install.sh | sh",
			InstallMacOS:   "brew install tailscale",
			InstallWindows: "# Download from https://tailscale.com/download",
		},
		{
			Name:           "node",
			Binaries:       []string{"node", "nodejs"},
			Description:    "Node.js runtime (required for Playwright)",
			Required:       false,
			Feature:        "Playwright browser automation",
			InstallLinux:   "curl -fsSL https://deb.nodesource.com/setup_lts.x | sudo -E bash - && sudo apt-get install -y nodejs",
			InstallMacOS:   "brew install node",
			InstallWindows: "scoop install nodejs-lts",
		},
		{
			Name:           "playwright",
			Binaries:       []string{"playwright", "npx"},
			Description:    "Browser automation framework for OAuth flows",
			Required:       false,
			Feature:        "automated browser-based OAuth login",
			InstallLinux:   "npm install -g playwright && npx playwright install chromium",
			InstallMacOS:   "npm install -g playwright && npx playwright install chromium",
			InstallWindows: "npm install -g playwright && npx playwright install chromium",
			CustomCheck:    checkPlaywright,
		},
		{
			Name:           "jq",
			Binaries:       []string{"jq"},
			Description:    "Command-line JSON processor",
			Required:       false,
			Feature:        "JSON output processing in scripts",
			InstallLinux:   "sudo apt install jq",
			InstallMacOS:   "brew install jq",
			InstallWindows: "scoop install jq",
		},
		{
			Name:           "gh",
			Binaries:       []string{"gh"},
			Description:    "GitHub CLI for repository operations",
			Required:       false,
			Feature:        "GitHub integration",
			InstallLinux:   "sudo apt install gh",
			InstallMacOS:   "brew install gh",
			InstallWindows: "scoop install gh",
		},
		{
			Name:           "ssh",
			Binaries:       []string{"ssh"},
			Description:    "Secure Shell client",
			Required:       false,
			Feature:        "remote profile execution",
			InstallLinux:   "sudo apt install openssh-client",
			InstallMacOS:   "# Pre-installed on macOS",
			InstallWindows: "# Use Windows OpenSSH or Git Bash",
		},
		{
			Name:           "chrome",
			Binaries:       []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser"},
			Description:    "Chrome or Chromium browser for OAuth flows",
			Required:       false,
			Feature:        "browser-based OAuth login",
			InstallLinux:   "# Download from https://www.google.com/chrome/ or: sudo apt install chromium-browser",
			InstallMacOS:   "brew install --cask google-chrome",
			InstallWindows: "# Download from https://www.google.com/chrome/",
		},
	}
}

// checkPlaywright performs a custom check for Playwright installation including browser availability.
func checkPlaywright() (bool, string) {
	// First check if npx is available
	if _, err := osexec.LookPath("npx"); err != nil {
		return false, "npx not found (install Node.js first)"
	}

	// Check if playwright can show version
	cmd := osexec.Command("npx", "playwright", "--version")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return false, "playwright not installed (run: npm install -g playwright)"
	}

	version := strings.TrimSpace(string(output))

	// Check if Chromium browser is installed
	cmd = osexec.Command("npx", "playwright", "install", "--dry-run", "chromium")
	if err := cmd.Run(); err != nil {
		return true, fmt.Sprintf("v%s (chromium browser not installed, run: npx playwright install chromium)", version)
	}

	return true, fmt.Sprintf("v%s with chromium", version)
}

// checkDependencies verifies optional external dependencies are available.
func checkDependencies(autoInstall bool, skipConfirm bool) []CheckResult {
	var results []CheckResult
	specs := getDependencySpecs()

	for _, spec := range specs {
		result := checkSingleDependency(spec, autoInstall, skipConfirm)
		results = append(results, result)
	}

	return results
}

// checkSingleDependency checks if a single dependency is available.
func checkSingleDependency(spec DependencySpec, autoInstall bool, skipConfirm bool) CheckResult {
	// First, if there's a custom check, use it
	if spec.CustomCheck != nil {
		ok, details := spec.CustomCheck()
		if ok {
			return CheckResult{
				Name:    spec.Name,
				Status:  "pass",
				Message: details,
			}
		}
		// Custom check failed, but might have partial info in details
		return CheckResult{
			Name:    spec.Name,
			Status:  "warn",
			Message: "partially installed",
			Details: fmt.Sprintf("%s. Feature: %s", details, spec.Feature),
		}
	}

	// Standard binary lookup
	var foundPath string
	for _, bin := range spec.Binaries {
		path, err := osexec.LookPath(bin)
		if err == nil {
			foundPath = path
			break
		}
	}

	if foundPath != "" {
		// Get version if possible
		version := getToolVersion(spec.Name, foundPath)
		msg := fmt.Sprintf("found at %s", foundPath)
		if version != "" {
			msg = fmt.Sprintf("%s (%s)", version, foundPath)
		}
		return CheckResult{
			Name:    spec.Name,
			Status:  "pass",
			Message: msg,
		}
	}

	// Not found - determine install command based on OS
	installCmd := getInstallCommand(spec)
	status := "warn"
	if spec.Required {
		status = "fail"
	}

	details := fmt.Sprintf("Feature: %s\nInstall: %s", spec.Feature, installCmd)

	// If autoInstall is enabled, try to install
	if autoInstall && installCmd != "" && !strings.HasPrefix(installCmd, "#") {
		if !skipConfirm {
			// In non-interactive mode we would prompt, but for now just show what would be installed
			details = fmt.Sprintf("Feature: %s\nWould install: %s\n(Use --yes to skip confirmation)", spec.Feature, installCmd)
		} else {
			// Actually try to install
			installResult := tryInstallDependency(spec.Name, installCmd)
			if installResult.success {
				return CheckResult{
					Name:    spec.Name,
					Status:  "fixed",
					Message: "installed successfully",
					Details: installResult.output,
				}
			}
			details = fmt.Sprintf("Installation failed: %s\nCommand: %s", installResult.output, installCmd)
		}
	}

	return CheckResult{
		Name:    spec.Name,
		Status:  status,
		Message: "not found in PATH",
		Details: details,
	}
}

// getInstallCommand returns the OS-appropriate install command for a dependency.
func getInstallCommand(spec DependencySpec) string {
	switch runtime.GOOS {
	case "linux":
		return spec.InstallLinux
	case "darwin":
		return spec.InstallMacOS
	case "windows":
		return spec.InstallWindows
	default:
		return spec.InstallLinux // Default to Linux
	}
}

// getToolVersion attempts to get the version of an installed tool.
func getToolVersion(name, path string) string {
	var cmd *osexec.Cmd

	switch name {
	case "gum":
		cmd = osexec.Command(path, "--version")
	case "wezterm":
		cmd = osexec.Command(path, "--version")
	case "tailscale":
		cmd = osexec.Command(path, "version")
	case "node":
		cmd = osexec.Command(path, "--version")
	case "jq":
		cmd = osexec.Command(path, "--version")
	case "gh":
		cmd = osexec.Command(path, "--version")
	case "ssh":
		cmd = osexec.Command(path, "-V")
	case "chrome":
		cmd = osexec.Command(path, "--version")
	default:
		return ""
	}

	output, err := cmd.CombinedOutput()
	if err != nil {
		return ""
	}

	version := strings.TrimSpace(string(output))
	// Take just the first line if multi-line
	if idx := strings.Index(version, "\n"); idx > 0 {
		version = version[:idx]
	}
	// Limit length
	if len(version) > 50 {
		version = version[:50] + "..."
	}
	return version
}

// installResult holds the result of an installation attempt.
type installResult struct {
	success bool
	output  string
}

// tryInstallDependency attempts to install a dependency using the provided command.
func tryInstallDependency(name, installCmd string) installResult {
	// For safety, we only execute certain well-known package manager commands
	// This prevents arbitrary command execution
	allowedPrefixes := []string{
		"brew install",
		"brew install --cask",
		"sudo apt install",
		"sudo apt-get install",
		"scoop install",
		"npm install",
		"npx playwright install",
	}

	isAllowed := false
	for _, prefix := range allowedPrefixes {
		if strings.HasPrefix(installCmd, prefix) {
			isAllowed = true
			break
		}
	}

	if !isAllowed {
		return installResult{
			success: false,
			output:  "complex install command - please run manually",
		}
	}

	// Parse the command
	parts := strings.Fields(installCmd)
	if len(parts) < 2 {
		return installResult{
			success: false,
			output:  "invalid install command",
		}
	}

	fmt.Printf("  Installing %s: %s\n", name, installCmd)

	cmd := osexec.Command(parts[0], parts[1:]...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin

	err := cmd.Run()
	if err != nil {
		return installResult{
			success: false,
			output:  err.Error(),
		}
	}

	return installResult{
		success: true,
		output:  "installation complete",
	}
}

func checkDirectories(fix bool) []CheckResult {
	var results []CheckResult

	dataDir := config.DefaultDataPath()

	dirs := []struct {
		path string
		name string
	}{
		{dataDir, "caam data directory"},
		{filepath.Join(dataDir, "vault"), "vault directory"},
		{filepath.Join(dataDir, "profiles"), "profiles directory"},
	}

	for _, dir := range dirs {
		info, err := os.Stat(dir.path)
		if os.IsNotExist(err) {
			if fix {
				if err := os.MkdirAll(dir.path, 0700); err != nil {
					results = append(results, CheckResult{
						Name:    dir.name,
						Status:  "fail",
						Message: "missing and could not create",
						Details: err.Error(),
					})
				} else {
					results = append(results, CheckResult{
						Name:    dir.name,
						Status:  "fixed",
						Message: fmt.Sprintf("created %s", dir.path),
					})
				}
			} else {
				results = append(results, CheckResult{
					Name:    dir.name,
					Status:  "warn",
					Message: fmt.Sprintf("missing: %s", dir.path),
					Details: "Run with --fix to create",
				})
			}
		} else if err != nil {
			results = append(results, CheckResult{
				Name:    dir.name,
				Status:  "fail",
				Message: fmt.Sprintf("error checking: %s", dir.path),
				Details: err.Error(),
			})
		} else if !info.IsDir() {
			results = append(results, CheckResult{
				Name:    dir.name,
				Status:  "fail",
				Message: fmt.Sprintf("exists but is not a directory: %s", dir.path),
			})
		} else {
			// Check permissions
			mode := info.Mode().Perm()
			if mode&0077 != 0 {
				results = append(results, CheckResult{
					Name:    dir.name,
					Status:  "warn",
					Message: fmt.Sprintf("permissions too open: %s (mode %04o)", dir.path, mode),
					Details: "Consider running: chmod 700 " + dir.path,
				})
			} else {
				results = append(results, CheckResult{
					Name:    dir.name,
					Status:  "pass",
					Message: fmt.Sprintf("exists (mode %04o)", mode),
				})
			}
		}
	}

	return results
}

func checkConfig() []CheckResult {
	var results []CheckResult

	homeDir, _ := os.UserHomeDir()
	xdgConfig := os.Getenv("XDG_CONFIG_HOME")
	if xdgConfig == "" {
		xdgConfig = filepath.Join(homeDir, ".config")
	}

	configPath := filepath.Join(xdgConfig, "caam", "config.json")

	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		results = append(results, CheckResult{
			Name:    "config.json",
			Status:  "pass",
			Message: "not present (using defaults)",
			Details: "Optional: create " + configPath,
		})
	} else if err != nil {
		results = append(results, CheckResult{
			Name:    "config.json",
			Status:  "fail",
			Message: "error checking config",
			Details: err.Error(),
		})
	} else {
		// Try to load config
		_, err := config.Load()
		if err != nil {
			results = append(results, CheckResult{
				Name:    "config.json",
				Status:  "fail",
				Message: "invalid configuration",
				Details: err.Error(),
			})
		} else {
			results = append(results, CheckResult{
				Name:    "config.json",
				Status:  "pass",
				Message: "valid",
			})
		}
	}

	return results
}

func checkProfiles(fix bool) []CheckResult {
	var results []CheckResult

	// Guard against nil profileStore (e.g., in tests)
	if profileStore == nil {
		results = append(results, CheckResult{
			Name:    "profiles",
			Status:  "warn",
			Message: "profile store not initialized",
		})
		return results
	}

	allProfiles, err := profileStore.ListAll()
	if err != nil {
		results = append(results, CheckResult{
			Name:    "profiles",
			Status:  "fail",
			Message: "error listing profiles",
			Details: err.Error(),
		})
		return results
	}

	if len(allProfiles) == 0 {
		results = append(results, CheckResult{
			Name:    "profiles",
			Status:  "pass",
			Message: "no isolated profiles configured",
		})
		return results
	}

	for provider, profiles := range allProfiles {
		for _, prof := range profiles {
			// Check if home directory exists
			homePath := prof.HomePath()
			if _, err := os.Stat(homePath); os.IsNotExist(err) {
				results = append(results, CheckResult{
					Name:    fmt.Sprintf("%s/%s", provider, prof.Name),
					Status:  "warn",
					Message: "missing home directory",
					Details: homePath,
				})
			} else if err != nil {
				results = append(results, CheckResult{
					Name:    fmt.Sprintf("%s/%s", provider, prof.Name),
					Status:  "fail",
					Message: "error checking home directory",
					Details: err.Error(),
				})
			} else {
				// Check for broken symlinks in home
				brokenLinks := checkBrokenSymlinks(homePath)
				if len(brokenLinks) > 0 {
					results = append(results, CheckResult{
						Name:    fmt.Sprintf("%s/%s", provider, prof.Name),
						Status:  "warn",
						Message: fmt.Sprintf("%d broken symlink(s)", len(brokenLinks)),
						Details: strings.Join(brokenLinks, ", "),
					})
				} else {
					results = append(results, CheckResult{
						Name:    fmt.Sprintf("%s/%s", provider, prof.Name),
						Status:  "pass",
						Message: "OK",
					})
				}
			}
		}
	}

	return results
}

func checkBrokenSymlinks(dir string) []string {
	var broken []string

	entries, err := os.ReadDir(dir)
	if err != nil {
		return broken
	}

	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		info, err := os.Lstat(path)
		if err != nil {
			continue
		}

		if info.Mode()&os.ModeSymlink != 0 {
			// It's a symlink - check if target exists
			target, err := os.Readlink(path)
			if err != nil {
				broken = append(broken, entry.Name())
				continue
			}

			// Resolve relative to symlink location
			if !filepath.IsAbs(target) {
				target = filepath.Join(dir, target)
			}

			if _, err := os.Stat(target); os.IsNotExist(err) {
				broken = append(broken, entry.Name())
			}
		}
	}

	return broken
}

func checkLocks(fix bool) []CheckResult {
	var results []CheckResult

	// Guard against nil profileStore (e.g., in tests)
	if profileStore == nil {
		return results
	}

	allProfiles, err := profileStore.ListAll()
	if err != nil {
		return results
	}

	for provider, profiles := range allProfiles {
		for _, prof := range profiles {
			if !prof.IsLocked() {
				continue
			}

			info, err := prof.GetLockInfo()
			if err != nil {
				results = append(results, CheckResult{
					Name:    fmt.Sprintf("%s/%s lock", provider, prof.Name),
					Status:  "warn",
					Message: "could not read lock file",
					Details: err.Error(),
				})
				continue
			}

			if info == nil {
				// Lock file exists but couldn't parse it (corrupt or empty)
				results = append(results, CheckResult{
					Name:    fmt.Sprintf("%s/%s lock", provider, prof.Name),
					Status:  "warn",
					Message: "lock file exists but is empty or corrupt",
					Details: "Run with --fix to remove",
				})
				if fix {
					if err := prof.Unlock(); err == nil {
						results[len(results)-1].Status = "fixed"
						results[len(results)-1].Message = "removed corrupt lock file"
					}
				}
			} else if !profile.IsProcessAlive(info.PID) {
				// Stale lock
				if fix {
					if err := prof.Unlock(); err != nil {
						results = append(results, CheckResult{
							Name:    fmt.Sprintf("%s/%s lock", provider, prof.Name),
							Status:  "fail",
							Message: fmt.Sprintf("stale lock (PID %d) - could not remove", info.PID),
							Details: err.Error(),
						})
					} else {
						results = append(results, CheckResult{
							Name:    fmt.Sprintf("%s/%s lock", provider, prof.Name),
							Status:  "fixed",
							Message: fmt.Sprintf("removed stale lock (PID %d not running)", info.PID),
						})
					}
				} else {
					results = append(results, CheckResult{
						Name:    fmt.Sprintf("%s/%s lock", provider, prof.Name),
						Status:  "warn",
						Message: fmt.Sprintf("stale lock (PID %d not running)", info.PID),
						Details: "Run with --fix to remove",
					})
				}
			} else {
				results = append(results, CheckResult{
					Name:    fmt.Sprintf("%s/%s lock", provider, prof.Name),
					Status:  "pass",
					Message: fmt.Sprintf("active (PID %d)", info.PID),
				})
			}
		}
	}

	if len(results) == 0 {
		results = append(results, CheckResult{
			Name:    "locks",
			Status:  "pass",
			Message: "no lock files found",
		})
	}

	return results
}

func checkAuthFiles() []CheckResult {
	var results []CheckResult

	// Guard against nil vault (e.g., in tests)
	if vault == nil {
		results = append(results, CheckResult{
			Name:    "auth files",
			Status:  "warn",
			Message: "vault not initialized",
		})
		return results
	}

	if result := checkClaudeKeychain(); result != nil {
		results = append(results, *result)
	}
	if result := checkAgyKeychain(); result != nil {
		results = append(results, *result)
	}

	for tool, getFileSet := range tools {
		fileSet := getFileSet()
		hasAuth := authfile.HasAuthFiles(fileSet)
		activeProfile := ""

		if hasAuth {
			// Check which profile is active
			activeProfile, _ = vault.ActiveProfile(fileSet)
			msg := "logged in"
			if activeProfile != "" {
				msg = fmt.Sprintf("logged in (profile: %s)", activeProfile)
			}
			results = append(results, CheckResult{
				Name:    tool,
				Status:  "pass",
				Message: msg,
			})
		} else {
			results = append(results, CheckResult{
				Name:    tool,
				Status:  "warn",
				Message: "no auth files",
				Details: "Login with the tool first, then use 'caam backup' to save",
			})
		}
		if tool == "cursor" && hasAuth && activeProfile == "" {
			ph := &health.ProfileHealth{}
			applyLiveExpiry(tool, ph)
			if result := checkProfileTokenExpiry(tool, "", ph); result != nil {
				result.Name = "cursor live token"
				results = append(results, *result)
			} else {
				results = append(results, CheckResult{
					Name: "cursor live token", Status: "warn", Message: "login expiry unknown",
					Details: "No readable Cursor JWT expiry found in the live credential file",
				})
			}
		}

		// Check vault profile token expiry for automatic account candidates.
		// This catches profiles that have drifted into expired/unusable state
		// (e.g., refresh_token_reused) which the basic auth file check misses.
		vaultProfiles, err := vault.ListCandidates(tool)
		if err == nil {
			for _, profileName := range vaultProfiles {
				ph := buildProfileHealth(tool, profileName)
				if profileName == activeProfile {
					applyLiveExpiry(tool, ph)
				}
				if result := checkProfileTokenExpiry(tool, profileName, ph); result != nil {
					results = append(results, *result)
					continue
				}
				if ph == nil || ph.TokenExpiresAt.IsZero() {
					// Cannot determine expiry: probe the token with a live API
					// call to detect broken/reused tokens that look valid on disk.
					if result := probeVaultToken(tool, profileName); result != nil {
						results = append(results, *result)
					}
					continue
				}
				// Token not expired and not expiring soon -- still probe Codex
				// tokens with a live API call to catch refresh_token_reused state
				// where the access token appears valid by expiry but the refresh
				// token has been consumed, making the profile a ticking time bomb.
				if tool == "codex" {
					if result := probeVaultToken(tool, profileName); result != nil {
						results = append(results, *result)
					}
				}
			}
		}

		// Check for duplicate identities between named and system/backup profiles.
		// This catches the confusing scenario where a backup profile shares the
		// same underlying account as a named profile, which can cause the active
		// profile to unexpectedly flip to the backup after re-authentication.
		results = append(results, checkDuplicateIdentities(tool)...)
	}

	return results
}

// checkProfileTokenExpiry distinguishes a hard session deadline from a
// renewable cached access token. Cursor session logins need several days of
// warning, and its API-key-backed credentials renew through Cursor itself.
func checkProfileTokenExpiry(tool, profileName string, ph *health.ProfileHealth) *CheckResult {
	if ph == nil {
		return nil
	}
	name := fmt.Sprintf("%s/%s token", tool, profileName)
	if tool == "cursor" && ph.CredentialRenewable() {
		return &CheckResult{
			Name: name, Status: "pass", Message: "API-key-backed credentials can renew",
			Details: "Cursor renews the access token using the saved API key",
		}
	}
	if ph.TokenExpiresAt.IsZero() || ph.SelfRefreshing {
		return nil
	}
	remaining := time.Until(ph.TokenExpiresAt)
	if remaining > max(15*time.Minute, ph.ReloginWarningLead) {
		if tool == "cursor" {
			return &CheckResult{
				Name: name, Status: "pass", Message: fmt.Sprintf("session login valid, expires %s", formatExpiryDuration(ph.TokenExpiresAt)),
				Details: fmt.Sprintf("Expires at %s; session cannot renew", ph.TokenExpiresAt.Format(time.RFC3339)),
			}
		}
		return nil
	}
	result := &CheckResult{
		Name:    name,
		Status:  "warn",
		Message: fmt.Sprintf("token expiring soon (%s remaining)", formatExpiryDuration(ph.TokenExpiresAt)),
	}
	if ph.CredentialRenewable() {
		if remaining <= 0 {
			result.Message = "access token needs renewal"
		}
		result.Details = fmt.Sprintf("Renew with 'caam refresh %s %s'", tool, profileName)
		return result
	}
	loginInstructions := fmt.Sprintf("Log in again with 'caam login %s %s'", tool, profileName)
	if tool == "cursor" {
		loginInstructions = health.CursorReloginInstructions(profileName)
	}
	result.Details = fmt.Sprintf("Expires at %s. %s", ph.TokenExpiresAt.Format(time.RFC3339), loginInstructions)
	if ph.ReloginWarningLead > 0 {
		result.Message = fmt.Sprintf("session expiring soon (%s remaining)", formatExpiryDuration(ph.TokenExpiresAt))
		result.Details += "; this session cannot be refreshed"
	}
	if remaining <= 0 {
		result.Status = "fail"
		result.Message = "token expired"
		result.Details = fmt.Sprintf("Expired at %s. %s", ph.TokenExpiresAt.Format(time.RFC3339), loginInstructions)
	}
	return result
}

// normalizeIdentity extracts the primary identifier from an identity string
// and lowercases it for case-insensitive comparison.
// identityFromJWT returns "email|accountID|org" — this extracts the email,
// falling back to accountID if email is empty.
// Plain email strings are returned lowercased as-is.
// checkClaudeKeychain reports on the macOS login-keychain bridge. On a Mac the
// live Claude OAuth token is a keychain item, not a file, and a keychain caam
// cannot read means backup captures a token-less profile and activate is a
// silent no-op (issue #98). Off darwin, and with the bridge switched off,
// there is nothing to report.
func checkClaudeKeychain() *CheckResult {
	if !keychain.Enabled() {
		return nil
	}
	check := &CheckResult{Name: "claude keychain"}
	switch _, err := keychain.ReadClaude(); {
	case err == nil:
		check.Status = "pass"
		check.Message = fmt.Sprintf("%q readable in the login keychain", keychain.ClaudeService)
	case errors.Is(err, keychain.ErrNoKeychain):
		return nil
	case errors.Is(err, keychain.ErrNotFound):
		check.Status = "warn"
		check.Message = "no Claude item in the login keychain"
		check.Details = "Claude Code stores its OAuth token there on macOS; log in with 'claude' before 'caam backup claude <profile>'"
	case errors.Is(err, keychain.ErrDenied):
		check.Status = "fail"
		check.Message = "the login keychain refused access"
		check.Details = "Unlock the login keychain and allow access when prompted, or set CAAM_KEYCHAIN=0 to fall back to ~/.claude/.credentials.json"
	default:
		check.Status = "fail"
		check.Message = err.Error()
	}
	return check
}

// checkAgyKeychain reports on the macOS login-keychain bridge for Antigravity
// CLI (agy). On macOS desktop sessions agy stores its OAuth token under
// service "gemini" rather than on disk (issue #140): account "antigravity", or
// "antigravity-unified" for a unified login.
func checkAgyKeychain() *CheckResult {
	if !keychain.AgyEnabled() {
		return nil
	}
	check := &CheckResult{Name: "agy keychain"}
	switch _, account, err := keychain.ReadAgyItem(); {
	case err == nil:
		check.Status = "pass"
		check.Message = fmt.Sprintf("%q/%q readable in the login keychain", keychain.AgyService, account)
	case errors.Is(err, keychain.ErrNoKeychain):
		return nil
	case errors.Is(err, keychain.ErrNotFound):
		// Stay quiet unless agy is actually installed and has no on-disk token.
		if _, lookErr := osexec.LookPath("agy"); lookErr != nil {
			return nil
		}
		if _, statErr := os.Stat(filepath.Join(os.Getenv("HOME"), ".gemini", "antigravity-cli", "antigravity-oauth-token")); statErr == nil {
			return nil
		}
		check.Status = "warn"
		check.Message = "no Antigravity item in the login keychain"
		check.Details = "agy stores its OAuth token in the login keychain on macOS; log in with 'agy' before 'caam backup agy <profile>'"
	case errors.Is(err, keychain.ErrDenied):
		check.Status = "fail"
		check.Message = "the login keychain refused access"
		check.Details = "Unlock the macOS login keychain for this session. For an existing file-backed login, set AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1 for both agy and caam."
	default:
		check.Status = "fail"
		check.Message = err.Error()
	}
	return check
}

func normalizeIdentity(id string) string {
	if id == "" {
		return ""
	}
	// identityFromJWT returns "email|accountID|org" — extract the best identifier
	if strings.Contains(id, "|") {
		parts := strings.SplitN(id, "|", 3)
		// Prefer email (parts[0]), fall back to accountID (parts[1])
		if parts[0] != "" {
			return strings.ToLower(parts[0])
		}
		if len(parts) > 1 && parts[1] != "" {
			return strings.ToLower(parts[1])
		}
		return ""
	}
	return strings.ToLower(id)
}

// checkDuplicateIdentities detects when named and system/backup profiles share
// the same identity subject (email/account). This is not inherently broken but
// causes confusion: after re-auth, the active profile may flip to the backup
// instead of the named profile the user expects.
func checkDuplicateIdentities(tool string) []CheckResult {
	var results []CheckResult

	profiles, err := vault.List(tool)
	if err != nil || len(profiles) < 2 {
		return results
	}

	// Extract identity for each profile, grouping by identity string.
	// identityGroups maps identity -> list of profile names with that identity.
	type profileInfo struct {
		name     string
		isSystem bool
	}
	identityGroups := make(map[string][]profileInfo)

	for _, prof := range profiles {
		identity := normalizeIdentity(vault.ProfileIdentity(tool, prof))
		if identity == "" {
			continue // Cannot determine identity, skip
		}
		identityGroups[identity] = append(identityGroups[identity], profileInfo{
			name:     prof,
			isSystem: authfile.IsSystemProfile(prof),
		})
	}

	// For each identity group that has both named and system profiles, emit a warning.
	for identity, group := range identityGroups {
		if len(group) < 2 {
			continue
		}

		var named, system []string
		for _, p := range group {
			if p.isSystem {
				system = append(system, p.name)
			} else {
				named = append(named, p.name)
			}
		}

		if len(named) == 0 || len(system) == 0 {
			continue // All named or all system -- not the problematic case
		}

		// Identity is already normalized (email only, lowercased).
		identityLabel := identity

		for _, sysProf := range system {
			results = append(results, CheckResult{
				Name:   fmt.Sprintf("%s/%s identity", tool, sysProf),
				Status: "warn",
				Message: fmt.Sprintf("shares identity with named profile(s): %s",
					strings.Join(named, ", ")),
				Details: fmt.Sprintf(
					"Identity: %s\n"+
						"Backup profile %q has the same account as %s.\n"+
						"This can cause the active profile to flip to the backup after re-auth.\n"+
						"Consider removing the backup: 'caam delete --force %s %s'",
					identityLabel, sysProf, strings.Join(named, ", "), tool, sysProf),
			})
		}
	}

	return results
}

// probeVaultToken performs a lightweight live API call to verify that a vault
// profile's access token actually works. This catches the scenario from issue #14
// where doctor reports "OK" based on JWT expiry alone, but the token is actually
// unusable because the refresh token has been consumed (refresh_token_reused).
//
// Currently only supports Codex ChatGPT logins (GET refresh.CodexVerifyURL).
// Returns nil if the probe succeeds or the tool is not supported for probing.
func probeVaultToken(tool, profileName string) *CheckResult {
	if tool != "codex" || !authfile.IsAutoSelectableProfile(profileName) {
		return nil // Doctor probes only automatic Codex account candidates.
	}

	vaultPath := vault.ProfilePath(tool, profileName)
	authPath := filepath.Join(vaultPath, "auth.json")

	data, err := os.ReadFile(authPath)
	if err != nil {
		return nil // Can't read auth file; other checks will catch this
	}
	if selected, err := health.CodexUsesAPIKey(data); err != nil || selected {
		// This probe only verifies OAuth. A stored API key selects a
		// different credential, even when an old access token remains.
		return nil
	}

	accessToken, _, err := usage.ParseCodexCredentials(data)
	if err != nil || accessToken == "" {
		return nil // No access token to probe
	}
	var expiresAt time.Time
	if info, err := health.ParseCodexCredentialExpiry(data); err == nil && info != nil {
		expiresAt = info.ExpiresAt
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	fingerprint := health.CodexCredentialFingerprint(data)
	probeErr := refresh.VerifyCodexToken(ctx, accessToken)
	current, readErr := os.ReadFile(authPath)
	if readErr != nil || !bytes.Equal(data, current) {
		return &CheckResult{
			Name:    fmt.Sprintf("%s/%s token", tool, profileName),
			Status:  "warn",
			Message: "could not verify current token (credential changed during probe)",
			Details: "The saved login changed while its previous token was being checked. No provider verdict was recorded for the replacement login; run doctor again to check it.",
		}
	}
	if probeErr != nil {
		// Only a definitive refusal (401) is recorded (issue #108). Rate
		// limiting, 5xx and transport failures say nothing about the
		// credential, and a 403 can come from an edge proxy. A 401 counts
		// only while the access token is unexpired by its own claim: a
		// vault copy routinely holds a lapsed access token beside a
		// working refresh token, and that 401 says nothing about the
		// account.
		var verifyErr *refresh.TokenVerifyError
		if errors.As(probeErr, &verifyErr) && verifyErr.StatusCode == http.StatusUnauthorized {
			if health.AccessTokenRejectionIsEvidence(expiresAt, time.Now()) {
				recordProbeVerdict(tool, profileName, false, fmt.Sprintf("access_token_rejected_http_%d", verifyErr.StatusCode), fingerprint)
			} else if !expiresAt.IsZero() {
				// The same rule decides the check: this 401 is the expected
				// answer for a lapsed token, not a rejected login. It is
				// typically the active profile's snapshot, which goes stale
				// while Codex rotates the live login in place; doctor judged
				// that profile's expiry from the live file (issue #127).
				return lapsedCodexSnapshotResult(tool, profileName, expiresAt)
			}
		}
		return classifyCodexProbeError(tool, profileName, probeErr)
	}

	recordProbeVerdict(tool, profileName, true, "", fingerprint)
	return nil // Token is valid
}

// lapsedCodexSnapshotResult reports a probe that could not judge the login
// because the saved access token had already lapsed by its own claim.
func lapsedCodexSnapshotResult(tool, profileName string, expiresAt time.Time) *CheckResult {
	return &CheckResult{
		Name:    fmt.Sprintf("%s/%s token", tool, profileName),
		Status:  "warn",
		Message: "could not verify token (saved access token has lapsed)",
		Details: fmt.Sprintf(
			"The saved copy of %s/%s holds an access token whose own expiry (%s) has passed\n"+
				"or is minutes away, so the provider's HTTP 401 for it says nothing about the login.\n"+
				"While a profile is in use, its CLI keeps the newer login in the live auth file;\n"+
				"caam saves a newer live login of the same account back to the profile when\n"+
				"you switch away from it.",
			tool, profileName, expiresAt.UTC().Format(time.RFC3339)),
	}
}

// recordProbeVerdict stores a live probe's answer in health metadata so
// ls/status reflect it (issue #108). The probe only exercises the access
// token, so its acceptance cannot clear a refresh-token rejection.
// Best-effort.
func recordProbeVerdict(tool, profileName string, accepted bool, reason, fingerprint string) {
	store := healthStore
	if store == nil {
		store = health.NewStorage("")
	}
	_ = store.RecordProviderVerification(tool, profileName, health.ProviderVerification{
		Accepted:        accepted,
		Reason:          reason,
		Fingerprint:     fingerprint,
		AccessTokenOnly: accepted,
	})
}

// classifyCodexProbeError maps a VerifyCodexToken failure onto a doctor check.
//
// Only a definitive rejection by the provider (HTTP 401) is a failure. A 403
// (a permission, policy or edge-proxy refusal of the request, issue #127),
// rate limiting, server-side errors, and transport problems say nothing about
// the stored credential, so they are reported as warnings that keep the HTTP
// status for diagnosis instead of being misread as a consumed refresh token
// (issue #78). Refresh-token reuse is never diagnosed here because the probe
// never exercises the refresh token.
func classifyCodexProbeError(tool, profileName string, err error) *CheckResult {
	name := fmt.Sprintf("%s/%s token", tool, profileName)

	var verifyErr *refresh.TokenVerifyError
	if errors.As(err, &verifyErr) {
		status := verifyErr.StatusCode
		switch {
		case verifyErr.Rejected():
			return &CheckResult{
				Name:    name,
				Status:  "fail",
				Message: fmt.Sprintf("access token rejected by API (HTTP %d)", status),
				Details: fmt.Sprintf(
					"The Codex API answered HTTP %d for the stored access token of %s/%s.\n"+
						"Common causes: the token expired without a successful refresh, or the\n"+
						"refresh token was consumed by another process (refresh_token_reused).\n"+
						"Re-authenticate with: 'caam login %s %s'",
					status, tool, profileName, tool, profileName),
			}
		case verifyErr.Transient():
			return &CheckResult{
				Name:    name,
				Status:  "warn",
				Message: fmt.Sprintf("could not verify token (HTTP %d, transient)", status),
				Details: fmt.Sprintf(
					"Live API probe for %s/%s answered HTTP %d after %d attempt(s).\n"+
						"This is rate limiting or a provider-side error, not a credential rejection;\n"+
						"the token may still be valid. Re-run 'caam doctor' later to confirm.",
					tool, profileName, status, verifyErr.Attempts),
			}
		default:
			return &CheckResult{
				Name:    name,
				Status:  "warn",
				Message: fmt.Sprintf("could not verify token (unexpected HTTP %d)", status),
				Details: fmt.Sprintf(
					"Live API probe for %s/%s answered HTTP %d, which is neither an acceptance\n"+
						"nor a credential rejection. The token may still be valid.",
					tool, profileName, status),
			}
		}
	}

	// Transport failure, timeout, or cancellation: the request never produced
	// a verdict, so the token may be fine.
	return &CheckResult{
		Name:    name,
		Status:  "warn",
		Message: "could not verify token (network error)",
		Details: fmt.Sprintf(
			"Live API probe for %s/%s failed with: %s\n"+
				"This may be a transient network issue. The token may still be valid.",
			tool, profileName, err.Error()),
	}
}

// checkTokenValidation checks both profile stores without network calls or
// credential changes. Namespace labels keep same-named profiles distinct.
func checkTokenValidation() []CheckResult {
	var results []CheckResult
	ctx := context.Background()

	if vault == nil {
		results = append(results, CheckResult{
			Name:    "token validation (vault)",
			Status:  "warn",
			Message: "vault not initialized",
		})
	} else {
		for _, tool := range supportedTools() {
			profiles, err := vault.ListCandidates(tool)
			if err != nil {
				results = append(results, CheckResult{
					Name: tool + " profiles (vault)", Status: "warn",
					Message: "could not list saved profiles", Details: err.Error(),
				})
				continue
			}
			for _, name := range profiles {
				validation, ph := validateVaultProfile(tool, name)
				check := CheckResult{
					Name: fmt.Sprintf("%s/%s (vault)", tool, name), Status: "pass",
					Message: "saved credential passes passive checks",
					Details: "Provider acceptance was not checked.",
				}
				if !validation.Valid {
					check.Status = "fail"
					check.Message = "saved credential failed passive validation"
					check.Details = strings.TrimSpace(validation.Error + ". " + validation.Recommendation)
				} else if tool == "cursor" && !ph.CredentialRenewable() && !ph.TokenExpiresAt.IsZero() && time.Until(ph.TokenExpiresAt) <= health.CursorReloginLead {
					check.Status = "warn"
					check.Message = fmt.Sprintf("session expires %s; cannot auto-refresh", formatExpiryDuration(ph.TokenExpiresAt))
					check.Details = fmt.Sprintf("Log in again with Cursor, then run 'caam backup cursor %s' before the saved session expires. Provider acceptance was not checked.", name)
				} else if validation.ExpiresAt != "" {
					check.Message += " (" + validation.ExpiresAt + ")"
				}
				results = append(results, check)
			}
		}
	}

	// Build provider registry for validation
	reg := provider.NewRegistry()
	reg.Register(agy.New())
	reg.Register(claude.New())
	reg.Register(codex.New())
	reg.Register(cursor.New())
	reg.Register(gemini.New())
	reg.Register(grok.New())
	reg.Register(opencode.New())

	var allProfiles map[string][]*profile.Profile
	if profileStore == nil {
		results = append(results, CheckResult{
			Name:    "token validation (isolated)",
			Status:  "warn",
			Message: "profile store not initialized",
		})
	} else {
		var err error
		allProfiles, err = profileStore.ListAll()
		if err != nil {
			results = append(results, CheckResult{
				Name: "token validation (isolated)", Status: "warn",
				Message: "could not list isolated profiles", Details: err.Error(),
			})
		}
	}

	for providerID, profiles := range allProfiles {
		prov, ok := reg.Get(providerID)
		if !ok {
			results = append(results, CheckResult{
				Name: providerID + " profiles (isolated)", Status: "warn",
				Message: "no credential validator registered for provider",
			})
			continue
		}

		for _, prof := range profiles {
			if !authfile.IsAutoSelectableProfile(prof.Name) {
				continue
			}
			name := fmt.Sprintf("%s/%s (isolated)", providerID, prof.Name)

			// Perform passive validation (no API calls)
			result, err := prov.ValidateToken(ctx, prof, true)
			if err != nil {
				results = append(results, CheckResult{
					Name:    name,
					Status:  "warn",
					Message: "validation error",
					Details: err.Error(),
				})
				continue
			}

			// These providers' adapters historically checked only file presence
			// or JSON syntax. Require usable material in the selected file too.
			if result.Valid {
				credentialPath := ""
				switch providerID {
				case "agy":
					credentialPath = filepath.Join(prof.HomePath(), ".gemini", "antigravity-cli", "antigravity-oauth-token")
				case "grok":
					credentialPath = filepath.Join(prof.HomePath(), ".grok", "auth.json")
				case "opencode":
					credentialPath = filepath.Join(prof.HomePath(), ".local", "share", "opencode", "auth.json")
				}
				if credentialPath != "" {
					if err := validateCredentialFile(providerID, credentialPath); err != nil {
						result.Valid = false
						result.Error = err.Error()
					}
				}
			}

			if result.Valid {
				if providerID == "cursor" && !result.ExpiresAt.IsZero() && time.Until(result.ExpiresAt) <= health.CursorReloginLead {
					results = append(results, CheckResult{
						Name: name, Status: "warn",
						Message: fmt.Sprintf("session expires %s; cannot auto-refresh", formatExpiryDuration(result.ExpiresAt)),
						Details: fmt.Sprintf("Log in again with 'caam login cursor %s' before this isolated session expires.", prof.Name),
					})
					continue
				}
				msg := "credential passes passive checks"
				if !result.ExpiresAt.IsZero() {
					msg += fmt.Sprintf(" (expires %s)", formatExpiryDuration(result.ExpiresAt))
				}
				results = append(results, CheckResult{
					Name:    name,
					Status:  "pass",
					Message: msg,
					Details: "Provider acceptance was not checked.",
				})
			} else {
				results = append(results, CheckResult{
					Name:    name,
					Status:  "fail",
					Message: "invalid token",
					Details: result.Error,
				})
			}
		}
	}

	if len(results) == 0 {
		results = append(results, CheckResult{
			Name: "token validation", Status: "pass", Message: "no saved or isolated profiles to validate",
		})
	}
	sort.Slice(results, func(i, j int) bool { return results[i].Name < results[j].Name })
	return results
}

// formatExpiryDuration formats an expiry time relative to now.
func formatExpiryDuration(t time.Time) string {
	now := time.Now()
	diff := t.Sub(now)

	if diff < 0 {
		return "expired"
	}

	if diff < time.Hour {
		return fmt.Sprintf("in %d minutes", int(diff.Minutes()))
	}
	if diff < 24*time.Hour {
		return fmt.Sprintf("in %d hours", int(diff.Hours()))
	}
	return fmt.Sprintf("in %d days", int(diff.Hours()/24))
}

func printDoctorReport(report *DoctorReport, validate bool) {
	fmt.Println("caam doctor")
	fmt.Println()

	// CLI Tools
	fmt.Println("Checking CLI tools...")
	for _, check := range report.CLITools {
		printCheck(check)
	}
	fmt.Println()

	// Dependencies
	if len(report.Dependencies) > 0 {
		fmt.Println("Checking optional dependencies...")
		for _, check := range report.Dependencies {
			printCheck(check)
		}
		fmt.Println()
	}

	// Directories
	fmt.Println("Checking data directories...")
	for _, check := range report.Directories {
		printCheck(check)
	}
	fmt.Println()

	// Config
	fmt.Println("Checking configuration...")
	for _, check := range report.Config {
		printCheck(check)
	}
	fmt.Println()

	// Profiles
	fmt.Println("Checking isolated profiles...")
	for _, check := range report.Profiles {
		printCheck(check)
	}
	fmt.Println()

	// Locks
	fmt.Println("Checking lock files...")
	for _, check := range report.Locks {
		printCheck(check)
	}
	fmt.Println()

	// Auth Files
	fmt.Println("Checking auth files...")
	for _, check := range report.AuthFiles {
		printCheck(check)
	}
	fmt.Println()

	// Distributed auth recovery (only when this machine runs the agent)
	if len(report.Distributed) > 0 {
		fmt.Println("Checking distributed auth recovery...")
		for _, check := range report.Distributed {
			printCheck(check)
		}
		fmt.Println()
	}

	// Token Validation (only if --validate was used)
	if validate && len(report.TokenValidation) > 0 {
		fmt.Println("Validating tokens...")
		for _, check := range report.TokenValidation {
			printCheck(check)
		}
		fmt.Println()
	}

	// Summary
	fmt.Printf("Summary: %d passed", report.PassCount)
	if report.FixedCount > 0 {
		fmt.Printf(", %d fixed", report.FixedCount)
	}
	if report.WarnCount > 0 {
		fmt.Printf(", %d warnings", report.WarnCount)
	}
	if report.FailCount > 0 {
		fmt.Printf(", %d failures", report.FailCount)
	}
	fmt.Println()

	if report.OverallOK {
		fmt.Println("\n✓ All checks passed!")
	} else {
		fmt.Println("\n✗ Some issues found. Run with --fix to attempt repairs.")
	}
}

func printCheck(check CheckResult) {
	var symbol string
	switch check.Status {
	case "pass":
		symbol = "  ✓"
	case "warn":
		symbol = "  ⚠"
	case "fail":
		symbol = "  ✗"
	case "fixed":
		symbol = "  ✓"
	}

	fmt.Printf("%s %s: %s\n", symbol, check.Name, check.Message)
	if check.Details != "" && check.Status != "pass" {
		fmt.Printf("      %s\n", check.Details)
	}
}

// distributedProbeTimeout bounds each coordinator check (an SSH dial can
// take its whole timeout on an unreachable host).
const distributedProbeTimeout = 20 * time.Second

// checkDistributed checks the distributed auth recovery setup from this
// machine (the auth agent side): config, Chrome, the agent profile's
// sign-ins, the login service, and every coordinator. It returns nothing
// when there is no agent config, so machines that do not use distributed
// recovery see no section.
func checkDistributed(ctx context.Context, configPath string) []CheckResult {
	fc, err := agent.LoadFileConfig(configPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return []CheckResult{{Name: "Agent config", Status: "fail", Message: err.Error(), Details: configPath}}
	}
	useMulti, single, multi, err := loadAgentConfig(configPath)
	if err != nil {
		return []CheckResult{{Name: "Agent config", Status: "fail", Message: err.Error(), Details: configPath}}
	}
	endpoints := multi.Coordinators
	if !useMulti {
		endpoints = []*agent.CoordinatorEndpoint{{Name: "coordinator", URL: single.CoordinatorURL, Token: single.CoordinatorToken}}
	}
	results := []CheckResult{{
		Name:    "Agent config",
		Status:  "pass",
		Message: fmt.Sprintf("%d coordinator(s) in %s", len(endpoints), shortenPath(configPath)),
	}}
	// Without accounts the agent cannot rotate: every recovery logs in with
	// whichever account Claude or Google offers first, usually the one that
	// just hit its limit.
	if len(fc.Accounts) == 0 {
		results = append(results, CheckResult{Name: "Account rotation", Status: "warn",
			Message: "no accounts configured; recoveries reuse whichever account is offered first",
			Details: "add the Google accounts to rotate through: caam auth-agent accounts add <email>..."})
	} else {
		results = append(results, CheckResult{Name: "Account rotation", Status: "pass",
			Message: fmt.Sprintf("%d account(s), strategy %s", len(fc.Accounts), firstNonEmpty(fc.Strategy, "lru"))})
		if r, ok := heldAccountsCheck(fc.Accounts, agent.UsagePath(), time.Now()); ok {
			results = append(results, r)
		}
	}

	if chrome := agent.GetChromePath(); chrome != "" {
		results = append(results, CheckResult{Name: "Chrome", Status: "pass", Message: chrome})
	} else {
		results = append(results, CheckResult{Name: "Chrome", Status: "fail",
			Message: "Chrome/Chromium not found; the agent cannot complete logins",
			Details: "install Google Chrome or Chromium"})
	}

	profileDir := agent.ResolveChromeUserDataDir(fc.ChromeUserDataDir())
	google, claude, err := agent.ProfileSessions(profileDir)
	switch {
	case err != nil:
		results = append(results, CheckResult{Name: "Agent sign-ins", Status: "warn",
			Message: "could not read the agent's Chrome profile: " + err.Error(), Details: profileDir})
	case !google:
		results = append(results, CheckResult{Name: "Agent sign-ins", Status: "warn",
			Message: "no Google account is signed in to the agent's Chrome profile",
			Details: "run: caam auth-agent signin"})
	default:
		msg := "Google signed in"
		if claude {
			msg += "; Claude signed in"
		}
		results = append(results, CheckResult{Name: "Agent sign-ins", Status: "pass", Message: msg})
	}

	if svc, err := deploy.NewAgentService(configPath); err == nil {
		if st, err := svc.Status(ctx); err == nil {
			switch {
			case st.Installed && st.Running:
				results = append(results, CheckResult{Name: "Agent service", Status: "pass", Message: "installed and running"})
			case st.Installed:
				results = append(results, CheckResult{Name: "Agent service", Status: "warn",
					Message: "installed but not running", Details: "logs: " + st.LogPath})
			default:
				results = append(results, CheckResult{Name: "Agent service", Status: "warn",
					Message: "not installed; nothing completes logins unless 'caam auth-agent' runs",
					Details: "run: caam auth-agent service install"})
			}
		}
	}

	checks := make([]CheckResult, len(endpoints))
	var wg sync.WaitGroup
	for i, ep := range endpoints {
		wg.Add(1)
		go func(i int, ep *agent.CoordinatorEndpoint) {
			defer wg.Done()
			defer ep.Close()
			pctx, cancel := context.WithTimeout(ctx, distributedProbeTimeout)
			defer cancel()
			checks[i] = coordinatorCheck(ep, ep.Probe(pctx), version.Short())
		}(i, ep)
	}
	wg.Wait()
	return append(results, checks...)
}

// coordinatorCheck turns one coordinator probe into a check result.
// heldAccountsCheck reports the configured accounts the agent is passing
// over because they are at their usage limit. ok is false when none are.
func heldAccountsCheck(accounts []string, usagePath string, now time.Time) (CheckResult, bool) {
	held, err := agent.HeldAccounts(usagePath, now)
	if err != nil {
		return CheckResult{Name: "Accounts at limit", Status: "warn", Message: err.Error()}, true
	}
	var names []string
	var first time.Time
	for _, acc := range accounts {
		for email, until := range held {
			if strings.EqualFold(email, acc) {
				names = append(names, fmt.Sprintf("%s until %s", acc, until.Local().Format("Jan 2 15:04")))
				if first.IsZero() || until.Before(first) {
					first = until
				}
			}
		}
	}
	if len(names) == 0 {
		return CheckResult{}, false
	}
	if len(names) == len(accounts) {
		return CheckResult{Name: "Accounts at limit", Status: "warn",
			Message: fmt.Sprintf("all %d accounts are at their usage limit; recoveries wait until %s", len(accounts), first.Local().Format("Jan 2 15:04")),
			Details: strings.Join(names, "; ")}, true
	}
	return CheckResult{Name: "Accounts at limit", Status: "pass",
		Message: fmt.Sprintf("%d of %d passed over: %s", len(names), len(accounts), strings.Join(names, "; "))}, true
}

func coordinatorCheck(ep *agent.CoordinatorEndpoint, p agent.CoordinatorProbe, localVersion string) CheckResult {
	name := "Coordinator " + ep.Name
	via := ep.Transport()
	if ep.SSH != nil {
		via = "ssh " + ep.SSH.Host
	}
	if !p.Healthy {
		return CheckResult{Name: name, Status: "fail", Message: "unreachable via " + via, Details: p.Error}
	}
	msg := fmt.Sprintf("reachable via %s; %s; %d pane(s), %d pending", via, p.Backend, p.PaneCount, p.PendingAuths)
	if p.Version != "" && p.Version != localVersion {
		return CheckResult{Name: name, Status: "warn",
			Message: fmt.Sprintf("%s; runs caam %s, this machine %s", msg, p.Version, localVersion),
			Details: "run: caam update --remotes"}
	}
	return CheckResult{Name: name, Status: "pass", Message: msg}
}
