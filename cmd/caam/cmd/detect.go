// Package cmd implements the CLI commands for caam.
package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
	"github.com/spf13/cobra"
)

// DetectedAgent represents a single detected AI coding agent CLI.
type DetectedAgent struct {
	Name        string              `json:"name"`
	DisplayName string              `json:"display_name"`
	BinaryPath  string              `json:"binary_path,omitempty"`
	Version     string              `json:"version,omitempty"`
	Installed   bool                `json:"installed"`
	ConfigPaths []DetectedPath      `json:"config_paths,omitempty"`
	AuthPaths   []DetectedPath      `json:"auth_paths,omitempty"`
	HasAuth     bool                `json:"has_auth"`
	Status      DetectedAgentStatus `json:"status"`
	Error       string              `json:"error,omitempty"`
}

// DetectedPath represents a detected configuration or auth file path.
type DetectedPath struct {
	Path        string `json:"path"`
	Exists      bool   `json:"exists"`
	Readable    bool   `json:"readable"`
	Valid       *bool  `json:"valid,omitempty"`
	Description string `json:"description,omitempty"`
}

// DetectedAgentStatus summarizes the agent's current state.
type DetectedAgentStatus string

const (
	StatusReady       DetectedAgentStatus = "ready"        // Binary installed, auth present
	StatusNeedsAuth   DetectedAgentStatus = "needs_auth"   // Binary installed, no auth
	StatusNotFound    DetectedAgentStatus = "not_found"    // Binary not found in PATH
	StatusUnavailable DetectedAgentStatus = "unavailable"  // Error checking status
	StatusUnknownAuth DetectedAgentStatus = "auth_unknown" // Installed CLI without a credential detector
)

// DetectReport contains the full detection results.
type DetectReport struct {
	Timestamp string          `json:"timestamp"`
	Agents    []DetectedAgent `json:"agents"`
	Summary   DetectSummary   `json:"summary"`
}

// DetectSummary summarizes the detection results.
type DetectSummary struct {
	TotalAgents int `json:"total_agents"`
	Installed   int `json:"installed"`
	Ready       int `json:"ready"`
	NeedAuth    int `json:"need_auth"`
	NotFound    int `json:"not_found"`
	UnknownAuth int `json:"auth_unknown,omitempty"`
	Unavailable int `json:"unavailable,omitempty"`
}

// AgentSpec defines how to detect a specific AI coding agent.
type AgentSpec struct {
	Name         string   // e.g., "claude", "codex", "gemini"
	DisplayName  string   // e.g., "Claude Code (Anthropic)"
	BinaryNames  []string // Binary names to search in PATH
	VersionArgs  []string // Arguments to get version (e.g., ["--version"])
	VersionRegex string   // Regex to extract version from output
	ConfigPaths  []PathSpec
	AuthPaths    []PathSpec
	DetectAuth   func() (*provider.AuthDetection, error)
}

// PathSpec describes a path to check.
type PathSpec struct {
	Path        string
	Description string
}

var detectCmd = &cobra.Command{
	Use:   "detect [agent...]",
	Short: "Detect installed AI coding agent CLIs and their configurations",
	Long: `Detect installed AI coding agent CLIs and their auth/config locations.

This command scans PATH for known AI coding CLI binaries (claude, codex, gemini,
opencode, aider, etc.), resolves their versions, and checks for existing auth
and config files.

The detection is read-only and never modifies any files or makes network calls.

Output includes:
  - Binary path and version for each detected agent
  - Config and auth file locations with readability status
  - Local credential status for managed providers (ready, needs_auth, unavailable)
  - Installation status for additional CLIs whose credentials CAAM cannot verify

Examples:
  caam detect              # Detect all supported agents
  caam detect claude codex # Detect specific agents only
  caam detect --json       # Output as JSON for scripting

This is useful for:
  - First-run setup to understand what's already installed
  - Debugging auth issues
  - Scripting automated configuration`,
	RunE: runDetect,
}

func init() {
	rootCmd.AddCommand(detectCmd)
	detectCmd.Flags().Bool("json", false, "output in JSON format")
	detectCmd.Flags().Bool("verbose", false, "show all checked paths, even if not found")
}

// getAgentSpecs returns the specifications for all known AI coding agents.
func getAgentSpecs(providers []provider.Provider) []AgentSpec {
	homeDir, _ := os.UserHomeDir()
	xdgConfigHome := os.Getenv("XDG_CONFIG_HOME")
	if xdgConfigHome == "" {
		xdgConfigHome = filepath.Join(homeDir, ".config")
	}
	configPaths := map[string][]PathSpec{
		"opencode": {
			{filepath.Join(homeDir, ".opencode"), "OpenCode home directory"},
			{filepath.Join(xdgConfigHome, "opencode"), "OpenCode XDG config"},
		},
		"cursor": {{filepath.Join(xdgConfigHome, "Cursor"), "Cursor editor config"}},
	}
	var specs []AgentSpec
	for _, p := range providers {
		spec := AgentSpec{
			Name: p.ID(), DisplayName: p.DisplayName(), BinaryNames: []string{p.DefaultBin()},
			DetectAuth:  p.DetectExistingAuth,
			ConfigPaths: configPaths[p.ID()],
		}
		if p.ID() == "cursor" {
			spec.BinaryNames = []string{"cursor-agent", p.DefaultBin()}
		}
		dirs := map[string]bool{homeDir: true}
		for _, path := range spec.ConfigPaths {
			dirs[path.Path] = true
		}
		for _, file := range p.AuthFiles() {
			spec.AuthPaths = append(spec.AuthPaths, PathSpec{file.Path, file.Description})
			dir := filepath.Dir(file.Path)
			if !dirs[dir] {
				dirs[dir] = true
				spec.ConfigPaths = append(spec.ConfigPaths, PathSpec{dir, p.DisplayName() + " configuration directory"})
			}
		}
		specs = append(specs, spec)
	}

	// These CLIs have an installation inventory, but no native credential
	// reader registered with CAAM. A config file alone cannot establish login.
	specs = append(specs,
		AgentSpec{Name: "aider", DisplayName: "Aider (AI Pair Programming)", BinaryNames: []string{"aider"},
			ConfigPaths: []PathSpec{
				{filepath.Join(homeDir, ".aider"), "Aider home directory"},
				{filepath.Join(homeDir, ".aider.conf.yml"), "Aider config"},
				{filepath.Join(xdgConfigHome, "aider"), "Aider XDG config directory"},
				{filepath.Join(xdgConfigHome, "aider", "aider.conf.yml"), "Aider XDG config"},
			}},
		AgentSpec{Name: "continue", DisplayName: "Continue.dev", BinaryNames: []string{"continue"},
			ConfigPaths: []PathSpec{
				{filepath.Join(homeDir, ".continue"), "Continue home directory"},
				{filepath.Join(homeDir, ".continue", "config.json"), "Continue config"},
			}},
	)
	sort.Slice(specs, func(i, j int) bool { return specs[i].Name < specs[j].Name })
	for i := range specs {
		specs[i].VersionArgs = []string{"--version"}
		specs[i].VersionRegex = `(\d+\.\d+(?:\.\d+)?)`
	}
	return specs
}

func runDetect(cmd *cobra.Command, args []string) error {
	jsonOutput, _ := cmd.Flags().GetBool("json")
	verbose, _ := cmd.Flags().GetBool("verbose")

	specs := getAgentSpecs(registry.All())

	// Filter to requested agents if specified
	if len(args) > 0 {
		filtered := make([]AgentSpec, 0, len(args))
		for _, arg := range args {
			name := strings.ToLower(arg)
			found := false
			for _, spec := range specs {
				if spec.Name == name {
					filtered = append(filtered, spec)
					found = true
					break
				}
			}
			if !found {
				names := make([]string, len(specs))
				for i, s := range specs {
					names[i] = s.Name
				}
				return fmt.Errorf("unknown agent: %s (supported: %s)", arg, strings.Join(names, ", "))
			}
		}
		specs = filtered
	}

	report := runDetection(cmd.Context(), specs, verbose)

	if jsonOutput {
		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return err
		}
	} else {
		printDetectReport(report, verbose)
	}
	return detectionReportError(cmd, report.Summary.Unavailable)
}

func runDetection(ctx context.Context, specs []AgentSpec, verbose bool) *DetectReport {
	report := &DetectReport{
		Timestamp: time.Now().Format(time.RFC3339),
		Agents:    make([]DetectedAgent, 0, len(specs)),
	}

	for _, spec := range specs {
		agent := detectAgent(ctx, spec, verbose)
		report.Agents = append(report.Agents, agent)

		// Update summary
		report.Summary.TotalAgents++
		if agent.Installed {
			report.Summary.Installed++
			switch agent.Status {
			case StatusReady:
				report.Summary.Ready++
			case StatusNeedsAuth:
				report.Summary.NeedAuth++
			case StatusUnknownAuth:
				report.Summary.UnknownAuth++
			case StatusUnavailable:
				report.Summary.Unavailable++
			}
		} else {
			report.Summary.NotFound++
		}
	}

	return report
}

func detectAgent(ctx context.Context, spec AgentSpec, verbose bool) DetectedAgent {
	agent := DetectedAgent{
		Name:        spec.Name,
		DisplayName: spec.DisplayName,
	}

	// Find binary in PATH
	binaryPath, err := findBinary(spec.BinaryNames)
	if err != nil {
		agent.Installed = false
		agent.Status = StatusNotFound

		// Still check config/auth paths if verbose
		if verbose {
			agent.ConfigPaths = checkPaths(spec.ConfigPaths)
			agent.AuthPaths = checkPaths(spec.AuthPaths)
		}
		return agent
	}

	agent.Installed = true
	agent.BinaryPath = binaryPath

	// Get version
	version, err := getVersion(ctx, binaryPath, spec.VersionArgs, spec.VersionRegex)
	if err == nil {
		agent.Version = version
	}

	// Check config paths
	agent.ConfigPaths = checkPaths(spec.ConfigPaths)

	if spec.DetectAuth == nil {
		agent.Status = StatusUnknownAuth
		return agent
	}
	detection, readErr := spec.DetectAuth()
	source, err := (ProviderAuthDetection{ProviderID: spec.Name, Detection: detection, Error: readErr}).importSource()
	if err != nil {
		agent.Status = StatusUnavailable
		agent.Error = fmt.Sprintf("Could not inspect the native credential store. Run 'caam auth detect %s' for details.", spec.Name)
		return agent
	}
	for _, loc := range detection.Locations {
		// Native stores can supply a credential without an on-disk file.
		// Preserve that observation instead of probing a hypothetical mirror.
		path := DetectedPath{Path: loc.Path, Description: loc.Description, Exists: loc.Exists, Valid: &loc.IsValid}
		if loc.IsValid {
			path.Readable = true
		} else if loc.Exists {
			path.Readable = checkPath(PathSpec{loc.Path, loc.Description}).Readable
		}
		agent.AuthPaths = append(agent.AuthPaths, path)
	}
	agent.HasAuth = source != nil

	// Set status
	if agent.HasAuth {
		agent.Status = StatusReady
	} else {
		agent.Status = StatusNeedsAuth
	}

	return agent
}

// findBinary searches for any of the given binary names in PATH.
func findBinary(names []string) (string, error) {
	for _, name := range names {
		path, err := exec.LookPath(name)
		if err == nil {
			return path, nil
		}
	}
	return "", fmt.Errorf("binary not found in PATH")
}

// getVersion runs the binary with version args and extracts the version.
func getVersion(ctx context.Context, binaryPath string, args []string, versionRegex string) (string, error) {
	if len(args) == 0 {
		return "", fmt.Errorf("no version args specified")
	}

	// Create context with timeout to avoid hanging
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, binaryPath, args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		// Some CLIs return non-zero for --version but still output version
		if len(output) == 0 {
			return "", err
		}
	}

	// Extract version using regex
	re, err := regexp.Compile(versionRegex)
	if err != nil {
		return "", err
	}

	matches := re.FindStringSubmatch(string(output))
	if len(matches) >= 2 {
		return matches[1], nil
	}

	// Fallback: try to find any version-like string
	fallbackRe := regexp.MustCompile(`\d+\.\d+(?:\.\d+)?`)
	if match := fallbackRe.FindString(string(output)); match != "" {
		return match, nil
	}

	return "", fmt.Errorf("version not found in output")
}

// checkPaths checks each path spec and returns detection results.
func checkPaths(specs []PathSpec) []DetectedPath {
	paths := make([]DetectedPath, 0, len(specs))
	for _, spec := range specs {
		paths = append(paths, checkPath(spec))
	}
	return paths
}

func checkPath(spec PathSpec) DetectedPath {
	path := DetectedPath{Path: spec.Path, Description: spec.Description}
	info, err := os.Stat(spec.Path)
	if err != nil {
		return path
	}
	path.Exists = true
	if !info.IsDir() && !info.Mode().IsRegular() {
		return path
	}
	f, err := os.Open(spec.Path)
	if err == nil {
		path.Readable = true
		f.Close()
	}
	return path
}

func printDetectReport(report *DetectReport, verbose bool) {
	fmt.Println("Detecting installed AI coding agents...")
	fmt.Println()

	for _, agent := range report.Agents {
		// Status icon
		var icon string
		switch agent.Status {
		case StatusReady:
			icon = "✓"
		case StatusNeedsAuth:
			icon = "⚠"
		case StatusNotFound:
			icon = "✗"
		default:
			icon = "?"
		}

		fmt.Printf("%s %s\n", icon, agent.DisplayName)

		if agent.Status == StatusNotFound {
			fmt.Println("  Binary not found in PATH")
			if verbose && len(agent.ConfigPaths) > 0 {
				fmt.Println("  Config paths checked:")
				for _, p := range agent.ConfigPaths {
					existsStr := "missing"
					if p.Exists {
						existsStr = "exists"
					}
					fmt.Printf("    - %s (%s)\n", shortenPath(p.Path), existsStr)
				}
			}
			fmt.Println()
			continue
		}

		// Show binary path and version
		fmt.Printf("  Binary: %s\n", agent.BinaryPath)
		if agent.Version != "" {
			fmt.Printf("  Version: %s\n", agent.Version)
		}

		// Show status
		switch agent.Status {
		case StatusReady:
			fmt.Println("  Status: Ready (auth configured)")
		case StatusNeedsAuth:
			fmt.Println("  Status: Needs authentication")
		case StatusUnknownAuth:
			fmt.Println("  Status: Installed (credential detection unavailable for this CLI)")
		case StatusUnavailable:
			fmt.Printf("  Status: %s\n", agent.Error)
		}

		// Show auth paths (existing ones, or all if verbose)
		if len(agent.AuthPaths) > 0 {
			hasExisting := false
			for _, p := range agent.AuthPaths {
				if p.Exists {
					hasExisting = true
					break
				}
			}

			if hasExisting || verbose {
				fmt.Println("  Auth files:")
				for _, p := range agent.AuthPaths {
					if !p.Exists && !verbose {
						continue
					}
					var status string
					if p.Exists && p.Readable && p.Valid != nil && !*p.Valid {
						status = "found (no usable credential)"
					} else if p.Exists && p.Readable {
						status = "✓ found"
					} else if p.Exists {
						status = "⚠ not readable"
					} else {
						status = "missing"
					}
					fmt.Printf("    - %s (%s)\n", shortenPath(p.Path), status)
				}
			}
		}

		// Show config paths if verbose
		if verbose && len(agent.ConfigPaths) > 0 {
			fmt.Println("  Config paths:")
			for _, p := range agent.ConfigPaths {
				var status string
				if p.Exists && p.Readable {
					status = "✓ found"
				} else if p.Exists {
					status = "⚠ not readable"
				} else {
					status = "missing"
				}
				fmt.Printf("    - %s (%s)\n", shortenPath(p.Path), status)
			}
		}

		fmt.Println()
	}

	// Summary
	fmt.Printf("Summary: %d agent(s) checked\n", report.Summary.TotalAgents)
	fmt.Printf("  - %d installed (%d ready, %d need auth)\n",
		report.Summary.Installed, report.Summary.Ready, report.Summary.NeedAuth)
	fmt.Printf("  - %d not found\n", report.Summary.NotFound)
	if report.Summary.UnknownAuth+report.Summary.Unavailable > 0 {
		fmt.Printf("  - %d with unknown authentication, %d credential checks unavailable\n", report.Summary.UnknownAuth, report.Summary.Unavailable)
	}

	// Actionable suggestions
	if report.Summary.NeedAuth > 0 {
		fmt.Println("\nTo set up authentication:")
		for _, agent := range report.Agents {
			if agent.Status == StatusNeedsAuth {
				switch agent.Name {
				case "claude":
					fmt.Printf("  %s: Run 'claude' then use /login\n", agent.Name)
				case "codex":
					fmt.Printf("  %s: Run 'codex login'\n", agent.Name)
				case "gemini":
					fmt.Printf("  %s: Run 'gemini' and select Login with Google\n", agent.Name)
				case "grok":
					fmt.Printf("  %s: Run 'grok login'\n", agent.Name)
				case "opencode":
					fmt.Printf("  %s: Run 'opencode' and follow login prompts\n", agent.Name)
				case "cursor":
					fmt.Printf("  %s: Run 'cursor' and sign in\n", agent.Name)
				default:
					fmt.Printf("  %s: See tool documentation for login\n", agent.Name)
				}
			}
		}
	}

	if report.Summary.Ready > 0 {
		fmt.Println("\nTo manage profiles with caam:")
		fmt.Println("  caam backup <tool> <profile-name>  # Save current auth")
		fmt.Println("  caam activate <tool> <profile>     # Switch profiles")
	}
}
