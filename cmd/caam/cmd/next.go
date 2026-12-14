package cmd

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	caamdb "github.com/Dicklesworthstone/coding_agent_account_manager/internal/db"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/rotation"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/usage"
	"github.com/spf13/cobra"
)

// nextCmd rotates to the next available profile for a tool.
var nextCmd = &cobra.Command{
	Use:     "next <tool>",
	Aliases: []string{"rotate"},
	Short:   "Rotate to next available profile",
	Long: `Instantly rotate to the next best profile for a tool.

Uses the configured rotation algorithm to select the next profile:
  smart       - Multi-factor scoring (health, cooldown, recency) [default]
  round_robin - Sequential rotation through profiles
  random      - Random selection

OpenCode V2 rotates stored accounts within one explicit --integration, in native
account order. Use --profile to rotate a stopped isolated database. Its local
account eligibility and cooldown checks do not use the vault algorithms.

Examples:
  caam next claude      # Switch to next healthy Claude profile
  caam next codex       # Switch to next healthy Codex profile
  caam next gemini      # Switch to next healthy Gemini profile
  caam next opencode --integration openai
  caam next opencode --integration openai --profile work --dry-run
  caam next claude --dry-run   # Show what would be selected
  caam next claude -q   # Quiet mode, minimal output`,
	Args: cobra.ExactArgs(1),
	RunE: runNext,
}

func init() {
	addNextFlags(nextCmd)
	rootCmd.AddCommand(nextCmd)
}

func addNextFlags(cmd *cobra.Command) {
	cmd.Flags().BoolP("dry-run", "n", false, "show next profile without switching")
	cmd.Flags().BoolP("quiet", "q", false, "minimal output; OpenCode prints the selected credential ID")
	cmd.Flags().Bool("force", false, "activate even if profile is in cooldown")
	cmd.Flags().String("algorithm", "", "override rotation algorithm (smart, round_robin, random)")
	cmd.Flags().String("policy", "", "override rotation policy: availability (default), drain (prefer soonest-resetting usable quota; pair with --usage-aware)")
	cmd.Flags().Bool("usage-aware", false, "fetch real-time rate limits to inform selection")
	cmd.Flags().Bool("reload-daemon", false, "for codex: send SIGTERM to daemons serving the switched Codex home (they respawn on next use)")
	cmd.Flags().String("integration", "", "for OpenCode V2: exact integration whose stored account should change")
	cmd.Flags().String("profile", "", "for OpenCode V2: stopped isolated profile instead of the native database")
	cmd.Flags().Bool("json", false, "for OpenCode V2: print the public selection as JSON")
}

func runNext(cmd *cobra.Command, args []string) error {
	tool := strings.ToLower(args[0])
	if tool == "opencode" && os.Getenv("CAAM_OPENCODE_LEGACY") != "1" {
		return runNextOpenCode(cmd)
	}
	for _, name := range []string{"integration", "profile", "json"} {
		if cmd.Flags().Changed(name) {
			return fmt.Errorf("--%s requires OpenCode V2 rotation", name)
		}
	}
	dryRun, _ := cmd.Flags().GetBool("dry-run")
	quiet, _ := cmd.Flags().GetBool("quiet")
	force, _ := cmd.Flags().GetBool("force")
	algoOverride, _ := cmd.Flags().GetString("algorithm")
	policyOverride, _ := cmd.Flags().GetString("policy")
	policyOverride = strings.ToLower(policyOverride)
	switch policyOverride {
	case "", "availability", "drain":
	default:
		return fmt.Errorf("unknown policy: %s (supported: availability, drain)", policyOverride)
	}
	usageAware, _ := cmd.Flags().GetBool("usage-aware")
	reloadDaemon, _ := cmd.Flags().GetBool("reload-daemon")

	// Validate tool
	getFileSet, ok := tools[tool]
	if !ok {
		return fmt.Errorf("unknown tool: %s (supported: %s)", tool, supportedToolsList())
	}

	// Ensure vault is initialized
	if vault == nil {
		vault = authfile.NewVault(authfile.DefaultVaultPath())
	}

	fileSet := getFileSet()
	currentProfile, err := vault.CurrentProfile(fileSet)
	if err != nil {
		return fmt.Errorf("read current auth: %w", err)
	}

	// List available profiles
	profiles, err := vault.List(tool)
	if err != nil {
		return fmt.Errorf("list profiles: %w", err)
	}

	if len(profiles) == 0 {
		return fmt.Errorf("no profiles found for %s; create one with 'caam backup %s <name>'", tool, tool)
	}

	// Hidden entries and system snapshots are never rotation candidates. Filter
	// before counting or fetching quota so a backup cannot create a shortcut.
	var userProfiles []string
	for _, name := range profiles {
		if authfile.IsAutoSelectableProfile(name) {
			userProfiles = append(userProfiles, name)
		}
	}
	profiles = userProfiles
	if len(profiles) == 0 {
		return fmt.Errorf("no user profiles available for %s (only system profiles found)", tool)
	}

	// Load config for rotation algorithm
	spmCfg, err := config.LoadSPMConfig()
	if err != nil {
		spmCfg = config.DefaultSPMConfig()
	}

	// Override algorithm/policy if specified
	if algoOverride != "" {
		spmCfg.Stealth.Rotation.Algorithm = algoOverride
	}
	if policyOverride != "" {
		spmCfg.Stealth.Rotation.Policy = policyOverride
	}

	// Open database for health/cooldown checks
	var db *caamdb.DB
	db, err = caamdb.Open()
	if err != nil {
		if spmCfg.Stealth.Cooldown.Enabled && !force {
			return fmt.Errorf("open database for cooldown enforcement: %w", err)
		}
		if !quiet {
			fmt.Printf("Warning: could not open database: %v\n", err)
		}
	} else {
		defer db.Close()
	}

	// Fetch usage data if --usage-aware is set
	var usageData map[string]*rotation.UsageInfo
	if usageAware && isLimitsProvider(tool) {
		if !quiet {
			fmt.Printf("Fetching real-time usage data for %d profiles...\n", len(profiles))
		}
		usageData = fetchUsageDataForProfiles(tool, profiles)
	} else if usageAware {
		// Loud fallback (issue #79): say so — on stderr, even in quiet mode —
		// instead of silently ignoring the flag the user asked for.
		fmt.Fprintf(os.Stderr, "caam: --usage-aware is not supported for %q (real-time limits are implemented for %s); selecting without usage data\n", tool, strings.Join(limitsProviders, ", "))
	}

	// Select next profile using rotation
	selection, err := selectProfileWithRotationAndUsage(tool, profiles, currentProfile, spmCfg, db, usageData, force)
	if err != nil {
		return err
	}

	// If rotation selected the same profile (can happen with smart algorithm),
	// use round_robin to force rotation to a different profile.
	// Exception: under the drain policy (issue #81), staying on the profile
	// whose quota resets soonest is the whole point — don't force a rotation
	// away from it.
	if selection.Selected == currentProfile && len(profiles) > 1 &&
		spmCfg.Stealth.Rotation.Policy != "drain" {
		spmCfg.Stealth.Rotation.Algorithm = "round_robin"
		selection, err = selectProfileWithRotationAndUsage(tool, profiles, currentProfile, spmCfg, db, usageData, force)
		if err != nil {
			return err
		}
	}

	// Show selection info
	if !quiet {
		if currentProfile != "" {
			fmt.Printf("Current: %s/%s\n", tool, currentProfile)
		} else {
			fmt.Printf("Current: %s (no active profile)\n", tool)
		}
		fmt.Printf("Next:    %s/%s\n", tool, selection.Selected)
		fmt.Println(rotation.FormatResult(selection))
	}

	// Dry-run: stop here
	if dryRun {
		return nil
	}

	// Check cooldown (unless force specified)
	if !force && spmCfg.Stealth.Cooldown.Enabled && db != nil {
		now := time.Now().UTC()
		ev, err := rotation.ActiveProfileCooldown(db, vault, tool, selection.Selected, now)
		if err != nil {
			return fmt.Errorf("recheck cooldown for %s/%s: %w", tool, selection.Selected, err)
		}
		if ev != nil {
			remaining := time.Until(ev.CooldownUntil)
			if remaining < 0 {
				remaining = 0
			}
			if !quiet {
				fmt.Printf("Warning: %s/%s is in cooldown (%s remaining)\n",
					tool, selection.Selected, formatDurationShort(remaining))
			}
			return fmt.Errorf("selected profile is in cooldown; use --force to override")
		}
	}

	// Preserve the live grant before switching, including unnamed credentials
	// and tokens rotated since the outgoing profile's last snapshot.
	switched, err := vault.Switch(fileSet, selection.Selected, authfile.SwitchOptions{
		BackupMode:       spmCfg.Safety.AutoBackupBeforeSwitch,
		MaxAutoBackups:   spmCfg.Safety.MaxAutoBackups,
		ExpectedIncoming: selection.QuotaIdentity,
		QuotaValidUntil:  selection.QuotaValidUntil,
	})
	if err != nil {
		return fmt.Errorf("activate failed: %w", err)
	}
	currentProfile = switched.PreviousProfile
	if !quiet {
		for _, warning := range switched.Warnings {
			fmt.Fprintf(cmd.ErrOrStderr(), "Warning: %s\n", warning)
		}
	}
	if switched.KeptLive {
		if !quiet {
			fmt.Printf("Profile %s/%s is already active; kept live credentials\n", tool, selection.Selected)
		}
		return nil
	}

	// Log event. logProfileSwitch also emits a duration-bearing deactivate event
	// for the outgoing profile so usage analytics accrue active time (issue #31).
	if spmCfg.Analytics.Enabled && db != nil {
		logProfileSwitch(db, tool, currentProfile, selection.Selected, map[string]any{
			"previous_profile": currentProfile,
			"selection_source": "next",
			"algorithm":        selection.Algorithm,
		})
	}

	if !quiet {
		remaining := len(profiles) - 1 // Other profiles available
		fmt.Printf("Switched %s to '%s' (%d other profile%s available)\n",
			tool, selection.Selected, remaining, pluralize(remaining))
		fmt.Printf("  Run '%s' to start using this account\n", tool)
	}

	// Codex daemon check (see issue #21): warn (or --reload-daemon restart) a
	// running codex app-server that has cached the previous account's auth.
	daemonWarn := checkCodexDaemon(fileSet, reloadDaemon)
	if !quiet {
		printCodexDaemonWarning(cmd.ErrOrStderr(), daemonWarn)
	}

	return nil
}

// pluralize returns "s" if n != 1.
func pluralize(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// fetchUsageDataForProfiles fetches real-time usage data for all profiles.
func fetchUsageDataForProfiles(tool string, profiles []string) map[string]*rotation.UsageInfo {
	v := vault
	if v == nil {
		v = authfile.NewVault(authfile.DefaultVaultPath())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Bind each request and result to the credential selected in this vault.
	// A native login or renewal during a quota read cannot route its successor
	// using quota that belonged to an earlier account generation.
	results := fetchSavedProfileUsage(ctx, v, tool, profiles)

	usageData := make(map[string]*rotation.UsageInfo)
	for _, r := range results {
		if r.Usage == nil {
			continue
		}

		// `caam next` picks an account without knowing what will run on it,
		// so every model-scoped quota counts against availability.
		usageData[r.ProfileName] = toRotationUsageInfo(r.ProfileName, r.Usage, "")
	}

	return usageData
}

// Native quota reads must use the same vault and candidate set that will be
// activated, not an identically named profile in the default vault.
func nativeRotationCredentials(tool string, profiles []string) map[string]usage.ProfileCredential {
	v := vault
	if v == nil {
		v = authfile.NewVault(authfile.DefaultVaultPath())
	}
	credentials := make(map[string]usage.ProfileCredential)
	for _, name := range profiles {
		if !authfile.IsAutoSelectableProfile(name) {
			continue
		}
		path := filepath.Join(v.ProfilePath(tool, name), "auth.json")
		if locator, err := usage.NativeCredentialLocator(tool, path); err == nil {
			credentials[name] = usage.ProfileCredential{AccessToken: locator}
		}
	}
	return credentials
}

// selectProfileWithRotationAndUsage selects a profile using rotation with optional usage data.
func selectProfileWithRotationAndUsage(tool string, profiles []string, currentProfile string, spmCfg *config.SPMConfig, db *caamdb.DB, usageData map[string]*rotation.UsageInfo, ignoreCooldown bool) (*rotation.Result, error) {
	if len(profiles) == 0 {
		return nil, fmt.Errorf("no profiles found for %s; create one with 'caam backup %s <name>'", tool, tool)
	}
	primePlanTypes(tool, profiles)

	algorithm := rotation.AlgorithmSmart
	if spmCfg != nil {
		if a := strings.TrimSpace(spmCfg.Stealth.Rotation.Algorithm); a != "" {
			algorithm = rotation.Algorithm(a)
		}
	}

	selector := rotation.NewSelector(algorithm, healthStore, db)
	bindRotationVault(selector)
	selector.SetIgnoreCooldown(ignoreCooldown)
	applyRotationPolicy(selector, spmCfg, "")

	// The selector enforces quota eligibility before every algorithm, including
	// sole candidates and runNext's forced round-robin retry. Nil explicitly
	// means this invocation did not request quota data.
	selector.SetUsageData(usageData)

	result, err := selector.Select(tool, profiles, currentProfile)
	if err != nil {
		return nil, fmt.Errorf("rotation select: %w", err)
	}

	return result, nil
}
