// Package cmd implements the CLI commands for caam (Coding Agent Account Manager).
//
// caam manages auth files for AI coding CLIs to enable instant account switching
// for "all you can eat" subscription plans (GPT Pro, Claude Max, Gemini Ultra).
//
// Two modes of operation:
//  1. Auth file swapping (PRIMARY): backup/activate to instantly switch accounts
//  2. Profile isolation: run tools with isolated HOME/CODEX_HOME for simultaneous sessions
package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	caamdb "github.com/Dicklesworthstone/coding_agent_account_manager/internal/db"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/exec"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/keychain"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/passthrough"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/project"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/agy"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/claude"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/codex"
	cursorprovider "github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/cursor"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/gemini"
	grokprovider "github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/grok"
	opencodeprovider "github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/opencode"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/rotation"
	caamsync "github.com/Dicklesworthstone/coding_agent_account_manager/internal/sync"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/tui"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/version"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/warnings"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var (
	vault        *authfile.Vault
	profileStore *profile.Store
	projectStore *project.Store
	healthStore  *health.Storage
	registry     *provider.Registry
	cfg          *config.Config
	runner       *exec.Runner
	globalDB     *caamdb.DB
)

// Tools supported for auth file swapping
var tools = map[string]func() authfile.AuthFileSet{
	"codex":    authfile.CodexAuthFiles,
	"claude":   authfile.ClaudeAuthFiles,
	"gemini":   authfile.GeminiAuthFiles,
	"agy":      authfile.AntigravityAuthFiles,
	"grok":     authfile.GrokAuthFiles,
	"opencode": authfile.OpenCodeAuthFiles,
	"cursor":   authfile.CursorAuthFiles,
}

// supportedTools returns the auth-swap providers (the keys of the tools map),
// sorted for stable output. This is the single source of truth for "which
// providers does caam manage auth files for", so help and error messages don't
// drift from the actual tools map.
func supportedTools() []string {
	names := make([]string, 0, len(tools))
	for name := range tools {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// supportedToolsList returns the comma-separated supported providers for use in
// error messages such as "unknown tool: X (supported: ...)".
func supportedToolsList() string {
	return strings.Join(supportedTools(), ", ")
}

// getDB returns the global database connection, initializing it if necessary.
func getDB() (*caamdb.DB, error) {
	targetPath := filepath.Clean(caamdb.DefaultPath())
	if globalDB != nil {
		if globalDB.Path() == targetPath {
			return globalDB, nil
		}
		// Path changed (likely in tests), close old instance and reopen
		globalDB.Close()
		globalDB = nil
	}
	var err error
	globalDB, err = caamdb.Open()
	return globalDB, err
}

// rootCmd represents the base command.
var rootCmd = &cobra.Command{
	Use:     "caam",
	Version: version.Info(),
	Short:   "Coding Agent Account Manager - instant auth switching",
	Long: `caam (Coding Agent Account Manager) manages auth files for AI coding CLIs
to enable instant account switching for "all you can eat" subscription plans
(GPT Pro, Claude Max, Gemini Ultra).

When you hit usage limits on one account, switch to another in under a second:

  1. Login to each account once (using the tool's normal login flow)
  2. Backup the auth: caam backup claude my-account-1
  3. Later, switch instantly: caam activate claude my-account-2

No browser flows, no waiting. Just instant auth file swapping.

Supported tools:
  - codex    (OpenAI Codex CLI / GPT Pro)
  - claude   (Anthropic Claude Code / Claude Max)
  - gemini   (Google Gemini CLI / Gemini Ultra)
  - agy      (Antigravity CLI)
  - grok     (xAI Grok Build CLI)
  - opencode (OpenCode)
  - cursor   (Cursor CLI)

Advanced: Profile isolation for simultaneous sessions:
  caam profile add codex work
  caam login codex work
  caam exec codex work -- "implement feature X"

Run 'caam' without arguments to launch the interactive TUI.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		// If called with no subcommand, launch the TUI, unless it is
		// disabled or there is no terminal to draw it on. Then print the
		// plain status table instead of starting a full-screen program
		// that would hang a pipe or CI job.
		if reason := tuiUnavailableReason(); reason != "" {
			fmt.Fprintf(cmd.ErrOrStderr(), "caam: not starting the interactive TUI (%s); showing 'caam status'. Run 'caam --help' for all commands.\n", reason)
			return runStatus(statusCmd, nil)
		}
		return tui.Run()
	},
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		var environmentOrigin *environmentContext
		if cmd.Name() == "env" {
			// Leaving a tracked environment must remain possible even when
			// its profile or manager configuration is no longer readable.
			if unset, _ := cmd.Flags().GetBool("unset"); unset {
				return nil
			}
			var err error
			environmentOrigin, err = readEnvironmentContext()
			if err != nil {
				emitEvalFailure(cmd)
				return err
			}
			restore, err := enterEnvironmentOrigin(environmentOrigin)
			if err != nil {
				emitEvalFailure(cmd)
				return err
			}
			defer restore()
		}
		// The first-run wizard migrates only after validating the requested
		// profile, providers and configuration. Inspection never migrates.
		if !isFirstRunWizard(cmd) && !isEnvironmentExport(cmd) && !isReadOnlyDiscovery(cmd) && !isOpenCodeDatabaseCommand(cmd, args) {
			migrateLegacyData(cmd)
		}

		// Initialize vault
		vault = authfile.NewVault(authfile.DefaultVaultPath())

		// Initialize profile store
		profileStore = profile.NewStore(profile.DefaultStorePath())
		if environmentOrigin != nil {
			profileStore = profile.NewStore(environmentOrigin.Store)
		}

		// Initialize project store (project-profile associations).
		projectStore = project.NewStore(project.DefaultPath())

		// Initialize health store (Smart Profile Management metadata).
		healthStore = health.NewStorage("")

		// Initialize provider registry
		registry = provider.NewRegistry()
		registry.Register(codex.New())
		registry.Register(claude.New())
		registry.Register(gemini.New())
		registry.Register(agy.New())
		registry.Register(grokprovider.New())
		registry.Register(opencodeprovider.New())
		registry.Register(cursorprovider.New())

		// Initialize runner
		runner = exec.NewRunner(registry)

		// Load config
		var err error
		cfg, err = config.Load()
		if err != nil {
			if isEnvironmentExport(cmd) {
				emitEvalFailure(cmd)
			}
			return fmt.Errorf("load config: %w", err)
		}

		// Show token expiry warnings (skip for certain commands)
		if shouldShowWarnings(cmd) {
			showTokenWarnings(cmd.Context())
		}

		return nil
	},
	PersistentPostRun: func(cmd *cobra.Command, args []string) {
		if globalDB != nil {
			globalDB.Close()
		}
	},
}

func isFirstRunWizard(cmd *cobra.Command) bool {
	return cmd.Parent() == cmd.Root() && (cmd.Name() == "init" || cmd.Name() == "setup")
}

// Database-backed OpenCode commands select their native or isolated store
// directly. They must not migrate unrelated vault logins or inspect their tokens.
func isOpenCodeDatabaseCommand(cmd *cobra.Command, args []string) bool {
	return (cmd.Name() == "run" || cmd.Name() == "next") && cmd.Parent() == cmd.Root() && len(args) > 0 &&
		strings.EqualFold(args[0], "opencode") && os.Getenv("CAAM_OPENCODE_LEGACY") != "1"
}

func migrateLegacyData(cmd *cobra.Command) {
	if _, err := config.MigrateDataToCAAMHome(); err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Warning: data migration skipped: %v\n", err)
	}
}

// Execute runs the root command.
func Execute() error {
	return rootCmd.Execute()
}

// ExitCode maps an error returned by Execute to a process exit code. When the
// wrapped tool (caam exec / caam run) exits non-zero, its real exit code is
// propagated so callers branching on exit status see the tool's result rather
// than a flattened 1 (issue #36). All other errors map to 1.
func ExitCode(err error) int {
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitCodeError
	if errors.As(err, &exitErr) && exitErr.Code != 0 {
		return exitErr.Code
	}
	return 1
}

// shouldShowWarnings returns true if the current command should display token warnings.
// Some commands are excluded because they're:
// - Quick info commands (version, paths)
// - Already doing validation (validate, doctor)
// - JSON output mode (warnings would corrupt output)
func shouldShowWarnings(cmd *cobra.Command) bool {
	if isEnvironmentExport(cmd) || isReadOnlyDiscovery(cmd) || isOpenCodeDatabaseCommand(cmd, cmd.Flags().Args()) {
		return false
	}
	// Skip for commands that don't benefit from warnings
	skipCommands := map[string]bool{
		"init":       true, // The wizard checks only the user's selected providers
		"setup":      true,
		"version":    true, // Quick info command
		"paths":      true, // Quick info command
		"validate":   true, // Already doing token validation
		"doctor":     true, // Already includes validation
		"help":       true, // Help output only
		"completion": true, // Shell completion generation
	}

	if skipCommands[cmd.Name()] {
		return false
	}

	// Skip if --json flag is set (would corrupt JSON output)
	if jsonFlag := cmd.Flags().Lookup("json"); jsonFlag != nil {
		if jsonFlag.Value.String() == "true" {
			return false
		}
	}

	// Skip if not a terminal (likely being piped/scripted)
	if !isTerminal() {
		return false
	}

	return true
}

// Both "detect" commands inspect native credentials. Init also has a preview
// mode that must leave a previously unused CAAM_HOME untouched.
func isReadOnlyDiscovery(cmd *cobra.Command) bool {
	if cmd.Name() == "status" && cmd.Parent() == cmd.Root() {
		return true // Inspecting native authentication must not migrate stores.
	}
	if cmd.Name() == "limits" && cmd.Parent() == cmd.Root() {
		source, _ := cmd.Flags().GetString("source")
		if strings.EqualFold(strings.TrimSpace(source), "live") {
			return true // Explicit native quota reads never publish or refresh logins.
		}
	}
	// Profile shells consume the same read-only environment as `caam env`.
	// Starting one must not migrate the store or refresh unrelated logins.
	if isProfileShell(cmd) {
		return true
	}
	if cmd.Name() == "detect" {
		return true
	}
	if cmd.Name() != "init" && cmd.Name() != "setup" {
		return false
	}
	dryRun, _ := cmd.Flags().GetBool("dry-run")
	asJSON, _ := cmd.Flags().GetBool("json")
	return dryRun || asJSON // JSON is accepted only as a preview.
}

// showTokenWarnings checks for expiring tokens and prints warnings to stderr.
func showTokenWarnings(ctx context.Context) {
	if vault == nil || registry == nil {
		return
	}

	checker := warnings.NewChecker(vault, registry, profileStore)

	// Only check active profiles for speed
	warns := checker.CheckActive(ctx)

	// Filter to warning level and above
	warns = warnings.Filter(warns, warnings.LevelWarning)

	// Print to stderr so it doesn't interfere with command output
	warnings.PrintToStderr(warns, false)
}

// tuiUnavailableReason says why bare 'caam' must not start the TUI, or
// returns "" when it can. The TUI needs a terminal on stdin and stdout, and
// can be turned off with NO_TUI/CAAM_NO_TUI or tui.no_tui in config.yaml.
func tuiUnavailableReason() string {
	cfg, err := config.LoadSPMConfig()
	if err == nil && cfg.TUI.NoTUI {
		return "disabled by NO_TUI/CAAM_NO_TUI or tui.no_tui in config.yaml"
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) || !isTerminal() {
		return "stdin or stdout is not a terminal"
	}
	return ""
}

// isTerminal returns true if stdout is a terminal.
func isTerminal() bool {
	return term.IsTerminal(int(os.Stdout.Fd()))
}

// getProfileHealth returns health info for a saved vault profile by parsing
// its auth files and checking metadata.
func getProfileHealth(tool, profileName string) *health.ProfileHealth {
	ph, _ := getProfileHealthWithIdentity(tool, profileName)
	return ph
}

// buildProfileHealth reads the credential that activation will restore. A
// registered isolated profile is a separate account namespace, even when it
// has the same name. Active-session callers can applyLiveExpiry separately.
func buildProfileHealth(tool, profileName string) *health.ProfileHealth {
	// Start with stored health data (for error counts, penalties, and fallback expiry)
	ph := &health.ProfileHealth{}
	if healthStore != nil {
		stored, err := healthStore.GetProfile(tool, profileName)
		if err == nil && stored != nil {
			ph = stored
		}
	}
	if tool == "cursor" {
		// Expiry belongs to the credential currently on disk. If a Cursor
		// login changes to an opaque token or malformed file, stored health
		// must not invent a deadline from its previous credential.
		applyExpiryInfo(ph, &health.ExpiryInfo{})
	}

	// Get auth files from vault profile
	vaultPath := vault.ProfilePath(tool, profileName)

	// Try to parse expiry based on tool type
	var expInfo *health.ExpiryInfo
	var err error

	switch tool {
	case "claude":
		expInfo, err = health.ParseClaudeExpiry(vaultPath)
	case "codex":
		// Codex auth is in auth.json at vaultPath
		authPath := filepath.Join(vaultPath, "auth.json")
		expInfo, err = health.ParseCodexExpiry(authPath)
	case "gemini":
		expInfo, err = health.ParseGeminiExpiry(vaultPath)
	case "grok":
		// Grok's auth.json is keyed by a dynamic "<issuer>::<client-id>" key,
		// which the Codex parser cannot read; without its own case every Grok
		// profile scored as unknown-expiry and stuck at warning (issue #101).
		expInfo, err = health.ParseGrokExpiry(filepath.Join(vaultPath, "auth.json"))
	case "agy":
		expInfo, err = health.ParseAgyExpiry(filepath.Join(vaultPath, "antigravity-oauth-token"))
	case "cursor":
		expInfo, err = health.ParseCursorExpiry(filepath.Join(vaultPath, "auth.json"))
	}

	if err == nil && expInfo != nil {
		// API keys can have no expiry; still copy their credential semantics
		// and clear any deadline left by a previous session login.
		applyExpiryInfo(ph, expInfo)
	}

	return ph
}

// applyExpiryInfo records a parsed credential's expiry on the health
// snapshot, together with whether that credential is self-refreshing (so the
// TTL is informational rather than a fault, PR #84) and whether it is
// renewable at all (so a lapsed-but-refreshable Codex/Grok/Gemini token is
// not reported as an expired account, issue #102).
func applyExpiryInfo(ph *health.ProfileHealth, info *health.ExpiryInfo) {
	ph.TokenExpiresAt = info.ExpiresAt
	ph.SelfRefreshing = info.SelfRefreshing
	ph.TokenRenewable = info.Renewable
	ph.ReloginWarningLead = info.ReloginWarningLead
	ph.CredentialFingerprint = info.Fingerprint
}

// liveAuthExpiry parses token expiry from the tool's live (in-use) auth
// location, e.g. ~/.claude/.credentials.json. Best-effort; returns nil when
// unavailable.
func liveAuthExpiry(tool string) *health.ExpiryInfo {
	var (
		info *health.ExpiryInfo
		err  error
	)
	switch tool {
	case "claude":
		if configDir := strings.TrimSpace(os.Getenv("CLAUDE_CONFIG_DIR")); configDir != "" {
			// An explicit native config directory owns this login. Missing or
			// opaque credentials there must not borrow another account's TTL.
			info, err = health.ParseClaudeExpiry(configDir)
			if err != nil {
				return &health.ExpiryInfo{Source: configDir}
			}
		} else {
			info, err = health.ParseClaudeExpiry("")
		}
	case "codex":
		info, err = health.ParseCodexExpiry("")
		if err != nil && !errors.Is(err, health.ErrNoAuthFile) {
			return &health.ExpiryInfo{}
		}
	case "gemini":
		info, err = health.ParseGeminiExpiry("")
		if err != nil && !errors.Is(err, health.ErrNoAuthFile) {
			return &health.ExpiryInfo{}
		}
	case "cursor":
		info, err = health.ParseCursorExpiry("")
	case "grok":
		home, homeErr := os.UserHomeDir()
		if homeErr != nil {
			return nil
		}
		info, err = health.ParseGrokExpiry(filepath.Join(home, ".grok", "auth.json"))
	case "agy":
		info, err = health.ParseAgyExpiry("")
		if err != nil {
			return nil
		}
	default:
		return nil
	}
	if err != nil {
		return nil
	}
	return info
}

// applyLiveExpiry replaces a possibly stale vault-snapshot expiry with the
// expiry of the live credential. Only call this for the ACTIVE profile: the
// live auth location belongs to whichever profile is currently activated.
func applyLiveExpiry(tool string, ph *health.ProfileHealth) {
	if ph == nil {
		return
	}
	if tool == "cursor" {
		applyExpiryInfo(ph, &health.ExpiryInfo{})
	}
	if info := liveAuthExpiry(tool); info != nil {
		applyExpiryInfo(ph, info)
	}
}

// applyActiveCooldown records an active rate-limit cooldown from limit_events
// on the health snapshot, so classification reports "rate limited" instead of
// blaming the token (PR #82). Best-effort: without a DB the field stays zero.
func applyActiveCooldown(tool, profileName string, ph *health.ProfileHealth) {
	if ph == nil {
		return
	}
	db, err := getDB()
	if err != nil || db == nil {
		return
	}
	now := time.Now()
	if ev, err := rotation.ActiveProfileCooldown(db, vault, tool, profileName, now); err == nil && ev != nil && ev.CooldownUntil.After(now) {
		ph.RateLimitedUntil = ev.CooldownUntil
	}
}

func getProfileHealthWithIdentity(tool, profileName string) (*health.ProfileHealth, *identity.Identity) {
	ph := buildProfileHealth(tool, profileName)
	id := getVaultIdentity(tool, profileName)
	applyIdentityToHealth(tool, profileName, ph, id)
	applyActiveCooldown(tool, profileName, ph)
	return ph, id
}

func getVaultIdentity(tool, profileName string) *identity.Identity {
	if vault == nil {
		return nil
	}
	vaultPath := vault.ProfilePath(tool, profileName)

	switch tool {
	case "codex":
		id, err := identity.ExtractFromCodexAuth(filepath.Join(vaultPath, "auth.json"))
		if err != nil {
			return nil
		}
		normalizeIdentityPlan(id)
		return id
	case "claude":
		id, err := identity.ExtractFromClaudeCredentials(filepath.Join(vaultPath, ".credentials.json"))
		if err != nil {
			return nil
		}
		normalizeIdentityPlan(id)
		return id
	case "gemini":
		candidates := []string{
			filepath.Join(vaultPath, "settings.json"),
			filepath.Join(vaultPath, "oauth_creds.json"),
			filepath.Join(vaultPath, "oauth_credentials.json"),
		}
		for _, path := range candidates {
			id, err := identity.ExtractFromGeminiConfig(path)
			if err != nil {
				continue
			}
			normalizeIdentityPlan(id)
			return id
		}
	case "grok":
		id, err := identity.ExtractFromGrokAuth(filepath.Join(vaultPath, "auth.json"))
		if err != nil {
			return nil
		}
		normalizeIdentityPlan(id)
		return id
	case "opencode":
		id, err := identity.ExtractFromGenericAuth(filepath.Join(vaultPath, "auth.json"))
		if err != nil {
			return nil
		}
		normalizeIdentityPlan(id)
		return id
	case "cursor":
		candidates := []string{
			filepath.Join(vaultPath, "auth.json"),
			filepath.Join(vaultPath, "settings.json"),
		}
		for _, path := range candidates {
			id, err := identity.ExtractFromGenericAuth(path)
			if err != nil {
				continue
			}
			normalizeIdentityPlan(id)
			return id
		}
	case "agy":
		id, err := identity.ExtractFromAgyToken(filepath.Join(vaultPath, "antigravity-oauth-token"))
		if err != nil {
			return nil
		}
		normalizeIdentityPlan(id)
		return id
	}

	return nil
}

func applyIdentityToHealth(tool, profileName string, ph *health.ProfileHealth, id *identity.Identity) {
	if ph == nil || id == nil {
		return
	}
	if id.PlanType == "" {
		return
	}
	normalized := normalizePlanType(id.PlanType)
	if normalized == "" {
		return
	}
	ph.PlanType = normalized
	if healthStore != nil {
		_ = healthStore.SetPlanType(tool, profileName, normalized)
	}
}

func normalizeIdentityPlan(id *identity.Identity) {
	if id == nil {
		return
	}
	normalized := normalizePlanType(id.PlanType)
	if normalized != "" {
		id.PlanType = normalized
	}
}

func primePlanTypes(tool string, profiles []string) {
	if healthStore == nil {
		return
	}
	for _, profileName := range profiles {
		id := getVaultIdentity(tool, profileName)
		if id == nil {
			continue
		}
		applyIdentityToHealth(tool, profileName, &health.ProfileHealth{}, id)
	}
}

// normalizePlanType canonicalizes the spelling of a provider-reported plan so
// storage, display, and scoring agree on one form. It does not collapse
// tiers: a Claude Max account reports subscriptionType "max" and keeps
// reading "max" in `caam status`, `caam ls`, and --json output. Scoring
// ranks plans through health.PlanTierOf rather than by spelling.
func normalizePlanType(planType string) string {
	return strings.ToLower(strings.TrimSpace(planType))
}

func formatIdentityDisplay(id *identity.Identity) (string, string) {
	email := "unknown"
	plan := "unknown"
	if id == nil {
		return email, plan
	}

	// For Claude the email comes from the oauthAccount block of the profile's
	// .claude.json (the credentials file no longer carries it). A profile
	// snapshotted without that file has no email to show: "n/a" instead of
	// "unknown" marks that as expected, not an error.
	// See: docs/CLAUDE_AUTH_INVENTORY.md (CLAUDE-001, CLAUDE-002)
	if id.Provider == "claude" && strings.TrimSpace(id.Email) == "" {
		email = "n/a"
	} else if strings.TrimSpace(id.Email) != "" {
		email = id.Email
	}

	if strings.TrimSpace(id.PlanType) != "" {
		formatted := health.FormatPlanType(id.PlanType)
		if formatted != "" {
			plan = formatted
		}
	}
	return email, plan
}

// formatOrganizationDisplay includes Claude's stable organization ID because
// one account can belong to multiple organizations, including organizations
// that share a display name. Neither the email nor the name identifies a grant.
func formatOrganizationDisplay(id *identity.Identity) string {
	if id == nil {
		return "unknown"
	}
	name := strings.TrimSpace(id.Organization)
	orgID := strings.TrimSpace(id.OrganizationID)
	verification := ""
	if !id.Verified {
		verification = " [unverified]"
	}
	if name != "" && orgID != "" {
		return fmt.Sprintf("%s (%s)%s", name, orgID, verification)
	}
	if orgID != "" {
		return orgID + verification
	}
	if name != "" {
		return name + " (ID unknown)" + verification
	}
	return "unknown"
}

// getCooldownString returns a formatted string showing cooldown remaining time.
// Returns empty string if no active cooldown or if db is unavailable.
func getCooldownString(provider, profile string, opts health.FormatOptions) string {
	db, err := getDB()
	if err != nil {
		return ""
	}

	now := time.Now()
	cooldown, err := rotation.ActiveProfileCooldown(db, vault, provider, profile, now)
	if err != nil || cooldown == nil {
		return ""
	}

	remaining := cooldown.CooldownUntil.Sub(now)
	if remaining <= 0 {
		return ""
	}

	// Format remaining time
	var timeStr string
	if remaining >= time.Hour {
		hours := int(remaining.Hours())
		mins := int(remaining.Minutes()) % 60
		timeStr = fmt.Sprintf("%dh %dm", hours, mins)
	} else {
		mins := int(remaining.Minutes())
		if mins < 1 {
			timeStr = "<1m"
		} else {
			timeStr = fmt.Sprintf("%dm", mins)
		}
	}

	// Format with color based on remaining time
	var cooldownStr string
	if opts.NoColor {
		cooldownStr = fmt.Sprintf("(cooldown: %s remaining)", timeStr)
	} else if remaining >= time.Hour {
		// Red for > 1hr
		cooldownStr = fmt.Sprintf("\033[31m(cooldown: %s remaining)\033[0m", timeStr)
	} else if remaining >= 30*time.Minute {
		// Yellow for 30min - 1hr
		cooldownStr = fmt.Sprintf("\033[33m(cooldown: %s remaining)\033[0m", timeStr)
	} else {
		// Green for < 30min (almost done)
		cooldownStr = fmt.Sprintf("\033[32m(cooldown: %s remaining)\033[0m", timeStr)
	}

	return cooldownStr
}

// checkAllProfilesCooldown checks if all profiles for a tool are in cooldown.
// Returns: allInCooldown (true if all profiles have active cooldowns),
// shortestRemaining (duration until first profile is available),
// bestProfile (name of the profile that will be available soonest).
func checkAllProfilesCooldown(tool string) (bool, time.Duration, string) {
	profiles, err := vault.ListCandidates(tool)
	if err != nil || len(profiles) == 0 {
		return false, 0, ""
	}

	db, err := getDB()
	if err != nil {
		return false, 0, ""
	}

	now := time.Now()
	var shortestRemaining time.Duration
	var bestProfile string

	for _, profile := range profiles {
		cooldown, err := rotation.ActiveProfileCooldown(db, vault, tool, profile, now)
		if err != nil || cooldown == nil {
			// This profile is NOT in cooldown
			return false, 0, ""
		}

		remaining := cooldown.CooldownUntil.Sub(now)
		if remaining <= 0 {
			// Cooldown expired, not in cooldown
			return false, 0, ""
		}

		if shortestRemaining == 0 || remaining < shortestRemaining {
			shortestRemaining = remaining
			bestProfile = profile
		}
	}

	// If we reach here, all profiles are in cooldown (no early returns occurred)
	return true, shortestRemaining, bestProfile
}

// formatAllCooldownWarning formats the "all profiles in cooldown" warning.
func formatAllCooldownWarning(tool string, remaining time.Duration, nextProfile string, opts health.FormatOptions) string {
	var timeStr string
	if remaining >= time.Hour {
		hours := int(remaining.Hours())
		mins := int(remaining.Minutes()) % 60
		timeStr = fmt.Sprintf("%dh %dm", hours, mins)
	} else {
		mins := int(remaining.Minutes())
		if mins < 1 {
			timeStr = "<1m"
		} else {
			timeStr = fmt.Sprintf("%dm", mins)
		}
	}

	if opts.NoColor {
		return fmt.Sprintf("%s: ⚠️  ALL profiles in cooldown (next available: %s in %s)", tool, nextProfile, timeStr)
	}
	// Yellow warning
	return fmt.Sprintf("\033[33m%s: ⚠️  ALL profiles in cooldown (next available: %s in %s)\033[0m", tool, nextProfile, timeStr)
}

// truncateDescription truncates a description to maxLen characters, adding "..." if truncated.
func truncateDescription(desc string, maxLen int) string {
	if desc == "" {
		return ""
	}
	if len(desc) <= maxLen {
		return desc
	}
	if maxLen <= 3 {
		return desc[:maxLen]
	}
	return desc[:maxLen-3] + "..."
}

func init() {
	// Cobra wires `--version` / `-v` automatically once rootCmd.Version
	// is set. Override the default template (which prefixes with the
	// command name and produces "caam caam 0.1.x ...") so `caam --version`
	// emits exactly the same string as the legacy `caam version`
	// subcommand. Common probes (`<tool> --version`) need this — see
	// ntm's `deps -v` health check.
	rootCmd.SetVersionTemplate("{{.Version}}\n")

	// Core commands (auth file swapping - PRIMARY)
	rootCmd.AddCommand(versionCmd)
	rootCmd.AddCommand(backupCmd)
	rootCmd.AddCommand(activateCmd)
	rootCmd.AddCommand(exportCmd)
	rootCmd.AddCommand(importCmd)
	rootCmd.AddCommand(statusCmd)
	rootCmd.AddCommand(lsCmd)
	rootCmd.AddCommand(deleteCmd)
	rootCmd.AddCommand(pathsCmd)
	pathsCmd.Flags().Bool("json", false, "output as JSON")
	rootCmd.AddCommand(clearCmd)

	// Profile isolation commands
	rootCmd.AddCommand(profileCmd)
	rootCmd.AddCommand(loginCmd)
	rootCmd.AddCommand(execCmd)
}

// versionCmd prints version information.
var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print version information",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Println(version.Info())
	},
}

// =============================================================================
// AUTH FILE SWAPPING COMMANDS (PRIMARY USE CASE)
// =============================================================================

// backupOutput is the JSON output structure for backup command.
type backupOutput struct {
	Success  bool     `json:"success"`
	Tool     string   `json:"tool"`
	Profile  string   `json:"profile"`
	Path     string   `json:"path"`
	Warnings []string `json:"warnings,omitempty"`
	Error    string   `json:"error,omitempty"`
}

const claudeBackupIdentityWarning = "Claude account and organization could not be verified; unverified account labels were omitted."

// Reporting a backup never initiates verification. An opaque OAuth grant can
// be preserved offline, but its unverified labels must not look authoritative.
func claudeBackupIdentityWarnings(profileDir string) []string {
	path := filepath.Join(profileDir, ".credentials.json")
	credential, err := os.ReadFile(path)
	if err != nil {
		return nil // API-key/helper profiles need no OAuth identity endpoint.
	}
	if _, err := identity.ClaudeCredentialFingerprint(credential); err != nil {
		return nil
	}
	binding, err := identity.ReadClaudeIdentityBindingForCredentials(path, credential)
	if err == nil && binding != nil {
		return nil
	}
	return []string{claudeBackupIdentityWarning}
}

// backupCmd saves current auth files to the vault.
var backupCmd = &cobra.Command{
	Use:   "backup <tool> <profile-name>",
	Short: "Backup current auth to vault",
	Long: `Saves the current auth files for a tool to the vault with the given profile name.

Use this after logging in to an account through the tool's normal login flow:
  1. Run: codex login (or claude with /login, or gemini)
  2. Run: caam backup codex my-gptpro-account-1

The auth files are copied to $CAAM_HOME/data/vault/<tool>/<profile>/ (if CAAM_HOME is set)
or ~/.local/share/caam/vault/<tool>/<profile>/

Examples:
  caam backup codex work-account
  caam backup claude personal-max
  caam backup gemini team-ultra
  caam backup codex work --json`,
	Args: cobra.ExactArgs(2),
	RunE: runBackup,
}

func init() {
	backupCmd.Flags().Bool("json", false, "output as JSON")
}

func runBackup(cmd *cobra.Command, args []string) error {
	tool := strings.ToLower(args[0])
	profileName := args[1]
	jsonOutput, _ := cmd.Flags().GetBool("json")

	output := backupOutput{
		Tool:    tool,
		Profile: profileName,
	}

	emitJSONError := func(err error) error {
		if jsonOutput {
			output.Success = false
			output.Error = err.Error()
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			_ = enc.Encode(output)
			// Keep the JSON error payload on stdout but exit non-zero so callers
			// branching on exit status see the failure (README agent contract).
			// Silence the Cobra usage dump and duplicate stderr error for runtime
			// failures.
			cmd.SilenceUsage = true
			cmd.SilenceErrors = true
			return err
		}
		return err
	}

	getFileSet, ok := tools[tool]
	if !ok {
		return emitJSONError(fmt.Errorf("unknown tool: %s (supported: %s)", tool, supportedToolsList()))
	}

	fileSet := getFileSet()

	// Check if auth files exist
	if !authfile.HasAuthFiles(fileSet) {
		return emitJSONError(fmt.Errorf("no auth files found for %s - login first using the tool's login command", tool))
	}

	// Backup to vault
	if err := vault.Backup(fileSet, profileName); err != nil {
		return emitJSONError(fmt.Errorf("backup failed: %w", err))
	}

	output.Success = true
	output.Path = vault.ProfilePath(tool, profileName)
	if tool == "claude" {
		output.Warnings = claudeBackupIdentityWarnings(output.Path)
	}
	if err := caamsync.QueuePublishedProfile(cmd.Context(), vault.BasePath(), tool, profileName, "backup"); err != nil {
		output.Warnings = append(output.Warnings, "Backup saved, but automatic sync could not be queued: "+err.Error())
	}

	if jsonOutput {
		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetIndent("", "  ")
		return enc.Encode(output)
	}

	fmt.Printf("Backed up %s auth to profile '%s'\n", tool, profileName)
	fmt.Printf("  Vault: %s\n", output.Path)
	for _, warning := range output.Warnings {
		fmt.Fprintln(cmd.ErrOrStderr(), "Warning:", warning)
	}
	return nil
}

// statusOutput is the JSON output structure for status command.
type statusOutput struct {
	Tools           []statusTool `json:"tools"`
	Warnings        []string     `json:"warnings,omitempty"`
	Recommendations []string     `json:"recommendations,omitempty"`
}

type statusTool struct {
	Tool             string                     `json:"tool"`
	LoggedIn         bool                       `json:"logged_in"`
	ActiveProfile    string                     `json:"active_profile,omitempty"`
	MatchBasis       string                     `json:"match_basis,omitempty"`
	MatchingProfiles []string                   `json:"matching_profiles,omitempty"`
	Activation       *authfile.ActivationStatus `json:"activation,omitempty"`
	// SavedProfiles is the number of vault profiles saved for this tool. It is
	// populated when the tool is logged in but the live auth matches no saved
	// profile, so JSON consumers can reconcile `status` with `ls` (issue #20).
	SavedProfiles int                `json:"saved_profiles,omitempty"`
	Error         string             `json:"error,omitempty"`
	Health        *statusHealth      `json:"health,omitempty"`
	Identity      *identity.Identity `json:"identity,omitempty"`
}

type statusHealth struct {
	Status            string `json:"status"`
	Reason            string `json:"reason,omitempty"`
	ExpiresAt         string `json:"expires_at,omitempty"`
	ErrorCount        int    `json:"error_count"`
	CooldownRemaining string `json:"cooldown_remaining,omitempty"`

	// The three-signal credential contract (issue #102); see lsHealth.
	health.Signals

	// Provider verification (issue #108); see lsHealth.
	health.VerificationInfo
}

func buildStatusHealth(ph *health.ProfileHealth) *statusHealth {
	if ph == nil {
		return nil
	}
	result := &statusHealth{
		Status:           health.CalculateStatus(ph).String(),
		ErrorCount:       ph.ErrorCount1h,
		Signals:          health.CredentialSignals(ph, health.DefaultHealthConfig()),
		VerificationInfo: health.VerificationFor(ph),
	}
	if !ph.TokenExpiresAt.IsZero() {
		result.ExpiresAt = ph.TokenExpiresAt.Format(time.RFC3339)
	}
	if reasons := health.StatusReasons(ph); len(reasons) > 0 {
		result.Reason = strings.Join(reasons, ", ")
	}
	return result
}

// statusCmd shows which profile is currently active.
var statusCmd = &cobra.Command{
	Use:   "status [tool]",
	Short: "Show active profiles with health status",
	Long: `Shows which vault profile (if any) matches the current auth state for each tool,
along with health status indicators and recommendations.

Examples:
  caam status           # Show all tools
  caam status claude    # Show just Claude
  caam status --no-color  # Without colors
  caam status --json      # Output as JSON`,
	Args: cobra.MaximumNArgs(1),
	RunE: runStatus,
}

func init() {
	statusCmd.Flags().Bool("no-color", false, "disable colored output")
	statusCmd.Flags().Bool("json", false, "output as JSON")
}

func runStatus(cmd *cobra.Command, args []string) error {
	noColor, _ := cmd.Flags().GetBool("no-color")
	jsonOutput, _ := cmd.Flags().GetBool("json")
	formatOpts := health.FormatOptions{NoColor: noColor || !isTerminal()}

	toolsToCheck := []string{"codex", "claude", "gemini", "cursor", "agy"}
	if len(args) > 0 {
		tool := strings.ToLower(args[0])
		if _, ok := tools[tool]; !ok {
			return fmt.Errorf("unknown tool: %s", tool)
		}
		toolsToCheck = []string{tool}
	}

	var output statusOutput
	var warnings []string
	var recommendations []string

	if !jsonOutput {
		fmt.Println("Active Profiles")
		fmt.Println("───────────────────────────────────────────────────")
		fmt.Printf("%-10s  %-20s  %-24s  %-10s  %s\n", "TOOL", "PROFILE", "EMAIL", "PLAN", "STATUS")
	}

	for _, tool := range toolsToCheck {
		getFileSet := tools[tool]
		if getFileSet == nil {
			continue
		}
		fileSet := getFileSet()
		if tool == "agy" {
			st, accountWarnings, accountRecommendations := observeAgyStatus(fileSet)
			warnings = append(warnings, accountWarnings...)
			recommendations = append(recommendations, accountRecommendations...)
			if jsonOutput {
				output.Tools = append(output.Tools, st)
			} else {
				printAgyStatus(cmd.OutOrStdout(), st)
			}
			continue
		}
		hasAuth := authfile.HasAuthFiles(fileSet)

		if !hasAuth {
			if jsonOutput {
				output.Tools = append(output.Tools, statusTool{
					Tool:     tool,
					LoggedIn: false,
				})
			} else {
				fmt.Printf("%-10s  (not logged in)\n", tool)
			}
			continue
		}

		activeProfile, err := vault.ActiveProfile(fileSet)
		if err != nil {
			if jsonOutput {
				output.Tools = append(output.Tools, statusTool{
					Tool:     tool,
					LoggedIn: true,
					Error:    err.Error(),
				})
			} else {
				fmt.Printf("%-10s  (error: %v)\n", tool, err)
			}
			continue
		}

		if activeProfile == "" {
			// Live auth exists but doesn't match any saved vault profile.
			// Cross-reference the same saved-profile source `caam ls` uses so the
			// two commands agree: `status` saying "no matching profile" while
			// `ls` lists saved profiles for the tool is confusing (issue #20).
			savedProfiles, _ := vault.List(tool)
			savedCount := len(savedProfiles)
			var liveHealth *health.ProfileHealth
			if tool == "cursor" {
				// A live browser session can expire even before it has a saved
				// profile. Report its own deadline without borrowing a vault name.
				liveHealth = &health.ProfileHealth{}
				applyLiveExpiry(tool, liveHealth)
				liveStatus := health.CalculateStatus(liveHealth)
				if liveStatus == health.StatusWarning || liveStatus == health.StatusCritical {
					warnings = append(warnings, "cursor (live): "+health.FormatStatusWithReason(liveStatus, liveHealth, health.FormatOptions{NoColor: true}))
				}
				if rec := health.FormatRecommendation(tool, "", liveHealth); rec != "" {
					recommendations = append(recommendations, rec)
				}
			}
			if jsonOutput {
				output.Tools = append(output.Tools, statusTool{
					Tool:          tool,
					LoggedIn:      true,
					SavedProfiles: savedCount,
					Health:        buildStatusHealth(liveHealth),
				})
			} else {
				if savedCount > 0 {
					noun := "profiles"
					if savedCount == 1 {
						noun = "profile"
					}
					fmt.Printf("%-10s  (logged in; live auth matches no saved profile — %d saved %s available, see `caam ls %s`)\n", tool, savedCount, noun, tool)
				} else {
					fmt.Printf("%-10s  (logged in, no matching profile; none saved — save one with `caam add %s <name>`)\n", tool, tool)
				}
				if liveHealth != nil {
					fmt.Printf("  Live login: %s\n", health.FormatStatusWithReason(health.CalculateStatus(liveHealth), liveHealth, formatOpts))
				}
			}
			continue
		}

		// Get health and identity info. The active profile IS the live auth,
		// so its live expiry supersedes any stale vault snapshot (PR #82).
		ph, id := getProfileHealthWithIdentity(tool, activeProfile)
		applyLiveExpiry(tool, ph)
		status := health.CalculateStatus(ph)

		if jsonOutput {
			st := statusTool{
				Tool:          tool,
				LoggedIn:      true,
				ActiveProfile: activeProfile,
				Identity:      id,
				Health:        buildStatusHealth(ph),
			}
			// Get cooldown info
			cooldownStr := getCooldownString(tool, activeProfile, health.FormatOptions{NoColor: true})
			if cooldownStr != "" {
				st.Health.CooldownRemaining = cooldownStr
			}
			output.Tools = append(output.Tools, st)
		} else {
			healthStr := health.FormatStatusWithReason(status, ph, formatOpts)
			email, plan := formatIdentityDisplay(id)

			// Check for active cooldown and append remaining time
			cooldownStr := getCooldownString(tool, activeProfile, formatOpts)
			if cooldownStr != "" {
				healthStr = healthStr + " " + cooldownStr
			}

			fmt.Printf("%-10s  %-20s  %-24s  %-10s  %s\n", tool, activeProfile, email, plan, healthStr)
		}

		// Collect warnings
		if status == health.StatusWarning || status == health.StatusCritical {
			detailedStatus := health.FormatStatusWithReason(status, ph, health.FormatOptions{NoColor: true})
			warnings = append(warnings, fmt.Sprintf("%s/%s: %s", tool, activeProfile, detailedStatus))
		}

		// Collect recommendations
		rec := health.FormatRecommendation(tool, activeProfile, ph)
		if rec != "" {
			recommendations = append(recommendations, rec)
		}

		// Check if ALL profiles for this tool are in cooldown
		allCooldown, nextAvail, nextProfile := checkAllProfilesCooldown(tool)
		if allCooldown {
			warning := formatAllCooldownWarning(tool, nextAvail, nextProfile, health.FormatOptions{NoColor: true})
			warnings = append(warnings, warning)
		}
	}

	if jsonOutput {
		output.Warnings = warnings
		output.Recommendations = recommendations
		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetIndent("", "  ")
		return enc.Encode(output)
	}

	// Show warnings
	if len(warnings) > 0 {
		fmt.Println()
		fmt.Println("Warnings")
		fmt.Println("───────────────────────────────────────────────────")
		for _, w := range warnings {
			fmt.Printf("  %s\n", w)
		}
	}

	// Show recommendations
	if len(recommendations) > 0 {
		fmt.Println()
		fmt.Println("Recommendations")
		fmt.Println("───────────────────────────────────────────────────")
		for _, r := range recommendations {
			for _, line := range strings.Split(r, "\n") {
				fmt.Printf("  • %s\n", line)
			}
		}
	}

	return nil
}

func observeAgyStatus(fileSet authfile.AuthFileSet) (statusTool, []string, []string) {
	st := statusTool{Tool: "agy"}
	var warnings, recommendations []string
	observed, err := vault.ObserveAgyAuth(fileSet)
	st.LoggedIn, st.ActiveProfile = observed.LoggedIn, observed.ActiveProfile
	st.MatchBasis, st.MatchingProfiles = observed.MatchBasis, observed.MatchingProfiles
	st.Identity, st.Activation = observed.Identity, observed.Activation
	if observed.ActivationError != "" {
		warnings = append(warnings, "agy: cannot read the last activated account: "+observed.ActivationError)
	}
	if err != nil {
		st.Error = err.Error()
		return st, warnings, recommendations
	}
	if st.Activation != nil {
		switch st.Activation.State {
		case "drifted":
			warnings = append(warnings, fmt.Sprintf("agy: live authentication differs from the account last activated as %q; a running CLI may retain another login", st.Activation.Profile))
			recommendations = append(recommendations, "Select the intended account with caam activate agy, then restart agy and check its account.")
		case "missing":
			warnings = append(warnings, fmt.Sprintf("agy: no live credential remains for the account last activated as %q", st.Activation.Profile))
		case "unknown":
			warnings = append(warnings, fmt.Sprintf("agy: last activated %q; changed credential bytes have no comparable account identity, so activation cannot be confirmed", st.Activation.Profile))
		}
	}
	if !st.LoggedIn {
		return st, warnings, recommendations
	}
	if st.ActiveProfile == "" {
		profiles, _ := vault.List("agy")
		st.SavedProfiles = len(profiles)
	}
	if len(st.MatchingProfiles) > 0 {
		warnings = append(warnings, "agy: live authentication matches multiple saved labels: "+strings.Join(st.MatchingProfiles, ", "))
	}
	ph := &health.ProfileHealth{}
	if st.ActiveProfile != "" && healthStore != nil {
		if stored, err := healthStore.GetProfile("agy", st.ActiveProfile); err == nil && stored != nil {
			ph = stored
		}
	}
	// Status uses exactly the native generation used for attribution, including
	// a keychain-only credential. It neither mirrors it nor reads an unrelated
	// same-named isolated profile to obtain an expiry.
	applyExpiryInfo(ph, &health.ExpiryInfo{})
	if expiry, err := health.ParseAgyToken(observed.Credential()); err == nil && expiry != nil {
		applyExpiryInfo(ph, expiry)
	}
	if st.ActiveProfile != "" {
		database, err := caamdb.OpenReadOnlyAt(caamdb.DefaultPath())
		if err == nil {
			defer database.Close()
			cooldown, err := rotation.ActiveProfileCooldown(database, vault, "agy", st.ActiveProfile, time.Now())
			if err == nil {
				err = database.CheckReadOnlyView()
			}
			if err != nil {
				warnings = append(warnings, "agy: cannot read account cooldown: "+err.Error())
			} else if cooldown != nil {
				ph.RateLimitedUntil = cooldown.CooldownUntil
			}
		} else if !os.IsNotExist(err) {
			warnings = append(warnings, "agy: cannot read account cooldown: "+err.Error())
		}
	}
	st.Health = buildStatusHealth(ph)
	if remaining := time.Until(ph.RateLimitedUntil); remaining > 0 {
		st.Health.CooldownRemaining = formatDurationShort(remaining)
	}
	if status := health.CalculateStatus(ph); status == health.StatusWarning || status == health.StatusCritical {
		warnings = append(warnings, "agy: "+health.FormatStatusWithReason(status, ph, health.FormatOptions{NoColor: true}))
	}
	if rec := health.FormatRecommendation("agy", st.ActiveProfile, ph); rec != "" {
		recommendations = append(recommendations, rec)
	}
	return st, warnings, recommendations
}

func printAgyStatus(w io.Writer, st statusTool) {
	if st.Error != "" {
		fmt.Fprintf(w, "%-10s  (error: %s)\n", st.Tool, st.Error)
	} else if !st.LoggedIn {
		fmt.Fprintf(w, "%-10s  (not logged in)\n", st.Tool)
	} else {
		name := st.ActiveProfile
		if name == "" {
			name = "(unmatched live auth)"
			if len(st.MatchingProfiles) > 0 {
				name = "(ambiguous profile)"
			}
		}
		email, plan := formatIdentityDisplay(st.Identity)
		status := st.Health.Status
		if st.Health.Reason != "" {
			status += ": " + st.Health.Reason
		}
		if st.Health.CooldownRemaining != "" {
			status += " (cooldown: " + st.Health.CooldownRemaining + " remaining)"
		}
		fmt.Fprintf(w, "%-10s  %-20s  %-24s  %-10s  %s\n", st.Tool, name, email, plan, status)
		if st.MatchBasis == "identity" {
			fmt.Fprintln(w, "  Matched by the account identity in the native credential.")
		}
		if st.ActiveProfile == "" {
			fmt.Fprintf(w, "  %d saved profiles available; inspect them with caam ls agy.\n", st.SavedProfiles)
		}
	}
	if st.Activation != nil {
		fmt.Fprintf(w, "  Last activated: %s (%s); observed native authentication only.\n", st.Activation.Profile, st.Activation.State)
	}
}

// lsOutput is the JSON output structure for ls command.
type lsOutput struct {
	Profiles []lsProfile `json:"profiles"`
	Count    int         `json:"count"`
	Warnings []string    `json:"warnings,omitempty"`

	// IsolatedOnly lists isolated profiles (caam profile add) that have no
	// vault profile of the same name, so they are not rows above. They run
	// with caam exec, not caam activate (issue #110).
	IsolatedOnly []lsIsolatedProfile `json:"isolated_only,omitempty"`
}

// Profile types. A vault profile is a saved set of auth files that caam
// activate swaps into place; an isolated profile is a separate home directory
// that caam exec runs a tool inside. One name can be both.
const (
	profileTypeVault    = "vault"
	profileTypeIsolated = "isolated"
)

type lsProfile struct {
	Tool string `json:"tool"`
	Name string `json:"name"`
	// Type is always "vault": every row is a vault profile.
	Type string `json:"type"`
	// Isolated reports that an isolated profile with the same name also
	// exists, so caam exec <tool> <name> works too.
	Isolated bool               `json:"isolated"`
	Active   bool               `json:"active"`
	System   bool               `json:"system"`
	Health   lsHealth           `json:"health"`
	Identity *identity.Identity `json:"identity,omitempty"`
	// Description and Tags are the user's labels for the profile.
	Description string   `json:"description,omitempty"`
	Tags        []string `json:"tags,omitempty"`
}

// lsLabels returns a profile's description and tags (empty when unlabeled).
func lsLabels(tool, name string) (string, []string) {
	labels, err := loadProfileLabels(tool, name)
	if err != nil {
		return "", nil
	}
	return labels.Description, labels.Tags
}

// lsLabelLine renders the labels shown under a profile row ("" when none).
func lsLabelLine(description string, tags []string) string {
	var parts []string
	if description != "" {
		parts = append(parts, truncateDescription(description, 60))
	}
	if len(tags) > 0 {
		parts = append(parts, "["+strings.Join(tags, ", ")+"]")
	}
	return strings.Join(parts, "  ")
}

type lsIsolatedProfile struct {
	Tool string `json:"tool"`
	Name string `json:"name"`
	Type string `json:"type"`
}

type lsHealth struct {
	Status     string `json:"status"`
	ExpiresAt  string `json:"expires_at,omitempty"`
	ErrorCount int    `json:"error_count"`

	// The three-signal credential contract (issue #102). Status stays the
	// human-facing composite verdict; controllers should route on
	// launch_usable and schedulers on refresh_due. A null field means caam
	// found no evidence either way and is not guessing.
	health.Signals

	// Provider verification (issue #108): whether the provider itself has
	// answered for the credential now on disk, when it last accepted it, and
	// any outstanding rejection. Expiry alone is not a liveness claim.
	health.VerificationInfo
}

// lsCmd lists all stored profiles.
var lsCmd = &cobra.Command{
	Use:     "ls [tool]",
	Aliases: []string{"list"},
	Short:   "List saved profiles",
	Long: `Lists all profiles stored in the vault with health status.

The TYPE column says how a profile can be used. "vault" profiles are switched
in place with 'caam activate'. "vault+iso" means an isolated profile of the
same name also exists, so 'caam exec' works for it too. Isolated profiles with
no vault counterpart are listed after the table; 'caam profile ls' shows them
in detail.

Claude profiles also show the organization name and stable organization ID,
so personal and Team subscriptions sharing an email remain distinguishable.
An [unverified] label comes from local metadata that has not been checked
against the saved credential; listing profiles does not contact the provider.

Examples:
  caam ls              # List all profiles
  caam ls claude       # List just Claude profiles
  caam ls --tag work   # List profiles with 'work' tag
  caam ls --no-color   # Without colors (for piping)
  caam ls --json       # Output as JSON`,
	Args: cobra.MaximumNArgs(1),
	RunE: runLs,
}

func init() {
	lsCmd.Flags().Bool("no-color", false, "disable colored output")
	lsCmd.Flags().Bool("json", false, "output as JSON")
	lsCmd.Flags().String("tag", "", "filter profiles by tag")
}

func runLs(cmd *cobra.Command, args []string) error {
	noColor, _ := cmd.Flags().GetBool("no-color")
	jsonOutput, _ := cmd.Flags().GetBool("json")
	tagFilter, _ := cmd.Flags().GetString("tag")
	formatOpts := health.FormatOptions{NoColor: noColor || !isTerminal()}

	// Helper to check if a profile has the specified tag. Vault profiles keep
	// tags in the vault; isolated profiles in the profile store.
	hasTag := func(tool, profileName string) bool {
		if tagFilter == "" {
			return true // No filter, include all
		}
		for _, t := range vaultProfileTags(tool, profileName) {
			if profile.NormalizeTag(t) == profile.NormalizeTag(tagFilter) {
				return true
			}
		}
		if profileStore == nil {
			return false // No profile store, can't check tags
		}
		prof, err := profileStore.Load(tool, profileName)
		if err != nil {
			return false // Profile not in store, no tags
		}
		return prof.HasTag(tagFilter)
	}

	// Collect profiles for JSON output
	var output lsOutput
	recordSelectionError := func(tool string, err error) {
		if tool != "claude" || err == nil {
			return
		}
		// Do not echo keychain/transport diagnostics. Listing remains useful
		// when native authentication changes, but it must explain why no
		// active marker can be assigned safely.
		warning := "Claude credentials or identity changed or could not be read consistently; no profile was marked active. Retry after Claude finishes updating its authentication files."
		if errors.Is(err, authfile.ErrInvalidCredentials) {
			warning = "Claude credentials have conflicting or invalid verified identity bindings; no profile was marked active. Run caam verify identity claude <profile> --online for the affected profiles."
		}
		output.Warnings = append(output.Warnings, warning)
		if !jsonOutput {
			fmt.Fprintln(cmd.ErrOrStderr(), "Warning:", warning)
		}
	}

	// Every row is a vault profile; note which also exist as isolated
	// profiles, and collect the isolated ones with no vault row (issue #110).
	isolated := isolatedProfileNames()

	if len(args) > 0 {
		tool := strings.ToLower(args[0])
		if _, ok := tools[tool]; !ok {
			return fmt.Errorf("unknown tool: %s", tool)
		}

		profiles, err := vault.List(tool)
		if err != nil {
			return err
		}
		output.IsolatedOnly = isolatedOnlyProfiles(isolated, map[string][]string{tool: profiles}, tool, hasTag)

		// Filter by tag if specified
		if tagFilter != "" {
			var filtered []string
			for _, p := range profiles {
				if hasTag(tool, p) {
					filtered = append(filtered, p)
				}
			}
			profiles = filtered
		}

		if len(profiles) == 0 {
			if jsonOutput {
				output.Profiles = []lsProfile{}
				output.Count = 0
				return encodeLsJSON(cmd, output)
			}
			fmt.Printf("No profiles saved for %s\n", tool)
			printIsolatedOnly(output.IsolatedOnly)
			return nil
		}

		if !jsonOutput {
			organizationColumn := ""
			if tool == "claude" {
				organizationColumn = fmt.Sprintf("  %-30s", "ORGANIZATION")
			}
			fmt.Printf("%-22s  %-9s  %-24s%s  %-10s  %s\n", "PROFILE", "TYPE", "EMAIL", organizationColumn, "PLAN", "STATUS")
		}

		// Check which is active
		fileSet := tools[tool]()
		activeProfile, selectionErr := vault.ActiveProfile(fileSet)
		recordSelectionError(tool, selectionErr)

		for _, p := range profiles {
			ph, id := getProfileHealthWithIdentity(tool, p)
			if p == activeProfile {
				applyLiveExpiry(tool, ph)
			}
			status := health.CalculateStatus(ph)
			description, tags := lsLabels(tool, p)

			if jsonOutput {
				lp := lsProfile{
					Tool:     tool,
					Name:     p,
					Type:     profileTypeVault,
					Isolated: isolated[tool][p],
					Active:   p == activeProfile,
					System:   authfile.IsSystemProfile(p),
					Health: lsHealth{
						Status:           status.String(),
						ErrorCount:       ph.ErrorCount1h,
						Signals:          health.CredentialSignals(ph, health.DefaultHealthConfig()),
						VerificationInfo: health.VerificationFor(ph),
					},
					Identity:    id,
					Description: description,
					Tags:        tags,
				}
				if !ph.TokenExpiresAt.IsZero() {
					lp.Health.ExpiresAt = ph.TokenExpiresAt.Format(time.RFC3339)
				}
				output.Profiles = append(output.Profiles, lp)
			} else {
				marker := "  "
				if p == activeProfile {
					marker = "● "
				}

				displayName := p
				if authfile.IsSystemProfile(p) {
					displayName = fmt.Sprintf("%s [system]", p)
				}

				email, plan := formatIdentityDisplay(id)
				healthStr := health.FormatHealthStatus(status, ph, formatOpts)
				organizationColumn := ""
				if tool == "claude" {
					organizationColumn = fmt.Sprintf("  %-30s", formatOrganizationDisplay(id))
				}
				fmt.Printf("%s%-20s  %-9s  %-24s%s  %-10s  %s\n", marker, displayName, lsTypeLabel(isolated[tool][p]), email, organizationColumn, plan, healthStr)
				if line := lsLabelLine(description, tags); line != "" {
					fmt.Printf("    %s\n", line)
				}
			}
		}

		if jsonOutput {
			output.Count = len(output.Profiles)
			return encodeLsJSON(cmd, output)
		}
		printIsolatedOnly(output.IsolatedOnly)
		return nil
	}

	// List all
	allProfiles, err := vault.ListAll()
	if err != nil {
		return err
	}
	output.IsolatedOnly = isolatedOnlyProfiles(isolated, allProfiles, "", hasTag)

	// Filter by tag if specified
	if tagFilter != "" {
		filtered := make(map[string][]string)
		for tool, profiles := range allProfiles {
			var matching []string
			for _, p := range profiles {
				if hasTag(tool, p) {
					matching = append(matching, p)
				}
			}
			if len(matching) > 0 {
				filtered[tool] = matching
			}
		}
		allProfiles = filtered
	}

	if len(allProfiles) == 0 {
		if jsonOutput {
			output.Profiles = []lsProfile{}
			output.Count = 0
			return encodeLsJSON(cmd, output)
		}
		if tagFilter != "" {
			fmt.Printf("No profiles with tag '%s'\n", tagFilter)
		} else {
			fmt.Println("No profiles saved yet.")
			fmt.Println("\nTo save your first profile:")
			fmt.Println("  1. Login using the tool's command (codex login, /login in claude)")
			fmt.Println("  2. Run: caam backup <tool> <profile-name>")
		}
		printIsolatedOnly(output.IsolatedOnly)
		return nil
	}

	for tool, profiles := range allProfiles {
		fileSet := tools[tool]()
		activeProfile, selectionErr := vault.ActiveProfile(fileSet)
		recordSelectionError(tool, selectionErr)

		if !jsonOutput {
			fmt.Printf("%s:\n", tool)
			organizationColumn := ""
			if tool == "claude" {
				organizationColumn = fmt.Sprintf("  %-30s", "ORGANIZATION")
			}
			fmt.Printf("  %-22s  %-9s  %-24s%s  %-10s  %s\n", "PROFILE", "TYPE", "EMAIL", organizationColumn, "PLAN", "STATUS")
		}

		for _, p := range profiles {
			ph, id := getProfileHealthWithIdentity(tool, p)
			if p == activeProfile {
				applyLiveExpiry(tool, ph)
			}
			status := health.CalculateStatus(ph)
			description, tags := lsLabels(tool, p)

			if jsonOutput {
				lp := lsProfile{
					Tool:     tool,
					Name:     p,
					Type:     profileTypeVault,
					Isolated: isolated[tool][p],
					Active:   p == activeProfile,
					System:   authfile.IsSystemProfile(p),
					Health: lsHealth{
						Status:           status.String(),
						ErrorCount:       ph.ErrorCount1h,
						Signals:          health.CredentialSignals(ph, health.DefaultHealthConfig()),
						VerificationInfo: health.VerificationFor(ph),
					},
					Identity:    id,
					Description: description,
					Tags:        tags,
				}
				if !ph.TokenExpiresAt.IsZero() {
					lp.Health.ExpiresAt = ph.TokenExpiresAt.Format(time.RFC3339)
				}
				output.Profiles = append(output.Profiles, lp)
			} else {
				marker := "  "
				if p == activeProfile {
					marker = "● "
				}

				displayName := p
				if authfile.IsSystemProfile(p) {
					displayName = fmt.Sprintf("%s [system]", p)
				}

				email, plan := formatIdentityDisplay(id)
				healthStr := health.FormatHealthStatus(status, ph, formatOpts)
				organizationColumn := ""
				if tool == "claude" {
					organizationColumn = fmt.Sprintf("  %-30s", formatOrganizationDisplay(id))
				}
				fmt.Printf("  %s%-20s  %-9s  %-24s%s  %-10s  %s\n", marker, displayName, lsTypeLabel(isolated[tool][p]), email, organizationColumn, plan, healthStr)
				if line := lsLabelLine(description, tags); line != "" {
					fmt.Printf("      %s\n", line)
				}
			}
		}
	}

	if jsonOutput {
		output.Count = len(output.Profiles)
		return encodeLsJSON(cmd, output)
	}

	printIsolatedOnly(output.IsolatedOnly)
	return nil
}

// isolatedProfileNames returns the isolated profiles in the profile store,
// keyed by tool then name. Nil when there is no profile store.
func isolatedProfileNames() map[string]map[string]bool {
	if profileStore == nil {
		return nil
	}
	all, err := profileStore.ListAll()
	if err != nil {
		return nil
	}
	out := make(map[string]map[string]bool, len(all))
	for tool, profs := range all {
		for _, p := range profs {
			if p == nil || p.Name == "" {
				continue
			}
			if out[tool] == nil {
				out[tool] = make(map[string]bool)
			}
			out[tool][p.Name] = true
		}
	}
	return out
}

// isolatedOnlyProfiles returns the isolated profiles that have no vault
// profile of the same name, sorted by tool then name. vaultProfiles is the
// unfiltered vault listing. onlyTool, when set, restricts the result to that
// tool; keep applies the --tag filter.
func isolatedOnlyProfiles(isolated map[string]map[string]bool, vaultProfiles map[string][]string, onlyTool string, keep func(tool, name string) bool) []lsIsolatedProfile {
	var out []lsIsolatedProfile
	for tool, names := range isolated {
		if onlyTool != "" && tool != onlyTool {
			continue
		}
		inVault := make(map[string]bool, len(vaultProfiles[tool]))
		for _, p := range vaultProfiles[tool] {
			inVault[p] = true
		}
		for name := range names {
			if inVault[name] || !keep(tool, name) {
				continue
			}
			out = append(out, lsIsolatedProfile{Tool: tool, Name: name, Type: profileTypeIsolated})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Tool != out[j].Tool {
			return out[i].Tool < out[j].Tool
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// lsTypeLabel is the TYPE column of caam ls.
func lsTypeLabel(alsoIsolated bool) string {
	if alsoIsolated {
		return "vault+iso"
	}
	return profileTypeVault
}

// printIsolatedOnly prints the isolated profiles that are not vault rows, so
// caam ls shows every profile and which command runs it.
func printIsolatedOnly(profiles []lsIsolatedProfile) {
	if len(profiles) == 0 {
		return
	}
	fmt.Println()
	fmt.Println("Isolated profiles (run with 'caam exec <tool> <profile>'; details: caam profile ls):")
	for _, p := range profiles {
		fmt.Printf("  %s/%s\n", p.Tool, p.Name)
	}
}

func encodeLsJSON(cmd *cobra.Command, output lsOutput) error {
	enc := json.NewEncoder(cmd.OutOrStdout())
	enc.SetIndent("", "  ")
	return enc.Encode(output)
}

// deleteCmd removes a profile from the vault.
var deleteCmd = &cobra.Command{
	Use:     "delete <tool> <profile-name>",
	Aliases: []string{"rm", "remove"},
	Short:   "Delete a saved profile",
	Long: `Removes a profile from the vault. This does not affect the current auth state.

Examples:
  caam delete claude old-account`,
	Args: cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		tool := strings.ToLower(args[0])
		profileName := args[1]

		if _, ok := tools[tool]; !ok {
			return fmt.Errorf("unknown tool: %s", tool)
		}

		force, _ := cmd.Flags().GetBool("force")
		if authfile.IsSystemProfile(profileName) && !force {
			return fmt.Errorf("refusing to delete system profile %s/%s without --force", tool, profileName)
		}
		if !force {
			fmt.Printf("Delete profile %s/%s? [y/N]: ", tool, profileName)
			var confirm string
			fmt.Scanln(&confirm)
			if strings.ToLower(confirm) != "y" {
				fmt.Println("Cancelled")
				return nil
			}
		}

		var err error
		if authfile.IsSystemProfile(profileName) {
			err = vault.DeleteForce(tool, profileName)
		} else {
			err = vault.Delete(tool, profileName)
		}
		if err != nil {
			return fmt.Errorf("delete failed: %w", err)
		}

		fmt.Printf("Deleted %s/%s\n", tool, profileName)
		return nil
	},
}

func init() {
	deleteCmd.Flags().Bool("force", false, "skip confirmation (required to delete system profiles starting with '_')")
}

// PathsFileRecord is a single auth-file path record for `paths --json`.
type PathsFileRecord struct {
	Path        string `json:"path"`
	Exists      bool   `json:"exists"`
	Required    bool   `json:"required"`
	Description string `json:"description"`
}

// PathsToolRecord groups auth-file records for one tool for `paths --json`.
type PathsToolRecord struct {
	Tool  string            `json:"tool"`
	Files []PathsFileRecord `json:"files"`
}

// pathsCmd shows auth file paths for each tool.
var pathsCmd = &cobra.Command{
	Use:   "paths [tool]",
	Short: "Show auth file paths",
	Long: `Shows where each tool stores its auth files.

Useful for understanding what caam is backing up and for manual troubleshooting.

Examples:
  caam paths           # Show all tools
  caam paths claude    # Show just Claude
  caam paths agy --json # Machine-readable records for one tool`,
	Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		jsonOutput, _ := cmd.Flags().GetBool("json")

		// Default to every supported auth-swap tool (not a stale subset) so the
		// discovery surface matches the tools map (issue #27).
		toolsToShow := supportedTools()
		if len(args) > 0 {
			tool := strings.ToLower(args[0])
			if _, ok := tools[tool]; !ok {
				return fmt.Errorf("unknown tool: %s (supported: %s)", tool, supportedToolsList())
			}
			toolsToShow = []string{tool}
		}

		if jsonOutput {
			records := make([]PathsToolRecord, 0, len(toolsToShow))
			for _, tool := range toolsToShow {
				fileSet := tools[tool]()
				rec := PathsToolRecord{Tool: tool, Files: make([]PathsFileRecord, 0, len(fileSet.Files))}
				for _, spec := range fileSet.Files {
					_, statErr := os.Stat(spec.Path)
					rec.Files = append(rec.Files, PathsFileRecord{
						Path:        spec.Path,
						Exists:      statErr == nil,
						Required:    spec.Required,
						Description: spec.Description,
					})
				}
				records = append(records, rec)
			}
			data, err := json.MarshalIndent(records, "", "  ")
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), string(data))
			return nil
		}

		for _, tool := range toolsToShow {
			fileSet := tools[tool]()
			fmt.Printf("%s:\n", tool)
			for _, spec := range fileSet.Files {
				exists := "missing"
				if _, err := os.Stat(spec.Path); err == nil {
					exists = "exists"
				}
				required := ""
				if spec.Required {
					required = " (required)"
				}
				fmt.Printf("  [%s] %s%s\n", exists, spec.Path, required)
				fmt.Printf("         %s\n", spec.Description)
			}
			if status, label, desc := toolKeychainPathStatus(tool); status != "" {
				fmt.Printf("  [%s] %s\n", status, label)
				fmt.Printf("         %s\n", desc)
			}
			fmt.Println()
		}

		return nil
	},
}

func toolKeychainPathStatus(tool string) (status, label, desc string) {
	if !keychain.Enabled() {
		return "", "", ""
	}
	switch tool {
	case "claude":
		if os.Getenv("CLAUDE_CONFIG_DIR") != "" {
			return "", "", ""
		}
		_, err := keychain.ReadClaude()
		switch {
		case err == nil:
			return "exists", fmt.Sprintf("macOS login keychain (service %q)", keychain.ClaudeService),
				"Claude Code OAuth token (authoritative on macOS; mirrored to ~/.claude/.credentials.json)"
		case errors.Is(err, keychain.ErrDenied):
			return "denied", fmt.Sprintf("macOS login keychain (service %q)", keychain.ClaudeService),
				"Keychain access denied; unlock login keychain or set CAAM_KEYCHAIN=0"
		}
	case "agy":
		if !keychain.AgyEnabled() {
			return "", "", ""
		}
		_, err := keychain.ReadAgy()
		account, _ := keychain.ActiveAgyAccount()
		switch {
		case err == nil:
			return "exists", fmt.Sprintf("macOS login keychain (service %q, account %q)", keychain.AgyService, account),
				"Antigravity CLI OAuth token (authoritative on macOS desktop; mirrored to antigravity-oauth-token)"
		case errors.Is(err, keychain.ErrDenied):
			return "denied", fmt.Sprintf("macOS login keychain (service %q, account %q)", keychain.AgyService, account),
				"Unlock the macOS login keychain for this session. For an existing file-backed login, set AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1 for both agy and caam."
		}
	}
	return "", "", ""
}

// clearCmd removes auth files (logout).
var clearCmd = &cobra.Command{
	Use:   "clear <tool>",
	Short: "Clear auth files (logout)",
	Long: `Removes the auth files for a tool, effectively logging out.

This is useful if you want to start fresh or test the login flow.
Consider backing up first: caam backup <tool> <name>

Examples:
  caam clear claude`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		tool := strings.ToLower(args[0])

		getFileSet, ok := tools[tool]
		if !ok {
			return fmt.Errorf("unknown tool: %s", tool)
		}

		fileSet := getFileSet()

		force, _ := cmd.Flags().GetBool("force")
		if !force {
			fmt.Printf("Clear auth for %s? This will log you out. [y/N]: ", tool)
			var confirm string
			fmt.Scanln(&confirm)
			if strings.ToLower(confirm) != "y" {
				fmt.Println("Cancelled")
				return nil
			}
		}

		if err := authfile.ClearAuthFiles(fileSet); err != nil {
			return fmt.Errorf("clear failed: %w", err)
		}

		fmt.Printf("Cleared auth for %s\n", tool)
		return nil
	},
}

func init() {
	clearCmd.Flags().Bool("force", false, "skip confirmation")
}

// =============================================================================
// PROFILE ISOLATION COMMANDS (ADVANCED)
// =============================================================================

// profileCmd is the parent command for profile management.
var profileCmd = &cobra.Command{
	Use:   "profile",
	Short: "Manage isolated profiles (advanced)",
	Long: `Manage isolated profile directories for running multiple sessions simultaneously.

Unlike the backup/activate commands which swap auth files in place, profiles
create fully isolated environments with their own HOME/CODEX_HOME directories.

This is useful when you need to:
  - Run multiple sessions with different accounts at the same time
  - Keep auth state completely separate between accounts
  - Test login flows without affecting your main account`,
}

func init() {
	profileCmd.AddCommand(profileAddCmd)
	profileCmd.AddCommand(profileLsCmd)
	profileCmd.AddCommand(profileDeleteCmd)
	profileCmd.AddCommand(profileStatusCmd)
	profileCmd.AddCommand(profileUnlockCmd)
}

var profileAddCmd = &cobra.Command{
	Use:   "add <tool> <name> [--auth-mode oauth|api-key]",
	Short: "Create a new isolated profile",
	Long: `Create a new isolated profile for running multiple sessions simultaneously.

Options:
  --auth-mode        Authentication mode (oauth, api-key)
  --description, -d  Free-form notes about this profile's purpose
  --browser          Browser command (chrome, firefox, or full path)
  --browser-profile  Browser profile name or directory

Examples:
  caam profile add codex work
  caam profile add claude personal -d "Personal consulting projects"
  caam profile add claude work --browser chrome --browser-profile "Profile 2"
  caam profile add gemini team --browser firefox --browser-profile "work-firefox"`,
	Args: cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		tool := strings.ToLower(args[0])
		name := args[1]

		prov, ok := registry.Get(tool)
		if !ok {
			return fmt.Errorf("unknown provider: %s", tool)
		}

		authMode, _ := cmd.Flags().GetString("auth-mode")
		if authMode == "" {
			authMode = "oauth"
		}

		// Create profile
		prof, err := profileStore.Create(tool, name, authMode)
		if err != nil {
			return fmt.Errorf("create profile: %w", err)
		}

		// Set description if provided
		description, _ := cmd.Flags().GetString("description")
		if description != "" {
			prof.Description = description
		}

		// Set browser configuration if provided
		browserCmd, _ := cmd.Flags().GetString("browser")
		browserProfile, _ := cmd.Flags().GetString("browser-profile")
		browserName, _ := cmd.Flags().GetString("browser-name")

		if browserCmd != "" {
			prof.BrowserCommand = browserCmd
		}
		if browserProfile != "" {
			prof.BrowserProfileDir = browserProfile
		}
		if browserName != "" {
			prof.BrowserProfileName = browserName
		}

		// Save updated profile with browser config
		if err := prof.Save(); err != nil {
			profileStore.Delete(tool, name)
			return fmt.Errorf("save profile: %w", err)
		}

		// Prepare profile directory structure
		ctx := context.Background()
		if err := prov.PrepareProfile(ctx, prof); err != nil {
			// Clean up on failure
			profileStore.Delete(tool, name)
			return fmt.Errorf("prepare profile: %w", err)
		}

		fmt.Printf("Created profile %s/%s\n", tool, name)
		fmt.Printf("  Path: %s\n", prof.BasePath)
		if prof.Description != "" {
			fmt.Printf("  Description: %s\n", prof.Description)
		}
		if prof.HasBrowserConfig() {
			fmt.Printf("  Browser: %s\n", prof.BrowserDisplayName())
		}
		fmt.Printf("\nNext steps:\n")
		fmt.Printf("  caam login %s %s    # Authenticate\n", tool, name)
		fmt.Printf("  caam exec %s %s     # Run with this profile\n", tool, name)
		return nil
	},
}

func init() {
	profileAddCmd.Flags().String("auth-mode", "oauth", "authentication mode (oauth, api-key)")
	profileAddCmd.Flags().StringP("description", "d", "", "free-form notes about this profile's purpose")
	profileAddCmd.Flags().String("browser", "", "browser command (chrome, firefox, or full path)")
	profileAddCmd.Flags().String("browser-profile", "", "browser profile name or directory")
	profileAddCmd.Flags().String("browser-name", "", "human-friendly name for browser profile")
}

var profileLsCmd = &cobra.Command{
	Use:     "ls [tool]",
	Aliases: []string{"list"},
	Short:   "List isolated profiles",
	Args:    cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if len(args) > 0 {
			tool := strings.ToLower(args[0])
			profiles, err := profileStore.List(tool)
			if err != nil {
				return err
			}

			if len(profiles) == 0 {
				fmt.Printf("No isolated profiles for %s\n", tool)
				return nil
			}

			for _, p := range profiles {
				status := ""
				if p.IsLocked() {
					status = " [locked]"
				}
				desc := truncateDescription(p.Description, 40)
				if desc != "" {
					fmt.Printf("  %s/%s%s  %s\n", p.Provider, p.Name, status, desc)
				} else {
					fmt.Printf("  %s/%s%s\n", p.Provider, p.Name, status)
				}
			}
			return nil
		}

		allProfiles, err := profileStore.ListAll()
		if err != nil {
			return err
		}

		if len(allProfiles) == 0 {
			fmt.Println("No isolated profiles.")
			fmt.Println("Use 'caam profile add <tool> <name>' to create one.")
			return nil
		}

		for tool, profiles := range allProfiles {
			fmt.Printf("%s:\n", tool)
			for _, p := range profiles {
				status := ""
				if p.IsLocked() {
					status = " [locked]"
				}
				desc := truncateDescription(p.Description, 40)
				if desc != "" {
					fmt.Printf("  %-20s%s  %s\n", p.Name, status, desc)
				} else {
					fmt.Printf("  %s%s\n", p.Name, status)
				}
			}
		}

		return nil
	},
}

var profileDeleteCmd = &cobra.Command{
	Use:     "delete <tool> <name>",
	Aliases: []string{"rm"},
	Short:   "Delete an isolated profile",
	Args:    cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		tool := strings.ToLower(args[0])
		name := args[1]

		force, _ := cmd.Flags().GetBool("force")
		if !force {
			fmt.Printf("Delete isolated profile %s/%s? [y/N]: ", tool, name)
			var confirm string
			fmt.Scanln(&confirm)
			if strings.ToLower(confirm) != "y" {
				fmt.Println("Cancelled")
				return nil
			}
		}

		if err := profileStore.Delete(tool, name); err != nil {
			return fmt.Errorf("delete profile: %w", err)
		}

		fmt.Printf("Deleted %s/%s\n", tool, name)
		return nil
	},
}

func init() {
	profileDeleteCmd.Flags().Bool("force", false, "skip confirmation")
}

var profileStatusCmd = &cobra.Command{
	Use:   "status <tool> <name>",
	Short: "Show profile status",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		tool := strings.ToLower(args[0])
		name := args[1]

		prov, ok := registry.Get(tool)
		if !ok {
			return fmt.Errorf("unknown provider: %s", tool)
		}

		prof, err := profileStore.Load(tool, name)
		if err != nil {
			return err
		}

		if tool == "opencode" && opencodeprovider.HasAccountDatabase(prof) {
			return openCodeProfileStatus(cmd, prof.Name)
		}
		ctx := context.Background()
		status, err := prov.Status(ctx, prof)
		if err != nil {
			return fmt.Errorf("get status: %w", err)
		}

		fmt.Printf("Profile: %s/%s\n", tool, name)
		fmt.Printf("  Path: %s\n", prof.BasePath)
		fmt.Printf("  Auth mode: %s\n", prof.AuthMode)
		fmt.Printf("  Logged in: %v\n", status.LoggedIn)
		fmt.Printf("  Locked: %v\n", status.HasLockFile)
		if status.ExpiresAt != "" {
			fmt.Printf("  Expires: %s\n", status.ExpiresAt)
			if tool == "cursor" && status.LoggedIn {
				if expiry, err := time.Parse(time.RFC3339, status.ExpiresAt); err == nil && time.Until(expiry) <= health.CursorReloginLead {
					fmt.Printf("  Action: Log in again with 'caam login cursor %s' before this session expires.\n", name)
				}
			}
		}
		if status.Error != "" {
			fmt.Printf("  Auth: %s\n", status.Error)
		}
		if prof.AccountLabel != "" {
			fmt.Printf("  Account: %s\n", prof.AccountLabel)
		}
		if prof.Description != "" {
			fmt.Printf("  Description: %s\n", prof.Description)
		}
		if prof.HasBrowserConfig() {
			fmt.Printf("  Browser: %s\n", prof.BrowserDisplayName())
		}

		return nil
	},
}

var profileUnlockCmd = &cobra.Command{
	Use:   "unlock <tool> <name>",
	Short: "Unlock a locked profile",
	Long: `Forcibly removes a lock file from a profile.

By default, this command will only unlock profiles where the locking process
is no longer running (stale locks from crashed processes).

Use --force to unlock even if the locking process appears to still be running.
WARNING: Using --force on an active session can cause data corruption!

Examples:
  caam profile unlock codex work        # Unlock stale lock
  caam profile unlock claude home -f    # Force unlock (dangerous)`,
	Args: cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		tool := strings.ToLower(args[0])
		name := args[1]

		prof, err := profileStore.Load(tool, name)
		if err != nil {
			return err
		}

		// Check if profile is locked
		if !prof.IsLocked() {
			fmt.Printf("Profile %s/%s is not locked\n", tool, name)
			return nil
		}

		// Get lock info for display
		lockInfo, err := prof.GetLockInfo()
		if err != nil {
			return fmt.Errorf("read lock info: %w", err)
		}

		// Check if lock is stale (process dead)
		stale, err := prof.IsLockStale()
		if err != nil {
			return fmt.Errorf("check lock status: %w", err)
		}

		force, _ := cmd.Flags().GetBool("force")

		if stale {
			// Safe to unlock - process is dead
			fmt.Printf("Lock is stale (PID %d is no longer running)\n", lockInfo.PID)
			if err := prof.Unlock(); err != nil {
				return fmt.Errorf("unlock failed: %w", err)
			}
			fmt.Printf("Unlocked %s/%s\n", tool, name)
			return nil
		}

		// Process is still running
		if !force {
			fmt.Printf("Profile %s/%s is locked by PID %d (still running)\n", tool, name, lockInfo.PID)
			fmt.Printf("Locked at: %s\n", lockInfo.LockedAt.Format("2006-01-02 15:04:05"))
			fmt.Println()
			fmt.Println("WARNING: The locking process appears to still be running.")
			fmt.Println("Force-unlocking an active session can cause data corruption!")
			fmt.Println()
			fmt.Println("Use --force to unlock anyway (not recommended)")
			return fmt.Errorf("refusing to unlock active profile (use --force to override)")
		}

		// Force unlock - user accepted the risk
		fmt.Printf("WARNING: Force-unlocking profile locked by running process (PID %d)\n", lockInfo.PID)
		fmt.Printf("Force unlock %s/%s? This may cause data corruption! [y/N]: ", tool, name)
		var confirm string
		fmt.Scanln(&confirm)
		if strings.ToLower(confirm) != "y" {
			fmt.Println("Cancelled")
			return nil
		}

		if err := prof.Unlock(); err != nil {
			return fmt.Errorf("unlock failed: %w", err)
		}
		fmt.Printf("Force-unlocked %s/%s\n", tool, name)
		return nil
	},
}

func init() {
	profileUnlockCmd.Flags().BoolP("force", "f", false, "force unlock even if process is running (dangerous)")
}

var profileDescribeCmd = &cobra.Command{
	Use:   "describe <tool> <name> [description]",
	Short: "Set or show profile description",
	Long: `Set or show the description for a vault or isolated profile.

If description is provided, sets it. Otherwise, shows the current description.
Use --clear to remove the description. 'caam ls' shows descriptions under
each profile.

Examples:
  caam profile describe claude work                    # Show description
  caam profile describe claude work "Client projects"  # Set description
  caam profile describe claude work --clear            # Remove description`,
	Args: cobra.RangeArgs(2, 3),
	RunE: func(cmd *cobra.Command, args []string) error {
		tool := strings.ToLower(args[0])
		name := args[1]

		labels, err := loadProfileLabels(tool, name)
		if err != nil {
			return err
		}

		clearFlag, _ := cmd.Flags().GetBool("clear")

		if clearFlag {
			labels.Description = ""
			if err := labels.Save(); err != nil {
				return err
			}
			fmt.Printf("Cleared description for %s/%s\n", tool, name)
			return nil
		}

		if len(args) == 3 {
			labels.Description = strings.TrimSpace(args[2])
			if err := labels.Save(); err != nil {
				return err
			}
			fmt.Printf("Set description for %s/%s: %s\n", tool, name, labels.Description)
			return nil
		}

		// Show current description
		if labels.Description == "" {
			fmt.Printf("%s/%s has no description\n", tool, name)
		} else {
			fmt.Printf("%s/%s: %s\n", tool, name, labels.Description)
		}
		return nil
	},
}

func init() {
	profileDescribeCmd.Flags().Bool("clear", false, "remove the description")
	profileCmd.AddCommand(profileDescribeCmd)
}

var profileCloneCmd = &cobra.Command{
	Use:   "clone <tool> <source-profile> <target-profile>",
	Short: "Clone an existing profile",
	Long: `Clone an existing profile to create a new one with similar configuration.

By default, copies settings (browser config, auth mode, metadata) but NOT auth files.
Use --with-auth to also copy authentication credentials.
OpenCode V2 accounts are transferred through its native interface into a fresh
database. Sessions, caches and background service state are not copied. The
accounts share their grants; renewing one OAuth copy may invalidate the other.

Examples:
  caam profile clone claude work new-client              # Clone settings only
  caam profile clone codex main backup --with-auth       # Clone with auth files
  caam profile clone claude work test -d "Testing only"  # Clone with custom description
  caam profile clone gemini old new --force              # Overwrite existing target`,
	Args: cobra.ExactArgs(3),
	RunE: func(cmd *cobra.Command, args []string) error {
		tool := strings.ToLower(args[0])
		sourceName := args[1]
		targetName := args[2]

		withAuth, _ := cmd.Flags().GetBool("with-auth")
		description, _ := cmd.Flags().GetString("description")
		force, _ := cmd.Flags().GetBool("force")

		opts := profile.CloneOptions{
			WithAuth:    withAuth,
			Description: description,
			Force:       force,
		}

		cloned, err := profileStore.Clone(tool, sourceName, targetName, opts)
		var nativeClone *opencodeprovider.CloneResult
		if errors.Is(err, profile.ErrOpenCodeNativeClone) {
			nativeClone, err = opencodeprovider.CloneProfile(cmd.Context(), profileStore, sourceName, targetName, opts)
			if err == nil {
				cloned = nativeClone.Profile
			}
		}
		if err != nil {
			return err
		}

		// Set up passthrough symlinks for the cloned profile
		// This allows dev tools (git, ssh, etc.) to work with the isolated profile
		passMgr, err := passthrough.NewManager()
		if err != nil {
			// Non-fatal: profile is cloned, just warn about passthrough
			fmt.Fprintf(os.Stderr, "Warning: could not setup passthroughs: %v\n", err)
		} else {
			if err := passMgr.SetupPassthroughs(cloned.HomePath()); err != nil {
				fmt.Fprintf(os.Stderr, "Warning: passthrough setup failed: %v\n", err)
			}
		}

		fmt.Printf("Cloned %s/%s → %s/%s\n", tool, sourceName, tool, targetName)
		fmt.Printf("  Path: %s\n", cloned.BasePath)
		if cloned.Description != "" {
			fmt.Printf("  Description: %s\n", cloned.Description)
		}
		authCopied := 0
		if withAuth {
			authCopied = cloned.CountAuthFiles()
		}
		switch {
		case nativeClone != nil:
			fmt.Printf("  OpenCode accounts: copied and selections verified (%d account(s))\n", nativeClone.Accounts)
			fmt.Println("  OAuth copies share their grants; renewal may invalidate the other copy.")
			if nativeClone.BackupPath != "" {
				fmt.Printf("  Previous profile retained at: %s\n", nativeClone.BackupPath)
			}
		case withAuth && authCopied > 0:
			fmt.Printf("  Auth files: copied (%d file(s))\n", authCopied)
		case withAuth && authCopied == 0:
			// Don't claim success we didn't achieve: the source may have no
			// credentials, or an unreadable source home. Tell the truth so the
			// user knows to log in rather than discovering it at first use.
			fmt.Println("  Auth files: none found to copy — source profile has no readable credentials")
			fmt.Fprintf(os.Stderr, "Warning: --with-auth copied 0 files; log in with 'caam login %s %s' before using this profile\n", tool, targetName)
		default:
			fmt.Println("  Auth files: not copied (use --with-auth to include)")
		}

		fmt.Printf("\nNext steps:\n")
		if !withAuth || authCopied == 0 && nativeClone == nil {
			fmt.Printf("  caam login %s %s    # Authenticate\n", tool, targetName)
		}
		fmt.Printf("  caam exec %s %s      # Run with this profile\n", tool, targetName)

		return nil
	},
}

func init() {
	profileCloneCmd.Flags().Bool("with-auth", false, "also copy auth files from source")
	profileCloneCmd.Flags().StringP("description", "d", "", "set custom description (default: \"Cloned from <source>\")")
	profileCloneCmd.Flags().Bool("force", false, "overwrite existing target profile")
	profileCmd.AddCommand(profileCloneCmd)
}

// loginCmd initiates login for an isolated profile.
var loginCmd = &cobra.Command{
	Use:   "login <tool> <profile>",
	Short: "Login to an isolated profile",
	Long: `Initiates the login flow for an isolated profile.

This runs the tool's native login command with the profile's isolated environment,
so the auth credentials are stored in the profile's directory.

Not supported for claude: Claude Code's OAuth flow cannot be driven externally.
Instead run 'caam profile add claude <name>', then 'caam exec claude <name>' and
type /login inside the session — the credentials land in the profile.

Examples:
  caam login codex work     # Login to work profile
  caam login opencode work --integration openai
  caam login codex work --device-code  # Device code flow (if supported)`,
	Args: cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		tool := strings.ToLower(args[0])
		name := args[1]

		// caam cannot drive Claude Code's auth: its OAuth endpoint is
		// undocumented and its tokens are opaque, so `caam login claude ...`
		// can only ever fail later with a misleading "profile not found" or
		// token-expired error (issue #53). Human users must authenticate with
		// Claude Code's own built-in /login flow. Return a clear, provider-
		// specific message up front instead of the generic failure path.
		if tool == "claude" {
			return fmt.Errorf("caam login is not supported for the claude provider — " +
				"use Claude Code's built-in /login flow instead. For an isolated profile: " +
				"`caam profile add claude <name>`, then `caam exec claude <name>` and run " +
				"/login inside the session; the credentials land in the profile automatically")
		}

		prov, ok := registry.Get(tool)
		if !ok {
			return fmt.Errorf("unknown provider: %s", tool)
		}

		ctx := cmd.Context()
		if ctx == nil {
			ctx = context.Background()
		}
		if err := ctx.Err(); err != nil {
			return err
		}

		deviceCode, _ := cmd.Flags().GetBool("device-code")
		var deviceCodeProv provider.DeviceCodeProvider
		if deviceCode {
			deviceCodeProv, ok = prov.(provider.DeviceCodeProvider)
			if !ok || !deviceCodeProv.SupportsDeviceCode() {
				return fmt.Errorf("%s does not support --device-code", tool)
			}
		}

		integration, _ := cmd.Flags().GetString("integration")
		if cmd.Flags().Changed("integration") && (tool != "opencode" || integration == "" || os.Getenv("CAAM_OPENCODE_LEGACY") == "1") {
			return fmt.Errorf("--integration requires an OpenCode V2 integration ID")
		}
		err := profileStore.WithLoginProfile(ctx, tool, name, func(prof *profile.Profile, check func() error) error {
			// Repair a registered profile's missing home only after ownership
			// is secured, before handing it to the native login command.
			if err := prof.EnsureLayout(); err != nil {
				return fmt.Errorf("prepare profile layout: %w", err)
			}
			if tool == "opencode" && os.Getenv("CAAM_OPENCODE_LEGACY") != "1" {
				accounts, err := opencodeprovider.ProfileAccounts(ctx, prof, check)
				if err != nil {
					return err
				}
				added, err := accounts.Login(ctx, integration, cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr())
				if err != nil {
					return fmt.Errorf("login %s/%s: %w", tool, name, err)
				}
				fmt.Fprintf(cmd.OutOrStdout(), "Stored %s account %s in opencode/%s.\n", added.Integration, added.ID, prof.Name)
				if !added.Active {
					fmt.Fprintf(cmd.OutOrStdout(), "The existing selection is still active. To switch, run caam opencode switch %s %s --profile %q\n", added.Integration, added.ID, prof.Name)
				}
				return nil
			}

			// A fresh login can rotate the refresh token; remember the
			// replaced generation to identify stale vault and shallow copies.
			profileAuthPath, trackLayers := loginProfileAuthPath(tool, prof)
			var prevAuth []byte
			if trackLayers {
				prevAuth, _ = os.ReadFile(profileAuthPath)
			}

			// Native providers join their CommandContext child before returning,
			// so cancellation cannot release either lock while it is still alive.
			if deviceCode {
				if err := deviceCodeProv.LoginWithDeviceCode(ctx, prof); err != nil {
					return fmt.Errorf("device-code login failed: %w", err)
				}
			} else if err := prov.Login(ctx, prof); err != nil {
				return fmt.Errorf("login failed: %w", err)
			}
			if err := ctx.Err(); err != nil {
				return err
			}

			fmt.Fprintf(cmd.OutOrStdout(), "\nLogin complete for %s/%s\n", tool, name)

			if trackLayers {
				if freshAuth, err := os.ReadFile(profileAuthPath); err == nil {
					stale := findStaleLoginLayers(prevAuth, freshAuth, collectLoginLayerCandidates(tool, name, vault, nil))
					printStaleLoginLayers(cmd.ErrOrStderr(), tool, name, prof, profileAuthPath, stale)
				}
			}
			return nil
		})
		if err != nil {
			cmd.SilenceUsage = true
			return isolatedProfileLoadError(tool, name, err)
		}
		return nil
	},
}

func init() {
	loginCmd.Flags().Bool("device-code", false, "use device code flow (if supported)")
	loginCmd.Flags().String("integration", "", "Sign in to this OpenCode V2 integration instead of opening its picker")
}

// execCmd runs the CLI with an isolated profile.
var execCmd = &cobra.Command{
	Use:   "exec <tool> <profile> [-- args...]",
	Short: "Run CLI with isolated profile",
	Long: `Runs the AI CLI tool with the specified isolated profile's environment.

This sets up HOME/CODEX_HOME/etc to use the profile's directory, then runs
the tool with any additional arguments.

Examples:
  caam exec codex work                        # Interactive session
  caam exec codex work -- "implement feature"  # With prompt
  caam exec claude home -- -p "fix bug"        # With flags`,
	Args: cobra.MinimumNArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		tool := strings.ToLower(args[0])
		name := args[1]

		// Everything after "--" or after the profile name
		var toolArgs []string
		if len(args) > 2 {
			toolArgs = args[2:]
		}

		prov, ok := registry.Get(tool)
		if !ok {
			return fmt.Errorf("unknown provider: %s", tool)
		}

		prof, err := profileStore.Load(tool, name)
		if err != nil {
			// A missing profile is not a syntax error; the usage block
			// would bury the explanation.
			cmd.SilenceUsage = true
			return isolatedProfileLoadError(tool, name, err)
		}

		ctx := cmd.Context()
		if ctx == nil {
			ctx = context.Background()
		}
		noLock, _ := cmd.Flags().GetBool("no-lock")

		runErr := runner.Run(ctx, exec.RunOptions{
			Profile:  prof,
			Provider: prov,
			Args:     toolArgs,
			NoLock:   noLock,
			Vault:    vault,
		})

		// A non-zero exit from the wrapped tool is a runtime failure of that
		// tool, not a misuse of caam. Suppress the Cobra usage block and the
		// duplicate generic "Error: exit code N" line so the tool's own output
		// is the only error shown (mirrors the backup command), and propagate
		// the real exit code via ExitCode in main (issue #36).
		var exitErr *exec.ExitCodeError
		if errors.As(runErr, &exitErr) {
			cmd.SilenceUsage = true
			cmd.SilenceErrors = true

			// Only when the wrapped tool actually reported that it needs an
			// interactive terminal: point the user at its non-interactive form.
			// `caam exec <tool> <profile> -- ...` runs the tool in its default
			// interactive mode, which can't start when stdin is not a TTY
			// (piped, redirected, CI, or an agent harness).
			if exitErr.NeedsTTY {
				fmt.Fprintf(cmd.ErrOrStderr(),
					"\ncaam: %q exited %d because it needs an interactive terminal, but stdin\n"+
						"is not a TTY here. To run non-interactively, use the tool's non-interactive\n"+
						"form, for example:\n\n  %s\n",
					tool, exitErr.Code, nonInteractiveExecExample(tool, name, toolArgs))
			}
		}
		return runErr
	},
}

// isolatedProfileLoadError explains a failed isolated-profile lookup for
// commands that only run isolated profiles (exec, login). The common case is
// a name that exists only in the vault: caam ls lists it, so "not found" reads
// as a bug (issue #110). Other load errors pass through unchanged.
func isolatedProfileLoadError(tool, name string, err error) error {
	if !errors.Is(err, profile.ErrNotFound) {
		return err
	}
	if vault != nil {
		if names, listErr := vault.List(tool); listErr == nil && slices.Contains(names, name) {
			// Claude Code's login cannot be driven by caam login; its
			// isolated profiles log in with /login inside caam exec.
			loginStep := fmt.Sprintf("caam login %s %s", tool, name)
			if tool == "claude" {
				loginStep = fmt.Sprintf("caam exec %s %s, then /login in the session", tool, name)
			}
			return fmt.Errorf("%s/%s is a vault profile, not an isolated profile; caam exec and caam login only use isolated profiles.\n"+
				"  To use it, switch to it and run %s as usual:  caam activate %s %s\n"+
				"  To run it in parallel, create an isolated profile and log in:  caam profile add %s %s, then %s",
				tool, name, tool, tool, name, tool, name, loginStep)
		}
	}
	return fmt.Errorf("%w; run 'caam profile ls %s' to see isolated profiles", err, tool)
}

// nonInteractiveExecExample returns an example `caam exec` invocation that runs
// the given tool non-interactively, reusing the user's profile and arguments.
// It is shown as a hint when an interactive session fails because stdin is not a
// TTY. The mapping is best-effort; unknown tools get a generic placeholder.
func nonInteractiveExecExample(tool, profileName string, toolArgs []string) string {
	args := strings.Join(quoteArgsForHint(toolArgs), " ")
	switch tool {
	case "codex":
		// codex runs non-interactively via the `exec` subcommand (alias `e`).
		if len(toolArgs) > 0 && (toolArgs[0] == "exec" || toolArgs[0] == "e") {
			return strings.TrimRight(fmt.Sprintf("caam exec codex %s -- %s", profileName, args), " ")
		}
		return strings.TrimRight(fmt.Sprintf("caam exec codex %s -- exec %s", profileName, args), " ")
	case "claude", "gemini", "agy":
		// claude/gemini/agy run a single prompt non-interactively via -p/--print.
		return strings.TrimRight(fmt.Sprintf("caam exec %s %s -- -p %s", tool, profileName, args), " ")
	default:
		return strings.TrimRight(fmt.Sprintf("caam exec %s %s -- <non-interactive flag> %s", tool, profileName, args), " ")
	}
}

// quoteArgsForHint double-quotes any argument containing whitespace so the
// rendered hint is copy-pasteable.
func quoteArgsForHint(args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		if strings.ContainsAny(a, " \t") {
			out[i] = fmt.Sprintf("%q", a)
		} else {
			out[i] = a
		}
	}
	return out
}

func init() {
	execCmd.Flags().Bool("no-lock", false, "don't lock the profile during execution")
}
