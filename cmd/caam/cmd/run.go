package cmd

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authpool"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/exec"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/rotation"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/usage"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/wrap"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// getWd allows mocking os.Getwd in tests
var getWd = os.Getwd

// runCmd wraps AI CLI execution with automatic rate limit handling.
var runCmd = &cobra.Command{
	Use:   "run <tool> [-- args...]",
	Short: "Run AI CLI with automatic account switching",
	Long: `Wraps AI CLI execution with transparent rate limit detection and automatic
profile switching. Headless commands use bounded retries when they fail with
a rate limit. Interactive commands retain their native terminal handling.

When a headless command fails with a rate limit:
1. The current profile is put into cooldown
2. The next best profile is automatically selected
3. After the configured backoff, the command is re-executed with the same input

Retry settings come from config.json's wrap section, then per-provider overrides,
then explicit CLI flags. --max-retries 0 disables retries. An observable
Retry-After header sets a minimum wait. Successful commands and other failures
are not retried. A retry repeats the command; any completed work remains.

Interactive Codex has no in-session login command. On a detected limit, caam
records the cooldown and leaves the running account unchanged. Exit Codex,
run 'caam activate codex <profile>' in your shell, then use 'codex resume' to
choose the session. Headless Codex commands still support automatic retries.

Interactive Antigravity records its individual-quota reset as an account
cooldown, including multi-day resets. Exit agy, use 'caam next agy --dry-run' and
'caam activate agy <profile>' in your shell, then restart agy. Headless
'agy -p' runs can retry on a different account after the configured backoff;
an account's quota reset does not delay trying a different account.

OpenCode V2 uses its native database and a private server. Use --profile to
run an isolated OpenCode account. Headless account retries require
--integration plus an explicit matching native --model integration/model.
Only existing local accounts for that integration are considered. Without
--integration, OpenCode runs once with its current selections. Interactive
OpenCode sessions are never automatically replayed.

Use --precheck for proactive switching and quota-aware recovery:
  When enabled, caam checks real-time usage levels BEFORE running and
  automatically switches to a healthier profile if current usage is near
  the limit. The explicit initial account remains advisory when quota is
  unknown or no replacement is below the proactive threshold.
  Supported for claude, codex, agy, grok and cursor. Automatic retries and supported
  interactive handoffs require fresh, measured quota with headroom. The chosen
  backup is checked again after backoff, before changing accounts. Weekly and
  applicable model limits remain binding when no session limit is reported.
  On Linux, Antigravity checks the current native grant after same-account
  renewal; saved alternatives keep their own credentials. Neither quota read
  renews credentials or updates the saved current account.

Examples:
  caam run claude -- -p "explain this code"
  caam run codex -- exec "write tests"
  caam run gemini -- -p "summarize this file"
  caam run opencode --profile work -- run "explain this code"
  caam run opencode --integration openai -- run --model openai/gpt-5 "write tests"

  # Proactive switching (checks usage before running)
  caam run claude --precheck -- -p "explain this code"

  # Interactive mode (no command replay)
  caam run claude

For shell integration, add an alias:
  alias claude='caam run claude --precheck --'

Then use native headless arguments when command retries are wanted:
  claude -p "explain this code"`,
	Args:               cobra.MinimumNArgs(1),
	DisableFlagParsing: false,
	RunE:               runWrap,
}

func init() {
	rootCmd.AddCommand(runCmd)
	addRunFlags(runCmd)
}

func addRunFlags(cmd *cobra.Command) {
	cmd.Flags().Int("max-retries", config.DefaultWrapConfig().MaxRetries, "maximum retries or interactive handoffs on rate limit (0 = none; overrides wrap config)")
	cmd.Flags().Duration("cooldown", 60*time.Minute, "cooldown duration after rate limit")
	cmd.Flags().Bool("quiet", false, "suppress profile switch notifications")
	cmd.Flags().String("algorithm", "smart", "rotation algorithm (smart, round_robin, random)")
	cmd.Flags().String("policy", "", "rotation policy: availability (default), drain (prefer soonest-resetting usable quota)")
	cmd.Flags().Bool("precheck", false, "check usage before running and enforce quota during automatic recovery")
	cmd.Flags().Float64("precheck-threshold", 0.8, "usage threshold for the initial proactive switch (0-1)")
	cmd.Flags().String("profile", "", "run an isolated OpenCode V2 profile")
	cmd.Flags().String("integration", "", "enable OpenCode V2 headless retries for this exact integration (requires a matching native --model)")
}

func runWrap(cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("tool name required")
	}

	tool := strings.ToLower(args[0])

	// Validate tool
	if _, ok := tools[tool]; !ok {
		return fmt.Errorf("unknown tool: %s (supported: %s)", tool, supportedToolsList())
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := ctx.Err(); err != nil {
		return err
	}

	// Parse CLI args (everything after the tool name)
	var cliArgs []string
	if len(args) > 1 {
		cliArgs = args[1:]
	}

	// Get flags
	quiet, _ := cmd.Flags().GetBool("quiet")
	algorithmStr, _ := cmd.Flags().GetString("algorithm")
	retryConfig, err := loadRunRetryConfig(cmd, tool)
	if err != nil {
		return err
	}
	if tool == "opencode" && os.Getenv("CAAM_OPENCODE_LEGACY") != "1" {
		return runOpenCode(ctx, cmd, cliArgs, retryConfig, quiet)
	}
	if cmd.Flags().Changed("profile") || cmd.Flags().Changed("integration") {
		return fmt.Errorf("--profile and --integration are supported for OpenCode V2 runs only")
	}
	cooldownDur := retryConfig.CooldownDuration.Duration()

	// Parse algorithm
	var algorithm rotation.Algorithm
	switch strings.ToLower(algorithmStr) {
	case "smart":
		algorithm = rotation.AlgorithmSmart
	case "round_robin", "roundrobin":
		algorithm = rotation.AlgorithmRoundRobin
	case "random":
		algorithm = rotation.AlgorithmRandom
	default:
		return fmt.Errorf("unknown algorithm: %s (supported: smart, round_robin, random)", algorithmStr)
	}

	// Parse policy (issue #81: drain is opt-in; availability is the default)
	policyStr, _ := cmd.Flags().GetString("policy")
	policyStr = strings.ToLower(policyStr)
	switch policyStr {
	case "", "availability", "drain":
	default:
		return fmt.Errorf("unknown policy: %s (supported: availability, drain)", policyStr)
	}

	// Initialize vault
	if vault == nil {
		vault = authfile.NewVault(authfile.DefaultVaultPath())
	}

	// Load global config
	spmCfg, err := config.LoadSPMConfig()
	if err != nil {
		return fmt.Errorf("load run settings: %w", err)
	}

	db, err := getDB()
	if err != nil {
		if spmCfg.Stealth.Cooldown.Enabled {
			return fmt.Errorf("open database for cooldown enforcement: %w", err)
		}
		// With optional tracking the run still excludes locally exhausted accounts.
		fmt.Fprintf(cmd.ErrOrStderr(), "Warning: database unavailable, cooldowns will not be recorded\n")
		db = nil
	}

	// CLI --policy overrides the configured rotation policy
	if policyStr != "" {
		spmCfg.Stealth.Rotation.Policy = policyStr
	}

	// Get working directory
	cwd, err := getWd()
	if err != nil {
		cwd, _ = os.Getwd()
	}

	selector := rotation.NewSelector(algorithm, healthStore, db)
	bindRotationVault(selector)
	applyRotationPolicy(selector, spmCfg, "")

	// Precheck: switch profile if near limit before running
	var precheckSwitched bool
	precheck, _ := cmd.Flags().GetBool("precheck")
	precheckThreshold, _ := cmd.Flags().GetFloat64("precheck-threshold")
	if precheck && isLimitsProvider(tool) {
		precheckSwitched, err = runPrecheck(ctx, cmd.ErrOrStderr(), tool, precheckThreshold, quiet, selector, spmCfg, modelFromArgs(cliArgs))
		if err != nil {
			return err
		}
		if precheckSwitched && !quiet {
			fmt.Fprintf(cmd.ErrOrStderr(), "caam: switched profile before running (usage was near limit)\n")
		}
	} else if precheck {
		// Loud fallback (issue #79): usage prechecking needs real-time limit
		// support. Say so — on stderr, even in quiet mode — instead of
		// silently ignoring the flag.
		fmt.Fprintf(cmd.ErrOrStderr(), "caam: --precheck is not supported for %q (real-time limits are implemented for %s); running without a usage precheck\n", tool, strings.Join(limitsProviders, ", "))
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	// Initialize AuthPool (if enabled in config)
	var pool *authpool.AuthPool
	if spmCfg.Daemon.AuthPool.Enabled {
		pool = authpool.NewAuthPool(authpool.WithVault(vault))
		// Best effort load
		_ = pool.Load(authpool.PersistOptions{})
	}

	var beforeSelection func(context.Context, []string) error
	if precheck && isLimitsProvider(tool) {
		beforeSelection = newRunQuotaRefresher(vault.BasePath(), tool, modelFromArgs(cliArgs), selector)
	}

	// Initialize Runner
	if runner == nil {
		// Should be initialized in Root PersistentPreRunE, but defensive check
		runner = exec.NewRunner(registry)
	}

	// Initialize Notifier: account switches reach the terminal (unless
	// --quiet) and the configured desktop/webhook channels, which matter
	// most when the session is running in a window the user isn't watching.
	channels := notifierChannels{External: true}
	if !quiet {
		channels.Terminal = cmd.ErrOrStderr()
	}
	notifier := configuredNotifier(spmCfg, channels)

	// Create SmartRunner
	opts := exec.SmartRunnerOptions{
		HandoffConfig:    &spmCfg.Handoff,
		Notifier:         notifier,
		Vault:            vault,
		DB:               db,
		AuthPool:         pool,
		Rotation:         selector,
		CooldownDuration: cooldownDur,
		RetryConfig:      &retryConfig,
		BeforeSelection:  beforeSelection,
	}
	smartRunner := exec.NewSmartRunner(runner, opts)

	// Get provider
	prov, ok := registry.Get(tool)
	if !ok {
		return fmt.Errorf("provider %s not found in registry", tool)
	}

	// Get active profile
	fileSet := tools[tool]()
	activeProfileName, err := vault.CurrentProfile(fileSet)
	if err != nil {
		return fmt.Errorf("read current auth: %w", err)
	}
	if precheckSwitched && tool == "agy" && activeProfileName == "" {
		return fmt.Errorf("prechecked Antigravity login changed before launch; retry the run")
	}
	stdin := cmd.InOrStdin()
	stdinTerminal := runInputIsTerminal(stdin)
	if runUsesHeadless(tool, cliArgs, stdinTerminal) {
		if stdinTerminal {
			// Native batch forms take their prompt from arguments or redirected
			// input. Do not wait for or attempt to replay terminal keystrokes.
			stdin = strings.NewReader("")
		}
		switchOptions := switchOptionsFromConfig(spmCfg)
		wrapConfig := wrap.Config{
			Provider:          tool,
			Args:              cliArgs,
			WorkDir:           cwd,
			MaxRetries:        retryConfig.MaxRetries,
			InitialDelay:      retryConfig.InitialDelay.Duration(),
			MaxDelay:          retryConfig.MaxDelay.Duration(),
			BackoffMultiplier: retryConfig.BackoffMultiplier,
			Jitter:            retryConfig.Jitter,
			CooldownDuration:  cooldownDur,
			NotifyOnSwitch:    !quiet,
			Algorithm:         algorithm,
			InitialProfile:    activeProfileName,
			UseCurrentProfile: activeProfileName != "",
			Selector:          selector,
			BeforeSelection:   beforeSelection,
			SwitchOptions:     &switchOptions,
			Bin:               prov.DefaultBin(),
			Stdin:             stdin,
			ReplayStdin:       !stdinTerminal && runInputReplayable(stdin),
			Stdout:            cmd.OutOrStdout(),
			Stderr:            cmd.ErrOrStderr(),
		}
		result := wrap.NewWrapper(vault, db, healthStore, wrapConfig).Run(ctx)
		if result.Err != nil {
			return result.Err
		}
		if result.ExitCode != 0 {
			return &exec.ExitCodeError{Code: result.ExitCode}
		}
		return nil
	}
	if activeProfileName == "" {
		// If no active profile, try to select one
		profiles, err := vault.ListCandidates(tool)
		if err != nil || len(profiles) == 0 {
			return fmt.Errorf("no profiles found for %s; create one with 'caam backup %s <name>'", tool, tool)
		}
		if beforeSelection != nil {
			if err := beforeSelection(ctx, profiles); err != nil {
				return fmt.Errorf("check initial profile quota: %w", err)
			}
		}
		res, err := selector.Select(tool, profiles, "")
		if err != nil {
			return fmt.Errorf("select profile: %w", err)
		}
		if res == nil || res.Selected == "" {
			return fmt.Errorf("no profile selected for %s", tool)
		}
		activeProfileName = res.Selected
		switchOptions := switchOptionsFromConfig(spmCfg)
		switchOptions.ExpectedIncoming = res.QuotaIdentity
		switchOptions.QuotaValidUntil = res.QuotaValidUntil
		switched, err := vault.Switch(fileSet, activeProfileName, switchOptions)
		if err != nil {
			return fmt.Errorf("activate profile: %w", err)
		}
		if !quiet {
			printSwitchPreservation(os.Stderr, tool, switched)
		}
	}
	nativeSelection, err := selector.SelectNative(ctx, fileSet, activeProfileName)
	if err != nil {
		return err
	}

	// Vault accounts and isolated profiles have independent namespaces. This
	// identity is only for vault rotation and session tracking; loading or saving
	// an isolated profile here would mutate a potentially different account.
	prof := &profile.Profile{
		Name:     activeProfileName,
		Provider: tool,
	}

	// Set CLI overrides
	// Cooldown duration is now passed directly to SmartRunner via opts.CooldownDuration

	// Run
	runOptions := exec.RunOptions{
		Profile:         prof,
		Provider:        prov,
		Args:            cliArgs,
		WorkDir:         cwd,
		Env:             nil,  // Inherit
		UseGlobalEnv:    true, // Force global environment for vault-based switching
		NativeSelection: nativeSelection,
	}

	return smartRunner.Run(ctx, runOptions)
}

// Refresh evidence at automatic selection boundaries, including after backoff.
// Constructing the hook leaves the explicit first attempt advisory. Once called,
// even an empty or failed read must keep quota checks enabled: nil would opt out.
func newRunQuotaRefresher(vaultDir, tool, model string, selector *rotation.Selector) func(context.Context, []string) error {
	vaultInst := authfile.NewVault(vaultDir)
	return func(ctx context.Context, candidates []string) error {
		selector.SetUsageData(make(map[string]*rotation.UsageInfo))
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(candidates) == 0 {
			return nil
		}
		selected := make([]string, 0, len(candidates))
		for _, name := range candidates {
			if authfile.IsAutoSelectableProfile(name) {
				selected = append(selected, name)
			}
		}
		queryCtx, cancel := context.WithTimeout(ctx, runQuotaTimeout(tool))
		defer cancel()
		results := fetchSavedProfileUsage(queryCtx, vaultInst, tool, selected)
		// Never mutate the map already installed in the selector. Publish the
		// complete new snapshot once all bounded reads have returned.
		measured := make(map[string]*rotation.UsageInfo, len(results))
		for _, result := range results {
			if result.Usage != nil {
				measured[result.ProfileName] = toRotationUsageInfo(result.ProfileName, result.Usage, model)
			}
		}
		selector.SetUsageData(measured)
		return ctx.Err()
	}
}

func runQuotaTimeout(tool string) time.Duration {
	if tool == "agy" {
		return 40 * time.Second // Allow the version check plus the native 30s quota probe.
	}
	if tool == "grok" || tool == "cursor" {
		return 30 * time.Second // Native billing probes have their own 25s bound.
	}
	return 15 * time.Second
}

// loadRunRetryConfig applies explicit flags last. Changed is essential: the
// displayed flag default must not erase a global or per-provider setting.
func loadRunRetryConfig(cmd *cobra.Command, tool string) (config.WrapConfig, error) {
	global, err := config.Load()
	if err != nil {
		return config.WrapConfig{}, fmt.Errorf("load retry settings: %w", err)
	}
	result := global.Wrap.ForProvider(tool)
	if cmd.Flags().Changed("max-retries") {
		result.MaxRetries, err = cmd.Flags().GetInt("max-retries")
		if err != nil {
			return result, err
		}
	}
	if cmd.Flags().Changed("cooldown") {
		duration, flagErr := cmd.Flags().GetDuration("cooldown")
		if flagErr != nil {
			return result, flagErr
		}
		result.CooldownDuration = config.Duration(duration)
	}
	if err := result.Validate(); err != nil {
		return result, fmt.Errorf("invalid retry settings for %s: %w", tool, err)
	}
	return result, nil
}

func runInputIsTerminal(input io.Reader) bool {
	file, ok := input.(interface{ Fd() uintptr })
	return ok && term.IsTerminal(int(file.Fd()))
}

// runInputReplayable reports whether non-terminal stdin is known to be finite:
// an in-memory reader or a regular file. Only that input is spooled for replay
// on retry. A pipe may never close (ssh without -n, a harness that keeps its
// end open, streaming input), so it is passed through as in v0.1.22 instead of
// being read to EOF before the CLI starts (#120).
func runInputReplayable(input io.Reader) bool {
	file, ok := input.(*os.File)
	if !ok {
		return true
	}
	info, err := file.Stat()
	if err != nil {
		return false
	}
	if info.Mode().IsRegular() {
		return true
	}
	// /dev/null is finite too (systemd, ssh -n, `< /dev/null`); replaying its
	// zero bytes keeps rate-limit retries working.
	null, err := os.Stat(os.DevNull)
	return err == nil && os.SameFile(info, null)
}

// runUsesHeadless recognizes native batch forms even when launched from a
// terminal. Without a terminal, commands use pipes instead of a nested PTY.
// Native arguments are never rewritten or given additional permissions.
func runUsesHeadless(tool string, args []string, stdinTerminal bool) bool {
	for _, arg := range args {
		if arg == "--" {
			break
		}
		if (tool == "gemini" || tool == "agy") && (arg == "-i" || arg == "--prompt-interactive" || strings.HasPrefix(arg, "--prompt-interactive=")) {
			return false
		}
	}
	if !stdinTerminal {
		return true
	}
	for _, arg := range args {
		if arg == "--" {
			break
		}
		switch tool {
		case "claude", "cursor":
			if arg == "-p" || arg == "--print" || arg == "--print=true" {
				return true
			}
		case "gemini", "agy":
			if arg == "-p" || arg == "--prompt" || strings.HasPrefix(arg, "--prompt=") {
				return true
			}
			if tool == "agy" && (arg == "--print" || strings.HasPrefix(arg, "--print=")) {
				return true
			}
		}
	}
	if len(args) > 0 {
		switch tool {
		case "codex":
			return args[0] == "exec" || args[0] == "e" || args[0] == "review"
		case "opencode":
			return args[0] == "run"
		}
	}
	return false
}

// runPrecheck checks current usage levels and switches profile if near limit.
// Returns true if a switch was performed.
//
// model is the model the run will use when it can be read off the passed-through
// arguments, so a spent per-model quota counts as "near limit" even when the
// account's general windows are idle (issue #97); "" means unknown, and then
// every model-scoped quota counts.
func runPrecheck(ctx context.Context, stderr io.Writer, tool string, threshold float64, quiet bool, selector *rotation.Selector, spmCfg *config.SPMConfig, model string) (didSwitch bool, err error) {
	// Get current profile's access token
	vaultDir := authfile.DefaultVaultPath()
	if vault != nil {
		vaultDir = vault.BasePath()
	}
	vaultInst := authfile.NewVault(vaultDir)

	// Bind the decision to the native login observed before any quota probes.
	fileSet := tools[tool]()
	original, err := authfile.CaptureLiveAuth(fileSet)
	if err != nil {
		return false, fmt.Errorf("capture native %s authentication for quota precheck: %w", tool, err)
	}
	var checkCurrentSource func() error
	defer func() {
		// An advisory fallback may otherwise launch under another login or
		// automatically select a saved account over a new, unnamed login.
		if !didSwitch && err == nil {
			if changed := original.CheckUnchanged(fileSet); changed != nil {
				err = fmt.Errorf("native %s authentication changed during quota precheck; retry the run: %w", tool, changed)
			} else if checkCurrentSource != nil {
				err = checkCurrentSource()
			}
		}
	}()
	currentProfile, err := vaultInst.CurrentProfile(fileSet)
	if err != nil {
		fmt.Fprintf(stderr, "caam: precheck could not read current %s auth: %v\n", tool, err)
		return false, nil
	}
	if currentProfile == "" {
		return false, nil // No active profile
	}

	// Fetch current usage. A Grok billing read starts the grok CLI, which
	// its own reader bounds at 25s; keep that within reach.
	timeout := runQuotaTimeout(tool)
	queryCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var currentUsage *usage.UsageInfo
	if tool == "agy" {
		currentUsage, checkCurrentSource = fetchAgyCurrentQuota(queryCtx, vaultInst, fileSet, currentProfile, original)
	} else {
		results := fetchSavedProfileUsage(queryCtx, vaultInst, tool, []string{currentProfile})
		if len(results) != 0 {
			currentUsage = results[0].Usage
		}
	}
	if ctx.Err() != nil {
		return false, nil
	}

	if currentUsage == nil {
		fmt.Fprintf(stderr, "caam: precheck could not read %s/%s quota; running without switching\n", tool, currentProfile)
		return false, nil
	}

	nearLimit, measured := precheckNearLimit(tool, currentUsage, threshold, model)
	if !measured {
		// Unknown is neither "near limit" nor "fine". Keep the current
		// account (the historical behaviour) but say so, rather than letting
		// the flag look like it checked something.
		fmt.Fprintf(stderr, "caam: precheck could not measure %s/%s quota (status %s); running without switching\n",
			tool, currentProfile, precheckQuotaStatus(currentUsage, model))
		return false, nil
	}
	if !nearLimit {
		return false, nil // All good, no switch needed
	}

	// The saved name can be independently replaced between owner lookup and
	// quota capture. Its measurement may only trigger a switch for that owner.
	if !original.MatchesAccount(currentUsage.CredentialIdentity) {
		fmt.Fprintf(stderr, "caam: precheck could not confirm the measured %s/%s account is still active; running without switching\n", tool, currentProfile)
		return false, nil
	}

	// Need to switch - find all profiles
	allProfiles, err := vaultInst.ListCandidates(tool)
	if err != nil {
		fmt.Fprintf(stderr, "caam: precheck could not list saved %s profiles; running without switching\n", tool)
		return false, nil
	}
	alternatives := make([]string, 0, len(allProfiles))
	for _, name := range allProfiles {
		if name != currentProfile && authfile.IsAutoSelectableProfile(name) {
			alternatives = append(alternatives, name)
		}
	}
	if len(alternatives) == 0 {
		fmt.Fprintf(stderr, "caam: precheck found no other selectable %s profile; running without switching\n", tool)
		return false, nil
	}

	// Fetch usage for all profiles, on a fresh deadline: the read above may
	// have used most of the first one.
	allCtx, allCancel := context.WithTimeout(ctx, timeout)
	defer allCancel()
	allResults := fetchSavedProfileUsage(allCtx, vaultInst, tool, alternatives)
	if ctx.Err() != nil {
		return false, nil
	}

	// Convert to rotation.UsageInfo format
	usageData := make(map[string]*rotation.UsageInfo)
	rawUsage := make(map[string]*usage.UsageInfo)
	for _, r := range allResults {
		if r.Usage == nil {
			continue
		}
		usageData[r.ProfileName] = toRotationUsageInfo(r.ProfileName, r.Usage, model)
		rawUsage[r.ProfileName] = r.Usage
	}

	// A switch may only land on another account whose quota was
	// measured, is not spent, and is itself below the precheck threshold;
	// the selector's scoring alone would still pick an unknown one. If
	// nothing qualifies, stay put and say so.
	var candidates, excluded []string
	for _, name := range alternatives {
		reason := rotation.QuotaIneligibilityReason(usageData[name])
		if reason == "" {
			near, measured := precheckNearLimit(tool, rawUsage[name], threshold, model)
			if !measured {
				reason = "quota unavailable"
			} else if near {
				reason = fmt.Sprintf("at or above the %.1f%% precheck threshold", 100*threshold)
			}
		}
		if reason == "" {
			candidates = append(candidates, name)
		} else {
			excluded = append(excluded, fmt.Sprintf("  %q: %s\n", name, reason))
		}
	}
	if len(candidates) == 0 {
		fmt.Fprintf(stderr, "caam: %s/%s is near its quota limit, but no other %s profile has measured quota below the precheck threshold; not switching\n",
			tool, currentProfile, tool)
		fmt.Fprint(stderr, strings.Join(excluded, ""))
		return false, nil
	}

	// Target eligibility is temporary unless a measured AGY account is
	// actually installed. Unsuccessful probes leave the explicit run advisory.
	var launchQuota map[string]*rotation.UsageInfo
	selector.SetVaultPath(vaultInst.BasePath())
	selector.SetUsageData(usageData)
	defer func() { selector.SetUsageData(launchQuota) }()

	result, err := selector.Select(tool, candidates, currentProfile)
	if err != nil {
		fmt.Fprintf(stderr, "caam: precheck could not select a replacement: %v\n%s", err, strings.Join(excluded, ""))
		return false, nil
	}
	if result == nil || result.Selected == "" || result.Selected == currentProfile {
		return false, nil // Couldn't find better alternative
	}

	// Switch to the better profile
	if ctx.Err() != nil {
		return false, nil
	}
	if checkCurrentSource != nil {
		if err := checkCurrentSource(); err != nil {
			return false, err
		}
	}
	switchOptions := switchOptionsFromConfig(spmCfg)
	switchOptions.ExpectedIncoming = result.QuotaIdentity
	switchOptions.ExpectedLive = original
	switchOptions.QuotaValidUntil = result.QuotaValidUntil
	// Both readings authorize a proactive switch. Slow sibling probes may
	// have carried the current account into its next window as well.
	if until := currentUsage.QuotaValidUntil(model); !until.IsZero() &&
		(switchOptions.QuotaValidUntil.IsZero() || until.Before(switchOptions.QuotaValidUntil)) {
		switchOptions.QuotaValidUntil = until
	}
	switched, err := vaultInst.Switch(fileSet, result.Selected, switchOptions)
	if err != nil {
		if switched != nil && switched.RestoreStarted {
			return false, fmt.Errorf("precheck could not finish activating %s/%s: %w", tool, result.Selected, err)
		}
		fmt.Fprintf(stderr, "caam: precheck could not switch %s to %s: %v\n", tool, result.Selected, err)
		return false, nil
	}

	if tool == "agy" {
		// The same selector admits the first headless or interactive child.
		// Carry only the installed account's measurement beyond this switch.
		launchQuota = map[string]*rotation.UsageInfo{result.Selected: usageData[result.Selected]}
	}
	if !quiet {
		printSwitchPreservation(stderr, tool, switched)
		fmt.Fprintf(stderr, "caam: precheck switched %s/%s -> %s/%s\n",
			tool, currentProfile, tool, result.Selected)
	}

	return true, nil
}

// fetchAgyCurrentQuota measures the captured native login after a renewal,
// while the saved account supplies only the strict grant-continuity anchor.
// Keep its source guard until the precheck finishes: if that name is replaced,
// an advisory fallback could otherwise launch a newly selected saved account.
func fetchAgyCurrentQuota(ctx context.Context, v *authfile.Vault, fileSet authfile.AuthFileSet, name string, original *authfile.LiveAuthSnapshot) (*usage.UsageInfo, func() error) {
	unavailable := func() *usage.UsageInfo {
		return &usage.UsageInfo{Provider: "agy", QuotaStatus: usage.QuotaUnavailable, Error: "current Antigravity quota is unavailable for the captured native and saved credentials"}
	}
	savedPath := filepath.Join(v.ProfilePath("agy", name), "antigravity-oauth-token")
	saved, unchanged, err := authfile.CaptureIsolatedFile(savedPath, authfile.MaxDiscoveryFileBytes)
	checkSaved := func() error {
		if err != nil || len(saved) == 0 || unchanged() != nil {
			return fmt.Errorf("saved agy/%s credential changed or became unavailable during quota precheck; retry the run", name)
		}
		return nil
	}
	if checkSaved() != nil {
		return unavailable(), checkSaved
	}
	var livePath string
	for _, spec := range fileSet.Files {
		if filepath.Base(spec.Path) == "antigravity-oauth-token" {
			livePath = spec.Path
			break
		}
	}
	locator, locatorErr := usage.NativeLiveCredentialLocator("agy", livePath, savedPath)
	if locatorErr != nil {
		return unavailable(), checkSaved
	}
	account, identityErr := authfile.CaptureLiveIdentity(fileSet)
	if identityErr != nil || !original.MatchesAccount(account) || original.CheckUnchanged(fileSet) != nil || checkSaved() != nil {
		return unavailable(), checkSaved
	}
	info, fetchErr := usage.NewAgyFetcher().Fetch(ctx, locator)
	if fetchErr != nil || info == nil || original.CheckUnchanged(fileSet) != nil || checkSaved() != nil {
		return unavailable(), checkSaved
	}
	// Quota belongs to the actual access grant used by the probe, not the old
	// saved grant or a later lookup of the same profile name.
	info.CredentialIdentity = account
	return info, checkSaved
}

// precheckNearLimit decides whether the account about to run is near its
// limit. Unmeasured quota is neither near the limit nor known to be fine.
// A reported Grok/Cursor limit stage is exhaustion even without a percentage.
func precheckNearLimit(tool string, u *usage.UsageInfo, threshold float64, model string) (nearLimit, measured bool) {
	if u != nil && (tool == "grok" || tool == "cursor") && u.LimitStage != "" {
		return true, true
	}
	if !u.QuotaKnownForModel(model, time.Now()) {
		return false, false
	}
	return u.IsNearLimitForModel(threshold, model), true
}

// precheckQuotaStatus names a quota row's state for a notice without
// repeating provider error text, which can carry credential material.
func precheckQuotaStatus(u *usage.UsageInfo, model string) string {
	if u == nil || u.QuotaStatus == "" {
		return usage.QuotaUnavailable
	}
	if u.Provider == "agy" && u.QuotaStatus == usage.QuotaOK && u.ScopedLimit(model) == nil {
		return "model group unavailable"
	}
	if until := u.QuotaValidUntil(model); !until.IsZero() && !time.Now().Before(until) {
		return "model quota reset since measurement"
	}
	return u.QuotaStatus
}
