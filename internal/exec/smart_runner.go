package exec

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authpool"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	caamdb "github.com/Dicklesworthstone/coding_agent_account_manager/internal/db"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/handoff"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/notify"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/pty"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/ratelimit"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/rotation"
	"github.com/charmbracelet/x/ansi"
	"golang.org/x/term"
)

// ExecCommand allows mocking exec.CommandContext in tests
var ExecCommand = exec.CommandContext

// SmartRunner orchestrates the auto-handoff flow for seamless profile switching.
// When a rate limit is detected in the CLI output, SmartRunner:
// 1. Records the limit and selects an untried backup within the retry budget
// 2. Waits for configured backoff and any explicit Retry-After deadline
// 3. Swaps auth files atomically
// 4. Injects the login command via PTY and waits for login completion
// 5. Notifies the user and continues execution
//
// On any failure, it rolls back to the original profile and shows manual instructions.
type SmartRunner struct {
	*Runner

	detector        *ratelimit.Detector
	rotation        *rotation.Selector
	vault           *authfile.Vault
	db              *caamdb.DB
	authPool        *authpool.AuthPool
	ptyController   pty.Controller
	loginHandler    handoff.LoginHandler
	handoffConfig   *config.HandoffConfig
	retryConfig     config.WrapConfig
	notifier        notify.Notifier
	beforeSelection func(context.Context, []string) error

	// Cooldown duration to apply when rate limit is detected
	cooldownDuration time.Duration

	// Serialize publication of a limit episode's deadline. Headers can arrive
	// after handoff selection starts; they must extend the original account's
	// cooldown without restarting its configured duration on every output packet.
	cooldownMu       sync.Mutex
	limitedProfile   string
	limitedIdentity  *authfile.AccountIdentity
	limitedAt        time.Time
	cooldownUntil    time.Time
	cooldownWatching bool

	// State (protected by mu)
	mu              sync.Mutex
	currentProfile  string
	previousProfile string // For rollback
	handoffCount    int
	handoffAttempts int
	rateLimitHit    bool
	triedProfiles   map[string]bool
	currentIdentity *authfile.AccountIdentity
	triedIdentities []*authfile.AccountIdentity
	identityError   error
	geminiLaunch    *authfile.GeminiLaunchPlan
	state           HandoffState
	loginGeneration uint64

	// WaitGroup to track background goroutines (handleRateLimit)
	wg sync.WaitGroup

	// Login detection channel
	loginDone chan loginResult
}

// loginResult captures the outcome of a login attempt.
type loginResult struct {
	success bool
	message string
}

// SmartRunnerOptions configures the SmartRunner.
type SmartRunnerOptions struct {
	HandoffConfig *config.HandoffConfig

	// RetryConfig is the effective provider retry policy. Nil uses defaults;
	// an explicit MaxRetries of zero disables automatic handoffs.
	RetryConfig      *config.WrapConfig
	Notifier         notify.Notifier
	Vault            *authfile.Vault
	DB               *caamdb.DB
	AuthPool         *authpool.AuthPool
	Rotation         *rotation.Selector
	CooldownDuration time.Duration
	// BeforeSelection refreshes selection evidence for the candidates before
	// recovery and again after backoff. Errors stop before swapping live auth
	// or consuming a handoff attempt. Nil keeps ordinary no-fetch behavior.
	BeforeSelection func(context.Context, []string) error
}

// NewSmartRunner creates a new SmartRunner.
func NewSmartRunner(runner *Runner, opts SmartRunnerOptions) *SmartRunner {
	// Without a notifier, alerts are dropped. (A zero TerminalNotifier has no
	// writer and would panic on the first handoff.)
	notifier := opts.Notifier
	if notifier == nil {
		notifier = notify.Nop()
	}
	if opts.Vault != nil && opts.Rotation != nil {
		opts.Rotation.SetVaultPath(opts.Vault.BasePath())
	}
	retryConfig := config.DefaultWrapConfig()
	if opts.RetryConfig != nil {
		retryConfig = *opts.RetryConfig
	}
	cooldownDuration := retryConfig.CooldownDuration.Duration()
	if opts.CooldownDuration > 0 {
		cooldownDuration = opts.CooldownDuration
	}

	return &SmartRunner{
		Runner:           runner,
		vault:            opts.Vault,
		db:               opts.DB,
		authPool:         opts.AuthPool,
		rotation:         opts.Rotation,
		handoffConfig:    opts.HandoffConfig,
		retryConfig:      retryConfig,
		notifier:         notifier,
		cooldownDuration: cooldownDuration,
		beforeSelection:  opts.BeforeSelection,
		triedProfiles:    make(map[string]bool),
		state:            Running,
		loginDone:        make(chan loginResult, 1),
	}
}

// Run executes the command with smart handoff capabilities.
func (r *SmartRunner) Run(ctx context.Context, opts RunOptions) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	if opts.Vault == nil {
		opts.Vault = r.vault
	}
	if err := checkNativeSelection(opts); err != nil {
		return err
	}
	// AGY's observation-only handler records cooldowns in the native vault
	// namespace. An isolated profile can name a different account, so retain
	// its ordinary runner path instead of attributing that quota to the vault.
	if opts.Provider.ID() == "agy" && !opts.UseGlobalEnv {
		return r.Runner.Run(ctx, opts)
	}
	// Claude Code is a full TUI application that manages its own terminal.
	// The nested PTY wrapper conflicts with its terminal handling, causing hangs.
	// Bypass SmartRunner entirely but still log the session for analytics.
	if opts.Provider.ID() == "claude" {
		r.currentProfile = opts.Profile.Name
		if r.db != nil {
			_ = r.db.Log(caamdb.Event{
				Type:        caamdb.EventActivate,
				Provider:    opts.Provider.ID(),
				ProfileName: r.currentProfile,
				Timestamp:   time.Now(),
			})
			startTime := time.Now()
			defer func() {
				duration := time.Since(startTime)
				finalCode := 0
				if err != nil {
					var exitErr *ExitCodeError
					if errors.As(err, &exitErr) {
						finalCode = exitErr.Code
					} else {
						finalCode = 1
					}
				}
				_ = r.db.RecordWrapSession(caamdb.WrapSession{
					Provider:        opts.Provider.ID(),
					ProfileName:     r.currentProfile,
					StartedAt:       startTime,
					EndedAt:         time.Now(),
					DurationSeconds: int(duration.Seconds()),
					ExitCode:        finalCode,
				})
			}()
		}
		return r.Runner.Run(ctx, opts)
	}

	// Initialize rate limit detector
	detector, err := ratelimit.NewDetector(
		ratelimit.ProviderFromString(opts.Provider.ID()),
		nil, // Use default patterns
	)
	if err != nil {
		return fmt.Errorf("create detector: %w", err)
	}
	r.detector = detector

	// Get login handler
	r.loginHandler = handoff.GetHandler(opts.Provider.ID())
	if r.loginHandler == nil {
		// Fallback to basic runner if no login handler (can't do handoff)
		return r.Runner.Run(ctx, opts)
	}

	r.mu.Lock()
	r.currentProfile = opts.Profile.Name
	r.previousProfile = ""
	r.handoffCount = 0
	r.handoffAttempts = 0
	r.rateLimitHit = false
	r.triedProfiles = make(map[string]bool)
	r.currentIdentity = nil
	r.triedIdentities = nil
	r.identityError = nil
	r.geminiLaunch = nil
	if opts.UseGlobalEnv && (opts.Provider.ID() == "gemini" && provider.GeminiExplicitAuthOverride(opts.Env) ||
		opts.Provider.ID() == "agy" && provider.AgyExplicitAuthOverride(opts.Env)) {
		r.currentProfile = "" // The explicit caller input no longer identifies this vault account.
	}
	r.state = Running
	r.mu.Unlock()

	// Log activation event
	if r.db != nil {
		_ = r.db.Log(caamdb.Event{
			Type:        caamdb.EventActivate,
			Provider:    opts.Provider.ID(),
			ProfileName: r.currentProfile,
			Timestamp:   time.Now(),
		})
	}

	// Track session
	startTime := time.Now()
	defer func() {
		if r.db != nil {
			duration := time.Since(startTime)
			// Determine final exit code from error
			finalCode := 0
			if err != nil {
				var exitErr *ExitCodeError
				// Check if it's an ExitCodeError (wrapper type in this package)
				if errors.As(err, &exitErr) {
					finalCode = exitErr.Code
				} else {
					finalCode = 1 // Generic error
				}
			}

			session := caamdb.WrapSession{
				Provider:        opts.Provider.ID(),
				ProfileName:     r.currentProfile, // Use the final profile
				StartedAt:       startTime,
				EndedAt:         time.Now(),
				DurationSeconds: int(duration.Seconds()),
				ExitCode:        finalCode,
				RateLimitHit:    r.rateLimitHit,
			}
			if r.handoffCount > 0 {
				session.Notes = fmt.Sprintf("handoffs: %d", r.handoffCount)
			}
			_ = r.db.RecordWrapSession(session)
		}
	}()

	// Vault account names do not identify isolated profiles or their locks.
	if !opts.UseGlobalEnv && !opts.NoLock {
		if err := opts.Profile.LockWithCleanup(); err != nil {
			return fmt.Errorf("lock profile: %w", err)
		}
		defer opts.Profile.Unlock()
		if err := reloadLockedProfile(opts.Profile, opts.Provider.ID()); err != nil {
			return fmt.Errorf("reload locked profile: %w", err)
		}
	}

	// Get env. Honor UseGlobalEnv exactly like Runner.Run does (issue #64):
	// vault-based runs (`caam run`) swap auth files inside the REAL home, so
	// injecting the provider's isolated-profile env (HOME, CODEX_HOME, ...)
	// would point the tool at a profile directory that is not logged in.
	var environment provider.EnvironmentChanges
	var nativePlan *provider.NativeLaunchPlan
	if opts.UseGlobalEnv {
		var expected *authfile.AccountIdentity
		if opts.NativeSelection != nil {
			expected = opts.NativeSelection.Identity
		}
		nativePlan, err = provider.NativeEnvironment(ctx, opts.Provider.ID(), opts.WorkDir, expected, opts.Env)
		if err != nil {
			return err
		}
		environment = nativePlan.Environment
	} else {
		if preparer, ok := opts.Provider.(provider.ProfileRunPreparer); ok {
			if err := preparer.PrepareRun(ctx, opts.Profile); err != nil {
				return fmt.Errorf("prepare %s launch: %w", opts.Provider.ID(), err)
			}
		}
		environment, err = provider.ProfileEnvironmentInDir(ctx, opts.Provider, opts.Profile, opts.WorkDir)
		if err != nil {
			return fmt.Errorf("get provider env: %w", err)
		}
	}

	// Freeze the account that this child will use before it can refresh native
	// credentials or another command replaces the saved profile of that name.
	// An isolated launch remains usable, but cannot hand off through the native
	// vault: the two namespaces need not refer to the same account.
	if nativePlan != nil && nativePlan.Gemini != nil {
		r.geminiLaunch = nativePlan.Gemini
		r.currentIdentity, r.identityError = nativePlan.Identity, nil
		if nativePlan.Gemini.AuthType() != "oauth-personal" {
			r.identityError = fmt.Errorf("automatic Gemini handoff cannot replace an API key in an already-running process; restart with the selected account")
		}
	} else {
		r.currentIdentity, r.identityError = captureHandoffIdentity(opts)
	}

	childEnv := provider.MergeEnvironment(os.Environ(), environment, opts.Env)
	checkIsolatedRenewal, err := captureIsolatedRenewal(opts, childEnv)
	if err != nil {
		return fmt.Errorf("isolated credential cannot launch: %w", err)
	}

	// Build command
	bin := opts.Provider.DefaultBin()
	cmd := ExecCommand(ctx, bin, opts.Args...)

	cmd.Env = childEnv
	if opts.WorkDir != "" {
		cmd.Dir = opts.WorkDir
	}
	if preparer, ok := opts.Provider.(provider.RunCommandPreparer); ok {
		if err := preparer.PrepareRunCommand(ctx, cmd); err != nil {
			return fmt.Errorf("prepare %s command: %w", opts.Provider.ID(), err)
		}
	}

	// Terminal proxying (issue #74): when stdin is a real terminal, the child's
	// PTY is created at that terminal's size and follows it, the terminal is
	// switched to raw mode so keystrokes reach the child un-echoed and
	// un-interpreted, and stdin is relayed into the PTY. See terminal_proxy.go.
	stdinFd := int(os.Stdin.Fd())
	interactive := term.IsTerminal(stdinFd)
	ptyOpts := pty.DefaultOptions()
	if interactive {
		if rows, cols, ok := terminalSize(stdinFd); ok {
			ptyOpts.Rows, ptyOpts.Cols = rows, cols
		}
	}

	// Create PTY controller
	ctrl, err := pty.NewController(cmd, ptyOpts)
	if err != nil {
		return fmt.Errorf("create pty controller: %w", err)
	}
	r.ptyController = ctrl
	defer ctrl.Close()

	// Start the PTY (this executes the command)
	if err := nativePlan.CheckUnchanged(ctx); err != nil {
		return fmt.Errorf("native authentication changed before starting the command: %w", err)
	}
	if err := checkNativeSelection(opts); err != nil {
		return err
	}
	if err := checkIsolatedRenewal(); err != nil {
		return fmt.Errorf("isolated credential changed before launch: %w", err)
	}
	if err := environment.CheckUnchanged(ctx); err != nil {
		return fmt.Errorf("profile environment changed before launch: %w", err)
	}
	if err := ctrl.Start(); err != nil {
		return fmt.Errorf("start pty: %w", err)
	}

	// restoreTerminal puts the real terminal back into its pre-run state. It
	// is called explicitly as soon as the child has exited (before anything
	// else is printed) and deferred as a safety net for early returns.
	restoreTerminal := func() {}
	if interactive {
		if state, rawErr := term.MakeRaw(stdinFd); rawErr == nil {
			var once sync.Once
			restoreTerminal = func() {
				once.Do(func() { _ = term.Restore(stdinFd, state) })
			}
		}
		stopResize := watchTerminalResize(stdinFd, ctrl)
		defer stopResize()
	}
	defer restoreTerminal()

	// Relay input into the child's PTY. This runs for pipes as well as
	// terminals so `echo prompt | caam run ...` reaches the tool; the goroutine
	// ends when stdin is exhausted or the PTY closes.
	go relayStdin(os.Stdin, ctrl)

	var capture *codexSessionCapture
	if opts.Provider.ID() == "codex" {
		capture = &codexSessionCapture{}
	}

	// Start output monitoring in background
	monitorCtx, cancelMonitor := context.WithCancel(ctx)
	defer cancelMonitor()
	monitorDone := make(chan struct{})

	var observer func(string)
	if capture != nil {
		observer = capture.ObserveLine
	}
	go r.monitorOutput(monitorCtx, ctrl, monitorDone, observer)

	// Wait for command completion using the controller's Wait method
	exitCode, waitErr := ctrl.Wait()

	// Cancel monitor context, wait for monitor to stop, then wait for any handoff goroutines.
	cancelMonitor()
	<-monitorDone
	r.wg.Wait()

	// The child is gone and its output fully drained: give the terminal back
	// before any further (cooked-mode) output such as warnings below.
	restoreTerminal()

	// Only isolated launches own this profile's saved session metadata.
	if !opts.UseGlobalEnv {
		now := time.Now()
		opts.Profile.LastUsedAt = now
		if capture != nil {
			if sessionID := capture.ID(); sessionID != "" {
				opts.Profile.LastSessionID = sessionID
				opts.Profile.LastSessionTS = now.UTC()
			}
		}
		if saveErr := opts.Profile.Save(); saveErr != nil {
			fmt.Fprintf(os.Stderr, "Warning: failed to save profile metadata: %v\n", saveErr)
		}
	}

	if waitErr != nil {
		return fmt.Errorf("command failed: %w", waitErr)
	}
	if exitCode != 0 {
		return &ExitCodeError{Code: exitCode}
	}

	return nil
}

func captureHandoffIdentity(opts RunOptions) (*authfile.AccountIdentity, error) {
	if !opts.UseGlobalEnv {
		return nil, fmt.Errorf("automatic vault handoff requires a native account launch; isolated profiles use separate credentials")
	}
	if opts.Provider.ID() == "gemini" && provider.GeminiExplicitAuthOverride(opts.Env) {
		return nil, fmt.Errorf("automatic vault handoff is unavailable with an explicit Gemini authentication override")
	}
	if opts.Provider.ID() == "agy" && provider.AgyExplicitAuthOverride(opts.Env) {
		return nil, fmt.Errorf("automatic vault handoff is unavailable with an explicit Antigravity authentication override")
	}
	// Explicit caller overrides are honored at launch. A different home or
	// credential would make both our native observation and vault swap apply
	// to a different account from the child, so only handoff is disabled.
	credentialKeys := provider.CredentialEnvironment(opts.Provider.ID(), provider.AuthModeOAuth, nil).Unset
	pathKeys := []string{"HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "XDG_CONFIG_HOME"}
	switch opts.Provider.ID() {
	case "claude":
		pathKeys = append(pathKeys, "CLAUDE_CONFIG_DIR")
	case "codex":
		pathKeys = append(pathKeys, "CODEX_HOME")
	case "gemini", "agy":
		pathKeys = append(pathKeys, "GEMINI_HOME", "GEMINI_CLI_HOME")
	}
	equalKey := func(a, b string) bool {
		return a == b || runtime.GOOS == "windows" && strings.EqualFold(a, b)
	}
	for key, value := range opts.Env {
		for _, credentialKey := range credentialKeys {
			if equalKey(key, credentialKey) && value != "" {
				return nil, fmt.Errorf("automatic vault handoff is unavailable with an explicit credential override (%s)", credentialKey)
			}
		}
		for _, pathKey := range pathKeys {
			if equalKey(key, pathKey) && value != os.Getenv(pathKey) {
				return nil, fmt.Errorf("automatic vault handoff is unavailable with an explicit authentication path override (%s)", pathKey)
			}
		}
	}
	fileSet, ok := authfile.GetAuthFileSet(opts.Provider.ID())
	if !ok {
		return nil, fmt.Errorf("unknown provider file set")
	}
	identity, err := authfile.CaptureLiveIdentity(fileSet)
	if err != nil {
		return nil, fmt.Errorf("cannot observe the native account for automatic handoff: %w", err)
	}
	return identity, nil
}

// handleRateLimit handles the rate limit detection and handoff flow.
func (r *SmartRunner) handleRateLimit(ctx context.Context) {
	r.mu.Lock()
	if r.state != Running {
		r.mu.Unlock()
		return // Already handling or failed
	}
	r.state = RateLimited
	currentProfile := r.currentProfile
	currentIdentity := r.currentIdentity
	identityError := r.identityError
	r.rateLimitHit = true
	r.triedProfiles[currentProfile] = true
	if currentIdentity != nil {
		r.triedIdentities = append(r.triedIdentities, currentIdentity)
	}
	attempt := r.handoffAttempts
	// Bind later headers before the monitor can observe RateLimited. A
	// previous episode may have belonged to a different account.
	r.startRateLimitCooldown(currentProfile, currentIdentity)
	r.mu.Unlock()

	if r.db != nil {
		_ = r.db.Log(caamdb.Event{
			Type:        caamdb.EventError,
			Provider:    r.loginHandler.Provider(),
			ProfileName: currentProfile,
			Timestamp:   time.Now(),
			Details:     map[string]any{"operation": "session", "reason": "rate_limit"},
		})
	}

	// A known-limited account stays unavailable even if there is no backup,
	// retries are disabled, or a later handoff fails. The in-session tried set
	// also protects callers that do not have a database or persistent cooldown.
	r.extendRateLimitCooldown()
	if !r.retryConfig.ShouldRetry(attempt) {
		r.failWithManual("retry budget exhausted after %d handoff attempts", attempt)
		return
	}
	if err := ctx.Err(); err != nil {
		r.failWithManual("context cancelled before handoff: %v", err)
		return
	}
	// A shell login command is not a native in-session transition. Refuse
	// unsupported providers before selecting a backup, spending a retry, or
	// changing any credential. The observed account still keeps its cooldown.
	if err := r.loginHandler.PreflightLogin(); err != nil {
		r.failWithManual("%v", err)
		return
	}
	if identityError != nil {
		r.failWithManual("%v", identityError)
		return
	}
	if r.vault == nil || r.rotation == nil {
		r.failWithManual("no backup selection is configured")
		return
	}

	// Notify detection
	r.notifyHandoff(currentProfile, "selecting backup...")

	// Get file set
	fileSet, ok := authfile.GetAuthFileSet(r.loginHandler.Provider())
	if !ok {
		r.failWithManual("unknown provider file set")
		return
	}

	spmConfig, err := config.LoadSPMConfig()
	if err != nil {
		r.failWithManual("load activation safety settings: %v", err)
		return
	}
	switchOptions := authfile.SwitchOptions{
		BackupMode:      spmConfig.Safety.AutoBackupBeforeSwitch,
		MaxAutoBackups:  spmConfig.Safety.MaxAutoBackups,
		CaptureRecovery: true,
	}
	r.previousProfile = ""

	// Select and validate a target before preserving or changing live auth.
	r.setState(SelectingBackup)

	r.mu.Lock()
	tried := maps.Clone(r.triedProfiles)
	excluded := append([]*authfile.AccountIdentity(nil), r.triedIdentities...)
	r.mu.Unlock()
	switchOptions.ExcludedIdentities = excluded

	selection, err := r.selectHandoffBackup(ctx, fileSet, tried, excluded, "")
	if err != nil {
		r.failWithManual("no backup available: %v", err)
		return
	}
	if selection == nil {
		r.failWithManual("no other profiles available")
		return
	}
	nextProfile := selection.Selected

	backoff := r.retryConfig.NextDelay(attempt)
	delay := ratelimit.RetryDelay(backoff, r.retryAfter(), time.Now())
	r.notifyHandoff(currentProfile, nextProfile,
		fmt.Sprintf("Rate limit on %s; retrying with %s after %s.", currentProfile, nextProfile, delay.Round(time.Millisecond)))
	if err := r.waitBeforeHandoff(ctx, backoff); err != nil {
		r.failWithManual("context cancelled before handoff: %v", err)
		return
	}
	// Expiry, quota, provider verdicts, and cooldowns can change during the wait.
	// Recheck the chosen target before consuming a retry or changing live auth.
	selection, err = r.selectHandoffBackup(ctx, fileSet, tried, excluded, nextProfile)
	if err != nil {
		r.failWithManual("selected profile is no longer launchable: %v", err)
		return
	}
	if selection == nil {
		r.failWithManual("no other profiles available after backoff")
		return
	}
	nextProfile = selection.Selected
	switchOptions.ExpectedIncoming = selection.QuotaIdentity
	switchOptions.QuotaValidUntil = selection.QuotaValidUntil
	if err := ctx.Err(); err != nil {
		r.failWithManual("context cancelled before handoff: %v", err)
		return
	}
	if r.geminiLaunch != nil {
		switchOptions.GeminiHandoff, err = r.geminiLaunch.PrepareHandoff(r.vault, fileSet, nextProfile)
		if err != nil {
			r.failWithManual("selected account cannot be used by the running Gemini process: %v", err)
			return
		}
	}
	if err := ctx.Err(); err != nil {
		r.failWithManual("context cancelled before handoff: %v", err)
		return
	}
	// Charge attempts before changing auth, including failed swaps and logins.
	// Never select a failed handoff target again after rollback in this session.
	r.mu.Lock()
	r.handoffAttempts++
	r.triedProfiles[nextProfile] = true
	r.mu.Unlock()

	// 4. Preserve the verified live owner and swap auth files. The profile
	// label recorded at process startup may no longer own the live login.
	r.setState(SwappingAuth)
	switchResult, err := r.vault.Switch(fileSet, nextProfile, switchOptions)
	if switchResult != nil {
		r.previousProfile = switchResult.AutoBackup
		if r.previousProfile == "" {
			r.previousProfile = switchResult.ResnapshottedProfile
		}
		if r.previousProfile == "" {
			r.previousProfile = switchResult.PreviousProfile
		}
		for _, warning := range switchResult.Warnings {
			fmt.Fprintf(os.Stderr, "Warning: %s\n", warning)
		}
	}
	defer func() {
		if r.getState() != HandoffFailed || switchResult == nil {
			return
		}
		if switchResult.RestoreStarted {
			r.rollback(fileSet, switchResult, currentIdentity)
		} else if switchResult.KeptLive {
			// A native login may have installed the selected account during
			// backoff. Keeping its files does not establish which account the
			// running process uses when the in-session transition fails.
			r.mu.Lock()
			r.currentProfile = ""
			r.currentIdentity = nil
			r.mu.Unlock()
		}
	}()
	if err != nil {
		r.failWithManual("auth swap failed: %v", err)
		return
	}
	var installedRenewal *authfile.LiveAuthSnapshot
	if fileSet.Tool == "gemini" {
		installedRenewal, err = authfile.CaptureLiveAuth(fileSet)
		if err != nil {
			r.failWithManual("capture installed Gemini authentication: %v", err)
			return
		}
	}
	r.mu.Lock()
	r.currentProfile = nextProfile
	r.currentIdentity = switchResult.InstalledIdentity
	if r.currentIdentity != nil {
		// Failed login attempts must also exclude aliases after rollback.
		r.triedIdentities = append(r.triedIdentities, r.currentIdentity)
	}
	r.mu.Unlock()
	if err := ctx.Err(); err != nil {
		r.failWithManual("context cancelled before login: %v", err)
		return
	}
	if switchOptions.GeminiHandoff != nil {
		if err := switchOptions.GeminiHandoff.CheckInstalled(fileSet, switchResult.InstalledIdentity); err != nil {
			r.failWithManual("Gemini authentication changed before login: %v", err)
			return
		}
	}

	// 5. Start a fresh login observation before injecting the command.
	r.setState(LoggingIn)
	if installedRenewal != nil {
		if err := installedRenewal.CheckUnchanged(fileSet); err != nil {
			r.failWithManual("installed Gemini authentication changed before login: %v", err)
			return
		}
		if err := installedRenewal.CheckRenewal(r.vault); err != nil {
			r.failWithManual("installed Gemini renewal cannot login: %v", err)
			return
		}
	}
	if err := r.loginHandler.TriggerLogin(r.ptyController); err != nil {
		r.failWithManual("login trigger failed: %v", err)
		return
	}

	// 6. Wait for login completion (monitorOutput detects success/failure and signals via loginDone)
	loginTimeout := 30 * time.Second
	if r.handoffConfig != nil && r.handoffConfig.DebounceDelay.Duration() > 0 {
		loginTimeout = r.handoffConfig.DebounceDelay.Duration() * 10 // 10x debounce as timeout
		if loginTimeout < 30*time.Second {
			loginTimeout = 30 * time.Second
		}
	}

	select {
	case result := <-r.loginDone:
		if !result.success {
			r.failWithManual("login failed: %s", result.message)
			return
		}
	case <-time.After(loginTimeout):
		r.failWithManual("login timed out after %v", loginTimeout)
		return
	case <-ctx.Done():
		r.failWithManual("context cancelled during login")
		return
	}
	// Success and cancellation can become ready together. Cancellation must
	// still recover the outgoing login instead of completing another handoff.
	if err := ctx.Err(); err != nil {
		r.failWithManual("context cancelled during login: %v", err)
		return
	}
	// Login output cannot establish which account the native login selected.
	// Confirm its current credential against the immutable installed account
	// before recording success or attributing another limit to that account.
	completedIdentity, err := r.vault.ConfirmLiveAccount(ctx, fileSet, switchResult.InstalledIdentity)
	if err == nil && switchOptions.GeminiHandoff != nil {
		err = switchOptions.GeminiHandoff.CheckInstalled(fileSet, completedIdentity)
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		r.mu.Lock()
		r.currentProfile = ""
		r.currentIdentity = nil
		r.mu.Unlock()
		r.failWithManual("login account could not be confirmed: %v", err)
		return
	}

	// 7. Success!
	r.setState(LoginComplete)
	r.mu.Lock()
	r.currentProfile = nextProfile
	r.currentIdentity = completedIdentity
	r.triedIdentities = append(r.triedIdentities, completedIdentity)
	r.handoffCount++
	r.mu.Unlock()

	if r.db != nil {
		_ = r.db.Log(caamdb.Event{
			Type:        caamdb.EventSwitch,
			Provider:    r.loginHandler.Provider(),
			ProfileName: nextProfile,
			Timestamp:   time.Now(),
			Details:     map[string]any{"from": currentProfile, "reason": "rate_limit"},
		})
	}

	r.notifier.Notify(&notify.Alert{
		Level:   notify.Info,
		Title:   "Profile switched",
		Message: fmt.Sprintf("Switched to %s. Continue working.", nextProfile),
	})

	// Reset detector state so we don't immediately trigger again
	r.detector.Reset()
	r.setState(Running)
}

// selectHandoffBackup removes saved Gemini accounts that the existing child
// cannot use before ranking or quota requests. Changes during refresh cause
// another selection pass, not a consumed retry or a forced manual failure
// while a compatible OAuth backup is still available.
func (r *SmartRunner) selectHandoffBackup(ctx context.Context, fileSet authfile.AuthFileSet, tried map[string]bool, excluded []*authfile.AccountIdentity, preferred string) (*rotation.Result, error) {
	if r.geminiLaunch == nil {
		return r.rotation.SelectBackup(ctx, r.vault, fileSet.Tool, tried, excluded, preferred, r.beforeSelection)
	}
	candidates, err := r.vault.ListCandidates(fileSet.Tool)
	if err != nil {
		return nil, err
	}
	var incompatible error
	excludeIncompatible := func(names []string) bool {
		changed := false
		for _, name := range names {
			if tried[name] {
				continue
			}
			if _, err := r.geminiLaunch.PrepareHandoff(r.vault, fileSet, name); err != nil {
				tried[name] = true
				changed = true
				incompatible = err
			}
		}
		return changed
	}
	excludeIncompatible(candidates)
	reselect := errors.New("gemini backup environment changed during eligibility refresh")
	refresh := func(ctx context.Context, names []string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if excludeIncompatible(names) {
			return reselect
		}
		if r.beforeSelection != nil {
			if err := r.beforeSelection(ctx, names); err != nil {
				return err
			}
		}
		if excludeIncompatible(names) {
			return reselect
		}
		return ctx.Err()
	}
	for {
		before := len(tried)
		selection, err := r.rotation.SelectBackup(ctx, r.vault, fileSet.Tool, tried, excluded, preferred, refresh)
		if !errors.Is(err, reselect) {
			if selection == nil && err == nil && incompatible != nil {
				return nil, fmt.Errorf("no backup matches the running Gemini authentication environment: %w", incompatible)
			}
			return selection, err
		}
		if len(tried) <= before {
			return nil, err // A repeated pass must exclude at least one candidate.
		}
		preferred = ""
	}
}

func (r *SmartRunner) retryAfter() time.Time {
	if r.detector == nil {
		return time.Time{}
	}
	return r.detector.RetryAfter()
}

func (r *SmartRunner) startRateLimitCooldown(profile string, account *authfile.AccountIdentity) {
	r.cooldownMu.Lock()
	defer r.cooldownMu.Unlock()
	r.limitedProfile = profile
	r.limitedIdentity = account
	r.limitedAt = time.Now()
	r.cooldownUntil = time.Time{}
	r.cooldownWatching = true
}

func (r *SmartRunner) watchingRateLimitCooldown() bool {
	r.cooldownMu.Lock()
	defer r.cooldownMu.Unlock()
	return r.cooldownWatching
}

func (r *SmartRunner) extendRateLimitCooldown() {
	r.cooldownMu.Lock()
	defer r.cooldownMu.Unlock()
	r.recordRateLimitCooldownLocked()
}

// Both the persisted selector and the in-memory pool must respect the server's
// longer deadline, even when the local cooldown or automatic retries are zero.
// Keep the original hit time so fragmented headers record one limit episode.
func (r *SmartRunner) recordRateLimitCooldownLocked() {
	if !r.cooldownWatching || r.limitedProfile == "" || r.limitedAt.IsZero() {
		return
	}
	now := time.Now()
	until := r.limitedAt.Add(r.cooldownDuration)
	if retryAfter := r.retryAfter(); retryAfter.After(until) {
		until = retryAfter
	}
	if r.detector != nil {
		if quotaReset := r.detector.QuotaReset(); quotaReset.After(until) {
			until = quotaReset
		}
	}
	if !until.After(now) || !until.After(r.cooldownUntil) {
		return
	}
	providerID := r.loginHandler.Provider()
	if r.authPool != nil {
		// The pool is indexed by a mutable name. Preserve its old deadline
		// without attributing another account's restriction to this attempt.
		poolUntil := until
		if previous := r.authPool.GetProfile(providerID, r.limitedProfile); previous != nil && previous.CooldownUntil.After(poolUntil) {
			poolUntil = previous.CooldownUntil
		}
		r.authPool.SetCooldown(providerID, r.limitedProfile, poolUntil.Sub(now))
	}
	if r.db != nil {
		// Account lookup retains the longest matching history, including
		// restrictions recorded by another CAAM process.
		if _, err := r.db.SetAccountCooldown(providerID, r.limitedProfile, r.limitedAt, until.Sub(r.limitedAt), "auto-detected via SmartRunner", r.limitedIdentity); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: failed to record rate limit cooldown: %v\n", err)
		}
	}
	r.cooldownUntil = until
}

// Keep backoff interruptible while the child continues to own its terminal.
// A Retry-After header received during the wait may extend its deadline.
func (r *SmartRunner) waitBeforeHandoff(ctx context.Context, backoff time.Duration) error {
	backoffUntil := time.Now().Add(backoff)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		now := time.Now()
		delay := ratelimit.RetryDelay(backoffUntil.Sub(now), r.retryAfter(), now)
		if delay <= 0 {
			return nil
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (r *SmartRunner) rollback(fileSet authfile.AuthFileSet, switched *authfile.SwitchResult, previousIdentity *authfile.AccountIdentity) {
	// The saved profile name is only a recovery reference. It can have changed
	// during login, and rereading native auth now could adopt another user's
	// login as our own. Use the immutable recovery captured by the switch.
	r.mu.Lock()
	r.currentProfile = ""
	r.currentIdentity = nil
	r.mu.Unlock()
	if switched == nil || switched.Recovery == nil {
		r.failWithManual("guarded rollback is unavailable; inspect the preserved outgoing login before recovering manually")
		return
	}
	fmt.Fprintln(os.Stderr, "Restoring the captured outgoing login...")
	if err := r.vault.RecoverSwitch(fileSet, switched.Recovery); err != nil {
		r.failWithManual("rollback stopped to preserve changed authentication: %v", err)
		return
	}
	// An independent native login may have replaced the process's account
	// before handoff began. Preserve that outgoing generation, but do not
	// attribute the still-running process or its next cooldown to its owner.
	if !previousIdentity.SameAccount(switched.Recovery.PreviousIdentity()) {
		r.failWithManual("outgoing native authentication was restored, but its account could not be matched to the running session; continue manually")
		return
	}
	// Recovery directories are never routable account identities. Resolve the
	// restored files against the current vault rather than assigning an
	// _backup_ directory to the running session or its next cooldown.
	owner, err := r.vault.CurrentProfile(fileSet)
	if err != nil || owner == "" || authfile.IsSystemProfile(owner) {
		r.failWithManual("outgoing native authentication was restored, but its named owner is unknown; continue manually")
		return
	}
	r.mu.Lock()
	r.currentProfile = owner
	r.currentIdentity = previousIdentity
	r.mu.Unlock()
	r.detector.Reset()
	r.setState(Running)
}

func (r *SmartRunner) failWithManual(format string, args ...interface{}) {
	r.setState(HandoffFailed)
	msg := fmt.Sprintf(format, args...)
	action := "Run 'caam ls' to see available profiles, then 'caam activate <provider> <profile>'"
	if r.loginHandler != nil && r.loginHandler.Provider() == "codex" {
		action = "Exit Codex, run 'caam activate codex <profile>' in your shell, then use 'codex resume' to choose this session"
	} else if r.loginHandler != nil && r.loginHandler.Provider() == "agy" {
		action = "Exit agy, run 'caam next agy --dry-run' to find an available profile, activate it with 'caam activate agy <profile>', then restart agy"
	}

	r.notifier.Notify(&notify.Alert{
		Level:   notify.Warning,
		Title:   "Auto-handoff failed",
		Message: msg,
		Action:  action,
	})

	fmt.Fprintf(os.Stderr, "\n[caam] Auto-handoff failed: %s\n", msg)
}

func (r *SmartRunner) notifyHandoff(from, to string, msg ...string) {
	message := fmt.Sprintf("Rate limit on %s, switching to %s...", from, to)
	if len(msg) > 0 {
		message = msg[0]
	}
	r.notifier.Notify(&notify.Alert{
		Level:   notify.Info,
		Title:   "Switching profiles",
		Message: message,
	})
}

func (r *SmartRunner) setState(s HandoffState) {
	r.mu.Lock()
	if s == SwappingAuth || s == Running {
		// Once credentials may have changed, later output cannot extend the
		// outgoing account's limit episode. A failed pre-switch selection,
		// including disabled retries, still accepts trailing server headers.
		r.cooldownMu.Lock()
		r.cooldownWatching = false
		r.cooldownMu.Unlock()
	}
	if s == LoggingIn {
		// A new login may start without an intervening output packet. Its
		// buffered text and queued outcome must not belong to the old attempt.
		r.loginGeneration++
		r.drainLoginDone()
	}
	r.state = s
	r.mu.Unlock()
}

func (r *SmartRunner) getState() HandoffState {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state
}

func (r *SmartRunner) drainLoginDone() {
	for {
		select {
		case <-r.loginDone:
			continue
		default:
			return
		}
	}
}

const maxLoginLineBytes = 64 * 1024

// loginOutputBuffer assembles logical lines before interpreting login output.
// PTY packets can split both words and ANSI sequences. Completed lines are
// discarded, so a preceding "not logged in" prompt cannot suppress a later
// successful login. Success requires a complete record (CR, LF, or final EOF);
// an unfinished live line can still gain a contradictory failure suffix. Empty
// PTY reads are not record boundaries. Explicit failures are recognized at once.
// Oversized lines are ignored through their next delimiter, rather than trimming
// away a negation and treating the suffix as success.
type loginOutputBuffer struct {
	line    []byte
	discard bool
}

func (b *loginOutputBuffer) observe(handler handoff.LoginHandler, output string) (loginResult, bool) {
	var result loginResult
	matched := false
	for len(output) > 0 {
		end := strings.IndexAny(output, "\r\n")
		part := output
		if end >= 0 {
			part = output[:end]
		}
		if !b.discard {
			if len(part) > maxLoginLineBytes-len(b.line) {
				b.line = b.line[:0]
				b.discard = true
			} else {
				b.line = append(b.line, part...)
				line := ansi.Strip(string(b.line))
				if failed, message := handler.IsLoginFailed(line); failed {
					result, matched = loginResult{message: message}, true
				} else if end >= 0 && (!matched || result.success) && handler.IsLoginComplete(line) {
					result, matched = loginResult{success: true}, true
				}
			}
		}
		if end < 0 {
			break
		}
		b.line = b.line[:0]
		b.discard = false
		output = output[end+1:]
	}
	// A failure in the same batch outranks success text, including messages
	// that quote the state the failed login was supposed to reach.
	return result, matched
}

func (r *SmartRunner) monitorOutput(ctx context.Context, ctrl pty.Controller, done chan<- struct{}, observer func(string)) {
	defer close(done)
	// Create an observing writer to handle split packets and buffering
	// Use a local flag to prevent repeated dispatching within this loop context
	dispatched := false
	var loginOutput loginOutputBuffer
	var loginGeneration uint64
	loginReported := false
	observeLogin := func(output string, generation uint64) {
		if result, matched := loginOutput.observe(r.loginHandler, output); matched {
			r.mu.Lock()
			// The handoff may have timed out or begun another login
			// while this record was being inspected.
			if r.state == LoggingIn && r.loginGeneration == generation {
				select {
				case r.loginDone <- result:
				default:
				}
				loginReported = true
			}
			r.mu.Unlock()
		}
	}

	writer := ratelimit.NewObservingWriter(r.detector, observer)
	dispatch := func() {
		if !dispatched && r.getState() == Running && r.detector.Detected() {
			dispatched = true
			r.wg.Add(1)
			go func() {
				defer r.wg.Done()
				r.handleRateLimit(ctx)
			}()
		}
	}
	defer func() {
		writer.Flush()
		if state := r.getState(); state == RateLimited || state == SelectingBackup || state == HandoffFailed {
			r.extendRateLimitCooldown()
		}
		dispatch()
	}()

	// draining indicates context was cancelled and we're draining remaining PTY output
	draining := false

	for {
		// Poll for output (ReadOutput is non-blocking with timeout)
		output, err := ctrl.ReadOutput()
		// A final read can return both bytes and EOF. Process those bytes
		// through the normal output and rate-limit paths before stopping.
		if output != "" {
			os.Stdout.Write([]byte(output))

			r.mu.Lock()
			state := r.state
			generation := r.loginGeneration
			r.mu.Unlock()
			if generation != loginGeneration {
				loginOutput = loginOutputBuffer{}
				loginGeneration = generation
				loginReported = false
			}

			if state == Running {
				// If detector was reset (e.g. after successful handoff), allow new dispatch
				if !r.detector.Detected() {
					dispatched = false
				}

				// Process the whole packet before dispatch so headers following
				// the error line are visible to the retry wait.
				writer.Write([]byte(output))
				dispatch()
			} else if state == RateLimited || state == SelectingBackup ||
				(state == HandoffFailed && r.watchingRateLimitCooldown()) {
				// The process still owns its original account during backoff
				// or after selection fails. Keep trailing server headers even
				// when there is no backup or automatic retries are disabled.
				writer.Write([]byte(output))
				r.extendRateLimitCooldown()
			} else if state == LoggingIn && !loginReported {
				observeLogin(output, generation)
			}
		}

		if err != nil {
			if errors.Is(err, io.EOF) {
				r.mu.Lock()
				state := r.state
				generation := r.loginGeneration
				r.mu.Unlock()
				if state == LoggingIn && generation == loginGeneration && !loginReported {
					// Only EOF completes a pending final line. Reuse the
					// guarded publisher so an old attempt or an already
					// reported outcome cannot complete this login.
					observeLogin("\n", generation)
				}
			}
			break
		}

		// Check context cancellation
		if !draining {
			select {
			case <-ctx.Done():
				// Context cancelled, but continue draining PTY buffer until EOF
				// Set a deadline to prevent infinite draining if process doesn't exit
				draining = true
				go func() {
					time.Sleep(5 * time.Second)
					// Force close PTY if still draining after timeout
					ctrl.Close()
				}()
			case <-time.After(10 * time.Millisecond):
				// Yield
			}
		}
		// In drain mode, continue looping without delay until ReadOutput returns EOF
	}
}
