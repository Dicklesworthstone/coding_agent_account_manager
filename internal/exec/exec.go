// Package exec handles running AI CLI tools with profile isolation.
package exec

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/codexconfig"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/passthrough"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/ratelimit"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/rotation"
	"golang.org/x/term"
)

// Runner executes AI CLI tools with profile isolation.
type Runner struct {
	registry *provider.Registry
}

// NewRunner creates a new runner with the given provider registry.
func NewRunner(registry *provider.Registry) *Runner {
	return &Runner{registry: registry}
}

// RunOptions configures the exec behavior.
type RunOptions struct {
	// Profile is the profile to use.
	Profile *profile.Profile

	// Provider is the provider to use.
	Provider provider.Provider

	// Args are the arguments to pass to the CLI.
	Args []string

	// WorkDir is the working directory.
	WorkDir string

	// NoLock disables isolated profile locking.
	NoLock bool

	// Env are explicit caller overrides, applied after the selected profile's
	// paths and inherited-credential filtering. They may intentionally change
	// a credential or path; ambient variables do not have that priority.
	Env map[string]string

	// OnRateLimit is called when a rate limit is detected in command output.
	// It is invoked asynchronously and at most once per run.
	OnRateLimit func(ctx context.Context) error

	// RateLimitDelay debounces the rate limit callback to avoid rapid triggers.
	// If zero, the callback fires immediately.
	RateLimitDelay time.Duration

	// UseGlobalEnv disables directory isolation (HOME, etc.), forcing the tool
	// to use the global user environment. This is required for vault-based
	// auth file swapping (caam run). Profile supplies only the vault account
	// identity: no isolated profile is locked, reloaded, or saved.
	UseGlobalEnv bool

	// NativeSelection optionally binds a native launch to the current login
	// that passed live health, quota and cooldown checks. Its snapshot must
	// still match immediately before starting the child.
	NativeSelection *rotation.NativeSelection

	// Vault supplies this installation's consumed-renewal evidence for an
	// isolated launch. Nil uses the ordinary default vault, independently of
	// the child's redirected HOME. It never substitutes a named vault grant.
	Vault *authfile.Vault
}

func checkNativeSelection(opts RunOptions) error {
	selected := opts.NativeSelection
	if selected == nil {
		return nil
	}
	if !opts.UseGlobalEnv || opts.Provider == nil || opts.Profile == nil ||
		selected.Profile != opts.Profile.Name || selected.Snapshot == nil {
		return fmt.Errorf("native launch does not match the selected current profile")
	}
	fileSet, ok := authfile.GetAuthFileSet(opts.Provider.ID())
	if !ok {
		return fmt.Errorf("unknown native provider for current profile launch")
	}
	if err := selected.CheckUnchanged(fileSet); err != nil {
		return fmt.Errorf("selected native authentication changed before launch: %w", err)
	}
	return nil
}

// captureIsolatedRenewal binds admission to the files the prepared child will
// use. It neither renews credentials nor creates receipt/profile files. The
// existing session lock remains the launcher's only lease; --no-lock still
// receives this read-only admission check.
func captureIsolatedRenewal(opts RunOptions, childEnv []string) (func() error, error) {
	checkNothing := func() error { return nil }
	if opts.UseGlobalEnv || opts.Provider == nil || opts.Profile == nil {
		return checkNothing, nil
	}
	tool := opts.Provider.ID()
	if tool != "codex" && tool != "gemini" {
		return checkNothing, nil
	}
	value := func(name string) string {
		for _, entry := range childEnv {
			key, value, ok := strings.Cut(entry, "=")
			if ok && (key == name || runtime.GOOS == "windows" && strings.EqualFold(key, name)) {
				return value
			}
		}
		return ""
	}
	home := value("HOME")
	if runtime.GOOS == "windows" && value("USERPROFILE") != "" {
		home = value("USERPROFILE")
	}
	selectedDir, expectedDir := value("CODEX_HOME"), opts.Profile.CodexHomePath()
	names := []string{"auth.json", "config.toml"}
	if tool == "codex" {
		if value("OPENAI_API_KEY") != "" || value("CODEX_API_KEY") != "" ||
			value("CODEX_ACCESS_TOKEN") != "" || value("OPENAI_IDENTITY_TOKEN_FILE") != "" {
			return checkNothing, nil // An explicit key or external grant owns the child.
		}
		if selectedDir == "" && home != "" {
			selectedDir = filepath.Join(home, ".codex")
		}
	} else {
		if value("GOOGLE_GENAI_USE_GCA") != "true" && (value("GOOGLE_GENAI_USE_VERTEXAI") == "true" ||
			value("GEMINI_API_KEY") != "" || value("GOOGLE_API_KEY") != "") {
			return checkNothing, nil
		}
		selectedDir, expectedDir = value("GEMINI_HOME"), filepath.Join(opts.Profile.HomePath(), ".gemini")
		if selectedDir == "" && value("GEMINI_CLI_HOME") != "" {
			selectedDir = filepath.Join(value("GEMINI_CLI_HOME"), ".gemini")
		}
		if selectedDir == "" && home != "" {
			selectedDir = filepath.Join(home, ".gemini")
		}
		names = []string{"settings.json", ".env", "oauth_creds.json", "oauth_credentials.json"}
	}
	selected, selectedErr := filepath.Abs(selectedDir)
	expected, expectedErr := filepath.Abs(expectedDir)
	if selectedDir == "" || selectedErr != nil || expectedErr != nil || selected != expected {
		// A caller deliberately redirected the child outside this profile.
		// Do not rediscover or misattribute the host/external credential.
		return checkNothing, nil
	}

	var guards []func() error
	metadata, checkMetadata, err := authfile.CaptureIsolatedFile(opts.Profile.MetaPath(), authfile.MaxDiscoveryFileBytes)
	if err != nil {
		return nil, err
	}
	// Match Profile.lockWithMutation's distinction between registered paths
	// and deliberately transient in-memory profiles. First-login profiles
	// have metadata even when no credential has been written yet.
	if metadata == nil && filepath.Base(opts.Profile.BasePath) == opts.Profile.Name &&
		filepath.Base(filepath.Dir(opts.Profile.BasePath)) == tool {
		return nil, fmt.Errorf("isolated profile registration disappeared before launch")
	}
	if metadata != nil {
		metadata, checkMetadata, err = authfile.CaptureIsolatedRegistration(opts.Profile.BasePath)
		if err != nil {
			return nil, err
		}
		var registered profile.Profile
		if json.Unmarshal(metadata, &registered) != nil || registered.Name != opts.Profile.Name || registered.Provider != tool ||
			registered.AuthMode != opts.Profile.AuthMode || !authfile.MatchesIsolatedRegistrationPath(opts.Profile.BasePath, registered.BasePath) {
			return nil, fmt.Errorf("isolated profile selection changed before launch")
		}
	}
	guards = append(guards, checkMetadata)
	base, err := filepath.Abs(opts.Profile.BasePath)
	if err != nil {
		return nil, err
	}
	for dir := selected; ; dir = filepath.Dir(dir) {
		info, err := os.Stat(dir)
		if err != nil && !os.IsNotExist(err) || err == nil && !info.IsDir() {
			return nil, fmt.Errorf("isolated credential directory is unavailable: %s", dir)
		}
		canonical := ""
		if info != nil {
			canonical, err = filepath.EvalSymlinks(dir)
			if err != nil {
				return nil, err
			}
		}
		guards = append(guards, func() error {
			current, err := os.Stat(dir)
			if info == nil && os.IsNotExist(err) {
				return nil
			}
			resolved, resolveErr := filepath.EvalSymlinks(dir)
			if err != nil || resolveErr != nil || info == nil || !current.IsDir() || !os.SameFile(info, current) || resolved != canonical {
				return fmt.Errorf("isolated credential directory changed before launch")
			}
			return nil
		})
		if dir == base || filepath.Dir(dir) == dir {
			break
		}
	}
	files := make(map[string][]byte)
	for _, name := range names {
		data, check, err := authfile.CaptureIsolatedFile(filepath.Join(selected, name), authfile.MaxDiscoveryFileBytes)
		if err != nil {
			return nil, err
		}
		guards = append(guards, check)
		if data != nil {
			files[name] = data
		}
	}
	if tool == "codex" {
		if err := codexconfig.CheckFileStoreData(files["config.toml"]); err != nil {
			return nil, err
		}
	} else {
		if _, exists := files["oauth_creds.json"]; !exists {
			if legacy, exists := files["oauth_credentials.json"]; exists {
				files["oauth_creds.json"] = legacy
			} else {
				embedded, err := authfile.GeminiEmbeddedOAuth(files["settings.json"])
				if err != nil {
					return nil, err
				}
				if embedded != nil {
					files["oauth_creds.json"] = embedded
				}
			}
		}
		if value("GOOGLE_GENAI_USE_GCA") == "true" {
			method, err := authfile.GeminiSelectedAuthType(files["settings.json"])
			if err != nil || method != "" && method != "oauth-personal" {
				return nil, fmt.Errorf("isolated Gemini settings conflict with the selected OAuth launch")
			}
			// The prepared environment pins OAuth and clears dotenv keys.
			// Retain their source guards without treating them as selected.
			files = map[string][]byte{"oauth_creds.json": files["oauth_creds.json"]}
		}
	}
	vault := opts.Vault
	if vault == nil {
		vault = authfile.NewVault(authfile.DefaultVaultPath())
	}
	check := func() error {
		for _, guard := range guards {
			if err := guard(); err != nil {
				return err
			}
		}
		return vault.CheckSelectedRenewal(tool, files)
	}
	if err := check(); err != nil {
		return nil, err
	}
	return check, nil
}

// ExitCodeError wraps a process exit code.
type ExitCodeError struct {
	Code int

	// NeedsTTY is true when the wrapped tool's stderr indicated it could not
	// start because stdin/stdout was not a terminal (TTY). Callers use this to
	// print an accurate hint pointing at the tool's non-interactive form
	// instead of a misleading usage dump (issue #36).
	NeedsTTY bool
}

func (e *ExitCodeError) Error() string {
	return fmt.Sprintf("exit code %d", e.Code)
}

// ttyRequiredRe matches stderr lines emitted by wrapped CLIs that abort because
// they need an interactive terminal. It is intentionally conservative: it only
// fires on phrasings that specifically describe a missing TTY (e.g. codex's
// "stdin is not a terminal" or the Ink/Node "Raw mode is not supported"), so
// unrelated runtime failures (auth errors, command-not-found, etc.) are never
// mislabeled as TTY problems.
var ttyRequiredRe = regexp.MustCompile(`(?i)` +
	`not a (tty|terminal)` +
	`|raw mode is not supported` +
	`|requires (an? )?(interactive )?(tty|terminal)` +
	`|must (be run|run) in (an? )?(interactive )?terminal` +
	`|no tty` +
	`|inappropriate ioctl for device`)

// ttyErrorDetector observes output lines and records whether any matched the
// "needs a terminal" signature. It is safe for use by the stderr-copy goroutine
// while the line is observed; the result is read only after cmd.Run returns and
// the observer has been flushed.
type ttyErrorDetector struct {
	mu  sync.Mutex
	hit bool
}

func (d *ttyErrorDetector) observe(line string) {
	if ttyRequiredRe.MatchString(line) {
		d.mu.Lock()
		d.hit = true
		d.mu.Unlock()
	}
}

func (d *ttyErrorDetector) tripped() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.hit
}

// Run executes the AI CLI tool with profile isolation.
func (r *Runner) Run(ctx context.Context, opts RunOptions) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := checkNativeSelection(opts); err != nil {
		return err
	}
	// Only isolated launches own a registered profile and its lock.
	if !opts.UseGlobalEnv && !opts.NoLock {
		// Use LockWithCleanup to handle stale locks from dead processes
		if err := opts.Profile.LockWithCleanup(); err != nil {
			return fmt.Errorf("lock profile: %w", err)
		}
		defer opts.Profile.Unlock()
		if err := reloadLockedProfile(opts.Profile, opts.Provider.ID()); err != nil {
			return fmt.Errorf("reload locked profile: %w", err)
		}
	}

	// Get provider environment
	environment := provider.CredentialEnvironment(opts.Provider.ID(), provider.AuthModeOAuth, nil)
	var nativePlan *provider.NativeLaunchPlan
	var err error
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
		// Required policy is not a convenience-asset refresh. Refuse to start
		// with stale permissions/settings when preflight cannot be completed.
		if preparer, ok := opts.Provider.(provider.ProfileRunPreparer); ok {
			if err := preparer.PrepareRun(ctx, opts.Profile); err != nil {
				return fmt.Errorf("prepare %s profile for launch: %w", opts.Provider.ID(), err)
			}
		}
		environment, err = provider.ProfileEnvironmentInDir(ctx, opts.Provider, opts.Profile, opts.WorkDir)
		if err != nil {
			return fmt.Errorf("get provider env: %w", err)
		}
		providerEnv := environment.Set

		// Refresh passthrough symlinks (HOME dotfiles + XDG config/data/state
		// entries) on every isolated run. Profiles created before the XDG
		// passthrough existed — or before a new tool was installed in the real
		// home — get healed here instead of requiring re-creation (issue #69).
		// Best-effort: a failure to lay down convenience symlinks must not
		// block running the tool.
		if pseudoHome := providerEnv["HOME"]; pseudoHome != "" {
			if mgr, perr := passthrough.NewManager(); perr == nil && pseudoHome != mgr.RealHome() {
				if serr := mgr.SetupPassthroughs(pseudoHome); serr != nil {
					fmt.Fprintf(os.Stderr, "Warning: refresh passthroughs: %v\n", serr)
				}
				xdgConfig := providerEnv["XDG_CONFIG_HOME"]
				if xdgConfig == "" {
					xdgConfig = filepath.Join(pseudoHome, ".config")
				}
				if serr := mgr.SetupXDGPassthroughs(pseudoHome, xdgConfig); serr != nil {
					fmt.Fprintf(os.Stderr, "Warning: refresh xdg passthroughs: %v\n", serr)
				}
			}
		}

		// Provider-specific layout refresh (e.g. Claude's shared skills /
		// plugins links into the config dir the CLI actually reads, issue
		// #90). Same contract as the passthrough refresh above: heal in
		// place, never block the run.
		if refresher, ok := opts.Provider.(provider.ProfileRefresher); ok {
			if rerr := refresher.RefreshProfile(ctx, opts.Profile); rerr != nil {
				fmt.Fprintf(os.Stderr, "Warning: refresh %s profile: %v\n", opts.Provider.ID(), rerr)
			}
		}
	}

	childEnv := provider.MergeEnvironment(os.Environ(), environment, opts.Env)
	checkIsolatedRenewal, err := captureIsolatedRenewal(opts, childEnv)
	if err != nil {
		return fmt.Errorf("isolated credential cannot launch: %w", err)
	}

	// Build command
	bin := opts.Provider.DefaultBin()
	cmd := exec.CommandContext(ctx, bin, opts.Args...)

	cmd.Env = childEnv

	// Set working directory
	if opts.WorkDir != "" {
		cmd.Dir = opts.WorkDir
	}
	if preparer, ok := opts.Provider.(provider.RunCommandPreparer); ok {
		if err := preparer.PrepareRunCommand(ctx, cmd); err != nil {
			return fmt.Errorf("prepare %s command: %w", opts.Provider.ID(), err)
		}
	}

	var capture *codexSessionCapture
	var stdoutObserver, stderrObserver *lineObserverWriter
	var rateObserver func(line string)
	if opts.Provider.ID() == "codex" {
		capture = &codexSessionCapture{}
	}

	if opts.OnRateLimit != nil {
		detector, err := ratelimit.NewDetector(ratelimit.ProviderFromString(opts.Provider.ID()), nil)
		if err != nil {
			return fmt.Errorf("create rate limit detector: %w", err)
		}

		var once sync.Once
		trigger := func() {
			once.Do(func() {
				invoke := func() {
					if err := opts.OnRateLimit(ctx); err != nil {
						fmt.Fprintf(os.Stderr, "Warning: rate limit callback failed: %v\n", err)
					}
				}
				if opts.RateLimitDelay <= 0 {
					go invoke()
					return
				}
				go func() {
					timer := time.NewTimer(opts.RateLimitDelay)
					defer timer.Stop()
					select {
					case <-ctx.Done():
						return
					case <-timer.C:
						invoke()
					}
				}()
			})
		}

		rateObserver = func(line string) {
			if detector.Check(line) {
				trigger()
			}
		}
	}

	// Observers applied to both stdout and stderr.
	var sharedObservers []func(string)
	if capture != nil {
		sharedObservers = append(sharedObservers, capture.ObserveLine)
	}
	if rateObserver != nil {
		sharedObservers = append(sharedObservers, rateObserver)
	}

	// When stdin is not a terminal, also watch stderr for the "needs a terminal"
	// signature so callers can surface a precise non-interactive hint instead of
	// a misleading usage dump (issue #36). We only add this in the non-TTY case:
	// when stdin IS a terminal we leave stderr wiring exactly as before so normal
	// interactive sessions keep their inherited terminal stderr (some TUIs check
	// isatty(stderr) and a pipe would change their behavior).
	var ttyErr ttyErrorDetector
	stderrObservers := sharedObservers
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		stderrObservers = append(append([]func(string){}, sharedObservers...), ttyErr.observe)
	}

	fanout := func(obs []func(string)) func(string) {
		return func(line string) {
			for _, o := range obs {
				o(line)
			}
		}
	}

	if len(sharedObservers) > 0 {
		stdoutObserver = newLineObserverWriter(os.Stdout, fanout(sharedObservers))
	}
	if len(stderrObservers) > 0 {
		stderrObserver = newLineObserverWriter(os.Stderr, fanout(stderrObservers))
	}

	// Connect stdio
	cmd.Stdin = os.Stdin
	if stdoutObserver != nil {
		cmd.Stdout = stdoutObserver
	} else {
		cmd.Stdout = os.Stdout
	}
	if stderrObserver != nil {
		cmd.Stderr = stderrObserver
	} else {
		cmd.Stderr = os.Stderr
	}

	// Subscribe before startup so signals received while Start is creating
	// the child remain buffered. cmd.Process is assigned by Start and must
	// not be read by another goroutine until Start has succeeded.
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigChan)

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
	runErr := cmd.Start()
	if runErr == nil {
		process := cmd.Process
		done := make(chan struct{})
		forwarded := make(chan struct{})
		go func() {
			defer close(forwarded)
			for {
				select {
				case sig := <-sigChan:
					_ = process.Signal(sig)
				case <-done:
					return
				}
			}
		}()

		runErr = cmd.Wait()
		signal.Stop(sigChan)
		close(done)
		<-forwarded
	} else {
		signal.Stop(sigChan)
	}
	if stdoutObserver != nil {
		stdoutObserver.Flush()
	}
	if stderrObserver != nil {
		stderrObserver.Flush()
	}
	if err := ctx.Err(); err != nil {
		runErr = err
	}

	if !opts.UseGlobalEnv {
		now := time.Now()
		opts.Profile.LastUsedAt = now
		if capture != nil {
			if sessionID := capture.ID(); sessionID != "" {
				opts.Profile.LastSessionID = sessionID
				opts.Profile.LastSessionTS = now.UTC()
			}
		}
		if err := opts.Profile.Save(); err != nil {
			// Don't hide the original process exit code, but do surface metadata issues
			// when the command otherwise succeeded.
			if runErr == nil {
				return fmt.Errorf("save profile metadata: %w", err)
			}
			fmt.Fprintf(os.Stderr, "Warning: failed to save profile metadata: %v\n", err)
		}
	}

	if runErr != nil {
		if exitErr, ok := runErr.(*exec.ExitError); ok {
			// Propagate the actual exit code, plus whether the failure looked
			// like a missing-terminal abort so callers can give a useful hint.
			code := exitErr.ExitCode()
			if status, ok := exitErr.Sys().(syscall.WaitStatus); ok && status.Signaled() {
				code = 128 + int(status.Signal())
			}
			return &ExitCodeError{Code: code, NeedsTTY: ttyErr.tripped()}
		}
		return fmt.Errorf("run command: %w", runErr)
	}

	return nil
}

// An import can replace a registered profile after the caller loads it and
// before Run acquires its lock. Use the published authentication mode and
// metadata before preparing or launching that account. Transient profiles have
// no profile.json and keep the caller's explicit configuration.
func reloadLockedProfile(prof *profile.Profile, providerID string) error {
	info, err := os.Lstat(prof.MetaPath())
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > 1024*1024 {
		return fmt.Errorf("profile metadata must be a regular file of at most 1 MiB")
	}
	data, err := os.ReadFile(prof.MetaPath())
	if err != nil {
		return err
	}
	var current profile.Profile
	if err := json.Unmarshal(data, &current); err != nil {
		return fmt.Errorf("read current metadata: %w", err)
	}
	if current.Name != prof.Name || current.Provider != prof.Provider || current.Provider != providerID {
		return fmt.Errorf("profile identity changed before launch; reload the selected profile")
	}
	// Older metadata may omit BasePath; it still belongs to the directory we
	// locked. A populated path must identify that same selected directory.
	if current.BasePath != "" {
		selected, selectedErr := filepath.Abs(prof.BasePath)
		stored, storedErr := filepath.Abs(current.BasePath)
		if selectedErr != nil || storedErr != nil || selected != stored {
			return fmt.Errorf("profile path changed before launch; reload the selected profile")
		}
	}
	current.BasePath = prof.BasePath
	*prof = current
	return nil
}

// RunInteractive runs an interactive session with the AI CLI.
func (r *Runner) RunInteractive(ctx context.Context, opts RunOptions) error {
	return r.Run(ctx, opts)
}

// LoginFlow runs the login flow for a profile.
func (r *Runner) LoginFlow(ctx context.Context, prov provider.Provider, prof *profile.Profile) error {
	return prov.Login(ctx, prof)
}

// Status checks the authentication status of a profile.
func (r *Runner) Status(ctx context.Context, prov provider.Provider, prof *profile.Profile) (*provider.ProfileStatus, error) {
	return prov.Status(ctx, prof)
}
