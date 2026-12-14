package cmd

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
	codexprovider "github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/codex"
	cursorprovider "github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/cursor"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/opencode"
)

// execCommand allows mocking exec.CommandContext in tests
var execCommand = exec.CommandContext

var addCmd = &cobra.Command{
	Use:   "add <tool> [profile-name]",
	Short: "Add a new account with one command",
	Long: `Add a new account by automating the login flow.

OpenCode V2 signs in to a new isolated profile first. Use --no-activate to
leave the host database unopened. Otherwise CAAM copies the verified login
to the host after saving the profile. Both copies share one grant.

For file-backed accounts:
  1. Backs up current auth (if exists) to a timestamped backup
  2. Clears the prior login while preserving Claude workflow settings
  3. Launches the tool's login flow
  4. Waits for authentication and captures the local credential state
  5. Saves the new account without replacing an existing profile
  6. Activates it, or restores the preceding selection with --no-activate

A failed, cancelled, or timed-out enrollment attempts to restore the preserved
login after the launched process has stopped. A first login into an empty home
or a Claude or Gemini home containing only settings also attempts to restore
the preceding logged-out state. Incomplete Claude credential files are refused before
enrollment so cleanup cannot discard them. Complete the native login command
normally; for Gemini, use /quit after authentication. For Antigravity, exit the
interactive session normally after authentication. Ctrl+C cancels enrollment
and does not save a new profile. Recovery copies remain available if native state
changes or automatic restoration fails. This does not contain detached
descendants or other native clients writing the same credential store.

For other logged-out installations with existing native files, --no-activate
refuses before changes. Use isolated enrollment or omit the flag.

Examples:
  caam add claude              # Interactive - prompts for profile name
  caam add claude work-2       # Pre-specify profile name
  caam add codex --device-code # Device code flow (headless)
  caam add codex --no-activate # Don't activate after adding
  caam add agy work           # Interactive Antigravity Google login
  caam add opencode work --integration openai --no-activate
  caam add gemini --timeout 5m # Custom timeout for login flow`,
	Args: cobra.RangeArgs(1, 2),
	RunE: runAdd,
}

func init() {
	rootCmd.AddCommand(addCmd)
	addCmd.Flags().Bool("no-activate", false, "don't activate the new profile after adding")
	addCmd.Flags().Duration("timeout", 5*time.Minute, "timeout for login flow completion")
	addCmd.Flags().Bool("force", false, "skip confirmation prompts")
	addCmd.Flags().Bool("device-code", false, "use device code flow for codex (headless)")
	addCmd.Flags().String("integration", "", "Select an OpenCode V2 integration for isolated enrollment")
	addCmd.Flags().StringP("description", "d", "", "description shown in 'caam ls' (e.g. \"Client X work\")")
	addCmd.Flags().StringSlice("tag", nil, "tags for the new profile (repeatable or comma-separated)")
}

func runAdd(cmd *cobra.Command, args []string) (resultErr error) {
	tool := strings.ToLower(args[0])
	noActivate, _ := cmd.Flags().GetBool("no-activate")
	timeout, _ := cmd.Flags().GetDuration("timeout")
	force, _ := cmd.Flags().GetBool("force")
	deviceCode, _ := cmd.Flags().GetBool("device-code")
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if timeout <= 0 {
		return fmt.Errorf("--timeout must be greater than zero")
	}
	openCodeV2 := tool == "opencode" && os.Getenv("CAAM_OPENCODE_LEGACY") != "1"
	integration, _ := cmd.Flags().GetString("integration")
	if cmd.Flags().Changed("integration") && (!openCodeV2 || integration == "") {
		return fmt.Errorf("--integration requires an OpenCode V2 integration ID")
	}
	getFileSet, ok := tools[tool]
	if !ok {
		return fmt.Errorf("unknown tool: %s (supported: %s)", tool, supportedToolsList())
	}

	// Construct, but do not start, the same command used for enrollment.
	bin, loginArgs, err := toolLoginCommand(tool, deviceCode)
	if err != nil {
		return err
	}
	if err := execCommand(ctx, bin, loginArgs...).Err; err != nil {
		return fmt.Errorf("find %s login executable: %w", tool, err)
	}
	if vault == nil {
		vault = authfile.NewVault(authfile.DefaultVaultPath())
	}
	fileSet := getFileSet()
	out, errOut := cmd.OutOrStdout(), cmd.ErrOrStderr()
	reader := bufio.NewReader(cmd.InOrStdin())

	// Resolve the destination before clearing a working login. In particular,
	// an invalid or duplicate name must not be discovered after authentication.
	var profileName string
	if len(args) == 2 {
		profileName = strings.TrimSpace(args[1])
	} else {
		fmt.Fprint(out, "Profile name [new-account]: ")
		answer, readErr := reader.ReadString('\n')
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return fmt.Errorf("read profile name: %w", readErr)
		}
		profileName = strings.TrimSpace(answer)
		if profileName == "" {
			if readErr != nil {
				return fmt.Errorf("profile name is required when input is unavailable")
			}
			profileName = "new-account"
		}
	}
	if err := validateAddProfileName(profileName); err != nil {
		return err
	}
	destination := vault.ProfilePath(tool, profileName)
	if _, err := os.Lstat(destination); err == nil {
		return fmt.Errorf("profile %s/%s already exists (use a different name)", tool, profileName)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect destination profile: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	if openCodeV2 {
		return addOpenCode(ctx, cmd, reader, profileName, integration, noActivate, force, timeout)
	}
	if tool == "codex" {
		// Check that a reversible store setup is possible before capturing
		// credentials or writing a recovery profile. Apply only after backup.
		if _, err := codexprovider.ConfigureNativeStore(codexprovider.ResolveHome(), false, ""); err != nil {
			return fmt.Errorf("configure codex credential store: %w", err)
		}
	}
	before, err := authfile.CaptureLiveAuth(fileSet)
	if err != nil {
		return fmt.Errorf("capture current %s authentication: %w", tool, err)
	}
	authErr := before.Validate()
	hasExistingAuth := authErr == nil
	if authErr != nil && !errors.Is(authErr, authfile.ErrNoCredentials) {
		return fmt.Errorf("current %s authentication cannot be safely preserved: %w", tool, authErr)
	}
	restoreLoggedOut := !hasExistingAuth && before.SupportsLoggedOutRecovery()
	if restoreLoggedOut {
		if err := before.ValidateLoggedOutRecovery(); err != nil {
			return fmt.Errorf("current %s logged-out state cannot be safely preserved: %w", tool, err)
		}
	}
	if noActivate && !hasExistingAuth && !restoreLoggedOut {
		return fmt.Errorf("--no-activate cannot restore a logged-out %s installation with existing configuration; no files were changed; use an isolated profile for enrollment or omit --no-activate", tool)
	}
	if hasExistingAuth && !force {
		fmt.Fprintf(out, "Current %s authentication will be preserved before enrollment.\n", tool)
		proceed, err := confirmProceed(reader, out)
		if err != nil {
			return fmt.Errorf("confirm proceed: %w", err)
		}
		if !proceed {
			fmt.Fprintln(out, "Cancelled.")
			return nil
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	var recoveryProfile string
	if hasExistingAuth {
		var nonce [8]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return fmt.Errorf("create recovery name: %w", err)
		}
		recoveryProfile = fmt.Sprintf("_auto_backup_%s_%x", time.Now().UTC().Format("20060102_150405.000000000"), nonce)
		if err := vault.BackupWithOptions(fileSet, recoveryProfile, authfile.BackupOptions{ExpectedLive: before}); err != nil {
			return fmt.Errorf("preserve current authentication: %w", err)
		}
		fmt.Fprintf(out, "Current authentication saved at %s\n", vault.ProfilePath(tool, recoveryProfile))
	}

	var observed *authfile.LiveAuthSnapshot
	recoverOnError := false
	savedProfile := false
	defer func() {
		if resultErr == nil {
			return
		}
		if recoverOnError {
			// observed is captured after clearing or after the launched
			// child has joined. Inability to capture its outcome is not
			// permission to overwrite a later native login.
			if observed == nil {
				resultErr = errors.Join(resultErr, fmt.Errorf("native authentication could not be captured for safe recovery"))
			} else if err := restoreAddLogin(ctx, cmd, fileSet, recoveryProfile, before, observed); err != nil {
				resultErr = errors.Join(resultErr, fmt.Errorf("restore previous login: %w", err))
			} else if hasExistingAuth {
				fmt.Fprintln(errOut, "Restored the preceding native login.")
			} else {
				fmt.Fprintln(errOut, "Restored the preceding logged-out state.")
			}
		}
		if recoveryProfile != "" {
			resultErr = errors.Join(resultErr, fmt.Errorf("preceding authentication is retained at %s", vault.ProfilePath(tool, recoveryProfile)))
		}
		if savedProfile {
			resultErr = errors.Join(resultErr, fmt.Errorf("new account is retained at %s", destination))
		}
	}()

	if err := ctx.Err(); err != nil {
		return err
	}
	// File-store configuration has its own guarded, reversible publication.
	if tool == "codex" {
		change, err := codexprovider.ConfigureNativeStore(codexprovider.ResolveHome(), true, "")
		if err != nil {
			return fmt.Errorf("configure codex credential store: %w", err)
		}
		if change.Applied {
			fmt.Fprintf(errOut, "To restore the previous Codex config: caam setup codex-store --rollback %s --apply\n", change.BackupID)
		}
	}

	observed = before
	if hasExistingAuth {
		err := vault.WithMutationLock(func() error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := before.CheckUnchanged(fileSet); err != nil {
				return err
			}
			recoverOnError = true
			// This canonical logout preserves Claude workflow/Desktop
			// policy and clears the authoritative keychain as well as files.
			clearErr := authfile.ClearAuthFiles(fileSet)
			var captureErr error
			observed, captureErr = authfile.CaptureLiveAuth(fileSet)
			return errors.Join(clearErr, captureErr)
		})
		if err != nil {
			return fmt.Errorf("prepare native enrollment: %w", err)
		}
	}
	// A first login has nothing to clear. Leave a policy-only installation
	// intact rather than deleting settings just because they are in a fileset.
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := observed.CheckUnchanged(fileSet); err != nil {
		return err
	}

	fmt.Fprintf(out, "\nLaunching %s login...\n", tool)
	fmt.Fprintln(out, "Complete authentication in the terminal/browser.")
	if tool == "gemini" {
		fmt.Fprintln(out, "After authentication completes, use /quit to finish Gemini normally.")
	} else if tool == "agy" {
		fmt.Fprintln(out, "After authentication completes, exit Antigravity normally to finish enrollment.")
	}
	fmt.Fprintln(out, "Press Ctrl+C to cancel enrollment and recover the preceding login.")
	// A failed native command can still write valid credentials. First-login
	// recovery must remove that partial selection just as --no-activate does,
	// retaining the original credentialless policy rather than clearing it.
	if restoreLoggedOut {
		recoverOnError = true
	}
	loginErr := runAddLogin(ctx, tool, deviceCode, timeout)
	if errors.Is(loginErr, errAddLoginNotJoined) {
		// A still-running writer must never race automatic restoration.
		recoverOnError = false
		return loginErr
	}
	observed, err = authfile.CaptureLiveAuth(fileSet)
	if err != nil {
		return errors.Join(loginErr, fmt.Errorf("inspect authentication after login: %w", err))
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("login cancelled: %w", err)
	}
	if errors.Is(loginErr, context.DeadlineExceeded) {
		return fmt.Errorf("login timed out after %s: %w", timeout, loginErr)
	}
	if loginErr != nil {
		return fmt.Errorf("login process failed or was cancelled: %w", loginErr)
	}
	if err := observed.Validate(); err != nil {
		return errors.Join(fmt.Errorf("login did not produce a complete local authentication source: %w", err), loginErr)
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	// Validate and publish the same captured generation. A concurrently
	// replaced native grant cannot be saved under the requested account name.
	if err := vault.BackupWithOptions(fileSet, profileName, authfile.BackupOptions{ExpectedLive: observed}); err != nil {
		return fmt.Errorf("save new account: %w", err)
	}
	savedProfile = true
	fmt.Fprintf(out, "Saved %s/%s\n", tool, profileName)
	if tool == "claude" {
		for _, warning := range claudeBackupIdentityWarnings(destination) {
			fmt.Fprintln(errOut, "Warning:", warning)
		}
	}
	if tool == "cursor" {
		fmt.Fprintln(out, "Cursor native keychain metadata may identify the login without exposing its token; saving is not online verification.")
	}

	description, _ := cmd.Flags().GetString("description")
	tags, _ := cmd.Flags().GetStringSlice("tag")
	if strings.TrimSpace(description) != "" || len(tags) > 0 {
		labels, err := loadProfileLabels(tool, profileName)
		if err != nil {
			return fmt.Errorf("label profile: %w", err)
		}
		labels.Description = strings.TrimSpace(description)
		for _, tag := range tags {
			if err := labels.AddTag(tag); err != nil {
				fmt.Fprintf(errOut, "Warning: cannot add tag %q: %v\n", tag, err)
			}
		}
		if err := labels.Save(); err != nil {
			return fmt.Errorf("label profile: %w", err)
		}
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	if noActivate {
		// The native login already selected the new account. Skipping Switch
		// alone does not implement --no-activate: return to the prior login,
		// or to the supported previously logged-out state, after saving it.
		recoverOnError = false
		if err := restoreAddLogin(ctx, cmd, fileSet, recoveryProfile, before, observed); err != nil {
			return fmt.Errorf("new account saved but previous native selection could not be restored: %w", err)
		}
		fmt.Fprintln(out, "Kept the preceding native login selection.")
	} else {
		opts := loadSwitchOptions()
		opts.ExpectedLive = observed
		switched, err := vault.Switch(fileSet, profileName, opts)
		if err != nil {
			return fmt.Errorf("activate new account: %w", err)
		}
		printSwitchPreservation(out, tool, switched)
		recoverOnError = false
		fmt.Fprintf(out, "Activated %s/%s\n", tool, profileName)
	}
	fmt.Fprintf(out, "\nAccount added. Switch to it with: caam activate %s %s\n", tool, profileName)
	return nil
}

func addOpenCode(ctx context.Context, cmd *cobra.Command, reader *bufio.Reader, name, integration string, noActivate, force bool, timeout time.Duration) error {
	if profileStore == nil {
		return errors.New("profile store unavailable")
	}
	if profileStore.Exists("opencode", name) {
		return fmt.Errorf("profile opencode/%s already exists, choose a new profile name", name)
	}
	loginCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	signalCtx, stop := signal.NotifyContext(loginCtx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	out := cmd.OutOrStdout()
	enrollment := opencode.Enrollment{Name: name, Integration: integration}
	enrollment.Description, _ = cmd.Flags().GetString("description")
	enrollment.Tags, _ = cmd.Flags().GetStringSlice("tag")
	if !noActivate {
		native, err := opencode.NativeAccounts()
		if err != nil {
			return err
		}
		before, err := native.List(signalCtx)
		if err != nil {
			return err
		}
		enrollment.Native, enrollment.Before = native, before
		fmt.Fprintln(out, "After enrollment CAAM will also select this login on the host. Both copies will share a grant.")
		for _, row := range before {
			if force || !row.Active || integration != "" && integration != row.Integration {
				continue
			}
			proceed, err := confirmProceed(reader, out)
			if err != nil {
				return err
			}
			if !proceed {
				fmt.Fprintln(out, "Cancelled.")
				return nil
			}
			break
		}
	}
	added, err := enrollment.Enroll(signalCtx, profileStore, vault, cmd.InOrStdin(), out, cmd.ErrOrStderr())
	if added.ID != "" {
		fmt.Fprintf(out, "Saved %s account %s in isolated profile opencode/%s.\n", added.Integration, added.ID, name)
	}
	if err != nil {
		if added.ID != "" {
			return fmt.Errorf("profile saved but host activation was not confirmed, inspect both account lists before retrying: %w", err)
		}
		return err
	}
	if noActivate {
		fmt.Fprintf(out, "Host unchanged. To activate, run caam opencode activate %s %s\n", added.Integration, name)
	} else {
		fmt.Fprintf(out, "Verified %s on the host for %s.\n", added.ID, added.Integration)
	}
	return nil
}

func validateAddProfileName(name string) error {
	if name == "" || name == "." || name == ".." {
		return fmt.Errorf("invalid profile name")
	}
	if strings.HasPrefix(name, "_") {
		return fmt.Errorf("profile names starting with '_' are reserved for system use")
	}
	for _, c := range name {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == '@' || c == '+') {
			return fmt.Errorf("invalid profile name (use letters, numbers, underscore, hyphen, period, @ or +)")
		}
	}
	return nil
}

func runAddLogin(ctx context.Context, tool string, deviceCode bool, timeout time.Duration) error {
	loginCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	signalCtx, stop := signal.NotifyContext(loginCtx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	err := runToolLogin(signalCtx, tool, deviceCode)
	// A signal is cancellation even if the native command exits cleanly in
	// response. Partial credentials cannot turn an interrupted flow into a
	// successful enrollment.
	return errors.Join(loginCtx.Err(), signalCtx.Err(), err)
}

// restoreAddLogin runs independently of an already-cancelled enrollment. The
// vault retains its bounded lock/verification waits, preserves outgoing grants,
// and compares ExpectedLive under its mutation lock before restoration.
// This coordinates CAAM operations, not detached descendants or other native
// clients; a changed observed generation is refused rather than overwritten.
func restoreAddLogin(ctx context.Context, cmd *cobra.Command, fileSet authfile.AuthFileSet, previous string, before, expected *authfile.LiveAuthSnapshot) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	if expected == nil {
		return fmt.Errorf("native authentication snapshot is unavailable")
	}
	if err := expected.CheckUnchanged(fileSet); err != nil {
		return err
	}
	if err := cleanupCtx.Err(); err != nil {
		return err
	}
	if previous == "" {
		return vault.WithMutationLock(func() error {
			if err := cleanupCtx.Err(); err != nil {
				return err
			}
			return authfile.RestoreLoggedOutAuth(fileSet, before, expected)
		})
	}
	if fileSet.Tool == "gemini" {
		outgoing, err := vault.RecoverGeminiEnrollment(fileSet, before, expected, previous)
		if outgoing != "" {
			fmt.Fprintf(cmd.ErrOrStderr(), "Post-login Gemini files saved at %s\n", vault.ProfilePath(fileSet.Tool, outgoing))
		}
		return err
	}
	result, err := vault.Switch(fileSet, previous, authfile.SwitchOptions{
		BackupMode: "always", ExpectedLive: expected,
	})
	printSwitchPreservation(cmd.ErrOrStderr(), fileSet.Tool, result)
	return err
}

var errAddLoginNotJoined = errors.New("native login process did not stop; automatic restoration was skipped")

// toolLoginCommand selects the native enrollment flow shared by preflight and
// execution. Host login retains its normal credential-store path overrides.
func toolLoginCommand(tool string, deviceCode bool) (string, []string, error) {
	if deviceCode && tool != "codex" {
		return "", nil, fmt.Errorf("--device-code is only supported for codex")
	}
	switch tool {
	case "claude", "opencode":
		return tool, []string{"auth", "login"}, nil
	case "gemini", "agy":
		return tool, nil, nil
	case "codex":
		args := []string{"login"}
		if deviceCode {
			args = append(args, "--device-auth")
		}
		return tool, args, nil
	case "grok":
		return tool, []string{"login"}, nil
	case "cursor":
		return cursorprovider.New().DefaultBin(), []string{"login"}, nil
	default:
		return "", nil, fmt.Errorf("unsupported tool: %s", tool)
	}
}

// runToolLogin launches the tool's login command.
func runToolLogin(ctx context.Context, tool string, deviceCode bool) error {
	bin, args, err := toolLoginCommand(tool, deviceCode)
	if err != nil {
		return err
	}
	environment := provider.CredentialEnvironment(tool, provider.AuthModeOAuth, nil)
	if tool == "agy" {
		// Enrollment must write to the same store that its later backup reads.
		// No prior account is required to prepare a first native login.
		plan, err := provider.NativeEnvironment(ctx, tool, "", nil, nil)
		if err != nil {
			return err
		}
		environment = plan.Environment
	}
	cmd := execCommand(ctx, bin, args...)
	// Enrollment must not silently reuse an ambient API key or session token.
	// Keep native paths, unrelated providers, and explicit command additions.
	cmd.Env = provider.MergeEnvironment(cmd.Environ(), environment, nil)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	// Bound inherited-pipe waits after the launched process exits. This is
	// direct-child containment; detached native writers are outside it.
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		killErr := cmd.Process.Kill()
		if errors.Is(killErr, os.ErrProcessDone) {
			killErr = nil
		}
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		select {
		case err := <-done:
			return errors.Join(ctx.Err(), killErr, err)
		case <-timer.C:
			return errors.Join(errAddLoginNotJoined, ctx.Err(), killErr)
		}
	}
}
