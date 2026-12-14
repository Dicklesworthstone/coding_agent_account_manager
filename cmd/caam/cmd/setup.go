package cmd

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/deploy"
	codexprovider "github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/codex"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/setup"
	"github.com/spf13/cobra"
)

// setupCmd is the parent command for setup operations.
var setupCmd = &cobra.Command{
	Use:   "setup",
	Short: "Configure local credentials and distributed auth recovery",
	Long: `Run the first-time setup wizard to import native logins into isolated
profiles. Use --yes for unattended setup, --provider to select providers, and
--name to choose the profile name. Existing profiles are preserved.
With --install-shell, the selected isolated profiles are used by their native
shell commands. These fixed-account wrappers use 'caam exec'; they do not
require vault backups or automatically rotate accounts.

  caam setup
  caam setup --dry-run --provider codex --name work --json
  caam setup --yes --provider codex --name work

Use 'caam setup codex-store' to preview file-based credential storage in the
selected Codex home, apply the setting, or roll back an earlier change.

The distributed system allows automatic authentication recovery across
multiple machines. A local agent handles OAuth flows while coordinators
on remote machines monitor for rate limits and request authentication.

Use 'caam setup distributed' to automatically configure everything.`,
	Args: cobra.NoArgs,
	RunE: runInitWizard,
}

func init() {
	rootCmd.AddCommand(setupCmd)
	initFlags(setupCmd)
	setupCmd.AddCommand(setupDistributedCmd)
	setupCmd.AddCommand(setupCodexStoreCmd)
	setupCodexStoreCmd.Flags().Bool("apply", false, "perform the displayed configuration change")
	setupCodexStoreCmd.Flags().Bool("dry-run", false, "preview the change without writing (default)")
	setupCodexStoreCmd.Flags().String("rollback", "", "restore the previous config from this backup ID")
	setupCodexStoreCmd.Flags().Bool("json", false, "print the result as JSON")
	setupCodexStoreCmd.MarkFlagsMutuallyExclusive("apply", "dry-run")
}

var setupCodexStoreCmd = &cobra.Command{
	Use:   "codex-store",
	Short: "Preview, apply, or undo file-based Codex credential storage",
	Long: `Configure cli_auth_credentials_store in $CODEX_HOME/config.toml
(default ~/.codex/config.toml). The default is a read-only preview. Apply saves
the prior configuration privately and prints its backup ID. Rollback refuses
to overwrite later edits. Credentials in a keychain are not migrated; sign in
with Codex after switching stores if necessary.

  caam setup codex-store
  caam setup codex-store --apply
  caam setup codex-store --rollback <backup-id> --apply`,
	Args: cobra.NoArgs,
	// This standalone native-config operation needs neither CAAM store
	// initialization nor token checks, particularly during a dry run.
	PersistentPreRunE: func(*cobra.Command, []string) error { return nil },
	RunE: func(cmd *cobra.Command, _ []string) error {
		apply, _ := cmd.Flags().GetBool("apply")
		rollback, _ := cmd.Flags().GetString("rollback")
		if cmd.Flags().Changed("rollback") && rollback == "" {
			return fmt.Errorf("--rollback requires a backup ID")
		}
		result, err := codexprovider.ConfigureNativeStore(codexprovider.ResolveHome(), apply, rollback)
		if err != nil {
			return err
		}
		asJSON, _ := cmd.Flags().GetBool("json")
		if asJSON {
			return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
		}
		out := cmd.OutOrStdout()
		switch {
		case result.Action == "unchanged":
			fmt.Fprintf(out, "Already in the requested state: %s\n", result.Path)
		case result.Applied:
			fmt.Fprintf(out, "Applied %s to %s\n", result.Action, result.Path)
			if rollback == "" {
				fmt.Fprintf(out, "Undo with: caam setup codex-store --rollback %s --apply\n", result.BackupID)
			}
		default:
			fmt.Fprintf(out, "Would %s %s. Use --apply to proceed.\n", result.Action, result.Path)
		}
		return nil
	},
}

// setupDistributedCmd configures the distributed auth recovery system.
var setupDistributedCmd = newSetupDistributedCommand()

func newSetupDistributedCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "distributed",
		Short: "Auto-configure distributed auth recovery",
		Long: `Automatically configures the distributed auth recovery system across machines.

This command:
1. Discovers SSH domains in your WezTerm config, plus any --host machines
   (tmux users can name hosts with --host and skip WezTerm entirely)
2. Uses Tailscale (if available) for optimal connectivity
3. Deploys coordinators to remote machines
4. Generates local agent configuration

The agent runs locally (where you have a browser) and polls all coordinators
for pending authentication requests.

Examples:
  caam setup distributed                     # Auto-detect everything
  caam setup distributed --dry-run           # Preview what would be done
  caam setup distributed --remotes css,csd   # Only setup specific domains
  caam setup distributed --host ubuntu@build1 --host gpu:2222   # Hosts outside WezTerm
  caam setup distributed --no-tailscale      # Use public IPs only`,
		RunE: runSetupDistributed,
	}
	command.Flags().String("wezterm-config", "", "path to wezterm.lua (default: auto-detect)")
	command.Flags().Bool("use-tailscale", true, "prefer Tailscale IPs when available")
	command.Flags().Bool("dry-run", false, "show what would be done without making changes")
	command.Flags().Bool("force", false, "skip confirmation prompt")
	command.Flags().Bool("yes", false, "skip confirmation prompt (alias for --force)")
	command.Flags().Bool("print-script", false, "print a pasteable setup script and exit")
	command.Flags().Int("local-port", 7891, "port for local auth-agent")
	command.Flags().Int("remote-port", 7890, "port for remote coordinators")
	command.Flags().StringSlice("remotes", nil, "limit setup to these WezTerm domain names")
	command.Flags().StringArray("host", nil, "coordinator host as [user@]host[:port] or a ~/.ssh/config alias (repeatable; no WezTerm config needed)")
	command.Flags().Bool("no-tailscale", false, "disable Tailscale (use public IPs)")
	command.Flags().Bool("rotate-tokens", false, "issue new coordinator API tokens instead of keeping existing ones")
	return command
}

func runSetupDistributed(cmd *cobra.Command, args []string) error {
	requestCtx := cmd.Context()
	if requestCtx == nil {
		requestCtx = context.Background()
	}
	if err := requestCtx.Err(); err != nil {
		return err
	}
	// Parse flags
	weztermConfig, _ := cmd.Flags().GetString("wezterm-config")
	useTailscale, _ := cmd.Flags().GetBool("use-tailscale")
	noTailscale, _ := cmd.Flags().GetBool("no-tailscale")
	dryRun, _ := cmd.Flags().GetBool("dry-run")
	assumeYes, _ := cmd.Flags().GetBool("yes")
	force, _ := cmd.Flags().GetBool("force")
	assumeYes = assumeYes || force
	printScript, _ := cmd.Flags().GetBool("print-script")
	localPort, _ := cmd.Flags().GetInt("local-port")
	remotePort, _ := cmd.Flags().GetInt("remote-port")
	remotes, _ := cmd.Flags().GetStringSlice("remotes")
	hosts, _ := cmd.Flags().GetStringArray("host")
	rotateTokens, _ := cmd.Flags().GetBool("rotate-tokens")

	if noTailscale {
		useTailscale = false
	}

	opts := setup.Options{
		WezTermConfig: weztermConfig,
		UseTailscale:  useTailscale,
		LocalPort:     localPort,
		RemotePort:    remotePort,
		Remotes:       remotes,
		Hosts:         hosts,
		DryRun:        dryRun,
		RotateTokens:  rotateTokens,
	}

	orch := setup.NewOrchestrator(opts)

	// Discovery phase
	cmd.Println("Discovering machines...")
	discoverCtx, cancelDiscover := context.WithTimeout(requestCtx, 30*time.Second)
	defer cancelDiscover()

	if err := orch.Discover(discoverCtx); err != nil {
		return fmt.Errorf("discovery failed: %w", err)
	}

	// Print discovery results
	orch.PrintDiscoveryResults()

	remoteMachines := orch.GetRemoteMachines()
	if len(remoteMachines) == 0 {
		return fmt.Errorf("no remote machines to setup; add SSH domains to your WezTerm config or name hosts with --host")
	}

	if printScript {
		script, err := orch.BuildSetupScript(setup.ScriptOptions{
			WezTermConfig: weztermConfig,
			UseTailscale:  useTailscale,
			LocalPort:     localPort,
			RemotePort:    remotePort,
			Remotes:       remotes,
			Hosts:         hosts,
		})
		if err != nil {
			return err
		}
		cmd.Println("=== Pasteable Setup Script ===")
		cmd.Println(script)
		return requestCtx.Err()
	}

	// Confirm before proceeding
	if !dryRun && !assumeYes {
		if err := requestCtx.Err(); err != nil {
			return err
		}
		cmd.Printf("\nReady to deploy coordinators to %d remote machine(s).\n", len(remoteMachines))
		cmd.Print("Continue? [y/N]: ")
		line, scanErr := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
		if err := requestCtx.Err(); err != nil {
			return err
		}
		if scanErr != nil && len(line) == 0 {
			return fmt.Errorf("read setup confirmation (use --yes for unattended setup): %w", scanErr)
		}
		confirm := strings.TrimSpace(line)
		if confirm != "y" && confirm != "Y" {
			cmd.Println("Cancelled")
			return nil
		}
	}

	cmd.Println()
	// Start the deployment budget after confirmation, and keep caller
	// cancellation attached through configuration and the local restart.
	ctx, cancel := context.WithTimeout(requestCtx, 15*time.Minute)
	defer cancel()

	// Setup phase
	result, setupErr := orch.Setup(ctx, func(p *setup.SetupProgress) {
		var status string
		switch p.Status {
		case "running":
			status = "⏳"
		case "success":
			status = "✓"
		case "failed":
			status = "✗"
		default:
			status = " "
		}
		cmd.Printf("  %s %s: %s %s\n", status, p.Machine, p.Step, p.Message)
	})

	if result == nil {
		return setupErr
	}
	if setupErr == nil {
		setupErr = errors.Join(result.Errors...)
	}

	// Print summary
	cmd.Println()
	cmd.Println("=== Setup Summary ===")

	successCount := 0
	for _, dr := range result.DeployResults {
		if dr.Success && dr.Verified && dr.Error == nil {
			successCount++
			cmd.Printf("  ✓ %s: deployed successfully\n", dr.Machine)
			if dr.BinaryUpdated {
				cmd.Printf("      Binary: %s -> %s\n", dr.RemoteVersion, dr.LocalVersion)
			}
		} else {
			cmd.Printf("  ✗ %s: %v\n", dr.Machine, dr.Error)
		}
		for _, w := range dr.Warnings {
			cmd.Printf("      ⚠ %s\n", w)
		}
	}

	if result.LocalConfigPath != "" {
		cmd.Printf("\n  Local agent config: %s\n", result.LocalConfigPath)
	}

	if len(result.Errors) > 0 {
		cmd.Printf("\n  Errors: %d\n", len(result.Errors))
		for _, err := range result.Errors {
			cmd.Printf("    - %v\n", err)
		}
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		if errors.Is(setupErr, ctxErr) {
			return setupErr
		}
		return errors.Join(setupErr, ctxErr)
	}

	// Instructions
	cmd.Println()
	cmd.Println("=== Next Steps ===")
	cmd.Println()
	restarted := false
	if !dryRun && successCount > 0 && result.LocalConfigPath != "" {
		var restartErr error
		restarted, restartErr = restartInstalledAgentService(ctx, result.LocalConfigPath)
		if restartErr != nil {
			cmd.Printf("Could not restart the auth-agent service: %v\n", restartErr)
			cmd.Println("Restart it with: caam auth-agent service install")
			setupErr = errors.Join(setupErr, restartErr)
		}
	}
	if dryRun {
		cmd.Println("Run without --dry-run to apply these changes.")
	} else if restarted {
		cmd.Println("The auth-agent service was restarted with the updated configuration.")
		cmd.Println("Check it with: caam auth-agent service status")
	} else if successCount > 0 && result.LocalConfigPath != "" {
		cmd.Println("1. Sign in to the Google accounts the agent should use (once per machine):")
		cmd.Println("     caam auth-agent signin")
		cmd.Println("   and add them to the rotation:")
		cmd.Printf("     caam auth-agent accounts add --config %s <email>...\n", result.LocalConfigPath)
		cmd.Println("2. Run the local agent as a login service:")
		cmd.Println("     caam auth-agent service install")
		cmd.Println("   or in the foreground:")
		cmd.Printf("     caam auth-agent --config %s\n", result.LocalConfigPath)
	}

	if ctxErr := ctx.Err(); ctxErr != nil && !errors.Is(setupErr, ctxErr) {
		setupErr = errors.Join(setupErr, ctxErr)
	}
	return setupErr
}

// restartInstalledAgentService restarts an installed auth-agent service so it
// loads the coordinators and tokens setup just wrote. It reports whether a
// service was restarted.
func restartInstalledAgentService(ctx context.Context, configPath string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if configPath == "" {
		return false, nil
	}
	svc, err := deploy.NewAgentService(configPath)
	if err != nil {
		return false, err
	}
	if svc.GOOS != "linux" && svc.GOOS != "darwin" {
		return false, nil // This platform has no managed agent service to restart.
	}
	st, err := svc.Status(ctx)
	if err != nil {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if !st.Installed {
		return false, nil
	}
	if _, err := svc.Install(ctx); err != nil {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return true, nil
}
