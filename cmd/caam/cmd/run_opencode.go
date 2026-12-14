package cmd

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	caamdb "github.com/Dicklesworthstone/coding_agent_account_manager/internal/db"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/exec"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/opencode"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/wrap"
	"github.com/spf13/cobra"
)

func runOpenCode(ctx context.Context, cmd *cobra.Command, args []string, retry config.WrapConfig, quiet bool) error {
	integration, _ := cmd.Flags().GetString("integration")
	if cmd.Flags().Changed("integration") && strings.TrimSpace(integration) == "" {
		return errors.New("expected a nonempty OpenCode integration ID")
	}
	if err := wrap.OpenCodeIntegration(args, integration); err != nil {
		return err
	}
	if _, err := opencode.RunArgs(args); err != nil {
		return err
	}
	if cmd.Flags().Changed("policy") || cmd.Flags().Changed("algorithm") {
		return errors.New("OpenCode V2 retries use the native account order; vault rotation --algorithm and --policy do not apply")
	}
	if precheck, _ := cmd.Flags().GetBool("precheck"); precheck {
		fmt.Fprintln(cmd.ErrOrStderr(), "caam: OpenCode V2 has no real-time quota precheck; running with native account selection")
	}
	cwd, err := getWd()
	if err != nil {
		return fmt.Errorf("get OpenCode project directory: %w", err)
	}
	stdin := cmd.InOrStdin()
	terminal := runInputIsTerminal(stdin)
	nativeCommand, _, _ := opencode.RunCommand(args)
	if nativeCommand == "run" && terminal {
		stdin = strings.NewReader("")
	}
	cfg := wrap.Config{
		Provider: "opencode", Args: args, WorkDir: cwd,
		MaxRetries: retry.MaxRetries, InitialDelay: retry.InitialDelay.Duration(),
		MaxDelay: retry.MaxDelay.Duration(), BackoffMultiplier: retry.BackoffMultiplier,
		Jitter: retry.Jitter, CooldownDuration: retry.CooldownDuration.Duration(), NotifyOnSwitch: !quiet,
		Stdin: stdin, Stdout: cmd.OutOrStdout(), Stderr: cmd.ErrOrStderr(),
		ReplayStdin: !terminal && runInputReplayable(stdin) || terminal && integration != "",
	}
	var history *caamdb.DB
	if integration != "" {
		history, err = getDB()
		if err != nil {
			return fmt.Errorf("open database for OpenCode account cooldowns: %w", err)
		}
	}
	finish := func(result *wrap.Result) error {
		if result.Err != nil {
			return result.Err
		}
		if result.ExitCode != 0 {
			return &exec.ExitCodeError{Code: result.ExitCode}
		}
		return nil
	}
	if !cmd.Flags().Changed("profile") {
		accounts, err := opencode.NativeAccounts()
		if err != nil {
			return err
		}
		// Ordinary native launch never reads vault credentials or isolated
		// registrations. Only an actual account switch takes the shared CAAM
		// mutation lock used by the explicit OpenCode switch command.
		managed := &nativeOpenCodeRunAccounts{Accounts: accounts}
		return finish(wrap.RunOpenCode(ctx, managed, cfg, integration, history))
	}
	name, _ := cmd.Flags().GetString("profile")
	if strings.TrimSpace(name) == "" {
		return errors.New("expected a nonempty OpenCode profile name")
	}
	if profileStore == nil {
		profileStore = profile.NewStore(profile.DefaultStorePath())
	}
	return profileStore.WithLoginProfile(ctx, "opencode", name, func(p *profile.Profile, check func() error) error {
		accounts, err := opencode.ProfileAccounts(ctx, p, check)
		if err != nil {
			return err
		}
		result := wrap.RunOpenCode(ctx, accounts, cfg, integration, history)
		if err := check(); err != nil {
			return errors.Join(finish(result), err)
		}
		if result.Err == nil {
			p.LastUsedAt = time.Now()
			if err := p.Save(); err != nil {
				return errors.Join(finish(result), fmt.Errorf("save OpenCode profile metadata: %w", err))
			}
		}
		return finish(result)
	})
}

type nativeOpenCodeRunAccounts struct{ *opencode.Accounts }

func (a *nativeOpenCodeRunAccounts) SwitchIfCurrent(ctx context.Context, integration, id, current string) error {
	managedVault := vault
	if managedVault == nil {
		managedVault = authfile.NewVault(authfile.DefaultVaultPath())
	}
	return managedVault.WithMutationLockContext(ctx, func() error {
		return a.Accounts.SwitchIfCurrent(ctx, integration, id, current)
	})
}
