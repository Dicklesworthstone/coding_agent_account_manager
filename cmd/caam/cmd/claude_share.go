package cmd

import (
	"fmt"
	"slices"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/claudeassets"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	"github.com/spf13/cobra"
)

func init() {
	claudeCmd := &cobra.Command{Use: "claude", Short: "Manage Claude-specific profile policy"}
	claudeCmd.AddCommand(newClaudeShareCommand())
	claudeCmd.AddCommand(newClaudeImportConfigDirsCommand())
	rootCmd.AddCommand(claudeCmd)
}

func newClaudeShareCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "share",
		Short: "Choose tooling shared by isolated Claude profiles",
		Long: `Choose which host ~/.claude tooling directories isolated profiles share.
All items are private by default. Projects, history, sessions, logs, credentials,
and settings cannot be shared by this command. Shallow profiles are unaffected.

Changes apply on the next isolated profile run. Enabling sharing preserves any
profile-owned directory in a backup. Disabling sharing converts a managed link
into a private copy, preserving its files. Running profiles are not modified.

Examples:
  caam claude share --list
  caam claude share --add skills,agents,commands
  caam claude share --remove plugins --dry-run`,
		Args: cobra.NoArgs,
		// This command only reads/writes the policy. In particular, --list and
		// --dry-run must not run the root command's legacy-store migration.
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error { return nil },
		RunE:              runClaudeShare,
	}
	command.Flags().Bool("list", false, "list the allowed items and current sharing policy")
	command.Flags().StringSlice("add", nil, "allowlisted items to share (comma separated)")
	command.Flags().StringSlice("remove", nil, "items to make private (comma separated)")
	command.Flags().Bool("dry-run", false, "preview the policy without writing configuration")
	return command
}

func runClaudeShare(cmd *cobra.Command, args []string) error {
	list, _ := cmd.Flags().GetBool("list")
	add, _ := cmd.Flags().GetStringSlice("add")
	remove, _ := cmd.Flags().GetStringSlice("remove")
	dryRun, _ := cmd.Flags().GetBool("dry-run")
	if list && (len(add) != 0 || len(remove) != 0) {
		return fmt.Errorf("--list cannot be combined with --add or --remove")
	}
	for _, item := range append(append([]string(nil), add...), remove...) {
		if err := claudeassets.ValidateItem(item); err != nil {
			return err
		}
	}
	for _, item := range add {
		if slices.Contains(remove, item) {
			return fmt.Errorf("Claude item %q cannot be added and removed together", item)
		}
	}
	current, err := config.Load()
	if err != nil {
		return err
	}
	selected := make(map[string]bool)
	for _, item := range current.Claude.SharedItems {
		selected[item] = true
	}
	for _, item := range add {
		selected[item] = true
	}
	for _, item := range remove {
		delete(selected, item)
	}
	next := make([]string, 0, len(selected))
	for _, item := range claudeassets.AllowedItems() {
		if selected[item] {
			next = append(next, item)
		}
	}
	changed := len(next) != len(current.Claude.SharedItems)
	if !changed {
		for _, item := range current.Claude.SharedItems {
			if !selected[item] {
				changed = true
				break
			}
		}
	}
	if changed && !dryRun {
		current.Claude.SharedItems = next
		if err := current.Save(); err != nil {
			return err
		}
	}
	for _, item := range claudeassets.AllowedItems() {
		status := "private"
		if selected[item] {
			status = "shared"
		}
		fmt.Fprintf(cmd.OutOrStdout(), "%-10s %s\n", item, status)
	}
	if dryRun {
		fmt.Fprintln(cmd.OutOrStdout(), "Dry run: configuration unchanged. This policy would apply on the next isolated Claude run.")
	} else if changed {
		fmt.Fprintln(cmd.OutOrStdout(), "Saved. Changes apply on the next isolated Claude run; existing sessions are unchanged.")
	}
	return nil
}
