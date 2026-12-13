package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/opencode"
	"github.com/spf13/cobra"
)

func init() {
	rootCmd.AddCommand(newOpenCodeCommand())
}

func newOpenCodeCommand() *cobra.Command {
	parent := &cobra.Command{
		Use:   "opencode",
		Short: "Manage OpenCode V2 accounts by integration",
		Long: `Use the installed OpenCode CLI in standalone mode. By default list and
switch address the native database. Pass --profile to use a stopped isolated
profile. These commands never read or replace legacy auth.json snapshots.`,
	}
	list := &cobra.Command{
		Use:   "list",
		Short: "List account IDs and the effective selection for each integration",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return withOpenCodeAccounts(cmd, func(a *opencode.Accounts) error {
				rows, err := a.List(cmd.Context())
				if err != nil {
					return err
				}
				out := cmd.OutOrStdout()
				if asJSON, _ := cmd.Flags().GetBool("json"); asJSON {
					return json.NewEncoder(out).Encode(rows)
				}
				w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
				fmt.Fprintln(w, "INTEGRATION\tCREDENTIAL ID\tMETHOD\tACTIVE\tSHARED\tNEEDS LOGIN")
				for _, row := range rows {
					fmt.Fprintf(w, "%s\t%s\t%s\t%t\t%t\t%t\n", row.Integration, row.ID, row.Method, row.Active, row.Shared, row.NeedsAuth)
				}
				return w.Flush()
			})
		},
	}
	list.Flags().Bool("json", false, "Output account selectors as JSON")
	selectCmd := &cobra.Command{
		Use:   "switch <integration-id> <credential-id>",
		Short: "Select and verify one stored OpenCode account",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withOpenCodeAccounts(cmd, func(a *opencode.Accounts) error {
				if err := a.Switch(cmd.Context(), args[0], args[1]); err != nil {
					return err
				}
				cmd.Printf("Selected %s for %s\n", args[1], args[0])
				return nil
			})
		},
	}
	for _, sub := range []*cobra.Command{list, selectCmd} {
		sub.Flags().StringP("profile", "p", "", "Use a stopped isolated OpenCode profile")
		parent.AddCommand(sub)
	}
	return parent
}

func withOpenCodeAccounts(cmd *cobra.Command, use func(*opencode.Accounts) error) error {
	ctx := cmd.Context()
	if !cmd.Flags().Changed("profile") {
		native, err := opencode.NativeAccounts()
		if err != nil {
			return err
		}
		if cmd.Name() == "list" {
			return use(native)
		}
		return vault.WithMutationLockContext(ctx, func() error { return use(native) })
	}
	name, err := cmd.Flags().GetString("profile")
	if err != nil || strings.TrimSpace(name) == "" {
		return errors.New("expected a nonempty OpenCode profile name")
	}
	return profileStore.WithStoppedProfile(ctx, "opencode", name, func(p *profile.Profile, check func() error) error {
		isolated, err := opencode.ProfileAccounts(ctx, p, check)
		if err != nil {
			return err
		}
		return use(isolated)
	})
}
