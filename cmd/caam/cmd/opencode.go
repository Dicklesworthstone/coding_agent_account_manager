package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
				return writeOpenCodeAccounts(out, rows)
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
	for _, action := range []string{"capture", "activate"} {
		help := "Copy the native selection into an isolated OpenCode profile"
		if action == "activate" {
			help = "Make the isolated OpenCode selection active in the native database"
		}
		sub := &cobra.Command{
			Use:   action + " <integration-id> <profile>",
			Short: help,
			Args:  cobra.ExactArgs(2),
			Long: help + `. Only the selected stored login is transferred.
An existing credential with the same ID and a different value is preserved
as a conflict. Stop both sessions first. The two copies share one grant,
and an OAuth renewal can invalidate the other copy.`,
			RunE: func(cmd *cobra.Command, args []string) error {
				return transferOpenCode(cmd, args[0], args[1])
			},
		}
		if action == "capture" {
			sub.Flags().Bool("create", false, "Enroll a new isolated profile and refuse any existing destination")
			sub.Long += `

The destination must already exist unless you use --create. With --create,
CAAM verifies the new database before publishing the profile. The native
selection stays unchanged.`
			sub.Example = "  caam opencode capture openai work --create\n  caam opencode list --profile work"
		}
		parent.AddCommand(sub)
	}
	return parent
}

func writeOpenCodeAccounts(out io.Writer, rows []opencode.Account) error {
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "INTEGRATION\tCREDENTIAL ID\tMETHOD\tACTIVE\tSHARED\tNEEDS LOGIN")
	for _, row := range rows {
		fmt.Fprintf(w, "%s\t%s\t%s\t%t\t%t\t%t\n", row.Integration, row.ID, row.Method, row.Active, row.Shared, row.NeedsAuth)
	}
	return w.Flush()
}

// A database can hold several independent selections. Report them directly
// instead of attributing a legacy file's login state to every integration.
func openCodeProfileStatus(cmd *cobra.Command, name string) error {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	return profileStore.WithStoppedProfile(ctx, "opencode", name, func(p *profile.Profile, check func() error) error {
		if !opencode.HasAccountDatabase(p) {
			return opencode.ErrSelectionChanged
		}
		accounts, err := opencode.ProfileAccounts(ctx, p, check)
		if err != nil {
			return err
		}
		rows, err := accounts.List(ctx)
		if err != nil {
			return err
		}
		out := cmd.OutOrStdout()
		fmt.Fprintf(out, "Profile: opencode/%s\n  Path: %s\n  Locked: false\n", p.Name, p.BasePath)
		if len(rows) == 0 {
			_, err := fmt.Fprintln(out, "No connected OpenCode integrations.")
			return err
		}
		return writeOpenCodeAccounts(out, rows)
	})
}

func transferOpenCode(cmd *cobra.Command, integration, name string) error {
	ctx := cmd.Context()
	if cmd.Name() == "capture" {
		create, err := cmd.Flags().GetBool("create")
		if err != nil {
			return err
		}
		if create {
			account, err := opencode.CaptureNewProfile(ctx, profileStore, vault, integration, name)
			if err != nil {
				return err
			}
			cmd.Printf("Created OpenCode profile %s with %s for %s. Both copies share this login.\n", strings.TrimSpace(name), account.ID, account.Integration)
			return nil
		}
	}
	native, err := opencode.NativeAccounts()
	if err != nil {
		return err
	}
	return profileStore.WithStoppedProfile(ctx, "opencode", name, func(p *profile.Profile, check func() error) error {
		isolated, err := opencode.ProfileAccounts(ctx, p, check)
		if err != nil {
			return err
		}
		from, to := native, isolated
		if cmd.Name() == "activate" {
			from, to = isolated, native
		}
		return vault.WithMutationLockContext(ctx, func() error {
			id, err := opencode.TransferSelected(ctx, from, to, integration)
			if err != nil {
				return err
			}
			cmd.Printf("Verified %s for %s in the destination. Both copies share this login.\n", id, integration)
			return nil
		})
	})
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
