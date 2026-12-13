package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	caamsync "github.com/Dicklesworthstone/coding_agent_account_manager/internal/sync"
	"github.com/spf13/cobra"
)

const isolatedBackupWarning = "The snapshot shares the isolated profile's credential. For OAuth, it is not an independent OAuth login: keep the isolated session stopped while using the vault copy because refreshing either copy can invalidate the other. No tokens were refreshed."

func init() {
	profileCmd.AddCommand(newProfileBackupCommand())
	configureBackupSource(backupCmd)
	configureClaudeLoginVaultGuidance(loginCmd)
}

// configureClaudeLoginVaultGuidance closes the workflow loop for Claude.
// CAAM cannot drive Claude Code's /login flow, so point users directly from
// isolated authentication to the non-disruptive vault handoff.
func configureClaudeLoginVaultGuidance(cmd *cobra.Command) {
	cmd.Long += "\n\nClaude isolated-to-vault workflow:\n" +
		"  caam profile add claude isolated-name\n" +
		"  caam exec claude isolated-name\n" +
		"  # Inside Claude: /login, then /exit\n" +
		"  caam backup claude new-vault-name --from-profile isolated-name\n\n" +
		"The final backup does not activate or refresh either copy. The isolated source\n" +
		"must be stopped first, and the two copies share one OAuth grant: refreshing one\n" +
		"copy can make the other stale or invalid."

	liveRun := cmd.RunE
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if len(args) >= 2 && strings.EqualFold(strings.TrimSpace(args[0]), "claude") {
			name := strings.TrimSpace(args[1])
			if name == "" {
				name = "<name>"
			}
			return fmt.Errorf("caam login is not supported for the claude provider — use Claude Code's built-in /login flow instead. "+
				"For an isolated profile: 'caam profile add claude %s', then 'caam exec claude %s' and run /login followed by /exit. "+
				"To save that authenticated profile into the vault without touching the live login, run "+
				"'caam backup claude <new-vault-name> --from-profile %s'. The vault snapshot and isolated profile share one OAuth grant; "+
				"do not use both copies concurrently after either one refreshes", name, name, name)
		}
		return liveRun(cmd, args)
	}
}

// configureBackupSource adds isolated source selection to the ordinary backup
// command. Keep the native backup implementation and its startup behavior when
// the flag is absent. An explicitly empty flag must fail, never fall back to
// reading the live account. Both isolated interfaces use the same store API.
func configureBackupSource(cmd *cobra.Command) {
	cmd.Flags().String("from-profile", "", "Read an isolated Claude, Codex, Gemini, Antigravity, Grok, or Cursor profile instead of the live login; destination must be new")
	cmd.Long += `

To save a stopped, isolated Claude, Codex, Gemini, Antigravity, Grok, or Cursor login without touching the live account:
  caam backup claude new-vault-name --from-profile isolated-name
  caam backup codex new-vault-name --from-profile isolated-name
  caam backup gemini new-vault-name --from-profile isolated-name
  caam backup agy new-vault-name --from-profile isolated-name
  caam backup grok new-vault-name --from-profile isolated-name
  caam backup cursor new-vault-name --from-profile isolated-name

Existing vault names are never overwritten in this mode. For OAuth logins,
keep the isolated session stopped while using the vault copy because refreshing
either can invalidate the other.`
	liveRun := cmd.RunE
	cmd.PersistentPreRunE = func(cmd *cobra.Command, args []string) error {
		if cmd.Flags().Changed("from-profile") {
			// Do not run migrations or live token/keychain warnings, even for
			// an invalid source, unsupported tool, or malformed destination.
			return nil
		}
		root := cmd.Root()
		if root != cmd && root.PersistentPreRunE != nil {
			return root.PersistentPreRunE(cmd, args)
		}
		return nil
	}
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if !cmd.Flags().Changed("from-profile") {
			return liveRun(cmd, args)
		}
		source, err := cmd.Flags().GetString("from-profile")
		if err != nil {
			return err
		}
		return runIsolatedVaultBackup(cmd, args[0], source, args[1])
	}
}

func newProfileBackupCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "backup <tool> <profile-name>",
		Short: "Save a stopped isolated login to a new vault entry without switching accounts",
		Long: `Save an existing isolated Claude, Codex, Gemini, Antigravity, Grok, or Cursor login to the account vault.

For Codex, exit the isolated session and run:
  caam profile backup codex work --as work-snapshot
This snapshots auth.json selected by the profile's file credential store.
OAuth, device-code logins and API keys are supported.

For Gemini, exit the isolated session and run:
  caam profile backup gemini work --as work-snapshot
The snapshot saves the selected OAuth login or stored Gemini API key.
Vertex AI profiles use external application default credentials.

For Antigravity, exit the isolated session and run:
  caam profile backup agy work --as work-snapshot
The snapshot saves only the selected antigravity-oauth-token. The native
keychain, shared Gemini credentials, and machine settings are not imported.

For Grok, exit the isolated session and run:
  caam profile backup grok work --as work-snapshot
The snapshot preserves auth.json from the profile's home/.grok directory.
It requires one native OAuth grant. Machine config.toml, community CLI stores,
and deployment keys from the environment are not imported.

For Cursor, exit the isolated session and run:
  caam profile backup cursor work --as work-snapshot
The snapshot preserves the selected auth.json session or saved API key.
Canonical credentials take precedence over the legacy profile location.
Only file-backed sessions or saved keys can be snapshotted; native keychain
contents are not exported.

Unlike 'caam backup' without --from-profile, this command reads the named
isolated profile, not the currently active login. For Claude it captures .credentials.json,
.claude.json, settings.json and auth.json from its selected config directory.
XDG authentication takes precedence; legacy-only home/.claude logins are also
supported without migrating or mixing the two stores. Modern OAuth credentials
do not need an account label in .claude.json. Stored API keys use the same
selection and routing rules as isolated execution; external key helpers are
unsupported. It does not clear, replace, refresh or activate the live Claude login.

Finish /login and exit the isolated session first. Other agents using the live
login may keep running. Existing vault names are never overwritten; use --as to
choose a different name. The isolated profile is retained unchanged.

Example:
  caam profile add claude second
  caam exec claude second
  # Inside Claude: /login, then /exit
  caam profile backup claude second
  caam profile backup claude second --as second-snapshot
  # Equivalent through the ordinary backup command:
  caam backup claude second-snapshot --from-profile second
  # Later, when you intend to switch the live login:
  caam activate claude second

For OAuth, the two saved copies share a grant, not independent refresh tokens.
Keep the isolated OAuth session stopped while using its vault snapshot.
'caam auth import' creates isolated profiles; this command creates vault entries.`,
		Args: cobra.ExactArgs(2),
		// The root hook runs live token warnings (which may mirror a keychain)
		// and legacy store migration. Neither belongs in a read-only-source
		// workflow. Initialize only the two stores below, without that hook.
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error { return nil },
		RunE:              runProfileBackup,
	}
	cmd.Flags().String("as", "", "New vault profile name (defaults to the isolated profile name)")
	cmd.Flags().Bool("json", false, "Output a JSON result")
	return cmd
}

type profileBackupResult struct {
	Success       bool     `json:"success"`
	Published     bool     `json:"published,omitempty"`
	Tool          string   `json:"tool"`
	Profile       string   `json:"profile"`
	SourceProfile string   `json:"source_profile"`
	Path          string   `json:"path,omitempty"`
	Warnings      []string `json:"warnings,omitempty"`
	Error         string   `json:"error,omitempty"`
}

func runProfileBackup(cmd *cobra.Command, args []string) error {
	target, err := cmd.Flags().GetString("as")
	if err != nil {
		return err
	}
	if !cmd.Flags().Changed("as") {
		target = args[1]
	}
	return runIsolatedVaultBackup(cmd, args[0], args[1], target)
}

func runIsolatedVaultBackup(cmd *cobra.Command, tool, source, target string) error {
	jsonOutput, err := cmd.Flags().GetBool("json")
	if err != nil {
		return err
	}
	tool = strings.ToLower(strings.TrimSpace(tool))
	source = strings.TrimSpace(source)
	target = strings.TrimSpace(target)
	result := profileBackupResult{Tool: tool, Profile: target, SourceProfile: source}

	backup := func() error {
		store := profile.NewStore(profile.DefaultStorePath())
		vault := authfile.NewVault(authfile.DefaultVaultPath())
		if err := store.BackupToVault(vault, tool, source, target); err != nil {
			return err
		}
		result.Success = true
		result.Published = true
		result.Path = vault.ProfilePath(tool, target)
		return nil
	}
	err = backup()
	if err != nil {
		result.Error = err.Error()
		var published *authfile.SnapshotPublishedError
		if errors.As(err, &published) {
			// Publication cannot be undone after a failed directory flush:
			// another process may already be using this complete snapshot.
			result.Published = true
			result.Path = published.Path
		}
	}
	if result.Published {
		if tool == "claude" {
			result.Warnings = append([]string{isolatedBackupWarning}, claudeBackupIdentityWarnings(result.Path)...)
		} else {
			result.Warnings = []string{"The snapshot shares the isolated profile's credential. For OAuth accounts, keep the isolated session stopped while using the vault copy because a refresh can invalidate the other copy."}
		}
	}
	if result.Success {
		if queueErr := caamsync.QueuePublishedProfile(cmd.Context(), authfile.DefaultVaultPath(), tool, target, "backup"); queueErr != nil {
			result.Warnings = append(result.Warnings, "Backup saved, but automatic sync could not be queued: "+queueErr.Error())
		}
	}
	if jsonOutput {
		// Match ordinary backup's machine-readable failure contract: one JSON
		// result and a nonzero exit, without Cobra appending usage or errors.
		cmd.SilenceUsage = true
		cmd.SilenceErrors = true
		return errors.Join(err, json.NewEncoder(cmd.OutOrStdout()).Encode(result))
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Saved isolated %s/%s to vault %s/%s. The live login was not changed.\n", tool, source, tool, target)
	for _, warning := range result.Warnings {
		fmt.Fprintln(cmd.ErrOrStderr(), "Warning:", warning)
	}
	return nil
}
