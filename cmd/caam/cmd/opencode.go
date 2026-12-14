package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"unicode/utf8"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/bundle"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/opencode"
	"github.com/spf13/cobra"
	"golang.org/x/term"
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
	export := &cobra.Command{
		Use:   "export <profile>",
		Short: "Back up every stored OpenCode account and integration selection",
		Args:  cobra.ExactArgs(1),
		Long: `Export a stopped isolated profile through the native account interface.
The explicit output file must not exist and is created privately with mode 0600.
It contains reusable API keys and OAuth tokens. Use --encrypt to protect them
with a passphrase using AES-256-GCM and Argon2id. The encrypted backup is one
self-contained file; no separate metadata file is needed. Enter the passphrase
at the terminal, or name an environment variable with --password-env NAME.

The versioned JSON includes every stored account, the selected account for each
integration, description and tags. Service registrations, database files, native
configuration and session history are excluded. Shared identities and external
credentials cannot be exported independently. Use 'caam opencode import' to
restore this format; the ordinary vault bundle commands use legacy auth.json.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			output, _ := cmd.Flags().GetString("output")
			encrypt, _ := cmd.Flags().GetBool("encrypt")
			var encode func([]byte) ([]byte, error)
			if encrypt {
				password, err := openCodeBackupPassword(cmd, true)
				if err != nil {
					return err
				}
				encode = func(data []byte) ([]byte, error) {
					return encryptOpenCodeBackup(cmd.Context(), data, password)
				}
			} else if cmd.Flags().Changed("password-env") {
				return errors.New("--password-env requires --encrypt when exporting")
			}
			passwordEnv, _ := cmd.Flags().GetString("password-env")
			ctx := opencode.WithBackupSecretEnvironment(cmd.Context(), passwordEnv)
			count, err := opencode.ExportProfile(ctx, profileStore, args[0], output, encode)
			if err != nil {
				return err
			}
			if encrypt {
				cmd.Printf("Exported %d OpenCode account(s) to %s with passphrase encryption. Keep the passphrase to restore this backup.\n", count, output)
			} else {
				cmd.Printf("Exported %d OpenCode account(s) to %s. This file contains reusable credentials.\n", count, output)
			}
			return nil
		},
	}
	export.Flags().StringP("output", "o", "", "Write the private backup to this new file (required)")
	export.Flags().Bool("encrypt", false, "Protect every account and its metadata with passphrase encryption")
	export.Flags().String("password-env", "", "Read the encryption passphrase from this environment variable (otherwise prompt at a terminal)")
	_ = export.MarkFlagRequired("output")
	importCmd := &cobra.Command{
		Use:   "import <backup-file> <profile>",
		Short: "Restore an OpenCode account backup into a fresh isolated database",
		Args:  cobra.ExactArgs(2),
		Long: `Restore a backup created by 'caam opencode export'. CAAM checks the
entire bounded file before invoking OpenCode, restores all accounts through the
native interface and verifies each integration's selected ID before publication.
Encrypted backups are detected from their contents. Enter the passphrase at
the terminal or use --password-env NAME. Wrong passwords, damaged ciphertext
and unsupported encryption parameters fail before any native command starts.
The native host database is not opened or activated.

An existing profile is preserved unless --force is supplied. A forced restore
retains the complete previous profile and reports its recovery path. Running
profiles cannot be replaced. Restored OAuth accounts share the backed-up grant;
renewal elsewhere can invalidate it. No account is logged out to undo a failure.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			force, _ := cmd.Flags().GetBool("force")
			decode := func(data []byte) ([]byte, error) { return decryptOpenCodeBackup(cmd, data) }
			passwordEnv, _ := cmd.Flags().GetString("password-env")
			ctx := opencode.WithBackupSecretEnvironment(cmd.Context(), passwordEnv)
			result, err := opencode.ImportProfile(ctx, profileStore, args[1], args[0], force, decode)
			if err != nil {
				return err
			}
			cmd.Printf("Restored %d OpenCode account(s) and verified their selections in opencode/%s. OAuth copies share the same grant.\n", result.Accounts, result.Profile.Name)
			if result.BackupPath != "" {
				cmd.Printf("Previous profile retained at: %s\n", result.BackupPath)
			}
			return nil
		},
	}
	importCmd.Flags().Bool("force", false, "Replace a stopped profile while retaining its complete previous contents")
	importCmd.Flags().String("password-env", "", "Read the encrypted backup's passphrase from this environment variable (otherwise prompt at a terminal)")
	parent.AddCommand(export, importCmd)
	return parent
}

const openCodeEncryptedBackupFormat = "caam-opencode-encrypted-accounts"

type openCodeEncryptedBackup struct {
	Format     string                     `json:"format"`
	Version    int                        `json:"version"`
	Encryption *bundle.EncryptionMetadata `json:"encryption"`
	Payload    []byte                     `json:"payload"`
}

func encryptOpenCodeBackup(ctx context.Context, data []byte, password string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data) > 2<<20 {
		return nil, errors.New("OpenCode account backup exceeds the encryption size limit or is empty")
	}
	ciphertext, metadata, err := bundle.EncryptBundle(data, password)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return json.Marshal(openCodeEncryptedBackup{
		Format: openCodeEncryptedBackupFormat, Version: 1, Encryption: metadata, Payload: ciphertext,
	})
}

func decryptOpenCodeBackup(cmd *cobra.Command, data []byte) ([]byte, error) {
	if err := cmd.Context().Err(); err != nil {
		return nil, err
	}
	if len(data) > 4<<20 || !uniqueOpenCodeBackupJSON(data) {
		return nil, errors.New("invalid or oversized OpenCode account backup")
	}
	var marker struct {
		Format string `json:"format"`
	}
	if json.Unmarshal(data, &marker) != nil {
		return nil, errors.New("invalid OpenCode account backup")
	}
	if marker.Format != openCodeEncryptedBackupFormat {
		if cmd.Flags().Changed("password-env") {
			return nil, errors.New("this OpenCode backup is not encrypted; omit --password-env for a plaintext backup")
		}
		return data, nil // The native importer validates the complete plaintext format.
	}
	var saved openCodeEncryptedBackup
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&saved) != nil || saved.Version != 1 || len(saved.Payload) < 16 || len(saved.Payload) > (2<<20)+16 {
		return nil, errors.New("invalid or unsupported encrypted OpenCode account backup")
	}
	// Validate untrusted costs and nonce lengths before prompting or deriving
	// a key. DecryptBundle applies the same validation for every other caller.
	if err := bundle.ValidateEncryptionMetadata(saved.Encryption); err != nil {
		return nil, errors.New("invalid or unsupported OpenCode backup encryption parameters")
	}
	password, err := openCodeBackupPassword(cmd, false)
	if err != nil {
		return nil, err
	}
	plain, err := bundle.DecryptBundle(saved.Payload, saved.Encryption, password)
	if err != nil {
		return nil, errors.New("cannot decrypt OpenCode backup: incorrect passphrase or damaged file")
	}
	if err := cmd.Context().Err(); err != nil {
		bundle.SecureWipe(plain)
		return nil, err
	}
	return plain, nil
}

// Reject duplicate fields and case aliases before reading the format marker
// or interpreting encryption metadata. The file bound is enforced by callers.
func uniqueOpenCodeBackupJSON(data []byte) bool {
	if !utf8.Valid(data) || !json.Valid(data) {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var read func(int) bool
	read = func(depth int) bool {
		if depth > 64 {
			return false
		}
		token, err := decoder.Token()
		if err != nil {
			return false
		}
		if token != json.Delim('{') && token != json.Delim('[') {
			return true
		}
		keys := make(map[string]bool)
		for decoder.More() {
			if token == json.Delim('{') {
				name, err := decoder.Token()
				key, ok := name.(string)
				key = strings.ToLower(key)
				if err != nil || !ok || keys[key] {
					return false
				}
				keys[key] = true
			}
			if !read(depth + 1) {
				return false
			}
		}
		_, err = decoder.Token()
		return err == nil
	}
	return read(0)
}

func openCodeBackupPassword(cmd *cobra.Command, confirm bool) (string, error) {
	if err := cmd.Context().Err(); err != nil {
		return "", err
	}
	if cmd.Flags().Changed("password-env") {
		name, _ := cmd.Flags().GetString("password-env")
		if name == "" || strings.ContainsAny(name, "=\x00\r\n") {
			return "", errors.New("--password-env requires an environment variable name")
		}
		value, exists := os.LookupEnv(name)
		if !exists || value == "" {
			return "", errors.New("the environment variable named by --password-env is unset or empty")
		}
		return value, nil
	}
	input, ok := cmd.InOrStdin().(interface{ Fd() uintptr })
	if !ok || !term.IsTerminal(int(input.Fd())) {
		return "", errors.New("a passphrase is required; use --password-env NAME for non-interactive backup operations")
	}
	read := func(prompt string) ([]byte, error) {
		fmt.Fprint(cmd.ErrOrStderr(), prompt)
		password, err := term.ReadPassword(int(input.Fd()))
		fmt.Fprintln(cmd.ErrOrStderr())
		return password, err
	}
	password, err := read("Backup passphrase: ")
	defer bundle.SecureWipe(password)
	if err != nil || len(password) == 0 {
		return "", errors.New("could not read a nonempty backup passphrase")
	}
	if confirm {
		repeated, err := read("Confirm passphrase: ")
		defer bundle.SecureWipe(repeated)
		if err != nil || !bytes.Equal(password, repeated) {
			return "", errors.New("backup passphrases do not match")
		}
	}
	if err := cmd.Context().Err(); err != nil {
		return "", err
	}
	return string(password), nil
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
