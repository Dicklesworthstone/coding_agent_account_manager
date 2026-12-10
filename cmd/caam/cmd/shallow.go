package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	caamexec "github.com/Dicklesworthstone/coding_agent_account_manager/internal/exec"
	providerapi "github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/shallow"
	"github.com/spf13/cobra"
)

// =============================================================================
// SHALLOW PROFILE COMMANDS — concurrent multi-account multiplexing.
// =============================================================================
//
// "Shallow" because each profile shares everything with the user's real HOME
// EXCEPT credentials and managed configuration. See internal/shallow for the
// provider-specific layout rationale.

const shallowClaudeOAuthTokenMaxSize = 16 * 1024

// resolveShallowManager returns a shallow.Manager rooted at the path implied by
// (in priority order): --base flag, $CAAM_SHALLOW_HOMES_DIR, $CAAM_HOME/shallow-homes,
// or ~/orch-homes. The flag wins so tests and operators can isolate.
func resolveShallowManager(cmd *cobra.Command) (*shallow.Manager, error) {
	base, _ := cmd.Flags().GetString("base")
	return shallow.NewManager(strings.TrimSpace(base), "")
}

// shallowProfileCmd is the parent command for shallow profile management.
var shallowProfileCmd = &cobra.Command{
	Use:   "shallow-profile",
	Short: "Manage shallow profiles for concurrent multi-account use",
	Long: `Manage shallow profiles — per-identity HOME directories where credentials
and managed configuration are real files and everything else is a symlink back
to your real HOME.

This enables N parallel sessions, each pinned to a different account, while
preserving shared state (shell history, git config, ssh keys, conversation
history). Unlike 'caam profile add' which gives each profile a blank,
fully-isolated HOME, shallow profiles only isolate what MUST differ (the
provider's identity files).

Supported providers (--tool, or inferred from --from-vault): claude, codex, agy.
Each provider keeps its own identity and managed configuration files real and
private; everything else symlinks back to your real HOME.

Layout under ~/orch-homes/<name>/ (claude shown):

  .claude/.credentials.json       (real file — per-identity OAuth tokens)
  .claude/.credentials.lock       (real file — per-identity flock target)
  .claude/settings.json           (real file — shared policy, private auth helpers)
  .claude.json                    (real file — Claude rewrites this on each run)
  .claude/projects, .claude/todos (symlinks → ~/.claude/projects, etc.)
  .bashrc, .gitconfig, .ssh, ...  (symlinks → ~/.bashrc, etc.)

  codex: .codex/auth.json + .codex/config.toml are real (CODEX_HOME is pinned).
  agy:   .gemini/antigravity-cli/antigravity-oauth-token (+ optional Google
         identity files) are real (GEMINI_HOME is pinned).
         settings.json is a private copy of the current real-HOME configuration,
         never restored from a credential backup.

Spawn under a shallow identity with:

  caam shallow-spawn <name>            # runs the profile's own provider CLI
  caam shallow-spawn <name> -- <cmd>   # runs any other command

which sets HOME=~/orch-homes/<name> (plus CODEX_HOME/GEMINI_HOME for those
providers) and execs the command.`,
}

func init() {
	shallowProfileCmd.PersistentFlags().String("base", "", "shallow profiles base dir (default: $CAAM_SHALLOW_HOMES_DIR or ~/orch-homes)")
	shallowProfileCmd.AddCommand(shallowProfileCreateCmd)
	shallowProfileCmd.AddCommand(shallowProfileListCmd)
	shallowProfileCmd.AddCommand(shallowProfileDeleteCmd)
	shallowProfileCmd.AddCommand(shallowProfileSyncConfigCmd)
	shallowProfileCmd.AddCommand(newShallowKeychainCommand())
	rootCmd.AddCommand(shallowProfileCmd)
	rootCmd.AddCommand(shallowSpawnCmd)
}

// shallowProfileCreateCmd creates a new shallow profile.
var shallowProfileCreateCmd = &cobra.Command{
	Use:   "create <name>",
	Short: "Create a new shallow profile",
	Long: `Create a new shallow profile. Provisions the symlink farm and copies the
provider's primary credential into the shallow HOME (claude .credentials.json,
codex auth.json, or the agy antigravity-oauth-token).

Provider:
  --tool claude|codex|agy   Selects the layout. Inferred from --from-vault.
                            Defaults to claude when neither is given.

Credential source (one of):
  --from-vault <tool>/<profile>   Use an existing caam vault profile (infers --tool)
  --from-file <path>              Copy the primary auth file from a path (needs --tool
                                  for non-claude providers)
  (none)                          Leave the credential empty; populate later via login

Examples:
  caam shallow-profile create alice --from-vault claude/alice@example.com
  caam shallow-profile create codex-bob --from-vault codex/bob --json
  caam shallow-profile create agy-carol --from-vault agy/carol --json
  caam shallow-profile create codex-x --tool codex --from-file /tmp/auth.json
  caam shallow-profile create scratch                 # empty credentials (claude)
  caam shallow-profile create seat --tool claude --host-keychain
  caam shallow-profile create alice --force           # overwrite existing
  caam shallow-profile create alice --base /tmp/test-orch-homes

--host-keychain records an explicit Claude setup-token seat. On macOS it shares
the host Keychain for gh, git and credential launchers. Every spawn or environment
export then requires CLAUDE_CODE_OAUTH_TOKEN, or a direct launch may use
--claude-oauth-token-fd. The default continues to isolate the host Keychain.
To opt an existing profile in without replacing it, use:
  caam shallow-profile keychain <name> --host-keychain`,
	Args: cobra.ExactArgs(1),
	RunE: runShallowProfileCreate,
}

func init() {
	shallowProfileCreateCmd.Flags().String("tool", "", "provider for this shallow profile: claude (default), codex, or agy. Inferred from --from-vault <tool>/<profile>.")
	shallowProfileCreateCmd.Flags().String("from-vault", "", "credential source: <tool>/<profile> from caam's vault (e.g. claude/alice@example.com, codex/bob, agy/carol)")
	shallowProfileCreateCmd.Flags().String("from-file", "", "credential source: arbitrary path to the provider's primary auth file (requires --tool for non-claude)")
	shallowProfileCreateCmd.Flags().String("from-claude-json", "", "optional path to copy as <home>/.claude.json (claude only; defaults to ~/.claude.json)")
	shallowProfileCreateCmd.Flags().Bool("force", false, "overwrite an existing shallow profile")
	shallowProfileCreateCmd.Flags().Bool("json", false, "output as JSON")
	shallowProfileCreateCmd.Flags().Bool("host-keychain", false, "for Claude setup-token seats: record host Keychain sharing and require a token on every launch")
}

type shallowCreateOutput struct {
	Success        bool   `json:"success"`
	Name           string `json:"name"`
	Provider       string `json:"provider,omitempty"`
	Path           string `json:"path"`
	CredentialPath string `json:"credential_path,omitempty"`
	CredentialFrom string `json:"credential_from,omitempty"`
	HostKeychain   bool   `json:"host_keychain,omitempty"`
	Error          string `json:"error,omitempty"`
}

func runShallowProfileCreate(cmd *cobra.Command, args []string) error {
	name := args[0]
	jsonOut, _ := cmd.Flags().GetBool("json")
	force, _ := cmd.Flags().GetBool("force")
	tool, _ := cmd.Flags().GetString("tool")
	tool = strings.ToLower(strings.TrimSpace(tool))
	fromVault, _ := cmd.Flags().GetString("from-vault")
	fromFile, _ := cmd.Flags().GetString("from-file")
	fromClaudeJSON, _ := cmd.Flags().GetString("from-claude-json")
	hostKeychain, _ := cmd.Flags().GetBool("host-keychain")

	output := shallowCreateOutput{Name: name}
	emit := func(err error) error {
		if jsonOut {
			output.Success = err == nil
			if err != nil {
				output.Error = err.Error()
			}
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			return enc.Encode(output)
		}
		return err
	}

	if fromVault != "" && fromFile != "" {
		return emit(fmt.Errorf("--from-vault and --from-file are mutually exclusive"))
	}

	mgr, err := resolveShallowManager(cmd)
	if err != nil {
		return emit(fmt.Errorf("init shallow manager: %w", err))
	}

	opts := shallow.CreateOptions{
		Force:            force,
		SourceClaudeJSON: fromClaudeJSON,
		HostKeychain:     hostKeychain,
	}

	// Determine the provider and resolve the credential source(s).
	provider := tool
	switch {
	case fromVault != "":
		vaultProvider, primary, extras, vaultClaudeJSON, label, err := resolveVaultProvider(fromVault)
		if err != nil {
			return emit(err)
		}
		if tool != "" && tool != vaultProvider {
			return emit(fmt.Errorf("--tool %q conflicts with --from-vault tool %q", tool, vaultProvider))
		}
		provider = vaultProvider
		opts.CredentialSource = primary
		opts.ExtraSources = extras
		opts.CredentialFromLabel = label
		// Prefer the vault profile's own saved .claude.json (which carries the
		// matching onboarding/readiness state for these credentials) over the
		// real HOME's, unless the user overrode it with --from-claude-json
		// (issue #80).
		if opts.SourceClaudeJSON == "" && vaultClaudeJSON != "" {
			opts.SourceClaudeJSON = vaultClaudeJSON
		}
	case fromFile != "":
		if provider == "" {
			provider = "claude"
		}
		abs, err := filepath.Abs(fromFile)
		if err != nil {
			return emit(fmt.Errorf("resolve --from-file: %w", err))
		}
		if _, err := os.Stat(abs); err != nil {
			return emit(fmt.Errorf("--from-file: %w", err))
		}
		opts.CredentialSource = abs
		opts.CredentialFromLabel = "file:" + abs
	default:
		if provider == "" {
			provider = "claude"
		}
		// No credential source — terse stderr nudge unless json.
		if !jsonOut {
			fmt.Fprintln(cmd.ErrOrStderr(), "note: no --from-vault/--from-file given; the primary credential will be empty.")
			if hostKeychain {
				fmt.Fprintln(cmd.ErrOrStderr(), "      Provide a setup token through CLAUDE_CODE_OAUTH_TOKEN or --claude-oauth-token-fd on each launch.")
			} else {
				fmt.Fprintln(cmd.ErrOrStderr(), "      Populate it before running 'shallow-spawn' (e.g. by signing in inside the shallow HOME).")
			}
		}
	}
	opts.Provider = provider
	output.Provider = provider

	home, err := mgr.Create(name, opts)
	if err != nil {
		return emit(fmt.Errorf("create shallow profile: %w", err))
	}

	output.Path = home
	output.CredentialFrom = opts.CredentialFromLabel
	output.HostKeychain = hostKeychain
	if credPath, perr := mgr.CredentialPath(name); perr == nil {
		output.CredentialPath = credPath
	}
	if jsonOut {
		output.Success = true
		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetIndent("", "  ")
		return enc.Encode(output)
	}

	fmt.Fprintf(cmd.OutOrStdout(), "Created shallow profile %q (provider: %s)\n", name, provider)
	fmt.Fprintf(cmd.OutOrStdout(), "  Path: %s\n", home)
	if opts.CredentialFromLabel != "" {
		fmt.Fprintf(cmd.OutOrStdout(), "  Credentials: %s\n", opts.CredentialFromLabel)
	}
	if hostKeychain {
		fmt.Fprintln(cmd.OutOrStdout(), "  Keychain: host (explicit setup token required on every launch)")
	}
	fmt.Fprintf(cmd.OutOrStdout(), "\nNext steps:\n")
	fmt.Fprintf(cmd.OutOrStdout(), "  caam shallow-spawn %s              # opens %s under this profile\n", name, shallowSpawnHintBin(provider))
	fmt.Fprintf(cmd.OutOrStdout(), "  caam shallow-spawn %s -- <cmd>     # or any other command\n", name)
	return nil
}

func newShallowKeychainCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "keychain <name>",
		Short: "Inspect or record host Keychain access for a Claude setup-token seat",
		Long: `Inspect a Claude shallow profile's recorded Keychain policy.
With --host-keychain, opt this profile into using the host macOS Keychain for
tools such as gh and git. Every later spawn or environment export requires an
explicit setup token; CAAM never saves that token in the profile.

This changes only .caam-shallow.json. Existing credentials, preferences, and
Keychains are preserved. Missing host Keychain links are added on the next
successful launch on macOS. Existing whole-Preferences links remain usable.

--host-keychain=false restores the default launch checks without removing any
shared resources. If those checks refuse a shared layout, create a new default
profile before using stored Claude credentials.

  caam shallow-profile keychain seat
  caam shallow-profile keychain seat --host-keychain
  caam shallow-profile keychain seat --host-keychain=false`,
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		// A policy inspection/change does not need legacy migration or access to
		// any live credential store.
		PersistentPreRunE: func(*cobra.Command, []string) error { return nil },
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, err := resolveShallowManager(cmd)
			if err != nil {
				return err
			}
			prof, err := mgr.Get(args[0])
			if err != nil {
				return err
			}
			provider, err := mgr.ResolveProvider(args[0])
			if err != nil {
				return err
			}
			if provider != "claude" {
				return fmt.Errorf("host-keychain policy requires a Claude shallow profile")
			}
			policy, err := mgr.CaptureHostKeychainPolicy(args[0])
			if err != nil {
				return err
			}
			host := policy.Enabled()
			changed := false
			if cmd.Flags().Changed("host-keychain") {
				next, _ := cmd.Flags().GetBool("host-keychain")
				if _, err := mgr.SetHostKeychain(args[0], next); err != nil {
					return err
				}
				changed, host = host != next, next
			} else if err := policy.Check(); err != nil {
				return err
			}
			asJSON, _ := cmd.Flags().GetBool("json")
			if asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(struct {
					Name         string `json:"name"`
					Path         string `json:"path"`
					HostKeychain bool   `json:"host_keychain"`
					Changed      bool   `json:"changed"`
				}{args[0], prof.Path, host, changed})
			}
			if host {
				fmt.Fprintf(cmd.OutOrStdout(), "%s: host Keychain enabled; a setup token is required on every launch or environment export.\n", args[0])
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), "%s: default Keychain isolation.\n", args[0])
				if changed {
					fmt.Fprintln(cmd.OutOrStdout(), "Existing shared Library paths were left untouched; ordinary isolation checks apply on the next launch.")
				}
			}
			return nil
		},
	}
	cmd.Flags().Bool("host-keychain", false, "record host Keychain sharing; pass =false to restore the default launch checks")
	cmd.Flags().Bool("json", false, "print the recorded policy as JSON")
	return cmd
}

// shallowSpawnHintBin maps a provider to the binary a user most likely wants to
// run under the shallow profile, for the "Next steps" hint.
func shallowSpawnHintBin(provider string) string {
	switch shallow.NormalizeProvider(provider) {
	case "codex":
		return "codex"
	case "agy":
		return "agy"
	default:
		return "claude"
	}
}

// resolveVaultProvider parses a "<tool>/<profile>" --from-vault spec and returns
// the provider id, the absolute path to the profile's PRIMARY credential file,
// a map of optional extra source files (dest-relpath -> source-path) for
// multi-file providers, the path to the vault profile's saved .claude.json
// state file (claude only, "" when absent — issue #80), and a human-readable
// label. The primary file must exist; optional files are included only when
// present.
func resolveVaultProvider(spec string) (provider, primary string, extras map[string]string, claudeState, label string, err error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return "", "", nil, "", "", fmt.Errorf("--from-vault requires <tool>/<profile>")
	}
	parts := strings.SplitN(spec, "/", 2)
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
		return "", "", nil, "", "", fmt.Errorf("--from-vault must be in the form <tool>/<profile>, got %q", spec)
	}
	tool := strings.ToLower(strings.TrimSpace(parts[0]))
	prof := strings.TrimSpace(parts[1])
	if vault == nil {
		return "", "", nil, "", "", fmt.Errorf("vault not initialized")
	}
	dir := vault.ProfilePath(tool, prof)
	label = "vault:" + tool + "/" + prof

	switch tool {
	case "claude":
		primary = filepath.Join(dir, ".credentials.json")
		if _, err := os.Stat(primary); err != nil {
			return "", "", nil, "", "", fmt.Errorf("vault profile %s/%s missing .credentials.json: %w", tool, prof, err)
		}
		// The vault also snapshots ~/.claude.json alongside the credentials.
		// That snapshot carries the onboarding/readiness state that MATCHES
		// these credentials, so prefer it as the shallow profile's state seed
		// when it exists (issue #80). Optional: older vault profiles may lack
		// it, in which case the real-HOME/skeleton fallback still applies.
		if st := filepath.Join(dir, ".claude.json"); fileIsRegular(st) {
			claudeState = st
		}
		if settings := filepath.Join(dir, "settings.json"); fileIsRegular(settings) {
			extras = map[string]string{".claude/settings.json": settings}
		}
	case "codex":
		primary = filepath.Join(dir, "auth.json")
		if _, err := os.Stat(primary); err != nil {
			return "", "", nil, "", "", fmt.Errorf("vault profile %s/%s missing auth.json: %w", tool, prof, err)
		}
	case "agy":
		primary = filepath.Join(dir, "antigravity-oauth-token")
		if _, err := os.Stat(primary); err != nil {
			return "", "", nil, "", "", fmt.Errorf("vault profile %s/%s missing antigravity-oauth-token: %w", tool, prof, err)
		}
		// Optional Google identity files, mapped to their shallow destinations.
		// Ignore settings.json in legacy vault profiles: shallow creation seeds
		// that machine configuration from the current real HOME separately.
		optional := map[string]string{
			"google_accounts.json": ".gemini/google_accounts.json",
			"oauth_creds.json":     ".gemini/oauth_creds.json",
		}
		extras = map[string]string{}
		for vaultBase, destRel := range optional {
			src := filepath.Join(dir, vaultBase)
			if _, e := os.Stat(src); e == nil {
				extras[destRel] = src
			}
		}
	default:
		return "", "", nil, "", "", fmt.Errorf("--from-vault does not support tool %q for shallow profiles (supported: %s)", tool, strings.Join(shallow.SupportedProviders(), ", "))
	}
	return tool, primary, extras, claudeState, label, nil
}

// fileIsRegular reports whether path exists and is a regular file (following
// symlinks). Used for optional vault-side files where absence is fine.
func fileIsRegular(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.Mode().IsRegular()
}

// shallowProfileListCmd lists existing shallow profiles.
var shallowProfileListCmd = &cobra.Command{
	Use:     "list",
	Aliases: []string{"ls"},
	Short:   "List shallow profiles",
	Long: `List shallow profiles under the configured base dir.

Examples:
  caam shallow-profile list
  caam shallow-profile list --json`,
	RunE: runShallowProfileList,
}

func init() {
	shallowProfileListCmd.Flags().Bool("json", false, "output as JSON")
}

type shallowListItem struct {
	Name           string    `json:"name"`
	Path           string    `json:"path"`
	CredentialFrom string    `json:"credential_from,omitempty"`
	CreatedAt      time.Time `json:"created_at,omitempty"`
	HostKeychain   bool      `json:"host_keychain,omitempty"`
}

type shallowListOutput struct {
	BaseDir  string            `json:"base_dir"`
	Profiles []shallowListItem `json:"profiles"`
	Count    int               `json:"count"`
}

func runShallowProfileList(cmd *cobra.Command, _ []string) error {
	jsonOut, _ := cmd.Flags().GetBool("json")
	mgr, err := resolveShallowManager(cmd)
	if err != nil {
		return fmt.Errorf("init shallow manager: %w", err)
	}
	profiles, err := mgr.List()
	if err != nil {
		return fmt.Errorf("list shallow profiles: %w", err)
	}

	if jsonOut {
		out := shallowListOutput{BaseDir: mgr.BaseDir(), Count: len(profiles)}
		for _, p := range profiles {
			item := shallowListItem{Name: p.Name, Path: p.Path}
			if p.Meta != nil {
				item.CredentialFrom = p.Meta.CredentialFrom
				item.CreatedAt = p.Meta.CreatedAt
				item.HostKeychain = p.Meta.HostKeychain
			}
			out.Profiles = append(out.Profiles, item)
		}
		// Stable order for deterministic output.
		sort.Slice(out.Profiles, func(i, j int) bool { return out.Profiles[i].Name < out.Profiles[j].Name })
		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}

	if len(profiles) == 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "No shallow profiles in %s\n", mgr.BaseDir())
		fmt.Fprintln(cmd.OutOrStdout(), "Create one with: caam shallow-profile create <name> --from-vault claude/<profile>")
		return nil
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Shallow profiles (base: %s)\n", mgr.BaseDir())
	fmt.Fprintf(cmd.OutOrStdout(), "%-22s  %-32s  %-15s  %s\n", "NAME", "CREDENTIALS", "KEYCHAIN", "CREATED")
	for _, p := range profiles {
		credFrom := "(none)"
		created := "?"
		keychain := "default"
		if p.Meta != nil {
			if p.Meta.CredentialFrom != "" {
				credFrom = p.Meta.CredentialFrom
			}
			if !p.Meta.CreatedAt.IsZero() {
				created = p.Meta.CreatedAt.Local().Format("2006-01-02 15:04")
			}
			if p.Meta.HostKeychain {
				keychain = "host (explicit)"
			}
		}
		fmt.Fprintf(cmd.OutOrStdout(), "%-22s  %-32s  %-15s  %s\n", p.Name, credFrom, keychain, created)
	}
	return nil
}

// shallowProfileDeleteCmd deletes a shallow profile.
var shallowProfileDeleteCmd = &cobra.Command{
	Use:     "delete <name>",
	Aliases: []string{"rm"},
	Short:   "Delete a shallow profile",
	Long: `Delete a shallow profile. Removes the entire ~/orch-homes/<name>/ tree.
Symlinks inside it are removed without following them, so your real HOME is safe.

Examples:
  caam shallow-profile delete alice
  caam shallow-profile delete alice --force
  caam shallow-profile delete alice --json`,
	Args: cobra.ExactArgs(1),
	RunE: runShallowProfileDelete,
}

func init() {
	shallowProfileDeleteCmd.Flags().Bool("force", false, "skip confirmation prompt")
	shallowProfileDeleteCmd.Flags().Bool("json", false, "output as JSON")
}

type shallowDeleteOutput struct {
	Success bool   `json:"success"`
	Name    string `json:"name"`
	Error   string `json:"error,omitempty"`
}

func runShallowProfileDelete(cmd *cobra.Command, args []string) error {
	name := args[0]
	jsonOut, _ := cmd.Flags().GetBool("json")
	force, _ := cmd.Flags().GetBool("force")

	emit := func(err error) error {
		if jsonOut {
			out := shallowDeleteOutput{Name: name, Success: err == nil}
			if err != nil {
				out.Error = err.Error()
			}
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			return enc.Encode(out)
		}
		return err
	}

	mgr, err := resolveShallowManager(cmd)
	if err != nil {
		return emit(fmt.Errorf("init shallow manager: %w", err))
	}

	if _, err := mgr.Get(name); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return emit(fmt.Errorf("shallow profile %q does not exist", name))
		}
		return emit(err)
	}

	if !force && !jsonOut {
		fmt.Fprintf(cmd.OutOrStdout(), "Delete shallow profile %q? [y/N]: ", name)
		var confirm string
		_, _ = fmt.Fscanln(cmd.InOrStdin(), &confirm)
		if strings.ToLower(strings.TrimSpace(confirm)) != "y" {
			fmt.Fprintln(cmd.OutOrStdout(), "Cancelled")
			return nil
		}
	}

	if err := mgr.Delete(name); err != nil {
		return emit(fmt.Errorf("delete shallow profile: %w", err))
	}

	if jsonOut {
		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetIndent("", "  ")
		return enc.Encode(shallowDeleteOutput{Name: name, Success: true})
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Deleted shallow profile %q\n", name)
	return nil
}

// shallowSpawnCmd sets HOME=<orch-homes>/<name> and execs the requested command.
var shallowSpawnCmd = &cobra.Command{
	Use:   "shallow-spawn <name> [-- <cmd> [args...]]",
	Short: "Open a shallow profile's provider CLI (or any command) under its HOME",
	Long: `Set HOME (and SHALLOW_PROFILE) to the named shallow profile and exec a
command under it. Concurrent invocations under different names hit
independent .credentials.json files and can run truly in parallel.

With no '-- <cmd>' section the profile's own provider CLI is run (claude for
a claude profile, codex for codex, agy for agy), so "open Claude as alice in
this terminal" is just 'caam shallow-spawn alice'. Pass '-- <cmd> [args...]'
to run anything else under the profile instead.

Each spawn also backfills missing symlinks for user-installed skills
(~/.claude/skills, ~/.codex/skills, ~/.gemini/skills) into the shallow
profile, so spawned sessions see the same skill library as direct ones.
Auth files and mixed policy/auth configuration stay real and private.

Claude and Codex spawns additionally refresh the SHARED configuration of the
profile from your real HOME:

  claude  .claude/settings.json workflow policy, plus .claude.json preferences
          (theme, editor mode, notification channel),
          user-scope mcpServers, and per-project trust / allowedTools / MCP
          settings. Removed shared rules and approvals are removed here too.
          Auth helpers, credential environment, identity (oauthAccount), usage
          cache and session state stay private to the profile. The
          claude_settings policy in caam's config controls sharing.
  codex   .codex/config.toml root settings and whole tables ([mcp_servers.*],
          [features], [skills], [hooks], [model_providers.*]). Each MCP server
          is replaced as one unit, so a stale command/args pair cannot survive
          beside a new url. Hook trust ([hooks.state]), workspace trust
          ([projects]) and dismissed notices ([notice]) stay the profile's own,
          and cli_auth_credentials_store = "file" is re-enforced.

Pass --no-sync-config to skip it, or run it on demand with
'caam shallow-profile sync-config <name>'. Claude preparation errors stop the
launch. Old links to shared Claude settings are made private even with
--no-sync-config. Codex spawns also detach legacy links to shared daemon
and IPC directories before launch. --print-env requires private endpoints
and leaves the profile untouched.

An unknown name is an ERROR, not a new profile: a typo would otherwise become
a fresh empty identity and a login prompt for the wrong account. The error
names the closest existing profile. Pass --create to actually provision one
(with EMPTY credentials — nothing is copied from the vault, because two homes
sharing one refresh-token family invalidate each other); --tool picks the
layout. --print-env never creates anything.

Examples:
  caam shallow-spawn alice                     # open claude as alice
  caam shallow-spawn alice --create            # first run of a new identity: creates, then logs in
  caam shallow-spawn cx --create --tool codex  # same, with a codex layout
  caam shallow-spawn alice -- claude --print "explain this codebase"
  caam shallow-spawn alice -- bash -c 'echo $HOME'
  caam shallow-spawn alice --no-sync-config   # keep this profile's own theme etc.
  caam shallow-spawn codex-bob --reload-daemon -- codex
  caam shallow-spawn codex-bob --effort xhigh -- codex --model gpt-5.6-sol

Use 'caam shallow-spawn <name> --print-env' to print POSIX shell unset/export
commands for the complete launch environment, including credential removals.
Use --json for a data-only object with set/unset fields.
Exporting never executes a child, repairs a profile, or refreshes shared policy.
Unsafe Claude configuration must be repaired by a normal spawn before export.
On shell-mode errors, stdout contains a failing command ('false') so eval cannot
silently succeed with the parent identity. Check the command's exit status:
  env_script=$(caam shallow-spawn alice --print-env) && eval "$env_script"

--reload-daemon (codex only) mirrors 'caam activate/next': after the on-disk
auth swap it SIGTERMs any running codex app-server/mcp-server daemon so the
new identity takes effect. It is a shallow-spawn flag (place it BEFORE '--'),
consumed here and never forwarded to the spawned command.

--effort <level> (codex only) sets the model reasoning effort for the spawned
codex command. Codex has no '--effort' CLI flag (that spelling is a Claude-ism);
its knob is the config key 'model_reasoning_effort', so caam translates
'--effort xhigh' into '-c model_reasoning_effort=xhigh' injected right after
the codex binary (issue #63). Like --reload-daemon it is a shallow-spawn flag:
place it BEFORE '--'; it errors when the spawned command is not codex.

--claude-oauth-token-fd N explicitly authorizes a setup token for this launch
only. On Unix, pass a dedicated inherited read descriptor numbered 3 or higher
(for example, an anonymous pipe from your secret manager). CAAM consumes and
closes it before executing Claude, preserving stdin for the session. The input
must be one nonempty token of at most 16 KiB, optionally ending in LF or CRLF;
the producer must close its write end. Pipe reads time out after five seconds.
The token is placed only in this child's CLAUDE_CODE_OAUTH_TOKEN environment;
CAAM never saves it, prints it, or adds it to command-line arguments.

This flag requires a Claude profile and a direct claude command (the default
or a path whose basename is claude). Shell/env wrappers, other providers, and
--print-env are rejected. Native Windows handles are not Unix descriptors;
this option is unsupported there (use CAAM inside WSL). Ambient OAuth tokens
remain filtered, including from nested shallow launches for other providers.

A Claude profile explicitly recorded with --host-keychain is a setup-token seat:
it may instead inherit a valid CLAUDE_CODE_OAUTH_TOKEN. It cannot launch without
that token or --claude-oauth-token-fd, and Agent View is disabled. Its macOS host
Keychain remains available to gh, git and credential launchers. Other profiles
continue to scrub inherited tokens. Use 'caam shallow-profile keychain <name>'
to inspect this choice.

For host-keychain seats, --print-env preserves the caller's token without
printing it. Shell output also requires the token when evaluated. JSON includes
required_environment; consumers must retain those nonempty variables when
applying the set/unset changes. Exports never contain token values.`,
	Args: func(cmd *cobra.Command, args []string) error {
		if err := cobra.MinimumNArgs(1)(cmd, args); err != nil {
			if isEnvironmentExport(cmd) {
				emitEvalFailure(cmd)
			}
			return err
		}
		return nil
	},
	// Shallow launches manage their own profile and load their own policy.
	// Keep config validation, but do not migrate stores or inspect unrelated
	// native credentials before the setup-token admission and layout checks.
	PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
		if _, err := config.Load(); err != nil {
			if isEnvironmentExport(cmd) {
				emitEvalFailure(cmd)
			}
			return fmt.Errorf("load config: %w", err)
		}
		return nil
	},
	RunE: runShallowSpawn,
}

func init() {
	shallowSpawnCmd.SetFlagErrorFunc(environmentFlagError)
	shallowSpawnCmd.Flags().String("base", "", "shallow profiles base dir")
	shallowSpawnCmd.Flags().Bool("print-env", false, "print safely quoted shell unset/export commands without changing the profile or executing a child")
	shallowSpawnCmd.Flags().Bool("json", false, "with --print-env: print data-only environment changes with set and unset fields")
	shallowSpawnCmd.Flags().Bool("reload-daemon", false, "for codex: SIGTERM a running codex app-server/mcp-server daemon so the switched auth takes effect (it respawns on next use)")
	shallowSpawnCmd.Flags().String("effort", "", "for codex: model reasoning effort (e.g. minimal|low|medium|high|xhigh), injected as '-c model_reasoning_effort=<effort>' since codex has no --effort flag")
	shallowSpawnCmd.Flags().Bool("no-sync-config", false, "skip shared Claude/Codex policy refresh; private Claude settings and file-based Codex credential storage are still enforced")
	shallowSpawnCmd.Flags().Bool("create", false, "create the shallow profile (with EMPTY credentials) if it does not exist yet, then start the session; without this a name that does not exist is an error, so a typo cannot silently become a new identity")
	shallowSpawnCmd.Flags().String("tool", "", "provider layout to use with --create: claude (default), codex, or agy. On an existing profile of a different provider it is an error, not a no-op.")
	shallowSpawnCmd.Flags().Bool("allow-agent-view", false, "for claude: keep Claude Code's Agent View / background supervisor enabled instead of injecting CLAUDE_CODE_DISABLE_AGENT_VIEW=1 (opts back into Agent View, accepting that its cross-session supervisor daemon can bypass per-identity auth isolation — see issue #49)")
	// Parse the descriptor ourselves: pflag's integer errors quote the supplied
	// value, which could expose a token accidentally pasted in place of an FD.
	shallowSpawnCmd.Flags().String("claude-oauth-token-fd", "", "for a direct Claude launch on Unix: consume a setup token from inherited read descriptor N (>=3), without storing or printing it")
}

// shallowProfileSyncConfigCmd reconciles a shallow profile's shared
// configuration with the real HOME's (issues #93, #103).
var shallowProfileSyncConfigCmd = &cobra.Command{
	Use:   "sync-config [name]",
	Short: "Refresh a shallow profile's shared configuration from your real HOME",
	Long: `Reconcile the SHARED settings of a shallow profile with your real HOME's,
without touching its credentials or its own runtime state.

A shallow profile's provider configuration is a real, private file — it has to
be, because the provider writes identity and per-home state into it — so it
diverges from your real HOME the moment you change something there. The most
common casualty is an MCP server: change a real-home entry from the stdio
transport to streamable HTTP and every codex profile keeps the old command/args
block, after which codex refuses to parse its config at all
("url is not supported for stdio in mcp_servers.<name>").

What is refreshed, per provider:

  claude (<home>/.claude/settings.json and <home>/.claude.json)
      workflow policy, preferences (theme, editor mode, notification channel,
      autoUpdates …), user-scope mcpServers, and per-project trust / allowedTools
      / MCP settings. Removed shared policy is removed from the profile too.
      claude_settings.mode = "per-profile" skips shared policy refresh;
      profile_keys and shared_env_keys customize the boundary.

  codex (<home>/.codex/config.toml)
      root settings (model, reasoning effort, personality, notify, …) and whole
      tables: [mcp_servers.*], [features], [skills], [hooks], [model_providers.*]
      and the rest. Each MCP server is replaced as ONE unit, so a stale
      command/args pair can never survive beside a new url.

What is never touched:

  claude   account helpers, credential environment, oauthAccount, usage caches,
           prompt history, per-project session state
  codex    [hooks.state.*] (hook trust), [projects.*] (workspace trust),
           [notice.*] (dismissed notices), and auth.json
  both     the profile's credentials

Codex-only settings absent from the real HOME are retained, and
cli_auth_credentials_store = "file" is re-enforced on every codex sync.

Codex comments, key order and formatting are preserved by structural edits.
Claude uses private JSON files. Running either sync twice writes nothing the
second time. Malformed Claude policy blocks launch rather than being skipped.

Examples:
  caam shallow-profile sync-config alice
  caam shallow-profile sync-config --all
  caam shallow-profile sync-config --all --json`,
	Args: cobra.MaximumNArgs(1),
	RunE: runShallowProfileSyncConfig,
}

func init() {
	shallowProfileSyncConfigCmd.Flags().Bool("all", false, "sync every shallow profile")
	shallowProfileSyncConfigCmd.Flags().Bool("json", false, "output as JSON")
}

// shallowSyncConfigResult is one profile's outcome.
type shallowSyncConfigResult struct {
	Name     string   `json:"name"`
	Provider string   `json:"provider,omitempty"`
	Changed  []string `json:"changed"`
	Error    string   `json:"error,omitempty"`
}

type shallowSyncConfigOutput struct {
	Profiles []shallowSyncConfigResult `json:"profiles"`
	Count    int                       `json:"count"`
}

func runShallowProfileSyncConfig(cmd *cobra.Command, args []string) error {
	all, _ := cmd.Flags().GetBool("all")
	jsonOut, _ := cmd.Flags().GetBool("json")

	if all == (len(args) == 1) {
		return fmt.Errorf("give exactly one of <name> or --all")
	}

	mgr, err := resolveShallowManager(cmd)
	if err != nil {
		return fmt.Errorf("init shallow manager: %w", err)
	}

	names := args
	if all {
		profiles, lerr := mgr.List()
		if lerr != nil {
			return fmt.Errorf("list shallow profiles: %w", lerr)
		}
		names = nil
		for _, p := range profiles {
			names = append(names, p.Name)
		}
		sort.Strings(names)
	}

	out := shallowSyncConfigOutput{Profiles: []shallowSyncConfigResult{}}
	var firstErr error
	for _, name := range names {
		res := shallowSyncConfigResult{Name: name, Changed: []string{}}
		provider, perr := mgr.ResolveProvider(name)
		if perr != nil {
			res.Error = perr.Error()
			if firstErr == nil && !all {
				firstErr = perr
			}
			out.Profiles = append(out.Profiles, res)
			continue
		}
		res.Provider = provider

		var changed []string
		var serr error
		switch shallow.NormalizeProvider(provider) {
		case "claude":
			changed, serr = mgr.SyncClaudeConfig(name)
		case "codex":
			changed, serr = mgr.SyncCodexConfig(name)
		default:
			// agy settings are seeded at creation; keep the profile's own copy.
		}
		if serr != nil {
			res.Error = serr.Error()
			if firstErr == nil && !all {
				firstErr = serr
			}
		}
		res.Changed = append(res.Changed, changed...)
		out.Profiles = append(out.Profiles, res)
	}
	out.Count = len(out.Profiles)

	if jsonOut {
		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetIndent("", "  ")
		if eerr := enc.Encode(out); eerr != nil {
			return eerr
		}
		return firstErr
	}

	for _, res := range out.Profiles {
		switch {
		case res.Error != "":
			fmt.Fprintf(cmd.OutOrStdout(), "%s (%s): error: %s\n", res.Name, res.Provider, res.Error)
		case len(res.Changed) == 0:
			fmt.Fprintf(cmd.OutOrStdout(), "%s (%s): already in sync\n", res.Name, res.Provider)
		default:
			// Names only — a value could be a token, a header or a path.
			fmt.Fprintf(cmd.OutOrStdout(), "%s (%s): refreshed %d setting%s: %s\n",
				res.Name, res.Provider, len(res.Changed),
				map[bool]string{true: "", false: "s"}[len(res.Changed) == 1],
				strings.Join(res.Changed, ", "))
		}
	}
	return firstErr
}

// mustString reads a string flag, returning "" when the flag is absent (test
// command trees build a reduced flag set).
func mustString(cmd *cobra.Command, name string) string {
	v, _ := cmd.Flags().GetString(name)
	return v
}

// shallowMissingProfileError is what a bare `caam shallow-spawn <typo>` gets.
//
// The whole hazard of creating on first use is that a mistyped name looks
// exactly like a new identity, so the error carries the two things that tell
// them apart: the closest existing profile, and the flag that would have meant
// "yes, really make a new one".
func shallowMissingProfileError(mgr *shallow.Manager, name string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "shallow profile %q does not exist", name)
	if suggestion := nearestShallowProfile(mgr, name); suggestion != "" {
		fmt.Fprintf(&b, "; did you mean %q?", suggestion)
	}
	fmt.Fprintf(&b, "\n  create it and start a session:  caam shallow-spawn %s --create [--tool claude|codex|agy]", name)
	fmt.Fprintf(&b, "\n  or set it up explicitly:        caam shallow-profile create %s", name)
	return fmt.Errorf("%s", b.String())
}

// nearestShallowProfile returns the existing profile name closest to want, or
// "" when nothing is close enough to be worth suggesting. The threshold scales
// with the name's length so short names do not attract unrelated suggestions.
func nearestShallowProfile(mgr *shallow.Manager, want string) string {
	profiles, err := mgr.List()
	if err != nil || len(profiles) == 0 {
		return ""
	}
	limit := 1 + len(want)/4
	if limit > 3 {
		limit = 3
	}
	best, bestDist := "", limit+1
	for _, p := range profiles {
		d := editDistance(strings.ToLower(want), strings.ToLower(p.Name))
		if d < bestDist || (d == bestDist && p.Name < best) {
			best, bestDist = p.Name, d
		}
	}
	if bestDist > limit {
		return ""
	}
	return best
}

// editDistance is the Levenshtein distance between a and b.
func editDistance(a, b string) int {
	ar, br := []rune(a), []rune(b)
	prev := make([]int, len(br)+1)
	cur := make([]int, len(br)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ar); i++ {
		cur[0] = i
		for j := 1; j <= len(br); j++ {
			cost := 1
			if ar[i-1] == br[j-1] {
				cost = 0
			}
			cur[j] = min(min(cur[j-1]+1, prev[j]+1), prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(br)]
}

// createShallowForSpawn provisions an EMPTY shallow profile for --create and
// tells the user, on stderr, exactly what it did.
//
// Credentials are deliberately never seeded from the vault here. Two homes
// sharing one refresh-token family invalidate each other (issue #19), so
// copying credentials into a new lane is a decision that stays explicit
// (`caam shallow-profile create --from-vault`). The first run of a
// --create'd profile is therefore a login prompt, which is the point.
func createShallowForSpawn(cmd *cobra.Command, mgr *shallow.Manager, name, tool string) error {
	supported := false
	for _, p := range shallow.SupportedProviders() {
		if p == shallow.NormalizeProvider(tool) {
			supported = true
			break
		}
	}
	if !supported {
		return fmt.Errorf("unknown --tool %q (want one of: %s)", tool, strings.Join(shallow.SupportedProviders(), ", "))
	}
	if _, err := mgr.Create(name, shallow.CreateOptions{Provider: tool}); err != nil {
		return fmt.Errorf("create shallow profile %q: %w", name, err)
	}
	fmt.Fprintf(cmd.ErrOrStderr(),
		"note: created shallow profile %q (%s) with empty credentials; sign in inside this session.\n"+
			"      Credentials are never copied from the vault into a new lane — two homes sharing one\n"+
			"      refresh-token family invalidate each other. Use `caam shallow-profile create %s\n"+
			"      --from-vault %s/<profile>` if you meant to seed it from an existing account.\n",
		name, tool, name, tool)
	return nil
}

// shallowCodexDaemonCheck is the daemon detect/reload hook used by shallow-spawn.
// It defaults to checkCodexDaemonScoped and is a package var so tests can observe
// the (tool, reload, codexHome) arguments and stub out real host process scanning
// — mirroring the spawnExec seam below. shallow-spawn always passes the TARGET
// profile's CODEX_HOME so a reload only touches that profile's daemons (#47).
var shallowCodexDaemonCheck = checkCodexDaemonScoped

func runShallowSpawn(cmd *cobra.Command, args []string) (runErr error) {
	name := args[0]
	rest := args[1:]
	printEnv, _ := cmd.Flags().GetBool("print-env")
	defer func() {
		if printEnv && runErr != nil {
			emitEvalFailure(cmd)
		}
	}()
	jsonOutput, _ := cmd.Flags().GetBool("json")
	if jsonOutput {
		cmd.SilenceUsage = true
		if !printEnv {
			return fmt.Errorf("--json requires --print-env")
		}
	}
	explicitToken := cmd.Flags().Changed("claude-oauth-token-fd")
	tokenFD := -1
	if explicitToken {
		cmd.SilenceUsage = true
		if printEnv {
			return fmt.Errorf("--claude-oauth-token-fd cannot be combined with --print-env")
		}
		if !shallowTokenFDSupported {
			return fmt.Errorf("--claude-oauth-token-fd requires Unix file descriptors; on Windows, run CAAM inside WSL")
		}
		rawFD, _ := cmd.Flags().GetString("claude-oauth-token-fd")
		var err error
		tokenFD, err = parseShallowTokenFD(rawFD)
		if err != nil {
			return err
		}
		// Authorize only the direct Claude invocation, never a generic shell or
		// another provider running under a Claude HOME. Do this before --create
		// can provision anything or a descriptor can be consumed.
		if len(rest) > 0 && filepath.Base(rest[0]) != "claude" {
			return fmt.Errorf("--claude-oauth-token-fd requires a direct claude command; shell wrappers and other commands are not supported")
		}
	}

	mgr, err := resolveShallowManager(cmd)
	if err != nil {
		return fmt.Errorf("init shallow manager: %w", err)
	}

	wantTool := strings.ToLower(strings.TrimSpace(mustString(cmd, "tool")))
	createMissing, _ := cmd.Flags().GetBool("create")
	if explicitToken && wantTool != "" && shallow.NormalizeProvider(wantTool) != "claude" {
		return fmt.Errorf("--claude-oauth-token-fd requires a Claude shallow profile")
	}

	prof, err := mgr.Get(name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// Creating on a bare `shallow-spawn <name>` would turn a typo into
			// a brand-new empty profile plus a login prompt for the wrong
			// identity, with the mistyped profile then lingering on disk. So
			// creation is opt-in, and the error for the bare form does the
			// helpful part instead: it names the closest existing profile and
			// the flag that would have created this one.
			if !createMissing {
				return shallowMissingProfileError(mgr, name)
			}
			// --print-env stays a strict dry run: it must never create
			// anything, whatever other flags are present.
			if printEnv {
				return fmt.Errorf("shallow profile %q does not exist; --print-env never creates one (run `caam shallow-spawn %s --create` first)", name, name)
			}
			if wantTool == "" {
				wantTool = "claude"
			}
			if err := createShallowForSpawn(cmd, mgr, name, wantTool); err != nil {
				return err
			}
			if prof, err = mgr.Get(name); err != nil {
				return fmt.Errorf("load shallow profile after creating it: %w", err)
			}
		} else {
			return fmt.Errorf("load shallow profile: %w", err)
		}
	}

	// Provider drives the env-isolation policy (which provider-home var to pin or
	// scrub). Resolve it fail-closed: if the metadata is unreadable and the
	// provider cannot be unambiguously inferred from disk, refuse to spawn rather
	// than silently assuming claude — which would skip CODEX_HOME/GEMINI_HOME
	// pinning and could leak the real ~/.codex / ~/.gemini identity (issue #43).
	provider, err := mgr.ResolveProvider(name)
	if err != nil {
		return err
	}
	if explicitToken && shallow.NormalizeProvider(provider) != "claude" {
		return fmt.Errorf("--claude-oauth-token-fd requires a Claude shallow profile")
	}
	// --tool names the layout to create; on a profile that already exists it
	// can only ever be a mistake, so say so rather than silently ignoring it
	// and spawning the wrong provider's CLI.
	if wantTool != "" && shallow.NormalizeProvider(wantTool) != shallow.NormalizeProvider(provider) {
		return fmt.Errorf("shallow profile %q is a %s profile; --tool %s does not apply (drop --tool, or create a separate profile with `caam shallow-profile create <name> --tool %s`)",
			name, provider, wantTool, wantTool)
	}
	keychainPolicy, err := mgr.CaptureHostKeychainPolicy(name)
	if err != nil {
		cmd.SilenceUsage = true
		return err
	}
	hostKeychain := keychainPolicy.Enabled()
	var setupToken string
	if hostKeychain {
		cmd.SilenceUsage = true
		// Authorize before Library repair, settings sync, or any other profile
		// mutation. A numeric descriptor alone is not a usable credential.
		if explicitToken {
			setupToken, err = readShallowClaudeOAuthToken(cmd.Context(), tokenFD)
			if err != nil {
				return err
			}
		} else {
			setupToken = os.Getenv("CLAUDE_CODE_OAUTH_TOKEN")
			if err := validateShallowClaudeOAuthToken(setupToken, "host-keychain CLAUDE_CODE_OAUTH_TOKEN"); err != nil {
				return fmt.Errorf("%w; provide a setup token in the environment or use --claude-oauth-token-fd for a direct Claude launch", err)
			}
		}
	}
	// Check the credential store and daemon endpoints before any sync, daemon
	// reload, child launch, or read-only environment export.
	if shallow.NormalizeProvider(provider) == "codex" {
		if err := mgr.PrepareCodexLaunch(name, printEnv); err != nil {
			return fmt.Errorf("prepare Codex shallow profile %q: %w", name, err)
		}
	}
	// Agent View policy (#49): disable Claude Code's cross-session background
	// supervisor for shallow claude sessions unless the user opted back in with
	// --allow-agent-view or has already exported CLAUDE_CODE_DISABLE_AGENT_VIEW
	// themselves (an explicit user choice we never override).
	allowAgentView, _ := cmd.Flags().GetBool("allow-agent-view")
	if hostKeychain && allowAgentView {
		return fmt.Errorf("--allow-agent-view cannot be used with a host-keychain setup-token seat")
	}
	_, disableAgentViewSet := os.LookupEnv("CLAUDE_CODE_DISABLE_AGENT_VIEW")
	set, scrub := shallow.SpawnEnv(provider, prof.Path, name, allowAgentView, disableAgentViewSet)
	if hostKeychain {
		// A cross-session supervisor cannot establish which seat's setup token
		// it retained. Keep these explicit seats bound to their foreground CLI.
		set["CLAUDE_CODE_DISABLE_AGENT_VIEW"] = "1"
	}
	// Apply one credential policy to both direct launches and shell exports.
	// Inherited credentials and home/vault overrides cannot substitute the
	// parent account for the selected shallow profile.
	changes := providerapi.CredentialEnvironment(shallow.NormalizeProvider(provider), providerapi.AuthModeOAuth, set)
	changes.Unset = append(changes.Unset, scrub...)
	if hostKeychain {
		// Keep the caller's already validated token on a read-only export.
		// Direct launches pass the captured value as an explicit override below.
		changes.Unset = slices.DeleteFunc(changes.Unset, func(key string) bool { return key == "CLAUDE_CODE_OAUTH_TOKEN" })
	}

	if printEnv {
		// Exporting an unsafe HOME would let wrappers bypass normal spawn's
		// repair guard. Inspect without modifying the profile or printing a
		// partial environment; legacy layouts still require a normal spawn.
		if shallow.NormalizeProvider(provider) == "claude" {
			if err := keychainPolicy.Validate(); err != nil {
				cmd.SilenceUsage = true
				return fmt.Errorf("cannot use --print-env for %q: %w", name, err)
			}
			if err := mgr.ValidateClaudeConfigBoundary(name); err != nil {
				return fmt.Errorf("cannot use --print-env for %q: %w", name, err)
			}
		}
		if err := keychainPolicy.Check(); err != nil {
			return err
		}
		if hostKeychain {
			checkSettings, err := mgr.CaptureHostKeychainTokenSettings(name)
			if err != nil {
				return err
			}
			if err := checkSettings(); err != nil {
				return err
			}
			if err := keychainPolicy.Check(); err != nil {
				return err
			}
			if jsonOutput {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(struct {
					providerapi.EnvironmentChanges
					RequiredEnvironment []string `json:"required_environment"`
				}{changes, []string{"CLAUDE_CODE_OAUTH_TOKEN"}})
			}
			out := cmd.OutOrStdout()
			if _, err := fmt.Fprintln(out, `if [ -n "${CLAUDE_CODE_OAUTH_TOKEN:-}" ] &&
  [ "${#CLAUDE_CODE_OAUTH_TOKEN}" -le 16384 ] &&
  (LC_ALL=C; export LC_ALL; case "$CLAUDE_CODE_OAUTH_TOKEN" in *[![:graph:]]*) false;; *) true;; esac); then
  export CLAUDE_CODE_OAUTH_TOKEN`); err != nil {
				return err
			}
			if err := writeEnvironmentChanges(out, changes, "export", false); err != nil {
				return err
			}
			_, err = io.WriteString(out, "else\n  printf '%s\\n' 'caam: host-keychain environment requires CLAUDE_CODE_OAUTH_TOKEN' >&2\n  false\nfi\n")
			return err
		}
		if jsonOutput {
			return json.NewEncoder(cmd.OutOrStdout()).Encode(changes)
		}
		return writeEnvironmentChanges(cmd.OutOrStdout(), changes, "export", false)
	}

	// Short form: no '-- <cmd>' means "open this profile's own provider CLI".
	if len(rest) == 0 {
		rest = []string{shallowSpawnHintBin(provider)}
	}

	// SECURITY (#130): upgrade legacy macOS Claude HOME layouts and fail
	// closed on unsafe Keychain paths before any child process can start.
	// This guard is mandatory even with --no-sync-config.
	if shallow.NormalizeProvider(provider) == "claude" {
		if err := keychainPolicy.Prepare(); err != nil {
			// A refusal of the profile's layout, not a usage error: print the
			// recovery guidance alone, as the --print-env path does (#138).
			cmd.SilenceUsage = true
			return fmt.Errorf("prepare isolated Claude Keychain boundary for %q: %w", name, err)
		}
	}

	// Skill-share repair (#56): user-installed skills (e.g. ~/.codex/skills
	// populated by jsm) are workflow content, not identity state, but they can
	// drift out of a shallow profile — the real skills dir may postdate profile
	// creation, and codex materializes a REAL <shallow>/.codex/skills holding
	// only its bundled ".system" entries, hiding every user skill from spawned
	// sessions. Backfill missing skill symlinks before exec so shallow sessions
	// see the same skill library as direct ones. Best-effort: a repair failure
	// is reported but never blocks the spawn.
	if created, rerr := mgr.RepairSkillShare(name); rerr != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "warning: could not share user skills into shallow profile %q: %v\n", name, rerr)
	} else if len(created) > 0 {
		fmt.Fprintf(cmd.ErrOrStderr(), "note: linked %d user skill entr%s from your real HOME into shallow profile %q\n",
			len(created), map[bool]string{true: "y", false: "ies"}[len(created) == 1], name)
	}

	// Refresh shared Claude settings and allowlisted legacy preferences before
	// exec, while keeping account helpers and runtime state private. Invalid
	// policy or a shared auth-bearing settings link must never reach the CLI.
	//
	// Codex has the same problem in a sharper form (#103): its config.toml is
	// copied once at creation and never reconciled, so a real-home MCP entry
	// that switches transport leaves the profile with a stdio block beside a
	// url and codex refuses to parse the file at all. Same policy, same
	// opt-out; sections are replaced as units and the profile's own hook
	// trust, project trust and dismissed notices are left alone.
	if noSync, _ := cmd.Flags().GetBool("no-sync-config"); !noSync {
		var (
			changed  []string
			serr     error
			label    string
			normProv = shallow.NormalizeProvider(provider)
		)
		switch normProv {
		case "claude":
			label = "Claude"
			changed, serr = mgr.SyncClaudeConfig(name)
		case "codex":
			label = "Codex"
			changed, serr = mgr.SyncCodexConfig(name)
		}
		if serr != nil {
			if normProv == "claude" {
				return fmt.Errorf("prepare Claude shallow profile %q: %w", name, serr)
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "warning: could not refresh shared %s configuration in shallow profile %q: %v\n", label, name, serr)
		} else if len(changed) > 0 {
			fmt.Fprintf(cmd.ErrOrStderr(), "note: refreshed %d shared %s setting%s from your real HOME into shallow profile %q (--no-sync-config to skip)\n",
				len(changed), label, map[bool]string{true: "", false: "s"}[len(changed) == 1], name)
		}
	} else if shallow.NormalizeProvider(provider) == "claude" {
		if err := mgr.EnsureClaudeSettingsPrivate(name); err != nil {
			return fmt.Errorf("prepare private Claude settings in %q: %w", name, err)
		}
	}
	var checkHostKeychainSettings func() error
	if hostKeychain {
		checkHostKeychainSettings, err = mgr.CaptureHostKeychainTokenSettings(name)
		if err != nil {
			return err
		}
	}

	// Codex daemon caveat (#21, #45): a long-lived `codex app-server`/`mcp-server`
	// caches auth.json in memory, so a shallow codex session could be served by a
	// daemon attached to a DIFFERENT identity. By default we only warn (to stderr)
	// so the user knows to restart it; with --reload-daemon we SIGTERM it here so
	// it respawns with the shallow auth. --reload-daemon is a shallow-spawn flag
	// (parsed before `-- <cmd>`); it is consumed here and never forwarded to the
	// child, and it triggers daemon action only when the resolved provider is
	// codex (for non-codex profiles it is accepted but does nothing).
	reloadDaemon, _ := cmd.Flags().GetBool("reload-daemon")
	if shallow.NormalizeProvider(provider) == "codex" {
		// Scope the daemon check to THIS profile's CODEX_HOME so a reload only
		// affects daemons serving this profile, not a concurrent shallow codex
		// profile (issue #47). set["CODEX_HOME"] is pinned by SpawnEnv above.
		printCodexDaemonWarning(cmd.ErrOrStderr(), shallowCodexDaemonCheck("codex", reloadDaemon, set["CODEX_HOME"]))
	}

	// Reasoning-effort plumb-through (#63): codex has no `--effort` CLI flag
	// (that spelling comes from Claude-side muscle memory); its knob is the
	// `model_reasoning_effort` config key. Translate our --effort flag into the
	// `-c` form codex actually accepts, injected right after the binary so it
	// applies regardless of any codex subcommand that follows.
	effort, _ := cmd.Flags().GetString("effort")
	if rest, err = injectCodexEffort(rest, effort); err != nil {
		return err
	}

	binPath, err := exec.LookPath(rest[0])
	if err != nil {
		return fmt.Errorf("lookup %q: %w", rest[0], err)
	}

	var explicit map[string]string
	if explicitToken && !hostKeychain {
		// Read only after profile/command validation and preparation succeed.
		// The reader closes the descriptor on every path BEFORE syscall.Exec:
		// deferred cleanup alone cannot run when exec replaces this process.
		setupToken, err = readShallowClaudeOAuthToken(cmd.Context(), tokenFD)
		if err != nil {
			return err
		}
	}
	if explicitToken || hostKeychain {
		explicit = map[string]string{"CLAUDE_CODE_OAUTH_TOKEN": setupToken}
	}
	envSlice := providerapi.MergeEnvironment(os.Environ(), changes, explicit)
	if err := keychainPolicy.Check(); err != nil {
		return err
	}
	if hostKeychain {
		if err := checkHostKeychainSettings(); err != nil {
			return err
		}
	}
	if shallow.NormalizeProvider(provider) == "claude" {
		if err := keychainPolicy.Validate(); err != nil {
			return err
		}
	}

	// On Unix, exec the target so signals/exit propagate naturally without a
	// stray caam process; on Windows, run as a child process and propagate its
	// exit code without Cobra usage noise.
	err = spawnExec(binPath, rest, envSlice)
	var exitErr *caamexec.ExitCodeError
	if errors.As(err, &exitErr) {
		cmd.SilenceUsage = true
		cmd.SilenceErrors = true
	}
	return err
}

func validateShallowClaudeOAuthToken(token, source string) error {
	if len(token) == 0 {
		return fmt.Errorf("%s: token is empty", source)
	}
	if len(token) > shallowClaudeOAuthTokenMaxSize {
		return fmt.Errorf("%s: token exceeds 16384 bytes", source)
	}
	for _, b := range []byte(token) {
		if b < 0x21 || b > 0x7e {
			return fmt.Errorf("%s: expected one token with no whitespace or control characters", source)
		}
	}
	return nil
}

// parseShallowTokenFD deliberately never quotes input in errors. The flag
// contains a descriptor number, not a credential, but a mistaken token paste
// must not be repeated into diagnostics or logs.
func parseShallowTokenFD(raw string) (int, error) {
	invalid := func() (int, error) {
		return -1, fmt.Errorf("--claude-oauth-token-fd requires a decimal file descriptor between 3 and 2147483647; pass the token through that descriptor, not as a flag value")
	}
	if raw == "" {
		return invalid()
	}
	for _, c := range raw {
		if c < '0' || c > '9' {
			return invalid()
		}
	}
	fd, err := strconv.ParseUint(raw, 10, 31)
	if err != nil || fd < 3 {
		return invalid()
	}
	return int(fd), nil
}

// injectCodexEffort translates shallow-spawn's --effort flag into the config
// override codex actually understands (`-c model_reasoning_effort=<effort>`),
// injected immediately after the codex binary in argv (issue #63).
//
// It is fail-closed on misuse: --effort with a non-codex command is an error
// (Claude & friends have no equivalent knob we could safely map), and an argv
// that already carries its own model_reasoning_effort override is left alone —
// the user's explicit spelling wins and we error rather than silently stacking
// two conflicting overrides. An empty effort is a no-op passthrough.
func injectCodexEffort(argv []string, effort string) ([]string, error) {
	effort = strings.TrimSpace(effort)
	if effort == "" || len(argv) == 0 {
		return argv, nil
	}
	if filepath.Base(argv[0]) != "codex" {
		return nil, fmt.Errorf("--effort is codex-only (it maps to codex's model_reasoning_effort config key), but the spawned command is %q", argv[0])
	}
	for _, a := range argv[1:] {
		if strings.Contains(a, "model_reasoning_effort") {
			return nil, fmt.Errorf("--effort %s conflicts with %q already present in the codex command; drop one of them", effort, a)
		}
		if a == "--effort" || strings.HasPrefix(a, "--effort=") {
			return nil, fmt.Errorf("codex has no --effort flag; use `caam shallow-spawn <name> --effort %s -- codex ...` (before the --) and caam will inject `-c model_reasoning_effort=%s` for you", effort, effort)
		}
	}
	out := make([]string, 0, len(argv)+2)
	out = append(out, argv[0], "-c", "model_reasoning_effort="+effort)
	out = append(out, argv[1:]...)
	return out, nil
}

// spawnExec launches the target command (syscall.Exec on Unix; child process
// execution on Windows). Wrapped in a function so tests can inject a fake.
var spawnExec = defaultSpawnExec
