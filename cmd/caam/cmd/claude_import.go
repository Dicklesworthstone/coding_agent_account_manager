package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/claudesettings"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	claudeprovider "github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/claude"
	"github.com/spf13/cobra"
)

const claudeConfigImportOrigin = "claude_import_config_dir"

type claudeConfigImportResult struct {
	Directory      string `json:"directory"`
	Profile        string `json:"profile"`
	CredentialFile string `json:"credential_file,omitempty"`
	ProfilePath    string `json:"profile_path,omitempty"`
	Status         string `json:"status"`
	Error          string `json:"error,omitempty"`
}

type claudeConfigImportReport struct {
	DryRun   bool                       `json:"dry_run"`
	Results  []claudeConfigImportResult `json:"results"`
	Imported int                        `json:"imported"`
	Skipped  int                        `json:"skipped"`
	Failed   int                        `json:"failed"`
}

func newClaudeImportConfigDirsCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "import-config-dirs [directory...]",
		Short: "Import existing Claude config directories as isolated profiles",
		Long: `Preview imports of Claude configuration directories. Pass one or more paths,
or use --discover to find directories named ~/.claude-* directly under your home.
Discovery skips symlinks and files, and reports directories in name order.
Use --apply to create the profiles shown by the preview.

The default profile name is the directory basename with a .claude- prefix
removed; --name overrides it for one directory. The selected credential and
account settings are copied through CAAM's validated import pipeline. Workflow
settings follow your existing claude_settings policy. Source files, history,
projects and tooling are left in place; the source directory is never linked
as a profile's credential store. Native keychain-only accounts should use
'caam auth import claude' instead.

Existing profiles imported from the same directory are kept unchanged,
including credentials renewed since import. Other name conflicts are errors.
Imports are independent: a failed directory does not discard successful ones.

  caam claude import-config-dirs --discover
  caam claude import-config-dirs --discover --apply
  caam claude import-config-dirs ~/.claude-work ~/.claude-personal
  caam claude import-config-dirs ~/.claude-work --apply
  caam claude import-config-dirs /path/to/config --name work --apply --json`,
		Args: func(cmd *cobra.Command, args []string) error {
			discover, _ := cmd.Flags().GetBool("discover")
			switch {
			case discover && (len(args) > 0 || cmd.Flags().Changed("name")):
				return fmt.Errorf("--discover cannot be combined with directory arguments or --name")
			case !discover && len(args) == 0:
				return fmt.Errorf("supply at least one source directory or use --discover")
			}
			return nil
		},
		SilenceUsage: true,
		// Neither preview nor explicit import needs legacy-store migration or
		// token checks against the native host login.
		PersistentPreRunE: func(*cobra.Command, []string) error {
			profileStore = profile.NewStore(profile.DefaultStorePath())
			return nil
		},
		RunE: runClaudeImportConfigDirs,
	}
	command.Flags().Bool("discover", false, "find ~/.claude-* directories in your home")
	command.Flags().Bool("apply", false, "create the displayed profiles without changing the source directories")
	command.Flags().Bool("dry-run", false, "preview imports without creating profiles (default)")
	command.Flags().Bool("json", false, "print the import report as JSON")
	command.Flags().String("name", "", "profile name when importing one directory")
	command.MarkFlagsMutuallyExclusive("apply", "dry-run")
	return command
}

func runClaudeImportConfigDirs(cmd *cobra.Command, directories []string) error {
	apply, _ := cmd.Flags().GetBool("apply")
	asJSON, _ := cmd.Flags().GetBool("json")
	name, _ := cmd.Flags().GetString("name")
	name = strings.TrimSpace(name)
	if cmd.Flags().Changed("name") && (name == "" || len(directories) != 1) {
		return fmt.Errorf("--name requires a nonempty name and exactly one source directory")
	}
	ctx := cmd.Context()
	if err := ctx.Err(); err != nil {
		return err
	}
	if profileStore == nil {
		return fmt.Errorf("profile store is unavailable")
	}
	discover, _ := cmd.Flags().GetBool("discover")
	if discover {
		home, err := os.UserHomeDir()
		if err != nil {
			return fmt.Errorf("locate home for discovery: %w", err)
		}
		entries, err := os.ReadDir(home)
		if err != nil {
			return fmt.Errorf("discover Claude config directories: %w", err)
		}
		// ReadDir returns entries in name order; IsDir excludes symlinks.
		for _, entry := range entries {
			if entry.IsDir() && strings.HasPrefix(entry.Name(), ".claude-") {
				directories = append(directories, filepath.Join(home, entry.Name()))
			}
		}
	}
	// Resolve names before publishing anything: two inputs cannot race to
	// become the same logical account within one invocation.
	requests := make([]claudeConfigImportResult, 0, len(directories))
	names := make(map[string]bool)
	for _, directory := range directories {
		if strings.TrimSpace(directory) == "" {
			return fmt.Errorf("source directory cannot be empty")
		}
		if strings.HasPrefix(directory, "~/") || directory == "~" {
			home, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			if directory == "~" {
				directory = home
			} else {
				directory = filepath.Join(home, strings.TrimPrefix(directory, "~/"))
			}
		}
		path, err := filepath.Abs(directory)
		if err != nil {
			return err
		}
		profileName := name
		if profileName == "" {
			profileName = strings.TrimPrefix(filepath.Base(path), ".claude-")
			if profileName == ".claude" {
				profileName = "default"
			}
		}
		profileName = strings.TrimSpace(profileName)
		if names[profileName] {
			return fmt.Errorf("multiple directories select profile %q; import them separately with --name", profileName)
		}
		names[profileName] = true
		request := claudeConfigImportResult{Directory: path, Profile: profileName}
		// Load validates names and metadata without creating directories.
		if _, err := profileStore.Load("claude", profileName); err != nil && !errors.Is(err, profile.ErrNotFound) {
			request.Error = fmt.Sprintf("inspect destination: %v", err)
		}
		requests = append(requests, request)
	}

	// Every selected directory is a protected source, including one whose
	// credentials later fail validation. Check the complete batch before the
	// first import so an earlier destination cannot alter a later source.
	var destinations []string
	for _, request := range requests {
		if request.Error == "" {
			destinations = append(destinations, profileStore.ProfilePath("claude", request.Profile))
		}
	}
	guardDestinations := func() error {
		for _, source := range requests {
			for _, destination := range destinations {
				if err := checkClaudeConfigImportDestination(source.Directory, destination); err != nil {
					return fmt.Errorf("cannot preserve selected source %s: %w", source.Directory, err)
				}
			}
		}
		return nil
	}
	containmentErr := guardDestinations()

	report := claudeConfigImportReport{DryRun: !apply, Results: make([]claudeConfigImportResult, 0, len(requests))}
	for _, request := range requests {
		result := request
		var err error
		if containmentErr != nil {
			err = containmentErr
		} else if result.Error != "" {
			err = errors.New(result.Error)
		} else {
			result, err = importClaudeConfigDirectory(ctx, request, apply, guardDestinations)
		}
		if err != nil {
			result.Status, result.Error = "failed", err.Error()
			report.Failed++
		} else if result.Status == "imported" {
			report.Imported++
		} else if result.Status == "already_imported" {
			report.Skipped++
		}
		report.Results = append(report.Results, result)
	}
	cmd.SilenceUsage = true
	if asJSON {
		if err := json.NewEncoder(cmd.OutOrStdout()).Encode(report); err != nil {
			return err
		}
	} else {
		if discover && len(report.Results) == 0 {
			fmt.Fprintln(cmd.OutOrStdout(), "No ~/.claude-* configuration directories found.")
		}
		for _, result := range report.Results {
			fmt.Fprintf(cmd.OutOrStdout(), "%s  %s -> claude/%s\n", result.Status, result.Directory, result.Profile)
			if result.Error != "" {
				fmt.Fprintf(cmd.OutOrStdout(), "  %s\n", result.Error)
			}
		}
		if !apply {
			fmt.Fprintln(cmd.OutOrStdout(), "Preview only. Use --apply to validate and publish new profiles.")
		}
	}
	if report.Failed > 0 {
		return errors.Join(ctx.Err(), fmt.Errorf("%d Claude config directory import(s) failed", report.Failed))
	}
	return nil
}

func importClaudeConfigDirectory(ctx context.Context, result claudeConfigImportResult, apply bool, guardDestinations func() error) (claudeConfigImportResult, error) {
	if err := ctx.Err(); err != nil {
		return result, err
	}
	source, err := captureClaudeConfigDirectory(result.Directory)
	if err != nil {
		return result, err
	}
	result.CredentialFile = source.selected
	result.ProfilePath = profileStore.ProfilePath("claude", result.Profile)
	if err := guardDestinations(); err != nil {
		return result, err
	}
	if info, err := os.Lstat(result.ProfilePath); err == nil {
		if !info.IsDir() {
			return result, fmt.Errorf("destination is not a private profile directory")
		}
		existing, err := profileStore.Load("claude", result.Profile)
		if err != nil {
			return result, err
		}
		if existing.Metadata[claudeConfigImportOrigin] != source.directory {
			return result, fmt.Errorf("profile already exists and was not imported from this directory; choose a different --name")
		}
		result.Status = "already_imported"
		return result, nil
	} else if !os.IsNotExist(err) {
		return result, err
	}
	if !apply {
		result.Status = "would_import"
		return result, nil
	}
	imported, err := importAuthProfile(ctx, claudeprovider.New(), result.Profile,
		filepath.Join(source.directory, source.selected), "Imported from "+source.directory, false,
		func(prof *profile.Profile) ([]string, error) {
			if err := guardDestinations(); err != nil {
				return nil, err
			}
			prof.GuardImportSource(guardDestinations)
			return source.finish(ctx, prof)
		})
	if err != nil {
		return result, err
	}
	result.Status, result.ProfilePath = "imported", imported.ProfilePath
	return result, nil
}

// Store.Import writes mutation locks and staging before the final profile.
// Check each writable ancestor too: a child symlink may redirect staging or
// locks into the source even when the store and final destination are outside.
func checkClaudeConfigImportDestination(directory, destination string) error {
	source, err := resolveClaudeConfigImportPath(directory)
	if err != nil {
		return fmt.Errorf("resolve source configuration directory: %w", err)
	}
	store := filepath.Dir(filepath.Dir(destination))
	transactions := filepath.Join(store, ".imports")
	locks := filepath.Join(transactions, "locks")
	for _, path := range []string{
		store, transactions, locks, filepath.Join(locks, "claude"),
		filepath.Join(locks, "claude", filepath.Base(destination)),
		filepath.Dir(destination), destination,
	} {
		resolved, err := resolveClaudeConfigImportPath(path)
		if err != nil {
			return fmt.Errorf("resolve profile import storage: %w", err)
		}
		relative, err := filepath.Rel(source, resolved)
		if err != nil || relative == "." || filepath.IsLocal(relative) {
			return fmt.Errorf("profile storage and import staging must be outside the source configuration directory")
		}
	}
	return nil
}

// Resolve an absent path through its nearest existing ancestor without
// creating anything. Stop at an existing symlink, including a dangling one;
// treating that link as a missing directory would hide a storage redirect.
func resolveClaudeConfigImportPath(path string) (string, error) {
	ancestor, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	var missing []string
	for {
		_, err := os.Lstat(ancestor)
		if err == nil {
			resolved, err := filepath.EvalSymlinks(ancestor)
			if err != nil {
				return "", err
			}
			if len(missing) > 0 {
				info, err := os.Stat(resolved)
				if err != nil {
					return "", err
				}
				if !info.IsDir() {
					return "", fmt.Errorf("path ancestor must be a directory")
				}
			}
			for i := len(missing) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, missing[i])
			}
			return resolved, nil
		}
		if !os.IsNotExist(err) || filepath.Dir(ancestor) == ancestor {
			return "", err
		}
		missing = append(missing, filepath.Base(ancestor))
		ancestor = filepath.Dir(ancestor)
	}
}

type claudeConfigImportFile struct {
	entry  os.FileInfo
	file   os.FileInfo
	digest [sha256.Size]byte
}

type claudeConfigDirectory struct {
	directory string
	entry     os.FileInfo
	selected  string
	files     map[string]claudeConfigImportFile
}

// Capture both link and target identity and a bounded content digest. A
// dangling link is an error, not evidence of an absent login.
func captureClaudeConfigFile(path string, inspect func([]byte) error) (claudeConfigImportFile, error) {
	var result claudeConfigImportFile
	entry, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return result, nil
	}
	if err != nil {
		return result, err
	}
	observed, err := os.Stat(path)
	limit := authfile.CredentialFileSizeLimit("claude", path)
	if err != nil || !observed.Mode().IsRegular() || observed.Size() > limit {
		return result, fmt.Errorf("%s must be a regular file of at most %d bytes", filepath.Base(path), limit)
	}
	file, err := os.Open(path)
	if err != nil {
		return result, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(observed, info) || info.Size() > limit {
		return result, fmt.Errorf("%s changed while opening; retry", filepath.Base(path))
	}
	hash := sha256.New()
	var count int64
	if inspect != nil {
		data, err := io.ReadAll(io.LimitReader(file, limit+1))
		if err != nil {
			return result, err
		}
		count = int64(len(data))
		if count <= limit {
			if err := inspect(data); err != nil {
				return result, err
			}
		}
		_, _ = hash.Write(data)
	} else {
		count, err = io.Copy(hash, io.LimitReader(file, limit+1))
		if err != nil {
			return result, err
		}
	}
	if count > limit {
		return result, fmt.Errorf("%s exceeds its read limit", filepath.Base(path))
	}
	current, entryErr := os.Lstat(path)
	target, targetErr := os.Stat(path)
	if entryErr != nil || targetErr != nil || !os.SameFile(entry, current) || !os.SameFile(info, target) ||
		info.Size() != count || target.Size() != count || !info.ModTime().Equal(target.ModTime()) {
		return result, fmt.Errorf("%s changed while reading; retry", filepath.Base(path))
	}
	result.entry, result.file = entry, info
	copy(result.digest[:], hash.Sum(nil))
	return result, nil
}

func captureClaudeConfigDirectory(directory string) (*claudeConfigDirectory, error) {
	entry, err := os.Lstat(directory)
	if err != nil {
		return nil, err
	}
	if !entry.IsDir() {
		return nil, fmt.Errorf("source must be a real configuration directory, not a file or symlink")
	}
	source := &claudeConfigDirectory{directory: directory, entry: entry, files: make(map[string]claudeConfigImportFile)}
	// A present primary is authoritative even when invalid: an old helper
	// or legacy token cannot rescue it.
	for _, name := range []string{".credentials.json", "auth.json", "settings.json", ".claude.json"} {
		var inspect func([]byte) error
		if source.selected == "" || name == "settings.json" {
			inspect = func(data []byte) error {
				if name == "settings.json" {
					if _, err := claudesettings.Merge(nil, data, claudesettings.Policy{}); err != nil {
						return fmt.Errorf("invalid source settings: %w", err)
					}
				}
				if source.selected != "" {
					// A companion helper, key, token or backend override can
					// make native execution ignore the selected primary file.
					// Reuse the canonical selection guard; never guess which
					// of the competing accounts a Claude version would use.
					if err := authfile.ValidateClaudeOAuthSettings(data); err != nil {
						return fmt.Errorf("settings conflict with selected %s: %w", source.selected, err)
					}
					return nil
				}
				err := authfile.ValidateCredentialData("claude", name, data)
				if errors.Is(err, authfile.ErrNoCredentials) && name != ".credentials.json" && name != "auth.json" {
					if name == "settings.json" {
						// Credential-free settings may still redirect the legacy
						// login considered next to another backend or account.
						if err := authfile.ValidateClaudeOAuthSettings(data); err != nil {
							return fmt.Errorf("settings do not select a stored Claude login: %w", err)
						}
					}
					return nil
				}
				if err != nil {
					return fmt.Errorf("invalid selected %s: %w", name, err)
				}
				source.selected = name
				return nil
			}
		}
		file, err := captureClaudeConfigFile(filepath.Join(directory, name), inspect)
		if err != nil {
			return nil, err
		}
		source.files[name] = file
	}
	if source.selected == "" {
		return nil, fmt.Errorf("configuration directory contains no supported file-backed Claude credential")
	}
	return source, source.checkUnchanged(context.Background())
}

func (source *claudeConfigDirectory) checkUnchanged(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	current, err := os.Lstat(source.directory)
	if err != nil || !current.IsDir() || !os.SameFile(source.entry, current) {
		return fmt.Errorf("Claude source directory changed; retry")
	}
	for name, expected := range source.files {
		current, err := captureClaudeConfigFile(filepath.Join(source.directory, name), nil)
		if err != nil {
			return err
		}
		if (expected.entry == nil) != (current.entry == nil) || expected.digest != current.digest {
			return fmt.Errorf("Claude source %s changed; retry", name)
		}
		if expected.entry != nil && (!os.SameFile(expected.entry, current.entry) || !os.SameFile(expected.file, current.file) ||
			!expected.file.ModTime().Equal(current.file.ModTime())) {
			return fmt.Errorf("Claude source %s was replaced; retry", name)
		}
	}
	return nil
}

func (source *claudeConfigDirectory) finish(ctx context.Context, prof *profile.Profile) ([]string, error) {
	if err := source.checkUnchanged(ctx); err != nil {
		return nil, err
	}
	configDir, err := prof.ClaudeConfigDir()
	if err != nil {
		return nil, err
	}
	if source.selected == ".credentials.json" {
		// ImportAuth can resolve a canonical host path through its native
		// keychain. Directory import must not silently substitute that login
		// for the file selected by preview.
		copied, err := captureClaudeConfigFile(filepath.Join(configDir, source.selected), nil)
		if err != nil || copied.entry == nil || copied.digest != source.files[source.selected].digest {
			return nil, fmt.Errorf("imported credential differs from the selected configuration directory; use caam auth import claude for the native login")
		}
	}
	var copied []string
	if source.selected != "settings.json" && source.files["settings.json"].entry != nil {
		policy, err := claudesettings.LoadPolicy()
		if err != nil {
			return nil, err
		}
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		shared, _ := claudesettings.SharedPaths(home)
		target := filepath.Join(configDir, "settings.json")
		update, err := claudesettings.PrepareImport(shared, filepath.Join(source.directory, "settings.json"), target, policy)
		if err != nil {
			return nil, err
		}
		if err := update.Apply(); err != nil {
			return nil, err
		}
		copied = append(copied, target)
	}
	if prof.Metadata == nil {
		prof.Metadata = make(map[string]string)
	}
	prof.Metadata[claudeConfigImportOrigin] = source.directory
	prof.GuardImportSource(func() error { return source.checkUnchanged(ctx) })
	return copied, source.checkUnchanged(ctx)
}
