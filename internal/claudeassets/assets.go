// Package claudeassets manages explicitly shared tooling in isolated Claude homes.
// Account state is never an eligible shared item.
package claudeassets

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

// Policy is stored under "claude" in the normal caam configuration.
// An empty SharedItems list makes caam-managed assets private on reconciliation.
// Unselected, user-managed directories and unrelated symlinks are preserved.
type Policy struct {
	SharedItems []string `json:"shared_items,omitempty"`
}

var allowedItems = []string{"agents", "commands", "styles", "plugins", "skills"}

// AllowedItems returns the complete, fixed allowlist.
func AllowedItems() []string {
	return append([]string(nil), allowedItems...)
}

func (p Policy) Validate() error {
	seen := make(map[string]bool)
	for _, name := range p.SharedItems {
		if err := ValidateItem(name); err != nil {
			return err
		}
		if seen[name] {
			return fmt.Errorf("duplicate Claude shared item %q", name)
		}
		seen[name] = true
	}
	return nil
}

// ValidateItem accepts names, never user-controlled relative or absolute paths.
func ValidateItem(name string) error {
	if accountState(name) {
		return fmt.Errorf("Claude account state %q must never be shared", name)
	}
	for _, allowed := range allowedItems {
		if name == allowed {
			return nil
		}
	}
	return fmt.Errorf("unsupported Claude shared item %q (allowed: %s)", name, strings.Join(allowedItems, ", "))
}

func accountState(name string) bool {
	switch strings.ToLower(name) {
	case "projects", "history", "history.jsonl", "sessions", "logs", "todos",
		"shell-snapshots", ".credentials.json", ".credentials.lock",
		"settings.json", ".claude.json", "auth.json", ".caam-identity.json", ".claude", "claude-code":
		return true
	}
	return false
}

// Event describes a completed reconciliation action without exposing file contents.
type Event struct {
	Item   string
	Path   string
	Action string
	Backup string
}

type change struct {
	item, source, destination string
	action                    string
	original                  os.FileInfo
	directoryInfo             os.FileInfo
	sourceInfo                os.FileInfo
	stageDir, staged, backup  string
	installed                 os.FileInfo
	stageInfo                 os.FileInfo
	applied, keepStage         bool
}

type fileOps struct {
	symlink func(string, string) error
	rename  func(string, string) error
}

// Reconcile applies one policy to all of a profile's Claude config directories.
// It preflights every item, stages replacements beside their destinations, and
// rolls back earlier changes if publication fails. Conflicting profile data is
// retained in a private backup directory. Disabling an old caam link makes a
// private copy; it does not erase either the host asset or profile data.
//
// Callers must create the profile config directories first. A linked config
// directory is rejected so a profile cannot redirect these writes into the host.
func Reconcile(realHome string, directories []string, policy Policy) ([]Event, error) {
	return reconcile(realHome, directories, policy, fileOps{os.Symlink, os.Rename})
}

// Check inspects existing managed links without writing anything. Environment
// exports cannot bypass a policy removal while a profile still has old links.
func Check(realHome string, directories []string, policy Policy) error {
	if err := policy.Validate(); err != nil {
		return err
	}
	home, err := filepath.Abs(realHome)
	if err != nil {
		return err
	}
	selected := make(map[string]bool)
	for _, name := range policy.SharedItems {
		selected[name] = true
	}
	for _, dir := range directories {
		if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		if _, err := privateDirectory(home, dir); err != nil {
			return err
		}
		for _, name := range allowedItems {
			path := filepath.Join(dir, name)
			info, err := os.Lstat(path)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
			if info.Mode()&os.ModeSymlink == 0 {
				continue
			}
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(dir, target)
			}
			source := filepath.Join(home, ".claude", name)
			if filepath.Clean(target) != source {
				continue // The policy does not adopt unrelated user-managed links.
			}
			if !selected[name] {
				return fmt.Errorf("Claude asset %s still has a shared link disabled by policy", path)
			}
			if _, err := os.Stat(source); errors.Is(err, fs.ErrNotExist) {
				continue
			} else if err != nil {
				return err
			}
			if err := safeSource(home, source); err != nil {
				return err
			}
		}
	}
	return nil
}

func reconcile(realHome string, directories []string, policy Policy, ops fileOps) (_ []Event, resultErr error) {
	defer func() {
		if resultErr != nil {
			slog.Warn("Claude shared asset rejected", "error", resultErr)
		}
	}()
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	home, err := filepath.Abs(realHome)
	if err != nil {
		return nil, err
	}
	sourceRoot := filepath.Join(home, ".claude")
	selected := make(map[string]bool)
	for _, name := range policy.SharedItems {
		selected[name] = true
	}

	var changes []*change
	var events []Event
	seenDirectories := make(map[string]bool)
	for _, directory := range directories {
		resolved, err := privateDirectory(home, directory)
		if err != nil {
			return nil, err
		}
		if seenDirectories[resolved] {
			continue
		}
		seenDirectories[resolved] = true
	}
	plannedDirectories := make(map[string]bool)
	for _, directory := range directories {
		resolved, err := privateDirectory(home, directory)
		if err != nil {
			return nil, err
		}
		if plannedDirectories[resolved] {
			continue
		}
		plannedDirectories[resolved] = true
		directoryInfo, err := os.Lstat(directory)
		if err != nil {
			return nil, err
		}
		for _, name := range allowedItems {
			source := filepath.Join(sourceRoot, name)
			destination := filepath.Join(directory, name)
			original, err := os.Lstat(destination)
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return nil, err
			}
			linked := false
			if original != nil && original.Mode()&os.ModeSymlink != 0 {
				target, err := os.Readlink(destination)
				if err != nil {
					return nil, err
				}
				if !filepath.IsAbs(target) {
					target = filepath.Join(directory, target)
				}
				linked = filepath.Clean(target) == source
			}
			if !selected[name] && !linked {
				continue // Unselected, profile-owned entries are not ours to change.
			}
			info, err := os.Stat(source)
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return nil, fmt.Errorf("inspect Claude asset %s: %w", name, err)
			}
			if info == nil && selected[name] {
				events = append(events, Event{Item: name, Path: destination, Action: "missing"})
				continue
			}
			if info != nil {
				if err := safeSource(home, source); err != nil {
					return nil, fmt.Errorf("Claude asset %s: %w", name, err)
				}
				resolvedSource, err := filepath.EvalSymlinks(source)
				if err != nil {
					return nil, err
				}
				for directory := range seenDirectories {
					if within(resolvedSource, directory) || within(directory, resolvedSource) {
						return nil, fmt.Errorf("Claude asset source overlaps a profile destination: %s", source)
					}
				}
			}
			if selected[name] && linked {
				events = append(events, Event{Item: name, Path: destination, Action: "unchanged"})
				continue
			}
			action := "linked"
			if !selected[name] {
				action = "detached"
			}
			changes = append(changes, &change{
				item: name, source: source, destination: destination,
				action: action, original: original, sourceInfo: info, directoryInfo: directoryInfo,
			})
		}
	}

	defer func() {
		for _, c := range changes {
			if c.stageDir != "" && !c.keepStage {
				// Do not follow a replaced parent or erase another writer's stage.
				if err := unchanged(filepath.Dir(c.destination), c.directoryInfo); err != nil {
					resultErr = errors.Join(resultErr, fmt.Errorf("%w; staging data retained at %s", err, c.stageDir))
					continue
				}
				if err := unchanged(c.stageDir, c.stageInfo); err != nil {
					resultErr = errors.Join(resultErr, fmt.Errorf("%w; staging data retained at %s", err, c.stageDir))
					continue
				}
				if err := os.RemoveAll(c.stageDir); err != nil {
					resultErr = errors.Join(resultErr, err)
				}
			}
		}
	}()
	// Finish every potentially failing copy/link before moving existing data.
	for _, c := range changes {
		if err := unchanged(filepath.Dir(c.destination), c.directoryInfo); err != nil {
			return nil, err
		}
		c.stageDir, err = os.MkdirTemp(filepath.Dir(c.destination), ".caam-share-"+c.item+"-")
		if err != nil {
			return nil, err
		}
		c.stageInfo, err = os.Lstat(c.stageDir)
		if err != nil {
			c.keepStage = true
			return nil, err
		}
		c.staged = filepath.Join(c.stageDir, "replacement")
		c.backup = filepath.Join(c.stageDir, "original")
		if c.action == "linked" {
			err = ops.symlink(c.source, c.staged)
		} else if c.sourceInfo == nil {
			// A dangling legacy link still becomes a private, empty directory.
			err = os.Mkdir(c.staged, 0700)
		} else {
			err = copyPrivate(c.source, c.staged)
		}
		if err != nil {
			return nil, fmt.Errorf("stage Claude asset %s: %w", c.item, err)
		}
		c.installed, err = os.Lstat(c.staged)
		if err != nil {
			return nil, err
		}
	}

	for _, c := range changes {
		if _, err := privateDirectory(home, filepath.Dir(c.destination)); err != nil {
			return nil, errors.Join(err, rollback(changes, ops))
		}
		if err := unchanged(filepath.Dir(c.destination), c.directoryInfo); err != nil {
			return nil, errors.Join(err, rollback(changes, ops))
		}
		if err := unchanged(c.destination, c.original); err != nil {
			return nil, errors.Join(err, rollback(changes, ops))
		}
		if err := unchanged(c.stageDir, c.stageInfo); err != nil {
			c.keepStage = true
			return nil, errors.Join(err, rollback(changes, ops))
		}
		if err := unchanged(c.staged, c.installed); err != nil {
			c.keepStage = true
			return nil, errors.Join(err, rollback(changes, ops))
		}
		if c.sourceInfo != nil {
			if err := sameSource(home, c.source, c.sourceInfo); err != nil {
				return nil, errors.Join(err, rollback(changes, ops))
			}
		}
		if c.original != nil {
			if err := unchanged(c.backup, nil); err != nil {
				c.keepStage = true
				return nil, errors.Join(err, rollback(changes, ops))
			}
			if err := ops.rename(c.destination, c.backup); err != nil {
				return nil, errors.Join(err, rollback(changes, ops))
			}
			c.keepStage = true // Preserve original data until restoration succeeds.
		}
		publishErr := unchanged(c.staged, c.installed)
		if publishErr == nil {
			publishErr = unchanged(c.stageDir, c.stageInfo)
		}
		if publishErr == nil {
			publishErr = unchanged(filepath.Dir(c.destination), c.directoryInfo)
		}
		if publishErr == nil {
			publishErr = unchanged(c.destination, nil)
		}
		if publishErr == nil {
			publishErr = ops.rename(c.staged, c.destination)
		}
		if publishErr != nil {
			if c.original != nil {
				if restoreErr := restoreOriginal(c, ops); restoreErr != nil {
					publishErr = errors.Join(publishErr, restoreErr)
				}
			}
			// A changed stage may belong to another writer; preserve it.
			c.keepStage = true
			return nil, errors.Join(fmt.Errorf("%w; recovery data: %s", publishErr, c.stageDir), rollback(changes, ops))
		}
		c.applied = true
	}
	for _, c := range changes {
		event := Event{Item: c.item, Path: c.destination, Action: c.action}
		if c.original != nil {
			event.Backup = c.backup
		}
		events = append(events, event)
	}
	for _, event := range events {
		slog.Debug("Claude shared asset", "item", event.Item, "path", event.Path,
			"action", event.Action, "backup", event.Backup)
	}
	return events, nil
}

func rollback(changes []*change, ops fileOps) error {
	var errs []error
	for i := len(changes) - 1; i >= 0; i-- {
		c := changes[i]
		if !c.applied {
			continue
		}
		// Keep displaced replacements even after successful rollback: a process
		// may have edited a newly installed private copy without changing its inode.
		c.keepStage = true
		if err := unchanged(filepath.Dir(c.destination), c.directoryInfo); err != nil {
			errs = append(errs, fmt.Errorf("%w; recovery data: %s", err, c.stageDir))
			continue
		}
		if err := unchanged(c.stageDir, c.stageInfo); err != nil {
			errs = append(errs, fmt.Errorf("%w; recovery data: %s", err, c.stageDir))
			continue
		}
		// Never replace data another writer installed after us.
		if err := unchanged(c.destination, c.installed); err != nil {
			errs = append(errs, fmt.Errorf("%w; recovery data: %s", err, c.stageDir))
			continue
		}
		if err := unchanged(c.staged, nil); err != nil {
			errs = append(errs, fmt.Errorf("%w; recovery data: %s", err, c.stageDir))
			continue
		}
		if err := ops.rename(c.destination, c.staged); err != nil {
			errs = append(errs, fmt.Errorf("%w; recovery data: %s", err, c.stageDir))
			continue
		}
		if c.original != nil {
			if err := restoreOriginal(c, ops); err != nil {
				errs = append(errs, err)
				continue
			}
		}
		c.applied = false
		errs = append(errs, fmt.Errorf("rolled back Claude asset %s; displaced replacement preserved at %s", c.item, c.staged))
	}
	return errors.Join(errs...)
}

func restoreOriginal(c *change, ops fileOps) error {
	for _, snapshot := range []struct {
		path string
		info os.FileInfo
	}{
		{filepath.Dir(c.destination), c.directoryInfo},
		{c.stageDir, c.stageInfo},
		{c.backup, c.original},
		{c.destination, nil},
	} {
		if err := unchanged(snapshot.path, snapshot.info); err != nil {
			return fmt.Errorf("%w; original retained at %s", err, c.backup)
		}
	}
	if err := ops.rename(c.backup, c.destination); err != nil {
		return fmt.Errorf("%w; original retained at %s", err, c.backup)
	}
	return nil
}

func unchanged(path string, expected os.FileInfo) error {
	current, err := os.Lstat(path)
	if expected == nil && errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("Claude asset changed during reconciliation at %s: %w", path, err)
	}
	if expected == nil || !os.SameFile(current, expected) {
		return fmt.Errorf("Claude asset changed during reconciliation at %s", path)
	}
	return nil
}

func sameSource(home, path string, expected os.FileInfo) error {
	current, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !os.SameFile(current, expected) {
		return fmt.Errorf("Claude asset source changed during reconciliation: %s", path)
	}
	return safeSource(home, path)
}

func within(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func canonical(path string) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if errors.Is(err, fs.ErrNotExist) {
		return absolute, nil
	}
	return resolved, err
}

func protectedRoots(home string) []string {
	roots := []string{filepath.Join(home, ".claude"), filepath.Join(home, ".config", "claude-code")}
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		roots = append(roots, filepath.Join(xdg, "claude-code"))
	}
	if native := os.Getenv("CLAUDE_CONFIG_DIR"); native != "" {
		roots = append(roots, native)
	}
	return roots
}

func privateDirectory(home, directory string) (string, error) {
	info, err := os.Lstat(directory)
	if err != nil {
		return "", err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("Claude asset destination must be a private directory: %s", directory)
	}
	resolved, err := canonical(directory)
	if err != nil {
		return "", err
	}
	for _, path := range protectedRoots(home) {
		root, err := canonical(path)
		if err != nil {
			return "", err
		}
		if within(root, resolved) || within(resolved, root) {
			return "", fmt.Errorf("Claude asset destination overlaps host account state: %s", directory)
		}
	}
	return resolved, nil
}

func safeSource(home, source string) error {
	resolved, err := filepath.EvalSymlinks(source)
	if err != nil {
		return err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("shared asset must be a directory: %s", source)
	}
	// Also recognize another profile's Claude root, not only this host's roots.
	parts := strings.Split(resolved, string(os.PathSeparator))
	for i, part := range parts {
		if !strings.EqualFold(part, ".claude") && !strings.EqualFold(part, "claude-code") {
			continue
		}
		if i+1 == len(parts) {
			return fmt.Errorf("shared asset is a Claude account directory: %s", source)
		}
		if err := ValidateItem(parts[i+1]); err != nil {
			return err
		}
	}
	for _, path := range protectedRoots(home) {
		root, err := canonical(path)
		if err != nil {
			return err
		}
		if within(resolved, root) {
			return fmt.Errorf("shared asset includes a Claude account directory: %s", source)
		}
		if within(root, resolved) {
			rel, _ := filepath.Rel(root, resolved)
			name := strings.SplitN(rel, string(os.PathSeparator), 2)[0]
			if err := ValidateItem(name); err != nil {
				return err
			}
		}
	}
	// CAAM stores may contain native credentials without Claude-specific names.
	privateStores := []string{filepath.Join(home, ".local", "share", "caam"), filepath.Join(home, "orch-homes")}
	if xdg := os.Getenv("XDG_DATA_HOME"); xdg != "" {
		privateStores = append(privateStores, filepath.Join(xdg, "caam"))
	}
	for _, name := range []string{"CAAM_HOME", "CAAM_SHALLOW_HOMES_DIR"} {
		if path := os.Getenv(name); path != "" {
			privateStores = append(privateStores, path)
		}
	}
	for _, path := range privateStores {
		root, err := canonical(path)
		if err != nil {
			return err
		}
		if within(resolved, root) || within(root, resolved) {
			return fmt.Errorf("shared asset overlaps a CAAM account store: %s", source)
		}
	}
	state, err := canonical(filepath.Join(home, ".claude.json"))
	if err != nil {
		return err
	}
	if within(resolved, state) {
		return fmt.Errorf("shared asset includes Claude account state: %s", source)
	}
	return filepath.WalkDir(resolved, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if accountState(entry.Name()) {
			return fmt.Errorf("shared asset contains account state: %s", path)
		}
		if entry.Type()&os.ModeSymlink != 0 {
			target, err := filepath.EvalSymlinks(path)
			if err != nil {
				return err
			}
			if !within(resolved, target) {
				return fmt.Errorf("shared asset symlink escapes its directory: %s", path)
			}
		} else if !entry.IsDir() && !entry.Type().IsRegular() {
			return fmt.Errorf("shared asset contains a non-regular file: %s", path)
		}
		return nil
	})
}

// copyPrivate materializes symlinks inside the asset as independent files. Root
// constrains each read even if a source symlink changes during the copy.
func copyPrivate(source, destination string) error {
	resolved, err := filepath.EvalSymlinks(source)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(resolved)
	if err != nil {
		return err
	}
	defer root.Close()
	return copyEntry(root, resolved, ".", destination, nil)
}

func copyEntry(root *os.Root, source, relative, destination string, parents []os.FileInfo) error {
	resolved, err := filepath.EvalSymlinks(filepath.Join(source, relative))
	if err != nil {
		return err
	}
	if !within(source, resolved) {
		return fmt.Errorf("shared asset changed to point outside its directory")
	}
	name, err := filepath.Rel(source, resolved)
	if err != nil {
		return err
	}
	input, err := root.Open(name)
	if err != nil {
		return err
	}
	defer input.Close()
	info, err := input.Stat()
	if err != nil {
		return err
	}
	if info.IsDir() {
		for _, parent := range parents {
			if os.SameFile(info, parent) {
				return fmt.Errorf("shared asset contains a directory symlink cycle")
			}
		}
		if err := os.Mkdir(destination, 0700); err != nil {
			return err
		}
		entries, err := input.ReadDir(-1)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if err := copyEntry(root, source, filepath.Join(name, entry.Name()),
				filepath.Join(destination, entry.Name()), append(parents, info)); err != nil {
				return err
			}
		}
		return nil
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("shared asset contains a non-regular file")
	}
	output, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600|info.Mode().Perm()&0100)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(output, input)
	return errors.Join(copyErr, output.Close())
}
