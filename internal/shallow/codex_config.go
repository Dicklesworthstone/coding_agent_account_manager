package shallow

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/codexconfig"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/codex"
)

// Key policy for a shallow codex profile's <home>/.codex/config.toml
// (issue #103), the Codex counterpart to claude_config.go.
//
// A shallow codex profile's config.toml is a REAL, private file: CODEX_HOME is
// pinned at it, Codex rewrites parts of it at runtime, and caam forces
// file-based credential storage into it. Since #46 it is seeded from the real
// ~/.codex/config.toml once, at creation — and then never reconciled. A real
// MCP entry that moves from the stdio transport to streamable HTTP therefore
// leaves every shallow profile holding the old command/args block, and Codex
// aborts config parsing with "url is not supported for stdio in
// mcp_servers.<name>".
//
// Three classes of key, and the boundary between them is the deliverable:
//
//  1. caam-enforced. `cli_auth_credentials_store = "file"` is what keeps a
//     shallow profile's credentials in its own HOME rather than a shared
//     keychain. It is forced on every sync and is never taken from the real
//     config, whatever the real config says. MCP OAuth also uses file storage
//     unless explicitly disabled by the profile or shared policy. The root
//     sqlite_home setting is omitted so the selected profile owns its state.
//
//  2. Profile-local mutable. Runtime state, hook trust and project trust are
//     decisions made inside THIS profile's home, about this profile. They are
//     never read from the real config and never overwritten:
//
//     - [hooks.state.*]  — per-home trust hashes for hook scripts
//     - [projects.*]     — per-home workspace trust levels
//     - [notice.*]       — per-home dismissal of one-time notices
//
//  3. Shared. Everything else in the real config describes how the operator
//     wants Codex to behave, is identical across lanes, and is refreshed with
//     the real side winning: root keys (model, reasoning effort, personality,
//     notify, service_tier, …) and whole tables ([mcp_servers.*], [features],
//     [skills], [hooks] proper, [model_providers.*], [tui], [history], …).
//
// Two rules make this safe to run repeatedly:
//
//   - Sections are replaced as a UNIT, never merged key-by-key. For an MCP
//     server that is the whole point: [mcp_servers.kernel] and its subtables
//     are dropped and re-inserted together, so a stale `command`/`args` pair
//     cannot survive beside a new `url`. That is the exact corruption in #103.
//   - Nothing is deleted. A table the profile has and the real config does not
//     is left alone; the real side wins only where it has an opinion.
//
// The edit is a structural splice over the raw text, not a parse-and-reserialize:
// blocks are copied verbatim, so comments, key order and formatting survive on
// both sides and an unchanged region stays byte-identical. Go has no
// comment-preserving TOML editor to depend on, and pulling in a plain TOML
// library would mean re-emitting the whole file and losing exactly what the
// issue asks to keep.

const (
	codexCredentialStoreKey  = "cli_auth_credentials_store"
	codexCredentialStoreLine = `cli_auth_credentials_store = "file"`
)

// prepareCodexCredentialStores keeps credentials and the SQLite state in the profile,
// including for a legacy profile launched with --no-sync-config.
func prepareCodexCredentialStores(dir string, readOnly bool) error {
	path := filepath.Join(dir, "config.toml")
	data, err := codex.ReadStoreConfigFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	cli, err := codexconfig.WithFileStore(data, err == nil)
	if err != nil {
		return err
	}
	stores, err := codexconfig.WithPrivateMCPStore(cli, nil)
	if err != nil {
		return err
	}
	updated, err := codexconfig.WithoutSQLiteHome(stores)
	if err != nil || bytes.Equal(data, updated) {
		return err
	}
	if readOnly {
		return errors.New("Codex profile must select private credential and SQLite storage; run shallow-spawn without --print-env to prepare it")
	}
	return writeFileAtomic(path, updated, 0o600)
}

// codexProfileLocalSections are table paths whose entire subtree belongs to the
// profile. Neither read from the real config nor overwritten in the profile.
var codexProfileLocalSections = [][]string{
	{"hooks", "state"},
	{"projects"},
	{"notice"},
}

// codexContainerTables are tables whose direct children are independent
// entries rather than a single settings block. Their replacement unit is one
// level deeper, so refreshing one MCP server does not delete another that only
// this profile has.
var codexContainerTables = map[string]bool{
	"mcp_servers":     true,
	"model_providers": true,
	"profiles":        true,
}

// codexPrivateHome checks the directories before any config or skill repair
// can follow a replaced profile into another account's HOME.
func (m *Manager) codexPrivateHome(name string) (string, error) {
	home, err := m.HomeFor(name)
	if err != nil {
		return "", err
	}
	if err := m.assertSafeProfileHome(home); err != nil {
		return "", err
	}
	dir := filepath.Join(home, ".codex")
	for _, path := range []string{home, dir} {
		info, err := os.Lstat(path)
		if err != nil {
			return "", err
		}
		if !info.IsDir() {
			return "", fmt.Errorf("Codex profile requires a private directory at %s", path)
		}
	}
	for _, file := range []string{"auth.json", "config.toml"} {
		path := filepath.Join(dir, file)
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("%s must be a regular file, not a symlink or special file", path)
		}
		if err := authfile.CheckSingleFileLink(path, info); err != nil {
			return "", err
		}
	}
	return dir, nil
}

// PrepareCodexLaunch checks the profile's daemon endpoints and credential store
// even when shared config sync is disabled. Environment exports only inspect.
func (m *Manager) PrepareCodexLaunch(name string, readOnly bool) error {
	dir, err := m.codexPrivateHome(name)
	if err != nil {
		return err
	}
	if err := m.prepareCodexPrivatePaths(dir, readOnly); err != nil {
		return err
	}
	return prepareCodexCredentialStores(dir, readOnly)
}

func (m *Manager) prepareCodexPrivatePaths(dir string, readOnly bool) error {
	// Keep inspection and unlink anchored to the same directory. A profile
	// replacement during repair must never redirect an unlink into the host.
	base, err := os.OpenRoot(m.baseDir)
	if err != nil {
		return err
	}
	defer base.Close()
	rel, err := filepath.Rel(m.baseDir, dir)
	if err != nil {
		return err
	}
	root, err := base.OpenRoot(rel)
	if err != nil {
		return err
	}
	defer root.Close()
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return err
	}
	privateDirs := append([]string(nil), codexPrivateDirs...)
	for _, entry := range entries {
		name := entry.Name()
		var label string
		switch {
		case strings.EqualFold(name, codexMCPCredentialsFile):
			label = "MCP credentials"
		case codexconfig.IsSQLiteStateFile(name):
			label = "SQLite state"
		case codexconfig.IsSQLiteMigrationDir(name):
			privateDirs = append(privateDirs, name)
			continue
		default:
			continue
		}
		if err := m.prepareCodexPrivateFile(root, name, label, readOnly); err != nil {
			return err
		}
	}
	for _, name := range privateDirs {
		path := filepath.Join(root.Name(), name)
		info, err := root.Lstat(name)
		if errors.Is(err, os.ErrNotExist) {
			continue // Codex will create its private directory on first use.
		}
		if err != nil {
			return err
		}
		if info.IsDir() {
			continue // A profile may already have a live daemon here.
		}
		if info.Mode()&os.ModeSymlink == 0 {
			return fmt.Errorf("expected a private Codex runtime directory at %s", path)
		}
		if readOnly {
			return fmt.Errorf("Codex runtime directory %s is shared; run shallow-spawn without --print-env to detach the link", path)
		}
		// Old shallow profiles mirrored these names regardless of whether
		// the host had a live socket. Detach the link, even if dangling.
		parent, err := root.Open(".")
		if err != nil {
			return err
		}
		err = unlinkCodexRuntimeLink(parent, name)
		parent.Close()
		if err != nil {
			current, statErr := root.Lstat(name)
			if errors.Is(statErr, os.ErrNotExist) || (statErr == nil && current.IsDir()) {
				continue // Another launch has already detached the link.
			}
			return fmt.Errorf("detach shared Codex runtime directory %s: %w", path, err)
		}
	}
	return nil
}

// Older profiles can mirror host credentials, databases, and journals. Retire
// only the link created by the shallow layout, without opening its target.
func (m *Manager) prepareCodexPrivateFile(root *os.Root, name, label string, readOnly bool) error {
	path := filepath.Join(root.Name(), name)
	info, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode().IsRegular() {
		err := authfile.CheckSingleFileLink(path, info)
		if codexconfig.IsSQLiteStateFile(name) && errors.Is(err, os.ErrNotExist) {
			return nil // SQLite may remove its journal between inspection and open.
		}
		return err
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return fmt.Errorf("Codex %s at %s must be a private regular file", label, path)
	}
	target, err := root.Readlink(name)
	if err != nil {
		return err
	}
	if target != filepath.Join(m.realHome, ".codex", name) {
		return fmt.Errorf("Codex %s at %s use a custom link; this profile requires a private file", label, path)
	}
	if readOnly {
		return fmt.Errorf("Codex %s at %s are shared; run shallow-spawn without --print-env to detach the link", label, path)
	}
	if err := retireInheritedAuth(root, name, info, nil); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// A concurrent launch may already have installed the first private grant.
	info, err = root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return authfile.CheckSingleFileLink(path, info)
}

// SyncCodexConfig refreshes the shared settings of a codex shallow profile's
// config.toml from the user's real ~/.codex/config.toml.
//
// It is a no-op for non-codex profiles. The store selection is enforced even
// when the host config is absent. It returns the root keys and table units it
// changed, sorted — names only, never values. Nothing is written when there is
// no change, so a second sync is a genuine no-op.
func (m *Manager) SyncCodexConfig(name string) ([]string, error) {
	provider, err := m.ResolveProvider(name)
	if err != nil {
		return nil, err
	}
	if NormalizeProvider(provider) != "codex" {
		return nil, nil
	}

	dir, err := m.codexPrivateHome(name)
	if err != nil {
		return nil, err
	}
	// Operators can manage their host dotfile through a symlink. The profile
	// destination, in contrast, must always be a private regular file.
	var realRaw []byte
	realPath, err := filepath.EvalSymlinks(filepath.Join(m.realHome, ".codex", "config.toml"))
	if err == nil {
		realRaw, err = codex.ReadStoreConfigFile(realPath)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read real .codex/config.toml: %w", err)
	}
	profilePath := filepath.Join(dir, "config.toml")
	profileRaw, err := codex.ReadStoreConfigFile(profilePath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read profile config.toml: %w", err)
	}

	merged, changed, err := mergeCodexConfig(realRaw, profileRaw)
	if err != nil {
		return nil, err
	}
	if len(changed) == 0 {
		return nil, nil
	}
	if err := writeFileAtomic(profilePath, merged, 0o600); err != nil {
		return nil, fmt.Errorf("write profile config.toml: %w", err)
	}
	return changed, nil
}

// mergeCodexConfig splices the shared parts of realRaw into profileRaw and
// returns the result plus the names of what changed.
func mergeCodexConfig(realRaw, profileRaw []byte) ([]byte, []string, error) {
	sharedSettings, err := codexconfig.WithoutSQLiteHome(realRaw)
	if err != nil {
		return nil, nil, fmt.Errorf("real .codex/config.toml: %w", err)
	}
	profileSettings, err := codexconfig.WithoutSQLiteHome(profileRaw)
	if err != nil {
		return nil, nil, fmt.Errorf("profile .codex/config.toml: %w", err)
	}
	real, err := parseTOMLBlocks(sharedSettings)
	if err != nil {
		return nil, nil, fmt.Errorf("real .codex/config.toml: %w", err)
	}
	profile, err := parseTOMLBlocks(profileSettings)
	if err != nil {
		return nil, nil, fmt.Errorf("profile .codex/config.toml: %w", err)
	}

	changedSet := map[string]bool{}
	if !bytes.Equal(profileRaw, profileSettings) {
		changedSet[codexconfig.SQLiteHomeKey] = true
	}
	mergeCodexRoot(real, profile, changedSet)
	mergeCodexSections(real, profile, changedSet)

	// Blocks are concatenated, so every piece except the last must end in a
	// newline or two regions would run together — a real config.toml need not
	// end with one. Only missing separators are added, so a file that is
	// already in sync is never rewritten just for this.
	profile.root.text = ensureTrailingNewline(profile.root.text)
	for i := range profile.sections {
		if i < len(profile.sections)-1 {
			profile.sections[i].text = ensureTrailingNewline(profile.sections[i].text)
		}
	}
	if len(profile.sections) > 0 {
		last := len(profile.sections) - 1
		profile.sections[last].text = ensureTrailingNewline(profile.sections[last].text)
	}
	rendered := []byte(profile.render())
	managed, err := codex.WithFileCredentialStore(rendered)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(rendered, managed) {
		changedSet[codexCredentialStoreKey] = true
	}
	private, err := codexconfig.WithPrivateMCPStore(managed, realRaw)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(managed, private) {
		changedSet[codexconfig.MCPStoreKey] = true
	}
	changed := make([]string, 0, len(changedSet))
	for k := range changedSet {
		changed = append(changed, k)
	}
	sort.Strings(changed)
	return private, changed, nil
}

// isCodexStoreKey recognizes the same top-level key when the user's host
// TOML quotes or escapes its name. Both settings have a separate merge policy.
func isCodexStoreKey(key string) bool {
	if decoded, err := strconv.Unquote(key); err == nil {
		key = decoded
	} else if len(key) >= 2 && key[0] == '\'' && key[len(key)-1] == '\'' {
		key = key[1 : len(key)-1]
	}
	return key == codexCredentialStoreKey || key == codexconfig.MCPStoreKey
}

// mergeCodexRoot refreshes shared root settings, preserving the profile store.
func mergeCodexRoot(real, profile *tomlDoc, changed map[string]bool) {
	profEntries := parseRootEntries(profile.root.text)
	byKey := map[string]int{}
	for i, e := range profEntries {
		if e.key != "" {
			byKey[e.key] = i
		}
	}

	for _, e := range parseRootEntries(real.root.text) {
		if e.key == "" || isCodexStoreKey(e.key) {
			// caam owns the credential store; the real config's value for it
			// is irrelevant and must never be copied.
			continue
		}
		if idx, ok := byKey[e.key]; ok {
			if !tomlTextEqual(profEntries[idx].text, e.text) {
				// The real entry may be the last line of a file with no
				// trailing newline; entries are concatenated, so an entry in
				// the middle must always end in one.
				profEntries[idx].text = ensureTrailingNewline(e.text)
				changed[e.key] = true
			}
			continue
		}
		profEntries = appendRootEntry(profEntries, rootEntry{key: e.key, text: ensureTrailingNewline(e.text)})
		byKey[e.key] = len(profEntries) - 1
		changed[e.key] = true
	}

	var b strings.Builder
	for _, e := range profEntries {
		b.WriteString(e.text)
	}
	profile.root.text = b.String()
}

// mergeCodexSections replaces every shared table unit the real config defines,
// as a unit, preserving profile-local subtrees and profile-only units.
func mergeCodexSections(real, profile *tomlDoc, changed map[string]bool) {
	// Group the real config's shared blocks by replacement unit, in the order
	// the units first appear.
	realByUnit := map[string][]tomlBlock{}
	var unitOrder []string
	unitDisplay := map[string]string{}
	for _, b := range real.sections {
		if isCodexProfileLocal(b.path) {
			continue
		}
		unit := codexUnitPath(b.path)
		key := pathKey(unit)
		if _, seen := realByUnit[key]; !seen {
			unitOrder = append(unitOrder, key)
			unitDisplay[key] = strings.Join(unit, ".")
		}
		realByUnit[key] = append(realByUnit[key], b)
	}

	// Which units actually differ.
	profByUnit := map[string][]tomlBlock{}
	for _, b := range profile.sections {
		if isCodexProfileLocal(b.path) {
			continue
		}
		key := pathKey(codexUnitPath(b.path))
		profByUnit[key] = append(profByUnit[key], b)
	}

	targets := map[string]bool{}
	for _, key := range unitOrder {
		if !tomlTextEqual(concatBlocks(profByUnit[key]), concatBlocks(realByUnit[key])) {
			targets[key] = true
			changed[unitDisplay[key]] = true
		}
	}
	if len(targets) == 0 {
		return
	}

	inserted := map[string]bool{}
	var out []tomlBlock
	for _, b := range profile.sections {
		// Profile-local subtrees are kept in place even when they sit inside a
		// unit being replaced (e.g. [hooks.state] under [hooks]).
		if isCodexProfileLocal(b.path) {
			out = append(out, b)
			continue
		}
		key := pathKey(codexUnitPath(b.path))
		if !targets[key] {
			out = append(out, b)
			continue
		}
		if !inserted[key] {
			out = append(out, realByUnit[key]...)
			inserted[key] = true
		}
		// The profile's own blocks for this unit are dropped: replacement is
		// wholesale so no stale key can survive beside its replacement.
	}
	// Units the profile did not have at all go on the end, in the real
	// config's order.
	for _, key := range unitOrder {
		if targets[key] && !inserted[key] {
			out = append(out, realByUnit[key]...)
			inserted[key] = true
		}
	}
	profile.sections = out
}

// isCodexProfileLocal reports whether a table path lies in a profile-local
// subtree.
func isCodexProfileLocal(path []string) bool {
	for _, prefix := range codexProfileLocalSections {
		if len(path) < len(prefix) {
			continue
		}
		match := true
		for i, seg := range prefix {
			if path[i] != seg {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// codexUnitPath returns the path of the block group a table belongs to: one
// entry of a container table (mcp_servers.<name>), or the whole top-level
// table otherwise.
func codexUnitPath(path []string) []string {
	switch {
	case len(path) == 0:
		return nil
	case codexContainerTables[path[0]] && len(path) >= 2:
		return path[:2]
	default:
		return path[:1]
	}
}

func concatBlocks(blocks []tomlBlock) string {
	var b strings.Builder
	for _, blk := range blocks {
		b.WriteString(blk.text)
	}
	return b.String()
}

// pathKey renders a table path as a comparison key that cannot be confused by
// a dot inside a quoted segment.
func pathKey(path []string) string { return strings.Join(path, "\x00") }

// tomlTextEqual compares two stretches of TOML for meaningful equality: it
// ignores leading/trailing whitespace and per-line trailing whitespace, so a
// cosmetic difference does not force a rewrite.
func tomlTextEqual(a, b string) bool {
	return normalizeTOMLText(a) == normalizeTOMLText(b)
}

func normalizeTOMLText(s string) string {
	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		out = append(out, strings.TrimRight(l, " \t\r"))
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}

// appendRootEntry adds an entry to the root block, first making sure the block
// so far ends in a newline — a config.toml need not, and running two
// assignments together would corrupt both.
func appendRootEntry(entries []rootEntry, e rootEntry) []rootEntry {
	if n := len(entries); n > 0 {
		entries[n-1].text = ensureTrailingNewline(entries[n-1].text)
	}
	return append(entries, e)
}

func ensureTrailingNewline(s string) string {
	if s == "" || strings.HasSuffix(s, "\n") {
		return s
	}
	return s + "\n"
}
