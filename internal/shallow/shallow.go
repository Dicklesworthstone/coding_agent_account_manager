// Package shallow implements "shallow profile" mode for caam — a per-identity
// HOME directory where credentials and managed configuration are real files
// and everything else is a symlink back to the user's real HOME.
//
// This enables concurrent multi-account multiplexing (N parallel sessions, each
// pinned to a different account) while preserving shared state — shell history,
// git config, ssh keys, conversation history, etc.
//
// The layout is provider-specific (see layoutFor): claude isolates
// ~/.claude/.credentials.json, codex isolates its credentials, configuration,
// and daemon endpoints, and agy isolates the ~/.gemini antigravity identity
// files. The Claude layout is shown below as the canonical example.
//
// Layout for ~/orch-homes/<name>/ (claude):
//
//	.claude/                       (real directory)
//	  .credentials.json            (real file — copied from a vault profile)
//	  .credentials.lock            (real file — empty, prevents Claude from
//	                                touching the symlinked .claude folder above)
//	  .caam-identity.json           (private, exact-token identity proof)
//	  settings.json                (private account fields plus shared policy)
//	  projects/, todos/, ...       (symlinks to ~/.claude/projects, etc.)
//	.claude.json                   (real file — the user's settings minus the
//	                                account-bound keys; Claude rewrites this
//	                                in-place at runtime; shared preferences are
//	                                refreshed on spawn — see claude_config.go)
//	.bashrc, .gitconfig, .ssh, ... (symlinks to ~/.bashrc, etc.)
//
// Why some HOME entries must be real:
//
//   - .claude/.credentials.json — the entire point: per-identity OAuth tokens.
//   - .claude/.credentials.lock — Claude Code's flock target. If this were a
//     symlink to ~/.claude/.credentials.lock, two concurrent sessions would
//     contend on the *same* lock and serialize each other.
//   - .claude.json — Claude Code rewrites this on every run (writing identity
//     and settings); a symlink would mutate the user's real ~/.claude.json
//     under the shallow session's identity.
//
// Everything else is symlinked, so shells, git, SSH, and Claude conversation
// history pass through unchanged.
package shallow

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/claudesettings"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/codexconfig"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
)

// ProfileMetaFilename is the JSON sidecar that records when/where the
// shallow profile was created and which credential source was used.
const ProfileMetaFilename = ".caam-shallow.json"

// reservedDirPrefix marks caam's own transient working directories (build
// staging and swap backups) inside the shallow base dir. Entries with this
// prefix are internal scaffolding, never a user profile: List() hides them and
// Create() refuses to mint a profile whose name would collide with them.
const reservedDirPrefix = ".caam-tmp-"

const (
	stagingDirPrefix = reservedDirPrefix + "staging-"
	backupDirPrefix  = reservedDirPrefix + "backup-"
)

// alwaysSkip lists top-level entries in the user's real HOME that should
// NEVER be symlinked. We never want to recursively expose the real HOME
// inside the shallow HOME, and we never want to capture leftover orch-homes
// or caam-managed state.
var alwaysSkip = map[string]bool{
	".":          true,
	"..":         true,
	"orch-homes": true, // user-style default location
}

// Daemon endpoints, OAuth refresh coordination, and encrypted secret stores
// belong to one CODEX_HOME, even when operator settings are shared.
var codexPrivateDirs = codexconfig.PrivateDirs()

// Codex writes the MCP servers' OAuth tokens here on the first MCP login.
const codexMCPCredentialsFile = ".credentials.json"

// providerLayout describes a provider's shallow HOME layout: which paths are
// REAL (private, never symlinked) versus symlinked passthroughs to the user's
// real HOME. This is the security boundary — any directory that can hold
// identity-bearing files MUST appear in realDirs so the top-level symlink farm
// never links it back to the real HOME (which would re-share the real identity
// into the "isolated" shallow session, collapsing accounts together).
//
// realEntries are individual files managed by caam directly; both the top-level
// symlink farm and the inner-symlink population skip them so they stay real and
// private (never symlinked to the real HOME's copy).
type providerLayout struct {
	provider          string
	hostKeychain      bool     // explicit Claude policy; launch still requires a setup token
	realDirs          []string // relpaths created as real 0700 dirs, excluded from the farm
	realEntries       []string // relpaths of managed real files (never symlinked)
	innerSymlinkRoots []string // real dirs whose non-managed children are symlinked through
	primaryCredRel    string   // principal credential file (target of --from-file / vault primary)
	skillShareDirs    []skillShareDir
}

// skillShareDir describes a directory of user-installed skills that must stay
// visible inside shallow profiles (issue #56). Skills are static workflow
// content (SKILL.md + references/scripts), not identity state, so hiding them
// behind the shallow boundary silently strips capabilities from spawned
// sessions.
//
// At create time the inner symlink farm already passes the whole directory
// through when it exists in the real HOME. The gap is drift AFTER creation:
// the real skills dir may not have existed yet (so no symlink was laid down),
// and the tool itself may then materialize a REAL skills dir inside the
// shallow HOME containing only its bundled/system entries (codex does exactly
// this). RepairSkillShare heals both shapes on every spawn.
type skillShareDir struct {
	// rel is the skills directory relative to HOME (e.g. ".codex/skills").
	rel string
	// localOnly lists child names that are per-profile (never backfilled from
	// the real HOME), e.g. codex's bundled ".system" skills.
	localOnly []string
}

// SupportedProviders lists the shallow-capable providers in display order.
func SupportedProviders() []string { return []string{"claude", "codex", "agy"} }

// NormalizeProvider lowercases/trims a provider id and maps "" to "claude" —
// the original single-provider default and the back-compat value for shallow
// profiles created before the provider was recorded in metadata.
func NormalizeProvider(p string) string {
	p = strings.ToLower(strings.TrimSpace(p))
	if p == "" {
		return "claude"
	}
	return p
}

// layoutFor returns the shallow layout for a provider. An unknown provider is a
// hard error: we must NEVER silently fall back to a Claude layout for, say,
// codex, because that would write the codex auth into the wrong place and could
// leak or mishandle the identity.
func layoutFor(provider string) (*providerLayout, error) {
	switch NormalizeProvider(provider) {
	case "claude":
		return &providerLayout{
			provider: "claude",
			realDirs: claudeRealDirs(),
			realEntries: []string{
				".claude/.credentials.json", ".claude/.credentials.lock", ".claude/auth.json",
				".claude/" + identity.ClaudeIdentityCacheFile, ".claude/meta.json",
				".claude/settings.json", ".claude/.claude.json", ".claude.json", ProfileMetaFilename,
			},
			innerSymlinkRoots: claudeInnerSymlinkRoots(),
			primaryCredRel:    ".claude/.credentials.json",
			skillShareDirs:    []skillShareDir{{rel: ".claude/skills"}},
		}, nil
	case "codex":
		return &providerLayout{
			provider:          "codex",
			realDirs:          []string{".codex"},
			realEntries:       []string{".codex/auth.json", ".codex/config.toml", ProfileMetaFilename},
			innerSymlinkRoots: []string{".codex"},
			primaryCredRel:    ".codex/auth.json",
			// Codex materializes its bundled skills into $CODEX_HOME/skills/.system;
			// that subtree is per-profile and never backfilled from the real HOME.
			skillShareDirs: []skillShareDir{{rel: ".codex/skills", localOnly: []string{".system"}}},
		}, nil
	case "agy":
		return &providerLayout{
			provider: "agy",
			realDirs: []string{".gemini", ".gemini/antigravity-cli"},
			realEntries: []string{
				".gemini/antigravity-cli/antigravity-oauth-token",
				".gemini/antigravity-cli/settings.json", // private configuration, seeded from real HOME
				".gemini/google_accounts.json",
				".gemini/oauth_creds.json",
				ProfileMetaFilename,
			},
			innerSymlinkRoots: []string{".gemini", ".gemini/antigravity-cli"},
			primaryCredRel:    ".gemini/antigravity-cli/antigravity-oauth-token",
			skillShareDirs:    []skillShareDir{{rel: ".gemini/skills"}},
		}, nil
	default:
		return nil, fmt.Errorf("unsupported shallow provider %q (supported: %s)", provider, strings.Join(SupportedProviders(), ", "))
	}
}

// Claude shallow sessions on macOS must not expose the host login Keychain
// or preferences that select it through an absolute path. Other providers
// preserve their existing HOME layouts.
func claudeRealDirs() []string {
	if runtime.GOOS == "darwin" {
		return []string{".claude", "Library", "Library/Preferences"}
	}
	return []string{".claude"}
}

func claudeInnerSymlinkRoots() []string {
	if runtime.GOOS == "darwin" {
		return []string{".claude", "Library", "Library/Preferences"}
	}
	return []string{".claude"}
}

// PrimaryCredentialRel returns the HOME-relative path of a provider's primary
// credential file inside a shallow profile (e.g. ".codex/auth.json"), so other
// packages can locate the credential a shallow runtime actually serves without
// re-deriving the layout.
func PrimaryCredentialRel(provider string) (string, error) {
	layout, err := layoutFor(provider)
	if err != nil {
		return "", err
	}
	return layout.primaryCredRel, nil
}

// topComponent returns the first path element of a slash- or OS-separated
// relpath (e.g. ".gemini/antigravity-cli/x" -> ".gemini").
func topComponent(rel string) string {
	rel = filepath.ToSlash(rel)
	return strings.SplitN(rel, "/", 2)[0]
}

// childUnder returns the first path component of rel strictly below dir
// (childUnder(".gemini", ".gemini/antigravity-cli/x") == "antigravity-cli"),
// or "" when rel is not under dir.
func childUnder(dir, rel string) string {
	dir = filepath.ToSlash(dir)
	rel = filepath.ToSlash(rel)
	prefix := dir + "/"
	if !strings.HasPrefix(rel, prefix) {
		return ""
	}
	return strings.SplitN(rel[len(prefix):], "/", 2)[0]
}

// SpawnEnv returns the environment overrides to set and the inherited variable
// names to scrub when running a command under a shallow profile of the given
// provider. This is the second half of the identity boundary: HOME is repointed
// at the shallow home, and any provider-specific "home" override a parent shell
// might have exported (which would otherwise pull the real identity back in) is
// either pinned to the shallow location or scrubbed.
//
// allowAgentView and disableAgentViewSet control the claude Agent View policy
// (issue #49): unless the user opts back in via --allow-agent-view
// (allowAgentView) or has already exported CLAUDE_CODE_DISABLE_AGENT_VIEW
// themselves (disableAgentViewSet), shallow claude sessions inject
// CLAUDE_CODE_DISABLE_AGENT_VIEW=1. Both flags are ignored for non-claude
// providers, which have no Agent View feature.
//
// SpawnEnv is a pure function so the env-isolation policy is unit-testable.
// providerHomeEnv lists every variable a supported provider CLI honors as an
// override of its config/credential directory. All of them are scrubbed from a
// shallow session's environment regardless of the session's own provider; the
// session's provider re-pins its own variable inside the shallow HOME.
var providerHomeEnv = []string{"CLAUDE_CONFIG_DIR", "CLAUDE_SECURESTORAGE_CONFIG_DIR", "CODEX_HOME", "GEMINI_HOME"}

func SpawnEnv(provider, home, name string, allowAgentView, disableAgentViewSet bool) (set map[string]string, scrub []string) {
	set = map[string]string{
		"HOME":            home,
		"SHALLOW_PROFILE": name,
	}
	// caam's own vault-locating variables are scrubbed for EVERY provider. A
	// spawned caam process inherits the parent environment wholesale, so an
	// inherited CAAM_HOME / XDG_DATA_HOME pointing at the real caam home would let
	// it resolve the REAL vault — the master store of every account's tokens —
	// even after the symlink farm is hardened (issue #41). With them scrubbed,
	// caam resolves its vault under the shallow HOME, where the caam data subtree
	// is deliberately withheld, so the spawned process sees no other identities.
	scrub = []string{"CAAM_HOME", "XDG_DATA_HOME"}
	// A setup token explicitly supplied to an outer Claude launch is ambient
	// in any nested shallow launch. Drop it for EVERY provider, so a Codex/agy
	// session cannot carry that launch's Claude identity into unrelated tools.
	// Only the CLI's validated per-launch input may reintroduce an OAuth token.
	scrub = append(scrub, "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR")
	// Every provider-home override is scrubbed for EVERY provider (issue #106).
	// A shallow session is itself a parent shell for whatever it spawns: a
	// claude shallow spawn launched from inside a codex shallow session would
	// otherwise inherit the outer CODEX_HOME, so nested tools (ccusage, a
	// nested `caam shallow-spawn`, codex itself) read the outer profile's
	// state. Likewise a stale CLAUDE_CONFIG_DIR from a parent shell would pin
	// auth.json outside the shallow HOME, re-sharing the user's real identity.
	// The provider's own home is re-pinned below via `set`, which is applied
	// after the scrub, so pinning always wins over scrubbing.
	scrub = append(scrub, providerHomeEnv...)
	switch NormalizeProvider(provider) {
	case "claude":
		// Agent View / background supervisor (issue #49): Claude Code's Agent
		// View feature runs a long-lived, cross-session background supervisor
		// daemon that is NOT bound to the shallow profile's HOME. On resume a
		// shallow claude session reconnects to an already-running supervisor
		// bound to a DIFFERENT identity (typically the VM's primary Claude auth),
		// bypassing shallow-spawn's per-identity isolation. caam cannot control
		// that daemon's lifecycle, so we disable Agent View by default to keep
		// shallow claude sessions foreground and honoring the per-identity
		// .claude/.credentials.json. Users can opt back in with --allow-agent-view
		// (allowAgentView) — accepting the auth-isolation caveat — and an existing
		// explicit CLAUDE_CODE_DISABLE_AGENT_VIEW (disableAgentViewSet) is never
		// overridden.
		if !allowAgentView && !disableAgentViewSet {
			set["CLAUDE_CODE_DISABLE_AGENT_VIEW"] = "1"
		}
	case "codex":
		// Pin CODEX_HOME inside the shallow HOME, overriding any inherited value
		// so a parent CODEX_HOME cannot leak the real ~/.codex/auth.json.
		set["CODEX_HOME"] = filepath.Join(home, ".codex")
	case "agy":
		// Pin GEMINI_HOME inside the shallow HOME so the antigravity token and
		// Google identity files resolve to the per-identity copies, overriding
		// any inherited GEMINI_HOME that could point back at the real ~/.gemini.
		set["GEMINI_HOME"] = filepath.Join(home, ".gemini")
	}
	return set, scrub
}

// Meta is the JSON sidecar persisted at ~/orch-homes/<name>/.caam-shallow.json.
type Meta struct {
	Name string `json:"name"`
	// Provider is the shallow layout this profile uses (claude, codex, agy).
	// Profiles created before this field existed have it empty; resolveProvider
	// ForHome recovers the provider for such legacy metadata (from the credential
	// label, else the claude default — issue #50) rather than readMeta rewriting
	// this field.
	Provider       string    `json:"provider,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	CredentialFrom string    `json:"credential_from,omitempty"`
	RealHome       string    `json:"real_home"`
	Version        int       `json:"version"`
	// HostKeychain is an explicit opt-in for Claude setup-token seats on macOS.
	// It never supplies a credential: every launch must provide its own token.
	HostKeychain bool `json:"host_keychain,omitempty"`
}

// Manager handles creation, listing, deletion, and inspection of shallow
// profiles. It is safe to construct cheaply and use across calls.
type Manager struct {
	baseDir  string // e.g. ~/orch-homes
	realHome string // e.g. /home/user
}

// NewManager creates a Manager rooted at baseDir, using realHome as the
// symlink target. If baseDir is empty, DefaultBaseDir() is used.
func NewManager(baseDir, realHome string) (*Manager, error) {
	if strings.TrimSpace(realHome) == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("resolve user home: %w", err)
		}
		realHome = h
	}
	if strings.TrimSpace(baseDir) == "" {
		baseDir = DefaultBaseDir(realHome)
	}
	abs, err := filepath.Abs(baseDir)
	if err != nil {
		return nil, fmt.Errorf("resolve base dir: %w", err)
	}
	rabs, err := filepath.Abs(realHome)
	if err != nil {
		return nil, fmt.Errorf("resolve real home: %w", err)
	}
	if abs == rabs {
		return nil, fmt.Errorf("shallow base dir cannot be the user's real home")
	}
	return &Manager{baseDir: abs, realHome: rabs}, nil
}

// DefaultBaseDir returns the default location for shallow profiles.
// Order of precedence:
//  1. $CAAM_SHALLOW_HOMES_DIR (full override)
//  2. $CAAM_HOME/shallow-homes (if CAAM_HOME is set)
//  3. <realHome>/orch-homes (matches the "homemade" convention from issue #16)
func DefaultBaseDir(realHome string) string {
	if v := strings.TrimSpace(os.Getenv("CAAM_SHALLOW_HOMES_DIR")); v != "" {
		return v
	}
	if v := strings.TrimSpace(os.Getenv("CAAM_HOME")); v != "" {
		return filepath.Join(v, "shallow-homes")
	}
	return filepath.Join(realHome, "orch-homes")
}

// BaseDir returns the directory that holds all shallow profiles for this manager.
func (m *Manager) BaseDir() string { return m.baseDir }

// RealHome returns the symlink target HOME used for passthroughs.
func (m *Manager) RealHome() string { return m.realHome }

// HomeFor returns the absolute path of the shallow HOME for the named profile.
func (m *Manager) HomeFor(name string) (string, error) {
	clean, err := validateProfileName(name)
	if err != nil {
		return "", err
	}
	return filepath.Join(m.baseDir, clean), nil
}

// CreateOptions controls how a shallow profile is provisioned.
type CreateOptions struct {
	// Provider selects the shallow layout (claude, codex, agy). Empty == claude
	// for backward compatibility.
	Provider string

	// HostKeychain shares the host macOS Keychain for a Claude setup-token seat.
	// The recorded choice requires an explicit token on every subsequent launch.
	HostKeychain bool

	// CredentialSource is a path to a file whose contents will be copied to the
	// provider's PRIMARY credential file (claude .claude/.credentials.json,
	// codex .codex/auth.json, agy .gemini/antigravity-cli/antigravity-oauth-token).
	// If empty, the credential file is created empty and the caller must populate
	// it (e.g., by signing in inside the shallow HOME).
	CredentialSource string

	// ExtraSources maps additional managed real-file destination relpaths (within
	// the shallow HOME) to source file paths. Used for multi-file providers — the
	// Claude settings.json or agy google_accounts.json / oauth_creds.json. agy
	// settings.json is configuration seeded from real HOME, never an extra
	// credential source. Each destination MUST be an allowed extra source in the
	// provider's realEntries set; each source is copied mode 0600 if it exists
	// and skipped if absent.
	ExtraSources map[string]string

	// SourceClaudeJSON is an optional path whose contents will be copied to
	// <home>/.claude.json (claude only). If empty, a minimal skeleton is written.
	SourceClaudeJSON string

	// CredentialFromLabel is recorded in the metadata file and surfaced by
	// `shallow-profile list`. It is purely descriptive (e.g. "vault:claude/alice").
	CredentialFromLabel string

	// Force overwrites an existing shallow profile of the same name.
	// Without this, Create returns an error if the directory already exists.
	Force bool

	// Captured once by Create so the credential and its cached provider proof
	// cannot come from different source generations during staging.
	claudeSeed *claudeCredentialSeed
}

// Create provisions a new shallow profile.
//
// Create is crash- and failure-safe with respect to an existing profile of the
// same name (--force): it builds the entire replacement in a staging directory
// FIRST and only swaps it into place once it is fully built. A failure at any
// step (bad --from-claude-json, an unreadable real HOME, a source that vanished
// mid-run, …) therefore leaves the pre-existing profile completely intact — the
// live per-identity OAuth token is never destroyed before its replacement
// exists (issue #42). It also refuses to touch anything that is, or contains,
// the user's real HOME (issue #38).
func (m *Manager) Create(name string, opts CreateOptions) (string, error) {
	layout, err := layoutFor(opts.Provider)
	if err != nil {
		return "", err
	}
	if opts.HostKeychain && layout.provider != "claude" {
		return "", fmt.Errorf("host-keychain mode requires a Claude shallow profile")
	}
	layout.hostKeychain = opts.HostKeychain

	clean, err := validateProfileName(name)
	if err != nil {
		return "", err
	}
	if strings.HasPrefix(clean, reservedDirPrefix) {
		return "", fmt.Errorf("invalid profile name %q: the %q prefix is reserved for caam's internal use", name, reservedDirPrefix)
	}
	home := filepath.Join(m.baseDir, clean)

	// Hard safety invariant: a shallow profile's home must live strictly inside
	// the shallow base dir and must never be (or contain) the user's real HOME.
	// This is checked BEFORE anything is created or removed so a misconfigured
	// --base / $CAAM_SHALLOW_HOMES_DIR (e.g. --base /home with profile "alice"
	// resolving to the real /home/alice) can never lead to destroying real data.
	if err := m.assertSafeProfileHome(home); err != nil {
		return "", err
	}

	exists := false
	if _, err := os.Lstat(home); err == nil {
		if !opts.Force {
			return "", fmt.Errorf("shallow profile %q already exists at %s (use --force to overwrite)", name, home)
		}
		// --force only overwrites something that actually looks like a shallow
		// profile (has the metadata sidecar). This stops a stray --base that
		// happens to collide with an unrelated real directory from being wiped.
		if err := assertLooksLikeShallowProfile(home); err != nil {
			return "", err
		}
		exists = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("stat profile dir: %w", err)
	}
	if layout.provider == "claude" {
		opts.claudeSeed, err = captureClaudeCredentialSeed(opts.CredentialSource)
		if err != nil {
			return "", fmt.Errorf("capture Claude source identity: %w", err)
		}
	}

	// Ensure the base dir exists so the staging dir and the final rename happen
	// on the same filesystem (rename is only atomic within one filesystem).
	if err := os.MkdirAll(m.baseDir, 0o700); err != nil {
		return "", fmt.Errorf("create base dir: %w", err)
	}

	// Build the whole profile in a staging dir first; nothing destructive has
	// happened to an existing profile at this point.
	staging, err := os.MkdirTemp(m.baseDir, stagingDirPrefix+clean+"-")
	if err != nil {
		return "", fmt.Errorf("create staging dir: %w", err)
	}
	if err := m.buildProfile(staging, name, layout, opts); err != nil {
		_ = m.safeRemoveAll(staging)
		return "", err
	}
	if opts.claudeSeed != nil {
		if err := opts.claudeSeed.checkUnchanged(); err != nil {
			_ = m.safeRemoveAll(staging)
			return "", err
		}
	}

	// Swap the fully-built staging profile into place. Only here, and only after
	// the new profile is complete, is the previous profile removed.
	if err := m.swapIntoPlace(staging, home, clean, exists); err != nil {
		_ = m.safeRemoveAll(staging)
		return "", err
	}

	return home, nil
}

// buildProfile provisions a complete shallow profile into dir (typically a
// staging directory). It performs every fallible step — real dirs, the symlink
// farm, inner symlinks, the real credential/config files, and the metadata
// sidecar — so callers can build-then-swap without ever leaving a live profile
// in a half-rebuilt state.
func (m *Manager) buildProfile(dir, name string, layout *providerLayout, opts CreateOptions) error {
	// Create base directories with restrictive perms (auth tokens live here).
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create profile dir: %w", err)
	}
	for _, dirName := range layout.realDirs {
		if err := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(dirName)), 0o700); err != nil {
			return fmt.Errorf("create real dir %s: %w", dirName, err)
		}
	}

	// Lay down the symlink farm before writing real files. (Symlink creation
	// will skip names that conflict with the provider's realDirs/realEntries.)
	if err := m.populateSymlinks(dir, layout); err != nil {
		return fmt.Errorf("populate symlinks: %w", err)
	}

	// For each real-dir root, also lay down inner symlinks so that non-managed
	// subdirectories (e.g. .claude/projects, .codex/sessions, .gemini history)
	// pass through to the user's real HOME.
	for _, dirName := range layout.innerSymlinkRoots {
		if err := m.populateInnerSymlinks(dir, dirName, layout); err != nil {
			return fmt.Errorf("populate %s symlinks: %w", dirName, err)
		}
	}

	// Write the provider's real (private) files.
	if err := m.writeRealFiles(dir, layout, opts); err != nil {
		return err
	}

	// Persist metadata sidecar.
	meta := Meta{
		Name:           name,
		Provider:       layout.provider,
		CreatedAt:      time.Now().UTC(),
		CredentialFrom: opts.CredentialFromLabel,
		RealHome:       m.realHome,
		Version:        1,
		HostKeychain:   opts.HostKeychain,
	}
	if err := writeMeta(dir, &meta); err != nil {
		return fmt.Errorf("write metadata: %w", err)
	}
	return nil
}

// swapIntoPlace atomically installs a freshly-built staging profile at home.
//
// When no previous profile exists, it is a single rename. When --force is
// replacing an existing profile, the old profile is first moved aside to a
// backup, the new one is renamed into place, and only THEN is the backup
// removed; if the final rename fails, the backup is restored so the user is
// never left without their original profile (issue #42). The symlink farm
// survives the moves because its targets are absolute real-HOME paths.
func (m *Manager) swapIntoPlace(staging, home, clean string, exists bool) error {
	if !exists {
		if err := os.Rename(staging, home); err != nil {
			return fmt.Errorf("activate new profile: %w", err)
		}
		return nil
	}

	// Reserve a unique backup path, then free the name so we can rename the old
	// profile onto it. (Renaming a directory onto an *existing* directory is not
	// portable — some filesystems reject it even when the target is empty — so
	// we rename onto a fresh, non-existent name instead.)
	backup, err := os.MkdirTemp(m.baseDir, backupDirPrefix+clean+"-")
	if err != nil {
		return fmt.Errorf("create backup dir: %w", err)
	}
	if err := os.Remove(backup); err != nil {
		return fmt.Errorf("prepare backup slot: %w", err)
	}
	if err := os.Rename(home, backup); err != nil {
		return fmt.Errorf("move existing profile aside: %w", err)
	}

	if err := os.Rename(staging, home); err != nil {
		// Roll back: restore the original profile so nothing is lost.
		if rbErr := os.Rename(backup, home); rbErr != nil {
			return fmt.Errorf("activate rebuilt profile: %w (original profile preserved at %s; restore failed: %v)", err, backup, rbErr)
		}
		return fmt.Errorf("activate rebuilt profile: %w (original profile restored)", err)
	}

	// New profile is live; the old one can go. A failure here is non-fatal —
	// the new profile is already in place — so leave the backup rather than
	// error out on a successful create.
	_ = m.safeRemoveAll(backup)
	return nil
}

// writeRealFiles writes a provider's managed real (non-symlinked) files into the
// shallow HOME: the principal credential file plus any provider-specific extras
// (Claude's lock + .claude.json, Codex's file-store config.toml, agy's optional
// Google identity files). These paths are all in the provider's realEntries set
// so the symlink farm leaves them real and private.
func (m *Manager) writeRealFiles(home string, layout *providerLayout, opts CreateOptions) error {
	// Principal credential file (every provider has exactly one).
	primary := filepath.Join(home, filepath.FromSlash(layout.primaryCredRel))
	if opts.claudeSeed != nil {
		if err := writeFileAtomic(primary, opts.claudeSeed.credentials, 0o600); err != nil {
			return fmt.Errorf("write captured Claude credentials: %w", err)
		}
	} else if opts.CredentialSource != "" {
		if err := copyFileMode(opts.CredentialSource, primary, 0o600); err != nil {
			return fmt.Errorf("copy credentials: %w", err)
		}
	} else {
		// Empty placeholder so the file exists with tight perms; the tool will
		// overwrite it on first login inside the shallow HOME.
		if err := writeFileAtomic(primary, []byte(""), 0o600); err != nil {
			return fmt.Errorf("write empty credentials: %w", err)
		}
	}

	switch layout.provider {
	case "claude":
		// Per-identity flock target so two concurrent Claude sessions don't
		// serialize on a shared lock.
		lockPath := filepath.Join(home, ".claude", ".credentials.lock")
		if err := writeFileAtomic(lockPath, []byte(""), 0o600); err != nil {
			return fmt.Errorf("create credentials lock: %w", err)
		}
		if err := m.writeClaudeSettings(home, opts); err != nil {
			return err
		}
		if err := m.writeClaudeJSON(home, opts); err != nil {
			return err
		}
		if err := m.ensureClaudeOnboarding(home, opts); err != nil {
			return err
		}
		if err := writeClaudeSeedIdentity(home, opts); err != nil {
			return err
		}
	case "codex":
		// Preserve host MCP server definitions while isolating their logins.
		if err := m.writeCodexConfig(home); err != nil {
			return err
		}
	case "agy":
		if err := m.writeExtraSources(home, layout, opts); err != nil {
			return err
		}
		if err := m.writeAgySettings(home); err != nil {
			return err
		}
	}
	return nil
}

// writeClaudeJSON writes <home>/.claude.json. An explicit source (a vault
// snapshot or --from-claude-json) supplies preferences and session state;
// writeClaudeSeedIdentity separately binds its account label to the captured
// credentials. Otherwise the user's real ~/.claude.json
// is used as the seed (automatic onboarding: preferences, theme, project
// approvals) with the account-bound keys stripped, so the new profile never
// reports the real HOME's identity or usage as its own (issue #92; policy in
// claude_config.go). With no real file either, a minimal skeleton is written.
// (Claude rewrites this file in place at runtime.)
func (m *Manager) writeClaudeJSON(home string, opts CreateOptions) error {
	claudeJSONPath := filepath.Join(home, ".claude.json")
	if opts.SourceClaudeJSON != "" {
		if err := copyFileMode(opts.SourceClaudeJSON, claudeJSONPath, 0o600); err != nil {
			return fmt.Errorf("copy .claude.json: %w", err)
		}
		return nil
	}
	_, realClaudeJSON := claudesettings.SharedPaths(m.realHome)
	if _, err := os.Stat(realClaudeJSON); err == nil {
		seed, serr := seedClaudeJSONFromRealHome(realClaudeJSON)
		if serr != nil {
			return fmt.Errorf("seed .claude.json from real HOME: %w", serr)
		}
		if werr := writeFileAtomic(claudeJSONPath, seed, 0o600); werr != nil {
			return fmt.Errorf("seed .claude.json from real HOME: %w", werr)
		}
		return nil
	}
	if err := writeFileAtomic(claudeJSONPath, []byte("{}\n"), 0o600); err != nil {
		return fmt.Errorf("write skeleton .claude.json: %w", err)
	}
	return nil
}

// ensureClaudeOnboarding merges the minimum non-secret readiness marker
// ({"hasCompletedOnboarding": true}) into <home>/.claude.json when — and only
// when — the profile was seeded from real credentials but its staged state
// lacks the marker. Without it an authenticated shallow profile passes
// `claude auth status` and headless `claude --print` calls yet still drags the
// interactive TUI through first-run theme setup and a redundant OAuth flow
// (issue #80). Workspace trust is a separate, project-specific prompt and is
// deliberately NOT seeded here.
//
// Deliberately conservative:
//   - No credential source (an intentionally empty profile) → untouched, so
//     the normal first-run login flow is preserved.
//   - A staged credential file that is empty, or not a JSON object with
//     content → untouched (nothing shows the source is authenticated).
//   - A staged .claude.json that is not a JSON object, or that already
//     carries hasCompletedOnboarding (true OR false) → untouched; the seed
//     source's own onboarding state is preserved verbatim, never overwritten.
//
// The merge adds only this one key on top of the staged state — every
// version-specific source field survives — and the result is written
// atomically with mode 0600. Sources are never modified: this runs against
// the staging copy inside the shallow HOME.
func (m *Manager) ensureClaudeOnboarding(home string, opts CreateOptions) error {
	if opts.CredentialSource == "" {
		return nil
	}
	credPath := filepath.Join(home, ".claude", ".credentials.json")
	cred, err := os.ReadFile(credPath)
	if err != nil || strings.TrimSpace(string(cred)) == "" {
		return nil
	}
	var credObj map[string]json.RawMessage
	if json.Unmarshal(cred, &credObj) != nil || len(credObj) == 0 {
		return nil
	}

	claudeJSONPath := filepath.Join(home, ".claude.json")
	raw, err := os.ReadFile(claudeJSONPath)
	if err != nil {
		return nil
	}
	var state map[string]json.RawMessage
	if json.Unmarshal(raw, &state) != nil || state == nil {
		// Not a JSON object (or JSON null) — leave whatever the seed source
		// provided alone rather than clobbering it with a rewrite.
		if strings.TrimSpace(string(raw)) != "null" {
			return nil
		}
		state = map[string]json.RawMessage{}
	}
	if _, ok := state["hasCompletedOnboarding"]; ok {
		return nil
	}
	state["hasCompletedOnboarding"] = json.RawMessage("true")
	merged, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("merge onboarding state into .claude.json: %w", err)
	}
	merged = append(merged, '\n')
	if err := writeFileAtomic(claudeJSONPath, merged, 0o600); err != nil {
		return fmt.Errorf("write onboarded .claude.json: %w", err)
	}
	return nil
}

// writeCodexConfig provisions <home>/.codex/config.toml for a shallow codex
// profile. It carries the user's real ~/.codex/config.toml over verbatim (so
// MCP server sections and every other user setting survive) and then enforces
// file-based credential storage on top of it. The real config.toml is NOT
// symlinked (it is a managed realEntry, so a spawned session writing to it can't
// mutate the user's real one); seeding a copy is what preserves the content
// (issue #46).
//
// If the host config is absent, only the credential-store settings are needed.
func (m *Manager) writeCodexConfig(home string) error {
	shallowCodex := filepath.Join(home, ".codex")
	shallowConfig := filepath.Join(shallowCodex, "config.toml")

	// Only seed when we have not already written a shallow config (we never
	// clobber an existing one) and the real config exists.
	if _, err := os.Stat(shallowConfig); errors.Is(err, os.ErrNotExist) {
		realConfig := filepath.Join(m.realHome, ".codex", "config.toml")
		if _, rerr := os.Stat(realConfig); rerr == nil {
			if cerr := copyFileMode(realConfig, shallowConfig, 0o600); cerr != nil {
				return fmt.Errorf("seed .codex/config.toml from real HOME: %w", cerr)
			}
		} else if !errors.Is(rerr, os.ErrNotExist) {
			return fmt.Errorf("stat real codex config: %w", rerr)
		}
	} else if err != nil {
		return fmt.Errorf("stat shallow codex config: %w", err)
	}

	if err := prepareCodexCredentialStores(shallowCodex, false); err != nil {
		return fmt.Errorf("configure codex credential stores: %w", err)
	}
	return nil
}

// writeAgySettings seeds machine configuration independently of account identity.
// Legacy vault profiles may contain settings.json snapshots, but permissions,
// trusted workspaces and model preferences must come from the current real HOME.
// Keep a private copy so an agy session cannot modify the host's configuration.
func (m *Manager) writeAgySettings(home string) error {
	rel := filepath.Join(".gemini", "antigravity-cli", "settings.json")
	src := filepath.Join(m.realHome, rel)
	info, err := os.Stat(src)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat real Antigravity settings: %w", err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("real Antigravity settings must be a regular file")
	}
	if err := copyFileMode(src, filepath.Join(home, rel), 0o600); err != nil {
		return fmt.Errorf("seed Antigravity settings from real HOME: %w", err)
	}
	return nil
}

// writeExtraSources copies opts.ExtraSources into the shallow HOME. Each
// destination MUST be one of the provider's managed realEntries — this is a
// hard security guard so a caller can never coax Create into writing outside the
// managed real-file set (which could clobber a symlinked passthrough or escape
// the shallow HOME). Missing sources are skipped (the files are optional).
func (m *Manager) writeExtraSources(home string, layout *providerLayout, opts CreateOptions) error {
	allowed := map[string]bool{}
	for _, e := range layout.realEntries {
		allowed[filepath.ToSlash(e)] = true
	}
	dests := make([]string, 0, len(opts.ExtraSources))
	for d := range opts.ExtraSources {
		dests = append(dests, d)
	}
	sort.Strings(dests) // deterministic order
	for _, destRel := range dests {
		rel := filepath.ToSlash(destRel)
		if layout.provider == "agy" && rel == ".gemini/antigravity-cli/settings.json" {
			return fmt.Errorf("Antigravity settings are machine configuration, not an extra credential source")
		}
		if !allowed[rel] {
			return fmt.Errorf("refusing to write unmanaged shallow file %q (not in the %s real-file set)", destRel, layout.provider)
		}
		src := opts.ExtraSources[destRel]
		if src == "" {
			continue
		}
		if _, err := os.Stat(src); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return fmt.Errorf("stat extra source %s: %w", src, err)
		}
		if err := copyFileMode(src, filepath.Join(home, filepath.FromSlash(rel)), 0o600); err != nil {
			return fmt.Errorf("copy %s: %w", destRel, err)
		}
	}
	return nil
}

// allProviderReservedTops returns the set of top-level HOME components reserved
// by EVERY registered provider layout — its real dirs and its managed real
// files. A provider's auth root must never be symlinked into ANY profile, not
// just the one that owns it: otherwise a claude profile happily symlinks
// .codex -> ~/.codex and .gemini -> ~/.gemini straight back to the user's real
// Codex / Antigravity credentials, collapsing exactly the accounts the feature
// keeps apart (issue #40). The owning provider still MkdirAlls its own tops as
// real dirs and writes its managed files; for every OTHER provider the top is
// simply withheld from the farm, so the wrong harness fails closed ("not signed
// in") instead of silently using the real account.
func allProviderReservedTops() map[string]bool {
	tops := map[string]bool{}
	for _, p := range SupportedProviders() {
		layout, err := layoutFor(p)
		if err != nil {
			continue
		}
		for _, d := range layout.realDirs {
			top := topComponent(d)
			// Library is an OS-shared top, not a provider data dir. #130 makes it
			// a private directory only for macOS Claude, and claude's own layout
			// already keeps it out of a claude profile's farm. Withholding it
			// across providers would also strip the host ~/Library passthrough
			// that codex and agy profiles have always had.
			if top == "Library" {
				continue
			}
			tops[top] = true
		}
		for _, e := range layout.realEntries {
			tops[topComponent(e)] = true
		}
	}
	return tops
}

// caamOwnedRoots returns absolute, cleaned paths of caam's own state roots that
// must NEVER be reachable from inside a shallow profile — chiefly the credential
// vault's data dir, the master store of EVERY stored account's tokens. If any of
// these were symlinked into a profile, an agent pinned to identity A could read
// and exfiltrate identities B and C through its own HOME (issue #41).
//
// The default vault lives at <realHome>/.local/share/caam/vault; we withhold the
// whole <...>/caam data dir so the entire caam subtree — not just the vault — is
// unreachable. The CAAM_HOME / XDG_DATA_HOME candidates mirror the precedence in
// authfile.DefaultVaultPath so the relocated-vault variants are covered too.
// Callers compare these both lexically and symlink-resolved (see mirrorEntry) so
// a symlinked HOME component cannot hide the nesting.
func (m *Manager) caamOwnedRoots() []string {
	seen := map[string]bool{}
	var roots []string
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		p = filepath.Clean(p)
		if !seen[p] {
			seen[p] = true
			roots = append(roots, p)
		}
	}
	// Default location, rooted at THIS manager's real HOME (which is what the
	// farm mirrors) rather than os.UserHomeDir.
	add(filepath.Join(m.realHome, ".local", "share", "caam"))
	// Relocated-vault variants. We withhold ALL candidate caam roots regardless
	// of precedence: whichever one actually holds the vault must be hidden, and
	// over-withholding an empty caam dir is harmless.
	if caamHome := strings.TrimSpace(os.Getenv("CAAM_HOME")); caamHome != "" {
		add(caamHome)
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); xdg != "" {
		add(filepath.Join(xdg, "caam"))
	}
	return roots
}

// rootRel classifies how a real-HOME path relates to caam's own state roots.
type rootRel int

const (
	rootUnrelated rootRel = iota // symlink wholesale (the normal passthrough)
	rootEquals                   // path IS a caam root — withhold entirely
	rootContains                 // path CONTAINS a caam root — carve it out
)

// classifyAgainstRoots reports how srcAbs relates to the caam-owned roots,
// comparing both lexically and with symlinks resolved (a symlinked HOME
// component must not hide the nesting — e.g. ~/.local -> /data/local while the
// vault sits at /data/local/share/caam).
func classifyAgainstRoots(srcAbs string, caamRoots []string) rootRel {
	srcVariants := []string{filepath.Clean(srcAbs), canonical(srcAbs)}
	rel := rootUnrelated
	for _, root := range caamRoots {
		for _, r := range []string{root, canonical(root)} {
			for _, s := range srcVariants {
				if s == r {
					return rootEquals // strongest verdict
				}
				if isEqualOrAncestor(s, r) {
					// s is a strict ancestor of a caam root: it must be carved.
					rel = rootContains
				}
			}
		}
	}
	return rel
}

// mirrorEntry places the real-HOME entry srcAbs into the profile at dstAbs.
// Normally this is a single wholesale symlink (the "everything else is
// symlinked" design). But a wholesale symlink of a directory that is, or
// contains, one of caam's own state roots would expose the credential vault
// through the profile HOME (issue #41), so:
//   - if srcAbs IS a caam-owned root, it is withheld entirely (no symlink);
//   - if srcAbs merely CONTAINS a caam-owned root, srcAbs is recreated as a real
//     directory and its children are mirrored one level deeper, carving out the
//     caam subtree while every sibling (e.g. ~/.local/bin, ~/.local/share/<app>)
//     still passes through as a symlink.
func (m *Manager) mirrorEntry(srcAbs, dstAbs string, caamRoots []string) error {
	switch classifyAgainstRoots(srcAbs, caamRoots) {
	case rootEquals:
		return nil // withhold caam-owned root entirely
	case rootContains:
		return m.mirrorInto(srcAbs, dstAbs, caamRoots)
	default:
		return atomicSymlink(srcAbs, dstAbs)
	}
}

// mirrorInto recreates srcDir as a real directory at dstDir and mirrors each of
// its children via mirrorEntry. Recursion is bounded: it only runs for a dir
// that strictly contains a caam root, and each step descends one level toward
// the finite set of roots, bottoming out at rootEquals (withheld) or
// rootUnrelated (symlinked).
func (m *Manager) mirrorInto(srcDir, dstDir string, caamRoots []string) error {
	if err := os.MkdirAll(dstDir, 0o700); err != nil {
		return fmt.Errorf("create carve-out dir %s: %w", dstDir, err)
	}
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return fmt.Errorf("read %s: %w", srcDir, err)
	}
	for _, e := range entries {
		childSrc := filepath.Join(srcDir, e.Name())
		childDst := filepath.Join(dstDir, e.Name())
		if _, err := os.Lstat(childSrc); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue // vanished mid-iteration
			}
			return fmt.Errorf("stat %s: %w", childSrc, err)
		}
		if err := m.mirrorEntry(childSrc, childDst, caamRoots); err != nil {
			return err
		}
	}
	return nil
}

// populateSymlinks reads top-level entries in realHome and creates a symlink
// in home for each, skipping names that collide with the provider's
// realEntries/realDirs and names in alwaysSkip. Two security narrowings apply:
// every provider's auth root is withheld (not just the active one — issue #40),
// and caam's own vault/data roots are carved out of the farm (issue #41).
func (m *Manager) populateSymlinks(home string, layout *providerLayout) error {
	entries, err := os.ReadDir(m.realHome)
	if err != nil {
		return fmt.Errorf("read real home %s: %w", m.realHome, err)
	}

	skip := map[string]bool{}
	for _, p := range layout.realEntries {
		// Only the top-level component matters here (nested files live under
		// directories that are already in realDirs).
		skip[topComponent(p)] = true
	}
	for _, d := range layout.realDirs {
		skip[topComponent(d)] = true
	}
	// Withhold EVERY provider's auth roots, not just the active one, so a claude
	// profile never symlinks .codex/.gemini back to the real identity (issue #40).
	for t := range allProviderReservedTops() {
		skip[t] = true
	}
	for k := range alwaysSkip {
		skip[k] = true
	}

	// Skip the shallow base dir itself if it's nested under realHome
	// (e.g. ~/orch-homes when realHome is ~).
	if rel, err := filepath.Rel(m.realHome, m.baseDir); err == nil && !strings.HasPrefix(rel, "..") {
		top := strings.SplitN(rel, string(os.PathSeparator), 2)[0]
		if top != "" && top != "." {
			skip[top] = true
		}
	}

	caamRoots := m.caamOwnedRoots()

	for _, e := range entries {
		name := e.Name()
		if skip[name] || (runtime.GOOS == "windows" && isWindowsReservedName(name)) {
			continue
		}
		src := filepath.Join(m.realHome, name)
		dst := filepath.Join(home, name)
		// If the source has vanished mid-iteration, skip silently.
		if _, err := os.Lstat(src); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return fmt.Errorf("stat source %s: %w", src, err)
		}
		// Normally a wholesale symlink; mirrorEntry carves out caam's own state
		// roots so the profile cannot read the master vault through its HOME.
		if err := m.mirrorEntry(src, dst, caamRoots); err != nil {
			return fmt.Errorf("mirror %s -> %s: %w", dst, src, err)
		}
	}
	return nil
}

// isWindowsReservedName reports whether name is a reserved Windows DOS device
// name (CON, PRN, AUX, NUL, COM1..COM9, LPT1..LPT9, optionally with an
// extension). Such entries can appear in %USERPROFILE% from POSIX tools, but
// Win32 file APIs map them to device objects and fail when symlinking/removing.
func isWindowsReservedName(name string) bool {
	stem := strings.TrimRight(name, ". ")
	if dot := strings.IndexByte(stem, '.'); dot >= 0 {
		stem = stem[:dot]
	}
	switch strings.ToUpper(stem) {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return true
	default:
		return false
	}
}

// populateInnerSymlinks creates per-entry symlinks inside a real directory
// (e.g. inside .claude/ or .gemini/) for everything that exists in the
// corresponding real HOME directory and is neither a managed realEntry nor a
// nested realDir (those stay real/private).
//
// Smart fallback: if the source ~/<dirName> doesn't exist, this is a no-op.
func (m *Manager) populateInnerSymlinks(home, dirName string, layout *providerLayout) error {
	srcDir := filepath.Join(m.realHome, filepath.FromSlash(dirName))
	dstDir := filepath.Join(home, filepath.FromSlash(dirName))

	if _, err := os.Stat(srcDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil // smart fallback: no source, no symlinks needed
		}
		return fmt.Errorf("stat %s: %w", srcDir, err)
	}
	if layout.provider == "claude" && !layout.hostKeychain && dirName == "Library/Preferences" {
		if err := m.validateClaudeLibrarySource(srcDir); err != nil {
			return err
		}
	}

	skip := map[string]bool{}
	for _, p := range layout.realEntries {
		if c := childUnder(dirName, p); c != "" {
			skip[c] = true
		}
	}
	// The default Claude policy withholds the host login Keychain. A recorded
	// setup-token seat may share it for gh, git, and its credential launcher.
	if runtime.GOOS == "darwin" && layout.provider == "claude" && !layout.hostKeychain && dirName == "Library" {
		skip["Keychains"] = true
	}
	// Never symlink a nested realDir (e.g. .gemini/antigravity-cli inside
	// .gemini) — it must stay a real, private directory.
	for _, d := range layout.realDirs {
		if c := childUnder(dirName, d); c != "" {
			skip[c] = true
		}
	}

	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return fmt.Errorf("read %s: %w", srcDir, err)
	}
	for _, e := range entries {
		name := e.Name()
		if skip[name] || (runtime.GOOS == "windows" && isWindowsReservedName(name)) {
			continue
		}
		// Reserve these names regardless of case: the shallow home can
		// reside on a case-insensitive volume.
		if layout.provider == "codex" && dirName == ".codex" {
			if strings.EqualFold(name, codexMCPCredentialsFile) || codexconfig.IsSQLiteStateFile(name) ||
				codexconfig.IsSQLiteMigrationDir(name) || slices.Contains(codexPrivateDirs, strings.ToLower(name)) {
				continue
			}
		}
		// Only macOS Claude layouts populate this private directory. A
		// security preference can name the host Keychain by absolute path,
		// bypassing the absence of Library/Keychains (issue #138).
		if layout.provider == "claude" && !layout.hostKeychain && dirName == "Library/Preferences" &&
			strings.EqualFold(name, "com.apple.security.plist") {
			continue
		}
		src := filepath.Join(srcDir, name)
		dst := filepath.Join(dstDir, name)
		// An existing local directory or file belongs to the profile.
		// Never replace it or follow it during a Library repair.
		if layout.provider == "claude" && (dirName == "Library" || dirName == "Library/Preferences") {
			if _, err := os.Lstat(dst); err == nil {
				continue
			} else if !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("inspect private Library entry %s: %w", dst, err)
			}
			// Keep the existing Library-level alias guard. Ordinary
			// preference entries, including temporarily dangling app links,
			// retain their existing passthrough behavior.
			if dirName == "Library" && !layout.hostKeychain {
				if err := m.validateClaudeLibrarySource(src); err != nil {
					return err
				}
			}
		}
		if err := atomicSymlink(src, dst); err != nil {
			return fmt.Errorf("symlink %s -> %s: %w", dst, src, err)
		}
	}
	return nil
}

// validateClaudeLibrarySource applies the same admission policy to initial
// creation, later backfill, and staged legacy migration. A link that cannot be
// resolved must not enter the private Library as an unverified future alias.
func (m *Manager) validateClaudeLibrarySource(src string) error {
	resolved, err := filepath.EvalSymlinks(src)
	if err != nil {
		return fmt.Errorf("resolve host Library entry %q: %w", filepath.Base(src), err)
	}
	hostKeychains := canonical(filepath.Join(m.realHome, "Library", "Keychains"))
	if isEqualOrAncestor(hostKeychains, resolved) {
		return fmt.Errorf("host Library entry %q aliases Keychains", filepath.Base(src))
	}
	return nil
}

// claudeKeychainHome returns the validated profile home, or an empty path when
// the macOS Claude Keychain policy does not apply.
func (m *Manager) claudeKeychainHome(name string) (string, error) {
	if runtime.GOOS != "darwin" {
		return "", nil
	}
	home, err := m.HomeFor(name)
	if err != nil {
		return "", err
	}
	if err := m.assertSafeProfileHome(home); err != nil {
		return "", err
	}
	if err := assertLooksLikeShallowProfile(home); err != nil {
		return "", err
	}
	provider, err := m.ResolveProvider(name)
	if err != nil {
		return "", err
	}
	if NormalizeProvider(provider) != "claude" {
		return "", nil
	}
	return home, nil
}

// ValidateClaudeKeychainBoundary checks an existing macOS Claude profile without
// repairing it or adding links. Environment exporters must use this before
// printing a HOME that another process could otherwise launch unsafely.
func (m *Manager) ValidateClaudeKeychainBoundary(name string) error {
	policy, err := m.CaptureHostKeychainPolicy(name)
	if err != nil {
		return err
	}
	return policy.Validate()
}

// HostKeychainPolicy holds one launch's immutable choice. Library preparation
// and validation use this captured choice, never a later reread that could
// promote an ordinary launch to host access without its setup-token check.
type HostKeychainPolicy struct {
	manager *Manager
	name    string
	enabled bool
	check   func() error
}

func (p *HostKeychainPolicy) Enabled() bool { return p.enabled }
func (p *HostKeychainPolicy) Check() error  { return p.check() }

// Validate inspects the captured policy's Library boundary without changes.
func (p *HostKeychainPolicy) Validate() error {
	if err := p.Check(); err != nil {
		return err
	}
	home, err := p.manager.claudeKeychainHome(p.name)
	if err != nil {
		return err
	}
	if home != "" {
		if p.enabled {
			err = p.manager.validateHostKeychainLibrary(home)
		} else {
			err = p.manager.validateClaudeLibrary(home)
		}
		if err != nil {
			return err
		}
	}
	return p.Check()
}

// CaptureHostKeychainPolicy grants the exception only from a valid, private
// profile sidecar. Legacy or unreadable metadata retains the default policy.
// Callers must require an explicit setup token before preparing or exporting a
// host-keychain HOME, and recheck this captured choice immediately before use.
func (m *Manager) CaptureHostKeychainPolicy(name string) (*HostKeychainPolicy, error) {
	prof, err := m.Get(name)
	if err != nil {
		return nil, err
	}
	policy := &HostKeychainPolicy{manager: m, name: name}
	if prof.Meta == nil || !prof.Meta.HostKeychain {
		info, err := os.Stat(prof.Path)
		if err != nil {
			return nil, err
		}
		_, checkFile, captureErr := authfile.CaptureIsolatedFile(filepath.Join(prof.Path, ProfileMetaFilename), 1<<20)
		policy.check = func() error {
			current, err := os.Stat(prof.Path)
			if err != nil || !os.SameFile(info, current) {
				return fmt.Errorf("shallow profile directory changed; retry")
			}
			// Preserve legacy inference for missing, invalid or linked sidecars.
			// None can grant host access. Guard exact readable generations too.
			if captureErr == nil {
				if err := checkFile(); err != nil {
					return fmt.Errorf("shallow host-keychain policy changed; retry")
				}
			}
			currentProfile, err := m.Get(name)
			if err != nil || currentProfile.Meta != nil && currentProfile.Meta.HostKeychain {
				return fmt.Errorf("shallow host-keychain policy changed; retry")
			}
			return nil
		}
		if err := policy.Check(); err != nil {
			return nil, err
		}
		return policy, nil
	}
	captured, err := m.captureHostKeychainMeta(name)
	if err != nil {
		return nil, err
	}
	if !captured.meta.HostKeychain {
		return nil, fmt.Errorf("shallow host-keychain policy changed; retry the launch")
	}
	policy.enabled, policy.check = true, captured.check
	return policy, nil
}

// SetHostKeychain records a deliberate choice for an existing Claude profile.
// It changes only the sidecar, preserves unknown metadata, and never edits the
// host Keychain or existing profile resources. Disabling the exception restores
// the ordinary layout checks; it does not delete previously shared paths.
func (m *Manager) SetHostKeychain(name string, enabled bool) (*Meta, error) {
	captured, err := m.captureHostKeychainMeta(name)
	if err != nil {
		return nil, err
	}
	meta := captured.meta
	if meta.HostKeychain == enabled {
		return meta, captured.check()
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal(captured.data, &document); err != nil || document == nil {
		return nil, fmt.Errorf("invalid shallow profile metadata")
	}
	if enabled {
		document["host_keychain"] = json.RawMessage("true")
	} else {
		document["host_keychain"] = json.RawMessage("false")
	}
	updated, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return nil, err
	}
	home, _ := m.HomeFor(name)
	if err := saveHostKeychainPolicy(home, append(updated, '\n'), captured); err != nil {
		return nil, fmt.Errorf("save shallow host-keychain policy: %w", err)
	}
	meta.HostKeychain = enabled
	return meta, nil
}

type capturedHostKeychainMeta struct {
	data     []byte
	meta     *Meta
	homeInfo os.FileInfo
	check    func() error
}

func (m *Manager) captureHostKeychainMeta(name string) (*capturedHostKeychainMeta, error) {
	home, err := m.HomeFor(name)
	if err != nil {
		return nil, err
	}
	if err := m.assertSafeProfileHome(home); err != nil {
		return nil, err
	}
	info, err := os.Lstat(home)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("host-keychain policy requires a private shallow profile directory")
	}
	data, checkFile, err := authfile.CaptureIsolatedFile(filepath.Join(home, ProfileMetaFilename), 1<<20)
	if err != nil {
		return nil, fmt.Errorf("inspect shallow host-keychain policy: %w", err)
	}
	var meta Meta
	if json.Unmarshal(data, &meta) != nil || meta.Name != filepath.Base(home) || meta.RealHome == "" ||
		canonical(meta.RealHome) != canonical(m.realHome) {
		return nil, fmt.Errorf("host-keychain policy requires matching profile and real-home metadata")
	}
	provider, err := m.resolveProviderForHome(home, name)
	if err != nil || provider != "claude" {
		return nil, fmt.Errorf("host-keychain mode requires a Claude shallow profile")
	}
	check := func() error {
		current, err := os.Lstat(home)
		if err != nil || !current.IsDir() || !os.SameFile(info, current) {
			return fmt.Errorf("shallow host-keychain profile directory changed; retry")
		}
		if err := checkFile(); err != nil {
			return fmt.Errorf("shallow host-keychain policy changed; retry")
		}
		return nil
	}
	if err := check(); err != nil {
		return nil, err
	}
	return &capturedHostKeychainMeta{data: data, meta: &meta, homeInfo: info, check: check}, nil
}

// Pin writes to the captured directory, so a concurrent replacement of the
// profile's parent path cannot redirect temporary files into the real home.
func saveHostKeychainPolicy(home string, data []byte, captured *capturedHostKeychainMeta) error {
	directory, err := os.OpenRoot(home)
	if err != nil {
		return err
	}
	defer directory.Close()
	opened, err := directory.Stat(".")
	if err != nil || !os.SameFile(captured.homeInfo, opened) {
		return fmt.Errorf("shallow host-keychain profile directory changed; retry")
	}
	if err := captured.check(); err != nil {
		return err
	}
	name := ".caam-keychain-policy-" + rand.Text()
	temporary, err := directory.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer directory.Remove(name)
	defer temporary.Close()
	if _, err := temporary.Write(data); err != nil {
		return err
	}
	if err := temporary.Sync(); err != nil {
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := captured.check(); err != nil {
		return err
	}
	return directory.Rename(name, ProfileMetaFilename)
}

// CaptureHostKeychainTokenSettings rejects profile settings that would replace
// the caller's setup token or route it elsewhere. It reads no host credentials,
// executes no helper, and guards the selected documents through child startup.
func (m *Manager) CaptureHostKeychainTokenSettings(name string) (func() error, error) {
	if err := m.ValidateClaudeConfigBoundary(name); err != nil {
		return nil, err
	}
	home, err := m.HomeFor(name)
	if err != nil {
		return nil, err
	}
	var checks []func() error
	for _, relative := range []string{".claude/settings.json", ".claude.json", ".claude/.claude.json"} {
		path := filepath.Join(home, relative)
		data, check, err := authfile.CaptureIsolatedFile(path, authfile.CredentialFileSizeLimit("claude", path))
		if err != nil {
			return nil, err
		}
		if data != nil {
			if err := authfile.ValidateClaudeOAuthSettings(data); err != nil {
				return nil, fmt.Errorf("host-keychain setup token conflicts with %s: %w", relative, err)
			}
			var document struct {
				Env map[string]json.RawMessage `json:"env"`
			}
			if err := json.Unmarshal(data, &document); err != nil {
				return nil, fmt.Errorf("host-keychain %s must contain valid settings", relative)
			}
			for key, raw := range document.Env {
				switch strings.ToUpper(key) {
				case "CLAUDE_CODE_OAUTH_TOKEN":
					// Even an empty settings value can clear the admitted token.
					return nil, fmt.Errorf("host-keychain %s must not declare env.CLAUDE_CODE_OAUTH_TOKEN; supply the setup token only at launch", relative)
				case "CLAUDE_CODE_DISABLE_AGENT_VIEW":
					var value string
					if json.Unmarshal(raw, &value) != nil || value != "1" {
						return nil, fmt.Errorf("host-keychain %s must not enable Agent View; remove env.CLAUDE_CODE_DISABLE_AGENT_VIEW or set it to 1", relative)
					}
				}
			}
		}
		checks = append(checks, check)
	}
	return func() error {
		if err := m.ValidateClaudeConfigBoundary(name); err != nil {
			return err
		}
		for _, check := range checks {
			if err := check(); err != nil {
				return fmt.Errorf("host-keychain setup-token settings changed; retry")
			}
		}
		return nil
	}, nil
}

// validateHostKeychainLibrary permits the ordinary host resource paths for an
// explicitly selected seat, including the older whole-Library/Preferences
// links. Unrelated replacements and profile-owned keychains are left untouched.
func (m *Manager) validateHostKeychainLibrary(home string) error {
	for _, entry := range []struct {
		relative     string
		directory    bool
		allowPrivate bool
	}{
		{"Library", true, true},
		{"Library/Preferences", true, true},
		{"Library/Keychains", true, false},
		{"Library/Preferences/com.apple.security.plist", false, true},
	} {
		path := filepath.Join(home, entry.relative)
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect host-keychain %s: %w", entry.relative, err)
		}
		host := filepath.Join(m.realHome, entry.relative)
		if info.Mode()&os.ModeSymlink != 0 {
			actual, err := filepath.EvalSymlinks(path)
			expected, hostErr := filepath.EvalSymlinks(host)
			if err != nil || hostErr != nil || actual != expected {
				return fmt.Errorf("host-keychain %s must refer to the recorded real home", entry.relative)
			}
			info, err = os.Stat(path)
			if err != nil {
				return fmt.Errorf("inspect host-keychain %s: %w", entry.relative, err)
			}
		} else if !entry.allowPrivate {
			hostInfo, err := os.Stat(host)
			if err != nil || !os.SameFile(info, hostInfo) {
				return fmt.Errorf("host-keychain %s is profile-owned; it was left untouched", entry.relative)
			}
		}
		if (entry.directory && !info.IsDir()) || (!entry.directory && !info.Mode().IsRegular()) {
			return fmt.Errorf("unexpected host-keychain resource type at %s", entry.relative)
		}
	}
	return nil
}

func (m *Manager) prepareHostKeychainLibrary(home string, check func() error) error {
	if err := m.validateHostKeychainLibrary(home); err != nil {
		return err
	}
	if info, err := os.Lstat(filepath.Join(home, "Library")); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return check() // Already shared: never write through this host link.
	}
	directory, err := os.OpenRoot(home)
	if err != nil {
		return err
	}
	defer directory.Close()
	for _, relative := range []string{"Library", "Library/Preferences"} {
		if err := check(); err != nil {
			return err
		}
		if _, err := directory.Lstat(relative); errors.Is(err, os.ErrNotExist) {
			if err := directory.Mkdir(relative, 0o700); err != nil {
				return fmt.Errorf("prepare host-keychain %s: %w", relative, err)
			}
		} else if err != nil {
			return err
		}
	}
	links := []string{"Library/Keychains"}
	preferences, err := directory.Lstat("Library/Preferences")
	if err != nil {
		return err
	}
	if preferences.IsDir() {
		links = append(links, "Library/Preferences/com.apple.security.plist")
	}
	for _, relative := range links {
		if err := check(); err != nil {
			return err
		}
		host := filepath.Join(m.realHome, relative)
		if _, err := directory.Lstat(relative); err == nil {
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if _, err := os.Lstat(host); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		// Symlink creation cannot replace an independently installed resource.
		if err := directory.Symlink(host, relative); err != nil {
			return fmt.Errorf("share host-keychain %s: %w", relative, err)
		}
	}
	if err := m.validateHostKeychainLibrary(home); err != nil {
		return err
	}
	return check()
}

// validateClaudeKeychainPreferences deliberately does not parse or print the
// preference document. Both XML and binary plists may select the host's login
// Keychain by absolute path, independently of Library/Keychains. Existing
// preferences are left untouched; newly created profiles withhold this file.
func validateClaudeKeychainPreferences(home string) error {
	path := filepath.Join(home, "Library", "Preferences", "com.apple.security.plist")
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("unsafe shallow Library/Preferences/com.apple.security.plist can select the host Keychain; create a new Claude shallow profile with this CAAM version; existing preferences were left untouched")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect shallow Keychain preferences: %w", err)
	}
	return nil
}

// validateClaudeLibrary inspects only the current profile layout. A missing
// Library is safe and stays absent; unlinked host resources cannot affect a
// read-only environment export.
func (m *Manager) validateClaudeLibrary(home string) error {
	lib := filepath.Join(home, "Library")
	info, err := os.Lstat(lib)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect shallow Library: %w", err)
	}
	if err := validateClaudeKeychainPreferences(home); err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("unsafe shallow Library symlink; repair the legacy layout with `caam shallow-spawn %s -- true` using the same --base or CAAM_SHALLOW_HOMES_DIR override", filepath.Base(home))
	}
	if !info.IsDir() {
		return fmt.Errorf("unsafe shallow Library: expected directory, found %s", info.Mode())
	}
	if _, err := os.Lstat(filepath.Join(lib, "Keychains")); err == nil {
		return fmt.Errorf("unsafe shallow Library/Keychains exists; refusing Claude spawn")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect shallow Keychains: %w", err)
	}
	// Existing links may expose the host Keychain under another name.
	entries, err := os.ReadDir(lib)
	if err != nil {
		return fmt.Errorf("read shallow Library: %w", err)
	}
	for _, entry := range entries {
		if entry.Type()&os.ModeSymlink == 0 {
			continue
		}
		link := filepath.Join(lib, entry.Name())
		resolved, err := filepath.EvalSymlinks(link)
		if errors.Is(err, os.ErrNotExist) && m.missingClaudeLibraryPassthrough(link) {
			continue
		}
		if err != nil {
			return fmt.Errorf("cannot verify shallow Library link %q: %w", entry.Name(), err)
		}
		hostKeychains := canonical(filepath.Join(m.realHome, "Library", "Keychains"))
		if isEqualOrAncestor(hostKeychains, resolved) {
			return fmt.Errorf("unsafe Library entry %q resolves into the real Keychain", entry.Name())
		}
	}
	return nil
}

// macOS updates can remove an ordinary Library entry after CAAM mirrored it
// (#147). Only accept the literal host path written by populateInnerSymlinks.
// Lstat distinguishes an absent entry from a host alias with a missing target.
func (m *Manager) missingClaudeLibraryPassthrough(link string) bool {
	name := filepath.Base(link)
	if strings.EqualFold(name, "Keychains") || strings.EqualFold(name, "Preferences") {
		return false
	}
	hostLibrary := filepath.Join(m.realHome, "Library")
	hostEntry := filepath.Join(hostLibrary, name)
	target, err := os.Readlink(link)
	if err != nil || target != hostEntry {
		return false
	}
	parent, err := os.Lstat(hostLibrary)
	if err != nil || !parent.IsDir() {
		return false
	}
	_, err = os.Lstat(hostEntry)
	return errors.Is(err, os.ErrNotExist)
}

// RepairClaudeKeychainBoundary migrates pre-fix macOS Claude profiles before
// spawn. Never traverse a legacy Library symlink: prepare a private replacement
// first, then rename the original symlink aside without resolving its target.
// A suspicious existing Keychains entry fails closed rather than being deleted.
func (m *Manager) RepairClaudeKeychainBoundary(name string) error {
	policy, err := m.CaptureHostKeychainPolicy(name)
	if err != nil {
		return err
	}
	return policy.Prepare()
}

// Prepare repairs only the captured mode, after the caller has admitted any
// required setup token. A concurrent metadata edit cannot widen its access.
func (p *HostKeychainPolicy) Prepare() error {
	if err := p.Check(); err != nil {
		return err
	}
	m := p.manager
	home, err := m.claudeKeychainHome(p.name)
	if err != nil {
		return err
	}
	if home == "" {
		return p.Check()
	}
	if p.enabled {
		return m.prepareHostKeychainLibrary(home, p.Check)
	}
	// Refuse the absolute-path bypass before changing a legacy Library
	// symlink or backfilling resources. Never edit the host's preferences.
	if err := validateClaudeKeychainPreferences(home); err != nil {
		return err
	}
	lib := filepath.Join(home, "Library")
	info, err := os.Lstat(lib)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if err := os.Mkdir(lib, 0o700); err != nil {
			return fmt.Errorf("create private Library: %w", err)
		}
	case err != nil:
		return fmt.Errorf("inspect shallow Library: %w", err)
	case info.Mode()&os.ModeSymlink != 0:
		// A legacy symlink is moved, never followed. Preserve it as a
		// recoverable backup and never touch anything under its target.
		backup := filepath.Join(home, ".caam-legacy-Library")
		if _, err := os.Lstat(backup); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("cannot safely stage legacy Library (backup exists or is unreadable)")
		}
		// Construct the replacement completely before changing the live
		// Library entry. This prevents a failed mirror operation from leaving
		// the profile half-migrated.
		staging, err := os.MkdirTemp(home, ".caam-private-Library-")
		if err != nil {
			return fmt.Errorf("stage private Library: %w", err)
		}
		entries, err := os.ReadDir(filepath.Join(m.realHome, "Library"))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			_ = os.Remove(staging)
			return fmt.Errorf("read host Library: %w", err)
		}
		for _, entry := range entries {
			if entry.Name() == "Keychains" {
				continue
			}
			src := filepath.Join(m.realHome, "Library", entry.Name())
			// Do not admit aliases to the host Keychain under other names.
			if err := m.validateClaudeLibrarySource(src); err != nil {
				_ = os.RemoveAll(staging)
				return err
			}
			if err := os.Symlink(src, filepath.Join(staging, entry.Name())); err != nil {
				_ = os.RemoveAll(staging)
				return fmt.Errorf("stage Library entry %q: %w", entry.Name(), err)
			}
		}
		if err := os.Rename(lib, backup); err != nil {
			_ = os.RemoveAll(staging)
			return fmt.Errorf("preserve legacy Library symlink: %w", err)
		}
		if err := os.Rename(staging, lib); err != nil {
			_ = os.Rename(backup, lib)
			return fmt.Errorf("install private Library: %w", err)
		}
	case !info.IsDir():
		return fmt.Errorf("unsafe shallow Library: expected directory, found %s", info.Mode())
	}
	if err := m.validateClaudeLibrary(home); err != nil {
		return err
	}
	layout, _ := layoutFor("claude")
	if err := m.populateInnerSymlinks(home, "Library", layout); err != nil {
		return fmt.Errorf("populate noncredential Library resources: %w", err)
	}
	preferences := filepath.Join(lib, "Preferences")
	preferencesInfo, err := os.Lstat(preferences)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(preferences, 0o700); err != nil {
			return fmt.Errorf("create private Library Preferences: %w", err)
		}
		preferencesInfo, err = os.Lstat(preferences)
	}
	if err != nil {
		return fmt.Errorf("inspect shallow Library Preferences: %w", err)
	}
	// Older profiles may still link harmless host preferences. Never write
	// through those links; only backfill a real, profile-owned directory.
	if preferencesInfo.IsDir() {
		if err := m.populateInnerSymlinks(home, "Library/Preferences", layout); err != nil {
			return fmt.Errorf("populate noncredential Library preferences: %w", err)
		}
	}
	if err := m.validateClaudeLibrary(home); err != nil {
		return err
	}
	return p.Check()
}

// RepairSkillShare backfills user-installed skills from the real HOME into an
// existing shallow profile (issue #56). It resolves the profile's provider
// fail-closed (same path as shallow-spawn) and heals each of the layout's
// skillShareDirs:
//
//   - shallow entry missing entirely  -> one wholesale symlink to the real
//     skills dir (identical to what profile creation lays down when the real
//     dir already exists);
//   - shallow entry already a symlink -> left alone (already shared);
//   - shallow entry a REAL directory  -> per-skill backfill: every child of the
//     real skills dir that is not per-profile (localOnly, e.g. codex's
//     ".system") and does not already exist in the shallow dir gets a symlink.
//     Existing entries — real or symlink — are never touched or replaced.
//
// It never copies, deletes, or overwrites anything, so a profile's private
// auth/config files and any genuinely profile-local skills are unaffected.
// Returns the HOME-relative paths of the symlinks it created (empty when the
// profile was already healthy). Safe to call on every spawn: the healthy case
// is a couple of Lstats.
func (m *Manager) RepairSkillShare(name string) ([]string, error) {
	home, err := m.HomeFor(name)
	if err != nil {
		return nil, err
	}
	provider, err := m.ResolveProvider(name)
	if err != nil {
		return nil, err
	}
	layout, err := layoutFor(provider)
	if err != nil {
		return nil, err
	}
	var created []string
	for _, d := range layout.skillShareDirs {
		links, err := m.ensureSkillShare(home, d)
		if err != nil {
			return created, fmt.Errorf("share %s: %w", d.rel, err)
		}
		created = append(created, links...)
	}
	return created, nil
}

// ensureSkillShare implements RepairSkillShare for a single skills directory.
func (m *Manager) ensureSkillShare(home string, d skillShareDir) ([]string, error) {
	src := filepath.Join(m.realHome, filepath.FromSlash(d.rel))
	st, err := os.Stat(src)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil // no real skills dir: nothing to share
		}
		return nil, fmt.Errorf("stat %s: %w", src, err)
	}
	if !st.IsDir() {
		return nil, nil // not a directory: nothing shareable
	}

	dst := filepath.Join(home, filepath.FromSlash(d.rel))
	dstInfo, err := os.Lstat(dst)
	switch {
	case errors.Is(err, os.ErrNotExist):
		// The profile predates the real skills dir: lay down the same wholesale
		// passthrough symlink that Create would have.
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return nil, fmt.Errorf("create parent of %s: %w", dst, err)
		}
		if err := os.Symlink(src, dst); err != nil {
			return nil, fmt.Errorf("symlink %s -> %s: %w", dst, src, err)
		}
		return []string{d.rel}, nil
	case err != nil:
		return nil, fmt.Errorf("stat %s: %w", dst, err)
	case dstInfo.Mode()&os.ModeSymlink != 0:
		return nil, nil // already a passthrough; leave it alone
	case !dstInfo.IsDir():
		return nil, nil // unexpected real file; never clobber
	}

	// Real shallow-side skills dir (e.g. codex materialized its bundled
	// ".system" skills before any share existed): backfill per-skill symlinks
	// for real-HOME skills that are missing here.
	localOnly := map[string]bool{}
	for _, n := range d.localOnly {
		localOnly[n] = true
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", src, err)
	}
	var created []string
	for _, e := range entries {
		name := e.Name()
		if localOnly[name] {
			continue
		}
		childDst := filepath.Join(dst, name)
		if _, err := os.Lstat(childDst); err == nil {
			continue // profile already has an entry under this name; never touch it
		} else if !errors.Is(err, os.ErrNotExist) {
			return created, fmt.Errorf("stat %s: %w", childDst, err)
		}
		childSrc := filepath.Join(src, name)
		if err := os.Symlink(childSrc, childDst); err != nil {
			return created, fmt.Errorf("symlink %s -> %s: %w", childDst, childSrc, err)
		}
		created = append(created, filepath.ToSlash(filepath.Join(d.rel, name)))
	}
	return created, nil
}

// Profile is a lightweight summary returned by List.
type Profile struct {
	Name string
	Path string
	Meta *Meta // may be nil if metadata is missing/corrupt
}

// List returns all shallow profiles under the manager's base dir, sorted by name.
func (m *Manager) List() ([]Profile, error) {
	entries, err := os.ReadDir(m.baseDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read base dir: %w", err)
	}
	var out []Profile
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		// Skip caam's own transient staging/backup scaffolding — these are not
		// user profiles (they only exist mid-Create or after a crashed swap).
		if strings.HasPrefix(name, reservedDirPrefix) {
			continue
		}
		if _, err := validateProfileName(name); err != nil {
			continue
		}
		home := filepath.Join(m.baseDir, name)
		p := Profile{Name: name, Path: home}
		if meta, err := readMeta(home); err == nil {
			p.Meta = meta
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Get loads a single profile by name. Returns os.ErrNotExist if missing.
func (m *Manager) Get(name string) (*Profile, error) {
	home, err := m.HomeFor(name)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(home)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", home)
	}
	p := &Profile{Name: name, Path: home}
	if meta, err := readMeta(home); err == nil {
		p.Meta = meta
	}
	return p, nil
}

// Delete removes a shallow profile and all its files. It is safe even if
// the directory contains symlinks: os.RemoveAll never traverses them.
func (m *Manager) Delete(name string) error {
	home, err := m.HomeFor(name)
	if err != nil {
		return err
	}
	st, err := os.Lstat(home)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("%s is not a directory", home)
	}
	// Robust guard (shared with Create's --force path): never RemoveAll the real
	// HOME, an ancestor of it, the filesystem root, or anything outside the
	// shallow base dir — comparing both lexically and with symlinks resolved.
	return m.safeRemoveAll(home)
}

// CredentialPath returns the absolute path to a profile's principal credential
// file (.claude/.credentials.json, .codex/auth.json, or the agy token). The
// provider is resolved via ResolveProvider, so — like shallow-spawn — it fails
// closed rather than silently assuming claude when the metadata is unreadable
// (which would point callers at the wrong provider's credential file).
func (m *Manager) CredentialPath(name string) (string, error) {
	home, err := m.HomeFor(name)
	if err != nil {
		return "", err
	}
	provider, err := m.ResolveProvider(name)
	if err != nil {
		return "", err
	}
	layout, err := layoutFor(provider)
	if err != nil {
		return "", err
	}
	return filepath.Join(home, filepath.FromSlash(layout.primaryCredRel)), nil
}

// ResolveProvider determines a profile's shallow provider for the purpose of
// env-isolation on spawn and credential resolution. It NEVER silently defaults
// to claude when the answer is unknown: mis-labelling a codex/agy profile as
// claude skips the CODEX_HOME/GEMINI_HOME pinning that keeps the real
// ~/.codex / ~/.gemini identity out of the session (issue #43). Resolution
// order:
//
//  1. If the metadata sidecar is readable and records an explicit provider,
//     trust it.
//  2. If the metadata is readable but the provider is blank (legacy pre-provider
//     metadata), recover it from a well-formed vault:<provider>/<name> credential
//     label; fall back to claude only for a genuinely blank label; fail closed on
//     a present-but-unrecognized label (issue #50).
//  3. If the metadata is missing or corrupt, infer the provider from the
//     on-disk layout (which is the ground truth for what is actually isolated).
//     Only an unambiguous match is accepted.
//  4. Otherwise fail closed with an actionable error.
//
// This is the single shared resolution path used by shallow-spawn and
// CredentialPath (and any future shallow-profile doctor), so all commands agree
// on a profile's provider.
func (m *Manager) ResolveProvider(name string) (string, error) {
	home, err := m.HomeFor(name)
	if err != nil {
		return "", err
	}
	provider, err := m.resolveProviderForHome(home, name)
	if err != nil {
		return "", err
	}
	// The resolved provider must map to a known layout; refuse otherwise rather
	// than falling through to a permissive (no-pin) default at spawn time.
	if _, err := layoutFor(provider); err != nil {
		return "", fmt.Errorf("shallow profile %q records an unknown provider %q; refusing to proceed — recreate it with `caam shallow-profile create %s --force --tool <provider> ...`", name, provider, name)
	}
	return provider, nil
}

// providerFromLegacyLabel recovers a shallow provider from a legacy credential
// label of the STRICT form "vault:<supported-provider>/<profile-name>" (issue
// #50). It returns ok=false for anything else — a blank/missing label, a
// non-vault scheme (file:..., an email address, a filesystem path, a child
// command name), an unsupported/unknown provider, a whitespace-only provider
// token, or a missing profile-name component — so callers fail closed instead
// of inferring an identity from an arbitrary string.
func providerFromLegacyLabel(label string) (string, bool) {
	label = strings.TrimSpace(label)
	const scheme = "vault:"
	if !strings.HasPrefix(label, scheme) {
		return "", false
	}
	rest := label[len(scheme):]
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 || slash >= len(rest)-1 {
		// Need a non-empty provider token AND a non-empty profile-name component.
		return "", false
	}
	rawProv := strings.TrimSpace(rest[:slash])
	if rawProv == "" {
		return "", false
	}
	if strings.TrimSpace(rest[slash+1:]) == "" {
		return "", false
	}
	prov := NormalizeProvider(rawProv)
	// Only KNOWN shallow providers are inferable; never accept an unsupported one.
	if _, err := layoutFor(prov); err != nil {
		return "", false
	}
	return prov, true
}

func (m *Manager) resolveProviderForHome(home, name string) (string, error) {
	meta, err := readMeta(home)
	if err == nil {
		if raw := strings.TrimSpace(meta.Provider); raw != "" {
			return NormalizeProvider(raw), nil
		}
		// Explicit provider is blank: legacy pre-provider metadata. Recover it
		// from a well-formed vault:<provider>/<name> credential label when present
		// (issue #50). A genuinely blank label is the original pre-provider case
		// and defaults to claude (the only layout that existed then). A
		// present-but-unrecognized label fails closed rather than guessing an
		// identity from an arbitrary string.
		if prov, ok := providerFromLegacyLabel(meta.CredentialFrom); ok {
			return prov, nil
		}
		if strings.TrimSpace(meta.CredentialFrom) == "" {
			return "claude", nil
		}
		return "", fmt.Errorf("shallow profile %q has a blank provider and an unrecognized credential label %q (not a vault:<provider>/<name> form for a supported provider: %s); refusing to guess the identity — recreate it with `caam shallow-profile create %s --force --tool <provider> ...`", name, meta.CredentialFrom, strings.Join(SupportedProviders(), ", "), name)
	}
	// Metadata unreadable (missing or corrupt). Try to recover the provider from
	// the on-disk layout, but only accept an unambiguous answer.
	if inferred, ierr := m.inferProviderFromDisk(home); ierr == nil {
		return inferred, nil
	}
	reason := "has no metadata"
	if !errors.Is(err, os.ErrNotExist) {
		reason = fmt.Sprintf("has unreadable/corrupt metadata (%v)", err)
	}
	return "", fmt.Errorf("shallow profile %q %s and its provider cannot be determined from disk; refusing to spawn to avoid leaking the wrong identity — recreate it with `caam shallow-profile create %s --force --tool <provider> ...`", name, reason, name)
}

// inferProviderFromDisk determines a profile's provider by inspecting which
// provider's PRIVATE credential dir/file is real (a non-symlink) inside the
// shallow HOME. Every other provider's dir is either absent or a passthrough
// symlink, so exactly the isolated provider matches. Returns an error unless
// exactly one provider matches.
func (m *Manager) inferProviderFromDisk(home string) (string, error) {
	var matches []string
	for _, p := range SupportedProviders() {
		layout, err := layoutFor(p)
		if err != nil {
			continue
		}
		if layoutIsRealOnDisk(home, layout) {
			matches = append(matches, p)
		}
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	return "", fmt.Errorf("provider is ambiguous on disk (matched %v)", matches)
}

// layoutIsRealOnDisk reports whether a provider's private credential file and
// each of its real dirs exist as REAL (non-symlink) entries in the shallow
// HOME — the fingerprint of a profile that isolates exactly this provider. A
// passthrough symlink to another provider's real dir fails the realDirs check,
// so it cannot masquerade as an isolated identity.
func layoutIsRealOnDisk(home string, layout *providerLayout) bool {
	// Each of the provider's real dirs must be a real (non-symlink) directory.
	for _, d := range layout.realDirs {
		st, err := os.Lstat(filepath.Join(home, filepath.FromSlash(d)))
		if err != nil || st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
			return false
		}
	}
	// The primary credential must be a real (non-symlink) regular file.
	st, err := os.Lstat(filepath.Join(home, filepath.FromSlash(layout.primaryCredRel)))
	if err != nil || st.Mode()&os.ModeSymlink != 0 || st.IsDir() {
		return false
	}
	return true
}

// assertSafeProfileHome verifies that home is a legitimate location for a
// shallow profile: strictly inside the shallow base dir, and neither the real
// HOME, an ancestor of it, nor the filesystem root. It is the single guard that
// stands between a misconfigured --base and catastrophic data loss (issue #38).
func (m *Manager) assertSafeProfileHome(home string) error {
	abs, err := filepath.Abs(home)
	if err != nil {
		return fmt.Errorf("resolve profile path %q: %w", home, err)
	}
	abs = filepath.Clean(abs)
	if isFilesystemRoot(abs) {
		return fmt.Errorf("refusing to use the filesystem root %q as a shallow profile home", abs)
	}
	if m.wouldTouchRealHome(abs) {
		return fmt.Errorf("refusing to use %q as a shallow profile home: it is, or contains, the real HOME (%s) — check your --base / $CAAM_SHALLOW_HOMES_DIR", abs, m.realHome)
	}
	if !m.isStrictlyInsideBase(abs) {
		return fmt.Errorf("refusing to use %q as a shallow profile home: it is not inside the shallow base dir (%s)", abs, m.baseDir)
	}
	return nil
}

// safeRemoveAll is os.RemoveAll with the same guard as assertSafeProfileHome:
// it refuses to remove the real HOME, an ancestor of it, the filesystem root,
// or anything outside the shallow base dir. Shared by Delete and Create's
// force-overwrite / staging paths so the protection cannot drift apart.
func (m *Manager) safeRemoveAll(target string) error {
	abs, err := filepath.Abs(target)
	if err != nil {
		return fmt.Errorf("resolve %q: %w", target, err)
	}
	abs = filepath.Clean(abs)
	if isFilesystemRoot(abs) {
		return fmt.Errorf("refusing to remove filesystem root %q", abs)
	}
	if m.wouldTouchRealHome(abs) {
		return fmt.Errorf("refusing to remove %q: it is, or contains, the real HOME (%s)", abs, m.realHome)
	}
	if !m.isStrictlyInsideBase(abs) {
		return fmt.Errorf("refusing to remove %q: it is outside the shallow base dir (%s)", abs, m.baseDir)
	}
	return os.RemoveAll(target)
}

// wouldTouchRealHome reports whether removing/replacing target could affect the
// user's real HOME — i.e. target IS the real HOME or an ANCESTOR of it. It
// compares both lexically and with symlinks resolved, so an aliased path (e.g.
// a symlinked /tmp or macOS /var -> /private/var) cannot slip past.
func (m *Manager) wouldTouchRealHome(target string) bool {
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return true // fail safe: if we cannot reason about it, treat as dangerous
	}
	absReal, err := filepath.Abs(m.realHome)
	if err != nil {
		return true
	}
	if isEqualOrAncestor(filepath.Clean(absTarget), filepath.Clean(absReal)) {
		return true
	}
	return isEqualOrAncestor(canonical(absTarget), canonical(absReal))
}

// isStrictlyInsideBase reports whether abs is a proper descendant of the shallow
// base dir (never the base dir itself). Profile homes are always baseDir/<name>,
// so this holds by construction for legitimate callers and rejects anything else.
func (m *Manager) isStrictlyInsideBase(abs string) bool {
	absBase, err := filepath.Abs(m.baseDir)
	if err != nil {
		return false
	}
	return isStrictlyInside(filepath.Clean(absBase), abs)
}

// assertLooksLikeShallowProfile refuses a --force overwrite of a directory that
// does not carry the shallow metadata sidecar, so a --base that collides with an
// unrelated real directory is not silently wiped. A present-but-corrupt sidecar
// still counts (force is a legitimate way to repair a broken profile).
func assertLooksLikeShallowProfile(home string) error {
	metaPath := filepath.Join(home, ProfileMetaFilename)
	if _, err := os.Lstat(metaPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("refusing to overwrite %q with --force: it does not look like a caam shallow profile (no %s). Remove it by hand if you really mean to replace it", home, ProfileMetaFilename)
		}
		return fmt.Errorf("inspect existing profile %q: %w", home, err)
	}
	return nil
}

// isFilesystemRoot reports whether p is a filesystem root ("/" on Unix, or a
// volume root such as "C:\\" on Windows).
func isFilesystemRoot(p string) bool {
	return p == string(os.PathSeparator) || p == filepath.VolumeName(p)+string(os.PathSeparator)
}

// isEqualOrAncestor reports whether path is equal to, or a descendant of,
// ancestor (i.e. ancestor "contains" path).
func isEqualOrAncestor(ancestor, path string) bool {
	rel, err := filepath.Rel(ancestor, path)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return false
	}
	return true
}

// isStrictlyInside reports whether child is a proper descendant of parent
// (never equal to parent).
func isStrictlyInside(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	if rel == "." || rel == ".." {
		return false
	}
	if strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return false
	}
	return true
}

// canonical resolves symlinks in p when possible, falling back to a cleaned
// absolute path when p does not exist (or cannot be resolved).
func canonical(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	if abs, err := filepath.Abs(p); err == nil {
		return filepath.Clean(abs)
	}
	return filepath.Clean(p)
}

// validateProfileName enforces a small, safe character set for profile names
// (matching the regex used elsewhere in caam) and rejects path-traversal.
func validateProfileName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", fmt.Errorf("profile name cannot be empty")
	}
	if name == "." || name == ".." {
		return "", fmt.Errorf("invalid profile name: %q", name)
	}
	for _, r := range name {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' || r == '@' || r == '+') {
			return "", fmt.Errorf("invalid profile name: %q (only alphanumeric, _, -, ., @, + allowed)", name)
		}
	}
	if filepath.IsAbs(name) || filepath.VolumeName(name) != "" {
		return "", fmt.Errorf("invalid profile name: %q", name)
	}
	if strings.Contains(name, string(os.PathSeparator)) {
		return "", fmt.Errorf("invalid profile name: %q (path separator not allowed)", name)
	}
	return name, nil
}

// atomicSymlink replaces (or creates) dst as a symlink pointing at src.
// If dst exists as a symlink or non-directory, it is replaced. If it exists
// as a real directory, the call is a no-op (we don't clobber real data).
func atomicSymlink(src, dst string) error {
	if info, err := os.Lstat(dst); err == nil {
		if info.Mode()&os.ModeSymlink == 0 && info.IsDir() {
			return nil // preserve existing real directory
		}
		if err := os.Remove(dst); err != nil {
			return fmt.Errorf("remove existing %s: %w", dst, err)
		}
	}
	parent := filepath.Dir(dst)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return fmt.Errorf("create parent: %w", err)
	}
	return os.Symlink(src, dst)
}

// copyFileMode copies src to dst, then chmods dst to mode. The destination
// is written via a temp file in the same directory and renamed in place.
func copyFileMode(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("open source: %w", err)
	}
	defer in.Close()

	parent := filepath.Dir(dst)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return fmt.Errorf("create parent: %w", err)
	}

	tmp, err := os.CreateTemp(parent, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create tmp: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	defer func() {
		if tmp != nil {
			_ = tmp.Close()
		}
		if _, err := os.Stat(tmpName); err == nil {
			cleanup()
		}
	}()

	if _, err := io.Copy(tmp, in); err != nil {
		return fmt.Errorf("copy: %w", err)
	}
	if err := tmp.Chmod(mode); err != nil {
		return fmt.Errorf("chmod tmp: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync tmp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close tmp: %w", err)
	}
	tmp = nil // prevent the deferred Close from racing rename
	if err := os.Rename(tmpName, dst); err != nil {
		return fmt.Errorf("rename: %w", err)
	}
	return nil
}

// Keep the moved entry if a native login has replaced the inspected alias.
// Link can restore it without overwriting a newer login at the original name.
func retireInheritedAuth(dir *os.Root, name string, observed os.FileInfo, guard func() error) error {
	backup := ".caam-inherited-auth-" + rand.Text()
	placeholder, err := dir.OpenFile(backup, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err := placeholder.Close(); err != nil {
		_ = dir.Remove(backup)
		return err
	}
	if guard != nil {
		if err := guard(); err != nil {
			_ = dir.Remove(backup)
			return err
		}
	}
	if err := dir.Rename(name, backup); err != nil {
		_ = dir.Remove(backup)
		return err
	}
	info, err := dir.Lstat(backup)
	if err != nil || info.Mode().Type() != observed.Mode().Type() || !os.SameFile(info, observed) {
		if err := dir.Link(backup, name); err == nil {
			if err := dir.Remove(backup); err != nil {
				return err
			}
			return fmt.Errorf("%s changed during credential isolation repair; retry", name)
		}
		return fmt.Errorf("%s changed during credential isolation repair; preserved at %s", name, filepath.Join(dir.Name(), backup))
	}
	return dir.Remove(backup)
}

// writeFileAtomic writes data to path with mode, atomically.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	return writeFileAtomicGuarded(path, data, mode, nil)
}

func writeFileAtomicGuarded(path string, data []byte, mode os.FileMode, guard func() error) error {
	if guard != nil {
		if err := guard(); err != nil {
			return err
		}
	}
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return fmt.Errorf("create parent: %w", err)
	}
	tmp, err := os.CreateTemp(parent, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create tmp: %w", err)
	}
	tmpName := tmp.Name()
	defer func() {
		if _, err := os.Stat(tmpName); err == nil {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write: %w", err)
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close: %w", err)
	}
	if guard != nil {
		if err := guard(); err != nil {
			return err
		}
	}
	return os.Rename(tmpName, path)
}

func writeMeta(home string, m *Meta) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileAtomic(filepath.Join(home, ProfileMetaFilename), data, 0o600)
}

func readMeta(home string) (*Meta, error) {
	data, err := os.ReadFile(filepath.Join(home, ProfileMetaFilename))
	if err != nil {
		return nil, err
	}
	var m Meta
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	// NOTE: the raw Provider is returned verbatim (a blank field is NOT forced to
	// "claude" here). Defaulting/inference for legacy blank-provider metadata is
	// centralized in resolveProviderForHome so it can consult the credential
	// label before falling back (issue #50).
	return &m, nil
}
