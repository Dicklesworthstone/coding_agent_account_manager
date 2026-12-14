package cmd

// Credential namespaces for `caam limits --profile` (issue #100).
//
// caam stores a profile's credentials in three unrelated places, and one name
// can exist in all three at once:
//
//   - vault    — the backup/activate store, <vault>/<provider>/<name>/
//   - isolated — a `caam profile` sandbox, its own HOME plus XDG config dir,
//                which is where an in-app `/login` under `caam exec` writes
//   - shallow  — a shallow HOME under ~/orch-homes/<name>/
//
// `caam limits --profile NAME` used to read the vault copy and say nothing
// about it. For Claude that is exactly backwards: Claude cannot use `caam
// login`, its supported isolated-profile flow is `caam exec claude <name>`
// plus an in-app `/login`, and that flow never touches the vault. So the one
// provider whose login path cannot refresh the vault copy was reported purely
// from the vault copy, and a healthy account came back "unauthorized: token
// expired or invalid".
//
// The fix is source honesty, not convergence — rotating OAuth credentials are
// never copied between namespaces implicitly (see issue #73):
//
//  1. Output always names the namespace and path actually read.
//  2. When the same name exists elsewhere, the alternatives are reported with
//     their state, so an operator can see the vault copy is the stale one.
//  3. When an unselected namespace is strictly healthier than the default and
//     the caller did not pick one, the lookup FAILS rather than emitting a
//     routing verdict a controller would act on. `--source` is the override.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	claudeprovider "github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/claude"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/shallow"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/usage"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/vaulttransfer"
)

// Credential namespace names, as accepted by --source and reported in output.
const (
	credNamespaceVault    = "vault"
	credNamespaceIsolated = "isolated"
	credNamespaceShallow  = "shallow"
	credNamespaceLive     = "live"
)

// credNamespaces is the resolution order: the vault stays first so an
// unqualified --profile keeps meaning what it always meant.
var credNamespaces = []string{credNamespaceVault, credNamespaceIsolated, credNamespaceShallow}

const credentialSourceNames = "vault, isolated, shallow, live"

// Credential states, worst to best. A namespace that holds no credential for
// the name at all is credStateMissing.
const (
	credStateMissing = "missing"
	credStateInvalid = "invalid"
	credStateExpired = "expired"
	credStateUnknown = "unknown"
	credStateHealthy = "healthy"
)

// credStateRank orders states so "strictly healthier" is a comparison.
func credStateRank(state string) int {
	switch state {
	case credStateHealthy:
		return 3
	case credStateUnknown:
		return 2
	case credStateExpired:
		return 1
	default:
		return 0
	}
}

// credentialLookup holds the roots the three namespaces live under. Every path
// is injected so the resolver can be tested against temp directories.
type credentialLookup struct {
	Context    context.Context // bounds optional read-only live identity proof
	VaultDir   string
	Profiles   *profile.Store
	Shallow    *shallow.Manager
	LiveHome   string // real HOME, for the live .claude.json of the active profile
	LiveEnv    func(string) string
	LiveOS     string
	ActiveName func(provider string) string
	Now        time.Time
}

// credentialCandidate is what one namespace holds for a name.
type credentialCandidate struct {
	Namespace string
	// Path is the credential file that was read, or the path that was looked
	// for when nothing was found.
	Path string
	// ClaudeJSON is the profile's .claude.json in this namespace, which is
	// where Claude Code caches usage. Empty for non-claude providers.
	ClaudeJSON string
	Token      string
	AccountID  string
	LiveQuota  *usage.LiveQuotaCredential
	State      string
	ExpiresAt  time.Time
	// Err makes a present but unusable source different from an absent one.
	// Never silently route around a conflicting or malformed selected login.
	Err error
}

// Found reports whether this namespace actually holds a credential.
func (c credentialCandidate) Found() bool { return c.State != credStateMissing && c.Err == nil }

// resolvedCredential is the outcome of a --profile lookup.
type resolvedCredential struct {
	Selected     credentialCandidate
	Alternatives []credentialCandidate
	// Healthier lists the alternatives that are strictly better than the
	// selected one. Non-empty only when the caller did not pass --source.
	Healthier []credentialCandidate
	Explicit  bool // --source was given
}

// ValidCredNamespace reports whether s names a namespace.
func ValidCredNamespace(s string) bool {
	if s == credNamespaceLive {
		return true
	}
	for _, n := range credNamespaces {
		if n == s {
			return true
		}
	}
	return false
}

// candidatePaths lists, in preference order, the credential files a namespace
// may hold for (provider, name). A namespace that cannot hold this provider
// returns nothing.
func (l credentialLookup) candidatePaths(namespace, provider, name string) []string {
	switch namespace {
	case credNamespaceLive:
		if l.LiveHome == "" {
			return nil
		}
		getenv := l.LiveEnv
		if getenv == nil {
			getenv = os.Getenv
		}
		switch provider {
		case "agy":
			home := getenv("GEMINI_HOME")
			if home == "" {
				home = filepath.Join(l.LiveHome, ".gemini")
			}
			return []string{filepath.Join(home, "antigravity-cli", "antigravity-oauth-token")}
		case "grok":
			home := getenv("GROK_HOME")
			if home == "" {
				home = filepath.Join(l.LiveHome, ".grok")
			}
			return []string{filepath.Join(home, "auth.json")}
		case "cursor":
			goos := l.LiveOS
			if goos == "" {
				goos = runtime.GOOS
			}
			return []string{authfile.ResolveCursorPaths(l.LiveHome, goos, getenv).AuthFile}
		}
	case credNamespaceVault:
		dir := filepath.Join(l.VaultDir, provider, name)
		switch provider {
		case "claude":
			return []string{
				filepath.Join(dir, ".credentials.json"),
				filepath.Join(dir, "auth.json"),
				filepath.Join(dir, "settings.json"),
				filepath.Join(dir, ".claude.json"),
			}
		case "codex":
			return []string{filepath.Join(dir, "auth.json")}
		case "grok":
			return []string{filepath.Join(dir, "auth.json")}
		case "cursor":
			return []string{filepath.Join(dir, "auth.json")}
		case "agy":
			return []string{filepath.Join(dir, "antigravity-oauth-token")}
		}
	case credNamespaceIsolated:
		if l.Profiles == nil {
			return nil
		}
		prof, err := l.Profiles.Load(provider, name)
		if err != nil {
			return nil
		}
		switch provider {
		case "claude":
			path, _, err := isolatedClaudeQuotaPaths(prof)
			if err != nil {
				return nil // inspect retains the selection error for this source.
			}
			return []string{path}
		case "codex":
			return []string{filepath.Join(prof.CodexHomePath(), "auth.json")}
		case "grok":
			return []string{filepath.Join(prof.HomePath(), ".grok", "auth.json")}
		case "agy":
			return []string{filepath.Join(prof.HomePath(), ".gemini", "antigravity-cli", "antigravity-oauth-token")}
		case "cursor":
			// The provider pins environment roots to this HOME's defaults.
			// Use the same platform resolver, never the caller's environment
			// or a stale alternate credential tree.
			paths := authfile.ResolveCursorPaths(prof.HomePath(), runtime.GOOS, func(string) string { return "" })
			return []string{paths.AuthFile}
		}
	case credNamespaceShallow:
		if l.Shallow == nil {
			return nil
		}
		// A shallow profile knows its own provider; refuse to read a codex
		// profile's auth.json as if it were claude's.
		if p, err := l.Shallow.ResolveProvider(name); err != nil || shallow.NormalizeProvider(p) != provider {
			return nil
		}
		path, err := l.Shallow.CredentialPath(name)
		if err != nil {
			return nil
		}
		return []string{path}
	}
	return nil
}

// claudeJSONPath returns where this namespace keeps the profile's
// .claude.json — the file Claude Code caches usage into. For the profile that
// is currently active in the real HOME the live file supersedes the vault
// copy, which froze when the profile was switched away from.
func (l credentialLookup) claudeJSONPath(namespace, provider, name string) string {
	if provider != "claude" {
		return ""
	}
	switch namespace {
	case credNamespaceVault:
		if l.ActiveName != nil && l.ActiveName(provider) == name {
			getenv := l.LiveEnv
			if getenv == nil {
				getenv = os.Getenv
			}
			if dir := getenv("CLAUDE_CONFIG_DIR"); dir != "" {
				// The selected credentials and cached state share one directory.
				// A missing cache cannot borrow a different host login's state.
				return filepath.Join(dir, ".claude.json")
			}
			if l.LiveHome != "" {
				return filepath.Join(l.LiveHome, ".claude.json")
			}
		}
		return filepath.Join(l.VaultDir, provider, name, ".claude.json")
	case credNamespaceIsolated:
		if l.Profiles == nil {
			return ""
		}
		prof, err := l.Profiles.Load(provider, name)
		if err != nil {
			return ""
		}
		_, state, err := isolatedClaudeQuotaPaths(prof)
		if err != nil {
			return "" // An ambiguous account cannot supply cached routing data.
		}
		return state
	case credNamespaceShallow:
		if l.Shallow == nil {
			return ""
		}
		home, err := l.Shallow.HomeFor(name)
		if err != nil {
			return ""
		}
		return filepath.Join(home, ".claude.json")
	}
	return ""
}

// inspect reads what one namespace holds for (provider, name).
func (l credentialLookup) inspect(namespace, provider, name string) credentialCandidate {
	if namespace == credNamespaceIsolated && provider == "claude" {
		return l.inspectIsolatedClaude(name)
	}
	if namespace == credNamespaceVault && provider == "claude" {
		return l.inspectVaultClaude(name)
	}
	out := credentialCandidate{Namespace: namespace, State: credStateMissing}
	paths := l.candidatePaths(namespace, provider, name)
	if len(paths) == 0 {
		return out
	}
	out.Path = paths[0]
	out.ClaudeJSON = l.claudeJSONPath(namespace, provider, name)

	for _, path := range paths {
		var token, accountID string
		var err error
		switch provider {
		case "claude":
			token, accountID, err = usage.ReadClaudeCredentials(path)
		case "codex":
			// A present selected login remains authoritative when parsing
			// rejects it. Only absence permits another namespace to win.
			_, statErr := os.Lstat(path)
			if errors.Is(statErr, os.ErrNotExist) {
				continue
			}
			if statErr == nil {
				token, accountID, err = usage.ReadCodexCredentials(path)
			}
			if statErr != nil || err != nil || token == "" {
				out.Path, out.State = path, credStateInvalid
				out.Err = fmt.Errorf("selected %s Codex credential is invalid or unreadable; no other login was used", namespace)
				return out
			}
		case "grok", "cursor", "agy":
			token, err = usage.NativeCredentialLocator(provider, path)
		default:
			return out
		}
		if err != nil || token == "" {
			continue
		}
		out.Path = path
		out.Token = token
		out.AccountID = accountID
		out.State, out.ExpiresAt = l.credentialState(provider, path)
		return out
	}
	return out
}

func (l credentialLookup) inspectVaultClaude(name string) credentialCandidate {
	dir := filepath.Join(l.VaultDir, "claude", name)
	out := credentialCandidate{
		Namespace: credNamespaceVault, State: credStateMissing,
		Path:       filepath.Join(dir, ".credentials.json"),
		ClaudeJSON: l.claudeJSONPath(credNamespaceVault, "claude", name),
	}
	selected, err := usage.ReadClaudeProfileCredentials(dir)
	if selected.Path != "" {
		out.Path = selected.Path
	}
	if err != nil {
		if selected.Path == "" && errors.Is(err, os.ErrNotExist) {
			return out
		}
		out.State, out.Err = credStateInvalid, err
		return out
	}
	out.Token = selected.AccessToken
	out.AccountID = selected.AccountID
	out.State, out.ExpiresAt = l.credentialExpiryState(selected.ExpiresAt, selected.Renewable)
	return out
}

// Resolve through the same read-only provider selector as caam exec. Neither
// token freshness nor a parse failure may select an ignored legacy login.
// The paired cache follows CLAUDE_CONFIG_DIR too; only a legacy-only profile
// may use home/.claude.json when its nested state is absent. No preparation,
// environment mutation, keychain access, or token renewal belongs here.
func isolatedClaudeQuotaPaths(prof *profile.Profile) (credential, state string, err error) {
	if prof == nil || prof.AuthMode != "oauth" {
		return "", "", fmt.Errorf("isolated Claude quota requires an OAuth profile")
	}
	env, err := claudeprovider.New().Env(context.Background(), prof)
	if err != nil {
		// Selection errors must not include a credential parser's input.
		return "", "", fmt.Errorf("isolated Claude source is conflicting or unreadable; resolve the profile before reading quota")
	}
	dir := env["CLAUDE_CONFIG_DIR"]
	if dir == "" {
		return "", "", fmt.Errorf("isolated Claude configuration directory is unavailable")
	}
	state = filepath.Join(dir, ".claude.json")
	if dir == filepath.Join(prof.HomePath(), ".claude") {
		if _, err := os.Stat(state); os.IsNotExist(err) {
			state = filepath.Join(prof.HomePath(), ".claude.json")
		}
	}
	return filepath.Join(dir, ".credentials.json"), state, nil
}

func (l credentialLookup) inspectIsolatedClaude(name string) credentialCandidate {
	out := credentialCandidate{Namespace: credNamespaceIsolated, State: credStateMissing}
	if l.Profiles == nil {
		return out
	}
	prof, err := l.Profiles.Load("claude", name)
	if err != nil {
		if !errors.Is(err, profile.ErrNotFound) {
			out.State = credStateInvalid
			out.Err = fmt.Errorf("isolated Claude profile is unreadable")
		}
		return out
	}
	out.Path, out.ClaudeJSON, err = isolatedClaudeQuotaPaths(prof)
	if err == nil {
		out.Token, out.AccountID, err = usage.ReadClaudeCredentials(out.Path)
		if errors.Is(err, os.ErrNotExist) {
			return out // No supported quota credential in the selected layout.
		}
		if err != nil || strings.TrimSpace(out.Token) == "" {
			err = fmt.Errorf("selected isolated Claude credential is missing or invalid; no other login was used")
		}
	}
	if err != nil {
		out.State, out.Err, out.Token = credStateInvalid, err, ""
		return out
	}
	out.State, out.ExpiresAt = l.credentialState("claude", out.Path)
	return out
}

// credentialState classifies a credential file that was read successfully.
// Claude/Codex retain their renewable-credential classification (issue #102).
// Native quota reads use access credentials only and cannot renew them.
func (l credentialLookup) credentialState(provider, path string) (string, time.Time) {
	var (
		info *health.ExpiryInfo
		err  error
	)
	switch provider {
	case "claude":
		var data []byte
		data, err = os.ReadFile(path)
		if err == nil {
			info, err = health.ParseClaudeCredentialExpiry(path, data)
		}
	case "codex":
		info, err = health.ParseCodexExpiry(path)
	case "grok":
		info, err = health.ParseGrokExpiry(path)
	case "cursor":
		info, err = health.ParseCursorExpiry(path)
	case "agy":
		info, err = health.ParseAgyExpiry(path)
	}
	if err != nil || info == nil || info.ExpiresAt.IsZero() {
		return credStateUnknown, time.Time{}
	}
	renewable := info.Renewable && provider != "grok" && provider != "cursor" && provider != "agy"
	return l.credentialExpiryState(info.ExpiresAt, renewable)
}

func (l credentialLookup) credentialExpiryState(expiresAt time.Time, renewable bool) (string, time.Time) {
	if expiresAt.IsZero() {
		return credStateUnknown, time.Time{}
	}
	now := l.Now
	if now.IsZero() {
		now = time.Now()
	}
	if expiresAt.After(now) || renewable {
		return credStateHealthy, expiresAt
	}
	return credStateExpired, expiresAt
}

// resolveProfileCredential picks the namespace to read a named profile from
// and reports what else holds the same name.
//
// source == "" keeps the historical behavior — the vault wins — but the caller
// is told which namespace that was and, when another namespace holds a
// strictly healthier credential, is refused rather than handed a verdict drawn
// from the stale copy.
func resolveProfileCredential(l credentialLookup, provider, name, source string) (*resolvedCredential, error) {
	if authfile.IsPrivateVaultEntry(provider) || authfile.IsPrivateVaultEntry(name) {
		return nil, fmt.Errorf("private vault transactions cannot be used as account credentials")
	}
	source = strings.ToLower(strings.TrimSpace(source))
	if source != "" && !ValidCredNamespace(source) {
		return nil, fmt.Errorf("unknown --source %q (want one of: %s)", source, credentialSourceNames)
	}
	if err := vaulttransfer.ValidatePathSegment(provider); err != nil {
		return nil, fmt.Errorf("invalid credential provider reference: %w", err)
	}
	// Keep live's existing missing-profile guidance, but reject path aliases
	// before any namespace can turn them into a private transaction path.
	if name != "" || source != credNamespaceLive {
		if err := vaulttransfer.ValidatePathSegment(name); err != nil {
			return nil, fmt.Errorf("invalid credential profile reference: %w", err)
		}
	}
	if source == credNamespaceLive {
		return resolveLiveCredential(l, provider, name)
	}

	found := make([]credentialCandidate, 0, len(credNamespaces))
	for _, ns := range credNamespaces {
		if c := l.inspect(ns, provider, name); c.Found() || c.Err != nil {
			found = append(found, c)
		}
	}

	if source != "" {
		for _, c := range found {
			if c.Namespace == source {
				if c.Err != nil {
					return nil, fmt.Errorf("%s/%s: %w", provider, name, c.Err)
				}
				res := &resolvedCredential{Selected: c, Explicit: true}
				res.Alternatives = othersThan(found, source)
				return res, nil
			}
		}
		return nil, fmt.Errorf("no %s credential for %s/%s%s", source, provider, name, whereElse(found))
	}

	if len(found) == 0 {
		return nil, fmt.Errorf("no credentials found for %s/%s in any namespace (%s)", provider, name, strings.Join(credNamespaces, ", "))
	}

	selected := found[0] // credNamespaces order: vault first
	if selected.Err != nil {
		return nil, fmt.Errorf("%s/%s: %w", provider, name, selected.Err)
	}
	res := &resolvedCredential{Selected: selected}
	res.Alternatives = othersThan(found, selected.Namespace)
	for _, alt := range res.Alternatives {
		if credStateRank(alt.State) > credStateRank(selected.State) {
			res.Healthier = append(res.Healthier, alt)
		}
	}
	return res, nil
}

// Live credentials have no profile name of their own. Bind them to an
// explicit saved profile by account identity, never by the active marker or
// a filename; native CLIs can rotate credentials or switch logins themselves.
func resolveLiveCredential(l credentialLookup, provider, name string) (*resolvedCredential, error) {
	if !isLimitsProvider(provider) {
		return nil, fmt.Errorf("--source live supports %s", strings.Join(limitsProviders, ", "))
	}
	if name == "" || authfile.IsSystemProfile(name) {
		return nil, fmt.Errorf("--source live requires a saved account selected with --profile")
	}
	if provider == "claude" || provider == "codex" {
		if l.LiveHome == "" {
			return nil, fmt.Errorf("cannot resolve live %s credential path", provider)
		}
		getenv := l.LiveEnv
		if getenv == nil {
			getenv = os.Getenv
		}
		files := authfile.ResolveClaudeAuthFiles(l.LiveHome, getenv)
		if provider == "codex" {
			files = authfile.ResolveCodexAuthFiles(l.LiveHome, getenv)
		}
		ctx := l.Context
		if ctx == nil {
			ctx = context.Background()
		}
		selected, err := usage.CaptureLiveQuotaCredential(ctx, authfile.NewVault(l.VaultDir), files, name)
		if err != nil {
			return nil, fmt.Errorf("%s/%s: --source live: %w", provider, name, err)
		}
		state, expires := l.credentialExpiryState(selected.ExpiresAt(), false)
		res := &resolvedCredential{
			Selected: credentialCandidate{Namespace: credNamespaceLive, Path: selected.Path(), LiveQuota: selected, State: state, ExpiresAt: expires},
			Explicit: true,
		}
		for _, ns := range credNamespaces {
			if c := l.inspect(ns, provider, name); c.Found() {
				res.Alternatives = append(res.Alternatives, c)
			}
		}
		return res, nil
	}
	if provider == "agy" {
		goos := l.LiveOS
		if goos == "" {
			goos = runtime.GOOS
		}
		if goos != "linux" && goos != "darwin" {
			return nil, fmt.Errorf("agy live quota inspection requires Linux or macOS file-backed credentials; use /usage inside the selected agy account")
		}
	}
	paths := l.candidatePaths(credNamespaceLive, provider, name)
	if len(paths) == 0 {
		return nil, fmt.Errorf("cannot resolve live %s credential path", provider)
	}
	vaultPath := filepath.Join(l.VaultDir, provider, name, "auth.json")
	if provider == "agy" {
		vaultPath = filepath.Join(l.VaultDir, provider, name, "antigravity-oauth-token")
	}
	locator, err := usage.NativeLiveCredentialLocator(provider, paths[0], vaultPath)
	if err != nil {
		return nil, fmt.Errorf("%s/%s: --source live (%s): %w", provider, name, paths[0], err)
	}
	state, expiresAt := l.credentialState(provider, paths[0])
	res := &resolvedCredential{
		Selected: credentialCandidate{Namespace: credNamespaceLive, Path: paths[0], Token: locator, State: state, ExpiresAt: expiresAt},
		Explicit: true,
	}
	for _, ns := range credNamespaces {
		if c := l.inspect(ns, provider, name); c.Found() {
			res.Alternatives = append(res.Alternatives, c)
		}
	}
	return res, nil
}

func othersThan(found []credentialCandidate, namespace string) []credentialCandidate {
	var out []credentialCandidate
	for _, c := range found {
		if c.Namespace != namespace {
			out = append(out, c)
		}
	}
	return out
}

func whereElse(found []credentialCandidate) string {
	if len(found) == 0 {
		return ""
	}
	names := make([]string, 0, len(found))
	for _, c := range found {
		names = append(names, c.Namespace)
	}
	return " (present in: " + strings.Join(names, ", ") + ")"
}

// AmbiguityError renders the refusal described at the top of this file: what
// was found where, and the exact commands that disambiguate it.
func (r *resolvedCredential) AmbiguityError(provider, name string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "profile %q is ambiguous for %s: the %s credential is %s, but ",
		name, provider, r.Selected.Namespace, r.Selected.State)
	parts := make([]string, 0, len(r.Healthier))
	for _, alt := range r.Healthier {
		parts = append(parts, fmt.Sprintf("the %s one is %s", alt.Namespace, alt.State))
	}
	b.WriteString(strings.Join(parts, " and "))
	b.WriteString(".\n")
	fmt.Fprintf(&b, "caam limits reads the %s namespace by default and will not report a routing verdict from the stale copy.\n", credNamespaceVault)
	b.WriteString("Choose the source explicitly:\n")
	for _, alt := range r.Healthier {
		fmt.Fprintf(&b, "  caam limits %s --profile %s --source %s\n", provider, name, alt.Namespace)
	}
	fmt.Fprintf(&b, "  caam limits %s --profile %s --source %s", provider, name, r.Selected.Namespace)
	return fmt.Errorf("%s", b.String())
}

// report renders the resolution for the limits JSON output.
func (r *resolvedCredential) report() *usage.CredentialSource {
	if r == nil {
		return nil
	}
	out := &usage.CredentialSource{
		Namespace: r.Selected.Namespace,
		Path:      r.Selected.Path,
		State:     r.Selected.State,
		Explicit:  r.Explicit,
	}
	healthier := map[string]bool{}
	for _, alt := range r.Healthier {
		healthier[alt.Namespace] = true
	}
	for _, alt := range r.Alternatives {
		out.Alternatives = append(out.Alternatives, usage.CredentialAlternative{
			Namespace: alt.Namespace,
			Path:      alt.Path,
			State:     alt.State,
			Healthier: healthier[alt.Namespace],
		})
	}
	return out
}

// describe is the human-facing one-liner (plus alternatives) printed above the
// limits table so the operator can see which copy was read.
func (r *resolvedCredential) describe(provider, name string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s/%s: read from the %s namespace (%s, %s)",
		provider, name, r.Selected.Namespace, r.Selected.State, r.Selected.Path)
	for _, alt := range r.Alternatives {
		fmt.Fprintf(&b, "\n  also present in %s: %s (%s)", alt.Namespace, alt.State, alt.Path)
	}
	if len(r.Alternatives) > 0 && !r.Explicit {
		fmt.Fprintf(&b, "\n  credentials are never copied between namespaces; select one with --source")
	}
	return b.String()
}

// namespaceProfileNames lists the profile names a namespace holds for a
// provider. It backs `--source <ns>` without `--profile`.
func namespaceProfileNames(l credentialLookup, namespace, provider string) ([]string, error) {
	var names []string
	switch namespace {
	case credNamespaceLive:
		return nil, fmt.Errorf("--source live requires --profile to verify the live account against its saved identity")
	case credNamespaceVault:
		profiles, err := authfile.NewVault(l.VaultDir).ListCandidates(provider)
		if err != nil {
			return nil, err
		}
		names = profiles
	case credNamespaceIsolated:
		if l.Profiles == nil {
			return nil, nil
		}
		profs, err := l.Profiles.List(provider)
		if err != nil {
			return nil, err
		}
		for _, p := range profs {
			names = append(names, p.Name)
		}
	case credNamespaceShallow:
		if l.Shallow == nil {
			return nil, nil
		}
		profs, err := l.Shallow.List()
		if err != nil {
			return nil, err
		}
		for _, p := range profs {
			if resolved, err := l.Shallow.ResolveProvider(p.Name); err == nil && shallow.NormalizeProvider(resolved) == provider {
				names = append(names, p.Name)
			}
		}
	}
	candidates := make([]string, 0, len(names))
	for _, name := range names {
		if authfile.IsAutoSelectableProfile(name) {
			candidates = append(candidates, name)
		}
	}
	sort.Strings(candidates)
	return candidates, nil
}
