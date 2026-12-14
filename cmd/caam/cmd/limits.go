package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/logs"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/shallow"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/usage"
)

var limitsCmd = &cobra.Command{
	Use:   "limits [provider]",
	Short: "Fetch real-time rate limit usage from provider APIs",
	Long: `Fetch real-time rate limit and usage data from provider APIs.

This command queries the provider's API to get current rate limit utilization,
which is useful for deciding when to switch accounts. It also parses local logs
to estimate token burn rate and predict when limits will be hit.

Live limit fetching is available for claude, codex, grok, cursor, and agy.

On Linux (agy >= 1.1.11) and macOS (agy >= 1.5.22), Antigravity quota is read
through the native agy CLI in a private home with AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1
and only the selected access credential, without renewing its grant, consulting
the macOS login keychain, opening a login, or sending a model prompt. Older or
unrecognized macOS agy binaries fail closed. It reports the five-hour and weekly
allowances for each model group. --model gemini or --model claude selects a
group; an omitted model considers every group. On Windows, native system-keyring
selection cannot yet be isolated; caam reports quota unavailable and directs you
to /usage inside agy.

Examples:
  caam limits                     # Show limits for all supported providers
  caam limits claude              # Show Claude limits only
  caam limits codex               # Show Codex limits only
  caam limits grok                # Show Grok billing for each saved profile
  caam limits cursor              # Show Cursor limit status for each saved profile
  caam limits agy --model gemini  # Show Antigravity's Gemini quota group
  caam limits --profile work      # Show limits for a specific profile
  caam limits --format json       # Output as JSON
  caam limits --best              # Show the best profile for rotation
  caam limits claude --model fable --best   # Best profile for Fable work specifically
  caam limits codex --rank earliest-reset-headroom --format json   # Which seat to spend next
  caam limits claude --cached     # Offline: read the snapshot Claude Code cached on disk
  caam limits claude --profile work --source isolated   # Read a specific credential store
  caam limits grok --profile work --source live         # Read the same account's current host login
  caam limits cursor --profile work --source live --format json
  caam limits claude --profile work --source live       # Read verified native renewal
  caam limits codex --profile work --source live        # Keep the selected workspace
  caam limits agy --profile work --source live --model gemini  # Linux: follow native renewal

Claude reports a separate weekly allowance per model on top of the 5-hour and
weekly windows. The SCOPED column shows the per-model allowance closest to its
cap; --model narrows scores and eligibility to the allowance for one model, so
an account out of Fable capacity is still offered for Sonnet work.

When Claude reports banked limit resets, the table also shows reset-credit
counts by kind and their next expiry. JSON includes usage.reset_credits with
display-safe grant details. This inventory is read-only: caam never redeems a
reset, and unspent reset credits do not change quota scores or account eligibility.
If the provider declines reset inventory, its reason is shown while ordinary
usage remains available. --cached reads the same inventory from the saved snapshot.

Credential namespaces (--source)
--------------------------------
One profile name can exist in three unrelated stores: the "vault" (the
backup/activate store), an "isolated" profile (its own HOME and XDG config
dir, which is where an in-app /login under "caam exec" writes), and a
"shallow" HOME. --profile reads the vault by default; output now always names
the namespace and path it read, lists the other namespaces holding the same
name, and refuses to report a verdict when an unselected namespace holds a
strictly healthier credential. Pass --source vault|isolated|shallow to choose
explicitly. Credentials are never copied between namespaces.

--source live reads the host's current login for Claude, Codex, Grok, Cursor
and Antigravity.
It requires a provider and --profile, and verifies that the live credential
belongs to that saved account. Unknown or different identities are refused.
This follows native token rotation without repeatedly backing up the login.
It does not change the vault, native credentials or saved health. Claude honors
CLAUDE_CONFIG_DIR and the native keychain authority. A renewed Claude token pair
requires matching token-bound account and organization proof; an identity-only
provider read can verify the current grant against the saved profile's proof.
Codex honors CODEX_HOME and requires the same selected workspace plus an exact
token pair or unchanged refresh token. Matching labels or unsigned token claims
alone do not admit another grant. API-key, helper, external-store and custom
backend selections cannot supply Claude/Codex subscription quota here.
Cursor uses its platform
credential path; Grok honors GROK_HOME. Antigravity honors GEMINI_HOME on Linux
and requires the same selected grant or an unchanged renewal token, with no
conflicting account evidence. Matching email labels alone are insufficient.
The saved source and the captured live credential must remain unchanged while
the quota command runs; a newer native renewal requires retrying the read.

Offline mode (--cached)
-----------------------
--cached answers the same question without the network and without presenting
any token: Claude Code caches the usage figures it last received in each
account's own .claude.json, and --cached reads those files. Only Claude keeps
such a cache.

The snapshot only moves when that account itself runs a session, so a profile
you are not currently using can be hours or days stale — or have no cache at
all. Every row therefore reports its snapshot's age in an AS OF column, and a
profile with nothing cached is reported as "no cached data" and excluded from
--best rather than being shown as 0% used.

Rank modes (--rank)
-------------------
--best answers "which seat is idlest", which is the right question for
rotating away from a seat you are burning and the wrong one for handing a seat
to new work: the idlest seat is usually the reserve you meant to keep.

--rank earliest-reset-headroom answers the second question instead. Among
seats whose included allowance is still under the headroom ceiling it prefers
the one whose allowance refreshes SOONEST, so quota that is about to be lost
is spent first and a later-resetting seat is preserved. Seats running on paid
credits rank last, and a seat whose limits could not be read — or that is
missing the model-scoped row a named --model needs — is reported ineligible
with a reason rather than being treated as spare capacity. When nothing is
selectable the command exits non-zero and says why, because falling through to
a static pin is the failure this mode exists to prevent.

It sorts on the reset time of the longest allowance a seat reports (its weekly
cap, not the five-hour window that rolls over by itself), which is the quota
actually at risk of expiring unused. That differs from "caam precheck --policy
drain", which ranks on the soonest reset of any window.

--rank availability names the historical --best ordering explicitly.

The ceiling defaults to stealth.rotation.drain_headroom_ceiling (95 if unset)
and --headroom overrides it for one call. This is a read-only ranking: it
activates nothing and never touches a running session.`,
	RunE: runLimits,
}

func init() {
	rootCmd.AddCommand(limitsCmd)
	limitsCmd.Flags().StringP("profile", "p", "", "specific profile to check")
	limitsCmd.Flags().String("format", "table", "output format: table, json")
	limitsCmd.Flags().Bool("best", false, "show only the best profile for rotation")
	limitsCmd.Flags().Float64("threshold", 0.8, "utilization threshold for rotation (0-1)")
	limitsCmd.Flags().Bool("recommend", false, "show smart rotation recommendations")
	limitsCmd.Flags().Bool("forecast", false, "show usage forecasts and optimal switch times")
	limitsCmd.Flags().String("model", "", "model the work will run on (e.g. opus, fable); scores and eligibility then honor that model's own quota")
	limitsCmd.Flags().String("source", "", "credential namespace: vault (default), isolated, shallow, or live (requires --profile; agy is Linux-only)")
	limitsCmd.Flags().Bool("cached", false, "read the usage snapshot Claude Code cached on disk instead of querying the API (offline, presents no token; claude only)")
	addLimitsRankFlags(limitsCmd)
}

func runLimits(cmd *cobra.Command, args []string) error {
	// Initialize log scanners for burn rate calculation.
	scanner := logs.NewMultiScanner()
	scanner.Register("claude", logs.NewClaudeScanner())
	scanner.Register("codex", logs.NewCodexScanner())
	scanner.Register("gemini", logs.NewGeminiScanner())

	return runLimitsWithFetcher(cmd, args, usage.NewMultiProfileFetcher(usage.WithLogScanner(scanner)))
}

func runLimitsWithFetcher(cmd *cobra.Command, args []string, fetcher *usage.MultiProfileFetcher) error {
	profileArg, _ := cmd.Flags().GetString("profile")
	format, _ := cmd.Flags().GetString("format")
	showBest, _ := cmd.Flags().GetBool("best")
	threshold, _ := cmd.Flags().GetFloat64("threshold")
	if math.IsNaN(threshold) || math.IsInf(threshold, 0) || threshold < 0 || threshold > 1 {
		cmd.SilenceUsage = true
		return fmt.Errorf("--threshold must be a finite number between 0 and 1")
	}
	showRecommend, _ := cmd.Flags().GetBool("recommend")
	showForecast, _ := cmd.Flags().GetBool("forecast")
	model, _ := cmd.Flags().GetString("model")
	source, _ := cmd.Flags().GetString("source")
	cached, _ := cmd.Flags().GetBool("cached")

	rankMode, _ := cmd.Flags().GetString("rank")
	rankMode = strings.TrimSpace(rankMode)

	source = strings.ToLower(strings.TrimSpace(source))
	if source != "" && !ValidCredNamespace(source) {
		return fmt.Errorf("unknown --source %q (want one of: %s)", source, credentialSourceNames)
	}
	if source == credNamespaceLive {
		if len(args) != 1 || !isLimitsProvider(strings.ToLower(args[0])) {
			return fmt.Errorf("--source live requires one provider: %s", strings.Join(limitsProviders, ", "))
		}
		if strings.TrimSpace(profileArg) == "" {
			return fmt.Errorf("--source live requires --profile to verify the live account against its saved identity")
		}
		if cached {
			return fmt.Errorf("--source live is unavailable with --cached: live quota requires a current provider measurement")
		}
	}

	// --best and --rank answer different questions ("which seat is idlest"
	// versus "which seat should new work spend"). Asking both at once has no
	// single right answer, so say so instead of silently picking one.
	if rankMode != "" && showBest {
		return fmt.Errorf("--rank and --best are alternatives: --best is the idlest-seat answer, --rank ranks seats for new work (use --rank availability for the --best ordering)")
	}

	// Validate the rank flags before spending a minute on API calls.
	var rankOpts usage.RankOptions
	if rankMode != "" {
		// Ranking asks "which of these interchangeable seats should new work
		// spend". Seats of different providers are not interchangeable, and a
		// reset time on a Claude seat says nothing about a Codex one, so a
		// mixed pool has no meaningful order. Require the provider.
		if len(args) == 0 {
			cmd.SilenceUsage = true
			return fmt.Errorf("--rank needs a provider (%s): seats of different providers are not interchangeable, so ranking them together has no meaning",
				strings.Join(limitsProviders, " or "))
		}
		var err error
		if rankOpts, err = rankOptionsFromFlags(cmd, strings.ToLower(args[0]), model); err != nil {
			cmd.SilenceUsage = true
			return err
		}
	}

	// Live limit fetching only has API support for a subset of providers (those
	// with credential readers + API fetchers). Be explicit about scope: default
	// to the supported set, and reject an explicit unsupported provider with a
	// clear message rather than silently returning empty data (issue #32).
	var providers []string
	if len(args) > 0 {
		p := strings.ToLower(args[0])
		if !isLimitsProvider(p) {
			return fmt.Errorf("limits not supported for provider: %s (supported: %s)", p, strings.Join(limitsProviders, ", "))
		}
		providers = []string{p}
	} else {
		providers = append([]string(nil), limitsProviders...)
	}

	// Only Claude keeps a usage snapshot on disk, so --cached has nothing to
	// read for anyone else. Say so instead of silently returning empty rows.
	if cached {
		for _, p := range providers {
			if p != "claude" {
				return fmt.Errorf("--cached is claude-only: %s keeps no usage snapshot on disk (drop --cached to query its API)", p)
			}
		}
	}

	parent := cmd.Context()
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, 60*time.Second)
	defer cancel()

	vaultDir := getVaultDir()
	out := cmd.OutOrStdout()
	lookup := buildCredentialLookup(vaultDir)
	lookup.Context = ctx
	now := time.Now()
	var sourceNotes []string

	allResults := make([]usage.ProfileUsage, 0)

	for _, provider := range providers {
		if profileArg != "" {
			// A single named profile: resolve WHICH credential namespace the
			// name means before reading anything (issue #100).
			res, err := resolveProfileCredential(lookup, provider, profileArg, source)
			if err != nil {
				if source == credNamespaceLive {
					cmd.SilenceUsage = true
					return err
				}
				if format != "json" {
					fmt.Fprintf(out, "%s/%s: %v\n", provider, profileArg, err)
				}
				continue
			}
			// A strictly healthier copy elsewhere means the default namespace
			// would produce a verdict a controller must not act on. Refuse.
			if len(res.Healthier) > 0 {
				// The message IS the guidance; cobra's usage block would bury it.
				cmd.SilenceUsage = true
				return res.AmbiguityError(provider, profileArg)
			}
			sourceNotes = append(sourceNotes, res.describe(provider, profileArg))

			var results []usage.ProfileUsage
			if cached {
				results = []usage.ProfileUsage{cachedProfileUsage(provider, profileArg, res.Selected.ClaudeJSON, now)}
			} else {
				results = fetchLimitsUsage(ctx, fetcher, vaultDir, provider, res.Selected.Namespace, map[string]usage.ProfileCredential{
					profileArg: {AccessToken: res.Selected.Token, AccountID: res.Selected.AccountID, LiveQuota: res.Selected.LiveQuota},
				})
			}
			report := res.report()
			for i := range results {
				results[i].CredentialSource = report
			}
			allResults = append(allResults, results...)
			continue
		}

		if cached || source != "" {
			// Every profile in one namespace. The default namespace is the
			// vault, which is what the historical all-profiles path read.
			ns := source
			if ns == "" {
				ns = credNamespaceVault
			}
			names, err := namespaceProfileNames(lookup, ns, provider)
			if err != nil {
				if format != "json" {
					fmt.Fprintf(out, "%s: error listing %s profiles: %v\n", provider, ns, err)
				}
				continue
			}
			credentials := make(map[string]usage.ProfileCredential, len(names))
			for _, name := range names {
				if cached {
					// An offline read needs no credential at all — that is
					// the point of it — so do not open one.
					allResults = append(allResults, cachedProfileUsage(provider, name, lookup.claudeJSONPath(ns, provider, name), now))
					continue
				}
				c := lookup.inspect(ns, provider, name)
				if !c.Found() {
					continue
				}
				credentials[name] = usage.ProfileCredential{AccessToken: c.Token, AccountID: c.AccountID}
			}
			if len(credentials) > 0 {
				// Fetch the namespace as one batch so every profile shares the
				// provider's burn-rate log scan (issue #139).
				allResults = append(allResults, fetchLimitsUsage(ctx, fetcher, vaultDir, provider, ns, credentials)...)
			}
			continue
		}

		// Fetch for all profiles
		credentials, err := usage.LoadProfileCredentials(vaultDir, provider)
		if err != nil {
			if format != "json" {
				fmt.Fprintf(out, "%s: error loading credentials: %v\n", provider, err)
			}
			continue
		}
		sourceNotes = append(sourceNotes, nativeProfilesWithoutCredentialNotes(vaultDir, provider, credentials)...)
		if len(credentials) == 0 {
			continue
		}

		results := fetchLimitsUsage(ctx, fetcher, vaultDir, provider, credNamespaceVault, credentials)
		allResults = append(allResults, results...)
	}

	if format != "json" && len(sourceNotes) > 0 {
		for _, note := range sourceNotes {
			fmt.Fprintln(out, note)
		}
		fmt.Fprintln(out)
	}

	// A model-scoped quota only binds the model it is scoped to, so ranking
	// and eligibility re-sort around the model the work will run on when the
	// caller names one (issue #97).
	if model != "" {
		sortResultsForModel(allResults, model)
	}

	if rankMode != "" {
		return runLimitsRank(cmd, out, format, allResults, rankOpts)
	}

	if showBest {
		return renderBestProfile(out, format, allResults, threshold, model)
	}

	if showRecommend {
		return renderRecommendations(out, format, allResults, threshold, model)
	}

	if showForecast {
		return renderForecast(out, format, allResults, model)
	}

	return renderLimits(out, format, allResults, model)
}

// sortResultsForModel re-ranks profiles by their availability for one model.
// MultiProfileFetcher sorts by the model-agnostic score, which counts every
// scoped quota; with a model in hand only that model's own quota should.
func sortResultsForModel(results []usage.ProfileUsage, model string) {
	sort.SliceStable(results, func(i, j int) bool {
		scoreI, scoreJ := 0, 0
		if results[i].Usage != nil {
			scoreI = results[i].Usage.AvailabilityScoreForModel(model)
		}
		if results[j].Usage != nil {
			scoreJ = results[j].Usage.AvailabilityScoreForModel(model)
		}
		if scoreI == scoreJ {
			return results[i].ProfileName < results[j].ProfileName
		}
		return scoreI > scoreJ
	})
}

// limitsProviders are the providers with live limit/usage API support.
var limitsProviders = []string{"claude", "codex", "grok", "cursor", "agy"}

func isLimitsProvider(p string) bool {
	for _, lp := range limitsProviders {
		if lp == p {
			return true
		}
	}
	return false
}

// buildCredentialLookup wires the three credential namespaces from caam's
// process globals. It is separate from the resolver itself so tests can build
// a lookup over temp directories without touching globals.
func buildCredentialLookup(vaultDir string) credentialLookup {
	l := credentialLookup{VaultDir: vaultDir, Profiles: profileStore}
	if home, err := os.UserHomeDir(); err == nil {
		l.LiveHome = home
	}
	if mgr, err := shallow.NewManager("", ""); err == nil {
		l.Shallow = mgr
	}
	l.ActiveName = func(provider string) string {
		if vault == nil {
			return ""
		}
		get, ok := tools[provider]
		if !ok {
			return ""
		}
		name, err := vault.ActiveProfile(get())
		if err != nil {
			return ""
		}
		return name
	}
	return l
}

// cachedProfileUsage builds one row from the usage snapshot Claude Code left
// in a profile's .claude.json.
//
// A profile with no snapshot is a row with an explicit "no cached data" error
// rather than an all-zero row: zero would read as "this account is idle and
// the best one to switch to", which is exactly the wrong conclusion, and the
// error also keeps it out of --best and the recommendations.
func cachedProfileUsage(provider, name, claudeJSON string, now time.Time) usage.ProfileUsage {
	row := usage.ProfileUsage{Provider: provider, ProfileName: name}
	if claudeJSON == "" {
		row.Usage = &usage.UsageInfo{
			Provider: provider, ProfileName: name, Source: usage.SourceCache,
			Error: usage.ErrNoCachedUsage.Error(),
		}
		return row
	}
	info, err := usage.ReadCachedClaudeUsage(claudeJSON, now)
	if err != nil {
		// A file that exists but does not parse is a real problem worth
		// surfacing; an absent or snapshot-less one is the ordinary state.
		msg := usage.ErrNoCachedUsage.Error()
		if !errors.Is(err, usage.ErrNoCachedUsage) {
			msg = err.Error()
		}
		// A decoded snapshot can retain useful measurements and its original
		// age while refusing quota-based selection. Keep that evidence and its
		// degraded status rather than replacing the whole row with an error.
		if info == nil {
			info = &usage.UsageInfo{}
		}
		if info.Error == "" {
			info.Error = msg
		}
	}
	info.Provider = provider
	info.ProfileName = name
	info.Source = usage.SourceCache
	row.Usage = info
	return row
}

// nativeProfilesWithoutCredentialNotes names the saved native profiles
// that LoadProfileCredentials skipped because the vault copy has no usable
// auth.json. A backup taken by an older caam can hold only cli-config.json;
// without this note such a profile vanishes from the table and the command
// reports "No profiles found" (GH #109).
func nativeProfilesWithoutCredentialNotes(vaultDir, provider string, loaded map[string]usage.ProfileCredential) []string {
	if provider != "grok" && provider != "cursor" && provider != "agy" {
		return nil
	}
	entries, err := os.ReadDir(filepath.Join(vaultDir, provider))
	if err != nil {
		return nil
	}
	var notes []string
	credentialName := "auth.json"
	if provider == "agy" {
		credentialName = "antigravity-oauth-token"
	}
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() || !authfile.IsAutoSelectableProfile(name) {
			continue
		}
		if _, ok := loaded[name]; ok {
			continue
		}
		notes = append(notes, fmt.Sprintf(
			"%s/%s: skipped, the saved profile has no %s with an access token (re-run `caam backup %s %s` while logged in to that account)",
			provider, name, credentialName, provider, name))
	}
	return notes
}

// cursorTeamPoolNotes describes the team on-demand pool for cursor rows that
// report one. The pool is shared by the whole team, so it can run out while
// the member's own included usage and on-demand figures still look fine.
func cursorTeamPoolNotes(results []usage.ProfileUsage) []string {
	var notes []string
	for _, r := range results {
		if r.Provider != "cursor" || r.Usage == nil || r.Usage.Billing == nil {
			continue
		}
		b := r.Usage.Billing
		if b.TeamPoolCapCents == nil || *b.TeamPoolCapCents <= 0 {
			continue
		}
		dollars := func(c int64) string { return fmt.Sprintf("$%d.%02d", c/100, c%100) }
		used := "unknown"
		if b.TeamPoolUsedCents != nil {
			used = dollars(*b.TeamPoolUsedCents)
		}
		remaining := ""
		if b.TeamPoolRemainingCents != nil {
			remaining = fmt.Sprintf(", %s left", dollars(*b.TeamPoolRemainingCents))
		}
		notes = append(notes, fmt.Sprintf("cursor/%s: team on-demand pool %s of %s used%s",
			r.ProfileName, used, dollars(*b.TeamPoolCapCents), remaining))
	}
	return notes
}

// claudeResetCreditNotes keeps optional reset inventory separate from measured
// headroom. A banked reset still requires an operator to redeem it, and a grant
// can be available in the inventory without being usable at this moment.
func claudeResetCreditNotes(results []usage.ProfileUsage) []string {
	var notes []string
	for _, row := range results {
		if row.Provider != "claude" || row.Usage == nil || row.Usage.ResetCredits == nil {
			continue
		}
		credits := row.Usage.ResetCredits
		prefix := fmt.Sprintf("claude/%s: ", row.ProfileName)
		readiness := "usable now"
		if row.Usage.Source == usage.SourceCache {
			readiness = "usable at snapshot"
		}
		if !credits.Eligible {
			note := "not eligible"
			if credits.IneligibleReason != "" {
				// Provider text is untrusted terminal content. Quote it so
				// control characters cannot rewrite the surrounding output.
				note += fmt.Sprintf(" (%q)", credits.IneligibleReason)
			}
			notes = append(notes, prefix+note)
			continue
		}
		if credits.AvailableCount == 0 {
			notes = append(notes, prefix+"none available")
			continue
		}

		var parts []string
		for _, kind := range []string{usage.ResetCreditFull, usage.ResetCreditFable, usage.ResetCreditSession, usage.ResetCreditOther} {
			count := credits.ByKind[kind]
			if count <= 0 {
				continue
			}
			var expiry time.Time
			usable, unknown := 0, 0
			for _, grant := range credits.Grants {
				if grant.Kind != kind {
					continue
				}
				if !grant.EndsAt.IsZero() && (expiry.IsZero() || grant.EndsAt.Before(expiry)) {
					expiry = grant.EndsAt
				}
				if grant.UsableNow == nil {
					unknown += grant.ResetsLeft
				} else if *grant.UsableNow {
					usable += grant.ResetsLeft
				}
			}
			part := fmt.Sprintf("%d %s", count, kind)
			var details []string
			if !expiry.IsZero() {
				details = append(details, "next expiry "+expiry.UTC().Format("2006-01-02 15:04 UTC"))
			}
			if unknown == 0 {
				details = append(details, fmt.Sprintf("%d %s", usable, readiness))
			} else if usable > 0 {
				details = append(details, fmt.Sprintf("at least %d %s", usable, readiness))
			}
			if len(details) > 0 {
				part += " (" + strings.Join(details, "; ") + ")"
			}
			parts = append(parts, part)
		}
		notes = append(notes, prefix+strings.Join(parts, ", "))
	}
	return notes
}

func getVaultDir() string {
	if vault != nil {
		return vault.BasePath()
	}
	return authfile.DefaultVaultPath()
}

func renderLimits(w io.Writer, format string, results []usage.ProfileUsage, model string) error {
	format = strings.ToLower(strings.TrimSpace(format))

	switch format {
	case "json":
		data, err := json.MarshalIndent(results, "", "  ")
		if err != nil {
			return err
		}
		fmt.Fprintln(w, string(data))
		return nil

	case "table", "":
		if len(results) == 0 {
			fmt.Fprintln(w, "No profiles found.")
			return nil
		}

		// An AS OF column appears only for offline reads: for a live fetch
		// every row is seconds old and the column would be noise, while for a
		// cached read the age IS the caveat.
		offline := false
		for _, r := range results {
			if r.Usage != nil && r.Usage.Source == usage.SourceCache {
				offline = true
				break
			}
		}

		if offline {
			fmt.Fprintln(w, "Rate Limit Usage (cached on disk by Claude Code — no network, no token presented)")
		} else {
			fmt.Fprintln(w, "Rate Limit Usage")
		}
		fmt.Fprintln(w, "──────────────────────────────────────────────────────────────────────────────────────────")

		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		header := "PROFILE\tSCORE\tPRIMARY\tSECONDARY\tSCOPED\tRESETS IN\tBURN/HR\tDEPLETES\tSTATUS"
		if offline {
			header += "\tAS OF"
		}
		fmt.Fprintln(tw, header)

		now := time.Now()
		for _, r := range results {
			profileName := fmt.Sprintf("%s/%s", r.Provider, r.ProfileName)
			score := "-"
			primary := "-"
			secondary := "-"
			scoped := "-"
			resetsIn := "-"
			status := "unknown"
			burnRate := "-"
			depletesIn := "-"

			if r.Usage != nil {
				noData := r.Usage.Error == usage.ErrNoCachedUsage.Error()

				switch {
				case noData:
					// Not a failure: this account simply has not refreshed a
					// snapshot yet. Never render it as 0% used.
					status = "no cached data"
				case r.Usage.Error != "":
					status = "error: " + truncate(r.Usage.Error, 20)
				case r.Usage.QuotaStatus == usage.QuotaDegraded:
					status = "degraded"
				case r.Usage.QuotaStatus == usage.QuotaUnavailable:
					status = "unavailable"
				default:
					status = "ok"
				}

				// A row with no numeric quota scores nothing. Running the
				// availability scorer over an unmeasured window would return
				// a perfect 100 and present that account as the idlest one.
				if !noData && r.Usage.NumericQuotaKnown() {
					score = strconv.Itoa(r.Usage.AvailabilityScoreForModel(model))
					scoped = formatScopedLimit(r.Usage.ScopedLimit(model))
				}

				primary = formatWindowPercent(r.Usage.PrimaryWindow)
				secondary = formatWindowPercent(r.Usage.SecondaryWindow)

				if ttl := r.Usage.TimeUntilReset(); ttl > 0 {
					resetsIn = formatLimitsDuration(ttl)
				}

				if r.Usage.BurnRate != nil && r.Usage.BurnRate.TokensPerHour > 0 {
					burnRate = formatBurnRate(r.Usage.BurnRate.TokensPerHour)
				}

				if ttl := r.Usage.TimeToDepletion(); ttl > 0 {
					depletesIn = formatLimitsDuration(ttl)
					// Add warning indicator for imminent depletion
					if ttl < 30*time.Minute {
						depletesIn += " ⚠️"
					}
				}
			}

			if offline {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
					profileName, score, primary, secondary, scoped, resetsIn, burnRate, depletesIn, status,
					formatCacheAge(r.Usage, now))
			} else {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
					profileName, score, primary, secondary, scoped, resetsIn, burnRate, depletesIn, status)
			}
		}

		tw.Flush()
		for _, row := range results {
			if row.Provider != "agy" || row.Usage == nil {
				continue
			}
			if row.Usage.Error != "" {
				fmt.Fprintf(w, "agy/%s: %s\n", row.ProfileName, row.Usage.Error)
				continue
			}
			for _, window := range row.Usage.ScopedWindows {
				if window == nil {
					continue
				}
				reset := "window not started"
				if !window.ResetsAt.IsZero() {
					reset = window.ResetsAt.Format(time.RFC3339)
				}
				fmt.Fprintf(w, "agy/%s: %s (%s): %.1f%% used; reset %s\n", row.ProfileName, window.Label,
					formatLimitsDuration(window.WindowDuration), 100*window.Utilization, reset)
			}
		}
		if notes := claudeResetCreditNotes(results); len(notes) > 0 {
			fmt.Fprintln(w)
			fmt.Fprintln(w, "Claude reset credits (reported inventory; redemption is manual)")
			for _, note := range notes {
				fmt.Fprintln(w, note)
			}
		}
		if notes := cursorTeamPoolNotes(results); len(notes) > 0 {
			fmt.Fprintln(w)
			for _, note := range notes {
				fmt.Fprintln(w, note)
			}
		}
		if offline {
			fmt.Fprintln(w)
			fmt.Fprintln(w, "Figures are as cached by Claude Code and only move when that account itself runs a")
			fmt.Fprintln(w, "session; \"no cached data\" means the account has none yet, not that it is idle.")
		}
		return nil

	default:
		return fmt.Errorf("unsupported format: %s", format)
	}
}

// formatWindowPercent renders a window's utilization. A window that had
// already rolled over when the figures were read is marked, so an honest 0%
// from a stale snapshot is not mistaken for a measured one.
func formatWindowPercent(w *usage.UsageWindow) string {
	if w == nil || w.Unmeasured {
		return "-"
	}
	if w.Rolled {
		return "0% (rolled)"
	}
	if w.Label != "" {
		return fmt.Sprintf("%s %d%%", w.Label, w.UsedPercent)
	}
	return fmt.Sprintf("%d%%", w.UsedPercent)
}

// formatCacheAge renders how stale a cached snapshot is. A snapshot with no
// timestamp of its own reports "unknown" rather than "0s ago".
func formatCacheAge(u *usage.UsageInfo, now time.Time) string {
	if u == nil {
		return "-"
	}
	if u.Error == usage.ErrNoCachedUsage.Error() {
		return "-"
	}
	age, ok := u.CacheAge(now)
	if !ok {
		return "unknown"
	}
	return formatLimitsDuration(age) + " ago"
}

// formatScopedLimit renders the model-scoped quota closest to its cap, e.g.
// "Fable 100%". A profile with no per-model quota reports "-".
func formatScopedLimit(w *usage.UsageWindow) string {
	if w == nil {
		return "-"
	}
	return fmt.Sprintf("%s %d%%", scopedLabel(w), w.UsedPercent)
}

// scopedLabel names the model a window is scoped to, for windows the provider
// reported without a display name.
func scopedLabel(w *usage.UsageWindow) string {
	if w != nil {
		if w.Label != "" {
			return w.Label
		}
		if w.ModelID != "" {
			return w.ModelID
		}
	}
	return "model quota"
}

// formatBurnRate formats tokens per hour in a compact way.
func formatBurnRate(tokensPerHour float64) string {
	if tokensPerHour >= 1_000_000 {
		return fmt.Sprintf("%.1fM", tokensPerHour/1_000_000)
	} else if tokensPerHour >= 1_000 {
		return fmt.Sprintf("%.1fK", tokensPerHour/1_000)
	}
	return fmt.Sprintf("%.0f", tokensPerHour)
}

func renderBestProfile(w io.Writer, format string, results []usage.ProfileUsage, threshold float64, model string) error {
	// Filter to profiles that are available. A degraded or unavailable row is
	// not available: its percentage was not measured, so it is not the best
	// seat and it is not a reason to switch.
	var usable, available []usage.ProfileUsage
	for _, r := range results {
		if !r.Usage.QuotaKnownForModel(model, time.Now()) || r.Usage.IsNearLimitForModel(1, model) {
			continue
		}
		usable = append(usable, r)
		if !r.Usage.IsNearLimitForModel(threshold, model) {
			available = append(available, r)
		}
	}

	if len(available) == 0 {
		// The threshold is advisory. A hard provider cap is not: fallback
		// may choose a busy account only while every applicable quota remains.
		available = usable
	}
	// Cached and explicit-source reads arrive in profile-name order. Sort
	// this owned candidate slice rather than relying on a fetcher's ordering
	// or changing the caller's rows.
	sortResultsForModel(available, model)

	format = strings.ToLower(strings.TrimSpace(format))

	switch format {
	case "json":
		if len(available) == 0 {
			fmt.Fprintln(w, "null")
			return nil
		}
		data, err := json.MarshalIndent(available[0], "", "  ")
		if err != nil {
			return err
		}
		fmt.Fprintln(w, string(data))
		return nil

	case "table", "":
		if len(available) == 0 {
			fmt.Fprintln(w, "No available profiles found.")
			return nil
		}

		best := available[0]
		fmt.Fprintf(w, "Best profile: %s/%s (score: %d)\n",
			best.Provider, best.ProfileName, best.Usage.AvailabilityScoreForModel(model))

		if scoped := best.Usage.ScopedLimit(model); scoped != nil {
			fmt.Fprintf(w, "  Model-scoped window: %s used\n", formatScopedLimit(scoped))
		}

		if best.Usage.PrimaryWindow != nil {
			fmt.Fprintf(w, "  Primary window: %d%% used, resets in %s\n",
				best.Usage.PrimaryWindow.UsedPercent,
				formatLimitsDuration(time.Until(best.Usage.PrimaryWindow.ResetsAt)))
		}

		if best.Usage.SecondaryWindow != nil {
			fmt.Fprintf(w, "  Secondary window: %d%% used, resets in %s\n",
				best.Usage.SecondaryWindow.UsedPercent,
				formatLimitsDuration(time.Until(best.Usage.SecondaryWindow.ResetsAt)))
		}

		return nil

	default:
		return fmt.Errorf("unsupported format: %s", format)
	}
}

func formatLimitsDuration(d time.Duration) string {
	if d < 0 {
		return "now"
	}
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	hours := int(d.Hours())
	mins := int(d.Minutes()) % 60
	if hours >= 24 {
		days := hours / 24
		hours = hours % 24
		return fmt.Sprintf("%dd%dh", days, hours)
	}
	return fmt.Sprintf("%dh%dm", hours, mins)
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
}

// Recommendation represents a smart rotation recommendation.
type Recommendation struct {
	Action      string `json:"action"`
	Profile     string `json:"profile"`
	Reason      string `json:"reason"`
	Urgency     string `json:"urgency"` // "now", "soon", "later", "none"
	SwitchIn    string `json:"switch_in,omitempty"`
	CurrentLoad int    `json:"current_load_percent"`
}

// Forecast represents a usage forecast for a profile.
type Forecast struct {
	Profile           string `json:"profile"`
	CurrentPrimary    *int   `json:"current_primary_percent"`
	CurrentSecondary  *int   `json:"current_secondary_percent"`
	CurrentScoped     *int   `json:"current_scoped_percent,omitempty"`
	ScopedLabel       string `json:"scoped_label,omitempty"`
	CurrentLoad       int    `json:"current_load_percent"`
	BindingWindow     string `json:"binding_window"`
	PrimaryResetsIn   string `json:"primary_resets_in"`
	SecondaryResetsIn string `json:"secondary_resets_in"`
	ScopedResetsIn    string `json:"scoped_resets_in,omitempty"`
	NextResetIn       string `json:"next_reset_in,omitempty"`
	Recommendation    string `json:"recommendation"`
}

// limitsBindingWindow identifies the measured restriction relevant to this
// work. ScopedLimit already considers every overlapping model allowance.
func limitsBindingWindow(u *usage.UsageInfo, model string) (*usage.UsageWindow, string) {
	if u == nil {
		return nil, ""
	}
	scoped := u.ScopedLimit(model)
	var binding *usage.UsageWindow
	var label string
	for _, candidate := range []struct {
		window *usage.UsageWindow
		label  string
	}{{u.PrimaryWindow, "Primary"}, {u.SecondaryWindow, "Secondary"}, {scoped, scopedLabel(scoped)}} {
		w := candidate.window
		if w == nil || w.Unmeasured {
			continue
		}
		if binding == nil || max(w.Utilization, float64(w.UsedPercent)/100) > max(binding.Utilization, float64(binding.UsedPercent)/100) {
			binding, label = w, candidate.label
		}
	}
	return binding, label
}

func limitsWindowPercent(w *usage.UsageWindow) int {
	return max(w.UsedPercent, int(w.Utilization*100))
}

func renderRecommendations(w io.Writer, format string, results []usage.ProfileUsage, threshold float64, model string) error {
	format = strings.ToLower(strings.TrimSpace(format))

	recs := generateLimitsRecommendations(results, threshold, model)

	switch format {
	case "json":
		data, err := json.MarshalIndent(recs, "", "  ")
		if err != nil {
			return err
		}
		fmt.Fprintln(w, string(data))
		return nil

	case "table", "":
		if len(recs) == 0 {
			fmt.Fprintln(w, "No rotation recommendations from the available quota measurements.")
			return nil
		}

		fmt.Fprintln(w, "Smart Rotation Recommendations")
		fmt.Fprintln(w, "────────────────────────────────────────────────────────────────")

		for _, rec := range recs {
			urgencyIcon := "ℹ️ "
			switch rec.Urgency {
			case "now":
				urgencyIcon = "🔴"
			case "soon":
				urgencyIcon = "🟡"
			case "later":
				urgencyIcon = "🟢"
			}

			fmt.Fprintf(w, "%s %s: %s\n", urgencyIcon, rec.Action, rec.Profile)
			fmt.Fprintf(w, "   Reason: %s\n", rec.Reason)
			if rec.SwitchIn != "" {
				fmt.Fprintf(w, "   Next reported reset in: %s (refresh usage before selecting)\n", rec.SwitchIn)
			}
			fmt.Fprintln(w)
		}

		return nil

	default:
		return fmt.Errorf("unsupported format: %s", format)
	}
}

func generateLimitsRecommendations(results []usage.ProfileUsage, threshold float64, model string) []Recommendation {
	var recs []Recommendation

	// Group by provider
	byProvider := make(map[string][]usage.ProfileUsage)
	for _, r := range results {
		byProvider[r.Provider] = append(byProvider[r.Provider], r)
	}

	thresholdPct := int(threshold * 100)

	for provider, profiles := range byProvider {
		// Find profiles that need attention
		var nearLimit, healthy []usage.ProfileUsage
		for _, p := range profiles {
			if !p.Usage.QuotaKnownForModel(model, time.Now()) {
				continue
			}
			if p.Usage.IsNearLimitForModel(1, model) || p.Usage.IsNearLimitForModel(threshold, model) {
				nearLimit = append(nearLimit, p)
			} else {
				healthy = append(healthy, p)
			}
		}

		// Generate recommendations
		for _, p := range nearLimit {
			binding, label := limitsBindingWindow(p.Usage, model)
			load := limitsWindowPercent(binding)

			urgency := "soon"
			if load >= 90 {
				urgency = "now"
			}

			switchIn := ""
			if ttl := time.Until(p.Usage.EarliestResetForModel(model)); ttl > 0 {
				switchIn = formatLimitsDuration(ttl)
			}

			reason := fmt.Sprintf("%s usage at %d%% (threshold: %d%%)", label, load, thresholdPct)

			rec := Recommendation{
				Action:      "Switch from",
				Profile:     fmt.Sprintf("%s/%s", provider, p.ProfileName),
				Reason:      reason,
				Urgency:     urgency,
				SwitchIn:    switchIn,
				CurrentLoad: load,
			}
			recs = append(recs, rec)
		}

		// Suggest best alternative
		if len(nearLimit) > 0 && len(healthy) > 0 {
			// Find the one with lowest usage
			best := healthy[0]
			for _, h := range healthy[1:] {
				if h.Usage.AvailabilityScoreForModel(model) > best.Usage.AvailabilityScoreForModel(model) {
					best = h
				}
			}

			binding, label := limitsBindingWindow(best.Usage, model)
			load := limitsWindowPercent(binding)

			rec := Recommendation{
				Action:      "Switch to",
				Profile:     fmt.Sprintf("%s/%s", provider, best.ProfileName),
				Reason:      fmt.Sprintf("Measured %s usage at %d%% (availability score: %d)", label, load, best.Usage.AvailabilityScoreForModel(model)),
				Urgency:     "none",
				CurrentLoad: load,
			}
			recs = append(recs, rec)
		}
	}

	return recs
}

func renderForecast(w io.Writer, format string, results []usage.ProfileUsage, model string) error {
	format = strings.ToLower(strings.TrimSpace(format))

	forecasts := generateForecasts(results, model)

	switch format {
	case "json":
		data, err := json.MarshalIndent(forecasts, "", "  ")
		if err != nil {
			return err
		}
		fmt.Fprintln(w, string(data))
		return nil

	case "table", "":
		if len(forecasts) == 0 {
			fmt.Fprintln(w, "No usage data available for forecasting.")
			return nil
		}

		fmt.Fprintln(w, "Usage Forecasts")
		fmt.Fprintln(w, "────────────────────────────────────────────────────────────────")
		percent := func(p *int) string {
			if p == nil {
				return "not reported"
			}
			return fmt.Sprintf("%d%%", *p)
		}

		for _, f := range forecasts {
			fmt.Fprintf(w, "%s\n", f.Profile)
			fmt.Fprintf(w, "  Current: Primary %s, Secondary %s\n", percent(f.CurrentPrimary), percent(f.CurrentSecondary))
			if f.CurrentPrimary != nil {
				fmt.Fprintf(w, "  Primary reset: %s\n", f.PrimaryResetsIn)
			}
			if f.CurrentSecondary != nil {
				fmt.Fprintf(w, "  Secondary reset: %s\n", f.SecondaryResetsIn)
			}
			if f.CurrentScoped != nil {
				fmt.Fprintf(w, "  %s: %s, reset: %s\n", f.ScopedLabel, percent(f.CurrentScoped), f.ScopedResetsIn)
			}
			if f.NextResetIn != "" {
				fmt.Fprintf(w, "  Next reported reset in: %s (refresh usage before selecting)\n", f.NextResetIn)
			}
			fmt.Fprintf(w, "  Recommendation: %s\n", f.Recommendation)
			fmt.Fprintln(w)
		}

		return nil

	default:
		return fmt.Errorf("unsupported format: %s", format)
	}
}

func generateForecasts(results []usage.ProfileUsage, model string) []Forecast {
	var forecasts []Forecast
	reset := func(w *usage.UsageWindow) string {
		if w.ResetsAt.IsZero() || !w.ResetsAt.After(time.Now()) {
			return "unknown; refresh usage"
		}
		return formatLimitsDuration(time.Until(w.ResetsAt))
	}

	for _, r := range results {
		if r.Usage == nil || !r.Usage.NumericQuotaKnown() {
			continue
		}

		f := Forecast{
			Profile: fmt.Sprintf("%s/%s", r.Provider, r.ProfileName),
		}

		if r.Usage.PrimaryWindow != nil {
			percent := limitsWindowPercent(r.Usage.PrimaryWindow)
			f.CurrentPrimary = &percent
			f.PrimaryResetsIn = reset(r.Usage.PrimaryWindow)
		}

		if r.Usage.SecondaryWindow != nil {
			percent := limitsWindowPercent(r.Usage.SecondaryWindow)
			f.CurrentSecondary = &percent
			f.SecondaryResetsIn = reset(r.Usage.SecondaryWindow)
		}
		if scoped := r.Usage.ScopedLimit(model); scoped != nil {
			percent := limitsWindowPercent(scoped)
			f.CurrentScoped = &percent
			f.ScopedLabel = scopedLabel(scoped)
			f.ScopedResetsIn = reset(scoped)
		}
		binding, label := limitsBindingWindow(r.Usage, model)
		f.CurrentLoad, f.BindingWindow = limitsWindowPercent(binding), label
		if ttl := time.Until(r.Usage.EarliestResetForModel(model)); ttl > 0 {
			f.NextResetIn = formatLimitsDuration(ttl)
		}

		// A reported reset is not proof that every overlapping restriction
		// will permit new work then. Report current evidence, not readiness.
		switch {
		case f.CurrentLoad >= 100:
			f.Recommendation = "Quota exhausted; refresh usage before starting new work"
		case f.CurrentLoad >= 80:
			f.Recommendation = "Limited headroom; prefer another measured account and refresh after a reset"
		case f.CurrentLoad >= 50:
			f.Recommendation = "Some headroom; monitor usage closely"
		case f.CurrentLoad >= 30:
			f.Recommendation = "Measured quota has moderate headroom"
		default:
			f.Recommendation = "Measured quota has substantial headroom"
		}

		forecasts = append(forecasts, f)
	}

	return forecasts
}

// codexUsageCredential binds verification to the document selected before the
// request. An access token alone cannot identify a later credential generation:
// a refresh or native login can replace its renewal token while a read is pending.
type codexUsageCredential struct {
	data        []byte
	accessToken string
	accountID   string
	fingerprint string
	expiresAt   time.Time
}

func captureCodexUsageCredentials(vaultDir string, credentials map[string]usage.ProfileCredential) map[string]codexUsageCredential {
	captured := make(map[string]codexUsageCredential, len(credentials))
	for name, requested := range credentials {
		data, err := os.ReadFile(filepath.Join(vaultDir, "codex", name, "auth.json"))
		if err != nil {
			continue
		}
		token, accountID, err := usage.ParseCodexCredentials(data)
		if err != nil || token == "" || token != requested.AccessToken || accountID != requested.AccountID {
			continue // The namespace changed after credential selection.
		}
		fingerprint := health.CodexCredentialFingerprint(data)
		if fingerprint == "" {
			continue
		}
		snapshot := codexUsageCredential{data: data, accessToken: token, accountID: accountID, fingerprint: fingerprint}
		if info, err := health.ParseCodexCredentialExpiry(data); err == nil && info != nil {
			snapshot.expiresAt = info.ExpiresAt
		}
		captured[name] = snapshot
	}
	return captured
}

// Only a vault read may update vault health. Capture evidence before the batch
// starts, including for a named profile or an explicit --source vault request.
func fetchLimitsUsage(ctx context.Context, fetcher *usage.MultiProfileFetcher, vaultDir, provider, namespace string, credentials map[string]usage.ProfileCredential) []usage.ProfileUsage {
	var captured map[string]codexUsageCredential
	var changed []usage.ProfileUsage
	if provider == "codex" && namespace == credNamespaceVault {
		captured = captureCodexUsageCredentials(vaultDir, credentials)
		bound := make(map[string]usage.ProfileCredential, len(captured))
		for name, credential := range credentials {
			if _, ok := captured[name]; ok {
				bound[name] = credential
				continue
			}
			// Do not present a token after discovering that the selected
			// namespace no longer holds it. Retain an explicit diagnostic.
			changed = append(changed, usage.ProfileUsage{
				Provider: provider, ProfileName: name,
				Usage: &usage.UsageInfo{
					Provider: provider, ProfileName: name, FetchedAt: time.Now(),
					QuotaStatus: usage.QuotaUnavailable,
					Error:       "credential changed before quota fetch; query the current login again",
				},
			})
		}
		credentials = bound
	}
	results := fetcher.FetchAllProfiles(ctx, provider, credentials)
	if captured != nil {
		recordCodexUsageVerdicts(vaultDir, results, captured)
	}
	return append(results, changed...)
}

// recordCodexUsageVerdicts stores what the provider said about each vault
// Codex credential during a live usage read, so ls/status reflect it (issue
// #108). An answered usage request is an acceptance. A 401 is recorded as a
// rejection only while the access token is unexpired by its own claim: an
// expired access token beside a working refresh token is routine, and the
// 401 then says nothing about the account. Anything else (403, which an edge
// proxy can send, network, 5xx, decode errors) is not a verdict and records
// nothing. A changed source receives no verdict from the old request. Best-effort.
func recordCodexUsageVerdicts(vaultDir string, results []usage.ProfileUsage, captured map[string]codexUsageCredential) {
	store := healthStore
	if store == nil {
		store = health.NewStorage("")
	}
	for i := range results {
		r := &results[i]
		snapshot, ok := captured[r.ProfileName]
		if r.Provider != "codex" || r.Usage == nil {
			continue
		}
		authPath := filepath.Join(vaultDir, "codex", r.ProfileName, "auth.json")
		data, err := os.ReadFile(authPath)
		if !ok || r.AccessToken != snapshot.accessToken || r.Usage.AccountID != snapshot.accountID || err != nil || !bytes.Equal(data, snapshot.data) {
			// The profile name now selects another generation. Keep the
			// diagnostic row but do not route new work using its old quota.
			r.Usage.QuotaStatus = usage.QuotaUnavailable
			r.Usage.Error = "credential changed during quota fetch; query the current login again"
			r.Usage.QuotaNote = r.Usage.Error
			continue
		}
		switch {
		case r.Usage.Error == "":
			_ = store.RecordProviderVerification("codex", r.ProfileName, health.ProviderVerification{
				Accepted: true, Fingerprint: snapshot.fingerprint, At: r.Usage.FetchedAt,
				AccessTokenOnly: true,
			})
		case r.Usage.Error == usage.ErrorUnauthorized && r.Usage.HTTPStatus == http.StatusUnauthorized:
			if !health.AccessTokenRejectionIsEvidence(snapshot.expiresAt, time.Now()) {
				continue
			}
			_ = store.RecordProviderVerification("codex", r.ProfileName, health.ProviderVerification{
				Reason: "access_token_rejected", Fingerprint: snapshot.fingerprint, At: r.Usage.FetchedAt,
			})
		}
	}
}
