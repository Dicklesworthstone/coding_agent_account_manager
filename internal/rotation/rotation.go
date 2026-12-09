// Package rotation implements smart profile selection algorithms for caam.
//
// Instead of always selecting profiles in predictable patterns, rotation algorithms
// help vary which accounts are used and when, reducing detectable patterns.
//
// Three algorithms are available:
//   - smart: Multi-factor scoring based on health, cooldown, recency, and usage balance
//   - round_robin: Simple sequential rotation through available profiles
//   - random: Random selection (least predictable but may cluster)
package rotation

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	caamdb "github.com/Dicklesworthstone/coding_agent_account_manager/internal/db"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
)

// ErrAllProfilesCooling means every otherwise eligible account has a recorded cooldown.
var ErrAllProfilesCooling = errors.New("all eligible profiles are in cooldown")

// Algorithm identifies a rotation algorithm.
type Algorithm string

const (
	// AlgorithmSmart uses multi-factor scoring to select the best profile.
	AlgorithmSmart Algorithm = "smart"

	// AlgorithmRoundRobin rotates sequentially through profiles.
	AlgorithmRoundRobin Algorithm = "round_robin"

	// AlgorithmRandom selects a profile at random.
	AlgorithmRandom Algorithm = "random"
)

// Policy identifies a rotation policy that shapes how candidates are ranked.
//
// The policy is orthogonal to the algorithm: the default availability policy
// keeps the existing behavior of every algorithm unchanged, while the opt-in
// drain policy replaces scoring with drain-before-reset ranking (issue #81).
type Policy string

const (
	// PolicyAvailability is the default policy: maximize immediate headroom
	// (the pre-existing behavior; scoring is unchanged).
	PolicyAvailability Policy = "availability"

	// PolicyDrain is an opt-in policy that prefers the profile whose included
	// quota resets soonest, among profiles still under the drain headroom
	// ceiling. This drains expiring quota before it is lost, instead of
	// leaving it unused while a fresher account is consumed.
	PolicyDrain Policy = "drain"
)

// DefaultDrainCeiling is the default headroom ceiling (percent used) for the
// drain policy. Profiles at or above this usage are held in reserve rather
// than drained further, so a task has room to finish.
const DefaultDrainCeiling = 95

// drainBaseScore is the score baseline for drain-eligible profiles. It is
// large enough that any drain candidate outranks reserve profiles (whose
// scores are availability-based, 0-100) for any realistic reset horizon.
const drainBaseScore = 10000.0

// Reason explains why a profile was or wasn't selected.
type Reason struct {
	Text     string // Human-readable explanation
	Positive bool   // True if this is a good thing, false if it's a problem
}

// ProfileScore holds scoring information for a single profile.
type ProfileScore struct {
	Name    string   // Profile name
	Score   float64  // Numerical score (higher is better)
	Reasons []Reason // Human-readable explanations
}

// Result is the output of a rotation selection.
type Result struct {
	Selected     string         // The profile that was selected
	Alternatives []ProfileScore // Other profiles with their scores, sorted by score desc
	Algorithm    Algorithm      // Which algorithm was used
	Explanation  string         // One-line explanation of the choice (drain policy only)
	// QuotaIdentity is the immutable credential observation that authorized
	// this choice. Carry it into SwitchOptions.ExpectedIncoming; a later
	// usage refresh must not rebind an already selected activation.
	QuotaIdentity *authfile.AccountIdentity `json:"-"`
	// QuotaValidUntil freezes the applicable reset together with the selected grant.
	QuotaValidUntil time.Time `json:"-"`
}

// NativeSelection describes an already active login that passed the same
// health, quota and cooldown checks as saved candidates. It authorizes keeping
// that captured native state for a launch, never restoring a saved snapshot.
type NativeSelection struct {
	Profile  string
	Identity *authfile.AccountIdentity
	Snapshot *authfile.LiveAuthSnapshot
	vault    *authfile.Vault
	// quotaValidUntil only applies when a quota-aware decision selected this login.
	quotaValidUntil time.Time
}

// CheckUnchanged repeats admission for the captured native grant immediately
// before launch. A refresh can consume its token without changing an undelivered
// native copy, so unchanged credential bytes alone do not establish eligibility.
func (selection *NativeSelection) CheckUnchanged(fileSet authfile.AuthFileSet) error {
	if selection == nil || selection.Snapshot == nil || selection.vault == nil {
		return fmt.Errorf("native selection is unavailable")
	}
	if err := selection.Snapshot.CheckUnchanged(fileSet); err != nil {
		return err
	}
	if err := selection.Snapshot.CheckRenewal(selection.vault); err != nil {
		return err
	}
	if !selection.quotaValidUntil.IsZero() && !time.Now().Before(selection.quotaValidUntil) {
		return fmt.Errorf("native account quota reset since measurement")
	}
	return nil
}

// UsageInfo represents validated real-time rate limit usage for a profile.
// An error-free row requires a measured general quota. Optional absent windows
// may have zero percentages here; callers must mark incomplete reads with Error
// instead of constructing an unmeasured all-zero row.
type UsageInfo struct {
	ProfileName      string
	PrimaryPercent   int        // Primary window usage (0-100)
	SecondaryPercent int        // Secondary window usage (0-100)
	ScopedPercent    int        // Worst applicable model-scoped quota (0-100); 0 when none
	ScopedLabel      string     // Model that quota is scoped to, e.g. "Fable"
	AvailScore       int        // Availability score (0-100, higher is better)
	ResetsAt         *time.Time // Earliest known quota reset time (nil if unknown)
	Error            string     // Error message if fetch failed
	// CredentialIdentity binds this measurement to the selected grant.
	// Nil means the caller supplied no credential binding.
	CredentialIdentity *authfile.AccountIdentity `json:"-"`
	// QuotaValidUntil is zero unless crossing a reset invalidates this measurement.
	QuotaValidUntil time.Time `json:"-"`
}

// scopedQuotaLabel names the model a scoped quota belongs to, for providers
// that report one without a display name.
func scopedQuotaLabel(u *UsageInfo) string {
	if u == nil || u.ScopedLabel == "" {
		return "Model-scoped"
	}
	return u.ScopedLabel
}

// Selector performs profile selection based on configured algorithm.
type Selector struct {
	mu             sync.RWMutex
	algorithm      Algorithm
	healthStore    *health.Storage
	profileHealth  map[string]*health.ProfileHealth // Optional authoritative snapshots for isolated candidates
	vaultPath      string                           // Explicit vault whose saved credentials will be restored
	db             *caamdb.DB
	rng            *rand.Rand
	avoidRecent    time.Duration         // Don't select profiles used within this duration
	usageData      map[string]*UsageInfo // Real-time usage data by profile name
	policy         Policy                // Selection policy (default: availability)
	drainCeiling   int                   // Headroom ceiling (percent used) for the drain policy
	ignoreCooldown bool                  // Explicit user override; leaves scoring and quota policy intact
}

// NewSelector creates a new profile selector.
func NewSelector(algorithm Algorithm, healthStore *health.Storage, db *caamdb.DB) *Selector {
	return &Selector{
		algorithm:    algorithm,
		healthStore:  healthStore,
		db:           db,
		rng:          rand.New(rand.NewSource(time.Now().UnixNano())),
		avoidRecent:  30 * time.Minute, // Default: avoid profiles used in last 30 min
		policy:       PolicyAvailability,
		drainCeiling: DefaultDrainCeiling,
	}
}

// SetPolicy sets the selection policy. An empty or unknown policy leaves the
// default (availability) in place.
func (s *Selector) SetPolicy(p Policy) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch p {
	case PolicyAvailability, PolicyDrain:
		s.policy = p
	}
}

// SetDrainCeiling sets the headroom ceiling (percent used, 1-100) for the
// drain policy. Values outside that range are ignored.
func (s *Selector) SetDrainCeiling(percent int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if percent >= 1 && percent <= 100 {
		s.drainCeiling = percent
	}
}

// SetRNG sets a custom random number generator (useful for testing).
func (s *Selector) SetRNG(rng *rand.Rand) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rng = rng
}

// SetAvoidRecent sets how long to avoid recently-used profiles.
func (s *Selector) SetAvoidRecent(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.avoidRecent = d
}

// SetIgnoreCooldown controls an explicit override of recorded cooldowns.
// Other selection policy and scoring still apply.
func (s *Selector) SetIgnoreCooldown(ignore bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ignoreCooldown = ignore
}

// SetUsageData sets the quota evidence for every selection algorithm and policy.
// A nil map opts out of quota checks. Any non-nil map means quota was requested:
// missing, invalid, failed, or exhausted measurements are ineligible, including
// when every account failed or only a single candidate remains.
func (s *Selector) SetUsageData(usage map[string]*UsageInfo) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.usageData = usage
}

// SetVaultPath binds credential inspection and hydration to the vault this
// selector will use. Missing or malformed saved credentials are ineligible.
// A selector without a health store reads metadata next to that vault.
func (s *Selector) SetVaultPath(root string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.vaultPath = root
	if s.healthStore == nil {
		s.healthStore = health.NewStorage(filepath.Join(filepath.Dir(root), "health.json"))
	}
	s.healthStore.SetVaultPath(root)
}

// SetProfileHealth supplies authoritative health for the next selections,
// keyed by candidate name. A non-nil map disables vault inspection entirely:
// an absent or nil snapshot means unknown, never a same-named vault account.
// Pass nil to resume reading the health store. Values are copied on assignment.
func (s *Selector) SetProfileHealth(profiles map[string]*health.ProfileHealth) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.profileHealth = nil
	if profiles != nil {
		s.profileHealth = make(map[string]*health.ProfileHealth, len(profiles))
		for name, h := range profiles {
			if h != nil {
				copy := *h
				s.profileHealth[name] = &copy
			}
		}
	}
}

func (s *Selector) healthFor(tool, name string) (*health.ProfileHealth, error) {
	if s.profileHealth != nil {
		return s.profileHealth[name], nil
	}
	if s.healthStore != nil {
		return s.healthStore.GetProfile(tool, name)
	}
	return nil, nil
}

// Select chooses a profile from the given list using the configured algorithm.
// Returns an error if no profiles have eligible credentials and, when requested,
// measured available quota, or if all eligible profiles are in cooldown.
func (s *Selector) Select(tool string, profiles []string, currentProfile string) (*Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(profiles) == 0 {
		return nil, fmt.Errorf("no profiles available for %s", tool)
	}

	// Account selection never promotes a recovery snapshot or hidden staging
	// directory, even when a caller supplies its own inventory.
	var available []string
	for _, p := range profiles {
		if authfile.IsAutoSelectableProfile(p) {
			available = append(available, p)
		}
	}

	if len(available) == 0 {
		return nil, fmt.Errorf("no user profiles available for %s (only system or hidden entries found)", tool)
	}
	return s.selectEligible(tool, available, currentProfile, nil)
}

// SelectBackup selects an untried account from the current vault inventory.
// Excluded identities are observations captured when an account was attempted;
// they remain valid if a saved profile is replaced, renamed, or removed later.
// After backoff, pass the previously selected account as preferred. Recheck it
// first, then measure and select the other candidates only if it disappeared
// or became ineligible. Refresh errors and cancellation abort the operation.
// A nil result with no error means there are no untried accounts. The result
// freezes the quota identity for activation even if later usage is refreshed.
func (s *Selector) SelectBackup(ctx context.Context, vault *authfile.Vault, tool string, tried map[string]bool, excluded []*authfile.AccountIdentity, preferred string, refresh func(context.Context, []string) error) (*Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	candidates, err := vault.ListCandidates(tool)
	if err != nil {
		return nil, fmt.Errorf("list backup profiles: %w", err)
	}
	candidates = slices.DeleteFunc(candidates, func(name string) bool { return tried[name] })
	var fileSet authfile.AuthFileSet
	if len(excluded) > 0 {
		var ok bool
		fileSet, ok = authfile.GetAuthFileSet(tool)
		if !ok {
			return nil, fmt.Errorf("unknown provider file set: %s", tool)
		}
	}
	var invalidCandidate error
	withoutExcluded := func(names []string) []string {
		if len(excluded) == 0 {
			return names
		}
		return slices.DeleteFunc(names, func(name string) bool {
			identity, err := vault.CaptureProfileIdentity(fileSet, name)
			if err != nil {
				if invalidCandidate == nil {
					invalidCandidate = fmt.Errorf("inspect backup profile %s: %w", name, err)
				}
				return true // An unreadable or invalid credential cannot be a backup.
			}
			for _, attempted := range excluded {
				if identity.SameAccount(attempted) {
					return true
				}
			}
			return false
		})
	}
	// Do not spend quota requests on aliases of already attempted accounts.
	candidates = withoutExcluded(candidates)
	check := func(names []string) error {
		if refresh != nil {
			if err := refresh(ctx, names); err != nil {
				return fmt.Errorf("refresh backup profile eligibility: %w", err)
			}
		}
		return ctx.Err()
	}
	if i := slices.Index(candidates, preferred); i >= 0 {
		if err := check([]string{preferred}); err != nil {
			return nil, err
		}
		// Refresh may replace credentials. Recheck the actual selected account
		// before accepting the preferred profile after backoff.
		if len(withoutExcluded([]string{preferred})) > 0 {
			selected, err := s.Select(tool, []string{preferred}, "")
			if err == nil {
				return selected, nil
			}
			if len(candidates) == 1 {
				return nil, err
			}
		}
		candidates = slices.Delete(candidates, i, i+1)
	}
	candidates = withoutExcluded(candidates)
	if len(candidates) == 0 {
		return nil, invalidCandidate
	}
	if err := check(candidates); err != nil {
		return nil, err
	}
	candidates = withoutExcluded(candidates)
	if len(candidates) == 0 {
		return nil, invalidCandidate
	}
	return s.Select(tool, candidates, "")
}

// SelectExplicit checks a caller-selected account, including an ordinary
// hidden profile, and freezes the evidence needed for its guarded activation.
func (s *Selector) SelectExplicit(tool, name string) (*Result, error) {
	return s.selectExplicitAccount(tool, name, nil)
}

// CheckExplicit checks one caller-selected account without selecting a
// replacement. Ordinary hidden user profiles are allowed, but recovery and
// private transaction entries are not. Credential, requested quota, and
// cooldown eligibility are identical to automatic selection.
func (s *Selector) CheckExplicit(tool, name string) error {
	return s.CheckExplicitAccount(tool, name, nil)
}

// CheckExplicitAccount uses a caller-observed live account for quota binding
// and cooldown ownership. The observation applies only to this check; saved or
// isolated selections keep their own credentials and lookup semantics.
func (s *Selector) CheckExplicitAccount(tool, name string, account *authfile.AccountIdentity) error {
	_, err := s.selectExplicitAccount(tool, name, account)
	return err
}

// SelectNative checks the actual login used by a native launch. A saved
// profile may still identify its owner after the native CLI has renewed or
// replaced the grant; the saved grant's expiry and rejection must not prevent
// using a healthy live credential. Conversely, a healthy backup cannot revive
// an expired or rejected live login. No credentials or health records change.
func (s *Selector) SelectNative(ctx context.Context, fileSet authfile.AuthFileSet, name string) (*NativeSelection, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !authfile.IsUserProfile(name) {
		return nil, fmt.Errorf("profile %q is not a user account for %s", name, fileSet.Tool)
	}
	snapshot, err := authfile.CaptureLiveAuth(fileSet)
	if err != nil {
		return nil, fmt.Errorf("capture live %s credential configuration", fileSet.Tool)
	}
	account, err := authfile.CaptureLiveIdentity(fileSet)
	if err != nil {
		return nil, fmt.Errorf("read live %s account identity", fileSet.Tool)
	}
	info, err := health.ParseLiveExpiry(fileSet)
	if err != nil && !errors.Is(err, health.ErrNoExpiry) && !errors.Is(err, health.ErrNoAuthFile) {
		return nil, fmt.Errorf("read live %s credential: %w", fileSet.Tool, err)
	}
	if info == nil {
		info = &health.ExpiryInfo{}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.vaultPath == "" {
		return nil, fmt.Errorf("a vault is required to identify the active %s profile", fileSet.Tool)
	}
	owner, err := authfile.NewVault(s.vaultPath).CurrentProfile(fileSet)
	if err != nil || owner != name {
		return nil, fmt.Errorf("active %s profile changed before launch", fileSet.Tool)
	}
	ph := &health.ProfileHealth{}
	if s.healthStore != nil {
		stored, err := s.healthStore.GetProfile(fileSet.Tool, name)
		if err != nil {
			return nil, fmt.Errorf("read active credential health: %w", err)
		}
		if stored != nil {
			*ph = *stored
		}
	}
	// Retain provider-verification evidence, which is bound to its grant,
	// while replacing every property derived from the saved credential.
	ph.TokenExpiresAt = info.ExpiresAt
	ph.SelfRefreshing = info.SelfRefreshing
	ph.TokenRenewable = info.Renewable
	ph.ReloginWarningLead = info.ReloginWarningLead
	ph.CredentialFingerprint = info.Fingerprint
	previous := s.profileHealth
	s.profileHealth = map[string]*health.ProfileHealth{name: ph}
	defer func() { s.profileHealth = previous }()
	decision, err := s.selectEligible(fileSet.Tool, []string{name}, "", account)
	if err != nil {
		return nil, fmt.Errorf("active %s profile %q cannot launch: %w", fileSet.Tool, name, err)
	}
	selection := &NativeSelection{
		Profile: name, Identity: account, Snapshot: snapshot, vault: authfile.NewVault(s.vaultPath),
		quotaValidUntil: decision.QuotaValidUntil,
	}
	if err := selection.CheckUnchanged(fileSet); err != nil {
		return nil, fmt.Errorf("live %s credential cannot launch: %w", fileSet.Tool, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return selection, nil
}

func (s *Selector) selectExplicitAccount(tool, name string, account *authfile.AccountIdentity) (*Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !authfile.IsUserProfile(name) {
		return nil, fmt.Errorf("profile %q is not a user account for %s", name, tool)
	}
	return s.selectEligible(tool, []string{name}, "", account)
}

// selectEligible applies shared launch eligibility and ranking after the
// caller has classified profile names. The caller must hold s.mu.
func (s *Selector) selectEligible(tool string, available []string, currentProfile string, account *authfile.AccountIdentity) (*Result, error) {
	var vault *authfile.Vault
	var fileSet authfile.AuthFileSet
	if s.vaultPath != "" && s.profileHealth == nil {
		var ok bool
		fileSet, ok = authfile.GetAuthFileSet(tool)
		if !ok {
			return nil, fmt.Errorf("cannot inspect saved authentication for unsupported provider %s", tool)
		}
		vault = authfile.NewVault(s.vaultPath)
	}

	// Credential eligibility is independent of ranking, quota policy and a
	// cooldown override. A rejected or hard-expired non-renewable credential
	// cannot become a usable backup just because it is the only candidate.
	eligible := make([]string, 0, len(available))
	var blocked []ProfileScore
	var blockedNames []string
	var unavailableNames []string
	var snapshots map[string]*health.ProfileHealth
	if s.healthStore != nil || s.profileHealth != nil {
		snapshots = make(map[string]*health.ProfileHealth, len(available))
	}
	for _, name := range available {
		if vault != nil {
			if err := vault.ValidateProfileForSelection(fileSet, name); err != nil {
				reason := "Saved credential unavailable: missing, invalid, or unreadable native authentication"
				if errors.Is(err, authfile.ErrConsumedRenewalToken) {
					reason = "Saved renewal token was already replaced locally; recover the renewed login"
				}
				blocked = append(blocked, ProfileScore{Name: name, Score: -10000, Reasons: []Reason{{Text: reason}}})
				unavailableNames = append(unavailableNames, name)
				continue
			}
		}
		h, err := s.healthFor(tool, name)
		if err != nil {
			return nil, fmt.Errorf("read credential health for %s/%s: %w", tool, name, err)
		}
		if snapshots != nil {
			snapshots[name] = h
		}
		signals := health.CredentialSignals(h, health.DefaultHealthConfig())
		if signals.LoginRequired != nil && *signals.LoginRequired {
			reason := "Login required: credential expired and cannot be renewed"
			if h.ProviderRejected() {
				reason = "Login required: provider rejected this credential"
			}
			blocked = append(blocked, ProfileScore{Name: name, Score: -10000, Reasons: []Reason{{Text: reason}}})
			blockedNames = append(blockedNames, name)
			continue
		}
		eligible = append(eligible, name)
	}
	if len(eligible) == 0 {
		if len(unavailableNames) > 0 {
			reason := "saved credentials unavailable for " + strings.Join(unavailableNames, ", ")
			if len(blockedNames) > 0 {
				reason += "; login required for " + strings.Join(blockedNames, ", ")
			}
			return nil, fmt.Errorf("no launchable profiles for %s: %s; repair or replace the saved credentials before rotating", tool, reason)
		}
		return nil, fmt.Errorf("no launchable profiles for %s: login required for %s; log in again and save the replacement credentials before rotating", tool, strings.Join(blockedNames, ", "))
	}

	// Keep credential failures separate from quota display reasons, whose
	// model labels are deliberately omitted from returned error diagnostics.
	credentialBlocked, credentialEligible := blocked, eligible
	var quotaChanges map[string]string

	// Quota is an eligibility condition whenever it was requested, not a
	// scoring hint. Apply it centrally so random/round-robin choices, drain
	// reserves, singleton rechecks, and cooldown overrides cannot bypass it.
	if s.usageData != nil {
		measured := make([]string, 0, len(eligible))
		for _, name := range eligible {
			u := s.usageData[name]
			reason := quotaIneligibilityReason(u, scopedQuotaLabel(u))
			if reason == "" && u.CredentialIdentity != nil {
				observed := account
				if observed == nil && vault != nil {
					// A valid replacement account must not inherit quota from
					// the previous grant saved under this profile name.
					var captureErr error
					observed, captureErr = vault.CaptureProfileIdentity(fileSet, name)
					if captureErr != nil {
						observed = nil
					}
				}
				if !u.CredentialIdentity.SameCredential(observed) {
					reason = "Usage data unavailable: credential changed since quota measurement"
					if quotaChanges == nil {
						quotaChanges = make(map[string]string)
					}
					quotaChanges[name] = reason
				}
			}
			if reason != "" {
				blocked = append(blocked, ProfileScore{Name: name, Score: -10000, Reasons: []Reason{{Text: reason}}})
			} else {
				measured = append(measured, name)
			}
		}
		if len(measured) == 0 {
			err := fmt.Errorf("no %s profiles with measured available quota; refusing usage-aware activation", tool)
			return nil, selectionFailure(err, credentialBlocked, credentialEligible, s.usageData, nil, quotaChanges)
		}
		eligible = measured
	}

	// Read each deadline once. Ranking and the explanation must use the
	// same observation, and a failed query cannot establish availability.
	var cooldowns map[string]time.Duration
	if s.db != nil && !s.ignoreCooldown {
		cooldowns = make(map[string]time.Duration)
		now := time.Now()
		for _, name := range eligible {
			var ev *caamdb.CooldownEvent
			var err error
			if account != nil {
				ev, err = s.db.ActiveCooldownForAccount(tool, name, account, now)
			} else {
				ev, err = ActiveProfileCooldown(s.db, vault, tool, name, now)
			}
			if err != nil {
				return nil, fmt.Errorf("read cooldown for %s/%s: %w", tool, name, err)
			}
			if ev != nil {
				cooldowns[name] = ev.CooldownUntil.Sub(now)
			}
		}
	}

	// Opt-in drain policy overrides algorithm scoring (issue #81):
	// drain quota that resets soonest before it expires unused.
	var result *Result
	var err error
	if s.policy == PolicyDrain {
		result, err = s.selectDrain(tool, eligible, cooldowns)
	} else {
		switch s.algorithm {
		case AlgorithmRandom:
			result, err = s.selectRandom(tool, eligible, cooldowns)
		case AlgorithmRoundRobin:
			result, err = s.selectRoundRobin(tool, eligible, currentProfile, cooldowns)
		default:
			result, err = s.selectSmart(tool, eligible, cooldowns, snapshots)
		}
	}
	if errors.Is(err, ErrAllProfilesCooling) {
		return nil, selectionFailure(err, credentialBlocked, credentialEligible, s.usageData, cooldowns, quotaChanges)
	}
	if result != nil {
		if u := s.usageData[result.Selected]; u != nil {
			// Cooldown reads and scoring may have crossed the selected window's reset.
			if reason := QuotaIneligibilityReason(u); reason != "" {
				return nil, fmt.Errorf("quota for %s/%s changed during selection: %s", tool, result.Selected, reason)
			}
			result.QuotaIdentity = u.CredentialIdentity
			result.QuotaValidUntil = u.QuotaValidUntil
		}
		result.Alternatives = append(result.Alternatives, blocked...)
	}
	return result, err
}

// ActiveProfileCooldown combines manual name restrictions with automatic
// account restrictions for the selected saved grant. Nil vault preserves
// name-only semantics for inventories backed by isolated profile health.
func ActiveProfileCooldown(db *caamdb.DB, vault *authfile.Vault, tool, name string, now time.Time) (*caamdb.CooldownEvent, error) {
	if db == nil {
		return nil, nil
	}
	if vault == nil {
		return db.ActiveCooldown(tool, name, now)
	}
	files, ok := authfile.GetAuthFileSet(tool)
	if !ok {
		return nil, fmt.Errorf("unknown provider file set: %s", tool)
	}
	account, err := vault.CaptureProfileIdentity(files, name)
	if err != nil {
		return nil, fmt.Errorf("inspect cooldown account for %s/%s: %w", tool, name, err)
	}
	return db.ActiveCooldownForAccount(tool, name, account, now)
}

// selectionFailure reports why each candidate was excluded, using the same
// snapshots that decided eligibility. The wrapped error retains its identity.
func selectionFailure(cause error, credentialBlocked []ProfileScore, credentialEligible []string, usageData map[string]*UsageInfo, cooldowns map[string]time.Duration, quotaChanges map[string]string) error {
	details := make([]string, 0, len(credentialBlocked)+len(credentialEligible))
	for _, profile := range credentialBlocked {
		details = append(details, fmt.Sprintf("%q: %s", profile.Name, profile.Reasons[0].Text))
	}
	for _, name := range credentialEligible {
		reason := QuotaIneligibilityReason(usageData[name])
		if changed := quotaChanges[name]; changed != "" {
			reason = changed
		}
		if remaining, ok := cooldowns[name]; ok {
			reason = fmt.Sprintf("in cooldown (%s remaining)", formatDuration(remaining))
		}
		details = append(details, fmt.Sprintf("%q: %s", name, reason))
	}
	sort.Strings(details)
	return fmt.Errorf("%w (%s)", cause, strings.Join(details, "; "))
}

// selectDrain implements the opt-in drain-before-reset policy (issue #81).
//
// Among profiles that are not in cooldown, have usable quota below the
// configured headroom ceiling, and have a known future reset time, it prefers
// the profile whose quota resets SOONEST — draining included quota that would
// otherwise expire unused. Profiles at/above the ceiling, with unknown reset
// times are held in reserve, ranked by availability so the fallback order
// stays sensible. When quota was requested, failed or exhausted measurements
// have already been excluded by Select; reserves still have measured headroom.
func (s *Selector) selectDrain(tool string, profiles []string, cooldowns map[string]time.Duration) (*Result, error) {
	now := time.Now()
	var scores []ProfileScore
	drainEligible := make(map[string]bool)
	usedPercents := make(map[string]int)
	resetIn := make(map[string]time.Duration)

	for _, p := range profiles {
		score := ProfileScore{Name: p}

		// Cooldown is disqualifying, same as the other selectors.
		if remaining, cooling := cooldowns[p]; cooling {
			score.Score = -10000
			score.Reasons = append(score.Reasons, Reason{
				Text:     fmt.Sprintf("In cooldown (%s remaining)", formatDuration(remaining)),
				Positive: false,
			})
			scores = append(scores, score)
			continue
		}

		var usage *UsageInfo
		if s.usageData != nil {
			usage = s.usageData[p]
		}

		switch {
		case usage != nil && usage.Error == "":
			// The most constrained window governs headroom — including a
			// model-scoped quota, which can be spent while the general
			// windows still read as idle (issue #97).
			used := usage.PrimaryPercent
			if usage.SecondaryPercent > used {
				used = usage.SecondaryPercent
			}
			if usage.ScopedPercent > used {
				used = usage.ScopedPercent
			}
			usedPercents[p] = used

			switch {
			case used >= s.drainCeiling:
				// Too close to the limit to drain safely; keep as reserve.
				score.Score = float64(usage.AvailScore)
				score.Reasons = append(score.Reasons, Reason{
					Text:     fmt.Sprintf("Above drain ceiling (%d%% used >= %d%%); held in reserve", used, s.drainCeiling),
					Positive: false,
				})
			case usage.ResetsAt != nil && usage.ResetsAt.After(now):
				// Drain candidate: sooner reset = higher score.
				until := usage.ResetsAt.Sub(now)
				drainEligible[p] = true
				resetIn[p] = until
				score.Score = drainBaseScore - until.Hours()
				score.Reasons = append(score.Reasons, Reason{
					Text:     fmt.Sprintf("Drain candidate: resets in %s, %d%% used", formatDuration(until), used),
					Positive: true,
				})
			default:
				// Usable quota but no (future) reset time; rank by availability.
				score.Score = float64(usage.AvailScore)
				score.Reasons = append(score.Reasons, Reason{
					Text:     "No quota reset time available; held in reserve",
					Positive: false,
				})
			}
		default:
			score.Score = 0
			score.Reasons = append(score.Reasons, Reason{
				Text:     "No usage data; held in reserve",
				Positive: false,
			})
		}

		scores = append(scores, score)
	}

	// Sort by score descending; break ties by name for determinism.
	sort.Slice(scores, func(i, j int) bool {
		_, iCooling := cooldowns[scores[i].Name]
		_, jCooling := cooldowns[scores[j].Name]
		if iCooling != jCooling {
			return !iCooling
		}
		if scores[i].Score != scores[j].Score {
			return scores[i].Score > scores[j].Score
		}
		return scores[i].Name < scores[j].Name
	})

	if len(scores) == 0 {
		return nil, fmt.Errorf("no profiles available for %s", tool)
	}
	if _, cooling := cooldowns[scores[0].Name]; cooling {
		return nil, fmt.Errorf("%s: %w", tool, ErrAllProfilesCooling)
	}

	selected := scores[0]

	// Explanation string requested by issue #81, e.g.:
	// "chose work: resets in 42m, 91% used; fallback personal held in reserve"
	var explanation string
	if drainEligible[selected.Name] {
		explanation = fmt.Sprintf("chose %s: resets in %s, %d%% used",
			selected.Name, formatDuration(resetIn[selected.Name]), usedPercents[selected.Name])
	} else {
		explanation = fmt.Sprintf("chose %s: no drain-eligible profile (need usable quota under %d%% with a known reset); ranked by availability",
			selected.Name, s.drainCeiling)
	}
	for _, ps := range scores[1:] {
		if ps.Score > -9000 {
			explanation += fmt.Sprintf("; fallback %s held in reserve", ps.Name)
			break
		}
	}

	return &Result{
		Selected:     selected.Name,
		Algorithm:    s.algorithm,
		Alternatives: scores,
		Explanation:  explanation,
	}, nil
}

// selectRandom picks a profile at random.
func (s *Selector) selectRandom(tool string, profiles []string, cooldowns map[string]time.Duration) (*Result, error) {
	// Filter out profiles in cooldown
	var eligible []string
	var inCooldown []ProfileScore

	for _, p := range profiles {
		if remaining, cooling := cooldowns[p]; cooling {
			inCooldown = append(inCooldown, ProfileScore{
				Name:    p,
				Score:   -10000,
				Reasons: []Reason{{Text: fmt.Sprintf("In cooldown (%s remaining)", formatDuration(remaining)), Positive: false}},
			})
		} else {
			eligible = append(eligible, p)
		}
	}

	if len(eligible) == 0 {
		return nil, fmt.Errorf("%s: %w", tool, ErrAllProfilesCooling)
	}

	idx := s.rng.Intn(len(eligible))
	selected := eligible[idx]

	// Build alternatives list
	var alternatives []ProfileScore
	for _, p := range eligible {
		reasons := []Reason{{Text: "Random selection", Positive: true}}
		score := 100.0
		if p == selected {
			reasons = append(reasons, Reason{Text: "Selected", Positive: true})
		}
		alternatives = append(alternatives, ProfileScore{Name: p, Score: score, Reasons: reasons})
	}
	alternatives = append(alternatives, inCooldown...)

	return &Result{
		Selected:     selected,
		Algorithm:    AlgorithmRandom,
		Alternatives: alternatives,
	}, nil
}

// selectRoundRobin picks the next profile in sequence.
func (s *Selector) selectRoundRobin(tool string, profiles []string, currentProfile string, cooldowns map[string]time.Duration) (*Result, error) {
	// Sort profiles for consistent ordering
	sorted := make([]string, len(profiles))
	copy(sorted, profiles)
	sort.Strings(sorted)

	// Find current index
	currentIdx := -1
	for i, p := range sorted {
		if p == currentProfile {
			currentIdx = i
			break
		}
	}

	// Filter out profiles in cooldown, find next available
	var alternatives []ProfileScore

	for _, p := range sorted {
		if remaining, cooling := cooldowns[p]; cooling {
			alternatives = append(alternatives, ProfileScore{
				Name:    p,
				Score:   -10000,
				Reasons: []Reason{{Text: fmt.Sprintf("In cooldown (%s remaining)", formatDuration(remaining)), Positive: false}},
			})
		}
	}

	// Try each profile starting from the one after current
	for i := 0; i < len(sorted); i++ {
		nextIdx := (currentIdx + 1 + i) % len(sorted)
		candidate := sorted[nextIdx]

		if _, cooling := cooldowns[candidate]; !cooling {
			// Add all non-cooldown profiles to alternatives
			for j, p := range sorted {
				if _, cooling := cooldowns[p]; !cooling {
					position := (j - currentIdx + len(sorted)) % len(sorted)
					reasons := []Reason{{Text: fmt.Sprintf("Position %d in rotation", position), Positive: true}}
					if p == candidate {
						reasons = append(reasons, Reason{Text: "Next in sequence", Positive: true})
					}
					alternatives = append(alternatives, ProfileScore{
						Name:    p,
						Score:   float64(len(sorted) - position),
						Reasons: reasons,
					})
				}
			}

			// Sort by score desc
			sort.Slice(alternatives, func(i, j int) bool {
				return alternatives[i].Score > alternatives[j].Score
			})

			return &Result{
				Selected:     candidate,
				Algorithm:    AlgorithmRoundRobin,
				Alternatives: alternatives,
			}, nil
		}
	}

	return nil, fmt.Errorf("%s: %w", tool, ErrAllProfilesCooling)
}

// selectSmart uses multi-factor scoring to select the best profile.
func (s *Selector) selectSmart(tool string, profiles []string, cooldowns map[string]time.Duration, snapshots map[string]*health.ProfileHealth) (*Result, error) {
	var scores []ProfileScore

	for _, p := range profiles {
		score := ProfileScore{Name: p, Score: 0}

		// Factor 1: Cooldown (disqualifying)
		if remaining, cooling := cooldowns[p]; cooling {
			score.Score = -10000
			score.Reasons = append(score.Reasons, Reason{
				Text:     fmt.Sprintf("In cooldown (%s remaining)", formatDuration(remaining)),
				Positive: false,
			})
			scores = append(scores, score)
			continue
		}

		// Factor 2: Health status
		if snapshots != nil {
			h := snapshots[p]
			if h != nil {
				status := health.CalculateStatus(h)
				switch status {
				case health.StatusHealthy:
					score.Score += 100
					if !h.TokenExpiresAt.IsZero() {
						ttl := time.Until(h.TokenExpiresAt)
						score.Reasons = append(score.Reasons, Reason{
							Text:     fmt.Sprintf("Healthy token (expires in %s)", formatDuration(ttl)),
							Positive: true,
						})
					} else {
						score.Reasons = append(score.Reasons, Reason{
							Text:     "Healthy status",
							Positive: true,
						})
					}
				case health.StatusWarning:
					score.Score += 50
					if !h.TokenExpiresAt.IsZero() {
						ttl := time.Until(h.TokenExpiresAt)
						score.Reasons = append(score.Reasons, Reason{
							Text:     fmt.Sprintf("Token expiring soon (%s)", formatDuration(ttl)),
							Positive: false,
						})
					}
				case health.StatusCritical:
					score.Score -= 50
					score.Reasons = append(score.Reasons, Reason{
						Text:     "Critical status (token expired or many errors)",
						Positive: false,
					})
				}

				// Penalty factor
				if h.Penalty > 0 {
					score.Score -= h.Penalty * 10
					score.Reasons = append(score.Reasons, Reason{
						Text:     fmt.Sprintf("Has penalty score (%.1f)", h.Penalty),
						Positive: false,
					})
				}

				// Plan type bonus
				if bonus := planBonus(h.PlanType); bonus > 0 {
					score.Score += bonus
					score.Reasons = append(score.Reasons, Reason{
						Text:     health.FormatPlanType(h.PlanType) + " plan",
						Positive: true,
					})
				}
			} else {
				score.Reasons = append(score.Reasons, Reason{
					Text:     "No health data available",
					Positive: false,
				})
			}
		}

		// Factor 3: Recency (prefer profiles not used recently)
		lastUsed := s.getLastActivation(tool, p)
		if !lastUsed.IsZero() {
			since := time.Since(lastUsed)
			if since < s.avoidRecent {
				penalty := float64(s.avoidRecent-since) / float64(time.Hour) * 50
				score.Score -= penalty
				score.Reasons = append(score.Reasons, Reason{
					Text:     fmt.Sprintf("Used recently (%s ago)", formatDuration(since)),
					Positive: false,
				})
			} else {
				bonus := float64(since) / float64(time.Hour) * 5
				if bonus > 50 {
					bonus = 50 // Cap the bonus
				}
				score.Score += bonus
				score.Reasons = append(score.Reasons, Reason{
					Text:     fmt.Sprintf("Not used recently (%s ago)", formatDuration(since)),
					Positive: true,
				})
			}
		} else {
			score.Score += 25 // Slight bonus for never-used profiles
			score.Reasons = append(score.Reasons, Reason{
				Text:     "Never used before",
				Positive: true,
			})
		}

		// Factor 4: Real-time rate limit usage (if available)
		if s.usageData != nil {
			if usage, ok := s.usageData[p]; ok && usage != nil && usage.Error == "" {
				// Use availability score (0-100, higher is better)
				// Convert to bonus: 100 avail = +100 bonus, 0 avail = -100 penalty
				usageBonus := float64(usage.AvailScore) - 50 // Center around 0
				score.Score += usageBonus

				if usage.PrimaryPercent >= 80 {
					score.Reasons = append(score.Reasons, Reason{
						Text:     fmt.Sprintf("Primary limit %d%% used (near limit)", usage.PrimaryPercent),
						Positive: false,
					})
				} else if usage.PrimaryPercent <= 30 {
					score.Reasons = append(score.Reasons, Reason{
						// Zero can mean an absent optional session. Describe
						// the validated quota score rather than invent a window.
						Text:     fmt.Sprintf("Quota availability score %d/100", usage.AvailScore),
						Positive: true,
					})
				} else {
					score.Reasons = append(score.Reasons, Reason{
						Text:     fmt.Sprintf("Primary limit %d%% used", usage.PrimaryPercent),
						Positive: true,
					})
				}

				if usage.SecondaryPercent >= 80 {
					score.Score -= 30 // Extra penalty for high secondary usage
					score.Reasons = append(score.Reasons, Reason{
						Text:     fmt.Sprintf("Secondary limit %d%% used (near limit)", usage.SecondaryPercent),
						Positive: false,
					})
				}

				// A spent model-scoped quota makes the profile unusable for
				// that model even when its general windows are idle, so say so
				// and rank it down (issue #97).
				if usage.ScopedPercent >= 80 {
					score.Score -= 30
					score.Reasons = append(score.Reasons, Reason{
						Text:     fmt.Sprintf("%s limit %d%% used (near limit)", scopedQuotaLabel(usage), usage.ScopedPercent),
						Positive: false,
					})
				}
			}
		}

		// Factor 5: Small random jitter to break ties
		jitter := s.rng.Float64() * 5
		score.Score += jitter

		scores = append(scores, score)
	}

	// Sort by score descending
	sort.Slice(scores, func(i, j int) bool {
		_, iCooling := cooldowns[scores[i].Name]
		_, jCooling := cooldowns[scores[j].Name]
		if iCooling != jCooling {
			return !iCooling
		}
		return scores[i].Score > scores[j].Score
	})

	// Check if all profiles are in cooldown
	if len(scores) == 0 {
		return nil, fmt.Errorf("no profiles available for %s", tool)
	}

	if _, cooling := cooldowns[scores[0].Name]; cooling {
		return nil, fmt.Errorf("%s: %w", tool, ErrAllProfilesCooling)
	}

	return &Result{
		Selected:     scores[0].Name,
		Algorithm:    AlgorithmSmart,
		Alternatives: scores,
	}, nil
}

// planBonus converts a subscription plan into rotation score points. The
// ranking lives in health.PlanTierOf so this scorer and the health scorer
// cannot drift apart; only the point values are local.
func planBonus(planType string) float64 {
	switch health.PlanTierOf(planType) {
	case health.PlanTierEnterprise:
		return 30
	case health.PlanTierHighVolume:
		return 25
	case health.PlanTierStandard:
		return 20
	default:
		return 0
	}
}

// getLastActivation returns when a profile was last activated.
// Returns zero time if unknown.
func (s *Selector) getLastActivation(tool, profile string) time.Time {
	if s == nil || s.db == nil {
		return time.Time{}
	}

	ts, err := s.db.LastActivation(tool, profile)
	if err != nil {
		return time.Time{}
	}
	return ts
}

// formatDuration returns a human-friendly duration string.
func formatDuration(d time.Duration) string {
	if d < 0 {
		d = -d
	}

	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	if d < 24*time.Hour {
		hours := int(d.Hours())
		mins := int(d.Minutes()) % 60
		if mins == 0 {
			return fmt.Sprintf("%dh", hours)
		}
		return fmt.Sprintf("%dh %dm", hours, mins)
	}

	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	if hours == 0 {
		return fmt.Sprintf("%dd", days)
	}
	return fmt.Sprintf("%dd %dh", days, hours)
}

// FormatResult returns a human-readable representation of the selection result.
func FormatResult(r *Result) string {
	if r == nil {
		return "No selection result"
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Recommended: %s\n", r.Selected))
	if r.Explanation != "" {
		sb.WriteString(fmt.Sprintf("  %s\n", r.Explanation))
	}

	// Find the selected profile's reasons
	for _, ps := range r.Alternatives {
		if ps.Name == r.Selected {
			for _, reason := range ps.Reasons {
				prefix := "  + "
				if !reason.Positive {
					prefix = "  - "
				}
				sb.WriteString(prefix + reason.Text + "\n")
			}
			break
		}
	}

	// Show eligible alternatives (excluding the selected profile).
	var alts []ProfileScore
	for _, ps := range r.Alternatives {
		if ps.Name != r.Selected && ps.Score > -9000 {
			alts = append(alts, ps)
		}
	}

	if len(alts) > 0 {
		sb.WriteString("\nAlternatives:\n")
		for _, ps := range alts {
			sb.WriteString(fmt.Sprintf("  %s", ps.Name))
			// Show first negative reason if any, else first reason
			var reason string
			for _, r := range ps.Reasons {
				if !r.Positive {
					reason = r.Text
					break
				}
			}
			if reason == "" && len(ps.Reasons) > 0 {
				reason = ps.Reasons[0].Text
			}
			if reason != "" {
				sb.WriteString(fmt.Sprintf(" - %s", reason))
			}
			sb.WriteString("\n")
		}
	}

	// Credential, quota, and cooldown restrictions are all disqualifying. Keep
	// their actual reasons rather than labelling every blocked row a cooldown.
	var unavailable []ProfileScore
	for _, ps := range r.Alternatives {
		if ps.Score <= -9000 {
			unavailable = append(unavailable, ps)
		}
	}

	if len(unavailable) > 0 {
		sb.WriteString("\nUnavailable:\n")
		for _, ps := range unavailable {
			sb.WriteString(fmt.Sprintf("  %s", ps.Name))
			if len(ps.Reasons) > 0 {
				sb.WriteString(fmt.Sprintf(" - %s", ps.Reasons[0].Text))
			}
			sb.WriteString("\n")
		}
	}

	return sb.String()
}
