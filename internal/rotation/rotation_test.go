package rotation

import (
	"encoding/json"
	"errors"
	"math/rand"
	"path/filepath"
	"strings"
	"testing"
	"time"

	caamdb "github.com/Dicklesworthstone/coding_agent_account_manager/internal/db"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
)

// TestPlanBonus guards PR #87: the rotation bonus follows the shared
// health.PlanTierOf ranking, so a Max account is rewarded at least as much as
// a Pro one and an unrecognized spelling earns nothing.
func TestPlanBonus(t *testing.T) {
	free, pro, team := planBonus("free"), planBonus("pro"), planBonus("team")
	max, ultra, enterprise := planBonus("max"), planBonus("ultra"), planBonus("enterprise")
	if free != 0 {
		t.Errorf("free bonus = %v, want 0", free)
	}
	if pro <= 0 || team != pro {
		t.Errorf("pro %v / team %v must be equal and positive", pro, team)
	}
	if max < pro || ultra < pro {
		t.Errorf("max %v / ultra %v must be at least pro %v", max, ultra, pro)
	}
	if enterprise < max {
		t.Errorf("enterprise %v must be at least max %v", enterprise, max)
	}
	if got := planBonus("claude_pro_2025"); got != 0 {
		t.Errorf("unrecognized plan bonus = %v, want 0", got)
	}
}

// TestSelectSmart_PlanReasonUsesRealTier: the explanation names the actual
// plan ("Max plan"), not a collapsed spelling.
func TestSelectSmart_PlanReasonUsesRealTier(t *testing.T) {
	store := health.NewStorage(filepath.Join(t.TempDir(), "health.json"))
	expiry := time.Now().Add(24 * time.Hour)
	for name, plan := range map[string]string{"maxacct": "max", "proacct": "pro", "freeacct": "free"} {
		if err := store.UpdateProfile("claude", name, &health.ProfileHealth{TokenExpiresAt: expiry, PlanType: plan}); err != nil {
			t.Fatalf("UpdateProfile(%s) error = %v", name, err)
		}
	}

	s := NewSelector(AlgorithmSmart, store, nil)
	result, err := s.Select("claude", []string{"maxacct", "proacct", "freeacct"}, "")
	if err != nil {
		t.Fatalf("Select() error = %v", err)
	}

	reasons := map[string]string{}
	for _, alt := range result.Alternatives {
		var texts []string
		for _, r := range alt.Reasons {
			texts = append(texts, r.Text)
		}
		reasons[alt.Name] = strings.Join(texts, "|")
	}
	if !strings.Contains(reasons["maxacct"], "Max plan") {
		t.Errorf("reasons for maxacct = %q, want %q", reasons["maxacct"], "Max plan")
	}
	if !strings.Contains(reasons["proacct"], "Pro plan") {
		t.Errorf("reasons for proacct = %q, want %q", reasons["proacct"], "Pro plan")
	}
	if strings.Contains(reasons["freeacct"], "plan") {
		t.Errorf("reasons for freeacct = %q, want no plan bonus reason", reasons["freeacct"])
	}
}

func TestNewSelector(t *testing.T) {
	s := NewSelector(AlgorithmSmart, nil, nil)
	if s == nil {
		t.Fatal("expected non-nil selector")
	}
	if s.algorithm != AlgorithmSmart {
		t.Errorf("expected algorithm %q, got %q", AlgorithmSmart, s.algorithm)
	}
}

func TestMixedQuotaAndCooldownFailureNamesEachCandidate(t *testing.T) {
	db, err := caamdb.OpenAt(filepath.Join(t.TempDir(), "caam.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	now := time.Now()
	if _, err := db.SetCooldown("agy", "cooling", now, time.Hour, "private provider response"); err != nil {
		t.Fatal(err)
	}
	s := NewSelector(AlgorithmSmart, nil, db)
	s.SetUsageData(map[string]*UsageInfo{
		"cooling": {AvailScore: 100},
		"spent":   {ScopedPercent: 100, ScopedLabel: "private provider model"},
		"expired": {Error: "private provider response"},
	})
	s.SetProfileHealth(map[string]*health.ProfileHealth{
		"expired": {TokenExpiresAt: now.Add(-time.Hour)},
	})
	result, err := s.Select("agy", []string{"spent", "expired", "cooling"}, "")
	if result != nil || !errors.Is(err, ErrAllProfilesCooling) {
		t.Fatalf("expected cooldown failure: result=%+v err=%v", result, err)
	}
	msg := err.Error()
	last := -1
	for _, want := range []string{
		`"cooling": in cooldown (`,
		`"expired": Login required: credential expired`,
		`"spent": Model-scoped limit 100% used (exhausted)`,
	} {
		at := strings.Index(msg, want)
		if at <= last {
			t.Fatalf("missing or out-of-order rejection %q in %q", want, msg)
		}
		last = at
	}
	if strings.Contains(msg, "private provider") {
		t.Fatalf("copied provider data into quota diagnostics: %q", msg)
	}

	s.SetUsageData(map[string]*UsageInfo{"spent": {Error: "private provider response"}})
	_, err = s.Select("agy", []string{"spent", "cooling", "expired"}, "")
	if err == nil || errors.Is(err, ErrAllProfilesCooling) {
		t.Fatalf("unmeasured quota should fail before checking cooldown: %v", err)
	}
	for _, want := range []string{`"cooling": Usage data unavailable: no measured quota`,
		`"expired": Login required`, `"spent": Usage data unavailable: quota read failed`} {
		if !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "private provider") {
			t.Fatalf("incorrect rejection diagnostics: %s", err)
		}
	}
}

// Quota-aware selection must reject unsafe candidates before ranking. A lone
// candidate, a random choice, or a forced rotation cannot turn an unsuccessful
// read or a spent weekly/model allowance into a usable backup.
func TestQuotaEligibilityPrecedesEveryAlgorithmAndPolicy(t *testing.T) {
	now := time.Now()
	soon, later := now.Add(time.Minute), now.Add(time.Hour)
	data := map[string]*UsageInfo{
		"nil-row":          nil,
		"failed":           {Error: "synthetic private quota diagnostic", AvailScore: 100, ResetsAt: &soon},
		"primary-spent":    {PrimaryPercent: 100, AvailScore: 100, ResetsAt: &soon},
		"weekly-spent":     {SecondaryPercent: 100, AvailScore: 100, ResetsAt: &soon},
		"scoped-spent":     {ScopedPercent: 100, ScopedLabel: "Fable", AvailScore: 100, ResetsAt: &soon},
		"negative-primary": {PrimaryPercent: -1},
		"negative-weekly":  {SecondaryPercent: -1},
		"negative-scoped":  {ScopedPercent: -1},
		"excess-primary":   {PrimaryPercent: 101},
		"excess-weekly":    {SecondaryPercent: 101},
		"excess-scoped":    {ScopedPercent: 101},
		"invalid-score":    {AvailScore: 101},
		"weekly-only":      {SecondaryPercent: 42, AvailScore: 89, ResetsAt: &later},
	}
	blockedNames := []string{"missing", "nil-row", "failed", "primary-spent", "weekly-spent", "scoped-spent",
		"negative-primary", "negative-weekly", "negative-scoped", "excess-primary", "excess-weekly", "excess-scoped", "invalid-score"}
	profiles := append(append([]string(nil), blockedNames...), "weekly-only")
	before, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	for _, provider := range []string{"claude", "codex", "grok", "cursor"} {
		for _, algorithm := range []Algorithm{AlgorithmSmart, AlgorithmRoundRobin, AlgorithmRandom} {
			for _, policy := range []Policy{PolicyAvailability, PolicyDrain} {
				t.Run(provider+"/"+string(algorithm)+"/"+string(policy), func(t *testing.T) {
					s := NewSelector(algorithm, nil, nil)
					s.SetPolicy(policy)
					s.SetIgnoreCooldown(true)
					s.SetRNG(rand.New(rand.NewSource(42)))
					s.SetUsageData(data)
					// Strong credential/plan bonuses and the earliest reset must
					// never promote a quota-blocked seat over a measured account.
					healthData := map[string]*health.ProfileHealth{}
					for _, name := range blockedNames {
						healthData[name] = &health.ProfileHealth{TokenExpiresAt: now.Add(24 * time.Hour), PlanType: "enterprise"}
					}
					s.SetProfileHealth(healthData)
					result, err := s.Select(provider, profiles, "weekly-only")
					if err != nil || result == nil || result.Selected != "weekly-only" {
						t.Fatalf("unsafe quota won selection: %+v, %v", result, err)
					}
					if len(result.Alternatives) != len(profiles) {
						t.Fatalf("blocked profiles disappeared from diagnostics: %+v", result.Alternatives)
					}
					formatted := FormatResult(result)
					if !strings.Contains(formatted, "Unavailable:") || strings.Contains(formatted, "In cooldown:") ||
						strings.Contains(formatted, "Primary limit 0%") {
						t.Fatalf("selection fabricated a cooldown or absent session measurement: %s", formatted)
					}
					for _, alt := range result.Alternatives {
						if alt.Name == "weekly-only" {
							continue
						}
						if alt.Score > -9000 || len(alt.Reasons) != 1 || alt.Reasons[0].Positive || alt.Reasons[0].Text == "" {
							t.Fatalf("blocked account advertised as a ready backup: %+v", alt)
						}
						if strings.Contains(alt.Reasons[0].Text, "synthetic private quota diagnostic") {
							t.Fatal("selection repeated provider-controlled failure text")
						}
						if alt.Name == "scoped-spent" && !strings.Contains(alt.Reasons[0].Text, "Fable limit 100% used") {
							t.Fatalf("exhausted model quota lost its explanation: %+v", alt)
						}
					}
					for _, name := range blockedNames {
						if result, err := s.Select(provider, []string{name}, ""); err == nil || result != nil {
							t.Fatalf("sole blocked profile %s was selected: %+v, %v", name, result, err)
						}
					}
					if result, err := s.Select(provider, blockedNames, ""); err == nil || result != nil {
						t.Fatalf("all-blocked pool supplied a fallback: %+v, %v", result, err)
					}
				})
			}
		}
	}
	after, err := json.Marshal(data)
	if err != nil || string(before) != string(after) || profiles[0] != "missing" || profiles[len(profiles)-1] != "weekly-only" {
		t.Fatal("quota eligibility changed caller measurements or candidate ordering")
	}
}

func TestQuotaSelectionDistinguishesRequestedReadFromOptOut(t *testing.T) {
	for _, algorithm := range []Algorithm{AlgorithmSmart, AlgorithmRoundRobin, AlgorithmRandom} {
		for _, policy := range []Policy{PolicyAvailability, PolicyDrain} {
			s := NewSelector(algorithm, nil, nil)
			s.SetPolicy(policy)
			s.SetUsageData(map[string]*UsageInfo{})
			if result, err := s.Select("claude", []string{"only"}, ""); err == nil || result != nil {
				t.Fatalf("%s/%s treated an empty requested read as capacity: %+v, %v", algorithm, policy, result, err)
			}
			s.SetUsageData(map[string]*UsageInfo{"only": {AvailScore: 100}})
			if result, err := s.Select("claude", []string{"only"}, ""); err != nil || result == nil || result.Selected != "only" {
				t.Fatalf("%s/%s rejected measured zero: %+v, %v", algorithm, policy, result, err)
			}
			s.SetUsageData(nil)
			if result, err := s.Select("claude", []string{"offline"}, ""); err != nil || result == nil || result.Selected != "offline" {
				t.Fatalf("%s/%s changed explicit no-quota selection: %+v, %v", algorithm, policy, result, err)
			}
		}
	}
}

func TestCredentialEligibilityPrecedesEveryAlgorithmAndPolicy(t *testing.T) {
	now := time.Now()
	for _, algorithm := range []Algorithm{AlgorithmSmart, AlgorithmRoundRobin, AlgorithmRandom} {
		for _, policy := range []Policy{PolicyAvailability, PolicyDrain} {
			t.Run(string(algorithm)+"/"+string(policy), func(t *testing.T) {
				s := NewSelector(algorithm, nil, nil)
				s.SetPolicy(policy)
				s.SetIgnoreCooldown(true)
				s.SetProfileHealth(map[string]*health.ProfileHealth{
					"expired": {TokenExpiresAt: now.Add(-time.Second)},
					"rejected": {TokenExpiresAt: now.Add(time.Hour), SelfRefreshing: true,
						ProviderRejectedAt: now, RejectedFingerprint: "rejected", CredentialFingerprint: "rejected"},
					"usable": {TokenExpiresAt: now.Add(time.Hour)},
				})
				soon, later := now.Add(time.Minute), now.Add(time.Hour)
				s.SetUsageData(map[string]*UsageInfo{
					"expired":  {AvailScore: 100, ResetsAt: &soon},
					"rejected": {AvailScore: 100, ResetsAt: &soon},
					"usable":   {AvailScore: 1, ResetsAt: &later},
				})
				result, err := s.Select("cursor", []string{"expired", "rejected", "usable"}, "usable")
				if err != nil || result.Selected != "usable" {
					t.Fatalf("unusable credential won selection: %+v, %v", result, err)
				}
				blocked := 0
				for _, alt := range result.Alternatives {
					if alt.Name == "expired" || alt.Name == "rejected" {
						blocked++
						if alt.Score > -9000 || len(alt.Reasons) != 1 || !strings.Contains(alt.Reasons[0].Text, "Login required") {
							t.Fatalf("blocked account advertised as a ready backup: %+v", alt)
						}
					}
				}
				if blocked != 2 {
					t.Fatalf("selection omitted blocked-account explanations: %+v", result)
				}
				for _, name := range []string{"expired", "rejected"} {
					if result, err := s.Select("cursor", []string{name}, ""); err == nil || !strings.Contains(err.Error(), "login required") || !strings.Contains(err.Error(), name) {
						t.Fatalf("sole unusable account accepted: %+v, %v", result, err)
					}
				}
			})
		}
	}
}

func TestCredentialEligibilityRetainsRenewableAndUnknown(t *testing.T) {
	now := time.Now()
	for name, h := range map[string]*health.ProfileHealth{
		"unknown":           nil,
		"opaque":            {},
		"renewable_expired": {TokenExpiresAt: now.Add(-time.Hour), TokenRenewable: true},
		"native_renewal":    {TokenExpiresAt: now.Add(-time.Hour), SelfRefreshing: true},
		"api_key_only":      {SelfRefreshing: true, TokenRenewable: true},
	} {
		for _, algorithm := range []Algorithm{AlgorithmSmart, AlgorithmRoundRobin, AlgorithmRandom} {
			for _, policy := range []Policy{PolicyAvailability, PolicyDrain} {
				t.Run(name+"/"+string(algorithm)+"/"+string(policy), func(t *testing.T) {
					s := NewSelector(algorithm, nil, nil)
					s.SetPolicy(policy)
					s.SetProfileHealth(map[string]*health.ProfileHealth{name: h})
					result, err := s.Select("cursor", []string{name}, "")
					if err != nil || result.Selected != name {
						t.Fatalf("renewable/unknown credential became login-required: %+v, %v", result, err)
					}
				})
			}
		}
	}
}

func TestProfileHealthSnapshotsDoNotBorrowAnotherStore(t *testing.T) {
	store := health.NewStorage(filepath.Join(t.TempDir(), "health.json"))
	if err := store.SetTokenExpiry("cursor", "same-name", time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	s := NewSelector(AlgorithmSmart, store, nil)
	// An explicit empty snapshot describes an unknown isolated account.
	// Its name does not authorize the selector to borrow a vault deadline.
	s.SetProfileHealth(map[string]*health.ProfileHealth{})
	if result, err := s.Select("cursor", []string{"same-name"}, ""); err != nil || result.Selected != "same-name" {
		t.Fatalf("isolated account inherited vault health: %+v, %v", result, err)
	}
	h := &health.ProfileHealth{TokenExpiresAt: time.Now().Add(-time.Hour)}
	s.SetProfileHealth(map[string]*health.ProfileHealth{"same-name": h})
	h.TokenExpiresAt = time.Now().Add(time.Hour)
	if _, err := s.Select("cursor", []string{"same-name"}, ""); err == nil {
		t.Fatal("caller mutation changed a selector's copied health snapshot")
	}
}

func TestSelectRandom(t *testing.T) {
	s := NewSelector(AlgorithmRandom, nil, nil)
	s.SetRNG(rand.New(rand.NewSource(42))) // Fixed seed for determinism

	profiles := []string{"alpha", "beta", "gamma"}
	result, err := s.Select("claude", profiles, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if result.Algorithm != AlgorithmRandom {
		t.Errorf("expected algorithm %q, got %q", AlgorithmRandom, result.Algorithm)
	}

	// Selected should be one of the profiles
	found := false
	for _, p := range profiles {
		if result.Selected == p {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("selected profile %q not in input list", result.Selected)
	}

	// All profiles should appear in alternatives
	if len(result.Alternatives) != len(profiles) {
		t.Errorf("expected %d alternatives, got %d", len(profiles), len(result.Alternatives))
	}
}

func TestSelectRoundRobin(t *testing.T) {
	s := NewSelector(AlgorithmRoundRobin, nil, nil)

	t.Run("selects next profile in sequence", func(t *testing.T) {
		profiles := []string{"alpha", "beta", "gamma"}
		result, err := s.Select("claude", profiles, "alpha")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if result.Selected != "beta" {
			t.Errorf("expected 'beta' after 'alpha', got %q", result.Selected)
		}
	})

	t.Run("wraps around to first profile", func(t *testing.T) {
		profiles := []string{"alpha", "beta", "gamma"}
		result, err := s.Select("claude", profiles, "gamma")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if result.Selected != "alpha" {
			t.Errorf("expected 'alpha' after 'gamma', got %q", result.Selected)
		}
	})

	t.Run("handles no current profile", func(t *testing.T) {
		profiles := []string{"alpha", "beta", "gamma"}
		result, err := s.Select("claude", profiles, "")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		// Should select first in sorted order
		if result.Selected != "alpha" {
			t.Errorf("expected 'alpha' with no current, got %q", result.Selected)
		}
	})
}

func TestSelectSmart(t *testing.T) {
	s := NewSelector(AlgorithmSmart, nil, nil)
	s.SetRNG(rand.New(rand.NewSource(42))) // Fixed seed for determinism

	t.Run("selects from available profiles", func(t *testing.T) {
		profiles := []string{"alpha", "beta", "gamma"}
		result, err := s.Select("claude", profiles, "")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if result.Algorithm != AlgorithmSmart {
			t.Errorf("expected algorithm %q, got %q", AlgorithmSmart, result.Algorithm)
		}

		// Selected should be one of the profiles
		found := false
		for _, p := range profiles {
			if result.Selected == p {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("selected profile %q not in input list", result.Selected)
		}
	})

	t.Run("provides reasons for selection", func(t *testing.T) {
		profiles := []string{"work", "personal"}
		result, err := s.Select("claude", profiles, "")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		// Should have at least one alternative with reasons
		if len(result.Alternatives) == 0 {
			t.Fatal("expected alternatives")
		}

		hasReasons := false
		for _, alt := range result.Alternatives {
			if len(alt.Reasons) > 0 {
				hasReasons = true
				break
			}
		}
		if !hasReasons {
			t.Error("expected at least one alternative with reasons")
		}
	})
}

func TestSelectFiltersSystemProfiles(t *testing.T) {
	internal := []string{"_original", "_backup_20241217", "_caam-vault-backup~saved", ".caam_import_partial", ".import_tmp_work_123", ".staged-profile", ".personal"}
	for _, algorithm := range []Algorithm{AlgorithmSmart, AlgorithmRoundRobin, AlgorithmRandom} {
		for _, policy := range []Policy{PolicyAvailability, PolicyDrain} {
			t.Run(string(algorithm)+"/"+string(policy), func(t *testing.T) {
				s := NewSelector(algorithm, nil, nil)
				s.SetPolicy(policy)
				// Internal copies appear more attractive than the real account.
				// Neither quota scoring nor a cooldown override may admit them.
				usage := map[string]*UsageInfo{"work": {PrimaryPercent: 70, AvailScore: 30}}
				for _, name := range internal {
					usage[name] = &UsageInfo{AvailScore: 100}
				}
				s.SetUsageData(usage)
				s.SetIgnoreCooldown(true)
				profiles := append(append([]string{}, internal...), "work")
				result, err := s.Select("claude", profiles, "")
				if err != nil || result.Selected != "work" {
					t.Fatalf("internal entry was selected: result=%+v error=%v", result, err)
				}
				for _, alt := range result.Alternatives {
					if alt.Name != "work" {
						t.Errorf("internal entry became an alternative: %q", alt.Name)
					}
				}
				if _, err := s.Select("claude", internal, ""); err == nil || !strings.Contains(err.Error(), "no user profiles") {
					t.Fatalf("internal-only inventory did not fail closed: %v", err)
				}
			})
		}
	}
}

func TestCheckExplicitPreservesLaunchEligibility(t *testing.T) {
	now := time.Now()
	db, err := caamdb.OpenAt(filepath.Join(t.TempDir(), "caam.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.SetCooldown("cursor", ".cooling", now, time.Hour, "synthetic limit"); err != nil {
		t.Fatal(err)
	}
	for _, algorithm := range []Algorithm{AlgorithmSmart, AlgorithmRoundRobin, AlgorithmRandom} {
		for _, policy := range []Policy{PolicyAvailability, PolicyDrain} {
			for _, tc := range []struct {
				label     string
				name      string
				health    *health.ProfileHealth
				usage     map[string]*UsageInfo
				force     bool
				wantError string
			}{
				{label: "ordinary hidden account", name: ".personal"},
				{label: "similar but not private", name: ".caam-vault-backup-old"},
				{label: "renewable expiry", name: ".personal", health: &health.ProfileHealth{TokenExpiresAt: now.Add(-time.Hour), TokenRenewable: true}},
				{label: "hard expiry", name: ".personal", health: &health.ProfileHealth{TokenExpiresAt: now.Add(-time.Hour)}, force: true, wantError: "login required"},
				{label: "provider rejected", name: ".personal", health: &health.ProfileHealth{TokenExpiresAt: now.Add(time.Hour), ProviderRejectedAt: now, RejectedFingerprint: "rejected", CredentialFingerprint: "rejected"}, force: true, wantError: "login required"},
				{label: "missing requested quota", name: ".personal", usage: map[string]*UsageInfo{}, wantError: "measured available quota"},
				{label: "spent scoped quota", name: ".personal", usage: map[string]*UsageInfo{".personal": {ScopedPercent: 100, AvailScore: 100}}, force: true, wantError: "measured available quota"},
				{label: "measured quota", name: ".personal", usage: map[string]*UsageInfo{".personal": {PrimaryPercent: 96, AvailScore: 4}}},
				{label: "cooldown", name: ".cooling", wantError: "cooldown"},
				{label: "explicit cooldown override", name: ".cooling", force: true},
			} {
				t.Run(string(algorithm)+"/"+string(policy)+"/"+tc.label, func(t *testing.T) {
					s := NewSelector(algorithm, nil, db)
					s.SetPolicy(policy)
					s.SetIgnoreCooldown(tc.force)
					s.SetProfileHealth(map[string]*health.ProfileHealth{tc.name: tc.health})
					s.SetUsageData(tc.usage)
					err := s.CheckExplicit("cursor", tc.name)
					if tc.wantError == "" {
						if err != nil {
							t.Fatalf("explicit account was not launchable: %v", err)
						}
					} else if err == nil || !strings.Contains(err.Error(), tc.wantError) {
						t.Fatalf("explicit eligibility = %v, want %q", err, tc.wantError)
					}
					if result, err := s.Select("cursor", []string{tc.name}, ""); err == nil || result != nil {
						t.Fatalf("explicit access widened automatic selection: %+v, %v", result, err)
					}
				})
			}
		}
	}
	for _, name := range []string{"", ".", "..", " .personal", ".personal ", "two words", "../work", "_original", "_backup_saved", "_CAAM-VAULT-BACKUP~partial", ".CAAM_IMPORT_partial", ".IMPORT_TMP_work_123"} {
		s := NewSelector(AlgorithmSmart, nil, nil)
		s.SetIgnoreCooldown(true)
		if err := s.CheckExplicit("cursor", name); err == nil || !strings.Contains(err.Error(), "not a user account") {
			t.Errorf("explicit selection admitted non-account %q: %v", name, err)
		}
	}
}

func TestSelectSingleProfile(t *testing.T) {
	s := NewSelector(AlgorithmSmart, nil, nil)
	s.SetUsageData(map[string]*UsageInfo{
		"only-one": {PrimaryPercent: 87, AvailScore: 13},
	})

	profiles := []string{"only-one"}
	result, err := s.Select("claude", profiles, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if result.Selected != "only-one" {
		t.Errorf("expected 'only-one', got %q", result.Selected)
	}

	// A lone candidate must receive real scoring, including its quota, rather
	// than being presented as unconditionally healthy with a fabricated score.
	found := false
	for _, alt := range result.Alternatives {
		if alt.Name == "only-one" {
			for _, r := range alt.Reasons {
				if strings.Contains(r.Text, "Primary limit 87% used") {
					found = true
					break
				}
			}
		}
	}
	if !found {
		t.Error("single-profile selection omitted its quota assessment")
	}
}

func TestSelectSoleUserEligibility(t *testing.T) {
	db, err := caamdb.OpenAt(filepath.Join(t.TempDir(), "caam.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.SetCooldown("codex", "cooling", time.Now().UTC(), time.Hour, "synthetic limit"); err != nil {
		t.Fatal(err)
	}

	for _, algorithm := range []Algorithm{AlgorithmSmart, AlgorithmRoundRobin, AlgorithmRandom} {
		for _, policy := range []Policy{PolicyAvailability, PolicyDrain} {
			for _, tc := range []struct {
				name     string
				profiles []string
				force    bool
				want     string
				wantErr  string
			}{
				{name: "cooling", profiles: []string{"cooling"}, wantErr: "cooldown"},
				{name: "cooling with backup", profiles: []string{"_backup_20261006", "cooling"}, wantErr: "cooldown"},
				{name: "system only", profiles: []string{"_original"}, wantErr: "no user profiles"},
				{name: "system only forced", profiles: []string{"_original"}, force: true, wantErr: "no user profiles"},
				{name: "healthy", profiles: []string{"healthy"}, want: "healthy"},
				{name: "healthy with backup", profiles: []string{"_original", "healthy"}, want: "healthy"},
				{name: "cooling forced", profiles: []string{"_original", "cooling"}, force: true, want: "cooling"},
			} {
				t.Run(string(algorithm)+"/"+string(policy)+"/"+tc.name, func(t *testing.T) {
					s := NewSelector(algorithm, nil, db)
					s.SetPolicy(policy)
					s.SetIgnoreCooldown(tc.force)
					result, err := s.Select("codex", tc.profiles, "")
					if tc.wantErr != "" {
						if err == nil || !strings.Contains(err.Error(), tc.wantErr) || result != nil {
							t.Fatalf("Select() = %+v, %v; want refusal containing %q", result, err, tc.wantErr)
						}
						return
					}
					if err != nil || result == nil || result.Selected != tc.want {
						t.Fatalf("Select() = %+v, %v; want %s", result, err, tc.want)
					}
					if len(result.Alternatives) != 1 || result.Alternatives[0].Name != tc.want {
						t.Fatalf("system snapshot entered candidate results: %+v", result.Alternatives)
					}
				})
			}
		}
	}
}

func TestSelectSingleProfileDrainPolicy(t *testing.T) {
	reset := time.Now().Add(time.Hour)
	for _, tc := range []struct {
		name string
		used int
		want string
	}{
		{name: "usable quota", used: 90, want: "90% used"},
		{name: "above ceiling", used: 96, want: "no drain-eligible profile"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewSelector(AlgorithmSmart, nil, nil)
			s.SetPolicy(PolicyDrain)
			s.SetUsageData(map[string]*UsageInfo{
				"only": {PrimaryPercent: tc.used, AvailScore: 100 - tc.used, ResetsAt: &reset},
			})
			result, err := s.Select("codex", []string{"only"}, "only")
			if err != nil || result == nil || result.Selected != "only" {
				t.Fatalf("Select() = %+v, %v", result, err)
			}
			if !strings.Contains(result.Explanation, tc.want) {
				t.Fatalf("single candidate bypassed drain policy: explanation %q, want %q", result.Explanation, tc.want)
			}
		})
	}
}

func TestSelectNoProfiles(t *testing.T) {
	s := NewSelector(AlgorithmSmart, nil, nil)

	_, err := s.Select("claude", nil, "")
	if err == nil {
		t.Fatal("expected error with no profiles")
	}
	if !strings.Contains(err.Error(), "no profiles") {
		t.Errorf("unexpected error message: %v", err)
	}
}

func TestFormatDuration(t *testing.T) {
	tests := []struct {
		duration time.Duration
		expected string
	}{
		{30 * time.Second, "30s"},
		{90 * time.Second, "1m"},
		{5 * time.Minute, "5m"},
		{90 * time.Minute, "1h 30m"},
		{2 * time.Hour, "2h"},
		{25 * time.Hour, "1d 1h"},
		{48 * time.Hour, "2d"},
		{50 * time.Hour, "2d 2h"},
	}

	for _, tc := range tests {
		result := formatDuration(tc.duration)
		if result != tc.expected {
			t.Errorf("formatDuration(%v) = %q, expected %q", tc.duration, result, tc.expected)
		}
	}
}

func TestFormatResult(t *testing.T) {
	t.Run("nil result", func(t *testing.T) {
		output := FormatResult(nil)
		if !strings.Contains(output, "No selection") {
			t.Errorf("unexpected output for nil: %q", output)
		}
	})

	t.Run("basic result", func(t *testing.T) {
		result := &Result{
			Selected:  "work",
			Algorithm: AlgorithmSmart,
			Alternatives: []ProfileScore{
				{
					Name:  "work",
					Score: 150,
					Reasons: []Reason{
						{Text: "Healthy token", Positive: true},
						{Text: "Not used recently", Positive: true},
					},
				},
				{
					Name:  "personal",
					Score: 100,
					Reasons: []Reason{
						{Text: "Used recently", Positive: false},
					},
				},
			},
		}

		output := FormatResult(result)
		if !strings.Contains(output, "Recommended: work") {
			t.Errorf("output missing recommended profile: %q", output)
		}
		if !strings.Contains(output, "Healthy token") {
			t.Errorf("output missing reason: %q", output)
		}
		if !strings.Contains(output, "Alternatives:") {
			t.Errorf("output missing alternatives section: %q", output)
		}
		if !strings.Contains(output, "personal") {
			t.Errorf("output missing alternative profile: %q", output)
		}
	})

	t.Run("with cooldown profiles", func(t *testing.T) {
		result := &Result{
			Selected:  "work",
			Algorithm: AlgorithmSmart,
			Alternatives: []ProfileScore{
				{
					Name:  "work",
					Score: 150,
					Reasons: []Reason{
						{Text: "Healthy", Positive: true},
					},
				},
				{
					Name:  "blocked",
					Score: -10000,
					Reasons: []Reason{
						{Text: "In cooldown (2h remaining)", Positive: false},
					},
				},
			},
		}

		output := FormatResult(result)
		if !strings.Contains(output, "Unavailable:") || !strings.Contains(output, "In cooldown (2h remaining)") {
			t.Errorf("output missing unavailable section or actual cooldown reason: %q", output)
		}
		if !strings.Contains(output, "blocked") {
			t.Errorf("output missing cooldown profile: %q", output)
		}
	})
}

func TestAlgorithmConstants(t *testing.T) {
	// Ensure algorithm constants have expected values
	if AlgorithmSmart != "smart" {
		t.Errorf("AlgorithmSmart = %q, expected 'smart'", AlgorithmSmart)
	}
	if AlgorithmRoundRobin != "round_robin" {
		t.Errorf("AlgorithmRoundRobin = %q, expected 'round_robin'", AlgorithmRoundRobin)
	}
	if AlgorithmRandom != "random" {
		t.Errorf("AlgorithmRandom = %q, expected 'random'", AlgorithmRandom)
	}
}

// timePtr returns a pointer to t.
func timePtr(t time.Time) *time.Time {
	return &t
}

// TestDrainPolicyABCase is the A/B test case from issue #81:
//   - Profile A: 90% used, resets in one hour.
//   - Profile B: 5% used, resets in six days.
//
// In drain-before-reset mode, A should win (its quota expires soonest and it
// is still under the safety ceiling). Under the default availability policy,
// B should win — proving drain is strictly opt-in.
func TestDrainPolicyABCase(t *testing.T) {
	now := time.Now()
	usageData := map[string]*UsageInfo{
		"profile-a": {
			ProfileName:    "profile-a",
			PrimaryPercent: 90,
			AvailScore:     10,
			// One hour out (plus a few seconds so the selector's own clock,
			// read slightly later, still formats the horizon as "1h").
			ResetsAt: timePtr(now.Add(1*time.Hour + 30*time.Second)),
		},
		"profile-b": {
			ProfileName:    "profile-b",
			PrimaryPercent: 5,
			AvailScore:     95,
			ResetsAt:       timePtr(now.Add(6 * 24 * time.Hour)),
		},
	}

	t.Run("drain prefers soonest reset", func(t *testing.T) {
		s := NewSelector(AlgorithmSmart, nil, nil)
		s.SetRNG(rand.New(rand.NewSource(42)))
		s.SetPolicy(PolicyDrain)
		s.SetUsageData(usageData)

		result, err := s.Select("codex", []string{"profile-a", "profile-b"}, "")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if result.Selected != "profile-a" {
			t.Errorf("drain policy selected %q, expected 'profile-a' (soonest reset)", result.Selected)
		}

		// Explanation shape from issue #81:
		// "chose X: resets in 42m, 91% used; fallback Y held in reserve"
		for _, want := range []string{"chose profile-a", "resets in 1h", "90% used", "fallback profile-b held in reserve"} {
			if !strings.Contains(result.Explanation, want) {
				t.Errorf("explanation %q missing %q", result.Explanation, want)
			}
		}
	})

	t.Run("default availability policy is unchanged", func(t *testing.T) {
		s := NewSelector(AlgorithmSmart, nil, nil)
		s.SetRNG(rand.New(rand.NewSource(42)))
		// No SetPolicy call: default must remain availability-first.
		s.SetUsageData(usageData)

		result, err := s.Select("codex", []string{"profile-a", "profile-b"}, "")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if result.Selected != "profile-b" {
			t.Errorf("default policy selected %q, expected 'profile-b' (most headroom)", result.Selected)
		}
		if result.Explanation != "" {
			t.Errorf("default policy should not emit a drain explanation, got %q", result.Explanation)
		}
	})
}

// TestDrainPolicyCeiling verifies the headroom ceiling: a profile at or above
// the ceiling is held in reserve even if its quota resets soonest.
func TestDrainPolicyCeiling(t *testing.T) {
	now := time.Now()
	usageData := map[string]*UsageInfo{
		"nearly-empty": {
			ProfileName:    "nearly-empty",
			PrimaryPercent: 96, // above the default 95% ceiling
			AvailScore:     4,
			ResetsAt:       timePtr(now.Add(1 * time.Hour)),
		},
		"fresh": {
			ProfileName:    "fresh",
			PrimaryPercent: 5,
			AvailScore:     95,
			ResetsAt:       timePtr(now.Add(6 * 24 * time.Hour)),
		},
	}

	t.Run("default ceiling holds 96% profile in reserve", func(t *testing.T) {
		s := NewSelector(AlgorithmSmart, nil, nil)
		s.SetPolicy(PolicyDrain)
		s.SetUsageData(usageData)

		result, err := s.Select("codex", []string{"nearly-empty", "fresh"}, "")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if result.Selected != "fresh" {
			t.Errorf("selected %q, expected 'fresh' (nearly-empty is above the 95%% ceiling)", result.Selected)
		}
	})

	t.Run("raised ceiling re-enables drain candidate", func(t *testing.T) {
		s := NewSelector(AlgorithmSmart, nil, nil)
		s.SetPolicy(PolicyDrain)
		s.SetDrainCeiling(98)
		s.SetUsageData(usageData)

		result, err := s.Select("codex", []string{"nearly-empty", "fresh"}, "")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if result.Selected != "nearly-empty" {
			t.Errorf("selected %q, expected 'nearly-empty' under a 98%% ceiling", result.Selected)
		}
	})

	t.Run("secondary window counts toward the ceiling", func(t *testing.T) {
		s := NewSelector(AlgorithmSmart, nil, nil)
		s.SetPolicy(PolicyDrain)
		data := map[string]*UsageInfo{
			"weekly-capped": {
				ProfileName:      "weekly-capped",
				PrimaryPercent:   10,
				SecondaryPercent: 97, // weekly cap nearly exhausted
				AvailScore:       10,
				ResetsAt:         timePtr(now.Add(30 * time.Minute)),
			},
			"fresh": {
				ProfileName:    "fresh",
				PrimaryPercent: 5,
				AvailScore:     95,
				ResetsAt:       timePtr(now.Add(6 * 24 * time.Hour)),
			},
		}
		s.SetUsageData(data)

		result, err := s.Select("codex", []string{"weekly-capped", "fresh"}, "")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if result.Selected != "fresh" {
			t.Errorf("selected %q, expected 'fresh' (weekly-capped secondary window is above the ceiling)", result.Selected)
		}
	})
}

// TestDrainPolicyNoResetData verifies that with no drain-eligible candidates
// (no reset timestamps), drain falls back to availability-ranked reserves.
func TestDrainPolicyNoResetData(t *testing.T) {
	usageData := map[string]*UsageInfo{
		"alpha": {ProfileName: "alpha", PrimaryPercent: 60, AvailScore: 40},
		"beta":  {ProfileName: "beta", PrimaryPercent: 20, AvailScore: 80},
	}

	s := NewSelector(AlgorithmSmart, nil, nil)
	s.SetPolicy(PolicyDrain)
	s.SetUsageData(usageData)

	result, err := s.Select("codex", []string{"alpha", "beta"}, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Selected != "beta" {
		t.Errorf("selected %q, expected 'beta' (highest availability among reserves)", result.Selected)
	}
	if !strings.Contains(result.Explanation, "no drain-eligible profile") {
		t.Errorf("explanation %q should note there was no drain-eligible profile", result.Explanation)
	}
}

func TestSetPolicyIgnoresUnknown(t *testing.T) {
	s := NewSelector(AlgorithmSmart, nil, nil)
	if s.policy != PolicyAvailability {
		t.Fatalf("default policy = %q, expected availability", s.policy)
	}
	s.SetPolicy(Policy("bogus"))
	if s.policy != PolicyAvailability {
		t.Errorf("unknown policy changed selector policy to %q", s.policy)
	}
	s.SetPolicy(PolicyDrain)
	if s.policy != PolicyDrain {
		t.Errorf("policy = %q, expected drain", s.policy)
	}

	// Ceiling bounds
	if s.drainCeiling != DefaultDrainCeiling {
		t.Fatalf("default ceiling = %d, expected %d", s.drainCeiling, DefaultDrainCeiling)
	}
	s.SetDrainCeiling(0)
	if s.drainCeiling != DefaultDrainCeiling {
		t.Errorf("out-of-range ceiling was applied: %d", s.drainCeiling)
	}
	s.SetDrainCeiling(80)
	if s.drainCeiling != 80 {
		t.Errorf("ceiling = %d, expected 80", s.drainCeiling)
	}
}

func TestSetAvoidRecent(t *testing.T) {
	s := NewSelector(AlgorithmSmart, nil, nil)

	// Default
	if s.avoidRecent != 30*time.Minute {
		t.Errorf("default avoidRecent = %v, expected 30m", s.avoidRecent)
	}

	// After setting
	s.SetAvoidRecent(2 * time.Hour)
	if s.avoidRecent != 2*time.Hour {
		t.Errorf("avoidRecent = %v, expected 2h", s.avoidRecent)
	}
}
