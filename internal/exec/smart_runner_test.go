package exec

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authpool"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	caamdb "github.com/Dicklesworthstone/coding_agent_account_manager/internal/db"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/handoff"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/notify"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/pty"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/ratelimit"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/rotation"
)

// =============================================================================
// HandoffState Tests
// =============================================================================

func TestHandoffState_String(t *testing.T) {
	tests := []struct {
		state    HandoffState
		expected string
	}{
		{Running, "RUNNING"},
		{RateLimited, "RATE_LIMITED"},
		{SelectingBackup, "SELECTING_BACKUP"},
		{SwappingAuth, "SWAPPING_AUTH"},
		{LoggingIn, "LOGGING_IN"},
		{LoginComplete, "LOGIN_COMPLETE"},
		{HandoffFailed, "HANDOFF_FAILED"},
		{ManualMode, "MANUAL_MODE"},
		{HandoffState(999), "UNKNOWN"},
	}

	for _, tt := range tests {
		t.Run(tt.expected, func(t *testing.T) {
			if got := tt.state.String(); got != tt.expected {
				t.Errorf("HandoffState.String() = %v, want %v", got, tt.expected)
			}
		})
	}
}

// =============================================================================
// SmartRunner Tests
// =============================================================================

func TestNewSmartRunner(t *testing.T) {
	t.Run("creates runner with defaults", func(t *testing.T) {
		registry := provider.NewRegistry()
		runner := NewRunner(registry)

		sr := NewSmartRunner(runner, SmartRunnerOptions{})

		if sr == nil {
			t.Fatal("NewSmartRunner returned nil")
		}
		if sr.Runner != runner {
			t.Error("Runner not set correctly")
		}
		if sr.state != Running {
			t.Errorf("initial state = %v, want %v", sr.state, Running)
		}
		if sr.notifier == nil {
			t.Error("notifier should have default value")
		}
		if sr.retryConfig.MaxRetries != config.DefaultWrapConfig().MaxRetries {
			t.Error("nil retry config should use default retry budget")
		}
	})

	t.Run("creates runner with custom options", func(t *testing.T) {
		registry := provider.NewRegistry()
		runner := NewRunner(registry)
		vault := authfile.NewVault(t.TempDir())
		pool := authpool.NewAuthPool()
		notifier := &notify.TerminalNotifier{}
		handoffCfg := &config.HandoffConfig{
			AutoTrigger:      true,
			MaxRetries:       3,
			FallbackToManual: true,
		}

		sr := NewSmartRunner(runner, SmartRunnerOptions{
			Vault:            vault,
			AuthPool:         pool,
			Notifier:         notifier,
			HandoffConfig:    handoffCfg,
			CooldownDuration: 30 * time.Minute,
		})

		if sr.vault != vault {
			t.Error("vault not set correctly")
		}
		if sr.authPool != pool {
			t.Error("authPool not set correctly")
		}
		if sr.notifier != notifier {
			t.Error("notifier not set correctly")
		}
		if sr.handoffConfig != handoffCfg {
			t.Error("handoffConfig not set correctly")
		}
		if sr.cooldownDuration != 30*time.Minute {
			t.Errorf("cooldownDuration = %v, want 30m", sr.cooldownDuration)
		}
	})
	t.Run("explicit zero retry policy is preserved", func(t *testing.T) {
		cfg := smartRetryPolicy(0, 0)
		cfg.CooldownDuration = 0
		sr := NewSmartRunner(&Runner{}, SmartRunnerOptions{RetryConfig: cfg})
		if sr.retryConfig.MaxRetries != 0 || sr.cooldownDuration != 0 {
			t.Fatal("explicit zero retry or cooldown setting replaced with defaults")
		}
		cfg.MaxRetries = 9
		if sr.retryConfig.MaxRetries != 0 {
			t.Fatal("runner retained mutable caller retry policy")
		}
	})
}

func TestSmartRunner_setState(t *testing.T) {
	registry := provider.NewRegistry()
	runner := NewRunner(registry)
	sr := NewSmartRunner(runner, SmartRunnerOptions{})

	states := []HandoffState{
		Running,
		RateLimited,
		SelectingBackup,
		SwappingAuth,
		LoggingIn,
		LoginComplete,
		HandoffFailed,
		ManualMode,
	}

	for _, state := range states {
		t.Run(state.String(), func(t *testing.T) {
			sr.setState(state)

			sr.mu.Lock()
			got := sr.state
			sr.mu.Unlock()

			if got != state {
				t.Errorf("setState() = %v, want %v", got, state)
			}
		})
	}
}

func TestSmartRunner_InitialState(t *testing.T) {
	registry := provider.NewRegistry()
	runner := NewRunner(registry)
	sr := NewSmartRunner(runner, SmartRunnerOptions{})

	if sr.handoffCount != 0 {
		t.Errorf("initial handoffCount = %d, want 0", sr.handoffCount)
	}
	if sr.currentProfile != "" {
		t.Errorf("initial currentProfile = %q, want empty", sr.currentProfile)
	}
	if sr.previousProfile != "" {
		t.Errorf("initial previousProfile = %q, want empty", sr.previousProfile)
	}
}

func TestSmartRunner_DrainLoginDone(t *testing.T) {
	registry := provider.NewRegistry()
	runner := NewRunner(registry)
	sr := NewSmartRunner(runner, SmartRunnerOptions{})

	sr.loginDone <- loginResult{success: true}
	sr.drainLoginDone()

	select {
	case <-sr.loginDone:
		t.Fatal("expected loginDone to be empty after drain")
	default:
	}

	// Ensure drain is safe on empty channel
	sr.drainLoginDone()
}

// =============================================================================
// Mock Notifier for Testing
// =============================================================================

type mockNotifier struct {
	alerts []*notify.Alert
}

func (m *mockNotifier) Notify(alert *notify.Alert) error {
	m.alerts = append(m.alerts, alert)
	return nil
}

func (m *mockNotifier) Name() string {
	return "mock"
}

func (m *mockNotifier) Available() bool {
	return true
}

func TestSmartRunner_NotifierIntegration(t *testing.T) {
	registry := provider.NewRegistry()
	runner := NewRunner(registry)
	notifier := &mockNotifier{}

	sr := NewSmartRunner(runner, SmartRunnerOptions{
		Notifier: notifier,
	})

	// Test notifyHandoff
	sr.notifyHandoff("profile1", "profile2")

	if len(notifier.alerts) != 1 {
		t.Fatalf("expected 1 alert, got %d", len(notifier.alerts))
	}
	if notifier.alerts[0].Level != notify.Info {
		t.Errorf("expected Info level, got %v", notifier.alerts[0].Level)
	}
	if notifier.alerts[0].Title != "Switching profiles" {
		t.Errorf("unexpected title: %s", notifier.alerts[0].Title)
	}
}

func TestSmartRunner_FailWithManual(t *testing.T) {
	registry := provider.NewRegistry()
	runner := NewRunner(registry)
	notifier := &mockNotifier{}

	sr := NewSmartRunner(runner, SmartRunnerOptions{
		Notifier: notifier,
	})
	sr.currentProfile = "test-profile"

	sr.failWithManual("test error: %s", "details")

	if sr.state != HandoffFailed {
		t.Errorf("state = %v, want %v", sr.state, HandoffFailed)
	}
	if len(notifier.alerts) != 1 {
		t.Fatalf("expected 1 alert, got %d", len(notifier.alerts))
	}
	if notifier.alerts[0].Level != notify.Warning {
		t.Errorf("expected Warning level, got %v", notifier.alerts[0].Level)
	}
}

func TestSmartRunner_WithRotation(t *testing.T) {
	registry := provider.NewRegistry()
	runner := NewRunner(registry)
	selector := rotation.NewSelector(rotation.AlgorithmSmart, nil, nil)

	sr := NewSmartRunner(runner, SmartRunnerOptions{
		Rotation: selector,
	})

	if sr.rotation != selector {
		t.Error("rotation selector not set correctly")
	}
}

func TestSmartRunnerRejectsExpiredHandoffBeforeChangingAuth(t *testing.T) {
	root := t.TempDir()
	t.Setenv("CAAM_HOME", filepath.Join(root, "caam"))
	t.Setenv("CODEX_HOME", filepath.Join(root, "codex"))
	vault := authfile.NewVault(filepath.Join(root, "custom-vault"))
	payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d}`, time.Now().Add(-time.Hour).Unix())))
	expired := []byte(fmt.Sprintf(`{"tokens":{"access_token":%q}}`, "e30."+payload+".synthetic"))
	writeSmartSwitchFile(t, vault.BackupPath("codex", "expired", "auth.json"), expired)
	livePath := filepath.Join(root, "codex", "auth.json")
	live := smartSwitchCredentials("live", time.Now().Add(time.Hour))
	writeSmartSwitchFile(t, livePath, live)
	sr := NewSmartRunner(&Runner{}, SmartRunnerOptions{
		Vault:       vault,
		Rotation:    rotation.NewSelector(rotation.AlgorithmRoundRobin, nil, nil),
		Notifier:    &mockNotifier{},
		RetryConfig: smartRetryPolicy(3, 0),
	})
	sr.currentProfile = "live"
	called := false
	sr.loginHandler = &smartSwitchLoginHandler{
		LoginHandler: handoff.GetHandler("codex"),
		trigger: func() error {
			called = true
			return nil
		},
	}
	sr.handleRateLimit(context.Background())
	if called || sr.getState() != HandoffFailed || sr.currentProfile != "live" {
		t.Fatalf("expired credential advanced handoff: called=%v state=%s current=%s", called, sr.getState(), sr.currentProfile)
	}
	assertSmartSwitchFile(t, livePath, live)
	profiles, err := vault.List("codex")
	if err != nil || len(profiles) != 1 || profiles[0] != "expired" {
		t.Fatalf("failed selection changed vault: profiles=%v err=%v", profiles, err)
	}
}

func TestSmartRunnerRateLimitExcludesCurrentBeforeEverySelection(t *testing.T) {
	for _, algorithm := range []rotation.Algorithm{rotation.AlgorithmSmart, rotation.AlgorithmRandom, rotation.AlgorithmRoundRobin} {
		for _, policy := range []rotation.Policy{rotation.PolicyAvailability, rotation.PolicyDrain} {
			t.Run(string(algorithm)+"/"+string(policy), func(t *testing.T) {
				root := t.TempDir()
				t.Setenv("CAAM_HOME", filepath.Join(root, "caam"))
				t.Setenv("CODEX_HOME", filepath.Join(root, "codex"))
				vault := authfile.NewVault(filepath.Join(root, "vault"))
				current := smartSwitchCredentials("current", time.Now().Add(time.Hour))
				backup := smartSwitchCredentials("backup", time.Now().Add(time.Hour))
				writeSmartSwitchFile(t, vault.BackupPath("codex", "current", "auth.json"), current)
				writeSmartSwitchFile(t, vault.BackupPath("codex", "backup", "auth.json"), backup)
				livePath := filepath.Join(root, "codex", "auth.json")
				writeSmartSwitchFile(t, livePath, current)
				selector := rotation.NewSelector(algorithm, nil, nil)
				selector.SetPolicy(policy)
				selector.SetProfileHealth(map[string]*health.ProfileHealth{
					"current": {TokenRenewable: true, PlanType: "enterprise"},
					"backup":  {TokenRenewable: true},
				})
				// No DB: recording a cooldown cannot be the only thing that
				// prevents selecting the higher-scoring current account.
				sr := NewSmartRunner(&Runner{}, SmartRunnerOptions{Vault: vault, Rotation: selector, Notifier: &mockNotifier{}, RetryConfig: smartRetryPolicy(3, 0)})
				sr.currentProfile = "current"
				var err error
				sr.detector, err = ratelimit.NewDetector(ratelimit.ProviderCodex, nil)
				if err != nil {
					t.Fatal(err)
				}
				calls := 0
				sr.loginHandler = &smartSwitchLoginHandler{LoginHandler: handoff.GetHandler("codex"), trigger: func() error {
					calls++
					assertSmartSwitchFile(t, livePath, backup)
					sr.loginDone <- loginResult{success: true}
					return nil
				}}
				sr.handleRateLimit(context.Background())
				if calls != 1 || sr.currentProfile != "backup" || sr.getState() != Running {
					t.Fatalf("usable backup not selected: calls=%d current=%s state=%s", calls, sr.currentProfile, sr.getState())
				}
			})
		}
	}
}

func TestSmartRunnerRecordsLimitWhenNoBackupExists(t *testing.T) {
	root := t.TempDir()
	t.Setenv("CAAM_HOME", filepath.Join(root, "caam"))
	t.Setenv("CODEX_HOME", filepath.Join(root, "codex"))
	db, err := caamdb.OpenAt(filepath.Join(root, "events.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	vault := authfile.NewVault(filepath.Join(root, "vault"))
	current := smartSwitchCredentials("current", time.Now().Add(time.Hour))
	writeSmartSwitchFile(t, vault.BackupPath("codex", "current", "auth.json"), current)
	livePath := filepath.Join(root, "codex", "auth.json")
	writeSmartSwitchFile(t, livePath, current)
	sr := NewSmartRunner(&Runner{}, SmartRunnerOptions{Vault: vault, DB: db, Rotation: rotation.NewSelector(rotation.AlgorithmSmart, nil, db), Notifier: &mockNotifier{}})
	sr.currentProfile = "current"
	sr.loginHandler = &smartSwitchLoginHandler{
		LoginHandler: handoff.GetHandler("codex"),
		trigger: func() error {
			t.Fatal("selection attempted a login without a backup")
			return nil
		},
	}
	sr.handleRateLimit(context.Background())
	if sr.getState() != HandoffFailed {
		t.Fatalf("state = %s, want failed without backup", sr.getState())
	}
	alerts := sr.notifier.(*mockNotifier).alerts
	if len(alerts) == 0 || !strings.Contains(alerts[len(alerts)-1].Message, "no other profiles available") {
		t.Fatalf("no-backup fixture did not reach selection: %+v", alerts)
	}
	cooldown, err := db.ActiveCooldown("codex", "current", time.Now())
	if err != nil || cooldown == nil {
		t.Fatalf("detected rate limit was not persisted: cooldown=%+v err=%v", cooldown, err)
	}
	assertSmartSwitchFile(t, livePath, current)
}

func TestSmartRunnerHandoffPreservesActualCredentialOwner(t *testing.T) {
	for _, tc := range []struct {
		name            string
		liveOwner       string
		malformedTarget bool
		loginFails      bool
		rotatesLive     bool
		corruptRollback bool
		backupMode      string
	}{
		{name: "rotated named login", liveOwner: "alice"},
		{name: "external login does not overwrite startup profile", liveOwner: "carol"},
		{name: "malformed target does not trigger backup or rollback", liveOwner: "alice", malformedTarget: true},
		{name: "rollback restores unchanged named login", liveOwner: "alice", loginFails: true},
		{name: "rollback restores actual external login without routing a recovery profile", liveOwner: "carol", loginFails: true},
		{name: "renewed native credential stops rollback", liveOwner: "alice", loginFails: true, rotatesLive: true},
		{name: "changed saved rollback source remains untouched", liveOwner: "alice", loginFails: true, corruptRollback: true},
		{name: "disabled backup still permits captured in-process recovery", liveOwner: "carol", loginFails: true, backupMode: "never"},
		{name: "automatic snapshot does not replace named account identity", liveOwner: "alice", loginFails: true, backupMode: "always"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("CAAM_HOME", filepath.Join(root, "caam"))
			codexHome := filepath.Join(root, "codex")
			t.Setenv("CODEX_HOME", codexHome)
			if tc.backupMode != "" {
				cfg := config.DefaultSPMConfig()
				cfg.Safety.AutoBackupBeforeSwitch = tc.backupMode
				if err := cfg.Save(); err != nil {
					t.Fatal(err)
				}
			}
			vault := authfile.NewVault(filepath.Join(root, "vault"))
			base := time.Date(2033, 1, 1, 0, 0, 0, 0, time.UTC)
			alice := smartSwitchCredentials("alice", base)
			live := smartSwitchCredentials(tc.liveOwner, base.Add(time.Hour))
			bob := smartSwitchCredentials("bob", base.Add(2*time.Hour))
			rotatedBob := smartSwitchCredentials("bob", base.Add(3*time.Hour))
			if tc.malformedTarget {
				bob = []byte(`{"tokens":`)
			}
			alicePath := vault.BackupPath("codex", "alice", "auth.json")
			bobPath := vault.BackupPath("codex", "bob", "auth.json")
			livePath := filepath.Join(codexHome, "auth.json")
			writeSmartSwitchFile(t, alicePath, alice)
			writeSmartSwitchFile(t, bobPath, bob)
			writeSmartSwitchFile(t, livePath, alice)

			notifier := &mockNotifier{}
			sr := NewSmartRunner(&Runner{}, SmartRunnerOptions{
				Vault:       vault,
				Rotation:    rotation.NewSelector(rotation.AlgorithmRoundRobin, nil, nil),
				Notifier:    notifier,
				RetryConfig: smartRetryPolicy(3, 0),
			})
			sr.currentProfile = "alice"
			var err error
			sr.currentIdentity, err = authfile.CaptureLiveIdentity(authfile.CodexAuthFiles())
			if err != nil || sr.currentIdentity == nil {
				t.Fatalf("capture process account before native changes: %v", err)
			}
			writeSmartSwitchFile(t, livePath, live)
			sr.detector, err = ratelimit.NewDetector(ratelimit.ProviderCodex, nil)
			if err != nil {
				t.Fatal(err)
			}
			loginCalls := 0
			sr.loginHandler = &smartSwitchLoginHandler{
				LoginHandler: handoff.GetHandler("codex"),
				trigger: func() error {
					loginCalls++
					assertSmartSwitchFile(t, livePath, bob)
					if tc.loginFails {
						if tc.rotatesLive {
							writeSmartSwitchFile(t, livePath, rotatedBob)
						}
						if tc.corruptRollback {
							writeSmartSwitchFile(t, alicePath, []byte(`{"tokens":`))
						}
						return fmt.Errorf("synthetic login failure")
					}
					sr.loginDone <- loginResult{success: true}
					return nil
				},
			}
			sr.handleRateLimit(context.Background())

			if tc.malformedTarget {
				if loginCalls != 0 || sr.getState() != HandoffFailed || sr.currentProfile != "alice" {
					t.Fatalf("malformed target advanced handoff: calls=%d state=%s current=%s", loginCalls, sr.getState(), sr.currentProfile)
				}
				assertSmartSwitchFile(t, livePath, live)
				assertSmartSwitchFile(t, alicePath, alice)
				profiles, err := vault.List("codex")
				if err != nil || len(profiles) != 2 {
					t.Fatalf("malformed target changed vault: profiles=%v err=%v", profiles, err)
				}
				return
			}
			if loginCalls != 1 {
				t.Fatalf("login calls = %d, want 1", loginCalls)
			}
			wantAlice := alice
			if tc.liveOwner == "alice" {
				wantAlice = live
			}
			if !tc.corruptRollback {
				assertSmartSwitchFile(t, alicePath, wantAlice)
			}
			assertSmartSwitchFile(t, bobPath, bob)
			if !tc.loginFails {
				assertSmartSwitchFile(t, livePath, bob)
				if sr.currentProfile != "bob" || sr.handoffCount != 1 || sr.getState() != Running {
					t.Fatalf("successful handoff state: current=%s count=%d state=%s", sr.currentProfile, sr.handoffCount, sr.getState())
				}
			} else if tc.corruptRollback || tc.rotatesLive {
				wantLive := bob
				if tc.rotatesLive {
					wantLive = rotatedBob
				}
				assertSmartSwitchFile(t, livePath, wantLive)
				if sr.currentProfile != "" || sr.getState() != HandoffFailed || sr.handoffCount != 0 {
					t.Fatalf("refused rollback attributed an uncertain account: current=%s state=%s", sr.currentProfile, sr.getState())
				}
			} else {
				assertSmartSwitchFile(t, livePath, live)
				wantState, wantOwner := Running, "alice"
				if tc.liveOwner == "carol" {
					wantState, wantOwner = HandoffFailed, ""
				}
				if sr.getState() != wantState || sr.currentProfile != wantOwner || sr.handoffCount != 0 {
					t.Fatalf("rollback state: state=%s owner=%s count=%d", sr.getState(), sr.currentProfile, sr.handoffCount)
				}
			}
			if tc.liveOwner == "carol" && tc.backupMode != "never" {
				if !authfile.IsSystemProfile(sr.previousProfile) {
					t.Fatalf("external login was not saved for recovery: %q", sr.previousProfile)
				}
				assertSmartSwitchFile(t, vault.BackupPath("codex", sr.previousProfile, "auth.json"), live)
			}
		})
	}
}

func TestSmartRunnerRollbackDoesNotAdoptIndependentNamedAccount(t *testing.T) {
	cfg := smartRetryPolicy(3, 0)
	cfg.CooldownDuration = config.Duration(time.Minute)
	sr, livePath, credentials := newSmartRetryRunner(t, []string{"alice", "bob", "carol"}, cfg)
	db, err := caamdb.OpenAt(filepath.Join(t.TempDir(), "caam.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	sr.db = db
	sr.authPool = authpool.NewAuthPool()
	for _, name := range []string{"alice", "bob", "carol"} {
		sr.authPool.AddProfile("codex", name)
	}
	// The running process captured alice. A separate native login then
	// selects another *saved* account, so CurrentProfile can resolve carol.
	writeSmartSwitchFile(t, livePath, credentials["carol"])
	logins := 0
	sr.loginHandler = &smartSwitchLoginHandler{LoginHandler: handoff.GetHandler("codex"), trigger: func() error {
		logins++
		assertSmartSwitchFile(t, livePath, credentials["bob"])
		return fmt.Errorf("synthetic login failure")
	}}
	sr.handleRateLimit(context.Background())
	if logins != 1 || sr.handoffAttempts != 1 || sr.handoffCount != 0 || sr.getState() != HandoffFailed || sr.currentProfile != "" || sr.currentIdentity != nil {
		t.Fatalf("rollback adopted an unrelated native account: logins=%d attempts=%d successes=%d state=%s profile=%q", logins, sr.handoffAttempts, sr.handoffCount, sr.getState(), sr.currentProfile)
	}
	assertSmartSwitchFile(t, livePath, credentials["carol"])
	if cooldown, err := db.ActiveCooldown("codex", "alice", time.Now()); err != nil || cooldown == nil {
		t.Fatalf("original process lost its cooldown: %+v %v", cooldown, err)
	}
	alerts := len(sr.notifier.(*mockNotifier).alerts)
	sr.handleRateLimit(context.Background())
	if logins != 1 || sr.handoffAttempts != 1 || len(sr.notifier.(*mockNotifier).alerts) != alerts || sr.getState() != HandoffFailed {
		t.Fatal("another detector callback resumed the unrelated account")
	}
	if cooldown, err := db.ActiveCooldown("codex", "carol", time.Now()); err != nil || cooldown != nil {
		t.Fatalf("process cooldown was attributed to independent carol: %+v %v", cooldown, err)
	}
	if sr.authPool.GetProfile("codex", "carol").IsInCooldown() {
		t.Fatal("independent carol was cooled down in the in-memory pool")
	}
	assertSmartSwitchFile(t, livePath, credentials["carol"])
	for name, data := range credentials {
		assertSmartSwitchFile(t, sr.vault.BackupPath("codex", name, "auth.json"), data)
	}
}

func TestSmartRunnerGeminiSelectsCompatibleBackupBeforeQuotaAndSwitch(t *testing.T) {
	for _, scenario := range []string{"compatible fallback", "candidate changes during quota refresh", "post-login external auth", "consumed before login"} {
		t.Run(scenario, func(t *testing.T) {
			opts, _, nativeDir := setupGeminiNativeRunner(t, "oauth-personal")
			vault := authfile.NewVault(filepath.Join(t.TempDir(), "vault"))
			fileSet := authfile.GeminiAuthFiles()
			if err := vault.Backup(fileSet, "active"); err != nil {
				t.Fatal(err)
			}
			plan, err := authfile.CaptureGeminiLaunchPlan(fileSet, opts.WorkDir, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"a-key", "b-other-project", "c-ready", "d-ready"} {
				mode, dotenv := "oauth-personal", "GOOGLE_CLOUD_PROJECT=selected-project\n"
				if name == "a-key" {
					mode, dotenv = "gemini-api-key", "GEMINI_API_KEY=synthetic-other-key\n"
				} else if name == "b-other-project" {
					dotenv = "GOOGLE_CLOUD_PROJECT=another-project\n"
				}
				writeSmartSwitchFile(t, vault.BackupPath("gemini", name, "settings.json"), []byte(`{"security":{"auth":{"selectedType":"`+mode+`","useExternal":false}}}`))
				writeSmartSwitchFile(t, vault.BackupPath("gemini", name, "oauth_creds.json"), []byte(fmt.Sprintf(`{"access_token":%q,"refresh_token":%q,"client_id":"synthetic-client","expiry_date":4102444800000}`, "synthetic-"+name, "synthetic-refresh-"+name)))
				writeSmartSwitchFile(t, vault.BackupPath("gemini", name, ".env"), []byte(dotenv))
			}
			sr := NewSmartRunner(&Runner{}, SmartRunnerOptions{
				Vault: vault, Notifier: &mockNotifier{}, RetryConfig: smartRetryPolicy(3, 0),
				Rotation: rotation.NewSelector(rotation.AlgorithmRoundRobin, nil, nil),
			})
			sr.currentProfile, sr.currentIdentity, sr.geminiLaunch = "active", plan.Identity(), plan
			sr.detector, err = ratelimit.NewDetector(ratelimit.ProviderGemini, nil)
			if err != nil {
				t.Fatal(err)
			}
			changed := false
			sr.beforeSelection = func(_ context.Context, names []string) error {
				for _, name := range names {
					if name == "a-key" || name == "b-other-project" || name == "active" {
						t.Fatalf("quota was requested for an account incompatible with the running process: %s", name)
					}
				}
				if scenario == "candidate changes during quota refresh" && !changed {
					changed = true
					writeSmartSwitchFile(t, vault.BackupPath("gemini", "c-ready", ".env"), []byte("GOOGLE_CLOUD_PROJECT=changed-project\n"))
				}
				return nil
			}
			want := "c-ready"
			if scenario == "candidate changes during quota refresh" {
				want = "d-ready"
			}
			logins := 0
			sr.loginHandler = &smartSwitchLoginHandler{LoginHandler: handoff.GetHandler("gemini"), trigger: func() error {
				logins++
				data, err := os.ReadFile(filepath.Join(nativeDir, "oauth_creds.json"))
				if err != nil || !strings.Contains(string(data), "synthetic-"+want) {
					t.Fatal("handoff did not install the compatible selected grant")
				}
				if scenario == "post-login external auth" {
					writeSmartSwitchFile(t, filepath.Join(nativeDir, "settings.json"), []byte(`{"security":{"auth":{"selectedType":"oauth-personal","useExternal":true}}}`))
				}
				sr.loginDone <- loginResult{success: true}
				return nil
			}}
			var ctx context.Context = context.Background()
			consumed := false
			if scenario == "consumed before login" {
				ctx = &handoffCheckpointContext{Context: ctx, inspect: func() {
					if consumed || !sr.mu.TryLock() {
						return
					}
					installed := sr.state == SwappingAuth && sr.currentProfile == want
					sr.mu.Unlock()
					if !installed {
						return
					}
					consumed = true
					path, err := vault.RenewalReceiptPath("gemini", "synthetic-client", "synthetic-refresh-"+want)
					if err != nil {
						t.Fatal(err)
					}
					writeSmartSwitchFile(t, path, []byte(authfile.ConsumedRenewalReceipt))
				}}
			}
			sr.handleRateLimit(ctx)
			if scenario == "consumed before login" {
				if !consumed || logins != 0 || sr.handoffAttempts != 1 || sr.handoffCount != 0 || sr.currentProfile != "active" {
					t.Fatalf("known-consumed installed grant reached /auth: injected=%v logins=%d attempts=%d completed=%d profile=%s", consumed, logins, sr.handoffAttempts, sr.handoffCount, sr.currentProfile)
				}
				assertSmartSwitchFile(t, filepath.Join(nativeDir, "oauth_creds.json"), []byte(`{"access_token":"synthetic-selected-oauth","refresh_token":"synthetic-selected-refresh"}`))
				data, err := os.ReadFile(vault.BackupPath("gemini", want, "oauth_creds.json"))
				if err != nil || !strings.Contains(string(data), "synthetic-refresh-"+want) {
					t.Fatal("refused handoff lost the saved recovery evidence")
				}
				return
			}
			if logins != 1 || sr.handoffAttempts != 1 || sr.triedProfiles["a-key"] || sr.triedProfiles["b-other-project"] {
				t.Fatalf("incompatible profiles consumed attempts: logins=%d attempts=%d", logins, sr.handoffAttempts)
			}
			if scenario == "candidate changes during quota refresh" && sr.triedProfiles["c-ready"] {
				t.Fatal("changed candidate consumed a handoff attempt")
			}
			if scenario == "post-login external auth" {
				if sr.handoffCount != 0 || sr.currentProfile != "" || sr.currentIdentity != nil || sr.getState() != HandoffFailed {
					t.Fatal("post-login auth-policy change was reported as a successful account switch")
				}
				assertSmartSwitchFile(t, filepath.Join(nativeDir, "settings.json"), []byte(`{"security":{"auth":{"selectedType":"oauth-personal","useExternal":true}}}`))
			} else if sr.handoffCount != 1 || sr.currentProfile != want || sr.getState() != Running {
				t.Fatalf("compatible backup was not used: state=%s profile=%q count=%d", sr.getState(), sr.currentProfile, sr.handoffCount)
			}
		})
	}
}

func TestSmartRunnerConfirmsNativeLoginBeforeCompletingHandoff(t *testing.T) {
	for _, scenario := range []string{"unchanged", "renewed", "different account", "kept live different account", "kept live cancelled renewal", "kept live login failure", "no credential", "malformed", "cancelled renewal"} {
		t.Run(scenario, func(t *testing.T) {
			keptLive := strings.HasPrefix(scenario, "kept live ")
			root := t.TempDir()
			t.Setenv("CAAM_HOME", filepath.Join(root, "caam"))
			t.Setenv("GEMINI_HOME", filepath.Join(root, "gemini"))
			vault := authfile.NewVault(filepath.Join(root, "vault"))
			settings := []byte(`{"security":{"auth":{"selectedType":"oauth-personal"}}}`)
			credentials := map[string][]byte{
				"alice": []byte(`{"access_token":"synthetic-alice","refresh_token":"synthetic-alice-refresh","expiry_date":1900000000000}`),
				"bob":   []byte(`{"access_token":"synthetic-bob","refresh_token":"synthetic-bob-refresh","expiry_date":1900000000000}`),
				"carol": []byte(`{"access_token":"synthetic-carol","refresh_token":"synthetic-carol-refresh","expiry_date":1900000000000}`),
			}
			bobIDToken := "e30." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"synthetic-bob-user","email":"bob@example.com"}`)) + ".synthetic"
			if keptLive {
				credentials["bob"] = []byte(fmt.Sprintf(`{"access_token":"synthetic-bob","refresh_token":"synthetic-bob-refresh","id_token":%q,"expiry_date":1900000000000}`, bobIDToken))
			}
			for name, data := range credentials {
				writeSmartSwitchFile(t, vault.BackupPath("gemini", name, "settings.json"), settings)
				writeSmartSwitchFile(t, vault.BackupPath("gemini", name, "oauth_creds.json"), data)
			}
			livePath := filepath.Join(root, "gemini", "oauth_creds.json")
			writeSmartSwitchFile(t, filepath.Join(root, "gemini", "settings.json"), settings)
			writeSmartSwitchFile(t, livePath, credentials["alice"])
			db, err := caamdb.OpenAt(filepath.Join(root, "events.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			sr := NewSmartRunner(&Runner{}, SmartRunnerOptions{
				Vault: vault, DB: db, Notifier: &mockNotifier{}, RetryConfig: smartRetryPolicy(3, 0),
				Rotation: rotation.NewSelector(rotation.AlgorithmRoundRobin, nil, db),
			})
			sr.currentProfile = "alice"
			sr.currentIdentity, err = authfile.CaptureLiveIdentity(authfile.GeminiAuthFiles())
			if err != nil || sr.currentIdentity == nil {
				t.Fatalf("capture initial Gemini account: %v", err)
			}
			sr.detector, err = ratelimit.NewDetector(ratelimit.ProviderGemini, nil)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			completed := credentials["bob"]
			installed := credentials["bob"]
			switch scenario {
			case "renewed", "cancelled renewal":
				completed = []byte(`{"access_token":"synthetic-bob-renewed","refresh_token":"synthetic-bob-refresh","expiry_date":1900003600000}`)
			case "different account", "kept live different account":
				completed = credentials["carol"]
			case "no credential":
				completed = []byte(`{}`)
			case "malformed":
				completed = []byte(`{"access_token":`)
			}
			if keptLive {
				installed = []byte(fmt.Sprintf(`{"access_token":"synthetic-bob-renewed","refresh_token":"synthetic-bob-refresh","id_token":%q,"expiry_date":1900003600000}`, bobIDToken))
				if scenario == "kept live cancelled renewal" {
					completed = []byte(fmt.Sprintf(`{"access_token":"synthetic-bob-login-renewed","refresh_token":"synthetic-bob-refresh","id_token":%q,"expiry_date":1900007200000}`, bobIDToken))
				} else if scenario == "kept live login failure" {
					completed = installed
				}
				selections := 0
				sr.beforeSelection = func(context.Context, []string) error {
					selections++
					if selections == 2 {
						// Another native login installed a fresher selected
						// account during backoff. Switch keeps it without a
						// recovery capture, so failure must clear attribution
						// independently of the rollback path.
						writeSmartSwitchFile(t, livePath, installed)
					}
					return nil
				}
			}
			var completedInfo os.FileInfo
			logins := 0
			sr.loginHandler = &smartSwitchLoginHandler{LoginHandler: handoff.GetHandler("gemini"), trigger: func() error {
				logins++
				assertSmartSwitchFile(t, livePath, installed)
				if scenario == "kept live login failure" {
					completedInfo, err = os.Stat(livePath)
					if err != nil {
						t.Fatal(err)
					}
					return fmt.Errorf("synthetic login failure")
				}
				if scenario != "unchanged" {
					writeSmartSwitchFile(t, livePath, completed)
				}
				completedInfo, err = os.Stat(livePath)
				if err != nil {
					t.Fatal(err)
				}
				if scenario == "cancelled renewal" || scenario == "kept live cancelled renewal" {
					cancel()
				}
				sr.loginDone <- loginResult{success: true}
				return nil
			}}
			sr.handleRateLimit(ctx)
			accepted := scenario == "unchanged" || scenario == "renewed"
			if logins != 1 || sr.handoffAttempts != 1 {
				t.Fatalf("handoff did not reach the native login: logins=%d attempts=%d", logins, sr.handoffAttempts)
			}
			if accepted {
				observed, captureErr := authfile.CaptureLiveIdentity(authfile.GeminiAuthFiles())
				if captureErr != nil || sr.currentProfile != "bob" || sr.handoffCount != 1 || sr.getState() != Running || !sr.currentIdentity.SameCredential(observed) {
					t.Fatalf("confirmed login did not complete with its new grant: state=%s profile=%q successes=%d error=%v", sr.getState(), sr.currentProfile, sr.handoffCount, captureErr)
				}
			} else if sr.currentProfile != "" || sr.currentIdentity != nil || sr.handoffCount != 0 || sr.getState() != HandoffFailed {
				t.Fatalf("unconfirmed login was attributed or completed: state=%s profile=%q successes=%d", sr.getState(), sr.currentProfile, sr.handoffCount)
			}
			// Failed confirmation must not roll back a new native grant, even
			// when another known saved account now owns it or it is incomplete.
			assertSmartSwitchFile(t, livePath, completed)
			after, statErr := os.Stat(livePath)
			if statErr != nil || !os.SameFile(completedInfo, after) || completedInfo.Mode() != after.Mode() || !completedInfo.ModTime().Equal(after.ModTime()) {
				t.Fatalf("confirmation or recovery rewrote the post-login credential: %v", statErr)
			}
			events, err := db.GetEvents("gemini", "bob", time.Time{}, 100)
			if err != nil {
				t.Fatal(err)
			}
			switches := 0
			for _, event := range events {
				if event.Type == caamdb.EventSwitch {
					switches++
				}
			}
			if (switches == 1) != accepted || switches > 1 {
				t.Fatalf("recorded switches=%d, accepted=%v", switches, accepted)
			}
			if !accepted {
				alerts := len(sr.notifier.(*mockNotifier).alerts)
				sr.handleRateLimit(context.Background())
				if logins != 1 || len(sr.notifier.(*mockNotifier).alerts) != alerts {
					t.Fatal("uncertain login resumed automatic handoff")
				}
				for _, name := range []string{"bob", "carol"} {
					if cooldown, err := db.ActiveCooldown("gemini", name, time.Now()); err != nil || cooldown != nil {
						t.Fatalf("unconfirmed account %s received the running process's cooldown: %v", name, err)
					}
				}
			}
			for name, data := range credentials {
				assertSmartSwitchFile(t, vault.BackupPath("gemini", name, "oauth_creds.json"), data)
			}
		})
	}
}

type smartSwitchLoginHandler struct {
	handoff.LoginHandler
	trigger func() error
}

// Inject at the existing post-switch cancellation checkpoint without replacing
// the production handoff or relying on polling a transient state.
type handoffCheckpointContext struct {
	context.Context
	inspect func()
}

func (ctx *handoffCheckpointContext) Err() error {
	ctx.inspect()
	return ctx.Context.Err()
}

// These transaction tests provide a synthetic in-session login protocol. The
// native Codex handler deliberately cannot perform that transition.
func (h *smartSwitchLoginHandler) PreflightLogin() error { return nil }

func (h *smartSwitchLoginHandler) TriggerLogin(pty.Controller) error { return h.trigger() }

func smartSwitchCredentials(account string, refreshed time.Time) []byte {
	claims := fmt.Sprintf(`{"sub":%q,"email":%q,"iat":%d,"https://api.openai.com/auth":{"chatgpt_account_id":%q}}`,
		"user-"+account, account+"@example.com", refreshed.Unix(), account)
	token := "e30." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".synthetic"
	return []byte(fmt.Sprintf(`{"tokens":{"id_token":%q,"access_token":%q,"refresh_token":%q,"account_id":%q},"last_refresh":%q}`,
		token, token, "refresh-"+account+refreshed.Format("150405"), account, refreshed.Format(time.RFC3339)))
}

func writeSmartSwitchFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func assertSmartSwitchFile(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("unexpected credential content at %s", path)
	}
}

func smartRetryPolicy(retries int, delay time.Duration) *config.WrapConfig {
	cfg := config.DefaultWrapConfig()
	cfg.MaxRetries = retries
	cfg.InitialDelay = config.Duration(delay)
	cfg.MaxDelay = config.Duration(delay)
	cfg.Jitter = false
	return &cfg
}

// Use real vault switching and login completion with synthetic credentials,
// without a database to hide missing session-local account exclusion.
func newSmartRetryRunner(t *testing.T, names []string, cfg *config.WrapConfig, configure ...func(*SmartRunnerOptions)) (*SmartRunner, string, map[string][]byte) {
	t.Helper()
	root := t.TempDir()
	t.Setenv("CAAM_HOME", filepath.Join(root, "caam"))
	t.Setenv("CODEX_HOME", filepath.Join(root, "codex"))
	vault := authfile.NewVault(filepath.Join(root, "vault"))
	credentials := make(map[string][]byte, len(names))
	for _, name := range names {
		credentials[name] = smartSwitchCredentials(name, time.Now().UTC())
		writeSmartSwitchFile(t, vault.BackupPath("codex", name, "auth.json"), credentials[name])
	}
	livePath := filepath.Join(root, "codex", "auth.json")
	writeSmartSwitchFile(t, livePath, credentials[names[0]])
	opts := SmartRunnerOptions{
		Vault:       vault,
		Rotation:    rotation.NewSelector(rotation.AlgorithmRoundRobin, nil, nil),
		Notifier:    &mockNotifier{},
		RetryConfig: cfg,
	}
	for _, apply := range configure {
		apply(&opts)
	}
	sr := NewSmartRunner(&Runner{}, opts)
	sr.currentProfile = names[0]
	var err error
	sr.currentIdentity, err = authfile.CaptureLiveIdentity(authfile.CodexAuthFiles())
	if err != nil || sr.currentIdentity == nil {
		t.Fatalf("capture attempted account: %v", err)
	}
	sr.detector, err = ratelimit.NewDetector(ratelimit.ProviderCodex, nil)
	if err != nil {
		t.Fatal(err)
	}
	return sr, livePath, credentials
}

func TestSmartRunnerExcludesCapturedAccountAliases(t *testing.T) {
	for _, failFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("failed login=%v", failFirst), func(t *testing.T) {
			sr, livePath, credentials := newSmartRetryRunner(t, []string{"alice", "a-alice-alias", "bob", "carol", "z-bob-alias"}, smartRetryPolicy(5, 0))
			writeSmartSwitchFile(t, sr.vault.BackupPath("codex", "a-alice-alias", "auth.json"), credentials["alice"])
			writeSmartSwitchFile(t, sr.vault.BackupPath("codex", "z-bob-alias", "auth.json"), credentials["bob"])
			// The process identity stays frozen when its original saved profile
			// is replaced. An alias must not become a fresh account as a result.
			writeSmartSwitchFile(t, sr.vault.BackupPath("codex", "alice", "auth.json"), smartSwitchCredentials("replacement", time.Now()))
			var attempts []string
			sr.beforeSelection = func(_ context.Context, names []string) error {
				for _, name := range names {
					if name == "a-alice-alias" || len(attempts) > 0 && name == "z-bob-alias" {
						t.Fatalf("attempted alias reached quota refresh: %v", names)
					}
				}
				return nil
			}
			sr.loginHandler = &smartSwitchLoginHandler{LoginHandler: handoff.GetHandler("codex"), trigger: func() error {
				attempts = append(attempts, sr.currentProfile)
				if len(attempts) == 1 && failFirst {
					return fmt.Errorf("synthetic login failure")
				}
				sr.loginDone <- loginResult{success: true}
				return nil
			}}
			for i := 0; i < 6 && sr.getState() == Running; i++ {
				sr.handleRateLimit(context.Background())
				if i == 0 {
					// Mutate after any guarded rollback has finished. A change
					// during recovery must instead stop recovery itself.
					writeSmartSwitchFile(t, sr.vault.BackupPath("codex", "bob", "auth.json"), smartSwitchCredentials("replacement-bob", time.Now()))
				}
			}
			wantSuccesses := 2
			if failFirst {
				wantSuccesses = 1
			}
			if !reflect.DeepEqual(attempts, []string{"bob", "carol"}) || sr.handoffAttempts != 2 || sr.handoffCount != wantSuccesses || sr.currentProfile != "carol" || sr.getState() != HandoffFailed {
				t.Fatalf("aliases caused another handoff: attempts=%v charged=%d successes=%d current=%s state=%s", attempts, sr.handoffAttempts, sr.handoffCount, sr.currentProfile, sr.getState())
			}
			assertSmartSwitchFile(t, livePath, credentials["carol"])
		})
	}
}

func TestSmartRunner_CodexRefusesUnsupportedHandoffBeforeSelection(t *testing.T) {
	sr, livePath, credentials := newSmartRetryRunner(t, []string{"alice", "bob"}, smartRetryPolicy(3, 0))
	db, err := caamdb.OpenAt(filepath.Join(t.TempDir(), "caam.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	sr.db = db
	sr.authPool = authpool.NewAuthPool()
	sr.authPool.AddProfile("codex", "alice")
	sr.loginHandler = handoff.GetHandler("codex")
	ctrl := &fakeController{}
	sr.ptyController = ctrl
	sr.beforeSelection = func(context.Context, []string) error {
		t.Fatal("unsupported handoff queried backup accounts")
		return nil
	}

	sr.handleRateLimit(context.Background())
	if sr.getState() != HandoffFailed || sr.currentProfile != "alice" || sr.handoffAttempts != 0 || sr.handoffCount != 0 {
		t.Fatalf("unsupported handoff changed session state: state=%s profile=%s attempts=%d count=%d",
			sr.getState(), sr.currentProfile, sr.handoffAttempts, sr.handoffCount)
	}
	if !sr.rateLimitHit || !sr.triedProfiles["alice"] {
		t.Fatal("unsupported handoff discarded the observed rate limit")
	}
	cooldown, err := db.ActiveCooldown("codex", "alice", time.Now())
	if err != nil || cooldown == nil || !sr.authPool.GetProfile("codex", "alice").IsInCooldown() {
		t.Fatalf("unsupported handoff did not retain account cooldown: %+v, %v", cooldown, err)
	}
	assertSmartSwitchFile(t, livePath, credentials["alice"])
	for name, want := range credentials {
		assertSmartSwitchFile(t, sr.vault.BackupPath("codex", name, "auth.json"), want)
	}
	profiles, err := sr.vault.List("codex")
	if err != nil || len(profiles) != 2 {
		t.Fatalf("unsupported handoff changed vault inventory: profiles=%v err=%v", profiles, err)
	}
	if ctrl.calls != 0 || ctrl.injected() != "" {
		t.Fatal("unsupported handoff injected terminal input")
	}
	notifier := sr.notifier.(*mockNotifier)
	if len(notifier.alerts) != 1 || !strings.Contains(notifier.alerts[0].Message, "no in-session login command") ||
		!strings.Contains(notifier.alerts[0].Action, "Exit Codex") ||
		!strings.Contains(notifier.alerts[0].Action, "caam activate codex <profile>") ||
		!strings.Contains(notifier.alerts[0].Action, "codex resume") {
		t.Fatalf("missing actionable shell/resume guidance: %+v", notifier.alerts)
	}
	sr.handleRateLimit(context.Background())
	if len(notifier.alerts) != 1 {
		t.Fatal("repeated rate-limit output restarted the unsupported transition")
	}
}

func TestSmartRunner_RefreshesQuotaBeforeRecoveryAndActivation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		stopAt  int
		failure string
	}{
		{name: "eligible backup"},
		{name: "exhausted candidate", stopAt: 1, failure: "quota"},
		{name: "unmeasured candidate", stopAt: 1, failure: "missing"},
		{name: "candidate refresh error", stopAt: 1, failure: "error"},
		{name: "candidate refresh cancellation", stopAt: 1, failure: "cancel"},
		{name: "exhausted after backoff", stopAt: 2, failure: "quota"},
		{name: "another account recovers during backoff", stopAt: 2, failure: "replace"},
		{name: "unmeasured after backoff", stopAt: 2, failure: "missing"},
		{name: "refresh error after backoff", stopAt: 2, failure: "error"},
		{name: "refresh cancellation after backoff", stopAt: 2, failure: "cancel"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				cfg := smartRetryPolicy(1, time.Minute)
				cfg.CooldownDuration = 0
				var refreshes [][]string
				sr, livePath, credentials := newSmartRetryRunner(
					t, []string{"alice", "bob", "carol"}, cfg,
					func(opts *SmartRunnerOptions) {
						selector := opts.Rotation
						opts.BeforeSelection = func(ctx context.Context, candidates []string) error {
							refreshes = append(refreshes, append([]string(nil), candidates...))
							snapshot := map[string]*rotation.UsageInfo{
								"bob": {
									ProfileName:      "bob",
									SecondaryPercent: 20,
									AvailScore:       80,
								},
								"carol": {
									ProfileName:      "carol",
									SecondaryPercent: 100,
								},
							}
							if len(refreshes) == tc.stopAt {
								switch tc.failure {
								case "quota", "replace":
									snapshot["bob"].SecondaryPercent = 100
									snapshot["bob"].AvailScore = 0
								case "missing":
									snapshot = make(map[string]*rotation.UsageInfo)
								case "error":
									// An earlier successful snapshot must not
									// excuse ignoring a callback failure.
									return errors.New("synthetic quota refresh failure")
								case "cancel":
									cancel()
									return ctx.Err()
								}
							}
							if tc.failure == "replace" && len(refreshes) == 3 {
								snapshot["carol"].SecondaryPercent = 20
								snapshot["carol"].AvailScore = 80
							}
							selector.SetUsageData(snapshot)
							return nil
						}
					},
				)
				var logins []string
				sr.loginHandler = &smartSwitchLoginHandler{
					LoginHandler: handoff.GetHandler("codex"),
					trigger: func() error {
						logins = append(logins, sr.currentProfile)
						sr.loginDone <- loginResult{success: true}
						return nil
					},
				}

				start := time.Now()
				sr.handleRateLimit(ctx)
				wantRefreshes := [][]string{{"bob", "carol"}, {"bob"}}
				if tc.stopAt == 2 && (tc.failure == "quota" || tc.failure == "missing" || tc.failure == "replace") {
					wantRefreshes = append(wantRefreshes, []string{"carol"})
				}
				wantElapsed := time.Minute
				if tc.stopAt == 1 {
					wantRefreshes = wantRefreshes[:1]
					wantElapsed = 0
				}
				if !reflect.DeepEqual(refreshes, wantRefreshes) {
					t.Fatalf("refreshed candidates = %v, want %v", refreshes, wantRefreshes)
				}
				if elapsed := time.Since(start); elapsed != wantElapsed {
					t.Fatalf("handoff elapsed %v, want %v", elapsed, wantElapsed)
				}
				if !sr.rateLimitHit || !sr.triedProfiles["alice"] {
					t.Fatal("the original account's rate limit was lost")
				}

				if tc.stopAt == 0 || tc.failure == "replace" {
					wantProfile := "bob"
					if tc.failure == "replace" {
						wantProfile = "carol"
						if sr.triedProfiles["bob"] {
							t.Fatal("skipped backup was charged a handoff")
						}
					}
					if !reflect.DeepEqual(logins, []string{wantProfile}) ||
						sr.handoffAttempts != 1 || sr.handoffCount != 1 ||
						sr.currentProfile != wantProfile || sr.getState() != Running {
						t.Fatalf("eligible backup did not complete handoff: logins=%v attempts=%d successes=%d profile=%s state=%s",
							logins, sr.handoffAttempts, sr.handoffCount, sr.currentProfile, sr.getState())
					}
					assertSmartSwitchFile(t, livePath, credentials[wantProfile])
					return
				}

				if len(logins) != 0 || sr.handoffAttempts != 0 || sr.handoffCount != 0 ||
					sr.triedProfiles["bob"] || sr.triedProfiles["carol"] ||
					sr.currentProfile != "alice" || sr.getState() != HandoffFailed {
					t.Fatalf("failed quota refresh advanced handoff: logins=%v attempts=%d successes=%d profile=%s state=%s",
						logins, sr.handoffAttempts, sr.handoffCount, sr.currentProfile, sr.getState())
				}
				if tc.failure == "cancel" && !errors.Is(ctx.Err(), context.Canceled) {
					t.Fatal("refresh cancellation was lost")
				}
				assertSmartSwitchFile(t, livePath, credentials["alice"])
				for name, want := range credentials {
					assertSmartSwitchFile(t, sr.vault.BackupPath("codex", name, "auth.json"), want)
				}
				profiles, err := sr.vault.List("codex")
				if err != nil || !reflect.DeepEqual(profiles, []string{"alice", "bob", "carol"}) {
					t.Fatalf("failed quota refresh changed vault inventory: profiles=%v err=%v", profiles, err)
				}
			})
		})
	}
}

func TestSmartRunner_RetryBudgetAndNoAccountReuse(t *testing.T) {
	for _, tc := range []struct {
		name         string
		retries      int
		profiles     []string
		failFirst    bool
		wantAttempts []string
		wantFinal    string
		wantSuccess  int
	}{
		{"disabled", 0, []string{"alice", "bob"}, false, nil, "alice", 0},
		{"budget stops with unused backup", 1, []string{"alice", "bob", "carol"}, false, []string{"bob"}, "bob", 1},
		{"limited accounts never cycle", 5, []string{"alice", "bob"}, false, []string{"bob"}, "bob", 1},
		{"all available backups", 5, []string{"alice", "bob", "carol"}, false, []string{"bob", "carol"}, "carol", 2},
		{"failed login consumes budget", 1, []string{"alice", "bob", "carol"}, true, []string{"bob"}, "alice", 0},
		{"failed target is skipped after rollback", 3, []string{"alice", "bob", "carol"}, true, []string{"bob", "carol"}, "carol", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := smartRetryPolicy(tc.retries, 0)
			cfg.CooldownDuration = 0
			sr, livePath, credentials := newSmartRetryRunner(t, tc.profiles, cfg)
			var attempts []string
			sr.loginHandler = &smartSwitchLoginHandler{
				LoginHandler: handoff.GetHandler("codex"),
				trigger: func() error {
					attempts = append(attempts, sr.currentProfile)
					if tc.failFirst && len(attempts) == 1 {
						return fmt.Errorf("synthetic login failure")
					}
					sr.loginDone <- loginResult{success: true}
					return nil
				},
			}
			for i := 0; i < 7 && sr.getState() == Running; i++ {
				sr.handleRateLimit(context.Background())
			}
			if !reflect.DeepEqual(attempts, tc.wantAttempts) {
				t.Fatalf("login attempts = %v, want %v", attempts, tc.wantAttempts)
			}
			if sr.handoffAttempts != len(tc.wantAttempts) || sr.handoffCount != tc.wantSuccess {
				t.Fatalf("handoff attempts/successes = %d/%d, want %d/%d", sr.handoffAttempts, sr.handoffCount, len(tc.wantAttempts), tc.wantSuccess)
			}
			if sr.getState() != HandoffFailed || sr.currentProfile != tc.wantFinal || !sr.rateLimitHit {
				t.Fatalf("final state=%s profile=%s hit=%v", sr.getState(), sr.currentProfile, sr.rateLimitHit)
			}
			assertSmartSwitchFile(t, livePath, credentials[tc.wantFinal])
			// Repeated observations after stopping must not redispatch or notify.
			notifier := sr.notifier.(*mockNotifier)
			alerts := len(notifier.alerts)
			sr.handleRateLimit(context.Background())
			if len(notifier.alerts) != alerts || sr.handoffAttempts != len(tc.wantAttempts) {
				t.Fatal("exhausted runner retried or notified again")
			}
		})
	}
}

func TestSmartRunner_RecordsRateLimitWithoutHandoff(t *testing.T) {
	for _, tc := range []struct {
		name     string
		retries  int
		cooldown time.Duration
	}{
		{"no backup", 3, 15 * time.Minute},
		{"retries disabled", 0, 15 * time.Minute},
		{"explicit zero cooldown", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := smartRetryPolicy(tc.retries, 0)
			cfg.CooldownDuration = config.Duration(tc.cooldown)
			sr, livePath, credentials := newSmartRetryRunner(t, []string{"alice"}, cfg)
			db, err := caamdb.OpenAt(filepath.Join(t.TempDir(), "caam.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			sr.db = db
			sr.authPool = authpool.NewAuthPool()
			sr.authPool.AddProfile("codex", "alice")
			if err := sr.authPool.SetStatus("codex", "alice", authpool.PoolStatusReady); err != nil {
				t.Fatal(err)
			}
			called := false
			sr.loginHandler = &smartSwitchLoginHandler{
				LoginHandler: handoff.GetHandler("codex"),
				trigger:      func() error { called = true; return nil },
			}
			sr.handleRateLimit(context.Background())
			if called || !sr.rateLimitHit || !sr.triedProfiles["alice"] || sr.handoffAttempts != 0 {
				t.Fatal("rate limit was not recorded without a handoff")
			}
			assertSmartSwitchFile(t, livePath, credentials["alice"])
			cooldown, err := db.ActiveCooldown("codex", "alice", time.Now())
			if err != nil {
				t.Fatal(err)
			}
			wantCooldown := tc.cooldown > 0
			if (cooldown != nil) != wantCooldown || sr.authPool.GetProfile("codex", "alice").IsInCooldown() != wantCooldown {
				t.Fatalf("persistent cooldown did not honor %v", tc.cooldown)
			}
		})
	}
}

func TestSmartRunner_CooldownHonorsRetryAfter(t *testing.T) {
	for _, tc := range []struct {
		name          string
		localCooldown time.Duration
		retryAfter    string
		existing      time.Duration
		wantDuration  time.Duration
	}{
		{"server extends local cooldown", time.Minute, "Retry-After: 3600", 0, time.Hour},
		{"server applies with local cooldown disabled", 0, "Retry-After: 3600", 0, time.Hour},
		{"local cooldown is longer", 2 * time.Hour, "Retry-After: 3600", 0, 2 * time.Hour},
		{"existing cooldown is longer", time.Minute, "Retry-After: 3600", 3 * time.Hour, 3 * time.Hour},
		{"malformed header keeps local cooldown", time.Minute, "Retry-After: tomorrow", 0, time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := smartRetryPolicy(0, 0)
			cfg.CooldownDuration = config.Duration(tc.localCooldown)
			sr, livePath, credentials := newSmartRetryRunner(t, []string{"alice"}, cfg)
			db, err := caamdb.OpenAt(filepath.Join(t.TempDir(), "caam.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			sr.db = db
			sr.authPool = authpool.NewAuthPool()
			sr.authPool.AddProfile("codex", "alice")
			sr.loginHandler = handoff.GetHandler("codex")
			start := time.Now()
			if tc.existing > 0 {
				sr.authPool.SetCooldown("codex", "alice", tc.existing)
				if _, err := db.SetCooldown("codex", "alice", start, tc.existing, "previous limit"); err != nil {
					t.Fatal(err)
				}
			}
			sr.detector.Check(tc.retryAfter)
			sr.handleRateLimit(context.Background())
			end := time.Now()
			cooldown, err := db.ActiveCooldown("codex", "alice", end)
			if err != nil || cooldown == nil {
				t.Fatalf("server deadline was not persisted: %+v, %v", cooldown, err)
			}
			// SQLite stores whole seconds; the in-memory pool retains the
			// exact deadline. Neither may shorten the configured/server limit.
			minimum := start.Add(tc.wantDuration).Truncate(time.Second)
			maximum := end.Add(tc.wantDuration)
			for store, until := range map[string]time.Time{
				"database": cooldown.CooldownUntil,
				"pool":     sr.authPool.GetProfile("codex", "alice").CooldownUntil,
			} {
				if until.Before(minimum) || until.After(maximum) {
					t.Errorf("%s cooldown deadline = %s, want within [%s, %s]", store, until, minimum, maximum)
				}
			}
			if sr.handoffAttempts != 0 || sr.currentProfile != "alice" {
				t.Fatal("recording cooldown launched a disabled handoff")
			}
			assertSmartSwitchFile(t, livePath, credentials["alice"])
		})
	}
}

func TestSmartRunnerAccountCooldownKeepsCapturedIdentityForLateHeaders(t *testing.T) {
	cfg := smartRetryPolicy(0, 0)
	cfg.CooldownDuration = config.Duration(time.Minute)
	sr, _, credentials := newSmartRetryRunner(t, []string{"alice", "bob"}, cfg)
	attempted := sr.currentIdentity
	writeSmartSwitchFile(t, sr.vault.BackupPath("codex", "renamed", "auth.json"), credentials["alice"])
	path := filepath.Join(t.TempDir(), "caam.db")
	db, err := caamdb.OpenAt(path)
	if err != nil {
		t.Fatal(err)
	}
	sr.db = db
	sr.authPool = authpool.NewAuthPool()
	sr.authPool.AddProfile("codex", "alice")
	// This name-based entry may belong to a previously saved account. It
	// must remain conservative in the legacy pool without contaminating the
	// new account's durable deadline.
	sr.authPool.SetCooldown("codex", "alice", 24*time.Hour)
	sr.loginHandler = handoff.GetHandler("codex")
	sr.handleRateLimit(context.Background())
	now := time.Now()
	initial, err := db.ActiveCooldownForAccount("codex", "renamed", attempted, now)
	if err != nil || initial == nil || initial.CooldownUntil.After(now.Add(2*time.Minute)) {
		t.Fatalf("legacy pool deadline contaminated actual account: %+v, %v", initial, err)
	}
	// A saved replacement and a new current identity after the limit must
	// not reattribute a fragmented header from the original child.
	writeSmartSwitchFile(t, sr.vault.BackupPath("codex", "alice", "auth.json"), credentials["bob"])
	replacement, err := sr.vault.CaptureProfileIdentity(authfile.CodexAuthFiles(), "alice")
	if err != nil || replacement == nil {
		t.Fatalf("capture replacement: %v", err)
	}
	sr.currentIdentity = replacement
	start := time.Now()
	sr.detector.Check("Retry-After: 10800")
	sr.extendRateLimitCooldown()
	end := time.Now()
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = caamdb.OpenAt(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	extended, err := db.ActiveCooldownForAccount("codex", "renamed", attempted, end)
	if err != nil || extended == nil || extended.CooldownUntil.Before(start.Add(3*time.Hour).Truncate(time.Second)) || extended.CooldownUntil.After(end.Add(3*time.Hour)) {
		t.Fatalf("late header lost attempted account or deadline after reopen: %+v, %v", extended, err)
	}
	if event, err := db.ActiveCooldownForAccount("codex", "alice", replacement, end); err != nil || event != nil {
		t.Fatalf("late header restricted replacement: %+v, %v", event, err)
	}
	if until := sr.authPool.GetProfile("codex", "alice").CooldownUntil; until.Before(end.Add(23 * time.Hour)) {
		t.Fatalf("legacy pool deadline was shortened: %s", until)
	}
}

func TestSmartRunner_ServerCooldownPreventsEarlyReselection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := smartRetryPolicy(0, 0)
		cfg.CooldownDuration = config.Duration(time.Minute)
		sr, _, _ := newSmartRetryRunner(t, []string{"alice"}, cfg)
		db, err := caamdb.OpenAt(filepath.Join(t.TempDir(), "caam.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		sr.db = db
		sr.authPool = authpool.NewAuthPool()
		sr.authPool.AddProfile("codex", "alice")
		sr.loginHandler = handoff.GetHandler("codex")
		sr.detector.Check("Retry-After: 3600")
		sr.handleRateLimit(context.Background())
		time.Sleep(2 * time.Minute)
		if !sr.authPool.GetProfile("codex", "alice").IsInCooldown() {
			t.Fatal("pool exposed the account after only the shorter local cooldown")
		}
		for _, algorithm := range []rotation.Algorithm{rotation.AlgorithmSmart, rotation.AlgorithmRandom, rotation.AlgorithmRoundRobin} {
			selector := rotation.NewSelector(algorithm, nil, db)
			selector.SetVaultPath(sr.vault.BasePath())
			if selection, err := selector.Select("codex", []string{"alice"}, ""); err == nil || selection != nil {
				t.Errorf("%s selected a server-limited account: %+v, %v", algorithm, selection, err)
			}
		}
	})
}

func TestSmartRunner_CancelBackoffBeforeChangingAuth(t *testing.T) {
	for _, tc := range []struct {
		name       string
		backoff    time.Duration
		retryAfter string
	}{
		{"configured delay", time.Minute, ""},
		{"server delay with zero backoff", 0, "Retry-After: 60"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sr, livePath, credentials := newSmartRetryRunner(t, []string{"alice", "bob"}, smartRetryPolicy(3, tc.backoff))
			called := false
			sr.loginHandler = &smartSwitchLoginHandler{
				LoginHandler: handoff.GetHandler("codex"),
				trigger: func() error {
					called = true
					sr.loginDone <- loginResult{success: true}
					return nil
				},
			}
			if tc.retryAfter != "" {
				sr.detector.Check(tc.retryAfter)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			defer cancel()
			sr.handleRateLimit(ctx)
			if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
				t.Fatal("handoff did not wait for configured/server backoff")
			}
			if called || sr.handoffAttempts != 0 || sr.currentProfile != "alice" || sr.getState() != HandoffFailed {
				t.Fatal("cancellation advanced handoff")
			}
			assertSmartSwitchFile(t, livePath, credentials["alice"])
			for name, want := range credentials {
				assertSmartSwitchFile(t, sr.vault.BackupPath("codex", name, "auth.json"), want)
			}
		})
	}
}

func TestSmartRunnerCancellationDuringSwapOrLoginRestoresOutgoingAccount(t *testing.T) {
	for _, phase := range []string{"during swap", "ready success"} {
		t.Run(phase, func(t *testing.T) {
			sr, livePath, credentials := newSmartRetryRunner(t, []string{"alice", "bob"}, smartRetryPolicy(3, 0))
			originalIdentity := sr.currentIdentity
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			logins := 0
			sr.loginHandler = &smartSwitchLoginHandler{LoginHandler: handoff.GetHandler("codex"), trigger: func() error {
				logins++
				if phase == "during swap" {
					return fmt.Errorf("login must not start after cancellation")
				}
				// Both events are ready before the completion select. Neither
				// receive order may turn cancellation into a successful handoff.
				sr.loginDone <- loginResult{success: true}
				cancel()
				return nil
			}}
			var interrupted <-chan bool
			var lockResult <-chan error
			if phase == "during swap" {
				locked, release := make(chan struct{}), make(chan struct{})
				lockDone, cancelDone := make(chan error, 1), make(chan bool, 1)
				lockResult, interrupted = lockDone, cancelDone
				go func() {
					lockDone <- sr.vault.WithMutationLock(func() error {
						close(locked)
						<-release
						return nil
					})
				}()
				select {
				case <-locked:
				case err := <-lockDone:
					t.Fatalf("hold mutation lock: %v", err)
				}
				go func() {
					ticker := time.NewTicker(time.Millisecond)
					defer ticker.Stop()
					deadline := time.NewTimer(5 * time.Second)
					defer deadline.Stop()
					for {
						if sr.getState() == SwappingAuth {
							// The held lock prevents publication until after this
							// cancellation, making the ordering deterministic.
							cancel()
							close(release)
							cancelDone <- true
							return
						}
						select {
						case <-ticker.C:
						case <-deadline.C:
							cancel()
							close(release)
							cancelDone <- false
							return
						}
					}
				}()
			}
			sr.handleRateLimit(ctx)
			if interrupted != nil {
				observed, lockErr := <-interrupted, <-lockResult
				if !observed || lockErr != nil {
					t.Fatalf("did not interrupt a pending swap: observed=%v lock=%v", observed, lockErr)
				}
			}
			wantLogins := 0
			if phase == "ready success" {
				wantLogins = 1
			}
			if logins != wantLogins || sr.handoffAttempts != 1 || sr.handoffCount != 0 || sr.currentProfile != "alice" || sr.getState() != Running || !sr.currentIdentity.SameAccount(originalIdentity) {
				t.Fatalf("cancelled handoff advanced or lost recovery: logins=%d attempts=%d successes=%d current=%s state=%s", logins, sr.handoffAttempts, sr.handoffCount, sr.currentProfile, sr.getState())
			}
			assertSmartSwitchFile(t, livePath, credentials["alice"])
			for name, data := range credentials {
				assertSmartSwitchFile(t, sr.vault.BackupPath("codex", name, "auth.json"), data)
			}
		})
	}
}

func TestSmartRunnerPreservesMeasuredGenerationThroughPendingSwap(t *testing.T) {
	for _, clearUsage := range []bool{false, true} {
		t.Run(fmt.Sprintf("clear usage after selection=%t", clearUsage), func(t *testing.T) {
			sr, livePath, credentials := newSmartRetryRunner(t, []string{"alice", "bob"}, smartRetryPolicy(3, 0))
			sr.rotation.SetVaultPath(sr.vault.BasePath())
			originalIdentity := sr.currentIdentity
			liveBefore, err := os.Stat(livePath)
			if err != nil {
				t.Fatal(err)
			}
			// The access and renewal tokens are identical across these two
			// grants; only the selected workspace changes after measurement.
			credentials["bob"] = []byte(`{"tokens":{"access_token":"synthetic-backup","refresh_token":"synthetic-renewal","account_id":"workspace-a"}}`)
			replacement := []byte(`{"tokens":{"access_token":"synthetic-backup","refresh_token":"synthetic-renewal","account_id":"workspace-b"}}`)
			targetPath := sr.vault.BackupPath("codex", "bob", "auth.json")
			writeSmartSwitchFile(t, targetPath, credentials["bob"])
			measured, err := sr.vault.CaptureProfileIdentity(authfile.CodexAuthFiles(), "bob")
			if err != nil || measured == nil {
				t.Fatalf("capture measured backup: %v", err)
			}
			refreshes := 0
			sr.beforeSelection = func(ctx context.Context, names []string) error {
				refreshes++
				if !reflect.DeepEqual(names, []string{"bob"}) {
					return fmt.Errorf("unexpected quota candidates: %v", names)
				}
				sr.rotation.SetUsageData(map[string]*rotation.UsageInfo{
					"bob": {
						ProfileName:        "bob",
						SecondaryPercent:   20,
						AvailScore:         80,
						CredentialIdentity: measured,
					},
				})
				return ctx.Err()
			}
			logins := 0
			sr.loginHandler = &smartSwitchLoginHandler{LoginHandler: handoff.GetHandler("codex"), trigger: func() error {
				logins++
				sr.loginDone <- loginResult{success: true}
				return nil
			}}

			locked, release := make(chan struct{}), make(chan struct{})
			lockDone, replaced := make(chan error, 1), make(chan error, 1)
			go func() {
				lockDone <- sr.vault.WithMutationLock(func() error {
					close(locked)
					<-release
					return nil
				})
			}()
			select {
			case <-locked:
			case err := <-lockDone:
				t.Fatalf("hold mutation lock: %v", err)
			}
			go func() {
				defer close(release)
				ticker := time.NewTicker(time.Millisecond)
				defer ticker.Stop()
				deadline := time.NewTimer(5 * time.Second)
				defer deadline.Stop()
				for {
					if sr.getState() == SwappingAuth {
						// Both selections have completed, but Switch cannot
						// inspect or publish its incoming grant until release.
						if clearUsage {
							sr.rotation.SetUsageData(nil)
						}
						replaced <- os.WriteFile(targetPath, replacement, 0600)
						return
					}
					select {
					case <-ticker.C:
					case <-deadline.C:
						replaced <- fmt.Errorf("handoff did not reach the pending swap")
						return
					}
				}
			}()
			sr.handleRateLimit(context.Background())
			if replaceErr, lockErr := <-replaced, <-lockDone; replaceErr != nil || lockErr != nil {
				t.Fatalf("replace selected grant before activation: replacement=%v lock=%v", replaceErr, lockErr)
			}
			if refreshes != 2 || logins != 0 || sr.handoffAttempts != 1 || sr.handoffCount != 0 || sr.currentProfile != "alice" || sr.getState() != HandoffFailed || !sr.currentIdentity.SameCredential(originalIdentity) {
				t.Fatalf("replacement borrowed earlier quota or advanced handoff: refreshes=%d logins=%d attempts=%d successes=%d current=%s state=%s", refreshes, logins, sr.handoffAttempts, sr.handoffCount, sr.currentProfile, sr.getState())
			}
			alerts := sr.notifier.(*mockNotifier).alerts
			if len(alerts) == 0 || !strings.Contains(alerts[len(alerts)-1].Message, "incoming credential changed since eligibility was checked") {
				t.Fatalf("handoff did not report the changed measured grant: %+v", alerts)
			}
			assertSmartSwitchFile(t, livePath, credentials["alice"])
			assertSmartSwitchFile(t, sr.vault.BackupPath("codex", "alice", "auth.json"), credentials["alice"])
			assertSmartSwitchFile(t, targetPath, replacement)
			liveAfter, err := os.Stat(livePath)
			if err != nil || !os.SameFile(liveBefore, liveAfter) || liveBefore.Mode() != liveAfter.Mode() || !liveBefore.ModTime().Equal(liveAfter.ModTime()) {
				t.Fatalf("refused handoff rewrote native credentials: %v", err)
			}
			profiles, err := sr.vault.List("codex")
			if err != nil || !reflect.DeepEqual(profiles, []string{"alice", "bob"}) {
				t.Fatalf("refused handoff changed vault inventory: profiles=%v error=%v", profiles, err)
			}
		})
	}
}

func TestSmartRunner_RechecksEligibilityAfterBackoff(t *testing.T) {
	for _, tc := range []struct {
		name       string
		backoff    time.Duration
		retryAfter string
	}{
		{"configured delay", time.Minute, ""},
		{"server delay with zero backoff", 0, "Retry-After: 60"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				sr, livePath, credentials := newSmartRetryRunner(t, []string{"alice", "bob"}, smartRetryPolicy(3, tc.backoff))
				// Bob is usable at selection, but its nonrenewable token expires
				// halfway through the wait. Fake time makes the boundary exact.
				payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"sub":"user-bob","exp":%d}`, time.Now().Add(30*time.Second).Unix())))
				credentials["bob"] = []byte(fmt.Sprintf(`{"tokens":{"access_token":%q}}`, "e30."+payload+".synthetic"))
				writeSmartSwitchFile(t, sr.vault.BackupPath("codex", "bob", "auth.json"), credentials["bob"])
				called := false
				sr.loginHandler = &smartSwitchLoginHandler{
					LoginHandler: handoff.GetHandler("codex"),
					trigger: func() error {
						called = true
						sr.loginDone <- loginResult{success: true}
						return nil
					},
				}
				if tc.retryAfter != "" {
					sr.detector.Check(tc.retryAfter)
				}
				start := time.Now()
				sr.handleRateLimit(context.Background())
				if elapsed := time.Since(start); elapsed != time.Minute {
					t.Fatalf("handoff elapsed %v, want the full one-minute backoff", elapsed)
				}
				if called || sr.handoffAttempts != 0 || sr.triedProfiles["bob"] || sr.currentProfile != "alice" || sr.getState() != HandoffFailed {
					t.Fatal("credential that expired during backoff advanced handoff or consumed a retry")
				}
				assertSmartSwitchFile(t, livePath, credentials["alice"])
				for name, want := range credentials {
					assertSmartSwitchFile(t, sr.vault.BackupPath("codex", name, "auth.json"), want)
				}
				profiles, err := sr.vault.List("codex")
				if err != nil || !reflect.DeepEqual(profiles, []string{"alice", "bob"}) {
					t.Fatalf("ineligible handoff changed vault inventory: profiles=%v err=%v", profiles, err)
				}
			})
		})
	}
}

type smartRetryOutputController struct {
	pty.Controller
	output              []string
	beforeRead          func()
	finalError          error
	errorWithLastOutput bool
}

func (c *smartRetryOutputController) Close() error { return nil }

func (c *smartRetryOutputController) ReadOutput() (string, error) {
	if c.beforeRead != nil {
		c.beforeRead()
	}
	finalError := c.finalError
	if finalError == nil {
		finalError = io.EOF
	}
	if len(c.output) == 0 {
		return "", finalError
	}
	output := c.output[0]
	c.output = c.output[1:]
	if c.errorWithLastOutput && len(c.output) == 0 {
		return output, finalError
	}
	return output, nil
}

func TestSmartRunner_AGYQuotaUpdatesCooldownBeforeTerminalEOF(t *testing.T) {
	const quotaDuration = 104*time.Hour + 54*time.Minute + 45*time.Second
	for _, retries := range []int{0, 3} {
		t.Run(fmt.Sprintf("retries=%d", retries), func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("GEMINI_HOME", filepath.Join(root, "gemini"))
			t.Setenv("CAAM_KEYCHAIN", "0")
			vault := authfile.NewVault(filepath.Join(root, "vault"))
			credential := []byte(`{"token":"synthetic-agy-limited","id_token_email":"limited@example.com"}`)
			savedPath := vault.BackupPath("agy", "limited", "antigravity-oauth-token")
			livePath := authfile.AntigravityAuthFiles().Files[0].Path
			writeSmartSwitchFile(t, savedPath, credential)
			writeSmartSwitchFile(t, livePath, credential)
			databasePath := filepath.Join(root, "usage.db")
			database, err := caamdb.OpenAt(databasePath)
			if err != nil {
				t.Fatal(err)
			}
			defer database.Close()
			pool := authpool.NewAuthPool()
			pool.AddProfile("agy", "limited")
			sr := NewSmartRunner(&Runner{}, SmartRunnerOptions{
				Vault: vault, DB: database, AuthPool: pool, Notifier: &mockNotifier{},
				RetryConfig: smartRetryPolicy(retries, 0), CooldownDuration: time.Minute,
				BeforeSelection: func(context.Context, []string) error {
					t.Error("observation-only AGY queried recovery accounts")
					return errors.New("unexpected selection")
				},
			})
			sr.currentProfile = "limited"
			sr.loginHandler = handoff.GetHandler("agy")
			sr.detector, err = ratelimit.NewDetector(ratelimit.ProviderAGY, nil)
			if err != nil {
				t.Fatal(err)
			}
			input := &fakeController{}
			sr.ptyController = input
			output := &smartRetryOutputController{output: []string{
				"\x1b[3", "3m⚠ Individual quo", "ta reached.\x1b[0m ",
				"Please upgrade your subscription to increase your limits. Resets in 104h", "54m", "45s.",
			}}
			output.beforeRead = func() {
				if len(output.output) == 0 && (!sr.detector.Detected() || sr.detector.QuotaReset().IsZero()) {
					t.Error("AGY warning waited for newline or EOF before observation")
				}
			}
			start := time.Now()
			done := make(chan struct{})
			sr.monitorOutput(context.Background(), output, done, nil)
			<-done
			sr.wg.Wait()
			end := time.Now()
			if !sr.rateLimitHit || sr.getState() != HandoffFailed || sr.currentProfile != "limited" || sr.handoffAttempts != 0 || input.calls != 0 {
				t.Fatalf("observation mutated session or failed to detect quota: state=%s profile=%s attempts=%d input=%d", sr.getState(), sr.currentProfile, sr.handoffAttempts, input.calls)
			}
			assertSmartSwitchFile(t, livePath, credential)
			assertSmartSwitchFile(t, savedPath, credential)
			reader, err := caamdb.OpenAt(databasePath)
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			for _, after := range []time.Duration{0, 2 * time.Hour, 100 * time.Hour} {
				cooldown, err := reader.ActiveCooldown("agy", "limited", end.Add(after))
				if err != nil || cooldown == nil {
					t.Fatalf("cooldown expired after only %v: %+v %v", after, cooldown, err)
				}
				if cooldown.CooldownUntil.Before(start.Add(quotaDuration).Truncate(time.Second)) || cooldown.CooldownUntil.After(end.Add(quotaDuration)) {
					t.Fatalf("saved reset lost its duration: %+v", cooldown)
				}
			}
			if until := pool.GetProfile("agy", "limited").CooldownUntil; until.Before(start.Add(quotaDuration)) || until.After(end.Add(quotaDuration)) {
				t.Fatalf("pool did not receive the multi-day reset: %v", until)
			}
			for _, algorithm := range []rotation.Algorithm{rotation.AlgorithmSmart, rotation.AlgorithmRandom, rotation.AlgorithmRoundRobin} {
				selector := rotation.NewSelector(algorithm, nil, reader)
				selector.SetVaultPath(vault.BasePath())
				if selected, err := selector.Select("agy", []string{"limited"}, ""); err == nil || selected != nil {
					t.Fatalf("%s selected the exhausted account: %+v %v", algorithm, selected, err)
				}
			}
			notifier := sr.notifier.(*mockNotifier)
			if len(notifier.alerts) != 1 || !strings.Contains(notifier.alerts[0].Action, "restart agy") {
				t.Fatalf("missing restart guidance: %+v", notifier.alerts)
			}
		})
	}
}

func TestSmartRunnerAGYExplicitStorageDoesNotCoolNativeAccount(t *testing.T) {
	for _, storage := range []string{"1", "0", ""} {
		t.Run(fmt.Sprintf("storage=%q", storage), func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("GEMINI_HOME", filepath.Join(root, "gemini"))
			t.Setenv("CAAM_KEYCHAIN", "0")
			t.Setenv(provider.AgyFileStorageEnv, "1")
			vault := authfile.NewVault(filepath.Join(root, "vault"))
			credential := []byte(`{"token":"synthetic-native-agy","id_token_email":"native@example.com"}`)
			savedPath := vault.BackupPath("agy", "native", "antigravity-oauth-token")
			livePath := authfile.AntigravityAuthFiles().Files[0].Path
			writeSmartSwitchFile(t, savedPath, credential)
			writeSmartSwitchFile(t, livePath, credential)
			database, err := caamdb.OpenAt(filepath.Join(root, "usage.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer database.Close()
			pool := authpool.NewAuthPool()
			pool.AddProfile("agy", "native")
			reportPath := filepath.Join(root, "child-storage.txt")
			oldExec := ExecCommand
			ExecCommand = func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
				return exec.CommandContext(ctx, "sh", "-c", `printf '%s:%s' "${AGY_CLI_FORCE_FILE_TOKEN_STORAGE+present}" "${AGY_CLI_FORCE_FILE_TOKEN_STORAGE-}" > "$1"
printf '%s\n' 'Individual quota reached. Please upgrade your subscription to increase your limits. Resets in 104h54m45s.' >&2
exit 23`, "agy-storage-test", reportPath)
			}
			t.Cleanup(func() { ExecCommand = oldExec })
			notifier := &mockNotifier{}
			sr := NewSmartRunner(&Runner{}, SmartRunnerOptions{
				Vault: vault, DB: database, AuthPool: pool, Notifier: notifier,
				RetryConfig: smartRetryPolicy(3, 0), CooldownDuration: time.Minute,
				BeforeSelection: func(context.Context, []string) error {
					t.Error("explicit Antigravity credentials queried native recovery accounts")
					return errors.New("unexpected selection")
				},
			})
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			err = sr.Run(ctx, RunOptions{
				Profile:  &profile.Profile{Name: "native", Provider: "agy"},
				Provider: &mockProvider{id: "agy", defaultBin: "agy"}, UseGlobalEnv: true,
				Env: map[string]string{provider.AgyFileStorageEnv: storage},
			})
			var exitErr *ExitCodeError
			if !errors.As(err, &exitErr) || exitErr.Code != 23 {
				t.Fatalf("explicit-storage child exit changed: %v", err)
			}
			assertSmartSwitchFile(t, reportPath, []byte("present:"+storage))
			if !sr.rateLimitHit || sr.handoffAttempts != 0 || len(notifier.alerts) != 1 {
				t.Fatalf("explicit-storage quota observation changed: hit=%v attempts=%d alerts=%d", sr.rateLimitHit, sr.handoffAttempts, len(notifier.alerts))
			}
			if sr.currentProfile != "" || sr.currentIdentity != nil || sr.identityError == nil {
				t.Error("explicit child storage borrowed the native account's attribution")
			}
			if until := pool.GetProfile("agy", "native").CooldownUntil; !until.IsZero() {
				t.Errorf("another storage backend cooled the native account in memory until %v", until)
			}
			if cooldown, err := database.ActiveCooldown("agy", "native", time.Now()); err != nil || cooldown != nil {
				t.Errorf("another storage backend persisted a native cooldown: %+v, %v", cooldown, err)
			}
			sessions, err := database.GetWrapSessions("agy", time.Now().Add(-time.Hour), 10)
			if err != nil || len(sessions) != 0 {
				t.Errorf("explicit-storage session borrowed native account history: %+v, %v", sessions, err)
			}
			assertSmartSwitchFile(t, livePath, credential)
			assertSmartSwitchFile(t, savedPath, credential)
			if os.Getenv(provider.AgyFileStorageEnv) != "1" {
				t.Fatal("explicit child selection changed the parent's storage backend")
			}
		})
	}
}

func TestSmartRunner_LoginOutputFragments(t *testing.T) {
	for _, tc := range []struct {
		name     string
		provider string
		output   []string
		want     *loginResult
	}{
		{"Codex success", "codex", []string{"Authen", "tication complete\r\n"}, &loginResult{success: true}},
		{"Gemini success", "gemini", []string{"Successfully auth", "enticated\n"}, &loginResult{success: true}},
		{"failure", "codex", []string{"Authentic", "ation failed\n"}, &loginResult{message: "Authentication failed"}},
		{"negated success", "codex", []string{"You are not log", "ged in\r\n"}, nil},
		{"login reminder", "codex", []string{"Make sure you are log", "ged in before retrying.\n"}, nil},
		{"negative then success", "codex", []string{"Not logged in\r\n", "Authentication complete"}, &loginResult{success: true}},
		{"split ANSI", "codex", []string{"\x1b[3", "2mAuthenti", "\x1b[0", "mcation complete\n"}, &loginResult{success: true}},
		{"ANSI negation", "codex", []string{"\x1b[31mNot \x1b[", "0mlogged in\n"}, nil},
		{"hidden window title", "codex", []string{"\x1b]0;Authentic", "ation complete\x07Waiting for browser\n"}, nil},
		{"failure after success in batch", "codex", []string{"Logged in successfully\nAuthentication failed\n"}, &loginResult{message: "Authentication failed"}},
		{"success after failure in batch", "gemini", []string{"Authentication failed\nLogged in as test@example.com\n"}, &loginResult{message: "Authentication failed"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				sr := NewSmartRunner(&Runner{}, SmartRunnerOptions{})
				sr.loginHandler = handoff.GetHandler(tc.provider)
				var err error
				sr.detector, err = ratelimit.NewDetector(ratelimit.ProviderFromString(tc.provider), nil)
				if err != nil {
					t.Fatal(err)
				}
				sr.setState(LoggingIn)
				done := make(chan struct{})
				sr.monitorOutput(context.Background(), &smartRetryOutputController{output: tc.output}, done, nil)
				<-done
				select {
				case got := <-sr.loginDone:
					if tc.want == nil || got != *tc.want {
						t.Fatalf("login outcome = %+v, want %+v", got, tc.want)
					}
				default:
					if tc.want != nil {
						t.Fatalf("missing login outcome, want %+v", *tc.want)
					}
				}
			})
		})
	}
}

func TestLoginOutputBufferIgnoresOversizedLines(t *testing.T) {
	var output loginOutputBuffer
	handler := handoff.GetHandler("codex")
	// Never trim an unbounded line into a suffix that looks authenticated.
	for _, fragment := range []string{strings.Repeat("x", maxLoginLineBytes), "not ", "logged in"} {
		if result, matched := output.observe(handler, fragment); matched {
			t.Fatalf("oversized incomplete line produced an outcome: %+v", result)
		}
	}
	if result, matched := output.observe(handler, "\nAuthentication complete\n"); !matched || !result.success {
		t.Fatalf("next bounded line did not recover: matched=%v result=%+v", matched, result)
	}
}

func TestSmartRunner_LoginFailureAfterSuccessFragment(t *testing.T) {
	for _, tc := range []struct {
		name     string
		provider string
		message  string
	}{
		{"Codex", "codex", "Logged in successfully, but authentication failed\n"},
		{"Gemini", "gemini", "Logged in successfully, but authentication failed\n"},
		{"quoted success", "codex", "Expected \"Logged in successfully\", but authentication failed\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for split := 0; split <= len(tc.message); split++ {
				t.Run(fmt.Sprintf("byte_%d", split), func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						sr := NewSmartRunner(&Runner{}, SmartRunnerOptions{})
						sr.loginHandler = handoff.GetHandler(tc.provider)
						var err error
						sr.detector, err = ratelimit.NewDetector(ratelimit.ProviderFromString(tc.provider), nil)
						if err != nil {
							t.Fatal(err)
						}
						sr.setState(LoggingIn)
						done := make(chan struct{})
						sr.monitorOutput(context.Background(), &smartRetryOutputController{
							output: []string{tc.message[:split], tc.message[split:]},
						}, done, nil)
						<-done
						select {
						case got := <-sr.loginDone:
							if got.success || got.message != "Authentication failed" {
								t.Fatalf("split contradictory record produced %+v", got)
							}
						default:
							t.Fatal("missing failure outcome")
						}
						select {
						case got := <-sr.loginDone:
							t.Fatalf("login produced a second outcome: %+v", got)
						default:
						}
					})
				})
			}
		})
	}
}

func TestSmartRunner_LoginRecordBoundaries(t *testing.T) {
	success := &loginResult{success: true}
	failure := &loginResult{message: "Authentication failed"}
	for _, tc := range []struct {
		name                string
		provider            string
		output              []string
		finalError          error
		errorWithLastOutput bool
		wantBeforeEOF       *loginResult
		wantAfterEOF        *loginResult
	}{
		{
			name:          "Codex complete line",
			provider:      "codex",
			output:        []string{"Authentication complete\n"},
			wantBeforeEOF: success,
		},
		{
			name:          "Gemini complete line",
			provider:      "gemini",
			output:        []string{"Successfully authenticated\n"},
			wantBeforeEOF: success,
		},
		{
			name:          "carriage return completes record",
			provider:      "codex",
			output:        []string{"Authentication complete\r"},
			wantBeforeEOF: success,
		},
		{
			name:         "final success without newline",
			provider:     "codex",
			output:       []string{"Authentication complete"},
			wantAfterEOF: success,
		},
		{
			name:         "empty reads do not complete pending success",
			provider:     "codex",
			output:       []string{"Authentication complete", "", ""},
			wantAfterEOF: success,
		},
		{
			name:          "failure is immediate without newline",
			provider:      "codex",
			output:        []string{"Authentication failed", "", ""},
			wantBeforeEOF: failure,
		},
		{
			name:       "read error does not complete pending success",
			provider:   "codex",
			output:     []string{"Authentication complete"},
			finalError: errors.New("synthetic PTY read failure"),
		},
		{
			name:                "final bytes returned with EOF",
			provider:            "codex",
			output:              []string{"Authentication complete"},
			errorWithLastOutput: true,
			wantAfterEOF:        success,
		},
		{
			name:                "final bytes returned with read error",
			provider:            "codex",
			output:              []string{"Authentication complete"},
			finalError:          errors.New("synthetic PTY read failure"),
			errorWithLastOutput: true,
		},
		{
			name:         "wrapped EOF completes pending success",
			provider:     "codex",
			output:       []string{"Authentication complete"},
			finalError:   fmt.Errorf("PTY closed: %w", io.EOF),
			wantAfterEOF: success,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				sr := NewSmartRunner(&Runner{}, SmartRunnerOptions{})
				sr.loginHandler = handoff.GetHandler(tc.provider)
				var err error
				sr.detector, err = ratelimit.NewDetector(ratelimit.ProviderFromString(tc.provider), nil)
				if err != nil {
					t.Fatal(err)
				}
				sr.setState(LoggingIn)
				earlyOutcomes := 0
				ctrl := &smartRetryOutputController{
					output:              tc.output,
					finalError:          tc.finalError,
					errorWithLastOutput: tc.errorWithLastOutput,
					beforeRead: func() {
						// Consume early outcomes so a duplicate emitted at EOF
						// cannot hide behind a full result channel.
						select {
						case got := <-sr.loginDone:
							earlyOutcomes++
							if tc.wantBeforeEOF == nil || got != *tc.wantBeforeEOF {
								t.Errorf("outcome before EOF = %+v, want %+v", got, tc.wantBeforeEOF)
							}
						default:
						}
					},
				}
				done := make(chan struct{})
				sr.monitorOutput(context.Background(), ctrl, done, nil)
				<-done
				wantEarly := 0
				if tc.wantBeforeEOF != nil {
					wantEarly = 1
				}
				if earlyOutcomes != wantEarly {
					t.Errorf("outcomes before EOF = %d, want %d", earlyOutcomes, wantEarly)
				}
				select {
				case got := <-sr.loginDone:
					if tc.wantAfterEOF == nil || got != *tc.wantAfterEOF {
						t.Fatalf("outcome after EOF = %+v, want %+v", got, tc.wantAfterEOF)
					}
				default:
					if tc.wantAfterEOF != nil {
						t.Fatalf("missing EOF outcome, want %+v", *tc.wantAfterEOF)
					}
				}
			})
		})
	}
}

func TestSmartRunner_EOFDoesNotCompleteOldLoginAttempt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sr := NewSmartRunner(&Runner{}, SmartRunnerOptions{})
		sr.loginHandler = handoff.GetHandler("codex")
		var err error
		sr.detector, err = ratelimit.NewDetector(ratelimit.ProviderCodex, nil)
		if err != nil {
			t.Fatal(err)
		}
		sr.setState(LoggingIn)
		reads := 0
		ctrl := &smartRetryOutputController{
			output: []string{"Authentication complete"},
			beforeRead: func() {
				if reads == 1 {
					// EOF belongs to a later attempt than the pending line.
					sr.setState(HandoffFailed)
					sr.setState(LoggingIn)
				}
				reads++
			},
		}
		done := make(chan struct{})
		sr.monitorOutput(context.Background(), ctrl, done, nil)
		<-done
		select {
		case got := <-sr.loginDone:
			t.Fatalf("EOF completed a new attempt using old output: %+v", got)
		default:
		}
	})
}

func TestSmartRunner_LoginAttemptDoesNotReusePartialOutput(t *testing.T) {
	for _, tc := range []struct {
		name        string
		oldFragment string
		newFragment string
		wantSuccess bool
	}{
		{"old success prefix", "Authenti", "cation complete\n", false},
		{"old negative prefix", "Not ", "Logged in successfully\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				sr := NewSmartRunner(&Runner{}, SmartRunnerOptions{})
				sr.loginHandler = handoff.GetHandler("codex")
				var err error
				sr.detector, err = ratelimit.NewDetector(ratelimit.ProviderCodex, nil)
				if err != nil {
					t.Fatal(err)
				}
				sr.setState(LoggingIn)
				reads := 0
				ctrl := &smartRetryOutputController{
					output: []string{tc.oldFragment, tc.newFragment},
					beforeRead: func() {
						if reads == 1 {
							// No output packet exposes the intermediate state.
							sr.setState(HandoffFailed)
							sr.loginDone <- loginResult{message: "old attempt"}
							sr.setState(LoggingIn)
						}
						reads++
					},
				}
				done := make(chan struct{})
				sr.monitorOutput(context.Background(), ctrl, done, nil)
				<-done
				select {
				case got := <-sr.loginDone:
					if !tc.wantSuccess || !got.success {
						t.Fatalf("new attempt received stale or incorrect outcome: %+v", got)
					}
				default:
					if tc.wantSuccess {
						t.Fatal("old negative text suppressed the new successful login")
					}
				}
			})
		})
	}
}

type changingLoginHandler struct {
	handoff.LoginHandler
	onComplete func()
}

func (h *changingLoginHandler) IsLoginComplete(output string) bool {
	complete := h.LoginHandler.IsLoginComplete(output)
	if complete && h.onComplete != nil {
		callback := h.onComplete
		h.onComplete = nil
		callback()
	}
	return complete
}

func TestSmartRunner_DelayedLoginOutcomeCannotCompleteNewAttempt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sr := NewSmartRunner(&Runner{}, SmartRunnerOptions{})
		var err error
		sr.detector, err = ratelimit.NewDetector(ratelimit.ProviderCodex, nil)
		if err != nil {
			t.Fatal(err)
		}
		sr.loginHandler = &changingLoginHandler{
			LoginHandler: handoff.GetHandler("codex"),
			onComplete: func() {
				sr.setState(HandoffFailed)
				sr.setState(LoggingIn)
			},
		}
		sr.setState(LoggingIn)
		done := make(chan struct{})
		sr.monitorOutput(context.Background(), &smartRetryOutputController{
			output: []string{"Authentication complete"},
		}, done, nil)
		<-done
		select {
		case got := <-sr.loginDone:
			t.Fatalf("old generation published into the new login attempt: %+v", got)
		default:
		}
	})
}

func TestSmartRunner_FragmentedLoginDeterminesHandoffOutcome(t *testing.T) {
	for _, tc := range []struct {
		name    string
		output  []string
		success bool
	}{
		{"completed login", []string{"Authen", "tication complete\n"}, true},
		{"failed login", []string{"Authentic", "ation failed\n"}, false},
		{"negative prompt is not success", []string{"You are not log", "ged in\n"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				sr, livePath, credentials := newSmartRetryRunner(t, []string{"alice", "bob"}, smartRetryPolicy(1, 0))
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				sr.loginHandler = &smartSwitchLoginHandler{
					LoginHandler: handoff.GetHandler("codex"),
					trigger: func() error {
						done := make(chan struct{})
						sr.monitorOutput(ctx, &smartRetryOutputController{output: tc.output}, done, nil)
						<-done
						return nil
					},
				}
				sr.handleRateLimit(ctx)
				wantProfile, wantCount := "alice", 0
				if tc.success {
					wantProfile, wantCount = "bob", 1
				}
				if sr.currentProfile != wantProfile || sr.handoffCount != wantCount ||
					sr.handoffAttempts != 1 || sr.getState() != Running {
					t.Fatalf("handoff profile=%s successes=%d attempts=%d state=%s; want profile=%s successes=%d",
						sr.currentProfile, sr.handoffCount, sr.handoffAttempts, sr.getState(), wantProfile, wantCount)
				}
				assertSmartSwitchFile(t, livePath, credentials[wantProfile])
			})
		})
	}
}

func TestSmartRunner_RetryAfterOutputDelaysHandoff(t *testing.T) {
	for _, tc := range []struct {
		name                string
		backoff             time.Duration
		output              []string
		errorWithLastOutput bool
	}{
		{"header after error in same packet", 0, []string{"HTTP 429 Too Many Requests\nRetry-After: 60\n"}, false},
		{"split header arrives during backoff", 40 * time.Millisecond, []string{"HTTP 429 Too Many Requests\n", "Retry-Af", "ter: 60\n"}, false},
		{"final bytes returned with EOF", 0, []string{"HTTP 429 Too Many Requests\nRetry-After: 60\n"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := smartRetryPolicy(3, tc.backoff)
				cfg.CooldownDuration = config.Duration(time.Second)
				sr, livePath, credentials := newSmartRetryRunner(t, []string{"alice", "bob"}, cfg)
				db, err := caamdb.OpenAt(filepath.Join(t.TempDir(), "caam.db"))
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				sr.db = db
				sr.authPool = authpool.NewAuthPool()
				sr.authPool.AddProfile("codex", "alice")
				called := false
				sr.loginHandler = &smartSwitchLoginHandler{
					LoginHandler: handoff.GetHandler("codex"),
					trigger: func() error {
						called = true
						sr.loginDone <- loginResult{success: true}
						return nil
					},
				}
				start := time.Now()
				ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
				defer cancel()
				done := make(chan struct{})
				sr.monitorOutput(ctx, &smartRetryOutputController{
					output:              tc.output,
					errorWithLastOutput: tc.errorWithLastOutput,
				}, done, nil)
				<-done
				sr.wg.Wait()
				if elapsed := time.Since(start); elapsed != 100*time.Millisecond {
					t.Fatalf("handoff elapsed %v, want full 100ms context deadline before cancellation", elapsed)
				}
				if called || sr.handoffAttempts != 0 || sr.getState() != HandoffFailed || sr.detector.RetryAfter().IsZero() {
					t.Fatal("complete Retry-After output did not delay the handoff until cancellation")
				}
				cooldown, err := db.ActiveCooldown("codex", "alice", time.Now())
				if err != nil || cooldown == nil || cooldown.CooldownUntil.Before(sr.detector.RetryAfter().Truncate(time.Second)) {
					t.Fatalf("late server header did not extend persistent cooldown: %+v, %v", cooldown, err)
				}
				if sr.authPool.GetProfile("codex", "alice").CooldownUntil.Before(sr.detector.RetryAfter()) {
					t.Fatal("late server header did not extend pool cooldown")
				}
				assertSmartSwitchFile(t, livePath, credentials["alice"])
			})
		})
	}
}

func TestSmartRunner_LateRetryAfterWithoutHandoff(t *testing.T) {
	for _, tc := range []struct {
		name     string
		retries  int
		profiles []string
		cooldown time.Duration
	}{
		{"disabled retries", 0, []string{"alice", "bob"}, time.Second},
		{"no backup", 3, []string{"alice"}, time.Second},
		{"disabled retries and local cooldown", 0, []string{"alice", "bob"}, 0},
		{"no backup or local cooldown", 3, []string{"alice"}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := smartRetryPolicy(tc.retries, 0)
				cfg.CooldownDuration = config.Duration(tc.cooldown)
				sr, livePath, credentials := newSmartRetryRunner(t, tc.profiles, cfg)
				db, err := caamdb.OpenAt(filepath.Join(t.TempDir(), "caam.db"))
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				sr.db = db
				sr.authPool = authpool.NewAuthPool()
				sr.authPool.AddProfile("codex", "alice")
				sr.loginHandler = handoff.GetHandler("codex")
				if tc.retries > 0 {
					sr.loginHandler = &smartSwitchLoginHandler{
						LoginHandler: handoff.GetHandler("codex"),
						trigger: func() error {
							t.Fatal("late-header fixture attempted a login without a backup")
							return nil
						},
					}
				}
				reads := 0
				done := make(chan struct{})
				sr.monitorOutput(context.Background(), &smartRetryOutputController{
					output: []string{"HTTP 429 Too Many Requests\n", "Retry-Af", "ter: 3600\n"},
					beforeRead: func() {
						if reads == 1 && sr.getState() != HandoffFailed {
							t.Fatal("fixture did not finish selection before the late header")
						}
						reads++
					},
				}, done, nil)
				<-done
				sr.wg.Wait()
				if tc.retries > 0 {
					alerts := sr.notifier.(*mockNotifier).alerts
					if len(alerts) == 0 || !strings.Contains(alerts[len(alerts)-1].Message, "no other profiles available") {
						t.Fatalf("late-header fixture did not reach selection: %+v", alerts)
					}
				}
				deadline := sr.detector.RetryAfter()
				cooldown, err := db.ActiveCooldown("codex", "alice", time.Now())
				if deadline.IsZero() || err != nil || cooldown == nil || cooldown.CooldownUntil.Before(deadline.Truncate(time.Second)) {
					t.Fatalf("late header was lost after selection stopped: deadline=%s cooldown=%+v err=%v", deadline, cooldown, err)
				}
				if sr.authPool.GetProfile("codex", "alice").CooldownUntil.Before(deadline) {
					t.Fatal("pool omitted the late server deadline")
				}
				if sr.currentProfile != "alice" || sr.handoffAttempts != 0 || sr.getState() != HandoffFailed {
					t.Fatal("late header restarted a failed handoff")
				}
				assertSmartSwitchFile(t, livePath, credentials["alice"])
			})
		})
	}
}

func TestSmartRunner_RunRecordsUnretriedRateLimit(t *testing.T) {
	for _, trailingNewline := range []bool{true, false} {
		t.Run(fmt.Sprintf("newline=%v", trailingNewline), func(t *testing.T) {
			sr, livePath, credentials := newSmartRetryRunner(t, []string{"alice"}, smartRetryPolicy(0, 0))
			db, err := caamdb.OpenAt(filepath.Join(t.TempDir(), "caam.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			sr.db = db
			originalExec := ExecCommand
			ExecCommand = func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
				format := "%s"
				if trailingNewline {
					format = "%s\\n"
				}
				return exec.CommandContext(ctx, "sh", "-c", "printf '"+format+"' 'HTTP 429 Too Many Requests'; exit 7")
			}
			t.Cleanup(func() { ExecCommand = originalExec })
			prof, err := profile.NewStore(filepath.Join(t.TempDir(), "profiles")).Create("codex", "alice", "oauth")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			err = sr.Run(ctx, RunOptions{
				Provider:     &mockProvider{id: "codex", defaultBin: "codex"},
				Profile:      prof,
				NoLock:       true,
				UseGlobalEnv: true,
			})
			var exitErr *ExitCodeError
			if !errors.As(err, &exitErr) || exitErr.Code != 7 {
				t.Fatalf("Run error = %v, want exit code 7", err)
			}
			if !sr.rateLimitHit || sr.handoffAttempts != 0 || sr.handoffCount != 0 {
				t.Fatal("disabled retries lost the detected rate limit")
			}
			sessions, err := db.GetWrapSessions("codex", time.Time{}, 10)
			if err != nil || len(sessions) != 1 {
				t.Fatalf("sessions=%v error=%v", sessions, err)
			}
			if !sessions[0].RateLimitHit || sessions[0].ExitCode != 7 || sessions[0].ProfileName != "alice" {
				t.Fatalf("incorrect session result: %+v", sessions[0])
			}
			assertSmartSwitchFile(t, livePath, credentials["alice"])
		})
	}
}

// =============================================================================
// UseGlobalEnv Regression (issue #64)
// =============================================================================

// envTrackingProvider wraps mockProvider (exec_test.go) to count Env calls, so
// tests can prove whether SmartRunner asked for the provider's isolated env.
type envTrackingProvider struct {
	mockProvider
	envCalls int
}

func (p *envTrackingProvider) Env(_ context.Context, _ *profile.Profile) (map[string]string, error) {
	p.envCalls++
	return p.mockProvider.envVars, p.mockProvider.envErr
}

// TestSmartRunner_Run_UseGlobalEnv is the regression test for issue #64:
// vault-based `caam run` sets UseGlobalEnv=true, but SmartRunner.Run used to
// call Provider.Env unconditionally, replacing HOME/CODEX_HOME with the
// isolated profile paths and pointing codex at a profile dir that is not
// logged in. SmartRunner must honor UseGlobalEnv exactly like Runner.Run.
func TestSmartRunner_Run_UseGlobalEnv(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "synthetic-ambient")
	t.Setenv("ANTHROPIC_API_KEY", "synthetic-unrelated")
	// Mock the spawned command with a trivially-succeeding shell so the PTY
	// path runs for real while letting us inspect the env caam handed it.
	var captured *exec.Cmd
	origExec := ExecCommand
	ExecCommand = func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, "sh", "-c", "true")
		captured = cmd
		return cmd
	}
	t.Cleanup(func() { ExecCommand = origExec })

	isolatedHome := "/isolated/codex_home"
	newProv := func() *envTrackingProvider {
		return &envTrackingProvider{mockProvider: mockProvider{
			id:         "codex", // codex has a login handler, so we stay on the SmartRunner path
			defaultBin: "codex",
			envVars: map[string]string{
				"HOME":       "/isolated/home",
				"CODEX_HOME": isolatedHome,
			},
		}}
	}

	run := func(t *testing.T, prov *envTrackingProvider, useGlobal bool) []string {
		t.Helper()
		captured = nil
		store := profile.NewStore(t.TempDir())
		prof, err := store.Create("codex", "vault-active", "oauth")
		if err != nil {
			t.Fatalf("create profile: %v", err)
		}
		sr := NewSmartRunner(NewRunner(provider.NewRegistry()), SmartRunnerOptions{})
		if err := sr.Run(context.Background(), RunOptions{
			Profile:      prof,
			Provider:     prov,
			NoLock:       true,
			UseGlobalEnv: useGlobal,
		}); err != nil {
			t.Fatalf("Run: %v", err)
		}
		if captured == nil {
			t.Fatal("ExecCommand was never invoked (fell off the SmartRunner path?)")
		}
		for _, entry := range captured.Env {
			if entry == "OPENAI_API_KEY=synthetic-ambient" {
				t.Fatal("ambient API key overrides selected Codex file")
			}
		}
		if !bytes.Contains([]byte(fmt.Sprint(captured.Env)), []byte("ANTHROPIC_API_KEY=synthetic-unrelated")) {
			t.Fatal("unrelated provider key was removed from child environment")
		}
		return captured.Env
	}

	hasEnv := func(env []string, want string) bool {
		for _, e := range env {
			if e == want {
				return true
			}
		}
		return false
	}

	t.Run("vault run keeps the global environment", func(t *testing.T) {
		prov := newProv()
		env := run(t, prov, true)
		if prov.envCalls != 0 {
			t.Fatalf("Provider.Env called %d times; UseGlobalEnv must skip it entirely", prov.envCalls)
		}
		if hasEnv(env, "CODEX_HOME="+isolatedHome) {
			t.Fatalf("isolated CODEX_HOME leaked into a UseGlobalEnv run: %v", env)
		}
		if hasEnv(env, "HOME=/isolated/home") {
			t.Fatalf("isolated HOME leaked into a UseGlobalEnv run: %v", env)
		}
	})

	t.Run("isolated run still applies provider env", func(t *testing.T) {
		prov := newProv()
		env := run(t, prov, false)
		if prov.envCalls != 1 {
			t.Fatalf("Provider.Env called %d times, want 1", prov.envCalls)
		}
		if !hasEnv(env, "CODEX_HOME="+isolatedHome) {
			t.Fatalf("provider env missing from isolated run: %v", env)
		}
	})
}

func TestSmartRunnerRunCapturesNativeAccountBeforeChildStarts(t *testing.T) {
	sr, livePath, credentials := newSmartRetryRunner(t, []string{"alice", "bob"}, smartRetryPolicy(3, 0))
	attempted := sr.currentIdentity
	// A profile name is just a label: its saved snapshot may already belong
	// to a different account from the live login used by a native launch.
	writeSmartSwitchFile(t, sr.vault.BackupPath("codex", "alice", "auth.json"), credentials["bob"])
	oldExec := ExecCommand
	ExecCommand = func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
		// Changes after the launch observation must not rewrite history.
		writeSmartSwitchFile(t, livePath, credentials["bob"])
		return exec.CommandContext(ctx, "sh", "-c", "true")
	}
	t.Cleanup(func() { ExecCommand = oldExec })
	prof, err := profile.NewStore(t.TempDir()).Create("codex", "alice", "oauth")
	if err != nil {
		t.Fatal(err)
	}
	if err := sr.Run(context.Background(), RunOptions{
		Profile: prof, Provider: &mockProvider{id: "codex", defaultBin: "codex"}, UseGlobalEnv: true,
	}); err != nil {
		t.Fatalf("native launch failed: %v", err)
	}
	if sr.identityError != nil || !sr.currentIdentity.SameAccount(attempted) {
		t.Fatalf("native launch borrowed the saved label or observed too late: %v", sr.identityError)
	}
	current, err := authfile.CaptureLiveIdentity(authfile.CodexAuthFiles())
	if err != nil || sr.currentIdentity.SameAccount(current) {
		t.Fatalf("captured identity followed a later native login: %v", err)
	}
}

func TestSmartRunnerRunPreventsVaultHandoffForDifferentChildCredentials(t *testing.T) {
	for _, mode := range []string{"isolated", "explicit key", "explicit HOME", "explicit GEMINI_HOME", "explicit GEMINI_CLI_HOME"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("CAAM_HOME", filepath.Join(root, "caam"))
			nativeHome := filepath.Join(root, "native")
			t.Setenv("GEMINI_HOME", nativeHome)
			nativeSettings := []byte(`{"selectedAuthType":"gemini-api-key"}`)
			nativeKey := []byte("GEMINI_API_KEY=synthetic-native\n")
			writeSmartSwitchFile(t, filepath.Join(nativeHome, "settings.json"), nativeSettings)
			writeSmartSwitchFile(t, filepath.Join(nativeHome, ".env"), nativeKey)
			vault := authfile.NewVault(filepath.Join(root, "vault"))
			for _, name := range []string{"shared", "backup"} {
				writeSmartSwitchFile(t, vault.BackupPath("gemini", name, "settings.json"), nativeSettings)
				writeSmartSwitchFile(t, vault.BackupPath("gemini", name, ".env"), []byte("GEMINI_API_KEY=synthetic-"+name+"\n"))
			}
			prof, err := profile.NewStore(filepath.Join(root, "profiles")).Create("gemini", "shared", "oauth")
			if err != nil {
				t.Fatal(err)
			}
			prov := &mockProvider{id: "gemini", defaultBin: "gemini", envVars: map[string]string{"HOME": prof.HomePath(), "GEMINI_HOME": filepath.Join(prof.HomePath(), ".gemini")}}
			opts := RunOptions{Profile: prof, Provider: prov, UseGlobalEnv: mode != "isolated", Env: map[string]string{}}
			switch mode {
			case "explicit key":
				opts.Env["GEMINI_API_KEY"] = "synthetic-explicit"
			case "explicit HOME", "explicit GEMINI_HOME", "explicit GEMINI_CLI_HOME":
				opts.Env[strings.TrimPrefix(mode, "explicit ")] = filepath.Join(root, "different-home")
			}
			var command *exec.Cmd
			oldExec := ExecCommand
			ExecCommand = func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
				command = exec.CommandContext(ctx, "sh", "-c", "true")
				return command
			}
			t.Cleanup(func() { ExecCommand = oldExec })
			probes := 0
			sr := NewSmartRunner(&Runner{}, SmartRunnerOptions{
				Vault: vault, Rotation: rotation.NewSelector(rotation.AlgorithmRoundRobin, nil, nil), RetryConfig: smartRetryPolicy(3, 0),
				BeforeSelection: func(context.Context, []string) error { probes++; return nil },
			})
			if err := sr.Run(context.Background(), opts); err != nil || command == nil {
				t.Fatalf("independent launch must still work: %v", err)
			}
			for key, value := range opts.Env {
				if !strings.Contains("\n"+strings.Join(command.Env, "\n")+"\n", "\n"+key+"="+value+"\n") {
					t.Fatalf("launch lost caller override %s", key)
				}
			}
			if sr.currentIdentity != nil || sr.identityError == nil {
				t.Fatal("launch borrowed a same-named native or vault identity")
			}
			sr.handleRateLimit(context.Background())
			if probes != 0 || sr.handoffAttempts != 0 || sr.getState() != HandoffFailed || !sr.rateLimitHit {
				t.Fatalf("unrelated native vault entered handoff: probes=%d attempts=%d state=%s", probes, sr.handoffAttempts, sr.getState())
			}
			assertSmartSwitchFile(t, filepath.Join(nativeHome, "settings.json"), nativeSettings)
			assertSmartSwitchFile(t, filepath.Join(nativeHome, ".env"), nativeKey)
			for _, name := range []string{"shared", "backup"} {
				assertSmartSwitchFile(t, vault.BackupPath("gemini", name, "settings.json"), nativeSettings)
				assertSmartSwitchFile(t, vault.BackupPath("gemini", name, ".env"), []byte("GEMINI_API_KEY=synthetic-"+name+"\n"))
			}
		})
	}
}

func TestCaptureHandoffIdentityHonorsClaudeConfigDirOverride(t *testing.T) {
	root := t.TempDir()
	nativeHome := filepath.Join(root, "native")
	t.Setenv("CLAUDE_CONFIG_DIR", nativeHome)
	t.Setenv("CAAM_KEYCHAIN", "0")
	credential := []byte(`{"claudeAiOauth":{"accessToken":"synthetic-native-access","refreshToken":"synthetic-native-refresh","expiresAt":4102444800000}}`)
	path := filepath.Join(nativeHome, ".credentials.json")
	writeSmartSwitchFile(t, path, credential)
	// Claude currently bypasses SmartRunner's PTY path. Test the observation
	// boundary directly so the helper follows Claude's native path authority.
	opts := RunOptions{
		Provider: &mockProvider{id: "claude"}, UseGlobalEnv: true,
		Env: map[string]string{"CLAUDE_CONFIG_DIR": nativeHome},
	}
	identity, err := captureHandoffIdentity(opts)
	if err != nil || identity == nil {
		t.Fatalf("unchanged native path must remain observable: %v", err)
	}
	opts.Env["CLAUDE_CONFIG_DIR"] = filepath.Join(root, "different-home")
	identity, err = captureHandoffIdentity(opts)
	if err == nil || identity != nil || !strings.Contains(err.Error(), "CLAUDE_CONFIG_DIR") {
		t.Fatalf("explicit Claude home borrowed native credentials: %v", err)
	}
	assertSmartSwitchFile(t, path, credential)
}

func TestCaptureHandoffIdentityRejectsAgyStorageOverride(t *testing.T) {
	root := t.TempDir()
	t.Setenv("GEMINI_HOME", filepath.Join(root, "gemini"))
	t.Setenv("CAAM_KEYCHAIN", "0")
	credential := []byte(`{"token":"synthetic-native-agy","id_token_email":"native@example.com"}`)
	path := authfile.AntigravityAuthFiles().Files[0].Path
	writeSmartSwitchFile(t, path, credential)
	opts := RunOptions{
		Provider: &mockProvider{id: "agy"}, UseGlobalEnv: true,
		Env: map[string]string{"EDITOR": "vim"},
	}
	identity, err := captureHandoffIdentity(opts)
	if err != nil || identity == nil {
		t.Fatalf("unrelated caller input lost the native account: %v", err)
	}
	for _, storage := range []string{"1", "0", ""} {
		opts.Env[provider.AgyFileStorageEnv] = storage
		identity, err := captureHandoffIdentity(opts)
		if err == nil || identity != nil {
			t.Errorf("explicit storage %q borrowed native credentials: %v", storage, err)
		}
	}
	assertSmartSwitchFile(t, path, credential)
}

func TestSmartRunnerRollbackRequiresTheInstalledGeneration(t *testing.T) {
	for _, phase := range []string{"trigger", "negative result", "timeout", "cancellation"} {
		for _, change := range []string{"unchanged", "native replacement", "native renewal", "saved predecessor", "saved target"} {
			t.Run(phase+"/"+change, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					ctx, cancel := context.WithCancel(context.Background())
					defer cancel()
					sr, livePath, credentials := newSmartRetryRunner(t, []string{"alice", "bob"}, smartRetryPolicy(2, 0))
					replacement := smartSwitchCredentials("independent", time.Now().UTC())
					if change == "native renewal" {
						replacement = smartSwitchCredentials("bob", time.Now().UTC().Add(time.Hour))
					}
					var replacedPath string
					logins := 0
					sr.loginHandler = &smartSwitchLoginHandler{
						LoginHandler: handoff.GetHandler("codex"),
						trigger: func() error {
							logins++
							assertSmartSwitchFile(t, livePath, credentials["bob"])
							switch change {
							case "native replacement", "native renewal":
								replacedPath = livePath
							case "saved predecessor":
								replacedPath = sr.vault.BackupPath("codex", "alice", "auth.json")
							case "saved target":
								replacedPath = sr.vault.BackupPath("codex", "bob", "auth.json")
							}
							if replacedPath != "" {
								writeSmartSwitchFile(t, replacedPath, replacement)
							}
							switch phase {
							case "trigger":
								return fmt.Errorf("synthetic login trigger failure")
							case "negative result":
								sr.loginDone <- loginResult{message: "synthetic login rejection"}
							case "cancellation":
								cancel()
							}
							return nil
						},
					}

					sr.handleRateLimit(ctx)
					if logins != 1 || sr.handoffAttempts != 1 || sr.handoffCount != 0 {
						t.Fatalf("unexpected handoff counts: logins=%d attempts=%d successes=%d", logins, sr.handoffAttempts, sr.handoffCount)
					}
					if change == "unchanged" {
						assertSmartSwitchFile(t, livePath, credentials["alice"])
						if sr.currentProfile != "alice" || sr.getState() != Running {
							t.Fatalf("ordinary failure did not recover alice: current=%q state=%s", sr.currentProfile, sr.getState())
						}
					} else {
						wantLive := credentials["bob"]
						if change == "native replacement" || change == "native renewal" {
							wantLive = replacement
						}
						assertSmartSwitchFile(t, livePath, wantLive)
						assertSmartSwitchFile(t, replacedPath, replacement)
						if sr.currentProfile != "" || sr.getState() != HandoffFailed {
							t.Fatalf("changed login was attributed or resumed: current=%q state=%s", sr.currentProfile, sr.getState())
						}
						// Another detector callback cannot reuse this episode
						// or reinterpret the replacement as its own state.
						sr.handleRateLimit(context.Background())
						if logins != 1 || sr.handoffAttempts != 1 {
							t.Fatal("refused recovery was retried with a replacement generation")
						}
						assertSmartSwitchFile(t, livePath, wantLive)
					}
					if change != "saved predecessor" {
						assertSmartSwitchFile(t, sr.vault.BackupPath("codex", "alice", "auth.json"), credentials["alice"])
					}
					if change != "saved target" {
						assertSmartSwitchFile(t, sr.vault.BackupPath("codex", "bob", "auth.json"), credentials["bob"])
					}
				})
			})
		}
	}
}
