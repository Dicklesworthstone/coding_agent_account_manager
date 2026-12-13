package sync

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
)

// TestSyncThrottler tests the SyncThrottler functionality.
func TestSyncThrottler(t *testing.T) {
	t.Run("NewThrottler defaults", func(t *testing.T) {
		throttler := NewThrottler(0)
		if throttler.minInterval != DefaultThrottleInterval {
			t.Errorf("Expected default interval %v, got %v", DefaultThrottleInterval, throttler.minInterval)
		}
	})

	t.Run("NewThrottler custom interval", func(t *testing.T) {
		interval := 1 * time.Minute
		throttler := NewThrottler(interval)
		if throttler.minInterval != interval {
			t.Errorf("Expected interval %v, got %v", interval, throttler.minInterval)
		}
	})

	t.Run("ShouldSync returns true for new profile", func(t *testing.T) {
		throttler := NewThrottler(30 * time.Second)
		if !throttler.ShouldSync("claude", "test@example.com") {
			t.Error("ShouldSync should return true for new profile")
		}
	})

	t.Run("ShouldSync returns false within interval", func(t *testing.T) {
		throttler := NewThrottler(1 * time.Hour) // Long interval
		throttler.RecordSync("claude", "test@example.com")

		if throttler.ShouldSync("claude", "test@example.com") {
			t.Error("ShouldSync should return false within interval")
		}
	})

	t.Run("ShouldSync returns true after interval", func(t *testing.T) {
		throttler := NewThrottler(1 * time.Millisecond)
		throttler.RecordSync("claude", "test@example.com")

		time.Sleep(2 * time.Millisecond)

		if !throttler.ShouldSync("claude", "test@example.com") {
			t.Error("ShouldSync should return true after interval")
		}
	})

	t.Run("RecordSync updates timestamp", func(t *testing.T) {
		throttler := NewThrottler(30 * time.Second)

		before := throttler.LastSyncTime("claude", "test@example.com")
		throttler.RecordSync("claude", "test@example.com")
		after := throttler.LastSyncTime("claude", "test@example.com")

		if after.Before(before) || after.Equal(before) {
			t.Error("LastSyncTime should be updated after RecordSync")
		}
	})

	t.Run("Reset clears all records", func(t *testing.T) {
		throttler := NewThrottler(1 * time.Hour)
		throttler.RecordSync("claude", "profile1")
		throttler.RecordSync("codex", "profile2")

		throttler.Reset()

		if !throttler.ShouldSync("claude", "profile1") {
			t.Error("ShouldSync should return true after Reset")
		}
		if !throttler.ShouldSync("codex", "profile2") {
			t.Error("ShouldSync should return true after Reset")
		}
	})

	t.Run("Different profiles are independent", func(t *testing.T) {
		throttler := NewThrottler(1 * time.Hour)
		throttler.RecordSync("claude", "profile1")

		if !throttler.ShouldSync("claude", "profile2") {
			t.Error("Different profiles should be independent")
		}
		if !throttler.ShouldSync("codex", "profile1") {
			t.Error("Different providers should be independent")
		}
	})
}

// TestProfileKey tests the profileKey helper.
func TestProfileKey(t *testing.T) {
	tests := []struct {
		provider string
		profile  string
		want     string
	}{
		{"claude", "test@example.com", "claude/test@example.com"},
		{"codex", "work", "codex/work"},
		{"gemini", "", "gemini/"},
		{"", "profile", "/profile"},
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			got := profileKey(tt.provider, tt.profile)
			if got != tt.want {
				t.Errorf("profileKey(%q, %q) = %q, want %q", tt.provider, tt.profile, got, tt.want)
			}
		})
	}
}

// TestAutoSyncConfig tests the AutoSyncConfig.
func TestAutoSyncConfig(t *testing.T) {
	config := DefaultAutoSyncConfig()

	if config.ThrottleInterval != DefaultThrottleInterval {
		t.Errorf("ThrottleInterval = %v, want %v", config.ThrottleInterval, DefaultThrottleInterval)
	}
	if config.SyncTimeout != DefaultSyncTimeout {
		t.Errorf("SyncTimeout = %v, want %v", config.SyncTimeout, DefaultSyncTimeout)
	}
	if config.VaultPath == "" {
		t.Error("VaultPath should not be empty")
	}
}

// TestGetFailedMachines tests the getFailedMachines helper.
func TestGetFailedMachines(t *testing.T) {
	m1 := NewMachine("machine1", "192.168.1.100")
	m2 := NewMachine("machine2", "192.168.1.101")

	tests := []struct {
		name    string
		results []*SyncResult
		want    int
	}{
		{
			name:    "empty results",
			results: []*SyncResult{},
			want:    0,
		},
		{
			name: "all success",
			results: []*SyncResult{
				{Success: true, Operation: &SyncOperation{Machine: m1}},
				{Success: true, Operation: &SyncOperation{Machine: m2}},
			},
			want: 0,
		},
		{
			name: "one failure",
			results: []*SyncResult{
				{Success: true, Operation: &SyncOperation{Machine: m1}},
				{Success: false, Operation: &SyncOperation{Machine: m2}},
			},
			want: 1,
		},
		{
			name: "multiple failures same machine",
			results: []*SyncResult{
				{Success: false, Operation: &SyncOperation{Machine: m1}},
				{Success: false, Operation: &SyncOperation{Machine: m1}},
			},
			want: 1, // Deduplicated
		},
		{
			name: "all failures",
			results: []*SyncResult{
				{Success: false, Operation: &SyncOperation{Machine: m1}},
				{Success: false, Operation: &SyncOperation{Machine: m2}},
			},
			want: 2,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := getFailedMachines(tt.results)
			if len(got) != tt.want {
				t.Errorf("getFailedMachines() = %d machines, want %d", len(got), tt.want)
			}
		})
	}
}

// TestGetErrorForMachine tests the getErrorForMachine helper.
func TestGetErrorForMachine(t *testing.T) {
	m := NewMachine("test", "192.168.1.100")
	err := os.ErrNotExist

	results := []*SyncResult{
		{Success: false, Operation: &SyncOperation{Machine: m}, Error: err},
	}

	got := getErrorForMachine(results, m.ID)
	if got != err.Error() {
		t.Errorf("getErrorForMachine() = %q, want %q", got, err.Error())
	}

	// Test for unknown machine
	got = getErrorForMachine(results, "unknown")
	if got != "unknown error" {
		t.Errorf("getErrorForMachine() for unknown = %q, want %q", got, "unknown error")
	}
}

// TestGlobalThrottlerFunctions tests the global throttler helper functions.
func TestGlobalThrottlerFunctions(t *testing.T) {
	// Save original interval
	originalInterval := GetThrottleInterval()
	defer SetThrottleInterval(originalInterval)

	t.Run("SetThrottleInterval", func(t *testing.T) {
		newInterval := 1 * time.Minute
		SetThrottleInterval(newInterval)

		if GetThrottleInterval() != newInterval {
			t.Errorf("GetThrottleInterval() = %v, want %v", GetThrottleInterval(), newInterval)
		}
	})

	t.Run("SetThrottleInterval ignores zero", func(t *testing.T) {
		current := GetThrottleInterval()
		SetThrottleInterval(0)

		if GetThrottleInterval() != current {
			t.Error("SetThrottleInterval(0) should not change interval")
		}
	})

	t.Run("ResetThrottler", func(t *testing.T) {
		// Record some syncs
		globalThrottler.RecordSync("test", "profile")

		// Reset
		ResetThrottler()

		// Should allow sync again
		if !globalThrottler.ShouldSync("test", "profile") {
			t.Error("After ResetThrottler, ShouldSync should return true")
		}
	})
}

// TestSyncStatus tests the SyncStatus struct and GetSyncStatus.
func TestSyncStatus(t *testing.T) {
	tmpDir := t.TempDir()

	// Set XDG_DATA_HOME for sync state
	t.Setenv("CAAM_HOME", "")
	oldXDG := os.Getenv("XDG_DATA_HOME")
	os.Setenv("XDG_DATA_HOME", tmpDir)
	defer os.Setenv("XDG_DATA_HOME", oldXDG)

	t.Run("GetSyncStatus with no state", func(t *testing.T) {
		status, err := GetSyncStatus()
		if err != nil {
			t.Fatalf("GetSyncStatus failed: %v", err)
		}

		if status.Enabled {
			t.Error("Enabled should be false by default")
		}
		if status.AutoSync {
			t.Error("AutoSync should be false by default")
		}
		if status.MachineCount != 0 {
			t.Errorf("MachineCount = %d, want 0", status.MachineCount)
		}
	})
}

// TestIsSyncEnabled tests the IsSyncEnabled helper.
func TestIsSyncEnabled(t *testing.T) {
	tmpDir := t.TempDir()

	// Set XDG_DATA_HOME for sync state
	t.Setenv("CAAM_HOME", "")
	oldXDG := os.Getenv("XDG_DATA_HOME")
	os.Setenv("XDG_DATA_HOME", tmpDir)
	defer os.Setenv("XDG_DATA_HOME", oldXDG)

	// By default, sync should be disabled
	if IsSyncEnabled() {
		t.Error("IsSyncEnabled should return false by default")
	}
}

// TestHasMachinesConfigured tests the HasMachinesConfigured helper.
func TestHasMachinesConfigured(t *testing.T) {
	tmpDir := t.TempDir()

	// Set XDG_DATA_HOME for sync state
	t.Setenv("CAAM_HOME", "")
	oldXDG := os.Getenv("XDG_DATA_HOME")
	os.Setenv("XDG_DATA_HOME", tmpDir)
	defer os.Setenv("XDG_DATA_HOME", oldXDG)

	// By default, no machines should be configured
	if HasMachinesConfigured() {
		t.Error("HasMachinesConfigured should return false by default")
	}
}

// TestTriggerSyncIfEnabled tests that trigger respects enabled/disabled state.
func TestTriggerSyncIfEnabled(t *testing.T) {
	tmpDir := t.TempDir()

	// Set XDG_DATA_HOME for sync state
	t.Setenv("CAAM_HOME", "")
	oldXDG := os.Getenv("XDG_DATA_HOME")
	os.Setenv("XDG_DATA_HOME", tmpDir)
	defer os.Setenv("XDG_DATA_HOME", oldXDG)

	// This should not panic and should return early (sync disabled)
	TriggerSyncIfEnabled("claude", "test@example.com")

	// Give any goroutine time to fail (it shouldn't do anything)
	time.Sleep(10 * time.Millisecond)
}

// TestTriggerSyncIfEnabledWithConfig tests trigger with custom config.
func TestTriggerSyncIfEnabledWithConfig(t *testing.T) {
	tmpDir := t.TempDir()

	// Set XDG_DATA_HOME for sync state
	t.Setenv("CAAM_HOME", "")
	oldXDG := os.Getenv("XDG_DATA_HOME")
	os.Setenv("XDG_DATA_HOME", tmpDir)
	defer os.Setenv("XDG_DATA_HOME", oldXDG)

	originalInterval := GetThrottleInterval()
	defer SetThrottleInterval(originalInterval)

	config := AutoSyncConfig{
		ThrottleInterval: 1 * time.Second,
		SyncTimeout:      1 * time.Minute,
		VaultPath:        tmpDir,
		RemoteVaultPath:  ".local/share/caam/vault",
		Verbose:          false,
	}

	// This should not panic and should return early (sync disabled)
	TriggerSyncIfEnabledWithConfig("claude", "test@example.com", config)

	if GetThrottleInterval() != config.ThrottleInterval {
		t.Errorf("Throttle interval not applied: got %v want %v", GetThrottleInterval(), config.ThrottleInterval)
	}

	// Give any goroutine time to fail (it shouldn't do anything)
	time.Sleep(10 * time.Millisecond)
}

// TestProcessQueueIfNeeded tests that queue processing respects enabled state.
func TestProcessQueueIfNeeded(t *testing.T) {
	tmpDir := t.TempDir()

	// Set XDG_DATA_HOME for sync state
	t.Setenv("CAAM_HOME", "")
	oldXDG := os.Getenv("XDG_DATA_HOME")
	os.Setenv("XDG_DATA_HOME", tmpDir)
	defer os.Setenv("XDG_DATA_HOME", oldXDG)

	// This should not panic and should return early (sync disabled)
	ProcessQueueIfNeeded()

	// Give any goroutine time to fail (it shouldn't do anything)
	time.Sleep(10 * time.Millisecond)
}

func newAutomaticSyncFixture(t *testing.T) (AutoSyncConfig, *Machine) {
	t.Helper()
	root := t.TempDir()
	t.Setenv("CAAM_HOME", filepath.Join(root, "caam"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "config"))
	cfg := DefaultAutoSyncConfig()
	cfg.StatePath = filepath.Join(root, "sync-state")
	cfg.VaultPath = filepath.Join(root, "custom-vault")
	cfg.RemoteVaultPath = filepath.Join(root, "remote-vault")
	cfg.SyncTimeout = 10 * time.Second
	machine := NewMachine("peer", "localhost")
	if err := UpdateSyncState(context.Background(), cfg.StatePath, func(state *SyncState) error {
		state.Pool.Enabled, state.Pool.AutoSync = true, true
		state.Pool.Machines[machine.ID] = machine
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	writeGeminiPeerProfile(t, cfg.VaultPath, map[string]string{
		"oauth_creds.json": geminiPeerGrant("new", "family", time.Now().Add(2*time.Hour)),
		"meta.json":        `{"description":"queued account"}`,
	})
	canonical, err := filepath.EvalSymlinks(cfg.VaultPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.VaultPath = canonical
	return cfg, machine
}

func automaticStateForTest(t *testing.T, cfg AutoSyncConfig) *SyncState {
	t.Helper()
	state, err := ReadSyncState(context.Background(), cfg.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func automaticPeerAttempt(t *testing.T, cfg AutoSyncConfig, afterRead peerObserver) func(context.Context, QueueEntry, *Machine, *PolicyResolver, func(context.Context) error, string) (*SyncResult, error) {
	t.Helper()
	return func(ctx context.Context, entry QueueEntry, machine *Machine, policy *PolicyResolver, permission func(context.Context) error, source string) (*SyncResult, error) {
		syncer := &Syncer{vaultPath: entry.VaultPath, remoteVaultPath: cfg.RemoteVaultPath, policy: policy,
			peerDial: peerProcessDial(t, nil, afterRead), beforeTransfer: permission, expectedLocalDigest: source}
		return syncer.syncProfileOperation(ctx, nil, machine, ProfileRef{Provider: entry.Provider, Profile: entry.Profile})
	}
}

func TestAutomaticSyncPublicationDurablyCoalescesNewGenerations(t *testing.T) {
	cfg, _ := newAutomaticSyncFixture(t)
	attempted := false
	cfg.attempt = func(context.Context, QueueEntry, *Machine, *PolicyResolver, func(context.Context) error, string) (*SyncResult, error) {
		attempted = true
		return nil, errors.New("unexpected network attempt")
	}
	if err := TriggerSyncIfEnabledWithConfig("gemini", "work", cfg); err != nil {
		t.Fatal(err)
	}
	first := automaticStateForTest(t, cfg).Queue.Entries
	if attempted || len(first) != 1 || first[0].Generation == "" || first[0].VaultPath != cfg.VaultPath {
		t.Fatalf("publication did not create one durable, scoped job: attempted=%v, entries=%d", attempted, len(first))
	}
	if err := TriggerSyncIfEnabledWithConfig("gemini", "work", cfg); err != nil {
		t.Fatal(err)
	}
	unchanged := automaticStateForTest(t, cfg).Queue.Entries
	if len(unchanged) != 1 || unchanged[0].Generation != first[0].Generation {
		t.Fatal("repeated observation replaced pending work for identical contents")
	}
	writeGeminiPeerProfile(t, cfg.VaultPath, map[string]string{"oauth_creds.json": geminiPeerGrant("next", "family", time.Now().Add(3*time.Hour))})
	if err := TriggerSyncIfEnabledWithConfig("gemini", "work", cfg); err != nil {
		t.Fatal(err)
	}
	newer := automaticStateForTest(t, cfg).Queue.Entries
	if len(newer) != 1 || newer[0].Generation == first[0].Generation || newer[0].SourceDigest == first[0].SourceDigest || attempted {
		t.Fatal("a newer publication was throttled away or dispatched by the short-lived publisher")
	}
	if _, err := os.Stat(filepath.Join(SyncDataDir(), "identity.json")); !os.IsNotExist(err) {
		t.Fatal("custom automatic state created a global machine identity")
	}
}

func TestAutomaticSyncReconcilesRestartAndUsesGuardedPeer(t *testing.T) {
	cfg, _ := newAutomaticSyncFixture(t)
	localPath := filepath.Join(cfg.VaultPath, "gemini", "work")
	remotePath := writeGeminiPeerProfile(t, cfg.RemoteVaultPath, map[string]string{"oauth_creds.json": geminiPeerGrant("old", "family", time.Now().Add(time.Hour))})
	source := capturePeerProfile(t, localPath)
	if err := reconcileAutomaticProfiles(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if len(automaticStateForTest(t, cfg).Queue.Entries) != 1 {
		t.Fatal("reconciliation did not recover a publication with no enqueue hook")
	}
	cfg.attempt = automaticPeerAttempt(t, cfg, nil)
	drainCfg := cfg
	drainCfg.VaultPath = filepath.Join(t.TempDir(), "unselected-default")
	decoy := capturePeerProfile(t, writeGeminiPeerProfile(t, drainCfg.VaultPath, map[string]string{"oauth_creds.json": geminiPeerGrant("decoy", "other-account", time.Now().Add(5*time.Hour))}))
	if err := DrainAutoSyncQueue(context.Background(), drainCfg); err != nil {
		t.Fatal(err)
	}
	want, _ := os.ReadFile(filepath.Join(localPath, "oauth_creds.json"))
	got, _ := os.ReadFile(filepath.Join(remotePath, "oauth_creds.json"))
	if !bytes.Equal(want, got) || source.Check() != nil || decoy.Check() != nil {
		t.Fatal("automatic sync used the wrong vault or changed its captured source")
	}
	state := automaticStateForTest(t, cfg)
	if len(state.Queue.Entries) != 0 || len(state.Queue.Completed) != 1 || len(state.History.Entries) != 1 || !state.History.Entries[0].Success {
		t.Fatal("successful guarded transfer was not durably acknowledged")
	}
	if err := reconcileAutomaticProfiles(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if len(automaticStateForTest(t, cfg).Queue.Entries) != 0 {
		t.Fatal("a restarted reconciler requeued an already completed generation")
	}
	writeGeminiPeerProfile(t, cfg.VaultPath, map[string]string{"oauth_creds.json": geminiPeerGrant("renewed", "family", time.Now().Add(4*time.Hour))})
	if err := reconcileAutomaticProfiles(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if len(automaticStateForTest(t, cfg).Queue.Entries) != 1 {
		t.Fatal("completed digest hid a later accepted renewal")
	}
}

func TestAutomaticSyncCompletionPreservesConcurrentPublication(t *testing.T) {
	cfg, _ := newAutomaticSyncFixture(t)
	if err := TriggerSyncIfEnabledWithConfig("gemini", "work", cfg); err != nil {
		t.Fatal(err)
	}
	first := automaticStateForTest(t, cfg).Queue.Entries[0]
	var nextGeneration string
	cfg.attempt = func(ctx context.Context, _ QueueEntry, machine *Machine, _ *PolicyResolver, _ func(context.Context) error, _ string) (*SyncResult, error) {
		writeGeminiPeerProfile(t, cfg.VaultPath, map[string]string{"oauth_creds.json": geminiPeerGrant("concurrent", "family", time.Now().Add(5*time.Hour))})
		if err := queuePublishedProfile(ctx, "gemini", "work", "refresh", cfg); err != nil {
			return nil, err
		}
		nextGeneration = automaticStateForTest(t, cfg).Queue.Entries[0].Generation
		return &SyncResult{Success: true, Operation: &SyncOperation{Provider: "gemini", Profile: "work", Machine: machine, Direction: SyncPush}}, nil
	}
	if err := DrainAutoSyncQueue(context.Background(), cfg); err == nil {
		t.Fatal("changed source was attributed to the old completed transfer")
	}
	state := automaticStateForTest(t, cfg)
	if len(state.Queue.Entries) != 1 || nextGeneration == first.Generation || state.Queue.Entries[0].Generation != nextGeneration || state.Queue.Entries[0].Attempts != 0 || len(state.Queue.Completed) != 0 {
		t.Fatal("completion removed or overwrote the newer pending publication")
	}
}

func TestAutomaticSyncRechecksDisableAndDestinationBeforePayload(t *testing.T) {
	for _, change := range []string{"disable", "destination", "policy"} {
		t.Run(change, func(t *testing.T) {
			cfg, machine := newAutomaticSyncFixture(t)
			remote := capturePeerProfile(t, writeGeminiPeerProfile(t, cfg.RemoteVaultPath, map[string]string{"oauth_creds.json": geminiPeerGrant("old", "family", time.Now().Add(time.Hour))}))
			if err := TriggerSyncIfEnabledWithConfig("gemini", "work", cfg); err != nil {
				t.Fatal(err)
			}
			changed := false
			cfg.attempt = automaticPeerAttempt(t, cfg, func(message *peerMessage) error {
				if changed || message.Kind != "snapshot" {
					return nil
				}
				changed = true
				if change == "policy" {
					policy := config.DefaultConfig()
					policy.SyncPolicy.Providers = map[string]string{"gemini": "host-local"}
					return policy.Save()
				}
				return UpdateSyncState(context.Background(), cfg.StatePath, func(state *SyncState) error {
					if change == "disable" {
						state.Pool.AutoSync = false
					} else {
						state.Pool.Machines[machine.ID].RemotePath = filepath.Join(t.TempDir(), "new-peer-root")
					}
					return nil
				})
			})
			if err := DrainAutoSyncQueue(context.Background(), cfg); err == nil || !changed || remote.Check() != nil {
				t.Fatalf("changed dispatch was allowed to publish: changed=%v err=%v", changed, err)
			}
			state := automaticStateForTest(t, cfg)
			if len(state.Queue.Entries) != 1 || state.Queue.Entries[0].LastError == "" || len(state.Queue.Completed) != 0 {
				t.Fatal("blocked work was erased or marked completed")
			}
			if change == "disable" && state.Pool.AutoSync {
				t.Fatal("worker re-enabled automatic sync after the user disabled it")
			}
		})
	}
}

func TestAutomaticSyncRejectsCrossAccountPeerAndRetainsOldPendingWork(t *testing.T) {
	cfg, _ := newAutomaticSyncFixture(t)
	remote := capturePeerProfile(t, writeGeminiPeerProfile(t, cfg.RemoteVaultPath, map[string]string{"oauth_creds.json": geminiPeerGrant("foreign", "other-family", time.Now().Add(time.Hour))}))
	if err := TriggerSyncIfEnabledWithConfig("gemini", "work", cfg); err != nil {
		t.Fatal(err)
	}
	if err := UpdateSyncState(context.Background(), cfg.StatePath, func(state *SyncState) error {
		state.Queue.Entries[0].AddedAt = time.Now().Add(-7 * 24 * time.Hour)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	cfg.attempt = automaticPeerAttempt(t, cfg, nil)
	if err := DrainAutoSyncQueue(context.Background(), cfg); err == nil {
		t.Fatal("automatic sync bypassed the guarded account continuity check")
	}
	state := automaticStateForTest(t, cfg)
	if remote.Check() != nil || len(state.Queue.Entries) != 1 || state.Queue.Entries[0].Attempts != 1 || state.Queue.Entries[0].LastError == "" || len(state.History.Entries) != 1 || state.History.Entries[0].Success {
		t.Fatal("failed guarded transfer lost old work or reported success")
	}
	if err := DrainAutoSyncQueue(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if len(automaticStateForTest(t, cfg).History.Entries) != 1 {
		t.Fatal("automatic retry ignored persisted backoff")
	}
}

func TestAutomaticSyncNeverUsesLegacyCredentialTransfer(t *testing.T) {
	for _, provider := range []string{"cursor", "opencode", "agy", "grok"} {
		t.Run(provider, func(t *testing.T) {
			cfg, _ := newAutomaticSyncFixture(t)
			path := filepath.Join(cfg.VaultPath, provider, "work")
			if err := os.MkdirAll(path, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(path, "auth.json"), []byte(`{"secret":"must-stay-local"}`), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(path, "meta.json"), []byte(`{"description":"operator label","secret":"must-be-removed"}`), 0600); err != nil {
				t.Fatal(err)
			}
			if err := TriggerSyncIfEnabledWithConfig(provider, "work", cfg); err == nil || len(automaticStateForTest(t, cfg).Queue.Entries) != 0 {
				t.Fatal("invalid or unsupported automatic credential replication was queued")
			}
			policy := config.DefaultConfig()
			policy.SyncPolicy.Providers = map[string]string{provider: "host-local"}
			if err := policy.Save(); err != nil {
				t.Fatal(err)
			}
			if err := TriggerSyncIfEnabledWithConfig(provider, "work", cfg); err != nil {
				t.Fatal(err)
			}
			cfg.attempt = automaticPeerAttempt(t, cfg, nil)
			if err := DrainAutoSyncQueue(context.Background(), cfg); err != nil {
				t.Fatal(err)
			}
			remote := filepath.Join(cfg.RemoteVaultPath, provider, "work")
			metadata, err := os.ReadFile(filepath.Join(remote, "meta.json"))
			if err != nil || strings.Contains(string(metadata), "secret") || !strings.Contains(string(metadata), "operator label") {
				t.Fatalf("host-local metadata was not sanitized: %v", err)
			}
			if _, err := os.Stat(filepath.Join(remote, "auth.json")); !os.IsNotExist(err) {
				t.Fatal("host-local automatic sync transferred credential payload")
			}
		})
	}
}

func TestAutomaticCursorSyncReconcilesRestartAndPreservesMatchingSelection(t *testing.T) {
	for _, credential := range []string{`{"apiKey":"selected-key","accessToken":"old-cache"}`, `{"accessToken":"selected-session","refreshToken":"session-alias"}`} {
		t.Run(fmt.Sprintf("key=%t", strings.Contains(credential, "apiKey")), func(t *testing.T) {
			cfg, _ := newAutomaticSyncFixture(t)
			sourcePath := writeCursorPeerProfile(t, cfg.VaultPath, map[string]string{
				"auth.json": credential, "meta.json": `{"description":"queued Cursor account"}`,
				"nested/state.json": `{"retained":"complete"}`,
			})
			source := capturePeerProfile(t, sourcePath)
			// Startup reconciliation must discover saved Cursor snapshots even
			// when their publisher exited before it could queue delivery.
			if err := reconcileAutomaticProfiles(context.Background(), cfg); err != nil {
				t.Fatal(err)
			}
			cursorJobs := 0
			for _, entry := range automaticStateForTest(t, cfg).Queue.Entries {
				if entry.Provider == "cursor" && entry.Profile == "work" && entry.Generation != "" && entry.VaultPath == cfg.VaultPath {
					cursorJobs++
				}
			}
			if cursorJobs != 1 {
				t.Fatal("daemon reconciliation did not durably queue the selected Cursor snapshot")
			}
			cfg.attempt = automaticPeerAttempt(t, cfg, nil)
			if err := DrainAutoSyncQueue(context.Background(), cfg); err != nil {
				t.Fatal(err)
			}
			remote := capturePeerProfile(t, filepath.Join(cfg.RemoteVaultPath, "cursor", "work"))
			if source.Check() != nil || remote.Digest() != source.Digest() {
				t.Fatal("automatic Cursor delivery omitted captured files or changed its source")
			}
			state := automaticStateForTest(t, cfg)
			// The fixture also contains one independent Gemini publication.
			if len(state.Queue.Entries) != 0 || len(state.Queue.Completed) != 2 || len(state.History.Entries) != 2 {
				t.Fatal("automatic Cursor delivery was not durably acknowledged")
			}
			if err := reconcileAutomaticProfiles(context.Background(), cfg); err != nil || len(automaticStateForTest(t, cfg).Queue.Entries) != 0 {
				t.Fatalf("restart requeued an already completed Cursor generation: %v", err)
			}
			writeCursorPeerProfile(t, cfg.VaultPath, map[string]string{"meta.json": `{"description":"new local preference","expires_at":9999999999}`})
			if strings.Contains(credential, "apiKey") {
				writeCursorPeerProfile(t, cfg.VaultPath, map[string]string{"auth.json": `{"apiKey":"selected-key","accessToken":"new-cache","expiresAt":9999999999}`})
			}
			if err := reconcileAutomaticProfiles(context.Background(), cfg); err != nil {
				t.Fatal(err)
			}
			pending := automaticStateForTest(t, cfg).Queue.Entries
			if len(pending) != 1 || pending[0].Provider != "cursor" {
				t.Fatal("a changed Cursor snapshot was hidden by prior completion")
			}
			updated := capturePeerProfile(t, sourcePath)
			if err := DrainAutoSyncQueue(context.Background(), cfg); err != nil {
				t.Fatal(err)
			}
			state = automaticStateForTest(t, cfg)
			if remote.Check() != nil || updated.Check() != nil || len(state.Queue.Entries) != 0 || len(state.Queue.Completed) != 2 || len(state.History.Entries) != 3 {
				t.Fatal("matching selection either overwrote independent state or failed durable acknowledgement")
			}
			last := state.History.Entries[len(state.History.Entries)-1]
			if !last.Success || last.Provider != "cursor" || last.Action != string(SyncSkip) {
				t.Fatal("matching selected credential was not recorded as a successful no-op")
			}
		})
	}
}

func TestAutomaticCursorSyncRetainsIndependentDestinationAndPendingWork(t *testing.T) {
	for _, tc := range []struct{ name, local, remote string }{
		{"keys sharing cached session", `{"apiKey":"local-private-key","accessToken":"same-cache"}`, `{"apiKey":"remote-private-key","accessToken":"same-cache"}`},
		{"sessions sharing alias", `{"accessToken":"local-private-session","refreshToken":"same-alias"}`, `{"accessToken":"remote-private-session","refreshToken":"same-alias"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _ := newAutomaticSyncFixture(t)
			source := capturePeerProfile(t, writeCursorPeerProfile(t, cfg.VaultPath, map[string]string{"auth.json": tc.local}))
			destination := capturePeerProfile(t, writeCursorPeerProfile(t, cfg.RemoteVaultPath, map[string]string{"auth.json": tc.remote}))
			if err := TriggerSyncIfEnabledWithConfig("cursor", "work", cfg); err != nil {
				t.Fatal(err)
			}
			cfg.attempt = automaticPeerAttempt(t, cfg, nil)
			if err := DrainAutoSyncQueue(context.Background(), cfg); err == nil || strings.Contains(err.Error(), "private-") {
				t.Fatal("independent Cursor selection was not rejected confidentially")
			}
			state := automaticStateForTest(t, cfg)
			if source.Check() != nil || destination.Check() != nil || len(state.Queue.Entries) != 1 || state.Queue.Entries[0].Attempts != 1 || state.Queue.Entries[0].LastError == "" || len(state.Queue.Completed) != 0 || len(state.History.Entries) != 1 || state.History.Entries[0].Success {
				t.Fatal("rejected Cursor account conflict altered a profile or lost pending work")
			}
		})
	}
}

func TestAutomaticCodexSyncKeepsHostLocalDefaultAndGuardsExplicitReplication(t *testing.T) {
	for _, replicate := range []bool{false, true} {
		name := "host-local default"
		if replicate {
			name = "explicit replication"
		}
		t.Run(name, func(t *testing.T) {
			cfg, _ := newAutomaticSyncFixture(t)
			base := time.Now().Add(time.Hour)
			source := capturePeerProfile(t, writeCodexPeerProfile(t, cfg.VaultPath, map[string]string{
				"auth.json": codexPeerGrant("new", "family", "workspace", base.Add(time.Hour)),
				"meta.json": `{"description":"shared operator label","secret":"must-not-enter-metadata"}`,
			}))
			remotePath := filepath.Join(cfg.RemoteVaultPath, "codex", "work")
			if replicate {
				policy := config.DefaultConfig()
				policy.SyncPolicy.Providers = map[string]string{"codex": "replicate"}
				if err := policy.Save(); err != nil {
					t.Fatal(err)
				}
				writeCodexPeerProfile(t, cfg.RemoteVaultPath, map[string]string{"auth.json": codexPeerGrant("old", "family", "workspace", base)})
			}
			if err := TriggerSyncIfEnabledWithConfig("codex", "work", cfg); err != nil {
				t.Fatal(err)
			}
			if len(automaticStateForTest(t, cfg).Queue.Entries) != 1 {
				t.Fatal("selected Codex publication did not queue one durable job")
			}
			cfg.attempt = automaticPeerAttempt(t, cfg, nil)
			if err := DrainAutoSyncQueue(context.Background(), cfg); err != nil {
				t.Fatal(err)
			}
			if source.Check() != nil {
				t.Fatal("automatic transfer changed its selected source")
			}
			if replicate {
				if capturePeerProfile(t, remotePath).Digest() != source.Digest() {
					t.Fatal("automatic Codex replication did not publish its complete guarded generation")
				}
			} else {
				if _, err := os.Stat(filepath.Join(remotePath, "auth.json")); !os.IsNotExist(err) {
					t.Fatal("default automatic Codex sync transferred credential material")
				}
				metadata, err := os.ReadFile(filepath.Join(remotePath, "meta.json"))
				if err != nil || !strings.Contains(string(metadata), "shared operator label") || strings.Contains(string(metadata), "must-not-enter-metadata") {
					t.Fatalf("default automatic metadata seed was not sanitized: %v", err)
				}
			}
			state := automaticStateForTest(t, cfg)
			if len(state.Queue.Entries) != 0 || len(state.Queue.Completed) != 1 || len(state.History.Entries) != 1 || !state.History.Entries[0].Success {
				t.Fatal("automatic Codex completion was not durably acknowledged")
			}
		})
	}
}

func TestAutomaticCodexReplicationRejectsWorkspaceDrift(t *testing.T) {
	cfg, _ := newAutomaticSyncFixture(t)
	policy := config.DefaultConfig()
	policy.SyncPolicy.Providers = map[string]string{"codex": "replicate"}
	if err := policy.Save(); err != nil {
		t.Fatal(err)
	}
	base := time.Now().Add(time.Hour)
	writeCodexPeerProfile(t, cfg.VaultPath, map[string]string{"auth.json": codexPeerGrant("new", "family", "workspace", base.Add(time.Hour))})
	remote := capturePeerProfile(t, writeCodexPeerProfile(t, cfg.RemoteVaultPath, map[string]string{"auth.json": codexPeerGrant("old", "family", "other-workspace", base)}))
	if err := TriggerSyncIfEnabledWithConfig("codex", "work", cfg); err != nil {
		t.Fatal(err)
	}
	cfg.attempt = automaticPeerAttempt(t, cfg, nil)
	if err := DrainAutoSyncQueue(context.Background(), cfg); err == nil {
		t.Fatal("automatic Codex replication overwrote a different workspace")
	}
	state := automaticStateForTest(t, cfg)
	if remote.Check() != nil || len(state.Queue.Entries) != 1 || state.Queue.Entries[0].Attempts != 1 || len(state.History.Entries) != 1 || state.History.Entries[0].Success {
		t.Fatal("rejected workspace drift lost pending work or reported success")
	}
}

func TestAutomaticSyncPolicyTransitionPromotesLogicalSeedDurably(t *testing.T) {
	for _, provider := range []string{"codex", "cursor", "grok", "agy"} {
		for _, direction := range []SyncDirection{SyncPush, SyncPull} {
			t.Run(provider+"/"+string(direction), func(t *testing.T) {
				cfg, _ := newAutomaticSyncFixture(t)
				policy := config.DefaultConfig()
				policy.SyncPolicy.Providers = map[string]string{provider: "host-local"}
				if err := policy.Save(); err != nil {
					t.Fatal(err)
				}
				sourceVault, destinationVault := cfg.VaultPath, cfg.RemoteVaultPath
				if direction == SyncPull {
					sourceVault, destinationVault = cfg.RemoteVaultPath, cfg.VaultPath
				}
				writeGuardedLoginFixture(t, sourceVault, provider, "selected-source")
				if direction == SyncPull {
					result, err := runGuardedProviderSync(t, provider, cfg.VaultPath, cfg.RemoteVaultPath, ModeHostLocal, nil, nil)
					if err != nil || result == nil || !result.Success || result.Operation.Direction != SyncPull {
						t.Fatalf("initial host-local pull did not create a logical seed: %v", err)
					}
				}
				cfg.attempt = automaticPeerAttempt(t, cfg, nil)
				if err := TriggerSyncIfEnabledWithConfig(provider, "work", cfg); err != nil {
					t.Fatal(err)
				}
				if err := DrainAutoSyncQueue(context.Background(), cfg); err != nil {
					t.Fatal(err)
				}
				initial := automaticStateForTest(t, cfg)
				if len(initial.Queue.Entries) != 0 || len(initial.Queue.Completed) != 1 {
					t.Fatal("host-local work was not durably completed before policy change")
				}
				var previousWork string
				for _, digest := range initial.Queue.Completed {
					previousWork = digest
				}
				localBefore := capturePeerProfile(t, filepath.Join(cfg.VaultPath, provider, "work"))
				seed := capturePeerProfile(t, filepath.Join(destinationVault, provider, "work"))
				if logical, err := isLogicalProfileSeed(seed, ProfileRef{Provider: provider, Profile: "work"}); err != nil || !logical {
					t.Fatalf("policy transition did not start from a logical seed: %v", err)
				}
				policy.SyncPolicy.Providers = map[string]string{provider: "replicate"}
				if err := policy.Save(); err != nil {
					t.Fatal(err)
				}
				if err := TriggerSyncIfEnabledWithConfig(provider, "work", cfg); err != nil {
					t.Fatal(err)
				}
				queued := automaticStateForTest(t, cfg).Queue.Entries
				if len(queued) != 1 || queued[0].SourceDigest == previousWork || localBefore.Check() != nil {
					t.Fatal("policy change did not queue new work for unchanged local contents")
				}
				err := DrainAutoSyncQueue(context.Background(), cfg)
				if direction == SyncPush && err != nil {
					t.Fatal(err)
				}
				if direction == SyncPull {
					// A successful pull changes the initiating saved generation.
					// Preserve the queue's existing post-publication guard, then
					// durably acknowledge the newly published generation next.
					pending := automaticStateForTest(t, cfg).Queue.Entries
					if err == nil || !strings.Contains(err.Error(), "newer work remains pending") || len(pending) != 1 || pending[0].Generation != queued[0].Generation {
						t.Fatalf("pull did not preserve changed-generation work: %v", err)
					}
					if err := TriggerSyncIfEnabledWithConfig(provider, "work", cfg); err != nil {
						t.Fatal(err)
					}
					renewed := automaticStateForTest(t, cfg).Queue.Entries
					if len(renewed) != 1 || renewed[0].Generation == queued[0].Generation {
						t.Fatal("published login did not replace pending seed-generation work")
					}
					if err := DrainAutoSyncQueue(context.Background(), cfg); err != nil {
						t.Fatal(err)
					}
				}
				file := "auth.json"
				if provider == "agy" {
					file = "antigravity-oauth-token"
				}
				want, readErr := os.ReadFile(filepath.Join(sourceVault, provider, "work", file))
				got, gotErr := os.ReadFile(filepath.Join(destinationVault, provider, "work", file))
				if readErr != nil || gotErr != nil || !bytes.Equal(want, got) {
					t.Fatal("policy transition did not publish the selected credential generation")
				}
				completed := automaticStateForTest(t, cfg)
				if len(completed.Queue.Entries) != 0 || len(completed.Queue.Completed) != 1 {
					t.Fatal("policy transition did not converge to durable completion")
				}
			})
		}
	}
}

func TestAutomaticSyncBindsClaimToSourceBeforePeerOpen(t *testing.T) {
	cfg, _ := newAutomaticSyncFixture(t)
	remote := capturePeerProfile(t, writeGeminiPeerProfile(t, cfg.RemoteVaultPath, map[string]string{"oauth_creds.json": geminiPeerGrant("old", "family", time.Now().Add(time.Hour))}))
	if err := TriggerSyncIfEnabledWithConfig("gemini", "work", cfg); err != nil {
		t.Fatal(err)
	}
	opened := false
	cfg.attempt = func(ctx context.Context, entry QueueEntry, machine *Machine, policy *PolicyResolver, permission func(context.Context) error, source string) (*SyncResult, error) {
		// An unmanaged replacement does not enqueue a new job. The old claim
		// must still refuse to send this newly saved account during setup.
		writeGeminiPeerProfile(t, cfg.VaultPath, map[string]string{"oauth_creds.json": geminiPeerGrant("replacement", "different-family", time.Now().Add(3*time.Hour))})
		syncer := &Syncer{vaultPath: entry.VaultPath, remoteVaultPath: cfg.RemoteVaultPath, policy: policy,
			beforeTransfer: permission, expectedLocalDigest: source,
			peerDial: peerProcessDial(t, func(*peerMessage) error { opened = true; return nil }, nil)}
		return syncer.syncProfileOperation(ctx, nil, machine, ProfileRef{Provider: entry.Provider, Profile: entry.Profile})
	}
	if err := DrainAutoSyncQueue(context.Background(), cfg); err == nil || opened || remote.Check() != nil {
		t.Fatalf("changed source reached the peer: opened=%v, err=%v", opened, err)
	}
	state := automaticStateForTest(t, cfg)
	if len(state.Queue.Entries) != 1 || state.Queue.Entries[0].LastError == "" || len(state.Queue.Completed) != 0 {
		t.Fatal("changed source was acknowledged as the captured queued generation")
	}
}

func TestManualQueueDrainUsesScopedWorkWithAutoSyncDisabled(t *testing.T) {
	cfg, _ := newAutomaticSyncFixture(t)
	if err := TriggerSyncIfEnabledWithConfig("gemini", "work", cfg); err != nil {
		t.Fatal(err)
	}
	if err := UpdateSyncState(context.Background(), cfg.StatePath, func(state *SyncState) error {
		state.Pool.Enabled, state.Pool.AutoSync = false, false
		state.Queue.Entries[0].LastAttempt = time.Now()
		state.Queue.Entries[0].Attempts = 4
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	cfg.attempt = automaticPeerAttempt(t, cfg, nil)
	if err := DrainAutoSyncQueue(context.Background(), cfg); err != nil || len(automaticStateForTest(t, cfg).Queue.Entries) != 1 {
		t.Fatalf("automatic worker ignored disabled state: %v", err)
	}
	completed, err := DrainSyncQueue(context.Background(), cfg)
	if err != nil || completed != 1 {
		t.Fatalf("explicit manual drain did not process scoped pending work: completed=%d err=%v", completed, err)
	}
	state := automaticStateForTest(t, cfg)
	if len(state.Queue.Entries) != 0 || state.Pool.Enabled || state.Pool.AutoSync {
		t.Fatal("manual completion resurrected work or enabled automatic dispatch")
	}
}

func TestAutomaticSyncWorkerJoinsCanceledAttemptAndKeepsPendingWork(t *testing.T) {
	cfg, _ := newAutomaticSyncFixture(t)
	cfg.PollInterval = time.Millisecond
	started := make(chan struct{})
	finished := make(chan struct{})
	cfg.attempt = func(ctx context.Context, _ QueueEntry, _ *Machine, _ *PolicyResolver, _ func(context.Context) error, _ string) (*SyncResult, error) {
		close(started)
		<-ctx.Done()
		close(finished)
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	workerDone := make(chan struct{})
	go func() { defer close(workerDone); done <- RunAutoSync(ctx, cfg) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-workerDone:
		case <-time.After(2 * time.Second):
			t.Error("automatic worker did not join during test cleanup")
		}
	})
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not reconcile and dispatch accepted vault contents")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("worker outlived canceled attempt")
	}
	select {
	case <-finished:
	default:
		t.Fatal("worker returned before its attempt finished")
	}
	state := automaticStateForTest(t, cfg)
	if len(state.Queue.Entries) != 1 || state.Queue.Entries[0].LastError == "" || len(state.Queue.Completed) != 0 {
		t.Fatal("shutdown dropped pending work or falsely recorded completion")
	}
}

func TestAutomaticSyncRetiresRemovedDestinationWithoutFalseCompletion(t *testing.T) {
	cfg, machine := newAutomaticSyncFixture(t)
	if err := TriggerSyncIfEnabledWithConfig("gemini", "work", cfg); err != nil {
		t.Fatal(err)
	}
	if err := UpdateSyncState(context.Background(), cfg.StatePath, func(state *SyncState) error {
		state.Queue.MaxSize = 1
		state.Queue.Entries[0].LastAttempt = time.Now()
		state.Queue.Entries[0].Attempts = 6
		delete(state.Pool.Machines, machine.ID)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	cfg.attempt = func(context.Context, QueueEntry, *Machine, *PolicyResolver, func(context.Context) error, string) (*SyncResult, error) {
		t.Fatal("removed destination was contacted")
		return nil, nil
	}
	if err := DrainAutoSyncQueue(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	state := automaticStateForTest(t, cfg)
	if len(state.Queue.Entries) != 0 || len(state.Queue.Completed) != 0 || len(state.History.Entries) != 1 || state.History.Entries[0].Success || state.History.Entries[0].Action != "cancel" {
		t.Fatal("destination removal was not recorded as cancellation")
	}
	replacement := NewMachine("replacement", "localhost")
	if err := UpdateSyncState(context.Background(), cfg.StatePath, func(state *SyncState) error {
		state.Pool.Machines[replacement.ID] = replacement
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := TriggerSyncIfEnabledWithConfig("gemini", "work", cfg); err != nil {
		t.Fatalf("retired destination permanently exhausted queue capacity: %v", err)
	}
}

func TestAutomaticSyncPreservesUnscopedLegacyJobsForManualResolution(t *testing.T) {
	cfg, machine := newAutomaticSyncFixture(t)
	if err := UpdateSyncState(context.Background(), cfg.StatePath, func(state *SyncState) error {
		state.AddToQueue("gemini", "work", machine.ID, "legacy offline retry")
		state.Queue.Entries[0].LastAttempt = time.Time{}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	opened := false
	cfg.attempt = func(context.Context, QueueEntry, *Machine, *PolicyResolver, func(context.Context) error, string) (*SyncResult, error) {
		opened = true
		return nil, errors.New("unscoped legacy job reached transfer")
	}
	if err := DrainAutoSyncQueue(context.Background(), cfg); err == nil || opened {
		t.Fatalf("legacy work was assigned a vault automatically: opened=%v err=%v", opened, err)
	}
	state := automaticStateForTest(t, cfg)
	if len(state.Queue.Entries) != 1 || state.Queue.Entries[0].VaultPath != "" || !strings.Contains(state.Queue.Entries[0].LastError, "no vault namespace") {
		t.Fatal("legacy work was erased or silently redirected")
	}
	cfg.attempt = automaticPeerAttempt(t, cfg, nil)
	if completed, err := DrainSyncQueue(context.Background(), cfg); err != nil || completed != 1 {
		t.Fatalf("explicit manual resolution failed: completed=%d err=%v", completed, err)
	}
}
