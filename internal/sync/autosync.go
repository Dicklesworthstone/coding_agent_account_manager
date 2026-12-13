package sync

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/vaulttransfer"
	"github.com/google/uuid"
)

// Default configuration for auto-sync.
const (
	// DefaultThrottleInterval is the minimum time between syncs for the same profile.
	DefaultThrottleInterval = 30 * time.Second

	// DefaultSyncTimeout is the maximum time for a single sync operation.
	DefaultSyncTimeout = 5 * time.Minute
)

// SyncThrottler prevents sync storms by rate-limiting sync operations.
type SyncThrottler struct {
	// lastSync tracks when each profile was last synced.
	lastSync map[string]time.Time

	// minInterval is the minimum time between syncs for the same profile.
	minInterval time.Duration

	mu sync.RWMutex
}

// NewThrottler creates a new SyncThrottler with the given minimum interval.
func NewThrottler(minInterval time.Duration) *SyncThrottler {
	if minInterval <= 0 {
		minInterval = DefaultThrottleInterval
	}
	return &SyncThrottler{
		lastSync:    make(map[string]time.Time),
		minInterval: minInterval,
	}
}

// ShouldSync returns true if enough time has passed since the last sync
// for this profile.
func (t *SyncThrottler) ShouldSync(provider, profile string) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()

	key := profileKey(provider, profile)
	if last, ok := t.lastSync[key]; ok {
		if time.Since(last) < t.minInterval {
			return false // Too soon, skip
		}
	}
	return true
}

// RecordSync records that a sync was just performed for this profile.
func (t *SyncThrottler) RecordSync(provider, profile string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	key := profileKey(provider, profile)
	t.lastSync[key] = time.Now()
}

// Reset clears all throttle records.
func (t *SyncThrottler) Reset() {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.lastSync = make(map[string]time.Time)
}

// LastSyncTime returns when the profile was last synced, or zero if never.
func (t *SyncThrottler) LastSyncTime(provider, profile string) time.Time {
	t.mu.RLock()
	defer t.mu.RUnlock()

	key := profileKey(provider, profile)
	return t.lastSync[key]
}

// profileKey creates a unique key for a provider/profile combination.
func profileKey(provider, profile string) string {
	return provider + "/" + profile
}

// Global throttler instance.
var globalThrottler = NewThrottler(DefaultThrottleInterval)

// AutoSyncConfig configures auto-sync behavior.
type AutoSyncConfig struct {
	// ThrottleInterval is the minimum time between syncs for the same profile.
	ThrottleInterval time.Duration

	// SyncTimeout is the maximum time for a sync operation.
	SyncTimeout time.Duration

	// VaultPath is the local vault directory.
	VaultPath string

	// RemoteVaultPath is the remote vault directory.
	RemoteVaultPath string

	// Verbose enables verbose logging.
	Verbose bool

	// StatePath selects the sync pool and durable queue. Empty uses SyncDataDir.
	StatePath string

	// PollInterval controls how quickly the owned worker notices queued work.
	PollInterval time.Duration

	// OnError reports queue, policy and transfer failures without abandoning work.
	OnError func(error)

	// attempt permits deterministic queue tests and real helper-process peers.
	attempt   func(context.Context, QueueEntry, *Machine, *PolicyResolver, func(context.Context) error, string) (*SyncResult, error)
	manual    bool
	completed func()
}

// DefaultAutoSyncConfig returns the default auto-sync configuration.
func DefaultAutoSyncConfig() AutoSyncConfig {
	defaultSyncerConfig := DefaultSyncerConfig()
	return AutoSyncConfig{
		ThrottleInterval: DefaultThrottleInterval,
		SyncTimeout:      DefaultSyncTimeout,
		VaultPath:        defaultSyncerConfig.VaultPath,
		RemoteVaultPath:  defaultSyncerConfig.RemoteVaultPath,
		Verbose:          false,
		PollInterval:     2 * time.Second,
	}
}

// TriggerSyncIfEnabled durably queues an accepted profile publication. It does
// not open a network connection; the daemon owns subsequent attempts.
func TriggerSyncIfEnabled(provider, profile string) error {
	return TriggerSyncIfEnabledWithConfig(provider, profile, DefaultAutoSyncConfig())
}

// TriggerSyncIfEnabledWithConfig is like TriggerSyncIfEnabled but with custom config.
func TriggerSyncIfEnabledWithConfig(provider, profile string, cfg AutoSyncConfig) error {
	SetThrottleInterval(cfg.ThrottleInterval)
	return queuePublishedProfile(context.Background(), provider, profile, "backup", cfg)
}

// QueuePublishedProfile records work only after the caller has durably accepted
// a credential publication and released its publication locks. VaultPath is
// retained in each job, so a custom vault can never be replaced by the default.
// A missing or canceled caller context cannot discard an accepted publication;
// the queue operation supplies its own five-second persistence context.
func QueuePublishedProfile(ctx context.Context, vaultPath, provider, profile, trigger string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	cfg := DefaultAutoSyncConfig()
	cfg.VaultPath = vaultPath
	return queuePublishedProfile(context.WithoutCancel(ctx), provider, profile, trigger, cfg)
}

func normalizedAutoSyncConfig(cfg AutoSyncConfig) AutoSyncConfig {
	defaults := DefaultAutoSyncConfig()
	if cfg.VaultPath == "" {
		cfg.VaultPath = defaults.VaultPath
	}
	if cfg.StatePath == "" {
		cfg.StatePath = SyncDataDir()
	}
	if cfg.RemoteVaultPath == "" {
		cfg.RemoteVaultPath = defaults.RemoteVaultPath
	}
	if cfg.SyncTimeout <= 0 {
		cfg.SyncTimeout = defaults.SyncTimeout
	}
	if cfg.ThrottleInterval <= 0 {
		cfg.ThrottleInterval = defaults.ThrottleInterval
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = defaults.PollInterval
	}
	return cfg
}

func readAutomaticState(ctx context.Context, basePath string) (*SyncState, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return ReadSyncState(ctx, basePath)
}

func automaticSyncEnabled(state *SyncState) bool {
	return state != nil && state.Pool != nil && state.Pool.Enabled && state.Pool.AutoSync
}

func queueDrainEnabled(state *SyncState, cfg AutoSyncConfig) bool {
	return state != nil && state.Pool != nil && (cfg.manual || automaticSyncEnabled(state))
}

func automaticPolicy() (*PolicyResolver, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, fmt.Errorf("read automatic sync policy: %w", err)
	}
	policy := NewPolicyResolver(cfg.SyncPolicy.Providers, cfg.SyncPolicy.Profiles)
	if len(policy.InvalidEntries()) != 0 {
		return nil, errors.New("automatic sync policy contains an invalid mode")
	}
	return policy, nil
}

func checkAutomaticPolicy(policy *PolicyResolver, provider, profile string) error {
	if err := vaulttransfer.ValidateProfileRef(provider, profile); err != nil {
		return err
	}
	if policy.ModeFor(provider, profile) != ModeHostLocal && !guardedCredentialProvider(provider) {
		return fmt.Errorf("automatic credential transfer is unavailable for %s; configure host-local sync or use explicit manual sync", provider)
	}
	return nil
}

// captureAutomaticProfile uses the same complete snapshots and source checks
// as the guarded peer. No state lease is held while waiting for vault access.
func captureAutomaticProfile(ctx context.Context, vaultPath, provider, profile string, policy *PolicyResolver) (string, string, error) {
	if err := checkAutomaticPolicy(policy, provider, profile); err != nil {
		return "", "", err
	}
	if _, err := vaulttransfer.ProfilePath(vaultPath, provider, profile); err != nil {
		return "", "", err
	}
	canonical, err := filepath.EvalSymlinks(vaultPath)
	if err != nil {
		return "", "", err
	}
	canonical, err = filepath.Abs(canonical)
	if err != nil {
		return "", "", err
	}
	var digest string
	err = authfile.NewVault(canonical).WithMutationLockContext(ctx, func() error {
		path, err := vaulttransfer.ProfilePath(canonical, provider, profile)
		if err != nil {
			return err
		}
		snapshot, err := vaulttransfer.Capture(path)
		if err != nil {
			return err
		}
		if !snapshot.Exists() {
			return errors.New("published sync profile is absent")
		}
		if _, err := snapshotForPeer(snapshot, ProfileRef{Provider: provider, Profile: profile}, policy.ModeFor(provider, profile) == ModeHostLocal); err != nil {
			return err
		}
		digest = snapshot.Digest()
		return nil
	})
	return canonical, digest, err
}

// The work digest includes transfer policy and destination configuration.
// Changing host-local to replicate, or editing a machine's destination, must
// create work even when the saved credential bytes have not changed.
func automaticWorkDigest(source string, mode SyncMode, machine *Machine, remoteVault string) string {
	data, _ := json.Marshal([]any{source, mode, machine.Address, machine.Port, machine.SSHUser, machine.SSHKeyPath, machine.RemotePath, remoteVault})
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

func queuePublishedProfile(ctx context.Context, provider, profile, trigger string, cfg AutoSyncConfig) error {
	cfg = normalizedAutoSyncConfig(cfg)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	state, err := readAutomaticState(ctx, cfg.StatePath)
	if err != nil || !automaticSyncEnabled(state) || len(state.Pool.Machines) == 0 {
		return err
	}
	policy, err := automaticPolicy()
	if err != nil {
		return err
	}
	vaultPath, source, err := captureAutomaticProfile(ctx, cfg.VaultPath, provider, profile, policy)
	if err != nil {
		return err
	}
	return UpdateSyncState(ctx, cfg.StatePath, func(current *SyncState) error {
		if !automaticSyncEnabled(current) {
			return nil
		}
		for _, machine := range current.Pool.ListMachines() {
			entry := QueueEntry{VaultPath: vaultPath, Provider: provider, Profile: profile, Machine: machine.ID, Trigger: trigger}
			entry.SourceDigest = automaticWorkDigest(source, policy.ModeFor(provider, profile), machine, cfg.RemoteVaultPath)
			position := queuedEntryIndex(current, entry.Key())
			if position >= 0 && current.Queue.Entries[position].SourceDigest == entry.SourceDigest {
				continue
			}
			if position < 0 && current.Queue.Completed[entry.Key()] == entry.SourceDigest {
				continue
			}
			entry.Generation = uuid.NewString()
			entry.AddedAt = time.Now()
			if position >= 0 {
				current.Queue.Entries[position] = entry
			} else {
				if current.Queue.MaxSize > 0 && len(current.Queue.Entries) >= current.Queue.MaxSize {
					return errors.New("automatic sync queue is full; pending work was preserved")
				}
				current.Queue.Entries = append(current.Queue.Entries, entry)
			}
		}
		return nil
	})
}

func queuedEntryIndex(state *SyncState, key string) int {
	for i := range state.Queue.Entries {
		if state.Queue.Entries[i].Key() == key {
			return i
		}
	}
	return -1
}

// logSyncResults logs the results of sync operations.
func logSyncResults(results []*SyncResult, verbose bool) {
	if !verbose {
		return
	}

	stats := AggregateResults(results)
	log.Printf("Sync complete: %d pushed, %d pulled, %d skipped, %d failed",
		stats.Pushed, stats.Pulled, stats.Skipped, stats.Failed)
}

// logSyncError logs a sync error.
func logSyncError(operation string, err error, verbose bool) {
	if !verbose {
		return
	}
	log.Printf("Sync error (%s): %v", operation, err)
}

// getFailedMachines extracts machine IDs that had failures.
func getFailedMachines(results []*SyncResult) []string {
	var failed []string
	seen := make(map[string]bool)

	for _, r := range results {
		if !r.Success && r.Operation != nil && r.Operation.Machine != nil {
			machineID := r.Operation.Machine.ID
			if !seen[machineID] {
				seen[machineID] = true
				failed = append(failed, machineID)
			}
		}
	}

	return failed
}

// getErrorForMachine gets the error message for a specific machine from results.
func getErrorForMachine(results []*SyncResult, machineID string) string {
	for _, r := range results {
		if !r.Success && r.Operation != nil && r.Operation.Machine != nil {
			if r.Operation.Machine.ID == machineID && r.Error != nil {
				return r.Error.Error()
			}
		}
	}
	return "unknown error"
}

// queueFailedSync adds a failed sync to the queue for retry.
func queueFailedSync(state *SyncState, provider, profile, errorMsg string) {
	if state.Pool == nil {
		return
	}

	for _, m := range state.Pool.Machines {
		state.AddToQueue(provider, profile, m.ID, errorMsg)
	}

	if err := state.Save(); err != nil {
		// Log but don't fail
		logSyncError("save state", err, true)
	}
}

// ProcessQueueIfNeeded runs one bounded drain in the caller's lifetime.
func ProcessQueueIfNeeded() error {
	return ProcessQueueIfNeededWithConfig(DefaultAutoSyncConfig())
}

// ProcessQueueIfNeededWithConfig processes pending sync retries with custom config.
func ProcessQueueIfNeededWithConfig(cfg AutoSyncConfig) error {
	cfg = normalizedAutoSyncConfig(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), cfg.SyncTimeout)
	defer cancel()
	return DrainAutoSyncQueue(ctx, cfg)
}

// RunAutoSync owns reconciliation and retries until ctx is canceled. Callers
// that start it in a goroutine must join that goroutine during shutdown.
func RunAutoSync(ctx context.Context, cfg AutoSyncConfig) error {
	cfg = normalizedAutoSyncConfig(cfg)
	ticker := time.NewTicker(cfg.PollInterval)
	defer ticker.Stop()
	var reconciled time.Time
	lastError := ""
	for {
		if ctx.Err() != nil {
			return nil
		}
		var problems []error
		if reconciled.IsZero() || time.Since(reconciled) >= cfg.ThrottleInterval {
			problems = append(problems, reconcileAutomaticProfiles(ctx, cfg))
			reconciled = time.Now()
		}
		problems = append(problems, DrainAutoSyncQueue(ctx, cfg))
		if ctx.Err() != nil {
			return nil
		}
		if err := errors.Join(problems...); err != nil {
			if err.Error() != lastError {
				if cfg.OnError != nil {
					cfg.OnError(err)
				} else {
					log.Printf("Automatic sync: %v", err)
				}
				lastError = err.Error()
			}
		} else {
			lastError = ""
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// Reconciliation repairs the crash window between publication and enqueue and
// also discovers accepted profiles written through other local entry points.
// Completed work digests make repeated scans and daemon restarts idempotent.
func reconcileAutomaticProfiles(ctx context.Context, cfg AutoSyncConfig) error {
	state, err := readAutomaticState(ctx, cfg.StatePath)
	if err != nil || !automaticSyncEnabled(state) || len(state.Pool.Machines) == 0 {
		return err
	}
	profiles, err := (&Syncer{vaultPath: cfg.VaultPath}).listLocalProfiles()
	if err != nil {
		return err
	}
	var problems []error
	for _, ref := range filterProfiles(profiles, "", "") {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := queuePublishedProfile(ctx, ref.Provider, ref.Profile, "reconcile", cfg); err != nil {
			problems = append(problems, fmt.Errorf("queue %s/%s: %w", ref.Provider, ref.Profile, err))
		}
	}
	return errors.Join(problems...)
}

func automaticRetryDelay(entry QueueEntry, interval time.Duration) time.Duration {
	delay := interval
	for attempt := 1; attempt < entry.Attempts && attempt < 6; attempt++ {
		delay *= 2
	}
	if delay > 15*time.Minute {
		return 15 * time.Minute
	}
	return delay
}

// DrainSyncQueue explicitly retries pending work even while automatic sync is
// disabled. It retains guarded transfer policy and each job's vault namespace.
// The count includes only generations durably acknowledged by this invocation.
func DrainSyncQueue(ctx context.Context, cfg AutoSyncConfig) (int, error) {
	completed := 0
	cfg.manual = true
	cfg.completed = func() { completed++ }
	err := DrainAutoSyncQueue(ctx, cfg)
	return completed, err
}

// DrainAutoSyncQueue processes a bounded batch under a separate drain lease.
// State transactions remain short: neither SSH nor vault capture holds the
// state lease, so publication, disabling sync and editing machines stay live.
func DrainAutoSyncQueue(ctx context.Context, cfg AutoSyncConfig) error {
	cfg = normalizedAutoSyncConfig(cfg)
	leaseCtx, stopWaiting := context.WithTimeout(ctx, 50*time.Millisecond)
	release, err := authfile.AcquireDirectoryMutationLock(leaseCtx, filepath.Join(cfg.StatePath, ".drain"))
	stopWaiting()
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			if cfg.manual {
				return errors.New("another sync worker owns the queue; retry after its current attempt")
			}
			return nil // Another joined worker or manual drain owns the queue.
		}
		return err
	}
	defer release()
	state, err := readAutomaticState(ctx, cfg.StatePath)
	if err != nil || !queueDrainEnabled(state, cfg) {
		return err
	}
	entries := append([]QueueEntry(nil), state.Queue.Entries...)
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].LastAttempt.Before(entries[j].LastAttempt) })
	var problems []error
	attempted := 0
	for _, observed := range entries {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(problems, err)...)
		}
		if !cfg.manual && state.Pool.GetMachine(observed.Machine) != nil && !observed.LastAttempt.IsZero() && time.Since(observed.LastAttempt) < automaticRetryDelay(observed, cfg.ThrottleInterval) {
			continue
		}
		if !cfg.manual && attempted >= 16 {
			break
		}
		err := drainAutomaticEntry(ctx, cfg, observed)
		attempted++
		if err != nil {
			problems = append(problems, fmt.Errorf("sync %s/%s: %w", observed.Provider, observed.Profile, err))
		}
	}
	return errors.Join(problems...)
}

func drainAutomaticEntry(ctx context.Context, cfg AutoSyncConfig, observed QueueEntry) error {
	current, err := readAutomaticState(ctx, cfg.StatePath)
	if err != nil || !queueDrainEnabled(current, cfg) {
		return err
	}
	position := queuedEntryIndex(current, observed.Key())
	if position < 0 || current.Queue.Entries[position].Generation != observed.Generation {
		return nil
	}
	preserveFailure := func(cause error) error {
		persistErr := UpdateSyncState(ctx, cfg.StatePath, func(latest *SyncState) error {
			position := queuedEntryIndex(latest, observed.Key())
			if position < 0 || latest.Queue.Entries[position].Generation != observed.Generation {
				return nil
			}
			latest.Queue.Entries[position].Attempts++
			latest.Queue.Entries[position].LastAttempt = time.Now()
			latest.Queue.Entries[position].LastError = cause.Error()
			latest.AddToHistory(HistoryEntry{Timestamp: time.Now(), Trigger: observed.Trigger, Provider: observed.Provider,
				Profile: observed.Profile, Machine: observed.Machine, Action: string(SyncSkip), Error: cause.Error()})
			return nil
		})
		return errors.Join(cause, persistErr)
	}
	machine := current.Pool.GetMachine(observed.Machine)
	if machine == nil {
		// Removing a destination explicitly cancels its outstanding work. Do
		// not let orphaned jobs permanently consume capacity for other peers.
		return UpdateSyncState(ctx, cfg.StatePath, func(latest *SyncState) error {
			position := queuedEntryIndex(latest, observed.Key())
			if position < 0 || latest.Queue.Entries[position].Generation != observed.Generation || latest.Pool.GetMachine(observed.Machine) != nil {
				return nil
			}
			latest.Queue.Entries = append(latest.Queue.Entries[:position], latest.Queue.Entries[position+1:]...)
			latest.AddToHistory(HistoryEntry{Timestamp: time.Now(), Trigger: observed.Trigger, Provider: observed.Provider,
				Profile: observed.Profile, Machine: observed.Machine, Action: "cancel", Error: "destination machine was removed"})
			return nil
		})
	}
	machineCopy := *machine
	machine = &machineCopy
	policy, err := automaticPolicy()
	if err != nil {
		return preserveFailure(err)
	}
	vaultPath := observed.VaultPath
	if vaultPath == "" {
		if !cfg.manual {
			return preserveFailure(errors.New("legacy retry has no vault namespace; use caam sync queue --process to select the current vault explicitly"))
		}
		vaultPath = cfg.VaultPath
	}
	vaultPath, source, err := captureAutomaticProfile(ctx, vaultPath, observed.Provider, observed.Profile, policy)
	if err != nil {
		return preserveFailure(err)
	}
	mode := policy.ModeFor(observed.Provider, observed.Profile)
	workDigest := automaticWorkDigest(source, mode, machine, cfg.RemoteVaultPath)
	claimed := false
	err = UpdateSyncState(ctx, cfg.StatePath, func(latest *SyncState) error {
		if !queueDrainEnabled(latest, cfg) {
			return nil
		}
		position := queuedEntryIndex(latest, observed.Key())
		liveMachine := latest.Pool.GetMachine(observed.Machine)
		if position < 0 || latest.Queue.Entries[position].Generation != observed.Generation || liveMachine == nil ||
			automaticWorkDigest("", mode, liveMachine, cfg.RemoteVaultPath) != automaticWorkDigest("", mode, machine, cfg.RemoteVaultPath) {
			return nil
		}
		entry := latest.Queue.Entries[position]
		if entry.SourceDigest != workDigest {
			entry.SourceDigest = workDigest
			entry.Generation = uuid.NewString()
			entry.Attempts = 0
		}
		entry.Attempts++
		entry.LastAttempt = time.Now()
		latest.Queue.Entries[position] = entry
		observed = entry
		claimed = true
		return nil
	})
	if err != nil || !claimed {
		return err
	}
	permission := func(attemptCtx context.Context) error {
		freshPolicy, err := automaticPolicy()
		if err != nil {
			return err
		}
		if err := checkAutomaticPolicy(freshPolicy, observed.Provider, observed.Profile); err != nil {
			return err
		}
		if freshPolicy.ModeFor(observed.Provider, observed.Profile) != mode {
			return errors.New("automatic sync policy changed before transfer")
		}
		return UpdateSyncState(attemptCtx, cfg.StatePath, func(latest *SyncState) error {
			position := queuedEntryIndex(latest, observed.Key())
			liveMachine := latest.Pool.GetMachine(observed.Machine)
			if !queueDrainEnabled(latest, cfg) || position < 0 || latest.Queue.Entries[position].Generation != observed.Generation ||
				liveMachine == nil || automaticWorkDigest("", mode, liveMachine, cfg.RemoteVaultPath) != automaticWorkDigest("", mode, machine, cfg.RemoteVaultPath) {
				return errors.New("automatic sync was disabled or queued work changed before transfer")
			}
			return nil
		})
	}
	attemptCtx, cancel := context.WithTimeout(ctx, cfg.SyncTimeout)
	started := time.Now()
	attemptEntry := observed
	attemptEntry.VaultPath = vaultPath
	var result *SyncResult
	if err = permission(attemptCtx); err == nil {
		if cfg.attempt != nil {
			result, err = cfg.attempt(attemptCtx, attemptEntry, machine, policy, permission, source)
		} else {
			// Each attempt owns its pool. Canceling its session can never close
			// a transport concurrently borrowed by another sync operation.
			syncer := &Syncer{
				pool: NewConnectionPool(DefaultConnectOptions()), state: NewSyncState(cfg.StatePath),
				vaultPath: vaultPath, remoteVaultPath: cfg.RemoteVaultPath, policy: policy,
				beforeTransfer: permission, expectedLocalDigest: source,
			}
			result, err = syncer.SyncProfileWithMachine(attemptCtx, observed.Provider, observed.Profile, machine)
			syncer.pool.CloseAll()
		}
	}
	cancel()
	if err == nil && (result == nil || !result.Success) {
		if result != nil && result.Error != nil {
			err = result.Error
		} else {
			err = errors.New("automatic sync did not complete")
		}
	}
	succeeded := err == nil
	stable := false
	if succeeded {
		_, after, checkErr := captureAutomaticProfile(ctx, vaultPath, observed.Provider, observed.Profile, policy)
		stable = checkErr == nil && automaticWorkDigest(after, mode, machine, cfg.RemoteVaultPath) == observed.SourceDigest
		if !stable {
			err = errors.New("saved profile changed during sync; newer work remains pending")
		}
	}
	// A canceled operation still records its outcome synchronously before the
	// joined worker exits. No short-lived background goroutine owns this write.
	persistCtx, stopPersistence := context.WithTimeout(context.Background(), 5*time.Second)
	defer stopPersistence()
	acknowledged := false
	persistErr := UpdateSyncState(persistCtx, cfg.StatePath, func(latest *SyncState) error {
		position := queuedEntryIndex(latest, observed.Key())
		if position >= 0 && latest.Queue.Entries[position].Generation == observed.Generation {
			if succeeded && stable {
				if latest.Queue.Completed == nil {
					latest.Queue.Completed = make(map[string]string)
				}
				latest.Queue.Completed[observed.Key()] = observed.SourceDigest
				latest.Queue.Entries = append(latest.Queue.Entries[:position], latest.Queue.Entries[position+1:]...)
				acknowledged = true
			} else {
				latest.Queue.Entries[position].LastError = errorToString(err)
			}
		}
		if live := latest.Pool.GetMachine(observed.Machine); live != nil &&
			automaticWorkDigest("", mode, live, cfg.RemoteVaultPath) == automaticWorkDigest("", mode, machine, cfg.RemoteVaultPath) {
			if succeeded {
				live.RecordSync()
			} else {
				live.SetError(errorToString(err))
			}
		}
		action := string(SyncSkip)
		if result != nil && result.Operation != nil {
			action = result.Operation.HistoryAction()
		}
		latest.AddToHistory(HistoryEntry{Timestamp: time.Now(), Trigger: observed.Trigger, Provider: observed.Provider,
			Profile: observed.Profile, Machine: machine.Name, Action: action, Success: succeeded,
			Error: errorToString(err), Duration: time.Since(started)})
		return nil
	})
	if persistErr == nil && acknowledged && cfg.completed != nil {
		cfg.completed()
	}
	return errors.Join(err, persistErr)
}

// SetThrottleInterval updates the global throttle interval.
func SetThrottleInterval(interval time.Duration) {
	globalThrottler.mu.Lock()
	defer globalThrottler.mu.Unlock()

	if interval > 0 {
		globalThrottler.minInterval = interval
	}
}

// GetThrottleInterval returns the current global throttle interval.
func GetThrottleInterval() time.Duration {
	globalThrottler.mu.RLock()
	defer globalThrottler.mu.RUnlock()

	return globalThrottler.minInterval
}

// ResetThrottler clears all throttle records.
func ResetThrottler() {
	globalThrottler.Reset()
}

// IsSyncEnabled checks if auto-sync is currently enabled.
func IsSyncEnabled() bool {
	state, err := LoadSyncState()
	if err != nil {
		return false
	}
	return state.Pool != nil && state.Pool.Enabled && state.Pool.AutoSync
}

// HasMachinesConfigured checks if there are machines in the sync pool.
func HasMachinesConfigured() bool {
	state, err := LoadSyncState()
	if err != nil {
		return false
	}
	return state.Pool != nil && len(state.Pool.Machines) > 0
}

// GetSyncStatus returns a summary of the current sync status.
type SyncStatus struct {
	Enabled      bool
	AutoSync     bool
	MachineCount int
	QueueCount   int
	LastFullSync time.Time
}

// GetSyncStatus returns the current sync status.
func GetSyncStatus() (*SyncStatus, error) {
	state, err := LoadSyncState()
	if err != nil {
		return nil, err
	}

	status := &SyncStatus{}

	if state.Pool != nil {
		status.Enabled = state.Pool.Enabled
		status.AutoSync = state.Pool.AutoSync
		status.MachineCount = len(state.Pool.Machines)
		status.LastFullSync = state.Pool.LastFullSync
	}

	if state.Queue != nil {
		status.QueueCount = len(state.Queue.Entries)
	}

	return status, nil
}
