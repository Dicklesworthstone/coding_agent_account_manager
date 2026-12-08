package sync

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/google/uuid"
)

// SyncState manages the complete sync state including identity, pool, queue, and history.
type SyncState struct {
	// Identity is the local machine's identity.
	Identity *LocalIdentity

	// Pool is the sync pool configuration.
	Pool *SyncPool

	// Queue holds pending sync operations for retry.
	Queue *SyncQueue

	// History records recent sync operations.
	History *SyncHistory

	basePath string
	mu       sync.RWMutex
	baseline *syncStateImage
}

// SyncQueue holds pending sync operations for machines that failed.
type SyncQueue struct {
	// Entries are pending sync operations.
	Entries []QueueEntry `json:"entries"`

	// MaxSize is the maximum number of entries to keep.
	MaxSize int `json:"max_size"`

	// Completed records the last successfully delivered source digest by
	// QueueEntry.Key. It contains no credentials and survives daemon restarts.
	Completed map[string]string `json:"completed,omitempty"`
}

// QueueEntry represents a pending sync operation.
type QueueEntry struct {
	// VaultPath keeps equally named accounts in different vaults separate.
	// Empty is the legacy manual-retry namespace.
	VaultPath string `json:"vault_path,omitempty"`

	// Generation identifies the observed pending request. Completion of an
	// older request must never acknowledge a later publication of this key.
	Generation   string `json:"generation,omitempty"`
	SourceDigest string `json:"source_digest,omitempty"`
	Trigger      string `json:"trigger,omitempty"`

	// Provider is the auth provider (claude, codex, gemini).
	Provider string `json:"provider"`

	// Profile is the profile name.
	Profile string `json:"profile"`

	// Machine is the target machine ID.
	Machine string `json:"machine"`

	// AddedAt is when this entry was added.
	AddedAt time.Time `json:"added_at"`

	// Attempts is the number of retry attempts.
	Attempts int `json:"attempts"`

	// LastAttempt is when the last attempt was made.
	LastAttempt time.Time `json:"last_attempt,omitempty"`

	// LastError is the error from the last attempt.
	LastError string `json:"last_error,omitempty"`
}

// Key identifies one target without ambiguous separators or shared profile
// names across vaults. Enqueuers supply their captured canonical vault path.
func (entry QueueEntry) Key() string {
	data, _ := json.Marshal([]string{entry.VaultPath, entry.Provider, entry.Profile, entry.Machine})
	return string(data)
}

// SyncHistory records recent sync operations.
type SyncHistory struct {
	// Entries are recent sync events.
	Entries []HistoryEntry `json:"entries"`

	// MaxSize is the maximum number of entries to keep.
	MaxSize int `json:"max_size"`
}

// HistoryEntry represents a single sync event.
type HistoryEntry struct {
	// ID makes append retries idempotent after a partially completed Save.
	ID string `json:"id,omitempty"`

	// Timestamp is when this event occurred.
	Timestamp time.Time `json:"timestamp"`

	// Trigger is what initiated the sync (backup, refresh, manual, retry).
	Trigger string `json:"trigger"`

	// Provider is the auth provider.
	Provider string `json:"provider"`

	// Profile is the profile name.
	Profile string `json:"profile"`

	// Machine is the target machine name.
	Machine string `json:"machine"`

	// Action is what happened (push, pull, skip).
	Action string `json:"action"`

	// Success indicates if the operation succeeded.
	Success bool `json:"success"`

	// Error is the error message if the operation failed.
	Error string `json:"error,omitempty"`

	// Duration is how long the operation took.
	Duration time.Duration `json:"duration"`
}

// Queue and History file names.
const (
	queueFileName   = "queue.json"
	historyFileName = "history.json"
)

// Default sizes.
const (
	DefaultQueueMaxSize   = 100
	DefaultHistoryMaxSize = 1000
	syncStateLockTimeout  = 5 * time.Second
)

var (
	ErrSyncQueueFull     = errors.New("sync retry queue is full; existing pending work was preserved")
	ErrSyncStateConflict = errors.New("sync configuration changed concurrently; reload and retry")
)

type syncStateImage struct {
	Pool    *SyncPool
	Queue   *SyncQueue
	History *SyncHistory
}

// NewSyncState creates a new SyncState.
func NewSyncState(basePath string) *SyncState {
	if basePath == "" {
		basePath = SyncDataDir()
	}

	pool := NewSyncPool()
	pool.SetBasePath(basePath)

	state := &SyncState{
		Identity: nil,
		Pool:     pool,
		Queue: &SyncQueue{
			Entries:   make([]QueueEntry, 0),
			MaxSize:   DefaultQueueMaxSize,
			Completed: make(map[string]string),
		},
		History: &SyncHistory{
			Entries: make([]HistoryEntry, 0),
			MaxSize: DefaultHistoryMaxSize,
		},
		basePath: basePath,
	}
	state.baseline = state.imageLocked()
	return state
}

// BasePath returns the directory shared by this state's persistent files.
func (s *SyncState) BasePath() string {
	return s.basePath
}

// ReadSyncState returns a fresh snapshot without creating a machine identity.
// Its directory lease ends before the caller uses the returned state.
func ReadSyncState(ctx context.Context, basePath string) (*SyncState, error) {
	state := NewSyncState(basePath)
	release, err := authfile.AcquireDirectoryMutationLock(ctx, state.basePath)
	if err != nil {
		return nil, fmt.Errorf("lock sync state: %w", err)
	}
	defer release()
	loaded, err := readSyncState(state.basePath)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	state.Pool, state.Queue, state.History = loaded.Pool, loaded.Queue, loaded.History
	state.Pool.baseline = cloneSyncPool(state.Pool)
	state.baseline = cloneSyncStateImage(loaded)
	return state, nil
}

// Load loads all sync state from disk.
func (s *SyncState) Load() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), syncStateLockTimeout)
	defer cancel()
	release, err := authfile.AcquireDirectoryMutationLock(ctx, s.basePath)
	if err != nil {
		return fmt.Errorf("lock sync state: %w", err)
	}
	defer release()
	loaded, err := readSyncState(s.basePath)
	if err != nil {
		return err
	}
	identity, err := GetOrCreateLocalIdentity()
	if err != nil {
		return fmt.Errorf("load identity: %w", err)
	}
	s.Identity = identity
	s.Pool, s.Queue, s.History = loaded.Pool, loaded.Queue, loaded.History
	s.Pool.baseline = cloneSyncPool(s.Pool)
	s.baseline = cloneSyncStateImage(loaded)
	if s.Pool.LocalMachineID == "" {
		s.Pool.LocalMachineID = s.Identity.ID
	}
	return nil
}

// Save merges this instance's changes with current disk state under a short
// cross-process lease. Unchanged snapshots cannot undo another process's
// configuration, queue acknowledgements, or history. Each changed file is
// published atomically; this is not a multi-file crash transaction.
func (s *SyncState) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Pool != nil {
		s.Pool.mu.Lock()
		defer s.Pool.mu.Unlock()
	}
	base := s.baseline
	if base == nil {
		base = NewSyncState(s.basePath).baseline
	}
	s.preparePendingIDs(base, true)
	wanted := &syncStateImage{Pool: cloneSyncPoolLocked(s.Pool), Queue: cloneSyncQueue(s.Queue), History: cloneSyncHistory(s.History)}
	ctx, cancel := context.WithTimeout(context.Background(), syncStateLockTimeout)
	defer cancel()
	release, err := authfile.AcquireDirectoryMutationLock(ctx, s.basePath)
	if err != nil {
		return fmt.Errorf("lock sync state: %w", err)
	}
	defer release()
	latest, err := readSyncState(s.basePath)
	if err != nil {
		return err
	}
	merged, err := mergeSyncState(base, wanted, latest)
	if err != nil {
		return err
	}
	if err := writeSyncState(s.basePath, latest, merged); err != nil {
		return err
	}
	if s.Pool != nil {
		assignSyncPoolLocked(s.Pool, merged.Pool)
	} else {
		s.Pool = merged.Pool
		s.Pool.baseline = cloneSyncPool(s.Pool)
	}
	s.Queue, s.History = cloneSyncQueue(merged.Queue), cloneSyncHistory(merged.History)
	s.baseline = cloneSyncStateImage(merged)
	return nil
}

// UpdateSyncState reads the latest persisted state and applies one short
// transaction. It never creates a machine identity or performs network work.
// The callback must not retain the state, call Save, or nest a state lease.
func UpdateSyncState(ctx context.Context, basePath string, update func(*SyncState) error) error {
	if update == nil {
		return fmt.Errorf("sync state update is required")
	}
	state := NewSyncState(basePath)
	release, err := authfile.AcquireDirectoryMutationLock(ctx, state.basePath)
	if err != nil {
		return fmt.Errorf("lock sync state: %w", err)
	}
	defer release()
	latest, err := readSyncState(state.basePath)
	if err != nil {
		return err
	}
	state.Pool, state.Queue, state.History = latest.Pool, latest.Queue, latest.History
	state.Pool.baseline = cloneSyncPool(state.Pool)
	state.baseline = cloneSyncStateImage(latest)
	if err := update(state); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	state.preparePendingIDs(state.baseline, false)
	wanted := state.imageLocked()
	merged, err := mergeSyncState(state.baseline, wanted, state.baseline)
	if err != nil {
		return err
	}
	return writeSyncState(state.basePath, state.baseline, merged)
}

func (s *SyncState) imageLocked() *syncStateImage {
	return &syncStateImage{Pool: cloneSyncPool(s.Pool), Queue: cloneSyncQueue(s.Queue), History: cloneSyncHistory(s.History)}
}

func cloneSyncStateImage(state *syncStateImage) *syncStateImage {
	return &syncStateImage{Pool: cloneSyncPool(state.Pool), Queue: cloneSyncQueue(state.Queue), History: cloneSyncHistory(state.History)}
}

func cloneSyncQueue(queue *SyncQueue) *SyncQueue {
	if queue == nil {
		return nil
	}
	copy := &SyncQueue{
		Entries: append([]QueueEntry{}, queue.Entries...), MaxSize: queue.MaxSize,
		Completed: make(map[string]string, len(queue.Completed)),
	}
	for key, digest := range queue.Completed {
		copy.Completed[key] = digest
	}
	return copy
}

func cloneSyncHistory(history *SyncHistory) *SyncHistory {
	if history == nil {
		return nil
	}
	return &SyncHistory{Entries: append([]HistoryEntry{}, history.Entries...), MaxSize: history.MaxSize}
}

func readSyncState(basePath string) (*syncStateImage, error) {
	state := NewSyncState(basePath)
	if err := state.Pool.Load(); err != nil {
		return nil, fmt.Errorf("load pool: %w", err)
	}
	if err := state.loadQueue(); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("load queue: %w", err)
	}
	if err := state.loadHistory(); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("load history: %w", err)
	}
	return state.imageLocked(), nil
}

// Normalize only the time representation: time.Time's monotonic component
// and location pointers do not survive JSON, but are not new queue work.
func normalizedQueueEntry(entry QueueEntry) QueueEntry {
	entry.AddedAt = entry.AddedAt.Round(0).UTC()
	entry.LastAttempt = entry.LastAttempt.Round(0).UTC()
	return entry
}

func normalizedHistoryEntry(entry HistoryEntry) HistoryEntry {
	entry.Timestamp = entry.Timestamp.Round(0).UTC()
	return entry
}

func queueEntries(queue *SyncQueue) (map[string]QueueEntry, error) {
	entries := make(map[string]QueueEntry, len(queue.Entries))
	for _, entry := range queue.Entries {
		key := entry.Key()
		if _, exists := entries[key]; exists {
			return nil, fmt.Errorf("sync queue contains duplicate pending requests")
		}
		entries[key] = normalizedQueueEntry(entry)
	}
	return entries, nil
}

func (s *SyncState) preparePendingIDs(base *syncStateImage, inferChangedGeneration bool) {
	previous := make(map[string]QueueEntry)
	if base.Queue != nil {
		for _, entry := range base.Queue.Entries {
			previous[entry.Key()] = normalizedQueueEntry(entry)
		}
	}
	if s.Queue != nil {
		for i, entry := range s.Queue.Entries {
			before, existed := previous[entry.Key()]
			if entry.Generation == "" || (inferChangedGeneration && existed && entry.Generation == before.Generation && normalizedQueueEntry(entry) != before) {
				s.Queue.Entries[i].Generation = uuid.NewString()
			}
		}
	}
	seen := make(map[HistoryEntry]int)
	if base.History != nil {
		for _, entry := range base.History.Entries {
			seen[normalizedHistoryEntry(entry)]++
		}
	}
	if s.History != nil {
		for i, entry := range s.History.Entries {
			key := normalizedHistoryEntry(entry)
			if seen[key] > 0 {
				seen[key]--
			} else if entry.ID == "" {
				s.History.Entries[i].ID = uuid.NewString()
			}
		}
	}
}

func mergeSyncField[T comparable](name string, before, after T, current *T) error {
	if before == after {
		return nil
	}
	if *current != before && *current != after {
		return fmt.Errorf("%w: %s", ErrSyncStateConflict, name)
	}
	*current = after
	return nil
}

func mergeSyncState(base, wanted, latest *syncStateImage) (*syncStateImage, error) {
	pool, err := mergeSyncPool(base.Pool, wanted.Pool, latest.Pool)
	if err != nil {
		return nil, err
	}
	queue, err := mergeSyncQueue(base.Queue, wanted.Queue, latest.Queue)
	if err != nil {
		return nil, err
	}
	history, err := mergeSyncHistory(base.History, wanted.History, latest.History)
	if err != nil {
		return nil, err
	}
	return &syncStateImage{Pool: pool, Queue: queue, History: history}, nil
}

func mergeSyncQueue(base, wanted, latest *SyncQueue) (*SyncQueue, error) {
	merged := cloneSyncQueue(latest)
	if wanted == nil {
		return merged, nil
	}
	if base == nil {
		base = &SyncQueue{MaxSize: DefaultQueueMaxSize}
	}
	if wanted.MaxSize == 0 {
		wanted.MaxSize = DefaultQueueMaxSize
	}
	if wanted.MaxSize < 0 {
		return nil, fmt.Errorf("sync queue capacity must be positive")
	}
	if err := mergeSyncField("queue capacity", base.MaxSize, wanted.MaxSize, &merged.MaxSize); err != nil {
		return nil, err
	}
	before, err := queueEntries(base)
	if err != nil {
		return nil, err
	}
	after, err := queueEntries(wanted)
	if err != nil {
		return nil, err
	}
	current, err := queueEntries(latest)
	if err != nil {
		return nil, err
	}
	for key, old := range before {
		next, exists := after[key]
		if exists && next == old {
			continue
		}
		observed, present := current[key]
		if !present || observed != old {
			// Another writer acknowledged or replaced the observed request.
			// Neither a stale retry nor its completion may replace that result.
			continue
		}
		if exists {
			current[key] = next
		} else {
			delete(current, key)
		}
	}
	added := false
	for _, entry := range wanted.Entries {
		key := entry.Key()
		if _, existed := before[key]; existed {
			continue
		}
		if _, present := current[key]; !present {
			current[key] = normalizedQueueEntry(entry)
			added = true
		}
	}
	// Preserve the on-disk order; append genuinely new keys in caller order.
	merged.Entries = make([]QueueEntry, 0, len(current))
	for _, entry := range append(append([]QueueEntry{}, latest.Entries...), wanted.Entries...) {
		if value, present := current[entry.Key()]; present {
			merged.Entries = append(merged.Entries, value)
			delete(current, entry.Key())
		}
	}
	if added && len(merged.Entries) > merged.MaxSize {
		return nil, fmt.Errorf("%w (%d pending; limit %d)", ErrSyncQueueFull, len(merged.Entries), merged.MaxSize)
	}
	for key, old := range base.Completed {
		next, exists := wanted.Completed[key]
		if exists && next == old {
			continue
		}
		value, present := merged.Completed[key]
		if !exists {
			if present && value == old {
				delete(merged.Completed, key)
			}
			continue
		}
		if !present || (value != old && value != next) {
			return nil, fmt.Errorf("%w: completed sync revision", ErrSyncStateConflict)
		}
		merged.Completed[key] = next
	}
	for key, next := range wanted.Completed {
		if _, existed := base.Completed[key]; existed {
			continue
		}
		if value, present := merged.Completed[key]; present && value != next {
			return nil, fmt.Errorf("%w: completed sync revision", ErrSyncStateConflict)
		}
		merged.Completed[key] = next
	}
	return merged, nil
}

func mergeSyncHistory(base, wanted, latest *SyncHistory) (*SyncHistory, error) {
	merged := cloneSyncHistory(latest)
	if wanted == nil {
		return merged, nil
	}
	if base == nil {
		base = &SyncHistory{MaxSize: DefaultHistoryMaxSize}
	}
	if wanted.MaxSize == 0 {
		wanted.MaxSize = DefaultHistoryMaxSize
	}
	if wanted.MaxSize < 0 {
		return nil, fmt.Errorf("sync history capacity must be positive")
	}
	if err := mergeSyncField("history capacity", base.MaxSize, wanted.MaxSize, &merged.MaxSize); err != nil {
		return nil, err
	}
	before := make(map[HistoryEntry]int)
	byID := make(map[string]HistoryEntry)
	for _, entry := range base.Entries {
		before[normalizedHistoryEntry(entry)]++
		if entry.ID != "" {
			byID[entry.ID] = normalizedHistoryEntry(entry)
		}
	}
	for _, entry := range latest.Entries {
		if entry.ID != "" {
			value := normalizedHistoryEntry(entry)
			if previous, exists := byID[entry.ID]; exists && previous != value {
				return nil, fmt.Errorf("%w: history event changed", ErrSyncStateConflict)
			}
			byID[entry.ID] = value
		}
	}
	wantedIDs := make(map[string]bool)
	for _, entry := range wanted.Entries {
		value := normalizedHistoryEntry(entry)
		if entry.ID != "" {
			if wantedIDs[entry.ID] {
				return nil, fmt.Errorf("sync history contains a duplicate event ID")
			}
			wantedIDs[entry.ID] = true
		}
		if before[value] > 0 {
			before[value]--
			continue
		}
		if previous, exists := byID[entry.ID]; entry.ID != "" && exists {
			if previous != value {
				return nil, fmt.Errorf("%w: history event changed", ErrSyncStateConflict)
			}
			continue
		}
		merged.Entries = append(merged.Entries, value)
		if entry.ID != "" {
			byID[entry.ID] = value
		}
	}
	if len(merged.Entries) > merged.MaxSize {
		merged.Entries = merged.Entries[len(merged.Entries)-merged.MaxSize:]
	}
	return merged, nil
}

func writeSyncState(basePath string, before, after *syncStateImage) error {
	type pendingFile struct {
		name  string
		value any
	}
	var pending []pendingFile
	for _, file := range []struct {
		name          string
		before, after any
	}{
		{poolFileName, before.Pool, after.Pool},
		{queueFileName, before.Queue, after.Queue},
		{historyFileName, before.History, after.History},
	} {
		oldData, err := json.Marshal(file.before)
		if err != nil {
			return fmt.Errorf("encode prior %s: %w", file.name, err)
		}
		newData, err := json.Marshal(file.after)
		if err != nil {
			return fmt.Errorf("encode %s: %w", file.name, err)
		}
		_, err = os.Stat(filepath.Join(basePath, file.name))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("inspect %s: %w", file.name, err)
		}
		if errors.Is(err, os.ErrNotExist) || !bytes.Equal(oldData, newData) {
			pending = append(pending, pendingFile{file.name, file.after})
		}
	}
	for _, file := range pending {
		if err := writeSyncJSON(basePath, file.name, file.value); err != nil {
			return fmt.Errorf("save %s: %w", file.name, err)
		}
	}
	return nil
}

// loadQueue loads the queue from disk.
func (s *SyncState) loadQueue() error {
	path := filepath.Join(s.basePath, queueFileName)

	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}

	var queue *SyncQueue
	if err := json.Unmarshal(data, &queue); err != nil {
		return err
	}
	if queue == nil {
		return fmt.Errorf("sync queue must be an object")
	}
	if queue.MaxSize == 0 {
		queue.MaxSize = DefaultQueueMaxSize
	}
	if queue.MaxSize < 0 {
		return fmt.Errorf("sync queue capacity must be positive")
	}
	seen := make(map[string]bool)
	for _, entry := range queue.Entries {
		if seen[entry.Key()] {
			return fmt.Errorf("sync queue contains duplicate pending requests")
		}
		seen[entry.Key()] = true
	}
	if queue.Completed == nil {
		queue.Completed = make(map[string]string)
	}
	s.Queue = queue
	return nil
}

// loadHistory loads the history from disk.
func (s *SyncState) loadHistory() error {
	path := filepath.Join(s.basePath, historyFileName)

	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}

	var history *SyncHistory
	if err := json.Unmarshal(data, &history); err != nil {
		return err
	}
	if history == nil {
		return fmt.Errorf("sync history must be an object")
	}
	if history.MaxSize == 0 {
		history.MaxSize = DefaultHistoryMaxSize
	}
	if history.MaxSize < 0 {
		return fmt.Errorf("sync history capacity must be positive")
	}
	seen := make(map[string]bool)
	for _, entry := range history.Entries {
		if entry.ID != "" {
			if seen[entry.ID] {
				return fmt.Errorf("sync history contains a duplicate event ID")
			}
			seen[entry.ID] = true
		}
	}
	s.History = history
	return nil
}

func writeSyncJSON(basePath, filename string, v interface{}) error {
	if err := os.MkdirAll(basePath, 0700); err != nil {
		return fmt.Errorf("create directory: %w", err)
	}
	path := filepath.Join(basePath, filename)
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}

	// Each writer owns its temporary name, even if a caller fails before
	// publication. Never truncate another process's in-progress temporary.
	f, err := os.CreateTemp(basePath, "."+filename+"-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := f.Name()
	defer os.Remove(tmpPath)

	if _, err := f.Write(data); err != nil {
		f.Close()
		return fmt.Errorf("write temp file: %w", err)
	}

	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}

	if err := f.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}

	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename temp file: %w", err)
	}
	if runtime.GOOS != "windows" {
		dir, err := os.Open(basePath)
		if err != nil {
			return fmt.Errorf("open state directory for sync: %w", err)
		}
		err = dir.Sync()
		closeErr := dir.Close()
		if err != nil {
			return fmt.Errorf("sync state directory: %w", err)
		}
		if closeErr != nil {
			return fmt.Errorf("close state directory: %w", closeErr)
		}
	}
	return nil
}

// AddToQueue adds a sync operation to the queue.
func (s *SyncState) AddToQueue(provider, profile, machineID, errorMsg string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.Queue == nil {
		s.Queue = &SyncQueue{
			Entries: make([]QueueEntry, 0),
			MaxSize: DefaultQueueMaxSize,
		}
	}

	// Check if entry already exists
	for i, e := range s.Queue.Entries {
		if e.VaultPath == "" && e.Provider == provider && e.Profile == profile && e.Machine == machineID {
			// Update existing entry
			s.Queue.Entries[i].Attempts++
			s.Queue.Entries[i].LastAttempt = time.Now()
			s.Queue.Entries[i].LastError = errorMsg
			s.Queue.Entries[i].Generation = uuid.NewString()
			return
		}
	}

	// Add new entry
	s.Queue.Entries = append(s.Queue.Entries, QueueEntry{
		Generation:  uuid.NewString(),
		Provider:    provider,
		Profile:     profile,
		Machine:     machineID,
		AddedAt:     time.Now(),
		Attempts:    1,
		LastAttempt: time.Now(),
		LastError:   errorMsg,
	})
}

// RemoveFromQueue removes an entry from the queue.
func (s *SyncState) RemoveFromQueue(provider, profile, machineID string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.Queue == nil {
		return
	}

	for i, e := range s.Queue.Entries {
		if e.VaultPath == "" && e.Provider == provider && e.Profile == profile && e.Machine == machineID {
			s.Queue.Entries = append(s.Queue.Entries[:i], s.Queue.Entries[i+1:]...)
			return
		}
	}
}

// ClearOldQueueEntries removes entries older than maxAge.
func (s *SyncState) ClearOldQueueEntries(maxAge time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.Queue == nil {
		return
	}

	cutoff := time.Now().Add(-maxAge)
	var filtered []QueueEntry
	for _, e := range s.Queue.Entries {
		if e.AddedAt.After(cutoff) {
			filtered = append(filtered, e)
		}
	}
	s.Queue.Entries = filtered
}

// AddToHistory adds a sync event to the history.
func (s *SyncState) AddToHistory(entry HistoryEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.History == nil {
		s.History = &SyncHistory{
			Entries: make([]HistoryEntry, 0),
			MaxSize: DefaultHistoryMaxSize,
		}
	}

	if entry.ID == "" {
		entry.ID = uuid.NewString()
	}
	s.History.Entries = append(s.History.Entries, entry)

	// Trim if over max size
	if len(s.History.Entries) > s.History.MaxSize {
		s.History.Entries = s.History.Entries[len(s.History.Entries)-s.History.MaxSize:]
	}
}

// RecentHistory returns the most recent history entries.
func (s *SyncState) RecentHistory(limit int) []HistoryEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.History == nil || len(s.History.Entries) == 0 {
		return nil
	}

	entries := s.History.Entries
	if len(entries) > limit {
		entries = entries[len(entries)-limit:]
	}

	// Return in reverse order (most recent first)
	result := make([]HistoryEntry, len(entries))
	for i, e := range entries {
		result[len(entries)-1-i] = e
	}
	return result
}

// LoadSyncState loads or creates the sync state.
func LoadSyncState() (*SyncState, error) {
	state := NewSyncState("")
	if err := state.Load(); err != nil {
		return nil, err
	}
	return state, nil
}
