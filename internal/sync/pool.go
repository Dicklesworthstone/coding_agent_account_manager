package sync

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
)

// poolFileName is the name of the pool configuration file.
const poolFileName = "pool.json"

// SyncPool manages a collection of machines for sync operations.
type SyncPool struct {
	// LocalMachineID is the ID of the local machine.
	LocalMachineID string `json:"local_machine_id"`

	// Machines is a map of machine ID to Machine.
	Machines map[string]*Machine `json:"machines"`

	// Enabled indicates if sync is enabled for this pool.
	Enabled bool `json:"enabled"`

	// AutoSync enables automatic sync after backup/refresh operations.
	// Defaults to false - must be explicitly enabled by user.
	AutoSync bool `json:"auto_sync"`

	// LastFullSync is the timestamp of the last full sync operation.
	LastFullSync time.Time `json:"last_full_sync,omitempty"`

	// basePath is the directory where pool.json is stored.
	// If empty, uses the global SyncDataDir().
	basePath string

	mu       sync.RWMutex
	baseline *SyncPool
}

// NewSyncPool creates a new empty SyncPool.
// Both Enabled and AutoSync default to false for safety.
func NewSyncPool() *SyncPool {
	pool := &SyncPool{
		Machines: make(map[string]*Machine),
		Enabled:  false,
		AutoSync: false,
	}
	pool.baseline = cloneSyncPoolLocked(pool)
	return pool
}

// poolPath returns the path to the pool configuration file.
func poolPath() string {
	return filepath.Join(SyncDataDir(), poolFileName)
}

// SetBasePath sets the base directory for pool storage.
// This allows tests to use a custom directory instead of the global system path.
func (p *SyncPool) SetBasePath(path string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.basePath = path
}

// getPoolPath returns the path to use for this pool's file.
// Uses basePath if set, otherwise falls back to the global poolPath().
func (p *SyncPool) getPoolPath() string {
	if p.basePath != "" {
		return filepath.Join(p.basePath, poolFileName)
	}
	return poolPath()
}

// AddMachine adds a machine to the pool.
// Returns an error if a machine with the same ID already exists.
func (p *SyncPool) AddMachine(m *Machine) error {
	if err := m.Validate(); err != nil {
		return err
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.Machines == nil {
		p.Machines = make(map[string]*Machine)
	}

	if _, exists := p.Machines[m.ID]; exists {
		return fmt.Errorf("machine with ID %s already exists", m.ID)
	}

	// Check for duplicate name
	for _, existing := range p.Machines {
		if strings.EqualFold(existing.Name, m.Name) {
			return fmt.Errorf("machine with name %q already exists", m.Name)
		}
	}

	p.Machines[m.ID] = m
	return nil
}

// RemoveMachine removes a machine from the pool by ID.
// Returns an error if the machine is not found.
func (p *SyncPool) RemoveMachine(id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if _, exists := p.Machines[id]; !exists {
		return fmt.Errorf("machine with ID %s not found", id)
	}

	delete(p.Machines, id)
	return nil
}

// GetMachine returns a machine by ID, or nil if not found.
func (p *SyncPool) GetMachine(id string) *Machine {
	p.mu.RLock()
	defer p.mu.RUnlock()

	return p.Machines[id]
}

// GetMachineByName returns a machine by name (case-insensitive), or nil if not found.
func (p *SyncPool) GetMachineByName(name string) *Machine {
	p.mu.RLock()
	defer p.mu.RUnlock()

	for _, m := range p.Machines {
		if strings.EqualFold(m.Name, name) {
			return m
		}
	}
	return nil
}

// ListMachines returns all machines in the pool, sorted by name.
func (p *SyncPool) ListMachines() []*Machine {
	p.mu.RLock()
	defer p.mu.RUnlock()

	machines := make([]*Machine, 0, len(p.Machines))
	for _, m := range p.Machines {
		machines = append(machines, m)
	}

	// Sort by name for consistent ordering
	sort.Slice(machines, func(i, j int) bool {
		return strings.ToLower(machines[i].Name) < strings.ToLower(machines[j].Name)
	})

	return machines
}

// MachineCount returns the number of machines in the pool.
func (p *SyncPool) MachineCount() int {
	p.mu.RLock()
	defer p.mu.RUnlock()

	return len(p.Machines)
}

// IsEmpty returns true if the pool has no machines.
func (p *SyncPool) IsEmpty() bool {
	return p.MachineCount() == 0
}

// Enable enables sync for this pool.
func (p *SyncPool) Enable() {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.Enabled = true
}

// Disable disables sync for this pool.
func (p *SyncPool) Disable() {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.Enabled = false
}

// EnableAutoSync enables automatic sync after backup/refresh.
func (p *SyncPool) EnableAutoSync() {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.AutoSync = true
}

// DisableAutoSync disables automatic sync.
func (p *SyncPool) DisableAutoSync() {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.AutoSync = false
}

// RecordFullSync records a successful full sync.
func (p *SyncPool) RecordFullSync() {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.LastFullSync = time.Now()
}

// Save merges pool edits with the current persisted configuration. SyncState
// uses the same directory lease for its pool, queue and history transaction.
func (p *SyncPool) Save() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	path := p.getPoolPath()
	ctx, cancel := context.WithTimeout(context.Background(), syncStateLockTimeout)
	defer cancel()
	release, err := authfile.AcquireDirectoryMutationLock(ctx, filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("lock sync pool: %w", err)
	}
	defer release()
	latest := NewSyncPool()
	latest.SetBasePath(filepath.Dir(path))
	if err := latest.Load(); err != nil {
		return err
	}
	base := p.baseline
	if base == nil {
		base = NewSyncPool()
	}
	merged, err := mergeSyncPool(base, cloneSyncPoolLocked(p), latest)
	if err != nil {
		return err
	}
	if err := writeSyncJSON(filepath.Dir(path), poolFileName, merged); err != nil {
		return err
	}
	assignSyncPoolLocked(p, merged)
	return nil
}

// Load reads the pool configuration from disk.
// Returns a new empty pool if the file doesn't exist.
func (p *SyncPool) Load() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	path := p.getPoolPath()

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			// No pool file yet - initialize with defaults
			p.Machines = make(map[string]*Machine)
			p.Enabled = false
			p.AutoSync = false
			p.LocalMachineID = ""
			p.LastFullSync = time.Time{}
			p.baseline = cloneSyncPoolLocked(p)
			return nil
		}
		return fmt.Errorf("read pool: %w", err)
	}

	// Unmarshal into a temporary struct to preserve the lock
	var loaded *SyncPool
	if err := json.Unmarshal(data, &loaded); err != nil {
		return fmt.Errorf("parse pool: %w", err)
	}
	if loaded == nil {
		return fmt.Errorf("sync pool must be an object")
	}
	if err := validateSyncMachines(loaded.Machines); err != nil {
		return err
	}
	assignSyncPoolLocked(p, loaded)
	return nil
}

func cloneSyncPool(pool *SyncPool) *SyncPool {
	if pool == nil {
		return nil
	}
	pool.mu.RLock()
	defer pool.mu.RUnlock()
	return cloneSyncPoolLocked(pool)
}

func cloneSyncPoolLocked(pool *SyncPool) *SyncPool {
	if pool == nil {
		return nil
	}
	copy := &SyncPool{
		LocalMachineID: pool.LocalMachineID, Enabled: pool.Enabled, AutoSync: pool.AutoSync,
		LastFullSync: pool.LastFullSync, basePath: pool.basePath, Machines: make(map[string]*Machine, len(pool.Machines)),
	}
	for id, machine := range pool.Machines {
		if machine != nil {
			value := *machine
			copy.Machines[id] = &value
		} else {
			copy.Machines[id] = nil
		}
	}
	return copy
}

func assignSyncPoolLocked(pool, source *SyncPool) {
	copy := cloneSyncPoolLocked(source)
	pool.LocalMachineID, pool.Enabled, pool.AutoSync = copy.LocalMachineID, copy.Enabled, copy.AutoSync
	pool.LastFullSync, pool.Machines = copy.LastFullSync, copy.Machines
	pool.baseline = cloneSyncPoolLocked(pool)
}

func mergeSyncPool(base, wanted, latest *SyncPool) (*SyncPool, error) {
	merged := cloneSyncPool(latest)
	if wanted == nil {
		return merged, nil
	}
	if err := validateSyncMachines(wanted.Machines); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSyncStateConflict, err)
	}
	if base == nil {
		base = NewSyncPool()
	}
	if err := mergeSyncField("local machine identity", base.LocalMachineID, wanted.LocalMachineID, &merged.LocalMachineID); err != nil {
		return nil, err
	}
	if err := mergeSyncField("sync enabled", base.Enabled, wanted.Enabled, &merged.Enabled); err != nil {
		return nil, err
	}
	if err := mergeSyncField("automatic sync enabled", base.AutoSync, wanted.AutoSync, &merged.AutoSync); err != nil {
		return nil, err
	}
	if wanted.LastFullSync.After(base.LastFullSync) && wanted.LastFullSync.After(merged.LastFullSync) {
		merged.LastFullSync = wanted.LastFullSync
	}
	for id, previous := range base.Machines {
		if _, present := wanted.Machines[id]; present {
			continue
		}
		current := merged.Machines[id]
		if current != nil && !sameMachineConfiguration(previous, current) {
			return nil, fmt.Errorf("%w: machine configuration", ErrSyncStateConflict)
		}
		delete(merged.Machines, id)
	}
	for id, desired := range wanted.Machines {
		previous, current := base.Machines[id], merged.Machines[id]
		if previous == nil {
			if current != nil && !sameMachineConfiguration(current, desired) {
				return nil, fmt.Errorf("%w: machine already exists", ErrSyncStateConflict)
			}
			if current == nil {
				value := *desired
				merged.Machines[id] = &value
			}
			continue
		}
		if current == nil {
			// A stale runtime observation must not recreate a removed host.
			if !sameMachineConfiguration(previous, desired) {
				return nil, fmt.Errorf("%w: machine was removed", ErrSyncStateConflict)
			}
			continue
		}
		if err := mergeSyncMachine(previous, desired, current); err != nil {
			return nil, err
		}
	}
	if err := validateSyncMachines(merged.Machines); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSyncStateConflict, err)
	}
	return merged, nil
}

func validateSyncMachines(machines map[string]*Machine) error {
	var names []string
	for id, machine := range machines {
		if machine == nil {
			return fmt.Errorf("sync pool contains a null machine")
		}
		if id != machine.ID {
			return fmt.Errorf("sync pool machine key differs from its ID")
		}
		for _, name := range names {
			if strings.EqualFold(name, machine.Name) {
				return fmt.Errorf("sync pool contains duplicate machine names")
			}
		}
		names = append(names, machine.Name)
	}
	return nil
}

func sameMachineConfiguration(a, b *Machine) bool {
	return a != nil && b != nil && a.ID == b.ID && a.Name == b.Name && a.Address == b.Address &&
		a.Port == b.Port && a.SSHUser == b.SSHUser && a.SSHKeyPath == b.SSHKeyPath &&
		a.RemotePath == b.RemotePath && a.Source == b.Source && a.AddedAt.Equal(b.AddedAt)
}

func sameMachineObservation(a, b *Machine) bool {
	return a.Status == b.Status && a.LastError == b.LastError &&
		a.LastSync.Equal(b.LastSync) && a.LastErrorAt.Equal(b.LastErrorAt)
}

func mergeSyncMachine(base, wanted, latest *Machine) error {
	for _, field := range []struct {
		name          string
		before, after string
		target        *string
	}{
		{"machine name", base.Name, wanted.Name, &latest.Name},
		{"machine address", base.Address, wanted.Address, &latest.Address},
		{"SSH user", base.SSHUser, wanted.SSHUser, &latest.SSHUser},
		{"SSH key path", base.SSHKeyPath, wanted.SSHKeyPath, &latest.SSHKeyPath},
		{"remote path", base.RemotePath, wanted.RemotePath, &latest.RemotePath},
		{"machine source", base.Source, wanted.Source, &latest.Source},
	} {
		if err := mergeSyncField(field.name, field.before, field.after, field.target); err != nil {
			return err
		}
	}
	if err := mergeSyncField("SSH port", base.Port, wanted.Port, &latest.Port); err != nil {
		return err
	}
	if !wanted.AddedAt.Equal(base.AddedAt) {
		if !latest.AddedAt.Equal(base.AddedAt) && !latest.AddedAt.Equal(wanted.AddedAt) {
			return fmt.Errorf("%w: machine creation time", ErrSyncStateConflict)
		}
		latest.AddedAt = wanted.AddedAt
	}
	// A completion observed against an older destination must not mark a
	// concurrently edited host, key, port or vault path as synchronized.
	if !sameMachineConfiguration(wanted, latest) || sameMachineObservation(base, wanted) {
		return nil
	}
	observedAt := func(machine *Machine) time.Time {
		if machine.LastErrorAt.After(machine.LastSync) {
			return machine.LastErrorAt
		}
		return machine.LastSync
	}
	if sameMachineObservation(base, latest) || observedAt(wanted).After(observedAt(latest)) {
		latest.Status, latest.LastError = wanted.Status, wanted.LastError
		latest.LastSync, latest.LastErrorAt = wanted.LastSync, wanted.LastErrorAt
	}
	return nil
}

// LoadSyncPool loads a pool from disk or returns a new empty pool.
func LoadSyncPool() (*SyncPool, error) {
	pool := NewSyncPool()
	if err := pool.Load(); err != nil {
		return nil, err
	}
	return pool, nil
}

// OnlineMachines returns machines with status online.
func (p *SyncPool) OnlineMachines() []*Machine {
	p.mu.RLock()
	defer p.mu.RUnlock()

	var machines []*Machine
	for _, m := range p.Machines {
		if m.Status == StatusOnline {
			machines = append(machines, m)
		}
	}
	return machines
}

// OfflineMachines returns machines with status offline or error.
func (p *SyncPool) OfflineMachines() []*Machine {
	p.mu.RLock()
	defer p.mu.RUnlock()

	var machines []*Machine
	for _, m := range p.Machines {
		if m.Status == StatusOffline || m.Status == StatusError {
			machines = append(machines, m)
		}
	}
	return machines
}

// UpdateMachine updates an existing machine in the pool.
// Returns an error if the machine is not found.
func (p *SyncPool) UpdateMachine(m *Machine) error {
	if err := m.Validate(); err != nil {
		return err
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if _, exists := p.Machines[m.ID]; !exists {
		return fmt.Errorf("machine with ID %s not found", m.ID)
	}

	p.Machines[m.ID] = m
	return nil
}
