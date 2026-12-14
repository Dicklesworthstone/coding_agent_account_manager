package monitor

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authpool"
	caamdb "github.com/Dicklesworthstone/coding_agent_account_manager/internal/db"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/rotation"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/usage"
)

// ProfileFetcher measures one captured saved account. It must honor ctx; the
// monitor checks the captured source again before accepting the observation.
type ProfileFetcher interface {
	FetchProfile(ctx context.Context, provider, name string, source *usage.SavedQuotaCredential) (*usage.UsageInfo, error)
}

const quotaConcurrency = 4
const quotaRefreshTimeout = 30 * time.Second

// Monitor manages real-time usage monitoring across profiles.
type Monitor struct {
	interval  time.Duration
	providers []string
	fetcher   ProfileFetcher
	vault     *authfile.Vault
	health    *health.Storage
	db        *caamdb.DB
	pool      *authpool.AuthPool
	slots     chan struct{}

	mu    sync.RWMutex
	state *MonitorState
}

// MonitorOption configures a Monitor.
type MonitorOption func(*Monitor)

func WithInterval(d time.Duration) MonitorOption {
	return func(m *Monitor) {
		if d > 0 {
			m.interval = d
		}
	}
}

func WithProviders(providers []string) MonitorOption {
	return func(m *Monitor) {
		if len(providers) > 0 {
			m.providers = append([]string(nil), providers...)
		}
	}
}

func WithFetcher(fetcher ProfileFetcher) MonitorOption {
	return func(m *Monitor) {
		m.fetcher = fetcher
	}
}

func WithVault(v *authfile.Vault) MonitorOption {
	return func(m *Monitor) {
		m.vault = v
	}
}

func WithHealthStore(store *health.Storage) MonitorOption {
	return func(m *Monitor) {
		m.health = store
	}
}

func WithDB(db *caamdb.DB) MonitorOption {
	return func(m *Monitor) {
		m.db = db
	}
}

func WithAuthPool(pool *authpool.AuthPool) MonitorOption {
	return func(m *Monitor) {
		m.pool = pool
	}
}

// NewMonitor creates a new monitor with default settings.
func NewMonitor(opts ...MonitorOption) *Monitor {
	m := &Monitor{
		interval:  30 * time.Second,
		providers: []string{"claude", "codex", "gemini", "grok", "opencode", "cursor", "agy"},
		vault:     authfile.NewVault(authfile.DefaultVaultPath()),
		health:    health.NewStorage(""),
		slots:     make(chan struct{}, quotaConcurrency),
		state: &MonitorState{
			Profiles: make(map[string]*ProfileState),
		},
	}

	for _, opt := range opts {
		opt(m)
	}
	if m.vault != nil && m.health != nil {
		m.health.SetVaultPath(m.vault.BasePath())
	}

	if m.state == nil {
		m.state = &MonitorState{Profiles: make(map[string]*ProfileState)}
	}
	if m.interval <= 0 {
		m.interval = 30 * time.Second
	}

	return m
}

// Start runs the monitor refresh loop until ctx is cancelled.
func (m *Monitor) Start(ctx context.Context) error {
	ticker := time.NewTicker(m.interval)
	defer ticker.Stop()

	for {
		_ = m.Refresh(ctx)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// Refresh performs a one-shot update of monitor state.
func (m *Monitor) Refresh(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, quotaRefreshTimeout)
	defer cancel()
	state := &MonitorState{
		Profiles:  make(map[string]*ProfileState),
		UpdatedAt: time.Now(),
	}

	var errs []error
	if m.vault == nil {
		errs = append(errs, fmt.Errorf("vault is nil"))
		m.setState(state, errs)
		return errors.Join(errs...)
	}

	profilesByProvider, err := m.vault.ListAll()
	if err != nil {
		errs = append(errs, err)
		m.setState(state, errs)
		return errors.Join(errs...)
	}

	cooldowns, cdErrs := m.loadCooldowns(profilesByProvider)
	if len(cdErrs) > 0 {
		errs = append(errs, cdErrs...)
	}

	type profileResult struct {
		provider string
		name     string
		info     *usage.UsageInfo
		source   *usage.SavedQuotaCredential
	}

	var wg sync.WaitGroup
	resultsCh := make(chan profileResult)
	seen := make(map[string]bool)
	sources := make(map[string]*usage.SavedQuotaCredential)

	for _, provider := range m.providers {
		for _, name := range profilesByProvider[provider] {
			key := profileKey(provider, name)
			if !authfile.IsAutoSelectableProfile(name) || seen[key] {
				continue
			}
			seen[key] = true
			wg.Add(1)
			go func(provider, name string) {
				defer wg.Done()
				info, source := m.fetchProfile(ctx, provider, name)
				resultsCh <- profileResult{provider: provider, name: name, info: info, source: source}
			}(provider, name)
		}
	}

	go func() {
		wg.Wait()
		close(resultsCh)
	}()

	for res := range resultsCh {
		key := profileKey(res.provider, res.name)
		state.Profiles[key] = m.buildProfileState(res.provider, res.name, res.info, cooldowns)
		if res.source != nil {
			sources[key] = res.source
		}
	}
	// A fast request may finish while a slower native probe is still running.
	// Do not publish that earlier account's quota under a replacement login.
	for key, source := range sources {
		if err := source.Check(); err != nil {
			row := state.Profiles[key]
			state.Profiles[key] = m.buildProfileState(row.Provider, row.ProfileName, unavailableQuota(row.Provider, row.ProfileName, err), cooldowns)
		}
	}

	m.setState(state, errs)
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

// GetState returns a snapshot of the current monitor state.
func (m *Monitor) GetState() *MonitorState {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.state.Clone()
}

// GetProfile returns a snapshot of a specific profile state.
func (m *Monitor) GetProfile(provider, name string) *ProfileState {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.state == nil || m.state.Profiles == nil {
		return nil
	}
	if profile, ok := m.state.Profiles[profileKey(provider, name)]; ok && profile != nil {
		cp := *profile
		return &cp
	}
	return nil
}

func (m *Monitor) setState(state *MonitorState, errs []error) {
	if state == nil {
		return
	}
	for _, err := range errs {
		if err == nil {
			continue
		}
		state.Errors = append(state.Errors, err.Error())
	}

	m.mu.Lock()
	m.state = state
	m.mu.Unlock()
}

func (m *Monitor) loadCooldowns(profiles map[string][]string) (map[string]time.Time, []error) {
	out := make(map[string]time.Time)
	if m.db == nil {
		return out, nil
	}
	var errs []error
	now := time.Now()
	for _, provider := range m.providers {
		for _, name := range profiles[provider] {
			if !authfile.IsAutoSelectableProfile(name) {
				continue
			}
			ev, err := rotation.ActiveProfileCooldown(m.db, m.vault, provider, name, now)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			if ev != nil {
				out[profileKey(provider, name)] = ev.CooldownUntil
			}
		}
	}
	return out, errs
}

func unavailableQuota(provider, name string, err error) *usage.UsageInfo {
	return &usage.UsageInfo{
		Provider: provider, ProfileName: name, FetchedAt: time.Now(),
		QuotaStatus: usage.QuotaUnavailable, Error: err.Error(),
	}
}

func (m *Monitor) fetchProfile(ctx context.Context, provider, name string) (*usage.UsageInfo, *usage.SavedQuotaCredential) {
	failure := func(err error) (*usage.UsageInfo, *usage.SavedQuotaCredential) {
		return unavailableQuota(provider, name, err), nil
	}
	// All providers share the same bound, including native quota subprocesses.
	// Capture after admission so waiting accounts use their current generation.
	select {
	case m.slots <- struct{}{}:
		defer func() { <-m.slots }()
	case <-ctx.Done():
		return failure(ctx.Err())
	}
	if err := ctx.Err(); err != nil {
		return failure(err)
	}
	source, err := usage.CaptureSavedQuotaCredential(m.vault, provider, name)
	if err != nil {
		return failure(err)
	}
	var info *usage.UsageInfo
	if m.fetcher != nil {
		info, err = m.fetcher.FetchProfile(ctx, provider, name, source)
	} else {
		info, err = source.Fetch(ctx)
	}
	if checkErr := source.Check(); checkErr != nil {
		return failure(checkErr)
	}
	if ctx.Err() != nil {
		return failure(ctx.Err())
	}
	if info == nil || info.Provider != provider {
		if err == nil {
			err = fmt.Errorf("usage fetch returned no data for the selected provider")
		}
		return failure(err)
	}
	// Own the row metadata even when an injected fetcher reuses a response.
	result := *info
	result.ProfileName = name
	if err != nil && result.Error == "" {
		result.Error = err.Error()
	}
	return &result, source
}

func (m *Monitor) buildProfileState(provider, name string, info *usage.UsageInfo, cooldowns map[string]time.Time) *ProfileState {
	state := &ProfileState{
		Provider:    provider,
		ProfileName: name,
		Usage:       info,
		Health:      health.StatusUnknown,
		PoolStatus:  authpool.PoolStatusUnknown,
	}

	if m.health != nil {
		if h, err := m.health.GetProfile(provider, name); err == nil && h != nil {
			state.Health = health.CalculateStatus(h)
		}
	}

	if m.pool != nil {
		state.PoolStatus = m.pool.GetStatus(provider, name)
	}

	if until, ok := cooldowns[profileKey(provider, name)]; ok {
		state.InCooldown = true
		state.CooldownUntil = &until
	}

	state.Alert = evaluateAlert(info, time.Now())
	return state
}
