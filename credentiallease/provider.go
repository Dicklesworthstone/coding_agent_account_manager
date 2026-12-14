// Package credentiallease provides opt-in, scoped credential leases for trusted
// embedded hosts. It does not activate accounts or mutate native login state.
// The host authorizes a pool before construction and keeps credential handling
// inside trusted code; a lease is not authorization to contact arbitrary URLs.
// NewVaultSource connects an explicit set of saved CAAM accounts to a pool
// without requiring the embedding host to import CAAM's internal packages.
package credentiallease

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sort"
	"sync"
	"time"
)

var (
	ErrInvalidRequest = errors.New("invalid credential lease request")
	ErrUnavailable    = errors.New("scoped credential unavailable")
	ErrConflict       = errors.New("credential lease request conflicts with prior request")
	ErrExpired        = errors.New("credential lease expired")
	ErrRevoked        = errors.New("credential lease revoked")
	ErrStale          = errors.New("credential lease generation is stale")
	ErrClosed         = errors.New("credential lease provider closed")
	ErrCapacity       = errors.New("credential lease capacity reached")
	ErrOperation      = errors.New("credential operation failed")
)

// Credential is private access material. Default formatting and JSON deliberately
// hide it. Bytes returns a copy for the host's trusted credential handler.
type Credential struct {
	provider string
	method   string
	data     []byte
}

func NewCredential(provider, method string, data []byte) Credential {
	return Credential{provider: provider, method: method, data: append([]byte(nil), data...)}
}

func (c Credential) Provider() string             { return c.provider }
func (c Credential) Method() string               { return c.method }
func (c Credential) Bytes() []byte                { return append([]byte(nil), c.data...) }
func (c Credential) String() string               { return "<credential>" }
func (c Credential) GoString() string             { return c.String() }
func (c Credential) MarshalJSON() ([]byte, error) { return []byte(`{"redacted":true}`), nil }

// Source captures only the account requested by the authorized pool. Sources
// are trusted host components, may be called concurrently, and must honor ctx.
type Source interface {
	Capture(ctx context.Context, accountID string) (Snapshot, error)
}

// Snapshot binds immutable material to one source generation. Check must reject
// replacement, revocation, or loss of eligibility. A zero expiry means unknown,
// never unlimited: the caller's lease deadline still applies.
type Snapshot interface {
	Credential() Credential
	ExpiresAt() time.Time
	Check(ctx context.Context) error
}

// Config is a host-authorized, immutable sharing boundary. Account IDs and
// purposes are opaque identifiers, not paths or unverified identity claims.
// Zero limits use defaults; negative or excessive limits are rejected.
type Config struct {
	Scope       string
	Pool        string
	Accounts    []string
	Purposes    []string
	MaxTTL      time.Duration
	MaxLeases   int
	MaxRequests int
	MaxInFlight int
}

type Request struct {
	RequestID string
	AccountID string
	Purpose   string
	Deadline  time.Time
}

type RotationRequest struct {
	RequestID string
	// Empty selects another eligible account inside this pool, in sorted order.
	AccountID string
}

// Lease is an opaque capability plus authenticated metadata. Every field is
// checked against the issuing provider. Reference is intentionally omitted from
// JSON and default formatting; an authenticated host transport must opt in to
// transmitting it and keep it private to the authorized caller.
type Lease struct {
	Reference  string    `json:"-"`
	Generation uint64    `json:"generation"`
	AccountID  string    `json:"account_id"`
	Purpose    string    `json:"purpose"`
	ExpiresAt  time.Time `json:"expires_at"`
}

func (l Lease) String() string   { return "<credential lease>" }
func (l Lease) GoString() string { return l.String() }

type AccountStatus struct {
	AccountID     string    `json:"account_id"`
	State         string    `json:"state"`
	CooldownUntil time.Time `json:"cooldown_until,omitempty"`
}

// Provider is the interface a host exposes after authorizing its sharing scope.
// Use belongs to the trusted credential handler, never to an untrusted plugin.
type Provider interface {
	Acquire(context.Context, Request) (Lease, error)
	Rotate(context.Context, Lease, RotationRequest) (Lease, error)
	Use(context.Context, Lease, func(context.Context, Credential) error) error
	Revoke(context.Context, Lease) error
	Cooldown(context.Context, Lease, time.Time) error
	Availability(context.Context, string) ([]AccountStatus, error)
	Shutdown(context.Context) error
}

type leaseRecord struct {
	lease      Lease
	deadline   time.Time
	snapshot   Snapshot
	credential Credential
	revoked    bool
	uses       map[uint64]context.CancelFunc
}

type replayRecord struct {
	acquire  *Request
	rotation *RotationRequest
	previous Lease
	result   Lease
	deadline time.Time
}

// Pool owns bounded, in-memory lifecycles. Restarting the host invalidates old
// references. Construction does not read a source or alter the process's HOME.
type Pool struct {
	source      Source
	accounts    map[string]struct{}
	ordered     []string
	purposes    map[string]struct{}
	maxTTL      time.Duration
	maxLeases   int
	maxRequests int
	maxInFlight int
	sourceSlots chan struct{}

	mu            sync.Mutex
	leases        map[string]*leaseRecord
	requests      map[string]replayRecord
	cooldowns     map[string]time.Time
	active        int
	nextUse       uint64
	operations    map[uint64]context.CancelFunc
	nextOperation uint64
	closed        bool
	drained       chan struct{}
	drainedClosed bool
}

var _ Provider = (*Pool)(nil)

func (p *Pool) String() string               { return "<scoped credential provider>" }
func (p *Pool) GoString() string             { return p.String() }
func (p *Pool) MarshalJSON() ([]byte, error) { return []byte(`{"redacted":true}`), nil }

func validID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for _, c := range id {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '-' || c == '_' || c == '.' || c == ':' {
			continue
		}
		return false
	}
	return true
}

// New fixes the host's account and purpose allowlists for the pool's lifetime.
func New(cfg Config, source Source) (*Pool, error) {
	if source == nil || !validID(cfg.Scope) || !validID(cfg.Pool) ||
		len(cfg.Accounts) == 0 || len(cfg.Accounts) > 1024 ||
		len(cfg.Purposes) == 0 || len(cfg.Purposes) > 128 ||
		cfg.MaxTTL < 0 || cfg.MaxTTL > 24*time.Hour ||
		cfg.MaxLeases < 0 || cfg.MaxLeases > 65536 ||
		cfg.MaxRequests < 0 || cfg.MaxRequests > 1048576 ||
		cfg.MaxInFlight < 0 || cfg.MaxInFlight > 4096 {
		return nil, ErrInvalidRequest
	}
	if cfg.MaxTTL == 0 {
		cfg.MaxTTL = 15 * time.Minute
	}
	if cfg.MaxLeases == 0 {
		cfg.MaxLeases = 128
	}
	if cfg.MaxRequests == 0 {
		cfg.MaxRequests = cfg.MaxLeases * 8
	}
	if cfg.MaxInFlight == 0 {
		cfg.MaxInFlight = 64
	}
	p := &Pool{
		source: source, accounts: make(map[string]struct{}, len(cfg.Accounts)),
		purposes: make(map[string]struct{}, len(cfg.Purposes)), maxTTL: cfg.MaxTTL,
		maxLeases: cfg.MaxLeases, maxRequests: cfg.MaxRequests, maxInFlight: cfg.MaxInFlight,
		sourceSlots: make(chan struct{}, cfg.MaxInFlight),
		leases:      make(map[string]*leaseRecord), requests: make(map[string]replayRecord),
		cooldowns: make(map[string]time.Time), operations: make(map[uint64]context.CancelFunc),
		drained: make(chan struct{}),
	}
	for _, account := range cfg.Accounts {
		if !validID(account) {
			return nil, ErrInvalidRequest
		}
		if _, exists := p.accounts[account]; exists {
			return nil, ErrInvalidRequest
		}
		p.accounts[account] = struct{}{}
		p.ordered = append(p.ordered, account)
	}
	for _, purpose := range cfg.Purposes {
		if !validID(purpose) {
			return nil, ErrInvalidRequest
		}
		p.purposes[purpose] = struct{}{}
	}
	sort.Strings(p.ordered)
	return p, nil
}

// begin tracks the entire public operation, including queued and in-flight
// source work. Shutdown may not claim completion merely because callbacks ended.
func (p *Pool) begin(ctx context.Context) (context.Context, func(), error) {
	if ctx == nil {
		return nil, nil, ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, nil, ErrClosed
	}
	child, cancel := context.WithCancel(ctx)
	p.nextOperation++
	id := p.nextOperation
	p.operations[id] = cancel
	return child, func() {
		cancel()
		p.mu.Lock()
		delete(p.operations, id)
		p.closeDrainedLocked()
		p.mu.Unlock()
	}, nil
}

func (p *Pool) closeDrainedLocked() {
	if p.closed && len(p.operations) == 0 && !p.drainedClosed {
		p.drainedClosed = true
		close(p.drained)
	}
}

func (p *Pool) contextErrorLocked(ctx context.Context) error {
	if p.closed {
		return ErrClosed
	}
	return ctx.Err()
}

func (p *Pool) sourceSlot(ctx context.Context) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case p.sourceSlots <- struct{}{}:
		// Both select arms can be ready after cancellation. Recheck admission
		// after taking a slot so queued work cannot start after shutdown.
		p.mu.Lock()
		err := p.contextErrorLocked(ctx)
		p.mu.Unlock()
		if err != nil {
			<-p.sourceSlots
			return nil, err
		}
		return func() { <-p.sourceSlots }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func boundedExpiry(deadline, sourceExpiry time.Time) time.Time {
	if !sourceExpiry.IsZero() && sourceExpiry.Before(deadline) {
		return sourceExpiry
	}
	return deadline
}

// capture keeps Capture and its initial Check within the same source slot.
// It does not propagate private source error strings across the host boundary.
func (p *Pool) capture(ctx context.Context, account string, deadline time.Time) (Snapshot, Credential, time.Time, error) {
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	release, err := p.sourceSlot(ctx)
	if err != nil {
		return nil, Credential{}, time.Time{}, err
	}
	defer release()
	snapshot, err := p.source.Capture(ctx, account)
	if err != nil || snapshot == nil {
		if ctx.Err() != nil {
			return nil, Credential{}, time.Time{}, ctx.Err()
		}
		return nil, Credential{}, time.Time{}, ErrUnavailable
	}
	expiry := boundedExpiry(deadline, snapshot.ExpiresAt())
	if !expiry.After(time.Now()) {
		return nil, Credential{}, time.Time{}, ErrUnavailable
	}
	checkCtx, checkCancel := context.WithDeadline(ctx, expiry)
	defer checkCancel()
	if err := snapshot.Check(checkCtx); err != nil {
		if ctx.Err() != nil {
			return nil, Credential{}, time.Time{}, ctx.Err()
		}
		return nil, Credential{}, time.Time{}, ErrUnavailable
	}
	credential := snapshot.Credential()
	if !validID(credential.Provider()) || !validID(credential.Method()) || len(credential.data) == 0 ||
		!expiry.After(time.Now()) {
		return nil, Credential{}, time.Time{}, ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return nil, Credential{}, time.Time{}, err
	}
	return snapshot, NewCredential(credential.Provider(), credential.Method(), credential.data), expiry, nil
}

func sameLease(a, b Lease) bool {
	return a.Reference == b.Reference && a.Generation == b.Generation &&
		a.AccountID == b.AccountID && a.Purpose == b.Purpose && a.ExpiresAt.Equal(b.ExpiresAt)
}

func sameRequest(a, b Request) bool {
	return a.RequestID == b.RequestID && a.AccountID == b.AccountID &&
		a.Purpose == b.Purpose && a.Deadline.Equal(b.Deadline)
}

func (p *Pool) currentLocked(lease Lease, allowCooldown bool) (*leaseRecord, error) {
	if p.closed {
		return nil, ErrClosed
	}
	record := p.leases[lease.Reference]
	if record == nil || !sameLease(record.lease, lease) {
		return nil, ErrStale
	}
	if record.revoked {
		return nil, ErrRevoked
	}
	now := time.Now()
	if !lease.ExpiresAt.After(now) {
		return nil, ErrExpired
	}
	if !allowCooldown && p.cooldowns[lease.AccountID].After(now) {
		return nil, ErrUnavailable
	}
	return record, nil
}

func cancelUses(record *leaseRecord) {
	for _, cancel := range record.uses {
		cancel()
	}
}

func (p *Pool) purgeLocked(now time.Time) {
	for ref, record := range p.leases {
		if !record.lease.ExpiresAt.After(now) {
			cancelUses(record)
			record.snapshot = nil
			record.credential = Credential{}
		}
		if !record.deadline.After(now) {
			delete(p.leases, ref)
		}
	}
	for id, record := range p.requests {
		if !record.deadline.After(now) {
			delete(p.requests, id)
		}
	}
}

// checkCurrent checks both the pool generation and the captured source, without
// holding the mutex across external code. State changes outrank cancellation so
// late completion reports why its authorization was invalidated.
func (p *Pool) checkCurrent(ctx context.Context, lease Lease) error {
	p.mu.Lock()
	record, err := p.currentLocked(lease, false)
	if err == nil {
		err = p.contextErrorLocked(ctx)
	}
	var snapshot Snapshot
	if err == nil {
		snapshot = record.snapshot
	}
	p.mu.Unlock()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithDeadline(ctx, lease.ExpiresAt)
	defer cancel()
	release, sourceErr := p.sourceSlot(ctx)
	if sourceErr == nil {
		sourceErr = snapshot.Check(ctx)
		release()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, err := p.currentLocked(lease, false); err != nil {
		return err
	}
	if err := p.contextErrorLocked(ctx); err != nil {
		return err
	}
	if sourceErr != nil {
		return ErrStale
	}
	return nil
}

func (p *Pool) acquireReplayLocked(request Request) (Lease, bool, error) {
	replay, found := p.requests[request.RequestID]
	if !found {
		return Lease{}, false, nil
	}
	if replay.acquire == nil || !sameRequest(*replay.acquire, request) {
		return Lease{}, true, ErrConflict
	}
	record := p.leases[replay.result.Reference]
	if record == nil {
		return Lease{}, true, ErrStale
	}
	_, err := p.currentLocked(record.lease, false)
	return record.lease, true, err
}

// Acquire issues one bounded lifecycle for a request ID. Successful requests
// retain replay evidence until their original deadline, including tombstones.
func (p *Pool) Acquire(ctx context.Context, request Request) (Lease, error) {
	ctx, finish, err := p.begin(ctx)
	if err != nil {
		return Lease{}, err
	}
	defer finish()
	if !validID(request.RequestID) || !validID(request.AccountID) || !validID(request.Purpose) || request.Deadline.IsZero() {
		return Lease{}, ErrInvalidRequest
	}
	p.mu.Lock()
	now := time.Now()
	p.purgeLocked(now)
	lease, replay, err := p.acquireReplayLocked(request)
	if !replay {
		switch {
		case p.closed:
			err = ErrClosed
		case !request.Deadline.After(now):
			err = ErrExpired
		case request.Deadline.After(now.Add(p.maxTTL)):
			err = ErrInvalidRequest
		default:
			_, accountAllowed := p.accounts[request.AccountID]
			_, purposeAllowed := p.purposes[request.Purpose]
			if !accountAllowed || !purposeAllowed || p.cooldowns[request.AccountID].After(now) {
				err = ErrUnavailable
			} else if len(p.leases) >= p.maxLeases || len(p.requests) >= p.maxRequests {
				err = ErrCapacity
			}
		}
	}
	p.mu.Unlock()
	if err != nil {
		return Lease{}, err
	}
	if replay {
		return lease, p.checkCurrent(ctx, lease)
	}
	snapshot, credential, expiry, captureErr := p.capture(ctx, request.AccountID, request.Deadline)
	var reference [32]byte
	if captureErr == nil {
		if _, err := rand.Read(reference[:]); err != nil {
			return Lease{}, ErrUnavailable
		}
	}
	p.mu.Lock()
	if err := p.contextErrorLocked(ctx); err != nil {
		p.mu.Unlock()
		return Lease{}, err
	}
	now = time.Now()
	p.purgeLocked(now)
	lease, replay, err = p.acquireReplayLocked(request)
	if replay {
		p.mu.Unlock()
		if err != nil {
			return Lease{}, err
		}
		return lease, p.checkCurrent(ctx, lease)
	}
	switch {
	case !request.Deadline.After(now):
		err = ErrExpired
	case captureErr != nil:
		err = captureErr
	case !expiry.After(now), p.cooldowns[request.AccountID].After(now):
		err = ErrUnavailable
	case len(p.leases) >= p.maxLeases || len(p.requests) >= p.maxRequests:
		err = ErrCapacity
	}
	if err != nil {
		p.mu.Unlock()
		return Lease{}, err
	}
	lease = Lease{Reference: hex.EncodeToString(reference[:]), Generation: 1,
		AccountID: request.AccountID, Purpose: request.Purpose, ExpiresAt: expiry}
	if _, collision := p.leases[lease.Reference]; collision {
		p.mu.Unlock()
		return Lease{}, ErrUnavailable
	}
	p.leases[lease.Reference] = &leaseRecord{lease: lease, deadline: request.Deadline,
		snapshot: snapshot, credential: credential, uses: make(map[uint64]context.CancelFunc)}
	p.requests[request.RequestID] = replayRecord{acquire: &request, result: lease, deadline: request.Deadline}
	p.mu.Unlock()
	return lease, nil
}

func (p *Pool) rotationReplayLocked(previous Lease, request RotationRequest) (Lease, bool, error) {
	replay, found := p.requests[request.RequestID]
	if !found {
		return Lease{}, false, nil
	}
	if replay.rotation == nil || *replay.rotation != request || !sameLease(replay.previous, previous) {
		return Lease{}, true, ErrConflict
	}
	_, err := p.currentLocked(replay.result, false)
	return replay.result, true, err
}

// Rotate replaces a generation only inside this pool's fixed account allowlist.
// It never extends the lease deadline or retries an upstream operation.
func (p *Pool) Rotate(ctx context.Context, previous Lease, request RotationRequest) (Lease, error) {
	ctx, finish, err := p.begin(ctx)
	if err != nil {
		return Lease{}, err
	}
	defer finish()
	if !validID(request.RequestID) || request.AccountID != "" && !validID(request.AccountID) {
		return Lease{}, ErrInvalidRequest
	}
	p.mu.Lock()
	p.purgeLocked(time.Now())
	result, replay, err := p.rotationReplayLocked(previous, request)
	if !replay {
		_, err = p.currentLocked(previous, true)
		if err == nil && request.AccountID != "" {
			if _, allowed := p.accounts[request.AccountID]; !allowed {
				err = ErrUnavailable
			}
		}
		if err == nil && len(p.requests) >= p.maxRequests {
			err = ErrCapacity
		}
	}
	p.mu.Unlock()
	if err != nil {
		return Lease{}, err
	}
	if replay {
		return result, p.checkCurrent(ctx, result)
	}
	candidates := p.ordered
	if request.AccountID != "" {
		candidates = []string{request.AccountID}
	}
	for _, account := range candidates {
		if request.AccountID == "" && account == previous.AccountID {
			continue
		}
		p.mu.Lock()
		result, replay, err = p.rotationReplayLocked(previous, request)
		if replay {
			p.mu.Unlock()
			if err != nil {
				return Lease{}, err
			}
			return result, p.checkCurrent(ctx, result)
		}
		_, err = p.currentLocked(previous, true)
		if err == nil {
			err = p.contextErrorLocked(ctx)
		}
		cooling := p.cooldowns[account].After(time.Now())
		p.mu.Unlock()
		if err != nil {
			return Lease{}, err
		}
		if cooling {
			continue
		}
		snapshot, credential, expiry, captureErr := p.capture(ctx, account, previous.ExpiresAt)
		p.mu.Lock()
		result, replay, err = p.rotationReplayLocked(previous, request)
		if replay {
			p.mu.Unlock()
			if err != nil {
				return Lease{}, err
			}
			return result, p.checkCurrent(ctx, result)
		}
		record, err := p.currentLocked(previous, true)
		if err == nil {
			err = p.contextErrorLocked(ctx)
		}
		if err != nil {
			p.mu.Unlock()
			return Lease{}, err
		}
		if captureErr != nil || !expiry.After(time.Now()) || p.cooldowns[account].After(time.Now()) {
			p.mu.Unlock()
			continue
		}
		if len(p.requests) >= p.maxRequests || previous.Generation == ^uint64(0) {
			p.mu.Unlock()
			return Lease{}, ErrCapacity
		}
		result = previous
		result.Generation++
		result.AccountID = account
		result.ExpiresAt = expiry
		cancelUses(record)
		record.lease, record.snapshot, record.credential = result, snapshot, credential
		p.requests[request.RequestID] = replayRecord{rotation: &request, previous: previous,
			result: result, deadline: record.deadline}
		p.mu.Unlock()
		return result, nil
	}
	return Lease{}, ErrUnavailable
}

// Use delivers material only to a trusted callback, with no mutex held. The
// callback must honor cancellation and must not retain or disclose credentials.
// A failed/stale result cannot undo upstream effects or retract delivered bytes.
func (p *Pool) Use(ctx context.Context, lease Lease, callback func(context.Context, Credential) error) error {
	ctx, finish, err := p.begin(ctx)
	if err != nil {
		return err
	}
	defer finish()
	if callback == nil {
		return ErrInvalidRequest
	}
	p.mu.Lock()
	record, err := p.currentLocked(lease, false)
	if err == nil {
		err = p.contextErrorLocked(ctx)
	}
	if err == nil && p.active >= p.maxInFlight {
		err = ErrCapacity
	}
	if err != nil {
		p.mu.Unlock()
		return err
	}
	callCtx, cancel := context.WithDeadline(ctx, lease.ExpiresAt)
	p.nextUse++
	id := p.nextUse
	record.uses[id] = cancel
	p.active++
	credential := record.credential
	p.mu.Unlock()
	defer func() {
		cancel()
		p.mu.Lock()
		delete(record.uses, id)
		p.active--
		p.mu.Unlock()
	}()
	if err := p.checkCurrent(callCtx, lease); err != nil {
		return err
	}
	operationErr := callback(callCtx, credential)
	if err := p.checkCurrent(callCtx, lease); err != nil {
		return err
	}
	if operationErr != nil {
		return ErrOperation
	}
	return nil
}

// Revoke invalidates this lifecycle and cancels all of its pending uses.
func (p *Pool) Revoke(ctx context.Context, lease Lease) error {
	ctx, finish, err := p.begin(ctx)
	if err != nil {
		return err
	}
	defer finish()
	p.mu.Lock()
	defer p.mu.Unlock()
	record, err := p.currentLocked(lease, true)
	if errors.Is(err, ErrRevoked) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := p.contextErrorLocked(ctx); err != nil {
		return err
	}
	record.revoked = true
	record.snapshot = nil
	record.credential = Credential{}
	cancelUses(record)
	return nil
}

// Cooldown extends the scoped account's reset deadline, cancels its pending
// uses, and leaves each lease eligible to rotate within the same scope.
func (p *Pool) Cooldown(ctx context.Context, lease Lease, until time.Time) error {
	ctx, finish, err := p.begin(ctx)
	if err != nil {
		return err
	}
	defer finish()
	if !until.After(time.Now()) {
		return ErrInvalidRequest
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, err := p.currentLocked(lease, true); err != nil {
		return err
	}
	if err := p.contextErrorLocked(ctx); err != nil {
		return err
	}
	if until.After(p.cooldowns[lease.AccountID]) {
		p.cooldowns[lease.AccountID] = until
	}
	for _, record := range p.leases {
		if record.lease.AccountID == lease.AccountID {
			cancelUses(record)
		}
	}
	return nil
}

// Availability exposes only this pool's opaque IDs and coarse eligibility.
// It is advisory: acquisition and delivery revalidate their captured sources.
func (p *Pool) Availability(ctx context.Context, purpose string) ([]AccountStatus, error) {
	ctx, finish, err := p.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer finish()
	if _, allowed := p.purposes[purpose]; !allowed {
		return nil, ErrUnavailable
	}
	statuses := make([]AccountStatus, 0, len(p.ordered))
	for _, account := range p.ordered {
		p.mu.Lock()
		err := p.contextErrorLocked(ctx)
		until := p.cooldowns[account]
		p.mu.Unlock()
		if err != nil {
			return nil, err
		}
		status := AccountStatus{AccountID: account, State: "unavailable"}
		if until.After(time.Now()) {
			status.State, status.CooldownUntil = "cooldown", until
		} else {
			_, _, _, captureErr := p.capture(ctx, account, time.Now().Add(p.maxTTL))
			p.mu.Lock()
			err = p.contextErrorLocked(ctx)
			until = p.cooldowns[account]
			p.mu.Unlock()
			if err != nil {
				return nil, err
			}
			if until.After(time.Now()) {
				status.State, status.CooldownUntil = "cooldown", until
			} else if captureErr == nil {
				status.State = "ready"
			}
		}
		statuses = append(statuses, status)
	}
	return statuses, nil
}

// Shutdown stops admission, cancels all admitted operations, and joins source
// work and callbacks. It is repeatable after a timeout. Trusted work that ignores
// cancellation can delay completion; the supplied context bounds the wait.
func (p *Pool) Shutdown(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalidRequest
	}
	p.mu.Lock()
	if !p.closed {
		p.closed = true
		for _, cancel := range p.operations {
			cancel()
		}
		for _, record := range p.leases {
			cancelUses(record)
			record.snapshot = nil
			record.credential = Credential{}
		}
	}
	p.closeDrainedLocked()
	drained := p.drained
	p.mu.Unlock()
	select {
	case <-drained:
		return nil
	default:
	}
	select {
	case <-drained:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
