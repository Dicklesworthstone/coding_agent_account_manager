package credentiallease

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

type leaseTestRecord struct {
	data       []byte
	expires    time.Time
	generation uint64
	captureErr error
	checkErr   error
}

type leaseTestSource struct {
	mu       sync.Mutex
	records  map[string]leaseTestRecord
	captures []string
}

func newLeaseTestSource() *leaseTestSource {
	return &leaseTestSource{records: make(map[string]leaseTestRecord)}
}

func (s *leaseTestSource) put(account, secret string, expiry time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prior := s.records[account]
	s.records[account] = leaseTestRecord{
		data:       []byte(secret),
		expires:    expiry,
		generation: prior.generation + 1,
	}
}

func (s *leaseTestSource) Capture(ctx context.Context, account string) (Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.captures = append(s.captures, account)
	record, ok := s.records[account]
	if !ok {
		return nil, errors.New("private source path /secret/unavailable/account")
	}
	if record.captureErr != nil {
		return nil, record.captureErr
	}
	return &leaseTestSnapshot{
		source:     s,
		account:    account,
		generation: record.generation,
		data:       append([]byte(nil), record.data...),
		expires:    record.expires,
	}, nil
}

func (s *leaseTestSource) captured() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.captures...)
}

func (s *leaseTestSource) failCapture(account string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.records[account]
	record.captureErr = err
	s.records[account] = record
}

func (s *leaseTestSource) failCheck(account string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.records[account]
	record.checkErr = err
	s.records[account] = record
}

type leaseTestSnapshot struct {
	source     *leaseTestSource
	account    string
	generation uint64
	data       []byte
	expires    time.Time
}

func (s *leaseTestSnapshot) Credential() Credential {
	return NewCredential("synthetic", "api-key", s.data)
}

func (s *leaseTestSnapshot) ExpiresAt() time.Time { return s.expires }

func (s *leaseTestSnapshot) Check(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.source.mu.Lock()
	defer s.source.mu.Unlock()
	record, ok := s.source.records[s.account]
	if !ok || record.generation != s.generation {
		return errors.New("changed /private/vault/SECRET-SOURCE-MARKER")
	}
	return record.checkErr
}

func leaseTestConfig(scope string, accounts ...string) Config {
	return Config{
		Scope:       scope,
		Pool:        "completion-pool",
		Accounts:    accounts,
		Purposes:    []string{"completion", "edit"},
		MaxTTL:      time.Hour,
		MaxLeases:   16,
		MaxRequests: 64,
		MaxInFlight: 16,
	}
}

func newLeaseTestPool(t *testing.T, cfg Config, source Source) *Pool {
	t.Helper()
	pool, err := New(cfg, source)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := pool.Shutdown(ctx); err != nil {
			t.Errorf("shutdown: %v", err)
		}
	})
	return pool
}

func leaseTestRequest(id, account string) Request {
	return Request{
		RequestID: id,
		AccountID: account,
		Purpose:   "completion",
		Deadline:  time.Now().Add(10 * time.Minute),
	}
}

func acquireLease(t *testing.T, pool *Pool, request Request) Lease {
	t.Helper()
	lease, err := pool.Acquire(context.Background(), request)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	if lease.Reference == "" || lease.Generation == 0 {
		t.Fatalf("missing opaque reference or generation: %+v", lease)
	}
	return lease
}

func useLeaseValue(t *testing.T, pool *Pool, lease Lease) string {
	t.Helper()
	var value string
	if err := pool.Use(context.Background(), lease, func(_ context.Context, credential Credential) error {
		value = string(credential.Bytes())
		return nil
	}); err != nil {
		t.Fatalf("use: %v", err)
	}
	return value
}

func sameTestLease(a, b Lease) bool {
	return a.Reference == b.Reference && a.Generation == b.Generation &&
		a.AccountID == b.AccountID && a.Purpose == b.Purpose &&
		a.ExpiresAt.Equal(b.ExpiresAt)
}

func awaitLeaseError(t *testing.T, ch <-chan error) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(3 * time.Second):
		t.Fatal("operation did not finish")
		return nil
	}
}

func awaitLeaseSignal(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(3 * time.Second):
		t.Fatal("operation did not reach its synchronization point")
	}
}

func TestLeaseScopeIsolationIncludesRotationAndCooldown(t *testing.T) {
	ctx := context.Background()
	expiry := time.Now().Add(time.Hour)
	aSource := newLeaseTestSource()
	aSource.put("a", "TENANT-A-SECRET", expiry)
	aSource.put("a-backup", "TENANT-A-BACKUP", expiry)
	aSource.put("b-private", "TENANT-B-SECRET", expiry)
	bSource := newLeaseTestSource()
	bSource.put("b-private", "TENANT-B-SECRET", expiry)
	a := newLeaseTestPool(t, leaseTestConfig("tenant-a", "a", "a-backup"), aSource)
	b := newLeaseTestPool(t, leaseTestConfig("tenant-b", "b-private"), bSource)

	first := acquireLease(t, a, leaseTestRequest("a-request", "a"))
	other := acquireLease(t, b, leaseTestRequest("b-request", "b-private"))
	if got := useLeaseValue(t, a, first); got != "TENANT-A-SECRET" {
		t.Fatalf("wrong scoped credential: %q", got)
	}
	if _, err := a.Acquire(ctx, leaseTestRequest("forbidden", "b-private")); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("out-of-scope acquire: %v", err)
	}
	called := false
	if err := b.Use(ctx, first, func(context.Context, Credential) error {
		called = true
		return nil
	}); !errors.Is(err, ErrStale) || called {
		t.Fatalf("foreign reference accepted: err=%v called=%t", err, called)
	}
	if _, err := a.Rotate(ctx, first, RotationRequest{RequestID: "bad-rotation", AccountID: "b-private"}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("out-of-scope rotation: %v", err)
	}
	until := time.Now().Add(30 * time.Minute)
	if err := a.Cooldown(ctx, first, until); err != nil {
		t.Fatal(err)
	}
	second, err := a.Rotate(ctx, first, RotationRequest{RequestID: "a-rotation"})
	if err != nil {
		t.Fatal(err)
	}
	if second.AccountID != "a-backup" {
		t.Fatalf("replacement escaped the authorized pool: %+v", second)
	}
	if got := useLeaseValue(t, a, second); got != "TENANT-A-BACKUP" {
		t.Fatalf("wrong replacement: %q", got)
	}
	if err := a.Cooldown(ctx, second, until); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Rotate(ctx, second, RotationRequest{RequestID: "exhausted"}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("exhausted scope borrowed an account: %v", err)
	}
	statuses, err := a.Availability(ctx, "completion")
	if err != nil {
		t.Fatal(err)
	}
	if len(statuses) != 2 {
		t.Fatalf("availability exposed extra accounts: %+v", statuses)
	}
	for _, status := range statuses {
		if status.State != "cooldown" || !status.CooldownUntil.Equal(until) {
			t.Fatalf("scoped cooldown not preserved: %+v", status)
		}
	}
	if got := useLeaseValue(t, b, other); got != "TENANT-B-SECRET" {
		t.Fatalf("other tenant was affected: %q", got)
	}
	otherStatuses, err := b.Availability(ctx, "completion")
	if err != nil || len(otherStatuses) != 1 || otherStatuses[0].State != "ready" {
		t.Fatalf("cooldown leaked into another scope: %+v, %v", otherStatuses, err)
	}
	for _, account := range aSource.captured() {
		if account == "b-private" {
			t.Fatal("unauthorized source was inspected")
		}
	}
	encoded, err := json.Marshal(statuses)
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{"b-private", "TENANT-B-SECRET", "TENANT-A-SECRET", "TENANT-A-BACKUP"} {
		if strings.Contains(string(encoded), marker) {
			t.Fatalf("availability disclosed private material: %s", encoded)
		}
	}
}

func TestLeaseAuthorizationConfigurationIsCopied(t *testing.T) {
	source := newLeaseTestSource()
	source.put("a", "AUTHORIZED", time.Now().Add(time.Hour))
	source.put("b", "UNAUTHORIZED", time.Now().Add(time.Hour))
	cfg := leaseTestConfig("scope", "a")
	pool := newLeaseTestPool(t, cfg, source)
	cfg.Accounts[0] = "b"
	cfg.Purposes[0] = "forbidden"
	if _, err := pool.Acquire(context.Background(), leaseTestRequest("a", "a")); err != nil {
		t.Fatalf("caller changed the original allowlist: %v", err)
	}
	if _, err := pool.Acquire(context.Background(), leaseTestRequest("b", "b")); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("mutated input broadened the account allowlist: %v", err)
	}
	before := len(source.captured())
	if _, err := pool.Availability(context.Background(), "forbidden"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("mutated input broadened the purpose allowlist: %v", err)
	}
	if len(source.captured()) != before {
		t.Fatal("an unauthorized purpose inspected credential sources")
	}
}

func TestLeaseAcquireReplayBindsOriginalRequest(t *testing.T) {
	source := newLeaseTestSource()
	expiry := time.Now().Add(time.Hour)
	source.put("a", "A", expiry)
	source.put("b", "B", expiry)
	pool := newLeaseTestPool(t, leaseTestConfig("scope", "a", "b"), source)
	request := leaseTestRequest("request", "a")
	first := acquireLease(t, pool, request)
	replay := acquireLease(t, pool, request)
	if !sameTestLease(first, replay) {
		t.Fatal("replayed acquisition minted a new lease")
	}
	tests := []struct {
		name   string
		mutate func(*Request)
	}{
		{"account", func(r *Request) { r.AccountID = "b" }},
		{"purpose", func(r *Request) { r.Purpose = "edit" }},
		{"deadline", func(r *Request) { r.Deadline = r.Deadline.Add(time.Minute) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			changed := request
			test.mutate(&changed)
			if _, err := pool.Acquire(context.Background(), changed); !errors.Is(err, ErrConflict) {
				t.Fatalf("replay accepted a different %s: %v", test.name, err)
			}
		})
	}
	if got := useLeaseValue(t, pool, first); got != "A" {
		t.Fatalf("failed replay altered the lease: %q", got)
	}
	if err := pool.Revoke(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Acquire(context.Background(), request); !errors.Is(err, ErrRevoked) {
		t.Fatalf("replay resurrected a revoked lease: %v", err)
	}
}

func TestLeaseConcurrentAcquireReplaysOneLifecycle(t *testing.T) {
	source := newLeaseTestSource()
	source.put("a", "A", time.Now().Add(time.Hour))
	pool := newLeaseTestPool(t, leaseTestConfig("scope", "a"), source)
	request := leaseTestRequest("same-request", "a")
	start := make(chan struct{})
	type result struct {
		lease Lease
		err   error
	}
	results := make(chan result, 12)
	for i := 0; i < cap(results); i++ {
		go func() {
			<-start
			lease, err := pool.Acquire(context.Background(), request)
			results <- result{lease: lease, err: err}
		}()
	}
	close(start)
	var first Lease
	for i := 0; i < cap(results); i++ {
		select {
		case got := <-results:
			if got.err != nil {
				t.Fatalf("concurrent replay: %v", got.err)
			}
			if i == 0 {
				first = got.lease
			} else if !sameTestLease(first, got.lease) {
				t.Fatal("concurrent replay published another lifecycle")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("concurrent acquisition did not finish")
		}
	}
}

func TestLeaseRotationReplayCannotUndoLaterRotation(t *testing.T) {
	ctx := context.Background()
	source := newLeaseTestSource()
	source.put("a", "A", time.Now().Add(time.Hour))
	source.put("b", "B", time.Now().Add(time.Hour))
	pool := newLeaseTestPool(t, leaseTestConfig("scope", "a", "b"), source)
	request := leaseTestRequest("acquire", "a")
	first := acquireLease(t, pool, request)
	rotation := RotationRequest{RequestID: "rotation-one", AccountID: "b"}
	second, err := pool.Rotate(ctx, first, rotation)
	if err != nil {
		t.Fatal(err)
	}
	if second.Reference != first.Reference || second.Generation <= first.Generation ||
		second.AccountID != "b" || second.Purpose != first.Purpose || second.ExpiresAt.After(first.ExpiresAt) {
		t.Fatalf("rotation changed scope or extended the lease: first=%+v second=%+v", first, second)
	}
	replay, err := pool.Rotate(ctx, first, rotation)
	if err != nil || !sameTestLease(second, replay) {
		t.Fatalf("lost rotation acknowledgement was not replayable: %+v, %v", replay, err)
	}
	if _, err := pool.Rotate(ctx, first, RotationRequest{RequestID: rotation.RequestID, AccountID: "a"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("rotation request ID accepted different input: %v", err)
	}
	if current := acquireLease(t, pool, request); !sameTestLease(current, second) {
		t.Fatal("acquire replay did not return the existing lifecycle's current generation")
	}
	third, err := pool.Rotate(ctx, second, RotationRequest{RequestID: "rotation-two", AccountID: "a"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Rotate(ctx, first, rotation); !errors.Is(err, ErrStale) {
		t.Fatalf("old rotation replay restored a superseded generation: %v", err)
	}
	called := false
	if err := pool.Use(ctx, second, func(context.Context, Credential) error {
		called = true
		return nil
	}); !errors.Is(err, ErrStale) || called {
		t.Fatalf("superseded lease was usable: %v, called=%t", err, called)
	}
	if got := useLeaseValue(t, pool, third); got != "A" {
		t.Fatalf("failed stale request changed current selection: %q", got)
	}
}

func TestLeaseDeadlineAdmissionAndCredentialExpiry(t *testing.T) {
	ctx := context.Background()
	source := newLeaseTestSource()
	expiry := time.Now().Add(500 * time.Millisecond)
	source.put("a", "A", expiry)
	cfg := leaseTestConfig("scope", "a")
	cfg.MaxTTL = time.Minute
	pool := newLeaseTestPool(t, cfg, source)

	past := Request{RequestID: "past", AccountID: "a", Purpose: "completion", Deadline: time.Now().Add(-time.Second)}
	if _, err := pool.Acquire(ctx, past); !errors.Is(err, ErrExpired) {
		t.Fatalf("past deadline: %v", err)
	}
	excessive := Request{RequestID: "too-long", AccountID: "a", Purpose: "completion", Deadline: time.Now().Add(time.Hour)}
	if _, err := pool.Acquire(ctx, excessive); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("unbounded deadline: %v", err)
	}
	if len(source.captured()) != 0 {
		t.Fatal("inadmissible deadlines reached the source")
	}
	request := Request{RequestID: "bounded", AccountID: "a", Purpose: "completion", Deadline: time.Now().Add(30 * time.Second)}
	lease := acquireLease(t, pool, request)
	if !lease.ExpiresAt.Equal(expiry) {
		t.Fatalf("lease outlives known access expiry: got %s want %s", lease.ExpiresAt, expiry)
	}
	timer := time.NewTimer(time.Until(expiry) + time.Millisecond)
	defer timer.Stop()
	<-timer.C
	source.put("a", "NEW-LOGIN", time.Now().Add(time.Hour))
	if _, err := pool.Acquire(ctx, request); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired lifecycle was recreated after a source change: %v", err)
	}
	called := false
	if err := pool.Use(ctx, lease, func(context.Context, Credential) error {
		called = true
		return nil
	}); !errors.Is(err, ErrExpired) || called {
		t.Fatalf("expired lease delivered credentials: %v, called=%t", err, called)
	}
}

func TestLeaseExpiryCancelsPendingUseAndRejectsLateSuccess(t *testing.T) {
	source := newLeaseTestSource()
	source.put("a", "A", time.Now().Add(time.Hour))
	pool := newLeaseTestPool(t, leaseTestConfig("scope", "a"), source)
	request := leaseTestRequest("expires-during-use", "a")
	request.Deadline = time.Now().Add(time.Second)
	lease := acquireLease(t, pool, request)
	callbackDone := make(chan error, 1)
	useDone := make(chan error, 1)
	go func() {
		useDone <- pool.Use(context.Background(), lease, func(ctx context.Context, _ Credential) error {
			deadline, ok := ctx.Deadline()
			if !ok || !deadline.Equal(lease.ExpiresAt) {
				callbackDone <- errors.New("callback deadline is not bounded by its lease")
				return nil
			}
			<-ctx.Done()
			callbackDone <- ctx.Err()
			return nil
		})
	}()
	if err := awaitLeaseError(t, callbackDone); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("lease expiry did not cancel the pending callback: %v", err)
	}
	if err := awaitLeaseError(t, useDone); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired operation reported success after its callback returned: %v", err)
	}
	if _, err := pool.Acquire(context.Background(), request); !errors.Is(err, ErrExpired) {
		t.Fatalf("pending-use expiry admitted an acquisition replay: %v", err)
	}
}

func TestLeaseSourceChangesAreCheckedBeforeAndAfterUse(t *testing.T) {
	t.Run("before callback", func(t *testing.T) {
		source := newLeaseTestSource()
		expiry := time.Now().Add(time.Hour)
		source.put("a", "SAME-BYTES", expiry)
		pool := newLeaseTestPool(t, leaseTestConfig("scope", "a"), source)
		lease := acquireLease(t, pool, leaseTestRequest("acquire", "a"))
		source.put("a", "SAME-BYTES", expiry)
		called := false
		if err := pool.Use(context.Background(), lease, func(context.Context, Credential) error {
			called = true
			return nil
		}); !errors.Is(err, ErrStale) || called {
			t.Fatalf("changed source reached callback: %v, called=%t", err, called)
		}
	})
	t.Run("during callback", func(t *testing.T) {
		source := newLeaseTestSource()
		source.put("a", "A", time.Now().Add(time.Hour))
		pool := newLeaseTestPool(t, leaseTestConfig("scope", "a"), source)
		lease := acquireLease(t, pool, leaseTestRequest("acquire", "a"))
		err := pool.Use(context.Background(), lease, func(_ context.Context, credential Credential) error {
			if string(credential.Bytes()) != "A" {
				return errors.New("incorrect selected source")
			}
			source.put("a", "REPLACEMENT", time.Now().Add(time.Hour))
			return nil
		})
		if !errors.Is(err, ErrStale) {
			t.Fatalf("changed source reported successful completion: %v", err)
		}
	})
}

func TestLeaseRotationCancelsPendingUseAndRejectsLateSuccess(t *testing.T) {
	source := newLeaseTestSource()
	source.put("a", "A", time.Now().Add(time.Hour))
	source.put("b", "B", time.Now().Add(time.Hour))
	pool := newLeaseTestPool(t, leaseTestConfig("scope", "a", "b"), source)
	first := acquireLease(t, pool, leaseTestRequest("acquire", "a"))
	entered, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(release) }) })
	done := make(chan error, 1)
	go func() {
		done <- pool.Use(context.Background(), first, func(ctx context.Context, _ Credential) error {
			close(entered)
			<-ctx.Done()
			close(canceled)
			<-release
			return nil
		})
	}()
	awaitLeaseSignal(t, entered)
	next, err := pool.Rotate(context.Background(), first, RotationRequest{RequestID: "rotate", AccountID: "b"})
	if err != nil {
		t.Fatal(err)
	}
	awaitLeaseSignal(t, canceled)
	if got := useLeaseValue(t, pool, next); got != "B" {
		t.Fatalf("new generation did not select B: %q", got)
	}
	once.Do(func() { close(release) })
	if err := awaitLeaseError(t, done); !errors.Is(err, ErrStale) {
		t.Fatalf("old operation reported success after rotation: %v", err)
	}
}

func TestLeaseRevokeCancelsPendingUseAndPreventsReplay(t *testing.T) {
	source := newLeaseTestSource()
	source.put("a", "A", time.Now().Add(time.Hour))
	pool := newLeaseTestPool(t, leaseTestConfig("scope", "a"), source)
	request := leaseTestRequest("acquire", "a")
	lease := acquireLease(t, pool, request)
	entered, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(release) }) })
	done := make(chan error, 1)
	go func() {
		done <- pool.Use(context.Background(), lease, func(ctx context.Context, _ Credential) error {
			close(entered)
			<-ctx.Done()
			close(canceled)
			<-release
			return nil
		})
	}()
	awaitLeaseSignal(t, entered)
	if err := pool.Revoke(context.Background(), lease); err != nil {
		t.Fatal(err)
	}
	awaitLeaseSignal(t, canceled)
	if _, err := pool.Acquire(context.Background(), request); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked request was renewed: %v", err)
	}
	once.Do(func() { close(release) })
	if err := awaitLeaseError(t, done); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked operation reported success: %v", err)
	}
}

func TestLeaseUseCallbackMayReenterPool(t *testing.T) {
	source := newLeaseTestSource()
	source.put("a", "A", time.Now().Add(time.Hour))
	pool := newLeaseTestPool(t, leaseTestConfig("scope", "a"), source)
	lease := acquireLease(t, pool, leaseTestRequest("acquire", "a"))
	done := make(chan error, 1)
	go func() {
		done <- pool.Use(context.Background(), lease, func(ctx context.Context, _ Credential) error {
			if _, err := pool.Availability(ctx, "completion"); err != nil {
				return err
			}
			return pool.Revoke(ctx, lease)
		})
	}()
	if err := awaitLeaseError(t, done); !errors.Is(err, ErrRevoked) {
		t.Fatalf("reentrant revocation failed or callback ran under the pool lock: %v", err)
	}
}

func TestLeaseShutdownCancelsAndJoinsPendingOperations(t *testing.T) {
	source := newLeaseTestSource()
	source.put("a", "A", time.Now().Add(time.Hour))
	pool := newLeaseTestPool(t, leaseTestConfig("scope", "a"), source)
	lease := acquireLease(t, pool, leaseTestRequest("acquire", "a"))
	entered, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(release) }) })
	useDone := make(chan error, 1)
	go func() {
		useDone <- pool.Use(context.Background(), lease, func(ctx context.Context, _ Credential) error {
			close(entered)
			<-ctx.Done()
			close(canceled)
			<-release
			return nil
		})
	}()
	awaitLeaseSignal(t, entered)
	shutdownCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	shutdownDone := make(chan error, 1)
	go func() { shutdownDone <- pool.Shutdown(shutdownCtx) }()
	awaitLeaseSignal(t, canceled)
	cancel()
	if err := awaitLeaseError(t, shutdownDone); !errors.Is(err, context.Canceled) {
		t.Fatalf("shutdown claimed to join an unfinished callback: %v", err)
	}
	if _, err := pool.Acquire(context.Background(), leaseTestRequest("after-close", "a")); !errors.Is(err, ErrClosed) {
		t.Fatalf("shutdown admitted new work: %v", err)
	}
	once.Do(func() { close(release) })
	if err := awaitLeaseError(t, useDone); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed operation reported success: %v", err)
	}
	if err := pool.Shutdown(context.Background()); err != nil {
		t.Fatalf("completed shutdown was not idempotent: %v", err)
	}
}

func TestLeaseCapacityBoundsReplayAndPendingUses(t *testing.T) {
	t.Run("leases", func(t *testing.T) {
		source := newLeaseTestSource()
		source.put("a", "A", time.Now().Add(time.Hour))
		cfg := leaseTestConfig("scope", "a")
		cfg.MaxLeases = 1
		pool := newLeaseTestPool(t, cfg, source)
		request := leaseTestRequest("one", "a")
		first := acquireLease(t, pool, request)
		if replay := acquireLease(t, pool, request); !sameTestLease(first, replay) {
			t.Fatal("capacity handling broke idempotent replay")
		}
		if _, err := pool.Acquire(context.Background(), leaseTestRequest("two", "a")); !errors.Is(err, ErrCapacity) {
			t.Fatalf("lease capacity was not enforced: %v", err)
		}
	})
	t.Run("requests", func(t *testing.T) {
		source := newLeaseTestSource()
		source.put("a", "A", time.Now().Add(time.Hour))
		source.put("b", "B", time.Now().Add(time.Hour))
		cfg := leaseTestConfig("scope", "a", "b")
		cfg.MaxLeases = 1
		cfg.MaxRequests = 2
		pool := newLeaseTestPool(t, cfg, source)
		first := acquireLease(t, pool, leaseTestRequest("one", "a"))
		second, err := pool.Rotate(context.Background(), first, RotationRequest{RequestID: "two", AccountID: "b"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Rotate(context.Background(), second, RotationRequest{RequestID: "three", AccountID: "a"}); !errors.Is(err, ErrCapacity) {
			t.Fatalf("replay memory capacity was not enforced: %v", err)
		}
		if got := useLeaseValue(t, pool, second); got != "B" {
			t.Fatalf("capacity rejection changed selection: %q", got)
		}
	})
	t.Run("in flight", func(t *testing.T) {
		source := newLeaseTestSource()
		source.put("a", "A", time.Now().Add(time.Hour))
		cfg := leaseTestConfig("scope", "a")
		cfg.MaxInFlight = 1
		pool := newLeaseTestPool(t, cfg, source)
		lease := acquireLease(t, pool, leaseTestRequest("one", "a"))
		entered, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		t.Cleanup(func() { once.Do(func() { close(release) }) })
		done := make(chan error, 1)
		go func() {
			done <- pool.Use(context.Background(), lease, func(context.Context, Credential) error {
				close(entered)
				<-release
				return nil
			})
		}()
		awaitLeaseSignal(t, entered)
		called := false
		if err := pool.Use(context.Background(), lease, func(context.Context, Credential) error {
			called = true
			return nil
		}); !errors.Is(err, ErrCapacity) || called {
			t.Fatalf("pending-use capacity was not enforced: %v, called=%t", err, called)
		}
		once.Do(func() { close(release) })
		if err := awaitLeaseError(t, done); err != nil {
			t.Fatal(err)
		}
		if got := useLeaseValue(t, pool, lease); got != "A" {
			t.Fatalf("finished operation did not release its slot: %q", got)
		}
	})
}

func TestLeaseErrorsAndRenderingDoNotDiscloseCredentials(t *testing.T) {
	const marker = "SECRET-TOKEN-AND-PATH-MARKER"
	source := newLeaseTestSource()
	source.put("a", marker, time.Now().Add(time.Hour))
	pool := newLeaseTestPool(t, leaseTestConfig("scope", "a"), source)
	lease := acquireLease(t, pool, leaseTestRequest("one", "a"))
	err := pool.Use(context.Background(), lease, func(context.Context, Credential) error {
		return fmt.Errorf("upstream echoed %s", marker)
	})
	if !errors.Is(err, ErrOperation) || strings.Contains(fmt.Sprint(err), marker) {
		t.Fatalf("operation error leaked private diagnostics: %v", err)
	}
	source.failCheck("a", fmt.Errorf("cannot read /private/%s", marker))
	err = pool.Use(context.Background(), lease, func(context.Context, Credential) error {
		t.Fatal("unavailable source reached callback")
		return nil
	})
	if !errors.Is(err, ErrStale) || strings.Contains(fmt.Sprint(err), marker) {
		t.Fatalf("source check error leaked private diagnostics: %v", err)
	}
	source.failCheck("a", nil)
	source.failCapture("a", fmt.Errorf("cannot capture /private/%s", marker))
	_, err = pool.Acquire(context.Background(), leaseTestRequest("two", "a"))
	if !errors.Is(err, ErrUnavailable) || strings.Contains(fmt.Sprint(err), marker) {
		t.Fatalf("source capture error leaked private diagnostics: %v", err)
	}
	statuses, err := pool.Availability(context.Background(), "completion")
	if err != nil || len(statuses) != 1 || statuses[0].State != "unavailable" {
		t.Fatalf("unavailable source was not reported conservatively: %+v, %v", statuses, err)
	}
	payload := []byte(marker)
	credential := NewCredential("synthetic", "api-key", payload)
	payload[0] = 'X'
	copyOut := credential.Bytes()
	copyOut[0] = 'Y'
	if !bytes.Equal(credential.Bytes(), []byte(marker)) {
		t.Fatal("credential aliases caller-controlled memory")
	}
	if credential.Provider() != "synthetic" || credential.Method() != "api-key" {
		t.Fatal("credential lost its selected provider or method")
	}
	for _, object := range []any{credential, lease, statuses} {
		jsonValue, err := json.Marshal(object)
		if err != nil {
			t.Fatal(err)
		}
		for _, rendered := range []string{fmt.Sprint(object), fmt.Sprintf("%+v", object), fmt.Sprintf("%#v", object), string(jsonValue)} {
			if strings.Contains(rendered, marker) || strings.Contains(rendered, lease.Reference) {
				t.Fatalf("default rendering leaked a credential or bearer reference: %s", rendered)
			}
		}
	}
}

func TestLeaseCanceledRequestsDoNotReadOrDeliverCredentials(t *testing.T) {
	source := newLeaseTestSource()
	source.put("a", "A", time.Now().Add(time.Hour))
	pool := newLeaseTestPool(t, leaseTestConfig("scope", "a"), source)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := pool.Acquire(ctx, leaseTestRequest("canceled", "a")); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled acquisition: %v", err)
	}
	if len(source.captured()) != 0 {
		t.Fatal("canceled acquisition read the source")
	}
	lease := acquireLease(t, pool, leaseTestRequest("live", "a"))
	called := false
	if err := pool.Use(ctx, lease, func(context.Context, Credential) error {
		called = true
		return nil
	}); !errors.Is(err, context.Canceled) || called {
		t.Fatalf("canceled use delivered credentials: %v, called=%t", err, called)
	}
}

func TestLeaseCooldownCancelsAllUsesOfOnlyThatScopedAccount(t *testing.T) {
	source := newLeaseTestSource()
	source.put("a", "A", time.Now().Add(time.Hour))
	source.put("b", "B", time.Now().Add(time.Hour))
	pool := newLeaseTestPool(t, leaseTestConfig("scope", "a", "b"), source)
	running := acquireLease(t, pool, leaseTestRequest("running", "a"))
	reporter := acquireLease(t, pool, leaseTestRequest("reporter", "a"))
	other := acquireLease(t, pool, leaseTestRequest("other", "b"))
	entered := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- pool.Use(context.Background(), running, func(ctx context.Context, _ Credential) error {
			close(entered)
			<-ctx.Done()
			return nil
		})
	}()
	awaitLeaseSignal(t, entered)
	until := time.Now().Add(30 * time.Minute)
	if err := pool.Cooldown(context.Background(), reporter, until); err != nil {
		t.Fatal(err)
	}
	if err := awaitLeaseError(t, done); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("another lease's pending use survived its account cooldown: %v", err)
	}
	if err := pool.Cooldown(context.Background(), reporter, until.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	statuses, err := pool.Availability(context.Background(), "completion")
	if err != nil {
		t.Fatal(err)
	}
	for _, status := range statuses {
		if status.AccountID == "a" && (status.State != "cooldown" || !status.CooldownUntil.Equal(until)) {
			t.Fatalf("a shorter report reduced the account cooldown: %+v", status)
		}
	}
	if got := useLeaseValue(t, pool, other); got != "B" {
		t.Fatalf("cooldown canceled a different account: %q", got)
	}
	if next, err := pool.Rotate(context.Background(), running, RotationRequest{RequestID: "recover"}); err != nil || next.AccountID != "b" {
		t.Fatalf("cooldown prevented recovery within the scoped pool: %+v, %v", next, err)
	}
}

func TestLeaseHandleFieldsCannotBeForged(t *testing.T) {
	source := newLeaseTestSource()
	source.put("a", "A", time.Now().Add(time.Hour))
	source.put("b", "B", time.Now().Add(time.Hour))
	pool := newLeaseTestPool(t, leaseTestConfig("scope", "a", "b"), source)
	request := leaseTestRequest("acquire", "a")
	lease := acquireLease(t, pool, request)
	tests := []struct {
		name   string
		mutate func(*Lease)
	}{
		{"reference", func(l *Lease) { l.Reference += "x" }},
		{"generation", func(l *Lease) { l.Generation++ }},
		{"account", func(l *Lease) { l.AccountID = "b" }},
		{"purpose", func(l *Lease) { l.Purpose = "edit" }},
		{"expiry", func(l *Lease) { l.ExpiresAt = l.ExpiresAt.Add(time.Minute) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			forged := lease
			test.mutate(&forged)
			called := false
			if err := pool.Use(context.Background(), forged, func(context.Context, Credential) error {
				called = true
				return nil
			}); !errors.Is(err, ErrStale) || called {
				t.Fatalf("forged handle was used: %v, called=%t", err, called)
			}
			if err := pool.Revoke(context.Background(), forged); !errors.Is(err, ErrStale) {
				t.Fatalf("forged handle revoked the real lease: %v", err)
			}
		})
	}
	if replay := acquireLease(t, pool, request); !sameTestLease(lease, replay) {
		t.Fatal("rejected forged handle changed the real lease")
	}
}

// Observing deadline preparation places the second acquisition after public
// admission without reaching into the provider's private operation registry.
type leaseAdmissionContext struct {
	context.Context
	ready chan struct{}
	once  sync.Once
}

func (c *leaseAdmissionContext) Deadline() (time.Time, bool) {
	c.once.Do(func() { close(c.ready) })
	return c.Context.Deadline()
}

type leaseBlockingSource struct {
	stage    string
	expires  time.Time
	entered  chan struct{}
	canceled chan struct{}
	release  chan struct{}
	mu       sync.Mutex
	calls    []string
}

func (s *leaseBlockingSource) Capture(ctx context.Context, account string) (Snapshot, error) {
	s.mu.Lock()
	s.calls = append(s.calls, account)
	s.mu.Unlock()
	if account != "held" {
		return nil, ErrUnavailable
	}
	if s.stage == "capture" {
		return nil, s.wait(ctx)
	}
	return &leaseBlockingSnapshot{source: s}, nil
}

func (s *leaseBlockingSource) wait(ctx context.Context) error {
	close(s.entered)
	<-ctx.Done()
	close(s.canceled)
	// Model bounded cleanup after cancellation. Shutdown must still join it.
	<-s.release
	return ctx.Err()
}

type leaseBlockingSnapshot struct{ source *leaseBlockingSource }

func (s *leaseBlockingSnapshot) Credential() Credential {
	return NewCredential("synthetic", "api-key", []byte("PRIVATE-SOURCE"))
}

func (s *leaseBlockingSnapshot) ExpiresAt() time.Time { return s.source.expires }
func (s *leaseBlockingSnapshot) Check(ctx context.Context) error {
	return s.source.wait(ctx)
}

func TestLeaseShutdownCancelsAndJoinsSourceWorkWithoutStartingQueuedReads(t *testing.T) {
	for _, stage := range []string{"capture", "check"} {
		t.Run(stage, func(t *testing.T) {
			source := &leaseBlockingSource{
				stage: stage, expires: time.Now().Add(time.Hour),
				entered: make(chan struct{}), canceled: make(chan struct{}), release: make(chan struct{}),
			}
			cfg := leaseTestConfig("scope", "held", "queued")
			cfg.MaxInFlight = 1
			pool := newLeaseTestPool(t, cfg, source)
			var once sync.Once
			t.Cleanup(func() { once.Do(func() { close(source.release) }) })
			firstDone := make(chan error, 1)
			go func() {
				_, err := pool.Acquire(context.Background(), leaseTestRequest("first", "held"))
				firstDone <- err
			}()
			awaitLeaseSignal(t, source.entered)

			queuedContext := &leaseAdmissionContext{Context: context.Background(), ready: make(chan struct{})}
			queuedDone := make(chan error, 1)
			go func() {
				_, err := pool.Acquire(queuedContext, leaseTestRequest("second", "queued"))
				queuedDone <- err
			}()
			awaitLeaseSignal(t, queuedContext.ready)
			shutdownContext, cancel := context.WithCancel(context.Background())
			defer cancel()
			shutdownDone := make(chan error, 1)
			go func() { shutdownDone <- pool.Shutdown(shutdownContext) }()
			awaitLeaseSignal(t, source.canceled)
			cancel()
			if err := awaitLeaseError(t, shutdownDone); !errors.Is(err, context.Canceled) {
				t.Fatalf("shutdown claimed to join unfinished source cleanup: %v", err)
			}
			if err := awaitLeaseError(t, queuedDone); !errors.Is(err, context.Canceled) && !errors.Is(err, ErrClosed) {
				t.Fatalf("queued acquisition did not stop at closure: %v", err)
			}
			once.Do(func() { close(source.release) })
			if err := awaitLeaseError(t, firstDone); !errors.Is(err, context.Canceled) && !errors.Is(err, ErrClosed) {
				t.Fatalf("in-flight source acquisition did not stop at closure: %v", err)
			}
			if err := pool.Shutdown(context.Background()); err != nil {
				t.Fatalf("source work did not drain after cleanup: %v", err)
			}
			source.mu.Lock()
			calls := append([]string(nil), source.calls...)
			source.mu.Unlock()
			if len(calls) != 1 || calls[0] != "held" {
				t.Fatalf("queued source work ran after closure: %v", calls)
			}
		})
	}
}
