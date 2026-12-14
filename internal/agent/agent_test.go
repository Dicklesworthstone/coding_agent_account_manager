package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/coordinator"
)

// fastDelivery retries quickly so tests exercise several attempts.
var fastDelivery = deliveryPolicy{Timeout: 2 * time.Second, InitialDelay: 5 * time.Millisecond, MaxDelay: 20 * time.Millisecond}

// fakeOAuth completes OAuth without a browser.
type fakeOAuth struct {
	code, account string
	err           error
	calls         atomic.Int32
}

func (f *fakeOAuth) CompleteOAuth(ctx context.Context, oauthURL string, accounts []string) (string, string, error) {
	f.calls.Add(1)
	if f.err != nil {
		return "", "", f.err
	}
	return f.code, f.account, nil
}

type oauthFunc func(context.Context, string, []string) (string, string, error)

func (f oauthFunc) CompleteOAuth(ctx context.Context, url string, accounts []string) (string, string, error) {
	return f(ctx, url, accounts)
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// acceptTestClaim supplies claims in tests concerned with delivery outcomes.
// Queue ownership and expiration are exercised against a real coordinator below.
func acceptTestClaim(t *testing.T, w http.ResponseWriter, r *http.Request) bool {
	t.Helper()
	if r.URL.Path != "/auth/claim" {
		return false
	}
	var claim struct {
		RequestID string `json:"request_id"`
		ClaimID   string `json:"claim_id"`
		URL       string `json:"url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&claim); err != nil || claim.RequestID == "" || claim.ClaimID == "" || claim.URL == "" {
		t.Errorf("invalid auth claim: %v", err)
		w.WriteHeader(http.StatusBadRequest)
		return true
	}
	w.Header().Set("X-Caam-Auth-Claim", "1")
	_ = json.NewEncoder(w).Encode(map[string]any{"request_id": claim.RequestID, "claim_id": claim.ClaimID, "valid_for_ms": 60000})
	return true
}

func TestOrganizationSpecificRequestDoesNotSelectByEmail(t *testing.T) {
	for _, mode := range []string{"single", "multiple coordinators"} {
		t.Run(mode, func(t *testing.T) {
			var response completion
			var completed atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if acceptTestClaim(t, w, r) {
					return
				}
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/auth/queue":
					w.Header().Set("X-Caam-Auth-Claim", "1")
					_ = json.NewEncoder(w).Encode([]pendingRequest{{ID: "organization-request", URL: "https://claude.ai/oauth/authorize?state=synthetic", LimitedAccount: "shared@example.test", LimitedAccountID: "same-account", LimitedOrganizationID: "team", LimitReset: "in 1h"}})
				case "/auth/complete":
					if err := json.NewDecoder(r.Body).Decode(&response); err != nil {
						t.Error(err)
					}
					completed.Add(1)
					_, _ = io.WriteString(w, `{"status":"accepted"}`)
				default:
					t.Errorf("unexpected endpoint %s", r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()
			oauth := &fakeOAuth{code: "must-not-authorize", account: "shared@example.test"}
			if mode == "single" {
				cfg := DefaultConfig()
				cfg.CoordinatorURL, cfg.Accounts, cfg.Logger = srv.URL, []string{"shared@example.test"}, discardLogger()
				a := New(cfg)
				a.client, a.oauth = srv.Client(), oauth
				a.checkPendingRequests(context.Background())
				if len(a.accountUsage) != 0 {
					t.Fatal("organization limit became an email-wide cooldown")
				}
			} else {
				cfg := DefaultMultiConfig()
				cfg.Accounts, cfg.Logger = []string{"shared@example.test"}, discardLogger()
				a := NewMulti(cfg)
				a.oauth = oauth
				a.checkCoordinator(context.Background(), &CoordinatorEndpoint{Name: "synthetic", URL: srv.URL, client: srv.Client()})
				a.inflight.Wait()
				if len(a.accountUsage) != 0 {
					t.Fatal("organization limit became an email-wide cooldown")
				}
			}
			if completed.Load() != 1 || oauth.calls.Load() != 0 || response.Code != "" || response.Account != "" || response.ClaimID == "" ||
				!strings.Contains(response.Error, "verified Claude organization") {
				t.Fatalf("unsafe organization selection: calls=%d, response=%+v", oauth.calls.Load(), response)
			}
		})
	}
}

func TestDeliverCompletionRetriesTransientFailures(t *testing.T) {
	var attempts atomic.Int32
	var bodies []string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(data))
		mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
		}
		switch attempts.Add(1) {
		case 1:
			w.WriteHeader(http.StatusServiceUnavailable)
		case 2:
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			w.Write([]byte(`{"status":"accepted","request_id":"r1"}`))
		}
	}))
	defer srv.Close()

	err := deliverCompletion(context.Background(), srv.Client(), srv.URL, "tok",
		completion{RequestID: "r1", Code: "CODE", Account: "a@example.com"}, fastDelivery, discardLogger())
	if err != nil {
		t.Fatalf("deliverCompletion: %v", err)
	}
	if attempts.Load() != 3 {
		t.Fatalf("attempts = %d, want 3", attempts.Load())
	}
	// Every attempt carries the identical payload the coordinator deduplicates on.
	for _, b := range bodies {
		if b != bodies[0] {
			t.Fatalf("payload changed between attempts: %q vs %q", b, bodies[0])
		}
	}
	if !strings.Contains(bodies[0], `"code":"CODE"`) || strings.Contains(bodies[0], `"error"`) {
		t.Fatalf("payload = %s", bodies[0])
	}
}

func TestDeliverCompletionStopsOnFinalRejection(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusNotFound, http.StatusConflict, http.StatusGone} {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			w.Write([]byte(`{"status":"error","error":"nope"}`))
		}))

		err := deliverCompletion(context.Background(), srv.Client(), srv.URL, "",
			completion{RequestID: "r1", Code: "CODE"}, fastDelivery, discardLogger())
		srv.Close()

		var rejected *DeliveryRejectedError
		if !errors.As(err, &rejected) || rejected.StatusCode != status || rejected.Message != "nope" {
			t.Errorf("status %d: err = %v, want DeliveryRejectedError", status, err)
		}
		if attempts.Load() != 1 {
			t.Errorf("status %d: attempts = %d, want 1 (final statuses are not retried)", status, attempts.Load())
		}
	}
}

func TestDeliverCompletionGivesUpAfterTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()

	policy := fastDelivery
	policy.Timeout = 60 * time.Millisecond
	start := time.Now()
	err := deliverCompletion(context.Background(), srv.Client(), srv.URL, "",
		completion{RequestID: "r1", Code: "CODE"}, policy, discardLogger())
	if err == nil {
		t.Fatal("expected failure when the coordinator never acknowledges")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("delivery ran %v, past its timeout", elapsed)
	}
}

func TestAgentReportsSuccessOnlyAfterAcknowledgement(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if acceptTestClaim(t, w, r) {
			return
		}
		w.WriteHeader(http.StatusGone)
		w.Write([]byte(`{"status":"error","error":"auth request is closed"}`))
	}))
	defer srv.Close()

	cfg := DefaultConfig()
	cfg.CoordinatorURL = srv.URL
	cfg.Logger = discardLogger()
	a := New(cfg)
	a.delivery = fastDelivery
	a.oauth = &fakeOAuth{code: "CODE", account: "a@example.com"}

	var completed, failed atomic.Int32
	a.OnAuthComplete = func(account, code string) { completed.Add(1) }
	a.OnAuthFailed = func(account string, err error) {
		var rejected *DeliveryRejectedError
		if !errors.As(err, &rejected) || rejected.StatusCode != http.StatusGone {
			t.Errorf("failure error = %v", err)
		}
		failed.Add(1)
	}

	a.processAuthRequest(context.Background(), pendingRequest{ID: "r1", URL: "https://claude.ai/oauth/authorize?x=1"})
	if completed.Load() != 0 || failed.Load() != 1 {
		t.Fatalf("completed=%d failed=%d; an unacknowledged code is a failure", completed.Load(), failed.Load())
	}
	a.mu.RLock()
	result := a.accountUsage["a@example.com"].LastResult
	a.mu.RUnlock()
	if result != "undelivered" {
		t.Fatalf("usage result = %q, want undelivered", result)
	}
}

func TestAgentReportsOAuthFailureToCoordinator(t *testing.T) {
	var got atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if acceptTestClaim(t, w, r) {
			return
		}
		data, _ := io.ReadAll(r.Body)
		got.Store(string(data))
		w.Write([]byte(`{"status":"accepted"}`))
	}))
	defer srv.Close()

	cfg := DefaultConfig()
	cfg.CoordinatorURL = srv.URL
	cfg.Logger = discardLogger()
	a := New(cfg)
	a.delivery = fastDelivery
	a.oauth = &fakeOAuth{err: errors.New("consent page changed")}

	a.processAuthRequest(context.Background(), pendingRequest{ID: "r1", URL: "https://claude.ai/oauth/authorize?x=1"})
	body, _ := got.Load().(string)
	if !strings.Contains(body, `"error":"consent page changed"`) || strings.Contains(body, `"code"`) {
		t.Fatalf("reported body = %q", body)
	}
}

type queuedPanes struct {
	mu      sync.Mutex
	codes   map[int][]string
	texts   map[int]string
	missing map[int]bool
}

func (p *queuedPanes) ListPanes(context.Context) ([]coordinator.Pane, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var panes []coordinator.Pane
	for _, id := range []int{1, 2} {
		if !p.missing[id] {
			panes = append(panes, coordinator.Pane{PaneID: id})
		}
	}
	return panes, nil
}

func (p *queuedPanes) GetText(_ context.Context, id, _ int) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.missing[id] {
		return "", errors.New("pane disappeared")
	}
	if text, ok := p.texts[id]; ok {
		return text, nil
	}
	return "Browse to https://claude.ai/oauth/authorize?state=pane-" + strconv.Itoa(id) + "\nPaste code here if prompted >", nil
}

func (p *queuedPanes) SendText(_ context.Context, id int, text string, _ bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.codes[id] = append(p.codes[id], text)
	return nil
}

func (p *queuedPanes) IsAvailable(context.Context) bool { return true }
func (p *queuedPanes) Backend() string                  { return "queue-test" }

func startQueuedCoordinator(t *testing.T, timeout time.Duration) (*coordinator.Coordinator, *queuedPanes, string) {
	t.Helper()
	panes := &queuedPanes{codes: make(map[int][]string)}
	cfg := coordinator.DefaultConfig()
	cfg.PaneClient, cfg.Logger = panes, discardLogger()
	cfg.PollInterval, cfg.AuthTimeout = 5*time.Millisecond, timeout
	coord := coordinator.New(cfg)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	api := coordinator.NewAPIServer(coord, "127.0.0.1", 0, discardLogger())
	go api.Serve(listener)
	ctx, cancel := context.WithCancel(context.Background())
	if err := coord.Start(ctx); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		coord.Stop()
		stopCtx, stopCancel := context.WithTimeout(context.Background(), time.Second)
		defer stopCancel()
		api.Shutdown(stopCtx)
	})
	for deadline := time.Now().Add(3 * time.Second); len(coord.GetQueuedRequests()) != 2; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("coordinator did not publish both native challenges")
		}
	}
	return coord, panes, "http://" + listener.Addr().String()
}

type queueObserver struct {
	base      http.RoundTripper
	listed    chan struct{}
	once      sync.Once
	completed atomic.Int32
}

func (o *queueObserver) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path == "/auth/complete" {
		o.completed.Add(1)
	}
	resp, err := o.base.RoundTrip(r)
	if r.URL.Path == "/auth/queue" && err == nil {
		o.once.Do(func() { close(o.listed) })
	}
	return resp, err
}

type gatedQueueOAuth struct {
	started chan struct{}
	release chan struct{}
	calls   atomic.Int32
}

func (o *gatedQueueOAuth) CompleteOAuth(ctx context.Context, authURL string, _ []string) (string, string, error) {
	o.calls.Add(1)
	if authURL == "manual-browser-flow" {
		close(o.started)
		select {
		case <-ctx.Done():
			return "", "", ctx.Err()
		case <-o.release:
		}
	}
	return "CODE-QUEUED", "queue@example.test", nil
}

// Both polling implementations share a browser with manual auth requests. A
// batch waiting behind that browser must remain unclaimed past AuthTimeout.
func TestQueuedBrowserWorkDoesNotExpireBeforeItsTurn(t *testing.T) {
	for _, multi := range []bool{false, true} {
		for _, cancelQueued := range []bool{false, true} {
			t.Run(fmt.Sprintf("multi=%v/cancel=%v", multi, cancelQueued), func(t *testing.T) {
				const authTimeout = 150 * time.Millisecond
				coord, panes, baseURL := startQueuedCoordinator(t, authTimeout)
				observer := &queueObserver{base: http.DefaultTransport, listed: make(chan struct{})}
				client := &http.Client{Transport: observer, Timeout: time.Second}
				oauth := &gatedQueueOAuth{started: make(chan struct{}), release: make(chan struct{})}
				var dispatch func(context.Context)
				var manual func(context.Context)
				var failures atomic.Int32
				if multi {
					cfg := DefaultMultiConfig()
					cfg.Logger = discardLogger()
					a := NewMulti(cfg)
					a.oauth, a.delivery, a.usagePath = oauth, fastDelivery, filepath.Join(t.TempDir(), "usage.json")
					a.OnAuthFailed = func(_, _ string, err error) {
						if !errors.Is(err, context.Canceled) {
							failures.Add(1)
						}
					}
					endpoint := &CoordinatorEndpoint{Name: "queue", URL: baseURL, client: client}
					dispatch = func(ctx context.Context) { a.checkCoordinator(ctx, endpoint); a.inflight.Wait() }
					manual = func(ctx context.Context) { a.runOAuth(ctx, "manual-browser-flow", "", nil) }
				} else {
					cfg := DefaultConfig()
					cfg.CoordinatorURL, cfg.Logger = baseURL, discardLogger()
					a := New(cfg)
					a.client, a.oauth, a.delivery, a.usagePath = client, oauth, fastDelivery, filepath.Join(t.TempDir(), "usage.json")
					a.OnAuthFailed = func(_ string, err error) {
						if !errors.Is(err, context.Canceled) {
							failures.Add(1)
						}
					}
					dispatch = a.checkPendingRequests
					manual = func(ctx context.Context) { a.runOAuth(ctx, "manual-browser-flow", "", nil) }
				}
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				var workers sync.WaitGroup
				defer func() {
					cancel()
					workers.Wait()
				}()
				manualDone := make(chan struct{})
				workers.Add(1)
				go func() { defer workers.Done(); defer close(manualDone); manual(ctx) }()
				select {
				case <-oauth.started:
				case <-ctx.Done():
					t.Fatal("manual browser did not start")
				}
				queuedCtx, cancelQueue := context.WithCancel(ctx)
				defer cancelQueue()
				done := make(chan struct{})
				workers.Add(1)
				go func() { defer workers.Done(); defer close(done); dispatch(queuedCtx) }()
				select {
				case <-observer.listed:
				case <-ctx.Done():
					t.Fatal("agent did not list queue")
				}
				time.Sleep(2 * authTimeout)
				if queued := coord.GetQueuedRequests(); len(queued) != 2 {
					t.Fatalf("waiting batch was claimed or expired: %d requests remain", len(queued))
				}
				if cancelQueued {
					cancelQueue()
					select {
					case <-done:
					case <-time.After(time.Second):
						t.Fatal("canceled queue waited for the busy browser")
					}
					if oauth.calls.Load() != 1 || observer.completed.Load() != 0 {
						t.Fatal("canceled queued work opened a browser or submitted a result")
					}
				}
				close(oauth.release)
				select {
				case <-manualDone:
				case <-ctx.Done():
					t.Fatal("manual browser did not release its slot")
				}
				if cancelQueued {
					done = make(chan struct{})
					workers.Add(1)
					go func() { defer workers.Done(); defer close(done); dispatch(ctx) }()
				}
				select {
				case <-done:
				case <-ctx.Done():
					t.Fatal("queued recovery did not finish")
				}
				if failures.Load() != 0 || oauth.calls.Load() != 3 || observer.completed.Load() != 2 {
					t.Fatalf("batch recovery: failures=%d browsers=%d completions=%d", failures.Load(), oauth.calls.Load(), observer.completed.Load())
				}
				for {
					panes.mu.Lock()
					first, second := len(panes.codes[1]), len(panes.codes[2])
					panes.mu.Unlock()
					if first == 1 && second == 1 {
						break
					}
					select {
					case <-ctx.Done():
						t.Fatalf("code injections: pane1=%d pane2=%d", first, second)
					case <-time.After(5 * time.Millisecond):
					}
				}
			})
		}
	}
}

type deadlineQueueOAuth struct{ calls atomic.Int32 }

func (o *deadlineQueueOAuth) CompleteOAuth(ctx context.Context, _ string, _ []string) (string, string, error) {
	if o.calls.Add(1) == 1 {
		<-ctx.Done()
		// Even a completer returning a late code must never submit it.
		return "CODE-EXPIRED", "queue@example.test", nil
	}
	return "CODE-FRESH", "queue@example.test", nil
}

func TestExpiredBrowserClaimDropsLateCodeAndReleasesSlot(t *testing.T) {
	for _, multi := range []bool{false, true} {
		t.Run(fmt.Sprintf("multi=%v", multi), func(t *testing.T) {
			coord, panes, baseURL := startQueuedCoordinator(t, 150*time.Millisecond)
			observer := &queueObserver{base: http.DefaultTransport, listed: make(chan struct{})}
			client := &http.Client{Transport: observer, Timeout: time.Second}
			oauth := &deadlineQueueOAuth{}
			var process func(context.Context, pendingRequest)
			var expired atomic.Int32
			if multi {
				cfg := DefaultMultiConfig()
				cfg.Logger = discardLogger()
				a := NewMulti(cfg)
				a.oauth, a.delivery, a.usagePath = oauth, fastDelivery, filepath.Join(t.TempDir(), "usage.json")
				a.OnAuthFailed = func(_, _ string, err error) {
					if errors.Is(err, context.DeadlineExceeded) {
						expired.Add(1)
					}
				}
				endpoint := &CoordinatorEndpoint{Name: "queue", URL: baseURL, client: client}
				process = func(ctx context.Context, p pendingRequest) { a.processAuthRequest(ctx, endpoint, p) }
			} else {
				cfg := DefaultConfig()
				cfg.CoordinatorURL, cfg.Logger = baseURL, discardLogger()
				a := New(cfg)
				a.client, a.oauth, a.delivery, a.usagePath = client, oauth, fastDelivery, filepath.Join(t.TempDir(), "usage.json")
				a.OnAuthFailed = func(_ string, err error) {
					if errors.Is(err, context.DeadlineExceeded) {
						expired.Add(1)
					}
				}
				process = a.processAuthRequest
			}
			pending := coord.GetQueuedRequests()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			process(ctx, pendingRequest{ID: pending[0].ID, URL: pending[0].URL})
			if expired.Load() != 1 || observer.completed.Load() != 0 {
				t.Fatalf("expired flow: failures=%d submissions=%d", expired.Load(), observer.completed.Load())
			}
			process(ctx, pendingRequest{ID: pending[1].ID, URL: pending[1].URL})
			if oauth.calls.Load() != 2 || observer.completed.Load() != 1 {
				t.Fatal("browser slot was not reusable after expiration")
			}
			for {
				panes.mu.Lock()
				late, fresh := len(panes.codes[pending[0].PaneID]), len(panes.codes[pending[1].PaneID])
				panes.mu.Unlock()
				if late != 0 {
					t.Fatal("expired code reached its pane")
				}
				if fresh == 1 {
					break
				}
				select {
				case <-ctx.Done():
					t.Fatal("fresh claim never injected")
				case <-time.After(5 * time.Millisecond):
				}
			}
		})
	}
}

type revokedQueueOAuth struct {
	started  chan struct{}
	canceled chan struct{}
	release  chan struct{}
	calls    atomic.Int32
}

func (o *revokedQueueOAuth) CompleteOAuth(ctx context.Context, _ string, _ []string) (string, string, error) {
	if o.calls.Add(1) == 1 {
		close(o.started)
		<-ctx.Done()
		close(o.canceled)
		// Browser teardown must finish before another flow takes its profile.
		<-o.release
		// Even a worker returning a late code after cancellation cannot deliver it.
		return "CODE-OBSOLETE", "queue@example.test", nil
	}
	return "CODE-CURRENT", "queue@example.test", nil
}

func TestRetiredNativeChallengeCancelsBrowserAndUnblocksQueue(t *testing.T) {
	for _, multi := range []bool{false, true} {
		for _, disappeared := range []bool{false, true} {
			t.Run(fmt.Sprintf("multi=%v/disappeared=%v", multi, disappeared), func(t *testing.T) {
				coord, panes, baseURL := startQueuedCoordinator(t, time.Minute)
				observer := &queueObserver{base: http.DefaultTransport, listed: make(chan struct{})}
				client := &http.Client{Transport: observer, Timeout: time.Second}
				oauth := &revokedQueueOAuth{started: make(chan struct{}), canceled: make(chan struct{}), release: make(chan struct{})}
				var releaseOnce sync.Once
				release := func() { releaseOnce.Do(func() { close(oauth.release) }) }
				var process func(context.Context, pendingRequest)
				var slot *oauthSlot
				var failed atomic.Int32
				if multi {
					cfg := DefaultMultiConfig()
					cfg.Logger, cfg.PollInterval = discardLogger(), 5*time.Millisecond
					a := NewMulti(cfg)
					a.oauth, a.delivery, a.usagePath = oauth, fastDelivery, filepath.Join(t.TempDir(), "usage.json")
					a.OnAuthFailed = func(_, _ string, err error) {
						var rejected *DeliveryRejectedError
						if errors.As(err, &rejected) {
							failed.Add(1)
						}
					}
					endpoint := &CoordinatorEndpoint{Name: "queue", URL: baseURL, client: client}
					process = func(ctx context.Context, p pendingRequest) { a.processAuthRequest(ctx, endpoint, p) }
					slot = &a.oauthMu
				} else {
					cfg := DefaultConfig()
					cfg.CoordinatorURL, cfg.Logger, cfg.PollInterval = baseURL, discardLogger(), 5*time.Millisecond
					a := New(cfg)
					a.client, a.oauth, a.delivery, a.usagePath = client, oauth, fastDelivery, filepath.Join(t.TempDir(), "usage.json")
					a.OnAuthFailed = func(_ string, err error) {
						var rejected *DeliveryRejectedError
						if errors.As(err, &rejected) {
							failed.Add(1)
						}
					}
					process, slot = a.processAuthRequest, &a.oauthMu
				}
				pending := coord.GetQueuedRequests()
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				done := make(chan struct{})
				t.Cleanup(func() {
					cancel()
					release()
					select {
					case <-done:
					case <-time.After(time.Second):
						t.Error("canceled browser did not finish")
					}
				})
				go func() {
					defer close(done)
					process(ctx, pendingRequest{ID: pending[0].ID, URL: pending[0].URL})
				}()
				select {
				case <-oauth.started:
				case <-ctx.Done():
					t.Fatal("browser never started")
				}
				panes.mu.Lock()
				if disappeared {
					panes.missing = map[int]bool{pending[0].PaneID: true}
				} else {
					panes.texts = map[int]string{pending[0].PaneID: "workstation $ "}
				}
				panes.mu.Unlock()
				select {
				case <-oauth.canceled:
				case <-ctx.Done():
					t.Fatal("retired challenge kept the browser running until its original minute-long deadline")
				}
				slotCtx, stopSlot := context.WithTimeout(ctx, 20*time.Millisecond)
				err := slot.acquire(slotCtx)
				stopSlot()
				if err == nil {
					slot.release()
					t.Fatal("browser slot was released before the canceled worker finished")
				}
				release()
				select {
				case <-done:
				case <-ctx.Done():
					t.Fatal("retired browser did not release its slot")
				}
				if failed.Load() != 1 || observer.completed.Load() != 0 {
					t.Fatalf("retired flow: failures=%d submissions=%d", failed.Load(), observer.completed.Load())
				}
				process(ctx, pendingRequest{ID: pending[1].ID, URL: pending[1].URL})
				if oauth.calls.Load() != 2 || observer.completed.Load() != 1 {
					t.Fatal("next queued challenge could not use the released browser")
				}
				for {
					panes.mu.Lock()
					obsolete, current := len(panes.codes[pending[0].PaneID]), len(panes.codes[pending[1].PaneID])
					panes.mu.Unlock()
					if obsolete != 0 {
						t.Fatal("canceled browser code reached the retired pane")
					}
					if current == 1 {
						break
					}
					select {
					case <-ctx.Done():
						t.Fatal("current browser code never reached its pane")
					case <-time.After(5 * time.Millisecond):
					}
				}
			})
		}
	}
}

func TestClaimWatchSurvivesOutagesWithoutExtendingDeadline(t *testing.T) {
	var calls atomic.Int32
	checked := make(chan struct{})
	var once sync.Once
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			RequestID string `json:"request_id"`
			URL       string `json:"url"`
			ClaimID   string `json:"claim_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.RequestID != "owned-request" || body.ClaimID != "same-owner" || body.URL != "https://claude.ai/oauth/authorize?state=original" {
			t.Errorf("watch changed the original challenge or owner: %+v, error=%v", body, err)
		}
		if calls.Add(1) <= 6 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"request_id": body.RequestID, "claim_id": body.ClaimID, "valid_for_ms": 60000})
		once.Do(func() { close(checked) })
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	policy := fastDelivery
	policy.Timeout = 15 * time.Millisecond
	browserCtx, stop := watchAuthClaim(ctx, srv.Client(), srv.URL, "", "owned-request", "https://claude.ai/oauth/authorize?state=original", "same-owner", 5*time.Millisecond, policy)
	defer stop()
	select {
	case <-checked:
	case <-browserCtx.Done():
		t.Fatalf("transport retry exhaustion canceled a still-owned browser: %v", context.Cause(browserCtx))
	}
	if browserCtx.Err() != nil {
		t.Fatalf("browser canceled after transport recovered: %v", context.Cause(browserCtx))
	}
	select {
	case <-browserCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("repeated claims extended the original browser deadline")
	}
	if !errors.Is(stop(), context.DeadlineExceeded) {
		t.Fatal("repeated claims extended the original browser deadline")
	}
}

func TestClaimWatchStopsBeforeLostAcknowledgementIsRetried(t *testing.T) {
	for _, multi := range []bool{false, true} {
		t.Run(fmt.Sprintf("multi=%v", multi), func(t *testing.T) {
			var claims, completions, lateClaims atomic.Int32
			checked := make(chan struct{})
			var once sync.Once
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/auth/claim" {
					if completions.Load() != 0 {
						lateClaims.Add(1)
						w.WriteHeader(http.StatusGone)
						return
					}
					acceptTestClaim(t, w, r)
					if claims.Add(1) >= 2 {
						once.Do(func() { close(checked) })
					}
					return
				}
				if r.URL.Path != "/auth/complete" {
					t.Errorf("unexpected request %s", r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				if completions.Add(1) == 1 {
					// The coordinator accepted the code and closed the claim,
					// but the agent never received its acknowledgement.
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				_, _ = io.WriteString(w, `{"status":"accepted"}`)
			}))
			defer srv.Close()
			oauth := oauthFunc(func(ctx context.Context, _ string, _ []string) (string, string, error) {
				select {
				case <-checked:
					return "CODE-CURRENT", "queue@example.test", nil
				case <-ctx.Done():
					return "", "", ctx.Err()
				}
			})
			policy := fastDelivery
			policy.InitialDelay, policy.MaxDelay = 25*time.Millisecond, 25*time.Millisecond
			var completed, failed atomic.Int32
			var process func(context.Context, pendingRequest)
			if multi {
				cfg := DefaultMultiConfig()
				cfg.Logger, cfg.PollInterval = discardLogger(), 5*time.Millisecond
				a := NewMulti(cfg)
				a.oauth, a.delivery, a.usagePath = oauth, policy, filepath.Join(t.TempDir(), "usage.json")
				a.OnAuthComplete = func(_, _, _ string) { completed.Add(1) }
				a.OnAuthFailed = func(_, _ string, _ error) { failed.Add(1) }
				endpoint := &CoordinatorEndpoint{Name: "queue", URL: srv.URL, client: srv.Client()}
				process = func(ctx context.Context, p pendingRequest) { a.processAuthRequest(ctx, endpoint, p) }
			} else {
				cfg := DefaultConfig()
				cfg.CoordinatorURL, cfg.Logger, cfg.PollInterval = srv.URL, discardLogger(), 5*time.Millisecond
				a := New(cfg)
				a.client, a.oauth, a.delivery, a.usagePath = srv.Client(), oauth, policy, filepath.Join(t.TempDir(), "usage.json")
				a.OnAuthComplete = func(_, _ string) { completed.Add(1) }
				a.OnAuthFailed = func(_ string, _ error) { failed.Add(1) }
				process = a.processAuthRequest
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			process(ctx, pendingRequest{ID: "owned", URL: "https://claude.ai/oauth/authorize?state=original"})
			if completions.Load() != 2 || completed.Load() != 1 || failed.Load() != 0 || lateClaims.Load() != 0 {
				t.Fatalf("acknowledgement retry: submissions=%d successes=%d failures=%d late ownership checks=%d", completions.Load(), completed.Load(), failed.Load(), lateClaims.Load())
			}
		})
	}
}

func TestQueueNegotiationNeverClaimsLegacyWork(t *testing.T) {
	for _, status := range []int{http.StatusNotFound, http.StatusOK} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var mu sync.Mutex
			var paths []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				paths = append(paths, r.URL.Path)
				mu.Unlock()
				w.WriteHeader(status)
				_, _ = io.WriteString(w, `[]`)
			}))
			defer srv.Close()
			if _, err := fetchPending(context.Background(), srv.Client(), srv.URL, ""); !errors.Is(err, errAuthClaimUnsupported) {
				t.Fatalf("old coordinator did not require upgrade: %v", err)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(paths) != 1 || paths[0] != "/auth/queue" {
				t.Fatalf("capability negotiation reached a mutating legacy endpoint: %v", paths)
			}
		})
	}
}

func TestTruncatedClaimAcknowledgementRetriesTheSameOwner(t *testing.T) {
	var mu sync.Mutex
	var owner string
	var attempts atomic.Int32
	var expires time.Time
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			RequestID string `json:"request_id"`
			URL       string `json:"url"`
			ClaimID   string `json:"claim_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if r.URL.Path != "/auth/claim" || r.Header.Get("Authorization") != "Bearer claim-token" {
			t.Error("unexpected claim request")
		}
		mu.Lock()
		defer mu.Unlock()
		if attempts.Add(1) == 1 {
			owner, expires = body.ClaimID, time.Now().Add(time.Second)
			_, _ = io.WriteString(w, `{"request_id":`)
			return
		}
		if body.ClaimID != owner {
			t.Error("lost acknowledgement changed claim owner")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"request_id": body.RequestID, "claim_id": owner, "valid_for_ms": time.Until(expires).Milliseconds()})
	}))
	defer srv.Close()
	deadline, err := claimAuthRequest(context.Background(), srv.Client(), srv.URL, "claim-token", "queued-request", "https://claude.ai/oauth/authorize?state=synthetic", "stable-owner", fastDelivery)
	mu.Lock()
	defer mu.Unlock()
	if err != nil || attempts.Load() != 2 || deadline.After(expires) {
		t.Fatalf("claim acknowledgement retry: attempts=%d deadline=%s err=%v", attempts.Load(), deadline, err)
	}
}

func TestDefaultConfig(t *testing.T) {
	config := DefaultConfig()

	if config.Port != 7891 {
		t.Errorf("expected port 7891, got %d", config.Port)
	}
	if config.CoordinatorURL != "http://localhost:7890" {
		t.Errorf("unexpected coordinator URL: %s", config.CoordinatorURL)
	}
	if config.PollInterval != 2*time.Second {
		t.Errorf("unexpected poll interval: %v", config.PollInterval)
	}
	if config.Headless != false {
		t.Error("headless should default to false")
	}
	if config.AccountStrategy != StrategyLRU {
		t.Errorf("expected LRU strategy, got %v", config.AccountStrategy)
	}
}

func TestAgentSelectLRU(t *testing.T) {
	agent := &Agent{
		config: Config{
			Accounts:        []string{"a@test.com", "b@test.com", "c@test.com"},
			AccountStrategy: StrategyLRU,
		},
		accountUsage: make(map[string]*AccountUsage),
	}

	// First select should return first account (never used)
	selected := agent.selectLRU(agent.config.Accounts)
	if selected != "a@test.com" {
		t.Errorf("expected a@test.com, got %s", selected)
	}

	// Mark a@test.com as used
	agent.accountUsage["a@test.com"] = &AccountUsage{
		Email:    "a@test.com",
		LastUsed: time.Now(),
	}

	// Next select should return b@test.com (never used)
	selected = agent.selectLRU(agent.config.Accounts)
	if selected != "b@test.com" {
		t.Errorf("expected b@test.com, got %s", selected)
	}

	// Mark all as used with different times
	now := time.Now()
	agent.accountUsage["a@test.com"] = &AccountUsage{
		Email:    "a@test.com",
		LastUsed: now.Add(-1 * time.Hour), // oldest
	}
	agent.accountUsage["b@test.com"] = &AccountUsage{
		Email:    "b@test.com",
		LastUsed: now.Add(-30 * time.Minute),
	}
	agent.accountUsage["c@test.com"] = &AccountUsage{
		Email:    "c@test.com",
		LastUsed: now.Add(-10 * time.Minute), // most recent
	}

	// LRU should return a@test.com (oldest)
	selected = agent.selectLRU(agent.config.Accounts)
	if selected != "a@test.com" {
		t.Errorf("expected a@test.com (oldest), got %s", selected)
	}
}

func TestAgentSelectRoundRobin(t *testing.T) {
	agent := &Agent{
		config: Config{
			Accounts:        []string{"a@test.com", "b@test.com", "c@test.com"},
			AccountStrategy: StrategyRoundRobin,
		},
		accountUsage: make(map[string]*AccountUsage),
	}

	// First select with no usage should return first account
	selected := agent.selectRoundRobin(agent.config.Accounts)
	if selected != "a@test.com" {
		t.Errorf("expected a@test.com, got %s", selected)
	}

	// Mark a@test.com as most recent
	agent.accountUsage["a@test.com"] = &AccountUsage{
		Email:    "a@test.com",
		LastUsed: time.Now(),
	}

	// Round robin should return b@test.com (next after a)
	selected = agent.selectRoundRobin(agent.config.Accounts)
	if selected != "b@test.com" {
		t.Errorf("expected b@test.com, got %s", selected)
	}

	// Mark b@test.com as most recent
	agent.accountUsage["b@test.com"] = &AccountUsage{
		Email:    "b@test.com",
		LastUsed: time.Now(),
	}

	// Round robin should return c@test.com (next after b)
	selected = agent.selectRoundRobin(agent.config.Accounts)
	if selected != "c@test.com" {
		t.Errorf("expected c@test.com, got %s", selected)
	}

	// Mark c@test.com as most recent
	agent.accountUsage["c@test.com"] = &AccountUsage{
		Email:    "c@test.com",
		LastUsed: time.Now(),
	}

	// Round robin should wrap back to a@test.com
	selected = agent.selectRoundRobin(agent.config.Accounts)
	if selected != "a@test.com" {
		t.Errorf("expected a@test.com (wrap around), got %s", selected)
	}
}

func TestAgentSelectAccountNoAccounts(t *testing.T) {
	agent := &Agent{
		config: Config{
			Accounts:        nil, // no accounts configured
			AccountStrategy: StrategyLRU,
		},
		accountUsage: make(map[string]*AccountUsage),
	}

	// With no accounts, should return empty string
	selected := agent.selectAccount()
	if selected != "" {
		t.Errorf("expected empty string with no accounts, got %s", selected)
	}
}

func TestTruncate(t *testing.T) {
	tests := []struct {
		input    string
		limit    int
		expected string
	}{
		{"short", 10, "short"},
		{"exactly10!", 10, "exactly10!"},
		{"this is a longer string", 10, "this is a ..."},
		{"", 10, ""},
	}

	for _, tt := range tests {
		result := truncate(tt.input, tt.limit)
		if result != tt.expected {
			t.Errorf("truncate(%q, %d) = %q, want %q", tt.input, tt.limit, result, tt.expected)
		}
	}
}

func TestAccountUsage(t *testing.T) {
	usage := &AccountUsage{
		Email:      "test@example.com",
		LastUsed:   time.Now(),
		UseCount:   5,
		LastResult: "success",
	}

	if usage.Email != "test@example.com" {
		t.Errorf("unexpected email: %s", usage.Email)
	}
	if usage.UseCount != 5 {
		t.Errorf("unexpected use count: %d", usage.UseCount)
	}
	if usage.LastResult != "success" {
		t.Errorf("unexpected last result: %s", usage.LastResult)
	}
}

func TestRandomStrategySpreadsAcrossAccounts(t *testing.T) {
	accounts := []string{"a@example.com", "b@example.com", "c@example.com"}

	single := New(Config{AccountStrategy: StrategyRandom, Accounts: accounts, Logger: discardLogger()})
	multi := NewMulti(MultiConfig{AccountStrategy: StrategyRandom, Accounts: accounts, Logger: discardLogger()})

	for name, pick := range map[string]func() string{"single": single.selectAccount, "multi": multi.selectAccount} {
		seen := map[string]int{}
		for i := 0; i < 300; i++ {
			seen[pick()]++
		}
		if len(seen) != len(accounts) {
			t.Errorf("%s: random strategy picked %v, want all of %v", name, seen, accounts)
		}
		for acc := range seen {
			if acc != accounts[0] && acc != accounts[1] && acc != accounts[2] {
				t.Errorf("%s: picked unknown account %q", name, acc)
			}
		}
	}
}

func TestAccountOrder(t *testing.T) {
	if got := accountOrder("", []string{"a@x", "b@x"}); got != nil {
		t.Fatalf("no selection = %q, want any account (nil)", got)
	}
	got := accountOrder("b@x", []string{"a@x", "B@x", "c@x"})
	if strings.Join(got, ",") != "b@x,a@x,c@x" {
		t.Fatalf("accountOrder = %q, want the selection first, then the others once", got)
	}
}

func TestLimitResetTime(t *testing.T) {
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skip("no tz database")
	}
	paris, _ := time.LoadLocation("Europe/Paris")
	now := time.Date(2026, 10, 7, 10, 0, 0, 0, ny)
	for _, tc := range []struct {
		reset string
		now   time.Time
		want  time.Time
	}{
		{"3pm (America/New_York)", now, time.Date(2026, 10, 7, 15, 0, 0, 0, ny)},
		// A time already past today is tomorrow's.
		{"9am (America/New_York)", now, time.Date(2026, 10, 8, 9, 0, 0, 0, ny)},
		{"12:30am (America/New_York)", now, time.Date(2026, 10, 8, 0, 30, 0, 0, ny)},
		{"Oct 9, 3:30pm (Europe/Paris)", now, time.Date(2026, 10, 9, 15, 30, 0, 0, paris)},
		{"Oct 9 (America/New_York)", now, time.Date(2026, 10, 9, 0, 0, 0, 0, ny)},
		// "Jan 2" read at the end of December is next year's.
		{"Jan 2, 3pm (America/New_York)", time.Date(2026, 12, 30, 12, 0, 0, 0, ny), time.Date(2027, 1, 2, 15, 0, 0, 0, ny)},
		{"in 2h 13m", now, now.Add(2*time.Hour + 13*time.Minute)},
		{"in 45m", now, now.Add(45 * time.Minute)},
		// Unreadable: the session window.
		{"", now, now.Add(defaultLimitHold)},
		{"soon", now, now.Add(defaultLimitHold)},
		// A reset already past holds nothing; one far off is capped.
		{"Oct 6, 3pm (America/New_York)", now, now},
		{"Dec 1, 3pm (America/New_York)", now, now.Add(maxLimitHold)},
	} {
		if got := limitResetTime(tc.reset, tc.now); !got.Equal(tc.want) {
			t.Errorf("limitResetTime(%q) = %v, want %v", tc.reset, got, tc.want)
		}
	}
}

func TestValidateAuthorizeURL(t *testing.T) {
	for _, tc := range []struct {
		url string
		ok  bool
	}{
		{"https://claude.ai/oauth/authorize?code=true&client_id=c&state=st", true},
		{"https://claude.com/cai/oauth/authorize?code=true&state=st", true},
		{"https://CLAUDE.AI/oauth/authorize", true},
		{"http://claude.ai/oauth/authorize", false},
		{"https://evil.example/oauth/authorize", false},
		{"https://claude.ai.evil.example/oauth/authorize", false},
		{"https://sub.claude.ai/oauth/authorize", false},
		{"https://claude.ai:8443/oauth/authorize", false},
		{"https://user@claude.ai/oauth/authorize", false},
		{"https://claude.ai/login", false},
		{"https://claude.ai/oauth/authorize/../../logout", false},
		{"javascript:alert(1)", false},
	} {
		if err := validateAuthorizeURL(tc.url); (err == nil) != tc.ok {
			t.Errorf("validateAuthorizeURL(%q) = %v, want ok=%v", tc.url, err, tc.ok)
		}
	}
}

func TestAuthEndpointsRejectNonClaudeAuthorizeURL(t *testing.T) {
	for name, handle := range map[string]func(http.ResponseWriter, *http.Request){
		"single": (&Agent{}).handleAuth,
		"multi":  (&MultiAgent{}).handleAuth,
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/auth", strings.NewReader(`{"url":"https://evil.example/oauth/authorize"}`))
		handle(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: POST /auth with a foreign URL = %d, want 400", name, rec.Code)
		}
	}
}

func TestLoopbackOnlyRejectsForeignHostHeader(t *testing.T) {
	h := loopbackOnly(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for host, want := range map[string]int{
		"127.0.0.1:7891":          http.StatusNoContent,
		"localhost:7891":          http.StatusNoContent,
		"[::1]:7891":              http.StatusNoContent,
		"127.0.0.1":               http.StatusNoContent,
		"evil.example:7891":       http.StatusForbidden,
		"127.0.0.1.nip.io:7891":   http.StatusForbidden,
		"attacker.localhost.test": http.StatusForbidden,
		"":                        http.StatusForbidden,
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/status", nil)
		req.Host = host
		h.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("Host %q = %d, want %d", host, rec.Code, want)
		}
	}
}
