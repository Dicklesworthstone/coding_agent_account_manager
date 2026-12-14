package coordinator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
)

func TestWezTermMuxPaneInventory(t *testing.T) {
	// WezTerm's documented list --format json output includes pane 0 and a
	// nested size. The coordinator also uses Pane for its own HTTP API.
	panes, err := decodeWezTermPanes([]byte(`[
		{"pane_id":0,"tab_id":2,"window_id":3,"workspace":"default","title":"editor","size":{"rows":24,"cols":80,"pixel_width":640}},
		{"paneId":"7","tab_title":"build","foreground_process_id":42},
		{"title":"missing ID"}, {"pane_id":null}, {"pane_id":-1},
		{"pane_id":1.5}, {"pane_id":"18446744073709551616"}, {"pane_id":0}
	]`))
	if err != nil {
		t.Fatal(err)
	}
	if len(panes) != 2 {
		t.Fatalf("inventory: %+v", panes)
	}
	first := panes[0]
	if first.PaneID != 0 || first.Rows != 24 || first.Cols != 80 || first.WindowID != 3 || first.TabID != 2 || first.Title != "editor" {
		t.Errorf("pane zero: %+v", first)
	}
	if next := panes[1]; next.PaneID != 7 || next.Title != "build" || next.ForegroundPID != 42 {
		t.Errorf("second pane: %+v", next)
	}
	if _, err := decodeWezTermPanes([]byte(`[{"pane_id":17}`)); err == nil {
		t.Fatal("accepted incomplete pane inventory")
	}
}

// TestCooldownBasics tests basic cooldown functionality.
func TestCooldownBasics(t *testing.T) {
	tracker := NewPaneTracker(1)

	// Initially not on cooldown
	if tracker.IsOnCooldown("login") {
		t.Error("expected no cooldown initially")
	}

	// Set a cooldown
	tracker.SetCooldown("login", 100*time.Millisecond)
	if !tracker.IsOnCooldown("login") {
		t.Error("expected cooldown to be active")
	}

	// Different action should not be on cooldown
	if tracker.IsOnCooldown("method_select") {
		t.Error("expected different action to not be on cooldown")
	}

	// Wait for cooldown to expire
	time.Sleep(150 * time.Millisecond)
	if tracker.IsOnCooldown("login") {
		t.Error("expected cooldown to have expired")
	}
}

// TestCooldownRemaining tests CooldownRemaining functionality.
func TestCooldownRemaining(t *testing.T) {
	tracker := NewPaneTracker(1)

	// No cooldown returns 0
	if remaining := tracker.CooldownRemaining("login"); remaining != 0 {
		t.Errorf("expected 0 remaining, got %v", remaining)
	}

	// Set cooldown and check remaining
	tracker.SetCooldown("login", 100*time.Millisecond)
	remaining := tracker.CooldownRemaining("login")
	if remaining < 50*time.Millisecond || remaining > 100*time.Millisecond {
		t.Errorf("expected remaining between 50ms and 100ms, got %v", remaining)
	}

	// After expiry, should be 0
	time.Sleep(150 * time.Millisecond)
	if remaining := tracker.CooldownRemaining("login"); remaining != 0 {
		t.Errorf("expected 0 after expiry, got %v", remaining)
	}
}

// TestCooldownClear tests clearing cooldowns.
func TestCooldownClear(t *testing.T) {
	tracker := NewPaneTracker(1)

	tracker.SetCooldown("login", 10*time.Second)
	tracker.SetCooldown("method_select", 10*time.Second)

	if !tracker.IsOnCooldown("login") {
		t.Error("expected login cooldown")
	}

	// Clear specific cooldown
	tracker.ClearCooldown("login")
	if tracker.IsOnCooldown("login") {
		t.Error("expected login cooldown to be cleared")
	}
	if !tracker.IsOnCooldown("method_select") {
		t.Error("expected method_select cooldown to remain")
	}

	// Clear all cooldowns
	tracker.SetCooldown("login", 10*time.Second)
	tracker.ClearAllCooldowns()
	if tracker.IsOnCooldown("login") {
		t.Error("expected all cooldowns to be cleared")
	}
	if tracker.IsOnCooldown("method_select") {
		t.Error("expected all cooldowns to be cleared")
	}
}

// TestCooldownResetOnTrackerReset tests cooldowns are cleared on Reset().
func TestCooldownResetOnTrackerReset(t *testing.T) {
	tracker := NewPaneTracker(1)

	tracker.SetCooldown("login", 10*time.Second)
	tracker.Reset()

	if tracker.IsOnCooldown("login") {
		t.Error("expected cooldown to be cleared on Reset")
	}
}

// TestStateTransitionTiming tests state timing functionality.
func TestStateTransitionTiming(t *testing.T) {
	tracker := NewPaneTracker(1)

	// Initial state entered should be recent
	if tracker.TimeSinceStateChange() > time.Second {
		t.Error("expected state change to be recent")
	}

	// Transition to new state
	time.Sleep(10 * time.Millisecond)
	tracker.SetState(StateRateLimited)

	// New state should have recent timestamp
	if tracker.TimeSinceStateChange() > 5*time.Millisecond {
		t.Error("expected state change timestamp to be updated")
	}
}

// TestCoordinatorConfig tests default configuration values.
func TestCoordinatorConfig(t *testing.T) {
	cfg := DefaultConfig()

	if cfg.Backend != BackendAuto {
		t.Errorf("expected BackendAuto, got %v", cfg.Backend)
	}
	if cfg.PollInterval != 500*time.Millisecond {
		t.Errorf("expected 500ms poll interval, got %v", cfg.PollInterval)
	}
	if cfg.AuthTimeout != 5*time.Minute {
		t.Errorf("expected 5m auth timeout, got %v", cfg.AuthTimeout)
	}
	if cfg.StateTimeout != 30*time.Second {
		t.Errorf("expected 30s state timeout, got %v", cfg.StateTimeout)
	}
	if cfg.OutputLines != 100 {
		t.Errorf("expected 100 output lines, got %d", cfg.OutputLines)
	}
	if cfg.LoginCooldown != 5*time.Second {
		t.Errorf("expected 5s login cooldown, got %v", cfg.LoginCooldown)
	}
	if cfg.MethodSelectCooldown != 2*time.Second {
		t.Errorf("expected 2s method select cooldown, got %v", cfg.MethodSelectCooldown)
	}
}

// TestCoordinatorStartStop tests starting and stopping the coordinator.
func TestCoordinatorStartStop(t *testing.T) {
	cfg := DefaultConfig()
	coord := New(cfg)
	coord.paneClient = &fakePaneClient{panes: []Pane{}}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Start should succeed
	if err := coord.Start(ctx); err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	// Double start should fail
	if err := coord.Start(ctx); err == nil {
		t.Error("expected error on double start")
	}

	// Stop should succeed
	if err := coord.Stop(); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}

	// Can restart after stop
	if err := coord.Start(ctx); err != nil {
		t.Fatalf("Restart failed: %v", err)
	}
	coord.Stop()
}

// TestCoordinatorGetStatus tests GetStatus functionality.
func TestCoordinatorGetStatus(t *testing.T) {
	cfg := DefaultConfig()
	coord := New(cfg)

	// Add some trackers
	coord.trackers[1] = NewPaneTracker(1)
	coord.trackers[2] = NewPaneTracker(2)
	coord.trackers[2].SetState(StateRateLimited)

	status := coord.GetStatus()

	if len(status) != 2 {
		t.Errorf("expected 2 panes in status, got %d", len(status))
	}
	if status[1] != StateIdle {
		t.Errorf("expected pane 1 to be IDLE, got %v", status[1])
	}
	if status[2] != StateRateLimited {
		t.Errorf("expected pane 2 to be RATE_LIMITED, got %v", status[2])
	}
}

// TestCoordinatorGetTrackers tests GetTrackers functionality.
func TestCoordinatorGetTrackers(t *testing.T) {
	cfg := DefaultConfig()
	coord := New(cfg)

	coord.trackers[1] = NewPaneTracker(1)
	coord.trackers[2] = NewPaneTracker(2)

	trackers := coord.GetTrackers()

	if len(trackers) != 2 {
		t.Errorf("expected 2 trackers, got %d", len(trackers))
	}
}

// TestCoordinatorGetPendingRequests tests GetPendingRequests functionality.
func TestCoordinatorGetPendingRequests(t *testing.T) {
	cfg := DefaultConfig()
	coord := New(cfg)

	// Add pending and non-pending requests
	coord.requests["req-1"] = &AuthRequest{ID: "req-1", Status: "pending"}
	coord.requests["req-2"] = &AuthRequest{ID: "req-2", Status: "processing"}
	coord.requests["req-3"] = &AuthRequest{ID: "req-3", Status: "pending"}

	pending := coord.GetPendingRequests()

	if len(pending) != 2 {
		t.Errorf("expected 2 pending requests, got %d", len(pending))
	}
}

// TestCoordinatorReceiveAuthResponseUnknown tests error handling for unknown request.
func TestCoordinatorReceiveAuthResponseUnknown(t *testing.T) {
	cfg := DefaultConfig()
	coord := New(cfg)

	err := coord.ReceiveAuthResponse(AuthResponse{
		RequestID: "unknown-request",
		Code:      "ABC123",
		Account:   "test@example.com",
	})

	if err == nil {
		t.Error("expected error for unknown request")
	}
	if !strings.Contains(err.Error(), "unknown request") {
		t.Errorf("expected 'unknown request' error, got: %v", err)
	}
}

// TestCoordinatorReceiveAuthResponseNoTracker tests error handling for missing tracker.
func TestCoordinatorReceiveAuthResponseNoTracker(t *testing.T) {
	cfg := DefaultConfig()
	coord := New(cfg)

	// Add request but no tracker
	coord.requests["req-1"] = &AuthRequest{ID: "req-1", Status: "pending"}

	err := coord.ReceiveAuthResponse(AuthResponse{
		RequestID: "req-1",
		Code:      "ABC123",
		Account:   "test@example.com",
	})

	if !errors.Is(err, ErrAuthRequestClosed) {
		t.Fatalf("expected ErrAuthRequestClosed for missing tracker, got: %v", err)
	}
	if len(coord.GetPendingRequests()) != 0 {
		t.Error("request without a pane must stop being offered to agents")
	}
}

// TestCoordinatorReceiveAuthResponseWithError tests error response handling.
func TestCoordinatorReceiveAuthResponseWithError(t *testing.T) {
	cfg := DefaultConfig()
	coord := New(cfg)

	tracker := NewPaneTracker(1)
	tracker.SetRequestID("req-1")
	tracker.SetState(StateAuthPending)
	coord.trackers[1] = tracker
	coord.requests["req-1"] = &AuthRequest{ID: "req-1", Status: "pending", PaneID: 1}

	var failedPaneID int
	coord.OnAuthFailed = func(paneID int, err error) {
		failedPaneID = paneID
	}

	err := coord.ReceiveAuthResponse(AuthResponse{
		RequestID: "req-1",
		Error:     "auth failed",
	})

	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if tracker.GetState() != StateFailed {
		t.Errorf("expected StateFailed, got %v", tracker.GetState())
	}
	if failedPaneID != 1 {
		t.Errorf("expected OnAuthFailed to be called with pane 1, got %d", failedPaneID)
	}
}

// API Tests

// TestAPIHealthEndpoint tests the /health endpoint.
func TestAPIHealthEndpoint(t *testing.T) {
	cfg := DefaultConfig()
	coord := New(cfg)
	coord.paneClient = &fakePaneClient{}

	api := NewAPIServer(coord, "", 0, nil)

	req := httptest.NewRequest("GET", "/health", nil)
	w := httptest.NewRecorder()

	api.handleHealth(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", w.Code)
	}

	var resp HealthResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to unmarshal response: %v", err)
	}

	if resp.Status != "ok" {
		t.Errorf("expected status 'ok', got %q", resp.Status)
	}
	if resp.Backend != "fake" {
		t.Errorf("expected backend 'fake', got %q", resp.Backend)
	}
	if resp.Timestamp.IsZero() {
		t.Error("expected non-zero timestamp")
	}
}

// TestAPIStatusEndpoint tests the /status endpoint.
func TestAPIStatusEndpoint(t *testing.T) {
	cfg := DefaultConfig()
	coord := New(cfg)
	coord.paneClient = &fakePaneClient{}

	// Add some trackers
	tracker := NewPaneTracker(1)
	tracker.SetState(StateAuthPending)
	tracker.SetRequestID("req-1")
	coord.trackers[1] = tracker
	coord.requests["req-1"] = &AuthRequest{ID: "req-1", PaneID: 1, Status: "pending"}

	api := NewAPIServer(coord, "", 0, nil)

	req := httptest.NewRequest("GET", "/status", nil)
	w := httptest.NewRecorder()

	api.handleStatus(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", w.Code)
	}

	var resp StatusResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to unmarshal response: %v", err)
	}

	if !resp.Running {
		t.Error("expected running to be true")
	}
	if resp.PaneCount != 1 {
		t.Errorf("expected 1 pane, got %d", resp.PaneCount)
	}
	if resp.PendingAuths != 1 {
		t.Errorf("expected 1 pending auth, got %d", resp.PendingAuths)
	}
	if len(resp.Panes) != 1 {
		t.Errorf("expected 1 pane in list, got %d", len(resp.Panes))
	}
	if resp.Panes[0].State != "AUTH_PENDING" {
		t.Errorf("expected AUTH_PENDING state, got %q", resp.Panes[0].State)
	}
	if resp.Panes[0].HoldUntil != nil || resp.Panes[0].LimitedAccount != "" {
		t.Errorf("pane without a limit reports one: %+v", resp.Panes[0])
	}
}

// TestAPIStatusShowsLimitAndHold: a pane at its limit says which account hit
// it, and a pane waiting for a free account says until when.
func TestAPIStatusShowsLimitAndHold(t *testing.T) {
	coord := New(DefaultConfig())
	coord.paneClient = &fakePaneClient{}
	tracker := NewPaneTracker(1)
	tracker.SetLimit("a@example.com", "3pm (America/New_York)")
	until := time.Now().Add(time.Hour).Truncate(time.Second)
	tracker.SetHoldUntil(until)
	coord.trackers[1] = tracker
	expired := NewPaneTracker(2)
	expired.SetHoldUntil(time.Now().Add(-time.Minute))
	coord.trackers[2] = expired

	w := httptest.NewRecorder()
	NewAPIServer(coord, "", 0, nil).handleStatus(w, httptest.NewRequest("GET", "/status", nil))
	var resp StatusResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	byPane := map[int]PaneStatusResponse{}
	for _, p := range resp.Panes {
		byPane[p.PaneID] = p
	}
	p := byPane[1]
	if p.LimitedAccount != "a@example.com" || p.LimitReset != "3pm (America/New_York)" || p.HoldUntil == nil || !p.HoldUntil.Equal(until) {
		t.Fatalf("pane 1 = %+v", p)
	}
	if byPane[2].HoldUntil != nil {
		t.Fatalf("an expired hold is reported: %+v", byPane[2])
	}
}

func TestAPITokenAuth(t *testing.T) {
	cfg := DefaultConfig()
	cfg.AuthToken = "secret-token"
	coord := New(cfg)
	coord.paneClient = &fakePaneClient{}

	api := NewAPIServer(coord, "", 0, nil)
	handler := api.authMiddleware(api.handleStatus)

	req := httptest.NewRequest("GET", "/status", nil)
	w := httptest.NewRecorder()
	handler(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected status 401, got %d", w.Code)
	}

	req = httptest.NewRequest("GET", "/status", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	w = httptest.NewRecorder()
	handler(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", w.Code)
	}
}

// TestAPIGetPendingEndpoint tests the /auth/pending endpoint.
func TestAPIGetPendingEndpoint(t *testing.T) {
	cfg := DefaultConfig()
	coord := New(cfg)

	coord.requests["req-1"] = &AuthRequest{
		ID:     "req-1",
		PaneID: 1,
		URL:    "https://claude.ai/oauth/authorize?code_challenge=abc",
		Status: "pending",
	}
	coord.requests["req-2"] = &AuthRequest{
		ID:     "req-2",
		PaneID: 2,
		Status: "processing", // Not pending
	}

	api := NewAPIServer(coord, "", 0, nil)

	req := httptest.NewRequest("GET", "/auth/pending", nil)
	w := httptest.NewRecorder()

	api.handleGetPending(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", w.Code)
	}

	var pending []*AuthRequest
	if err := json.Unmarshal(w.Body.Bytes(), &pending); err != nil {
		t.Fatalf("failed to unmarshal response: %v", err)
	}

	if len(pending) != 1 {
		t.Errorf("expected 1 pending request, got %d", len(pending))
	}
	if pending[0].ID != "req-1" {
		t.Errorf("expected req-1, got %q", pending[0].ID)
	}
}

// TestAPICompleteEndpoint tests the /auth/complete endpoint.
func TestAPICompleteEndpoint(t *testing.T) {
	cfg := DefaultConfig()
	coord := New(cfg)
	coord.paneClient = &fakePaneClient{}

	tracker := NewPaneTracker(1)
	tracker.SetState(StateAuthPending)
	tracker.SetRequestID("req-1")
	coord.trackers[1] = tracker
	coord.requests["req-1"] = &AuthRequest{ID: "req-1", PaneID: 1, Status: "pending"}

	api := NewAPIServer(coord, "", 0, nil)

	body := strings.NewReader(`{"request_id":"req-1","code":"ABC123","account":"test@example.com"}`)
	req := httptest.NewRequest("POST", "/auth/complete", body)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	api.handleComplete(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", w.Code)
	}

	// Check tracker received the code
	if tracker.GetReceivedCode() != "ABC123" {
		t.Errorf("expected code ABC123, got %q", tracker.GetReceivedCode())
	}
	if tracker.GetUsedAccount() != "test@example.com" {
		t.Errorf("expected account test@example.com, got %q", tracker.GetUsedAccount())
	}
}

// TestAPICompleteEndpointBadRequest tests error handling for invalid requests.
func TestAPICompleteEndpointBadRequest(t *testing.T) {
	cfg := DefaultConfig()
	coord := New(cfg)

	api := NewAPIServer(coord, "", 0, nil)

	tests := []struct {
		name     string
		body     string
		wantCode int
	}{
		{
			name:     "invalid JSON",
			body:     `{invalid}`,
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "missing request_id",
			body:     `{"code":"ABC123"}`,
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "unknown request_id",
			body:     `{"request_id":"unknown","code":"ABC123"}`,
			wantCode: http.StatusNotFound,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/auth/complete", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()

			api.handleComplete(w, req)

			if w.Code != tt.wantCode {
				t.Errorf("expected status %d, got %d", tt.wantCode, w.Code)
			}
		})
	}
}

// TestAPIListPanesEndpoint tests the /panes endpoint.
func TestAPIListPanesEndpoint(t *testing.T) {
	cfg := DefaultConfig()
	coord := New(cfg)
	coord.paneClient = &fakePaneClient{
		panes: []Pane{
			{PaneID: 1, Title: "pane-1"},
			{PaneID: 2, Title: "pane-2"},
		},
	}

	api := NewAPIServer(coord, "", 0, nil)

	req := httptest.NewRequest("GET", "/panes", nil)
	w := httptest.NewRecorder()

	api.handleListPanes(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", w.Code)
	}

	var panes []Pane
	if err := json.Unmarshal(w.Body.Bytes(), &panes); err != nil {
		t.Fatalf("failed to unmarshal response: %v", err)
	}

	if len(panes) != 2 {
		t.Errorf("expected 2 panes, got %d", len(panes))
	}
}

// E2E style tests with mocked pane client

// TestE2ERateLimitToAuthComplete tests the full flow from rate limit to auth complete.
func TestE2ERateLimitToAuthComplete(t *testing.T) {
	client := &fakePaneClient{
		panes: []Pane{{PaneID: 1, Title: "claude-code"}},
	}

	cfg := DefaultConfig()
	cfg.LoginCooldown = 10 * time.Millisecond
	cfg.MethodSelectCooldown = 10 * time.Millisecond
	coord := New(cfg)
	coord.paneClient = client

	ctx := context.Background()

	// Phase 1: Rate limit detected
	client.output = "You've hit your limit on Claude usage today. This resets 2pm\n" + resumeTestPrompt
	coord.pollPanes(ctx)

	if len(coord.trackers) != 1 {
		t.Fatalf("expected 1 tracker, got %d", len(coord.trackers))
	}
	tracker := coord.trackers[1]
	if tracker.GetState() != StateRateLimited {
		t.Errorf("expected StateRateLimited, got %v", tracker.GetState())
	}

	// Check /login was typed only into the already empty native input.
	sent := client.sentText()
	if want := []string{"/login\n"}; !slices.Equal(sent, want) {
		t.Errorf("expected %q to be sent, got %q", want, sent)
	}

	// Phase 2: Method selection appears
	client.output = "Select login method:\n1. Claude account with subscription\n2. Anthropic Console account"
	time.Sleep(15 * time.Millisecond) // Wait for cooldown
	coord.pollPanes(ctx)

	if tracker.GetState() != StateAwaitingMethodSelect {
		t.Errorf("expected StateAwaitingMethodSelect, got %v", tracker.GetState())
	}

	// Phase 3: OAuth URL appears
	client.output = "Open https://claude.ai/oauth/authorize?code_challenge=xyz in your browser\nPaste code here if prompted >"
	time.Sleep(15 * time.Millisecond) // Wait for cooldown
	coord.pollPanes(ctx)

	// First poll transitions to AwaitingURL
	if tracker.GetState() != StateAwaitingURL {
		t.Errorf("expected StateAwaitingURL, got %v", tracker.GetState())
	}

	// Second poll processes AwaitingURL and creates auth request
	coord.pollPanes(ctx)

	if tracker.GetState() != StateAuthPending {
		t.Errorf("expected StateAuthPending, got %v", tracker.GetState())
	}

	// Check request was created
	pending := coord.GetPendingRequests()
	if len(pending) != 1 {
		t.Fatalf("expected 1 pending request, got %d", len(pending))
	}

	requestID := pending[0].ID

	// Phase 4: Auth response received
	err := coord.ReceiveAuthResponse(AuthResponse{
		RequestID: requestID,
		Code:      "AUTH-CODE-123",
		Account:   "user@example.com",
	})
	if err != nil {
		t.Fatalf("ReceiveAuthResponse error: %v", err)
	}

	// Process to inject code
	coord.pollPanes(ctx)
	if tracker.GetState() != StateCodeReceived {
		t.Errorf("expected StateCodeReceived, got %v", tracker.GetState())
	}

	coord.pollPanes(ctx)
	if tracker.GetState() != StateAwaitingConfirm {
		t.Errorf("expected StateAwaitingConfirm, got %v", tracker.GetState())
	}

	// Check code was injected
	sent = client.sentText()
	var codeInjected bool
	for _, s := range sent {
		if s == "AUTH-CODE-123\n" {
			codeInjected = true
			break
		}
	}
	if !codeInjected {
		t.Errorf("expected auth code to be injected, sent: %v", sent)
	}

	// Phase 5: Login success
	client.output = "Logged in as user@example.com\n" + resumeTestPrompt
	coord.pollPanes(ctx)

	if tracker.GetState() != StateResuming {
		t.Errorf("expected StateResuming, got %v", tracker.GetState())
	}

	// Process resuming state
	coord.pollPanes(ctx)

	// Tracker should be reset
	if tracker.GetState() != StateIdle {
		t.Errorf("expected StateIdle after resume, got %v", tracker.GetState())
	}
}

// TestE2ECooldownPreventsRapidInjection tests that cooldowns prevent rapid injections.
func TestE2ECooldownPreventsRapidInjection(t *testing.T) {
	client := &fakePaneClient{
		panes:  []Pane{{PaneID: 1}},
		output: "You've hit your limit on Claude usage today. This resets 2pm\n" + resumeTestPrompt,
	}

	cfg := DefaultConfig()
	cfg.LoginCooldown = 100 * time.Millisecond
	coord := New(cfg)
	coord.paneClient = client

	ctx := context.Background()

	// First poll should inject /login and transition to RATE_LIMITED
	coord.pollPanes(ctx)
	if n := countLogins(client.sentText()); n != 1 {
		t.Fatalf("expected 1 /login, got %d", n)
	}
	tracker := coord.trackers[1]
	if tracker.GetState() != StateRateLimited {
		t.Fatalf("expected RATE_LIMITED state, got %v", tracker.GetState())
	}

	// Simulate tracker reset (e.g., after timeout or manual intervention)
	// The cooldown should prevent immediate re-injection
	tracker.mu.Lock()
	tracker.State = StateIdle
	tracker.StateEntered = time.Now()
	tracker.LastOutput = "" // Clear to trigger reprocessing
	// Keep the cooldown - don't clear it
	tracker.mu.Unlock()

	// Poll again - rate limit still detected but cooldown should prevent injection
	coord.pollPanes(ctx)
	if n := countLogins(client.sentText()); n != 1 {
		t.Errorf("expected cooldown to prevent second injection, got %d /login", n)
	}

	// After cooldown expires, should inject again
	time.Sleep(150 * time.Millisecond)
	// Reset to idle again
	tracker.mu.Lock()
	tracker.State = StateIdle
	tracker.StateEntered = time.Now()
	tracker.LastOutput = "" // Clear to trigger reprocessing
	tracker.mu.Unlock()

	coord.pollPanes(ctx)
	if n := countLogins(client.sentText()); n != 2 {
		t.Errorf("expected injection after cooldown, got %d /login", n)
	}
}

// countLogins counts the /login commands submitted among sent texts.
func countLogins(sent []string) int {
	n := 0
	for _, s := range sent {
		if s == "/login\n" {
			n++
		}
	}
	return n
}

// TestE2EPaneDisappears tests cleanup when a pane disappears.
func TestE2EPaneDisappears(t *testing.T) {
	client := &fakePaneClient{
		panes:  []Pane{{PaneID: 1}, {PaneID: 2}},
		output: "Normal output",
	}

	cfg := DefaultConfig()
	coord := New(cfg)
	coord.paneClient = client

	ctx := context.Background()

	// Initial poll creates trackers
	coord.pollPanes(ctx)
	if len(coord.trackers) != 2 {
		t.Fatalf("expected 2 trackers, got %d", len(coord.trackers))
	}

	// Pane 2 disappears
	client.panes = []Pane{{PaneID: 1}}
	coord.pollPanes(ctx)

	if len(coord.trackers) != 1 {
		t.Errorf("expected 1 tracker after pane removal, got %d", len(coord.trackers))
	}
	if _, exists := coord.trackers[1]; !exists {
		t.Error("expected tracker 1 to remain")
	}
	if _, exists := coord.trackers[2]; exists {
		t.Error("expected tracker 2 to be removed")
	}
}

const codePromptTestURL = "https://claude.ai/oauth/authorize?code=true&state=code-prompt"

func TestPublishedAuthRequestSurvivesBlockedCallback(t *testing.T) {
	client := &fakePaneClient{
		panes:  []Pane{{PaneID: 1}},
		output: "Browse to " + codePromptTestURL + "\nPaste code here if prompted >",
	}
	cfg := DefaultConfig()
	cfg.PaneClient = client
	coord := New(cfg)
	tracker := NewPaneTracker(1)
	tracker.SetState(StateAwaitingURL)
	coord.trackers[1] = tracker

	published := make(chan *AuthRequest, 1)
	release := make(chan struct{})
	coord.OnAuthRequest = func(req *AuthRequest) {
		published <- req
		<-release
	}
	done := make(chan struct{})
	finish := sync.OnceFunc(func() {
		close(release)
		<-done
	})
	t.Cleanup(finish)
	go func() {
		defer close(done)
		coord.pollPanes(context.Background())
	}()

	var req *AuthRequest
	select {
	case req = <-published:
	case <-time.After(5 * time.Second):
		t.Fatal("auth request callback was never reached")
	}
	queued := coord.GetQueuedRequests()
	if len(queued) != 1 || queued[0].ID != req.ID || !queued[0].ClaimedAt.IsZero() {
		t.Fatalf("queue while callback is blocked = %+v, want the unclaimed request", queued)
	}

	// Model a callback that outlasts the intermediate-state timeout without
	// relying on scheduler timing. The request is already AUTH_PENDING.
	tracker.mu.Lock()
	tracker.StateEntered = time.Now().Add(-cfg.StateTimeout - time.Second)
	tracker.mu.Unlock()
	finish()

	remaining, err := coord.ClaimAuthRequest(context.Background(), req.ID, req.URL, "browser-owner")
	if err != nil {
		t.Fatalf("published request became unclaimable after callback: %v (state=%v)", err, tracker.GetState())
	}
	if remaining <= 0 || remaining > cfg.AuthTimeout {
		t.Fatalf("claim duration = %v, want a fresh browser timeout", remaining)
	}
}

func TestAwaitingURLTimesOutWithoutChallenge(t *testing.T) {
	client := &fakePaneClient{panes: []Pane{{PaneID: 1}}, output: "Waiting for login URL"}
	cfg := DefaultConfig()
	cfg.PaneClient = client
	coord := New(cfg)
	tracker := NewPaneTracker(1)
	tracker.SetState(StateAwaitingURL)
	coord.trackers[1] = tracker

	coord.pollPanes(context.Background())
	if tracker.GetState() != StateAwaitingURL {
		t.Fatalf("state = %v, want to keep waiting for the URL before timeout", tracker.GetState())
	}
	tracker.mu.Lock()
	tracker.StateEntered = time.Now().Add(-cfg.StateTimeout - time.Second)
	tracker.mu.Unlock()
	coord.pollPanes(context.Background())
	if tracker.GetState() != StateIdle || tracker.GetRequestID() != "" || len(coord.GetQueuedRequests()) != 0 {
		t.Fatalf("waiting for a missing URL did not time out: state=%v request=%q", tracker.GetState(), tracker.GetRequestID())
	}
}

// TestE2EAuthTimeout tests handling of auth timeout.
func TestE2EAuthTimeout(t *testing.T) {
	client := &fakePaneClient{
		panes:  []Pane{{PaneID: 1}},
		output: "Browse to " + codePromptTestURL + "\nPaste code here if prompted >",
	}

	cfg := DefaultConfig()
	cfg.AuthTimeout = 50 * time.Millisecond
	coord := New(cfg)
	coord.paneClient = client

	var failedPaneID int
	coord.OnAuthFailed = func(paneID int, err error) {
		failedPaneID = paneID
	}

	// Setup tracker in auth pending state
	tracker := NewPaneTracker(1)
	tracker.SetState(StateAuthPending)
	tracker.SetRequestID("req-1")
	tracker.SetOAuthURL(codePromptTestURL)
	// Set state entered to be in the past to trigger timeout
	tracker.mu.Lock()
	tracker.StateEntered = time.Now().Add(-100 * time.Millisecond)
	tracker.mu.Unlock()

	coord.trackers[1] = tracker
	// An agent fetched the request and then never answered.
	coord.requests["req-1"] = &AuthRequest{ID: "req-1", PaneID: 1, URL: codePromptTestURL, Status: RequestPending, ClaimedAt: time.Now().Add(-100 * time.Millisecond)}

	ctx := context.Background()
	coord.pollPanes(ctx)

	if tracker.GetState() != StateFailed {
		t.Errorf("expected StateFailed after timeout, got %v", tracker.GetState())
	}
	if failedPaneID != 1 {
		t.Errorf("expected OnAuthFailed to be called with pane 1, got %d", failedPaneID)
	}
}

// TestUnclaimedRequestWaitsForAgent: while no agent has fetched a request
// (the agent's machine is asleep, say), the pane keeps waiting at its paste
// prompt instead of timing out and spending its retries; once an agent
// fetches it, AuthTimeout applies from then.
func TestUnclaimedRequestWaitsForAgent(t *testing.T) {
	client := &fakePaneClient{panes: []Pane{{PaneID: 1}}, output: "Browse to " + codePromptTestURL + "\nPaste code here if prompted >"}
	cfg := DefaultConfig()
	cfg.AuthTimeout = 50 * time.Millisecond
	coord := New(cfg)
	coord.paneClient = client
	failures := 0
	coord.OnAuthFailed = func(int, error) { failures++ }

	tracker := NewPaneTracker(1)
	tracker.SetState(StateAuthPending)
	tracker.SetRequestID("req-1")
	tracker.mu.Lock()
	tracker.StateEntered = time.Now().Add(-time.Hour) // asleep for an hour
	tracker.mu.Unlock()
	tracker.SetOAuthURL(codePromptTestURL)
	coord.trackers[1] = tracker
	coord.requests["req-1"] = &AuthRequest{ID: "req-1", PaneID: 1, URL: codePromptTestURL, Status: RequestPending}

	ctx := context.Background()
	coord.pollPanes(ctx)
	coord.pollPanes(ctx)
	if tracker.GetState() != StateAuthPending || failures != 0 {
		t.Fatalf("unclaimed request: state=%v failures=%d, want still pending", tracker.GetState(), failures)
	}
	if got := coord.GetPendingRequests(); len(got) != 1 || !got[0].ClaimedAt.IsZero() {
		t.Fatalf("pending = %+v; status reads must not claim", got)
	}

	// The agent wakes up and fetches it: the clock starts now.
	claimed := coord.ClaimPendingRequests()
	if len(claimed) != 1 || claimed[0].ClaimedAt.IsZero() {
		t.Fatalf("claimed = %+v", claimed)
	}
	first := claimed[0].ClaimedAt
	if again := coord.ClaimPendingRequests(); !again[0].ClaimedAt.Equal(first) {
		t.Fatal("a second fetch moved the claim time")
	}
	coord.pollPanes(ctx)
	if tracker.GetState() != StateAuthPending {
		t.Fatalf("state = %v right after the claim, want pending", tracker.GetState())
	}

	time.Sleep(60 * time.Millisecond)
	coord.pollPanes(ctx)
	if tracker.GetState() != StateFailed || failures != 1 {
		t.Fatalf("after the claimed request timed out: state=%v failures=%d", tracker.GetState(), failures)
	}
}

// =============================================================================
// Compaction Reminder Injection Tests (caam-6dqi)
// =============================================================================

// TestCompactionReminderInjection tests that reminder is injected when enabled and compaction detected.
func TestCompactionReminderInjection(t *testing.T) {
	client := &fakePaneClient{
		panes:  []Pane{{PaneID: 1, Title: "claude-code"}},
		output: "Some output\nConversation compacted · ctrl+o for history\nMore output\n" + resumeTestPrompt,
	}

	cfg := DefaultConfig()
	cfg.CompactionReminderEnabled = true
	cfg.CompactionReminderPrompt = "Reread AGENTS.md so it's still fresh in your mind."
	cfg.CompactionReminderCooldown = 100 * time.Millisecond
	coord := New(cfg)
	coord.paneClient = client

	ctx := context.Background()

	// Poll should detect compaction and inject reminder
	coord.pollPanes(ctx)

	sent := client.sentText()
	if len(sent) != 1 {
		t.Fatalf("expected 1 send, got %d: %v", len(sent), sent)
	}
	if !strings.Contains(sent[0], "AGENTS.md") {
		t.Errorf("expected reminder to contain 'AGENTS.md', got %q", sent[0])
	}
}

// TestCompactionReminderDisabled tests no injection when feature is disabled.
func TestCompactionReminderDisabled(t *testing.T) {
	client := &fakePaneClient{
		panes:  []Pane{{PaneID: 1, Title: "claude-code"}},
		output: "Some output\nConversation compacted · ctrl+o for history\nMore output\n" + resumeTestPrompt,
	}

	cfg := DefaultConfig()
	cfg.CompactionReminderEnabled = false // Explicitly disabled (default)
	coord := New(cfg)
	coord.paneClient = client

	ctx := context.Background()

	// Poll should NOT inject reminder when disabled
	coord.pollPanes(ctx)

	sent := client.sentText()
	if len(sent) != 0 {
		t.Errorf("expected no sends when disabled, got %d: %v", len(sent), sent)
	}
}

// TestCompactionReminderCooldown tests that cooldown prevents duplicate injections.
func TestCompactionReminderCooldown(t *testing.T) {
	client := &fakePaneClient{
		panes:  []Pane{{PaneID: 1, Title: "claude-code"}},
		output: "Conversation compacted · ctrl+o for history\n" + resumeTestPrompt,
	}

	cfg := DefaultConfig()
	cfg.CompactionReminderEnabled = true
	cfg.CompactionReminderPrompt = "Reread AGENTS.md"
	cfg.CompactionReminderCooldown = 100 * time.Millisecond
	coord := New(cfg)
	coord.paneClient = client

	ctx := context.Background()

	// First poll should inject
	coord.pollPanes(ctx)
	sent := client.sentText()
	if len(sent) != 1 {
		t.Fatalf("expected 1 send on first poll, got %d", len(sent))
	}

	// Reset output to trigger re-detection (simulate new compaction event)
	tracker := coord.trackers[1]
	tracker.mu.Lock()
	tracker.LastOutput = "" // Force re-evaluation
	tracker.mu.Unlock()

	// Second poll within cooldown should NOT inject again
	coord.pollPanes(ctx)
	sent = client.sentText()
	if len(sent) != 1 {
		t.Errorf("expected cooldown to prevent second injection, got %d sends", len(sent))
	}

	// Wait for cooldown to expire
	time.Sleep(150 * time.Millisecond)

	// Reset output again
	tracker.mu.Lock()
	tracker.LastOutput = ""
	tracker.mu.Unlock()

	// Third poll after cooldown should inject again
	coord.pollPanes(ctx)
	sent = client.sentText()
	if len(sent) != 2 {
		t.Errorf("expected injection after cooldown, got %d sends", len(sent))
	}
}

// TestCompactionReminderAlreadyPresent tests no injection if reminder text already in output.
func TestCompactionReminderAlreadyPresent(t *testing.T) {
	reminderText := "Reread AGENTS.md so it's still fresh in your mind."
	client := &fakePaneClient{
		panes: []Pane{{PaneID: 1, Title: "claude-code"}},
		// Output already contains the reminder text
		output: "Some output\nConversation compacted · ctrl+o for history\n" + reminderText + "\nMore output\n" + resumeTestPrompt,
	}

	cfg := DefaultConfig()
	cfg.CompactionReminderEnabled = true
	cfg.CompactionReminderPrompt = reminderText
	cfg.CompactionReminderCooldown = 10 * time.Millisecond
	coord := New(cfg)
	coord.paneClient = client

	ctx := context.Background()

	// Poll should NOT inject because reminder already present in output
	coord.pollPanes(ctx)

	sent := client.sentText()
	if len(sent) != 0 {
		t.Errorf("expected no sends when reminder already present, got %d: %v", len(sent), sent)
	}
}

// TestCompactionReminderNoCompaction tests no injection when no compaction banner detected.
func TestCompactionReminderNoCompaction(t *testing.T) {
	client := &fakePaneClient{
		panes:  []Pane{{PaneID: 1, Title: "claude-code"}},
		output: "Normal terminal output without compaction banner\n" + resumeTestPrompt,
	}

	cfg := DefaultConfig()
	cfg.CompactionReminderEnabled = true
	cfg.CompactionReminderPrompt = "Reread AGENTS.md"
	coord := New(cfg)
	coord.paneClient = client

	ctx := context.Background()

	// Poll should NOT inject because no compaction detected
	coord.pollPanes(ctx)

	sent := client.sentText()
	if len(sent) != 0 {
		t.Errorf("expected no sends without compaction banner, got %d: %v", len(sent), sent)
	}
}

// TestCompactionReminderWithANSI tests injection with ANSI-formatted compaction banner.
func TestCompactionReminderWithANSI(t *testing.T) {
	client := &fakePaneClient{
		panes: []Pane{{PaneID: 1, Title: "claude-code"}},
		// Output with ANSI color codes
		output: "\x1b[36mConversation compacted\x1b[0m · ctrl+o for history\n" + resumeTestPrompt,
	}

	cfg := DefaultConfig()
	cfg.CompactionReminderEnabled = true
	cfg.CompactionReminderPrompt = "Reread AGENTS.md"
	cfg.CompactionReminderCooldown = 100 * time.Millisecond
	coord := New(cfg)
	coord.paneClient = client

	ctx := context.Background()

	// Poll should detect compaction despite ANSI codes and inject reminder
	coord.pollPanes(ctx)

	sent := client.sentText()
	if len(sent) != 1 {
		t.Fatalf("expected 1 send with ANSI-formatted banner, got %d: %v", len(sent), sent)
	}
	if !strings.Contains(sent[0], "AGENTS.md") {
		t.Errorf("expected reminder to contain 'AGENTS.md', got %q", sent[0])
	}
}

// TestCompactionReminderNotInjectedWhenRateLimited tests no compaction injection during rate limit.
func TestCompactionReminderNotInjectedWhenRateLimited(t *testing.T) {
	client := &fakePaneClient{
		panes: []Pane{{PaneID: 1, Title: "claude-code"}},
		// Output with BOTH rate limit AND compaction banner
		output: "You've hit your limit on Claude usage today. This resets 2pm\n" +
			"Conversation compacted · ctrl+o for history\n" + resumeTestPrompt,
	}

	cfg := DefaultConfig()
	cfg.CompactionReminderEnabled = true
	cfg.CompactionReminderPrompt = "Reread AGENTS.md"
	cfg.LoginCooldown = 10 * time.Millisecond
	coord := New(cfg)
	coord.paneClient = client

	ctx := context.Background()

	// Poll should detect rate limit and inject /login, NOT the compaction reminder
	coord.pollPanes(ctx)

	sent := client.sentText()
	if want := []string{"/login\n"}; !slices.Equal(sent, want) {
		t.Fatalf("expected only the /login keys %q, got %q", want, sent)
	}
	// Verify no compaction reminder was sent
	for _, s := range sent {
		if strings.Contains(s, "AGENTS.md") {
			t.Errorf("should not inject compaction reminder when rate limited, got %q", s)
		}
	}
}

// TestCompactionReminderCustomPattern tests custom regex pattern for detection.
func TestCompactionReminderCustomPattern(t *testing.T) {
	client := &fakePaneClient{
		panes:  []Pane{{PaneID: 1, Title: "claude-code"}},
		output: "CUSTOM_COMPACTION_EVENT_12345\n" + resumeTestPrompt,
	}

	cfg := DefaultConfig()
	cfg.CompactionReminderEnabled = true
	cfg.CompactionReminderPrompt = "Custom reminder"
	cfg.CompactionReminderCooldown = 100 * time.Millisecond
	cfg.CompactionReminderRegex = regexp.MustCompile(`CUSTOM_COMPACTION_EVENT_\d+`)
	coord := New(cfg)
	coord.paneClient = client

	ctx := context.Background()

	// Poll should detect custom pattern and inject reminder
	coord.pollPanes(ctx)

	sent := client.sentText()
	if len(sent) != 1 {
		t.Fatalf("expected 1 send with custom pattern, got %d: %v", len(sent), sent)
	}
	if !strings.Contains(sent[0], "Custom reminder") {
		t.Errorf("expected custom reminder text, got %q", sent[0])
	}
}

// TestCompactionReminderPromptNewline tests that newline is appended to prompt.
func TestCompactionReminderPromptNewline(t *testing.T) {
	client := &fakePaneClient{
		panes:  []Pane{{PaneID: 1, Title: "claude-code"}},
		output: "Conversation compacted · ctrl+o for history\n" + resumeTestPrompt,
	}

	cfg := DefaultConfig()
	cfg.CompactionReminderEnabled = true
	cfg.CompactionReminderPrompt = "Reminder without newline" // No trailing \n
	cfg.CompactionReminderCooldown = 100 * time.Millisecond
	coord := New(cfg)
	coord.paneClient = client

	ctx := context.Background()
	coord.pollPanes(ctx)

	sent := client.sentText()
	if len(sent) != 1 {
		t.Fatalf("expected 1 send, got %d", len(sent))
	}
	// Verify newline was appended
	if !strings.HasSuffix(sent[0], "\n") {
		t.Errorf("expected prompt to end with newline, got %q", sent[0])
	}
}

// =============================================================================
// Replay-safe acceptance (caam-3ezz.8)
// =============================================================================

// newAwaitingCodeCoordinator returns a coordinator whose pane 1 is waiting for
// the code of request "req-1".
func newAwaitingCodeCoordinator(t *testing.T) (*Coordinator, *PaneTracker, *fakePaneClient) {
	t.Helper()
	client := &fakePaneClient{
		panes:  []Pane{{PaneID: 1}},
		output: "Browse to " + codePromptTestURL + "\nPaste code here if prompted >",
	}
	cfg := DefaultConfig()
	cfg.PaneClient = client
	coord := New(cfg)

	tracker := NewPaneTracker(1)
	tracker.LastOutput = client.output
	tracker.SetState(StateAuthPending)
	tracker.SetRequestID("req-1")
	tracker.SetOAuthURL(codePromptTestURL)
	coord.trackers[1] = tracker
	coord.requests["req-1"] = &AuthRequest{ID: "req-1", PaneID: 1, URL: codePromptTestURL, Status: RequestPending, CreatedAt: time.Now()}
	return coord, tracker, client
}

func TestQueuedAuthClaimsWaitForBrowserAndEnforceOwnership(t *testing.T) {
	coord, tracker, client := newAwaitingCodeCoordinator(t)
	coord.config.AuthTimeout = time.Second
	coord.config.AuthToken = "claim-api-token"
	// Time in the queue is not browser time, even after the old timeout.
	tracker.StateEntered = time.Now().Add(-time.Hour)
	coord.requests["req-1"].CreatedAt = tracker.StateEntered
	coord.pollPanes(context.Background())
	if tracker.GetState() != StateAuthPending || !coord.requests["req-1"].ClaimedAt.IsZero() {
		t.Fatal("unclaimed browser work expired")
	}
	api := NewAPIServer(coord, "", 0, nil)
	for _, endpoint := range []struct{ method, path string }{{"GET", "/auth/queue"}, {"POST", "/auth/claim"}} {
		w := httptest.NewRecorder()
		api.server.Handler.ServeHTTP(w, httptest.NewRequest(endpoint.method, endpoint.path, nil))
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated %s: status=%d", endpoint.path, w.Code)
		}
	}
	w := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/auth/queue", nil)
	req.Header.Set("Authorization", "Bearer claim-api-token")
	api.server.Handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK || w.Header().Get("X-Caam-Auth-Claim") != "1" || !coord.requests["req-1"].ClaimedAt.IsZero() {
		t.Fatalf("queue mutated claim or omitted capability: status=%d", w.Code)
	}

	// Two agents have listed the same work. Exactly one may open its browser.
	var wg sync.WaitGroup
	results := make(chan string, 2)
	for _, owner := range []string{"first-agent", "second-agent"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			remaining, err := coord.ClaimAuthRequest(context.Background(), "req-1", codePromptTestURL, owner)
			if err == nil {
				if remaining <= 0 || remaining > coord.config.AuthTimeout {
					t.Errorf("claim duration = %s", remaining)
				}
				results <- owner
			} else if !errors.Is(err, ErrAuthClaimConflict) {
				t.Errorf("competing claim: %v", err)
			}
		}()
	}
	wg.Wait()
	close(results)
	var owners []string
	for owner := range results {
		owners = append(owners, owner)
	}
	if len(owners) != 1 {
		t.Fatalf("claim owners = %v, want exactly one", owners)
	}
	owner := owners[0]
	firstClaim := coord.requests["req-1"].ClaimedAt
	if _, err := coord.ClaimAuthRequest(context.Background(), "req-1", codePromptTestURL, owner); err != nil ||
		!coord.requests["req-1"].ClaimedAt.Equal(firstClaim) {
		t.Fatalf("claim replay changed its deadline: %v", err)
	}
	if len(coord.GetQueuedRequests()) != 0 || len(coord.ClaimPendingRequests()) != 0 {
		t.Fatal("leased work was offered to another new or legacy agent")
	}
	for _, wrongOwner := range []string{"", "unrelated-owner"} {
		if err := coord.ReceiveAuthResponse(AuthResponse{RequestID: "req-1", Code: "CODE", ClaimID: wrongOwner}); !errors.Is(err, ErrAuthClaimConflict) {
			t.Fatalf("completion without ownership: %v", err)
		}
	}
	response := AuthResponse{RequestID: "req-1", Code: "CLAIMED-CODE", ClaimID: owner}
	if err := coord.ReceiveAuthResponse(response); err != nil {
		t.Fatal(err)
	}
	// A lost completion acknowledgement can still be replayed after expiry.
	coord.requests["req-1"].ClaimedAt = time.Now().Add(-time.Hour)
	if err := coord.ReceiveAuthResponse(response); err != nil {
		t.Fatalf("accepted completion was not replayable: %v", err)
	}
	coord.pollPanes(context.Background())
	coord.pollPanes(context.Background())
	if got := client.sentText(); len(got) != 1 || got[0] != "CLAIMED-CODE\n" {
		t.Fatalf("claimed code injection = %q, want exactly once", got)
	}
}

func TestQueuedAuthClaimRejectsChangedChallengesAndExpiredAttempts(t *testing.T) {
	for _, screen := range []string{
		"Browse to https://claude.ai/oauth/authorize?state=replacement\nPaste code here if prompted >",
		"Login cancelled\n❯ ",
		"Browse to " + codePromptTestURL + "\nPaste code here if prompted >manual-input",
	} {
		t.Run(screen, func(t *testing.T) {
			coord, _, client := newAwaitingCodeCoordinator(t)
			if len(coord.GetQueuedRequests()) != 1 {
				t.Fatal("request missing before native change")
			}
			client.output = screen // native screen changed before the monitor polled
			if _, err := coord.ClaimAuthRequest(context.Background(), "req-1", codePromptTestURL, "claim-owner"); !errors.Is(err, ErrAuthRequestClosed) {
				t.Fatalf("changed native screen was claimable: %v", err)
			}
			if !coord.requests["req-1"].ClaimedAt.IsZero() || len(client.sentText()) != 0 {
				t.Fatal("rejected native challenge changed the pane or started a lease")
			}
		})
	}
	coord, tracker, _ := newAwaitingCodeCoordinator(t)
	tracker.SetRequestID("replacement-episode")
	if _, err := coord.ClaimAuthRequest(context.Background(), "req-1", codePromptTestURL, "owner"); !errors.Is(err, ErrAuthRequestClosed) {
		t.Fatalf("superseded episode was claimable: %v", err)
	}
	tracker.SetRequestID("req-1")
	if _, err := coord.ClaimAuthRequest(context.Background(), "req-1", codePromptTestURL, "owner"); err != nil {
		t.Fatal(err)
	}
	coord.requests["req-1"].ClaimedAt = time.Now().Add(-coord.config.AuthTimeout - time.Second)
	if _, err := coord.ClaimAuthRequest(context.Background(), "req-1", codePromptTestURL, "owner"); !errors.Is(err, ErrAuthRequestClosed) {
		t.Fatalf("expired claim was renewed: %v", err)
	}
	if err := coord.ReceiveAuthResponse(AuthResponse{RequestID: "req-1", Code: "TOO-LATE", ClaimID: "owner"}); !errors.Is(err, ErrAuthRequestClosed) {
		t.Fatalf("expired claim delivered before the next monitor poll: %v", err)
	}
	if tracker.GetReceivedCode() != "" {
		t.Fatal("expired claim left a code for injection")
	}
}

func TestLegacyPendingKeepsItsExistingClaimContract(t *testing.T) {
	coord, _, _ := newAwaitingCodeCoordinator(t)
	listed := coord.ClaimPendingRequests()
	if len(listed) != 1 || listed[0].ClaimedAt.IsZero() || len(coord.GetQueuedRequests()) != 0 {
		t.Fatal("legacy fetch must claim its work and remove it from the new queue")
	}
	if _, err := coord.ClaimAuthRequest(context.Background(), "req-1", codePromptTestURL, "new-agent"); !errors.Is(err, ErrAuthClaimConflict) {
		t.Fatalf("new agent took legacy work: %v", err)
	}
	if err := coord.ReceiveAuthResponse(AuthResponse{RequestID: "req-1", Code: "LEGACY-CODE"}); err != nil {
		t.Fatalf("legacy completion no longer accepted: %v", err)
	}
}

func TestDelayedAuthCodeNeverTargetsChangedInput(t *testing.T) {
	oldPrompt := "Browse to " + codePromptTestURL + "\nPaste code here if prompted >"
	cases := []struct {
		name   string
		output string
	}{
		{"new challenge", oldPrompt + "\nBrowse to https://claude.ai/oauth/authorize?code=true&state=new\nPaste code here if prompted >"},
		{"manual success", oldPrompt + "\nLogin successful. Press Enter to continue"},
		{"cancelled", oldPrompt + "\nLogin cancelled\n❯ "},
		{"old prompt followed by work", oldPrompt + "\nI am working on the implementation.\n❯ "},
		{"old prompt followed by empty prompt", oldPrompt + "\n❯ "},
		{"user started entering code", oldPrompt + "manual-code"},
		{"missing challenge", "Paste code here if prompted >"},
	}
	for _, phase := range []string{"waiting", "accepted", "queued"} {
		for _, tc := range cases {
			t.Run(phase+"/"+tc.name, func(t *testing.T) {
				coord, tracker, client := newAwaitingCodeCoordinator(t)
				ctx := context.Background()
				response := AuthResponse{RequestID: "req-1", Code: "PRIVATE-CODE", Account: "a@example.com"}
				if phase != "waiting" {
					if err := coord.ReceiveAuthResponse(response); err != nil {
						t.Fatal(err)
					}
				}
				if phase == "queued" {
					coord.pollPanes(ctx)
					if tracker.GetState() != StateCodeReceived {
						t.Fatalf("state = %v, want CODE_RECEIVED", tracker.GetState())
					}
				}
				client.output = tc.output
				coord.pollPanes(ctx)
				if got := client.sentText(); len(got) != 0 {
					t.Fatalf("changed input received keystrokes: %q", got)
				}
				if tracker.GetState() != StateIdle {
					// Expire the redraw grace deterministically, without sleeping.
					tracker.SetCooldown("code_prompt_recheck", -time.Second)
					coord.pollPanes(ctx)
				}
				if tracker.GetState() != StateIdle || !tracker.HasGivenUp() || tracker.GetReceivedCode() != "" {
					t.Fatalf("interrupted attempt not retired: state=%v gave_up=%v", tracker.GetState(), tracker.HasGivenUp())
				}
				if len(coord.GetPendingRequests()) != 0 || coord.requests["req-1"] != nil {
					t.Fatal("interrupted request remains open")
				}
				err := coord.ReceiveAuthResponse(response)
				if phase == "waiting" && !errors.Is(err, ErrAuthRequestClosed) {
					t.Fatalf("late response = %v, want ErrAuthRequestClosed", err)
				}
				if phase != "waiting" && err != nil {
					t.Fatalf("accepted response replay must remain acknowledgement-only: %v", err)
				}
				coord.pollPanes(ctx)
				if got := client.sentText(); len(got) != 0 {
					t.Fatalf("retired attempt sent code, dismissal, retry or resume: %q", got)
				}
			})
		}
	}
}

func TestCodeDeliveryWaitsForRedrawAndAcceptsWrappedChallenge(t *testing.T) {
	for _, phase := range []string{"accepted", "queued"} {
		t.Run(phase, func(t *testing.T) {
			coord, tracker, client := newAwaitingCodeCoordinator(t)
			ctx := context.Background()
			if err := coord.ReceiveAuthResponse(AuthResponse{RequestID: "req-1", Code: "CODE-A"}); err != nil {
				t.Fatal(err)
			}
			wantPausedState := StateAuthPending
			if phase == "queued" {
				coord.pollPanes(ctx)
				wantPausedState = StateCodeReceived
			}
			client.output = "\x1b[2J\n\n"
			coord.pollPanes(ctx)
			if tracker.GetState() != wantPausedState || tracker.HasGivenUp() || len(client.sentText()) != 0 {
				t.Fatalf("redraw must pause delivery, state=%v", tracker.GetState())
			}
			client.output = "│ \x1b[36mhttps://claude.ai/oauth/authorize?code=true&\x1b[0m\n│ state=code-prompt │\n│ Paste code here if prompted > │\n╰────────────────╯\nEsc to cancel\n"
			coord.pollPanes(ctx)
			if phase == "accepted" {
				if tracker.GetState() != StateCodeReceived {
					t.Fatalf("matching wrapped challenge did not resume: %v", tracker.GetState())
				}
				coord.pollPanes(ctx)
			}
			if tracker.GetState() != StateAwaitingConfirm || !slices.Equal(client.sentText(), []string{"CODE-A\n"}) {
				t.Fatalf("valid prompt: state=%v sent=%q", tracker.GetState(), client.sentText())
			}
			tracker.mu.RLock()
			_, stillWaiting := tracker.Cooldowns["code_prompt_recheck"]
			tracker.mu.RUnlock()
			if stillWaiting {
				t.Fatal("restored prompt retained an old redraw deadline")
			}
		})
	}
}

func TestCodeDeliveryRequiresOriginalOpenRequest(t *testing.T) {
	cases := []struct {
		name   string
		change func(*Coordinator, *PaneTracker, *fakePaneClient)
	}{
		{"changed tracker URL", func(_ *Coordinator, tracker *PaneTracker, client *fakePaneClient) {
			newURL := "https://claude.ai/oauth/authorize?code=true&state=replaced"
			tracker.SetOAuthURL(newURL)
			client.output = "Browse to " + newURL + "\nPaste code here if prompted >"
		}},
		{"changed request URL", func(coord *Coordinator, _ *PaneTracker, _ *fakePaneClient) {
			coord.requests["req-1"].URL = "https://claude.ai/oauth/authorize?code=true&state=replaced"
		}},
		{"wrong pane", func(coord *Coordinator, _ *PaneTracker, _ *fakePaneClient) {
			coord.requests["req-1"].PaneID = 2
		}},
		{"expired status", func(coord *Coordinator, _ *PaneTracker, _ *fakePaneClient) {
			coord.requests["req-1"].Status = RequestExpired
		}},
		{"failed status", func(coord *Coordinator, _ *PaneTracker, _ *fakePaneClient) {
			coord.requests["req-1"].Status = RequestFailed
		}},
		{"completed status", func(coord *Coordinator, _ *PaneTracker, _ *fakePaneClient) {
			coord.requests["req-1"].Status = RequestCompleted
		}},
		{"closed request", func(coord *Coordinator, _ *PaneTracker, _ *fakePaneClient) {
			coord.closeRequest("req-1", RequestExpired)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			coord, tracker, client := newAwaitingCodeCoordinator(t)
			ctx := context.Background()
			if err := coord.ReceiveAuthResponse(AuthResponse{RequestID: "req-1", Code: "CODE-A"}); err != nil {
				t.Fatal(err)
			}
			coord.pollPanes(ctx)
			if tracker.GetState() != StateCodeReceived {
				t.Fatalf("state = %v, want CODE_RECEIVED", tracker.GetState())
			}
			tc.change(coord, tracker, client)
			coord.pollPanes(ctx)
			if tracker.GetState() != StateIdle || !tracker.HasGivenUp() || len(client.sentText()) != 0 {
				t.Fatalf("unbound request was not retired safely: state=%v sent=%q", tracker.GetState(), client.sentText())
			}
		})
	}
}

func TestInterruptedLoginAllowsLaterRateLimitEpisode(t *testing.T) {
	coord, tracker, client := newAwaitingCodeCoordinator(t)
	ctx := context.Background()
	client.output = "Login successful. Press Enter to continue"
	coord.pollPanes(ctx)
	if tracker.GetState() != StateIdle || !tracker.HasGivenUp() || len(client.sentText()) != 0 {
		t.Fatal("manual recovery must retire the request without touching the pane")
	}

	client.output = "You've hit your limit · resets 4pm\n" + resumeTestPrompt
	coord.pollPanes(ctx)
	if tracker.GetState() != StateRateLimited || tracker.HasGivenUp() || tracker.GetRetryCount() != 0 {
		t.Fatalf("later limit did not start a fresh episode: state=%v", tracker.GetState())
	}
	if want := []string{"/login\n"}; !slices.Equal(client.sentText(), want) {
		t.Fatalf("later episode sent %q, want %q", client.sentText(), want)
	}

	newURL := "https://claude.ai/oauth/authorize?code=true&state=later-episode"
	client.output = "Browse to " + newURL + "\nPaste code here if prompted >"
	coord.pollPanes(ctx)
	coord.pollPanes(ctx)
	pending := coord.GetPendingRequests()
	if len(pending) != 1 || pending[0].ID == "req-1" || pending[0].URL != newURL || tracker.GetState() != StateAuthPending {
		t.Fatalf("new episode did not create its own request: pending=%+v state=%v", pending, tracker.GetState())
	}
	if err := coord.ReceiveAuthResponse(AuthResponse{RequestID: "req-1", Code: "OLD-CODE"}); !errors.Is(err, ErrAuthRequestClosed) {
		t.Fatalf("old episode response = %v, want ErrAuthRequestClosed", err)
	}
}

func TestReceiveAuthResponseIsReplaySafe(t *testing.T) {
	coord, tracker, _ := newAwaitingCodeCoordinator(t)

	first := AuthResponse{RequestID: "req-1", Code: "CODE-A", Account: "a@example.com"}
	if err := coord.ReceiveAuthResponse(first); err != nil {
		t.Fatalf("first response: %v", err)
	}
	if got := coord.GetPendingRequests(); len(got) != 0 {
		t.Fatalf("accepted request still offered to agents: %+v", got)
	}

	// A redelivery after a lost acknowledgement is acknowledged again.
	if err := coord.ReceiveAuthResponse(first); err != nil {
		t.Fatalf("identical redelivery: %v", err)
	}

	// A different response never overwrites the accepted code.
	err := coord.ReceiveAuthResponse(AuthResponse{RequestID: "req-1", Code: "CODE-B", Account: "b@example.com"})
	if !errors.Is(err, ErrAuthResponseConflict) {
		t.Fatalf("conflicting response error = %v, want ErrAuthResponseConflict", err)
	}
	err = coord.ReceiveAuthResponse(AuthResponse{RequestID: "req-1", Error: "late failure"})
	if !errors.Is(err, ErrAuthResponseConflict) {
		t.Fatalf("late error response = %v, want ErrAuthResponseConflict", err)
	}
	if tracker.GetReceivedCode() != "CODE-A" || tracker.GetUsedAccount() != "a@example.com" {
		t.Fatalf("accepted response overwritten: code=%q account=%q", tracker.GetReceivedCode(), tracker.GetUsedAccount())
	}
	if tracker.GetState() != StateAuthPending {
		t.Fatalf("state = %v, want AUTH_PENDING until next poll", tracker.GetState())
	}
}

func TestReceiveAuthResponseRejectsEmptyOrAmbiguous(t *testing.T) {
	coord, tracker, _ := newAwaitingCodeCoordinator(t)

	for _, resp := range []AuthResponse{
		{RequestID: "req-1"},
		{RequestID: "req-1", Code: "   ", Account: "a@example.com"},
		{RequestID: "req-1", Code: "CODE", Error: "boom"},
		{Code: "CODE"},
	} {
		if err := coord.ReceiveAuthResponse(resp); !errors.Is(err, ErrInvalidAuthResponse) {
			t.Errorf("ReceiveAuthResponse(%+v) = %v, want ErrInvalidAuthResponse", resp, err)
		}
	}
	if tracker.GetReceivedCode() != "" || tracker.GetState() != StateAuthPending {
		t.Fatal("invalid responses must not change the pane")
	}
	if len(coord.GetPendingRequests()) != 1 {
		t.Fatal("invalid responses must leave the request pending")
	}
}

func TestReceiveAuthResponseReplayAfterCompletion(t *testing.T) {
	coord, tracker, client := newAwaitingCodeCoordinator(t)
	ctx := context.Background()

	accepted := AuthResponse{RequestID: "req-1", Code: "CODE-A", Account: "a@example.com"}
	if err := coord.ReceiveAuthResponse(accepted); err != nil {
		t.Fatalf("accept: %v", err)
	}
	coord.processPaneState(ctx, client.panes[0]) // -> CODE_RECEIVED
	coord.processPaneState(ctx, client.panes[0]) // inject -> AWAITING_CONFIRM
	client.output = "Logged in as a@example.com\n" + resumeTestPrompt
	coord.processPaneState(ctx, client.panes[0]) // -> RESUMING
	coord.processPaneState(ctx, client.panes[0]) // resume -> IDLE
	if tracker.GetState() != StateIdle {
		t.Fatalf("state = %v, want IDLE after the cycle", tracker.GetState())
	}

	// The agent's acknowledgement was lost; its retry arrives after the cycle.
	if err := coord.ReceiveAuthResponse(accepted); err != nil {
		t.Fatalf("redelivery after completion = %v, want acknowledgement", err)
	}
	if err := coord.ReceiveAuthResponse(AuthResponse{RequestID: "req-1", Code: "CODE-B"}); !errors.Is(err, ErrAuthResponseConflict) {
		t.Fatalf("conflict after completion = %v, want ErrAuthResponseConflict", err)
	}
	if err := coord.ReceiveAuthResponse(AuthResponse{RequestID: "never-issued", Code: "X"}); !errors.Is(err, ErrUnknownAuthRequest) {
		t.Fatalf("unknown request = %v, want ErrUnknownAuthRequest", err)
	}

	// Injection happened exactly once.
	injected := 0
	for _, s := range client.sentText() {
		if s == "CODE-A\n" {
			injected++
		}
	}
	if injected != 1 {
		t.Fatalf("code injected %d times, want 1", injected)
	}
}

func TestReceiveAuthResponseAfterTimeoutIsClosed(t *testing.T) {
	coord, tracker, client := newAwaitingCodeCoordinator(t)
	coord.config.AuthTimeout = 10 * time.Millisecond
	tracker.mu.Lock()
	tracker.StateEntered = time.Now().Add(-time.Second)
	tracker.mu.Unlock()
	// An agent fetched the request a second ago and never answered.
	coord.mu.Lock()
	coord.requests["req-1"].ClaimedAt = time.Now().Add(-time.Second)
	coord.mu.Unlock()

	coord.processPaneState(context.Background(), client.panes[0])
	if tracker.GetState() != StateFailed {
		t.Fatalf("state = %v, want FAILED after auth timeout", tracker.GetState())
	}

	err := coord.ReceiveAuthResponse(AuthResponse{RequestID: "req-1", Code: "LATE"})
	if !errors.Is(err, ErrAuthRequestClosed) {
		t.Fatalf("late code = %v, want ErrAuthRequestClosed", err)
	}
	if tracker.GetReceivedCode() != "" {
		t.Fatal("late code must not be stored")
	}
}

func TestAcceptedResponseWinsOverConcurrentTimeout(t *testing.T) {
	coord, tracker, client := newAwaitingCodeCoordinator(t)
	coord.config.AuthTimeout = 10 * time.Millisecond

	if err := coord.ReceiveAuthResponse(AuthResponse{RequestID: "req-1", Code: "CODE-A"}); err != nil {
		t.Fatalf("accept: %v", err)
	}
	// The poll that observes the code also sees the timeout elapsed.
	tracker.mu.Lock()
	tracker.StateEntered = time.Now().Add(-time.Second)
	tracker.mu.Unlock()

	coord.processPaneState(context.Background(), client.panes[0])
	if tracker.GetState() != StateCodeReceived {
		t.Fatalf("state = %v, want CODE_RECEIVED: an accepted code must not time out", tracker.GetState())
	}
}

func TestErrorResponseClosesRequestAndReplays(t *testing.T) {
	coord, tracker, _ := newAwaitingCodeCoordinator(t)

	failure := AuthResponse{RequestID: "req-1", Error: "browser crashed"}
	if err := coord.ReceiveAuthResponse(failure); err != nil {
		t.Fatalf("error response: %v", err)
	}
	if tracker.GetState() != StateFailed || tracker.GetErrorMessage() != "browser crashed" {
		t.Fatalf("state=%v error=%q", tracker.GetState(), tracker.GetErrorMessage())
	}
	if err := coord.ReceiveAuthResponse(failure); err != nil {
		t.Fatalf("redelivered error response = %v, want acknowledgement", err)
	}
	if err := coord.ReceiveAuthResponse(AuthResponse{RequestID: "req-1", Code: "CODE"}); !errors.Is(err, ErrAuthResponseConflict) {
		t.Fatalf("code after reported failure = %v, want ErrAuthResponseConflict", err)
	}
}

func TestConcurrentResponsesAcceptExactlyOne(t *testing.T) {
	coord, tracker, _ := newAwaitingCodeCoordinator(t)

	const n = 16
	results := make(chan error, n)
	var start sync.WaitGroup
	start.Add(1)
	for i := 0; i < n; i++ {
		go func(i int) {
			start.Wait()
			results <- coord.ReceiveAuthResponse(AuthResponse{RequestID: "req-1", Code: fmt.Sprintf("CODE-%d", i)})
		}(i)
	}
	start.Done()

	accepted := 0
	for i := 0; i < n; i++ {
		err := <-results
		switch {
		case err == nil:
			accepted++
		case errors.Is(err, ErrAuthResponseConflict):
		default:
			t.Errorf("unexpected error: %v", err)
		}
	}
	if accepted != 1 {
		t.Fatalf("accepted %d responses, want exactly 1", accepted)
	}
	if !strings.HasPrefix(tracker.GetReceivedCode(), "CODE-") {
		t.Fatalf("stored code = %q", tracker.GetReceivedCode())
	}
}

func TestPaneDisappearanceClosesRequest(t *testing.T) {
	coord, _, client := newAwaitingCodeCoordinator(t)
	client.panes = nil

	coord.pollPanes(context.Background())
	if len(coord.GetPendingRequests()) != 0 {
		t.Fatal("request for a vanished pane must not stay pending")
	}
	if err := coord.ReceiveAuthResponse(AuthResponse{RequestID: "req-1", Code: "CODE"}); !errors.Is(err, ErrAuthRequestClosed) {
		t.Fatalf("code for vanished pane = %v, want ErrAuthRequestClosed", err)
	}
}

func TestClosedRequestsPrunedAfterReplayWindow(t *testing.T) {
	coord, _, client := newAwaitingCodeCoordinator(t)
	coord.config.ResponseReplayWindow = time.Millisecond
	if err := coord.ReceiveAuthResponse(AuthResponse{RequestID: "req-1", Error: "nope"}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	client.output = "idle"
	coord.pollPanes(context.Background())

	if err := coord.ReceiveAuthResponse(AuthResponse{RequestID: "req-1", Error: "nope"}); !errors.Is(err, ErrUnknownAuthRequest) {
		t.Fatalf("after replay window = %v, want ErrUnknownAuthRequest", err)
	}
}

func TestAPICompleteStatusCodes(t *testing.T) {
	coord, _, _ := newAwaitingCodeCoordinator(t)
	api := NewAPIServer(coord, "", 0, nil)

	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/auth/complete", strings.NewReader(body))
		w := httptest.NewRecorder()
		api.handleComplete(w, req)
		return w
	}

	if w := post(`{"request_id":"req-1"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("empty response status = %d, want 400", w.Code)
	}
	w := post(`{"request_id":"req-1","code":"CODE-A","account":"a@example.com"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("accept status = %d, want 200 (%s)", w.Code, w.Body.String())
	}
	var ack CompleteAck
	if err := json.Unmarshal(w.Body.Bytes(), &ack); err != nil || ack.Status != "accepted" || ack.RequestID != "req-1" {
		t.Fatalf("ack = %+v (%v)", ack, err)
	}
	if w := post(`{"request_id":"req-1","code":"CODE-A","account":"a@example.com"}`); w.Code != http.StatusOK {
		t.Fatalf("duplicate status = %d, want 200", w.Code)
	}
	if w := post(`{"request_id":"req-1","code":"CODE-B"}`); w.Code != http.StatusConflict {
		t.Fatalf("conflict status = %d, want 409", w.Code)
	}
	if w := post(`{"request_id":"other","code":"X"}`); w.Code != http.StatusNotFound {
		t.Fatalf("unknown status = %d, want 404", w.Code)
	}

	coord.closeRequest("req-1", RequestExpired)
	coord.mu.Lock()
	coord.closed["req-2"] = &AuthRequest{ID: "req-2", Status: RequestExpired, closedAt: time.Now()}
	coord.mu.Unlock()
	if w := post(`{"request_id":"req-2","code":"X"}`); w.Code != http.StatusGone {
		t.Fatalf("closed status = %d, want 410", w.Code)
	}
}

func TestListenSecurity(t *testing.T) {
	for _, bind := range []string{"", "127.0.0.1", "localhost", "::1", "[::1]", "127.0.0.2"} {
		if !IsLoopbackBind(bind) {
			t.Errorf("IsLoopbackBind(%q) = false", bind)
		}
		if err := ValidateListenSecurity(bind, ""); err != nil {
			t.Errorf("loopback %q without token rejected: %v", bind, err)
		}
	}
	for _, bind := range []string{"0.0.0.0", "::", "100.64.0.5", "example.com"} {
		if IsLoopbackBind(bind) {
			t.Errorf("IsLoopbackBind(%q) = true", bind)
		}
		if err := ValidateListenSecurity(bind, ""); err == nil {
			t.Errorf("%q without token accepted", bind)
		}
		if err := ValidateListenSecurity(bind, "tok"); err != nil {
			t.Errorf("%q with token rejected: %v", bind, err)
		}
	}
	if got := ListenAddress("::1", 7890); got != "[::1]:7890" {
		t.Errorf("ListenAddress(::1) = %q", got)
	}
	if got := ListenAddress("", 7890); got != "127.0.0.1:7890" {
		t.Errorf("ListenAddress(\"\") = %q", got)
	}
}

func TestFileConfigApply(t *testing.T) {
	cfg, err := FileConfig{PollInterval: "1s", ResumeCooldown: "3s", Backend: "WezTerm", AuthToken: "t"}.Apply(DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PollInterval != time.Second || cfg.ResumeCooldown != 3*time.Second || cfg.Backend != BackendWezTerm || cfg.AuthToken != "t" {
		t.Fatalf("applied config = %+v", cfg)
	}
	if cfg.AuthTimeout != DefaultConfig().AuthTimeout {
		t.Fatal("unset fields must keep defaults")
	}
	for _, bad := range []FileConfig{{AuthTimeout: "soon"}, {StateTimeout: "0s"}, {Backend: "screen"}, {OutputLines: -1}} {
		if _, err := bad.Apply(DefaultConfig()); err == nil {
			t.Errorf("Apply(%+v) accepted invalid config", bad)
		}
	}
}

func TestFailedLoginIsRetriedWithinBudget(t *testing.T) {
	client := &fakePaneClient{panes: []Pane{{PaneID: 1}}}
	cfg := DefaultConfig()
	cfg.PaneClient = client
	cfg.StateTimeout = time.Second
	cfg.MaxLoginRetries = 2
	coord := New(cfg)

	tracker := NewPaneTracker(1)
	tracker.LastOutput = client.output
	coord.trackers[1] = tracker
	fail := func() {
		client.output = "Browse to " + codePromptTestURL + "\nPaste code here if prompted > abc\nInvalid code"
		tracker.SetOAuthURL(codePromptTestURL)
		tracker.SetAuthResponse("abc", "account@example.com")
		tracker.markCodeSubmitted("abc")
		tracker.SetState(StateFailed)
		tracker.mu.Lock()
		tracker.StateEntered = time.Now().Add(-2 * time.Second)
		tracker.mu.Unlock()
		tracker.ClearCooldown("login")
		coord.processPaneState(context.Background(), client.panes[0])
	}

	for attempt := 1; attempt <= 2; attempt++ {
		fail()
		if tracker.GetState() != StatePreparingLogin || tracker.GetRetryCount() != attempt-1 {
			t.Fatalf("attempt %d did not wait for the dismissed login: state=%v retries=%d", attempt, tracker.GetState(), tracker.GetRetryCount())
		}
		client.output = "Invalid code\n" + resumeTestPrompt
		tracker.ClearCooldown("login_transition")
		coord.processPaneState(context.Background(), client.panes[0])
		if tracker.GetState() != StateRateLimited || tracker.GetRetryCount() != attempt {
			t.Fatalf("attempt %d: state=%v retries=%d, want RATE_LIMITED/%d", attempt, tracker.GetState(), tracker.GetRetryCount(), attempt)
		}
	}
	if logins := countLogins(client.sentText()); logins != 2 {
		t.Fatalf("/login injected %d times, want 2", logins)
	}

	// Budget exhausted: the pane is left for a human.
	fail()
	if tracker.GetState() != StateIdle {
		t.Fatalf("state after exhausted retries = %v, want IDLE", tracker.GetState())
	}
	if countLogins(client.sentText()) != 2 {
		t.Fatal("no further /login once retries are exhausted")
	}

	// A fresh rate limit starts a new episode with a full budget.
	client.output = "...\nYou've hit your limit · resets 9pm\n" + resumeTestPrompt
	coord.processPaneState(context.Background(), client.panes[0])
	if tracker.GetState() != StateRateLimited || tracker.GetRetryCount() != 0 {
		t.Fatalf("new episode: state=%v retries=%d", tracker.GetState(), tracker.GetRetryCount())
	}
}

// switchablePane is a multiplexer backend that can be started and stopped.
type switchablePane struct {
	name string
	up   atomic.Bool
	sent atomic.Int32
}

func (p *switchablePane) ListPanes(ctx context.Context) ([]Pane, error) {
	if !p.up.Load() {
		return nil, fmt.Errorf("%s: no server running", p.name)
	}
	return []Pane{{PaneID: 7, Title: p.name}}, nil
}

func (p *switchablePane) GetText(ctx context.Context, paneID int, startLine int) (string, error) {
	return p.name + " output", nil
}

func (p *switchablePane) SendText(ctx context.Context, paneID int, text string, noPaste bool) error {
	p.sent.Add(1)
	return nil
}

func (p *switchablePane) IsAvailable(ctx context.Context) bool { return p.up.Load() }
func (p *switchablePane) Backend() string                      { return p.name }

func TestAutoBackendFollowsTheRunningMultiplexer(t *testing.T) {
	ctx := context.Background()
	wezterm := &switchablePane{name: "wezterm"}
	tmux := &switchablePane{name: "tmux"}

	// Started before any multiplexer (systemd at boot): WezTerm by preference.
	auto := newAutoPaneClient(ctx, slog.Default(), wezterm, tmux)
	if auto.Backend() != "wezterm" || auto.IsAvailable(ctx) {
		t.Fatalf("no multiplexer: backend=%s available=%v", auto.Backend(), auto.IsAvailable(ctx))
	}
	if _, err := auto.ListPanes(ctx); err == nil {
		t.Fatal("ListPanes succeeded with no multiplexer running")
	}

	// The user starts tmux: the next poll finds its panes.
	tmux.up.Store(true)
	panes, err := auto.ListPanes(ctx)
	if err != nil || len(panes) != 1 || panes[0].Title != "tmux" {
		t.Fatalf("after tmux started: panes=%v err=%v", panes, err)
	}
	if auto.Backend() != "tmux" {
		t.Fatalf("backend = %s, want tmux", auto.Backend())
	}
	if err := auto.SendText(ctx, 7, "/login\n", true); err != nil || tmux.sent.Load() != 1 || wezterm.sent.Load() != 0 {
		t.Fatalf("injection went to the wrong backend: tmux=%d wezterm=%d err=%v", tmux.sent.Load(), wezterm.sent.Load(), err)
	}

	// WezTerm appearing while tmux still answers does not flip backends.
	wezterm.up.Store(true)
	if _, err := auto.ListPanes(ctx); err != nil || auto.Backend() != "tmux" {
		t.Fatalf("backend flipped while tmux answers: %s err=%v", auto.Backend(), err)
	}

	// tmux exits: WezTerm takes over.
	tmux.up.Store(false)
	panes, err = auto.ListPanes(ctx)
	if err != nil || panes[0].Title != "wezterm" || auto.Backend() != "wezterm" {
		t.Fatalf("after tmux exited: panes=%v backend=%s err=%v", panes, auto.Backend(), err)
	}
}

func TestAutoBackendPrefersWezTermWhenBothRun(t *testing.T) {
	ctx := context.Background()
	wezterm := &switchablePane{name: "wezterm"}
	tmux := &switchablePane{name: "tmux"}
	wezterm.up.Store(true)
	tmux.up.Store(true)
	if got := newAutoPaneClient(ctx, slog.Default(), wezterm, tmux).Backend(); got != "wezterm" {
		t.Fatalf("backend = %s, want wezterm", got)
	}
}

type recoveryBackend struct {
	fakePaneClient
	name   string
	up     atomic.Bool
	onRead func()
}

func (p *recoveryBackend) ListPanes(ctx context.Context) ([]Pane, error) {
	if !p.up.Load() {
		return nil, fmt.Errorf("%s is unavailable", p.name)
	}
	return p.fakePaneClient.ListPanes(ctx)
}

func (p *recoveryBackend) GetText(ctx context.Context, paneID, startLine int) (string, error) {
	if p.onRead != nil {
		p.onRead()
	}
	return p.fakePaneClient.GetText(ctx, paneID, startLine)
}

func (p *recoveryBackend) IsAvailable(context.Context) bool { return p.up.Load() }
func (p *recoveryBackend) Backend() string                  { return p.name }

func newBackendRecovery(t *testing.T) (*Coordinator, *autoPaneClient, *recoveryBackend, *recoveryBackend, *AuthRequest) {
	t.Helper()
	wezterm := &recoveryBackend{name: "wezterm"}
	tmux := &recoveryBackend{name: "tmux"}
	wezterm.panes = []Pane{{PaneID: 7, Title: "original session"}}
	tmux.panes = []Pane{{PaneID: 7, Title: "unrelated session"}}
	wezterm.output = "https://claude.ai/oauth/authorize?code_challenge=backend-test\nPaste code here if prompted >"
	tmux.output = resumeTestPrompt
	wezterm.up.Store(true)
	tmux.up.Store(true)
	auto := newAutoPaneClient(context.Background(), slog.Default(), wezterm, tmux)
	cfg := DefaultConfig()
	cfg.PaneClient = auto
	coord := New(cfg)
	coord.pollPanes(context.Background()) // Adopt the current native challenge.
	coord.pollPanes(context.Background()) // Publish work for this exact backend.
	requests := coord.GetQueuedRequests()
	if len(requests) != 1 {
		t.Fatalf("expected one native authentication request, got %d", len(requests))
	}
	return coord, auto, wezterm, tmux, requests[0]
}

func TestAutoBackendRetiresRecoveryForOverlappingPaneIDs(t *testing.T) {
	for _, state := range []PaneState{StateAuthPending, StateCodeReceived, StateAwaitingConfirm, StateResuming, StateFailed} {
		t.Run(state.String(), func(t *testing.T) {
			coord, _, wezterm, tmux, req := newBackendRecovery(t)
			tracker := coord.trackers[7]
			response := AuthResponse{RequestID: req.ID, Code: "fixture-auth-code", Account: "original@example.com"}
			accepted := state == StateCodeReceived || state == StateAwaitingConfirm || state == StateResuming
			if accepted {
				if err := coord.ReceiveAuthResponse(response); err != nil {
					t.Fatal(err)
				}
			}
			tracker.SetState(state)
			tracker.SetHoldUntil(time.Now().Add(time.Hour))
			tracker.SetCooldown("login", time.Hour)
			completed := 0
			coord.OnAuthComplete = func(int, string) { completed++ }

			wezterm.up.Store(false)
			coord.pollPanes(context.Background())

			if coord.Backend() != "tmux" || completed != 0 || len(wezterm.sentText()) != 0 || len(tmux.sentText()) != 0 {
				t.Fatalf("failover delivered old recovery: backend=%s completed=%d wezterm=%q tmux=%q", coord.Backend(), completed, wezterm.sentText(), tmux.sentText())
			}
			current := coord.trackers[7]
			if current == nil || current == tracker || current.GetState() != StateIdle || current.GetRequestID() != "" || !current.GetHoldUntil().IsZero() || current.IsOnCooldown("login") {
				t.Fatal("unrelated pane inherited the previous backend's recovery state")
			}
			if closed := coord.closed[req.ID]; closed == nil || closed.Status != RequestExpired {
				t.Fatalf("previous request was not retired: %+v", closed)
			}
			if len(coord.GetQueuedRequests()) != 0 || len(coord.ClaimPendingRequests()) != 0 {
				t.Fatal("previous backend's request is still offered to agents")
			}
			if _, err := coord.ClaimAuthRequest(context.Background(), req.ID, req.URL, "late-claim"); !errors.Is(err, ErrAuthRequestClosed) {
				t.Fatalf("old request claim = %v, want closed", err)
			}
			// A previously acknowledged delivery remains replay-safe, but it
			// cannot put its code or completion into the replacement pane.
			err := coord.ReceiveAuthResponse(response)
			if (accepted && err != nil) || (!accepted && !errors.Is(err, ErrAuthRequestClosed)) {
				t.Fatalf("late delivery: accepted=%v error=%v", accepted, err)
			}
			coord.pollPanes(context.Background())
			if len(tmux.sentText()) != 0 || completed != 0 {
				t.Fatal("late delivery resumed an unrelated pane")
			}
		})
	}
}

func TestAutoBackendHTTPInventoryCannotRedirectObservedResume(t *testing.T) {
	for _, switchAtRead := range []int{1, 2} {
		t.Run(fmt.Sprintf("read-%d", switchAtRead), func(t *testing.T) {
			coord, _, wezterm, tmux, req := newBackendRecovery(t)
			if err := coord.ReceiveAuthResponse(AuthResponse{RequestID: req.ID, Code: "fixture-auth-code", Account: "original@example.com"}); err != nil {
				t.Fatal(err)
			}
			coord.trackers[7].SetState(StateResuming)
			wezterm.output = resumeTestPrompt
			completed := 0
			coord.OnAuthComplete = func(int, string) { completed++ }
			api := NewAPIServer(coord, "", 0, nil)
			reads, inventoryStatus := 0, 0
			wezterm.onRead = func() {
				reads++
				if reads != switchAtRead {
					return
				}
				wezterm.up.Store(false)
				w := httptest.NewRecorder()
				api.handleListPanes(w, httptest.NewRequest(http.MethodGet, "/panes", nil))
				inventoryStatus = w.Code
			}

			coord.pollPanes(context.Background())
			if reads != switchAtRead || inventoryStatus != http.StatusOK || coord.Backend() != "tmux" {
				t.Fatalf("inventory did not switch during observation: reads=%d status=%d backend=%s", reads, inventoryStatus, coord.Backend())
			}
			if len(wezterm.sentText()) != 0 || len(tmux.sentText()) != 0 || completed != 0 {
				t.Fatalf("stale observation delivered input: wezterm=%q tmux=%q completed=%d", wezterm.sentText(), tmux.sentText(), completed)
			}
			if closed := coord.closed[req.ID]; closed == nil || closed.Status != RequestExpired {
				t.Fatal("HTTP inventory failed to retire the previous request")
			}
		})
	}
}

func TestAutoBackendBindingsDoNotReviveAfterSwitchingBack(t *testing.T) {
	coord, auto, wezterm, tmux, _ := newBackendRecovery(t)
	_, bound, err := coord.listPanes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	wezterm.up.Store(false)
	if _, _, err := coord.listPanes(context.Background()); err != nil {
		t.Fatal(err)
	}
	wezterm.up.Store(true)
	tmux.up.Store(false)
	if _, _, err := coord.listPanes(context.Background()); err != nil {
		t.Fatal(err)
	}
	if coord.Backend() != "wezterm" {
		t.Fatal("expected the original backend to return")
	}
	if _, err := auto.GetText(bound, 7, -100); !errors.Is(err, errPaneBackendChanged) {
		t.Fatalf("stale observation = %v, want changed backend", err)
	}
	if err := auto.SendText(bound, 7, "fixture-auth-code\n", true); !errors.Is(err, errPaneBackendChanged) {
		t.Fatalf("stale injection = %v, want changed backend", err)
	}
	if len(wezterm.sentText()) != 0 || len(tmux.sentText()) != 0 {
		t.Fatal("an earlier backend generation delivered input")
	}
}

func TestAutoBackendClaimRejectsInventoryChangeDuringRead(t *testing.T) {
	coord, _, wezterm, tmux, req := newBackendRecovery(t)
	// Identical visible content cannot authorize an old request on a new
	// multiplexer; the native source generation must still match.
	tmux.output = wezterm.output
	api := NewAPIServer(coord, "", 0, nil)
	wezterm.onRead = func() {
		wezterm.up.Store(false)
		w := httptest.NewRecorder()
		api.handleListPanes(w, httptest.NewRequest(http.MethodGet, "/panes", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("replacement inventory returned %d", w.Code)
		}
	}
	if _, err := coord.ClaimAuthRequest(context.Background(), req.ID, req.URL, "old-browser-attempt"); err == nil {
		t.Fatal("browser claim was accepted across a native backend change")
	}
	closed := coord.closed[req.ID]
	if closed == nil || closed.Status != RequestExpired || !closed.ClaimedAt.IsZero() {
		t.Fatalf("old claim was not retired without a lease: %+v", closed)
	}
	if err := coord.ReceiveAuthResponse(AuthResponse{RequestID: req.ID, ClaimID: "old-browser-attempt", Code: "fixture-auth-code"}); !errors.Is(err, ErrAuthRequestClosed) {
		t.Fatalf("old browser response returned %v, want closed", err)
	}
	if len(wezterm.sentText()) != 0 || len(tmux.sentText()) != 0 {
		t.Fatal("interrupted claim delivered terminal input")
	}
}

func TestAutoBackendTransientOutagePreservesRecovery(t *testing.T) {
	coord, _, wezterm, tmux, req := newBackendRecovery(t)
	tracker := coord.trackers[7]
	backend := coord.backend
	wezterm.up.Store(false)
	tmux.up.Store(false)
	coord.pollPanes(context.Background())
	if coord.trackers[7] != tracker || coord.requests[req.ID] == nil || !backend.same(coord.backend) {
		t.Fatal("failed inventory discarded an active recovery without a backend change")
	}
	wezterm.up.Store(true)
	coord.pollPanes(context.Background())
	if coord.trackers[7] != tracker || !backend.same(coord.backend) || tracker.GetState() != StateAuthPending {
		t.Fatal("returning original backend lost its pending challenge")
	}
	if _, err := coord.ClaimAuthRequest(context.Background(), req.ID, req.URL, "original-claim"); err != nil {
		t.Fatalf("original request is no longer claimable: %v", err)
	}
	if err := coord.ReceiveAuthResponse(AuthResponse{RequestID: req.ID, ClaimID: "original-claim", Code: "fixture-auth-code", Account: "original@example.com"}); err != nil {
		t.Fatal(err)
	}
	coord.pollPanes(context.Background())
	coord.pollPanes(context.Background())
	wezterm.output = "Login successful.\n" + resumeTestPrompt
	coord.pollPanes(context.Background())
	coord.pollPanes(context.Background())
	if got, want := wezterm.sentText(), []string{"fixture-auth-code\n", coord.config.ResumePrompt}; !slices.Equal(got, want) || coord.closed[req.ID].Status != RequestCompleted {
		t.Fatalf("recovered session did not complete: writes=%q want=%q", got, want)
	}
	if len(tmux.sentText()) != 0 {
		t.Fatal("unused fallback received recovery input")
	}
}

func TestResumeDismissesPostLoginScreenBeforePrompting(t *testing.T) {
	client := &fakePaneClient{panes: []Pane{{PaneID: 1, Title: "claude"}}}
	cfg := DefaultConfig()
	cfg.ResumePrompt = "proceed\n"
	coord := New(cfg)
	coord.paneClient = client
	tracker := NewPaneTracker(1)
	tracker.SetState(StateResuming)
	coord.trackers[1] = tracker
	ctx := context.Background()

	// Text typed on this screen would be swallowed; it needs an Enter first.
	client.output = "\x1b[32mLogin successful.\x1b[0m Press Enter to continue…"
	coord.pollPanes(ctx)
	coord.pollPanes(ctx) // still on the confirmation screen: nothing more is typed
	if got := client.sentText(); len(got) != 1 || got[0] != "\n" {
		t.Fatalf("sent %q, want a single Enter to dismiss the screen", got)
	}
	if tracker.GetState() != StateResuming {
		t.Fatalf("state = %v, want still resuming", tracker.GetState())
	}

	// Back at the prompt (the dismissed screen may linger in scrollback).
	client.output = "Login successful. Press Enter to continue…\n\n" + resumeTestPrompt
	coord.pollPanes(ctx)
	if got, want := client.sentText(), []string{"\n", "proceed\n"}; !slices.Equal(got, want) {
		t.Fatalf("sent %q, want Enter then one submitted prompt %q", got, want)
	}
	if tracker.GetState() != StateIdle {
		t.Fatalf("state = %v, want idle after resuming", tracker.GetState())
	}
}

type resumeGuardPane struct {
	*fakePaneClient
	read      func() (string, error)
	sendErr   error
	attempts  []string
	readCount int
}

func (p *resumeGuardPane) GetText(_ context.Context, _ int, _ int) (string, error) {
	p.readCount++
	return p.read()
}

func (p *resumeGuardPane) SendText(ctx context.Context, paneID int, text string, noPaste bool) error {
	p.attempts = append(p.attempts, text)
	if p.sendErr != nil {
		return p.sendErr
	}
	return p.fakePaneClient.SendText(ctx, paneID, text, noPaste)
}

func TestAutomaticRecoveryUsesCurrentEventAfterConversationHistory(t *testing.T) {
	for _, history := range []string{
		"❯ fix the bug\n⏺ Tried the requested change.\n",
		"❯ fix the bug\n✻ Thinking… (3s · esc to interrupt)\n",
		"Select login method:\n❯ 1. Claude account with subscription\nLogged in as account@example.com\n❯ fix the bug\n⏺ Tried the requested change.\n",
	} {
		for _, action := range []string{"login", "compaction"} {
			t.Run(action+"/"+history, func(t *testing.T) {
				banner, want := "You've hit your limit · resets 3pm\n", "/login\n"
				if action == "compaction" {
					banner, want = "Conversation compacted · ctrl+o for history\n", "Remember the repository instructions.\n"
				}
				client := &fakePaneClient{panes: []Pane{{PaneID: 1}}, output: history + banner + resumeTestPrompt}
				cfg := DefaultConfig()
				cfg.PaneClient = client
				cfg.CompactionReminderEnabled = true
				cfg.CompactionReminderPrompt = "Remember the repository instructions."
				coord := New(cfg)
				coord.pollPanes(context.Background())
				if sent := client.sentText(); !slices.Equal(sent, []string{want}) {
					t.Fatalf("completed history blocked %s: sent=%q state=%v", action, sent, coord.trackers[1].GetState())
				}
			})
		}
	}
}

func TestAutomaticLoginRechecksCurrentInputWithoutClearingDrafts(t *testing.T) {
	const banner = "You've hit your limit · resets 3pm\n"
	for _, screen := range []string{
		banner + "user@host:~$ ",
		banner + "────\n❯ keep my unfinished instructions\n────\n? for shortcuts\n",
		banner + "────\n❯ continue\n────\n? for shortcuts\n",
		banner + "────\n❯ multiline draft\n────\n> \n────\n? for shortcuts\n",
		"────\n❯ preserve this multiline draft\n" + banner + resumeTestPrompt,
		"────\n❯ preserve this long draft\n" + strings.Repeat("draft continuation\n", 20) + banner + resumeTestPrompt,
		banner + "Thinking (esc to interrupt)\n" + resumeTestPrompt,
		usageLimitMenu + "\nuser@host:~$ ",
		"Login successful. Press Enter to continue…\n" + resumeTestPrompt,
	} {
		t.Run(screen, func(t *testing.T) {
			base := &fakePaneClient{panes: []Pane{{PaneID: 1}}}
			client := &resumeGuardPane{fakePaneClient: base, read: func() (string, error) { return screen, nil }}
			cfg := DefaultConfig()
			cfg.PaneClient = client
			coord := New(cfg)
			tracker := NewPaneTracker(1)
			coord.trackers[1] = tracker
			failures := 0
			coord.OnAuthFailed = func(int, error) { failures++ }
			// The polling observation was safe; input changed before the write.
			coord.handleIdleState(context.Background(), base.panes[0], tracker, banner+resumeTestPrompt)
			if len(client.attempts) != 0 || tracker.GetState() != StateIdle || !tracker.HasGivenUp() || failures != 1 {
				t.Fatalf("changed input: attempted=%q state=%v gaveUp=%v failures=%d", client.attempts, tracker.GetState(), tracker.HasGivenUp(), failures)
			}
		})
	}
}

func TestAutomaticLoginWaitsForRedrawAndPreservesDraftAfterEscape(t *testing.T) {
	ctx := context.Background()
	client := &fakePaneClient{panes: []Pane{{PaneID: 1}}, output: usageLimitMenu}
	cfg := DefaultConfig()
	cfg.PaneClient = client
	coord := New(cfg)
	coord.pollPanes(ctx)
	tracker := coord.trackers[1]
	if !slices.Equal(client.sentText(), []string{KeyEscape}) || tracker.GetState() != StatePreparingLogin {
		t.Fatalf("initial limit menu: sent=%q state=%v", client.sentText(), tracker.GetState())
	}
	tracker.ClearCooldown("login_transition")
	client.output = "\x1b[2J\x1b[H\n"
	coord.pollPanes(ctx)
	if !slices.Equal(client.sentText(), []string{KeyEscape}) || tracker.GetState() != StatePreparingLogin {
		t.Fatal("blank redraw authorized more input")
	}
	client.output = "You've hit your limit · resets 3pm\n────\n❯ continue\n────\n? for shortcuts\n"
	coord.pollPanes(ctx)
	if !slices.Equal(client.sentText(), []string{KeyEscape}) || !tracker.HasGivenUp() {
		t.Fatalf("draft after Escape was modified: sent=%q gaveUp=%v", client.sentText(), tracker.HasGivenUp())
	}

	// A redraw that never completes gets a bounded wait, not an assumed prompt.
	client.output = "You've hit your limit · resets 4pm\n"
	coord.pollPanes(ctx)
	if tracker.GetState() != StatePreparingLogin {
		t.Fatalf("partial frame state = %v", tracker.GetState())
	}
	tracker.mu.Lock()
	tracker.StateEntered = time.Now().Add(-2 * cfg.StateTimeout)
	tracker.mu.Unlock()
	coord.pollPanes(ctx)
	if !slices.Equal(client.sentText(), []string{KeyEscape}) || tracker.GetState() != StateIdle || !tracker.HasGivenUp() {
		t.Fatal("timed-out redraw did not stop safely")
	}
}

func TestAutomaticRecoveryRefusesChangedOwnedChallenge(t *testing.T) {
	oldPrompt := "Browse to " + codePromptTestURL + "\nPaste code here if prompted >"
	for _, screen := range []string{
		oldPrompt + "new human code",
		oldPrompt + "\nuser@host:~$ ",
		"Browse to https://claude.ai/oauth/authorize?code=true&state=replacement\nPaste code here if prompted >",
		"────\n❯ preserve this draft\n────\n? for shortcuts\n",
	} {
		for _, action := range []string{"retry", "stand_down"} {
			t.Run(action+"/"+screen, func(t *testing.T) {
				base := &fakePaneClient{panes: []Pane{{PaneID: 1}}}
				client := &resumeGuardPane{fakePaneClient: base, read: func() (string, error) { return screen, nil }}
				cfg := DefaultConfig()
				cfg.PaneClient = client
				coord := New(cfg)
				tracker := NewPaneTracker(1)
				tracker.SetState(StateFailed)
				tracker.SetOAuthURL(codePromptTestURL)
				tracker.SetAuthResponse("previously-submitted-code", "account@example.com")
				until := time.Now().Add(time.Hour)
				tracker.SetHoldUntil(until)
				coord.trackers[1] = tracker
				if action == "retry" {
					coord.retryOrGiveUp(context.Background(), tracker, oldPrompt)
				} else {
					coord.standDown(context.Background(), tracker, until)
				}
				if len(client.attempts) != 0 || tracker.GetState() != StateIdle || !tracker.HasGivenUp() || tracker.GetRetryCount() != 0 || !tracker.GetHoldUntil().Equal(until) {
					t.Fatalf("changed owned challenge: attempted=%q state=%v retries=%d", client.attempts, tracker.GetState(), tracker.GetRetryCount())
				}
			})
		}
	}
}

func TestAutomaticRecoveryWriteFailuresDoNotAdvanceState(t *testing.T) {
	ctx := context.Background()
	for _, action := range []string{"login", "method", "stand_down"} {
		t.Run(action, func(t *testing.T) {
			screen := "You've hit your limit · resets 3pm\n" + resumeTestPrompt
			if action == "method" {
				screen = "Select login method:\n❯ 1. Claude account with subscription\n2. Anthropic Console account\nEsc to cancel"
			} else if action == "stand_down" {
				screen = "Browse to " + codePromptTestURL + "\nPaste code here if prompted >"
			}
			base := &fakePaneClient{panes: []Pane{{PaneID: 1}}}
			client := &resumeGuardPane{fakePaneClient: base, read: func() (string, error) { return screen, nil }, sendErr: errors.New("native write failed")}
			cfg := DefaultConfig()
			cfg.PaneClient = client
			coord := New(cfg)
			tracker := NewPaneTracker(1)
			tracker.SetOAuthURL(codePromptTestURL)
			coord.trackers[1] = tracker
			switch action {
			case "login":
				coord.handleIdleState(ctx, base.panes[0], tracker, screen)
				if tracker.GetState() != StatePreparingLogin || tracker.IsOnCooldown("login") {
					t.Fatal("failed /login advanced the attempt")
				}
			case "method":
				tracker.SetState(StateAwaitingMethodSelect)
				coord.sendMethodSelect(ctx, tracker, screen)
				if tracker.GetSelectSends() != 0 || tracker.IsOnCooldown("method_select") {
					t.Fatal("failed selection consumed a retry")
				}
			case "stand_down":
				tracker.SetState(StateFailed)
				coord.standDown(ctx, tracker, time.Now().Add(time.Hour))
				if tracker.GetState() != StateFailed || tracker.GetOAuthURL() != codePromptTestURL {
					t.Fatal("failed Escape was reported as a completed cancellation")
				}
			}
			if len(client.attempts) != 1 || len(base.sentText()) != 0 {
				t.Fatalf("attempted=%q sent=%q", client.attempts, base.sentText())
			}
		})
	}
}

func TestAutomaticRetryRequiresSuccessfulNativeCodeSubmission(t *testing.T) {
	for _, sent := range []bool{false, true} {
		t.Run(fmt.Sprintf("code_write_succeeded=%v", sent), func(t *testing.T) {
			coord, tracker, base := newAwaitingCodeCoordinator(t)
			ctx := context.Background()
			const code = "CODE-owned-submission"
			if err := coord.ReceiveAuthResponse(AuthResponse{RequestID: "req-1", Code: code, Account: "account@example.com"}); err != nil {
				t.Fatal(err)
			}
			coord.pollPanes(ctx) // The code was received, but not yet typed.
			client := &resumeGuardPane{fakePaneClient: base, read: func() (string, error) { return base.output, nil }}
			if !sent {
				client.sendErr = errors.New("code write failed")
			}
			coord.paneClient = client
			coord.pollPanes(ctx)
			if tracker.CodeSubmitted != sent {
				t.Fatalf("submission evidence=%v, want %v", tracker.CodeSubmitted, sent)
			}
			if sent {
				tracker.SetState(StateFailed) // Native code rejection after delivery.
			}
			client.sendErr = nil
			base.output = "Browse to " + codePromptTestURL + "\nPaste code here if prompted > " + code + "\nInvalid code"
			coord.retryOrGiveUp(ctx, tracker, base.output)
			want := []string{code + "\n"}
			if sent {
				want = append(want, KeyEscape)
				if tracker.GetState() != StatePreparingLogin {
					t.Fatalf("owned failed submission did not prepare a retry: %v", tracker.GetState())
				}
			} else if !tracker.HasGivenUp() || tracker.GetState() != StateIdle {
				t.Fatal("matching input was treated as ours after a failed code write")
			}
			if !slices.Equal(client.attempts, want) {
				t.Fatalf("native attempts=%q, want %q", client.attempts, want)
			}
			tracker.Reset()
			if tracker.submittedCode() != "" {
				t.Fatal("reset retained submitted-code ownership")
			}
		})
	}
}

func TestSubscriptionSelectionRechecksAndUsesCurrentNativeChoice(t *testing.T) {
	const menu = "Select login method:\n❯ 1. Anthropic Console account\n2. Claude account with subscription\nEsc to cancel"
	for _, screen := range []string{menu + "\nuser@host:~$ ", menu + "\n❯ my draft", usageLimitMenu, "Select login method:\n1. Buy usage credits"} {
		t.Run(screen, func(t *testing.T) {
			base := &fakePaneClient{panes: []Pane{{PaneID: 1}}}
			client := &resumeGuardPane{fakePaneClient: base, read: func() (string, error) { return screen, nil }}
			cfg := DefaultConfig()
			cfg.PaneClient = client
			coord := New(cfg)
			tracker := NewPaneTracker(1)
			tracker.SetState(StateAwaitingMethodSelect)
			coord.trackers[1] = tracker
			coord.sendMethodSelect(context.Background(), tracker, menu)
			if len(client.attempts) != 0 || !tracker.HasGivenUp() {
				t.Fatalf("changed menu received input: %q", client.attempts)
			}
		})
	}
	client := &fakePaneClient{panes: []Pane{{PaneID: 1}}, output: menu}
	cfg := DefaultConfig()
	cfg.PaneClient = client
	coord := New(cfg)
	tracker := NewPaneTracker(1)
	tracker.SetState(StateAwaitingMethodSelect)
	coord.sendMethodSelect(context.Background(), tracker, menu)
	client.output = "Select login method:\n1. Anthropic Console account\n❯ 2. Claude account with subscription\nEsc to cancel"
	coord.sendMethodSelect(context.Background(), tracker, menu)
	if want := []string{"2", "\n"}; !slices.Equal(client.sentText(), want) || tracker.GetSelectSends() != 2 {
		t.Fatalf("subscription choice: sent=%q count=%d", client.sentText(), tracker.GetSelectSends())
	}
}

func TestCompactionReminderRechecksCurrentNativeInput(t *testing.T) {
	const banner = "Conversation compacted · ctrl+o for history\n"
	for _, screen := range []string{
		banner + "user@host:~$ ",
		banner + "────\n❯ retain this draft\n────\n? for shortcuts\n",
		"────\n❯ preserve this multiline draft\n" + banner + resumeTestPrompt,
		"────\n❯ preserve this long draft\n" + strings.Repeat("draft continuation\n", 20) + banner + resumeTestPrompt,
		banner + "Thinking (esc to interrupt)\n" + resumeTestPrompt,
		banner + resumeTestPrompt + "-- NORMAL --\n",
		banner + usageLimitMenu,
		resumeTestPrompt, // The compaction event itself disappeared on re-read.
	} {
		t.Run(screen, func(t *testing.T) {
			base := &fakePaneClient{panes: []Pane{{PaneID: 1}}}
			client := &resumeGuardPane{fakePaneClient: base, read: func() (string, error) { return screen, nil }}
			cfg := DefaultConfig()
			cfg.PaneClient = client
			cfg.CompactionReminderEnabled = true
			coord := New(cfg)
			tracker := NewPaneTracker(1)
			coord.handleCompactionReminder(context.Background(), tracker, banner+resumeTestPrompt)
			if len(client.attempts) != 0 || tracker.IsOnCooldown("compaction") {
				t.Fatalf("changed compaction input received a reminder: %q", client.attempts)
			}
		})
	}
}

func TestAutomaticRecoveryCancellationAfterScreenReadSendsNothing(t *testing.T) {
	for _, action := range []string{"login", "method", "stand_down", "compaction"} {
		t.Run(action, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			screen := "You've hit your limit · resets 3pm\n" + resumeTestPrompt
			if action == "method" {
				screen = "Select login method:\n1. Claude account with subscription"
			} else if action == "stand_down" {
				screen = "Browse to " + codePromptTestURL + "\nPaste code here if prompted >"
			} else if action == "compaction" {
				screen = "Conversation compacted · ctrl+o for history\n" + resumeTestPrompt
			}
			base := &fakePaneClient{panes: []Pane{{PaneID: 1}}}
			client := &resumeGuardPane{fakePaneClient: base, read: func() (string, error) { cancel(); return screen, nil }}
			cfg := DefaultConfig()
			cfg.PaneClient = client
			cfg.CompactionReminderEnabled = true
			coord := New(cfg)
			tracker := NewPaneTracker(1)
			tracker.SetOAuthURL(codePromptTestURL)
			switch action {
			case "login":
				coord.handleIdleState(ctx, base.panes[0], tracker, screen)
			case "method":
				coord.sendMethodSelect(ctx, tracker, screen)
			case "stand_down":
				coord.standDown(ctx, tracker, time.Now().Add(time.Hour))
			case "compaction":
				coord.handleCompactionReminder(ctx, tracker, screen)
			}
			if len(client.attempts) != 0 {
				t.Fatalf("cancelled action wrote to the pane: %q", client.attempts)
			}
		})
	}
}

func TestResumeGuardRechecksBeforeWritingAndRetiresChangedInput(t *testing.T) {
	for _, screen := range []string{
		"Welcome back\nuser@host:~$ ",
		"Claude Code\nLogged in as account@example.com\nuser@host:~$ ",
		"Login successful. Press Enter to continue…\nuser@host:~$ ",
		"────\n❯ preserve my draft\n────\n",
		"────\n❯ continue\n────\n",
		"────\n❯ │\n────\n",
		"────\n❯ ┃\n────\n",
		"────\n❯ ║\n────\n",
		"────\n❯ preserve this draft\n────\n> \n────\n? for shortcuts\n",
		"Logged in as account@example.com\nThinking (esc to interrupt)\n" + resumeTestPrompt,
		"Select login method:\n❯ 1. Claude account with subscription",
	} {
		t.Run(screen, func(t *testing.T) {
			coord, tracker, base := newAwaitingCodeCoordinator(t)
			accepted := AuthResponse{RequestID: "req-1", Code: "CODE", Account: "account@example.com"}
			if err := coord.ReceiveAuthResponse(accepted); err != nil {
				t.Fatal(err)
			}
			tracker.SetState(StateResuming)
			client := &resumeGuardPane{fakePaneClient: base, read: func() (string, error) { return screen, nil }}
			coord.paneClient = client
			completed := false
			coord.OnAuthComplete = func(int, string) { completed = true }

			// The monitor saw a ready frame, but the live reread sees a
			// different owner or a user's draft before any write.
			coord.handleResumingState(context.Background(), tracker, resumeTestPrompt)
			if client.readCount != 1 || len(client.attempts) != 0 || completed {
				t.Fatalf("read=%d writes=%q completed=%v", client.readCount, client.attempts, completed)
			}
			if !tracker.HasGivenUp() || tracker.GetState() != StateIdle || coord.closed["req-1"].Status != RequestExpired {
				t.Fatalf("changed input did not retire the attempt: state=%v gave_up=%v", tracker.GetState(), tracker.HasGivenUp())
			}
			if err := coord.ReceiveAuthResponse(accepted); err != nil {
				t.Fatalf("accepted response replay: %v", err)
			}
			coord.pollPanes(context.Background())
			coord.pollPanes(context.Background())
			if len(client.attempts) != 0 || !tracker.HasGivenUp() || completed {
				t.Fatal("retired attempt was revived or injected a retry into changed input")
			}
		})
	}
}

func TestResumeGuardWaitsForRedrawAndBoundsMissingPrompt(t *testing.T) {
	for _, screen := range []string{"", "Logged in as account@example.com", "────\n❯ "} {
		t.Run(screen, func(t *testing.T) {
			coord, tracker, base := newAwaitingCodeCoordinator(t)
			tracker.SetState(StateResuming)
			client := &resumeGuardPane{fakePaneClient: base, read: func() (string, error) { return screen, nil }}
			coord.paneClient = client
			coord.handleResumingState(context.Background(), tracker, screen)
			if tracker.GetState() != StateResuming || tracker.HasGivenUp() || len(client.attempts) != 0 {
				t.Fatal("incomplete redraw must wait without typing")
			}
			tracker.StateEntered = time.Now().Add(-coord.config.StateTimeout - time.Second)
			coord.handleResumingState(context.Background(), tracker, screen)
			if !tracker.HasGivenUp() || tracker.GetState() != StateIdle || len(client.attempts) != 0 || coord.closed["req-1"].Status != RequestExpired {
				t.Fatal("missing prompt must expire without login retries or keystrokes")
			}
		})
	}
}

func TestResumeGuardRetriesFailedContinueButDoesNotRepeatSuccessfulEnter(t *testing.T) {
	base := &fakePaneClient{panes: []Pane{{PaneID: 1}}, output: "Login successful.\nPress Enter to continue…"}
	client := &resumeGuardPane{fakePaneClient: base, read: func() (string, error) { return base.output, nil }, sendErr: errors.New("native send failed")}
	coord := New(DefaultConfig())
	coord.paneClient = client
	tracker := NewPaneTracker(1)
	tracker.SetState(StateResuming)
	ctx := context.Background()

	coord.handleResumingState(ctx, tracker, base.output)
	if tracker.HasSentContinue() || tracker.GetState() != StateResuming || len(base.sentText()) != 0 {
		t.Fatal("failed Enter was marked successful")
	}
	client.sendErr = nil
	coord.handleResumingState(ctx, tracker, base.output)
	coord.handleResumingState(ctx, tracker, base.output)
	if !tracker.HasSentContinue() || !slices.Equal(base.sentText(), []string{"\n"}) {
		t.Fatalf("continue sends = %q, want one successful Enter", base.sentText())
	}
	base.output = "Login successful. Press Enter to continue…\n" + resumeTestPrompt
	coord.handleResumingState(ctx, tracker, base.output)
	if got, want := base.sentText(), []string{"\n", coord.config.ResumePrompt}; !slices.Equal(got, want) || tracker.GetState() != StateIdle {
		t.Fatalf("resume writes = %q state=%v, want %q and IDLE", got, tracker.GetState(), want)
	}
}

func TestResumeGuardSubmissionAndWriteFailure(t *testing.T) {
	for _, tc := range []struct{ prompt, want string }{
		{"proceed", "proceed\n"},
		{"first line\nsecond line", "first line\nsecond line\n"},
		{"proceed\n", "proceed\n"},
		{"proceed\r", "proceed\r"},
		{"proceed\r\n", "proceed\r\n"},
		{"proceed\n\n", "proceed\n\n"},
	} {
		t.Run(fmt.Sprintf("%q", tc.prompt), func(t *testing.T) {
			coord, tracker, base := newAwaitingCodeCoordinator(t)
			coord.config.ResumePrompt = tc.prompt
			tracker.SetState(StateResuming)
			client := &resumeGuardPane{fakePaneClient: base, read: func() (string, error) { return resumeTestPrompt, nil }, sendErr: errors.New("native send failed")}
			coord.paneClient = client
			completed := 0
			coord.OnAuthComplete = func(int, string) { completed++ }
			coord.handleResumingState(context.Background(), tracker, resumeTestPrompt)
			if completed != 0 || tracker.GetState() != StateResuming || coord.requests["req-1"] == nil || len(base.sentText()) != 0 {
				t.Fatal("write failure completed the request")
			}
			client.sendErr = nil
			coord.handleResumingState(context.Background(), tracker, resumeTestPrompt)
			if got := base.sentText(); !slices.Equal(got, []string{tc.want}) || completed != 1 || coord.closed["req-1"].Status != RequestCompleted {
				t.Fatalf("writes=%q completed=%d, want one submitted %q", got, completed, tc.want)
			}
		})
	}
}

func TestResumeGuardReadErrorAndCancellationSendNothing(t *testing.T) {
	for _, cancelRead := range []bool{false, true} {
		t.Run(fmt.Sprintf("cancel=%v", cancelRead), func(t *testing.T) {
			coord, tracker, base := newAwaitingCodeCoordinator(t)
			tracker.SetState(StateResuming)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			client := &resumeGuardPane{fakePaneClient: base, read: func() (string, error) {
				if cancelRead {
					cancel()
					return resumeTestPrompt, nil
				}
				return "", errors.New("pane read failed")
			}}
			coord.paneClient = client
			coord.handleResumingState(ctx, tracker, resumeTestPrompt)
			if len(client.attempts) != 0 || tracker.GetState() != StateResuming || coord.requests["req-1"] == nil {
				t.Fatal("failed/canceled verification wrote to the pane or completed the request")
			}
		})
	}
}

// TestMethodSelectionIsTheDigitAlone: Claude Code's menus act on a digit at
// once, so an Enter sent with it would reach the OAuth code prompt that
// replaces the menu. Without option 1 highlighted, a lost "1" is resent as
// "1", never as an Enter that would pick another option.
func TestMethodSelectionIsTheDigitAlone(t *testing.T) {
	client := &fakePaneClient{panes: []Pane{{PaneID: 1}}}
	cfg := DefaultConfig()
	cfg.MethodSelectCooldown = time.Millisecond
	coord := New(cfg)
	coord.paneClient = client
	tracker := NewPaneTracker(1)
	tracker.SetState(StateRateLimited)
	coord.trackers[1] = tracker
	ctx := context.Background()

	client.output = "Select login method:\n  1. Claude account with subscription\n❯ 2. Anthropic Console account"
	for range 4 {
		coord.pollPanes(ctx)
		time.Sleep(5 * time.Millisecond)
	}
	if got, want := client.sentText(), []string{"1", "1", "1"}; !slices.Equal(got, want) {
		t.Fatalf("selections sent = %q, want %q", got, want)
	}
}

func TestLostMethodSelectionIsResentWithinBound(t *testing.T) {
	client := &fakePaneClient{panes: []Pane{{PaneID: 1}}}
	cfg := DefaultConfig()
	cfg.MethodSelectCooldown = time.Millisecond
	coord := New(cfg)
	coord.paneClient = client
	tracker := NewPaneTracker(1)
	tracker.SetState(StateRateLimited)
	coord.trackers[1] = tracker
	ctx := context.Background()

	// The menu never advances: the "1" is lost, and so are the Enters that
	// confirm the highlighted option 1 on later attempts.
	client.output = "Select login method:\n❯ 1. Claude account with subscription\n  2. Anthropic Console account"
	for range 6 {
		coord.pollPanes(ctx)
		time.Sleep(5 * time.Millisecond)
	}
	if got, want := client.sentText(), []string{"1", "\n", "\n"}; !slices.Equal(got, want) {
		t.Fatalf("selections sent = %q, want %q (resent while the menu stays, then bounded)", got, want)
	}

	// Once the URL shows, the flow moves on.
	client.output = "Browse to https://claude.ai/oauth/authorize?code=true&state=x\nPaste code here if prompted >"
	coord.pollPanes(ctx)
	if tracker.GetState() != StateAwaitingURL {
		t.Fatalf("state = %v, want AWAITING_URL", tracker.GetState())
	}
}

// TestRestartedCoordinatorAdoptsLoginInProgress: a coordinator restarted
// mid-flow (an upgrade) finds the pane at its paste prompt with fresh, idle
// trackers and must carry the login through instead of ignoring it.
func TestRestartedCoordinatorAdoptsLoginInProgress(t *testing.T) {
	client := &fakePaneClient{
		panes:  []Pane{{PaneID: 1}},
		output: "You've hit your limit · resets 2pm\n> /login\nBrowse to https://claude.ai/oauth/authorize?code=true&state=s1\nPaste code here if prompted >",
	}
	coord := New(DefaultConfig())
	coord.paneClient = client
	ctx := context.Background()

	coord.pollPanes(ctx) // fresh tracker: adopts
	coord.pollPanes(ctx) // publishes the request
	tracker := coord.trackers[1]
	if tracker.GetState() != StateAuthPending {
		t.Fatalf("state = %v, want AUTH_PENDING after adoption", tracker.GetState())
	}
	pending := coord.GetPendingRequests()
	if len(pending) != 1 || pending[0].URL != "https://claude.ai/oauth/authorize?code=true&state=s1" {
		t.Fatalf("pending = %+v", pending)
	}
	if sent := client.sentText(); len(sent) != 0 {
		t.Fatalf("adoption typed %q into the pane", sent)
	}
}

func TestIdleDoesNotAdoptPromptOnlyInScrollback(t *testing.T) {
	output := "Browse to https://claude.ai/oauth/authorize?code=true&state=old\nPaste code here if prompted >\n"
	for i := 0; i < 20; i++ {
		output += fmt.Sprintf("working on step %d\n", i)
	}
	client := &fakePaneClient{panes: []Pane{{PaneID: 1}}, output: output}
	coord := New(DefaultConfig())
	coord.paneClient = client
	coord.pollPanes(context.Background())
	if st := coord.trackers[1].GetState(); st != StateIdle {
		t.Fatalf("state = %v: adopted a prompt that is no longer on screen", st)
	}
}

func TestIdleDoesNotAdoptPaneLeftForManualRecovery(t *testing.T) {
	client := &fakePaneClient{
		panes:  []Pane{{PaneID: 1}},
		output: "Browse to https://claude.ai/oauth/authorize?code=true&state=s1\nPaste code here if prompted >",
	}
	coord := New(DefaultConfig())
	coord.paneClient = client
	tracker := NewPaneTracker(1)
	tracker.SetGaveUp(true)
	coord.trackers[1] = tracker
	coord.pollPanes(context.Background())
	if st := tracker.GetState(); st != StateIdle {
		t.Fatalf("state = %v: re-adopted a pane whose retries were spent", st)
	}

	// The next rate-limit episode starts fresh.
	client.output = "You've hit your limit · resets 5pm\n" + resumeTestPrompt
	coord.pollPanes(context.Background())
	if tracker.HasGivenUp() || tracker.GetState() != StateRateLimited {
		t.Fatalf("new episode: gaveUp=%v state=%v", tracker.HasGivenUp(), tracker.GetState())
	}
}

// TestTmuxCaptureJoinsWrappedOAuthURL runs a real tmux server (on a private
// socket) whose 60-column pane prints an OAuth URL several times wider.
func TestTmuxCaptureJoinsWrappedOAuthURL(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a tmux server")
	}
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Skip("tmux not installed")
	}
	t.Setenv("TMUX_TMPDIR", shortTmuxDir(t))
	t.Setenv("TMUX", "")
	url := "https://claude.ai/oauth/authorize?code=true&client_id=9d1c250a-e61b-44d9-88ed-5944d1962f5e&response_type=code&redirect_uri=https%3A%2F%2Fconsole.anthropic.com%2Foauth%2Fcode%2Fcallback&scope=org%3Acreate_api_key+user%3Aprofile+user%3Ainference&code_challenge=abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG&code_challenge_method=S256&state=zyxwvutsrqponmlkjihgfedcba9876543210"
	script := fmt.Sprintf("printf 'Browse to:\\n%%s\\nPaste code here if prompted > ' '%s'; sleep 30", url)
	if out, err := exec.Command("tmux", "-f", "/dev/null", "new-session", "-d", "-x", "60", "-y", "30", script).CombinedOutput(); err != nil {
		t.Fatalf("start tmux: %v: %s", err, out)
	}
	t.Cleanup(func() { exec.Command("tmux", "kill-server").Run() })

	client := NewTmuxClient()
	ctx := context.Background()
	var got string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		panes, err := client.ListPanes(ctx)
		if err == nil && len(panes) == 1 {
			text, err := client.GetText(ctx, panes[0].PaneID, -50)
			if err == nil && strings.Contains(text, "Paste code here") {
				got = ExtractOAuthURL(text)
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if got != url {
		t.Fatalf("extracted %q\nwant      %q", got, url)
	}
}

func TestTypedText(t *testing.T) {
	for in, want := range map[string]string{
		"/login\n":       "/login\r",
		"code#state\r\n": "code#state\r",
		"line1\nline2\n": "line1\nline2\r", // one message, then submit
		"no newline":     "no newline",
		"":               "",
	} {
		if got := TypedText(in); got != want {
			t.Errorf("TypedText(%q) = %q, want %q", in, got, want)
		}
	}
}

// usageLimitMenu is the screen Claude Code shows at a usage limit when the
// account can buy extra usage: the paid option comes first and is highlighted.
const usageLimitMenu = `⏺ Refactoring the parser…
  ⎿  You've hit your limit · resets 3pm (America/New_York)

▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔
   What do you want to do?

   ❯ 1. Switch to usage credits
     2. Stop and wait for limit to reset
     3. Wait here, then continue automatically at 3pm
     4. Upgrade your plan

   Esc to cancel
`

func TestLoginKeys(t *testing.T) {
	cases := []struct {
		name   string
		output string
		want   []string
	}{
		{"menu open", usageLimitMenu,
			[]string{KeyEscape, KeyEndOfLine, KeyKillLine, "/login\n"}},
		{"menu closed", "  ⎿  You've hit your limit · resets 3pm (America/New_York)\n\n────\n❯ continue\n────\n",
			[]string{KeyEndOfLine, KeyKillLine, "/login\n"}},
		{"usage-based billing labels its option Stop", "   What do you want to do?\n\n   ❯ 1. Add funds to continue with usage\n     2. Stop\n",
			[]string{KeyEscape, KeyEndOfLine, KeyKillLine, "/login\n"}},
		// A menu long gone from the screen is not answered with Esc, which
		// would interrupt a working session.
		{"menu only in scrollback", usageLimitMenu + strings.Repeat("⏺ more work\n", bottomLines+1),
			[]string{KeyEndOfLine, KeyKillLine, "/login\n"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := LoginKeys(tc.output); !slices.Equal(got, tc.want) {
				t.Errorf("LoginKeys = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestUsageLimitMenuIsClosedNotAnswered: at a usage limit Claude Code's menu
// may highlight paid extra usage. Typing "/login" and Enter there would buy
// it; the coordinator must close the menu with Esc before anything else.
func TestUsageLimitMenuIsClosedNotAnswered(t *testing.T) {
	client := &fakePaneClient{panes: []Pane{{PaneID: 1}}, output: usageLimitMenu}
	cfg := DefaultConfig()
	cfg.PaneClient = client
	coord := New(cfg)

	coord.pollPanes(context.Background())

	want := []string{KeyEscape}
	if sent := client.sentText(); !slices.Equal(sent, want) {
		t.Fatalf("sent %q, want %q", sent, want)
	}
	tracker := coord.trackers[1]
	if got := tracker.GetState(); got != StatePreparingLogin {
		t.Fatalf("state = %v, want PREPARING_LOGIN", got)
	}
	// Esc is not proof that the composer returned. Only its subsequent
	// rendered empty frame allows /login; no Ctrl+U ever erases a draft.
	client.output = "You've hit your limit · resets 3pm\n" + resumeTestPrompt
	tracker.ClearCooldown("login_transition")
	coord.pollPanes(context.Background())
	if want := []string{KeyEscape, "/login\n"}; !slices.Equal(client.sentText(), want) {
		t.Fatalf("after menu dismissal: sent %q, want %q", client.sentText(), want)
	}
	if tracker.GetState() != StateRateLimited {
		t.Fatalf("state = %v, want RATE_LIMITED", tracker.GetState())
	}
}

func TestDetectStateReadsTheBannersReset(t *testing.T) {
	for _, tc := range []struct{ text, reset string }{
		{"  ⎿  You've hit your session limit · resets 3pm (America/New_York)", "3pm (America/New_York)"},
		{"You've hit your weekly limit · resets Oct 9, 3pm (Europe/Paris) · progress saved", "Oct 9, 3pm (Europe/Paris)"},
		{"Claude usage limit reached. Your limit will reset at 5pm (Europe/Paris).", "5pm (Europe/Paris)"},
		{"You've hit your monthly spend limit · raise it at claude.ai/settings · your session limit resets 3pm", "3pm"},
		// The latest banner counts, not one further up.
		{"You've hit your limit · resets 1pm\n> continue\nYou've hit your session limit · resets 6pm", "6pm"},
	} {
		state, meta := DetectState(tc.text)
		if state != StateRateLimited || meta["reset_text"] != tc.reset {
			t.Errorf("DetectState(%q) = %v, reset %q; want RATE_LIMITED, %q", tc.text, state, meta["reset_text"], tc.reset)
		}
	}
}

// TestAuthRequestNamesTheLimitedAccount: the request tells the agent which
// account hit its limit and when that resets, also after a retried login.
func TestAuthRequestNamesTheLimitedAccount(t *testing.T) {
	client := &fakePaneClient{panes: []Pane{{PaneID: 1}}, output: "  ⎿  You've hit your session limit · resets 3pm (America/New_York)"}
	cfg := DefaultConfig()
	cfg.PaneClient = client
	cfg.LoginCooldown = time.Millisecond
	cfg.ResolvePaneIdentity = func(ctx context.Context, pane Pane) *identity.Identity {
		return &identity.Identity{Provider: "claude", Email: "limited@example.com", AccountID: "limited-account", OrganizationID: "limited-org", Verified: true}
	}
	coord := New(cfg)
	ctx := context.Background()

	coord.pollPanes(ctx)
	tracker := coord.trackers[1]
	// A retry resets the tracker; the episode's limit must survive it.
	tracker.Reset()
	tracker.SetState(StateRateLimited)

	client.output = "Browse to https://claude.ai/oauth/authorize?code=true&state=s\nPaste code here if prompted >"
	coord.pollPanes(ctx)
	coord.pollPanes(ctx)

	pending := coord.ClaimPendingRequests()
	if len(pending) != 1 {
		t.Fatalf("pending = %d requests, want 1", len(pending))
	}
	if got := pending[0]; got.LimitedAccount != "limited@example.com" || got.LimitReset != "3pm (America/New_York)" ||
		got.LimitedAccountID != "limited-account" || got.LimitedOrganizationID != "limited-org" {
		t.Fatalf("request limit = %q / %q", got.LimitedAccount, got.LimitReset)
	}
	data, err := json.Marshal(pending[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"limited_account":"limited@example.com"`) || !strings.Contains(string(data), `"limit_reset":"3pm (America/New_York)"`) {
		t.Fatalf("pending JSON lacks the limit: %s", data)
	}
}

func TestLimitIdentityRequiresVerifiedAccountAndOrganization(t *testing.T) {
	tracker := NewPaneTracker(1)
	personal := &identity.Identity{Provider: "claude", AccountID: "same-account", OrganizationID: "personal", Email: "shared@example.com", Verified: true}
	team := *personal
	team.OrganizationID = "team"
	tracker.SetIdentityLimit(personal, "in 1h")
	accountID, orgID := tracker.GetLimitIdentity()
	if accountID != "same-account" || orgID != "personal" {
		t.Fatal("personal organization identity was lost")
	}
	tracker.SetIdentityLimit(&team, "in 2h")
	tracker.Reset()
	accountID, orgID = tracker.GetLimitIdentity()
	if accountID != "same-account" || orgID != "team" {
		t.Fatal("same-email Team organization did not survive a retry")
	}
	for _, uncertain := range []*identity.Identity{
		nil,
		{Provider: "claude", AccountID: "same-account", OrganizationID: "personal", Email: "shared@example.com"},
		{Provider: "claude", AccountID: "same-account", Email: "shared@example.com", Verified: true},
		{Provider: "claude", OrganizationID: "personal", Email: "shared@example.com", Verified: true},
		{Provider: "codex", AccountID: "same-account", OrganizationID: "personal", Email: "shared@example.com", Verified: true},
		{Provider: "claude", AccountID: " ", OrganizationID: "personal", Email: "shared@example.com", Verified: true},
		{Provider: "claude", AccountID: "same-account", OrganizationID: "\t", Email: "shared@example.com", Verified: true},
	} {
		tracker.SetIdentityLimit(uncertain, "in 1h")
		accountID, orgID = tracker.GetLimitIdentity()
		email, _ := tracker.GetLimit()
		if accountID != "" || orgID != "" || email != "" {
			t.Fatal("unverified shared state became an account-selection key")
		}
	}
}

// A valid host cache describes files, not the grants held by running panes.
// This remains true for local and remote panes and after a background login
// changes the host files or the coordinator's native config directory.
func TestCoordinatorDoesNotAttributeHostIdentityToPanes(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("CAAM_KEYCHAIN", "0") // This disables CAAM's bridge, not Claude's lookup.
	dir := filepath.Join(home, ".claude")
	writeHostIdentity := func(configDir, organization string) {
		t.Helper()
		if err := os.MkdirAll(configDir, 0700); err != nil {
			t.Fatal(err)
		}
		credentials, err := json.Marshal(map[string]any{"claudeAiOauth": map[string]any{
			"accessToken": "synthetic-access-" + organization, "refreshToken": "synthetic-refresh-" + organization,
		}})
		if err != nil {
			t.Fatal(err)
		}
		credentialPath := filepath.Join(configDir, ".credentials.json")
		if err := os.WriteFile(credentialPath, credentials, 0600); err != nil {
			t.Fatal(err)
		}
		fingerprint, err := identity.ClaudeCredentialFingerprint(credentials)
		if err != nil {
			t.Fatal(err)
		}
		meta, err := json.Marshal(map[string]any{"claude_identity": identity.ClaudeIdentityBinding{
			Identity: identity.Identity{
				Provider: "claude", AccountID: "host-account", OrganizationID: organization, Email: "shared@example.com",
			},
			CredentialFingerprint: fingerprint, VerifiedAt: time.Now().UTC(),
		}})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(configDir, identity.ClaudeIdentityCacheFile), meta, 0600); err != nil {
			t.Fatal(err)
		}
		got, err := identity.ExtractFromClaudeCredentials(credentialPath)
		if err != nil || got == nil || !got.Verified || got.OrganizationID != organization {
			t.Fatalf("host fixture lacks an exact verified binding: identity=%+v err=%v", got, err)
		}
	}
	writeHostIdentity(dir, "personal")

	client := &fakePaneClient{
		panes: []Pane{
			{PaneID: 1, Title: "Claude shared@example.com Personal", CWD: home, ForegroundPID: 101},
			{PaneID: 2, Title: "Claude shared@example.com Team", CWD: dir, ForegroundPID: 202},
			{PaneID: 3, Domain: "SSH:remote", Title: "Claude shared@example.com", CWD: "file://remote/work"},
		},
		output: "You've hit your limit · resets 3pm (America/New_York)",
	}
	cfg := DefaultConfig()
	cfg.PaneClient = client
	coord := New(cfg)
	for _, pane := range client.panes {
		tracker := NewPaneTracker(pane.PaneID)
		tracker.SetCooldown("login", time.Hour)
		coord.trackers[pane.PaneID] = tracker
	}
	ctx := context.Background()
	coord.pollPanes(ctx)
	assertUnknown := func() {
		t.Helper()
		for _, pane := range client.panes {
			tracker := coord.trackers[pane.PaneID]
			accountID, orgID := tracker.GetLimitIdentity()
			email, reset := tracker.GetLimit()
			if accountID != "" || orgID != "" || email != "" || reset == "" {
				t.Fatalf("pane %d acquired host identity or lost reset: %q / %q / %q / %q", pane.PaneID, accountID, orgID, email, reset)
			}
		}
	}
	assertUnknown()

	// Another Claude session can change the host grant without changing
	// the grants already held by these panes. Alternate auth and keychain
	// state likewise do not establish the identity of any monitored pane.
	writeHostIdentity(dir, "team")
	if err := os.WriteFile(filepath.Join(dir, "auth.json"), []byte(`{"api_key":"synthetic-legacy-key"}`), 0600); err != nil {
		t.Fatal(err)
	}
	keychainPath := filepath.Join(home, "Library", "Keychains", "login.keychain-db")
	if err := os.MkdirAll(filepath.Dir(keychainPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keychainPath, []byte("synthetic-native-keychain"), 0600); err != nil {
		t.Fatal(err)
	}
	client.output = "Browse to https://claude.ai/oauth/authorize?code=true&state=s\nPaste code here if prompted >"
	coord.pollPanes(ctx)
	coord.pollPanes(ctx)
	pending := coord.ClaimPendingRequests()
	if len(pending) != len(client.panes) {
		t.Fatalf("pending = %d requests, want %d", len(pending), len(client.panes))
	}
	for _, request := range pending {
		if request.LimitedAccount != "" || request.LimitedAccountID != "" || request.LimitedOrganizationID != "" || request.LimitReset == "" {
			t.Fatalf("request for pane %d acquired host identity or lost reset", request.PaneID)
		}
		data, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), `"limited_account`) || strings.Contains(string(data), `"limited_organization_id"`) {
			t.Fatalf("unknown pane identity was serialized: %s", data)
		}
	}
	w := httptest.NewRecorder()
	NewAPIServer(coord, "", 0, nil).handleStatus(w, httptest.NewRequest("GET", "/status", nil))
	var status StatusResponse
	if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if len(status.Panes) != len(client.panes) {
		t.Fatalf("status = %d panes, want %d", len(status.Panes), len(client.panes))
	}
	for _, pane := range status.Panes {
		if pane.LimitedAccount != "" || pane.LimitedAccountID != "" || pane.LimitedOrganizationID != "" || pane.LimitReset == "" {
			t.Fatalf("status for pane %d acquired host identity or lost reset", pane.PaneID)
		}
	}

	otherDir := t.TempDir()
	writeHostIdentity(otherDir, "other-organization")
	t.Setenv("CLAUDE_CONFIG_DIR", otherDir)
	for _, tracker := range coord.trackers {
		tracker.Reset()
		tracker.SetCooldown("login", time.Hour)
	}
	client.output = "You've hit your limit · resets 6pm (America/New_York)"
	coord.pollPanes(ctx)
	assertUnknown()
}

func TestCoordinatorResolvesIdentityForEachPaneAndLimitEpisode(t *testing.T) {
	panes := []Pane{
		{PaneID: 11, Title: "Claude", Domain: "local", CWD: "file://host/personal", ForegroundPID: 111},
		{PaneID: 22, Title: "Claude", Domain: "local", CWD: "file://host/team", ForegroundPID: 222},
		{PaneID: 33, Title: "Claude", Domain: "SSH:remote", CWD: "file://remote/project"},
	}
	personal := &identity.Identity{Provider: "claude", AccountID: "same-account", OrganizationID: "personal", Email: "shared@example.com", Verified: true}
	team := &identity.Identity{Provider: "claude", AccountID: "same-account", OrganizationID: "team", Email: "shared@example.com", Verified: true}
	proofs := map[int]*identity.Identity{11: personal, 22: team}
	want := map[int]*identity.Identity{11: personal, 22: team}
	expectedPanes := map[int]Pane{11: panes[0], 22: panes[1], 33: panes[2]}
	client := &fakePaneClient{panes: panes, output: "You've hit your limit · resets 3pm (America/New_York)"}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := map[int]int{}
	cfg := DefaultConfig()
	cfg.PaneClient = client
	cfg.ResolvePaneIdentity = func(received context.Context, pane Pane) *identity.Identity {
		if received != ctx {
			t.Error("pane resolver did not receive the polling context")
		}
		if pane != expectedPanes[pane.PaneID] {
			t.Errorf("resolver received incorrect pane metadata: %+v", pane)
		}
		calls[pane.PaneID]++
		return proofs[pane.PaneID]
	}
	coord := New(cfg)
	for _, pane := range panes {
		tracker := NewPaneTracker(pane.PaneID)
		tracker.SetCooldown("login", time.Hour)
		coord.trackers[pane.PaneID] = tracker
	}
	coord.pollPanes(ctx)
	for _, pane := range panes {
		accountID, orgID := coord.trackers[pane.PaneID].GetLimitIdentity()
		if expected := want[pane.PaneID]; expected != nil {
			if accountID != expected.AccountID || orgID != expected.OrganizationID {
				t.Fatalf("pane %d limit = %q/%q, want %q/%q", pane.PaneID, accountID, orgID, expected.AccountID, expected.OrganizationID)
			}
		} else if accountID != "" || orgID != "" {
			t.Fatalf("remote pane acquired another pane's identity: %q/%q", accountID, orgID)
		}
	}

	// A login retry belongs to the same rate-limit episode. Changed
	// resolver evidence must not relabel the account that originally hit
	// the limit, or fill in an identity that was previously unknown.
	proofs = map[int]*identity.Identity{11: team, 22: personal, 33: personal}
	for _, tracker := range coord.trackers {
		tracker.Reset()
		tracker.SetState(StateRateLimited)
	}
	client.output = "Browse to https://claude.ai/oauth/authorize?code=true&state=s\nPaste code here if prompted >"
	coord.pollPanes(ctx)
	coord.pollPanes(ctx)
	pending := coord.ClaimPendingRequests()
	if len(pending) != len(panes) {
		t.Fatalf("pending = %d requests, want %d", len(pending), len(panes))
	}
	for _, request := range pending {
		if expected := want[request.PaneID]; expected != nil {
			if request.LimitedAccountID != expected.AccountID || request.LimitedOrganizationID != expected.OrganizationID || request.LimitedAccount != expected.Email {
				t.Fatalf("request for pane %d lost its original account and organization", request.PaneID)
			}
		} else if request.LimitedAccountID != "" || request.LimitedOrganizationID != "" || request.LimitedAccount != "" {
			t.Fatal("retry assigned an identity to the unknown remote pane")
		}
		if calls[request.PaneID] != 1 {
			t.Fatalf("resolved pane %d %d times within one limit episode", request.PaneID, calls[request.PaneID])
		}
	}

	// New episodes require fresh proof. Losing that proof clears the old
	// account instead of treating it as the owner of a replacement process.
	proofs = nil
	for _, tracker := range coord.trackers {
		tracker.Reset()
		tracker.SetCooldown("login", time.Hour)
	}
	client.output = "You've hit your limit · resets 6pm (America/New_York)"
	coord.pollPanes(ctx)
	for _, pane := range panes {
		accountID, orgID := coord.trackers[pane.PaneID].GetLimitIdentity()
		email, reset := coord.trackers[pane.PaneID].GetLimit()
		if accountID != "" || orgID != "" || email != "" || reset != "6pm (America/New_York)" {
			t.Fatalf("new limit episode for pane %d retained an unproven identity or stale reset", pane.PaneID)
		}
		if calls[pane.PaneID] != 2 {
			t.Fatalf("pane %d did not resolve its new limit episode", pane.PaneID)
		}
	}
}

// TestTmuxDeliversLoginKeys: the control keys reach a raw-mode program as the
// bytes the keyboard sends, each in order.
func TestTmuxDeliversLoginKeys(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a tmux server")
	}
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Skip("tmux not installed")
	}
	t.Setenv("TMUX_TMPDIR", shortTmuxDir(t))
	t.Setenv("TMUX", "")
	want := "\x1b\x05\x15/login\r"
	out := filepath.Join(t.TempDir(), "bytes")
	script := fmt.Sprintf("stty raw -echo; head -c %d > '%s'; sleep 30", len(want), out)
	if b, err := exec.Command("tmux", "-f", "/dev/null", "new-session", "-d", "-x", "80", "-y", "24", script).CombinedOutput(); err != nil {
		t.Fatalf("start tmux: %v: %s", err, b)
	}
	t.Cleanup(func() { exec.Command("tmux", "kill-server").Run() })

	client := NewTmuxClient()
	ctx := context.Background()
	var panes []Pane
	deadline := time.Now().Add(10 * time.Second)
	for len(panes) == 0 && time.Now().Before(deadline) {
		panes, _ = client.ListPanes(ctx)
		time.Sleep(20 * time.Millisecond)
	}
	if len(panes) != 1 {
		t.Fatal("tmux pane did not start")
	}
	time.Sleep(200 * time.Millisecond) // let stty take effect
	if err := sendKeys(ctx, client, panes[0].PaneID, LoginKeys(usageLimitMenu)); err != nil {
		t.Fatal(err)
	}
	var got []byte
	for time.Now().Before(deadline) {
		if got, _ = os.ReadFile(out); len(got) == len(want) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if string(got) != want {
		t.Fatalf("raw-mode program received %q, want %q", got, want)
	}
}

// TestTmuxTypingPressesEnter: a raw-mode program (like Claude Code's input)
// must receive a carriage return, the byte the Enter key sends, not a line
// feed (Ctrl+J, which Claude Code takes as "insert a newline").
func TestTmuxTypingPressesEnter(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a tmux server")
	}
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Skip("tmux not installed")
	}
	t.Setenv("TMUX_TMPDIR", shortTmuxDir(t))
	t.Setenv("TMUX", "")
	out := filepath.Join(t.TempDir(), "bytes")
	script := fmt.Sprintf("stty raw -echo; head -c 7 > '%s'; sleep 30", out)
	if b, err := exec.Command("tmux", "-f", "/dev/null", "new-session", "-d", "-x", "80", "-y", "24", script).CombinedOutput(); err != nil {
		t.Fatalf("start tmux: %v: %s", err, b)
	}
	t.Cleanup(func() { exec.Command("tmux", "kill-server").Run() })

	client := NewTmuxClient()
	ctx := context.Background()
	var panes []Pane
	deadline := time.Now().Add(5 * time.Second)
	for len(panes) == 0 && time.Now().Before(deadline) {
		panes, _ = client.ListPanes(ctx)
		time.Sleep(20 * time.Millisecond)
	}
	if len(panes) != 1 {
		t.Fatal("tmux pane did not start")
	}
	time.Sleep(200 * time.Millisecond) // let stty take effect
	if err := client.SendText(ctx, panes[0].PaneID, "/login\n", true); err != nil {
		t.Fatal(err)
	}
	var got []byte
	for time.Now().Before(deadline) {
		if got, _ = os.ReadFile(out); len(got) == 7 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if string(got) != "/login\r" {
		t.Fatalf("raw-mode program received %q, want %q", got, "/login\r")
	}
}

// shortTmuxDir returns a TMUX_TMPDIR short enough for tmux's socket path:
// macOS limits unix socket paths to 104 bytes, and t.TempDir() under
// /var/folders exceeds that once tmux appends tmux-<uid>/default.
func shortTmuxDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "caam-tmux-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}
