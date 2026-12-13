package coordinator

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestStripANSI(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "no ANSI codes",
			input:    "plain text",
			expected: "plain text",
		},
		{
			name:     "simple color code",
			input:    "\x1b[32mgreen text\x1b[0m",
			expected: "green text",
		},
		{
			name:     "bold text",
			input:    "\x1b[1mbold\x1b[0m",
			expected: "bold",
		},
		{
			name:     "multiple codes",
			input:    "\x1b[1m\x1b[32mLogged in as\x1b[0m user@example.com",
			expected: "Logged in as user@example.com",
		},
		{
			name:     "complex ANSI with cursor movement",
			input:    "\x1b[2J\x1b[H\x1b[32mWelcome back!\x1b[0m",
			expected: "Welcome back!",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := StripANSI(tt.input)
			if got != tt.expected {
				t.Errorf("StripANSI() = %q, want %q", got, tt.expected)
			}
		})
	}
}

const resumeTestPrompt = "────\n❯ \n────\n? for shortcuts\n"

func TestCurrentNativeMenusRejectHistoricalOrAmbiguousInput(t *testing.T) {
	const subscription = "Select login method:\n1. Anthropic Console account · API usage billing\n❯ 2. Claude account with subscription · Pro, Max, Team, or Enterprise\nEsc to cancel"
	for _, tc := range []struct {
		name, screen, digit string
		highlighted         bool
	}{
		{"subscription is second", subscription, "2", true},
		{"wrapped subscription", "Select login method:\n1. Anthropic Console account\n2. Claude account with subscription · Pro, Max, Team,\nor Enterprise\nEsc to cancel", "2", false},
		{"ANSI selection", "\x1b[32mSelect login method:\x1b[0m\n❯ 3. Claude account with subscription\nEsc to cancel", "3", true},
		{"old menu then shell", subscription + "\nuser@host:~$ ", "", false},
		{"old menu then draft", subscription + "\n❯ keep this draft", "", false},
		{"unknown option", "Select login method:\n1. Claude account with subscription\n2. Buy credits", "", false},
		{"duplicate digits", "Select login method:\n1. Claude account with subscription\n1. Anthropic Console account", "", false},
		{"duplicate subscription", "Select login method:\n1. Claude account with subscription\n2. Claude account with subscription", "", false},
		{"multiple highlighted options", "Select login method:\n❯ 1. Claude account with subscription\n❯ 2. Anthropic Console account", "", false},
		{"unrelated trailing text", "Select login method:\n1. Claude account with subscription · Pro, Max, Team, or Enterprise\nanything else", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			digit, highlighted := currentSubscriptionChoice(tc.screen)
			if digit != tc.digit || highlighted != tc.highlighted {
				t.Fatalf("choice=%q highlighted=%v, want %q/%v", digit, highlighted, tc.digit, tc.highlighted)
			}
		})
	}
	for _, tc := range []struct {
		name, screen string
		want         bool
	}{
		{"native limit menu", usageLimitMenu, true},
		{"usage billing stop", "What do you want to do?\n❯ 1. Add funds to continue with usage\n2. Stop\nEsc to cancel", true},
		{"old menu then shell", usageLimitMenu + "\n$ ", false},
		{"old menu then composer", usageLimitMenu + "\n" + resumeTestPrompt, false},
		{"ambiguous action", "What do you want to do?\n1. Stop\n2. Run the highlighted command", false},
		{"trailing draft", "What do you want to do?\n1. Stop\n2. Upgrade your plan\ndo not send this", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := currentUsageLimitMenu(tc.screen); got != tc.want {
				t.Fatalf("current usage menu=%v, want %v", got, tc.want)
			}
		})
	}
}

func TestInspectResumeScreenRequiresCurrentEmptyNativeInput(t *testing.T) {
	for _, tc := range []struct {
		name   string
		screen string
		want   ResumeScreenState
	}{
		{"empty native prompt", "Claude Code\nLogged in as account@example.com\n" + resumeTestPrompt, ResumeScreenReady},
		{"ASCII prompt glyph", "────\n> \n────\n", ResumeScreenReady},
		{"ANSI frame", "\x1b[36m────\x1b[0m\n\x1b[1m❯\x1b[0m \n────\n", ResumeScreenReady},
		{"voice hint", "────\n❯ \n────\nhold space to speak\n", ResumeScreenReady},
		{"insert mode", resumeTestPrompt + "-- INSERT --\n", ResumeScreenReady},
		{"permission badge", "────\n❯ \n────\n⏵⏵ bypass permissions on (shift+tab to cycle)\n", ResumeScreenReady},
		{"old menu before success", "Select login method:\n❯ 1. Claude account with subscription\nLogin successful.\n" + resumeTestPrompt, ResumeScreenReady},
		{"historical continue", "Login successful. Press Enter to continue…\n" + resumeTestPrompt, ResumeScreenReady},
		{"current continue", "Claude Code\n\x1b[32mLogin successful.\x1b[0m Press Enter to continue…\n", ResumeScreenContinue},
		{"split continue", "Claude Code\nLogin successful.\n\nPress Enter to continue...\n", ResumeScreenContinue},
		{"welcome shell", "Welcome back\nuser@host:~$ ", ResumeScreenChanged},
		{"old Claude session then shell", "Claude Code\nLogged in as account@example.com\nuser@host:~$ ", ResumeScreenChanged},
		{"old continue then shell", "Claude Code\nLogin successful. Press Enter to continue…\n$ ", ResumeScreenChanged},
		{"old frame then shell", resumeTestPrompt + "user@host:~$ ", ResumeScreenChanged},
		{"draft", "────\n❯ do not overwrite this\n────\n", ResumeScreenChanged},
		{"continue draft", "────\n❯ continue\n────\n", ResumeScreenChanged},
		{"greater-than draft", "────\n❯ >\n────\n", ResumeScreenChanged},
		{"thin box draft", "────\n❯ │\n────\n", ResumeScreenChanged},
		{"heavy box draft", "────\n❯ ┃\n────\n", ResumeScreenChanged},
		{"double box draft", "────\n❯ ║\n────\n", ResumeScreenChanged},
		{"multiline draft", "────\n❯ first line\nsecond line\n────\n", ResumeScreenChanged},
		{"draft containing a frame", "────\n❯ preserve this draft\n────\n> \n────\n? for shortcuts\n", ResumeScreenChanged},
		{"long draft containing a frame", "────\n❯ preserve this draft\n" + strings.Repeat("draft continuation\n", 20) + "────\n> \n────\n? for shortcuts\n", ResumeScreenChanged},
		{"busy", "Logged in as account@example.com\nThinking… (esc to interrupt)\n" + resumeTestPrompt, ResumeScreenChanged},
		{"busy with success words", "Welcome back (esc to interrupt)\n" + resumeTestPrompt, ResumeScreenChanged},
		{"permission overlay", "Do you want to allow this command?\n❯ 1. Yes\n  2. No\n" + resumeTestPrompt, ResumeScreenChanged},
		{"normal mode", resumeTestPrompt + "-- NORMAL --\n", ResumeScreenChanged},
		{"visual mode", resumeTestPrompt + "-- VISUAL --\n", ResumeScreenChanged},
		{"unknown status line", "────\n❯ \n────\nmy custom status row\n? for shortcuts\n", ResumeScreenChanged},
		{"unknown badge suffix", "────\n❯ \n────\n⏵⏵ bypass permissions on unexpected text\n", ResumeScreenChanged},
		{"continue without success", "Claude Code\nPress Enter to continue\n", ResumeScreenChanged},
		{"blank redraw", " \n\x1b[0m\n", ResumeScreenUnknown},
		{"partial frame", "Claude Code\n────\n❯ \n", ResumeScreenUnknown},
		{"bare shell glyph", "Logged in as account@example.com\n> ", ResumeScreenUnknown},
		{"success without input", "Logged in as account@example.com", ResumeScreenUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := InspectResumeScreen(tc.screen); got != tc.want {
				t.Fatalf("InspectResumeScreen(%q) = %v, want %v", tc.screen, got, tc.want)
			}
		})
	}
}

func TestDetectStateWithANSI(t *testing.T) {
	tests := []struct {
		name     string
		output   string
		expected PaneState
	}{
		{
			name:     "login success with ANSI colors",
			output:   "\x1b[1m\x1b[32mLogged in as\x1b[0m user@example.com",
			expected: StateResuming,
		},
		{
			name:     "rate limit with ANSI",
			output:   "\x1b[31mYou've hit your limit\x1b[0m. This resets 2pm",
			expected: StateRateLimited,
		},
		{
			name:     "welcome back with styling",
			output:   "\x1b[1mWelcome back!\x1b[0m Session resumed.",
			expected: StateResuming,
		},
		{
			name:     "login failed with colors",
			output:   "\x1b[31mLogin failed\x1b[0m: invalid code",
			expected: StateFailed,
		},
		{
			name:     "select method with ANSI",
			output:   "\x1b[36mSelect login method:\x1b[0m\n1. Claude account with subscription",
			expected: StateAwaitingMethodSelect,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			state, _ := DetectState(tt.output)
			if state != tt.expected {
				t.Errorf("DetectState() = %v, want %v", state, tt.expected)
			}
		})
	}
}

func TestDetectState(t *testing.T) {
	tests := []struct {
		name     string
		output   string
		expected PaneState
	}{
		{
			name:     "idle output",
			output:   "Normal terminal output\nNothing special here",
			expected: StateIdle,
		},
		{
			name:     "rate limit detected",
			output:   "You've hit your limit on Claude usage today. This resets 2pm (America/New_York)",
			expected: StateRateLimited,
		},
		{
			name:     "method selection prompt",
			output:   "Select login method:\n1. Claude account with subscription\n2. API key",
			expected: StateAwaitingMethodSelect,
		},
		{
			name:     "OAuth URL shown",
			output:   "Open this URL in your browser: https://claude.ai/oauth/authorize?code_challenge=abc123",
			expected: StateAwaitingURL,
		},
		{
			name:     "paste code prompt",
			output:   "Paste code here if prompted > ",
			expected: StateAwaitingURL,
		},
		{
			name:     "login success",
			output:   "Logged in as user@example.com\nReady to continue",
			expected: StateResuming,
		},
		{
			name:     "login success - welcome back",
			output:   "Welcome back! Session resumed.",
			expected: StateResuming,
		},
		{
			name:     "login failed",
			output:   "Login failed: invalid code",
			expected: StateFailed,
		},
		{
			name:     "login failed - expired",
			output:   "Authentication error: code expired",
			expected: StateFailed,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			state, _ := DetectState(tt.output)
			if state != tt.expected {
				t.Errorf("DetectState() = %v, want %v", state, tt.expected)
			}
		})
	}
}

func TestDetectStateMetadata(t *testing.T) {
	// Test that reset time is extracted from rate limit message
	output := "You've hit your limit. This resets 2pm (America/New_York)"
	state, metadata := DetectState(output)

	if state != StateRateLimited {
		t.Errorf("expected StateRateLimited, got %v", state)
	}

	if resetTime, ok := metadata["reset_time"]; !ok || resetTime != "2pm" {
		t.Errorf("expected reset_time=2pm, got %v", metadata)
	}
}

// TestExtractOAuthURLJoinsWrappedLines: WezTerm's get-text returns a soft-
// wrapped URL as several lines, and Claude Code's layout can wrap it itself;
// the agent needs the whole URL.
func TestExtractOAuthURLJoinsWrappedLines(t *testing.T) {
	url := "https://claude.ai/oauth/authorize?code=true&client_id=9d1c250a-e61b-44d9-88ed-5944d1962f5e&response_type=code&redirect_uri=https%3A%2F%2Fconsole.anthropic.com%2Foauth%2Fcode%2Fcallback&scope=org%3Acreate_api_key+user%3Aprofile+user%3Ainference&code_challenge=abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG&code_challenge_method=S256&state=zyxwvutsrqponmlkjihgfedcba9876543210"
	chunks := func(width int) []string {
		var out []string
		for s := url; s != ""; {
			n := min(width, len(s))
			out = append(out, s[:n])
			s = s[n:]
		}
		return out
	}
	wrap := func(width int, prefix, suffix string) string {
		var b strings.Builder
		for _, c := range chunks(width) {
			b.WriteString(prefix + c + suffix + "\n")
		}
		return b.String()
	}

	for name, output := range map[string]string{
		"soft-wrapped at 80 columns": "Browser didn't open? Use the url below to sign in:\n\n" + wrap(80, "", "") +
			"\nPaste code here if prompted > ",
		"wrapped with indentation": "  Use the url below to sign in:\n\n" + wrap(70, "  ", "") + "\n  Paste code here if prompted >",
		"wrapped inside a dialog": "│ Use the url below to sign in:" + strings.Repeat(" ", 40) + "│\n" +
			wrap(72, "│ ", " │") + "│" + strings.Repeat(" ", 74) + "│\n",
		"prompt right below the URL": wrap(60, "", "") + "Paste code here if prompted > ",
		"an older URL above":         "https://claude.ai/oauth/authorize?code=stale\nLogin failed\n\n" + wrap(90, "", ""),
	} {
		t.Run(name, func(t *testing.T) {
			if got := ExtractOAuthURL(output); got != url {
				t.Fatalf("ExtractOAuthURL =\n%q\nwant\n%q", got, url)
			}
		})
	}

	// A URL followed by text on its line is whole, whatever comes below.
	if got := ExtractOAuthURL("Open https://claude.ai/oauth/authorize?a=b in a browser\nxyz123\n"); got != "https://claude.ai/oauth/authorize?a=b" {
		t.Fatalf("got %q", got)
	}
	// A blank line ends the URL.
	if got := ExtractOAuthURL("https://claude.ai/oauth/authorize?a=b\n\nWaiting\n"); got != "https://claude.ai/oauth/authorize?a=b" {
		t.Fatalf("got %q", got)
	}
}

func TestExtractOAuthURL(t *testing.T) {
	tests := []struct {
		name     string
		output   string
		expected string
	}{
		{
			name:     "URL in output",
			output:   "Please visit: https://claude.ai/oauth/authorize?code_challenge=xyz123&client_id=claude-code",
			expected: "https://claude.ai/oauth/authorize?code_challenge=xyz123&client_id=claude-code",
		},
		{
			name:     "no URL",
			output:   "Just some regular text",
			expected: "",
		},
		{
			name:     "URL with extra text after",
			output:   "Open https://claude.ai/oauth/authorize?foo=bar in browser",
			expected: "https://claude.ai/oauth/authorize?foo=bar",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			url := ExtractOAuthURL(tt.output)
			if url != tt.expected {
				t.Errorf("ExtractOAuthURL() = %q, want %q", url, tt.expected)
			}
		})
	}
}

func TestPaneTracker(t *testing.T) {
	tracker := NewPaneTracker(123)

	// Initial state should be idle
	if tracker.GetState() != StateIdle {
		t.Errorf("initial state = %v, want StateIdle", tracker.GetState())
	}

	// Verify pane ID
	if tracker.PaneID != 123 {
		t.Errorf("pane ID = %d, want 123", tracker.PaneID)
	}

	// Set state to rate limited
	tracker.SetState(StateRateLimited)
	if tracker.GetState() != StateRateLimited {
		t.Errorf("state after SetState = %v, want StateRateLimited", tracker.GetState())
	}

	// TimeSinceStateChange should be small
	if tracker.TimeSinceStateChange() > time.Second {
		t.Errorf("time since state change too large")
	}

	// Reset should return to idle
	tracker.Reset()
	if tracker.GetState() != StateIdle {
		t.Errorf("state after Reset = %v, want StateIdle", tracker.GetState())
	}

	// Reset should clear fields
	tracker.OAuthURL = "https://example.com"
	tracker.RequestID = "req-123"
	tracker.ReceivedCode = "code-456"
	tracker.UsedAccount = "user@example.com"
	tracker.ErrorMessage = "some error"
	tracker.Reset()

	if tracker.OAuthURL != "" {
		t.Errorf("OAuthURL not cleared")
	}
	if tracker.RequestID != "" {
		t.Errorf("RequestID not cleared")
	}
	if tracker.ReceivedCode != "" {
		t.Errorf("ReceivedCode not cleared")
	}
	if tracker.UsedAccount != "" {
		t.Errorf("UsedAccount not cleared")
	}
	if tracker.ErrorMessage != "" {
		t.Errorf("ErrorMessage not cleared")
	}
}

func TestPaneStateString(t *testing.T) {
	tests := []struct {
		state    PaneState
		expected string
	}{
		{StateIdle, "IDLE"},
		{StateRateLimited, "RATE_LIMITED"},
		{StateAwaitingMethodSelect, "AWAITING_METHOD_SELECT"},
		{StateAwaitingURL, "AWAITING_URL"},
		{StateAuthPending, "AUTH_PENDING"},
		{StateCodeReceived, "CODE_RECEIVED"},
		{StateAwaitingConfirm, "AWAITING_CONFIRM"},
		{StateResuming, "RESUMING"},
		{StateFailed, "FAILED"},
		{PaneState(999), "UNKNOWN"},
	}

	for _, tt := range tests {
		t.Run(tt.expected, func(t *testing.T) {
			if got := tt.state.String(); got != tt.expected {
				t.Errorf("String() = %q, want %q", got, tt.expected)
			}
		})
	}
}

type fakePaneClient struct {
	panes  []Pane
	output string
	sent   []string
	mu     sync.Mutex
}

func (f *fakePaneClient) ListPanes(ctx context.Context) ([]Pane, error) {
	return f.panes, nil
}

func (f *fakePaneClient) GetText(ctx context.Context, paneID int, startLine int) (string, error) {
	return f.output, nil
}

func (f *fakePaneClient) SendText(ctx context.Context, paneID int, text string, noPaste bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, text)
	return nil
}

func (f *fakePaneClient) IsAvailable(ctx context.Context) bool {
	return true
}

func (f *fakePaneClient) Backend() string {
	return "fake"
}

func (f *fakePaneClient) sentText() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.sent))
	copy(out, f.sent)
	return out
}

func TestCoordinator_AuthPendingProcessesWithoutOutputChange(t *testing.T) {
	const requestURL = "https://claude.ai/oauth/authorize?code_challenge=abc"
	client := &fakePaneClient{
		panes:  []Pane{{PaneID: 1}},
		output: "Browse to " + requestURL + "\nPaste code here if prompted >",
	}

	cfg := DefaultConfig()
	coord := New(cfg)
	coord.paneClient = client

	tracker := NewPaneTracker(1)
	tracker.LastOutput = client.output
	tracker.SetState(StateAuthPending)
	tracker.SetRequestID("req-1")
	tracker.SetOAuthURL(requestURL)

	coord.trackers[1] = tracker
	coord.requests["req-1"] = &AuthRequest{
		ID:        "req-1",
		PaneID:    1,
		URL:       requestURL,
		CreatedAt: time.Now(),
		Status:    "pending",
	}

	if err := coord.ReceiveAuthResponse(AuthResponse{
		RequestID: "req-1",
		Code:      "CODE123",
		Account:   "user@example.com",
	}); err != nil {
		t.Fatalf("ReceiveAuthResponse error: %v", err)
	}

	coord.processPaneState(context.Background(), client.panes[0])
	if tracker.GetState() != StateCodeReceived {
		t.Fatalf("state after auth response = %v, want %v", tracker.GetState(), StateCodeReceived)
	}

	coord.processPaneState(context.Background(), client.panes[0])
	if tracker.GetState() != StateAwaitingConfirm {
		t.Fatalf("state after code injection = %v, want %v", tracker.GetState(), StateAwaitingConfirm)
	}

	sent := client.sentText()
	found := false
	for _, s := range sent {
		if s == "CODE123\n" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected code to be injected, sent=%v", sent)
	}
}

func TestCoordinator_ResumeCooldownPreventsDoubleInjection(t *testing.T) {
	client := &fakePaneClient{
		panes:  []Pane{{PaneID: 1}},
		output: "Logged in as user@example.com\n" + resumeTestPrompt,
	}

	cfg := DefaultConfig()
	cfg.ResumeCooldown = 5 * time.Second // Short cooldown for testing
	coord := New(cfg)
	coord.paneClient = client

	tracker := NewPaneTracker(1)
	tracker.LastOutput = ""
	tracker.SetState(StateResuming)
	coord.trackers[1] = tracker

	ctx := context.Background()

	// First call should inject resume prompt
	coord.handleResumingState(ctx, tracker, client.output)
	sentBefore := client.sentText()
	// A proven-empty native input needs only the submitted prompt.
	if want := []string{cfg.ResumePrompt}; !slices.Equal(sentBefore, want) {
		t.Fatalf("sent %q after first call, want %q", sentBefore, want)
	}

	// Create a new tracker (simulating next poll cycle) in resuming state
	tracker2 := NewPaneTracker(1)
	tracker2.SetState(StateResuming)
	tracker2.SetCooldown("resume", cfg.ResumeCooldown) // Copy the cooldown

	// Second call with cooldown active should NOT inject
	coord.handleResumingState(ctx, tracker2, client.output)
	sentAfter := client.sentText()
	// No additional injection
	if len(sentAfter) != len(sentBefore) {
		t.Fatalf("sent %q after second call (cooldown active), want nothing more than %q", sentAfter, sentBefore)
	}
}

func TestExtractOAuthURL_WithANSI(t *testing.T) {
	tests := []struct {
		name     string
		output   string
		expected string
	}{
		{
			name:     "URL with ANSI prefix",
			output:   "\x1b[36mOpen: https://claude.ai/oauth/authorize?code=abc\x1b[0m",
			expected: "https://claude.ai/oauth/authorize?code=abc",
		},
		{
			name:     "URL surrounded by colors",
			output:   "\x1b[1mVisit\x1b[0m https://claude.ai/oauth/authorize?foo=bar \x1b[32min browser\x1b[0m",
			expected: "https://claude.ai/oauth/authorize?foo=bar",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			url := ExtractOAuthURL(tt.output)
			if url != tt.expected {
				t.Errorf("ExtractOAuthURL() = %q, want %q", url, tt.expected)
			}
		})
	}
}

// =============================================================================
// OAuth URL Extraction Unit Tests - Multiline Fixtures (caam-6sao.4)
// =============================================================================

func TestExtractOAuthURL_MultilineFixtures(t *testing.T) {
	tests := []struct {
		name     string
		output   string
		expected string
		desc     string
	}{
		{
			name: "URL on single line",
			output: `Please visit the following URL to complete authentication:
https://claude.ai/oauth/authorize?code_challenge=abc123&code_challenge_method=S256&client_id=claude-code&redirect_uri=http%3A%2F%2Flocalhost%3A12345%2Fcallback&response_type=code&scope=openid%20profile%20email
Waiting for authentication...`,
			expected: "https://claude.ai/oauth/authorize?code_challenge=abc123&code_challenge_method=S256&client_id=claude-code&redirect_uri=http%3A%2F%2Flocalhost%3A12345%2Fcallback&response_type=code&scope=openid%20profile%20email",
			desc:     "Full URL with multiple query params should be extracted completely",
		},
		{
			name:     "URL with complex query params",
			output:   `Open this URL: https://claude.ai/oauth/authorize?code_challenge=xYz_ABC-123&state=abcdefghijklmnopqrstuvwxyz012345&nonce=1234567890abcdef`,
			expected: "https://claude.ai/oauth/authorize?code_challenge=xYz_ABC-123&state=abcdefghijklmnopqrstuvwxyz012345&nonce=1234567890abcdef",
			desc:     "URL with special characters in query params",
		},
		{
			name:     "URL with URL-encoded values",
			output:   `Auth URL: https://claude.ai/oauth/authorize?redirect_uri=http%3A%2F%2Flocalhost%3A8080%2Fauth%2Fcallback&scope=openid+profile+email`,
			expected: "https://claude.ai/oauth/authorize?redirect_uri=http%3A%2F%2Flocalhost%3A8080%2Fauth%2Fcallback&scope=openid+profile+email",
			desc:     "URL with percent-encoded values preserved",
		},
		{
			name:     "URL followed by punctuation",
			output:   "Visit https://claude.ai/oauth/authorize?code=abc. Then paste the code here.",
			expected: "https://claude.ai/oauth/authorize?code=abc.",
			desc:     "URL followed by period - regex captures trailing dot (cleanURL would strip it)",
		},
		{
			name:     "URL in parentheses",
			output:   "(Open https://claude.ai/oauth/authorize?token=xyz in browser)",
			expected: "https://claude.ai/oauth/authorize?token=xyz",
			desc:     "URL within parentheses - should not capture closing paren",
		},
		{
			name:     "URL in angle brackets",
			output:   "Link: <https://claude.ai/oauth/authorize?id=123>",
			expected: "https://claude.ai/oauth/authorize?id=123>",
			desc:     "URL in angle brackets - regex may capture trailing bracket",
		},
		{
			name: "Multiple URLs in output",
			output: `Earlier attempt: https://claude.ai/oauth/authorize?code=stale
Retried /login: https://claude.ai/oauth/authorize?code=current`,
			expected: "https://claude.ai/oauth/authorize?code=current",
			desc:     "Multiple URLs - the most recent one belongs to the live login attempt",
		},
		{
			name:     "URL with no query params",
			output:   "Go to https://claude.ai/oauth/authorize?",
			expected: "",
			desc:     "URL with empty query string - regex requires at least one char after ?",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			url := ExtractOAuthURL(tt.output)
			if url != tt.expected {
				t.Errorf("ExtractOAuthURL() = %q, want %q\nDescription: %s", url, tt.expected, tt.desc)
			}
			// Log extraction success for structured test output
			t.Logf("fixture=%s extraction_success=%v url_length=%d", tt.name, url == tt.expected, len(url))
		})
	}
}

func TestExtractOAuthURL_ANSIDecorated(t *testing.T) {
	tests := []struct {
		name     string
		output   string
		expected string
		desc     string
	}{
		{
			name:     "URL with bold ANSI",
			output:   "\x1b[1mhttps://claude.ai/oauth/authorize?bold=true\x1b[0m",
			expected: "https://claude.ai/oauth/authorize?bold=true",
			desc:     "Bold styled URL",
		},
		{
			name:     "URL with underline ANSI",
			output:   "\x1b[4mhttps://claude.ai/oauth/authorize?underline=true\x1b[0m",
			expected: "https://claude.ai/oauth/authorize?underline=true",
			desc:     "Underlined URL",
		},
		{
			name:     "URL with 256-color ANSI",
			output:   "\x1b[38;5;33mhttps://claude.ai/oauth/authorize?color=256\x1b[0m",
			expected: "https://claude.ai/oauth/authorize?color=256",
			desc:     "256-color foreground styled URL",
		},
		{
			name:     "URL with RGB ANSI",
			output:   "\x1b[38;2;100;150;200mhttps://claude.ai/oauth/authorize?rgb=true\x1b[0m",
			expected: "https://claude.ai/oauth/authorize?rgb=true",
			desc:     "True-color (RGB) styled URL",
		},
		{
			name:     "URL with cursor movement codes",
			output:   "\x1b[2K\x1b[1Ghttps://claude.ai/oauth/authorize?cursor=move",
			expected: "https://claude.ai/oauth/authorize?cursor=move",
			desc:     "URL after cursor movement/clear codes",
		},
		{
			name:     "URL with multiple ANSI codes",
			output:   "\x1b[1m\x1b[4m\x1b[36mhttps://claude.ai/oauth/authorize?multi=style\x1b[0m\x1b[0m\x1b[0m",
			expected: "https://claude.ai/oauth/authorize?multi=style",
			desc:     "URL with stacked ANSI codes",
		},
		{
			name:     "URL with ANSI in query params",
			output:   "https://claude.ai/oauth/authorize?foo=\x1b[32mbar\x1b[0m&baz=qux",
			expected: "https://claude.ai/oauth/authorize?foo=bar&baz=qux",
			desc:     "ANSI codes stripped before extraction - full URL preserved",
		},
		{
			name:     "URL split by ANSI reset",
			output:   "\x1b[36mhttps://claude.ai/oauth/authorize\x1b[0m?code=abc",
			expected: "https://claude.ai/oauth/authorize?code=abc",
			desc:     "ANSI codes stripped first - full URL extracted intact",
		},
		{
			name: "Complex terminal output with URL",
			output: "\x1b[2J\x1b[H\x1b[?25l\x1b[1;1H\x1b[36m╭───────────────────────────────────────╮\x1b[0m\n" +
				"\x1b[36m│\x1b[0m Please visit this URL:              \x1b[36m│\x1b[0m\n" +
				"\x1b[36m│\x1b[0m https://claude.ai/oauth/authorize?a=b \x1b[36m│\x1b[0m\n" +
				"\x1b[36m╰───────────────────────────────────────╯\x1b[0m",
			expected: "https://claude.ai/oauth/authorize?a=b",
			desc:     "URL in styled terminal box UI",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			url := ExtractOAuthURL(tt.output)
			if url != tt.expected {
				t.Errorf("ExtractOAuthURL() = %q, want %q\nDescription: %s", url, tt.expected, tt.desc)
			}
			t.Logf("fixture=%s extraction_success=%v url_length=%d", tt.name, url == tt.expected, len(url))
		})
	}
}

func TestExtractOAuthURL_TrailingPunctuation(t *testing.T) {
	tests := []struct {
		name        string
		output      string
		expectedRaw string
		desc        string
	}{
		{
			name:        "trailing period",
			output:      "Go to https://claude.ai/oauth/authorize?x=1.",
			expectedRaw: "https://claude.ai/oauth/authorize?x=1.",
			desc:        "Period after URL",
		},
		{
			name:        "trailing comma",
			output:      "URL is https://claude.ai/oauth/authorize?x=1, then paste code",
			expectedRaw: "https://claude.ai/oauth/authorize?x=1,",
			desc:        "Comma after URL",
		},
		{
			name:        "trailing semicolon",
			output:      "https://claude.ai/oauth/authorize?x=1; # comment",
			expectedRaw: "https://claude.ai/oauth/authorize?x=1;",
			desc:        "Semicolon after URL",
		},
		{
			name:        "trailing colon",
			output:      "See https://claude.ai/oauth/authorize?x=1: important!",
			expectedRaw: "https://claude.ai/oauth/authorize?x=1:",
			desc:        "Colon after URL",
		},
		{
			name:        "trailing exclamation",
			output:      "Click https://claude.ai/oauth/authorize?x=1!",
			expectedRaw: "https://claude.ai/oauth/authorize?x=1!",
			desc:        "Exclamation after URL",
		},
		{
			name:        "trailing paren",
			output:      "(see https://claude.ai/oauth/authorize?x=1)",
			expectedRaw: "https://claude.ai/oauth/authorize?x=1)",
			desc:        "Closing paren after URL",
		},
		{
			name:        "trailing bracket",
			output:      "[https://claude.ai/oauth/authorize?x=1]",
			expectedRaw: "https://claude.ai/oauth/authorize?x=1]",
			desc:        "Closing bracket after URL",
		},
		{
			name:        "trailing brace",
			output:      "{url: https://claude.ai/oauth/authorize?x=1}",
			expectedRaw: "https://claude.ai/oauth/authorize?x=1}",
			desc:        "Closing brace after URL",
		},
		{
			name:        "trailing angle bracket",
			output:      "<https://claude.ai/oauth/authorize?x=1>",
			expectedRaw: "https://claude.ai/oauth/authorize?x=1>",
			desc:        "Closing angle bracket after URL",
		},
		{
			name:        "multiple trailing punctuation",
			output:      "URL: https://claude.ai/oauth/authorize?x=1...",
			expectedRaw: "https://claude.ai/oauth/authorize?x=1...",
			desc:        "Multiple periods after URL",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			url := ExtractOAuthURL(tt.output)
			if url != tt.expectedRaw {
				t.Errorf("ExtractOAuthURL() = %q, want %q\nDescription: %s", url, tt.expectedRaw, tt.desc)
			}
			t.Logf("fixture=%s extraction_success=%v url_length=%d", tt.name, url == tt.expectedRaw, len(url))
		})
	}
}

func TestExtractOAuthURL_QueryParamPreservation(t *testing.T) {
	tests := []struct {
		name     string
		output   string
		expected string
		desc     string
	}{
		{
			name:     "standard OAuth params",
			output:   "https://claude.ai/oauth/authorize?response_type=code&client_id=claude-code&redirect_uri=http%3A%2F%2Flocalhost%3A8080&scope=openid",
			expected: "https://claude.ai/oauth/authorize?response_type=code&client_id=claude-code&redirect_uri=http%3A%2F%2Flocalhost%3A8080&scope=openid",
			desc:     "Standard OAuth 2.0 query params",
		},
		{
			name:     "PKCE params",
			output:   "https://claude.ai/oauth/authorize?code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256",
			expected: "https://claude.ai/oauth/authorize?code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256",
			desc:     "PKCE code challenge params with Base64URL characters",
		},
		{
			name:     "state param with special chars",
			output:   "https://claude.ai/oauth/authorize?state=abc123_XYZ-789",
			expected: "https://claude.ai/oauth/authorize?state=abc123_XYZ-789",
			desc:     "State param with underscores and hyphens",
		},
		{
			name:     "nonce param",
			output:   "https://claude.ai/oauth/authorize?nonce=f8a7d6c5b4e3a2b1",
			expected: "https://claude.ai/oauth/authorize?nonce=f8a7d6c5b4e3a2b1",
			desc:     "Nonce param with hex string",
		},
		{
			name:     "plus-encoded spaces",
			output:   "https://claude.ai/oauth/authorize?scope=openid+profile+email",
			expected: "https://claude.ai/oauth/authorize?scope=openid+profile+email",
			desc:     "Scope with plus-encoded spaces",
		},
		{
			name:     "percent-encoded special chars",
			output:   "https://claude.ai/oauth/authorize?redirect_uri=http%3A%2F%2Flocalhost%3A8080%2Fcallback%3Ffoo%3Dbar",
			expected: "https://claude.ai/oauth/authorize?redirect_uri=http%3A%2F%2Flocalhost%3A8080%2Fcallback%3Ffoo%3Dbar",
			desc:     "Nested percent-encoded URL in redirect_uri",
		},
		{
			name:     "empty param value",
			output:   "https://claude.ai/oauth/authorize?empty=&foo=bar",
			expected: "https://claude.ai/oauth/authorize?empty=&foo=bar",
			desc:     "Param with empty value",
		},
		{
			name:     "param without value",
			output:   "https://claude.ai/oauth/authorize?flag&foo=bar",
			expected: "https://claude.ai/oauth/authorize?flag&foo=bar",
			desc:     "Boolean flag param without equals sign",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			url := ExtractOAuthURL(tt.output)
			if url != tt.expected {
				t.Errorf("ExtractOAuthURL() = %q, want %q\nDescription: %s", url, tt.expected, tt.desc)
			}
			t.Logf("fixture=%s extraction_success=%v url_length=%d", tt.name, url == tt.expected, len(url))
		})
	}
}

func TestDetectState_OAuthURLMetadata(t *testing.T) {
	tests := []struct {
		name      string
		output    string
		wantState PaneState
		wantURL   string
		desc      string
	}{
		{
			name:      "extracts URL to metadata",
			output:    "Open https://claude.ai/oauth/authorize?code=test123 in browser",
			wantState: StateAwaitingURL,
			wantURL:   "https://claude.ai/oauth/authorize?code=test123",
			desc:      "URL should be stored in metadata",
		},
		{
			name:      "URL with ANSI stripped in metadata",
			output:    "\x1b[32mhttps://claude.ai/oauth/authorize?ansi=true\x1b[0m",
			wantState: StateAwaitingURL,
			wantURL:   "https://claude.ai/oauth/authorize?ansi=true",
			desc:      "Escape codes around the URL must not become part of the URL handed to the browser",
		},
		{
			name:      "paste prompt with URL",
			output:    "https://claude.ai/oauth/authorize?x=1\nPaste code here if prompted >",
			wantState: StateAwaitingURL,
			wantURL:   "https://claude.ai/oauth/authorize?x=1",
			desc:      "Paste prompt state extracts URL",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			state, metadata := DetectState(tt.output)
			if state != tt.wantState {
				t.Errorf("DetectState() state = %v, want %v\nDescription: %s", state, tt.wantState, tt.desc)
			}
			if gotURL := metadata["oauth_url"]; gotURL != tt.wantURL {
				t.Errorf("DetectState() metadata[oauth_url] = %q, want %q\nDescription: %s", gotURL, tt.wantURL, tt.desc)
			}
			t.Logf("fixture=%s state_correct=%v url_correct=%v url_length=%d",
				tt.name, state == tt.wantState, metadata["oauth_url"] == tt.wantURL, len(metadata["oauth_url"]))
		})
	}
}

// TestOAuthURLPattern_Regex tests the regex pattern directly
// =============================================================================
// Compacting Banner Detection Tests (caam-wgd8)
// =============================================================================

func TestDetectCompactingBanner(t *testing.T) {
	tests := []struct {
		name         string
		output       string
		wantDetected bool
		wantContains string // Substring that should be in matched text
		desc         string
	}{
		{
			name:         "standard banner with middot",
			output:       "Conversation compacted · ctrl+o for history",
			wantDetected: true,
			wantContains: "Conversation compacted",
			desc:         "Standard Claude Code compacting banner",
		},
		{
			name:         "banner with parenthesized hint (Claude Code 2.1)",
			output:       "Conversation compacted (ctrl+o for history)",
			wantDetected: true,
			wantContains: "Conversation compacted",
			desc:         "Claude Code 2.1 renders the hint in parentheses",
		},
		{
			name:         "banner with bullet point",
			output:       "Conversation compacted • ctrl+o for history",
			wantDetected: true,
			wantContains: "Conversation compacted",
			desc:         "Variant with bullet point separator",
		},
		{
			name:         "banner with hyphen separator",
			output:       "Conversation compacted - ctrl+o for history",
			wantDetected: true,
			wantContains: "Conversation compacted",
			desc:         "Variant with hyphen separator",
		},
		{
			name:         "banner with pipe separator",
			output:       "Conversation compacted | ctrl+o for history",
			wantDetected: true,
			wantContains: "Conversation compacted",
			desc:         "Variant with pipe separator",
		},
		{
			name:         "banner with 'was compacted' variant",
			output:       "Conversation was compacted · ctrl+o for history",
			wantDetected: true,
			wantContains: "Conversation was compacted",
			desc:         "Alternative phrasing with 'was'",
		},
		{
			name:         "banner with extra whitespace",
			output:       "Conversation   compacted   ·   ctrl+o for history",
			wantDetected: true,
			wantContains: "Conversation",
			desc:         "Banner with extra whitespace between words",
		},
		{
			name:         "banner with ctrl+o (plus sign)",
			output:       "Conversation compacted · ctrl+o for history",
			wantDetected: true,
			wantContains: "ctrl+o",
			desc:         "ctrl+o with plus sign",
		},
		{
			name:         "banner with ctrlo (no plus)",
			output:       "Conversation compacted · ctrlo for history",
			wantDetected: true,
			wantContains: "ctrlo",
			desc:         "ctrlo without plus sign",
		},
		{
			name:         "case insensitive - uppercase",
			output:       "CONVERSATION COMPACTED · CTRL+O for history",
			wantDetected: true,
			wantContains: "CONVERSATION COMPACTED",
			desc:         "All uppercase should match (case insensitive)",
		},
		{
			name:         "case insensitive - mixed case",
			output:       "ConVersation ComPacted · Ctrl+O for history",
			wantDetected: true,
			wantContains: "ConVersation ComPacted",
			desc:         "Mixed case should match",
		},
		{
			name:         "no match - unrelated text",
			output:       "Normal terminal output here",
			wantDetected: false,
			wantContains: "",
			desc:         "Unrelated text should not match",
		},
		{
			name:         "no match - partial text",
			output:       "Conversation compacted",
			wantDetected: false,
			wantContains: "",
			desc:         "Partial match without ctrl+o should not match",
		},
		{
			name:         "no match - ctrl+o without compacted",
			output:       "Press ctrl+o for history",
			wantDetected: false,
			wantContains: "",
			desc:         "ctrl+o alone should not match",
		},
		{
			name:         "banner in multiline output",
			output:       "Some previous output\nConversation compacted · ctrl+o for history\nSome following output",
			wantDetected: true,
			wantContains: "Conversation compacted",
			desc:         "Banner embedded in multiline output",
		},
		{
			name:         "banner at end of output",
			output:       "Long conversation history here...\n\nConversation compacted · ctrl+o for history",
			wantDetected: true,
			wantContains: "Conversation compacted",
			desc:         "Banner at end of output",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			detected, matchedText := DetectCompactingBanner(tt.output)
			if detected != tt.wantDetected {
				t.Errorf("DetectCompactingBanner() detected = %v, want %v\nDescription: %s", detected, tt.wantDetected, tt.desc)
			}
			if tt.wantDetected && tt.wantContains != "" {
				if matchedText == "" || !contains(matchedText, tt.wantContains) {
					t.Errorf("DetectCompactingBanner() matchedText = %q, want to contain %q", matchedText, tt.wantContains)
				}
			}
			t.Logf("fixture=%s detected=%v matched_length=%d", tt.name, detected, len(matchedText))
		})
	}
}

func TestDetectCompactingBanner_WithANSI(t *testing.T) {
	tests := []struct {
		name         string
		output       string
		wantDetected bool
		desc         string
	}{
		{
			name:         "banner with color codes",
			output:       "\x1b[36mConversation compacted\x1b[0m · ctrl+o for history",
			wantDetected: true,
			desc:         "Banner with cyan color codes",
		},
		{
			name:         "banner with bold",
			output:       "\x1b[1mConversation compacted · ctrl+o for history\x1b[0m",
			wantDetected: true,
			desc:         "Banner with bold formatting",
		},
		{
			name:         "banner with 256-color",
			output:       "\x1b[38;5;208mConversation compacted · ctrl+o for history\x1b[0m",
			wantDetected: true,
			desc:         "Banner with 256-color foreground",
		},
		{
			name:         "banner with RGB color",
			output:       "\x1b[38;2;100;150;200mConversation compacted · ctrl+o for history\x1b[0m",
			wantDetected: true,
			desc:         "Banner with true-color (RGB) formatting",
		},
		{
			name:         "banner with cursor movement",
			output:       "\x1b[2K\x1b[1GConversation compacted · ctrl+o for history",
			wantDetected: true,
			desc:         "Banner after cursor clear and move",
		},
		{
			name:         "banner with stacked ANSI codes",
			output:       "\x1b[1m\x1b[4m\x1b[36mConversation compacted\x1b[0m\x1b[0m · ctrl+o for history\x1b[0m",
			wantDetected: true,
			desc:         "Banner with multiple stacked ANSI codes",
		},
		{
			name: "banner in styled terminal box",
			output: "\x1b[36m╭───────────────────────────────────────╮\x1b[0m\n" +
				"\x1b[36m│\x1b[0m Conversation compacted · ctrl+o for history \x1b[36m│\x1b[0m\n" +
				"\x1b[36m╰───────────────────────────────────────╯\x1b[0m",
			wantDetected: true,
			desc:         "Banner in styled terminal box with box-drawing characters",
		},
		{
			name:         "banner with ANSI in middle of text",
			output:       "Conversation \x1b[1mcompacted\x1b[0m · ctrl+o for history",
			wantDetected: true,
			desc:         "ANSI codes within banner text",
		},
		{
			name:         "complex terminal output with banner",
			output:       "\x1b[2J\x1b[H\x1b[?25l\x1b[1;1HConversation compacted · ctrl+o for history\x1b[?25h",
			wantDetected: true,
			desc:         "Banner with screen clear and cursor visibility codes",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			detected, matchedText := DetectCompactingBanner(tt.output)
			if detected != tt.wantDetected {
				t.Errorf("DetectCompactingBanner() detected = %v, want %v\nDescription: %s", detected, tt.wantDetected, tt.desc)
			}
			t.Logf("fixture=%s detected=%v matched=%q", tt.name, detected, matchedText)
		})
	}
}

func TestDetectCompactingBanner_EdgeCases(t *testing.T) {
	tests := []struct {
		name         string
		output       string
		wantDetected bool
		desc         string
	}{
		{
			name:         "empty string",
			output:       "",
			wantDetected: false,
			desc:         "Empty string should not match",
		},
		{
			name:         "only whitespace",
			output:       "   \n\t\n   ",
			wantDetected: false,
			desc:         "Whitespace only should not match",
		},
		{
			name:         "banner-like but wrong order",
			output:       "ctrl+o for history · Conversation compacted",
			wantDetected: false,
			desc:         "Reversed order should not match",
		},
		{
			name:         "typo in 'compacted'",
			output:       "Conversation compactd · ctrl+o for history",
			wantDetected: false,
			desc:         "Typo in 'compacted' should not match",
		},
		{
			name:         "very long output with banner",
			output:       string(make([]byte, 10000)) + "Conversation compacted · ctrl+o for history" + string(make([]byte, 10000)),
			wantDetected: true,
			desc:         "Banner in very long output should still be found",
		},
		{
			name:         "multiple banners",
			output:       "Conversation compacted · ctrl+o for history\nConversation compacted · ctrl+o for history",
			wantDetected: true,
			desc:         "Multiple banners - first one should match",
		},
		{
			name:         "unicode whitespace around banner",
			output:       "\u00A0Conversation compacted · ctrl+o for history\u00A0",
			wantDetected: true,
			desc:         "Non-breaking spaces around banner",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			detected, _ := DetectCompactingBanner(tt.output)
			if detected != tt.wantDetected {
				t.Errorf("DetectCompactingBanner() detected = %v, want %v\nDescription: %s", detected, tt.wantDetected, tt.desc)
			}
		})
	}
}

func TestDetectCompactingBannerWithPattern(t *testing.T) {
	customPattern := regexp.MustCompile(`(?i)custom\s+compacting\s+message`)

	tests := []struct {
		name         string
		output       string
		pattern      *regexp.Regexp
		wantDetected bool
		desc         string
	}{
		{
			name:         "nil pattern uses default",
			output:       "Conversation compacted · ctrl+o for history",
			pattern:      nil,
			wantDetected: true,
			desc:         "nil pattern should fall back to default",
		},
		{
			name:         "custom pattern matches",
			output:       "Custom compacting message here",
			pattern:      customPattern,
			wantDetected: true,
			desc:         "Custom pattern should match custom text",
		},
		{
			name:         "custom pattern does not match default text",
			output:       "Conversation compacted · ctrl+o for history",
			pattern:      customPattern,
			wantDetected: false,
			desc:         "Custom pattern should not match default banner",
		},
		{
			name:         "default pattern does not match custom text",
			output:       "Custom compacting message here",
			pattern:      nil,
			wantDetected: false,
			desc:         "Default pattern should not match custom text",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			detected, _ := DetectCompactingBannerWithPattern(tt.output, tt.pattern)
			if detected != tt.wantDetected {
				t.Errorf("DetectCompactingBannerWithPattern() detected = %v, want %v\nDescription: %s", detected, tt.wantDetected, tt.desc)
			}
		})
	}
}

func TestCompactingBannerPattern_Regex(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		wantMatch bool
		desc      string
	}{
		{
			name:      "exact standard format",
			input:     "Conversation compacted · ctrl+o for history",
			wantMatch: true,
			desc:      "Standard format matches",
		},
		{
			name:      "without 'for history' suffix",
			input:     "Conversation compacted · ctrl+o",
			wantMatch: true,
			desc:      "Pattern only requires up to ctrl+o",
		},
		{
			name:      "conversation alone",
			input:     "Conversation",
			wantMatch: false,
			desc:      "Just 'Conversation' should not match",
		},
		{
			name:      "compacted alone",
			input:     "compacted",
			wantMatch: false,
			desc:      "Just 'compacted' should not match",
		},
		{
			name:      "different casing",
			input:     "conversation COMPACTED · CTRL+O",
			wantMatch: true,
			desc:      "Mixed case should match due to (?i) flag",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Test on ANSI-stripped output (as the detection functions do)
			normalizedInput := StripANSI(tt.input)
			match := Patterns.CompactingBanner.MatchString(normalizedInput)
			if match != tt.wantMatch {
				t.Errorf("CompactingBanner.MatchString(%q) = %v, want %v\nDescription: %s", tt.input, match, tt.wantMatch, tt.desc)
			}
		})
	}
}

// contains is a helper function for checking substring presence
func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(substr) == 0 ||
		(len(s) > 0 && len(substr) > 0 && findSubstring(s, substr)))
}

func findSubstring(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

func TestOAuthURLPattern_Regex(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		wantMatch bool
		wantFull  string
		desc      string
	}{
		{
			name:      "basic authorize URL",
			input:     "https://claude.ai/oauth/authorize?code=abc",
			wantMatch: true,
			wantFull:  "https://claude.ai/oauth/authorize?code=abc",
			desc:      "Simple URL matches",
		},
		{
			name:      "URL without query string",
			input:     "https://claude.ai/oauth/authorize",
			wantMatch: false,
			wantFull:  "",
			desc:      "URL without query requires at least ?",
		},
		{
			name:      "URL with just question mark",
			input:     "https://claude.ai/oauth/authorize?",
			wantMatch: false,
			wantFull:  "",
			desc:      "URL with empty query string - regex requires at least one char after ?",
		},
		{
			name:      "URL in text",
			input:     "Please open https://claude.ai/oauth/authorize?x=1 now",
			wantMatch: true,
			wantFull:  "https://claude.ai/oauth/authorize?x=1",
			desc:      "URL extracted from surrounding text",
		},
		{
			name:      "wrong domain",
			input:     "https://example.com/oauth/authorize?code=abc",
			wantMatch: false,
			wantFull:  "",
			desc:      "Non-claude domain should not match",
		},
		{
			name:      "http instead of https",
			input:     "http://claude.ai/oauth/authorize?code=abc",
			wantMatch: false,
			wantFull:  "",
			desc:      "HTTP (non-secure) should not match",
		},
		{
			name:      "wrong path",
			input:     "https://claude.ai/api/authorize?code=abc",
			wantMatch: false,
			wantFull:  "",
			desc:      "Wrong path should not match",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			match := Patterns.OAuthURL.FindString(tt.input)
			gotMatch := match != ""
			if gotMatch != tt.wantMatch {
				t.Errorf("OAuthURL.Match(%q) = %v, want %v\nDescription: %s", tt.input, gotMatch, tt.wantMatch, tt.desc)
			}
			if match != tt.wantFull {
				t.Errorf("OAuthURL.FindString(%q) = %q, want %q", tt.input, match, tt.wantFull)
			}
			t.Logf("fixture=%s match=%v extracted_length=%d", tt.name, gotMatch, len(match))
		})
	}
}

// Test compaction reminder injection logic
func TestCoordinator_CompactionReminderInjection(t *testing.T) {
	client := &fakePaneClient{
		panes:  []Pane{{PaneID: 1}},
		output: "Conversation compacted · ctrl+o for history\n" + resumeTestPrompt,
	}

	cfg := DefaultConfig()
	cfg.CompactionReminderEnabled = true
	cfg.CompactionReminderPrompt = "Test reminder prompt"
	cfg.CompactionReminderCooldown = 10 * time.Minute
	cfg.PaneClient = client

	coord := New(cfg)

	tracker := NewPaneTracker(1)
	tracker.LastOutput = ""
	coord.trackers[1] = tracker

	ctx := context.Background()

	// Call handleIdleState which should detect compaction and inject
	coord.handleIdleState(ctx, client.panes[0], tracker, client.output)

	// Check that prompt was injected
	client.mu.Lock()
	sent := client.sent
	client.mu.Unlock()

	if len(sent) != 1 {
		t.Fatalf("expected 1 injection, got %d: %v", len(sent), sent)
	}
	if sent[0] != "Test reminder prompt\n" {
		t.Errorf("expected prompt with newline, got %q", sent[0])
	}
}

func TestCoordinator_CompactionReminderDisabled(t *testing.T) {
	client := &fakePaneClient{
		panes:  []Pane{{PaneID: 1}},
		output: "Conversation compacted · ctrl+o for history\n" + resumeTestPrompt,
	}

	cfg := DefaultConfig()
	cfg.CompactionReminderEnabled = false // Explicitly disabled
	cfg.PaneClient = client

	coord := New(cfg)

	tracker := NewPaneTracker(1)
	tracker.LastOutput = ""
	coord.trackers[1] = tracker

	ctx := context.Background()

	// Call handleIdleState - should NOT inject because feature is disabled
	coord.handleIdleState(ctx, client.panes[0], tracker, client.output)

	client.mu.Lock()
	sent := client.sent
	client.mu.Unlock()

	if len(sent) != 0 {
		t.Fatalf("expected no injections when disabled, got %d: %v", len(sent), sent)
	}
}

func TestCoordinator_CompactionReminderCooldown(t *testing.T) {
	client := &fakePaneClient{
		panes:  []Pane{{PaneID: 1}},
		output: "Conversation compacted · ctrl+o for history\n" + resumeTestPrompt,
	}

	cfg := DefaultConfig()
	cfg.CompactionReminderEnabled = true
	cfg.CompactionReminderPrompt = "Test reminder"
	cfg.CompactionReminderCooldown = 10 * time.Minute
	cfg.PaneClient = client

	coord := New(cfg)

	tracker := NewPaneTracker(1)
	tracker.LastOutput = ""
	coord.trackers[1] = tracker

	ctx := context.Background()

	// First injection should succeed
	coord.handleIdleState(ctx, client.panes[0], tracker, client.output)

	client.mu.Lock()
	count1 := len(client.sent)
	client.mu.Unlock()

	if count1 != 1 {
		t.Fatalf("expected 1 injection on first call, got %d", count1)
	}

	// Second call should be blocked by cooldown
	coord.handleIdleState(ctx, client.panes[0], tracker, client.output)

	client.mu.Lock()
	count2 := len(client.sent)
	client.mu.Unlock()

	if count2 != 1 {
		t.Fatalf("expected still 1 injection (cooldown should block), got %d", count2)
	}
}

func TestCoordinator_CompactionReminderSkipsIfAlreadyPresent(t *testing.T) {
	prompt := "Reread AGENTS.md so it's still fresh in your mind."
	client := &fakePaneClient{
		panes: []Pane{{PaneID: 1}},
		// Output contains both compaction banner AND the reminder already
		output: "Conversation compacted · ctrl+o for history\n" + prompt + "\n" + resumeTestPrompt,
	}

	cfg := DefaultConfig()
	cfg.CompactionReminderEnabled = true
	cfg.CompactionReminderPrompt = prompt
	cfg.CompactionReminderCooldown = 10 * time.Minute
	cfg.PaneClient = client

	coord := New(cfg)

	tracker := NewPaneTracker(1)
	tracker.LastOutput = ""
	coord.trackers[1] = tracker

	ctx := context.Background()

	// Should NOT inject because reminder is already in output
	coord.handleIdleState(ctx, client.panes[0], tracker, client.output)

	client.mu.Lock()
	sent := client.sent
	client.mu.Unlock()

	if len(sent) != 0 {
		t.Fatalf("expected no injections when reminder already present, got %d: %v", len(sent), sent)
	}
}

func TestCoordinator_CompactionReminderDoesNotTriggerOnRateLimit(t *testing.T) {
	client := &fakePaneClient{
		panes: []Pane{{PaneID: 1}},
		// Output has BOTH rate limit AND compaction banner
		output: "You've hit your limit · resets 2pm\nConversation compacted · ctrl+o for history\n" + resumeTestPrompt,
	}

	cfg := DefaultConfig()
	cfg.CompactionReminderEnabled = true
	cfg.CompactionReminderPrompt = "Test reminder"
	cfg.PaneClient = client

	coord := New(cfg)

	tracker := NewPaneTracker(1)
	tracker.LastOutput = ""
	coord.trackers[1] = tracker

	ctx := context.Background()

	// Call handleIdleState - rate limit takes precedence
	coord.handleIdleState(ctx, client.panes[0], tracker, client.output)

	client.mu.Lock()
	sent := client.sent
	client.mu.Unlock()

	// Should inject /login, not the compaction reminder
	if want := []string{"/login\n"}; !slices.Equal(sent, want) {
		t.Fatalf("expected only the /login keys %q (rate limit takes precedence), got %q", want, sent)
	}
}

// Scrollback holds earlier sessions; the most recent message decides.
func TestDetectStateUsesMostRecentMessage(t *testing.T) {
	tests := []struct {
		name   string
		output string
		want   PaneState
	}{
		{
			name:   "fresh rate limit below an old login",
			output: "Logged in as old@example.com\n...hours of work...\nYou've hit your limit · resets 2pm",
			want:   StateRateLimited,
		},
		{
			name:   "rate limit below unrelated 'expired' text",
			output: "The cache entry expired, retrying\nYou've hit your limit · resets 5pm",
			want:   StateRateLimited,
		},
		{
			name:   "method prompt after the banner",
			output: "You've hit your limit · resets 2pm\n> /login\nSelect login method:\n❯ 1. Claude account with subscription",
			want:   StateAwaitingMethodSelect,
		},
		{
			name:   "login success after the code",
			output: "You've hit your limit · resets 2pm\nPaste code here if prompted > ABCD\nLogged in as new@example.com",
			want:   StateResuming,
		},
		{
			name:   "failure after the code",
			output: "https://claude.ai/oauth/authorize?code=x\nPaste code here if prompted > ABCD\nInvalid code, please try again",
			want:   StateFailed,
		},
		{
			name:   "new URL after an earlier failure",
			output: "Login failed: invalid code\n> /login\nhttps://claude.ai/oauth/authorize?code=retry\nPaste code here if prompted >",
			want:   StateAwaitingURL,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, meta := DetectState(tt.output)
			if got != tt.want {
				t.Fatalf("DetectState() = %v, want %v", got, tt.want)
			}
			if got == StateAwaitingURL && meta["oauth_url"] != "https://claude.ai/oauth/authorize?code=retry" {
				t.Fatalf("oauth_url = %q, want the retried URL", meta["oauth_url"])
			}
		})
	}
}

func TestDetectStateReportsLatestResetTime(t *testing.T) {
	_, meta := DetectState("You've hit your limit · resets 2pm\n...\nYou've hit your limit · resets 7pm")
	if meta["reset_time"] != "7pm" {
		t.Fatalf("reset_time = %q, want 7pm", meta["reset_time"])
	}
}

func TestDetectStateRecognizesLoginSuccessVariants(t *testing.T) {
	for _, out := range []string{
		"Paste code here if prompted > abc#def\nLogin successful. Press Enter to continue…",
		"Paste code here if prompted > abc#def\nSuccessfully logged in",
		"Paste code here if prompted > abc#def\nLogged in as a@example.com",
	} {
		if got, _ := DetectState(out); got != StateResuming {
			t.Errorf("DetectState(%q) = %v, want RESUMING", out, got)
		}
	}
}

func TestRateLimitBannerVariants(t *testing.T) {
	for _, tc := range []struct {
		text, reset string
	}{
		{"You've hit your limit · resets 2pm (America/New_York)", "2pm"},
		{"You’ve hit your limit · resets 11am", "11am"},
		{"Claude usage limit reached. Your limit will reset at 5pm (Europe/Paris).", "5pm"},
		{"5-hour limit reached ∙ resets 3:30pm", "3:30pm"},
		{"Weekly limit reached ∙ resets Oct 9", ""},
		{"Opus weekly limit reached ∙ resets 9am", "9am"},
		// Claude Code 2.1 names the limit that was hit.
		{"  ⎿  You've hit your session limit · resets 3pm (America/New_York)", "3pm"},
		{"You've hit your usage limit · resets 4pm", "4pm"},
		{"⏺ You've hit your weekly limit · resets Oct 9, 3pm", ""},
		{"You've hit your Opus limit · resets 9am · progress saved", "9am"},
		{"You've hit your Fable limit · resets 10am", "10am"},
		{"You've hit your usage credit limit · resets 8pm", "8pm"},
		{"You've hit your monthly spend limit · raise it at claude.ai/settings · your session limit resets 3pm", "3pm"},
		{"You're out of usage credits · resets 6pm", "6pm"},
		// A spinner in scrollback, above the banner, is an earlier turn.
		{"❯ fix the bug\n✻ Thinking… (3s · esc to interrupt)\n  ⎿  You've hit your session limit · resets 4pm", "4pm"},
		{"✻ Thinking… (3s · esc to interrupt)\n⏺ Done.\n" + strings.Repeat("⏺ more output\n", bottomLines) +
			"  ⎿  You've hit your session limit · resets 4pm", "4pm"},
	} {
		state, meta := DetectState(tc.text)
		if state != StateRateLimited {
			t.Errorf("DetectState(%q) = %v, want RATE_LIMITED", tc.text, state)
			continue
		}
		if meta["reset_time"] != tc.reset {
			t.Errorf("reset_time for %q = %q, want %q", tc.text, meta["reset_time"], tc.reset)
		}
	}

	// Conversation about limits is not a limit banner: injecting /login
	// into a working session would interrupt it.
	for _, text := range []string{
		"> handle the case where the usage limit reached its maximum",
		"We hit a rate limit (429) from the API; retrying",
		"Opus limit reached? Let me check the docs.",
		"⏺ It looks like you've hit your rate limit with the API; it resets hourly.",
		"> why does it say you're out of usage credits even after the reset?",
		// Fast mode's own limit falls back by itself; no login needed.
		"Fast limit reached and temporarily disabled · resets in 5m",
		// A working session that printed a banner (a diff of this
		// repository, say) shows Claude Code's spinner below it.
		"⏺ Update(state_test.go)\n  + You've hit your session limit · resets 3pm\n\n✻ Thinking… (12s · ↑ 1.2k tokens · esc to interrupt)\n",
	} {
		if state, _ := DetectState(text); state == StateRateLimited {
			t.Errorf("DetectState(%q) = RATE_LIMITED, want no rate limit", text)
		}
	}
}

func TestExtractOAuthURLOnClaudeHosts(t *testing.T) {
	for _, url := range []string{
		"https://claude.ai/oauth/authorize?code=true&state=a",
		"https://claude.com/cai/oauth/authorize?code=true&state=b",
		"https://www.claude.com/oauth/authorize?code=true&state=c",
	} {
		if got := ExtractOAuthURL("Browse to " + url + "\nPaste code here if prompted >"); got != url {
			t.Errorf("ExtractOAuthURL = %q, want %q", got, url)
		}
	}
	for _, text := range []string{
		"https://evil.example/claude.ai/oauth/authorize?x=1",
		"https://claude.ai.evil.example/oauth/authorize?x=1",
	} {
		if got := ExtractOAuthURL(text); got != "" {
			t.Errorf("ExtractOAuthURL(%q) = %q, want no foreign URL", text, got)
		}
	}
}
