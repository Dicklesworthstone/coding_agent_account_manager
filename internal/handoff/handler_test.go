package handoff

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/pty"
)

func TestNewRegistry(t *testing.T) {
	r := NewRegistry()
	if r == nil {
		t.Fatal("NewRegistry() returned nil")
	}

	// Should have default handlers registered
	providers := r.Providers()
	if len(providers) < 3 {
		t.Errorf("expected at least 3 providers, got %d", len(providers))
	}

	t.Logf("[TEST] Registered providers: %v", providers)
}

func TestRegistry_Get(t *testing.T) {
	r := NewRegistry()

	tests := []struct {
		provider string
		wantNil  bool
	}{
		{"claude", false},
		{"codex", false},
		{"gemini", false},
		{"agy", false},
		{"unknown", true},
	}

	for _, tc := range tests {
		t.Run(tc.provider, func(t *testing.T) {
			h := r.Get(tc.provider)
			if tc.wantNil && h != nil {
				t.Errorf("Get(%q) = %v, want nil", tc.provider, h)
			}
			if !tc.wantNil && h == nil {
				t.Errorf("Get(%q) = nil, want non-nil", tc.provider)
			}
		})
	}
}

func TestGetHandler(t *testing.T) {
	// Test default registry access
	h := GetHandler("claude")
	if h == nil {
		t.Error("GetHandler(claude) returned nil")
	}

	if h.Provider() != "claude" {
		t.Errorf("Provider() = %q, want claude", h.Provider())
	}
}

func TestAGYHandlerObservesWithoutInteractiveAccountMutation(t *testing.T) {
	h := GetHandler("agy")
	if h == nil || h.Provider() != "agy" {
		t.Fatal("AGY must enter the output-monitoring path")
	}
	if !errors.Is(h.PreflightLogin(), ErrInteractiveLoginUnsupported) || h.LoginCommand() != "" {
		t.Fatal("AGY was exposed as a supported interactive login transition")
	}
	// A nil controller is intentional: an observation-only handler must not
	// issue any terminal operation, even when called directly.
	if !errors.Is(h.TriggerLogin(nil), ErrInteractiveLoginUnsupported) {
		t.Fatal("AGY trigger did not refuse the unsupported transition")
	}
	for _, output := range []string{"Successfully authenticated", "Opening browser", "Authentication failed", "Individual quota reached"} {
		if h.IsLoginInProgress(output) || h.IsLoginComplete(output) {
			t.Fatal("ordinary AGY output was treated as an injected login")
		}
		if failed, _ := h.IsLoginFailed(output); failed {
			t.Fatal("ordinary AGY output was treated as an injected login failure")
		}
	}
}

func TestLoginState_String(t *testing.T) {
	tests := []struct {
		state LoginState
		want  string
	}{
		{LoginStateUnknown, "unknown"},
		{LoginStateIdle, "idle"},
		{LoginStateInProgress, "in_progress"},
		{LoginStateComplete, "complete"},
		{LoginStateFailed, "failed"},
	}

	for _, tc := range tests {
		if got := tc.state.String(); got != tc.want {
			t.Errorf("LoginState(%d).String() = %q, want %q", tc.state, got, tc.want)
		}
	}
}

func TestDetermineState(t *testing.T) {
	handler := &ClaudeLoginHandler{}

	tests := []struct {
		name   string
		output string
		want   LoginState
	}{
		{"idle", "Ready for input", LoginStateIdle},
		{"progress", "Opening browser for authentication...", LoginStateInProgress},
		{"complete", "Successfully logged in as user@example.com", LoginStateComplete},
		{"failed", "Authentication failed: invalid credentials", LoginStateFailed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := DetermineState(handler, tc.output)
			if got != tc.want {
				t.Errorf("DetermineState(%q) = %v, want %v", tc.output, got, tc.want)
			}
		})
	}
}

func TestDetermineState_NilHandler(t *testing.T) {
	state := DetermineState(nil, "any output")
	if state != LoginStateUnknown {
		t.Errorf("DetermineState(nil, ...) = %v, want Unknown", state)
	}
}

// TestClaudeLoginHandler tests the Claude Code login handler.
func TestClaudeLoginHandler(t *testing.T) {
	h := &ClaudeLoginHandler{}

	t.Run("Provider", func(t *testing.T) {
		if h.Provider() != "claude" {
			t.Errorf("Provider() = %q, want claude", h.Provider())
		}
	})

	t.Run("LoginCommand", func(t *testing.T) {
		if h.LoginCommand() != "/login" {
			t.Errorf("LoginCommand() = %q, want /login", h.LoginCommand())
		}
	})

	t.Run("IsLoginInProgress", func(t *testing.T) {
		tests := []struct {
			output string
			want   bool
		}{
			{"Opening browser for authentication...", true},
			{"Please enter the device code: ABC-123", true},
			{"Waiting for authentication...", true},
			{"Ready for input", false},
			{"Successfully logged in", false},
		}

		for _, tc := range tests {
			got := h.IsLoginInProgress(tc.output)
			if got != tc.want {
				t.Errorf("IsLoginInProgress(%q) = %v, want %v", tc.output, got, tc.want)
			}
		}
	})

	t.Run("IsLoginComplete", func(t *testing.T) {
		tests := []struct {
			output string
			want   bool
		}{
			{"Successfully logged in as user@example.com", true},
			{"Authentication successful!", true},
			{"Logged in as user", true},
			{"Welcome back, user!", true},
			{"Opening browser...", false},
			{"Authentication failed", false},
		}

		for _, tc := range tests {
			got := h.IsLoginComplete(tc.output)
			if got != tc.want {
				t.Errorf("IsLoginComplete(%q) = %v, want %v", tc.output, got, tc.want)
			}
		}
	})

	t.Run("IsLoginFailed", func(t *testing.T) {
		tests := []struct {
			output   string
			wantFail bool
			wantMsg  string
		}{
			{"Authentication failed: bad credentials", true, "Authentication failed"},
			{"Login failed", true, "Login failed"},
			{"Operation timed out", true, "Login timed out"},
			{"User cancelled the operation", true, "Login cancelled"},
			{"Successfully logged in", false, ""},
			{"Ready for input", false, ""},
		}

		for _, tc := range tests {
			gotFail, gotMsg := h.IsLoginFailed(tc.output)
			if gotFail != tc.wantFail {
				t.Errorf("IsLoginFailed(%q) failed = %v, want %v", tc.output, gotFail, tc.wantFail)
			}
			if gotFail && gotMsg != tc.wantMsg {
				t.Errorf("IsLoginFailed(%q) msg = %q, want %q", tc.output, gotMsg, tc.wantMsg)
			}
		}
	})

	t.Run("ExpectedPatterns", func(t *testing.T) {
		patterns := h.ExpectedPatterns()
		if patterns["progress"] == "" {
			t.Error("missing progress pattern")
		}
		if patterns["success"] == "" {
			t.Error("missing success pattern")
		}
		if patterns["failure"] == "" {
			t.Error("missing failure pattern")
		}
	})
}

// TestCodexLoginHandler tests the Codex login handler.
func TestCodexLoginHandler(t *testing.T) {
	h := &CodexLoginHandler{}

	t.Run("Provider", func(t *testing.T) {
		if h.Provider() != "codex" {
			t.Errorf("Provider() = %q, want codex", h.Provider())
		}
	})

	t.Run("LoginCommand", func(t *testing.T) {
		if h.LoginCommand() != "" {
			t.Errorf("LoginCommand() = %q, want no in-session command", h.LoginCommand())
		}
	})

	t.Run("RejectsUnsupportedTransition", func(t *testing.T) {
		if err := h.PreflightLogin(); !errors.Is(err, ErrInteractiveLoginUnsupported) {
			t.Fatalf("preflight = %v, want unsupported interactive login", err)
		}
		// A nil controller deliberately panics if the handler touches the
		// terminal. Even a direct caller must never send a shell command.
		if err := h.TriggerLogin(nil); !errors.Is(err, ErrInteractiveLoginUnsupported) {
			t.Fatalf("trigger = %v, want unsupported interactive login", err)
		}
	})

	t.Run("IsLoginInProgress", func(t *testing.T) {
		tests := []struct {
			output string
			want   bool
		}{
			{"Please log in to continue", true},
			{"Enter your API key:", true},
			{"Authenticate with OpenAI...", true},
			{"Ready", false},
			{"Logged in", false},
		}

		for _, tc := range tests {
			got := h.IsLoginInProgress(tc.output)
			if got != tc.want {
				t.Errorf("IsLoginInProgress(%q) = %v, want %v", tc.output, got, tc.want)
			}
		}
	})

	t.Run("IsLoginComplete", func(t *testing.T) {
		tests := []struct {
			output string
			want   bool
		}{
			{"Logged in successfully", true},
			{"API key saved", true},
			{"Authentication complete", true},
			{"Please login", false},
			{"Invalid API key", false},
			{"You are not logged in", false},
			{"NOT LOGGED IN", false},
			{"Ensure you are logged in before retrying", false},
			{"Make sure you are logged in", false},
			{"Not successfully authenticated", false},
			{"Not ready to use", false},
			{"Not connected to OpenAI", false},
			{"Authentication failed: expected to be logged in", false},
			{"Logged in successfully, but authentication failed", false},
		}

		for _, tc := range tests {
			got := h.IsLoginComplete(tc.output)
			if got != tc.want {
				t.Errorf("IsLoginComplete(%q) = %v, want %v", tc.output, got, tc.want)
			}
		}
	})

	t.Run("IsLoginFailed", func(t *testing.T) {
		tests := []struct {
			output   string
			wantFail bool
		}{
			{"Invalid API key", true},
			{"Authentication failed", true},
			{"Rate limit exceeded", true},
			{"Logged in", false},
		}

		for _, tc := range tests {
			gotFail, _ := h.IsLoginFailed(tc.output)
			if gotFail != tc.wantFail {
				t.Errorf("IsLoginFailed(%q) = %v, want %v", tc.output, gotFail, tc.wantFail)
			}
		}
	})
}

// TestGeminiLoginHandler tests the Gemini login handler.
func TestGeminiLoginHandler(t *testing.T) {
	h := &GeminiLoginHandler{}

	t.Run("Provider", func(t *testing.T) {
		if h.Provider() != "gemini" {
			t.Errorf("Provider() = %q, want gemini", h.Provider())
		}
	})

	t.Run("LoginCommand", func(t *testing.T) {
		if h.LoginCommand() != "/auth" {
			t.Errorf("LoginCommand() = %q, want /auth", h.LoginCommand())
		}
	})

	t.Run("IsLoginInProgress", func(t *testing.T) {
		tests := []struct {
			output string
			want   bool
		}{
			{"Sign in with Google to continue", true},
			{"Enter the authorization code:", true},
			{"Opening browser...", true},
			{"Ready", false},
			{"Authenticated", false},
		}

		for _, tc := range tests {
			got := h.IsLoginInProgress(tc.output)
			if got != tc.want {
				t.Errorf("IsLoginInProgress(%q) = %v, want %v", tc.output, got, tc.want)
			}
		}
	})

	t.Run("IsLoginComplete", func(t *testing.T) {
		tests := []struct {
			output string
			want   bool
		}{
			{"Successfully authenticated with Google", true},
			{"Logged in as user@gmail.com", true},
			{"Authentication complete", true},
			{"Sign in with Google", false},
			{"Access denied", false},
		}

		for _, tc := range tests {
			got := h.IsLoginComplete(tc.output)
			if got != tc.want {
				t.Errorf("IsLoginComplete(%q) = %v, want %v", tc.output, got, tc.want)
			}
		}
	})

	t.Run("IsLoginFailed", func(t *testing.T) {
		tests := []struct {
			output   string
			wantFail bool
		}{
			{"Access denied", true},
			{"Authentication failed", true},
			{"Invalid authorization code", true},
			{"Token expired", true},
			{"Authenticated", false},
		}

		for _, tc := range tests {
			gotFail, _ := h.IsLoginFailed(tc.output)
			if gotFail != tc.wantFail {
				t.Errorf("IsLoginFailed(%q) = %v, want %v", tc.output, gotFail, tc.wantFail)
			}
		}
	})
}

// TestRegistry_Register tests custom handler registration.
func TestRegistry_Register(t *testing.T) {
	r := NewRegistry()

	// Create a custom handler for testing
	custom := &ClaudeLoginHandler{} // Reuse for simplicity

	// Override claude handler
	r.Register(custom)

	got := r.Get("claude")
	if got != custom {
		t.Error("custom handler not registered correctly")
	}
}

// TestClaudeTriggerLoginClosesUsageLimitMenu: the program in the PTY gets Esc
// (closing Claude Code's usage-limit menu, whose Enter can buy extra usage),
// Ctrl+E Ctrl+U (emptying the prompt line) and then /login with Enter.
func TestClaudeTriggerLoginClosesUsageLimitMenu(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a Unix PTY")
	}
	saved := loginKeyGap
	loginKeyGap = 50 * time.Millisecond
	defer func() { loginKeyGap = saved }()

	want := "\x1b\x05\x15/login\r"
	out := filepath.Join(t.TempDir(), "bytes")
	ctrl, err := pty.NewControllerFromArgs("sh", []string{"-c", fmt.Sprintf("stty raw -echo; head -c %d > '%s'", len(want), out)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	if err := ctrl.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond) // let stty take effect

	if err := (&ClaudeLoginHandler{}).TriggerLogin(ctrl); err != nil {
		t.Fatal(err)
	}
	var got []byte
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if got, _ = os.ReadFile(out); len(got) == len(want) {
			break
		}
	}
	if string(got) != want {
		t.Fatalf("program received %q, want %q", got, want)
	}
}
