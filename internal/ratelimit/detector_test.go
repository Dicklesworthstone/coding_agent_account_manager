package ratelimit

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestNewDetector(t *testing.T) {
	tests := []struct {
		name     string
		provider Provider
		patterns []string
		wantErr  bool
	}{
		{
			name:     "claude with defaults",
			provider: ProviderClaude,
			patterns: nil,
			wantErr:  false,
		},
		{
			name:     "codex with defaults",
			provider: ProviderCodex,
			patterns: nil,
			wantErr:  false,
		},
		{
			name:     "gemini with defaults",
			provider: ProviderGemini,
			patterns: nil,
			wantErr:  false,
		},
		{
			name:     "custom patterns",
			provider: ProviderClaude,
			patterns: []string{`test pattern`, `\d+`},
			wantErr:  false,
		},
		{
			name:     "invalid regex",
			provider: ProviderClaude,
			patterns: []string{`[invalid`},
			wantErr:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, err := NewDetector(tt.provider, tt.patterns)
			if (err != nil) != tt.wantErr {
				t.Errorf("NewDetector() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !tt.wantErr && d == nil {
				t.Error("NewDetector() returned nil detector without error")
			}
		})
	}
}

func TestDetector_Check(t *testing.T) {
	tests := []struct {
		name     string
		provider Provider
		texts    []string
		want     bool
	}{
		{
			name:     "claude rate limit",
			provider: ProviderClaude,
			texts:    []string{"Error: rate limit exceeded"},
			want:     true,
		},
		{
			name:     "claude usage limit",
			provider: ProviderClaude,
			texts:    []string{"usage limit reached"},
			want:     true,
		},
		{
			name:     "claude named limit",
			provider: ProviderClaude,
			texts:    []string{"  ⎿  You've hit your session limit · resets 3pm (America/New_York)"},
			want:     true,
		},
		{
			name:     "claude weekly limit",
			provider: ProviderClaude,
			texts:    []string{"You've hit your weekly limit · resets Oct 9, 3pm"},
			want:     true,
		},
		{
			name:     "claude out of usage credits",
			provider: ProviderClaude,
			texts:    []string{"You're out of usage credits · resets 6pm"},
			want:     true,
		},
		{
			name:     "claude 429",
			provider: ProviderClaude,
			texts:    []string{"HTTP 429 Too Many Requests"},
			want:     true,
		},
		{
			name:     "claude capacity",
			provider: ProviderClaude,
			texts:    []string{"Over capacity, please try again"},
			want:     true,
		},
		{
			name:     "codex rate limit",
			provider: ProviderCodex,
			texts:    []string{"rate-limit hit"},
			want:     true,
		},
		{
			name:     "codex quota exceeded",
			provider: ProviderCodex,
			texts:    []string{"quota exceeded for this model"},
			want:     true,
		},
		{
			name:     "gemini resource exhausted",
			provider: ProviderGemini,
			texts:    []string{"RESOURCE_EXHAUSTED: Too many requests"},
			want:     true,
		},
		{
			name:     "gemini quota",
			provider: ProviderGemini,
			texts:    []string{"Quota exceeded for project"},
			want:     true,
		},
		{
			name:     "normal output",
			provider: ProviderClaude,
			texts:    []string{"Here is the code you requested", "function foo() { return 42; }"},
			want:     false,
		},
		{
			name:     "multiple lines with rate limit at end",
			provider: ProviderClaude,
			texts:    []string{"Starting...", "Processing...", "Error: rate limit"},
			want:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, err := NewDetector(tt.provider, nil)
			if err != nil {
				t.Fatalf("NewDetector() error = %v", err)
			}

			var got bool
			for _, text := range tt.texts {
				got = d.Check(text)
			}

			if got != tt.want {
				t.Errorf("Check() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDetector_StickyDetection(t *testing.T) {
	d, err := NewDetector(ProviderClaude, nil)
	if err != nil {
		t.Fatalf("NewDetector() error = %v", err)
	}

	// Initially not detected
	if d.Detected() {
		t.Error("Detected() = true before any check")
	}

	// Normal output
	d.Check("Hello, world!")
	if d.Detected() {
		t.Error("Detected() = true after normal output")
	}

	// Rate limit detected
	d.Check("rate limit exceeded")
	if !d.Detected() {
		t.Error("Detected() = false after rate limit")
	}

	// Should remain true after more checks
	d.Check("normal text again")
	if !d.Detected() {
		t.Error("Detected() = false, should be sticky")
	}

	// Reset should clear
	d.Reset()
	if d.Detected() {
		t.Error("Detected() = true after Reset()")
	}
}

func TestDetector_Reason(t *testing.T) {
	d, err := NewDetector(ProviderClaude, nil)
	if err != nil {
		t.Fatalf("NewDetector() error = %v", err)
	}

	// No reason before detection
	if d.Reason() != "" {
		t.Errorf("Reason() = %q before detection, want empty", d.Reason())
	}

	// Detect rate limit
	d.Check("Error: rate limit exceeded")

	reason := d.Reason()
	if reason == "" {
		t.Error("Reason() is empty after detection")
	}
	if !strings.Contains(strings.ToLower(reason), "rate") {
		t.Errorf("Reason() = %q, expected to contain 'rate'", reason)
	}
}

func TestDetector_CommonProviders(t *testing.T) {
	for _, provider := range []Provider{ProviderGrok, ProviderCursor, ProviderOpenCode, ProviderAGY} {
		t.Run(string(provider), func(t *testing.T) {
			for _, tc := range []struct {
				text string
				want bool
			}{
				{"HTTP 429 Too Many Requests", true},
				{"Error: rate limit exceeded", true},
				{"RATE_LIMIT_EXCEEDED", true},
				{"USAGE_LIMIT_EXCEEDED", true},
				{"Usage-limit reached", true},
				{"QUOTA_EXCEEDED", true},
				{"Exceeded the project quota", true},
				{"RESOURCE_EXHAUSTED", true},
				{"Too many requests", true},
				{"Capacity remaining: 90%", false},
				{"Quota: 10000 tokens remaining", false},
				{"The quota configuration was saved", false},
				{"Processed 1429 tokens successfully", false},
				{"The request completed successfully", false},
			} {
				t.Run(tc.text, func(t *testing.T) {
					d, err := NewDetector(provider, nil)
					if err != nil {
						t.Fatal(err)
					}
					if got := d.Check(tc.text); got != tc.want {
						t.Fatalf("Check(%q) = %v, want %v", tc.text, got, tc.want)
					}
				})
			}
		})
	}
}

func TestParseRetryAfterHeaders(t *testing.T) {
	now := time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		text string
		want time.Time
	}{
		{"seconds", "Retry-After: 120", now.Add(2 * time.Minute)},
		{"zero seconds", "Retry-After: 0", now},
		{"case and whitespace", "\tretry-after:\t15 \r", now.Add(15 * time.Second)},
		{"HTTP date", "Retry-After: " + now.Add(time.Hour).Format(http.TimeFormat), now.Add(time.Hour)},
		{"expired HTTP date", "Retry-After: " + now.Add(-time.Hour).Format(http.TimeFormat), now.Add(-time.Hour)},
		{"latest complete header", "HTTP 429\r\nRetry-After: 90\r\nRetry-After: 30\r\n", now.Add(90 * time.Second)},
		{"empty", "Retry-After:", time.Time{}},
		{"negative", "Retry-After: -1", time.Time{}},
		{"signed", "Retry-After: +1", time.Time{}},
		{"fraction", "Retry-After: 1.5", time.Time{}},
		{"exponent", "Retry-After: 1e3", time.Time{}},
		{"duration overflow", "Retry-After: 9223372037", time.Time{}},
		{"integer overflow", "Retry-After: 18446744073709551616", time.Time{}},
		{"invalid date", "Retry-After: Wednesday next week", time.Time{}},
		{"unit suffix", "Retry-After: 60 seconds", time.Time{}},
		{"other header", "X-RateLimit-Reset: 1791374400", time.Time{}},
		{"arbitrary prose", "Error429: please retry after 60 seconds", time.Time{}},
		{"embedded prose", "The Retry-After: 60 field was missing", time.Time{}},
		{"quoted JSON field", `{"Retry-After":60}`, time.Time{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := parseRetryAfterHeaders(tc.text, now)
			if !got.Equal(tc.want) {
				t.Fatalf("deadline = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestDetector_RetryAfter(t *testing.T) {
	d, err := NewDetector(ProviderCodex, nil)
	if err != nil {
		t.Fatal(err)
	}
	// A header is not a rate-limit error, even when its value matches a status
	// code. Headers after a detected error must still update the deadline.
	if d.Check("Retry-After: 429") {
		t.Fatal("Retry-After header triggered rate-limit detection")
	}
	d.Reset()
	w := NewObservingWriter(d, nil)
	w.Write([]byte("HTTP 429 Too Many Requests\nRetry-Af"))
	if !d.Detected() || !d.RetryAfter().IsZero() {
		t.Fatal("partial header was interpreted before its value arrived")
	}
	before := time.Now()
	w.Write([]byte("ter: 120\r\n"))
	deadline := d.RetryAfter()
	if deadline.Before(before.Add(120*time.Second)) || deadline.After(time.Now().Add(120*time.Second)) {
		t.Fatalf("deadline = %s, want 120 seconds after the completed header", deadline)
	}
	d.Check("Retry-After: malformed")
	d.Check("Retry-After: 1")
	if !d.RetryAfter().Equal(deadline) {
		t.Fatal("invalid or earlier header shortened the server deadline")
	}
	d.Reset()
	if d.Detected() || !d.RetryAfter().IsZero() {
		t.Fatal("Reset retained detection or server deadline")
	}
	w.Write([]byte("Retry-After: 60"))
	if !d.RetryAfter().IsZero() {
		t.Fatal("unterminated header interpreted before flush")
	}
	w.Flush()
	if d.RetryAfter().IsZero() || d.Detected() {
		t.Fatal("flush did not record the standalone header correctly")
	}
}

func TestRetryDelay(t *testing.T) {
	now := time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name     string
		backoff  time.Duration
		deadline time.Time
		want     time.Duration
	}{
		{"backoff only", time.Second, time.Time{}, time.Second},
		{"no delay", 0, time.Time{}, 0},
		{"expired deadline", time.Second, now.Add(-time.Minute), time.Second},
		{"backoff is longer", time.Minute, now.Add(time.Second), time.Minute},
		{"server delay is longer", time.Second, now.Add(time.Hour), time.Hour},
		{"server delay with zero backoff", 0, now.Add(time.Minute), time.Minute},
		{"negative backoff", -time.Second, time.Time{}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := RetryDelay(tc.backoff, tc.deadline, now); got != tc.want {
				t.Fatalf("delay = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestObservingWriter(t *testing.T) {
	d, err := NewDetector(ProviderClaude, nil)
	if err != nil {
		t.Fatalf("NewDetector() error = %v", err)
	}

	var lines []string
	w := NewObservingWriter(d, func(line string) {
		lines = append(lines, line)
	})

	// Write some data with newlines
	input := "Line 1\nLine 2\nrate limit error\nLine 4\n"
	n, err := w.Write([]byte(input))
	if err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	if n != len(input) {
		t.Errorf("Write() = %d, want %d", n, len(input))
	}

	// Should have detected rate limit
	if !d.Detected() {
		t.Error("Detected() = false after rate limit in stream")
	}

	// Should have captured all lines
	if len(lines) != 4 {
		t.Errorf("callback called %d times, want 4", len(lines))
	}
}

func TestObservingWriter_PartialLines(t *testing.T) {
	d, err := NewDetector(ProviderClaude, nil)
	if err != nil {
		t.Fatalf("NewDetector() error = %v", err)
	}

	var lines []string
	w := NewObservingWriter(d, func(line string) {
		lines = append(lines, line)
	})

	// Write partial data
	w.Write([]byte("Hello "))
	w.Write([]byte("rate "))
	w.Write([]byte("limit\n"))
	w.Write([]byte("Done"))
	w.Flush()

	// Should have detected rate limit
	if !d.Detected() {
		t.Error("Detected() = false after rate limit across writes")
	}

	// Should have two lines
	if len(lines) != 2 {
		t.Errorf("callback called %d times, want 2", len(lines))
	}
}

func TestProviderFromString(t *testing.T) {
	tests := []struct {
		input string
		want  Provider
	}{
		{"claude", ProviderClaude},
		{"Claude", ProviderClaude},
		{"CLAUDE", ProviderClaude},
		{"codex", ProviderCodex},
		{"Codex", ProviderCodex},
		{"gemini", ProviderGemini},
		{"Gemini", ProviderGemini},
		{"grok", ProviderGrok},
		{"Grok", ProviderGrok},
		{"cursor", ProviderCursor},
		{"Cursor", ProviderCursor},
		{"opencode", ProviderOpenCode},
		{"OpenCode", ProviderOpenCode},
		{"agy", ProviderAGY},
		{"AGY", ProviderAGY},
		{"unknown", ProviderClaude}, // default
		{"", ProviderClaude},        // default
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := ProviderFromString(tt.input)
			if got != tt.want {
				t.Errorf("ProviderFromString(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

func TestDefaultPatterns(t *testing.T) {
	patterns := DefaultPatterns()

	// Should have patterns for all providers
	if len(patterns[ProviderClaude]) == 0 {
		t.Error("No default patterns for Claude")
	}
	if len(patterns[ProviderCodex]) == 0 {
		t.Error("No default patterns for Codex")
	}
	if len(patterns[ProviderGemini]) == 0 {
		t.Error("No default patterns for Gemini")
	}
}

func TestAGYQuotaReset(t *testing.T) {
	now := time.Date(2026, time.December, 4, 1, 2, 3, 0, time.UTC)
	const prefix = "⚠ Individual quota reached. Please upgrade your subscription to increase your limits. Resets in "
	for _, tc := range []struct {
		name string
		text string
		want time.Duration
	}{
		{"reported multi-day limit", prefix + "104h54m45s.", 104*time.Hour + 54*time.Minute + 45*time.Second},
		{"hours", prefix + "104h", 104 * time.Hour},
		{"minutes", prefix + "90m15s.", 90*time.Minute + 15*time.Second},
		{"seconds", prefix + "45s.", 45 * time.Second},
		{"colored output", "\x1b[33m⚠ Individual quota \x1b[1mreached.\x1b[0m Resets in \x1b[33m104h54m45s.\x1b[0m", 104*time.Hour + 54*time.Minute + 45*time.Second},
		{"unrelated reset", "Subscription renews in 104h54m45s. Resets in 104h54m45s.", 0},
		{"header is not account quota", "Retry-After: 104", 0},
		{"missing reset", "Individual quota reached. Please upgrade your subscription.", 0},
		{"negative", prefix + "-3h.", 0},
		{"signed", prefix + "+3h.", 0},
		{"fractional", prefix + "1.5h.", 0},
		{"overflow", prefix + "999999999999999999999h.", 0},
		{"unrecognized unit", prefix + "104days.", 0},
		{"malformed suffix", prefix + "104hours.", 0},
		{"missing unit", prefix + "104h54m45.", 0},
		{"out-of-order units", prefix + "45s104h.", 0},
		{"zero", prefix + "0s.", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, err := NewDetector(ProviderAGY, nil)
			if err != nil {
				t.Fatal(err)
			}
			d.check(tc.text, now, true)
			want := time.Time{}
			if tc.want > 0 {
				want = now.Add(tc.want)
			}
			if got := d.QuotaReset(); !got.Equal(want) {
				t.Fatalf("quota reset = %v, want %v", got, want)
			}
			if tc.want > 0 && (!d.Detected() || !d.RetryAfter().IsZero()) {
				t.Fatal("account quota must be detected without a cross-account retry delay")
			}
		})
	}
	for _, provider := range []Provider{ProviderClaude, ProviderCodex, ProviderGemini, ProviderGrok, ProviderCursor, ProviderOpenCode} {
		d, err := NewDetector(provider, nil)
		if err != nil {
			t.Fatal(err)
		}
		d.check(prefix+"104h54m45s.", now, true)
		if !d.QuotaReset().IsZero() {
			t.Fatalf("AGY banner assigned an account reset to %s", provider)
		}
	}
}

func TestAGYQuotaResetDoesNotRestartOnRedraw(t *testing.T) {
	d, err := NewDetector(ProviderAGY, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.December, 4, 1, 2, 3, 0, time.UTC)
	const banner = "Individual quota reached. Resets in 104h54m45s."
	want := now.Add(104*time.Hour + 54*time.Minute + 45*time.Second)
	d.check(banner, now, false)
	d.check(banner, now.Add(time.Minute), true)
	if !d.QuotaReset().Equal(want) {
		t.Fatalf("redraw restarted the countdown: %v, want %v", d.QuotaReset(), want)
	}
	d.check("Retry-After: 180", now, true)
	if !d.QuotaReset().Equal(want) || !d.RetryAfter().Equal(now.Add(3*time.Minute)) {
		t.Fatal("account and retry deadlines were not retained independently")
	}
	d.Reset()
	if d.Detected() || !d.QuotaReset().IsZero() || !d.RetryAfter().IsZero() {
		t.Fatal("reset retained a previous attempt's rate limit")
	}
	d.check(banner, now.Add(time.Hour), true)
	if !d.QuotaReset().Equal(want.Add(time.Hour)) {
		t.Fatal("a new attempt reused the previous reset countdown")
	}
}

func TestAGYObservingWriterDetectsFragmentedNativeWarning(t *testing.T) {
	const banner = "\x1b[33m⚠ Individual quota \x1b[1mreached.\x1b[0m Please upgrade your subscription to increase your limits. Resets in 104h54m45s."
	const duration = 104*time.Hour + 54*time.Minute + 45*time.Second
	// Every byte boundary includes splits inside ANSI escapes, UTF-8 and the
	// duration. TUI output need not end with a newline or close its PTY.
	for split := 0; split <= len(banner); split++ {
		d, err := NewDetector(ProviderAGY, nil)
		if err != nil {
			t.Fatal(err)
		}
		w := NewObservingWriter(d, nil)
		start := time.Now()
		_, _ = w.Write([]byte(banner[:split]))
		_, _ = w.Write([]byte(banner[split:]))
		end := time.Now()
		reset := d.QuotaReset()
		if !d.Detected() || reset.Before(start.Add(duration)) || reset.After(end.Add(duration)) || !d.RetryAfter().IsZero() {
			t.Fatalf("split %d lost the warning or duration: detected=%t quota=%v retry=%v", split, d.Detected(), reset, d.RetryAfter())
		}
		w.Flush()
		if !d.QuotaReset().Equal(reset) {
			t.Fatalf("split %d: EOF restarted the quota clock", split)
		}
	}
	d, err := NewDetector(ProviderAGY, nil)
	if err != nil {
		t.Fatal(err)
	}
	w := NewObservingWriter(d, nil)
	_, _ = w.Write([]byte("Individual quota reached. Resets in 104h"))
	if !d.Detected() || !d.QuotaReset().IsZero() {
		t.Fatal("incomplete duration was accepted as a reset")
	}
	_, _ = w.Write([]byte("54m45s."))
	if d.QuotaReset().IsZero() {
		t.Fatal("completed duration was not observed before newline")
	}
}
