package cmd

import (
	"bytes"
	"context"
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/coordinator"
	"github.com/spf13/cobra"
)

func TestNormalizeWeztermText(t *testing.T) {
	input := "\x1b[31mYou've hit your limit\x1b[0m\n" +
		"Conversation compacted · ctrl+o for history\n" +
		"═══════════════════════════════════════════\n"

	got := normalizeWeztermText(input)
	if strings.Contains(got, "\x1b") {
		t.Fatalf("expected ANSI escapes removed, got: %q", got)
	}
	if strings.Contains(got, "═") {
		t.Fatalf("expected box-drawing removed, got: %q", got)
	}
	if !strings.Contains(strings.ToLower(got), "you've hit your limit") {
		t.Fatalf("expected normalized text to contain rate limit message, got: %q", got)
	}
}

func TestMatchWeztermPaneOverride(t *testing.T) {
	override := regexp.MustCompile(`foo\s+bar`)
	match := matchWeztermPane("claude", "foo bar", override)
	if !match.Matched || match.Reason != "override" {
		t.Fatalf("expected override match, got: %+v", match)
	}

	noMatch := matchWeztermPane("claude", "baz", override)
	if noMatch.Matched || noMatch.Reason != "override_no_match" {
		t.Fatalf("expected override no match, got: %+v", noMatch)
	}
}

func TestMatchWeztermPaneRateLimit(t *testing.T) {
	for _, text := range []string{
		"You've hit your limit · resets 2pm",
		"  ⎿  You've hit your session limit · resets 3pm (America/New_York)",
		"You've hit your weekly limit · resets Oct 9, 3pm",
		"You're out of usage credits · resets 6pm",
	} {
		match := matchWeztermPane("claude", text, nil)
		if !match.Matched || match.Reason != "rate_limit" {
			t.Errorf("matchWeztermPane(%q) = %+v, want a rate limit match", text, match)
		}
	}
}

func TestMatchWeztermPaneToolMarker(t *testing.T) {
	match := matchWeztermPane("claude", "Claude Code session", nil)
	if !match.Matched || match.Reason != "tool_marker" {
		t.Fatalf("expected tool marker match, got: %+v", match)
	}
}

func TestRunWeztermLoginAllDryRun(t *testing.T) {
	savedLookup := weztermLookupFunc
	savedList := weztermListPanesFunc
	savedGet := weztermGetTextFunc
	savedSend := weztermSendTextFunc
	savedIsTerminal := weztermIsTerminal
	defer func() {
		weztermLookupFunc = savedLookup
		weztermListPanesFunc = savedList
		weztermGetTextFunc = savedGet
		weztermSendTextFunc = savedSend
		weztermIsTerminal = savedIsTerminal
	}()

	weztermLookupFunc = func(string) (string, error) { return "wezterm", nil }
	weztermListPanesFunc = func() ([]weztermPane, error) {
		return []weztermPane{{ID: 1, Title: "one"}, {ID: 2, Title: "two"}}, nil
	}
	weztermGetTextFunc = func(paneID int) (string, error) {
		if paneID == 1 {
			return "You've hit your limit · resets soon", nil
		}
		return "bash prompt", nil
	}
	weztermSendTextFunc = func(int, string) error { return errors.New("unexpected send") }
	weztermIsTerminal = func(int) bool { return false }

	buf := &bytes.Buffer{}
	cmd := &cobra.Command{}
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.Flags().Bool("all", false, "")
	cmd.Flags().Bool("yes", true, "")
	cmd.Flags().Bool("dry-run", true, "")
	cmd.Flags().Bool("subscription", false, "")
	cmd.Flags().String("match", "", "")

	if err := runWeztermLoginAll(cmd, []string{"claude"}); err != nil {
		t.Fatalf("runWeztermLoginAll error: %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, "pane 1") {
		t.Fatalf("expected pane 1 in output, got: %s", out)
	}
	if strings.Contains(out, "pane 2") {
		t.Fatalf("did not expect pane 2 in output, got: %s", out)
	}
	if !strings.Contains(out, "rate_limit") {
		t.Fatalf("expected reason in output, got: %s", out)
	}
}

func TestRunWeztermLoginAllNonInteractiveRequiresYes(t *testing.T) {
	savedLookup := weztermLookupFunc
	savedList := weztermListPanesFunc
	savedGet := weztermGetTextFunc
	savedSend := weztermSendTextFunc
	savedIsTerminal := weztermIsTerminal
	defer func() {
		weztermLookupFunc = savedLookup
		weztermListPanesFunc = savedList
		weztermGetTextFunc = savedGet
		weztermSendTextFunc = savedSend
		weztermIsTerminal = savedIsTerminal
	}()

	weztermLookupFunc = func(string) (string, error) { return "wezterm", nil }
	weztermListPanesFunc = func() ([]weztermPane, error) {
		return []weztermPane{{ID: 1, Title: "one"}}, nil
	}
	weztermGetTextFunc = func(int) (string, error) { return "You've hit your limit · resets 2pm", nil }
	weztermSendTextFunc = func(int, string) error { return nil }
	weztermIsTerminal = func(int) bool { return false }

	cmd := &cobra.Command{}
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.Flags().Bool("all", false, "")
	cmd.Flags().Bool("yes", false, "")
	cmd.Flags().Bool("dry-run", false, "")
	cmd.Flags().Bool("subscription", false, "")
	cmd.Flags().String("match", "", "")

	if err := runWeztermLoginAll(cmd, []string{"claude"}); err == nil {
		t.Fatal("expected error for non-interactive session without --yes or --dry-run")
	}
}

func TestRunWeztermLoginAllSendSummary(t *testing.T) {
	savedGap := weztermKeyGap
	weztermKeyGap = 0
	defer func() { weztermKeyGap = savedGap }()
	savedLookup := weztermLookupFunc
	savedList := weztermListPanesFunc
	savedGet := weztermGetTextFunc
	savedScreen, savedSend := weztermLoginScreen, weztermLoginSend
	savedIsTerminal := weztermIsTerminal
	defer func() {
		weztermLookupFunc = savedLookup
		weztermListPanesFunc = savedList
		weztermGetTextFunc = savedGet
		weztermLoginScreen, weztermLoginSend = savedScreen, savedSend
		weztermIsTerminal = savedIsTerminal
	}()

	var sentPayloads []string
	weztermLookupFunc = func(string) (string, error) { return "wezterm", nil }
	weztermListPanesFunc = func() ([]weztermPane, error) {
		return []weztermPane{{ID: 1, Title: "one"}, {ID: 2, Title: "two"}}, nil
	}
	weztermGetTextFunc = func(paneID int) (string, error) {
		return "Claude Code", nil
	}
	weztermLoginScreen = func(_ context.Context, paneID int) (string, error) {
		if paneID == 1 && len(sentPayloads) == 0 {
			// The paid usage menu appeared after discovery.
			return "  ⎿  You've hit your limit · resets 3pm\n\n   What do you want to do?\n\n   ❯ 1. Switch to usage credits\n     2. Stop and wait for limit to reset\n\n   Esc to cancel\n", nil
		}
		if paneID == 1 && len(sentPayloads) >= 4 {
			return "Select login method:\n❯ 1. Anthropic Console account · API usage billing\n  2. Claude account with subscription · Pro, Max, Team, or Enterprise", nil
		}
		return "Claude Code", nil
	}
	weztermLoginSend = func(_ context.Context, paneID int, payload string) error {
		sentPayloads = append(sentPayloads, payload)
		if paneID == 2 {
			return errors.New("send failed")
		}
		return nil
	}
	weztermIsTerminal = func(int) bool { return false }

	buf := &bytes.Buffer{}
	cmd := &cobra.Command{}
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.Flags().Bool("all", false, "")
	cmd.Flags().Bool("yes", true, "")
	cmd.Flags().Bool("dry-run", false, "")
	cmd.Flags().Bool("subscription", true, "")
	cmd.Flags().String("match", "", "")

	if err := runWeztermLoginAll(cmd, []string{"claude"}); err == nil {
		t.Fatal("partial batch failure returned success")
	}

	// Pane 1's usage-limit menu is closed with Esc (its Enter would buy extra
	// usage), the prompt line emptied, /login submitted, and the menu choice
	// sent on its own as the digit alone; pane 2 fails on its first send.
	want := []string{
		coordinator.KeyEscape, coordinator.KeyEndOfLine, coordinator.KeyKillLine, "/login\n", "2",
		coordinator.KeyEndOfLine,
	}
	if strings.Join(sentPayloads, "|") != strings.Join(want, "|") {
		t.Fatalf("sent %q, want %q", sentPayloads, want)
	}

	out := buf.String()
	if !strings.Contains(out, "Targeted 2 pane(s):") {
		t.Fatalf("expected summary output, got: %s", out)
	}
	if !strings.Contains(out, "1 succeeded") || !strings.Contains(out, "1 failed") {
		t.Fatalf("expected success/failure counts, got: %s", out)
	}
}

func TestLoginAllProtectsChangedScreens(t *testing.T) {
	const menu = "Select login method:\n  1. Claude account with subscription\n❯ 2. Anthropic Console account"
	const paid = "Claude Code\nWhat do you want to do?\n❯ 1. Switch to usage credits"
	for _, tc := range []struct {
		name         string
		screens      []string
		subscription bool
		wantKeys     []string
	}{
		{"target disappeared", []string{"bash $"}, false, nil},
		{"different tool at limit", []string{"Codex CLI\nYou've hit your limit · resets 2pm"}, false, nil},
		{"generic limit in shell log", []string{"ERROR HTTP 429 too many requests"}, false, nil},
		{"target changed between keys", []string{"Claude Code", "bash $"}, false, []string{coordinator.KeyEndOfLine}},
		{"paid menu persisted", []string{paid, paid}, true, []string{coordinator.KeyEscape}},
		{"paid menu before submit", []string{"Claude Code", "Claude Code", paid}, false, []string{coordinator.KeyEndOfLine, coordinator.KeyKillLine}},
		{"paid menu before subscription", []string{menu, paid}, true, nil},
		{"OAuth code prompt", []string{"Claude Code\nPaste code here if prompted >"}, true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			get, send, gap := weztermLoginScreen, weztermLoginSend, weztermKeyGap
			t.Cleanup(func() { weztermLoginScreen, weztermLoginSend, weztermKeyGap = get, send, gap })
			weztermKeyGap = 0
			reads := 0
			weztermLoginScreen = func(context.Context, int) (string, error) {
				if reads >= len(tc.screens) {
					t.Fatal("unexpected screen read")
				}
				reads++
				return tc.screens[reads-1], nil
			}
			var sent []string
			weztermLoginSend = func(_ context.Context, _ int, key string) error {
				sent = append(sent, key)
				return nil
			}
			err := loginWeztermTarget(context.Background(), 3, "claude", nil, false, tc.subscription)
			if err == nil || strings.Join(sent, "|") != strings.Join(tc.wantKeys, "|") {
				t.Fatalf("sent %q, err=%v; wanted %q and a refused action", sent, err, tc.wantKeys)
			}
		})
	}
}

func TestLoginAllMenuMustBeCurrentAndUnambiguous(t *testing.T) {
	const menu = "Select login method:\n❯ 1. Claude account with subscription · Pro, Max\n  2. Anthropic Console account"
	const narrow = `Select login method:

  1. Anthropic Console account · API usage
     billing

❯ 2. Claude account with subscription · Pro,
     Max, Team, or Enterprise

  3. 3rd-party platform · Amazon Bedrock,
     Microsoft Foundry, or Vertex AI

  Enter to confirm · Esc to cancel`
	if digit := subscriptionMenuDigit(narrow); digit != "2" {
		t.Errorf("wrapped native menu selected %q, want 2", digit)
	}
	for _, screen := range []string{
		menu + "\nuser@host $",
		narrow + "\nuser@host $",
		strings.Replace(narrow, "Microsoft Foundry, or Vertex AI", "user@host $", 1),
		menu + "\n3. Claude account with subscription",
		menu + "\n1. Another account",
		"Discussing Select login method:\n1. Claude account with subscription",
		"Select login method:\n1. Anthropic Console account",
	} {
		if digit := subscriptionMenuDigit(screen); digit != "" {
			t.Errorf("unexpected digit %q for %q", digit, screen)
		}
	}
}

func TestLoginAllCancelsWhileAwaitingMenu(t *testing.T) {
	get, send, gap := weztermLoginScreen, weztermLoginSend, weztermKeyGap
	t.Cleanup(func() { weztermLoginScreen, weztermLoginSend, weztermKeyGap = get, send, gap })
	weztermKeyGap = 0
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	submitted := false
	weztermLoginScreen = func(context.Context, int) (string, error) {
		if submitted {
			cancel()
		}
		return "Claude Code", nil
	}
	weztermLoginSend = func(_ context.Context, _ int, key string) error {
		if submitted {
			t.Fatalf("unexpected key after submission: %q", key)
		}
		submitted = key == "/login\n"
		return nil
	}
	if err := loginWeztermTarget(ctx, 1, "claude", nil, false, true); !errors.Is(err, context.Canceled) || !submitted {
		t.Fatalf("expected cancellation while waiting for menu: %v", err)
	}
}

func TestExtractClaudeOAuthURLsWrapped(t *testing.T) {
	raw := "Browser didn't open? Use the url below:\n" +
		"https://claude.ai/oauth/authorize?code=true&client_id=abc\n" +
		"&response_type=code&redirect_uri=https%3A%2F%2Fconsole.anthropic.com%2Foauth%2Fcode%2Fcallback\n" +
		"&scope=org%3Acreate_api_key+user%3Aprofile\n" +
		"Paste code here if prompted >"

	urls := extractClaudeOAuthURLs(raw)
	if len(urls) != 1 {
		t.Fatalf("expected 1 url, got %d", len(urls))
	}
	if strings.Contains(urls[0], "\n") || strings.Contains(urls[0], " ") {
		t.Fatalf("expected wrapped url to be reconstructed, got: %q", urls[0])
	}
	if !strings.HasPrefix(urls[0], claudeOAuthBase) {
		t.Fatalf("expected oauth base, got: %q", urls[0])
	}
}

func TestRunWeztermOAuthReport(t *testing.T) {
	savedLookup := weztermLookupFunc
	savedList := weztermListPanesFunc
	savedGet := weztermGetTextFunc
	savedNow := weztermNow
	defer func() {
		weztermLookupFunc = savedLookup
		weztermListPanesFunc = savedList
		weztermGetTextFunc = savedGet
		weztermNow = savedNow
	}()

	weztermLookupFunc = func(string) (string, error) { return "wezterm", nil }
	weztermListPanesFunc = func() ([]weztermPane, error) {
		return []weztermPane{{ID: 10, Title: "claude"}, {ID: 20, Title: "other"}}, nil
	}
	weztermGetTextFunc = func(paneID int) (string, error) {
		if paneID == 10 {
			return "Claude Code\n" + claudeOAuthBase + "?code=true&client_id=abc", nil
		}
		return "bash prompt", nil
	}
	weztermNow = func() time.Time {
		return time.Date(2026, 1, 17, 4, 0, 0, 0, time.UTC)
	}

	buf := &bytes.Buffer{}
	cmd := &cobra.Command{}
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.Flags().Bool("all", false, "")
	cmd.Flags().String("match", "", "")

	if err := runWeztermOAuthReport(cmd, []string{"claude"}); err != nil {
		t.Fatalf("runWeztermOAuthReport error: %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, "10") {
		t.Fatalf("expected pane id in output, got: %s", out)
	}
	if !strings.Contains(out, "2026-01-17T04:00:00Z") {
		t.Fatalf("expected timestamp in output, got: %s", out)
	}
	if !strings.Contains(out, claudeOAuthBase) {
		t.Fatalf("expected oauth url in output, got: %s", out)
	}
	if strings.Contains(out, "\n20\t") || strings.HasPrefix(out, "20\t") {
		t.Fatalf("did not expect pane 20 in output, got: %s", out)
	}
}

func TestWeztermOAuthReportRedactsLogs(t *testing.T) {
	savedLookup := weztermLookupFunc
	savedList := weztermListPanesFunc
	savedGet := weztermGetTextFunc
	savedNow := weztermNow
	savedWriter := weztermDebugWriter
	savedEnv := os.Getenv("CAAM_DEBUG")
	defer func() {
		weztermLookupFunc = savedLookup
		weztermListPanesFunc = savedList
		weztermGetTextFunc = savedGet
		weztermNow = savedNow
		weztermDebugWriter = savedWriter
		if savedEnv == "" {
			_ = os.Unsetenv("CAAM_DEBUG")
		} else {
			_ = os.Setenv("CAAM_DEBUG", savedEnv)
		}
	}()

	_ = os.Setenv("CAAM_DEBUG", "true")
	logBuf := &bytes.Buffer{}
	weztermDebugWriter = logBuf

	weztermLookupFunc = func(string) (string, error) { return "wezterm", nil }
	weztermListPanesFunc = func() ([]weztermPane, error) {
		return []weztermPane{{ID: 1, Title: "claude"}}, nil
	}
	weztermGetTextFunc = func(int) (string, error) {
		return claudeOAuthBase + "?code=true&client_id=abc", nil
	}
	weztermNow = func() time.Time { return time.Unix(0, 0).UTC() }

	cmd := &cobra.Command{}
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.Flags().Bool("all", true, "")
	cmd.Flags().String("match", "", "")

	if err := runWeztermOAuthReport(cmd, []string{"claude"}); err != nil {
		t.Fatalf("runWeztermOAuthReport error: %v", err)
	}

	logs := logBuf.String()
	if logs == "" {
		t.Fatal("expected debug logs to be captured")
	}
	if strings.Contains(logs, claudeOAuthBase) {
		t.Fatalf("expected logs to redact urls, got: %s", logs)
	}
}

func TestDetectRecoverStateUsesMostRecentMessage(t *testing.T) {
	tests := []struct {
		text       string
		wantState  RecoverState
		wantReason string
		wantURL    string
	}{
		{"Logged in as a@example.com\n...\nYou’ve hit your limit · resets 3pm", RecoverRateLimited, "rate_limit", ""},
		{"\x1b[31mYou've hit your limit\x1b[0m · resets 2pm\n> /login\n│ Select login method: │", RecoverAwaitingSelect, "select_method", ""},
		{"https://claude.ai/oauth/authorize?code=old\nLogin failed\nhttps://claude.ai/oauth/authorize?code=new\nPaste code here if prompted >", RecoverAwaitingURL, "oauth_url", "https://claude.ai/oauth/authorize?code=new"},
		{"Paste code here if prompted >", RecoverAwaitingURL, "paste_prompt", ""},
		{"Paste code here if prompted > CODE\nInvalid code", RecoverFailed, "login_failed", ""},
		{"Paste code here if prompted > CODE\nLogged in as b@example.com", RecoverResuming, "login_success", ""},
		{"just a shell", RecoverIdle, "", ""},
		// Claude Code 2.1 names the limit; the banner starts its line.
		{"⏺ Working on it\n  ⎿  You've hit your session limit · resets 3pm (America/New_York)\n", RecoverRateLimited, "rate_limit", ""},
		// A working session that printed a banner is not at a limit.
		{"  + You've hit your weekly limit · resets Oct 9\n✻ Thinking… (4s · esc to interrupt)\n", RecoverIdle, "", ""},
	}
	for _, tt := range tests {
		state, reason, url := detectRecoverState(tt.text)
		if state != tt.wantState || reason != tt.wantReason || url != tt.wantURL {
			t.Errorf("detectRecoverState(%q) = %v, %q, %q; want %v, %q, %q", tt.text, state, reason, url, tt.wantState, tt.wantReason, tt.wantURL)
		}
	}
}

func TestAutoRecoverClosesUsageLimitMenuBeforeLogin(t *testing.T) {
	savedList, savedGet, savedSend, savedGap := weztermListPanesFunc, weztermGetTextFunc, weztermSendTextFunc, weztermKeyGap
	defer func() {
		weztermListPanesFunc, weztermGetTextFunc, weztermSendTextFunc, weztermKeyGap = savedList, savedGet, savedSend, savedGap
	}()
	weztermKeyGap = 0

	weztermListPanesFunc = func() ([]weztermPane, error) {
		return []weztermPane{{ID: 1, Title: "claude"}, {ID: 2, Title: "claude"}}, nil
	}
	weztermGetTextFunc = func(paneID int) (string, error) {
		if paneID == 1 {
			return "  ⎿  You've hit your limit · resets 3pm (America/New_York)\n\n" +
				"   What do you want to do?\n\n   ❯ 1. Switch to usage credits\n     2. Stop and wait for limit to reset\n\n   Esc to cancel\n", nil
		}
		return "  ⎿  You've hit your limit · resets 3pm (America/New_York)\n\n❯ continue\n", nil
	}
	sent := map[int][]string{}
	weztermSendTextFunc = func(paneID int, text string) error {
		sent[paneID] = append(sent[paneID], text)
		return nil
	}

	states, err := scanRecoverStates(nil)
	if err != nil {
		t.Fatal(err)
	}
	buf := &bytes.Buffer{}
	cmd := &cobra.Command{}
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	if err := runAutoRecover(cmd, states, true, "proceed\n", nil); err != nil {
		t.Fatalf("runAutoRecover: %v\n%s", err, buf.String())
	}

	login := []string{coordinator.KeyEndOfLine, coordinator.KeyKillLine, "/login\n"}
	if got, want := sent[1], append([]string{coordinator.KeyEscape}, login...); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("pane showing the usage-limit menu got %q, want %q", got, want)
	}
	if got := sent[2]; strings.Join(got, "|") != strings.Join(login, "|") {
		t.Errorf("pane at its prompt got %q, want %q", got, login)
	}
}

func TestAutoRecoverDismissesPostLoginScreenBeforeResumePrompt(t *testing.T) {
	savedList, savedGet, savedSend, savedSettle := weztermListPanesFunc, weztermGetTextFunc, weztermSendTextFunc, recoverContinueSettle
	defer func() {
		weztermListPanesFunc, weztermGetTextFunc, weztermSendTextFunc, recoverContinueSettle = savedList, savedGet, savedSend, savedSettle
	}()
	recoverContinueSettle = 0
	savedGap := weztermKeyGap
	weztermKeyGap = 0
	defer func() { weztermKeyGap = savedGap }()

	weztermListPanesFunc = func() ([]weztermPane, error) {
		return []weztermPane{{ID: 1, Title: "claude"}, {ID: 2, Title: "claude"}}, nil
	}
	weztermGetTextFunc = func(paneID int) (string, error) {
		if paneID == 1 {
			return "Login successful. Press Enter to continue…", nil
		}
		return "Logged in as b@example.com", nil
	}
	sent := map[int][]string{}
	weztermSendTextFunc = func(paneID int, text string) error {
		sent[paneID] = append(sent[paneID], text)
		return nil
	}

	states, err := scanRecoverStates(nil)
	if err != nil {
		t.Fatal(err)
	}
	buf := &bytes.Buffer{}
	cmd := &cobra.Command{}
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	if err := runAutoRecover(cmd, states, true, "proceed\n", nil); err != nil {
		t.Fatalf("runAutoRecover: %v\n%s", err, buf.String())
	}

	// The prompt goes into an emptied prompt line.
	prompt := coordinator.PromptKeys("proceed\n")
	if got, want := sent[1], append([]string{"\n"}, prompt...); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("pane on the post-login screen got %q, want Enter then the prompt %q", got, want)
	}
	if got := sent[2]; strings.Join(got, "|") != strings.Join(prompt, "|") {
		t.Errorf("pane at its prompt got %q, want just the prompt %q", got, prompt)
	}
}
