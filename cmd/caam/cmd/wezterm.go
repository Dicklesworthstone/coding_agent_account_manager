package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/coordinator"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var weztermCmd = &cobra.Command{
	Use:   "wezterm",
	Short: "WezTerm helpers for active sessions",
	Long: `Helpers for WezTerm-muxed sessions.

These commands can broadcast actions (like /login) to panes that match
your target tool, reducing manual repetition across many sessions.`,
}

var weztermLoginAllCmd = &cobra.Command{
	Use:   "login-all <tool>",
	Short: "Send /login to all matching WezTerm panes",
	Long: `Send /login to all matching WezTerm panes for the specified tool.

By default, panes are matched by scanning recent output for a tool-specific
pattern. Use --all to broadcast to every pane.

Examples:
  caam wezterm login-all claude
  caam wezterm login-all claude --subscription
  caam wezterm login-all claude --all --yes
`,
	Args: cobra.ExactArgs(1),
	RunE: runWeztermLoginAll,
}

var weztermOAuthReportCmd = &cobra.Command{
	Use:   "oauth-urls <tool>",
	Short: "Report OAuth URLs found in WezTerm panes",
	Long: `Scan WezTerm panes for OAuth URLs and print a copy-friendly report.

The report includes pane id and scan timestamp alongside each URL.`,
	Args: cobra.ExactArgs(1),
	RunE: runWeztermOAuthReport,
}

var weztermRecoverCmd = &cobra.Command{
	Use:   "recover",
	Short: "Interactive batch recovery for rate-limited Claude sessions",
	Long: `Monitor WezTerm panes for rate limits and coordinate authentication recovery.

This command scans all WezTerm panes, detects their current state in the
authentication flow, and provides interactive controls for batch recovery.

State Machine (per pane):
  IDLE            - normal output, no action needed
  RATE_LIMITED    - rate limit detected → can inject /login
  AWAITING_SELECT - login prompt shown → can select subscription account
  AWAITING_URL    - OAuth URL detected → waiting for code
  CODE_READY      - code available → can inject code
  RESUMING        - login success → can inject resume prompt
  FAILED          - error occurred → can retry

Interactive Controls:
  r  - refresh pane states
  l  - inject /login to rate-limited panes
  s  - select subscription account on awaiting panes
  c  - inject codes to code-ready panes
  p  - inject resume prompt to resuming panes
  a  - auto-advance all panes one step
  q  - quit

Examples:
  # Interactive recovery session
  caam wezterm recover

  # One-shot status display
  caam wezterm recover --status

  # Auto-advance all panes without interaction
  caam wezterm recover --auto --yes
`,
	RunE: runWeztermRecover,
}

func init() {
	rootCmd.AddCommand(weztermCmd)
	weztermCmd.AddCommand(weztermLoginAllCmd)
	weztermCmd.AddCommand(weztermOAuthReportCmd)
	weztermCmd.AddCommand(weztermRecoverCmd)

	weztermLoginAllCmd.Flags().Bool("all", false, "broadcast to all panes (skip matching)")
	weztermLoginAllCmd.Flags().Bool("force", false, "skip confirmation prompt")
	weztermLoginAllCmd.Flags().Bool("yes", false, "skip confirmation prompt (alias for --force)")
	weztermLoginAllCmd.Flags().Bool("dry-run", false, "show target panes without sending")
	weztermLoginAllCmd.Flags().Bool("subscription", false, "select the visible Claude subscription login option")
	weztermLoginAllCmd.Flags().String("match", "", "regex pattern to match panes (overrides default)")

	weztermOAuthReportCmd.Flags().Bool("all", false, "scan all panes (skip matching)")
	weztermOAuthReportCmd.Flags().String("match", "", "regex pattern to match panes (overrides default)")

	weztermRecoverCmd.Flags().Bool("status", false, "show status and exit (no interaction)")
	weztermRecoverCmd.Flags().Bool("auto", false, "auto-advance all panes one step")
	weztermRecoverCmd.Flags().Bool("force", false, "skip confirmation for auto mode")
	weztermRecoverCmd.Flags().Bool("yes", false, "skip confirmation (alias for --force)")
	weztermRecoverCmd.Flags().Bool("watch", false, "continuously watch and refresh (with --status)")
	weztermRecoverCmd.Flags().Duration("interval", 2*time.Second, "refresh interval for watch mode")
	weztermRecoverCmd.Flags().String("resume-prompt", "proceed. Reread AGENTS.md so it's still fresh in your mind. Use ultrathink.\n", "prompt to inject after successful auth")
}

type weztermPane struct {
	ID    int
	Title string
}

type weztermTarget struct {
	Pane   weztermPane
	Reason string
}

var (
	weztermLookupFunc              = exec.LookPath
	weztermListPanesFunc           = weztermListPanes
	weztermGetTextFunc             = weztermGetText
	weztermSendTextFunc            = weztermSendText
	weztermIsTerminal              = term.IsTerminal
	weztermNow                     = time.Now
	weztermDebugWriter   io.Writer = os.Stderr
)

func runWeztermLoginAll(cmd *cobra.Command, args []string) error {
	tool := strings.ToLower(strings.TrimSpace(args[0]))
	switch tool {
	case "claude", "codex", "gemini", "opencode", "cursor":
		// ok
	default:
		return fmt.Errorf("unknown tool: %s (supported: claude, codex, gemini, opencode, cursor)", tool)
	}

	if _, err := weztermLookupFunc("wezterm"); err != nil {
		return fmt.Errorf("wezterm CLI not found in PATH; install from https://wezfurlong.org/wezterm/install/")
	}

	all, _ := cmd.Flags().GetBool("all")
	yes, _ := cmd.Flags().GetBool("yes")
	force, _ := cmd.Flags().GetBool("force")
	yes = yes || force
	dryRun, _ := cmd.Flags().GetBool("dry-run")
	subscription, _ := cmd.Flags().GetBool("subscription")
	if subscription && tool != "claude" {
		return fmt.Errorf("--subscription requires Claude")
	}
	matchOverride, _ := cmd.Flags().GetString("match")

	logger := weztermDebugLogger()

	panes, err := weztermListPanesFunc()
	if err != nil {
		return err
	}
	if len(panes) == 0 {
		return fmt.Errorf("no wezterm panes found; start wezterm first or use 'wezterm cli list-clients' to verify")
	}

	var matcher *regexp.Regexp
	if !all && matchOverride != "" {
		matcher, err = regexp.Compile(matchOverride)
		if err != nil {
			return fmt.Errorf("invalid match pattern: %w", err)
		}
	}

	var targets []weztermTarget
	for _, pane := range panes {
		if all {
			targets = append(targets, weztermTarget{Pane: pane, Reason: "all"})
			continue
		}
		text, err := weztermGetTextFunc(pane.ID)
		if err != nil {
			if logger != nil {
				logger.Warn("wezterm pane read failed", "pane_id", pane.ID, "title", pane.Title, "error", err)
			}
			continue
		}
		match := matchLoginTarget(tool, text, matcher)
		if logger != nil {
			logger.Debug("pane scan", "pane_id", pane.ID, "title", pane.Title, "matched", match.Matched, "reason", match.Reason, "tool", tool)
		}
		if match.Matched {
			targets = append(targets, weztermTarget{Pane: pane, Reason: match.Reason})
		}
	}

	if len(targets) == 0 {
		return fmt.Errorf("no panes matched (use --all to force)")
	}

	if dryRun {
		fmt.Fprintf(cmd.OutOrStdout(), "Would send /login to %d pane(s):\n", len(targets))
		for _, target := range targets {
			fmt.Fprintf(cmd.OutOrStdout(), "  pane %d %s (%s)\n", target.Pane.ID, target.Pane.Title, target.Reason)
		}
		return nil
	}

	if !yes && !dryRun {
		if !weztermIsTerminal(int(os.Stdin.Fd())) {
			return fmt.Errorf("non-interactive session: use --yes or --dry-run")
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Send /login to %d pane(s)? [y/N]: ", len(targets))
		var resp string
		fmt.Fscanln(os.Stdin, &resp)
		resp = strings.TrimSpace(strings.ToLower(resp))
		if resp != "y" && resp != "yes" {
			fmt.Fprintln(cmd.OutOrStdout(), "Cancelled")
			return nil
		}
	}

	successCount := 0
	failCount := 0
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	for _, target := range targets {
		err := loginWeztermTarget(ctx, target.Pane.ID, tool, matcher, all, subscription)
		if err != nil {
			failCount++
			fmt.Fprintf(cmd.ErrOrStderr(), "pane %d: %v\n", target.Pane.ID, err)
			continue
		}
		successCount++
	}

	if failCount > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "Targeted %d pane(s): %d succeeded, %d failed.\n", len(targets), successCount, failCount)
		if err := ctx.Err(); err != nil {
			return err
		}
		return fmt.Errorf("login failed for %d pane(s)", failCount)
	} else {
		fmt.Fprintf(cmd.OutOrStdout(), "Targeted %d pane(s): %d succeeded.\n", len(targets), successCount)
	}
	return nil
}

var (
	weztermLoginScreen = func(ctx context.Context, id int) (string, error) {
		return coordinator.NewWezTermClient().GetText(ctx, id, 0)
	}
	weztermLoginSend = func(ctx context.Context, id int, key string) error {
		return coordinator.NewWezTermClient().SendText(ctx, id, key, true)
	}
	loginOption       = regexp.MustCompile(`^(?:[❯>]\s*)?([1-9])\.\s+(.+)$`)
	subscriptionLabel = regexp.MustCompile(`(?i)^Claude account with subscription(?:$|\s*[·(])`)
	paidUsageOption   = regexp.MustCompile(`(?im)^\s*(?:[❯>]\s*)?[1-9]\.\s*(?:switch to usage credits|add funds|upgrade your plan|stop and wait for limit to reset)\b`)
)

func loginUsageMenuOpen(screen string) bool {
	return coordinator.RateLimitMenuOpen(screen) || paidUsageOption.MatchString(screen)
}

// Rate limits occur in every provider and in ordinary shell logs. Automatic
// login requires the requested tool on screen or Claude's native limit banner.
func matchLoginTarget(tool, text string, override *regexp.Regexp) matchResult {
	if override != nil {
		return matchWeztermPane(tool, text, override)
	}
	screen := cleanWeztermText(text)
	lower := strings.ToLower(screen)
	switch tool {
	case "claude":
		if matchesAny(claudeMarkers, lower) {
			return matchResult{true, "tool_marker"}
		}
		if !matchesAny(codexMarkers, lower) && !matchesAny(geminiMarkers, lower) &&
			!strings.Contains(lower, "opencode") && !strings.Contains(lower, "cursor") &&
			coordinator.Patterns.RateLimit.MatchString(screen) {
			return matchResult{true, "rate_limit"}
		}
	case "codex":
		if matchesAny(codexMarkers, lower) {
			return matchResult{true, "tool_marker"}
		}
	case "gemini":
		if matchesAny(geminiMarkers, lower) {
			return matchResult{true, "tool_marker"}
		}
	case "opencode", "cursor":
		if strings.Contains(lower, tool) {
			return matchResult{true, "tool_marker"}
		}
	}
	return matchResult{false, "no_match"}
}

// Read the visible menu from the bottom up. An old menu followed by a shell
// prompt, conversation, or another dialog cannot authorize a keystroke.
func subscriptionMenuDigit(screen string) string {
	lines := strings.Split(screen, "\n")
	digit := ""
	continuation := ""
	atFooter := true
	seen := make(map[string]bool)
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		if atFooter && (strings.EqualFold(line, "Esc to cancel") || strings.EqualFold(line, "Enter to confirm · Esc to cancel")) {
			atFooter = false
			continue
		}
		atFooter = false
		if strings.EqualFold(line, "Select login method:") {
			if continuation != "" {
				return ""
			}
			return digit
		}
		option := loginOption.FindStringSubmatch(line)
		if option == nil {
			// Keep the possible wrapped suffix bounded by the longest
			// supported label. Arbitrary terminal output cannot extend it.
			if len(line)+len(continuation) > 100 {
				return ""
			}
			continuation = strings.TrimSpace(line + " " + continuation)
			continue
		}
		label := option[2]
		if continuation != "" {
			label = strings.Join(strings.Fields(label+" "+continuation), " ")
			switch strings.ToLower(label) {
			case "claude account with subscription · pro, max, team, or enterprise",
				"anthropic console account · api usage billing",
				"3rd-party platform · amazon bedrock, microsoft foundry, or vertex ai":
			default:
				return ""
			}
			continuation = ""
		}
		if seen[option[1]] {
			return ""
		}
		seen[option[1]] = true
		if subscriptionLabel.MatchString(label) {
			if digit != "" {
				return ""
			}
			digit = option[1]
		}
	}
	return ""
}

func waitLoginScreen(ctx context.Context, interval time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(interval):
		return ctx.Err()
	}
}

func loginWeztermTarget(parent context.Context, paneID int, tool string, matcher *regexp.Regexp, all, subscription bool) error {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	read := func() (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		screen, err := weztermLoginScreen(ctx, paneID)
		return cleanWeztermText(screen), err
	}
	screen, err := read()
	if err != nil {
		return err
	}
	keys := []string{"/login\n"}
	if tool == "claude" {
		keys = coordinator.LoginKeys(screen)
		if !coordinator.RateLimitMenuOpen(screen) && paidUsageOption.MatchString(screen) {
			return errors.New("cannot identify an unobstructed Claude prompt")
		}
	}
	for i, key := range keys {
		if i > 0 {
			if err := waitLoginScreen(ctx, weztermKeyGap); err != nil {
				return err
			}
			screen, err = read()
			if err != nil {
				return err
			}
		}
		if !all && !matchLoginTarget(tool, screen, matcher).Matched {
			return errors.New("visible pane no longer matches the login target")
		}
		if loginUsageMenuOpen(screen) && key != coordinator.KeyEscape {
			return errors.New("usage-limit menu is still open")
		}
		if tool == "claude" {
			state, _ := coordinator.DetectState(screen)
			if state == coordinator.StateAwaitingMethodSelect {
				if !subscription && subscriptionMenuDigit(screen) == "" {
					return errors.New("cannot confirm the current login-method menu")
				}
				break
			}
			if state == coordinator.StateAwaitingURL {
				return errors.New("pane is already awaiting OAuth completion")
			}
		}
		if err := weztermLoginSend(ctx, paneID, key); err != nil {
			return err
		}
	}
	if !subscription {
		return nil
	}
	for {
		screen, err = read()
		if err != nil {
			return fmt.Errorf("wait for Claude subscription login menu: %w", err)
		}
		if loginUsageMenuOpen(screen) {
			return errors.New("usage-limit menu is open; cannot select a login method")
		}
		state, _ := coordinator.DetectState(screen)
		if state == coordinator.StateAwaitingMethodSelect {
			if digit := subscriptionMenuDigit(screen); digit != "" {
				return weztermLoginSend(ctx, paneID, digit)
			}
		}
		if state == coordinator.StateAwaitingURL || state == coordinator.StateFailed {
			return errors.New("pane left the login-method selection screen")
		}
		if err := waitLoginScreen(ctx, 200*time.Millisecond); err != nil {
			return fmt.Errorf("wait for Claude subscription login menu: %w", err)
		}
	}
}

func runWeztermOAuthReport(cmd *cobra.Command, args []string) error {
	tool := strings.ToLower(strings.TrimSpace(args[0]))
	if tool != "claude" {
		return fmt.Errorf("oauth url reporting currently supports only claude")
	}

	if _, err := weztermLookupFunc("wezterm"); err != nil {
		return fmt.Errorf("wezterm CLI not found in PATH; install from https://wezfurlong.org/wezterm/install/")
	}

	all, _ := cmd.Flags().GetBool("all")
	matchOverride, _ := cmd.Flags().GetString("match")

	logger := weztermDebugLogger()

	panes, err := weztermListPanesFunc()
	if err != nil {
		return err
	}
	if len(panes) == 0 {
		return fmt.Errorf("no wezterm panes found; start wezterm first or use 'wezterm cli list-clients' to verify")
	}

	var matcher *regexp.Regexp
	if !all && matchOverride != "" {
		matcher, err = regexp.Compile(matchOverride)
		if err != nil {
			return fmt.Errorf("invalid match pattern: %w", err)
		}
	}

	scannedAt := weztermNow().Format(time.RFC3339)
	type paneURL struct {
		Pane weztermPane
		URL  string
	}

	var results []paneURL

	for _, pane := range panes {
		if !all {
			text, err := weztermGetTextFunc(pane.ID)
			if err != nil {
				if logger != nil {
					logger.Warn("wezterm pane read failed", "pane_id", pane.ID, "title", pane.Title, "error", err)
				}
				continue
			}
			match := matchWeztermPane(tool, text, matcher)
			if !match.Matched {
				continue
			}
			urls := extractClaudeOAuthURLs(text)
			if len(urls) == 0 {
				continue
			}
			for _, url := range urls {
				results = append(results, paneURL{Pane: pane, URL: url})
			}
			if logger != nil {
				logger.Debug("oauth urls found", "pane_id", pane.ID, "title", pane.Title, "count", len(urls))
			}
			continue
		}

		text, err := weztermGetTextFunc(pane.ID)
		if err != nil {
			if logger != nil {
				logger.Warn("wezterm pane read failed", "pane_id", pane.ID, "title", pane.Title, "error", err)
			}
			continue
		}
		urls := extractClaudeOAuthURLs(text)
		if len(urls) == 0 {
			continue
		}
		for _, url := range urls {
			results = append(results, paneURL{Pane: pane, URL: url})
		}
		if logger != nil {
			logger.Debug("oauth urls found", "pane_id", pane.ID, "title", pane.Title, "count", len(urls))
		}
	}

	if len(results) == 0 {
		fmt.Fprintln(cmd.OutOrStdout(), "No OAuth URLs found.")
		return nil
	}

	for _, item := range results {
		title := strings.TrimSpace(item.Pane.Title)
		if title == "" {
			title = "-"
		}
		fmt.Fprintf(cmd.OutOrStdout(), "%d\t%s\t%s\t# %s\n", item.Pane.ID, scannedAt, item.URL, title)
	}

	return nil
}

type matchResult struct {
	Matched bool
	Reason  string
}

var (
	ansiEscapeRe  = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
	oscEscapeRe   = regexp.MustCompile(`\x1b\][^\a]*(\a|\x1b\\)`)
	claudeMarkers = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\bclaude\b`),
		regexp.MustCompile(`(?i)claude\s+code`),
		regexp.MustCompile(`(?i)anthropic`),
	}
	codexMarkers = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\bcodex\b`),
		regexp.MustCompile(`(?i)openai`),
	}
	geminiMarkers = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\bgemini\b`),
		regexp.MustCompile(`(?i)google\s+ai`),
	}
	rateLimitMarkers = []*regexp.Regexp{
		regexp.MustCompile(`(?i)you['’]?ve hit your (?:[\w'’-]+ ){0,4}?limit`),
		regexp.MustCompile(`(?i)you['’]?re out of usage credits`),
		regexp.MustCompile(`(?i)usage limit`),
		regexp.MustCompile(`(?i)rate limit`),
		regexp.MustCompile(`(?i)too many requests`),
		regexp.MustCompile(`(?i)resource_exhausted`),
		regexp.MustCompile(`(?i)\b429\b`),
	}
)

func matchWeztermPane(tool, text string, override *regexp.Regexp) matchResult {
	normalized := normalizeWeztermText(text)
	if override != nil {
		if override.MatchString(normalized) {
			return matchResult{Matched: true, Reason: "override"}
		}
		return matchResult{Matched: false, Reason: "override_no_match"}
	}
	if matchesAny(rateLimitMarkers, normalized) {
		return matchResult{Matched: true, Reason: "rate_limit"}
	}
	switch tool {
	case "claude":
		if matchesAny(claudeMarkers, normalized) {
			return matchResult{Matched: true, Reason: "tool_marker"}
		}
	case "codex":
		if matchesAny(codexMarkers, normalized) {
			return matchResult{Matched: true, Reason: "tool_marker"}
		}
	case "gemini":
		if matchesAny(geminiMarkers, normalized) {
			return matchResult{Matched: true, Reason: "tool_marker"}
		}
	}
	return matchResult{Matched: false, Reason: "no_match"}
}

func matchesAny(patterns []*regexp.Regexp, text string) bool {
	for _, re := range patterns {
		if re.MatchString(text) {
			return true
		}
	}
	return false
}

func normalizeWeztermText(text string) string {
	cleaned := cleanWeztermText(text)
	fields := strings.Fields(cleaned)
	return strings.Join(fields, " ")
}

func cleanWeztermText(text string) string {
	cleaned := oscEscapeRe.ReplaceAllString(text, "")
	cleaned = ansiEscapeRe.ReplaceAllString(cleaned, "")
	cleaned = stripBoxDrawing(cleaned)
	cleaned = strings.ReplaceAll(cleaned, "\u00a0", " ")
	cleaned = strings.Map(func(r rune) rune {
		if r < 32 && r != '\n' && r != '\t' {
			return -1
		}
		return r
	}, cleaned)
	return cleaned
}

func stripBoxDrawing(text string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 0x2500 && r <= 0x257F: // box drawing
			return ' '
		case r >= 0x2580 && r <= 0x259F: // block elements
			return ' '
		default:
			return r
		}
	}, text)
}

func weztermDebugLogger() *slog.Logger {
	if os.Getenv("CAAM_DEBUG") == "" {
		return nil
	}
	return slog.New(slog.NewJSONHandler(weztermDebugWriter, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

const claudeOAuthBase = "https://claude.ai/oauth/authorize"

func extractClaudeOAuthURLs(text string) []string {
	cleaned := cleanWeztermText(text)
	var urls []string
	seen := make(map[string]struct{})

	start := 0
	for {
		idx := strings.Index(cleaned[start:], claudeOAuthBase)
		if idx == -1 {
			break
		}
		idx += start
		url := readWrappedURL(cleaned[idx:])
		if url != "" {
			if _, ok := seen[url]; !ok {
				seen[url] = struct{}{}
				urls = append(urls, url)
			}
		}
		start = idx + len(claudeOAuthBase)
	}

	return urls
}

func readWrappedURL(s string) string {
	var b strings.Builder
	for _, r := range s {
		if isURLChar(r) {
			b.WriteRune(r)
			continue
		}
		if r == ' ' || r == '\n' || r == '\t' || r == '\r' {
			continue
		}
		break
	}
	return b.String()
}

func isURLChar(r rune) bool {
	if r >= 'a' && r <= 'z' {
		return true
	}
	if r >= 'A' && r <= 'Z' {
		return true
	}
	if r >= '0' && r <= '9' {
		return true
	}
	switch r {
	case '-', '.', '_', '~', ':', '/', '?', '#', '[', ']', '@',
		'!', '$', '&', '\'', '(', ')', '*', '+', ',', ';', '=', '%':
		return true
	default:
		return false
	}
}

func weztermListPanes() ([]weztermPane, error) {
	listed, err := coordinator.NewWezTermClient().ListPanes(context.Background())
	if err != nil {
		return nil, err
	}
	panes := make([]weztermPane, 0, len(listed))
	for _, pane := range listed {
		panes = append(panes, weztermPane{ID: pane.PaneID, Title: pane.Title})
	}
	return panes, nil
}

func weztermGetText(paneID int) (string, error) {
	args := []string{"cli", "get-text", "--pane-id", strconv.Itoa(paneID), "--start-line", "-200"}
	cmd := exec.Command("wezterm", args...)
	out, err := cmd.Output()
	if err == nil {
		return string(out), nil
	}
	// Fallback without --start-line for older wezterm.
	cmd = exec.Command("wezterm", "cli", "get-text", "--pane-id", strconv.Itoa(paneID))
	out, err2 := cmd.Output()
	if err2 != nil {
		return "", fmt.Errorf("wezterm get-text failed: %w", err)
	}
	return string(out), nil
}

// weztermKeyGap is the pause between keys typed one at a time.
var weztermKeyGap = coordinator.KeyGap

// sendWeztermKeys types keys into a pane one at a time (see
// coordinator.LoginKeys).
func sendWeztermKeys(paneID int, keys []string) error {
	for i, key := range keys {
		if i > 0 {
			time.Sleep(weztermKeyGap)
		}
		if err := weztermSendTextFunc(paneID, key); err != nil {
			return err
		}
	}
	return nil
}

// weztermSendText types text into a pane; a trailing newline presses Enter
// (see coordinator.TypedText).
func weztermSendText(paneID int, text string) error {
	cmd := exec.Command("wezterm", "cli", "send-text", "--pane-id", strconv.Itoa(paneID), "--no-paste", coordinator.TypedText(text))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return errors.New(msg)
		}
		return err
	}
	return nil
}

// RecoverState represents the state of a pane in the recovery flow.
type RecoverState int

const (
	RecoverIdle RecoverState = iota
	RecoverRateLimited
	RecoverAwaitingSelect
	RecoverAwaitingURL
	RecoverCodeReady
	RecoverResuming
	RecoverFailed
)

func (s RecoverState) String() string {
	switch s {
	case RecoverIdle:
		return "IDLE"
	case RecoverRateLimited:
		return "RATE_LIMITED"
	case RecoverAwaitingSelect:
		return "AWAITING_SELECT"
	case RecoverAwaitingURL:
		return "AWAITING_URL"
	case RecoverCodeReady:
		return "CODE_READY"
	case RecoverResuming:
		return "RESUMING"
	case RecoverFailed:
		return "FAILED"
	default:
		return "UNKNOWN"
	}
}

// RecoverPaneState tracks the recovery state for a single pane.
type RecoverPaneState struct {
	Pane        weztermPane
	State       RecoverState
	MatchReason string
	OAuthURL    string
	Code        string
	Error       string
	LastAction  time.Time
	Cooldown    time.Duration
	// ContinueSent records a successful Enter on the current post-login screen.
	ContinueSent  bool
	matchedClaude bool
}

var (
	recoverScreenTimeout = 10 * time.Second
	recoverScreenPoll    = 100 * time.Millisecond
)

func readRecoverScreen(ctx context.Context, paneID int) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	screen, err := weztermLoginScreen(ctx, paneID)
	if err != nil {
		return "", err
	}
	return screen, ctx.Err()
}

func recoverPromptMatches(s *RecoverPaneState, screen string) bool {
	return matchLoginTarget("claude", screen, nil).Matched ||
		(s.matchedClaude && coordinator.EmptyClaudePromptWithFooter(screen))
}

// sendResumePrompt rechecks the current input surface before each write. A
// successful login in scrollback or a timed delay cannot authorize keystrokes.
func sendResumePrompt(parent context.Context, s *RecoverPaneState, prompt string) error {
	ctx, cancel := context.WithTimeout(parent, recoverScreenTimeout)
	defer cancel()
	for {
		screen, err := readRecoverScreen(ctx, s.Pane.ID)
		if err != nil {
			return err
		}
		switch coordinator.InspectResumeScreen(screen) {
		case coordinator.ResumeScreenReady:
			if !recoverPromptMatches(s, screen) {
				return errors.New("current pane no longer matches Claude; resume manually")
			}
			if !strings.HasSuffix(prompt, "\n") && !strings.HasSuffix(prompt, "\r") {
				prompt += "\n"
			}
			return weztermLoginSend(ctx, s.Pane.ID, prompt)
		case coordinator.ResumeScreenContinue:
			if !matchLoginTarget("claude", screen, nil).Matched {
				return errors.New("current pane no longer matches Claude; resume manually")
			}
			if !s.ContinueSent {
				if err := weztermLoginSend(ctx, s.Pane.ID, "\n"); err != nil {
					return err
				}
				s.ContinueSent = true
			}
		case coordinator.ResumeScreenChanged:
			return errors.New("native input changed or contains a draft; resume manually")
		}
		if err := waitLoginScreen(ctx, recoverScreenPoll); err != nil {
			return fmt.Errorf("wait for empty native prompt: %w", err)
		}
	}
}

// recoverUsageMenuOpen requires the current menu at the terminal tail. A
// historical usage banner or menu followed by a shell cannot authorize Escape.
func recoverUsageMenuOpen(screen string) bool {
	lines := strings.Split(cleanWeztermText(screen), "\n")
	var tail []string
	for _, line := range lines {
		if line = strings.TrimSpace(line); line != "" {
			tail = append(tail, line)
		}
	}
	if len(tail) == 0 || !strings.EqualFold(tail[len(tail)-1], "Esc to cancel") {
		return false
	}
	stop := false
	continuation := ""
	for i := len(tail) - 2; i >= 0; i-- {
		if tail[i] == "What do you want to do?" {
			return stop && continuation == ""
		}
		option := loginOption.FindStringSubmatch(tail[i])
		if option == nil {
			if len(tail[i])+len(continuation) > 100 {
				return false
			}
			continuation = strings.TrimSpace(tail[i] + " " + continuation)
			continue
		}
		label := strings.TrimSpace(option[2] + " " + continuation)
		continuation = ""
		switch label {
		case "Stop", "Stop and wait for limit to reset":
			stop = true
		case "Switch to usage credits", "Add funds to continue with usage credits", "Upgrade your plan":
		default:
			if !strings.HasPrefix(label, "Wait here, then continue automatically at ") {
				return false
			}
		}
	}
	return false
}

func sendRecoverLogin(parent context.Context, s *RecoverPaneState) error {
	ctx, cancel := context.WithTimeout(parent, recoverScreenTimeout)
	defer cancel()
	escaped := false
	for {
		screen, err := readRecoverScreen(ctx, s.Pane.ID)
		if err != nil {
			return err
		}
		state, _, _ := detectRecoverState(screen)
		if escaped && strings.TrimSpace(coordinator.StripANSI(screen)) == "" {
			if err := waitLoginScreen(ctx, recoverScreenPoll); err != nil {
				return fmt.Errorf("wait for empty native prompt: %w", err)
			}
			continue
		}
		menuOpen := recoverUsageMenuOpen(screen)
		if !recoverPromptMatches(s, screen) || (!menuOpen && state != RecoverRateLimited && !(escaped && state == RecoverIdle)) {
			return errors.New("pane no longer shows the Claude rate-limit screen")
		}
		if menuOpen {
			if !escaped {
				if err := weztermLoginSend(ctx, s.Pane.ID, coordinator.KeyEscape); err != nil {
					return err
				}
				escaped = true
			}
		} else {
			switch coordinator.InspectResumeScreen(screen) {
			case coordinator.ResumeScreenReady:
				return weztermLoginSend(ctx, s.Pane.ID, "/login\n")
			case coordinator.ResumeScreenChanged, coordinator.ResumeScreenContinue:
				return errors.New("native input changed or contains a draft; start login manually")
			}
		}
		if err := waitLoginScreen(ctx, recoverScreenPoll); err != nil {
			return fmt.Errorf("wait for empty native prompt: %w", err)
		}
	}
}

func sendRecoverSelection(parent context.Context, s *RecoverPaneState) error {
	ctx, cancel := context.WithTimeout(parent, recoverScreenTimeout)
	defer cancel()
	screen, err := readRecoverScreen(ctx, s.Pane.ID)
	if err != nil {
		return err
	}
	if !matchLoginTarget("claude", screen, nil).Matched {
		return errors.New("current pane no longer matches Claude")
	}
	digit := subscriptionMenuDigit(cleanWeztermText(screen))
	if digit == "" {
		return errors.New("cannot confirm the current Claude subscription menu")
	}
	return weztermLoginSend(ctx, s.Pane.ID, digit)
}

// IsOnCooldown returns true if the pane is still on cooldown from last action.
func (r *RecoverPaneState) IsOnCooldown() bool {
	if r.Cooldown == 0 {
		return false
	}
	return time.Since(r.LastAction) < r.Cooldown
}

// detectRecoverState analyzes pane output and returns the recovery state,
// the reason, and the OAuth URL when one is shown. It shares the distributed
// coordinator's detection, where the most recent message in the scrollback
// decides.
func detectRecoverState(text string) (RecoverState, string, string) {
	// Line breaks matter: banners are matched at the start of a line, and only
	// the bottom of the screen tells whether a session is working.
	state, meta := coordinator.DetectState(cleanWeztermText(text))
	switch state {
	case coordinator.StateResuming:
		return RecoverResuming, "login_success", ""
	case coordinator.StateFailed:
		return RecoverFailed, "login_failed", ""
	case coordinator.StateAwaitingURL:
		if url := meta["oauth_url"]; url != "" {
			return RecoverAwaitingURL, "oauth_url", url
		}
		return RecoverAwaitingURL, "paste_prompt", ""
	case coordinator.StateAwaitingMethodSelect:
		return RecoverAwaitingSelect, "select_method", ""
	case coordinator.StateRateLimited:
		return RecoverRateLimited, "rate_limit", ""
	default:
		return RecoverIdle, "", ""
	}
}

func runWeztermRecover(cmd *cobra.Command, args []string) error {
	if _, err := weztermLookupFunc("wezterm"); err != nil {
		return fmt.Errorf("wezterm CLI not found in PATH; install from https://wezfurlong.org/wezterm/install/")
	}

	statusOnly, _ := cmd.Flags().GetBool("status")
	autoMode, _ := cmd.Flags().GetBool("auto")
	yes, _ := cmd.Flags().GetBool("yes")
	forceFlag, _ := cmd.Flags().GetBool("force")
	yes = yes || forceFlag
	watchMode, _ := cmd.Flags().GetBool("watch")
	interval, _ := cmd.Flags().GetDuration("interval")
	resumePrompt, _ := cmd.Flags().GetString("resume-prompt")

	logger := weztermDebugLogger()

	// Scan panes and detect states
	states, err := scanRecoverStates(logger)
	if err != nil {
		return err
	}

	if len(states) == 0 {
		fmt.Fprintln(cmd.OutOrStdout(), "No WezTerm panes found.")
		return nil
	}

	// Status-only mode
	if statusOnly {
		if watchMode {
			return runWatchMode(cmd, interval, logger)
		}
		printRecoverTable(cmd.OutOrStdout(), states)
		return nil
	}

	// Auto mode - advance all panes one step
	if autoMode {
		return runAutoRecover(cmd, states, yes, resumePrompt, logger)
	}

	// Interactive mode
	return runInteractiveRecover(cmd, states, resumePrompt, logger)
}

func scanRecoverStates(logger *slog.Logger) ([]*RecoverPaneState, error) {
	panes, err := weztermListPanesFunc()
	if err != nil {
		return nil, fmt.Errorf("list panes: %w", err)
	}

	var states []*RecoverPaneState
	for _, pane := range panes {
		text, err := weztermGetTextFunc(pane.ID)
		if err != nil {
			if logger != nil {
				logger.Warn("pane read failed", "pane_id", pane.ID, "error", err)
			}
			states = append(states, &RecoverPaneState{
				Pane:  pane,
				State: RecoverFailed,
				Error: err.Error(),
			})
			continue
		}

		state, reason, url := detectRecoverState(text)

		// Also check for tool markers to confirm it's a Claude session
		match := matchLoginTarget("claude", text, nil)
		if !match.Matched {
			// Generic success, error, or rate-limit text does not identify a
			// native Claude pane, regardless of its detected state.
			continue
		}

		ps := &RecoverPaneState{
			Pane:          pane,
			State:         state,
			MatchReason:   reason,
			OAuthURL:      url,
			matchedClaude: true,
		}
		if match.Matched && ps.MatchReason == "" {
			ps.MatchReason = match.Reason
		}

		states = append(states, ps)
	}

	return states, nil
}

func printRecoverTable(w io.Writer, states []*RecoverPaneState) {
	fmt.Fprintf(w, "\n%-6s  %-20s  %-16s  %-15s  %s\n",
		"PANE", "TITLE", "STATE", "REASON", "URL/ERROR")
	fmt.Fprintf(w, "%s\n", strings.Repeat("-", 100))

	for _, s := range states {
		title := s.Pane.Title
		if len(title) > 20 {
			title = title[:17] + "..."
		}
		if title == "" {
			title = "-"
		}

		extra := ""
		if s.OAuthURL != "" {
			if len(s.OAuthURL) > 40 {
				extra = s.OAuthURL[:37] + "..."
			} else {
				extra = s.OAuthURL
			}
		} else if s.Error != "" {
			extra = "ERR: " + s.Error
		}

		fmt.Fprintf(w, "%-6d  %-20s  %-16s  %-15s  %s\n",
			s.Pane.ID, title, s.State.String(), s.MatchReason, extra)
	}
	fmt.Fprintln(w)
}

func printRecoverSummary(w io.Writer, states []*RecoverPaneState) {
	counts := make(map[RecoverState]int)
	for _, s := range states {
		counts[s.State]++
	}

	fmt.Fprintf(w, "Summary: %d panes (", len(states))
	parts := []string{}
	if n := counts[RecoverRateLimited]; n > 0 {
		parts = append(parts, fmt.Sprintf("%d rate-limited", n))
	}
	if n := counts[RecoverAwaitingSelect]; n > 0 {
		parts = append(parts, fmt.Sprintf("%d awaiting-select", n))
	}
	if n := counts[RecoverAwaitingURL]; n > 0 {
		parts = append(parts, fmt.Sprintf("%d awaiting-url", n))
	}
	if n := counts[RecoverResuming]; n > 0 {
		parts = append(parts, fmt.Sprintf("%d resuming", n))
	}
	if n := counts[RecoverFailed]; n > 0 {
		parts = append(parts, fmt.Sprintf("%d failed", n))
	}
	if n := counts[RecoverIdle]; n > 0 {
		parts = append(parts, fmt.Sprintf("%d idle", n))
	}
	if len(parts) == 0 {
		parts = append(parts, "all idle")
	}
	fmt.Fprintf(w, "%s)\n", strings.Join(parts, ", "))
}

func runWatchMode(cmd *cobra.Command, interval time.Duration, logger *slog.Logger) error {
	fmt.Fprintf(cmd.OutOrStdout(), "Watching panes (refresh every %v, Ctrl+C to stop)...\n", interval)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		// Clear screen and move cursor to top
		fmt.Fprint(cmd.OutOrStdout(), "\033[2J\033[H")
		fmt.Fprintf(cmd.OutOrStdout(), "WezTerm Recovery Status [%s]\n", time.Now().Format("15:04:05"))

		states, err := scanRecoverStates(logger)
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: %v\n", err)
		} else {
			printRecoverTable(cmd.OutOrStdout(), states)
			printRecoverSummary(cmd.OutOrStdout(), states)
		}

		fmt.Fprintln(cmd.OutOrStdout(), "\nPress Ctrl+C to stop watching.")

		select {
		case <-ticker.C:
			continue
		case <-cmd.Context().Done():
			return nil
		}
	}
}

func runAutoRecover(cmd *cobra.Command, states []*RecoverPaneState, yes bool, resumePrompt string, logger *slog.Logger) error {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	// Count actionable panes
	var actionable []*RecoverPaneState
	for _, s := range states {
		switch s.State {
		case RecoverRateLimited, RecoverAwaitingSelect, RecoverResuming:
			actionable = append(actionable, s)
		}
	}

	if len(actionable) == 0 {
		printRecoverTable(cmd.OutOrStdout(), states)
		fmt.Fprintln(cmd.OutOrStdout(), "No panes need action.")
		return nil
	}

	printRecoverTable(cmd.OutOrStdout(), states)
	fmt.Fprintf(cmd.OutOrStdout(), "Will auto-advance %d pane(s):\n", len(actionable))
	for _, s := range actionable {
		action := ""
		switch s.State {
		case RecoverRateLimited:
			action = "inject /login"
		case RecoverAwaitingSelect:
			action = "select subscription account"
		case RecoverResuming:
			action = "inject resume prompt"
		}
		fmt.Fprintf(cmd.OutOrStdout(), "  pane %d: %s -> %s\n", s.Pane.ID, s.State, action)
	}

	if !yes {
		if !weztermIsTerminal(int(os.Stdin.Fd())) {
			return fmt.Errorf("non-interactive: use --yes to confirm")
		}
		fmt.Fprint(cmd.OutOrStdout(), "\nProceed? [y/N]: ")
		var resp string
		fmt.Fscanln(os.Stdin, &resp)
		if strings.ToLower(strings.TrimSpace(resp)) != "y" {
			fmt.Fprintln(cmd.OutOrStdout(), "Cancelled.")
			return nil
		}
	}

	// Execute actions
	success, fail := 0, 0
	for _, s := range actionable {
		var err error
		switch s.State {
		case RecoverRateLimited:
			err = sendRecoverLogin(ctx, s)
			if err == nil && logger != nil {
				logger.Debug("injected /login", "pane_id", s.Pane.ID)
			}
		case RecoverAwaitingSelect:
			err = sendRecoverSelection(ctx, s)
			if err == nil && logger != nil {
				logger.Debug("injected subscription select", "pane_id", s.Pane.ID)
			}
		case RecoverResuming:
			err = sendResumePrompt(ctx, s, resumePrompt)
			if err == nil && logger != nil {
				logger.Debug("injected resume prompt", "pane_id", s.Pane.ID)
			}
		}
		if err != nil {
			fail++
			fmt.Fprintf(cmd.ErrOrStderr(), "  pane %d: FAILED - %v\n", s.Pane.ID, err)
		} else {
			success++
			fmt.Fprintf(cmd.OutOrStdout(), "  pane %d: OK\n", s.Pane.ID)
		}
	}

	fmt.Fprintf(cmd.OutOrStdout(), "\nDone: %d succeeded, %d failed.\n", success, fail)
	if err := ctx.Err(); err != nil {
		return err
	}
	if fail > 0 {
		return fmt.Errorf("recovery failed for %d pane(s)", fail)
	}
	return nil
}

func runInteractiveRecover(cmd *cobra.Command, states []*RecoverPaneState, resumePrompt string, logger *slog.Logger) error {
	if !weztermIsTerminal(int(os.Stdin.Fd())) {
		return fmt.Errorf("interactive mode requires a terminal (use --status or --auto)")
	}

	fmt.Fprintln(cmd.OutOrStdout(), "WezTerm Recovery - Interactive Mode")
	fmt.Fprintln(cmd.OutOrStdout(), "Commands: (r)efresh (l)ogin (s)elect (p)rompt (a)uto (q)uit")
	fmt.Fprintln(cmd.OutOrStdout())

	printRecoverTable(cmd.OutOrStdout(), states)
	printRecoverSummary(cmd.OutOrStdout(), states)

	// Set terminal to raw mode for single-char input
	oldState, err := term.MakeRaw(int(os.Stdin.Fd()))
	if err != nil {
		return fmt.Errorf("failed to set raw mode: %w", err)
	}
	defer term.Restore(int(os.Stdin.Fd()), oldState)

	buf := make([]byte, 1)
	for {
		fmt.Fprint(cmd.OutOrStdout(), "\r> ")
		_, err := os.Stdin.Read(buf)
		if err != nil {
			break
		}

		// Restore terminal for output
		term.Restore(int(os.Stdin.Fd()), oldState)

		switch buf[0] {
		case 'q', 'Q', 3: // q or Ctrl+C
			fmt.Fprintln(cmd.OutOrStdout(), "\nExiting.")
			return nil

		case 'r', 'R':
			fmt.Fprintln(cmd.OutOrStdout(), "\nRefreshing...")
			states, err = scanRecoverStates(logger)
			if err != nil {
				fmt.Fprintf(cmd.ErrOrStderr(), "Error: %v\n", err)
			} else {
				printRecoverTable(cmd.OutOrStdout(), states)
				printRecoverSummary(cmd.OutOrStdout(), states)
			}

		case 'l', 'L':
			fmt.Fprintln(cmd.OutOrStdout(), "\nInjecting /login to rate-limited panes...")
			injectToState(cmd, states, RecoverRateLimited, "", logger)

		case 's', 'S':
			fmt.Fprintln(cmd.OutOrStdout(), "\nSelecting subscription on awaiting panes...")
			time.Sleep(200 * time.Millisecond)
			injectToState(cmd, states, RecoverAwaitingSelect, "1", logger)

		case 'p', 'P':
			fmt.Fprintln(cmd.OutOrStdout(), "\nInjecting resume prompt to resuming panes...")
			time.Sleep(500 * time.Millisecond)
			injectToState(cmd, states, RecoverResuming, resumePrompt, logger)

		case 'a', 'A':
			fmt.Fprintln(cmd.OutOrStdout(), "\nAuto-advancing all panes...")
			runAutoRecover(cmd, states, true, resumePrompt, logger)
			// Refresh after auto
			states, _ = scanRecoverStates(logger)
			printRecoverTable(cmd.OutOrStdout(), states)
			printRecoverSummary(cmd.OutOrStdout(), states)

		default:
			fmt.Fprintf(cmd.OutOrStdout(), "\nUnknown command: %c\n", buf[0])
			fmt.Fprintln(cmd.OutOrStdout(), "Commands: (r)efresh (l)ogin (s)elect (p)rompt (a)uto (q)uit")
		}

		// Re-enable raw mode for next input
		oldState, _ = term.MakeRaw(int(os.Stdin.Fd()))
	}

	return nil
}

func injectToState(cmd *cobra.Command, states []*RecoverPaneState, targetState RecoverState, text string, logger *slog.Logger) {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	count := 0
	for _, s := range states {
		if s.State != targetState {
			continue
		}
		send := func() error { return weztermSendTextFunc(s.Pane.ID, text) }
		switch targetState {
		case RecoverRateLimited:
			send = func() error { return sendRecoverLogin(ctx, s) }
		case RecoverAwaitingSelect:
			send = func() error { return sendRecoverSelection(ctx, s) }
		case RecoverResuming:
			send = func() error { return sendResumePrompt(ctx, s, text) }
		}
		if err := send(); err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "  pane %d: FAILED - %v\n", s.Pane.ID, err)
		} else {
			fmt.Fprintf(cmd.OutOrStdout(), "  pane %d: OK\n", s.Pane.ID)
			count++
		}
	}
	if count == 0 {
		fmt.Fprintln(cmd.OutOrStdout(), "  (no panes in target state)")
	}
}
