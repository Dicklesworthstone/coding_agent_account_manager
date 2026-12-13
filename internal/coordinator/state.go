package coordinator

import (
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
	"github.com/charmbracelet/x/ansi"
)

// PaneState represents the authentication state of a monitored pane.
type PaneState int

const (
	// StateIdle - pane is running normally, no rate limit detected.
	StateIdle PaneState = iota
	// StateRateLimited - rate limit message detected, awaiting /login.
	StateRateLimited
	// StateAwaitingMethodSelect - /login was sent, waiting for method selection prompt.
	StateAwaitingMethodSelect
	// StateAwaitingURL - method selected, waiting for OAuth URL to appear.
	StateAwaitingURL
	// StateAuthPending - URL extracted, waiting for auth completion from local agent.
	StateAuthPending
	// StateCodeReceived - code received from local agent, waiting to inject.
	StateCodeReceived
	// StateAwaitingConfirm - code injected, waiting for login confirmation.
	StateAwaitingConfirm
	// StateResuming - auth complete, injecting resume prompt.
	StateResuming
	// StateFailed - auth failed, manual intervention needed.
	StateFailed
	// StatePreparingLogin - waiting for a current empty native input before /login.
	StatePreparingLogin
)

func (s PaneState) String() string {
	switch s {
	case StateIdle:
		return "IDLE"
	case StateRateLimited:
		return "RATE_LIMITED"
	case StateAwaitingMethodSelect:
		return "AWAITING_METHOD_SELECT"
	case StateAwaitingURL:
		return "AWAITING_URL"
	case StateAuthPending:
		return "AUTH_PENDING"
	case StateCodeReceived:
		return "CODE_RECEIVED"
	case StateAwaitingConfirm:
		return "AWAITING_CONFIRM"
	case StateResuming:
		return "RESUMING"
	case StateFailed:
		return "FAILED"
	case StatePreparingLogin:
		return "PREPARING_LOGIN"
	default:
		return "UNKNOWN"
	}
}

// PaneTracker tracks the state of a single pane.
type PaneTracker struct {
	PaneID        int
	State         PaneState
	LastCheck     time.Time
	StateEntered  time.Time
	OAuthURL      string
	RequestID     string // ID for auth request
	ReceivedCode  string // Code received from local agent
	CodeSubmitted bool   // native code write succeeded for ReceivedCode this cycle
	UsedAccount   string // Account used for auth
	ErrorMessage  string
	RetryCount    int
	ContinueSent  bool // Enter sent to dismiss the post-login screen this cycle
	SelectSends   int  // login-method selections sent this cycle
	LoginRetry    bool // this preparation follows a failed login
	LoginEscaped  bool // a positively identified login/limit menu was dismissed
	GaveUp        bool // retries spent this rate-limit episode; left to a human (survives Reset)
	// LimitedAccount and LimitReset describe this episode's limit: the
	// account Claude Code was signed in with and the banner's reset. They
	// survive Reset, so retried logins still report them.
	LimitedAccount        string
	LimitReset            string
	LimitedAccountID      string
	LimitedOrganizationID string
	// HoldUntil is when the agent will have an account again after it
	// declined because all were at their limit; no login is started in the
	// pane before then. It survives Reset.
	HoldUntil  time.Time
	LastOutput string               // Cached output for duplicate detection
	Cooldowns  map[string]time.Time // action -> cooldown expiry
	mu         sync.RWMutex
}

// NewPaneTracker creates a tracker for a pane.
func NewPaneTracker(paneID int) *PaneTracker {
	now := time.Now()
	return &PaneTracker{
		PaneID:       paneID,
		State:        StateIdle,
		LastCheck:    now,
		StateEntered: now,
		Cooldowns:    make(map[string]time.Time),
	}
}

// SetState transitions to a new state.
func (t *PaneTracker) SetState(state PaneState) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.State = state
	t.StateEntered = time.Now()
}

// GetState returns the current state.
func (t *PaneTracker) GetState() PaneState {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.State
}

// TimeSinceStateChange returns duration since last state change.
func (t *PaneTracker) TimeSinceStateChange() time.Duration {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return time.Since(t.StateEntered)
}

// Reset returns tracker to idle state.
func (t *PaneTracker) Reset() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.State = StateIdle
	t.StateEntered = time.Now()
	t.OAuthURL = ""
	t.RequestID = ""
	t.ReceivedCode = ""
	t.CodeSubmitted = false
	t.UsedAccount = ""
	t.ErrorMessage = ""
	t.ContinueSent = false
	t.SelectSends = 0
	t.LoginRetry = false
	t.LoginEscaped = false
	t.Cooldowns = make(map[string]time.Time)
}

func (t *PaneTracker) prepareLogin(retry bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.State = StatePreparingLogin
	t.StateEntered = time.Now()
	t.LoginRetry = retry
	t.LoginEscaped = false
}

func (t *PaneTracker) loginPreparation() (retry, escaped bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.LoginRetry, t.LoginEscaped
}

func (t *PaneTracker) markLoginEscaped() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.LoginEscaped = true
}

// CountSelectSend records a login-method selection and returns how many were
// sent this cycle, including this one.
func (t *PaneTracker) CountSelectSend() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.SelectSends++
	return t.SelectSends
}

// SetLimit records the account that hit the limit and when it resets.
func (t *PaneTracker) SetLimit(account, reset string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.LimitedAccount = account
	t.LimitReset = reset
	t.LimitedAccountID = ""
	t.LimitedOrganizationID = ""
}

// SetIdentityLimit captures a verified Claude identity supplied by the pane
// resolver. The caller must establish that the identity belongs to the grant
// used by this running pane, not merely to a current credential file.
func (t *PaneTracker) SetIdentityLimit(account *identity.Identity, reset string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.LimitedAccount, t.LimitedAccountID, t.LimitedOrganizationID = "", "", ""
	t.LimitReset = reset
	if account != nil && account.Provider == "claude" && account.Verified &&
		strings.TrimSpace(account.AccountID) != "" && strings.TrimSpace(account.OrganizationID) != "" {
		t.LimitedAccount = account.Email
		t.LimitedAccountID = account.AccountID
		t.LimitedOrganizationID = account.OrganizationID
	}
}

func (t *PaneTracker) GetLimitIdentity() (accountID, organizationID string) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.LimitedAccountID, t.LimitedOrganizationID
}

// GetLimit returns the account that hit the limit and when it resets.
func (t *PaneTracker) GetLimit() (account, reset string) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.LimitedAccount, t.LimitReset
}

// SetHoldUntil keeps logins out of the pane until t.
func (t *PaneTracker) SetHoldUntil(until time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.HoldUntil = until
}

// GetHoldUntil returns when logins may start in the pane again.
func (t *PaneTracker) GetHoldUntil() time.Time {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.HoldUntil
}

// SetGaveUp records whether the pane was left for manual recovery.
func (t *PaneTracker) SetGaveUp(gaveUp bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.GaveUp = gaveUp
}

// HasGivenUp reports whether the pane was left for manual recovery.
func (t *PaneTracker) HasGivenUp() bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.GaveUp
}

// GetSelectSends returns the login-method selections sent this cycle.
func (t *PaneTracker) GetSelectSends() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.SelectSends
}

// MarkContinueSent records that the post-login screen was dismissed and
// reports whether it already had been this cycle.
func (t *PaneTracker) MarkContinueSent() (alreadySent bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	alreadySent = t.ContinueSent
	t.ContinueSent = true
	return alreadySent
}

// HasSentContinue reports whether Enter successfully dismissed the post-login
// screen this cycle. A failed send must remain retryable.
func (t *PaneTracker) HasSentContinue() bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.ContinueSent
}

// Thread-safe accessors for tracker fields

// GetOAuthURL returns the OAuth URL.
func (t *PaneTracker) GetOAuthURL() string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.OAuthURL
}

// SetOAuthURL sets the OAuth URL.
func (t *PaneTracker) SetOAuthURL(url string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.OAuthURL = url
}

// GetRequestID returns the request ID.
func (t *PaneTracker) GetRequestID() string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.RequestID
}

// SetRequestID sets the request ID.
func (t *PaneTracker) SetRequestID(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.RequestID = id
}

// GetReceivedCode returns the received code.
func (t *PaneTracker) GetReceivedCode() string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.ReceivedCode
}

// SetReceivedCode sets the received code.
func (t *PaneTracker) SetReceivedCode(code string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ReceivedCode = code
	t.CodeSubmitted = false
}

func (t *PaneTracker) markCodeSubmitted(code string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.CodeSubmitted = t.ReceivedCode == code
}

func (t *PaneTracker) submittedCode() string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.CodeSubmitted {
		return t.ReceivedCode
	}
	return ""
}

// GetUsedAccount returns the used account.
func (t *PaneTracker) GetUsedAccount() string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.UsedAccount
}

// SetUsedAccount sets the used account.
func (t *PaneTracker) SetUsedAccount(account string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.UsedAccount = account
}

// GetErrorMessage returns the error message.
func (t *PaneTracker) GetErrorMessage() string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.ErrorMessage
}

// SetErrorMessage sets the error message.
func (t *PaneTracker) SetErrorMessage(msg string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ErrorMessage = msg
}

// GetRetryCount returns how many login retries this episode has used.
func (t *PaneTracker) GetRetryCount() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.RetryCount
}

// SetRetryCount sets the login retry count. Reset leaves it unchanged so the
// budget spans the whole rate-limit episode.
func (t *PaneTracker) SetRetryCount(n int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.RetryCount = n
}

// SetAuthResponse sets the received code and account atomically.
func (t *PaneTracker) SetAuthResponse(code, account string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ReceivedCode = code
	t.CodeSubmitted = false
	t.UsedAccount = account
}

// SetCooldown sets a cooldown for an action.
func (t *PaneTracker) SetCooldown(action string, duration time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.Cooldowns[action] = time.Now().Add(duration)
}

// IsOnCooldown returns true if an action is on cooldown.
func (t *PaneTracker) IsOnCooldown(action string) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	expiry, ok := t.Cooldowns[action]
	if !ok {
		return false
	}
	return time.Now().Before(expiry)
}

// CooldownRemaining returns the remaining cooldown time for an action.
func (t *PaneTracker) CooldownRemaining(action string) time.Duration {
	t.mu.RLock()
	defer t.mu.RUnlock()
	expiry, ok := t.Cooldowns[action]
	if !ok {
		return 0
	}
	remaining := time.Until(expiry)
	if remaining < 0 {
		return 0
	}
	return remaining
}

// ClearCooldown removes a cooldown for an action.
func (t *PaneTracker) ClearCooldown(action string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.Cooldowns, action)
}

// ClearAllCooldowns removes all cooldowns.
func (t *PaneTracker) ClearAllCooldowns() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.Cooldowns = make(map[string]time.Time)
}

// Patterns for detecting Claude Code states.
var Patterns = struct {
	RateLimit        *regexp.Regexp
	SelectMethod     *regexp.Regexp
	OAuthURL         *regexp.Regexp
	PastePrompt      *regexp.Regexp
	LoginSuccess     *regexp.Regexp
	LoginFailed      *regexp.Regexp
	OptionOne        *regexp.Regexp
	UsageLimitReset  *regexp.Regexp
	LimitReset       *regexp.Regexp
	CompactingBanner *regexp.Regexp
	PressEnter       *regexp.Regexp
	RateLimitMenu    *regexp.Regexp
	Busy             *regexp.Regexp
}{
	// Claude Code's working spinner: "✻ Thinking… (12s · ↑ 1.2k tokens ·
	// esc to interrupt)". A session showing it is not stopped at a limit.
	Busy: regexp.MustCompile(`(?i)\besc to interrupt\b`),

	// "Login successful. Press Enter to continue…"
	PressEnter: regexp.MustCompile(`(?i)press\s+enter\s+to\s+continue`),

	// The menu Claude Code opens at a usage limit:
	//   What do you want to do?
	//   ❯ 1. Stop and wait for limit to reset
	//     2. Upgrade your plan
	// Its options vary by account and can list "Switch to usage credits" or
	// "Add funds to continue with usage credits" first.
	RateLimitMenu: regexp.MustCompile(`(?i)what do you want to do\?|stop and wait for limit to reset`),

	// Claude Code's limit banners, followed by their reset time on the same
	// line (which keeps conversation text about limits from matching):
	//   "You've hit your limit · resets 2pm (America/New_York)"
	//   "You've hit your session limit · resets 2pm" (also usage, weekly, Opus,
	//   Sonnet, Fable, usage credit, and spend limits; Claude Code 2.1+)
	//   "You're out of usage credits · resets 2pm"
	//   "Claude usage limit reached. Your limit will reset at 2pm (Europe/Paris)."
	//   "5-hour limit reached ∙ resets 2pm" / "Weekly limit reached ∙ resets Oct 9"
	// The forms naming a limit must start their line (after any TUI glyphs),
	// so Claude's own prose ("it looks like you've hit your rate limit…")
	// does not match. Tolerant of case and of a curly or missing apostrophe.
	RateLimit: regexp.MustCompile(`(?im)(you['’]?ve hit your limit|^[^\w\n]*you['’]?ve hit your (?:[\w'’-]+ ){1,4}?limit|^[^\w\n]*you['’]?re out of usage credits|usage limit reached|\b(?:5-hour|five-hour|weekly|opus|sonnet)\b[^\n]{0,20}\blimit reached)[^\n]{0,120}\breset`),

	// "Select login method:"
	SelectMethod: regexp.MustCompile(`(?i)select login method:`),

	// OAuth URL: https://claude.ai/oauth/authorize?code=true&... (or on a
	// claude.com host, which the agent also accepts)
	OAuthURL: regexp.MustCompile(`https://(?:[a-z0-9-]+\.)?claude\.(?:ai|com)/(?:[A-Za-z0-9_-]+/)*oauth/authorize\?[^\s]+`),

	// "Paste code here if prompted >"
	PastePrompt: regexp.MustCompile(`(?i)paste code here if prompted`),

	// "Logged in as user@example.com" or similar success patterns
	LoginSuccess: regexp.MustCompile(`(?i)(logged in as|login successful|successfully (authenticated|logged in)|welcome back)`),

	// Login failure patterns
	LoginFailed: regexp.MustCompile(`(?i)(login failed|authentication error|invalid code|expired|error signing)`),

	// "❯ 1. Claude account with subscription": option 1 highlighted
	OptionOne: regexp.MustCompile(`[❯>]\s*1\.\s*Claude account`),

	// Extract reset time from rate limit message
	UsageLimitReset: regexp.MustCompile(`(?i)resets?\s+(?:at\s+)?(\d+(?::\d+)?\s*[ap]m)`),

	// The whole reset of a limit banner, up to the next "·" separator:
	// "3pm (America/New_York)", "Oct 9, 3pm", "in 2h 13m"
	LimitReset: regexp.MustCompile(`(?i)\bresets?\s+(?:at\s+)?([^\n·∙•]{1,60})`),

	// "Conversation compacted (ctrl+o for history)" (Claude Code 2.1), or
	// "Conversation compacted · ctrl+o for history" and similar variants
	// Matches with optional box-drawing characters, middot/bullet separators,
	// and various whitespace. Also handles "Conversation was compacted" variants.
	CompactingBanner: regexp.MustCompile(`(?i)Conversation\s+(was\s+)?compacted[\s·•\-\|(]*ctrl\+?o`),
}

// StripANSI removes ANSI escape codes from terminal output for pattern matching.
// This ensures patterns like "Logged in as" match even when wrapped in color codes.
func StripANSI(s string) string {
	return ansi.Strip(s)
}

// ResumeScreenState describes the current input surface, separately from the
// broad status detection that can recognize messages retained in scrollback.
type ResumeScreenState int

const (
	ResumeScreenUnknown ResumeScreenState = iota
	ResumeScreenContinue
	ResumeScreenReady
	ResumeScreenChanged
)

var (
	resumeSuccessLine      = regexp.MustCompile(`(?i)^(?:login successful|successfully (?:authenticated|logged in)|logged in as \S+|welcome back)[.!]?$`)
	resumeContinueLine     = regexp.MustCompile(`(?i)^press enter to continue(?:\.{1,3}|…)?$`)
	nativePermissionFooter = regexp.MustCompile(`^(?:⏸ (?:manual|plan) mode on|⏵⏵ (?:accept edits|auto mode|don't ask|bypass permissions) on)(?: \(shift\+tab to cycle\))?$`)
	nativeChoiceLine       = regexp.MustCompile(`^(?:[❯>]\s*)?[1-9]\.\s+`)
	nativeMenuChoice       = regexp.MustCompile(`^([❯>]\s*)?([1-9])\.\s+(.+)$`)
	nativeSubscription     = regexp.MustCompile(`(?i)^Claude account with subscription(?:\s*(?:·\s*|\()(?:Pro|Max|Team|Enterprise)(?:,?\s+(?:or\s+)?(?:Pro|Max|Team|Enterprise))*\)?)?$`)
	nativeWaitChoice       = regexp.MustCompile(`(?i)^wait here, then continue automatically at [0-9][0-9: ]*(?:am|pm)?(?:\s*\([A-Za-z0-9_+/-]+\))?$`)
)

// currentNativeMenu requires the menu to own the bottom of the current screen.
// A historical heading, an unknown option, a draft, or a shell below it cannot
// authorize a digit, Enter, or Escape. Only recognized wrapped labels are joined.
func currentNativeMenu(output, heading string, allowed func(string) bool) (map[string]string, string) {
	lines := resumeScreenLines(output)
	choices := make(map[string]string)
	selected, continuation := "", ""
	for i := len(lines) - 1; i >= 0; i-- {
		line := lines[i]
		if len(choices) == 0 && continuation == "" && (nativePromptRule(line) ||
			strings.EqualFold(line, "Esc to cancel") || strings.EqualFold(line, "Enter to confirm · Esc to cancel")) {
			continue
		}
		if strings.EqualFold(line, heading) {
			if len(choices) == 0 || continuation != "" {
				return nil, ""
			}
			return choices, selected
		}
		match := nativeMenuChoice.FindStringSubmatch(line)
		if match == nil {
			if len(line)+len(continuation) > 160 {
				return nil, ""
			}
			continuation = strings.TrimSpace(line + " " + continuation)
			continue
		}
		label := strings.Join(strings.Fields(match[3]+" "+continuation), " ")
		if !allowed(label) || choices[match[2]] != "" {
			return nil, ""
		}
		choices[match[2]] = label
		continuation = ""
		if match[1] != "" {
			if selected != "" {
				return nil, ""
			}
			selected = match[2]
		}
	}
	return nil, ""
}

func currentUsageLimitMenu(output string) bool {
	choices, _ := currentNativeMenu(output, "What do you want to do?", func(label string) bool {
		lower := strings.ToLower(label)
		switch lower {
		case "stop", "stop and wait for limit to reset", "switch to usage credits",
			"add funds to continue with usage", "add funds to continue with usage credits", "upgrade your plan":
			return true
		default:
			return nativeWaitChoice.MatchString(label)
		}
	})
	if len(choices) < 2 {
		return false
	}
	for _, label := range choices {
		if strings.EqualFold(label, "Stop") || strings.EqualFold(label, "Stop and wait for limit to reset") {
			return true
		}
	}
	return false
}

func currentSubscriptionChoice(output string) (digit string, highlighted bool) {
	choices, selected := currentNativeMenu(output, "Select login method:", func(label string) bool {
		if nativeSubscription.MatchString(label) {
			return true
		}
		lower := strings.ToLower(label)
		return lower == "anthropic console account" || lower == "anthropic console account · api usage billing" ||
			lower == "3rd-party platform" || lower == "3rd-party platform · amazon bedrock, microsoft foundry, or vertex ai"
	})
	for choice, label := range choices {
		if nativeSubscription.MatchString(label) {
			if digit != "" {
				return "", false
			}
			digit = choice
		}
	}
	return digit, digit != "" && digit == selected
}

func nativePromptFooter(line string) bool {
	switch line {
	case "? for shortcuts", "hold space to speak", "-- INSERT --":
		return true
	default:
		return nativePermissionFooter.MatchString(line)
	}
}

func nativePromptRule(line string) bool {
	line = strings.Trim(line, "╭╮╰╯┌┐└┘┏┓┗┛╔╗╚╝")
	if len([]rune(line)) < 3 {
		return false
	}
	return strings.Trim(line, "─━═▔") == ""
}

func resumeScreenLines(output string) []string {
	var lines []string
	for _, line := range strings.Split(StripANSI(output), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func resumeConfirmationLine(line string) bool {
	pos := Patterns.PressEnter.FindStringIndex(line)
	return pos != nil && resumeContinueLine.MatchString(line[pos[0]:]) &&
		resumeSuccessLine.MatchString(strings.TrimSpace(line[:pos[0]]))
}

// inspectClaudePrompt recognizes only a current empty native input frame, with
// known native footers below it. Unknown status-line text, shell prompts, and
// overlays are not skipped. Every nonempty draft is left untouched.
func inspectClaudePrompt(output string) ResumeScreenState {
	lines := resumeScreenLines(output)
	end := len(lines)
	for end > 0 && nativePromptFooter(lines[end-1]) {
		end--
	}
	if end < 3 || !nativePromptRule(lines[end-1]) || !nativePromptRule(lines[end-3]) {
		return ResumeScreenUnknown
	}
	input := lines[end-2]
	if strings.HasPrefix(input, "❯") {
		input = strings.TrimPrefix(input, "❯")
	} else if strings.HasPrefix(input, ">") {
		input = strings.TrimPrefix(input, ">")
	} else {
		return ResumeScreenChanged
	}
	if strings.TrimSpace(input) != "" {
		return ResumeScreenChanged
	}
	// A pending permission/menu or a working spinner can coexist with an
	// empty composer. A draft can also contain ruler/prompt-looking lines;
	// never treat such a nested suffix as a new empty input. The latest exact
	// login confirmation separates these current lines from older history.
	for i := end - 4; i >= 0; i-- {
		if Patterns.Busy.MatchString(lines[i]) || Patterns.RateLimitMenu.MatchString(lines[i]) ||
			Patterns.SelectMethod.MatchString(lines[i]) || nativeChoiceLine.MatchString(lines[i]) ||
			strings.HasPrefix(lines[i], "❯") || strings.HasPrefix(lines[i], ">") {
			return ResumeScreenChanged
		}
		if resumeSuccessLine.MatchString(lines[i]) || resumeConfirmationLine(lines[i]) {
			break
		}
	}
	return ResumeScreenReady
}

// EmptyClaudePromptWithFooter requires the native empty frame plus a recognized
// Claude hint or permission badge. This can recheck a previously matched pane
// after its header scrolls away; a generic Vim indicator alone is insufficient.
func EmptyClaudePromptWithFooter(output string) bool {
	if inspectClaudePrompt(output) != ResumeScreenReady {
		return false
	}
	lines := resumeScreenLines(output)
	for i := len(lines) - 1; i >= 0 && nativePromptFooter(lines[i]); i-- {
		if lines[i] != "-- INSERT --" {
			return true
		}
	}
	return false
}

// emptyClaudePromptAfterEvent lets a fresh native event separate completed
// conversation history from the current composer. Completed user turns have
// unframed prompt lines; the live draft starts below a ruler. An event inside
// such a framed input must not turn a later, draft-contained frame into an
// empty composer. The stricter post-login screen guard remains unchanged.
func emptyClaudePromptAfterEvent(output string, event *regexp.Regexp) bool {
	lines := resumeScreenLines(output)
	latest := -1
	for i, line := range lines {
		if event.MatchString(line) {
			latest = i
		}
	}
	if latest < 0 {
		return false
	}
	for i := 0; i < latest; i++ {
		if nativePromptRule(lines[i]) && (strings.HasPrefix(lines[i+1], "❯") || strings.HasPrefix(lines[i+1], ">")) {
			return false
		}
	}
	return EmptyClaudePromptWithFooter(strings.Join(lines[latest:], "\n"))
}

// InspectResumeScreen permits input only on a current post-login continuation
// screen or an empty native Claude prompt. A bare > or ❯ can be a shell prompt,
// and a login-success message alone says nothing about who now owns input.
func InspectResumeScreen(output string) ResumeScreenState {
	if frame := inspectClaudePrompt(output); frame != ResumeScreenUnknown {
		return frame
	}

	lines := resumeScreenLines(output)
	end := len(lines)
	// Box borders may surround the native login confirmation, but later work
	// or a prompt must not be discarded to find a historical Press Enter.
	for end > 0 && nativePromptRule(lines[end-1]) {
		end--
	}
	if end == 0 {
		return ResumeScreenUnknown
	}
	last := lines[end-1]
	if resumeConfirmationLine(last) || (resumeContinueLine.MatchString(last) && end > 1 && resumeSuccessLine.MatchString(lines[end-2])) {
		return ResumeScreenContinue
	}
	// Blank or partial redraws get a bounded wait. Any other surface, including
	// a draft, shell command, menu, or unrecognized footer, stays untouched.
	if last == ">" || last == "❯" || resumeSuccessLine.MatchString(last) {
		return ResumeScreenUnknown
	}
	return ResumeScreenChanged
}

// stateDetectors map output patterns to pane states. Order breaks ties
// between matches at the same position.
var stateDetectors = []struct {
	pattern *regexp.Regexp
	state   PaneState
}{
	{Patterns.LoginSuccess, StateResuming},
	{Patterns.LoginFailed, StateFailed},
	{Patterns.OAuthURL, StateAwaitingURL},
	{Patterns.PastePrompt, StateAwaitingURL},
	{Patterns.SelectMethod, StateAwaitingMethodSelect},
	{Patterns.RateLimit, StateRateLimited},
}

// DetectState analyzes pane output and returns the detected state.
//
// The pane's scrollback holds earlier sessions and conversations, so the
// most recent recognized message decides the state: a fresh rate-limit
// banner is not masked by an old "Logged in as" or by the word "expired"
// higher up. Output is ANSI-normalized before matching.
func DetectState(output string) (PaneState, map[string]string) {
	metadata := make(map[string]string)
	normalizedOutput := StripANSI(output)

	state := StateIdle
	latest := -1
	for _, d := range stateDetectors {
		if pos := lastMatchStart(d.pattern, normalizedOutput); pos > latest {
			latest = pos
			state = d.state
		}
	}

	// A limit banner in a session that is working is text it printed (a diff,
	// say), not a limit: a stopped session shows no spinner. A spinner above
	// the newest limit belongs to the preceding turn, even in short history.
	if state == StateRateLimited && atBottom(normalizedOutput[latest:], Patterns.Busy) {
		state = StateIdle
	}

	switch state {
	case StateAwaitingURL:
		if url := ExtractOAuthURL(output); url != "" {
			metadata["oauth_url"] = url
		}
	case StateRateLimited:
		if matches := Patterns.UsageLimitReset.FindAllStringSubmatch(normalizedOutput, -1); len(matches) > 0 {
			metadata["reset_time"] = matches[len(matches)-1][1]
		}
		if reset := limitResetText(normalizedOutput[latest:]); reset != "" {
			metadata["reset_text"] = reset
		}
	}
	return state, metadata
}

// limitResetText returns the reset of the limit banner that starts output,
// as Claude Code wrote it ("3pm (America/New_York)"), or "".
func limitResetText(output string) string {
	line, _, _ := strings.Cut(output, "\n")
	m := Patterns.LimitReset.FindStringSubmatch(line)
	if m == nil {
		return ""
	}
	return strings.TrimRight(strings.TrimSpace(m[1]), ".")
}

// lastMatchStart returns the start of the last match of re in s, or -1.
func lastMatchStart(re *regexp.Regexp, s string) int {
	locs := re.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return -1
	}
	return locs[len(locs)-1][0]
}

// ExtractOAuthURL returns the most recent OAuth URL in the output, so a
// retried login never reuses the URL of an earlier, abandoned attempt.
// Matching runs on ANSI-stripped output so escape codes never become part of
// the URL (e.g., a trailing \x1b[0m).
//
// A URL that runs to the end of its line continues on the following lines
// that hold nothing but URL characters (inside optional indentation or
// dialog borders): the terminal wrapped it (WezTerm's get-text keeps soft
// wraps as line breaks) or Claude Code's layout did. A blank line or prose
// ends it.
func ExtractOAuthURL(output string) string {
	lines := strings.Split(StripANSI(output), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		locs := Patterns.OAuthURL.FindAllStringIndex(lines[i], -1)
		if len(locs) == 0 {
			continue
		}
		start, end := locs[len(locs)-1][0], locs[len(locs)-1][1]
		url := strings.TrimRight(lines[i][start:end], boxBorders)
		if strings.Trim(lines[i][end:], " \t"+boxBorders) != "" {
			return url // text follows the URL on its line: it is whole
		}
		for _, next := range lines[i+1:] {
			m := urlContinuation.FindStringSubmatch(next)
			if m == nil {
				break
			}
			url += m[1]
		}
		return url
	}
	return ""
}

// boxBorders frame Claude Code's dialogs.
const boxBorders = "│┃|"

// urlContinuation is a line holding only the next piece of a wrapped URL.
var urlContinuation = regexp.MustCompile(`^[\s│┃|]*([A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+)[\s│┃|]*$`)

// DetectCompactingBanner checks if the output contains a Claude Code compacting banner.
// Returns true if detected, along with the matched text (useful for logging/debugging).
// The detection is performed on ANSI-stripped output to handle colored terminal output.
//
// Matches variants like:
//   - "Conversation compacted · ctrl+o for history"
//   - "Conversation was compacted • ctrl+o for history"
//   - Box-drawing decorated versions with various separators
func DetectCompactingBanner(output string) (detected bool, matchedText string) {
	normalizedOutput := StripANSI(output)
	match := Patterns.CompactingBanner.FindString(normalizedOutput)
	if match != "" {
		return true, match
	}
	return false, ""
}

// DetectCompactingBannerWithPattern allows using a custom regex pattern for detection.
// This enables configuration-driven pattern overrides for edge cases.
// If customPattern is nil, falls back to the default Patterns.CompactingBanner.
func DetectCompactingBannerWithPattern(output string, customPattern *regexp.Regexp) (detected bool, matchedText string) {
	normalizedOutput := StripANSI(output)

	pattern := customPattern
	if pattern == nil {
		pattern = Patterns.CompactingBanner
	}

	match := pattern.FindString(normalizedOutput)
	if match != "" {
		return true, match
	}
	return false, ""
}
