package usage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
)

// AgyFetcher reads the native quota command in a private home containing only
// the selected access credential. It cannot renew the saved grant or execute
// the user's hooks, plugins or project configuration.
type AgyFetcher struct {
	Bin  string
	goos string
}

func (f *AgyFetcher) targetOS() string {
	if f != nil && f.goos != "" {
		return f.goos
	}
	return runtime.GOOS
}

func agySupportedOS(goos string) bool {
	return goos == "linux" || goos == "darwin"
}

func NewAgyFetcher() *AgyFetcher { return &AgyFetcher{} }

const agyCredentialName = "antigravity-oauth-token"

func (f *AgyFetcher) Fetch(ctx context.Context, locator string) (*UsageInfo, error) {
	info := &UsageInfo{Provider: "agy", Source: SourceAPI, FetchedAt: time.Now(), QuotaStatus: QuotaUnavailable}
	fail := func(message string) (*UsageInfo, error) {
		info.Error, info.QuotaNote = message, message
		return info, nil
	}
	// Native AGY uses the system keychain on macOS and Windows. A private
	// HOME does not isolate those stores by itself. Linux falls back to its
	// file when no D-Bus session bus is present, and macOS enforces an
	// agy >= 1.5.22 version floor before setting AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1
	// so older binaries can never consult the login keychain.
	if !agySupportedOS(f.targetOS()) {
		return fail("agy quota inspection cannot yet isolate the native system keyring on this platform; use /usage inside the selected agy account")
	}
	var auth []byte
	var unchanged func() error
	var err error
	if strings.HasPrefix(locator, agyLivePrefix) {
		auth, unchanged, err = captureAgyLiveCredential(locator)
		if err != nil {
			return fail(err.Error())
		}
	} else {
		path, ok := strings.CutPrefix(locator, "agy-file:")
		if !ok || path == "" || filepath.Base(path) != agyCredentialName {
			return fail("agy quota requires the selected Antigravity credential file")
		}
		auth, unchanged, err = authfile.CaptureIsolatedFile(path, authfile.MaxDiscoveryFileBytes)
		if err != nil || auth == nil {
			return fail("agy credential is missing or unreadable")
		}
	}
	return f.fetchCaptured(ctx, auth, unchanged)
}

// fetchCaptured retains the source guard while probing only the captured grant
// in a private native home. Saved vault measurements never reopen a locator.
func (f *AgyFetcher) fetchCaptured(ctx context.Context, auth []byte, unchanged func() error) (*UsageInfo, error) {
	info := &UsageInfo{Provider: "agy", Source: SourceAPI, FetchedAt: time.Now(), QuotaStatus: QuotaUnavailable}
	fail := func(message string) (*UsageInfo, error) {
		info.Error, info.QuotaNote = message, message
		return info, nil
	}
	goos := f.targetOS()
	if !agySupportedOS(goos) {
		return fail("agy quota inspection cannot yet isolate the native system keyring on this platform; use /usage inside the selected agy account")
	}
	accessOnly, err := agyAccessOnlyAuth(auth, time.Now())
	if err != nil {
		return fail(err.Error())
	}
	if err := ctx.Err(); err != nil {
		return fail("agy quota request was canceled")
	}
	bin := "agy"
	if f != nil && f.Bin != "" {
		bin = f.Bin
	}
	bin, err = exec.LookPath(bin)
	if err != nil {
		return fail("agy is not installed")
	}
	// Resolve before changing the child's working directory.
	bin, err = filepath.Abs(bin)
	if err != nil {
		return fail("agy executable path is unavailable")
	}
	rawHome, err := os.MkdirTemp("", "caam-agy-quota-")
	if err != nil {
		return fail("cannot prepare private agy quota home")
	}
	defer os.RemoveAll(rawHome)
	home := rawHome
	if resolved, err := filepath.EvalSymlinks(rawHome); err == nil && resolved != "" {
		home = resolved
	}
	dir := filepath.Join(home, ".gemini", "antigravity-cli")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fail("cannot prepare private agy quota home")
	}
	// Keep native caches and configuration away from the invoking user's
	// stores. Never copy google_accounts.json or oauth_creds.json: neither
	// selects the requested Antigravity grant.
	if err := prepareGrokBillingBrowserGuard(home); err != nil {
		return fail("cannot prepare agy quota browser guard")
	}
	env := agyQuotaEnv(home)
	versionCtx, cancelVersion := context.WithTimeout(ctx, 5*time.Second)
	version, err := runAgyQuotaCommand(versionCtx, bin, home, env, "--version")
	cancelVersion()
	if err != nil {
		return fail("cannot inspect agy version for a read-only quota request")
	}
	args, err := agyQuotaArgsForOS(string(version), goos)
	if err != nil {
		return fail(err.Error())
	}
	if err := unchanged(); err != nil {
		return fail("selected agy credential changed before quota inspection")
	}
	// Recheck expiry after version detection, before giving any credential to
	// the native process. No refresh token is ever copied into this home.
	if _, err := agyAccessOnlyAuth(auth, time.Now()); err != nil {
		return fail(err.Error())
	}
	if err := os.WriteFile(filepath.Join(dir, agyCredentialName), accessOnly, 0600); err != nil {
		return fail("cannot stage selected agy access credential")
	}
	queryCtx, cancelQuery := context.WithTimeout(ctx, 30*time.Second)
	defer cancelQuery()
	data, err := runAgyQuotaCommand(queryCtx, bin, home, env, args...)
	if err != nil {
		if queryCtx.Err() != nil {
			return fail("agy quota request timed out or was canceled")
		}
		return fail("agy quota command failed; authenticate the selected account in agy and retry")
	}
	if err := unchanged(); err != nil {
		return fail("selected agy credential changed during quota inspection; retry")
	}
	return parseAgyQuota(data, time.Now()), nil
}

// Official CLI changelog: 1.1.11 introduced read-only print-mode /usage;
// earlier versions may send the slash command to a model. 1.5.22 introduced
// the dedicated usage subcommand and honors AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1
// on macOS without consulting the login keychain. Unknown versions never run a
// quota probe.
var agyVersionPattern = regexp.MustCompile(`(?i)^(?:(?:antigravity(?: cli)?|agy)(?: version)?[: ]+)?v?(\d+)\.(\d+)\.(\d+)(?:[ \t].*)?$`)

func agyQuotaArgs(version string) ([]string, error) {
	return agyQuotaArgsForOS(version, runtime.GOOS)
}

func agyQuotaArgsForOS(version, goos string) ([]string, error) {
	if !agySupportedOS(goos) {
		return nil, errors.New("agy quota inspection cannot yet isolate the native system keyring on this platform; use /usage inside the selected agy account")
	}
	matches := agyVersionPattern.FindStringSubmatch(strings.TrimSpace(version))
	unsupported := errors.New("read-only quota requires a recognized agy version >= 1.1.11; update agy")
	if goos == "darwin" {
		unsupported = errors.New("read-only macOS quota requires a recognized agy version >= 1.5.22 with AGY_CLI_FORCE_FILE_TOKEN_STORAGE support; update agy")
	}
	if len(matches) != 4 {
		return nil, unsupported
	}
	var v [3]int
	for i := range v {
		n, err := strconv.Atoi(matches[i+1])
		if err != nil {
			return nil, unsupported
		}
		v[i] = n
	}
	atLeast := func(major, minor, patch int) bool {
		if v[0] != major {
			return v[0] > major
		}
		if v[1] != minor {
			return v[1] > minor
		}
		return v[2] >= patch
	}
	if goos == "darwin" {
		if !atLeast(1, 5, 22) {
			return nil, unsupported
		}
		return []string{"usage", "--output-format", "json"}, nil
	}
	if !atLeast(1, 1, 11) {
		return nil, unsupported
	}
	if atLeast(1, 5, 22) {
		return []string{"usage", "--output-format", "json"}, nil
	}
	return []string{"-p", "/usage", "--output-format", "json"}, nil
}

func agyAccessOnlyAuth(data []byte, now time.Time) ([]byte, error) {
	if err := authfile.ValidateCredentialData("agy", agyCredentialName, data); err != nil {
		return nil, errors.New("selected agy credential is invalid")
	}
	expiry, err := health.ParseAgyToken(data)
	if err != nil && !errors.Is(err, health.ErrNoExpiry) {
		return nil, errors.New("selected agy credential has an invalid lifetime")
	}
	if expiry != nil && !expiry.ExpiresAt.IsZero() && !expiry.ExpiresAt.After(now.Add(time.Minute)) {
		return nil, errors.New("selected agy access token is expired or expiring; renew it in its native agy account before reading quota")
	}
	var root map[string]json.RawMessage
	if json.Unmarshal(data, &root) != nil {
		return nil, errors.New("selected agy credential is invalid")
	}
	grant := root
	var nestedGrant map[string]json.RawMessage
	if json.Unmarshal(root["token"], &nestedGrant) == nil && nestedGrant != nil {
		grant = nestedGrant
	}
	selected := ""
	for _, key := range []string{"access_token", "accessToken", "token"} {
		var value string
		if json.Unmarshal(grant[key], &value) != nil || value == "" {
			continue
		}
		if selected != "" && selected != value {
			return nil, errors.New("selected agy credential contains conflicting access tokens")
		}
		selected = value
	}
	// Allow only native access/identity/lifetime fields; never propagate
	// renewal secrets, endpoint configuration or arbitrary saved metadata.
	filter := func(fields map[string]json.RawMessage) map[string]json.RawMessage {
		out := make(map[string]json.RawMessage)
		for _, key := range []string{"access_token", "accessToken", "token_type", "tokenType", "auth_method", "scope", "expiry", "expires_at", "expiresAt", "expiry_date", "id_token", "idToken", "id_token_email", "email"} {
			if value, present := fields[key]; present {
				var scalar any
				if json.Unmarshal(value, &scalar) != nil {
					continue
				}
				switch scalar.(type) {
				case string:
					out[key] = value
				case float64:
					if key == "expiry" || key == "expires_at" || key == "expiresAt" || key == "expiry_date" {
						out[key] = value
					}
				}
			}
		}
		return out
	}
	out := filter(root)
	// A unified login is marked with a top-level "unified": true, and agy
	// refuses the grant without it. The marker is not a secret.
	var unified bool
	if json.Unmarshal(root["unified"], &unified) == nil && unified {
		out["unified"] = json.RawMessage("true")
	}
	if nestedGrant != nil {
		// A nested grant is authoritative; do not carry ignored outer access
		// aliases into a native reader that may use a different precedence.
		delete(out, "access_token")
		delete(out, "accessToken")
	}
	if token, present := root["token"]; present {
		var nested map[string]json.RawMessage
		if json.Unmarshal(token, &nested) == nil && nested != nil {
			clean := filter(nested)
			if alias, exists := nested["token"]; exists {
				var access string
				if json.Unmarshal(alias, &access) == nil && access != "" {
					clean["token"] = alias
				}
			}
			out["token"], _ = json.Marshal(clean)
		} else {
			out["token"] = token
		}
	}
	clean, err := json.Marshal(out)
	if err != nil || authfile.ValidateCredentialData("agy", agyCredentialName, clean) != nil {
		return nil, errors.New("selected agy credential cannot be staged without renewal material")
	}
	return clean, nil
}

func agyQuotaEnv(home string) []string {
	// Reuse the private HOME/XDG/browser guard, then remove every inherited
	// Google/Antigravity selector and keyring transport from that environment.
	base := grokChildEnv(home)
	out := make([]string, 0, len(base)+9)
	for _, entry := range base {
		key, _, _ := strings.Cut(entry, "=")
		upper := strings.ToUpper(key)
		if strings.HasPrefix(upper, "GEMINI_") || strings.HasPrefix(upper, "GOOGLE_") ||
			strings.HasPrefix(upper, "AGY_") || strings.HasPrefix(upper, "ANTIGRAVITY_") ||
			strings.HasPrefix(upper, "GCLOUD_") || strings.HasPrefix(upper, "CLOUDSDK_") ||
			strings.HasPrefix(upper, "CAAM_KEYCHAIN") {
			continue
		}
		switch upper {
		case "GROK_HOME", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "CFFIXED_USER_HOME":
			continue
		}
		out = append(out, entry)
	}
	return append(out, "GEMINI_HOME="+filepath.Join(home, ".gemini"),
		"AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1",
		"CAAM_KEYCHAIN=0",
		"USERPROFILE="+home, "CFFIXED_USER_HOME="+home,
		"APPDATA="+filepath.Join(home, "AppData", "Roaming"),
		"LOCALAPPDATA="+filepath.Join(home, "AppData", "Local"),
		"XDG_RUNTIME_DIR="+filepath.Join(home, ".run"),
		// The native updater requires the literal "true", not "1":
		// https://antigravity.google/docs/cli/troubleshooting/
		"AGY_CLI_DISABLE_AUTO_UPDATE=true")
}

type agyQuotaOutput struct{ bytes.Buffer }

func (b *agyQuotaOutput) Write(p []byte) (int, error) {
	if len(p) > maxUsageResponseBytes-b.Len() {
		return 0, errors.New("agy quota output exceeds the size limit")
	}
	return b.Buffer.Write(p)
}

func runAgyQuotaCommand(ctx context.Context, bin, home string, env []string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir, cmd.Env = home, env
	cmd.Stdin, cmd.Stderr = nil, io.Discard
	cmd.WaitDelay = 100 * time.Millisecond
	var output agyQuotaOutput
	cmd.Stdout = &output
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func parseAgyQuota(data []byte, now time.Time) *UsageInfo {
	info := &UsageInfo{Provider: "agy", Source: SourceAPI, FetchedAt: now, QuotaStatus: QuotaDegraded}
	fail := func(message string) *UsageInfo {
		info.Error, info.QuotaNote = message, message
		return info
	}
	var document struct {
		Status   string `json:"status"`
		Error    string `json:"error"`
		NumTurns *int   `json:"num_turns"`
		Usage    struct {
			TotalTokens *int64 `json:"total_tokens"`
		} `json:"usage"`
		Command struct {
			Data struct {
				Groups []struct {
					Name    string `json:"name"`
					Buckets []struct {
						ID        string   `json:"id"`
						Window    string   `json:"window"`
						Remaining *float64 `json:"remaining_fraction"`
						Reset     string   `json:"reset_time"`
					} `json:"buckets"`
				} `json:"groups"`
			} `json:"data"`
		} `json:"command"`
	}
	if err := decodeUsageResponse(bytes.NewReader(data), &document); err != nil {
		return fail("agy returned an invalid quota document")
	}
	if document.Status != "SUCCESS" || document.Error != "" || document.NumTurns == nil || *document.NumTurns != 0 ||
		document.Usage.TotalTokens == nil || *document.Usage.TotalTokens != 0 {
		return fail("agy did not return a successful read-only quota command")
	}
	seen := make(map[string]bool)
	for _, group := range document.Command.Data.Groups {
		if len(group.Buckets) == 0 {
			return fail("agy returned an empty quota group")
		}
		groupPool := ""
		windows := make(map[string]bool)
		for _, bucket := range group.Buckets {
			if bucket.Remaining == nil || math.IsNaN(*bucket.Remaining) || math.IsInf(*bucket.Remaining, 0) ||
				*bucket.Remaining < 0 || *bucket.Remaining > 1 || bucket.ID == "" || seen[bucket.ID] {
				return fail("agy returned incomplete or conflicting quota measurements")
			}
			seen[bucket.ID] = true
			var duration time.Duration
			var suffix, kind string
			switch bucket.Window {
			case "5h":
				duration, suffix, kind = 5*time.Hour, "-5h", LimitKindSession
			case "weekly":
				duration, suffix, kind = 7*24*time.Hour, "-weekly", LimitKindWeeklyScoped
			default:
				return fail("agy returned an unsupported quota window")
			}
			pool, ok := strings.CutSuffix(bucket.ID, suffix)
			if !ok || !agyQuotaPoolPattern.MatchString(pool) {
				return fail("agy returned an invalid quota group identity")
			}
			if groupPool != "" && groupPool != pool {
				return fail("agy returned conflicting quota groups")
			}
			groupPool = pool
			windows[bucket.Window] = true
			// agy leaves reset_time out of a bucket with no reset to report
			// (the field is omitempty). The measurement still stands, with no
			// known reset, as for an untouched bucket.
			var reset time.Time
			if bucket.Reset != "" {
				parsed, err := time.Parse(time.RFC3339Nano, bucket.Reset)
				if err != nil {
					return fail("agy returned an invalid quota reset time")
				}
				// The native CLI reports the Unix epoch for an untouched bucket
				// whose rolling window has not started. It is not a past reset.
				untouched := parsed.Equal(time.Unix(0, 0)) && *bucket.Remaining == 1
				if !untouched && !parsed.After(now) {
					return fail("agy quota crossed its reset time; refresh before selecting an account")
				}
				if !untouched {
					reset = parsed
				}
			}
			used := 1 - *bucket.Remaining
			label := pool
			switch pool {
			case "gemini":
				label = "Gemini models"
			case "3p":
				label = "Claude and GPT models"
			}
			info.ScopedWindows = append(info.ScopedWindows, &UsageWindow{
				Utilization: used, UsedPercent: int(math.Floor(used*100 + 1e-9)),
				ResetsAt: reset, WindowDuration: duration, Label: label, ModelID: pool, Kind: kind,
			})
		}
		if !windows["5h"] || !windows["weekly"] {
			return fail("agy returned an incomplete quota group")
		}
	}
	if len(info.ScopedWindows) == 0 {
		return fail("agy returned no quota measurements")
	}
	info.QuotaStatus = QuotaOK
	return info
}

// QuotaValidUntil returns the first reset that invalidates the measured
// allowance for model. Antigravity reports independent groups; selecting a
// known model must ignore unrelated groups. An untouched bucket has no active
// reset. Other readers do not use this expiry contract.
func (u *UsageInfo) QuotaValidUntil(model string) time.Time {
	if u == nil || u.Provider != "agy" {
		return time.Time{}
	}
	return u.EarliestResetForModel(model)
}

// QuotaKnownForModel reports whether a decision at now can use this reading.
func (u *UsageInfo) QuotaKnownForModel(model string, now time.Time) bool {
	if !u.NumericQuotaKnown() {
		return false
	}
	if u.Provider != "agy" {
		return true
	}
	until := u.QuotaValidUntil(model)
	return u.ScopedLimit(model) != nil && (until.IsZero() || now.Before(until))
}

var agyQuotaPoolPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,79}$`)

// AGY quotas are independent model groups, not one global allowance. Unknown
// models remain unknown; an omitted pool must never become available capacity.
func (u *UsageInfo) agyWindowsForModel(model string) []*UsageWindow {
	model = strings.ToLower(strings.TrimSpace(model))
	pool := model
	switch {
	case strings.HasPrefix(model, "gemini"):
		pool = "gemini"
	case strings.HasPrefix(model, "claude"), strings.HasPrefix(model, "gpt"),
		strings.HasPrefix(model, "opus"), strings.HasPrefix(model, "sonnet"), strings.HasPrefix(model, "haiku"):
		pool = "3p"
	}
	var windows []*UsageWindow
	for _, window := range u.ScopedWindows {
		if window != nil && (model == "" || window.ModelID == pool) {
			windows = append(windows, window)
		}
	}
	return windows
}
