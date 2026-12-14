package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/agent"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	caamdb "github.com/Dicklesworthstone/coding_agent_account_manager/internal/db"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/rotation"
	caamsync "github.com/Dicklesworthstone/coding_agent_account_manager/internal/sync"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/usage"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/version"
)

// Handlers provides the business logic for API endpoints.
type Handlers struct {
	vault       *authfile.Vault
	healthStore *health.Storage
	db          *caamdb.DB
	profiles    *profile.Store

	// agentConfigPath overrides the auth agent config location (tests).
	agentConfigPath string

	quotaOnce  sync.Once
	quotaSlots chan struct{}
	// Tests replace only the provider exchange; source capture and all guards
	// remain production code. The function must respect its context.
	quotaFetch         func(context.Context, *usage.SavedQuotaCredential) (*usage.UsageInfo, error)
	isolatedQuotaFetch func(context.Context, *usage.IsolatedQuotaCredential) (*usage.UsageInfo, error)
}

// NewHandlers creates a new Handlers instance.
func NewHandlers(vault *authfile.Vault, healthStore *health.Storage, db *caamdb.DB, profiles *profile.Store) *Handlers {
	if vault != nil && healthStore != nil {
		healthStore.SetVaultPath(vault.BasePath())
	}
	return &Handlers{
		vault:       vault,
		healthStore: healthStore,
		db:          db,
		profiles:    profiles,
	}
}

// stateChangeSources names local authorities used by the read endpoints.
// SQLite shared-memory changes are deliberately excluded: reads may update
// that file, which would otherwise create a refresh-notification loop.
func (h *Handlers) stateChangeSources() []stateChangeSource {
	var sources []stateChangeSource
	if h.vault != nil {
		sources = append(sources, stateChangeSource{path: h.vault.BasePath(), tree: true})
	}
	if h.profiles != nil && strings.TrimSpace(h.profiles.BasePath()) != "" {
		for _, tool := range isolatedSnapshotTools {
			source := stateChangeSource{path: h.profiles.ProfilePath(tool, ""), registrations: true}
			if usage.SupportsSavedQuota(tool) {
				source.registeredFiles = func(name string) []string { return h.isolatedQuotaStateFiles(tool, name) }
			}
			sources = append(sources, source)
		}
	}
	if h.healthStore != nil {
		sources = append(sources, stateChangeSource{path: h.healthStore.Path()})
	}
	if h.db != nil && h.db.Path() != "" && h.db.Path() != ":memory:" {
		path := h.db.Path()
		for _, suffix := range []string{"", "-wal", "-journal"} {
			sources = append(sources, stateChangeSource{path: path + suffix})
		}
	}
	path := h.agentConfigPath
	if path == "" {
		path = agent.DefaultConfigPath()
	}
	sources = append(sources, stateChangeSource{path: path})
	for _, getFileSet := range tools {
		fileSet := getFileSet()
		for _, file := range fileSet.Files {
			sources = append(sources, stateChangeSource{path: file.Path})
			if fileSet.Tool == "codex" && filepath.Base(file.Path) == "auth.json" {
				sources = append(sources, stateChangeSource{path: filepath.Join(filepath.Dir(file.Path), "config.toml")})
			}
			if fileSet.Tool == "claude" && filepath.Base(file.Path) == ".credentials.json" {
				directory := filepath.Dir(file.Path)
				for _, name := range []string{identity.ClaudeIdentityCacheFile, "meta.json"} {
					sources = append(sources, stateChangeSource{path: filepath.Join(directory, name)})
				}
			}
		}
	}
	return sources
}

// isolatedQuotaStateFiles identifies the finite credential and selector files
// that can invalidate a registered account's quota. Discovery reads registration
// metadata only; native credentials, caches and history are never opened here.
// Missing candidate files still matter because their creation can change which
// login or authentication policy the native CLI selects.
func (h *Handlers) isolatedQuotaStateFiles(tool, name string) []string {
	if h.profiles == nil || !authfile.IsAutoSelectableProfile(name) {
		return nil
	}
	root, err := filepath.Abs(h.profiles.BasePath())
	if err != nil {
		return nil
	}
	rootInfo, err := os.Lstat(root)
	if err != nil || !rootInfo.IsDir() {
		return nil
	}
	registered, check, err := h.profiles.LoadRegistration(tool, name)
	if err != nil {
		return nil
	}
	var files []string
	switch tool {
	case "claude":
		for _, directory := range []string{filepath.Join("xdg_config", "claude-code"), filepath.Join("home", ".claude")} {
			for _, file := range []string{".credentials.json", ".claude.json", "auth.json", "settings.json", identity.ClaudeIdentityCacheFile} {
				files = append(files, filepath.Join(directory, file))
			}
		}
		files = append(files, filepath.Join("home", ".claude.json"))
	case "codex":
		files = []string{filepath.Join("codex_home", "auth.json"), filepath.Join("codex_home", "config.toml")}
	case "grok":
		files = []string{filepath.Join("home", ".grok", "auth.json")}
	case "agy":
		files = []string{filepath.Join("home", ".gemini", "antigravity-cli", "antigravity-oauth-token")}
	case "cursor":
		home := registered.HomePath()
		paths := authfile.ResolveCursorPaths(home, runtime.GOOS, func(key string) string {
			switch key {
			case "XDG_CONFIG_HOME":
				return filepath.Join(home, ".config")
			case "CURSOR_CONFIG_DIR":
				return filepath.Join(home, ".cursor")
			case "APPDATA":
				return filepath.Join(home, "AppData", "Roaming")
			}
			return ""
		})
		relative, err := filepath.Rel(registered.BasePath, paths.AuthFile)
		if err != nil || !withinStatePath(registered.BasePath, paths.AuthFile) {
			return nil
		}
		files = []string{relative, filepath.Join("home", ".cursor", "auth.json")}
	}
	current, err := os.Lstat(root)
	if err != nil || !current.IsDir() || !os.SameFile(rootInfo, current) || check() != nil {
		return nil
	}
	return files
}

// Event represents a server-sent event.
type Event struct {
	Type      string      `json:"type"`
	Timestamp time.Time   `json:"timestamp"`
	Data      interface{} `json:"data"`
}

// StatusResponse is the response for GET /status.
type StatusResponse struct {
	Version   string       `json:"version"`
	Timestamp string       `json:"timestamp"`
	Tools     []ToolStatus `json:"tools"`
}

// ToolStatus represents the status of a single tool.
type ToolStatus struct {
	Tool          string             `json:"tool"`
	LoggedIn      bool               `json:"logged_in"`
	ActiveProfile string             `json:"active_profile,omitempty"`
	Health        *HealthStatus      `json:"health,omitempty"`
	Identity      *identity.Identity `json:"identity,omitempty"`
}

// HealthStatus represents profile health.
type HealthStatus struct {
	health.Signals
	Status            string `json:"status"`
	ExpiresAt         string `json:"expires_at,omitempty"`
	ErrorCount        int    `json:"error_count"`
	CooldownRemaining string `json:"cooldown_remaining,omitempty"`
	Renewable         bool   `json:"renewable"`
	Recommendation    string `json:"recommendation,omitempty"`
}

// ProfilesResponse is the response for GET /profiles.
type ProfilesResponse struct {
	Profiles []ProfileInfo `json:"profiles"`
	Count    int           `json:"count"`
}

// ProfileInfo represents a profile.
type ProfileInfo struct {
	Tool        string             `json:"tool"`
	Name        string             `json:"name"`
	Active      bool               `json:"active"`
	System      bool               `json:"system"`
	Description string             `json:"description,omitempty"`
	Tags        []string           `json:"tags,omitempty"`
	Health      *HealthStatus      `json:"health,omitempty"`
	Identity    *identity.Identity `json:"identity,omitempty"`
}

// IsolatedProfilesResponse keeps executable registrations separate from vault
// snapshots, even when a provider and name occur in both stores.
type IsolatedProfilesResponse struct {
	Available      bool                  `json:"available"`
	SupportedTools []string              `json:"supported_tools"`
	Profiles       []IsolatedProfileInfo `json:"profiles"`
	Count          int                   `json:"count"`
}

type IsolatedProfileInfo struct {
	Source            string   `json:"source"`
	Tool              string   `json:"tool"`
	Name              string   `json:"name"`
	Description       string   `json:"description,omitempty"`
	Tags              []string `json:"tags,omitempty"`
	Locked            bool     `json:"locked"`
	SnapshotAvailable bool     `json:"snapshot_available"`
	SnapshotReason    string   `json:"snapshot_reason,omitempty"`
}

var isolatedSnapshotTools = []string{"claude", "codex", "gemini", "agy", "grok", "cursor"}

func supportsIsolatedSnapshot(tool string) bool {
	for _, supported := range isolatedSnapshotTools {
		if tool == supported {
			return true
		}
	}
	return false
}

// UsageResponse is the response for GET /usage.
type UsageResponse struct {
	Tool      string       `json:"tool,omitempty"`
	Period    string       `json:"period"`
	Since     string       `json:"since"`
	Until     string       `json:"until"`
	Available bool         `json:"available"`
	Usage     []UsageEntry `json:"usage"`
}

// UsageEntry represents usage for a profile.
type UsageEntry struct {
	Tool          string `json:"tool"`
	Profile       string `json:"profile"`
	Activations   int    `json:"activations"`
	ErrorCount    int    `json:"error_count"`
	ActiveSeconds int64  `json:"active_seconds"`
	LastActivity  string `json:"last_activity,omitempty"`
}

// Quota reads are explicit, bounded provider requests, separate from the local
// recorded-activity endpoint. The source namespace is mandatory. A live
// credential must be explicitly requested and prove ownership of the selected
// saved account. Isolated requests select their own registered credential and
// never resolve a same-named vault account or native login.
type QuotaRequest struct {
	Source           string   `json:"source"`
	CredentialSource string   `json:"credential_source,omitempty"`
	Tool             string   `json:"tool"`
	Profiles         []string `json:"profiles"`
}

type QuotaResponse struct {
	Source           string        `json:"source"`
	CredentialSource string        `json:"credential_source"`
	Tool             string        `json:"tool"`
	CheckedAt        string        `json:"checked_at"`
	Results          []QuotaResult `json:"results"`
}

type QuotaResult struct {
	Profile         string                 `json:"profile"`
	Status          string                 `json:"status"`
	Code            string                 `json:"code"`
	Message         string                 `json:"message"`
	CheckedAt       string                 `json:"checked_at"`
	HeadroomPercent *int                   `json:"headroom_percent,omitempty"`
	Windows         []QuotaWindow          `json:"windows"`
	ResetCredits    *usage.ResetCreditInfo `json:"reset_credits,omitempty"`
}

type QuotaWindow struct {
	Label       string `json:"label"`
	Model       string `json:"model,omitempty"`
	UsedPercent *int   `json:"used_percent,omitempty"`
	ResetsAt    string `json:"resets_at,omitempty"`
}

const quotaBatchLimit = 32
const quotaConcurrency = 4
const quotaRequestTimeout = 15 * time.Second

var errInvalidQuotaRequest = errors.New("invalid quota request")

type quotaCredential interface {
	Check() error
	Fetch(context.Context) (*usage.UsageInfo, error)
}

// QueryQuota never writes a credential, health verdict, cache, or activity
// event. The shared semaphore bounds provider traffic across all API clients;
// queue waits, native identity verification and provider requests share the
// same request deadline.
func (h *Handlers) QueryQuota(ctx context.Context, req QuotaRequest) (*QuotaResponse, error) {
	if !usage.SupportsSavedQuota(req.Tool) || len(req.Profiles) == 0 || len(req.Profiles) > quotaBatchLimit {
		return nil, errInvalidQuotaRequest
	}
	switch req.Source {
	case "vault":
		if req.CredentialSource == "" {
			req.CredentialSource = "saved"
		}
		if req.CredentialSource != "saved" && req.CredentialSource != "live" ||
			req.CredentialSource == "live" && (len(req.Profiles) != 1 || !usage.SupportsLiveQuota(req.Tool)) {
			return nil, errInvalidQuotaRequest
		}
	case "isolated":
		if req.CredentialSource == "" {
			req.CredentialSource = "isolated"
		}
		if req.CredentialSource != "isolated" {
			return nil, errInvalidQuotaRequest
		}
	default:
		return nil, errInvalidQuotaRequest
	}
	seen := make(map[string]bool, len(req.Profiles))
	for _, name := range req.Profiles {
		if len(name) > 128 || !authfile.IsAutoSelectableProfile(name) || seen[name] {
			return nil, errInvalidQuotaRequest
		}
		seen[name] = true
	}
	ctx, cancel := context.WithTimeout(ctx, quotaRequestTimeout)
	defer cancel()
	h.quotaOnce.Do(func() { h.quotaSlots = make(chan struct{}, quotaConcurrency) })
	response := &QuotaResponse{Source: req.Source, CredentialSource: req.CredentialSource, Tool: req.Tool, CheckedAt: time.Now().UTC().Format(time.RFC3339Nano), Results: make([]QuotaResult, len(req.Profiles))}
	sources := make([]quotaCredential, len(req.Profiles))
	var pending sync.WaitGroup
	for index, name := range req.Profiles {
		pending.Add(1)
		go func(index int, name string) {
			defer pending.Done()
			row := QuotaResult{Profile: name, Status: "unavailable", Code: "quota_unavailable", Message: "Provider quota could not be measured.", CheckedAt: time.Now().UTC().Format(time.RFC3339Nano), Windows: []QuotaWindow{}}
			defer func() { response.Results[index] = row }()
			select {
			case h.quotaSlots <- struct{}{}:
				defer func() { <-h.quotaSlots }()
			case <-ctx.Done():
				quotaFailure(&row, ctx.Err())
				return
			}
			if ctx.Err() != nil {
				quotaFailure(&row, ctx.Err())
				return
			}
			var source quotaCredential
			var err error
			if req.Source == "isolated" {
				source, err = usage.CaptureIsolatedQuotaCredential(ctx, h.profiles, req.Tool, name)
			} else if req.CredentialSource == "live" {
				source, err = usage.CaptureLiveQuotaCredential(ctx, h.vault, tools[req.Tool](), name)
			} else {
				source, err = usage.CaptureSavedQuotaCredential(h.vault, req.Tool, name)
			}
			if err != nil {
				quotaFailure(&row, err)
				return
			}
			sources[index] = source
			if err := source.Check(); err != nil {
				quotaFailure(&row, err)
				return
			}
			var info *usage.UsageInfo
			if saved, ok := source.(*usage.SavedQuotaCredential); ok && h.quotaFetch != nil {
				info, err = h.quotaFetch(ctx, saved)
			} else if isolated, ok := source.(*usage.IsolatedQuotaCredential); ok && h.isolatedQuotaFetch != nil {
				info, err = h.isolatedQuotaFetch(ctx, isolated)
			} else {
				info, err = source.Fetch(ctx)
			}
			if checkErr := source.Check(); checkErr != nil {
				quotaFailure(&row, checkErr)
				return
			}
			if ctx.Err() != nil {
				quotaFailure(&row, ctx.Err())
				return
			}
			if info == nil || info.Provider != req.Tool || info.QuotaStatus == usage.QuotaUnavailable ||
				((err != nil || info.Error != "") && info.QuotaStatus != usage.QuotaDegraded) {
				quotaFailure(&row, err)
				return
			}
			row.Status, row.Code, row.Message = "degraded", "quota_unmeasured", "The provider did not report complete numeric quota. Available windows are shown without assuming unused capacity."
			if !info.FetchedAt.IsZero() {
				row.CheckedAt = info.FetchedAt.UTC().Format(time.RFC3339Nano)
			}
			row.Windows = quotaWindows(info)
			row.ResetCredits = quotaResetCredits(info)
			if info.NumericQuotaKnown() {
				if binding := info.MostConstrainedWindow(); binding != nil {
					remaining := 100 - binding.UsedPercent
					row.HeadroomPercent = &remaining
					row.Status, row.Code, row.Message = "ok", "quota_measured", "Measured subscription quota; headroom uses the most constrained reported window, including model limits."
				}
			}
		}(index, name)
	}
	pending.Wait()
	// A fast account may have finished while another request was still
	// waiting on its provider. Its saved, isolated, or native source can now
	// refer to a new login or a newly started isolated session.
	// Recheck every measured source at the batch publication boundary, just
	// as the monitor does, and discard all numeric evidence after cancellation.
	for index, source := range sources {
		row := &response.Results[index]
		if source == nil || row.Status != "ok" && row.Status != "degraded" {
			continue
		}
		if err := source.Check(); err != nil {
			quotaFailure(row, err)
		} else if err := ctx.Err(); err != nil {
			quotaFailure(row, err)
		}
	}
	if err := ctx.Err(); err != nil {
		// Cancellation may arrive while the remaining sources are checked.
		// Earlier rows in that pass must lose their numeric evidence too.
		for index := range response.Results {
			row := &response.Results[index]
			if row.Status == "ok" || row.Status == "degraded" {
				quotaFailure(row, err)
			}
		}
	}
	return response, nil
}

func quotaFailure(row *QuotaResult, err error) {
	row.Status, row.Code, row.Message = "unavailable", "quota_unavailable", "Provider quota could not be measured."
	row.HeadroomPercent = nil
	row.Windows = []QuotaWindow{}
	row.ResetCredits = nil
	switch {
	case errors.Is(err, usage.ErrIsolatedQuotaUnsupported):
		row.Status, row.Code, row.Message = "unsupported", "authentication_unsupported", "This isolated registration does not select a supported subscription session with the standard provider endpoint."
	case errors.Is(err, usage.ErrIsolatedQuotaChanged):
		row.Status, row.Code, row.Message = "changed", "credential_changed", "The isolated account, authentication policy, or session state changed during the request. Stop its session and refresh quota."
	case errors.Is(err, usage.ErrIsolatedQuotaLocked):
		row.Code, row.Message = "credential_locked", "The isolated account has a session lock. Stop the owning session before measuring quota."
	case errors.Is(err, usage.ErrIsolatedQuotaExpired):
		row.Code, row.Message = "credential_expired", "The isolated access credential has expired. Renew it in the owning isolated CLI, then stop its session and refresh quota."
	case errors.Is(err, usage.ErrIsolatedQuotaUnavailable):
		row.Code, row.Message = "credential_unavailable", "The selected isolated credential or registration is missing, invalid, or unreadable."
	case errors.Is(err, usage.ErrLiveQuotaUnsupported):
		row.Status, row.Code, row.Message = "unsupported", "authentication_unsupported", "The current native login does not select a supported subscription session with the standard provider endpoint."
	case errors.Is(err, usage.ErrLiveQuotaMismatch):
		row.Code, row.Message = "credential_mismatch", "The current native login could not be proven to belong to the selected saved account. Confirm the account in its CLI and explicitly back it up before retrying."
	case errors.Is(err, usage.ErrLiveQuotaChanged):
		row.Status, row.Code, row.Message = "changed", "credential_changed", "The native login or its authentication policy changed during the request. Finish login or renewal in its CLI, then refresh quota."
	case errors.Is(err, usage.ErrLiveQuotaExpired):
		row.Code, row.Message = "credential_expired", "The current native access credential is expired or too close to expiry for a quota read. Renew it in its owning CLI, then refresh quota."
	case errors.Is(err, usage.ErrSavedQuotaUnsupported):
		row.Status, row.Code, row.Message = "unsupported", "authentication_unsupported", "This saved login does not select a supported subscription session with the standard provider endpoint."
	case errors.Is(err, usage.ErrSavedQuotaChanged):
		row.Status, row.Code, row.Message = "changed", "credential_changed", "The saved login changed during the request. Refresh quota for its current credentials."
	case errors.Is(err, usage.ErrSavedQuotaUnavailable):
		row.Code, row.Message = "credential_unavailable", "The selected vault credential is missing, invalid, consumed, or unreadable."
	case errors.Is(err, context.DeadlineExceeded):
		row.Code, row.Message = "quota_timeout", "The quota request reached its time limit."
	case errors.Is(err, context.Canceled):
		row.Code, row.Message = "quota_canceled", "The quota request was canceled."
	}
}

// quotaResetCredits projects only display-safe reset inventory. This is not
// capacity: it never changes a quota status, headroom, or rotation eligibility.
// The provider parser already removes redemption handles. Keep the API bounded
// and copy its normalized fields so future provider metadata cannot escape.
func quotaResetCredits(info *usage.UsageInfo) *usage.ResetCreditInfo {
	if info.Provider != "claude" || info.ResetCredits == nil {
		return nil
	}
	reported := info.ResetCredits
	result := &usage.ResetCreditInfo{
		Eligible: reported.Eligible,
		ByKind:   make(map[string]int),
		Grants:   make([]usage.ResetCreditGrant, 0),
	}
	if !reported.Eligible {
		switch reported.IneligibleReason {
		case "", "cli_version":
			result.IneligibleReason = reported.IneligibleReason
		default:
			// An arbitrary upstream explanation can contain private data.
			result.IneligibleReason = "provider_ineligible"
		}
		return result
	}
	if reported.Grants == nil || len(reported.Grants) > 128 {
		return nil // Unknown/oversized inventory is not evidence of zero resets.
	}
	const maxCount = int(^uint(0) >> 1)
	const maxJSONCount int64 = 1<<53 - 1
	for _, grant := range reported.Grants {
		switch grant.Kind {
		case usage.ResetCreditFull, usage.ResetCreditFable, usage.ResetCreditSession, usage.ResetCreditOther:
		default:
			return nil
		}
		if grant.ResetsLeft <= 0 || grant.ResetsLeft > maxCount-result.AvailableCount ||
			int64(grant.ResetsLeft) > maxJSONCount-int64(result.AvailableCount) {
			return nil
		}
		endsAt := grant.EndsAt.UTC()
		if !endsAt.IsZero() && (endsAt.Year() < 1 || endsAt.Year() > 9999) {
			return nil
		}
		copy := usage.ResetCreditGrant{Kind: grant.Kind, ResetsLeft: grant.ResetsLeft, EndsAt: endsAt}
		if grant.UsableNow != nil {
			value := *grant.UsableNow
			copy.UsableNow = &value
		}
		if grant.GivesBackWeekly != nil {
			value := *grant.GivesBackWeekly
			copy.GivesBackWeekly = &value
		}
		result.Grants = append(result.Grants, copy)
		result.AvailableCount += grant.ResetsLeft
		result.ByKind[grant.Kind] += grant.ResetsLeft
	}
	return result
}

func quotaWindows(info *usage.UsageInfo) []QuotaWindow {
	result := []QuotaWindow{}
	seen := make(map[string]bool)
	appendWindow := func(window *usage.UsageWindow, fallback string) {
		if window == nil || len(result) >= 64 {
			return
		}
		label, model := quotaDisplayText(window.Label), quotaDisplayText(window.ModelID)
		if label == "" {
			label = fallback
		}
		row := QuotaWindow{Label: label, Model: model}
		if !window.ResetsAt.IsZero() {
			row.ResetsAt = window.ResetsAt.UTC().Format(time.RFC3339)
		}
		if !window.Unmeasured && !window.Rolled && !math.IsNaN(window.Utilization) && !math.IsInf(window.Utilization, 0) && window.Utilization >= 0 && window.Utilization <= 1 && window.UsedPercent >= 0 && window.UsedPercent <= 100 {
			percent := window.UsedPercent
			row.UsedPercent = &percent
		}
		key := fmt.Sprintf("%s\x00%s\x00%s\x00%v", label, model, row.ResetsAt, window.UsedPercent)
		if !seen[key] {
			seen[key] = true
			result = append(result, row)
		}
	}
	appendWindow(info.PrimaryWindow, "Primary window")
	appendWindow(info.SecondaryWindow, "Weekly window")
	appendWindow(info.TertiaryWindow, "Premium model window")
	for _, window := range info.ScopedWindows {
		appendWindow(window, "Model window")
	}
	models := make([]string, 0, len(info.ModelWindows))
	for model := range info.ModelWindows {
		models = append(models, model)
	}
	sort.Strings(models)
	for _, model := range models {
		appendWindow(info.ModelWindows[model], "Model window")
	}
	return result
}

func quotaDisplayText(value string) string {
	if len(value) > 120 || strings.ContainsAny(value, "\r\n\t\x00") {
		return ""
	}
	return strings.TrimSpace(value)
}

var errInvalidUsageQuery = errors.New("invalid usage query")

func usagePeriod(period string) (string, time.Duration, error) {
	if period == "" {
		period = "24h"
	}
	periods := map[string]time.Duration{
		"1h": time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour,
	}
	duration, ok := periods[period]
	if !ok {
		return "", 0, fmt.Errorf("%w: period must be 1h, 24h, 7d, or 30d", errInvalidUsageQuery)
	}
	return period, duration, nil
}

// CoordinatorsResponse is the response for GET /coordinators.
type CoordinatorsResponse struct {
	Coordinators []CoordinatorStatus `json:"coordinators"`
}

// CoordinatorStatus represents coordinator health.
//
// Status is one of: healthy, unreachable, pending (the agent has not polled
// it yet), unknown (the running agent does not report it), agent_running
// (single-coordinator agent, no per-coordinator health), or
// agent_not_running.
type CoordinatorStatus struct {
	ID          string `json:"id"`
	DisplayName string `json:"display_name,omitempty"`
	Endpoint    string `json:"endpoint"`
	Transport   string `json:"transport"`
	Status      string `json:"status"`
	Backend     string `json:"backend,omitempty"`
	LastSeen    string `json:"last_seen,omitempty"`
	LastChecked string `json:"last_checked,omitempty"`
	Error       string `json:"error,omitempty"`
}

// ActivateRequest is the request for POST /actions/activate.
type ActivateRequest struct {
	Tool    string `json:"tool"`
	Profile string `json:"profile"`
	Force   bool   `json:"force,omitempty"`
}

// ActivateResponse is the response for POST /actions/activate.
type ActivateResponse struct {
	Success              bool     `json:"success"`
	Tool                 string   `json:"tool"`
	Profile              string   `json:"profile"`
	Message              string   `json:"message,omitempty"`
	KeptLive             bool     `json:"kept_live,omitempty"`
	PreviousProfile      string   `json:"previous_profile,omitempty"`
	AutoBackup           string   `json:"auto_backup,omitempty"`
	ResnapshottedProfile string   `json:"resnapshotted_profile,omitempty"`
	Warnings             []string `json:"warnings,omitempty"`
}

// BackupRequest is the request for POST /actions/backup.
type BackupRequest struct {
	Tool      string `json:"tool"`
	Profile   string `json:"profile"`
	Overwrite bool   `json:"overwrite,omitempty"`
}

// BackupResponse is the response for POST /actions/backup.
type BackupResponse struct {
	Success bool   `json:"success"`
	Tool    string `json:"tool"`
	Profile string `json:"profile"`
	Path    string `json:"path,omitempty"`
	Message string `json:"message,omitempty"`
}

// IsolatedBackupRequest never falls back to the native login. Source is
// required even though the route is distinct, making ambiguous clients fail.
type IsolatedBackupRequest struct {
	Source        string `json:"source"`
	Tool          string `json:"tool"`
	SourceProfile string `json:"source_profile"`
	Profile       string `json:"profile"`
}

type IsolatedBackupResponse struct {
	Success       bool     `json:"success"`
	Published     bool     `json:"published"`
	Source        string   `json:"source"`
	Tool          string   `json:"tool"`
	SourceProfile string   `json:"source_profile"`
	Profile       string   `json:"profile"`
	Message       string   `json:"message"`
	Warnings      []string `json:"warnings,omitempty"`
}

// Tools supported for auth file swapping.
var tools = map[string]func() authfile.AuthFileSet{
	"codex":    authfile.CodexAuthFiles,
	"claude":   authfile.ClaudeAuthFiles,
	"gemini":   authfile.GeminiAuthFiles,
	"agy":      authfile.AntigravityAuthFiles,
	"cursor":   authfile.CursorAuthFiles,
	"grok":     authfile.GrokAuthFiles,
	"opencode": authfile.OpenCodeAuthFiles,
}

// GetStatus returns overall caam status.
func (h *Handlers) GetStatus() (*StatusResponse, error) {
	resp := &StatusResponse{
		Version:   version.Short(),
		Timestamp: time.Now().Format(time.RFC3339),
		Tools:     []ToolStatus{},
	}

	for tool, getFileSet := range tools {
		fileSet := getFileSet()
		hasAuth := authfile.HasAuthFilesReadOnly(fileSet)

		ts := ToolStatus{
			Tool:     tool,
			LoggedIn: hasAuth,
		}

		if hasAuth && h.vault != nil {
			activeProfile, err := h.vault.CurrentProfile(fileSet)
			if err == nil && activeProfile != "" {
				ts.ActiveProfile = activeProfile
				ts.Health = h.getProfileHealth(tool, activeProfile)
				ts.Identity = h.getProfileIdentity(tool, activeProfile)
			}
		}

		resp.Tools = append(resp.Tools, ts)
	}
	sort.Slice(resp.Tools, func(i, j int) bool { return resp.Tools[i].Tool < resp.Tools[j].Tool })

	return resp, nil
}

// GetProfiles returns profiles, optionally filtered by tool.
func (h *Handlers) GetProfiles(tool string) (*ProfilesResponse, error) {
	resp := &ProfilesResponse{
		Profiles: []ProfileInfo{},
	}

	if tool != "" {
		getFileSet, ok := tools[tool]
		if !ok {
			return nil, fmt.Errorf("unknown tool: %s", tool)
		}
		if h.vault == nil {
			return nil, fmt.Errorf("vault not available")
		}
		profiles, err := h.vault.List(tool)
		if err != nil {
			return nil, err
		}

		fileSet := getFileSet()
		activeProfile, _ := h.vault.CurrentProfile(fileSet)

		for _, name := range profiles {
			resp.Profiles = append(resp.Profiles, h.profileInfo(tool, name, activeProfile))
		}
	} else {
		if h.vault == nil {
			return nil, fmt.Errorf("vault not available")
		}
		allProfiles, err := h.vault.ListAll()
		if err != nil {
			return nil, err
		}

		for tool, profiles := range allProfiles {
			getFileSet, ok := tools[tool]
			if !ok {
				continue
			}
			fileSet := getFileSet()
			activeProfile, _ := h.vault.CurrentProfile(fileSet)

			for _, name := range profiles {
				resp.Profiles = append(resp.Profiles, h.profileInfo(tool, name, activeProfile))
			}
		}
	}

	sort.Slice(resp.Profiles, func(i, j int) bool {
		if resp.Profiles[i].Tool != resp.Profiles[j].Tool {
			return resp.Profiles[i].Tool < resp.Profiles[j].Tool
		}
		return resp.Profiles[i].Name < resp.Profiles[j].Name
	})
	resp.Count = len(resp.Profiles)
	return resp, nil
}

// GetIsolatedProfiles reads registrations and session locks only. In particular,
// listing does not read credentials, repair layouts, clear stale locks, or use
// health evidence belonging to a same-named vault snapshot. SnapshotAvailable
// means the action can be attempted; the backup engine validates the credential.
func (h *Handlers) GetIsolatedProfiles(ctx context.Context, tool string) (*IsolatedProfilesResponse, error) {
	if tool != "" && !supportsIsolatedSnapshot(tool) {
		return nil, fmt.Errorf("isolated snapshots support claude, codex, gemini, agy, grok and cursor")
	}
	resp := &IsolatedProfilesResponse{
		Available: h.profiles != nil && strings.TrimSpace(h.profiles.BasePath()) != "", SupportedTools: append([]string(nil), isolatedSnapshotTools...),
		Profiles: []IsolatedProfileInfo{},
	}
	if !resp.Available {
		return resp, nil
	}
	for _, selectedTool := range isolatedSnapshotTools {
		if tool != "" && selectedTool != tool {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entries, err := os.ReadDir(h.profiles.ProfilePath(selectedTool, ""))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read isolated %s registrations: %w", selectedTool, err)
		}
		for _, entry := range entries {
			if !entry.IsDir() || authfile.IsPrivateVaultEntry(entry.Name()) {
				continue
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			info := IsolatedProfileInfo{Source: "isolated", Tool: selectedTool, Name: entry.Name()}
			registered, check, err := h.profiles.LoadRegistration(selectedTool, entry.Name())
			if err != nil || registered.Name != entry.Name() {
				info.SnapshotReason = "Registration is unavailable or invalid. Inspect this isolated profile with the CLI."
				resp.Profiles = append(resp.Profiles, info)
				continue
			}
			info.Description, info.Tags = registered.Description, registered.Tags
			_, lockErr := os.Lstat(registered.LockPath())
			switch {
			case lockErr == nil:
				info.Locked = true
				info.SnapshotReason = "Stop the isolated session before saving its login. An existing session lock must be resolved in the CLI."
			case !os.IsNotExist(lockErr):
				info.SnapshotReason = "The isolated session lock could not be inspected."
			case selectedTool == "claude" && registered.AuthMode != "oauth" && registered.AuthMode != "api-key":
				info.SnapshotReason = "This Claude profile uses an external or unsupported authentication mode."
			case selectedTool == "gemini" && registered.AuthMode != "" && registered.AuthMode != "oauth" && registered.AuthMode != "api-key":
				info.SnapshotReason = "This Gemini profile uses an external or unsupported authentication mode."
			case selectedTool == "agy" && registered.AuthMode != "oauth":
				info.SnapshotReason = "This Antigravity profile does not explicitly select OAuth."
			case selectedTool == "grok" && registered.AuthMode != "oauth":
				info.SnapshotReason = "This Grok profile does not explicitly select native OAuth."
			case selectedTool == "cursor" && registered.AuthMode != "oauth" && registered.AuthMode != "api-key":
				info.SnapshotReason = "This Cursor profile does not explicitly select a session or saved API key."
			case h.vault == nil:
				info.SnapshotReason = "The vault is unavailable."
			default:
				info.SnapshotAvailable = true
			}
			if err := check(); err != nil {
				info.Description, info.Tags = "", nil
				info.SnapshotAvailable = false
				info.SnapshotReason = "The registration changed while it was read. Refresh to inspect its current state."
			}
			resp.Profiles = append(resp.Profiles, info)
		}
	}
	resp.Count = len(resp.Profiles)
	return resp, nil
}

// GetProfile returns a single profile.
func (h *Handlers) GetProfile(tool, name string) (*ProfileInfo, error) {
	if _, ok := tools[tool]; !ok {
		return nil, fmt.Errorf("unknown tool: %s", tool)
	}
	if h.vault == nil {
		return nil, fmt.Errorf("vault not available")
	}
	profiles, err := h.vault.List(tool)
	if err != nil {
		return nil, err
	}

	found := false
	for _, p := range profiles {
		if p == name {
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("profile not found: %s/%s", tool, name)
	}

	fileSet := tools[tool]()
	activeProfile, _ := h.vault.CurrentProfile(fileSet)

	info := h.profileInfo(tool, name, activeProfile)
	return &info, nil
}

func (h *Handlers) profileInfo(tool, name, activeProfile string) ProfileInfo {
	labels, _ := h.vault.Labels(tool, name)
	return ProfileInfo{
		Tool:        tool,
		Name:        name,
		Active:      name == activeProfile,
		System:      authfile.IsSystemProfile(name),
		Description: labels.Description,
		Tags:        labels.Tags,
		Health:      h.getProfileHealth(tool, name),
		Identity:    h.getProfileIdentity(tool, name),
	}
}

// DeleteProfile deletes a profile.
func (h *Handlers) DeleteProfile(tool, name string) error {
	if _, ok := tools[tool]; !ok {
		return fmt.Errorf("unknown tool: %s", tool)
	}
	if name == "" {
		return fmt.Errorf("profile is required")
	}
	if h.vault == nil {
		return fmt.Errorf("vault not available")
	}
	if authfile.IsSystemProfile(name) {
		return fmt.Errorf("cannot delete system profile: %s/%s", tool, name)
	}
	return h.vault.Delete(tool, name)
}

// ActivityResponse is the response for GET /activity.
type ActivityResponse struct {
	Available bool            `json:"available"`
	Events    []ActivityEvent `json:"events"`
	Cooldowns []CooldownInfo  `json:"cooldowns"`
}

// ActivityEvent is one entry of caam's activity log: an activation, switch,
// refresh, login, or error.
type ActivityEvent struct {
	Timestamp       string         `json:"timestamp"`
	Type            string         `json:"type"`
	Tool            string         `json:"tool"`
	Profile         string         `json:"profile"`
	Details         map[string]any `json:"details,omitempty"`
	DurationSeconds int64          `json:"duration_seconds,omitempty"`
}

// CooldownInfo is a profile resting after it hit a limit.
type CooldownInfo struct {
	Tool    string `json:"tool"`
	Profile string `json:"profile"`
	HitAt   string `json:"hit_at"`
	Until   string `json:"until"`
	Notes   string `json:"notes,omitempty"`
}

// maxActivity bounds one /activity response.
const maxActivity = 200

// GetActivity returns the most recent activity log entries (newest first)
// and the profiles currently cooling down after a limit.
func (h *Handlers) GetActivity(limit int) (*ActivityResponse, error) {
	resp := &ActivityResponse{Events: []ActivityEvent{}, Cooldowns: []CooldownInfo{}}
	if h.db == nil {
		return resp, nil
	}
	if limit <= 0 || limit > maxActivity {
		limit = 50
	}
	events, err := h.db.ListRecentEvents(limit)
	if err != nil {
		return nil, fmt.Errorf("read activity: %w", err)
	}
	cooldowns, err := h.db.ListActiveCooldowns(time.Now())
	if err != nil {
		return nil, fmt.Errorf("read cooldowns: %w", err)
	}

	// A transition detail may name only a profile already disclosed by these
	// records. Merely looking like a profile name does not make an arbitrary
	// diagnostic string safe to publish: credentials can have the same syntax.
	profiles := make(map[[2]string]bool, len(events)+len(cooldowns))
	for _, e := range events {
		profiles[[2]string{e.Provider, e.ProfileName}] = true
	}
	for _, c := range cooldowns {
		profiles[[2]string{c.Provider, c.ProfileName}] = true
	}
	resp.Available = true
	for _, e := range events {
		resp.Events = append(resp.Events, ActivityEvent{
			Timestamp:       e.Timestamp.UTC().Format(time.RFC3339),
			Type:            e.Type,
			Tool:            e.Provider,
			Profile:         e.ProfileName,
			Details:         redactDetails(e.Details, e.Provider, profiles),
			DurationSeconds: int64(e.Duration / time.Second),
		})
	}
	for _, c := range cooldowns {
		resp.Cooldowns = append(resp.Cooldowns, CooldownInfo{
			Tool:    c.Provider,
			Profile: c.ProfileName,
			HitAt:   c.HitAt.UTC().Format(time.RFC3339),
			Until:   c.CooldownUntil.UTC().Format(time.RFC3339),
			Notes:   activityCooldownNote(c.Notes),
		})
	}
	return resp, nil
}

// redactDetails exposes only bounded metadata with known semantics. Diagnostic
// text, nested values, and arbitrary provider error codes may contain credentials
// even when their keys do not mention tokens or secrets.
func redactDetails(details map[string]any, provider string, profiles map[[2]string]bool) map[string]any {
	if len(details) == 0 {
		return nil
	}
	out := make(map[string]any)
	for _, key := range []string{"from", "previous_profile", "switched_to", "operation", "reason", "selection_source", "algorithm"} {
		value, ok := details[key].(string)
		if !ok || value == "" || len(value) > 256 {
			continue
		}
		safe := false
		switch key {
		case "from", "previous_profile", "switched_to":
			safe = profiles[[2]string{provider, value}]
		case "operation":
			switch value {
			case "refresh", "session":
				safe = true
			}
		case "reason":
			switch value {
			case "rate_limit", "exchange_failed", "refresh_token_reused",
				"refresh_token_invalidated", "refresh_token_expired", "invalid_grant",
				"refresh_rejected_http_400", "refresh_rejected_http_401", "refresh_rejected_http_403":
				safe = true
			}
		case "selection_source":
			switch value {
			case "next", "rotation", "rotation (default in cooldown)":
				safe = true
			}
		case "algorithm":
			switch value {
			case "smart", "round_robin", "random":
				safe = true
			}
		}
		if safe {
			out[key] = value
		}
	}
	return out
}

// Cooldown notes can include user input or raw provider diagnostics. Publish
// only recognized application messages, never arbitrary stored text.
func activityCooldownNote(note string) string {
	switch note {
	case "session limit":
		return "session limit"
	case "auto-detected via SmartRunner":
		return "automatically detected rate limit"
	case "manual via robot act":
		return "manually recorded cooldown"
	default:
		return ""
	}
}

// GetUsage returns recorded CAAM activity, never invented provider API-call
// counts or quota measurements. Missing storage is explicitly unavailable;
// an available empty interval means no activity was recorded in that interval.
func (h *Handlers) GetUsage(ctx context.Context, tool, period string) (*UsageResponse, error) {
	if tool != "" {
		if _, ok := tools[tool]; !ok {
			return nil, fmt.Errorf("%w: unknown tool: %s", errInvalidUsageQuery, tool)
		}
	}
	period, duration, err := usagePeriod(period)
	if err != nil {
		return nil, err
	}
	until := time.Now().UTC().Truncate(time.Second)
	since := until.Add(-duration)
	resp := &UsageResponse{
		Tool:   tool,
		Period: period,
		Since:  since.Format(time.RFC3339),
		Until:  until.Format(time.RFC3339),
		Usage:  []UsageEntry{},
	}

	if h.db == nil {
		return resp, nil
	}
	rows, err := h.db.SummarizeActivity(ctx, tool, since, until)
	if err != nil {
		return nil, err
	}
	resp.Available = true
	for _, row := range rows {
		if _, ok := tools[row.Provider]; !ok || authfile.IsSystemProfile(row.ProfileName) {
			continue
		}
		entry := UsageEntry{
			Tool: row.Provider, Profile: row.ProfileName, Activations: row.Activations,
			ErrorCount: row.Errors, ActiveSeconds: row.ActiveSeconds,
		}
		if !row.LastActivity.IsZero() {
			entry.LastActivity = row.LastActivity.Format(time.RFC3339)
		}
		resp.Usage = append(resp.Usage, entry)
	}

	return resp, nil
}

// GetCoordinators lists the distributed auth-recovery coordinators the local
// auth agent is configured for, with live health from the running agent when
// it answers. Tokens are never included.
func (h *Handlers) GetCoordinators() (*CoordinatorsResponse, error) {
	resp := &CoordinatorsResponse{Coordinators: []CoordinatorStatus{}}

	path := h.agentConfigPath
	if path == "" {
		path = agent.DefaultConfigPath()
	}
	fc, err := agent.LoadFileConfig(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return resp, nil
		}
		return nil, err
	}
	port := fc.Port
	if port == 0 {
		port = agent.DefaultMultiConfig().Port
	}

	if len(fc.Coordinators) == 0 {
		url := fc.CoordinatorURL
		if url == "" {
			url = fc.Coordinator
		}
		if url == "" {
			return resp, nil
		}
		status := "agent_not_running"
		if h.agentAnswers(port, "/status") {
			status = "agent_running"
		}
		resp.Coordinators = append(resp.Coordinators, CoordinatorStatus{
			ID: "coordinator", Endpoint: coordinatorDisplayEndpoint(url), Transport: "direct", Status: status,
		})
		return resp, nil
	}

	live, running := h.agentCoordinatorHealth(port)
	for _, c := range fc.Coordinators {
		if c == nil {
			continue
		}
		st := CoordinatorStatus{
			ID:          c.Name,
			DisplayName: c.DisplayName,
			Endpoint:    coordinatorDisplayEndpoint(c.URL),
			Transport:   c.Transport(),
			Status:      "agent_not_running",
		}
		if c.SSH != nil {
			st.Endpoint += " via ssh " + c.SSH.Host
		}
		if running {
			l, ok := live[c.Name]
			switch {
			case !ok:
				st.Status = "unknown"
			case l.LastCheck.IsZero():
				st.Status = "pending"
			case l.IsHealthy:
				st.Status = "healthy"
				st.LastSeen = l.LastCheck.Format(time.RFC3339)
			default:
				st.Status = "unreachable"
				st.Error = coordinatorErrorSummary(l.LastError)
			}
			if !l.LastCheck.IsZero() {
				st.LastChecked = l.LastCheck.Format(time.RFC3339)
			}
		}
		resp.Coordinators = append(resp.Coordinators, st)
	}
	return resp, nil
}

// Display only the network origin. Configured URLs and transport errors may
// contain credentials in userinfo, paths, queries, or upstream response bodies.
func coordinatorDisplayEndpoint(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "invalid coordinator URL"
	}
	return u.Scheme + "://" + u.Host
}

func coordinatorErrorSummary(message string) string {
	lower := strings.ToLower(message)
	switch {
	case strings.Contains(lower, "connection refused"):
		return "connection refused"
	case strings.Contains(lower, "no such host"):
		return "coordinator hostname could not be resolved"
	case strings.Contains(lower, "timeout"), strings.Contains(lower, "deadline exceeded"):
		return "coordinator check timed out"
	case strings.Contains(lower, "unauthorized"), strings.Contains(lower, "status 401"), strings.Contains(lower, "status 403"):
		return "coordinator authentication was rejected"
	default:
		return "coordinator check failed; inspect local auth-agent logs"
	}
}

// agentCoordinator is one entry of the auth agent's GET /coordinators.
type agentCoordinator struct {
	Name      string    `json:"name"`
	IsHealthy bool      `json:"is_healthy"`
	LastCheck time.Time `json:"last_check"`
	LastError string    `json:"last_error"`
}

// agentCoordinatorHealth asks the local auth agent for its coordinators'
// health. It reports whether the agent answered.
func (h *Handlers) agentCoordinatorHealth(port int) (map[string]agentCoordinator, bool) {
	resp, err := h.agentClient().Get(fmt.Sprintf("http://127.0.0.1:%d/coordinators", port))
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false
	}
	var list []agentCoordinator
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&list); err != nil {
		return nil, false
	}
	byName := make(map[string]agentCoordinator, len(list))
	for _, c := range list {
		byName[c.Name] = c
	}
	return byName, true
}

func (h *Handlers) agentAnswers(port int, path string) bool {
	resp, err := h.agentClient().Get(fmt.Sprintf("http://127.0.0.1:%d%s", port, path))
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func (h *Handlers) agentClient() *http.Client {
	return &http.Client{Timeout: 2 * time.Second}
}

// Activate activates a profile.
func (h *Handlers) Activate(req ActivateRequest) (*ActivateResponse, error) {
	req.Profile = strings.TrimSpace(req.Profile)
	getFileSet, ok := tools[req.Tool]
	if !ok {
		return nil, fmt.Errorf("unknown tool: %s", req.Tool)
	}
	if req.Profile == "" {
		return nil, fmt.Errorf("profile is required")
	}
	if h.vault == nil {
		return nil, fmt.Errorf("vault not available")
	}

	fileSet := getFileSet()

	// Check cooldown if not forcing
	if !req.Force && h.db != nil {
		now := time.Now()
		cooldown, err := rotation.ActiveProfileCooldown(h.db, h.vault, req.Tool, req.Profile, now)
		if err != nil {
			return nil, fmt.Errorf("check activation cooldown: %w", err)
		}
		if cooldown != nil {
			remaining := cooldown.CooldownUntil.Sub(now)
			if remaining > 0 {
				return &ActivateResponse{
					Success: false,
					Tool:    req.Tool,
					Profile: req.Profile,
					Message: fmt.Sprintf("profile in cooldown (%s remaining), use force to override", formatDuration(remaining)),
				}, nil
			}
		}
	}

	spmConfig, err := config.LoadSPMConfig()
	if err != nil {
		return nil, fmt.Errorf("load activation safety settings: %w", err)
	}
	result, err := h.vault.Switch(fileSet, req.Profile, authfile.SwitchOptions{
		BackupMode:     spmConfig.Safety.AutoBackupBeforeSwitch,
		MaxAutoBackups: spmConfig.Safety.MaxAutoBackups,
	})
	if err != nil {
		return nil, fmt.Errorf("activate failed: %w", err)
	}
	message := fmt.Sprintf("activated %s/%s", req.Tool, req.Profile)
	if result.KeptLive {
		message = fmt.Sprintf("kept live credentials for %s/%s", req.Tool, req.Profile)
	}
	if h.db != nil && !result.KeptLive {
		if err := h.db.LogEvent(caamdb.Event{Type: caamdb.EventActivate, Provider: req.Tool, ProfileName: req.Profile}); err != nil {
			result.Warnings = append(result.Warnings, "profile activated, but activity could not be recorded")
		}
	}

	return &ActivateResponse{
		Success:              true,
		Tool:                 req.Tool,
		Profile:              req.Profile,
		Message:              message,
		KeptLive:             result.KeptLive,
		PreviousProfile:      result.PreviousProfile,
		AutoBackup:           result.AutoBackup,
		ResnapshottedProfile: result.ResnapshottedProfile,
		Warnings:             result.Warnings,
	}, nil
}

// Backup backs up current auth to a profile.
func (h *Handlers) Backup(req BackupRequest) (*BackupResponse, error) {
	req.Profile = strings.TrimSpace(req.Profile)
	getFileSet, ok := tools[req.Tool]
	if !ok {
		return nil, fmt.Errorf("unknown tool: %s", req.Tool)
	}
	if req.Profile == "" {
		return nil, fmt.Errorf("profile is required")
	}
	if h.vault == nil {
		return nil, fmt.Errorf("vault not available")
	}
	if authfile.IsSystemProfile(req.Profile) {
		return nil, fmt.Errorf("cannot replace a system profile")
	}

	fileSet := getFileSet()

	if !authfile.HasAuthFiles(fileSet) {
		return &BackupResponse{
			Success: false,
			Tool:    req.Tool,
			Profile: req.Profile,
			Message: fmt.Sprintf("no auth files found for %s", req.Tool),
		}, nil
	}

	if err := h.vault.BackupWithOptions(fileSet, req.Profile, authfile.BackupOptions{Overwrite: req.Overwrite}); err != nil {
		if errors.Is(err, os.ErrExist) {
			return &BackupResponse{Tool: req.Tool, Profile: req.Profile, Message: "profile already exists; choose a new name or explicitly confirm overwrite"}, nil
		}
		return nil, fmt.Errorf("backup failed: %w", err)
	}

	return &BackupResponse{
		Success: true,
		Tool:    req.Tool,
		Profile: req.Profile,
		Path:    h.vault.ProfilePath(req.Tool, req.Profile),
		Message: fmt.Sprintf("backed up %s to %s", req.Tool, req.Profile),
	}, nil
}

// BackupIsolated copies the named stopped registration into a new vault entry.
// All credential selection, source-change checks and no-replace publication stay
// in the same guarded bridge used by caam profile backup.
func (h *Handlers) BackupIsolated(ctx context.Context, req IsolatedBackupRequest) (*IsolatedBackupResponse, error) {
	if req.Source != "isolated" || !supportsIsolatedSnapshot(req.Tool) {
		return nil, fmt.Errorf("source must be isolated and tool must be claude, codex, gemini, agy, grok or cursor")
	}
	if req.SourceProfile == "" || req.Profile == "" || strings.TrimSpace(req.SourceProfile) != req.SourceProfile || strings.TrimSpace(req.Profile) != req.Profile {
		return nil, fmt.Errorf("source_profile and profile must be nonempty names without surrounding whitespace")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	result := &IsolatedBackupResponse{
		Source: "isolated", Tool: req.Tool, SourceProfile: req.SourceProfile, Profile: req.Profile,
	}
	if h.profiles == nil || strings.TrimSpace(h.profiles.BasePath()) == "" || h.vault == nil {
		result.Message = "The isolated profile store or vault is unavailable."
		return result, nil
	}
	err := h.profiles.BackupToVault(h.vault, req.Tool, req.SourceProfile, req.Profile)
	completeIsolatedBackup(result, err)
	if result.Published {
		if req.Tool == "claude" {
			if owner := h.getProfileIdentity(req.Tool, req.Profile); owner == nil || !owner.Verified {
				result.Warnings = append(result.Warnings, "Claude account and organization could not be verified; unverified account labels were omitted.")
			}
		}
		// Publication has already happened even if the final durability check
		// failed. Retain and enqueue that complete snapshot; never imply that
		// cancellation or a lost HTTP acknowledgement rolled it back.
		if err := caamsync.QueuePublishedProfile(ctx, h.vault.BasePath(), req.Tool, req.Profile, "backup"); err != nil {
			result.Warnings = append(result.Warnings, "The snapshot was published, but automatic sync could not be queued: "+err.Error())
		}
	}
	return result, nil
}

func completeIsolatedBackup(result *IsolatedBackupResponse, err error) {
	result.Success, result.Published = err == nil, err == nil
	if err == nil {
		result.Message = fmt.Sprintf("Saved isolated %s/%s to vault %s/%s. The live login was not changed.", result.Tool, result.SourceProfile, result.Tool, result.Profile)
	} else {
		var published *authfile.SnapshotPublishedError
		result.Published = errors.As(err, &published)
		result.Message = err.Error()
	}
	if result.Published {
		result.Warnings = append(result.Warnings, "The snapshot shares the isolated profile's credential. For OAuth accounts, keep the isolated session stopped while using the vault copy because a refresh can invalidate the other copy. No tokens were refreshed.")
	}
}

// getProfileHealth returns health status for a profile.
func (h *Handlers) getProfileHealth(tool, name string) *HealthStatus {
	if h.healthStore == nil {
		return nil
	}

	ph, err := h.healthStore.GetProfile(tool, name)
	if err != nil || ph == nil {
		return nil
	}

	hs := &HealthStatus{
		ErrorCount: ph.ErrorCount1h,
		Renewable:  ph.CredentialRenewable(),
	}

	if !ph.TokenExpiresAt.IsZero() {
		hs.ExpiresAt = ph.TokenExpiresAt.Format(time.RFC3339)
	}

	// Check cooldown
	if h.db != nil {
		now := time.Now()
		cooldown, err := rotation.ActiveProfileCooldown(h.db, h.vault, tool, name, now)
		if err == nil && cooldown != nil {
			remaining := cooldown.CooldownUntil.Sub(now)
			if remaining > 0 {
				hs.CooldownRemaining = formatDuration(remaining)
				ph.RateLimitedUntil = cooldown.CooldownUntil
			}
		}
	}
	hs.Status = health.CalculateStatus(ph).String()
	hs.Signals = health.CredentialSignals(ph, health.DefaultHealthConfig())
	if tool == "cursor" && !ph.CredentialRenewable() &&
		(ph.ProviderRejected() || (!ph.TokenExpiresAt.IsZero() && time.Until(ph.TokenExpiresAt) <= ph.ReloginWarningLead)) {
		hs.Recommendation = health.CursorReloginInstructions(name)
	}

	return hs
}

// getProfileIdentity returns identity info for a profile.
func (h *Handlers) getProfileIdentity(tool, name string) *identity.Identity {
	if h.vault == nil {
		return nil
	}

	vaultPath := h.vault.ProfilePath(tool, name)
	var id *identity.Identity
	var err error

	switch tool {
	case "codex":
		id, err = identity.ExtractFromCodexAuth(vaultPath + "/auth.json")
	case "claude":
		id, err = identity.ExtractFromClaudeCredentials(vaultPath + "/.credentials.json")
	case "gemini":
		id, err = identity.ExtractFromGeminiConfig(vaultPath + "/settings.json")
		if err != nil {
			id, err = identity.ExtractFromGeminiConfig(vaultPath + "/oauth_creds.json")
			if errors.Is(err, os.ErrNotExist) {
				// Polling must recognize legacy snapshots without migrating them.
				id, err = identity.ExtractFromGeminiConfig(vaultPath + "/oauth_credentials.json")
			}
		}
	case "grok":
		id, err = identity.ExtractFromGrokAuth(vaultPath + "/auth.json")
	case "opencode":
		id, err = identity.ExtractFromGenericAuth(vaultPath + "/auth.json")
	case "cursor":
		id, err = identity.ExtractFromGenericAuth(vaultPath + "/auth.json")
		if err != nil {
			id, err = identity.ExtractFromGenericAuth(vaultPath + "/settings.json")
		}
	}

	if err != nil {
		return nil
	}

	// Identity fields are already safe for API responses
	// (no sensitive tokens are included in the Identity struct)

	return id
}

// formatDuration formats a duration for display.
func formatDuration(d time.Duration) string {
	if d >= time.Hour {
		hours := int(d.Hours())
		mins := int(d.Minutes()) % 60
		return fmt.Sprintf("%dh %dm", hours, mins)
	}
	mins := int(d.Minutes())
	if mins < 1 {
		return "<1m"
	}
	return fmt.Sprintf("%dm", mins)
}
