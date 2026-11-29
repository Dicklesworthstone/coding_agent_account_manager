// Package cmd implements the CLI commands for caam.
package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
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
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/coordinator"
	caamdb "github.com/Dicklesworthstone/coding_agent_account_manager/internal/db"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/prediction"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/refresh"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/rotation"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/usage"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/version"
	"github.com/spf13/cobra"
)

// ============================================================================
// Robot Mode - Agent-Optimized CLI Interface
// ============================================================================
//
// Designed for coding agents (Claude, Codex, etc.) that need programmatic access
// to caam functionality. All output is JSON. No interactive prompts.
//
// Design principles:
// - JSON output by default (no --json flag needed)
// - Structured errors with error_code field
// - Actionable suggestions in output
// - Exit codes: 0=success, 1=error, 2=partial success
// - Compact but complete information

// RobotOutput is the standard response wrapper for all robot commands.
type RobotOutput struct {
	Success     bool         `json:"success"`
	Command     string       `json:"command"`
	Timestamp   string       `json:"timestamp"`
	Data        interface{}  `json:"data,omitempty"`
	Error       *RobotError  `json:"error,omitempty"`
	Suggestions []string     `json:"suggestions,omitempty"`
	Timing      *RobotTiming `json:"timing,omitempty"`
}

// RobotError provides structured error information.
type RobotError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Details string `json:"details,omitempty"`
}

// RobotTiming tracks execution time for performance monitoring.
type RobotTiming struct {
	StartedAt  string `json:"started_at"`
	DurationMs int64  `json:"duration_ms"`
}

// RobotStatusData contains the full status overview.
type RobotStatusData struct {
	Version      string              `json:"version"`
	Capabilities []string            `json:"capabilities,omitempty"`
	OS           string              `json:"os"`
	Arch         string              `json:"arch"`
	VaultPath    string              `json:"vault_path"`
	ConfigPath   string              `json:"config_path"`
	Providers    []RobotProviderInfo `json:"providers"`
	Summary      RobotStatusSummary  `json:"summary"`
	Coordinators []RobotCoordinator  `json:"coordinators,omitempty"`
}

// RobotStatusSummary provides quick counts.
type RobotStatusSummary struct {
	TotalProfiles      int  `json:"total_profiles"`
	ActiveProfiles     int  `json:"active_profiles"`
	HealthyProfiles    int  `json:"healthy_profiles"`
	CooldownProfiles   int  `json:"cooldown_profiles"`
	ExpiringSoon       int  `json:"expiring_soon"` // within 24h or the session's longer warning window
	ReloginSoon        int  `json:"relogin_soon"`  // non-renewable sessions inside their warning window
	AllProfilesBlocked bool `json:"all_profiles_blocked"`
}

// RobotProviderInfo contains provider-specific status.
type RobotProviderInfo struct {
	ID            string             `json:"id"`
	DisplayName   string             `json:"display_name"`
	LoggedIn      bool               `json:"logged_in"`
	ActiveProfile string             `json:"active_profile,omitempty"`
	Profiles      []RobotProfileInfo `json:"profiles"`
	AuthPaths     []RobotAuthPath    `json:"auth_paths"`
}

// RobotProfileInfo contains profile details optimized for agents.
type RobotProfileInfo struct {
	Name           string          `json:"name"`
	Active         bool            `json:"active"`
	System         bool            `json:"system"`
	Email          string          `json:"email,omitempty"`
	PlanType       string          `json:"plan_type,omitempty"`
	Health         RobotHealthInfo `json:"health"`
	Cooldown       *RobotCooldown  `json:"cooldown,omitempty"`
	Recommendation string          `json:"recommendation,omitempty"`
}

// RobotHealthInfo contains health status.
type RobotHealthInfo struct {
	Status       string `json:"status"` // healthy, warning, critical, unknown
	Reason       string `json:"reason,omitempty"`
	ExpiresAt    string `json:"expires_at,omitempty"`
	ExpiresIn    string `json:"expires_in,omitempty"` // human-readable
	ErrorCount1h int    `json:"error_count_1h"`
	health.Signals
	Renewable          bool          `json:"renewable"`
	ReloginWarningLead time.Duration `json:"relogin_warning_lead,omitempty"`
}

// RobotCooldown contains cooldown information.
type RobotCooldown struct {
	Active       bool   `json:"active"`
	Until        string `json:"until,omitempty"`
	RemainingMs  int64  `json:"remaining_ms,omitempty"`
	RemainingStr string `json:"remaining_str,omitempty"`
	Reason       string `json:"reason,omitempty"`
}

// RobotAuthPath shows auth file locations.
type RobotAuthPath struct {
	Path        string `json:"path"`
	Exists      bool   `json:"exists"`
	Required    bool   `json:"required"`
	Description string `json:"description"`
}

// RobotCoordinator contains coordinator status.
type RobotCoordinator struct {
	Name      string `json:"name"`
	URL       string `json:"url"`
	Transport string `json:"transport"`
	Source    string `json:"source"` // local (this host's coordinator) or agent (auth-agent config)
	Healthy   bool   `json:"healthy"`
	Latency   int64  `json:"latency_ms,omitempty"`
	Backend   string `json:"backend,omitempty"`
	Panes     int    `json:"panes"`
	Error     string `json:"error,omitempty"`
	Pending   int    `json:"pending_auth_requests"`
}

// RobotNextData contains recommended next action.
type RobotNextData struct {
	Provider        string            `json:"provider"`
	Profile         string            `json:"profile"`
	Score           float64           `json:"score"`
	Reasons         []string          `json:"reasons"`
	Command         string            `json:"command"`
	AlternateChoice *RobotNextProfile `json:"alternate,omitempty"`
}

// RobotNextProfile is an alternate profile option.
type RobotNextProfile struct {
	Provider string  `json:"provider"`
	Profile  string  `json:"profile"`
	Score    float64 `json:"score"`
	Reason   string  `json:"reason"`
}

// RobotActResult is the result of an action.
type RobotActResult struct {
	Action               string   `json:"action"`
	Provider             string   `json:"provider"`
	Profile              string   `json:"profile"`
	OldProfile           string   `json:"old_profile,omitempty"`
	AutoBackup           string   `json:"auto_backup,omitempty"`
	ResnapshottedProfile string   `json:"resnapshotted_profile,omitempty"`
	KeptLive             bool     `json:"kept_live,omitempty"`
	Warnings             []string `json:"warnings,omitempty"`
	Success              bool     `json:"success"`
	Message              string   `json:"message"`
}

var robotCmd = &cobra.Command{
	Use:   "robot [command]",
	Short: "Agent-optimized commands (JSON output)",
	Long: `Robot mode provides CLI commands optimized for coding agents.

All commands output JSON to stdout. Errors are structured with error codes.
No interactive prompts - designed for programmatic use.

Run 'caam robot' with no arguments for a quick-start guide.`,
	RunE: runRobotQuickStart,
}

var robotStatusCmd = &cobra.Command{
	Use:   "status [provider]",
	Short: "Full system status overview",
	Long: `Returns comprehensive status information in JSON format.

Includes:
- All profiles with health status
- Active profiles
- Cooldown information
- Token expiry status
- Coordinator status (if configured)
- Actionable suggestions

Use --provider to filter to a specific provider.
Use --compact for minimal output (IDs and status only).`,
	Args: cobra.MaximumNArgs(1),
	RunE: runRobotStatus,
}

var robotNextCmd = &cobra.Command{
	Use:   "next <provider>",
	Short: "Suggest best profile to use",
	Long: `Analyzes all profiles for a provider and suggests the best one to use.

Scoring factors:
- Health status (healthy > warning > critical)
- Cooldown status (not in cooldown preferred)
- Token expiry (longer expiry preferred)
- Recent error count (fewer errors preferred)
- Last used time (LRU by default)

Returns the recommended profile with activation command.`,
	Args: cobra.ExactArgs(1),
	RunE: runRobotNext,
}

var robotActCmd = &cobra.Command{
	Use:   "act <action> <provider> [profile] [args...]",
	Short: "Execute an action",
	Long: `Execute an action and return the result.

Supported actions:
  activate <provider> <profile>  - Activate a profile
  cooldown <provider> <profile> [duration]  - Start cooldown
  uncooldown <provider> <profile>  - Clear cooldown
  refresh <provider> <profile>  - Refresh token
  backup <provider> <profile>   - Backup current auth

All actions return structured results with success/failure status.`,
	Args: cobra.MinimumNArgs(2),
	RunE: runRobotAct,
}

var robotHealthCmd = &cobra.Command{
	Use:   "health",
	Short: "Quick health check",
	Long: `Returns a quick health check suitable for monitoring.

Checks:
- Vault accessibility
- Profile store accessibility
- Token expiry status
- Cooldown status
- Coordinator connectivity (if configured)

Exit codes:
  0 - All healthy
  1 - Error running check
  2 - Health issues detected`,
	RunE: runRobotHealth,
}

var robotWatchCmd = &cobra.Command{
	Use:   "watch",
	Short: "Stream status changes",
	Long: `Streams status updates as newline-delimited JSON.

Each line is a complete JSON object with the current status.
Updates are emitted on changes or at the poll interval.

Use --interval to set poll interval (default 5s).
Use --provider to filter to a specific provider.`,
	RunE: runRobotWatch,
}

// robotOutput writes a RobotOutput to stdout.
func robotOutput(cmd *cobra.Command, output RobotOutput) error {
	output.Timestamp = time.Now().UTC().Format(time.RFC3339)
	enc := json.NewEncoder(cmd.OutOrStdout())
	return enc.Encode(output)
}

// robotError creates an error output.
func robotError(cmd *cobra.Command, command string, code, message string, details string, suggestions []string) error {
	output := RobotOutput{
		Success: false,
		Command: command,
		Error: &RobotError{
			Code:    code,
			Message: message,
			Details: details,
		},
		Suggestions: suggestions,
	}
	robotOutput(cmd, output)
	return fmt.Errorf("%s: %s", code, message)
}

func runRobotStatus(cmd *cobra.Command, args []string) error {
	start := time.Now()
	providerFilter, _ := cmd.Flags().GetString("provider")
	compact, _ := cmd.Flags().GetBool("compact")
	includeCoords, _ := cmd.Flags().GetBool("include-coordinators")

	// Determine which providers to check
	providersToCheck := supportedTools()
	if len(args) > 0 {
		providerFilter = strings.ToLower(args[0])
	}
	if providerFilter != "" {
		if _, ok := tools[providerFilter]; !ok {
			return robotError(cmd, "status", "INVALID_PROVIDER",
				fmt.Sprintf("unknown provider: %s", providerFilter),
				"valid providers: "+supportedToolsList(),
				[]string{"caam robot status claude", "caam robot status codex", "caam robot status gemini"})
		}
		providersToCheck = []string{providerFilter}
	}

	data := RobotStatusData{
		Version:      version.Version,
		Capabilities: version.Capabilities(),
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		VaultPath:    authfile.DefaultVaultPath(),
		Providers:    make([]RobotProviderInfo, 0, len(providersToCheck)),
	}

	if configDir, err := os.UserConfigDir(); err == nil {
		data.ConfigPath = filepath.Join(configDir, "caam")
	}

	var suggestions []string

	var usableProfiles int
	for _, tool := range providersToCheck {
		provInfo := buildProviderInfo(tool, compact)
		data.Providers = append(data.Providers, provInfo)

		// Update summary
		data.Summary.TotalProfiles += len(provInfo.Profiles)
		if provInfo.ActiveProfile != "" {
			data.Summary.ActiveProfiles++
		}
		for _, p := range provInfo.Profiles {
			if p.System {
				continue
			}
			isHealthy := p.Health.Status == "healthy"
			inCooldown := p.Cooldown != nil && p.Cooldown.Active

			if isHealthy {
				data.Summary.HealthyProfiles++
			}
			if inCooldown {
				data.Summary.CooldownProfiles++
			}
			// Unknown expiry on a real credential is not proof that the pool is
			// blocked. Preserve its unknown signal while counting it as a
			// possible launch candidate, as next and precheck do.
			usable := !inCooldown && (p.Health.LaunchUsable == nil || *p.Health.LaunchUsable)
			if usable {
				usableProfiles++
			}
			if p.Health.ExpiresAt != "" && !p.Health.Renewable {
				if exp, err := time.Parse(time.RFC3339, p.Health.ExpiresAt); err == nil {
					remaining := time.Until(exp)
					if remaining <= max(24*time.Hour, p.Health.ReloginWarningLead) {
						data.Summary.ExpiringSoon++
					}
					if remaining > 0 && p.Health.ReloginWarningLead > 0 && remaining <= p.Health.ReloginWarningLead {
						data.Summary.ReloginSoon++
					}
				}
			}
			if p.Recommendation != "" && p.Recommendation != "ready to activate" {
				suggestions = append(suggestions, p.Recommendation)
			}
		}
	}

	// Check if all profiles are blocked (cooldown or unhealthy)
	if data.Summary.TotalProfiles > 0 && usableProfiles == 0 {
		data.Summary.AllProfilesBlocked = true
		suggestions = append(suggestions, "All profiles are in cooldown or unhealthy. Consider adding a new profile or waiting for cooldown to expire.")
	}

	// Add suggestions based on status
	if data.Summary.ExpiringSoon > 0 {
		suggestions = append(suggestions, fmt.Sprintf("%d non-renewable profile(s) are inside their expiry warning window or have expired; log in again.", data.Summary.ExpiringSoon))
	}
	if data.Summary.ReloginSoon > 0 {
		suggestions = append(suggestions, fmt.Sprintf("%d session profile(s) need a new login before expiry; see each profile's recommendation.", data.Summary.ReloginSoon))
	}

	// Check coordinators if requested
	if includeCoords {
		data.Coordinators = checkCoordinators()
	}

	duration := time.Since(start)
	output := RobotOutput{
		Success:     true,
		Command:     "status",
		Data:        data,
		Suggestions: suggestions,
		Timing: &RobotTiming{
			StartedAt:  start.UTC().Format(time.RFC3339),
			DurationMs: duration.Milliseconds(),
		},
	}

	return robotOutput(cmd, output)
}

func buildProviderInfo(tool string, compact bool) RobotProviderInfo {
	info := RobotProviderInfo{
		ID:          tool,
		DisplayName: getProviderDisplayName(tool),
		Profiles:    []RobotProfileInfo{},
		AuthPaths:   []RobotAuthPath{},
	}

	// Check if logged in
	fileSet := tools[tool]()
	info.LoggedIn = authfile.HasAuthFiles(fileSet)

	// Get active profile
	if info.LoggedIn {
		if activeProfile, err := vault.ActiveProfile(fileSet); err == nil && activeProfile != "" {
			info.ActiveProfile = activeProfile
		}
	}

	// Get auth paths (unless compact)
	if !compact {
		for _, spec := range fileSet.Files {
			_, err := os.Stat(spec.Path)
			info.AuthPaths = append(info.AuthPaths, RobotAuthPath{
				Path:        spec.Path,
				Exists:      err == nil,
				Required:    spec.Required,
				Description: spec.Description,
			})
		}
	}

	// List profiles
	profiles, err := vault.List(tool)
	if err != nil {
		return info
	}

	db, _ := caamdb.Open()
	defer func() {
		if db != nil {
			db.Close()
		}
	}()

	for _, profileName := range profiles {
		pInfo := buildProfileInfo(tool, profileName, info.ActiveProfile, db, compact)
		info.Profiles = append(info.Profiles, pInfo)
	}

	return info
}

func buildProfileInfo(tool, profileName, activeProfile string, db *caamdb.DB, compact bool) RobotProfileInfo {
	pInfo := RobotProfileInfo{
		Name:   profileName,
		Active: profileName == activeProfile,
		System: authfile.IsSystemProfile(profileName),
	}

	// Get health info. For the active profile the live auth location is the
	// profile's real credential, so its expiry supersedes any stale vault
	// snapshot (PR #82).
	ph, credentialErr := readVaultProfileHealth(tool, profileName)
	id := getVaultIdentity(tool, profileName)
	applyIdentityToHealth(tool, profileName, ph, id)
	applyActiveCooldown(tool, profileName, ph)
	if pInfo.Active && credentialErr == nil {
		applyLiveExpiry(tool, ph)
	}
	status := health.CalculateStatus(ph)
	if credentialErr != nil {
		status = health.StatusCritical
	}

	pInfo.Health = RobotHealthInfo{
		Status:             status.String(),
		ErrorCount1h:       ph.ErrorCount1h,
		Signals:            health.CredentialSignals(ph, health.DefaultHealthConfig()),
		Renewable:          ph.CredentialRenewable(),
		ReloginWarningLead: ph.ReloginWarningLead,
	}

	if !ph.TokenExpiresAt.IsZero() {
		pInfo.Health.ExpiresAt = ph.TokenExpiresAt.Format(time.RFC3339)
		remaining := time.Until(ph.TokenExpiresAt)
		if remaining > 0 {
			pInfo.Health.ExpiresIn = robotFormatDuration(remaining)
		} else {
			pInfo.Health.ExpiresIn = "expired"
			if !ph.CredentialRenewable() && !ph.RateLimited(time.Now()) {
				pInfo.Health.Reason = "token expired"
			}
		}
	}

	// Compact output still carries the reason needed to act on its verdict.
	if status == health.StatusWarning || status == health.StatusCritical {
		pInfo.Health.Reason = getHealthReason(ph, status)
	}
	if credentialErr != nil {
		pInfo.Health.Reason = credentialErr.Error()
		pInfo.Health.Signals = invalidCredentialSignals()
	}

	// Get identity info
	if id != nil {
		if compact {
			pInfo.Email = id.Email
		} else {
			pInfo.Email = id.Email
			pInfo.PlanType = id.PlanType
		}
	}

	// Check cooldown
	if db != nil {
		now := time.Now()
		if cooldown, err := db.ActiveCooldown(tool, profileName, now); err == nil && cooldown != nil {
			remaining := cooldown.CooldownUntil.Sub(now)
			if remaining > 0 {
				pInfo.Cooldown = &RobotCooldown{
					Active:       true,
					Until:        cooldown.CooldownUntil.Format(time.RFC3339),
					RemainingMs:  remaining.Milliseconds(),
					RemainingStr: robotFormatDuration(remaining),
					Reason:       cooldown.Notes,
				}
			}
		}
	}

	// Generate recommendation (unless compact)
	if !compact {
		if credentialErr != nil {
			pInfo.Recommendation = fmt.Sprintf("log in with %s, then run 'caam backup %s %s' to save the credentials", tool, tool, profileName)
		} else {
			pInfo.Recommendation = health.FormatRecommendation(tool, profileName, ph)
		}
		if pInfo.Recommendation == "" {
			pInfo.Recommendation = generateRecommendation(pInfo)
		}
	}

	return pInfo
}

func getHealthReason(ph *health.ProfileHealth, status health.HealthStatus) string {
	// Use thresholds from health.DefaultHealthConfig()
	cfg := health.DefaultHealthConfig()

	// An active rate-limit cooldown is the operative constraint and must not
	// be reported as a token problem: the recorded expiry may be a stale
	// vault snapshot, and the cap clears on its own timer (PR #82).
	if now := time.Now(); ph.RateLimited(now) {
		reason := fmt.Sprintf("rate limited (resets in %s)", robotFormatDuration(ph.RateLimitedUntil.Sub(now)))
		// A known non-renewable session deadline still needs action: a
		// cooldown resetting cannot restore an expired Cursor login.
		if !ph.CredentialRenewable() && ph.ReloginWarningLead > 0 && !ph.TokenExpiresAt.IsZero() && ph.TokenExpiresAt.Sub(now) <= ph.ReloginWarningLead {
			if !ph.TokenExpiresAt.After(now) {
				return reason + "; session expired; login required"
			}
			return reason + "; session expiring soon; login required before expiry"
		}
		return reason
	}

	if status == health.StatusCritical {
		// The provider refused this credential (issue #108); its expiry
		// may still look days away, so say what actually has to happen.
		if ph.ProviderRejected() {
			reason := "provider rejected credential"
			if ph.ProviderRejection != "" {
				reason += " (" + ph.ProviderRejection + ")"
			}
			return reason + "; login required"
		}
		if !ph.CredentialRenewable() && !ph.TokenExpiresAt.IsZero() && time.Until(ph.TokenExpiresAt) <= 0 {
			if ph.ReloginWarningLead > 0 {
				return "session expired; login required"
			}
			return "token expired"
		}
		if ph.ErrorCount1h >= cfg.ErrorCountCritical {
			return fmt.Sprintf("high error rate (%d errors in 1h)", ph.ErrorCount1h)
		}
		if !ph.CredentialRenewable() && !ph.TokenExpiresAt.IsZero() && ph.ReloginWarningLead > 0 && time.Until(ph.TokenExpiresAt) <= ph.ReloginWarningLead {
			return "session expiring soon; login required before expiry"
		}
	}
	if status == health.StatusWarning {
		if !ph.CredentialRenewable() && !ph.TokenExpiresAt.IsZero() && ph.ReloginWarningLead > 0 && time.Until(ph.TokenExpiresAt) <= ph.ReloginWarningLead {
			return "session expiring soon; login required before expiry"
		}
		if !ph.CredentialRenewable() && !ph.TokenExpiresAt.IsZero() && time.Until(ph.TokenExpiresAt) < 24*time.Hour {
			return "token expiring soon"
		}
		if ph.ErrorCount1h >= cfg.ErrorCountWarning {
			return fmt.Sprintf("elevated error rate (%d errors in 1h)", ph.ErrorCount1h)
		}
	}
	return ""
}

func generateRecommendation(p RobotProfileInfo) string {
	if p.Cooldown != nil && p.Cooldown.Active {
		return fmt.Sprintf("wait for cooldown (%s remaining)", p.Cooldown.RemainingStr)
	}
	if p.Health.Status == "critical" {
		if p.Health.LoginRequired != nil && *p.Health.LoginRequired {
			return "log in again"
		}
		if strings.Contains(p.Health.Reason, "login required") {
			return "log in again"
		}
		if strings.Contains(p.Health.Reason, "expired") {
			return "refresh token required"
		}
		return "investigate errors before use"
	}
	if p.Health.Status == "warning" {
		if strings.Contains(p.Health.Reason, "login required") {
			return "log in again before session expiry"
		}
		if strings.Contains(p.Health.Reason, "expiring") {
			return "consider refreshing token soon"
		}
	}
	if p.Health.Status == "healthy" && !p.Active {
		return "ready to activate"
	}
	return ""
}

func robotFormatDuration(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	if d < 24*time.Hour {
		h := int(d.Hours())
		m := int(d.Minutes()) % 60
		if m > 0 {
			return fmt.Sprintf("%dh%dm", h, m)
		}
		return fmt.Sprintf("%dh", h)
	}
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	if hours > 0 {
		return fmt.Sprintf("%dd%dh", days, hours)
	}
	return fmt.Sprintf("%dd", days)
}

// checkCoordinators probes this host's coordinator (from its config file,
// with its token) and every coordinator in the local auth-agent config
// (through its SSH tunnel when configured), concurrently.
func checkCoordinators() []RobotCoordinator {
	type target struct {
		source   string
		endpoint *agent.CoordinatorEndpoint
	}
	var targets []target

	if dir, err := os.UserConfigDir(); err == nil {
		if fc, err := coordinator.LoadFileConfig(filepath.Join(dir, "caam", "coordinator.json")); err == nil {
			bind := strings.TrimSpace(fc.Bind)
			if bind == "" || bind == "0.0.0.0" || bind == "::" {
				bind = coordinator.DefaultBindAddress
			}
			port := fc.Port
			if port == 0 {
				port = 7890
			}
			targets = append(targets, target{"local", &agent.CoordinatorEndpoint{
				Name: "local", URL: "http://" + coordinator.ListenAddress(bind, port), Token: fc.AuthToken,
			}})
		}
	}
	if fc, err := agent.LoadFileConfig(agent.DefaultConfigPath()); err == nil {
		for _, c := range fc.Coordinators {
			if c != nil {
				targets = append(targets, target{"agent", c})
			}
		}
		if len(fc.Coordinators) == 0 && (fc.CoordinatorURL != "" || fc.Coordinator != "") {
			url := firstNonEmpty(fc.CoordinatorURL, fc.Coordinator)
			targets = append(targets, target{"agent", &agent.CoordinatorEndpoint{Name: "coordinator", URL: url, Token: fc.CoordinatorToken}})
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	coords := make([]RobotCoordinator, len(targets))
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(i int, t target) {
			defer wg.Done()
			defer t.endpoint.Close()
			probe := t.endpoint.Probe(ctx)
			coords[i] = RobotCoordinator{
				Name:      t.endpoint.Name,
				URL:       t.endpoint.URL,
				Transport: t.endpoint.Transport(),
				Source:    t.source,
				Healthy:   probe.Healthy,
				Latency:   probe.Latency.Milliseconds(),
				Backend:   probe.Backend,
				Panes:     probe.PaneCount,
				Pending:   probe.PendingAuths,
				Error:     probe.Error,
			}
		}(i, t)
	}
	wg.Wait()
	return coords
}

func runRobotNext(cmd *cobra.Command, args []string) error {
	start := time.Now()
	provider := strings.ToLower(args[0])

	if _, ok := tools[provider]; !ok {
		return robotError(cmd, "next", "INVALID_PROVIDER",
			fmt.Sprintf("unknown provider: %s", provider),
			"valid providers: codex, claude, gemini",
			nil)
	}

	strategy, _ := cmd.Flags().GetString("strategy")
	includeCooldown, _ := cmd.Flags().GetBool("include-cooldown")

	// Get all profiles for this provider
	profiles, err := vault.List(provider)
	if err != nil {
		return robotError(cmd, "next", "VAULT_ERROR",
			"failed to list profiles",
			err.Error(),
			[]string{"caam robot status " + provider})
	}

	if len(profiles) == 0 {
		return robotError(cmd, "next", "NO_PROFILES",
			fmt.Sprintf("no profiles found for %s", provider),
			"",
			[]string{
				"caam backup " + provider + " <profile-name>",
				"caam auth import " + provider,
			})
	}

	db, _ := caamdb.Open()
	defer func() {
		if db != nil {
			db.Close()
		}
	}()

	// Score each profile
	type scoredProfile struct {
		name    string
		score   float64
		reasons []string
		info    RobotProfileInfo
	}

	var scored []scoredProfile
	now := time.Now()

	for _, profileName := range profiles {
		if authfile.IsSystemProfile(profileName) {
			continue
		}
		pInfo := buildProfileInfo(provider, profileName, "", db, false)
		// Including cooldowns must never admit an absent, expired, or rejected
		// credential. Unknown expiry alone is not evidence of unusability.
		if pInfo.Health.LoginRequired != nil && *pInfo.Health.LoginRequired {
			continue
		}
		if !includeCooldown && pInfo.Health.LaunchUsable != nil && !*pInfo.Health.LaunchUsable {
			continue
		}

		// Skip profiles in cooldown unless requested
		if !includeCooldown && pInfo.Cooldown != nil && pInfo.Cooldown.Active {
			continue
		}

		sp := scoredProfile{
			name:    profileName,
			info:    pInfo,
			reasons: []string{},
		}

		// Calculate score (higher is better)
		switch pInfo.Health.Status {
		case "healthy":
			sp.score += 100
			sp.reasons = append(sp.reasons, "healthy status")
		case "warning":
			sp.score += 50
			sp.reasons = append(sp.reasons, "warning status")
		case "critical":
			sp.score += 10
			sp.reasons = append(sp.reasons, "critical status (not recommended)")
		default:
			sp.score += 30
		}

		// Cooldown penalty
		if pInfo.Cooldown != nil && pInfo.Cooldown.Active {
			sp.score -= 200
			sp.reasons = append(sp.reasons, fmt.Sprintf("in cooldown (%s remaining)", pInfo.Cooldown.RemainingStr))
		}

		// Error penalty
		if pInfo.Health.ErrorCount1h > 0 {
			sp.score -= float64(pInfo.Health.ErrorCount1h * 10)
			sp.reasons = append(sp.reasons, fmt.Sprintf("%d recent errors", pInfo.Health.ErrorCount1h))
		}

		// Token expiry consideration
		if pInfo.Health.ExpiresAt != "" && !pInfo.Health.Renewable {
			if exp, err := time.Parse(time.RFC3339, pInfo.Health.ExpiresAt); err == nil {
				remaining := exp.Sub(now)
				if remaining > 7*24*time.Hour {
					sp.score += 20
					sp.reasons = append(sp.reasons, "token valid for >7d")
				} else if remaining > 24*time.Hour {
					sp.score += 10
					sp.reasons = append(sp.reasons, fmt.Sprintf("token expires in %s", robotFormatDuration(remaining)))
				} else if remaining > 0 {
					sp.score -= 20
					sp.reasons = append(sp.reasons, fmt.Sprintf("token expiring soon (%s)", robotFormatDuration(remaining)))
				} else {
					sp.score -= 100
					sp.reasons = append(sp.reasons, "token expired")
				}
			}
		}

		// LRU bonus (strategy-dependent)
		if strategy == "lru" || strategy == "smart" {
			// Could check last used time here
			// For now, just slightly favor non-active profiles
			if !pInfo.Active {
				sp.score += 5
			}
		}

		scored = append(scored, sp)
	}

	if len(scored) == 0 {
		suggestions := []string{
			fmt.Sprintf("caam robot status %s", provider),
		}
		if !includeCooldown {
			suggestions = append(suggestions, "caam robot next "+provider+" --include-cooldown")
		}
		return robotError(cmd, "next", "ALL_BLOCKED",
			"all profiles are blocked or in cooldown",
			"",
			suggestions)
	}

	// Sort by score (descending)
	for i := 0; i < len(scored)-1; i++ {
		for j := i + 1; j < len(scored); j++ {
			if scored[j].score > scored[i].score {
				scored[i], scored[j] = scored[j], scored[i]
			}
		}
	}

	best := scored[0]
	data := RobotNextData{
		Provider: provider,
		Profile:  best.name,
		Score:    best.score,
		Reasons:  best.reasons,
		Command:  fmt.Sprintf("caam activate %s %s", provider, best.name),
	}

	// Include alternate if available
	if len(scored) > 1 {
		alt := scored[1]
		data.AlternateChoice = &RobotNextProfile{
			Provider: provider,
			Profile:  alt.name,
			Score:    alt.score,
			Reason:   strings.Join(alt.reasons, "; "),
		}
	}

	duration := time.Since(start)
	output := RobotOutput{
		Success: true,
		Command: "next",
		Data:    data,
		Timing: &RobotTiming{
			StartedAt:  start.UTC().Format(time.RFC3339),
			DurationMs: duration.Milliseconds(),
		},
	}

	return robotOutput(cmd, output)
}

func runRobotAct(cmd *cobra.Command, args []string) error {
	start := time.Now()
	action := strings.ToLower(args[0])
	provider := strings.ToLower(args[1])

	if _, ok := tools[provider]; !ok {
		return robotError(cmd, "act", "INVALID_PROVIDER",
			fmt.Sprintf("unknown provider: %s", provider),
			"valid providers: codex, claude, gemini",
			nil)
	}

	var result RobotActResult
	result.Action = action
	result.Provider = provider

	switch action {
	case "activate":
		if len(args) < 3 {
			return robotError(cmd, "act", "MISSING_PROFILE",
				"profile name required for activate",
				"usage: caam robot act activate <provider> <profile>",
				nil)
		}
		profile := args[2]
		result.Profile = profile

		fileSet := tools[provider]()
		switched, err := vault.Switch(fileSet, profile, loadSwitchOptions())
		if err != nil {
			return robotError(cmd, "act", "ACTIVATE_FAILED",
				fmt.Sprintf("failed to activate %s/%s", provider, profile),
				err.Error(),
				[]string{fmt.Sprintf("caam robot status %s", provider)})
		}
		result.OldProfile = switched.PreviousProfile
		result.AutoBackup = switched.AutoBackup
		result.ResnapshottedProfile = switched.ResnapshottedProfile
		result.KeptLive = switched.KeptLive
		result.Warnings = switched.Warnings

		result.Success = true
		result.Message = fmt.Sprintf("activated %s/%s", provider, profile)
		if switched.KeptLive {
			result.Message = fmt.Sprintf("kept live credentials for %s/%s", provider, profile)
		}

	case "refresh":
		if len(args) < 3 {
			return robotError(cmd, "act", "MISSING_PROFILE",
				"profile name required for refresh",
				"usage: caam robot act refresh <provider> <profile>", nil)
		}
		profile := args[2]
		result.Profile = profile
		if err := ensureVaultProfileDir(provider, profile); err != nil {
			return robotError(cmd, "act", "PROFILE_NOT_FOUND", "saved profile not found", err.Error(), nil)
		}
		if err := vault.ValidateProfileCredentials(tools[provider](), profile); err != nil {
			return robotError(cmd, "act", "REFRESH_FAILED", "saved credential is not usable for refresh", err.Error(), nil)
		}
		refreshErr := refresh.RefreshProfile(cmd.Context(), provider, profile, vault, healthStore, refresh.WithProfileStore(profileStore))
		if refreshErr != nil && !refresh.IsDeliveryIncomplete(refreshErr) {
			code := "REFRESH_FAILED"
			switch {
			case errors.Is(refreshErr, refresh.ErrUnsupported):
				code = "REFRESH_UNSUPPORTED"
			case refresh.IsSkipped(refreshErr):
				code = "REFRESH_SKIPPED"
			}
			return robotError(cmd, "act", code,
				fmt.Sprintf("credential was not refreshed for %s/%s", provider, profile),
				refreshErr.Error(), []string{fmt.Sprintf("caam robot validate %s %s", provider, profile)})
		}
		if refreshErr != nil {
			result.Warnings = append(result.Warnings, refreshErr.Error())
		}
		result.Success = true
		result.Message = fmt.Sprintf("refreshed %s/%s", provider, profile)

	case "cooldown":
		if len(args) < 3 {
			return robotError(cmd, "act", "MISSING_PROFILE",
				"profile name required for cooldown",
				"usage: caam robot act cooldown <provider> <profile> [duration]",
				nil)
		}
		profile := args[2]
		result.Profile = profile

		duration := 4 * time.Hour // default
		if len(args) >= 4 {
			if d, err := time.ParseDuration(args[3]); err == nil {
				duration = d
			}
		}

		db, err := caamdb.Open()
		if err != nil {
			return robotError(cmd, "act", "DB_ERROR",
				"failed to open database",
				err.Error(),
				nil)
		}
		defer db.Close()

		hitAt := time.Now()
		cooldownEvent, err := db.SetCooldown(provider, profile, hitAt, duration, "manual via robot act")
		if err != nil {
			return robotError(cmd, "act", "COOLDOWN_FAILED",
				"failed to set cooldown",
				err.Error(),
				nil)
		}

		result.Success = true
		result.Message = fmt.Sprintf("cooldown set until %s (%s)", cooldownEvent.CooldownUntil.Format(time.RFC3339), robotFormatDuration(duration))

	case "uncooldown":
		if len(args) < 3 {
			return robotError(cmd, "act", "MISSING_PROFILE",
				"profile name required for uncooldown",
				"usage: caam robot act uncooldown <provider> <profile>",
				nil)
		}
		profile := args[2]
		result.Profile = profile

		db, err := caamdb.Open()
		if err != nil {
			return robotError(cmd, "act", "DB_ERROR",
				"failed to open database",
				err.Error(),
				nil)
		}
		defer db.Close()

		if _, err := db.ClearCooldown(provider, profile); err != nil {
			return robotError(cmd, "act", "UNCOOLDOWN_FAILED",
				"failed to clear cooldown",
				err.Error(),
				nil)
		}

		result.Success = true
		result.Message = fmt.Sprintf("cleared cooldown for %s/%s", provider, profile)

	case "backup":
		fileSet := tools[provider]()
		if !authfile.HasAuthFiles(fileSet) {
			return robotError(cmd, "act", "NO_AUTH",
				fmt.Sprintf("no auth files found for %s", provider),
				"login first using the tool's login command",
				nil)
		}

		// An unnamed snapshot is a system backup, not another account eligible
		// for routing or a new active-profile identity.
		profile := "_backup_" + time.Now().Format("20060102_150405.000000000")
		if len(args) >= 3 {
			profile = args[2]
		}
		result.Profile = profile

		if err := vault.Backup(fileSet, profile); err != nil {
			return robotError(cmd, "act", "BACKUP_FAILED",
				"backup failed",
				err.Error(),
				nil)
		}

		result.Success = true
		result.Message = fmt.Sprintf("backed up to %s/%s", provider, profile)
		if provider == "claude" {
			result.Warnings = claudeBackupIdentityWarnings(vault.ProfilePath(provider, profile))
		}

	default:
		return robotError(cmd, "act", "INVALID_ACTION",
			fmt.Sprintf("unknown action: %s", action),
			"valid actions: activate, cooldown, uncooldown, refresh, backup",
			[]string{
				"caam robot act activate <provider> <profile>",
				"caam robot act cooldown <provider> <profile> [duration]",
				"caam robot act uncooldown <provider> <profile>",
				"caam robot act refresh <provider> <profile>",
				"caam robot act backup <provider> [profile]",
			})
	}

	duration := time.Since(start)
	output := RobotOutput{
		Success: result.Success,
		Command: "act",
		Data:    result,
		Timing: &RobotTiming{
			StartedAt:  start.UTC().Format(time.RFC3339),
			DurationMs: duration.Milliseconds(),
		},
	}

	return robotOutput(cmd, output)
}

func runRobotHealth(cmd *cobra.Command, args []string) error {
	start := time.Now()

	type HealthCheck struct {
		Name    string `json:"name"`
		Status  string `json:"status"` // ok, warning, error
		Message string `json:"message,omitempty"`
	}

	type HealthCheckResult struct {
		Overall     string        `json:"overall"` // healthy, degraded, unhealthy
		Checks      []HealthCheck `json:"checks"`
		Issues      []string      `json:"issues,omitempty"`
		Suggestions []string      `json:"suggestions,omitempty"`
	}

	result := HealthCheckResult{
		Overall: "healthy",
		Checks:  []HealthCheck{},
	}

	// Check vault
	vaultPath := vault.BasePath()
	if _, err := os.Stat(vaultPath); err == nil {
		result.Checks = append(result.Checks, HealthCheck{
			Name:   "vault",
			Status: "ok",
		})
	} else {
		result.Checks = append(result.Checks, HealthCheck{
			Name:    "vault",
			Status:  "error",
			Message: "vault directory not found",
		})
		result.Issues = append(result.Issues, "vault directory not accessible")
		result.Overall = "unhealthy"
	}

	// Check database
	if db, err := caamdb.Open(); err == nil {
		db.Close()
		result.Checks = append(result.Checks, HealthCheck{
			Name:   "database",
			Status: "ok",
		})
	} else {
		result.Checks = append(result.Checks, HealthCheck{
			Name:    "database",
			Status:  "error",
			Message: err.Error(),
		})
		result.Issues = append(result.Issues, "database not accessible")
		if result.Overall == "healthy" {
			result.Overall = "degraded"
		}
	}

	// Check each provider
	for _, tool := range supportedTools() {
		fileSetFn := tools[tool]
		if fileSetFn == nil {
			continue
		}
		profiles, err := vault.List(tool)
		if err != nil {
			continue
		}

		healthyCount := 0
		totalCount := 0
		activeProfile, _ := vault.ActiveProfile(fileSetFn())

		for _, profileName := range profiles {
			if authfile.IsSystemProfile(profileName) {
				continue
			}
			totalCount++
			pInfo := buildProfileInfo(tool, profileName, activeProfile, nil, false)
			if pInfo.Health.Status == "healthy" {
				healthyCount++
			} else if pInfo.Recommendation != "" {
				result.Suggestions = append(result.Suggestions, pInfo.Recommendation)
			}
		}

		if totalCount > 0 {
			if healthyCount == 0 {
				result.Checks = append(result.Checks, HealthCheck{
					Name:    tool,
					Status:  "warning",
					Message: fmt.Sprintf("0/%d profiles healthy", totalCount),
				})
				result.Issues = append(result.Issues, fmt.Sprintf("%s: no healthy profiles", tool))
				if result.Overall == "healthy" {
					result.Overall = "degraded"
				}
			} else if healthyCount < totalCount {
				result.Checks = append(result.Checks, HealthCheck{
					Name:    tool,
					Status:  "ok",
					Message: fmt.Sprintf("%d/%d profiles healthy", healthyCount, totalCount),
				})
			} else {
				result.Checks = append(result.Checks, HealthCheck{
					Name:   tool,
					Status: "ok",
				})
			}
		}
	}

	// Generate suggestions
	if len(result.Issues) > 0 {
		result.Suggestions = append(result.Suggestions, "caam robot status --include-coordinators")
		result.Suggestions = append(result.Suggestions, "caam doctor")
	}

	duration := time.Since(start)
	output := RobotOutput{
		Success: result.Overall != "unhealthy",
		Command: "health",
		Data:    result,
		Timing: &RobotTiming{
			StartedAt:  start.UTC().Format(time.RFC3339),
			DurationMs: duration.Milliseconds(),
		},
	}

	return robotOutput(cmd, output)
}

func runRobotWatch(cmd *cobra.Command, args []string) error {
	interval, _ := cmd.Flags().GetInt("interval")
	providerFilter, _ := cmd.Flags().GetString("provider")

	// Validate provider filter if specified
	if providerFilter != "" {
		providerFilter = strings.ToLower(providerFilter)
		if _, ok := tools[providerFilter]; !ok {
			return robotError(cmd, "watch", "INVALID_PROVIDER",
				fmt.Sprintf("unknown provider: %s", providerFilter),
				"valid providers: codex, claude, gemini",
				nil)
		}
	}

	if interval < 1 {
		interval = 1
	}

	ticker := time.NewTicker(time.Duration(interval) * time.Second)
	defer ticker.Stop()

	ctx := cmd.Context()

	// Emit initial status
	if err := emitWatchStatus(cmd, providerFilter); err != nil {
		return nil // Exit gracefully if we can't write output
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := emitWatchStatus(cmd, providerFilter); err != nil {
				return nil // Exit gracefully if stdout is closed
			}
		}
	}
}

func emitWatchStatus(cmd *cobra.Command, providerFilter string) error {
	providersToCheck := supportedTools()
	if providerFilter != "" {
		providersToCheck = []string{providerFilter}
	}

	type WatchEvent struct {
		Timestamp string              `json:"timestamp"`
		Providers []RobotProviderInfo `json:"providers"`
	}

	event := WatchEvent{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Providers: make([]RobotProviderInfo, 0),
	}

	for _, tool := range providersToCheck {
		event.Providers = append(event.Providers, buildProviderInfo(tool, true))
	}

	enc := json.NewEncoder(cmd.OutOrStdout())
	return enc.Encode(event)
}

// ============================================================================
// Quick Start Guide - Token-efficient markdown for coding agents
// ============================================================================

func runRobotQuickStart(cmd *cobra.Command, args []string) error {
	guide := `# caam robot - Agent Quick Start

## Core Commands (JSON output)
` + "```" + `
caam robot status              # Full system overview
caam robot status claude       # Single provider
caam robot next claude         # Best profile recommendation
caam robot limits claude       # Rate limits + burn rate
caam robot precheck claude     # Session planner
` + "```" + `

## Actions
` + "```" + `
caam robot act activate claude <profile>   # Switch profile
caam robot act cooldown claude <profile> 1h  # Set cooldown
caam robot act uncooldown claude <profile>   # Clear cooldown
caam robot act backup claude [name]          # Backup current auth
caam robot act refresh codex <profile>       # Refresh a CAAM-managed token
` + "```" + `

Claude and Grok renew through their own CLIs. A robot refresh request for an
unsupported credential returns REFRESH_UNSUPPORTED and a nonzero exit status.
Validation checks saved credentials locally by default. --active asks the
provider to verify the saved credential without activating or refreshing it.

## Diagnostics
` + "```" + `
caam robot health              # Quick health check
caam robot doctor              # Full diagnostics
caam robot validate claude     # Token validation
caam robot validate codex work --active --timeout 10s # Read-only provider probe
caam robot paths               # Auth file locations
caam robot history             # Recent activity
caam robot docs                # All commands/flags, exit and error codes, JSON Schemas
caam robot docs schemas ls     # JSON Schema for one output
` + "```" + `

## Configuration
` + "```" + `
caam robot config              # Show config
caam robot config set <k> <v>  # Set config value
` + "```" + `

## Response Format
All commands return:
` + "```json" + `
{
  "success": true|false,
  "command": "command_name",
  "timestamp": "RFC3339",
  "data": {...},
  "error": {"code": "ERROR_CODE", "message": "..."},
  "suggestions": ["helpful action commands"],
  "timing": {"duration_ms": 42}
}
` + "```" + `

## Error Codes
- INVALID_PROVIDER: Unknown provider (use: claude, codex, gemini)
- NO_PROFILES: No profiles exist for provider
- ALL_BLOCKED: No profile meets credential, cooldown, and requested quota checks
- INVALID_TIMEOUT: Provider request timeout must be positive
- QUOTA_UNAVAILABLE: No profile has measurable quota
- REQUEST_CANCELED: The caller canceled the operation
- MISSING_PROFILE: Profile name required
- VAULT_ERROR: Cannot access profile storage
- PROFILE_NOT_FOUND: The requested saved profile does not exist
- REFRESH_UNSUPPORTED: Renewal belongs to the native CLI or requires a new login
- REFRESH_SKIPPED: The saved credential cannot be safely refreshed
- VALIDATION_FAILED: One or more saved profiles failed passive validation
- VALIDATION_UNCONFIRMED: Provider acceptance was not established for every selected profile

## Typical Workflow
1. ` + "`caam robot precheck claude`" + ` - Plan session
2. ` + "`caam robot act activate claude <best>`" + ` - Switch
3. Work until rate limited...
4. ` + "`caam robot act cooldown claude <current> 1h`" + ` - Mark cooldown
5. ` + "`caam robot precheck claude`" + ` - Refresh quotas and choose the next account
6. Repeat from step 2
`
	fmt.Fprint(cmd.OutOrStdout(), guide)
	return nil
}

// ============================================================================
// New Robot Subcommands
// ============================================================================

var robotLimitsCmd = &cobra.Command{
	Use:   "limits <provider>",
	Short: "Fetch measured rate limits",
	Long: `Fetches real-time rate limit data from provider APIs.

Returns measured usage, applicable model restrictions, reset times, and
explicit quota availability. Unknown percentages are omitted, including an
inapplicable session window. With --forecast, a depletion estimate is included
only when an attributable percentage burn rate is available; otherwise
forecast_error explains why no estimate can be made. Reset times do not
guarantee that every allowance will be available afterward.`,
	Args: cobra.ExactArgs(1),
	RunE: runRobotLimits,
}

var robotPrecheckCmd = &cobra.Command{
	Use:   "precheck <provider>",
	Short: "Session planner with recommendations",
	Long: `Comprehensive session planner showing:
- Recommended profile with score breakdown
- Backup profiles in priority order
- Profiles in cooldown
- Measured quota diagnostics and alerts
- Quick action commands

By default, recommendations require both usable saved credentials and measured
available quota. --model applies the requested model's restrictions alongside
general quotas; an omitted model conservatively includes every scoped limit.
--no-fetch performs credential and cooldown checks only and reports
quota_checked=false; it does not read a quota cache.`,
	Args: cobra.ExactArgs(1),
	RunE: runRobotPrecheck,
}

var robotValidateCmd = &cobra.Command{
	Use:   "validate [provider] [profile]",
	Short: "Validate auth tokens",
	Long: `Validates authentication tokens.

Without arguments, validates all profiles.
With provider, validates all profiles for that provider.
With provider and profile, validates that specific profile.

By default, checks saved credential structure and expiry without network calls.
--active uses the same read-only provider probes as 'caam validate --active'
for saved Claude, Codex, and Gemini credentials. Each probe is bounded by
--timeout. Unsupported sources and inconclusive results are reported explicitly.
Only an accepted credential is valid in active mode; acceptance does not prove
refresh capability or launch readiness. No profile is activated or refreshed,
and credentials and health metadata are not changed.

Active summary counts separate rejected/invalid credentials from unconfirmed
probes. The outcomes map preserves every provider outcome. A canceled operation
returns REQUEST_CANCELED with any completed diagnostic rows.`,
	Args:              cobra.MaximumNArgs(2),
	PersistentPreRunE: initializeRobotValidationStores,
	RunE:              runRobotValidate,
}

var robotDoctorCmd = &cobra.Command{
	Use:   "doctor",
	Short: "Full system diagnostics",
	Long: `Runs comprehensive diagnostic checks:
- CLI tools installation
- Directory permissions
- Config validation
- Profile integrity
- Lock file status
- Auth file status`,
	RunE: runRobotDoctor,
}

var robotPathsCmd = &cobra.Command{
	Use:   "paths",
	Short: "Show all auth file paths",
	Long:  `Returns all auth file paths for all providers, with existence status.`,
	RunE:  runRobotPaths,
}

var robotHistoryCmd = &cobra.Command{
	Use:   "history",
	Short: "Recent activity log",
	Long: `Returns recent activity events from the database.

Use --days to specify how many days of history to fetch.
Use --limit to limit the number of events.`,
	RunE: runRobotHistory,
}

var robotConfigCmd = &cobra.Command{
	Use:   "config [set <key> <value>]",
	Short: "View or modify configuration",
	Long: `View or modify caam configuration.

Without arguments, returns full config as JSON.
With 'set <key> <value>', updates a config value.`,
	RunE: runRobotConfig,
}

func init() {
	rootCmd.AddCommand(robotCmd)
	robotCmd.AddCommand(robotStatusCmd)
	robotCmd.AddCommand(robotNextCmd)
	robotCmd.AddCommand(robotActCmd)
	robotCmd.AddCommand(robotHealthCmd)
	robotCmd.AddCommand(robotWatchCmd)
	robotCmd.AddCommand(robotLimitsCmd)
	robotCmd.AddCommand(robotPrecheckCmd)
	robotCmd.AddCommand(robotValidateCmd)
	robotCmd.AddCommand(robotDoctorCmd)
	robotCmd.AddCommand(robotPathsCmd)
	robotCmd.AddCommand(robotHistoryCmd)
	robotCmd.AddCommand(robotConfigCmd)

	// Status flags
	robotStatusCmd.Flags().String("provider", "", "filter to specific provider")
	robotStatusCmd.Flags().Bool("compact", false, "minimal output")
	robotStatusCmd.Flags().Bool("include-coordinators", false, "check coordinator status")

	// Next flags
	robotNextCmd.Flags().String("strategy", "smart", "selection strategy: smart, lru, random")
	robotNextCmd.Flags().Bool("include-cooldown", false, "include profiles in cooldown")

	// Watch flags
	robotWatchCmd.Flags().Int("interval", 5, "poll interval in seconds")
	robotWatchCmd.Flags().String("provider", "", "filter to specific provider")

	// Limits flags
	robotLimitsCmd.Flags().Bool("forecast", false, "include depletion forecasts")
	robotLimitsCmd.Flags().Duration("timeout", 30*time.Second, "quota API fetch timeout")
	robotLimitsCmd.Flags().String("model", "", "model whose quota restrictions apply")

	// Precheck flags
	robotPrecheckCmd.Flags().Duration("timeout", 30*time.Second, "API fetch timeout")
	robotPrecheckCmd.Flags().Bool("no-fetch", false, "skip quota API calls; plan from credential health and cooldowns only")
	robotPrecheckCmd.Flags().String("model", "", "model whose quota restrictions apply")

	// Validate flags
	robotValidateCmd.Flags().Bool("active", false, "verify saved credentials with the provider (read-only)")
	robotValidateCmd.Flags().Duration("timeout", 15*time.Second, "maximum time for each active provider verification")

	// Doctor flags
	robotDoctorCmd.Flags().Bool("fix", false, "attempt to fix issues")
	robotDoctorCmd.Flags().Bool("validate-tokens", false, "also validate auth tokens")

	// History flags
	robotHistoryCmd.Flags().Int("days", 7, "number of days of history")
	robotHistoryCmd.Flags().Int("limit", 50, "max events to return")
	robotHistoryCmd.Flags().String("provider", "", "filter to specific provider")
}

// RobotLimitsData contains rate limit information.
type RobotLimitsData struct {
	Provider     string               `json:"provider"`
	Model        string               `json:"model,omitempty"`
	QuotaChecked bool                 `json:"quota_checked"`
	Profiles     []RobotProfileLimits `json:"profiles"`
}

// RobotProfileLimits contains rate limits for a profile.
type RobotProfileLimits struct {
	Name               string           `json:"name"`
	AvailScore         int              `json:"availability_score"`
	QuotaKnown         bool             `json:"quota_known"`
	QuotaAvailable     bool             `json:"quota_available"`
	PrimaryPct         *float64         `json:"primary_percent,omitempty"`
	SecondaryPct       *float64         `json:"secondary_percent,omitempty"`
	BindingPct         *float64         `json:"binding_percent,omitempty"`
	Usage              *usage.UsageInfo `json:"usage,omitempty"`
	ResetsIn           string           `json:"resets_in,omitempty"`
	BurnRate           string           `json:"burn_rate,omitempty"`
	DepletesIn         string           `json:"depletes_in,omitempty"`
	ForecastConfidence *float64         `json:"forecast_confidence,omitempty"`
	ForecastError      string           `json:"forecast_error,omitempty"`
	Error              string           `json:"error,omitempty"`
	Recommendation     string           `json:"recommendation,omitempty"`
}

// fetchRobotUsage reads only the requested saved profiles. Missing credentials,
// unsupported providers, and failed reads remain explicit unknown rows rather
// than silently turning a requested quota check into credential-only planning.
func fetchRobotUsage(ctx context.Context, vaultDir, provider string, profiles []string, timeout time.Duration) map[string]*usage.UsageInfo {
	results := make(map[string]*usage.UsageInfo, len(profiles))
	for _, name := range profiles {
		if authfile.IsSystemProfile(name) {
			continue
		}
		results[name] = &usage.UsageInfo{
			Provider: provider, ProfileName: name, Source: usage.SourceAPI,
			FetchedAt: time.Now(), QuotaStatus: usage.QuotaUnavailable,
			Error: "no readable quota credential for saved profile",
		}
	}
	unavailable := func(reason string) {
		for _, info := range results {
			info.QuotaStatus = usage.QuotaUnavailable
			info.QuotaNote = reason
			info.Error = reason
		}
	}
	if len(results) == 0 {
		return results
	}
	if err := ctx.Err(); err != nil {
		unavailable(err.Error())
		return results
	}
	if !isLimitsProvider(provider) {
		unavailable("quota reads are not supported for this provider")
		return results
	}
	credentials, err := usage.LoadProfileCredentials(vaultDir, provider)
	if err != nil {
		unavailable("saved quota credentials could not be read")
		return results
	}
	selected := make(map[string]string, len(results))
	for name := range results {
		if token := credentials[name]; token != "" {
			selected[name] = token
		}
	}
	queryCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// The machine's local session logs do not identify these saved accounts.
	// Do not attach their shared burn rate to individual quota responses.
	fetcher := usage.NewMultiProfileFetcher()
	for _, result := range fetcher.FetchAllProfiles(queryCtx, provider, selected) {
		if _, requested := results[result.ProfileName]; requested && result.Provider == provider && result.Usage != nil {
			results[result.ProfileName] = result.Usage
		}
	}
	// Caller cancellation invalidates a recommendation for this operation.
	// A query deadline can still leave independently completed rows usable.
	if err := ctx.Err(); err != nil {
		unavailable(err.Error())
	}
	return results
}

// buildRobotProfileLimits keeps measured quota independent of forecastability.
// Diagnostic provider windows remain available even when the complete response
// is unusable for selection; only trustworthy rows acquire percentage fields.
func buildRobotProfileLimits(name string, info *usage.UsageInfo, model string, forecast bool) RobotProfileLimits {
	result := RobotProfileLimits{Name: name, Usage: info}
	if !info.NumericQuotaKnown() {
		result.Error = "numeric quota unavailable"
		if info != nil {
			if info.Error != "" {
				result.Error = info.Error
			} else if info.QuotaNote != "" {
				result.Error = info.QuotaNote
			}
		}
		result.Recommendation = "quota unavailable; refresh before choosing this profile"
		return result
	}
	percent := func(window *usage.UsageWindow) *float64 {
		if window == nil {
			return nil
		}
		value := math.Max(window.Utilization*100, float64(window.UsedPercent))
		return &value
	}
	result.QuotaKnown = true
	result.QuotaAvailable = !info.IsNearLimitForModel(1, model)
	result.AvailScore = info.AvailabilityScoreForModel(model)
	result.PrimaryPct = percent(info.PrimaryWindow)
	result.SecondaryPct = percent(info.SecondaryWindow)
	result.BindingPct = percent(info.MostConstrainedWindowForModel(model))
	if reset := info.EarliestResetForModel(model); !reset.IsZero() {
		if remaining := time.Until(reset); remaining > 0 {
			result.ResetsIn = robotFormatDuration(remaining)
		}
	}
	if result.QuotaAvailable {
		result.Recommendation = "measured quota available"
	} else {
		result.Recommendation = "applicable quota exhausted; refresh after reset before choosing this profile"
	}
	if forecast {
		pred := prediction.NewPredictionEngine(prediction.WithModel(model)).Predict(context.Background(), info)
		if pred.IsValid() && pred.TimeToDepletion > 0 {
			result.DepletesIn = robotFormatDuration(pred.TimeToDepletion)
			result.ForecastConfidence = &pred.Confidence
			if pred.BurnRate != nil {
				result.BurnRate = fmt.Sprintf("%.2f%%/hour", pred.BurnRate.PercentPerHour)
			}
		} else {
			result.ForecastError = pred.Error
		}
	}
	return result
}

func runRobotLimits(cmd *cobra.Command, args []string) error {
	start := time.Now()
	provider := strings.ToLower(args[0])
	timeout, _ := cmd.Flags().GetDuration("timeout")
	model, _ := cmd.Flags().GetString("model")
	model = strings.TrimSpace(model)
	forecast, _ := cmd.Flags().GetBool("forecast")

	if _, ok := tools[provider]; !ok {
		return robotError(cmd, "limits", "INVALID_PROVIDER",
			fmt.Sprintf("unknown provider: %s", provider),
			"valid providers: codex, claude, gemini",
			nil)
	}

	if timeout <= 0 {
		return robotError(cmd, "limits", "INVALID_TIMEOUT", "quota timeout must be positive", "", nil)
	}

	profiles, err := vault.List(provider)
	if err != nil {
		return robotError(cmd, "limits", "VAULT_ERROR",
			"failed to list profiles",
			err.Error(),
			nil)
	}

	userProfiles := profiles[:0]
	for _, name := range profiles {
		if !authfile.IsSystemProfile(name) {
			userProfiles = append(userProfiles, name)
		}
	}
	profiles = userProfiles
	if len(profiles) == 0 {
		return robotError(cmd, "limits", "NO_PROFILES",
			fmt.Sprintf("no profiles found for %s", provider),
			"",
			[]string{fmt.Sprintf("caam backup %s <name>", provider)})
	}

	data := RobotLimitsData{
		Provider:     provider,
		Model:        model,
		QuotaChecked: true,
		Profiles:     make([]RobotProfileLimits, 0, len(profiles)),
	}

	usageMap := fetchRobotUsage(cmd.Context(), vault.BasePath(), provider, profiles, timeout)
	known := 0
	for _, profileName := range profiles {
		limits := buildRobotProfileLimits(profileName, usageMap[profileName], model, forecast)
		if limits.QuotaKnown {
			known++
		}
		data.Profiles = append(data.Profiles, limits)
	}

	duration := time.Since(start)
	output := RobotOutput{
		Success: known > 0 && cmd.Context().Err() == nil,
		Command: "limits",
		Data:    data,
		Timing: &RobotTiming{
			StartedAt:  start.UTC().Format(time.RFC3339),
			DurationMs: duration.Milliseconds(),
		},
	}

	if !output.Success {
		output.Error = &RobotError{Code: "QUOTA_UNAVAILABLE", Message: "no profile has measurable quota"}
		if err := cmd.Context().Err(); err != nil {
			output.Error = &RobotError{Code: "REQUEST_CANCELED", Message: err.Error()}
		}
	}
	if err := robotOutput(cmd, output); err != nil {
		return err
	}
	if !output.Success {
		return errors.New(output.Error.Message)
	}
	return nil
}

// RobotPrecheckData contains session planning data.
type RobotPrecheckData struct {
	Provider     string                 `json:"provider"`
	Model        string                 `json:"model,omitempty"`
	QuotaChecked bool                   `json:"quota_checked"`
	Recommended  *RobotPrecheckProfile  `json:"recommended,omitempty"`
	Backups      []RobotPrecheckProfile `json:"backups"`
	Blocked      []RobotPrecheckProfile `json:"blocked"`
	InCooldown   []RobotCooldownProfile `json:"in_cooldown"`
	Alerts       []RobotPrecheckAlert   `json:"alerts,omitempty"`
	Summary      RobotPrecheckSummary   `json:"summary"`
	Commands     RobotPrecheckCommands  `json:"commands"`
}

// RobotPrecheckProfile is a profile with recommendation data.
type RobotPrecheckProfile struct {
	Name       string              `json:"name"`
	Score      float64             `json:"score"`
	Health     string              `json:"health"`
	Reasons    []string            `json:"reasons"`
	PoolStatus string              `json:"pool_status,omitempty"`
	Quota      *RobotProfileLimits `json:"quota,omitempty"`
}

// RobotCooldownProfile is a profile in cooldown.
type RobotCooldownProfile struct {
	Name      string `json:"name"`
	Remaining string `json:"remaining"`
	Until     string `json:"until"`
}

// RobotPrecheckAlert is an alert for the precheck.
type RobotPrecheckAlert struct {
	Type    string `json:"type"`
	Message string `json:"message"`
	Urgency string `json:"urgency"`
	Action  string `json:"action,omitempty"`
}

// RobotPrecheckSummary contains aggregate info.
type RobotPrecheckSummary struct {
	Total      int `json:"total_profiles"`
	Ready      int `json:"ready_profiles"`
	InCooldown int `json:"in_cooldown"`
	Healthy    int `json:"healthy"`
	Warning    int `json:"warning"`
	Critical   int `json:"critical"`
}

// RobotPrecheckCommands contains suggested commands.
type RobotPrecheckCommands struct {
	Activate string `json:"activate,omitempty"`
	Next     string `json:"next"`
	Run      string `json:"run"`
}

func runRobotPrecheck(cmd *cobra.Command, args []string) error {
	start := time.Now()
	provider := strings.ToLower(args[0])
	noFetch, _ := cmd.Flags().GetBool("no-fetch")
	timeout, _ := cmd.Flags().GetDuration("timeout")
	model, _ := cmd.Flags().GetString("model")
	model = strings.TrimSpace(model)

	if _, ok := tools[provider]; !ok {
		return robotError(cmd, "precheck", "INVALID_PROVIDER",
			fmt.Sprintf("unknown provider: %s", provider),
			"valid providers: codex, claude, gemini",
			nil)
	}

	if !noFetch && timeout <= 0 {
		return robotError(cmd, "precheck", "INVALID_TIMEOUT", "quota timeout must be positive", "", nil)
	}

	profiles, err := vault.List(provider)
	if err != nil {
		return robotError(cmd, "precheck", "VAULT_ERROR",
			"failed to list profiles", err.Error(), nil)
	}

	if len(profiles) == 0 {
		return robotError(cmd, "precheck", "NO_PROFILES",
			fmt.Sprintf("no profiles found for %s", provider),
			"",
			[]string{fmt.Sprintf("caam backup %s <name>", provider)})
	}

	db, _ := caamdb.Open()
	defer func() {
		if db != nil {
			db.Close()
		}
	}()

	data := RobotPrecheckData{
		Provider:     provider,
		Model:        model,
		QuotaChecked: !noFetch,
		Backups:      make([]RobotPrecheckProfile, 0),
		Blocked:      make([]RobotPrecheckProfile, 0),
		InCooldown:   make([]RobotCooldownProfile, 0),
		Commands: RobotPrecheckCommands{
			Next: fmt.Sprintf("caam robot next %s", provider),
		},
	}
	if !noFetch {
		data.Commands.Next = fmt.Sprintf("caam robot precheck %s", provider)
		if model != "" {
			data.Commands.Next += " --model " + shellQuote(model)
		}
	}

	now := time.Now()
	candidates := make([]RobotPrecheckProfile, 0, len(profiles))
	candidateNames := make([]string, 0, len(profiles))

	for _, profileName := range profiles {
		if authfile.IsSystemProfile(profileName) {
			continue
		}

		data.Summary.Total++

		// Check cooldown
		if db != nil {
			if ev, err := db.ActiveCooldown(provider, profileName, now); err == nil && ev != nil {
				remaining := time.Until(ev.CooldownUntil)
				if remaining > 0 {
					data.InCooldown = append(data.InCooldown, RobotCooldownProfile{
						Name:      profileName,
						Remaining: robotFormatDuration(remaining),
						Until:     ev.CooldownUntil.Format(time.RFC3339),
					})
					data.Summary.InCooldown++
					continue
				}
			}
		}

		// Use the same checked credentials and launch signals as robot next.
		pInfo := buildProfileInfo(provider, profileName, "", db, false)

		rec := RobotPrecheckProfile{
			Name:    profileName,
			Health:  pInfo.Health.Status,
			Reasons: []string{},
		}

		// Calculate score
		switch pInfo.Health.Status {
		case "healthy":
			rec.Score = 100
			rec.Reasons = append(rec.Reasons, "+healthy status")
			data.Summary.Healthy++
		case "warning":
			rec.Score = 50
			rec.Reasons = append(rec.Reasons, "-warning status")
			data.Summary.Warning++
		case "critical":
			rec.Score = 10
			rec.Reasons = append(rec.Reasons, "-critical status")
			data.Summary.Critical++
		default:
			rec.Score = 30
		}
		if pInfo.Health.Reason != "" {
			rec.Reasons = append(rec.Reasons, pInfo.Health.Reason)
		}
		if (pInfo.Health.LoginRequired != nil && *pInfo.Health.LoginRequired) ||
			(pInfo.Health.LaunchUsable != nil && !*pInfo.Health.LaunchUsable) {
			data.Blocked = append(data.Blocked, rec)
			continue
		}
		candidates = append(candidates, rec)
		candidateNames = append(candidateNames, profileName)
	}

	var usageMap map[string]*usage.UsageInfo
	if !noFetch {
		usageMap = fetchRobotUsage(cmd.Context(), vault.BasePath(), provider, candidateNames, timeout)
	}
	for _, rec := range candidates {
		if !noFetch {
			info := usageMap[rec.Name]
			quota := buildRobotProfileLimits(rec.Name, info, model, false)
			rec.Quota = &quota
			_, quotaErr := rotation.QuotaCandidates(provider, []string{rec.Name}, map[string]*rotation.UsageInfo{
				rec.Name: toRotationUsageInfo(rec.Name, info, model),
			})
			if quotaErr != nil {
				reason := quota.Recommendation
				if quota.Error != "" {
					reason = quota.Error
				}
				rec.Reasons = append(rec.Reasons, reason)
				data.Blocked = append(data.Blocked, rec)
				continue
			}
			rec.Score = (rec.Score + float64(quota.AvailScore)) / 2
			rec.Reasons = append(rec.Reasons, fmt.Sprintf("measured quota availability score: %d/100", quota.AvailScore))
		}
		if err := cmd.Context().Err(); err != nil {
			rec.Reasons = append(rec.Reasons, err.Error())
			data.Blocked = append(data.Blocked, rec)
			continue
		}

		data.Summary.Ready++

		if data.Recommended == nil || rec.Score > data.Recommended.Score {
			if data.Recommended != nil {
				data.Backups = append(data.Backups, *data.Recommended)
			}
			data.Recommended = &rec
		} else {
			data.Backups = append(data.Backups, rec)
		}
	}
	// Cancellation can arrive after an earlier candidate was ranked. Do not
	// leave that recommendation in an unsuccessful command's JSON envelope.
	if err := cmd.Context().Err(); err != nil {
		if data.Recommended != nil {
			data.Backups = append(data.Backups, *data.Recommended)
			data.Recommended = nil
		}
		for _, rec := range data.Backups {
			rec.Reasons = append(rec.Reasons, err.Error())
			data.Blocked = append(data.Blocked, rec)
		}
		data.Backups = make([]RobotPrecheckProfile, 0)
		data.Summary.Ready = 0
	}

	sort.SliceStable(data.Backups, func(i, j int) bool { return data.Backups[i].Score > data.Backups[j].Score })

	if data.Recommended != nil {
		data.Commands.Activate = fmt.Sprintf("caam robot act activate %s %s", provider, shellQuote(data.Recommended.Name))
		data.Commands.Run = fmt.Sprintf("caam run %s", provider)
		if !noFetch {
			data.Commands.Run += " --precheck"
		}
		data.Commands.Run += " --"
		if model != "" {
			// run reads the model from the arguments forwarded to the native CLI.
			data.Commands.Run += " --model " + shellQuote(model)
		}
		data.Commands.Run += " <args>"
	}

	// Generate alerts
	if data.Summary.Ready == 0 {
		data.Alerts = append(data.Alerts, RobotPrecheckAlert{
			Type:    "all_blocked",
			Message: "no saved profile is ready to launch",
			Urgency: "high",
			Action:  "check credential validation, quota diagnostics, and cooldowns, or save a new login",
		})
	}
	if data.Summary.Critical > 0 {
		data.Alerts = append(data.Alerts, RobotPrecheckAlert{
			Type:    "critical_profiles",
			Message: fmt.Sprintf("%d profile(s) in critical status", data.Summary.Critical),
			Urgency: "medium",
			Action:  "run 'caam robot doctor' for diagnostics",
		})
	}

	duration := time.Since(start)
	output := RobotOutput{
		Success: data.Recommended != nil,
		Command: "precheck",
		Data:    data,
		Timing: &RobotTiming{
			StartedAt:  start.UTC().Format(time.RFC3339),
			DurationMs: duration.Milliseconds(),
		},
	}
	if !output.Success {
		output.Error = &RobotError{Code: "ALL_BLOCKED", Message: "no saved profile is ready to launch"}
		if err := cmd.Context().Err(); err != nil {
			output.Error = &RobotError{Code: "REQUEST_CANCELED", Message: err.Error()}
		}
	}

	if err := robotOutput(cmd, output); err != nil {
		return err
	}
	if !output.Success {
		return errors.New(output.Error.Message)
	}
	return nil
}

// RobotValidateData contains validation results.
type RobotValidateData struct {
	Method   string                `json:"method"`
	Profiles []RobotValidateResult `json:"profiles"`
	Summary  RobotValidateSummary  `json:"summary"`
}

// RobotValidateResult is a single validation result.
type RobotValidateResult struct {
	ValidationOutput
	ExpiresIn string `json:"expires_in,omitempty"`
}

// RobotValidateSummary contains validation summary.
type RobotValidateSummary struct {
	Total       int            `json:"total"`
	Valid       int            `json:"valid"`
	Invalid     int            `json:"invalid"`
	Unconfirmed int            `json:"unconfirmed,omitempty"`
	Outcomes    map[string]int `json:"outcomes,omitempty"`
}

func initializeRobotValidationStores(cmd *cobra.Command, args []string) error {
	// Use the inspection-only initialization, not root's startup migration.
	if err := initializeValidationStores(cmd, args); err != nil {
		if outputErr := robotOutput(cmd, RobotOutput{
			Command: "validate",
			Error:   &RobotError{Code: "REQUEST_CANCELED", Message: err.Error()},
		}); outputErr != nil {
			return outputErr
		}
		return err
	}
	return nil
}

func runRobotValidate(cmd *cobra.Command, args []string) error {
	start := time.Now()
	active, _ := cmd.Flags().GetBool("active")
	timeout, _ := cmd.Flags().GetDuration("timeout")
	if active && timeout <= 0 {
		return robotError(cmd, "validate", "INVALID_TIMEOUT",
			"provider verification timeout must be positive", "use --timeout with a duration greater than zero", nil)
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}

	var providersToCheck []string
	var profileFilter string

	if len(args) >= 1 {
		tool := strings.ToLower(args[0])
		if _, ok := tools[tool]; !ok {
			return robotError(cmd, "validate", "INVALID_PROVIDER",
				fmt.Sprintf("unknown provider: %s", tool),
				"valid providers: "+supportedToolsList(),
				nil)
		}
		providersToCheck = []string{tool}
		if len(args) >= 2 {
			profileFilter = args[1]
		}
	} else {
		providersToCheck = supportedTools()
	}

	data := RobotValidateData{
		Method:   "passive",
		Profiles: make([]RobotValidateResult, 0),
	}
	if active {
		data.Method = "active"
		data.Summary.Outcomes = make(map[string]int)
	}

	for _, tool := range providersToCheck {
		if ctx.Err() != nil {
			break
		}
		profiles, err := vault.List(tool)
		if err != nil {
			return robotError(cmd, "validate", "VAULT_ERROR", "failed to list profiles", err.Error(), nil)
		}
		sort.Strings(profiles)

		for _, profileName := range profiles {
			if ctx.Err() != nil {
				break
			}
			if authfile.IsSystemProfile(profileName) {
				continue
			}
			if profileFilter != "" && profileName != profileFilter {
				continue
			}

			var validation ValidationOutput
			var expiresAt time.Time
			if active {
				validation = validateVaultProfileActive(ctx, tool, profileName, timeout)
				expiresAt, _ = time.Parse(time.RFC3339, validation.ExpiresAt)
			} else {
				var ph *health.ProfileHealth
				validation, ph = validateVaultProfile(tool, profileName)
				validation.ExpiresAt = ""
				if ph != nil {
					expiresAt = ph.TokenExpiresAt
				}
				if !expiresAt.IsZero() {
					validation.ExpiresAt = expiresAt.Format(time.RFC3339)
				}
			}
			result := RobotValidateResult{ValidationOutput: validation}
			if !expiresAt.IsZero() {
				remaining := time.Until(expiresAt)
				if remaining > 0 {
					result.ExpiresIn = robotFormatDuration(remaining)
				} else {
					result.ExpiresIn = "expired"
				}
			}
			if result.Valid {
				data.Summary.Valid++
			} else if active && result.Outcome != provider.VerificationRejected && result.Outcome != provider.VerificationInvalid {
				data.Summary.Unconfirmed++
			} else {
				data.Summary.Invalid++
			}
			if active {
				data.Summary.Outcomes[result.Outcome]++
			}

			data.Summary.Total++
			data.Profiles = append(data.Profiles, result)
		}
	}
	if profileFilter != "" && data.Summary.Total == 0 && ctx.Err() == nil {
		return robotError(cmd, "validate", "PROFILE_NOT_FOUND", "saved profile not found",
			fmt.Sprintf("no saved profile %s/%s", providersToCheck[0], profileFilter), nil)
	}

	duration := time.Since(start)
	output := RobotOutput{
		Success: data.Summary.Valid == data.Summary.Total && ctx.Err() == nil,
		Command: "validate",
		Data:    data,
		Timing: &RobotTiming{
			StartedAt:  start.UTC().Format(time.RFC3339),
			DurationMs: duration.Milliseconds(),
		},
	}
	var validationErr error
	if err := ctx.Err(); err != nil {
		validationErr = err
		output.Error = &RobotError{Code: "REQUEST_CANCELED", Message: err.Error()}
	} else if !output.Success {
		if active {
			output.Error = &RobotError{
				Code: "VALIDATION_UNCONFIRMED", Message: "provider acceptance was not established for every selected profile",
				Details: "inspect each outcome; unsupported or unavailable probes do not establish credential rejection",
			}
		} else {
			output.Error = &RobotError{Code: "VALIDATION_FAILED", Message: fmt.Sprintf("%d saved profile(s) failed passive validation", data.Summary.Invalid)}
		}
		validationErr = errors.New(output.Error.Message)
	}

	if err := robotOutput(cmd, output); err != nil {
		return err
	}
	return validationErr
}

func runRobotDoctor(cmd *cobra.Command, args []string) error {
	start := time.Now()
	fix, _ := cmd.Flags().GetBool("fix")
	validateTokens, _ := cmd.Flags().GetBool("validate-tokens")

	report := runDoctorChecks(fix, validateTokens, false, false)

	duration := time.Since(start)
	output := RobotOutput{
		Success: report.OverallOK,
		Command: "doctor",
		Data:    report,
		Timing: &RobotTiming{
			StartedAt:  start.UTC().Format(time.RFC3339),
			DurationMs: duration.Milliseconds(),
		},
	}

	if !report.OverallOK {
		output.Suggestions = []string{
			"caam robot doctor --fix",
			"caam doctor --fix",
		}
	}

	return robotOutput(cmd, output)
}

// RobotPathsData contains auth file paths.
type RobotPathsData struct {
	VaultPath  string               `json:"vault_path"`
	ConfigPath string               `json:"config_path"`
	Providers  []RobotProviderPaths `json:"providers"`
}

// RobotProviderPaths contains paths for a provider.
type RobotProviderPaths struct {
	ID    string          `json:"id"`
	Files []RobotFilePath `json:"files"`
}

// RobotFilePath is a single file path.
type RobotFilePath struct {
	Path        string `json:"path"`
	Exists      bool   `json:"exists"`
	Required    bool   `json:"required"`
	Description string `json:"description"`
}

func runRobotPaths(cmd *cobra.Command, args []string) error {
	start := time.Now()

	data := RobotPathsData{
		VaultPath: authfile.DefaultVaultPath(),
		Providers: make([]RobotProviderPaths, 0),
	}

	configDir, err := os.UserConfigDir()
	if err == nil {
		data.ConfigPath = filepath.Join(configDir, "caam", "config.json")
	}

	for tool, getFileSet := range tools {
		fileSet := getFileSet()
		provPaths := RobotProviderPaths{
			ID:    tool,
			Files: make([]RobotFilePath, 0),
		}

		for _, spec := range fileSet.Files {
			_, err := os.Stat(spec.Path)
			provPaths.Files = append(provPaths.Files, RobotFilePath{
				Path:        spec.Path,
				Exists:      err == nil,
				Required:    spec.Required,
				Description: spec.Description,
			})
		}

		data.Providers = append(data.Providers, provPaths)
	}

	duration := time.Since(start)
	output := RobotOutput{
		Success: true,
		Command: "paths",
		Data:    data,
		Timing: &RobotTiming{
			StartedAt:  start.UTC().Format(time.RFC3339),
			DurationMs: duration.Milliseconds(),
		},
	}

	return robotOutput(cmd, output)
}

// RobotHistoryData contains activity history.
type RobotHistoryData struct {
	Since  string              `json:"since"`
	Events []RobotHistoryEvent `json:"events"`
	Count  int                 `json:"count"`
}

// RobotHistoryEvent is a single activity event.
type RobotHistoryEvent struct {
	Timestamp string `json:"timestamp"`
	Provider  string `json:"provider"`
	Profile   string `json:"profile"`
	Event     string `json:"event"`
	Duration  string `json:"duration,omitempty"`
	Notes     string `json:"notes,omitempty"`
}

func runRobotHistory(cmd *cobra.Command, args []string) error {
	start := time.Now()
	days, _ := cmd.Flags().GetInt("days")
	limit, _ := cmd.Flags().GetInt("limit")
	providerFilter, _ := cmd.Flags().GetString("provider")

	since := time.Now().Add(-time.Duration(days) * 24 * time.Hour)

	data := RobotHistoryData{
		Since:  since.Format(time.RFC3339),
		Events: make([]RobotHistoryEvent, 0),
	}

	db, err := caamdb.Open()
	if err != nil {
		return robotError(cmd, "history", "DB_ERROR",
			"failed to open database", err.Error(), nil)
	}
	defer db.Close()

	// Query activity log. Column set mirrors the non-robot `caam history`
	// path (internal/db ListRecentEvents): the activity_log table stores
	// free-form context in the `details` column (JSON), NOT a `notes` column.
	// Referencing a nonexistent column here previously made the query error
	// out; that error was swallowed and the command silently returned an empty
	// result. Surface any query/scan error instead so schema drift is loud.
	if db.Conn() != nil {
		query := `SELECT timestamp, provider, profile_name, event_type, COALESCE(duration_seconds, 0), COALESCE(details, '')
			FROM activity_log
			WHERE datetime(timestamp) >= datetime(?)
			ORDER BY datetime(timestamp) DESC
			LIMIT ?`
		rows, err := db.Conn().Query(query, since.UTC().Format("2006-01-02 15:04:05"), limit)
		if err != nil {
			return robotError(cmd, "history", "DB_ERROR",
				"failed to query activity log", err.Error(), nil)
		}
		defer rows.Close()
		for rows.Next() {
			var tsStr, provider, profile, eventType, details string
			var durationSecs int64
			if err := rows.Scan(&tsStr, &provider, &profile, &eventType, &durationSecs, &details); err != nil {
				return robotError(cmd, "history", "DB_ERROR",
					"failed to scan activity log row", err.Error(), nil)
			}

			if providerFilter != "" && provider != providerFilter {
				continue
			}

			event := RobotHistoryEvent{
				Timestamp: tsStr,
				Provider:  provider,
				Profile:   profile,
				Event:     eventType,
				Notes:     details,
			}
			if durationSecs > 0 {
				event.Duration = robotFormatDuration(time.Duration(durationSecs) * time.Second)
			}
			data.Events = append(data.Events, event)
		}
		if err := rows.Err(); err != nil {
			return robotError(cmd, "history", "DB_ERROR",
				"failed to iterate activity log rows", err.Error(), nil)
		}
	}

	data.Count = len(data.Events)

	duration := time.Since(start)
	output := RobotOutput{
		Success: true,
		Command: "history",
		Data:    data,
		Timing: &RobotTiming{
			StartedAt:  start.UTC().Format(time.RFC3339),
			DurationMs: duration.Milliseconds(),
		},
	}

	return robotOutput(cmd, output)
}

func runRobotConfig(cmd *cobra.Command, args []string) error {
	start := time.Now()

	// Handle set subcommand
	if len(args) >= 3 && args[0] == "set" {
		key := args[1]
		value := args[2]

		// Simple key-value setting for common config options
		switch key {
		case "rotation_algorithm", "algorithm":
			spmCfg, _ := config.LoadSPMConfig()
			if spmCfg == nil {
				spmCfg = config.DefaultSPMConfig()
			}
			spmCfg.Stealth.Rotation.Algorithm = value
			if err := spmCfg.Save(); err != nil {
				return robotError(cmd, "config", "SAVE_ERROR",
					"failed to save config", err.Error(), nil)
			}
		default:
			return robotError(cmd, "config", "UNKNOWN_KEY",
				fmt.Sprintf("unknown config key: %s", key),
				"valid keys: rotation_algorithm",
				nil)
		}

		output := RobotOutput{
			Success: true,
			Command: "config",
			Data: map[string]string{
				"action": "set",
				"key":    key,
				"value":  value,
			},
		}
		return robotOutput(cmd, output)
	}

	// Default: show config
	cfg, err := config.Load()
	if err != nil {
		cfg = config.DefaultConfig()
	}

	spmCfg, _ := config.LoadSPMConfig()
	if spmCfg == nil {
		spmCfg = config.DefaultSPMConfig()
	}

	data := map[string]interface{}{
		"config":     cfg,
		"spm_config": spmCfg,
	}

	duration := time.Since(start)
	output := RobotOutput{
		Success: true,
		Command: "config",
		Data:    data,
		Timing: &RobotTiming{
			StartedAt:  start.UTC().Format(time.RFC3339),
			DurationMs: duration.Milliseconds(),
		},
	}

	return robotOutput(cmd, output)
}
