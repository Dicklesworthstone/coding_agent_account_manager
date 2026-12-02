package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authpool"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	caamdb "github.com/Dicklesworthstone/coding_agent_account_manager/internal/db"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/prediction"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/rotation"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/usage"
)

// precheckCmd shows session planning with recommended profiles, burn rates, and rotation forecast.
var precheckCmd = &cobra.Command{
	Use:   "precheck [provider]",
	Short: "Plan your session - see which profile is best",
	Long: `Shows session planning information to help you choose the best profile.

The precheck command fetches real-time rate limit data for all profiles of a
provider and shows:
- Recommended profile based on rotation algorithm
- Backup profiles in priority order
- Profiles currently in cooldown
- Usage percentages with visual bars
- Predictions for when limits will be hit
- Alerts for profiles approaching limits

Examples:
  caam precheck claude              # Full session planner for Claude
  caam precheck codex               # Full session planner for Codex
  caam precheck claude --format json    # JSON output for scripting
  caam precheck claude --format brief   # One-line recommendation
  caam precheck claude --no-fetch       # Skip API calls (use cached data)`,
	Args: cobra.MaximumNArgs(1),
	RunE: runPrecheckCmd,
}

func init() {
	precheckCmd.Flags().String("format", "table", "output format: table, json, brief")
	precheckCmd.Flags().Bool("no-fetch", false, "skip real-time API fetch (use cached/health data)")
	precheckCmd.Flags().Duration("timeout", 30*time.Second, "timeout for API fetches")
	precheckCmd.Flags().String("algorithm", "", "override rotation algorithm (smart, round_robin, random)")
	precheckCmd.Flags().String("policy", "", "override rotation policy: availability (default), drain (prefer soonest-resetting usable quota)")
	precheckCmd.Flags().String("model", "", "model the session will use (e.g. opus, fable); only that model's own quota then constrains a profile")
	rootCmd.AddCommand(precheckCmd)
}

// PrecheckResult contains the structured output for precheck.
type PrecheckResult struct {
	Provider    string                  `json:"provider"`
	Recommended *ProfileRecommendation  `json:"recommended,omitempty"`
	Backups     []ProfileRecommendation `json:"backups"`
	InCooldown  []CooldownProfile       `json:"in_cooldown"`
	Alerts      []PrecheckAlert         `json:"alerts"`
	Summary     *UsageSummary           `json:"summary"`
	Forecast    *RotationForecast       `json:"forecast,omitempty"`
	Algorithm   string                  `json:"algorithm"`
	Explanation string                  `json:"explanation,omitempty"`
	FetchedAt   time.Time               `json:"fetched_at"`
}

// ProfileRecommendation represents a profile with its recommendation data.
type ProfileRecommendation struct {
	Name            string   `json:"name"`
	Score           float64  `json:"score"`
	UsagePercent    int      `json:"usage_percent"`
	AvailScore      int      `json:"availability_score"`
	HealthStatus    string   `json:"health_status"`
	TokenExpiry     string   `json:"token_expiry,omitempty"`
	TimeToDepletion string   `json:"time_to_depletion,omitempty"`
	ScopedLimit     string   `json:"scoped_limit,omitempty"`
	Reasons         []string `json:"reasons"`
	PoolStatus      string   `json:"pool_status"`
}

// scopedAlertPercent is where a model-scoped quota starts being worth saying
// out loud, and the point above which it is treated as spent.
const (
	scopedAlertPercent    = 80
	scopedCriticalPercent = 100
)

// scopedAlertUrgency grades a model-scoped quota alert.
func scopedAlertUrgency(percent int) string {
	if percent >= scopedCriticalPercent {
		return "high"
	}
	return "medium"
}

// CooldownProfile represents a profile in cooldown.
type CooldownProfile struct {
	Name          string    `json:"name"`
	CooldownUntil time.Time `json:"cooldown_until"`
	Remaining     string    `json:"remaining"`
}

// PrecheckAlert represents an alert for the precheck.
type PrecheckAlert struct {
	Type    string `json:"type"`
	Profile string `json:"profile,omitempty"`
	Message string `json:"message"`
	Urgency string `json:"urgency"`
	Action  string `json:"action,omitempty"`
}

// UsageSummary contains aggregate usage information.
type UsageSummary struct {
	TotalProfiles   int `json:"total_profiles"`
	ReadyProfiles   int `json:"ready_profiles"`
	CooldownCount   int `json:"cooldown_count"`
	AvgUsagePercent int `json:"avg_usage_percent"`
	HealthyCount    int `json:"healthy_count"`
	WarningCount    int `json:"warning_count"`
	CriticalCount   int `json:"critical_count"`
}

// RotationForecast contains rotation prediction data.
type RotationForecast struct {
	NextRotation       string `json:"next_rotation,omitempty"`
	RecommendedWait    string `json:"recommended_wait,omitempty"`
	ProfilesUntilReset int    `json:"profiles_until_reset"`
}

func runPrecheckCmd(cmd *cobra.Command, args []string) error {
	format, _ := cmd.Flags().GetString("format")
	noFetch, _ := cmd.Flags().GetBool("no-fetch")
	timeout, _ := cmd.Flags().GetDuration("timeout")
	algoOverride, _ := cmd.Flags().GetString("algorithm")
	policyOverride, _ := cmd.Flags().GetString("policy")
	model, _ := cmd.Flags().GetString("model")
	policyOverride = strings.ToLower(policyOverride)
	switch policyOverride {
	case "", "availability", "drain":
	default:
		return fmt.Errorf("unknown policy: %s (supported: availability, drain)", policyOverride)
	}

	// Default to claude if no provider specified
	provider := "claude"
	if len(args) > 0 {
		provider = strings.ToLower(args[0])
	}

	// Validate provider
	if _, ok := tools[provider]; !ok {
		return fmt.Errorf("unknown provider: %s (supported: claude, codex, gemini)", provider)
	}

	// Initialize dependencies
	vaultInst := vault
	if vaultInst == nil {
		vaultInst = authfile.NewVault(authfile.DefaultVaultPath())
	}
	healthStoreInst := healthStore
	if healthStoreInst == nil {
		healthStoreInst = health.NewStorage(filepath.Join(filepath.Dir(vaultInst.BasePath()), "health.json"))
	}
	healthStoreInst.SetVaultPath(vaultInst.BasePath())

	// List profiles
	profiles, err := vaultInst.ListCandidates(provider)
	if err != nil {
		return fmt.Errorf("list profiles: %w", err)
	}

	// Filter out system profiles
	var userProfiles []string
	for _, p := range profiles {
		if authfile.IsAutoSelectableProfile(p) {
			userProfiles = append(userProfiles, p)
		}
	}

	if len(userProfiles) == 0 {
		return fmt.Errorf("no profiles found for %s; create one with 'caam backup %s <name>'", provider, provider)
	}

	// Load SPM config
	spmCfg, err := config.LoadSPMConfig()
	if err != nil {
		spmCfg = config.DefaultSPMConfig()
	}

	if algoOverride != "" {
		spmCfg.Stealth.Rotation.Algorithm = algoOverride
	}

	// Open database
	var db *caamdb.DB
	db, err = caamdb.Open()
	if err != nil {
		if spmCfg.Stealth.Cooldown.Enabled {
			return fmt.Errorf("open database for cooldown enforcement: %w", err)
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "Warning: could not open database: %v\n", err)
	} else {
		defer db.Close()
	}

	// Initialize auth pool
	pool := authpool.NewAuthPool(authpool.WithVault(vaultInst))
	ctx := context.Background()
	if loadErr := pool.LoadFromVault(ctx); loadErr != nil {
		// Non-fatal: pool can still work without pre-loaded data
		fmt.Fprintf(cmd.OutOrStderr(), "Warning: could not load auth pool: %v\n", loadErr)
	}

	// Fetch real-time usage data (unless --no-fetch)
	var usageResults []usage.ProfileUsage
	var usageMap map[string]*usage.UsageInfo

	if !noFetch && (provider == "claude" || provider == "codex") {
		// Keep a failed requested read distinct from --no-fetch. An empty map
		// must not disable quota checks and recommend an unmeasured account.
		usageMap = make(map[string]*usage.UsageInfo)
		credentials, err := usage.LoadProfileCredentials(vaultInst.BasePath(), provider)
		if err == nil && len(credentials) > 0 {
			selectedCredentials := make(map[string]string, len(userProfiles))
			for _, name := range userProfiles {
				if token := credentials[name]; token != "" {
					selectedCredentials[name] = token
				}
			}
			fetchCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()

			fetcher := usage.NewMultiProfileFetcher()
			usageResults = fetcher.FetchAllProfiles(fetchCtx, provider, selectedCredentials)

			for _, r := range usageResults {
				if r.Usage != nil {
					usageMap[r.ProfileName] = r.Usage
				}
			}
		}
	}

	// Build rotation selector
	algorithm := rotation.AlgorithmSmart
	if spmCfg.Stealth.Rotation.Algorithm != "" {
		algorithm = rotation.Algorithm(spmCfg.Stealth.Rotation.Algorithm)
	}

	selector := rotation.NewSelector(algorithm, healthStoreInst, db)
	selector.SetVaultPath(vaultInst.BasePath())
	applyRotationPolicy(selector, spmCfg, policyOverride)

	// A requested quota read constrains every selection algorithm.
	if usageMap != nil {
		rotationUsage := make(map[string]*rotation.UsageInfo)
		for name, info := range usageMap {
			rotationUsage[name] = toRotationUsageInfo(name, info, model)
		}
		selector.SetUsageData(rotationUsage)
	}

	// Get current active profile
	fileSet := tools[provider]()
	currentProfile, _ := vaultInst.ActiveProfile(fileSet)

	// Run rotation selection
	selectionResult, err := selector.Select(provider, userProfiles, currentProfile)
	if err != nil && !errors.Is(err, rotation.ErrAllProfilesCooling) {
		return fmt.Errorf("rotation selection failed: %w", err)
	}

	// Build precheck result
	result := buildPrecheckResult(provider, userProfiles, selectionResult, usageMap, pool, healthStoreInst, db, string(algorithm), model)

	// Output based on format
	switch format {
	case "json":
		return precheckOutputJSON(cmd.OutOrStdout(), result)
	case "brief":
		return precheckOutputBrief(cmd.OutOrStdout(), result)
	default:
		return precheckOutputTable(cmd.OutOrStdout(), result)
	}
}

func buildPrecheckResult(
	provider string,
	profiles []string,
	selection *rotation.Result,
	usageMap map[string]*usage.UsageInfo,
	pool *authpool.AuthPool,
	healthStore *health.Storage,
	db *caamdb.DB,
	algorithm string,
	model string,
) *PrecheckResult {
	result := &PrecheckResult{
		Provider:   provider,
		Backups:    make([]ProfileRecommendation, 0),
		InCooldown: make([]CooldownProfile, 0),
		Alerts:     make([]PrecheckAlert, 0),
		Algorithm:  algorithm,
		FetchedAt:  time.Now(),
	}
	if selection != nil {
		result.Explanation = selection.Explanation
	}

	// Summary counters
	summary := &UsageSummary{
		TotalProfiles: len(profiles),
	}

	now := time.Now()
	var totalUsage int
	var usageCount int
	engine := prediction.NewPredictionEngine(prediction.WithModel(model))
	var predictions []*prediction.Prediction

	// Process each profile
	for _, profileName := range profiles {
		var pred *prediction.Prediction
		if usageMap != nil {
			// Keep every monitored profile, including missing measurements and
			// known quota without a burn rate. Dropping either makes an "all
			// profiles" warning describe only the forecastable subset.
			pred = engine.Predict(context.Background(), usageMap[profileName])
			pred.Profile = profileName
			pred.Provider = provider
			predictions = append(predictions, pred)
		}
		rec := ProfileRecommendation{
			Name:       profileName,
			PoolStatus: "unknown",
		}

		// Get usage data
		if usageMap != nil {
			if info, ok := usageMap[profileName]; ok && info.NumericQuotaKnown() {
				rec.AvailScore = info.AvailabilityScoreForModel(model)
				if scoped := info.ScopedLimit(model); scoped != nil {
					rec.ScopedLimit = formatScopedLimit(scoped)
					// A spent per-model quota is invisible in the primary
					// figure, which is what made exhausted accounts look
					// available (issue #97).
					if scoped.UsedPercent >= scopedAlertPercent {
						result.Alerts = append(result.Alerts, PrecheckAlert{
							Type:    "scoped_limit",
							Profile: profileName,
							Message: fmt.Sprintf("%s quota %d%% used", scopedLabel(scoped), scoped.UsedPercent),
							Urgency: scopedAlertUrgency(scoped.UsedPercent),
							Action:  "use another profile for that model, or wait for the quota to reset",
						})
					}
				}
				general := info.PrimaryWindow
				if general == nil {
					general = info.SecondaryWindow
				}
				if general != nil && !general.Unmeasured && !general.Rolled {
					rec.UsagePercent = max(general.UsedPercent, int(general.Utilization*100))
					totalUsage += rec.UsagePercent
					usageCount++
				}
			}
		}
		// An unscoped or stale estimate on the input row is not a forecast
		// for this session's model. Only use the validated prediction above.
		if pred != nil && pred.IsValid() && pred.TimeToDepletion > 0 {
			rec.TimeToDepletion = formatDurationShort(pred.TimeToDepletion)
		}

		// Get health status
		if healthStore != nil {
			if h, err := healthStore.GetProfile(provider, profileName); err == nil && h != nil {
				status := health.CalculateStatus(h)
				rec.HealthStatus = status.String()
				switch status {
				case health.StatusHealthy:
					summary.HealthyCount++
				case health.StatusWarning:
					summary.WarningCount++
				case health.StatusCritical:
					summary.CriticalCount++
				}
				if !h.TokenExpiresAt.IsZero() {
					ttl := time.Until(h.TokenExpiresAt)
					if ttl > 0 {
						rec.TokenExpiry = formatDurationShort(ttl)
					} else {
						rec.TokenExpiry = "expired"
					}
				}
				signals := health.CredentialSignals(h, health.DefaultHealthConfig())
				if signals.LoginRequired != nil && *signals.LoginRequired {
					result.Alerts = append(result.Alerts, PrecheckAlert{
						Type: "login_required", Profile: profileName, Urgency: "critical",
						Message: "Credential requires a new login before it can be used",
						Action:  health.FormatRecommendation(provider, profileName, h),
					})
					continue // Never advertise an unusable account as a ready backup.
				}
			}
		}

		// Get pool status
		if pool != nil {
			poolStatus := pool.GetStatus(provider, profileName)
			rec.PoolStatus = poolStatus.String()
		}

		// Check cooldown
		if db != nil {
			if ev, err := db.ActiveCooldown(provider, profileName, now); err == nil && ev != nil {
				remaining := time.Until(ev.CooldownUntil)
				if remaining > 0 {
					result.InCooldown = append(result.InCooldown, CooldownProfile{
						Name:          profileName,
						CooldownUntil: ev.CooldownUntil,
						Remaining:     formatDurationShort(remaining),
					})
					summary.CooldownCount++
					continue // Don't add to backups
				}
			}
		}

		// Selection can be nil when every usable account is in cooldown. Check
		// quota independently so a failed or spent account cannot then acquire
		// the default zero score and be advertised as a ready backup.
		if usageMap != nil {
			data := map[string]*rotation.UsageInfo{profileName: toRotationUsageInfo(profileName, usageMap[profileName], model)}
			if _, err := rotation.QuotaCandidates(provider, []string{profileName}, data); err != nil {
				result.Alerts = append(result.Alerts, PrecheckAlert{
					Type: "quota_unavailable", Profile: profileName, Urgency: "high",
					Message: "No measured available quota",
					Action:  "refresh usage data or choose a profile with available quota",
				})
				continue
			}
		}

		// Get score and reasons from selection result
		if selection != nil {
			for _, ps := range selection.Alternatives {
				if ps.Name == profileName {
					rec.Score = ps.Score
					for _, r := range ps.Reasons {
						prefix := "+"
						if !r.Positive {
							prefix = "-"
						}
						rec.Reasons = append(rec.Reasons, prefix+" "+r.Text)
					}
					break
				}
			}
		}

		// Determine if recommended or backup
		if selection != nil && selection.Selected == profileName {
			result.Recommended = &rec
			summary.ReadyProfiles++
		} else if rec.Score > -9000 { // Not in cooldown
			result.Backups = append(result.Backups, rec)
			summary.ReadyProfiles++
		}
	}

	// Sort backups by score
	sort.Slice(result.Backups, func(i, j int) bool {
		return result.Backups[i].Score > result.Backups[j].Score
	})

	// Calculate average usage
	if usageCount > 0 {
		summary.AvgUsagePercent = totalUsage / usageCount
	}
	result.Summary = summary

	// Generate alerts using prediction package
	if len(predictions) > 0 {
		alertOpts := prediction.DefaultAlertOptions()
		alerts := prediction.GenerateAlerts(predictions, alertOpts)
		for _, a := range alerts {
			urgency := "low"
			switch a.Urgency {
			case prediction.UrgencyMedium:
				urgency = "medium"
			case prediction.UrgencyHigh:
				urgency = "high"
			}
			alertType := "info"
			switch a.Type {
			case prediction.AlertImminentLimit:
				alertType = "imminent"
			case prediction.AlertApproachingLimit:
				alertType = "approaching"
			case prediction.AlertSwitchRecommended:
				alertType = "rotation_recommended"
			case prediction.AlertAllProfilesLow:
				alertType = "all_low"
			}
			result.Alerts = append(result.Alerts, PrecheckAlert{
				Type:    alertType,
				Profile: a.Profile,
				Message: a.Message,
				Urgency: urgency,
				Action:  a.SuggestedAction,
			})
		}
	}

	// Build rotation forecast
	if result.Recommended != nil && result.Recommended.TimeToDepletion != "" {
		result.Forecast = &RotationForecast{
			NextRotation:       result.Recommended.TimeToDepletion,
			ProfilesUntilReset: summary.ReadyProfiles,
		}
	}

	return result
}

func precheckOutputJSON(w io.Writer, result *PrecheckResult) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(result)
}

func precheckOutputBrief(w io.Writer, result *PrecheckResult) error {
	if result.Recommended == nil {
		if len(result.InCooldown) > 0 {
			fmt.Fprintf(w, "%s: all in cooldown\n", result.Provider)
		} else {
			fmt.Fprintf(w, "%s: no profiles\n", result.Provider)
		}
		return nil
	}

	rec := result.Recommended
	extra := ""
	if rec.UsagePercent > 0 {
		extra = fmt.Sprintf(" (%d%% used)", rec.UsagePercent)
	}
	if result.Explanation != "" {
		extra += " - " + result.Explanation
	}
	fmt.Fprintf(w, "%s: %s%s\n", result.Provider, rec.Name, extra)
	return nil
}

func precheckOutputTable(w io.Writer, result *PrecheckResult) error {
	// Header
	fmt.Fprintln(w, strings.Repeat("=", 72))
	fmt.Fprintf(w, "  SESSION PLANNER: %s  |  Algorithm: %s  |  %s\n",
		strings.ToUpper(result.Provider),
		result.Algorithm,
		result.FetchedAt.Format("15:04:05"))
	fmt.Fprintln(w, strings.Repeat("=", 72))
	fmt.Fprintln(w)

	// Recommended profile
	if result.Recommended != nil {
		rec := result.Recommended
		fmt.Fprintln(w, "  RECOMMENDED:")
		fmt.Fprintf(w, "    %s", rec.Name)
		if rec.HealthStatus != "" {
			fmt.Fprintf(w, " [%s]", rec.HealthStatus)
		}
		fmt.Fprintln(w)

		// Policy explanation (drain policy, issue #81)
		if result.Explanation != "" {
			fmt.Fprintf(w, "    Why: %s\n", result.Explanation)
		}

		// Usage bar
		if rec.UsagePercent > 0 || rec.AvailScore > 0 {
			fmt.Fprintf(w, "    Usage:  %s %d%%\n", renderUsageBar(rec.UsagePercent, 20), rec.UsagePercent)
			fmt.Fprintf(w, "    Avail:  %d/100\n", rec.AvailScore)
		}

		// Time to depletion
		if rec.TimeToDepletion != "" {
			fmt.Fprintf(w, "    Est. time to limit: %s\n", rec.TimeToDepletion)
		}

		// Token expiry
		if rec.TokenExpiry != "" {
			fmt.Fprintf(w, "    Token expires: %s\n", rec.TokenExpiry)
		}

		// Reasons
		if len(rec.Reasons) > 0 {
			fmt.Fprintln(w, "    Factors:")
			for _, r := range rec.Reasons {
				fmt.Fprintf(w, "      %s\n", r)
			}
		}
		fmt.Fprintln(w)
	}

	// Backup profiles
	if len(result.Backups) > 0 {
		fmt.Fprintln(w, "  BACKUP PROFILES:")
		for i, backup := range result.Backups {
			if i >= 3 { // Show top 3 backups
				fmt.Fprintf(w, "    ... and %d more\n", len(result.Backups)-3)
				break
			}
			statusStr := ""
			if backup.HealthStatus != "" {
				statusStr = fmt.Sprintf(" [%s]", backup.HealthStatus)
			}
			usageStr := ""
			if backup.UsagePercent > 0 {
				usageStr = fmt.Sprintf(" %d%%", backup.UsagePercent)
			}
			fmt.Fprintf(w, "    %d. %s%s%s\n", i+1, backup.Name, statusStr, usageStr)
		}
		fmt.Fprintln(w)
	}

	// Cooldown profiles
	if len(result.InCooldown) > 0 {
		fmt.Fprintln(w, "  IN COOLDOWN:")
		for _, cd := range result.InCooldown {
			fmt.Fprintf(w, "    %s - %s remaining\n", cd.Name, cd.Remaining)
		}
		fmt.Fprintln(w)
	}

	// Alerts
	if len(result.Alerts) > 0 {
		fmt.Fprintln(w, "  ALERTS:")
		for _, alert := range result.Alerts {
			icon := "!"
			switch alert.Urgency {
			case "high":
				icon = "!!!"
			case "medium":
				icon = "!!"
			}
			fmt.Fprintf(w, "    [%s] %s\n", icon, alert.Message)
			if alert.Action != "" {
				fmt.Fprintf(w, "        Action: %s\n", alert.Action)
			}
		}
		fmt.Fprintln(w)
	}

	// Summary
	if result.Summary != nil {
		s := result.Summary
		fmt.Fprintln(w, "  SUMMARY:")
		fmt.Fprintf(w, "    Profiles: %d total, %d ready, %d cooldown\n",
			s.TotalProfiles, s.ReadyProfiles, s.CooldownCount)
		fmt.Fprintf(w, "    Health:   %d healthy, %d warning, %d critical\n",
			s.HealthyCount, s.WarningCount, s.CriticalCount)
		if s.AvgUsagePercent > 0 {
			fmt.Fprintf(w, "    Avg usage: %d%%\n", s.AvgUsagePercent)
		}
		fmt.Fprintln(w)
	}

	// Quick actions
	fmt.Fprintln(w, "  QUICK ACTIONS:")
	if result.Recommended != nil {
		fmt.Fprintf(w, "    caam activate %s %s    # Switch to recommended\n",
			result.Provider, result.Recommended.Name)
	}
	fmt.Fprintf(w, "    caam next %s              # Auto-rotate to next best\n", result.Provider)
	fmt.Fprintf(w, "    caam run %s -- ...        # Run with auto-failover\n", result.Provider)
	fmt.Fprintln(w)

	fmt.Fprintln(w, strings.Repeat("=", 72))

	return nil
}

// renderUsageBar creates an ASCII usage bar.
func renderUsageBar(percent int, width int) string {
	if percent < 0 {
		percent = 0
	}
	if percent > 100 {
		percent = 100
	}

	filled := (percent * width) / 100
	empty := width - filled

	bar := strings.Repeat("#", filled) + strings.Repeat("-", empty)
	return "[" + bar + "]"
}
