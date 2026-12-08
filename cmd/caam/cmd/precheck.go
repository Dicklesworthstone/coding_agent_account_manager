package cmd

import (
	"context"
	"crypto/sha256"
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
  caam precheck grok                # Native Grok billing quota
  caam precheck cursor              # Native Cursor session quota
  caam precheck agy --model gemini  # Antigravity model-group quota (Linux)
  caam precheck claude --format json    # JSON output for scripting
  caam precheck claude --format brief   # One-line recommendation
  caam precheck claude --no-fetch       # Check health and cooldowns only`,
	Args: cobra.MaximumNArgs(1),
	RunE: runPrecheckCmd,
}

func init() {
	precheckCmd.Flags().String("format", "table", "output format: table, json, brief")
	precheckCmd.Flags().Bool("no-fetch", false, "skip quota fetches (check health and cooldowns only)")
	precheckCmd.Flags().Duration("timeout", 40*time.Second, "timeout for API and native quota fetches")
	precheckCmd.Flags().String("algorithm", "", "override rotation algorithm (smart, round_robin, random)")
	precheckCmd.Flags().String("policy", "", "override rotation policy: availability (default), drain (prefer soonest-resetting usable quota)")
	precheckCmd.Flags().String("model", "", "model the session will use (e.g. opus, fable); only that model's own quota then constrains a profile")
	rootCmd.AddCommand(precheckCmd)
}

// PrecheckResult contains the structured output for precheck.
type PrecheckResult struct {
	Provider     string                  `json:"provider"`
	Recommended  *ProfileRecommendation  `json:"recommended,omitempty"`
	Backups      []ProfileRecommendation `json:"backups"`
	InCooldown   []CooldownProfile       `json:"in_cooldown"`
	Alerts       []PrecheckAlert         `json:"alerts"`
	Summary      *UsageSummary           `json:"summary"`
	Forecast     *RotationForecast       `json:"forecast,omitempty"`
	Algorithm    string                  `json:"algorithm"`
	Explanation  string                  `json:"explanation,omitempty"`
	FetchedAt    time.Time               `json:"fetched_at"`
	QuotaChecked bool                    `json:"quota_checked"`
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
	format = strings.ToLower(strings.TrimSpace(format))
	switch format {
	case "table", "json", "brief":
	default:
		return fmt.Errorf("unknown format: %s (supported: table, json, brief)", format)
	}
	if timeout <= 0 {
		return fmt.Errorf("quota timeout must be positive")
	}
	algoOverride = strings.ToLower(strings.TrimSpace(algoOverride))
	switch algoOverride {
	case "", "smart", "round_robin", "random":
	default:
		return fmt.Errorf("unknown algorithm: %s (supported: smart, round_robin, random)", algoOverride)
	}
	policyOverride = strings.ToLower(policyOverride)
	switch policyOverride {
	case "", "availability", "drain":
	default:
		return fmt.Errorf("unknown policy: %s (supported: availability, drain)", policyOverride)
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	// Default to claude if no provider specified
	provider := "claude"
	if len(args) > 0 {
		provider = strings.ToLower(args[0])
	}

	// Validate provider
	if _, ok := tools[provider]; !ok {
		supported := make([]string, 0, len(tools))
		for name := range tools {
			supported = append(supported, name)
		}
		sort.Strings(supported)
		return fmt.Errorf("unknown provider: %s (supported: %s)", provider, strings.Join(supported, ", "))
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
		return fmt.Errorf("load planner settings: %w", err)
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
	if loadErr := pool.LoadFromVault(ctx); loadErr != nil {
		// Non-fatal: pool can still work without pre-loaded data
		fmt.Fprintf(cmd.ErrOrStderr(), "Warning: could not load auth pool: %v\n", loadErr)
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	// Fetch real-time usage data (unless --no-fetch)
	var usageMap map[string]*usage.UsageInfo

	if !noFetch && isLimitsProvider(provider) {
		// Keep a failed requested read distinct from --no-fetch. An empty map
		// must not disable quota checks and recommend an unmeasured account.
		usageMap = make(map[string]*usage.UsageInfo)
		fetchCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		for _, r := range fetchSavedProfileUsage(fetchCtx, vaultInst, provider, userProfiles) {
			if r.Usage != nil {
				usageMap[r.ProfileName] = r.Usage
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return err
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
	result := buildPrecheckResult(provider, userProfiles, selectionResult, usageMap, pool, healthStoreInst, db, string(algorithm), model, vaultInst)
	if errors.Is(err, rotation.ErrAllProfilesCooling) && result.Explanation == "" {
		result.Explanation = "All usable profiles are in cooldown"
	}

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

// Keep only digests and the bounded request credential between reads. Claude's
// legacy state can be large; a quota batch must not retain each whole document.
type savedQuotaCredential struct {
	identity *authfile.AccountIdentity
	path     string
	digest   [sha256.Size]byte
	request  usage.ProfileCredential
}

func captureSavedQuotaCredential(v *authfile.Vault, provider, name string) (*savedQuotaCredential, error) {
	if v == nil {
		return nil, fmt.Errorf("saved credential vault is unavailable")
	}
	files, ok := authfile.GetAuthFileSet(provider)
	if !ok {
		return nil, fmt.Errorf("quota provider is unsupported")
	}
	account, err := v.CaptureProfileIdentity(files, name)
	if err != nil || account == nil {
		return nil, fmt.Errorf("saved credential is missing, invalid, or unreadable")
	}
	path := filepath.Join(v.ProfilePath(provider, name), "auth.json")
	request := usage.ProfileCredential{}
	switch provider {
	case "claude":
		selected, err := usage.ReadClaudeProfileCredentials(v.ProfilePath(provider, name))
		if err != nil {
			return nil, fmt.Errorf("saved subscription credential is unavailable")
		}
		path = selected.Path
		request = usage.ProfileCredential{AccessToken: selected.AccessToken, AccountID: selected.AccountID}
	case "agy":
		path = filepath.Join(v.ProfilePath(provider, name), "antigravity-oauth-token")
	}
	data, _, err := authfile.CaptureIsolatedFile(path, authfile.CredentialFileSizeLimit(provider, filepath.Base(path)))
	if err != nil || len(data) == 0 {
		return nil, fmt.Errorf("selected quota credential could not be captured")
	}
	switch provider {
	case "claude":
	case "codex":
		request.AccessToken, request.AccountID, err = usage.ParseCodexCredentials(data)
	case "cursor":
		// Cursor's API key takes precedence over a cached browser session.
		// Session quota cannot establish the capacity of that selected key.
		var selected struct {
			APIKey string `json:"apiKey"`
		}
		if json.Unmarshal(data, &selected) != nil {
			return nil, fmt.Errorf("saved Cursor credential is invalid")
		}
		if strings.TrimSpace(selected.APIKey) != "" {
			return nil, fmt.Errorf("API-key quota is unavailable for the selected Cursor credential")
		}
		request.AccessToken, err = usage.NativeCredentialLocator(provider, path)
	case "grok", "agy":
		request.AccessToken, err = usage.NativeCredentialLocator(provider, path)
	default:
		return nil, fmt.Errorf("quota provider is unsupported")
	}
	if err != nil || request.AccessToken == "" {
		return nil, fmt.Errorf("saved quota credential is unavailable")
	}
	return &savedQuotaCredential{identity: account, path: path, digest: sha256.Sum256(data), request: request}, nil
}

func (s *savedQuotaCredential) matches(current *savedQuotaCredential) bool {
	return s != nil && current != nil && s.identity.SameCredential(current.identity) &&
		s.path == current.path && s.digest == current.digest && s.request == current.request
}

// fetchSavedProfileUsage measures each selected saved account independently.
// A bad sibling must not hide healthy accounts. A login, refresh, or workspace
// replacement during a read invalidates its measurement before publication.
func fetchSavedProfileUsage(ctx context.Context, v *authfile.Vault, provider string, profiles []string) []usage.ProfileUsage {
	if ctx.Err() != nil {
		return nil
	}
	results := make([]usage.ProfileUsage, 0, len(profiles))
	unavailable := func(name, reason string) usage.ProfileUsage {
		return usage.ProfileUsage{ProfileName: name, Provider: provider, Usage: &usage.UsageInfo{
			Provider: provider, QuotaStatus: usage.QuotaUnavailable, Error: reason,
		}}
	}
	captured := make(map[string]*savedQuotaCredential, len(profiles))
	credentials := make(map[string]usage.ProfileCredential, len(profiles))
	for _, name := range profiles {
		snapshot, err := captureSavedQuotaCredential(v, provider, name)
		if err != nil {
			results = append(results, unavailable(name, err.Error()))
			continue
		}
		captured[name] = snapshot
		credentials[name] = snapshot.request
	}
	for name, snapshot := range captured {
		current, err := captureSavedQuotaCredential(v, provider, name)
		if err != nil || !snapshot.matches(current) {
			delete(credentials, name)
			results = append(results, unavailable(name, "saved credential changed before quota fetch"))
		}
	}
	if ctx.Err() != nil {
		return results
	}
	fetcher := usage.NewMultiProfileFetcher()
	for _, result := range fetcher.FetchAllProfiles(ctx, provider, credentials) {
		current, err := captureSavedQuotaCredential(v, provider, result.ProfileName)
		if err != nil || !captured[result.ProfileName].matches(current) {
			result = unavailable(result.ProfileName, "saved credential changed during quota fetch")
		} else if result.Usage != nil {
			result.Usage.CredentialIdentity = captured[result.ProfileName].identity
		}
		result.AccessToken = ""
		results = append(results, result)
	}
	return results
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
	vaultInst *authfile.Vault,
) *PrecheckResult {
	result := &PrecheckResult{
		Provider:     provider,
		Backups:      make([]ProfileRecommendation, 0),
		InCooldown:   make([]CooldownProfile, 0),
		Alerts:       make([]PrecheckAlert, 0),
		Algorithm:    algorithm,
		FetchedAt:    time.Now(),
		QuotaChecked: usageMap != nil,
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
				if general == nil {
					general = info.ScopedLimit(model)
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
			ev, err := rotation.ActiveProfileCooldown(db, vaultInst, provider, profileName, now)
			if err != nil {
				result.Alerts = append(result.Alerts, PrecheckAlert{
					Type: "profile_unavailable", Profile: profileName, Urgency: "high",
					Message: "Saved credential or cooldown could not be checked",
					Action:  "check the saved credential and retry",
				})
				continue
			}
			if ev != nil {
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
		eligible := selection != nil && selection.Selected == profileName
		if selection != nil {
			for _, ps := range selection.Alternatives {
				if ps.Name == profileName {
					rec.Score = ps.Score
					eligible = eligible || ps.Score > -9000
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
		if !eligible {
			result.Alerts = append(result.Alerts, PrecheckAlert{
				Type: "profile_unavailable", Profile: profileName, Urgency: "high",
				Message: "Profile did not pass selection eligibility checks",
				Action:  "check the saved credential and health status",
			})
			continue
		}

		// Determine if recommended or backup
		if selection != nil && selection.Selected == profileName {
			result.Recommended = &rec
			summary.ReadyProfiles++
		} else {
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
		if result.Summary != nil && result.Summary.TotalProfiles > 0 && result.Summary.CooldownCount == result.Summary.TotalProfiles {
			fmt.Fprintf(w, "%s: all in cooldown\n", result.Provider)
		} else if result.Summary != nil && result.Summary.TotalProfiles > 0 {
			fmt.Fprintf(w, "%s: no eligible profiles\n", result.Provider)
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

	if !result.QuotaChecked {
		fmt.Fprintln(w, "  Quota not checked; recommendations use credential health and cooldowns.")
		fmt.Fprintln(w)
	}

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
