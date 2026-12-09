package cmd

import (
	"strings"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/rotation"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/usage"
)

// toRotationUsageInfo converts provider usage data into the rotation
// selector's format, including the earliest known quota reset time so the
// drain policy (issue #81) can rank profiles by reset horizon, and the worst
// model-scoped quota so an account out of, say, weekly Fable capacity is not
// offered for Fable work (issue #97).
//
// model is the model the work will run on, or "" when it is unknown — in which
// case every scoped quota counts, since an omitted one must never read as
// spare capacity.
func toRotationUsageInfo(name string, u *usage.UsageInfo, model string) *rotation.UsageInfo {
	if u == nil {
		return nil
	}

	info := &rotation.UsageInfo{
		ProfileName:        name,
		AvailScore:         u.AvailabilityScoreForModel(model),
		Error:              u.Error,
		CredentialIdentity: u.CredentialIdentity,
		QuotaValidUntil:    u.QuotaValidUntil(model),
	}

	// Mark incomplete measurements before converting their zero-valued fields.
	// The selector excludes these rows before every usage-aware algorithm;
	// a scoring penalty would not be a sufficient guard.
	if !u.NumericQuotaKnown() {
		if info.Error == "" {
			if u.QuotaNote != "" {
				info.Error = u.QuotaNote
			} else {
				info.Error = "numeric quota unavailable"
			}
		}
		info.AvailScore = 0
		return info
	}
	if u.Provider == "agy" && model != "" && u.ScopedLimit(model) == nil {
		info.Error = "quota for the requested Antigravity model group is unavailable"
		info.AvailScore = 0
		return info
	}

	// Some readers provide only the utilization fraction, others an integer
	// percentage. Neither representation may hide an exhausted allowance.
	percent := func(w *usage.UsageWindow) int {
		return max(w.UsedPercent, int(w.Utilization*100))
	}
	if u.PrimaryWindow != nil && !u.PrimaryWindow.Unmeasured {
		info.PrimaryPercent = percent(u.PrimaryWindow)
	}
	if u.SecondaryWindow != nil && !u.SecondaryWindow.Unmeasured {
		info.SecondaryPercent = percent(u.SecondaryWindow)
	}
	if scoped := u.ScopedLimit(model); scoped != nil && !scoped.Unmeasured {
		info.ScopedPercent = percent(scoped)
		info.ScopedLabel = scoped.Label
	}
	if resetsAt := u.EarliestResetForModel(model); !resetsAt.IsZero() {
		t := resetsAt
		info.ResetsAt = &t
	}

	return info
}

// modelFromArgs pulls the model out of the arguments being passed through to
// the agent CLI, so a `caam run claude --precheck -- --model opus …` honors
// the Opus quota rather than the account's general headroom (issue #97).
//
// Only the long form is recognized: a bare -m means different things to
// different CLIs, and guessing wrong is worse than not knowing.
func modelFromArgs(args []string) string {
	for i, a := range args {
		if a == "--" {
			continue
		}
		if v, ok := strings.CutPrefix(a, "--model="); ok {
			return strings.TrimSpace(v)
		}
		if a == "--model" && i+1 < len(args) {
			next := strings.TrimSpace(args[i+1])
			if next != "" && !strings.HasPrefix(next, "-") {
				return next
			}
		}
	}
	return ""
}

// applyRotationPolicy configures the selector's policy and drain ceiling from
// the SPM config, with an optional CLI override taking precedence. The
// availability policy (the default) leaves selection behavior unchanged;
// "drain" is strictly opt-in.
func applyRotationPolicy(selector *rotation.Selector, spmCfg *config.SPMConfig, policyOverride string) {
	policy := ""
	ceiling := 0
	if spmCfg != nil {
		policy = spmCfg.Stealth.Rotation.Policy
		ceiling = spmCfg.Stealth.Rotation.DrainHeadroomCeiling
	}
	if policyOverride != "" {
		policy = policyOverride
	}
	if policy != "" {
		selector.SetPolicy(rotation.Policy(policy))
	}
	if ceiling > 0 {
		selector.SetDrainCeiling(ceiling)
	}
}
