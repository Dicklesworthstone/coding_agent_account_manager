package rotation

import (
	"fmt"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
)

// QuotaCandidates limits an explicitly usage-aware selection to measured,
// unspent accounts, independently of provider or ranking algorithm. A nil
// usage map means no quota read was requested; an empty non-nil map means
// none of the requested accounts could be measured. System and hidden entries
// are excluded even when no quota read was requested.
func QuotaCandidates(provider string, profiles []string, data map[string]*UsageInfo) ([]string, error) {
	available := make([]string, 0, len(profiles))
	for _, name := range profiles {
		if !authfile.IsAutoSelectableProfile(name) {
			continue
		}
		if data == nil || QuotaIneligibilityReason(data[name]) == "" {
			available = append(available, name)
		}
	}
	if data != nil && len(available) == 0 {
		return nil, fmt.Errorf("no %s profiles with measured available quota; refusing usage-aware activation", provider)
	}
	return available, nil
}

// QuotaIneligibilityReason returns a display-safe reason for rejecting a
// quota measurement. Provider errors and model names may contain private data.
func QuotaIneligibilityReason(u *UsageInfo) string {
	return quotaIneligibilityReason(u, "Model-scoped")
}

// quotaIneligibilityReason is shared by callers that need a candidate list
// and Select itself. Quota eligibility precedes scoring: a failed read or
// exhausted allowance cannot become capacity through a health/plan bonus,
// random choice, or a reserve fallback. Missing optional windows are zero
// in this normalized representation; the adapter must validate that at least
// one general quota was actually measured before constructing an error-free
// row.
func quotaIneligibilityReason(u *UsageInfo, scopedLabel string) string {
	if u == nil {
		return "Usage data unavailable: no measured quota"
	}
	if u.Error != "" {
		return "Usage data unavailable: quota read failed"
	}
	if !u.QuotaValidUntil.IsZero() && !time.Now().Before(u.QuotaValidUntil) {
		return "Usage data unavailable: quota window reset since measurement"
	}
	windows := []struct {
		label   string
		percent int
	}{
		{"Primary", u.PrimaryPercent},
		{"Secondary", u.SecondaryPercent},
		{scopedLabel, u.ScopedPercent},
	}
	for _, w := range windows {
		if w.percent < 0 || w.percent > 100 {
			return fmt.Sprintf("%s quota has an invalid utilization", w.label)
		}
	}
	if u.AvailScore < 0 || u.AvailScore > 100 {
		return "Usage data unavailable: invalid availability score"
	}
	for _, w := range windows {
		if w.percent == 100 {
			return fmt.Sprintf("%s limit %d%% used (exhausted)", w.label, w.percent)
		}
	}
	return ""
}
