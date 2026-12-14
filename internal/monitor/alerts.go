package monitor

import (
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/usage"
)

// Alert represents a monitor alert for a profile.
type Alert struct {
	Type    AlertType
	Message string
	Since   time.Time
}

// AlertType indicates the severity of a monitor alert.
type AlertType int

const (
	AlertNone      AlertType = iota
	AlertWarning             // 70-85%
	AlertCritical            // 85-95%
	AlertExhausted           // 95-100%
)

const (
	warningThreshold   = 70.0
	criticalThreshold  = 85.0
	exhaustedThreshold = 95.0
)

func evaluateAlert(info *usage.UsageInfo, now time.Time) *Alert {
	if info == nil {
		return nil
	}

	percent := usagePercent(info)
	if percent <= 0 {
		return nil
	}

	switch {
	case percent >= exhaustedThreshold:
		return &Alert{
			Type:    AlertExhausted,
			Message: fmt.Sprintf("Usage at %.0f%% (limit nearly exhausted)", percent),
			Since:   now,
		}
	case percent >= criticalThreshold:
		return &Alert{
			Type:    AlertCritical,
			Message: fmt.Sprintf("Usage at %.0f%%", percent),
			Since:   now,
		}
	case percent >= warningThreshold:
		return &Alert{
			Type:    AlertWarning,
			Message: fmt.Sprintf("Usage at %.0f%%", percent),
			Since:   now,
		}
	default:
		return nil
	}
}

// usageUnavailable returns a short, human-readable reason when usage could not
// be fetched/computed for a profile, or "" when usable numeric quota is present. It
// lets the table explain why a logged-in account shows no usage (e.g. an expired
// access token that needs re-login) instead of rendering a misleading "0%" bar
// (issue #37).
func usageUnavailable(info *usage.UsageInfo) string {
	if info == nil {
		return "no usage data"
	}
	if usagePercent(info) >= 0 {
		return ""
	}
	note := info.QuotaNote
	if note == "" {
		note = info.Error
	}
	if note == "" {
		note = "numeric quota unavailable"
	}
	return "no usage: " + shortUsageError(note)
}

// shortUsageError condenses common usage-fetch errors into a brief hint that
// fits in the table without wrapping.
func shortUsageError(err string) string {
	e := strings.ToLower(err)
	switch {
	case strings.Contains(e, "unauthorized"), strings.Contains(e, "token expired"),
		strings.Contains(e, "expired or invalid"), strings.Contains(e, "401"):
		return "auth expired (re-login)"
	case strings.Contains(e, "missing access token"), strings.Contains(e, "not logged in"),
		strings.Contains(e, "no access token"):
		return "not logged in"
	case strings.Contains(e, "not yet supported"), strings.Contains(e, "unsupported"),
		strings.Contains(e, "not supported"), strings.Contains(e, "does not support"):
		return "usage not supported"
	case strings.Contains(e, "saved quota credential changed"):
		return "saved login changed (refresh)"
	}
	if len(err) > 40 {
		return err[:37] + "..."
	}
	return err
}

func usagePercent(info *usage.UsageInfo) float64 {
	// A missing, partial, or failed quota read is not a zero measurement,
	// including failures that occur before a provider sets QuotaStatus.
	if !info.NumericQuotaKnown() {
		return -1
	}
	window := info.MostConstrainedWindow()
	if window == nil {
		return -1
	}
	// Match the conservative measurement used by quota-based selection.
	return math.Max(window.Utilization*100, float64(window.UsedPercent))
}
