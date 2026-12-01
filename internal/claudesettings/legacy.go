package claudesettings

import (
	"encoding/json"
	"fmt"
)

// .claude.json is NOT settings.json: it also holds internal account/session
// caches. Share only known workflow fields here, not arbitrary internal state.
// Per-project policy is merged separately so history and session/usage caches
// never cross accounts. profile_keys can keep a whole top-level field private;
// "projects" opts the complete per-project map out of sharing.
var legacySharedKeys = []string{
	"mcpServers", "enabledMcpServers", "disabledMcpServers",
	"permissions", "autoMode", "model", "effortLevel", "hooks", "enabledPlugins",
	"theme", "editorMode", "preferredNotifChannel", "autoUpdates", "verbose",
	"autoCompactEnabled", "diffTool", "parallelTasksCount", "todoFeatureEnabled",
	"messageIdleNotifThresholdMs", "autoConnectIde", "shiftEnterKeyBindingInstalled",
	// Recommendation suppression belongs to the machine, including an explicit
	// false, zero or empty list that re-enables prompts (issue #143).
	"lspRecommendationDisabled", "lspRecommendationNeverPlugins", "lspRecommendationIgnoredCount",
}

var legacySharedProjectKeys = []string{
	"allowedTools", "hasTrustDialogAccepted", "mcpServers", "mcpContextUris",
	"enabledMcpjsonServers", "disabledMcpjsonServers",
	"hasClaudeMdExternalIncludesApproved", "hasClaudeMdExternalIncludesWarningShown",
}

var legacyAuthKeys = []string{
	"oauthAccount", "oauthToken", "sessionKey", "apiKey", "api_key", "primaryApiKey",
}

var legacyAccountCacheKeys = []string{
	"cachedUsageUtilization", "modelAccessCache", "orgModelDefaultCache",
	"passesEligibilityCache", "passesLastSeenRemaining", "cachedExtraUsageDisabledReason",
}

// LegacyAccountKeys returns the known authentication and account-cache fields
// excluded from an implicit real-home seed. Callers get an independent copy.
func LegacyAccountKeys() []string {
	keys := append([]string(nil), authKeys...)
	keys = append(keys, legacyAuthKeys...)
	return append(keys, legacyAccountCacheKeys...)
}

// SeedLegacy keeps enrollment's onboarding/preference bootstrap while removing
// known or configured account state. In particular, a private MCP/hook/project
// exception must take effect at creation, not just on the first refresh. This
// is only for an implicit host seed; an explicit snapshot is account-owned.
func SeedLegacy(data []byte, p Policy) ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	state, err := object(data)
	if err != nil {
		return nil, err
	}
	if data == nil {
		return nil, nil
	}
	env := envOf(state)
	if p.Mode == "per-profile" {
		// Only installation/readiness markers bootstrap a fresh private-policy
		// profile. Never seed the host's workflow choices as that account's own.
		seed := make(map[string]json.RawMessage)
		for _, key := range []string{"userID", "hasCompletedOnboarding"} {
			if value, ok := state[key]; ok && !p.scoped(key) {
				seed[key] = value
			}
		}
		state = seed
	} else {
		for _, key := range LegacyAccountKeys() {
			delete(state, key)
		}
		for key := range state {
			if p.scoped(key) {
				delete(state, key)
			}
		}
		sharedEnv := make(map[string]json.RawMessage)
		for _, key := range p.SharedEnvKeys {
			if value, ok := env[key]; ok {
				sharedEnv[key] = value
			}
		}
		if len(sharedEnv) > 0 {
			state["env"], _ = json.Marshal(sharedEnv)
		}
	}
	result, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(result, '\n'), nil
}

// LegacySharedPolicyKeys returns an independent copy of the legacy workflow
// allowlist for callers checking enrollment invariants. MergeLegacy remains
// the authority for applying policy, including configurable profile scopes.
func LegacySharedPolicyKeys() []string {
	return append([]string(nil), legacySharedKeys...)
}

// MergeLegacy preserves known live workflow fields in ~/.claude.json while
// replacing all account/session state with the selected profile's snapshot.
// Absence is authoritative for shared keys, including project approvals: a
// deleted permission or MCP registration must not return on the next switch.
func MergeLegacy(shared, account []byte, p Policy) ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	live, err := object(shared)
	if err != nil {
		return nil, fmt.Errorf("live .claude.json: %w", err)
	}
	target, err := object(account)
	if err != nil {
		return nil, fmt.Errorf("profile .claude.json: %w", err)
	}
	if err := validateCredentialStore(target); err != nil {
		return nil, fmt.Errorf("profile .claude.json: %w", err)
	}
	if shared == nil && account == nil {
		return nil, nil
	}
	if p.Mode != "per-profile" && shared != nil {
		for _, key := range legacySharedKeys {
			if contains(p.ProfileKeys, key) {
				continue
			}
			delete(target, key)
			if value, ok := live[key]; ok {
				target[key] = value
			}
		}
		if !contains(p.ProfileKeys, "projects") {
			if err := mergeLegacyProjects(live, target); err != nil {
				return nil, err
			}
		}
	}
	data, err := json.MarshalIndent(target, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// legacyProjects validates every entry before the caller changes anything.
// A missing/null map or null entry carries no workflow policy; other non-object
// values are corruption, not a reason to silently discard existing approvals.
func legacyProjects(obj map[string]json.RawMessage) (map[string]map[string]json.RawMessage, error) {
	projects := make(map[string]map[string]json.RawMessage)
	if raw, ok := obj["projects"]; ok {
		if err := json.Unmarshal(raw, &projects); err != nil {
			return nil, fmt.Errorf("projects must contain a JSON object with object entries")
		}
	}
	if projects == nil {
		projects = make(map[string]map[string]json.RawMessage)
	}
	return projects, nil
}

func mergeLegacyProjects(live, target map[string]json.RawMessage) error {
	shared, err := legacyProjects(live)
	if err != nil {
		return fmt.Errorf("live .claude.json: %w", err)
	}
	private, err := legacyProjects(target)
	if err != nil {
		return fmt.Errorf("profile .claude.json: %w", err)
	}

	// Start with only the selected account's project-local state, stripping
	// every previously shared field even for projects deleted in the real home.
	for path, entry := range private {
		for _, key := range legacySharedProjectKeys {
			delete(entry, key)
		}
		if len(entry) == 0 {
			delete(private, path)
		}
	}
	for path, entry := range shared {
		for _, key := range legacySharedProjectKeys {
			if value, ok := entry[key]; ok {
				if private[path] == nil {
					private[path] = make(map[string]json.RawMessage)
				}
				private[path][key] = value
			}
		}
	}
	delete(target, "projects")
	if len(private) > 0 {
		raw, err := json.Marshal(private)
		if err != nil {
			return fmt.Errorf("encode profile projects: %w", err)
		}
		target["projects"] = raw
	}
	return nil
}

// LegacyIdentity excludes installation IDs and workflow state. A retained
// policy-only .claude.json is not evidence of authentication after logout.
func LegacyIdentity(data []byte) ([]byte, error) {
	obj, err := object(data)
	if err != nil {
		return nil, err
	}
	fields := make(map[string]json.RawMessage)
	for _, key := range legacyAuthKeys {
		if value, ok := obj[key]; ok {
			fields[key] = value
		}
	}
	// Canonicalize nested account objects using the same lossless machinery.
	raw, err := json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	return Identity(raw, Policy{ProfileKeys: legacyAuthKeys})
}

func PrepareLegacyRestore(snapshotPath, livePath string, p Policy) (*Update, error) {
	return prepare(snapshotPath, livePath, livePath, p, MergeLegacy)
}

// WithOAuthAccount replaces independently mutable native identity metadata
// with the account verified for the selected credential. Nil explicitly drops
// an unverified label. All unrelated fields retain their original JSON values.
func WithOAuthAccount(data []byte, account json.RawMessage) ([]byte, error) {
	obj, err := object(data)
	if err != nil {
		return nil, err
	}
	if account == nil {
		if _, exists := obj["oauthAccount"]; !exists {
			return data, nil
		}
		delete(obj, "oauthAccount")
	} else {
		var validated map[string]json.RawMessage
		if json.Unmarshal(account, &validated) != nil || validated == nil {
			return nil, fmt.Errorf("verified OAuth account must be an object")
		}
		obj["oauthAccount"] = account
	}
	return json.MarshalIndent(obj, "", "  ")
}

// PrepareOAuthAccount normalizes only the account label in a captured state
// document. Keeping a live credential must preserve every unrelated setting
// and session field, without merging an older saved document over it.
func PrepareOAuthAccount(path string, before []byte, account json.RawMessage, verify func() error) (*Update, error) {
	if verify == nil {
		return nil, fmt.Errorf("claude account metadata requires a source guard")
	}
	after, err := WithOAuthAccount(before, account)
	if err != nil {
		return nil, err
	}
	update, err := prepareIdentityOnlyUpdate(path, before, after, verify)
	if err != nil {
		return nil, err
	}
	return update, update.checkUnchanged()
}

// PrepareLegacyRestoreAccount uses the ordinary guarded settings transaction,
// including source rechecks, with identity supplied by credential verification.
func PrepareLegacyRestoreAccount(snapshotPath, livePath string, p Policy, account json.RawMessage) (*Update, error) {
	return prepare(snapshotPath, livePath, livePath, p, func(shared, snapshot []byte, p Policy) ([]byte, error) {
		selected, err := WithOAuthAccount(snapshot, account)
		if err != nil {
			return nil, err
		}
		return MergeLegacy(shared, selected, p)
	})
}

func PrepareLegacyRefresh(sharedPath, profilePath string, p Policy) (*Update, error) {
	update, err := PrepareLegacyImport(sharedPath, profilePath, profilePath, p)
	if err != nil {
		return nil, err
	}
	changed, err := update.ChangedKeys()
	if err != nil {
		return nil, err
	}
	if len(changed) == 0 && (update.before == nil) == (update.after == nil) {
		// A refresh with no semantic changes must not reformat a private
		// document on every launch, including per-profile mode. Apply still
		// checks for intervening edits and detaches shared links when needed.
		update.after = update.before
	}
	return update, nil
}

func PrepareLegacyImport(sharedPath, accountPath, destination string, p Policy) (*Update, error) {
	return prepare(accountPath, sharedPath, destination, p, MergeLegacy)
}

func PrepareLegacyClear(path string, p Policy) (*Update, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	p.Mode = "shared"
	return PrepareLegacyRestore("", path, p)
}
