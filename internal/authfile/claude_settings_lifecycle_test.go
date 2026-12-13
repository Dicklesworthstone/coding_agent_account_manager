package authfile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/claudesettings"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/keychain"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/testutil"
)

func writeClaudeSettingsTestFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
}

func saveClaudeSettingsTestPolicy(t *testing.T, p claudesettings.Policy) {
	t.Helper()
	data, err := json.Marshal(map[string]interface{}{"claude_settings": p})
	if err != nil {
		t.Fatal(err)
	}
	writeClaudeSettingsTestFile(t, claudesettings.CAAMConfigPath(), string(data))
}

func claudeSettingsRefreshFixture(t *testing.T) (*Vault, map[string]string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("CAAM_KEYCHAIN", "0")
	vault := NewVault(filepath.Join(home, "vault"))
	paths := map[string]string{
		"live-settings": filepath.Join(home, ".claude", "settings.json"),
		"live-state":    filepath.Join(home, ".claude.json"),
		"settings":      vault.BackupPath("claude", "saved", "settings.json"),
		"state":         vault.BackupPath("claude", "saved", ".claude.json"),
		"credentials":   vault.BackupPath("claude", "saved", ".credentials.json"),
		"metadata":      vault.BackupPath("claude", "saved", "meta.json"),
		"proof":         vault.BackupPath("claude", "saved", identity.ClaudeIdentityCacheFile),
	}
	for name, body := range map[string]string{
		"live-settings": `{"model":"current","apiKeyHelper":"native-secret-helper","env":{"TOKEN":"native-secret"},"permissions":{"allow":["Read"]}}`,
		"live-state":    `{"oauthAccount":{"accountUuid":"native-account"},"lspRecommendationIgnoredCount":5,"projects":{"/project":{"allowedTools":["Read"]}}}`,
		"settings":      `{"model":"old","apiKeyHelper":"saved-secret-helper","env":{"TOKEN":"saved-secret"},"permissions":{"allow":["Write"]}}`,
		"state":         `{"oauthAccount":{"accountUuid":"saved-account"},"lspRecommendationIgnoredCount":0,"cachedUsageUtilization":77,"projects":{"/project":{"allowedTools":["Write"],"history":["saved-session"]}}}`,
		// Deliberately not valid credential/metadata JSON: policy refresh must
		// neither parse these artifacts nor attempt to repair their contents.
		"credentials": "opaque saved credential bytes",
		"metadata":    "opaque saved metadata bytes",
		"proof":       "opaque saved ownership bytes",
	} {
		writeClaudeSettingsTestFile(t, paths[name], body)
	}
	return vault, paths
}

func TestRefreshClaudeSettingsPreviewApplyAndIdempotence(t *testing.T) {
	vault, paths := claudeSettingsRefreshFixture(t)
	var frozen []*isolatedSourceFile
	for _, name := range []string{"live-settings", "live-state", "credentials", "metadata", "proof"} {
		file, err := readIsolatedSourceFile(paths[name], true, MaxSettingsDocumentBytes)
		if err != nil {
			t.Fatal(err)
		}
		frozen = append(frozen, file)
	}
	before := make(map[string]*isolatedSourceFile)
	for _, name := range []string{"settings", "state"} {
		file, err := readIsolatedSourceFile(paths[name], true, MaxSettingsDocumentBytes)
		if err != nil {
			t.Fatal(err)
		}
		before[name] = file
	}
	preview, err := vault.RefreshClaudeSettings(context.Background(), "saved", false)
	if err != nil || !preview.Changed || !preview.DryRun || preview.Applied || len(preview.Changes) != 2 {
		t.Fatalf("preview = %+v, %v", preview, err)
	}
	for _, file := range before {
		if err := file.unchanged(); err != nil {
			t.Fatalf("preview changed settings: %v", err)
		}
	}
	if _, err := os.Lstat(filepath.Join(vault.BasePath(), vaultMutationLockName)); !os.IsNotExist(err) {
		t.Fatalf("preview created a mutation lock: %v", err)
	}
	result, err := vault.RefreshClaudeSettings(context.Background(), "saved", true)
	if err != nil || !result.Changed || result.DryRun || !result.Applied {
		t.Fatalf("apply = %+v, %v", result, err)
	}
	encoded, err := json.Marshal(result)
	if err != nil || bytes.Contains(encoded, []byte("secret")) || bytes.Contains(encoded, []byte("saved-account")) {
		t.Fatal("refresh output exposes settings values")
	}
	for _, file := range frozen {
		if err := file.unchanged(); err != nil {
			t.Fatalf("refresh touched credentials, metadata, or native state: %v", err)
		}
	}
	settings, err := os.ReadFile(paths["settings"])
	if err != nil {
		t.Fatal(err)
	}
	var policy map[string]json.RawMessage
	if err := json.Unmarshal(settings, &policy); err != nil || string(policy["model"]) != `"current"` || string(policy["apiKeyHelper"]) != `"saved-secret-helper"` {
		t.Fatalf("wrong refreshed settings: %v", err)
	}
	beforeIdentity, err := claudesettings.Identity(before["settings"].data, claudesettings.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	afterIdentity, err := claudesettings.Identity(settings, claudesettings.Policy{})
	if err != nil || !bytes.Equal(beforeIdentity, afterIdentity) {
		t.Fatal("policy refresh changed saved settings authentication")
	}
	state, err := os.ReadFile(paths["state"])
	if err != nil {
		t.Fatal(err)
	}
	var legacy map[string]json.RawMessage
	if err := json.Unmarshal(state, &legacy); err != nil || string(legacy["lspRecommendationIgnoredCount"]) != "5" || string(legacy["cachedUsageUtilization"]) != "77" || !bytes.Contains(legacy["projects"], []byte("saved-session")) {
		t.Fatal("legacy refresh lost account/session state or machine preferences")
	}
	oldOwner, _ := claudesettings.LegacyIdentity(before["state"].data)
	newOwner, err := claudesettings.LegacyIdentity(state)
	if err != nil || !bytes.Equal(oldOwner, newOwner) {
		t.Fatal("legacy refresh changed the saved account")
	}
	var current []*isolatedSourceFile
	for _, name := range []string{"settings", "state"} {
		file, err := readIsolatedSourceFile(paths[name], true, MaxSettingsDocumentBytes)
		if err != nil {
			t.Fatal(err)
		}
		current = append(current, file)
	}
	result, err = vault.RefreshClaudeSettings(context.Background(), "saved", true)
	if err != nil || result.Changed || len(result.Changes) != 0 {
		t.Fatalf("repeated refresh = %+v, %v", result, err)
	}
	for _, file := range current {
		if err := file.unchanged(); err != nil {
			t.Fatalf("idempotent refresh rewrote a document: %v", err)
		}
	}
}

func TestRefreshClaudeSettingsPolicyAndAbsentSources(t *testing.T) {
	for _, scenario := range []string{"per-profile", "private keys and shared env", "missing native files", "explicit absent config", "authoritative empty source", "missing target files", "hidden exact user"} {
		t.Run(scenario, func(t *testing.T) {
			vault, paths := claudeSettingsRefreshFixture(t)
			profile := "saved"
			unchanged := false
			switch scenario {
			case "per-profile":
				saveClaudeSettingsTestPolicy(t, claudesettings.Policy{Mode: "per-profile"})
				unchanged = true
			case "private keys and shared env":
				saveClaudeSettingsTestPolicy(t, claudesettings.Policy{ProfileKeys: []string{"model"}, SharedEnvKeys: []string{"EDITOR"}})
				writeClaudeSettingsTestFile(t, paths["live-settings"], `{"model":"live","env":{"EDITOR":"new-editor","TOKEN":"native-secret"}}`)
				writeClaudeSettingsTestFile(t, paths["settings"], `{"model":"private","env":{"EDITOR":"old-editor","TOKEN":"saved-secret"}}`)
			case "missing native files":
				for _, name := range []string{"live-settings", "live-state"} {
					if err := os.Rename(paths[name], paths[name]+".preserved"); err != nil {
						t.Fatal(err)
					}
				}
				unchanged = true
			case "explicit absent config":
				t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(t.TempDir(), "absent"))
				unchanged = true
			case "authoritative empty source":
				writeClaudeSettingsTestFile(t, paths["live-settings"], `{}`)
				writeClaudeSettingsTestFile(t, paths["live-state"], `{}`)
			case "missing target files":
				for _, name := range []string{"settings", "state"} {
					if err := os.Rename(paths[name], paths[name]+".preserved"); err != nil {
						t.Fatal(err)
					}
				}
			case "hidden exact user":
				profile = ".private-account"
				if err := os.Rename(vault.ProfilePath("claude", "saved"), vault.ProfilePath("claude", profile)); err != nil {
					t.Fatal(err)
				}
				paths["settings"] = vault.BackupPath("claude", profile, "settings.json")
				paths["state"] = vault.BackupPath("claude", profile, ".claude.json")
			}
			var before []*isolatedSourceFile
			for _, name := range []string{"settings", "state"} {
				file, err := readIsolatedSourceFile(paths[name], false, MaxSettingsDocumentBytes)
				if err != nil {
					t.Fatal(err)
				}
				before = append(before, file)
			}
			result, err := vault.RefreshClaudeSettings(context.Background(), profile, true)
			if err != nil {
				t.Fatal(err)
			}
			if unchanged {
				if result.Changed || len(result.Changes) != 0 {
					t.Fatalf("unexpected policy changes: %+v", result)
				}
				for _, file := range before {
					if err := file.unchanged(); err != nil {
						t.Fatal(err)
					}
				}
				return
			}
			settings, _ := os.ReadFile(paths["settings"])
			state, _ := os.ReadFile(paths["state"])
			if scenario == "private keys and shared env" {
				var obj struct {
					Model string            `json:"model"`
					Env   map[string]string `json:"env"`
				}
				if json.Unmarshal(settings, &obj) != nil || obj.Model != "private" || obj.Env["EDITOR"] != "new-editor" || obj.Env["TOKEN"] != "saved-secret" {
					t.Fatal("configured private/shared policy was not preserved")
				}
			}
			if scenario == "authoritative empty source" && (bytes.Contains(settings, []byte("permissions")) || bytes.Contains(state, []byte("allowedTools")) || bytes.Contains(state, []byte("lspRecommendationIgnoredCount"))) {
				t.Fatal("deleted native policy was resurrected from the snapshot")
			}
			if scenario == "missing target files" && (bytes.Contains(settings, []byte("native-secret")) || bytes.Contains(state, []byte("native-account"))) {
				t.Fatal("new settings copied the native account")
			}
		})
	}
}

func TestRefreshClaudeSettingsRelocatedVault(t *testing.T) {
	vault, paths := claudeSettingsRefreshFixture(t)
	ctx := context.Background()
	alias := filepath.Join(t.TempDir(), "vault")
	if err := os.Symlink(vault.BasePath(), alias); err != nil {
		t.Skipf("fixture links unavailable: %v", err)
	}
	relocated := NewVault(alias)
	preview, err := relocated.RefreshClaudeSettings(ctx, "saved", false)
	if err != nil || !preview.DryRun || !preview.Changed {
		t.Fatalf("preview through vault root alias = %+v, %v", preview, err)
	}
	applied, err := relocated.RefreshClaudeSettings(ctx, "saved", true)
	if err != nil || !applied.Applied || !applied.Changed {
		t.Fatalf("apply through vault root alias = %+v, %v", applied, err)
	}
	writeClaudeSettingsTestFile(t, paths["live-settings"], `{"model":"later"}`)
	plan, err := relocated.prepareClaudeSettingsRefresh(ctx, "saved")
	if err != nil {
		t.Fatal(err)
	}
	before, err := readIsolatedSourceFile(paths["settings"], true, MaxSettingsDocumentBytes)
	if err != nil {
		t.Fatal(err)
	}
	// The replacement deliberately leads back to the same profile. Checking
	// only the final destination would allow the changed root to go unnoticed.
	other := t.TempDir()
	if err := os.Symlink(filepath.Join(vault.BasePath(), "claude"), filepath.Join(other, "claude")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(alias, alias+".previous"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, alias); err != nil {
		t.Fatal(err)
	}
	if err := plan.apply(); err == nil {
		t.Fatal("published a refresh after the configured vault root changed")
	}
	if err := before.unchanged(); err != nil {
		t.Fatalf("retargeted refresh changed the snapshot: %v", err)
	}
}

func TestRefreshClaudeSettingsRejectsInvalidInputsWithoutWriting(t *testing.T) {
	for _, scenario := range []string{"live-settings", "live-state", "settings", "state", "policy", "system", "transaction", "noncanonical", "missing profile", "native inside vault", "linked provider", "linked profile", "linked destination", "hardlinked destination"} {
		t.Run(scenario, func(t *testing.T) {
			vault, paths := claudeSettingsRefreshFixture(t)
			profile := "saved"
			switch scenario {
			case "live-settings", "live-state", "settings", "state":
				writeClaudeSettingsTestFile(t, paths[scenario], `{"invalid":`)
			case "policy":
				writeClaudeSettingsTestFile(t, claudesettings.CAAMConfigPath(), `{"claude_settings":{"mode":"unknown"}}`)
			case "system":
				profile = "_original"
			case "transaction":
				profile = ".caam_import_private"
			case "noncanonical":
				profile = " saved "
			case "missing profile":
				profile = "missing"
			case "native inside vault":
				t.Setenv("CLAUDE_CONFIG_DIR", vault.ProfilePath("claude", "saved"))
			case "linked provider", "linked profile":
				dir := vault.ProfilePath("claude", "saved")
				if scenario == "linked provider" {
					dir = filepath.Dir(dir)
				}
				if err := os.Rename(dir, dir+".preserved"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(dir+".preserved", dir); err != nil {
					t.Skipf("fixture links unavailable: %v", err)
				}
			case "linked destination", "hardlinked destination":
				if err := os.Rename(paths["settings"], paths["settings"]+".preserved"); err != nil {
					t.Fatal(err)
				}
				link := os.Symlink
				if scenario == "hardlinked destination" {
					link = os.Link
				}
				if err := link(paths["live-settings"], paths["settings"]); err != nil {
					t.Skipf("fixture links unavailable: %v", err)
				}
			}
			before := make(map[string][]byte)
			for name, path := range paths {
				before[name], _ = os.ReadFile(path)
			}
			if _, err := vault.RefreshClaudeSettings(context.Background(), profile, true); err == nil {
				t.Fatal("invalid refresh accepted")
			}
			for name, path := range paths {
				data, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(data, before[name]) {
					t.Fatalf("rejected refresh changed %s: %v", name, err)
				}
			}
			if _, err := os.Lstat(filepath.Join(vault.BasePath(), vaultMutationLockName)); !os.IsNotExist(err) {
				t.Fatalf("invalid preparation created a mutation lock: %v", err)
			}
		})
	}
}

func TestRefreshClaudeSettingsRejectsForeignHardlinkedDocuments(t *testing.T) {
	for _, document := range []string{"settings", "state"} {
		for _, source := range []string{"other-profile", "raw-credentials"} {
			for _, apply := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/apply=%v", document, source, apply), func(t *testing.T) {
					vault, paths := claudeSettingsRefreshFixture(t)
					foreign := vault.BackupPath("claude", "other", filepath.Base(paths[document]))
					if source == "raw-credentials" {
						foreign = paths["credentials"]
					}
					// A foreign settings document or raw credential can be valid
					// JSON carrying helper/env auth. It must not become this
					// profile's authentication source through a hard-linked name.
					writeClaudeSettingsTestFile(t, foreign, `{"claudeAiOauth":{"accessToken":"foreign-access","refreshToken":"foreign-refresh"},"apiKeyHelper":"foreign-helper","env":{"ANTHROPIC_AUTH_TOKEN":"foreign-token"},"oauthAccount":{"accountUuid":"foreign-account"},"sessionKey":"foreign-session"}`)
					paths["foreign"] = foreign
					path := paths[document]
					paths["preserved"] = path + ".preserved"
					if err := os.Rename(path, paths["preserved"]); err != nil {
						t.Fatal(err)
					}
					if err := os.Link(foreign, path); err != nil {
						t.Skipf("fixture hardlinks unavailable: %v", err)
					}
					var frozen []*isolatedSourceFile
					for _, path := range paths {
						file, err := readIsolatedSourceFile(path, true, MaxSettingsDocumentBytes)
						if err != nil {
							t.Fatal(err)
						}
						frozen = append(frozen, file)
					}
					if _, err := vault.RefreshClaudeSettings(context.Background(), "saved", apply); err == nil {
						t.Fatal("refresh accepted another file's authentication through a hardlinked destination")
					}
					for _, file := range frozen {
						if err := file.unchanged(); err != nil {
							t.Fatalf("rejected hardlink changed a captured file: %v", err)
						}
					}
					if _, err := os.Lstat(filepath.Join(vault.BasePath(), vaultMutationLockName)); !os.IsNotExist(err) {
						t.Fatalf("invalid preparation created a mutation lock: %v", err)
					}
				})
			}
		}
	}
}

func TestRefreshClaudeSettingsRejectsNewHardlinksAfterPreparation(t *testing.T) {
	for _, document := range []string{"settings", "state"} {
		for _, current := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/current=%v", document, current), func(t *testing.T) {
				vault, paths := claudeSettingsRefreshFixture(t)
				if current {
					if _, err := vault.RefreshClaudeSettings(context.Background(), "saved", true); err != nil {
						t.Fatal(err)
					}
				}
				plan, err := vault.prepareClaudeSettingsRefresh(context.Background(), "saved")
				if err != nil {
					t.Fatal(err)
				}
				if plan.result.Changed == current {
					t.Fatalf("wrong change status for current=%v: %+v", current, plan.result)
				}
				// Adding a second name changes no content, inode, size or mtime.
				// The target's single-owner check must still invalidate the plan,
				// including when policy refresh would otherwise be a no-op.
				alias := vault.BackupPath("claude", "other", filepath.Base(paths[document]))
				if err := os.MkdirAll(filepath.Dir(alias), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Link(paths[document], alias); err != nil {
					t.Skipf("fixture hardlinks unavailable: %v", err)
				}
				paths["alias"] = alias
				var frozen []*isolatedSourceFile
				for _, path := range paths {
					file, err := readIsolatedSourceFile(path, true, MaxSettingsDocumentBytes)
					if err != nil {
						t.Fatal(err)
					}
					frozen = append(frozen, file)
				}
				if err := plan.apply(); err == nil {
					t.Fatal("refresh ignored a new hardlink added after preparation")
				}
				for _, file := range frozen {
					if err := file.unchanged(); err != nil {
						t.Fatalf("rejected hardlink changed a captured file: %v", err)
					}
				}
			})
		}
	}
}

func TestRefreshClaudeSettingsRejectsReplacedSourcesAndDestinations(t *testing.T) {
	for _, scenario := range []string{"source bytes", "same-byte source replacement", "destination replacement", "profile directory replacement", "policy replacement", "source selection", "cancelled"} {
		t.Run(scenario, func(t *testing.T) {
			vault, paths := claudeSettingsRefreshFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			plan, err := vault.prepareClaudeSettingsRefresh(ctx, "saved")
			if err != nil {
				t.Fatal(err)
			}
			switch scenario {
			case "source bytes":
				writeClaudeSettingsTestFile(t, paths["live-settings"], `{"model":"newer"}`)
			case "same-byte source replacement", "destination replacement":
				name := "live-settings"
				if scenario == "destination replacement" {
					name = "settings"
				}
				data, _ := os.ReadFile(paths[name])
				writeClaudeSettingsTestFile(t, paths[name]+".replacement", string(data))
				if err := os.Rename(paths[name]+".replacement", paths[name]); err != nil {
					t.Fatal(err)
				}
			case "profile directory replacement":
				dir := vault.ProfilePath("claude", "saved")
				if err := os.Rename(dir, dir+".previous"); err != nil {
					t.Fatal(err)
				}
				writeClaudeSettingsTestFile(t, paths["settings"], `{"model":"independent"}`)
				writeClaudeSettingsTestFile(t, paths["state"], `{"oauthAccount":{"accountUuid":"independent"}}`)
			case "policy replacement":
				saveClaudeSettingsTestPolicy(t, claudesettings.Policy{Mode: "per-profile"})
			case "source selection":
				t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
			case "cancelled":
				cancel()
			}
			var before []*isolatedSourceFile
			for _, name := range []string{"settings", "state"} {
				file, err := readIsolatedSourceFile(paths[name], true, MaxSettingsDocumentBytes)
				if err != nil {
					t.Fatal(err)
				}
				before = append(before, file)
			}
			if err := plan.apply(); err == nil {
				t.Fatal("stale prepared refresh was published")
			}
			for _, file := range before {
				if err := file.unchanged(); err != nil {
					t.Fatalf("rejected refresh touched the replacement: %v", err)
				}
			}
		})
	}
}

func TestRefreshClaudeSettingsRollsBackAfterSourceChangeDuringPublication(t *testing.T) {
	vault, paths := claudeSettingsRefreshFixture(t)
	settingsBefore, _ := os.ReadFile(paths["settings"])
	stateBefore, _ := os.ReadFile(paths["state"])
	plan, err := vault.prepareClaudeSettingsRefresh(context.Background(), "saved")
	if err != nil {
		t.Fatal(err)
	}
	changed := false
	if err := plan.updates[1].AddGuard(func() error {
		current, err := os.ReadFile(paths["settings"])
		if err != nil {
			return err
		}
		if !changed && !bytes.Equal(current, settingsBefore) {
			changed = true
			return os.WriteFile(paths["live-settings"], []byte(`{"model":"new-native-edit"}`), 0600)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := plan.apply(); err == nil || !changed {
		t.Fatalf("source replacement during publication was accepted: changed=%v err=%v", changed, err)
	}
	for name, want := range map[string][]byte{"settings": settingsBefore, "state": stateBefore} {
		got, err := os.ReadFile(paths[name])
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("rollback did not restore %s: %v", name, err)
		}
	}
	live, err := os.ReadFile(paths["live-settings"])
	if err != nil || string(live) != `{"model":"new-native-edit"}` {
		t.Fatal("rollback changed independently edited native settings")
	}
}

// A selected account must contain a credential before restore changes live
// settings or auth. Identity metadata is especially misleading after a macOS
// backup failed to capture the login keychain (issue #113).
func TestClaudeCredentialPreflightRejectsIncompleteSnapshots(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  error
	}{
		{"metadata only", nil, ErrNoCredentials},
		{"account identity only", map[string]string{".claude.json": `{"oauthAccount":{"emailAddress":"target@example.com","accountUuid":"target"}}`}, ErrNoCredentials},
		{"shared policy only", map[string]string{".claude.json": `{"mcpServers":{},"permissions":{"allow":["Read"]}}`}, ErrNoCredentials},
		{"login selection only", map[string]string{"settings.json": `{"forceLoginMethod":"claudeai","forceLoginOrgUUID":"target"}`}, ErrNoCredentials},
		{"unrelated environment", map[string]string{"settings.json": `{"env":{"EDITOR":"vim","ANTHROPIC_BASE_URL":"https://example.invalid"}}`}, ErrNoCredentials},
		{"empty helper", map[string]string{"settings.json": `{"apiKeyHelper":"  "}`}, ErrNoCredentials},
		{"empty API key", map[string]string{"settings.json": `{"env":{"ANTHROPIC_API_KEY":""}}`}, ErrNoCredentials},
		{"unrecognized token field", map[string]string{".claude.json": `{"token":"looks-like-auth"}`}, ErrNoCredentials},
		{"empty primary object", map[string]string{".credentials.json": `{}`}, ErrNoCredentials},
		{"refresh without access", map[string]string{".credentials.json": `{"claudeAiOauth":{"refreshToken":"target-refresh"}}`}, ErrNoCredentials},
		{"expiry without access", map[string]string{".credentials.json": `{"claudeAiOauth":{"expiresAt":1893456000000}}`}, ErrNoCredentials},
		{"blank access", map[string]string{".credentials.json": `{"claudeAiOauth":{"accessToken":" "}}`}, ErrNoCredentials},
		{"null primary", map[string]string{".credentials.json": `null`}, ErrInvalidCredentials},
		{"array primary", map[string]string{".credentials.json": `[]`}, ErrInvalidCredentials},
		{"empty primary file", map[string]string{".credentials.json": ``}, ErrInvalidCredentials},
		{"malformed primary", map[string]string{".credentials.json": `{"claudeAiOauth":`}, ErrInvalidCredentials},
		{"null OAuth block", map[string]string{".credentials.json": `{"claudeAiOauth":null}`}, ErrInvalidCredentials},
		{"null access", map[string]string{".credentials.json": `{"claudeAiOauth":{"accessToken":null}}`}, ErrInvalidCredentials},
		{"numeric access", map[string]string{".credentials.json": `{"claudeAiOauth":{"accessToken":123}}`}, ErrInvalidCredentials},
		{"null refresh", map[string]string{".credentials.json": `{"claudeAiOauth":{"accessToken":"opaque","refreshToken":null}}`}, ErrInvalidCredentials},
		{"numeric refresh", map[string]string{".credentials.json": `{"claudeAiOauth":{"accessToken":"opaque","refreshToken":123}}`}, ErrInvalidCredentials},
		{"null expiry", map[string]string{".credentials.json": `{"claudeAiOauth":{"accessToken":"opaque","expiresAt":null}}`}, ErrInvalidCredentials},
		{"malformed expiry", map[string]string{".credentials.json": `{"claudeAiOauth":{"accessToken":"opaque","expiresAt":"broken"}}`}, ErrInvalidCredentials},
		{"negative expiry", map[string]string{".credentials.json": `{"claudeAiOauth":{"accessToken":"opaque","expiresAt":-1}}`}, ErrInvalidCredentials},
		{"overflow expiry", map[string]string{".credentials.json": `{"claudeAiOauth":{"accessToken":"opaque","expiresAt":1e100}}`}, ErrInvalidCredentials},
		{"null primary cannot fall through to helper", map[string]string{".credentials.json": `null`, "settings.json": `{"apiKeyHelper":"target-helper"}`}, ErrInvalidCredentials},
		{"empty primary cannot fall through to helper", map[string]string{".credentials.json": `{}`, "settings.json": `{"apiKeyHelper":"target-helper"}`}, ErrNoCredentials},
		{"null legacy token", map[string]string{".claude.json": `{"oauthToken":null}`}, ErrInvalidCredentials},
		{"null helper", map[string]string{"settings.json": `{"apiKeyHelper":null}`}, ErrInvalidCredentials},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("CLAUDE_CONFIG_DIR", "")
			t.Setenv("CAAM_KEYCHAIN", "0")
			fileSet := ClaudeAuthFiles()
			vault := NewVault(filepath.Join(home, "vault"))
			profileDir := vault.ProfilePath("claude", "target")
			writeClaudeSettingsTestFile(t, filepath.Join(profileDir, "meta.json"), `{"identity":"target@example.com"}`)
			for name, body := range tt.files {
				writeClaudeSettingsTestFile(t, filepath.Join(profileDir, name), body)
			}
			live := map[string]string{
				fileSet.Files[0].Path: `{"claudeAiOauth":{"accessToken":"live-access","refreshToken":"live-refresh"}}`,
				fileSet.Files[1].Path: `{"oauthAccount":{"accountUuid":"live"},"mcpServers":{"live":{}}}`,
				fileSet.Files[3].Path: `{"apiKeyHelper":"live-helper","permissions":{"allow":["Read"]}}`,
			}
			for path, body := range live {
				writeClaudeSettingsTestFile(t, path, body)
			}
			if err := vault.ValidateProfileCredentials(fileSet, "target"); !errors.Is(err, tt.want) {
				t.Fatalf("ValidateProfileCredentials() = %v, want %v", err, tt.want)
			}
			if err := vault.Restore(fileSet, "target"); !errors.Is(err, tt.want) {
				t.Fatalf("Restore() = %v, want %v", err, tt.want)
			}
			for path, body := range live {
				if got, err := os.ReadFile(path); err != nil || string(got) != body {
					t.Fatalf("failed activation changed live %s: %v", filepath.Base(path), err)
				}
			}
			for name, body := range tt.files {
				if got, err := os.ReadFile(filepath.Join(profileDir, name)); err != nil || string(got) != body {
					t.Fatalf("validation/restore changed snapshot %s: %v", name, err)
				}
			}
		})
	}
}

func TestClaudeCredentialPreflightAcceptsSupportedSources(t *testing.T) {
	tests := []struct{ name, filename, body string }{
		{"opaque OAuth access without expiry", ".credentials.json", `{"claudeAiOauth":{"accessToken":"opaque"}}`},
		{"OAuth with refresh and expiry", ".credentials.json", `{"claudeAiOauth":{"accessToken":"opaque","refreshToken":"refresh","expiresAt":1893456000000}}`},
		{"expired OAuth remains locally restorable", ".credentials.json", `{"claudeAiOauth":{"accessToken":"opaque","refreshToken":"refresh","expiresAt":1000}}`},
		{"empty refresh is access-only", ".credentials.json", `{"claudeAiOauth":{"accessToken":"opaque","refreshToken":""}}`},
		{"legacy OAuth token", ".claude.json", `{"oauthToken":"opaque"}`},
		{"legacy session key", ".claude.json", `{"sessionKey":"opaque"}`},
		{"legacy API key", ".claude.json", `{"primaryApiKey":"test-key"}`},
		{"flat OAuth", "auth.json", `{"access_token":"opaque","refresh_token":"refresh"}`},
		{"API helper", "settings.json", `{"apiKeyHelper":"target-helper"}`},
		{"API key environment", "settings.json", `{"env":{"ANTHROPIC_API_KEY":"test-key"}}`},
		{"OAuth environment", "settings.json", `{"env":{"CLAUDE_CODE_OAUTH_TOKEN":"opaque"}}`},
		{"encrypted desktop cache", "config.json", `{"oauth:tokenCacheV2":"encrypted-cache"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("CLAUDE_CONFIG_DIR", "")
			t.Setenv("CAAM_KEYCHAIN", "0")
			fileSet := ClaudeAuthFiles()
			vault := NewVault(filepath.Join(home, "vault"))
			snapshot := vault.BackupPath("claude", "target", tt.filename)
			writeClaudeSettingsTestFile(t, snapshot, tt.body)
			if tt.filename == claudeCredentialsFile {
				setClaudeFixtureIdentities(t, vault, map[string]identity.Identity{
					tt.body: {AccountID: "verified-target", OrganizationID: "verified-target-org"},
				})
				if tt.name == "expired OAuth remains locally restorable" {
					// The token was verified before it expired. An expired,
					// unfamiliar grant is not evidence of an account identity.
					issue132WriteProof(t, filepath.Join(filepath.Dir(snapshot), "meta.json"),
						issue132Proof(t, []byte(tt.body), "verified-target", "verified-target-org"))
					vault.ClaudeIdentityVerifier = func(context.Context, []byte) (*identity.ClaudeIdentityBinding, error) {
						t.Fatal("previously verified expired credentials should remain restorable offline")
						return nil, identity.ErrClaudeIdentityUnavailable
					}
				}
			}
			if err := vault.ValidateProfileCredentials(fileSet, "target"); err != nil {
				t.Fatalf("ValidateProfileCredentials() = %v", err)
			}
			// Preflight never materializes live credentials, even for a source
			// with no expiry or a helper which can only be checked by running it.
			for _, spec := range fileSet.Files {
				if _, err := os.Stat(spec.Path); !os.IsNotExist(err) {
					t.Fatalf("preflight wrote live %s: %v", spec.Path, err)
				}
			}
			if err := vault.Restore(fileSet, "target"); err != nil {
				t.Fatalf("Restore() = %v", err)
			}
			if !HasAuthFiles(fileSet) {
				t.Fatal("restored credential source is not recognized as auth")
			}
			if active, err := vault.ActiveProfile(fileSet); err != nil || active != "target" {
				t.Fatalf("ActiveProfile() = %q, %v; want target", active, err)
			}
		})
	}
}

func TestClaudeCredentiallessLiveStateCannotCreateProfile(t *testing.T) {
	for _, body := range []string{
		`{"oauthAccount":{"accountUuid":"identity-only"}}`,
		`{"mcpServers":{"local":{}},"projects":{}}`,
		`{"oauthToken":""}`,
	} {
		t.Run(body, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("CLAUDE_CONFIG_DIR", "")
			t.Setenv("CAAM_KEYCHAIN", "0")
			fileSet := ClaudeAuthFiles()
			writeClaudeSettingsTestFile(t, fileSet.Files[1].Path, body)
			writeClaudeSettingsTestFile(t, fileSet.Files[3].Path, `{"forceLoginMethod":"claudeai","env":{"EDITOR":"vim"}}`)
			vault := NewVault(filepath.Join(home, "vault"))
			if HasAuthFiles(fileSet) {
				t.Fatal("account labels or settings were reported as a live login")
			}
			if err := vault.Backup(fileSet, "empty"); !errors.Is(err, ErrNoCredentials) {
				t.Fatalf("Backup() = %v, want ErrNoCredentials", err)
			}
			if _, err := os.Stat(vault.ProfilePath("claude", "empty")); !os.IsNotExist(err) {
				t.Fatalf("failed backup created an empty profile: %v", err)
			}
		})
	}
}

func TestClaudeSettingsVaultMultiProfileLifecycle(t *testing.T) {
	vault, fileSet, live := claudeSettingsFixture(t, `{}`, `{}`)
	setClaudeFixtureIdentities(t, vault, map[string]identity.Identity{
		`{"claudeAiOauth":{"accessToken":"alice-at","refreshToken":"alice-rt"}}`: {AccountID: "verified-alice", OrganizationID: "verified-alice-org"},
		`{"claudeAiOauth":{"accessToken":"bob-at","refreshToken":"bob-rt"}}`:     {AccountID: "verified-bob", OrganizationID: "verified-bob-org"},
		`{"claudeAiOauth":{"accessToken":"oauth-at","refreshToken":"oauth-rt"}}`: {AccountID: "verified-oauth", OrganizationID: "verified-oauth-org"},
	})
	accounts := map[string]string{
		"alice": `"apiKeyHelper":"alice-helper","awsAuthRefresh":"alice-sso","forceLoginOrgUUID":"alice-org"`,
		"bob":   `"env":{"ANTHROPIC_AUTH_TOKEN":"bob-token","ANTHROPIC_BASE_URL":"https://bob.invalid","AWS_PROFILE":"bob"},"awsCredentialExport":"bob-export"`,
		"oauth": `"forceLoginMethod":"claudeai"`,
	}
	for name, fields := range accounts {
		writeClaudeSettingsTestFile(t, fileSet.Files[0].Path, fmt.Sprintf(`{"claudeAiOauth":{"accessToken":%q,"refreshToken":%q}}`, name+"-at", name+"-rt"))
		writeClaudeSettingsTestFile(t, live, `{`+fields+`,"permissions":{"allow":["Bash(*)"]},"autoMode":{"allow":["stale"]},"mcpServers":{"stale":{}},"hooks":{"Stop":[]},"model":"stale"}`)
		if err := vault.Backup(fileSet, name); err != nil {
			t.Fatal(err)
		}
	}
	const workflow = `{
		"permissions":{"allow":["Read","Bash(go test:*)"],"deny":["Bash(rm:*)"],"defaultMode":"auto"},
		"autoMode":{"allow":["Run tests"],"deny":["Delete files"]},
		"model":"opus","effortLevel":"high",
		"mcpServers":{"local":{"command":"mcp-server","args":["--latest"]}},
		"hooks":{"PostToolUse":[{"matcher":"Write","hooks":[{"type":"command","command":"format"}]}]},
		"enabledPlugins":{"kept@local":true},"unknownFuturePreference":{"enabled":true}
	}`
	writeClaudeSettingsTestFile(t, live, workflow)
	var wantPolicy map[string]interface{}
	if err := json.Unmarshal([]byte(workflow), &wantPolicy); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"alice", "bob", "oauth", "alice", "bob"} {
		before, err := os.ReadFile(vault.BackupPath("claude", name, "settings.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := vault.Restore(fileSet, name); err != nil {
			t.Fatalf("activate %s: %v", name, err)
		}
		got := readJSONMap(t, live)
		for key, want := range wantPolicy {
			if !reflect.DeepEqual(got[key], want) {
				t.Fatalf("%s: live %s reverted: got %#v, want %#v", name, key, got[key], want)
			}
		}
		var wantAccount map[string]interface{}
		if err := json.Unmarshal([]byte(`{`+accounts[name]+`}`), &wantAccount); err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "forceLoginOrgUUID", "forceLoginMethod", "env"} {
			if !reflect.DeepEqual(got[key], wantAccount[key]) {
				t.Fatalf("%s: wrong %s; previous account leaked or target auth missing", name, key)
			}
		}
		if active, err := vault.ActiveProfile(fileSet); err != nil || active != name {
			t.Fatalf("active = %q, %v; want %s", active, err, name)
		}
		after, err := os.ReadFile(vault.BackupPath("claude", name, "settings.json"))
		if err != nil || !bytes.Equal(before, after) {
			t.Fatalf("restore mutated snapshot: %v", err)
		}
	}

	// Deleting a whole policy key and its rules is authoritative too.
	writeClaudeSettingsTestFile(t, live, `{"permissions":{"allow":[]},"env":{"ANTHROPIC_AUTH_TOKEN":"bob-token"}}`)
	if err := vault.ResnapshotOutgoing(fileSet, "bob", "alice"); err != nil {
		t.Fatal(err)
	}
	if err := vault.Restore(fileSet, "alice"); err != nil {
		t.Fatal(err)
	}
	got := readJSONMap(t, live)
	for _, key := range []string{"autoMode", "hooks", "mcpServers", "model", "enabledPlugins"} {
		if _, ok := got[key]; ok {
			t.Fatalf("deleted %s was resurrected", key)
		}
	}
	if !reflect.DeepEqual(got["permissions"], map[string]interface{}{"allow": []interface{}{}}) {
		t.Fatalf("deleted permission rules came back: %#v", got["permissions"])
	}
}

func TestClaudeSettingsMissingSnapshotClearsOutgoingAuth(t *testing.T) {
	vault, fileSet, live := claudeSettingsFixture(t, `{}`, `{"apiKeyHelper":"alice","env":{"ANTHROPIC_API_KEY":"alice"},"permissions":{"allow":["Read"]},"hooks":{}}`)
	if err := os.Remove(vault.BackupPath("claude", "bob", "settings.json")); err != nil {
		t.Fatal(err)
	}
	if err := vault.Restore(fileSet, "bob"); err != nil {
		t.Fatal(err)
	}
	got := readJSONMap(t, live)
	if got["apiKeyHelper"] != nil || got["env"] != nil || got["permissions"] == nil || got["hooks"] == nil {
		t.Fatalf("missing snapshot did not scrub auth and retain policy: %#v", got)
	}
}

func TestClaudeSettingsEmptyTargetDoesNotChangeLiveAccount(t *testing.T) {
	const original = `{"apiKeyHelper":"alice","permissions":{"allow":["Read"]}}`
	vault, fileSet, live := claudeSettingsFixture(t, `{"model":"policy-only"}`, original)
	if err := os.Remove(vault.BackupPath("claude", "bob", ".credentials.json")); err != nil {
		t.Fatal(err)
	}
	fileSet.AllowOptionalOnly = true
	writeClaudeSettingsTestFile(t, fileSet.Files[0].Path, `{"claudeAiOauth":{"accessToken":"alice"}}`)
	if err := vault.Restore(fileSet, "bob"); err == nil {
		t.Fatal("accepted a policy-only target as authenticated")
	}
	if got, _ := os.ReadFile(live); string(got) != original {
		t.Fatal("failed activation changed live settings")
	}
	if got, _ := os.ReadFile(fileSet.Files[0].Path); string(got) != `{"claudeAiOauth":{"accessToken":"alice"}}` {
		t.Fatal("failed activation changed live credentials")
	}
}

func TestClaudeSettingsConfigOverridesApplyAtVaultBoundary(t *testing.T) {
	vault, fileSet, live := claudeSettingsFixture(t,
		`{"model":"snapshot","hooks":{"Stop":["bob"]},"apiKeyHelper":"bob","env":{"ANTHROPIC_API_KEY":"bob","EDITOR":"stale"}}`,
		`{"model":"live","hooks":{"Stop":["alice"]},"mcpServers":{"account-private":{}},"env":{"ANTHROPIC_API_KEY":"alice","EDITOR":"vim"}}`,
	)
	saveClaudeSettingsTestPolicy(t, claudesettings.Policy{ProfileKeys: []string{"hooks", "mcpServers"}, SharedEnvKeys: []string{"EDITOR"}})
	if err := vault.Restore(fileSet, "bob"); err != nil {
		t.Fatal(err)
	}
	got := readJSONMap(t, live)
	if got["model"] != "live" || got["mcpServers"] != nil || got["apiKeyHelper"] != "bob" {
		t.Fatalf("scope override not applied: %#v", got)
	}
	if !reflect.DeepEqual(got["hooks"], map[string]interface{}{"Stop": []interface{}{"bob"}}) {
		t.Fatal("profile-scoped hooks were not restored")
	}
	if !reflect.DeepEqual(got["env"], map[string]interface{}{"ANTHROPIC_API_KEY": "bob", "EDITOR": "vim"}) {
		t.Fatal("shared env override or auth isolation failed")
	}

	saveClaudeSettingsTestPolicy(t, claudesettings.Policy{Mode: "per-profile"})
	if err := vault.Restore(fileSet, "bob"); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(readJSONMap(t, live), readJSONMap(t, vault.BackupPath("claude", "bob", "settings.json"))) {
		t.Fatal("explicit per-profile mode did not restore the snapshot")
	}
}

func TestClaudeSettingsInvalidConfigFailsBeforeCredentialsChange(t *testing.T) {
	vault, fileSet, live := claudeSettingsFixture(t, `{"apiKeyHelper":"bob"}`, `{"model":"live"}`)
	writeClaudeSettingsTestFile(t, claudesettings.CAAMConfigPath(), `{"claude_settings":{"mode":"typo"}}`)
	if err := vault.Restore(fileSet, "bob"); err == nil {
		t.Fatal("invalid policy did not stop activation")
	}
	if got, _ := os.ReadFile(live); string(got) != `{"model":"live"}` {
		t.Fatal("invalid policy changed live settings")
	}
	if _, err := os.Stat(fileSet.Files[0].Path); !os.IsNotExist(err) {
		t.Fatal("invalid policy changed credentials")
	}
}

func TestClaudeSettingsLogoutKeepsPolicyButNotAuthentication(t *testing.T) {
	vault, fileSet, live := claudeSettingsFixture(t, `{"apiKeyHelper":"bob"}`, `{"permissions":{"allow":["Read"]},"autoMode":{},"hooks":{},"mcpServers":{},"apiKeyHelper":"alice","env":{"ANTHROPIC_API_KEY":"alice","EDITOR":"vim"}}`)
	fileSet.AllowOptionalOnly = true
	saveClaudeSettingsTestPolicy(t, claudesettings.Policy{SharedEnvKeys: []string{"EDITOR"}})
	writeClaudeSettingsTestFile(t, fileSet.Files[0].Path, `{"claudeAiOauth":{"accessToken":"alice"}}`)
	if err := ClearAuthFiles(fileSet); err != nil {
		t.Fatal(err)
	}
	got := readJSONMap(t, live)
	if got["permissions"] == nil || got["autoMode"] == nil || got["hooks"] == nil || got["mcpServers"] == nil || got["apiKeyHelper"] != nil {
		t.Fatalf("logout removed policy or retained auth: %#v", got)
	}
	if !reflect.DeepEqual(got["env"], map[string]interface{}{"EDITOR": "vim"}) {
		t.Fatal("logout did not isolate shared env")
	}
	if HasAuthFiles(fileSet) {
		t.Fatal("retained policy was mistaken for authentication")
	}
	if active, err := vault.ActiveProfile(fileSet); err != nil || active != "" {
		t.Fatalf("policy-only state matched a profile: %q, %v", active, err)
	}
	if err := vault.Backup(fileSet, "logged-out"); err == nil {
		t.Fatal("policy-only state was backed up as authenticated")
	}
}

func TestClaudeSettingsBackupRemovesObsoleteAuthSnapshot(t *testing.T) {
	vault, fileSet, live := claudeSettingsFixture(t, `{"apiKeyHelper":"old-bob"}`, `{}`)
	writeClaudeSettingsTestFile(t, fileSet.Files[0].Path, `{"claudeAiOauth":{"accessToken":"bob-at","refreshToken":"bob-rt"}}`)
	if err := os.Remove(live); err != nil {
		t.Fatal(err)
	}
	if err := vault.Backup(fileSet, "bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(vault.BackupPath("claude", "bob", "settings.json")); !os.IsNotExist(err) {
		t.Fatalf("deleted settings snapshot survived backup: %v", err)
	}
	writeClaudeSettingsTestFile(t, live, `{"apiKeyHelper":"alice","model":"latest"}`)
	if err := vault.Restore(fileSet, "bob"); err != nil {
		t.Fatal(err)
	}
	got := readJSONMap(t, live)
	if got["apiKeyHelper"] != nil || got["model"] != "latest" {
		t.Fatalf("obsolete auth came back: %#v", got)
	}
}

func TestClaudeSettingsSharedEnvDriftKeepsAPIKeyProfileIdentity(t *testing.T) {
	vault, fileSet, live := claudeSettingsFixture(t, `{}`, `{"apiKeyHelper":"alice","env":{"EDITOR":"old"}}`)
	fileSet.AllowOptionalOnly = true
	saveClaudeSettingsTestPolicy(t, claudesettings.Policy{SharedEnvKeys: []string{"EDITOR"}})
	if err := vault.Backup(fileSet, "alice"); err != nil {
		t.Fatal(err)
	}
	writeClaudeSettingsTestFile(t, live, `{"apiKeyHelper":"alice","env":{"EDITOR":"new"},"permissions":{"defaultMode":"auto"}}`)
	if active, err := vault.ActiveProfile(fileSet); err != nil || active != "alice" {
		t.Fatalf("shared env drift changed identity: %q, %v", active, err)
	}
}

func TestClaudeLegacyMCPRoundTripAndLogout(t *testing.T) {
	vault, fileSet, settings := claudeSettingsFixture(t, `{"apiKeyHelper":"bob"}`, `{"permissions":{"allow":["Read"]}}`)
	legacy := filepath.Join(filepath.Dir(filepath.Dir(settings)), ".claude.json")
	fileSet.Files = append(fileSet.Files, AuthFileSpec{Tool: "claude", Path: legacy})
	writeClaudeSettingsTestFile(t, legacy, `{"oauthAccount":{"accountUuid":"alice"},"mcpServers":{"live":{"command":"latest"}},"projects":{"/repo":{"mcpServers":{"fresh":{}}}}}`)
	writeClaudeSettingsTestFile(t, filepath.Join(vault.ProfilePath("claude", "bob"), ".claude.json"), `{"oauthAccount":{"accountUuid":"bob"},"mcpServers":{"stale":{}},"projects":{"/old":{}}}`)
	for _, name := range []string{"bob", "bob"} {
		if err := vault.Restore(fileSet, name); err != nil {
			t.Fatal(err)
		}
		got := readJSONMap(t, legacy)
		account, ok := got["oauthAccount"].(map[string]interface{})
		if !ok || account["accountUuid"] != "verified-bob" || account["organizationUuid"] != "verified-bob-org" {
			t.Fatal("verified token identity did not replace the unverified legacy account label")
		}
		if got := readFixtureFile(t, fileSet.Files[0].Path); got != `{"claudeAiOauth":{"accessToken":"bob-at","refreshToken":"bob-rt"}}` {
			t.Fatal("requested account credentials did not switch")
		}
		if _, ok := got["mcpServers"].(map[string]interface{})["live"]; !ok {
			t.Fatal("live MCP registration lost")
		}
		if _, ok := got["projects"].(map[string]interface{})["/repo"]; !ok {
			t.Fatal("project MCP registration lost")
		}
	}
	if err := ClearAuthFiles(fileSet); err != nil {
		t.Fatal(err)
	}
	if _, ok := readJSONMap(t, legacy)["oauthAccount"]; ok {
		t.Fatal("logout retained legacy auth")
	}
	if HasAuthFiles(fileSet) {
		t.Fatal("retained MCP/settings policy counted as auth")
	}
}

// Issue #143: old account snapshots must not reset the machine's LSP prompt
// suppression. Exercise both the recovery primitive and the activation path,
// with snapshots from before the preferences existed and with stale values.
func TestClaudeLSPPreferencesSurviveVaultSwitches(t *testing.T) {
	const suppressedPreferences = `"lspRecommendationDisabled":true,"lspRecommendationNeverPlugins":["typescript-lsp@claude-plugins-official"],"lspRecommendationIgnoredCount":5`
	const stalePreferences = `,"lspRecommendationDisabled":false,"lspRecommendationNeverPlugins":["stale@local"],"lspRecommendationIgnoredCount":1`
	for _, operation := range []string{"Restore", "Switch"} {
		for _, snapshot := range []struct {
			name   string
			fields string
			live   string
		}{
			{"missing preferences", "", suppressedPreferences},
			{"stale preferences", stalePreferences, suppressedPreferences},
			{"ignored count only", stalePreferences, `"lspRecommendationIgnoredCount":5`},
		} {
			t.Run(operation+"/"+snapshot.name, func(t *testing.T) {
				vault, fileSet, settings := claudeSettingsFixture(t, `{}`, `{"skipDangerousModePermissionPrompt":true}`)
				legacy := filepath.Join(filepath.Dir(filepath.Dir(settings)), ".claude.json")
				fileSet.Files = append(fileSet.Files, AuthFileSpec{Tool: "claude", Path: legacy})
				credentials := map[string]string{
					"alice": `{"claudeAiOauth":{"accessToken":"alice-at","refreshToken":"alice-rt"}}`,
					"bob":   `{"claudeAiOauth":{"accessToken":"bob-at","refreshToken":"bob-rt"}}`,
				}
				setClaudeFixtureIdentities(t, vault, map[string]identity.Identity{
					credentials["alice"]: {AccountID: "verified-alice", OrganizationID: "verified-alice-org"},
					credentials["bob"]:   {AccountID: "verified-bob", OrganizationID: "verified-bob-org"},
				})
				for _, name := range []string{"alice", "bob"} {
					writeClaudeSettingsTestFile(t, vault.BackupPath("claude", name, ".credentials.json"), credentials[name])
					writeClaudeSettingsTestFile(t, vault.BackupPath("claude", name, "settings.json"), fmt.Sprintf(`{"skipDangerousModePermissionPrompt":false,"apiKeyHelper":%q}`, name+"-helper"))
					writeClaudeSettingsTestFile(t, vault.BackupPath("claude", name, ".claude.json"), fmt.Sprintf(
						`{"oauthAccount":{"accountUuid":%q,"organizationUuid":%q},"internalAccountCache":%q,"projects":{"/repo":{"lastSessionId":%q,"history":[%q]}}%s}`,
						"verified-"+name, "verified-"+name+"-org", name+"-cache", name+"-session", name+"-history", snapshot.fields))
				}
				writeClaudeSettingsTestFile(t, fileSet.Files[0].Path, credentials["alice"])
				writeClaudeSettingsTestFile(t, legacy, `{"oauthAccount":{"accountUuid":"verified-alice","organizationUuid":"verified-alice-org"},"internalAccountCache":"live-cache","projects":{"/repo":{"lastSessionId":"live-session","history":["live-history"]}},`+snapshot.live+`}`)
				var wantPreferences map[string]interface{}
				if err := json.Unmarshal([]byte(`{`+snapshot.live+`}`), &wantPreferences); err != nil {
					t.Fatal(err)
				}
				for _, name := range []string{"bob", "alice", "bob"} {
					savedState := readJSONMap(t, vault.BackupPath("claude", name, ".claude.json"))
					savedSettings := readFixtureFile(t, vault.BackupPath("claude", name, "settings.json"))
					if operation == "Restore" {
						if err := vault.Restore(fileSet, name); err != nil {
							t.Fatalf("restore %s: %v", name, err)
						}
					} else {
						result, err := vault.Switch(fileSet, name, SwitchOptions{BackupMode: "never"})
						if err != nil {
							t.Fatalf("switch to %s: %v", name, err)
						}
						if !result.RestoreStarted || result.KeptLive || result.Identity == nil || result.Identity.AccountID != "verified-"+name {
							t.Fatalf("switch did not activate the verified target %s: %+v", name, result)
						}
					}
					got := readJSONMap(t, legacy)
					for _, key := range []string{"lspRecommendationDisabled", "lspRecommendationNeverPlugins", "lspRecommendationIgnoredCount"} {
						value, present := got[key]
						want, wanted := wantPreferences[key]
						if present != wanted || !reflect.DeepEqual(value, want) {
							t.Fatalf("%s %s: %s = %#v (present %v), want %#v (present %v)", operation, name, key, value, present, want, wanted)
						}
					}
					for key, want := range map[string]interface{}{
						"oauthAccount": map[string]interface{}{
							"accountUuid": "verified-" + name, "organizationUuid": "verified-" + name + "-org",
						},
						"internalAccountCache": name + "-cache",
						"projects": map[string]interface{}{
							"/repo": map[string]interface{}{"lastSessionId": name + "-session", "history": []interface{}{name + "-history"}},
						},
					} {
						if !reflect.DeepEqual(got[key], want) {
							t.Fatalf("%s %s: %s = %#v, want %#v", operation, name, key, got[key], want)
						}
					}
					liveSettings := readJSONMap(t, settings)
					if liveSettings["skipDangerousModePermissionPrompt"] != true || liveSettings["apiKeyHelper"] != name+"-helper" {
						t.Fatalf("%s %s lost permission-prompt preference or selected helper: %#v", operation, name, liveSettings)
					}
					if readFixtureFile(t, fileSet.Files[0].Path) != credentials[name] {
						t.Fatalf("%s did not install %s's credential", operation, name)
					}
					if active, err := vault.ActiveProfile(fileSet); err != nil || active != name {
						t.Fatalf("active profile = %q, %v; want %s", active, err, name)
					}
					// Restore may normalize verified identity metadata and JSON
					// formatting, but it must not copy live preferences into a backup.
					if !reflect.DeepEqual(readJSONMap(t, vault.BackupPath("claude", name, ".claude.json")), savedState) ||
						readFixtureFile(t, vault.BackupPath("claude", name, "settings.json")) != savedSettings ||
						readFixtureFile(t, vault.BackupPath("claude", name, ".credentials.json")) != credentials[name] {
						t.Fatalf("%s changed %s's saved preferences, session state or credential", operation, name)
					}
				}
			})
		}
	}
}

func TestRestoreLoggedOutClaudePreservesPolicy(t *testing.T) {
	for _, source := range []string{"file", "keychain"} {
		for _, mode := range []string{"shared", "per-profile"} {
			t.Run(source+"/"+mode, func(t *testing.T) {
				home := t.TempDir()
				t.Setenv("HOME", home)
				t.Setenv("USERPROFILE", home)
				t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
				t.Setenv("CLAUDE_CONFIG_DIR", "")
				t.Setenv("CAAM_KEYCHAIN", "0")
				if source == "keychain" {
					testutil.FakeKeychain(t)
				}
				fs := ClaudeAuthFiles()
				settings := filepath.Join(home, ".claude", "settings.json")
				legacy := filepath.Join(home, ".claude.json")
				desktop := claudeDesktopConfigPath(home)
				credential := filepath.Join(home, ".claude", claudeCredentialsFile)
				saveClaudeSettingsTestPolicy(t, claudesettings.Policy{Mode: mode, ProfileKeys: []string{"hooks"}, SharedEnvKeys: []string{"EDITOR"}})
				writeClaudeSettingsTestFile(t, settings, `{"skipDangerousModePermissionPrompt":true,"model":"before","obsoletePolicy":true,"forceLoginMethod":"claudeai","hooks":{"Stop":["old-private"]},"env":{"EDITOR":"before","PRIVATE_MODE":"before"}}`)
				writeClaudeSettingsTestFile(t, legacy, `{"userID":"installation","model":"before","hooks":{"Stop":["old-private"]},"env":{"EDITOR":"legacy-before"},"unknownCache":"preceding-state"}`)
				writeClaudeSettingsTestFile(t, desktop, `{"theme":"dark"}`)
				previous, err := CaptureLiveAuth(fs)
				if err != nil {
					t.Fatal(err)
				}
				if err := previous.ValidateLoggedOutRecovery(); err != nil {
					t.Fatal(err)
				}
				writeClaudeSettingsTestFile(t, settings, `{"skipDangerousModePermissionPrompt":true,"model":"after","permissions":{"allow":[]},"hooks":{"Stop":["new-private"]},"apiKeyHelper":"synthetic-new-helper","env":{"EDITOR":"after","PRIVATE_MODE":"new-account","ANTHROPIC_AUTH_TOKEN":"synthetic-new-token"}}`)
				writeClaudeSettingsTestFile(t, legacy, `{"model":"after","permissions":{"allow":[]},"hooks":{"Stop":["new-private"]},"sessionKey":"synthetic-new-session","env":{"EDITOR":"legacy-after"}}`)
				writeClaudeSettingsTestFile(t, desktop, `{"theme":"light","oauth:tokenCacheV2":"synthetic-new-cache"}`)
				if source == "keychain" {
					if err := keychain.WriteClaude([]byte(keychainCreds("enrollment"))); err != nil {
						t.Fatal(err)
					}
				} else {
					writeClaudeSettingsTestFile(t, credential, keychainCreds("enrollment"))
				}
				expected, err := CaptureLiveAuth(fs)
				if err != nil {
					t.Fatal(err)
				}
				vault := NewVault(filepath.Join(home, "vault"))
				if err := vault.WithMutationLock(func() error { return RestoreLoggedOutAuth(fs, previous, expected) }); err != nil {
					t.Fatal(err)
				}
				for path, want := range map[string]string{
					settings: `{"skipDangerousModePermissionPrompt":true,"model":"after","permissions":{"allow":[]},"forceLoginMethod":"claudeai","hooks":{"Stop":["old-private"]},"env":{"EDITOR":"after","PRIVATE_MODE":"before"}}`,
					legacy:   `{"userID":"installation","model":"after","permissions":{"allow":[]},"hooks":{"Stop":["old-private"]},"env":{"EDITOR":"legacy-before"},"unknownCache":"preceding-state"}`,
					desktop:  `{"theme":"light"}`,
				} {
					var wantObject map[string]interface{}
					if err := json.Unmarshal([]byte(want), &wantObject); err != nil {
						t.Fatal(err)
					}
					if got := readJSONMap(t, path); !reflect.DeepEqual(got, wantObject) {
						t.Fatalf("recovery changed the wrong policy fields in %s: got %v, want %v", filepath.Base(path), got, wantObject)
					}
				}
				if _, err := os.Stat(credential); !os.IsNotExist(err) {
					t.Fatalf("first-login credential remains after recovery: %v", err)
				}
				if source == "keychain" {
					if _, err := keychain.ReadClaude(); !errors.Is(err, keychain.ErrNotFound) {
						t.Fatalf("first-login keychain item remains after recovery: %v", err)
					}
				}
				restored, err := CaptureLiveAuth(fs)
				if err != nil {
					t.Fatal(err)
				}
				if err := restored.Validate(); !errors.Is(err, ErrNoCredentials) {
					t.Fatalf("recovery did not restore a logged-out installation: %v", err)
				}
			})
		}
	}
}

func TestLoggedOutRecoveryPreflightRejectsUnsafeState(t *testing.T) {
	for _, tc := range []struct {
		name     string
		filename string
		data     string
	}{
		{name: "empty primary", filename: claudeCredentialsFile, data: `{}`},
		{name: "incomplete primary", filename: claudeCredentialsFile, data: `{"claudeAiOauth":{"refreshToken":"synthetic-old-refresh"}}`},
		{name: "incomplete fallback", filename: "auth.json", data: `{"refresh_token":"synthetic-old-refresh"}`},
		{name: "legacy token", filename: claudeSettingsFile, data: `{"sessionKey":"synthetic-old-session"}`},
		{name: "legacy helper", filename: claudeSettingsFile, data: `{"apiKeyHelper":"synthetic-old-helper"}`},
		{name: "legacy environment credential", filename: claudeSettingsFile, data: `{"env":{"ANTHROPIC_AUTH_TOKEN":"synthetic-old-token"}}`},
		{name: "legacy cloud helper", filename: claudeSettingsFile, data: `{"awsCredentialExport":"synthetic-old-export"}`},
		{name: "malformed settings", filename: "settings.json", data: `{broken`},
		{name: "settings store redirect", filename: "settings.json", data: `{"env":{"CLAUDE_CONFIG_DIR":"alternate-store"}}`},
		{name: "malformed legacy projects", filename: claudeSettingsFile, data: `{"projects":{"/repo":[]}}`},
		{name: "desktop credential", filename: "config.json", data: `{"theme":"dark","oauth:tokenCacheV2":"synthetic-old-cache"}`},
		{name: "unknown preceding artifact", filename: "extra.json", data: `{"privateState":"preserve-me"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)
			t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
			t.Setenv("CLAUDE_CONFIG_DIR", "")
			t.Setenv("CAAM_KEYCHAIN", "0")
			fs := ClaudeAuthFiles()
			var path string
			for _, spec := range fs.Files {
				if filepath.Base(spec.Path) == tc.filename {
					path = spec.Path
				}
			}
			if path == "" {
				path = filepath.Join(home, tc.filename)
				fs.Files = append(fs.Files, AuthFileSpec{Tool: "claude", Path: path})
			}
			writeClaudeSettingsTestFile(t, path, tc.data)
			previous, err := CaptureLiveAuth(fs)
			if err != nil {
				t.Fatal(err)
			}
			if err := previous.ValidateLoggedOutRecovery(); err == nil {
				t.Fatal("unsafe predecessor was accepted for logged-out recovery")
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != tc.data {
				t.Fatalf("read-only preflight changed the preceding state: %v", err)
			}
		})
	}
}

func TestRestoreLoggedOutAuthRefusesChangedGenerationAndSelection(t *testing.T) {
	for _, change := range []string{"credential", "settings", "selection", "malformed enrolled settings"} {
		t.Run(change, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
			t.Setenv("CAAM_KEYCHAIN", "0")
			credential, settings := filepath.Join(home, claudeCredentialsFile), filepath.Join(home, "settings.json")
			fs := AuthFileSet{Tool: "claude", AllowOptionalOnly: true, Files: []AuthFileSpec{
				{Tool: "claude", Path: credential, Required: true}, {Tool: "claude", Path: settings},
			}}
			writeClaudeSettingsTestFile(t, settings, `{"model":"before","env":{"EDITOR":"vim"}}`)
			previous, err := CaptureLiveAuth(fs)
			if err != nil {
				t.Fatal(err)
			}
			wantCredential := keychainCreds("enrolled")
			wantSettings := `{"model":"enrolled"}`
			if change == "malformed enrolled settings" {
				wantSettings = `{"env":null}`
			}
			writeClaudeSettingsTestFile(t, credential, wantCredential)
			writeClaudeSettingsTestFile(t, settings, wantSettings)
			expected, err := CaptureLiveAuth(fs)
			if err != nil {
				t.Fatal(err)
			}
			switch change {
			case "credential":
				wantCredential = keychainCreds("newer-native")
				writeClaudeSettingsTestFile(t, credential, wantCredential)
			case "settings":
				wantSettings = `{"model":"newer-native","permissions":{"deny":["Bash"]}}`
				writeClaudeSettingsTestFile(t, settings, wantSettings)
			case "selection":
				fs.Files = append([]AuthFileSpec(nil), fs.Files...)
				fs.Files[0].Path = filepath.Join(home, "different", claudeCredentialsFile)
			}
			vault := NewVault(filepath.Join(home, "vault"))
			if err := vault.WithMutationLock(func() error { return RestoreLoggedOutAuth(fs, previous, expected) }); err == nil {
				t.Fatal("unsafe recovery was accepted")
			}
			for path, want := range map[string]string{credential: wantCredential, settings: wantSettings} {
				if got, err := os.ReadFile(path); err != nil || string(got) != want {
					t.Fatalf("failed recovery changed %s: %v", filepath.Base(path), err)
				}
			}
		})
	}
}

func TestRestoreLoggedOutGeminiChecksNativeGeneration(t *testing.T) {
	home := t.TempDir()
	t.Setenv("CAAM_KEYCHAIN", "0")
	credential, settings := filepath.Join(home, "oauth_creds.json"), filepath.Join(home, "settings.json")
	fs := AuthFileSet{Tool: "gemini", AllowOptionalOnly: true, Files: []AuthFileSpec{
		{Tool: "gemini", Path: credential}, {Tool: "gemini", Path: settings, Required: true},
	}}
	previous, err := CaptureLiveAuth(fs)
	if err != nil {
		t.Fatal(err)
	}
	if err := previous.ValidateLoggedOutRecovery(); err != nil {
		t.Fatal(err)
	}
	writeClaudeSettingsTestFile(t, credential, `{"access_token":"synthetic-enrolled"}`)
	writeClaudeSettingsTestFile(t, settings, `{"security":{"auth":{"selectedType":"oauth-personal"}}}`)
	expected, err := CaptureLiveAuth(fs)
	if err != nil {
		t.Fatal(err)
	}
	vault := NewVault(filepath.Join(home, "vault"))
	if err := vault.WithMutationLock(func() error { return RestoreLoggedOutAuth(fs, previous, expected) }); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{credential, settings} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("new enrollment artifact was retained: %v", err)
		}
	}
	writeClaudeSettingsTestFile(t, settings, `{"model":{"name":"preserved-policy"}}`)
	policyOnly, err := CaptureLiveAuth(fs)
	if err != nil {
		t.Fatal(err)
	}
	if err := policyOnly.ValidateLoggedOutRecovery(); err != nil {
		t.Fatal(err)
	}
	writeClaudeSettingsTestFile(t, credential, `{"access_token":"synthetic-enrolled"}`)
	writeClaudeSettingsTestFile(t, settings, `{"model":"changed-by-login"}`)
	expected, err = CaptureLiveAuth(fs)
	if err != nil {
		t.Fatal(err)
	}
	const later = `{"model":"independent-edit"}`
	writeClaudeSettingsTestFile(t, settings, later)
	if err := vault.WithMutationLock(func() error { return RestoreLoggedOutAuth(fs, policyOnly, expected) }); err == nil {
		t.Fatal("Gemini recovery overwrote an intervening settings edit")
	}
	for path, want := range map[string]string{settings: later, credential: `{"access_token":"synthetic-enrolled"}`} {
		if got, err := os.ReadFile(path); err != nil || string(got) != want {
			t.Fatalf("refused Gemini recovery changed %s: %v", filepath.Base(path), err)
		}
	}
}

func TestLoggedOutGeminiRejectsLinkedSettings(t *testing.T) {
	for name, link := range map[string]func(string, string) error{"symlink": os.Symlink, "hardlink": os.Link} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			settings, shared := filepath.Join(home, "settings.json"), filepath.Join(home, "shared.json")
			const original = `{"model":{"name":"preserved"}}`
			writeClaudeSettingsTestFile(t, shared, original)
			if err := link(shared, settings); err != nil {
				t.Skipf("link unavailable: %v", err)
			}
			fs := AuthFileSet{Tool: "gemini", Files: []AuthFileSpec{{Tool: "gemini", Path: settings}}}
			before, err := CaptureLiveAuth(fs)
			if err != nil {
				t.Fatal(err)
			}
			if err := before.ValidateLoggedOutRecovery(); err == nil {
				t.Fatal("enrollment accepted linked Gemini settings")
			}
			if data, err := os.ReadFile(shared); err != nil || string(data) != original {
				t.Fatalf("preflight changed the shared settings: %v", err)
			}
		})
	}
}
