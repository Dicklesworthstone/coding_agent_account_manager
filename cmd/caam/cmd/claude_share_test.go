package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	"github.com/spf13/cobra"
)

func executeClaudeShare(args ...string) (string, error) {
	command := newClaudeShareCommand()
	var output bytes.Buffer
	command.SetOut(&output)
	command.SetErr(&output)
	command.SetArgs(args)
	err := command.Execute()
	return output.String(), err
}

func TestClaudeSharePolicyCommandsPreserveOtherConfiguration(t *testing.T) {
	t.Setenv("CAAM_HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	initial := config.DefaultConfig()
	initial.AddAlias("claude", "work", "w")
	if err := initial.Save(); err != nil {
		t.Fatal(err)
	}
	output, err := executeClaudeShare("--add", "skills,styles")
	if err != nil || !strings.Contains(output, "next isolated Claude run") {
		t.Fatalf("add: %q, %v", output, err)
	}
	got, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Claude.SharedItems, []string{"styles", "skills"}) {
		t.Fatalf("wrong policy: %+v", got.Claude)
	}
	if !reflect.DeepEqual(got.Aliases, initial.Aliases) {
		t.Fatalf("unrelated aliases changed: %+v", got.Aliases)
	}
	before, err := os.ReadFile(config.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--list"}, {"--remove", "skills", "--dry-run"}} {
		output, err := executeClaudeShare(args...)
		if err != nil || !strings.Contains(output, "skills") {
			t.Fatalf("%v: %q, %v", args, output, err)
		}
		after, err := os.ReadFile(config.ConfigPath())
		if err != nil || !bytes.Equal(before, after) {
			t.Fatalf("preview changed config: %v", err)
		}
	}
	if _, err := executeClaudeShare("--remove", "skills"); err != nil {
		t.Fatal(err)
	}
	got, err = config.Load()
	if err != nil || !reflect.DeepEqual(got.Claude.SharedItems, []string{"styles"}) {
		t.Fatalf("remove failed: %+v, %v", got, err)
	}
	// Duplicate additions are idempotent and do not rewrite the file.
	before, err = os.ReadFile(config.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := executeClaudeShare("--add", "styles,styles"); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(config.ConfigPath())
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("idempotent add changed config: %v", err)
	}
}

func TestClaudeShareRejectsUnsafeAndAmbiguousRequestsWithoutWriting(t *testing.T) {
	for _, args := range [][]string{
		{"--add", "projects"}, {"--remove", "auth.json"},
		{"--add", "../skills"}, {"--add", "skills/../../history"},
		{"--list", "--add", "skills"},
		{"--add", "skills", "--remove", "skills"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			t.Setenv("CAAM_HOME", filepath.Join(t.TempDir(), "missing"))
			t.Setenv("XDG_CONFIG_HOME", filepath.Join(t.TempDir(), "missing-config"))
			if _, err := os.Stat(config.ConfigPath()); !os.IsNotExist(err) {
				t.Fatalf("config must be absent before the rejected command: %v", err)
			}
			if _, err := executeClaudeShare(args...); err == nil {
				t.Fatalf("accepted %v", args)
			}
			if _, err := os.Stat(config.ConfigPath()); !os.IsNotExist(err) {
				t.Fatalf("rejected command wrote config: %v", err)
			}
		})
	}
}

func TestClaudeShareReadOnlyCommandBoundarySkipsDataMigration(t *testing.T) {
	for _, args := range [][]string{{"--list"}, {"--add", "skills", "--dry-run"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			caamHome := filepath.Join(t.TempDir(), "new-caam")
			legacyData := t.TempDir()
			t.Setenv("CAAM_HOME", caamHome)
			t.Setenv("XDG_CONFIG_HOME", filepath.Join(t.TempDir(), "missing-config"))
			t.Setenv("XDG_DATA_HOME", legacyData)
			legacyFile := filepath.Join(legacyData, "caam", "vault", "preserve")
			if err := os.MkdirAll(filepath.Dir(legacyFile), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(legacyFile, []byte("legacy account"), 0600); err != nil {
				t.Fatal(err)
			}
			command := &cobra.Command{Use: "caam", PersistentPreRunE: rootCmd.PersistentPreRunE}
			claude := &cobra.Command{Use: "claude"}
			claude.AddCommand(newClaudeShareCommand())
			command.AddCommand(claude)
			var output bytes.Buffer
			command.SetOut(&output)
			command.SetErr(&output)
			command.SetArgs(append([]string{"claude", "share"}, args...))
			if err := command.Execute(); err != nil {
				t.Fatalf("preview: %q, %v", output.String(), err)
			}
			if _, err := os.Stat(caamHome); !os.IsNotExist(err) {
				t.Fatalf("read-only command initialized or migrated CAAM_HOME: %v", err)
			}
			if _, err := os.Stat(config.ConfigPath()); !os.IsNotExist(err) {
				t.Fatalf("read-only command created configuration: %v", err)
			}
			contents, err := os.ReadFile(legacyFile)
			if err != nil || string(contents) != "legacy account" {
				t.Fatalf("read-only command touched legacy store: %q, %v", contents, err)
			}
		})
	}
}

func TestClaudeRefreshSettingsPreviewApplyAndRepeat(t *testing.T) {
	home := claudeConfigImportFixture(t)
	selectedVault := authfile.NewVault(authfile.DefaultVaultPath())
	saved := selectedVault.ProfilePath("claude", "work")
	settingsPath := filepath.Join(saved, "settings.json")
	statePath := filepath.Join(saved, ".claude.json")
	const savedSettings = `{"model":"old-model","permissions":{"allow":["OldRule"]},"apiKeyHelper":"private-saved-helper","env":{"PRIVATE_TOKEN":"private-saved-token"}}`
	const savedState = `{"oauthAccount":{"accountUuid":"saved-account"},"oauthToken":"private-saved-oauth","lspRecommendationIgnoredCount":0,"cachedUsageUtilization":17}`
	writeClaudeConfigImportFile(t, settingsPath, savedSettings)
	writeClaudeConfigImportFile(t, statePath, savedState)
	writeClaudeConfigImportFile(t, filepath.Join(saved, ".credentials.json"), configDirImportGrant)
	writeClaudeConfigImportFile(t, filepath.Join(saved, "meta.json"), `{"description":"keep this saved account"}`)
	writeClaudeConfigImportFile(t, filepath.Join(home, ".claude", "settings.json"), `{"model":"new-model","permissions":{"allow":["NewRule"]},"apiKeyHelper":"private-host-helper","env":{"PRIVATE_TOKEN":"private-host-token"}}`)
	writeClaudeConfigImportFile(t, filepath.Join(home, ".claude.json"), `{"oauthAccount":{"accountUuid":"host-account"},"oauthToken":"private-host-oauth","lspRecommendationIgnoredCount":5,"cachedUsageUtilization":91}`)

	type capturedFile struct {
		data []byte
		info os.FileInfo
	}
	captured := make(map[string]capturedFile)
	for _, path := range []string{
		settingsPath, statePath, filepath.Join(saved, ".credentials.json"), filepath.Join(saved, "meta.json"),
		filepath.Join(home, ".claude", "settings.json"), filepath.Join(home, ".claude.json"),
	} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		captured[path] = capturedFile{data, info}
	}
	assertUnchanged := func(path string) {
		t.Helper()
		before := captured[path]
		after, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(after, before.data) {
			t.Fatalf("unexpected contents change at %s: %v", path, err)
		}
		info, err := os.Stat(path)
		if err != nil || !os.SameFile(info, before.info) || info.Mode() != before.info.Mode() || !info.ModTime().Equal(before.info.ModTime()) {
			t.Fatalf("unexpected file generation change at %s: %v", path, err)
		}
	}
	execute := func(args ...string) authfile.ClaudeSettingsRefreshResult {
		t.Helper()
		command := newClaudeRefreshSettingsCommand()
		var output, diagnostics bytes.Buffer
		command.SetOut(&output)
		command.SetErr(&diagnostics)
		command.SetArgs(append(args, "--json"))
		if err := command.Execute(); err != nil {
			t.Fatalf("refresh settings %v: %s: %v", args, diagnostics.String(), err)
		}
		var result authfile.ClaudeSettingsRefreshResult
		if err := json.Unmarshal(output.Bytes(), &result); err != nil {
			t.Fatalf("invalid JSON %q: %v", output.String(), err)
		}
		for _, secret := range []string{"private-", "synthetic-config-dir", "new-model", "NewRule", "host-account", "saved-account"} {
			if strings.Contains(output.String()+diagnostics.String(), secret) {
				t.Fatalf("refresh output exposed a field value matching %q", secret)
			}
		}
		return result
	}
	preview := execute("work")
	if preview.Tool != "claude" || preview.Profile != "work" || !preview.DryRun || preview.Applied || !preview.Changed || len(preview.Changes) != 2 {
		t.Fatalf("unexpected preview: %+v", preview)
	}
	for path := range captured {
		assertUnchanged(path)
	}
	if _, err := os.Stat(filepath.Join(selectedVault.BasePath(), ".caam-mutation.lock")); !os.IsNotExist(err) {
		t.Fatalf("preview created a mutation lock: %v", err)
	}
	applied := execute("work", "--apply")
	if applied.DryRun || !applied.Applied || !applied.Changed || !reflect.DeepEqual(applied.Changes, preview.Changes) {
		t.Fatalf("apply differs from preview: %+v vs %+v", applied, preview)
	}
	var settings, state map[string]any
	settingsData, err := os.ReadFile(settingsPath)
	if err != nil || json.Unmarshal(settingsData, &settings) != nil {
		t.Fatalf("read refreshed settings: %v", err)
	}
	stateData, err := os.ReadFile(statePath)
	if err != nil || json.Unmarshal(stateData, &state) != nil {
		t.Fatalf("read refreshed state: %v", err)
	}
	if settings["model"] != "new-model" || settings["apiKeyHelper"] != "private-saved-helper" ||
		settings["env"].(map[string]any)["PRIVATE_TOKEN"] != "private-saved-token" {
		t.Fatalf("workflow and account settings were not kept separate: %s", settingsData)
	}
	if state["lspRecommendationIgnoredCount"] != float64(5) || state["oauthToken"] != "private-saved-oauth" ||
		state["oauthAccount"].(map[string]any)["accountUuid"] != "saved-account" || state["cachedUsageUtilization"] != float64(17) {
		t.Fatalf("shared state update changed the saved identity or usage: %s", stateData)
	}
	for path := range captured {
		if path != settingsPath && path != statePath {
			assertUnchanged(path)
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		captured[path] = capturedFile{data, info}
	}
	repeated := execute("work", "--apply")
	if repeated.Changed || len(repeated.Changes) != 0 {
		t.Fatalf("repeat was not idempotent: %+v", repeated)
	}
	for path := range captured {
		assertUnchanged(path)
	}

	// Explicit resets and later deletions must reach an inactive snapshot
	// without changing its account or touching the native login (issue #143).
	for _, step := range []struct {
		name        string
		preferences string
		want        map[string]any
	}{
		{
			name:        "explicit reset",
			preferences: `,"lspRecommendationDisabled":false,"lspRecommendationNeverPlugins":[],"lspRecommendationIgnoredCount":0`,
			want: map[string]any{
				"lspRecommendationDisabled":     false,
				"lspRecommendationNeverPlugins": []any{},
				"lspRecommendationIgnoredCount": float64(0),
			},
		},
		{name: "deleted preferences"},
	} {
		liveStatePath := filepath.Join(home, ".claude.json")
		nativeState := `{"oauthAccount":{"accountUuid":"host-account"},"oauthToken":"private-host-oauth","cachedUsageUtilization":91` + step.preferences + `}`
		writeClaudeConfigImportFile(t, liveStatePath, nativeState)
		info, err := os.Stat(liveStatePath)
		if err != nil {
			t.Fatal(err)
		}
		captured[liveStatePath] = capturedFile{[]byte(nativeState), info}
		preview := execute("work", "--dry-run")
		wantChanges := []authfile.ClaudeSettingsRefreshChange{{
			File: ".claude.json",
			Keys: []string{"lspRecommendationDisabled", "lspRecommendationIgnoredCount", "lspRecommendationNeverPlugins"},
		}}
		if !preview.DryRun || preview.Applied || !preview.Changed || !reflect.DeepEqual(preview.Changes, wantChanges) {
			t.Fatalf("%s preview = %+v, want changes %+v", step.name, preview, wantChanges)
		}
		for path := range captured {
			assertUnchanged(path)
		}
		applied := execute("work", "--apply")
		if applied.DryRun || !applied.Applied || !applied.Changed || !reflect.DeepEqual(applied.Changes, preview.Changes) {
			t.Fatalf("%s apply differs from preview: %+v vs %+v", step.name, applied, preview)
		}
		data, err := os.ReadFile(statePath)
		if err != nil {
			t.Fatal(err)
		}
		var refreshed map[string]any
		if err := json.Unmarshal(data, &refreshed); err != nil {
			t.Fatal(err)
		}
		want := map[string]any{
			"oauthAccount":           map[string]any{"accountUuid": "saved-account"},
			"oauthToken":             "private-saved-oauth",
			"cachedUsageUtilization": float64(17),
		}
		for key, value := range step.want {
			want[key] = value
		}
		if !reflect.DeepEqual(refreshed, want) {
			t.Fatalf("%s did not preserve the saved account and exact preference state: %#v", step.name, refreshed)
		}
		for path := range captured {
			if path != statePath {
				assertUnchanged(path)
			}
		}
		info, err = os.Stat(statePath)
		if err != nil {
			t.Fatal(err)
		}
		captured[statePath] = capturedFile{data, info}
		repeated := execute("work", "--apply")
		if repeated.Changed || len(repeated.Changes) != 0 {
			t.Fatalf("%s repeat was not idempotent: %+v", step.name, repeated)
		}
		for path := range captured {
			assertUnchanged(path)
		}
	}
}

func TestClaudeRefreshSettingsCommandSkipsStartupSideEffects(t *testing.T) {
	for _, args := range [][]string{
		{"missing"}, {"missing", "--apply"}, {"_original", "--apply"},
		{"../outside", "--apply"}, {"work", "--apply", "--dry-run"}, {},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			home := claudeConfigImportFixture(t)
			legacy := filepath.Join(home, ".local", "share", "caam", "vault", "untouched")
			writeClaudeConfigImportFile(t, legacy, "preserve legacy store")
			command := &cobra.Command{Use: "caam", PersistentPreRunE: rootCmd.PersistentPreRunE}
			claude := &cobra.Command{Use: "claude"}
			claude.AddCommand(newClaudeRefreshSettingsCommand())
			command.AddCommand(claude)
			var output, diagnostics bytes.Buffer
			command.SetOut(&output)
			command.SetErr(&diagnostics)
			command.SetArgs(append([]string{"claude", "refresh-settings"}, args...))
			if err := command.Execute(); err == nil {
				t.Fatal("invalid or missing profile unexpectedly succeeded")
			}
			if output.Len() != 0 {
				t.Fatalf("failed command emitted a success report: %q", output.String())
			}
			for _, path := range []string{filepath.Join(home, "caam"), config.ConfigPath(), filepath.Join(home, ".claude.json")} {
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatalf("failed command initialized %s: %v", path, err)
				}
			}
			if data, err := os.ReadFile(legacy); err != nil || string(data) != "preserve legacy store" {
				t.Fatalf("failed command migrated the legacy store: %v", err)
			}
		})
	}
}

func TestClaudeRefreshSettingsTextAndCancellation(t *testing.T) {
	home := claudeConfigImportFixture(t)
	selectedVault := authfile.NewVault(authfile.DefaultVaultPath())
	saved := filepath.Join(selectedVault.ProfilePath("claude", "work"), "settings.json")
	writeClaudeConfigImportFile(t, saved, `{"model":"old"}`)
	writeClaudeConfigImportFile(t, filepath.Join(home, ".claude", "settings.json"), `{"model":"secret-free-value"}`)
	command := newClaudeRefreshSettingsCommand()
	var output bytes.Buffer
	command.SetOut(&output)
	command.SetErr(&output)
	command.SetArgs([]string{"work", "--dry-run"})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"Would refresh", "settings.json: model", "--apply"} {
		if !strings.Contains(output.String(), expected) {
			t.Fatalf("missing %q in preview %q", expected, output.String())
		}
	}
	if strings.Contains(output.String(), "secret-free-value") {
		t.Fatal("text preview exposed a field value")
	}
	command = newClaudeRefreshSettingsCommand()
	output.Reset()
	command.SetOut(&output)
	command.SetErr(&output)
	command.SetArgs([]string{"work", "--apply"})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := command.ExecuteContext(ctx); err == nil {
		t.Fatal("cancelled refresh succeeded")
	}
	if data, err := os.ReadFile(saved); err != nil || string(data) != `{"model":"old"}` {
		t.Fatalf("cancelled refresh changed saved settings: %v", err)
	}
}
