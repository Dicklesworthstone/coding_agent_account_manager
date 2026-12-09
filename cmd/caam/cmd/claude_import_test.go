package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	claudeprovider "github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/claude"
	"github.com/spf13/cobra"
)

const configDirImportGrant = `{"claudeAiOauth":{"accessToken":"synthetic-config-dir-access","refreshToken":"synthetic-config-dir-refresh","expiresAt":4102444800000}}`

func claudeConfigImportFixture(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("CAAM_HOME", filepath.Join(home, "caam"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, ".local", "share"))
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("CAAM_KEYCHAIN", "0")
	previous := profileStore
	t.Cleanup(func() { profileStore = previous })
	profileStore = profile.NewStore(profile.DefaultStorePath())
	return home
}

func writeClaudeConfigImportFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func executeClaudeConfigImport(t *testing.T, args ...string) (claudeConfigImportReport, string, error) {
	t.Helper()
	command := newClaudeImportConfigDirsCommand()
	var output, diagnostics bytes.Buffer
	command.SetOut(&output)
	command.SetErr(&diagnostics)
	command.SetArgs(append(args, "--json"))
	err := command.Execute()
	var report claudeConfigImportReport
	if output.Len() > 0 {
		if decodeErr := json.Unmarshal(output.Bytes(), &report); decodeErr != nil {
			t.Fatalf("invalid report %q: %v", output.String(), decodeErr)
		}
	}
	return report, output.String() + diagnostics.String(), err
}

func TestClaudeConfigImportPreviewIsReadOnlyAndUsesExplicitSources(t *testing.T) {
	home := claudeConfigImportFixture(t)
	source := filepath.Join(home, ".claude-work")
	writeClaudeConfigImportFile(t, filepath.Join(source, ".credentials.json"), configDirImportGrant)
	writeClaudeConfigImportFile(t, filepath.Join(source, "settings.json"), `{"permissions":{"allow":["Read"]},"env":{"SOURCE_ACCOUNT":"work"}}`)
	writeClaudeConfigImportFile(t, filepath.Join(home, ".claude-unrequested", ".credentials.json"), configDirImportGrant)
	legacyPath := filepath.Join(home, ".local", "share", "caam", "vault", "keep")
	writeClaudeConfigImportFile(t, legacyPath, "legacy data")
	before, err := os.Stat(filepath.Join(source, ".credentials.json"))
	if err != nil {
		t.Fatal(err)
	}
	command := &cobra.Command{Use: "caam", PersistentPreRunE: rootCmd.PersistentPreRunE}
	claude := &cobra.Command{Use: "claude"}
	claude.AddCommand(newClaudeImportConfigDirsCommand())
	command.AddCommand(claude)
	var output bytes.Buffer
	command.SetOut(&output)
	command.SetArgs([]string{"claude", "import-config-dirs", "~/.claude-work", "--json"})
	if err := command.Execute(); err != nil {
		t.Fatalf("preview: %s: %v", output.String(), err)
	}
	var report claudeConfigImportReport
	if err := json.Unmarshal(output.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if !report.DryRun || report.Imported != 0 || report.Failed != 0 || len(report.Results) != 1 ||
		report.Results[0].Profile != "work" || report.Results[0].Status != "would_import" ||
		report.Results[0].CredentialFile != ".credentials.json" {
		t.Fatalf("unexpected preview: %+v", report)
	}
	if strings.Contains(output.String(), "synthetic-config-dir") {
		t.Fatal("preview exposed credential contents")
	}
	if _, err := os.Stat(filepath.Join(home, "caam")); !os.IsNotExist(err) {
		t.Fatalf("preview created or migrated CAAM_HOME: %v", err)
	}
	if data, err := os.ReadFile(legacyPath); err != nil || string(data) != "legacy data" {
		t.Fatalf("preview changed legacy data: %q, %v", data, err)
	}
	after, err := os.Stat(filepath.Join(source, ".credentials.json"))
	if err != nil || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		t.Fatalf("preview changed source generation: %v", err)
	}
}

func TestClaudeConfigImportPublishesSelectedAccountAndPreservesSettings(t *testing.T) {
	for _, mode := range []string{"shared", "per-profile"} {
		t.Run(mode, func(t *testing.T) {
			home := claudeConfigImportFixture(t)
			writeClaudeConfigImportFile(t, filepath.Join(home, ".config", "caam", "config.json"), `{"claude_settings":{"mode":"`+mode+`"}}`)
			writeClaudeConfigImportFile(t, filepath.Join(home, ".claude", "settings.json"), `{"permissions":{"allow":["HostRule"]},"env":{"PRIVATE_HOST_TOKEN":"must-not-import"},"apiKey":"host-key"}`)
			source := filepath.Join(home, ".claude-work")
			settings := `{"permissions":{"allow":["SourceRule"]},"env":{"SOURCE_ACCOUNT":"work"},"forceLoginOrgUUID":"source-org"}`
			writeClaudeConfigImportFile(t, filepath.Join(source, ".credentials.json"), configDirImportGrant)
			writeClaudeConfigImportFile(t, filepath.Join(source, "settings.json"), settings)
			writeClaudeConfigImportFile(t, filepath.Join(source, "auth.json"), `{"access_token":"ignored-legacy-access"}`)
			writeClaudeConfigImportFile(t, filepath.Join(source, ".claude.json"), `{"oauthToken":"ignored-legacy-token","oauthAccount":{"emailAddress":"stale@example.invalid"}}`)
			report, output, err := executeClaudeConfigImport(t, source, "--apply")
			if err != nil || report.Imported != 1 || report.Failed != 0 || report.Results[0].Status != "imported" {
				t.Fatalf("import: %+v, %s, %v", report, output, err)
			}
			if strings.Contains(output, "synthetic-config-dir") || strings.Contains(output, "ignored-legacy") || strings.Contains(output, "host-key") {
				t.Fatal("report exposed credentials")
			}
			prof, err := profileStore.Load("claude", "work")
			if err != nil {
				t.Fatal(err)
			}
			selected, err := prof.ClaudeConfigDir()
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(filepath.Join(selected, ".credentials.json"))
			if err != nil || string(data) != configDirImportGrant {
				t.Fatalf("wrong selected credential: %v", err)
			}
			data, err = os.ReadFile(filepath.Join(selected, "settings.json"))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), "PRIVATE_HOST_TOKEN") || strings.Contains(string(data), "host-key") ||
				!strings.Contains(string(data), "SOURCE_ACCOUNT") || !strings.Contains(string(data), "source-org") {
				t.Fatalf("wrong settings ownership: %s", data)
			}
			expectedRule := "HostRule"
			if mode == "per-profile" {
				expectedRule = "SourceRule"
			}
			if !strings.Contains(string(data), expectedRule) {
				t.Fatalf("did not preserve %s policy: %s", mode, data)
			}
			if _, err := os.Stat(filepath.Join(selected, "auth.json")); !os.IsNotExist(err) {
				t.Fatalf("import copied an ignored legacy credential: %v", err)
			}
			if prof.Metadata[claudeConfigImportOrigin] != source {
				t.Fatalf("source provenance was not published: %+v", prof.Metadata)
			}
			if data, err := os.ReadFile(filepath.Join(source, "settings.json")); err != nil || string(data) != settings {
				t.Fatalf("source policy changed: %v", err)
			}
			// The imported profile owns future renewal. Repeating migration
			// must not reset its new grant from the original directory.
			renewed := strings.ReplaceAll(configDirImportGrant, "synthetic-config-dir", "renewed-local")
			writeClaudeConfigImportFile(t, filepath.Join(selected, ".credentials.json"), renewed)
			before, err := os.Stat(prof.MetaPath())
			if err != nil {
				t.Fatal(err)
			}
			report, _, err = executeClaudeConfigImport(t, source, "--apply")
			if err != nil || report.Skipped != 1 || report.Imported != 0 || report.Results[0].Status != "already_imported" {
				t.Fatalf("rerun: %+v, %v", report, err)
			}
			if data, err := os.ReadFile(filepath.Join(selected, ".credentials.json")); err != nil || string(data) != renewed {
				t.Fatalf("rerun overwrote renewed grant: %v", err)
			}
			after, err := os.Stat(prof.MetaPath())
			if err != nil || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
				t.Fatalf("rerun rewrote metadata: %v", err)
			}
		})
	}
}

func TestClaudeConfigImportRejectsInvalidPrimaryAndReportsPartialSuccess(t *testing.T) {
	home := claudeConfigImportFixture(t)
	invalid := filepath.Join(home, ".claude-broken")
	valid := filepath.Join(home, ".claude-valid")
	writeClaudeConfigImportFile(t, filepath.Join(invalid, ".credentials.json"), `{}`)
	writeClaudeConfigImportFile(t, filepath.Join(invalid, "auth.json"), `{"access_token":"stale-fallback-access","refresh_token":"stale-fallback-refresh"}`)
	writeClaudeConfigImportFile(t, filepath.Join(valid, ".credentials.json"), configDirImportGrant)
	report, output, err := executeClaudeConfigImport(t, invalid, valid, "--apply")
	if err == nil || report.Failed != 1 || report.Imported != 1 || len(report.Results) != 2 ||
		report.Results[0].Status != "failed" || report.Results[1].Status != "imported" {
		t.Fatalf("partial import: %+v, %s, %v", report, output, err)
	}
	if _, err := profileStore.Load("claude", "broken"); !errors.Is(err, profile.ErrNotFound) {
		t.Fatalf("invalid primary published a profile: %v", err)
	}
	if strings.Contains(output, "stale-fallback") || strings.Contains(output, "synthetic-config-dir") {
		t.Fatal("failure report exposed credentials")
	}
}

func TestClaudeConfigImportSupportsLegacyAndAPIKeySources(t *testing.T) {
	for _, tc := range []struct{ name, filename, contents string }{
		{"auth", "auth.json", `{"access_token":"synthetic-access","refresh_token":"synthetic-refresh"}`},
		{"settings", "settings.json", `{"apiKey":"synthetic-api-key","permissions":{"allow":["Read"]}}`},
		{"legacy", ".claude.json", `{"oauthToken":"synthetic-legacy-token"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := claudeConfigImportFixture(t)
			source := filepath.Join(home, "arbitrary-config")
			writeClaudeConfigImportFile(t, filepath.Join(source, tc.filename), tc.contents)
			report, output, err := executeClaudeConfigImport(t, source, "--name", "selected", "--apply")
			if err != nil || report.Imported != 1 || report.Results[0].CredentialFile != tc.filename {
				t.Fatalf("source import: %+v, %s, %v", report, output, err)
			}
			prof, err := profileStore.Load("claude", "selected")
			if err != nil {
				t.Fatal(err)
			}
			validation, err := claudeprovider.New().ValidateToken(context.Background(), prof, true)
			if err != nil || validation == nil || !validation.Valid {
				t.Fatalf("import is not executable: %+v, %v", validation, err)
			}
		})
	}
}

func TestClaudeConfigImportPreservesUnrelatedProfilesAndRejectsAliases(t *testing.T) {
	home := claudeConfigImportFixture(t)
	source := filepath.Join(home, ".claude-work")
	writeClaudeConfigImportFile(t, filepath.Join(source, ".credentials.json"), configDirImportGrant)
	existing, err := profileStore.Create("claude", "work", "oauth")
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(existing.MetaPath())
	if err != nil {
		t.Fatal(err)
	}
	report, _, err := executeClaudeConfigImport(t, source, "--apply")
	if err == nil || report.Failed != 1 || report.Imported != 0 {
		t.Fatalf("name conflict was not rejected: %+v, %v", report, err)
	}
	after, err := os.ReadFile(existing.MetaPath())
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("conflict changed existing profile: %v", err)
	}
	alias := filepath.Join(home, ".claude-alias")
	if err := os.Symlink(source, alias); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	report, _, err = executeClaudeConfigImport(t, alias, "--apply")
	if err == nil || report.Failed != 1 || report.Imported != 0 {
		t.Fatalf("directory alias was accepted: %+v, %v", report, err)
	}
	if _, err := profileStore.Load("claude", "alias"); !errors.Is(err, profile.ErrNotFound) {
		t.Fatalf("alias published: %v", err)
	}
}

func TestClaudeConfigImportRejectsUnsafeRequestsBeforeWrites(t *testing.T) {
	for _, kind := range []string{"unsafe name", "empty name", "duplicate name", "multiple named dirs", "redirected settings"} {
		t.Run(kind, func(t *testing.T) {
			home := claudeConfigImportFixture(t)
			source := filepath.Join(home, ".claude-work")
			writeClaudeConfigImportFile(t, filepath.Join(source, ".credentials.json"), configDirImportGrant)
			args := []string{source, "--apply"}
			switch kind {
			case "unsafe name":
				args = append(args, "--name", "../escape")
			case "empty name":
				args = append(args, "--name", "")
			case "duplicate name":
				args = append(args, source)
			case "multiple named dirs":
				args = append(args, source, "--name", "selected")
			case "redirected settings":
				writeClaudeConfigImportFile(t, filepath.Join(source, "settings.json"), `{"env":{"CLAUDE_CONFIG_DIR":"synthetic-other-account"}}`)
			}
			if _, _, err := executeClaudeConfigImport(t, args...); err == nil {
				t.Fatal("invalid request succeeded")
			}
			if _, err := os.Stat(filepath.Join(home, "caam")); !os.IsNotExist(err) {
				t.Fatalf("invalid request initialized destination: %v", err)
			}
		})
	}
}

func TestClaudeConfigImportSourceGuardsCoverStagingAndFinalPublication(t *testing.T) {
	for _, change := range []string{"source file", "new primary", "directory replaced", "after preparation", "cancellation"} {
		t.Run(change, func(t *testing.T) {
			home := claudeConfigImportFixture(t)
			sourceDir := filepath.Join(home, ".claude-work")
			filename, contents := ".credentials.json", configDirImportGrant
			if change == "new primary" {
				filename, contents = "settings.json", `{"apiKey":"selected-key"}`
			}
			writeClaudeConfigImportFile(t, filepath.Join(sourceDir, filename), contents)
			source, err := captureClaudeConfigDirectory(sourceDir)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			_, err = importAuthProfile(ctx, claudeprovider.New(), "work", filepath.Join(sourceDir, filename), "test", false,
				func(prof *profile.Profile) ([]string, error) {
					switch change {
					case "source file":
						writeClaudeConfigImportFile(t, filepath.Join(sourceDir, filename), strings.ReplaceAll(contents, "synthetic", "changed"))
					case "new primary":
						writeClaudeConfigImportFile(t, filepath.Join(sourceDir, ".credentials.json"), configDirImportGrant)
					case "directory replaced":
						if err := os.Rename(sourceDir, sourceDir+".retained"); err != nil {
							t.Fatal(err)
						}
						writeClaudeConfigImportFile(t, filepath.Join(sourceDir, filename), contents)
					case "cancellation":
						cancel()
					}
					paths, err := source.finish(ctx, prof)
					if err == nil && change == "after preparation" {
						writeClaudeConfigImportFile(t, filepath.Join(sourceDir, "settings.json"), `{"env":{"ACCOUNT":"changed"}}`)
					}
					return paths, err
				})
			if err == nil {
				t.Fatal("source changed but import succeeded")
			}
			if _, err := profileStore.Load("claude", "work"); !errors.Is(err, profile.ErrNotFound) {
				t.Fatalf("changed source published: %v", err)
			}
		})
	}
}

func TestClaudeConfigImportCanceledCommandAndEnvironmentIsolation(t *testing.T) {
	home := claudeConfigImportFixture(t)
	source := filepath.Join(home, ".claude-work")
	writeClaudeConfigImportFile(t, filepath.Join(source, ".credentials.json"), configDirImportGrant)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	command := newClaudeImportConfigDirsCommand()
	command.SetArgs([]string{source, "--apply"})
	if err := command.ExecuteContext(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("did not propagate cancellation: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, "caam")); !os.IsNotExist(err) {
		t.Fatalf("cancelled command created destination: %v", err)
	}
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(home, "native-other"))
	before := os.Environ()
	if _, _, err := executeClaudeConfigImport(t, source, "--apply"); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, os.Environ()) {
		t.Fatal("import changed caller's provider environment")
	}
}

func TestClaudeConfigImportRejectsCompetingSettingsCredentials(t *testing.T) {
	for _, primary := range []string{".credentials.json", "auth.json"} {
		for _, tc := range []struct{ name, settings string }{
			{"helper", `{"apiKeyHelper":"synthetic-override-secret"}`},
			{"key", `{"apiKey":"synthetic-override-secret"}`},
			{"key alias", `{"api_key":"synthetic-override-secret"}`},
			{"environment key", `{"env":{"ANTHROPIC_API_KEY":"synthetic-override-secret"}}`},
			{"case variant", `{"env":{"anthropic_api_key":"synthetic-override-secret"}}`},
			{"environment OAuth", `{"env":{"CLAUDE_CODE_OAUTH_TOKEN":"synthetic-override-secret"}}`},
			{"gateway", `{"env":{"ANTHROPIC_BASE_URL":"https://synthetic-override-secret.invalid"}}`},
			{"cloud backend", `{"env":{"CLAUDE_CODE_USE_BEDROCK":"true"}}`},
			{"console login", `{"forceLoginMethod":"console"}`},
		} {
			for _, phase := range []string{"preview", "apply"} {
				t.Run(primary+"/"+tc.name+"/"+phase, func(t *testing.T) {
					home := claudeConfigImportFixture(t)
					source := filepath.Join(home, ".claude-work")
					credential := configDirImportGrant
					if primary == "auth.json" {
						credential = `{"access_token":"synthetic-file-access","refresh_token":"synthetic-file-refresh"}`
					}
					writeClaudeConfigImportFile(t, filepath.Join(source, primary), credential)
					writeClaudeConfigImportFile(t, filepath.Join(source, "settings.json"), tc.settings)
					args := []string{source}
					if phase == "apply" {
						args = append(args, "--apply")
					}
					report, output, err := executeClaudeConfigImport(t, args...)
					if err == nil || report.Failed != 1 || report.Imported != 0 {
						t.Fatalf("competing selection accepted: %+v, %s, %v", report, output, err)
					}
					if strings.Contains(output, "synthetic-override-secret") {
						t.Fatal("selection error exposed a secret value")
					}
					if _, err := os.Stat(filepath.Join(home, "caam")); !os.IsNotExist(err) {
						t.Fatalf("ambiguous selection initialized destination: %v", err)
					}
					if data, err := os.ReadFile(filepath.Join(source, primary)); err != nil || string(data) != credential {
						t.Fatalf("rejected import changed source credential: %v", err)
					}
					if data, err := os.ReadFile(filepath.Join(source, "settings.json")); err != nil || string(data) != tc.settings {
						t.Fatalf("rejected import changed source settings: %v", err)
					}
				})
			}
		}
	}
}

func TestClaudeConfigImportRejectsLegacyRoutingAndNestedDestination(t *testing.T) {
	for _, kind := range []string{"legacy routing", "nested destination"} {
		t.Run(kind, func(t *testing.T) {
			home := claudeConfigImportFixture(t)
			source := filepath.Join(home, ".claude-work")
			if kind == "legacy routing" {
				writeClaudeConfigImportFile(t, filepath.Join(source, ".claude.json"), `{"oauthToken":"synthetic-legacy-login"}`)
				writeClaudeConfigImportFile(t, filepath.Join(source, "settings.json"), `{"env":{"ANTHROPIC_BASE_URL":"https://synthetic-override-secret.invalid"}}`)
			} else {
				writeClaudeConfigImportFile(t, filepath.Join(source, ".credentials.json"), configDirImportGrant)
				t.Setenv("CAAM_HOME", filepath.Join(source, "nested-caam"))
			}
			report, output, err := executeClaudeConfigImport(t, source, "--apply")
			if err == nil || report.Failed != 1 || report.Imported != 0 {
				t.Fatalf("unsafe source accepted: %+v, %s, %v", report, output, err)
			}
			if _, err := os.Stat(os.Getenv("CAAM_HOME")); !os.IsNotExist(err) {
				t.Fatalf("rejected import created destination: %v", err)
			}
		})
	}
}

type claudeConfigImportTreeEntry struct {
	info os.FileInfo
	data string
}

func snapshotClaudeConfigImportTree(t *testing.T, root string) map[string]claudeConfigImportTreeEntry {
	t.Helper()
	entries := make(map[string]claudeConfigImportTreeEntry)
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		entry := claudeConfigImportTreeEntry{info: info}
		if info.Mode().IsRegular() {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			entry.data = string(data)
		} else if info.Mode()&os.ModeSymlink != 0 {
			entry.data, err = os.Readlink(path)
			if err != nil {
				return err
			}
		}
		entries[relative] = entry
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

func requireClaudeConfigImportTreeUnchanged(t *testing.T, root string, before map[string]claudeConfigImportTreeEntry) {
	t.Helper()
	after := snapshotClaudeConfigImportTree(t, root)
	if len(after) != len(before) {
		t.Fatalf("import changed directory contents: %d entries before, %d after", len(before), len(after))
	}
	for path, expected := range before {
		current, exists := after[path]
		if !exists || expected.data != current.data || !os.SameFile(expected.info, current.info) ||
			expected.info.Mode() != current.info.Mode() || expected.info.Size() != current.info.Size() ||
			!expected.info.ModTime().Equal(current.info.ModTime()) {
			t.Fatalf("import changed source or storage entry %s", path)
		}
	}
}

func TestClaudeConfigImportRejectsStorageAliasesIntoSourceBeforeWrites(t *testing.T) {
	for _, tc := range []struct {
		name       string
		storeAlias string
	}{
		{name: "CAAM_HOME ancestor"},
		{name: "source ancestor"},
		{name: "both ancestors"},
		{name: "dangling CAAM_HOME ancestor"},
		{name: "store root", storeAlias: "."},
		{name: "staging", storeAlias: ".imports"},
		{name: "lock root", storeAlias: filepath.Join(".imports", "locks")},
		{name: "lock provider", storeAlias: filepath.Join(".imports", "locks", "claude")},
		{name: "lock target", storeAlias: filepath.Join(".imports", "locks", "claude", "work")},
		{name: "provider", storeAlias: "claude"},
		{name: "destination", storeAlias: filepath.Join("claude", "work")},
	} {
		for _, phase := range []string{"preview", "apply"} {
			t.Run(tc.name+"/"+phase, func(t *testing.T) {
				home := claudeConfigImportFixture(t)
				native := filepath.Join(home, "native")
				source := filepath.Join(native, "work")
				writeClaudeConfigImportFile(t, filepath.Join(source, ".credentials.json"), configDirImportGrant)
				writeClaudeConfigImportFile(t, filepath.Join(source, "settings.json"), `{"permissions":{"allow":["Read"]}}`)
				writeClaudeConfigImportFile(t, filepath.Join(source, "projects", "keep.json"), `{"history":"unchanged"}`)
				directory := source
				if tc.name == "source ancestor" || tc.name == "both ancestors" {
					alias := filepath.Join(home, "source-parent")
					if err := os.Symlink(native, alias); err != nil {
						t.Fatal(err)
					}
					directory = filepath.Join(alias, "work")
					t.Setenv("CAAM_HOME", filepath.Join(source, "nested-caam"))
				}
				if tc.name == "CAAM_HOME ancestor" || tc.name == "both ancestors" || tc.name == "dangling CAAM_HOME ancestor" {
					alias := filepath.Join(home, "store-parent")
					target := source
					if tc.name == "dangling CAAM_HOME ancestor" {
						target = filepath.Join(source, "absent")
					}
					if err := os.Symlink(target, alias); err != nil {
						t.Fatal(err)
					}
					t.Setenv("CAAM_HOME", filepath.Join(alias, "nested-caam"))
				}
				if tc.storeAlias != "" {
					alias := filepath.Join(profile.DefaultStorePath(), tc.storeAlias)
					if err := os.MkdirAll(filepath.Dir(alias), 0700); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink(source, alias); err != nil {
						t.Fatal(err)
					}
				}
				before := snapshotClaudeConfigImportTree(t, home)
				args := []string{directory, "--name", "work"}
				if phase == "apply" {
					args = append(args, "--apply")
				}
				report, output, err := executeClaudeConfigImport(t, args...)
				if err == nil || report.Failed != 1 || report.Imported != 0 {
					t.Fatalf("storage alias into source accepted: %+v, %s, %v", report, output, err)
				}
				requireClaudeConfigImportTreeUnchanged(t, home, before)
			})
		}
	}
}

func TestClaudeConfigImportAcceptsIndependentSourceAndStorageAliases(t *testing.T) {
	home := claudeConfigImportFixture(t)
	native := filepath.Join(home, "native")
	source := filepath.Join(native, "work")
	writeClaudeConfigImportFile(t, filepath.Join(source, ".credentials.json"), configDirImportGrant)
	sourceAlias := filepath.Join(home, "source-parent")
	if err := os.Symlink(native, sourceAlias); err != nil {
		t.Fatal(err)
	}
	storage := filepath.Join(home, "independent-store")
	if err := os.MkdirAll(storage, 0700); err != nil {
		t.Fatal(err)
	}
	storageAlias := filepath.Join(home, "store-parent")
	if err := os.Symlink(storage, storageAlias); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CAAM_HOME", filepath.Join(storageAlias, "new-caam"))
	before := snapshotClaudeConfigImportTree(t, source)
	report, output, err := executeClaudeConfigImport(t, filepath.Join(sourceAlias, "work"), "--apply")
	if err != nil || report.Imported != 1 || report.Failed != 0 {
		t.Fatalf("independent aliases rejected: %+v, %s, %v", report, output, err)
	}
	requireClaudeConfigImportTreeUnchanged(t, source, before)
}

func TestClaudeConfigImportProtectsEverySelectedSourceBeforeBatchWrites(t *testing.T) {
	for _, credentials := range []string{"valid", "invalid"} {
		for _, order := range []string{"nested source first", "nested source last"} {
			for _, phase := range []string{"preview", "apply"} {
				t.Run(credentials+"/"+order+"/"+phase, func(t *testing.T) {
					home := claudeConfigImportFixture(t)
					native := filepath.Join(home, "native")
					first := filepath.Join(native, "first")
					second := filepath.Join(native, "second")
					writeClaudeConfigImportFile(t, filepath.Join(first, ".credentials.json"), configDirImportGrant)
					grant := configDirImportGrant
					if credentials == "invalid" {
						grant = "{}"
					}
					writeClaudeConfigImportFile(t, filepath.Join(second, ".credentials.json"), grant)
					sourceAlias := filepath.Join(home, "source-parent")
					if err := os.Symlink(native, sourceAlias); err != nil {
						t.Fatal(err)
					}
					storageAlias := filepath.Join(home, "store-parent")
					if err := os.Symlink(second, storageAlias); err != nil {
						t.Fatal(err)
					}
					t.Setenv("CAAM_HOME", filepath.Join(storageAlias, "absent-caam"))
					before := snapshotClaudeConfigImportTree(t, home)
					args := []string{filepath.Join(sourceAlias, "first"), filepath.Join(sourceAlias, "second")}
					if order == "nested source first" {
						args[0], args[1] = args[1], args[0]
					}
					if phase == "apply" {
						args = append(args, "--apply")
					}
					report, output, err := executeClaudeConfigImport(t, args...)
					if err == nil || report.Imported != 0 || report.Failed != 2 {
						t.Fatalf("batch wrote into a selected source: %+v, %s, %v", report, output, err)
					}
					requireClaudeConfigImportTreeUnchanged(t, home, before)
				})
			}
		}
	}
}

// Exercise discovery through Cobra so preview, publication, and repeat imports
// all use the same source selection and destination guards as explicit paths.
func TestClaudeConfigImportDiscoversAndImportsHomeDirectories(t *testing.T) {
	home := claudeConfigImportFixture(t)
	for _, name := range []string{".claude-zulu", ".claude-alpha", ".claude-broken", ".claude", "unrelated", filepath.Join("nested", ".claude-deep")} {
		data := configDirImportGrant
		if name == ".claude-broken" {
			data = "{}"
		}
		writeClaudeConfigImportFile(t, filepath.Join(home, name, ".credentials.json"), data)
	}
	writeClaudeConfigImportFile(t, filepath.Join(home, ".claude-note"), "not a directory")
	if err := os.Symlink(filepath.Join(home, "unrelated"), filepath.Join(home, ".claude-linked")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, "absent"), filepath.Join(home, ".claude-dangling")); err != nil {
		t.Fatal(err)
	}
	// The migration convention is relative to the user's home even when the
	// current shell selects a different native credential directory.
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(home, "unrelated"))
	snapshot := snapshotClaudeConfigImportTree(t, home)
	for _, phase := range []struct {
		name              string
		flags             []string
		status            string
		imported, skipped int
	}{
		{name: "preview", status: "would_import"},
		{name: "apply", flags: []string{"--apply"}, status: "imported", imported: 2},
		{name: "repeat", flags: []string{"--apply"}, status: "already_imported", skipped: 2},
	} {
		t.Run(phase.name, func(t *testing.T) {
			report, output, err := executeClaudeConfigImport(t, append([]string{"--discover"}, phase.flags...)...)
			if err == nil || report.Failed != 1 || report.Imported != phase.imported || report.Skipped != phase.skipped ||
				report.DryRun != (phase.name == "preview") || len(report.Results) != 3 {
				t.Fatalf("unexpected discovery report: %+v, %v", report, err)
			}
			for i, want := range []string{"alpha", "broken", "zulu"} {
				result := report.Results[i]
				status := phase.status
				if want == "broken" {
					status = "failed"
				}
				if result.Profile != want || result.Directory != filepath.Join(home, ".claude-"+want) || result.Status != status {
					t.Fatalf("unexpected discovered entry %d: %+v", i, result)
				}
			}
			if strings.Contains(output, "synthetic-config-dir") {
				t.Fatal("discovery report exposed credential contents")
			}
			if phase.name == "preview" {
				requireClaudeConfigImportTreeUnchanged(t, home, snapshot)
			}
		})
	}
}

func TestClaudeConfigImportDiscoveryEmptyAndInvalidSelections(t *testing.T) {
	home := claudeConfigImportFixture(t)
	writeClaudeConfigImportFile(t, filepath.Join(home, ".claude", ".credentials.json"), configDirImportGrant)
	before := snapshotClaudeConfigImportTree(t, home)
	for _, flags := range [][]string{{"--discover"}, {"--discover", "--apply"}} {
		report, _, err := executeClaudeConfigImport(t, flags...)
		if err != nil || report.Results == nil || len(report.Results) != 0 || report.Imported != 0 || report.Failed != 0 {
			t.Fatalf("empty discovery returned %+v, %v", report, err)
		}
	}
	for _, args := range [][]string{nil, {"--apply"}, {"--discover", filepath.Join(home, ".claude"), "--apply"}, {"--discover", "--name", "work", "--apply"}} {
		if _, _, err := executeClaudeConfigImport(t, args...); err == nil {
			t.Fatalf("ambiguous or missing source selection succeeded: %v", args)
		}
	}
	requireClaudeConfigImportTreeUnchanged(t, home, before)
}

func TestClaudeConfigImportDiscoveryProtectsLaterMalformedSource(t *testing.T) {
	home := claudeConfigImportFixture(t)
	writeClaudeConfigImportFile(t, filepath.Join(home, ".claude-alpha", ".credentials.json"), configDirImportGrant)
	writeClaudeConfigImportFile(t, filepath.Join(home, ".claude-zulu", ".credentials.json"), "{}")
	t.Setenv("CAAM_HOME", filepath.Join(home, ".claude-zulu", "nested-store"))
	before := snapshotClaudeConfigImportTree(t, home)
	report, _, err := executeClaudeConfigImport(t, "--discover", "--apply")
	if err == nil || report.Failed != 2 || report.Imported != 0 {
		t.Fatalf("discovery permitted storage inside another selected source: %+v, %v", report, err)
	}
	requireClaudeConfigImportTreeUnchanged(t, home, before)
}
