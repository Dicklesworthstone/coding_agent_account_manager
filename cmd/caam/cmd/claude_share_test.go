package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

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
