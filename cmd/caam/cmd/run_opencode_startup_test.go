package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	"github.com/spf13/cobra"
)

func TestRunOpenCodeV2RootStartupLeavesUnrelatedStoresUntouched(t *testing.T) {
	for _, invalid := range []bool{false, true} {
		name := "native launch"
		if invalid {
			name = "invalid retry selection"
		}
		t.Run(name, func(t *testing.T) {
			cmd, output, _ := setupOpenCodeRun(t, `printf 'NATIVE-CHILD\n'`)
			oldProject, oldHealth, oldConfig, oldRunner, oldRegistry := projectStore, healthStore, cfg, runner, registry
			t.Cleanup(func() {
				projectStore, healthStore, cfg, runner, registry = oldProject, oldHealth, oldConfig, oldRunner, oldRegistry
			})
			source := filepath.Join(config.LegacyDataPath(), "migration-marker")
			if err := os.MkdirAll(filepath.Dir(source), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(source, []byte("unrelated stored account"), 0600); err != nil {
				t.Fatal(err)
			}
			root := &cobra.Command{Use: "caam", PersistentPreRunE: rootCmd.PersistentPreRunE, SilenceUsage: true, SilenceErrors: true}
			root.AddCommand(cmd)
			root.SetOut(output)
			root.SetErr(output)
			args := []string{"run", "opencode", "--", "run", "explain this code"}
			if invalid {
				args = []string{"run", "opencode", "--integration", "openai", "--", "run", "--model", "anthropic/claude", "explain this code"}
			}
			root.SetArgs(args)
			err := root.Execute()
			if (err != nil) != invalid || strings.Contains(output.String(), "NATIVE-CHILD") == invalid {
				t.Fatalf("root dispatch error=%v output=%q", err, output.String())
			}
			if shouldShowWarnings(cmd) {
				t.Fatal("native run startup would inspect unrelated login tokens")
			}
			if _, err := os.Lstat(filepath.Join(config.DefaultDataPath(), "migration-marker")); !os.IsNotExist(err) {
				t.Fatalf("native run migrated unrelated legacy data: %v", err)
			}
			if data, err := os.ReadFile(source); err != nil || string(data) != "unrelated stored account" {
				t.Fatal("native run modified the legacy store")
			}
			t.Setenv("CAAM_OPENCODE_LEGACY", "1")
			if isOpenCodeDatabaseCommand(cmd, cmd.Flags().Args()) {
				t.Fatal("explicit legacy mode lost its vault startup path")
			}
		})
	}
}
