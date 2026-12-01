// Package cmd implements the CLI commands for caam.
package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
	"github.com/spf13/cobra"
)

// Test helpers

// captureOutput captures stdout and stderr from a command execution.
func captureOutput(t *testing.T, cmd *cobra.Command, args []string) (stdout, stderr string, err error) {
	t.Helper()

	var outBuf, errBuf bytes.Buffer
	cmd.SetOut(&outBuf)
	cmd.SetErr(&errBuf)
	cmd.SetArgs(args)

	err = cmd.Execute()
	return outBuf.String(), errBuf.String(), err
}

// createTestCmd creates a fresh root command for testing.
func createTestCmd() *cobra.Command {
	return rootCmd
}

// TestRootCommand tests the root command exists and has correct metadata.
func TestRootCommand(t *testing.T) {
	cmd := createTestCmd()

	if cmd.Use != "caam" {
		t.Errorf("Expected Use 'caam', got %q", cmd.Use)
	}

	if cmd.Short == "" {
		t.Error("Expected non-empty Short description")
	}

	if cmd.Long == "" {
		t.Error("Expected non-empty Long description")
	}

	// Check that RunE is set (launches TUI when no args)
	if cmd.RunE == nil {
		t.Error("Expected RunE to be set")
	}

	// Check PersistentPreRunE is set (initializes globals)
	if cmd.PersistentPreRunE == nil {
		t.Error("Expected PersistentPreRunE to be set")
	}
}

// TestSubcommandRegistration tests that all expected subcommands are registered.
func TestSubcommandRegistration(t *testing.T) {
	cmd := createTestCmd()

	expectedCommands := []string{
		"version",
		"backup",
		"activate",
		"project",
		"refresh",
		"export",
		"import",
		"resume",
		"reload",
		"status",
		"ls",
		"delete",
		"paths",
		"clear",
		"profile",
		"login",
		"exec",
		"doctor",
		"sessions",
		"env",
		"init",
		"open",
	}

	commands := cmd.Commands()
	cmdMap := make(map[string]bool)
	for _, c := range commands {
		cmdMap[c.Use] = true
		// Also map by first word of Use (e.g., "backup <tool> <profile>" -> "backup")
		parts := strings.Fields(c.Use)
		if len(parts) > 0 {
			cmdMap[parts[0]] = true
		}
	}

	for _, expected := range expectedCommands {
		if !cmdMap[expected] {
			t.Errorf("Expected subcommand %q to be registered", expected)
		}
	}
}

// TestVersionCommand tests the version command output.
func TestVersionCommand(t *testing.T) {
	if versionCmd.Use != "version" {
		t.Errorf("Expected Use 'version', got %q", versionCmd.Use)
	}

	if versionCmd.Short == "" {
		t.Error("Expected non-empty Short description")
	}

	// Run is set (not RunE)
	if versionCmd.Run == nil {
		t.Error("Expected Run to be set")
	}
}

// TestBackupCommandFlags tests the backup command has correct arg requirements.
func TestBackupCommandFlags(t *testing.T) {
	if backupCmd.Use != "backup <tool> <profile-name>" {
		t.Errorf("Unexpected Use: %q", backupCmd.Use)
	}

	// Check Args expects exactly 2 args
	if backupCmd.Args == nil {
		t.Error("Expected Args validator to be set")
	}

	// Test that Args function rejects wrong number of arguments
	err := backupCmd.Args(backupCmd, []string{})
	if err == nil {
		t.Error("Expected error for 0 args")
	}

	err = backupCmd.Args(backupCmd, []string{"codex"})
	if err == nil {
		t.Error("Expected error for 1 arg")
	}

	err = backupCmd.Args(backupCmd, []string{"codex", "profile", "extra"})
	if err == nil {
		t.Error("Expected error for 3 args")
	}

	err = backupCmd.Args(backupCmd, []string{"codex", "profile"})
	if err != nil {
		t.Errorf("Expected no error for 2 args, got %v", err)
	}
}

// TestActivateCommandFlags tests the activate command flags and aliases.
func TestActivateCommandFlags(t *testing.T) {
	if activateCmd.Use != "activate <tool> [profile-name]" {
		t.Errorf("Unexpected Use: %q", activateCmd.Use)
	}

	// Check aliases. "switch" is the activation alias; "use" must NOT be an alias
	// because there is a separate top-level `caam use` command (issue #30).
	expectedAliases := []string{"switch"}
	for _, alias := range expectedAliases {
		found := false
		for _, a := range activateCmd.Aliases {
			if a == alias {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("Expected alias %q not found", alias)
		}
	}
	for _, a := range activateCmd.Aliases {
		if a == "use" {
			t.Errorf("activate should not advertise %q as an alias (conflicts with top-level `caam use`)", a)
		}
	}

	// Check --backup-current flag exists
	flag := activateCmd.Flags().Lookup("backup-current")
	if flag == nil {
		t.Error("Expected --backup-current flag")
	} else if flag.DefValue != "false" {
		t.Errorf("Expected default false, got %q", flag.DefValue)
	}
}

// TestStatusCommandArgs tests the status command accepts optional tool argument.
func TestStatusCommandArgs(t *testing.T) {
	if statusCmd.Use != "status [tool]" {
		t.Errorf("Unexpected Use: %q", statusCmd.Use)
	}

	// Should accept 0 or 1 args
	err := statusCmd.Args(statusCmd, []string{})
	if err != nil {
		t.Errorf("Expected no error for 0 args, got %v", err)
	}

	err = statusCmd.Args(statusCmd, []string{"claude"})
	if err != nil {
		t.Errorf("Expected no error for 1 arg, got %v", err)
	}

	err = statusCmd.Args(statusCmd, []string{"claude", "extra"})
	if err == nil {
		t.Error("Expected error for 2 args")
	}
}

// TestLsCommandAliases tests the ls command has the list alias.
func TestLsCommandAliases(t *testing.T) {
	if lsCmd.Use != "ls [tool]" {
		t.Errorf("Unexpected Use: %q", lsCmd.Use)
	}

	found := false
	for _, alias := range lsCmd.Aliases {
		if alias == "list" {
			found = true
			break
		}
	}
	if !found {
		t.Error("Expected 'list' alias")
	}
}

// TestDeleteCommandFlags tests the delete command flags.
func TestDeleteCommandFlags(t *testing.T) {
	if deleteCmd.Use != "delete <tool> <profile-name>" {
		t.Errorf("Unexpected Use: %q", deleteCmd.Use)
	}

	// Check aliases
	found := false
	for _, alias := range deleteCmd.Aliases {
		if alias == "rm" || alias == "remove" {
			found = true
			break
		}
	}
	if !found {
		t.Error("Expected 'rm' or 'remove' alias")
	}

	// Check --force flag exists
	flag := deleteCmd.Flags().Lookup("force")
	if flag == nil {
		t.Error("Expected --force flag")
	}
}

// TestClearCommandFlags tests the clear command flags.
func TestClearCommandFlags(t *testing.T) {
	if clearCmd.Use != "clear <tool>" {
		t.Errorf("Unexpected Use: %q", clearCmd.Use)
	}

	// Check --force flag exists
	flag := clearCmd.Flags().Lookup("force")
	if flag == nil {
		t.Error("Expected --force flag")
	}
}

// TestPathsCommandArgs tests the paths command args.
func TestPathsCommandArgs(t *testing.T) {
	if pathsCmd.Use != "paths [tool]" {
		t.Errorf("Unexpected Use: %q", pathsCmd.Use)
	}

	// Should accept 0 or 1 args
	err := pathsCmd.Args(pathsCmd, []string{})
	if err != nil {
		t.Errorf("Expected no error for 0 args, got %v", err)
	}
}

// TestProfileCommand tests the profile parent command and subcommands.
func TestProfileCommand(t *testing.T) {
	if profileCmd.Use != "profile" {
		t.Errorf("Unexpected Use: %q", profileCmd.Use)
	}

	// Check subcommands are registered
	commands := profileCmd.Commands()
	cmdMap := make(map[string]bool)
	for _, c := range commands {
		parts := strings.Fields(c.Use)
		if len(parts) > 0 {
			cmdMap[parts[0]] = true
		}
	}

	expectedSubcommands := []string{"add", "ls", "delete", "status", "unlock"}
	for _, expected := range expectedSubcommands {
		if !cmdMap[expected] {
			t.Errorf("Expected profile subcommand %q", expected)
		}
	}
}

// TestProfileAddFlags tests the profile add command flags.
func TestProfileAddFlags(t *testing.T) {
	expectedFlags := []string{"auth-mode", "browser", "browser-profile", "browser-name"}

	for _, name := range expectedFlags {
		flag := profileAddCmd.Flags().Lookup(name)
		if flag == nil {
			t.Errorf("Expected --%s flag", name)
		}
	}
}

// TestProfileDeleteFlags tests the profile delete command flags.
func TestProfileDeleteFlags(t *testing.T) {
	flag := profileDeleteCmd.Flags().Lookup("force")
	if flag == nil {
		t.Error("Expected --force flag")
	}
}

// TestProfileUnlockFlags tests the profile unlock command flags.
func TestProfileUnlockFlags(t *testing.T) {
	flag := profileUnlockCmd.Flags().Lookup("force")
	if flag == nil {
		t.Error("Expected --force flag")
	}

	// Check shorthand
	if flag.Shorthand != "f" {
		t.Errorf("Expected shorthand 'f', got %q", flag.Shorthand)
	}
}

// TestLoginCommandArgs tests the login command requires 2 args.
func TestLoginCommandArgs(t *testing.T) {
	if loginCmd.Use != "login <tool> <profile>" {
		t.Errorf("Unexpected Use: %q", loginCmd.Use)
	}

	flag := loginCmd.Flags().Lookup("device-code")
	if flag == nil {
		t.Error("Expected --device-code flag")
	}

	err := loginCmd.Args(loginCmd, []string{"codex", "work"})
	if err != nil {
		t.Errorf("Expected no error for 2 args, got %v", err)
	}

	err = loginCmd.Args(loginCmd, []string{"codex"})
	if err == nil {
		t.Error("Expected error for 1 arg")
	}
}

// TestExecCommandFlags tests the exec command flags.
func TestExecCommandFlags(t *testing.T) {
	flag := execCmd.Flags().Lookup("no-lock")
	if flag == nil {
		t.Error("Expected --no-lock flag")
	}
}

// TestToolsMap verifies the tools map contains expected providers.
func TestToolsMap(t *testing.T) {
	expectedTools := []string{"codex", "claude", "gemini"}

	for _, tool := range expectedTools {
		if _, ok := tools[tool]; !ok {
			t.Errorf("Expected tool %q in tools map", tool)
		}
	}

	// Verify each tool returns auth files
	for tool, getFileSet := range tools {
		fileSet := getFileSet()
		if fileSet.Tool == "" {
			t.Errorf("Expected Tool for tool %q", tool)
		}
		if len(fileSet.Files) == 0 {
			t.Errorf("Expected Files for tool %q", tool)
		}
	}
}

// TestCommandDescriptions verifies all commands have descriptions.
func TestCommandDescriptions(t *testing.T) {
	cmd := createTestCmd()

	// Walk all commands and check descriptions
	var checkCmd func(*cobra.Command)
	checkCmd = func(c *cobra.Command) {
		if c.Short == "" {
			t.Errorf("Command %q missing Short description", c.Use)
		}
		for _, sub := range c.Commands() {
			checkCmd(sub)
		}
	}

	for _, sub := range cmd.Commands() {
		checkCmd(sub)
	}
}

// TestWithTempDir runs a test with a temporary directory for data.
func TestWithTempDir(t *testing.T) {
	tmpDir := t.TempDir()

	// Set XDG_DATA_HOME to temp dir
	oldXDG := os.Getenv("XDG_DATA_HOME")
	os.Setenv("XDG_DATA_HOME", tmpDir)
	defer os.Setenv("XDG_DATA_HOME", oldXDG)

	// Create necessary subdirectories
	vaultDir := filepath.Join(tmpDir, "caam", "vault")
	profilesDir := filepath.Join(tmpDir, "caam", "profiles")

	if err := os.MkdirAll(vaultDir, 0700); err != nil {
		t.Fatalf("Failed to create vault dir: %v", err)
	}
	if err := os.MkdirAll(profilesDir, 0700); err != nil {
		t.Fatalf("Failed to create profiles dir: %v", err)
	}

	// Test that directories exist
	if _, err := os.Stat(vaultDir); err != nil {
		t.Errorf("Vault dir not created: %v", err)
	}
	if _, err := os.Stat(profilesDir); err != nil {
		t.Errorf("Profiles dir not created: %v", err)
	}
}

// TestValidToolNames verifies tool name validation works.
func TestValidToolNames(t *testing.T) {
	validTools := []string{"codex", "claude", "gemini", "CODEX", "Claude", "GEMINI"}

	for _, tool := range validTools {
		normalized := strings.ToLower(tool)
		if _, ok := tools[normalized]; !ok {
			t.Errorf("Expected normalized tool %q to be valid", normalized)
		}
	}

	invalidTools := []string{"invalid", "foo", "bar", ""}
	for _, tool := range invalidTools {
		if _, ok := tools[tool]; ok {
			t.Errorf("Expected tool %q to be invalid", tool)
		}
	}
}

func TestAllProfilesCooldownIgnoresInternalEntries(t *testing.T) {
	setupRobotCredentialEnv(t)
	for _, name := range []string{"work", "_original", "_backup_saved", "_caam-vault-backup~saved", ".caam_import_partial", ".import_tmp_work_123", ".staged-profile", ".personal"} {
		writeNativeTestCredential(t, vault.BackupPath("codex", name, "auth.json"), `{"OPENAI_API_KEY":"SYNTHETIC-SAVED"}`)
	}
	db, err := getDB()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetCooldown("codex", "work", time.Now(), 30*time.Minute, "synthetic cooldown"); err != nil {
		t.Fatal(err)
	}
	all, remaining, next := checkAllProfilesCooldown("codex")
	if !all || remaining <= 0 || next != "work" {
		t.Fatalf("internal entries changed cooldown advice: all=%t remaining=%s next=%q", all, remaining, next)
	}
}

func TestDefaultProfileKeepsExplicitHiddenNamesButRejectsTransactions(t *testing.T) {
	setupDoctorValidationStores(t)
	previous := cfg
	cfg = config.DefaultConfig()
	t.Cleanup(func() { cfg = previous })
	writeNativeTestCredential(t, vault.BackupPath("codex", ".personal", "auth.json"), `{"OPENAI_API_KEY":"SYNTHETIC-PERSONAL"}`)
	if _, err := captureStdout(t, func() error { return useCmd.RunE(useCmd, []string{"codex", ".personal"}) }); err != nil {
		t.Fatalf("explicit hidden user profile cannot be a default: %v", err)
	}
	for _, name := range []string{".caam_import_partial", ".import_tmp_work_123"} {
		// An isolated profile with the same reserved name must not make the
		// optional fallback accept a private vault transaction as a default.
		if _, err := profileStore.Create("codex", name, "api-key"); err != nil {
			t.Fatal(err)
		}
		if err := useCmd.RunE(useCmd, []string{"codex", name}); err == nil {
			t.Fatalf("private transaction became a default: %q", name)
		}
		if cfg.GetDefault("codex") != ".personal" {
			t.Fatal("rejected default changed the selected user profile")
		}
	}
}

// TestFormatAllCooldownWarning tests the cooldown warning formatting.
func TestFormatAllCooldownWarning(t *testing.T) {
	tests := []struct {
		name        string
		tool        string
		remaining   time.Duration
		nextProfile string
		noColor     bool
		want        string
	}{
		{
			name:        "under 1 minute no color",
			tool:        "codex",
			remaining:   30 * time.Second,
			nextProfile: "work",
			noColor:     true,
			want:        "codex: ⚠️  ALL profiles in cooldown (next available: work in <1m)",
		},
		{
			name:        "minutes only no color",
			tool:        "claude",
			remaining:   15 * time.Minute,
			nextProfile: "personal",
			noColor:     true,
			want:        "claude: ⚠️  ALL profiles in cooldown (next available: personal in 15m)",
		},
		{
			name:        "hours and minutes no color",
			tool:        "gemini",
			remaining:   2*time.Hour + 30*time.Minute,
			nextProfile: "test",
			noColor:     true,
			want:        "gemini: ⚠️  ALL profiles in cooldown (next available: test in 2h 30m)",
		},
		{
			name:        "with color",
			tool:        "codex",
			remaining:   1 * time.Hour,
			nextProfile: "work",
			noColor:     false,
			want:        "\033[33mcodex: ⚠️  ALL profiles in cooldown (next available: work in 1h 0m)\033[0m",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			opts := health.FormatOptions{NoColor: tc.noColor}
			got := formatAllCooldownWarning(tc.tool, tc.remaining, tc.nextProfile, opts)
			if got != tc.want {
				t.Errorf("formatAllCooldownWarning() = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestCommandUsageStrings verifies usage strings are properly formatted.
func TestCommandUsageStrings(t *testing.T) {
	commands := []struct {
		cmd      *cobra.Command
		expected string
	}{
		{backupCmd, "backup <tool> <profile-name>"},
		{activateCmd, "activate <tool> [profile-name]"},
		{statusCmd, "status [tool]"},
		{lsCmd, "ls [tool]"},
		{deleteCmd, "delete <tool> <profile-name>"},
		{pathsCmd, "paths [tool]"},
		{clearCmd, "clear <tool>"},
		{loginCmd, "login <tool> <profile>"},
		{reloadCmd, "reload"},
		{refreshCmd, "refresh [tool] [profile]"},
	}

	for _, tc := range commands {
		if tc.cmd.Use != tc.expected {
			t.Errorf("Command Use mismatch: expected %q, got %q", tc.expected, tc.cmd.Use)
		}
	}
}

// TestFormatIdentityDisplay_ClaudeEmptyEmail tests that Claude identity
// shows "n/a" for email since it's not available in current auth format.
// See: docs/CLAUDE_AUTH_INVENTORY.md (CLAUDE-001, CLAUDE-002)
func TestFormatIdentityDisplay_ClaudeEmptyEmail(t *testing.T) {
	tests := []struct {
		name      string
		identity  *identity.Identity
		wantEmail string
		wantPlan  string
	}{
		{
			name:      "nil identity",
			identity:  nil,
			wantEmail: "unknown",
			wantPlan:  "unknown",
		},
		{
			name: "claude with email (backwards compat)",
			identity: &identity.Identity{
				Provider: "claude",
				Email:    "claude@example.com",
				PlanType: "pro",
			},
			wantEmail: "claude@example.com",
			wantPlan:  "Pro", // FormatPlanType capitalizes
		},
		{
			name: "claude without email (current format)",
			identity: &identity.Identity{
				Provider: "claude",
				Email:    "", // Empty - not available
				PlanType: "claude_pro_2025",
			},
			wantEmail: "n/a", // Should be "n/a" for Claude, not "unknown"
			wantPlan:  "claude_pro_2025",
		},
		{
			name: "codex without email",
			identity: &identity.Identity{
				Provider: "codex",
				Email:    "",
				PlanType: "team",
			},
			wantEmail: "unknown", // Codex still shows "unknown"
			wantPlan:  "Team",    // FormatPlanType capitalizes
		},
		{
			name: "gemini with email",
			identity: &identity.Identity{
				Provider: "gemini",
				Email:    "user@google.com",
				PlanType: "enterprise",
			},
			wantEmail: "user@google.com",
			wantPlan:  "Enterprise", // FormatPlanType capitalizes
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotEmail, gotPlan := formatIdentityDisplay(tc.identity)
			if gotEmail != tc.wantEmail {
				t.Errorf("formatIdentityDisplay() email = %q, want %q", gotEmail, tc.wantEmail)
			}
			if gotPlan != tc.wantPlan {
				t.Errorf("formatIdentityDisplay() plan = %q, want %q", gotPlan, tc.wantPlan)
			}
		})
	}
}

// TestNormalizePlanType guards PR #87: normalization only canonicalizes the
// spelling and never collapses tiers, so a Claude Max account keeps reading
// "max" in storage, display, and --json output.
func TestNormalizePlanType(t *testing.T) {
	tests := map[string]string{
		"max":        "max",
		" Max ":      "max",
		"ULTRA":      "ultra",
		"plus":       "plus",
		"premium":    "premium",
		"pro":        "pro",
		"team":       "team",
		"enterprise": "enterprise",
		"free":       "free",
		"":           "",
		"custom_x":   "custom_x",
	}
	for in, want := range tests {
		if got := normalizePlanType(in); got != want {
			t.Errorf("normalizePlanType(%q) = %q, want %q", in, got, want)
		}
	}

	id := &identity.Identity{Provider: "claude", PlanType: "max"}
	normalizeIdentityPlan(id)
	if _, plan := formatIdentityDisplay(id); plan != "Max" {
		t.Errorf("display plan = %q, want %q", plan, "Max")
	}
}

// TestGetVaultIdentity_ClaudeEmailFromClaudeJSON covers the status/ls display
// path for PR #85: a vault Claude profile whose .credentials.json carries no
// email still reports the one in its .claude.json snapshot, and a profile
// without that snapshot keeps the "n/a" display.
func TestGetVaultIdentity_ClaudeEmailFromClaudeJSON(t *testing.T) {
	prevVault := vault
	t.Cleanup(func() { vault = prevVault })
	vault = authfile.NewVault(t.TempDir())

	writeProfile := func(name string, withSettings bool) {
		dir := vault.ProfilePath("claude", name)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		creds := `{"claudeAiOauth":{"accessToken":"sk-ant-oat01-opaque","subscriptionType":"max","expiresAt":1788000000000}}`
		if err := os.WriteFile(filepath.Join(dir, ".credentials.json"), []byte(creds), 0600); err != nil {
			t.Fatal(err)
		}
		if withSettings {
			settings := `{"numStartups":3,"oauthAccount":{"accountUuid":"uuid-work","emailAddress":"work@example.com","organizationName":"Work Org"}}`
			if err := os.WriteFile(filepath.Join(dir, ".claude.json"), []byte(settings), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	writeProfile("work", true)
	writeProfile("solo", false)

	id := getVaultIdentity("claude", "work")
	if id == nil {
		t.Fatal("getVaultIdentity(work) = nil")
	}
	if id.Email != "work@example.com" || id.AccountID != "uuid-work" || id.Organization != "Work Org" {
		t.Errorf("identity = %+v, want work@example.com / uuid-work / Work Org", id)
	}
	if email, _ := formatIdentityDisplay(id); email != "work@example.com" {
		t.Errorf("display email = %q, want %q", email, "work@example.com")
	}

	solo := getVaultIdentity("claude", "solo")
	if solo == nil {
		t.Fatal("getVaultIdentity(solo) = nil")
	}
	if solo.Email != "" {
		t.Errorf("solo Email = %q, want empty", solo.Email)
	}
	if email, _ := formatIdentityDisplay(solo); email != "n/a" {
		t.Errorf("solo display email = %q, want %q", email, "n/a")
	}
}
