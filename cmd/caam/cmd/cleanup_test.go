package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/claude"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/codex"
	"github.com/spf13/cobra"
)

// =============================================================================
// cleanup.go Tests
// =============================================================================

func TestCleanupCommand(t *testing.T) {
	if cleanupCmd.Use != "cleanup" {
		t.Errorf("Expected Use 'cleanup', got %q", cleanupCmd.Use)
	}

	if cleanupCmd.Short == "" {
		t.Error("Expected non-empty Short description")
	}

	if cleanupCmd.Long == "" {
		t.Error("Expected non-empty Long description")
	}
}

func TestCleanupCommandFlags(t *testing.T) {
	flags := []struct {
		name     string
		defValue string
	}{
		{"dry-run", "false"},
		{"days", "0"},
		{"quiet", "false"},
	}

	for _, tt := range flags {
		t.Run(tt.name, func(t *testing.T) {
			flag := cleanupCmd.Flags().Lookup(tt.name)
			if flag == nil {
				t.Errorf("Expected flag --%s", tt.name)
				return
			}
			if flag.DefValue != tt.defValue {
				t.Errorf("Expected default %q, got %q", tt.defValue, flag.DefValue)
			}
		})
	}
}

func TestDBStatsCommand(t *testing.T) {
	if dbStatsCmd.Use != "db" {
		t.Errorf("Expected Use 'db', got %q", dbStatsCmd.Use)
	}

	if dbStatsCmd.Short == "" {
		t.Error("Expected non-empty Short description")
	}
}

func TestDBStatsShowCommand(t *testing.T) {
	if dbStatsShowCmd.Use != "stats" {
		t.Errorf("Expected Use 'stats', got %q", dbStatsShowCmd.Use)
	}

	if dbStatsShowCmd.Short == "" {
		t.Error("Expected non-empty Short description")
	}

	if dbStatsShowCmd.Long == "" {
		t.Error("Expected non-empty Long description")
	}
}

func TestFormatBytes(t *testing.T) {
	tests := []struct {
		bytes int64
		want  string
	}{
		{0, "0 B"},
		{512, "512 B"},
		{1023, "1023 B"},
		{1024, "1.0 KB"},
		{1536, "1.5 KB"},
		{1048576, "1.0 MB"},
		{1073741824, "1.0 GB"},
		{1099511627776, "1.0 TB"},
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			got := formatBytes(tt.bytes)
			if got != tt.want {
				t.Errorf("formatBytes(%d) = %q, want %q", tt.bytes, got, tt.want)
			}
		})
	}
}

// =============================================================================
// defaults.go Tests
// =============================================================================

func TestUseCommand(t *testing.T) {
	if useCmd.Use != "use <provider> <profile>" {
		t.Errorf("Expected Use 'use <provider> <profile>', got %q", useCmd.Use)
	}

	if useCmd.Short == "" {
		t.Error("Expected non-empty Short description")
	}

	if useCmd.Long == "" {
		t.Error("Expected non-empty Long description")
	}
}

func TestUseCommandArgs(t *testing.T) {
	// useCmd requires exactly 2 args
	err := useCmd.Args(nil, []string{})
	if err == nil {
		t.Error("Expected error for 0 args")
	}

	err = useCmd.Args(nil, []string{"codex"})
	if err == nil {
		t.Error("Expected error for 1 arg")
	}

	err = useCmd.Args(nil, []string{"codex", "work"})
	if err != nil {
		t.Errorf("Expected no error for 2 args, got %v", err)
	}

	err = useCmd.Args(nil, []string{"codex", "work", "extra"})
	if err == nil {
		t.Error("Expected error for 3 args")
	}
}

func TestWhichCommand(t *testing.T) {
	if whichCmd.Use != "which [provider]" {
		t.Errorf("Expected Use 'which [provider]', got %q", whichCmd.Use)
	}

	if whichCmd.Short == "" {
		t.Error("Expected non-empty Short description")
	}

	if whichCmd.Long == "" {
		t.Error("Expected non-empty Long description")
	}
}

func TestWhichCommandArgs(t *testing.T) {
	// whichCmd allows 0 or 1 args
	err := whichCmd.Args(nil, []string{})
	if err != nil {
		t.Errorf("Expected no error for 0 args, got %v", err)
	}

	err = whichCmd.Args(nil, []string{"codex"})
	if err != nil {
		t.Errorf("Expected no error for 1 arg, got %v", err)
	}

	err = whichCmd.Args(nil, []string{"codex", "extra"})
	if err == nil {
		t.Error("Expected error for 2 args")
	}
}

// =============================================================================
// env.go Tests
// =============================================================================

func TestEnvCmd_Structure(t *testing.T) {
	if envCmd.Use != "env <tool> <profile>" {
		t.Errorf("Expected Use 'env <tool> <profile>', got %q", envCmd.Use)
	}

	if envCmd.Short == "" {
		t.Error("Expected non-empty Short description")
	}

	if envCmd.Long == "" {
		t.Error("Expected non-empty Long description")
	}
}

func TestEnvCmd_Flags(t *testing.T) {
	flags := []struct {
		name     string
		defValue string
	}{
		{"unset", "false"},
		{"export-prefix", "export"},
		{"fish", "false"},
		{"json", "false"},
	}

	for _, tt := range flags {
		t.Run(tt.name, func(t *testing.T) {
			flag := envCmd.Flags().Lookup(tt.name)
			if flag == nil {
				t.Errorf("Expected flag --%s", tt.name)
				return
			}
			if flag.DefValue != tt.defValue {
				t.Errorf("Expected default %q, got %q", tt.defValue, flag.DefValue)
			}
		})
	}
}

func TestEnvCmd_Args(t *testing.T) {
	// envCmd requires exactly 2 args
	err := envCmd.Args(nil, []string{})
	if err == nil {
		t.Error("Expected error for 0 args")
	}

	err = envCmd.Args(nil, []string{"codex"})
	if err == nil {
		t.Error("Expected error for 1 arg")
	}

	err = envCmd.Args(nil, []string{"codex", "work"})
	if err != nil {
		t.Errorf("Expected no error for 2 args, got %v", err)
	}

	err = envCmd.Args(nil, []string{"codex", "work", "extra"})
	if err == nil {
		t.Error("Expected error for 3 args")
	}
}

func TestEnvCmdShellPathsRoundTrip(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell paths contain characters Windows forbids")
	}
	base := filepath.Join(t.TempDir(), "literal $HOME $(printf substituted) `printf substituted` 'quote' \"double\" \\backslash\nnext")
	prof := setupEnvCommandProfile(t, base)
	for _, shell := range []string{"sh", "fish"} {
		t.Run(shell, func(t *testing.T) {
			bin, err := exec.LookPath(shell)
			if err != nil {
				t.Skipf("%s unavailable: %v", shell, err)
			}
			cmd, out := envOutputCommand(t, shell == "fish", false, false)
			if err := envCmd.RunE(cmd, []string{"codex", prof.Name}); err != nil {
				t.Fatal(err)
			}
			script := out.String() + "\nprintf '%s\\000' \"$HOME\" \"$CODEX_HOME\"\n"
			got, err := exec.Command(bin, "-c", script).Output()
			if err != nil {
				t.Fatalf("evaluate exports: %v", err)
			}
			want := prof.HomePath() + "\x00" + prof.CodexHomePath() + "\x00"
			if string(got) != want {
				t.Fatalf("exported paths did not round-trip: got %q, want %q", got, want)
			}
		})
	}
}

func TestEnvCmdJSONIsDataOnlyAndReadOnly(t *testing.T) {
	prof := setupEnvCommandProfile(t, t.TempDir())
	snapshot := func() map[string]string {
		files := make(map[string]string)
		if err := filepath.WalkDir(prof.BasePath, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			files[path] = ""
			if !entry.IsDir() {
				data, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				files[path] = string(data)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return files
	}
	beforeFiles := snapshot()
	before, err := os.ReadFile(prof.MetaPath())
	if err != nil {
		t.Fatal(err)
	}
	beforeInfo, err := os.Stat(prof.MetaPath())
	if err != nil {
		t.Fatal(err)
	}
	wantSet, err := codex.New().Env(context.Background(), prof)
	if err != nil {
		t.Fatal(err)
	}
	wantUnset := []string{"CODEX_ACCESS_TOKEN", "CODEX_API_KEY", "CODEX_SQLITE_HOME", "OPENAI_API_KEY", "OPENAI_BASE_URL", "OPENAI_FEDERATION_RULE_ID", "OPENAI_IDENTITY_TOKEN_FILE", "OPENAI_WORKLOAD_IDENTITY_CONTEXT"}
	if runtime.GOOS == "windows" {
		wantSet["USERPROFILE"] = prof.HomePath()
		wantUnset = []string{"CODEX_ACCESS_TOKEN", "CODEX_API_KEY", "CODEX_SQLITE_HOME", "HOMEDRIVE", "HOMEPATH", "OPENAI_API_KEY", "OPENAI_BASE_URL", "OPENAI_FEDERATION_RULE_ID", "OPENAI_IDENTITY_TOKEN_FILE", "OPENAI_WORKLOAD_IDENTITY_CONTEXT"}
	}
	originalPaths := observeEnvironmentPaths()
	for _, unset := range []bool{false, true, false} {
		cmd, out := envOutputCommand(t, false, true, unset)
		if err := envCmd.RunE(cmd, []string{"codex", prof.Name}); err != nil {
			t.Fatal(err)
		}
		var result struct {
			Set   map[string]string `json:"set"`
			Unset []string          `json:"unset"`
		}
		if err := json.Unmarshal(out.Bytes(), &result); err != nil {
			t.Fatalf("output contains non-JSON text: %s, %v", out, err)
		}
		if unset {
			for key := range wantSet {
				original := originalPaths[key]
				value, assigned := result.Set[key]
				if assigned != original.Present || value != original.Value || slices.Contains(result.Unset, key) == original.Present {
					t.Fatalf("JSON restoration lost original presence or value for %s", key)
				}
			}
			if !slices.Contains(result.Unset, environmentContextKey) {
				t.Fatal("JSON restoration retained the active context")
			}
			if err := os.Unsetenv(environmentContextKey); err != nil {
				t.Fatal(err)
			}
		} else {
			context := result.Set[environmentContextKey]
			delete(result.Set, environmentContextKey)
			if context == "" || !reflect.DeepEqual(result.Set, wantSet) || !reflect.DeepEqual(result.Unset, wantUnset) {
				t.Fatal("unexpected JSON profile exports")
			}
			t.Setenv(environmentContextKey, context)
		}
	}
	after, err := os.ReadFile(prof.MetaPath())
	if err != nil {
		t.Fatal(err)
	}
	afterInfo, err := os.Stat(prof.MetaPath())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) || !beforeInfo.ModTime().Equal(afterInfo.ModTime()) {
		t.Fatal("printing environment rewrote the profile")
	}
	if !reflect.DeepEqual(beforeFiles, snapshot()) {
		t.Fatal("printing environment changed profile contents")
	}
	if _, err := os.Stat(prof.LockPath()); !os.IsNotExist(err) {
		t.Fatalf("printing environment created a profile lock: %v", err)
	}
}

func TestEnvCmdClearsInheritedCredentialOverrides(t *testing.T) {
	for _, tc := range []struct {
		tool string
		keys []string
	}{
		{"codex", []string{"OPENAI_API_KEY", "CODEX_API_KEY", "OPENAI_BASE_URL"}},
		{"claude", []string{"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_USE_BEDROCK"}},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			setupEnvCommandProfile(t, t.TempDir())
			registry.Register(claude.New())
			prof := createEnvironmentTestProfile(t, profileStore, tc.tool, "selected")
			for _, key := range tc.keys {
				t.Setenv(key, "synthetic-parent-credential")
			}
			for _, fish := range []bool{false, true} {
				cmd, out := envOutputCommand(t, fish, false, false)
				if err := envCmd.RunE(cmd, []string{tc.tool, prof.Name}); err != nil {
					t.Fatal(err)
				}
				for _, key := range tc.keys {
					// POSIX operations form one chain so a failed removal cannot
					// be hidden by a later successful profile-path assignment.
					unsetLine := "unset " + key + " &&\n"
					if fish {
						unsetLine = "set -e " + key + "\n"
					}
					if !strings.Contains(out.String(), unsetLine) {
						t.Errorf("missing credential removal for %s in shell plan", key)
					}
				}
				if strings.Contains(out.String(), "synthetic-parent-credential") {
					t.Fatal("shell plan disclosed an inherited credential")
				}
				if !fish && runtime.GOOS != "windows" {
					// Evaluate the real emitted program, including repeated selection.
					// Successful export must remove keys rather than merely blank them.
					check := out.String() + out.String()
					for _, key := range tc.keys {
						check += "test -z \"${" + key + "+present}\" || exit 1\n"
					}
					child := exec.Command("sh", "-e", "-c", check)
					if output, err := child.CombinedOutput(); err != nil {
						t.Fatalf("credential overrides survived shell evaluation: %v, %s", err, output)
					}
				}
			}
			cmd, out := envOutputCommand(t, false, true, false)
			if err := envCmd.RunE(cmd, []string{tc.tool, prof.Name}); err != nil {
				t.Fatal(err)
			}
			var changes provider.EnvironmentChanges
			if err := json.Unmarshal(out.Bytes(), &changes); err != nil {
				t.Fatal(err)
			}
			for _, key := range tc.keys {
				if !slices.Contains(changes.Unset, key) {
					t.Errorf("JSON plan omitted removal of %s", key)
				}
				if os.Getenv(key) != "synthetic-parent-credential" {
					t.Error("printing a plan modified the caller's environment")
				}
			}
		})
	}
}

func TestEnvCmdAPIKeyModeKeepsDocumentedKeyInput(t *testing.T) {
	prof := setupEnvCommandProfile(t, t.TempDir())
	prof.AuthMode = "api-key"
	if err := prof.Save(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPENAI_API_KEY", "synthetic-explicit-key")
	cmd, out := envOutputCommand(t, false, true, false)
	if err := envCmd.RunE(cmd, []string{"codex", prof.Name}); err != nil {
		t.Fatal(err)
	}
	var changes provider.EnvironmentChanges
	if err := json.Unmarshal(out.Bytes(), &changes); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(changes.Unset, "OPENAI_API_KEY") {
		t.Fatal("API-key mode removed its documented ambient key input")
	}
	if _, copied := changes.Set["OPENAI_API_KEY"]; copied || strings.Contains(out.String(), "synthetic-explicit-key") {
		t.Fatal("environment export should not copy or expose the ambient key")
	}
}

func TestEnvCmdErrorOutputByFormat(t *testing.T) {
	setupEnvCommandProfile(t, t.TempDir())
	for _, jsonOutput := range []bool{false, true} {
		cmd, out := envOutputCommand(t, false, jsonOutput, false)
		if err := envCmd.RunE(cmd, []string{"codex", "missing"}); err == nil {
			t.Fatal("missing profile unexpectedly succeeded")
		}
		if jsonOutput && out.Len() != 0 {
			t.Fatalf("JSON failure emitted shell text: %s", out)
		}
		if !jsonOutput && !strings.HasPrefix(out.String(), "false ") {
			t.Fatalf("shell failure did not make eval fail: %s", out)
		}
	}
}

func TestEnvCommandDoesNotMigrateLegacyData(t *testing.T) {
	legacyData, caamHome := t.TempDir(), t.TempDir()
	t.Setenv("XDG_DATA_HOME", legacyData)
	t.Setenv("CAAM_HOME", caamHome)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	legacyPath := filepath.Join(legacyData, "caam", "migration-marker.txt")
	if err := os.MkdirAll(filepath.Dir(legacyPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyPath, []byte("keep in legacy store"), 0600); err != nil {
		t.Fatal(err)
	}
	prof := setupEnvCommandProfile(t, profile.DefaultStorePath())
	oldVault, oldProject, oldHealth, oldConfig, oldRunner := vault, projectStore, healthStore, cfg, runner
	t.Cleanup(func() {
		vault, projectStore, healthStore, cfg, runner = oldVault, oldProject, oldHealth, oldConfig, oldRunner
	})
	for _, jsonOutput := range []bool{false, true} {
		cmd, out := envOutputCommand(t, false, jsonOutput, false)
		cmd.Use = envCmd.Use
		cmd.Args = envCmd.Args
		cmd.RunE = envCmd.RunE
		root := &cobra.Command{Use: "caam", PersistentPreRunE: rootCmd.PersistentPreRunE}
		root.AddCommand(cmd)
		root.SetArgs([]string{"env", "codex", prof.Name})
		if err := root.Execute(); err != nil {
			t.Fatal(err)
		}
		if out.Len() == 0 {
			t.Fatal("command emitted no environment")
		}
		if shouldShowWarnings(cmd) {
			t.Fatal("environment export would inspect active credentials")
		}
		if _, err := os.Stat(filepath.Join(config.DefaultDataPath(), "migration-marker.txt")); !os.IsNotExist(err) {
			t.Fatalf("environment command migrated legacy data: %v", err)
		}
	}
	if got, err := os.ReadFile(legacyPath); err != nil || string(got) != "keep in legacy store" {
		t.Fatalf("legacy source changed: %q, %v", got, err)
	}
}

func TestDiscoveryStartupPreservesUnmigratedData(t *testing.T) {
	setupInitImport(t)
	legacy := filepath.Join(os.Getenv("XDG_DATA_HOME"), "caam", "legacy-marker")
	writeInitCredential(t, legacy, "legacy contents")
	oldVault, oldProject, oldHealth, oldConfig, oldRunner := vault, projectStore, healthStore, cfg, runner
	t.Cleanup(func() {
		vault, projectStore, healthStore, cfg, runner = oldVault, oldProject, oldHealth, oldConfig, oldRunner
	})
	preview := initImportCommand(context.Background())
	if err := preview.ParseFlags([]string{"--dry-run", "--provider", "codex"}); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []*cobra.Command{detectCmd, authDetectCmd, preview} {
		if err := rootCmd.PersistentPreRunE(cmd, nil); err != nil {
			t.Fatal(err)
		}
		if shouldShowWarnings(cmd) {
			t.Fatalf("%s would inspect unrelated active credentials", cmd.CommandPath())
		}
		if _, err := os.Stat(os.Getenv("CAAM_HOME")); !os.IsNotExist(err) {
			t.Fatalf("%s migrated legacy data: %v", cmd.CommandPath(), err)
		}
	}
	if got, err := os.ReadFile(legacy); err != nil || string(got) != "legacy contents" {
		t.Fatalf("legacy contents changed: %q, %v", got, err)
	}
}

func TestEnvCommandPreflightFailureOutput(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("CAAM_HOME", t.TempDir())
	setupEnvCommandProfile(t, profile.DefaultStorePath())
	oldVault, oldProject, oldHealth, oldConfig, oldRunner := vault, projectStore, healthStore, cfg, runner
	t.Cleanup(func() {
		vault, projectStore, healthStore, cfg, runner = oldVault, oldProject, oldHealth, oldConfig, oldRunner
	})
	path := config.ConfigPath()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"claude_settings":{"mode":"invalid"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"arguments": {"env", "codex"},
		"config":    {"env", "codex", "exports"},
	} {
		t.Run(name, func(t *testing.T) {
			for _, jsonOutput := range []bool{false, true} {
				cmd, out := envOutputCommand(t, false, jsonOutput, false)
				cmd.Use, cmd.Args, cmd.RunE = envCmd.Use, envCmd.Args, envCmd.RunE
				root := &cobra.Command{Use: "caam", PersistentPreRunE: rootCmd.PersistentPreRunE}
				root.AddCommand(cmd)
				root.SetOut(out)
				root.SetErr(&bytes.Buffer{})
				root.SetArgs(args)
				if err := root.Execute(); err == nil {
					t.Fatal("preflight unexpectedly succeeded")
				}
				if jsonOutput && out.Len() != 0 {
					t.Fatalf("JSON preflight failure emitted shell text: %s", out)
				}
				if !jsonOutput && !strings.HasPrefix(out.String(), "false ") {
					t.Fatalf("shell preflight failure did not make eval fail: %s", out)
				}
			}
		})
	}
}

func observeEnvironmentPaths() map[string]environmentPathValue {
	paths := make(map[string]environmentPathValue)
	for _, key := range environmentPathKeys {
		value, present := os.LookupEnv(key)
		paths[key] = environmentPathValue{Present: present, Value: value}
	}
	return paths
}

type environmentObservation struct {
	Step       string                          `json:"step"`
	Paths      map[string]environmentPathValue `json:"paths"`
	Context    bool                            `json:"context"`
	OpenAIKey  bool                            `json:"openai_key"`
	OtherKey   bool                            `json:"other_key"`
	SecretCopy bool                            `json:"secret_copy"`
}

// The helper inherits TestMain's isolation marker and executes the real root,
// including PersistentPreRunE. Each call starts with fresh command globals.
func TestEnvRootProcessHelper(t *testing.T) {
	if os.Getenv("CAAM_TEST_ENV_ROOT") != "1" {
		return
	}
	separator := slices.Index(os.Args, "--")
	if separator < 0 || separator+1 == len(os.Args) {
		os.Exit(90)
	}
	args := os.Args[separator+1:]
	if len(args) == 2 && args[0] == "observe" {
		_, active := os.LookupEnv(environmentContextKey)
		_, key := os.LookupEnv("OPENAI_API_KEY")
		_, other := os.LookupEnv("ANTHROPIC_API_KEY")
		secret := os.Getenv("CAAM_TEST_ENV_SECRET")
		observation := environmentObservation{
			Step: args[1], Paths: observeEnvironmentPaths(), Context: active, OpenAIKey: key, OtherKey: other,
			SecretCopy: secret != "" && strings.Contains(os.Getenv(environmentContextKey), secret),
		}
		if err := json.NewEncoder(os.Stdout).Encode(observation); err != nil {
			os.Exit(91)
		}
		os.Exit(0)
	}
	rootCmd.SetArgs(args)
	rootCmd.SetIn(os.Stdin)
	rootCmd.SetOut(os.Stdout)
	rootCmd.SetErr(os.Stderr)
	os.Exit(ExitCode(rootCmd.Execute()))
}

type environmentRootFixture struct {
	Root, Config string
	First, Next  *profile.Profile
	Original     map[string]environmentPathValue
}

func newEnvironmentRootFixture(t *testing.T, layout string) environmentRootFixture {
	t.Helper()
	for _, key := range append(append([]string{}, environmentPathKeys...), environmentContextKey) {
		t.Setenv(key, "")
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
	}
	root := t.TempDir()
	home := filepath.Join(root, "origin")
	if runtime.GOOS != "windows" {
		home = filepath.Join(root, "origin 'literal' $HOME\nline")
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CACHE_HOME", "")
	t.Setenv("CODEX_HOME", filepath.Join(root, "original-codex"))
	t.Setenv("CODEX_SQLITE_HOME", "relative host database")
	t.Setenv("OPENCODE_DB", filepath.Join(root, "host db"))
	t.Setenv("OPENCODE_CONFIG_DIR", "relative host config")
	t.Setenv("OPENCODE_CONFIG", "")
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "host services"))
	t.Setenv("CURSOR_CONFIG_DIR", "")
	firstTool, nextTool := "codex", "opencode"
	switch layout {
	case "xdg":
		t.Setenv("XDG_DATA_HOME", filepath.Join(root, "data"))
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "configuration"))
		firstTool, nextTool = "opencode", "codex"
	case "caam":
		t.Setenv("CAAM_HOME", filepath.Join(root, "manager"))
		t.Setenv("XDG_CONFIG_HOME", "")
	}
	t.Setenv("CAAM_TEST_ENV_ROOT", "1")
	t.Setenv("CAAM_TEST_ENV_SECRET", "SYNTHETIC-AMBIENT-SECRET-NEVER-COPY")
	t.Setenv("OPENCODE_CONFIG_CONTENT", os.Getenv("CAAM_TEST_ENV_SECRET"))
	t.Setenv("OPENCODE_PASSWORD", os.Getenv("CAAM_TEST_ENV_SECRET"))
	t.Setenv("OPENAI_API_KEY", os.Getenv("CAAM_TEST_ENV_SECRET"))
	t.Setenv("ANTHROPIC_API_KEY", os.Getenv("CAAM_TEST_ENV_SECRET"))
	store := profile.NewStore(profile.DefaultStorePath())
	first := createEnvironmentTestProfile(t, store, firstTool, "work")
	next := createEnvironmentTestProfile(t, store, nextTool, "other")
	configuration := config.ConfigPath()
	writeNativeTestCredential(t, configuration, `{}`)
	for _, prof := range []*profile.Profile{first, next} {
		// Reading manager config through a redirected HOME/XDG path must
		// fail, making this a regression for the original config anchor too.
		writeNativeTestCredential(t, filepath.Join(prof.HomePath(), ".config", "caam", "config.json"), `{"claude_settings":{"mode":"invalid"}}`)
	}
	if err := os.Mkdir(filepath.Join(root, "elsewhere"), 0700); err != nil {
		t.Fatal(err)
	}
	return environmentRootFixture{Root: root, Config: configuration, First: first, Next: next, Original: observeEnvironmentPaths()}
}

func runEnvironmentRoot(env []string, args ...string) (string, string, error) {
	child := exec.Command(os.Args[0], append([]string{"-test.run=^TestEnvRootProcessHelper$", "--"}, args...)...)
	child.Env = env
	var out, diagnostics bytes.Buffer
	child.Stdout, child.Stderr = &out, &diagnostics
	err := child.Run()
	return out.String(), diagnostics.String(), err
}

type environmentFileState struct {
	Info os.FileInfo
	Data string
}

func environmentFiles(t *testing.T, root string) map[string]environmentFileState {
	t.Helper()
	files := make(map[string]environmentFileState)
	if err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		state := environmentFileState{Info: info}
		if !entry.IsDir() {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			state.Data = string(data)
		}
		files[path] = state
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return files
}

func assertEnvironmentFilesUnchanged(t *testing.T, root string, before map[string]environmentFileState) {
	t.Helper()
	after := environmentFiles(t, root)
	if len(before) != len(after) {
		t.Fatal("environment inspection changed the fixture's file inventory")
	}
	for path, old := range before {
		current, ok := after[path]
		if !ok || current.Data != old.Data || !os.SameFile(old.Info, current.Info) ||
			current.Info.Mode() != old.Info.Mode() || !current.Info.ModTime().Equal(old.Info.ModTime()) {
			t.Fatalf("environment inspection changed %s", path)
		}
	}
}

func TestEnvFreshRootShellRoundTrip(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("evaluates POSIX and Fish shell exports")
	}
	for _, shell := range []string{"sh", "fish"} {
		for _, layout := range []string{"default", "xdg", "caam"} {
			t.Run(shell+"/"+layout, func(t *testing.T) {
				bin, err := exec.LookPath(shell)
				if err != nil {
					t.Skipf("%s unavailable: %v", shell, err)
				}
				fixture := newEnvironmentRootFixture(t, layout)
				command := filepath.Join(fixture.Root, "caam-test-command")
				if err := os.WriteFile(command, []byte("#!/bin/sh\nexec "+shellQuote(os.Args[0])+" -test.run=^TestEnvRootProcessHelper$ -- \"$@\"\n"), 0700); err != nil {
					t.Fatal(err)
				}
				t.Setenv("CAAM_TEST_BIN", command)
				t.Setenv("CAAM_TEST_FIRST", fixture.First.Provider)
				t.Setenv("CAAM_TEST_NEXT", fixture.Next.Provider)
				t.Setenv("CAAM_TEST_DIRECTORY", filepath.Join(fixture.Root, "elsewhere"))
				before := environmentFiles(t, fixture.Root)
				script := `set -e
first=$("$CAAM_TEST_BIN" env "$CAAM_TEST_FIRST" work)
eval "$first"
"$CAAM_TEST_BIN" observe first
again=$("$CAAM_TEST_BIN" env "$CAAM_TEST_FIRST" work)
eval "$again"
cd "$CAAM_TEST_DIRECTORY"
next=$("$CAAM_TEST_BIN" env "$CAAM_TEST_NEXT" other)
eval "$next"
"$CAAM_TEST_BIN" observe next
if wrong=$("$CAAM_TEST_BIN" env "$CAAM_TEST_FIRST" work --unset 2>/dev/null); then exit 41; fi
if eval "$wrong"; then exit 42; fi
leave=$("$CAAM_TEST_BIN" env "$CAAM_TEST_NEXT" other --unset)
eval "$leave"
"$CAAM_TEST_BIN" observe restored
`
				if shell == "fish" {
					script = `set first ("$CAAM_TEST_BIN" env "$CAAM_TEST_FIRST" work --fish | string collect); or exit 31
eval "$first"; or exit 32
"$CAAM_TEST_BIN" observe first
set again ("$CAAM_TEST_BIN" env "$CAAM_TEST_FIRST" work --fish | string collect); or exit 33
eval "$again"; or exit 34
cd "$CAAM_TEST_DIRECTORY"; or exit 35
set next ("$CAAM_TEST_BIN" env "$CAAM_TEST_NEXT" other --fish | string collect); or exit 36
eval "$next"; or exit 37
"$CAAM_TEST_BIN" observe next
set wrong ("$CAAM_TEST_BIN" env "$CAAM_TEST_FIRST" work --unset --fish 2>/dev/null | string collect)
if eval "$wrong"; exit 42; end
set leave ("$CAAM_TEST_BIN" env "$CAAM_TEST_NEXT" other --unset --fish | string collect); or exit 38
eval "$leave"; or exit 39
"$CAAM_TEST_BIN" observe restored
`
				}
				args := []string{"-c", script}
				if shell == "fish" {
					args = append([]string{"--no-config"}, args...)
				}
				child := exec.Command(bin, args...)
				child.Dir = fixture.Root
				var out, diagnostics bytes.Buffer
				child.Stdout, child.Stderr = &out, &diagnostics
				if err := child.Run(); err != nil {
					t.Fatalf("fresh-root shell round trip failed: %v; %s", err, &diagnostics)
				}
				decoder := json.NewDecoder(&out)
				for i, step := range []string{"first", "next", "restored"} {
					var observation environmentObservation
					if err := decoder.Decode(&observation); err != nil || observation.Step != step || observation.SecretCopy {
						t.Fatalf("invalid or secret-bearing shell observation for %s: %v", step, err)
					}
					if i < 2 {
						prof := []*profile.Profile{fixture.First, fixture.Next}[i]
						if !observation.Context || observation.Paths["HOME"].Value != prof.HomePath() {
							t.Fatalf("%s did not activate its selected profile", step)
						}
						sqlite := observation.Paths["CODEX_SQLITE_HOME"]
						if prof.Provider == "codex" && sqlite.Present || prof.Provider != "codex" && sqlite != fixture.Original["CODEX_SQLITE_HOME"] {
							t.Fatalf("%s selected the wrong SQLite home for %s: %+v", step, prof.Provider, sqlite)
						}
						for _, key := range openCodePathKeys {
							want := fixture.Original[key]
							if prof.Provider == "opencode" {
								want = environmentPathValue{}
							}
							if observation.Paths[key] != want {
								t.Fatalf("%s used the wrong %s override for %s", step, key, prof.Provider)
							}
						}
						state := fixture.Original["XDG_STATE_HOME"].Value
						if prof.Provider == "opencode" {
							state = filepath.Join(prof.HomePath(), ".local", "state")
						}
						if observation.Paths["XDG_STATE_HOME"].Value != state {
							t.Fatalf("%s selected the wrong service directory for %s", step, prof.Provider)
						}
					} else if observation.Context || !reflect.DeepEqual(observation.Paths, fixture.Original) || observation.OpenAIKey || !observation.OtherKey {
						t.Fatal("cleanup lost original path presence/values or mishandled credentials")
					}
					if i == 1 && fixture.First.Provider == "codex" && observation.Paths["CODEX_HOME"] != fixture.Original["CODEX_HOME"] {
						t.Fatal("changing provider retained the preceding profile's path")
					}
				}
				if err := decoder.Decode(new(any)); err != io.EOF {
					t.Fatal("shell output contained extra command output")
				}
				assertEnvironmentFilesUnchanged(t, fixture.Root, before)
			})
		}
	}
}

func TestEnvTrackedCleanupSurvivesUnavailableProfile(t *testing.T) {
	for _, damage := range []string{"removed", "credential", "configuration"} {
		t.Run(damage, func(t *testing.T) {
			fixture := newEnvironmentRootFixture(t, "default")
			fixture.First.AuthMode = "api-key"
			if err := fixture.First.Save(); err != nil {
				t.Fatal(err)
			}
			const savedKey = "SYNTHETIC-SAVED-KEY-NOT-CONTEXT"
			auth := filepath.Join(fixture.First.CodexHomePath(), "auth.json")
			writeNativeTestCredential(t, auth, `{"auth_mode":"apikey","OPENAI_API_KEY":"`+savedKey+`"}`)
			out, diagnostics, err := runEnvironmentRoot(nil, "env", "codex", "work", "--json")
			if err != nil || diagnostics != "" {
				t.Fatalf("fresh export failed: %v; %s", err, diagnostics)
			}
			var selected provider.EnvironmentChanges
			if err := json.Unmarshal([]byte(out), &selected); err != nil {
				t.Fatal(err)
			}
			if selected.Set["OPENAI_API_KEY"] != savedKey || strings.Contains(selected.Set[environmentContextKey], savedKey) ||
				strings.Contains(selected.Set[environmentContextKey], os.Getenv("CAAM_TEST_ENV_SECRET")) {
				t.Fatal("selected key was lost or a credential entered recovery context")
			}
			active := provider.MergeEnvironment(os.Environ(), selected, nil)
			switch damage {
			case "removed":
				// Moving the complete directory makes the registration unavailable
				// without deleting any fixture or depending on Unix permissions.
				if err := os.Rename(fixture.First.BasePath, fixture.First.BasePath+".retained"); err != nil {
					t.Fatal(err)
				}
			case "credential":
				writeNativeTestCredential(t, auth, "{")
			case "configuration":
				writeNativeTestCredential(t, fixture.Config, "{")
			}
			before := environmentFiles(t, fixture.Root)
			out, diagnostics, err = runEnvironmentRoot(active, "env", "codex", "work", "--unset", "--json")
			if err != nil || diagnostics != "" {
				t.Fatalf("tracked cleanup consulted damaged state: %v; %s", err, diagnostics)
			}
			if strings.Contains(out, savedKey) || strings.Contains(out, os.Getenv("CAAM_TEST_ENV_SECRET")) {
				t.Fatal("cleanup disclosed a saved or ambient credential")
			}
			var restore provider.EnvironmentChanges
			if err := json.Unmarshal([]byte(out), &restore); err != nil {
				t.Fatal(err)
			}
			restored := provider.MergeEnvironment(active, restore, nil)
			out, diagnostics, err = runEnvironmentRoot(restored, "observe", "restored")
			var observation environmentObservation
			if err != nil || diagnostics != "" || json.Unmarshal([]byte(out), &observation) != nil || observation.Context ||
				observation.OpenAIKey || !observation.OtherKey || !reflect.DeepEqual(observation.Paths, fixture.Original) {
				t.Fatal("JSON cleanup did not restore the original paths and clear selected credentials")
			}
			assertEnvironmentFilesUnchanged(t, fixture.Root, before)
		})
	}
}

func TestEnvContextFailuresAreSecretFree(t *testing.T) {
	fixture := newEnvironmentRootFixture(t, "default")
	out, diagnostics, err := runEnvironmentRoot(nil, "env", "codex", "work", "--json")
	if err != nil || diagnostics != "" {
		t.Fatalf("fresh export failed: %v; %s", err, diagnostics)
	}
	var selected provider.EnvironmentChanges
	if err := json.Unmarshal([]byte(out), &selected); err != nil {
		t.Fatal(err)
	}
	active := provider.MergeEnvironment(os.Environ(), selected, nil)
	var badKeys environmentContext
	if err := json.Unmarshal([]byte(selected.Set[environmentContextKey]), &badKeys); err != nil {
		t.Fatal(err)
	}
	badKeys.Keys = append(badKeys.Keys, "PATH")
	encoded, err := json.Marshal(badKeys)
	if err != nil {
		t.Fatal(err)
	}
	const secret = "SYNTHETIC-PRIVATE-CONTEXT-INPUT"
	before := environmentFiles(t, fixture.Root)
	for _, tc := range []struct {
		name, raw, profile string
		missing            bool
	}{
		{name: "missing", profile: "work", missing: true},
		{name: "wrong-profile", raw: selected.Set[environmentContextKey], profile: "other"},
		{name: "empty", raw: "", profile: "work"},
		{name: "malformed", raw: `{"` + secret, profile: "work"},
		{name: "oversized", raw: strings.Repeat(secret, maxEnvironmentContextBytes/len(secret)+1), profile: "work"},
		{name: "unknown-field", raw: `{"` + secret + `":"private","version":1}`, profile: "work"},
		{name: "unsafe-variable", raw: string(encoded), profile: "work"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			context := provider.EnvironmentChanges{Set: map[string]string{environmentContextKey: tc.raw}}
			if tc.missing {
				context = provider.EnvironmentChanges{Unset: []string{environmentContextKey}}
			}
			env := provider.MergeEnvironment(active, context, nil)
			for _, asJSON := range []bool{false, true} {
				args := []string{"env", "codex", tc.profile, "--unset"}
				if asJSON {
					args = append(args, "--json")
				}
				out, diagnostics, err := runEnvironmentRoot(env, args...)
				if err == nil || strings.Contains(out+diagnostics, secret) || strings.Contains(out+diagnostics, os.Getenv("CAAM_TEST_ENV_SECRET")) {
					t.Fatal("invalid context succeeded or disclosed its untrusted contents")
				}
				if asJSON && out != "" || !asJSON && !strings.HasPrefix(out, "false ") {
					t.Fatal("invalid context emitted partial environment changes or broke failure format")
				}
			}
			if !tc.missing && tc.name != "wrong-profile" {
				out, diagnostics, err := runEnvironmentRoot(env, "env", "codex", "work", "--json")
				if err == nil || out != "" || strings.Contains(diagnostics, secret) {
					t.Fatal("root startup accepted or disclosed an invalid original context")
				}
			}
			assertEnvironmentFilesUnchanged(t, fixture.Root, before)
		})
	}
}

func TestEnvAgyRestoresOriginalStorageSelection(t *testing.T) {
	for _, original := range []string{"absent", "", "0", "YES"} {
		t.Run("original="+original, func(t *testing.T) {
			fixture := newEnvironmentRootFixture(t, "default")
			createEnvironmentTestProfile(t, profile.NewStore(profile.DefaultStorePath()), "agy", "work")
			before := environmentFiles(t, fixture.Root)
			t.Setenv(provider.AgyFileStorageEnv, original)
			if original == "absent" {
				if err := os.Unsetenv(provider.AgyFileStorageEnv); err != nil {
					t.Fatal(err)
				}
			}
			env := os.Environ()
			for _, args := range [][]string{
				{"env", "codex", "work", "--json"}, {"env", "agy", "work", "--json"},
				{"env", "agy", "work", "--json"}, {"env", "opencode", "other", "--json"},
				{"env", "agy", "work", "--json"}, {"env", "agy", "work", "--unset", "--json"},
			} {
				out, diagnostic, err := runEnvironmentRoot(env, args...)
				if err != nil || diagnostic != "" {
					t.Fatalf("%v: %v, %s", args, err, diagnostic)
				}
				var changes provider.EnvironmentChanges
				if err := json.Unmarshal([]byte(out), &changes); err != nil {
					t.Fatal(err)
				}
				env = provider.MergeEnvironment(env, changes, nil)
				want := original
				if args[1] == "agy" && !slices.Contains(args, "--unset") {
					want = "1"
				}
				found := false
				for _, entry := range env {
					if value, ok := strings.CutPrefix(entry, provider.AgyFileStorageEnv+"="); ok {
						found = true
						if want == "absent" || value != want {
							t.Fatalf("%v left storage flag %q, want %q", args, value, want)
						}
					}
				}
				if !found && want != "absent" {
					t.Fatalf("%v lost original storage selection %q", args, want)
				}
			}
			assertEnvironmentFilesUnchanged(t, fixture.Root, before)
		})
	}
}

func TestEnvAgyRejectsUnrecognizedSelectorWithoutExposingIt(t *testing.T) {
	newEnvironmentRootFixture(t, "default")
	createEnvironmentTestProfile(t, profile.NewStore(profile.DefaultStorePath()), "agy", "work")
	const value = "synthetic-non-flag-value"
	t.Setenv(provider.AgyFileStorageEnv, value)
	out, diagnostic, err := runEnvironmentRoot(os.Environ(), "env", "agy", "work", "--json")
	if err == nil || out != "" || !strings.Contains(diagnostic, provider.AgyFileStorageEnv) || strings.Contains(diagnostic, value) {
		t.Fatal("non-boolean Antigravity storage flag was exported or exposed")
	}
}

func TestEnvLegacyContextPreservesSQLiteHome(t *testing.T) {
	fixture := newEnvironmentRootFixture(t, "default")
	scope := environmentContext{
		Version: 1, Tool: "codex", Profile: "work", Store: profile.DefaultStorePath(), Directory: fixture.Root,
		Paths: observeEnvironmentPaths(), Keys: []string{"CODEX_HOME", "HOME"},
	}
	delete(scope.Paths, "CODEX_SQLITE_HOME")
	for _, key := range slices.Concat(openCodePathKeys, geminiPolicyPathKeys) {
		delete(scope.Paths, key)
	}
	raw, err := json.Marshal(scope)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(environmentContextKey, string(raw))
	t.Setenv("HOME", fixture.First.HomePath())
	t.Setenv("CODEX_HOME", fixture.First.CodexHomePath())
	env := os.Environ()
	for _, args := range [][]string{{"env", "codex", "work", "--json"}, {"env", "codex", "work", "--unset", "--json"}} {
		out, diagnostics, err := runEnvironmentRoot(env, args...)
		if err != nil || diagnostics != "" {
			t.Fatalf("%v with an active legacy shell: %v, %s", args, err, diagnostics)
		}
		var changes provider.EnvironmentChanges
		if err := json.Unmarshal([]byte(out), &changes); err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(args, "--unset") && !slices.Contains(changes.Unset, "CODEX_SQLITE_HOME") {
			t.Fatal("selecting Codex in a legacy shell retained the host SQLite home")
		}
		env = provider.MergeEnvironment(env, changes, nil)
	}
	if !slices.Contains(env, "CODEX_SQLITE_HOME="+fixture.Original["CODEX_SQLITE_HOME"].Value) {
		t.Fatal("leaving the profile lost the original SQLite home")
	}
}

func TestEnvV2ContextPreservesOpenCodeOverrides(t *testing.T) {
	fixture := newEnvironmentRootFixture(t, "default")
	scope := environmentContext{
		Version: 2, Tool: "codex", Profile: "work", Store: profile.DefaultStorePath(), Directory: fixture.Root,
		Paths: observeEnvironmentPaths(), Keys: []string{"CODEX_HOME", "HOME", "CODEX_SQLITE_HOME"},
	}
	for _, key := range slices.Concat(openCodePathKeys, geminiPolicyPathKeys) {
		delete(scope.Paths, key)
	}
	raw, err := json.Marshal(scope)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(environmentContextKey, string(raw))
	env := os.Environ()
	for _, args := range [][]string{{"env", "opencode", "other", "--json"}, {"env", "opencode", "other", "--unset", "--json"}} {
		out, diagnostics, err := runEnvironmentRoot(env, args...)
		if err != nil || diagnostics != "" || strings.Contains(out, os.Getenv("CAAM_TEST_ENV_SECRET")) {
			t.Fatalf("%v failed or exposed a secret: %v", args, err)
		}
		var changes provider.EnvironmentChanges
		if err := json.Unmarshal([]byte(out), &changes); err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(args, "--unset") {
			for _, key := range []string{"OPENCODE_DB", "OPENCODE_CONFIG", "OPENCODE_CONFIG_DIR", "OPENCODE_TEST_HOME", "OPENCODE_PASSWORD", "OPENCODE_CONFIG_CONTENT"} {
				if !slices.Contains(changes.Unset, key) {
					t.Fatalf("legacy selection retained %s", key)
				}
			}
		}
		env = provider.MergeEnvironment(env, changes, nil)
	}
	for _, key := range openCodePathKeys {
		want := fixture.Original[key]
		if slices.Contains(env, key+"="+want.Value) != want.Present {
			t.Fatalf("leaving the profile lost the original %s", key)
		}
	}
}

func TestEnvV3ContextRestoresGeminiPolicyPaths(t *testing.T) {
	fixture := newEnvironmentRootFixture(t, "default")
	prof, err := profile.NewStore(profile.DefaultStorePath()).Create("gemini", "saved", "api-key")
	if err != nil {
		t.Fatal(err)
	}
	writeNativeTestCredential(t, filepath.Join(prof.HomePath(), ".gemini", ".env"), "GEMINI_API_KEY=SYNTHETIC-GEMINI-KEY\n")
	t.Setenv("GEMINI_CLI_SYSTEM_SETTINGS_PATH", "policy/settings.json")
	t.Setenv("GEMINI_CLI_SYSTEM_DEFAULTS_PATH", "")
	scope := environmentContext{
		Version: 3, Tool: "codex", Profile: "work", Store: profile.DefaultStorePath(), Directory: fixture.Root,
		Paths: observeEnvironmentPaths(), Keys: []string{"CODEX_HOME", "HOME", "CODEX_SQLITE_HOME"},
	}
	for _, key := range geminiPolicyPathKeys {
		delete(scope.Paths, key)
	}
	raw, err := json.Marshal(scope)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(environmentContextKey, string(raw))
	env := os.Environ()
	for _, args := range [][]string{{"env", "gemini", "saved", "--json"}, {"env", "gemini", "saved", "--unset", "--json"}} {
		out, diagnostics, err := runEnvironmentRoot(env, args...)
		if err != nil || diagnostics != "" {
			t.Fatalf("%v failed: %v, %s", args, err, diagnostics)
		}
		var changes provider.EnvironmentChanges
		if err := json.Unmarshal([]byte(out), &changes); err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(args, "--unset") {
			if changes.Set["GEMINI_CLI_SYSTEM_SETTINGS_PATH"] != filepath.Join(fixture.Root, "policy", "settings.json") ||
				changes.Set["GEMINI_CLI_SYSTEM_DEFAULTS_PATH"] != filepath.Join(fixture.Root, "policy", "system-defaults.json") ||
				changes.Set["GEMINI_API_KEY"] != "SYNTHETIC-GEMINI-KEY" || strings.Contains(changes.Set[environmentContextKey], "SYNTHETIC") {
				t.Fatal("Gemini export lost its policy paths or key, or exposed credentials in shell recovery")
			}
		}
		env = provider.MergeEnvironment(env, changes, nil)
	}
	if !slices.Contains(env, "GEMINI_CLI_SYSTEM_SETTINGS_PATH=policy/settings.json") ||
		!slices.Contains(env, "GEMINI_CLI_SYSTEM_DEFAULTS_PATH=") || slices.Contains(env, "GEMINI_API_KEY=SYNTHETIC-GEMINI-KEY") {
		t.Fatal("leaving Gemini lost relative or empty policy overrides, or retained the selected key")
	}
}

func TestEnvPartialProviderChangeRetainsRecovery(t *testing.T) {
	bash := profileShellTestBash(t)
	fixture := newEnvironmentRootFixture(t, "default")
	command := filepath.Join(fixture.Root, "caam-test-command")
	if err := os.WriteFile(command, []byte("#!/bin/sh\nexec "+shellQuote(os.Args[0])+" -test.run=^TestEnvRootProcessHelper$ -- \"$@\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CAAM_TEST_BIN", command)
	before := environmentFiles(t, fixture.Root)
	child := exec.Command(bash, "--noprofile", "--norc", "-c", `
first=$("$CAAM_TEST_BIN" env codex work) || exit 11
eval "$first" || exit 12
readonly CODEX_HOME
next=$("$CAAM_TEST_BIN" env opencode other) || exit 13
if eval "$next" 2>/dev/null; then exit 14; fi
leave=$("$CAAM_TEST_BIN" env opencode other --unset) || exit 15
if eval "$leave" 2>/dev/null; then exit 16; fi
test -n "${CAAM_ENV_CONTEXT-}" || exit 17
"$CAAM_TEST_BIN" observe blocked
`)
	var out, diagnostics bytes.Buffer
	child.Stdout, child.Stderr = &out, &diagnostics
	if err := child.Run(); err != nil {
		t.Fatalf("failed selection lost its recovery plan: %v; %s", err, &diagnostics)
	}
	var observation environmentObservation
	if err := json.Unmarshal(out.Bytes(), &observation); err != nil || !observation.Context || observation.SecretCopy {
		t.Fatal("failed cleanup discarded or exposed recovery context")
	}
	assertEnvironmentFilesUnchanged(t, fixture.Root, before)
}

func setupEnvCommandProfile(t *testing.T, base string) *profile.Profile {
	t.Helper()
	oldStore, oldRegistry := profileStore, registry
	t.Cleanup(func() { profileStore, registry = oldStore, oldRegistry })
	profileStore = profile.NewStore(base)
	registry = provider.NewRegistry()
	registry.Register(codex.New())
	return createEnvironmentTestProfile(t, profileStore, "codex", "exports")
}

func createEnvironmentTestProfile(t *testing.T, store *profile.Store, tool, name string) *profile.Profile {
	t.Helper()
	prof, err := store.Create(tool, name, "oauth")
	if err != nil {
		t.Fatal(err)
	}
	if tool == "codex" {
		if err := codex.New().PrepareRun(t.Context(), prof); err != nil {
			t.Fatal(err)
		}
	}
	return prof
}

func envOutputCommand(t *testing.T, fish, jsonOutput, unset bool) (*cobra.Command, *bytes.Buffer) {
	t.Helper()
	cmd := &cobra.Command{}
	cmd.SetContext(context.Background())
	cmd.Flags().Bool("fish", fish, "")
	cmd.Flags().Bool("json", jsonOutput, "")
	cmd.Flags().Bool("unset", unset, "")
	cmd.Flags().String("export-prefix", "export", "")
	out := &bytes.Buffer{}
	cmd.SetOut(out)
	return cmd, out
}
