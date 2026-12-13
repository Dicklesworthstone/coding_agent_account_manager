// Package cmd implements the CLI commands for caam.
package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/keychain"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/agy"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/claude"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/codex"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/testutil"
	"github.com/spf13/cobra"
)

func TestClaudeImportedKeysSelectTheirNativeAuthMode(t *testing.T) {
	for _, tc := range []struct {
		name     string
		filename string
		data     string
	}{
		{"auth key", "auth.json", `{"apiKey":"synthetic-selected-key"}`},
		{"auth key alias", "auth.json", `{"api_key":"synthetic-selected-key"}`},
		{"legacy key", ".claude.json", `{"apiKey":"synthetic-selected-key"}`},
		{"legacy key alias", ".claude.json", `{"api_key":"synthetic-selected-key"}`},
		{"legacy primary key", ".claude.json", `{"primaryApiKey":"synthetic-selected-key"}`},
		{"settings key", "settings.json", `{"apiKey":"synthetic-selected-key"}`},
		{"settings key alias", "settings.json", `{"api_key":"synthetic-selected-key"}`},
		{"settings environment", "settings.json", `{"env":{"ANTHROPIC_API_KEY":"synthetic-selected-key"}}`},
	} {
		for _, detected := range []bool{false, true} {
			flow := "explicit"
			if detected {
				flow = "detected"
			}
			t.Run(tc.name+"/"+flow, func(t *testing.T) {
				setupInitImport(t)
				t.Setenv("USERPROFILE", os.Getenv("HOME"))
				t.Setenv("CLAUDE_CONFIG_DIR", "")
				t.Setenv("CAAM_KEYCHAIN", "0")
				t.Setenv("ANTHROPIC_API_KEY", "synthetic-ambient-key")
				t.Setenv("ANTHROPIC_AUTH_TOKEN", "synthetic-ambient-token")
				t.Setenv("ANTHROPIC_BASE_URL", "https://synthetic.invalid")
				t.Setenv("ANTHROPIC_CUSTOM_HEADERS", "X-Api-Key: synthetic-ambient-header")
				t.Setenv(environmentContextKey, "")
				if err := os.Unsetenv(environmentContextKey); err != nil {
					t.Fatal(err)
				}
				p := claude.New()
				registry.Register(p)
				var source string
				for _, file := range p.AuthFiles() {
					if filepath.Base(file.Path) == tc.filename {
						source = file.Path
						break
					}
				}
				if source == "" {
					t.Fatal("fixture has no native source")
				}
				writeInitCredential(t, source, tc.data)
				requests := 0
				originalTransport := http.DefaultTransport
				t.Cleanup(func() { http.DefaultTransport = originalTransport })
				http.DefaultTransport = quotaTestTransport(func(req *http.Request) (*http.Response, error) {
					requests++
					if req.Method != http.MethodGet || req.URL.Host != "api.anthropic.com" || req.URL.Path != "/v1/models" ||
						req.Header.Get("X-Api-Key") != "synthetic-selected-key" || req.Header.Get("Authorization") != "" {
						t.Error("verification did not use the imported key at the read-only API-key endpoint")
					}
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"data":[{"id":"synthetic-model","type":"model"}],"has_more":false}`))}, nil
				})
				cmd := &cobra.Command{}
				cmd.SetContext(context.Background())
				cmd.Flags().String("name", "imported", "")
				explicitSource := source
				if detected {
					explicitSource = ""
				}
				cmd.Flags().String("source", explicitSource, "")
				cmd.Flags().Bool("json", true, "")
				var output bytes.Buffer
				cmd.SetOut(&output)
				if err := runAuthImport(cmd, []string{"claude"}); err != nil {
					t.Fatalf("import selected key: %v", err)
				}
				if requests != 0 || strings.Contains(output.String(), "synthetic-selected-key") {
					t.Fatal("import contacted a provider or exposed its credential")
				}
				prof, err := profileStore.Load("claude", "imported")
				if err != nil {
					t.Fatal(err)
				}
				if prof.AuthMode != string(provider.AuthModeAPIKey) {
					t.Errorf("import registered %s, want api-key", prof.AuthMode)
				}
				if err := p.PrepareRun(context.Background(), prof); err != nil {
					t.Fatalf("prepare imported key for execution: %v", err)
				}
				exportCmd, envOutput := envOutputCommand(t, false, true, false)
				if err := envCmd.RunE(exportCmd, []string{"claude", prof.Name}); err != nil {
					t.Fatalf("export imported account: %v", err)
				}
				var changes provider.EnvironmentChanges
				if err := json.Unmarshal(envOutput.Bytes(), &changes); err != nil {
					t.Fatal(err)
				}
				if changes.Set["ANTHROPIC_API_KEY"] != "synthetic-selected-key" ||
					strings.Contains(changes.Set[environmentContextKey], "synthetic-") {
					t.Fatal("saved key was lost or credentials entered recovery context")
				}
				for _, key := range []string{"ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "ANTHROPIC_CUSTOM_HEADERS"} {
					if !slices.Contains(changes.Unset, key) {
						t.Fatalf("saved account retained inherited %s", key)
					}
				}
				if tc.name == "auth key" && !detected && runtime.GOOS != "windows" {
					launch, _, diagnostics := profileShellTestCommand(context.Background(), "claude", prof.Name,
						"--shell", profileShellTestBash(t), "--no-rc", "--", "-c", `
test "$ANTHROPIC_API_KEY" = synthetic-selected-key || exit 11
test -z "${ANTHROPIC_AUTH_TOKEN+present}${ANTHROPIC_BASE_URL+present}${ANTHROPIC_CUSTOM_HEADERS+present}" || exit 12
`)
					if err := launch.Execute(); err != nil {
						t.Fatalf("launch imported account: %v; %s", err, diagnostics)
					}
				}
				result, err := p.VerifyCredential(context.Background(), prof)
				if err != nil || result == nil || result.Outcome != provider.VerificationAccepted || result.AuthMode != provider.AuthModeAPIKey || requests != 1 {
					t.Fatalf("imported key could not be actively verified: %+v, %v, requests=%d", result, err, requests)
				}
				if data, err := os.ReadFile(source); err != nil || string(data) != tc.data {
					t.Fatal("import or verification changed the original native login")
				}
				t.Setenv(environmentContextKey, changes.Set[environmentContextKey])
				reset, resetOutput := envOutputCommand(t, false, true, true)
				if err := envCmd.RunE(reset, []string{"claude", prof.Name}); err != nil {
					t.Fatalf("clear imported account: %v", err)
				}
				var restored provider.EnvironmentChanges
				if err := json.Unmarshal(resetOutput.Bytes(), &restored); err != nil ||
					!slices.Contains(restored.Unset, "ANTHROPIC_API_KEY") || strings.Contains(resetOutput.String(), "synthetic-") {
					t.Fatal("cleanup retained a selected key or serialized an earlier credential")
				}
			})
		}
	}
}

func TestCodexImportedKeysKeepSelectedAccountRoutes(t *testing.T) {
	for _, detected := range []bool{false, true} {
		flow := "explicit"
		if detected {
			flow = "detected"
		}
		t.Run(flow, func(t *testing.T) {
			setupInitImport(t)
			t.Setenv("USERPROFILE", os.Getenv("HOME"))
			t.Setenv("OPENAI_API_KEY", "synthetic-ambient-key")
			t.Setenv("CODEX_API_KEY", "synthetic-ambient-codex-key")
			t.Setenv("OPENAI_BASE_URL", "https://synthetic-ambient.invalid")
			t.Setenv("ANTHROPIC_API_KEY", "synthetic-other-provider-key")
			t.Setenv(environmentContextKey, "")
			if err := os.Unsetenv(environmentContextKey); err != nil {
				t.Fatal(err)
			}
			source := filepath.Join(codex.ResolveHome(), "auth.json")
			const credential = `{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-selected-codex-key","tokens":null}`
			writeInitCredential(t, source, credential)
			before, err := os.Stat(source)
			if err != nil {
				t.Fatal(err)
			}
			cmd := &cobra.Command{}
			cmd.SetContext(context.Background())
			cmd.Flags().String("name", "imported", "")
			explicitSource := source
			if detected {
				explicitSource = ""
			}
			cmd.Flags().String("source", explicitSource, "")
			cmd.Flags().Bool("json", true, "")
			var output bytes.Buffer
			cmd.SetOut(&output)
			if err := runAuthImport(cmd, []string{"codex"}); err != nil {
				t.Fatalf("import selected key: %v", err)
			}
			if strings.Contains(output.String(), "synthetic-selected-codex-key") {
				t.Fatal("import exposed its credential")
			}
			prof, err := profileStore.Load("codex", "imported")
			if err != nil {
				t.Fatal(err)
			}
			if prof.AuthMode != string(provider.AuthModeAPIKey) {
				t.Fatalf("import registered %s, want api-key", prof.AuthMode)
			}
			exportCmd, envOutput := envOutputCommand(t, false, true, false)
			if err := envCmd.RunE(exportCmd, []string{"codex", prof.Name}); err != nil {
				t.Fatalf("export imported account: %v", err)
			}
			var changes provider.EnvironmentChanges
			if err := json.Unmarshal(envOutput.Bytes(), &changes); err != nil {
				t.Fatal(err)
			}
			if changes.Set["OPENAI_API_KEY"] != "synthetic-selected-codex-key" ||
				changes.Set["CODEX_API_KEY"] != "synthetic-selected-codex-key" ||
				!slices.Contains(changes.Unset, "OPENAI_BASE_URL") ||
				strings.Contains(changes.Set[environmentContextKey], "synthetic-") {
				t.Fatal("export did not isolate the saved key and endpoint or serialized a credential into recovery context")
			}
			if runtime.GOOS != "windows" {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				launch, _, diagnostics := profileShellTestCommand(ctx, "codex", prof.Name,
					"--shell", profileShellTestBash(t), "--no-rc", "--", "-c", `
test "$OPENAI_API_KEY" = synthetic-selected-codex-key || exit 11
test "$CODEX_API_KEY" = synthetic-selected-codex-key || exit 12
test -z "${OPENAI_BASE_URL+present}" || exit 13
test "$ANTHROPIC_API_KEY" = synthetic-other-provider-key || exit 14
`)
				if err := launch.Execute(); err != nil {
					t.Fatalf("launch imported account: %v; %s", err, diagnostics)
				}
			}
			data, err := os.ReadFile(source)
			after, statErr := os.Stat(source)
			if err != nil || statErr != nil || string(data) != credential ||
				!os.SameFile(before, after) || before.Mode() != after.Mode() || !before.ModTime().Equal(after.ModTime()) {
				t.Fatal("imported execution changed the original native login")
			}
			t.Setenv(environmentContextKey, changes.Set[environmentContextKey])
			reset, resetOutput := envOutputCommand(t, false, true, true)
			if err := envCmd.RunE(reset, []string{"codex", prof.Name}); err != nil {
				t.Fatalf("clear imported account: %v", err)
			}
			var restored provider.EnvironmentChanges
			if err := json.Unmarshal(resetOutput.Bytes(), &restored); err != nil ||
				!slices.Contains(restored.Unset, "OPENAI_API_KEY") ||
				!slices.Contains(restored.Unset, "CODEX_API_KEY") ||
				strings.Contains(resetOutput.String(), "synthetic-") {
				t.Fatal("cleanup retained a selected key or serialized an earlier credential")
			}
		})
	}
}

func TestAgyKeychainImportCommand(t *testing.T) {
	store := setupAuthImportStore(t)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("GEMINI_HOME", "")
	items := testutil.FakeKeychain(t)
	const credential = `{"token":"synthetic-agy-keychain-only"}`
	testutil.FakeKeychainStore(t, items, keychain.AgyService, keychain.AgyAccount, string(keychain.EncodeGoKeyringSecret([]byte(credential))))
	prior := registry
	t.Cleanup(func() { registry = prior })
	registry = provider.NewRegistry()
	registry.Register(agy.New())
	for name, source := range map[string]string{"detected": "", "explicit": agy.KeychainSource, "canonical": agy.TokenPath()} {
		cmd := &cobra.Command{}
		cmd.SetContext(context.Background())
		cmd.Flags().String("source", source, "")
		cmd.Flags().String("name", name, "")
		cmd.Flags().Bool("json", true, "")
		var out bytes.Buffer
		cmd.SetOut(&out)
		if err := runAuthImport(cmd, []string{"agy"}); err != nil {
			t.Fatalf("%s keychain import: %v", name, err)
		}
		var result AuthImportResult
		expectedSource := source
		if expectedSource == "" {
			expectedSource = agy.KeychainSource
		}
		if err := json.Unmarshal(out.Bytes(), &result); err != nil || !result.Success || result.SourceFile != expectedSource || strings.Contains(out.String(), "synthetic-agy-keychain-only") {
			t.Fatalf("unexpected import result for %s: %v", name, err)
		}
		prof, err := store.Load("agy", name)
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(prof.HomePath(), ".gemini", "antigravity-cli", "antigravity-oauth-token"))
		if err != nil || string(data) != credential {
			t.Fatal("published profile has wrong credential")
		}
	}
	if _, err := os.Stat(agy.TokenPath()); !os.IsNotExist(err) {
		t.Fatal("keychain import wrote a native disk mirror")
	}
}

// =============================================================================
// Auth Command Structure Tests
// =============================================================================

func TestAuthCommandStructure(t *testing.T) {
	if authCmd.Use != "auth" {
		t.Errorf("Expected Use 'auth', got %q", authCmd.Use)
	}

	if authCmd.Short == "" {
		t.Error("Expected non-empty Short description")
	}

	if authCmd.Long == "" {
		t.Error("Expected non-empty Long description")
	}
}

func TestAuthSubcommands(t *testing.T) {
	subcommands := authCmd.Commands()

	expectedCmds := map[string]bool{
		"detect": false,
	}

	for _, cmd := range subcommands {
		parts := strings.Fields(cmd.Use)
		if len(parts) > 0 {
			expectedCmds[parts[0]] = true
		}
	}

	for name, found := range expectedCmds {
		if !found {
			t.Errorf("Expected subcommand %q not found", name)
		}
	}
}

// =============================================================================
// Auth Detect Command Tests
// =============================================================================

func TestAuthDetectCommandStructure(t *testing.T) {
	if !strings.HasPrefix(authDetectCmd.Use, "detect") {
		t.Errorf("Expected Use to start with 'detect', got %q", authDetectCmd.Use)
	}

	if authDetectCmd.Short == "" {
		t.Error("Expected non-empty Short description")
	}

	if authDetectCmd.Long == "" {
		t.Error("Expected non-empty Long description")
	}
}

func TestAuthDetectFlags(t *testing.T) {
	// Check --json flag exists
	flag := authDetectCmd.Flags().Lookup("json")
	if flag == nil {
		t.Error("Expected --json flag")
	}
	if flag.DefValue != "false" {
		t.Errorf("Expected default false, got %q", flag.DefValue)
	}
}

func TestAuthDetectArgs(t *testing.T) {
	// Test arg validation - accepts 0 or 1 arg
	err := authDetectCmd.Args(authDetectCmd, []string{})
	if err != nil {
		t.Errorf("Expected no error for 0 args: %v", err)
	}

	err = authDetectCmd.Args(authDetectCmd, []string{"claude"})
	if err != nil {
		t.Errorf("Expected no error for 1 arg: %v", err)
	}

	err = authDetectCmd.Args(authDetectCmd, []string{"claude", "codex"})
	if err == nil {
		t.Error("Expected error for 2 args")
	}
}

// =============================================================================
// AuthDetectReport Tests
// =============================================================================

func TestAuthDetectReportStructure(t *testing.T) {
	report := &AuthDetectReport{
		Timestamp: time.Now().Format(time.RFC3339),
		Results: []AuthDetectResult{
			{
				Provider: "claude",
				Found:    true,
				Locations: []AuthDetectLocation{
					{
						Path:         "/home/user/.claude.json",
						Exists:       true,
						LastModified: time.Now().Format(time.RFC3339),
						FileSize:     256,
						IsValid:      true,
						Description:  "Claude CLI OAuth credentials",
					},
				},
			},
			{
				Provider:  "codex",
				Found:     false,
				Locations: []AuthDetectLocation{},
			},
		},
		Summary: AuthDetectSummary{
			TotalProviders: 2,
			FoundCount:     1,
			NotFoundCount:  1,
		},
	}

	// Verify report fields
	if report.Timestamp == "" {
		t.Error("Timestamp should not be empty")
	}

	if len(report.Results) != 2 {
		t.Errorf("Expected 2 results, got %d", len(report.Results))
	}

	if report.Summary.TotalProviders != 2 {
		t.Errorf("Expected TotalProviders 2, got %d", report.Summary.TotalProviders)
	}

	if report.Summary.FoundCount != 1 {
		t.Errorf("Expected FoundCount 1, got %d", report.Summary.FoundCount)
	}

	if report.Summary.NotFoundCount != 1 {
		t.Errorf("Expected NotFoundCount 1, got %d", report.Summary.NotFoundCount)
	}
}

func TestAuthDetectReportJSON(t *testing.T) {
	report := &AuthDetectReport{
		Timestamp: "2024-01-15T10:30:00Z",
		Results: []AuthDetectResult{
			{
				Provider: "claude",
				Found:    true,
				Locations: []AuthDetectLocation{
					{
						Path:         "/home/user/.claude.json",
						Exists:       true,
						LastModified: "2024-01-14T15:00:00Z",
						FileSize:     256,
						IsValid:      true,
						Description:  "Claude CLI OAuth credentials",
					},
				},
				Primary: &AuthDetectLocation{
					Path:         "/home/user/.claude.json",
					Exists:       true,
					LastModified: "2024-01-14T15:00:00Z",
					FileSize:     256,
					IsValid:      true,
					Description:  "Claude CLI OAuth credentials",
				},
			},
		},
		Summary: AuthDetectSummary{
			TotalProviders: 1,
			FoundCount:     1,
			NotFoundCount:  0,
		},
	}

	// Test JSON marshaling
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		t.Fatalf("JSON marshaling failed: %v", err)
	}

	jsonStr := string(data)

	// Verify key fields are present
	if !strings.Contains(jsonStr, `"provider": "claude"`) {
		t.Error("JSON should contain provider field")
	}

	if !strings.Contains(jsonStr, `"found": true`) {
		t.Error("JSON should contain found field")
	}

	if !strings.Contains(jsonStr, `"path": "/home/user/.claude.json"`) {
		t.Error("JSON should contain path field")
	}

	// Test JSON unmarshaling
	var decoded AuthDetectReport
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("JSON unmarshaling failed: %v", err)
	}

	if decoded.Timestamp != report.Timestamp {
		t.Errorf("Decoded Timestamp = %q, want %q", decoded.Timestamp, report.Timestamp)
	}

	if len(decoded.Results) != 1 {
		t.Errorf("Decoded Results len = %d, want 1", len(decoded.Results))
	}

	if decoded.Results[0].Provider != "claude" {
		t.Errorf("Decoded Provider = %q, want %q", decoded.Results[0].Provider, "claude")
	}
}

func TestAuthDetectResultWithError(t *testing.T) {
	result := AuthDetectResult{
		Provider:  "gemini",
		Found:     false,
		Locations: []AuthDetectLocation{},
		Error:     "failed to access home directory",
	}

	// Verify error is serialized
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("JSON marshaling failed: %v", err)
	}

	if !strings.Contains(string(data), `"error":"failed to access home directory"`) {
		t.Error("JSON should contain error field")
	}
}

func TestAuthDetectResultWithWarning(t *testing.T) {
	result := AuthDetectResult{
		Provider: "gemini",
		Found:    true,
		Locations: []AuthDetectLocation{
			{Path: "/home/user/.gemini/settings.json", Exists: true, IsValid: true},
			{Path: "/home/user/.config/gemini/settings.json", Exists: true, IsValid: true},
		},
		Warning: "Multiple auth files found",
	}

	// Verify warning is serialized
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("JSON marshaling failed: %v", err)
	}

	if !strings.Contains(string(data), `"warning":"Multiple auth files found"`) {
		t.Error("JSON should contain warning field")
	}
}

// =============================================================================
// AuthDetectLocation Tests
// =============================================================================

func TestAuthDetectLocationFields(t *testing.T) {
	loc := AuthDetectLocation{
		Path:            "/home/user/.codex/auth.json",
		Exists:          true,
		LastModified:    "2024-01-15T12:00:00Z",
		FileSize:        512,
		IsValid:         true,
		ValidationError: "",
		Description:     "Codex CLI OAuth token",
	}

	if loc.Path != "/home/user/.codex/auth.json" {
		t.Errorf("Path = %q, want %q", loc.Path, "/home/user/.codex/auth.json")
	}

	if !loc.Exists {
		t.Error("Exists should be true")
	}

	if !loc.IsValid {
		t.Error("IsValid should be true")
	}

	if loc.ValidationError != "" {
		t.Errorf("ValidationError should be empty, got %q", loc.ValidationError)
	}

	if loc.FileSize != 512 {
		t.Errorf("FileSize = %d, want 512", loc.FileSize)
	}
}

func TestAuthDetectLocationInvalid(t *testing.T) {
	loc := AuthDetectLocation{
		Path:            "/home/user/.claude.json",
		Exists:          true,
		FileSize:        10,
		IsValid:         false,
		ValidationError: "invalid JSON format",
		Description:     "Claude CLI OAuth credentials",
	}

	if loc.IsValid {
		t.Error("IsValid should be false")
	}

	if loc.ValidationError == "" {
		t.Error("ValidationError should not be empty when IsValid is false")
	}
}

// =============================================================================
// Helper Function Tests
// =============================================================================

func TestShortenPath(t *testing.T) {
	// Save original env lookup
	originalEnvLookup := envLookup
	defer func() { envLookup = originalEnvLookup }()

	// Mock HOME environment
	envLookup = func(key string) string {
		if key == "HOME" {
			return "/home/testuser"
		}
		return ""
	}

	tests := []struct {
		input string
		want  string
	}{
		{"/home/testuser/.claude.json", "~/.claude.json"},
		{"/home/testuser/.codex/auth.json", "~/.codex/auth.json"},
		{"/other/path/.config", "/other/path/.config"},
		{"/home/otheruser/.claude.json", "/home/otheruser/.claude.json"},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := shortenPath(tt.input)
			if got != tt.want {
				t.Errorf("shortenPath(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestFormatFileSize(t *testing.T) {
	tests := []struct {
		bytes int64
		want  string
	}{
		{0, "0 B"},
		{100, "100 B"},
		{1023, "1023 B"},
		{1024, "1.0 KB"},
		{1536, "1.5 KB"},
		{1048576, "1.0 MB"},
		{1572864, "1.5 MB"},
		{1073741824, "1.0 GB"},
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			got := formatFileSize(tt.bytes)
			if got != tt.want {
				t.Errorf("formatFileSize(%d) = %q, want %q", tt.bytes, got, tt.want)
			}
		})
	}
}

func TestGetProviderDisplayName(t *testing.T) {
	tests := []struct {
		id   string
		want string
	}{
		{"claude", "Claude (Anthropic)"},
		{"codex", "Codex (OpenAI)"},
		{"gemini", "Gemini (Google)"},
		{"unknown", "Unknown"}, // Falls back to title case
	}

	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			got := getProviderDisplayName(tt.id)
			if got != tt.want {
				t.Errorf("getProviderDisplayName(%q) = %q, want %q", tt.id, got, tt.want)
			}
		})
	}
}

func TestGetHomeDir(t *testing.T) {
	// Save original env lookup
	originalEnvLookup := envLookup
	defer func() { envLookup = originalEnvLookup }()

	t.Run("HOME set", func(t *testing.T) {
		envLookup = func(key string) string {
			if key == "HOME" {
				return "/home/testuser"
			}
			return ""
		}

		home, err := getHomeDir()
		if err != nil {
			t.Fatalf("getHomeDir() error = %v", err)
		}
		if home != "/home/testuser" {
			t.Errorf("getHomeDir() = %q, want %q", home, "/home/testuser")
		}
	})

	t.Run("USERPROFILE set (Windows)", func(t *testing.T) {
		envLookup = func(key string) string {
			if key == "USERPROFILE" {
				return "C:\\Users\\testuser"
			}
			return ""
		}

		home, err := getHomeDir()
		if err != nil {
			t.Fatalf("getHomeDir() error = %v", err)
		}
		if home != "C:\\Users\\testuser" {
			t.Errorf("getHomeDir() = %q, want %q", home, "C:\\Users\\testuser")
		}
	})

	t.Run("neither set", func(t *testing.T) {
		envLookup = func(key string) string {
			return ""
		}

		_, err := getHomeDir()
		if err == nil {
			t.Error("getHomeDir() should error when no home found")
		}
	})
}

// =============================================================================
// AuthDetectSummary Tests
// =============================================================================

func TestAuthDetectSummary(t *testing.T) {
	summary := AuthDetectSummary{
		TotalProviders: 3,
		FoundCount:     2,
		NotFoundCount:  1,
	}

	if summary.TotalProviders != 3 {
		t.Errorf("TotalProviders = %d, want 3", summary.TotalProviders)
	}

	if summary.FoundCount != 2 {
		t.Errorf("FoundCount = %d, want 2", summary.FoundCount)
	}

	if summary.NotFoundCount != 1 {
		t.Errorf("NotFoundCount = %d, want 1", summary.NotFoundCount)
	}

	// Verify totals match
	if summary.FoundCount+summary.NotFoundCount != summary.TotalProviders {
		t.Error("FoundCount + NotFoundCount should equal TotalProviders")
	}
}

func TestAuthDetectSummaryJSON(t *testing.T) {
	summary := AuthDetectSummary{
		TotalProviders: 3,
		FoundCount:     2,
		NotFoundCount:  1,
	}

	data, err := json.Marshal(summary)
	if err != nil {
		t.Fatalf("JSON marshaling failed: %v", err)
	}

	if !strings.Contains(string(data), `"total_providers":3`) {
		t.Error("JSON should contain total_providers field")
	}

	if !strings.Contains(string(data), `"found_count":2`) {
		t.Error("JSON should contain found_count field")
	}

	if !strings.Contains(string(data), `"not_found_count":1`) {
		t.Error("JSON should contain not_found_count field")
	}
}
