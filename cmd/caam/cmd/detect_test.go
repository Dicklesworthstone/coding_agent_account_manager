package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/claude"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/codex"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/cursor"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/gemini"
	"github.com/spf13/cobra"
)

type testCredentialReader struct {
	provider.Provider
	result *provider.AuthDetection
	err    error
}

func (p testCredentialReader) DetectExistingAuth() (*provider.AuthDetection, error) {
	return p.result, p.err
}

func TestDetectionCommandsPreserveMixedResultsAndReturnFailure(t *testing.T) {
	setupInitImport(t)
	bin := t.TempDir()
	t.Setenv("PATH", bin)
	suffix, version := "", "#!/bin/sh\necho 1.0.0\n"
	if runtime.GOOS == "windows" {
		suffix, version = ".cmd", "@echo 1.0.0\r\n"
		t.Setenv("PATHEXT", ".CMD")
	}
	for _, name := range []string{"claude", "codex", "gemini", "aider"} {
		if err := os.WriteFile(filepath.Join(bin, name+suffix), []byte(version), 0755); err != nil {
			t.Fatal(err)
		}
	}
	registry.Register(testCredentialReader{Provider: claude.New(), err: os.ErrPermission})
	writeInitCredential(t, filepath.Join(os.Getenv("CODEX_HOME"), "auth.json"), initCodexCredential)
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetContext(context.Background())
	cmd.SetOut(&out)
	cmd.Flags().Bool("json", true, "")
	cmd.Flags().String("name", "new-profile", "")

	if err := authDetectCmd.RunE(cmd, nil); err == nil {
		t.Fatal("auth detect reported success after reader failure")
	}
	var auth AuthDetectReport
	if err := json.Unmarshal(out.Bytes(), &auth); err != nil || len(auth.Results) != 3 ||
		auth.Summary.ErrorCount != 1 || auth.Summary.FoundCount != 1 || auth.Summary.NotFoundCount != 1 {
		t.Fatalf("incomplete mixed auth report: %s, err=%v", &out, err)
	}
	out.Reset()
	if err := authDetectCmd.RunE(cmd, []string{"gemini"}); err != nil {
		t.Fatalf("successful check with no credentials failed: %v", err)
	}
	out.Reset()
	if err := runDetect(cmd, []string{"codex", "gemini", "claude"}); err == nil {
		t.Fatal("detect reported success after reader failure")
	}
	var agents DetectReport
	if err := json.Unmarshal(out.Bytes(), &agents); err != nil || len(agents.Agents) != 3 ||
		agents.Summary.Ready != 1 || agents.Summary.NeedAuth != 1 || agents.Summary.Unavailable != 1 {
		t.Fatalf("incomplete mixed agent report: %s, err=%v", &out, err)
	}
	out.Reset()
	if err := runDetect(cmd, []string{"gemini", "aider"}); err != nil {
		t.Fatalf("credential absence or unsupported adapter counted as reader failure: %v", err)
	}
	if err := json.Unmarshal(out.Bytes(), &agents); err != nil || agents.Summary.NeedAuth != 1 ||
		len(agents.Agents) != 2 || agents.Agents[1].Status != StatusUnknownAuth {
		t.Fatalf("no-login and unmanaged CLI should remain distinct: %s, err=%v", &out, err)
	}

	// A provider returning unusable or cross-provider source data cannot
	// publish a new profile through auto-import, even with a real source path.
	valid := &provider.AuthLocation{Path: filepath.Join(os.Getenv("CODEX_HOME"), "auth.json"), Exists: true, IsValid: true}
	for _, bad := range []*provider.AuthDetection{nil, {Provider: "codex", Found: true, Primary: valid},
		{Provider: "claude", Found: true, Primary: &provider.AuthLocation{Path: valid.Path, IsValid: true}}} {
		registry.Register(testCredentialReader{Provider: claude.New(), result: bad})
		out.Reset()
		err := runAuthImport(cmd, []string{"claude"})
		var result AuthImportResult
		if err == nil || json.Unmarshal(out.Bytes(), &result) != nil || result.Error == "" || result.Success ||
			strings.Contains(result.Error, "no existing auth detected") || profileStore.Exists("claude", "new-profile") {
			t.Fatalf("invalid source entered import or lost its diagnostic: %s, err=%v", &out, err)
		}
	}
	registry.Register(testCredentialReader{Provider: claude.New(), err: os.ErrPermission})
	cmd.Flags().Set("json", "false")
	if err := runAuthImport(cmd, []string{"claude"}); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("automatic import lost the native reader error: %v", err)
	}
}

func TestCheckPaths(t *testing.T) {
	// Create temp directory for testing using t.TempDir() for automatic cleanup
	tmpDir := t.TempDir()

	// Create a test file
	testFile := filepath.Join(tmpDir, "test-auth.json")
	if err := os.WriteFile(testFile, []byte(`{"test": true}`), 0600); err != nil {
		t.Fatalf("failed to create test file: %v", err)
	}

	// Create a test directory
	testDir := filepath.Join(tmpDir, "test-config")
	if err := os.MkdirAll(testDir, 0700); err != nil {
		t.Fatalf("failed to create test dir: %v", err)
	}

	// Create an unreadable file (if running as non-root)
	unreadableFile := filepath.Join(tmpDir, "unreadable.json")
	if err := os.WriteFile(unreadableFile, []byte(`{}`), 0000); err != nil {
		t.Fatalf("failed to create unreadable file: %v", err)
	}

	specs := []PathSpec{
		{Path: testFile, Description: "Test auth file"},
		{Path: testDir, Description: "Test config dir"},
		{Path: filepath.Join(tmpDir, "nonexistent.json"), Description: "Missing file"},
		{Path: unreadableFile, Description: "Unreadable file"},
	}

	results := checkPaths(specs)

	if len(results) != len(specs) {
		t.Errorf("expected %d results, got %d", len(specs), len(results))
	}

	// Check existing readable file
	if !results[0].Exists || !results[0].Readable {
		t.Errorf("expected test file to exist and be readable")
	}

	// Check existing readable directory
	if !results[1].Exists || !results[1].Readable {
		t.Errorf("expected test dir to exist and be readable")
	}

	// Check non-existent file
	if results[2].Exists {
		t.Errorf("expected nonexistent file to not exist")
	}

	// Check unreadable file (may be readable if running as root)
	if results[3].Exists && os.Getuid() != 0 && results[3].Readable {
		t.Errorf("expected unreadable file to not be readable")
	}
}

func detectionTestProviders() []provider.Provider {
	return []provider.Provider{codex.New(), claude.New(), gemini.New()}
}

func TestDetectCursorUsesLaunchableAgentBinary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fixture executables use POSIX shell")
	}
	for _, tc := range []struct {
		name     string
		binaries []string
		want     string
	}{
		{"cursor-agent preferred", []string{"cursor-agent", "agent", "cursor"}, "cursor-agent"},
		{"agent entrypoint alone", []string{"agent", "cursor"}, "agent"},
		{"desktop editor only", []string{"cursor"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin := t.TempDir()
			t.Setenv("PATH", bin)
			t.Setenv("HOME", t.TempDir())
			t.Setenv("CURSOR_CONFIG_DIR", "")
			t.Setenv("XDG_CONFIG_HOME", "")
			for _, name := range tc.binaries {
				if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\necho 2026.11.28\n"), 0755); err != nil {
					t.Fatal(err)
				}
			}
			prov := cursor.New()
			var spec AgentSpec
			for _, candidate := range getAgentSpecs([]provider.Provider{prov}) {
				if candidate.Name == "cursor" {
					spec = candidate
				}
			}
			report := runDetection(context.Background(), []AgentSpec{spec}, false)
			got := report.Agents[0]
			if tc.want == "" {
				if got.Installed || got.Status != StatusNotFound || got.BinaryPath != "" {
					t.Fatalf("desktop editor reported as coding agent: %+v", got)
				}
				return
			}
			if !got.Installed || got.BinaryPath != filepath.Join(bin, tc.want) || got.Version != "2026.11.28" || prov.DefaultBin() != tc.want {
				t.Fatalf("detected and launched Cursor binaries disagree: %+v, launch=%s", got, prov.DefaultBin())
			}
		})
	}
}

func TestDetectAgentUsesNativeCredentialStore(t *testing.T) {
	selected := t.TempDir()
	t.Setenv("CODEX_HOME", selected)
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.MkdirAll(filepath.Join(home, ".codex"), 0700); err != nil {
		t.Fatal(err)
	}
	write := func(path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const credential = `{"OPENAI_API_KEY":"synthetic-test-value"}`
	write(filepath.Join(home, ".codex", "auth.json"), credential)
	write(filepath.Join(selected, "config.toml"), "model = \"local\"\n")

	var codexSpec AgentSpec
	for _, spec := range getAgentSpecs(detectionTestProviders()) {
		if spec.Name == "codex" {
			codexSpec = spec
		}
	}
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	codexSpec.BinaryNames, codexSpec.VersionArgs = []string{bin}, nil
	for _, tc := range []struct {
		name   string
		data   string
		status DetectedAgentStatus
	}{{"configuration only", "", StatusNeedsAuth}, {"metadata only", `{}`, StatusNeedsAuth}, {"selected login", credential, StatusReady}} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.data != "" {
				write(filepath.Join(selected, "auth.json"), tc.data)
			}
			report := runDetection(context.Background(), []AgentSpec{codexSpec}, false)
			got := report.Agents[0]
			if got.Status != tc.status || got.HasAuth != (tc.status == StatusReady) ||
				len(got.AuthPaths) != 1 || got.AuthPaths[0].Path != filepath.Join(selected, "auth.json") {
				t.Fatalf("unexpected detection: %+v", got)
			}
			data, err := json.Marshal(report)
			if err != nil || bytes.Contains(data, []byte("synthetic-test-value")) {
				t.Fatal("unexpected credential data in detection report")
			}
		})
	}
}

func TestDetectAgentUnknownAndUnavailable(t *testing.T) {
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	spec := AgentSpec{Name: "custom", BinaryNames: []string{bin}, ConfigPaths: []PathSpec{{bin, "existing config"}}}
	for _, tc := range []struct {
		name   string
		detect func() (*provider.AuthDetection, error)
		status DetectedAgentStatus
	}{
		{"unmanaged", nil, StatusUnknownAuth},
		{"denied", func() (*provider.AuthDetection, error) { return nil, os.ErrPermission }, StatusUnavailable},
		{"no result", func() (*provider.AuthDetection, error) { return nil, nil }, StatusUnavailable},
		{"incomplete result", func() (*provider.AuthDetection, error) { return &provider.AuthDetection{Found: true}, nil }, StatusUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec.DetectAuth = tc.detect
			r := runDetection(context.Background(), []AgentSpec{spec}, false)
			if a := r.Agents[0]; a.HasAuth || a.Status != tc.status || r.Summary.Ready != 0 ||
				r.Summary.NeedAuth != 0 || r.Summary.UnknownAuth+r.Summary.Unavailable != 1 {
				t.Fatalf("unexpected readiness: %+v", r)
			}
		})
	}
}

func TestGetAgentSpecs(t *testing.T) {
	specs := getAgentSpecs(detectionTestProviders())

	// Should have at least the core agents
	if len(specs) < 3 {
		t.Errorf("expected at least 3 agent specs, got %d", len(specs))
	}

	// Check that required agents are present
	names := make(map[string]bool)
	for _, spec := range specs {
		names[spec.Name] = true

		// Each spec should have required fields
		if spec.Name == "" {
			t.Error("spec has empty name")
		}
		if spec.DisplayName == "" {
			t.Errorf("spec %s has empty display name", spec.Name)
		}
		if len(spec.BinaryNames) == 0 {
			t.Errorf("spec %s has no binary names", spec.Name)
		}

		if len(spec.ConfigPaths) == 0 || (spec.DetectAuth != nil && len(spec.AuthPaths) == 0) {
			t.Errorf("incomplete path inventory for %s", spec.Name)
		}
	}

	// Verify core agents are present
	requiredAgents := []string{"claude", "codex", "gemini"}
	for _, name := range requiredAgents {
		if !names[name] {
			t.Errorf("missing required agent spec: %s", name)
		}
	}
}

func TestDetectAgentNotInstalled(t *testing.T) {
	spec := AgentSpec{
		Name:        "nonexistent-cli",
		DisplayName: "Nonexistent CLI",
		BinaryNames: []string{"definitely-does-not-exist-12345"},
	}

	agent := detectAgent(context.Background(), spec, false)

	if agent.Installed {
		t.Error("expected agent to not be installed")
	}
	if agent.Status != StatusNotFound {
		t.Errorf("expected status %s, got %s", StatusNotFound, agent.Status)
	}
	if agent.BinaryPath != "" {
		t.Errorf("expected empty binary path, got %s", agent.BinaryPath)
	}
}

func TestRunDetectionFiltering(t *testing.T) {
	// Test that runDetection returns results for specified specs only
	specs := []AgentSpec{
		{
			Name:        "test1",
			DisplayName: "Test 1",
			BinaryNames: []string{"nonexistent1"},
		},
		{
			Name:        "test2",
			DisplayName: "Test 2",
			BinaryNames: []string{"nonexistent2"},
		},
	}

	report := runDetection(context.Background(), specs, false)

	if len(report.Agents) != 2 {
		t.Errorf("expected 2 agents, got %d", len(report.Agents))
	}

	if report.Summary.TotalAgents != 2 {
		t.Errorf("expected TotalAgents=2, got %d", report.Summary.TotalAgents)
	}

	// Both should be not found
	if report.Summary.NotFound != 2 {
		t.Errorf("expected NotFound=2, got %d", report.Summary.NotFound)
	}
}

func TestDetectedAgentStatus(t *testing.T) {
	// Test status string values
	tests := []struct {
		status   DetectedAgentStatus
		expected string
	}{
		{StatusReady, "ready"},
		{StatusNeedsAuth, "needs_auth"},
		{StatusNotFound, "not_found"},
		{StatusUnavailable, "unavailable"},
	}

	for _, tc := range tests {
		if string(tc.status) != tc.expected {
			t.Errorf("status %v = %q, expected %q", tc.status, string(tc.status), tc.expected)
		}
	}
}

func TestVersionRegex(t *testing.T) {
	// Test version extraction patterns
	specs := getAgentSpecs(detectionTestProviders())

	testCases := []struct {
		agent    string
		output   string
		expected string
	}{
		{"claude", "claude-code 1.0.38", "1.0.38"},
		{"claude", "Claude Code v1.2.3", "1.2.3"},
		{"codex", "codex 0.1.2", "0.1.2"},
		{"codex", "Codex CLI v2.0.0", "2.0.0"},
		{"gemini", "gemini 1.0.0", "1.0.0"},
	}

	for _, tc := range testCases {
		t.Run(tc.agent+":"+tc.output, func(t *testing.T) {
			var spec *AgentSpec
			for i := range specs {
				if specs[i].Name == tc.agent {
					spec = &specs[i]
					break
				}
			}
			if spec == nil {
				t.Skipf("spec for %s not found", tc.agent)
			}

			// Test the regex pattern
			re, err := regexp.Compile(spec.VersionRegex)
			if err != nil {
				t.Fatalf("invalid regex: %v", err)
			}
			matches := re.FindStringSubmatch(tc.output)
			if len(matches) < 2 {
				// Try fallback
				fallback := regexp.MustCompile(`\d+\.\d+(?:\.\d+)?`)
				match := fallback.FindString(tc.output)
				if match != tc.expected {
					t.Errorf("version extraction failed: got %q, expected %q", match, tc.expected)
				}
			} else if matches[1] != tc.expected {
				t.Errorf("version extraction: got %q, expected %q", matches[1], tc.expected)
			}
		})
	}
}
