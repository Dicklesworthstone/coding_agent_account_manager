package exec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/rotation"
	"golang.org/x/term"
)

// =============================================================================
// Mock Provider for Testing
// =============================================================================

type mockProvider struct {
	id          string
	displayName string
	defaultBin  string
	authModes   []provider.AuthMode
	envVars     map[string]string
	envErr      error
	statusResp  *provider.ProfileStatus
	statusErr   error
	loginErr    error
	logoutErr   error
}

func (m *mockProvider) ID() string          { return m.id }
func (m *mockProvider) DisplayName() string { return m.displayName }
func (m *mockProvider) DefaultBin() string  { return m.defaultBin }

func (m *mockProvider) SupportedAuthModes() []provider.AuthMode {
	return m.authModes
}

func (m *mockProvider) AuthFiles() []provider.AuthFileSpec {
	return nil
}

func (m *mockProvider) PrepareProfile(_ context.Context, _ *profile.Profile) error {
	return nil
}

func (m *mockProvider) Env(_ context.Context, _ *profile.Profile) (map[string]string, error) {
	return m.envVars, m.envErr
}

func (m *mockProvider) Login(_ context.Context, _ *profile.Profile) error {
	return m.loginErr
}

func (m *mockProvider) Logout(_ context.Context, _ *profile.Profile) error {
	return m.logoutErr
}

func (m *mockProvider) Status(_ context.Context, _ *profile.Profile) (*provider.ProfileStatus, error) {
	return m.statusResp, m.statusErr
}

func (m *mockProvider) Cleanup(_ context.Context, _ *profile.Profile) error {
	return nil
}

func (m *mockProvider) ValidateProfile(_ context.Context, _ *profile.Profile) error {
	return nil
}

func (m *mockProvider) DetectExistingAuth() (*provider.AuthDetection, error) {
	return &provider.AuthDetection{Provider: m.id, Found: false}, nil
}

func (m *mockProvider) ImportAuth(_ context.Context, _ string, _ *profile.Profile) ([]string, error) {
	return nil, nil
}

func (m *mockProvider) ValidateToken(_ context.Context, _ *profile.Profile, _ bool) (*provider.ValidationResult, error) {
	return &provider.ValidationResult{Provider: m.id, Valid: true, Method: "passive"}, nil
}

type capturedEnvironmentProvider struct {
	*mockProvider
	source string
	mutate func()
}

func (p *capturedEnvironmentProvider) CaptureEnvironment(_ context.Context, _ *profile.Profile) (map[string]string, func() error, error) {
	_, check, err := authfile.CaptureIsolatedFile(p.source, authfile.MaxDiscoveryFileBytes)
	return p.envVars, check, err
}

func (p *capturedEnvironmentProvider) DefaultBin() string {
	if p.mutate != nil {
		p.mutate()
	}
	return p.mockProvider.DefaultBin()
}

func TestRunnersBindCapturedEnvironmentThroughCommandConstruction(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fixture command uses a POSIX shell")
	}
	for _, smart := range []bool{false, true} {
		t.Run(fmt.Sprintf("smart=%v", smart), func(t *testing.T) {
			root := t.TempDir()
			prof := &profile.Profile{Name: "work", Provider: "codex", BasePath: root, AuthMode: "api-key"}
			credential, marker := filepath.Join(root, "selected.json"), filepath.Join(root, "child-started")
			if err := os.WriteFile(credential, []byte(`{"key":"SYNTHETIC-SELECTED"}`), 0600); err != nil {
				t.Fatal(err)
			}
			prov := &capturedEnvironmentProvider{
				mockProvider: &mockProvider{id: "codex", defaultBin: "sh", envVars: map[string]string{"OPENAI_API_KEY": "SYNTHETIC-SELECTED"}},
				source:       credential,
				mutate: func() {
					if err := os.WriteFile(credential, []byte(`{"key":"SYNTHETIC-REPLACEMENT"}`), 0600); err != nil {
						t.Fatal(err)
					}
				},
			}
			runner := NewRunner(provider.NewRegistry())
			run := runner.Run
			if smart {
				run = NewSmartRunner(runner, SmartRunnerOptions{}).Run
			}
			err := run(context.Background(), RunOptions{Profile: prof, Provider: prov, NoLock: true,
				Args: []string{"-c", `printf started > "$CAAM_CAPTURE_MARKER"`}, Env: map[string]string{"CAAM_CAPTURE_MARKER": marker}})
			if err == nil || !strings.Contains(err.Error(), "profile environment changed before launch") {
				t.Fatalf("replaced captured credential did not refuse startup: %v", err)
			}
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatal("child started after captured source replacement")
			}
			data, err := os.ReadFile(credential)
			if err != nil || string(data) != `{"key":"SYNTHETIC-REPLACEMENT"}` {
				t.Fatal("startup refusal overwrote the replacement credential")
			}
		})
	}
}

// =============================================================================
// NewRunner Tests
// =============================================================================

func TestNewRunner(t *testing.T) {
	t.Run("creates runner with registry", func(t *testing.T) {
		registry := provider.NewRegistry()
		runner := NewRunner(registry)

		if runner == nil {
			t.Fatal("NewRunner returned nil")
		}
		if runner.registry != registry {
			t.Error("registry not set correctly")
		}
	})

	t.Run("creates runner with nil registry", func(t *testing.T) {
		runner := NewRunner(nil)

		if runner == nil {
			t.Fatal("NewRunner returned nil even with nil registry")
		}
		if runner.registry != nil {
			t.Error("registry should be nil")
		}
	})
}

// =============================================================================
// RunOptions Tests
// =============================================================================

func TestRunOptions(t *testing.T) {
	tmpDir := t.TempDir()
	prof := &profile.Profile{
		Name:     "test",
		Provider: "test",
		BasePath: tmpDir,
	}

	mock := &mockProvider{id: "test", defaultBin: "echo"}

	opts := RunOptions{
		Profile:  prof,
		Provider: mock,
		Args:     []string{"hello", "world"},
		WorkDir:  "/tmp",
		NoLock:   true,
		Env:      map[string]string{"KEY": "VALUE"},
	}

	if opts.Profile != prof {
		t.Error("Profile not set")
	}
	if opts.Provider == nil {
		t.Error("Provider not set")
	}
	if len(opts.Args) != 2 {
		t.Error("Args not set")
	}
	if opts.WorkDir != "/tmp" {
		t.Error("WorkDir not set")
	}
	if !opts.NoLock {
		t.Error("NoLock not set")
	}
	if opts.Env["KEY"] != "VALUE" {
		t.Error("Env not set")
	}
}

// =============================================================================
// LoginFlow Tests
// =============================================================================

func TestLoginFlow(t *testing.T) {
	t.Run("delegates to provider", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "test",
			BasePath: tmpDir,
		}

		mock := &mockProvider{
			id:       "test",
			loginErr: nil,
		}

		registry := provider.NewRegistry()
		runner := NewRunner(registry)

		err := runner.LoginFlow(context.Background(), mock, prof)
		if err != nil {
			t.Errorf("LoginFlow() error = %v", err)
		}
	})

	t.Run("returns provider error", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "test",
			BasePath: tmpDir,
		}

		mock := &mockProvider{
			id:       "test",
			loginErr: context.DeadlineExceeded,
		}

		registry := provider.NewRegistry()
		runner := NewRunner(registry)

		err := runner.LoginFlow(context.Background(), mock, prof)
		if err != context.DeadlineExceeded {
			t.Errorf("LoginFlow() error = %v, want %v", err, context.DeadlineExceeded)
		}
	})
}

// =============================================================================
// Status Tests
// =============================================================================

func TestStatus(t *testing.T) {
	t.Run("returns provider status", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "test",
			BasePath: tmpDir,
		}

		expectedStatus := &provider.ProfileStatus{
			LoggedIn:  true,
			AccountID: "test@example.com",
		}

		mock := &mockProvider{
			id:         "test",
			statusResp: expectedStatus,
			statusErr:  nil,
		}

		registry := provider.NewRegistry()
		runner := NewRunner(registry)

		status, err := runner.Status(context.Background(), mock, prof)
		if err != nil {
			t.Fatalf("Status() error = %v", err)
		}
		if status != expectedStatus {
			t.Errorf("Status() = %+v, want %+v", status, expectedStatus)
		}
	})

	t.Run("returns provider error", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "test",
			BasePath: tmpDir,
		}

		mock := &mockProvider{
			id:        "test",
			statusErr: context.Canceled,
		}

		registry := provider.NewRegistry()
		runner := NewRunner(registry)

		_, err := runner.Status(context.Background(), mock, prof)
		if err != context.Canceled {
			t.Errorf("Status() error = %v, want %v", err, context.Canceled)
		}
	})
}

// =============================================================================
// RunInteractive Tests
// =============================================================================

func TestRunInteractive(t *testing.T) {
	// RunInteractive is just a wrapper around Run, so we test that it
	// correctly delegates. Since Run has side effects (executes commands,
	// potentially calls os.Exit), we only test the delegation pattern here.

	t.Run("is alias for Run", func(t *testing.T) {
		registry := provider.NewRegistry()
		runner := NewRunner(registry)

		// Verify method exists and has correct signature
		var _ func(context.Context, RunOptions) error = runner.RunInteractive
	})
}

// =============================================================================
// Runner Struct Tests
// =============================================================================

func TestRunner(t *testing.T) {
	t.Run("stores registry reference", func(t *testing.T) {
		registry := provider.NewRegistry()
		runner := NewRunner(registry)

		if runner.registry != registry {
			t.Error("Runner should store registry reference")
		}
	})
}

// =============================================================================
// Run Environment Setup Tests
// =============================================================================

// Note: Testing the actual Run method is challenging because:
// 1. It executes real commands
// 2. It calls os.Exit on command failure
// 3. It connects to stdin/stdout/stderr
//
// These behaviors make unit testing difficult. The Run method is better
// tested through E2E integration tests (caam-0ka, caam-05i, caam-ckk).
//
// Here we test the supporting components that can be safely unit tested.

func TestRunOptionsDefaults(t *testing.T) {
	// Test that zero-value RunOptions behaves correctly
	opts := RunOptions{}

	if opts.Profile != nil {
		t.Error("default Profile should be nil")
	}
	if opts.Provider != nil {
		t.Error("default Provider should be nil")
	}
	if opts.Args != nil {
		t.Error("default Args should be nil")
	}
	if opts.WorkDir != "" {
		t.Error("default WorkDir should be empty")
	}
	if opts.NoLock {
		t.Error("default NoLock should be false")
	}
	if opts.Env != nil {
		t.Error("default Env should be nil")
	}
}

func TestRunOptionsWithEnv(t *testing.T) {
	// Test environment variable handling
	opts := RunOptions{
		Env: map[string]string{
			"FOO":       "bar",
			"BAZ":       "qux",
			"EMPTY":     "",
			"WITH=SIGN": "value",
		},
	}

	if len(opts.Env) != 4 {
		t.Errorf("Env has %d entries, want 4", len(opts.Env))
	}
	if opts.Env["FOO"] != "bar" {
		t.Error("FOO env var not set correctly")
	}
	if opts.Env["EMPTY"] != "" {
		t.Error("EMPTY env var should be empty string")
	}
	if opts.Env["WITH=SIGN"] != "value" {
		t.Error("WITH=SIGN env var not set correctly")
	}
}

// =============================================================================
// Integration with Provider Interface
// =============================================================================

func TestProviderIntegration(t *testing.T) {
	// Verify that mockProvider satisfies the provider.Provider interface
	var _ provider.Provider = (*mockProvider)(nil)

	t.Run("mock provider methods", func(t *testing.T) {
		mock := &mockProvider{
			id:          "test-id",
			displayName: "Test Provider",
			defaultBin:  "/usr/bin/test",
			authModes:   []provider.AuthMode{provider.AuthModeOAuth},
			envVars:     map[string]string{"TEST": "value"},
		}

		if mock.ID() != "test-id" {
			t.Error("ID() failed")
		}
		if mock.DisplayName() != "Test Provider" {
			t.Error("DisplayName() failed")
		}
		if mock.DefaultBin() != "/usr/bin/test" {
			t.Error("DefaultBin() failed")
		}
		if len(mock.SupportedAuthModes()) != 1 {
			t.Error("SupportedAuthModes() failed")
		}

		env, err := mock.Env(context.Background(), nil)
		if err != nil {
			t.Errorf("Env() error = %v", err)
		}
		if env["TEST"] != "value" {
			t.Error("Env() failed")
		}
	})
}

// =============================================================================
// Run Method Tests
// =============================================================================

func TestRun_EnvError(t *testing.T) {
	tmpDir := t.TempDir()
	prof := &profile.Profile{
		Name:     "test",
		Provider: "test",
		BasePath: tmpDir,
	}

	mock := &mockProvider{
		id:         "test",
		defaultBin: "true",
		envErr:     context.DeadlineExceeded,
	}

	registry := provider.NewRegistry()
	runner := NewRunner(registry)

	err := runner.Run(context.Background(), RunOptions{
		Profile:  prof,
		Provider: mock,
		NoLock:   true,
	})

	if err == nil {
		t.Fatal("Run() should return error when Env() fails")
	}
	if !strings.Contains(err.Error(), "get provider env") {
		t.Errorf("Error should mention 'get provider env', got: %v", err)
	}
}

func TestRun_LockError(t *testing.T) {
	tmpDir := t.TempDir()
	prof := &profile.Profile{
		Name:     "test",
		Provider: "test",
		BasePath: tmpDir,
	}

	// Create a profile directory and simulate a stale lock
	// by holding a lock ourselves
	if err := os.MkdirAll(prof.BasePath, 0700); err != nil {
		t.Fatalf("Failed to create profile dir: %v", err)
	}

	// Lock the profile
	if err := prof.LockWithCleanup(); err != nil {
		t.Fatalf("Failed to acquire lock: %v", err)
	}
	defer prof.Unlock()

	// Create a second profile pointing to same location
	prof2 := &profile.Profile{
		Name:     "test",
		Provider: "test",
		BasePath: tmpDir,
	}

	mock := &mockProvider{
		id:         "test",
		defaultBin: "true",
		envVars:    map[string]string{},
	}

	registry := provider.NewRegistry()
	runner := NewRunner(registry)

	err := runner.Run(context.Background(), RunOptions{
		Profile:  prof2,
		Provider: mock,
		NoLock:   false, // Try to acquire lock
	})

	if err == nil {
		t.Fatal("Run() should return error when profile is already locked")
	}
	if !strings.Contains(err.Error(), "lock profile") {
		t.Errorf("Error should mention 'lock profile', got: %v", err)
	}
}

func TestRun_CommandNotFound(t *testing.T) {
	tmpDir := t.TempDir()
	prof := &profile.Profile{
		Name:     "test",
		Provider: "test",
		BasePath: tmpDir,
	}

	// Ensure profile directory exists
	if err := os.MkdirAll(prof.BasePath, 0700); err != nil {
		t.Fatalf("Failed to create profile dir: %v", err)
	}

	mock := &mockProvider{
		id:         "test",
		defaultBin: "/nonexistent/command/path",
		envVars:    map[string]string{},
	}

	registry := provider.NewRegistry()
	runner := NewRunner(registry)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	err := runner.Run(ctx, RunOptions{
		Profile:  prof,
		Provider: mock,
	})

	if err == nil {
		t.Fatal("Run() should return error when command not found")
	}
	if !strings.Contains(err.Error(), "run command") {
		t.Errorf("Error should mention 'run command', got: %v", err)
	}
	if prof.IsLocked() {
		t.Fatal("failed startup retained the profile lock")
	}
}

func TestRunSignalExitCode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix signal exit status")
	}
	shell, err := osexec.LookPath("sh")
	if err != nil {
		t.Skip("requires a POSIX shell")
	}
	for _, tc := range []struct {
		name   string
		script string
		code   int
	}{
		{"interrupt", "kill -INT $$", 130},
		{"terminate", "kill -TERM $$", 143},
		{"ordinary exit", "exit 37", 37},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prof := &profile.Profile{Name: "signal", Provider: "test", BasePath: t.TempDir()}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			err := NewRunner(nil).Run(ctx, RunOptions{
				Profile: prof, Provider: &mockProvider{id: "test", defaultBin: shell},
				Args: []string{"-c", tc.script}, UseGlobalEnv: true,
			})
			var exitErr *ExitCodeError
			if !errors.As(err, &exitErr) || exitErr.Code != tc.code || exitErr.NeedsTTY {
				t.Fatalf("Run() = %v, want exit code %d without a TTY error", err, tc.code)
			}
			if prof.IsLocked() {
				t.Fatal("terminated child retained the profile lock")
			}
		})
	}
}

// The synthetic CLI signals its wrapper as soon as it starts, exercising the
// window before Start returns. Use a separate test process so those signals
// cannot reach the parent test runner or another test's signal subscription.
func TestRunForwardsStartupSignals(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix signal forwarding")
	}
	if _, err := osexec.LookPath("sh"); err != nil {
		t.Skip("requires a POSIX shell")
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, sig := range []string{"INT", "TERM"} {
		t.Run(sig, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			child := osexec.CommandContext(ctx, executable, "-test.run=^TestRunSignalHelper$")
			child.Env = append(os.Environ(), "CAAM_TEST_RUN_SIGNAL_HELPER="+sig)
			child.WaitDelay = time.Second
			output, err := child.CombinedOutput()
			if err != nil {
				t.Fatalf("wrapper did not forward %s during startup: %v\n%s", sig, err, output)
			}
		})
	}
}

func TestRunSignalHelper(t *testing.T) {
	sig := os.Getenv("CAAM_TEST_RUN_SIGNAL_HELPER")
	if sig == "" {
		return
	}
	want := 0
	switch sig {
	case "INT":
		want = 130
	case "TERM":
		want = 143
	default:
		t.Fatalf("unexpected helper signal %q", sig)
	}
	shell, err := osexec.LookPath("sh")
	if err != nil {
		t.Fatal(err)
	}
	prof := &profile.Profile{Name: "signal", Provider: "test", BasePath: t.TempDir()}
	// Repeated starts also exercise disposal of the previous subscription.
	// The context kills a child if its startup signal is lost; exec avoids
	// leaving a sleep grandchild behind when the shell receives the signal.
	for attempt := 0; attempt < 4; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := NewRunner(nil).Run(ctx, RunOptions{
			Profile: prof, Provider: &mockProvider{id: "test", defaultBin: shell},
			Args: []string{"-c", "kill -" + sig + " \"$PPID\"; exec sleep 10"}, UseGlobalEnv: true,
		})
		cancel()
		var exitErr *ExitCodeError
		if !errors.As(err, &exitErr) || exitErr.Code != want {
			t.Fatalf("attempt %d: Run() = %v, want exit code %d", attempt, err, want)
		}
		if prof.IsLocked() {
			t.Fatal("signal forwarding retained the profile lock")
		}
	}
}

func TestRun_WorkDirOption(t *testing.T) {
	tmpDir := t.TempDir()
	workDir := t.TempDir()
	prof := &profile.Profile{
		Name:     "test",
		Provider: "test",
		BasePath: tmpDir,
	}

	// Ensure profile directory exists
	if err := os.MkdirAll(prof.BasePath, 0700); err != nil {
		t.Fatalf("Failed to create profile dir: %v", err)
	}

	// Create a marker file in workDir
	markerFile := filepath.Join(workDir, "marker.txt")
	if err := os.WriteFile(markerFile, []byte("test"), 0644); err != nil {
		t.Fatalf("Failed to create marker file: %v", err)
	}

	mock := &mockProvider{
		id:         "test",
		defaultBin: "test", // test -f marker.txt
		envVars:    map[string]string{},
	}

	registry := provider.NewRegistry()
	runner := NewRunner(registry)

	// This will exit 0 if marker.txt exists in workDir, exit 1 otherwise
	err := runner.Run(context.Background(), RunOptions{
		Profile:  prof,
		Provider: mock,
		Args:     []string{"-f", "marker.txt"},
		WorkDir:  workDir,
		NoLock:   true,
	})

	// test -f marker.txt should succeed (exit 0) so no error
	if err != nil {
		t.Errorf("Run() with WorkDir error = %v", err)
	}
}

func TestRun_EnvironmentMerging(t *testing.T) {
	tmpDir := t.TempDir()
	prof := &profile.Profile{
		Name:     "test",
		Provider: "test",
		BasePath: tmpDir,
	}

	// Ensure profile directory exists
	if err := os.MkdirAll(prof.BasePath, 0700); err != nil {
		t.Fatalf("Failed to create profile dir: %v", err)
	}

	// Provider provides PROVIDER_VAR, opts provides CUSTOM_VAR
	mock := &mockProvider{
		id:         "test",
		defaultBin: "sh",
		envVars:    map[string]string{"PROVIDER_VAR": "provider_value"},
	}

	registry := provider.NewRegistry()
	runner := NewRunner(registry)

	// Run a command that checks for our env vars
	// sh -c 'test "$PROVIDER_VAR" = "provider_value" && test "$CUSTOM_VAR" = "custom_value"'
	err := runner.Run(context.Background(), RunOptions{
		Profile:  prof,
		Provider: mock,
		Args:     []string{"-c", `test "$PROVIDER_VAR" = "provider_value" && test "$CUSTOM_VAR" = "custom_value"`},
		Env:      map[string]string{"CUSTOM_VAR": "custom_value"},
		NoLock:   true,
	})

	if err != nil {
		t.Errorf("Environment variables not properly merged: %v", err)
	}
}

func TestRun_EnvironmentOverride(t *testing.T) {
	tmpDir := t.TempDir()
	prof := &profile.Profile{
		Name:     "test",
		Provider: "test",
		BasePath: tmpDir,
	}

	// Ensure profile directory exists
	if err := os.MkdirAll(prof.BasePath, 0700); err != nil {
		t.Fatalf("Failed to create profile dir: %v", err)
	}

	// Provider provides VAR=provider, opts overrides with VAR=custom
	mock := &mockProvider{
		id:         "test",
		defaultBin: "sh",
		envVars:    map[string]string{"VAR": "provider"},
	}

	registry := provider.NewRegistry()
	runner := NewRunner(registry)

	// Custom env should override provider env
	err := runner.Run(context.Background(), RunOptions{
		Profile:  prof,
		Provider: mock,
		Args:     []string{"-c", `test "$VAR" = "custom"`},
		Env:      map[string]string{"VAR": "custom"},
		NoLock:   true,
	})

	if err != nil {
		t.Errorf("Custom env should override provider env: %v", err)
	}
}

func TestRunSelectedCredentialWinsOverAmbientEnvironment(t *testing.T) {
	for _, tc := range []struct {
		name     string
		mode     string
		global   bool
		explicit string
		want     string
	}{
		{"isolated subscription", "oauth", false, "", "selected-file"},
		{"vault file even with same-name API profile", "api-key", true, "", "selected-file"},
		{"documented ambient API key", "api-key", false, "", "ambient-key"},
		{"explicit caller override", "oauth", false, "explicit-key", "explicit-key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			prof := &profile.Profile{Name: "selected", Provider: "claude", AuthMode: tc.mode, BasePath: filepath.Join(root, "profile")}
			configDir := filepath.Join(root, "selected-config")
			if err := os.MkdirAll(configDir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(configDir, ".credentials.json"), []byte("selected-file"), 0600); err != nil {
				t.Fatal(err)
			}
			capture := filepath.Join(root, "native-account")
			t.Setenv("ANTHROPIC_API_KEY", "ambient-key")
			t.Setenv("OPENAI_API_KEY", "unrelated-tool-key")
			t.Setenv("CLAUDE_CONFIG_DIR", configDir)
			t.Setenv("CLAUDE_SECURESTORAGE_CONFIG_DIR", filepath.Join(root, "wrong-securestorage"))
			mock := &mockProvider{id: "claude", defaultBin: "sh", envVars: map[string]string{"HOME": prof.HomePath(), "CLAUDE_CONFIG_DIR": configDir}}
			extra := map[string]string{"CAAM_TEST_ACCOUNT_CAPTURE": capture}
			if tc.explicit != "" {
				extra["ANTHROPIC_API_KEY"] = tc.explicit
			}
			script := `test "$OPENAI_API_KEY" = unrelated-tool-key || exit 8
test -z "${CLAUDE_SECURESTORAGE_CONFIG_DIR+present}" || exit 9
if [ -n "$ANTHROPIC_API_KEY" ]; then
  printf %s "$ANTHROPIC_API_KEY" > "$CAAM_TEST_ACCOUNT_CAPTURE"
else
  cat "$CLAUDE_CONFIG_DIR/.credentials.json" > "$CAAM_TEST_ACCOUNT_CAPTURE"
fi`
			if err := NewRunner(provider.NewRegistry()).Run(context.Background(), RunOptions{
				Profile: prof, Provider: mock, Args: []string{"-c", script}, Env: extra, NoLock: true, UseGlobalEnv: tc.global,
			}); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(capture)
			if err != nil || string(got) != tc.want {
				t.Fatalf("native credential = %q, want %q: %v", got, tc.want, err)
			}
			if os.Getenv("ANTHROPIC_API_KEY") != "ambient-key" {
				t.Fatal("launch mutated parent environment")
			}
		})
	}
}

// Model the native dotenv rule in a real child: the first workspace file fills
// only undefined environment variables, then native auth reads the selected
// key or its canonical home OAuth cache. No provider endpoint is contacted.
func TestGeminiNativeLaunchProcess(t *testing.T) {
	if os.Getenv("CAAM_GEMINI_NATIVE_CHILD") != "1" {
		return
	}
	data, err := os.ReadFile(".env")
	if err != nil {
		os.Exit(31)
	}
	values, err := authfile.ParseGeminiEnv(data)
	if err != nil {
		os.Exit(32)
	}
	for key, value := range values {
		if _, defined := os.LookupEnv(key); !defined {
			_ = os.Setenv(key, value)
		}
	}
	report := map[string]string{}
	for _, key := range []string{"GEMINI_API_KEY", "GOOGLE_GENAI_USE_GCA", "GOOGLE_GENAI_USE_VERTEXAI", "GOOGLE_CLOUD_ACCESS_TOKEN", "GOOGLE_APPLICATION_CREDENTIALS", "GEMINI_FORCE_ENCRYPTED_FILE_STORAGE", "GEMINI_CLI_CUSTOM_HEADERS", "GOOGLE_CLOUD_PROJECT", "EDITOR", "ANTHROPIC_API_KEY"} {
		report[key] = os.Getenv(key)
	}
	if os.Getenv("GOOGLE_GENAI_USE_GCA") == "true" {
		cache, err := os.ReadFile(filepath.Join(os.Getenv("GEMINI_CLI_HOME"), ".gemini", "oauth_creds.json"))
		if err != nil {
			os.Exit(33)
		}
		var grant struct {
			Access string `json:"access_token"`
		}
		if json.Unmarshal(cache, &grant) != nil || grant.Access == "" {
			os.Exit(34)
		}
		report["grant"] = grant.Access
	} else {
		report["grant"] = os.Getenv("GEMINI_API_KEY")
	}
	encoded, _ := json.Marshal(report)
	if os.WriteFile(os.Getenv("CAAM_GEMINI_LAUNCH_CAPTURE"), encoded, 0600) != nil {
		os.Exit(35)
	}
	os.Exit(0)
}

func setupGeminiNativeRunner(t *testing.T, mode string) (RunOptions, string, string) {
	t.Helper()
	root := t.TempDir()
	t.Setenv("HOME", filepath.Join(root, "home"))
	t.Setenv("CAAM_HOME", filepath.Join(root, "caam"))
	t.Setenv("GEMINI_HOME", "")
	t.Setenv("GEMINI_CLI_HOME", filepath.Join(root, "native"))
	t.Setenv("GEMINI_CLI_SYSTEM_SETTINGS_PATH", filepath.Join(root, "system", "settings.json"))
	t.Setenv("GEMINI_CLI_SYSTEM_DEFAULTS_PATH", "")
	for _, key := range []string{"GEMINI_API_KEY", "GOOGLE_CLOUD_ACCESS_TOKEN", "GOOGLE_APPLICATION_CREDENTIALS", "GEMINI_CLI_CUSTOM_HEADERS"} {
		t.Setenv(key, "synthetic-ambient")
	}
	t.Setenv("GEMINI_FORCE_ENCRYPTED_FILE_STORAGE", "true")
	t.Setenv("ANTHROPIC_API_KEY", "unrelated-tool-key")
	t.Setenv("EDITOR", "selected-editor")
	dir := filepath.Join(root, "native", ".gemini")
	writeSmartSwitchFile(t, filepath.Join(dir, "settings.json"), []byte(`{"security":{"auth":{"selectedType":"`+mode+`"}}}`))
	writeSmartSwitchFile(t, filepath.Join(dir, "oauth_creds.json"), []byte(`{"access_token":"synthetic-selected-oauth","refresh_token":"synthetic-selected-refresh"}`))
	dotenv := "GOOGLE_CLOUD_PROJECT=selected-project\n"
	if mode == "gemini-api-key" {
		dotenv += "GEMINI_API_KEY=synthetic-selected-key\n"
	}
	writeSmartSwitchFile(t, filepath.Join(dir, ".env"), []byte(dotenv))
	workDir := filepath.Join(root, "project")
	writeSmartSwitchFile(t, filepath.Join(workDir, ".env"), []byte("GEMINI_API_KEY=synthetic-project-key\nGOOGLE_CLOUD_ACCESS_TOKEN=synthetic-project-token\nGOOGLE_APPLICATION_CREDENTIALS=/project/adc\nGOOGLE_GENAI_USE_VERTEXAI=true\nGEMINI_FORCE_ENCRYPTED_FILE_STORAGE=true\nGOOGLE_CLOUD_PROJECT=wrong-project\nEDITOR=wrong-editor\n"))
	capture := filepath.Join(root, "child-account.json")
	opts := RunOptions{
		Profile:  &profile.Profile{Name: "selected", Provider: "gemini"},
		Provider: &mockProvider{id: "gemini", defaultBin: os.Args[0]},
		Args:     []string{"-test.run=^TestGeminiNativeLaunchProcess$"},
		WorkDir:  workDir, UseGlobalEnv: true,
		Env: map[string]string{"CAAM_GEMINI_NATIVE_CHILD": "1", "CAAM_GEMINI_LAUNCH_CAPTURE": capture},
	}
	return opts, capture, dir
}

type geminiCommandMutationProvider struct {
	*mockProvider
	mutate func()
}

func (p *geminiCommandMutationProvider) DefaultBin() string {
	p.mutate()
	return p.mockProvider.DefaultBin()
}

func TestGlobalGeminiRunnersUseSelectedNativeGrant(t *testing.T) {
	for _, smart := range []bool{false, true} {
		for _, mode := range []string{"gemini-api-key", "oauth-personal"} {
			t.Run(fmt.Sprintf("smart=%v/%s", smart, mode), func(t *testing.T) {
				if smart && runtime.GOOS == "windows" {
					t.Skip("native PTY is not supported on Windows")
				}
				opts, capture, _ := setupGeminiNativeRunner(t, mode)
				runner := NewRunner(provider.NewRegistry())
				var err error
				if smart {
					err = NewSmartRunner(runner, SmartRunnerOptions{}).Run(context.Background(), opts)
				} else {
					err = runner.Run(context.Background(), opts)
				}
				if err != nil {
					t.Fatal(err)
				}
				data, err := os.ReadFile(capture)
				if err != nil {
					t.Fatal(err)
				}
				var report map[string]string
				if err := json.Unmarshal(data, &report); err != nil {
					t.Fatal(err)
				}
				want := "synthetic-selected-key"
				if mode == "oauth-personal" {
					want = "synthetic-selected-oauth"
				}
				if report["grant"] != want || report["GOOGLE_CLOUD_PROJECT"] != "selected-project" || report["EDITOR"] != "selected-editor" || report["ANTHROPIC_API_KEY"] != "unrelated-tool-key" {
					t.Fatal("native child used a project or ambient account instead of the selected grant")
				}
				for _, key := range []string{"GOOGLE_CLOUD_ACCESS_TOKEN", "GOOGLE_APPLICATION_CREDENTIALS", "GEMINI_CLI_CUSTOM_HEADERS"} {
					if report[key] != "" {
						t.Errorf("native child retained competing authentication %s", key)
					}
				}
				if report["GOOGLE_GENAI_USE_VERTEXAI"] != "false" || report["GEMINI_FORCE_ENCRYPTED_FILE_STORAGE"] != "false" {
					t.Fatal("native child selected an uncaptured credential backend")
				}
			})
		}
	}
}

func TestGlobalGeminiRunnersRefuseChangedLaunchSources(t *testing.T) {
	for _, smart := range []bool{false, true} {
		for _, source := range []string{"credential", "workspace policy"} {
			t.Run(fmt.Sprintf("smart=%v/%s", smart, source), func(t *testing.T) {
				if smart && runtime.GOOS == "windows" {
					t.Skip("native PTY is not supported on Windows")
				}
				opts, capture, dir := setupGeminiNativeRunner(t, "gemini-api-key")
				changedPath, changed := filepath.Join(dir, ".env"), "GEMINI_API_KEY=synthetic-independent\n"
				if source == "workspace policy" {
					changedPath = filepath.Join(opts.WorkDir, ".gemini", "settings.json")
					changed = `{"security":{"auth":{"useExternal":true}}}`
				}
				opts.Provider = &geminiCommandMutationProvider{mockProvider: opts.Provider.(*mockProvider), mutate: func() {
					writeSmartSwitchFile(t, changedPath, []byte(changed))
				}}
				runner := NewRunner(provider.NewRegistry())
				var err error
				if smart {
					err = NewSmartRunner(runner, SmartRunnerOptions{}).Run(context.Background(), opts)
				} else {
					err = runner.Run(context.Background(), opts)
				}
				if err == nil {
					t.Fatal("changed native launch source was accepted")
				}
				if _, err := os.Stat(capture); !os.IsNotExist(err) {
					t.Fatal("native child started after its authentication source changed")
				}
				got, err := os.ReadFile(changedPath)
				if err != nil || string(got) != changed {
					t.Fatal("refused launch overwrote independent authentication changes")
				}
			})
		}
	}
}

func TestNativeRunnersRefuseRenewalConsumedAfterSelection(t *testing.T) {
	for _, smart := range []bool{false, true} {
		t.Run(fmt.Sprintf("smart=%v", smart), func(t *testing.T) {
			if smart && runtime.GOOS == "windows" {
				t.Skip("native PTY is not supported on Windows")
			}
			opts, capture, dir := setupGeminiNativeRunner(t, "oauth-personal")
			const grant = `{"access_token":"synthetic-selected-oauth","refresh_token":"synthetic-selected-renewal","client_id":"synthetic-client","client_secret":"synthetic-secret"}`
			writeSmartSwitchFile(t, filepath.Join(dir, "oauth_creds.json"), []byte(grant))
			vault := authfile.NewVault(filepath.Join(t.TempDir(), "vault"))
			fileSet := authfile.GeminiAuthFiles()
			if err := vault.Backup(fileSet, "selected"); err != nil {
				t.Fatal(err)
			}
			selector := rotation.NewSelector(rotation.AlgorithmRoundRobin, nil, nil)
			selector.SetVaultPath(vault.BasePath())
			selected, err := selector.SelectNative(context.Background(), fileSet, "selected")
			if err != nil {
				t.Fatal(err)
			}
			opts.NativeSelection = selected
			receipt, err := vault.RenewalReceiptPath("gemini", "synthetic-client", "synthetic-selected-renewal")
			if err != nil {
				t.Fatal(err)
			}
			opts.Provider = &geminiCommandMutationProvider{mockProvider: opts.Provider.(*mockProvider), mutate: func() {
				writeSmartSwitchFile(t, receipt, []byte(authfile.ConsumedRenewalReceipt))
			}}
			runner := NewRunner(provider.NewRegistry())
			if smart {
				err = NewSmartRunner(runner, SmartRunnerOptions{}).Run(context.Background(), opts)
			} else {
				err = runner.Run(context.Background(), opts)
			}
			if !errors.Is(err, authfile.ErrConsumedRenewalToken) {
				t.Fatalf("consumed native grant passed the final launch guard: %v", err)
			}
			if _, err := os.Stat(capture); !os.IsNotExist(err) {
				t.Fatal("native child started with a consumed renewal token")
			}
			data, err := os.ReadFile(filepath.Join(dir, "oauth_creds.json"))
			if err != nil || string(data) != grant {
				t.Fatal("refused native launch changed the selected grant")
			}
		})
	}
}

func TestIsolatedRenewalLaunchProcess(t *testing.T) {
	if os.Getenv("CAAM_ISOLATED_RENEWAL_CHILD") != "1" {
		return
	}
	if os.WriteFile(os.Getenv("CAAM_ISOLATED_RENEWAL_CAPTURE"), []byte("started"), 0600) != nil {
		os.Exit(41)
	}
	os.Exit(0)
}

func setupIsolatedRenewalRunner(t *testing.T, tool string) (RunOptions, string, string) {
	t.Helper()
	root := t.TempDir()
	t.Setenv("CAAM_HOME", filepath.Join(root, "caam"))
	store := profile.NewStore(filepath.Join(root, "profiles"))
	prof, err := store.Create(tool, "isolated", "oauth")
	if err != nil {
		t.Fatal(err)
	}
	dir, filename := prof.CodexHomePath(), "auth.json"
	env := map[string]string{"HOME": prof.HomePath(), "CODEX_HOME": dir}
	if tool == "gemini" {
		dir, filename = filepath.Join(prof.HomePath(), ".gemini"), "oauth_creds.json"
		env = map[string]string{"HOME": prof.HomePath(), "GEMINI_HOME": dir, "GEMINI_CLI_HOME": prof.HomePath(), "GOOGLE_GENAI_USE_GCA": "true"}
	}
	source := filepath.Join(dir, filename)
	writeSmartSwitchFile(t, source, []byte(`{"access_token":"synthetic-isolated-access","refresh_token":"synthetic-isolated-renewal","client_id":"synthetic-client","client_secret":"synthetic-secret"}`))
	marker := filepath.Join(root, "child-started")
	return RunOptions{
		Profile: prof, Provider: &mockProvider{id: tool, defaultBin: os.Args[0], envVars: env},
		Args:  []string{"-test.run=^TestIsolatedRenewalLaunchProcess$"},
		Env:   map[string]string{"CAAM_ISOLATED_RENEWAL_CHILD": "1", "CAAM_ISOLATED_RENEWAL_CAPTURE": marker},
		Vault: authfile.NewVault(filepath.Join(root, "custom-vault")),
	}, source, marker
}

func writeIsolatedRenewalReceipt(t *testing.T, vault *authfile.Vault, tool string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(vault.BasePath(), tool), 0700); err != nil {
		t.Fatal(err)
	}
	client := authfile.CodexOAuthClientID
	if tool == "gemini" {
		client = "synthetic-client"
	}
	path, err := vault.RenewalReceiptPath(tool, client, "synthetic-isolated-renewal")
	if err != nil {
		t.Fatal(err)
	}
	writeSmartSwitchFile(t, path, []byte(authfile.ConsumedRenewalReceipt))
}

func TestIsolatedRunnersRefuseConsumedRenewalBeforeChildStart(t *testing.T) {
	for _, tool := range []string{"codex", "gemini"} {
		for _, smart := range []bool{false, true} {
			for _, noLock := range []bool{false, true} {
				for _, moment := range []string{"before preparation", "during command preparation"} {
					t.Run(fmt.Sprintf("%s/smart=%v/noLock=%v/%s", tool, smart, noLock, moment), func(t *testing.T) {
						if smart && runtime.GOOS == "windows" {
							t.Skip("native PTY is not supported on Windows")
						}
						opts, source, marker := setupIsolatedRenewalRunner(t, tool)
						opts.NoLock = noLock
						vault := opts.Vault
						smartOptions := SmartRunnerOptions{}
						if noLock {
							opts.Vault = nil
							if smart {
								// An existing SmartRunner custom vault remains the
								// source of receipts when run options omit it.
								smartOptions.Vault = vault
							} else {
								vault = authfile.NewVault(authfile.DefaultVaultPath())
							}
						}
						before, err := os.ReadFile(source)
						if err != nil {
							t.Fatal(err)
						}
						prepared := false
						if moment == "before preparation" {
							writeIsolatedRenewalReceipt(t, vault, tool)
						} else {
							opts.Provider = &geminiCommandMutationProvider{mockProvider: opts.Provider.(*mockProvider), mutate: func() {
								prepared = true
								writeIsolatedRenewalReceipt(t, vault, tool)
							}}
						}
						runner := NewRunner(provider.NewRegistry())
						if smart {
							err = NewSmartRunner(runner, smartOptions).Run(context.Background(), opts)
						} else {
							err = runner.Run(context.Background(), opts)
						}
						if !errors.Is(err, authfile.ErrConsumedRenewalToken) {
							t.Fatalf("isolated consumed grant reached launch: %v", err)
						}
						if moment == "during command preparation" && !prepared {
							t.Fatal("fixture did not reach final launch admission")
						}
						if _, err := os.Stat(marker); !os.IsNotExist(err) {
							t.Fatal("child started with a locally consumed isolated grant")
						}
						if after, err := os.ReadFile(source); err != nil || string(after) != string(before) {
							t.Fatal("refused launch changed recoverable credentials")
						}
						if opts.Profile.IsLocked() {
							t.Fatal("refused launch retained a session lock")
						}
					})
				}
			}
		}
	}
}

func TestIsolatedRenewalAdmissionUsesSelectedSource(t *testing.T) {
	for _, scenario := range []string{"other vault", "different isolated grant", "selected Codex key", "Gemini key", "Gemini Vertex", "Gemini forced OAuth", "Gemini cleared override", "Gemini legacy cache", "Gemini embedded cache", "first login", "missing registration", "transient profile", "changed source", "changed registration"} {
		t.Run(scenario, func(t *testing.T) {
			tool := "codex"
			if strings.HasPrefix(scenario, "Gemini") {
				tool = "gemini"
			}
			opts, source, _ := setupIsolatedRenewalRunner(t, tool)
			mock := opts.Provider.(*mockProvider)
			blocked := false
			writeReceipt := true
			switch scenario {
			case "other vault":
				writeIsolatedRenewalReceipt(t, authfile.NewVault(authfile.DefaultVaultPath()), tool)
				writeReceipt = false
			case "different isolated grant":
				writeSmartSwitchFile(t, source, []byte(`{"access_token":"synthetic-independent-access","refresh_token":"synthetic-independent-renewal"}`))
			case "selected Codex key":
				writeSmartSwitchFile(t, source, []byte(`{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-selected-key","tokens":{"access_token":"synthetic-unused","refresh_token":"synthetic-isolated-renewal"}}`))
			case "Gemini key", "Gemini Vertex", "Gemini forced OAuth", "Gemini cleared override":
				opts.Profile.AuthMode = "api-key"
				mock.envVars["GOOGLE_GENAI_USE_GCA"] = "false"
				mock.envVars["GEMINI_API_KEY"] = "synthetic-selected-key"
				if scenario == "Gemini Vertex" {
					opts.Profile.AuthMode = "vertex-adc"
					mock.envVars["GOOGLE_GENAI_USE_VERTEXAI"] = "true"
				}
				if scenario == "Gemini forced OAuth" {
					opts.Env["GOOGLE_GENAI_USE_GCA"] = "true"
					blocked = true
				}
				if scenario == "Gemini cleared override" {
					opts.Env["GEMINI_API_KEY"] = ""
					blocked = true
				}
				if err := opts.Profile.Save(); err != nil {
					t.Fatal(err)
				}
			case "Gemini legacy cache":
				if err := os.Rename(source, filepath.Join(filepath.Dir(source), "oauth_credentials.json")); err != nil {
					t.Fatal(err)
				}
				blocked = true
			case "Gemini embedded cache":
				data, err := os.ReadFile(source)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(source, source+".preserved"); err != nil {
					t.Fatal(err)
				}
				writeSmartSwitchFile(t, filepath.Join(filepath.Dir(source), "settings.json"), []byte(`{"oauth":`+string(data)+`}`))
				blocked = true
			case "first login":
				if err := os.Rename(source, source+".preserved"); err != nil {
					t.Fatal(err)
				}
				writeReceipt = false
			case "missing registration":
				if err := os.Rename(opts.Profile.MetaPath(), opts.Profile.MetaPath()+".preserved"); err != nil {
					t.Fatal(err)
				}
				writeReceipt = false
			case "transient profile":
				opts.Profile = &profile.Profile{Name: "in-memory", Provider: tool, AuthMode: "oauth", BasePath: t.TempDir()}
				mock.envVars["HOME"], mock.envVars["CODEX_HOME"] = opts.Profile.HomePath(), opts.Profile.CodexHomePath()
				writeReceipt = false
			case "changed source", "changed registration":
				writeReceipt = false
			}
			if writeReceipt {
				writeIsolatedRenewalReceipt(t, opts.Vault, tool)
			}
			environment, err := provider.ProfileEnvironment(context.Background(), opts.Provider, opts.Profile)
			if err != nil {
				t.Fatal(err)
			}
			check, err := captureIsolatedRenewal(opts, provider.MergeEnvironment(os.Environ(), environment, opts.Env))
			if scenario == "missing registration" {
				if err == nil || !strings.Contains(err.Error(), "registration disappeared") {
					t.Fatalf("removed registered profile remained launchable: %v", err)
				}
				return
			}
			if blocked {
				if !errors.Is(err, authfile.ErrConsumedRenewalToken) {
					t.Fatalf("selected copied grant was not fenced: %v", err)
				}
				return
			}
			if err != nil || check == nil {
				t.Fatalf("unselected or missing grant blocked launch: %v", err)
			}
			if scenario == "changed source" {
				writeSmartSwitchFile(t, source, []byte(`{"access_token":"synthetic-replaced","refresh_token":"synthetic-replaced"}`))
			} else if scenario == "changed registration" {
				opts.Profile.AuthMode = "api-key"
				if err := opts.Profile.Save(); err != nil {
					t.Fatal(err)
				}
			}
			err = check()
			changed := scenario == "changed source" || scenario == "changed registration"
			if (err != nil) != changed {
				t.Fatalf("source-bound admission outcome: %v", err)
			}
			if scenario == "first login" {
				if _, err := os.Stat(opts.Vault.BasePath()); !os.IsNotExist(err) {
					t.Fatal("first-login admission created a vault or receipt")
				}
			}
		})
	}
}

func TestIsolatedRunnerFirstLoginRemainsLaunchable(t *testing.T) {
	for _, tool := range []string{"codex", "gemini"} {
		t.Run(tool, func(t *testing.T) {
			opts, source, marker := setupIsolatedRenewalRunner(t, tool)
			if err := os.Rename(source, source+".preserved"); err != nil {
				t.Fatal(err)
			}
			if err := NewRunner(provider.NewRegistry()).Run(context.Background(), opts); err != nil {
				t.Fatalf("new registered profile could not start native login: %v", err)
			}
			if data, err := os.ReadFile(marker); err != nil || string(data) != "started" {
				t.Fatalf("first-login child did not start: %v", err)
			}
			if _, err := os.Stat(opts.Vault.BasePath()); !os.IsNotExist(err) {
				t.Fatal("first login created receipt metadata")
			}
		})
	}
}

func TestIsolatedRenewalAdmissionBindsAdoptedHome(t *testing.T) {
	opts, source, _ := setupIsolatedRenewalRunner(t, "codex")
	home := opts.Profile.CodexHomePath()
	adopted := filepath.Join(t.TempDir(), "adopted")
	if err := os.Rename(home, adopted); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(adopted, home); err != nil {
		t.Skipf("directory links unavailable: %v", err)
	}
	environment, err := provider.ProfileEnvironment(context.Background(), opts.Provider, opts.Profile)
	if err != nil {
		t.Fatal(err)
	}
	check, err := captureIsolatedRenewal(opts, provider.MergeEnvironment(os.Environ(), environment, opts.Env))
	if err != nil || check == nil {
		t.Fatalf("stable adopted home was refused: %v", err)
	}
	if err := check(); err != nil {
		t.Fatalf("stable adopted home failed its recheck: %v", err)
	}
	other := t.TempDir()
	data, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	writeSmartSwitchFile(t, filepath.Join(other, "auth.json"), data)
	if err := os.Rename(home, home+".preserved-link"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, home); err != nil {
		t.Fatal(err)
	}
	if err := check(); err == nil {
		t.Fatal("retargeted adopted home passed source-bound launch admission")
	}
}

func TestRunReloadsImportedAuthModeAfterLock(t *testing.T) {
	for _, smart := range []bool{false, true} {
		t.Run(map[bool]string{false: "basic", true: "smart"}[smart], func(t *testing.T) {
			store := profile.NewStore(t.TempDir())
			stale, err := store.Create("codex", "work", "api-key")
			if err != nil {
				t.Fatal(err)
			}
			stale.AccountLabel = "replaced account"
			stale.Tags = []string{"previous"}
			stale.Metadata["previous-setting"] = "removed by import"
			if err := stale.Save(); err != nil {
				t.Fatal(err)
			}
			// The caller has already selected this profile when an import publishes a
			// different credential mode. Run must use the now-locked replacement.
			const imported = `{"access_token":"synthetic-imported-oauth","refresh_token":"synthetic-imported-renewal"}`
			_, err = store.Import(context.Background(), "codex", "work", "oauth", true, func(current *profile.Profile) error {
				current.Description = "published OAuth account"
				return os.WriteFile(filepath.Join(current.CodexHomePath(), "auth.json"), []byte(imported), 0600)
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("OPENAI_API_KEY", "synthetic-ambient-key")
			t.Setenv("CODEX_API_KEY", "synthetic-ambient-key")
			t.Setenv("OPENAI_BASE_URL", "https://synthetic.invalid")
			t.Setenv("CODEX_SQLITE_HOME", "host-state")
			t.Setenv("CODEX_ACCESS_TOKEN", "synthetic-ambient-token")
			t.Setenv("OPENAI_FEDERATION_RULE_ID", "synthetic-ambient-rule")
			t.Setenv("OPENAI_IDENTITY_TOKEN_FILE", filepath.Join(t.TempDir(), "missing-identity-token"))
			t.Setenv("OPENAI_WORKLOAD_IDENTITY_CONTEXT", `{"task_id":"ambient-task"}`)
			t.Setenv("GEMINI_API_KEY", "unrelated-synthetic")
			capture := filepath.Join(t.TempDir(), "native-account")
			prov := &preparingProvider{
				mockProvider: mockProvider{id: "codex", defaultBin: "sh", envVars: map[string]string{"CODEX_HOME": stale.CodexHomePath()}},
				prepare: func(current *profile.Profile) error {
					if current.AuthMode != "oauth" || current.Description != "published OAuth account" || !current.IsLocked() {
						return errors.New("launch preparation received stale or unlocked metadata")
					}
					return nil
				},
			}
			script := `test -z "$OPENAI_API_KEY$CODEX_API_KEY$OPENAI_BASE_URL" || exit 8
test -z "${CODEX_SQLITE_HOME+present}" || exit 11
test -z "${CODEX_ACCESS_TOKEN+present}${OPENAI_FEDERATION_RULE_ID+present}${OPENAI_IDENTITY_TOKEN_FILE+present}${OPENAI_WORKLOAD_IDENTITY_CONTEXT+present}" || exit 9
test "$GEMINI_API_KEY" = unrelated-synthetic || exit 10
cat "$CODEX_HOME/auth.json" > "$CAAM_TEST_ACCOUNT_CAPTURE"`
			runner := NewRunner(provider.NewRegistry())
			run := runner.Run
			if smart {
				run = NewSmartRunner(runner, SmartRunnerOptions{}).Run
			}
			if err := run(context.Background(), RunOptions{
				Profile: stale, Provider: prov, Args: []string{"-c", script}, Env: map[string]string{"CAAM_TEST_ACCOUNT_CAPTURE": capture},
			}); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(capture)
			if err != nil || string(got) != imported {
				t.Fatalf("native process did not use the published account: %q, %v", got, err)
			}
			current, err := store.Load("codex", "work")
			if err != nil || current.AuthMode != "oauth" || stale.AuthMode != "oauth" || current.IsLocked() || prov.called != 1 {
				t.Fatalf("run restored stale metadata or retained its lock: %+v, %v", current, err)
			}
			if current.AccountLabel != "" || len(current.Tags) != 0 || current.Metadata["previous-setting"] != "" {
				t.Fatalf("run resurrected deleted profile metadata: %+v", current)
			}
			if os.Getenv("CODEX_ACCESS_TOKEN") != "synthetic-ambient-token" {
				t.Fatal("launch mutated the parent credential environment")
			}
		})
	}
}

func TestRunRejectsChangedRegisteredIdentity(t *testing.T) {
	for _, smart := range []bool{false, true} {
		t.Run(map[bool]string{false: "basic", true: "smart"}[smart], func(t *testing.T) {
			for _, change := range []string{"name", "provider", "path", "malformed"} {
				t.Run(change, func(t *testing.T) {
					store := profile.NewStore(t.TempDir())
					selected, err := store.Create("codex", "work", "oauth")
					if err != nil {
						t.Fatal(err)
					}
					current := *selected
					switch change {
					case "name":
						current.Name = "other-account"
					case "provider":
						current.Provider = "gemini"
					case "path":
						current.BasePath = t.TempDir()
					}
					body, err := json.Marshal(current)
					if err != nil {
						t.Fatal(err)
					}
					if change == "malformed" {
						body = []byte("{invalid")
					}
					if err := os.WriteFile(selected.MetaPath(), body, 0600); err != nil {
						t.Fatal(err)
					}
					prov := &preparingProvider{mockProvider: mockProvider{id: "codex", defaultBin: "false"}, prepare: func(*profile.Profile) error { return nil }}
					runner := NewRunner(provider.NewRegistry())
					run := runner.Run
					if smart {
						run = NewSmartRunner(runner, SmartRunnerOptions{}).Run
					}
					err = run(context.Background(), RunOptions{Profile: selected, Provider: prov})
					if err == nil || !strings.Contains(err.Error(), "reload locked profile") || prov.called != 0 || selected.IsLocked() {
						t.Fatalf("changed registered identity reached preparation or kept a lock: %v, calls=%d", err, prov.called)
					}
				})
			}
		})
	}
}

func TestRunPreservesLockedTransientAuthMode(t *testing.T) {
	for _, smart := range []bool{false, true} {
		t.Run(map[bool]string{false: "basic", true: "smart"}[smart], func(t *testing.T) {
			t.Setenv("OPENAI_API_KEY", "synthetic-explicit-api-mode")
			t.Setenv("CODEX_ACCESS_TOKEN", "synthetic-ambient-token")
			t.Setenv("OPENAI_FEDERATION_RULE_ID", "synthetic-ambient-rule")
			t.Setenv("OPENAI_IDENTITY_TOKEN_FILE", filepath.Join(t.TempDir(), "missing-identity-token"))
			t.Setenv("OPENAI_WORKLOAD_IDENTITY_CONTEXT", `{"task_id":"ambient-task"}`)
			transient := &profile.Profile{Name: "ephemeral", Provider: "codex", AuthMode: "api-key", BasePath: t.TempDir()}
			prov := &mockProvider{id: "codex", defaultBin: "sh"}
			runner := NewRunner(provider.NewRegistry())
			run := runner.Run
			if smart {
				run = NewSmartRunner(runner, SmartRunnerOptions{}).Run
			}
			if err := run(context.Background(), RunOptions{
				Profile: transient, Provider: prov, Args: []string{"-c", `test "$OPENAI_API_KEY" = synthetic-explicit-api-mode || exit 8
test -z "${CODEX_ACCESS_TOKEN+present}${OPENAI_FEDERATION_RULE_ID+present}${OPENAI_IDENTITY_TOKEN_FILE+present}${OPENAI_WORKLOAD_IDENTITY_CONTEXT+present}"`},
			}); err != nil {
				t.Fatal(err)
			}
			if transient.AuthMode != "api-key" || transient.IsLocked() {
				t.Fatal("transient profile configuration or lock lifecycle changed")
			}
		})
	}
}

func TestRunCodexExplicitCredentialEnvironment(t *testing.T) {
	for _, smart := range []bool{false, true} {
		for _, global := range []bool{false, true} {
			t.Run(fmt.Sprintf("smart=%v/global=%v", smart, global), func(t *testing.T) {
				prof := &profile.Profile{Name: "selected", Provider: "codex", AuthMode: "oauth", BasePath: t.TempDir()}
				explicit := map[string]string{
					"CODEX_ACCESS_TOKEN":               "synthetic-explicit-token",
					"OPENAI_FEDERATION_RULE_ID":        "synthetic-explicit-rule",
					"OPENAI_IDENTITY_TOKEN_FILE":       filepath.Join(t.TempDir(), "explicit-identity-token"),
					"OPENAI_WORKLOAD_IDENTITY_CONTEXT": `{"task_id":"explicit-task"}`,
				}
				for key := range explicit {
					t.Setenv(key, "synthetic-ambient")
				}
				t.Setenv("GEMINI_API_KEY", "unrelated-synthetic")
				prov := &mockProvider{id: "codex", defaultBin: "sh"}
				runner := NewRunner(provider.NewRegistry())
				run := runner.Run
				if smart {
					run = NewSmartRunner(runner, SmartRunnerOptions{}).Run
				}
				// Positional arguments carry the expectations independently of
				// the child's environment and avoid shell quoting of file paths.
				script := `test "$CODEX_ACCESS_TOKEN" = "$1" &&
test "$OPENAI_FEDERATION_RULE_ID" = "$2" &&
test "$OPENAI_IDENTITY_TOKEN_FILE" = "$3" &&
test "$OPENAI_WORKLOAD_IDENTITY_CONTEXT" = "$4" &&
test "$GEMINI_API_KEY" = unrelated-synthetic`
				if err := run(context.Background(), RunOptions{
					Profile: prof, Provider: prov, Env: explicit, NoLock: true, UseGlobalEnv: global,
					Args: []string{"-c", script, "credential-check", explicit["CODEX_ACCESS_TOKEN"], explicit["OPENAI_FEDERATION_RULE_ID"], explicit["OPENAI_IDENTITY_TOKEN_FILE"], explicit["OPENAI_WORKLOAD_IDENTITY_CONTEXT"]},
				}); err != nil {
					t.Fatal(err)
				}
				for key := range explicit {
					if os.Getenv(key) != "synthetic-ambient" {
						t.Errorf("launch mutated parent %s", key)
					}
				}
			})
		}
	}
}

func TestRunGlobalEnvironmentDoesNotOwnIsolatedProfile(t *testing.T) {
	for _, smart := range []bool{false, true} {
		t.Run(map[bool]string{false: "basic", true: "smart"}[smart], func(t *testing.T) {
			for _, state := range []string{"missing", "existing", "locked", "command fails"} {
				t.Run(state, func(t *testing.T) {
					store := profile.NewStore(t.TempDir())
					prof := &profile.Profile{Name: "work", Provider: "codex", BasePath: store.ProfilePath("codex", "work")}
					var paths []string
					if state != "missing" {
						var err error
						prof, err = store.Create("codex", "work", "api-key")
						if err != nil {
							t.Fatal(err)
						}
						prof.AccountLabel = "separate-isolated-account"
						prof.LastUsedAt = time.Unix(1000, 0).UTC()
						prof.LastSessionID = "isolated-session"
						prof.LastSessionTS = prof.LastUsedAt
						if err := prof.Save(); err != nil {
							t.Fatal(err)
						}
						authPath := filepath.Join(prof.CodexHomePath(), "auth.json")
						if err := os.WriteFile(authPath, []byte(`{"OPENAI_API_KEY":"synthetic-isolated-key"}`), 0600); err != nil {
							t.Fatal(err)
						}
						paths = []string{prof.MetaPath(), authPath}
						if state == "locked" {
							if err := prof.LockWithCleanup(); err != nil {
								t.Fatal(err)
							}
							t.Cleanup(func() { _ = prof.Unlock() })
							paths = append(paths, prof.LockPath())
						}
					}
					before, err := json.Marshal(prof)
					if err != nil {
						t.Fatal(err)
					}
					contents := make(map[string]string)
					stats := make(map[string]os.FileInfo)
					for _, path := range paths {
						data, err := os.ReadFile(path)
						if err != nil {
							t.Fatal(err)
						}
						contents[path] = string(data)
						stats[path], err = os.Stat(path)
						if err != nil {
							t.Fatal(err)
						}
					}
					marker := filepath.Join(t.TempDir(), "native-child")
					t.Setenv("CODEX_SQLITE_HOME", "native-state")
					script := `test "$CODEX_SQLITE_HOME" = native-state || exit 24
printf 'launched' > "$CAAM_TEST_GLOBAL_CHILD"
printf '%s\n' 'To continue this session, run codex resume 12345678-1234-1234-1234-123456789abc'`
					if state == "command fails" {
						script += "\nexit 23"
					}
					prov := &mockProvider{id: "codex", defaultBin: "sh", envErr: errors.New("isolated environment must not be read")}
					runner := NewRunner(provider.NewRegistry())
					run := runner.Run
					if smart {
						run = NewSmartRunner(runner, SmartRunnerOptions{}).Run
					}
					// Leave NoLock false: a global run must not acquire, reload, or
					// release the same-named isolated account's lock.
					err = run(context.Background(), RunOptions{
						Profile: prof, Provider: prov, UseGlobalEnv: true,
						Args: []string{"-c", script}, Env: map[string]string{"CAAM_TEST_GLOBAL_CHILD": marker},
					})
					if state == "command fails" {
						var exitErr *ExitCodeError
						if !errors.As(err, &exitErr) || exitErr.Code != 23 {
							t.Fatalf("global child exit changed: %v", err)
						}
					} else if err != nil {
						t.Fatal(err)
					}
					if data, err := os.ReadFile(marker); err != nil || string(data) != "launched" {
						t.Fatalf("global child did not run: %q, %v", data, err)
					}
					after, err := json.Marshal(prof)
					if err != nil || string(before) != string(after) {
						t.Fatalf("global run changed isolated metadata in memory: %s, %v", after, err)
					}
					for _, path := range paths {
						data, err := os.ReadFile(path)
						if err != nil || string(data) != contents[path] {
							t.Fatalf("global run changed isolated file %s: %v", path, err)
						}
						info, err := os.Stat(path)
						if err != nil {
							t.Fatal(err)
						}
						if !os.SameFile(stats[path], info) || stats[path].Mode() != info.Mode() || !stats[path].ModTime().Equal(info.ModTime()) {
							t.Fatalf("global run replaced or touched isolated file %s", path)
						}
					}
					if state == "missing" {
						if _, err := os.Lstat(prof.BasePath); !os.IsNotExist(err) {
							t.Fatalf("global run created an isolated profile directory: %v", err)
						}
						profiles, err := store.List("codex")
						if err != nil || len(profiles) != 0 {
							t.Fatalf("global run registered an isolated profile: %v, %v", profiles, err)
						}
						if _, err := store.Create("codex", "work", "oauth"); err != nil {
							t.Fatalf("global run blocked later isolated enrollment: %v", err)
						}
					}
				})
			}
		})
	}
}

func TestRun_ProfileMetadataUpdated(t *testing.T) {
	tmpDir := t.TempDir()
	prof := &profile.Profile{
		Name:     "test",
		Provider: "test",
		BasePath: tmpDir,
	}

	// Ensure profile directory exists
	if err := os.MkdirAll(prof.BasePath, 0700); err != nil {
		t.Fatalf("Failed to create profile dir: %v", err)
	}

	beforeRun := time.Now()

	mock := &mockProvider{
		id:         "test",
		defaultBin: "true",
		envVars:    map[string]string{},
	}

	registry := provider.NewRegistry()
	runner := NewRunner(registry)

	err := runner.Run(context.Background(), RunOptions{
		Profile:  prof,
		Provider: mock,
		NoLock:   true,
	})

	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	// LastUsedAt should have been updated
	if prof.LastUsedAt.Before(beforeRun) {
		t.Error("LastUsedAt was not updated after Run()")
	}
}

func TestRun_CodexSessionCapture(t *testing.T) {
	for _, smart := range []bool{false, true} {
		t.Run(map[bool]string{false: "basic", true: "smart"}[smart], func(t *testing.T) {
			store := profile.NewStore(t.TempDir())
			prof, err := store.Create("codex", "test", "oauth")
			if err != nil {
				t.Fatal(err)
			}
			mock := &mockProvider{id: "codex", defaultBin: "echo", envVars: map[string]string{}}
			runner := NewRunner(provider.NewRegistry())
			run := runner.Run
			if smart {
				run = NewSmartRunner(runner, SmartRunnerOptions{}).Run
			}
			beforeRun := time.Now()
			if err := run(context.Background(), RunOptions{
				Profile: prof, Provider: mock,
				Args: []string{"To continue this session, run codex resume 12345678-1234-1234-1234-123456789abc"},
			}); err != nil {
				t.Fatal(err)
			}
			saved, err := store.Load("codex", "test")
			if err != nil {
				t.Fatal(err)
			}
			for _, current := range []*profile.Profile{prof, saved} {
				if current.LastSessionID != "12345678-1234-1234-1234-123456789abc" {
					t.Errorf("LastSessionID = %q, want captured isolated session", current.LastSessionID)
				}
				if current.LastUsedAt.Before(beforeRun) || current.LastSessionTS.Before(beforeRun) {
					t.Error("isolated run did not persist its use and session timestamps")
				}
				if current.IsLocked() {
					t.Error("isolated run retained its profile lock")
				}
			}
		})
	}
}

// Note: Testing context cancellation is difficult because Run() calls os.Exit()
// when a command exits with a non-zero exit code (including when killed by context).
// This behavior is by design - see the comment in Run() about propagating exit codes.
// Context cancellation is better tested through E2E integration tests.

func TestRun_RateLimitCallback(t *testing.T) {
	tmpDir := t.TempDir()
	prof := &profile.Profile{
		Name:     "test",
		Provider: "claude",
		BasePath: tmpDir,
	}

	// Ensure profile directory exists
	if err := os.MkdirAll(prof.BasePath, 0700); err != nil {
		t.Fatalf("Failed to create profile dir: %v", err)
	}

	callbackCalled := make(chan struct{}, 1)

	mock := &mockProvider{
		id:         "claude", // Must match a known provider for rate limit detection
		defaultBin: "echo",
		envVars:    map[string]string{},
	}

	registry := provider.NewRegistry()
	runner := NewRunner(registry)

	err := runner.Run(context.Background(), RunOptions{
		Profile:  prof,
		Provider: mock,
		Args:     []string{"Error: rate limit exceeded"}, // Claude rate limit message
		NoLock:   true,
		OnRateLimit: func(ctx context.Context) error {
			select {
			case callbackCalled <- struct{}{}:
			default:
			}
			return nil
		},
		RateLimitDelay: 0, // Immediate callback
	})

	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	// Wait for callback (with timeout)
	select {
	case <-callbackCalled:
		// Success - callback was invoked
	case <-time.After(2 * time.Second):
		t.Error("Rate limit callback was not invoked")
	}
}

func TestRun_RateLimitCallbackWithDelay(t *testing.T) {
	tmpDir := t.TempDir()
	prof := &profile.Profile{
		Name:     "test",
		Provider: "claude",
		BasePath: tmpDir,
	}

	// Ensure profile directory exists
	if err := os.MkdirAll(prof.BasePath, 0700); err != nil {
		t.Fatalf("Failed to create profile dir: %v", err)
	}

	callbackTime := make(chan time.Time, 1)

	mock := &mockProvider{
		id:         "claude",
		defaultBin: "echo",
		envVars:    map[string]string{},
	}

	registry := provider.NewRegistry()
	runner := NewRunner(registry)

	startTime := time.Now()

	err := runner.Run(context.Background(), RunOptions{
		Profile:  prof,
		Provider: mock,
		Args:     []string{"Error: rate limit exceeded"},
		NoLock:   true,
		OnRateLimit: func(ctx context.Context) error {
			select {
			case callbackTime <- time.Now():
			default:
			}
			return nil
		},
		RateLimitDelay: 200 * time.Millisecond,
	})

	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	select {
	case t1 := <-callbackTime:
		elapsed := t1.Sub(startTime)
		if elapsed < 150*time.Millisecond {
			t.Errorf("Callback invoked too early: %v", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Error("Rate limit callback was not invoked")
	}
}

// TestRun_NeedsTTYDetection verifies issue #36: when the wrapped tool aborts
// because stdin is not a terminal, Run returns an *ExitCodeError carrying both
// the real exit code and NeedsTTY=true (detected from the tool's stderr).
func TestRun_NeedsTTYDetection(t *testing.T) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		t.Skip("stdin is a terminal; TTY-error detection only runs when stdin is not a TTY")
	}
	tmpDir := t.TempDir()
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	prof := &profile.Profile{Name: "test", Provider: "test", BasePath: tmpDir}
	mock := &mockProvider{id: "test", defaultBin: "sh", envVars: map[string]string{}}

	runner := NewRunner(provider.NewRegistry())
	err := runner.Run(context.Background(), RunOptions{
		Profile:  prof,
		Provider: mock,
		Args:     []string{"-c", "echo 'Error: stdin is not a terminal' >&2; exit 7"},
		NoLock:   true,
	})

	var exitErr *ExitCodeError
	if !errors.As(err, &exitErr) {
		t.Fatalf("expected *ExitCodeError, got %T: %v", err, err)
	}
	if exitErr.Code != 7 {
		t.Errorf("Code = %d, want 7 (real exit code must be preserved)", exitErr.Code)
	}
	if !exitErr.NeedsTTY {
		t.Errorf("NeedsTTY = false, want true (stderr contained 'stdin is not a terminal')")
	}
}

// TestRun_NoFalseTTYDetection verifies the precision improvement: a non-zero
// exit whose stderr is unrelated to terminals must NOT be flagged NeedsTTY, so
// caam never prints a misleading "needs a terminal" hint for, e.g., an auth
// error or a command-not-found.
func TestRun_NoFalseTTYDetection(t *testing.T) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		t.Skip("stdin is a terminal")
	}
	tmpDir := t.TempDir()
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	prof := &profile.Profile{Name: "test", Provider: "test", BasePath: tmpDir}
	mock := &mockProvider{id: "test", defaultBin: "sh", envVars: map[string]string{}}

	runner := NewRunner(provider.NewRegistry())
	err := runner.Run(context.Background(), RunOptions{
		Profile:  prof,
		Provider: mock,
		Args:     []string{"-c", "echo 'auth error: status 401 unauthorized-ish' >&2; exit 13"},
		NoLock:   true,
	})

	var exitErr *ExitCodeError
	if !errors.As(err, &exitErr) {
		t.Fatalf("expected *ExitCodeError, got %T: %v", err, err)
	}
	if exitErr.Code != 13 {
		t.Errorf("Code = %d, want 13", exitErr.Code)
	}
	if exitErr.NeedsTTY {
		t.Errorf("NeedsTTY = true for a non-TTY failure; want false")
	}
}

// =============================================================================
// Profile refresh hook (issue #90)
// =============================================================================

type refreshingProvider struct {
	mockProvider
	refreshed  []*profile.Profile
	refreshErr error
}

func (r *refreshingProvider) RefreshProfile(_ context.Context, p *profile.Profile) error {
	r.refreshed = append(r.refreshed, p)
	return r.refreshErr
}

var _ provider.ProfileRefresher = (*refreshingProvider)(nil)

func TestRun_RefreshesProviderProfileBeforeLaunch(t *testing.T) {
	prof := &profile.Profile{Name: "test", Provider: "test", BasePath: t.TempDir()}
	mock := &refreshingProvider{mockProvider: mockProvider{
		id:         "test",
		defaultBin: "/nonexistent/command/path",
		envVars:    map[string]string{"HOME": prof.HomePath()},
	}}

	runner := NewRunner(provider.NewRegistry())
	err := runner.Run(context.Background(), RunOptions{Profile: prof, Provider: mock, NoLock: true})
	if err == nil || !strings.Contains(err.Error(), "run command") {
		t.Fatalf("expected the launch itself to fail, got %v", err)
	}
	if len(mock.refreshed) != 1 || mock.refreshed[0] != prof {
		t.Fatalf("RefreshProfile calls = %v, want exactly one with the run's profile", mock.refreshed)
	}
}

func TestRun_RefreshFailureDoesNotBlockLaunch(t *testing.T) {
	prof := &profile.Profile{Name: "test", Provider: "test", BasePath: t.TempDir()}
	mock := &refreshingProvider{
		mockProvider: mockProvider{id: "test", defaultBin: "true", envVars: map[string]string{}},
		refreshErr:   errors.New("boom"),
	}

	runner := NewRunner(provider.NewRegistry())
	if err := runner.Run(context.Background(), RunOptions{Profile: prof, Provider: mock, NoLock: true}); err != nil {
		t.Fatalf("Run() = %v, want nil: a refresh failure is a warning only", err)
	}
	if len(mock.refreshed) != 1 {
		t.Fatalf("RefreshProfile calls = %d, want 1", len(mock.refreshed))
	}
}

func TestRun_GlobalEnvSkipsProfileRefresh(t *testing.T) {
	prof := &profile.Profile{Name: "test", Provider: "test", BasePath: t.TempDir()}
	mock := &refreshingProvider{mockProvider: mockProvider{id: "test", defaultBin: "true"}}

	runner := NewRunner(provider.NewRegistry())
	if err := runner.Run(context.Background(), RunOptions{Profile: prof, Provider: mock, NoLock: true, UseGlobalEnv: true}); err != nil {
		t.Fatalf("Run() = %v", err)
	}
	if len(mock.refreshed) != 0 {
		t.Fatalf("RefreshProfile must not run for a global-env launch, got %d calls", len(mock.refreshed))
	}
}

type preparingProvider struct {
	mockProvider
	prepare func(*profile.Profile) error
	called  int
}

func (p *preparingProvider) PrepareRun(_ context.Context, prof *profile.Profile) error {
	p.called++
	return p.prepare(prof)
}

func TestLaunchPreparationFailurePreventsNativeExecution(t *testing.T) {
	for _, mode := range []string{"basic", "smart-claude", "smart-codex"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			marker := filepath.Join(dir, "native-started")
			id := "claude"
			if mode == "smart-codex" {
				id = "codex"
			}
			prof := &profile.Profile{Name: "account", Provider: id, BasePath: dir}
			preparationErr := errors.New("invalid shared policy")
			prov := &preparingProvider{
				mockProvider: mockProvider{id: id, defaultBin: "sh"},
				prepare: func(got *profile.Profile) error {
					if got != prof {
						t.Fatal("prepared a different profile")
					}
					return preparationErr
				},
			}
			opts := RunOptions{Profile: prof, Provider: prov, NoLock: true,
				Args: []string{"-c", `printf started > "$NATIVE_MARKER"`},
				Env:  map[string]string{"NATIVE_MARKER": marker},
			}
			runner := NewRunner(provider.NewRegistry())
			var err error
			if mode == "basic" {
				err = runner.Run(context.Background(), opts)
			} else {
				err = NewSmartRunner(runner, SmartRunnerOptions{}).Run(context.Background(), opts)
			}
			if !errors.Is(err, preparationErr) || prov.called != 1 {
				t.Fatalf("preparation error/calls = %v/%d, want required failure once", err, prov.called)
			}
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatalf("native process ran despite failed preparation: %v", err)
			}
		})
	}
}

func TestLaunchPreparationRunsBeforeNativeAndSkipsGlobalEnv(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "prepared")
	prof := &profile.Profile{Name: "account", Provider: "claude", BasePath: dir}
	prov := &preparingProvider{
		mockProvider: mockProvider{id: "claude", defaultBin: "sh"},
		prepare: func(_ *profile.Profile) error {
			return os.WriteFile(marker, []byte("ready"), 0600)
		},
	}
	runner := NewRunner(provider.NewRegistry())
	err := runner.Run(context.Background(), RunOptions{
		Profile: prof, Provider: prov, NoLock: true,
		Args: []string{"-c", `test "$(cat "$PREPARED_MARKER")" = ready`},
		Env:  map[string]string{"PREPARED_MARKER": marker},
	})
	if err != nil || prov.called != 1 {
		t.Fatalf("native launch did not observe preparation: %v (calls=%d)", err, prov.called)
	}
	prov.prepare = func(*profile.Profile) error { return errors.New("must not prepare a vault/global launch") }
	if err := runner.Run(context.Background(), RunOptions{
		Profile: prof, Provider: prov, NoLock: true, UseGlobalEnv: true, Args: []string{"-c", "exit 0"},
	}); err != nil {
		t.Fatal(err)
	}
	if prov.called != 1 {
		t.Fatal("global launch prepared an isolated profile")
	}
}
