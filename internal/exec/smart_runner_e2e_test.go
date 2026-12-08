package exec

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	caamdb "github.com/Dicklesworthstone/coding_agent_account_manager/internal/db"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/notify"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/rotation"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMockCLI_Handoff simulates a CLI tool that hits a rate limit and then accepts login.
func TestMockCLI_Handoff(t *testing.T) {
	if os.Getenv("GO_WANT_MOCK_CLI") != "1" {
		return
	}

	// 1. Output rate limit message
	fmt.Println("Processing...")
	time.Sleep(100 * time.Millisecond)
	fmt.Println("Error: rate limit exceeded")

	// 2. Wait for login command. The SmartRunner handoff path is exercised with
	// the gemini provider (claude is intentionally bypassed by SmartRunner.Run
	// because Claude Code manages its own terminal), so the injected login
	// command is gemini's "/auth" and success must match a gemini completion
	// pattern.
	reader := bufio.NewReader(os.Stdin)
	line, _ := reader.ReadString('\n')

	if strings.TrimSpace(line) == "/auth" {
		fmt.Println("Logging in...")
		time.Sleep(100 * time.Millisecond)
		fmt.Println("successfully authenticated")
	} else {
		fmt.Printf("Unknown command: %s", line)
		os.Exit(1)
	}

	// Keep running a bit
	time.Sleep(500 * time.Millisecond)
}

func TestMockCLI_AGYQuota(t *testing.T) {
	if os.Getenv("CAAM_TEST_AGY_QUOTA") != "1" {
		return
	}
	for _, fragment := range []string{
		"\x1b[33m⚠ Individual quota rea", "ched.\x1b[0m Please upgrade your subscription to increase your limits. ",
		"Resets in 104h", "54m45s.",
	} {
		fmt.Fprint(os.Stderr, fragment)
		time.Sleep(10 * time.Millisecond)
	}
	os.Exit(23)
}

func TestSmartRunner_AGYNativeQuotaObservation(t *testing.T) {
	root := t.TempDir()
	t.Setenv("GEMINI_HOME", filepath.Join(root, "gemini"))
	t.Setenv("CAAM_KEYCHAIN", "0")
	vault := authfile.NewVault(filepath.Join(root, "vault"))
	credential := []byte(`{"token":"synthetic-agy-native","id_token_email":"native@example.com"}`)
	savedPath := vault.BackupPath("agy", "active", "antigravity-oauth-token")
	livePath := authfile.AntigravityAuthFiles().Files[0].Path
	writeSmartSwitchFile(t, savedPath, credential)
	writeSmartSwitchFile(t, livePath, credential)
	database, err := caamdb.OpenAt(filepath.Join(root, "usage.db"))
	require.NoError(t, err)
	defer database.Close()
	oldExec := ExecCommand
	t.Cleanup(func() { ExecCommand = oldExec })
	ExecCommand = func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
		return exec.CommandContext(ctx, os.Args[0], "-test.run=^TestMockCLI_AGYQuota$")
	}
	notifier := &MockNotifier{}
	sr := NewSmartRunner(&Runner{}, SmartRunnerOptions{
		Vault: vault, DB: database, Notifier: notifier, RetryConfig: smartRetryPolicy(3, 0),
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err = sr.Run(ctx, RunOptions{
		Provider: &MockProvider{id: "agy"}, Profile: &profile.Profile{Name: "active", Provider: "agy"},
		Env:          map[string]string{"CAAM_TEST_AGY_QUOTA": "1"},
		UseGlobalEnv: true,
	})
	var exitErr *ExitCodeError
	require.ErrorAs(t, err, &exitErr)
	require.Equal(t, 23, exitErr.Code, "native child exit status changed")
	require.True(t, sr.rateLimitHit, "AGY bypassed the terminal monitor")
	require.Equal(t, 0, sr.handoffAttempts)
	require.Equal(t, "active", sr.currentProfile)
	assertSmartSwitchFile(t, livePath, credential)
	assertSmartSwitchFile(t, savedPath, credential)
	cooldown, err := database.ActiveCooldown("agy", "active", time.Now().Add(100*time.Hour))
	require.NoError(t, err)
	require.NotNil(t, cooldown, "native multi-day quota was not persisted")
	require.Len(t, notifier.Alerts, 1)
	require.Contains(t, notifier.Alerts[0].Action, "restart agy")
	sessions, err := database.GetWrapSessions("agy", time.Now().Add(-time.Hour), 10)
	require.NoError(t, err)
	require.Len(t, sessions, 1)
	require.True(t, sessions[0].RateLimitHit)
	require.Equal(t, "active", sessions[0].ProfileName)
	require.Equal(t, 23, sessions[0].ExitCode)
}

type MockNotifier struct {
	Alerts []*notify.Alert
}

func (m *MockNotifier) Notify(alert *notify.Alert) error {
	m.Alerts = append(m.Alerts, alert)
	return nil
}
func (m *MockNotifier) Name() string    { return "mock" }
func (m *MockNotifier) Available() bool { return true }

func TestSmartRunner_E2E(t *testing.T) {
	// Skip in CI: This test requires PTY functionality that behaves
	// differently across platforms and CI environments
	if os.Getenv("CI") == "true" || os.Getenv("GITHUB_ACTIONS") == "true" {
		t.Skip("Skipping E2E test in CI environment due to PTY limitations")
	}

	h := testutil.NewExtendedHarness(t)
	defer h.Close()

	// 1. Setup
	h.StartStep("Setup", "Initialize environment")
	rootDir := h.TempDir
	vaultDir := filepath.Join(rootDir, "vault")

	// The native CLI appends .gemini to GEMINI_CLI_HOME. Use that same
	// layout so the handoff never touches the real user's credentials.
	geminiHome := filepath.Join(rootDir, "gemini-home", ".gemini")
	require.NoError(t, os.MkdirAll(geminiHome, 0755))
	h.SetEnv("GEMINI_HOME", geminiHome)
	h.SetEnv("GEMINI_CLI_HOME", filepath.Dir(geminiHome))
	h.SetEnv("GEMINI_CLI_SYSTEM_SETTINGS_PATH", filepath.Join(rootDir, "system", "settings.json"))
	h.SetEnv("GEMINI_CLI_SYSTEM_DEFAULTS_PATH", "")
	// Seed a complete synthetic login so the handoff has a valid current state
	// to preserve. Account labels alone are not authentication credentials.
	require.NoError(t, os.WriteFile(filepath.Join(geminiHome, "settings.json"),
		[]byte(`{"selectedAuthType":"oauth-personal","account":"active@example.com"}`), 0600))
	credential := func(name string) []byte {
		return fmt.Appendf(nil, `{"access_token":"synthetic-%s-access","refresh_token":"synthetic-%s-refresh","expiry_date":4102444800000}`, name, name)
	}
	require.NoError(t, os.WriteFile(filepath.Join(geminiHome, "oauth_creds.json"), credential("active"), 0600))

	// Setup profiles for the gemini provider (claude is bypassed by SmartRunner).
	// Profile 1 (Current): "active"
	// Profile 2 (Backup): "backup"
	// Each saved profile has a distinct credential, independent of its label.
	createProfile := func(name string) {
		dir := filepath.Join(vaultDir, "gemini", name)
		require.NoError(t, os.MkdirAll(dir, 0755))
		content := fmt.Sprintf(`{"selectedAuthType":"oauth-personal","account":"%s@example.com"}`, name)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "settings.json"), []byte(content), 0600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "oauth_creds.json"), credential(name), 0600))
	}
	createProfile("active")
	createProfile("backup")
	createProfile("a-active-alias")
	require.NoError(t, os.WriteFile(filepath.Join(vaultDir, "gemini", "a-active-alias", "oauth_creds.json"), credential("active"), 0600))

	vault := authfile.NewVault(vaultDir)

	// Setup Temp DB
	dbPath := filepath.Join(rootDir, "caam.db")
	db, err := caamdb.OpenAt(dbPath)
	require.NoError(t, err)
	defer db.Close()

	// Mock ExecCommand
	originalExec := ExecCommand
	defer func() { ExecCommand = originalExec }()

	ExecCommand = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		fmt.Println("DEBUG: ExecCommand called")
		// Replacing the saved source after capture must not make its alias
		// look like a fresh account when the native child hits a limit.
		require.NoError(t, os.WriteFile(filepath.Join(vaultDir, "gemini", "active", "oauth_creds.json"), credential("replacement"), 0600))
		cs := []string{"-test.run=^TestMockCLI_Handoff$", "--"}
		cs = append(cs, args...)
		cmd := exec.CommandContext(ctx, os.Args[0], cs...)
		cmd.Env = append(os.Environ(), "GO_WANT_MOCK_CLI=1")
		return cmd
	}

	// Setup SmartRunner
	cfg := config.DefaultSPMConfig().Handoff
	notifier := &MockNotifier{}

	// Need mock provider registry?
	// SmartRunner.Run uses opts.Provider.
	// We need a provider that returns "claude" ID.
	// We can use the real Claude provider, but we need to ensure it uses our mocked paths?
	// `DetectExistingAuth` etc. are not used by `SmartRunner.Run` directly, only `Runner.Run`.
	// `Runner.Run` calls `opts.Provider.Env`.
	// `internal/provider/claude/claude.go` implements `Env`.

	// Using a mock provider is safer to avoid file system dependency issues.
	// Use gemini (not claude): SmartRunner.Run short-circuits claude to the plain
	// Runner (which would invoke the real "mock-bin" and ignore the ExecCommand
	// mock). gemini stays on the PTY handoff path this test is verifying.
	mockProv := &MockProvider{id: "gemini"} // Reuse MockProvider if exported or define locally

	// SmartRunner needs rotation selector
	// Selector needs health store and db
	selector := rotation.NewSelector(rotation.AlgorithmRoundRobin, nil, db)

	runner := &Runner{}

	opts := SmartRunnerOptions{
		HandoffConfig: &cfg,
		RetryConfig:   smartRetryPolicy(3, 0),
		Vault:         vault,
		DB:            db,
		Rotation:      selector,
		Notifier:      notifier,
	}

	sr := NewSmartRunner(runner, opts)

	// Prepare RunOptions
	prof, err := profile.NewStore(filepath.Join(rootDir, "profiles")).Create("gemini", "active", "oauth")
	require.NoError(t, err)

	runOpts := RunOptions{
		Profile:      prof,
		Provider:     mockProv,
		Args:         []string{},
		Env:          map[string]string{"GO_WANT_MOCK_CLI": "1"},
		UseGlobalEnv: true, // The fixture exercises a native vault handoff.
	}

	h.EndStep("Setup")

	// 2. Run
	h.StartStep("Run", "Execute SmartRunner")

	// Run should:
	// 1. Start mock CLI
	// 2. Detect "rate limit exceeded"
	// 3. Trigger handoff
	// 4. Select "backup"
	// 5. Swap auth (mocked vault works on temp dir)
	// 6. Inject "/login"
	// 7. Detect "successfully logged in"
	// 8. Notify user

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	err = sr.Run(ctx, runOpts)
	require.NoError(t, err)

	h.EndStep("Run")

	// 3. Verify
	h.StartStep("Verify", "Check state and notifications")

	assert.Equal(t, "backup", sr.currentProfile)
	assert.Equal(t, 1, sr.handoffCount)

	// Check notifications
	require.NotEmpty(t, notifier.Alerts)
	foundSwitch := false
	for _, a := range notifier.Alerts {
		if strings.Contains(a.Message, "Switched to backup") {
			foundSwitch = true
		}
	}
	assert.True(t, foundSwitch, "Did not notify about switch")

	// The rate limit and the switch are part of the activity history.
	limited, err := db.GetEvents("gemini", "active", time.Now().Add(-1*time.Hour), 10)
	require.NoError(t, err)
	foundLimit := false
	for _, e := range limited {
		if e.Type == caamdb.EventError && e.Details["reason"] == "rate_limit" {
			foundLimit = true
		}
	}
	assert.True(t, foundLimit, "rate limit not logged for the limited profile: %+v", limited)
	switched, err := db.GetEvents("gemini", "backup", time.Now().Add(-1*time.Hour), 10)
	require.NoError(t, err)
	require.NotEmpty(t, switched)
	assert.Equal(t, caamdb.EventSwitch, switched[0].Type)
	assert.Equal(t, "active", switched[0].Details["from"])

	// Check DB for Activation Event
	// The profile also has the later rate-limit event, so look for the
	// activation rather than assuming it is the newest.
	activations, err := db.GetEvents("gemini", "active", time.Now().Add(-1*time.Hour), 10)
	require.NoError(t, err)
	foundActivate := false
	for _, e := range activations {
		if e.Type == caamdb.EventActivate {
			foundActivate = true
		}
	}
	assert.True(t, foundActivate, "Should have logged activation event: %+v", activations)

	// Check DB for Wrap Session
	sessions, err := db.GetWrapSessions("gemini", time.Now().Add(-1*time.Hour), 10)
	require.NoError(t, err)
	assert.NotEmpty(t, sessions, "Should have recorded wrap session")
	assert.Equal(t, "backup", sessions[0].ProfileName, "Session should record final profile")
	assert.True(t, sessions[0].RateLimitHit, "Session should mark rate limit hit")

	h.EndStep("Verify")
}

// Local MockProvider (minimal)
type MockProvider struct {
	id string
}

func (m *MockProvider) ID() string          { return m.id }
func (m *MockProvider) DisplayName() string { return "Mock" }
func (m *MockProvider) DefaultBin() string  { return "mock-bin" }
func (m *MockProvider) Env(ctx context.Context, p *profile.Profile) (map[string]string, error) {
	return nil, nil
}

// Other methods needed for interface compliance...
func (m *MockProvider) SupportedAuthModes() []provider.AuthMode                      { return nil }
func (m *MockProvider) AuthFiles() []provider.AuthFileSpec                           { return nil }
func (m *MockProvider) PrepareProfile(ctx context.Context, p *profile.Profile) error { return nil }
func (m *MockProvider) Login(ctx context.Context, p *profile.Profile) error          { return nil }
func (m *MockProvider) Logout(ctx context.Context, p *profile.Profile) error         { return nil }
func (m *MockProvider) Status(ctx context.Context, p *profile.Profile) (*provider.ProfileStatus, error) {
	return nil, nil
}
func (m *MockProvider) ValidateProfile(ctx context.Context, p *profile.Profile) error { return nil }
func (m *MockProvider) DetectExistingAuth() (*provider.AuthDetection, error)          { return nil, nil }
func (m *MockProvider) ImportAuth(ctx context.Context, s string, p *profile.Profile) ([]string, error) {
	return nil, nil
}
func (m *MockProvider) ValidateToken(ctx context.Context, p *profile.Profile, passive bool) (*provider.ValidationResult, error) {
	return nil, nil
}
