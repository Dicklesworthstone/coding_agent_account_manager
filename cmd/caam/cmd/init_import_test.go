package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/codex"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/gemini"
)

const initCodexCredential = `{"auth_mode":"chatgpt","tokens":{"access_token":"synthetic-codex-access","refresh_token":"synthetic-codex-refresh"}}`
const initGeminiCredential = `{"access_token":"synthetic-gemini-access","refresh_token":"synthetic-gemini-refresh"}`

func setupInitImport(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for key, value := range map[string]string{
		"HOME": filepath.Join(root, "home"), "CAAM_HOME": filepath.Join(root, "caam"),
		"XDG_CONFIG_HOME": filepath.Join(root, "config"), "XDG_DATA_HOME": filepath.Join(root, "data"),
		"XDG_STATE_HOME": filepath.Join(root, "state"), "CODEX_HOME": filepath.Join(root, "native-codex"),
		"GEMINI_HOME": filepath.Join(root, "native-gemini"), "GEMINI_CLI_HOME": "",
		"CLOUDSDK_CONFIG": filepath.Join(root, "native-gcloud"), "GOOGLE_APPLICATION_CREDENTIALS": "",
		"GEMINI_API_KEY": "", "GOOGLE_API_KEY": "", "OPENAI_API_KEY": "",
	} {
		t.Setenv(key, value)
	}
	for _, key := range []string{"GEMINI_API_KEY", "GOOGLE_GENAI_USE_GCA", "GOOGLE_GENAI_USE_VERTEXAI"} {
		t.Setenv(key, "") // Let native dotenv credentials load as they do in a clean shell.
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(os.Getenv("HOME"), 0700); err != nil {
		t.Fatal(err)
	}
	oldStore, oldRegistry := profileStore, registry
	t.Cleanup(func() { profileStore, registry = oldStore, oldRegistry })
	profileStore = profile.NewStore(profile.DefaultStorePath())
	registry = provider.NewRegistry()
	registry.Register(codex.New())
	registry.Register(gemini.New())
	return root
}

func writeInitCredential(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func checkInitFilePreservation(t *testing.T, paths ...string) func() {
	t.Helper()
	type snapshot struct {
		data []byte
		info os.FileInfo
	}
	saved := make(map[string]snapshot, len(paths))
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		saved[path] = snapshot{data: data, info: info}
	}
	return func() {
		t.Helper()
		for path, want := range saved {
			data, readErr := os.ReadFile(path)
			info, statErr := os.Stat(path)
			if readErr != nil || statErr != nil || !bytes.Equal(data, want.data) || !os.SameFile(info, want.info) ||
				info.Mode() != want.info.Mode() || !info.ModTime().Equal(want.info.ModTime()) {
				t.Fatalf("setup changed a preserved file %s: read=%v, stat=%v", path, readErr, statErr)
			}
		}
	}
}

func seedInitCredentials(t *testing.T) []ProviderAuthDetection {
	t.Helper()
	writeInitCredential(t, filepath.Join(os.Getenv("CODEX_HOME"), "auth.json"), initCodexCredential)
	writeInitCredential(t, filepath.Join(os.Getenv("GEMINI_HOME"), "oauth_creds.json"), initGeminiCredential)
	detections := detectProviderAuth(registry.All())
	if len(detections) != 2 {
		t.Fatalf("provider detection count = %d, want 2", len(detections))
	}
	for _, d := range detections {
		if d.Error != nil || d.Detection == nil || !d.Detection.Found || d.Detection.Primary == nil {
			t.Fatalf("real native fixture was not detected: %+v", d)
		}
	}
	return detections
}

func TestInitImportContinuesAfterAnotherProviderFails(t *testing.T) {
	for _, failed := range []string{"codex", "gemini"} {
		t.Run(failed, func(t *testing.T) {
			setupInitImport(t)
			detections := seedInitCredentials(t)
			if detections[0].ProviderID != failed {
				detections[0], detections[1] = detections[1], detections[0]
			}
			// A native CLI can change a credential between detection and import.
			writeInitCredential(t, detections[0].Detection.Primary.Path, `{"access_token":null}`)
			count, selected, err := importDetectedAuth(context.Background(), detections, "default", nil)
			if count != 1 || err == nil {
				t.Fatalf("partial import = %d, %v; want one committed profile and an error", count, err)
			}
			if _, err := os.Stat(profileStore.ProfilePath(failed, "default")); !os.IsNotExist(err) {
				t.Fatalf("failed %s import left a partial profile: %v", failed, err)
			}
			other := detections[1].ProviderID
			if len(selected) != 1 || selected[other] != "default" {
				t.Fatalf("failed import entered shell selection: %+v", selected)
			}
			prof, err := profileStore.Load(other, "default")
			if err != nil {
				t.Fatalf("valid %s import was skipped: %v", other, err)
			}
			prov, _ := registry.Get(other)
			validation, err := prov.ValidateToken(context.Background(), prof, true)
			if err != nil || validation == nil || !validation.Valid {
				t.Fatalf("published %s profile is unusable: %+v, %v", other, validation, err)
			}
		})
	}
}

func TestCodexOnboardingRechecksSelectedNativeLogin(t *testing.T) {
	for _, change := range []string{"store", "account"} {
		t.Run(change, func(t *testing.T) {
			setupInitImport(t)
			detections := seedInitCredentials(t)
			dir := os.Getenv("CODEX_HOME")
			if change == "store" {
				writeInitCredential(t, filepath.Join(dir, "config.toml"), "cli_auth_credentials_store = 'keyring'\n")
			} else {
				writeInitCredential(t, filepath.Join(dir, "auth.json"), `{"OPENAI_API_KEY":"another-synthetic-account"}`)
			}
			count, _, err := importDetectedAuth(context.Background(), detections, "default", nil)
			if err == nil || count != 1 || profileStore.Exists("codex", "default") || !profileStore.Exists("gemini", "default") {
				t.Fatalf("import after native %s changed: count=%d, err=%v", change, count, err)
			}
		})
	}
}

func TestCodexOnboardingNonFileStoreRequiresExplicitSource(t *testing.T) {
	setupInitImport(t)
	dir := os.Getenv("CODEX_HOME")
	source := filepath.Join(dir, "auth.json")
	writeInitCredential(t, source, initCodexCredential)
	writeInitCredential(t, filepath.Join(dir, "config.toml"), "cli_auth_credentials_store = 'auto'\n")
	agents := []provider.Provider{codex.New()}
	report := runAuthDetection(agents)
	if report.Summary.ErrorCount != 1 || report.Summary.FoundCount != 0 || !strings.Contains(report.Results[0].Error, "setup codex-store") {
		t.Fatalf("detection did not explain unavailable native store: %+v", report)
	}
	var out bytes.Buffer
	if err := previewInit(context.Background(), &out, agents, "default", false, true, nil); err == nil || strings.Contains(out.String(), "attempt_import") {
		t.Fatalf("preview selected inactive credential: %s, %v", out.String(), err)
	}
	cmd := &cobra.Command{}
	cmd.SetContext(context.Background())
	cmd.SetOut(&out)
	cmd.Flags().String("name", "chosen", "")
	cmd.Flags().String("source", "", "")
	if err := runAuthImport(cmd, []string{"codex"}); err == nil || profileStore.Exists("codex", "chosen") {
		t.Fatalf("implicit import used ambiguous login: %v", err)
	}
	if err := cmd.Flags().Set("source", source); err != nil {
		t.Fatal(err)
	}
	if err := runAuthImport(cmd, []string{"codex"}); err != nil || !profileStore.Exists("codex", "chosen") {
		t.Fatalf("explicit import did not select requested login: %v", err)
	}
}

func TestInitImportPersistsActualGeminiMode(t *testing.T) {
	for _, mode := range []provider.AuthMode{provider.AuthModeAPIKey, provider.AuthModeVertexADC} {
		t.Run(string(mode), func(t *testing.T) {
			setupInitImport(t)
			writeInitCredential(t, filepath.Join(os.Getenv("CODEX_HOME"), "auth.json"), initCodexCredential)
			if mode == provider.AuthModeAPIKey {
				writeInitCredential(t, filepath.Join(os.Getenv("GEMINI_HOME"), ".env"), "GEMINI_API_KEY=synthetic-init-key\n")
				writeInitCredential(t, filepath.Join(os.Getenv("GEMINI_HOME"), "settings.json"), `{"security":{"auth":{"selectedType":"gemini-api-key"}},"theme":"private"}`)
			} else {
				writeInitCredential(t, filepath.Join(os.Getenv("GEMINI_HOME"), "settings.json"), `{"security":{"auth":{"selectedType":"vertex-ai"}},"theme":"private"}`)
				writeInitCredential(t, filepath.Join(os.Getenv("CLOUDSDK_CONFIG"), "application_default_credentials.json"), `{"type":"authorized_user","client_id":"synthetic-client","client_secret":"synthetic-secret","refresh_token":"synthetic-refresh"}`)
			}
			count, _, err := importDetectedAuth(context.Background(), detectProviderAuth(registry.All()), "default", nil)
			if err != nil || count != 2 {
				t.Fatalf("mixed provider import = %d, %v", count, err)
			}
			prof, err := profileStore.Load("gemini", "default")
			if err != nil || prof.AuthMode != string(mode) || prof.BasePath != profileStore.ProfilePath("gemini", "default") {
				t.Fatalf("saved Gemini metadata = %+v, %v", prof, err)
			}
			env, err := gemini.New().Env(context.Background(), prof)
			if err != nil {
				t.Fatal(err)
			}
			if mode == provider.AuthModeAPIKey && env["GEMINI_API_KEY"] != "synthetic-init-key" {
				t.Fatal("init imported API key is not selected at runtime")
			}
			if mode == provider.AuthModeVertexADC && env["GOOGLE_APPLICATION_CREDENTIALS"] != filepath.Join(prof.BasePath, "gcloud", "application_default_credentials.json") {
				t.Fatal("init imported ADC is not selected at runtime")
			}
		})
	}
}

func TestInitRejectsChangedGeminiLogin(t *testing.T) {
	setupInitImport(t)
	detections := seedInitCredentials(t)
	writeInitCredential(t, filepath.Join(os.Getenv("GEMINI_HOME"), "oauth_creds.json"), `{"access_token":"another-valid-account"}`)
	count, _, err := importDetectedAuth(context.Background(), detections, "default", nil)
	if err == nil || count != 1 || profileStore.Exists("gemini", "default") || !profileStore.Exists("codex", "default") {
		t.Fatalf("import after Gemini account switch = %d, %v", count, err)
	}
}

type validatingGeminiImport struct {
	provider.Provider
	afterValidation func()
}

func (p validatingGeminiImport) ValidateToken(ctx context.Context, prof *profile.Profile, passive bool) (*provider.ValidationResult, error) {
	result, err := p.Provider.ValidateToken(ctx, prof, passive)
	if err == nil && result.Valid {
		p.afterValidation()
	}
	return result, err
}

func TestGeminiForcedImportChecksSelectionAtPublication(t *testing.T) {
	for _, change := range []string{"native auth method", "companion project", "ADC credential"} {
		t.Run(change, func(t *testing.T) {
			setupInitImport(t)
			dir := os.Getenv("GEMINI_HOME")
			writeInitCredential(t, filepath.Join(dir, "oauth_creds.json"), initGeminiCredential)
			cmd := &cobra.Command{}
			cmd.SetContext(context.Background())
			cmd.SetOut(io.Discard)
			cmd.Flags().String("name", "work", "")
			cmd.Flags().Bool("force", true, "")
			if err := runAuthImport(cmd, []string{"gemini"}); err != nil {
				t.Fatal(err)
			}
			// Try to replace the saved OAuth account with a native Vertex login.
			settings := filepath.Join(dir, "settings.json")
			project := filepath.Join(dir, ".env")
			adc := filepath.Join(os.Getenv("CLOUDSDK_CONFIG"), "application_default_credentials.json")
			writeInitCredential(t, settings, `{"selectedAuthType":"vertex-ai"}`)
			writeInitCredential(t, project, "GOOGLE_CLOUD_PROJECT=original-project\n")
			writeInitCredential(t, adc, `{"type":"authorized_user","client_id":"client","client_secret":"secret","refresh_token":"first"}`)
			registry.Register(validatingGeminiImport{gemini.New(), func() {
				switch change {
				case "native auth method":
					writeInitCredential(t, settings, `{"selectedAuthType":"oauth-personal"}`)
				case "companion project":
					writeInitCredential(t, project, "GOOGLE_CLOUD_PROJECT=other-project\n")
				case "ADC credential":
					writeInitCredential(t, adc, `{"type":"authorized_user","client_id":"client","client_secret":"secret","refresh_token":"other"}`)
				}
			}})
			if err := runAuthImport(cmd, []string{"gemini"}); err == nil || !strings.Contains(err.Error(), "changed since detection") {
				t.Fatalf("changed native selection was not rejected: %v", err)
			}
			saved, err := profileStore.Load("gemini", "work")
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(filepath.Join(saved.HomePath(), ".gemini", "oauth_creds.json"))
			if err != nil || saved.AuthMode != string(provider.AuthModeOAuth) || string(data) != initGeminiCredential {
				t.Fatal("failed forced import disturbed the existing account")
			}
		})
	}
}

func TestInitImportPreservesExistingProfilesOnRepeat(t *testing.T) {
	setupInitImport(t)
	detections := seedInitCredentials(t)
	if count, selected, err := importDetectedAuth(context.Background(), detections, "default", nil); err != nil || count != 2 ||
		len(selected) != 2 || selected["codex"] != "default" || selected["gemini"] != "default" {
		t.Fatalf("first import = %d, %v", count, err)
	}
	snapshots := make(map[string][]byte)
	for _, name := range []string{"codex", "gemini"} {
		prof, err := profileStore.Load(name, "default")
		if err != nil {
			t.Fatal(err)
		}
		prof.Description = "existing private notes"
		prof.Tags = []string{"work"}
		if err := prof.Save(); err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{prof.MetaPath(), filepath.Join(prof.HomePath(), ".gemini", "oauth_creds.json"), filepath.Join(prof.CodexHomePath(), "auth.json")} {
			if data, err := os.ReadFile(path); err == nil {
				snapshots[path] = data
			}
		}
	}
	for _, d := range detections {
		credential := initCodexCredential
		if d.ProviderID == "gemini" {
			credential = initGeminiCredential
		}
		writeInitCredential(t, d.Detection.Primary.Path, strings.ReplaceAll(credential, "synthetic-", "different-native-"))
	}
	if count, selected, err := importDetectedAuth(context.Background(), detectProviderAuth(registry.All()), "default", nil); err != nil || count != 0 ||
		len(selected) != 2 || selected["codex"] != "default" || selected["gemini"] != "default" {
		t.Fatalf("repeated import = %d, %v", count, err)
	}
	for path, want := range snapshots {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("repeated init changed existing account file %s: %v", path, err)
		}
	}
}

func TestInitImportRejectsInvalidDetectionWithoutBlockingOtherProvider(t *testing.T) {
	for _, kind := range []string{"nil detection", "nil primary", "invalid primary", "missing primary", "wrong provider", "detection error"} {
		t.Run(kind, func(t *testing.T) {
			setupInitImport(t)
			detections := seedInitCredentials(t)
			if detections[0].ProviderID != "codex" {
				detections[0], detections[1] = detections[1], detections[0]
			}
			switch kind {
			case "nil detection":
				detections[0].Detection = nil
			case "nil primary":
				detections[0].Detection.Primary = nil
			case "invalid primary":
				detections[0].Detection.Primary.IsValid = false
			case "missing primary":
				detections[0].Detection.Primary.Exists = false
			case "wrong provider":
				detections[0].Detection.Provider = "gemini"
			case "detection error":
				detections[0].Error = errors.New("synthetic detector failure")
			}
			// Both reporting paths must also tolerate incomplete adapter results.
			printProviderDetectionResults(detections)
			printSetupSummaryV2(detections, 0, false)
			if count, selected, err := importDetectedAuth(context.Background(), detections, "default", nil); err == nil || count != 1 ||
				len(selected) != 1 || selected["gemini"] != "default" {
				t.Fatalf("invalid detection handling = %d, %v", count, err)
			}
			if profileStore.Exists("codex", "default") || !profileStore.Exists("gemini", "default") {
				t.Fatal("invalid detection was imported or blocked the independent Gemini account")
			}
		})
	}
}

func TestInitWizardDoesNotFallbackToUnvalidatedLegacyBackup(t *testing.T) {
	setupInitImport(t)
	writeInitCredential(t, filepath.Join(os.Getenv("GEMINI_HOME"), "settings.json"), `{"email":"policy-only@example.com","theme":"private"}`)
	cmd := initImportCommand(context.Background())
	if _, err := captureStdout(t, func() error { return runInitWizard(cmd, nil) }); err != nil {
		t.Fatal(err)
	}
	profiles, err := profileStore.ListAll()
	if err != nil || len(profiles) != 0 {
		t.Fatalf("policy-only auth became an isolated profile: %+v, %v", profiles, err)
	}
	saved, err := authfile.NewVault(authfile.DefaultVaultPath()).List("gemini")
	if err != nil || len(saved) != 0 {
		t.Fatalf("rejected settings were rescued by legacy backup: %v, %v", saved, err)
	}
}

func TestInitImportCancellationLeavesNoPublishedProfiles(t *testing.T) {
	for _, duringPrepare := range []bool{false, true} {
		t.Run(map[bool]string{false: "before import", true: "during preparation"}[duringPrepare], func(t *testing.T) {
			setupInitImport(t)
			detections := seedInitCredentials(t)
			if detections[0].ProviderID != "codex" {
				detections[0], detections[1] = detections[1], detections[0]
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if duringPrepare {
				registry.Register(&initCancelProvider{Provider: codex.New(), cancel: cancel})
			} else {
				cancel()
			}
			if count, selected, err := importDetectedAuth(ctx, detections, "default", nil); count != 0 || len(selected) != 0 || !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled import = %d, %v", count, err)
			}
			if profileStore.Exists("codex", "default") || profileStore.Exists("gemini", "default") {
				t.Fatal("canceled init published a profile")
			}
			if err := runInitWizard(initImportCommand(ctx), nil); !errors.Is(err, context.Canceled) {
				t.Fatalf("wizard ignored its command context: %v", err)
			}
		})
	}
}

type initCancelProvider struct {
	provider.Provider
	cancel context.CancelFunc
}

func (p *initCancelProvider) PrepareProfile(ctx context.Context, prof *profile.Profile) error {
	if err := p.Provider.PrepareProfile(ctx, prof); err != nil {
		return err
	}
	p.cancel()
	return nil
}

func initImportCommand(ctx context.Context) *cobra.Command {
	cmd := &cobra.Command{Use: "init"}
	cmd.SetContext(ctx)
	initFlags(cmd)
	_ = cmd.Flags().Set("quick", "true")
	return cmd
}

type unexpectedInitInput struct{ t *testing.T }

func (r unexpectedInitInput) Read([]byte) (int, error) {
	r.t.Fatal("quick setup tried to read input")
	return 0, io.EOF
}

type unselectedInitProvider struct {
	provider.Provider
	t *testing.T
}

func (p unselectedInitProvider) DetectExistingAuth() (*provider.AuthDetection, error) {
	p.t.Fatal("init probed an unselected provider")
	return nil, nil
}

func TestInitQuickImportsOnlySelectedLoginWithoutPrompts(t *testing.T) {
	setupInitImport(t)
	t.Setenv("SHELL", "/bin/bash")
	registry.Register(unselectedInitProvider{gemini.New(), t})
	writeInitCredential(t, filepath.Join(os.Getenv("CODEX_HOME"), "auth.json"), initCodexCredential)
	cmd := initImportCommand(context.Background())
	cmd.SetIn(unexpectedInitInput{t})
	if err := cmd.ParseFlags([]string{"--provider", "codex", "--provider", "codex"}); err != nil {
		t.Fatal(err)
	}
	output, err := captureStdout(t, func() error { return runInitWizard(cmd, nil) })
	if err != nil || !profileStore.Exists("codex", "default") || profileStore.Exists("gemini", "default") {
		t.Fatalf("selected import failed: %s, %v", output, err)
	}
	if strings.Count(output, "Created codex/default") != 1 || strings.Contains(output, "already exists, skipping") {
		t.Fatalf("duplicate selection was processed twice: %s", output)
	}
	rcFile := getShellRCFile("bash")
	if _, err := os.Stat(rcFile); !os.IsNotExist(err) {
		t.Fatalf("default quick run edited startup file: %v", err)
	}
	prof, err := profileStore.Load("codex", "default")
	if err != nil {
		t.Fatal(err)
	}
	prof.Description = "existing account notes"
	prof.Tags = []string{"work"}
	if err := prof.Save(); err != nil {
		t.Fatal(err)
	}
	nativeAuth := filepath.Join(os.Getenv("CODEX_HOME"), "auth.json")
	writeInitCredential(t, nativeAuth, strings.ReplaceAll(initCodexCredential, "synthetic-codex", "different-native"))
	checkProfiles := checkInitFilePreservation(t, prof.MetaPath(), filepath.Join(prof.CodexHomePath(), "auth.json"), nativeAuth)
	const startupPrefix = "# existing shell settings\nexport KEEP_ME=yes\n"
	writeInitCredential(t, rcFile, startupPrefix)
	if err := cmd.Flags().Set("install-shell", "true"); err != nil {
		t.Fatal(err)
	}
	const selectedLine = `eval "$(caam shell init --profile codex/default)"`
	wantStartup := startupPrefix + "\n# caam shell integration\n" + selectedLine + "\n"
	var checkStartup func()
	for i := 0; i < 2; i++ {
		output, err := captureStdout(t, func() error { return runInitWizard(cmd, nil) })
		if err != nil {
			t.Fatal(err)
		}
		checkProfiles()
		startup, err := os.ReadFile(rcFile)
		if err != nil || string(startup) != wantStartup {
			t.Fatalf("setup did not install exactly the selected Codex mapping: %q, %v", startup, err)
		}
		if !strings.Contains(output, "Configured selected isolated profiles") || strings.Contains(output, "Created codex/default") {
			t.Fatalf("repeat setup did not report the preserved account and mapping: %s", output)
		}
		if checkStartup != nil {
			checkStartup()
		}
		checkStartup = checkInitFilePreservation(t, rcFile)
	}
}

func TestInitShellIntegrationUsesDistinctInteractiveProfiles(t *testing.T) {
	setupInitImport(t)
	seedInitCredentials(t)
	t.Setenv("SHELL", "/bin/bash")
	cmd := initImportCommand(context.Background())
	if err := cmd.ParseFlags([]string{"--quick=false", "--install-shell"}); err != nil {
		t.Fatal(err)
	}
	// The final answer declines browser configuration when a browser exists.
	cmd.SetIn(strings.NewReader("y\nwork-team\ny\npersonal+research\nn\n"))
	output, err := captureStdout(t, func() error { return runInitWizard(cmd, nil) })
	if err != nil {
		t.Fatalf("interactive setup failed: %s, %v", output, err)
	}
	for tool, name := range map[string]string{"codex": "work-team", "gemini": "personal+research"} {
		if _, check, err := profileStore.LoadRegistration(tool, name); err != nil || check() != nil {
			t.Fatalf("interactive profile %s/%s was not registered: %v", tool, name, err)
		}
		if profileStore.Exists(tool, "default") {
			t.Fatalf("setup ignored the selected name for %s", tool)
		}
	}
	startup, err := os.ReadFile(getShellRCFile("bash"))
	const wantLine = `eval "$(caam shell init --profile codex/work-team --profile gemini/personal+research)"`
	if err != nil || string(startup) != "\n# caam shell integration\n"+wantLine+"\n" {
		t.Fatalf("shell mapping lost interactive selections: %q, %v", startup, err)
	}
}

type rejectedInitImportProvider struct{ provider.Provider }

func (p rejectedInitImportProvider) ValidateToken(context.Context, *profile.Profile, bool) (*provider.ValidationResult, error) {
	return nil, errors.New("synthetic import validation failure")
}

func TestInitShellIntegrationRequiresAnAcceptedProfile(t *testing.T) {
	for _, reason := range []string{"declined", "failed import", "no login", "malformed existing", "invalid interactive name"} {
		t.Run(reason, func(t *testing.T) {
			setupInitImport(t)
			t.Setenv("SHELL", "/bin/bash")
			nativeAuth := filepath.Join(os.Getenv("CODEX_HOME"), "auth.json")
			rcFile := getShellRCFile("bash")
			writeInitCredential(t, rcFile, "# unrelated startup configuration\nexport KEEP_ME=yes\n")
			preserved := []string{rcFile}
			if reason != "no login" {
				writeInitCredential(t, nativeAuth, initCodexCredential)
				preserved = append(preserved, nativeAuth)
			}
			if reason == "failed import" {
				registry.Register(rejectedInitImportProvider{codex.New()})
			}
			if reason == "malformed existing" {
				metadata := filepath.Join(profileStore.ProfilePath("codex", "default"), "profile.json")
				writeInitCredential(t, metadata, "{not valid profile metadata")
				preserved = append(preserved, metadata)
			}
			checkPreserved := checkInitFilePreservation(t, preserved...)
			cmd := initImportCommand(context.Background())
			if err := cmd.ParseFlags([]string{"--provider", "codex", "--install-shell"}); err != nil {
				t.Fatal(err)
			}
			cmd.SetIn(unexpectedInitInput{t})
			if reason == "declined" || reason == "invalid interactive name" {
				if err := cmd.Flags().Set("quick", "false"); err != nil {
					t.Fatal(err)
				}
				answers := "n\nn\n"
				if reason == "invalid interactive name" {
					answers = "y\n_work\nn\n"
				}
				cmd.SetIn(strings.NewReader(answers))
			}
			output, err := captureStdout(t, func() error { return runInitWizard(cmd, nil) })
			if err == nil || !strings.Contains(err.Error(), "no selected isolated profiles") {
				t.Fatalf("unusable selection was mapped into the shell: %s, %v", output, err)
			}
			if strings.Contains(output, "Configured selected isolated profiles") {
				t.Fatal("setup reported a mapping for an unavailable account")
			}
			checkPreserved()
			if reason != "malformed existing" && profileStore.Exists("codex", "default") {
				t.Fatal("setup published an unaccepted account")
			}
			if profileStore.Exists("codex", "_work") {
				t.Fatal("interactive setup published a name its shell wrapper rejects")
			}
			if reason == "no login" {
				if _, err := os.Lstat(nativeAuth); !os.IsNotExist(err) {
					t.Fatalf("setup manufactured native authentication: %v", err)
				}
			}
		})
	}
}

func TestInitShellIntegrationPreservesOlderOrCustomStartup(t *testing.T) {
	for _, line := range []string{
		`eval "$(caam shell init)"`,
		`eval "$(caam shell init --tools codex --posix)"`,
		`eval "$(caam shell init --profile codex/another-account)"`,
	} {
		t.Run(line, func(t *testing.T) {
			setupInitImport(t)
			t.Setenv("SHELL", "/bin/bash")
			writeInitCredential(t, filepath.Join(os.Getenv("CODEX_HOME"), "auth.json"), initCodexCredential)
			rcFile := getShellRCFile("bash")
			writeInitCredential(t, rcFile, "# custom startup\n"+line+"\nexport KEEP_ME=yes\n")
			checkStartup := checkInitFilePreservation(t, rcFile)
			cmd := initImportCommand(context.Background())
			cmd.SetIn(unexpectedInitInput{t})
			if err := cmd.ParseFlags([]string{"--provider", "codex", "--install-shell"}); err != nil {
				t.Fatal(err)
			}
			output, err := captureStdout(t, func() error { return runInitWizard(cmd, nil) })
			if err != nil || !profileStore.Exists("codex", "default") {
				t.Fatalf("setup failed to import the selected account: %s, %v", output, err)
			}
			checkStartup()
			if !strings.Contains(output, "Kept existing shell integration") ||
				!strings.Contains(output, `eval "$(caam shell init --profile codex/default)"`) ||
				strings.Contains(output, "Configured selected isolated profiles") {
				t.Fatalf("setup misrepresented the preserved shell configuration: %s", output)
			}
		})
	}
}

func TestInitPreviewDoesNotMapMalformedRegistration(t *testing.T) {
	setupInitImport(t)
	t.Setenv("SHELL", "/bin/bash")
	nativeAuth := filepath.Join(os.Getenv("CODEX_HOME"), "auth.json")
	writeInitCredential(t, nativeAuth, initCodexCredential)
	metadata := filepath.Join(profileStore.ProfilePath("codex", "default"), "profile.json")
	writeInitCredential(t, metadata, "{not valid profile metadata")
	checkPreserved := checkInitFilePreservation(t, nativeAuth, metadata)
	cmd := initImportCommand(context.Background())
	cmd.SetIn(unexpectedInitInput{t})
	var output bytes.Buffer
	cmd.SetOut(&output)
	if err := cmd.ParseFlags([]string{"--provider", "codex", "--dry-run", "--json", "--install-shell"}); err != nil {
		t.Fatal(err)
	}
	if err := runInitWizard(cmd, nil); err == nil {
		t.Fatal("preview accepted a registration that execution cannot load")
	}
	var plan initPlan
	if err := json.Unmarshal(output.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	if len(plan.Profiles) != 1 || plan.Profiles[0].Action != "error" || plan.ShellInit != "" {
		t.Fatalf("preview mapped an invalid registration: %+v", plan)
	}
	checkPreserved()
	if _, err := os.Stat(getShellRCFile("bash")); !os.IsNotExist(err) {
		t.Fatalf("preview created a startup file: %v", err)
	}
}

func TestInitRejectsInvalidProviderBeforeDiscovery(t *testing.T) {
	setupInitImport(t)
	registry.Register(unselectedInitProvider{gemini.New(), t})
	cmd := initImportCommand(context.Background())
	if err := cmd.ParseFlags([]string{"--provider", "gemini,absent"}); err != nil {
		t.Fatal(err)
	}
	if err := runInitWizard(cmd, nil); err == nil || !strings.Contains(err.Error(), "absent") {
		t.Fatalf("invalid selection returned %v", err)
	}
	if _, err := os.Stat(os.Getenv("CAAM_HOME")); !os.IsNotExist(err) {
		t.Fatalf("invalid selection created data directory: %v", err)
	}
}

func TestInitUsesEachInteractiveAnswerAndStopsAtEOF(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		wantEOF     bool
	}{
		{"multiple buffered replies", "y\nwork\nn\n", false},
		{"input ends before the profile name", "y\n", true},
		{"no answers", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupInitImport(t)
			seedInitCredentials(t)
			cmd := initImportCommand(context.Background())
			if err := cmd.ParseFlags([]string{"--quick=false", "--no-shell"}); err != nil {
				t.Fatal(err)
			}
			// Decline optional browser setup if any browser is detected on this host.
			input := tc.input
			if !tc.wantEOF {
				input += "n\n"
			}
			cmd.SetIn(strings.NewReader(input))
			_, err := captureStdout(t, func() error { return runInitWizard(cmd, nil) })
			if tc.wantEOF && !errors.Is(err, io.EOF) || !tc.wantEOF && err != nil {
				t.Fatalf("wizard returned %v", err)
			}
			if profileStore.Exists("codex", "work") == tc.wantEOF || profileStore.Exists("codex", "default") || profileStore.Exists("gemini", "default") {
				t.Fatal("wizard published a profile inconsistent with the supplied answers")
			}
		})
	}
}

func TestInitPreviewShowsLegacyAndNewProfilesWithoutWrites(t *testing.T) {
	setupInitImport(t)
	seedInitCredentials(t)
	t.Setenv("SHELL", "/bin/fish")
	legacy := filepath.Join(os.Getenv("XDG_DATA_HOME"), "caam")
	legacyProfile := filepath.Join(legacy, "profiles", "codex", "default")
	registration, err := json.Marshal(profile.Profile{Provider: "codex", Name: "default", BasePath: legacyProfile})
	if err != nil {
		t.Fatal(err)
	}
	writeInitCredential(t, filepath.Join(legacyProfile, "profile.json"), string(registration))
	cmd := initImportCommand(context.Background())
	cmd.SetIn(unexpectedInitInput{t})
	var output bytes.Buffer
	cmd.SetOut(&output)
	if err := cmd.ParseFlags([]string{"--dry-run", "--json", "--install-shell"}); err != nil {
		t.Fatal(err)
	}
	if err := runInitWizard(cmd, nil); err != nil {
		t.Fatal(err)
	}
	var plan initPlan
	if err := json.Unmarshal(output.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	if plan.SchemaVersion != 1 || plan.MigrateFrom != legacy || plan.ShellRC != getShellRCFile("fish") || len(plan.Profiles) != 2 ||
		plan.ShellInit != "caam shell init --fish --profile codex/default --profile gemini/default | source" {
		t.Fatalf("incomplete plan: %+v", plan)
	}
	if plan.Profiles[0].Provider != "codex" || plan.Profiles[0].Action != "keep_existing" ||
		plan.Profiles[1].Provider != "gemini" || plan.Profiles[1].Action != "attempt_import" ||
		plan.Profiles[1].Source != filepath.Join(os.Getenv("GEMINI_HOME"), "oauth_creds.json") ||
		plan.Profiles[1].Destination != profileStore.ProfilePath("gemini", "default") {
		t.Fatalf("wrong predicted imports: %+v", plan.Profiles)
	}
	if strings.Contains(output.String(), "synthetic-") {
		t.Fatal("credential material appeared in the plan")
	}
	for _, path := range []string{os.Getenv("CAAM_HOME"), plan.ShellRC} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("preview wrote %s: %v", path, err)
		}
	}
}

type failedInitProvider struct{ provider.Provider }

func (p failedInitProvider) DetectExistingAuth() (*provider.AuthDetection, error) {
	return nil, errors.New("synthetic-private-error")
}

func TestInitPreviewReportsAllProvidersOnDetectionError(t *testing.T) {
	setupInitImport(t)
	registry.Register(failedInitProvider{gemini.New()})
	cmd := initImportCommand(context.Background())
	var output bytes.Buffer
	cmd.SetOut(&output)
	if err := cmd.ParseFlags([]string{"--dry-run", "--json"}); err != nil {
		t.Fatal(err)
	}
	err := runInitWizard(cmd, nil)
	if err == nil || strings.Contains(err.Error(), "synthetic-private-error") || strings.Contains(output.String(), "synthetic-private-error") {
		t.Fatalf("unsafe or missing detection failure: %v", err)
	}
	var plan initPlan
	if err := json.Unmarshal(output.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	if len(plan.Profiles) != 2 || plan.Profiles[0].Action != "no_usable_login" || plan.Profiles[1].Action != "error" || plan.Profiles[1].Error == "" {
		t.Fatalf("missing independent results: %+v", plan)
	}
}

func TestInitAutoDiscoveryFromPreviewThroughRepeatSetup(t *testing.T) {
	setupInitImport(t)
	seedInitCredentials(t)
	cmd := initImportCommand(context.Background())
	cmd.SetIn(unexpectedInitInput{t})
	var out bytes.Buffer
	cmd.SetOut(&out)
	if err := cmd.ParseFlags([]string{"--auto-discover", "--provider", "codex,codex", "--dry-run", "--json"}); err != nil {
		t.Fatal(err)
	}
	if err := runInitWizard(cmd, nil); err != nil {
		t.Fatal(err)
	}
	var plan initPlan
	if err := json.Unmarshal(out.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	d := plan.AutoDiscovery
	if d == nil || d.Path != config.SPMConfigPath() || !d.Changed || !d.Configured.Enabled || d.Configured.AllProviders ||
		!slices.Equal(d.Configured.Providers, []string{"codex"}) || d.Configured.AppliesOn != "daemon_start" {
		t.Fatalf("incorrect discovery preview: %+v", d)
	}
	if _, err := os.Stat(os.Getenv("CAAM_HOME")); !os.IsNotExist(err) {
		t.Fatalf("preview wrote under CAAM_HOME: %v", err)
	}
	if err := cmd.ParseFlags([]string{"--dry-run=false", "--json=false"}); err != nil {
		t.Fatal(err)
	}
	if _, err := captureStdout(t, func() error { return runInitWizard(cmd, nil) }); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadDaemonSPMConfig()
	if err != nil || !cfg.Daemon.Discovery.Enabled || !slices.Equal(cfg.Daemon.Discovery.Providers, []string{"codex"}) {
		t.Fatalf("incorrect saved discovery settings: %+v, %v", cfg, err)
	}
	if !profileStore.Exists("codex", "default") || profileStore.Exists("gemini", "default") || !strings.Contains(out.String(), "caam daemon start") {
		t.Fatal("setup lost the selected import or activation guidance")
	}
	before, err := os.Stat(config.SPMConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := captureStdout(t, func() error { return runInitWizard(cmd, nil) }); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(config.SPMConfigPath())
	if err != nil || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		t.Fatalf("repeat setup rewrote discovery configuration: %v", err)
	}
}

func TestInitAutoDiscoveryKeepsConfiguredScopeAndTimings(t *testing.T) {
	setupInitImport(t)
	t.Setenv("CAAM_ALERTS_NOTIFICATIONS_WEBHOOK", "https://example.invalid/synthetic-webhook")
	writeInitCredential(t, config.SPMConfigPath(), "daemon:\n  discovery:\n    providers: [gemini]\n    poll_interval: 19s\n    debounce_interval: 3s\n")
	cmd := initImportCommand(context.Background())
	if err := cmd.Flags().Set("auto-discover", "true"); err != nil {
		t.Fatal(err)
	}
	if _, err := captureStdout(t, func() error { return runInitWizard(cmd, nil) }); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadDaemonSPMConfig()
	if err != nil {
		t.Fatal(err)
	}
	d := daemonDiscoveryConfiguration(cfg.Daemon.Discovery)
	if !d.Enabled || !slices.Equal(d.Providers, []string{"gemini"}) || d.PollInterval != "19s" || d.DebounceInterval != "3s" {
		t.Fatalf("enabling capture lost existing policy: %+v", d)
	}
	stored, err := os.ReadFile(config.SPMConfigPath())
	if err != nil || bytes.Contains(stored, []byte("synthetic-webhook")) {
		t.Fatalf("saved discovery settings included an environment-only webhook: %v", err)
	}
}

func TestInitAutoDiscoveryRequiresSuccessfulSetup(t *testing.T) {
	setupInitImport(t)
	seedInitCredentials(t)
	registry.Register(failedInitProvider{gemini.New()})
	cmd := initImportCommand(context.Background())
	if err := cmd.Flags().Set("auto-discover", "true"); err != nil {
		t.Fatal(err)
	}
	_, err := captureStdout(t, func() error { return runInitWizard(cmd, nil) })
	if err == nil || !profileStore.Exists("codex", "default") {
		t.Fatalf("partial import returned %v", err)
	}
	if _, err := os.Stat(config.SPMConfigPath()); !os.IsNotExist(err) {
		t.Fatalf("failed setup enabled continuing capture: %v", err)
	}
}

func TestSetupNamedUnattendedAccounts(t *testing.T) {
	setupInitImport(t)
	seedInitCredentials(t)
	registered, _, err := rootCmd.Find([]string{"setup"})
	if err != nil || registered != setupCmd || registered.RunE == nil || registered.Flags().Lookup("yes") == nil {
		t.Fatalf("setup wizard unavailable: %v", err)
	}
	for _, sub := range []string{"distributed", "codex-store"} {
		cmd, _, err := rootCmd.Find([]string{"setup", sub})
		if err != nil || cmd.Name() != sub || cmd.Flags().Lookup("name") != nil {
			t.Fatalf("setup subcommand %q has conflicting wizard flags: %v", sub, err)
		}
	}
	run := func(args ...string) (string, error) {
		t.Helper()
		cmd := &cobra.Command{Use: registered.Use, Args: registered.Args, RunE: registered.RunE}
		initFlags(cmd)
		cmd.SetIn(unexpectedInitInput{t})
		var output bytes.Buffer
		cmd.SetOut(&output)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(args)
		_, err := captureStdout(t, func() error { return cmd.ExecuteContext(context.Background()) })
		if cmd.Flags().Changed("dry-run") && !isReadOnlyDiscovery(cmd) {
			t.Error("setup preview would run data migration")
		}
		return output.String(), err
	}
	if _, err := run("--yes", "--name", "../escape"); err == nil {
		t.Fatal("setup accepted a profile path in place of a name")
	}
	path := filepath.Join(os.Getenv("CODEX_HOME"), "auth.json")
	preview, err := run("--dry-run", "--json", "--name", "personal", "--provider", "codex")
	var plan initPlan
	if err != nil || json.Unmarshal([]byte(preview), &plan) != nil || len(plan.Profiles) != 1 ||
		plan.Profiles[0].Action != "attempt_import" || plan.Profiles[0].Profile != "personal" ||
		plan.Profiles[0].Destination != profileStore.ProfilePath("codex", "personal") {
		t.Fatalf("incorrect named preview: %s, %v", preview, err)
	}
	if _, err := os.Stat(os.Getenv("CAAM_HOME")); !os.IsNotExist(err) {
		t.Fatalf("invalid or preview setup wrote files: %v", err)
	}
	if _, err := run("--yes", "--provider", "codex", "--name", "personal"); err != nil {
		t.Fatal(err)
	}
	workCredential := strings.ReplaceAll(initCodexCredential, "synthetic-codex", "synthetic-work")
	writeInitCredential(t, path, workCredential)
	for _, name := range []string{"work", "personal"} {
		if _, err := run("--yes", "--provider", "codex", "--name", name); err != nil {
			t.Fatal(err)
		}
	}
	for name, want := range map[string]string{"personal": initCodexCredential, "work": workCredential} {
		prof, err := profileStore.Load("codex", name)
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(prof.CodexHomePath(), "auth.json"))
		if err != nil || string(got) != want {
			t.Fatalf("incorrect credential in profile %q: %v", name, err)
		}
	}
	if profileStore.Exists("codex", "default") || profileStore.Exists("gemini", "work") {
		t.Fatal("named setup wrote an unselected profile")
	}
}

func TestInitAndSetupValidateBeforeMigratingLegacyData(t *testing.T) {
	setupInitImport(t)
	oldVault, oldProjects, oldHealth, oldRunner, oldCfg := vault, projectStore, healthStore, runner, cfg
	t.Cleanup(func() {
		vault, projectStore, healthStore, runner, cfg = oldVault, oldProjects, oldHealth, oldRunner, oldCfg
	})
	legacy := filepath.Join(os.Getenv("XDG_DATA_HOME"), "caam", "legacy-marker")
	writeInitCredential(t, legacy, "saved account data")
	run := func(wizard *cobra.Command, args ...string) error {
		t.Helper()
		root := &cobra.Command{Use: "caam", PersistentPreRunE: rootCmd.PersistentPreRunE}
		cmd := &cobra.Command{Use: wizard.Use, Args: wizard.Args, RunE: wizard.RunE}
		initFlags(cmd)
		root.AddCommand(cmd)
		root.SetIn(unexpectedInitInput{t})
		root.SetOut(io.Discard)
		root.SetErr(io.Discard)
		root.SetArgs(append([]string{cmd.Name()}, args...))
		_, err := captureStdout(t, func() error { return root.ExecuteContext(context.Background()) })
		return err
	}
	for _, wizard := range []*cobra.Command{initCmd, setupCmd} {
		for _, args := range [][]string{{"--yes", "--name", "../escape"}, {"--yes", "--provider", "absent-provider"}} {
			if err := run(wizard, args...); err == nil {
				t.Fatalf("%s accepted %v", wizard.Name(), args)
			}
		}
		if err := run(wizard, "--dry-run", "--provider", "codex", "--json"); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(os.Getenv("CAAM_HOME")); !os.IsNotExist(err) {
			t.Fatalf("%s copied legacy data on a rejected request or preview: %v", wizard.Name(), err)
		}
	}
	writeInitCredential(t, filepath.Join(os.Getenv("CODEX_HOME"), "auth.json"), initCodexCredential)
	marker := filepath.Join(config.DefaultDataPath(), "legacy-marker")
	if err := os.MkdirAll(marker, 0700); err != nil {
		t.Fatal(err)
	}
	for _, wizard := range []*cobra.Command{initCmd, setupCmd} {
		err := run(wizard, "--yes", "--provider", "codex")
		if err == nil || !strings.Contains(err.Error(), "migrate legacy accounts") {
			t.Fatalf("%s continued after a migration conflict: %v", wizard.Name(), err)
		}
		if profileStore.Exists("codex", "default") {
			t.Fatalf("%s imported the native account after migration failed", wizard.Name())
		}
	}
	if err := os.Rename(marker, marker+".previous"); err != nil {
		t.Fatal(err)
	}
	if err := run(setupCmd, "--yes", "--provider", "codex"); err != nil {
		t.Fatal(err)
	}
	if !profileStore.Exists("codex", "default") {
		t.Fatal("setup did not import the native account after migration recovered")
	}
	data, err := os.ReadFile(marker)
	if err != nil || string(data) != "saved account data" {
		t.Fatalf("valid setup failed to migrate legacy data: %v", err)
	}
}
