package exec

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/gemini"
)

type preflightProvider struct {
	mockProvider
	calls         int
	commandChosen bool
	prepareErr    error
}

func (p *preflightProvider) PrepareRun(context.Context, *profile.Profile) error {
	p.calls++
	return p.prepareErr
}

func (p *preflightProvider) DefaultBin() string {
	p.commandChosen = true
	return p.mockProvider.DefaultBin()
}

func TestRunRequiredProfilePreflight(t *testing.T) {
	for _, smart := range []bool{false, true} {
		t.Run(map[bool]string{false: "normal", true: "smart-claude"}[smart], func(t *testing.T) {
			failure := errors.New("malformed Claude settings")
			mock := &preflightProvider{
				mockProvider: mockProvider{id: "claude", defaultBin: "true"},
				prepareErr:   failure,
			}
			prof := &profile.Profile{Name: "test", Provider: "claude", BasePath: t.TempDir()}
			runner := NewRunner(provider.NewRegistry())
			run := runner.Run
			if smart {
				run = NewSmartRunner(runner, SmartRunnerOptions{}).Run
			}
			err := run(context.Background(), RunOptions{Profile: prof, Provider: mock, NoLock: true})
			if !errors.Is(err, failure) || mock.calls != 1 || mock.commandChosen {
				t.Fatalf("required preflight was bypassed: err=%v calls=%d command=%v", err, mock.calls, mock.commandChosen)
			}
		})
	}
}

func TestRunSkipsRequiredProfilePreflightForGlobalEnv(t *testing.T) {
	mock := &preflightProvider{
		mockProvider: mockProvider{id: "test", defaultBin: "true"},
		prepareErr:   errors.New("must not run for global vault execution"),
	}
	prof := &profile.Profile{Name: "test", Provider: "test", BasePath: t.TempDir()}
	err := NewRunner(provider.NewRegistry()).Run(context.Background(), RunOptions{
		Profile: prof, Provider: mock, NoLock: true, UseGlobalEnv: true,
	})
	if err != nil || mock.calls != 0 {
		t.Fatalf("global preflight: err=%v calls=%d", err, mock.calls)
	}
}

var _ provider.ProfileRunPreparer = (*preflightProvider)(nil)

type capturedGeminiProvider struct {
	*gemini.Provider
	beforeCommand func()
}

func (p *capturedGeminiProvider) DefaultBin() string {
	if p.beforeCommand != nil {
		p.beforeCommand()
	}
	return "sh"
}

func TestRunnersUseCapturedGeminiAPIKey(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("native child fixture uses a POSIX shell")
	}
	for _, smart := range []bool{false, true} {
		for _, scenario := range []string{"saved key", "explicit override", "source replacement", "workspace conflict", "workspace change"} {
			t.Run(fmt.Sprintf("smart=%v/%s", smart, scenario), func(t *testing.T) {
				prof := &profile.Profile{Name: "selected", Provider: "gemini", AuthMode: "api-key",
					BasePath: filepath.Join(t.TempDir(), "gemini", "selected")}
				dir := filepath.Join(prof.HomePath(), ".gemini")
				if err := os.MkdirAll(dir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := prof.Save(); err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(dir, ".env")
				if err := os.WriteFile(path, []byte("GEMINI_API_KEY=SYNTHETIC-SAVED-KEY\n"), 0600); err != nil {
					t.Fatal(err)
				}
				marker := filepath.Join(t.TempDir(), "child-environment")
				workDir := t.TempDir()
				workspace := filepath.Join(workDir, ".gemini", "settings.json")
				writeWorkspace := func(settings string) {
					if err := os.MkdirAll(filepath.Dir(workspace), 0700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(workspace, []byte(settings), 0600); err != nil {
						t.Fatal(err)
					}
				}
				t.Setenv("GEMINI_CLI_SYSTEM_SETTINGS_PATH", filepath.Join("policy", "settings.json"))
				t.Setenv("GEMINI_CLI_SYSTEM_DEFAULTS_PATH", "")
				t.Setenv("GEMINI_API_KEY", "SYNTHETIC-AMBIENT")
				t.Setenv("GOOGLE_GEMINI_BASE_URL", "https://ambient.invalid")
				t.Setenv("GOOGLE_CLOUD_ACCESS_TOKEN", "SYNTHETIC-EXTERNAL")
				t.Setenv("OPENAI_API_KEY", "unrelated")
				prov := &capturedGeminiProvider{Provider: gemini.New()}
				switch scenario {
				case "workspace conflict":
					writeWorkspace(`{"security":{"auth":{"selectedType":"oauth-personal"}}}`)
				case "workspace change":
					prov.beforeCommand = func() {
						writeWorkspace(`{"security":{"auth":{"useExternal":true}}}`)
					}
				case "source replacement":
					prov.beforeCommand = func() {
						if err := os.WriteFile(path, []byte("GEMINI_API_KEY=SYNTHETIC-REPLACEMENT\n"), 0600); err != nil {
							t.Fatal(err)
						}
					}
				}
				explicit := map[string]string{"CAAM_TEST_GEMINI_CAPTURE": marker}
				wantKey, wantEndpoint := "SYNTHETIC-SAVED-KEY", ""
				if scenario == "explicit override" {
					explicit["GEMINI_API_KEY"], explicit["GOOGLE_GEMINI_BASE_URL"] = "SYNTHETIC-EXPLICIT", "https://explicit.invalid"
					wantKey, wantEndpoint = explicit["GEMINI_API_KEY"], explicit["GOOGLE_GEMINI_BASE_URL"]
				}
				runner := NewRunner(provider.NewRegistry())
				run := runner.Run
				if smart {
					run = NewSmartRunner(runner, SmartRunnerOptions{}).Run
				}
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				err := run(ctx, RunOptions{Profile: prof, Provider: prov, Env: explicit, WorkDir: workDir,
					Args: []string{"-c", "printf '%s\\n' \"$GEMINI_API_KEY\" \"$GOOGLE_GEMINI_BASE_URL\" \"$GOOGLE_CLOUD_ACCESS_TOKEN\" \"$OPENAI_API_KEY\" > \"$CAAM_TEST_GEMINI_CAPTURE\""}})
				if scenario == "source replacement" || scenario == "workspace conflict" || scenario == "workspace change" {
					want := "profile environment changed before launch"
					if scenario == "workspace conflict" {
						want = "gemini project or system authentication selection conflicts"
					}
					if err == nil || !strings.Contains(err.Error(), want) {
						t.Fatalf("%s did not refuse process startup: %v", scenario, err)
					}
					if _, err := os.Stat(marker); !os.IsNotExist(err) {
						t.Fatal("child started with a superseded account")
					}
					if scenario == "source replacement" {
						data, err := os.ReadFile(path)
						if err != nil || string(data) != "GEMINI_API_KEY=SYNTHETIC-REPLACEMENT\n" {
							t.Fatal("startup refusal overwrote the independent login")
						}
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				data, err := os.ReadFile(marker)
				if err != nil || string(data) != strings.Join([]string{wantKey, wantEndpoint, "", "unrelated", ""}, "\n") {
					t.Fatal("real child did not receive the selected credential and route")
				}
				data, err = os.ReadFile(path)
				if err != nil || string(data) != "GEMINI_API_KEY=SYNTHETIC-SAVED-KEY\n" {
					t.Fatal("running a saved API-key profile changed its credential")
				}
			})
		}
	}
}
