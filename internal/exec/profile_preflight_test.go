package exec

import (
	"context"
	"errors"
	"fmt"
	"os"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/gemini"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/opencode"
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

type commandPolicyProvider struct {
	mockProvider
	calls int
	err   error
}

func (p *commandPolicyProvider) PrepareRunCommand(_ context.Context, cmd *osexec.Cmd) error {
	p.calls++
	if cmd.Dir == "" || len(cmd.Env) == 0 {
		return errors.New("command policy did not receive the prepared process")
	}
	return p.err
}

func TestRunnersApplyProviderCommandPolicyBeforeLaunch(t *testing.T) {
	for _, smart := range []bool{false, true} {
		t.Run(fmt.Sprintf("smart=%v", smart), func(t *testing.T) {
			failure := errors.New("native session policy refused command")
			prov := &commandPolicyProvider{mockProvider: mockProvider{id: "gemini", defaultBin: "true"}, err: failure}
			prof := &profile.Profile{Name: "test", Provider: "gemini", BasePath: t.TempDir()}
			runner := NewRunner(provider.NewRegistry())
			run := runner.Run
			if smart {
				run = NewSmartRunner(runner, SmartRunnerOptions{}).Run
			}
			err := run(t.Context(), RunOptions{Profile: prof, Provider: prov, NoLock: true, WorkDir: t.TempDir()})
			if !errors.Is(err, failure) || prov.calls != 1 {
				t.Fatalf("provider command policy bypassed: calls=%d error=%v", prov.calls, err)
			}
		})
	}
}

func openCodeRunnerProfile(t *testing.T, body string) (*profile.Profile, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("native child fixture uses a POSIX shell")
	}
	bin, markers := t.TempDir(), t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("CAAM_OPENCODE_LEGACY", "")
	t.Setenv("OPENCODE_DB", filepath.Join(t.TempDir(), "unrelated.db"))
	t.Setenv("OPENCODE_AUTH_CONTENT", "SYNTHETIC-AMBIENT-OVERRIDE")
	store := profile.NewStore(t.TempDir())
	prof, err := store.Create("opencode", "selected", "api-key")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("CAAM_TEST_NATIVE_HOME", prof.HomePath())
	t.Setenv("CAAM_TEST_MARKERS", markers)
	if err := os.WriteFile(filepath.Join(bin, "opencode"), []byte("#!/bin/sh\nset -eu\n"+body), 0700); err != nil {
		t.Fatal(err)
	}
	return prof, markers
}

func TestOpenCodeExecUsesPrivateNativeSession(t *testing.T) {
	for _, smart := range []bool{false, true} {
		for _, code := range []int{0, 37} {
			t.Run(fmt.Sprintf("smart=%v/exit=%d", smart, code), func(t *testing.T) {
				prof, markers := openCodeRunnerProfile(t, `
test "$1" = --standalone
shift
test "$HOME" = "$CAAM_TEST_NATIVE_HOME"
test "$XDG_DATA_HOME" = "$HOME/.local/share"
test "$XDG_STATE_HOME" = "$HOME/.local/state"
test -z "${OPENCODE_DB+set}" && test -z "${OPENCODE_AUTH_CONTENT+set}"
test -f "$HOME/../.lock"
printf '%s\n' "$@" > "$CAAM_TEST_MARKERS/args"
printf '%s' "$PWD" > "$CAAM_TEST_MARKERS/directory"
exit "$CAAM_TEST_EXIT"
`)
				workDir := t.TempDir()
				if resolved, err := filepath.EvalSymlinks(workDir); err == nil {
					workDir = resolved
				}
				runner := NewRunner(provider.NewRegistry())
				run := runner.Run
				if smart {
					run = NewSmartRunner(runner, SmartRunnerOptions{}).Run
				}
				err := run(t.Context(), RunOptions{Profile: prof, Provider: opencode.New(), WorkDir: workDir,
					Args: []string{"run", "", "prompt with spaces", "--", "service"}, Env: map[string]string{"CAAM_TEST_EXIT": fmt.Sprint(code)}})
				var exited *ExitCodeError
				if code == 0 && err != nil || code != 0 && (!errors.As(err, &exited) || exited.Code != code) {
					t.Fatalf("native exit was not preserved: %v", err)
				}
				if data, err := os.ReadFile(filepath.Join(markers, "args")); err != nil || string(data) != "run\n\nprompt with spaces\n--\nservice\n" {
					t.Fatalf("native input changed: %q, %v", data, err)
				}
				if data, err := os.ReadFile(filepath.Join(markers, "directory")); err != nil || string(data) != workDir {
					t.Fatalf("project directory changed: %q, %v", data, err)
				}
				if prof.IsLocked() || prof.LastUsedAt.IsZero() {
					t.Fatal("completed private session did not release ownership and record use")
				}
			})
		}
	}
}

func TestOpenCodeExecRejectsPersistentAndAttachedServers(t *testing.T) {
	for _, args := range [][]string{{"service", "start"}, {"--print-logs", "serve"}, {"run", "--server", "https://elsewhere.invalid"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			prof, markers := openCodeRunnerProfile(t, `printf started > "$CAAM_TEST_MARKERS/started"`)
			err := NewRunner(provider.NewRegistry()).Run(t.Context(), RunOptions{Profile: prof, Provider: opencode.New(), Args: args})
			if err == nil {
				t.Fatal("unmanaged server command was allowed")
			}
			if _, err := os.Stat(filepath.Join(markers, "started")); !os.IsNotExist(err) || prof.IsLocked() {
				t.Fatal("refused server command reached the child or retained its lease")
			}
		})
	}
}

func TestOpenCodeExecHonorsExplicitLegacyClient(t *testing.T) {
	for _, inherited := range []bool{false, true} {
		t.Run(fmt.Sprintf("inherited=%v", inherited), func(t *testing.T) {
			prof, markers := openCodeRunnerProfile(t, `printf '%s\n' "$@" > "$CAAM_TEST_MARKERS/args"`)
			explicit := map[string]string{"CAAM_OPENCODE_LEGACY": "1"}
			if inherited {
				t.Setenv("CAAM_OPENCODE_LEGACY", "1")
				explicit = nil
			}
			err := NewRunner(provider.NewRegistry()).Run(t.Context(), RunOptions{Profile: prof, Provider: opencode.New(),
				Args: []string{"--legacy-client-option", "literal"}, Env: explicit})
			if err != nil {
				t.Fatal(err)
			}
			if data, err := os.ReadFile(filepath.Join(markers, "args")); err != nil || string(data) != "--legacy-client-option\nliteral\n" {
				t.Fatalf("explicit legacy client received V2 arguments: %q, %v", data, err)
			}
		})
	}
}

func TestOpenCodeExecCancellationJoinsServerBeforeUnlock(t *testing.T) {
	prof, markers := openCodeRunnerProfile(t, `
test "$1" = --standalone
sleep 10 &
server=$!
cleanup() {
  test -f "$HOME/../.lock" || exit 9
  sleep 0.03
  kill "$server" 2>/dev/null || true
  wait "$server" 2>/dev/null || true
  printf cleaned > "$CAAM_TEST_MARKERS/cleaned"
  exit 0
}
trap cleanup TERM INT
printf ready > "$CAAM_TEST_MARKERS/ready"
wait "$server"
`)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- NewRunner(provider.NewRegistry()).Run(ctx, RunOptions{Profile: prof, Provider: opencode.New()})
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(markers, "ready")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("private native session did not start")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation was not propagated: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("private native session did not finish cleanup")
	}
	if data, err := os.ReadFile(filepath.Join(markers, "cleaned")); err != nil || string(data) != "cleaned" {
		t.Fatalf("native server was not joined before returning: %q, %v", data, err)
	}
	if prof.IsLocked() {
		t.Fatal("canceled session retained its profile lock")
	}
	if prof.LastUsedAt.IsZero() {
		t.Fatal("canceled native session did not record its profile use")
	}
}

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
				if resolved, err := filepath.EvalSymlinks(workDir); err == nil {
					workDir = resolved
				}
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
