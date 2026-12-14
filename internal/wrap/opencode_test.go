package wrap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	caamdb "github.com/Dicklesworthstone/coding_agent_account_manager/internal/db"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/opencode"
)

type fakeV2Accounts struct {
	rows     []opencode.Account
	lists    int
	switches []string
	inputs   []string
	runs     int
	onList   func(int)
	onRun    func(int, opencode.RunOptions) (opencode.RunResult, error)
}

func (a *fakeV2Accounts) List(context.Context) ([]opencode.Account, error) {
	a.lists++
	if a.onList != nil {
		a.onList(a.lists)
	}
	return append([]opencode.Account(nil), a.rows...), nil
}

func (a *fakeV2Accounts) SwitchIfCurrent(_ context.Context, integration, id, current string) error {
	active, err := openCodeCurrent(a.rows, integration)
	if err != nil || active.ID != current {
		return opencode.ErrSelectionChanged
	}
	for i := range a.rows {
		if a.rows[i].Integration == integration {
			a.rows[i].Active = a.rows[i].ID == id
		}
	}
	a.switches = append(a.switches, integration+"/"+id)
	return nil
}

func (a *fakeV2Accounts) Run(ctx context.Context, opts opencode.RunOptions) (opencode.RunResult, error) {
	if opts.Expected != nil {
		active, err := openCodeCurrent(a.rows, opts.Expected.Integration)
		if err != nil || active != *opts.Expected {
			return opencode.RunResult{ExitCode: 1}, opencode.ErrSelectionChanged
		}
	}
	a.runs++
	if a.onRun != nil {
		return a.onRun(a.runs, opts)
	}
	data, err := io.ReadAll(opts.Stdin)
	if err != nil {
		return opencode.RunResult{ExitCode: 1, Started: true}, err
	}
	a.inputs = append(a.inputs, string(data))
	if a.runs == 1 {
		fmt.Fprint(opts.Stderr, "native rate li")
		fmt.Fprint(opts.Stderr, "mit exceeded\n")
		return opencode.RunResult{ExitCode: 7, Started: true}, nil
	}
	return opencode.RunResult{Started: true}, ctx.Err()
}

func (*fakeV2Accounts) CooldownScope(integration string) string { return "v2-test/" + integration }

func v2RunConfig() Config {
	cfg := DefaultConfig()
	cfg.Provider = "opencode"
	cfg.Args = []string{"run", "--model", "openai/test", "prompt"}
	cfg.Stdin = strings.NewReader("replayed prompt")
	cfg.ReplayStdin = true
	cfg.Stdout, cfg.Stderr = io.Discard, io.Discard
	cfg.InitialDelay, cfg.MaxDelay, cfg.Jitter = time.Millisecond, time.Millisecond, false
	cfg.MaxRetries = 2
	return cfg
}

func v2RunAccounts() *fakeV2Accounts {
	return &fakeV2Accounts{rows: []opencode.Account{
		{Integration: "openai", ID: "first", Method: "key", Active: true},
		{Integration: "anthropic", ID: "unrelated", Method: "key", Active: true},
		{Integration: "openai", ID: "expired", Method: "oauth", NeedsAuth: true},
		{Integration: "openai", ID: "external", Method: "external"},
		{Integration: "openai", ID: "second", Method: "oauth"},
		{Integration: "openai", ID: "third", Method: "key"},
	}}
}

func TestOpenCodeV2RetriesOnlySelectedIntegrationWithExactInput(t *testing.T) {
	a := v2RunAccounts()
	result := RunOpenCode(t.Context(), a, v2RunConfig(), "openai", nil)
	if result.Err != nil || result.ExitCode != 0 || result.RetryCount != 1 || !result.RateLimitHit {
		t.Fatalf("result=%+v", result)
	}
	if !reflect.DeepEqual(a.inputs, []string{"replayed prompt", "replayed prompt"}) || !reflect.DeepEqual(a.switches, []string{"openai/second"}) || !a.rows[1].Active {
		t.Fatalf("inputs=%q switches=%q unrelated=%+v", a.inputs, a.switches, a.rows[1])
	}
}

func TestOpenCodeV2NativeOnceDoesNotInspectOrSelectAccounts(t *testing.T) {
	a := v2RunAccounts()
	cfg := v2RunConfig()
	cfg.Args = nil
	result := RunOpenCode(t.Context(), a, cfg, "", nil)
	if result.Err != nil || result.ExitCode != 7 || a.runs != 1 || a.lists != 0 || len(a.switches) != 0 {
		t.Fatalf("result=%+v runs=%d lists=%d switches=%q", result, a.runs, a.lists, a.switches)
	}
}

func TestOpenCodeV2NeverRetriesSuccessfulUnrelatedOrFailedOutput(t *testing.T) {
	for _, test := range []struct {
		name, output string
		exit         int
		brokenWriter bool
	}{
		{name: "successful discussion", output: "explain rate limits", exit: 0},
		{name: "unrelated failure", output: "project not found", exit: 3},
		{name: "output failure", output: "rate limit", exit: 7, brokenWriter: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			a := v2RunAccounts()
			a.onRun = func(_ int, opts opencode.RunOptions) (opencode.RunResult, error) {
				fmt.Fprintln(opts.Stdout, test.output)
				return opencode.RunResult{Started: true, ExitCode: test.exit}, nil
			}
			cfg := v2RunConfig()
			if test.brokenWriter {
				cfg.Stdout = v2FailWriter{}
			}
			result := RunOpenCode(t.Context(), a, cfg, "openai", nil)
			if a.runs != 1 || len(a.switches) != 0 || (result.Err != nil) != test.brokenWriter {
				t.Fatalf("result=%+v runs=%d switches=%q", result, a.runs, a.switches)
			}
		})
	}
}

type v2FailWriter struct{}

func (v2FailWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestOpenCodeV2RetryBudgetAndExhaustedAccounts(t *testing.T) {
	for _, budget := range []int{0, 1, 5} {
		t.Run(fmt.Sprint(budget), func(t *testing.T) {
			a := v2RunAccounts()
			a.onRun = func(_ int, opts opencode.RunOptions) (opencode.RunResult, error) {
				fmt.Fprintln(opts.Stderr, "429 too many requests")
				return opencode.RunResult{Started: true, ExitCode: 19}, nil
			}
			cfg := v2RunConfig()
			cfg.MaxRetries = budget
			result := RunOpenCode(t.Context(), a, cfg, "openai", nil)
			want := min(budget+1, 3)
			if result.Err != nil || result.ExitCode != 19 || a.runs != want || result.RetryCount != want-1 {
				t.Fatalf("result=%+v runs=%d", result, a.runs)
			}
			for _, id := range a.switches {
				if id == "openai/first" || id == "openai/expired" || id == "openai/external" {
					t.Fatalf("ineligible account retried: %q", a.switches)
				}
			}
		})
	}
}

func TestOpenCodeV2RefusesChangedCurrentAndRefreshesBackups(t *testing.T) {
	for _, change := range []string{"selection", "candidate", "cancellation"} {
		t.Run(change, func(t *testing.T) {
			a := v2RunAccounts()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			a.onList = func(n int) {
				if n != 3 {
					return
				}
				switch change {
				case "selection":
					a.rows[0].ID = "new-login"
				case "candidate":
					a.rows[4].NeedsAuth = true
				case "cancellation":
					cancel()
				}
			}
			result := RunOpenCode(ctx, a, v2RunConfig(), "openai", nil)
			switch change {
			case "selection":
				if !errors.Is(result.Err, opencode.ErrSelectionChanged) || len(a.switches) != 0 || a.runs != 1 {
					t.Fatalf("changed login overwritten: result=%+v switches=%q", result, a.switches)
				}
			case "candidate":
				if result.Err != nil || !reflect.DeepEqual(a.switches, []string{"openai/third"}) {
					t.Fatalf("candidate not rechecked: result=%+v switches=%q", result, a.switches)
				}
			case "cancellation":
				if !errors.Is(result.Err, context.Canceled) || len(a.switches) != 0 || a.runs != 1 {
					t.Fatalf("cancellation changed selection: result=%+v switches=%q", result, a.switches)
				}
			}
		})
	}
}

func TestOpenCodeV2RejectsConsumedStreamingInput(t *testing.T) {
	a := v2RunAccounts()
	cfg := v2RunConfig()
	cfg.ReplayStdin = false
	result := RunOpenCode(t.Context(), a, cfg, "openai", nil)
	if result.Err == nil || !strings.Contains(result.Err.Error(), "stdin") || a.runs != 1 || len(a.switches) != 0 {
		t.Fatalf("unsafe replay: result=%+v switches=%q", result, a.switches)
	}
}

func TestOpenCodeV2PersistentCooldownsAndProviderDeadline(t *testing.T) {
	history, err := caamdb.OpenAt(filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer history.Close()
	a := v2RunAccounts()
	a.onRun = func(_ int, opts opencode.RunOptions) (opencode.RunResult, error) {
		fmt.Fprint(opts.Stderr, "rate limit\nRetry-Af")
		fmt.Fprintln(opts.Stderr, "ter: 7200")
		return opencode.RunResult{Started: true, ExitCode: 9}, nil
	}
	cfg := v2RunConfig()
	cfg.MaxRetries = 0
	result := RunOpenCode(t.Context(), a, cfg, "openai", history)
	if result.Err != nil || result.ExitCode != 9 || len(a.switches) != 0 {
		t.Fatalf("result=%+v switches=%q", result, a.switches)
	}
	hold, err := history.ActiveCooldown(a.CooldownScope("openai"), "first", time.Now())
	if err != nil || hold == nil || time.Until(hold.CooldownUntil) < 119*time.Minute {
		t.Fatalf("provider deadline lost: hold=%+v error=%v", hold, err)
	}
	a.runs = 0
	result = RunOpenCode(t.Context(), a, cfg, "openai", history)
	if result.Err == nil || a.runs != 0 {
		t.Fatalf("cooldown ignored: result=%+v runs=%d", result, a.runs)
	}
	_, err = history.ClearCooldown(a.CooldownScope("openai"), "first")
	if err != nil {
		t.Fatal(err)
	}
	_, err = history.SetCooldown(a.CooldownScope("openai"), "second", time.Now(), time.Hour, "held")
	if err != nil {
		t.Fatal(err)
	}
	a.onRun = nil
	result = RunOpenCode(t.Context(), a, v2RunConfig(), "openai", history)
	if result.Err != nil || !reflect.DeepEqual(a.switches, []string{"openai/third"}) {
		t.Fatalf("backup cooldown ignored: result=%+v switches=%q", result, a.switches)
	}
}

func TestOpenCodeV2RoutesAroundPersistedCooldownBeforeStartingWork(t *testing.T) {
	for _, held := range [][]string{{"first"}, {"first", "second"}, {"first", "second", "third"}} {
		t.Run(strings.Join(held, "+"), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "history.db")
			history, err := caamdb.OpenAt(path)
			if err != nil {
				t.Fatal(err)
			}
			a := v2RunAccounts()
			for _, id := range held {
				if _, err := history.SetCooldown(a.CooldownScope("openai"), id, time.Now(), time.Hour, "previous invocation"); err != nil {
					t.Fatal(err)
				}
			}
			if err := history.Close(); err != nil {
				t.Fatal(err)
			}
			history, err = caamdb.OpenAt(path)
			if err != nil {
				t.Fatal(err)
			}
			defer history.Close()
			a.onRun = func(_ int, opts opencode.RunOptions) (opencode.RunResult, error) {
				data, err := io.ReadAll(opts.Stdin)
				a.inputs = append(a.inputs, string(data))
				return opencode.RunResult{Started: true}, err
			}
			result := RunOpenCode(t.Context(), a, v2RunConfig(), "openai", history)
			if len(held) == 3 {
				if result.Err == nil || !strings.Contains(result.Err.Error(), "no eligible alternative") || a.runs != 0 || len(a.switches) != 0 {
					t.Fatalf("exhausted pool changed or started work: %+v; %q", result, a.switches)
				}
				return
			}
			want := "second"
			if len(held) == 2 {
				want = "third"
			}
			if result.Err != nil || result.ExitCode != 0 || result.RetryCount != 0 || result.RateLimitHit || a.runs != 1 ||
				!reflect.DeepEqual(result.ProfilesUsed, []string{want}) || !reflect.DeepEqual(a.switches, []string{"openai/" + want}) ||
				!reflect.DeepEqual(a.inputs, []string{"replayed prompt"}) || !a.rows[1].Active {
				t.Fatalf("initial routing failed or replayed input: %+v; switches=%q input=%q", result, a.switches, a.inputs)
			}
		})
	}
}

func TestOpenCodeV2InitialRecoverySharesAutomaticSwitchBudget(t *testing.T) {
	for _, budget := range []int{0, 1, 2} {
		t.Run(fmt.Sprint(budget), func(t *testing.T) {
			history, err := caamdb.OpenAt(filepath.Join(t.TempDir(), "history.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer history.Close()
			a := v2RunAccounts()
			if _, err := history.SetCooldown(a.CooldownScope("openai"), "first", time.Now(), time.Hour, "prior limit"); err != nil {
				t.Fatal(err)
			}
			cfg := v2RunConfig()
			cfg.MaxRetries = budget
			result := RunOpenCode(t.Context(), a, cfg, "openai", history)
			if budget == 0 {
				if result.Err == nil || a.runs != 0 || len(a.switches) != 0 {
					t.Fatal("disabled automatic recovery switched or launched the cooling account")
				}
				return
			}
			if result.Err != nil || a.runs != budget || len(a.switches) != budget || result.RetryCount != budget-1 {
				t.Fatalf("automatic switch budget not respected: %+v; runs=%d switches=%q", result, a.runs, a.switches)
			}
		})
	}
}

func TestOpenCodeV2InitialRecoveryRechecksSelectionAndCancellation(t *testing.T) {
	for _, changed := range []bool{false, true} {
		t.Run(fmt.Sprint(changed), func(t *testing.T) {
			history, err := caamdb.OpenAt(filepath.Join(t.TempDir(), "history.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer history.Close()
			a := v2RunAccounts()
			if _, err := history.SetCooldown(a.CooldownScope("openai"), "first", time.Now(), time.Hour, "prior limit"); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			a.onList = func(n int) {
				if n == 2 {
					if changed {
						a.rows[0].ID = "different-login"
					} else {
						cancel()
					}
				}
			}
			result := RunOpenCode(ctx, a, v2RunConfig(), "openai", history)
			want := error(context.Canceled)
			if changed {
				want = opencode.ErrSelectionChanged
			}
			if !errors.Is(result.Err, want) || a.runs != 0 || len(a.switches) != 0 {
				t.Fatalf("obsolete recovery changed accounts: %+v; switches=%q", result, a.switches)
			}
		})
	}
}

func TestOpenCodeIntegrationRequiresUnambiguousNativeModel(t *testing.T) {
	for _, args := range [][]string{
		{"run", "--model", "openai/test"}, {"run", "--model=openai/test"}, {"run", "-m", "openai/test"}, {"run", "-m=openai/test"},
		{"--print-logs", "run", "--model", "openai/test"},
		{"run", "--agent", "build", "--session", "ses_test", "--model", "openai/test"},
	} {
		if err := OpenCodeIntegration(args, "openai"); err != nil {
			t.Fatalf("valid explicit model: %q: %v", args, err)
		}
	}
	for _, args := range [][]string{
		nil, {"mini", "--model", "openai/test"}, {"run", "prompt"}, {"run", "--model", "anthropic/test"},
		{"run", "--model", "openai/"}, {"run", "--model"}, {"run", "--", "--model=openai/test"},
		{"run", "--model", "openai/a", "-m", "openai/b"},
		{"run", "--title", "--model", "openai/test"},
	} {
		if err := OpenCodeIntegration(args, "openai"); err == nil {
			t.Fatalf("accepted ambiguous integration: %q", args)
		}
	}
}

func TestOpenCodeV2UnusableInitialAccountDoesNotLaunch(t *testing.T) {
	for _, change := range []func(*opencode.Account){
		func(a *opencode.Account) { a.ID, a.Method = "", "env" },
		func(a *opencode.Account) { a.Method = "external" },
		func(a *opencode.Account) { a.NeedsAuth = true },
		func(a *opencode.Account) { a.Shared = true },
	} {
		a := v2RunAccounts()
		change(&a.rows[0])
		result := RunOpenCode(t.Context(), a, v2RunConfig(), "openai", nil)
		if result.Err == nil || a.runs != 0 || len(a.switches) != 0 {
			t.Fatalf("unusable account launched: %+v", result)
		}
	}
}

func TestOpenCodeV2KeepsTerminalOutputUnwrappedWithoutRetries(t *testing.T) {
	a := v2RunAccounts()
	var out bytes.Buffer
	cfg := v2RunConfig()
	cfg.Stdout = &out
	a.onRun = func(_ int, opts opencode.RunOptions) (opencode.RunResult, error) {
		if opts.Stdout != cfg.Stdout || opts.Stdin != cfg.Stdin {
			t.Fatal("single run changed native stream objects")
		}
		return opencode.RunResult{Started: true}, nil
	}
	if result := RunOpenCode(t.Context(), a, cfg, "", nil); result.Err != nil {
		t.Fatal(result.Err)
	}
}
