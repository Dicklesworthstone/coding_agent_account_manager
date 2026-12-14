package wrap

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	caamdb "github.com/Dicklesworthstone/coding_agent_account_manager/internal/db"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/opencode"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/ratelimit"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/rotation"
)

// OpenCodeAccounts operates on a single captured V2 database. A caller may
// serialize SwitchIfCurrent with its existing managed mutation lock.
type OpenCodeAccounts interface {
	List(context.Context) ([]opencode.Account, error)
	SwitchIfCurrent(context.Context, string, string, string) error
	Run(context.Context, opencode.RunOptions) (opencode.RunResult, error)
	CooldownScope(string) string
}

// OpenCodeIntegration requires an explicit model before attributing a failure
// to one integration. Default models and interactive model changes are not
// evidence about which of a database's independent accounts hit its limit.
func OpenCodeIntegration(args []string, integration string) error {
	if integration == "" {
		return nil
	}
	command, at, err := opencode.RunCommand(args)
	if err != nil {
		return err
	}
	if command != "run" {
		return errors.New("OpenCode --integration retries require the native run command and an explicit --model integration/model")
	}
	model := ""
	for i := at + 1; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		value, present := "", false
		switch {
		case arg == "--model" || arg == "-m":
			i++
			if i == len(args) {
				return errors.New("OpenCode --model requires a value")
			}
			value, present = args[i], true
		case strings.HasPrefix(arg, "--model="):
			value, present = strings.TrimPrefix(arg, "--model="), true
		case strings.HasPrefix(arg, "-m="):
			value, present = strings.TrimPrefix(arg, "-m="), true
		case arg == "--agent" || arg == "--session" || arg == "-s" || arg == "--format" || arg == "--file" || arg == "-f" || arg == "--title" || arg == "--log-level" || arg == "--completions":
			// A value that happens to be --model is not a model flag. Let the
			// native command validate other values after binding our scope.
			i++
		}
		if present {
			if model != "" && model != value {
				return errors.New("OpenCode retry model is ambiguous")
			}
			model = value
		}
	}
	prefix, name, ok := strings.Cut(model, "/")
	if !ok || name == "" || prefix != integration {
		return errors.New("OpenCode --integration must match an explicit --model integration/model")
	}
	return nil
}

// RunOpenCode executes current V2 accounts without translating them to legacy
// vault snapshots. Only --integration opts into account rotation; otherwise
// even headless invocations retain all native selection behavior.
func RunOpenCode(ctx context.Context, accounts OpenCodeAccounts, cfg Config, integration string, db *caamdb.DB) *Result {
	result := &Result{StartTime: time.Now(), ExitCode: 1}
	defer func() { result.Duration = time.Since(result.StartTime) }()
	if cfg.Stdin == nil {
		cfg.Stdin = os.Stdin
	}
	if cfg.Stdout == nil {
		cfg.Stdout = os.Stdout
	}
	if cfg.Stderr == nil {
		cfg.Stderr = os.Stderr
	}
	if err := ctx.Err(); err != nil {
		result.Err = err
		return result
	}
	if err := cfg.retryConfig().Validate(); err != nil {
		result.Err = fmt.Errorf("invalid retry configuration: %w", err)
		return result
	}
	if err := OpenCodeIntegration(cfg.Args, integration); err != nil {
		result.Err = err
		return result
	}
	if _, err := opencode.RunArgs(cfg.Args); err != nil {
		result.Err = err
		return result
	}
	if integration == "" {
		// Keep real terminal descriptors and streaming stdin intact. The TUI
		// can change integrations mid-session and cannot be replayed safely.
		attempt, err := accounts.Run(ctx, opencode.RunOptions{
			Args: cfg.Args, WorkDir: cfg.WorkDir, Stdin: cfg.Stdin, Stdout: cfg.Stdout, Stderr: cfg.Stderr,
		})
		result.ExitCode, result.Err = attempt.ExitCode, err
		return result
	}
	input, err := prepareInput(ctx, cfg.Stdin, cfg.ReplayStdin)
	if err != nil {
		result.Err = fmt.Errorf("prepare stdin: %w", err)
		return result
	}
	defer input.Close()
	detector, err := ratelimit.NewDetector(ratelimit.ProviderOpenCode, cfg.CustomPatterns)
	if err != nil {
		result.Err = err
		return result
	}
	rows, err := accounts.List(ctx)
	if err != nil {
		result.Err = err
		return result
	}
	current, err := rotation.OpenCodeCurrent(rows, integration)
	if err != nil {
		result.Err = err
		return result
	}
	scope := accounts.CooldownScope(integration)
	tried := make(map[string]bool)
	automaticSwitches := 0
	for {
		if err := ctx.Err(); err != nil {
			result.Err = err
			return result
		}
		unavailable := ""
		if current.NeedsAuth {
			unavailable = "requires login"
		} else if db != nil {
			cooldown, err := db.ActiveCooldown(scope, current.ID, time.Now())
			if err != nil {
				result.Err = fmt.Errorf("read OpenCode cooldown: %w", err)
				return result
			}
			if cooldown != nil {
				unavailable = "is cooling down"
			}
		}
		if unavailable != "" {
			if !cfg.ShouldRetry(automaticSwitches) {
				result.Err = fmt.Errorf("the selected OpenCode account %s; automatic switching is disabled or its retry budget is exhausted", unavailable)
				return result
			}
			// A native login requirement or persisted limit may predate this
			// invocation. Skip the account before starting work. This shares the
			// switch budget with retries without consuming an actual replay.
			tried[current.ID] = true
			backup, err := openCodeBackup(ctx, accounts, integration, current, tried, db)
			if err != nil {
				result.Err = err
				return result
			}
			if backup == nil {
				result.Err = fmt.Errorf("the selected OpenCode account %s and no eligible alternative is available", unavailable)
				return result
			}
			if err := ctx.Err(); err != nil {
				result.Err = err
				return result
			}
			if err := accounts.SwitchIfCurrent(ctx, integration, backup.ID, current.ID); err != nil {
				result.Err = err
				return result
			}
			automaticSwitches++
			if cfg.NotifyOnSwitch {
				fmt.Fprintf(cfg.Stderr, "caam: OpenCode %s account %s %s; selected %s\n", integration, current.ID, unavailable, backup.ID)
			}
			current = *backup
			current.Active = true
			continue
		}
		if err := input.Rewind(); err != nil {
			result.Err = fmt.Errorf("rewind stdin: %w", err)
			return result
		}
		detector.Reset()
		outputMu := &sync.Mutex{}
		stdout := &teeWriter{dest: cfg.Stdout, detector: detector, outputMu: outputMu}
		stderr := &teeWriter{dest: cfg.Stderr, detector: detector, outputMu: outputMu}
		attempt, err := accounts.Run(ctx, opencode.RunOptions{
			Args: cfg.Args, WorkDir: cfg.WorkDir, Stdin: input.reader, Stdout: stdout, Stderr: stderr, Expected: &current,
		})
		stdout.Flush()
		stderr.Flush()
		result.ExitCode = attempt.ExitCode
		if attempt.Started {
			if len(result.ProfilesUsed) > 0 {
				result.RetryCount++
			}
			result.ProfilesUsed = append(result.ProfilesUsed, current.ID)
		}
		if err = errors.Join(err, ctx.Err(), stdout.Error(), stderr.Error()); err != nil {
			result.Err = err
			return result
		}
		if !attempt.Started || attempt.ExitCode == 0 {
			return result
		}
		rateLimited := detector.Detected()
		if rateLimited {
			result.RateLimitHit = true
			now := time.Now()
			if db != nil {
				duration := ratelimit.RetryDelay(cfg.CooldownDuration, detector.RetryAfter(), now)
				if duration > 0 {
					_, err = db.SetCooldown(scope, current.ID, now, duration, "OpenCode V2 rate limit")
				}
				if err != nil {
					result.Err = fmt.Errorf("record OpenCode cooldown: %w", err)
					return result
				}
			}
		}
		if !cfg.ShouldRetry(automaticSwitches) {
			return result
		}
		// A failed command alone does not justify replay. Native needs_auth
		// evidence must still describe the selected account that ran. A changed
		// login, integration, method or shared identity stops automatic recovery.
		failed, err := openCodeFailedCurrent(ctx, accounts, current)
		if err != nil {
			result.Err = err
			return result
		}
		if !rateLimited && !failed.NeedsAuth {
			return result
		}
		current = failed
		tried[current.ID] = true
		if !input.CanRetry() {
			result.Err = errors.New("cannot safely retry consumed or untracked stdin; redirect input from a file (< file) to enable replay")
			return result
		}
		backup, err := openCodeBackup(ctx, accounts, integration, current, tried, db)
		if err != nil || backup == nil {
			result.Err = err
			return result
		}
		delay := ratelimit.RetryDelay(cfg.NextDelay(result.RetryCount), detector.RetryAfter(), time.Now())
		if cfg.NotifyOnSwitch {
			reason := "account requires login"
			if rateLimited {
				reason = "rate limit"
			}
			fmt.Fprintf(cfg.Stderr, "caam: OpenCode %s %s; waiting %v before retry with %s\n", integration, reason, delay.Round(time.Millisecond), backup.ID)
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			result.Err = ctx.Err()
			return result
		case <-timer.C:
		}
		// Rebuild eligibility after waiting. An external sign-in or selection
		// change is never overwritten to rescue a stale failed attempt.
		backup, err = openCodeBackup(ctx, accounts, integration, current, tried, db)
		if err != nil || backup == nil {
			result.Err = err
			return result
		}
		if err := ctx.Err(); err != nil {
			result.Err = err
			return result
		}
		if err := accounts.SwitchIfCurrent(ctx, integration, backup.ID, current.ID); err != nil {
			result.Err = err
			return result
		}
		automaticSwitches++
		current = *backup
		current.Active = true
	}
}

func openCodeFailedCurrent(ctx context.Context, accounts OpenCodeAccounts, previous opencode.Account) (opencode.Account, error) {
	if err := ctx.Err(); err != nil {
		return opencode.Account{}, err
	}
	rows, err := accounts.List(ctx)
	if err != nil {
		return opencode.Account{}, err
	}
	if err := ctx.Err(); err != nil {
		return opencode.Account{}, err
	}
	current, err := rotation.OpenCodeCurrent(rows, previous.Integration)
	// Login state may change as the native server receives a rejection. Only
	// that state transition is accepted; it cannot authorize another account.
	previous.NeedsAuth = current.NeedsAuth
	if err != nil || current != previous {
		return opencode.Account{}, opencode.ErrSelectionChanged
	}
	return current, nil
}

func openCodeBackup(ctx context.Context, accounts OpenCodeAccounts, integration string, current opencode.Account, tried map[string]bool, db *caamdb.DB) (*opencode.Account, error) {
	selected, err := rotation.SelectNextOpenCode(ctx, accounts, integration, &current, tried, db, false)
	if err != nil || selected == nil {
		return nil, err
	}
	return &selected.Selected, nil
}
