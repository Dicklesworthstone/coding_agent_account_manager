package wrap

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	caamdb "github.com/Dicklesworthstone/coding_agent_account_manager/internal/db"
	claudeidentity "github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/ratelimit"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/rotation"
)

func TestGeminiWrappedNativeProcess(t *testing.T) {
	if os.Getenv("CAAM_GEMINI_WRAP_CHILD") != "1" {
		return
	}
	dotenv, err := os.ReadFile(".env")
	if err != nil {
		os.Exit(31)
	}
	values, err := authfile.ParseGeminiEnv(dotenv)
	if err != nil {
		os.Exit(32)
	}
	for key, value := range values {
		if _, exists := os.LookupEnv(key); !exists {
			_ = os.Setenv(key, value)
		}
	}
	if os.Getenv("GOOGLE_GENAI_USE_GCA") != "false" || os.Getenv("GOOGLE_GENAI_USE_VERTEXAI") != "false" || os.Getenv("GOOGLE_CLOUD_ACCESS_TOKEN") != "" {
		os.Exit(33)
	}
	file, err := os.OpenFile(os.Getenv("CAAM_GEMINI_WRAP_CAPTURE"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
	if err != nil {
		os.Exit(34)
	}
	key := os.Getenv("GEMINI_API_KEY")
	_, err = fmt.Fprintln(file, key)
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		os.Exit(35)
	}
	if key == "synthetic-limited-key" {
		fmt.Fprintln(os.Stderr, "RESOURCE_EXHAUSTED: quota exceeded")
		os.Exit(42)
	}
	if key != "synthetic-ready-key" {
		os.Exit(36)
	}
	os.Exit(0)
}

func TestWrapperGeminiLaunchBindsEachAttemptToSelectedGrant(t *testing.T) {
	for _, scenario := range []string{"saved activation", "current native", "changed during preparation"} {
		t.Run(scenario, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("HOME", filepath.Join(root, "home"))
			t.Setenv("CAAM_HOME", filepath.Join(root, "caam"))
			t.Setenv("GEMINI_HOME", "")
			t.Setenv("GEMINI_CLI_HOME", filepath.Join(root, "native"))
			t.Setenv("GEMINI_CLI_SYSTEM_SETTINGS_PATH", filepath.Join(root, "system", "settings.json"))
			t.Setenv("GEMINI_CLI_SYSTEM_DEFAULTS_PATH", "")
			t.Setenv("GEMINI_API_KEY", "synthetic-ambient-key")
			t.Setenv("GOOGLE_CLOUD_ACCESS_TOKEN", "synthetic-ambient-token")
			vault := authfile.NewVault(filepath.Join(root, "vault"))
			settings := []byte(`{"security":{"auth":{"selectedType":"gemini-api-key"}}}`)
			for name, key := range map[string]string{"a-limited": "synthetic-limited-key", "b-ready": "synthetic-ready-key"} {
				writeWrapSwitchFile(t, vault.BackupPath("gemini", name, "settings.json"), settings)
				writeWrapSwitchFile(t, vault.BackupPath("gemini", name, ".env"), []byte("GEMINI_API_KEY="+key+"\n"))
			}
			nativeDir := filepath.Join(root, "native", ".gemini")
			writeWrapSwitchFile(t, filepath.Join(nativeDir, "settings.json"), settings)
			writeWrapSwitchFile(t, filepath.Join(nativeDir, ".env"), []byte("GEMINI_API_KEY=synthetic-limited-key\n"))
			workDir := filepath.Join(root, "project")
			projectEnv := []byte("GEMINI_API_KEY=synthetic-project-key\nGOOGLE_GENAI_USE_GCA=true\nGOOGLE_GENAI_USE_VERTEXAI=true\nGOOGLE_CLOUD_ACCESS_TOKEN=synthetic-project-token\n")
			writeWrapSwitchFile(t, filepath.Join(workDir, ".env"), projectEnv)
			capture := filepath.Join(root, "attempts.txt")
			original := ExecCommand
			t.Cleanup(func() { ExecCommand = original })
			ExecCommand = func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
				if scenario == "changed during preparation" {
					writeWrapSwitchFile(t, filepath.Join(nativeDir, ".env"), []byte("GEMINI_API_KEY=synthetic-independent-login\n"))
				}
				cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestGeminiWrappedNativeProcess$")
				cmd.Env = append(os.Environ(), "CAAM_GEMINI_WRAP_CHILD=1", "CAAM_GEMINI_WRAP_CAPTURE="+capture)
				return cmd
			}
			cfg := DefaultConfig()
			cfg.Provider, cfg.InitialProfile = "gemini", "a-limited"
			cfg.UseCurrentProfile = scenario == "current native"
			cfg.WorkDir, cfg.MaxRetries, cfg.InitialDelay = workDir, 1, 0
			cfg.Algorithm, cfg.Jitter = rotation.AlgorithmRoundRobin, false
			cfg.Stdin, cfg.Stdout, cfg.Stderr = strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}
			cfg.NotifyOnSwitch = false
			result := NewWrapper(vault, nil, nil, cfg).Run(context.Background())
			if scenario == "changed during preparation" {
				if result.Err == nil || len(result.ProfilesUsed) != 0 {
					t.Fatalf("source replacement was launched: %+v", result)
				}
				if _, err := os.Stat(capture); !os.IsNotExist(err) {
					t.Fatal("child started after native source replacement")
				}
				assertWrapSwitchFile(t, filepath.Join(nativeDir, ".env"), []byte("GEMINI_API_KEY=synthetic-independent-login\n"))
			} else {
				if result.Err != nil || result.ExitCode != 0 || !result.RateLimitHit || strings.Join(result.ProfilesUsed, ",") != "a-limited,b-ready" {
					t.Fatalf("native Gemini retry did not use both selected accounts: %+v; %s", result, cfg.Stderr)
				}
				got, err := os.ReadFile(capture)
				if err != nil || string(got) != "synthetic-limited-key\nsynthetic-ready-key\n" {
					t.Fatal("retry reused the old key or borrowed a project/ambient key")
				}
			}
			assertWrapSwitchFile(t, filepath.Join(workDir, ".env"), projectEnv)
		})
	}
}

func TestWrapperRejectsExpiredCursorSessionBeforeChangingAuth(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", filepath.Join(root, "home"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "config"))
	t.Setenv("CURSOR_CONFIG_DIR", filepath.Join(root, "cursor-config"))
	vault := authfile.NewVault(filepath.Join(root, "custom-vault"))
	payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d}`, time.Now().Add(-time.Hour).Unix())))
	expired := []byte(fmt.Sprintf(`{"accessToken":%q}`, "e30."+payload+".synthetic"))
	authPath := vault.BackupPath("cursor", "expired", "auth.json")
	if err := os.MkdirAll(filepath.Dir(authPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(authPath, expired, 0600); err != nil {
		t.Fatal(err)
	}
	livePath := authfile.CursorAuthFiles().Files[0].Path
	for _, f := range authfile.CursorAuthFiles().Files {
		if filepath.Base(f.Path) == "auth.json" {
			livePath = f.Path
		}
	}
	if err := os.MkdirAll(filepath.Dir(livePath), 0700); err != nil {
		t.Fatal(err)
	}
	live := []byte(`{"apiKey":"synthetic-live-owner"}`)
	if err := os.WriteFile(livePath, live, 0600); err != nil {
		t.Fatal(err)
	}
	oldExec := ExecCommand
	called := false
	ExecCommand = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		called = true
		return exec.CommandContext(ctx, "caam-test-must-not-launch")
	}
	t.Cleanup(func() { ExecCommand = oldExec })
	cfg := DefaultConfig()
	cfg.Provider = "cursor"
	cfg.InitialProfile = "expired"
	cfg.Stdout = &bytes.Buffer{}
	cfg.Stderr = &bytes.Buffer{}
	result := NewWrapper(vault, nil, nil, cfg).Run(context.Background())
	if result.Err == nil || result.ExitCode == 0 || len(result.ProfilesUsed) != 0 || called {
		t.Fatalf("expired session reached execution: result=%+v called=%v", result, called)
	}
	after, err := os.ReadFile(livePath)
	if err != nil || !bytes.Equal(after, live) {
		t.Fatalf("failed selection changed live login: %v", err)
	}
	profiles, err := vault.List("cursor")
	if err != nil || len(profiles) != 1 || profiles[0] != "expired" {
		t.Fatalf("failed selection changed vault: profiles=%v err=%v", profiles, err)
	}
}

func TestWrapperCursorUsesAgentAndHonorsExplicitBinary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fixture executables use POSIX shell")
	}
	for _, explicit := range []bool{false, true} {
		t.Run(fmt.Sprintf("explicit=%v", explicit), func(t *testing.T) {
			root, bin := t.TempDir(), t.TempDir()
			t.Setenv("HOME", filepath.Join(root, "home"))
			t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "config"))
			t.Setenv("CURSOR_CONFIG_DIR", filepath.Join(root, "cursor-config"))
			t.Setenv("PATH", bin)
			t.Setenv("CURSOR_AUTH_TOKEN", "wrong-ambient-account")
			t.Setenv("CURSOR_API_KEY", "wrong-ambient-key")
			const script = `#!/bin/sh
printf '%s\n' "${0##*/}" "$@" "${CURSOR_AUTH_TOKEN-unset}" "${CURSOR_API_KEY-unset}"
`
			for _, name := range []string{"cursor", "cursor-agent", "custom-cursor"} {
				if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0755); err != nil {
					t.Fatal(err)
				}
			}
			vault := authfile.NewVault(filepath.Join(root, "vault"))
			selected := []byte(`{"apiKey":"synthetic-selected-key"}`)
			writeWrapSwitchFile(t, vault.BackupPath("cursor", "work", "auth.json"), selected)
			cfg := DefaultConfig()
			cfg.Provider, cfg.InitialProfile = "cursor", "work"
			cfg.Args = []string{"--print", "synthetic prompt"}
			cfg.MaxRetries, cfg.NotifyOnSwitch = 0, false
			cfg.SwitchOptions = &authfile.SwitchOptions{BackupMode: "never"}
			cfg.Stdin = strings.NewReader("")
			stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
			cfg.Stdout, cfg.Stderr = stdout, stderr
			wantBin := "cursor-agent"
			if explicit {
				cfg.Bin = filepath.Join(bin, "custom-cursor")
				wantBin = "custom-cursor"
			}
			result := NewWrapper(vault, nil, nil, cfg).Run(context.Background())
			if result.Err != nil || result.ExitCode != 0 || strings.Join(result.ProfilesUsed, ",") != "work" {
				t.Fatalf("Cursor wrapper did not launch: result=%+v stderr=%s", result, stderr)
			}
			want := wantBin + "\n--print\nsynthetic prompt\nunset\nunset\n"
			if stdout.String() != want {
				t.Fatalf("native Cursor execution = %q, want %q", stdout, want)
			}
			for _, spec := range authfile.CursorAuthFiles().Files {
				if filepath.Base(spec.Path) == "auth.json" {
					data, err := os.ReadFile(spec.Path)
					if err != nil || !bytes.Equal(data, selected) {
						t.Fatalf("wrapper did not activate selected Cursor credential: %q, %v", data, err)
					}
				}
			}
		})
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()

	if cfg.MaxRetries != 3 {
		t.Errorf("MaxRetries = %d, want 3", cfg.MaxRetries)
	}
	if cfg.CooldownDuration != 60*time.Minute {
		t.Errorf("CooldownDuration = %v, want 60m", cfg.CooldownDuration)
	}
	if !cfg.NotifyOnSwitch {
		t.Error("NotifyOnSwitch = false, want true")
	}
	if cfg.Algorithm != rotation.AlgorithmSmart {
		t.Errorf("Algorithm = %v, want smart", cfg.Algorithm)
	}
	if cfg.Stdout == nil {
		t.Error("Stdout = nil, want os.Stdout")
	}
	if cfg.Stderr == nil {
		t.Error("Stderr = nil, want os.Stderr")
	}
}

func TestNewWrapper(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Provider = "claude"
	cfg.Stdout = nil // Should default to os.Stdout
	cfg.Stderr = nil // Should default to os.Stderr

	w := NewWrapper(nil, nil, nil, cfg)

	if w == nil {
		t.Fatal("NewWrapper returned nil")
	}
	if w.config.Stdout == nil {
		t.Error("Stdout not defaulted")
	}
	if w.config.Stderr == nil {
		t.Error("Stderr not defaulted")
	}
}

func TestWrapper_Run_NoProfiles(t *testing.T) {
	// Create temp vault with no profiles
	tmpDir := t.TempDir()
	vault := authfile.NewVault(tmpDir)

	cfg := DefaultConfig()
	cfg.Provider = "claude"
	cfg.NotifyOnSwitch = false

	stderr := &bytes.Buffer{}
	cfg.Stderr = stderr

	w := NewWrapper(vault, nil, nil, cfg)

	result := w.Run(context.Background())

	if result.ExitCode != 1 {
		t.Errorf("ExitCode = %d, want 1", result.ExitCode)
	}
	if result.Err == nil {
		t.Error("Err = nil, want error about no profiles")
	}
}

func TestWrapper_Run_WithProfile(t *testing.T) {
	vault, cfg, _ := newRetryFixture(t, "work")
	setRetryProcess(t, func(ctx context.Context, name string, args ...string) *exec.Cmd {
		return retryProcess(ctx, 0, "completed\n", "", "")
	})
	result := NewWrapper(vault, nil, nil, cfg).Run(context.Background())
	if result.Err != nil || result.ExitCode != 0 || strings.Join(result.ProfilesUsed, ",") != "work" {
		t.Fatalf("valid profile did not execute successfully: %+v", result)
	}
}

func TestWrapperExplicitHiddenInitialProfile(t *testing.T) {
	for _, retry := range []bool{false, true} {
		t.Run(fmt.Sprintf("retry=%v", retry), func(t *testing.T) {
			names := []string{".personal"}
			wantUsed, wantCode := ".personal", 0
			if retry {
				names = append(names, "work", ".other", "_original", ".CAAM_IMPORT_partial", ".import_tmp_work_123")
				wantUsed, wantCode = ".personal,work", 42
			}
			vault, cfg, livePath := newRetryFixture(t, names...)
			cfg.MaxRetries = 10
			cfg.BeforeSelection = func(_ context.Context, profiles []string) error {
				for _, name := range profiles {
					if name != "work" {
						t.Fatalf("automatic retry considered %q", name)
					}
				}
				return nil
			}
			calls := 0
			setRetryProcess(t, func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
				want := strings.Split(wantUsed, ",")
				if calls >= len(want) {
					t.Fatal("hidden, private, or exhausted account reached another child")
				}
				assertWrapSwitchFile(t, livePath, retryCredentials(want[calls]))
				calls++
				if retry {
					return retryProcess(ctx, 42, "", "rate limit exceeded\n", "")
				}
				return retryProcess(ctx, 0, "completed\n", "", "")
			})
			result := NewWrapper(vault, nil, nil, cfg).Run(context.Background())
			if result.Err != nil || result.ExitCode != wantCode || strings.Join(result.ProfilesUsed, ",") != wantUsed || result.RetryCount != calls-1 {
				t.Fatalf("explicit hidden account execution failed: %+v, calls=%d", result, calls)
			}
			for _, name := range names {
				assertWrapSwitchFile(t, vault.BackupPath("codex", name, "auth.json"), retryCredentials(name))
			}
		})
	}
}

func TestWrapperRejectsExplicitNonAccountBeforeActivation(t *testing.T) {
	for _, name := range []string{"_original", "_backup_saved", "_CAAM-VAULT-BACKUP~partial", ".CAAM_IMPORT_partial", ".IMPORT_TMP_work_123"} {
		t.Run(name, func(t *testing.T) {
			vault, cfg, livePath := newRetryFixture(t, "work", name)
			cfg.InitialProfile = name
			called := false
			setRetryProcess(t, func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
				called = true
				return retryProcess(ctx, 0, "", "", "")
			})
			result := NewWrapper(vault, nil, nil, cfg).Run(context.Background())
			if result.Err == nil || !strings.Contains(result.Err.Error(), "not a user account") || called || len(result.ProfilesUsed) != 0 {
				t.Fatalf("non-account reached execution: %+v, called=%v", result, called)
			}
			assertWrapSwitchFile(t, livePath, retryCredentials("work"))
			for _, saved := range []string{"work", name} {
				assertWrapSwitchFile(t, vault.BackupPath("codex", saved, "auth.json"), retryCredentials(saved))
			}
		})
	}
}

func newRetryFixture(t *testing.T, names ...string) (*authfile.Vault, Config, string) {
	t.Helper()
	root := t.TempDir()
	t.Setenv("HOME", filepath.Join(root, "home"))
	t.Setenv("CAAM_HOME", filepath.Join(root, "caam"))
	t.Setenv("CODEX_HOME", filepath.Join(root, "codex"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "config"))
	t.Setenv("CAAM_KEYCHAIN", "0")
	spoolDir := filepath.Join(root, "stdin")
	if err := os.MkdirAll(spoolDir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", spoolDir)
	vault := authfile.NewVault(filepath.Join(root, "vault"))
	for _, name := range names {
		writeWrapSwitchFile(t, vault.BackupPath("codex", name, "auth.json"), retryCredentials(name))
	}
	livePath := filepath.Join(os.Getenv("CODEX_HOME"), "auth.json")
	writeWrapSwitchFile(t, livePath, retryCredentials(names[0]))
	cfg := DefaultConfig()
	cfg.Provider = "codex"
	cfg.InitialProfile = names[0]
	cfg.Bin = "test-native-codex"
	cfg.Algorithm = rotation.AlgorithmRoundRobin
	cfg.SwitchOptions = &authfile.SwitchOptions{BackupMode: "smart"}
	cfg.MaxRetries = 2
	cfg.InitialDelay, cfg.MaxDelay, cfg.CooldownDuration = 0, 0, 0
	cfg.Jitter, cfg.NotifyOnSwitch = false, false
	cfg.Stdin, cfg.ReplayStdin = strings.NewReader(""), true
	cfg.Stdout, cfg.Stderr = &bytes.Buffer{}, &bytes.Buffer{}
	return vault, cfg, livePath
}

func retryCredentials(name string) []byte {
	return []byte(fmt.Sprintf(`{"auth_mode":"apikey","OPENAI_API_KEY":%q}`, "synthetic-"+name))
}

func setRetryProcess(t *testing.T, command func(context.Context, string, ...string) *exec.Cmd) {
	t.Helper()
	old := ExecCommand
	ExecCommand = command
	t.Cleanup(func() { ExecCommand = old })
}

func retryProcess(ctx context.Context, exitCode int, stdout, stderr, input string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWrapRetryProcess$", "--")
	cmd.Env = append(os.Environ(),
		"CAAM_WRAP_RETRY_PROCESS="+strconv.Itoa(exitCode),
		"CAAM_WRAP_RETRY_STDOUT="+base64.StdEncoding.EncodeToString([]byte(stdout)),
		"CAAM_WRAP_RETRY_STDERR="+base64.StdEncoding.EncodeToString([]byte(stderr)),
		"CAAM_WRAP_RETRY_INPUT="+base64.StdEncoding.EncodeToString([]byte(input)))
	return cmd
}

func TestWrapRetryProcess(t *testing.T) {
	code, ok := os.LookupEnv("CAAM_WRAP_RETRY_PROCESS")
	if !ok {
		return
	}
	decode := func(key string) []byte {
		b, err := base64.StdEncoding.DecodeString(os.Getenv(key))
		if err != nil {
			os.Exit(96)
		}
		return b
	}
	input, err := io.ReadAll(os.Stdin)
	if err != nil || !bytes.Equal(input, decode("CAAM_WRAP_RETRY_INPUT")) {
		fmt.Fprintln(os.Stderr, "helper received different stdin")
		os.Exit(97)
	}
	if os.Getenv("CAAM_WRAP_RETRY_CHECK_ENV") == "1" {
		for _, key := range []string{"OPENAI_API_KEY", "CODEX_API_KEY", "OPENAI_BASE_URL", "CODEX_ACCESS_TOKEN", "OPENAI_FEDERATION_RULE_ID", "OPENAI_IDENTITY_TOKEN_FILE", "OPENAI_WORKLOAD_IDENTITY_CONTEXT"} {
			if _, present := os.LookupEnv(key); present {
				fmt.Fprintln(os.Stderr, "ambient credential override survived")
				os.Exit(98)
			}
		}
		if os.Getenv("GEMINI_API_KEY") != "unrelated-synthetic" {
			os.Exit(99)
		}
	}
	_, _ = os.Stdout.Write(decode("CAAM_WRAP_RETRY_STDOUT"))
	stderr := decode("CAAM_WRAP_RETRY_STDERR")
	if os.Getenv("CAAM_WRAP_RETRY_FRAGMENT_STDERR") == "1" {
		for _, b := range stderr {
			_, _ = os.Stderr.Write([]byte{b})
		}
	} else {
		_, _ = os.Stderr.Write(stderr)
	}
	exitCode, err := strconv.Atoi(code)
	if err != nil {
		os.Exit(96)
	}
	os.Exit(exitCode)
}

func TestWrapperHeadlessRetryPolicy(t *testing.T) {
	for _, tc := range []struct {
		name       string
		budget     int
		failures   int
		childCode  int
		childError string
		wantUsed   string
		wantCode   int
		wantLimit  bool
	}{
		{"zero retries", 0, 3, 42, "rate limit exceeded\n", "beta", 42, true},
		{"one retry", 1, 1, 42, "rate limit exceeded\n", "beta,alpha", 0, true},
		{"two retries", 2, 2, 42, "rate limit exceeded\n", "beta,alpha,gamma", 0, true},
		{"exhausted without database", 10, 10, 42, "rate limit exceeded\n", "beta,alpha,gamma", 42, true},
		{"unrelated failure", 2, 3, 23, "invalid argument\n", "beta", 23, false},
		{"successful quota text", 2, 3, 0, "rate limit exceeded\n", "beta", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vault, cfg, livePath := newRetryFixture(t, "beta", "alpha", "gamma")
			cfg.MaxRetries = tc.budget
			cfg.Args = []string{"exec", "synthetic prompt"}
			calls := 0
			setRetryProcess(t, func(ctx context.Context, name string, args ...string) *exec.Cmd {
				if name != cfg.Bin || strings.Join(args, ",") != strings.Join(cfg.Args, ",") {
					t.Fatalf("lost executable/arguments: %s %v", name, args)
				}
				want := strings.Split(tc.wantUsed, ",")
				if calls >= len(want) {
					t.Fatal("retried an exhausted account")
				}
				assertWrapSwitchFile(t, livePath, retryCredentials(want[calls]))
				calls++
				code, stderr := 0, ""
				if calls <= tc.failures {
					code, stderr = tc.childCode, tc.childError
				}
				return retryProcess(ctx, code, "native output\n", stderr, "")
			})
			result := NewWrapper(vault, nil, nil, cfg).Run(context.Background())
			if result.Err != nil || result.ExitCode != tc.wantCode || result.RateLimitHit != tc.wantLimit || strings.Join(result.ProfilesUsed, ",") != tc.wantUsed || result.RetryCount != calls-1 {
				t.Fatalf("unexpected retry result: %+v (calls=%d)", result, calls)
			}
			if got := cfg.Stdout.(*bytes.Buffer).String(); got != strings.Repeat("native output\n", calls) {
				t.Fatalf("stdout was not preserved: %q", got)
			}
		})
	}
}

func TestWrapperReplaysInputAndClearsAmbientCredentials(t *testing.T) {
	vault, cfg, _ := newRetryFixture(t, "alpha", "beta")
	input := "first line\nsecond\x00line\n"
	cfg.Stdin = strings.NewReader(input)
	t.Setenv("OPENAI_API_KEY", "ambient-synthetic")
	t.Setenv("CODEX_API_KEY", "ambient-synthetic")
	t.Setenv("OPENAI_BASE_URL", "https://example.invalid")
	t.Setenv("CODEX_ACCESS_TOKEN", "synthetic-ambient-token")
	t.Setenv("OPENAI_FEDERATION_RULE_ID", "synthetic-ambient-rule")
	t.Setenv("OPENAI_IDENTITY_TOKEN_FILE", filepath.Join(t.TempDir(), "missing-identity-token"))
	t.Setenv("OPENAI_WORKLOAD_IDENTITY_CONTEXT", `{"task_id":"ambient-task"}`)
	t.Setenv("GEMINI_API_KEY", "unrelated-synthetic")
	calls := 0
	setRetryProcess(t, func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
		calls++
		code, stderr := 0, ""
		if calls == 1 {
			code, stderr = 42, "rate limit exceeded\n"
		}
		cmd := retryProcess(ctx, code, "", stderr, input)
		cmd.Env = append(cmd.Env, "CAAM_WRAP_RETRY_CHECK_ENV=1")
		return cmd
	})
	result := NewWrapper(vault, nil, nil, cfg).Run(context.Background())
	if result.Err != nil || result.ExitCode != 0 || calls != 2 || result.RetryCount != 1 {
		t.Fatalf("input/environment did not survive retry: %+v, calls=%d", result, calls)
	}
	assertNoRetrySpool(t)
}

func TestWrapperStopsBeforeStartingChangedNativeAccount(t *testing.T) {
	for _, stage := range []string{"initial activation", "retry activation"} {
		for _, change := range []string{"credentials", "missing credential", "credential store", "native home"} {
			t.Run(stage+"/"+change, func(t *testing.T) {
				vault, cfg, livePath := newRetryFixture(t, "alpha", "beta")
				cfg.CooldownDuration = time.Hour
				db, err := caamdb.OpenAt(filepath.Join(t.TempDir(), "usage.db"))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = db.Close() })
				calls, wantStarted := 0, 0
				if stage == "retry activation" {
					wantStarted = 1
				}
				var preservedPath string
				var preserved []byte
				setRetryProcess(t, func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
					calls++
					if calls <= wantStarted {
						return retryProcess(ctx, 42, "child started\n", "rate limit exceeded\n", "")
					}
					if calls != wantStarted+1 {
						t.Fatal("launch refusal consumed another account")
					}
					selected := "alpha"
					if wantStarted != 0 {
						selected = "beta"
					}
					assertWrapSwitchFile(t, livePath, retryCredentials(selected))
					// The switch has completed, but the selected child has not
					// started. A concurrent login or configuration change must
					// survive and cannot inherit this attempt's account attribution.
					switch change {
					case "credentials":
						preservedPath, preserved = livePath, retryCredentials("independent-login")
						writeWrapSwitchFile(t, preservedPath, preserved)
					case "missing credential":
						preservedPath, preserved = livePath+".previous", retryCredentials(selected)
						if err := os.Rename(livePath, preservedPath); err != nil {
							t.Fatal(err)
						}
					case "credential store":
						preservedPath = filepath.Join(filepath.Dir(livePath), "config.toml")
						preserved = []byte("cli_auth_credentials_store = 'keyring'\n")
						writeWrapSwitchFile(t, preservedPath, preserved)
					case "native home":
						dir := t.TempDir()
						preservedPath, preserved = filepath.Join(dir, "auth.json"), retryCredentials("independent-login")
						writeWrapSwitchFile(t, preservedPath, preserved)
						t.Setenv("CODEX_HOME", dir)
					}
					return retryProcess(ctx, 42, "child started\n", "rate limit exceeded\n", "")
				})
				result := NewWrapper(vault, db, nil, cfg).Run(context.Background())
				if result.Err == nil || calls != wantStarted+1 || len(result.ProfilesUsed) != wantStarted || result.RetryCount != 0 {
					t.Fatalf("changed native account reached execution: %+v; constructed=%d", result, calls)
				}
				if got := cfg.Stdout.(*bytes.Buffer).String(); got != strings.Repeat("child started\n", wantStarted) {
					t.Fatalf("unexpected child execution: %q", got)
				}
				if result.RateLimitHit != (wantStarted != 0) {
					t.Fatal("launch refusal was recorded as a provider rate limit")
				}
				assertWrapSwitchFile(t, preservedPath, preserved)
				for _, name := range []string{"alpha", "beta", "independent-login"} {
					cooldown, err := db.ActiveCooldown("codex", name, time.Now())
					if err != nil || (cooldown != nil) != (name == "alpha" && wantStarted != 0) {
						t.Fatalf("cooldown was attributed to an unstarted account %s: %v", name, err)
					}
					if name != "independent-login" {
						assertWrapSwitchFile(t, vault.BackupPath("codex", name, "auth.json"), retryCredentials(name))
					}
				}
			})
		}
	}
}

func TestWrapperExcludesAliasesOfTheAttemptedCredential(t *testing.T) {
	for _, mutation := range []string{"replaced", "removed"} {
		for _, haveBackup := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/backup=%v", mutation, haveBackup), func(t *testing.T) {
				names := []string{"beta", "alias"}
				if haveBackup {
					names = append(names, "gamma")
				}
				vault, cfg, livePath := newRetryFixture(t, names...)
				cfg.MaxRetries = 5
				writeWrapSwitchFile(t, vault.BackupPath("codex", "alias", "auth.json"), retryCredentials("beta"))
				cfg.BeforeSelection = func(_ context.Context, candidates []string) error {
					if !haveBackup || strings.Join(candidates, ",") != "gamma" {
						t.Fatalf("already attempted account reached quota refresh: %v", candidates)
					}
					return nil
				}
				calls := 0
				setRetryProcess(t, func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
					calls++
					if calls == 1 {
						assertWrapSwitchFile(t, livePath, retryCredentials("beta"))
						if mutation == "removed" {
							if err := os.Rename(filepath.Dir(vault.BackupPath("codex", "beta", "auth.json")), filepath.Join(t.TempDir(), "retained-beta")); err != nil {
								t.Fatal(err)
							}
						} else {
							writeWrapSwitchFile(t, vault.BackupPath("codex", "beta", "auth.json"), retryCredentials("replacement"))
						}
						return retryProcess(ctx, 42, "", "rate limit exceeded\n", "")
					}
					if !haveBackup || calls != 2 {
						t.Fatal("alias consumed a retry")
					}
					assertWrapSwitchFile(t, livePath, retryCredentials("gamma"))
					return retryProcess(ctx, 0, "", "", "")
				})
				result := NewWrapper(vault, nil, nil, cfg).Run(context.Background())
				wantCode, wantUsed, wantRetries := 42, "beta", 0
				if haveBackup {
					wantCode, wantUsed, wantRetries = 0, "beta,gamma", 1
				}
				if result.Err != nil || result.ExitCode != wantCode || strings.Join(result.ProfilesUsed, ",") != wantUsed || result.RetryCount != wantRetries || calls != wantRetries+1 || !result.RateLimitHit {
					t.Fatalf("unexpected alias retry result: %+v calls=%d", result, calls)
				}
				assertWrapSwitchFile(t, vault.BackupPath("codex", "alias", "auth.json"), retryCredentials("beta"))
			})
		}
	}
}

func TestWrapperPersistsTheDeniedChildAccountAfterProfileReplacement(t *testing.T) {
	vault, cfg, livePath := newRetryFixture(t, "original", "renamed")
	cfg.MaxRetries = 0
	cfg.CooldownDuration = time.Hour
	writeWrapSwitchFile(t, vault.BackupPath("codex", "renamed", "auth.json"), retryCredentials("original"))
	attempted, err := vault.CaptureProfileIdentity(authfile.CodexAuthFiles(), "original")
	if err != nil || attempted == nil {
		t.Fatalf("capture attempted child account: %v", err)
	}
	path := filepath.Join(t.TempDir(), "caam.db")
	db, err := caamdb.OpenAt(path)
	if err != nil {
		t.Fatal(err)
	}
	setRetryProcess(t, func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
		assertWrapSwitchFile(t, livePath, retryCredentials("original"))
		writeWrapSwitchFile(t, vault.BackupPath("codex", "original", "auth.json"), retryCredentials("replacement"))
		return retryProcess(ctx, 42, "", "rate limit exceeded\nRetry-After: 7200\n", "")
	})
	start := time.Now()
	result := NewWrapper(vault, db, nil, cfg).Run(context.Background())
	if result.Err != nil || result.ExitCode != 42 || !result.RateLimitHit || result.RetryCount != 0 || strings.Join(result.ProfilesUsed, ",") != "original" {
		t.Fatalf("unexpected denied child result: %+v", result)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = caamdb.OpenAt(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	event, err := db.ActiveCooldownForAccount("codex", "renamed", attempted, time.Now())
	if err != nil || event == nil || event.CooldownUntil.Before(start.Add(2*time.Hour).Truncate(time.Second)) {
		t.Fatalf("denied child deadline lost after reopen: %+v, %v", event, err)
	}
	selector := rotation.NewSelector(rotation.AlgorithmRoundRobin, nil, db)
	selector.SetVaultPath(vault.BasePath())
	if err := selector.CheckExplicit("codex", "renamed"); !errors.Is(err, rotation.ErrAllProfilesCooling) {
		t.Fatalf("new process admitted renamed denied account: %v", err)
	}
	if err := selector.CheckExplicit("codex", "original"); err != nil {
		t.Fatalf("denied child cooldown attached to saved replacement: %v", err)
	}
	assertWrapSwitchFile(t, livePath, retryCredentials("original"))
}

func TestWrapperRejectsAliasIntroducedDuringRetryRecheck(t *testing.T) {
	vault, cfg, livePath := newRetryFixture(t, "beta", "alpha", "gamma")
	checks := 0
	cfg.BeforeSelection = func(_ context.Context, candidates []string) error {
		checks++
		if checks == 2 {
			if strings.Join(candidates, ",") != "alpha" {
				t.Fatalf("expected preferred candidate recheck, got %v", candidates)
			}
			writeWrapSwitchFile(t, vault.BackupPath("codex", "alpha", "auth.json"), retryCredentials("beta"))
		}
		return nil
	}
	calls := 0
	setRetryProcess(t, func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
		calls++
		if calls == 1 {
			return retryProcess(ctx, 42, "", "rate limit exceeded\n", "")
		}
		if calls != 2 {
			t.Fatal("alias consumed a retry")
		}
		assertWrapSwitchFile(t, livePath, retryCredentials("gamma"))
		return retryProcess(ctx, 0, "", "", "")
	})
	result := NewWrapper(vault, nil, nil, cfg).Run(context.Background())
	if result.Err != nil || result.ExitCode != 0 || strings.Join(result.ProfilesUsed, ",") != "beta,gamma" || result.RetryCount != 1 || calls != 2 || checks != 3 {
		t.Fatalf("changed preferred account entered recovery: %+v calls=%d checks=%d", result, calls, checks)
	}
}

func TestWrapperDoesNotReplayConsumedUnbufferedInput(t *testing.T) {
	vault, cfg, _ := newRetryFixture(t, "alpha", "beta")
	cfg.Stdin, cfg.ReplayStdin = strings.NewReader("one prompt"), false
	calls := 0
	setRetryProcess(t, func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
		calls++
		return retryProcess(ctx, 42, "", "rate limit exceeded\n", "one prompt")
	})
	result := NewWrapper(vault, nil, nil, cfg).Run(context.Background())
	if result.Err == nil || !strings.Contains(result.Err.Error(), "stdin") || calls != 1 || result.RetryCount != 0 || result.ExitCode != 42 {
		t.Fatalf("unsafe stdin was retried: %+v calls=%d", result, calls)
	}
}

func TestWrapperPreparationFailuresDoNotActivate(t *testing.T) {
	readErr := errors.New("synthetic input failure")
	for _, tc := range []struct {
		name      string
		configure func(*Config)
	}{
		{"invalid retry configuration", func(cfg *Config) { cfg.MaxRetries = -1 }},
		{"invalid detector", func(cfg *Config) { cfg.CustomPatterns = []string{"["} }},
		{"input read error", func(cfg *Config) { cfg.Stdin = retryReaderFunc(func([]byte) (int, error) { return 0, readErr }) }},
		{"oversized input", func(cfg *Config) {
			cfg.Stdin = io.LimitReader(retryReaderFunc(func(p []byte) (int, error) { clear(p); return len(p), nil }), maxReplayInputBytes+1)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vault, cfg, livePath := newRetryFixture(t, "alpha", "beta")
			cfg.InitialProfile = "beta"
			tc.configure(&cfg)
			setRetryProcess(t, func(context.Context, string, ...string) *exec.Cmd {
				t.Fatal("process reached after failed preflight")
				return nil
			})
			result := NewWrapper(vault, nil, nil, cfg).Run(context.Background())
			if result.Err == nil || result.ExitCode == 0 || len(result.ProfilesUsed) != 0 {
				t.Fatalf("invalid preflight reported success: %+v", result)
			}
			assertWrapSwitchFile(t, livePath, retryCredentials("alpha"))
			assertNoRetrySpool(t)
		})
	}
}

func TestWrapperRefusesConsumedCurrentRenewalBeforeChildStart(t *testing.T) {
	for _, moment := range []string{"before selection", "during input", "during command preparation", "after activation"} {
		t.Run(moment, func(t *testing.T) {
			vault, cfg, livePath := newRetryFixture(t, "current")
			grant := []byte(`{"access_token":"synthetic-current-access","refresh_token":"synthetic-current-renewal"}`)
			writeWrapSwitchFile(t, livePath, grant)
			writeWrapSwitchFile(t, vault.BackupPath("codex", "current", "auth.json"), grant)
			cfg.UseCurrentProfile, cfg.MaxRetries = true, 0
			if moment == "after activation" {
				cfg.UseCurrentProfile = false
			}
			receipt, err := vault.RenewalReceiptPath("codex", authfile.CodexOAuthClientID, "synthetic-current-renewal")
			if err != nil {
				t.Fatal(err)
			}
			consume := func() { writeWrapSwitchFile(t, receipt, []byte(authfile.ConsumedRenewalReceipt)) }
			if moment == "before selection" {
				consume()
			}
			if moment == "during input" {
				cfg.Stdin = retryReaderFunc(func([]byte) (int, error) {
					consume()
					return 0, io.EOF
				})
			}
			var prepared *exec.Cmd
			setRetryProcess(t, func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
				if moment == "during command preparation" || moment == "after activation" {
					consume()
				}
				prepared = retryProcess(ctx, 0, "must-not-run", "", "")
				return prepared
			})
			result := NewWrapper(vault, nil, nil, cfg).Run(context.Background())
			if !errors.Is(result.Err, authfile.ErrConsumedRenewalToken) || len(result.ProfilesUsed) != 0 {
				t.Fatalf("consumed native renewal was launched: %+v", result)
			}
			if prepared != nil && prepared.Process != nil {
				t.Fatal("native child started after consumption was known")
			}
			if (moment == "during command preparation" || moment == "after activation") && prepared == nil {
				t.Fatal("fixture did not reach the final launch guard")
			}
			assertWrapSwitchFile(t, livePath, grant)
			assertWrapSwitchFile(t, vault.BackupPath("codex", "current", "auth.json"), grant)
		})
	}
}

func TestWrapperCancellationUnblocksInputBeforeActivation(t *testing.T) {
	vault, cfg, livePath := newRetryFixture(t, "alpha", "beta")
	cfg.InitialProfile = "beta"
	reader, writer := io.Pipe()
	defer writer.Close()
	started := make(chan struct{})
	cfg.Stdin = &retryBlockingInput{ReadCloser: reader, started: started}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { <-started; cancel() }()
	setRetryProcess(t, func(context.Context, string, ...string) *exec.Cmd {
		t.Fatal("canceled input launched a process")
		return nil
	})
	result := NewWrapper(vault, nil, nil, cfg).Run(ctx)
	if !errors.Is(result.Err, context.Canceled) || len(result.ProfilesUsed) != 0 {
		t.Fatalf("cancellation was lost: %+v", result)
	}
	assertWrapSwitchFile(t, livePath, retryCredentials("alpha"))
	assertNoRetrySpool(t)
}

func TestWrapperProcessErrorsAreNotRetried(t *testing.T) {
	for _, failedStart := range []bool{true, false} {
		t.Run(fmt.Sprintf("start=%v", failedStart), func(t *testing.T) {
			vault, cfg, _ := newRetryFixture(t, "alpha", "beta")
			outputErr := errors.New("synthetic output failure")
			if !failedStart {
				cfg.Stdout = retryWriterFunc(func([]byte) (int, error) { return 0, outputErr })
			}
			calls := 0
			setRetryProcess(t, func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
				calls++
				if failedStart {
					return exec.CommandContext(ctx, filepath.Join(t.TempDir(), "missing-binary"))
				}
				return retryProcess(ctx, 42, "output\n", "rate limit exceeded\n", "")
			})
			result := NewWrapper(vault, nil, nil, cfg).Run(context.Background())
			if result.Err == nil || result.ExitCode == 0 || calls != 1 || result.RetryCount != 0 {
				t.Fatalf("process error was hidden or retried: %+v calls=%d", result, calls)
			}
			if failedStart && len(result.ProfilesUsed) != 0 {
				t.Fatalf("failed start counted as launch: %+v", result)
			}
			if !failedStart && !errors.Is(result.Err, outputErr) {
				t.Fatalf("output error was lost: %v", result.Err)
			}
		})
	}
}

func TestWrapperPersistsProviderDeadlineWithZeroLocalCooldown(t *testing.T) {
	deadline := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	for _, tc := range []struct {
		name       string
		stderr     string
		wantRecord bool
	}{
		{"limit with deadline", "rate limit exceeded\nRetry-After: " + deadline.Format("Mon, 02 Jan 2006 15:04:05 GMT"), true},
		{"limit without deadline", "rate limit exceeded\n", false},
		{"header without limit", "Retry-After: 3600\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vault, cfg, _ := newRetryFixture(t, "alpha")
			cfg.MaxRetries, cfg.CooldownDuration = 0, 0
			db, err := caamdb.OpenAt(filepath.Join(t.TempDir(), "usage.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			setRetryProcess(t, func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
				return retryProcess(ctx, 42, "", tc.stderr, "")
			})
			result := NewWrapper(vault, db, nil, cfg).Run(context.Background())
			if result.Err != nil || result.ExitCode != 42 || result.RetryCount != 0 {
				t.Fatalf("single attempt: %+v", result)
			}
			event, err := db.ActiveCooldown("codex", "alpha", time.Now())
			if err != nil || (event != nil) != tc.wantRecord {
				t.Fatalf("cooldown = %+v, error = %v, want record = %t", event, err, tc.wantRecord)
			}
			if tc.wantRecord {
				if !event.CooldownUntil.Equal(deadline) {
					t.Fatalf("cooldown until %v, want %v", event.CooldownUntil, deadline)
				}
				// A fresh invocation, including an explicit active profile, must
				// respect the persisted provider deadline before launching.
				next := NewWrapper(vault, db, nil, cfg).Run(context.Background())
				if next.Err == nil || len(next.ProfilesUsed) != 0 {
					t.Fatalf("provider-limited account relaunched: %+v", next)
				}
			}
		})
	}
}

func TestWrapperAGYQuotaPersistsWithoutDelayingOtherAccounts(t *testing.T) {
	const banner = "\x1b[33m⚠ Individual quota reached. Please upgrade your subscription to increase your limits. Resets in 104h54m45s.\x1b[0m"
	const quotaDuration = 104*time.Hour + 54*time.Minute + 45*time.Second
	for _, tc := range []struct {
		name     string
		retries  int
		backup   bool
		exitCode int
		cooldown time.Duration
	}{
		{"healthy backup", 1, true, 42, time.Minute},
		{"retries disabled", 0, true, 42, 0},
		{"no backup", 3, false, 42, 0},
		{"local deadline longer", 0, false, 42, 120 * time.Hour},
		{"successful output is not replayed", 3, true, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("HOME", filepath.Join(root, "home"))
			t.Setenv("CAAM_HOME", filepath.Join(root, "caam"))
			t.Setenv("GEMINI_HOME", filepath.Join(root, "gemini"))
			t.Setenv("CAAM_KEYCHAIN", "0")
			vault := authfile.NewVault(filepath.Join(root, "vault"))
			credentials := func(name string) []byte {
				return []byte(fmt.Sprintf(`{"auth_method":"oauth","token":%q,"id_token_email":%q}`, "synthetic-agy-"+name, name+"@example.com"))
			}
			writeWrapSwitchFile(t, vault.BackupPath("agy", "limited", "antigravity-oauth-token"), credentials("limited"))
			if tc.backup {
				writeWrapSwitchFile(t, vault.BackupPath("agy", "healthy", "antigravity-oauth-token"), credentials("healthy"))
			}
			fileSet := authfile.AntigravityAuthFiles()
			livePath := fileSet.Files[0].Path
			writeWrapSwitchFile(t, livePath, credentials("limited"))
			databasePath := filepath.Join(root, "history.db")
			database, err := caamdb.OpenAt(databasePath)
			if err != nil {
				t.Fatal(err)
			}
			defer database.Close()
			cfg := DefaultConfig()
			cfg.Provider, cfg.InitialProfile, cfg.Bin = "agy", "limited", "test-native-agy"
			cfg.Args = []string{"-p", "hello"}
			cfg.MaxRetries = tc.retries
			cfg.InitialDelay, cfg.MaxDelay, cfg.CooldownDuration = 0, 0, tc.cooldown
			cfg.Jitter, cfg.NotifyOnSwitch = false, false
			cfg.Stdin, cfg.ReplayStdin = strings.NewReader(""), true
			cfg.Stdout, cfg.Stderr = &bytes.Buffer{}, &bytes.Buffer{}
			cfg.SwitchOptions = &authfile.SwitchOptions{BackupMode: "never"}
			calls := 0
			setRetryProcess(t, func(ctx context.Context, name string, args ...string) *exec.Cmd {
				if name != cfg.Bin || strings.Join(args, ",") != "-p,hello" {
					t.Fatalf("lost native AGY invocation: %s %v", name, args)
				}
				calls++
				if calls == 1 {
					assertWrapSwitchFile(t, livePath, credentials("limited"))
					cmd := retryProcess(ctx, tc.exitCode, "", banner, "")
					cmd.Env = append(cmd.Env, "CAAM_WRAP_RETRY_FRAGMENT_STDERR=1")
					return cmd
				}
				if !tc.backup || calls != 2 {
					t.Fatal("retried an exhausted account")
				}
				assertWrapSwitchFile(t, livePath, credentials("healthy"))
				return retryProcess(ctx, 0, "healthy reply\n", "", "")
			})
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			start := time.Now()
			result := NewWrapper(vault, database, nil, cfg).Run(ctx)
			end := time.Now()
			wantCode, wantUsed := tc.exitCode, "limited"
			if tc.exitCode != 0 && tc.backup && tc.retries > 0 {
				wantCode, wantUsed = 0, "limited,healthy"
			}
			if result.Err != nil || result.ExitCode != wantCode || strings.Join(result.ProfilesUsed, ",") != wantUsed || result.RateLimitHit != (tc.exitCode != 0) {
				t.Fatalf("account quota blocked healthy recovery or was lost: %+v calls=%d", result, calls)
			}
			if cfg.Stderr.(*bytes.Buffer).String() != banner {
				t.Fatal("native quota output was altered")
			}
			reader, err := caamdb.OpenAt(databasePath)
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			cooldown, err := reader.ActiveCooldown("agy", "limited", end)
			if err != nil {
				t.Fatal(err)
			}
			if tc.exitCode == 0 {
				if cooldown != nil {
					t.Fatal("successful output unexpectedly created a cooldown")
				}
				return
			}
			wantDuration := max(quotaDuration, tc.cooldown)
			if cooldown == nil || cooldown.CooldownUntil.Before(start.Add(wantDuration).Truncate(time.Second)) || cooldown.CooldownUntil.After(end.Add(wantDuration)) {
				t.Fatalf("multi-day deadline was capped or lost: %+v", cooldown)
			}
			for _, algorithm := range []rotation.Algorithm{rotation.AlgorithmSmart, rotation.AlgorithmRoundRobin, rotation.AlgorithmRandom} {
				for _, policy := range []rotation.Policy{rotation.PolicyAvailability, rotation.PolicyDrain} {
					selector := rotation.NewSelector(algorithm, nil, reader)
					selector.SetPolicy(policy)
					selector.SetVaultPath(vault.BasePath())
					if selected, err := selector.Select("agy", []string{"limited"}, ""); err == nil || selected != nil {
						t.Fatalf("%s/%s selected the exhausted account: %+v %v", algorithm, policy, selected, err)
					}
				}
			}
			// A later explicit invocation also refuses the persisted cooldown.
			cfg.MaxRetries = 0
			before := calls
			blocked := NewWrapper(vault, reader, nil, cfg).Run(context.Background())
			if blocked.Err == nil || calls != before || len(blocked.ProfilesUsed) != 0 {
				t.Fatalf("later invocation relaunched exhausted AGY: %+v", blocked)
			}
		})
	}
}

func TestWrapperPersistsProviderCooldownWithoutLocalCooldown(t *testing.T) {
	for _, tc := range []struct {
		name       string
		local      time.Duration
		header     string
		retries    int
		minimum    time.Duration
		concurrent time.Duration
	}{
		{name: "disabled retries", header: "Retry-After: 120\n", minimum: 119 * time.Second},
		{name: "no backup accounts", header: "Retry-After: 120\n", retries: 3, minimum: 119 * time.Second},
		{name: "longer provider deadline", local: 30 * time.Second, header: "Retry-After: 120\n", minimum: 119 * time.Second},
		{name: "longer local duration", local: 3 * time.Minute, header: "Retry-After: 30\n", minimum: 179 * time.Second},
		{name: "no configured or provider delay"},
		{name: "invalid provider header", header: "Retry-After: invalid\n"},
		{name: "expired provider deadline", header: "Retry-After: Wed, 21 Oct 2015 07:28:00 GMT\n"},
		{name: "concurrent longer cooldown", header: "Retry-After: 120\n", minimum: 3599 * time.Second, concurrent: time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vault, cfg, _ := newRetryFixture(t, "limited")
			cfg.CooldownDuration, cfg.MaxRetries = tc.local, tc.retries
			databasePath := filepath.Join(t.TempDir(), "history.db")
			database, err := caamdb.OpenAt(databasePath)
			if err != nil {
				t.Fatal(err)
			}
			defer database.Close()
			calls := 0
			var started time.Time
			setRetryProcess(t, func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
				calls++
				started = time.Now()
				if tc.concurrent > 0 {
					if _, err := database.SetCooldown("codex", "limited", started, tc.concurrent, "another session reported this limit"); err != nil {
						t.Fatal(err)
					}
				}
				return retryProcess(ctx, 42, "", "rate limit exceeded\n"+tc.header, "")
			})
			result := NewWrapper(vault, database, nil, cfg).Run(context.Background())
			if result.Err != nil || result.ExitCode != 42 || !result.RateLimitHit || result.RetryCount != 0 || calls != 1 {
				t.Fatalf("unexpected single-attempt result: %+v, calls=%d", result, calls)
			}
			// A separate connection observes persisted eligibility, not wrapper
			// state retained only for this process's exhausted-account set.
			reader, err := caamdb.OpenAt(databasePath)
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			cooldown, err := reader.ActiveCooldown("codex", "limited", time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if tc.minimum == 0 {
				if cooldown != nil {
					t.Fatalf("invented a cooldown without a deadline: %+v", cooldown)
				}
				return
			}
			if cooldown == nil || cooldown.CooldownUntil.Before(started.Add(tc.minimum)) {
				t.Fatalf("provider/local deadline was lost: %+v, start=%v", cooldown, started)
			}
			for _, algorithm := range []rotation.Algorithm{rotation.AlgorithmSmart, rotation.AlgorithmRoundRobin, rotation.AlgorithmRandom} {
				selector := rotation.NewSelector(algorithm, nil, reader)
				selector.SetVaultPath(vault.BasePath())
				if selected, err := selector.Select("codex", []string{"limited"}, ""); err == nil {
					t.Fatalf("%s reused the limited account: %+v", algorithm, selected)
				}
			}
		})
	}
}

func TestWrapperRetryAfterAndBackoffCancellation(t *testing.T) {
	t.Run("retry after", func(t *testing.T) {
		vault, cfg, _ := newRetryFixture(t, "alpha", "beta")
		var first time.Time
		calls := 0
		setRetryProcess(t, func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
			calls++
			if calls == 1 {
				first = time.Now()
				return retryProcess(ctx, 42, "", "rate limit exceeded\nRetry-After: 1\n", "")
			}
			if time.Since(first) < 900*time.Millisecond {
				t.Fatal("retry ignored server delay")
			}
			return retryProcess(ctx, 0, "", "", "")
		})
		result := NewWrapper(vault, nil, nil, cfg).Run(context.Background())
		if result.Err != nil || result.ExitCode != 0 || calls != 2 {
			t.Fatalf("Retry-After retry failed: %+v calls=%d", result, calls)
		}
	})
	t.Run("cancel before next activation", func(t *testing.T) {
		vault, cfg, livePath := newRetryFixture(t, "alpha", "beta")
		cfg.InitialDelay, cfg.MaxDelay = time.Hour, time.Hour
		cfg.NotifyOnSwitch = true
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		cfg.Stderr = retryWriterFunc(func(p []byte) (int, error) {
			if bytes.Contains(p, []byte("waiting")) {
				cancel()
			}
			return len(p), nil
		})
		calls := 0
		setRetryProcess(t, func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
			calls++
			return retryProcess(ctx, 42, "", "rate limit exceeded\n", "")
		})
		result := NewWrapper(vault, nil, nil, cfg).Run(ctx)
		if !errors.Is(result.Err, context.Canceled) || calls != 1 || result.RetryCount != 0 {
			t.Fatalf("backoff cancellation was lost: %+v calls=%d", result, calls)
		}
		assertWrapSwitchFile(t, livePath, retryCredentials("alpha"))
	})
}

func TestWrapperRefreshesAutomaticInitialSelection(t *testing.T) {
	for _, measured := range []bool{true, false} {
		t.Run(fmt.Sprintf("measured=%v", measured), func(t *testing.T) {
			vault, cfg, livePath := newRetryFixture(t, "alpha", "beta")
			cfg.InitialProfile = ""
			cfg.MaxRetries = 0
			cfg.Selector = rotation.NewSelector(rotation.AlgorithmRoundRobin, nil, nil)
			refreshes := 0
			cfg.BeforeSelection = func(_ context.Context, candidates []string) error {
				refreshes++
				if strings.Join(candidates, ",") != "alpha,beta" {
					t.Fatalf("initial candidates = %v, want alpha and beta", candidates)
				}
				snapshot := make(map[string]*rotation.UsageInfo)
				if measured {
					snapshot["alpha"] = &rotation.UsageInfo{
						ProfileName:      "alpha",
						SecondaryPercent: 100,
					}
					snapshot["beta"] = &rotation.UsageInfo{
						ProfileName:      "beta",
						SecondaryPercent: 20,
						AvailScore:       80,
					}
				}
				cfg.Selector.SetUsageData(snapshot)
				return nil
			}
			calls := 0
			setRetryProcess(t, func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
				calls++
				return retryProcess(ctx, 0, "", "", "")
			})

			result := NewWrapper(vault, nil, nil, cfg).Run(context.Background())
			if refreshes != 1 {
				t.Fatalf("automatic initial selection refreshed %d times, want 1", refreshes)
			}
			if measured {
				if result.Err != nil || result.ExitCode != 0 || calls != 1 ||
					strings.Join(result.ProfilesUsed, ",") != "beta" {
					t.Fatalf("automatic selection ignored measured quota: result=%+v calls=%d", result, calls)
				}
				assertWrapSwitchFile(t, livePath, retryCredentials("beta"))
				return
			}
			if result.Err == nil || result.ExitCode == 0 || calls != 0 || len(result.ProfilesUsed) != 0 {
				t.Fatalf("automatic selection treated missing quota as headroom: result=%+v calls=%d", result, calls)
			}
			assertWrapSwitchFile(t, livePath, retryCredentials("alpha"))
			assertWrapSwitchFile(t, vault.BackupPath("codex", "alpha", "auth.json"), retryCredentials("alpha"))
			assertWrapSwitchFile(t, vault.BackupPath("codex", "beta", "auth.json"), retryCredentials("beta"))
		})
	}
}

func TestWrapperBindsMeasuredCredentialUntilChildActivation(t *testing.T) {
	for _, recovery := range []bool{false, true} {
		t.Run(fmt.Sprintf("recovery=%t", recovery), func(t *testing.T) {
			vault, cfg, livePath := newRetryFixture(t, "alpha", "beta")
			cfg.MaxRetries, cfg.NotifyOnSwitch = 1, true
			if !recovery {
				cfg.InitialProfile = ""
			}
			cfg.Selector = rotation.NewSelector(rotation.AlgorithmRoundRobin, nil, nil)
			cfg.BeforeSelection = func(_ context.Context, candidates []string) error {
				measured := make(map[string]*rotation.UsageInfo)
				for _, name := range candidates {
					account, err := vault.CaptureProfileIdentity(authfile.CodexAuthFiles(), name)
					if err != nil || account == nil {
						return fmt.Errorf("capture measured fixture: %v", err)
					}
					percent := 20
					if name == "alpha" {
						percent = 100
					}
					measured[name] = &rotation.UsageInfo{
						ProfileName: name, SecondaryPercent: percent,
						AvailScore: 100 - percent, CredentialIdentity: account,
					}
				}
				cfg.Selector.SetUsageData(measured)
				return nil
			}
			replaced := false
			cfg.Stderr = retryWriterFunc(func(p []byte) (int, error) {
				if bytes.Contains(p, []byte("Using profile 'beta'")) {
					// This runs after the final eligibility check and immediately
					// before runOnce enters the guarded credential switch.
					writeWrapSwitchFile(t, vault.BackupPath("codex", "beta", "auth.json"), retryCredentials("replacement"))
					cfg.Selector.SetUsageData(nil)
					replaced = true
				}
				return len(p), nil
			})
			calls := 0
			setRetryProcess(t, func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
				calls++
				return retryProcess(ctx, 42, "", "rate limit exceeded\n", "")
			})
			result := NewWrapper(vault, nil, nil, cfg).Run(context.Background())
			wantCalls := 0
			if recovery {
				wantCalls = 1
			}
			if !replaced || result.Err == nil || !strings.Contains(result.Err.Error(), "incoming credential changed") || calls != wantCalls || result.RetryCount != 0 {
				t.Fatalf("replacement launched with predecessor quota: replaced=%t calls=%d result=%+v", replaced, calls, result)
			}
			assertWrapSwitchFile(t, livePath, retryCredentials("alpha"))
			assertWrapSwitchFile(t, vault.BackupPath("codex", "alpha", "auth.json"), retryCredentials("alpha"))
			assertWrapSwitchFile(t, vault.BackupPath("codex", "beta", "auth.json"), retryCredentials("replacement"))
		})
	}
}

func TestWrapperReplacesBackupThatEnteredCooldown(t *testing.T) {
	vault, cfg, livePath := newRetryFixture(t, "alpha", "beta", "gamma")
	cfg.MaxRetries, cfg.NotifyOnSwitch = 1, true
	db, err := caamdb.OpenAt(filepath.Join(t.TempDir(), "usage.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cfg.Stderr = retryWriterFunc(func(p []byte) (int, error) {
		if bytes.Contains(p, []byte("before retry with 'beta'")) {
			_, err := db.SetCooldown("codex", "beta", time.Now(), time.Hour, "another run reached a limit")
			if err != nil {
				t.Fatal(err)
			}
		}
		return len(p), nil
	})
	calls := 0
	setRetryProcess(t, func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
		calls++
		if calls == 1 {
			return retryProcess(ctx, 42, "", "rate limit exceeded\n", "")
		}
		assertWrapSwitchFile(t, livePath, retryCredentials("gamma"))
		return retryProcess(ctx, 0, "", "", "")
	})
	result := NewWrapper(vault, db, nil, cfg).Run(context.Background())
	if result.Err != nil || result.ExitCode != 0 || result.RetryCount != 1 || strings.Join(result.ProfilesUsed, ",") != "alpha,gamma" {
		t.Fatalf("retry with alternative backup: %+v", result)
	}
}

func TestWrapperRefreshFailureAfterBackoffDoesNotActivate(t *testing.T) {
	for _, cancelRefresh := range []bool{false, true} {
		t.Run(fmt.Sprintf("cancel=%v", cancelRefresh), func(t *testing.T) {
			vault, cfg, livePath := newRetryFixture(t, "alpha", "beta")
			cfg.MaxRetries = 1
			cfg.InitialDelay, cfg.MaxDelay = 5*time.Millisecond, 5*time.Millisecond
			cfg.Selector = rotation.NewSelector(rotation.AlgorithmRoundRobin, nil, nil)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			refreshErr := errors.New("synthetic quota refresh failure")
			calls, refreshes := 0, 0
			var selectedAt time.Time
			cfg.BeforeSelection = func(ctx context.Context, candidates []string) error {
				refreshes++
				if calls != 1 {
					t.Fatalf("refresh ran before the explicit first attempt or after a retry: calls=%d", calls)
				}
				if strings.Join(candidates, ",") != "beta" {
					t.Fatalf("retry candidates = %v, want only beta", candidates)
				}
				assertWrapSwitchFile(t, livePath, retryCredentials("alpha"))
				switch refreshes {
				case 1:
					cfg.Selector.SetUsageData(map[string]*rotation.UsageInfo{
						"beta": {
							ProfileName:      "beta",
							SecondaryPercent: 20,
							AvailScore:       80,
						},
					})
					selectedAt = time.Now()
					return nil
				case 2:
					if time.Since(selectedAt) < cfg.InitialDelay {
						t.Fatal("selected profile was refreshed before its backoff")
					}
					if cancelRefresh {
						cancel()
						return ctx.Err()
					}
					return refreshErr
				default:
					t.Fatalf("unexpected extra refresh: %d", refreshes)
					return nil
				}
			}
			setRetryProcess(t, func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
				calls++
				if calls == 1 {
					return retryProcess(ctx, 42, "", "rate limit exceeded\n", "")
				}
				return retryProcess(ctx, 0, "", "", "")
			})

			result := NewWrapper(vault, nil, nil, cfg).Run(ctx)
			wantErr := refreshErr
			if cancelRefresh {
				wantErr = context.Canceled
			}
			if !errors.Is(result.Err, wantErr) || result.ExitCode == 0 ||
				calls != 1 || refreshes != 2 || result.RetryCount != 0 ||
				!result.RateLimitHit || strings.Join(result.ProfilesUsed, ",") != "alpha" {
				t.Fatalf("refresh failure advanced retry: result=%+v calls=%d refreshes=%d", result, calls, refreshes)
			}
			assertWrapSwitchFile(t, livePath, retryCredentials("alpha"))
			assertWrapSwitchFile(t, vault.BackupPath("codex", "beta", "auth.json"), retryCredentials("beta"))
		})
	}
}

func TestWrapperUsesSuppliedRotationPolicy(t *testing.T) {
	vault, cfg, _ := newRetryFixture(t, "beta", "alpha", "gamma")
	cfg.Selector = rotation.NewSelector(rotation.AlgorithmSmart, nil, nil)
	cfg.Selector.SetPolicy(rotation.PolicyDrain)
	soon, later := time.Now().Add(time.Hour), time.Now().Add(24*time.Hour)
	cfg.Selector.SetUsageData(map[string]*rotation.UsageInfo{
		"alpha": {ProfileName: "alpha", PrimaryPercent: 20, AvailScore: 80, ResetsAt: &later},
		"beta":  {ProfileName: "beta", PrimaryPercent: 90, AvailScore: 10, ResetsAt: &later},
		"gamma": {ProfileName: "gamma", PrimaryPercent: 80, AvailScore: 20, ResetsAt: &soon},
	})
	calls := 0
	setRetryProcess(t, func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
		calls++
		if calls == 1 {
			return retryProcess(ctx, 42, "", "rate limit exceeded\n", "")
		}
		return retryProcess(ctx, 0, "", "", "")
	})
	result := NewWrapper(vault, nil, nil, cfg).Run(context.Background())
	if result.Err != nil || result.ExitCode != 0 || strings.Join(result.ProfilesUsed, ",") != "beta,gamma" {
		t.Fatalf("caller current account or drain policy was lost: %+v", result)
	}
}

func assertNoRetrySpool(t *testing.T) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(os.TempDir(), "caam-run-stdin-*"))
	if err != nil || len(files) != 0 {
		t.Fatalf("stdin spool was not cleaned up: %v %v", files, err)
	}
}

type retryReaderFunc func([]byte) (int, error)

func (f retryReaderFunc) Read(p []byte) (int, error) { return f(p) }

type retryWriterFunc func([]byte) (int, error)

func (f retryWriterFunc) Write(p []byte) (int, error) { return f(p) }

type retryBlockingInput struct {
	io.ReadCloser
	started chan struct{}
	once    sync.Once
}

func (r *retryBlockingInput) Read(p []byte) (int, error) {
	r.once.Do(func() { close(r.started) })
	return r.ReadCloser.Read(p)
}

func TestWrapperRateLimitPreservesLatestLiveCredentials(t *testing.T) {
	for _, tc := range []struct {
		name      string
		liveOwner string
		malformed bool
	}{
		{name: "native rotation survives failover", liveOwner: "alice"},
		{name: "external login is backed up under its own identity", liveOwner: "carol"},
		{name: "malformed backup leaves running login intact", liveOwner: "alice", malformed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			home := filepath.Join(root, "home")
			t.Setenv("HOME", home)
			t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
			t.Setenv("CLAUDE_CONFIG_DIR", "")
			t.Setenv("CAAM_HOME", filepath.Join(root, "caam"))
			t.Setenv("CAAM_KEYCHAIN", "0")
			vault := authfile.NewVault(filepath.Join(root, "vault"))
			credentials := func(token string, expiry int64) []byte {
				return []byte(fmt.Sprintf(`{"claudeAiOauth":{"accessToken":%q,"refreshToken":%q,"expiresAt":%d}}`, token, "refresh-"+token, expiry))
			}
			identity := func(name string) []byte {
				return []byte(fmt.Sprintf(`{"oauthAccount":{"accountUuid":%q,"emailAddress":%q}}`, "id-"+name, name+"@example.com"))
			}
			oldAlice := credentials("alice-old", 2000000000000)
			rotated := credentials(tc.liveOwner+"-rotated", 2000003600000)
			bob := credentials("bob", 2000007200000)
			if tc.malformed {
				bob = []byte(`{"claudeAiOauth":{"accessToken":null}}`)
			}
			for name, data := range map[string][]byte{"alice": oldAlice, "bob": bob} {
				writeWrapSwitchFile(t, vault.BackupPath("claude", name, ".credentials.json"), data)
				writeWrapSwitchFile(t, vault.BackupPath("claude", name, ".claude.json"), identity(name))
				if name != "bob" || !tc.malformed {
					metadata, err := json.Marshal(map[string]any{"claude_identity": wrapSwitchIdentityBinding(t, data, name)})
					if err != nil {
						t.Fatal(err)
					}
					writeWrapSwitchFile(t, vault.BackupPath("claude", name, "meta.json"), metadata)
				}
			}
			// Native token rotation does not create a CAAM identity cache. The
			// failover must verify the new exact token pair before updating Alice
			// or identifying Carol's independent recovery snapshot.
			rotatedBinding := wrapSwitchIdentityBinding(t, rotated, tc.liveOwner)
			verificationCalls := 0
			vault.ClaudeIdentityVerifier = func(_ context.Context, captured []byte) (*claudeidentity.ClaudeIdentityBinding, error) {
				verificationCalls++
				if !rotatedBinding.MatchesCredentials(captured) {
					return nil, fmt.Errorf("unexpected credential generation in test identity verifier")
				}
				return rotatedBinding, nil
			}
			livePath := filepath.Join(home, ".claude", ".credentials.json")
			identityPath := filepath.Join(home, ".claude.json")
			writeWrapSwitchFile(t, livePath, oldAlice)
			writeWrapSwitchFile(t, identityPath, identity("alice"))

			calls := 0
			originalExec := ExecCommand
			t.Cleanup(func() { ExecCommand = originalExec })
			ExecCommand = func(ctx context.Context, name string, args ...string) *exec.Cmd {
				if name != "claude" {
					t.Fatalf("unexpected executable: %s", name)
				}
				calls++
				mode := "success"
				if calls == 1 {
					assertWrapSwitchFile(t, livePath, oldAlice)
					mode = "limited"
				} else {
					assertWrapSwitchFile(t, livePath, bob)
				}
				cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWrapSwitchProcess$", "--")
				cmd.Env = append(os.Environ(), "CAAM_WRAP_SWITCH_PROCESS="+mode)
				if calls == 1 {
					// The native process changes its grant after startup. A
					// preparation-time replacement must instead refuse to start.
					cmd.Env = append(cmd.Env,
						"CAAM_WRAP_SWITCH_AUTH_PATH="+livePath,
						"CAAM_WRAP_SWITCH_AUTH_DATA="+base64.StdEncoding.EncodeToString(rotated),
						"CAAM_WRAP_SWITCH_IDENTITY_PATH="+identityPath,
						"CAAM_WRAP_SWITCH_IDENTITY_DATA="+base64.StdEncoding.EncodeToString(identity(tc.liveOwner)))
				}
				return cmd
			}
			cfg := DefaultConfig()
			cfg.Provider = "claude"
			cfg.Algorithm = rotation.AlgorithmRoundRobin
			cfg.MaxRetries = 1
			cfg.InitialDelay = 0
			cfg.Jitter = false
			cfg.Stdin = strings.NewReader("")
			cfg.NotifyOnSwitch = false
			cfg.Stdout = &bytes.Buffer{}
			cfg.Stderr = &bytes.Buffer{}
			result := NewWrapper(vault, nil, nil, cfg).Run(context.Background())
			wantUsed := "alice,bob"
			if tc.malformed {
				wantUsed = "alice"
			}
			if !result.RateLimitHit || strings.Join(result.ProfilesUsed, ",") != wantUsed {
				t.Fatalf("failover was not exercised: %+v", result)
			}
			wantCalls := 2
			wantLive := bob
			if tc.malformed {
				wantCalls = 1
				wantLive = rotated
				if result.Err == nil || result.ExitCode == 0 {
					t.Fatalf("malformed target reported success: %+v", result)
				}
			} else if result.Err != nil || result.ExitCode != 0 {
				t.Fatalf("failover failed: %+v", result)
			}
			if calls != wantCalls {
				t.Fatalf("native executions = %d, want %d", calls, wantCalls)
			}
			if result.RetryCount != wantCalls-1 {
				t.Fatalf("retry count = %d, want %d actual additional launches", result.RetryCount, wantCalls-1)
			}
			if !tc.malformed && verificationCalls == 0 {
				t.Fatal("failover did not verify the independently rotated live credential")
			}
			assertWrapSwitchFile(t, livePath, wantLive)
			wantAlice := oldAlice
			if !tc.malformed && tc.liveOwner == "alice" {
				wantAlice = rotated
			}
			assertWrapSwitchFile(t, vault.BackupPath("claude", "alice", ".credentials.json"), wantAlice)
			assertWrapSwitchFile(t, vault.BackupPath("claude", "bob", ".credentials.json"), bob)
			profiles, err := vault.List("claude")
			if err != nil {
				t.Fatal(err)
			}
			backups := 0
			for _, name := range profiles {
				if authfile.IsSystemProfile(name) {
					backups++
					assertWrapSwitchFile(t, vault.BackupPath("claude", name, ".credentials.json"), rotated)
				}
			}
			wantBackup := tc.liveOwner == "carol" && !tc.malformed
			if (backups == 1) != wantBackup || backups > 1 {
				t.Errorf("recovery backups = %d, want backup %v", backups, wantBackup)
			}
		})
	}
}

func TestWrapSwitchProcess(t *testing.T) {
	switch os.Getenv("CAAM_WRAP_SWITCH_PROCESS") {
	case "limited":
		for _, kind := range []string{"AUTH", "IDENTITY"} {
			path := os.Getenv("CAAM_WRAP_SWITCH_" + kind + "_PATH")
			if path == "" {
				continue
			}
			data, err := base64.StdEncoding.DecodeString(os.Getenv("CAAM_WRAP_SWITCH_" + kind + "_DATA"))
			if err != nil {
				os.Exit(92)
			}
			if err := os.WriteFile(path, data, 0600); err != nil {
				os.Exit(93)
			}
		}
		fmt.Fprintln(os.Stderr, "Error: rate limit exceeded")
		os.Exit(1)
	case "success":
		fmt.Fprintln(os.Stdout, "request completed")
		os.Exit(0)
	}
}

func wrapSwitchIdentityBinding(t *testing.T, credentials []byte, account string) *claudeidentity.ClaudeIdentityBinding {
	t.Helper()
	fingerprint, err := claudeidentity.ClaudeCredentialFingerprint(credentials)
	if err != nil {
		t.Fatal(err)
	}
	return &claudeidentity.ClaudeIdentityBinding{
		Identity: claudeidentity.Identity{Provider: "claude", AccountID: "id-" + account,
			OrganizationID: "organization-" + account, Email: account + "@example.com"},
		CredentialFingerprint: fingerprint, VerifiedAt: time.Now().UTC(),
	}
}

func writeWrapSwitchFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func assertWrapSwitchFile(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("unexpected credential content at %s", path)
	}
}

func TestAuthFileSetForProvider(t *testing.T) {
	tests := []struct {
		provider string
		wantOK   bool
	}{
		{"claude", true},
		{"codex", true},
		{"gemini", true},
		{"unknown", false},
		{"", false},
	}

	for _, tt := range tests {
		t.Run(tt.provider, func(t *testing.T) {
			_, ok := AuthFileSetForProvider(tt.provider)
			if ok != tt.wantOK {
				t.Errorf("AuthFileSetForProvider(%q) ok = %v, want %v", tt.provider, ok, tt.wantOK)
			}
		})
	}
}

func TestBinForProvider(t *testing.T) {
	tests := []struct {
		provider string
		want     string
	}{
		{"claude", "claude"},
		{"codex", "codex"},
		{"gemini", "gemini"},
		{"unknown", "unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.provider, func(t *testing.T) {
			got := binForProvider(tt.provider)
			if got != tt.want {
				t.Errorf("binForProvider(%q) = %q, want %q", tt.provider, got, tt.want)
			}
		})
	}
}

func TestTeeWriter(t *testing.T) {
	// Test that teeWriter properly buffers and detects patterns split across writes
	t.Run("split write detection", func(t *testing.T) {
		// Create a detector with a pattern that could be split
		detector, err := ratelimit.NewDetector(ratelimit.ProviderClaude, nil)
		if err != nil {
			t.Fatalf("create detector: %v", err)
		}

		dest := &bytes.Buffer{}
		tw := &teeWriter{
			dest:     dest,
			detector: detector,
		}

		// Write "rate limit" in two parts to simulate split output
		tw.Write([]byte("Error: rate li"))
		tw.Write([]byte("mit exceeded\n"))
		tw.Flush()

		if !detector.Detected() {
			t.Error("Detector failed to detect 'rate limit' split across writes")
		}

		// Verify output was forwarded correctly
		if dest.String() != "Error: rate limit exceeded\n" {
			t.Errorf("Output = %q, want 'Error: rate limit exceeded\\n'", dest.String())
		}
	})

	t.Run("complete line detection", func(t *testing.T) {
		detector, err := ratelimit.NewDetector(ratelimit.ProviderClaude, nil)
		if err != nil {
			t.Fatalf("create detector: %v", err)
		}

		dest := &bytes.Buffer{}
		tw := &teeWriter{
			dest:     dest,
			detector: detector,
		}

		// Write complete line with rate limit
		tw.Write([]byte("429 Too Many Requests\n"))
		tw.Flush()

		if !detector.Detected() {
			t.Error("Detector failed to detect '429' in complete line")
		}
	})

	t.Run("no false positives", func(t *testing.T) {
		detector, err := ratelimit.NewDetector(ratelimit.ProviderClaude, nil)
		if err != nil {
			t.Fatalf("create detector: %v", err)
		}

		dest := &bytes.Buffer{}
		tw := &teeWriter{
			dest:     dest,
			detector: detector,
		}

		// Write normal output
		tw.Write([]byte("Hello world\n"))
		tw.Write([]byte("Everything is working fine\n"))
		tw.Flush()

		if detector.Detected() {
			t.Error("Detector falsely detected rate limit in normal output")
		}
	})

	t.Run("partial line at end", func(t *testing.T) {
		detector, err := ratelimit.NewDetector(ratelimit.ProviderClaude, nil)
		if err != nil {
			t.Fatalf("create detector: %v", err)
		}

		dest := &bytes.Buffer{}
		tw := &teeWriter{
			dest:     dest,
			detector: detector,
		}

		// Write output without trailing newline (common in JSON errors)
		tw.Write([]byte(`{"error": "rate limit exceeded"}`))
		tw.Flush()

		if !detector.Detected() {
			t.Error("Detector failed to detect rate limit in partial line")
		}
	})
}

func TestResult(t *testing.T) {
	r := &Result{
		ExitCode:     0,
		ProfilesUsed: []string{"a", "b"},
		RateLimitHit: true,
		RetryCount:   1,
	}

	if r.ExitCode != 0 {
		t.Errorf("ExitCode = %d, want 0", r.ExitCode)
	}
	if len(r.ProfilesUsed) != 2 {
		t.Errorf("len(ProfilesUsed) = %d, want 2", len(r.ProfilesUsed))
	}
	if !r.RateLimitHit {
		t.Error("RateLimitHit = false, want true")
	}
	if r.RetryCount != 1 {
		t.Errorf("RetryCount = %d, want 1", r.RetryCount)
	}
}

func TestNextDelay(t *testing.T) {
	t.Run("exponential backoff without jitter", func(t *testing.T) {
		cfg := Config{
			InitialDelay:      10 * time.Second,
			MaxDelay:          5 * time.Minute,
			BackoffMultiplier: 2.0,
			Jitter:            false,
		}

		// attempt 0: 10s * 2^0 = 10s
		d0 := cfg.NextDelay(0)
		if d0 != 10*time.Second {
			t.Errorf("NextDelay(0) = %v, want 10s", d0)
		}

		// attempt 1: 10s * 2^1 = 20s
		d1 := cfg.NextDelay(1)
		if d1 != 20*time.Second {
			t.Errorf("NextDelay(1) = %v, want 20s", d1)
		}

		// attempt 2: 10s * 2^2 = 40s
		d2 := cfg.NextDelay(2)
		if d2 != 40*time.Second {
			t.Errorf("NextDelay(2) = %v, want 40s", d2)
		}
	})

	t.Run("respects max delay cap", func(t *testing.T) {
		cfg := Config{
			InitialDelay:      30 * time.Second,
			MaxDelay:          1 * time.Minute,
			BackoffMultiplier: 2.0,
			Jitter:            false,
		}

		// attempt 5: 30s * 2^5 = 960s = 16m, but capped at 1m
		d := cfg.NextDelay(5)
		if d != 1*time.Minute {
			t.Errorf("NextDelay(5) = %v, want 1m (max)", d)
		}
	})

	t.Run("jitter adds variation", func(t *testing.T) {
		cfg := Config{
			InitialDelay:      10 * time.Second,
			MaxDelay:          5 * time.Minute,
			BackoffMultiplier: 2.0,
			Jitter:            true,
		}

		// With jitter, delay should be within ±20% of 10s (8s to 12s)
		d := cfg.NextDelay(0)
		if d < 8*time.Second || d > 12*time.Second {
			t.Errorf("NextDelay(0) with jitter = %v, want 8s-12s", d)
		}
	})

	t.Run("negative attempt treated as zero", func(t *testing.T) {
		cfg := Config{
			InitialDelay:      10 * time.Second,
			MaxDelay:          5 * time.Minute,
			BackoffMultiplier: 2.0,
			Jitter:            false,
		}

		d := cfg.NextDelay(-5)
		if d != 10*time.Second {
			t.Errorf("NextDelay(-5) = %v, want 10s", d)
		}
	})

	t.Run("zero multiplier uses default of 2", func(t *testing.T) {
		cfg := Config{
			InitialDelay:      10 * time.Second,
			MaxDelay:          5 * time.Minute,
			BackoffMultiplier: 0, // Should default to 2.0
			Jitter:            false,
		}

		d := cfg.NextDelay(1)
		if d != 20*time.Second {
			t.Errorf("NextDelay(1) with zero multiplier = %v, want 20s", d)
		}
	})
}

func TestShouldRetry(t *testing.T) {
	cfg := Config{MaxRetries: 3}

	tests := []struct {
		attempt int
		want    bool
	}{
		{0, true},
		{1, true},
		{2, true},
		{3, false},
		{4, false},
	}

	for _, tt := range tests {
		got := cfg.ShouldRetry(tt.attempt)
		if got != tt.want {
			t.Errorf("ShouldRetry(%d) = %v, want %v", tt.attempt, got, tt.want)
		}
	}
}

func TestConfigFromGlobal(t *testing.T) {
	// Create a global config with custom values
	globalCfg := &config.Config{
		Wrap: config.WrapConfig{
			MaxRetries:        5,
			InitialDelay:      config.Duration(45 * time.Second),
			MaxDelay:          config.Duration(10 * time.Minute),
			BackoffMultiplier: 1.5,
			Jitter:            false,
			CooldownDuration:  config.Duration(30 * time.Minute),
		},
	}

	cfg := ConfigFromGlobal(globalCfg, "claude")

	if cfg.Provider != "claude" {
		t.Errorf("Provider = %q, want claude", cfg.Provider)
	}
	if cfg.MaxRetries != 5 {
		t.Errorf("MaxRetries = %d, want 5", cfg.MaxRetries)
	}
	if cfg.InitialDelay != 45*time.Second {
		t.Errorf("InitialDelay = %v, want 45s", cfg.InitialDelay)
	}
	if cfg.MaxDelay != 10*time.Minute {
		t.Errorf("MaxDelay = %v, want 10m", cfg.MaxDelay)
	}
	if cfg.BackoffMultiplier != 1.5 {
		t.Errorf("BackoffMultiplier = %v, want 1.5", cfg.BackoffMultiplier)
	}
	if cfg.Jitter != false {
		t.Error("Jitter = true, want false")
	}
	if cfg.CooldownDuration != 30*time.Minute {
		t.Errorf("CooldownDuration = %v, want 30m", cfg.CooldownDuration)
	}
}

// Test Run with context cancellation
func TestWrapper_Run_ContextCancelled(t *testing.T) {
	tmpDir := t.TempDir()
	vault := authfile.NewVault(tmpDir)

	// Create a profile
	profileDir := filepath.Join(tmpDir, "claude", "test@example.com")
	if err := os.MkdirAll(profileDir, 0700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(profileDir, ".claude.json"), []byte(`{}`), 0600); err != nil {
		t.Fatalf("write: %v", err)
	}

	cfg := DefaultConfig()
	cfg.Provider = "claude"
	cfg.NotifyOnSwitch = false

	stderr := &bytes.Buffer{}
	cfg.Stderr = stderr

	w := NewWrapper(vault, nil, nil, cfg)

	// Create a cancelled context
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately

	result := w.Run(ctx)

	// With cancelled context, we should still get a result
	if result == nil {
		t.Fatal("Result is nil")
	}
}

// Test recordSession with nil DB
func TestWrapper_RecordSession_NilDB(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Provider = "claude"

	w := NewWrapper(nil, nil, nil, cfg)

	result := &Result{
		StartTime:    time.Now(),
		Duration:     5 * time.Second,
		ProfilesUsed: []string{"test"},
		ExitCode:     0,
	}

	// Should not panic with nil DB
	w.recordSession(result)
}

// Test recordSession with empty ProfilesUsed
func TestWrapper_RecordSession_EmptyProfiles(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "test.db")
	db, err := caamdb.OpenAt(dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	cfg := DefaultConfig()
	cfg.Provider = "claude"

	w := NewWrapper(nil, db, nil, cfg)

	result := &Result{
		StartTime:    time.Now(),
		Duration:     5 * time.Second,
		ProfilesUsed: []string{}, // Empty
		ExitCode:     0,
	}

	// Should not panic with empty profiles
	w.recordSession(result)
}

// Test recordSession with retry count
func TestWrapper_RecordSession_WithRetries(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "test.db")
	db, err := caamdb.OpenAt(dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	cfg := DefaultConfig()
	cfg.Provider = "claude"

	stderr := &bytes.Buffer{}
	cfg.Stderr = stderr

	w := NewWrapper(nil, db, nil, cfg)

	result := &Result{
		StartTime:    time.Now(),
		Duration:     10 * time.Second,
		ProfilesUsed: []string{"test@example.com"},
		ExitCode:     0,
		RetryCount:   2,
		RateLimitHit: true,
	}

	// Should record session with retry info
	w.recordSession(result)
}

func TestWrapper_Run_UnknownProvider(t *testing.T) {
	tmpDir := t.TempDir()
	vault := authfile.NewVault(tmpDir)

	cfg := DefaultConfig()
	cfg.Provider = "unknown_provider"
	cfg.NotifyOnSwitch = false

	w := NewWrapper(vault, nil, nil, cfg)

	result := w.Run(context.Background())
	if result.Err == nil {
		t.Error("Expected error for unknown provider")
	}
	if result.ExitCode != 1 {
		t.Errorf("ExitCode = %d, want 1", result.ExitCode)
	}
	if result.RateLimitHit {
		t.Error("rateLimitHit should be false for unknown provider")
	}
}

// Test teeWriter Flush with empty buffer
func TestTeeWriter_Flush_EmptyBuffer(t *testing.T) {
	detector, err := ratelimit.NewDetector(ratelimit.ProviderClaude, nil)
	if err != nil {
		t.Fatalf("create detector: %v", err)
	}

	dest := &bytes.Buffer{}
	tw := &teeWriter{
		dest:     dest,
		detector: detector,
		buffer:   nil, // Empty buffer
	}

	// Flush with empty buffer should not panic
	tw.Flush()

	if detector.Detected() {
		t.Error("Detector should not detect anything in empty buffer")
	}
}

// Test teeWriter with multiple complete lines
func TestTeeWriter_MultipleLines(t *testing.T) {
	detector, err := ratelimit.NewDetector(ratelimit.ProviderClaude, nil)
	if err != nil {
		t.Fatalf("create detector: %v", err)
	}

	dest := &bytes.Buffer{}
	tw := &teeWriter{
		dest:     dest,
		detector: detector,
	}

	// Write multiple lines at once
	tw.Write([]byte("line1\nline2\nline3\n"))

	// Verify output
	if dest.String() != "line1\nline2\nline3\n" {
		t.Errorf("Output = %q, want 'line1\\nline2\\nline3\\n'", dest.String())
	}

	// No rate limit detected
	if detector.Detected() {
		t.Error("Detector should not detect rate limit in normal lines")
	}
}

// Test Run with Vault that returns error (not writable vault dir)
func TestWrapper_Run_VaultListError(t *testing.T) {
	// Create a vault pointing to a file (not a directory) to force list error
	tmpDir := t.TempDir()
	vaultPath := filepath.Join(tmpDir, "vault")
	if err := os.WriteFile(vaultPath, []byte("not a directory"), 0600); err != nil {
		t.Fatalf("write file: %v", err)
	}

	vault := authfile.NewVault(vaultPath)

	cfg := DefaultConfig()
	cfg.Provider = "claude"
	cfg.NotifyOnSwitch = false

	stderr := &bytes.Buffer{}
	cfg.Stderr = stderr

	w := NewWrapper(vault, nil, nil, cfg)

	result := w.Run(context.Background())

	if result.ExitCode != 1 {
		t.Errorf("ExitCode = %d, want 1", result.ExitCode)
	}
	if result.Err == nil {
		t.Error("Expected error from vault list")
	}
}

// Test DefaultConfig initialization details
func TestDefaultConfig_AllFields(t *testing.T) {
	cfg := DefaultConfig()

	if cfg.InitialDelay != 30*time.Second {
		t.Errorf("InitialDelay = %v, want 30s", cfg.InitialDelay)
	}
	if cfg.MaxDelay != 5*time.Minute {
		t.Errorf("MaxDelay = %v, want 5m", cfg.MaxDelay)
	}
	if cfg.BackoffMultiplier != 2.0 {
		t.Errorf("BackoffMultiplier = %v, want 2.0", cfg.BackoffMultiplier)
	}
	if !cfg.Jitter {
		t.Error("Jitter = false, want true")
	}
}

// Test NextDelay with negative multiplier
func TestNextDelay_NegativeMultiplier(t *testing.T) {
	cfg := Config{
		InitialDelay:      10 * time.Second,
		MaxDelay:          5 * time.Minute,
		BackoffMultiplier: -1.0, // Negative, should default to 2.0
		Jitter:            false,
	}

	d := cfg.NextDelay(1)
	// With default multiplier of 2.0: 10s * 2^1 = 20s
	if d != 20*time.Second {
		t.Errorf("NextDelay(1) with negative multiplier = %v, want 20s", d)
	}
}
