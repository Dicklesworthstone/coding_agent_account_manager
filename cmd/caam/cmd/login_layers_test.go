package cmd

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/codex"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/shallow"
	"github.com/spf13/cobra"
)

func setupIsolatedLoginTest(t *testing.T, mode string) (*profile.Profile, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("native login fixture uses a POSIX shell")
	}
	root := t.TempDir()
	oldStore, oldRegistry, oldVault := profileStore, registry, vault
	t.Cleanup(func() { profileStore, registry, vault = oldStore, oldRegistry, oldVault })
	profileStore = profile.NewStore(filepath.Join(root, "profiles"))
	registry = provider.NewRegistry()
	registry.Register(codex.New())
	vault = authfile.NewVault(filepath.Join(root, "vault"))
	home := filepath.Join(root, "home")
	if err := os.MkdirAll(home, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CAAM_HOME", filepath.Join(root, "caam"))
	t.Setenv("CAAM_SHALLOW_HOMES_DIR", filepath.Join(root, "shallow"))
	t.Setenv("CODEX_HOME", "")
	prof, err := profileStore.Create("codex", "work", "oauth")
	if err != nil {
		t.Fatal(err)
	}
	writeLayerFile(t, filepath.Join(prof.CodexHomePath(), "auth.json"), []byte(`{"tokens":{"access_token":"synthetic-old"}}`))
	bin := filepath.Join(root, "bin")
	if err := os.MkdirAll(bin, 0700); err != nil {
		t.Fatal(err)
	}
	// The sleep replaces the shell, so CommandContext owns and joins the
	// same real native PID whose marker the parent observes.
	script := `#!/bin/sh
set -eu
grep -Fqx 'mcp_oauth_credentials_store = "file"' "$CODEX_HOME/config.toml"
locked=no
if [ -f "$CODEX_HOME/../.lock" ]; then locked=yes; fi
printf '%s\n' "$$" "$locked" "$@" > "$CAAM_LOGIN_TEST_MARKER"
printf 'ready' > "$CAAM_LOGIN_TEST_MARKER.ready"
case "$CAAM_LOGIN_TEST_MODE" in
success) printf '%s' '{"tokens":{"access_token":"synthetic-new"}}' > "$CODEX_HOME/auth.json" ;;
failure) exit 23 ;;
wait) exec sleep 10 ;;
*) exit 99 ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "codex"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(root, "native-login")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("CAAM_LOGIN_TEST_MARKER", marker)
	t.Setenv("CAAM_LOGIN_TEST_MODE", mode)
	return prof, marker
}

func isolatedLoginTestCommand(ctx context.Context, args ...string) (*cobra.Command, *bytes.Buffer) {
	output := new(bytes.Buffer)
	cmd := &cobra.Command{Use: loginCmd.Use, Args: loginCmd.Args, RunE: loginCmd.RunE, SilenceErrors: true}
	cmd.Flags().Bool("device-code", false, "")
	cmd.SetContext(ctx)
	cmd.SetOut(output)
	cmd.SetErr(output)
	cmd.SetArgs(append([]string{"codex", "work"}, args...))
	return cmd, output
}

func readNativeLoginMarker(t *testing.T, marker string) (int, []string) {
	t.Helper()
	data, err := os.ReadFile(marker)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) < 3 {
		t.Fatalf("incomplete native marker: %q", data)
	}
	pid, err := strconv.Atoi(lines[0])
	if err != nil || pid <= 0 {
		t.Fatalf("invalid native PID: %q", lines[0])
	}
	if lines[1] != "yes" {
		t.Error("native login ran without the account's session lock")
	}
	return pid, lines[2:]
}

func TestIsolatedLoginOwnsNativeProcess(t *testing.T) {
	for _, tc := range []struct {
		name, mode string
		flags      []string
		wantArgs   []string
	}{
		{name: "oauth", mode: "success", wantArgs: []string{"login"}},
		{name: "device code", mode: "success", flags: []string{"--device-code"}, wantArgs: []string{"login", "--device-auth"}},
		{name: "native failure", mode: "failure", wantArgs: []string{"login"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prof, marker := setupIsolatedLoginTest(t, tc.mode)
			metadata, err := os.ReadFile(prof.MetaPath())
			if err != nil {
				t.Fatal(err)
			}
			cmd, output := isolatedLoginTestCommand(context.Background(), tc.flags...)
			err = cmd.Execute()
			if tc.mode == "failure" {
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) || exitErr.ExitCode() != 23 {
					t.Fatalf("native failure was lost: %v", err)
				}
				if strings.Contains(output.String(), "Login complete") {
					t.Fatal("failed login reported success")
				}
			} else if err != nil {
				t.Fatalf("login failed: %v", err)
			} else {
				data, err := os.ReadFile(filepath.Join(prof.CodexHomePath(), "auth.json"))
				if err != nil || string(data) != `{"tokens":{"access_token":"synthetic-new"}}` {
					t.Fatalf("native login did not update the isolated credential: %s, %v", data, err)
				}
				if !strings.Contains(output.String(), "Login complete for codex/work") {
					t.Fatalf("successful login not reported: %s", output.String())
				}
			}
			pid, args := readNativeLoginMarker(t, marker)
			if !reflect.DeepEqual(args, tc.wantArgs) {
				t.Fatalf("native arguments = %q, want %q", args, tc.wantArgs)
			}
			if profile.IsProcessAlive(pid) {
				t.Fatal("native child was not joined")
			}
			current, err := os.ReadFile(prof.MetaPath())
			if err != nil || !bytes.Equal(metadata, current) {
				t.Fatalf("native login changed registration metadata: %v", err)
			}
			if err := prof.LockWithCleanup(); err != nil {
				t.Fatalf("login retained session or mutation lock: %v", err)
			}
			if err := prof.Unlock(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestIsolatedLoginRejectsBeforeRepairOrNativeLaunch(t *testing.T) {
	for _, reason := range []string{"live session", "canceled context"} {
		t.Run(reason, func(t *testing.T) {
			prof, marker := setupIsolatedLoginTest(t, "success")
			savedHome := filepath.Join(t.TempDir(), "saved-codex-home")
			if err := os.Rename(prof.CodexHomePath(), savedHome); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var lockInfo os.FileInfo
			var lockData []byte
			if reason == "live session" {
				if err := prof.Lock(); err != nil {
					t.Fatal(err)
				}
				var err error
				lockInfo, err = os.Lstat(prof.LockPath())
				if err != nil {
					t.Fatal(err)
				}
				lockData, err = os.ReadFile(prof.LockPath())
				if err != nil {
					t.Fatal(err)
				}
			} else {
				cancel()
			}
			cmd, _ := isolatedLoginTestCommand(ctx)
			err := cmd.Execute()
			if err == nil {
				t.Fatal("login accepted an unavailable account")
			}
			if reason == "canceled context" && !errors.Is(err, context.Canceled) {
				t.Fatalf("lost caller cancellation: %v", err)
			}
			if _, err := os.Lstat(prof.CodexHomePath()); !os.IsNotExist(err) {
				t.Fatalf("rejected login repaired provider layout: %v", err)
			}
			if _, err := os.Lstat(marker); !os.IsNotExist(err) {
				t.Fatalf("rejected login launched a native child: %v", err)
			}
			if lockInfo != nil {
				current, err := os.Lstat(prof.LockPath())
				if err != nil || !os.SameFile(lockInfo, current) {
					t.Fatalf("active session's lock was replaced: %v", err)
				}
				data, err := os.ReadFile(prof.LockPath())
				if err != nil || !bytes.Equal(data, lockData) {
					t.Fatalf("active session's lock was modified: %v", err)
				}
			}
		})
	}
}

func TestIsolatedLoginCancellationJoinsNativeChild(t *testing.T) {
	prof, marker := setupIsolatedLoginTest(t, "wait")
	ctx, cancel := context.WithCancel(context.Background())
	cmd, output := isolatedLoginTestCommand(ctx)
	done := make(chan error, 1)
	joined := make(chan struct{})
	go func() {
		err := cmd.Execute()
		close(joined)
		done <- err
	}()
	var pid int
	t.Cleanup(func() {
		cancel()
		select {
		case <-joined:
			return
		default:
		}
		if pid > 0 {
			if process, err := os.FindProcess(pid); err == nil {
				_ = process.Kill()
			}
		}
		select {
		case <-joined:
		case <-time.After(5 * time.Second):
			t.Error("native login did not stop during cleanup")
		}
	})
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		if _, err := os.Stat(marker + ".ready"); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("login returned before native launch: %v", err)
		case <-deadline.C:
			t.Fatal("native login did not start")
		case <-tick.C:
		}
	}
	pid, _ = readNativeLoginMarker(t, marker)
	if !prof.IsLocked() {
		t.Error("account became unlocked while native login was running")
	}
	if err := profileStore.Delete("codex", "work"); err == nil {
		t.Error("account could be deleted while native login was running")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("native cancellation lost caller error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("native login ignored command cancellation")
	}
	if profile.IsProcessAlive(pid) {
		t.Fatal("login released ownership before joining its canceled child")
	}
	if strings.Contains(output.String(), "Login complete") {
		t.Fatal("canceled login reported success")
	}
	if err := prof.LockWithCleanup(); err != nil {
		t.Fatalf("canceled login retained session or mutation lock: %v", err)
	}
	if err := prof.Unlock(); err != nil {
		t.Fatal(err)
	}
}

func writeLayerFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// Issue #76: after `caam login codex <p>` the vault and shallow layers keep
// the generation the login replaced. The classification must flag exactly the
// layers that still serve an older generation.
func TestFindStaleLoginLayers(t *testing.T) {
	dir := t.TempDir()
	prev := []byte(`{"tokens":{"access_token":"old"}}`)
	fresh := []byte(`{"tokens":{"access_token":"new"}}`)
	other := []byte(`{"tokens":{"access_token":"someone-else"}}`)

	vaultReplaced := filepath.Join(dir, "vault", "auth.json")
	shallowReplaced := filepath.Join(dir, "shallow-replaced", ".codex", "auth.json")
	shallowConverged := filepath.Join(dir, "shallow-converged", ".codex", "auth.json")
	shallowOtherNamed := filepath.Join(dir, "shallow-other", ".codex", "auth.json")
	shallowOtherAccount := filepath.Join(dir, "shallow-foreign", ".codex", "auth.json")
	missing := filepath.Join(dir, "missing", "auth.json")

	writeLayerFile(t, vaultReplaced, prev)
	writeLayerFile(t, shallowReplaced, prev)
	writeLayerFile(t, shallowConverged, fresh)
	writeLayerFile(t, shallowOtherNamed, other)
	writeLayerFile(t, shallowOtherAccount, other)

	candidates := []loginLayerCandidate{
		{Kind: "vault", Label: "codex/work", Path: vaultReplaced, NameMatched: true},
		{Kind: "shallow", Label: "codex-work", Path: shallowReplaced, NameMatched: true},
		{Kind: "shallow", Label: "work", Path: shallowConverged, NameMatched: true},
		{Kind: "shallow", Label: "work-alt", Path: shallowOtherNamed, NameMatched: true},
		{Kind: "shallow", Label: "codex-personal", Path: shallowOtherAccount, NameMatched: false},
		{Kind: "vault", Label: "codex/missing", Path: missing, NameMatched: true},
	}

	got := findStaleLoginLayers(prev, fresh, candidates)

	want := map[string]bool{ // label -> Replaced
		"codex/work": true,
		"codex-work": true,
		"work-alt":   false,
	}
	if len(got) != len(want) {
		t.Fatalf("got %d stale layers, want %d: %+v", len(got), len(want), got)
	}
	for _, s := range got {
		replaced, ok := want[s.Label]
		if !ok {
			t.Errorf("unexpected stale layer %+v", s)
			continue
		}
		if s.Replaced != replaced {
			t.Errorf("%s: Replaced = %v, want %v", s.Label, s.Replaced, replaced)
		}
	}
}

func TestFindStaleLoginLayers_ForeignLayerHoldingReplacedGeneration(t *testing.T) {
	// A shallow profile with an unrelated name that holds the exact generation
	// the login replaced is still a revoked copy and must be reported.
	dir := t.TempDir()
	prev := []byte("old")
	fresh := []byte("new")
	path := filepath.Join(dir, "codex-swarm-3", ".codex", "auth.json")
	writeLayerFile(t, path, prev)

	got := findStaleLoginLayers(prev, fresh, []loginLayerCandidate{
		{Kind: "shallow", Label: "codex-swarm-3", Path: path, NameMatched: false},
	})
	if len(got) != 1 || !got[0].Replaced {
		t.Fatalf("expected the replaced generation to be flagged, got %+v", got)
	}
}

func TestFindStaleLoginLayers_NoPreviousCredential(t *testing.T) {
	// First login into an empty profile: only same-named layers that differ
	// from the fresh credential are reported, and nothing is marked replaced.
	dir := t.TempDir()
	fresh := []byte("new")
	named := filepath.Join(dir, "vault", "auth.json")
	foreign := filepath.Join(dir, "foreign", "auth.json")
	writeLayerFile(t, named, []byte("older"))
	writeLayerFile(t, foreign, []byte("older"))

	got := findStaleLoginLayers(nil, fresh, []loginLayerCandidate{
		{Kind: "vault", Label: "codex/work", Path: named, NameMatched: true},
		{Kind: "shallow", Label: "codex-other", Path: foreign, NameMatched: false},
	})
	if len(got) != 1 || got[0].Label != "codex/work" || got[0].Replaced {
		t.Fatalf("unexpected result %+v", got)
	}
}

func TestFindStaleLoginLayers_EmptyFreshIsNoop(t *testing.T) {
	if got := findStaleLoginLayers([]byte("old"), nil, []loginLayerCandidate{{Path: "/nonexistent"}}); got != nil {
		t.Fatalf("expected nil, got %+v", got)
	}
}

func TestCollectLoginLayerCandidates(t *testing.T) {
	root := t.TempDir()
	realHome := filepath.Join(root, "home")
	base := filepath.Join(root, "orch-homes")
	if err := os.MkdirAll(realHome, 0o700); err != nil {
		t.Fatal(err)
	}

	v := authfile.NewVault(filepath.Join(root, "vault"))
	writeLayerFile(t, v.BackupPath("codex", "work", "auth.json"), []byte("vault-gen"))

	mgr, err := shallow.NewManager(base, realHome)
	if err != nil {
		t.Fatal(err)
	}
	cred := filepath.Join(root, "seed.json")
	writeLayerFile(t, cred, []byte("shallow-gen"))
	for _, spec := range []struct{ name, provider string }{
		{"codex-work", "codex"},
		{"work", "codex"},
		{"codex-other", "codex"},
		{"claude-work", "claude"},
	} {
		if _, err := mgr.Create(spec.name, shallow.CreateOptions{Provider: spec.provider, CredentialSource: cred}); err != nil {
			t.Fatalf("create %s: %v", spec.name, err)
		}
	}

	got := collectLoginLayerCandidates("codex", "work", v, mgr)

	byLabel := map[string]loginLayerCandidate{}
	for _, c := range got {
		byLabel[c.Label] = c
	}
	if len(got) != 4 {
		t.Fatalf("expected vault + 3 codex shallow candidates, got %d: %+v", len(got), got)
	}
	if c := byLabel["codex/work"]; c.Kind != "vault" || !c.NameMatched || c.Path != v.BackupPath("codex", "work", "auth.json") {
		t.Errorf("vault candidate wrong: %+v", c)
	}
	for _, name := range []string{"codex-work", "work"} {
		c, ok := byLabel[name]
		if !ok || c.Kind != "shallow" || !c.NameMatched {
			t.Errorf("shallow %s should be name-matched: %+v (present=%v)", name, c, ok)
		}
		if !strings.HasSuffix(c.Path, filepath.Join(name, ".codex", "auth.json")) {
			t.Errorf("shallow %s path wrong: %s", name, c.Path)
		}
		if data, err := os.ReadFile(c.Path); err != nil || !bytes.Equal(data, []byte("shallow-gen")) {
			t.Errorf("shallow %s credential not readable at %s: %v", name, c.Path, err)
		}
	}
	if c := byLabel["codex-other"]; c.Kind != "shallow" || c.NameMatched {
		t.Errorf("codex-other must be present but not name-matched: %+v", c)
	}
	if _, ok := byLabel["claude-work"]; ok {
		t.Error("claude shallow profile must not be a candidate for a codex login")
	}
}

func TestCollectLoginLayerCandidates_NilVaultAndEmptyBase(t *testing.T) {
	root := t.TempDir()
	mgr, err := shallow.NewManager(filepath.Join(root, "orch-homes"), filepath.Join(root, "home"))
	if err != nil {
		t.Fatal(err)
	}
	if got := collectLoginLayerCandidates("codex", "work", nil, mgr); len(got) != 0 {
		t.Fatalf("expected no candidates, got %+v", got)
	}
	// A tool without a shallow layout still yields its vault candidate only.
	v := authfile.NewVault(filepath.Join(root, "vault"))
	got := collectLoginLayerCandidates("gemini", "work", v, mgr)
	if len(got) != 1 || got[0].Kind != "vault" {
		t.Fatalf("expected the vault candidate only, got %+v", got)
	}
}

func TestPrintStaleLoginLayers(t *testing.T) {
	prof := &profile.Profile{Name: "work", Provider: "codex", BasePath: "/data/caam/profiles/codex/work"}
	authPath := filepath.Join(prof.CodexHomePath(), "auth.json")
	stale := []staleLoginLayer{
		{Kind: "vault", Label: "codex/work", Path: "/data/caam/vault/codex/work/auth.json", Replaced: true},
		{Kind: "shallow", Label: "codex-work", Path: "/home/u/orch-homes/codex-work/.codex/auth.json", Replaced: false},
	}

	var out bytes.Buffer
	printStaleLoginLayers(&out, "codex", "work", prof, authPath, stale)
	text := out.String()

	for _, want := range []string{
		"Warning: this login updated only the isolated profile credential",
		authPath,
		"/data/caam/vault/codex/work/auth.json",
		"holds the generation this login replaced",
		"/home/u/orch-homes/codex-work/.codex/auth.json",
		"differs from this login",
		"CODEX_HOME=/data/caam/profiles/codex/work/codex_home caam backup codex work",
		"caam shallow-profile create codex-work --tool codex --from-file " + authPath + " --force",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("output missing %q:\n%s", want, text)
		}
	}

	out.Reset()
	printStaleLoginLayers(&out, "codex", "work", prof, authPath, nil)
	if out.Len() != 0 {
		t.Errorf("converged layers must print nothing, got %q", out.String())
	}
}
