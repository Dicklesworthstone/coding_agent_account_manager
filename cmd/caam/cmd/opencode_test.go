package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
)

func TestOpenCodeCaptureNewProfile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX executable fixture")
	}
	// The fake CLI stores its input under the private data root. Listing
	// after publication must find the same selection at the final location.
	const script = `#!/bin/sh
set -eu
test "$1" = --standalone && test "$2" = auth || exit 1
shift 2
echo "$*" >> "$TRACE/calls"
echo PRIVATE >&2
if test "$HOME" = "$ORIGIN"; then
    test "$OPENCODE_DB" = "$ORIGIN/native.db"
    case "$*" in
    'list --format json')
        printf '[{"id":"ai","connections":[{"type":"credential","id":"work","method":"%s"},{"type":"credential","id":"other","method":"key"}]}]\n' "$METHOD";;
    'export ai')
        value='{"type":"key","key":"PRIVATE-KEY"}'
        if test "$METHOD" = oauth; then
            value='{"type":"oauth","methodID":"browser","access":"PRIVATE-ACCESS","refresh":"PRIVATE-REFRESH","expires":0,"metadata":{"tenant":"PRIVATE-TEAM"}}'
        fi
        if test -e "$TRACE/renew"; then value='{"type":"key","key":"PRIVATE-NEW"}'; fi
        printf '[{"id":"work","integrationID":"ai","label":"PRIVATE-LABEL","active":true,"value":%s},{"id":"other","integrationID":"ai","label":"unused","active":false,"value":{"type":"key","key":"UNRELATED"}}]\n' "$value";;
    *) exit 1;;
    esac
    exit 0
fi
test -z "${OPENCODE_DB+set}"
test "$XDG_DATA_HOME" = "$HOME/.local/share"
test "$XDG_STATE_HOME" = "$HOME/.local/state"
db="$XDG_DATA_HOME/opencode/opencode-preview.db"
if test "$SCENARIO" = misplaced; then db="$TRACE/unbound"; fi
case "$*" in
'list --format json')
    if test -f "$db"; then
        printf '[{"id":"ai","connections":[{"type":"credential","id":"work","method":"%s"}]}]\n' "$METHOD"
    else
        echo '[{"id":"ai","connections":[{"type":"env","name":"AI_API_KEY"}]}]'
    fi;;
'export ai')
    if test "$SCENARIO" = renew && test -e "$HOME/../profile.json"; then
        : > "$TRACE/renew"
    fi
    if test -f "$db"; then cat "$db"; else echo '[]'; fi;;
import)
    test ! -f "$db"
    mkdir -p "$XDG_DATA_HOME/opencode"
    cat > "$db"
    if test "$SCENARIO" = interrupted; then exit 2; fi;;
*) exit 1;;
esac
`
	for _, scenario := range []string{"key", "oauth", "renew", "misplaced", "interrupted"} {
		t.Run(scenario, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("HOME", root)
			t.Setenv("ORIGIN", root)
			t.Setenv("OPENCODE_DB", filepath.Join(root, "native.db"))
			t.Setenv("TRACE", root)
			t.Setenv("SCENARIO", scenario)
			t.Setenv("PATH", root+string(os.PathListSeparator)+os.Getenv("PATH"))
			mode := "api-key"
			t.Setenv("METHOD", "key")
			if scenario == "oauth" {
				mode = "oauth"
				t.Setenv("METHOD", mode)
			}
			if err := os.WriteFile(filepath.Join(root, "opencode"), []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			priorStore, priorVault := profileStore, vault
			t.Cleanup(func() { profileStore, vault = priorStore, priorVault })
			profileStore = profile.NewStore(filepath.Join(root, "profiles"))
			vault = authfile.NewVault(filepath.Join(root, "vault"))
			run := func(args ...string) (string, error) {
				t.Helper()
				command := newOpenCodeCommand()
				command.SilenceUsage, command.SilenceErrors = true, true
				var out bytes.Buffer
				command.SetOut(&out)
				command.SetErr(&out)
				command.SetArgs(args)
				err := command.ExecuteContext(t.Context())
				if strings.Contains(out.String(), "PRIVATE") || err != nil && strings.Contains(err.Error(), "PRIVATE") {
					t.Fatal("credential or provider diagnostic exposed")
				}
				return out.String(), err
			}
			if _, err := run("capture", "ai", "new"); err == nil {
				t.Fatal("capture implicitly created a profile")
			}
			if _, err := run("activate", "ai", "new", "--create"); err == nil {
				t.Fatal("activate accepted an enrollment flag")
			}
			out, err := run("capture", "ai", "new", "--create")
			calls, readErr := os.ReadFile(filepath.Join(root, "calls"))
			if readErr != nil || bytes.Count(calls, []byte("import\n")) != 1 || bytes.Contains(calls, []byte("switch")) || bytes.Contains(calls, []byte("logout")) {
				t.Fatalf("unexpected OpenCode invocations: %s", calls)
			}
			if scenario != "key" && scenario != "oauth" {
				if err == nil || out != "" || profileStore.Exists("opencode", "new") {
					t.Fatalf("published a failed enrollment: %q, %v", out, err)
				}
				if scenario == "renew" && !strings.Contains(err.Error(), "before publication") {
					t.Fatalf("failed before the final generation check: %v", err)
				}
				return
			}
			if err != nil || !strings.Contains(out, "new with work for ai") {
				t.Fatalf("enroll: %q, %v", out, err)
			}
			p, err := profileStore.Load("opencode", "new")
			if err != nil || p.AuthMode != mode || p.IsLocked() {
				t.Fatalf("unusable published profile: %v", err)
			}
			path := filepath.Join(p.HomePath(), ".local", "share", "opencode", "opencode-preview.db")
			data, err := os.ReadFile(path)
			if err != nil || bytes.Contains(data, []byte("UNRELATED")) || !bytes.Contains(data, []byte("PRIVATE-")) {
				t.Fatal("the exact selected account was not published")
			}
			meta, err := os.ReadFile(p.MetaPath())
			if err != nil || bytes.Contains(meta, []byte("PRIVATE")) {
				t.Fatal("registration leaked account data")
			}
			list, err := run("list", "--profile", "new", "--json")
			var accounts []struct {
				ID     string
				Active bool
			}
			if err != nil || json.Unmarshal([]byte(list), &accounts) != nil || len(accounts) != 1 || !accounts[0].Active || accounts[0].ID != "work" {
				t.Fatalf("reopen published profile: %s, %v", list, err)
			}
			if _, err := run("capture", "ai", "new", "--create"); err == nil || strings.Contains(err.Error(), "--force") {
				t.Fatalf("accepted or recommended overwriting the profile: %v", err)
			}
			if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, data) {
				t.Fatal("existing login was overwritten")
			}
		})
	}
}
