package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/opencode"
)

func TestOpenCodeDashboard(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX test executable")
	}
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("ORIGIN", root)
	t.Setenv("PATH", root+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("OPENCODE_DB", filepath.Join(root, "native.db"))
	// The native installation has two keys. Only the selected one is
	// allowed across the pipe into the empty isolated database.
	const script = `#!/bin/sh
set -eu
test "$1" = --standalone && test "$2" = auth || exit 1
shift 2
echo "$*" >> "$ORIGIN/calls"
echo PRIVATE >&2
if test -e "$ORIGIN/fail"; then exit 1; fi
if test "$HOME" != "$ORIGIN"; then
    if test "$*" = import; then
        test ! -e imported
        cat > imported
        exit 0
    fi
    if ! test -e imported; then echo '[]'; exit 0; fi
    case "$*" in
        'list --format json') echo '[{"id":"ai","connections":[{"type":"credential","method":"key","id":"one"}]}]';;
        'export ai') cat imported;;
        *) exit 1;;
    esac
    exit 0
fi
first=one; second=two
if test -e switched; then first=two; second=one; fi
case "$*" in
    'list --format json')
        printf '[{"id":"ai","connections":[{"type":"credential","method":"key","id":"%s","label":"PRIVATE"},{"type":"credential","method":"key","id":"%s"}]}]' "$first" "$second";;
    'export ai')
        printf '[{"integrationID":"ai","id":"%s","active":true,"label":"PRIVATE","value":{"type":"key","key":"PRIVATE-%s"}},{"integrationID":"ai","id":"%s","active":false,"label":"PRIVATE","value":{"type":"key","key":"PRIVATE-%s"}}]' "$first" "$first" "$second" "$second";;
    'switch ai two') : > switched;;
    'switch ai one') mv switched restored;;
    *) exit 1;;
esac`
	if err := os.WriteFile(filepath.Join(root, "opencode"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	store := profile.NewStore(t.TempDir())
	p, err := store.Create("opencode", "work", "api-key")
	if err != nil {
		t.Fatal(err)
	}
	if err := opencode.New().PrepareProfile(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	h := NewHandlers(authfile.NewVault(t.TempDir()), nil, nil, store)
	s, err := NewServer(Config{TokenPath: filepath.Join(t.TempDir(), "token")}, h)
	if err != nil {
		t.Fatal(err)
	}
	mux := s.handler()
	request := func(method, path, body string, auth bool, want int) string {
		t.Helper()
		r := httptest.NewRequest(method, "/api/v1/"+path, strings.NewReader(body))
		if auth {
			r.Header.Set("Authorization", "Bearer "+s.Token())
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		out := w.Body.String()
		if strings.Contains(out, "PRIVATE") || strings.Contains(out, root) {
			t.Fatal("exposed provider data")
		}
		if w.Code != want {
			t.Fatalf("%s %s: got %d, want %d (%s)", method, body, w.Code, want, out)
		}
		return out
	}
	const profiles = "opencode/profiles"
	const action = "actions/opencode"
	const list = `{"action":"list","profile":"work"}`
	request("GET", profiles, "", false, http.StatusUnauthorized)
	request("POST", action, list, false, http.StatusUnauthorized)
	request("GET", action, list, true, http.StatusMethodNotAllowed)
	for _, bad := range []string{
		`{"action":"list","profile":"work","profile":"other"}`,
		`{"action":"list","Profile":"work"}`, `{"action":"list","profile":null}`,
		`{"action":"list","profile":"../native"}`, `{"action":"list","token":"PRIVATE"}`,
		`{"action":"capture","source":"native","profile":"work","integration":"ai","id":"one"}`,
		list + " {}", list + strings.Repeat(" ", 4096),
	} {
		request("POST", action, bad, true, http.StatusBadRequest)
	}
	if err := p.Lock(); err != nil {
		t.Fatal(err)
	}
	var picker struct {
		Profiles []openCodeProfile `json:"profiles"`
	}
	if out := request("GET", profiles, "", true, 200); json.Unmarshal([]byte(out), &picker) != nil ||
		len(picker.Profiles) != 1 || picker.Profiles[0] != (openCodeProfile{Name: "work", Locked: true}) {
		t.Fatal("missing locked registration")
	}
	request("POST", action, list, true, http.StatusConflict)
	if err := p.Unlock(); err != nil {
		t.Fatal(err)
	}
	s.openCodeMu.Lock()
	request("POST", action, list, true, http.StatusConflict)
	s.openCodeMu.Unlock()
	if _, err := os.Stat(filepath.Join(root, "calls")); !os.IsNotExist(err) {
		t.Fatal("passive or rejected request started OpenCode")
	}
	inventory := func() openCodeInventory {
		t.Helper()
		var v openCodeInventory
		out := request("POST", action, list, true, 200)
		if json.Unmarshal([]byte(out), &v) != nil || v.Action != "list" || v.Profile != p.Name ||
			len(v.Revision) != 64 || len(v.Native) != 2 || !v.Native[0].Active || v.Isolated == nil {
			t.Fatalf("invalid account view: %s", out)
		}
		return v
	}
	change := func(v openCodeInventory, op, source, id string, status int) {
		t.Helper()
		req := openCodeRequest{Action: op, Profile: v.Profile, Source: source, Integration: "ai", ID: id, Revision: v.Revision}
		body, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		out := request("POST", action, string(body), true, status)
		if status == 200 {
			var ack struct {
				openCodeRequest
				Success bool `json:"success"`
			}
			req.Revision = ""
			if json.Unmarshal([]byte(out), &ack) != nil || ack.openCodeRequest != req || !ack.Success {
				t.Fatalf("invalid confirmation: %s", out)
			}
		}
	}
	original := inventory()
	if err := os.Rename(p.BasePath, p.BasePath+".previous"); err != nil {
		t.Fatal(err)
	}
	p, err = store.Create("opencode", "work", "api-key")
	if err != nil {
		t.Fatal(err)
	}
	if err := opencode.New().PrepareProfile(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	change(original, "capture", "native", "one", 409)
	before := inventory()
	change(inventory(), "capture", "native", "two", 409)
	change(inventory(), "capture", "native", "one", 200)
	change(before, "switch", "native", "two", 409) // isolated inventory changed
	captured := inventory()
	if len(captured.Isolated) != 1 || captured.Isolated[0].ID != "one" || captured.Native[0].ID != "one" {
		t.Fatal("capture changed the source or lost the selection")
	}
	change(inventory(), "switch", "native", "two", 200)
	change(captured, "activate", "isolated", "one", 409) // native selection changed
	switched := inventory()
	if switched.Native[0].ID != "two" {
		t.Fatal("stale request changed the native selection")
	}
	change(switched, "activate", "isolated", "one", 200)
	change(switched, "activate", "isolated", "one", 409)
	if inventory().Native[0].ID != "one" {
		t.Fatal("isolated selection was not activated")
	}
	if err := os.WriteFile(filepath.Join(root, "fail"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	request("POST", action, list, true, http.StatusConflict)
}
