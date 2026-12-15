package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/bundle"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/opencode"
	"github.com/spf13/cobra"
)

func TestOpenCodeAddIsolatedFirst(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX executable fixture")
	}
	const script = `#!/bin/sh
set -eu
test "$1" = --standalone && test "$2" = auth || exit 1
shift 2
if test "$HOME" = "$ORIGIN"; then
    echo "$*" >> "$ORIGIN/native-calls"
    test "$MODE" != private
    db="$ORIGIN/host"
else
    test -z "${OPENCODE_DB+set}"
    db="$XDG_DATA_HOME/opencode/opencode.db"
fi
case "$*" in
'list --format json')
    if test -s "$db"; then
        echo '[{"id":"ai","connections":[{"type":"credential","id":"new","method":"key"}]}]'
    elif test "$HOME" = "$ORIGIN" && test -e "$ORIGIN/changed"; then
        echo '[{"id":"ai","connections":[{"type":"credential","id":"other","method":"key"}]}]'
    else
        echo '[]'
    fi;;
'login ai')
    test "$HOME" != "$ORIGIN"
    mkdir -p "$XDG_DATA_HOME/opencode"
    echo '[{"integrationID":"ai","id":"new","active":true,"label":"PRIVATE","value":{"type":"key","key":"PRIVATE-KEY"}}]' > "$db"
    if test "$MODE" = changed; then : > "$ORIGIN/changed"; fi
    if test "$MODE" = cancelled; then exit 2; fi;;
'export ai')
    if test -s "$db"; then cat "$db"
    elif test -e "$ORIGIN/changed"; then
        echo '[{"integrationID":"ai","id":"other","active":true,"label":"other","value":{"type":"key","key":"OTHER"}}]'
    else echo '[]'; fi;;
import)
    test "$HOME" = "$ORIGIN"
    cat > "$db";;
*) exit 1;;
esac`
	for _, mode := range []string{"private", "activate", "cancelled", "changed"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			prevStore, prevVault := profileStore, vault
			t.Cleanup(func() { profileStore, vault = prevStore, prevVault })
			profileStore = profile.NewStore(filepath.Join(root, "profiles"))
			vault = authfile.NewVault(filepath.Join(root, "vault"))
			t.Setenv("CAAM_OPENCODE_LEGACY", "")
			t.Setenv("MODE", mode)
			t.Setenv("HOME", root)
			t.Setenv("ORIGIN", root)
			t.Setenv("OPENCODE_DB", filepath.Join(root, "host"))
			t.Setenv("PATH", root+string(os.PathListSeparator)+os.Getenv("PATH"))
			if err := os.WriteFile(filepath.Join(root, "opencode"), []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			cmd, out := addEnrollmentCommand(t, t.Context(), mode == "private" || mode == "cancelled", time.Minute)
			cmd.Flags().String("integration", "", "")
			for key, value := range map[string]string{"integration": "ai", "description": "new account", "tag": "work"} {
				if err := cmd.Flags().Set(key, value); err != nil {
					t.Fatal(err)
				}
			}
			err := runAdd(cmd, []string{"opencode", "new"})
			if (err != nil) != (mode == "cancelled" || mode == "changed") || strings.Contains(out.String(), "PRIVATE") {
				t.Fatalf("unexpected enrollment result: %q %v", out, err)
			}
			if mode == "changed" && !strings.Contains(err.Error(), "profile saved") {
				t.Fatalf("lost partial result: %v", err)
			}
			calls, _ := os.ReadFile(filepath.Join(root, "native-calls"))
			if (mode == "private" || mode == "cancelled") && len(calls) != 0 {
				t.Fatalf("opened the host during private enrollment: %s", calls)
			}
			if bytes.Contains(calls, []byte("import")) != (mode == "activate") {
				t.Fatalf("unexpected host mutation: %s", calls)
			}
			if mode == "cancelled" {
				if profileStore.Exists("opencode", "new") {
					t.Fatal("published a cancelled sign-in")
				}
				return
			}
			p, err := profileStore.Load("opencode", "new")
			if err != nil || p.AuthMode != "api-key" || p.Description != "new account" || !p.HasTag("work") || p.IsLocked() {
				t.Fatalf("new isolated account unavailable: %v", err)
			}
			if err := runAdd(cmd, []string{"opencode", "new"}); err == nil || strings.Contains(err.Error(), "--force") {
				t.Fatal("force was offered for an existing profile")
			}
		})
	}
}

func TestOpenCodeProfileLoginAndStatus(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX executable fixture")
	}
	const script = `#!/bin/sh
set -eu
test "$1" = --standalone && test "$2" = auth || exit 2
shift 2
test "$HOME" = "$EXPECTED" && test "$PWD" = "$EXPECTED"
test -z "${OPENCODE_DB+set}"
test -z "${OPENCODE_AUTH_CONTENT+set}"
test -f "$HOME/../.lock"
echo "$*" >> "$HOME/calls"
db="$XDG_DATA_HOME/opencode/opencode.db"
case "$*" in
  'list --format json')
    echo PRIVATE >&2
    first='{"type":"credential","id":"previous","method":"key","label":"PRIVATE"}'
    second=''
    if test -s "$db"; then second=',{"type":"credential","id":"added","method":"oauth","label":"PRIVATE"}'; fi
    printf '[{"id":"ai","connections":[%s%s]}]' "$first" "$second";;
  'login'|'login ai'|'login other')
    if test "$MODE" = cancel; then exit 0; fi
    if test "$MODE" = replaced; then mv "$HOME/../.lock" "$HOME/../.old-lock"; exit 0; fi
    mkdir -p "$XDG_DATA_HOME/opencode"
    echo persisted > "$db"
    echo '{}' > "$XDG_DATA_HOME/opencode/auth.json";;
  *) exit 2;;
esac`
	for _, mode := range []string{"targeted", "picker", "cancel", "replaced", "other", "unsafe"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			if resolved, err := filepath.EvalSymlinks(root); err == nil {
				root = resolved
			}
			oldStore, oldRegistry := profileStore, registry
			t.Cleanup(func() { profileStore, registry = oldStore, oldRegistry })
			profileStore = profile.NewStore(filepath.Join(root, "profiles"))
			registry = provider.NewRegistry()
			registry.Register(opencode.New())
			p, err := profileStore.Create("opencode", "work", "oauth")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "opencode"), []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", root+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Setenv("CAAM_OPENCODE_LEGACY", "")
			t.Setenv("OPENCODE_DB", filepath.Join(root, "native"))
			t.Setenv("OPENCODE_AUTH_CONTENT", "PRIVATE")
			t.Setenv("EXPECTED", p.HomePath())
			t.Setenv("MODE", mode)
			var output bytes.Buffer
			cmd := &cobra.Command{Use: loginCmd.Use, RunE: loginCmd.RunE, Args: loginCmd.Args, SilenceErrors: true, SilenceUsage: true}
			cmd.Flags().String("integration", "", "")
			cmd.SetOut(&output)
			cmd.SetErr(&output)
			args := []string{"opencode", "work"}
			id := "ai"
			switch mode {
			case "picker":
				id = ""
			case "other":
				id = "other"
			case "unsafe":
				id = "--help"
			}
			if id != "" {
				args = append(args, "--integration", id)
			}
			cmd.SetArgs(args)
			err = cmd.ExecuteContext(t.Context())
			if p.IsLocked() || strings.Contains(output.String(), "PRIVATE") {
				t.Fatalf("lost lease or exposed diagnostics: %v", err)
			}
			calls, _ := os.ReadFile(filepath.Join(p.HomePath(), "calls"))
			if mode != "targeted" && mode != "picker" {
				if err == nil || output.Len() != 0 || mode == "unsafe" && len(calls) != 0 {
					t.Fatalf("false login confirmation: %v %q %q", err, output.String(), calls)
				}
				return
			}
			want := "list --format json\n" + strings.TrimSpace("login "+id) + "\nlist --format json\n"
			if err != nil || string(calls) != want || !strings.Contains(output.String(), "opencode switch ai added") {
				t.Fatalf("login: %v %q %q", err, output.String(), calls)
			}
			output.Reset()
			if err := profileStatusCmd.RunE(cmd, []string{"opencode", "work"}); err != nil ||
				!strings.Contains(output.String(), "previous") || !strings.Contains(output.String(), "added") ||
				strings.Contains(output.String(), "PRIVATE") || strings.Contains(output.String(), "Logged in: false") {
				t.Fatalf("profile status did not use the native account list: %v %q", err, output.String())
			}
			if err := p.Lock(); err != nil {
				t.Fatal(err)
			}
			defer p.Unlock()
			if err := profileStatusCmd.RunE(cmd, []string{"opencode", "work"}); err == nil {
				t.Fatal("opened a busy account")
			}
		})
	}
}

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

func TestOpenCodePortableAccountCommands(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX native account fixture")
	}
	root := t.TempDir()
	oldStore := profileStore
	t.Cleanup(func() { profileStore = oldStore })
	profileStore = profile.NewStore(filepath.Join(root, "profiles"))
	source, err := profileStore.Create("opencode", "source", "api-key")
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(source.HomePath(), ".local", "share", "opencode")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "opencode.db"), []byte("SOURCE-DATABASE"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SOURCE_HOME", source.HomePath())
	callsPath := filepath.Join(root, "native-calls")
	t.Setenv("BACKUP_CALLS", callsPath)
	t.Setenv("PATH", root+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("OPENCODE_DB", "HOST-DB-MUST-STAY-CLOSED")
	const script = `#!/bin/sh
set -eu
test "$1" = --standalone && test "$2" = auth
test -z "${OPENCODE_DB+set}"
test -z "${CAAM_TEST_OPENCODE_BACKUP_PASSWORD+set}"
shift 2
printf '%s\n' "$*" >> "$BACKUP_CALLS"
db="$XDG_DATA_HOME/opencode/opencode.db"
case "$*" in
  'list --format json')
    if test -f "$db"; then
      echo '[{"id":"ai","connections":[{"type":"credential","id":"key1","method":"key"}]}]'
    else echo '[]'; fi;;
  'export ai')
    test -f "$db"
    echo '[{"id":"key1","integrationID":"ai","label":"PRIVATE-LABEL","active":true,"value":{"type":"key","key":"PRIVATE-KEY"}}]';;
  import)
    test "$HOME" != "$SOURCE_HOME"
    test ! -f "$db"
    mkdir -p "${db%/*}"
    cat > "$db";;
  *) exit 2;;
esac
`
	if err := os.WriteFile(filepath.Join(root, "opencode"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (string, error) {
		t.Helper()
		cmd := newOpenCodeCommand()
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		var output bytes.Buffer
		cmd.SetOut(&output)
		cmd.SetErr(&output)
		cmd.SetIn(strings.NewReader(""))
		cmd.SetArgs(args)
		err := cmd.ExecuteContext(t.Context())
		if strings.Contains(output.String(), "PRIVATE") || err != nil && strings.Contains(err.Error(), "PRIVATE") {
			t.Fatal("command exposed account labels or credentials")
		}
		return output.String(), err
	}
	backup := filepath.Join(root, "accounts.json")
	if _, err := run("export", "source"); err == nil {
		t.Fatal("export did not require an explicit file")
	}
	if output, err := run("export", "source", "--output", backup); err != nil || !strings.Contains(output, "Exported 1 OpenCode account(s)") || !strings.Contains(output, "reusable credentials") {
		t.Fatalf("export report: %q %v", output, err)
	}
	before, err := os.ReadFile(backup)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := run("export", "source", "--output", backup); err == nil {
		t.Fatal("export replaced an existing backup")
	}
	if after, err := os.ReadFile(backup); err != nil || !bytes.Equal(before, after) {
		t.Fatal("existing backup changed")
	}
	if output, err := run("import", backup, "target"); err != nil || !strings.Contains(output, "Restored 1 OpenCode account(s)") || !strings.Contains(output, "opencode/target") {
		t.Fatalf("import report: %q %v", output, err)
	}
	target, err := profileStore.Load("opencode", "target")
	if err != nil || target.AuthMode != "api-key" || target.IsLocked() {
		t.Fatalf("restored profile unavailable: %v", err)
	}
	if err := os.WriteFile(filepath.Join(target.HomePath(), "sentinel"), []byte("PRESERVE-ME"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := run("import", backup, "target"); err == nil {
		t.Fatal("import replaced an existing profile without force")
	}
	output, err := run("import", backup, "target", "--force")
	if err != nil || !strings.Contains(output, "Previous profile retained at:") {
		t.Fatalf("forced import recovery report: %q %v", output, err)
	}
	_, recovery, found := strings.Cut(output, "Previous profile retained at: ")
	if !found {
		t.Fatal("missing retained path")
	}
	data, err := os.ReadFile(filepath.Join(strings.TrimSpace(recovery), "home", "sentinel"))
	if err != nil || string(data) != "PRESERVE-ME" {
		t.Fatal("forced import did not retain the old profile")
	}

	const passwordEnv = "CAAM_TEST_OPENCODE_BACKUP_PASSWORD"
	t.Setenv(passwordEnv, "PRIVATE-PASSPHRASE")
	encryptedPath := filepath.Join(root, "encrypted-accounts.json")
	if _, err := run("export", "source", "--output", encryptedPath, "--password-env", passwordEnv); err == nil {
		t.Fatal("accepted a password while exporting without encryption")
	}
	if _, err := os.Stat(encryptedPath); !os.IsNotExist(err) {
		t.Fatal("invalid encryption flags published an output")
	}
	output, err = run("export", "source", "--output", encryptedPath, "--encrypt", "--password-env", passwordEnv)
	if err != nil || !strings.Contains(output, "passphrase encryption") {
		t.Fatalf("encrypted export report: %q %v", output, err)
	}
	sealed, err := os.ReadFile(encryptedPath)
	if err != nil || bytes.Contains(sealed, []byte("PRIVATE-KEY")) || bytes.Contains(sealed, []byte("PRIVATE-LABEL")) || bytes.Contains(sealed, []byte("PRIVATE-PASSPHRASE")) {
		t.Fatal("encrypted backup contains plaintext credential material")
	}
	if info, err := os.Stat(encryptedPath); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("encrypted backup did not remain private")
	}
	if _, err := os.Stat(encryptedPath + ".meta"); !os.IsNotExist(err) {
		t.Fatal("encrypted backup unexpectedly needs a separate metadata file")
	}
	beforeCalls, err := os.ReadFile(callsPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := run("import", encryptedPath, "missing-password"); err == nil {
		t.Fatal("encrypted import without a passphrase succeeded")
	}
	t.Setenv(passwordEnv, "PRIVATE-WRONG-PASSPHRASE")
	if _, err := run("import", encryptedPath, "wrong-password", "--password-env", passwordEnv); err == nil {
		t.Fatal("wrong password was accepted")
	}
	t.Setenv(passwordEnv, "PRIVATE-PASSPHRASE")
	var envelope openCodeEncryptedBackup
	if err := json.Unmarshal(sealed, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.Payload[0] ^= 1
	corrupt, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	corruptPath := filepath.Join(root, "damaged.json")
	if err := os.WriteFile(corruptPath, corrupt, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := run("import", corruptPath, "damaged", "--password-env", passwordEnv); err == nil {
		t.Fatal("modified encrypted account data was accepted")
	}
	if _, err := run("import", backup, "unexpected-plaintext", "--password-env", passwordEnv); err == nil {
		t.Fatal("password option silently accepted a plaintext backup")
	}
	if afterCalls, err := os.ReadFile(callsPath); err != nil || !bytes.Equal(beforeCalls, afterCalls) {
		t.Fatal("failed decryption or encryption selection invoked native OpenCode")
	}
	for _, name := range []string{"missing-password", "wrong-password", "damaged", "unexpected-plaintext"} {
		if profileStore.Exists("opencode", name) {
			t.Fatalf("failed encrypted import published %s", name)
		}
	}
	output, err = run("import", encryptedPath, "encrypted-target", "--password-env", passwordEnv)
	if err != nil || !strings.Contains(output, "Restored 1 OpenCode account(s)") {
		t.Fatalf("encrypted restore report: %q %v", output, err)
	}
	if !profileStore.Exists("opencode", "encrypted-target") {
		t.Fatal("verified encrypted backup did not publish the restored profile")
	}
}

func TestOpenCodeEncryptedBackupRejectsMalformedEnvelopeBeforePassword(t *testing.T) {
	cases := []struct {
		name   string
		change func(*openCodeEncryptedBackup)
	}{
		{"future envelope version", func(s *openCodeEncryptedBackup) { s.Version++ }},
		{"private algorithm diagnostic", func(s *openCodeEncryptedBackup) { s.Encryption.Algorithm = "PRIVATE-ALGORITHM" }},
		{"absent encryption metadata", func(s *openCodeEncryptedBackup) { s.Encryption = nil }},
		{"short nonce", func(s *openCodeEncryptedBackup) { s.Encryption.Nonce = "YQ==" }},
		{"unbounded memory", func(s *openCodeEncryptedBackup) { s.Encryption.Argon2Params.Memory = ^uint32(0) }},
		{"truncated ciphertext", func(s *openCodeEncryptedBackup) { s.Payload = s.Payload[:15] }},
		{"oversized ciphertext", func(s *openCodeEncryptedBackup) { s.Payload = make([]byte, (2<<20)+17) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			saved := openCodeEncryptedBackup{Format: openCodeEncryptedBackupFormat, Version: 1,
				Encryption: bundle.NewEncryptionMetadata(make([]byte, bundle.SaltSize), make([]byte, bundle.NonceSize)), Payload: make([]byte, 16)}
			tc.change(&saved)
			data, err := json.Marshal(saved)
			if err != nil {
				t.Fatal(err)
			}
			cmd := &cobra.Command{}
			cmd.SetContext(t.Context())
			cmd.SetIn(strings.NewReader(""))
			cmd.Flags().String("password-env", "", "")
			plain, err := decryptOpenCodeBackup(cmd, data)
			if err == nil || len(plain) != 0 || strings.Contains(err.Error(), "passphrase is required") || strings.Contains(err.Error(), "PRIVATE") {
				t.Fatalf("malformed encryption reached password handling: %v", err)
			}
		})
	}
	for _, data := range []string{
		`{"format":"caam-opencode-encrypted-accounts","format":"caam-opencode-accounts"}`,
		`{"format":"caam-opencode-encrypted-accounts","FORMAT":"caam-opencode-accounts"}`,
		`{"encryption":{"argon2_params":{"memory":65536,"memory":4294967295}}}`,
		`{"format":"caam-opencode-encrypted-accounts"} {}`,
	} {
		if uniqueOpenCodeBackupJSON([]byte(data)) {
			t.Fatal("accepted ambiguous encrypted backup JSON")
		}
	}
}
