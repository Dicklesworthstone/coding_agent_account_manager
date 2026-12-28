package keychain_test

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/keychain"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/testutil"
)

const sampleAgyBlob = `{"auth_method":"oauth","token":"SYNTHETIC-AGY-TOKEN"}`

func TestDecodeGoKeyringSecret(t *testing.T) {
	b64 := "go-keyring-base64:" + base64.StdEncoding.EncodeToString([]byte(sampleAgyBlob))
	hexB64 := hex.EncodeToString([]byte(b64))
	hexJSON := hex.EncodeToString([]byte(sampleAgyBlob))

	for _, tc := range []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{name: "go-keyring base64 JSON", raw: b64, want: sampleAgyBlob},
		{name: "hex-wrapped go-keyring base64 JSON", raw: hexB64, want: sampleAgyBlob},
		{name: "hex-wrapped raw JSON", raw: hexJSON, want: sampleAgyBlob},
		{name: "plain JSON", raw: sampleAgyBlob, want: sampleAgyBlob},
		{name: "opaque string", raw: "synthetic-opaque-token", want: "synthetic-opaque-token"},
		{name: "empty", raw: "", wantErr: true},
		{name: "invalid base64", raw: "go-keyring-base64:!!!not-base64!!!", wantErr: true},
		{name: "empty decoded base64", raw: "go-keyring-base64:", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := keychain.DecodeGoKeyringSecret([]byte(tc.raw))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("DecodeGoKeyringSecret(%q) = %q, want error", tc.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("DecodeGoKeyringSecret(%q): %v", tc.raw, err)
			}
			if string(got) != tc.want {
				t.Fatalf("DecodeGoKeyringSecret() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAgyKeychainRoundTrip(t *testing.T) {
	items := testutil.FakeKeychain(t)

	if _, err := keychain.ReadAgy(); !errors.Is(err, keychain.ErrNotFound) {
		t.Fatalf("ReadAgy() on empty keychain = %v, want ErrNotFound", err)
	}
	if err := keychain.WriteAgy([]byte(sampleAgyBlob)); err != nil {
		t.Fatalf("WriteAgy(): %v", err)
	}
	stored, ok := testutil.FakeKeychainRead(t, items, keychain.AgyService)
	if !ok || !strings.HasPrefix(stored, "go-keyring-base64:") {
		t.Fatalf("stored keychain item = %q (present=%v), want go-keyring-base64: prefix", stored, ok)
	}
	got, err := keychain.ReadAgy()
	if err != nil {
		t.Fatalf("ReadAgy(): %v", err)
	}
	if string(got) != sampleAgyBlob {
		t.Fatalf("ReadAgy() = %q, want %q", got, sampleAgyBlob)
	}

	tokenPath := filepath.Join(t.TempDir(), ".gemini", "antigravity-cli", "antigravity-oauth-token")
	wrote, err := keychain.EnsureAgyMirror(tokenPath)
	if err != nil || !wrote {
		t.Fatalf("EnsureAgyMirror() = (%v, %v), want (true, nil)", wrote, err)
	}
	data, err := os.ReadFile(tokenPath)
	if err != nil || string(data) != sampleAgyBlob {
		t.Fatalf("mirror = %q (err=%v), want %q", data, err, sampleAgyBlob)
	}

	updated := `{"auth_method":"oauth","token":"SYNTHETIC-AGY-TOKEN-2"}`
	if err := os.WriteFile(tokenPath, []byte(updated), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := keychain.PushAgyMirror(tokenPath); err != nil {
		t.Fatalf("PushAgyMirror(): %v", err)
	}
	got, err = keychain.ReadAgy()
	if err != nil || string(got) != updated {
		t.Fatalf("ReadAgy() after PushAgyMirror = (%q, %v), want %q", got, err, updated)
	}

	if err := keychain.DeleteAgy(); err != nil {
		t.Fatalf("DeleteAgy(): %v", err)
	}
	if _, err := keychain.ReadAgy(); !errors.Is(err, keychain.ErrNotFound) {
		t.Fatalf("ReadAgy() after DeleteAgy = %v, want ErrNotFound", err)
	}
}

// agy keeps a unified login in gemini/antigravity-unified and reads that item
// while ~/.gemini/antigravity-unified-session exists. caam must read the item
// agy reads, store each login where agy will look for it, and leave no login
// behind on logout. The item and flag names are agy's, so they are spelled
// out here rather than taken from caam.
func TestAgyKeychainFollowsTheUnifiedSessionFlag(t *testing.T) {
	const unifiedAccount = "antigravity-unified"
	items := testutil.FakeKeychain(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	flag := filepath.Join(home, ".gemini", "antigravity-unified-session")
	encode := func(blob string) string { return string(keychain.EncodeGoKeyringSecret([]byte(blob))) }
	item := func(account string) string {
		t.Helper()
		raw, err := keychain.Get(keychain.AgyService, account)
		if errors.Is(err, keychain.ErrNotFound) {
			return ""
		}
		if err != nil {
			t.Fatalf("Get(%q): %v", account, err)
		}
		blob, err := keychain.DecodeGoKeyringSecret(raw)
		if err != nil {
			t.Fatalf("decode %q: %v", account, err)
		}
		return string(blob)
	}
	flagged := func() bool {
		_, err := os.Stat(flag)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return err == nil
	}
	read := func() string {
		t.Helper()
		blob, err := keychain.ReadAgy()
		if err != nil {
			t.Fatalf("ReadAgy(): %v", err)
		}
		return string(blob)
	}
	oldLegacy := `{"auth_method":"consumer","token":"SYNTHETIC-OLD-LEGACY"}`
	oldUnified := `{"auth_method":"consumer","token":{"access_token":"SYNTHETIC-OLD-UNIFIED"},"unified":true}`
	legacy := `{"auth_method":"consumer","token":"SYNTHETIC-LEGACY"}`
	unified := `{"auth_method":"consumer","token":{"access_token":"SYNTHETIC-UNIFIED"},"unified":true}`

	// agy's own unified login is the live one, not the stale original item.
	testutil.FakeKeychainStore(t, items, keychain.AgyService, keychain.AgyAccount, encode(oldLegacy))
	testutil.FakeKeychainStore(t, items, keychain.AgyService, unifiedAccount, encode(oldUnified))
	if err := os.MkdirAll(filepath.Dir(flag), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(flag, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := read(); got != oldUnified {
		t.Fatalf("with the flag, ReadAgy() = %q, want the unified login", got)
	}
	if err := os.Remove(flag); err != nil {
		t.Fatal(err)
	}
	if got := read(); got != oldLegacy {
		t.Fatalf("without the flag, ReadAgy() = %q, want the original item", got)
	}

	// Activating a unified profile fills the unified item and selects it.
	if err := keychain.WriteAgy([]byte(unified)); err != nil {
		t.Fatal(err)
	}
	if !flagged() || item(unifiedAccount) != unified || item(keychain.AgyAccount) != oldLegacy || read() != unified {
		t.Fatalf("unified activation: flag=%v unified=%q original=%q", flagged(), item(unifiedAccount), item(keychain.AgyAccount))
	}

	// Activating an ordinary profile fills the original item and selects it.
	if err := keychain.WriteAgy([]byte(legacy)); err != nil {
		t.Fatal(err)
	}
	if flagged() || item(keychain.AgyAccount) != legacy || item(unifiedAccount) != unified || read() != legacy {
		t.Fatalf("ordinary activation: flag=%v unified=%q original=%q", flagged(), item(unifiedAccount), item(keychain.AgyAccount))
	}

	// Only a boolean true marks a unified login.
	notMarked := `{"auth_method":"consumer","token":"SYNTHETIC-STRING-MARKER","unified":"true"}`
	if err := keychain.WriteAgy([]byte(notMarked)); err != nil {
		t.Fatal(err)
	}
	if flagged() || item(keychain.AgyAccount) != notMarked || item(unifiedAccount) != unified {
		t.Fatalf("string marker: flag=%v unified=%q original=%q", flagged(), item(unifiedAccount), item(keychain.AgyAccount))
	}

	// Logout leaves neither login nor the flag.
	if err := keychain.WriteAgy([]byte(unified)); err != nil {
		t.Fatal(err)
	}
	if err := keychain.DeleteAgy(); err != nil {
		t.Fatal(err)
	}
	if flagged() || item(keychain.AgyAccount) != "" || item(unifiedAccount) != "" {
		t.Fatalf("after DeleteAgy: flag=%v unified=%q original=%q", flagged(), item(unifiedAccount), item(keychain.AgyAccount))
	}

	// A flag that cannot be checked is an error, never a quiet fallback to
	// the original item.
	testutil.FakeKeychainStore(t, items, keychain.AgyService, keychain.AgyAccount, encode(legacy))
	if err := os.RemoveAll(filepath.Dir(flag)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Dir(flag), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if blob, err := keychain.ReadAgy(); err == nil {
		t.Fatalf("ReadAgy() with an unreadable flag = %q, want an error", blob)
	}
}

// The fake keychain must keep agy's flag file away from the real home, and
// keep a scratch home a test chose itself.
func TestFakeKeychainNeverUsesTheRealHome(t *testing.T) {
	account, err := user.Current()
	if err != nil || account.HomeDir == "" {
		t.Skip("no account home to compare with")
	}
	t.Setenv("HOME", account.HomeDir)
	testutil.FakeKeychain(t)
	if home, err := os.UserHomeDir(); err != nil || filepath.Clean(home) == filepath.Clean(account.HomeDir) {
		t.Fatalf("HOME under the fake keychain = %q (%v), want a scratch home", home, err)
	}
	scratch := t.TempDir()
	t.Setenv("HOME", scratch)
	testutil.FakeKeychain(t)
	if home, _ := os.UserHomeDir(); home != scratch {
		t.Fatalf("HOME under the fake keychain = %q, want the test's own %q", home, scratch)
	}
}

func TestAgyKeychainInteractionWithoutDiagnostic(t *testing.T) {
	testutil.FakeKeychain(t)
	bin := filepath.Join(t.TempDir(), "security")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 36\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CAAM_KEYCHAIN_BIN", bin)
	_, err := keychain.ReadAgy()
	if !errors.Is(err, keychain.ErrDenied) {
		t.Fatalf("exit 36 reported %v, want ErrDenied", err)
	}
	for _, hint := range []string{"SSH", "CAAM_KEYCHAIN=0", "AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1"} {
		if !strings.Contains(err.Error(), hint) {
			t.Errorf("missing %q in interaction error", hint)
		}
	}
}

func TestAgyKeychainRejectsInvalidAndLocked(t *testing.T) {
	items := testutil.FakeKeychain(t)

	if err := keychain.WriteAgy([]byte(`{"broken":`)); err == nil {
		t.Fatal("WriteAgy accepted malformed JSON")
	}
	if err := keychain.WriteAgy([]byte("   ")); err == nil {
		t.Fatal("WriteAgy accepted blank payload")
	}

	testutil.FakeKeychainStore(t, items, keychain.AgyService, keychain.AgyAccount, "go-keyring-base64:"+base64.StdEncoding.EncodeToString([]byte(`{"broken":`)))
	if _, err := keychain.ReadAgy(); err == nil {
		t.Fatal("ReadAgy accepted malformed JSON payload")
	}

	t.Setenv("CAAM_FAKE_KEYCHAIN_LOCKED", "1")
	if _, err := keychain.ReadAgy(); !errors.Is(err, keychain.ErrDenied) {
		t.Fatalf("ReadAgy against locked keychain = %v, want ErrDenied", err)
	}
}
