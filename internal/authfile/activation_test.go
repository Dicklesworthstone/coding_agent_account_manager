package authfile

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/keychain"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/testutil"
)

func agyStatusCredential(t *testing.T, email, access string) string {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"auth_method": "oauth", "id_token_email": email,
		"token": map[string]any{"access_token": access, "refresh_token": access + "-refresh", "expiry": "2030-01-01T00:00:00Z"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func writeAgyStatusToken(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestAgyStatusRecognizesNativeRenewalWithoutWriting(t *testing.T) {
	fs, native, accounts, cache := agyFixtureHome(t)
	vaultDir := t.TempDir()
	v := NewVault(vaultDir)
	saved := agyStatusCredential(t, "work@example.com", "SYNTHETIC-SAVED")
	renewed := agyStatusCredential(t, "WORK@example.com", "SYNTHETIC-RENEWED")
	writeSwitchProfile(t, v, "agy", "work", map[string]string{agyTokenFile: saved})
	writeSwitchProfile(t, v, "agy", "other", map[string]string{agyTokenFile: agyStatusCredential(t, "other@example.com", "SYNTHETIC-OTHER")})
	writeAgyStatusToken(t, native, renewed)
	writeAgyStatusToken(t, accounts, `{"active":"other@example.com"}`)
	writeAgyStatusToken(t, cache, `{"access_token":"SYNTHETIC-UNRELATED-CACHE"}`)
	before, err := os.Stat(native)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := v.ActiveProfile(fs); err != nil || got != "work" {
		t.Fatalf("active profile = %q, %v; want work", got, err)
	}
	status, err := v.ObserveAgyAuth(fs)
	if err != nil || status.ActiveProfile != "work" || status.MatchBasis != "identity" || status.Identity == nil || status.Identity.Email != "WORK@example.com" {
		t.Fatalf("native renewal attribution failed: profile=%q basis=%q err=%v", status.ActiveProfile, status.MatchBasis, err)
	}
	encoded, err := json.Marshal(status)
	if err != nil || bytes.Contains(encoded, []byte("SYNTHETIC-")) {
		t.Fatal("status JSON contained credential material or failed to encode")
	}
	after, err := os.Stat(native)
	if err != nil || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		t.Fatal("status rewrote native credentials")
	}
	for path, expected := range map[string]string{native: renewed, v.BackupPath("agy", "work", agyTokenFile): saved, accounts: `{"active":"other@example.com"}`, cache: `{"access_token":"SYNTHETIC-UNRELATED-CACHE"}`} {
		data, err := os.ReadFile(path)
		if err != nil || string(data) != expected {
			t.Fatalf("status changed %s", filepath.Base(path))
		}
	}
	entries, err := os.ReadDir(vaultDir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "agy" {
		t.Fatal("status initialized a lock or activation record")
	}
	if created, err := v.BackupOriginal(fs); err != nil || !created {
		t.Fatalf("identity-only observation suppressed preservation of unsaved live grant: created=%v, %v", created, err)
	}
	if data, err := os.ReadFile(v.BackupPath("agy", originalProfileName, agyTokenFile)); err != nil || string(data) != renewed {
		t.Fatal("original backup did not preserve the renewed native credential")
	}
}

func TestAgyStatusPrefersExactCredentialAndReportsAmbiguousLabels(t *testing.T) {
	fs, native, _, _ := agyFixtureHome(t)
	v := NewVault(t.TempDir())
	first := agyStatusCredential(t, "same@example.com", "SYNTHETIC-FIRST")
	second := agyStatusCredential(t, "same@example.com", "SYNTHETIC-SECOND")
	writeSwitchProfile(t, v, "agy", "first", map[string]string{agyTokenFile: first})
	writeSwitchProfile(t, v, "agy", "second", map[string]string{agyTokenFile: second})
	writeAgyStatusToken(t, native, second)
	status, err := v.ObserveAgyAuth(fs)
	if err != nil || status.ActiveProfile != "second" || status.MatchBasis != "credential" {
		t.Fatalf("exact credential did not win over matching identity: %v", err)
	}
	writeAgyStatusToken(t, native, agyStatusCredential(t, "same@example.com", "SYNTHETIC-RENEWED"))
	status, err = v.ObserveAgyAuth(fs)
	if err != nil || status.ActiveProfile != "" || status.MatchBasis != "identity" || !reflect.DeepEqual(status.MatchingProfiles, []string{"first", "second"}) {
		t.Fatalf("renewed credential selected an ambiguous label: profile=%q matches=%v err=%v", status.ActiveProfile, status.MatchingProfiles, err)
	}
	writeSwitchProfile(t, v, "agy", "exact-alias", map[string]string{agyTokenFile: second})
	writeAgyStatusToken(t, native, second)
	status, err = v.ObserveAgyAuth(fs)
	if err != nil || status.ActiveProfile != "" || status.MatchBasis != "credential" || !reflect.DeepEqual(status.MatchingProfiles, []string{"exact-alias", "second"}) {
		t.Fatalf("duplicate exact credentials selected an arbitrary label: profile=%q matches=%v err=%v", status.ActiveProfile, status.MatchingProfiles, err)
	}
}

func TestAgyStatusRejectsConflictingOrMalformedNativeIdentity(t *testing.T) {
	jwt := func(email, subject string) string {
		body, err := json.Marshal(map[string]string{"email": email, "sub": subject})
		if err != nil {
			t.Fatal(err)
		}
		return "e30." + base64.RawURLEncoding.EncodeToString(body) + ".SYNTHETIC"
	}
	fs, native, _, _ := agyFixtureHome(t)
	v := NewVault(t.TempDir())
	writeSwitchProfile(t, v, "agy", "work", map[string]string{agyTokenFile: agyStatusCredential(t, "work@example.com", "SYNTHETIC-WORK")})
	for name, data := range map[string]string{
		"malformed JSON":           `{"token":`,
		"token type":               `{"token":true,"id_token_email":"work@example.com"}`,
		"missing access":           `{"token":{"refresh_token":"SYNTHETIC"},"id_token_email":"work@example.com"}`,
		"access aliases":           `{"token":{"access_token":"one","accessToken":"two"},"id_token_email":"work@example.com"}`,
		"refresh aliases":          `{"token":{"access_token":"one","refresh_token":"one","refreshToken":"two"},"id_token_email":"work@example.com"}`,
		"nested access conflict":   `{"token":{"access_token":"one"},"access_token":"two","id_token_email":"work@example.com"}`,
		"identity type":            `{"token":"SYNTHETIC","id_token_email":1}`,
		"malformed identity token": `{"token":{"access_token":"SYNTHETIC","id_token":"not-a-jwt"},"id_token_email":"work@example.com"}`,
		"JWT identity conflict":    agyStatusCredential(t, "work@example.com", jwt("other@example.com", "other-subject")),
	} {
		t.Run(name, func(t *testing.T) {
			writeAgyStatusToken(t, native, data)
			status, err := v.ObserveAgyAuth(fs)
			if err == nil || status.ActiveProfile != "" || status.Identity != nil {
				t.Fatalf("invalid native credential attributed to a profile: profile=%q err=%v", status.ActiveProfile, err)
			}
		})
	}
	writeAgyStatusToken(t, native, agyStatusCredential(t, "work@example.com", "SYNTHETIC.opaque.with-dots"))
	if status, err := v.ObserveAgyAuth(fs); err != nil || status.ActiveProfile != "work" || status.MatchBasis != "identity" {
		t.Fatalf("dotted opaque access token was rejected: profile=%q err=%v", status.ActiveProfile, err)
	}
	writeSwitchProfile(t, v, "agy", "subject", map[string]string{agyTokenFile: agyStatusCredential(t, "subject@example.com", jwt("subject@example.com", "first-subject"))})
	writeAgyStatusToken(t, native, agyStatusCredential(t, "subject@example.com", jwt("subject@example.com", "second-subject")))
	status, err := v.ObserveAgyAuth(fs)
	if err != nil || status.ActiveProfile != "" {
		t.Fatalf("different stable subjects collapsed by email: profile=%q err=%v", status.ActiveProfile, err)
	}
}

func TestAgyActivationTracksSelectionSeparatelyFromRefreshAndDrift(t *testing.T) {
	fs, native, _, _ := agyFixtureHome(t)
	v := NewVault(t.TempDir())
	healthy := agyStatusCredential(t, "healthy@example.com", "SYNTHETIC-HEALTHY")
	spent := agyStatusCredential(t, "spent@example.com", "SYNTHETIC-SPENT")
	writeSwitchProfile(t, v, "agy", "healthy", map[string]string{agyTokenFile: healthy})
	writeSwitchProfile(t, v, "agy", "spent", map[string]string{agyTokenFile: spent})
	if _, err := v.Switch(fs, "healthy", SwitchOptions{BackupMode: "never"}); err != nil {
		t.Fatal(err)
	}
	recordPath, err := v.agyActivationPath(fs)
	if err != nil {
		t.Fatal(err)
	}
	record, err := os.ReadFile(recordPath)
	if err != nil || bytes.Contains(record, []byte("SYNTHETIC")) || bytes.Contains(record, []byte("@example.com")) {
		t.Fatalf("activation record missing or retained credential/display identity: %v", err)
	}
	if info, err := os.Stat(recordPath); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("activation record permissions must be 0600")
	}
	if _, err := v.Switch(fs, "missing", SwitchOptions{BackupMode: "never"}); err == nil {
		t.Fatal("expected missing target error")
	}
	if after, err := os.ReadFile(recordPath); err != nil || !bytes.Equal(after, record) {
		t.Fatal("failed activation replaced last successful selection")
	}
	for _, tc := range []struct{ name, data, profile, state, basis string }{
		{"installed", healthy, "healthy", "matched", "credential"},
		{"native renewal", agyStatusCredential(t, "healthy@example.com", "SYNTHETIC-REFRESHED"), "healthy", "matched", "identity"},
		{"different account", spent, "spent", "drifted", "credential"},
		{"unknown owner", `{"token":"SYNTHETIC-OPAQUE-REPLACEMENT"}`, "", "unknown", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeAgyStatusToken(t, native, tc.data)
			status, err := v.ObserveAgyAuth(fs)
			if err != nil || status.ActiveProfile != tc.profile || status.MatchBasis != tc.basis || status.Activation == nil || status.Activation.Profile != "healthy" || status.Activation.State != tc.state {
				t.Fatalf("wrong selection/native relationship: profile=%q activation=%+v err=%v", status.ActiveProfile, status.Activation, err)
			}
			if time.Since(status.Activation.ActivatedAt) > time.Minute {
				t.Fatal("activation timestamp was not recorded")
			}
		})
	}
	if err := os.Rename(native, native+".retained"); err != nil {
		t.Fatal(err)
	}
	status, err := v.ObserveAgyAuth(fs)
	if err != nil || status.LoggedIn || status.Activation == nil || status.Activation.State != "missing" {
		t.Fatalf("missing native credential was not reported: %v", err)
	}
	t.Setenv("GEMINI_HOME", t.TempDir())
	status, err = v.ObserveAgyAuth(AntigravityAuthFiles())
	if err != nil || status.Activation != nil {
		t.Fatalf("activation leaked across native homes: %v", err)
	}
}

func TestAgyStatusUsesKeychainAuthorityWithoutMirroring(t *testing.T) {
	items := testutil.FakeKeychain(t)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("GEMINI_HOME", "")
	fs := AntigravityAuthFiles()
	native := fs.Files[0].Path
	v := NewVault(t.TempDir())
	writeSwitchProfile(t, v, "agy", "native", map[string]string{agyTokenFile: agyStatusCredential(t, "native@example.com", "SYNTHETIC-SAVED")})
	renewed := agyStatusCredential(t, "native@example.com", "SYNTHETIC-KEYCHAIN-RENEWED")
	encoded := "go-keyring-base64:" + base64.StdEncoding.EncodeToString([]byte(renewed))
	testutil.FakeKeychainStore(t, items, keychain.AgyService, keychain.AgyAccount, encoded)
	status, err := v.ObserveAgyAuth(fs)
	if err != nil || status.ActiveProfile != "native" || status.MatchBasis != "identity" {
		t.Fatalf("keychain-only credential was not attributed: profile=%q err=%v", status.ActiveProfile, err)
	}
	if _, err := os.Stat(native); !os.IsNotExist(err) {
		t.Fatal("status created a native keychain mirror")
	}
	stale := agyStatusCredential(t, "stale@example.com", "SYNTHETIC-STALE")
	writeAgyStatusToken(t, native, stale)
	if got, err := v.ActiveProfile(fs); err != nil || got != "native" {
		t.Fatalf("stale file overrode keychain: profile=%q err=%v", got, err)
	}
	if data, err := os.ReadFile(native); err != nil || string(data) != stale {
		t.Fatal("status rewrote the stale mirror")
	}
	if got, ok := testutil.FakeKeychainRead(t, items, keychain.AgyService); !ok || strings.TrimSpace(got) != encoded {
		t.Fatal("status changed the selected keychain item")
	}
}
