package authfile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestGeminiSelectedAccountDrivesStatusAndDiscovery(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		home := t.TempDir()
		t.Setenv("GEMINI_HOME", home)
		fs, v := GeminiAuthFiles(), NewVault(t.TempDir())
		settings := `{"theme":"same on both accounts"}`
		if explicit {
			settings = `{"security":{"auth":{"selectedType":"gemini-api-key"}}}`
		}
		both := `{"access_token":"unused-access","refresh_token":"unused-refresh"}`
		for _, name := range []string{"alpha", "beta"} {
			writeSwitchProfile(t, v, "gemini", name, map[string]string{
				"settings.json": settings, "oauth_creds.json": both, ".env": "GEMINI_API_KEY=" + name,
			})
		}
		for name, data := range map[string]string{"settings.json": settings, "oauth_creds.json": both, ".env": "EDITOR=vim\nGEMINI_API_KEY=beta\n"} {
			writeFixtureFile(t, filepath.Join(home, name), data)
		}
		for _, owner := range []func(AuthFileSet) (string, error){v.ActiveProfile, v.CurrentProfile} {
			if got, err := owner(fs); err != nil || got != "beta" {
				t.Errorf("explicit=%t: current account = %q, %v; want beta", explicit, got, err)
			}
		}
		if file, _, err := ReadLiveCredential(fs); file != ".env" || err != nil {
			t.Errorf("explicit=%t: live credential = %q, %v; want .env", explicit, file, err)
		}
		res, err := v.CaptureDiscovery(fs)
		if err != nil || res.Profile != "beta" || !res.Unchanged {
			t.Errorf("explicit=%t: discovery = %+v, %v; want existing beta", explicit, res, err)
		}
	}
}

func TestGeminiRoutingAloneCannotIdentifyAnActiveAccount(t *testing.T) {
	for _, env := range []string{"", "GOOGLE_GENAI_USE_VERTEXAI=true", "GOOGLE_APPLICATION_CREDENTIALS=/credentials/elsewhere", "GOOGLE_GENAI_USE_GCA=true\nGEMINI_API_KEY=unused"} {
		home := t.TempDir()
		t.Setenv("GEMINI_HOME", home)
		fs, v := GeminiAuthFiles(), NewVault(t.TempDir())
		files := map[string]string{"settings.json": `{"ui":{"theme":"same"}}`, ".env": env}
		for name, data := range files {
			writeFixtureFile(t, filepath.Join(home, name), data)
		}
		writeSwitchProfile(t, v, "gemini", "work", files)
		for _, owner := range []func(AuthFileSet) (string, error){v.ActiveProfile, v.CurrentProfile} {
			if got, err := owner(fs); err != nil || got != "" {
				t.Errorf("reported an active account from preferences or unselected key: %q, %v", got, err)
			}
		}
		if _, err := v.CaptureDiscovery(fs); !errors.Is(err, ErrNoCredentials) {
			t.Errorf("discovery accepted a method without its credential: %v", err)
		}
	}
}

func TestGeminiActiveAccountIgnoresUnrelatedPreferences(t *testing.T) {
	t.Setenv("GEMINI_HOME", t.TempDir())
	fs, v := GeminiAuthFiles(), NewVault(t.TempDir())
	// Pre-cache Gemini logins can keep the selected grant inside settings.
	writeSwitchProfile(t, v, "gemini", "work", map[string]string{"settings.json": `{"access_token":"old-access","refresh_token":"grant","theme":"saved"}`})
	live := filepath.Join(os.Getenv("GEMINI_HOME"), "settings.json")
	writeFixtureFile(t, live, `{"theme":"local","refresh_token":"grant","access_token":"old-access"}`)
	if got, err := v.ActiveProfile(fs); err != nil || got != "work" {
		t.Fatalf("active account = %q, %v", got, err)
	}
	writeFixtureFile(t, live, `{"theme":"saved","refresh_token":"other","access_token":"changed"}`)
	if got, err := v.ActiveProfile(fs); err != nil || got != "" {
		t.Fatalf("changed account = %q, %v", got, err)
	}
}

func TestGeminiWatchTracksDotenvRouteChanges(t *testing.T) {
	fingerprint := func(data string) string {
		return DiscoveryFileFingerprint("gemini", ".env", []byte(data))
	}
	if fingerprint("EDITOR=vi") != fingerprint("EDITOR=nano") {
		t.Fatal("unrelated preferences triggered an authentication event")
	}
	if fingerprint("GOOGLE_GENAI_USE_VERTEXAI=true") == fingerprint("EDITOR=vi") ||
		fingerprint("GOOGLE_GENAI_USE_GCA=true") == fingerprint("GOOGLE_GENAI_USE_VERTEXAI=true") {
		t.Fatal("an authentication route transition was invisible to the watcher")
	}
}

func TestGeminiIdentifiesCompleteRenewableGrantAndRejectsAmbiguousOwners(t *testing.T) {
	for _, name := range []string{"oauth_creds.json", "settings.json"} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("GEMINI_HOME", home)
			fs, v := GeminiAuthFiles(), NewVault(t.TempDir())
			grant := `{"client_id":"synthetic","client_secret":"secret","refresh_token":"renew","theme":"saved"}`
			files := map[string]string{name: grant}
			writeSwitchProfile(t, v, "gemini", "first", files)
			writeFixtureFile(t, filepath.Join(home, name), grant)
			if got, err := v.ActiveProfile(fs); err != nil || got != "first" {
				t.Fatalf("selected renewable grant: got %q, %v", got, err)
			}
			if res, err := v.CaptureDiscovery(fs); err != nil || !res.Unchanged || res.Profile != "first" {
				t.Fatalf("discover renewable grant: %+v, %v", res, err)
			}
			writeSwitchProfile(t, v, "gemini", "second", files)
			if got, err := v.ActiveProfile(fs); err != nil || got != "" {
				t.Fatalf("ambiguous grant has an owner: %q, %v", got, err)
			}
		})
	}
}
