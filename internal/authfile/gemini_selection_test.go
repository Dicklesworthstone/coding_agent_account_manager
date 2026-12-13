package authfile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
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

func setupGeminiNativeLaunch(t *testing.T, mode string) (AuthFileSet, *Vault, string, string) {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "native")
	t.Setenv("HOME", filepath.Join(root, "home"))
	t.Setenv("CAAM_HOME", filepath.Join(root, "caam"))
	t.Setenv("CAAM_KEYCHAIN", "0")
	t.Setenv("GEMINI_HOME", "")
	t.Setenv("GEMINI_CLI_HOME", home)
	t.Setenv("GEMINI_CLI_SYSTEM_SETTINGS_PATH", filepath.Join(root, "system", "settings.json"))
	t.Setenv("GEMINI_CLI_SYSTEM_DEFAULTS_PATH", "")
	dir := filepath.Join(home, ".gemini")
	workDir := filepath.Join(root, "project")
	for _, path := range []string{dir, filepath.Join(workDir, ".gemini"), filepath.Join(root, "system")} {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	settings := `{"security":{"auth":{"selectedType":"` + mode + `"}},"ui":{"theme":"unchanged"}}`
	writeFixtureFile(t, filepath.Join(dir, "settings.json"), settings)
	writeFixtureFile(t, filepath.Join(dir, "oauth_creds.json"), `{"access_token":"synthetic-alice-access","refresh_token":"synthetic-alice-refresh","expiry_date":4102444800000}`)
	dotenv := "GOOGLE_CLOUD_PROJECT=selected-project\nEDITOR=vim\n"
	if mode == "gemini-api-key" {
		dotenv += "GEMINI_API_KEY='synthetic-selected#key'\n"
	}
	writeFixtureFile(t, filepath.Join(dir, ".env"), dotenv)
	return GeminiAuthFiles(), NewVault(filepath.Join(root, "vault")), dir, workDir
}

func TestGeminiNativeLaunchPinsCapturedGrantAndPolicy(t *testing.T) {
	for _, mode := range []string{"gemini-api-key", "oauth-personal"} {
		t.Run(mode, func(t *testing.T) {
			fileSet, _, dir, workDir := setupGeminiNativeLaunch(t, mode)
			if mode == "gemini-api-key" {
				writeFixtureFile(t, filepath.Join(dir, "oauth_creds.json"), "{unused malformed cache")
			}
			policy := `{
// "security":{"auth":{"selectedType":"vertex-ai"}}
"ui":{"theme":"https://example.invalid/*literal*/"},
/* This policy belongs to the project, not to a saved account. */
"security":{"auth":{"selectedType":"` + mode + `"}}
}`
			policyPath := filepath.Join(workDir, ".gemini", "settings.json")
			writeFixtureFile(t, policyPath, policy)
			projectEnv := "GEMINI_API_KEY=synthetic-project-key\nGOOGLE_CLOUD_ACCESS_TOKEN=synthetic-project-token\nGOOGLE_GENAI_USE_VERTEXAI=true\nGOOGLE_CLOUD_PROJECT=wrong-project\n"
			writeFixtureFile(t, filepath.Join(workDir, ".env"), projectEnv)
			t.Setenv("GEMINI_API_KEY", "synthetic-ambient-key")
			t.Setenv("GOOGLE_CLOUD_ACCESS_TOKEN", "synthetic-ambient-token")
			observed, err := CaptureLiveIdentity(fileSet)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := CaptureGeminiLaunchPlan(fileSet, workDir, observed)
			if err != nil {
				t.Fatal(err)
			}
			env := plan.Environment()
			if !observed.SameCredential(plan.Identity()) || plan.AuthType() != mode {
				t.Fatal("launch environment and identity were not derived from the same native grant")
			}
			if env["GEMINI_HOME"] != dir || env["GEMINI_CLI_HOME"] != filepath.Dir(dir) || env["GOOGLE_CLOUD_PROJECT"] != "selected-project" {
				t.Fatal("launch lost selected native paths or captured project context")
			}
			for _, key := range []string{"GOOGLE_API_KEY", "GOOGLE_CLOUD_ACCESS_TOKEN", "GOOGLE_APPLICATION_CREDENTIALS", "GOOGLE_GEMINI_BASE_URL", "GOOGLE_VERTEX_BASE_URL", "CODE_ASSIST_ENDPOINT", "GEMINI_CLI_CUSTOM_HEADERS"} {
				if value, defined := env[key]; !defined || value != "" {
					t.Errorf("project dotenv could refill competing authentication input %s", key)
				}
			}
			for _, key := range []string{"GOOGLE_GENAI_USE_VERTEXAI", "CLOUD_SHELL", "GEMINI_CLI_USE_COMPUTE_ADC", "GEMINI_FORCE_ENCRYPTED_FILE_STORAGE"} {
				if env[key] != "false" {
					t.Errorf("native source selector %s was not pinned", key)
				}
			}
			if mode == "gemini-api-key" && (env["GEMINI_API_KEY"] != "synthetic-selected#key" || env["GOOGLE_GENAI_USE_GCA"] != "false") {
				t.Fatal("saved key was not selected")
			}
			if mode == "oauth-personal" && (env["GEMINI_API_KEY"] != "" || env["GOOGLE_GENAI_USE_GCA"] != "true") {
				t.Fatal("saved OAuth grant was not selected")
			}
			env["GEMINI_API_KEY"] = "synthetic-caller-map-mutation"
			if plan.Environment()["GEMINI_API_KEY"] == env["GEMINI_API_KEY"] {
				t.Fatal("caller mutated the captured environment")
			}
			if err := plan.CheckUnchanged(fileSet); err != nil {
				t.Fatal(err)
			}
			for path, want := range map[string]string{policyPath: policy, filepath.Join(workDir, ".env"): projectEnv} {
				got, err := os.ReadFile(path)
				if err != nil || string(got) != want {
					t.Fatal("read-only launch planning changed project settings")
				}
			}
			if os.Getenv("GEMINI_API_KEY") != "synthetic-ambient-key" {
				t.Fatal("launch planning changed the parent environment")
			}
		})
	}
}

func TestGeminiNativeLaunchRejectsUncapturedOrConflictingAuth(t *testing.T) {
	for _, tc := range []struct {
		name, mode, artifact, contents string
	}{
		{"missing key", "gemini-api-key", ".env", "EDITOR=vim"},
		{"malformed dotenv", "gemini-api-key", ".env", "GEMINI_API_KEY='unterminated"},
		{"selected external ADC", "vertex-ai", ".env", "GOOGLE_APPLICATION_CREDENTIALS=/other/adc"},
		{"external bearer", "oauth-personal", ".env", "GOOGLE_CLOUD_ACCESS_TOKEN=synthetic-other"},
		{"encrypted source", "oauth-personal", ".env", "GEMINI_FORCE_ENCRYPTED_FILE_STORAGE=true"},
		{"gateway route", "gemini-api-key", ".env", "GEMINI_API_KEY=synthetic\nGOOGLE_GEMINI_BASE_URL=https://other.invalid"},
		{"project mode", "oauth-personal", "project", `{"security":{"auth":{"selectedType":"gemini-api-key"}}}`},
		{"project policy", "oauth-personal", "project", `{"security":{"auth":{"enforcedType":"vertex-ai"}}}`},
		{"external mode", "oauth-personal", "project", `{"security":{"auth":{"useExternal":true}}}`},
		{"system mode", "gemini-api-key", "system", `{"security":{"auth":{"selectedType":"oauth-personal"}}}`},
		{"malformed policy", "oauth-personal", "project", `{"security":{"auth":{"useExternal":"synthetic-secret"}}}`},
		{"unterminated comment", "oauth-personal", "project", `{"ui":{}} /* unfinished`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fileSet, _, dir, workDir := setupGeminiNativeLaunch(t, tc.mode)
			path := filepath.Join(dir, tc.artifact)
			if tc.artifact == "project" {
				path = filepath.Join(workDir, ".gemini", "settings.json")
			} else if tc.artifact == "system" {
				path = os.Getenv("GEMINI_CLI_SYSTEM_SETTINGS_PATH")
			}
			writeFixtureFile(t, path, tc.contents)
			_, err := CaptureGeminiLaunchPlan(fileSet, workDir, nil)
			if err == nil || strings.Contains(err.Error(), "synthetic-secret") || strings.Contains(err.Error(), "synthetic-other") {
				t.Fatalf("unsupported native selection was accepted or exposed credential text: %v", err)
			}
			got, readErr := os.ReadFile(path)
			if readErr != nil || string(got) != tc.contents {
				t.Fatal("rejected launch changed its source")
			}
		})
	}
	t.Run("unsupported native directory", func(t *testing.T) {
		_, _, _, workDir := setupGeminiNativeLaunch(t, "oauth-personal")
		t.Setenv("GEMINI_HOME", t.TempDir())
		if _, err := CaptureGeminiLaunchPlan(GeminiAuthFiles(), workDir, nil); err == nil || !strings.Contains(err.Error(), "GEMINI_CLI_HOME") {
			t.Fatalf("arbitrary GEMINI_HOME was silently mapped to another directory: %v", err)
		}
	})
	t.Run("legacy settings-only OAuth", func(t *testing.T) {
		_, _, _, workDir := setupGeminiNativeLaunch(t, "oauth-personal")
		dir := filepath.Join(t.TempDir(), ".gemini")
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GEMINI_HOME", dir)
		writeFixtureFile(t, filepath.Join(dir, "settings.json"), `{"access_token":"synthetic-legacy","refresh_token":"synthetic-refresh"}`)
		if _, err := CaptureGeminiLaunchPlan(GeminiAuthFiles(), workDir, nil); err == nil || !strings.Contains(err.Error(), "oauth_creds.json") {
			t.Fatalf("legacy settings were advertised as a runnable native cache: %v", err)
		}
	})
}

func TestGeminiNativeLaunchChecksSourceGenerationAndPolicyPrecedence(t *testing.T) {
	for _, artifact := range []string{".env", "settings.json", "oauth_creds.json", "project", "system", "defaults"} {
		t.Run(artifact, func(t *testing.T) {
			fileSet, _, dir, workDir := setupGeminiNativeLaunch(t, "oauth-personal")
			plan, err := CaptureGeminiLaunchPlan(fileSet, workDir, nil)
			if err != nil {
				t.Fatal(err)
			}
			path, contents := filepath.Join(dir, artifact), `{"unrelated":"changed"}`
			switch artifact {
			case ".env":
				contents = "GOOGLE_CLOUD_PROJECT=changed-project"
			case "oauth_creds.json":
				contents = `{"access_token":"synthetic-changed","refresh_token":"synthetic-changed-refresh"}`
			case "project":
				path = filepath.Join(workDir, ".gemini", "settings.json")
			case "system":
				path = os.Getenv("GEMINI_CLI_SYSTEM_SETTINGS_PATH")
			case "defaults":
				path = filepath.Join(filepath.Dir(os.Getenv("GEMINI_CLI_SYSTEM_SETTINGS_PATH")), "system-defaults.json")
			}
			writeFixtureFile(t, path, contents)
			if err := plan.CheckUnchanged(fileSet); err == nil {
				t.Fatal("changed launch source was silently rebound")
			}
			got, err := os.ReadFile(path)
			if err != nil || string(got) != contents {
				t.Fatal("generation check overwrote an independent source change")
			}
		})
	}
	t.Run("user mode overrides system defaults", func(t *testing.T) {
		fileSet, _, _, workDir := setupGeminiNativeLaunch(t, "gemini-api-key")
		defaults := filepath.Join(filepath.Dir(os.Getenv("GEMINI_CLI_SYSTEM_SETTINGS_PATH")), "system-defaults.json")
		writeFixtureFile(t, defaults, `{"security":{"auth":{"selectedType":"oauth-personal"}}}`)
		plan, err := CaptureGeminiLaunchPlan(fileSet, workDir, nil)
		if err != nil {
			t.Fatal(err)
		}
		if plan.Environment()["GEMINI_CLI_SYSTEM_DEFAULTS_PATH"] != defaults {
			t.Fatal("custom system path did not select its sibling defaults file")
		}
	})
}

func TestGeminiNativeLaunchDoesNotAssumeWorkspaceTrust(t *testing.T) {
	for _, systemOverride := range []bool{false, true} {
		t.Run(map[bool]string{false: "untrusted workspace cannot mask defaults", true: "system override remains authoritative"}[systemOverride], func(t *testing.T) {
			fileSet, _, _, workDir := setupGeminiNativeLaunch(t, "oauth-personal")
			defaults := filepath.Join(filepath.Dir(os.Getenv("GEMINI_CLI_SYSTEM_SETTINGS_PATH")), "system-defaults.json")
			writeFixtureFile(t, defaults, `{"security":{"auth":{"useExternal":true}}}`)
			writeFixtureFile(t, filepath.Join(workDir, ".gemini", "settings.json"), `{"security":{"auth":{"useExternal":false}}}`)
			if systemOverride {
				writeFixtureFile(t, os.Getenv("GEMINI_CLI_SYSTEM_SETTINGS_PATH"), `{"security":{"auth":{"useExternal":false}}}`)
			}
			_, err := CaptureGeminiLaunchPlan(fileSet, workDir, nil)
			if (err == nil) != systemOverride {
				t.Fatalf("trust-dependent auth selection: %v", err)
			}
		})
	}
	t.Run("selected grant changed before environment capture", func(t *testing.T) {
		fileSet, _, dir, workDir := setupGeminiNativeLaunch(t, "gemini-api-key")
		expected, err := CaptureLiveIdentity(fileSet)
		if err != nil {
			t.Fatal(err)
		}
		writeFixtureFile(t, filepath.Join(dir, ".env"), "GEMINI_API_KEY=synthetic-independent-login\n")
		if _, err := CaptureGeminiLaunchPlan(fileSet, workDir, expected); err == nil {
			t.Fatal("launch borrowed another grant after account selection")
		}
	})
}

func TestGeminiHandoffBindsFixedEnvironmentAndSavedTarget(t *testing.T) {
	for _, change := range []string{"unchanged", "target context changed", "target external auth", "native enforced policy", "completed external auth"} {
		t.Run(change, func(t *testing.T) {
			fileSet, vault, dir, _ := setupGeminiNativeLaunch(t, "oauth-personal")
			// Running from the native home must not freeze its mutable account
			// settings as an independent workspace-policy snapshot.
			plan, err := CaptureGeminiLaunchPlan(fileSet, filepath.Dir(dir), nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := vault.Backup(fileSet, "alice"); err != nil {
				t.Fatal(err)
			}
			incoming := map[string]string{
				"settings.json":    `{"security":{"auth":{"selectedType":"oauth-personal","useExternal":false}}}`,
				"oauth_creds.json": `{"access_token":"synthetic-bob-access","refresh_token":"synthetic-bob-refresh","expiry_date":4102444800000}`,
				".env":             "GOOGLE_CLOUD_PROJECT=selected-project\n",
			}
			if change == "target external auth" {
				incoming["settings.json"] = `{"security":{"auth":{"selectedType":"oauth-personal","useExternal":true}}}`
			}
			writeSwitchProfile(t, vault, "gemini", "bob", incoming)
			constraint, err := plan.PrepareHandoff(vault, fileSet, "bob")
			if change == "target external auth" {
				if err == nil {
					t.Fatal("saved external authentication was accepted as the captured OAuth login")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if change == "target context changed" {
				writeFixtureFile(t, vault.BackupPath("gemini", "bob", ".env"), "GOOGLE_CLOUD_PROJECT=changed-project\n")
			}
			if change == "native enforced policy" {
				writeFixtureFile(t, filepath.Join(dir, "settings.json"), `{"security":{"auth":{"selectedType":"oauth-personal","enforcedType":"gemini-api-key"}}}`)
			}
			result, err := vault.Switch(fileSet, "bob", SwitchOptions{CaptureRecovery: true, GeminiHandoff: constraint})
			if change == "target context changed" || change == "native enforced policy" {
				if err == nil || result.RestoreStarted {
					t.Fatalf("incompatible target changed native auth: %v", err)
				}
				got, err := os.ReadFile(filepath.Join(dir, "oauth_creds.json"))
				if err != nil || !strings.Contains(string(got), "synthetic-alice-access") {
					t.Fatal("refused handoff replaced the current native credential")
				}
				return
			}
			if err != nil || !result.RestoreStarted {
				t.Fatalf("compatible OAuth handoff failed: %v", err)
			}
			if change == "completed external auth" {
				writeFixtureFile(t, filepath.Join(dir, "settings.json"), `{"security":{"auth":{"selectedType":"oauth-personal","useExternal":true}}}`)
			}
			err = constraint.CheckInstalled(fileSet, result.InstalledIdentity)
			if (err != nil) != (change == "completed external auth") {
				t.Fatalf("installed selection check = %v", err)
			}
		})
	}
}
