package cursor

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	caamexec "github.com/Dicklesworthstone/coding_agent_account_manager/internal/exec"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
)

// withGOOS runs a test against another platform's Cursor layout.
func withGOOS(t *testing.T, os string) {
	t.Helper()
	prev := goos
	goos = os
	t.Cleanup(func() { goos = prev })
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func newProfile(t *testing.T) *profile.Profile {
	t.Helper()
	return &profile.Profile{Name: "work", Provider: "cursor", BasePath: t.TempDir()}
}

func TestCursorAPIKeyEnvironmentSelectsSavedCredential(t *testing.T) {
	for _, platform := range []string{"linux", "darwin", "windows"} {
		t.Run(platform, func(t *testing.T) {
			withGOOS(t, platform)
			for _, source := range []string{"canonical", "legacy", "enrollment"} {
				t.Run(source, func(t *testing.T) {
					prof := newProfile(t)
					prof.AuthMode = "api-key"
					paths := profilePaths(prof)
					if source == "canonical" {
						if paths.AuthFile != legacyAuthPath(prof) {
							writeFile(t, legacyAuthPath(prof), `{"apiKey":"SYNTHETIC-LEGACY-DECOY"}`)
						}
						writeFile(t, paths.AuthFile, `{"apiKey":"SYNTHETIC-SAVED-KEY","accessToken":"SYNTHETIC-CACHED-ACCESS","refreshToken":"SYNTHETIC-CACHED-ACCESS"}`)
					} else if source == "legacy" {
						writeFile(t, legacyAuthPath(prof), `{"apiKey":"SYNTHETIC-SAVED-KEY","accessToken":null}`)
					}
					changes, err := provider.ProfileEnvironment(context.Background(), New(), prof)
					if err != nil {
						t.Fatal(err)
					}
					inherited := []string{"CURSOR_API_KEY=SYNTHETIC-AMBIENT-DECOY", "CURSOR_AUTH_TOKEN=SYNTHETIC-SESSION-DECOY", "OPENAI_API_KEY=unrelated"}
					child := provider.MergeEnvironment(inherited, changes, nil)
					want := "SYNTHETIC-SAVED-KEY"
					if source == "enrollment" {
						want = "SYNTHETIC-AMBIENT-DECOY"
						if _, copied := changes.Set["CURSOR_API_KEY"]; copied || slices.Contains(changes.Unset, "CURSOR_API_KEY") {
							t.Fatal("unenrolled profile copied or removed the ambient enrollment input")
						}
					} else if !slices.Contains(changes.Unset, "CURSOR_API_KEY") {
						t.Fatal("saved key did not remove the inherited key before applying its own")
					}
					if !slices.Contains(child, "CURSOR_API_KEY="+want) || slices.Contains(child, "CURSOR_AUTH_TOKEN=SYNTHETIC-SESSION-DECOY") || !slices.Contains(child, "OPENAI_API_KEY=unrelated") {
						t.Fatal("selected account or unrelated tool environment was not preserved")
					}
					explicit := provider.MergeEnvironment(inherited, changes, map[string]string{"CURSOR_API_KEY": "SYNTHETIC-EXPLICIT"})
					if !slices.Contains(explicit, "CURSOR_API_KEY=SYNTHETIC-EXPLICIT") {
						t.Fatal("explicit caller credential lost its final priority")
					}
					if err := changes.CheckUnchanged(context.Background()); err != nil {
						t.Fatal(err)
					}
					encoded, err := json.Marshal(changes)
					if err != nil || strings.Contains(string(encoded), "checkUnchanged") || strings.Contains(string(encoded), "SYNTHETIC-AMBIENT-DECOY") {
						t.Fatal("environment JSON leaked guard state or an inherited credential")
					}
				})
			}
		})
	}
}

func TestCursorAPIKeyEnvironmentRefusesInvalidAuthoritativeSource(t *testing.T) {
	withGOOS(t, "linux")
	for _, data := range []string{
		`{"apiKey":`, `null`, `{}`, `{"apiKey":42}`, `{"apiKey":""}`, `{"apiKey":null}`,
		`{"accessToken":"SYNTHETIC-SESSION"}`,
		`{"apiKey":"SYNTHETIC-KEY","accessToken":42}`,
		`{"apiKey":"SYNTHETIC-KEY","accessToken":"SYNTHETIC-A","access_token":"SYNTHETIC-B"}`,
		`{"apiKey":"SYNTHETIC-KEY","accessToken":"SYNTHETIC-A","api_key":"SYNTHETIC-DECOY"}`,
		`{"apiKey":"SYNTHETIC-KEY","accessToken":"SYNTHETIC-A","OPENAI_API_KEY":42}`,
		`{"apiKey":"SYNTHETIC-KEY","refreshToken":"SYNTHETIC-A","refresh_token":"SYNTHETIC-B"}`,
		`{"apiKey":"SYNTHETIC-KEY","refreshToken":{}}`,
		`{"apiKey":"SYNTHETIC-KEY\u0000"}`, `{"apiKey":" SYNTHETIC-KEY"}`,
	} {
		t.Run(fmt.Sprintf("case_%d", len(data))+"_"+fmt.Sprint(strings.Count(data, ":")), func(t *testing.T) {
			prof := newProfile(t)
			prof.AuthMode = "api-key"
			writeFile(t, legacyAuthPath(prof), `{"apiKey":"SYNTHETIC-LEGACY-DECOY"}`)
			writeFile(t, profilePaths(prof).AuthFile, data)
			t.Setenv("CURSOR_API_KEY", "SYNTHETIC-AMBIENT-DECOY")
			_, err := provider.ProfileEnvironment(context.Background(), New(), prof)
			if err == nil {
				t.Fatal("invalid authoritative source fell back to a legacy or ambient key")
			}
			if strings.Contains(err.Error(), "SYNTHETIC-") {
				t.Fatal("credential diagnostic exposed a secret")
			}
		})
	}
	for _, kind := range []string{"directory", "symlink", "dangling", "metadata-only"} {
		t.Run(kind, func(t *testing.T) {
			prof := newProfile(t)
			prof.AuthMode = "api-key"
			paths := profilePaths(prof)
			if err := os.MkdirAll(filepath.Dir(paths.AuthFile), 0700); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "directory":
				if err := os.Mkdir(paths.AuthFile, 0700); err != nil {
					t.Fatal(err)
				}
			case "symlink", "dangling":
				other := filepath.Join(t.TempDir(), "other-account.json")
				if kind == "symlink" {
					writeFile(t, other, `{"apiKey":"SYNTHETIC-DECOY"}`)
				}
				if err := os.Symlink(other, paths.AuthFile); err != nil {
					t.Skipf("symlink fixture unavailable: %v", err)
				}
			case "metadata-only":
				writeFile(t, filepath.Join(paths.ConfigDir, "cli-config.json"), `{"authInfo":{"email":"other@example.invalid"}}`)
			}
			if _, err := New().Env(context.Background(), prof); err == nil {
				t.Fatal("unavailable saved key was treated as ambient enrollment")
			}
		})
	}
}

func TestCursorAPIKeyCaptureRetainsSelectedGeneration(t *testing.T) {
	withGOOS(t, "linux")
	for _, change := range []string{"rewrite", "remove", "canonical appears", "first login appears", "registration changes", "parent replacement", "unused legacy changes"} {
		t.Run(change, func(t *testing.T) {
			store := profile.NewStore(t.TempDir())
			prof, err := store.Create("cursor", "seat", "api-key")
			if err != nil {
				t.Fatal(err)
			}
			path := profilePaths(prof).AuthFile
			if change == "canonical appears" {
				path = legacyAuthPath(prof)
			}
			if change != "first login appears" {
				writeFile(t, path, `{"apiKey":"SYNTHETIC-OLD-KEY"}`)
			}
			changes, err := provider.ProfileEnvironment(context.Background(), New(), prof)
			if err != nil {
				t.Fatal(err)
			}
			switch change {
			case "remove":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			case "registration changes":
				prof.AuthMode = "oauth"
				if err := prof.Save(); err != nil {
					t.Fatal(err)
				}
			case "parent replacement":
				parent := filepath.Dir(path)
				if err := os.Rename(parent, parent+"-retained"); err != nil {
					t.Fatal(err)
				}
				writeFile(t, path, `{"apiKey":"SYNTHETIC-OLD-KEY"}`)
			case "unused legacy changes":
				writeFile(t, legacyAuthPath(prof), `{"apiKey":"SYNTHETIC-NEW-KEY"}`)
			case "canonical appears", "first login appears":
				writeFile(t, profilePaths(prof).AuthFile, `{"apiKey":"SYNTHETIC-NEW-KEY"}`)
			default:
				info, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				writeFile(t, path, `{"apiKey":"SYNTHETIC-NEW-KEY"}`)
				if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
					t.Fatal(err)
				}
			}
			err = changes.CheckUnchanged(context.Background())
			if (err == nil) != (change == "unused legacy changes") {
				t.Fatalf("captured source check for %s = %v", change, err)
			}
		})
	}
}

func TestCursorEnvironmentCleanupDoesNotReadSavedCredentials(t *testing.T) {
	for _, source := range []string{"missing", "malformed", "symlink"} {
		t.Run(source, func(t *testing.T) {
			prof := newProfile(t)
			prof.AuthMode = "api-key"
			path := profilePaths(prof).AuthFile
			if source == "malformed" {
				writeFile(t, path, `{"apiKey":"SYNTHETIC-DO-NOT-PRINT"`)
			} else if source == "symlink" {
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(t.TempDir(), "missing"), path); err != nil {
					t.Skipf("symlink fixture unavailable: %v", err)
				}
			}
			cleanup, err := provider.UnsetProfileEnvironment(context.Background(), New(), prof)
			if err != nil || len(cleanup.Set) != 0 || !slices.Contains(cleanup.Unset, "CURSOR_API_KEY") || !slices.Contains(cleanup.Unset, "CURSOR_CONFIG_DIR") {
				t.Fatalf("cleanup required a usable saved credential: %v", err)
			}
			data, err := json.Marshal(cleanup)
			if err != nil || strings.Contains(string(data), "SYNTHETIC-") {
				t.Fatal("cleanup copied credential material")
			}
		})
	}
}

type cursorLaunchMutation struct {
	*Provider
	mutate func()
}

func (p *cursorLaunchMutation) DefaultBin() string {
	if p.mutate != nil {
		p.mutate()
	}
	return p.Provider.DefaultBin()
}

func TestCursorSavedAPIKeyOwnsNativeLaunch(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fixture executable uses POSIX shell")
	}
	for _, scenario := range []string{"saved", "explicit", "enrollment", "changed before start"} {
		for _, smart := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/smart=%v", scenario, smart), func(t *testing.T) {
				t.Setenv("HOME", t.TempDir())
				t.Setenv("CAAM_HOME", t.TempDir())
				t.Setenv("XDG_CONFIG_HOME", filepath.Join(os.Getenv("HOME"), ".config"))
				t.Setenv("CURSOR_CONFIG_DIR", filepath.Join(os.Getenv("HOME"), ".cursor"))
				t.Setenv("CURSOR_API_KEY", "SYNTHETIC-AMBIENT-DECOY")
				t.Setenv("CURSOR_AUTH_TOKEN", "SYNTHETIC-SESSION-DECOY")
				t.Setenv("OPENAI_API_KEY", "unrelated")
				store := profile.NewStore(t.TempDir())
				prof, err := store.Create("cursor", "seat", "api-key")
				if err != nil {
					t.Fatal(err)
				}
				path := profilePaths(prof).AuthFile
				if scenario != "enrollment" {
					writeFile(t, path, `{"apiKey":"SYNTHETIC-SAVED-KEY"}`)
				}
				// Decoys in the native home and a same-named vault must never
				// select the isolated account's environment.
				writeFile(t, userPaths().AuthFile, `{"apiKey":"SYNTHETIC-NATIVE-DECOY"}`)
				writeFile(t, filepath.Join(authfile.DefaultVaultPath(), "cursor", "seat", "auth.json"), `{"apiKey":"SYNTHETIC-VAULT-DECOY"}`)
				bin, report := t.TempDir(), filepath.Join(t.TempDir(), "child-report")
				writeFile(t, filepath.Join(bin, "cursor-agent"), "#!/bin/sh\nprintf '%s\\n' \"$CURSOR_API_KEY\" \"${CURSOR_AUTH_TOKEN-unset}\" \"$OPENAI_API_KEY\" > \"$CAAM_CURSOR_REPORT\"\n")
				if err := os.Chmod(filepath.Join(bin, "cursor-agent"), 0700); err != nil {
					t.Fatal(err)
				}
				t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
				prov := &cursorLaunchMutation{Provider: New()}
				if scenario == "changed before start" {
					prov.mutate = func() { writeFile(t, path, `{"apiKey":"SYNTHETIC-INDEPENDENT-LOGIN"}`) }
				}
				explicit := map[string]string{"CAAM_CURSOR_REPORT": report}
				want := "SYNTHETIC-SAVED-KEY"
				if scenario == "explicit" {
					want = "SYNTHETIC-EXPLICIT-KEY"
					explicit["CURSOR_API_KEY"] = want
				} else if scenario == "enrollment" {
					want = "SYNTHETIC-AMBIENT-DECOY"
				}
				runner := caamexec.NewRunner(provider.NewRegistry())
				run := runner.Run
				if smart {
					run = caamexec.NewSmartRunner(runner, caamexec.SmartRunnerOptions{}).Run
				}
				err = run(context.Background(), caamexec.RunOptions{Profile: prof, Provider: prov, Env: explicit})
				if scenario == "changed before start" {
					if err == nil || !strings.Contains(err.Error(), "changed") {
						t.Fatalf("changed account launch was not refused: %v", err)
					}
					if _, err := os.Stat(report); !os.IsNotExist(err) {
						t.Fatal("native child started after credential replacement")
					}
					data, readErr := os.ReadFile(path)
					if readErr != nil || string(data) != `{"apiKey":"SYNTHETIC-INDEPENDENT-LOGIN"}` {
						t.Fatal("refusal overwrote the independent replacement login")
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				data, err := os.ReadFile(report)
				if err != nil || string(data) != want+"\nunset\nunrelated\n" {
					t.Fatal("native child received another account or lost unrelated credentials")
				}
				if os.Getenv("CURSOR_API_KEY") != "SYNTHETIC-AMBIENT-DECOY" {
					t.Fatal("launch changed the parent credential")
				}
			})
		}
	}
}

func TestCursorLaunchesAgentAndPreservesSelectedAccount(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fixture executables use POSIX shell")
	}
	for _, tc := range []struct {
		name     string
		binaries []string
		want     string
	}{
		{"specific alias before generic agent", []string{"cursor-agent", "agent", "cursor"}, "cursor-agent"},
		{"official agent entrypoint", []string{"agent", "cursor"}, "agent"},
		{"desktop editor is not an agent", []string{"cursor"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin, report := t.TempDir(), filepath.Join(t.TempDir(), "launch.txt")
			t.Setenv("PATH", bin)
			t.Setenv("CAAM_TEST_CURSOR_REPORT", report)
			t.Setenv("CURSOR_AUTH_TOKEN", "ambient-other-account")
			t.Setenv("CURSOR_API_KEY", "ambient-api-key")
			t.Setenv("OPENAI_API_KEY", "unrelated-key")
			t.Setenv("CURSOR_CONFIG_DIR", "/ambient/cursor")
			t.Setenv("XDG_CONFIG_HOME", "/ambient/config")
			const script = `#!/bin/sh
printf '%s\n' "${0##*/}" "$@" "HOME=$HOME" "CURSOR_CONFIG_DIR=$CURSOR_CONFIG_DIR" "XDG_CONFIG_HOME=$XDG_CONFIG_HOME" "CURSOR_AUTH_TOKEN=${CURSOR_AUTH_TOKEN-unset}" "CURSOR_API_KEY=${CURSOR_API_KEY-unset}" "OPENAI_API_KEY=${OPENAI_API_KEY-unset}" > "$CAAM_TEST_CURSOR_REPORT"
exit 0
`
			for _, name := range tc.binaries {
				if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0755); err != nil {
					t.Fatal(err)
				}
			}
			for _, mode := range []provider.AuthMode{provider.AuthModeOAuth, provider.AuthModeAPIKey} {
				for _, login := range []bool{true, false} {
					prof := newProfile(t)
					prof.AuthMode = string(mode)
					p := New()
					if err := p.PrepareProfile(context.Background(), prof); err != nil {
						t.Fatal(err)
					}
					var err error
					if login {
						err = p.Login(context.Background(), prof)
					} else {
						err = caamexec.NewRunner(provider.NewRegistry()).Run(context.Background(), caamexec.RunOptions{
							Profile: prof, Provider: p, Args: []string{"--print", "synthetic prompt"}, NoLock: true,
						})
					}
					if tc.want == "" {
						if !errors.Is(err, exec.ErrNotFound) {
							t.Fatalf("mode=%s login=%v: launch error = %v, want missing agent", mode, login, err)
						}
						if _, err := os.Stat(report); !os.IsNotExist(err) {
							t.Fatalf("desktop editor was invoked: report stat = %v", err)
						}
						continue
					}
					if err != nil {
						t.Fatalf("mode=%s login=%v: %v", mode, login, err)
					}
					data, err := os.ReadFile(report)
					if err != nil {
						t.Fatal(err)
					}
					wantArgs := "--print\nsynthetic prompt\n"
					if login {
						wantArgs = "login\n"
					}
					key := "unset"
					if mode == provider.AuthModeAPIKey {
						key = "ambient-api-key"
					}
					want := tc.want + "\n" + wantArgs + "HOME=" + prof.HomePath() + "\nCURSOR_CONFIG_DIR=" + filepath.Join(prof.HomePath(), ".cursor") +
						"\nXDG_CONFIG_HOME=" + filepath.Join(prof.HomePath(), ".config") + "\nCURSOR_AUTH_TOKEN=unset\nCURSOR_API_KEY=" + key + "\nOPENAI_API_KEY=unrelated-key\n"
					if string(data) != want {
						t.Fatalf("mode=%s login=%v: child received:\n%s\nwant:\n%s", mode, login, data, want)
					}
				}
			}
		})
	}
}

func TestEnvPinsCursorConfigLocations(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "/machine/global/xdg")
	t.Setenv("CURSOR_CONFIG_DIR", "/machine/global/cursor")
	prof := newProfile(t)

	env, err := New().Env(context.Background(), prof)
	if err != nil {
		t.Fatal(err)
	}
	home := prof.HomePath()
	want := map[string]string{
		"HOME":              home,
		"XDG_CONFIG_HOME":   filepath.Join(home, ".config"),
		"CURSOR_CONFIG_DIR": filepath.Join(home, ".cursor"),
	}
	for k, v := range want {
		if env[k] != v {
			t.Errorf("env[%s] = %q, want %q", k, env[k], v)
		}
	}
}

// On Linux cursor-agent keeps credentials in $XDG_CONFIG_HOME/cursor/auth.json.
// A profile logged in that way must be reported as logged in, and a global
// XDG_CONFIG_HOME login must not leak into the profile's status.
func TestStatusLinuxUsesProfileXDGCredentials(t *testing.T) {
	withGOOS(t, "linux")
	global := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", global)
	writeFile(t, filepath.Join(global, "cursor", "auth.json"), `{"accessToken":"global"}`)

	prof := newProfile(t)
	p := New()
	st, err := p.Status(context.Background(), prof)
	if err != nil {
		t.Fatal(err)
	}
	if st.LoggedIn {
		t.Fatal("machine-global Cursor login leaked into an empty profile")
	}

	writeFile(t, filepath.Join(prof.HomePath(), ".config", "cursor", "auth.json"), `{"accessToken":"profile"}`)
	st, err = p.Status(context.Background(), prof)
	if err != nil {
		t.Fatal(err)
	}
	if !st.LoggedIn {
		t.Fatal("profile credentials at ~/.config/cursor/auth.json were not detected")
	}
	res, err := p.ValidateToken(context.Background(), prof, true)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Valid {
		t.Fatalf("ValidateToken = invalid (%s), want valid", res.Error)
	}
}

func TestStatusStillAcceptsLegacyProfileAuth(t *testing.T) {
	withGOOS(t, "linux")
	prof := newProfile(t)
	writeFile(t, filepath.Join(prof.HomePath(), ".cursor", "auth.json"), `{"accessToken":"old"}`)
	st, err := New().Status(context.Background(), prof)
	if err != nil {
		t.Fatal(err)
	}
	if !st.LoggedIn {
		t.Fatal("legacy ~/.cursor/auth.json in a profile is no longer detected")
	}
}

func TestLogoutRemovesPlatformAndLegacyCredentials(t *testing.T) {
	withGOOS(t, "linux")
	prof := newProfile(t)
	xdgAuth := filepath.Join(prof.HomePath(), ".config", "cursor", "auth.json")
	legacy := filepath.Join(prof.HomePath(), ".cursor", "auth.json")
	writeFile(t, xdgAuth, `{"accessToken":"x"}`)
	writeFile(t, legacy, `{"accessToken":"y"}`)

	if err := New().Logout(context.Background(), prof); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{xdgAuth, legacy} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s still exists after logout (err=%v)", p, err)
		}
	}
}

func TestImportAuthPlacesCredentialsWhereCursorReadsThem(t *testing.T) {
	withGOOS(t, "linux")
	src := filepath.Join(t.TempDir(), "auth.json")
	writeFile(t, src, `{"accessToken":"imported"}`)
	prof := newProfile(t)

	got, err := New().ImportAuth(context.Background(), src, prof)
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(prof.HomePath(), ".config", "cursor", "auth.json")
	if len(got) != 1 || got[0] != want {
		t.Fatalf("ImportAuth wrote %v, want [%s]", got, want)
	}
	if _, err := os.Stat(want); err != nil {
		t.Fatal(err)
	}
}

func TestDetectExistingAuthLinuxXDG(t *testing.T) {
	withGOOS(t, "linux")
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv("CURSOR_CONFIG_DIR", "")
	writeFile(t, filepath.Join(xdg, "cursor", "auth.json"), `{"accessToken":"live"}`)

	det, err := New().DetectExistingAuth()
	if err != nil {
		t.Fatal(err)
	}
	if !det.Found || det.Primary == nil || det.Primary.Path != filepath.Join(xdg, "cursor", "auth.json") {
		t.Fatalf("detection = %+v, want primary at the XDG credential file", det)
	}
}

func TestEnvPinsAPPDATAOnWindows(t *testing.T) {
	withGOOS(t, "windows")
	t.Setenv("APPDATA", "/machine/global/appdata")
	prof := newProfile(t)

	env, err := New().Env(context.Background(), prof)
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(prof.HomePath(), "AppData", "Roaming")
	if env["APPDATA"] != want {
		t.Fatalf("env[APPDATA] = %q, want %q", env["APPDATA"], want)
	}
	if got := profilePaths(prof).AuthFile; got != filepath.Join(want, "Cursor", "auth.json") {
		t.Fatalf("profile credential path = %q, want it under the pinned APPDATA", got)
	}
}

func cursorSession(expiry time.Time, apiKey bool) string {
	jwt := "e30." + base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d}`, expiry.Unix()))) + ".SYNTHETIC"
	key := ""
	if apiKey {
		key = "SYNTHETIC-API-KEY"
	}
	return fmt.Sprintf(`{"accessToken":%q,"refreshToken":%q,"apiKey":%q}`, jwt, jwt, key)
}

func TestCursorStatusAndValidationUseAuthoritativeCredential(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	for _, platform := range []string{"linux", "darwin", "windows"} {
		t.Run(platform, func(t *testing.T) {
			withGOOS(t, platform)
			for _, tc := range []struct {
				name, auth string
				valid      bool
				expires    bool
			}{
				{"future_session", cursorSession(now.Add(3*24*time.Hour), false), true, true},
				{"expired_session", cursorSession(now.Add(-time.Hour), false), false, true},
				{"expiry_boundary", cursorSession(now, false), false, true},
				{"renewable_lapsed_token", cursorSession(now.Add(-time.Hour), true), true, false},
				{"api_key_only", `{"apiKey":"SYNTHETIC-KEY"}`, true, false},
				{"opaque_access", `{"accessToken":"SYNTHETIC-OPAQUE"}`, true, false},
				{"null_optional_key", `{"accessToken":"SYNTHETIC-OPAQUE","apiKey":null}`, true, false},
				{"null_optional_access", `{"accessToken":null,"apiKey":"SYNTHETIC-KEY"}`, true, false},
				{"empty_object", `{}`, false, false},
				{"empty_access", `{"accessToken":"  "}`, false, false},
				{"refresh_alias_only", `{"refreshToken":"SYNTHETIC-SESSION"}`, false, false},
				{"null", `null`, false, false},
				{"malformed", `{"accessToken":`, false, false},
				{"invalid_access_type", `{"accessToken":42}`, false, false},
				{"invalid_key_type", `{"accessToken":"SYNTHETIC","apiKey":{}}`, false, false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					prof := newProfile(t)
					paths := profilePaths(prof)
					writeFile(t, filepath.Join(paths.ConfigDir, "cli-config.json"), `{"authInfo":{"email":"stale@example.invalid"}}`)
					if legacyAuthPath(prof) != paths.AuthFile {
						writeFile(t, legacyAuthPath(prof), cursorSession(now.Add(30*24*time.Hour), true))
					}
					writeFile(t, paths.AuthFile, tc.auth)
					p := New()
					result, err := p.ValidateToken(context.Background(), prof, true)
					if err != nil || result.Valid != tc.valid || result.ExpiresAt.IsZero() == tc.expires {
						t.Fatalf("validation = %+v, %v; want valid=%v known expiry=%v", result, err, tc.valid, tc.expires)
					}
					status, err := p.Status(context.Background(), prof)
					if err != nil || status.LoggedIn != tc.valid || (status.ExpiresAt != "") != tc.expires {
						t.Fatalf("status = %+v, %v", status, err)
					}
					if !tc.valid && result.Error == "" {
						t.Fatal("invalid credential has no diagnostic")
					}
					if tc.expires && !tc.valid && (!strings.Contains(result.Error, "log in again") || strings.Contains(result.Error, "caam refresh")) {
						t.Fatalf("expired session advice = %q", result.Error)
					}
				})
			}
		})
	}
}

func TestCursorMetadataFallbackRequiresAbsentCredential(t *testing.T) {
	withGOOS(t, "linux")
	for _, tc := range []struct {
		name, config string
		nonregular   bool
		valid        bool
	}{
		{"keychain_metadata", `{"authInfo":{"email":"native@example.invalid"}}`, false, true},
		{"workflow_only", `{"model":"synthetic","permissions":{"allow":[]}}`, false, false},
		{"empty_metadata", `{"authInfo":{}}`, false, false},
		{"nonregular_canonical", `{"authInfo":{"email":"native@example.invalid"}}`, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prof := newProfile(t)
			paths := profilePaths(prof)
			writeFile(t, filepath.Join(paths.ConfigDir, "cli-config.json"), tc.config)
			if tc.nonregular {
				if err := os.MkdirAll(paths.AuthFile, 0700); err != nil {
					t.Fatal(err)
				}
			}
			result, err := New().ValidateToken(context.Background(), prof, true)
			if err != nil || result.Valid != tc.valid {
				t.Fatalf("validation = %+v, %v; want %v", result, err, tc.valid)
			}
		})
	}
}

func TestCursorDetectionPrefersCanonicalCredentials(t *testing.T) {
	withGOOS(t, "linux")
	for _, auth := range []string{`{"accessToken":"SYNTHETIC"}`, `{}`, `{"accessToken":`} {
		t.Run(auth, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg"))
			t.Setenv("CURSOR_CONFIG_DIR", filepath.Join(home, "config"))
			paths := userPaths()
			writeFile(t, filepath.Join(paths.ConfigDir, "cli-config.json"), `{"authInfo":{"email":"stale@example.invalid"}}`)
			writeFile(t, paths.AuthFile, auth)
			detection, err := New().DetectExistingAuth()
			valid := strings.Contains(auth, "SYNTHETIC")
			if err != nil || detection.Found != valid || (valid && (detection.Primary == nil || detection.Primary.Path != paths.AuthFile)) || (!valid && detection.Primary != nil) {
				t.Fatalf("detection = %+v, %v", detection, err)
			}
		})
	}
}

func TestCursorLogoutClearsMetadataAndPreservesWorkflow(t *testing.T) {
	withGOOS(t, "linux")
	prof := newProfile(t)
	paths := profilePaths(prof)
	configPath := filepath.Join(paths.ConfigDir, "cli-config.json")
	writeFile(t, configPath, `{"authInfo":{"email":"native@example.invalid"},"model":"synthetic-model","permissions":{"allow":["Read"]}}`)
	writeFile(t, paths.AuthFile, `{"accessToken":"SYNTHETIC-ACCESS"}`)
	settingsPath := filepath.Join(prof.HomePath(), ".cursor", "settings.json")
	const settings = `{"theme":"unchanged"}`
	writeFile(t, settingsPath, settings)
	p := New()
	if err := p.Logout(context.Background(), prof); err != nil {
		t.Fatal(err)
	}
	status, err := p.Status(context.Background(), prof)
	if err != nil || status.LoggedIn {
		t.Fatalf("logged out profile = %+v, %v", status, err)
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]any
	if err := json.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}
	if _, exists := config["authInfo"]; exists || config["model"] != "synthetic-model" {
		t.Fatalf("logout retained metadata or lost model setting: %s", data)
	}
	allow := config["permissions"].(map[string]any)["allow"].([]any)
	if len(allow) != 1 || allow[0] != "Read" {
		t.Fatalf("logout changed permissions: %s", data)
	}
	info, err := os.Stat(configPath)
	if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0600) {
		t.Fatalf("logout config is not private: %v, %v", info, err)
	}
	data, err = os.ReadFile(settingsPath)
	if err != nil || string(data) != settings {
		t.Fatalf("logout changed unrelated settings: %q, %v", data, err)
	}
}
