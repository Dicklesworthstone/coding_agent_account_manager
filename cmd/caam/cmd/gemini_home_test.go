package cmd

import (
	"path/filepath"
	"testing"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/logs"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/gemini"
)

func TestGeminiNativeHomePrecedence(t *testing.T) {
	home, cliHome, direct := t.TempDir(), t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	userDir := filepath.Join(home, ".gemini")
	for _, tc := range []struct{ name, direct, cliHome, want, agyDir string }{
		{"default", "", "", userDir, userDir},
		{"CLI home", "", cliHome, filepath.Join(cliHome, ".gemini"), userDir},
		{"direct override", direct, cliHome, direct, direct},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GEMINI_HOME", tc.direct)
			t.Setenv("GEMINI_CLI_HOME", tc.cliHome)
			for _, file := range authfile.GeminiAuthFiles().Files {
				if filepath.Dir(file.Path) != tc.want {
					t.Errorf("vault auth file %s outside %s", file.Path, tc.want)
				}
			}
			for _, file := range gemini.New().AuthFiles() {
				if filepath.Dir(file.Path) != tc.want {
					t.Errorf("provider auth file %s outside %s", file.Path, tc.want)
				}
			}
			cred := filepath.Join(tc.want, "oauth_creds.json")
			writeNativeTestCredential(t, cred, initGeminiCredential)
			if info, err := health.ParseGeminiExpiry(""); err != nil || info.Source != cred {
				t.Errorf("live health = %+v, %v; want source %s", info, err, cred)
			}
			if dir := logs.NewGeminiScanner().LogDir(); dir != filepath.Join(tc.want, "logs") {
				t.Errorf("log directory = %s, want logs under %s", dir, tc.want)
			}
			if paths, err := getTracePaths("gemini", true, nil); err != nil || len(paths) != 1 || paths[0] != tc.want {
				t.Errorf("trace paths = %v, %v; want [%s]", paths, err, tc.want)
			}
			agy := authfile.AntigravityAuthFiles()
			if got := filepath.Dir(agy.Files[0].Path); got != filepath.Join(tc.agyDir, "antigravity-cli") {
				t.Errorf("Antigravity token directory = %s, want antigravity-cli under %s", got, tc.agyDir)
			}
		})
	}
}

func TestGeminiBackupAndActivateUseCLIHome(t *testing.T) {
	home := setupRobotCredentialEnv(t)
	tools["gemini"] = authfile.GeminiAuthFiles
	cliHome := t.TempDir()
	t.Setenv("GEMINI_HOME", "")
	t.Setenv("GEMINI_CLI_HOME", cliHome)
	defaultDir := filepath.Join(home, ".gemini")
	live := filepath.Join(cliHome, ".gemini", "oauth_creds.json")
	writeNativeTestCredential(t, live, initGeminiCredential)
	writeNativeTestCredential(t, filepath.Join(defaultDir, "oauth_creds.json"), `{"access_token":"default-user","refresh_token":"default-grant"}`)
	before, err := captureBackupTree(defaultDir)
	if err != nil {
		t.Fatal(err)
	}

	if err := runBackup(backupCmd, []string{"gemini", "work"}); err != nil {
		t.Fatal(err)
	}
	requireSwitchCredential(t, vault.BackupPath("gemini", "work", "oauth_creds.json"), initGeminiCredential)
	writeNativeTestCredential(t, live, `{"access_token":"other-user","refresh_token":"other-grant"}`)
	if output, err := runActivateJSONCommand(t, "gemini", "work"); err != nil || !output.Success {
		t.Fatalf("activate work: %+v, %v", output, err)
	}
	requireSwitchCredential(t, live, initGeminiCredential)
	assertBackupTreeUnchanged(t, defaultDir, before)
}
