package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	caamdb "github.com/Dicklesworthstone/coding_agent_account_manager/internal/db"
	"github.com/spf13/cobra"
)

func agyStatusCommandCredential(t *testing.T, email, grant string) string {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"auth_method": "oauth", "id_token_email": email,
		"token": map[string]any{"access_token": "SYNTHETIC-" + grant, "refresh_token": "SYNTHETIC-" + grant + "-refresh", "expiry": "2030-01-01T00:00:00Z"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func runAgyStatusJSON(t *testing.T) statusOutput {
	t.Helper()
	command := &cobra.Command{Use: "status"}
	command.Flags().Bool("json", true, "")
	var out bytes.Buffer
	command.SetOut(&out)
	if err := runStatus(command, []string{"agy"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "SYNTHETIC-") {
		t.Fatal("status exposed native credential material")
	}
	var result statusOutput
	if err := json.Unmarshal(out.Bytes(), &result); err != nil || len(result.Tools) != 1 {
		t.Fatalf("invalid status output: %v", err)
	}
	return result
}

func TestAgyStatusAfterActivateRecognizesRefreshAndWarnsOnAccountDrift(t *testing.T) {
	home := setupRobotCredentialEnv(t)
	t.Setenv("GEMINI_HOME", filepath.Join(home, ".gemini"))
	tools["agy"] = authfile.AntigravityAuthFiles
	native := authfile.AntigravityAuthFiles().Files[0].Path
	healthy := agyStatusCommandCredential(t, "healthy@example.com", "healthy")
	spent := agyStatusCommandCredential(t, "spent@example.com", "spent")
	writeRobotCredentialProfile(t, "agy", "healthy", map[string]string{"antigravity-oauth-token": healthy})
	writeRobotCredentialProfile(t, "agy", "spent", map[string]string{"antigravity-oauth-token": spent})
	if activated, err := runActivateJSONCommand(t, "agy", "healthy"); err != nil || !activated.Success {
		t.Fatalf("activate healthy: %+v, %v", activated, err)
	}
	for _, tc := range []struct{ name, credential, active, state, basis string }{
		{"renewed login", agyStatusCommandCredential(t, "healthy@example.com", "renewed"), "healthy", "matched", "identity"},
		{"different native account", spent, "spent", "drifted", "credential"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeNativeTestCredential(t, native, tc.credential)
			before := snapshotRobotQuotaFiles(t, home)
			result := runAgyStatusJSON(t)
			row := result.Tools[0]
			if row.Error != "" || !row.LoggedIn || row.ActiveProfile != tc.active || row.MatchBasis != tc.basis || row.Activation == nil || row.Activation.Profile != "healthy" || row.Activation.State != tc.state {
				t.Fatalf("status failed to separate native account and selection: %+v", row)
			}
			hasDriftWarning := strings.Contains(strings.Join(result.Warnings, "\n"), "differs from the account last activated")
			if hasDriftWarning != (tc.state == "drifted") {
				t.Fatalf("wrong drift warning for %s: %v", tc.name, result.Warnings)
			}
			if row.Identity == nil || row.Identity.Email != tc.active+"@example.com" {
				t.Fatal("status did not report the native credential identity")
			}
			requireRobotQuotaFilesUnchanged(t, before, home)
		})
	}
}

func TestAgyStatusDoesNotInitializeDatabaseAndReadsExistingCooldown(t *testing.T) {
	home := setupRobotCredentialEnv(t)
	t.Setenv("GEMINI_HOME", filepath.Join(home, ".gemini"))
	tools["agy"] = authfile.AntigravityAuthFiles
	native := authfile.AntigravityAuthFiles().Files[0].Path
	credential := agyStatusCommandCredential(t, "work@example.com", "work")
	writeRobotCredentialProfile(t, "agy", "work", map[string]string{"antigravity-oauth-token": credential})
	writeNativeTestCredential(t, native, credential)
	before := snapshotRobotQuotaFiles(t, home)
	row := runAgyStatusJSON(t).Tools[0]
	if row.Error != "" || row.ActiveProfile != "work" || row.Health == nil {
		t.Fatalf("status without database failed: %+v", row)
	}
	if _, err := os.Stat(caamdb.DefaultPath()); !os.IsNotExist(err) {
		t.Fatal("status initialized the history/cooldown database")
	}
	requireRobotQuotaFilesUnchanged(t, before, home)
	database, err := caamdb.OpenAt(caamdb.DefaultPath())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.SetCooldown("agy", "work", time.Now(), 104*time.Hour, "synthetic quota hit"); err != nil {
		t.Fatal(err)
	}
	// A separate writer can still hold the most recent committed cooldown in
	// its WAL. Inspection must see it without changing even SQLite read marks.
	wal, err := os.Stat(caamdb.DefaultPath() + "-wal")
	if err != nil || wal.Size() == 0 {
		t.Fatal("fixture did not retain pending WAL frames")
	}
	before = snapshotRobotQuotaFiles(t, home)
	result := runAgyStatusJSON(t)
	row = result.Tools[0]
	if row.Error != "" || row.Health == nil || row.Health.CooldownRemaining == "" {
		t.Fatalf("status lost uncheckpointed cooldown: %+v, warnings=%v", row, result.Warnings)
	}
	requireRobotQuotaFilesUnchanged(t, before, home)
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	before = snapshotRobotQuotaFiles(t, home)
	row = runAgyStatusJSON(t).Tools[0]
	if row.Error != "" || row.Health == nil || row.Health.CooldownRemaining == "" {
		t.Fatalf("status did not report the persisted account cooldown: %+v", row)
	}
	requireRobotQuotaFilesUnchanged(t, before, home)
}

func TestStatusSkipsWritableStartupMigration(t *testing.T) {
	root := &cobra.Command{Use: "caam"}
	status := &cobra.Command{Use: "status"}
	root.AddCommand(status)
	if !isReadOnlyDiscovery(status) {
		t.Fatal("status must skip writable discovery startup")
	}
}
