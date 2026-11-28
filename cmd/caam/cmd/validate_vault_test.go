package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
)

// writeClaudeVaultProfile writes a Claude .credentials.json into the vault for
// the given profile, with the given expiry offset and refresh-token presence.
func writeClaudeVaultProfile(t *testing.T, name string, expiresIn time.Duration, withRefresh bool) {
	t.Helper()
	dir := vault.ProfilePath("claude", name)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatalf("mkdir vault profile: %v", err)
	}
	oauth := map[string]any{
		"accessToken": "access",
		"expiresAt":   time.Now().Add(expiresIn).UnixMilli(),
	}
	if withRefresh {
		oauth["refreshToken"] = "refresh"
	}
	payload, _ := json.Marshal(map[string]any{"claudeAiOauth": oauth})
	if err := os.WriteFile(filepath.Join(dir, ".credentials.json"), payload, 0600); err != nil {
		t.Fatalf("write credentials: %v", err)
	}
}

func TestValidateCursorRejectsAuthlessCanonicalFiles(t *testing.T) {
	for _, body := range []string{`{}`, `null`, `{"accessToken":" "}`, `{"refreshToken":"SYNTHETIC-ALIAS"}`} {
		t.Run(body, func(t *testing.T) {
			setupCursorHealthVault(t)
			writeNativeTestCredential(t, vault.BackupPath("cursor", "work", "auth.json"), body)
			writeNativeTestCredential(t, vault.BackupPath("cursor", "work", "cli-config.json"), `{"authInfo":{"email":"stale@example.invalid"}}`)
			results, err := runValidateJSON(t, "cursor")
			if err == nil || len(results) != 1 || results[0].Valid || results[0].LaunchUsable == nil || *results[0].LaunchUsable {
				t.Fatalf("validate accepted authless Cursor snapshot: %+v, %v", results, err)
			}
			output, err := runRobotCredentialCommand(t, robotValidateCmd, "cursor", "work")
			if err == nil || output.Success {
				t.Fatalf("robot validate accepted authless Cursor snapshot: %+v, %v", output, err)
			}
			var data RobotValidateData
			if err := json.Unmarshal(output.Data, &data); err != nil {
				t.Fatal(err)
			}
			if len(data.Profiles) != 1 || data.Profiles[0].Valid || data.Summary.Invalid != 1 {
				t.Fatalf("robot validity = %+v", data)
			}
		})
	}
}

// runValidateJSON invokes validate for the given tool and returns the parsed
// results plus the error returned to the caller.
func runValidateJSON(t *testing.T, tool string) ([]ValidationOutput, error) {
	t.Helper()

	// Capture stdout (outputJSON writes via fmt.Println to os.Stdout).
	oldStdout := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	validateJSON = true
	t.Cleanup(func() { validateJSON = false })

	var args []string
	if tool != "" {
		args = []string{tool}
	}
	err := runValidate(validateCmd, args)

	_ = w.Close()
	os.Stdout = oldStdout

	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 1024)
	for {
		n, rerr := r.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		if rerr != nil {
			break
		}
	}

	var results []ValidationOutput
	if jerr := json.Unmarshal(buf, &results); jerr != nil {
		t.Fatalf("validate output not valid JSON: %v; raw=%q", jerr, string(buf))
	}
	return results, err
}

// TestValidate_UsesVaultBackedProfiles verifies issue #23: validate reads the
// vault (the same source as backup/activate/ls), and issue #22: a refreshable
// expired access token is reported valid while a hard-expired credential
// without a refresh token is reported invalid.
func TestValidate_UsesVaultBackedProfiles(t *testing.T) {
	tmp := t.TempDir()
	oldVault := vault
	vault = authfile.NewVault(filepath.Join(tmp, "vault"))
	t.Cleanup(func() { vault = oldVault })

	// healthy: valid token, not expiring soon
	writeClaudeVaultProfile(t, "healthy", 48*time.Hour, true)
	// refreshable: access token expired but refresh token present
	writeClaudeVaultProfile(t, "refreshable", -1*time.Hour, true)
	// dead: expired and no refresh token
	writeClaudeVaultProfile(t, "dead", -1*time.Hour, false)
	// system profile must be skipped
	writeClaudeVaultProfile(t, "_original", 48*time.Hour, true)

	results, _ := runValidateJSON(t, "claude")

	got := map[string]ValidationOutput{}
	for _, r := range results {
		got[r.Profile] = r
	}

	if _, ok := got["_original"]; ok {
		t.Errorf("validate should skip system profiles, but included _original")
	}

	for _, name := range []string{"healthy", "refreshable", "dead"} {
		if _, ok := got[name]; !ok {
			t.Fatalf("validate did not include vault profile %q; got %+v", name, results)
		}
	}

	if !got["healthy"].Valid {
		t.Errorf("healthy profile should be valid: %+v", got["healthy"])
	}
	if !got["refreshable"].Valid {
		t.Errorf("refreshable (expired access + refresh token) profile should be valid: %+v", got["refreshable"])
	}
	if got["dead"].Valid {
		t.Errorf("hard-expired profile without refresh token should be invalid: %+v", got["dead"])
	}
}

// TestValidate_EmptyEncodesAsArray verifies issue #23's requirement that empty
// results encode as [] (not null) for easier agent parsing.
func TestValidate_EmptyEncodesAsArray(t *testing.T) {
	tmp := t.TempDir()
	oldVault := vault
	vault = authfile.NewVault(filepath.Join(tmp, "empty-vault"))
	t.Cleanup(func() { vault = oldVault })

	oldStdout := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	validateJSON = true
	t.Cleanup(func() { validateJSON = false })

	if err := runValidate(validateCmd, []string{"codex"}); err != nil {
		t.Fatalf("runValidate error: %v", err)
	}
	_ = w.Close()
	os.Stdout = oldStdout

	buf := make([]byte, 0, 256)
	tmpBuf := make([]byte, 256)
	for {
		n, rerr := r.Read(tmpBuf)
		if n > 0 {
			buf = append(buf, tmpBuf[:n]...)
		}
		if rerr != nil {
			break
		}
	}

	out := string(buf)
	if got := fmt.Sprintf("%s", out); got == "null\n" || got == "null" {
		t.Errorf("empty validate result should encode as [], got %q", out)
	}
}

func TestValidateCodexSavedCredentialMaterial(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		valid      bool
	}{
		{"empty object", `{}`, false},
		{"null", `null`, false},
		{"unknown mode", `{"auth_mode":"unknown","access_token":"SYNTHETIC"}`, false},
		{"refresh only", `{"refresh_token":"SYNTHETIC"}`, false},
		{"identity only", `{"tokens":{"id_token":"SYNTHETIC","account_id":"account"}}`, false},
		{"malformed", `{`, false},
		{"native oauth null optional fields", `{"auth_mode":"chatgpt","OPENAI_API_KEY":null,"tokens":{"access_token":"SYNTHETIC-ACCESS","refresh_token":"SYNTHETIC-REFRESH","id_token":null,"account_id":null},"last_refresh":null}`, true},
		{"native key null optional fields", `{"auth_mode":"apikey","OPENAI_API_KEY":"SYNTHETIC-KEY","tokens":null,"last_refresh":null}`, true},
		{"selected key expired oauth", `{"auth_mode":"apikey","OPENAI_API_KEY":"SYNTHETIC-KEY","tokens":{"access_token":"SYNTHETIC-OLD","expires_at":1}}`, true},
		{"selected key malformed oauth", `{"auth_mode":"apikey","OPENAI_API_KEY":"SYNTHETIC-KEY","tokens":123,"last_refresh":false}`, true},
		{"selected oauth leftover key", `{"auth_mode":"chatgpt","OPENAI_API_KEY":"SYNTHETIC-KEY","tokens":null}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := setupDoctorValidationStores(t)
			writeNativeTestCredential(t, vault.BackupPath("codex", "work", "auth.json"), tc.body)
			before, err := captureBackupTree(root)
			if err != nil {
				t.Fatal(err)
			}
			results, err := runValidateJSON(t, "codex")
			if len(results) != 1 || results[0].Valid != tc.valid || (err == nil) != tc.valid {
				t.Fatalf("saved Codex validation = %+v, %v; want valid=%v", results, err, tc.valid)
			}
			want := "fail"
			if tc.valid {
				want = "pass"
			}
			if check := doctorTokenChecksByName(t)["codex/work (vault)"]; check.Status != want {
				t.Errorf("doctor = %+v, want %s", check, want)
			}
			assertBackupTreeUnchanged(t, root, before)
		})
	}
}
