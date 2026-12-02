package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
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

func TestValidateSavedAgyGrantTracksCredentialReplacement(t *testing.T) {
	setupDoctorValidationStores(t)
	path := vault.BackupPath("agy", "work", "antigravity-oauth-token")
	expiry := time.Now().Add(-24 * time.Hour).UTC().Truncate(time.Second)
	for _, tc := range []struct {
		name, body string
		valid      bool
		renewable  bool
		deadline   time.Time
	}{
		{"expired access", fmt.Sprintf(`{"token":{"access_token":"synthetic-old","expiry":%q}}`, expiry.Format(time.RFC3339)), false, false, expiry},
		{"expired token alias", fmt.Sprintf(`{"token":{"token":"synthetic-alias","expiry":%q}}`, expiry.Format(time.RFC3339)), false, false, expiry},
		{"renewable", fmt.Sprintf(`{"token":{"access_token":"synthetic-new","refresh_token":"synthetic-refresh","expiry":%q}}`, expiry.Format(time.RFC3339)), true, true, expiry},
		{"legacy opaque", "synthetic-legacy-token", true, false, time.Time{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeNativeTestCredential(t, path, tc.body)
			stored, err := healthStore.GetProfile("agy", "work")
			if err != nil || stored == nil || !stored.TokenExpiresAt.Equal(tc.deadline) || stored.CredentialRenewable() != tc.renewable {
				t.Fatalf("rotation health = %+v, %v", stored, err)
			}
			results, err := runValidateJSON(t, "agy")
			if (err == nil) != tc.valid || len(results) != 1 || results[0].Valid != tc.valid {
				t.Fatalf("validate = %+v, %v", results, err)
			}
		})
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

	beforeJSON := validateJSON
	validateJSON = true
	defer func() { validateJSON = beforeJSON }()
	// runValidate writes through Cobra. A fresh command keeps this helper
	// independent of a writer left on the shared root by another test.
	var output bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&output)

	var args []string
	if tool != "" {
		args = []string{tool}
	}
	err := runValidate(cmd, args)

	var results []ValidationOutput
	if jerr := json.Unmarshal(output.Bytes(), &results); jerr != nil {
		t.Fatalf("validate output not valid JSON: %v; raw=%q", jerr, output.String())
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
	internal := []string{"_original", "_backup_saved", "_caam-vault-backup~saved", ".caam_import_partial", ".import_tmp_work_123", ".staged-profile", ".personal"}
	for _, name := range internal {
		writeClaudeVaultProfile(t, name, 48*time.Hour, true)
	}

	results, _ := runValidateJSON(t, "claude")

	got := map[string]ValidationOutput{}
	for _, r := range results {
		got[r.Profile] = r
	}

	for _, name := range internal {
		if _, ok := got[name]; ok {
			t.Errorf("bulk validation included internal entry %q", name)
		}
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

	results, err := runValidateJSON(t, "codex")
	if err != nil {
		t.Fatalf("runValidate error: %v", err)
	}
	if results == nil || len(results) != 0 {
		t.Errorf("empty validate result should encode as [], got %#v", results)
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

func runActiveValidationJSON(t *testing.T, ctx context.Context, timeout time.Duration, args ...string) ([]ValidationOutput, string, error) {
	t.Helper()
	beforeActive, beforeJSON, beforeTimeout := validateActive, validateJSON, validateTimeout
	validateActive, validateJSON, validateTimeout = true, true, timeout
	defer func() { validateActive, validateJSON, validateTimeout = beforeActive, beforeJSON, beforeTimeout }()
	var output bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetContext(ctx)
	cmd.SetOut(&output)
	err := runValidate(cmd, args)
	var results []ValidationOutput
	if decodeErr := json.Unmarshal(output.Bytes(), &results); decodeErr != nil {
		t.Fatalf("active validation output is not structured JSON: %v; output=%q; command error=%v", decodeErr, output.String(), err)
	}
	return results, output.String(), err
}

func TestActiveValidationHiddenProfilesRequireExplicitSelection(t *testing.T) {
	root := setupDoctorValidationStores(t)
	for _, name := range []string{"work", ".personal", "_caam-vault-backup~saved", ".caam_import_partial", ".import_tmp_work_123"} {
		writeNativeTestCredential(t, vault.BackupPath("codex", name, "auth.json"), fmt.Sprintf(`{"OPENAI_API_KEY":%q}`, "SYNTHETIC-"+name))
	}
	before, err := captureBackupTree(root)
	if err != nil {
		t.Fatal(err)
	}
	oldTransport := http.DefaultTransport
	oldActive, oldJSON, oldTimeout := validateActive, validateJSON, validateTimeout
	t.Cleanup(func() {
		http.DefaultTransport = oldTransport
		validateActive, validateJSON, validateTimeout = oldActive, oldJSON, oldTimeout
	})
	validateActive, validateJSON, validateTimeout = true, true, time.Second
	requests, expectedAuth := 0, ""
	http.DefaultTransport = quotaTestTransport(func(req *http.Request) (*http.Response, error) {
		requests++
		if req.Method != http.MethodGet || req.URL.Path != "/v1/models" || req.Header.Get("Authorization") != expectedAuth {
			t.Error("active validation probed an unselected credential")
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("{}"))}, nil
	})
	for _, robot := range []bool{false, true} {
		for _, tc := range []struct{ selection, want string }{
			{"", "work"}, {".personal", ".personal"},
			{"_caam-vault-backup~saved", ""}, {".caam_import_partial", ""}, {".import_tmp_work_123", ""},
		} {
			t.Run(fmt.Sprintf("robot=%t/selection=%s", robot, tc.selection), func(t *testing.T) {
				args := []string{"codex"}
				if tc.selection != "" {
					args = append(args, tc.selection)
				}
				expectedAuth = "Bearer SYNTHETIC-" + tc.want
				beforeRequests := requests
				var results []ValidationOutput
				var err error
				if robot {
					out, runErr := runRobotCredentialCommand(t, robotValidateCmd, append(args, "--active")...)
					err = runErr
					if err == nil {
						var data RobotValidateData
						if err := json.Unmarshal(out.Data, &data); err != nil {
							t.Fatal(err)
						}
						for _, result := range data.Profiles {
							results = append(results, result.ValidationOutput)
						}
					}
				} else {
					var output bytes.Buffer
					cmd := &cobra.Command{}
					cmd.SetOut(&output)
					err = runValidate(cmd, args)
					if err == nil {
						if err := json.Unmarshal(output.Bytes(), &results); err != nil {
							t.Fatal(err)
						}
					}
				}
				if tc.want == "" {
					if err == nil || requests != beforeRequests {
						t.Fatalf("private entry was inspected: requests=%d, error=%v", requests-beforeRequests, err)
					}
					return
				}
				if err != nil || len(results) != 1 || results[0].Profile != tc.want || !results[0].Valid || requests-beforeRequests != 1 {
					t.Fatalf("selected validation = %+v, error=%v, requests=%d; want only %q", results, err, requests-beforeRequests, tc.want)
				}
			})
		}
	}
	assertBackupTreeUnchanged(t, root, before)
}

func TestValidateActiveProbesSelectedSavedCredentialsWithoutMutation(t *testing.T) {
	for _, tc := range []struct {
		name, tool, file, body, host, path, credentialHeader, credentialValue, response string
		accessOnly                                                                      bool
	}{
		{
			name: "Codex OAuth", tool: "codex", file: "auth.json",
			body: `{"auth_mode":"chatgpt","tokens":{"access_token":"synthetic-saved-access","refresh_token":"synthetic-saved-refresh","account_id":"saved-workspace"}}`,
			host: "chatgpt.com", path: "/backend-api/wham/usage", credentialHeader: "Authorization", credentialValue: "Bearer synthetic-saved-access", response: `{}`, accessOnly: true,
		},
		{
			name: "Codex key", tool: "codex", file: "auth.json",
			body: `{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-saved-key","tokens":{"access_token":"synthetic-ignored-oauth"}}`,
			host: "api.openai.com", path: "/v1/models", credentialHeader: "Authorization", credentialValue: "Bearer synthetic-saved-key", response: `{}`,
		},
		{
			name: "Claude OAuth", tool: "claude", file: ".credentials.json",
			body: `{"claudeAiOauth":{"accessToken":"synthetic-saved-access","refreshToken":"synthetic-saved-refresh","expiresAt":4102444800000}}`,
			host: "api.anthropic.com", path: "/api/oauth/profile", credentialHeader: "Authorization", credentialValue: "Bearer synthetic-saved-access",
			response: `{"account":{"uuid":"test-account","email":"verified@example.invalid"},"organization":{"uuid":"test-org","name":"Test"}}`, accessOnly: true,
		},
		{
			name: "Claude key", tool: "claude", file: "settings.json", body: `{"env":{"ANTHROPIC_API_KEY":"synthetic-saved-key"}}`,
			host: "api.anthropic.com", path: "/v1/models", credentialHeader: "X-Api-Key", credentialValue: "synthetic-saved-key",
			response: `{"data":[{"id":"test-model","type":"model"}],"has_more":false,"first_id":"test-model","last_id":"test-model"}`,
		},
		{
			name: "Gemini OAuth", tool: "gemini", file: "oauth_creds.json",
			body: `{"access_token":"synthetic-saved-access","refresh_token":"synthetic-saved-refresh","expiry_date":4102444800000}`,
			host: "www.googleapis.com", path: "/oauth2/v2/userinfo", credentialHeader: "Authorization", credentialValue: "Bearer synthetic-saved-access", response: `{"id":"test-user","email":"verified@example.invalid"}`, accessOnly: true,
		},
		{
			name: "Gemini key", tool: "gemini", file: ".env", body: "GEMINI_API_KEY=synthetic-saved-key\n",
			host: "generativelanguage.googleapis.com", path: "/v1beta/models", credentialHeader: "X-Goog-Api-Key", credentialValue: "synthetic-saved-key", response: `{"models":[{"name":"models/test"}]}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := setupDoctorValidationStores(t)
			writeNativeTestCredential(t, vault.BackupPath(tc.tool, "work", tc.file), tc.body)
			// Same labels in other namespaces and ambient keys are deliberate
			// controls: only the selected saved credential may reach the provider.
			writeNativeTestCredential(t, filepath.Join(root, "profiles", tc.tool, "work", tc.file), "synthetic-isolated-secret")
			writeNativeTestCredential(t, filepath.Join(root, "live", tc.file), "synthetic-live-secret")
			for _, key := range []string{"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN", "GEMINI_API_KEY", "GOOGLE_API_KEY"} {
				t.Setenv(key, "synthetic-ambient-secret")
			}
			before, err := captureBackupTree(root)
			if err != nil {
				t.Fatal(err)
			}
			previousTransport := http.DefaultTransport
			defer func() { http.DefaultTransport = previousTransport }()
			requests := 0
			http.DefaultTransport = quotaTestTransport(func(req *http.Request) (*http.Response, error) {
				requests++
				if req.Method != http.MethodGet || req.Body != nil || req.URL.Scheme != "https" || req.URL.Host != tc.host || req.URL.Path != tc.path || req.Header.Get(tc.credentialHeader) != tc.credentialValue {
					t.Error("active validation did not send exactly the selected saved credential to its read-only provider endpoint")
				}
				if tc.name == "Codex OAuth" && req.Header.Get("ChatGPT-Account-Id") != "saved-workspace" {
					t.Error("Codex validation lost its saved account scope")
				}
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(tc.response))}, nil
			})
			results, raw, err := runActiveValidationJSON(t, context.Background(), time.Second, tc.tool, "work")
			if err != nil || len(results) != 1 {
				t.Fatalf("validation = %+v, %v", results, err)
			}
			got := results[0]
			if !got.Valid || got.Outcome != provider.VerificationAccepted || got.Method != "active" || got.Source != "vault" || got.Attempts != 1 || got.HTTPStatus != 200 || requests != 1 || got.AccessTokenOnly != tc.accessOnly {
				t.Fatalf("active result lost provider evidence: %+v; requests=%d", got, requests)
			}
			if got.RefreshDue != nil || got.LaunchUsable != nil || got.LoginRequired != nil {
				t.Fatalf("provider acceptance inferred credential lifecycle health: %+v", got)
			}
			if strings.Contains(raw, "synthetic-") || strings.Contains(raw, "fingerprint") {
				t.Fatal("active validation exposed a credential or internal credential fingerprint")
			}
			assertBackupTreeUnchanged(t, root, before)
		})
	}
}

func TestValidateActiveReportsUnconfirmedOutcomesAndContinues(t *testing.T) {
	root := setupDoctorValidationStores(t)
	writeNativeTestCredential(t, vault.BackupPath("claude", "rejected", ".credentials.json"), `{"claudeAiOauth":{"accessToken":"synthetic-denied","refreshToken":"synthetic-refresh","expiresAt":4102444800000}}`)
	writeNativeTestCredential(t, vault.BackupPath("codex", "accepted", "auth.json"), `{"OPENAI_API_KEY":"synthetic-key"}`)
	writeNativeTestCredential(t, vault.BackupPath("codex", "invalid", "auth.json"), `{`)
	writeNativeTestCredential(t, vault.BackupPath("codex", "_original", "auth.json"), `{"OPENAI_API_KEY":"synthetic-system"}`)
	writeNativeTestCredential(t, vault.BackupPath("grok", "unsupported", "auth.json"), `{"api_key":"synthetic-key"}`)
	before, err := captureBackupTree(root)
	if err != nil {
		t.Fatal(err)
	}
	previousTransport := http.DefaultTransport
	defer func() { http.DefaultTransport = previousTransport }()
	requests := 0
	http.DefaultTransport = quotaTestTransport(func(req *http.Request) (*http.Response, error) {
		requests++
		status := http.StatusOK
		if req.Header.Get("Authorization") == "Bearer synthetic-denied" {
			status = http.StatusUnauthorized
		}
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("synthetic-provider-secret"))}, nil
	})
	results, raw, err := runActiveValidationJSON(t, context.Background(), time.Second)
	if err == nil || len(results) != 4 || requests != 2 {
		t.Fatalf("mixed validation = %+v, %v; requests=%d", results, err, requests)
	}
	want := []string{provider.VerificationRejected, provider.VerificationAccepted, provider.VerificationInvalid, provider.VerificationUnsupported}
	for i, row := range results {
		if row.Outcome != want[i] || row.Valid != (want[i] == provider.VerificationAccepted) || row.Profile == "_original" {
			t.Fatalf("row %d = %+v, want %s", i, row, want[i])
		}
	}
	if strings.Contains(raw, "synthetic-") {
		t.Fatal("failed probe exposed request or response credentials")
	}
	assertBackupTreeUnchanged(t, root, before)
}

func TestValidateActiveInconclusiveIsNotCredentialRejection(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusTooManyRequests, http.StatusServiceUnavailable, http.StatusFound} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			root := setupDoctorValidationStores(t)
			writeClaudeVaultProfile(t, "work", time.Hour, true)
			before, err := captureBackupTree(root)
			if err != nil {
				t.Fatal(err)
			}
			previousTransport := http.DefaultTransport
			defer func() { http.DefaultTransport = previousTransport }()
			requests := 0
			http.DefaultTransport = quotaTestTransport(func(req *http.Request) (*http.Response, error) {
				requests++
				return &http.Response{StatusCode: status, Header: http.Header{"Location": []string{"https://untrusted.invalid/capture"}}, Body: io.NopCloser(strings.NewReader("synthetic-provider-secret"))}, nil
			})
			results, raw, err := runActiveValidationJSON(t, context.Background(), time.Second, "claude", "work")
			if err == nil || len(results) != 1 || results[0].Valid || results[0].Outcome != provider.VerificationInconclusive || results[0].HTTPStatus != status || requests != 1 {
				t.Fatalf("unavailable probe = %+v, %v; requests=%d", results, err, requests)
			}
			if results[0].LoginRequired != nil || results[0].LaunchUsable != nil || results[0].RefreshDue != nil || strings.Contains(raw, "synthetic-") {
				t.Fatalf("unavailable probe inferred grant health or exposed data: %+v", results)
			}
			assertBackupTreeUnchanged(t, root, before)
		})
	}
}

func TestValidateActiveDiscardsChangedVaultGeneration(t *testing.T) {
	for _, change := range []string{"credential", "metadata", "identical-directory-replacement"} {
		t.Run(change, func(t *testing.T) {
			setupDoctorValidationStores(t)
			dir := vault.ProfilePath("codex", "work")
			const original = `{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-selected-key"}`
			writeNativeTestCredential(t, filepath.Join(dir, "auth.json"), original)
			previousTransport := http.DefaultTransport
			defer func() { http.DefaultTransport = previousTransport }()
			http.DefaultTransport = quotaTestTransport(func(req *http.Request) (*http.Response, error) {
				switch change {
				case "credential":
					writeNativeTestCredential(t, filepath.Join(dir, "auth.json"), `{"OPENAI_API_KEY":"synthetic-replacement"}`)
				case "metadata":
					writeNativeTestCredential(t, filepath.Join(dir, "meta.json"), `{"account_id":"another-account"}`)
				default:
					if err := os.Rename(dir, dir+"-retained"); err != nil {
						t.Fatal(err)
					}
					writeNativeTestCredential(t, filepath.Join(dir, "auth.json"), original)
				}
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`))}, nil
			})
			results, _, err := runActiveValidationJSON(t, context.Background(), time.Second, "codex", "work")
			if err == nil || len(results) != 1 || results[0].Valid || results[0].Outcome != provider.VerificationChanged || results[0].LaunchUsable != nil || results[0].LoginRequired != nil {
				t.Fatalf("stale provider answer survived source replacement: %+v, %v", results, err)
			}
		})
	}
}

func TestValidateActiveTimeoutAndCancellationKeepJSON(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		t.Run(fmt.Sprintf("canceled=%v", canceled), func(t *testing.T) {
			root := setupDoctorValidationStores(t)
			writeNativeTestCredential(t, vault.BackupPath("codex", "work", "auth.json"), `{"OPENAI_API_KEY":"synthetic-selected-key"}`)
			before, err := captureBackupTree(root)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			previousTransport := http.DefaultTransport
			defer func() { http.DefaultTransport = previousTransport }()
			requests := 0
			http.DefaultTransport = quotaTestTransport(func(req *http.Request) (*http.Response, error) {
				requests++
				if canceled {
					cancel()
				}
				<-req.Context().Done()
				return nil, req.Context().Err()
			})
			started := time.Now()
			results, _, err := runActiveValidationJSON(t, ctx, 20*time.Millisecond, "codex", "work")
			if err == nil || len(results) != 1 || results[0].Valid || results[0].Outcome != provider.VerificationInconclusive || requests != 1 || time.Since(started) > 2*time.Second {
				t.Fatalf("unbounded/interrupted validation: %+v, %v; requests=%d", results, err, requests)
			}
			wantCode := "verification_timeout"
			if canceled {
				wantCode = "verification_canceled"
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("command lost cancellation error: %v", err)
				}
			}
			if results[0].Code != wantCode {
				t.Fatalf("interruption code = %s, want %s", results[0].Code, wantCode)
			}
			assertBackupTreeUnchanged(t, root, before)
		})
	}
}

func TestValidateActiveExpiredRenewableGrantIsNotAcceptedOrRevoked(t *testing.T) {
	for _, tool := range []string{"claude", "codex", "gemini"} {
		t.Run(tool, func(t *testing.T) {
			setupDoctorValidationStores(t)
			switch tool {
			case "claude":
				writeClaudeVaultProfile(t, "work", -time.Hour, true)
			case "codex":
				writeCodexVaultAuth(t, vault.BasePath(), "work", "synthetic-refresh", time.Now().Add(-time.Hour))
			case "gemini":
				writeNativeTestCredential(t, vault.BackupPath(tool, "work", "oauth_creds.json"), `{"access_token":"synthetic-expired","refresh_token":"synthetic-refresh","expiry_date":1000}`)
			}
			previousTransport := http.DefaultTransport
			defer func() { http.DefaultTransport = previousTransport }()
			requests := 0
			http.DefaultTransport = quotaTestTransport(func(*http.Request) (*http.Response, error) {
				requests++
				return &http.Response{StatusCode: http.StatusUnauthorized, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`))}, nil
			})
			outcome, attempts := provider.VerificationInconclusive, 0
			if tool == "codex" {
				outcome, attempts = provider.VerificationRejected, 1
			}
			results, _, err := runActiveValidationJSON(t, context.Background(), time.Second, tool, "work")
			if err == nil || len(results) != 1 || results[0].Valid || results[0].Outcome != outcome || results[0].Code != "access_token_expired" || results[0].Attempts != attempts || requests != attempts || results[0].LoginRequired != nil || results[0].LaunchUsable != nil || results[0].RefreshDue != nil {
				t.Fatalf("expired renewable grant was accepted or its health inferred: %+v, %v; requests=%d", results, err, requests)
			}
			var output bytes.Buffer
			if err := outputHuman(&output, results); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(output.String(), outcome) || !strings.Contains(output.String(), "0 provider accepted, 1 not confirmed") || strings.Contains(output.String(), "1 invalid") {
				t.Fatalf("human output confused provider acceptance with grant validity: %q", output.String())
			}
		})
	}
}

func TestValidateActiveAccessAcceptanceDoesNotRewriteRefreshRejection(t *testing.T) {
	root := setupDoctorValidationStores(t)
	data := writeCodexVaultAuth(t, vault.BasePath(), "work", "synthetic-revoked-refresh", time.Now().Add(time.Hour))
	if err := healthStore.RecordProviderVerification("codex", "work", health.ProviderVerification{
		Reason: "refresh_token_reused", Fingerprint: health.CodexCredentialFingerprint(data),
	}); err != nil {
		t.Fatal(err)
	}
	before, err := captureBackupTree(root)
	if err != nil {
		t.Fatal(err)
	}
	previousTransport := http.DefaultTransport
	defer func() { http.DefaultTransport = previousTransport }()
	http.DefaultTransport = quotaTestTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`))}, nil
	})
	results, _, err := runActiveValidationJSON(t, context.Background(), time.Second, "codex", "work")
	if err != nil || len(results) != 1 || !results[0].Valid || !results[0].AccessTokenOnly || results[0].LoginRequired != nil || results[0].LaunchUsable != nil || results[0].RefreshDue != nil {
		t.Fatalf("access-only acceptance inferred refresh-grant health: %+v, %v", results, err)
	}
	assertBackupTreeUnchanged(t, root, before)
}

func TestValidateCommandStartupDoesNotMigrateLegacyData(t *testing.T) {
	root := t.TempDir()
	t.Setenv("CAAM_HOME", filepath.Join(root, "configured"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(root, "legacy-data"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "legacy-config"))
	previousVault, previousHealth := vault, healthStore
	previousActive, previousJSON := validateActive, validateJSON
	t.Cleanup(func() {
		vault, healthStore = previousVault, previousHealth
		validateActive, validateJSON = previousActive, previousJSON
	})
	vault, healthStore = nil, nil
	validateActive, validateJSON = false, true
	selectedVault := authfile.DefaultVaultPath()
	writeNativeTestCredential(t, filepath.Join(selectedVault, "codex", "work", "auth.json"), `{"OPENAI_API_KEY":"synthetic-selected-key"}`)
	writeNativeTestCredential(t, filepath.Join(root, "legacy-data", "caam", "legacy-sentinel"), "synthetic-legacy-data")
	writeNativeTestCredential(t, filepath.Join(root, "legacy-data", "caam", "vault", "codex", "legacy", "auth.json"), `{"OPENAI_API_KEY":"synthetic-legacy-key"}`)
	before, err := captureBackupTree(root)
	if err != nil {
		t.Fatal(err)
	}
	if validateCmd.PersistentPreRunE == nil {
		t.Fatal("validate must override writable root initialization")
	}
	// Dispatch through Cobra using the production hooks and handler. The
	// command-local hook must override the real root startup hook.
	command := &cobra.Command{
		Use:               "caam",
		SilenceErrors:     true,
		SilenceUsage:      true,
		PersistentPreRunE: rootCmd.PersistentPreRunE,
	}
	command.AddCommand(&cobra.Command{
		Use:               validateCmd.Use,
		Args:              validateCmd.Args,
		PersistentPreRunE: validateCmd.PersistentPreRunE,
		RunE:              validateCmd.RunE,
	})
	var output bytes.Buffer
	command.SetOut(&output)
	command.SetErr(&output)
	command.SetArgs([]string{"validate", "codex", "work"})
	if err := command.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("validate startup: %v; output=%q", err, output.String())
	}
	var results []ValidationOutput
	if err := json.Unmarshal(output.Bytes(), &results); err != nil {
		t.Fatalf("validate startup contaminated JSON: %v; output=%q", err, output.String())
	}
	if len(results) != 1 || results[0].Provider != "codex" || results[0].Profile != "work" || !results[0].Valid || results[0].Method != "passive" {
		t.Fatalf("validate startup used the wrong credential source: %+v", results)
	}
	if vault == nil || vault.BasePath() != selectedVault || healthStore == nil {
		t.Fatal("validate startup did not initialize its read-only stores")
	}
	assertBackupTreeUnchanged(t, root, before)
}
