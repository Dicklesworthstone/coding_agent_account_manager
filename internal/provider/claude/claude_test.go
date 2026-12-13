package claude

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/claudesettings"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/keychain"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/testutil"
)

type claudeVerificationTestTransport func(*http.Request) (*http.Response, error)

func (f claudeVerificationTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func setClaudeVerificationTestTransport(t *testing.T, f claudeVerificationTestTransport) {
	t.Helper()
	original := http.DefaultTransport
	http.DefaultTransport = f
	t.Cleanup(func() { http.DefaultTransport = original })
}

func claudeVerificationTestGrant(t *testing.T, expires time.Time) []byte {
	t.Helper()
	data, err := json.Marshal(map[string]any{"claudeAiOauth": map[string]any{
		"accessToken": "synthetic-selected-access", "refreshToken": "synthetic-selected-refresh", "expiresAt": expires.UnixMilli(),
	}})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

const claudeVerificationProfileResponse = `{"account":{"uuid":"test-account","email":"verified@example.invalid"},"organization":{"uuid":"test-org","name":"Test"}}`
const claudeVerificationModelsResponse = `{"data":[{"id":"test-model","type":"model"}],"has_more":false,"first_id":"test-model","last_id":"test-model"}`

func TestClaudeVerificationUsesReadOnlyProviderResponses(t *testing.T) {
	for _, mode := range []provider.AuthMode{provider.AuthModeOAuth, provider.AuthModeAPIKey} {
		for _, tc := range []struct {
			name    string
			status  int
			body    string
			outcome string
		}{
			{"accepted", http.StatusOK, "", provider.VerificationAccepted},
			{"rejected", http.StatusUnauthorized, "synthetic-provider-secret", provider.VerificationRejected},
			{"forbidden", http.StatusForbidden, "synthetic-provider-secret", provider.VerificationInconclusive},
			{"rate limited", http.StatusTooManyRequests, "synthetic-provider-secret", provider.VerificationInconclusive},
			{"unavailable", http.StatusServiceUnavailable, "synthetic-provider-secret", provider.VerificationInconclusive},
			{"redirect", http.StatusFound, "", provider.VerificationInconclusive},
			{"malformed response", http.StatusOK, `{}`, provider.VerificationInconclusive},
			{"oversized response", http.StatusOK, strings.Repeat("x", identity.MaxClaudeIdentityBytes+1), provider.VerificationInconclusive},
			{"transport failure", 0, "", provider.VerificationInconclusive},
		} {
			t.Run(string(mode)+"/"+tc.name, func(t *testing.T) {
				dir := t.TempDir()
				filename := ".credentials.json"
				data := claudeVerificationTestGrant(t, time.Now().Add(time.Hour))
				if mode == provider.AuthModeAPIKey {
					filename = "settings.json"
					data = []byte(`{"env":{"ANTHROPIC_API_KEY":"synthetic-selected-key"}}`)
				}
				path := filepath.Join(dir, filename)
				writeClaudeLifecycleJSON(t, path, string(data))
				before, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				for _, key := range []string{"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_SECURESTORAGE_CONFIG_DIR"} {
					t.Setenv(key, "synthetic-ambient-secret")
				}
				requests := 0
				setClaudeVerificationTestTransport(t, func(req *http.Request) (*http.Response, error) {
					requests++
					if req.Method != http.MethodGet || req.Body != nil || req.URL.Scheme != "https" || req.URL.Host != "api.anthropic.com" || !strings.Contains(req.UserAgent(), "coding_agent_account_manager") {
						t.Errorf("verification did not use the fixed read-only endpoint")
					}
					if mode == provider.AuthModeOAuth {
						if req.URL.Path != "/api/oauth/profile" || req.Header.Get("Authorization") != "Bearer synthetic-selected-access" || req.Header.Get("anthropic-beta") != "oauth-2025-04-20" || req.Header.Get("X-Api-Key") != "" {
							t.Error("OAuth verification used an unselected credential or endpoint")
						}
					} else if req.URL.Path != "/v1/models" || req.URL.Query().Get("limit") != "1" || req.Header.Get("X-Api-Key") != "synthetic-selected-key" || req.Header.Get("Authorization") != "" || req.Header.Get("anthropic-version") == "" {
						t.Error("API-key verification used an unselected credential or inference endpoint")
					}
					if tc.status == 0 {
						return nil, errors.New("transport diagnostic containing synthetic-selected-access and synthetic-ambient-secret")
					}
					body := tc.body
					if tc.name == "accepted" {
						body = claudeVerificationProfileResponse
						if mode == provider.AuthModeAPIKey {
							body = claudeVerificationModelsResponse
						}
					}
					return &http.Response{StatusCode: tc.status, Header: http.Header{"Location": []string{"https://untrusted.invalid/credential"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
				})
				result, err := VerifyCredentialDirectory(context.Background(), dir)
				if err != nil || result == nil || result.Outcome != tc.outcome || result.Attempts != 1 || requests != 1 || result.StatusCode != tc.status || result.AuthMode != mode || result.CheckedAt.IsZero() {
					t.Fatalf("active verification = %+v, %v, requests=%d", result, err, requests)
				}
				if mode == provider.AuthModeOAuth {
					info, err := health.ParseClaudeCredentialExpiry(path, data)
					if err != nil || result.Fingerprint != info.Fingerprint || !result.HasRefreshToken || !result.AccessTokenOnly || result.ExpiresAt.IsZero() {
						t.Fatalf("verification lost captured OAuth evidence: %+v, %v", result, err)
					}
				} else if len(result.Fingerprint) != 64 || result.AccessTokenOnly || result.HasRefreshToken || !result.ExpiresAt.IsZero() {
					t.Fatalf("API key inherited OAuth evidence: %+v", result)
				}
				encoded, _ := json.Marshal(result)
				if strings.Contains(string(encoded), "synthetic-") {
					t.Fatalf("verification exposed credential or provider data: %s", encoded)
				}
				after, statErr := os.Stat(path)
				got, readErr := os.ReadFile(path)
				entries, listErr := os.ReadDir(dir)
				if statErr != nil || readErr != nil || listErr != nil || len(entries) != 1 || !bytes.Equal(got, data) || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
					t.Fatal("read-only verification changed or supplemented the saved source")
				}
			})
		}
	}
}

func TestClaudeVerificationRefusesUnsupportedSourcesBeforeNetwork(t *testing.T) {
	grant := string(claudeVerificationTestGrant(t, time.Now().Add(time.Hour)))
	expired := string(claudeVerificationTestGrant(t, time.Now().Add(-time.Hour)))
	for _, tc := range []struct {
		name    string
		files   map[string]string
		outcome string
	}{
		{"expired renewable grant", map[string]string{".credentials.json": expired}, provider.VerificationInconclusive},
		{"malformed primary", map[string]string{".credentials.json": `{`, ".claude.json": `{"oauthToken":"ignored-access"}`}, provider.VerificationInvalid},
		{"helper", map[string]string{"settings.json": `{"apiKeyHelper":"synthetic-helper-command"}`}, provider.VerificationUnsupported},
		{"ambient key only", map[string]string{"settings.json": `{}`}, provider.VerificationUnsupported},
		{"legacy OAuth", map[string]string{"auth.json": `{"access_token":"synthetic-legacy"}`}, provider.VerificationUnsupported},
		{"securestorage empty", map[string]string{".credentials.json": grant, "settings.json": `{"env":{"CLAUDE_SECURESTORAGE_CONFIG_DIR":""}}`}, provider.VerificationUnsupported},
		{"securestorage legacy", map[string]string{".credentials.json": grant, ".claude.json": `{"env":{"claude_securestorage_config_dir":"synthetic-other-store"}}`}, provider.VerificationUnsupported},
		{"custom OAuth endpoint", map[string]string{".credentials.json": grant, "settings.json": `{"env":{"ANTHROPIC_BASE_URL":"https://untrusted.invalid"}}`}, provider.VerificationUnsupported},
		{"cloud backend", map[string]string{".credentials.json": grant, "settings.json": `{"env":{"CLAUDE_CODE_USE_BEDROCK":"true"}}`}, provider.VerificationUnsupported},
		{"stored bearer override", map[string]string{".credentials.json": grant, "settings.json": `{"env":{"ANTHROPIC_AUTH_TOKEN":"synthetic-other-access"}}`}, provider.VerificationUnsupported},
		{"key plus OAuth cache", map[string]string{".credentials.json": grant, "settings.json": `{"env":{"ANTHROPIC_API_KEY":"synthetic-key"}}`}, provider.VerificationUnsupported},
		{"custom API endpoint", map[string]string{"settings.json": `{"env":{"ANTHROPIC_API_KEY":"synthetic-key","ANTHROPIC_BASE_URL":"https://untrusted.invalid"}}`}, provider.VerificationUnsupported},
		{"API securestorage override", map[string]string{"settings.json": `{"env":{"ANTHROPIC_API_KEY":"synthetic-key","CLAUDE_SECURESTORAGE_CONFIG_DIR":""}}`}, provider.VerificationUnsupported},
		{"API workspace override", map[string]string{"settings.json": `{"env":{"ANTHROPIC_API_KEY":"synthetic-key","ANTHROPIC_WORKSPACE_ID":"synthetic-workspace"}}`}, provider.VerificationUnsupported},
		{"conflicting keys", map[string]string{"settings.json": `{"apiKey":"synthetic-one","env":{"ANTHROPIC_API_KEY":"synthetic-two"}}`}, provider.VerificationInvalid},
		{"malformed metadata", map[string]string{".credentials.json": grant, "meta.json": `{`}, provider.VerificationInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, body := range tc.files {
				writeClaudeLifecycleJSON(t, filepath.Join(dir, name), body)
			}
			t.Setenv("ANTHROPIC_API_KEY", "synthetic-ambient-key")
			t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "synthetic-ambient-access")
			requests := 0
			setClaudeVerificationTestTransport(t, func(*http.Request) (*http.Response, error) {
				requests++
				return nil, errors.New("unexpected provider request")
			})
			result, err := VerifyCredentialDirectory(context.Background(), dir)
			if err != nil || result == nil || result.Outcome != tc.outcome || result.Attempts != 0 || requests != 0 || result.Error == "" {
				t.Fatalf("unsafe preflight = %+v, %v, requests=%d", result, err, requests)
			}
			for name, body := range tc.files {
				if after, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(after) != body {
					t.Fatalf("preflight changed %s: %v", name, err)
				}
			}
			encoded, _ := json.Marshal(result)
			if strings.Contains(string(encoded), "synthetic-") {
				t.Fatalf("preflight exposed a selector or credential: %s", encoded)
			}
		})
	}
}

func TestClaudeVerificationRejectsSourceChanges(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusUnauthorized} {
		for _, change := range []string{"token", "settings", "metadata", "directory"} {
			t.Run(fmt.Sprintf("%d/%s", status, change), func(t *testing.T) {
				dir := filepath.Join(t.TempDir(), "selected")
				data := claudeVerificationTestGrant(t, time.Now().Add(time.Hour))
				path := filepath.Join(dir, ".credentials.json")
				writeClaudeLifecycleJSON(t, path, string(data))
				setClaudeVerificationTestTransport(t, func(req *http.Request) (*http.Response, error) {
					switch change {
					case "token":
						writeClaudeLifecycleJSON(t, path, `{"claudeAiOauth":{"accessToken":"synthetic-selected-access","refreshToken":"synthetic-new-refresh"}}`)
					case "settings":
						writeClaudeLifecycleJSON(t, filepath.Join(dir, "settings.json"), `{"env":{"CLAUDE_SECURESTORAGE_CONFIG_DIR":""}}`)
					case "metadata":
						writeClaudeLifecycleJSON(t, filepath.Join(dir, "meta.json"), `{}`)
					case "directory":
						if err := os.Rename(dir, dir+"-previous"); err != nil {
							t.Fatal(err)
						}
						writeClaudeLifecycleJSON(t, path, string(data))
					}
					return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(claudeVerificationProfileResponse))}, nil
				})
				result, err := VerifyCredentialDirectory(context.Background(), dir)
				if err != nil || result == nil || result.Outcome != provider.VerificationChanged || result.Attempts != 1 || result.Code != "credential_changed" {
					t.Fatalf("old response became current credential evidence: %+v, %v", result, err)
				}
			})
		}
	}
}

func TestClaudeVerificationPreservesRecordedIdentity(t *testing.T) {
	for _, scenario := range []string{"same owner", "provider owner conflict", "replaced grant", "conflicting caches"} {
		t.Run(scenario, func(t *testing.T) {
			dir := t.TempDir()
			data := claudeVerificationTestGrant(t, time.Now().Add(time.Hour))
			writeClaudeLifecycleJSON(t, filepath.Join(dir, ".credentials.json"), string(data))
			fingerprint, err := identity.ClaudeCredentialFingerprint(data)
			if err != nil {
				t.Fatal(err)
			}
			binding := identity.ClaudeIdentityBinding{
				Identity:              identity.Identity{Provider: "claude", AccountID: "test-account", OrganizationID: "test-org", Verified: true},
				CredentialFingerprint: fingerprint, VerifiedAt: time.Now().Add(-time.Minute),
			}
			if scenario == "replaced grant" {
				binding.CredentialFingerprint = strings.Repeat("a", 64)
			}
			metadata, err := json.Marshal(map[string]any{"claude_identity": binding})
			if err != nil {
				t.Fatal(err)
			}
			writeClaudeLifecycleJSON(t, filepath.Join(dir, "meta.json"), string(metadata))
			if scenario == "conflicting caches" {
				binding.Identity.OrganizationID = "different-org"
				cache, err := json.Marshal(map[string]any{"claude_identity": binding})
				if err != nil {
					t.Fatal(err)
				}
				writeClaudeLifecycleJSON(t, filepath.Join(dir, identity.ClaudeIdentityCacheFile), string(cache))
			}
			requests := 0
			setClaudeVerificationTestTransport(t, func(*http.Request) (*http.Response, error) {
				requests++
				body := claudeVerificationProfileResponse
				if scenario == "provider owner conflict" {
					body = `{"account":{"uuid":"test-account"},"organization":{"uuid":"different-org"}}`
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			result, err := VerifyCredentialDirectory(context.Background(), dir)
			want, attempts := provider.VerificationAccepted, 1
			switch scenario {
			case "provider owner conflict":
				want = provider.VerificationInvalid
			case "replaced grant":
				want, attempts = provider.VerificationChanged, 0
			case "conflicting caches":
				want, attempts = provider.VerificationInvalid, 0
			}
			if err != nil || result == nil || result.Outcome != want || result.Attempts != attempts || requests != attempts {
				t.Fatalf("saved ownership boundary = %+v, %v, requests=%d", result, err, requests)
			}
			if got, err := os.ReadFile(filepath.Join(dir, "meta.json")); err != nil || !bytes.Equal(got, metadata) {
				t.Fatal("active verification repaired or relabeled saved ownership")
			}
		})
	}
}

func TestClaudeVerificationRejectsOversizedAndAliasedFiles(t *testing.T) {
	for _, name := range []string{".credentials.json", "settings.json", "meta.json"} {
		t.Run("oversized/"+name, func(t *testing.T) {
			dir := t.TempDir()
			writeClaudeLifecycleJSON(t, filepath.Join(dir, ".credentials.json"), string(claudeVerificationTestGrant(t, time.Now().Add(time.Hour))))
			path := filepath.Join(dir, name)
			f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0600)
			if err != nil {
				t.Fatal(err)
			}
			limit := authfile.CredentialFileSizeLimit("claude", name)
			if name == "meta.json" {
				limit = identity.MaxClaudeIdentityBytes
			}
			if err := f.Truncate(limit + 1); err != nil {
				f.Close()
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			requests := 0
			setClaudeVerificationTestTransport(t, func(*http.Request) (*http.Response, error) {
				requests++
				return nil, errors.New("unexpected provider request")
			})
			result, err := VerifyCredentialDirectory(context.Background(), dir)
			if err != nil || result == nil || result.Outcome != provider.VerificationInvalid || requests != 0 {
				t.Fatalf("oversized source was probed: %+v, %v", result, err)
			}
		})
	}
	t.Run("symlink", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlink creation requires additional Windows permissions")
		}
		dir := t.TempDir()
		other := filepath.Join(t.TempDir(), ".credentials.json")
		writeClaudeLifecycleJSON(t, other, string(claudeVerificationTestGrant(t, time.Now().Add(time.Hour))))
		if err := os.Symlink(other, filepath.Join(dir, ".credentials.json")); err != nil {
			t.Fatal(err)
		}
		setClaudeVerificationTestTransport(t, func(*http.Request) (*http.Response, error) {
			t.Error("verification sent an aliased credential")
			return nil, errors.New("unexpected provider request")
		})
		result, err := VerifyCredentialDirectory(context.Background(), dir)
		if err != nil || result == nil || result.Outcome != provider.VerificationInvalid || result.Attempts != 0 {
			t.Fatalf("aliased credential accepted: %+v, %v", result, err)
		}
	})
}

func TestClaudeVerificationCancellationRetainsAttemptEvidence(t *testing.T) {
	for _, apiKey := range []bool{false, true} {
		for _, beforeRequest := range []bool{false, true} {
			t.Run(fmt.Sprintf("key=%t/before=%t", apiKey, beforeRequest), func(t *testing.T) {
				dir := t.TempDir()
				if apiKey {
					writeClaudeLifecycleJSON(t, filepath.Join(dir, "settings.json"), `{"env":{"ANTHROPIC_API_KEY":"synthetic-key"}}`)
				} else {
					writeClaudeLifecycleJSON(t, filepath.Join(dir, ".credentials.json"), string(claudeVerificationTestGrant(t, time.Now().Add(time.Hour))))
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if beforeRequest {
					cancel()
				}
				setClaudeVerificationTestTransport(t, func(req *http.Request) (*http.Response, error) {
					cancel()
					<-req.Context().Done()
					return nil, req.Context().Err()
				})
				result, err := VerifyCredentialDirectory(ctx, dir)
				attempts := 1
				if beforeRequest {
					attempts = 0
				}
				if !errors.Is(err, context.Canceled) || result == nil || result.Outcome != provider.VerificationInconclusive || result.Attempts != attempts {
					t.Fatalf("cancellation lost attempt evidence: %+v, %v", result, err)
				}
			})
		}
	}
}

func TestClaudeActiveValidationUsesSelectedProfileWithoutLaunching(t *testing.T) {
	for _, scenario := range []string{"XDG", "legacy", "expired XDG", "malformed XDG", "API profile with OAuth cache", "layout replaced", "profile metadata replaced"} {
		t.Run(scenario, func(t *testing.T) {
			_, prof := claudeLifecycleFixture(t)
			selected := claudeXDGCredentialsPathForProfile(prof)
			grant := claudeVerificationTestGrant(t, time.Now().Add(time.Hour))
			want, attempts := provider.VerificationAccepted, 1
			if scenario == "legacy" || scenario == "layout replaced" {
				selected = filepath.Join(claudeLegacyDirForProfile(prof), ".credentials.json")
			} else {
				writeClaudeLifecycleJSON(t, filepath.Join(claudeLegacyDirForProfile(prof), ".credentials.json"), `{"claudeAiOauth":{"accessToken":"synthetic-ignored-access","refreshToken":"synthetic-ignored-refresh"}}`)
			}
			switch scenario {
			case "expired XDG":
				grant = claudeVerificationTestGrant(t, time.Now().Add(-time.Hour))
				want, attempts = provider.VerificationInconclusive, 0
			case "malformed XDG":
				grant = []byte(`{`)
				want, attempts = provider.VerificationInvalid, 0
			case "API profile with OAuth cache":
				prof.AuthMode = string(provider.AuthModeAPIKey)
				want, attempts = provider.VerificationUnsupported, 0
			case "layout replaced":
				want = provider.VerificationChanged
			case "profile metadata replaced":
				writeClaudeLifecycleJSON(t, filepath.Join(prof.BasePath, "profile.json"), `{"provider":"claude","name":"isolated","auth_mode":"api-key"}`)
				want, attempts = provider.VerificationChanged, 0
			}
			writeClaudeLifecycleJSON(t, selected, string(grant))
			t.Setenv("ANTHROPIC_API_KEY", "synthetic-ambient-key")
			t.Setenv("CLAUDE_SECURESTORAGE_CONFIG_DIR", "synthetic-ambient-store")
			requests := 0
			setClaudeVerificationTestTransport(t, func(req *http.Request) (*http.Response, error) {
				requests++
				if req.Header.Get("Authorization") != "Bearer synthetic-selected-access" {
					t.Error("active validation borrowed an ignored or ambient login")
				}
				if scenario == "layout replaced" {
					writeClaudeLifecycleJSON(t, claudeXDGCredentialsPathForProfile(prof), `{"claudeAiOauth":{"accessToken":"synthetic-new-access","refreshToken":"synthetic-new-refresh"}}`)
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(claudeVerificationProfileResponse))}, nil
			})
			verification, err := New().VerifyCredential(context.Background(), prof)
			if err != nil || verification == nil || verification.Outcome != want || verification.Attempts != attempts || requests != attempts {
				t.Fatalf("profile verification = %+v, %v, requests=%d", verification, err, requests)
			}
			if after, err := os.ReadFile(selected); err != nil || !bytes.Equal(after, grant) {
				t.Fatal("active validation refreshed or rewrote selected credentials")
			}
			if os.Getenv("ANTHROPIC_API_KEY") != "synthetic-ambient-key" || os.Getenv("CLAUDE_SECURESTORAGE_CONFIG_DIR") != "synthetic-ambient-store" {
				t.Fatal("active validation changed the caller environment")
			}
		})
	}
}

func TestClaudeValidateTokenActiveRequiresProviderAcceptance(t *testing.T) {
	for _, scenario := range []string{"accepted", "unavailable", "expired", "helper"} {
		t.Run(scenario, func(t *testing.T) {
			_, prof := claudeLifecycleFixture(t)
			path := claudeXDGCredentialsPathForProfile(prof)
			if scenario == "helper" {
				prof.AuthMode = string(provider.AuthModeAPIKey)
				writeClaudeLifecycleJSON(t, filepath.Join(claudeConfigDirForProfile(prof), "settings.json"), `{"apiKeyHelper":"synthetic-helper-command"}`)
			} else {
				expires := time.Now().Add(time.Hour)
				if scenario == "expired" {
					expires = time.Now().Add(-time.Hour)
				}
				writeClaudeLifecycleJSON(t, path, string(claudeVerificationTestGrant(t, expires)))
			}
			requests := 0
			setClaudeVerificationTestTransport(t, func(*http.Request) (*http.Response, error) {
				requests++
				status := http.StatusOK
				if scenario == "unavailable" {
					status = http.StatusTooManyRequests
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(claudeVerificationProfileResponse))}, nil
			})
			result, err := New().ValidateToken(context.Background(), prof, false)
			method, attempts := "active", 1
			if scenario == "expired" || scenario == "helper" {
				method, attempts = "passive", 0
			}
			if err != nil || result == nil || result.Valid != (scenario == "accepted") || result.Method != method || requests != attempts {
				t.Fatalf("active request falsely claimed validation: %+v, %v, requests=%d", result, err, requests)
			}
		})
	}
}

func TestClaudeActiveVerificationBoundsAndGuardsNativeSelection(t *testing.T) {
	for _, scenario := range []string{"oversized selected settings", "oversized ignored settings", "ignored securestorage override", "conflicting accounts", "legacy token selector", "API key XDG", "API key legacy"} {
		t.Run(scenario, func(t *testing.T) {
			_, prof := claudeLifecycleFixture(t)
			xdg, legacy := claudeConfigDirForProfile(prof), claudeLegacyDirForProfile(prof)
			grant := claudeVerificationTestGrant(t, time.Now().Add(time.Hour))
			want, attempts := provider.VerificationInvalid, 0
			apiKey := strings.HasPrefix(scenario, "API key")
			if apiKey {
				prof.AuthMode = string(provider.AuthModeAPIKey)
				dir := xdg
				if scenario == "API key legacy" {
					dir = legacy
				}
				writeClaudeLifecycleJSON(t, filepath.Join(dir, "settings.json"), `{"env":{"ANTHROPIC_API_KEY":"synthetic-selected-key"}}`)
				want, attempts = provider.VerificationAccepted, 1
			} else {
				writeClaudeLifecycleJSON(t, filepath.Join(xdg, ".credentials.json"), string(grant))
			}
			switch scenario {
			case "oversized selected settings", "oversized ignored settings":
				dir := xdg
				if scenario == "oversized ignored settings" {
					dir = legacy
				}
				path := filepath.Join(dir, "settings.json")
				writeClaudeLifecycleJSON(t, path, `{}`)
				if err := os.Truncate(path, authfile.CredentialFileSizeLimit("claude", "settings.json")+1); err != nil {
					t.Fatal(err)
				}
			case "ignored securestorage override":
				writeClaudeLifecycleJSON(t, filepath.Join(legacy, "settings.json"), `{"env":{"CLAUDE_SECURESTORAGE_CONFIG_DIR":""}}`)
			case "conflicting accounts":
				writeClaudeLifecycleJSON(t, filepath.Join(legacy, ".credentials.json"), string(grant))
				writeClaudeLifecycleJSON(t, filepath.Join(xdg, ".claude.json"), `{"oauthAccount":{"accountUuid":"xdg-account"}}`)
				writeClaudeLifecycleJSON(t, filepath.Join(legacy, ".claude.json"), `{"oauthAccount":{"accountUuid":"legacy-account"}}`)
			case "legacy token selector":
				writeClaudeLifecycleJSON(t, filepath.Join(xdg, ".claude.json"), `{"oauthToken":"synthetic-other-token"}`)
				want = provider.VerificationUnsupported
			}
			requests := 0
			setClaudeVerificationTestTransport(t, func(req *http.Request) (*http.Response, error) {
				requests++
				if !apiKey || req.Header.Get("X-Api-Key") != "synthetic-selected-key" || req.Header.Get("Authorization") != "" {
					t.Error("native selection used an unsupported or different credential")
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(claudeVerificationModelsResponse))}, nil
			})
			result, err := New().VerifyCredential(context.Background(), prof)
			if err != nil || result == nil || result.Outcome != want || result.Attempts != attempts || requests != attempts {
				t.Fatalf("bounded native selection = %+v, %v, requests=%d", result, err, requests)
			}
		})
	}
}

// =============================================================================
// Provider Factory Tests
// =============================================================================

func TestNew(t *testing.T) {
	p := New()
	if p == nil {
		t.Fatal("New() returned nil")
	}
}

// =============================================================================
// Provider Identity Tests
// =============================================================================

func TestProviderID(t *testing.T) {
	p := New()
	if p.ID() != "claude" {
		t.Errorf("ID() = %q, want %q", p.ID(), "claude")
	}
}

func TestProviderDisplayName(t *testing.T) {
	p := New()
	expected := "Claude Code (Anthropic Claude Max)"
	if p.DisplayName() != expected {
		t.Errorf("DisplayName() = %q, want %q", p.DisplayName(), expected)
	}
}

func TestProviderDefaultBin(t *testing.T) {
	p := New()
	if p.DefaultBin() != "claude" {
		t.Errorf("DefaultBin() = %q, want %q", p.DefaultBin(), "claude")
	}
}

// =============================================================================
// Auth Mode Tests
// =============================================================================

func TestSupportedAuthModes(t *testing.T) {
	p := New()
	modes := p.SupportedAuthModes()

	if len(modes) != 2 {
		t.Fatalf("SupportedAuthModes() returned %d modes, want 2", len(modes))
	}

	hasOAuth := false
	hasAPIKey := false
	for _, mode := range modes {
		if mode == provider.AuthModeOAuth {
			hasOAuth = true
		}
		if mode == provider.AuthModeAPIKey {
			hasAPIKey = true
		}
	}

	if !hasOAuth {
		t.Error("SupportedAuthModes() should include OAuth")
	}
	if !hasAPIKey {
		t.Error("SupportedAuthModes() should include APIKey")
	}
}

// =============================================================================
// Auth Files Tests
// =============================================================================

func TestAuthFiles(t *testing.T) {
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Run("returns four auth file specs", func(t *testing.T) {
		p := New()
		files := p.AuthFiles()

		if len(files) != 4 {
			t.Fatalf("AuthFiles() returned %d files, want 4", len(files))
		}
	})

	t.Run("first file is .credentials.json and required", func(t *testing.T) {
		p := New()
		files := p.AuthFiles()

		file := files[0]
		if !strings.HasSuffix(file.Path, filepath.Join(".claude", ".credentials.json")) {
			t.Errorf("AuthFiles()[0].Path = %q, should end with .claude/.credentials.json", file.Path)
		}
		if !file.Required {
			t.Error(".credentials.json should be required")
		}
	})

	t.Run("second file is .claude.json and optional", func(t *testing.T) {
		p := New()
		files := p.AuthFiles()

		file := files[1]
		if !strings.HasSuffix(file.Path, ".claude.json") {
			t.Errorf("AuthFiles()[1].Path = %q, should end with .claude.json", file.Path)
		}
		if file.Required {
			t.Error(".claude.json should be optional")
		}
	})

	t.Run("third file is auth.json and optional", func(t *testing.T) {
		p := New()
		files := p.AuthFiles()

		file := files[2]
		if !strings.HasSuffix(file.Path, "claude-code/auth.json") {
			t.Errorf("AuthFiles()[2].Path = %q, should end with claude-code/auth.json", file.Path)
		}
		if file.Required {
			t.Error("claude-code/auth.json should be optional")
		}
	})

	t.Run("fourth file is settings.json and optional", func(t *testing.T) {
		p := New()
		files := p.AuthFiles()

		file := files[3]
		if !strings.HasSuffix(file.Path, filepath.Join(".claude", "settings.json")) {
			t.Errorf("AuthFiles()[3].Path = %q, should end with .claude/settings.json", file.Path)
		}
		if file.Required {
			t.Error(".claude/settings.json should be optional")
		}
	})

	t.Run("uses CLAUDE_CONFIG_DIR if set", func(t *testing.T) {
		originalClaude := os.Getenv("CLAUDE_CONFIG_DIR")
		originalXDG := os.Getenv("XDG_CONFIG_HOME")
		defer os.Setenv("CLAUDE_CONFIG_DIR", originalClaude)
		defer os.Setenv("XDG_CONFIG_HOME", originalXDG)

		os.Setenv("CLAUDE_CONFIG_DIR", "/custom/claude")
		os.Unsetenv("XDG_CONFIG_HOME")
		p := New()
		files := p.AuthFiles()

		expected := "/custom/claude/auth.json"
		if files[2].Path != expected {
			t.Errorf("AuthFiles()[2].Path = %q, want %q", files[2].Path, expected)
		}
	})

	t.Run("uses XDG_CONFIG_HOME if set", func(t *testing.T) {
		originalClaude := os.Getenv("CLAUDE_CONFIG_DIR")
		originalXDG := os.Getenv("XDG_CONFIG_HOME")
		defer os.Setenv("CLAUDE_CONFIG_DIR", originalClaude)
		defer os.Setenv("XDG_CONFIG_HOME", originalXDG)

		os.Unsetenv("CLAUDE_CONFIG_DIR")
		os.Setenv("XDG_CONFIG_HOME", "/custom/config")
		p := New()
		files := p.AuthFiles()

		expected := "/custom/config/claude-code/auth.json"
		if files[2].Path != expected {
			t.Errorf("AuthFiles()[2].Path = %q, want %q", files[2].Path, expected)
		}
	})

	t.Run("uses default .config if XDG_CONFIG_HOME not set", func(t *testing.T) {
		originalClaude := os.Getenv("CLAUDE_CONFIG_DIR")
		originalXDG := os.Getenv("XDG_CONFIG_HOME")
		defer os.Setenv("CLAUDE_CONFIG_DIR", originalClaude)
		defer os.Setenv("XDG_CONFIG_HOME", originalXDG)

		os.Unsetenv("CLAUDE_CONFIG_DIR")
		os.Unsetenv("XDG_CONFIG_HOME")
		p := New()
		files := p.AuthFiles()

		homeDir, _ := os.UserHomeDir()
		expected := filepath.Join(homeDir, ".config", "claude-code", "auth.json")
		if files[2].Path != expected {
			t.Errorf("AuthFiles()[2].Path = %q, want %q", files[2].Path, expected)
		}
	})
}

// =============================================================================
// PrepareProfile Tests
// =============================================================================

func TestPrepareProfile(t *testing.T) {
	t.Run("creates home directory", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "claude",
			BasePath: tmpDir,
		}

		p := New()
		if err := p.PrepareProfile(context.Background(), prof); err != nil {
			t.Fatalf("PrepareProfile() error = %v", err)
		}

		homePath := prof.HomePath()
		info, err := os.Stat(homePath)
		if err != nil {
			t.Fatalf("home not created: %v", err)
		}
		if !info.IsDir() {
			t.Error("home should be a directory")
		}
	})

	t.Run("creates xdg_config directory", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "claude",
			BasePath: tmpDir,
		}

		p := New()
		p.PrepareProfile(context.Background(), prof)

		xdgPath := prof.XDGConfigPath()
		info, err := os.Stat(xdgPath)
		if err != nil {
			t.Fatalf("xdg_config not created: %v", err)
		}
		if !info.IsDir() {
			t.Error("xdg_config should be a directory")
		}
	})

	t.Run("creates claude-code directory", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "claude",
			BasePath: tmpDir,
		}

		p := New()
		p.PrepareProfile(context.Background(), prof)

		claudeCodeDir := filepath.Join(prof.XDGConfigPath(), "claude-code")
		info, err := os.Stat(claudeCodeDir)
		if err != nil {
			t.Fatalf("claude-code dir not created: %v", err)
		}
		if !info.IsDir() {
			t.Error("claude-code should be a directory")
		}
	})

	t.Run("creates .claude directory", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "claude",
			BasePath: tmpDir,
		}

		p := New()
		p.PrepareProfile(context.Background(), prof)

		claudeDir := filepath.Join(prof.HomePath(), ".claude")
		info, err := os.Stat(claudeDir)
		if err != nil {
			t.Fatalf(".claude dir not created: %v", err)
		}
		if !info.IsDir() {
			t.Error(".claude should be a directory")
		}
	})

	t.Run("sets secure permissions", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "claude",
			BasePath: tmpDir,
		}

		p := New()
		p.PrepareProfile(context.Background(), prof)

		// Check home directory permissions
		homePath := prof.HomePath()
		info, _ := os.Stat(homePath)
		if info.Mode().Perm() != 0700 {
			t.Errorf("home permissions = %o, want 0700", info.Mode().Perm())
		}

		// Check xdg_config permissions
		xdgPath := prof.XDGConfigPath()
		info, _ = os.Stat(xdgPath)
		if info.Mode().Perm() != 0700 {
			t.Errorf("xdg_config permissions = %o, want 0700", info.Mode().Perm())
		}
	})

	t.Run("idempotent - can be called multiple times", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "claude",
			BasePath: tmpDir,
		}

		p := New()
		p.PrepareProfile(context.Background(), prof)
		if err := p.PrepareProfile(context.Background(), prof); err != nil {
			t.Errorf("second PrepareProfile() error = %v", err)
		}
	})
}

// =============================================================================
// API Key Helper Tests
// =============================================================================

func TestPrepareProfileWithAPIKey(t *testing.T) {
	t.Run("creates api_key_helper script", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "claude",
			AuthMode: string(provider.AuthModeAPIKey),
			BasePath: tmpDir,
		}

		p := New()
		if err := p.PrepareProfile(context.Background(), prof); err != nil {
			t.Fatalf("PrepareProfile() error = %v", err)
		}

		helperPath := filepath.Join(tmpDir, "api_key_helper.sh")
		info, err := os.Stat(helperPath)
		if err != nil {
			t.Fatalf("api_key_helper.sh not created: %v", err)
		}
		// Should be executable
		if info.Mode().Perm()&0100 == 0 {
			t.Error("api_key_helper.sh should be executable")
		}
	})

	t.Run("creates settings.json with apiKeyHelper", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "claude",
			AuthMode: string(provider.AuthModeAPIKey),
			BasePath: tmpDir,
		}

		p := New()
		p.PrepareProfile(context.Background(), prof)

		settingsPath := filepath.Join(claudeConfigDirForProfile(prof), "settings.json")
		data, err := os.ReadFile(settingsPath)
		if err != nil {
			t.Fatalf("settings.json not created: %v", err)
		}

		if !strings.Contains(string(data), "apiKeyHelper") {
			t.Error("settings.json should contain apiKeyHelper")
		}
	})

	t.Run("does not create settings.json for OAuth mode", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "claude",
			AuthMode: string(provider.AuthModeOAuth),
			BasePath: tmpDir,
		}

		p := New()
		p.PrepareProfile(context.Background(), prof)

		settingsPath := filepath.Join(prof.HomePath(), ".claude", "settings.json")
		if _, err := os.Stat(settingsPath); !os.IsNotExist(err) {
			t.Error("settings.json should not be created for OAuth mode")
		}
	})
}

// =============================================================================
// Env Tests
// =============================================================================

func TestClaudeAPIKeyEnvironmentUsesSelectedSavedAccount(t *testing.T) {
	for _, scenario := range []string{
		"unenrolled", "helper", "helper with saved input", "helper ignores legacy key", "saved auth", "saved legacy state",
		"saved auth ignores legacy helper", "modern OAuth", "stale API-key registration", "legacy OAuth primary",
		"empty primary", "malformed primary", "conflicting keys", "key and helper", "stored bearer conflict",
	} {
		t.Run(scenario, func(t *testing.T) {
			_, prof := claudeLifecycleFixture(t)
			prof.AuthMode = string(provider.AuthModeAPIKey)
			xdg, legacy := claudeConfigDirForProfile(prof), claudeLegacyDirForProfile(prof)
			files := make(map[string]string)
			wantKey, wantAmbient, wantError := "", false, false
			switch scenario {
			case "unenrolled":
				wantAmbient = true
			case "helper", "helper with saved input", "helper ignores legacy key":
				files[filepath.Join(xdg, "settings.json")] = `{"apiKeyHelper":"synthetic-helper-command"}`
				wantAmbient = true
				if scenario == "helper with saved input" {
					files[filepath.Join(xdg, "settings.json")] = `{"apiKeyHelper":"synthetic-helper-command","env":{"ANTHROPIC_API_KEY":"synthetic-helper-input"}}`
				} else if scenario == "helper ignores legacy key" {
					files[filepath.Join(legacy, ".claude.json")] = `{"apiKey":"synthetic-ignored-key"}`
				}
			case "saved auth", "saved auth ignores legacy helper":
				files[filepath.Join(xdg, "auth.json")] = `{"api_key":"synthetic-selected-key"}`
				wantKey = "synthetic-selected-key"
				if scenario == "saved auth ignores legacy helper" {
					files[filepath.Join(legacy, "settings.json")] = `{"apiKeyHelper":"synthetic-ignored-helper"}`
				}
			case "saved legacy state":
				files[filepath.Join(prof.HomePath(), ".claude.json")] = `{"primaryApiKey":"synthetic-selected-key"}`
				wantKey = "synthetic-selected-key"
			case "modern OAuth", "stale API-key registration":
				files[filepath.Join(xdg, ".credentials.json")] = string(claudeVerificationTestGrant(t, time.Now().Add(time.Hour)))
				files[filepath.Join(legacy, ".claude.json")] = `{"primaryApiKey":"synthetic-ignored-key"}`
				if scenario == "modern OAuth" {
					prof.AuthMode = string(provider.AuthModeOAuth)
				} else {
					wantError = true
				}
			case "legacy OAuth primary", "empty primary", "malformed primary":
				primary := `{"accessToken":"synthetic-selected-oauth"}`
				if scenario == "empty primary" {
					primary = `{}`
				} else if scenario == "malformed primary" {
					primary = `{`
				}
				files[filepath.Join(xdg, "auth.json")] = primary
				files[filepath.Join(xdg, ".claude.json")] = `{"apiKey":"synthetic-secondary-key"}`
				wantError = true
			case "conflicting keys":
				files[filepath.Join(xdg, "auth.json")] = `{"apiKey":"synthetic-selected-key","api_key":"synthetic-other-key"}`
				wantError = true
			case "key and helper":
				files[filepath.Join(xdg, "settings.json")] = `{"apiKey":"synthetic-selected-key","apiKeyHelper":"synthetic-helper"}`
				wantError = true
			case "stored bearer conflict":
				files[filepath.Join(xdg, "settings.json")] = `{"env":{"ANTHROPIC_API_KEY":"synthetic-selected-key","ANTHROPIC_AUTH_TOKEN":"synthetic-other-token"}}`
				wantError = true
			}
			for path, data := range files {
				writeClaudeLifecycleJSON(t, path, data)
			}
			changes, err := provider.ProfileEnvironment(context.Background(), New(), prof)
			if (err != nil) != wantError {
				t.Fatalf("selected account environment error = %v, want error %v", err, wantError)
			}
			if err != nil {
				if strings.Contains(err.Error(), "synthetic-") {
					t.Fatal("environment failure disclosed saved credentials")
				}
				return
			}
			inherited := []string{"ANTHROPIC_API_KEY=synthetic-ambient-key", "OPENAI_API_KEY=synthetic-unrelated"}
			for _, key := range []string{"ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "ANTHROPIC_CUSTOM_HEADERS"} {
				inherited = append(inherited, key+"=synthetic-ambient")
			}
			merged := make(map[string]string)
			for _, assignment := range provider.MergeEnvironment(inherited, changes, nil) {
				key, value, _ := strings.Cut(assignment, "=")
				merged[key] = value
			}
			if wantAmbient {
				wantKey = "synthetic-ambient-key"
			}
			if merged["ANTHROPIC_API_KEY"] != wantKey || merged["OPENAI_API_KEY"] != "synthetic-unrelated" {
				t.Fatal("launch environment selected the wrong account or removed an unrelated provider input")
			}
			for _, key := range []string{"ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "ANTHROPIC_CUSTOM_HEADERS"} {
				_, present := merged[key]
				if present != wantAmbient {
					t.Errorf("ambient %s presence = %v, want %v", key, present, wantAmbient)
				}
			}
			for path, before := range files {
				if after, err := os.ReadFile(path); err != nil || string(after) != before {
					t.Fatal("environment inspection changed saved authentication")
				}
			}
		})
	}
}

func TestClaudeImportedHelperRetainsStoredInputWithoutProbing(t *testing.T) {
	_, prof := claudeLifecycleFixture(t)
	p := New()
	if err := p.PrepareProfile(context.Background(), prof); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	helper, marker := filepath.Join(dir, "selected-helper.sh"), filepath.Join(dir, "helper-ran")
	if err := os.WriteFile(helper, []byte("#!/bin/sh\nprintf invoked > '"+marker+"'\nprintf synthetic-helper-output\n"), 0700); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(dir, "settings.json")
	writeClaudeLifecycleJSON(t, source, fmt.Sprintf(`{"apiKeyHelper":%q,"env":{"ANTHROPIC_API_KEY":"synthetic-stored-helper-input"}}`, helper))
	if _, err := p.ImportAuth(context.Background(), source, prof); err != nil {
		t.Fatal(err)
	}
	if err := p.PrepareRun(context.Background(), prof); err != nil {
		t.Fatal(err)
	}
	changes, err := provider.ProfileEnvironment(context.Background(), p, prof)
	if err != nil {
		t.Fatal(err)
	}
	if _, pinned := changes.Set["ANTHROPIC_API_KEY"]; pinned {
		t.Fatal("helper input was exported as a direct credential")
	}
	wantInput := "ANTHROPIC_API_KEY=synthetic-ambient-helper-input"
	foundInput := false
	for _, entry := range provider.MergeEnvironment([]string{wantInput}, changes, nil) {
		foundInput = foundInput || entry == wantInput
	}
	if !foundInput {
		t.Fatal("selected helper lost its documented ambient input")
	}
	settingsPath := filepath.Join(changes.Set["CLAUDE_CONFIG_DIR"], "settings.json")
	before, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	settings := readClaudeLifecycleJSON(t, settingsPath)
	if settings["apiKeyHelper"] != helper || settings["env"].(map[string]any)["ANTHROPIC_API_KEY"] != "synthetic-stored-helper-input" {
		t.Fatal("native helper or its stored environment changed during import/preparation")
	}
	requests := 0
	setClaudeVerificationTestTransport(t, func(*http.Request) (*http.Response, error) {
		requests++
		return nil, errors.New("unexpected provider request")
	})
	result, err := p.VerifyCredential(context.Background(), prof)
	if err != nil || result.Outcome != provider.VerificationUnsupported || result.Code != "credential_helper_unsupported" || requests != 0 {
		t.Fatal("verification treated helper input as a direct stored credential")
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("read-only environment or verification executed the selected helper")
	}
	if after, err := os.ReadFile(settingsPath); err != nil || !bytes.Equal(before, after) {
		t.Fatal("verification changed the selected helper configuration")
	}
}

func TestEnv(t *testing.T) {
	t.Run("sets HOME", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "claude",
			BasePath: tmpDir,
		}

		p := New()
		env, err := p.Env(context.Background(), prof)
		if err != nil {
			t.Fatalf("Env() error = %v", err)
		}

		home, ok := env["HOME"]
		if !ok {
			t.Fatal("HOME not set in env")
		}

		expected := prof.HomePath()
		if home != expected {
			t.Errorf("HOME = %q, want %q", home, expected)
		}
	})

	t.Run("sets XDG_CONFIG_HOME", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "claude",
			BasePath: tmpDir,
		}

		p := New()
		env, _ := p.Env(context.Background(), prof)

		xdg, ok := env["XDG_CONFIG_HOME"]
		if !ok {
			t.Fatal("XDG_CONFIG_HOME not set in env")
		}

		expected := prof.XDGConfigPath()
		if xdg != expected {
			t.Errorf("XDG_CONFIG_HOME = %q, want %q", xdg, expected)
		}
	})

	t.Run("sets CLAUDE_CONFIG_DIR", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "claude",
			BasePath: tmpDir,
		}

		p := New()
		env, _ := p.Env(context.Background(), prof)

		cfg, ok := env["CLAUDE_CONFIG_DIR"]
		if !ok {
			t.Fatal("CLAUDE_CONFIG_DIR not set in env")
		}

		expected := filepath.Join(prof.XDGConfigPath(), "claude-code")
		if cfg != expected {
			t.Errorf("CLAUDE_CONFIG_DIR = %q, want %q", cfg, expected)
		}
	})

	t.Run("returns exactly three env vars", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "claude",
			BasePath: tmpDir,
		}

		p := New()
		env, _ := p.Env(context.Background(), prof)

		if len(env) != 3 {
			t.Errorf("Env() returned %d vars, want 3", len(env))
		}
	})

	t.Run("rejects settings that redirect exported credentials without writes", func(t *testing.T) {
		for _, document := range []string{"home/.claude/settings.json", "xdg_config/claude-code/settings.json", "home/.claude.json", "home/.claude/.claude.json", "xdg_config/claude-code/.claude.json"} {
			for _, tc := range []struct{ name, value string }{{"empty", ""}, {"nonempty", "private-store-must-not-leak"}} {
				t.Run(document+"/"+tc.name, func(t *testing.T) {
					_, prof := claudeLifecycleFixture(t)
					path := filepath.Join(prof.BasePath, filepath.FromSlash(document))
					data, err := json.Marshal(map[string]any{"env": map[string]string{"claude_securestorage_config_dir": tc.value}})
					if err != nil {
						t.Fatal(err)
					}
					writeClaudeLifecycleJSON(t, path, string(data))
					if env, err := New().Env(context.Background(), prof); err == nil || env != nil {
						t.Fatalf("unsafe environment exported: %v", err)
					} else if !strings.Contains(err.Error(), "CLAUDE_SECURESTORAGE_CONFIG_DIR") || strings.Contains(err.Error(), "private-store-must-not-leak") {
						t.Fatalf("override error must identify the key without its value: %v", err)
					}
					if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, data) {
						t.Fatalf("environment inspection changed settings: %v", err)
					}
				})
			}
		}
	})
}

// =============================================================================
// Logout Tests
// =============================================================================

func TestLogout(t *testing.T) {
	t.Run("removes auth.json", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "claude",
			BasePath: tmpDir,
		}

		p := New()
		p.PrepareProfile(context.Background(), prof)

		// Create auth.json
		authDir := filepath.Join(prof.XDGConfigPath(), "claude-code")
		os.MkdirAll(authDir, 0700)
		authPath := filepath.Join(authDir, "auth.json")
		if err := os.WriteFile(authPath, []byte(`{"token":"test"}`), 0600); err != nil {
			t.Fatal(err)
		}

		// Logout
		if err := p.Logout(context.Background(), prof); err != nil {
			t.Fatalf("Logout() error = %v", err)
		}

		// Verify removed
		if _, err := os.Stat(authPath); !os.IsNotExist(err) {
			t.Error("auth.json should be removed after Logout")
		}
	})

	t.Run("scrubs account state from .claude.json", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "claude",
			BasePath: tmpDir,
		}

		p := New()
		p.PrepareProfile(context.Background(), prof)

		// Create .claude.json
		claudeJsonPath := filepath.Join(prof.HomePath(), ".claude.json")
		if err := os.WriteFile(claudeJsonPath, []byte(`{"sessionKey":"test","mcpServers":{"kept":{}}}`), 0600); err != nil {
			t.Fatal(err)
		}

		// Logout
		if err := p.Logout(context.Background(), prof); err != nil {
			t.Fatalf("Logout() error = %v", err)
		}

		data, err := os.ReadFile(claudeJsonPath)
		if err != nil || strings.Contains(string(data), "sessionKey") || !strings.Contains(string(data), "mcpServers") {
			t.Errorf("logout did not preserve policy and scrub account state: %s, %v", data, err)
		}
	})

	t.Run("removes XDG-side .credentials.json (issue #70)", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "claude",
			BasePath: tmpDir,
		}

		p := New()
		p.PrepareProfile(context.Background(), prof)

		// XDG-aware Claude Code builds store credentials here; if Logout
		// leaves the file behind, Status keeps reporting LoggedIn=true.
		credPath := filepath.Join(prof.XDGConfigPath(), "claude-code", ".credentials.json")
		os.MkdirAll(filepath.Dir(credPath), 0700)
		if err := os.WriteFile(credPath, []byte(`{"claudeAiOauth":{"accessToken":"sk-test"}}`), 0600); err != nil {
			t.Fatal(err)
		}

		if err := p.Logout(context.Background(), prof); err != nil {
			t.Fatalf("Logout() error = %v", err)
		}

		if _, err := os.Stat(credPath); !os.IsNotExist(err) {
			t.Error("XDG-side .credentials.json should be removed after Logout")
		}
		status, err := p.Status(context.Background(), prof)
		if err != nil {
			t.Fatalf("Status() error = %v", err)
		}
		if status.LoggedIn {
			t.Error("LoggedIn should be false after Logout")
		}
	})

	t.Run("handles non-existent auth files", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "claude",
			BasePath: tmpDir,
		}

		p := New()
		p.PrepareProfile(context.Background(), prof)

		// Don't create auth files, just logout
		if err := p.Logout(context.Background(), prof); err != nil {
			t.Errorf("Logout() error = %v, should handle missing files", err)
		}
	})
}

// =============================================================================
// Status Tests
// =============================================================================

func TestStatus(t *testing.T) {
	t.Run("logged in when auth.json exists", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "claude",
			BasePath: tmpDir,
		}

		p := New()
		p.PrepareProfile(context.Background(), prof)

		// Create auth.json
		authDir := filepath.Join(prof.XDGConfigPath(), "claude-code")
		os.MkdirAll(authDir, 0700)
		authPath := filepath.Join(authDir, "auth.json")
		if err := os.WriteFile(authPath, []byte(`{"accessToken":"test-auth"}`), 0600); err != nil {
			t.Fatal(err)
		}

		status, err := p.Status(context.Background(), prof)
		if err != nil {
			t.Fatalf("Status() error = %v", err)
		}
		if !status.LoggedIn {
			t.Error("LoggedIn should be true when auth.json exists")
		}
	})

	t.Run("logged in when .claude.json contains a credential", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "claude",
			BasePath: tmpDir,
		}

		p := New()
		p.PrepareProfile(context.Background(), prof)

		// Create .claude.json
		claudeJsonPath := filepath.Join(prof.HomePath(), ".claude.json")
		if err := os.WriteFile(claudeJsonPath, []byte(`{"oauthToken":"test-oauth"}`), 0600); err != nil {
			t.Fatal(err)
		}

		status, err := p.Status(context.Background(), prof)
		if err != nil {
			t.Fatalf("Status() error = %v", err)
		}
		if !status.LoggedIn {
			t.Error("LoggedIn should be true when .claude.json exists")
		}
	})

	t.Run("logged in when XDG-side .credentials.json exists (issue #70)", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "claude",
			BasePath: tmpDir,
		}

		p := New()
		p.PrepareProfile(context.Background(), prof)

		// XDG-aware Claude Code builds write credentials under
		// xdg_config/claude-code/ (the CLAUDE_CONFIG_DIR the profile env
		// sets), not the legacy home/.claude/ path.
		credPath := filepath.Join(prof.XDGConfigPath(), "claude-code", ".credentials.json")
		os.MkdirAll(filepath.Dir(credPath), 0700)
		if err := os.WriteFile(credPath, []byte(`{"claudeAiOauth":{"accessToken":"sk-test"}}`), 0600); err != nil {
			t.Fatal(err)
		}

		status, err := p.Status(context.Background(), prof)
		if err != nil {
			t.Fatalf("Status() error = %v", err)
		}
		if !status.LoggedIn {
			t.Error("LoggedIn should be true when XDG-side .credentials.json exists (issue #70)")
		}
	})

	t.Run("not logged in when no auth files exist", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "claude",
			BasePath: tmpDir,
		}

		p := New()
		p.PrepareProfile(context.Background(), prof)

		status, err := p.Status(context.Background(), prof)
		if err != nil {
			t.Fatalf("Status() error = %v", err)
		}
		if status.LoggedIn {
			t.Error("LoggedIn should be false when no auth files exist")
		}
	})

	t.Run("reports lock file status", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "claude",
			BasePath: tmpDir,
		}

		p := New()
		p.PrepareProfile(context.Background(), prof)

		// Initially not locked
		status, _ := p.Status(context.Background(), prof)
		if status.HasLockFile {
			t.Error("HasLockFile should be false initially")
		}

		// Lock the profile
		prof.Lock()
		defer prof.Unlock()

		status, _ = p.Status(context.Background(), prof)
		if !status.HasLockFile {
			t.Error("HasLockFile should be true when locked")
		}
	})
}

// =============================================================================
// ValidateProfile Tests
// =============================================================================

func TestValidateProfile(t *testing.T) {
	t.Run("valid when all directories exist", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "claude",
			BasePath: tmpDir,
		}

		p := New()
		p.PrepareProfile(context.Background(), prof)

		if err := p.ValidateProfile(context.Background(), prof); err != nil {
			t.Errorf("ValidateProfile() error = %v", err)
		}
	})

	t.Run("invalid when home missing", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "claude",
			BasePath: tmpDir,
		}

		p := New()
		// Don't call PrepareProfile

		err := p.ValidateProfile(context.Background(), prof)
		if err == nil {
			t.Error("ValidateProfile() should error when home missing")
		}
	})

	t.Run("invalid when xdg_config missing", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "claude",
			BasePath: tmpDir,
		}

		// Create home but not xdg_config
		os.MkdirAll(prof.HomePath(), 0700)

		p := New()
		err := p.ValidateProfile(context.Background(), prof)
		if err == nil {
			t.Error("ValidateProfile() should error when xdg_config missing")
		}
	})
}

// =============================================================================
// Interface Compliance Tests
// =============================================================================

func TestProviderInterface(t *testing.T) {
	// Ensure Provider implements provider.Provider
	var _ provider.Provider = (*Provider)(nil)

	p := New()
	var iface provider.Provider = p

	// Test all interface methods exist
	_ = iface.ID()
	_ = iface.DisplayName()
	_ = iface.DefaultBin()
	_ = iface.SupportedAuthModes()
	_ = iface.AuthFiles()
}

// =============================================================================
// xdgConfigHome Helper Tests
// =============================================================================

func TestXDGConfigHome(t *testing.T) {
	t.Run("respects XDG_CONFIG_HOME env var", func(t *testing.T) {
		original := os.Getenv("XDG_CONFIG_HOME")
		defer os.Setenv("XDG_CONFIG_HOME", original)

		os.Setenv("XDG_CONFIG_HOME", "/test/xdg")
		result := xdgConfigHome()
		if result != "/test/xdg" {
			t.Errorf("xdgConfigHome() = %q, want /test/xdg", result)
		}
	})

	t.Run("falls back to ~/.config", func(t *testing.T) {
		original := os.Getenv("XDG_CONFIG_HOME")
		defer os.Setenv("XDG_CONFIG_HOME", original)

		os.Unsetenv("XDG_CONFIG_HOME")
		result := xdgConfigHome()
		homeDir, _ := os.UserHomeDir()
		expected := filepath.Join(homeDir, ".config")
		if result != expected {
			t.Errorf("xdgConfigHome() = %q, want %s", result, expected)
		}
	})
}

// =============================================================================
// claudeConfigDir Helper Tests
// =============================================================================

func TestClaudeConfigDir(t *testing.T) {
	t.Run("respects CLAUDE_CONFIG_DIR env var", func(t *testing.T) {
		originalClaude := os.Getenv("CLAUDE_CONFIG_DIR")
		originalXDG := os.Getenv("XDG_CONFIG_HOME")
		defer os.Setenv("CLAUDE_CONFIG_DIR", originalClaude)
		defer os.Setenv("XDG_CONFIG_HOME", originalXDG)

		os.Setenv("CLAUDE_CONFIG_DIR", "/test/claude")
		os.Setenv("XDG_CONFIG_HOME", "/ignored")
		result := claudeConfigDir()
		if result != "/test/claude" {
			t.Errorf("claudeConfigDir() = %q, want /test/claude", result)
		}
	})

	t.Run("falls back to XDG_CONFIG_HOME/claude-code", func(t *testing.T) {
		originalClaude := os.Getenv("CLAUDE_CONFIG_DIR")
		originalXDG := os.Getenv("XDG_CONFIG_HOME")
		defer os.Setenv("CLAUDE_CONFIG_DIR", originalClaude)
		defer os.Setenv("XDG_CONFIG_HOME", originalXDG)

		os.Unsetenv("CLAUDE_CONFIG_DIR")
		os.Setenv("XDG_CONFIG_HOME", "/test/xdg")
		result := claudeConfigDir()
		expected := filepath.Join("/test/xdg", "claude-code")
		if result != expected {
			t.Errorf("claudeConfigDir() = %q, want %s", result, expected)
		}
	})
}

// =============================================================================
// Integration Test
// =============================================================================

func TestFullProfileLifecycle(t *testing.T) {
	tmpDir := t.TempDir()
	prof := &profile.Profile{
		Name:     "lifecycle-test",
		Provider: "claude",
		AuthMode: "oauth",
		BasePath: tmpDir,
	}

	p := New()

	// Prepare
	if err := p.PrepareProfile(context.Background(), prof); err != nil {
		t.Fatalf("PrepareProfile() error = %v", err)
	}

	// Validate (should pass now)
	if err := p.ValidateProfile(context.Background(), prof); err != nil {
		t.Fatalf("ValidateProfile() error = %v", err)
	}

	// Status (not logged in yet)
	status, _ := p.Status(context.Background(), prof)
	if status.LoggedIn {
		t.Error("should not be logged in before login")
	}

	// Simulate login by creating .claude.json
	claudeJsonPath := filepath.Join(prof.HomePath(), ".claude.json")
	os.WriteFile(claudeJsonPath, []byte(`{"sessionKey":"test"}`), 0600)

	// Status (now logged in)
	status, _ = p.Status(context.Background(), prof)
	if !status.LoggedIn {
		t.Error("should be logged in after .claude.json created")
	}

	// Get env
	env, _ := p.Env(context.Background(), prof)
	if env["HOME"] == "" {
		t.Error("HOME should be set")
	}
	if env["XDG_CONFIG_HOME"] == "" {
		t.Error("XDG_CONFIG_HOME should be set")
	}
	if env["CLAUDE_CONFIG_DIR"] == "" {
		t.Error("CLAUDE_CONFIG_DIR should be set")
	}

	// Logout
	if err := p.Logout(context.Background(), prof); err != nil {
		t.Fatalf("Logout() error = %v", err)
	}

	// Status (logged out)
	status, _ = p.Status(context.Background(), prof)
	if status.LoggedIn {
		t.Error("should not be logged in after logout")
	}
}

// =============================================================================
// API Key Mode Integration Test
// =============================================================================

func TestAPIKeyModeLifecycle(t *testing.T) {
	tmpDir := t.TempDir()
	prof := &profile.Profile{
		Name:     "apikey-test",
		Provider: "claude",
		AuthMode: string(provider.AuthModeAPIKey),
		BasePath: tmpDir,
	}

	p := New()

	// Prepare (should create API key helper)
	if err := p.PrepareProfile(context.Background(), prof); err != nil {
		t.Fatalf("PrepareProfile() error = %v", err)
	}

	// Verify helper script exists and is executable
	helperPath := filepath.Join(tmpDir, "api_key_helper.sh")
	info, err := os.Stat(helperPath)
	if err != nil {
		t.Fatalf("api_key_helper.sh not found: %v", err)
	}
	if info.Mode().Perm()&0100 == 0 {
		t.Error("api_key_helper.sh should be executable")
	}

	// Verify settings.json exists
	settingsPath := filepath.Join(claudeConfigDirForProfile(prof), "settings.json")
	settingsData, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("settings.json not found: %v", err)
	}
	if !strings.Contains(string(settingsData), helperPath) {
		t.Error("settings.json should reference the helper script path")
	}

	// Status should report logged in for API key mode
	status, err := p.Status(context.Background(), prof)
	if err != nil {
		t.Fatalf("Status() error = %v", err)
	}
	if !status.LoggedIn {
		t.Error("Status() should report logged in when apiKeyHelper is configured")
	}

	// Passive validation should pass for API key mode
	result, err := p.ValidateToken(context.Background(), prof, true)
	if err != nil {
		t.Fatalf("ValidateToken() error = %v", err)
	}
	if !result.Valid {
		t.Errorf("ValidateToken() should be valid, got error: %s", result.Error)
	}

	// Validate should pass
	if err := p.ValidateProfile(context.Background(), prof); err != nil {
		t.Errorf("ValidateProfile() error = %v", err)
	}
}

// =============================================================================
// DetectExistingAuth Tests
// =============================================================================

func TestDetectExistingAuth(t *testing.T) {
	// Helper to set up fake home and config
	setupEnv := func(t *testing.T) (string, string) {
		home := t.TempDir()
		xdg := filepath.Join(home, ".config")
		t.Setenv("HOME", home)
		t.Setenv("XDG_CONFIG_HOME", xdg)
		t.Setenv("CLAUDE_CONFIG_DIR", "")
		return home, xdg
	}

	t.Run("detects .credentials.json (primary)", func(t *testing.T) {
		home, _ := setupEnv(t)
		p := New()

		// Create .claude directory
		claudeDir := filepath.Join(home, ".claude")
		os.MkdirAll(claudeDir, 0700)

		// Create valid credentials file
		credsPath := filepath.Join(claudeDir, ".credentials.json")
		credsData := map[string]interface{}{
			"claudeAiOauth": map[string]interface{}{
				"accessToken": "valid-token",
				"expiresAt":   time.Now().Add(time.Hour).UnixMilli(),
			},
		}
		writeJSON(t, credsPath, credsData)

		detection, err := p.DetectExistingAuth()
		if err != nil {
			t.Fatalf("DetectExistingAuth() error = %v", err)
		}

		if !detection.Found {
			t.Error("Should have found auth")
		}
		if detection.Primary == nil {
			t.Fatal("Primary should not be nil")
		}
		if detection.Primary.Path != credsPath {
			t.Errorf("Primary.Path = %q, want %q", detection.Primary.Path, credsPath)
		}
		if !detection.Primary.IsValid {
			t.Error("Primary should be valid")
		}
	})

	t.Run("detects .claude.json (legacy)", func(t *testing.T) {
		home, _ := setupEnv(t)
		p := New()

		// Create valid .claude.json
		path := filepath.Join(home, ".claude.json")
		data := map[string]interface{}{
			"oauthToken": "valid-token",
		}
		writeJSON(t, path, data)

		detection, err := p.DetectExistingAuth()
		if err != nil {
			t.Fatalf("DetectExistingAuth() error = %v", err)
		}

		if !detection.Found {
			t.Error("Should have found auth")
		}
		if detection.Primary.Path != path {
			t.Errorf("Primary.Path = %q, want %q", detection.Primary.Path, path)
		}
	})

	t.Run("detects auth.json (xdg)", func(t *testing.T) {
		_, xdg := setupEnv(t)
		p := New()

		// Create claude-code directory
		dir := filepath.Join(xdg, "claude-code")
		os.MkdirAll(dir, 0700)

		// Create valid auth.json
		path := filepath.Join(dir, "auth.json")
		data := map[string]interface{}{
			"accessToken": "valid-token",
		}
		writeJSON(t, path, data)

		detection, err := p.DetectExistingAuth()
		if err != nil {
			t.Fatalf("DetectExistingAuth() error = %v", err)
		}

		if !detection.Found {
			t.Error("Should have found auth")
		}
		if detection.Primary.Path != path {
			t.Errorf("Primary.Path = %q, want %q", detection.Primary.Path, path)
		}
	})

	t.Run("detects auth.json (CLAUDE_CONFIG_DIR)", func(t *testing.T) {
		home, _ := setupEnv(t)
		p := New()

		claudeConfigDir := filepath.Join(home, "claude-config")
		t.Setenv("CLAUDE_CONFIG_DIR", claudeConfigDir)
		os.MkdirAll(claudeConfigDir, 0700)

		path := filepath.Join(claudeConfigDir, "auth.json")
		data := map[string]interface{}{
			"accessToken": "valid-token",
		}
		writeJSON(t, path, data)

		detection, err := p.DetectExistingAuth()
		if err != nil {
			t.Fatalf("DetectExistingAuth() error = %v", err)
		}

		if !detection.Found {
			t.Error("Should have found auth")
		}
		if detection.Primary.Path != path {
			t.Errorf("Primary.Path = %q, want %q", detection.Primary.Path, path)
		}
	})

	t.Run("detects settings.json (api key)", func(t *testing.T) {
		home, _ := setupEnv(t)
		p := New()

		dir := filepath.Join(home, ".claude")
		os.MkdirAll(dir, 0700)

		path := filepath.Join(dir, "settings.json")
		data := map[string]interface{}{
			"apiKeyHelper": "/path/to/helper",
		}
		writeJSON(t, path, data)

		detection, err := p.DetectExistingAuth()
		if err != nil {
			t.Fatalf("DetectExistingAuth() error = %v", err)
		}

		if !detection.Found {
			t.Error("Should have found auth")
		}
		if detection.Primary.Path != path {
			t.Errorf("Primary.Path = %q, want %q", detection.Primary.Path, path)
		}
	})

	t.Run("prioritizes most recent file", func(t *testing.T) {
		home, _ := setupEnv(t)
		p := New()

		// Create older .claude.json
		oldPath := filepath.Join(home, ".claude.json")
		writeJSON(t, oldPath, map[string]interface{}{"oauthToken": "old"})
		os.Chtimes(oldPath, time.Now().Add(-time.Hour), time.Now().Add(-time.Hour))

		// Create newer .credentials.json
		dir := filepath.Join(home, ".claude")
		os.MkdirAll(dir, 0700)
		newPath := filepath.Join(dir, ".credentials.json")
		writeJSON(t, newPath, map[string]interface{}{
			"claudeAiOauth": map[string]interface{}{"accessToken": "new"},
		})
		// Ensure it's newer
		os.Chtimes(newPath, time.Now(), time.Now())

		detection, _ := p.DetectExistingAuth()
		if detection.Primary.Path != newPath {
			t.Errorf("Should prioritize newer file. Got %q, want %q", detection.Primary.Path, newPath)
		}
		if detection.Warning == "" {
			t.Error("Should have warning about multiple files")
		}
	})

	t.Run("validates JSON structure", func(t *testing.T) {
		home, _ := setupEnv(t)
		p := New()

		// Create invalid JSON file
		path := filepath.Join(home, ".claude.json")
		os.WriteFile(path, []byte("{invalid-json"), 0600)

		detection, _ := p.DetectExistingAuth()
		if len(detection.Locations) == 0 {
			t.Fatal("Should detect file existence")
		}

		loc := detection.Locations[1] // .claude.json is 2nd in list
		if loc.IsValid {
			t.Error("Should mark invalid JSON as invalid")
		}
		if loc.ValidationError == "" {
			t.Error("Should have validation error")
		}
	})
}

func TestDetectExistingAuthReadOnlyNativeAuthority(t *testing.T) {
	const keychainA = `{"claudeAiOauth":{"accessToken":"keychain-access-A","refreshToken":"keychain-refresh-A","expiresAt":4102444800000,"accountId":"account-A"}}`
	const configuredB = `{"claudeAiOauth":{"accessToken":"configured-access-B","expiresAt":4102444800000,"accountId":"account-B"}}`
	for _, tc := range []struct {
		name           string
		configured     bool
		defaultDir     bool
		mirror         string
		item           string
		locked         bool
		unavailable    bool
		legacy         bool
		wantFound      bool
		wantErr        bool
		wantCredential string
	}{
		{name: "explicit_directory_keeps_B", configured: true, mirror: configuredB, item: keychainA, wantFound: true, wantCredential: configuredB},
		{name: "explicit_directory_does_not_inherit_A", configured: true, item: keychainA},
		{name: "explicit_default_directory_still_isolated", configured: true, defaultDir: true, item: keychainA},
		{name: "default_keychain_only", item: keychainA, wantFound: true, wantCredential: keychainA},
		{name: "keychain_supersedes_stale_mirror", mirror: configuredB, item: keychainA, wantFound: true, wantCredential: keychainA},
		{name: "keychain_supersedes_malformed_mirror", mirror: "{invalid", item: keychainA, wantFound: true, wantCredential: keychainA},
		{name: "keychain_supersedes_newer_legacy_account", item: keychainA, legacy: true, wantFound: true, wantCredential: keychainA},
		{name: "missing_item_uses_file", mirror: configuredB, wantFound: true, wantCredential: configuredB},
		{name: "missing_item_no_file"},
		{name: "unavailable_keychain_uses_file", unavailable: true, mirror: configuredB, wantFound: true, wantCredential: configuredB},
		{name: "unavailable_keychain_no_file", unavailable: true},
		{name: "denied_keychain_cannot_use_stale_mirror", locked: true, item: keychainA, mirror: configuredB, wantErr: true},
		{name: "malformed_keychain_cannot_use_stale_mirror", item: "{invalid", mirror: configuredB, wantErr: true},
		{name: "empty_keychain_grant_cannot_use_stale_mirror", item: `{"claudeAiOauth":null}`, mirror: configuredB},
		{name: "malformed_file_cannot_use_legacy_account", mirror: "{invalid", legacy: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
			t.Setenv("CLAUDE_CONFIG_DIR", "")
			t.Setenv("CAAM_FAKE_KEYCHAIN_LOCKED", "")
			items := testutil.FakeKeychain(t)
			if tc.item != "" {
				testutil.FakeKeychainStore(t, items, keychain.ClaudeService, keychain.LoginAccount(), tc.item)
			}
			if tc.locked {
				t.Setenv("CAAM_FAKE_KEYCHAIN_LOCKED", "1")
			}
			if tc.unavailable {
				bin := filepath.Join(t.TempDir(), "security")
				const script = "#!/bin/sh\necho 'security: A default keychain could not be found.' >&2\nexit 44\n"
				if err := os.WriteFile(bin, []byte(script), 0700); err != nil {
					t.Fatal(err)
				}
				t.Setenv("CAAM_KEYCHAIN_BIN", bin)
			}
			dir := filepath.Join(home, ".claude")
			if tc.configured {
				if !tc.defaultDir {
					dir = filepath.Join(home, "configured-B")
				}
				t.Setenv("CLAUDE_CONFIG_DIR", dir)
			}
			path := filepath.Join(dir, ".credentials.json")
			stamp := time.Unix(1700000000, 0)
			if tc.mirror != "" {
				if err := os.MkdirAll(dir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(tc.mirror), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chtimes(path, stamp, stamp); err != nil {
					t.Fatal(err)
				}
			}
			if tc.legacy {
				writeJSON(t, filepath.Join(home, ".claude.json"), map[string]string{"oauthToken": "legacy-account-B"})
			}
			for i := 0; i < 2; i++ {
				detection, err := New().DetectExistingAuth()
				if (err != nil) != tc.wantErr {
					t.Fatalf("DetectExistingAuth error = %v, want error %v", err, tc.wantErr)
				}
				if tc.locked && !errors.Is(err, keychain.ErrDenied) {
					t.Fatalf("denied keychain error = %v", err)
				}
				if detection == nil || detection.Found != tc.wantFound {
					t.Fatalf("detection = %+v, want Found %v", detection, tc.wantFound)
				}
				if tc.wantFound {
					loc := detection.Primary
					if loc == nil || loc.Path != path || !loc.Exists || !loc.IsValid || loc.FileSize != int64(len(tc.wantCredential)) {
						t.Fatalf("detection did not select the captured native credential: %+v", loc)
					}
				} else if detection.Primary != nil {
					t.Fatal("unavailable authentication selected a stale primary")
				}
				data, err := os.ReadFile(path)
				if tc.mirror == "" {
					if !os.IsNotExist(err) {
						t.Fatalf("discovery materialized a native mirror: %v", err)
					}
				} else {
					if err != nil || string(data) != tc.mirror {
						t.Fatalf("discovery changed the native credential: %v", err)
					}
					info, err := os.Stat(path)
					if err != nil || !info.ModTime().Equal(stamp) || info.Mode().Perm() != 0600 {
						t.Fatalf("discovery changed native credential metadata: %v", err)
					}
				}
				if item, exists := testutil.FakeKeychainRead(t, items, keychain.ClaudeService); item != tc.item || exists != (tc.item != "") {
					t.Fatal("discovery changed the authoritative keychain item")
				}
			}
		})
	}
}

func TestImportAuthRecapturesNativeAuthority(t *testing.T) {
	const initial = `{"claudeAiOauth":{"accessToken":"initial-grant","expiresAt":4102444800000,"accountId":"account-A"}}`
	const current = `{"claudeAiOauth":{"accessToken":"current-grant","expiresAt":4102444800000,"accountId":"account-B"}}`
	for _, mode := range []string{"rotated_keychain", "denied_keychain", "malformed_keychain", "explicit_file"} {
		t.Run(mode, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
			t.Setenv("CLAUDE_CONFIG_DIR", "")
			t.Setenv("CAAM_FAKE_KEYCHAIN_LOCKED", "")
			items := testutil.FakeKeychain(t)
			testutil.FakeKeychainStore(t, items, keychain.ClaudeService, keychain.LoginAccount(), initial)
			p := New()
			detection, err := p.DetectExistingAuth()
			if err != nil || detection == nil || !detection.Found || detection.Primary == nil {
				t.Fatalf("detect keychain-only login: %v, %+v", err, detection)
			}
			source := detection.Primary.Path
			wantErr := false
			switch mode {
			case "rotated_keychain":
				testutil.FakeKeychainStore(t, items, keychain.ClaudeService, keychain.LoginAccount(), current)
			case "denied_keychain":
				t.Setenv("CAAM_FAKE_KEYCHAIN_LOCKED", "1")
				wantErr = true
			case "malformed_keychain":
				testutil.FakeKeychainStore(t, items, keychain.ClaudeService, keychain.LoginAccount(), `{"claudeAiOauth":{"accessToken":null}}`)
				wantErr = true
			case "explicit_file":
				source = filepath.Join(t.TempDir(), ".credentials.json")
				if err := os.WriteFile(source, []byte(current), 0600); err != nil {
					t.Fatal(err)
				}
			}
			prof := &profile.Profile{Name: "imported", Provider: "claude", BasePath: t.TempDir()}
			if err := p.PrepareProfile(context.Background(), prof); err != nil {
				t.Fatal(err)
			}
			files, err := p.ImportAuth(context.Background(), source, prof)
			if (err != nil) != wantErr {
				t.Fatalf("ImportAuth error = %v, want error %v", err, wantErr)
			}
			target := filepath.Join(claudeConfigDirForProfile(prof), ".credentials.json")
			data, readErr := os.ReadFile(target)
			if wantErr {
				if len(files) != 0 || !os.IsNotExist(readErr) {
					t.Fatal("failed native capture published a profile credential")
				}
			} else if readErr != nil || string(data) != current || len(files) != 1 || files[0] != target {
				t.Fatalf("import did not capture the selected current credential: %v", readErr)
			}
			if _, err := os.Stat(detection.Primary.Path); !os.IsNotExist(err) {
				t.Fatalf("detection or import materialized a native mirror: %v", err)
			}
		})
	}
}

// =============================================================================
// ImportAuth Tests
// =============================================================================

func TestClaudeSecondaryKeyImportPreservesPrimaryMode(t *testing.T) {
	for _, primary := range []string{".credentials.json", "auth.json"} {
		for _, sourceName := range []string{"auth.json", ".claude.json", "settings.json"} {
			if primary == sourceName {
				continue
			}
			t.Run(primary+"/"+sourceName, func(t *testing.T) {
				_, prof := claudeLifecycleFixture(t)
				p := New()
				if err := p.PrepareProfile(context.Background(), prof); err != nil {
					t.Fatal(err)
				}
				data := `{"accessToken":"synthetic-primary-oauth"}`
				if primary == ".credentials.json" {
					data = string(claudeVerificationTestGrant(t, time.Now().Add(time.Hour)))
				}
				primaryPath := filepath.Join(claudeConfigDirForProfile(prof), primary)
				writeClaudeLifecycleJSON(t, primaryPath, data)
				source := filepath.Join(t.TempDir(), sourceName)
				writeClaudeLifecycleJSON(t, source, `{"apiKey":"synthetic-secondary-key"}`)
				if _, err := p.ImportAuth(context.Background(), source, prof); err != nil {
					t.Fatal(err)
				}
				if prof.AuthMode != string(provider.AuthModeOAuth) {
					t.Fatal("a secondary key relabeled the selected OAuth primary")
				}
				requests := 0
				setClaudeVerificationTestTransport(t, func(*http.Request) (*http.Response, error) {
					requests++
					return nil, errors.New("unexpected provider request")
				})
				result, err := p.VerifyCredential(context.Background(), prof)
				if err != nil || result.Outcome != provider.VerificationUnsupported || requests != 0 {
					t.Fatalf("mixed-source verification probed an ignored key: %+v, %v", result, err)
				}
				if after, err := os.ReadFile(primaryPath); err != nil || string(after) != data {
					t.Fatal("secondary import changed the selected OAuth credential")
				}
			})
		}
	}
}

func TestImportAuth(t *testing.T) {
	t.Run("imports .credentials.json", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "claude",
			BasePath: tmpDir,
		}
		p := New()
		p.PrepareProfile(context.Background(), prof)

		// Create source file
		srcDir := t.TempDir()
		srcPath := filepath.Join(srcDir, ".credentials.json")
		writeJSON(t, srcPath, map[string]interface{}{"claudeAiOauth": map[string]string{"accessToken": "selected-token"}})

		copied, err := p.ImportAuth(context.Background(), srcPath, prof)
		if err != nil {
			t.Fatalf("ImportAuth() error = %v", err)
		}

		if len(copied) != 1 {
			t.Fatalf("Expected 1 copied file, got %d", len(copied))
		}

		expectedPath := filepath.Join(claudeConfigDirForProfile(prof), ".credentials.json")
		if copied[0] != expectedPath {
			t.Errorf("Copied path = %q, want %q", copied[0], expectedPath)
		}

		if !fileExists(expectedPath) {
			t.Error("Target file not created")
		}
	})

	t.Run("imports auth.json to xdg location", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{
			Name:     "test",
			Provider: "claude",
			BasePath: tmpDir,
		}
		p := New()
		p.PrepareProfile(context.Background(), prof)

		srcDir := t.TempDir()
		srcPath := filepath.Join(srcDir, "auth.json")
		writeJSON(t, srcPath, map[string]string{"accessToken": "selected-token"})

		copied, err := p.ImportAuth(context.Background(), srcPath, prof)
		if err != nil {
			t.Fatalf("ImportAuth() error = %v", err)
		}

		expectedPath := filepath.Join(prof.XDGConfigPath(), "claude-code", "auth.json")
		if copied[0] != expectedPath {
			t.Errorf("Copied path = %q, want %q", copied[0], expectedPath)
		}
	})

	t.Run("fails if source missing", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{Name: "test", BasePath: tmpDir}
		p := New()

		_, err := p.ImportAuth(context.Background(), "/non/existent/file", prof)
		if err == nil {
			t.Error("Should fail for missing source")
		}
	})

	t.Run("fails if source is directory", func(t *testing.T) {
		tmpDir := t.TempDir()
		prof := &profile.Profile{Name: "test", BasePath: tmpDir}
		p := New()

		_, err := p.ImportAuth(context.Background(), tmpDir, prof)
		if err == nil {
			t.Error("Should fail if source is directory")
		}
	})
}

func claudeImportTestCredential(t *testing.T, org string, expires time.Time) []byte {
	t.Helper()
	data, err := json.Marshal(map[string]interface{}{"claudeAiOauth": map[string]interface{}{
		"accessToken": "synthetic-access-" + org, "refreshToken": "synthetic-refresh-" + org,
		"expiresAt": expires.UnixMilli(), "subscriptionType": org,
	}})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func writeClaudeImportTestBinding(t *testing.T, path string, credentials []byte, org string) []byte {
	t.Helper()
	fingerprint, err := identity.ClaudeCredentialFingerprint(credentials)
	if err != nil {
		t.Fatal(err)
	}
	binding := &identity.ClaudeIdentityBinding{
		Identity: identity.Identity{Provider: "claude", AccountID: "shared-account", OrganizationID: org,
			Organization: org, Email: "same@example.com", Verified: true},
		CredentialFingerprint: fingerprint, VerifiedAt: time.Unix(1700000000, 0),
	}
	metadata, err := json.Marshal(map[string]interface{}{"claude_identity": binding})
	if err != nil {
		t.Fatal(err)
	}
	writeClaudeLifecycleJSON(t, path, string(metadata))
	return metadata
}

func TestImportedClaudeAccountCanSnapshotActivateAndExecute(t *testing.T) {
	for _, document := range []string{".credentials.json", "auth.json", "settings.json", ".claude.json"} {
		t.Run(document, func(t *testing.T) {
			home, _ := claudeLifecycleFixture(t)
			ctx := context.Background()
			p := New()
			store := profile.NewStore(filepath.Join(t.TempDir(), "profiles"))
			prof, err := store.Create("claude", "imported", "oauth")
			if err != nil {
				t.Fatal(err)
			}
			credentials := claudeImportTestCredential(t, "selected-team", time.Now().Add(time.Hour))
			sourceData := string(credentials)
			switch document {
			case "auth.json":
				sourceData = `{"apiKey":"synthetic-imported-key"}`
			case "settings.json":
				sourceData = `{"env":{"ANTHROPIC_API_KEY":"synthetic-imported-key"},"permissions":{"allow":["Read"]}}`
			case ".claude.json":
				sourceData = `{"primaryApiKey":"synthetic-imported-key","hasCompletedOnboarding":true}`
			}
			source := filepath.Join(t.TempDir(), document)
			writeClaudeLifecycleJSON(t, source, sourceData)
			if _, err := p.ImportAuth(ctx, source, prof); err != nil {
				t.Fatal(err)
			}
			if err := prof.Save(); err != nil {
				t.Fatal(err)
			}
			configDir, err := prof.ClaudeConfigDir()
			if err != nil {
				t.Fatal(err)
			}
			if document == ".credentials.json" {
				legacy, err := os.ReadFile(filepath.Join(configDir, ".claude.json"))
				if err != nil && !os.IsNotExist(err) {
					t.Fatal(err)
				}
				if bytes.Contains(legacy, []byte("oauthAccount")) {
					t.Fatal("fixture unexpectedly imported a legacy account label")
				}
			} else if prof.AuthMode != "api-key" {
				t.Fatal("stored key import did not select API-key execution")
			}
			observed := map[string][]byte{}
			for _, name := range []string{".credentials.json", "auth.json", "settings.json", ".claude.json", identity.ClaudeIdentityCacheFile} {
				data, err := os.ReadFile(filepath.Join(configDir, name))
				if err != nil && !os.IsNotExist(err) {
					t.Fatal(err)
				}
				observed[name] = data
			}
			liveCredential := filepath.Join(home, ".claude", ".credentials.json")
			liveData := string(claudeImportTestCredential(t, "unrelated-native", time.Now().Add(-time.Hour)))
			writeClaudeLifecycleJSON(t, liveCredential, liveData)
			vault := authfile.NewVault(filepath.Join(t.TempDir(), "vault"))
			snapshotPublished := false
			nativeVerifications, selectedVerifications := 0, 0
			vault.ClaudeIdentityVerifier = func(_ context.Context, data []byte) (*identity.ClaudeIdentityBinding, error) {
				if string(data) == liveData && snapshotPublished {
					// Ordinary activation preserves outgoing native credentials
					// through the same identity strategy. This is allowed only
					// after the isolated snapshot has finished without reading it.
					nativeVerifications++
					return nil, identity.ErrClaudeTokenExpired
				}
				if document != ".credentials.json" || !bytes.Equal(data, credentials) {
					t.Fatal("snapshot verified another account or an API key as OAuth")
				}
				selectedVerifications++
				fingerprint, err := identity.ClaudeCredentialFingerprint(data)
				if err != nil {
					return nil, err
				}
				return &identity.ClaudeIdentityBinding{
					Identity:              identity.Identity{Provider: "claude", AccountID: "selected-account", OrganizationID: "selected-team", Email: "selected@example.invalid", Verified: true},
					CredentialFingerprint: fingerprint, VerifiedAt: time.Now().UTC(),
				}, nil
			}
			if err := store.BackupToVault(vault, "claude", "imported", "portable"); err != nil {
				t.Fatalf("imported account could not reach the vault: %v", err)
			}
			if got, err := os.ReadFile(liveCredential); err != nil || string(got) != liveData {
				t.Fatalf("snapshot changed unrelated native account: %v", err)
			}
			if nativeVerifications != 0 || (selectedVerifications == 1) != (document == ".credentials.json") {
				t.Fatalf("snapshot used wrong verification sources: native=%d, selected=%d", nativeVerifications, selectedVerifications)
			}
			snapshotPublished = true
			if _, err := vault.Switch(authfile.ClaudeAuthFiles(), "portable", authfile.SwitchOptions{BackupMode: "always"}); err != nil {
				t.Fatalf("snapshot could not activate: %v", err)
			}
			if nativeVerifications == 0 {
				t.Fatal("activation did not inspect its outgoing native recovery source")
			}
			if document == ".credentials.json" {
				if got, err := os.ReadFile(liveCredential); err != nil || !bytes.Equal(got, credentials) {
					t.Fatalf("activation did not select the imported OAuth grant: %v", err)
				}
			} else {
				if _, err := os.Lstat(liveCredential); !os.IsNotExist(err) {
					t.Fatalf("API-key activation retained a native OAuth primary: %v", err)
				}
				name, data, err := authfile.ReadLiveCredential(authfile.ClaudeAuthFiles())
				if err != nil {
					t.Fatal(err)
				}
				key, helper, err := authfile.ClaudeStoredAPIKey(map[string][]byte{name: data})
				if err != nil || helper || key != "synthetic-imported-key" {
					t.Fatalf("activation selected another key: helper=%t, error=%v", helper, err)
				}
			}
			for name, before := range observed {
				got, err := os.ReadFile(filepath.Join(configDir, name))
				if err != nil && !os.IsNotExist(err) || !bytes.Equal(got, before) || before == nil && !os.IsNotExist(err) {
					t.Fatalf("snapshot/activation changed isolated artifact %s: %v", name, err)
				}
			}
			// The original isolated account still selects its own credential
			// after snapshot and native activation, even with a competing shell key.
			t.Setenv("ANTHROPIC_API_KEY", "unrelated-ambient-key")
			env, err := provider.ProfileEnvironment(ctx, p, prof)
			if err != nil {
				t.Fatal(err)
			}
			if runtime.GOOS != "windows" {
				script := `printf '%s' "$ANTHROPIC_API_KEY"`
				want := []byte("synthetic-imported-key")
				if document == ".credentials.json" {
					script = `test -z "$ANTHROPIC_API_KEY" && cat "$CLAUDE_CONFIG_DIR/.credentials.json"`
					want = credentials
				}
				child := exec.CommandContext(ctx, "sh", "-c", script)
				child.Env = provider.MergeEnvironment(os.Environ(), env, nil)
				got, err := child.Output()
				if err != nil || !bytes.Equal(got, want) {
					t.Fatalf("isolated child did not retain the imported account: %v", err)
				}
			}
		})
	}
}

func TestImportAuthCarriesVerifiedOrganizationOffline(t *testing.T) {
	for _, metadataName := range []string{"meta.json", identity.ClaudeIdentityCacheFile} {
		t.Run(metadataName, func(t *testing.T) {
			realHome, prof := claudeLifecycleFixture(t)
			host := filepath.Join(realHome, ".claude", "settings.json")
			writeClaudeLifecycleJSON(t, host, `{"model":"host-policy","apiKeyHelper":"host-account"}`)
			p := New()
			if err := p.PrepareProfile(context.Background(), prof); err != nil {
				t.Fatal(err)
			}
			source := filepath.Join(t.TempDir(), ".credentials.json")
			expiry := time.Now().Add(-time.Hour).Truncate(time.Second)
			credentials := claudeImportTestCredential(t, "team-org", expiry)
			writeClaudeLifecycleJSON(t, source, string(credentials))
			metadataPath := filepath.Join(filepath.Dir(source), metadataName)
			metadata := writeClaudeImportTestBinding(t, metadataPath, credentials, "team-org")
			staleState := `{"oauthAccount":{"accountUuid":"shared-account","organizationUuid":"personal-org","emailAddress":"same@example.com"},"mcpServers":{"source-only":{}}}`
			writeClaudeLifecycleJSON(t, filepath.Join(filepath.Dir(source), ".claude.json"), staleState)
			state := filepath.Join(claudeConfigDirForProfile(prof), ".claude.json")
			writeClaudeLifecycleJSON(t, state, `{"oauthAccount":{"organizationUuid":"old-org"},"mcpServers":{"kept":{}},"history":["kept-session"]}`)

			files, err := p.ImportAuth(context.Background(), source, prof)
			if err != nil || len(files) != 3 {
				t.Fatalf("import credential, proof and corrected state: %v, %v", files, err)
			}
			env, err := p.Env(context.Background(), prof)
			if err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(env["CLAUDE_CONFIG_DIR"], ".credentials.json")
			if got, err := os.ReadFile(target); err != nil || !bytes.Equal(got, credentials) {
				t.Fatalf("import changed the captured expired credentials: %v", err)
			}
			prof.LoadIdentity()
			if id := prof.Identity; id == nil || !id.Verified || id.OrganizationID != "team-org" || id.AccountID != "shared-account" ||
				id.Email != "same@example.com" || !id.ExpiresAt.Equal(expiry) {
				t.Fatalf("expired token lost matching verified ownership: %+v", id)
			}
			validation, err := p.ValidateToken(context.Background(), prof, true)
			if err != nil || !validation.Valid || !validation.ExpiresAt.Equal(expiry) {
				t.Fatalf("offline renewable import validation: %+v, %v", validation, err)
			}
			got := readClaudeLifecycleJSON(t, state)
			if got["oauthAccount"].(map[string]interface{})["organizationUuid"] != "team-org" ||
				got["mcpServers"].(map[string]interface{})["kept"] == nil || got["history"] == nil {
				t.Fatalf("import did not preserve independent state while correcting the organization: %#v", got)
			}
			for _, path := range files {
				info, err := os.Stat(path)
				if err != nil || info.Mode().Perm() != 0600 {
					t.Fatalf("imported credential artifacts are not private: %v", err)
				}
			}
			for path, want := range map[string][]byte{source: credentials, metadataPath: metadata,
				filepath.Join(filepath.Dir(source), ".claude.json"): []byte(staleState), host: []byte(`{"model":"host-policy","apiKeyHelper":"host-account"}`)} {
				if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
					t.Fatalf("import mutated a source or host file: %v", err)
				}
			}
		})
	}
}

func TestImportAuthRejectsBrokenSavedProofAndDiscardsStaleNativeProof(t *testing.T) {
	for _, scenario := range []string{"no proof", "stale native proof", "changed access only", "saved proof mismatch", "invalid saved proof", "invalid native proof", "saved conflicting secondary proof", "saved malformed secondary proof"} {
		t.Run(scenario, func(t *testing.T) {
			_, prof := claudeLifecycleFixture(t)
			source := filepath.Join(t.TempDir(), ".credentials.json")
			personal := claudeImportTestCredential(t, "personal-org", time.Now().Add(time.Hour))
			team := claudeImportTestCredential(t, "team-org", time.Now().Add(time.Hour))
			if scenario == "changed access only" {
				team = bytes.Replace(personal, []byte("synthetic-access-personal-org"), []byte("synthetic-access-team-org"), 1)
			}
			writeClaudeLifecycleJSON(t, source, string(team))
			sourceCache := filepath.Join(filepath.Dir(source), identity.ClaudeIdentityCacheFile)
			meta := filepath.Join(filepath.Dir(source), "meta.json")
			switch scenario {
			case "stale native proof", "changed access only":
				writeClaudeImportTestBinding(t, sourceCache, personal, "personal-org")
			case "saved proof mismatch":
				writeClaudeImportTestBinding(t, meta, personal, "personal-org")
				// A matching copied sidecar must not bypass the saved owner.
				writeClaudeImportTestBinding(t, sourceCache, team, "team-org")
			case "invalid saved proof":
				writeClaudeLifecycleJSON(t, meta, `{"claude_identity":`)
			case "invalid native proof":
				writeClaudeLifecycleJSON(t, sourceCache, `{"claude_identity":`)
			case "saved conflicting secondary proof":
				writeClaudeImportTestBinding(t, meta, team, "team-org")
				writeClaudeImportTestBinding(t, sourceCache, team, "personal-org")
			case "saved malformed secondary proof":
				writeClaudeImportTestBinding(t, meta, team, "team-org")
				writeClaudeLifecycleJSON(t, sourceCache, `{"claude_identity":`)
			}
			target := claudeXDGCredentialsPathForProfile(prof)
			writeClaudeLifecycleJSON(t, target, string(personal))
			cache := filepath.Join(filepath.Dir(target), identity.ClaudeIdentityCacheFile)
			beforeCache := writeClaudeImportTestBinding(t, cache, personal, "personal-org")
			state := filepath.Join(filepath.Dir(target), ".claude.json")
			beforeState := `{"oauthAccount":{"accountUuid":"shared-account","organizationUuid":"personal-org","emailAddress":"same@example.com"},"history":["preserved"]}`
			writeClaudeLifecycleJSON(t, state, beforeState)
			_, err := New().ImportAuth(context.Background(), source, prof)
			wantError := strings.Contains(scenario, "saved") || scenario == "invalid native proof"
			if (err != nil) != wantError {
				t.Fatalf("import error = %v, want error %v", err, wantError)
			}
			if wantError {
				for path, before := range map[string][]byte{target: personal, cache: beforeCache, state: []byte(beforeState)} {
					if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, before) {
						t.Fatalf("rejected proof changed the previous profile: %v", err)
					}
				}
				return
			}
			prof.LoadIdentity()
			if id := prof.Identity; id == nil || id.Verified || id.AccountID != "" || id.OrganizationID != "" || id.Email != "" {
				t.Fatalf("unproven import acquired an old account label: %+v", id)
			}
			got := readClaudeLifecycleJSON(t, state)
			if got["oauthAccount"] != nil || got["history"] == nil {
				t.Fatalf("unproven import kept an account label or lost independent state: %#v", got)
			}
			if got, err := os.ReadFile(target); err != nil || !bytes.Equal(got, team) {
				t.Fatalf("unproven import changed credential bytes: %v", err)
			}
		})
	}
}

func TestCapturedClaudeImportRejectsSourceReplacementBeforeWrites(t *testing.T) {
	for _, changed := range []string{"credentials", "binding", "identical replacement", "previously absent metadata", "secondary binding with verified primary"} {
		t.Run(changed, func(t *testing.T) {
			_, prof := claudeLifecycleFixture(t)
			source := filepath.Join(t.TempDir(), ".credentials.json")
			credentials := claudeImportTestCredential(t, "team-org", time.Now().Add(time.Hour))
			writeClaudeLifecycleJSON(t, source, string(credentials))
			cache := filepath.Join(filepath.Dir(source), identity.ClaudeIdentityCacheFile)
			writeClaudeImportTestBinding(t, cache, credentials, "team-org")
			if changed == "secondary binding with verified primary" {
				writeClaudeImportTestBinding(t, filepath.Join(filepath.Dir(source), "meta.json"), credentials, "team-org")
			}
			captured, err := captureClaudeImportSource(source, nil)
			if err != nil {
				t.Fatal(err)
			}
			switch changed {
			case "credentials":
				writeClaudeLifecycleJSON(t, source, string(claudeImportTestCredential(t, "personal-org", time.Now().Add(time.Hour))))
			case "binding", "secondary binding with verified primary":
				writeClaudeImportTestBinding(t, cache, credentials, "personal-org")
			case "identical replacement":
				replacement := source + ".replacement"
				writeClaudeLifecycleJSON(t, replacement, string(credentials))
				if err := os.Rename(replacement, source); err != nil {
					t.Fatal(err)
				}
			case "previously absent metadata":
				writeClaudeImportTestBinding(t, filepath.Join(filepath.Dir(source), "meta.json"), credentials, "personal-org")
			}
			if _, err := captured.publish(context.Background(), claudeConfigDirForProfile(prof), prof); err == nil {
				t.Fatal("published credentials after the source generation changed")
			}
			for _, name := range []string{".credentials.json", identity.ClaudeIdentityCacheFile, ".claude.json"} {
				if _, err := os.Stat(filepath.Join(claudeConfigDirForProfile(prof), name)); !os.IsNotExist(err) {
					t.Fatalf("source rejection left a partial profile artifact %s: %v", name, err)
				}
			}
		})
	}
}

func TestClaudeImportRechecksSourceAfterStagedValidation(t *testing.T) {
	for _, changed := range []string{"credentials", "binding", "unchanged"} {
		t.Run(changed, func(t *testing.T) {
			claudeLifecycleFixture(t)
			store := profile.NewStore(t.TempDir())
			previous, err := store.Create("claude", "work", "oauth")
			if err != nil {
				t.Fatal(err)
			}
			previous.Description = "keep this working profile on failed import"
			if err := previous.Save(); err != nil {
				t.Fatal(err)
			}
			beforeProfile, err := os.ReadFile(previous.MetaPath())
			if err != nil {
				t.Fatal(err)
			}
			oldCredential := claudeImportTestCredential(t, "personal-org", time.Now().Add(time.Hour))
			oldPath := claudeXDGCredentialsPathForProfile(previous)
			writeClaudeLifecycleJSON(t, oldPath, string(oldCredential))
			source := filepath.Join(t.TempDir(), ".credentials.json")
			credentials := claudeImportTestCredential(t, "team-org", time.Now().Add(-time.Hour))
			writeClaudeLifecycleJSON(t, source, string(credentials))
			cache := filepath.Join(filepath.Dir(source), identity.ClaudeIdentityCacheFile)
			writeClaudeImportTestBinding(t, cache, credentials, "team-org")
			result, err := store.Import(context.Background(), "claude", "work", "oauth", true, func(staged *profile.Profile) error {
				if _, err := New().ImportAuth(context.Background(), source, staged); err != nil {
					return err
				}
				validation, err := New().ValidateToken(context.Background(), staged, true)
				if err != nil || !validation.Valid {
					t.Fatalf("staged profile failed passive validation: %+v, %v", validation, err)
				}
				// Another Claude session changes the source after preparation
				// but before Store.Import can publish the isolated directory.
				switch changed {
				case "credentials":
					writeClaudeLifecycleJSON(t, source, string(oldCredential))
				case "binding":
					writeClaudeImportTestBinding(t, cache, credentials, "personal-org")
				}
				return nil
			})
			if changed == "unchanged" {
				if err != nil || result == nil || result.BackupPath == "" {
					t.Fatalf("publish verified staged import: %+v, %v", result, err)
				}
				loaded, err := store.Load("claude", "work")
				if err != nil || loaded.Identity == nil || !loaded.Identity.Verified || loaded.Identity.OrganizationID != "team-org" {
					t.Fatalf("restarted import lost verified Team ownership: %+v, %v", loaded, err)
				}
				return
			}
			if err == nil || result != nil {
				t.Fatal("published a stale prepared import")
			}
			for path, before := range map[string][]byte{previous.MetaPath(): beforeProfile, oldPath: oldCredential} {
				if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, before) {
					t.Fatalf("source conflict replaced the existing isolated profile: %v", err)
				}
			}
		})
	}
}

func TestClaudeImportUsesKeychainTokenIdentityWithoutChangingMirror(t *testing.T) {
	for _, scenario := range []string{"matching keychain proof", "stale mirror proof", "changed keychain"} {
		t.Run(scenario, func(t *testing.T) {
			_, prof := claudeLifecycleFixture(t)
			items := testutil.FakeKeychain(t)
			personal := claudeImportTestCredential(t, "personal-org", time.Now().Add(time.Hour))
			team := claudeImportTestCredential(t, "team-org", time.Now().Add(-time.Hour))
			testutil.FakeKeychainStore(t, items, keychain.ClaudeService, keychain.LoginAccount(), string(team))
			files := authfile.ClaudeAuthFiles()
			source := files.Files[0].Path
			writeClaudeLifecycleJSON(t, source, string(personal))
			cache := filepath.Join(filepath.Dir(source), identity.ClaudeIdentityCacheFile)
			proof, org := team, "team-org"
			if scenario == "stale mirror proof" {
				proof, org = personal, "personal-org"
			}
			metadata := writeClaudeImportTestBinding(t, cache, proof, org)
			captured, err := captureClaudeImportSource(source, &files)
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "changed keychain" {
				testutil.FakeKeychainStore(t, items, keychain.ClaudeService, keychain.LoginAccount(), string(personal))
			}
			_, err = captured.publish(context.Background(), claudeConfigDirForProfile(prof), prof)
			if (err != nil) != (scenario == "changed keychain") {
				t.Fatalf("native import outcome = %v", err)
			}
			if scenario == "changed keychain" {
				if _, err := os.Stat(claudeXDGCredentialsPathForProfile(prof)); !os.IsNotExist(err) {
					t.Fatal("changed native authority published captured credentials")
				}
			} else {
				if got, err := os.ReadFile(claudeXDGCredentialsPathForProfile(prof)); err != nil || !bytes.Equal(got, team) {
					t.Fatalf("import selected the stale file mirror: %v", err)
				}
				prof.LoadIdentity()
				if prof.Identity == nil || prof.Identity.Verified != (scenario == "matching keychain proof") {
					t.Fatalf("native import proof mismatch: %+v", prof.Identity)
				}
				if scenario == "matching keychain proof" && prof.Identity.OrganizationID != "team-org" ||
					scenario == "stale mirror proof" && prof.Identity.OrganizationID != "" {
					t.Fatalf("native import inferred ownership from a stale mirror: %+v", prof.Identity)
				}
			}
			for path, before := range map[string][]byte{source: personal, cache: metadata} {
				if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, before) {
					t.Fatalf("native import changed a host file: %v", err)
				}
			}
		})
	}
}

func TestClaudeImportRejectsSharedDestinationAliases(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink isolation fixture")
	}
	for _, alias := range []string{"directory", "credential", "cache"} {
		t.Run(alias, func(t *testing.T) {
			_, prof := claudeLifecycleFixture(t)
			source := filepath.Join(t.TempDir(), ".credentials.json")
			credentials := claudeImportTestCredential(t, "team-org", time.Now().Add(time.Hour))
			writeClaudeLifecycleJSON(t, source, string(credentials))
			cache := filepath.Join(filepath.Dir(source), identity.ClaudeIdentityCacheFile)
			metadata := writeClaudeImportTestBinding(t, cache, credentials, "team-org")
			configDir := claudeConfigDirForProfile(prof)
			if err := os.MkdirAll(filepath.Dir(configDir), 0700); err != nil {
				t.Fatal(err)
			}
			target, referent := configDir, filepath.Dir(source)
			if alias != "directory" {
				if err := os.MkdirAll(configDir, 0700); err != nil {
					t.Fatal(err)
				}
				target, referent = filepath.Join(configDir, ".credentials.json"), source
				if alias == "cache" {
					target, referent = filepath.Join(configDir, identity.ClaudeIdentityCacheFile), cache
				}
			}
			if err := os.Symlink(referent, target); err != nil {
				t.Fatal(err)
			}
			if _, err := New().ImportAuth(context.Background(), source, prof); err == nil {
				t.Fatal("import accepted a shared authentication destination")
			}
			for path, before := range map[string][]byte{source: credentials, cache: metadata} {
				if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, before) {
					t.Fatalf("rejected alias changed a host source: %v", err)
				}
			}
		})
	}
}

func TestImportSettingsSelectsCredentialMode(t *testing.T) {
	for _, tc := range []struct {
		name, settings, mode, launchKey string
	}{
		{"helper", `{"apiKeyHelper":"selected-helper"}`, "api-key", "synthetic-helper-input"},
		{"key", `{"apiKey":"synthetic-selected-key"}`, "api-key", "synthetic-selected-key"},
		{"environment key", `{"env":{"ANTHROPIC_API_KEY":"synthetic-selected-key"}}`, "api-key", "synthetic-selected-key"},
		{"OAuth token", `{"env":{"CLAUDE_CODE_OAUTH_TOKEN":"synthetic-selected-token"}}`, "oauth", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, prof := claudeLifecycleFixture(t)
			p := New()
			if err := p.PrepareProfile(context.Background(), prof); err != nil {
				t.Fatal(err)
			}
			source := filepath.Join(t.TempDir(), "settings.json")
			writeClaudeLifecycleJSON(t, source, tc.settings)
			if _, err := p.ImportAuth(context.Background(), source, prof); err != nil {
				t.Fatal(err)
			}
			if prof.AuthMode != tc.mode {
				t.Fatalf("imported mode = %q, want %q", prof.AuthMode, tc.mode)
			}
			changes, err := provider.ProfileEnvironment(context.Background(), p, prof)
			if err != nil {
				t.Fatal(err)
			}
			merged := provider.MergeEnvironment([]string{"ANTHROPIC_API_KEY=synthetic-helper-input"}, changes, nil)
			var launchKey string
			for _, entry := range merged {
				if key, value, _ := strings.Cut(entry, "="); key == "ANTHROPIC_API_KEY" {
					launchKey = value
				}
			}
			// A direct saved key selects its account. Only helper enrollment
			// keeps the caller's key as input to the selected helper.
			if launchKey != tc.launchKey {
				t.Fatal("imported settings did not retain the selected credential or helper input")
			}
		})
	}
}

// Helper for writing JSON
func writeJSON(t *testing.T, path string, data interface{}) {
	t.Helper()
	b, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
}

// =============================================================================
// Credential Precedence Tests (issue #72)
// =============================================================================

// writeCredentialsFileAt writes a Claude .credentials.json at path with the
// given expiresAt (epoch millis). expiresAtMillis <= 0 omits the field.
func writeCredentialsFileAt(t *testing.T, path string, expiresAtMillis int64) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	oauth := map[string]interface{}{
		"accessToken": "sk-test",
	}
	if expiresAtMillis > 0 {
		oauth["expiresAt"] = expiresAtMillis
	}
	data, err := json.Marshal(map[string]interface{}{"claudeAiOauth": oauth})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

// TestValidateTokenPassive_CredentialPrecedence is a regression test for
// issue #72: a stale (expired or corrupt) legacy home/.claude/ credentials
// file must not shadow XDG-side credentials. Validation must describe the
// selected native store even when ignored legacy credentials are fresher.
func TestValidateTokenPassive_CredentialPrecedence(t *testing.T) {
	newProf := func(t *testing.T) *profile.Profile {
		return &profile.Profile{
			Name:     "precedence",
			Provider: "claude",
			BasePath: t.TempDir(),
		}
	}
	legacyPath := func(prof *profile.Profile) string {
		return filepath.Join(prof.HomePath(), ".claude", ".credentials.json")
	}
	xdgPath := func(prof *profile.Profile) string {
		return filepath.Join(prof.XDGConfigPath(), "claude-code", ".credentials.json")
	}
	p := New()
	now := time.Now()
	past := now.Add(-2 * time.Hour).UnixMilli()
	future := now.Add(4 * time.Hour).UnixMilli()
	fresher := now.Add(8 * time.Hour).UnixMilli()

	t.Run("expired legacy falls through to fresh XDG", func(t *testing.T) {
		prof := newProf(t)
		writeCredentialsFileAt(t, legacyPath(prof), past)
		writeCredentialsFileAt(t, xdgPath(prof), future)

		result, err := p.ValidateToken(context.Background(), prof, true)
		if err != nil {
			t.Fatalf("ValidateToken() error = %v", err)
		}
		if !result.Valid {
			t.Fatalf("expired legacy file should not shadow fresh XDG credentials (issue #72); got error: %s", result.Error)
		}
		if got := result.ExpiresAt.UnixMilli(); got != future {
			t.Errorf("ExpiresAt = %d, want XDG-side expiry %d", got, future)
		}
	})

	t.Run("corrupt legacy falls through to fresh XDG", func(t *testing.T) {
		prof := newProf(t)
		if err := os.MkdirAll(filepath.Dir(legacyPath(prof)), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(legacyPath(prof), []byte("{not json"), 0600); err != nil {
			t.Fatal(err)
		}
		writeCredentialsFileAt(t, xdgPath(prof), future)

		result, err := p.ValidateToken(context.Background(), prof, true)
		if err != nil {
			t.Fatalf("ValidateToken() error = %v", err)
		}
		if !result.Valid {
			t.Fatalf("corrupt legacy file should not shadow valid XDG credentials (issue #72); got error: %s", result.Error)
		}
	})

	t.Run("both valid: fresher XDG expiry wins", func(t *testing.T) {
		prof := newProf(t)
		writeCredentialsFileAt(t, legacyPath(prof), future)
		writeCredentialsFileAt(t, xdgPath(prof), fresher)

		result, err := p.ValidateToken(context.Background(), prof, true)
		if err != nil {
			t.Fatalf("ValidateToken() error = %v", err)
		}
		if !result.Valid {
			t.Fatalf("expected valid; got error: %s", result.Error)
		}
		if got := result.ExpiresAt.UnixMilli(); got != fresher {
			t.Errorf("ExpiresAt = %d, want fresher XDG expiry %d", got, fresher)
		}
	})

	t.Run("both valid: XDG remains authoritative despite fresher legacy", func(t *testing.T) {
		prof := newProf(t)
		writeCredentialsFileAt(t, legacyPath(prof), fresher)
		writeCredentialsFileAt(t, xdgPath(prof), future)

		result, err := p.ValidateToken(context.Background(), prof, true)
		if err != nil {
			t.Fatalf("ValidateToken() error = %v", err)
		}
		if !result.Valid {
			t.Fatalf("expected valid; got error: %s", result.Error)
		}
		if got := result.ExpiresAt.UnixMilli(); got != future {
			t.Errorf("ExpiresAt = %d, want native XDG expiry %d", got, future)
		}
	})

	t.Run("both expired reports the fresher expiry", func(t *testing.T) {
		prof := newProf(t)
		older := now.Add(-4 * time.Hour).UnixMilli()
		writeCredentialsFileAt(t, legacyPath(prof), older)
		writeCredentialsFileAt(t, xdgPath(prof), past)

		result, err := p.ValidateToken(context.Background(), prof, true)
		if err != nil {
			t.Fatalf("ValidateToken() error = %v", err)
		}
		if result.Valid {
			t.Fatal("expected invalid when both credential files are expired")
		}
		if result.Error != "token has expired" {
			t.Errorf("Error = %q, want %q", result.Error, "token has expired")
		}
		if got := result.ExpiresAt.UnixMilli(); got != past {
			t.Errorf("ExpiresAt = %d, want fresher (least stale) expiry %d", got, past)
		}
	})

	t.Run("corrupt legacy alone still reports parse error", func(t *testing.T) {
		prof := newProf(t)
		if err := os.MkdirAll(filepath.Dir(legacyPath(prof)), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(legacyPath(prof), []byte("{not json"), 0600); err != nil {
			t.Fatal(err)
		}

		result, err := p.ValidateToken(context.Background(), prof, true)
		if err != nil {
			t.Fatalf("ValidateToken() error = %v", err)
		}
		if result.Valid {
			t.Fatal("expected invalid for a lone corrupt credentials file")
		}
		if !strings.Contains(result.Error, "invalid .credentials.json") {
			t.Errorf("Error = %q, want invalid .credentials.json parse error", result.Error)
		}
	})
}

func TestValidateTokenPassive_ClaudeRenewalUsesSelectedGrant(t *testing.T) {
	past := time.Now().Add(-2 * time.Hour).UnixMilli()
	future := time.Now().Add(4 * time.Hour).UnixMilli()
	for _, tc := range []struct {
		name       string
		oauth      any
		valid      bool
		expiresAt  int64
		legacyOnly bool
	}{
		{"expired complete grant", map[string]any{"accessToken": "synthetic-access", "refreshToken": "synthetic-refresh", "expiresAt": past}, true, past, false},
		{"legacy expired complete grant", map[string]any{"accessToken": "synthetic-access", "refreshToken": "synthetic-refresh", "expiresAt": past}, true, past, true},
		{"unexpired access without refresh", map[string]any{"accessToken": "synthetic-access", "expiresAt": future}, true, future, false},
		{"complete grant without expiry", map[string]any{"accessToken": "synthetic-access", "refreshToken": "synthetic-refresh"}, true, 0, false},
		{"expired without refresh", map[string]any{"accessToken": "synthetic-access", "expiresAt": past}, false, past, false},
		{"null refresh", map[string]any{"accessToken": "synthetic-access", "refreshToken": nil, "expiresAt": past}, false, 0, false},
		{"empty refresh", map[string]any{"accessToken": "synthetic-access", "refreshToken": "", "expiresAt": past}, false, 0, false},
		{"whitespace refresh", map[string]any{"accessToken": "synthetic-access", "refreshToken": " \t", "expiresAt": past}, false, 0, false},
		{"wrong type refresh", map[string]any{"accessToken": "synthetic-access", "refreshToken": true, "expiresAt": past}, false, 0, false},
		{"unexpired access does not rescue null refresh", map[string]any{"accessToken": "synthetic-access", "refreshToken": nil, "expiresAt": future}, false, 0, false},
		{"refresh without access", map[string]any{"refreshToken": "synthetic-refresh", "expiresAt": past}, false, 0, false},
		{"null access with refresh", map[string]any{"accessToken": nil, "refreshToken": "synthetic-refresh", "expiresAt": past}, false, 0, false},
		{"empty access with refresh", map[string]any{"accessToken": "", "refreshToken": "synthetic-refresh", "expiresAt": past}, false, 0, false},
		{"whitespace access with refresh", map[string]any{"accessToken": " \t", "refreshToken": "synthetic-refresh", "expiresAt": past}, false, 0, false},
		{"wrong type access with refresh", map[string]any{"accessToken": 42, "refreshToken": "synthetic-refresh", "expiresAt": past}, false, 0, false},
		{"null OAuth", nil, false, 0, false},
		{"nonobject OAuth", []any{}, false, 0, false},
		{"null expiry with refresh", map[string]any{"accessToken": "synthetic-access", "refreshToken": "synthetic-refresh", "expiresAt": nil}, false, 0, false},
		{"zero expiry with refresh", map[string]any{"accessToken": "synthetic-access", "refreshToken": "synthetic-refresh", "expiresAt": 0}, false, 0, false},
		{"negative expiry with refresh", map[string]any{"accessToken": "synthetic-access", "refreshToken": "synthetic-refresh", "expiresAt": -1}, false, 0, false},
		{"wrong type expiry with refresh", map[string]any{"accessToken": "synthetic-access", "refreshToken": "synthetic-refresh", "expiresAt": "not-a-timestamp"}, false, 0, false},
		{"fractional expiry with refresh", map[string]any{"accessToken": "synthetic-access", "refreshToken": "synthetic-refresh", "expiresAt": float64(past) + 0.5}, false, 0, false},
		{"overflowing expiry with refresh", map[string]any{"accessToken": "synthetic-access", "refreshToken": "synthetic-refresh", "expiresAt": 1e30}, false, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, prof := claudeLifecycleFixture(t)
			legacy := filepath.Join(claudeLegacyDirForProfile(prof), ".credentials.json")
			selected := claudeXDGCredentialsPathForProfile(prof)
			if tc.legacyOnly {
				selected = legacy
			} else {
				// A healthy ignored account must never supply the selected
				// account's missing or malformed refresh capability.
				writeClaudeLifecycleJSON(t, legacy, `{"claudeAiOauth":{"accessToken":"ignored-access","refreshToken":"ignored-refresh"}}`)
			}
			data, err := json.Marshal(map[string]any{"claudeAiOauth": tc.oauth})
			if err != nil {
				t.Fatal(err)
			}
			writeClaudeLifecycleJSON(t, selected, string(data))
			p := New()
			result, err := p.ValidateToken(context.Background(), prof, true)
			if err != nil || result == nil || result.Valid != tc.valid {
				t.Fatalf("selected grant validation = %+v, %v; want valid=%v", result, err, tc.valid)
			}
			if tc.expiresAt == 0 {
				if !result.ExpiresAt.IsZero() {
					t.Fatalf("unexpected expiry from another grant: %v", result.ExpiresAt)
				}
			} else if result.ExpiresAt.UnixMilli() != tc.expiresAt {
				t.Fatalf("expiry = %v, want selected grant timestamp %d", result.ExpiresAt, tc.expiresAt)
			}
			if (result.Error == "") != tc.valid || result.Method != "passive" {
				t.Fatalf("validation did not report its result accurately: %+v", result)
			}
			if unchanged, err := os.ReadFile(selected); err != nil || !bytes.Equal(unchanged, data) {
				t.Fatalf("passive validation modified the native credential: %v", err)
			}
		})
	}
}

func TestValidateTokenPassive_ExpiryBelongsToSelectedArtifact(t *testing.T) {
	past := time.Now().Add(-2 * time.Hour).Truncate(time.Second)
	future := time.Now().Add(4 * time.Hour).Truncate(time.Second)
	modern := func(expiry time.Time, refresh bool) string {
		oauth := map[string]any{"accessToken": "synthetic-primary-access"}
		if !expiry.IsZero() {
			oauth["expiresAt"] = expiry.UnixMilli()
		}
		if refresh {
			oauth["refreshToken"] = "synthetic-primary-refresh"
		}
		data, err := json.Marshal(map[string]any{"claudeAiOauth": oauth})
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	legacyAuth := func(expiry time.Time) string {
		return fmt.Sprintf(`{"access_token":"synthetic-legacy-access","expires_at":%q}`, expiry.Format(time.RFC3339))
	}
	legacyState := func(expiry time.Time) string {
		return fmt.Sprintf(`{"sessionKey":"synthetic-legacy-session","expiresAt":%d}`, expiry.UnixMilli())
	}
	for _, layout := range []string{"XDG", "legacy"} {
		for _, tc := range []struct {
			name    string
			files   map[string]string
			valid   bool
			expires time.Time
		}{
			{"modern token ignores expired legacy state", map[string]string{".credentials.json": modern(future, false), ".claude.json": legacyState(past)}, true, future},
			{"modern token ignores expired auth file", map[string]string{".credentials.json": modern(future, false), "auth.json": legacyAuth(past)}, true, future},
			{"empty secondary auth does not invalidate modern primary", map[string]string{".credentials.json": modern(future, false), "auth.json": `{}`}, true, future},
			{"renewable modern token ignores expired secondary grants", map[string]string{".credentials.json": modern(past, true), "auth.json": legacyAuth(past), ".claude.json": legacyState(past)}, true, past},
			{"unknown modern expiry does not borrow old deadline", map[string]string{".credentials.json": modern(time.Time{}, true), ".claude.json": legacyState(past)}, true, time.Time{}},
			{"expired selected modern token remains invalid", map[string]string{".credentials.json": modern(past, false), "auth.json": legacyAuth(future), ".claude.json": legacyState(future)}, false, past},
			{"empty modern primary cannot borrow legacy grant", map[string]string{".credentials.json": `{}`, ".claude.json": legacyState(future)}, false, time.Time{}},
			{"malformed modern primary cannot borrow legacy grant", map[string]string{".credentials.json": `{broken`, ".claude.json": legacyState(future)}, false, time.Time{}},
			{"malformed secondary auth stays invalid", map[string]string{".credentials.json": modern(future, true), "auth.json": `{broken`}, false, time.Time{}},
			{"malformed mixed state stays invalid", map[string]string{".credentials.json": modern(future, true), ".claude.json": `{broken`}, false, time.Time{}},
			{"legacy auth ignores older state", map[string]string{"auth.json": legacyAuth(future), ".claude.json": legacyState(past)}, true, future},
			{"expired selected legacy auth remains invalid", map[string]string{"auth.json": legacyAuth(past), ".claude.json": legacyState(future)}, false, past},
			{"empty legacy primary cannot borrow state", map[string]string{"auth.json": `{}`, ".claude.json": legacyState(future)}, false, time.Time{}},
			{"legacy API key does not borrow state expiry", map[string]string{"auth.json": `{"apiKey":"synthetic-stored-key"}`, ".claude.json": legacyState(past)}, true, time.Time{}},
			{"selected legacy state retains its expiry", map[string]string{".claude.json": legacyState(future)}, true, future},
			{"expired selected legacy state remains invalid", map[string]string{".claude.json": legacyState(past)}, false, past},
			{"configured helper remains usable", map[string]string{"settings.json": `{"apiKeyHelper":"synthetic-helper-must-not-execute"}`, ".claude.json": `{"projects":{},"expiresAt":1}`}, true, time.Time{}},
		} {
			t.Run(layout+"/"+tc.name, func(t *testing.T) {
				_, prof := claudeLifecycleFixture(t)
				dir := claudeConfigDirForProfile(prof)
				if layout == "legacy" {
					dir = claudeLegacyDirForProfile(prof)
				}
				before := make(map[string]os.FileInfo)
				for name, content := range tc.files {
					path := filepath.Join(dir, name)
					if layout == "legacy" && name == ".claude.json" {
						path = filepath.Join(prof.HomePath(), name)
					}
					writeClaudeLifecycleJSON(t, path, content)
					info, err := os.Stat(path)
					if err != nil {
						t.Fatal(err)
					}
					before[path] = info
				}
				result, err := New().ValidateToken(context.Background(), prof, true)
				if err != nil || result == nil || result.Valid != tc.valid {
					t.Fatalf("validation = %+v, %v; want valid=%v", result, err, tc.valid)
				}
				if !result.ExpiresAt.Equal(tc.expires) {
					t.Fatalf("expiry = %v, want selected artifact expiry %v", result.ExpiresAt, tc.expires)
				}
				if result.Method != "passive" || (result.Error == "") != tc.valid {
					t.Fatalf("inconsistent passive outcome: %+v", result)
				}
				for path, info := range before {
					data, err := os.ReadFile(path)
					if err != nil || string(data) != tc.files[filepath.Base(path)] {
						t.Fatalf("validation changed stored authentication at %s: %v", path, err)
					}
					after, err := os.Stat(path)
					if err != nil || !os.SameFile(info, after) || info.Mode() != after.Mode() || !info.ModTime().Equal(after.ModTime()) {
						t.Fatalf("validation changed file identity at %s: %v", path, err)
					}
				}
			})
		}
	}
}

func TestValidateTokenPassive_EmptyLegacyAuthPreservesSettingsMode(t *testing.T) {
	for _, layout := range []string{"XDG", "legacy"} {
		for _, mode := range []provider.AuthMode{provider.AuthModeOAuth, provider.AuthModeAPIKey} {
			for _, tc := range []struct {
				name, settings string
				valid          bool
			}{
				{"helper", `{"apiKeyHelper":"synthetic-helper-must-not-execute"}`, true},
				{"stored key", `{"apiKey":"synthetic-stored-key"}`, true},
				{"policy only", `{"model":"sonnet"}`, false},
				{"invalid helper", `{"apiKeyHelper":42}`, false},
				{"missing settings", "", false},
			} {
				t.Run(layout+"/"+string(mode)+"/"+tc.name, func(t *testing.T) {
					_, prof := claudeLifecycleFixture(t)
					prof.AuthMode = string(mode)
					dir := claudeConfigDirForProfile(prof)
					if layout == "legacy" {
						dir = claudeLegacyDirForProfile(prof)
					}
					writeClaudeLifecycleJSON(t, filepath.Join(dir, "auth.json"), `{}`)
					if tc.settings != "" {
						writeClaudeLifecycleJSON(t, filepath.Join(dir, "settings.json"), tc.settings)
					}
					result, err := New().ValidateToken(context.Background(), prof, true)
					if err != nil || result == nil || result.Valid != tc.valid {
						t.Fatalf("settings mode validation = %+v, %v; want valid=%v", result, err, tc.valid)
					}
					if result.Method != "passive" || !result.ExpiresAt.IsZero() || (result.Error == "") != tc.valid {
						t.Fatalf("inconsistent settings mode outcome: %+v", result)
					}
					for name, want := range map[string]string{"auth.json": `{}`, "settings.json": tc.settings} {
						if want == "" {
							continue
						}
						data, err := os.ReadFile(filepath.Join(dir, name))
						if err != nil || string(data) != want {
							t.Fatalf("passive validation changed %s: %v", name, err)
						}
					}
				})
			}
		}
	}
}

func claudeLifecycleFixture(t *testing.T) (string, *profile.Profile) {
	t.Helper()
	realHome := t.TempDir()
	t.Setenv("HOME", realHome)
	t.Setenv("USERPROFILE", realHome)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(realHome, ".config"))
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("CAAM_KEYCHAIN", "0")
	return realHome, &profile.Profile{Name: "isolated", Provider: "claude", AuthMode: "oauth", BasePath: t.TempDir()}
}

func TestOAuthLoginUsesSelectedClaudeConfigWithoutAmbientCredential(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture; Windows environment merging is tested in provider")
	}
	realHome, prof := claudeLifecycleFixture(t)
	binDir := filepath.Join(t.TempDir(), "bin")
	if err := os.MkdirAll(binDir, 0700); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
test "$HOME" = "$CAAM_TEST_SELECTED_HOME" || exit 11
test "$CLAUDE_CONFIG_DIR" = "$CAAM_TEST_SELECTED_CONFIG" || exit 12
test -z "$ANTHROPIC_API_KEY$ANTHROPIC_AUTH_TOKEN$CLAUDE_CODE_OAUTH_TOKEN$CLAUDE_CODE_USE_BEDROCK$ANTHROPIC_PROFILE" || exit 13
test "$OPENAI_API_KEY" = unrelated || exit 14
test -z "${CLAUDE_SECURESTORAGE_CONFIG_DIR+present}" || exit 15
printf success > "$CAAM_TEST_LOGIN_MARKER"
`
	if err := os.WriteFile(filepath.Join(binDir, "claude"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(realHome, "host-config"))
	t.Setenv("CLAUDE_SECURESTORAGE_CONFIG_DIR", "")
	for _, key := range []string{"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_USE_BEDROCK", "ANTHROPIC_PROFILE"} {
		t.Setenv(key, "synthetic-ambient")
	}
	t.Setenv("OPENAI_API_KEY", "unrelated")
	t.Setenv("CAAM_TEST_SELECTED_HOME", prof.HomePath())
	t.Setenv("CAAM_TEST_SELECTED_CONFIG", claudeConfigDirForProfile(prof))
	marker := filepath.Join(realHome, "login-ran")
	t.Setenv("CAAM_TEST_LOGIN_MARKER", marker)
	if err := New().Login(context.Background(), prof); err != nil {
		t.Fatal(err)
	}
	if content, err := os.ReadFile(marker); err != nil || string(content) != "success" {
		t.Fatalf("native login did not use selected environment: %q, %v", content, err)
	}
}

func writeClaudeLifecycleJSON(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
}

func readClaudeLifecycleJSON(t *testing.T, path string) map[string]interface{} {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]interface{}
	if err := json.Unmarshal(data, &obj); err != nil {
		t.Fatal(err)
	}
	return obj
}

func TestIsolatedClaudeSharedSettingsLifecycle(t *testing.T) {
	realHome, prof := claudeLifecycleFixture(t)
	shared := filepath.Join(realHome, ".claude", "settings.json")
	writeClaudeLifecycleJSON(t, shared, `{"permissions":{"allow":["Read"]},"model":"initial","hooks":{"Stop":[]},"apiKeyHelper":"host-secret","env":{"ANTHROPIC_API_KEY":"host-key"}}`)
	writeClaudeLifecycleJSON(t, filepath.Join(realHome, ".claude.json"), `{"oauthAccount":{"accountUuid":"host"},"mcpServers":{"current":{}}}`)
	p := New()
	if err := p.PrepareProfile(context.Background(), prof); err != nil {
		t.Fatal(err)
	}
	for _, path := range claudeSettingsPathsForProfile(prof) {
		got := readClaudeLifecycleJSON(t, path)
		if got["model"] != "initial" || got["permissions"] == nil || got["apiKeyHelper"] != nil || got["env"] != nil {
			t.Fatalf("new profile lost policy or copied host auth: %#v", got)
		}
	}
	statePath := filepath.Join(claudeConfigDirForProfile(prof), ".claude.json")
	if got := readClaudeLifecycleJSON(t, statePath); got["oauthAccount"] != nil || got["mcpServers"] == nil {
		t.Fatalf("new native state copied the host account or lost MCP policy: %#v", got)
	}
	settingsPath := filepath.Join(claudeConfigDirForProfile(prof), "settings.json")
	writeClaudeLifecycleJSON(t, settingsPath, `{"apiKeyHelper":"profile-helper","env":{"ANTHROPIC_API_KEY":"profile-key"},"model":"old","hooks":{"Stop":[]}}`)
	writeClaudeLifecycleJSON(t, shared, `{"permissions":{"allow":[]},"model":"current","apiKeyHelper":"other-host-secret"}`)
	beforeHost, _ := os.ReadFile(shared)
	if err := p.PrepareRun(context.Background(), prof); err != nil {
		t.Fatal(err)
	}
	for _, path := range claudeSettingsPathsForProfile(prof) {
		got := readClaudeLifecycleJSON(t, path)
		if got["model"] != "current" || got["hooks"] != nil || got["permissions"] == nil {
			t.Fatalf("launch retained stale policy or revived a deleted hook: %#v", got)
		}
	}
	got := readClaudeLifecycleJSON(t, settingsPath)
	if got["apiKeyHelper"] != "profile-helper" || got["env"].(map[string]interface{})["ANTHROPIC_API_KEY"] != "profile-key" {
		t.Fatalf("refresh changed the selected account: %#v", got)
	}
	afterHost, _ := os.ReadFile(shared)
	if !bytes.Equal(beforeHost, afterHost) {
		t.Fatal("profile refresh changed canonical host settings")
	}
}

func TestIsolatedClaudeExplicitSharedConfigDirectory(t *testing.T) {
	for _, canonicalExists := range []bool{false, true} {
		t.Run(map[bool]string{false: "missing canonical source", true: "canonical source present"}[canonicalExists], func(t *testing.T) {
			realHome, prof := claudeLifecycleFixture(t)
			writeClaudeLifecycleJSON(t, filepath.Join(realHome, ".claude", "settings.json"), `{"model":"ignored-legacy","apiKeyHelper":"ignored-secret"}`)
			explicit := t.TempDir()
			t.Setenv("CLAUDE_CONFIG_DIR", explicit)
			want := "profile-policy"
			if canonicalExists {
				writeClaudeLifecycleJSON(t, filepath.Join(explicit, "settings.json"), `{"model":"canonical","apiKeyHelper":"host-secret"}`)
				want = "canonical"
			}
			path := filepath.Join(claudeConfigDirForProfile(prof), "settings.json")
			writeClaudeLifecycleJSON(t, path, `{"model":"profile-policy","apiKeyHelper":"profile-helper"}`)
			if err := New().PrepareRun(context.Background(), prof); err != nil {
				t.Fatal(err)
			}
			got := readClaudeLifecycleJSON(t, path)
			if got["model"] != want || got["apiKeyHelper"] != "profile-helper" {
				t.Fatalf("explicit canonical directory was ignored: %#v", got)
			}
		})
	}
}

func TestIsolatedClaudePreparationFailsBeforeChangingSettings(t *testing.T) {
	realHome, prof := claudeLifecycleFixture(t)
	shared := filepath.Join(realHome, ".claude", "settings.json")
	writeClaudeLifecycleJSON(t, shared, `{"model":"new"}`)
	legacy := filepath.Join(claudeLegacyDirForProfile(prof), "settings.json")
	writeClaudeLifecycleJSON(t, legacy, `{"model":"old"}`)
	xdg := filepath.Join(claudeConfigDirForProfile(prof), "settings.json")
	writeClaudeLifecycleJSON(t, xdg, `{broken`)
	before, _ := os.ReadFile(legacy)
	if err := New().PrepareRun(context.Background(), prof); err == nil {
		t.Fatal("malformed destination settings allowed launch preparation")
	}
	after, _ := os.ReadFile(legacy)
	if !bytes.Equal(before, after) {
		t.Fatal("preflight failure partially changed the other settings destination")
	}
}

func TestIsolatedClaudeAPIHelperMergesPolicy(t *testing.T) {
	_, prof := claudeLifecycleFixture(t)
	path := filepath.Join(claudeConfigDirForProfile(prof), "settings.json")
	writeClaudeLifecycleJSON(t, path, `{"permissions":{"allow":["Read"]},"model":"kept","hooks":{"Stop":[]},"env":{"EDITOR":"vim"},"apiKeyHelper":"old"}`)
	if err := New().setupAPIKeyHelper(prof); err != nil {
		t.Fatal(err)
	}
	got := readClaudeLifecycleJSON(t, path)
	if got["apiKeyHelper"] != filepath.Join(prof.BasePath, "api_key_helper.sh") || got["model"] != "kept" || got["permissions"] == nil || got["hooks"] == nil || got["env"] == nil {
		t.Fatalf("API enrollment truncated workflow policy: %#v", got)
	}
}

func TestIsolatedClaudeImportUsesSelectedNativeStoreAndLivePolicy(t *testing.T) {
	realHome, prof := claudeLifecycleFixture(t)
	writeClaudeLifecycleJSON(t, filepath.Join(realHome, ".claude", "settings.json"), `{"model":"current","permissions":{"allow":["Read"]},"apiKeyHelper":"host"}`)
	p := New()
	if err := p.PrepareProfile(context.Background(), prof); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(t.TempDir(), "settings.json")
	writeClaudeLifecycleJSON(t, source, `{"model":"stale","apiKeyHelper":"selected-account","env":{"ANTHROPIC_API_KEY":"selected-key"}}`)
	paths, err := p.ImportAuth(context.Background(), source, prof)
	if err != nil {
		t.Fatal(err)
	}
	env, err := p.Env(context.Background(), prof)
	if err != nil {
		t.Fatal(err)
	}
	wantPath := filepath.Join(env["CLAUDE_CONFIG_DIR"], "settings.json")
	if len(paths) != 1 || paths[0] != wantPath {
		t.Fatalf("import destinations %v do not match native config %s", paths, wantPath)
	}
	got := readClaudeLifecycleJSON(t, wantPath)
	if got["model"] != "current" || got["permissions"] == nil || got["apiKeyHelper"] != "selected-account" {
		t.Fatalf("import reverted policy or selected another account: %#v", got)
	}
	ignored := readClaudeLifecycleJSON(t, filepath.Join(claudeLegacyDirForProfile(prof), "settings.json"))
	if ignored["apiKeyHelper"] != nil || ignored["env"] != nil {
		t.Fatalf("import duplicated authentication into the ignored store: %#v", ignored)
	}
}

func TestIsolatedClaudeLogoutRetainsPolicyWithoutLogin(t *testing.T) {
	_, prof := claudeLifecycleFixture(t)
	prof.AuthMode = "api-key"
	for _, path := range claudeSettingsPathsForProfile(prof) {
		writeClaudeLifecycleJSON(t, path, `{"apiKeyHelper":"account","env":{"ANTHROPIC_API_KEY":"key"},"model":"kept","permissions":{"allow":["Read"]}}`)
	}
	statePath := filepath.Join(claudeConfigDirForProfile(prof), ".claude.json")
	writeClaudeLifecycleJSON(t, statePath, `{"oauthAccount":{"accountUuid":"account"},"oauthToken":"token","mcpServers":{"kept":{}}}`)
	writeCredentialsFileAt(t, claudeXDGCredentialsPathForProfile(prof), time.Now().Add(time.Hour).UnixMilli())
	p := New()
	if err := p.Logout(context.Background(), prof); err != nil {
		t.Fatal(err)
	}
	for _, path := range claudeSettingsPathsForProfile(prof) {
		got := readClaudeLifecycleJSON(t, path)
		if got["model"] != "kept" || got["permissions"] == nil || got["apiKeyHelper"] != nil || got["env"] != nil {
			t.Fatalf("logout lost policy or retained account settings: %#v", got)
		}
	}
	if got := readClaudeLifecycleJSON(t, statePath); got["mcpServers"] == nil || got["oauthToken"] != nil || got["oauthAccount"] != nil {
		t.Fatalf("logout mishandled native state: %#v", got)
	}
	status, err := p.Status(context.Background(), prof)
	if err != nil || status.LoggedIn {
		t.Fatalf("policy was reported as a login: %+v, %v", status, err)
	}
	validation, err := p.ValidateToken(context.Background(), prof, true)
	if err != nil || validation.Valid {
		t.Fatalf("policy validated as credentials: %+v, %v", validation, err)
	}
	t.Setenv("CLAUDE_CONFIG_DIR", claudeConfigDirForProfile(prof))
	detection, err := p.DetectExistingAuth()
	if err != nil || detection.Found {
		t.Fatalf("retained native settings were discovered as auth: %+v, %v", detection, err)
	}
}

func TestIsolatedClaudePerProfilePolicyAndPureEnv(t *testing.T) {
	realHome, prof := claudeLifecycleFixture(t)
	writeClaudeLifecycleJSON(t, claudesettings.CAAMConfigPath(), `{"claude_settings":{"mode":"per-profile"}}`)
	writeClaudeLifecycleJSON(t, filepath.Join(realHome, ".claude", "settings.json"), `{"model":"host","env":{"CLAUDE_SECURESTORAGE_CONFIG_DIR":"host-only-store"}}`)
	if _, err := New().Env(context.Background(), prof); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(prof.HomePath()); !os.IsNotExist(err) {
		t.Fatalf("Env mutated the profile: %v", err)
	}
	for _, path := range claudeSettingsPathsForProfile(prof) {
		writeClaudeLifecycleJSON(t, path, `{"model":"own","apiKeyHelper":"own-helper"}`)
	}
	if err := New().PrepareRun(context.Background(), prof); err != nil {
		t.Fatal(err)
	}
	for _, path := range claudeSettingsPathsForProfile(prof) {
		if got := readClaudeLifecycleJSON(t, path); got["model"] != "own" || got["apiKeyHelper"] != "own-helper" {
			t.Fatalf("per-profile policy was overwritten: %#v", got)
		}
	}
}

func TestIsolatedClaudeNativeReaderAgreesWithValidation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("synthetic native reader uses a POSIX shell")
	}
	for _, scenario := range []string{"legacy-only", "XDG authoritative", "expired XDG", "malformed XDG"} {
		t.Run(scenario, func(t *testing.T) {
			_, prof := claudeLifecycleFixture(t)
			legacy := filepath.Join(claudeLegacyDirForProfile(prof), ".credentials.json")
			xdg := claudeXDGCredentialsPathForProfile(prof)
			writeCredentialsFileAt(t, legacy, time.Now().Add(8*time.Hour).UnixMilli())
			selected := legacy
			if scenario != "legacy-only" {
				selected = xdg
				expiry := time.Now().Add(time.Hour)
				if scenario == "expired XDG" {
					expiry = time.Now().Add(-time.Hour)
				}
				writeCredentialsFileAt(t, xdg, expiry.UnixMilli())
				if scenario == "malformed XDG" {
					writeClaudeLifecycleJSON(t, xdg, `{broken`)
				}
			}
			p := New()
			if err := p.PrepareRun(context.Background(), prof); err != nil {
				t.Fatal(err)
			}
			env, err := p.Env(context.Background(), prof)
			if err != nil {
				t.Fatal(err)
			}
			if env["CLAUDE_CONFIG_DIR"] != filepath.Dir(selected) {
				t.Fatalf("native config = %q, selected path = %q", env["CLAUDE_CONFIG_DIR"], selected)
			}
			command := exec.Command("sh", "-c", `cat "$CLAUDE_CONFIG_DIR/.credentials.json"`)
			command.Env = os.Environ()
			for key, value := range env {
				command.Env = append(command.Env, key+"="+value)
			}
			read, err := command.Output()
			if err != nil {
				t.Fatal(err)
			}
			want, _ := os.ReadFile(selected)
			if !bytes.Equal(read, want) {
				t.Fatal("synthetic native CLI read another credential source")
			}
			validation, err := p.ValidateToken(context.Background(), prof, true)
			wantValid := scenario == "legacy-only" || scenario == "XDG authoritative"
			if err != nil || validation.Valid != wantValid {
				t.Fatalf("native-source validation mismatch: %+v, %v", validation, err)
			}
			if scenario == "XDG authoritative" {
				var token struct {
					OAuth struct {
						Expiry int64 `json:"expiresAt"`
					} `json:"claudeAiOauth"`
				}
				if err := json.Unmarshal(read, &token); err != nil {
					t.Fatal(err)
				}
				if validation.ExpiresAt.UnixMilli() != token.OAuth.Expiry {
					t.Fatal("validation borrowed the ignored legacy token's later expiry")
				}
				ignoredBefore, _ := os.ReadFile(legacy)
				source := filepath.Join(t.TempDir(), ".credentials.json")
				writeCredentialsFileAt(t, source, time.Now().Add(2*time.Hour).UnixMilli())
				imported, err := p.ImportAuth(context.Background(), source, prof)
				if err != nil || len(imported) != 1 || imported[0] != selected {
					t.Fatalf("credential import did not target only the native store: %v, %v", imported, err)
				}
				ignoredAfter, _ := os.ReadFile(legacy)
				if !bytes.Equal(ignoredBefore, ignoredAfter) {
					t.Fatal("credential import duplicated a generation into the ignored store")
				}
				reader := exec.Command("sh", "-c", `cat "$CLAUDE_CONFIG_DIR/.credentials.json"`)
				reader.Env = command.Env
				read, err = reader.Output()
				want, _ = os.ReadFile(source)
				if err != nil || !bytes.Equal(read, want) {
					t.Fatalf("native reader did not see imported credentials: %v", err)
				}
			}
		})
	}
}

func TestIsolatedClaudeRejectsKnownConflictingAccounts(t *testing.T) {
	_, prof := claudeLifecycleFixture(t)
	writeClaudeLifecycleJSON(t, filepath.Join(claudeLegacyDirForProfile(prof), ".credentials.json"), `{"claudeAiOauth":{"accessToken":"legacy","accountId":"alice"}}`)
	writeClaudeLifecycleJSON(t, claudeXDGCredentialsPathForProfile(prof), `{"claudeAiOauth":{"accessToken":"xdg","accountId":"bob"}}`)
	p := New()
	if _, err := p.Env(context.Background(), prof); err == nil {
		t.Fatal("conflicting accounts were assigned a launch environment")
	}
	if err := p.PrepareRun(context.Background(), prof); err == nil {
		t.Fatal("conflicting accounts passed launch preparation")
	}
	if _, err := p.Status(context.Background(), prof); err == nil {
		t.Fatal("conflicting accounts were reported as one profile")
	}
	validation, err := p.ValidateToken(context.Background(), prof, true)
	if err != nil || validation.Valid || !strings.Contains(validation.Error, "conflicting accounts") {
		t.Fatalf("conflict was not retained in validation: %+v, %v", validation, err)
	}
}

func TestIsolatedClaudeLegacyStateMovesToSelectedNativeLocation(t *testing.T) {
	realHome, prof := claudeLifecycleFixture(t)
	writeClaudeLifecycleJSON(t, filepath.Join(realHome, ".claude.json"), `{"oauthAccount":{"accountUuid":"host"},"mcpServers":{"current":{}}}`)
	oldState := filepath.Join(prof.HomePath(), ".claude.json")
	writeClaudeLifecycleJSON(t, oldState, `{"oauthToken":"profile-token","oauthAccount":{"accountUuid":"profile"},"mcpServers":{"old":{}}}`)
	p := New()
	if err := p.PrepareRun(context.Background(), prof); err != nil {
		t.Fatal(err)
	}
	env, err := p.Env(context.Background(), prof)
	if err != nil {
		t.Fatal(err)
	}
	if env["CLAUDE_CONFIG_DIR"] != claudeLegacyDirForProfile(prof) {
		t.Fatal("legacy-only profile unexpectedly selected XDG")
	}
	state := readClaudeLifecycleJSON(t, filepath.Join(env["CLAUDE_CONFIG_DIR"], ".claude.json"))
	if state["oauthToken"] != "profile-token" || state["oauthAccount"].(map[string]interface{})["accountUuid"] != "profile" || state["mcpServers"].(map[string]interface{})["current"] == nil {
		t.Fatalf("native state lost its account or current shared policy: %#v", state)
	}
}

func TestIsolatedClaudeImportRejectsPolicyOnlyAndNewAccountConflict(t *testing.T) {
	_, prof := claudeLifecycleFixture(t)
	sourceDir := t.TempDir()
	settingsSource := filepath.Join(sourceDir, "settings.json")
	writeClaudeLifecycleJSON(t, settingsSource, `{"model":"policy-only"}`)
	p := New()
	if _, err := p.ImportAuth(context.Background(), settingsSource, prof); err == nil {
		t.Fatal("policy-only settings imported as a login")
	}
	legacy := filepath.Join(claudeLegacyDirForProfile(prof), ".credentials.json")
	xdg := claudeXDGCredentialsPathForProfile(prof)
	for _, path := range []string{legacy, xdg} {
		writeClaudeLifecycleJSON(t, path, `{"claudeAiOauth":{"accessToken":"current","accountId":"alice"}}`)
	}
	source := filepath.Join(sourceDir, ".credentials.json")
	writeClaudeLifecycleJSON(t, source, `{"claudeAiOauth":{"accessToken":"other","accountId":"bob"}}`)
	before, _ := os.ReadFile(xdg)
	if _, err := p.ImportAuth(context.Background(), source, prof); err == nil {
		t.Fatal("import introduced known conflicting account stores")
	}
	after, _ := os.ReadFile(xdg)
	if !bytes.Equal(before, after) {
		t.Fatal("rejected import changed the selected native credential")
	}
}
