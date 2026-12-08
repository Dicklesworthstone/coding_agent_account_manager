package refresh

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	profilepkg "github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	caamsync "github.com/Dicklesworthstone/coding_agent_account_manager/internal/sync"
)

type transactionFixture struct {
	vault              *authfile.Vault
	health             *health.Storage
	profiles           *profilepkg.Store
	source, live, home string
	original           []byte
}

func newTransactionFixture(t *testing.T, provider string) transactionFixture {
	t.Helper()
	root := t.TempDir()
	t.Setenv("CAAM_HOME", root)
	t.Setenv("CODEX_HOME", filepath.Join(root, "live-codex"))
	t.Setenv("GEMINI_HOME", filepath.Join(root, "live-gemini"))
	f := transactionFixture{
		vault:    authfile.NewVault(filepath.Join(root, "vault")),
		health:   health.NewStorage(filepath.Join(root, "health.json")),
		profiles: profilepkg.NewStore(filepath.Join(root, "custom-profiles")),
	}
	prof, err := f.profiles.Create(provider, "work", "oauth")
	if err != nil {
		t.Fatal(err)
	}
	file := "auth.json"
	f.live = filepath.Join(os.Getenv("CODEX_HOME"), file)
	f.home = filepath.Join(prof.CodexHomePath(), file)
	body := map[string]any{
		"access_token": "SYNTHETIC-OLD-ACCESS", "refresh_token": "SYNTHETIC-OLD-REFRESH",
		"expires_at": time.Now().Add(time.Minute).Unix(), "account_id": "synthetic-account",
	}
	if provider == "gemini" {
		file = "oauth_creds.json"
		body["client_id"], body["client_secret"] = "SYNTHETIC-ID", "SYNTHETIC-SECRET"
		f.live = filepath.Join(os.Getenv("GEMINI_HOME"), file)
		f.home = filepath.Join(prof.HomePath(), ".gemini", file)
	}
	f.source = filepath.Join(f.vault.ProfilePath(provider, "work"), file)
	f.original, err = json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{f.source, f.live, f.home} {
		writeTransactionFile(t, path, f.original)
	}
	return f
}

func writeTransactionFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func transactionServer(t *testing.T, provider string, handler http.HandlerFunc) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	if provider == "codex" {
		before := CodexTokenURL
		CodexTokenURL = server.URL
		t.Cleanup(func() { CodexTokenURL = before })
	} else {
		before := GeminiTokenURL
		GeminiTokenURL = server.URL
		t.Cleanup(func() { GeminiTokenURL = before })
	}
}

func transactionResponse(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"access_token":"SYNTHETIC-NEW-ACCESS","refresh_token":"SYNTHETIC-NEW-REFRESH","expires_in":3600}`))
}

func TestRefreshQueuesOnlyAcceptedVaultPublication(t *testing.T) {
	for _, outcome := range []string{"accepted", "live-changed", "rejected", "queue-corrupt"} {
		t.Run(outcome, func(t *testing.T) {
			f := newTransactionFixture(t, "codex")
			t.Setenv("XDG_CONFIG_HOME", filepath.Join(filepath.Dir(f.vault.BasePath()), "config"))
			machine := caamsync.NewMachine("offline-peer", "localhost")
			if err := caamsync.UpdateSyncState(context.Background(), caamsync.SyncDataDir(), func(state *caamsync.SyncState) error {
				state.Pool.Enabled, state.Pool.AutoSync = true, true
				state.Pool.Machines[machine.ID] = machine
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			queuePath := filepath.Join(caamsync.SyncDataDir(), "queue.json")
			corrupt := []byte(`{"entries":`)
			if outcome == "queue-corrupt" {
				if err := os.WriteFile(queuePath, corrupt, 0600); err != nil {
					t.Fatal(err)
				}
			}
			var requests atomic.Int32
			transactionServer(t, "codex", func(w http.ResponseWriter, _ *http.Request) {
				requests.Add(1)
				if outcome == "rejected" {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
					return
				}
				if outcome == "live-changed" {
					writeTransactionFile(t, f.live, []byte(`{"access_token":"different-login","refresh_token":"different-family","account_id":"different-account"}`))
				}
				transactionResponse(w)
			})
			err := RefreshProfile(context.Background(), "codex", "work", f.vault, f.health, WithProfileStore(f.profiles))
			source, readErr := os.ReadFile(f.source)
			if readErr != nil || requests.Load() != 1 {
				t.Fatalf("refresh did not perform one owned exchange: requests=%d err=%v", requests.Load(), readErr)
			}
			if outcome == "rejected" {
				if err == nil || IsDeliveryIncomplete(err) || !bytes.Equal(source, f.original) {
					t.Fatalf("rejected exchange became a publication: %v", err)
				}
			} else {
				if !bytes.Contains(source, []byte("SYNTHETIC-NEW-ACCESS")) {
					t.Fatal("accepted vault grant was not retained")
				}
				wantWarning := outcome != "accepted"
				if (err != nil) != wantWarning || wantWarning && !IsDeliveryIncomplete(err) {
					t.Fatalf("publication or queue warning changed accepted-renewal classification: %v", err)
				}
			}
			if outcome == "queue-corrupt" {
				got, readErr := os.ReadFile(queuePath)
				if readErr != nil || !bytes.Equal(got, corrupt) || !strings.Contains(err.Error(), "automatic sync queue") {
					t.Fatal("queue persistence failure was hidden or erased durable state")
				}
				return
			}
			state, stateErr := caamsync.ReadSyncState(context.Background(), caamsync.SyncDataDir())
			if stateErr != nil {
				t.Fatal(stateErr)
			}
			if outcome == "rejected" {
				if len(state.Queue.Entries) != 0 {
					t.Fatal("rejected exchange queued a credential publication")
				}
				return
			}
			canonical, pathErr := filepath.EvalSymlinks(f.vault.BasePath())
			if pathErr != nil || len(state.Queue.Entries) != 1 || state.Queue.Entries[0].VaultPath != canonical || state.Queue.Entries[0].Provider != "codex" || state.Queue.Entries[0].Profile != "work" || state.Queue.Entries[0].Trigger != "refresh" {
				t.Fatal("accepted custom-vault renewal was not durably queued")
			}
		})
	}
}

func codexRefreshTestJWT(payload string) string {
	return "eyJhbGciOiJub25lIn0." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".SYNTHETIC"
}

func nativeCodexRefreshFixture(t *testing.T, nested bool) (transactionFixture, string) {
	t.Helper()
	f := newTransactionFixture(t, "codex")
	idToken := codexRefreshTestJWT(`{"sub":"synthetic-user","https://api.openai.com/auth":{"chatgpt_account_id":"synthetic-account","chatgpt_plan_type":"plus"}}`)
	tokens := map[string]any{
		"access_token": "SYNTHETIC-OLD-ACCESS", "refresh_token": "SYNTHETIC-OLD-REFRESH",
		"id_token": idToken, "account_id": "synthetic-account", "other_token_field": "preserve-token-metadata",
	}
	auth := tokens
	if nested {
		auth = map[string]any{"tokens": tokens}
	}
	auth["auth_mode"], auth["OPENAI_API_KEY"] = "chatgpt", nil
	auth["last_refresh"] = "2020-01-01T00:00:00Z"
	auth["large_counter"] = json.Number("9007199254740993")
	for _, location := range []struct{ path, label string }{
		{f.source, "vault"}, {f.live, "live"}, {f.home, "isolated"},
	} {
		auth["local_metadata"] = location.label
		data, err := json.Marshal(auth)
		if err != nil {
			t.Fatal(err)
		}
		writeTransactionFile(t, location.path, data)
		if location.path == f.source {
			f.original = data
		}
	}
	return f, idToken
}

// Exercise the real exchange and guarded publication, then try to restore the
// pre-refresh snapshot. Opaque access tokens make last_refresh the only proof
// of freshness, independent of any JWT issued-at value.
func TestCodexRefreshPublishesNativeGeneration(t *testing.T) {
	for _, nested := range []bool{false, true} {
		for _, returnedID := range []string{"returned", "omitted", "null"} {
			t.Run(fmt.Sprintf("nested=%v/id=%s", nested, returnedID), func(t *testing.T) {
				f, oldID := nativeCodexRefreshFixture(t, nested)
				newID := codexRefreshTestJWT(`{"sub":"synthetic-user","https://api.openai.com/auth":{"chatgpt_account_id":"synthetic-account","chatgpt_plan_type":"pro"}}`)
				response := map[string]any{
					"access_token": "SYNTHETIC-NEW-ACCESS", "refresh_token": "SYNTHETIC-NEW-REFRESH", "expires_in": 3600,
				}
				wantID := oldID
				if returnedID == "returned" {
					response["id_token"], wantID = newID, newID
				} else if returnedID == "null" {
					response["id_token"] = nil
				}
				var requests atomic.Int32
				transactionServer(t, "codex", func(w http.ResponseWriter, r *http.Request) {
					requests.Add(1)
					var request map[string]string
					if json.NewDecoder(r.Body).Decode(&request) != nil || request["refresh_token"] != "SYNTHETIC-OLD-REFRESH" {
						t.Error("refresh did not use the captured renewal token")
					}
					_ = json.NewEncoder(w).Encode(response)
				})
				started := time.Now()
				if err := RefreshProfile(context.Background(), "codex", "work", f.vault, f.health, WithProfileStore(f.profiles)); err != nil {
					t.Fatal(err)
				}
				finished := time.Now()
				if requests.Load() != 1 {
					t.Fatalf("refresh requests = %d, want one", requests.Load())
				}
				var stamp string
				for _, location := range []struct{ path, label string }{
					{f.source, "vault"}, {f.live, "live"}, {f.home, "isolated"},
				} {
					data, err := os.ReadFile(location.path)
					if err != nil {
						t.Fatal(err)
					}
					var auth map[string]any
					decoder := json.NewDecoder(bytes.NewReader(data))
					decoder.UseNumber()
					if err := decoder.Decode(&auth); err != nil {
						t.Fatal(err)
					}
					tokens := auth
					if nested {
						tokens = auth["tokens"].(map[string]any)
					}
					if tokens["id_token"] != wantID || tokens["access_token"] != "SYNTHETIC-NEW-ACCESS" || tokens["refresh_token"] != "SYNTHETIC-NEW-REFRESH" {
						t.Fatalf("%s did not receive the complete refresh generation", location.label)
					}
					if tokens["account_id"] != "synthetic-account" || tokens["other_token_field"] != "preserve-token-metadata" ||
						auth["local_metadata"] != location.label || auth["large_counter"] != json.Number("9007199254740993") ||
						auth["auth_mode"] != "chatgpt" || auth["OPENAI_API_KEY"] != nil {
						t.Fatalf("%s lost selected-account or destination-local metadata", location.label)
					}
					value, _ := auth["last_refresh"].(string)
					refreshedAt, err := time.Parse(time.RFC3339Nano, value)
					if err != nil || refreshedAt.Before(started) || refreshedAt.After(finished) {
						t.Fatalf("%s last_refresh does not describe this exchange", location.label)
					}
					if stamp != "" && value != stamp {
						t.Fatal("refresh destinations received different generation timestamps")
					}
					stamp = value
				}
				older := filepath.Join(f.vault.ProfilePath("codex", "older"), "auth.json")
				writeTransactionFile(t, older, f.original)
				if !authfile.CodexLiveIsNewer(f.live, older) {
					t.Fatal("renewed live grant is not protected from the older snapshot")
				}
				before, err := os.ReadFile(f.live)
				if err != nil {
					t.Fatal(err)
				}
				if err := f.vault.Restore(authfile.CodexAuthFiles(), "older"); err != nil {
					t.Fatal(err)
				}
				after, err := os.ReadFile(f.live)
				if err != nil || !bytes.Equal(before, after) {
					t.Fatal("restoring the older snapshot replaced a freshly renewed login")
				}
			})
		}
	}
}

func TestCodexRefreshPreservesAcceptedCredentialAliases(t *testing.T) {
	for _, layout := range []string{"flat aliases", "nested aliases", "duplicate fields", "flat with null tokens"} {
		t.Run(layout, func(t *testing.T) {
			f := newTransactionFixture(t, "codex")
			oldID := codexRefreshTestJWT(`{"sub":"synthetic-user"}`)
			newID := codexRefreshTestJWT(`{"sub":"synthetic-user","email":"synthetic@example.com"}`)
			tokens := map[string]any{
				"token": "SYNTHETIC-OLD-ACCESS", "refreshToken": "SYNTHETIC-OLD-REFRESH", "idToken": oldID,
				"expires": time.Now().Add(time.Hour).Unix(), "accountId": "synthetic-account",
			}
			auth := tokens
			if layout == "nested aliases" || layout == "duplicate fields" {
				auth = map[string]any{"tokens": tokens}
			} else if layout == "flat with null tokens" {
				auth["tokens"] = nil
			}
			if layout == "duplicate fields" {
				for _, fields := range []map[string]any{auth, tokens} {
					fields["access_token"], fields["accessToken"], fields["token"] = "SYNTHETIC-OLD-ACCESS", "SYNTHETIC-OLD-ACCESS", "SYNTHETIC-OLD-ACCESS"
					fields["refresh_token"], fields["refreshToken"] = "SYNTHETIC-OLD-REFRESH", "SYNTHETIC-OLD-REFRESH"
					fields["id_token"], fields["idToken"] = oldID, oldID
					fields["expires"] = tokens["expires"]
				}
			}
			auth["auth_mode"], auth["last_refresh"] = "chatgpt", "2020-01-01T00:00:00Z"
			before, err := json.Marshal(auth)
			if err != nil {
				t.Fatal(err)
			}
			if selected, err := authfile.ParseCodexCredential(before); err != nil || selected.Mode != "oauth" || selected.AccessToken != "SYNTHETIC-OLD-ACCESS" || !selected.HasRefresh {
				t.Fatalf("fixture is not an accepted OAuth layout: %v", err)
			}
			for _, path := range []string{f.source, f.live, f.home} {
				writeTransactionFile(t, path, before)
			}
			var requests atomic.Int32
			transactionServer(t, "codex", func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				var request map[string]string
				if json.NewDecoder(r.Body).Decode(&request) != nil || request["refresh_token"] != "SYNTHETIC-OLD-REFRESH" {
					t.Error("refresh did not use the selected native alias")
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token": "SYNTHETIC-NEW-ACCESS", "refresh_token": "SYNTHETIC-NEW-REFRESH", "id_token": newID, "expires_in": 3600,
				})
			})
			if err := RefreshProfile(context.Background(), "codex", "work", f.vault, f.health, WithProfileStore(f.profiles)); err != nil {
				t.Fatal(err)
			}
			if requests.Load() != 1 {
				t.Fatalf("refresh requests = %d, want one", requests.Load())
			}
			for _, path := range []string{f.source, f.live, f.home} {
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				selected, err := authfile.ParseCodexCredential(data)
				if err != nil || selected.Mode != "oauth" || selected.AccessToken != "SYNTHETIC-NEW-ACCESS" || !selected.HasRefresh || selected.AccountID != "synthetic-account" {
					t.Fatalf("refreshed aliases are no longer launchable: %v", err)
				}
				if bytes.Contains(data, []byte("SYNTHETIC-OLD")) || bytes.Contains(data, []byte(oldID)) {
					t.Fatal("refreshed document retained a stale credential alias")
				}
				var document map[string]any
				if err := json.Unmarshal(data, &document); err != nil {
					t.Fatal(err)
				}
				entry := document
				if nested, ok := document["tokens"].(map[string]any); ok {
					entry = nested
				}
				if entry["token"] != "SYNTHETIC-NEW-ACCESS" || entry["refreshToken"] != "SYNTHETIC-NEW-REFRESH" || entry["idToken"] != newID {
					t.Fatal("existing alias fields were not preserved with the new generation")
				}
			}
		})
	}
}

func TestCodexRefreshAliasGenerationDoesNotOverwriteAnotherLogin(t *testing.T) {
	f := newTransactionFixture(t, "codex")
	before := []byte(`{"tokens":{"token":"SYNTHETIC-OLD-ACCESS","refreshToken":"SYNTHETIC-OLD-REFRESH"}}`)
	other := []byte(`{"tokens":{"token":"SYNTHETIC-OTHER-ACCESS","refreshToken":"SYNTHETIC-OLD-REFRESH"}}`)
	writeTransactionFile(t, f.source, before)
	writeTransactionFile(t, f.live, other)
	writeTransactionFile(t, f.home, before)
	transactionServer(t, "codex", func(w http.ResponseWriter, r *http.Request) { transactionResponse(w) })
	if err := RefreshProfile(context.Background(), "codex", "work", f.vault, f.health, WithProfileStore(f.profiles)); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(f.live)
	if err != nil || !bytes.Equal(got, other) {
		t.Fatal("matching renewal alias authorized overwriting a different access-token generation")
	}
	for _, path := range []string{f.source, f.home} {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Contains(got, []byte("SYNTHETIC-NEW-ACCESS")) || bytes.Contains(got, []byte("SYNTHETIC-OLD")) {
			t.Fatal("matching alias credential generation was not renewed")
		}
	}
}

func TestCodexRefreshUsesSelectedNestedIdentity(t *testing.T) {
	f, _ := nativeCodexRefreshFixture(t, true)
	staleID := codexRefreshTestJWT(`{"sub":"unused-root-user","https://api.openai.com/auth":{"chatgpt_account_id":"unused-root-account"}}`)
	newID := codexRefreshTestJWT(`{"sub":"synthetic-user","https://api.openai.com/auth":{"chatgpt_account_id":"synthetic-account","chatgpt_plan_type":"pro"}}`)
	for _, path := range []string{f.source, f.live, f.home} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var auth map[string]json.RawMessage
		if err := json.Unmarshal(data, &auth); err != nil {
			t.Fatal(err)
		}
		auth["id_token"], _ = json.Marshal(staleID)
		auth["account_id"], _ = json.Marshal("unused-root-account")
		data, err = json.Marshal(auth)
		if err != nil {
			t.Fatal(err)
		}
		writeTransactionFile(t, path, data)
	}
	transactionServer(t, "codex", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "SYNTHETIC-NEW-ACCESS", "refresh_token": "SYNTHETIC-NEW-REFRESH", "id_token": newID,
		})
	})
	if err := RefreshProfile(context.Background(), "codex", "work", f.vault, f.health, WithProfileStore(f.profiles)); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{f.source, f.live, f.home} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		selected, err := authfile.ParseCodexCredential(data)
		if err != nil || selected.AccountID != "synthetic-account" || selected.AccessToken != "SYNTHETIC-NEW-ACCESS" {
			t.Fatalf("unused root identity displaced the selected login: %v", err)
		}
		var auth map[string]any
		if err := json.Unmarshal(data, &auth); err != nil {
			t.Fatal(err)
		}
		if auth["id_token"] != newID || auth["account_id"] != "unused-root-account" {
			t.Fatal("refresh failed to update the token mirror or reassigned unrelated account metadata")
		}
	}
}

func TestCodexAliasRefreshRejectionStaysBoundToItsGrant(t *testing.T) {
	for _, nested := range []bool{false, true} {
		for _, accessField := range []string{"accessToken", "token"} {
			t.Run(fmt.Sprintf("nested=%v/access=%s", nested, accessField), func(t *testing.T) {
				f := newTransactionFixture(t, "codex")
				tokens := map[string]any{accessField: "SYNTHETIC-OLD-ACCESS", "refreshToken": "SYNTHETIC-REJECTED-REFRESH"}
				auth := tokens
				if nested {
					auth = map[string]any{"tokens": tokens}
				}
				writeSource := func() []byte {
					t.Helper()
					data, err := json.Marshal(auth)
					if err != nil {
						t.Fatal(err)
					}
					writeTransactionFile(t, f.source, data)
					return data
				}
				before := writeSource()
				var requests atomic.Int32
				transactionServer(t, "codex", func(w http.ResponseWriter, r *http.Request) {
					requests.Add(1)
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
				})
				err := RefreshProfile(context.Background(), "codex", "work", f.vault, f.health, WithProfileStore(f.profiles))
				var rejected *RefreshRejectedError
				if !errors.As(err, &rejected) || requests.Load() != 1 {
					t.Fatalf("alias refresh did not record the endpoint's rejection: %v", err)
				}
				h, err := f.health.GetProfile("codex", "work")
				if err != nil || h == nil || !h.ProviderRejected() || !h.TokenRenewable ||
					h.RejectedFingerprint == "" || h.RejectedFingerprint != health.CodexCredentialFingerprint(before) {
					t.Fatalf("rejection is not bound to the selected alias grant: %v", err)
				}
				tokens[accessField] = "SYNTHETIC-ROTATED-ACCESS"
				writeSource()
				h, err = f.health.GetProfile("codex", "work")
				if err != nil || h == nil || !h.ProviderRejected() {
					t.Fatal("changing only the access token erased a refresh-grant rejection")
				}
				tokens["refreshToken"] = "SYNTHETIC-NEW-LOGIN-REFRESH"
				writeSource()
				h, err = f.health.GetProfile("codex", "work")
				if err != nil || h == nil || h.ProviderRejected() || !h.TokenRenewable || h.CredentialFingerprint == "" {
					t.Fatal("the previous rejection blocked a new alias login")
				}
			})
		}
	}
}

func TestCodexRefreshRejectsInvalidIdentityResponse(t *testing.T) {
	for _, tc := range []struct{ name, idToken, accessToken string }{
		{"malformed JWT", "SYNTHETIC-INVALID-ID", ""},
		{"null claims", codexRefreshTestJWT(`null`), ""},
		{"array claims", codexRefreshTestJWT(`[]`), ""},
		{"trailing claims", codexRefreshTestJWT(`{} {}`), ""},
		{"malformed subject", codexRefreshTestJWT(`{"sub":123}`), ""},
		{"malformed workspace", codexRefreshTestJWT(`{"https://api.openai.com/auth":{"chatgpt_account_id":123}}`), ""},
		{"conflicting workspace claims", codexRefreshTestJWT(`{"account_id":"synthetic-account","https://api.openai.com/auth":{"chatgpt_account_id":"another-account"}}`), ""},
		{"different subject", codexRefreshTestJWT(`{"sub":"another-user"}`), ""},
		{"different workspace", codexRefreshTestJWT(`{"sub":"synthetic-user","https://api.openai.com/auth":{"chatgpt_account_id":"another-account"}}`), ""},
		{"conflicting new access token", codexRefreshTestJWT(`{"sub":"synthetic-user"}`), codexRefreshTestJWT(`{"sub":"another-user"}`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, _ := nativeCodexRefreshFixture(t, true)
			before := make(map[string][]byte)
			for _, path := range []string{f.source, f.live, f.home} {
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				before[path] = data
			}
			access := tc.accessToken
			if access == "" {
				access = "SYNTHETIC-NEW-ACCESS"
			}
			transactionServer(t, "codex", func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token": access, "refresh_token": "SYNTHETIC-NEW-REFRESH", "id_token": tc.idToken,
				})
			})
			err := RefreshProfile(context.Background(), "codex", "work", f.vault, f.health, WithProfileStore(f.profiles))
			if err == nil {
				t.Fatal("invalid identity response was published")
			}
			for _, secret := range []string{tc.idToken, access, "SYNTHETIC-NEW-REFRESH", "SYNTHETIC-OLD-REFRESH"} {
				if strings.Contains(err.Error(), secret) {
					t.Fatal("refresh diagnostic disclosed credential material")
				}
			}
			for path, want := range before {
				got, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(got, want) {
					t.Fatal("invalid identity response modified a credential or timestamp")
				}
			}
			stored, loadErr := f.health.Load()
			if loadErr != nil || stored.Profiles["codex/work"] != nil {
				t.Fatal("invalid identity response recorded a provider-verification verdict")
			}
		})
	}
}

func awaitTransaction(t *testing.T, ready <-chan struct{}) {
	t.Helper()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("refresh did not reach the synthetic token endpoint")
	}
}

var nonOAuthRefreshSelections = []struct{ provider, mode string }{
	{"codex", "api-key"}, {"gemini", "api-key"},
	{"gemini", "dotenv-key"}, {"gemini", "dotenv-vertex"},
}

func selectTransactionMethod(t *testing.T, provider, path, mode string) map[string][]byte {
	t.Helper()
	writes := make(map[string][]byte)
	if provider == "codex" {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var auth map[string]any
		if err := json.Unmarshal(data, &auth); err != nil {
			t.Fatal(err)
		}
		auth["auth_mode"], auth["OPENAI_API_KEY"] = "apikey", "SYNTHETIC-SELECTED-KEY"
		data, err = json.Marshal(auth)
		if err != nil {
			t.Fatal(err)
		}
		writes[path] = data
	} else {
		if mode == "api-key" {
			writes[filepath.Join(filepath.Dir(path), "settings.json")] = []byte(`{"security":{"auth":{"selectedType":"gemini-api-key"}}}`)
		}
		env := "GEMINI_API_KEY=SYNTHETIC-SELECTED-KEY\n"
		if mode == "dotenv-vertex" {
			env = "GOOGLE_CLOUD_PROJECT=synthetic-project\nGOOGLE_CLOUD_LOCATION=synthetic-location\n"
		}
		writes[filepath.Join(filepath.Dir(path), ".env")] = []byte(env)
	}
	for path, data := range writes {
		writeTransactionFile(t, path, data)
	}
	return writes
}

func TestRefreshSelectedAPIKeyNeverExchangesUnusedOAuth(t *testing.T) {
	for _, tc := range nonOAuthRefreshSelections {
		provider := tc.provider
		t.Run(provider+"/"+tc.mode, func(t *testing.T) {
			f := newTransactionFixture(t, provider)
			before := selectTransactionMethod(t, provider, f.source, tc.mode)
			for _, path := range []string{f.source, f.live, f.home} {
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				before[path] = data
			}
			var requests atomic.Int32
			transactionServer(t, provider, func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				transactionResponse(w)
			})
			if err := Preflight(provider, "work", f.vault); !IsSkipped(err) {
				t.Fatalf("selected key preflight = %v, want safe skip", err)
			}
			if err := RefreshProfile(context.Background(), provider, "work", f.vault, f.health, WithProfileStore(f.profiles)); !IsSkipped(err) {
				t.Fatalf("selected key refresh = %v, want safe skip", err)
			}
			if requests.Load() != 0 {
				t.Fatal("selected API key exchanged an unused OAuth refresh token")
			}
			for path, want := range before {
				got, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(got, want) {
					t.Fatal("skipped refresh modified credentials or selected mode")
				}
			}
			stored, err := f.health.Load()
			if err != nil || stored.Profiles[provider+"/work"] != nil {
				t.Fatalf("unused OAuth created provider verification: %+v, %v", stored, err)
			}
		})
	}
}

func TestRefreshDiscardsOutcomeWhenSelectedMethodChanges(t *testing.T) {
	for _, tc := range nonOAuthRefreshSelections {
		provider := tc.provider
		for _, outcome := range []string{"success", "rejection"} {
			t.Run(provider+"/"+tc.mode+"/"+outcome, func(t *testing.T) {
				f := newTransactionFixture(t, provider)
				entered, release := make(chan struct{}), make(chan struct{})
				transactionServer(t, provider, func(w http.ResponseWriter, r *http.Request) {
					close(entered)
					select {
					case <-release:
					case <-r.Context().Done():
						return
					}
					if outcome == "rejection" {
						w.WriteHeader(http.StatusUnauthorized)
						_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
						return
					}
					transactionResponse(w)
				})
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				result := make(chan error, 1)
				go func() {
					result <- RefreshProfile(ctx, provider, "work", f.vault, f.health, WithProfileStore(f.profiles))
				}()
				awaitTransaction(t, entered)
				before := selectTransactionMethod(t, provider, f.source, tc.mode)
				for _, path := range []string{f.source, f.live, f.home} {
					data, err := os.ReadFile(path)
					if err != nil {
						t.Fatal(err)
					}
					before[path] = data
				}
				close(release)
				if err := <-result; !errors.Is(err, ErrCredentialChanged) || !IsSkipped(err) {
					t.Fatalf("obsolete auth method result = %v, want changed-credential skip", err)
				}
				for path, want := range before {
					got, err := os.ReadFile(path)
					if err != nil || !bytes.Equal(got, want) {
						t.Fatal("obsolete refresh outcome modified the selected credential or cache")
					}
				}
				stored, err := f.health.Load()
				if err != nil || stored.Profiles[provider+"/work"] != nil {
					t.Fatalf("obsolete auth method recorded a provider verdict: %+v, %v", stored, err)
				}
			})
		}
	}
}

func TestRefreshDeliveryRespectsSelectedMethod(t *testing.T) {
	for _, tc := range []struct {
		provider, mode string
	}{
		{"codex", "api-key"},
		{"gemini", "api-key"},
		{"gemini", "dotenv-key"},
		{"gemini", "dotenv-vertex"},
		{"codex", "keyring"},
		{"codex", "unreadable-store"},
	} {
		provider := tc.provider
		for _, destination := range []string{"live", "isolated"} {
			for _, during := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/%s/during=%t", provider, tc.mode, destination, during), func(t *testing.T) {
					f := newTransactionFixture(t, provider)
					target := f.live
					if destination == "isolated" {
						target = f.home
					}
					changeSelection := func() map[string][]byte {
						if provider == "gemini" || tc.mode == "api-key" {
							return selectTransactionMethod(t, provider, target, tc.mode)
						}
						path := filepath.Join(filepath.Dir(target), "config.toml")
						data := []byte("cli_auth_credentials_store='keyring'")
						if tc.mode == "unreadable-store" {
							data = []byte("cli_auth_credentials_store={")
						}
						writeTransactionFile(t, path, data)
						return map[string][]byte{path: data}
					}
					var selected map[string][]byte
					if !during {
						selected = changeSelection()
					}
					entered, release := make(chan struct{}), make(chan struct{})
					transactionServer(t, provider, func(w http.ResponseWriter, r *http.Request) {
						close(entered)
						select {
						case <-release:
						case <-r.Context().Done():
							return
						}
						transactionResponse(w)
					})
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					result := make(chan error, 1)
					go func() {
						result <- RefreshProfile(ctx, provider, "work", f.vault, f.health, WithProfileStore(f.profiles))
					}()
					awaitTransaction(t, entered)
					if during {
						selected = changeSelection()
					}
					before, err := os.ReadFile(target)
					if err != nil {
						t.Fatal(err)
					}
					selected[target] = before
					close(release)
					err = <-result
					if IsDeliveryIncomplete(err) != during || (err != nil && !during) || IsSkipped(err) {
						t.Fatalf("delivery result = %v, want partial=%t", err, during)
					}
					for path, want := range selected {
						got, err := os.ReadFile(path)
						if err != nil || !bytes.Equal(got, want) {
							t.Fatal("OAuth delivery modified an inactive destination")
						}
					}
					for _, path := range []string{f.source, f.live, f.home} {
						if path == target {
							continue
						}
						got, err := os.ReadFile(path)
						if err != nil || !bytes.Contains(got, []byte("SYNTHETIC-NEW-ACCESS")) {
							t.Fatal("inactive destination prevented renewal of an unchanged OAuth owner")
						}
					}
				})
			}
		}
	}
}

func TestRefreshGeminiAllowsUnrelatedSettingsChange(t *testing.T) {
	f := newTransactionFixture(t, "gemini")
	settings := filepath.Join(filepath.Dir(f.source), "settings.json")
	writeTransactionFile(t, settings, []byte(`{"selectedAuthType":"oauth-personal","theme":"light"}`))
	transactionServer(t, "gemini", func(w http.ResponseWriter, r *http.Request) {
		if err := os.WriteFile(settings, []byte(`{"selectedAuthType":"oauth-personal","theme":"dark"}`), 0600); err != nil {
			t.Errorf("write synthetic settings: %v", err)
		}
		transactionResponse(w)
	})
	if err := RefreshProfile(context.Background(), "gemini", "work", f.vault, f.health, WithProfileStore(f.profiles)); err != nil {
		t.Fatalf("unrelated settings churn blocked OAuth renewal: %v", err)
	}
	got, err := os.ReadFile(settings)
	if err != nil || string(got) != `{"selectedAuthType":"oauth-personal","theme":"dark"}` {
		t.Fatal("OAuth renewal replaced native settings")
	}
}

func geminiRefreshTestJWT(payload string) string {
	return "eyJhbGciOiJub25lIn0." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".SYNTHETIC"
}

type geminiRefreshFile struct {
	data []byte
	info os.FileInfo
}

func captureGeminiRefreshFiles(t *testing.T, f transactionFixture) map[string]geminiRefreshFile {
	t.Helper()
	files := make(map[string]geminiRefreshFile)
	for _, path := range []string{f.source, f.live, f.home} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		files[path] = geminiRefreshFile{data: data, info: info}
	}
	return files
}

func requireGeminiRefreshFilesUnchanged(t *testing.T, before map[string]geminiRefreshFile) {
	t.Helper()
	for path, want := range before {
		got, readErr := os.ReadFile(path)
		info, statErr := os.Stat(path)
		if readErr != nil || statErr != nil || !bytes.Equal(got, want.data) || !os.SameFile(info, want.info) ||
			info.Mode() != want.info.Mode() || !info.ModTime().Equal(want.info.ModTime()) {
			t.Fatal("rejected refresh modified a captured credential or its metadata")
		}
	}
}

func TestGeminiRefreshPublishesCompleteGeneration(t *testing.T) {
	oldID := geminiRefreshTestJWT(`{"sub":"synthetic-user","email":"before@example.invalid"}`)
	newID := geminiRefreshTestJWT(`{"sub":"synthetic-user","email":"after@example.invalid"}`)
	for _, response := range []string{"returned", "omitted", "null", "live replacement"} {
		t.Run(response, func(t *testing.T) {
			f := newTransactionFixture(t, "gemini")
			for label, path := range map[string]string{"vault": f.source, "live": f.live, "isolated": f.home} {
				var auth map[string]any
				if err := json.Unmarshal(f.original, &auth); err != nil {
					t.Fatal(err)
				}
				auth["accessToken"], auth["refreshToken"] = auth["access_token"], auth["refresh_token"]
				auth["id_token"], auth["idToken"] = oldID, oldID
				auth["expiry_date"], auth["expires_in"], auth["expiresIn"] = time.Now().Add(time.Minute).UnixMilli(), 60, 60
				auth["scope"], auth["token_type"], auth["tokenType"], auth["local_note"] = "old-scope", "Bearer", "Bearer", label
				data, err := json.Marshal(auth)
				if err != nil {
					t.Fatal(err)
				}
				writeTransactionFile(t, path, data)
			}
			before := captureGeminiRefreshFiles(t, f)
			replacement := bytes.ReplaceAll(before[f.live].data, []byte("SYNTHETIC-OLD"), []byte("SYNTHETIC-OTHER"))
			transactionServer(t, "gemini", func(w http.ResponseWriter, r *http.Request) {
				if err := r.ParseForm(); err != nil || r.Form.Get("refresh_token") != "SYNTHETIC-OLD-REFRESH" {
					t.Error("request did not use the captured flat Gemini refresh token")
				}
				if response == "live replacement" {
					if err := os.WriteFile(f.live, replacement, 0600); err != nil {
						t.Errorf("replace synthetic live login: %v", err)
					}
				}
				body := map[string]any{"access_token": "SYNTHETIC-NEW-ACCESS", "expires_in": 3600, "scope": "new-scope", "token_type": "Bearer"}
				switch response {
				case "returned", "live replacement":
					body["refresh_token"], body["id_token"] = "SYNTHETIC-NEW-REFRESH", newID
				case "null":
					body["refresh_token"], body["id_token"] = nil, nil
				}
				_ = json.NewEncoder(w).Encode(body)
			})
			err := RefreshProfile(context.Background(), "gemini", "work", f.vault, f.health, WithProfileStore(f.profiles))
			if (response == "live replacement" && !IsDeliveryIncomplete(err)) || (response != "live replacement" && err != nil) {
				t.Fatalf("refresh result = %v", err)
			}
			wantRefresh, wantID := "SYNTHETIC-OLD-REFRESH", oldID
			if response == "returned" || response == "live replacement" {
				wantRefresh, wantID = "SYNTHETIC-NEW-REFRESH", newID
			}
			var deadline time.Time
			for label, path := range map[string]string{"vault": f.source, "live": f.live, "isolated": f.home} {
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if response == "live replacement" && path == f.live {
					if !bytes.Equal(data, replacement) {
						t.Fatal("returned ID or refresh token overwrote a newer live account")
					}
					continue
				}
				var auth map[string]any
				if err := json.Unmarshal(data, &auth); err != nil {
					t.Fatal(err)
				}
				for key, want := range map[string]string{
					"access_token": "SYNTHETIC-NEW-ACCESS", "accessToken": "SYNTHETIC-NEW-ACCESS",
					"refresh_token": wantRefresh, "refreshToken": wantRefresh, "id_token": wantID, "idToken": wantID,
					"scope": "new-scope", "token_type": "Bearer", "tokenType": "Bearer", "local_note": label,
				} {
					if auth[key] != want {
						t.Errorf("%s did not preserve the complete generation or local metadata field %s", label, key)
					}
				}
				for _, key := range []string{"expires_at", "expires_in", "expiresIn"} {
					if _, present := auth[key]; present {
						t.Errorf("%s retained obsolete expiry field %s", label, key)
					}
				}
				info, err := health.ParseGeminiExpiry(filepath.Dir(path))
				if err != nil || time.Until(info.ExpiresAt) < 59*time.Minute {
					t.Fatalf("%s renewal health = %+v, %v", label, info, err)
				}
				if deadline.IsZero() {
					deadline = info.ExpiresAt
				} else if !deadline.Equal(info.ExpiresAt) {
					t.Fatal("one response acquired different expiry timestamps during delivery")
				}
				if err := authfile.ValidateCredentialData("gemini", "oauth_creds.json", data); err != nil {
					t.Fatalf("%s became invalid after successful renewal: %v", label, err)
				}
			}
			if err := f.vault.ValidateProfileForSelection(authfile.GeminiAuthFiles(), "work"); err != nil {
				t.Fatalf("renewed account is not selectable: %v", err)
			}
		})
	}
}

func TestGeminiRefreshOnlyADCKeepsOptionalIdentity(t *testing.T) {
	oldID := geminiRefreshTestJWT(`{"sub":"synthetic-user","email":"before@example.invalid"}`)
	newID := geminiRefreshTestJWT(`{"sub":"synthetic-user","email":"after@example.invalid"}`)
	for _, savedID := range []string{"absent", "blank", "present"} {
		for _, returned := range []string{"omitted", "null", "present"} {
			t.Run(savedID+"/"+returned, func(t *testing.T) {
				f := newTransactionFixture(t, "gemini")
				auth := map[string]any{"client_id": "SYNTHETIC-ID", "client_secret": "SYNTHETIC-SECRET", "refresh_token": "SYNTHETIC-OLD-REFRESH"}
				if savedID == "blank" {
					auth["id_token"], auth["idToken"], auth["email"], auth["account_id"] = "", "", "", ""
				} else if savedID == "present" {
					auth["id_token"], auth["idToken"] = oldID, oldID
				}
				data, err := json.Marshal(auth)
				if err != nil {
					t.Fatal(err)
				}
				for _, path := range []string{f.source, f.live, f.home} {
					writeTransactionFile(t, path, data)
				}
				transactionServer(t, "gemini", func(w http.ResponseWriter, r *http.Request) {
					if err := r.ParseForm(); err != nil || r.Form.Get("refresh_token") != "SYNTHETIC-OLD-REFRESH" {
						t.Error("refresh-only ADC did not send its captured renewal token")
					}
					body := map[string]any{"access_token": "SYNTHETIC-FIRST-ACCESS", "expires_in": 3600}
					if returned == "present" {
						body["id_token"], body["refresh_token"] = newID, "SYNTHETIC-NEW-REFRESH"
					} else if returned == "null" {
						body["id_token"], body["refresh_token"] = nil, nil
					}
					_ = json.NewEncoder(w).Encode(body)
				})
				if err := RefreshProfile(context.Background(), "gemini", "work", f.vault, f.health, WithProfileStore(f.profiles)); err != nil {
					t.Fatalf("valid refresh-only ADC was rejected: %v", err)
				}
				for _, path := range []string{f.source, f.live, f.home} {
					updated, err := os.ReadFile(path)
					if err != nil || authfile.ValidateCredentialData("gemini", "oauth_creds.json", updated) != nil {
						t.Fatalf("first access-token publication produced an invalid login: %v", err)
					}
					var fields map[string]any
					if err := json.Unmarshal(updated, &fields); err != nil {
						t.Fatal(err)
					}
					if fields["access_token"] != "SYNTHETIC-FIRST-ACCESS" {
						t.Fatal("refresh-only ADC did not receive its first access token")
					}
					if returned == "present" {
						if fields["id_token"] != newID || fields["refresh_token"] != "SYNTHETIC-NEW-REFRESH" {
							t.Fatal("first-access renewal discarded returned optional tokens")
						}
					} else if fields["id_token"] != auth["id_token"] || fields["refresh_token"] != auth["refresh_token"] {
						t.Fatal("omitted optional tokens replaced the captured ADC grant")
					}
				}
				if err := f.vault.ValidateProfileForSelection(authfile.GeminiAuthFiles(), "work"); err != nil {
					t.Fatalf("renewed refresh-only ADC cannot be selected: %v", err)
				}
			})
		}
	}
}

func TestGeminiRefreshRejectsMalformedSourcesBeforeExchange(t *testing.T) {
	oldID := geminiRefreshTestJWT(`{"sub":"synthetic-user","email":"before@example.invalid"}`)
	otherID := geminiRefreshTestJWT(`{"sub":"synthetic-user","email":"after@example.invalid"}`)
	for _, tc := range []struct {
		name   string
		fields map[string]any
	}{
		{"access alias conflict", map[string]any{"access_token": "SYNTHETIC-OLD-ACCESS", "accessToken": "SYNTHETIC-OTHER"}},
		{"refresh alias conflict", map[string]any{"refreshToken": "SYNTHETIC-OTHER"}},
		{"padded canonical refresh", map[string]any{"refresh_token": " SYNTHETIC-OLD-REFRESH "}},
		{"null refresh alias", map[string]any{"refreshToken": nil}},
		{"null ID", map[string]any{"id_token": nil}},
		{"object ID", map[string]any{"id_token": map[string]any{"sub": "synthetic-user"}}},
		{"null ID alias", map[string]any{"idToken": nil}},
		{"ID alias generation conflict", map[string]any{"id_token": oldID, "idToken": otherID}},
		{"malformed retained subject", map[string]any{"id_token": geminiRefreshTestJWT(`{"sub":17}`)}},
		{"malformed retained expiry", map[string]any{"id_token": geminiRefreshTestJWT(`{"sub":"synthetic-user","exp":{}}`)}},
		{"null email", map[string]any{"email": nil}},
		{"object account", map[string]any{"account_id": map[string]any{"id": "synthetic-user"}}},
	} {
		for _, refreshOnly := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/refresh-only=%t", tc.name, refreshOnly), func(t *testing.T) {
				f := newTransactionFixture(t, "gemini")
				var auth map[string]any
				if err := json.Unmarshal(f.original, &auth); err != nil {
					t.Fatal(err)
				}
				if refreshOnly {
					delete(auth, "access_token")
				}
				for key, value := range tc.fields {
					auth[key] = value
				}
				data, err := json.Marshal(auth)
				if err != nil {
					t.Fatal(err)
				}
				for _, path := range []string{f.source, f.live, f.home} {
					writeTransactionFile(t, path, data)
				}
				before := captureGeminiRefreshFiles(t, f)
				var requests atomic.Int32
				transactionServer(t, "gemini", func(w http.ResponseWriter, r *http.Request) {
					requests.Add(1)
					transactionResponse(w)
				})
				if err := RefreshProfile(context.Background(), "gemini", "work", f.vault, f.health, WithProfileStore(f.profiles)); err == nil {
					t.Fatal("malformed retained credentials reached renewal")
				}
				if requests.Load() != 0 {
					t.Fatal("spent a refresh token before validating retained fields")
				}
				requireGeminiRefreshFilesUnchanged(t, before)
				stored, err := f.health.Load()
				if err != nil || stored.Profiles["gemini/work"] != nil {
					t.Fatal("local source validation recorded provider verification")
				}
			})
		}
	}
}

func TestGeminiRefreshPreservesSupportedBlankAliases(t *testing.T) {
	f := newTransactionFixture(t, "gemini")
	var auth map[string]any
	if err := json.Unmarshal(f.original, &auth); err != nil {
		t.Fatal(err)
	}
	auth["accessToken"], auth["refreshToken"], auth["id_token"], auth["idToken"] = "", "", "", ""
	auth["email"], auth["user_email"], auth["client_email"], auth["account_id"] = "", "", "", ""
	data, err := json.Marshal(auth)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{f.source, f.live, f.home} {
		writeTransactionFile(t, path, data)
	}
	transactionServer(t, "gemini", func(w http.ResponseWriter, r *http.Request) { transactionResponse(w) })
	if err := RefreshProfile(context.Background(), "gemini", "work", f.vault, f.health, WithProfileStore(f.profiles)); err != nil {
		t.Fatalf("supported blank optional fields blocked renewal: %v", err)
	}
	for _, path := range []string{f.source, f.live, f.home} {
		updated, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(updated, &auth) != nil {
			t.Fatal("cannot read renewed credential")
		}
		if auth["accessToken"] != "SYNTHETIC-NEW-ACCESS" || auth["refreshToken"] != "SYNTHETIC-NEW-REFRESH" || auth["id_token"] != "" {
			t.Fatal("blank token aliases were not updated consistently")
		}
	}
}

func TestGeminiRefreshRejectsInvalidResponseWithoutPublication(t *testing.T) {
	oldID := geminiRefreshTestJWT(`{"sub":"synthetic-user"}`)
	newID := geminiRefreshTestJWT(`{"sub":"synthetic-user","email":"updated@example.invalid"}`)
	for _, tc := range []struct {
		name   string
		fields map[string]any
		suffix string
	}{
		{"empty access", map[string]any{"access_token": ""}, ""},
		{"padded access", map[string]any{"access_token": " SYNTHETIC-NEW-ACCESS "}, ""},
		{"empty refresh", map[string]any{"refresh_token": ""}, ""},
		{"blank refresh", map[string]any{"refresh_token": " \t"}, ""},
		{"padded refresh", map[string]any{"refresh_token": " SYNTHETIC-NEW-REFRESH "}, ""},
		{"nonstring refresh", map[string]any{"refresh_token": []any{"SYNTHETIC-NEW-REFRESH"}}, ""},
		{"empty ID", map[string]any{"id_token": ""}, ""},
		{"nonstring ID", map[string]any{"id_token": map[string]any{"sub": "synthetic-user"}}, ""},
		{"malformed ID", map[string]any{"id_token": "SYNTHETIC-NOT-A-JWT"}, ""},
		{"missing subject", map[string]any{"id_token": geminiRefreshTestJWT(`{"email":"test@example.invalid"}`)}, ""},
		{"numeric subject", map[string]any{"id_token": geminiRefreshTestJWT(`{"sub":17}`)}, ""},
		{"malformed returned ID expiry", map[string]any{"id_token": geminiRefreshTestJWT(`{"sub":"synthetic-user","exp":{}}`)}, ""},
		{"different subject", map[string]any{"id_token": geminiRefreshTestJWT(`{"sub":"synthetic-other-user"}`)}, ""},
		{"conflicting returned subject", map[string]any{"access_token": geminiRefreshTestJWT(`{"sub":"synthetic-other-user"}`)}, ""},
		{"negative lifetime", map[string]any{"expires_in": -1}, ""},
		{"overflowing lifetime", map[string]any{"expires_in": int64(1<<63 - 1)}, ""},
		{"trailing JSON", nil, " {}"},
		{"oversized response", map[string]any{"access_token": strings.Repeat("SYNTHETIC", maxErrorBodySize)}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newTransactionFixture(t, "gemini")
			var auth map[string]any
			if err := json.Unmarshal(f.original, &auth); err != nil {
				t.Fatal(err)
			}
			auth["id_token"] = oldID
			data, err := json.Marshal(auth)
			if err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{f.source, f.live, f.home} {
				writeTransactionFile(t, path, data)
			}
			before := captureGeminiRefreshFiles(t, f)
			response := map[string]any{"access_token": "SYNTHETIC-NEW-ACCESS", "refresh_token": "SYNTHETIC-NEW-REFRESH", "id_token": newID, "expires_in": 3600}
			for key, value := range tc.fields {
				response[key] = value
			}
			body, err := json.Marshal(response)
			if err != nil {
				t.Fatal(err)
			}
			transactionServer(t, "gemini", func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write(append(body, []byte(tc.suffix)...))
			})
			err = RefreshProfile(context.Background(), "gemini", "work", f.vault, f.health, WithProfileStore(f.profiles))
			var rejected *RefreshRejectedError
			if err == nil || errors.As(err, &rejected) || strings.Contains(err.Error(), "SYNTHETIC") {
				t.Fatalf("invalid response needs a secret-free local error, got %v", err)
			}
			requireGeminiRefreshFilesUnchanged(t, before)
			stored, err := f.health.Load()
			if err != nil || stored.Profiles["gemini/work"] != nil {
				t.Fatal("invalid response recorded provider acceptance or rejection")
			}
		})
	}
}

func TestGeminiRefreshVerdictsFollowSelectedFlatGrant(t *testing.T) {
	f := newTransactionFixture(t, "gemini")
	var auth map[string]any
	if err := json.Unmarshal(f.original, &auth); err != nil {
		t.Fatal(err)
	}
	auth["tokens"] = map[string]any{"access_token": "SYNTHETIC-UNUSED-ACCESS", "refresh_token": "SYNTHETIC-UNUSED-REFRESH"}
	data, err := json.Marshal(auth)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{f.source, f.live, f.home} {
		writeTransactionFile(t, path, data)
	}
	var requests atomic.Int32
	transactionServer(t, "gemini", func(w http.ResponseWriter, r *http.Request) {
		request := requests.Add(1)
		want := "SYNTHETIC-OLD-REFRESH"
		if request > 1 {
			want = "SYNTHETIC-REPLACEMENT-REFRESH"
		}
		if err := r.ParseForm(); err != nil || r.Form.Get("refresh_token") != want {
			t.Error("request selected an unrelated or superseded refresh token")
		}
		if request == 1 {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		transactionResponse(w)
	})
	before := captureGeminiRefreshFiles(t, f)
	var rejected *RefreshRejectedError
	if err := RefreshProfile(context.Background(), "gemini", "work", f.vault, f.health, WithProfileStore(f.profiles)); !errors.As(err, &rejected) {
		t.Fatalf("definitive provider refusal = %v", err)
	}
	requireGeminiRefreshFilesUnchanged(t, before)
	current, err := f.health.GetProfile("gemini", "work")
	if err != nil || current == nil || !current.ProviderRejected() {
		t.Fatalf("provider rejection was not bound to the selected flat grant: %+v, %v", current, err)
	}
	// A new native login replaces only the selected flat grant. Leftover
	// nested credentials must neither identify it nor retain the old refusal.
	auth["access_token"], auth["refresh_token"] = "SYNTHETIC-REPLACEMENT-ACCESS", "SYNTHETIC-REPLACEMENT-REFRESH"
	data, err = json.Marshal(auth)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{f.source, f.live, f.home} {
		writeTransactionFile(t, path, data)
	}
	current, err = f.health.GetProfile("gemini", "work")
	if err != nil || current == nil || current.ProviderRejected() {
		t.Fatal("a new flat Gemini login inherited the old grant's rejection")
	}
	if err := RefreshProfile(context.Background(), "gemini", "work", f.vault, f.health, WithProfileStore(f.profiles)); err != nil {
		t.Fatalf("replacement grant did not renew: %v", err)
	}
	current, err = f.health.GetProfile("gemini", "work")
	if err != nil || current == nil || current.ProviderRejected() || current.LastVerifiedAt.IsZero() || current.VerifiedFingerprint != current.CredentialFingerprint {
		t.Fatalf("acceptance was not bound to the renewed flat grant: %+v, %v", current, err)
	}
	if requests.Load() != 2 {
		t.Fatalf("provider requests = %d, want rejection then replacement renewal", requests.Load())
	}
}

func TestRefreshRejectsSourceReplacementDuringExchange(t *testing.T) {
	for _, provider := range []string{"codex", "gemini"} {
		for _, outcome := range []string{"success", "rejection"} {
			t.Run(provider+"/"+outcome, func(t *testing.T) {
				f := newTransactionFixture(t, provider)
				entered, release := make(chan struct{}), make(chan struct{})
				transactionServer(t, provider, func(w http.ResponseWriter, r *http.Request) {
					close(entered)
					select {
					case <-release:
					case <-r.Context().Done():
						return
					}
					if outcome == "rejection" {
						w.WriteHeader(http.StatusUnauthorized)
						_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
						return
					}
					transactionResponse(w)
				})
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				result := make(chan error, 1)
				go func() {
					result <- RefreshProfile(ctx, provider, "work", f.vault, f.health, WithProfileStore(f.profiles))
				}()
				awaitTransaction(t, entered)
				replacement := bytes.ReplaceAll(f.original, []byte("SYNTHETIC-OLD"), []byte("SYNTHETIC-RELOGIN"))
				temp := f.source + ".replacement"
				writeTransactionFile(t, temp, replacement)
				if err := os.Rename(temp, f.source); err != nil {
					t.Fatal(err)
				}
				before, _ := os.Stat(f.source)
				close(release)
				if err := <-result; !errors.Is(err, ErrCredentialChanged) || !IsSkipped(err) {
					t.Fatalf("replaced source result = %v, want changed-credential skip", err)
				}
				current, _ := os.ReadFile(f.source)
				after, _ := os.Stat(f.source)
				if !bytes.Equal(current, replacement) || !os.SameFile(before, after) || before.Mode() != after.Mode() || !before.ModTime().Equal(after.ModTime()) {
					t.Fatal("old response modified replacement credential or metadata")
				}
				for _, path := range []string{f.live, f.home} {
					got, _ := os.ReadFile(path)
					if !bytes.Equal(got, f.original) {
						t.Fatal("discarded response propagated to a destination")
					}
				}
				stored, err := f.health.Load()
				if err != nil || stored.Profiles[provider+"/work"] != nil {
					t.Fatalf("obsolete response recorded a verdict on the replacement: %+v, %v", stored, err)
				}
			})
		}
	}
}

func TestRefreshDeliversOnlyCapturedCredentialGeneration(t *testing.T) {
	for _, provider := range []string{"codex", "gemini"} {
		for _, change := range []string{"none", "live during request", "isolated during request", "isolated different before request"} {
			t.Run(provider+"/"+change, func(t *testing.T) {
				f := newTransactionFixture(t, provider)
				other := bytes.ReplaceAll(f.original, []byte("SYNTHETIC-OLD"), []byte("SYNTHETIC-OTHER"))
				if change == "isolated different before request" {
					writeTransactionFile(t, f.home, other)
				}
				transactionServer(t, provider, func(w http.ResponseWriter, r *http.Request) {
					var changed string
					switch change {
					case "live during request":
						changed = f.live
					case "isolated during request":
						changed = f.home
					}
					if changed != "" {
						if err := os.WriteFile(changed, other, 0600); err != nil {
							t.Errorf("replace destination: %v", err)
							http.Error(w, "fixture write failed", http.StatusInternalServerError)
							return
						}
					}
					transactionResponse(w)
				})
				err := RefreshProfile(context.Background(), provider, "work", f.vault, f.health, WithProfileStore(f.profiles))
				partial := change == "live during request" || change == "isolated during request"
				if IsDeliveryIncomplete(err) != partial || (err != nil && !partial) || IsSkipped(err) {
					t.Fatalf("delivery result = %v, partial = %v", err, partial)
				}
				for _, path := range []string{f.source, f.live, f.home} {
					got, readErr := os.ReadFile(path)
					preserved := (path == f.live && change == "live during request") || (path == f.home && change != "none" && change != "live during request")
					if readErr != nil || (preserved && !bytes.Equal(got, other)) || (!preserved && !bytes.Contains(got, []byte("SYNTHETIC-NEW-ACCESS"))) {
						t.Fatalf("incorrect delivery to %s (preserve %v): %v", filepath.Base(filepath.Dir(path)), preserved, readErr)
					}
				}
				h, healthErr := f.health.GetProfile(provider, "work")
				if healthErr != nil || h == nil || h.ProviderRejected() || h.ProviderVerifiedAt().IsZero() || !h.TokenRenewable || time.Until(h.TokenExpiresAt) < 59*time.Minute {
					t.Fatalf("published opaque token lacks fresh verified health: %+v, %v", h, healthErr)
				}
			})
		}
	}
}

func TestRefreshWaitingForSameSourceHonorsCancellation(t *testing.T) {
	f := newTransactionFixture(t, "codex")
	var requests atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	transactionServer(t, "codex", func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		close(entered)
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		transactionResponse(w)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	first := make(chan error, 1)
	go func() { first <- RefreshProfile(ctx, "codex", "work", f.vault, f.health, WithProfileStore(f.profiles)) }()
	awaitTransaction(t, entered)
	waitCtx, waitCancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer waitCancel()
	if err := RefreshProfile(waitCtx, "codex", "work", f.vault, f.health, WithProfileStore(f.profiles)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiting refresh = %v, want context deadline", err)
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 1 {
		t.Fatalf("same rotating credential exchanged %d times", requests.Load())
	}
}

type observedLockWaitContext struct {
	context.Context
	waiting chan struct{}
	once    sync.Once
}

func (c *observedLockWaitContext) Done() <-chan struct{} {
	// Refresh first consults Done when the held file lock makes it wait.
	// This signals a captured, waiting invocation without timing assumptions.
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

func TestRefreshWaitingForSameSourceSkipsCompletedGeneration(t *testing.T) {
	f := newTransactionFixture(t, "codex")
	var requests atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	transactionServer(t, "codex", func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			close(entered)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		transactionResponse(w)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	first, second := make(chan error, 1), make(chan error, 1)
	go func() { first <- RefreshProfile(ctx, "codex", "work", f.vault, f.health, WithProfileStore(f.profiles)) }()
	awaitTransaction(t, entered)
	waitCtx := &observedLockWaitContext{Context: ctx, waiting: make(chan struct{})}
	go func() {
		second <- RefreshProfile(waitCtx, "codex", "work", f.vault, f.health, WithProfileStore(f.profiles))
	}()
	awaitTransaction(t, waitCtx.waiting)
	close(release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if err := <-second; !errors.Is(err, ErrCredentialChanged) || !IsSkipped(err) {
		t.Fatalf("waiting refresh = %v, want a skipped superseded generation", err)
	}
	if requests.Load() != 1 {
		t.Fatalf("same rotating credential exchanged %d times", requests.Load())
	}
	for _, path := range []string{f.source, f.live, f.home} {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Contains(got, []byte("SYNTHETIC-NEW-ACCESS")) {
			t.Fatalf("completed generation was not preserved: %v", err)
		}
	}
	h, err := f.health.GetProfile("codex", "work")
	if err != nil || h == nil || h.ProviderRejected() || h.ProviderVerifiedAt().IsZero() {
		t.Fatalf("waiting refresh changed the published verdict: %+v, %v", h, err)
	}
}

func TestRefreshInvalidSuccessPreservesSource(t *testing.T) {
	for _, provider := range []string{"codex", "gemini"} {
		t.Run(provider, func(t *testing.T) {
			f := newTransactionFixture(t, provider)
			transactionServer(t, provider, func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"expires_in":3600}`))
			})
			before, _ := os.Stat(f.source)
			if err := RefreshProfile(context.Background(), provider, "work", f.vault, f.health, WithProfileStore(f.profiles)); err == nil {
				t.Fatal("accepted a token endpoint response without an access token")
			}
			for _, path := range []string{f.source, f.live, f.home} {
				got, _ := os.ReadFile(path)
				if !bytes.Equal(got, f.original) {
					t.Fatal("invalid response changed credentials")
				}
			}
			after, _ := os.Stat(f.source)
			if !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
				t.Fatal("invalid response rewrote credential metadata")
			}
			stored, _ := f.health.Load()
			if len(stored.Profiles) != 0 {
				t.Fatal("invalid response recorded provider acceptance")
			}
		})
	}
}

func TestRefreshUpdatesOnlyTheRequestedJSONGrant(t *testing.T) {
	for _, provider := range []string{"codex", "gemini"} {
		t.Run(provider, func(t *testing.T) {
			f := newTransactionFixture(t, provider)
			var auth map[string]any
			if err := json.Unmarshal(f.original, &auth); err != nil {
				t.Fatal(err)
			}
			if provider == "codex" {
				auth["tokens"] = map[string]any{"access_token": "SYNTHETIC-NESTED-ACCESS", "refresh_token": "SYNTHETIC-NESTED-REFRESH"}
				// Flat/nested credential mirrors must agree. An unrelated
				// metadata block is not a second native credential selector.
				delete(auth, "access_token")
				delete(auth, "refresh_token")
			}
			auth["oauth"] = map[string]any{"access_token": "SYNTHETIC-UNRELATED", "refresh_token": "SYNTHETIC-UNRELATED-REFRESH"}
			body, err := json.Marshal(auth)
			if err != nil {
				t.Fatal(err)
			}
			if provider == "codex" {
				if selected, err := authfile.ParseCodexCredential(body); err != nil || selected.AccessToken != "SYNTHETIC-NESTED-ACCESS" {
					t.Fatalf("fixture is not an accepted selected Codex grant: %v", err)
				}
			}
			writeTransactionFile(t, f.source, body)
			transactionServer(t, provider, func(w http.ResponseWriter, r *http.Request) {
				if provider == "codex" {
					var request map[string]string
					if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request["refresh_token"] != "SYNTHETIC-NESTED-REFRESH" {
						t.Errorf("Codex request borrowed the obsolete flat grant: %v", err)
					}
				} else if err := r.ParseForm(); err != nil || r.Form.Get("refresh_token") != "SYNTHETIC-OLD-REFRESH" {
					t.Errorf("Gemini request selected another grant: %v", err)
				}
				transactionResponse(w)
			})
			if err := RefreshProfile(context.Background(), provider, "work", f.vault, f.health, WithProfileStore(f.profiles)); err != nil {
				t.Fatal(err)
			}
			updated, err := os.ReadFile(f.source)
			if err != nil || json.Unmarshal(updated, &auth) != nil {
				t.Fatalf("read published grant: %v", err)
			}
			if provider == "codex" {
				if auth["access_token"] != nil || auth["tokens"].(map[string]any)["access_token"] != "SYNTHETIC-NEW-ACCESS" ||
					auth["oauth"].(map[string]any)["access_token"] != "SYNTHETIC-UNRELATED" {
					t.Fatal("Codex response updated the wrong JSON grant")
				}
			} else if auth["access_token"] != "SYNTHETIC-NEW-ACCESS" || auth["oauth"].(map[string]any)["access_token"] != "SYNTHETIC-UNRELATED" {
				t.Fatal("Gemini response updated the wrong JSON grant")
			}
		})
	}
}

func TestCodexRefreshRejectsConflictingFlatAndNestedGrants(t *testing.T) {
	f := newTransactionFixture(t, "codex")
	var auth map[string]any
	if err := json.Unmarshal(f.original, &auth); err != nil {
		t.Fatal(err)
	}
	// Retain the previous successful-exchange test's conflicting fixture:
	// saved-account selection rejects it, so refresh must not consume either
	// grant and turn an unlaunchable document into another login's generation.
	auth["tokens"] = map[string]any{"access_token": "SYNTHETIC-NESTED-ACCESS", "refresh_token": "SYNTHETIC-NESTED-REFRESH"}
	body, err := json.Marshal(auth)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authfile.ParseCodexCredential(body); err == nil {
		t.Fatal("conflicting fixture was accepted by saved-account selection")
	}
	writeTransactionFile(t, f.source, body)
	var requests atomic.Int32
	transactionServer(t, "codex", func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		transactionResponse(w)
	})
	if err := RefreshProfile(context.Background(), "codex", "work", f.vault, f.health, WithProfileStore(f.profiles)); err == nil {
		t.Fatal("refresh accepted conflicting native credential selectors")
	}
	if requests.Load() != 0 {
		t.Fatal("invalid credential selection consumed a refresh grant")
	}
	for path, want := range map[string][]byte{f.source: body, f.live: f.original, f.home: f.original} {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("conflicting source changed saved, live, or isolated credentials")
		}
	}
	stored, err := f.health.Load()
	if err != nil || len(stored.Profiles) != 0 {
		t.Fatal("invalid local selection recorded a provider-verification verdict")
	}
}

func TestGeminiRefreshRejectsNewCanonicalSourceDuringLegacyExchange(t *testing.T) {
	f := newTransactionFixture(t, "gemini")
	legacy := filepath.Join(filepath.Dir(f.source), "oauth_credentials.json")
	if err := os.Rename(f.source, legacy); err != nil {
		t.Fatal(err)
	}
	newLogin := bytes.ReplaceAll(f.original, []byte("SYNTHETIC-OLD"), []byte("SYNTHETIC-RELOGIN"))
	transactionServer(t, "gemini", func(w http.ResponseWriter, _ *http.Request) {
		if err := os.WriteFile(f.source, newLogin, 0600); err != nil {
			t.Errorf("create canonical login: %v", err)
			http.Error(w, "fixture write failed", http.StatusInternalServerError)
			return
		}
		transactionResponse(w)
	})
	if err := RefreshProfile(context.Background(), "gemini", "work", f.vault, f.health, WithProfileStore(f.profiles)); !errors.Is(err, ErrCredentialChanged) {
		t.Fatalf("new canonical source did not obsolete legacy request: %v", err)
	}
	for path, want := range map[string][]byte{f.source: newLogin, legacy: f.original, f.live: f.original, f.home: f.original} {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("legacy exchange altered a credential source: %v", err)
		}
	}
}

func TestRefreshSnapshotRejectsRetargetedSymlinkAndHardlink(t *testing.T) {
	for _, scenario := range []string{"retargeted symlink", "hardlink"} {
		t.Run(scenario, func(t *testing.T) {
			f := newTransactionFixture(t, "codex")
			other := f.source + ".other"
			writeTransactionFile(t, other, f.original)
			if scenario == "hardlink" {
				if err := os.Link(f.source, f.source+".alias"); err != nil {
					t.Skipf("hardlinks unavailable: %v", err)
				}
				if _, err := readCredentialSnapshot(f.source); err == nil {
					t.Fatal("shared hardlink could bypass canonical-path refresh locking")
				}
				return
			}
			link := f.source + ".link"
			if err := os.Symlink(f.source, link); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}
			snapshot, err := readCredentialSnapshot(link)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(link, link+".old"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(other, link); err != nil {
				t.Fatal(err)
			}
			if err := snapshot.publish([]byte(`{"access_token":"SYNTHETIC-UNSAFE"}`)); !errors.Is(err, ErrCredentialChanged) {
				t.Fatalf("retargeted alias accepted: %v", err)
			}
			for _, path := range []string{f.source, other} {
				got, _ := os.ReadFile(path)
				if !bytes.Equal(got, f.original) {
					t.Fatal("retargeted symlink changed either credential")
				}
			}
		})
	}
}

func TestRefreshLockProcessHelper(t *testing.T) {
	path := os.Getenv("CAAM_REFRESH_LOCK_TEST_FILE")
	if path == "" {
		return
	}
	source, err := readCredentialSnapshot(path)
	if err != nil {
		t.Fatal(err)
	}
	release, err := acquireRefreshLock(context.Background(), source)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	fmt.Println("locked")
	if _, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
}

func TestRefreshLockExcludesAnotherProcess(t *testing.T) {
	f := newTransactionFixture(t, "codex")
	source, err := readCredentialSnapshot(f.source)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRefreshLockProcessHelper$")
	command.Env = append(os.Environ(), "CAAM_REFRESH_LOCK_TEST_FILE="+f.source)
	output, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	command.Stderr = os.Stderr
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = input.Close(); _ = command.Wait() }()
	line, err := bufio.NewReader(output).ReadString('\n')
	if err != nil || line != "locked\n" {
		t.Fatalf("child failed to acquire lock: %q, %v", line, err)
	}
	waitCtx, waitCancel := context.WithTimeout(ctx, 80*time.Millisecond)
	defer waitCancel()
	unlock, err := acquireRefreshLock(waitCtx, source)
	if unlock != nil {
		unlock()
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("cross-process lock = %v, want deadline", err)
	}
	if _, err := io.WriteString(input, "release\n"); err != nil {
		t.Fatal(err)
	}
}
