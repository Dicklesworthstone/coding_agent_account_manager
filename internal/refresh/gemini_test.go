package refresh

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
)

func TestRefreshGeminiToken(t *testing.T) {
	// Mock server
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			t.Errorf("expected POST, got %s", r.Method)
		}
		if r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Errorf("unexpected content type: %s", r.Header.Get("Content-Type"))
		}

		err := r.ParseForm()
		if err != nil {
			t.Fatal(err)
		}

		if r.Form.Get("grant_type") != "refresh_token" {
			t.Errorf("expected grant_type refresh_token, got %s", r.Form.Get("grant_type"))
		}
		if r.Form.Get("refresh_token") != "test-refresh" {
			t.Errorf("unexpected refresh token: %s", r.Form.Get("refresh_token"))
		}
		if r.Form.Get("client_id") != "test-client" {
			t.Errorf("unexpected client id: %s", r.Form.Get("client_id"))
		}
		if r.Form.Get("client_secret") != "test-secret" {
			t.Errorf("unexpected client secret: %s", r.Form.Get("client_secret"))
		}

		resp := GoogleTokenResponse{
			AccessToken: "new-access-token",
			ExpiresIn:   3600,
			TokenType:   "Bearer",
		}
		json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	// Override URL
	oldURL := GeminiTokenURL
	GeminiTokenURL = server.URL
	defer func() { GeminiTokenURL = oldURL }()

	// Test
	resp, err := RefreshGeminiToken(context.Background(), "test-client", "test-secret", "test-refresh")
	if err != nil {
		t.Fatalf("RefreshGeminiToken failed: %v", err)
	}

	if resp.AccessToken != "new-access-token" {
		t.Errorf("expected access token new-access-token, got %s", resp.AccessToken)
	}
	if resp.ExpiresIn != 3600 {
		t.Errorf("expected expires in 3600, got %d", resp.ExpiresIn)
	}
}

func TestReadADC(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "adc.json")

	adc := ADC{
		ClientID:     "test-client",
		ClientSecret: "test-secret",
		RefreshToken: "test-refresh",
		Type:         "authorized_user",
	}
	data, _ := json.Marshal(adc)
	os.WriteFile(path, data, 0600)

	readAdc, err := ReadADC(path)
	if err != nil {
		t.Fatalf("ReadADC failed: %v", err)
	}

	if readAdc.ClientID != "test-client" {
		t.Errorf("expected client id test-client, got %s", readAdc.ClientID)
	}
}

func TestUpdateGeminiHealth(t *testing.T) {
	tmpDir := t.TempDir()
	storePath := filepath.Join(tmpDir, "health.json")
	store := health.NewStorage(storePath)

	resp := &GoogleTokenResponse{
		ExpiresIn: 3600,
	}

	if err := UpdateGeminiHealth(store, "gemini", "default", resp); err != nil {
		t.Fatalf("UpdateGeminiHealth failed: %v", err)
	}

	// This helper persists metadata; no on-disk grant exists in this fixture
	// for report-time hydration to resolve.
	stored, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	h := stored.Profiles["gemini/default"]
	if h == nil {
		t.Fatal("health profile not created")
	}

	if h.TokenExpiresAt.IsZero() {
		t.Error("expiry not set")
	}
	// Check if expiry is roughly 1 hour from now
	if time.Until(h.TokenExpiresAt) < 59*time.Minute {
		t.Error("expiry too soon")
	}
}

func TestUpdateGeminiAuth(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "settings.json")

	original := map[string]any{
		"access_token":  "old-access",
		"refresh_token": "old-refresh",
		"expiry":        "2020-01-01T00:00:00Z",
		"other_field":   "preserve-me",
	}
	raw, err := json.MarshalIndent(original, "", "  ")
	if err != nil {
		t.Fatalf("MarshalIndent() error = %v", err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	resp := &GoogleTokenResponse{
		AccessToken: "new-access",
		ExpiresIn:   3600,
		TokenType:   "Bearer",
	}

	if err := UpdateGeminiAuth(path, resp); err != nil {
		t.Fatalf("UpdateGeminiAuth() error = %v", err)
	}

	updatedRaw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}

	var updated map[string]any
	if err := json.Unmarshal(updatedRaw, &updated); err != nil {
		t.Fatalf("Unmarshal() error = %v", err)
	}

	if got := updated["access_token"]; got != "new-access" {
		t.Fatalf("access_token = %v, want %v", got, "new-access")
	}
	if got := updated["other_field"]; got != "preserve-me" {
		t.Fatalf("other_field = %v, want %v", got, "preserve-me")
	}
	if got := updated["expiry"]; got == "" {
		t.Fatalf("expiry is empty")
	}
}

// =============================================================================
// RefreshGeminiToken Error Path Tests
// =============================================================================

func TestRefreshGeminiToken_EmptyRefreshToken(t *testing.T) {
	_, err := RefreshGeminiToken(context.Background(), "client", "secret", "")
	if err == nil {
		t.Error("RefreshGeminiToken should error on empty refresh token")
	}
}

func TestRefreshGeminiToken_HTTPError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte("Unauthorized"))
	}))
	defer server.Close()

	oldURL := GeminiTokenURL
	GeminiTokenURL = server.URL
	defer func() { GeminiTokenURL = oldURL }()

	_, err := RefreshGeminiToken(context.Background(), "client", "secret", "token")
	if err == nil {
		t.Error("RefreshGeminiToken should error on HTTP 401")
	}
}

func TestRefreshGeminiToken_InvalidJSON(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("not valid json"))
	}))
	defer server.Close()

	oldURL := GeminiTokenURL
	GeminiTokenURL = server.URL
	defer func() { GeminiTokenURL = oldURL }()

	_, err := RefreshGeminiToken(context.Background(), "client", "secret", "token")
	if err == nil {
		t.Error("RefreshGeminiToken should error on invalid JSON response")
	}
}

// =============================================================================
// ReadADC Error Path Tests
// =============================================================================

func TestReadADC_MissingFile(t *testing.T) {
	_, err := ReadADC("/nonexistent/path/adc.json")
	if err == nil {
		t.Error("ReadADC should error on missing file")
	}
}

func TestReadADC_InvalidJSON(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "adc.json")

	if err := os.WriteFile(path, []byte("not valid json"), 0600); err != nil {
		t.Fatal(err)
	}

	_, err := ReadADC(path)
	if err == nil {
		t.Error("ReadADC should error on invalid JSON")
	}
}

func TestReadADC_IncompleteCredentials(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "adc.json")

	adc := ADC{
		ClientID: "test-client",
		// Missing client_secret and refresh_token
	}
	data, _ := json.Marshal(adc)
	os.WriteFile(path, data, 0600)

	_, err := ReadADC(path)
	if err == nil {
		t.Error("ReadADC should error on incomplete credentials")
	}
}

// =============================================================================
// UpdateGeminiAuth Error Path Tests
// =============================================================================

func TestUpdateGeminiAuth_MissingFile(t *testing.T) {
	resp := &GoogleTokenResponse{AccessToken: "token"}
	err := UpdateGeminiAuth("/nonexistent/path/settings.json", resp)
	if err == nil {
		t.Error("UpdateGeminiAuth should error on missing file")
	}
}

func TestUpdateGeminiAuth_InvalidJSON(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "settings.json")

	if err := os.WriteFile(path, []byte("not valid json"), 0600); err != nil {
		t.Fatal(err)
	}

	resp := &GoogleTokenResponse{AccessToken: "token"}
	err := UpdateGeminiAuth(path, resp)
	if err == nil {
		t.Error("UpdateGeminiAuth should error on invalid JSON")
	}
}

func TestUpdateGeminiAuth_CamelCaseFormat(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "settings.json")

	original := map[string]any{
		"accessToken": "old-access",
		"expiresAt":   "2020-01-01T00:00:00Z",
	}
	raw, _ := json.Marshal(original)
	os.WriteFile(path, raw, 0600)

	resp := &GoogleTokenResponse{
		AccessToken: "new-access",
		ExpiresIn:   3600,
	}

	if err := UpdateGeminiAuth(path, resp); err != nil {
		t.Fatalf("UpdateGeminiAuth failed: %v", err)
	}

	updatedRaw, _ := os.ReadFile(path)
	var updated map[string]any
	json.Unmarshal(updatedRaw, &updated)

	if updated["accessToken"] != "new-access" {
		t.Errorf("accessToken not updated: %v", updated["accessToken"])
	}
	if _, ok := updated["expiresAt"]; !ok {
		t.Error("expiresAt should be preserved")
	}
}

func TestUpdateGeminiAuth_ExpiresAtFormat(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "settings.json")

	original := map[string]any{
		"access_token": "old-access",
		"expires_at":   "2020-01-01T00:00:00Z",
	}
	raw, _ := json.Marshal(original)
	os.WriteFile(path, raw, 0600)

	resp := &GoogleTokenResponse{
		AccessToken: "new-access",
		ExpiresIn:   3600,
	}

	if err := UpdateGeminiAuth(path, resp); err != nil {
		t.Fatalf("UpdateGeminiAuth failed: %v", err)
	}

	updatedRaw, _ := os.ReadFile(path)
	var updated map[string]any
	json.Unmarshal(updatedRaw, &updated)

	if updated["expires_at"] == "2020-01-01T00:00:00Z" {
		t.Error("expires_at should be updated to new value")
	}
}

// Health reads Gemini CLI's expiry_date first (issue #123). A refresh must
// renew that field, in Unix milliseconds, and drop any other spelling an
// earlier refresh left beside it; otherwise the renewed grant reads as lapsed
// and the daemon refreshes it again on every tick.
func TestUpdateGeminiAuth_NativeExpiryDate(t *testing.T) {
	for _, tc := range []struct {
		name      string
		expiresIn int
	}{
		{"renewed lifetime", 3600},
		{"no lifetime", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "oauth_creds.json")
			stale := time.Now().Add(-48 * time.Hour)
			original := map[string]any{
				"access_token": "old-access", "refresh_token": "old-refresh",
				"client_id": "synthetic-client", "client_secret": "synthetic-secret",
				"expiry_date": stale.UnixMilli(), "expiry": stale.Add(time.Hour).UTC().Format(time.RFC3339),
			}
			raw, err := json.Marshal(original)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			before := time.Now()
			if err := UpdateGeminiAuth(path, &GoogleTokenResponse{AccessToken: "new-access", ExpiresIn: tc.expiresIn}); err != nil {
				t.Fatalf("UpdateGeminiAuth: %v", err)
			}
			updatedRaw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var updated map[string]any
			if err := json.Unmarshal(updatedRaw, &updated); err != nil {
				t.Fatal(err)
			}
			if _, ok := updated["expiry"]; ok {
				t.Fatalf("stale secondary deadline survived the refresh: %s", updatedRaw)
			}
			info, err := health.ParseGeminiExpiry(dir)
			if err != nil {
				t.Fatalf("ParseGeminiExpiry: %v", err)
			}
			if tc.expiresIn == 0 {
				if _, ok := updated["expiry_date"]; ok || !info.ExpiresAt.IsZero() {
					t.Fatalf("new opaque token inherited the previous deadline: %s", updatedRaw)
				}
				return
			}
			millis, ok := updated["expiry_date"].(float64)
			if !ok {
				t.Fatalf("expiry_date = %#v, want Unix milliseconds", updated["expiry_date"])
			}
			want := before.Add(time.Duration(tc.expiresIn) * time.Second)
			if got := time.UnixMilli(int64(millis)); got.Before(want.Add(-time.Second)) || got.After(want.Add(time.Minute)) {
				t.Fatalf("expiry_date = %s, want about %s", got, want)
			}
			if !info.ExpiresAt.Equal(time.UnixMilli(int64(millis))) {
				t.Fatalf("health expiry = %s, want the renewed expiry_date", info.ExpiresAt)
			}
		})
	}
}

func TestUpdateGeminiAuth_NoExpiresIn(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "settings.json")

	original := map[string]any{
		"access_token": "old-access",
		"expiry":       "2020-01-01T00:00:00Z",
	}
	raw, _ := json.Marshal(original)
	os.WriteFile(path, raw, 0600)

	resp := &GoogleTokenResponse{
		AccessToken: "new-access",
		// ExpiresIn is 0
	}

	if err := UpdateGeminiAuth(path, resp); err != nil {
		t.Fatalf("UpdateGeminiAuth failed: %v", err)
	}

	updatedRaw, _ := os.ReadFile(path)
	var updated map[string]any
	json.Unmarshal(updatedRaw, &updated)

	if _, ok := updated["expiry"]; ok {
		t.Error("new opaque token inherited the previous token's expiry")
	}
}

func TestUpdateGeminiAuth_NewFileFields(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "settings.json")

	// No existing access_token field
	original := map[string]any{
		"other_field": "value",
	}
	raw, _ := json.Marshal(original)
	os.WriteFile(path, raw, 0600)

	resp := &GoogleTokenResponse{
		AccessToken: "new-access",
		ExpiresIn:   3600,
	}

	if err := UpdateGeminiAuth(path, resp); err != nil {
		t.Fatalf("UpdateGeminiAuth failed: %v", err)
	}

	updatedRaw, _ := os.ReadFile(path)
	var updated map[string]any
	json.Unmarshal(updatedRaw, &updated)

	// Should default to snake_case for new fields
	if updated["access_token"] != "new-access" {
		t.Errorf("access_token not set: %v", updated["access_token"])
	}
	// Should default to expiry for new field
	if _, ok := updated["expiry"]; !ok {
		t.Error("expiry should be set for new file")
	}
}

// =============================================================================
// UpdateGeminiHealth Tests
// =============================================================================

func TestUpdateGeminiHealth_NoExpiresIn(t *testing.T) {
	tmpDir := t.TempDir()
	storePath := filepath.Join(tmpDir, "health.json")
	store := health.NewStorage(storePath)

	resp := &GoogleTokenResponse{
		// ExpiresIn is 0
	}

	if err := UpdateGeminiHealth(store, "gemini", "default", resp); err != nil {
		t.Fatalf("UpdateGeminiHealth failed: %v", err)
	}

	h, _ := store.GetProfile("gemini", "default")
	if h == nil {
		t.Fatal("health profile not created")
	}
	// TokenExpiresAt should be zero when ExpiresIn is 0
	if !h.TokenExpiresAt.IsZero() {
		t.Errorf("TokenExpiresAt should be zero when ExpiresIn is 0, got %v", h.TokenExpiresAt)
	}
}

func TestGeminiRefreshUsesCapturedDeadline(t *testing.T) {
	refreshedAt := time.Date(2026, 12, 3, 1, 2, 3, 456789000, time.UTC)
	stale := refreshedAt.Add(-48 * time.Hour)
	for _, key := range authfile.GeminiExpiryKeys {
		for _, lifetime := range []int{0, 3600} {
			t.Run(fmt.Sprintf("%s/%d", key, lifetime), func(t *testing.T) {
				original := map[string]any{
					"access_token": "SYNTHETIC-OLD-ACCESS", "refresh_token": "SYNTHETIC-REFRESH",
					"expires_in": 60, "expiresIn": 60,
					"issued_at": stale.Format(time.RFC3339), "issuedTime": stale.Format(time.RFC3339),
					"token_expiry": stale.Format(time.RFC3339), "expires": stale.Format(time.RFC3339),
					"client_id": "SYNTHETIC-CLIENT", "client_secret": "SYNTHETIC-SECRET",
				}
				original[key] = stale.Format(time.RFC3339)
				if key == "expiry_date" {
					original[key] = stale.UnixMilli()
				}
				before, err := json.Marshal(original)
				if err != nil {
					t.Fatal(err)
				}
				updated, err := updatedGeminiAuth(before, &GoogleTokenResponse{AccessToken: "SYNTHETIC-NEW-ACCESS", ExpiresIn: lifetime}, true, refreshedAt)
				if err != nil {
					t.Fatal(err)
				}
				if err := authfile.ValidateCredentialData("gemini", "oauth_creds.json", updated); err != nil {
					t.Fatalf("renewal produced an invalid native credential: %v", err)
				}
				var fields map[string]json.RawMessage
				if err := json.Unmarshal(updated, &fields); err != nil {
					t.Fatal(err)
				}
				for _, relative := range []string{"expires_in", "expiresIn"} {
					if _, present := fields[relative]; present {
						t.Fatalf("previous generation's relative lifetime %s survived", relative)
					}
				}
				wantKey := key
				if key == "token_expiry" || key == "expires" {
					wantKey = "expiry"
				}
				for _, expiry := range authfile.GeminiExpiryKeys {
					if _, present := fields[expiry]; present && (lifetime == 0 || expiry != wantKey) {
						t.Fatalf("obsolete deadline %s survived", expiry)
					}
				}
				dir := t.TempDir()
				writeTransactionFile(t, filepath.Join(dir, "oauth_creds.json"), updated)
				info, err := health.ParseGeminiExpiry(dir)
				if err != nil {
					t.Fatalf("renewed credential health: %v", err)
				}
				want := time.Time{}
				if lifetime > 0 {
					want = refreshedAt.Truncate(time.Millisecond).Add(time.Duration(lifetime) * time.Second)
				}
				if !info.ExpiresAt.Equal(want) {
					t.Fatalf("expiry = %s, want captured deadline %s", info.ExpiresAt, want)
				}
			})
		}
	}
}

func TestUpdateGeminiAuthRejectsInvalidSuccessor(t *testing.T) {
	for _, retained := range []string{
		`"id_token":null`, `"id_token":{}`, `"email":[]`,
		`"id_token":"` + geminiRefreshTestJWT(`{"sub":17}`) + `"`,
	} {
		t.Run(retained, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "oauth_creds.json")
			original := []byte(`{"access_token":"SYNTHETIC-OLD","refresh_token":"SYNTHETIC-REFRESH",` + retained + `}`)
			writeTransactionFile(t, path, original)
			before, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := UpdateGeminiAuth(path, &GoogleTokenResponse{AccessToken: "SYNTHETIC-NEW", ExpiresIn: 3600}); err == nil {
				t.Fatal("published a successor rejected by the saved-source parser")
			}
			got, readErr := os.ReadFile(path)
			after, statErr := os.Stat(path)
			if readErr != nil || statErr != nil || !bytes.Equal(got, original) || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
				t.Fatal("invalid successor changed the credential source")
			}
		})
	}
}

func TestUpdateGeminiAuthNestedCompleteGeneration(t *testing.T) {
	oldID := geminiRefreshTestJWT(`{"sub":"synthetic-user"}`)
	newID := geminiRefreshTestJWT(`{"sub":"synthetic-user","email":"updated@example.invalid"}`)
	for _, nested := range []string{"oauth", "credentials"} {
		t.Run(nested, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "settings.json")
			original := map[string]any{
				"access_token": "SYNTHETIC-UNSELECTED-ACCESS", "theme": "dark",
				nested: map[string]any{
					"accessToken": "SYNTHETIC-OLD-ACCESS", "refreshToken": "SYNTHETIC-OLD-REFRESH", "idToken": oldID,
					"expiresAt": "2020-01-01T00:00:00Z", "local_note": "preserve",
				},
			}
			data, err := json.Marshal(original)
			if err != nil {
				t.Fatal(err)
			}
			writeTransactionFile(t, path, data)
			response := &GoogleTokenResponse{AccessToken: "SYNTHETIC-NEW-ACCESS", RefreshToken: "SYNTHETIC-NEW-REFRESH", IDToken: newID, ExpiresIn: 3600}
			if err := UpdateGeminiAuth(path, response); err != nil {
				t.Fatalf("nested renewal: %v", err)
			}
			data, err = os.ReadFile(path)
			var updated map[string]any
			if err != nil || json.Unmarshal(data, &updated) != nil {
				t.Fatal("cannot read renewed nested credential")
			}
			if updated["access_token"] != "SYNTHETIC-UNSELECTED-ACCESS" || updated["theme"] != "dark" {
				t.Fatal("nested renewal modified unrelated outer fields")
			}
			grant, ok := updated[nested].(map[string]any)
			if !ok {
				t.Fatal("nested grant was lost")
			}
			for key, want := range map[string]string{
				"access_token": response.AccessToken, "accessToken": response.AccessToken,
				"refresh_token": response.RefreshToken, "refreshToken": response.RefreshToken,
				"id_token": newID, "idToken": newID, "local_note": "preserve",
			} {
				if grant[key] != want {
					t.Errorf("nested generation field %s was not preserved or synchronized", key)
				}
			}
			candidate, err := json.Marshal(grant)
			if err != nil || authfile.ValidateCredentialData("gemini", "oauth_creds.json", candidate) != nil {
				t.Fatal("updated nested generation is not a valid Gemini grant")
			}
		})
	}
}
