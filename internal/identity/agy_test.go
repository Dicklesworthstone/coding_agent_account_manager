package identity

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestParseAgyIdentityNestedEmail(t *testing.T) {
	data := []byte(`{"auth_method":"oauth","id_token_email":" agy@example.com ","token":{"access_token":"synthetic-access","refresh_token":"synthetic-refresh","expiry":"2030-01-01T00:00:00Z"}}`)
	id, err := ParseAgyIdentity(data)
	if err != nil {
		t.Fatalf("ParseAgyIdentity() error = %v", err)
	}
	if id.Email != "agy@example.com" || id.Provider != "agy" {
		t.Fatalf("identity = %+v, want trimmed agy email", id)
	}
	if _, err := ParseAgyIdentity([]byte(`{"auth_method":"oauth","token":"SYNTHETIC-AGY-TOKEN-NOT-REAL"}`)); err == nil {
		t.Fatal("legacy string token reported an identity")
	}
}

func TestExtractFromAgyToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "antigravity-oauth-token")
	body := []byte(`{"id_token_email":"agy@example.com","token":{"access_token":"synthetic-access"}}`)
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	id, err := ExtractFromAgyToken(path)
	if err != nil || id.Email != "agy@example.com" {
		t.Fatalf("ExtractFromAgyToken() = %+v, %v", id, err)
	}
}

func TestParseAgyIdentitySkipsConflictingJWT(t *testing.T) {
	other := agyTestJWT(t, map[string]interface{}{
		"email": "other@example.com", "account_id": "other-account", "plan_type": "pro", "exp": 1893456000,
	})
	same := agyTestJWT(t, map[string]interface{}{
		"email": "agy@example.com", "account_id": "agy-account", "plan_type": "ultra",
	})
	data := []byte(fmt.Sprintf(`{"id_token_email":" agy@example.com ","token":{"access_token":%q,"id_token":%q}}`, other, same))
	id, err := ParseAgyIdentity(data)
	if err != nil {
		t.Fatalf("ParseAgyIdentity() error = %v", err)
	}
	if id.Email != "agy@example.com" || id.AccountID != "agy-account" || id.PlanType != "ultra" || !id.ExpiresAt.IsZero() {
		t.Fatalf("identity = %+v, want the explicit mailbox and only the matching JWT claims", id)
	}

	folded := agyTestJWT(t, map[string]interface{}{"email": "agy@example.com", "account_id": "folded-account"})
	data = []byte(fmt.Sprintf(`{"id_token_email":"Agy@Example.com","token":{"access_token":%q}}`, folded))
	id, err = ParseAgyIdentity(data)
	if err != nil {
		t.Fatalf("folded email error = %v", err)
	}
	if id.Email != "Agy@Example.com" || id.AccountID != "folded-account" {
		t.Fatalf("folded identity = %+v", id)
	}
}

func TestParseAgyIdentityIgnoresEmailLessJWTWhenMailboxIsKnown(t *testing.T) {
	stranger := agyTestJWT(t, map[string]interface{}{
		"account_id": "stranger-account", "plan_type": "pro", "exp": 1893456000,
	})
	same := agyTestJWT(t, map[string]interface{}{
		"email": "agy@example.com", "account_id": "agy-account", "plan_type": "ultra",
	})
	data := []byte(fmt.Sprintf(`{"id_token_email":"agy@example.com","token":{"access_token":%q,"id_token":%q}}`, stranger, same))
	id, err := ParseAgyIdentity(data)
	if err != nil {
		t.Fatalf("ParseAgyIdentity() error = %v", err)
	}
	if id.Email != "agy@example.com" || id.AccountID != "agy-account" || id.PlanType != "ultra" || !id.ExpiresAt.IsZero() || id.Organization != "" {
		t.Fatalf("identity = %+v, want the matching id token, not the email-less access token", id)
	}

	data = []byte(fmt.Sprintf(`{"id_token_email":"agy@example.com","token":{"access_token":%q}}`, stranger))
	id, err = ParseAgyIdentity(data)
	if err != nil {
		t.Fatalf("mailbox-only error = %v", err)
	}
	if id.Email != "agy@example.com" || id.AccountID != "" || id.PlanType != "" || !id.ExpiresAt.IsZero() {
		t.Fatalf("mailbox-only identity = %+v, want no claims from an email-less JWT", id)
	}
}

func agyTestJWT(t *testing.T, claims map[string]interface{}) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." +
		base64.RawURLEncoding.EncodeToString(payload) + ".sig"
}
