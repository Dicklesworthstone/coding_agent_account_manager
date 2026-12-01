package identity

import (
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
