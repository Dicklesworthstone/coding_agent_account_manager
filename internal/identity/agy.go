package identity

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// ExtractFromAgyToken reads an Antigravity OAuth token file and returns the
// Google account it names. id_token_email is preferred. A nested token object
// can also carry the email in an access-token JWT. The shared Google account
// cache is not consulted: it can name a different CLI's active account.
func ExtractFromAgyToken(path string) (*Identity, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read agy token: %w", err)
	}
	return ParseAgyIdentity(data)
}

// ParseAgyIdentity extracts display identity from Antigravity token bytes.
func ParseAgyIdentity(data []byte) (*Identity, error) {
	var root map[string]interface{}
	if json.Unmarshal(data, &root) != nil || root == nil {
		return nil, fmt.Errorf("no identity found in agy token")
	}
	id := &Identity{Provider: "agy", Email: strings.TrimSpace(stringFromMap(root, "id_token_email"))}
	grant := root
	if nested, ok := root["token"].(map[string]interface{}); ok {
		grant = nested
	}
	for _, source := range []map[string]interface{}{grant, root} {
		for _, key := range []string{"access_token", "accessToken", "id_token", "idToken", "token"} {
			token := strings.TrimSpace(stringFromMap(source, key))
			if token == "" {
				continue
			}
			jwtID, err := ExtractFromJWT(token)
			if err != nil || jwtID == nil {
				continue
			}
			// id_token_email names the account. Once it is set, a JWT may add
			// account id, plan, or expiry only when it names that same mailbox.
			// An email-less access token is scanned first and must not stick a
			// stranger's claims on the named account before a matching id token.
			if jwtEmail := strings.TrimSpace(jwtID.Email); id.Email != "" && !strings.EqualFold(jwtEmail, id.Email) {
				continue
			}
			if id.Email == "" {
				id.Email = strings.TrimSpace(jwtID.Email)
			}
			if id.AccountID == "" {
				id.AccountID = jwtID.AccountID
			}
			if id.Organization == "" {
				id.Organization = jwtID.Organization
			}
			if id.PlanType == "" {
				id.PlanType = jwtID.PlanType
			}
			if id.ExpiresAt.IsZero() {
				id.ExpiresAt = jwtID.ExpiresAt
			}
		}
	}
	if strings.TrimSpace(id.Email) == "" && id.AccountID == "" {
		return nil, fmt.Errorf("no identity found in agy token")
	}
	return id, nil
}
