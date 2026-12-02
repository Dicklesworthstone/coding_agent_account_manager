package authfile

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
)

// ErrGeminiExternalADC indicates that the selected Vertex credential lies
// outside Gemini's captured files. Local expiry and renewal are unknown.
var ErrGeminiExternalADC = fmt.Errorf("%w: selected Vertex ADC is outside the captured Gemini files", ErrNoCredentials)

// Native Gemini settings and dotenv mix account selection with machine-local
// preferences. When a document exists locally, move only its account fields.
// A fresh installation can use the saved document unchanged.
func mergeGeminiAccountSettings(live, saved []byte) ([]byte, error) {
	read := func(data []byte) (map[string]any, error) {
		if data == nil {
			return map[string]any{}, nil
		}
		if _, err := GeminiSelectedAuthType(data); err != nil {
			return nil, err
		}
		var fields map[string]any
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.UseNumber()
		if err := decoder.Decode(&fields); err != nil {
			return nil, err
		}
		if fields == nil {
			return nil, fmt.Errorf("Gemini settings must be a JSON object")
		}
		return fields, nil
	}
	local, err := read(live)
	if err != nil {
		return nil, err
	}
	incoming, err := read(saved)
	if err != nil {
		return nil, err
	}
	if live == nil || bytes.Equal(live, saved) {
		return saved, nil
	}
	transfer := func(to, from map[string]any, keys ...string) {
		for _, key := range keys {
			if value, ok := from[key]; ok {
				to[key] = value
			} else {
				delete(to, key)
			}
		}
	}
	transfer(local, incoming, "selectedAuthType", "oauth", "credentials", "googleOAuth",
		"access_token", "accessToken", "refresh_token", "refreshToken", "id_token", "idToken",
		"token_type", "scope", "client_id", "client_secret", "apiKey", "api_key", "OPENAI_API_KEY",
		"account_id", "accountId", "email", "projectId", "project", "quota_project_id")
	transfer(local, incoming, GeminiExpiryKeys...)
	// A saved model is an explicit profile choice, including when two
	// profiles share a credential. An account without one keeps the local model.
	if model, ok := incoming["model"]; ok {
		local["model"] = model
	}
	security, _ := local["security"].(map[string]any)
	if security == nil {
		security = make(map[string]any)
	}
	auth, _ := security["auth"].(map[string]any)
	if auth == nil {
		auth = make(map[string]any)
	}
	savedSecurity, _ := incoming["security"].(map[string]any)
	savedAuth, _ := savedSecurity["auth"].(map[string]any)
	transfer(auth, savedAuth, "selectedType", "useExternal")
	if len(auth) > 0 {
		security["auth"] = auth
	} else {
		delete(security, "auth")
	}
	if len(security) > 0 {
		local["security"] = security
	} else {
		delete(local, "security")
	}
	if len(local) == 0 && saved == nil {
		return nil, nil
	}
	if saved != nil && reflect.DeepEqual(local, incoming) {
		return saved, nil
	}
	before, _ := read(live)
	if reflect.DeepEqual(local, before) {
		return live, nil
	}
	return json.MarshalIndent(local, "", "  ")
}

// The enforced method is machine policy. Check it against the full prepared
// selection, even when a legacy account infers its method from dotenv.
func checkGeminiEnforcedAuth(files map[string][]byte) error {
	settings := files["settings.json"]
	if settings == nil {
		return nil
	}
	var policy struct {
		Security struct {
			Auth struct {
				EnforcedType json.RawMessage
			}
		}
	}
	if err := json.Unmarshal(settings, &policy); err != nil {
		return err
	}
	raw := policy.Security.Auth.EnforcedType
	if raw == nil {
		return nil
	}
	var required string
	if err := json.Unmarshal(raw, &required); err != nil || required == "" {
		return fmt.Errorf("Gemini enforced auth type must be a nonempty string")
	}
	selected, err := GeminiEffectiveAuthType(settings, files[".env"])
	if err != nil {
		return err
	}
	if selected == "" {
		selected = "oauth-personal"
	}
	if required != selected {
		return fmt.Errorf("target conflicts with local Gemini enforced auth type")
	}
	return nil
}

// GeminiEffectiveAuthType resolves the method selected by captured native
// files. An explicit setting takes priority. Without one, the loaded dotenv
// can select GCA, Vertex or an API key. Empty means a legacy, unconfigured
// selection. Never use the invoking process's credentials to resolve a vault.
func GeminiEffectiveAuthType(settings, dotenv []byte) (string, error) {
	selected, err := GeminiSelectedAuthType(settings)
	if err != nil || selected != "" {
		return selected, err
	}
	env, err := ParseGeminiEnv(dotenv)
	if err != nil {
		return "", err
	}
	switch {
	case env["GOOGLE_GENAI_USE_GCA"] == "true":
		return "oauth-personal", nil
	case env["GOOGLE_GENAI_USE_VERTEXAI"] == "true":
		return "vertex-ai", nil
	case env["GEMINI_API_KEY"] != "" || env["GOOGLE_API_KEY"] != "":
		return "gemini-api-key", nil
	case env["GOOGLE_APPLICATION_CREDENTIALS"] != "" || env["CLOUDSDK_CONFIG"] != "",
		(env["GOOGLE_CLOUD_PROJECT"] != "" || env["GOOGLE_CLOUD_PROJECT_ID"] != "") && env["GOOGLE_CLOUD_LOCATION"] != "":
		return "vertex-ai", nil
	default:
		return "", nil
	}
}

func geminiAccountEnv(key string) bool {
	switch key {
	case "GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_GENAI_USE_VERTEXAI", "GOOGLE_GENAI_USE_GCA",
		"GOOGLE_APPLICATION_CREDENTIALS", "CLOUDSDK_CONFIG", "GOOGLE_CLOUD_PROJECT",
		"GOOGLE_CLOUD_PROJECT_ID", "GCLOUD_PROJECT", "CLOUDSDK_CORE_PROJECT",
		"GOOGLE_CLOUD_QUOTA_PROJECT", "GOOGLE_CLOUD_LOCATION", "GOOGLE_GEMINI_BASE_URL",
		"GOOGLE_VERTEX_BASE_URL", "CODE_ASSIST_ENDPOINT":
		return true
	default:
		return false
	}
}

func mergeGeminiAccountEnv(live, saved []byte) ([]byte, error) {
	for _, data := range [][]byte{live, saved} {
		if _, err := ParseGeminiEnv(data); err != nil {
			return nil, err
		}
	}
	if live == nil || bytes.Equal(live, saved) {
		return saved, nil
	}
	// The shared parser validated assignments and quoting. Filter original
	// lines so comments, export syntax, whitespace and local values survive.
	filter := func(data []byte, account bool) []byte {
		var kept bytes.Buffer
		for line := range strings.SplitAfterSeq(string(data), "\n") {
			trimmed := strings.TrimSpace(line)
			key, _, assignment := strings.Cut(strings.TrimPrefix(trimmed, "export "), "=")
			isAccount := !strings.HasPrefix(trimmed, "#") && assignment && geminiAccountEnv(strings.TrimSpace(key))
			if isAccount == account {
				kept.WriteString(line)
			}
		}
		return kept.Bytes()
	}
	settings := filter(live, false)
	account := filter(saved, true)
	if len(settings) == 0 && len(account) == 0 {
		return nil, nil
	}
	if len(settings) > 0 && len(account) > 0 && settings[len(settings)-1] != '\n' {
		settings = append(settings, '\n')
	}
	return append(settings, account...), nil
}
