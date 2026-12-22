package keychain

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

const (
	// AgyService and AgyAccount identify the macOS login keychain item where
	// the Antigravity CLI (agy) stores its OAuth credential via go-keyring.
	AgyService = "gemini"
	AgyAccount = "antigravity"

	agyUnifiedAccount = "antigravity-unified"

	goKeyringBase64Prefix = "go-keyring-base64:"
)

// AgyEnabled reports whether the selected native Antigravity login uses the
// host keychain bridge. Explicit homes and forced file storage use token files.
func AgyEnabled() bool {
	if os.Getenv("GEMINI_HOME") != "" || !Enabled() {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("AGY_CLI_FORCE_FILE_TOKEN_STORAGE"))) {
	case "1", "true", "yes", "on":
		return false
	}
	return true
}

// DecodeGoKeyringSecret decodes a secret read via macOS `security -w` that may
// have been stored by zalando/go-keyring. `security -w` emits hex when a
// keychain item holds newlines or non-ASCII bytes, and go-keyring stores
// payloads prefixed with "go-keyring-base64:". Plain UTF-8 payloads pass
// through unchanged.
func DecodeGoKeyringSecret(raw []byte) ([]byte, error) {
	data := bytes.TrimRight(raw, "\r\n")
	if len(data) == 0 {
		return nil, errors.New("keychain: empty secret")
	}

	if !bytes.HasPrefix(data, []byte(goKeyringBase64Prefix)) && isEvenHex(data) {
		if decoded, err := hex.DecodeString(string(data)); err == nil && len(decoded) > 0 && utf8.Valid(decoded) {
			trimmed := bytes.TrimSpace(decoded)
			if bytes.HasPrefix(decoded, []byte(goKeyringBase64Prefix)) ||
				(len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[')) {
				data = decoded
			}
		}
	}

	if bytes.HasPrefix(data, []byte(goKeyringBase64Prefix)) {
		encoded := bytes.TrimSpace(data[len(goKeyringBase64Prefix):])
		decoded, err := base64.StdEncoding.DecodeString(string(encoded))
		if err != nil {
			return nil, fmt.Errorf("keychain: decode go-keyring base64 payload: %w", err)
		}
		data = decoded
	}

	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("keychain: decoded secret is empty")
	}
	return data, nil
}

// EncodeGoKeyringSecret encodes blob in zalando/go-keyring's base64-prefixed
// format so ASCII-safe single-line writes round-trip cleanly through `security`
// and are decoded natively by agy on macOS.
func EncodeGoKeyringSecret(blob []byte) []byte {
	encoded := base64.StdEncoding.EncodeToString(blob)
	out := make([]byte, len(goKeyringBase64Prefix)+len(encoded))
	copy(out, goKeyringBase64Prefix)
	copy(out[len(goKeyringBase64Prefix):], encoded)
	return out
}

func isEvenHex(data []byte) bool {
	if len(data) == 0 || len(data)%2 != 0 {
		return false
	}
	for _, b := range data {
		if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')) {
			return false
		}
	}
	return true
}

func validAgyPayload(data []byte) bool {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return false
	}
	if trimmed[0] == '{' || trimmed[0] == '[' {
		var probe any
		return json.Unmarshal(trimmed, &probe) == nil
	}
	return true
}

func agyUnifiedSessionFlag() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("keychain: locate Antigravity session flag: %w", err)
	}
	return filepath.Join(home, ".gemini", "antigravity-unified-session"), nil
}

func ActiveAgyAccount() (string, error) {
	flag, err := agyUnifiedSessionFlag()
	if err != nil {
		return "", err
	}
	switch _, err := os.Stat(flag); {
	case err == nil:
		return agyUnifiedAccount, nil
	case errors.Is(err, os.ErrNotExist):
		return AgyAccount, nil
	default:
		return "", fmt.Errorf("keychain: inspect Antigravity session flag: %w", err)
	}
}

func isUnifiedAgyPayload(blob []byte) bool {
	var payload struct {
		Unified bool `json:"unified"`
	}
	return json.Unmarshal(blob, &payload) == nil && payload.Unified
}

// ReadAgy returns the decoded Antigravity CLI (agy) OAuth token payload from
// the macOS login keychain item agy currently reads.
func ReadAgy() ([]byte, error) {
	account, err := ActiveAgyAccount()
	if err != nil {
		return nil, err
	}
	raw, err := Get(AgyService, account)
	if err != nil {
		return nil, err
	}
	secret, err := DecodeGoKeyringSecret(raw)
	if err != nil {
		return nil, fmt.Errorf("keychain: item %q/%q: %w", AgyService, account, err)
	}
	if !validAgyPayload(secret) {
		return nil, fmt.Errorf("keychain: item %q/%q does not hold a valid credential", AgyService, account)
	}
	return secret, nil
}

// WriteAgy stores blob in the macOS login keychain item matching its login
// type, in go-keyring's base64 format, and makes agy read that item.
func WriteAgy(blob []byte) error {
	if !validAgyPayload(blob) {
		return errors.New("keychain: refusing to store an empty or malformed Antigravity credential")
	}
	flag, err := agyUnifiedSessionFlag()
	if err != nil {
		return err
	}
	if !isUnifiedAgyPayload(blob) {
		if err := Set(AgyService, AgyAccount, EncodeGoKeyringSecret(blob)); err != nil {
			return err
		}
		return removeAgyUnifiedSessionFlag(flag)
	}
	if err := Set(AgyService, agyUnifiedAccount, EncodeGoKeyringSecret(blob)); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(flag), 0o700); err != nil {
		return fmt.Errorf("keychain: select unified Antigravity login: %w", err)
	}
	if err := os.WriteFile(flag, nil, 0o600); err != nil {
		return fmt.Errorf("keychain: select unified Antigravity login: %w", err)
	}
	return nil
}

func removeAgyUnifiedSessionFlag(flag string) error {
	if err := os.Remove(flag); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("keychain: deselect unified Antigravity login: %w", err)
	}
	return nil
}

// DeleteAgy removes the Antigravity CLI items from the login keychain. A
// missing item, or no keychain at all, is not an error.
func DeleteAgy() error {
	ForgetMirrors()
	flag, err := agyUnifiedSessionFlag()
	if err != nil {
		return err
	}
	for _, account := range []string{AgyAccount, agyUnifiedAccount} {
		if err := Delete(AgyService, account); err != nil {
			return err
		}
	}
	return removeAgyUnifiedSessionFlag(flag)
}

// EnsureAgyMirror refreshes tokenPath from the macOS login keychain so
// file-shaped authfile operations see the active agy login. Written atomically
// with mode 0600 only when contents differ.
func EnsureAgyMirror(tokenPath string) (bool, error) {
	if !Enabled() {
		return false, ErrNoKeychain
	}
	if err, ok := cachedMirror(tokenPath); ok {
		return false, err
	}
	wrote, err := ensureAgyMirror(tokenPath)
	rememberMirror(tokenPath, err)
	return wrote, err
}

func ensureAgyMirror(tokenPath string) (bool, error) {
	blob, err := ReadAgy()
	if err != nil {
		return false, err
	}
	if existing, readErr := os.ReadFile(tokenPath); readErr == nil && bytes.Equal(bytes.TrimSpace(existing), bytes.TrimSpace(blob)) {
		return false, nil
	}
	if err := writeSecretFile(tokenPath, blob); err != nil {
		return false, err
	}
	return true, nil
}

// PushAgyMirror writes tokenPath's contents back into the macOS login keychain
// so a restored agy vault profile takes effect in desktop agy sessions.
func PushAgyMirror(tokenPath string) error {
	if !Enabled() {
		return ErrNoKeychain
	}
	blob, err := os.ReadFile(tokenPath)
	if err != nil {
		return fmt.Errorf("keychain: read %s: %w", tokenPath, err)
	}
	forgetMirror(tokenPath)
	return WriteAgy(bytes.TrimSpace(blob))
}
