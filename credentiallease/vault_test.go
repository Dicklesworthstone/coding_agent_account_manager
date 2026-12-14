package credentiallease

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/vaulttransfer"
)

func leaseVaultJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func writeLeaseVaultFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func leaseVaultCodex(t *testing.T, access, refresh string, expiry time.Time) []byte {
	t.Helper()
	tokens := map[string]any{"access_token": access, "refresh_token": refresh, "account_id": "synthetic-workspace"}
	if !expiry.IsZero() {
		tokens["expires_at"] = expiry.Unix()
	}
	return leaseVaultJSON(t, map[string]any{"auth_mode": "chatgpt", "tokens": tokens})
}

func leaseVaultJWT(t *testing.T, expiry time.Time) string {
	t.Helper()
	claims := leaseVaultJSON(t, map[string]any{"exp": expiry.Unix(), "sub": "synthetic-user"})
	return "eyJhbGciOiJub25lIn0." + base64.RawURLEncoding.EncodeToString(claims) + ".signature"
}

func leaseVaultSource(t *testing.T, root, tool, name, healthPath string) Source {
	t.Helper()
	source, err := NewVaultSource(root, map[string]VaultAccount{
		"primary": {Provider: tool, Profile: name},
	}, healthPath)
	if err != nil {
		t.Fatal(err)
	}
	return source
}

func TestVaultSourceScopesAndNativeStateStayIndependent(t *testing.T) {
	host := t.TempDir()
	t.Setenv("HOME", host)
	t.Setenv("CODEX_HOME", filepath.Join(host, ".codex"))
	t.Setenv("CAAM_HOME", filepath.Join(host, "caam"))
	nativePath := filepath.Join(host, ".codex", "auth.json")
	native := leaseVaultCodex(t, "synthetic-native-access", "synthetic-native-renewal", time.Now().Add(time.Hour))
	writeLeaseVaultFile(t, nativePath, native)
	nativeInfo, err := os.Stat(nativePath)
	if err != nil {
		t.Fatal(err)
	}
	roots := []string{t.TempDir(), t.TempDir()}
	sources := make([]Source, 2)
	originals := make([][]byte, 2)
	infos := make([]os.FileInfo, 2)
	for i, root := range roots {
		originals[i] = leaseVaultCodex(t, fmt.Sprintf("synthetic-tenant-%d-access", i), fmt.Sprintf("synthetic-tenant-%d-renewal", i), time.Now().Add(time.Hour))
		path := filepath.Join(root, "codex", "private-profile", "auth.json")
		writeLeaseVaultFile(t, path, originals[i])
		infos[i], err = os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		accounts := map[string]VaultAccount{"primary": {Provider: "codex", Profile: "private-profile"}}
		sources[i], err = NewVaultSource(root, accounts, "")
		if err != nil {
			t.Fatal(err)
		}
		accounts["primary"] = VaultAccount{Provider: "codex", Profile: "another-profile"}
		accounts["outside"] = VaultAccount{Provider: "codex", Profile: "private-profile"}
	}
	for i, source := range sources {
		snapshot, err := source.Capture(context.Background(), "primary")
		if err != nil {
			t.Fatal(err)
		}
		data := snapshot.Credential().Bytes()
		if !bytes.Contains(data, []byte(fmt.Sprintf("synthetic-tenant-%d-access", i))) ||
			bytes.Contains(data, []byte(fmt.Sprintf("synthetic-tenant-%d-access", 1-i))) ||
			bytes.Contains(data, []byte("renewal")) || bytes.Contains(data, []byte("native")) {
			t.Fatal("delivery escaped the authorized selected access credential")
		}
		if _, err := source.Capture(context.Background(), "outside"); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("out-of-scope account admitted: %v", err)
		}
		if err := snapshot.Check(context.Background()); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(roots[i], "codex", "private-profile", "auth.json")
		after, readErr := os.ReadFile(path)
		info, statErr := os.Stat(path)
		if readErr != nil || statErr != nil || !bytes.Equal(after, originals[i]) ||
			!os.SameFile(infos[i], info) || infos[i].Mode() != info.Mode() || !infos[i].ModTime().Equal(info.ModTime()) {
			t.Fatal("saved source changed during capture or check")
		}
		entries, err := os.ReadDir(roots[i])
		if err != nil || len(entries) != 1 || entries[0].Name() != "codex" {
			t.Fatalf("capture created an implicit store or mutation lock: %v", err)
		}
	}
	afterNative, readErr := os.ReadFile(nativePath)
	afterInfo, statErr := os.Stat(nativePath)
	if readErr != nil || statErr != nil || !bytes.Equal(afterNative, native) ||
		!os.SameFile(nativeInfo, afterInfo) || !nativeInfo.ModTime().Equal(afterInfo.ModTime()) {
		t.Fatal("native login was changed")
	}
	if _, err := os.Stat(filepath.Join(host, "caam")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("source initialized an implicit host CAAM store")
	}
}

func TestVaultLeasePoolsKeepExhaustionAndRotationWithinScope(t *testing.T) {
	ctx := context.Background()
	host := t.TempDir()
	t.Setenv("HOME", host)
	t.Setenv("CODEX_HOME", filepath.Join(host, ".codex"))
	nativePath := filepath.Join(host, ".codex", "auth.json")
	native := leaseVaultCodex(t, "synthetic-native-access", "synthetic-native-renewal", time.Now().Add(time.Hour))
	writeLeaseVaultFile(t, nativePath, native)
	nativeInfo, err := os.Stat(nativePath)
	if err != nil {
		t.Fatal(err)
	}
	rootA, rootB := t.TempDir(), t.TempDir()
	for _, fixture := range []struct{ root, profile, access string }{
		{rootA, "primary", "synthetic-tenant-a-primary"},
		{rootA, "standby", "synthetic-tenant-a-standby"},
		{rootB, "primary", "synthetic-tenant-b-private"},
	} {
		writeLeaseVaultFile(t, filepath.Join(fixture.root, "codex", fixture.profile, "auth.json"),
			leaseVaultCodex(t, fixture.access, fixture.access+"-renewal", time.Now().Add(time.Hour)))
	}
	newPool := func(scope, root string, ids []string) *Pool {
		t.Helper()
		accounts := make(map[string]VaultAccount, len(ids))
		for _, id := range ids {
			accounts[id] = VaultAccount{Provider: "codex", Profile: id}
		}
		source, err := NewVaultSource(root, accounts, "")
		if err != nil {
			t.Fatal(err)
		}
		pool, err := New(Config{
			Scope: scope, Pool: "codex", Accounts: ids, Purposes: []string{"completion"}, MaxTTL: time.Minute,
		}, source)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if err := pool.Shutdown(shutdownCtx); err != nil {
				t.Errorf("shutdown scoped pool: %v", err)
			}
		})
		return pool
	}
	a := newPool("tenant-a", rootA, []string{"primary", "standby"})
	b := newPool("tenant-b", rootB, []string{"primary"})
	request := Request{RequestID: "same-task", AccountID: "primary", Purpose: "completion", Deadline: time.Now().Add(45 * time.Second)}
	leaseA, err := a.Acquire(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	leaseB, err := b.Acquire(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(time.Minute)
	if err := a.Cooldown(ctx, leaseA, until); err != nil {
		t.Fatal(err)
	}
	rotated, err := a.Rotate(ctx, leaseA, RotationRequest{RequestID: "failover"})
	if err != nil || rotated.AccountID != "standby" {
		t.Fatalf("same-scope standby was not selected: %v", err)
	}
	if err := a.Use(ctx, rotated, func(_ context.Context, credential Credential) error {
		var delivered map[string]string
		if json.Unmarshal(credential.Bytes(), &delivered) != nil || delivered["access_token"] != "synthetic-tenant-a-standby" {
			t.Error("rotation delivered credentials outside the authorized standby")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := a.Cooldown(ctx, rotated, until); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Rotate(ctx, rotated, RotationRequest{RequestID: "exhausted"}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("exhausted tenant borrowed an account or returned a private error: %v", err)
	}
	availability, err := a.Availability(ctx, "completion")
	if err != nil || len(availability) != 2 {
		t.Fatalf("scoped availability was not bounded to authorized accounts: %v", err)
	}
	for _, status := range availability {
		if status.AccountID != "primary" && status.AccountID != "standby" || status.State != "cooldown" {
			t.Fatal("exhaustion exposed or admitted an account outside this pool")
		}
	}
	if err := b.Use(ctx, leaseB, func(_ context.Context, credential Credential) error {
		var delivered map[string]string
		if json.Unmarshal(credential.Bytes(), &delivered) != nil || delivered["access_token"] != "synthetic-tenant-b-private" {
			t.Error("another pool's exhaustion changed this tenant's credential")
		}
		return nil
	}); err != nil {
		t.Fatalf("another pool's exhaustion disabled this tenant: %v", err)
	}
	after, readErr := os.ReadFile(nativePath)
	afterInfo, statErr := os.Stat(nativePath)
	if readErr != nil || statErr != nil || !bytes.Equal(after, native) ||
		!os.SameFile(nativeInfo, afterInfo) || !nativeInfo.ModTime().Equal(afterInfo.ModTime()) {
		t.Fatal("scoped acquisition, cooldown or rotation changed the native login")
	}
}

func TestVaultSourceDeliversOnlySelectedAccessMaterial(t *testing.T) {
	future := time.Now().Add(time.Hour).Truncate(time.Second)
	tests := []struct {
		name, tool, method string
		files              map[string][]byte
		want               map[string]string
		expiry             time.Time
	}{
		{
			name: "claude-oauth", tool: "claude", method: "oauth", expiry: future,
			files: map[string][]byte{".credentials.json": leaseVaultJSON(t, map[string]any{
				"claudeAiOauth": map[string]any{
					"accessToken": "synthetic-selected-access", "refreshToken": "synthetic-hidden-renewal", "expiresAt": future.UnixMilli(),
				}, "ignored": "synthetic-hidden-label",
			})},
			want: map[string]string{"access_token": "synthetic-selected-access"},
		},
		{
			name: "codex-oauth", tool: "codex", method: "oauth", expiry: future,
			files: map[string][]byte{"auth.json": leaseVaultJSON(t, map[string]any{
				"auth_mode": "chatgpt", "OPENAI_API_KEY": "synthetic-hidden-key",
				"tokens": map[string]any{
					"access_token": "synthetic-selected-access", "refresh_token": "synthetic-hidden-renewal",
					"id_token": "synthetic-hidden-id", "account_id": "synthetic-workspace", "expires_at": future.Unix(),
				},
			})},
			want: map[string]string{"access_token": "synthetic-selected-access", "account_id": "synthetic-workspace"},
		},
		{
			name: "codex-api-key", tool: "codex", method: "api-key",
			files: map[string][]byte{"auth.json": leaseVaultJSON(t, map[string]any{
				"auth_mode": "apikey", "OPENAI_API_KEY": "synthetic-selected-key",
				"tokens": map[string]any{"access_token": "synthetic-hidden-access", "refresh_token": "synthetic-hidden-renewal", "expires_at": time.Now().Add(-time.Hour).Unix()},
			})},
			want: map[string]string{"api_key": "synthetic-selected-key"},
		},
		{
			name: "gemini-oauth", tool: "gemini", method: "oauth", expiry: future,
			files: map[string][]byte{
				"settings.json": leaseVaultJSON(t, map[string]any{"selectedAuthType": "oauth-personal"}),
				"oauth_creds.json": leaseVaultJSON(t, map[string]any{
					"access_token": "synthetic-selected-access", "refresh_token": "synthetic-hidden-renewal",
					"id_token": "synthetic-hidden-id", "expiry_date": future.UnixMilli(),
				}),
			},
			want: map[string]string{"access_token": "synthetic-selected-access"},
		},
		{
			name: "gemini-api-key", tool: "gemini", method: "api-key",
			files: map[string][]byte{
				"settings.json": leaseVaultJSON(t, map[string]any{"selectedAuthType": "gemini-api-key"}),
				".env":          []byte("GEMINI_API_KEY=synthetic-selected-key\nUNRELATED_SECRET=synthetic-hidden-env\n"),
				"oauth_creds.json": leaseVaultJSON(t, map[string]any{
					"access_token": "synthetic-hidden-access", "refresh_token": "synthetic-hidden-renewal",
				}),
			},
			want: map[string]string{"api_key": "synthetic-selected-key"},
		},
		{
			name: "cursor-session", tool: "cursor", method: "session", expiry: future,
			files: map[string][]byte{"auth.json": leaseVaultJSON(t, map[string]any{
				"accessToken": leaseVaultJWT(t, future), "refreshToken": "synthetic-hidden-alias",
			})},
			want: map[string]string{"access_token": leaseVaultJWT(t, future)},
		},
		{
			name: "cursor-api-key", tool: "cursor", method: "api-key",
			files: map[string][]byte{"auth.json": leaseVaultJSON(t, map[string]any{
				"apiKey": "synthetic-selected-key", "accessToken": leaseVaultJWT(t, time.Now().Add(-time.Hour)),
				"refreshToken": "synthetic-hidden-alias",
			})},
			want: map[string]string{"api_key": "synthetic-selected-key"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, tt.tool, "saved")
			for file, data := range tt.files {
				writeLeaseVaultFile(t, filepath.Join(dir, file), data)
			}
			source := leaseVaultSource(t, root, tt.tool, "saved", "")
			snapshot, err := source.Capture(context.Background(), "primary")
			if err != nil {
				t.Fatal(err)
			}
			credential := snapshot.Credential()
			var values map[string]string
			if json.Unmarshal(credential.Bytes(), &values) != nil || !reflect.DeepEqual(values, tt.want) ||
				credential.Provider() != tt.tool || credential.Method() != tt.method ||
				!snapshot.ExpiresAt().Equal(tt.expiry) {
				t.Fatalf("wrong selected method or payload shape: provider=%s method=%s expiry=%s", credential.Provider(), credential.Method(), snapshot.ExpiresAt())
			}
			var reference *health.ExpiryInfo
			switch tt.tool {
			case "claude":
				reference, err = health.ParseClaudeExpiry(dir)
			case "codex":
				reference, err = health.ParseCodexExpiry(filepath.Join(dir, "auth.json"))
			case "gemini":
				reference, err = health.ParseGeminiExpiry(dir)
			case "cursor":
				reference, err = health.ParseCursorExpiry(filepath.Join(dir, "auth.json"))
			}
			if err != nil || reference == nil || reference.Fingerprint == "" ||
				reference.Fingerprint != snapshot.(*vaultSnapshot).fingerprint {
				t.Fatalf("captured rejection fingerprint disagrees with native health reader: %v", err)
			}
			diagnostics := fmt.Sprintf("%v %#v %v %#v %v %#v", source, source, snapshot, snapshot, credential, credential)
			for _, marker := range []string{root, "synthetic-", "private-profile", "refresh_token", "id_token"} {
				if strings.Contains(diagnostics, marker) {
					t.Fatalf("diagnostics exposed source material: %s", marker)
				}
			}
		})
	}
}

func TestVaultSourceRejectsExpiredAccessDespiteRenewal(t *testing.T) {
	past := time.Now().Add(-time.Hour).Truncate(time.Second)
	for _, tt := range []struct {
		tool, file string
		data       []byte
	}{
		{"claude", ".credentials.json", leaseVaultJSON(t, map[string]any{"claudeAiOauth": map[string]any{
			"accessToken": "synthetic-access", "refreshToken": "synthetic-renewal", "expiresAt": past.UnixMilli(),
		}})},
		{"codex", "auth.json", leaseVaultCodex(t, "synthetic-access", "synthetic-renewal", past)},
		{"gemini", "oauth_creds.json", leaseVaultJSON(t, map[string]any{
			"access_token": "synthetic-access", "refresh_token": "synthetic-renewal", "expiry_date": past.UnixMilli(),
		})},
		{"cursor", "auth.json", leaseVaultJSON(t, map[string]any{
			"accessToken": leaseVaultJWT(t, past), "refreshToken": "synthetic-alias",
		})},
	} {
		t.Run(tt.tool, func(t *testing.T) {
			root := t.TempDir()
			writeLeaseVaultFile(t, filepath.Join(root, tt.tool, "saved", tt.file), tt.data)
			source := leaseVaultSource(t, root, tt.tool, "saved", "")
			if _, err := source.Capture(context.Background(), "primary"); !errors.Is(err, ErrExpired) {
				t.Fatalf("expired access admitted or misclassified: %v", err)
			}
		})
	}
}

func TestVaultNativeGrantFormatsDeliverOnlySelectedAccess(t *testing.T) {
	future := time.Now().Add(time.Hour).Truncate(time.Second)
	for _, tt := range []struct {
		name, tool, file, access string
		data                     []byte
		expiry                   time.Time
	}{
		{
			name: "grok-flat", tool: "grok", file: "auth.json", access: "synthetic-grok-access", expiry: future,
			data: leaseVaultJSON(t, map[string]any{"access_token": "synthetic-grok-access", "refresh_token": "synthetic-private-renewal", "expires_at": future.Unix(), "email": "private@example.test"}),
		},
		{
			name: "grok-keyed", tool: "grok", file: "auth.json", access: "synthetic-grok-keyed-access", expiry: future,
			data: leaseVaultJSON(t, map[string]any{"https://issuer.example.test::client": map[string]any{"key": "synthetic-grok-keyed-access", "refresh_token": "synthetic-private-renewal", "expires_at": future.Format(time.RFC3339)}}),
		},
		{
			name: "grok-camel", tool: "grok", file: "auth.json", access: "synthetic-grok-camel-access", expiry: future,
			data: leaseVaultJSON(t, map[string]any{"accessToken": "synthetic-grok-camel-access", "refreshToken": "synthetic-private-renewal", "expiresAt": future.UnixMilli()}),
		},
		{
			name: "agy-nested", tool: "agy", file: "antigravity-oauth-token", access: "synthetic-agy-access", expiry: future,
			data: leaseVaultJSON(t, map[string]any{"auth_method": "oauth-personal", "id_token_email": "private@example.test", "token": map[string]any{"access_token": "synthetic-agy-access", "refresh_token": "synthetic-private-renewal", "expiry": future.Format(time.RFC3339)}}),
		},
		{
			name: "agy-flat", tool: "agy", file: "antigravity-oauth-token", access: "synthetic-agy-flat-access", expiry: future,
			data: leaseVaultJSON(t, map[string]any{"accessToken": "synthetic-agy-flat-access", "refreshToken": "synthetic-private-renewal", "expiresAt": future.UnixMilli()}),
		},
		{
			name: "agy-string-field", tool: "agy", file: "antigravity-oauth-token", access: "synthetic-agy-string-access", expiry: future,
			data: leaseVaultJSON(t, map[string]any{"token": "synthetic-agy-string-access", "expiry": future.Format(time.RFC3339)}),
		},
		{
			name: "agy-opaque", tool: "agy", file: "antigravity-oauth-token", access: "synthetic-agy-opaque-access",
			data: []byte("synthetic-agy-opaque-access\n"),
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, tt.tool, "private-profile", tt.file)
			writeLeaseVaultFile(t, path, tt.data)
			if tt.tool == "grok" {
				writeLeaseVaultFile(t, filepath.Join(filepath.Dir(path), "config.toml"), []byte("unrelated = 'synthetic-private-config'\n"))
			} else {
				writeLeaseVaultFile(t, filepath.Join(filepath.Dir(path), "oauth_creds.json"), []byte(`{"access_token":"synthetic-other-gemini-access"}`))
				writeLeaseVaultFile(t, filepath.Join(filepath.Dir(path), "google_accounts.json"), []byte(`{"active":"other@example.test"}`))
			}
			before, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			source := leaseVaultSource(t, root, tt.tool, "private-profile", "")
			snapshot, err := source.Capture(context.Background(), "primary")
			if err != nil {
				t.Fatal(err)
			}
			credential := snapshot.Credential()
			var values map[string]string
			if json.Unmarshal(credential.Bytes(), &values) != nil ||
				!reflect.DeepEqual(values, map[string]string{"access_token": tt.access}) ||
				credential.Provider() != tt.tool || credential.Method() != "oauth" ||
				!snapshot.ExpiresAt().Equal(tt.expiry) {
				t.Fatalf("wrong selected native grant: provider=%s method=%s expiry=%s", credential.Provider(), credential.Method(), snapshot.ExpiresAt())
			}
			pool, err := New(Config{Scope: "tenant", Pool: tt.tool, Accounts: []string{"primary"}, Purposes: []string{"completion"}, MaxTTL: time.Minute}, source)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				if err := pool.Shutdown(ctx); err != nil {
					t.Error(err)
				}
			})
			deadline := time.Now().Add(30 * time.Second)
			lease, err := pool.Acquire(context.Background(), Request{RequestID: "work", AccountID: "primary", Purpose: "completion", Deadline: deadline})
			if err != nil || !lease.ExpiresAt.Equal(deadline) {
				t.Fatalf("native grant could not enter bounded lease lifecycle: %v", err)
			}
			if err := pool.Use(context.Background(), lease, func(_ context.Context, selected Credential) error {
				if !bytes.Equal(selected.Bytes(), credential.Bytes()) {
					t.Error("lease delivered a different selected native grant")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			diagnostics := fmt.Sprintf("%v %#v %v %#v %v %#v", source, source, snapshot, snapshot, credential, credential)
			for _, marker := range []string{root, tt.access, "synthetic-private", "private@example.test", "private-profile"} {
				if strings.Contains(diagnostics, marker) {
					t.Fatal("native grant diagnostics exposed private source material")
				}
			}
			after, readErr := os.ReadFile(path)
			afterInfo, statErr := os.Stat(path)
			if readErr != nil || statErr != nil || !bytes.Equal(after, tt.data) ||
				!os.SameFile(before, afterInfo) || !before.ModTime().Equal(afterInfo.ModTime()) {
				t.Fatal("leasing mutated the selected native grant")
			}
		})
	}
}

func TestVaultNativeGrantRefusesAmbiguousOrMissingAuthority(t *testing.T) {
	for _, tt := range []struct{ name, tool, file, data string }{
		{"grok-multiple-grants", "grok", "auth.json", `{"issuer-a":{"key":"synthetic-a"},"issuer-b":{"key":"synthetic-b"}}`},
		{"grok-conflicting-alias", "grok", "auth.json", `{"key":"synthetic-a","access_token":"synthetic-b"}`},
		{"grok-duplicate-key", "grok", "auth.json", `{"access_token":"synthetic-a","access_token":"synthetic-b"}`},
		{"grok-case-shadow", "grok", "auth.json", `{"access_token":"synthetic-a","ACCESS_TOKEN":"synthetic-b"}`},
		{"grok-keyed-shadow", "grok", "auth.json", `{"issuer":{"key":"synthetic-a","KEY":"synthetic-b"}}`},
		{"grok-deployment-key", "grok", "auth.json", `{"access_token":"synthetic-a","deployment_key":"synthetic-other"}`},
		{"grok-api-key", "grok", "auth.json", `{"api_key":"synthetic-a"}`},
		{"grok-renewal-only", "grok", "auth.json", `{"refresh_token":"synthetic-a"}`},
		{"grok-invalid-expiry", "grok", "auth.json", `{"key":"synthetic-a","expires_at":"tomorrow"}`},
		{"grok-null-expiry", "grok", "auth.json", `{"key":"synthetic-a","expires_at":null}`},
		{"grok-expiry-shadow", "grok", "auth.json", `{"key":"synthetic-a","expires_at":4102444800,"EXPIRES_AT":1}`},
		{"grok-wrong-filename", "grok", "Auth.json", `{"key":"synthetic-a"}`},
		{"agy-mixed-grants", "agy", "antigravity-oauth-token", `{"access_token":"synthetic-a","token":{"access_token":"synthetic-b"}}`},
		{"agy-conflicting-alias", "agy", "antigravity-oauth-token", `{"token":{"access_token":"synthetic-a","accessToken":"synthetic-b"}}`},
		{"agy-renewal-only", "agy", "antigravity-oauth-token", `{"refresh_token":"synthetic-a"}`},
		{"agy-shared-gemini-only", "agy", "oauth_creds.json", `{"access_token":"synthetic-other-gemini"}`},
		{"agy-api-key", "agy", "antigravity-oauth-token", `{"access_token":"synthetic-a","apiKey":"synthetic-other"}`},
		{"agy-duplicate-grant", "agy", "antigravity-oauth-token", `{"token":{"access_token":"synthetic-a"},"token":{"access_token":"synthetic-b"}}`},
		{"agy-case-shadow", "agy", "antigravity-oauth-token", `{"token":{"access_token":"synthetic-a","ACCESS_TOKEN":"synthetic-b"}}`},
		{"agy-root-shadow", "agy", "antigravity-oauth-token", `{"token":{"access_token":"synthetic-a"},"TOKEN":{"access_token":"synthetic-b"}}`},
		{"agy-null-expiry", "agy", "antigravity-oauth-token", `{"access_token":"synthetic-a","expiry":null}`},
		{"agy-invalid-expiry", "agy", "antigravity-oauth-token", `{"token":{"access_token":"synthetic-a","expiry":"tomorrow"}}`},
		{"agy-invalid-opaque", "agy", "antigravity-oauth-token", "synthetic-a synthetic-b"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			writeLeaseVaultFile(t, filepath.Join(root, tt.tool, "private-profile", tt.file), []byte(tt.data))
			source := leaseVaultSource(t, root, tt.tool, "private-profile", "")
			if _, err := source.Capture(context.Background(), "primary"); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("invalid native source was admitted: %v", err)
			} else if strings.Contains(err.Error(), "synthetic-") || strings.Contains(err.Error(), root) || strings.Contains(err.Error(), "private-profile") {
				t.Fatal("native source error exposed credential or location")
			}
		})
	}
}

func TestVaultNativeGrantDeadlinesBoundAccessWithoutRenewal(t *testing.T) {
	future := time.Now().Add(time.Hour).Truncate(time.Second)
	past := time.Now().Add(-time.Hour).Truncate(time.Second)
	for _, tt := range []struct {
		name, tool, file string
		data             []byte
		expiry           time.Time
		expired          bool
	}{
		{"grok-expired-with-renewal", "grok", "auth.json", leaseVaultJSON(t, map[string]any{"key": "synthetic-access", "refresh_token": "synthetic-renewal", "expires_at": past.Unix()}), past, true},
		{"grok-earlier-alias", "grok", "auth.json", leaseVaultJSON(t, map[string]any{"key": "synthetic-access", "expires_at": future.Unix(), "expiresAt": past.UnixMilli()}), past, true},
		{"grok-earlier-jwt", "grok", "auth.json", leaseVaultJSON(t, map[string]any{"key": leaseVaultJWT(t, past), "expires_at": future.Unix()}), past, true},
		{"grok-relative-unknown", "grok", "auth.json", leaseVaultJSON(t, map[string]any{"key": "synthetic-access", "expires_in": 3600}), time.Time{}, false},
		{"grok-relative-issued", "grok", "auth.json", leaseVaultJSON(t, map[string]any{"key": "synthetic-access", "issued_at": future.Add(-time.Hour).Unix(), "expires_in": 3600}), future, false},
		{"agy-expired-with-renewal", "agy", "antigravity-oauth-token", leaseVaultJSON(t, map[string]any{"token": map[string]any{"access_token": "synthetic-access", "refresh_token": "synthetic-renewal", "expiry": past.Format(time.RFC3339)}}), past, true},
		{"agy-earlier-alias", "agy", "antigravity-oauth-token", leaseVaultJSON(t, map[string]any{"access_token": "synthetic-access", "expires_at": future.Unix(), "expiry": past.Format(time.RFC3339)}), past, true},
		{"agy-earlier-jwt", "agy", "antigravity-oauth-token", leaseVaultJSON(t, map[string]any{"token": map[string]any{"access_token": leaseVaultJWT(t, past), "expiry": future.Format(time.RFC3339)}}), past, true},
		{"agy-opaque-jwt", "agy", "antigravity-oauth-token", []byte(leaseVaultJWT(t, past)), past, true},
		{"agy-relative-unknown", "agy", "antigravity-oauth-token", leaseVaultJSON(t, map[string]any{"token": map[string]any{"access_token": "synthetic-access", "expires_in": 3600}}), time.Time{}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			writeLeaseVaultFile(t, filepath.Join(root, tt.tool, "saved", tt.file), tt.data)
			source := leaseVaultSource(t, root, tt.tool, "saved", "")
			snapshot, err := source.Capture(context.Background(), "primary")
			if tt.expired {
				if !errors.Is(err, ErrExpired) {
					t.Fatalf("known expired native access was not refused: %v", err)
				}
				return
			}
			if err != nil || !snapshot.ExpiresAt().Equal(tt.expiry) {
				t.Fatalf("native access lifetime was not tied to its issuance: %v", err)
			}
		})
	}
}

func TestVaultNativeGrantRechecksRejectionAndSourceGeneration(t *testing.T) {
	for _, tool := range []string{"grok", "agy"} {
		t.Run(tool, func(t *testing.T) {
			file := "auth.json"
			if tool == "agy" {
				file = "antigravity-oauth-token"
			}
			grant := func(access, renewal string) []byte {
				return leaseVaultJSON(t, map[string]any{"access_token": access, "refresh_token": renewal, "expires_at": time.Now().Add(time.Hour).Unix()})
			}
			root, native := t.TempDir(), t.TempDir()
			t.Setenv("HOME", native)
			t.Setenv("GROK_HOME", filepath.Join(native, ".grok"))
			t.Setenv("GEMINI_HOME", filepath.Join(native, ".gemini"))
			t.Setenv("GROK_DEPLOYMENT_KEY", "synthetic-ambient-key")
			t.Setenv("GEMINI_API_KEY", "synthetic-ambient-key")
			nativePath := filepath.Join(native, ".grok", file)
			if tool == "agy" {
				nativePath = filepath.Join(native, ".gemini", "antigravity-cli", file)
			}
			nativeData := grant("synthetic-native-access", "synthetic-native-renewal")
			writeLeaseVaultFile(t, nativePath, nativeData)
			nativeInfo, err := os.Stat(nativePath)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(root, tool, "saved", file)
			original := grant("synthetic-selected-access", "synthetic-selected-renewal")
			writeLeaseVaultFile(t, path, original)
			healthPath := filepath.Join(t.TempDir(), "health.json")
			source := leaseVaultSource(t, root, tool, "saved", healthPath)
			snapshot, err := source.Capture(context.Background(), "primary")
			if err != nil {
				t.Fatal(err)
			}
			reference, err := health.ParseCredentialExpiry(tool, file, original)
			if err != nil || reference == nil || reference.Fingerprint == "" || reference.Fingerprint != snapshot.(*vaultSnapshot).fingerprint {
				t.Fatalf("native lease rejection identity disagrees with shared health: %v", err)
			}
			store := health.NewStorage(healthPath)
			if err := store.RecordProviderVerification(tool, "saved", health.ProviderVerification{Fingerprint: reference.Fingerprint, Reason: "access_token_rejected", At: time.Now()}); err != nil {
				t.Fatal(err)
			}
			if err := snapshot.Check(context.Background()); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("new provider rejection was not honored: %v", err)
			}
			if _, err := source.Capture(context.Background(), "primary"); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("rejected grant was reacquired: %v", err)
			}
			replacement := grant("synthetic-replacement-access", "synthetic-replacement-renewal")
			writeLeaseVaultFile(t, path, replacement)
			successor, err := source.Capture(context.Background(), "primary")
			if err != nil {
				t.Fatalf("old rejection poisoned a replacement grant: %v", err)
			}
			if err := snapshot.Check(context.Background()); !errors.Is(err, ErrStale) {
				t.Fatalf("old source generation survived replacement: %v", err)
			}
			pool, err := New(Config{Scope: "tenant", Pool: tool, Accounts: []string{"primary"}, Purposes: []string{"completion"}, MaxTTL: time.Minute}, source)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				if err := pool.Shutdown(ctx); err != nil {
					t.Error(err)
				}
			})
			lease, err := pool.Acquire(context.Background(), Request{RequestID: "work", Purpose: "completion", AccountID: "primary", Deadline: time.Now().Add(30 * time.Second)})
			if err != nil {
				t.Fatal(err)
			}
			err = pool.Use(context.Background(), lease, func(_ context.Context, _ Credential) error {
				writeLeaseVaultFile(t, path, grant("synthetic-independent-access", "synthetic-independent-renewal"))
				return nil
			})
			if !errors.Is(err, ErrStale) {
				t.Fatalf("work acknowledged a replaced native grant: %v", err)
			}
			if err := successor.Check(context.Background()); !errors.Is(err, ErrStale) {
				t.Fatalf("changed successor remained available: %v", err)
			}
			after, readErr := os.ReadFile(nativePath)
			afterInfo, statErr := os.Stat(nativePath)
			if readErr != nil || statErr != nil || !bytes.Equal(after, nativeData) || !os.SameFile(nativeInfo, afterInfo) || !nativeInfo.ModTime().Equal(afterInfo.ModTime()) {
				t.Fatal("saved-source operations changed native account state")
			}
		})
	}
}

func TestVaultSnapshotRejectsIdenticalByteReplacement(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "codex", "saved", "auth.json")
	original := leaseVaultCodex(t, "synthetic-access", "synthetic-renewal", time.Now().Add(time.Hour))
	writeLeaseVaultFile(t, path, original)
	source := leaseVaultSource(t, root, "codex", "saved", "")
	snapshot, err := source.Capture(context.Background(), "primary")
	if err != nil {
		t.Fatal(err)
	}
	replacement := filepath.Join(root, "replacement-auth.json")
	writeLeaseVaultFile(t, replacement, original)
	if err := os.Rename(path, filepath.Join(root, "preserved-original-auth.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, path); err != nil {
		t.Fatal(err)
	}
	if err := snapshot.Check(context.Background()); !errors.Is(err, ErrStale) {
		t.Fatalf("identical-byte source replacement retained old lease: %v", err)
	}
	if _, err := source.Capture(context.Background(), "primary"); err != nil {
		t.Fatalf("new generation could not be acquired: %v", err)
	}
}

func TestVaultSnapshotRechecksConsumedAndRejectedGrants(t *testing.T) {
	t.Run("consumed", func(t *testing.T) {
		root := t.TempDir()
		path := filepath.Join(root, "codex", "saved", "auth.json")
		original := leaseVaultCodex(t, "synthetic-access", "synthetic-renewal", time.Now().Add(time.Hour))
		writeLeaseVaultFile(t, path, original)
		source := leaseVaultSource(t, root, "codex", "saved", "")
		snapshot, err := source.Capture(context.Background(), "primary")
		if err != nil {
			t.Fatal(err)
		}
		receipt, err := authfile.NewVault(root).RenewalReceiptPath("codex", authfile.CodexOAuthClientID, "synthetic-renewal")
		if err != nil {
			t.Fatal(err)
		}
		writeLeaseVaultFile(t, receipt, []byte(authfile.ConsumedRenewalReceipt))
		if err := snapshot.Check(context.Background()); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("consumed predecessor remained usable: %v", err)
		}
		if _, err := source.Capture(context.Background(), "primary"); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("consumed predecessor could be reacquired: %v", err)
		}
		after, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(after, original) {
			t.Fatal("consumption admission changed saved credentials")
		}
	})
	t.Run("provider-rejection", func(t *testing.T) {
		root := t.TempDir()
		path := filepath.Join(root, "codex", "saved", "auth.json")
		original := leaseVaultCodex(t, "synthetic-access", "synthetic-renewal", time.Now().Add(time.Hour))
		writeLeaseVaultFile(t, path, original)
		healthPath := filepath.Join(t.TempDir(), "health.json")
		source := leaseVaultSource(t, root, "codex", "saved", healthPath)
		snapshot, err := source.Capture(context.Background(), "primary")
		if err != nil {
			t.Fatal(err)
		}
		store := health.NewStorage(healthPath)
		if err := store.RecordProviderVerification("codex", "saved", health.ProviderVerification{
			Fingerprint: health.CodexCredentialFingerprint(original), Reason: "access_token_rejected", At: time.Now(),
		}); err != nil {
			t.Fatal(err)
		}
		if err := snapshot.Check(context.Background()); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("new rejection not honored: %v", err)
		}
		writeLeaseVaultFile(t, path, leaseVaultCodex(t, "synthetic-replacement-access", "synthetic-replacement-renewal", time.Now().Add(time.Hour)))
		if _, err := source.Capture(context.Background(), "primary"); err != nil {
			t.Fatalf("old rejection poisoned a new grant: %v", err)
		}
	})
}

func TestVaultSourcePreservesClaudeOwnershipProof(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "claude", "saved")
	original := leaseVaultJSON(t, map[string]any{"claudeAiOauth": map[string]any{
		"accessToken": "synthetic-original-access", "refreshToken": "synthetic-renewal", "expiresAt": time.Now().Add(time.Hour).UnixMilli(),
	}})
	writeLeaseVaultFile(t, filepath.Join(path, ".credentials.json"), original)
	fingerprint, err := identity.ClaudeCredentialFingerprint(original)
	if err != nil {
		t.Fatal(err)
	}
	proof := identity.ClaudeIdentityBinding{
		Identity:              identity.Identity{Provider: "claude", AccountID: "synthetic-account", OrganizationID: "synthetic-org", Verified: true},
		CredentialFingerprint: fingerprint, VerifiedAt: time.Now().UTC(),
	}
	writeLeaseVaultFile(t, filepath.Join(path, "meta.json"), leaseVaultJSON(t, map[string]any{"claude_identity": proof}))
	source := leaseVaultSource(t, root, "claude", "saved", "")
	if _, err := source.Capture(context.Background(), "primary"); err != nil {
		t.Fatal(err)
	}
	substituted := bytes.Replace(original, []byte("synthetic-original-access"), []byte("synthetic-replacement-access"), 1)
	writeLeaseVaultFile(t, filepath.Join(path, ".credentials.json"), substituted)
	if _, err := source.Capture(context.Background(), "primary"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("substituted grant inherited another account/org proof: %v", err)
	}
	after, err := os.ReadFile(filepath.Join(path, ".credentials.json"))
	if err != nil || !bytes.Equal(after, substituted) {
		t.Fatal("failed ownership admission rewrote independent source change")
	}
}

func TestVaultSourceRefusesUnsupportedSourcesAndPrivateErrors(t *testing.T) {
	for _, tt := range []struct {
		name, tool string
		files      map[string][]byte
	}{
		{"claude-helper", "claude", map[string][]byte{"settings.json": leaseVaultJSON(t, map[string]any{"apiKeyHelper": "synthetic-private-helper"})}},
		{"claude-legacy-oauth", "claude", map[string][]byte{"auth.json": leaseVaultJSON(t, map[string]any{"access_token": "synthetic-private-access", "refresh_token": "synthetic-private-renewal"})}},
		{"gemini-refresh-only", "gemini", map[string][]byte{"oauth_creds.json": leaseVaultJSON(t, map[string]any{
			"client_id": "synthetic-client", "client_secret": "synthetic-private-client-secret", "refresh_token": "synthetic-private-renewal", "type": "authorized_user",
		})}},
		{"gemini-external-adc", "gemini", map[string][]byte{"settings.json": leaseVaultJSON(t, map[string]any{"selectedAuthType": "vertex-ai"})}},
		{"cursor-native-metadata", "cursor", map[string][]byte{"cli-config.json": leaseVaultJSON(t, map[string]any{"authInfo": map[string]any{"email": "private@example.test"}})}},
		{"codex-non-file-store", "codex", map[string][]byte{
			"auth.json":   leaseVaultCodex(t, "synthetic-access", "synthetic-renewal", time.Now().Add(time.Hour)),
			"config.toml": []byte("cli_auth_credentials_store = \"keyring\"\n"),
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			for file, data := range tt.files {
				writeLeaseVaultFile(t, filepath.Join(root, tt.tool, "private-profile-marker", file), data)
			}
			source := leaseVaultSource(t, root, tt.tool, "private-profile-marker", "")
			_, err := source.Capture(context.Background(), "primary")
			if !errors.Is(err, ErrUnavailable) {
				t.Fatalf("unsupported source admitted: %v", err)
			}
			for _, marker := range []string{root, "private-profile-marker", "synthetic-private", "private@example.test"} {
				if strings.Contains(err.Error(), marker) {
					t.Fatal("source error exposed private data")
				}
			}
		})
	}
	root := t.TempDir()
	for _, accounts := range []map[string]VaultAccount{
		nil,
		{"primary": {Provider: "opencode", Profile: "saved"}},
		{"primary": {Provider: "codex", Profile: "../outside"}},
		{"primary": {Provider: "codex", Profile: "_original"}},
		{"outside/primary": {Provider: "codex", Profile: "saved"}},
		{strings.Repeat("x", 129): {Provider: "codex", Profile: "saved"}},
	} {
		if _, err := NewVaultSource(root, accounts, ""); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("invalid authority map accepted: %v", err)
		}
	}
	valid := map[string]VaultAccount{"primary": {Provider: "codex", Profile: "saved"}}
	if _, err := NewVaultSource(".", valid, ""); !errors.Is(err, ErrInvalidRequest) {
		t.Fatal("relative vault root accepted")
	}
	if _, err := NewVaultSource(root, valid, "health.json"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatal("relative health path accepted")
	}
	source := leaseVaultSource(t, root, "codex", "private-missing-source", "")
	if _, err := source.Capture(context.Background(), "primary"); !errors.Is(err, ErrUnavailable) ||
		strings.Contains(err.Error(), root) || strings.Contains(err.Error(), "private-missing-source") {
		t.Fatal("missing source was not a redacted unavailable result")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := source.Capture(ctx, "primary"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled request was not stopped: %v", err)
	}
}

func TestVaultSourceRefusesCredentialAliasesAcrossRoots(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink"} {
		t.Run(kind, func(t *testing.T) {
			outside := filepath.Join(t.TempDir(), "other-tenant.json")
			writeLeaseVaultFile(t, outside, leaseVaultCodex(t, "synthetic-other-tenant", "synthetic-renewal", time.Now().Add(time.Hour)))
			root := t.TempDir()
			path := filepath.Join(root, "codex", "saved", "auth.json")
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			var err error
			if kind == "symlink" {
				err = os.Symlink(outside, path)
			} else {
				err = os.Link(outside, path)
			}
			if err != nil {
				t.Skipf("fixture link unavailable: %v", err)
			}
			source := leaseVaultSource(t, root, "codex", "saved", "")
			if _, err := source.Capture(context.Background(), "primary"); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("cross-root credential alias admitted: %v", err)
			}
		})
	}
}

func TestCapturedVaultSelectionDoesNotBorrowMutableOrIgnoredFiles(t *testing.T) {
	for _, legacyOnly := range []bool{false, true} {
		t.Run(fmt.Sprintf("legacy-only-%t", legacyOnly), func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "gemini", "saved")
			settings := leaseVaultJSON(t, map[string]any{
				"selectedAuthType": "oauth-personal", "access_token": "synthetic-ignored-settings", "refresh_token": "synthetic-settings-renewal",
			})
			writeLeaseVaultFile(t, filepath.Join(dir, "settings.json"), settings)
			current := leaseVaultJSON(t, map[string]any{"access_token": "synthetic-current", "refresh_token": "synthetic-current-renewal"})
			legacy := leaseVaultJSON(t, map[string]any{"access_token": "synthetic-legacy", "refresh_token": "synthetic-legacy-renewal"})
			writeLeaseVaultFile(t, filepath.Join(dir, "oauth_credentials.json"), legacy)
			want, chosenPath := current, filepath.Join(dir, "oauth_creds.json")
			if legacyOnly {
				want, chosenPath = legacy, filepath.Join(dir, "oauth_credentials.json")
			} else {
				writeLeaseVaultFile(t, chosenPath, current)
			}
			tree, err := vaulttransfer.Capture(dir)
			if err != nil {
				t.Fatal(err)
			}
			files, err := readCapturedVaultFiles(tree, "gemini")
			if err != nil {
				t.Fatal(err)
			}
			name, method, selected, err := authfile.ReadCapturedCredential("gemini", files)
			if err != nil || name != "oauth_creds.json" || method != "oauth" || !bytes.Equal(selected, want) {
				t.Fatalf("captured native source precedence changed: %v", err)
			}
			selected[0] = ' '
			if !bytes.Equal(files["oauth_creds.json"], want) {
				t.Fatal("selected payload aliases the caller's captured files")
			}
			source := leaseVaultSource(t, root, "gemini", "saved", "")
			if _, err := source.Capture(context.Background(), "primary"); err != nil {
				t.Fatalf("captured Gemini source could not be leased: %v", err)
			}
			writeLeaseVaultFile(t, chosenPath, leaseVaultJSON(t, map[string]any{
				"access_token": "synthetic-replacement", "refresh_token": "synthetic-replacement-renewal",
			}))
			_, _, selected, err = authfile.ReadCapturedCredential("gemini", files)
			if err != nil || !bytes.Equal(selected, want) {
				t.Fatal("captured selector reread a mutable path")
			}
			if _, err := readCapturedVaultFiles(tree, "gemini"); !errors.Is(err, ErrStale) {
				t.Fatalf("old snapshot admitted replaced bytes: %v", err)
			}
		})
	}
}

func TestVaultHealthEvidenceFailsClosedWithoutLoggingOrCrossScopeHydration(t *testing.T) {
	var logs bytes.Buffer
	oldLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(oldLogger) })
	root := t.TempDir()
	writeLeaseVaultFile(t, filepath.Join(root, "codex", "saved", "auth.json"),
		leaseVaultCodex(t, "synthetic-access", "synthetic-renewal", time.Now().Add(time.Hour)))
	healthPath := filepath.Join(t.TempDir(), "private-health-marker.json")
	source := leaseVaultSource(t, root, "codex", "saved", healthPath)
	snapshot, err := source.Capture(context.Background(), "primary")
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, data string
	}{
		{"malformed", "{\"profiles\":"},
		{"trailing", "{\"profiles\":{}} {}"},
		{"null-root", "null"},
		{"array-root", "[]"},
		{"missing-profiles", "{}"},
		{"null-profiles", "{\"profiles\":null}"},
		{"wrong-profiles-type", "{\"profiles\":42}"},
		{"null-selected-row", "{\"profiles\":{\"codex/saved\":null}}"},
		{"wrong-selected-value", "{\"profiles\":{\"codex/saved\":{\"provider_rejected_at\":42}}}"},
		{"null-decision", "{\"profiles\":{\"codex/saved\":{\"provider_rejected_at\":null}}}"},
		{"duplicate-root", "{\"profiles\":{\"codex/saved\":{}},\"profiles\":{}}"},
		{"shadowed-root", "{\"profiles\":{\"codex/saved\":{}},\"Profiles\":{}}"},
		{"duplicate-profile", "{\"profiles\":{\"codex/saved\":{},\"codex/saved\":{}}}"},
		{"duplicate-decision", "{\"profiles\":{\"codex/saved\":{\"provider_rejection\":\"rejected\",\"provider_rejection\":\"\"}}}"},
		{"shadowed-decision", "{\"profiles\":{\"codex/saved\":{\"provider_rejected_at\":\"2026-01-01T00:00:00Z\",\"PROVIDER_REJECTED_AT\":\"0001-01-01T00:00:00Z\"}}}"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			writeLeaseVaultFile(t, healthPath, []byte(tt.data))
			for _, err := range []error{
				snapshot.Check(context.Background()),
				func() error { _, err := source.Capture(context.Background(), "primary"); return err }(),
			} {
				if !errors.Is(err, ErrUnavailable) || strings.Contains(err.Error(), "private-health-marker") ||
					strings.Contains(err.Error(), root) {
					t.Fatalf("invalid evidence was not redacted and unavailable: %v", err)
				}
			}
			if logs.Len() != 0 {
				t.Fatal("source logged private health evidence")
			}
		})
	}
	writeLeaseVaultFile(t, healthPath, bytes.Repeat([]byte(" "), (8<<20)+1))
	if err := snapshot.Check(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("oversized health evidence admitted: %v", err)
	}
	// A different account's typed record is outside this source's authority.
	// The outer JSON remains valid, so only our authorized row is hydrated.
	writeLeaseVaultFile(t, healthPath, []byte("{\"version\":1,\"profiles\":{\"codex/saved\":{},\"codex/other-private-account\":{\"provider_rejected_at\":\"malformed-private-value\"}}}"))
	if err := snapshot.Check(context.Background()); err != nil {
		t.Fatalf("unrelated account's typed health affected this scope: %v", err)
	}
	if _, err := source.Capture(context.Background(), "primary"); err != nil {
		t.Fatalf("unrelated malformed row blocked an authorized source: %v", err)
	}
	if logs.Len() != 0 {
		t.Fatal("source logged other accounts' metadata")
	}
}

func TestVaultSourceRejectsCredentialCaseShadowsAndDuplicateGrants(t *testing.T) {
	for _, tt := range []struct {
		name, tool, file, data string
	}{
		{"cursor-key-shadow", "cursor", "auth.json", "{\"apiKey\":\"synthetic-selected\",\"APIKEY\":\"synthetic-shadow\"}"},
		{"cursor-access-shadow", "cursor", "auth.json", "{\"accessToken\":\"synthetic-selected\",\"AccessToken\":\"synthetic-shadow\"}"},
		{"gemini-access-shadow", "gemini", "oauth_creds.json", "{\"access_token\":\"synthetic-selected\",\"ACCESS_TOKEN\":\"synthetic-shadow\",\"refresh_token\":\"synthetic-renewal\"}"},
		{"gemini-renewal-shadow", "gemini", "oauth_creds.json", "{\"access_token\":\"synthetic-selected\",\"refresh_token\":\"synthetic-renewal\",\"REFRESH_TOKEN\":\"synthetic-shadow\"}"},
		{"claude-root-shadow", "claude", ".credentials.json", "{\"claudeAiOauth\":{\"accessToken\":\"synthetic-selected\",\"refreshToken\":\"synthetic-renewal\"},\"CLAUDEAIOAUTH\":{\"accessToken\":\"synthetic-shadow\",\"refreshToken\":\"synthetic-shadow-renewal\"}}"},
		{"claude-access-shadow", "claude", ".credentials.json", "{\"claudeAiOauth\":{\"accessToken\":\"synthetic-selected\",\"AccessToken\":\"synthetic-shadow\",\"refreshToken\":\"synthetic-renewal\"}}"},
		{"claude-expiry-shadow", "claude", ".credentials.json", "{\"claudeAiOauth\":{\"accessToken\":\"synthetic-selected\",\"refreshToken\":\"synthetic-renewal\",\"expiresAt\":1,\"EXPIRESAT\":4102444800000}}"},
		{"claude-duplicate-grant", "claude", ".credentials.json", "{\"claudeAiOauth\":{\"accessToken\":\"synthetic-old\",\"refreshToken\":\"synthetic-old-renewal\"},\"claudeAiOauth\":{\"accessToken\":\"synthetic-selected\",\"refreshToken\":\"synthetic-renewal\"}}"},
		{"codex-renewal-shadow", "codex", "auth.json", "{\"auth_mode\":\"chatgpt\",\"tokens\":{\"access_token\":\"synthetic-selected\",\"refresh_token\":\"synthetic-renewal\",\"REFRESH_TOKEN\":\"synthetic-shadow\"}}"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			writeLeaseVaultFile(t, filepath.Join(root, tt.tool, "saved", tt.file), []byte(tt.data))
			source := leaseVaultSource(t, root, tt.tool, "saved", "")
			if _, err := source.Capture(context.Background(), "primary"); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("ambiguous expiry or rejection identity admitted: %v", err)
			}
		})
	}
}

func TestVaultClaudeOAuthCannotBorrowIgnoredPrimary(t *testing.T) {
	for _, tt := range []struct {
		name, file, data string
	}{
		{"settings-helper", "settings.json", `{"apiKeyHelper":"synthetic-private-helper"}`},
		{"auth-helper", "auth.json", `{"apiKeyHelper":"synthetic-private-helper"}`},
		{"state-helper", ".claude.json", `{"apiKeyHelper":"synthetic-private-helper"}`},
		{"settings-key", "settings.json", `{"env":{"ANTHROPIC_API_KEY":"synthetic-other-key"}}`},
		{"auth-key", "auth.json", `{"apiKey":"synthetic-other-key"}`},
		{"state-key", ".claude.json", `{"primaryApiKey":"synthetic-other-key"}`},
		{"endpoint-override", "settings.json", `{"env":{"ANTHROPIC_BASE_URL":"https://private.example.test"}}`},
		{"state-endpoint-override", ".claude.json", `{"env":{"ANTHROPIC_BASE_URL":"https://private.example.test"}}`},
		{"auth-endpoint-override", "auth.json", `{"access_token":"legacy-ignored-access","env":{"ANTHROPIC_BASE_URL":"https://private.example.test"}}`},
		{"cloud-override", "settings.json", `{"env":{"CLAUDE_CODE_USE_BEDROCK":"1"}}`},
		{"state-cloud-override", ".claude.json", `{"env":{"CLAUDE_CODE_USE_VERTEX":"true"}}`},
		{"secure-storage-override", "settings.json", `{"env":{"CLAUDE_SECURESTORAGE_CONFIG_DIR":""}}`},
		{"session-override", ".claude.json", `{"sessionKey":"synthetic-other-session"}`},
		{"forced-login-override", "settings.json", `{"forceLoginMethod":"console"}`},
		{"helper-case-shadow", "settings.json", `{"apiKeyHelper":"","APIKEYHELPER":"synthetic-private-helper"}`},
		{"duplicate-env-selector", "settings.json", `{"env":{"ANTHROPIC_API_KEY":"synthetic-other-key"},"env":{}}`},
		{"duplicate-cloud-selector", "settings.json", `{"env":{"CLAUDE_CODE_USE_VERTEX":"1","CLAUDE_CODE_USE_VERTEX":"0"}}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "claude", "saved")
			primary := leaseVaultJSON(t, map[string]any{"claudeAiOauth": map[string]any{
				"accessToken": "synthetic-private-ignored-access", "refreshToken": "synthetic-private-ignored-renewal", "expiresAt": time.Now().Add(time.Hour).UnixMilli(),
			}})
			writeLeaseVaultFile(t, filepath.Join(dir, ".credentials.json"), primary)
			writeLeaseVaultFile(t, filepath.Join(dir, tt.file), []byte(tt.data))
			source := leaseVaultSource(t, root, "claude", "saved", "")
			if snapshot, err := source.Capture(context.Background(), "primary"); !errors.Is(err, ErrUnavailable) || snapshot != nil {
				t.Fatalf("ignored OAuth source was admitted: %v", err)
			}
			after, err := os.ReadFile(filepath.Join(dir, ".credentials.json"))
			if err != nil || !bytes.Equal(primary, after) {
				t.Fatal("failed selection rewrote the saved OAuth grant")
			}
		})
	}
}

func TestVaultClaudeDirectKeysDeliverOnlySelectedKey(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "synthetic-ambient-key")
	for _, tt := range []struct {
		name  string
		files map[string]string
	}{
		{"auth-key", map[string]string{"auth.json": `{"apiKey":"synthetic-selected-key","privateMetadata":"synthetic-ignored-secret","expiresAt":1}`}},
		{"auth-key-alias", map[string]string{"auth.json": `{"api_key":"synthetic-selected-key"}`}},
		{"settings-key", map[string]string{"settings.json": `{"apiKey":"synthetic-selected-key","permissions":{"allow":[]}}`}},
		{"settings-env-key", map[string]string{"settings.json": `{"env":{"ANTHROPIC_API_KEY":"synthetic-selected-key","UNRELATED_SECRET":"synthetic-ignored-secret"}}`}},
		{"legacy-state-key", map[string]string{".claude.json": `{"primaryApiKey":"synthetic-selected-key","email":"private@example.test"}`}},
		{"consistent-key-sources", map[string]string{
			"auth.json":     `{"apiKey":"synthetic-selected-key"}`,
			"settings.json": `{"env":{"ANTHROPIC_API_KEY":"synthetic-selected-key"},"forceLoginMethod":"console"}`,
			".claude.json":  `{"primaryApiKey":"synthetic-selected-key"}`,
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "claude", "saved")
			for name, data := range tt.files {
				writeLeaseVaultFile(t, filepath.Join(dir, name), []byte(data))
			}
			source := leaseVaultSource(t, root, "claude", "saved", "")
			pool := newLeaseTestPool(t, leaseTestConfig("tenant", "primary"), source)
			lease := acquireLease(t, pool, leaseTestRequest("key-use", "primary"))
			if err := pool.Use(context.Background(), lease, func(_ context.Context, credential Credential) error {
				if credential.Provider() != "claude" || credential.Method() != "api-key" {
					t.Fatal("stored key did not select Claude API-key mode")
				}
				var material map[string]string
				if json.Unmarshal(credential.Bytes(), &material) != nil || !reflect.DeepEqual(material, map[string]string{"api_key": "synthetic-selected-key"}) {
					t.Fatal("delivered key included another secret or ignored metadata")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			snapshot, err := source.Capture(context.Background(), "primary")
			if err != nil || !snapshot.ExpiresAt().IsZero() {
				t.Fatalf("direct key inherited an unrelated expiry: %v", err)
			}
			for name, before := range tt.files {
				after, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil || string(after) != before {
					t.Fatal("key delivery changed saved authentication")
				}
			}
		})
	}
}

func TestVaultClaudeDirectKeysRefuseAmbiguousSelection(t *testing.T) {
	for _, tt := range []struct {
		name  string
		files map[string]string
	}{
		{"key-helper", map[string]string{"settings.json": `{"apiKey":"synthetic-key","apiKeyHelper":"synthetic-private-command"}`}},
		{"conflicting-keys", map[string]string{"auth.json": `{"apiKey":"synthetic-key"}`, ".claude.json": `{"primaryApiKey":"synthetic-other-key"}`}},
		{"oauth-sibling", map[string]string{"auth.json": `{"apiKey":"synthetic-key","access_token":"synthetic-other-access"}`}},
		{"session-sibling", map[string]string{".claude.json": `{"primaryApiKey":"synthetic-key","sessionKey":"synthetic-other-session"}`}},
		{"alternate-endpoint", map[string]string{"settings.json": `{"env":{"ANTHROPIC_API_KEY":"synthetic-key","ANTHROPIC_BASE_URL":"https://private.example.test"}}`}},
		{"alternate-workspace", map[string]string{"settings.json": `{"env":{"ANTHROPIC_API_KEY":"synthetic-key","ANTHROPIC_WORKSPACE_ID":"private-workspace"}}`}},
		{"key-case-shadow", map[string]string{"auth.json": `{"apiKey":"synthetic-key","APIKEY":"synthetic-other-key"}`}},
		{"key-duplicate", map[string]string{"auth.json": `{"apiKey":"synthetic-other-key","apiKey":"synthetic-key"}`}},
		{"env-key-duplicate", map[string]string{"settings.json": `{"env":{"ANTHROPIC_API_KEY":"synthetic-other-key","ANTHROPIC_API_KEY":"synthetic-key"}}`}},
		{"env-key-case-shadow", map[string]string{"settings.json": `{"env":{"ANTHROPIC_API_KEY":"synthetic-key","anthropic_api_key":"synthetic-other-key"}}`}},
		{"malformed-primary", map[string]string{".credentials.json": `{}`, "auth.json": `{"apiKey":"synthetic-key"}`}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			for name, data := range tt.files {
				writeLeaseVaultFile(t, filepath.Join(root, "claude", "saved", name), []byte(data))
			}
			source := leaseVaultSource(t, root, "claude", "saved", "")
			if _, err := source.Capture(context.Background(), "primary"); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("ambiguous key source was admitted: %v", err)
			}
		})
	}
}

func TestVaultClaudeAPIKeyRejectionFollowsExistingVerificationIdentity(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "claude", "saved", "auth.json")
	writeLeaseVaultFile(t, path, []byte(`{"apiKey":"synthetic-rejected-key"}`))
	healthPath := filepath.Join(t.TempDir(), "health.json")
	source := leaseVaultSource(t, root, "claude", "saved", healthPath)
	snapshot, err := source.Capture(context.Background(), "primary")
	if err != nil {
		t.Fatal(err)
	}
	// Pin the existing active verifier's persisted fingerprint protocol. A
	// refactor must not turn an already recorded rejection into a healthy key.
	digest := sha256.Sum256([]byte("caam:claude-api-key:v1:synthetic-rejected-key"))
	priorFingerprint := fmt.Sprintf("%x", digest)
	if health.ClaudeAPIKeyFingerprint("synthetic-rejected-key") != priorFingerprint {
		t.Fatal("stored-key verification fingerprint changed")
	}
	store := health.NewStorage(healthPath)
	if err := store.RecordProviderVerification("claude", "saved", health.ProviderVerification{
		Fingerprint: priorFingerprint, Reason: "api_key_rejected", At: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := snapshot.Check(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("provider rejection did not invalidate an outstanding key lease: %v", err)
	}
	// Metadata edits cannot recover a rejected key.
	writeLeaseVaultFile(t, path, []byte(`{"apiKey":"synthetic-rejected-key","description":"updated"}`))
	if _, err := source.Capture(context.Background(), "primary"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("metadata change cleared a rejected key: %v", err)
	}
	writeLeaseVaultFile(t, path, []byte(`{"apiKey":"synthetic-replacement-key"}`))
	replacement, err := source.Capture(context.Background(), "primary")
	if err != nil {
		t.Fatalf("old rejection poisoned a replacement key: %v", err)
	}
	var material map[string]string
	if json.Unmarshal(replacement.Credential().Bytes(), &material) != nil || material["api_key"] != "synthetic-replacement-key" {
		t.Fatal("replacement lease retained the rejected key")
	}
	if err := snapshot.Check(context.Background()); !errors.Is(err, ErrStale) {
		t.Fatalf("old key lease survived source replacement: %v", err)
	}
}

func TestVaultClaudeOAuthAllowsUnrelatedPolicyAndDisabledCloudModes(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "synthetic-ambient-key")
	root := t.TempDir()
	dir := filepath.Join(root, "claude", "saved")
	writeLeaseVaultFile(t, filepath.Join(dir, ".credentials.json"), leaseVaultJSON(t, map[string]any{"claudeAiOauth": map[string]any{
		"accessToken": "synthetic-selected-access", "refreshToken": "synthetic-private-renewal", "expiresAt": time.Now().Add(time.Hour).UnixMilli(),
	}}))
	writeLeaseVaultFile(t, filepath.Join(dir, "settings.json"), []byte(`{"permissions":{"allow":[]},"env":{"CLAUDE_CODE_USE_BEDROCK":"0","CLAUDE_CODE_USE_VERTEX":"false","UNRELATED_SECRET":"synthetic-private-policy"}}`))
	writeLeaseVaultFile(t, filepath.Join(dir, ".claude.json"), []byte(`{"forceLoginMethod":"claudeai","email":"private@example.test"}`))
	source := leaseVaultSource(t, root, "claude", "saved", "")
	snapshot, err := source.Capture(context.Background(), "primary")
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Credential().Method() != "oauth" || string(snapshot.Credential().Bytes()) != `{"access_token":"synthetic-selected-access"}` {
		t.Fatal("unrelated policy or ambient credentials changed the selected grant")
	}
	writeLeaseVaultFile(t, filepath.Join(dir, "settings.json"), []byte(`{"apiKeyHelper":"synthetic-new-helper"}`))
	if err := snapshot.Check(context.Background()); !errors.Is(err, ErrStale) {
		t.Fatalf("changing the selected auth mode retained the captured generation: %v", err)
	}
	if _, err := source.Capture(context.Background(), "primary"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("new helper selection borrowed the old OAuth grant: %v", err)
	}
}
