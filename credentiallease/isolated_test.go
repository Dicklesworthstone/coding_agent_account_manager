package credentiallease

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
)

func writeLeaseIsolatedProfile(t *testing.T, root, tool, name, mode string, files map[string][]byte) string {
	t.Helper()
	dir := filepath.Join(root, tool, name)
	writeLeaseVaultFile(t, filepath.Join(dir, "profile.json"), leaseVaultJSON(t, map[string]string{
		"name": name, "provider": tool, "auth_mode": mode, "base_path": dir,
	}))
	for name, data := range files {
		writeLeaseVaultFile(t, filepath.Join(dir, name), data)
	}
	return dir
}

func leaseIsolatedSource(t *testing.T, root, tool, name, renewalRoot string) Source {
	t.Helper()
	source, err := NewIsolatedSource(root, map[string]IsolatedAccount{"primary": {Provider: tool, Profile: name}}, renewalRoot)
	if err != nil {
		t.Fatal(err)
	}
	return source
}

type isolatedLeaseObservedFile struct {
	data []byte
	info os.FileInfo
}

func observeIsolatedLeaseTree(t *testing.T, root string) map[string]isolatedLeaseObservedFile {
	t.Helper()
	files := make(map[string]isolatedLeaseObservedFile)
	if err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files[path] = isolatedLeaseObservedFile{data, info}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return files
}

func assertIsolatedLeaseTreeUnchanged(t *testing.T, root string, before map[string]isolatedLeaseObservedFile) {
	t.Helper()
	after := observeIsolatedLeaseTree(t, root)
	if len(before) != len(after) {
		t.Fatal("read-only lease capture created or removed files")
	}
	for path, previous := range before {
		current, found := after[path]
		if !found || !bytes.Equal(previous.data, current.data) || !os.SameFile(previous.info, current.info) ||
			previous.info.Mode() != current.info.Mode() || !previous.info.ModTime().Equal(current.info.ModTime()) {
			t.Fatal("read-only lease capture changed an isolated or native file")
		}
	}
}

func TestIsolatedLeaseSourcesSelectRegisteredCredentialsWithoutCopies(t *testing.T) {
	future := time.Now().Add(time.Hour).Truncate(time.Second)
	cursorPath := filepath.Join("home", ".config", "cursor", "auth.json")
	if runtime.GOOS == "darwin" {
		cursorPath = filepath.Join("home", ".cursor", "auth.json")
	} else if runtime.GOOS == "windows" {
		cursorPath = filepath.Join("home", "AppData", "Roaming", "Cursor", "auth.json")
	}
	for _, tt := range []struct {
		name, tool, mode, method string
		files                    map[string][]byte
		want                     map[string]string
		expiry                   time.Time
	}{
		{"claude-oauth", "claude", "oauth", "oauth", map[string][]byte{
			"xdg_config/claude-code/.credentials.json": leaseVaultJSON(t, map[string]any{"claudeAiOauth": map[string]any{
				"accessToken": "synthetic-selected", "refreshToken": "synthetic-private-renewal", "expiresAt": future.UnixMilli(),
			}}),
		}, map[string]string{"access_token": "synthetic-selected"}, future},
		{"claude-key", "claude", "api-key", "api-key", map[string][]byte{
			"xdg_config/claude-code/settings.json": []byte(`{"apiKey":"synthetic-selected","model":"private-model"}`),
		}, map[string]string{"api_key": "synthetic-selected"}, time.Time{}},
		{"codex-oauth", "codex", "oauth", "oauth", map[string][]byte{
			"codex_home/auth.json":   leaseVaultCodex(t, "synthetic-selected", "synthetic-private-renewal", future),
			"codex_home/config.toml": []byte("cli_auth_credentials_store = \"file\"\n"),
		}, map[string]string{"access_token": "synthetic-selected", "account_id": "synthetic-workspace"}, future},
		{"codex-key", "codex", "api-key", "api-key", map[string][]byte{
			"codex_home/auth.json": []byte(`{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-selected","tokens":{"access_token":"synthetic-ignored","refresh_token":"synthetic-private-renewal"}}`),
		}, map[string]string{"api_key": "synthetic-selected"}, time.Time{}},
		{"gemini-oauth", "gemini", "oauth", "oauth", map[string][]byte{
			"home/.gemini/oauth_creds.json": leaseVaultJSON(t, map[string]any{"access_token": "synthetic-selected", "refresh_token": "synthetic-private-renewal", "expiry_date": future.UnixMilli()}),
			"home/.gemini/settings.json":    []byte(`{"model":"private-model"}`),
		}, map[string]string{"access_token": "synthetic-selected"}, future},
		{"gemini-key", "gemini", "api-key", "api-key", map[string][]byte{
			"home/.gemini/.env": []byte("GEMINI_API_KEY=synthetic-selected\nPRIVATE_SETTING=synthetic-private-value\n"),
		}, map[string]string{"api_key": "synthetic-selected"}, time.Time{}},
		{"cursor-session", "cursor", "oauth", "session", map[string][]byte{
			cursorPath: leaseVaultJSON(t, map[string]any{"accessToken": leaseVaultJWT(t, future), "refreshToken": "synthetic-private-alias"}),
		}, map[string]string{"access_token": leaseVaultJWT(t, future)}, future},
		{"cursor-key", "cursor", "api-key", "api-key", map[string][]byte{
			cursorPath: []byte(`{"apiKey":"synthetic-selected","refreshToken":"synthetic-private-alias"}`),
		}, map[string]string{"api_key": "synthetic-selected"}, time.Time{}},
		{"grok", "grok", "oauth", "oauth", map[string][]byte{
			"home/.grok/auth.json": leaseVaultJSON(t, map[string]any{"issuer::client": map[string]any{"key": "synthetic-selected", "refresh_token": "synthetic-private-renewal", "expires_at": future.Unix()}}),
		}, map[string]string{"access_token": "synthetic-selected"}, future},
		{"agy", "agy", "oauth", "oauth", map[string][]byte{
			"home/.gemini/antigravity-cli/antigravity-oauth-token": leaseVaultJSON(t, map[string]any{"token": map[string]any{"access_token": "synthetic-selected", "refresh_token": "synthetic-private-renewal", "expiry": future.Format(time.RFC3339)}}),
		}, map[string]string{"access_token": "synthetic-selected"}, future},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			writeLeaseIsolatedProfile(t, root, tt.tool, "imported", tt.mode, tt.files)
			before := observeIsolatedLeaseTree(t, root)
			source := leaseIsolatedSource(t, root, tt.tool, "imported", "")
			snapshot, err := source.Capture(context.Background(), "primary")
			if err != nil {
				t.Fatal(err)
			}
			credential := snapshot.Credential()
			var got map[string]string
			if json.Unmarshal(credential.Bytes(), &got) != nil || !reflect.DeepEqual(got, tt.want) ||
				credential.Provider() != tt.tool || credential.Method() != tt.method || !snapshot.ExpiresAt().Equal(tt.expiry) {
				t.Fatalf("wrong isolated credential selection: provider=%s method=%s expiry=%s", credential.Provider(), credential.Method(), snapshot.ExpiresAt())
			}
			pool := newLeaseTestPool(t, leaseTestConfig("tenant", "primary"), source)
			lease := acquireLease(t, pool, leaseTestRequest("imported-work", "primary"))
			if err := pool.Use(context.Background(), lease, func(_ context.Context, selected Credential) error {
				if !bytes.Equal(selected.Bytes(), credential.Bytes()) {
					t.Error("isolated lease changed credential source during use")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			for _, marker := range []string{root, "synthetic-", "imported", "private-model"} {
				if strings.Contains(fmt.Sprintf("%v %#v %v %#v %v", source, source, snapshot, snapshot, credential), marker) {
					t.Fatal("isolated credential diagnostics disclosed private data")
				}
			}
			assertIsolatedLeaseTreeUnchanged(t, root, before)
		})
	}
}

func TestIsolatedLeaseScopesAndVaultNamesStayIndependent(t *testing.T) {
	host, rootA, rootB, vaultRoot := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	t.Setenv("HOME", host)
	t.Setenv("CODEX_HOME", filepath.Join(host, ".codex"))
	t.Setenv("CAAM_HOME", filepath.Join(host, "caam"))
	t.Setenv("OPENAI_API_KEY", "synthetic-ambient-key")
	future := time.Now().Add(time.Hour)
	writeLeaseVaultFile(t, filepath.Join(host, ".codex", "auth.json"), leaseVaultCodex(t, "synthetic-native", "synthetic-native-renewal", future))
	for _, fixture := range []struct{ root, profile, access string }{
		{rootA, "same", "synthetic-tenant-a"}, {rootA, "standby", "synthetic-tenant-a-standby"},
		{rootB, "same", "synthetic-tenant-b"},
	} {
		writeLeaseIsolatedProfile(t, fixture.root, "codex", fixture.profile, "oauth", map[string][]byte{
			"codex_home/auth.json": leaseVaultCodex(t, fixture.access, fixture.access+"-renewal", future),
		})
	}
	writeLeaseVaultFile(t, filepath.Join(vaultRoot, "codex", "same", "auth.json"), leaseVaultCodex(t, "synthetic-vault", "synthetic-vault-renewal", future))
	accounts := map[string]IsolatedAccount{
		"primary": {Provider: "codex", Profile: "same"}, "standby": {Provider: "codex", Profile: "standby"},
	}
	a, err := NewIsolatedSource(rootA, accounts, "")
	if err != nil {
		t.Fatal(err)
	}
	accounts["primary"] = IsolatedAccount{Provider: "codex", Profile: "unrelated"}
	accounts["outside"] = IsolatedAccount{Provider: "codex", Profile: "same"}
	b := leaseIsolatedSource(t, rootB, "codex", "same", "")
	v := leaseVaultSource(t, vaultRoot, "codex", "same", "")
	before := observeIsolatedLeaseTree(t, host)
	for _, fixture := range []struct {
		source Source
		want   string
	}{{a, "synthetic-tenant-a"}, {b, "synthetic-tenant-b"}, {v, "synthetic-vault"}} {
		snapshot, err := fixture.source.Capture(context.Background(), "primary")
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]string
		if json.Unmarshal(snapshot.Credential().Bytes(), &got) != nil || got["access_token"] != fixture.want {
			t.Fatal("equal isolated and vault names crossed authorization scopes")
		}
		if _, err := fixture.source.Capture(context.Background(), "outside"); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("caller expanded captured account map: %v", err)
		}
	}
	poolA := newLeaseTestPool(t, leaseTestConfig("tenant-a", "primary", "standby"), a)
	poolB := newLeaseTestPool(t, leaseTestConfig("tenant-b", "primary"), b)
	leaseA := acquireLease(t, poolA, leaseTestRequest("same-request", "primary"))
	leaseB := acquireLease(t, poolB, leaseTestRequest("same-request", "primary"))
	if err := poolA.Cooldown(context.Background(), leaseA, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	standby, err := poolA.Rotate(context.Background(), leaseA, RotationRequest{RequestID: "failover"})
	if err != nil || standby.AccountID != "standby" {
		t.Fatalf("authorized isolated backup was unavailable: %v", err)
	}
	if err := poolA.Cooldown(context.Background(), standby, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := poolA.Rotate(context.Background(), standby, RotationRequest{RequestID: "exhausted"}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("exhaustion borrowed a different isolated scope: %v", err)
	}
	if err := poolB.Use(context.Background(), leaseB, func(_ context.Context, selected Credential) error {
		var got map[string]string
		if json.Unmarshal(selected.Bytes(), &got) != nil || got["access_token"] != "synthetic-tenant-b" {
			t.Error("another pool's failover affected this isolated account")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	assertIsolatedLeaseTreeUnchanged(t, host, before)
}

func TestIsolatedLeaseRefusesRunningSessions(t *testing.T) {
	for _, lock := range []string{"", `{"pid":99999999,"started_at":"2000-01-01T00:00:00Z"}`} {
		t.Run(fmt.Sprintf("lock-bytes-%d", len(lock)), func(t *testing.T) {
			root := t.TempDir()
			dir := writeLeaseIsolatedProfile(t, root, "codex", "registered", "oauth", map[string][]byte{
				"codex_home/auth.json": leaseVaultCodex(t, "synthetic-access", "synthetic-renewal", time.Now().Add(time.Hour)),
			})
			writeLeaseVaultFile(t, filepath.Join(dir, ".lock"), []byte(lock))
			before := observeIsolatedLeaseTree(t, root)
			source := leaseIsolatedSource(t, root, "codex", "registered", "")
			if _, err := source.Capture(context.Background(), "primary"); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("locked isolated account was admitted: %v", err)
			}
			assertIsolatedLeaseTreeUnchanged(t, root, before)
		})
	}
}

func replaceLeaseIsolatedFile(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".previous"); err != nil {
		t.Fatal(err)
	}
	writeLeaseVaultFile(t, path, data)
	if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
}

func linkLeaseIsolatedFile(t *testing.T, path string) {
	t.Helper()
	if err := os.Link(path, filepath.Join(t.TempDir(), "linked-source")); err != nil {
		t.Skipf("hard links are unavailable: %v", err)
	}
}

func TestIsolatedLeaseUseRechecksSourceGeneration(t *testing.T) {
	for _, tt := range []struct {
		name        string
		change      func(*testing.T, string)
		unavailable bool
	}{
		{"session-started", func(t *testing.T, dir string) {
			writeLeaseVaultFile(t, filepath.Join(dir, ".lock"), []byte("synthetic-session"))
		}, true},
		{"access-replaced", func(t *testing.T, dir string) {
			writeLeaseVaultFile(t, filepath.Join(dir, "codex_home", "auth.json"), leaseVaultCodex(t, "synthetic-successor", "synthetic-successor-renewal", time.Now().Add(time.Hour)))
		}, false},
		{"credential-inode", func(t *testing.T, dir string) {
			replaceLeaseIsolatedFile(t, filepath.Join(dir, "codex_home", "auth.json"))
		}, false},
		{"credential-hardlink", func(t *testing.T, dir string) {
			linkLeaseIsolatedFile(t, filepath.Join(dir, "codex_home", "auth.json"))
		}, true},
		{"registration-inode", func(t *testing.T, dir string) {
			replaceLeaseIsolatedFile(t, filepath.Join(dir, "profile.json"))
		}, false},
		{"registration-hardlink", func(t *testing.T, dir string) {
			linkLeaseIsolatedFile(t, filepath.Join(dir, "profile.json"))
		}, true},
		{"registration-changed", func(t *testing.T, dir string) {
			writeLeaseVaultFile(t, filepath.Join(dir, "profile.json"), leaseVaultJSON(t, map[string]string{
				"name": "another-account", "provider": "codex", "auth_mode": "oauth", "base_path": dir,
			}))
		}, true},
		{"selector-changed", func(t *testing.T, dir string) {
			writeLeaseVaultFile(t, filepath.Join(dir, "codex_home", "config.toml"), []byte("cli_auth_credentials_store = \"keyring\"\n"))
		}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			dir := writeLeaseIsolatedProfile(t, root, "codex", "registered", "oauth", map[string][]byte{
				"codex_home/auth.json": leaseVaultCodex(t, "synthetic-access", "synthetic-renewal", time.Now().Add(time.Hour)),
			})
			source := leaseIsolatedSource(t, root, "codex", "registered", "")
			snapshot, err := source.Capture(context.Background(), "primary")
			if err != nil {
				t.Fatal(err)
			}
			pool := newLeaseTestPool(t, leaseTestConfig("tenant", "primary"), source)
			lease := acquireLease(t, pool, leaseTestRequest("source-generation", "primary"))
			called := false
			err = pool.Use(context.Background(), lease, func(context.Context, Credential) error {
				called = true
				tt.change(t, dir)
				return nil
			})
			if !called || !errors.Is(err, ErrStale) {
				t.Fatalf("source change during use retained a successful lease: called=%v error=%v", called, err)
			}
			if err := snapshot.Check(context.Background()); !errors.Is(err, ErrStale) {
				t.Fatalf("changed source retained its captured generation: %v", err)
			}
			called = false
			if err := pool.Use(context.Background(), lease, func(context.Context, Credential) error {
				called = true
				return nil
			}); !errors.Is(err, ErrStale) || called {
				t.Fatalf("stale source delivered credentials again: called=%v error=%v", called, err)
			}
			_, err = source.Capture(context.Background(), "primary")
			if tt.unavailable && !errors.Is(err, ErrUnavailable) || !tt.unavailable && err != nil {
				t.Fatalf("replacement source admission did not match its current state: %v", err)
			}
		})
	}
}

func TestIsolatedLeaseChecksOnlyExplicitRenewalReceipts(t *testing.T) {
	future := time.Now().Add(time.Hour)
	for _, tt := range []struct {
		provider, client string
		files            map[string][]byte
	}{
		{"codex", authfile.CodexOAuthClientID, map[string][]byte{
			"codex_home/auth.json": leaseVaultCodex(t, "synthetic-access", "synthetic-renewal", future),
		}},
		{"gemini", "synthetic-client", map[string][]byte{
			"home/.gemini/oauth_creds.json": leaseVaultJSON(t, map[string]any{
				"access_token": "synthetic-access", "refresh_token": "synthetic-renewal", "client_id": "synthetic-client", "expiry_date": future.UnixMilli(),
			}),
		}},
	} {
		t.Run(tt.provider, func(t *testing.T) {
			root, ambientHome, explicitRoot := t.TempDir(), t.TempDir(), t.TempDir()
			t.Setenv("CAAM_HOME", ambientHome)
			ambientRoot := filepath.Join(ambientHome, "data", "vault")
			writeLeaseIsolatedProfile(t, root, tt.provider, "registered", "oauth", tt.files)
			for _, vaultRoot := range []string{ambientRoot, explicitRoot} {
				if err := os.MkdirAll(filepath.Join(vaultRoot, tt.provider), 0700); err != nil {
					t.Fatal(err)
				}
			}
			ambientReceipt, err := authfile.NewVault(ambientRoot).RenewalReceiptPath(tt.provider, tt.client, "synthetic-renewal")
			if err != nil {
				t.Fatal(err)
			}
			writeLeaseVaultFile(t, ambientReceipt, []byte(authfile.ConsumedRenewalReceipt))
			before := observeIsolatedLeaseTree(t, root)
			ambientBefore := observeIsolatedLeaseTree(t, ambientHome)
			unconfigured := leaseIsolatedSource(t, root, tt.provider, "registered", "")
			ignored, err := unconfigured.Capture(context.Background(), "primary")
			if err != nil {
				t.Fatalf("unconfigured source looked up ambient renewal receipts: %v", err)
			}
			configured := leaseIsolatedSource(t, root, tt.provider, "registered", explicitRoot)
			checked, err := configured.Capture(context.Background(), "primary")
			if err != nil {
				t.Fatalf("explicit receipt store inherited ambient consumption: %v", err)
			}
			receipt, err := authfile.NewVault(explicitRoot).RenewalReceiptPath(tt.provider, tt.client, "synthetic-renewal")
			if err != nil {
				t.Fatal(err)
			}
			pool := newLeaseTestPool(t, leaseTestConfig("tenant", "primary"), configured)
			lease := acquireLease(t, pool, leaseTestRequest("consume-during-use", "primary"))
			if err := pool.Use(context.Background(), lease, func(context.Context, Credential) error {
				writeLeaseVaultFile(t, receipt, []byte(authfile.ConsumedRenewalReceipt))
				return nil
			}); !errors.Is(err, ErrStale) {
				t.Fatalf("new consumption receipt did not invalidate in-flight use: %v", err)
			}
			if err := checked.Check(context.Background()); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("captured predecessor ignored explicit consumption: %v", err)
			}
			if _, err := configured.Capture(context.Background(), "primary"); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("consumed predecessor could be reacquired: %v", err)
			}
			if err := ignored.Check(context.Background()); err != nil {
				t.Fatalf("another source's explicit receipt policy leaked into this source: %v", err)
			}
			if _, err := unconfigured.Capture(context.Background(), "primary"); err != nil {
				t.Fatalf("unconfigured source discovered a receipt store: %v", err)
			}
			assertIsolatedLeaseTreeUnchanged(t, root, before)
			assertIsolatedLeaseTreeUnchanged(t, ambientHome, ambientBefore)
		})
	}
}

func TestIsolatedLeaseRenewalProviderDirectoryIsBoundToItsCapture(t *testing.T) {
	for _, provider := range []string{"codex", "gemini"} {
		for _, change := range []string{"existing-alias", "replacement", "new-directory", "new-alias"} {
			t.Run(provider+"/"+change, func(t *testing.T) {
				root, receipts, outside := t.TempDir(), t.TempDir(), t.TempDir()
				files := map[string][]byte{"codex_home/auth.json": leaseVaultCodex(t, "synthetic-access", "synthetic-renewal", time.Now().Add(time.Hour))}
				client := authfile.CodexOAuthClientID
				if provider == "gemini" {
					client = "synthetic-client"
					files = map[string][]byte{"home/.gemini/oauth_creds.json": leaseVaultJSON(t, map[string]any{
						"access_token": "synthetic-access", "refresh_token": "synthetic-renewal", "client_id": client,
						"expiry_date": time.Now().Add(time.Hour).UnixMilli(),
					})}
				}
				writeLeaseIsolatedProfile(t, root, provider, "registered", "oauth", files)
				providerDir := filepath.Join(receipts, provider)
				if change == "existing-alias" {
					if err := os.Symlink(outside, providerDir); err != nil {
						t.Skipf("symbolic links unavailable: %v", err)
					}
				} else if change != "new-directory" {
					if err := os.Mkdir(providerDir, 0700); err != nil {
						t.Fatal(err)
					}
				}
				source := leaseIsolatedSource(t, root, provider, "registered", receipts)
				snapshot, err := source.Capture(context.Background(), "primary")
				if change == "existing-alias" {
					if !errors.Is(err, ErrUnavailable) {
						t.Fatalf("receipt provider alias escaped the explicit store: %v", err)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				pool := newLeaseTestPool(t, leaseTestConfig("tenant", "primary"), source)
				lease := acquireLease(t, pool, leaseTestRequest("directory-change", "primary"))
				if change != "new-directory" {
					// A directory replacement must not hide consumption that
					// appeared since capture by showing a different empty store.
					receipt, err := authfile.NewVault(receipts).RenewalReceiptPath(provider, client, "synthetic-renewal")
					if err != nil {
						t.Fatal(err)
					}
					writeLeaseVaultFile(t, receipt, []byte(authfile.ConsumedRenewalReceipt))
					if err := os.Rename(providerDir, providerDir+".previous"); err != nil {
						t.Fatal(err)
					}
				}
				if change == "new-alias" {
					if err := os.Symlink(outside, providerDir); err != nil {
						t.Skipf("symbolic links unavailable: %v", err)
					}
				} else if err := os.Mkdir(providerDir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := snapshot.Check(context.Background()); !errors.Is(err, ErrStale) {
					t.Fatalf("renewal store replacement retained its captured generation: %v", err)
				}
				called := false
				if err := pool.Use(context.Background(), lease, func(context.Context, Credential) error {
					called = true
					return nil
				}); !errors.Is(err, ErrStale) || called {
					t.Fatalf("changed renewal authority delivered credentials: called=%v error=%v", called, err)
				}
			})
		}
	}
}

func TestIsolatedLeaseSelectedKeyIgnoresUnusedRenewalStore(t *testing.T) {
	root, receipts := t.TempDir(), t.TempDir()
	writeLeaseIsolatedProfile(t, root, "codex", "registered", "api-key", map[string][]byte{
		"codex_home/auth.json": []byte(`{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-selected","tokens":{"access_token":"synthetic-ignored","refresh_token":"synthetic-ignored-renewal"}}`),
	})
	// A non-directory cannot be receipt authority for an OAuth grant. The
	// selected API key has no renewal token and must not inspect this route.
	writeLeaseVaultFile(t, filepath.Join(receipts, "codex"), []byte("unrelated-to-the-selected-key"))
	source := leaseIsolatedSource(t, root, "codex", "registered", receipts)
	snapshot, err := source.Capture(context.Background(), "primary")
	if err != nil {
		t.Fatal(err)
	}
	var selected map[string]string
	if json.Unmarshal(snapshot.Credential().Bytes(), &selected) != nil || selected["api_key"] != "synthetic-selected" {
		t.Fatal("unused renewal material changed API-key selection")
	}
}

func TestIsolatedLeasePreservesClaudeOwnershipProof(t *testing.T) {
	root := t.TempDir()
	original := leaseVaultJSON(t, map[string]any{"claudeAiOauth": map[string]any{
		"accessToken": "synthetic-original-access", "refreshToken": "synthetic-renewal", "expiresAt": time.Now().Add(time.Hour).UnixMilli(),
	}})
	dir := writeLeaseIsolatedProfile(t, root, "claude", "registered", "oauth", map[string][]byte{
		"xdg_config/claude-code/.credentials.json": original,
	})
	fingerprint, err := identity.ClaudeCredentialFingerprint(original)
	if err != nil {
		t.Fatal(err)
	}
	proof := identity.ClaudeIdentityBinding{
		Identity:              identity.Identity{Provider: "claude", AccountID: "synthetic-account", OrganizationID: "synthetic-org", Verified: true},
		CredentialFingerprint: fingerprint, VerifiedAt: time.Now().UTC(),
	}
	writeLeaseVaultFile(t, filepath.Join(dir, "xdg_config", "claude-code", identity.ClaudeIdentityCacheFile), leaseVaultJSON(t, map[string]any{"claude_identity": proof}))
	source := leaseIsolatedSource(t, root, "claude", "registered", "")
	snapshot, err := source.Capture(context.Background(), "primary")
	if err != nil {
		t.Fatal(err)
	}
	substituted := bytes.Replace(original, []byte("synthetic-original-access"), []byte("synthetic-replacement-access"), 1)
	writeLeaseVaultFile(t, filepath.Join(dir, "xdg_config", "claude-code", ".credentials.json"), substituted)
	before := observeIsolatedLeaseTree(t, root)
	if err := snapshot.Check(context.Background()); !errors.Is(err, ErrStale) {
		t.Fatalf("substituted Claude grant retained an old ownership generation: %v", err)
	}
	if _, err := source.Capture(context.Background(), "primary"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("substituted Claude grant discarded its recorded ownership proof: %v", err)
	}
	assertIsolatedLeaseTreeUnchanged(t, root, before)
}

func TestIsolatedLeaseClaudeLayoutAuthorityChanges(t *testing.T) {
	for _, validPrimary := range []bool{true, false} {
		t.Run(fmt.Sprintf("valid-primary-%v", validPrimary), func(t *testing.T) {
			root := t.TempDir()
			legacy := leaseVaultJSON(t, map[string]any{"claudeAiOauth": map[string]any{
				"accessToken": "synthetic-legacy-access", "refreshToken": "synthetic-renewal", "expiresAt": time.Now().Add(time.Hour).UnixMilli(),
			}})
			dir := writeLeaseIsolatedProfile(t, root, "claude", "registered", "oauth", map[string][]byte{
				"home/.claude/.credentials.json": legacy,
			})
			source := leaseIsolatedSource(t, root, "claude", "registered", "")
			snapshot, err := source.Capture(context.Background(), "primary")
			if err != nil {
				t.Fatal(err)
			}
			var selected map[string]string
			if json.Unmarshal(snapshot.Credential().Bytes(), &selected) != nil || selected["access_token"] != "synthetic-legacy-access" {
				t.Fatal("absent canonical store did not select the registered legacy grant")
			}
			canonical := []byte(`{}`)
			if validPrimary {
				canonical = bytes.Replace(legacy, []byte("synthetic-legacy-access"), []byte("synthetic-canonical-access"), 1)
			}
			writeLeaseVaultFile(t, filepath.Join(dir, "xdg_config", "claude-code", ".credentials.json"), canonical)
			if err := snapshot.Check(context.Background()); !errors.Is(err, ErrStale) {
				t.Fatalf("new canonical source retained a legacy lease: %v", err)
			}
			successor, err := source.Capture(context.Background(), "primary")
			if !validPrimary {
				if !errors.Is(err, ErrUnavailable) {
					t.Fatalf("invalid canonical credential borrowed the legacy login: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if json.Unmarshal(successor.Credential().Bytes(), &selected) != nil || selected["access_token"] != "synthetic-canonical-access" {
				t.Fatal("new capture ignored canonical credential authority")
			}
			replaceLeaseIsolatedFile(t, filepath.Join(dir, "home", ".claude", ".credentials.json"))
			if err := successor.Check(context.Background()); !errors.Is(err, ErrStale) {
				t.Fatalf("unselected legacy source replacement escaped authority guards: %v", err)
			}
		})
	}
}

func TestIsolatedLeaseRootsRemainPinned(t *testing.T) {
	for _, replaceRenewal := range []bool{false, true} {
		t.Run(fmt.Sprintf("renewal-root-%v", replaceRenewal), func(t *testing.T) {
			parent := t.TempDir()
			root, renewalRoot := filepath.Join(parent, "profiles"), filepath.Join(parent, "vault")
			writeLeaseIsolatedProfile(t, root, "codex", "registered", "oauth", map[string][]byte{
				"codex_home/auth.json": leaseVaultCodex(t, "synthetic-access", "synthetic-renewal", time.Now().Add(time.Hour)),
			})
			if err := os.Mkdir(renewalRoot, 0700); err != nil {
				t.Fatal(err)
			}
			source := leaseIsolatedSource(t, root, "codex", "registered", renewalRoot)
			snapshot, err := source.Capture(context.Background(), "primary")
			if err != nil {
				t.Fatal(err)
			}
			changed := root
			if replaceRenewal {
				changed = renewalRoot
			}
			if err := os.Rename(changed, changed+".previous"); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(changed, 0700); err != nil {
				t.Fatal(err)
			}
			if err := snapshot.Check(context.Background()); !errors.Is(err, ErrStale) {
				t.Fatalf("replaced explicit root retained a captured generation: %v", err)
			}
			if _, err := source.Capture(context.Background(), "primary"); !errors.Is(err, ErrStale) {
				t.Fatalf("source silently rebound to a replaced explicit root: %v", err)
			}
		})
	}
}

func TestIsolatedLeaseRejectsInvalidConstruction(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(t.TempDir(), "regular-file")
	writeLeaseVaultFile(t, file, []byte("synthetic"))
	accounts := map[string]IsolatedAccount{"primary": {Provider: "codex", Profile: "registered"}}
	tooMany := make(map[string]IsolatedAccount)
	for i := 0; i < 1025; i++ {
		tooMany[fmt.Sprintf("account-%d", i)] = accounts["primary"]
	}
	for _, tt := range []struct {
		name, root, renewal string
		accounts            map[string]IsolatedAccount
		want                error
	}{
		{"empty-root", "", "", accounts, ErrInvalidRequest},
		{"relative-root", "profiles", "", accounts, ErrInvalidRequest},
		{"missing-root", filepath.Join(root, "absent"), "", accounts, ErrUnavailable},
		{"file-root", file, "", accounts, ErrUnavailable},
		{"relative-renewal", root, "vault", accounts, ErrInvalidRequest},
		{"missing-renewal", root, filepath.Join(root, "absent"), accounts, ErrUnavailable},
		{"file-renewal", root, file, accounts, ErrUnavailable},
		{"empty-accounts", root, "", nil, ErrInvalidRequest},
		{"too-many-accounts", root, "", tooMany, ErrInvalidRequest},
		{"empty-account-id", root, "", map[string]IsolatedAccount{"": accounts["primary"]}, ErrInvalidRequest},
		{"unsafe-account-id", root, "", map[string]IsolatedAccount{"outside/scope": accounts["primary"]}, ErrInvalidRequest},
		{"oversized-account-id", root, "", map[string]IsolatedAccount{strings.Repeat("a", 129): accounts["primary"]}, ErrInvalidRequest},
		{"unknown-provider", root, "", map[string]IsolatedAccount{"primary": {Provider: "opencode", Profile: "registered"}}, ErrInvalidRequest},
		{"provider-alias", root, "", map[string]IsolatedAccount{"primary": {Provider: "antigravity", Profile: "registered"}}, ErrInvalidRequest},
		{"provider-case", root, "", map[string]IsolatedAccount{"primary": {Provider: "Codex", Profile: "registered"}}, ErrInvalidRequest},
		{"empty-profile", root, "", map[string]IsolatedAccount{"primary": {Provider: "codex"}}, ErrInvalidRequest},
		{"profile-traversal", root, "", map[string]IsolatedAccount{"primary": {Provider: "codex", Profile: "../outside"}}, ErrInvalidRequest},
		{"profile-device", root, "", map[string]IsolatedAccount{"primary": {Provider: "codex", Profile: "CON"}}, ErrInvalidRequest},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := NewIsolatedSource(tt.root, tt.accounts, tt.renewal); !errors.Is(err, tt.want) {
				t.Fatalf("invalid isolated source constructor returned %v, want %v", err, tt.want)
			}
		})
	}
	t.Run("symlink-roots", func(t *testing.T) {
		alias := filepath.Join(t.TempDir(), "alias")
		if err := os.Symlink(root, alias); err != nil {
			t.Skipf("symbolic links are unavailable: %v", err)
		}
		if _, err := NewIsolatedSource(alias, accounts, ""); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("symlink profile-store root was admitted: %v", err)
		}
		if _, err := NewIsolatedSource(root, accounts, alias); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("symlink renewal root was admitted: %v", err)
		}
	})
}

func TestIsolatedLeaseRejectsExpiredAndCanceledCapture(t *testing.T) {
	root := t.TempDir()
	dir := writeLeaseIsolatedProfile(t, root, "codex", "registered", "oauth", map[string][]byte{
		"codex_home/auth.json": leaseVaultCodex(t, "synthetic-expired-access", "synthetic-renewal", time.Now().Add(-time.Hour)),
	})
	source := leaseIsolatedSource(t, root, "codex", "registered", "")
	if _, err := source.Capture(context.Background(), "primary"); !errors.Is(err, ErrExpired) {
		t.Fatalf("renewable but expired access was leased: %v", err)
	}
	writeLeaseVaultFile(t, filepath.Join(dir, "codex_home", "auth.json"), leaseVaultCodex(t, "synthetic-access", "synthetic-renewal", time.Now().Add(time.Hour)))
	snapshot, err := source.Capture(context.Background(), "primary")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := source.Capture(ctx, "primary"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled capture returned credentials: %v", err)
	}
	if err := snapshot.Check(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled snapshot check succeeded: %v", err)
	}
}

func TestIsolatedLeaseRegistrationMustMatchAuthorizedProfile(t *testing.T) {
	for _, tt := range []struct {
		name, field string
		value       any
		remove      bool
		duplicate   bool
		hardlink    bool
	}{
		{name: "wrong-name", field: "name", value: "different"},
		{name: "wrong-provider", field: "provider", value: "gemini"},
		{name: "provider-alias", field: "provider", value: "openai"},
		{name: "missing-mode", field: "auth_mode", remove: true},
		{name: "null-mode", field: "auth_mode", value: nil},
		{name: "empty-mode", field: "auth_mode", value: ""},
		{name: "unknown-mode", field: "auth_mode", value: "ambient"},
		{name: "mode-case", field: "auth_mode", value: "OAuth"},
		{name: "relative-base", field: "base_path", value: "codex/registered"},
		{name: "foreign-base", field: "base_path", value: filepath.Join(t.TempDir(), "elsewhere")},
		{name: "name-case-shadow", field: "Name", value: "registered"},
		{name: "provider-case-shadow", field: "Provider", value: "codex"},
		{name: "mode-case-shadow", field: "AUTH_MODE", value: "oauth"},
		{name: "base-case-shadow", field: "Base_Path", value: ""},
		{name: "duplicate-name", field: "name", duplicate: true},
		{name: "duplicate-provider", field: "provider", duplicate: true},
		{name: "duplicate-mode", field: "auth_mode", duplicate: true},
		{name: "duplicate-base", field: "base_path", duplicate: true},
		{name: "metadata-hardlink", hardlink: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			dir := writeLeaseIsolatedProfile(t, root, "codex", "registered", "oauth", map[string][]byte{
				"codex_home/auth.json": leaseVaultCodex(t, "synthetic-access", "synthetic-renewal", time.Now().Add(time.Hour)),
			})
			fields := map[string]any{"name": "registered", "provider": "codex", "auth_mode": "oauth", "base_path": dir}
			if tt.remove {
				delete(fields, tt.field)
			} else if !tt.duplicate && !tt.hardlink {
				fields[tt.field] = tt.value
			}
			data := leaseVaultJSON(t, fields)
			if tt.duplicate {
				extra := leaseVaultJSON(t, map[string]any{tt.field: fields[tt.field]})
				data = append(append(data[:len(data)-1], ','), extra[1:]...)
			}
			metadata := filepath.Join(dir, "profile.json")
			writeLeaseVaultFile(t, metadata, data)
			if tt.hardlink {
				linkLeaseIsolatedFile(t, metadata)
			}
			before := observeIsolatedLeaseTree(t, root)
			source := leaseIsolatedSource(t, root, "codex", "registered", "")
			if _, err := source.Capture(context.Background(), "primary"); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("ambiguous or unrelated registration authorized credentials: %v", err)
			}
			assertIsolatedLeaseTreeUnchanged(t, root, before)
		})
	}
}
