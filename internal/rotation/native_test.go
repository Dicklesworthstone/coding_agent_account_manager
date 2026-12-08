package rotation

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	caamdb "github.com/Dicklesworthstone/coding_agent_account_manager/internal/db"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
)

func TestSelectionRequiresReadableEligibilityEvidence(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "vault", "cursor", "work")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "auth.json"), []byte(`{"apiKey":"synthetic-key"}`), 0600); err != nil {
		t.Fatal(err)
	}
	// A directory in place of the health file produces a read failure even
	// when tests run as root. A missing health file is a normal first run.
	unreadable := health.NewStorage(root)
	missing := health.NewStorage(filepath.Join(root, "health.json"))
	db, err := caamdb.OpenAt(filepath.Join(root, "caam.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	for _, algorithm := range []Algorithm{AlgorithmSmart, AlgorithmRoundRobin, AlgorithmRandom} {
		for _, policy := range []Policy{PolicyAvailability, PolicyDrain} {
			t.Run(string(algorithm)+"/"+string(policy), func(t *testing.T) {
				s := NewSelector(algorithm, unreadable, db)
				s.SetVaultPath(filepath.Join(root, "vault"))
				s.SetPolicy(policy)
				s.SetIgnoreCooldown(true)
				if result, err := s.Select("cursor", []string{"work"}, ""); result != nil || err == nil || !strings.Contains(err.Error(), "read credential health") {
					t.Fatalf("unreadable credential health: result=%+v err=%v", result, err)
				}
				// An authoritative isolated snapshot is independent of that store.
				s.SetProfileHealth(map[string]*health.ProfileHealth{"work": {}})
				if err := s.CheckExplicit("cursor", "work"); err != nil {
					t.Fatalf("isolated snapshot: %v", err)
				}

				s = NewSelector(algorithm, missing, db)
				s.SetVaultPath(filepath.Join(root, "vault"))
				s.SetPolicy(policy)
				if err := s.CheckExplicit("cursor", "work"); err == nil || !strings.Contains(err.Error(), "read cooldown") {
					t.Fatalf("closed cooldown database: err=%v", err)
				}
				s.SetIgnoreCooldown(true)
				if err := s.CheckExplicit("cursor", "work"); err != nil {
					t.Fatalf("explicit cooldown override with first-run health store: %v", err)
				}
			})
		}
	}
}

func TestSelectionHydratesActualVaultCredentials(t *testing.T) {
	root := t.TempDir()
	actualVault := filepath.Join(root, "custom", "vault")
	store := health.NewStorage(filepath.Join(root, "metadata", "health.json"))
	if err := os.MkdirAll(filepath.Join(root, "metadata"), 0700); err != nil {
		t.Fatal(err)
	}
	expired := time.Now().Add(-time.Hour)
	claims := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d}`, expired.Unix())))
	for name, body := range map[string]string{
		"expired": `{"accessToken":"e30.` + claims + `.synthetic"}`,
		"api":     `{"apiKey":"synthetic-api-key"}`,
	} {
		dir := filepath.Join(actualVault, "cursor", name)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "auth.json"), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		// The API key replaced an older session with a persisted expiry.
		if err := store.SetTokenExpiry("cursor", name, expired.Add(-24*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	for _, algorithm := range []Algorithm{AlgorithmSmart, AlgorithmRoundRobin, AlgorithmRandom} {
		for _, policy := range []Policy{PolicyAvailability, PolicyDrain} {
			s := NewSelector(algorithm, store, nil)
			s.SetVaultPath(actualVault)
			s.SetPolicy(policy)
			s.SetIgnoreCooldown(true)
			if result, err := s.Select("cursor", []string{"expired"}, ""); err == nil || !strings.Contains(err.Error(), "login required") {
				t.Fatalf("sole expired session was selected: %+v, %v", result, err)
			}
			if result, err := s.Select("cursor", []string{"expired", "api"}, ""); err != nil || result.Selected != "api" {
				t.Fatalf("stored session expiry blocked current API key: %+v, %v", result, err)
			}
		}
	}
	// Callers that construct selectors without metadata still get fresh
	// credential evidence after binding their actual vault.
	s := NewSelector(AlgorithmRoundRobin, nil, nil)
	s.SetVaultPath(actualVault)
	if _, err := s.Select("cursor", []string{"expired"}, ""); err == nil {
		t.Fatal("nil health storage bypassed credential eligibility")
	}

	apiPath := filepath.Join(actualVault, "cursor", "api", "auth.json")
	info, err := health.ParseCursorExpiry(apiPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RecordProviderVerification("cursor", "api", health.ProviderVerification{Reason: "access_token_rejected", Fingerprint: info.Fingerprint}); err != nil {
		t.Fatal(err)
	}
	s = NewSelector(AlgorithmSmart, store, nil)
	s.SetVaultPath(actualVault)
	if _, err := s.Select("cursor", []string{"api"}, ""); err == nil {
		t.Fatal("API key renewal bypassed the provider's rejection of that credential")
	}
	if err := os.WriteFile(apiPath, []byte(`{"apiKey":"synthetic-replacement-key"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if result, err := s.Select("cursor", []string{"api"}, ""); err != nil || result.Selected != "api" {
		t.Fatalf("new login retained rejection of a different credential: %+v, %v", result, err)
	}
}

func TestQuotaCandidatesFailClosed(t *testing.T) {
	profiles := []string{"missing", "failed", "spent", "invalid", "known"}
	data := map[string]*UsageInfo{
		"failed":  {Error: "quota unavailable"},
		"spent":   {SecondaryPercent: 100},
		"invalid": {PrimaryPercent: -1},
		"known":   {PrimaryPercent: 20, SecondaryPercent: 40},
	}
	for _, provider := range []string{"claude", "codex", "grok", "cursor", "future-provider"} {
		got, err := QuotaCandidates(provider, profiles, data)
		if err != nil || !reflect.DeepEqual(got, []string{"known"}) {
			t.Fatalf("%s candidates=%v err=%v", provider, got, err)
		}
		for _, unknown := range []map[string]*UsageInfo{{}, {"missing": nil}, {"missing": {Error: "unknown"}}} {
			if got, err := QuotaCandidates(provider, []string{"missing"}, unknown); err == nil {
				t.Errorf("%s accepted sole unknown profile: %v", provider, got)
			}
		}
	}
	if profiles[0] != "missing" || len(profiles) != 5 {
		t.Fatal("candidate filtering mutated the caller's slice")
	}
}

func TestQuotaCandidatesDistinguishesOptOutFromFailedRead(t *testing.T) {
	profiles := []string{"one", "two"}
	for _, provider := range []string{"grok", "cursor", "claude", "codex"} {
		got, err := QuotaCandidates(provider, profiles, nil)
		if err != nil || !reflect.DeepEqual(got, profiles) {
			t.Errorf("non-usage-aware %s changed: %v, %v", provider, got, err)
		}
		got, err = QuotaCandidates(provider, profiles, map[string]*UsageInfo{})
		if err == nil || len(got) != 0 {
			t.Errorf("failed usage read became optional for %s: %v, %v", provider, got, err)
		}
	}
}

func TestQuotaCandidatesExcludeInternalEntriesWithoutQuotaOptIn(t *testing.T) {
	profiles := []string{"_original", "_caam-vault-backup~saved", ".caam_import_partial", ".import_tmp_work_123", ".staged-profile", "work"}
	measured := make(map[string]*UsageInfo)
	for _, name := range profiles {
		measured[name] = &UsageInfo{AvailScore: 100}
	}
	for _, data := range []map[string]*UsageInfo{nil, measured} {
		got, err := QuotaCandidates("codex", profiles, data)
		if err != nil || !reflect.DeepEqual(got, []string{"work"}) {
			t.Fatalf("internal quota candidates survived: %v, %v", got, err)
		}
	}
	if len(profiles) != 6 || profiles[0] != "_original" {
		t.Fatal("filter changed the caller's inventory")
	}
}

func writeSelectionProfile(t *testing.T, root, tool, name string, files map[string]string) string {
	t.Helper()
	dir := filepath.Join(root, tool, name)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "meta.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func writeSelectionRenewalReceipt(t *testing.T, vault *authfile.Vault, tool, client, token string) {
	t.Helper()
	path, err := vault.RenewalReceiptPath(tool, client, token)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(authfile.ConsumedRenewalReceipt), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestEverySelectionPolicyExcludesConsumedRenewalAliases(t *testing.T) {
	for _, tool := range []string{"codex", "gemini"} {
		t.Run(tool, func(t *testing.T) {
			root := t.TempDir()
			vault := authfile.NewVault(filepath.Join(root, "vault"))
			filename, client := "auth.json", authfile.CodexOAuthClientID
			if tool == "gemini" {
				filename, client = "oauth_creds.json", "synthetic-client"
			}
			for _, name := range []string{"consumed", "available"} {
				data := fmt.Sprintf(`{"access_token":%q,"refresh_token":%q,"client_id":%q,"client_secret":"synthetic-secret"}`, "synthetic-access-"+name, "synthetic-renewal-"+name, client)
				writeSelectionProfile(t, vault.BasePath(), tool, name, map[string]string{filename: data})
			}
			writeSelectionRenewalReceipt(t, vault, tool, client, "synthetic-renewal-consumed")
			for _, algorithm := range []Algorithm{AlgorithmSmart, AlgorithmRoundRobin, AlgorithmRandom} {
				for _, policy := range []Policy{PolicyAvailability, PolicyDrain} {
					t.Run(string(algorithm)+"/"+string(policy), func(t *testing.T) {
						selector := NewSelector(algorithm, nil, nil)
						selector.SetVaultPath(vault.BasePath())
						selector.SetPolicy(policy)
						selector.SetIgnoreCooldown(true)
						selected, err := selector.Select(tool, []string{"consumed", "available"}, "")
						if err != nil || selected == nil || selected.Selected != "available" {
							t.Fatalf("selection admitted consumed grant: selected=%+v err=%v", selected, err)
						}
						if err := selector.CheckExplicit(tool, "consumed"); err == nil || strings.Contains(err.Error(), "provider rejected") {
							t.Fatalf("explicit consumed selection was not a local refusal: %v", err)
						}
					})
				}
			}
			storePath := filepath.Join(root, "health.json")
			store := health.NewStorage(storePath)
			store.SetVaultPath(vault.BasePath())
			h, err := store.GetProfile(tool, "consumed")
			if err != nil || h == nil || h.ProviderRejected() || !h.ProviderRejectedAt.IsZero() || h.ProviderRejection != "" {
				t.Fatalf("local receipt fabricated provider rejection: %+v, %v", h, err)
			}
			if _, err := os.Stat(storePath); !os.IsNotExist(err) {
				t.Fatal("read-only receipt selection wrote health metadata")
			}
		})
	}
}

func TestNativeSelectionFencesItsLiveRenewalInsteadOfTheSavedAlias(t *testing.T) {
	root := t.TempDir()
	t.Setenv("CODEX_HOME", filepath.Join(root, "native"))
	fileSet := authfile.CodexAuthFiles()
	vault := authfile.NewVault(filepath.Join(root, "vault"))
	saved := `{"tokens":{"access_token":"synthetic-old-access","refresh_token":"synthetic-old-renewal","account_id":"synthetic-workspace"}}`
	live := `{"tokens":{"access_token":"synthetic-current-access","refresh_token":"synthetic-current-renewal","account_id":"synthetic-workspace"}}`
	writeSelectionProfile(t, vault.BasePath(), "codex", "work", map[string]string{"auth.json": saved})
	if err := os.MkdirAll(os.Getenv("CODEX_HOME"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fileSet.Files[0].Path, []byte(live), 0600); err != nil {
		t.Fatal(err)
	}
	writeSelectionRenewalReceipt(t, vault, "codex", authfile.CodexOAuthClientID, "synthetic-old-renewal")
	selector := NewSelector(AlgorithmRoundRobin, nil, nil)
	selector.SetVaultPath(vault.BasePath())
	if err := selector.CheckExplicit("codex", "work"); err == nil {
		t.Fatal("saved consumed alias remained eligible")
	}
	selected, err := selector.SelectNative(context.Background(), fileSet, "work")
	if err != nil || selected == nil {
		t.Fatalf("saved predecessor receipt blocked the actual native successor: %v", err)
	}
	writeSelectionRenewalReceipt(t, vault, "codex", authfile.CodexOAuthClientID, "synthetic-current-renewal")
	if err := selected.Snapshot.CheckUnchanged(fileSet); err != nil {
		t.Fatalf("receipt fixture unexpectedly changed credential bytes: %v", err)
	}
	if err := selected.CheckUnchanged(fileSet); !errors.Is(err, authfile.ErrConsumedRenewalToken) {
		t.Fatalf("final native launch guard ignored a new receipt: %v", err)
	}
	if selected, err := selector.SelectNative(context.Background(), fileSet, "work"); selected != nil || !errors.Is(err, authfile.ErrConsumedRenewalToken) {
		t.Fatalf("native initial selection admitted the consumed grant: %+v, %v", selected, err)
	}
	data, err := os.ReadFile(fileSet.Files[0].Path)
	if err != nil || string(data) != live {
		t.Fatal("native refusal rewrote the observed credential")
	}
}

func TestBoundVaultSelectionRejectsUnavailableSnapshots(t *testing.T) {
	root := t.TempDir()
	vaultPath := filepath.Join(root, "vault")
	store := health.NewStorage(filepath.Join(root, "health.json"))
	profiles := []string{"seed", "broken", "usable", ".hidden", "_original", ".caam_import_partial"}
	for _, name := range profiles {
		files := map[string]string{"auth.json": `{"apiKey":"synthetic-usable-key"}`}
		switch name {
		case "seed":
			files = nil
		case "broken":
			files = map[string]string{"auth.json": `{"apiKey":"SYNTHETIC-PRIVATE-PARSE-SECRET"`}
		}
		writeSelectionProfile(t, vaultPath, "cursor", name, files)
		if err := store.SetTokenExpiry("cursor", name, time.Now().Add(24*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	early, later := time.Now().Add(time.Minute), time.Now().Add(time.Hour)
	usage := map[string]*UsageInfo{
		"seed":   {AvailScore: 100, ResetsAt: &early},
		"broken": {AvailScore: 100, ResetsAt: &early},
		"usable": {AvailScore: 50, PrimaryPercent: 50, ResetsAt: &later},
	}
	for _, algorithm := range []Algorithm{AlgorithmSmart, AlgorithmRoundRobin, AlgorithmRandom} {
		for _, policy := range []Policy{PolicyAvailability, PolicyDrain} {
			t.Run(string(algorithm)+"/"+string(policy), func(t *testing.T) {
				s := NewSelector(algorithm, store, nil)
				s.SetVaultPath(vaultPath)
				s.SetPolicy(policy)
				s.SetIgnoreCooldown(true)
				s.SetUsageData(usage)
				result, err := s.Select("cursor", profiles, "")
				if err != nil || result.Selected != "usable" {
					t.Fatalf("invalid snapshot outranked a usable backup: %+v, %v", result, err)
				}
				backup, err := s.SelectBackup(context.Background(), authfile.NewVault(vaultPath), "cursor", nil, nil, "seed", nil)
				if err != nil || backup == nil || backup.Selected != "usable" {
					t.Fatalf("backup recheck kept an unusable preferred snapshot: %+v, %v", backup, err)
				}
				blocked := make(map[string]bool)
				for _, alternative := range result.Alternatives {
					if alternative.Name == "usable" {
						continue
					}
					if alternative.Name != "seed" && alternative.Name != "broken" {
						t.Fatalf("hidden or internal entry became an alternative: %+v", alternative)
					}
					if alternative.Score != -10000 || len(alternative.Reasons) != 1 ||
						!strings.Contains(alternative.Reasons[0].Text, "Saved credential unavailable") {
						t.Fatalf("missing saved-source explanation: %+v", alternative)
					}
					blocked[alternative.Name] = true
				}
				if len(blocked) != 2 {
					t.Fatalf("unavailable candidates missing from explanation: %+v", result)
				}
				if result, err := s.Select("cursor", []string{"seed", "broken"}, ""); err == nil ||
					!strings.Contains(err.Error(), "saved credentials unavailable for seed, broken") ||
					strings.Contains(err.Error(), "SYNTHETIC-PRIVATE-PARSE-SECRET") {
					t.Fatalf("unavailable pool was not safely refused: %+v, %v", result, err)
				}
			})
		}
	}
}

func TestBoundVaultSelectionHonorsNativeSources(t *testing.T) {
	expired := time.Now().Add(-time.Hour)
	future := time.Now().Add(time.Hour)
	geminiOAuth := fmt.Sprintf(`{"access_token":"synthetic-oauth","refresh_token":"synthetic-refresh","expiry_date":%d}`, expired.UnixMilli())
	claudeOAuth := fmt.Sprintf(`{"claudeAiOauth":{"accessToken":"synthetic-oauth","refreshToken":"synthetic-refresh","expiresAt":%d}}`, expired.UnixMilli())
	fallbacks := map[string]map[string]string{
		"claude":   {".credentials.json": claudeOAuth},
		"codex":    {"auth.json": `{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-fallback"}`},
		"gemini":   {"oauth_creds.json": geminiOAuth},
		"grok":     {"auth.json": `{"key":"synthetic-fallback"}`},
		"cursor":   {"auth.json": `{"apiKey":"synthetic-fallback"}`},
		"agy":      {"antigravity-oauth-token": "synthetic-fallback"},
		"opencode": {"auth.json": `{"anthropic":{"type":"api","key":"synthetic-fallback"}}`},
	}
	cases := []struct {
		name, tool string
		files      map[string]string
		valid      bool
	}{
		{"claude-renewable", "claude", map[string]string{".credentials.json": claudeOAuth}, true},
		{"claude-opaque", "claude", map[string]string{".credentials.json": `{"claudeAiOauth":{"accessToken":"synthetic-opaque"}}`}, true},
		{"claude-blank-optional-refresh", "claude", map[string]string{".credentials.json": fmt.Sprintf(`{"claudeAiOauth":{"accessToken":"synthetic-access","refreshToken":" ","expiresAt":%d}}`, future.UnixMilli())}, true},
		{"claude-helper", "claude", map[string]string{"settings.json": `{"apiKeyHelper":"synthetic-helper-command"}`}, true},
		{"claude-malformed-primary", "claude", map[string]string{".credentials.json": "{", "auth.json": `{"apiKey":"synthetic-ignored-key"}`}, false},
		{"claude-empty-primary", "claude", map[string]string{".credentials.json": "{}", "auth.json": `{"apiKey":"synthetic-ignored-key"}`}, false},
		{"claude-malformed-secondary", "claude", map[string]string{".credentials.json": claudeOAuth, "auth.json": "{"}, false},
		{"codex-selected-key", "codex", map[string]string{"auth.json": `{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-key","tokens":17}`}, true},
		{"codex-native-nullable-slots", "codex", map[string]string{"auth.json": `{"auth_mode":"chatgpt","OPENAI_API_KEY":null,"last_refresh":null,"tokens":{"token":"synthetic-access","id_token":null}}`}, true},
		{"codex-renewable", "codex", map[string]string{"auth.json": fmt.Sprintf(`{"auth_mode":"chatgpt","tokens":{"access_token":"synthetic-access","refresh_token":"synthetic-refresh","expires_at":%d}}`, expired.Unix())}, true},
		{"codex-missing-selected-key", "codex", map[string]string{"auth.json": `{"auth_mode":"apikey","tokens":{"access_token":"synthetic-ignored-oauth"}}`}, false},
		{"codex-missing-selected-oauth", "codex", map[string]string{"auth.json": `{"auth_mode":"chatgpt","OPENAI_API_KEY":"synthetic-ignored-key","tokens":null}`}, false},
		{"codex-metadata", "codex", map[string]string{"auth.json": `{"account_id":"synthetic-account"}`}, false},
		{"gemini-renewable", "gemini", map[string]string{"oauth_creds.json": geminiOAuth, ".env": "GEMINI_API_KEY=\n"}, true},
		{"gemini-legacy-cache", "gemini", map[string]string{"oauth_credentials.json": geminiOAuth}, true},
		{"gemini-refresh-only-adc", "gemini", map[string]string{"oauth_creds.json": `{"type":"authorized_user","client_id":"synthetic-client","client_secret":"synthetic-secret","refresh_token":"synthetic-refresh"}`}, true},
		{"gemini-blank-optional-refresh", "gemini", map[string]string{"oauth_creds.json": fmt.Sprintf(`{"access_token":"synthetic-access","refresh_token":" ","expiry_date":%d}`, future.UnixMilli())}, true},
		{"gemini-legacy-settings-oauth", "gemini", map[string]string{"settings.json": `{"selectedAuthType":"oauth-personal","access_token":"synthetic-access"}`}, true},
		{"gemini-selected-key", "gemini", map[string]string{"settings.json": `{"selectedAuthType":"gemini-api-key"}`, ".env": "GEMINI_API_KEY=synthetic-key\n", "oauth_creds.json": "{"}, true},
		{"gemini-settings-only", "gemini", map[string]string{"settings.json": `{"theme":"dark","selectedAuthType":"oauth-personal"}`}, false},
		{"gemini-missing-selected-key", "gemini", map[string]string{"settings.json": `{"selectedAuthType":"gemini-api-key"}`, "oauth_creds.json": geminiOAuth}, false},
		{"gemini-oauth-cannot-borrow-keys", "gemini", map[string]string{"settings.json": `{"selectedAuthType":"oauth-personal","api_key":"synthetic-ignored-settings-key"}`, ".env": "GEMINI_API_KEY=synthetic-ignored-key\n"}, false},
		{"gemini-key-is-not-oauth-cache", "gemini", map[string]string{"settings.json": `{"selectedAuthType":"oauth-personal"}`, "oauth_creds.json": `{"api_key":"synthetic-ignored-key"}`}, false},
		{"gemini-malformed-current-cache", "gemini", map[string]string{"oauth_creds.json": "{", "oauth_credentials.json": geminiOAuth, "settings.json": `{"access_token":"synthetic-ignored-settings"}`}, false},
		{"gemini-vertex-cannot-borrow-oauth", "gemini", map[string]string{"settings.json": `{"selectedAuthType":"vertex-ai"}`, "oauth_creds.json": geminiOAuth}, false},
		{"grok-renewable", "grok", map[string]string{"auth.json": fmt.Sprintf(`{"access_token":"synthetic-access","refresh_token":"synthetic-refresh","expires_at":%d}`, expired.Unix())}, true},
		{"grok-nested-key", "grok", map[string]string{"auth.json": `{"synthetic-account":{"key":"synthetic-key"}}`}, true},
		{"grok-empty", "grok", map[string]string{"auth.json": "{}"}, false},
		{"cursor-key", "cursor", map[string]string{"auth.json": `{"accessToken":null,"apiKey":"synthetic-key"}`}, true},
		{"cursor-key-with-session-alias", "cursor", map[string]string{"auth.json": `{"apiKey":"synthetic-key","refreshToken":"synthetic-session-alias"}`}, true},
		{"cursor-key-with-null-access-and-session-alias", "cursor", map[string]string{"auth.json": `{"accessToken":null,"apiKey":"synthetic-key","refreshToken":"synthetic-session-alias"}`}, true},
		{"cursor-key-with-empty-session-alias", "cursor", map[string]string{"auth.json": `{"apiKey":"synthetic-key","refreshToken":""}`}, true},
		{"cursor-key-with-conflicting-session-aliases", "cursor", map[string]string{"auth.json": `{"apiKey":"synthetic-key","refreshToken":"synthetic-one","refresh_token":"synthetic-two"}`}, false},
		{"cursor-key-with-malformed-session-alias", "cursor", map[string]string{"auth.json": `{"apiKey":"synthetic-key","refreshToken":17}`}, false},
		{"cursor-session-alias-is-not-a-login", "cursor", map[string]string{"auth.json": `{"refreshToken":"synthetic-session-alias"}`, "cli-config.json": `{"authInfo":{"email":"synthetic@example.invalid"}}`}, false},
		{"cursor-native-metadata-fallback", "cursor", map[string]string{"cli-config.json": `{"authInfo":{"email":"synthetic@example.invalid"}}`}, true},
		{"cursor-malformed-primary", "cursor", map[string]string{"auth.json": "{", "cli-config.json": `{"authInfo":{"email":"synthetic@example.invalid"}}`}, false},
		{"agy-own-token", "agy", map[string]string{"antigravity-oauth-token": "synthetic-opaque-token"}, true},
		{"agy-shared-cache-only", "agy", map[string]string{"oauth_creds.json": geminiOAuth}, false},
		{"opencode-provider-map", "opencode", map[string]string{"auth.json": `{"anthropic":{"type":"oauth","access":"synthetic-access","refresh":"synthetic-refresh"}}`}, true},
		{"opencode-empty", "opencode", map[string]string{"auth.json": "{}"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeSelectionProfile(t, root, tc.tool, "candidate", tc.files)
			writeSelectionProfile(t, root, tc.tool, "fallback", fallbacks[tc.tool])
			for _, algorithm := range []Algorithm{AlgorithmSmart, AlgorithmRoundRobin, AlgorithmRandom} {
				for _, policy := range []Policy{PolicyAvailability, PolicyDrain} {
					s := NewSelector(algorithm, nil, nil)
					s.SetVaultPath(root)
					s.SetPolicy(policy)
					s.SetIgnoreCooldown(true)
					result, err := s.Select(tc.tool, []string{"candidate"}, "")
					if tc.valid {
						if err != nil || result.Selected != "candidate" {
							t.Fatalf("%s/%s rejected supported source: %+v, %v", algorithm, policy, result, err)
						}
						if err := s.CheckExplicit(tc.tool, "candidate"); err != nil {
							t.Fatalf("explicit supported source rejected: %v", err)
						}
					} else {
						if err == nil || !strings.Contains(err.Error(), "saved credentials unavailable") {
							t.Fatalf("%s/%s accepted unusable source: %+v, %v", algorithm, policy, result, err)
						}
						if err := s.CheckExplicit(tc.tool, "candidate"); err == nil {
							t.Fatal("explicit malformed source was accepted")
						}
						result, err := s.Select(tc.tool, []string{"candidate", "fallback"}, "")
						if err != nil || result.Selected != "fallback" {
							t.Fatalf("%s/%s failed to choose viable backup: %+v, %v", algorithm, policy, result, err)
						}
					}
				}
			}
		})
	}
}

func TestBoundVaultSelectionRechecksWithoutChangingSnapshots(t *testing.T) {
	root := t.TempDir()
	body := `{"access_token":"synthetic-access","refresh_token":"synthetic-refresh"}`
	dir := writeSelectionProfile(t, root, "gemini", "legacy", map[string]string{"oauth_credentials.json": body})
	path := filepath.Join(dir, "oauth_credentials.json")
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	s := NewSelector(AlgorithmSmart, nil, nil)
	s.SetVaultPath(root)
	for range 2 {
		if result, err := s.Select("gemini", []string{"legacy"}, ""); err != nil || result.Selected != "legacy" {
			t.Fatalf("legacy source failed: %+v, %v", result, err)
		}
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != body || !os.SameFile(before, after) ||
		before.Mode() != after.Mode() || !before.ModTime().Equal(after.ModTime()) {
		t.Fatalf("selection modified saved native authentication: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "oauth_creds.json")); !os.IsNotExist(err) {
		t.Fatalf("selection migrated the legacy snapshot: %v", err)
	}
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Select("gemini", []string{"legacy"}, ""); err == nil {
		t.Fatal("cached eligibility hid a changed credential")
	}
	if err := s.CheckExplicit("gemini", "legacy"); err == nil {
		t.Fatal("explicit recheck used old eligibility")
	}
}

func TestBoundVaultExplicitHiddenProfilesAndIsolatedOverrides(t *testing.T) {
	root := t.TempDir()
	writeSelectionProfile(t, root, "cursor", ".valid", map[string]string{"auth.json": `{"apiKey":"synthetic-key"}`})
	writeSelectionProfile(t, root, "cursor", ".invalid", nil)
	s := NewSelector(AlgorithmSmart, nil, nil)
	s.SetVaultPath(root)
	if err := s.CheckExplicit("cursor", ".valid"); err != nil {
		t.Fatalf("explicit hidden account was rejected: %v", err)
	}
	for _, name := range []string{".invalid", ".missing"} {
		if err := s.CheckExplicit("cursor", name); err == nil {
			t.Fatalf("explicit unavailable account %q was accepted", name)
		}
	}
	if _, err := s.Select("cursor", []string{".valid"}, ""); err == nil {
		t.Fatal("hidden account entered automatic rotation")
	}
	// An isolated candidate namespace owns its own credential evidence.
	// Even absent/nil rows must never borrow a same-named vault snapshot.
	for _, snapshots := range []map[string]*health.ProfileHealth{{}, {"missing": nil}} {
		s.SetProfileHealth(snapshots)
		if result, err := s.Select("cursor", []string{"missing"}, ""); err != nil || result.Selected != "missing" {
			t.Fatalf("isolated health namespace read the vault: %+v, %v", result, err)
		}
		if err := s.CheckExplicit("cursor", ".invalid"); err != nil {
			t.Fatalf("isolated explicit account read the vault: %v", err)
		}
	}
	s.SetProfileHealth(nil)
	if _, err := s.Select("cursor", []string{"missing"}, ""); err == nil {
		t.Fatal("clearing isolated evidence did not restore vault inspection")
	}
	unbound := NewSelector(AlgorithmSmart, nil, nil)
	if result, err := unbound.Select("cursor", []string{"unknown"}, ""); err != nil || result.Selected != "unknown" {
		t.Fatalf("unbound pure selection lost unknown-health behavior: %+v, %v", result, err)
	}
}

func TestBackupSelectionExcludesCapturedAccountAliases(t *testing.T) {
	for _, algorithm := range []Algorithm{AlgorithmSmart, AlgorithmRoundRobin, AlgorithmRandom} {
		for _, policy := range []Policy{PolicyAvailability, PolicyDrain} {
			for _, mutation := range []string{"replaced", "removed"} {
				t.Run(string(algorithm)+"/"+string(policy)+"/"+mutation, func(t *testing.T) {
					root := t.TempDir()
					vault := authfile.NewVault(filepath.Join(root, "vault"))
					limited := `{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-limited"}`
					limitedDir := writeSelectionProfile(t, vault.BasePath(), "codex", "limited", map[string]string{"auth.json": limited})
					writeSelectionProfile(t, vault.BasePath(), "codex", "alias", map[string]string{"auth.json": limited})
					writeSelectionProfile(t, vault.BasePath(), "codex", "available", map[string]string{"auth.json": `{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-available"}`})
					writeSelectionProfile(t, vault.BasePath(), "codex", "broken", map[string]string{"auth.json": "{"})
					captured, err := vault.CaptureProfileIdentity(authfile.CodexAuthFiles(), "limited")
					if err != nil || captured == nil {
						t.Fatalf("capture attempted identity: %v", err)
					}
					if mutation == "removed" {
						if err := os.Rename(limitedDir, filepath.Join(root, "retained-limited")); err != nil {
							t.Fatal(err)
						}
					} else {
						writeSelectionProfile(t, vault.BasePath(), "codex", "limited", map[string]string{"auth.json": `{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-replacement"}`})
					}
					s := NewSelector(algorithm, nil, nil)
					s.SetVaultPath(vault.BasePath())
					s.SetPolicy(policy)
					var probes [][]string
					refresh := func(_ context.Context, names []string) error {
						probes = append(probes, append([]string(nil), names...))
						return nil
					}
					excluded := []*authfile.AccountIdentity{captured}
					tried := map[string]bool{"limited": true}
					selected, err := s.SelectBackup(context.Background(), vault, "codex", tried, excluded, "alias", refresh)
					if err != nil || selected == nil || selected.Selected != "available" || !reflect.DeepEqual(probes, [][]string{{"available"}}) {
						t.Fatalf("alias reached selection or quota refresh: selected=%+v probes=%v err=%v", selected, probes, err)
					}
					tried["available"] = true
					probes = nil
					selected, err = s.SelectBackup(context.Background(), vault, "codex", tried, excluded, "alias", refresh)
					if err == nil || selected != nil || len(probes) != 0 || !strings.Contains(err.Error(), "broken") {
						t.Fatalf("invalid-only backup lost its failure: selected=%+v probes=%v err=%v", selected, probes, err)
					}
					tried["broken"] = true
					selected, err = s.SelectBackup(context.Background(), vault, "codex", tried, excluded, "alias", refresh)
					if err != nil || selected != nil || len(probes) != 0 {
						t.Fatalf("alias-only inventory consumed another attempt: selected=%+v probes=%v err=%v", selected, probes, err)
					}
				})
			}
		}
	}
}

func TestBackupSelectionRechecksIdentityAfterRefresh(t *testing.T) {
	for _, preferred := range []string{"", "preferred"} {
		t.Run("preferred="+preferred, func(t *testing.T) {
			vault := authfile.NewVault(t.TempDir())
			limited := `{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-limited"}`
			writeSelectionProfile(t, vault.BasePath(), "codex", "limited", map[string]string{"auth.json": limited})
			writeSelectionProfile(t, vault.BasePath(), "codex", "preferred", map[string]string{"auth.json": `{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-original"}`})
			writeSelectionProfile(t, vault.BasePath(), "codex", "replacement", map[string]string{"auth.json": `{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-replacement"}`})
			captured, err := vault.CaptureProfileIdentity(authfile.CodexAuthFiles(), "limited")
			if err != nil || captured == nil {
				t.Fatalf("capture attempted identity: %v", err)
			}
			s := NewSelector(AlgorithmRoundRobin, nil, nil)
			s.SetVaultPath(vault.BasePath())
			var probes [][]string
			selected, err := s.SelectBackup(context.Background(), vault, "codex", map[string]bool{"limited": true}, []*authfile.AccountIdentity{captured}, preferred, func(_ context.Context, names []string) error {
				probes = append(probes, append([]string(nil), names...))
				writeSelectionProfile(t, vault.BasePath(), "codex", "preferred", map[string]string{"auth.json": limited})
				return nil
			})
			wantProbes := [][]string{{"preferred", "replacement"}}
			if preferred != "" {
				wantProbes = [][]string{{"preferred"}, {"replacement"}}
			}
			if err != nil || selected == nil || selected.Selected != "replacement" || !reflect.DeepEqual(probes, wantProbes) {
				t.Fatalf("refreshed alias was accepted: selected=%+v probes=%v err=%v", selected, probes, err)
			}
		})
	}
}

func TestSelectionAccountCooldownFollowsSelectedNativeGrant(t *testing.T) {
	for _, tc := range []struct {
		tool  string
		files func(string, string) map[string]string
	}{
		{"codex", func(key, unused string) map[string]string {
			return map[string]string{"auth.json": fmt.Sprintf(`{"auth_mode":"apikey","OPENAI_API_KEY":%q,"tokens":{"access_token":%q}}`, key, unused)}
		}},
		{"gemini", func(key, unused string) map[string]string {
			return map[string]string{"settings.json": `{"security":{"auth":{"selectedType":"gemini-api-key"}}}`, ".env": "GEMINI_API_KEY=" + key + "\n", "oauth_creds.json": fmt.Sprintf(`{"access_token":%q}`, unused)}
		}},
		{"cursor", func(key, unused string) map[string]string {
			return map[string]string{"auth.json": fmt.Sprintf(`{"apiKey":%q,"accessToken":%q}`, key, unused)}
		}},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			root := t.TempDir()
			vault := authfile.NewVault(filepath.Join(root, "vault"))
			writeSelectionProfile(t, vault.BasePath(), tc.tool, "original", tc.files("synthetic-limited", "unused-one"))
			for _, name := range []string{"alias", ".hidden"} {
				writeSelectionProfile(t, vault.BasePath(), tc.tool, name, tc.files("synthetic-limited", "unused-two"))
			}
			writeSelectionProfile(t, vault.BasePath(), tc.tool, "spare", tc.files("synthetic-spare", "unused-one"))
			files, _ := authfile.GetAuthFileSet(tc.tool)
			account, err := vault.CaptureProfileIdentity(files, "original")
			if err != nil || account == nil {
				t.Fatalf("capture selected native grant: %v", err)
			}
			path := filepath.Join(root, "caam.db")
			db, err := caamdb.OpenAt(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.SetAccountCooldown(tc.tool, "original", time.Now(), time.Hour, "attempted account", account); err != nil {
				t.Fatal(err)
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			db, err = caamdb.OpenAt(path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			// Replacing the selected key must release this name, even if its
			// unused OAuth cache still resembles the denied account.
			writeSelectionProfile(t, vault.BasePath(), tc.tool, "original", tc.files("synthetic-replacement", "unused-one"))
			reset := time.Now().Add(2 * time.Hour)
			usage := map[string]*UsageInfo{}
			for _, name := range []string{"original", "alias", ".hidden", "spare"} {
				usage[name] = &UsageInfo{AvailScore: 50, PrimaryPercent: 50, ResetsAt: &reset}
			}
			for _, algorithm := range []Algorithm{AlgorithmSmart, AlgorithmRandom, AlgorithmRoundRobin} {
				for _, policy := range []Policy{PolicyAvailability, PolicyDrain} {
					s := NewSelector(algorithm, nil, db)
					s.SetVaultPath(vault.BasePath())
					s.SetPolicy(policy)
					s.SetUsageData(usage)
					for _, name := range []string{"alias", ".hidden"} {
						if err := s.CheckExplicit(tc.tool, name); !errors.Is(err, ErrAllProfilesCooling) {
							t.Fatalf("%s/%s admitted account alias %q after reopen: %v", algorithm, policy, name, err)
						}
					}
					if result, err := s.Select(tc.tool, []string{"alias", "original", "spare"}, ""); err != nil || result == nil || result.Selected == "alias" {
						t.Fatalf("%s/%s selected a limited alias: %+v, %v", algorithm, policy, result, err)
					}
					if err := s.CheckExplicit(tc.tool, "original"); err != nil {
						t.Fatalf("%s/%s blocked replacement account: %v", algorithm, policy, err)
					}
				}
			}
			if _, err := db.SetCooldown(tc.tool, "original", time.Now(), time.Hour, "manual restriction"); err != nil {
				t.Fatal(err)
			}
			s := NewSelector(AlgorithmSmart, nil, db)
			s.SetVaultPath(vault.BasePath())
			if err := s.CheckExplicit(tc.tool, "original"); !errors.Is(err, ErrAllProfilesCooling) {
				t.Fatalf("replacement bypassed manual name restriction: %v", err)
			}
			s.SetIgnoreCooldown(true)
			if err := s.CheckExplicit(tc.tool, "original"); err != nil {
				t.Fatalf("explicit cooldown override failed: %v", err)
			}
		})
	}
}

func TestCheckExplicitAccountUsesOnlyTheSuppliedAttempt(t *testing.T) {
	vault := authfile.NewVault(t.TempDir())
	for _, name := range []string{"limited", "live"} {
		writeSelectionProfile(t, vault.BasePath(), "codex", name, map[string]string{"auth.json": fmt.Sprintf(`{"auth_mode":"apikey","OPENAI_API_KEY":%q}`, "synthetic-"+name)})
	}
	limited, err := vault.CaptureProfileIdentity(authfile.CodexAuthFiles(), "limited")
	if err != nil || limited == nil {
		t.Fatalf("capture limited account: %v", err)
	}
	live, err := vault.CaptureProfileIdentity(authfile.CodexAuthFiles(), "live")
	if err != nil || live == nil {
		t.Fatalf("capture live account: %v", err)
	}
	db, err := caamdb.OpenAt(filepath.Join(t.TempDir(), "caam.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.SetAccountCooldown("codex", "limited", time.Now(), time.Hour, "", limited); err != nil {
		t.Fatal(err)
	}
	s := NewSelector(AlgorithmSmart, nil, db)
	s.SetVaultPath(vault.BasePath())
	s.SetProfileHealth(map[string]*health.ProfileHealth{})
	if err := s.CheckExplicitAccount("codex", "limited", live); err != nil {
		t.Fatalf("live replacement inherited saved account deadline: %v", err)
	}
	if err := s.CheckExplicitAccount("codex", "renamed", limited); !errors.Is(err, ErrAllProfilesCooling) {
		t.Fatalf("live denied account escaped under another name: %v", err)
	}
	// A one-call live identity must not alter subsequent isolated checks.
	if err := s.CheckExplicit("codex", "renamed"); err != nil {
		t.Fatalf("live identity leaked into later isolated check: %v", err)
	}
	if err := s.CheckExplicit("codex", "limited"); !errors.Is(err, ErrAllProfilesCooling) {
		t.Fatalf("isolated legacy name deadline was lost: %v", err)
	}
	if _, err := db.SetCooldown("codex", "limited", time.Now(), time.Hour, "manual"); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckExplicitAccount("codex", "limited", live); !errors.Is(err, ErrAllProfilesCooling) {
		t.Fatalf("live identity bypassed manual restriction: %v", err)
	}
}

func TestMeasuredQuotaRejectsChangedSavedCredentialForEverySelection(t *testing.T) {
	const original = `{"access_token":"SYNTHETIC-ORIGINAL","refresh_token":"SYNTHETIC-REFRESH","account_id":"workspace"}`
	for _, mutation := range []struct{ name, credential string }{
		{"renewal", `{"access_token":"SYNTHETIC-RENEWED","refresh_token":"SYNTHETIC-REFRESH","account_id":"workspace"}`},
		{"replacement", `{"access_token":"SYNTHETIC-OTHER","refresh_token":"SYNTHETIC-OTHER-REFRESH","account_id":"other-workspace"}`},
	} {
		for _, algorithm := range []Algorithm{AlgorithmSmart, AlgorithmRandom, AlgorithmRoundRobin} {
			for _, policy := range []Policy{PolicyAvailability, PolicyDrain} {
				for _, force := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s/%s/%s/force=%t", mutation.name, algorithm, policy, force), func(t *testing.T) {
						vault := authfile.NewVault(t.TempDir())
						for _, name := range []string{"changed", ".hidden"} {
							writeSelectionProfile(t, vault.BasePath(), "codex", name, map[string]string{"auth.json": original})
						}
						writeSelectionProfile(t, vault.BasePath(), "codex", "ready", map[string]string{"auth.json": `{"auth_mode":"apikey","OPENAI_API_KEY":"SYNTHETIC-READY"}`})
						measured, err := vault.CaptureProfileIdentity(authfile.CodexAuthFiles(), "changed")
						if err != nil || measured == nil {
							t.Fatalf("capture measured account: %v", err)
						}
						ready, err := vault.CaptureProfileIdentity(authfile.CodexAuthFiles(), "ready")
						if err != nil || ready == nil {
							t.Fatalf("capture ready account: %v", err)
						}
						s := NewSelector(algorithm, nil, nil)
						s.SetVaultPath(vault.BasePath())
						s.SetPolicy(policy)
						s.SetIgnoreCooldown(force)
						s.SetUsageData(map[string]*UsageInfo{
							"changed": {AvailScore: 100, CredentialIdentity: measured},
							".hidden": {AvailScore: 100, CredentialIdentity: measured},
							"ready":   {AvailScore: 50, PrimaryPercent: 50, CredentialIdentity: ready},
						})
						for _, name := range []string{"changed", ".hidden"} {
							writeSelectionProfile(t, vault.BasePath(), "codex", name, map[string]string{"auth.json": mutation.credential})
						}
						if err := s.CheckExplicit("codex", "changed"); err == nil || !strings.Contains(err.Error(), "credential changed since quota measurement") {
							t.Fatalf("explicit selection reused old quota: %v", err)
						}
						if result, err := s.SelectExplicit("codex", ".hidden"); err == nil || result != nil || !strings.Contains(err.Error(), "credential changed since quota measurement") {
							t.Fatalf("hidden explicit selection reused old quota: %+v, %v", result, err)
						}
						if result, err := s.Select("codex", []string{"changed"}, ""); err == nil || result != nil {
							t.Fatalf("singleton selection reused old quota: %+v, %v", result, err)
						}
						result, err := s.Select("codex", []string{"changed", "ready"}, "")
						if err != nil || result == nil || result.Selected != "ready" || !result.QuotaIdentity.SameCredential(ready) {
							t.Fatalf("changed account displaced measured backup: %+v, %v", result, err)
						}
						if !strings.Contains(FormatResult(result), "credential changed since quota measurement") {
							t.Fatal("selection explanation hid the changed quota credential")
						}
						backup, err := s.SelectBackup(context.Background(), vault, "codex", nil, nil, "changed", nil)
						if err != nil || backup == nil || backup.Selected != "ready" || !backup.QuotaIdentity.SameCredential(ready) {
							t.Fatalf("preferred backup reused old quota: %+v, %v", backup, err)
						}
					})
				}
			}
		}
	}
}

func TestSelectedQuotaIdentitySurvivesRefreshAndGuardsActivation(t *testing.T) {
	for _, selection := range []string{"automatic", "explicit-hidden", "backup", "preferred-backup"} {
		t.Run(selection, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("CODEX_HOME", filepath.Join(root, "native"))
			vault := authfile.NewVault(filepath.Join(root, "vault"))
			name := "work"
			if selection == "explicit-hidden" {
				name = ".work"
			}
			const original = `{"auth_mode":"apikey","OPENAI_API_KEY":"SYNTHETIC-MEASURED"}`
			const replacement = `{"auth_mode":"apikey","OPENAI_API_KEY":"SYNTHETIC-REPLACEMENT"}`
			const outgoing = `{"auth_mode":"apikey","OPENAI_API_KEY":"SYNTHETIC-OUTGOING"}`
			writeSelectionProfile(t, vault.BasePath(), "codex", name, map[string]string{"auth.json": original})
			live := filepath.Join(os.Getenv("CODEX_HOME"), "auth.json")
			if err := os.MkdirAll(filepath.Dir(live), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(live, []byte(outgoing), 0600); err != nil {
				t.Fatal(err)
			}
			files := authfile.CodexAuthFiles()
			measured, err := vault.CaptureProfileIdentity(files, name)
			if err != nil || measured == nil {
				t.Fatalf("capture measured account: %v", err)
			}
			s := NewSelector(AlgorithmSmart, nil, nil)
			s.SetVaultPath(vault.BasePath())
			s.SetUsageData(map[string]*UsageInfo{name: {AvailScore: 100, CredentialIdentity: measured}})
			var selected *Result
			switch selection {
			case "automatic":
				selected, err = s.Select("codex", []string{name}, "")
			case "explicit-hidden":
				selected, err = s.SelectExplicit("codex", name)
			case "backup":
				selected, err = s.SelectBackup(context.Background(), vault, "codex", nil, nil, "", nil)
			case "preferred-backup":
				selected, err = s.SelectBackup(context.Background(), vault, "codex", nil, nil, name, nil)
			}
			if err != nil || selected == nil || selected.Selected != name || !selected.QuotaIdentity.SameCredential(measured) {
				t.Fatalf("selection lost measured credential identity: %+v, %v", selected, err)
			}
			// A concurrent next quota refresh may clear eligibility. It cannot
			// clear the already returned activation's required observation.
			s.SetUsageData(map[string]*UsageInfo{})
			writeSelectionProfile(t, vault.BasePath(), "codex", name, map[string]string{"auth.json": replacement})
			result, err := vault.Switch(files, selected.Selected, authfile.SwitchOptions{
				ExpectedIncoming: selected.QuotaIdentity, BackupMode: "always", PreserveOriginal: true,
			})
			if err == nil || !strings.Contains(err.Error(), "incoming credential changed") || result == nil || result.RestoreStarted || result.KeptLive || result.AutoBackup != "" || result.OriginalBackup {
				t.Fatalf("replacement inherited selected quota or caused mutation: %+v, %v", result, err)
			}
			for path, want := range map[string]string{live: outgoing, vault.BackupPath("codex", name, "auth.json"): replacement} {
				data, err := os.ReadFile(path)
				if err != nil || string(data) != want {
					t.Fatalf("rejected quota-bound activation changed credentials: %v", err)
				}
			}
			if profiles, err := vault.List("codex"); err != nil || !reflect.DeepEqual(profiles, []string{name}) {
				t.Fatalf("rejected quota-bound activation created backups: %v, %v", profiles, err)
			}
		})
	}
}

func TestBoundQuotaChecksOnlyTheSuppliedLiveCredential(t *testing.T) {
	vault := authfile.NewVault(t.TempDir())
	for _, name := range []string{"measured", "other"} {
		writeSelectionProfile(t, vault.BasePath(), "codex", name, map[string]string{"auth.json": fmt.Sprintf(`{"auth_mode":"apikey","OPENAI_API_KEY":%q}`, "SYNTHETIC-"+name)})
	}
	measured, err := vault.CaptureProfileIdentity(authfile.CodexAuthFiles(), "measured")
	if err != nil || measured == nil {
		t.Fatalf("capture measured credential: %v", err)
	}
	other, err := vault.CaptureProfileIdentity(authfile.CodexAuthFiles(), "other")
	if err != nil || other == nil {
		t.Fatalf("capture another credential: %v", err)
	}
	s := NewSelector(AlgorithmSmart, nil, nil)
	s.SetVaultPath(vault.BasePath())
	s.SetProfileHealth(map[string]*health.ProfileHealth{"measured": {}})
	s.SetUsageData(map[string]*UsageInfo{"measured": {AvailScore: 100, CredentialIdentity: measured}})
	if err := s.CheckExplicitAccount("codex", "measured", measured); err != nil {
		t.Fatalf("actual measured live account was rejected: %v", err)
	}
	if err := s.CheckExplicitAccount("codex", "measured", other); err == nil || !strings.Contains(err.Error(), "credential changed since quota measurement") {
		t.Fatalf("live replacement borrowed the saved account's quota: %v", err)
	}
	if err := s.CheckExplicit("codex", "measured"); err == nil {
		t.Fatal("unknown isolated identity borrowed a previous live observation or same-named vault identity")
	}
	s.SetUsageData(map[string]*UsageInfo{"measured": {AvailScore: 100}})
	if err := s.CheckExplicitAccount("codex", "measured", other); err != nil {
		t.Fatalf("unbound internal quota caller lost compatibility: %v", err)
	}
}

func TestNativeSelectionKeepsQuotaAndSavedEligibilitySeparate(t *testing.T) {
	root := t.TempDir()
	t.Setenv("CODEX_HOME", filepath.Join(root, "native"))
	if err := os.MkdirAll(os.Getenv("CODEX_HOME"), 0700); err != nil {
		t.Fatal(err)
	}
	vault := authfile.NewVault(filepath.Join(root, "vault"))
	for _, name := range []string{"current", "other"} {
		writeSelectionProfile(t, vault.BasePath(), "codex", name, map[string]string{
			"auth.json": fmt.Sprintf(`{"auth_mode":"apikey","OPENAI_API_KEY":%q}`, "SYNTHETIC-"+name),
		})
	}
	fileSet := authfile.CodexAuthFiles()
	current, err := vault.CaptureProfileIdentity(fileSet, "current")
	if err != nil || current == nil {
		t.Fatalf("capture current credential: %v", err)
	}
	other, err := vault.CaptureProfileIdentity(fileSet, "other")
	if err != nil || other == nil {
		t.Fatalf("capture other credential: %v", err)
	}
	nativePath := filepath.Join(os.Getenv("CODEX_HOME"), "auth.json")
	if err := os.WriteFile(nativePath, []byte(`{"auth_mode":"apikey","OPENAI_API_KEY":"SYNTHETIC-current"}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, algorithm := range []Algorithm{AlgorithmSmart, AlgorithmRoundRobin, AlgorithmRandom} {
		for _, policy := range []Policy{PolicyAvailability, PolicyDrain} {
			s := NewSelector(algorithm, nil, nil)
			s.SetVaultPath(vault.BasePath())
			s.SetPolicy(policy)
			s.SetUsageData(map[string]*UsageInfo{"current": {AvailScore: 100, CredentialIdentity: other}})
			if selected, err := s.SelectNative(context.Background(), fileSet, "current"); selected != nil || err == nil || !strings.Contains(err.Error(), "credential changed since quota measurement") {
				t.Fatalf("%s/%s accepted another credential's quota: selected=%+v err=%v", algorithm, policy, selected, err)
			}
			s.SetUsageData(map[string]*UsageInfo{"current": {AvailScore: 100, CredentialIdentity: current}})
			selected, err := s.SelectNative(context.Background(), fileSet, "current")
			if err != nil || selected == nil || !current.SameCredential(selected.Identity) {
				t.Fatalf("%s/%s rejected measured native login: selected=%+v err=%v", algorithm, policy, selected, err)
			}
			if err := selected.Snapshot.CheckUnchanged(fileSet); err != nil {
				t.Fatal(err)
			}
			if s.profileHealth != nil {
				t.Fatal("native health escaped into later saved-profile checks")
			}
			if selected, err := s.SelectNative(context.Background(), fileSet, "other"); selected != nil || err == nil || !strings.Contains(err.Error(), "profile changed") {
				t.Fatalf("native login was attributed to another saved name: selected=%+v err=%v", selected, err)
			}
		}
	}
	s := NewSelector(AlgorithmSmart, nil, nil)
	s.SetVaultPath(vault.BasePath())
	if _, err := s.SelectNative(context.Background(), fileSet, "current"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vault.BackupPath("codex", "current", "auth.json"), []byte(`{"auth_mode":"apikey"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckExplicit("codex", "current"); err == nil {
		t.Fatal("a prior native selection bypassed saved credential validation")
	}
}
