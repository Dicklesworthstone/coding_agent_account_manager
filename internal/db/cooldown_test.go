package db

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
)

func cooldownAccount(t *testing.T, body string) *authfile.AccountIdentity {
	t.Helper()
	vault := authfile.NewVault(t.TempDir())
	path := vault.BackupPath("codex", "fixture", "auth.json")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	account, err := vault.CaptureProfileIdentity(authfile.CodexAuthFiles(), "fixture")
	if err != nil || account == nil {
		t.Fatalf("capture cooldown account: %v", err)
	}
	return account
}

func TestAccountCooldownSurvivesAliasesReplacementAndReopen(t *testing.T) {
	account := cooldownAccount(t, `{"access_token":"SYNTHETIC-ORIGINAL","refresh_token":"SYNTHETIC-REFRESH","account_id":"SYNTHETIC-WORKSPACE"}`)
	renewed := cooldownAccount(t, `{"access_token":"SYNTHETIC-RENEWED","refresh_token":"SYNTHETIC-REFRESH","account_id":"SYNTHETIC-WORKSPACE"}`)
	replacement := cooldownAccount(t, `{"access_token":"SYNTHETIC-OTHER","refresh_token":"SYNTHETIC-OTHER-REFRESH","account_id":"SYNTHETIC-OTHER-WORKSPACE"}`)
	path := filepath.Join(t.TempDir(), "caam.db")
	d, err := OpenAt(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if _, err := d.SetAccountCooldown("codex", "original", now, 3*time.Hour, "automatic", account); err != nil {
		t.Fatal(err)
	}
	// A later short event must not erase a previously observed long deadline.
	if _, err := d.SetAccountCooldown("codex", "renamed", now, time.Minute, "later packet", renewed); err != nil {
		t.Fatal(err)
	}
	var persisted string
	if err := d.Conn().QueryRow(`SELECT account_identity FROM limit_events ORDER BY id LIMIT 1`).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(persisted, "SYNTHETIC") || strings.Contains(persisted, "automatic") {
		t.Fatal("cooldown persistence retained a raw credential or label")
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	d, err = OpenAt(path)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for _, name := range []string{"original", "renamed", "duplicate", ".hidden"} {
		for _, id := range []*authfile.AccountIdentity{account, renewed} {
			event, err := d.ActiveCooldownForAccount("codex", name, id, now)
			if err != nil || event == nil || !event.CooldownUntil.Equal(now.Add(3*time.Hour)) {
				t.Fatalf("account cooldown lost under %q after reopen: %+v, %v", name, event, err)
			}
		}
	}
	if event, err := d.ActiveCooldownForAccount("codex", "original", replacement, now); err != nil || event != nil {
		t.Fatalf("another account inherited the original name's cooldown: %+v, %v", event, err)
	}
	if _, err := d.SetCooldown("codex", "original", now, 4*time.Hour, "manual restriction"); err != nil {
		t.Fatal(err)
	}
	if event, err := d.ActiveCooldownForAccount("codex", "original", replacement, now); err != nil || event == nil || !event.CooldownUntil.Equal(now.Add(4*time.Hour)) {
		t.Fatalf("explicit name restriction was bypassed: %+v, %v", event, err)
	}
	if event, err := d.ActiveCooldownForAccount("codex", "unrelated-name", replacement, now); err != nil || event != nil {
		t.Fatalf("manual restriction leaked to another name: %+v, %v", event, err)
	}
	if event, err := d.ActiveCooldownForAccount("codex", "renamed", account, now.Add(5*time.Hour)); err != nil || event != nil {
		t.Fatalf("expired account cooldown remained active: %+v, %v", event, err)
	}
}

func TestAccountCooldownRejectsCorruptIdentityAndProviderMismatch(t *testing.T) {
	d, err := OpenAt(filepath.Join(t.TempDir(), "caam.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	account := cooldownAccount(t, `{"access_token":"synthetic-access"}`)
	now := time.Now()
	if _, err := d.SetAccountCooldown("claude", "work", now, time.Hour, "", account); err == nil {
		t.Fatal("persisted account crossed providers")
	}
	if _, err := d.SetAccountCooldown("codex", "work", now, time.Hour, "", account); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Conn().Exec(`UPDATE limit_events SET account_identity = ?`, `{"token":"SYNTHETIC-PRIVATE"}`); err != nil {
		t.Fatal(err)
	}
	if event, err := d.ActiveCooldownForAccount("codex", "alias", account, now); err == nil || event != nil || strings.Contains(err.Error(), "SYNTHETIC") {
		t.Fatalf("corrupt history established availability or leaked contents: %+v, %v", event, err)
	}
}

func TestAccountCooldownReadsLegacyDatabaseWithoutMigrating(t *testing.T) {
	for _, version := range []int{2, 3} {
		t.Run(string(rune('0'+version)), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "legacy.db")
			conn, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Exec(`CREATE TABLE schema_version (version INTEGER NOT NULL)`); err != nil {
				t.Fatal(err)
			}
			for _, migration := range migrations {
				if migration.Version > version {
					break
				}
				if _, err := conn.Exec(migration.Up); err != nil {
					t.Fatal(err)
				}
				if _, err := conn.Exec(`INSERT INTO schema_version(version) VALUES (?)`, migration.Version); err != nil {
					t.Fatal(err)
				}
			}
			now := time.Now().UTC().Truncate(time.Second)
			if _, err := conn.Exec(`INSERT INTO limit_events(provider, profile_name, hit_at, cooldown_until) VALUES (?, ?, ?, ?)`, "codex", "work", formatSQLiteTime(now), formatSQLiteTime(now.Add(time.Hour))); err != nil {
				t.Fatal(err)
			}
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			account := cooldownAccount(t, `{"access_token":"synthetic-access"}`)
			readOnly, err := OpenReadOnlyAt(path)
			if err != nil {
				t.Fatal(err)
			}
			if event, err := readOnly.ActiveCooldownForAccount("codex", "work", account, now); err != nil || event == nil {
				t.Fatalf("legacy name cooldown missing: %+v, %v", event, err)
			}
			if got, err := currentSchemaVersion(readOnly.Conn()); err != nil || got != version {
				t.Fatalf("read-only lookup changed schema: version=%d, err=%v", got, err)
			}
			if err := readOnly.Close(); err != nil {
				t.Fatal(err)
			}
			upgraded, err := OpenAt(path)
			if err != nil {
				t.Fatal(err)
			}
			defer upgraded.Close()
			if _, err := upgraded.SetAccountCooldown("codex", "work", now, 2*time.Hour, "", account); err != nil {
				t.Fatal(err)
			}
			if event, err := upgraded.ActiveCooldownForAccount("codex", "renamed", account, now); err != nil || event == nil || !event.CooldownUntil.Equal(now.Add(2*time.Hour)) {
				t.Fatalf("upgraded account cooldown missing: %+v, %v", event, err)
			}
		})
	}
}

func TestCooldown_SetAndQueryActive(t *testing.T) {
	tmpDir := t.TempDir()
	d, err := OpenAt(filepath.Join(tmpDir, "caam.db"))
	if err != nil {
		t.Fatalf("OpenAt() error = %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	now := time.Now().UTC().Truncate(time.Second)
	hitAt := now.Add(-5 * time.Minute)

	created, err := d.SetCooldown("claude", "work", hitAt, 60*time.Minute, "rate limit")
	if err != nil {
		t.Fatalf("SetCooldown() error = %v", err)
	}
	if created.Provider != "claude" || created.ProfileName != "work" {
		t.Fatalf("created provider/profile = %s/%s, want claude/work", created.Provider, created.ProfileName)
	}
	if !created.HitAt.Equal(hitAt) {
		t.Fatalf("created hitAt = %s, want %s", created.HitAt, hitAt)
	}
	if !created.CooldownUntil.Equal(hitAt.Add(60 * time.Minute)) {
		t.Fatalf("created cooldownUntil = %s, want %s", created.CooldownUntil, hitAt.Add(60*time.Minute))
	}

	active, err := d.ActiveCooldown("claude", "work", now)
	if err != nil {
		t.Fatalf("ActiveCooldown() error = %v", err)
	}
	if active == nil {
		t.Fatalf("ActiveCooldown() = nil, want event")
	}
	if !active.HitAt.Equal(hitAt) {
		t.Fatalf("active hitAt = %s, want %s", active.HitAt, hitAt)
	}
	if !active.CooldownUntil.Equal(hitAt.Add(60 * time.Minute)) {
		t.Fatalf("active cooldownUntil = %s, want %s", active.CooldownUntil, hitAt.Add(60*time.Minute))
	}
	if active.Notes != "rate limit" {
		t.Fatalf("active notes = %q, want %q", active.Notes, "rate limit")
	}

	expired, err := d.ActiveCooldown("claude", "work", now.Add(2*time.Hour))
	if err != nil {
		t.Fatalf("ActiveCooldown(expired) error = %v", err)
	}
	if expired != nil {
		t.Fatalf("ActiveCooldown(expired) = %+v, want nil", expired)
	}
}

func TestCooldown_ListActive_ReturnsLatestPerProfile(t *testing.T) {
	tmpDir := t.TempDir()
	d, err := OpenAt(filepath.Join(tmpDir, "caam.db"))
	if err != nil {
		t.Fatalf("OpenAt() error = %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	now := time.Now().UTC().Truncate(time.Second)

	// Older hit, shorter cooldown.
	_, err = d.SetCooldown("codex", "main", now.Add(-30*time.Minute), 45*time.Minute, "")
	if err != nil {
		t.Fatalf("SetCooldown(older) error = %v", err)
	}
	// Newer hit, longer cooldown (should win).
	_, err = d.SetCooldown("codex", "main", now.Add(-10*time.Minute), 90*time.Minute, "extended")
	if err != nil {
		t.Fatalf("SetCooldown(newer) error = %v", err)
	}
	// Another provider/profile.
	_, err = d.SetCooldown("claude", "work", now.Add(-5*time.Minute), 60*time.Minute, "")
	if err != nil {
		t.Fatalf("SetCooldown(claude) error = %v", err)
	}

	list, err := d.ListActiveCooldowns(now)
	if err != nil {
		t.Fatalf("ListActiveCooldowns() error = %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("ListActiveCooldowns() len = %d, want 2", len(list))
	}

	var gotCodex, gotClaude *CooldownEvent
	for i := range list {
		ev := &list[i]
		switch ev.Provider + "/" + ev.ProfileName {
		case "codex/main":
			gotCodex = ev
		case "claude/work":
			gotClaude = ev
		}
	}
	if gotCodex == nil {
		t.Fatalf("ListActiveCooldowns missing codex/main: %+v", list)
	}
	if gotCodex.Notes != "extended" {
		t.Fatalf("codex/main notes = %q, want %q", gotCodex.Notes, "extended")
	}
	if !gotCodex.CooldownUntil.Equal(now.Add(-10 * time.Minute).Add(90 * time.Minute)) {
		t.Fatalf("codex/main cooldownUntil = %s, want %s", gotCodex.CooldownUntil, now.Add(-10*time.Minute).Add(90*time.Minute))
	}
	if gotClaude == nil {
		t.Fatalf("ListActiveCooldowns missing claude/work: %+v", list)
	}
}

func TestCooldown_Clear(t *testing.T) {
	tmpDir := t.TempDir()
	d, err := OpenAt(filepath.Join(tmpDir, "caam.db"))
	if err != nil {
		t.Fatalf("OpenAt() error = %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	now := time.Now().UTC().Truncate(time.Second)
	_, err = d.SetCooldown("claude", "work", now, 60*time.Minute, "")
	if err != nil {
		t.Fatalf("SetCooldown() error = %v", err)
	}
	_, err = d.SetCooldown("codex", "main", now, 60*time.Minute, "")
	if err != nil {
		t.Fatalf("SetCooldown() error = %v", err)
	}

	deleted, err := d.ClearCooldown("claude", "work")
	if err != nil {
		t.Fatalf("ClearCooldown() error = %v", err)
	}
	if deleted == 0 {
		t.Fatalf("ClearCooldown() deleted = %d, want > 0", deleted)
	}

	// codex/main should remain.
	list, err := d.ListActiveCooldowns(now)
	if err != nil {
		t.Fatalf("ListActiveCooldowns() error = %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("ListActiveCooldowns() len = %d, want 1", len(list))
	}
	if list[0].Provider != "codex" || list[0].ProfileName != "main" {
		t.Fatalf("remaining cooldown = %s/%s, want codex/main", list[0].Provider, list[0].ProfileName)
	}

	allDeleted, err := d.ClearAllCooldowns()
	if err != nil {
		t.Fatalf("ClearAllCooldowns() error = %v", err)
	}
	if allDeleted == 0 {
		t.Fatalf("ClearAllCooldowns() deleted = %d, want > 0", allDeleted)
	}
}
