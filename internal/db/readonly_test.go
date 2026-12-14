package db

import (
	"bytes"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOpenReadOnlyAtDoesNotCreateOrRepairDatabase(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "absent", "caam.db")
	if database, err := OpenReadOnlyAt(missing); err == nil || database != nil {
		t.Fatal("read-only open accepted a missing database")
	}
	if _, err := os.Stat(filepath.Dir(missing)); !os.IsNotExist(err) {
		t.Fatal("read-only open created a missing directory")
	}
	corrupt := filepath.Join(dir, "corrupt.db")
	contents := []byte("synthetic corrupt database that must remain untouched")
	if err := os.WriteFile(corrupt, contents, 0600); err != nil {
		t.Fatal(err)
	}
	if database, err := OpenReadOnlyAt(corrupt); err == nil {
		if _, queryErr := database.ActiveCooldown("agy", "work", time.Now()); queryErr == nil {
			t.Error("corrupt database unexpectedly accepted a cooldown query")
		}
		_ = database.Close()
	}
	after, err := os.ReadFile(corrupt)
	if err != nil || !bytes.Equal(after, contents) {
		t.Fatal("read-only open repaired or replaced a corrupt database")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "corrupt.db" {
		t.Fatal("read-only open created or renamed database files")
	}
}

func TestOpenReadOnlyAtReadsCooldownAndRejectsWrites(t *testing.T) {
	dir := t.TempDir()
	seed := filepath.Join(dir, "history.db")
	path := filepath.Join(dir, "history # with spaces.db")
	writable, err := OpenAt(seed)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if _, err := writable.SetCooldown("agy", "work", now, 104*time.Hour, "synthetic quota"); err != nil {
		t.Fatal(err)
	}
	if err := writable.Close(); err != nil {
		t.Fatal(err)
	}
	// OpenAt's legacy DSN does not escape fragments. Move a closed fixture
	// so this regression exercises the read-only opener's actual filename.
	if err := os.Rename(seed, path); err != nil {
		t.Fatal(err)
	}
	readOnly, err := OpenReadOnlyAt(path)
	if err != nil {
		t.Fatal(err)
	}
	defer readOnly.Close()
	cooldown, err := readOnly.ActiveCooldown("agy", "work", now)
	if err != nil || cooldown == nil || !cooldown.CooldownUntil.Equal(now.Add(104*time.Hour)) {
		t.Fatalf("read-only cooldown lookup failed: %+v, %v", cooldown, err)
	}
	if _, err := readOnly.SetCooldown("agy", "work", now, time.Hour, "must not write"); err == nil {
		t.Fatal("read-only connection accepted a write")
	}
}

func TestOpenReadOnlyAtDSNPreservesDriveAndEscapesFilename(t *testing.T) {
	for _, tc := range []struct{ path, wantPath, wantURI string }{
		{"C:/Users/agent name/caam#data.db", "/C:/Users/agent name/caam#data.db", "file:///C:/Users/agent%20name/caam%23data.db?mode=ro"},
		{"/tmp/caam#data.db", "/tmp/caam#data.db", "file:///tmp/caam%23data.db?mode=ro"},
		{"//server/share/caam.db", "//server/share/caam.db", "file:////server/share/caam.db?mode=ro"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			got := readOnlyDSN(tc.path)
			parsed, err := url.Parse(got)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.wantURI || parsed.Scheme != "file" || parsed.Host != "" || parsed.Path != tc.wantPath || parsed.Fragment != "" || parsed.Query().Get("mode") != "ro" {
				t.Fatalf("database URI changed the filename or authority: got %q, want %q", got, tc.wantURI)
			}
		})
	}
}

func TestOpenReadOnlyAtRejectsConcurrentCooldownWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.db")
	writer, err := OpenAt(path)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	now := time.Now().UTC().Truncate(time.Second)
	if _, err := writer.SetCooldown("agy", "work", now, time.Hour, "first"); err != nil {
		t.Fatal(err)
	}
	view, err := OpenReadOnlyAt(path)
	if err != nil {
		t.Fatal(err)
	}
	defer view.Close()
	row, err := view.ActiveCooldown("agy", "work", now)
	if err != nil || row == nil || !row.CooldownUntil.Equal(now.Add(time.Hour)) {
		t.Fatalf("WAL cooldown failed: %+v, %v", row, err)
	}
	if err := view.CheckReadOnlyView(); err != nil {
		t.Fatal(err)
	}
	if _, err := view.SetCooldown("agy", "work", now, time.Hour, "must not write"); err == nil {
		t.Fatal("WAL inspection accepted a write")
	}
	if _, err := writer.SetCooldown("agy", "work", now, 2*time.Hour, "second"); err != nil {
		t.Fatal(err)
	}
	if err := view.CheckReadOnlyView(); err == nil {
		t.Fatal("a concurrent WAL commit did not invalidate the old cooldown")
	}
}

func TestOpenReadOnlyAtRejectsNewWALAndUnsafeJournals(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.db")
	seed, err := OpenAt(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := seed.Close(); err != nil {
		t.Fatal(err)
	}
	view, err := OpenReadOnlyAt(path)
	if err != nil {
		t.Fatal(err)
	}
	defer view.Close()
	if err := view.CheckReadOnlyView(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+"-wal", []byte("new WAL"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := view.CheckReadOnlyView(); err == nil {
		t.Fatal("inspection ignored a newly created WAL")
	}
	if err := os.WriteFile(path+"-journal", []byte("pending rollback"), 0600); err != nil {
		t.Fatal(err)
	}
	if database, err := OpenReadOnlyAt(path); err == nil || database != nil {
		t.Fatal("inspection bypassed a possible pending rollback")
	}
}
