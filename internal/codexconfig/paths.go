package codexconfig

import (
	"regexp"
	"strings"
)

// Codex versions its runtime databases independently. A WAL or rollback journal
// belongs to the same account as its database, even when the database is absent.
var runtimeDatabase = regexp.MustCompile(`^(state|logs|goals|memories|memories_v2|queue|thread_history)_[0-9]+\.sqlite$`)

// IsSQLiteStateFile recognizes Codex's runtime databases, SQLite sidecars, and
// the directory-wide lock used during NFS journal migration.
func IsSQLiteStateFile(name string) bool {
	name = strings.ToLower(name)
	if name == ".codex-nfs-migration.lock" {
		return true
	}
	base, suffix, found := strings.Cut(name, "-")
	return (!found || suffix == "wal" || suffix == "shm" || suffix == "journal") && runtimeDatabase.MatchString(base)
}

// IsSQLiteMigrationDir recognizes Codex's per-database WAL recovery copies.
func IsSQLiteMigrationDir(name string) bool {
	base, found := strings.CutSuffix(strings.ToLower(name), "_wal_migration_backup")
	return found && runtimeDatabase.MatchString(base)
}

// RuntimeDirs are top-level CODEX_HOME directories owned by a running
// instance, including backups made during SQLite recovery.
func RuntimeDirs() []string {
	return []string{"app-server-control", "app-server-daemon", "ipc", "mcp-oauth-locks", "db-backups"}
}

// PrivateDirs includes the encrypted credential store as well as runtime state.
func PrivateDirs() []string {
	return append(RuntimeDirs(), "secrets")
}
