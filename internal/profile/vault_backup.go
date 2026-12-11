package profile

import (
	"fmt"
	"strings"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
)

// BackupToVault bridges a registered isolated profile to a new vault
// snapshot. The snapshot reader validates the registration and credentials
// together under the mutation lock, so no preliminary identity read is needed.
func (s *Store) BackupToVault(vault *authfile.Vault, tool, name, target string) error {
	if vault == nil {
		return fmt.Errorf("vault is required")
	}
	var backup func(string, string) error
	switch tool {
	case "claude":
		backup = vault.BackupIsolatedClaude
	case "codex":
		backup = vault.BackupIsolatedCodex
	case "gemini":
		backup = vault.BackupIsolatedGemini
	case "agy":
		backup = vault.BackupIsolatedAgy
	case "grok":
		backup = vault.BackupIsolatedGrok
	case "cursor":
		backup = vault.BackupIsolatedCursor
	default:
		return fmt.Errorf("isolated-to-vault backup supports claude, codex, gemini, agy, grok and cursor")
	}
	return s.withVaultBackupSource(tool, name, func(root string) error {
		return backup(root, target)
	})
}

// withVaultBackupSource holds the existing cross-process mutation lock for the
// entire capture and publication, not just its final source check. Profile
// launches, forced imports, deletion and cloning take this same lock. Without
// it, a managed writer could start after the last optimistic check and before
// publication, leaving a new vault snapshot with an already-rotated grant.
//
// The lock is outside the source profile; do not create/remove its session lock
// or clear a stale one. The snapshot reader still checks native writers that
// do not participate in CAAM's locking protocol.
func (s *Store) withVaultBackupSource(tool, name string, backup func(string) error) error {
	if s == nil || strings.TrimSpace(s.basePath) == "" {
		return fmt.Errorf("profile store base path is empty")
	}
	name, err := validateStoreSegment("name", name)
	if err != nil {
		return err
	}
	unlock, err := s.lockMutation(tool, name)
	if err != nil {
		return fmt.Errorf("hold isolated backup source: %w", err)
	}
	defer unlock()
	return backup(s.ProfilePath(tool, name))
}
