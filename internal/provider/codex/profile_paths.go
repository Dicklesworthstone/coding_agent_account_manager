package codex

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/codexconfig"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
)

// Full profiles own their Codex home. Older adopted profiles may point the
// entire directory at the host, so check it before changing either store.
func checkProfileMCPPaths(prof *profile.Profile) error {
	if prof == nil || prof.BasePath == "" {
		return errors.New("missing isolated Codex profile directory")
	}
	home := prof.CodexHomePath()
	dirs := []string{prof.BasePath, home}
	for _, name := range codexconfig.PrivateDirs() {
		dirs = append(dirs, filepath.Join(home, name))
	}
	names := []string{"config.toml", "auth.json", ".credentials.json"}
	for _, dir := range dirs {
		info, err := os.Lstat(dir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return fmt.Errorf("isolated Codex profile requires a private directory at %s", dir)
		}
	}
	entries, err := os.ReadDir(home)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, entry := range entries {
		if codexconfig.IsSQLiteMigrationDir(entry.Name()) && !entry.IsDir() {
			return fmt.Errorf("isolated Codex profile requires a private directory at %s", filepath.Join(home, entry.Name()))
		}
		if codexconfig.IsSQLiteStateFile(entry.Name()) {
			names = append(names, entry.Name())
		}
	}
	for _, name := range names {
		path := filepath.Join(home, name)
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if err := authfile.CheckSingleFileLink(path, info); err != nil {
			if codexconfig.IsSQLiteStateFile(name) && errors.Is(err, os.ErrNotExist) {
				continue // A running SQLite connection can retire its own sidecar.
			}
			return err
		}
	}
	return nil
}
