package codex

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
)

func TestIsolatedCodexRejectsSharedStateBeforeWriting(t *testing.T) {
	for _, name := range []string{"codex_home", "app-server-control", "app-server-daemon", "ipc", "mcp-oauth-locks", "db-backups", "secrets", ".credentials.json", "auth.json", "config.toml", "state_5.sqlite", "goals_1.sqlite-wal"} {
		t.Run(name, func(t *testing.T) {
			prof := &profile.Profile{Provider: "codex", Name: "work", BasePath: t.TempDir()}
			host := t.TempDir()
			home := prof.CodexHomePath()
			path := home
			if name != "codex_home" {
				if err := os.Mkdir(home, 0700); err != nil {
					t.Fatal(err)
				}
				path = filepath.Join(home, name)
			}
			hostConfig := filepath.Join(host, "config.toml")
			const original = "model = 'host'\n"
			if err := os.WriteFile(hostConfig, []byte(original), 0600); err != nil {
				t.Fatal(err)
			}
			var err error
			switch name {
			case "auth.json", ".credentials.json", "goals_1.sqlite-wal":
				err = os.Link(hostConfig, path)
			case "config.toml", "state_5.sqlite":
				err = os.Symlink(hostConfig, path)
			default:
				err = os.Symlink(host, path)
			}
			if err != nil {
				t.Fatal(err)
			}
			p := New()
			if err := p.PrepareRun(context.Background(), prof); err == nil {
				t.Fatal("run accepted shared profile state")
			}
			if err := p.CheckProfileCredentialStore(prof); err == nil {
				t.Fatal("environment export accepted shared profile state")
			}
			if err := p.PrepareProfile(context.Background(), prof); err == nil {
				t.Fatal("setup accepted shared profile state")
			}
			source := filepath.Join(t.TempDir(), "auth.json")
			if err := os.WriteFile(source, []byte(`{"OPENAI_API_KEY":"test-key"}`), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := p.ImportAuth(context.Background(), source, prof); err == nil {
				t.Fatal("import accepted shared profile state")
			}
			if data, err := os.ReadFile(hostConfig); err != nil || string(data) != original {
				t.Fatal("host configuration changed")
			}
		})
	}
}
