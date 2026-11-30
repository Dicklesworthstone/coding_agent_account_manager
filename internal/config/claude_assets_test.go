package config

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/claudeassets"
)

func TestClaudeSharedItemsDefaultPrivateAndSurviveUnrelatedSaves(t *testing.T) {
	t.Setenv("CAAM_HOME", t.TempDir())
	cfg, err := Load()
	if err != nil || len(cfg.Claude.SharedItems) != 0 {
		t.Fatalf("shared assets were enabled by default: %+v, %v", cfg, err)
	}
	cfg.Claude.SharedItems = []string{"skills", "styles"}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load()
	if err != nil {
		t.Fatal(err)
	}
	cfg.AddAlias("claude", "work", "w")
	cfg.SetDefault("claude", "work")
	cfg.CreateWorkspace("office", map[string]string{"claude": "work"})
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	got, err := Load()
	if err != nil || !reflect.DeepEqual(got.Claude.SharedItems, []string{"skills", "styles"}) {
		t.Fatalf("unrelated save changed shared-items policy: %+v, %v", got, err)
	}
}

func TestClaudeSharedItemsRejectUnsafeSaveAndLoad(t *testing.T) {
	for _, name := range []string{"projects", "auth.json", "../skills", "skills/../history", "unknown"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("CAAM_HOME", t.TempDir())
			cfg := DefaultConfig()
			if err := cfg.Save(); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(ConfigPath())
			if err != nil {
				t.Fatal(err)
			}
			cfg.Claude = claudeassets.Policy{SharedItems: []string{name}}
			if err := cfg.Save(); err == nil {
				t.Fatal("saved an unsafe shared item")
			}
			after, err := os.ReadFile(ConfigPath())
			if err != nil || !bytes.Equal(before, after) {
				t.Fatalf("rejected save changed config: %v", err)
			}
		})
	}
	t.Setenv("CAAM_HOME", t.TempDir())
	if err := os.MkdirAll(filepath.Dir(ConfigPath()), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ConfigPath(), []byte(`{"claude":{"shared_items":["projects"]}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(); err == nil {
		t.Fatal("loaded unsafe shared-items policy")
	}
}
