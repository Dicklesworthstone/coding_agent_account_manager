package claudeassets

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func assetFixture(t *testing.T) (string, []string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("CAAM_HOME", filepath.Join(t.TempDir(), "caam"))
	t.Setenv("CAAM_SHALLOW_HOMES_DIR", "")
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, ".local", "share"))
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0700); err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	dirs := []string{filepath.Join(base, "legacy"), filepath.Join(base, "native")}
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	return home, dirs
}

func assetFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func assetLink(t *testing.T, source, destination string) {
	t.Helper()
	if err := os.Symlink(source, destination); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink permission unavailable: %v", err)
		}
		t.Fatal(err)
	}
}

func assertAssetFile(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || string(got) != want {
		t.Fatalf("%s = %q, %v; want %q", path, got, err, want)
	}
}

func TestPolicyRejectsAccountStateAndPaths(t *testing.T) {
	for _, name := range []string{
		"projects", "history", "history.jsonl", "sessions", "logs",
		".credentials.json", ".credentials.lock", ".claude.json", "auth.json",
		".caam-identity.json", "settings.json", "../skills", "skills/../projects",
		"/skills", "skills/child", "Skills", "",
	} {
		t.Run(name, func(t *testing.T) {
			if err := (Policy{SharedItems: []string{name}}).Validate(); err == nil {
				t.Fatalf("accepted forbidden item %q", name)
			}
		})
	}
	if err := (Policy{SharedItems: []string{"skills", "skills"}}).Validate(); err == nil {
		t.Fatal("accepted duplicate item")
	}
	if err := (Policy{}).Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (Policy{SharedItems: AllowedItems()}).Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestDefaultPrivateAndExplicitSharingBacksUpBothDirectories(t *testing.T) {
	home, dirs := assetFixture(t)
	for _, name := range AllowedItems() {
		assetFile(t, filepath.Join(home, ".claude", name, "marker"), "host "+name)
	}
	for _, dir := range dirs {
		assetFile(t, filepath.Join(dir, "commands", "local"), "profile commands")
		assetFile(t, filepath.Join(dir, ".credentials.json"), "private credentials")
	}
	if _, err := Reconcile(home, dirs, Policy{}); err != nil {
		t.Fatal(err)
	}
	for _, dir := range dirs {
		if _, err := os.Lstat(filepath.Join(dir, "skills")); !os.IsNotExist(err) {
			t.Fatalf("default policy shared skills: %v", err)
		}
		assertAssetFile(t, filepath.Join(dir, "commands", "local"), "profile commands")
	}
	events, err := Reconcile(home, dirs, Policy{SharedItems: AllowedItems()})
	if err != nil {
		t.Fatal(err)
	}
	backups := 0
	for _, event := range events {
		if event.Item == "commands" && event.Backup != "" {
			backups++
			assertAssetFile(t, filepath.Join(event.Backup, "local"), "profile commands")
		}
	}
	if backups != 2 {
		t.Fatalf("expected both conflict backups, got %d", backups)
	}
	for _, dir := range dirs {
		for _, name := range AllowedItems() {
			target, err := os.Readlink(filepath.Join(dir, name))
			if err != nil || target != filepath.Join(home, ".claude", name) {
				t.Fatalf("%s/%s linked to %q: %v", dir, name, target, err)
			}
		}
		assertAssetFile(t, filepath.Join(dir, ".credentials.json"), "private credentials")
	}
	events, err = Reconcile(home, dirs, Policy{SharedItems: AllowedItems()})
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range events {
		if event.Action != "unchanged" || event.Backup != "" {
			t.Fatalf("repeat reconciliation mutated an item: %+v", event)
		}
	}
}

func TestRemovalMaterializesPrivateCopiesIncludingAbsoluteInternalLinks(t *testing.T) {
	home, dirs := assetFixture(t)
	source := filepath.Join(home, ".claude", "skills")
	assetFile(t, filepath.Join(source, "subdir", "marker"), "before")
	assetLink(t, filepath.Join(source, "subdir"), filepath.Join(source, "alias"))
	if _, err := Reconcile(home, dirs, Policy{SharedItems: []string{"skills"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := Reconcile(home, dirs, Policy{}); err != nil {
		t.Fatal(err)
	}
	assetFile(t, filepath.Join(source, "subdir", "marker"), "host changed")
	for _, dir := range dirs {
		for _, name := range []string{"skills", filepath.Join("skills", "alias")} {
			info, err := os.Lstat(filepath.Join(dir, name))
			if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				t.Fatalf("%s was not made private: %v, %v", name, info, err)
			}
		}
		assertAssetFile(t, filepath.Join(dir, "skills", "alias", "marker"), "before")
		assertAssetFile(t, filepath.Join(dir, "skills", "subdir", "marker"), "before")
	}
	if events, err := Reconcile(home, dirs, Policy{}); err != nil || len(events) != 0 {
		t.Fatalf("private-copy reconciliation is not idempotent: %+v, %v", events, err)
	}
}

func TestSourcesRejectAccountAliasesNestedLeaksAndDestinationOverlap(t *testing.T) {
	for _, scenario := range []string{
		"host-root", "host-projects", "native-root", "external-profile",
		"external-auth-json", "external-identity", "vault", "nested-link",
		"nested-state", "profile-destination", "destination-ancestor",
	} {
		t.Run(scenario, func(t *testing.T) {
			home, dirs := assetFixture(t)
			source := filepath.Join(home, ".claude", "skills")
			var target string
			switch scenario {
			case "host-root":
				target = filepath.Join(home, ".claude")
				assetFile(t, filepath.Join(target, ".credentials.json"), "secret")
			case "host-projects":
				target = filepath.Join(home, ".claude", "projects")
				assetFile(t, filepath.Join(target, "session"), "history")
			case "native-root":
				target = filepath.Join(home, ".config", "claude-code")
				assetFile(t, filepath.Join(target, "auth.json"), "secret")
			case "external-profile":
				target = filepath.Join(t.TempDir(), "home", ".claude")
				assetFile(t, filepath.Join(target, ".credentials.json"), "secret")
			case "external-auth-json":
				target = t.TempDir()
				assetFile(t, filepath.Join(target, "auth.json"), "secret")
			case "external-identity":
				target = t.TempDir()
				assetFile(t, filepath.Join(target, ".caam-identity.json"), "identity")
			case "vault":
				target = filepath.Join(os.Getenv("CAAM_HOME"), "data", "vault")
				assetFile(t, filepath.Join(target, "token"), "secret")
			case "nested-link":
				target = filepath.Join(home, ".claude", "projects")
				assetFile(t, filepath.Join(target, "session"), "history")
				assetFile(t, filepath.Join(source, "marker"), "safe asset")
				assetLink(t, target, filepath.Join(source, "escape"))
				target = ""
			case "nested-state":
				assetFile(t, filepath.Join(source, "nested", "auth.json"), "secret")
			case "profile-destination":
				target = filepath.Join(dirs[1], "skills")
				assetFile(t, filepath.Join(target, "marker"), "local")
			case "destination-ancestor":
				target = filepath.Dir(dirs[0])
			}
			if target != "" {
				assetLink(t, target, source)
			}
			if _, err := Reconcile(home, dirs, Policy{SharedItems: []string{"skills"}}); err == nil {
				t.Fatal("accepted unsafe source")
			}
			if _, err := os.Lstat(filepath.Join(dirs[0], "skills")); !os.IsNotExist(err) {
				t.Fatalf("unsafe preflight changed a destination: %v", err)
			}
			stages, err := filepath.Glob(filepath.Join(dirs[0], ".caam-share-*"))
			if err != nil || len(stages) != 0 {
				t.Fatalf("rejected preflight staged data: %v, %v", stages, err)
			}
		})
	}
}

func TestUnrelatedExternalToolingDirectoryIsAllowed(t *testing.T) {
	home, dirs := assetFixture(t)
	tooling := t.TempDir()
	assetFile(t, filepath.Join(tooling, "review.md"), "review instruction")
	assetLink(t, tooling, filepath.Join(home, ".claude", "agents"))
	if _, err := Reconcile(home, dirs, Policy{SharedItems: []string{"agents"}}); err != nil {
		t.Fatal(err)
	}
	assertAssetFile(t, filepath.Join(dirs[1], "agents", "review.md"), "review instruction")
}

func TestRejectsAliasedDestinationBeforeChangingHost(t *testing.T) {
	home, dirs := assetFixture(t)
	host := filepath.Join(home, ".claude")
	assetFile(t, filepath.Join(host, "skills", "marker"), "host")
	linkedDestination := filepath.Join(t.TempDir(), "linked-config")
	assetLink(t, host, linkedDestination)
	if _, err := Reconcile(home, []string{dirs[0], linkedDestination}, Policy{SharedItems: []string{"skills"}}); err == nil {
		t.Fatal("accepted symlinked config directory")
	}
	assertAssetFile(t, filepath.Join(host, "skills", "marker"), "host")
	if _, err := os.Lstat(filepath.Join(dirs[0], "skills")); !os.IsNotExist(err) {
		t.Fatalf("first destination changed despite rejected second: %v", err)
	}
}

func TestTwoDirectoryPublicationFailureRestoresOriginals(t *testing.T) {
	home, dirs := assetFixture(t)
	assetFile(t, filepath.Join(home, ".claude", "skills", "marker"), "host")
	for _, dir := range dirs {
		assetFile(t, filepath.Join(dir, "skills", "local"), "original")
		assetFile(t, filepath.Join(dir, ".credentials.json"), "secret")
	}
	ops := fileOps{symlink: os.Symlink, rename: func(old, next string) error {
		if filepath.Base(old) == "replacement" && next == filepath.Join(dirs[1], "skills") {
			return errors.New("injected second publication failure")
		}
		return os.Rename(old, next)
	}}
	if _, err := reconcile(home, dirs, Policy{SharedItems: []string{"skills"}}, ops); err == nil {
		t.Fatal("expected publication failure")
	}
	for _, dir := range dirs {
		assertAssetFile(t, filepath.Join(dir, "skills", "local"), "original")
		assertAssetFile(t, filepath.Join(dir, ".credentials.json"), "secret")
		info, err := os.Lstat(filepath.Join(dir, "skills"))
		if err != nil || !info.IsDir() {
			t.Fatalf("original directory not restored: %v, %v", info, err)
		}
	}
}

func TestRollbackPreservesEditsToInstalledPrivateCopy(t *testing.T) {
	home, dirs := assetFixture(t)
	assetFile(t, filepath.Join(home, ".claude", "skills", "marker"), "host")
	for _, dir := range dirs {
		assetLink(t, filepath.Join(home, ".claude", "skills"), filepath.Join(dir, "skills"))
	}
	ops := fileOps{symlink: os.Symlink, rename: func(old, next string) error {
		if filepath.Base(old) == "replacement" && next == filepath.Join(dirs[1], "skills") {
			assetFile(t, filepath.Join(dirs[0], "skills", "new-work"), "concurrent work")
			return errors.New("injected second publication failure")
		}
		return os.Rename(old, next)
	}}
	_, err := reconcile(home, dirs, Policy{}, ops)
	if err == nil || !strings.Contains(err.Error(), "preserved at") {
		t.Fatalf("expected recovery location: %v", err)
	}
	for _, dir := range dirs {
		if _, err := os.Readlink(filepath.Join(dir, "skills")); err != nil {
			t.Fatalf("original shared link was not restored: %v", err)
		}
	}
	copies, err := filepath.Glob(filepath.Join(dirs[0], ".caam-share-skills-*", "replacement", "new-work"))
	if err != nil || len(copies) != 1 {
		t.Fatalf("edited copy was lost: %v, %v", copies, err)
	}
	assertAssetFile(t, copies[0], "concurrent work")
}

func TestStageReplacementIsNotPublishedOrDeleted(t *testing.T) {
	home, dirs := assetFixture(t)
	assetFile(t, filepath.Join(home, ".claude", "skills", "marker"), "host")
	var firstStage string
	ops := fileOps{symlink: func(source, destination string) error {
		if err := os.Symlink(source, destination); err != nil {
			return err
		}
		if firstStage == "" {
			firstStage = destination
			return nil
		}
		// Replace the first staged symlink after its identity was captured.
		if err := os.Rename(firstStage, firstStage+".ours"); err != nil {
			return err
		}
		assetFile(t, firstStage, "foreign stage")
		return nil
	}, rename: os.Rename}
	if _, err := reconcile(home, dirs, Policy{SharedItems: []string{"skills"}}, ops); err == nil {
		t.Fatal("published a replaced staging entry")
	}
	assertAssetFile(t, firstStage, "foreign stage")
	for _, dir := range dirs {
		if _, err := os.Lstat(filepath.Join(dir, "skills")); !os.IsNotExist(err) {
			t.Fatalf("replaced stage reached destination: %v", err)
		}
	}
}

func TestSourceReplacementCannotPublishAccountState(t *testing.T) {
	home, dirs := assetFixture(t)
	source := filepath.Join(home, ".claude", "skills")
	assetFile(t, filepath.Join(source, "marker"), "host")
	hostRoot := filepath.Join(home, ".claude")
	assetFile(t, filepath.Join(hostRoot, ".credentials.json"), "secret")
	changed := false
	ops := fileOps{symlink: func(target, destination string) error {
		if err := os.Symlink(target, destination); err != nil {
			return err
		}
		if !changed {
			changed = true
			if err := os.Rename(source, source+".original"); err != nil {
				return err
			}
			return os.Symlink(hostRoot, source)
		}
		return nil
	}, rename: os.Rename}
	if _, err := reconcile(home, dirs, Policy{SharedItems: []string{"skills"}}, ops); err == nil {
		t.Fatal("published source replaced after preflight")
	}
	for _, dir := range dirs {
		if _, err := os.Lstat(filepath.Join(dir, "skills")); !os.IsNotExist(err) {
			t.Fatalf("source replacement reached profile: %v", err)
		}
	}
}

func TestRejectedDetachmentPreservesExistingLink(t *testing.T) {
	home, dirs := assetFixture(t)
	source := filepath.Join(home, ".claude", "skills")
	assetFile(t, filepath.Join(source, "nested", "auth.json"), "secret")
	assetLink(t, source, filepath.Join(dirs[0], "skills"))
	if _, err := Reconcile(home, dirs, Policy{}); err == nil {
		t.Fatal("detachment copied rejected account state")
	}
	if _, err := os.Readlink(filepath.Join(dirs[0], "skills")); err != nil {
		t.Fatalf("rejected detachment changed existing entry: %v", err)
	}
}

func TestDetachmentRejectsContainedSymlinkCycleWithoutChanges(t *testing.T) {
	home, dirs := assetFixture(t)
	source := filepath.Join(home, ".claude", "skills")
	assetFile(t, filepath.Join(source, "marker"), "host")
	assetLink(t, source, filepath.Join(source, "cycle"))
	assetLink(t, source, filepath.Join(dirs[0], "skills"))
	if _, err := Reconcile(home, dirs, Policy{}); err == nil {
		t.Fatal("cyclic source was materialized")
	}
	if _, err := os.Readlink(filepath.Join(dirs[0], "skills")); err != nil {
		t.Fatalf("failed copy changed original link: %v", err)
	}
}

func TestReplacedDestinationParentIsPreservedDuringCleanup(t *testing.T) {
	home, dirs := assetFixture(t)
	assetFile(t, filepath.Join(home, ".claude", "skills", "marker"), "host")
	var foreignFile string
	ops := fileOps{symlink: func(source, destination string) error {
		if err := os.Symlink(source, destination); err != nil {
			return err
		}
		if err := os.Rename(dirs[0], dirs[0]+".moved"); err != nil {
			return err
		}
		// An unrelated writer now owns the same parent/stage pathname.
		foreignFile = filepath.Join(filepath.Dir(destination), "keep")
		assetFile(t, foreignFile, "other writer")
		return errors.New("injected failure after destination parent replacement")
	}, rename: os.Rename}
	_, err := reconcile(home, dirs, Policy{SharedItems: []string{"skills"}}, ops)
	if err == nil || !strings.Contains(err.Error(), "staging data retained") {
		t.Fatalf("missing retained-stage diagnostic: %v", err)
	}
	assertAssetFile(t, foreignFile, "other writer")
	stages, err := filepath.Glob(filepath.Join(dirs[0]+".moved", ".caam-share-skills-*", "replacement"))
	if err != nil || len(stages) != 1 {
		t.Fatalf("original transaction stage was lost: %v, %v", stages, err)
	}
	if _, err := os.Readlink(stages[0]); err != nil {
		t.Fatalf("original stage is not intact: %v", err)
	}
}
