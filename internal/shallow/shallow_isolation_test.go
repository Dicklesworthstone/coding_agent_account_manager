package shallow

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// resolvesUnderRealHome reports whether path exists and (following any symlink)
// resolves to a location inside realHome — i.e. it is a live passthrough back to
// the user's real HOME. A withheld/absent entry returns false.
func resolvesUnderRealHome(t *testing.T, path, realHome string) bool {
	t.Helper()
	if _, err := os.Lstat(path); err != nil {
		return false // absent == unreachable, which is the fail-closed outcome
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	realResolved, err := filepath.EvalSymlinks(realHome)
	if err != nil {
		realResolved = filepath.Clean(realHome)
	}
	rel, err := filepath.Rel(realResolved, resolved)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !filepathHasDotDotPrefix(rel))
}

func filepathHasDotDotPrefix(rel string) bool {
	return len(rel) >= 3 && rel[0] == '.' && rel[1] == '.' && rel[2] == filepath.Separator
}

// TestCrossProviderAuthWithheld is the issue #40 regression test: a shallow
// profile for one provider must NOT symlink any OTHER provider's real auth root
// back into the "isolated" profile. With a real HOME signed into all three
// providers, a claude profile must withhold .codex and .gemini (and symmetric),
// while still passing through benign non-auth entries like .bashrc.
func TestCrossProviderAuthWithheld(t *testing.T) {
	home := multiHome(t)

	type providerRoots struct {
		provider string
		others   []string // the OTHER providers' real auth roots that must be withheld
	}
	cases := []providerRoots{
		{"claude", []string{".codex", ".gemini"}},
		{"codex", []string{".claude", ".gemini"}},
		{"agy", []string{".claude", ".codex"}},
	}

	for _, c := range cases {
		t.Run(c.provider, func(t *testing.T) {
			mgr, err := NewManager(filepath.Join(t.TempDir(), "homes"), home)
			if err != nil {
				t.Fatal(err)
			}
			src := credSource(t, "SHALLOW-"+c.provider)
			got, err := mgr.Create("p", CreateOptions{Provider: c.provider, CredentialSource: src})
			if err != nil {
				t.Fatalf("Create: %v", err)
			}

			// Each OTHER provider's auth root must be unreachable: not present as
			// a symlink resolving back to the real HOME's auth dir.
			for _, other := range c.others {
				p := filepath.Join(got, other)
				if resolvesUnderRealHome(t, p, home) {
					target, _ := os.Readlink(p)
					t.Fatalf("%s profile leaks other provider auth: %s resolves under real HOME (target=%q)", c.provider, p, target)
				}
			}

			// The intended passthrough still works: a benign non-auth dotfile is
			// symlinked back to the real HOME.
			bashrc := filepath.Join(got, ".bashrc")
			if !resolvesUnderRealHome(t, bashrc, home) {
				t.Fatalf("%s profile broke benign passthrough: %s is not a live symlink to real HOME", c.provider, bashrc)
			}
		})
	}
}

// vaultHome builds a real HOME whose caam vault (default location) holds several
// accounts' credentials, plus benign siblings under ~/.local that MUST still
// pass through (a per-app data dir and ~/.local/bin).
func vaultHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	mustWrite := func(rel, body string) {
		full := filepath.Join(home, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	mustWrite(".bashrc", "# bashrc\n")
	mustWrite(".claude/.credentials.json", `{"real":"claude"}`)

	// The master vault: EVERY account's tokens.
	mustWrite(".local/share/caam/vault/claude/alice/.credentials.json", "ALICE-CLAUDE-TOKEN")
	mustWrite(".local/share/caam/vault/codex/bob/auth.json", "BOB-CODEX-TOKEN")

	// Benign siblings under ~/.local that must survive the carve-out.
	mustWrite(".local/bin/mytool", "#!/bin/sh\n")
	mustWrite(".local/share/opencode/config.json", "{}")
	return home
}

// TestVaultUnreachableFromProfile is the issue #41 regression test: with the
// default vault under $HOME/.local/share/caam/vault and stored accounts, a
// created profile must NOT expose the caam data subtree — while benign siblings
// under ~/.local (bin, other apps' data) still pass through.
func TestVaultUnreachableFromProfile(t *testing.T) {
	home := vaultHome(t)
	mgr, err := NewManager(filepath.Join(t.TempDir(), "homes"), home)
	if err != nil {
		t.Fatal(err)
	}
	src := credSource(t, "SHALLOW-CLAUDE")
	got, err := mgr.Create("alice", CreateOptions{Provider: "claude", CredentialSource: src})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	// The caam data dir must be unreachable through the profile HOME.
	caamDir := filepath.Join(got, ".local", "share", "caam")
	if resolvesUnderRealHome(t, caamDir, home) {
		t.Fatalf("SECURITY: caam vault dir reachable through profile: %s resolves under real HOME", caamDir)
	}
	// The actual token files must not be readable through the profile.
	for _, leak := range []string{
		filepath.Join(got, ".local", "share", "caam", "vault", "claude", "alice", ".credentials.json"),
		filepath.Join(got, ".local", "share", "caam", "vault", "codex", "bob", "auth.json"),
	} {
		if body, err := os.ReadFile(leak); err == nil {
			t.Fatalf("SECURITY: read another account's token through profile at %s: %q", leak, body)
		}
	}

	// The carve-out must PRESERVE passthrough of benign ~/.local siblings, so
	// the fix narrows only the caam subtree (not the whole .local tree).
	binTool := filepath.Join(got, ".local", "bin", "mytool")
	if !resolvesUnderRealHome(t, binTool, home) {
		t.Fatalf("carve-out over-withheld: %s should still pass through to real HOME", binTool)
	}
	if body, err := os.ReadFile(binTool); err != nil || string(body) != "#!/bin/sh\n" {
		t.Fatalf("~/.local/bin passthrough broken: body=%q err=%v", body, err)
	}
	opencode := filepath.Join(got, ".local", "share", "opencode", "config.json")
	if !resolvesUnderRealHome(t, opencode, home) {
		t.Fatalf("carve-out over-withheld: %s should still pass through to real HOME", opencode)
	}
}

// TestVaultUnreachableViaXDGRelocation covers the issue #41 variant where the
// vault is relocated under $HOME via XDG_DATA_HOME: the caam subtree there must
// also be withheld.
func TestVaultUnreachableViaXDGRelocation(t *testing.T) {
	home := t.TempDir()
	xdg := filepath.Join(home, "xdgdata")
	t.Setenv("XDG_DATA_HOME", xdg)

	mustWrite := func(rel, body string) {
		full := filepath.Join(home, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	mustWrite(".bashrc", "# bashrc\n")
	mustWrite(".claude/.credentials.json", `{"real":"claude"}`)
	mustWrite("xdgdata/caam/vault/codex/bob/auth.json", "BOB-CODEX-TOKEN")
	mustWrite("xdgdata/otherapp/state", "keepme")

	mgr, err := NewManager(filepath.Join(t.TempDir(), "homes"), home)
	if err != nil {
		t.Fatal(err)
	}
	got, err := mgr.Create("p", CreateOptions{Provider: "claude", CredentialSource: credSource(t, "x")})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	caamDir := filepath.Join(got, "xdgdata", "caam")
	if resolvesUnderRealHome(t, caamDir, home) {
		t.Fatalf("SECURITY: XDG-relocated caam vault reachable through profile: %s", caamDir)
	}
	leak := filepath.Join(got, "xdgdata", "caam", "vault", "codex", "bob", "auth.json")
	if body, err := os.ReadFile(leak); err == nil {
		t.Fatalf("SECURITY: read token through XDG-relocated vault: %q", body)
	}
	// A non-caam sibling under XDG_DATA_HOME still passes through.
	other := filepath.Join(got, "xdgdata", "otherapp", "state")
	if !resolvesUnderRealHome(t, other, home) {
		t.Fatalf("carve-out over-withheld XDG sibling: %s should pass through", other)
	}
}

// Issue #130: a macOS Claude shallow profile must never expose the real
// login Keychain through the Library symlink farm.
func TestClaudeLibraryKeychainBoundary(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("native macOS shallow layout")
	}
	home := t.TempDir()
	for _, p := range []string{"Library/Keychains/login.keychain-db", "Library/Application Support/app-state"} {
		full := filepath.Join(home, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("host-secret"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mgr, err := NewManager(filepath.Join(t.TempDir(), "homes"), home)
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{"empty", "vault"} {
		t.Run(source, func(t *testing.T) {
			opts := CreateOptions{Provider: "claude"}
			if source == "vault" {
				opts.CredentialSource = credSource(t, "vault-only")
			}
			path, err := mgr.Create(source, opts)
			if err != nil {
				t.Fatal(err)
			}
			if resolvesUnderRealHome(t, filepath.Join(path, "Library", "Keychains"), home) {
				t.Fatal("host Keychain leaked into shallow Claude profile")
			}
			if _, err := os.ReadFile(filepath.Join(path, "Library", "Keychains", "login.keychain-db")); err == nil {
				t.Fatal("host login credential readable through shallow HOME")
			}
			if !resolvesUnderRealHome(t, filepath.Join(path, "Library", "Application Support"), home) {
				t.Fatal("noncredential Library resource no longer shared")
			}
			if err := mgr.RepairClaudeKeychainBoundary(source); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestLegacyClaudeLibraryMigrationDoesNotTouchHostKeychain(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("native macOS shallow layout")
	}
	home := t.TempDir()
	hostKeys := filepath.Join(home, "Library", "Keychains")
	if err := os.MkdirAll(hostKeys, 0o700); err != nil {
		t.Fatal(err)
	}
	original := filepath.Join(hostKeys, "login.keychain-db")
	if err := os.WriteFile(original, []byte("immutable-host-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	mgr, err := NewManager(filepath.Join(t.TempDir(), "homes"), home)
	if err != nil {
		t.Fatal(err)
	}
	path, err := mgr.Create("legacy", CreateOptions{Provider: "claude"})
	if err != nil {
		t.Fatal(err)
	}
	lib := filepath.Join(path, "Library")
	if err := os.Rename(lib, filepath.Join(path, ".test-original-Library")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, "Library"), lib); err != nil {
		t.Fatal(err)
	}
	if err := mgr.RepairClaudeKeychainBoundary("legacy"); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(lib); err != nil || !info.IsDir() {
		t.Fatalf("Library not a private directory: %v %v", info, err)
	}
	if _, err := os.Lstat(filepath.Join(lib, "Keychains")); !os.IsNotExist(err) {
		t.Fatalf("Keychains entry should be absent: %v", err)
	}
	if secret, err := os.ReadFile(original); err != nil || string(secret) != "immutable-host-secret" {
		t.Fatalf("host Keychain modified: %q %v", secret, err)
	}
	if err := os.Symlink(hostKeys, filepath.Join(lib, "Keychains")); err != nil {
		t.Fatal(err)
	}
	if err := mgr.RepairClaudeKeychainBoundary("legacy"); err == nil {
		t.Fatal("must refuse profile with manually reintroduced Keychain link")
	}
}

func claudeLibrarySourceFixture(t *testing.T) (*Manager, string) {
	t.Helper()
	home := t.TempDir()
	writeFile(t, filepath.Join(home, "Library", "Keychains", "login.keychain-db"), "host-secret")
	mgr, err := NewManager(filepath.Join(t.TempDir(), "homes"), home)
	if err != nil {
		t.Fatal(err)
	}
	return mgr, filepath.Join(mgr.BaseDir(), "p")
}

func TestLibraryLayoutIsScopedToMacOSClaude(t *testing.T) {
	for _, provider := range SupportedProviders() {
		t.Run(provider, func(t *testing.T) {
			mgr, _ := claudeLibrarySourceFixture(t)
			writeFile(t, filepath.Join(mgr.RealHome(), "Library", "Preferences", "com.apple.security.plist"), "host-keychain-selection")
			writeFile(t, filepath.Join(mgr.RealHome(), "Library", "Preferences", "app.plist"), "shared-app-preferences")
			beforeHost := snapshotClaudeLibraryTree(t, mgr.RealHome())
			profile, err := mgr.Create("p", CreateOptions{Provider: provider})
			if err != nil {
				t.Fatal(err)
			}
			library := filepath.Join(profile, "Library")
			info, err := os.Lstat(library)
			if err != nil {
				t.Fatal(err)
			}
			if runtime.GOOS == "darwin" && provider == "claude" {
				if !info.IsDir() {
					t.Fatal("macOS Claude Library is not a private directory")
				}
				if _, err := os.Lstat(filepath.Join(library, "Keychains")); !os.IsNotExist(err) {
					t.Fatalf("macOS Claude Library exposes Keychains: %v", err)
				}
				preferences := filepath.Join(library, "Preferences")
				if info, err := os.Lstat(preferences); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
					t.Fatalf("macOS Claude Preferences is not private: %v %v", info, err)
				}
				if _, err := os.Lstat(filepath.Join(preferences, "com.apple.security.plist")); !os.IsNotExist(err) {
					t.Fatalf("macOS Claude exposes host Keychain preferences: %v", err)
				}
				if got := readFile(t, filepath.Join(preferences, "app.plist")); got != "shared-app-preferences" {
					t.Fatalf("ordinary preferences were withheld: %q", got)
				}
				if err := mgr.RepairClaudeKeychainBoundary("p"); err != nil {
					t.Fatalf("new profile on a host with pinned Keychains cannot launch: %v", err)
				}
				if err := mgr.ValidateClaudeKeychainBoundary("p"); err != nil {
					t.Fatalf("new profile cannot export its environment: %v", err)
				}
				if !maps.Equal(beforeHost, snapshotClaudeLibraryTree(t, mgr.RealHome())) {
					t.Fatal("profile preparation changed host preferences or Keychains")
				}
				return
			}
			if info.Mode()&os.ModeSymlink == 0 {
				t.Fatal("Library passthrough changed for another provider or platform")
			}
			if got := readFile(t, filepath.Join(library, "Keychains", "login.keychain-db")); got != "host-secret" {
				t.Fatalf("Library passthrough no longer resolves to its existing source: %q", got)
			}
			if got := readFile(t, filepath.Join(library, "Preferences", "com.apple.security.plist")); got != "host-keychain-selection" {
				t.Fatalf("another platform/provider lost its Keychain preferences: %q", got)
			}
			if err := mgr.ValidateClaudeKeychainBoundary("p"); err != nil {
				t.Fatalf("macOS Claude preference guard affected another platform/provider: %v", err)
			}
			if !maps.Equal(beforeHost, snapshotClaudeLibraryTree(t, mgr.RealHome())) {
				t.Fatal("profile creation changed the host")
			}
		})
	}
}

// These tests exercise the explicit private-Library filesystem policy on any
// OS supporting symlinks. They do not claim native macOS Keychain coverage.
func TestClaudeLibraryMirroringRejectsNewKeychainAliases(t *testing.T) {
	for _, tc := range []struct {
		name   string
		target string
		chain  bool
	}{
		{"directory", "Keychains", false},
		{"descendant", "Keychains/login.keychain-db", false},
		{"chain", "Bridge", true},
		{"dangling", "missing", false},
		{"cycle", "Alias", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mgr, profile := claudeLibrarySourceFixture(t)
			lib := filepath.Join(profile, "Library")
			if err := os.MkdirAll(lib, 0o700); err != nil {
				t.Fatal(err)
			}
			// Select a private Library explicitly instead of changing GOOS.
			layout := &providerLayout{provider: "claude", realEntries: []string{"Library/Keychains"}}
			if err := mgr.populateInnerSymlinks(profile, "Library", layout); err != nil {
				t.Fatal(err)
			}
			source := filepath.Join(mgr.RealHome(), "Library")
			if tc.chain {
				if err := os.Symlink("Keychains", filepath.Join(source, "Bridge")); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink(filepath.FromSlash(tc.target), filepath.Join(source, "Alias")); err != nil {
				t.Fatal(err)
			}
			// Reject the first backfill after the source changes, before the
			// new link can be admitted by a successful spawn preparation.
			if err := mgr.populateInnerSymlinks(profile, "Library", layout); err == nil {
				t.Error("accepted an unsafe new Library source")
			}
			if _, err := os.Lstat(filepath.Join(lib, "Alias")); !os.IsNotExist(err) {
				t.Errorf("unsafe source was linked into the private Library: %v", err)
			}
			if got := readFile(t, filepath.Join(source, "Keychains", "login.keychain-db")); got != "host-secret" {
				t.Fatalf("host Keychain changed: %q", got)
			}
		})
	}
}

func TestClaudeLibraryMirroringPreservesResources(t *testing.T) {
	t.Run("benign siblings", func(t *testing.T) {
		mgr, profile := claudeLibrarySourceFixture(t)
		for _, rel := range []string{"Preferences/app.plist", "KeychainsBackup/state"} {
			writeFile(t, filepath.Join(mgr.RealHome(), "Library", filepath.FromSlash(rel)), "shared")
		}
		if err := os.MkdirAll(filepath.Join(profile, "Library"), 0o700); err != nil {
			t.Fatal(err)
		}
		layout := &providerLayout{provider: "claude", realEntries: []string{"Library/Keychains"}}
		if err := mgr.populateInnerSymlinks(profile, "Library", layout); err != nil {
			t.Fatal(err)
		}
		for _, rel := range []string{"Preferences/app.plist", "KeychainsBackup/state"} {
			if got := readFile(t, filepath.Join(profile, "Library", filepath.FromSlash(rel))); got != "shared" {
				t.Fatalf("benign Library resource changed: %q", got)
			}
		}
	})
	for _, directory := range []bool{false, true} {
		name := "local file"
		if directory {
			name = "local directory"
		}
		t.Run(name, func(t *testing.T) {
			mgr, profile := claudeLibrarySourceFixture(t)
			dest := filepath.Join(profile, "Library", "Alias")
			local := dest
			if directory {
				local = filepath.Join(dest, "state")
			}
			writeFile(t, local, "private")
			if err := os.Symlink("Keychains", filepath.Join(mgr.RealHome(), "Library", "Alias")); err != nil {
				t.Fatal(err)
			}
			layout := &providerLayout{provider: "claude", realEntries: []string{"Library/Keychains"}}
			if err := mgr.populateInnerSymlinks(profile, "Library", layout); err != nil {
				t.Fatalf("host alias shadowed by a private entry should not be admitted or inspected: %v", err)
			}
			if info, err := os.Lstat(dest); err != nil || info.Mode()&os.ModeSymlink != 0 {
				t.Fatalf("private entry replaced: %v %v", info, err)
			}
			if got := readFile(t, local); got != "private" {
				t.Fatalf("private resource changed: %q", got)
			}
		})
	}
	t.Run("missing host Library", func(t *testing.T) {
		mgr, err := NewManager(filepath.Join(t.TempDir(), "homes"), t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		profile := filepath.Join(mgr.BaseDir(), "p")
		local := filepath.Join(profile, "Library", "local-state")
		writeFile(t, local, "private")
		if err := mgr.populateInnerSymlinks(profile, "Library", &providerLayout{provider: "claude"}); err != nil {
			t.Fatal(err)
		}
		if got := readFile(t, local); got != "private" {
			t.Fatalf("private resource changed: %q", got)
		}
	})
}

func TestClaudeLibraryCreateRejectsHostKeychainAlias(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("native macOS shallow layout")
	}
	for _, force := range []bool{false, true} {
		name := "new profile"
		if force {
			name = "forced replacement"
		}
		t.Run(name, func(t *testing.T) {
			mgr, profile := claudeLibrarySourceFixture(t)
			var originalMeta string
			if force {
				if _, err := mgr.Create("p", CreateOptions{Provider: "claude", CredentialSource: credSource(t, "original")}); err != nil {
					t.Fatal(err)
				}
				originalMeta = readFile(t, filepath.Join(profile, ProfileMetaFilename))
			}
			if err := os.Symlink("Keychains", filepath.Join(mgr.RealHome(), "Library", "Alias")); err != nil {
				t.Fatal(err)
			}
			if _, err := mgr.Create("p", CreateOptions{Provider: "claude", Force: force, CredentialSource: credSource(t, "replacement")}); err == nil {
				t.Fatal("published a profile containing a host Keychain alias")
			}
			if force {
				if got := readFile(t, filepath.Join(profile, ".claude", ".credentials.json")); got != "original" {
					t.Fatalf("failed replacement changed the original credentials: %q", got)
				}
				if got := readFile(t, filepath.Join(profile, ProfileMetaFilename)); got != originalMeta {
					t.Fatal("failed replacement changed the original metadata")
				}
			} else if _, err := os.Lstat(profile); !os.IsNotExist(err) {
				t.Fatalf("failed creation published a profile: %v", err)
			}
			if got := readFile(t, filepath.Join(mgr.RealHome(), "Library", "Keychains", "login.keychain-db")); got != "host-secret" {
				t.Fatalf("host Keychain changed: %q", got)
			}
		})
	}
}

// Record entries without following links, including their modes, link targets,
// and synthetic file contents, so both accepted and refused checks prove read-only.
func snapshotClaudeLibraryTree(t *testing.T, root string) map[string]string {
	t.Helper()
	snapshot := make(map[string]string)
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		value := info.Mode().String()
		if info.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			value += ":" + target
		} else if info.Mode().IsRegular() {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			value += ":" + string(data)
		}
		snapshot[path] = value
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

// This is a portable filesystem check of the private-Library validator, not a
// native macOS security(1) probe. The public platform/provider gate is separate.
func TestValidateClaudeLibraryReadOnly(t *testing.T) {
	for _, tc := range []struct {
		name    string
		wantErr bool
	}{
		{"missing", false},
		{"empty", false},
		{"benign and private resources", false},
		{"unmirrored host alias", false},
		{"whole Library symlink", true},
		{"dangling Library symlink", true},
		{"Library file", true},
		{"Keychains directory", true},
		{"Keychains file", true},
		{"dangling Keychains", true},
		{"alias directory", true},
		{"alias descendant", true},
		{"alias chain", true},
		{"unresolved alias", true},
		{"missing sibling host entry", true},
		{"missing non-Library host entry", true},
		{"dangling host alias", true},
		{"dangling host Preferences", true},
		{"missing host Library parent", true},
		{"symlinked host Library parent", true},
		{"cyclic alias", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mgr, profile := claudeLibrarySourceFixture(t)
			if err := os.MkdirAll(profile, 0o700); err != nil {
				t.Fatal(err)
			}
			lib := filepath.Join(profile, "Library")
			hostLibrary := filepath.Join(mgr.RealHome(), "Library")
			hostKeys := filepath.Join(hostLibrary, "Keychains")
			mkdir := func(path string) {
				t.Helper()
				if err := os.MkdirAll(path, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			link := func(target, path string) {
				t.Helper()
				mkdir(filepath.Dir(path))
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			}
			switch tc.name {
			case "missing":
			case "empty":
				mkdir(lib)
			case "benign and private resources":
				writeFile(t, filepath.Join(hostLibrary, "Preferences", "app.plist"), "shared")
				link(filepath.Join(hostLibrary, "Preferences"), filepath.Join(lib, "Preferences"))
				writeFile(t, filepath.Join(lib, "local-file"), "private-file")
				writeFile(t, filepath.Join(lib, "local-dir", "state"), "private-directory")
			case "unmirrored host alias":
				mkdir(lib)
				link(hostKeys, filepath.Join(hostLibrary, "Alias"))
			case "whole Library symlink":
				link(hostLibrary, lib)
			case "dangling Library symlink":
				link(filepath.Join(mgr.RealHome(), "missing"), lib)
			case "Library file":
				writeFile(t, lib, "private-file")
			case "Keychains directory":
				mkdir(filepath.Join(lib, "Keychains"))
			case "Keychains file":
				writeFile(t, filepath.Join(lib, "Keychains"), "private-keychain")
			case "dangling Keychains":
				link("missing", filepath.Join(lib, "Keychains"))
			case "alias directory":
				link(hostKeys, filepath.Join(lib, "Alias"))
			case "alias descendant":
				link(filepath.Join(hostKeys, "login.keychain-db"), filepath.Join(lib, "Alias"))
			case "alias chain":
				link(hostKeys, filepath.Join(lib, "Bridge"))
				link("Bridge", filepath.Join(lib, "Alias"))
			case "unresolved alias":
				link("missing", filepath.Join(lib, "Alias"))
			case "missing sibling host entry":
				link(filepath.Join(hostLibrary, "Missing"), filepath.Join(lib, "Alias"))
			case "missing non-Library host entry":
				link(filepath.Join(mgr.RealHome(), "Alias"), filepath.Join(lib, "Alias"))
			case "dangling host alias":
				link(filepath.Join(hostKeys, "missing"), filepath.Join(hostLibrary, "Alias"))
				link(filepath.Join(hostLibrary, "Alias"), filepath.Join(lib, "Alias"))
			case "dangling host Preferences":
				link(filepath.Join(hostLibrary, "Preferences"), filepath.Join(lib, "Preferences"))
			case "missing host Library parent", "symlinked host Library parent":
				if err := os.Rename(hostLibrary, hostLibrary+".old"); err != nil {
					t.Fatal(err)
				}
				if tc.name == "symlinked host Library parent" {
					link(hostLibrary+".old", hostLibrary)
				}
				link(filepath.Join(hostLibrary, "Alias"), filepath.Join(lib, "Alias"))
			case "cyclic alias":
				link("Alias", filepath.Join(lib, "Alias"))
			}
			beforeProfile := snapshotClaudeLibraryTree(t, profile)
			beforeHost := snapshotClaudeLibraryTree(t, mgr.RealHome())
			if err := mgr.validateClaudeLibrary(profile); (err != nil) != tc.wantErr {
				t.Errorf("validation error = %v, want error %v", err, tc.wantErr)
			}
			if !maps.Equal(beforeProfile, snapshotClaudeLibraryTree(t, profile)) {
				t.Error("validation modified the profile")
			}
			if !maps.Equal(beforeHost, snapshotClaudeLibraryTree(t, mgr.RealHome())) {
				t.Error("validation modified the host Library")
			}
		})
	}
}

// Issue #147: the host removed an ordinary resource after CAAM mirrored it.
// Validate the same profile as the resource disappears and changes identity.
func TestClaudeLibraryPassthroughAfterHostEntryDisappears(t *testing.T) {
	mgr, profile := claudeLibrarySourceFixture(t)
	hostLibrary := filepath.Join(mgr.RealHome(), "Library")
	resource := filepath.Join(hostLibrary, "Stickers")
	writeFile(t, filepath.Join(resource, "data"), "ordinary resource")
	if runtime.GOOS == "darwin" {
		if _, err := mgr.Create("p", CreateOptions{Provider: "claude"}); err != nil {
			t.Fatal(err)
		}
	} else {
		// Exercise the same filesystem policy on builders without macOS.
		if err := os.MkdirAll(filepath.Join(profile, "Library"), 0o700); err != nil {
			t.Fatal(err)
		}
		layout := &providerLayout{provider: "claude", realEntries: []string{"Library/Keychains"}}
		if err := mgr.populateInnerSymlinks(profile, "Library", layout); err != nil {
			t.Fatal(err)
		}
	}

	check := func(phase string, wantErr bool) {
		t.Helper()
		before := snapshotClaudeLibraryTree(t, profile)
		hostBefore := snapshotClaudeLibraryTree(t, mgr.RealHome())
		err := mgr.validateClaudeLibrary(profile)
		if (err != nil) != wantErr {
			t.Fatalf("%s: validation error = %v, want error %v", phase, err, wantErr)
		}
		if runtime.GOOS == "darwin" {
			if err := mgr.ValidateClaudeKeychainBoundary("p"); (err != nil) != wantErr {
				t.Fatalf("%s: export validation error = %v, want error %v", phase, err, wantErr)
			}
		}
		if !maps.Equal(before, snapshotClaudeLibraryTree(t, profile)) ||
			!maps.Equal(hostBefore, snapshotClaudeLibraryTree(t, mgr.RealHome())) {
			t.Fatalf("%s: validation modified profile or host", phase)
		}
		if runtime.GOOS == "darwin" {
			if err := mgr.RepairClaudeKeychainBoundary("p"); (err != nil) != wantErr {
				t.Fatalf("%s: preparation error = %v, want error %v", phase, err, wantErr)
			}
		}
	}
	if got := readFile(t, filepath.Join(profile, "Library", "Stickers", "data")); got != "ordinary resource" {
		t.Fatalf("mirrored resource = %q", got)
	}
	moved := filepath.Join(mgr.RealHome(), "previous-stickers")
	if err := os.Rename(resource, moved); err != nil {
		t.Fatal(err)
	}
	check("absent", false)
	if err := os.Rename(moved, resource); err != nil {
		t.Fatal(err)
	}
	check("restored directory", false)
	if err := os.Rename(resource, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(hostLibrary, "Keychains"), resource); err != nil {
		t.Fatal(err)
	}
	check("replaced with Keychains alias", true)
}

// Exercise the private Preferences layout without requiring native macOS.
// This proves filesystem selection, not Security framework behavior.
func TestClaudeLibraryPreferencesWithholdKeychainSelection(t *testing.T) {
	for _, name := range []string{"com.apple.security.plist", "COM.APPLE.SECURITY.PLIST"} {
		t.Run(name, func(t *testing.T) {
			mgr, profile := claudeLibrarySourceFixture(t)
			hostPreferences := filepath.Join(mgr.RealHome(), "Library", "Preferences")
			writeFile(t, filepath.Join(hostPreferences, name), "synthetic-absolute-keychain-selection")
			writeFile(t, filepath.Join(hostPreferences, "app.plist"), "shared-app-preferences")
			preferences := filepath.Join(profile, "Library", "Preferences")
			if err := os.MkdirAll(preferences, 0o700); err != nil {
				t.Fatal(err)
			}
			layout := &providerLayout{
				provider:    "claude",
				realDirs:    []string{"Library", "Library/Preferences"},
				realEntries: []string{"Library/Keychains"},
			}
			beforeHost := snapshotClaudeLibraryTree(t, mgr.RealHome())
			for _, dir := range []string{"Library", "Library/Preferences"} {
				if err := mgr.populateInnerSymlinks(profile, dir, layout); err != nil {
					t.Fatal(err)
				}
			}
			if info, err := os.Lstat(preferences); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				t.Fatalf("Preferences was not kept private: %v %v", info, err)
			}
			if _, err := os.Lstat(filepath.Join(preferences, name)); !os.IsNotExist(err) {
				t.Fatalf("host Keychain selection was linked into the profile: %v", err)
			}
			if got := readFile(t, filepath.Join(preferences, "app.plist")); got != "shared-app-preferences" {
				t.Fatalf("ordinary preference did not pass through: %q", got)
			}
			if err := mgr.validateClaudeLibrary(profile); err != nil {
				t.Fatalf("new private Preferences layout was refused: %v", err)
			}
			if !maps.Equal(beforeHost, snapshotClaudeLibraryTree(t, mgr.RealHome())) {
				t.Fatal("mirroring changed host preferences or Keychains")
			}

			// Backfill only new shared entries; a private preference remains
			// private even when the host later writes the same filename.
			writeFile(t, filepath.Join(preferences, "local.plist"), "profile-owned")
			writeFile(t, filepath.Join(hostPreferences, "local.plist"), "host-owned")
			writeFile(t, filepath.Join(hostPreferences, "later.plist"), "later-shared")
			if err := os.Symlink("not-yet-created", filepath.Join(hostPreferences, "deferred.plist")); err != nil {
				t.Fatal(err)
			}
			beforeHost = snapshotClaudeLibraryTree(t, mgr.RealHome())
			if err := mgr.populateInnerSymlinks(profile, "Library/Preferences", layout); err != nil {
				t.Fatal(err)
			}
			if got := readFile(t, filepath.Join(preferences, "local.plist")); got != "profile-owned" {
				t.Fatalf("private preferences were replaced during backfill: %q", got)
			}
			if got := readFile(t, filepath.Join(preferences, "later.plist")); got != "later-shared" {
				t.Fatalf("new ordinary preference was not shared: %q", got)
			}
			if target, err := os.Readlink(filepath.Join(preferences, "deferred.plist")); err != nil || target != filepath.Join(hostPreferences, "deferred.plist") {
				t.Fatalf("ordinary dangling app preference was not preserved: %q %v", target, err)
			}
			if !maps.Equal(beforeHost, snapshotClaudeLibraryTree(t, mgr.RealHome())) {
				t.Fatal("backfill changed host preferences")
			}
		})
	}
}

func TestClaudeLibraryRejectsKeychainPreferencesReadOnly(t *testing.T) {
	for _, name := range []string{"shared-preferences", "private-preference", "linked-preference", "dangling-preference", "preference-directory"} {
		t.Run(name, func(t *testing.T) {
			mgr, profile := claudeLibrarySourceFixture(t)
			preferences := filepath.Join(profile, "Library", "Preferences")
			hostPreferences := filepath.Join(mgr.RealHome(), "Library", "Preferences")
			hostKeychain := filepath.Join(mgr.RealHome(), "Library", "Keychains", "login.keychain-db")
			hostSelection := filepath.Join(hostPreferences, "com.apple.security.plist")
			selection := filepath.Join(preferences, "com.apple.security.plist")
			document := "<plist><dict><key>DefaultKeychain</key><string>" + hostKeychain +
				"</string><key>private-marker</key><string>do-not-echo-preferences</string></dict></plist>"
			writeFile(t, hostSelection, document)
			if err := os.MkdirAll(filepath.Dir(preferences), 0o700); err != nil {
				t.Fatal(err)
			}
			if name == "shared-preferences" {
				if err := os.Symlink(hostPreferences, preferences); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.MkdirAll(preferences, 0o700); err != nil {
					t.Fatal(err)
				}
				switch name {
				case "private-preference":
					writeFile(t, selection, document)
				case "linked-preference":
					if err := os.Symlink(hostSelection, selection); err != nil {
						t.Fatal(err)
					}
				case "dangling-preference":
					if err := os.Symlink("missing", selection); err != nil {
						t.Fatal(err)
					}
				case "preference-directory":
					if err := os.Mkdir(selection, 0o700); err != nil {
						t.Fatal(err)
					}
				}
			}
			beforeProfile := snapshotClaudeLibraryTree(t, profile)
			beforeHost := snapshotClaudeLibraryTree(t, mgr.RealHome())
			err := mgr.validateClaudeLibrary(profile)
			if err == nil || !strings.Contains(err.Error(), "com.apple.security.plist") ||
				!strings.Contains(err.Error(), "new Claude shallow profile") {
				t.Fatalf("Keychain selection did not fail with recovery guidance: %v", err)
			}
			if strings.Contains(err.Error(), "do-not-echo-preferences") || strings.Contains(err.Error(), hostKeychain) {
				t.Fatal("validation disclosed preference contents")
			}
			if !maps.Equal(beforeProfile, snapshotClaudeLibraryTree(t, profile)) ||
				!maps.Equal(beforeHost, snapshotClaudeLibraryTree(t, mgr.RealHome())) {
				t.Fatal("validation changed the profile or host preferences")
			}
		})
	}
}

func TestHostKeychainPolicyIsRecordedAndGuarded(t *testing.T) {
	mgr, _ := claudeLibrarySourceFixture(t)
	home, err := mgr.Create("seat", CreateOptions{Provider: "claude"})
	if err != nil {
		t.Fatal(err)
	}
	metaPath := filepath.Join(home, ProfileMetaFilename)
	data, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatal(err)
	}
	var metadata map[string]json.RawMessage
	if err := json.Unmarshal(data, &metadata); err != nil {
		t.Fatal(err)
	}
	metadata["operator_extension"] = json.RawMessage(`{"keep":"unchanged"}`)
	data, err = json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(metaPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	beforeHost := snapshotClaudeLibraryTree(t, mgr.RealHome())
	beforeProfile := snapshotClaudeLibraryTree(t, home)
	if policy, err := mgr.CaptureHostKeychainPolicy("seat"); err != nil || policy.Enabled() {
		t.Fatalf("default profile gained host Keychain access: %v", err)
	}
	if _, err := mgr.SetHostKeychain("seat", true); err != nil {
		t.Fatal(err)
	}
	policy, err := mgr.CaptureHostKeychainPolicy("seat")
	if err != nil || !policy.Enabled() {
		t.Fatalf("explicit policy not recorded: %v", err)
	}
	if err := policy.Check(); err != nil {
		t.Fatal(err)
	}
	afterProfile := snapshotClaudeLibraryTree(t, home)
	for path, before := range beforeProfile {
		if path != metaPath && afterProfile[path] != before {
			t.Fatalf("recording the policy changed %s", path)
		}
	}
	if len(afterProfile) != len(beforeProfile) || !maps.Equal(beforeHost, snapshotClaudeLibraryTree(t, mgr.RealHome())) {
		t.Fatal("recording the policy changed host resources or profile layout")
	}
	data, err = os.ReadFile(metaPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &metadata); err != nil || !strings.Contains(string(metadata["operator_extension"]), "unchanged") {
		t.Fatalf("operator metadata was lost: %v", err)
	}
	beforeInfo, err := os.Stat(metaPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.SetHostKeychain("seat", true); err != nil {
		t.Fatal(err)
	}
	afterInfo, err := os.Stat(metaPath)
	if err != nil || !os.SameFile(beforeInfo, afterInfo) || !beforeInfo.ModTime().Equal(afterInfo.ModTime()) {
		t.Fatal("idempotent policy configuration rewrote metadata")
	}
	if _, err := mgr.SetHostKeychain("seat", false); err != nil {
		t.Fatal(err)
	}
	if err := policy.Check(); err == nil {
		t.Fatal("launch retained a revoked host-keychain policy")
	}
	if policy, err := mgr.CaptureHostKeychainPolicy("seat"); err != nil || policy.Enabled() {
		t.Fatalf("revoked policy remained enabled: %v", err)
	}
}

func TestHostKeychainPolicyRejectsUnrelatedOrLinkedMetadata(t *testing.T) {
	for _, kind := range []string{"codex", "metadata link", "different profile", "different real home"} {
		t.Run(kind, func(t *testing.T) {
			mgr, _ := claudeLibrarySourceFixture(t)
			tool := "claude"
			if kind == "codex" {
				tool = "codex"
				if _, err := mgr.Create("invalid", CreateOptions{Provider: tool, HostKeychain: true}); err == nil {
					t.Fatal("host-keychain creation accepted another provider")
				}
				if _, err := os.Lstat(filepath.Join(mgr.BaseDir(), "invalid")); !os.IsNotExist(err) {
					t.Fatal("rejected creation published a profile")
				}
			}
			home, err := mgr.Create("seat", CreateOptions{Provider: tool})
			if err != nil {
				t.Fatal(err)
			}
			metaPath := filepath.Join(home, ProfileMetaFilename)
			meta, err := readMeta(home)
			if err != nil {
				t.Fatal(err)
			}
			meta.HostKeychain = true
			switch kind {
			case "different profile":
				meta.Name = "another"
			case "different real home":
				meta.RealHome = t.TempDir()
			}
			if err := writeMeta(home, meta); err != nil {
				t.Fatal(err)
			}
			if kind == "metadata link" {
				backup := metaPath + ".preserved"
				if err := os.Rename(metaPath, backup); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(backup, metaPath); err != nil {
					t.Fatal(err)
				}
			}
			before := snapshotClaudeLibraryTree(t, home)
			if _, err := mgr.CaptureHostKeychainPolicy("seat"); err == nil {
				t.Fatal("invalid sidecar granted a host-keychain exception")
			}
			if _, err := mgr.SetHostKeychain("seat", true); err == nil {
				t.Fatal("invalid sidecar was rewritten")
			}
			if !maps.Equal(before, snapshotClaudeLibraryTree(t, home)) {
				t.Fatal("invalid metadata inspection changed the profile")
			}
		})
	}
}

func TestHostKeychainPolicyWriteCannotFollowReplacedHome(t *testing.T) {
	mgr, _ := claudeLibrarySourceFixture(t)
	home, err := mgr.Create("seat", CreateOptions{Provider: "claude"})
	if err != nil {
		t.Fatal(err)
	}
	captured, err := mgr.captureHostKeychainMeta("seat")
	if err != nil {
		t.Fatal(err)
	}
	beforeHost := snapshotClaudeLibraryTree(t, mgr.RealHome())
	check := captured.check
	replaced := false
	captured.check = func() error {
		if err := check(); err != nil {
			return err
		}
		if !replaced {
			replaced = true
			if err := os.Rename(home, home+".preserved"); err != nil {
				return err
			}
			return os.Symlink(mgr.RealHome(), home)
		}
		return nil
	}
	if err := saveHostKeychainPolicy(home, []byte(`{"host_keychain":true}`), captured); err == nil {
		t.Fatal("policy update followed a replaced shallow home")
	}
	if !maps.Equal(beforeHost, snapshotClaudeLibraryTree(t, mgr.RealHome())) {
		t.Fatal("policy update wrote through a host-home alias")
	}
	if got := readFile(t, filepath.Join(home+".preserved", ProfileMetaFilename)); got != string(captured.data) {
		t.Fatal("refused policy update changed the original sidecar")
	}
}

func TestHostKeychainPolicyRejectsPromotionOfCapturedDefault(t *testing.T) {
	for _, kind := range []string{"ordinary", "missing metadata", "invalid metadata", "linked metadata"} {
		t.Run(kind, func(t *testing.T) {
			mgr, _ := claudeLibrarySourceFixture(t)
			home, err := mgr.Create("seat", CreateOptions{Provider: "claude"})
			if err != nil {
				t.Fatal(err)
			}
			meta, err := readMeta(home)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(home, ProfileMetaFilename)
			switch kind {
			case "missing metadata", "linked metadata":
				if err := os.Rename(path, path+".preserved"); err != nil {
					t.Fatal(err)
				}
				if kind == "linked metadata" {
					if err := os.Symlink(path+".preserved", path); err != nil {
						t.Fatal(err)
					}
				}
			case "invalid metadata":
				writeFile(t, path, "invalid metadata")
			}
			policy, err := mgr.CaptureHostKeychainPolicy("seat")
			if err != nil || policy.Enabled() {
				t.Fatalf("capture default policy: %v", err)
			}
			meta.HostKeychain = true
			if err := writeMeta(home, meta); err != nil {
				t.Fatal(err)
			}
			before := snapshotClaudeLibraryTree(t, home)
			beforeHost := snapshotClaudeLibraryTree(t, mgr.RealHome())
			for _, check := range []func() error{policy.Check, policy.Validate, policy.Prepare} {
				if err := check(); err == nil {
					t.Fatal("captured default policy admitted a later host-keychain choice")
				}
			}
			if policy.Enabled() || !maps.Equal(before, snapshotClaudeLibraryTree(t, home)) ||
				!maps.Equal(beforeHost, snapshotClaudeLibraryTree(t, mgr.RealHome())) {
				t.Fatal("refused policy promotion changed the seat or host")
			}
		})
	}
}

func TestHostKeychainPolicyCannotChangeModeInsidePreparation(t *testing.T) {
	mgr, _ := claudeLibrarySourceFixture(t)
	home, err := mgr.Create("seat", CreateOptions{Provider: "claude"})
	if err != nil {
		t.Fatal(err)
	}
	policy, err := mgr.CaptureHostKeychainPolicy("seat")
	if err != nil {
		t.Fatal(err)
	}
	check := policy.check
	promoted := false
	policy.check = func() error {
		if err := check(); err != nil {
			return err
		}
		if !promoted {
			promoted = true
			_, err := mgr.SetHostKeychain("seat", true)
			return err
		}
		return nil
	}
	beforeHost := snapshotClaudeLibraryTree(t, mgr.RealHome())
	if err := policy.Prepare(); err == nil {
		t.Fatal("preparation ignored a policy change immediately after its first guard")
	}
	if policy.Enabled() {
		t.Fatal("preparation recaptured the wider host-keychain policy")
	}
	if runtime.GOOS == "darwin" {
		if _, err := os.Lstat(filepath.Join(home, "Library", "Keychains")); !os.IsNotExist(err) {
			t.Fatal("default preparation added host access after a metadata race")
		}
	}
	if !maps.Equal(beforeHost, snapshotClaudeLibraryTree(t, mgr.RealHome())) {
		t.Fatal("policy race changed the host home")
	}
}

// These tests exercise the same filesystem policy on Linux and macOS. They do
// not establish native security(1), gh, git, or Claude Keychain behavior.
func TestHostKeychainLibraryPreservesExistingSeats(t *testing.T) {
	for _, kind := range []string{"private library", "legacy library", "legacy preferences", "private preference", "private keychain", "unrelated preferences"} {
		t.Run(kind, func(t *testing.T) {
			mgr, home := claudeLibrarySourceFixture(t)
			hostLibrary := filepath.Join(mgr.RealHome(), "Library")
			writeFile(t, filepath.Join(hostLibrary, "Preferences", "com.apple.security.plist"), "synthetic-host-selection")
			writeFile(t, filepath.Join(hostLibrary, "Preferences", "app.plist"), "synthetic-app-preference")
			if err := os.MkdirAll(home, 0o700); err != nil {
				t.Fatal(err)
			}
			library := filepath.Join(home, "Library")
			preferences := filepath.Join(library, "Preferences")
			if kind == "legacy library" {
				if err := os.Symlink(hostLibrary, library); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.Mkdir(library, 0o700); err != nil {
					t.Fatal(err)
				}
				switch kind {
				case "legacy preferences":
					if err := os.Symlink(filepath.Join(hostLibrary, "Preferences"), preferences); err != nil {
						t.Fatal(err)
					}
				case "private preference":
					writeFile(t, filepath.Join(preferences, "com.apple.security.plist"), "profile-owned-selection")
				case "private keychain":
					writeFile(t, filepath.Join(library, "Keychains", "login.keychain-db"), "profile-owned-keychain")
				case "unrelated preferences":
					if err := os.Symlink(t.TempDir(), preferences); err != nil {
						t.Fatal(err)
					}
				}
			}
			beforeHost := snapshotClaudeLibraryTree(t, mgr.RealHome())
			beforeProfile := snapshotClaudeLibraryTree(t, home)
			err := mgr.prepareHostKeychainLibrary(home, func() error { return nil })
			wantError := kind == "private keychain" || kind == "unrelated preferences"
			if (err != nil) != wantError {
				t.Fatalf("prepare host-keychain layout: %v, want error %v", err, wantError)
			}
			if !maps.Equal(beforeHost, snapshotClaudeLibraryTree(t, mgr.RealHome())) {
				t.Fatal("host-keychain preparation modified the real home")
			}
			if wantError {
				if !maps.Equal(beforeProfile, snapshotClaudeLibraryTree(t, home)) {
					t.Fatal("rejected host-keychain layout was changed")
				}
				return
			}
			if got := readFile(t, filepath.Join(library, "Keychains", "login.keychain-db")); got != "host-secret" {
				t.Fatal("selected host Keychain is unavailable to the seat")
			}
			if kind == "private preference" && readFile(t, filepath.Join(preferences, "com.apple.security.plist")) != "profile-owned-selection" {
				t.Fatal("profile-owned preferences were overwritten")
			}
			if kind == "legacy preferences" {
				if _, err := os.Readlink(preferences); err != nil {
					t.Fatal("legacy whole-Preferences link was replaced")
				}
			}
			if err := mgr.validateClaudeLibrary(home); err == nil {
				t.Fatal("default isolation accepted the host-keychain layout")
			}
			after := snapshotClaudeLibraryTree(t, home)
			if err := mgr.prepareHostKeychainLibrary(home, func() error { return nil }); err != nil {
				t.Fatal(err)
			}
			if !maps.Equal(after, snapshotClaudeLibraryTree(t, home)) {
				t.Fatal("repeated host-keychain preparation changed the seat")
			}
		})
	}
}

func TestHostKeychainLibraryDoesNotFollowReplacedParents(t *testing.T) {
	mgr, home := claudeLibrarySourceFixture(t)
	if err := os.MkdirAll(filepath.Join(home, "Library", "Preferences"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(mgr.RealHome(), "Library", "Preferences", "com.apple.security.plist"), "host-selection")
	beforeHost := snapshotClaudeLibraryTree(t, mgr.RealHome())
	checks := 0
	err := mgr.prepareHostKeychainLibrary(home, func() error {
		checks++
		if checks == 3 {
			library := filepath.Join(home, "Library")
			if err := os.Rename(library, library+".preserved"); err != nil {
				return err
			}
			return os.Symlink(filepath.Join(mgr.RealHome(), "Library"), library)
		}
		return nil
	})
	if err == nil {
		t.Fatal("preparation followed an independently replaced Library")
	}
	if !maps.Equal(beforeHost, snapshotClaudeLibraryTree(t, mgr.RealHome())) {
		t.Fatal("replaced parent caused a write to the host Library")
	}
}

func TestHostKeychainTokenSettingsRejectOverrideAndReplacement(t *testing.T) {
	for _, body := range []string{
		`{"permissions":{"allow":["Read"]}}`,
		`{"permissions":{},"env":{"CLAUDE_CODE_DISABLE_AGENT_VIEW":"1"}}`,
		`{"apiKeyHelper":"synthetic-private-helper"}`,
		`{"env":{"CLAUDE_CODE_OAUTH_TOKEN":"synthetic-competing-token"}}`,
		`{"env":{"CLAUDE_CODE_OAUTH_TOKEN":""}}`,
		`{"env":{"claude_code_oauth_token":""}}`,
		`{"env":{"CLAUDE_CODE_DISABLE_AGENT_VIEW":"0"}}`,
		`{"env":{"claude_code_disable_agent_view":false}}`,
		`{"env":{"ANTHROPIC_BASE_URL":"https://example.invalid/private-route"}}`,
	} {
		t.Run(body, func(t *testing.T) {
			mgr, _ := claudeLibrarySourceFixture(t)
			home, err := mgr.Create("seat", CreateOptions{Provider: "claude", HostKeychain: true})
			if err != nil {
				t.Fatal(err)
			}
			settings := filepath.Join(home, ".claude", "settings.json")
			writeFile(t, settings, body)
			before := snapshotClaudeLibraryTree(t, home)
			check, err := mgr.CaptureHostKeychainTokenSettings("seat")
			wantError := !strings.Contains(body, "permissions")
			if (err != nil) != wantError {
				t.Fatalf("capture setup-token settings: %v, want error %v", err, wantError)
			}
			if !maps.Equal(before, snapshotClaudeLibraryTree(t, home)) {
				t.Fatal("settings inspection changed the seat")
			}
			if wantError {
				if strings.Contains(err.Error(), "synthetic-competing-token") || strings.Contains(err.Error(), "https://example.invalid/private-route") {
					t.Fatal("settings error disclosed a private value")
				}
				return
			}
			if err := check(); err != nil {
				t.Fatal(err)
			}
			writeFile(t, settings, `{"env":{"ANTHROPIC_API_KEY":"synthetic-later-account"}}`)
			if err := check(); err == nil {
				t.Fatal("captured token settings accepted a competing replacement")
			}
		})
	}
}
