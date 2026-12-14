package opencode

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
)

// Accounts addresses one OpenCode V2 database via the native CLI. Never
// attach to a running server: it may belong to a different profile.
type Accounts struct {
	binary string
	home   string
	env    []string
	check  func() error
}

type backupSecretEnvironmentKey struct{}

// WithBackupSecretEnvironment keeps an explicitly named backup passphrase
// variable out of isolated native subprocesses. The CAAM process environment
// is unchanged, and the profile's own required paths are still applied last.
func WithBackupSecretEnvironment(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, backupSecretEnvironmentKey{}, name)
}

// NativeAccounts uses the caller's native data directory and database.
func NativeAccounts() (*Accounts, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	// Run outside the project so local plugins cannot participate. Relative
	// storage paths could resolve to a different store after changing cwd.
	for _, key := range []string{"HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CONFIG_HOME", "OPENCODE_CONFIG_DIR", "OPENCODE_CONFIG"} {
		if path := os.Getenv(key); path != "" && !filepath.IsAbs(path) {
			return nil, fmt.Errorf("OpenCode requires an absolute %s", key)
		}
	}
	if db, set := os.LookupEnv("OPENCODE_DB"); set && (db == "" || db == ":memory:") {
		return nil, errors.New("OpenCode requires a persistent database")
	}
	return newAccounts(home, os.Environ(), func() error { return nil })
}

// ProfileAccounts must be used within the stopped profile's lease.
func ProfileAccounts(ctx context.Context, p *profile.Profile, check func() error) (*Accounts, error) {
	if p == nil || p.Provider != "opencode" || check == nil || strings.TrimSpace(p.BasePath) == "" {
		return nil, errors.New("expected a registered OpenCode profile")
	}
	changes, err := provider.ProfileEnvironment(ctx, New(), p)
	if err != nil {
		return nil, err
	}
	home := changes.Set["HOME"]
	inherited := os.Environ()
	if name, _ := ctx.Value(backupSecretEnvironmentKey{}).(string); name != "" {
		inherited = provider.MergeEnvironment(inherited, provider.EnvironmentChanges{Unset: []string{name}}, nil)
	}
	return newAccounts(home, provider.MergeEnvironment(inherited, changes, nil), func() error {
		if err := check(); err != nil {
			return err
		}
		return checkAccountPaths(home)
	})
}

func checkAccountPaths(home string) error {
	// Starting the native backend can initialize or migrate its database.
	for _, dir := range []string{"", ".local", ".local/share", ".local/share/opencode", ".local/state", ".local/state/opencode", ".config", ".config/opencode", ".cache", ".cache/opencode"} {
		info, err := os.Lstat(filepath.Join(home, dir))
		if dir != "" && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !info.IsDir() {
			return errors.New("missing or redirected OpenCode profile directory")
		}
	}
	data := filepath.Join(home, ".local", "share", "opencode")
	files, err := os.ReadDir(data)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, file := range files {
		if !strings.HasPrefix(file.Name(), "opencode") && file.Name() != "auth.json" {
			continue
		}
		info, err := file.Info()
		if err != nil || !info.Mode().IsRegular() || authfile.CheckSingleFileLink(filepath.Join(data, file.Name()), info) != nil {
			return errors.New("unsafe OpenCode account storage")
		}
	}
	return nil
}

func newAccounts(home string, env []string, check func() error) (*Accounts, error) {
	bin, err := exec.LookPath("opencode")
	if err != nil || !filepath.IsAbs(bin) {
		return nil, errors.New("OpenCode V2 executable unavailable on PATH")
	}
	return &Accounts{binary: bin, home: home, env: env, check: check}, nil
}

type accountOutput struct{ buf bytes.Buffer }

func (out *accountOutput) Write(data []byte) (int, error) {
	if len(data) > (2<<20)-out.buf.Len() {
		return 0, errors.New("OpenCode account output too large")
	}
	return out.buf.Write(data)
}

func (a *Accounts) run(ctx context.Context, input []byte, args ...string) ([]byte, error) {
	if err := a.check(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, a.binary, append([]string{"--standalone", "auth"}, args...)...)
	cmd.Dir, cmd.Env = a.home, a.env
	configureRunCancellation(cmd)
	if input != nil {
		cmd.Stdin = bytes.NewReader(input)
	}
	var out accountOutput
	cmd.Stdout = &out
	// Either provider diagnostics or raw JSON can contain credentials.
	err := cmd.Run()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, fmt.Errorf("OpenCode auth %s failed, check standalone V2 support", args[0])
	}
	if err := a.check(); err != nil {
		return nil, err
	}
	return out.buf.Bytes(), nil
}

// Account contains only public selectors and status. Labels, environment
// values, OAuth metadata and diagnostics stay private.
type Account struct {
	Integration string `json:"integration"`
	ID          string `json:"id,omitempty"`
	Method      string `json:"method"`
	Active      bool   `json:"active"`
	Shared      bool   `json:"shared,omitempty"`
	NeedsAuth   bool   `json:"needs_auth,omitempty"`
}

var accountID = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._:-]{0,255}$`)

var errInventory = errors.New("invalid or ambiguous OpenCode V2 account inventory")

// ErrSelectionChanged means a caller's selection is no longer current.
var ErrSelectionChanged = errors.New("OpenCode selection changed, inspect the current accounts before retrying")

// Disallow duplicate fields (including case aliases accepted by Go structs)
// before interpreting either a selection or an exported credential.
func validAccountJSON(data []byte) bool {
	if !utf8.Valid(data) || !json.Valid(data) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var read func(int) bool
	read = func(depth int) bool {
		if depth > 64 {
			return false
		}
		token, err := d.Token()
		if err != nil {
			return false
		}
		if token != json.Delim('{') && token != json.Delim('[') {
			return true
		}
		keys := make(map[string]bool)
		for d.More() {
			if token == json.Delim('{') {
				name, err := d.Token()
				key, ok := name.(string)
				key = strings.ToLower(key)
				if err != nil || !ok || keys[key] {
					return false
				}
				keys[key] = true
			}
			if !read(depth + 1) {
				return false
			}
		}
		_, err = d.Token()
		return err == nil
	}
	return read(0)
}

// List uses the non-secret interface. OpenCode resolves the first
// connection, which can be a shared sign-in ahead of the local selection.
func (a *Accounts) List(ctx context.Context) ([]Account, error) {
	data, err := a.run(ctx, nil, "list", "--format", "json")
	if err != nil {
		return nil, err
	}
	var rows []struct {
		ID          string
		Connections []struct {
			Type, ID, Method string
			Experimental     struct{ Identity string }
			Status           struct{ Status string }
		}
	}
	if !validAccountJSON(data) || json.Unmarshal(data, &rows) != nil || rows == nil {
		return nil, errInventory
	}
	result := make([]Account, 0)
	seen := make(map[string]bool)
	for _, row := range rows {
		if !accountID.MatchString(row.ID) || seen[row.ID] || len(row.Connections) == 0 {
			return nil, errInventory
		}
		seen[row.ID] = true
		ids := make(map[string]bool)
		for i, conn := range row.Connections {
			account := Account{Integration: row.ID, Active: i == 0}
			switch conn.Type {
			case "env":
				account.Method = "env"
			case "credential":
				if !accountID.MatchString(conn.ID) || ids[conn.ID] ||
					(conn.Method != "key" && conn.Method != "oauth" && conn.Method != "external") {
					return nil, errInventory
				}
				ids[conn.ID] = true
				account.ID, account.Method = conn.ID, conn.Method
				account.Shared = conn.Experimental.Identity != ""
				account.NeedsAuth = conn.Status.Status == "needs_auth"
			default:
				return nil, errInventory
			}
			result = append(result, account)
		}
	}
	return result, nil
}

func selectable(accounts []Account, integration, id string) (Account, error) {
	if !accountID.MatchString(integration) || !accountID.MatchString(id) {
		return Account{}, errors.New("expected exact OpenCode integration and credential IDs")
	}
	var target Account
	for _, account := range accounts {
		if account.Integration != integration {
			continue
		}
		if account.Shared {
			return Account{}, errors.New("shared OpenCode identities cannot be switched independently")
		}
		if account.ID == id {
			if account.NeedsAuth {
				return Account{}, errors.New("OpenCode account requires login")
			}
			target = account
		}
	}
	if target.ID != "" {
		return target, nil
	}
	return Account{}, errors.New("OpenCode credential ID not found for this integration")
}

// Switch selects a stored credential by exact ID, never by a label or index.
func (a *Accounts) Switch(ctx context.Context, integration, id string) error {
	return a.switchAccount(ctx, integration, id, nil)
}

// SwitchIfCurrent binds a delayed choice (such as a dashboard confirmation)
// to the account that was active when the choice was made.
func (a *Accounts) SwitchIfCurrent(ctx context.Context, integration, id, activeID string) error {
	return a.switchAccount(ctx, integration, id, &activeID)
}

func (a *Accounts) switchAccount(ctx context.Context, integration, id string, expected *string) error {
	accounts, err := a.List(ctx)
	if err != nil {
		return err
	}
	if expected != nil {
		active := ""
		for _, row := range accounts {
			if row.Integration == integration && row.Active {
				active = row.ID
				break
			}
		}
		if *expected != active {
			return ErrSelectionChanged
		}
	}
	target, err := selectable(accounts, integration, id)
	if err != nil || target.Active {
		return err
	}
	if _, err := a.run(ctx, nil, "switch", integration, id); err != nil {
		return fmt.Errorf("selection may have changed, inspect OpenCode accounts: %w", err)
	}
	after, err := a.List(ctx)
	if err != nil {
		return fmt.Errorf("could not verify OpenCode selection after switch: %w", err)
	}
	selected, err := selectable(after, integration, id)
	if err != nil || !selected.Active || selected.Method != target.Method {
		return errors.New("OpenCode did not confirm the requested account after switch, inspect the current selection")
	}
	// Confirm that the switch preserved all other stored logins, including
	// the effective selections for integrations we didn't ask to change.
	remaining := make(map[[2]string]Account, len(after))
	for _, account := range after {
		remaining[[2]string{account.Integration, account.ID}] = account
	}
	for _, prior := range accounts {
		if prior.ID == "" {
			continue
		}
		now := remaining[[2]string{prior.Integration, prior.ID}]
		if now.Method != prior.Method || now.Shared != prior.Shared ||
			prior.Integration != integration && now.Active != prior.Active {
			return errors.New("another OpenCode account changed during switch, inspect the current selections")
		}
	}
	return nil
}
