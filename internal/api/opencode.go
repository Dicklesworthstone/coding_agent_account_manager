package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider/opencode"
)

type openCodeProfile struct {
	Name   string `json:"name"`
	Locked bool   `json:"locked"`
}

// Reading the profile picker must never start an agent or migrate a database.
// Use registrations only, without consulting legacy auth.json identities.
func (s *Server) handleOpenCodeProfiles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.jsonError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	store := s.handlers.profiles
	if store == nil || store.BasePath() == "" {
		s.jsonError(w, http.StatusServiceUnavailable, "profile store unavailable")
		return
	}
	entries, err := os.ReadDir(store.ProfilePath("opencode", ""))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		s.jsonError(w, http.StatusInternalServerError, "cannot read OpenCode registrations")
		return
	}
	rows := []openCodeProfile{}
	for _, entry := range entries {
		if r.Context().Err() != nil {
			return
		}
		if !entry.IsDir() || !openCodeName.MatchString(entry.Name()) || authfile.IsPrivateVaultEntry(entry.Name()) {
			continue
		}
		p, check, err := store.LoadRegistration("opencode", entry.Name())
		if err != nil || p.Name != entry.Name() {
			continue
		}
		_, lockErr := os.Lstat(p.LockPath())
		if check() == nil {
			rows = append(rows, openCodeProfile{Name: p.Name, Locked: !errors.Is(lockErr, os.ErrNotExist)})
		}
	}
	s.jsonResponse(w, map[string]any{"profiles": rows})
}

type openCodeRequest struct {
	Action      string `json:"action"`
	Profile     string `json:"profile,omitempty"`
	Source      string `json:"source,omitempty"`
	Integration string `json:"integration,omitempty"`
	ID          string `json:"id,omitempty"`
	Revision    string `json:"revision,omitempty"`
}

type openCodeInventory struct {
	Action   string             `json:"action"`
	Profile  string             `json:"profile,omitempty"`
	Native   []opencode.Account `json:"native"`
	Isolated []opencode.Account `json:"isolated"`
	Revision string             `json:"revision"`
}

// Keep a bounded set of single-use confirmations, protected by openCodeMu.
// Two empty accounts can have identical inventories even if an isolated
// profile was replaced. Bind each view to the registration and home too.
// No credentials, file contents or labels are retained.
type openCodeView struct {
	token      string
	digest     [sha256.Size]byte
	meta, home os.FileInfo
}

func (s *Server) confirmOpenCodeView(view *openCodeInventory, p *profile.Profile, revision string) error {
	encoded, err := json.Marshal(view)
	if err != nil {
		return err
	}
	current := openCodeView{digest: sha256.Sum256(encoded)}
	if p != nil {
		current.meta, err = os.Lstat(p.MetaPath())
		if err != nil || !current.meta.Mode().IsRegular() {
			return opencode.ErrSelectionChanged
		}
		current.home, err = os.Lstat(p.HomePath())
		if err != nil || !current.home.IsDir() {
			return opencode.ErrSelectionChanged
		}
	}
	if revision == "" {
		var nonce [sha256.Size]byte
		rand.Read(nonce[:])
		current.token = hex.EncodeToString(nonce[:])
		if len(s.openCodeViews) >= 64 {
			s.openCodeViews = slices.Delete(s.openCodeViews, 0, 1)
		}
		s.openCodeViews = append(s.openCodeViews, current)
		view.Revision = current.token
		return nil
	}
	for i, prior := range s.openCodeViews {
		if prior.token != revision {
			continue
		}
		s.openCodeViews = slices.Delete(s.openCodeViews, i, i+1)
		if prior.digest != current.digest || p != nil &&
			(!os.SameFile(prior.meta, current.meta) || !prior.meta.ModTime().Equal(current.meta.ModTime()) ||
				!os.SameFile(prior.home, current.home)) {
			return opencode.ErrSelectionChanged
		}
		return nil
	}
	return opencode.ErrSelectionChanged
}

var openCodeSelector = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._:-]{0,255}$`)
var openCodeName = regexp.MustCompile(`^[a-zA-Z0-9_@+-][a-zA-Z0-9_.@+-]*$`)

// Decode one flat string object. A duplicate, differently cased or null
// profile must never silently retarget a requested operation to the host.
func readOpenCodeRequest(body io.Reader) (openCodeRequest, bool) {
	var req openCodeRequest
	fields := map[string]*string{
		"action": &req.Action, "profile": &req.Profile, "source": &req.Source,
		"integration": &req.Integration, "id": &req.ID, "revision": &req.Revision,
	}
	d := json.NewDecoder(body)
	if first, err := d.Token(); err != nil || first != json.Delim('{') {
		return req, false
	}
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		out := fields[name]
		if err != nil || !ok || out == nil || d.Decode(out) != nil || *out == "" {
			return req, false
		}
		delete(fields, name)
	}
	if last, err := d.Token(); err != nil || last != json.Delim('}') {
		return req, false
	}
	if _, err := d.Token(); err != io.EOF || req.Profile != "" && (!openCodeName.MatchString(req.Profile) || authfile.IsPrivateVaultEntry(req.Profile)) {
		return req, false
	}
	if req.Action == "list" {
		return req, req.ID == "" && req.Source == "" && req.Integration == "" && req.Revision == ""
	}
	hash, err := hex.DecodeString(req.Revision)
	if err != nil || len(hash) != sha256.Size || !openCodeSelector.MatchString(req.ID) || !openCodeSelector.MatchString(req.Integration) {
		return req, false
	}
	switch req.Action {
	case "switch":
		return req, req.Source == "native" || req.Source == "isolated" && req.Profile != ""
	case "capture":
		return req, req.Source == "native" && req.Profile != ""
	case "activate":
		return req, req.Source == "isolated" && req.Profile != ""
	}
	return req, false
}

func (s *Server) handleOpenCode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.jsonError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	req, ok := readOpenCodeRequest(http.MaxBytesReader(w, r.Body, 4096))
	if !ok {
		s.jsonError(w, http.StatusBadRequest, "invalid OpenCode account request")
		return
	}
	if !s.openCodeMu.TryLock() {
		s.jsonError(w, http.StatusConflict, "another OpenCode operation is running")
		return
	}
	defer s.openCodeMu.Unlock()
	// A verified transfer starts multiple standalone processes. Keep the
	// per-command limit and allow time to return a partial-failure response.
	const budget = 2 * time.Minute
	deadline := time.Now().Add(budget + 5*time.Second)
	if err := http.NewResponseController(w).SetWriteDeadline(deadline); err != nil && !errors.Is(err, http.ErrNotSupported) {
		s.jsonError(w, http.StatusServiceUnavailable, "cannot start OpenCode operation")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), budget)
	defer cancel()
	result, err := s.openCodeAction(ctx, req)
	switch {
	case err == nil:
		s.jsonResponse(w, result)
	case errors.Is(err, context.DeadlineExceeded):
		s.jsonError(w, http.StatusGatewayTimeout, "OpenCode timed out. Reload both account lists before retrying.")
	case errors.Is(err, opencode.ErrSelectionChanged):
		s.jsonError(w, http.StatusConflict, "OpenCode selection changed. Reload the accounts before retrying.")
	case req.Action == "list":
		s.jsonError(w, http.StatusConflict, "Cannot inspect accounts. Check OpenCode V2 and stop the selected profile.")
	default:
		// Never relay native errors, filesystem paths, grant data or stderr.
		s.jsonError(w, http.StatusConflict, "OpenCode did not confirm the change. Inspect both account lists before retrying.")
	}
}

func (s *Server) openCodeAction(ctx context.Context, req openCodeRequest) (any, error) {
	h := s.handlers
	native, err := opencode.NativeAccounts()
	if err != nil {
		return nil, err
	}
	var result any
	var selected *profile.Profile
	use := func(isolated *opencode.Accounts) error {
		view := openCodeInventory{Action: "list", Profile: req.Profile, Isolated: []opencode.Account{}}
		var err error
		view.Native, err = native.List(ctx)
		if err != nil {
			return err
		}
		if isolated != nil {
			view.Isolated, err = isolated.List(ctx)
			if err != nil {
				return err
			}
		}
		// Bind confirmation to both displayed selections, their order,
		// authentication status and the explicit profile namespace.
		if err := s.confirmOpenCodeView(&view, selected, req.Revision); err != nil {
			return err
		}
		if req.Action == "list" {
			result = view
			return nil
		}
		from, to := native, isolated
		source, dest := view.Native, view.Isolated
		if req.Source == "isolated" {
			from, to = isolated, native
			source, dest = dest, source
		}
		current := func(rows []opencode.Account) string {
			for _, row := range rows {
				if row.Integration == req.Integration && row.Active {
					return row.ID
				}
			}
			return ""
		}
		if req.Action == "switch" {
			err = from.SwitchIfCurrent(ctx, req.Integration, req.ID, current(source))
		} else {
			if current(source) != req.ID || to == nil {
				return opencode.ErrSelectionChanged
			}
			_, err = opencode.TransferIfCurrent(ctx, from, to, req.Integration, opencode.AccountSelection{
				SourceID: req.ID, DestinationID: current(dest),
			})
		}
		if err != nil {
			return err
		}
		req.Revision = ""
		result = struct {
			openCodeRequest
			Success bool `json:"success"`
		}{req, true}
		return nil
	}
	run := func(isolated *opencode.Accounts) error {
		if req.Action == "list" || req.Action == "switch" && req.Source == "isolated" {
			return use(isolated)
		}
		if h.vault == nil {
			return errors.New("vault unavailable")
		}
		return h.vault.WithMutationLockContext(ctx, func() error { return use(isolated) })
	}
	if req.Profile == "" {
		err = run(nil)
	} else if h.profiles == nil {
		return nil, errors.New("profile store unavailable")
	} else {
		err = h.profiles.WithStoppedProfile(ctx, "opencode", req.Profile, func(p *profile.Profile, check func() error) error {
			selected = p
			isolated, err := opencode.ProfileAccounts(ctx, p, check)
			if err != nil {
				return err
			}
			return run(isolated)
		})
	}
	return result, err
}
