// Package api provides a local HTTP API server for caam.
package api

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/fsnotify/fsnotify"
)

// Server is the local HTTP API server.
type Server struct {
	port          int
	token         string
	tokenPath     string
	logger        *slog.Logger
	httpServer    *http.Server
	handlers      *Handlers
	lifecycleMu   sync.Mutex
	openCodeMu    sync.Mutex
	openCodeViews []openCodeView

	// SSE clients for live updates. A resync request survives either queue
	// overflowing so clients can recover by refetching authoritative state.
	sseClients   map[chan Event]struct{}
	sseMu        sync.RWMutex
	eventCh      chan Event
	resyncCh     chan struct{}
	shutdownOnce sync.Once
	shutdownCh   chan struct{}
	closed       atomic.Bool
}

// Config holds server configuration.
type Config struct {
	Port      int
	TokenPath string
	Logger    *slog.Logger
}

// DefaultConfig returns sensible defaults.
func DefaultConfig() Config {
	return Config{
		// 7891 is the local auth-agent's port; both run on the same machine.
		Port:      7892,
		TokenPath: defaultTokenPath(),
		Logger:    slog.Default(),
	}
}

// defaultTokenPath returns the default path for storing the API token.
func defaultTokenPath() string {
	if caamHome := os.Getenv("CAAM_HOME"); caamHome != "" {
		return filepath.Join(caamHome, ".api_token")
	}
	homeDir, _ := os.UserHomeDir()
	return filepath.Join(homeDir, ".config", "caam", ".api_token")
}

// NewServer creates a new API server.
func NewServer(cfg Config, handlers *Handlers) (*Server, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if handlers == nil {
		return nil, fmt.Errorf("handlers cannot be nil")
	}

	s := &Server{
		port:       cfg.Port,
		tokenPath:  cfg.TokenPath,
		logger:     cfg.Logger,
		handlers:   handlers,
		sseClients: make(map[chan Event]struct{}),
		eventCh:    make(chan Event, 100),
		resyncCh:   make(chan struct{}, 1),
		shutdownCh: make(chan struct{}),
	}

	// Load or generate token
	token, err := s.loadOrGenerateToken()
	if err != nil {
		return nil, fmt.Errorf("token setup: %w", err)
	}
	s.token = token

	return s, nil
}

// loadOrGenerateToken loads an existing token or generates a new one.
func (s *Server) loadOrGenerateToken() (string, error) {
	// Ensure directory exists
	if err := os.MkdirAll(filepath.Dir(s.tokenPath), 0700); err != nil {
		return "", err
	}

	// Try to read existing token
	data, err := os.ReadFile(s.tokenPath)
	if err == nil && len(data) > 0 {
		token := strings.TrimSpace(string(data))
		if token != "" {
			return token, nil
		}
	}

	// Generate new token
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return "", err
	}
	token := hex.EncodeToString(tokenBytes)

	// Save token with restricted permissions
	if err := os.WriteFile(s.tokenPath, []byte(token), 0600); err != nil {
		return "", err
	}

	return token, nil
}

// Token returns the API authentication token.
func (s *Server) Token() string {
	return s.token
}

func (s *Server) handler() http.Handler {
	mux := http.NewServeMux()

	// Health check (no auth required)
	mux.HandleFunc("/health", s.handleHealth)

	// Auth-protected endpoints
	mux.HandleFunc("/api/v1/status", s.authMiddleware(s.handleStatus))
	mux.HandleFunc("/api/v1/profiles", s.authMiddleware(s.handleProfiles))
	mux.HandleFunc("/api/v1/isolated-profiles", s.authMiddleware(s.handleIsolatedProfiles))
	mux.HandleFunc("/api/v1/profiles/", s.authMiddleware(s.handleProfileAction))
	mux.HandleFunc("/api/v1/usage", s.authMiddleware(s.handleUsage))
	mux.HandleFunc("/api/v1/activity", s.authMiddleware(s.handleActivity))
	mux.HandleFunc("/api/v1/coordinators", s.authMiddleware(s.handleCoordinators))
	mux.HandleFunc("/api/v1/actions/activate", s.authMiddleware(s.handleActivate))
	mux.HandleFunc("/api/v1/actions/backup", s.authMiddleware(s.handleBackup))
	mux.HandleFunc("/api/v1/actions/backup-isolated", s.authMiddleware(s.handleIsolatedBackup))
	mux.HandleFunc("/api/v1/actions/quota", s.authMiddleware(s.handleQuota))
	mux.HandleFunc("/api/v1/opencode/profiles", s.authMiddleware(s.handleOpenCodeProfiles))
	mux.HandleFunc("/api/v1/actions/opencode", s.authMiddleware(s.handleOpenCode))
	mux.HandleFunc("/api/v1/events", s.authMiddleware(s.handleSSE))

	return s.corsMiddleware(mux)
}

// Start starts the server.
func (s *Server) Start() error {
	s.lifecycleMu.Lock()
	if s.closed.Load() {
		s.lifecycleMu.Unlock()
		return http.ErrServerClosed
	}
	if s.httpServer != nil {
		s.lifecycleMu.Unlock()
		return fmt.Errorf("API server already started")
	}

	// Bind to localhost only.
	addr := fmt.Sprintf("127.0.0.1:%d", s.port)
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		s.lifecycleMu.Unlock()
		return fmt.Errorf("listen %s: %w", addr, err)
	}

	server := &http.Server{
		Handler:      s.handler(),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}
	s.httpServer = server
	s.lifecycleMu.Unlock()

	// SSE connections and their broadcaster must also stop if Serve fails.
	defer s.closeStreams()
	go s.broadcastEvents()
	stopWatching := s.watchStateChanges()
	defer stopWatching()

	s.logger.Info("API server starting", "addr", addr)
	return server.Serve(listener)
}

// Stop gracefully stops the server.
func (s *Server) Stop(ctx context.Context) error {
	s.closeStreams()
	s.lifecycleMu.Lock()
	server := s.httpServer
	s.lifecycleMu.Unlock()
	if server != nil {
		return server.Shutdown(ctx)
	}
	return nil
}

func (s *Server) closeStreams() {
	s.shutdownOnce.Do(func() {
		s.sseMu.Lock()
		s.closed.Store(true)
		close(s.shutdownCh)
		s.sseMu.Unlock()
	})
}

// Port returns the configured port.
func (s *Server) Port() int {
	return s.port
}

// Emit sends an event to all SSE clients.
// Events invalidate cached resources; payloads are context, not state snapshots.
// Consumers refetch authoritative REST data and coalesce or cancel stale fetches.
func (s *Server) Emit(event Event) {
	if s.closed.Load() {
		return
	}
	select {
	case s.eventCh <- event:
	default:
		// Do not silently lose the last update when the producer queue fills.
		// One coalesced notification is enough: resync means refetch state.
		select {
		case s.resyncCh <- struct{}{}:
		default:
		}
	}
}

// broadcastEvents sends events to all SSE clients.
func (s *Server) broadcastEvents() {
	for {
		select {
		case <-s.shutdownCh:
			return
		case <-s.resyncCh:
			s.broadcast(resyncEvent())
		case event := <-s.eventCh:
			s.broadcast(event)
		}
	}
}

// broadcast never waits for a client. Replace a full client queue with a
// resync marker rather than letting that client permanently miss a change.
func (s *Server) broadcast(event Event) {
	s.sseMu.Lock()
	defer s.sseMu.Unlock()
	for clientCh := range s.sseClients {
		select {
		case clientCh <- event:
		default:
		drain:
			for {
				select {
				case <-clientCh:
				default:
					break drain
				}
			}
			clientCh <- resyncEvent()
		}
	}
}

// resync is an invalidation, not a replay cursor or a state snapshot. Its
// payload contains only public resource names, never credentials or errors.
func resyncEvent() Event {
	return Event{
		Type:      "resync",
		Timestamp: time.Now(),
		Data: map[string]any{
			"resources": []string{"status", "profiles", "usage", "activity", "coordinators"},
		},
	}
}

// stateChangeSource is one authoritative file, the saved-profile tree, or a
// registered isolated inventory. Observation reads directory and registration
// metadata only; credential contents never enter an event. REST handlers remain
// responsible for loading and redacting state.
type stateChangeSource struct {
	path            string
	tree            bool
	registrations   bool
	registeredFiles func(string) []string
	profileFiles    map[string][]string
}

const maxStateWatchDirectories = 4096

type stateChangeWatcher struct {
	watcher *fsnotify.Watcher
	sources []stateChangeSource
	active  []stateChangeSource
	dirs    map[string]os.FileInfo
	limit   int
}

func newStateChangeWatcher(sources []stateChangeSource) (*stateChangeWatcher, error) {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, err
	}
	w := &stateChangeWatcher{watcher: watcher, dirs: make(map[string]os.FileInfo), limit: maxStateWatchDirectories}
	for _, source := range sources {
		if source.path == "" {
			continue
		}
		path, err := filepath.Abs(source.path)
		if err != nil {
			_ = watcher.Close()
			return nil, err
		}
		source.path = filepath.Clean(path)
		w.sources = append(w.sources, source)
	}
	if err := w.reconcile(); err != nil {
		_ = watcher.Close()
		return nil, err
	}
	return w, nil
}

// withinStatePath uses path components, never a string-prefix approximation.
func withinStatePath(root, path string) bool {
	relative, err := filepath.Rel(root, path)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

// Isolated inventory observes registration and session locks plus the finite
// credential candidates supplied for validated accounts. Only the ancestors
// of those files can consume watches; tool caches and history stay excluded.
func (source stateChangeSource) contains(path string, directory bool) bool {
	if !withinStatePath(source.path, path) {
		return false
	}
	if source.tree || path == source.path {
		return true
	}
	if !source.registrations {
		return false
	}
	relative, err := filepath.Rel(source.path, path)
	if err != nil {
		return false
	}
	parts := strings.Split(relative, string(filepath.Separator))
	if len(parts) == 1 || (!directory && len(parts) == 2 && (parts[1] == "profile.json" || parts[1] == ".lock")) {
		return true
	}
	relative = filepath.Join(parts[1:]...)
	for _, file := range source.profileFiles[parts[0]] {
		if relative == file {
			return !directory
		}
		if withinStatePath(relative, file) {
			return true
		}
	}
	return false
}

func (w *stateChangeWatcher) matches(event fsnotify.Event) bool {
	if event.Op&(fsnotify.Create|fsnotify.Write|fsnotify.Remove|fsnotify.Rename|fsnotify.Chmod) == 0 {
		return false
	}
	path := filepath.Clean(event.Name)
	for _, source := range w.active {
		if source.contains(path, false) {
			return true
		}
		// A missing parent can appear later, or an existing parent can be
		// replaced. Its ancestors stay watched so the source can be rearmed.
		if event.Op&(fsnotify.Create|fsnotify.Remove|fsnotify.Rename|fsnotify.Chmod) != 0 &&
			withinStatePath(path, source.path) {
			return true
		}
	}
	return false
}

// reconcile installs each directory watch before walking its children. A
// concurrent new child is therefore either discovered by the walk or queued
// as a filesystem event. Only the configured vault is traversed recursively;
// symlink children and private staging/recovery directories are not traversed.
func (w *stateChangeWatcher) reconcile() error {
	active := make([]stateChangeSource, 0, len(w.sources)*2)
	for _, source := range w.sources {
		if source.registeredFiles != nil {
			// Refresh names on registration changes without opening any native
			// credential file or descending into arbitrary private directories.
			source.profileFiles = make(map[string][]string)
			entries, err := os.ReadDir(source.path)
			if err != nil && !os.IsNotExist(err) {
				return err
			}
			for _, entry := range entries {
				if !entry.IsDir() || !authfile.IsAutoSelectableProfile(entry.Name()) {
					continue
				}
				if files := source.registeredFiles(entry.Name()); len(files) != 0 {
					source.profileFiles[entry.Name()] = files
				}
			}
		}
		active = append(active, source)
		if resolved, err := filepath.EvalSymlinks(source.path); err == nil && resolved != source.path {
			alias := source
			alias.path = resolved
			active = append(active, alias)
		}
	}
	w.active = active
	// Remove obsolete aliases before adding a replacement tree. Bound active
	// directory registrations, including during a reconcile that later fails.
	for path, previous := range w.dirs {
		needed := false
		for _, source := range active {
			if withinStatePath(path, source.path) || source.contains(path, true) {
				needed = true
				break
			}
		}
		info, err := os.Stat(path)
		if !needed || err != nil || !info.IsDir() || !os.SameFile(previous, info) {
			w.removeWatchedDir(path)
		}
	}
	desired := make(map[string]bool)
	desiredInfos := make([]os.FileInfo, 0, len(w.dirs)+len(active))
	sameDesired := func(info os.FileInfo) bool {
		for _, seen := range desiredInfos {
			if os.SameFile(seen, info) {
				return true
			}
		}
		return false
	}
	add := func(path string) (bool, error) {
		if desired[path] {
			return true, nil
		}
		info, err := os.Stat(path)
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if !info.IsDir() {
			return true, fmt.Errorf("state watch parent is not a directory")
		}
		// Do not register duplicate OS watches for the same directory inode
		// reached via a host symlink alias (for example macOS /var -> /private/var).
		if sameDesired(info) {
			return true, nil
		}
		if previous := w.dirs[path]; previous != nil && !os.SameFile(previous, info) {
			w.removeWatchedDir(path)
		}
		if w.dirs[path] == nil {
			for watched, watchedInfo := range w.dirs {
				if !desired[watched] && os.SameFile(watchedInfo, info) {
					w.removeWatchedDir(watched)
				}
			}
			if len(w.dirs) >= w.limit {
				return true, fmt.Errorf("state watch directory limit reached")
			}
			// Clear any stale internal file watches (e.g. kqueue child fds left
			// orphaned after a watched directory was renamed away) before re-adding.
			w.removeStaleChildFileWatches(path)
		}
		// Add is idempotent and also rearms watches removed by the OS. On kqueue
		// backends, watchDirectoryFiles can return ENOENT if an unrelated child
		// vanishes while enumerating a busy ancestor (such as /var/folders/.../T)
		// after the directory's NOTE_WRITE watch is already installed. Retry a
		// clean rescan once; if churn persists while the directory itself still
		// exists, finalize the already-installed directory watch without dropping it.
		addErr := w.watcher.Add(path)
		if addErr != nil && errors.Is(addErr, os.ErrNotExist) {
			if _, statErr := os.Stat(path); errors.Is(statErr, os.ErrNotExist) {
				_ = w.watcher.Remove(path)
				return false, nil
			}
			_ = w.watcher.Remove(path)
			addErr = w.watcher.Add(path)
			if addErr != nil && errors.Is(addErr, os.ErrNotExist) {
				if _, statErr := os.Stat(path); errors.Is(statErr, os.ErrNotExist) {
					_ = w.watcher.Remove(path)
					return false, nil
				}
				addErr = w.watcher.Add(path)
			}
		}
		if addErr != nil {
			if errors.Is(addErr, os.ErrNotExist) {
				if _, statErr := os.Stat(path); errors.Is(statErr, os.ErrNotExist) {
					_ = w.watcher.Remove(path)
					return false, nil
				}
			}
			return true, addErr
		}
		desired[path] = true
		desiredInfos = append(desiredInfos, info)
		w.dirs[path] = info
		return true, nil
	}
	kqueuePlatform := isKqueuePlatform()
	for _, source := range active {
		// Watching parents handles atomic file replacement. Ancestors also
		// cover absent sources and whole-directory replacement without a poll.
		// On kqueue platforms (macOS/BSD), fsnotify opens an fd per entry in
		// every watched directory, so bound ancestor watches to the nearest
		// existing parent and grandparent rather than scanning shared system
		// temp/root directories such as /var/folders/.../T or /.
		existingAncestors := 0
		for parent := filepath.Dir(source.path); ; parent = filepath.Dir(parent) {
			if kqueuePlatform && existingAncestors >= 1 && isSharedKqueueAncestor(parent) {
				break
			}
			exists, err := add(parent)
			if err != nil {
				return err
			}
			if exists {
				existingAncestors++
				if kqueuePlatform && existingAncestors >= 2 {
					break
				}
			}
			if filepath.Dir(parent) == parent {
				break
			}
		}
		if !source.tree && !source.registrations {
			continue
		}
		err := filepath.WalkDir(source.path, func(path string, entry fs.DirEntry, err error) error {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			if err != nil {
				return err
			}
			if entry.Type()&os.ModeSymlink != 0 || !entry.IsDir() {
				return nil
			}
			if path != source.path && authfile.IsPrivateVaultEntry(entry.Name()) {
				return filepath.SkipDir
			}
			if !source.contains(path, true) {
				return filepath.SkipDir
			}
			_, err = add(path)
			return err
		})
		if err != nil {
			return err
		}
	}
	for path := range w.dirs {
		if !desired[path] {
			w.removeWatchedDir(path)
		}
	}
	return nil
}

func isKqueuePlatform() bool {
	switch runtime.GOOS {
	case "darwin", "freebsd", "openbsd", "netbsd", "dragonfly":
		return true
	default:
		return false
	}
}

// isSharedKqueueAncestor identifies high-fanout system parent directories
// (such as macOS TMPDIR /var/folders/.../T, /tmp, /Users, or /) that must not
// be added as speculative grandparent watches on kqueue once a closer existing
// ancestor is already watched.
func isSharedKqueueAncestor(path string) bool {
	clean := filepath.Clean(path)
	if filepath.Dir(clean) == clean {
		return true
	}
	for _, candidate := range []string{os.TempDir(), "/tmp", "/private/tmp", "/var", "/private/var", "/private", "/Users", "/home"} {
		if candidate == "" {
			continue
		}
		cleanedCandidate := filepath.Clean(candidate)
		if clean == cleanedCandidate {
			return true
		}
		if resolved, err := filepath.EvalSymlinks(cleanedCandidate); err == nil && clean == filepath.Clean(resolved) {
			return true
		}
	}
	return false
}

func (w *stateChangeWatcher) removeWatchedDir(path string) {
	_ = w.watcher.Remove(path)
	delete(w.dirs, path)
	w.removeStaleChildFileWatches(path)
}

// removeStaleChildFileWatches drops orphaned direct child file watches under a
// removed or replaced directory. On kqueue backends, fsnotify removes a renamed
// directory watch without unwatching its internal child file descriptors, so a
// recreated directory at the same path would otherwise keep pointing at old
// inodes instead of observing new files. Only direct children of dir are
// removed so watching an ancestor never unregisters a descendant's file watch.
func (w *stateChangeWatcher) removeStaleChildFileWatches(dir string) {
	for _, source := range w.active {
		if filepath.Dir(source.path) == dir && !source.tree && !source.registrations {
			_ = w.watcher.Remove(source.path)
		}
		if (source.tree || source.registrations) && source.contains(dir, true) {
			if entries, err := os.ReadDir(dir); err == nil {
				for _, entry := range entries {
					if !entry.IsDir() {
						_ = w.watcher.Remove(filepath.Join(dir, entry.Name()))
					}
				}
			}
		}
	}
}

func (w *stateChangeWatcher) forget(path string) {
	for watched := range w.dirs {
		if withinStatePath(path, watched) {
			w.removeWatchedDir(watched)
		}
	}
	for _, source := range w.active {
		if source.path != path && withinStatePath(path, source.path) && !source.tree && !source.registrations {
			_ = w.watcher.Remove(source.path)
		}
	}
}

// watchStateChanges adds passive invalidation for changes made by other CAAM
// processes and native CLIs. It never queries providers or reads credential
// contents. Timed client refresh remains necessary for clock-based state,
// native keychains, remote coordinator health and unsupported filesystems.
func (s *Server) watchStateChanges() func() {
	w, err := newStateChangeWatcher(s.handlers.stateChangeSources())
	if err != nil {
		s.logger.Warn("filesystem notifications unavailable; periodic dashboard refresh remains active")
		return func() {}
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		defer w.watcher.Close()
		var timer *time.Timer
		var tick <-chan time.Time
		reconcile := false
		defer func() {
			if timer != nil {
				timer.Stop()
			}
		}()
		queue := func() {
			if timer == nil {
				timer = time.NewTimer(100 * time.Millisecond)
				tick = timer.C
			}
		}
		for {
			select {
			case <-stop:
				return
			case <-s.shutdownCh:
				return
			case event, ok := <-w.watcher.Events:
				if !ok {
					return
				}
				if !w.matches(event) {
					continue
				}
				if event.Op&(fsnotify.Remove|fsnotify.Rename) != 0 {
					w.forget(filepath.Clean(event.Name))
				}
				if event.Op&(fsnotify.Create|fsnotify.Remove|fsnotify.Rename|fsnotify.Chmod) != 0 || filepath.Base(event.Name) == "profile.json" {
					reconcile = true
				}
				queue()
			case _, ok := <-w.watcher.Errors:
				if !ok {
					return
				}
				// An OS queue overflow invalidates every resource. Rebuild
				// watches as well, since directory events may have been lost.
				reconcile = true
				queue()
			case <-tick:
				timer, tick = nil, nil
				if reconcile {
					if err := w.reconcile(); err != nil {
						// Do not retain a partial collection of stale watches
						// after a permission, descriptor or traversal failure.
						s.logger.Warn("filesystem notifications stopped; periodic dashboard refresh remains active")
						s.Emit(resyncEvent())
						return
					}
					reconcile = false
				}
				s.Emit(resyncEvent())
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() { close(stop) })
		<-done
	}
}

// corsMiddleware adds CORS headers for localhost.
func (s *Server) corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")

		// Compare parsed origins, not prefixes. In particular, userinfo and
		// suffixes must not turn a remote host into an allowed localhost origin.
		u, err := url.Parse(origin)
		allowed := err == nil && u.User == nil && u.Path == "" && u.RawQuery == "" && u.Fragment == "" &&
			(u.Scheme == "http" || u.Scheme == "https") &&
			(u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1")

		if allowed {
			w.Header().Add("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
			w.Header().Set("Access-Control-Max-Age", "86400")
		}

		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// authMiddleware validates the bearer token.
func (s *Server) authMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if auth == "" {
			s.jsonError(w, http.StatusUnauthorized, "missing authorization header")
			return
		}

		const prefix = "Bearer "
		if len(auth) < len(prefix) || auth[:len(prefix)] != prefix {
			s.jsonError(w, http.StatusUnauthorized, "invalid authorization format")
			return
		}

		token := auth[len(prefix):]
		if token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(s.token)) != 1 {
			s.jsonError(w, http.StatusUnauthorized, "invalid token")
			return
		}

		next(w, r)
	}
}

// jsonError writes a JSON error response.
func (s *Server) jsonError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": message})
}

// jsonResponse writes a JSON response.
func (s *Server) jsonResponse(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(data); err != nil {
		s.logger.Error("json encode failed", "error", err)
	}
}

// handleHealth returns server health status.
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	s.jsonResponse(w, map[string]interface{}{
		"status":    "ok",
		"timestamp": time.Now().Format(time.RFC3339),
	})
}

// handleStatus returns overall caam status.
func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.jsonError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	status, err := s.handlers.GetStatus()
	if err != nil {
		s.jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.jsonResponse(w, status)
}

// handleProfiles returns profiles list.
func (s *Server) handleProfiles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.jsonError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	tool := r.URL.Query().Get("tool")
	profiles, err := s.handlers.GetProfiles(tool)
	if err != nil {
		s.jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.jsonResponse(w, profiles)
}

func (s *Server) handleIsolatedProfiles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.jsonError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	tool := r.URL.Query().Get("tool")
	if tool != "" && !supportsIsolatedSnapshot(tool) {
		s.jsonError(w, http.StatusBadRequest, "isolated snapshots support claude, codex, gemini and agy")
		return
	}
	profiles, err := s.handlers.GetIsolatedProfiles(r.Context(), tool)
	if err != nil {
		s.jsonError(w, http.StatusInternalServerError, "isolated registrations could not be read")
		return
	}
	s.jsonResponse(w, profiles)
}

// handleProfileAction handles per-profile operations.
func (s *Server) handleProfileAction(w http.ResponseWriter, r *http.Request) {
	// Parse /api/v1/profiles/{tool}/{name}
	path := r.URL.Path[len("/api/v1/profiles/"):]
	parts := splitPath(path)
	if len(parts) < 2 {
		s.jsonError(w, http.StatusBadRequest, "invalid path: expected /profiles/{tool}/{name}")
		return
	}
	tool, name := parts[0], parts[1]

	switch r.Method {
	case http.MethodGet:
		profile, err := s.handlers.GetProfile(tool, name)
		if err != nil {
			s.jsonError(w, http.StatusNotFound, err.Error())
			return
		}
		s.jsonResponse(w, profile)

	case http.MethodDelete:
		if err := s.handlers.DeleteProfile(tool, name); err != nil {
			s.jsonError(w, http.StatusInternalServerError, err.Error())
			return
		}
		s.jsonResponse(w, map[string]string{"status": "deleted"})

	default:
		s.jsonError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

// handleUsage returns usage statistics.
func (s *Server) handleUsage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.jsonError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	tool := r.URL.Query().Get("tool")
	usage, err := s.handlers.GetUsage(r.Context(), tool, r.URL.Query().Get("period"))
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, errInvalidUsageQuery) {
			status = http.StatusBadRequest
		}
		s.jsonError(w, status, err.Error())
		return
	}

	s.jsonResponse(w, usage)
}

// handleActivity returns recent activity and active cooldowns.
func (s *Server) handleActivity(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.jsonError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	activity, err := s.handlers.GetActivity(limit)
	if err != nil {
		s.jsonError(w, http.StatusInternalServerError, "activity data could not be read")
		return
	}

	s.jsonResponse(w, activity)
}

// handleCoordinators returns coordinator status.
func (s *Server) handleCoordinators(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.jsonError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	coordinators, err := s.handlers.GetCoordinators()
	if err != nil {
		s.jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.jsonResponse(w, coordinators)
}

// handleActivate handles profile activation.
func (s *Server) handleActivate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.jsonError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var req ActivateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.jsonError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}

	result, err := s.handlers.Activate(req)
	if err != nil {
		s.jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if result.Success {
		s.Emit(Event{
			Type:      "profile_activated",
			Timestamp: time.Now(),
			Data:      result,
		})
	}

	s.jsonResponse(w, result)
}

// handleBackup handles profile backup.
func (s *Server) handleBackup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.jsonError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var req BackupRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.jsonError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}

	result, err := s.handlers.Backup(req)
	if err != nil {
		s.jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if result.Success {
		s.Emit(Event{
			Type:      "profile_backed_up",
			Timestamp: time.Now(),
			Data:      result,
		})
	}

	s.jsonResponse(w, result)
}

func (s *Server) handleQuota(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.jsonError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req QuotaRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		s.jsonError(w, http.StatusBadRequest, "invalid quota request")
		return
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		s.jsonError(w, http.StatusBadRequest, "expected one quota request")
		return
	}
	result, err := s.handlers.QueryQuota(r.Context(), req)
	if err != nil {
		s.jsonError(w, http.StatusBadRequest, "select source vault with credential_source saved or source isolated with credential_source isolated for 1 to 32 distinct Claude, Codex, Grok, Cursor, or Antigravity profiles; source vault with credential_source live supports one Claude, Codex, or Antigravity profile")
		return
	}
	s.jsonResponse(w, result)
}

func (s *Server) handleIsolatedBackup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.jsonError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req IsolatedBackupRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		s.jsonError(w, http.StatusBadRequest, "invalid isolated snapshot request")
		return
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		s.jsonError(w, http.StatusBadRequest, "expected one isolated snapshot request")
		return
	}
	result, err := s.handlers.BackupIsolated(r.Context(), req)
	if err != nil {
		s.jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	if result.Published {
		s.Emit(Event{Type: "profile_backed_up", Timestamp: time.Now(), Data: result})
	}
	s.jsonResponse(w, result)
}

// handleSSE handles Server-Sent Events for live updates.
func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.jsonError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	if _, ok := w.(http.Flusher); !ok {
		s.jsonError(w, http.StatusInternalServerError, "streaming not supported")
		return
	}

	// Register before the initial resync, so changes during a client's first
	// state fetch are still queued. No streams may join after shutdown.
	clientCh := make(chan Event, 10)
	s.sseMu.Lock()
	if s.closed.Load() {
		s.sseMu.Unlock()
		s.jsonError(w, http.StatusServiceUnavailable, "server is shutting down")
		return
	}
	s.sseClients[clientCh] = struct{}{}
	s.sseMu.Unlock()
	defer func() {
		s.sseMu.Lock()
		delete(s.sseClients, clientCh)
		s.sseMu.Unlock()
		close(clientCh)
	}()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ping := func() error {
		return writeSSEFrame(w, "ping", map[string]string{"time": time.Now().Format(time.RFC3339)})
	}
	// Keep the existing ping/event envelopes. Reconnecting clients also
	// refetch state because events are deliberately not retained for replay.
	if err := ping(); err != nil {
		return
	}
	event := resyncEvent()
	if err := writeSSEFrame(w, event.Type, event); err != nil {
		return
	}

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.shutdownCh:
			return
		case <-r.Context().Done():
			return
		case event := <-clientCh:
			if err := writeSSEFrame(w, event.Type, event); err != nil {
				return
			}
		case <-ticker.C:
			if err := ping(); err != nil {
				return
			}
		}
	}
}

// writeSSEFrame bounds each write without imposing the ordinary HTTP server's
// fixed response deadline on an idle, long-lived stream.
func writeSSEFrame(w http.ResponseWriter, eventType string, payload any) error {
	if eventType == "" || strings.ContainsAny(eventType, "\r\n") {
		return fmt.Errorf("invalid event type")
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	controller := http.NewResponseController(w)
	if err := controller.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", eventType, data); err != nil {
		return err
	}
	if err := controller.Flush(); err != nil {
		return err
	}
	// A write deadline that expires between heartbeats cannot necessarily be
	// extended later, so clear it while waiting for the next event.
	if err := controller.SetWriteDeadline(time.Time{}); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	return nil
}

// splitPath splits a URL path into segments.
func splitPath(path string) []string {
	var parts []string
	for _, p := range split(path, '/') {
		if p != "" {
			parts = append(parts, p)
		}
	}
	return parts
}

func split(s string, sep rune) []string {
	var parts []string
	var current []rune
	for _, r := range s {
		if r == sep {
			if len(current) > 0 {
				parts = append(parts, string(current))
				current = nil
			}
		} else {
			current = append(current, r)
		}
	}
	if len(current) > 0 {
		parts = append(parts, string(current))
	}
	return parts
}
