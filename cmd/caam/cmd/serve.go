package cmd

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/api"
	"github.com/spf13/cobra"
)

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start the local HTTP API server",
	Long: `Start a localhost-only HTTP server that exposes caam state and actions via a REST API.

The API enables web UIs and automation tools to interact with caam without shelling out.

ENDPOINTS:
  GET  /health                  Health check (no auth)
  GET  /api/v1/status           Overall status for all tools
  GET  /api/v1/profiles         List all profiles
  GET  /api/v1/profiles?tool=X  List profiles for a specific tool
  GET  /api/v1/profiles/X/Y     Get profile details
  DELETE /api/v1/profiles/X/Y   Delete a profile
  GET  /api/v1/usage            Recorded CAAM activity (default: last 24 hours)
  GET  /api/v1/activity         Recent activity (?limit=N) and active cooldowns
  GET  /api/v1/coordinators     Coordinator status
  POST /api/v1/actions/activate Activate a profile
  POST /api/v1/actions/backup   Backup current auth to a profile
  GET  /api/v1/events           SSE stream for live updates

AUTHENTICATION:
  All endpoints except /health require Bearer token authentication.
  The token is auto-generated and stored at ~/.config/caam/.api_token
  (or $CAAM_HOME/.api_token if CAAM_HOME is set).

  Include the header: Authorization: Bearer <token>

ACTIVITY AND BACKUPS:
  /api/v1/usage accepts period=1h, 24h, 7d, or 30d and an optional tool filter.
  It reports logged activations, errors, and completed-session duration, not
  provider API calls or quota. Sessions count in full when they complete.
  available=false means the activity database is unavailable.

  Backup actions require a new profile name by default. Replacing an existing
  snapshot requires an explicit "overwrite": true in the JSON request.

SECURITY:
  - Server binds to 127.0.0.1 only (localhost)
  - CORS allows only localhost origins
  - All responses redact sensitive tokens
  - Token file has 0600 permissions

Examples:
  caam serve                        # Start on default port 7892
  caam serve --port 8080            # Use custom port
  caam serve --verbose              # Debug logging
  caam serve --show-token           # Print the API token
  caam serve --dashboard-url http://localhost:3000   # Link that connects the web dashboard

Querying the API:
  TOKEN=$(cat ~/.config/caam/.api_token)
  curl -H "Authorization: Bearer $TOKEN" http://localhost:7892/api/v1/status

The default port avoids 7891, which the local auth-agent uses; both can run
on the same machine. /api/v1/coordinators reports the agent's coordinators.`,
	RunE: runServe,
}

var (
	servePort         int
	serveVerbose      bool
	serveShowToken    bool
	serveJSONLogs     bool
	serveDashboardURL string
)

// dashboardConnectURL is a dashboard link that hands it the API address and
// token in the URL fragment, which the browser never sends to a server.
func dashboardConnectURL(dashboard, apiBase, token string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(dashboard))
	if err != nil || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") ||
		(u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1" && u.Hostname() != "::1") ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", fmt.Errorf("dashboard URL must be a loopback HTTP(S) origin without a path, credentials, query, or fragment")
	}
	values := url.Values{}
	values.Set("token", token)
	values.Set("api", apiBase)
	return u.Scheme + "://" + u.Host + "/#" + values.Encode(), nil
}

func init() {
	rootCmd.AddCommand(serveCmd)

	serveCmd.Flags().IntVar(&servePort, "port", api.DefaultConfig().Port, "API server port")
	serveCmd.Flags().BoolVar(&serveVerbose, "verbose", false, "Enable debug logging")
	serveCmd.Flags().BoolVar(&serveShowToken, "show-token", false, "Print API token and exit")
	serveCmd.Flags().StringVar(&serveDashboardURL, "dashboard-url", "", "Print a link that connects the web dashboard at this address (e.g. http://localhost:3000) and exit")
	serveCmd.Flags().BoolVar(&serveJSONLogs, "json", false, "Output logs in JSON format")
}

func runServe(cmd *cobra.Command, args []string) error {
	// Setup logger
	logLevel := slog.LevelInfo
	if serveVerbose {
		logLevel = slog.LevelDebug
	}

	var logHandler slog.Handler
	logOpts := &slog.HandlerOptions{Level: logLevel}
	if serveJSONLogs {
		logHandler = slog.NewJSONHandler(os.Stderr, logOpts)
	} else {
		logHandler = slog.NewTextHandler(os.Stderr, logOpts)
	}
	logger := slog.New(logHandler)

	// Create handlers with dependencies from root command
	db, err := getDB()
	if err != nil {
		logger.Warn("database unavailable, some features disabled", "error", err)
	}

	handlers := api.NewHandlers(vault, healthStore, db, profileStore)

	// Create server config
	serverCfg := api.DefaultConfig()
	serverCfg.Port = servePort
	serverCfg.Logger = logger

	// Create server
	server, err := api.NewServer(serverCfg, handlers)
	if err != nil {
		return fmt.Errorf("create server: %w", err)
	}

	// If --show-token, just print and exit
	if serveShowToken {
		fmt.Println(server.Token())
		return nil
	}
	if serveDashboardURL != "" {
		link, err := dashboardConnectURL(serveDashboardURL, fmt.Sprintf("http://127.0.0.1:%d", server.Port()), server.Token())
		if err != nil {
			return err
		}
		fmt.Println(link)
		return nil
	}

	// Setup graceful shutdown
	ctx, cancel := context.WithCancel(cmd.Context())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	// Start server in background
	errCh := make(chan error, 1)
	go func() {
		errCh <- server.Start()
	}()

	// Print startup info
	fmt.Printf("caam API server started\n")
	fmt.Printf("  Address: http://127.0.0.1:%d\n", server.Port())
	fmt.Printf("  Token:   %s\n", server.Token()[:8]+"...")
	fmt.Println()
	fmt.Println("Endpoints:")
	fmt.Println("  GET  /health              - Health check")
	fmt.Println("  GET  /api/v1/status       - Overall status")
	fmt.Println("  GET  /api/v1/profiles     - List profiles")
	fmt.Println("  GET  /api/v1/usage        - Recorded CAAM activity")
	fmt.Println("  GET  /api/v1/activity     - Recent activity and cooldowns")
	fmt.Println("  GET  /api/v1/events       - SSE live updates")
	fmt.Println("  POST /api/v1/actions/*    - Actions (activate, backup)")
	fmt.Println()
	fmt.Println("Press Ctrl+C to stop.")

	// Wait for signal or error
	select {
	case <-sigCh:
		fmt.Println("\nShutting down...")
	case err := <-errCh:
		if err != nil {
			return fmt.Errorf("server error: %w", err)
		}
	case <-ctx.Done():
	}

	// Graceful shutdown with timeout
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()

	if err := server.Stop(shutdownCtx); err != nil {
		logger.Error("shutdown error", "error", err)
	}

	fmt.Println("Server stopped.")
	return nil
}
