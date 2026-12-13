// Package codexd detects whether a persistent Codex daemon process (such as
// `codex app-server` or `codex mcp-server`) is currently running.
//
// Why this exists (issue #21):
//
// caam switches the active Codex account by swapping the on-disk auth file
// ($CODEX_HOME/auth.json). New `codex` invocations read that file at startup,
// so the swap takes effect immediately for fresh sessions. However, the Codex
// CLI can also run as a long-lived daemon -- most notably `codex app-server`
// (the persistent server that editors / `cod`-style wrappers talk to), and the
// MCP server mode (`codex mcp-server` / `codex mcp serve`). Such a daemon reads
// auth.json once at startup and caches the credentials in-process. When that
// daemon is already running, swapping auth.json on disk does NOT change the
// account the daemon uses: any session served by the daemon keeps using the
// OLD account until the daemon is reloaded/restarted.
//
// Previously caam gave no indication of this, so `caam switch/next/activate
// codex` appeared to silently no-op for daemon-backed sessions. This package
// lets the switch commands detect a running daemon and warn the user clearly
// (and, opt-in, offer to restart it).
package codexd

import (
	"path/filepath"
	"sort"
	"strings"
)

// Process describes a detected Codex daemon process.
type Process struct {
	PID int
	// Cmdline is the (best-effort) full command line of the process, used only
	// for display so the user can identify which daemon caam found.
	Cmdline string
	// Subcommand is the recognized daemon mode, e.g. "app-server" or
	// "mcp-server". May be empty if we matched a generic persistent codex
	// process we could not classify precisely.
	Subcommand string

	// --- environment attribution (issue #47) ---
	//
	// These are populated by reading the process environment AFTER the process
	// has been classified as a Codex daemon, so we never inspect the environ of
	// unrelated processes. They let account switches and shallow-spawn target only
	// the daemon serving a specific CODEX_HOME instead of every Codex daemon on
	// the host.

	// EnvKnown is true when the process environment was successfully read. It is
	// false on platforms/paths without an environment-inspection mechanism
	// (macOS/BSD `ps` scanning, or when /proc/<pid>/environ is unreadable). A
	// scoped reload treats an unknown environment as "cannot attribute" and
	// leaves such a daemon alone rather than risk disrupting another profile.
	EnvKnown bool
	// CodexHome is the daemon's CODEX_HOME (may be empty even when EnvKnown).
	CodexHome string
	// Home is the daemon's HOME (used for the HOME/.codex fallback).
	Home string
	// ShallowProfile is the daemon's SHALLOW_PROFILE marker, if it was spawned
	// under a caam shallow profile.
	ShallowProfile string
}

// EffectiveCodexHome returns the CODEX_HOME the daemon is effectively using,
// applying the HOME/.codex fallback when CODEX_HOME is unset. The second return
// value is false when the environment is unknown or gives no basis to attribute
// the daemon to a codex home (so a scoped reload will skip it, fail-safe).
func (p Process) EffectiveCodexHome() (string, bool) {
	if !p.EnvKnown {
		return "", false
	}
	if p.CodexHome != "" {
		return resolveCodexDir(p.CodexHome)
	}
	home, ok := resolveCodexDir(p.Home)
	if !ok {
		return "", false
	}
	return resolveCodexDir(filepath.Join(home, ".codex"))
}

// A relative environment path belongs to the daemon's working directory.
// Resolve absolute paths on disk so aliases and symlink/.. use filesystem semantics.
func resolveCodexDir(path string) (string, bool) {
	if !filepath.IsAbs(path) {
		return "", false
	}
	dir, err := filepath.EvalSymlinks(path)
	return dir, err == nil
}

// FilterByCodexHome returns only daemons positively attributed to the target.
// A missing scope or an unreadable process environment cannot identify a daemon.
func FilterByCodexHome(procs []Process, codexHome string) []Process {
	target, ok := resolveCodexDir(codexHome)
	if !ok {
		return nil
	}
	var out []Process
	for _, p := range procs {
		if home, known := p.EffectiveCodexHome(); known && home == target {
			out = append(out, p)
		}
	}
	return out
}

// rawProc is the platform-agnostic representation a scanner yields.
type rawProc struct {
	pid     int
	cmdline string
}

// scanProcesses is set by a per-platform file (process_unix.go /
// process_darwin.go / process_other.go). It returns the candidate processes to
// inspect, or (nil, false) if process scanning is unavailable on this platform.
var scanProcesses func() ([]rawProc, bool)

// readProcEnviron is set by a per-platform file. Given a PID it returns that
// process's environment as a KEY->VALUE map and whether it could be read. It is
// nil on platforms with no dependency-free environment-inspection mechanism
// (macOS/BSD, Windows); Detect() then leaves Process.EnvKnown false and scoped
// reloads fall back to leaving unattributable daemons alone. It is ONLY called
// for a process already classified as a Codex daemon (issue #47).
var readProcEnviron func(pid int) (map[string]string, bool)

// Detect scans running processes and returns any that look like a persistent
// Codex daemon (app-server / mcp-server). The second return value is false when
// process scanning is not supported on the current platform, so callers can
// distinguish "scanned, found nothing" from "could not scan" and avoid making
// false promises.
func Detect() (procs []Process, supported bool) {
	if scanProcesses == nil {
		return nil, false
	}
	raw, ok := scanProcesses()
	if !ok {
		return nil, false
	}

	seen := make(map[int]struct{}, len(raw))
	for _, p := range raw {
		if _, dup := seen[p.pid]; dup {
			continue
		}
		sub, match := classifyCodexDaemon(p.cmdline)
		if !match {
			continue
		}
		seen[p.pid] = struct{}{}
		proc := Process{
			PID:        p.pid,
			Cmdline:    strings.TrimSpace(p.cmdline),
			Subcommand: sub,
		}
		// Inspect the environment ONLY now that the process is a confirmed Codex
		// daemon, so a scoped reload can attribute it to a specific CODEX_HOME
		// (issue #47). Skipped when no inspection mechanism exists on this
		// platform (readProcEnviron == nil) or the environ is unreadable.
		if readProcEnviron != nil {
			if env, ok := readProcEnviron(p.pid); ok {
				proc.EnvKnown = true
				proc.CodexHome = env["CODEX_HOME"]
				proc.Home = env["HOME"]
				proc.ShallowProfile = env["SHALLOW_PROFILE"]
			}
		}
		procs = append(procs, proc)
	}

	sort.Slice(procs, func(i, j int) bool { return procs[i].PID < procs[j].PID })
	return procs, true
}

// Option arities for unambiguous server invocations. Unknown options (including
// future CLI modes) stop classification because a match can lead to SIGTERM.
var rootOptions = map[string]int{
	"-C": 1, "--cd": 1, "-m": 1, "--model": 1, "-p": 1, "--profile": 1,
	"-s": 1, "--sandbox": 1, "-a": 1, "--ask-for-approval": 1, "--add-dir": 1,
	"--local-provider": 1, "--strict-config": 0, "--oss": 0, "--search": 0,
	"--approve-for-me": 0, "--dangerously-bypass-approvals-and-sandbox": 0,
	"--dangerously-bypass-hook-trust": 0, "--full-auto": 0,
	"--no-alt-screen": 0, "--no-daemon": 0,
}

var appServerOptions = map[string]int{
	"--listen": 1, "--port": 1, "--startup-client-info": 1, "--cloud-skills-snapshot": 1,
	"--code-mode-host": 1, "--ws-auth": 1, "--ws-token-file": 1, "--ws-token-sha256": 1,
	"--ws-shared-secret-file": 1, "--ws-issuer": 1, "--ws-audience": 1,
	"--ws-max-clock-skew-seconds": 1, "--stdio": 0, "--managed-daemon": 0,
	"--remote-control": 0, "--strict-config": 0, "--analytics-default-enabled": 0,
}

// classifyCodexDaemon requires the actual server command. A server name in an
// exec prompt, a flag value, or an app-server management command is not a daemon.
func classifyCodexDaemon(cmdline string) (subcommand string, match bool) {
	args := splitCmdline(cmdline)
	if len(args) == 0 || !execIsCodex(args[0]) {
		return "", false
	}
	args = skipCodexOptions(args[1:], rootOptions)
	if len(args) == 0 {
		return "", false
	}
	command, args := args[0], args[1:]
	var options map[string]int
	switch command {
	case "app-server", "app_server":
		subcommand, options = "app-server", appServerOptions
	case "mcp":
		args = skipCodexOptions(args, nil)
		if len(args) == 0 || (args[0] != "serve" && args[0] != "server") {
			return "", false
		}
		args = args[1:]
		subcommand = "mcp-server"
	case "mcp-server", "mcp_server":
		subcommand = "mcp-server"
	case "proto":
		subcommand = "proto"
	default:
		return "", false
	}
	if len(skipCodexOptions(args, options)) != 0 {
		return "", false
	}
	return subcommand, true
}

// skipCodexOptions returns the suffix beginning at the first positional
// argument or unrecognized/malformed option. The shared configuration flags
// are global and may appear on either side of a command.
func skipCodexOptions(args []string, options map[string]int) []string {
	for len(args) > 0 {
		name, value, attached := strings.Cut(args[0], "=")
		if len(name) > 2 && name[0] == '-' && name[1] != '-' {
			name, value, attached = args[0][:2], args[0][2:], true
		}
		arity, known := options[name]
		switch name {
		case "-c", "--config", "--enable", "--disable":
			arity, known = 1, true
		}
		switch {
		case !known || (attached && (arity == 0 || value == "")):
			return args
		case arity == 1 && !attached:
			if len(args) < 2 || args[1] == "" || strings.HasPrefix(args[1], "-") {
				return args
			}
			args = args[2:]
		default:
			args = args[1:]
		}
	}
	return args
}

// execIsCodex reports whether the argv[0] of a process is the codex binary.
// It tolerates absolute paths (/usr/local/bin/codex), version-manager shims,
// and a `.exe` suffix on Windows.
func execIsCodex(a string) bool {
	// Take the basename.
	if idx := strings.LastIndexAny(a, "/\\"); idx >= 0 {
		a = a[idx+1:]
	}
	a = strings.ToLower(a)
	a = strings.TrimSuffix(a, ".exe")
	return a == "codex"
}

// Linux provides the exact argv, including spaces and empty arguments. Only the
// ps-based scanners need the best-effort whitespace split.
func splitCmdline(cmdline string) []string {
	if strings.ContainsRune(cmdline, '\x00') {
		return strings.Split(strings.TrimSuffix(cmdline, "\x00"), "\x00")
	}
	return strings.Fields(cmdline)
}
