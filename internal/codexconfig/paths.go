package codexconfig

// RuntimeDirs are top-level CODEX_HOME directories owned by a running
// instance. Each home must start with its own sockets, PIDs and lock state.
func RuntimeDirs() []string {
	return []string{"app-server-control", "app-server-daemon", "ipc", "mcp-oauth-locks"}
}

// PrivateDirs includes the encrypted credential store as well as runtime state.
func PrivateDirs() []string {
	return append(RuntimeDirs(), "secrets")
}
