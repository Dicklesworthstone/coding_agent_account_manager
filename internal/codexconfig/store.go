// Package codexconfig reads and edits the native Codex credential-store setting.
package codexconfig

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const MaxConfigBytes = 16 << 20
const cliStoreKey = "cli_auth_credentials_store"
const MCPStoreKey = "mcp_oauth_credentials_store"
const SQLiteHomeKey = "sqlite_home"

// WithoutSQLiteHome removes the top-level SQLite location from inherited
// settings so Codex uses the selected profile's default. It preserves nested
// assignments and occurrences inside other values.
func WithoutSQLiteHome(data []byte) ([]byte, error) {
	text := string(data)
	start, end, err := rootValueRange(text, SQLiteHomeKey)
	if err != nil {
		return nil, err
	}
	if start < 0 {
		return data, nil
	}
	// TOML keys and their opening value delimiter must occupy the same line.
	// end also spans any subsequent lines belonging to a multiline value.
	lineStart := strings.LastIndexByte(text[:start], '\n') + 1
	tail := strings.TrimLeft(text[end:], " \t")
	if strings.HasPrefix(tail, "#") {
		// Retain an inline comment as its own line, with the key's indentation.
		indent := len(text[lineStart:]) - len(strings.TrimLeft(text[lineStart:], " \t"))
		return []byte(text[:lineStart+indent] + tail), nil
	}
	tail = strings.TrimPrefix(strings.TrimPrefix(tail, "\r"), "\n")
	return []byte(text[:lineStart] + tail), nil
}

// WithFileStore selects file storage without rewriting unrelated TOML.
func WithFileStore(data []byte, exists bool) ([]byte, error) {
	if !exists {
		return []byte("# Managed by caam to ensure file-based auth storage\n" + cliStoreKey + " = \"file\"\n"), nil
	}
	start, end, err := rootStringValue(string(data), cliStoreKey)
	if err != nil {
		return nil, fmt.Errorf("inspect config.toml credential store: %w", err)
	}
	return setStoreValue(data, cliStoreKey, start, end, "file"), nil
}

// WithPrivateMCPStore pins MCP OAuth to the shallow profile's own credential
// file. An explicit disabled setting in either policy still forbids local OAuth.
// host is optional and is read only when synchronizing shared policy.
func WithPrivateMCPStore(data, host []byte) ([]byte, error) {
	start, end, err := rootStringValue(string(data), MCPStoreKey)
	if err != nil {
		return nil, fmt.Errorf("inspect profile MCP OAuth store: %w", err)
	}
	want := "file"
	if start >= 0 && storeValueEquals(string(data[start:end]), "disabled") {
		want = "disabled"
	}
	if len(host) != 0 {
		hStart, hEnd, err := rootStringValue(string(host), MCPStoreKey)
		if err != nil {
			return nil, fmt.Errorf("inspect host MCP OAuth store: %w", err)
		}
		if hStart >= 0 && storeValueEquals(string(host[hStart:hEnd]), "disabled") {
			want = "disabled"
		}
	}
	updated := setStoreValue(data, MCPStoreKey, start, end, want)
	if len(updated) > MaxConfigBytes {
		return nil, errors.New("updated Codex config would exceed size limit")
	}
	return updated, nil
}

func setStoreValue(data []byte, key string, start, end int, want string) []byte {
	if start >= 0 {
		if storeValueEquals(string(data[start:end]), want) {
			return data
		}
		return []byte(string(data[:start]) + strconv.Quote(want) + string(data[end:]))
	}

	// The key is absent, so we must add it as a TOP-LEVEL key. Appending to the
	// end of the file is WRONG: in TOML every bare key after a `[table]` header
	// belongs to that table, so appending after e.g. `[mcp_servers.foo]` would
	// make it `mcp_servers.foo.cli_auth_credentials_store` — the file store would
	// not be enforced at the root, and the MCP table would be polluted. Instead
	// insert the key into the root table: after any leading comment/blank block
	// but before the first content line (which is either a top-level key or the
	// first table header). Everything before the first `[table]` header is root
	// scope, so inserting at the first non-comment line is always top-level, and
	// we never have to parse table headers or multi-line array bodies.
	lines := strings.Split(string(data), "\n")
	insertAt := 0
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			insertAt = i + 1
			continue
		}
		break
	}
	newLines := make([]string, 0, len(lines)+1)
	newLines = append(newLines, lines[:insertAt]...)
	newLines = append(newLines, key+" = "+strconv.Quote(want))
	newLines = append(newLines, lines[insertAt:]...)
	return []byte(strings.Join(newLines, "\n"))
}

// storeValueEquals compares a validated TOML string with a storage mode,
// including literal, basic and multiline spellings.
func storeValueEquals(value, want string) bool {
	quote := value[0]
	multi := strings.HasPrefix(value, strings.Repeat(string(quote), 3))
	if multi {
		value = value[3 : len(value)-3]
		value = strings.TrimPrefix(strings.TrimPrefix(value, "\r"), "\n")
	} else {
		value = value[1 : len(value)-1]
	}
	if quote == '\'' {
		return value == want
	}
	for len(value) > 0 {
		if multi && value[0] == '\\' {
			rest := strings.TrimLeft(value[1:], " \t\r\n")
			if len(rest) < len(value)-1 {
				value = rest
				continue
			}
		}
		r, _, rest, err := strconv.UnquoteChar(value, '"')
		if err != nil || len(want) == 0 || r != rune(want[0]) {
			return false
		}
		value, want = rest, want[1:]
	}
	return want == ""
}

// ErrNonFileStore means auth.json is not the selected native credential source.
var ErrNonFileStore = errors.New("Codex config does not select file credential storage")

// CheckFileStore checks whether Codex will read auth.json. It follows linked
// dotfiles for read-only discovery and launches. Setup,
// which replaces the config on disk, intentionally has stricter symlink rules.
func CheckFileStore(home string) error {
	configPath := filepath.Join(home, "config.toml")
	path, err := filepath.EvalSymlinks(configPath)
	if os.IsNotExist(err) {
		// A dangling link is a configured source that we cannot inspect.
		if _, statErr := os.Lstat(configPath); os.IsNotExist(statErr) {
			return nil // Codex defaults to file storage without a config.
		}
	}
	if err != nil {
		return fmt.Errorf("resolve native Codex config: %w", err)
	}
	data, _, err := ReadRegularFile(path, MaxConfigBytes)
	if err != nil {
		return fmt.Errorf("read native Codex config: %w", err)
	}
	return CheckFileStoreData(data)
}

// CheckFileStoreData checks an already captured config without reopening its
// path. An absent config selects the native default file store.
func CheckFileStoreData(data []byte) error {
	start, end, err := rootStringValue(string(data), cliStoreKey)
	if err != nil {
		return fmt.Errorf("inspect Codex credential store: %w", err)
	}
	if start >= 0 && !storeValueEquals(string(data[start:end]), "file") {
		return ErrNonFileStore
	}
	return nil
}

func rootStringValue(data, key string) (int, int, error) {
	start, end, err := rootValueRange(data, key)
	if err != nil || start < 0 {
		return start, end, err
	}
	value := data[start:end]
	if value[0] != '\'' && value[0] != '"' {
		return -1, -1, fmt.Errorf("%s must be a string", key)
	}
	next, err := codexConfigStringEnd(value, 0)
	if err != nil || next != len(value) {
		return -1, -1, fmt.Errorf("malformed string for %s", key)
	}
	return start, end, nil
}

// rootValueRange finds the root setting's value without re-emitting
// unrelated TOML. This is a bounded source editor, not a general TOML validator:
// it rejects malformed structure and ambiguous target assignments before any
// write, while leaving unrelated settings and string contents verbatim.
func rootValueRange(data, key string) (int, int, error) {
	start, end := -1, -1
	root := true
	for pos := 0; pos < len(data); {
		statement := pos
		equals, comment := -1, -1
		var brackets []byte
		for pos < len(data) {
			c := data[pos]
			if c == '\'' || c == '"' {
				next, err := codexConfigStringEnd(data, pos)
				if err != nil {
					return -1, -1, err
				}
				pos = next
				continue
			}
			if c == '#' {
				if len(brackets) == 0 {
					comment = pos
				}
				for pos < len(data) && data[pos] != '\n' {
					pos++
				}
				continue
			}
			if c == '\n' && len(brackets) == 0 {
				break
			}
			switch c {
			case '[', '{':
				brackets = append(brackets, c)
			case ']', '}':
				if len(brackets) == 0 || (c == ']' && brackets[len(brackets)-1] != '[') || (c == '}' && brackets[len(brackets)-1] != '{') {
					return -1, -1, fmt.Errorf("unbalanced TOML delimiters")
				}
				brackets = brackets[:len(brackets)-1]
			case '=':
				if len(brackets) == 0 {
					if equals >= 0 {
						return -1, -1, fmt.Errorf("multiple assignment operators")
					}
					equals = pos
				}
			}
			pos++
		}
		if len(brackets) != 0 {
			return -1, -1, fmt.Errorf("unterminated TOML container")
		}
		limit := pos
		if comment >= 0 {
			limit = comment
		}
		text := strings.TrimSpace(data[statement:limit])
		pos++ // A final statement need not end in a newline.
		if text == "" {
			continue
		}
		if strings.HasPrefix(text, "[") {
			width := 1
			if strings.HasPrefix(text, "[[") {
				width = 2
			}
			if len(text) < 2*width || !strings.HasSuffix(text, strings.Repeat("]", width)) {
				return -1, -1, fmt.Errorf("malformed TOML table header")
			}
			path, err := codexConfigKey(text[width : len(text)-width])
			if err != nil {
				return -1, -1, err
			}
			if path[0] == key {
				return -1, -1, fmt.Errorf("%s must be a root value, not a table", key)
			}
			root = false
			continue
		}
		if equals < 0 || equals >= limit {
			return -1, -1, fmt.Errorf("missing TOML assignment")
		}
		path, err := codexConfigKey(data[statement:equals])
		if err != nil {
			return -1, -1, err
		}
		value := strings.TrimSpace(data[equals+1 : limit])
		if value == "" {
			return -1, -1, fmt.Errorf("missing TOML value")
		}
		if !root || path[0] != key {
			continue
		}
		if len(path) != 1 || start >= 0 {
			return -1, -1, fmt.Errorf("ambiguous root %s assignment", key)
		}
		start = equals + 1 + strings.Index(data[equals+1:limit], value)
		end = start + len(value)
	}
	return start, end, nil
}

// codexConfigStringEnd skips both TOML string forms, including multiline strings
// with escaped delimiters. The returned offset is just after the closing quote.
func codexConfigStringEnd(data string, pos int) (int, error) {
	quote := data[pos]
	multi := strings.HasPrefix(data[pos:], strings.Repeat(string(quote), 3))
	pos++
	if multi {
		pos += 2
	}
	for pos < len(data) {
		c := data[pos]
		if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') || c == 0x7f || (c == '\r' && (pos+1 >= len(data) || data[pos+1] != '\n')) {
			return 0, fmt.Errorf("invalid control character in TOML string")
		}
		if c == '\n' && !multi {
			return 0, fmt.Errorf("newline in single-line TOML string")
		}
		if c == '\\' && quote == '"' {
			pos++
			if pos >= len(data) {
				break
			}
			if multi && strings.ContainsRune(" \t\r\n", rune(data[pos])) {
				newline := false
				for pos < len(data) && strings.ContainsRune(" \t\r\n", rune(data[pos])) {
					newline = newline || data[pos] == '\n'
					pos++
				}
				if !newline {
					return 0, fmt.Errorf("TOML string continuation requires a newline")
				}
				continue
			}
			if !strings.ContainsRune("btnfr\"\\uU", rune(data[pos])) {
				return 0, fmt.Errorf("invalid TOML string escape")
			}
			if data[pos] == 'u' || data[pos] == 'U' {
				count := 4
				if data[pos] == 'U' {
					count = 8
				}
				if pos+count >= len(data) {
					return 0, fmt.Errorf("incomplete TOML unicode escape")
				}
				if _, err := strconv.Unquote(`"\` + data[pos:pos+count+1] + `"`); err != nil {
					return 0, fmt.Errorf("invalid TOML unicode escape")
				}
				pos += count
			}
			pos++
			continue
		}
		if c == quote {
			if !multi {
				return pos + 1, nil
			}
			end := pos
			for end < len(data) && data[end] == quote {
				end++
			}
			if end-pos >= 3 {
				if end-pos > 5 {
					return 0, fmt.Errorf("invalid TOML closing quotes")
				}
				return end, nil
			}
			pos = end
			continue
		}
		pos++
	}
	return 0, fmt.Errorf("unterminated TOML string")
}

func codexConfigKey(text string) ([]string, error) {
	var path []string
	for {
		text = strings.TrimSpace(text)
		if text == "" {
			return nil, fmt.Errorf("empty TOML key")
		}
		end := 0
		key := ""
		if text[0] == '\'' || text[0] == '"' {
			var err error
			end, err = codexConfigStringEnd(text, 0)
			if err != nil || strings.HasPrefix(text, `"""`) || strings.HasPrefix(text, `'''`) {
				return nil, fmt.Errorf("malformed quoted TOML key")
			}
			key = text[1 : end-1]
			if text[0] == '"' {
				key, err = strconv.Unquote(text[:end])
				if err != nil {
					return nil, fmt.Errorf("malformed quoted TOML key")
				}
			}
		} else {
			for end < len(text) && ((text[end] >= 'a' && text[end] <= 'z') || (text[end] >= 'A' && text[end] <= 'Z') || (text[end] >= '0' && text[end] <= '9') || text[end] == '_' || text[end] == '-') {
				end++
			}
			if end == 0 {
				return nil, fmt.Errorf("malformed TOML key")
			}
			key = text[:end]
		}
		path = append(path, key)
		text = strings.TrimSpace(text[end:])
		if text == "" {
			return path, nil
		}
		if text[0] != '.' {
			return nil, fmt.Errorf("malformed dotted TOML key")
		}
		text = text[1:]
	}
}

// ReadRegularFile reads bounded settings and recovery records without following links.
func ReadRegularFile(path string, limit int64) ([]byte, os.FileMode, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, 0, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, 0, fmt.Errorf("%s must be a regular file of at most %d bytes", path, limit)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	if !os.SameFile(info, opened) {
		// A concurrent atomic rename can legitimately replace the regular
		// inode between Lstat and Open. Verify the replacement at the path.
		info, err = os.Lstat(path)
	}
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return nil, 0, fmt.Errorf("%s changed while opening", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, 0, err
	}
	if int64(len(data)) > limit {
		return nil, 0, fmt.Errorf("%s exceeds %d bytes", path, limit)
	}
	return data, opened.Mode().Perm(), nil
}
