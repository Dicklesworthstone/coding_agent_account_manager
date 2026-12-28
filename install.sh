#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# caam installer - Coding Agent Account Manager
# ==============================================================================
# Usage: curl -fsSL "https://raw.githubusercontent.com/.../install.sh" | bash
#
# Options (via env vars or arguments):
#   --version=VERSION   Install specific version (e.g., v1.2.3)
#   --channel=CHANNEL   Release channel: stable (default) or beta
#   --verify            Run self-test after install (release signatures always required)
#   --force             Force reinstall even if same version exists
#   --dry-run           Show what would be done without installing
#   --help              Show this help message
#
# Environment variables:
#   INSTALL_DIR         Override install directory (default: auto-detect)
#   CAAM_NO_CACHE_BUST  Disable cache-busting query params
#   NO_COLOR            Disable colored output
#   CI                  Enable non-interactive mode (implies NO_COLOR)
# ==============================================================================

readonly SCRIPT_VERSION="2.0.0"
readonly REPO_OWNER="Dicklesworthstone"
readonly REPO_NAME="coding_agent_account_manager"
readonly BIN_NAME="caam"

# Bootstrap trust is pinned in this installer, never fetched alongside the
# download. The 0.12 Linux archive was independently authenticated against
# upstream's release signature and public key:
# https://github.com/jedisct1/minisign/releases/tag/0.12
# RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3
readonly MINISIGN_BOOTSTRAP_VERSION="0.12"
readonly MINISIGN_BOOTSTRAP_SHA256="9a599b48ba6eb7b1e80f12f36b94ceca7c00b7a5173c95c3efc88d9822957e73"
MINISIGN_BIN=""

# Exit codes for CI/automation
# (0 covers both "installed" and "already up to date".)
readonly EXIT_SUCCESS=0
readonly EXIT_ERROR=1
readonly EXIT_DEPS_MISSING=2
readonly EXIT_VERIFY_FAILED=3
readonly EXIT_DOWNLOAD_FAILED=4
readonly EXIT_BUILD_FAILED=5

# Configuration (can be overridden by args)
INSTALL_VERSION=""
INSTALL_CHANNEL="stable"
VERIFY_AFTER_INSTALL=false
FORCE_INSTALL=false
DRY_RUN=false
SHOW_HELP=false

TMP_DIRS=()
TMP_DIR_IDENTITIES=()
readonly TMP_OWNER_SUBSHELL=$BASH_SUBSHELL
TMP_CREATION_IN_PROGRESS=false
TMP_PENDING_SIGNAL=0
SOURCE_GO_VERSION=""

# Set when a release asset was selected but could not be downloaded, so a
# failed source-build fallback exits with EXIT_DOWNLOAD_FAILED.
BINARY_DOWNLOAD_FAILED=false

# ==============================================================================
# Argument Parsing
# ==============================================================================
parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --version=*)
                INSTALL_VERSION="${1#*=}"
                ;;
            --channel=*)
                INSTALL_CHANNEL="${1#*=}"
                if [[ "$INSTALL_CHANNEL" != "stable" && "$INSTALL_CHANNEL" != "beta" ]]; then
                    die "Invalid channel: $INSTALL_CHANNEL (must be 'stable' or 'beta')"
                fi
                ;;
            --verify)
                VERIFY_AFTER_INSTALL=true
                ;;
            --force)
                FORCE_INSTALL=true
                ;;
            --dry-run)
                DRY_RUN=true
                ;;
            --help|-h)
                SHOW_HELP=true
                ;;
            *)
                warn "Unknown option: $1"
                ;;
        esac
        shift
    done
}

show_help() {
    cat <<'EOF'
caam installer - Coding Agent Account Manager

Usage:
  curl -fsSL "https://raw.githubusercontent.com/Dicklesworthstone/coding_agent_account_manager/main/install.sh" | bash
  ./install.sh [OPTIONS]

Options:
  --version=VERSION   Install specific version (e.g., v1.2.3)
  --channel=CHANNEL   Release channel: stable (default) or beta
  --verify            Run self-test after install (release signatures always required)
  --force             Force reinstall even if same version exists
  --dry-run           Show what would be done without installing
  --help              Show this help message

Environment Variables:
  INSTALL_DIR         Override install directory
  CAAM_NO_CACHE_BUST  Disable cache-busting query params
  NO_COLOR            Disable colored output
  CI                  Enable non-interactive mode

Exit Codes:
  0  Success (installed or already up-to-date)
  1  General error
  2  Missing dependencies
  3  Verification failed
  4  Download failed
  5  Build failed

Examples:
  # Install latest stable
  curl -fsSL "URL" | bash

  # Install specific version
  curl -fsSL "URL" | bash -s -- --version=v1.2.3

  # Install beta with verification
  curl -fsSL "URL" | bash -s -- --channel=beta --verify
EOF
}

# ==============================================================================
# Output Formatting (gum-enhanced with fallback)
# ==============================================================================
HAS_GUM=false
IS_TTY=false
USE_COLOR=true

detect_terminal_features() {
    # Detect TTY
    if [ -t 0 ] && [ -t 1 ]; then
        IS_TTY=true
    fi

    # Detect color support
    if [ -n "${NO_COLOR:-}" ] || [ -n "${CI:-}" ]; then
        USE_COLOR=false
    fi

    # Detect gum
    if command -v gum >/dev/null 2>&1 && [ "$IS_TTY" = true ] && [ "$USE_COLOR" = true ]; then
        HAS_GUM=true
    fi
}

# Colored/styled output with gum fallback
info() {
    local msg="$1"
    if [ "$HAS_GUM" = true ]; then
        gum style --foreground 39 "==> $msg"
    elif [ "$USE_COLOR" = true ]; then
        printf "\033[1;34m==>\033[0m %s\n" "$msg"
    else
        printf "==> %s\n" "$msg"
    fi
}

success() {
    local msg="$1"
    if [ "$HAS_GUM" = true ]; then
        gum style --foreground 82 "==> $msg"
    elif [ "$USE_COLOR" = true ]; then
        printf "\033[1;32m==>\033[0m %s\n" "$msg"
    else
        printf "==> %s\n" "$msg"
    fi
}

warn() {
    local msg="$1"
    if [ "$HAS_GUM" = true ]; then
        gum style --foreground 214 "==> WARNING: $msg" >&2
    elif [ "$USE_COLOR" = true ]; then
        printf "\033[1;33m==>\033[0m WARNING: %s\n" "$msg" >&2
    else
        printf "==> WARNING: %s\n" "$msg" >&2
    fi
}

error() {
    local msg="$1"
    if [ "$HAS_GUM" = true ]; then
        gum style --foreground 196 "==> ERROR: $msg" >&2
    elif [ "$USE_COLOR" = true ]; then
        printf "\033[1;31m==>\033[0m ERROR: %s\n" "$msg" >&2
    else
        printf "==> ERROR: %s\n" "$msg" >&2
    fi
}

die() {
    error "$1"
    exit "${2:-$EXIT_ERROR}"
}

# Spinner for long operations. gum spin launches an external executable, so
# shell functions and builtins run directly in this shell instead.
spin() {
    local msg="$1"
    shift
    if [ "$HAS_GUM" = true ] && [ "$IS_TTY" = true ] && [ "$(type -t "$1" 2>/dev/null || true)" = "file" ]; then
        gum spin --spinner dot --title "$msg" -- "$@"
    else
        info "$msg"
        "$@"
    fi
}

# Confirmation prompt
confirm() {
    local prompt="$1"
    local default="${2:-Y}"

    if [ "$IS_TTY" = false ] || [ -n "${CI:-}" ]; then
        # Non-interactive: use default
        [ "$default" = "Y" ] || [ "$default" = "y" ]
        return $?
    fi

    if [ "$HAS_GUM" = true ]; then
        gum confirm "$prompt"
        return $?
    fi

    local reply
    printf "%s [Y/n] " "$prompt"
    read -r reply
    [[ "$reply" =~ ^[Yy]?$ ]]
}

cleanup_tmp_dirs() {
    # Never let a child shell clean up its parent's active downloads/builds.
    [ "$BASH_SUBSHELL" -eq "$TMP_OWNER_SUBSHELL" ] || return 0
    local dir identity index=0 failed=0
    for dir in ${TMP_DIRS[@]+"${TMP_DIRS[@]}"}; do
        if [ -e "$dir" ] || [ -L "$dir" ]; then
            identity=$(tmp_dir_identity "$dir") || identity=""
            if [ -n "$identity" ] && [ "$identity" = "${TMP_DIR_IDENTITIES[$index]}" ] && [ ! -L "$dir" ]; then
                if ! rm -rf -- "$dir"; then
                    error "Could not remove installer temporary directory: $dir"
                    failed=1
                fi
            else
                warn "Preserving replaced temporary path: $dir"
                failed=1
            fi
        fi
        index=$((index + 1))
    done
    # Retire the authority even after a failed removal. A later pathname or
    # inode reuse must never authorize deleting another invocation's files.
    TMP_DIRS=()
    TMP_DIR_IDENTITIES=()
    return "$failed"
}

tmp_dir_identity() {
    [ -d "$1" ] && [ ! -L "$1" ] || return 1
    # GNU/BusyBox stat on Linux; BSD stat on macOS.
    stat -c '%d:%i' "$1" 2>/dev/null || stat -f '%d:%i' "$1" 2>/dev/null
}

make_tmp_dir() {
    # Assign into the caller's variable, not stdout: command substitution
    # loses the cleanup registration in a subshell (issue #136).
    [ "$BASH_SUBSHELL" -eq "$TMP_OWNER_SUBSHELL" ] || {
        error "Temporary directories must be created in the installer shell."
        return 1
    }
    local created_tmp_dir tmp_parent identity
    tmp_parent=$(cd -- "${TMPDIR:-/tmp}" && pwd -P) || return 1
    if ! tmp_dir_identity "$tmp_parent" >/dev/null; then
        error "stat is required to identify installer temporary directories."
        return 1
    fi
    TMP_CREATION_IN_PROGRESS=true
    if created_tmp_dir=$(mktemp -d "$tmp_parent/caam-install.XXXXXXXXXX"); then
        TMP_DIRS+=("$created_tmp_dir")
        identity=$(tmp_dir_identity "$created_tmp_dir") || identity=""
        TMP_DIR_IDENTITIES+=("$identity")
    else
        TMP_CREATION_IN_PROGRESS=false
        [ "$TMP_PENDING_SIGNAL" -eq 0 ] || exit "$TMP_PENDING_SIGNAL"
        error "Could not create installer temporary directory."
        return 1
    fi
    TMP_CREATION_IN_PROGRESS=false
    [ "$TMP_PENDING_SIGNAL" -eq 0 ] || exit "$TMP_PENDING_SIGNAL"
    if [ -z "$identity" ]; then
        error "Could not identify installer temporary directory: $created_tmp_dir"
        return 1
    fi
    printf -v "$1" '%s' "$created_tmp_dir"
}

handle_install_signal() {
    # A trap may run between mktemp's return and registration. Finish that
    # critical section first so the EXIT handler owns the resulting path.
    if [ "$TMP_CREATION_IN_PROGRESS" = true ]; then
        TMP_PENDING_SIGNAL=$1
    else
        exit "$1"
    fi
}

finish_install() {
    local status=$1
    trap - EXIT
    trap '' HUP INT TERM
    if ! cleanup_tmp_dirs && [ "$status" -eq 0 ]; then
        status=$EXIT_ERROR
    fi
    exit "$status"
}

trap 'finish_install $?' EXIT
trap 'handle_install_signal 129' HUP
trap 'handle_install_signal 130' INT
trap 'handle_install_signal 143' TERM

# Returns 0 if the given directory is a version-manager shim/managed dir that
# tools like pyenv/asdf/rbenv/nvm rehash and wipe. Installing into these would
# cause the caam binary to be deleted on the next rehash.
is_shim_dir() {
    case "$1" in
        */shims|*/.pyenv/*|*/.asdf/*|*/.rbenv/*|*/.nvm/*|*/.nodenv/*|*/.goenv/*) return 0 ;;
    esac
    return 1
}

default_install_dir() {
    if [ -n "${INSTALL_DIR:-}" ]; then
        if is_shim_dir "$INSTALL_DIR"; then
            warn "INSTALL_DIR ($INSTALL_DIR) looks like a version-manager shim directory."
            warn "Tools like pyenv/asdf/rbenv periodically rehash and wipe these dirs, which would delete caam."
            warn "Consider setting INSTALL_DIR to ~/.local/bin instead."
        fi
        echo "$INSTALL_DIR"
        return
    fi

    # Prefer writable Homebrew/standard prefixes on macOS first
    for dir in /usr/local/bin /opt/homebrew/bin /opt/local/bin; do
        if [ -d "$dir" ] && [ -w "$dir" ]; then
            echo "$dir"
            return
        fi
    done

    # Fall back to the first writable entry in PATH, skipping version-manager
    # shim directories (e.g. ~/.pyenv/shims) which get wiped on rehash.
    IFS=: read -r -a path_entries <<<"${PATH:-}"
    for dir in "${path_entries[@]}"; do
        if is_shim_dir "$dir"; then
            continue
        fi
        if [ -d "$dir" ] && [ -w "$dir" ]; then
            echo "$dir"
            return
        fi
    done

    # Prefer ~/.local/bin (creating it if needed) over the bare /usr/local/bin
    # default, since it's user-writable and not managed by any version manager.
    local local_bin="${HOME:-}/.local/bin"
    if [ -n "${HOME:-}" ]; then
        if [ -d "$local_bin" ] && [ -w "$local_bin" ]; then
            echo "$local_bin"
            return
        fi
        if mkdir -p "$local_bin" 2>/dev/null && [ -w "$local_bin" ]; then
            echo "$local_bin"
            return
        fi
    fi

    echo "/usr/local/bin"
}

INSTALL_DIR="$(default_install_dir)"

# Backwards-compatible aliases for existing code
print_info() { info "$1"; }
print_success() { success "$1"; }
print_error() { error "$1"; }
print_warn() { warn "$1"; }

# ==============================================================================
# Cache-busting URL helper
# ==============================================================================
cache_bust_url() {
    local url="$1"
    if [ -n "${CAAM_NO_CACHE_BUST:-}" ]; then
        echo "$url"
        return
    fi
    local ts
    ts=$(date +%s 2>/dev/null || echo "0")
    if [[ "$url" == *"?"* ]]; then
        echo "${url}&_cb=${ts}"
    else
        echo "${url}?_cb=${ts}"
    fi
}

# A requested source build must come from exactly the requested tag. Only an
# unversioned source install is allowed to follow main.
source_tarball_ref() {
    if [ -n "${INSTALL_VERSION:-}" ]; then
        printf 'refs/tags/%s\n' "$INSTALL_VERSION"
    else
        printf 'refs/heads/main\n'
    fi
}

# ==============================================================================
# Version comparison and idempotency
# ==============================================================================
get_installed_version() {
    local bin_path="$INSTALL_DIR/$BIN_NAME"
    if [ -x "$bin_path" ]; then
        # Try 'version' subcommand first (caam style), then --version flag
        local version_output
        version_output=$("$bin_path" version 2>/dev/null || "$bin_path" --version 2>/dev/null || echo "")
        # Strip the "... built on ... with go1.24.4" toolchain suffix first, so a
        # dev/source build ("caam dev (unknown) built on unknown with go1.24.4")
        # does not get misread as caam version 1.24.4 — which broke idempotency
        # and caused an endless download→verify→rebuild loop (issue #59).
        version_output=$(printf '%s' "$version_output" | head -1 | sed -E 's/[[:space:]]*(built on|with go).*$//')
        # Extract version from output like "caam v1.2.3 (...)" or "caam 1.2.3"
        echo "$version_output" | grep -oE 'v?[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.]+)?' | head -1 || echo ""
    else
        echo ""
    fi
}

normalize_version() {
    local v="$1"
    # Strip leading 'v' if present
    echo "${v#v}"
}

versions_equal() {
    local v1 v2
    v1=$(normalize_version "$1")
    v2=$(normalize_version "$2")
    [ "$v1" = "$v2" ]
}

# ==============================================================================
# Backup and rollback
# ==============================================================================
BACKUP_PATH=""

backup_existing_binary() {
    local bin_path="$INSTALL_DIR/$BIN_NAME"
    if [ -f "$bin_path" ]; then
        BACKUP_PATH="${bin_path}.backup.$(date +%Y%m%d%H%M%S)"
        info "Backing up existing binary to $BACKUP_PATH"
        if [ -w "$(dirname "$bin_path")" ]; then
            cp "$bin_path" "$BACKUP_PATH"
        else
            sudo cp "$bin_path" "$BACKUP_PATH"
        fi
    fi
}

rollback_on_failure() {
    if [ -n "$BACKUP_PATH" ] && [ -f "$BACKUP_PATH" ]; then
        warn "Installation failed, rolling back to previous version..."
        local bin_path="$INSTALL_DIR/$BIN_NAME"
        if [ -w "$(dirname "$bin_path")" ]; then
            mv "$BACKUP_PATH" "$bin_path"
        else
            sudo mv "$BACKUP_PATH" "$bin_path"
        fi
        success "Rolled back to previous version"
    fi
}

cleanup_backup() {
    if [ -n "$BACKUP_PATH" ] && [ -f "$BACKUP_PATH" ]; then
        if [ -w "$(dirname "$BACKUP_PATH")" ]; then
            rm -f "$BACKUP_PATH"
        else
            sudo rm -f "$BACKUP_PATH"
        fi
    fi
}

# ==============================================================================
# Self-verification
# ==============================================================================
verify_installation() {
    local bin_path="$INSTALL_DIR/$BIN_NAME"
    info "Verifying installation..."

    if [ ! -x "$bin_path" ]; then
        error "Binary not found or not executable: $bin_path"
        return 1
    fi

    local version_output
    # Try 'version' subcommand first (caam style), then --version flag
    if version_output=$("$bin_path" version 2>&1); then
        success "Verification passed: $version_output"
        return 0
    elif version_output=$("$bin_path" --version 2>&1); then
        success "Verification passed: $version_output"
        return 0
    else
        error "Failed to run '$BIN_NAME version'"
        return 1
    fi
}

detect_platform() {
    local os arch

    os="$(uname -s | tr '[:upper:]' '[:lower:]')"
    arch="$(uname -m)"

    case "$os" in
        linux) os="linux" ;;
        darwin) os="darwin" ;;
        mingw*|msys*|cygwin*) os="windows" ;;
        *) print_error "Unsupported OS: $os"; return 1 ;;
    esac

    case "$arch" in
        x86_64|amd64) arch="amd64" ;;
        arm64|aarch64) arch="arm64" ;;
        *) print_error "Unsupported architecture: $arch"; return 1 ;;
    esac

    echo "${os}_${arch}"
}

# latest_release_from_website prints the newest stable release in the API's
# format, but without the API, which refuses an address after 60 anonymous
# requests an hour. The website redirects to the release's tag, and SHA256SUMS
# names its archives. The archive still has to pass verify_release_assets.
latest_release_from_website() {
    local repo_url="https://github.com/${REPO_OWNER}/${REPO_NAME}"
    local release_url tag checksums name assets=""

    release_url=$(curl -fsSL -o /dev/null -w '%{url_effective}' "$repo_url/releases/latest" 2>/dev/null) || return 1
    tag="${release_url##*/releases/tag/}"
    [[ "$tag" =~ ^v[0-9][0-9A-Za-z.-]*$ ]] || return 1
    checksums=$(curl -fsSL "$repo_url/releases/download/$tag/SHA256SUMS" 2>/dev/null) || return 1
    while read -r _ name; do
        name="${name#\*}"
        [[ "$name" =~ ^[0-9A-Za-z._-]+$ ]] || continue
        assets+="{\"name\":\"$name\",\"browser_download_url\":\"$repo_url/releases/download/$tag/$name\"},"
    done <<< "$checksums"
    [ -n "$assets" ] || return 1
    printf '{"tag_name":"%s","assets":[%s' "$tag" "$assets"
    printf '{"name":"SHA256SUMS","browser_download_url":"%s"},' "$repo_url/releases/download/$tag/SHA256SUMS"
    printf '{"name":"SHA256SUMS.minisig","browser_download_url":"%s"}]}\n' "$repo_url/releases/download/$tag/SHA256SUMS.minisig"
}

get_release() {
    local version="${1:-}"
    local url

    if [ -n "$version" ]; then
        # Specific version
        url="https://api.github.com/repos/${REPO_OWNER}/${REPO_NAME}/releases/tags/${version}"
    elif [ "$INSTALL_CHANNEL" = "beta" ]; then
        # Beta: get all releases and find latest (including pre-releases)
        url="https://api.github.com/repos/${REPO_OWNER}/${REPO_NAME}/releases"
    else
        # Stable: latest release only
        url="https://api.github.com/repos/${REPO_OWNER}/${REPO_NAME}/releases/latest"
    fi

    url=$(cache_bust_url "$url")

    local response
    if command -v curl >/dev/null 2>&1; then
        if ! response=$(curl -fsSL "$url" 2>/dev/null); then
            if [ -n "$version" ] || [ "$INSTALL_CHANNEL" = "beta" ]; then
                return 1
            fi
            latest_release_from_website
            return
        fi
    elif command -v wget >/dev/null 2>&1; then
        response=$(wget -qO- "$url" 2>/dev/null) || return 1
    else
        die "Neither curl nor wget found. Please install one of them." $EXIT_DEPS_MISSING
    fi

    # For beta channel, extract first release from array
    if [ "$INSTALL_CHANNEL" = "beta" ] && [ -z "$version" ]; then
        printf '%s' "$response" | first_release_json
    else
        echo "$response"
    fi
}

# Backward compatibility alias
get_latest_release() {
    get_release ""
}

download_file() {
    local url="$1"
    local dest="$2"
    local use_cache_bust="${3:-true}"

    if [ "$use_cache_bust" = "true" ]; then
        url=$(cache_bust_url "$url")
    fi

    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$url" -o "$dest" || return 1
    elif command -v wget >/dev/null 2>&1; then
        wget -q "$url" -O "$dest" || return 1
    else
        die "Neither curl nor wget found. Please install one of them:
  - macOS: brew install curl
  - Ubuntu/Debian: sudo apt install curl
  - Fedora: sudo dnf install curl" $EXIT_DEPS_MISSING
    fi
}

ensure_install_dir() {
    local dir="$1"

    if [ -d "$dir" ]; then
        return 0
    fi

    if mkdir -p "$dir" 2>/dev/null; then
        return 0
    fi

    print_info "Creating $dir requires sudo..."
    sudo mkdir -p "$dir"
}

PYTHON_CMD=""
JSON_TOOL=""

# ensure_json_tool picks the parser for GitHub/go.dev release metadata:
# python3 (or a python that is Python 3) first, jq otherwise. Either one is
# enough; the jq paths below mirror the Python ones exactly.
ensure_json_tool() {
    if [ -n "$JSON_TOOL" ]; then
        return 0
    fi

    local candidate
    for candidate in python3 python; do
        if command -v "$candidate" >/dev/null 2>&1 \
            && "$candidate" -c 'import sys; sys.exit(0 if sys.version_info[0] >= 3 else 1)' >/dev/null 2>&1; then
            PYTHON_CMD="$(command -v "$candidate")"
            JSON_TOOL="python"
            return 0
        fi
    done

    if command -v jq >/dev/null 2>&1; then
        JSON_TOOL="jq"
        return 0
    fi

    print_error "python3 or jq is required to parse GitHub release metadata."
    print_error "Install either one (e.g. 'brew install jq', 'sudo apt install jq', or 'xcode-select --install' for python3) and re-run."
    return 1
}

# first_release_json reads a GitHub releases array on stdin and prints its
# first element as JSON. Fails when the input is not a non-empty array.
first_release_json() {
    ensure_json_tool || return 1

    if [ "$JSON_TOOL" = "jq" ]; then
        jq -ce 'if type == "array" and length > 0 then .[0] else empty end'
        return
    fi

    "$PYTHON_CMD" -c "
import json, sys
data = json.load(sys.stdin)
if isinstance(data, list) and len(data) > 0:
    print(json.dumps(data[0]))
else:
    sys.exit(1)
"
}

# fetch_latest_go_pkg prints three lines for the latest stable Go release's
# macOS .pkg for this machine's architecture: version, download URL, SHA-256.
# go.dev's ?mode=json file entries carry no URL field (only filename, os, arch,
# version, sha256, size, kind); files are served from https://go.dev/dl/<filename>.
fetch_latest_go_pkg() {
    ensure_json_tool || return 1

    local arch
    arch="$(uname -m)"
    case "$arch" in
        arm64|aarch64) arch="arm64" ;;
        x86_64|amd64) arch="amd64" ;;
        *) print_error "Unsupported macOS architecture for Go install: $arch"; return 1 ;;
    esac

    local releases
    releases=$(curl -fsSL "https://go.dev/dl/?mode=json") || {
        print_error "Failed to fetch Go releases from go.dev"
        return 1
    }

    if [ "$JSON_TOOL" = "jq" ]; then
        printf '%s' "$releases" | jq -re --arg arch "$arch" '
            (map(select(.stable == true)) | .[0]) as $rel
            | if $rel == null then empty else
                ([($rel.files // [])[]
                  | select(.os == "darwin" and .arch == $arch and ((.filename // "") | endswith(".pkg")))][0]) as $pkg
                | if $pkg == null or ($pkg.sha256 // "") == "" then empty
                  else ($rel.version // ""), ("https://go.dev/dl/" + $pkg.filename), $pkg.sha256 end
              end'
        return
    fi

    GO_RELEASES_JSON="$releases" "$PYTHON_CMD" - "$arch" <<'PY'
import json
import os
import sys


def main() -> int:
    arch = sys.argv[1]
    try:
        data = json.loads(os.environ.get("GO_RELEASES_JSON", ""))
    except Exception as exc:
        sys.stderr.write(f"Failed to parse Go releases: {exc}\n")
        return 1

    release = next((r for r in data if r.get("stable")), None)
    if not release:
        return 1

    version = release.get("version") or ""
    files = release.get("files") or []
    pkg = next(
        (f for f in files if f.get("os") == "darwin" and f.get("arch") == arch and (f.get("filename") or "").endswith(".pkg")),
        None,
    )

    if not pkg or not pkg.get("sha256"):
        return 1

    print(version)
    print("https://go.dev/dl/" + pkg["filename"])
    print(pkg["sha256"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
PY
}

install_go_from_pkg() {
    local version="" url="" expected_sha="" actual_sha="" tmpdir pkg_path

    # fetch_latest_go_pkg prints version, URL and SHA-256 on separate lines.
    { read -r version; read -r url; read -r expected_sha; } < <(fetch_latest_go_pkg) || true

    if [ -z "$version" ] || [ -z "$url" ] || [ -z "$expected_sha" ]; then
        return 1
    fi

    print_info "Downloading Go $version (.pkg)..."
    make_tmp_dir tmpdir || return 1
    pkg_path="$tmpdir/go.pkg"

    if ! curl -fsSL "$url" -o "$pkg_path"; then
        print_error "Failed to download Go installer from $url"
        return 1
    fi

    # The .pkg is installed with sudo: refuse it unless it matches go.dev's SHA-256.
    if command -v sha256sum >/dev/null 2>&1; then
        actual_sha=$(sha256sum "$pkg_path" | awk '{print $1}')
    elif command -v shasum >/dev/null 2>&1; then
        actual_sha=$(shasum -a 256 "$pkg_path" | awk '{print $1}')
    fi
    if [ -z "$actual_sha" ] || [ "$actual_sha" != "$expected_sha" ]; then
        print_error "Go installer checksum mismatch (expected $expected_sha, got ${actual_sha:-none}); not installing"
        return 1
    fi

    print_info "Installing Go $version (requires sudo)..."
    if sudo installer -pkg "$pkg_path" -target / >/dev/null; then
        print_success "Installed Go $version"
        return 0
    fi

    print_error "Go installer failed"
    return 1
}

version_ge() {
    local i ver1 ver2
    IFS=. read -r -a ver1 <<< "$1"
    IFS=. read -r -a ver2 <<< "$2"
    for ((i=0; i<${#ver1[@]} || i<${#ver2[@]}; i++)); do
        local v1=${ver1[i]:-0}
        local v2=${ver2[i]:-0}
        if ((10#$v1 > 10#$v2)); then return 0; fi
        if ((10#$v1 < 10#$v2)); then return 1; fi
    done
    return 0
}

# The signing policy depends on the release version, never on which signature
# assets happen to be present. Do not feed release metadata into version_ge:
# its arithmetic is meant for the bounded numeric Go toolchain versions above.
release_signature_kind() {
    local version="$1"
    local pattern='^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
    if ! [[ "$version" =~ $pattern ]]; then
        print_error "Release tag must contain a valid major.minor.patch version for signature verification."
        return 1
    fi

    local major="${BASH_REMATCH[1]}"
    local minor="${BASH_REMATCH[2]}"
    local patch="${BASH_REMATCH[3]}"
    # String-only checks also handle very large numeric components safely.
    # Prereleases of 0.1.18 already require the maintainer signing key.
    if [[ "$major" == 0 && ( "$minor" == 0 || ( "$minor" == 1 && "$patch" =~ ^([0-9]|1[0-7])$ ) ) ]]; then
        printf 'cosign\n'
    else
        printf 'minisign\n'
    fi
}

# select_release_asset reads one release object on stdin and prints three
# lines: tag name, download URL, asset name. Fails when no asset matches.
select_release_asset() {
    local platform="$1"
    ensure_json_tool || return 1

    local release_json
    release_json=$(cat) || return 1

    if [ "$JSON_TOOL" = "jq" ]; then
        local ext=".tar.gz" parsed
        case "$platform" in
            windows_*) ext=".zip" ;;
        esac
        parsed=$(printf '%s' "$release_json" | jq -r --arg platform "$platform" --arg ext "$ext" '
            [(.assets // [])[]
             | {name: (.name // ""), url: (.browser_download_url // "")}
             | select(.url != "" and (.name | endswith($ext)))] as $candidates
            | ([$candidates[] | select(.name | contains($platform))][0]
               // [$candidates[] | select(.name | gsub("_"; "") | contains($platform | gsub("_"; "")))][0]
               // {name: "", url: ""}) as $pick
            | (.tag_name // ""), $pick.url, $pick.name') || {
            print_error "Failed to parse release JSON"
            return 1
        }
        local tag="" url="" name=""
        { read -r tag; read -r url; read -r name; } <<< "$parsed" || true
        printf '%s\n%s\n%s\n' "$tag" "$url" "$name"
        [ -n "$url" ]
        return
    fi

    CAAM_RELEASE_JSON="$release_json" "$PYTHON_CMD" - "$platform" "$BIN_NAME" <<'PY'
import json
import os
import sys


def pick_asset(data, platform, bin_name):
    ext = ".zip" if platform.startswith("windows_") else ".tar.gz"
    assets = data.get("assets") or []

    # Prefer exact platform match with expected ext
    for asset in assets:
        name = asset.get("name") or ""
        if platform in name and name.endswith(ext):
            url = asset.get("browser_download_url") or ""
            if url:
                return name, url

    # Fallback: any asset that contains platform and correct ext
    for asset in assets:
        name = asset.get("name") or ""
        url = asset.get("browser_download_url") or ""
        if platform.replace("_", "") in name.replace("_", "") and name.endswith(ext) and url:
            return name, url

    return None, None


def main():
    if len(sys.argv) < 3:
        return 1
    platform = sys.argv[1]
    bin_name = sys.argv[2]
    release_json = os.environ.get("CAAM_RELEASE_JSON", "")
    if not release_json:
        sys.stderr.write("Missing release metadata\n")
        return 1
    try:
        data = json.loads(release_json)
    except Exception as exc:
        sys.stderr.write(f"Failed to parse release JSON: {exc}\n")
        return 1

    version = data.get("tag_name") or ""
    name, url = pick_asset(data, platform, bin_name)

    print(version)
    print(url or "")
    print(name or "")

    return 0 if url else 1


if __name__ == "__main__":
    raise SystemExit(main())
PY
}

# select_named_asset reads one release object on stdin and prints the
# download URL of the asset named exactly $1. Fails when there is none.
select_named_asset() {
    local asset_name="$1"
    ensure_json_tool || return 1

    local release_json
    release_json=$(cat) || return 1

    if [ "$JSON_TOOL" = "jq" ]; then
        local url
        url=$(printf '%s' "$release_json" | jq -r --arg target "$asset_name" '
            [(.assets // [])[]
             | select((.name // "") == $target)
             | (.browser_download_url // "")
             | select(. != "")][0] // ""') || {
            print_error "Failed to parse release JSON"
            return 1
        }
        printf '%s\n' "$url"
        [ -n "$url" ]
        return
    fi

    CAAM_RELEASE_JSON="$release_json" "$PYTHON_CMD" - "$asset_name" <<'PY'
import json
import os
import sys


def main():
    if len(sys.argv) < 2:
        return 1
    target = sys.argv[1]
    release_json = os.environ.get("CAAM_RELEASE_JSON", "")
    if not release_json:
        sys.stderr.write("Missing release metadata\n")
        return 1
    try:
        data = json.loads(release_json)
    except Exception as exc:
        sys.stderr.write(f"Failed to parse release JSON: {exc}\n")
        return 1

    assets = data.get("assets") or []
    for asset in assets:
        name = asset.get("name") or ""
        if name == target:
            url = asset.get("browser_download_url") or ""
            if url:
                print(url)
                return 0
    print("")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
PY
}

# Prefer a verifier already trusted by the host. Otherwise use a temporary,
# authenticated upstream binary on Linux; this also works on Ubuntu 22.04,
# which has no minisign package. Do not install packages, require sudo, change
# PATH, or trust a checksum downloaded from the same place as the executable.
# The caller owns tmp_dir and invokes this function in the parent shell.
ensure_minisign() {
    local tmp_dir="$1"
    MINISIGN_BIN=""
    if command -v minisign >/dev/null 2>&1; then
        MINISIGN_BIN="minisign"
        return 0
    fi

    local os arch
    os=$(uname -s) || return 1
    arch=$(uname -m) || return 1
    if [ "$os" != Linux ]; then
        print_error "Automatic Minisign acquisition is only supported on Linux x86_64 and aarch64."
        return 1
    fi
    case "$arch" in
        x86_64|amd64) arch=x86_64 ;;
        aarch64|arm64) arch=aarch64 ;;
        *)
            print_error "Automatic Minisign acquisition is only supported on Linux x86_64 and aarch64."
            return 1
            ;;
    esac

    # Check the authenticator before downloading anything. A failed hash
    # command is an authentication failure even if it printed a matching hash.
    local hash_tool
    if command -v sha256sum >/dev/null 2>&1; then
        hash_tool=sha256sum
    elif command -v shasum >/dev/null 2>&1; then
        hash_tool=shasum
    else
        print_error "sha256sum or shasum is required to authenticate the Minisign download."
        return 1
    fi

    local bootstrap_dir="$tmp_dir/minisign-bootstrap"
    if ! mkdir -m 700 "$bootstrap_dir"; then
        print_error "Could not prepare the temporary Minisign directory."
        return 1
    fi
    local archive_path="$bootstrap_dir/minisign.tar.gz"
    local url="https://github.com/jedisct1/minisign/releases/download/${MINISIGN_BOOTSTRAP_VERSION}/minisign-${MINISIGN_BOOTSTRAP_VERSION}-linux.tar.gz"
    print_info "Acquiring authenticated temporary Minisign $MINISIGN_BOOTSTRAP_VERSION for Linux $arch..."
    if ! download_file "$url" "$archive_path" false; then
        print_error "Failed to download Minisign."
        return 1
    fi

    local actual
    if [ "$hash_tool" = sha256sum ]; then
        actual=$(sha256sum "$archive_path" | awk '{print $1}') || {
            print_error "Could not authenticate the Minisign download."
            return 1
        }
    else
        actual=$(shasum -a 256 "$archive_path" | awk '{print $1}') || {
            print_error "Could not authenticate the Minisign download."
            return 1
        }
    fi
    if [ "$actual" != "$MINISIGN_BOOTSTRAP_SHA256" ]; then
        print_error "Minisign archive checksum verification failed."
        return 1
    fi

    # Stream only the authenticated architecture-specific executable into a
    # file we own. Do not restore upstream archive ownership or other members.
    local candidate="$bootstrap_dir/minisign"
    if ! tar -xzOf "$archive_path" "minisign-linux/$arch/minisign" > "$candidate"; then
        print_error "Failed to extract Minisign."
        return 1
    fi
    if [ ! -f "$candidate" ] || [ -L "$candidate" ] || [ ! -s "$candidate" ]; then
        print_error "Minisign archive does not contain the expected executable."
        return 1
    fi
    if ! chmod 700 "$candidate"; then
        print_error "Could not make the authenticated Minisign executable."
        return 1
    fi
    MINISIGN_BIN="$candidate"
}

minisign_install_help() {
    error "minisign is required to verify release signatures, including in CI/non-interactive mode."
    error "Linux x86_64/aarch64: resolve the acquisition error above and re-run for an authenticated temporary verifier."
    error "Ubuntu 22.04 has no minisign apt package; the temporary upstream verifier supports it."
    error "To install Minisign separately from an authenticated package repository:"
    error "  Ubuntu 24.04+ (universe) / Debian 12+: sudo apt install minisign"
    error "  macOS: brew install minisign"
    error "Manual authentication instructions: https://github.com/${REPO_OWNER}/${REPO_NAME}#verify-release-artifacts"
}

verify_release_assets() {
    local release_json="$1"
    local version="$2"
    local asset_name="$3"
    local archive_path="$4"
    local tmp_dir="$5"

    local signature_kind
    signature_kind=$(release_signature_kind "$version") || return 1
    if [ -n "$INSTALL_VERSION" ] && ! versions_equal "$INSTALL_VERSION" "$version"; then
        print_error "Release metadata does not match the requested version."
        return 1
    fi
    if [[ "$asset_name" != "${BIN_NAME}_${version#v}_"* ]]; then
        print_error "Release archive name does not match its release version."
        return 1
    fi

    if [ -n "${CAAM_SKIP_VERIFY:-}" ]; then
        print_error "Release verification cannot be disabled. Unset CAAM_SKIP_VERIFY and re-run."
        return 1
    fi

    local checksums_url signature_url minisig_url
    checksums_url=$(printf '%s' "$release_json" | select_named_asset "SHA256SUMS") || true
    signature_url=$(printf '%s' "$release_json" | select_named_asset "SHA256SUMS.sig") || true
    minisig_url=$(printf '%s' "$release_json" | select_named_asset "SHA256SUMS.minisig") || true

    if [ -z "$checksums_url" ]; then
        print_error "Release is missing the SHA256SUMS asset."
        return 1
    fi
    if [ "$signature_kind" = "minisign" ] && [ -z "$minisig_url" ]; then
        print_error "Release is missing SHA256SUMS.minisig (required for releases >= v0.1.18)."
        return 1
    fi
    if [ -z "$minisig_url" ] && [ -z "$signature_url" ]; then
        print_error "Release is missing SHA256SUMS.minisig (and legacy SHA256SUMS.sig) assets."
        return 1
    fi

    local checksums_path="$tmp_dir/SHA256SUMS"
    local signature_path="$tmp_dir/SHA256SUMS.sig"

    print_info "Downloading checksums and signature..."
    if ! download_file "$checksums_url" "$checksums_path"; then
        print_error "Failed to download SHA256SUMS."
        return 1
    fi

    # Releases >= 0.1.18 are signed with minisign (maintainer release key,
    # pinned below and embedded in the caam binary). Older releases carry a
    # cosign keyless signature from GitHub Actions; that legacy path follows.
    if [ -n "$minisig_url" ]; then
        local minisig_path="$tmp_dir/SHA256SUMS.minisig"
        if ! download_file "$minisig_url" "$minisig_path"; then
            print_error "Failed to download SHA256SUMS.minisig."
            return 1
        fi
        if ! ensure_minisign "$tmp_dir"; then
            minisign_install_help
            return 1
        else
            local minisign_pub="$tmp_dir/caam-release-minisign.pub"
            cat > "$minisign_pub" <<'CAAM_MINISIGN_PUB'
untrusted comment: caam release signing key (minisign key 1BBD79B28BF718D0)
RWTQGPeLsnm9G7VFdFWkkcRi3wJK/PqsYxWC+oLNN74W9IjBxRU1Xu70
CAAM_MINISIGN_PUB
            local minisign_out=""
            if ! minisign_out=$("$MINISIGN_BIN" -V -p "$minisign_pub" -m "$checksums_path" -x "$minisig_path" 2>&1); then
                print_error "Signature verification failed."
                if [ -n "$minisign_out" ]; then
                    printf '%s\n' "$minisign_out" | while IFS= read -r line; do
                        print_error "  minisign: $line"
                    done
                fi
                return 1
            fi
        fi
    elif ! command -v cosign >/dev/null 2>&1; then
        error "cosign is required to verify legacy release signatures, including in CI/non-interactive mode."
        error ""
        error "Install cosign:"
        error "  macOS:        brew install cosign"
        error "  Ubuntu/Debian: sudo apt install cosign"
        error "  Go:           go install github.com/sigstore/cosign/v2/cmd/cosign@latest"
        return 1
    else
        if ! download_file "$signature_url" "$signature_path"; then
            print_error "Failed to download SHA256SUMS.sig."
            return 1
        fi

        local identity="https://github.com/${REPO_OWNER}/${REPO_NAME}/.github/workflows/release.yml@refs/tags/${version}"
        local cosign_out=""
        local verified=0

        # Attempt 1: the plain invocation. Works with cosign v3.x, which reads
        # the sigstore bundle (v0.3) format by default.
        cosign_out=$(cosign verify-blob \
            --bundle "$signature_path" \
            --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
            --certificate-identity "$identity" \
            "$checksums_path" 2>&1) && verified=1

        # Attempt 2: cosign v2.x only parses the new sigstore bundle format when
        # explicitly told to via --new-bundle-format. Our releases are signed by
        # cosign v3 (GoReleaser signs: block), so v2.x consumers fail the plain
        # invocation with "bundle does not contain cert for verification". Retry
        # with the flag when it is supported. See issue #59.
        if [ "$verified" -ne 1 ] && cosign verify-blob --help 2>/dev/null | grep -q -- '--new-bundle-format'; then
            cosign_out=$(cosign verify-blob \
                --new-bundle-format \
                --bundle "$signature_path" \
                --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
                --certificate-identity "$identity" \
                "$checksums_path" 2>&1) && verified=1
        fi

        # Attempt 3: repo-pinned release signing key. Releases built outside
        # GitHub Actions (e.g. during a hosted-CI outage) cannot carry a
        # GHA-OIDC keyless certificate, so they are signed with the caam
        # release key instead (private key held offline; public key pinned
        # below and tracked as cosign.pub in the repository). Verification
        # remains fail-closed: an invalid or missing signature is still a
        # hard error.
        if [ "$verified" -ne 1 ]; then
            local pinned_key="$tmp_dir/caam-release-cosign.pub"
            cat > "$pinned_key" <<'CAAM_COSIGN_PUB'
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAET112znudShcqRJa54SUK3FQ0tPkT
SgexbObsFmiXKDRv3IrWP4kRNNkIDdjoZpR3McuGgzkt5+aJgn09yO+HVA==
-----END PUBLIC KEY-----
CAAM_COSIGN_PUB
            cosign_out=$(cosign verify-blob \
                --key "$pinned_key" \
                --bundle "$signature_path" \
                "$checksums_path" 2>&1) && verified=1
            if [ "$verified" -ne 1 ] && cosign verify-blob --help 2>/dev/null | grep -q -- '--new-bundle-format'; then
                cosign_out=$(cosign verify-blob \
                    --new-bundle-format \
                    --key "$pinned_key" \
                    --bundle "$signature_path" \
                    "$checksums_path" 2>&1) && verified=1
            fi
        fi

        if [ "$verified" -ne 1 ]; then
            print_error "Signature verification failed."
            # Surface cosign's real error instead of hiding it — the actual
            # message makes diagnosis immediate (compat vs. genuine tampering).
            if [ -n "$cosign_out" ]; then
                printf '%s\n' "$cosign_out" | while IFS= read -r line; do
                    print_error "  cosign: $line"
                done
            fi
            local cosign_ver
            cosign_ver=$(cosign version 2>/dev/null | grep -iE 'GitVersion|version' | head -1 || true)
            [ -n "$cosign_ver" ] && print_error "  (installed $cosign_ver — cosign v3.x recommended)"
            return 1
        fi
    fi

    local expected actual
    expected=$(awk -v name="$asset_name" '
        {
            filename = $2
            sub(/^\*/, "", filename)
            if (filename == name) {
                matches++
                if (NF != 2 || length($1) != 64 || $1 ~ /[^[:xdigit:]]/) invalid = 1
                hash = tolower($1)
            }
        }
        END {
            if (matches != 1 || invalid) exit 1
            print hash
        }
    ' "$checksums_path") || {
        print_error "Signed checksums must contain exactly one valid entry for the selected archive."
        return 1
    }

    if command -v sha256sum >/dev/null 2>&1; then
        actual=$(sha256sum "$archive_path" | awk '{print $1}') || {
            print_error "Could not compute the release archive checksum."
            return 1
        }
    elif command -v shasum >/dev/null 2>&1; then
        actual=$(shasum -a 256 "$archive_path" | awk '{print $1}') || {
            print_error "Could not compute the release archive checksum."
            return 1
        }
    else
        print_error "sha256sum or shasum is required for checksum verification."
        return 1
    fi

    if [ "$expected" != "$actual" ]; then
        print_error "Checksum verification failed."
        return 1
    fi

    print_success "Verified release signature and checksum."
    return 0
}

is_tty() {
    [ "$IS_TTY" = true ]
}

ensure_go() {
    # Keep source builds aligned with go.mod's pinned release toolchain.
    local min_version="1.26.11"
    local go_version=""

    if command -v go >/dev/null 2>&1; then
        go_version=$(go version 2>/dev/null | awk '{print $3}' | sed 's/^go//')
        if version_ge "$go_version" "$min_version"; then
            SOURCE_GO_VERSION="$go_version"
            return 0
        fi
        print_warn "Go $min_version or later is required. Found: go$go_version"
    else
        print_warn "Go is not installed."
    fi

    # Try to install/upgrade via Homebrew on macOS
    if command -v brew >/dev/null 2>&1; then
        if is_tty; then
            printf "Install/upgrade Go via Homebrew now? [Y/n] "
            read -r reply
            if [[ "$reply" =~ ^[Nn] ]]; then
                return 1
            fi
        else
            print_info "Attempting non-interactive install of Go via Homebrew..."
        fi

        if brew install go || brew upgrade go; then
            go_version=$(go version 2>/dev/null | awk '{print $3}' | sed 's/^go//')
            if version_ge "$go_version" "$min_version"; then
                print_success "Installed Go $go_version via Homebrew"
                SOURCE_GO_VERSION="$go_version"
                return 0
            fi
        else
            print_error "Homebrew installation of Go failed."
        fi
    else
        print_warn "Homebrew not found."
    fi

    # Fallback: download official macOS pkg directly
    if [ "$(uname -s)" = "Darwin" ]; then
        if is_tty; then
            printf "Download and install the latest Go from go.dev now? [Y/n] "
            read -r reply
            if [[ "$reply" =~ ^[Nn] ]]; then
                return 1
            fi
        else
            print_info "Attempting non-interactive Go install via official pkg..."
        fi

        if install_go_from_pkg; then
            local candidates=( "go" "/usr/local/go/bin/go" "/usr/local/bin/go" )
            for candidate in "${candidates[@]}"; do
                if command -v "$candidate" >/dev/null 2>&1; then
                    go_version=$("$candidate" version 2>/dev/null | awk '{print $3}' | sed 's/^go//')
                    if [ -n "$go_version" ] && version_ge "$go_version" "$min_version"; then
                        print_success "Detected Go $go_version after pkg install"
                        SOURCE_GO_VERSION="$go_version"
                        return 0
                    fi
                fi
            done
        fi
    fi

    return 1
}

try_binary_install() {
    local platform="$1"
    local tmp_dir

    info "Checking for pre-built binary..."

    # Release metadata is parsed with python3 or jq; without either we cannot
    # pick (or verify) a release asset.
    if ! ensure_json_tool; then
        warn "Skipping the pre-built binary: neither python3 nor jq is installed."
        return 1
    fi

    local release_json
    if [ -n "$INSTALL_VERSION" ]; then
        release_json=$(get_release "$INSTALL_VERSION") || {
            error "Failed to fetch release $INSTALL_VERSION"
            error "Check that the version exists: https://github.com/${REPO_OWNER}/${REPO_NAME}/releases"
            return 1
        }
    else
        release_json=$(get_release) || {
            error "Failed to fetch release information from GitHub"
            error "Check your internet connection or try again later"
            return 1
        }
    fi

    local parsed version download_url asset_name
    parsed=$(printf '%s' "$release_json" | select_release_asset "$platform") || true

    version=$(printf '%s' "$parsed" | sed -n '1p')
    download_url=$(printf '%s' "$parsed" | sed -n '2p')
    asset_name=$(printf '%s' "$parsed" | sed -n '3p')

    if [ -z "$download_url" ]; then
        warn "No pre-built binary found for $platform"
        warn "Available platforms may differ. Falling back to source build."
        return 1
    fi

    if [ -z "$version" ]; then
        version="unknown"
    fi

    if [ -n "$INSTALL_VERSION" ] && ! versions_equal "$INSTALL_VERSION" "$version"; then
        die "Release metadata does not match the requested version." $EXIT_VERIFY_FAILED
    fi

    # Check for idempotency (skip if same version already installed)
    local installed_version
    installed_version=$(get_installed_version)
    if [ -n "$installed_version" ] && versions_equal "$installed_version" "$version"; then
        if [ "$FORCE_INSTALL" = true ]; then
            info "Same version already installed ($installed_version), but --force specified"
        else
            success "$BIN_NAME $version is already installed and up-to-date"
            info "Use --force to reinstall"
            return 0
        fi
    fi

    info "Release version: $version"
    if [ -n "$asset_name" ]; then
        info "Selected asset: $asset_name"
    fi

    info "Downloading from GitHub..."

    make_tmp_dir tmp_dir || die "Could not prepare binary download directory." $EXIT_ERROR

    local ext=".tar.gz"
    if [[ "$download_url" == *.zip ]]; then
        ext=".zip"
    fi

    local archive_path="$tmp_dir/archive${ext}"

    # download_file is a Bash function; invoke it directly rather than passing
    # it to gum spin (which can only exec external binaries, issue #137).
    if ! download_file "$download_url" "$archive_path" "false"; then
        error "Download failed from: $download_url"
        BINARY_DOWNLOAD_FAILED=true
        error "Try again or check https://github.com/${REPO_OWNER}/${REPO_NAME}/releases"
        return 1
    fi

    if ! verify_release_assets "$release_json" "$version" "$asset_name" "$archive_path" "$tmp_dir"; then
        error "Release verification failed"
        error "This could indicate a tampered download or network issue"
        error ""
        error "Refusing to fall back to an unsigned source build of an unverified release."
        error "A verification failure must never silently downgrade into installing"
        error "unsigned code (supply-chain safety). See issue #59."
        error ""
        error "Resolve the verification error above and re-run. Release authentication is mandatory."
        # Fail CLOSED: exit the whole installer rather than returning non-zero,
        # which the caller would treat as "no prebuilt binary" and fall through
        # to try_go_install (an unsigned build of main HEAD).
        die "Release signature/checksum verification failed" $EXIT_VERIFY_FAILED
    fi

    info "Extracting archive..."

    if [[ "$ext" == ".zip" ]]; then
        if command -v unzip >/dev/null 2>&1; then
            unzip -q "$archive_path" -d "$tmp_dir"
        else
            error "unzip is required but not found"
            error "Install it with: sudo apt install unzip (Debian/Ubuntu)"
            error "               : brew install unzip (macOS)"
            return 1
        fi
    else
        tar -xzf "$archive_path" -C "$tmp_dir"
    fi

    local binary_path
    binary_path=$(find "$tmp_dir" -type f -name "$BIN_NAME" -perm -111 2>/dev/null | head -1)

    if [ -z "$binary_path" ]; then
        binary_path=$(find "$tmp_dir" -type f -name "$BIN_NAME" 2>/dev/null | head -1)
    fi

    if [ -z "$binary_path" ] && [[ "$platform" == windows_* ]]; then
        binary_path=$(find "$tmp_dir" -type f -name "${BIN_NAME}.exe" 2>/dev/null | head -1)
    fi

    if [ -z "$binary_path" ]; then
        error "Binary not found in archive"
        error "The downloaded archive may be corrupted"
        return 1
    fi

    chmod +x "$binary_path"

    ensure_install_dir "$INSTALL_DIR"
    local dest_path="$INSTALL_DIR/$BIN_NAME"

    # Backup existing binary before replacing
    backup_existing_binary

    if [ -w "$INSTALL_DIR" ]; then
        mv "$binary_path" "$dest_path"
    else
        info "Installing to $INSTALL_DIR requires sudo..."
        sudo mv "$binary_path" "$dest_path"
    fi

    success "Installed $BIN_NAME $version to $dest_path"
    return 0
}

try_go_install() {
    info "Attempting to build from source with go build..."

    if ! ensure_go; then
        error "Go 1.26.11 or later is required for building from source."
        error ""
        error "Install Go:"
        error "  macOS:         brew install go"
        error "  Ubuntu/Debian: sudo apt install golang-go"
        error "  Official:      https://go.dev/dl/"
        return 1
    fi

    info "Using Go $SOURCE_GO_VERSION"

    local tmp_dir src_dir repo_url tarball_url tarball_path build_output fetched=0
    make_tmp_dir tmp_dir || return 1
    src_dir="$tmp_dir/src"
    repo_url="https://github.com/${REPO_OWNER}/${REPO_NAME}.git"

    info "Fetching source..."

    if command -v git >/dev/null 2>&1; then
        if git clone --depth 1 "$repo_url" "$src_dir" >/dev/null 2>&1; then
            fetched=1
        else
            warn "git clone failed, attempting tarball download..."
        fi
    fi

    if [ "$fetched" -ne 1 ]; then
        local tarball_ref
        tarball_ref=$(source_tarball_ref)
        tarball_url=$(cache_bust_url "https://codeload.github.com/${REPO_OWNER}/${REPO_NAME}/tar.gz/${tarball_ref}")
        tarball_path="$tmp_dir/source.tar.gz"
        if ! download_file "$tarball_url" "$tarball_path" "false"; then
            error "Failed to download source tarball from GitHub."
            error "Check your internet connection and try again."
            return 1
        fi
        tar -xzf "$tarball_path" -C "$tmp_dir"
        src_dir=$(find "$tmp_dir" -maxdepth 1 -type d -name "${REPO_NAME}-*" | head -1)
        if [ -z "$src_dir" ]; then
            error "Could not locate extracted source directory."
            error "The downloaded tarball may be corrupted."
            return 1
        fi
    fi

    info "Building $BIN_NAME from source (this may take a minute)..."
    build_output="$tmp_dir/$BIN_NAME"

    # If a specific version was requested, build that release tag rather than
    # whatever main HEAD happens to be (issue #59).
    if [ -n "$INSTALL_VERSION" ] && [ "$fetched" -eq 1 ] && command -v git >/dev/null 2>&1; then
        if git -C "$src_dir" fetch --depth 1 origin "refs/tags/${INSTALL_VERSION}:refs/tags/${INSTALL_VERSION}" >/dev/null 2>&1 &&
           git -C "$src_dir" checkout -q "tags/${INSTALL_VERSION}" >/dev/null 2>&1; then
            info "Building source at tag ${INSTALL_VERSION}"
        else
            error "Could not check out requested tag ${INSTALL_VERSION}; refusing to build a different source version."
            return 1
        fi
    fi

    # Stamp version metadata via -ldflags so `caam version` reports a parseable
    # string instead of "caam dev (unknown) ... with go1.24.4" (issue #59).
    local version_pkg="github.com/${REPO_OWNER}/${REPO_NAME}/internal/version"
    local stamp_ver="" stamp_commit="" stamp_date
    stamp_date=$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo "unknown")
    if [ "$fetched" -eq 1 ] && command -v git >/dev/null 2>&1; then
        stamp_ver=$(git -C "$src_dir" describe --tags --always 2>/dev/null || true)
        stamp_commit=$(git -C "$src_dir" rev-parse --short HEAD 2>/dev/null || true)
    fi
    [ -n "$INSTALL_VERSION" ] && stamp_ver="$INSTALL_VERSION"
    [ -z "$stamp_ver" ] && stamp_ver="source"
    [ -z "$stamp_commit" ] && stamp_commit="source"
    local ldflags="-s -w -X ${version_pkg}.Version=${stamp_ver} -X ${version_pkg}.Commit=${stamp_commit} -X ${version_pkg}.Date=${stamp_date}"

    local build_cmd="cd \"$src_dir\" && GO111MODULE=on CGO_ENABLED=0 go build -ldflags \"$ldflags\" -o \"$build_output\" \"./cmd/$BIN_NAME\""

    if [ "$HAS_GUM" = true ]; then
        if ! spin "Compiling $BIN_NAME" bash -c "$build_cmd"; then
            error "Go build failed."
            error ""
            error "Troubleshooting:"
            error "  1. Ensure Go 1.26.11+ is installed: go version"
            error "  2. Check for network issues (module downloads)"
            error "  3. Try manually: git clone $repo_url && cd ${REPO_NAME} && go build ./cmd/$BIN_NAME"
            return 1
        fi
    else
        if ! (cd "$src_dir" && GO111MODULE=on CGO_ENABLED=0 go build -ldflags "$ldflags" -o "$build_output" "./cmd/$BIN_NAME"); then
            error "Go build failed."
            error ""
            error "Troubleshooting:"
            error "  1. Ensure Go 1.26.11+ is installed: go version"
            error "  2. Check for network issues (module downloads)"
            error "  3. Try manually: git clone $repo_url && cd ${REPO_NAME} && go build ./cmd/$BIN_NAME"
            return 1
        fi
    fi

    ensure_install_dir "$INSTALL_DIR"
    local dest_path="$INSTALL_DIR/$BIN_NAME"

    # Backup existing binary before replacing
    backup_existing_binary

    if [ -w "$INSTALL_DIR" ]; then
        mv "$build_output" "$dest_path"
    else
        info "Installing to $INSTALL_DIR requires sudo..."
        sudo mv "$build_output" "$dest_path"
    fi

    success "Built and installed $BIN_NAME from source to $dest_path"
    return 0
}

show_quick_start() {
    echo ""
    info "Quick start:"
    info "  1. Login to your AI tool normally (e.g., 'claude' then '/login')"
    info "  2. Backup: caam backup claude my-account"
    info "  3. Switch: caam activate claude other-account"
    echo ""
    info "Run 'caam --help' for all commands."
    echo ""
    echo "Tip: You can also install via Homebrew:"
    echo "  brew install dicklesworthstone/tap/caam"
}

main() {
    # Parse arguments first
    parse_args "$@"

    # Initialize terminal feature detection
    detect_terminal_features

    # Show help if requested
    if [ "$SHOW_HELP" = true ]; then
        show_help
        exit $EXIT_SUCCESS
    fi

    # Log mode info
    if [ -n "${CI:-}" ]; then
        info "Running in CI/non-interactive mode"
    fi

    if [ "$DRY_RUN" = true ]; then
        info "Dry-run mode: no changes will be made"
    fi

    info "Installing $BIN_NAME - Coding Agent Account Manager (installer v$SCRIPT_VERSION)..."

    # Detect platform
    local platform
    platform=$(detect_platform) || {
        warn "Could not detect platform, will try building from source"
        if [ "$DRY_RUN" = true ]; then
            info "[DRY-RUN] Would build from source"
            exit $EXIT_SUCCESS
        fi
        try_go_install
        show_quick_start
        exit $EXIT_SUCCESS
    }

    info "Detected platform: $platform"
    info "Install directory: $INSTALL_DIR"
    if [ -n "$INSTALL_VERSION" ]; then
        info "Requested version: $INSTALL_VERSION"
    fi
    info "Channel: $INSTALL_CHANNEL"

    # Check for existing installation (idempotency)
    local installed_version
    installed_version=$(get_installed_version)
    if [ -n "$installed_version" ]; then
        info "Currently installed: $installed_version"
    fi

    # Dry-run: show what would happen and exit
    if [ "$DRY_RUN" = true ]; then
        info "[DRY-RUN] Would check for latest release"
        info "[DRY-RUN] Would download and verify binary for $platform"
        if [ -n "$installed_version" ]; then
            info "[DRY-RUN] Would backup existing binary before replacing"
        fi
        info "[DRY-RUN] Would install to $INSTALL_DIR/$BIN_NAME"
        if [ "$VERIFY_AFTER_INSTALL" = true ]; then
            info "[DRY-RUN] Would verify installation by running '$BIN_NAME --version'"
        fi
        exit $EXIT_SUCCESS
    fi

    # First, try to download pre-built binary
    if try_binary_install "$platform"; then
        # Run verification if requested
        if [ "$VERIFY_AFTER_INSTALL" = true ]; then
            if ! verify_installation; then
                rollback_on_failure
                die "Installation verification failed" $EXIT_VERIFY_FAILED
            fi
        fi

        # Keep the previous binary until the optional executable check passes.
        cleanup_backup
        show_quick_start
        exit $EXIT_SUCCESS
    fi

    # Fall back to building from source
    info "Pre-built binary not available, falling back to source build..."

    if ! try_go_install; then
        rollback_on_failure
        if [ "$BINARY_DOWNLOAD_FAILED" = true ]; then
            die "Failed to install $BIN_NAME: the release download failed and the source build fallback did not succeed" $EXIT_DOWNLOAD_FAILED
        fi
        die "Failed to install $BIN_NAME" $EXIT_BUILD_FAILED
    fi

    # Run verification if requested
    if [ "$VERIFY_AFTER_INSTALL" = true ]; then
        if ! verify_installation; then
            rollback_on_failure
            die "Installation verification failed" $EXIT_VERIFY_FAILED
        fi
    fi

    cleanup_backup
    show_quick_start
    exit $EXIT_SUCCESS
}

if [[ ${BASH_SOURCE+x} != x ]]; then
    main "$@"
elif [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
