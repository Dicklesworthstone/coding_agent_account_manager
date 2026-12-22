<p align="center">
  <img src="coding_agent_account_manager_illustration.webp" alt="caam - Coding Agent Account Manager" width="600">
</p>

# caam - Coding Agent Account Manager

![Release](https://img.shields.io/github/v/release/Dicklesworthstone/coding_agent_account_manager?style=for-the-badge&color=bd93f9)
![Go Version](https://img.shields.io/github/go-mod/go-version/Dicklesworthstone/coding_agent_account_manager?style=for-the-badge&color=6272a4)
![License](https://img.shields.io/badge/License-MIT%2BOpenAI%2FAnthropic%20Rider-blue-the-badge)

> **Sub-100ms account switching for AI coding CLIs with fixed-cost subscription plans. When you hit usage limits on Claude Max, GPT Pro, or Gemini Ultra, don't wait 60 seconds for browser OAuth—just swap to another account instantly.**

```bash
curl -fsSL "https://raw.githubusercontent.com/Dicklesworthstone/coding_agent_account_manager/main/install.sh?$(date +%s)" | bash
```

Usage:

```bash
caam backup claude alice@gmail.com      # Save current auth
caam activate claude bob@gmail.com      # Switch instantly
```

---

## 🤖 Agent Quickstart (JSON)

**Use `--json` in agent contexts.** stdout = data, stderr = diagnostics, exit 0 = success.

```bash
# List available profiles (machine-readable)
caam list --json

# Show current status for all tools
caam status --json

# Switch accounts
caam activate claude alice@gmail.com --json
```

The `robot` commands emit JSON without a `--json` flag:

```bash
caam robot validate claude work        # Check saved credentials locally
caam robot validate codex work --active --timeout 10s # Verify saved credentials online
caam robot limits claude --model opus  # Read measured quotas for saved profiles
caam robot precheck claude             # Plan from usable credentials and measured quota
caam robot precheck claude --no-fetch  # Explicit credential/cooldown-only advice
caam robot act activate claude work    # Install the selected credentials
caam robot act refresh codex work      # Refresh through CAAM when supported
caam robot docs                        # Every command and flag, exit/error codes, JSON Schemas
caam robot docs schemas ls             # JSON Schema of 'caam ls --json'
```

`caam robot docs` is generated from the running binary (commands, flags,
examples, robot error codes, and JSON Schemas for robot outputs and
`status`/`ls`/`activate --json`), with `version` and `schema_version`.

`validate` and `robot validate` share the same passive assessment. A Claude
snapshot containing only account labels or ordinary settings is invalid;
missing, incomplete, null, or malformed credentials cannot become valid merely
because their expiry is unknown. Activation checks the snapshot before changing
live credentials or settings. Genuine opaque credentials can have unknown expiry,
and an expired access token remains eligible when its credential is renewable
and has not been rejected by the provider.

Robot `next` and `precheck` exclude unusable credentials and system snapshots.
`--include-cooldown` only relaxes the cooldown filter. An unnamed robot backup
creates an `_backup_*` snapshot without replacing a matching named account as
the active profile. A failed validation or a precheck with no usable account
returns `success: false` and a nonzero exit status.

Robot `limits` and default `precheck` fetch quotas for the selected vault's
saved profiles. Both accept `--model` and a positive `--timeout` (default
`30s`); omitting the model conservatively includes every scoped restriction.
Precheck recommendations require available measured quota as well as usable
credentials. Failed reads, unsupported providers, and exhausted general or
applicable model quotas stay blocked. `--no-fetch` explicitly skips quota
checks and reports `quota_checked: false`; it does not read a quota cache.

Robot quota rows distinguish `quota_known` from `quota_available`. Numeric
`primary_percent`, `secondary_percent`, and `binding_percent` are present only
for usable measurements, including real zero usage. A weekly-only account
therefore has no `primary_percent`. The nested `usage` object preserves quota
details and diagnostics. `availability_score` is a ranking score, not a
remaining-quota percentage; consumers must check the quota flags. When no
profile can be measured, `robot limits` returns `QUOTA_UNAVAILABLE` with its
diagnostic rows. Measured exhausted accounts are still valid limits results.

`robot limits --forecast` keeps forecast failure separate from quota failure.
Without an attributable percentage burn rate, it reports `forecast_error`
and omits depletion timing; shared machine logs cannot supply a saved account's
rate. `resets_in` is informational and does not promise that all restrictions
will lift then. Refresh measurements before making a later selection.

Passive validation does not prove provider acceptance. Use
`caam validate [tool] [profile] --active` or `caam robot validate [tool] [profile] --active` to probe saved Claude, Codex, or Gemini
credentials without activating or refreshing them. Active results distinguish
accepted, rejected, inconclusive, unsupported, changed, and invalid credentials;
unsupported providers fail explicitly. See [saved credential validation](#validate-saved-credentials).
Robot refresh reports `REFRESH_UNSUPPORTED` when renewal belongs to the native
CLI or requires a new login, and `REFRESH_SKIPPED` when a stale snapshot cannot
safely be refreshed. Neither outcome claims that credentials were renewed.

### Companion skill

The [caam skill](https://jeffreys-skills.md/skills/caam?utm_source=github&utm_campaign=coding_agent_account_manager) on Jeffrey's Skills.md teaches Claude Code, Codex and other coding
agents to switch between AI coding accounts with caam when one hits its limit.
It needs a paid subscription; caam works without it.

---

## The Problem

You're paying $200-275/month for fixed-cost AI coding subscriptions (Claude Max, GPT Pro, Gemini Ultra). These plans have usage limits—not billing caps, but rate limits that reset over time. When you hit them mid-flow, the official way to switch accounts:

```
/login → browser opens → sign out of Google → sign into different Google →
authorize app → wait for redirect → back to terminal
```

**That's 30-60 seconds of friction.** Multiply by 5+ switches per day across multiple tools.

## The Solution

Each AI CLI stores OAuth tokens in plain files. `caam` backs them up and restores them:

```bash
caam activate claude bob@gmail.com   # ~50ms, done
```

No browser. No OAuth dance. No interruption to your flow state.

---

## How It Works

```mermaid
flowchart LR
    subgraph System["Your System"]
        A["~/.claude.json"]
        B["~/.codex/auth.json"]
        C["~/.gemini/settings.json"]
    end

    subgraph Vault["~/.local/share/caam/vault/"]
        D["claude/alice@gmail.com/"]
        E["claude/bob@gmail.com/"]
        F["codex/work@company.com/"]
    end

    A <-->|"backup / activate"| D
    A <-->|"backup / activate"| E
    B <-->|"backup / activate"| F

    style System fill:#1a1a2e,stroke:#4a4a6a,color:#fff
    style Vault fill:#16213e,stroke:#4a4a6a,color:#fff
```

**That's it.** No external database servers (uses embedded SQLite), no required daemons (optional background service available). Just `cp` with extra steps.

### Why This Works

OAuth tokens are bearer tokens—possession equals access. The CLI tools don't fingerprint your machine beyond what's already in the token file. Swapping files is equivalent to "being" that authenticated session.

### Profile Detection

`caam status` uses **content hashing** to detect the active profile:

1. SHA-256 hash current auth files
2. Compare against all vault profiles
3. Match = that's what's active

This means:
- Profiles are detected even if you switched manually
- No hidden state files that can desync
- Works correctly after reboots

---

## Embedded Credential Leases

Trusted Go hosts can import
`github.com/Dicklesworthstone/coding_agent_account_manager/credentiallease`
to use saved accounts through bounded, opaque leases. A provider fixes the
authorized account pool and purposes before accepting requests; rotation,
cooldowns, and availability remain inside that sharing scope. This route reads
captured credentials without switching native authentication files or changing
the process environment.

The built-in sources support Claude, Codex and Gemini OAuth/API keys,
Cursor sessions/API keys, Grok OAuth grants, and Antigravity native tokens.
Use `NewVaultSource` for saved vault accounts or `NewIsolatedSource` to read
stopped, registered isolated accounts directly, including imported logins.
The isolated source keeps selected files in memory and refuses running sessions;
it does not require a second vault copy of a rotating OAuth grant.
It delivers only the selected access material,
checks source generations before and after use, and supports replay protection,
revocation, and cancellation-aware shutdown. See the
[embedding guide](docs/scoped-credential-leases.md) for construction, supported
formats, lifecycle rules, and the host's authorization responsibilities.

## Three Operating Modes

### 1. Vault Profiles (Simple Switching)

Swap auth files in place. One account active at a time per tool. Instant switching.

```bash
caam backup claude work@company.com
caam activate claude personal@gmail.com
```

**Use when:** You want to switch between accounts sequentially (most common use case).

### 2. Isolated Profiles (Parallel Sessions)

Run multiple accounts **simultaneously** with full directory isolation.

```bash
caam profile add codex work@company.com
caam profile add codex personal@gmail.com
caam exec codex work@company.com -- "implement feature X"
caam exec codex personal@gmail.com -- "review code"
```

Each profile gets its own `$HOME` and `$CODEX_HOME` with symlinks to your real `.ssh`, `.gitconfig`, etc.

For Codex, `caam exec` prepares legacy profiles to keep MCP OAuth logins in
the profile's own credential file. An explicit `disabled` setting stays in
effect. If `caam env` or `caam profile shell` reports that migration is
needed, run `caam exec codex <profile> -- --version` once.

Older adopted profiles can have a `codex_home` symlink to the host.
Use `caam profile clone codex <source> <target> --with-auth` to make an
independent copy with the selected credentials. The clone starts with fresh
daemon sockets, PID files, locks, and Codex runtime databases. An isolated
launch clears an inherited `CODEX_SQLITE_HOME`, so the default database
location is the selected profile's Codex home. A full profile can still
configure its own `sqlite_home` explicitly.

**What is and isn't isolated inside a profile:**

| Path | Treatment | Why |
|---|---|---|
| Provider auth dirs (`~/.claude` credentials, `~/.config/claude-code`, `$CODEX_HOME`, `~/.gemini`, `~/.config/opencode`, ...) | isolated (real dirs) | The whole point: per-account credentials. |
| `~/.ssh`, `~/.gitconfig`, `~/.gnupg`, `~/.aws`, `~/.cargo`, `~/.npm`, `~/.local/bin` | symlink → real home | Dev tooling passes through. |
| Other `$XDG_CONFIG_HOME` entries (`gh`, `atuin`, `uv`, `shopify-*`, ...) | per-entry symlink → real `~/.config` | XDG-based CLIs keep their credentials — without this, `gh` silently logs out and `git push` fails with `could not read Username for 'https://github.com'` (issue #69). |
| Other `~/.local/share` and `~/.local/state` entries (`com.vercel.cli`, `supabase`, ...) | per-entry symlink → real home | Same: `HOME` redirection silently relocates the XDG data/state dirs. |
| `~/.local/share/caam` | never passed through | Contains the vault and every profile's credentials. |
| Claude `~/.claude/agents`, `commands`, `styles`, `plugins`, `skills` | private by default; explicitly selected items link to the real home in both `home/.claude` and `$CLAUDE_CONFIG_DIR` (`xdg_config/claude-code`) | Share selected tooling with `caam claude share`. Credential files, account settings, projects, history, sessions, and logs are rejected. |

Passthrough symlinks are refreshed on every `caam exec`. Claude tooling uses an explicit allowlist in the normal JSON configuration's `claude.shared_items` field (default: empty):

```bash
caam claude share --list
caam claude share --add skills,agents,commands
caam claude share --remove plugins --dry-run
```

Policy changes apply on the next isolated Claude run; existing sessions are unchanged. Enabling sharing preserves a conflicting profile-owned directory under `.caam-share-<item>-*/original` beside the asset. Removing an item converts a managed link into an independent private copy, including its internal symlink targets. Older automatically shared links are migrated this way when no explicit policy enables them. Unselected profile-owned directories and unrelated user-managed links remain untouched. Environment exports refuse stale managed links until `caam exec claude <profile>` reconciles the profile.

The manager rejects asset trees containing recognized account-state files/directories or symlinks that escape the asset tree. Sharing uses symlinks; a platform that forbids symlink creation returns an error without replacing existing profile data. Shallow profiles retain their separate sharing behavior.

**Use when:** You need two accounts running at the same time in different terminals.

#### Import existing Claude configuration directories

Bring file-backed accounts from existing `~/.claude-*` directories into isolated
CAAM profiles without changing the source directories:

```bash
# Preview all ~/.claude-* account directories, or supply individual paths.
caam claude import-config-dirs --discover
caam claude import-config-dirs ~/.claude-work ~/.claude-personal

# Import discovered accounts, or apply a specific list.
caam claude import-config-dirs --discover --apply
caam claude import-config-dirs ~/.claude-work ~/.claude-personal --apply

# Choose a destination name and receive a structured per-directory report.
caam claude import-config-dirs /path/to/config --name work --apply --json
caam exec claude work
```

Discovery scans the immediate children of your home in name order and skips files,
symlinks, nested directories, and the native `~/.claude` directory. Preview and
apply each scan the directories present when that command runs.

A directory named `.claude-work` maps to profile `work`; `--name` applies to one
source. The command validates credentials and settings inside an unpublished
profile, then checks that the source directory and captured files still match
before publication. An invalid primary credential or companion settings that
would select a different authentication source stops that import. Workflow
settings follow the existing shared/per-profile settings policy.

Rerunning an import preserves a profile already imported from the same source,
including credentials renewed since the first import. Unrelated name conflicts
are errors; choose another `--name`. A batch reports each directory separately:
successful imports remain available if another directory fails, and any failure
makes the command exit nonzero.

Default previews and `--dry-run` do not initialize stores, migrate data or change
native authentication. Source directory symlinks are rejected. Before any batch
import writes, CAAM resolves destination and staging paths through filesystem
aliases and refuses storage inside any selected source directory. Unsafe storage
layouts stop the whole batch; unrelated credential failures retain independent
successes. History, projects and other source assets remain in place. This command
does not scan the home directory implicitly or adopt a source as a live linked
credential store. Keychain-only native logins use `caam auth import claude`.

### 3. Shallow Profiles (Concurrent Multi-Account Multiplexing)

A "shallow" `$HOME` per identity: provider authentication files stay private while development tools and shared resources are linked back to your real `~/`. By default, Claude profiles on macOS also keep `Library` private to exclude Keychains; explicitly configured [host-Keychain setup-token seats](#claude-setup-token-seats-with-the-host-keychain) can share them. Designed for orchestrators that fan N parallel agent sessions across N accounts on the same machine.

**Supported providers:** `claude`, `codex`, and `agy` (Antigravity). Each provider keeps its own identity files real and private, using the layouts below. The provider is inferred from `--from-vault <tool>/<profile>`, or set explicitly with `--tool claude|codex|agy` (defaults to `claude`). On spawn, caam repoints `HOME` at the shallow profile and pins the provider's home var (`CODEX_HOME` / `GEMINI_HOME`) so a stray inherited value can't pull the real identity back in.

```bash
# Stage credentials in caam's vault first (one-time per account).
caam backup claude alice@example.com
caam backup codex  bob
caam backup agy    carol

# Create a shallow profile per identity, copying the credential out of the vault.
# --tool is inferred from the <tool>/<profile> part of --from-vault.
caam shallow-profile create alice --from-vault claude/alice@example.com
caam shallow-profile create bob   --from-vault codex/bob
caam shallow-profile create carol --from-vault agy/carol

# Spawn concurrent sessions, each pinned to its own identity and provider.
# With no `-- <cmd>` the profile's own CLI (claude / codex / agy) is run.
caam shallow-spawn alice &   # session 1, alice's Claude quota
caam shallow-spawn bob   &   # session 2, bob's Codex identity
caam shallow-spawn carol &   # session 3, carol's Antigravity identity
wait
```

Default layout under `~/orch-homes/<name>/` — **claude** (the `codex` and `agy` real-file sets are listed below):

| Path | Real or symlink? | Why |
|------|------------------|-----|
| `.claude/.credentials.json` | **real file** | The whole point: per-identity OAuth token. |
| `.claude/.credentials.lock` | **real file** | Per-identity flock target so two sessions don't serialize on a shared lock. |
| `.claude/.caam-identity.json`, `.claude/meta.json` | **private when present** | Cached account and organization proof is bound to the exact access and refresh tokens. Neither metadata filename is inherited from the real HOME, including when the profile has no proof yet. |
| `.claude/auth.json`, `.claude/.claude.json` | **private when present** | Alternate authentication and nested account state must belong to the profile. Host copies are never linked into new profiles. |
| `.claude/settings.json` | **real file** | Workflow policy is refreshed from the canonical user settings; API-key helpers and credential environment remain private to this account. Existing links to the user's settings are converted to private files before launch. |
| `.claude.json` | **real file** | Claude Code rewrites this on every run (it holds the login identity); a symlink would mutate the user's real settings under the shallow identity. Seeded from your real `~/.claude.json` minus the account-bound keys (`oauthAccount`, usage/entitlement caches), and the shared preference keys (theme, editor mode, notification channel, user/project `mcpServers`, project trust and `allowedTools`) are refreshed from the real file on every `shallow-spawn` — the main lane is the source of truth for configuration; pass `--no-sync-config` to keep a profile's own values. |
| `.claude/projects/`, `.claude/todos/`, `.claude/shell-snapshots/` | symlink → `~/.claude/...` | Conversation history is shared. |
| `Library/` (macOS only) | **real directory** | Shares non-Keychain children of `~/Library`; `Library/Keychains` is excluded so Claude Code's HOME-based lookup does not select the host login Keychain. |
| `Library/Preferences/` (macOS Claude) | **real directory for new profiles** | Shares ordinary app preferences individually; `com.apple.security.plist` is excluded because it can select the host Keychain by absolute path. |
| `.bashrc`, `.zshrc`, `.gitconfig`, `.ssh/`, `.cargo/`, `.bun/`, `.config/`, `.docker/`, ... | symlink → `~/...` | Dev tooling, shell, git, ssh — all pass through. |

Per-provider real (private) files — everything else under the provider's home is symlinked through, so non-auth state (sessions, history, caches) stays shared:

| Provider | Real / private files | Spawn pins |
|----------|----------------------|------------|
| `claude` | `.claude/.credentials.json`, `.claude/.credentials.lock`, `.claude/settings.json`, `.claude.json`; optional `.claude/.caam-identity.json`, `.claude/meta.json`, `.claude/auth.json`, `.claude/.claude.json` | (none; `$HOME/.claude` is the config dir) |
| `codex`  | `auth.json` (Codex login), `.credentials.json` (MCP OAuth logins), `config.toml`, `secrets/` (encrypted storage), `mcp-oauth-locks/` (refresh locks), and daemon directories `app-server-control/`, `app-server-daemon/`, and `ipc/`, all under `.codex/` | `CODEX_HOME=<profile>/.codex` |
| `agy`    | `.gemini/antigravity-cli/antigravity-oauth-token` (+ optional `.gemini/google_accounts.json`, `.gemini/oauth_creds.json`); `.gemini/antigravity-cli/settings.json` is a separate private configuration copy seeded from your current real HOME | `GEMINI_HOME=<profile>/.gemini`, `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1` |

Each shallow Codex profile has its own daemon sockets, locks, and MCP OAuth
logins. Profiles inherit the host's MCP server definitions. To sign in to one
of those servers for a profile, run
`caam shallow-spawn <name> -- codex mcp login <server>`. CAAM selects file
storage in the base configuration, so ordinary MCP OAuth reads and writes
use the profile's `$CODEX_HOME/.credentials.json`. An explicit
`mcp_oauth_credentials_store = "disabled"` keeps local MCP OAuth storage off.
Codex's own `--profile` settings and CLI overrides can supersede the base
configuration. Even in file mode, `codex mcp logout <server>` can also
attempt to delete the matching entry from the operating system's keyring.

Shallow profiles also keep Codex's SQLite state and journals private. This
includes the database where the daemon records remote-control enrollment.
The host's root `sqlite_home` setting is omitted when creating or refreshing
the profile. Session transcripts under `sessions/` still pass through. A
separately configured `log_dir` can direct Codex logs outside the profile.

On the first spawn after upgrading, CAAM detaches legacy links to the host's
MCP credentials, daemon directories, and SQLite state, including with
`--no-sync-config`. Close any processes still using the old links before
relaunching that profile.
If `--print-env` reports that the profile needs repair, run
`caam shallow-spawn <name> -- true` once, then export again. Existing
connections use their original daemon until you relaunch them.

Antigravity settings contain machine configuration, including permissions,
trusted workspaces, model preferences and telemetry. `caam backup agy` saves
credentials only; `caam clear agy` and `caam activate agy` preserve the live
settings. Older vault profiles may still contain a `settings.json` snapshot,
which activation and shallow-profile creation ignore. New shallow profiles
copy the current real-HOME settings when present, independently of their
credential source. That copy stays private and is not refreshed on spawn.

`caam status agy` recognizes a uniquely saved account after Antigravity renews
its access token, using identity carried by the native credential. Exact token
matches take precedence; duplicate identity matches are reported as ambiguous.
Status also distinguishes the last account selected by CAAM from the current
native login, so a later native login can be reported as activation drift.
This is a read-only observation of credentials on disk or in the keychain;
restart an already-running Antigravity session to load a newly activated account.

Every shallow spawn, whatever its provider, scrubs every inherited provider-home override (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `GEMINI_HOME`) plus `CAAM_HOME`/`XDG_DATA_HOME` before applying its own pins, so a shallow session started from inside another shallow session cannot inherit the outer profile's identity (issue #106).

Claude creation preserves a cached provider proof from `--from-vault` or
`--from-file` only when it matches the exact copied token pair. This works
offline, including for expired access tokens with a previously verified proof.
The copied `.claude.json` account label is derived from that proof; unverified
labels are omitted while unrelated settings remain intact. If saved vault
metadata identifies a different token generation, creation refuses the copy:
use `caam verify identity claude <profile> --repair` to verify the saved owner.

Normal spawn repairs recognized older links to host identity caches and nested
state before launching, including with `--no-sync-config`. A cached proof is
retained only if it matches the profile's private credentials. An inherited
`auth.json` alias is removed from the profile without changing the host file;
existing private alternate credentials remain untouched. Links to unrecognized
locations fail closed. `--print-env` refuses these unsafe layouts without
repairing them.

**Smart fallback:** if a candidate (e.g. `~/.cargo`) doesn't exist in your real `~/`, no symlink is created — no broken links for users who don't have a given tool installed.

**Use when:** Your orchestrator runs N Claude Code sessions in parallel and each one must hit a different account simultaneously. `caam profile add` would also work, but each profile gets a blank shell history, blank git config, and blank Claude conversation history — painful for real dev work. Shallow profiles preserve everything you'd want to share and isolate only the auth identity.

**Subcommands:**

```bash
caam shallow-profile create <name> [--tool claude|codex|agy] [--from-vault <tool>/<profile>] [--from-file <path>] [--host-keychain] [--force] [--json]
caam shallow-profile list [--json]
caam shallow-profile keychain <name> [--host-keychain[=false]] [--json]
caam shallow-profile delete <name> [--force] [--json]
caam shallow-profile sync-config <name>|--all [--json]   # reconcile shared config with your real HOME
caam shallow-spawn <name>                     # open the profile's own provider CLI (claude / codex / agy) in this terminal
caam shallow-spawn <name> --create            # first run of a NEW identity: provision an empty profile, then start it
caam shallow-spawn <name> --create --tool codex   # ...with a codex layout instead of claude
caam shallow-spawn <name> -- <cmd> [args...]  # or run any other command under the profile
caam shallow-spawn <name> --print-env         # shell unset/export commands, including credential removals
caam shallow-spawn <name> --print-env --json  # data-only set/unset object for wrappers
caam shallow-spawn <name> --allow-agent-view -- claude   # keep Claude Code Agent View enabled (see note below)
caam shallow-spawn <name> --no-sync-config    # don't refresh shared config from your real HOME before starting
caam shallow-profile sync-config <name>       # ...or reconcile it on demand (--all for every profile)
caam shallow-spawn <name> --effort xhigh -- codex ...    # codex only: injects `-c model_reasoning_effort=xhigh` (codex has no --effort flag)
```

The base directory defaults to `~/orch-homes/`. Override with `$CAAM_SHALLOW_HOMES_DIR` or the `--base` flag (per-command, useful for tests).

#### Exporting a shallow environment

`--print-env` emits safely quoted POSIX `unset` and `export` commands. It removes
the same conflicting ambient credentials and home/vault overrides as a direct
shallow launch before setting the selected profile's paths. Wrappers that parsed
the old assignment-only output should use `--print-env --json` and apply **both**
the `unset` list and the `set` map. Shell output targets POSIX shells; wrappers
for other shells should use JSON.

To keep a shell export scoped to one session, evaluate it inside a subshell and
check success before launching the provider:

```bash
(
  env_script=$(caam shallow-spawn alice --print-env) &&
    eval "$env_script" &&
    claude
)
```

Export is read-only: it does not create or repair profiles, refresh shared
policy, migrate CAAM stores, run token-health checks, or start a child.
Claude settings, identity metadata, and alternate auth documents must already
be valid private files; unsafe links
or malformed documents are refused before any environment is printed. Run
`caam shallow-spawn alice -- true` with the same base override to perform normal
preparation, resolving any reported configuration errors before exporting.
Missing private settings remain absent. On errors, shell output contains a
failing `false` command; JSON mode leaves stdout empty and returns an error.
Descriptor-based setup-token input cannot be combined with environment export.
Recorded host-Keychain seats instead require an environment token as described
below.

#### One-launch Claude setup tokens

Ordinary shallow launches remove inherited `CLAUDE_CODE_OAUTH_TOKEN` and
`CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR` values. An ambient credential must
never silently replace the selected profile's identity. To deliberately use a
`claude setup-token` credential for one launch, pass it through a dedicated
inherited read descriptor with `--claude-oauth-token-fd N` (issue #131).

For example, in **Bash**, replace `read-claude-setup-token` below with your
existing secret-manager command. That command must write only the raw token
to stdout, optionally followed by one newline, and then close stdout:

```bash
caam shallow-profile create seat-01 --tool claude   # once, if it does not exist
caam shallow-spawn seat-01 --claude-oauth-token-fd 3 -- claude \
  3< <(read-claude-setup-token)
```

The process substitution supplies an anonymous pipe; stdin remains available
to Claude. The flag takes a **descriptor number, never the token itself**.
Place it before `--`. A launcher written in Go can pass a pipe as
`exec.Cmd.ExtraFiles[0]` and select descriptor `3`; a Python launcher can use
`subprocess`'s `pass_fds` with its read descriptor. Do not concurrently read
from or reuse that descriptor. CAAM temporarily makes a pipe nonblocking,
restores its original status flags, and closes its copy before executing the
child. The producer must finish within five seconds of the read starting.

CAAM accepts one nonempty token of at most 16 KiB, with an optional terminal
LF or CRLF. It rejects whitespace, control characters, additional lines,
closed or unreadable descriptors, devices, directories, and descriptors
`0`, `1`, and `2`. Errors never include token contents. Passing a descriptor
to an existing regular file is supported, but the pipe example avoids
creating a credential file.

The override requires **both a Claude shallow profile and a direct `claude`
command**, including an absolute path whose basename is `claude`. Omitting
the command uses the profile's default Claude executable. Shell wrappers,
`env` wrappers, other providers, and `--print-env` with this flag are refused
before reading the credential. An explicitly authorized token is placed in
that child's `CLAUDE_CODE_OAUTH_TOKEN`; CAAM never stores it in profile
metadata, settings, or the vault, and never adds it to arguments or prints
it. The next launch again uses the profile's stored identity unless it
receives its own explicit descriptor. Nested ordinary shallow launches,
including Codex and agy, remove the outer launch's Claude OAuth token and
descriptor variable. The recorded host-Keychain mode below deliberately
requires a setup token on every launch instead.

The token is still a credential in Claude's process environment and is
available to its descendants in the normal way. This feature controls
CAAM's credential selection; it does not sandbox the selected executable or
prevent that executable from using or recording a credential it receives.

This input is supported on **Unix systems, including Linux and macOS**.
Native Windows uses handles rather than inherited Unix descriptor numbers,
so CAAM rejects the flag there. Use the Linux build inside WSL for this
workflow. There is no fallback to ambient credentials or a persistent token
store.

#### Claude setup-token seats with the host Keychain

For macOS orchestration that supplies a Claude setup token for each seat and
needs the host Keychain for tools such as `gh` and git, opt in explicitly
([issue #138](https://github.com/Dicklesworthstone/coding_agent_account_manager/issues/138)):

```bash
caam shallow-profile create seat-01 --tool claude --host-keychain
# Or enable an existing profile, preserving its files and credentials:
caam shallow-profile keychain seat-01 --host-keychain
caam shallow-profile keychain seat-01 --json
caam shallow-profile list
```

The choice is recorded in the profile's `.caam-shallow.json` metadata and shown
in list output. Every launch, including a custom command such as `gh`, must
receive a valid `CLAUDE_CODE_OAUTH_TOKEN` from the caller. A direct Claude launch
can instead use `--claude-oauth-token-fd` as above; that explicit descriptor wins
over an inherited token. Missing or invalid tokens stop the command before
profile preparation. CAAM never prints or stores the token, and it never puts
the token in command arguments.

On macOS, this mode permits existing host `Library` and `Library/Preferences`
links, including `com.apple.security.plist`. A normal spawn adds missing host
Keychain links when needed without changing the host files. Claude Agent View
is disabled, and private settings that replace the setup token, change its
authentication route, or reenable Agent View are refused. This deliberately
shares the host Keychain with the launched process and its descendants.

`--print-env` requires the token in CAAM's environment. Its shell output checks
and exports the caller's current token when evaluated, without containing the
token value. JSON output adds
`"required_environment":["CLAUDE_CODE_OAUTH_TOKEN"]`; wrappers must retain and
validate that variable as well as applying the `set` and `unset` fields.
Export remains read-only and does not create missing Keychain links.

To restore the ordinary policy, run
`caam shallow-profile keychain seat-01 --host-keychain=false`. This changes
metadata only; it leaves shared files and links intact. If the ordinary checks
then reject the layout, create a new ordinary profile. Native macOS behavior
with `security`, `gh`, git and Claude still needs platform qualification.

#### macOS: upgrading existing Claude shallow profiles

By default, new Claude shallow profiles use private `Library` and `Library/Preferences`
directories on macOS. Non-Keychain resources and ordinary app preferences
are linked from your real HOME. `Library/Keychains` and the preference file
`Library/Preferences/com.apple.security.plist` are excluded: the latter can
select the host login Keychain by absolute path even when the former is absent.
Older caam builds linked the entire `Library` or `Preferences` directory,
allowing Claude Code to select the real login Keychain instead of the profile's
credentials.

Normal `shallow-spawn` repairs an old whole-Library symlink before starting a
child when no unsafe preference is exposed, including with `--no-sync-config`.
It stages the complete replacement before
moving the old symlink to `.caam-legacy-Library`, without modifying the
symlink's target. If a private `Library` already contains a `Keychains`
entry or an existing symlink resolving into the host Keychain, launch stops
and the entry is left untouched. New host entries are also checked before
they are linked into a profile: Library-level aliases into Keychains and links
that cannot be resolved stop creation or spawn. If macOS removes an ordinary
host Library entry, profiles that already linked to that exact entry can
still launch or export their environment. CAAM checks the target again on
each launch and export if the entry reappears. Existing private files and
directories keep their contents. Ordinary preference links retain their
passthrough behavior, including temporarily dangling links.

Without explicit host-Keychain mode, if an existing profile exposes `Library/Preferences/com.apple.security.plist`,
normal launch, `--no-sync-config`, and environment export refuse it before
changing the layout. CAAM neither reads the preference contents nor rewrites or
removes the file. Create a new Claude shallow profile with this build and seed
its credentials explicitly from the intended vault account. The old profile
and host preferences stay intact. Older Preferences links without this file
remain usable, but are checked again on each launch or export.

`--print-env` remains read-only and does not repair existing profiles. It
refuses an unsafe macOS Claude `Library` layout before printing any environment
variables, so a wrapper cannot bypass the normal spawn guard. Safe profiles,
including one with no `Library` directory, are left unchanged.
After installing a build containing the fix for [issue #130](https://github.com/Dicklesworthstone/coding_agent_account_manager/issues/130),
run this once for each existing macOS Claude profile before launching from
its printed environment:

```bash
caam shallow-spawn <name> -- true
```

Use the same `--base` or `CAAM_SHALLOW_HOMES_DIR` override as your usual
launcher, if you have one. Linux and other providers retain their existing
layouts.

> **macOS Keychain note (#138):** Ordinary macOS Claude shallow profiles withhold
> `Library/Keychains` to prevent Claude Code from reading the host login
> Keychain, tools launched inside a shallow Claude session that rely on the
> default macOS Keychain (`security default-keychain`, `gh` with keyring
> storage, `git`'s `osxkeychain` credential helper, and interactive Claude
> `/login`) can have no default keychain. Pinned host preferences are withheld
> from new profiles and refused in existing profiles because they bypass
> account isolation. Setup-token seats can explicitly select the host-Keychain
> mode described above. Native platform qualification remains open in
> [issue #138](https://github.com/Dicklesworthstone/coding_agent_account_manager/issues/138).
> Do **not** click "Reset To Defaults" if macOS prompts during `/login`. Instead,
> seed Claude shallow credentials with
> `caam shallow-profile create <name> --from-vault claude/<profile>`, and use
> `GH_TOKEN` / SSH remotes for `gh` and `git` inside shallow Claude sessions.

**Worked example — 3-way Claude orchestration on a VPS:**

```bash
# One-time setup: log in once on each account through the normal Claude flow,
# back each one up to caam's vault.
for who in alice bob charlie; do
  /login                                # in claude → $who's google account
  caam backup claude "$who"
done

# Create three shallow identities pointing at those vault profiles.
for who in alice bob charlie; do
  caam shallow-profile create "$who" --from-vault "claude/$who"
done

# Fan three concurrent claude sessions. Each lands on its own quota,
# but all three share your real ~/.bashrc, ~/.gitconfig, ~/.ssh, AND
# ~/.claude/projects (so any session can see/resume any conversation).
caam shallow-spawn alice   -- claude --print "audit pkg/auth for race conditions"   &
caam shallow-spawn bob     -- claude --print "write tests for internal/shallow"     &
caam shallow-spawn charlie -- claude --print "draft release notes for v0.4.0"       &
wait
```

#### Starting a new identity: `--create`

An unknown name is an **error**, not a new profile. Creating implicitly would
turn `caam shallow-spawn alise` into a fresh empty identity plus a login prompt
for the wrong account, with the mistyped profile then lingering on disk. The
error instead names the closest existing profile and the flag that would have
created this one:

```
shallow profile "alise" does not exist; did you mean "alice"?
  create it and start a session:  caam shallow-spawn alise --create [--tool claude|codex|agy]
  or set it up explicitly:        caam shallow-profile create alise
```

`--create` provisions the profile with **empty** credentials and starts the
session, so the first run of a new identity is a login prompt. Credentials are
deliberately never copied from the vault here: two homes sharing one
refresh-token family invalidate each other, so seeding stays an explicit
`caam shallow-profile create --from-vault <tool>/<profile>` decision.
`--print-env` remains a strict dry run and never creates anything, and `--tool`
on a profile that already exists under another provider is an error rather than
a silent no-op.

#### Keeping shared configuration in sync

A shallow profile's provider configuration is a *real*, private file — it has
to be, because the provider writes identity and per-home state into it — so it
diverges from your real HOME the moment you change something there. The most
common casualty is an MCP server: change a real-home entry from the stdio
transport to streamable HTTP and every codex profile keeps the old
`command`/`args` block, after which codex refuses to parse its config at all
(`url is not supported for stdio in mcp_servers.<name>`).

Claude and Codex spawns refresh shared configuration from your real HOME,
and `caam shallow-profile sync-config <name> [--all]` does it on demand:

| Provider | Refreshed | Never touched |
|----------|-----------|---------------|
| claude (`.claude/settings.json`) | Shared workflow policy, including permissions, hooks, MCP configuration and explicitly shared environment keys | Account helpers, credential environment and `profile_keys` overrides |
| claude (`.claude.json`) | preferences (theme, editor mode, notification channel, auto-updates), user-scope `mcpServers`, per-project trust / `allowedTools` / MCP settings | `oauthAccount`, usage caches, prompt history, per-project session state |
| codex (`.codex/config.toml`) | root settings (`model`, `model_reasoning_effort`, `personality`, `notify`, …) and whole tables: `[mcp_servers.*]`, `[features]`, `[skills]`, `[hooks]`, `[model_providers.*]` | `[hooks.state.*]` (hook trust), `[projects.*]` (workspace trust), `[notice.*]` (dismissed notices), and `auth.json` |

The providers preserve their respective configuration formats:

- **Sections are replaced as a unit, never merged key by key.** For an MCP
  server that is the whole point: `[mcp_servers.kernel]` and its subtables are
  dropped and re-inserted together, so a stale `command`/`args` pair cannot
  survive beside a new `url`.
- **Claude removals propagate.** An existing canonical document is authoritative
  for shared policy. Removed permissions, MCP entries and project approvals are
  removed from the profile too. A missing canonical file preserves the profile's
  policy, and account and runtime state remain private.
- **Codex retains profile-only tables.** A table your profile has and your real
  HOME does not is left alone; the real side wins where it defines a setting.

CAAM enforces file storage for the Codex login and for enabled MCP OAuth
storage on every shallow Codex sync. Codex uses structural edits that preserve
comments, key order and formatting. Claude writes private JSON documents.
A second sync writes nothing. Pass `--no-sync-config` to skip policy
refresh. Claude settings must still be valid and private: old links to host
settings are detached even with this flag, and preparation failures stop the
launch. `--print-env` stays read-only.

> **Claude Agent View is disabled by default in shallow sessions (issue #49).** Claude Code's Agent View feature (the `--bg` background-supervisor daemon) runs a **long-lived, cross-session** supervisor process that is **not** bound to the shallow profile's `HOME`. On resume, a shallow `claude` session would reconnect to an already-running supervisor bound to a *different* identity (typically the VM's primary Claude auth), silently bypassing shallow-spawn's per-identity auth isolation and using the wrong account. caam cannot control that daemon's lifecycle, so `caam shallow-spawn <name> -- claude` injects `CLAUDE_CODE_DISABLE_AGENT_VIEW=1` into the child environment by default. This keeps the session foreground and honoring the per-identity `~/.claude/.credentials.json`.
>
> **Escape hatches** (both opt back into Agent View, accepting the auth-isolation caveat above):
> - Pass `--allow-agent-view` on `shallow-spawn` — caam will not inject the disable flag for that invocation.
> - Export `CLAUDE_CODE_DISABLE_AGENT_VIEW` yourself (to any value) before spawning — caam never overrides an explicit user setting.
>
> This only affects the `claude` provider; `codex` and `agy` shallow sessions have no Agent View feature and are unchanged.

> **Note:** `caam shallow-profile` does not (yet) call any reverse-engineered Anthropic endpoints to display per-account live usage data. That's a separate concern tracked in the original report (issue #16) and intentionally deferred.

---

## Supported Tools

| Tool | Auth Location | Login Command |
|------|--------------|---------------|
| **Claude Code** | OAuth: `~/.claude/.credentials.json` + `~/.claude.json` + `~/.config/claude-code/auth.json` + (macOS) `~/Library/Application Support/Claude/config.json` • API key: `~/.claude/settings.json` | `/login` in CLI |
| **Codex CLI** | `~/.codex/auth.json` (file store enforced) | `codex login` (or `--device-auth`) |
| **Antigravity CLI** | OAuth: `~/.gemini/antigravity-cli/antigravity-oauth-token` (+ (macOS) login Keychain service `gemini` / account `antigravity`, `+ ~/.gemini/google_accounts.json`) | `agy` interactive (Google OAuth) |
| **Gemini CLI** (legacy) | OAuth: `~/.gemini/settings.json` (+ `oauth_creds.json`) • API key: `~/.gemini/.env` | `gemini` interactive |
| **Grok Build** (xAI) | OAuth/OIDC: `~/.grok/auth.json` (+ `~/.grok/config.toml`); respects `GROK_HOME` | `grok login` (browser OIDC) |

### Claude Code (Claude Max)

**Subscription:** Claude Max ($200/month)

**Auth Files:**
- `~/.claude/.credentials.json` — Claude Code OAuth credentials (primary)
- `~/.claude.json` — Session/account state
- `~/.config/claude-code/auth.json` — Secondary auth data
- `~/.claude/settings.json` — API key mode via `apiKeyHelper`
- `~/Library/Application Support/Claude/config.json` — macOS: Claude Desktop's encrypted OAuth token cache (only its `oauth:tokenCache*` fields are tracked, so recent Claude Code builds can't reassert the previous account after a switch)

**macOS login keychain:** on a Mac, Claude Code keeps the OAuth blob as a generic password in the login keychain (service `Claude Code-credentials`) and only falls back to `~/.claude/.credentials.json` when the keychain is unreachable. caam treats the keychain as authoritative and that file as its 0600 mirror: `backup` reads the item into the profile, `activate` writes the profile's token back into it, and `logout` removes it. A locked keychain, or a denied access prompt, fails `backup` and `activate` loudly rather than reporting a switch that did not happen. `caam doctor` reports the item's readability; `CAAM_KEYCHAIN=0` turns the bridge off and falls back to the file. By default, new Claude shallow profiles on macOS use private `Library` and `Library/Preferences` directories that exclude `Keychains` and `com.apple.security.plist`, keeping the host login Keychain out of HOME-based selection. Default-mode `shallow-spawn` repairs older whole-Library links when they expose no unsafe preference; profiles exposing the security preference require a new profile for default isolation. Explicit [host-Keychain setup-token seats](#claude-setup-token-seats-with-the-host-keychain) can retain supported host links when the caller supplies a setup token on every launch. See the [upgrade and environment-export guidance above](#macos-upgrading-existing-claude-shallow-profiles).

**Login Command:** Inside Claude Code, type `/login`

#### Account and organization identity

A personal subscription and a Team subscription can share an email address.
CAAM distinguishes them using **both the account UUID and organization UUID**;
emails and organization names are display labels. Give the profiles distinct
names, for example `personal-max` and `work-team`:

```bash
caam backup claude personal-max       # after signing in to the personal org
caam backup claude work-team          # after signing in to the Team org
caam ls claude                        # includes ORGANIZATION name and UUID
caam activate claude work-team
```

For an unrecognized OAuth credential, backup, activation, or keepalive can
make a bounded request to `/api/oauth/profile` to identify the access token.
CAAM binds that result to a fingerprint of the complete access/refresh token
pair. Saved profiles retain the binding in `meta.json`; native credentials
can have a private `.caam-identity.json` cache alongside them. These records
contain identity and a fingerprint, not another copy of the tokens.

An unchanged, previously verified token pair can be recognized and activated
offline, including after restarting CAAM or after the access token expires.
When activation keeps a newer verified live credential, it still persists
identity bindings for both the saved and live credential generations, allowing
offline identification after restart without replacing either token pair.
Rotation or replacement invalidates that cached proof for the new pair.
Verification proves recorded ownership; it does not guarantee that a token
is currently usable or independently validate the refresh token. Listing
profiles does not call the identity endpoint. `caam ls --json` includes
`identity.organization_id` and, for a verified binding,
`identity.identity_verified: true`.

Inspect or repair a suspect **saved vault profile without activating it**:

```bash
caam verify identity claude work-team                  # offline cached proof
caam verify identity claude work-team --online --json  # check this saved token
caam verify identity claude work-team --repair         # persist proof and correct labels
caam verify identity claude _backup_20261103 --online --copy-to recovered-team
```

Repair uses an exact cached proof when available, including for an expired
access token; otherwise it requests provider verification. `--online` always
requests a fresh check and reports expiry, rejection, or endpoint unavailability
explicitly. Repair updates only the selected profile's identity metadata and
`oauthAccount` label, preserving its credentials, other settings, operator
description and tags. It leaves native sessions and keychains untouched. A
token that verifies as a different recorded account or organization is reported
as a conflict and cannot be rebound by repair. Concurrent source changes abort
publication, and automatic recovery snapshots remain immutable, including when
activated. Passive
`caam validate` and `caam verify` also report broken saved identity bindings
without calling the provider or assuming that another login is required.

Legacy Claude OAuth profiles are verified automatically before activation.
An exact saved proof can be reused offline, including after token expiry;
otherwise the selected token must pass provider verification. Unavailable,
expired, rejected or conflicting unverified credentials stop activation before
the live login is changed. `--force` only overrides a cooldown, not this identity
check. A backup can still preserve an unverified grant with its unsupported
account label omitted, but that snapshot cannot be activated until verified.
Overwriting a legacy named profile requires proving that both credential
generations belong to the same account and organization.

Profile names are operator labels, not proof of ownership. Activation reports
the verified account and organization, and JSON output includes `identity`.
Existing legacy labels appear as `[unverified]` in the organization column.
Listing remains offline and uses exact credentials or verified UUIDs. Duplicate
named profiles holding the same tokens are ambiguous rather than resolved by
alphabetical order. Conflicting primary metadata, native caches or saved copies
of the same token are refused and reported without exposing credentials.

`--copy-to <new-label>` provides non-destructive recovery. It verifies the saved
modern OAuth grant, then atomically creates a new user profile without replacing
an existing destination. The copy contains the exact credential bytes, a clean
verified `oauthAccount`, operator labels and source provenance. Other historical
authentication artifacts and state stay in the original snapshot. Neither
`--copy-to` nor `--repair` can rebind a recorded account or organization; ambiguous
evidence must be resolved independently. In-place repair of `_original` and
automatic recovery profiles remains prohibited. Repeated copying to the same
destination fails rather than overwriting it.

Concurrent Claude sessions can still rewrite shared files after CAAM returns.
Such labels cannot change CAAM's token-based account selection. Activation checks
for credential and identity changes before publication and checks the installed
identity again before reporting success. A detected concurrent change stops the
operation and preserves the other writer's files; stop the conflicting session
and retry. Use isolated profiles when multiple accounts must run concurrently.

The first-use `_original` snapshot and automatic recovery snapshots preserve
the captured credential bytes. Correcting or omitting unsupported account
labels does not replace those credentials or assert that an expired grant is
currently usable.

Automatic rotation, quota probes, background renewal, `refresh --all`, and
`verify --fix` select ordinary account profiles only. They exclude names that
start with `.` or `_`, including stale entries loaded from the authentication
pool's saved state. Explicit refresh also refuses system recovery snapshots so
their captured refresh tokens remain unchanged. Restore a snapshot to a named
account before renewing it.

Ordinary hidden names such as `.personal` remain available when explicitly
selected, including for activation, refresh, and individual transfer. Partial
name matching does not select them. Transaction directories beginning with
`_caam-vault-backup~`, `.caam_import_`, or `.import_tmp_` are private vault data,
regardless of letter case, and cannot be selected as profiles even explicitly.
Administrative listing and recovery still retain ordinary hidden profiles and
system snapshots such as `_original`.

Participating CAAM commands use a private per-vault process lock to serialize
managed mutations. Captured source generations are rechecked after lock waits
and during publication, using the existing recoverable file publication path.
Claude processes do not acquire CAAM's lock: running sessions can retain
credentials in memory or write shared state after a switch, and CAAM does not
retarget those processes. Use isolated or shallow profiles for
simultaneous accounts. Distributed browser recovery currently declines
organization-specific requests because its email-based browser configuration
cannot reliably select a Claude organization; activate a verified profile
explicitly instead. See [issue #132](https://github.com/Dicklesworthstone/coding_agent_account_manager/issues/132)
and the [identity inventory](docs/CLAUDE_AUTH_INVENTORY.md#claude-001-identity-extraction-from-credentials).

#### Shared workflow settings and private account settings

CAAM applies the same `claude_settings` policy to vault activation, isolated
profiles and shallow profiles. The default mode, `shared`, takes workflow
settings from your canonical user configuration and account fields from the
selected profile. This lets permissions, hooks, MCP entries and preferences
follow your current workflow while API-key helpers, authentication selectors
and credential environment remain with their account.

Configure it in `$XDG_CONFIG_HOME/caam/config.json` (default
`~/.config/caam/config.json`):

```json
{
  "claude_settings": {
    "mode": "shared",
    "profile_keys": ["hooks"],
    "shared_env_keys": ["EDITOR", "ANTHROPIC_MODEL"]
  }
}
```

`profile_keys` keeps named top-level settings specific to each profile.
Environment variables are account-specific unless explicitly listed in
`shared_env_keys`; known credential and routing variables cannot be shared.
Use `"mode": "per-profile"` to retain each profile's entire settings document.
The policy is validated and preserved when CAAM saves its configuration.

An existing shared document is authoritative, including deletions: removing a
rule or approval does not leave a stale copy in another profile. A missing
shared document allows the profile's saved policy to bootstrap a new machine.
With `CLAUDE_CONFIG_DIR` set, `settings.json` and `.claude.json` in that directory
are canonical, even when absent; CAAM does not borrow ignored legacy settings.
Without the override, the sources are `~/.claude/settings.json` and
`~/.claude.json`.

Refresh the saved settings of an inactive vault profile without switching
accounts:

```bash
caam claude refresh-settings work                  # read-only preview
caam claude refresh-settings work --apply           # save shared preferences
caam claude refresh-settings work --dry-run --json  # changed field names only
```

This uses the same policy for `settings.json` and `.claude.json`, including LSP
recommendation preferences and project approvals. It preserves the saved
account's credentials, identity, private environment and profile metadata.
The native login and settings are read-only sources. A missing shared document
keeps the corresponding saved policy; `per-profile` mode keeps both saved
documents. Repeating an unchanged refresh does not rewrite those files.
Changed sources or replaced destinations stop publication through the existing
guarded settings batch. Recovery snapshots and internal transaction profiles
are refused. This command targets vault profiles; isolated and shallow profiles
refresh their shared policy during normal launch.

Isolated Claude profiles use one native configuration directory consistently
for environment exports, imports, health checks and launch. Existing XDG
authentication in the profile's `xdg_config/claude-code` directory takes
precedence; a profile with only legacy authentication keeps `home/.claude`.
New profiles use the XDG directory. A newer token in an ignored directory
does not change the selected account. Known conflicting account IDs stop the
operation so the operator can resolve the profile explicitly.

Settings preparation is required before native execution. Invalid policy
stops the launch; it cannot silently leave an outdated policy in effect.
API-key enrollment merges the account's helper into its existing policy, and
logout clears account fields while retaining workflow settings. Environment
inspection does not prepare, migrate or refresh files:

```bash
caam env claude work                 # safely quoted shell assignments
caam env claude work --json          # {"set": {...}, "unset": [...]}
caam env claude work --unset --json  # restore paths from an applied export
```

Profile execution, native login commands, shallow sessions, and `caam env`
clear inherited credentials that would override the selected provider's
file-backed login. For example, a Claude OAuth profile clears an inherited
`ANTHROPIC_API_KEY` or `CLAUDE_CODE_OAUTH_TOKEN`, while a Codex vault launch
clears an inherited `OPENAI_API_KEY`. Other providers' keys remain available
to workflow tools. Explicit API-key profile modes retain their documented
enrollment or helper inputs; saved Codex, Gemini and Cursor keys take precedence over
ambient keys. A saved Codex key also clears an inherited `OPENAI_BASE_URL`, so
the selected account is not silently sent to another endpoint. New Codex API-key
profiles without a saved login retain their ambient enrollment key and endpoint.
Callers of the Go runner can still supply deliberate key and endpoint overrides.
`caam env --json` describes removals in `unset`, and
shell output applies them before exporting the profile paths. Exports include
`CAAM_ENV_CONTEXT`, a bounded record of original path values and variable names.
For an isolated Antigravity profile, CAAM also selects file storage with
`AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1`. The context remembers the prior boolean
setting so switching providers or using `--unset` restores it, including the
difference between an empty value and an absent variable.
Keep that variable while the environment is active. It contains no API keys or
tokens; deliberately exported saved keys remain credentials.

`eval "$(caam env claude work --unset)"` restores the original path values,
including whether each variable was absent or explicitly empty. Repeated
selections retain the environment from before the first export; use the latest
provider and profile with `--unset`. Later selections still find the original
CAAM store and configuration when `HOME` or XDG paths point into a profile.
Cleanup works even if that profile has since been removed or its configuration
is invalid. Missing, malformed, or mismatched context produces a failing shell
command and makes no environment changes. Removed or replaced API keys and
tokens are cleared rather than restored. JSON callers must apply both `set`
and `unset`, recording `CAAM_ENV_CONTEXT` before applying a selection and
clearing it only after restoration succeeds, to preserve the same recovery
behavior as shell output.

**Notes:** Claude Max has a 5-hour rolling usage window. When you hit it, you'll see rate limit messages. Switch accounts to continue.

**Limitations:**
- **Identity without verification:** Claude OAuth tokens are opaque, and `.claude.json` can describe a different login. Account and organization matching requires a token-bound provider result or an exact credential match; unverified local labels are not ownership proof. See [account and organization identity](#account-and-organization-identity).
- **Automatic Token Refresh:** Claude Code manages token refresh internally. CAAM cannot refresh Claude tokens—use `/login` in Claude Code if tokens expire.
- **Usage API:** Claude's usage API is undocumented and may not be reliable.

### Codex CLI (GPT Pro)

**Subscription:** GPT Pro ($200/month unlimited)

**Auth Files:**
- `~/.codex/auth.json` (or `$CODEX_HOME/auth.json`)

**Login Command:** `codex login` (or `codex login --device-auth` for headless)

**Notes:** Respects `CODEX_HOME`. CAAM enforces file-based auth storage by writing `cli_auth_credentials_store = "file"` to `~/.codex/config.toml` inside the profile.

> **Running a `codex app-server` daemon?** Codex can run as a long-lived daemon (`codex app-server`, also `codex mcp-server`) that caches `auth.json` in memory at startup. Swapping the auth file on disk does **not** change the account that daemon serves until it is restarted. After `caam activate/switch/next codex`, CAAM warns about daemons serving the Codex home whose `auth.json` it switched. Pass `--reload-daemon` to send those daemons `SIGTERM` so they read the new credentials on next use. On macOS and BSD, or when CAAM cannot read a daemon’s environment, restart the affected editor or daemon manually.

### Gemini CLI (Google One AI Premium)

**Subscription:** Gemini Ultra ($275/month)

**Auth Files:**
- `~/.gemini/settings.json`
- `~/.gemini/oauth_creds.json` (OAuth cache)
- `~/.gemini/.env` (API key mode)

**Login Command:** Start `gemini`, select "Login with Google" or use `/auth` to switch modes

**Notes:** For CAAM, Gemini Ultra behaves like Claude Max and GPT Pro: OAuth tokens are stored locally and can be swapped instantly.

### Cursor Agent

CAAM reads the access JWT expiry from Cursor's `auth.json`: on Linux,
`$XDG_CONFIG_HOME/cursor/auth.json` (default `~/.config/cursor/auth.json`);
on macOS, `~/.cursor/auth.json`; on Windows, `%APPDATA%\Cursor\auth.json`.
Browser/session logins cannot auto-refresh, even when `refreshToken` is
present. CAAM warns seven days before expiry; an expired session requires a
new login. Active profile matching uses `auth.json` when present, so changing
models or settings does not lose the active marker.

For a saved vault profile, replace the expiring login and save it again:

```bash
caam activate cursor <profile>
cursor-agent login
caam backup cursor <profile>
```

For an isolated profile created with `caam profile add`, use
`caam login cursor <profile>`. That command operates on the isolated profile,
not a vault-only profile.

A stored `apiKey` lets cursor-agent re-mint its access token automatically;
that token's deadline does not require a relogin. For unattended runs,
`CURSOR_API_KEY` can supply the key without saving it in a config file, and
`AGENT_CLI_CREDENTIAL_STORE=memory` keeps minted tokens off disk. CAAM's
saved-profile health uses only that profile's stored key, never an ambient
environment key belonging to a different account.

For an isolated `api-key` profile with a saved key, profile runs, shells and
`caam env` select that exact key and clear inherited `CURSOR_AUTH_TOKEN`.
They reject malformed or ambiguous saved credentials, and recheck the selected
registration and credential source before starting the child or exporting the
environment. A new profile with no saved login can still use `CURSOR_API_KEY`
for enrollment. Shell and JSON exports contain the selected key; treat them as
credentials. Environment cleanup records variable names without retaining keys.

### Grok Build (xAI)

**Auth Files:**
- `~/.grok/auth.json` — login credential written by `grok login` (required)
- `~/.grok/config.toml` — CLI configuration (optional, travels with the account)

**Login Command:** `grok login` (browser OIDC via xAI accounts)

**Notes:** Respects `GROK_HOME` (config directory override, default `~/.grok`).
The native Grok CLI renews its OAuth access token when needed. Use
`caam keepalive grok` to run that renewal path for idle live logins; CAAM does
not replay refresh tokens from saved vault copies. A rejected or missing
refresh credential requires `grok login` in the live home.

A stopped isolated Grok OAuth account can be saved into the vault without
changing the current native login:

```bash
caam profile backup grok work --as work-snapshot
# Equivalent explicit source selection:
caam backup grok work-snapshot --from-profile work
```

The dashboard offers the same action under **Profiles → Isolated profiles**.
The snapshot preserves the selected `home/.grok/auth.json` exactly, including
an expired grant that its owning native session can renew later. It requires
one flat or keyed native OAuth grant and an explicitly registered OAuth profile.
API/deployment keys, ambiguous grant collections, duplicate credential fields,
session locks, source replacement, and existing destination names are rejected.
Configuration, community CLI stores, and ambient credentials do not participate.
Keep the isolated session stopped while using its vault copy. With automatic
sync enabled, a new Grok snapshot can seed a login on a configured peer.
Use `host-local` policy to queue only the logical profile metadata.

**Caveats:**
- **`GROK_DEPLOYMENT_KEY` precedence:** in enterprise/deployment setups this environment variable takes precedence over `auth.json`, so a swapped profile is silently ignored while it is set.
- **`~/.grok` collision:** the unaffiliated community CLI [`superagent-ai/grok-cli`](https://github.com/superagent-ai/grok-cli) (npm `grok-dev`) also uses `~/.grok/` but stores its state in `grok.db` / `user-settings.json`. CAAM touches only the official Grok Build files (`auth.json`, `config.toml`), so the two CLIs can coexist.

---

## Quick Start

### 1. Backup Your Current Account

```bash
# After logging into Claude normally
caam backup claude alice@gmail.com
```

### 2. Add Another Account

```bash
caam add claude bob@gmail.com            # Preserve the current login, then enroll Bob
caam add cursor work
caam add codex work --device-code
caam add codex spare --no-activate       # Save the new account and restore the prior login
```

`caam add` checks the destination name, timeout, and native login command before
changing credentials. If a current login is available, it saves a recovery
snapshot before starting enrollment. A failed, cancelled, or timed-out login
attempts to restore that preceding login after the launched process stops.
Recovery snapshots remain available, and errors print their paths. Before guarded
saves and restores, CAAM checks that the captured native credentials still match
and refuses to proceed if it detects a changed login.

First enrollment attempts to restore the preceding logged-out state on failure
when the native home was empty or contained only supported Claude or Gemini
settings. Recovery removes credentials left by the failed login.
Claude recovery and `--no-activate` retain the original noncredential private
settings, including account-scoped environment values and settings named in
`profile_keys`, while keeping current shared workflow preferences. Shared-field
deletions within an existing document remain effective; a missing document can
be recovered from the preceding settings snapshot.
Incomplete preexisting Claude credential files or alternate authentication
helpers are refused before first enrollment so recovery cannot discard them.
Gemini recovery restores the exact captured settings. A successful
`--no-activate` saves the new login's settings in its profile before restoring
the previous files. For first enrollment in a settings-only Gemini installation
using linked files or Vertex AI application default credentials, use an isolated
profile.

To move a stopped isolated Gemini login into the vault, run
`caam profile backup gemini work --as work-snapshot`. This saves the selected
OAuth credential or stored Gemini API key under a new name. The active login
stays in place until you run `caam activate gemini work-snapshot`. Vertex AI
application default credentials remain in the isolated profile.

Finish the native login normally. Claude and OpenCode use `auth login`; Gemini
uses its interactive flow, followed by `/quit` after authentication. Ctrl+C
cancels enrollment and does not publish a new account. A successful process exit
still requires a usable local authentication source before a profile is saved.
Cursor uses `cursor-agent login` or `agent login`; the desktop editor alone is
insufficient. Cursor keychain metadata can identify a login without exporting
its token, so saving it is not online verification.

`--no-activate` saves the new account and then restores the preceding native
selection. For a logged-out installation with existing native files, this
flow supports Claude policy-only homes and Gemini settings-only homes.
For other logged-out installations with existing configuration, use an
isolated profile or omit `--no-activate`. Cancellation
recovery joins the directly launched process; detached native processes and
other concurrent native clients are outside that process boundary.

The login child keeps native directory overrides and applies CAAM's
provider-specific credential filtering. For example, Cursor session tokens/API
keys and Codex ambient API keys are removed while unrelated provider keys remain
available. `--device-code` is supported only for Codex.

### 3. Switch Instantly

```bash
caam activate claude alice@gmail.com     # Back to Alice
caam activate claude bob@gmail.com       # Back to Bob
```

### 4. Check Status

```bash
$ caam status
claude: alice@gmail.com (active)
codex:  work@company.com (active)
gemini: (no auth files)

$ caam ls claude
alice@gmail.com
bob@gmail.com
carol@gmail.com
```

---

## Command Reference

### Auth File Swapping (Primary Use Case)

| Command | Description |
|---------|-------------|
| `caam add <tool> [profile-name]` | Back up the current login, run native authentication, and save the new account |
| `caam backup <tool> <email>` | Save current auth files to vault |
| `caam activate <tool> <email>` | Restore auth files from vault (instant switch!) |
| `caam status [tool]` | Show which profile is currently active |
| `caam ls [tool]` | List all saved profiles in vault. TYPE is `vault` or `vault+iso` (an isolated profile of the same name exists, so `caam exec` works too); isolated-only profiles are listed after the table. `--json` adds `type`, `isolated` and `isolated_only` |
| `caam delete <tool> <email>` | Remove a saved profile |
| `caam paths [tool]` | Show auth file locations for each tool |
| `caam clear <tool>` | Remove auth files (logout state) |
| `caam alias <tool> <profile> <alias>` | Create a short alias for a profile |
| `caam rename <tool> <old> <new>` | Copy a vault profile to a new name (non-destructive). To save a stopped isolated Claude, Codex, Gemini, Antigravity, or Grok account to the vault, run `caam backup <tool> <name> --from-profile <isolated>` |
| `caam keepalive [claude\|grok\|live-profile ...]` | Renew idle native logins in their owning homes; `--dry-run`, `--json`, `--print-systemd` |
| `caam uninstall` | Restore originals from `_original` and remove caam data/config |

**Aliases:** `caam switch` is the activation alias and works like `caam activate`. Note that `caam use <provider> <profile>` is a separate command that sets the *default* profile for a provider (it does not switch active auth files).

### Quick Switch: `pick` + aliases

Use `caam pick` when you want the fastest possible profile swap:

```bash
caam pick claude           # fzf if installed; numbered prompt otherwise
caam pick                  # uses your default_provider if set
```

Set a default provider so you can omit the tool name:

```bash
caam config set default_provider claude
```

Aliases make long emails painless (works for `pick` and `activate`):

```bash
caam alias claude work-account-1 work
caam pick claude            # type "work" at the prompt
caam activate claude work   # alias resolution works here too
```

Rename auto-generated profiles to friendly names (non-destructive copy):

```bash
caam rename claude auto-20260121-143022 work   # Copy profile to "work"
caam rename claude old-name new-name           # Original preserved by default
caam rename claude temp main --delete-old -y   # Delete old after copying
```

SSH-safe fallback (no fzf, no TTY): use direct activation:

```bash
caam activate claude work-account-1
```

fzf one-liner (if you prefer piping):

```bash
sel=$(caam ls claude | fzf --prompt 'claude> ') && [ -n "$sel" ] && caam activate claude "$sel"
```

### Smart Profile Management

#### Antigravity quota and recovery

On macOS, if your Antigravity account uses the token file, export
`AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1` in the environment used by both `agy`
and `caam`. Backup, activation, logout, discovery and expiry checks then use
the file under `~/.gemini/antigravity-cli/`. An existing desktop Keychain
login can stay separate. Changing this setting selects a storage location and
does not migrate credentials between locations.

Managed native runs and sign-ins pass file-storage selection to `agy` when
`GEMINI_HOME` or `CAAM_KEYCHAIN=0` makes CAAM use token files. Explicit child
authentication or storage overrides keep their priority; their quota reports
are not attributed to the native vault account.

An isolated Antigravity account can enter the vault without changing the native
login. After exiting its `caam exec agy` or `caam login agy` session, run:

```bash
caam profile backup agy work --as work-snapshot
# Equivalent source selection through the ordinary backup command:
caam backup agy work-snapshot --from-profile work
```

The dashboard's isolated-account list offers the same snapshot action. It saves
only that registration's `antigravity-oauth-token`; shared Gemini credentials,
machine settings and the native keychain are outside the snapshot. Existing
vault names are never replaced, and changed or locked sources are refused.
The copies share one OAuth grant, so keep the isolated session stopped while
using the vault copy. Activate the snapshot explicitly when you want to switch
the native account.

Automatic sync retains its existing provider policy. Antigravity credential
replication is not yet supported by the automatic transfer protocol: an enabled
sync pool reports that limitation while preserving the successful local snapshot.
An explicitly configured `host-local` policy can queue profile metadata.

On Linux (`agy >= 1.1.11`) and macOS (`agy >= 1.5.22`), `caam limits agy` reads
the native CLI's five-hour and weekly quota for each model group. Use
`--model gemini` or `--model claude` to select the Gemini or Claude/GPT group;
without a model, every group constrains account selection. An exhausted
third-party group does not hide usable Gemini capacity.

```bash
caam limits agy --model gemini
caam limits agy --model claude --best
caam limits agy --profile work --source isolated --format json
caam limits agy --profile work --source live --model gemini
```

The probe requires a recognized AGY version at least `1.1.11` on Linux, or at
least `1.5.22` on macOS (where `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1` and the
dedicated `agy usage` subcommand prevent consulting the macOS login keychain;
older or unrecognized macOS binaries fail closed). It uses the native read-only
`/usage` command, or `agy usage` from version `1.5.22`, in a temporary home
containing only the selected access credential. It does not copy refresh tokens,
user hooks, plugins, or project configuration. Expired access tokens need native
renewal; the quota probe never renews a saved grant. For saved-source queries,
back up the renewed login before measuring it. Missing, incomplete, or failed
measurements cannot become available capacity. Windows probes report unavailable
because native system-keyring selection cannot yet be isolated there; use
`/usage` inside the selected Antigravity account on Windows.

On Linux and macOS (for file-backed logins), `--source live --profile work` can
instead follow the native login's renewed access token without replacing the
saved `work` snapshot. It honors `GEMINI_HOME` and requires either the exact
saved token pair or the same renewal token, with consistent OAuth method, client
and account evidence. Matching email labels alone cannot establish that
relationship. If the native login belongs to another account, its renewal token
changed, the native keychain is authoritative for the default file mirror, or
either source changes during the probe, the reading is refused. A changed
renewal token requires a fresh backup of the intended login. Shared Gemini
account files are not used to identify the AGY account, and neither the saved
credential nor the native login is modified.

A quota reading expires at the reported reset for the selected model group.
If that window resets while CAAM is choosing or switching accounts, CAAM
stops using the old reading. Run the command again to measure the new window.

`caam run agy` recognizes the native **Individual quota reached** warning and
persists its reset deadline, including multi-day resets such as `104h54m45s`.
The exhausted profile remains on cooldown until the latest of that deadline,
the provider's Retry-After, and the configured local cooldown. Headless
`caam run agy -- -p "..."` can retry with another account after the normal
retry backoff; it does not wait days before trying a healthy account.

For an interactive session, CAAM records the cooldown and leaves the running
session's account alone. Exit AGY, run `caam next agy --dry-run` to preview an
available account, activate it with `caam activate agy <profile>`, then restart
AGY. Isolated `caam exec agy` sessions retain their own credential namespace and
do not assign a cooldown to a same-named vault account.

#### Model-aware account selection

Claude reports a separate weekly allowance per model (Opus, Fable) alongside its
applicable session and weekly windows, and an account can exhaust one of those while its
general windows still read as idle. caam treats a spent per-model allowance as a
ceiling like any other, so such an account is not offered for work on that
model. Pass `--model` to `caam limits` or `caam precheck` — or just run
`caam run claude --precheck -- --model opus …`, which reads the model off the
passed-through arguments — and only that model's own allowance constrains the
choice; with no model given, every per-model allowance counts.

| Command | Description |
|---------|-------------|
| `caam activate <tool> --auto` | Auto-select the best profile using rotation algorithm |
| `caam next <tool>` | Switch to the next profile in rotation (use `--dry-run` to preview without switching) |
| `caam run <tool> [-- args]` | Wrap CLI execution with automatic failover on rate limits |
| `caam limits <tool> [--model <name>]` | Live rate-limit usage, including each account's per-model allowance |
| `caam limits claude --cached` | The same view offline, from the snapshot Claude Code caches on disk (no network, no token presented) |
| `caam limits <tool> --profile <name> --source vault\|isolated\|shallow` | Read a specific credential namespace |
| `caam limits <tool> --rank earliest-reset-headroom` | Rank seats for **new** work: spend the included quota that refreshes soonest, preserve the rest |
| `caam cooldown set <provider/profile>` | Mark profile as rate-limited (default: 60min cooldown) |
| `caam cooldown list` | List active cooldowns with remaining time |
| `caam cooldown clear <provider/profile>` | Clear cooldown for a specific profile |
| `caam cooldown clear --all` | Clear all active cooldowns |
| `caam project set <tool> <profile>` | Associate current directory with a profile |
| `caam project show [tool]` | Show resolved associations for current directory (`get` is an alias; `--json` for machine-readable output) |
| `caam project list` | List all project associations (`--json` supported) |

#### Claude accounts without a session limit

[Anthropic documents](https://support.claude.com/en/articles/17728952-what-is-the-ultra-plan)
that verified Ultra accounts have no five-hour session limit, while weekly
all-model and Fable limits still apply. Unverified accounts can retain a session
limit. As of November 3, 2026, [issue #133](https://github.com/Dicklesworthstone/coding_agent_account_manager/issues/133)
has no captured usage API response from a verified Ultra account; the exact
representation of an inapplicable session remains unconfirmed.

Both live and cached usage parsing accept an omitted or null `five_hour`
window and skip an explicit null `utilization` or `limits[].percent`.
Weekly and model-scoped measurements remain available. A numeric zero stays a
real measurement even when its reset is null. CAAM does not infer unlimited
usage from a plan name, `is_active: false`, or an absent session window.
Missing percentage fields inside present objects, wrong JSON types, and values
outside 0–100 still fail validation.

At least one measured general session or weekly quota is required. Model-only
data, unfamiliar measured general limits, unrecognized scopes, contradictory
general groups, and multiple measured entries for the same general window
produce a degraded result with an error. Known quotas and cache timestamps are
retained for inspection, but these rows cannot supply quota-aware selection,
`limits --best`, or `limits --rank` with evidence of headroom. A new kind with an identified model
scope still constrains that model; its duration remains unknown. The documented
five-hour and seven-day durations are used only for recognized windows and
compatible groups. A reset timestamp alone never establishes a new duration.

When a measured general window appears both at the top level and in `limits[]`,
the percentages and any known reset instants must agree. A missing reset can
be filled from the other representation. Conflicting measured values make the
result degraded; CAAM does not assume an undocumented rounding rule or silently
discard the more restrictive value.

Every overlapping model constraint is retained, including a session and weekly
limit with the same display name. Matching uses the provider's model identifier
as well as its display name. JSON output adds `scoped_windows` for the complete
collection and `model_id` when supplied; `model_windows` continues to show the
most constrained window per display name. Quota checks and reset selection use
the complete collection, including after a JSON round trip.

`limits --best` chooses the highest-scoring usable account, including for
cached and explicit-source reads. `--threshold` is a finite fraction from 0 to
1 and expresses a preference: if every account is busy, the command can still
choose a measured account above that threshold. It never falls back to an
account exhausted in any applicable general or model quota. With no usable
account, JSON output is `null`.

`--recommend` and `--forecast` use the most constrained applicable measurement,
including a weekly quota when no session limit is reported. Forecast JSON keeps
`current_primary_percent` and `current_secondary_percent` numeric for measured
windows, including real zero usage, and uses `null` for an absent window. It
also reports applicable model usage and the binding load. Forecast consumers
should use the informational `next_reset_in` field instead of the former
`safe_to_use_in`: a reported reset does not prove that every overlapping limit
will permit work then. Refresh usage before selecting an account after a reset.
The existing recommendation JSON field `switch_in` also describes the next
reported reset; it is not a guarantee of future availability.

`caam precheck --model` uses the same applicable quotas for its alerts and
session forecast as for profile selection. Current usage warnings do not
require a burn rate: a measured weekly-only account at 0% or 20% still prevents
an incorrect "all profiles low" warning. A missing measurement also prevents
that aggregate claim without hiding known restrictions on other accounts.
Depletion times and timed rotation advice require a usable burn rate and a
projected limit before the reported reset. A cached depletion estimate alone
does not establish an ETA for the requested model.
The forecast uses the most constrained applicable window and the available
percentage burn rate; it does not estimate separate rates for every allowance
or promise capacity after a reset.

`caam monitor` shows `?` in brief output when a quota read fails or has no usable
general measurement. Its JSON `usage_percent` is present for real measurements,
including numeric zero, and omitted for unknown quota; the nested `usage`
object retains provider details and errors. Consumers should check field
presence instead of interpreting a missing field as zero. Credit balances
remain separate metadata and do not establish a quota percentage.

Monitoring uses saved vault credentials by default. Select one account with
`--profile`, or explicitly follow a matching current native login for Claude,
Codex, or Antigravity after its owning CLI renews access:

```bash
caam monitor --provider codex --profile work --source live --once --format json
caam monitor --provider claude --profile work --source live --format brief
caam monitor --provider agy --profile work --source live --once --format json
caam monitor --provider codex --profile work --source saved --once
```

`--source live` requires exactly one explicit provider and saved profile. It
verifies that the native login belongs to that account, never falls back to the
saved token, and does not activate, renew, copy, or write credentials. A rotated
Codex or Antigravity renewal token requires a fresh explicit backup. Unsupported providers,
unproven ownership, expired access, and changed credentials show unavailable
quota. Native mode also avoids opening the optional activity database.

Antigravity uses the same selected token pair or unchanged renewal token with
consistent method, client, and account evidence. Live reads require file-backed
native credentials; a keychain-owned file mirror cannot select the login.
The private probe requires AGY >= 1.1.11 on Linux or >= 1.5.22 on macOS, and
known access expiry must be more than one minute away. Each refresh captures
the current matching native generation without changing the saved snapshot.

Every output format identifies `saved` or `live`; JSON includes
`credential_source` for each profile and omits native account/workspace IDs.
Identity checks, provider requests, and
queue waits share a 30-second refresh deadline with at most four probes running.
Cancellation or a changed source discards numeric quota from the affected
refresh, so an interrupted read cannot become a healthy-account recommendation.

#### Claude quota credentials

Live quota reads for saved vault profiles use `.credentials.json` first, then
`auth.json`, then a supported legacy `oauthToken` in `.claude.json`. A present
primary that is malformed or has no access token is an invalid source; it does
not permit an older login to supply another account's quota. A legacy file
containing only account labels, cached usage, or UI state is not a credential.
Named reads preserve selected-source errors even when a same-name isolated
profile is healthy; `--source` explicitly chooses another namespace.

Profile settings must also permit the stored subscription OAuth login. A helper,
environment credential, API key, cloud provider, or gateway override makes its
subscription quota unavailable, even when an OAuth cache remains. Policy-only
settings are supported. Inspection never executes helpers or changes credentials.
Token expiry and renewability come from the selected grant. A saved relative
lifetime without a recorded issuance time leaves expiry unknown.

#### Offline usage: `caam limits --cached`

`caam limits` answers "which account still has headroom" by querying the
provider. Claude Code also caches the figures it last received in each
account's own `.claude.json`, and `--cached` reads those files instead: no
request is made and no token is presented.

For the active vault profile, the cache comes from
`$CLAUDE_CONFIG_DIR/.claude.json` when that directory is explicitly configured,
otherwise from the current HOME. A missing or malformed selected cache does
not fall back to a different host login's state. Explicit disagreement between
the snapshot's account UUID and account metadata in the same file degrades the
row and excludes it from recommendations, while preserving its recorded quotas
and timestamp for inspection. Legacy caches without account metadata remain
supported; descriptive metadata never fills a missing snapshot identity or
establishes verified ownership.

```bash
caam limits claude --cached
caam limits claude --cached --best        # only accounts caam actually has data for
caam limits claude --cached --format json
```

The trade-off is freshness. A profile's snapshot only moves when that profile
itself runs a session, so an account you are *not* currently using may be hours
or days stale - or have no snapshot at all. The offline table is explicit about
both:

- an **AS OF** column per row (the snapshot's own timestamp, or `unknown` when
  it carries none - never `0s ago`);
- a profile with nothing cached reads `no cached data`, not `0%`, and is
  excluded from `--best` and from the recommendations. An account caam knows
  nothing about is never offered as the one with room;
- a measured window whose recorded reset has passed is marked `rolled`.
  Its projected zero remains distinguishable from a measured zero, and the
  account is degraded and excluded from quota-based recommendations until a
  fresh read establishes its usage. A still-current weekly measurement cannot
  establish how much of a new session or model allowance has since been used.

In `--format json` these appear as `source: "cache"`, the window-level `rolled`
flag, and `fetched_at` set to the snapshot's own timestamp rather than the time
caam read it. Only Claude keeps such a cache; `--cached` on another provider is
an error rather than an empty table.

#### Claude reset-credit inventory

`caam limits claude` also reports banked limit resets when Claude supplies an
inventory. The table groups remaining resets by the windows they clear:
`full`, `fable`, `session`, or `other`, with the next reported expiry for each
kind. It distinguishes saved resets from those the provider reports usable
now. Expired, future, paused, depleted, and malformed grants are omitted.

`--cached` reads the same inventory from that account's saved usage snapshot.
The **AS OF** column retains the original timestamp, and readiness is labeled
"usable at snapshot" because it can change without a new cache write. Grant
expiry is checked at read time. A cache explicitly associated with another
account supplies no reset inventory.

JSON exposes the normalized inventory under `usage.reset_credits`, including
`available_count`, `by_kind`, and each grant's reported expiry and optional
`usable_now`/`gives_back_weekly` flags. An absent or unreadable inventory is
omitted; a reported empty inventory has a zero count. An ineligible response
includes its reason. Redemption handles and provider event data are excluded.

CAAM requests the optional inventory with its own client identity. If the
server rejects the optional query, it retries ordinary usage once. Provider
eligibility restrictions still apply. Reading this inventory never redeems a
reset or increases measured headroom: `--best`, ranking, precheck, and automatic
rotation continue to use the account's actual quota.

#### Picking a seat for new work: `caam limits --rank`

`--best` answers *"which seat is idlest"*. That is the right question when you
are rotating away from a seat you are burning, and the wrong one when you are
handing a seat to a brand-new session: on a pool of subscription seats the
idlest one is usually the reserve you meant to keep, while the seat whose
included allowance expires tomorrow goes unspent.

`--rank earliest-reset-headroom` answers the second question:

```bash
caam limits codex --rank earliest-reset-headroom --format json
caam limits claude --rank earliest-reset-headroom --model fable
caam limits codex --rank earliest-reset-headroom --headroom 80
```

The ordering is:

1. **Included allowance with headroom**, earliest refresh first — spend quota
   that is about to be lost, and so preserve the later-resetting seats.
2. **Paid credits** (included allowance already spent, credits remain) — usable,
   always last.
3. **Not eligible**: spent with no credits, limits that could not be read, no
   future reset time to order by, or a missing model-scoped allowance.

It sorts on the reset time of the **longest** allowance a seat reports — its
weekly cap, not the five-hour window that rolls over on its own several times a
day, which is the quota actually at risk of expiring unused. (This is where it
differs from `--policy drain`, which ranks on the soonest applicable reset.)
Both policies consider every window that constrains the requested model. A
Sonnet recommendation cannot borrow an Opus reset, and a less-used weekly
model allowance still contributes its reset even when a busier session window
is shown as the binding limit. With no model specified, all scopes count.

An ineligible seat stays in the output with the reason it was passed over, and
when *nothing* is selectable the command exits non-zero with `selected: null`
and a populated `error`. That matters for a caller that spawns sessions: the
failure this mode exists to prevent is falling through to a static pin when the
live numbers could not be read, so it never answers confidently on missing data.

A named `--model` tightens this further. An account can exhaust its weekly Fable
or Opus allowance while its general windows still read idle, so that allowance
counts as the binding window; and if the provider did not report a row for that
model at all, the seat is `unknown`, not spare capacity. Pass
`--require-model-window=false` to rank it anyway.

The headroom ceiling defaults to `stealth.rotation.drain_headroom_ceiling`
(95% used if unset) — the same setting the drain policy uses, because it is the
same concept — and `--headroom N` overrides it for one call. 95 rather than 100
because a seat that is 99% spent has enough left to accept a session and not
enough to finish one.

`--rank availability` names the historical `--best` ordering explicitly.
`--best` itself is unchanged.

This is a **read**. It ranks; it does not activate anything, swap a credential,
or touch a running session.

<details>
<summary>JSON shape</summary>

```json
{
  "rank": "earliest-reset-headroom",
  "provider": "codex",
  "model": "",
  "headroom_ceiling_percent": 95,
  "require_model_window": false,
  "generated_at": "2026-09-10T12:24:45Z",
  "selected": { "...": "the top-ranked eligible profile, or null" },
  "profiles": [
    {
      "provider": "codex",
      "profile": "work",
      "rank": 1,
      "eligible": true,
      "tier": "included_headroom",
      "reason": "included allowance 34% used (under the 95% ceiling), secondary resets in 20h0m",
      "used_percent": 34,
      "binding_window": "secondary",
      "headroom_percent": 66,
      "governing_window": "secondary",
      "resets_at": "2026-09-11T08:00:00Z",
      "resets_in_seconds": 72000,
      "availability_score": 74,
      "has_credits": false,
      "plan_type": "pro"
    }
  ],
  "error": ""
}
```

`tier` is one of `included_headroom`, `paid_credits`, `exhausted`, `unknown`.
`rank` is 1-based over the eligible profiles and `0` for ineligible ones.
`error` is non-empty exactly when `selected` is `null`.

</details>

#### Credential namespaces: `caam limits --profile ... --source`

One profile name can exist in three unrelated stores at once:

| Namespace | Where | Written by |
|-----------|-------|------------|
| `vault` | `<vault>/<provider>/<name>/` | `caam backup` / `caam activate` |
| `isolated` | the profile's own HOME and XDG config dir | `caam login`, or an in-app `/login` under `caam exec` |
| `shallow` | `~/orch-homes/<name>/` | signing in inside a `shallow-spawn` session |

`--profile NAME` still reads the vault by default, but it no longer stays quiet
about it. Claude is the case that made this matter: Claude cannot use
`caam login`, its supported isolated-profile flow is `caam exec claude <name>`
plus an in-app `/login`, and that flow never touches the vault - so the one
provider whose login path cannot refresh the vault copy was being reported
purely from the vault copy, and a healthy account came back
`unauthorized: token expired or invalid`.

Now:

- output names the namespace and path actually read, in the table and as
  `credential_source` in `--format json`;
- other namespaces holding the same name are listed with their state
  (`healthy` / `expired` / `unknown`);
- if an unselected namespace holds a **strictly healthier** credential and you
  did not choose one, the lookup fails with the exact commands that
  disambiguate it, rather than emitting a routing verdict drawn from the stale
  copy. A controller can fail closed on that;
- `--source vault|isolated|shallow` is the explicit override, and also works
  without `--profile` to list every profile in one namespace.

Credentials are never copied between namespaces: rotating OAuth credentials
copied behind your back is how two lanes end up invalidating each other.

**Options for `caam run`:**
- `--max-retries N` — Maximum retry attempts on rate limit (default: 1)
- `--cooldown DURATION` — Cooldown duration after rate limit (default: 60m)
- `--algorithm NAME` — Rotation algorithm: smart, round_robin, random
- `--policy NAME` — Rotation policy: availability (default), drain
- `--quiet` — Suppress profile switch notifications

**Rotation policies** (`--policy` on `caam precheck`, `caam next`, and `caam run`, or `stealth.rotation.policy` in `~/.caam/spm_config.yaml`):

- `availability` (default) — maximize immediate headroom among eligible profiles.
- `drain` (opt-in) — prefer the profile whose included quota resets soonest, among profiles under a headroom ceiling (default: 95% used; configurable via `stealth.rotation.drain_headroom_ceiling`). This drains expiring subscription quota before it is lost instead of leaving it unused while a fresher account is consumed. Measured profiles at/above the ceiling but below their provider caps, or without a known reset time, are held in reserve and ranked by availability. Selections include an explanation, e.g. `chose work: resets in 42m, 91% used; fallback personal held in reserve`. Pair with `--usage-aware` on `caam next` so reset times are fetched.

Rotation policies decide which profile `caam` *switches the host to*. To rank seats for a new session without switching anything, use [`caam limits --rank`](#picking-a-seat-for-new-work-caam-limits---rank) instead — it is a read, and it ranks on the weekly allowance rather than the soonest window.

Every automatic selection checks credential eligibility before ranking, including
random, round-robin, drain, precheck, wrapper startup, and handoff. A known
expired session without renewal credentials, or a credential the provider has
rejected, cannot become the fallback merely because it is the only account.
Selection fails before changing live auth when every candidate needs a new
login. Cooldown overrides do not bypass this check. Renewable access tokens
remain eligible after their cached expiry; unknown expiry remains unknown.

When selection uses a vault, it also inspects the saved native credential
files. Missing, empty, malformed or unreadable authentication cannot be made
eligible by cached health, available quota or a cooldown override. The native
authentication choice remains authoritative: a selected API key ignores unused
OAuth slots, while a selected OAuth login cannot borrow a different key or an
obsolete credential cache. Passive validation and robot advice use the same
check, and legacy supported files are read without migration or renewal.

When quota data is requested, every algorithm and policy also requires a
successful measurement and unspent general and applicable model quotas. This
applies to Claude, Codex, Grok, and Cursor, including sole candidates and forced
round-robin retries. Failed reads cannot silently turn a quota-aware request
into selection without quota data. Reads use the same vault and candidate
profiles that will be activated. Commands run without `--usage-aware`, and the
session planner's explicit `--no-fetch`, retain their existing offline behavior.

`caam run --precheck` switches only to another measured account below the
precheck threshold. If the active account cannot be measured, or no replacement
qualifies, the run keeps the current account and prints a notice. Weekly-only
accounts remain eligible when their session limit is legitimately absent.

On Linux, an Antigravity precheck measures the current native login after a
same-account token renewal, even when its saved access token has expired. The
saved grant must prove continuity with that native login; matching email labels
alone are insufficient. Alternative accounts are still measured from their own
saved credentials. If the native login or saved current account changes during
probing, the run stops before rotation or launch so the decision cannot apply
to another account. Reading current quota never renews or updates the saved login.

With `--precheck`, automatic recovery also requires fresh, measured quota.
Headless retries and supported interactive handoffs query the remaining
candidates before selection, then recheck the chosen account after backoff and
before changing live authentication. If that account disappeared or became
ineligible, CAAM checks the other untried accounts and can use an eligible
replacement in the same retry. A failed read cannot reuse an earlier
positive measurement. Exhausted weekly and applicable model limits block a
retry; the proactive threshold is a preference for the initial switch, not a
hard ceiling on recovery. If no account is active, automatic initial selection
also requires measured quota. Runs without `--precheck` make no added quota
requests.

**Options for `caam activate`:**
- `--auto` — Use rotation algorithm to pick best profile
- `--backup-current` — Backup current auth before switching
- `--force` — Activate even if profile is in cooldown

When `stealth.cooldown.enabled` is true in config, `caam activate` warns if the target profile is in cooldown and prompts for confirmation. Use `--force` to bypass.

When `stealth.rotation.enabled` is true, `caam activate <tool>` automatically falls back to rotation if the default profile is in cooldown.

### Replacing a Saved Credential Snapshot

To save an imported or isolated Claude account into the vault, stop its isolated
session and run:

```bash
caam profile backup claude work --as work-snapshot
# The ordinary backup command accepts the same explicit source:
caam backup claude work-snapshot --from-profile work
```

Modern OAuth credentials do not need an email or account record in
`.claude.json`. The snapshot uses grant-bound ownership evidence when available
and omits unverified account labels. A profile registered in `api-key` mode can
also save its stored key, using the same credential selection and routing rules
as isolated execution. External key helpers cannot be copied through this bridge.
Neither command changes the native login or the source profile, and the vault
destination must be new. OAuth snapshots share the original grant; keep that
isolated session stopped while using its vault copy.

`caam backup <tool> <profile>` captures and validates a complete snapshot before
replacing a saved profile. Optional credential files that no longer exist are
absent from the new snapshot, so an old OAuth login cannot survive a later
API-key or helper-based backup. Claude Desktop backups retain only nonblank
credential cache fields and leave native application settings unchanged.

Replacing a profile preserves its descriptions, tags and browser preferences;
account identity is derived from the newly captured credentials. The complete
previous directory remains recoverable at the `previous_snapshot` path recorded
in the new profile's `meta.json`, including unknown files and old metadata.
Private recovery directories are excluded from account listing, bundle export
and sync, and cannot be selected as ordinary profiles.

Preparation and publication stay on the destination provider's filesystem,
including when the vault points to another mounted volume. Capture or validation
failure leaves the previous profile unchanged. If publication fails, CAAM
attempts to restore the previous directory and reports its retained recovery
path if rollback cannot complete.

### Preserving Credentials During Account Switches

Account switching uses the same preservation operation from `activate`, `next`,
`robot act activate`, workspaces, `run` prechecks and automatic handoff, the API,
and the TUI. It checks the incoming snapshot before changing live authentication
or creating recovery files. If a required preservation step fails, the switch
stops and reports the error.

When a native CLI rotates a token, CAAM saves the complete newer credential back
to its named profile only after matching the account identity and comparing
freshness. An uncertain, incomplete, or older live credential cannot overwrite a
saved account. Activating an older snapshot of the current account keeps the
newer live credential and reports `kept_live` in JSON output.

The `safety` section of the SPM configuration controls additional recovery copies:

```yaml
safety:
  auto_backup_before_switch: smart
  max_auto_backups: 5
```

- `smart` saves live state that is not fully preserved in the vault to a unique
  `_backup_*` snapshot, including an unsaved login or auxiliary credential files.
- `always` creates a recovery snapshot before a switch even when the outgoing
  named account can also be updated. `activate --backup-current` selects this
  behavior for one invocation.
- `never` disables automatic `_backup_*` copies. Proven newer credentials are
  still saved to their named account. Explicit activation and workspace switching
  retain the first-use `_original` backup.

Recovery copies are immutable. Retention runs after a successful switch;
`max_auto_backups: 0` keeps all copies. JSON activation results identify the
outgoing profile, any automatic backup, and any profile updated with live tokens.
An incomplete workspace switch returns an error and keeps the previously recorded
workspace name.

Supported Gemini interactive handoffs capture the outgoing native
files and the exact credential state being installed. If login fails, times out,
or is cancelled, automatic recovery restores that captured state only while the
installed files and relevant saved profiles remain unchanged. A newer native
login, token renewal, partial login write, or replaced saved snapshot stops
recovery and leaves manual instructions. Optional files introduced by the
handoff are removed when restoring their original absence.

After recovery, CAAM resolves the restored login's actual named owner before
resuming automatic handling. An unknown owner stays in manual handling;
`_backup_*` recovery directories never become the session account. The capture
also supports in-process recovery with `auto_backup_before_switch: never`.

Codex has no in-session login command. On a detected interactive rate limit,
CAAM records the current account's cooldown and stops automatic handoff before
selecting a backup or changing credentials. Exit Codex, run
`caam activate codex <profile>` in your shell, then use `codex resume` to choose
the session. Headless `caam run codex -- exec ...` commands retain automatic
account retries.

These checks run before each file publication, including immediately before an
atomic file rename. Native clients do not share CAAM's vault lock, so the final
comparison and rename are not atomic relative to them. Recovery across several
files is not a transaction or a crash-recovery journal. A partially failed target
publication stops automatic recovery rather than adopting an uncertain state.

Rotation applies cooldown and policy checks even when only one user profile
exists. System snapshots are never automatic rotation candidates. `next --force`
and `activate --auto --force` can explicitly override cooldown filtering; they do
not admit system backups. With `next --usage-aware`, force also retains the
requirement for measured, available quota from every supported provider. `next --dry-run`
performs selection without switching or saving credentials.

### Transferring Saved Profiles with Tar Archives

`caam export` and `caam import` transfer saved profiles in a `.tar.gz` archive,
including credentials, token-bound identity metadata and associated settings:

```bash
caam export claude/work --output ./claude-work.tar.gz
caam export --all claude --output ./claude-profiles.tar.gz
caam import ./claude-work.tar.gz --as claude/server-work
caam import ./claude-profiles.tar.gz --force
```

`--as` requires a single-profile archive and changes its name within the same
provider. Existing destinations require `--force`, which retains each complete
previous profile in a private recovery directory and reports its path. System
profiles, private recovery directories, and ordinary hidden profiles are
excluded from bulk exports and automatic sync. An ordinary hidden profile can
be transferred by its exact name; broad bundle filters do not include it.

Import validates the entire archive, including paths, file sizes, checksums,
missing or duplicate payloads and gzip completion. It privately prepares every
incoming profile before publishing any of them, then checks all destination
conflicts after acquiring the vault lock. Claude proof checks remain offline:
an exact cached binding remains usable with expired tokens, a binding attached
to different credentials is rejected even with `--force`, and unverified account
labels are omitted while unrelated settings are preserved.

Export captures profiles under the managed vault lock and assembles a complete
archive privately before writing output. With `--output`, the parent directory
must already exist and the destination must be outside the vault. CAAM writes
a private sibling temporary file, syncs it and publishes it by rename, preserving
an existing output if preparation or writing fails. Tar archives are unencrypted
and contain credentials; keep them private.

Profile publication rechecks captured generations and retains recovery copies
when replacing an account. If a later filesystem operation fails, earlier
profiles may already have been imported; the command reports that count and any
retained recovery paths. This is per-profile recovery, without an archive-wide
transaction or a guarantee of recovery from a process crash or power loss.

### Portable Vault Bundles

Use a bundle to transfer or recover saved profiles together with CAAM's
configuration and metadata:

```bash
caam bundle export --encrypt
caam bundle import ~/backup.enc.zip --dry-run
caam bundle import ~/backup.enc.zip
```

Import verifies the archive's checksums and checks all selected source and
destination paths before restoring files. A malformed path, a symlink that
redirects a restore, a missing checksum, or a checksum mismatch stops the
import. These checks also apply to `--dry-run` and `--force`.

All profiles selected for restoration are privately prepared before any profile
is published or previewed as successful. A malformed `.claude.json` in a later
profile therefore stops the import before an earlier profile is installed.
Filesystem failures during publication still use per-profile recovery.

The default `smart` mode compares credential freshness. For Claude, automatic
replacement also requires verified matching account **and organization UUIDs**,
or the exact same access/refresh token pair. A shared email or profile name is
not proof of ownership. Conflicting or unverified ownership across different
token generations preserves the local profile and reports why it was skipped.
The selected `.credentials.json` controls freshness even if an older
`.claude.json` claims a later expiry; an unknown expiry does not authorize a
replacement. A selected legacy `auth.json` never falls back to secondary state.

`--mode merge` adds new profiles while preserving existing ones. `--mode replace`
intentionally replaces selected profiles and leaves other accounts in place.
Every replacement retains the complete previous profile in a private recovery
directory, whose path appears in text and `--json` results. These recovery
snapshots are excluded from account selection and later bundle exports.
Replacing `work` cannot overwrite a separate profile named `work.bak`.

Bundle identity checks stay offline. A valid binding travels with its token
pair, including expired credentials, and an accepted native cache is promoted
to canonical vault metadata on import. Matching canonical metadata takes
precedence over a redundant native cache; import and export omit the redundant
cache so later token rotations retain a single source of vault ownership.
A broken or token-mismatched canonical binding, or a stale native cache used as
the sole proof, stops import even with `--mode replace` or `--force`. Imported
account labels are corrected from verified ownership or omitted when unverified,
while unrelated settings remain intact. Export and
import participate in the vault mutation lock and recheck captured profile
generations while copying and publishing. A detected concurrent change returns
an error; an independently written login is preserved during recovery.
`--dry-run` performs the same ownership checks without creating a vault lock or
changing profiles. These guarantees describe `caam bundle` ZIP transfers.

Profile generation checks also pin the parent directories that identify the
vault. Replacing or redirecting a parent stops publication even when the
profile's contents are unchanged. Cleanup removes only a staging directory
still owned by that operation. Claude account files must use their canonical
filename casing, and credential, settings and proof limits are checked before
decoding the selected files. When settings select a helper, API key or environment
credential, an ignored legacy OAuth file cannot establish that login's ownership.

#### Back up and recover from the TUI

Press `E` to export the vault. After confirming the export, enter a passphrase
and repeat it to create an encrypted bundle. Input is masked, and spaces and
Unicode characters are preserved. Leaving the passphrase empty opens a separate
confirmation for an unencrypted ZIP; Cancel is selected by default.

Press `I` to import a bundle. Encrypted archives prompt for their passphrase
before showing the add/update/skip preview. Keep the `.enc.zip.meta` file beside
the `.enc.zip` archive: both are required for recovery. Confirmation restores
the private copy that was previewed, even if the original archive is replaced
while the dialog is open. Escape cancels the dialog and clears its session.

During export, preview preparation, or restoration, shutdown waits for the
operation to finish and clean up. A shutdown requested during preview does not
approve the import. Restoration uses the same smart-mode checks described above.

#### Scheduled vault backups

The daemon can create periodic recovery archives:

```bash
caam daemon auto-backup --enable --interval 24h --keep 5 --location ~/Backups/caam
caam daemon start
```

Use `caam daemon auto-backup` to inspect the schedule and latest result. Restart
an already running daemon after changing its backup configuration.

To encrypt scheduled archives, supply a nonempty passphrase through the daemon
process's environment, then save only that variable's name in the schedule:

```bash
# Set CAAM_BACKUP_PASSWORD in the environment of the daemon process first.
caam daemon auto-backup --enable --encrypt --password-env CAAM_BACKUP_PASSWORD
caam daemon start
```

The config stores `backup.encrypt` and `backup.password_env`; the passphrase
value is never written to the config or backup state. Each run reads the value
once. A missing or empty value stops creation and retention, with no plaintext
fallback. `caam daemon auto-backup --encrypt=false` explicitly disables
encryption and clears the configured variable name.

Each scheduled archive is assembled privately, checked through the bundle
importer's recovery validation, and published under a unique
name without replacing an existing file. Plaintext archives use
`caam_auto_backup_...zip`; encrypted archives use a private
`caam_auto_backup_.../` directory containing `caam_auto_backup_bundle.enc.zip`
and its required `.meta` sidecar. The pair is published together. Keep both
files when moving an encrypted backup and pass its original passphrase to
`caam bundle import` for recovery.

Encrypted archives use the bundle format's AES-256-GCM encryption and Argon2id
key derivation. Recovery verification authenticates and checks the complete
archive before publication and before it can justify removing an older copy.
Retention
applies only to completed automatic backups recorded in the daemon's backup
state whose archive and, when encrypted, sidecar still match their recorded
sizes, SHA-256 checksums, and captured file identities.
Manual exports, older unrecorded archives, altered files, and ambiguous entries
are preserved. Losing the ownership state leaves extra archives in place.

Changing the passphrase preserves older encrypted archives that the new value
cannot open. Disabling encryption also leaves those encrypted copies untouched.
Existing plaintext automatic backups remain readable and follow retention only
after a recoverable set has been verified. A changed retained copy stops pruning.
If the destination cannot publish the archive or encrypted pair exclusively,
the backup fails and keeps the older recovery copies. Encryption is opt-in;
the default plaintext archives contain credentials, so keep their directory private.

### Synchronizing Profiles over SSH

Configure a machine and select the profiles to synchronize:

```bash
caam sync add build-host dev@build.example.com --remote-path /srv/caam
caam sync --machine build-host --provider claude --profile work
caam sync --machine build-host --json
caam sync log --errors
```

`--remote-path` specifies the remote CAAM **data directory**. Both discovery and
transfer append `vault`, so `/srv/caam` selects `/srv/caam/vault`.

Credential transfers for Claude, Codex, Gemini, Cursor, Grok, and Antigravity
and all metadata-only transfers require **sync protocol 1 on both hosts**.
The remote SSH session needs a `caam` build that supports the selected provider.
An older or unavailable peer produces an update error; these transfers never
fall back to unguarded file copying.

Claude and Codex default to `host-local` policy. Metadata-only sync can create
a missing logical profile with its provider, profile name, description and tags.
It does not copy credentials, account UUIDs, organization UUIDs, cached identity
proof or other arbitrary metadata, and it never replaces an existing profile.
Each machine keeps its independently obtained login. See the [FAQ's sync policy
example](#faq) for explicit policy overrides.

After replication is explicitly enabled, a guarded transfer can populate the
logical profile created by an earlier host-local sync. CAAM recognizes only its
strict metadata-only seed layout and retains that seed as the predecessor.
Unknown metadata, extra artifacts, malformed files and partial credentials do
not qualify. A seed cannot overwrite a real login, and two seeds remain
credentialless until one machine obtains a login. Automatic sync rechecks this
transition when the policy changes.

With Claude credential replication explicitly enabled, replacing an existing
profile requires the exact access/refresh pair or matching verified account
**and organization UUIDs** before freshness is considered. Shared email addresses
and names cannot authorize replacement. Unknown ownership across different
grants, a conflicting organization or unavailable selected-token expiry preserves
existing profiles. These checks use captured files and cached proof offline;
they do not refresh tokens or establish that an expired token is still usable.

Explicit Codex replication uses the same guarded exchange. It captures the
selected `auth.json` and saved file-store policy without consulting either
machine's ambient login. Existing OAuth profiles must share the exact grant or
an unchanged refresh token in the same workspace, with no conflicting user
claims. Only a strictly later known selected access-token expiry can replace a
profile. A matching email or decoded JWT subject cannot authorize a different
refresh-token family. Unknown or equal expiry preserves both profiles. A saved
API key can seed a missing profile; a different key or authentication method is
a conflict. Keychain, automatic and ephemeral credential stores are refused.
This does not make sharing a rotating refresh-token family safe: Codex remains
host-local by default, and independently rotated grants require separate
profiles or a new native login.

Gemini defaults to replication through the same guarded exchange. It reads the
selected saved authentication method and OAuth cache, including native
`oauth_creds.json`; an unused cache cannot supply identity or freshness for a
selected API key. Existing OAuth profiles must share the same grant or stable
refresh token and OAuth client credentials, with no conflicting account subject.
Only a strictly later known credential expiry determines the transfer direction.
File modification times, account labels and unrelated settings cannot make an
older grant win. Equal or unknown expiry preserves existing profiles. A valid
saved API key can seed a missing destination, but a different existing key
is a conflict. Vertex ADC outside the saved profile is not transferred.

Cursor also uses the guarded exchange for explicit and automatic replication.
The selected `apiKey`, or the exact session `accessToken` and `refreshToken`
pair, determines which credential is being copied. A saved API key takes
precedence over cached session fields. Replication can populate a missing
profile or an earlier host-local metadata seed. When both profiles already
contain the same selected credential, synchronization leaves them unchanged;
machine settings and cached-token changes do not force a replacement. A
different key or session is a conflict, including when `--force` is requested.
Modification times, account labels and later JWT expiry cannot prove continuity
between different Cursor logins. This does not renew browser sessions or copy
native keychains.

Grok and Antigravity default to guarded replication. CAAM sends only the
selected credential file and `meta.json` when present. Grok requires one
native OAuth grant in `auth.json`. Antigravity uses `antigravity-oauth-token`.
Machine settings and the shared Gemini cache stay on the source host.
Replication can populate a missing profile or a host-local metadata seed.
An identical credential file leaves both profiles intact. Any byte difference
in the credential file, even after a native renewal, is a conflict. Use a
separate name for an independent login or choose `host-local` to keep
credentials on their original machines.

The guarded exchange holds the managed vault locks while checking complete
source and destination generations through publication.
Replacements retain the complete previous profile in a private recovery directory;
recovery avoids overwriting an independently changed login. Results identify the
recovery path and its location: **remote** for a push, **local** for a pull.
JSON output includes `recovery_path` and `recovery_location` when a retained
recovery is reported. Profile and machine errors appear in the results and cause
a failing exit status. Recovery handles returned errors per profile; it does not
provide a transaction across machines or a crash-recovery guarantee.

Sync settings, pending retries and history are saved under a cross-process lock.
A long-running sync command preserves newer machine edits, disabled sync,
acknowledged retries and independently appended history when it exits.
Conflicting configuration edits require a reload and retry. Queue capacity
errors preserve existing pending work, and malformed state is reported instead
of being replaced with empty defaults. Each state file is published atomically;
the files do not form a single crash-atomic transaction.

#### Automatic synchronization

Configure your peers, then enable automatic sync and keep the daemon running:

```bash
caam sync enable
caam daemon start
caam sync queue
caam sync log --errors
```

Accepted native and isolated backups, token renewals and discovered logins create
durable jobs for their actual vault profiles. Publication does not wait for SSH.
The daemon reconciles saved profiles at startup and periodically, drains pending
jobs, and retries unavailable peers with backoff. Jobs survive daemon restarts.
A full or damaged queue produces a warning while preserving the accepted backup
or renewal; existing pending jobs are never evicted to make room.

Automatic transfers retain the provider policies above. Claude and Codex default
to host-local metadata. Credential replication uses the guarded exchange for
Claude, Codex, Gemini, Cursor, Grok, and Antigravity. OpenCode requires explicit host-local policy
for automatic sync; its existing credential transfers remain available through
explicit `caam sync`. Both hosts need the corresponding guarded peer support.

`caam sync disable` pauses automatic dispatch while preserving pending jobs.
Run `caam sync queue --process` for an explicit drain, including when automatic
sync is disabled. New jobs retain their vault path; older retries without a
vault path require this command and use the current configured vault. Removing
a machine cancels its pending jobs and records the cancellation in history.

### Uninstall Notes

`caam uninstall` restores auth from any available `_original` backups first, then removes caam’s data/config. Useful flags:

- `--dry-run` shows what would be restored/removed
- `--keep-backups` keeps the vault after restoring originals
- `--force` skips the confirmation prompt

### OpenCode V2 accounts

Use `caam opencode` with an installed OpenCode CLI that supports standalone
`auth list --format json`, `auth export`, `auth import`, and `auth switch`.
The account commands use the native database by default. Isolated profiles
get private data, configuration, cache and service state directories.

```bash
caam opencode list --json
caam opencode switch openai <credential-id>
caam opencode capture openai work --create
caam opencode list --profile work
caam opencode switch openai <credential-id> --profile work
caam opencode activate openai work
```

Rotate one integration to its next usable stored account:

```bash
caam next opencode --integration openai
caam next opencode --integration openai --profile work --dry-run --json
```

V2 rotation uses native account order and the same database-specific cooldowns
as managed retries. The integration ID is required; `--profile` selects a stopped
isolated profile. The outgoing account may need login, so this also provides a
manual recovery path. Backups must be usable local key or OAuth accounts; shared,
external and login-required identities remain excluded. `--dry-run` reports the
choice without switching, `--force` bypasses only cooldowns, and `--quiet` prints
the selected credential ID. Explicit vault algorithm, policy, usage-aware and
daemon-reload flags are rejected. CAAM rechecks the current selection and backup
before switching, and verifies that other integrations retained their accounts.

To sign in to a new isolated profile from scratch, run
`caam add opencode work --integration openai --no-activate`. This leaves
the host database unopened. Omit `--no-activate` to also select the login
on the host. CAAM saves the isolated profile first, so you can still use it
if the host account changes during login and activation stops.

You can also sign in directly inside an existing isolated profile. Use
`caam login opencode work --integration openai` or omit `--integration` to
use the native picker. CAAM checks for a new or reconnected stored account
and reports when the previous selection remains active. If the public
account list is unchanged, CAAM cannot confirm a fresh login. Use
`caam profile status opencode work` to inspect each integration in a stopped
profile. This explicit check starts OpenCode in standalone mode.

Run the native database or a named isolated profile in the current project:

```bash
caam run opencode
caam run opencode --profile work -- run "Explain this repository"
caam run opencode --profile work --integration openai -- \
  run --model openai/gpt-5 "Write tests for the parser"
```

Managed V2 runs start a private server with the chosen database and keep an
isolated profile locked until the native child exits. They do not activate a
legacy vault snapshot or migrate unrelated CAAM accounts at startup. Server
attachment and persistent-service commands belong in the native OpenCode CLI.

`caam exec opencode work -- run "Explain this repository"` and generated
profile-bound shell wrappers use the same private-server session policy.
Cancellation lets the native client join its server before CAAM releases the
profile lock. An explicit `CAAM_OPENCODE_LEGACY=1` retains legacy client behavior.
Profile shells and environment exports retain their existing environment-only
contract.

Without `--integration`, the command runs once and preserves all native account
selections. To enable bounded headless retries, pass the exact integration ID
and a matching explicit native `--model integration/model`. CAAM considers only
that integration's existing local key or OAuth accounts, in native inventory
order. Accounts needing login, shared identities, external credentials, accounts
already tried, and accounts in cooldown are excluded. It rechecks selection and
eligibility after backoff, preserves other integrations, and stops if another
login becomes active. These retries never export or import credentials.

The usual wrap retry settings and `--max-retries`, `--cooldown`, and `--quiet`
apply. Cooldowns persist separately for each database and integration, and an
observed `Retry-After` can extend both cooldown and backoff. Finite redirected
stdin is replayed exactly (up to 16 MiB); consumed streaming input cannot be
retried. Successful commands and unrelated failures are not replayed, and
interactive sessions never replay automatically. OpenCode V2 does not have a
quota precheck or the vault's smart/drain rotation policies. Use an isolated
profile for independent concurrent work.

On the dashboard, open **Profiles → OpenCode V2 accounts** to compare
native and isolated selections. Load the accounts again after each change.

In the terminal UI, press **O** (capital O) or choose **OpenCode Accounts**
from the command palette. **Tab** cycles through isolated profiles; the native
accounts remain visible alongside the chosen profile. Use the arrow keys to
choose an account, then **Enter** to switch its integration, **c** to capture an
active native login into the chosen profile, or **a** to activate an isolated
login on the host. Each change requires confirmation and checks that the
displayed accounts and profile registration are still current. The list reloads
after a verified change; **r** reloads it after an external change or failure.
Use `caam opencode capture <integration> <name> --create` to enroll a profile
before choosing it in the terminal UI.

Use the exact integration and credential IDs from the list. Stop the sessions
before transferring a login. Capture with `--create` verifies a new private
database before publishing the profile and refuses to overwrite a name.
Omit `--create` to copy the selected key or OAuth account into an existing
isolated profile. Activate copies its selection back to the
native database. Both verify the effective account and leave other integrations
alone. Shared identities, environment-only logins and external credentials
cannot be transferred independently.

Both copies share one grant. Renewal on one side can invalidate the other.
If the same ID already has different credentials, CAAM stops. A failed
switch after import can leave the new account stored but inactive. Inspect
both lists before retrying. CAAM never attempts logout to undo an import.

Back up a stopped isolated V2 profile or restore it on another machine with:

```bash
caam opencode export work --output work-opencode.json
caam opencode import work-opencode.json restored
caam opencode list --profile restored

# Encrypt all accounts and their labels; enter the passphrase at the terminal.
caam opencode export work --output work-opencode.enc.json --encrypt
caam opencode import work-opencode.enc.json restored-encrypted

# For automation, provide a passphrase through an explicitly named variable.
caam opencode export work --output scheduled-opencode.enc.json --encrypt --password-env CAAM_BACKUP_PASSWORD
caam opencode import scheduled-opencode.enc.json restored --password-env CAAM_BACKUP_PASSWORD
```

The private backup contains every stored API-key and OAuth account, including
inactive accounts, the selected ID for each integration, description and tags.
Plaintext exports contain reusable credentials. `--encrypt` protects the entire
backup with AES-256-GCM and Argon2id in one file, including its metadata; no
sidecar is needed. Import detects encryption from the contents and rejects
wrong passphrases, tampering and unsupported encryption parameters before
starting OpenCode. Passphrases are never printed or included in child command
arguments, and a named passphrase environment variable is removed from the
native child's inherited environment. Export refuses an existing output file. Import
creates a fresh native database and verifies its complete account inventory
before publishing the profile. `--force` retains the complete previous profile
and prints its recovery path; a running profile cannot be replaced. Service
registrations, SQLite files, native configuration, caches and sessions do not
travel with the backup. The host database is not activated, and the restored
OAuth credentials still share the original grant.

File-backed OpenCode vault commands apply only to legacy `auth.json`.
When a database is present or `OPENCODE_DB` is set, CAAM refuses to treat
that file as the live selection. For a verified legacy client that still
uses the file alongside a session database, set `CAAM_OPENCODE_LEGACY=1`
for that command only.

### Profile Isolation (Advanced)

To start with a login already on this machine, run `caam init`. Use
`--provider` to select which native logins the wizard checks. For an
unattended import of just Codex and Gemini, run the following command.

```bash
caam init --quick --provider codex --provider gemini
```

Each imported login becomes an isolated profile named `default`.
Repeated quick imports preserve an existing profile of that name.
`caam setup` also opens the wizard. To keep another account after signing
in with its native CLI, run `caam setup --yes --provider codex --name work`.
The name applies to each selected provider. Use the same provider and name
with `--dry-run --json` to preview the destinations.
`--quick` skips browser and shell setup. Add `--install-shell` to
write the selected isolated accounts to the detected shell's startup file.
For example, `caam setup --quick --provider codex --name work --install-shell`
installs a `codex` wrapper that runs the imported `codex/work` account through
`caam exec`. It leaves other providers' commands alone. Repeated setup keeps
valid existing profiles, and preserves an older or customized shell integration
while showing the exact replacement command to use.

You can also select isolated accounts explicitly:

```bash
eval "$(caam shell init --profile codex/work --profile gemini/personal)"
# Fish:
caam shell init --fish --profile codex/work --profile gemini/personal | source
```

Each `--profile provider/name` wraps that provider's native CLI with the named
isolated account, preserving its environment and session lock. These mappings
keep the selected account and do not rotate vault accounts. Ordinary
`caam shell init` retains automatic vault selection through `caam run`.
Use `caam profile ls` to list the isolated accounts. Include `--install-shell`
with `--dry-run --json` to inspect the exact proposed `shell_init` command.

To capture future native logins as well, use
`caam init --quick --provider codex --provider gemini --auto-discover`.
After setup succeeds, run `caam daemon start`, or restart an existing daemon.
The daemon saves subsequent account changes in the vault. An explicit
`--provider` selection sets the capture scope. Omitting it preserves any
previously configured scope, with all supported providers as the initial default.
Include `--auto-discover` in a dry run to preview the config path and scope.

`caam init --dry-run --provider codex --json` previews this unattended
import without creating the data directory, migrating legacy data, or
writing a profile. Each row shows the destination and whether setup would
attempt an import, keep an existing profile, or skip a provider with no
usable login. Import attempts still validate the native credentials when
applied. A provider detection error appears in its row and makes the command
exit unsuccessfully; independent providers still appear in the plan.

| Command | Description |
|---------|-------------|
| `caam profile add <tool> <email>` | Create isolated profile directory |
| `caam profile ls [tool]` | List isolated profiles |
| `caam profile delete <tool> <email>` | Delete isolated profile |
| `caam profile status <tool> <email>` | Show isolated profile status |
| `caam login <tool> <email>` | Run login flow for isolated profile |
| `caam exec <tool> <email> [-- args]` | Run CLI with isolated profile |
| `caam profile shell <tool> <profile> [-- shell-args...]` | Open a shell using an isolated profile |

#### Open a profile shell

Use an existing isolated profile for a whole shell session:

```bash
caam profile shell claude work --shell bash --no-rc
caam profile shell codex work --shell bash --no-rc -- -c 'codex exec "$1"' caam 'fix the tests'
caam profile shell gemini personal --json
caam profile shell codex work --shell bash --no-rc --print
```

The shell receives the same profile directories and credential filtering as
`caam env`. Its working directory and terminal are preserved; exiting returns
to the caller's unchanged environment and propagates the shell's exit status.
CAAM does not prepare, refresh, lock, migrate, or rewrite a profile when opening
the shell. Commands run inside it can write their normal state.

`--shell` selects one executable; arguments after `--` are passed literally.
The default is `$SHELL`, falling back to `/bin/sh` on Unix or `%COMSPEC%` on
Windows. Normal startup files can change the selected credentials or install
wrappers. `--no-rc` suppresses user startup files for Bash, Zsh, and Fish and
clears `BASH_ENV`, `ENV`, and `ZDOTDIR`; Zsh still reads its system `zshenv`.
Other shells are refused with `--no-rc`.

`--json` reports the executable, argument array, and explicit environment
changes without launching. `--print` emits a quoted POSIX subshell command
that can be inspected or evaluated without changing the caller's environment.
Previews omit the inherited environment, but provider changes can include a
saved API key, as with `caam env`. Treat those exports as credentials.
Use `--json` from native Windows shells.

---

## Smart Profile Management

When you have multiple accounts across multiple providers, manually tracking which account has headroom, which one just hit a limit, and which one you used recently becomes tedious. Smart Profile Management automates this decision-making so you can focus on coding instead of account juggling.

### Automatically save native logins

The background daemon can capture accounts as you log into the native coding
CLIs. Enable discovery once, then use Claude, Codex, Gemini, and the other
supported CLIs normally; the daemon saves detected credentials into the vault
without a separate `caam backup` command after each login.

```bash
# Opt in for selected providers, then start the daemon.
caam daemon auto-discover --enable --provider claude,codex,gemini
caam daemon start

# Inspect saved settings; this does not start discovery or read credentials.
caam daemon auto-discover --json

# Adjust checks, or restore the default selection of all supported providers.
caam daemon auto-discover --poll-interval 5s --debounce 750ms
caam daemon auto-discover --provider all

# Disable capture for the next daemon start.
caam daemon auto-discover --disable
```

Discovery is **off by default**. Its default credential check interval is two
seconds, with a 500 ms delay for writes to settle. Filesystem notifications
provide prompt capture; periodic reconciliation also handles missed events,
replaced credential directories, and logins that already exist when the daemon
starts. Capture uses the same account ownership and validation rules as
`caam watch`, so incomplete or conflicting credentials are reported instead of
replacing a saved account. It saves credentials; it does not log into a provider,
switch a running coding session, or replace `caam keepalive`.

Settings live under `daemon.discovery` in the SPM configuration. A named
provider selection replaces the previous selection; aliases are normalized and
duplicates removed. `--provider all` restores all supported providers. Positive
poll and debounce intervals are required when setting them through this command.
Malformed existing configuration is reported without being replaced.

Changes take effect on the **next daemon start**. Restart a running daemon with
`caam daemon stop && caam daemon start`; SIGHUP does not reconfigure discovery.
Both `auto-discover --json` and `daemon status --json` label these values as
saved configuration, rather than evidence of what an existing process loaded.
Use `caam daemon logs` for discovery results and failures, or `caam watch` for
foreground discovery without running the background daemon.

### Refresh copied Codex and Gemini credentials

`caam refresh` and the background refresh pool coordinate copies of the same
Codex or Gemini renewal grant. Different profile names share one cross-process
renewal lock within the vault, so two workers cannot independently exchange
the same captured refresh token. A caller whose source changed while it waited
skips that request instead of immediately refreshing the successor again.

Successful refreshes update unchanged vault aliases and matching stopped
isolated OAuth profiles with the complete returned token generation. Profile
names, descriptions, settings, and other destination-local data remain intact.
Matching managed isolated profiles are reserved until exchange and publication
finish; an existing session lock blocks the operation, and another managed
launch or login cannot start during it. Existing or replaced locks are preserved.

When a validated response rotates the refresh token, CAAM records a nonsecret
consumed-token receipt. A later CAAM refresh refuses that predecessor even if
an independently edited or unwritable copy missed delivery. Recover that copy
from the renewed saved login or sign in independently. A stable Gemini refresh
token remains reusable. Published aliases receive accepted health evidence and
automatic-sync queue entries; a response accepted by the provider but not saved
locally is reported separately and does not mark the current login refreshed.

Consumed-token receipts also exclude the affected grant from automatic account
selection, activation, restore, and managed launch. CAAM checks the credential
it will actually install or execute, including a final check before native
startup or Gemini's in-session account handoff. A demonstrably newer,
unconsumed native login can still be kept when its saved copy is stale. Stopped
isolated profiles check their selected OAuth files when launched with `caam exec`
or `caam resume`, including adopted profile homes. Environment overrides that
select other credential paths are outside this managed-profile check.

These checks are read-only. They do not mark an account rejected by its provider,
create a failure cooldown, or prevent preserving outgoing credentials for
inspection. Selected API keys and external authentication modes do not inherit
receipts from unused OAuth caches. Gemini caches without a captured OAuth
client ID cannot be matched to an ADC renewal receipt by account hints alone.

This coordinates CAAM renewals sharing the same vault and the managed isolated
profiles it reserves. Unmanaged native clients and other machines do not share
those locks. It cannot resolve an uncertain token-endpoint request or a crash
before CAAM records the successful response.

### Keep idle native logins alive

Claude and Grok renew their OAuth grants through their own CLIs. An idle
account can otherwise lose its access token, fail a quota query, and stop
receiving work from a usage-aware router. `caam keepalive` runs a minimal
native operation in each account's live home and verifies the credential
afterward.

```bash
# Inspect eligible homes without running CLIs, creating state, or copying files.
caam keepalive --dry-run --json

# Renew all discovered Claude and Grok live owners, or select one provider.
caam keepalive
caam keepalive grok

# Select an exact live home; unambiguous live profile names also work.
caam keepalive shallow:claude/alice
caam keepalive isolated:grok/work
caam keepalive host:grok --ttl 1h --min-gap 25m --timeout 2m
```

Discovery includes Claude host, shallow, and isolated homes, plus Grok host
and isolated homes. It respects `CLAUDE_CONFIG_DIR`, `GROK_HOME`, and the
same `--base` setting as shallow-profile commands. A known matching Claude
shallow home owns its account in preference to the host copy. Conflicting
live owners, unknown identities, malformed credentials, and unknown expiry
are reported without running the CLI.

Claude's default macOS host login can also renew directly from its login
keychain, including when no `.credentials.json` mirror exists. Discovery and
dry runs read the selected authority without creating a mirror. The keychain
selection stays bound through the native run and snapshot synchronization;
an unavailable, denied, or changed keychain never falls back to stale file
credentials. JSON results identify `credential_source` as `file` or `keychain`.
Keychain renewal in configured, shallow, or isolated Claude homes remains
blocked because those native keychain namespaces are not qualified.

A keychain grant needs verified account and organization ownership before
renewal: an exact credential-bound identity cache can provide it, or CAAM can
verify a still-valid grant with the provider. An expired keychain grant without
that proof requires native sign-in. A changed grant after renewal must also
have verified ownership before it is accepted or copied to saved accounts.

Keepalive renews **one live home per account**. Apart from the
shallow-over-host case above, when two homes hold the same account (for
example the host home and an isolated profile), both are blocked, even if
each was signed in separately: different token values cannot show whether a
credential came from its own sign-in or is a copy that rotated later, and
renewing a stale copy could replay a spent refresh token. Sign out of all
but one of those homes. Homes for other accounts can still be selected by
reference while the conflict remains.

The default threshold is **2 hours** until expiry. While the access token
remains valid, attempts are at least **25 minutes** apart; expired tokens
bypass this interval. `--min-gap 0` disables the interval. Each native call
has a **2-minute** timeout, and an exclusive lock prevents overlapping
manual and scheduled renewals of the same grant. The minimum gap belongs
to the account, so switching accounts in the same home does not inherit the
previous login's throttle. Native child processes are stopped before the
grant lock is released, and vault synchronization also has a bounded wait.
The native command timeout does not include keychain reads; the keychain
bridge bounds each `security` invocation separately at 60 seconds.

Claude receives a one-word Haiku prompt in safe mode, with low effort, a
one-turn limit, no tools, disabled user hooks and connectors, no MCP servers,
and no session persistence in an empty working directory. This consumes a
small amount of Claude usage; deployment-managed policies still apply. Grok runs
`grok models`, which does not request a model turn. Authentication overrides
are scrubbed so each CLI uses the selected live credential.

| Result | Meaning |
|--------|---------|
| `rotated` | The CLI left a renewable, unexpired credential for the same account with a strictly later expiry. |
| `still_valid` | The credential remains usable; the native CLI may defer rotation until closer to expiry. |
| `rate_limited` | Claude's request was refused with HTTP 429, so the login was accepted, and the credential passed every check. Counts as success. |
| `skipped` | The token is outside the threshold, was attempted recently, or another reference owns the same grant. |
| `dry_run` | This live grant would be attempted. |
| `blocked` / `failed` | Ownership or credential checks failed, the CLI could not renew, or the resulting credential is expired, missing, or invalid. |

The command returns nonzero if any selected grant cannot be renewed.
`--json` includes an overall `success`, per-grant `success` and `attempted`,
before/after expiry, and reasons. Native output and credential secrets are
excluded. When the native CLI exits unsuccessfully, the result adds its
`native_exit_code` (absent if it was killed, for example by `--timeout`). For
Claude, which keepalive runs with `--output-format json`, it also adds
`native_api_error_status`, the HTTP status of a rejected API request (`401`
means the login was refused; `429` means the request was rate limited), and
`native_terminal_reason`, Claude's own short reason such as `api_error`.
Claude's message text is never copied.

A zero exit from Grok alone is insufficient: keepalive detects
the case where Grok removes rejected credentials while exiting successfully.
It also rejects a backwards expiry or a missing refresh credential. Metadata
or formatting changes alone do not count as renewal.

After a successful native run, an existing user vault snapshot receives the
live credential only if its account matches and its saved expiry is
strictly older. Known account IDs take precedence; email is a fallback.
Unknown age, conflicting identity, concurrent changes, and system snapshots
such as `_original` or `_backup_*` prevent copying. Settings and metadata
remain with their existing snapshot. Copy failures appear in the JSON
`sync` results without misreporting a successfully renewed live grant.

Valid grants skipped by the TTL threshold or minimum gap can still repair
older matching vault snapshots, without another native request. A missed
snapshot update can therefore recover on the next scheduled check. Ownership
is checked again under the grant lock, so a second live home created after
initial discovery prevents a stale owner from running.

`caam keepalive vault:claude/alice` and names found only in the vault are
refused with a matching live-home hint when one can be verified. A vault
snapshot may hold a spent refresh token and must never be staged in a
temporary HOME for renewal.

#### Schedule a systemd user timer

```bash
caam keepalive --print-systemd
# Or obtain each unit as a JSON string:
caam keepalive --print-systemd --json
```

Save the printed service and timer sections as
`~/.config/systemd/user/caam-keepalive.service` and
`~/.config/systemd/user/caam-keepalive.timer`, then enable them:

```bash
systemctl --user daemon-reload
systemctl --user enable --now caam-keepalive.timer
systemctl --user list-timers caam-keepalive.timer
journalctl --user -u caam-keepalive.service
```

The timer uses `OnCalendar=*:0/30` and `Persistent=true`, so it has a calendar
schedule and catches up after the user manager was inactive. Generated
units preserve selected options, live-home locations, and `PATH`, while
excluding authentication secrets. Generate them from the normal host
environment where the native CLIs are installed. Printing units does not
install or start them; regenerate them if the executable or home locations
change.

### Profile Health Scoring

Each profile displays a health indicator showing its current state at a glance:

| Icon | Status | Meaning |
|------|--------|---------|
| 🟢 | Healthy | Token valid for >1 hour, no recent errors |
| 🟡 | Warning | Token expiring within 1 hour, or minor issues |
| 🔴 | Critical | Token expired, the provider rejected the credential, or repeated errors in the last hour |
| ⚪ | Unknown | No health data available yet |

Health scoring combines multiple factors:
- **Token expiry**: How long until the OAuth token expires
- **Error history**: Recent authentication or rate limit errors
- **Penalty score**: Accumulated issues with automatic decay over time
- **Plan type**: Enterprise/Pro plans get slight scoring boosts

The penalty system uses **exponential decay** (20% reduction every 5 minutes) so temporary issues don't permanently mark a profile as unhealthy. After about 30 minutes of no errors, a profile's penalty score returns to near zero.

#### Refreshable tokens are not expired accounts

A short-lived access token that can be renewed **without a human** is not an
unhealthy account, and caam does not report it as one. Renewal depends on the
provider's credential type: a supported refresh token, or a stored API key
that the provider's CLI uses to obtain new access tokens. Codex is the case that forced the
distinction: its access token routinely sits expired for days while the CLI
renews it from the refresh token on next use, and three live accounts were
reading `warning` in `caam ls` from an expiry months in the past.

Two questions used to share one flag, and they have different answers:

| Question | Consumer | Claude / Grok | Codex / Gemini (with a refresh token) |
|----------|----------|---------------|---------------------------------------|
| "Should **caam** refresh this soon?" | `warnings`, the refresh daemon | no — the native CLI renews; `caam keepalive` can invoke it in its live home | **yes** — caam has a refresher and runs off this signal |
| "Must a human log in again?" | `caam ls` status, rotation eligibility | no | **no** |

`caam ls --json`, `caam status --json`, `caam verify --json`, and robot
profile reports carry three additive signals alongside the composite `status`:

| Field | Meaning |
|-------|---------|
| `refresh_due` | caam should renew this credential soon. `false` for credentials the provider's CLI renews itself, and for non-renewable sessions that need a new login. |
| `launch_usable` | a new session can start on this account right now — this is what a rotation controller should route on, not warning severity |
| `login_required` | a human must re-authenticate: the credential has lapsed **and** carries nothing to renew itself with |

Each is `null` when caam has no evidence either way. Unknown stays unknown; it
is never promoted to healthy or to login-required. An active rate-limit
cooldown sets `launch_usable` to `false` on its own, since nothing can start
until the cap clears — but it is not a login problem, so `login_required` stays
`false`.

A lapsed-but-renewable credential shows as `Auto-refresh` rather than
`Expired`, and its recommendation is `caam refresh <provider> <profile>`, never
`caam login` (a login is disruptive and would fix nothing). Credentials that
the provider's CLI renews itself do not get a caam refresh recommendation.

#### Refresh preserves the credential that owns the request

Codex and Gemini refresh requests capture the selected credential before
contacting the provider. Concurrent CAAM refreshes of that source are
serialized, and a request whose source changed while waiting or during the
HTTP exchange is skipped. Its response cannot be merged into a replacement
login, and its rejection cannot mark that replacement login as rejected.

After successful renewal, CAAM also updates active and isolated credential
files that held the same access and renewal tokens when the request began.
Profile names alone do not establish a match. Destination-local settings are
retained, and a destination that changes during the request is preserved.
That outcome is reported as a delivery warning: the vault renewal remains
successful and the account stays eligible in the daemon and auth pool.
These checks coordinate CAAM refreshes and detect intervening native writes;
they do not lock arbitrary native CLI writers out of the filesystem.

Gemini renewal saves a returned refresh token or ID token together with the
new access token, while preserving optional tokens that Google omits or
returns as null. Existing token aliases stay synchronized, and all captured
matching copies receive the same expiry deadline. Malformed responses and
inconsistent account subjects leave the saved login unchanged. Complete
refresh-only ADC grants are supported, and rejection evidence follows the
flat refresh grant that was actually exchanged.

The default daemon also refreshes an already-expired access token when its
credential is renewable. Sessions requiring a new login and credentials
renewed by their own CLI remain outside CAAM's refresh path.

#### Proactive authentication pool

The pool reads current credentials from the selected vault when it starts and
before each refresh pass. It recognizes new profiles, removed profiles and
replaced credentials without relying on a previously saved pool state. Existing
cooldowns remain in effect while the inventory changes.

Claude ownership checks stay offline during reconciliation. A saved identity
proof that is malformed or no longer matches the access/refresh pair makes the
profile unavailable for selection, including after a pool restart. Inspect it
with `caam verify identity claude <profile>` before repair. A matching cached
proof still works after access-token expiry; unverified legacy profiles retain
their existing credential validation and native-renewal behavior.

```bash
caam pool status --json
caam pool refresh codex/work
caam pool refresh --all --timeout 30s
caam daemon start --pool
```

Manual refresh waits for completed results, with bounded concurrency and a
timeout for each exchange. A malformed, incomplete or provider-rejected
credential produces an error and a nonzero command exit. Native renewal,
session logins, API keys and profiles in cooldown are reported as skipped.
Codex and Gemini OAuth credentials use CAAM's renewal path, including complete
Gemini ADC grants that have no cached access token yet.

Stopping the pool cancels queued work and waits for active refreshes and batches
to finish. Restarting it cannot resume work from the stopped instance. If a
profile is deleted and recreated while an old refresh is finishing, that old
result cannot change the replacement profile's state.

#### Cursor session expiry

Cursor detection and execution use the agent CLI: `cursor-agent` when installed,
otherwise `agent`. The desktop editor's `cursor` command is not an agent
installation. `caam login cursor <profile>` starts that CLI's browser login
subcommand with the selected isolated environment. Inherited `CURSOR_AUTH_TOKEN`
is removed from Cursor launches so it cannot override the chosen account;
OAuth profiles also remove `CURSOR_API_KEY`. Explicit API-key profiles use their
saved key when present and retain the inherited enrollment key only while no
login has been saved. An explicitly configured wrapper binary remains honored.

Cursor browser/session logins have a fixed expiry in the `accessToken` JWT
inside `auth.json`. A `refreshToken` field alone does **not** make this login
renewable. caam starts warning **seven days before expiry** so there is time
to log in again with `cursor-agent login` and re-save a vault profile with
`caam backup cursor <profile>` (activate it first if needed). Isolated
profiles use `caam login cursor <profile>`. The session remains
`launch_usable: true` before its deadline, including during the warning
window; at expiry, `login_required` becomes `true` and `launch_usable` becomes
`false`. A rate-limit cooldown can independently prevent launching.

A non-empty `apiKey` stored in the same credential file means Cursor can
obtain new access tokens itself. An expired cached JWT, or the absence of a
cached JWT, does not trigger a login warning for that credential. Neither
Cursor credential type is refreshed by caam, so `refresh_due` is `false` and
`caam refresh cursor <profile> --force` explains why it skips the profile.

Expiry uses the same platform paths as Cursor backup and activation:

| Platform | File-backed credential location |
|----------|--------------------------------|
| Linux | `$XDG_CONFIG_HOME/cursor/auth.json`, defaulting to `~/.config/cursor/auth.json` |
| macOS | `~/.cursor/auth.json` |
| Windows | `%APPDATA%/Cursor/auth.json` |

`CURSOR_CONFIG_DIR` changes the CLI configuration location, not the credential
location. Isolated profiles resolve these paths under their own HOME. When
file-backed credentials are present, unrelated changes in `cli-config.json`
or `settings.json` no longer hide the matching active profile. A keychain-only
login or unreadable JWT still has unknown expiry; caam does not invent a
deadline. `ls`, `status`, `doctor`, `verify`, robot health, warnings, and the
daemon all use these session-versus-API-key rules.

The TUI, monitor, local API, and automatic selection also read the current
credential when reporting health. Saved expiry metadata alone cannot preserve
an old session deadline after a new login or make an API-key-backed account
look expired after restart. The reader uses the configured vault, so a
same-named profile in another vault cannot supply its credential state.

For isolated Cursor profiles, `caam profile status` and `caam doctor --validate`
apply the same expiry and credential checks. A present `auth.json` takes
precedence over metadata in `cli-config.json`: malformed JSON, empty
credentials, and a lone `refreshToken` do not count as a login. Metadata-only
native-keychain compatibility applies when the credential file is absent;
it supplies no expiry or proof that the provider still accepts the login.
Passive checks make no provider request.

To save a stopped isolated Cursor account for vault activation, use either form:

```bash
caam profile backup cursor work --as work-snapshot
caam backup cursor work-snapshot --from-profile work
```

The source must explicitly select `oauth` or `api-key` and contain file-backed
credentials. The snapshot preserves the selected `auth.json` exactly, including
an API key that takes precedence over a cached session. It excludes machine
settings and `cli-config.json`. The canonical platform path wins; the legacy
isolated `home/.cursor/auth.json` is used only when the canonical file is absent.
Neither ambient keys nor a native-keychain-only login can supply this snapshot.
The operation leaves both the isolated source and current native login unchanged
and requires a new vault name. It can preserve an expired session offline, but
does not renew it or establish that a native keychain selects the saved account.

#### Provider verification

The signals above come from the credential file: its expiry and whether a
refresh token sits beside it. A file cannot show that the provider has
**revoked** the credential. A revoked Codex refresh token is still present,
and the access token minted beside it can be days from expiry, so on disk it
looks the same as a working credential. Only the provider can tell them apart.

caam therefore records what the provider says whenever it contacts the
provider for a Codex profile: a caam refresh (`caam refresh`, the refresh
daemon, activation), the live token probe in `caam doctor` (a read of the
ChatGPT backend's usage endpoint, which accepts a ChatGPT login's access
token), and a live
`caam limits codex` read. A refusal (a refresh rejected as revoked, reused or
expired, or a 401 for an unexpired access token) marks that credential
`login_required: true` and `launch_usable: false`, and `caam ls` shows
🔴 `Login required` in place of the expiry. The rejection is tied to that
specific credential, so logging in again clears it, and so does a later
successful refresh. A successful `doctor` probe or `limits` read clears a 401
rejection, but not a refused refresh token: the access token keeps working
after a revocation until it expires. Rate limiting, 5xx answers, a bare 403 (which an
edge proxy can send) and network failures tell caam nothing about the
credential and are not recorded. Rotation scoring reads the stored record, so
after logging in again outside caam a profile can rank lower there until the
next provider check succeeds.

`ls --json` and `status --json` rows also carry:

| Field | Meaning |
|-------|---------|
| `verification` | `provider` when the provider has answered for the credential now on disk, `passive` when the verdict comes from the file alone |
| `last_verified_at` | when the provider last accepted this credential (RFC 3339), omitted if it never has |
| `provider_rejected_at`, `provider_rejection` | an outstanding rejection of this credential and its short reason code (for example `refresh_token_invalidated`) |

`expires_at` is unchanged. It reports when the access token expires and does
not claim that the account is live.

### Validate saved credentials

`caam validate` reads the same vault snapshots used by `backup`, `activate`,
and `ls`. Its default checks credential structure, known expiry, and saved
identity bindings without contacting the provider. Add `--active` to test the
selected saved credential with Claude, Codex, or Gemini:

```bash
caam validate claude work --active
caam validate codex work --active --timeout 10s --json
caam validate gemini --active --json
caam robot validate codex work --active --timeout 10s
```

For a login you run with `caam exec`, use `caam profile verify codex work --json`.
It checks the named isolated account and reports `source: "isolated"`, even
when a vault snapshot has the same name. Claude and Gemini also support this
command. A zero exit status means the provider accepted the credential.

Active validation never activates a profile, exchanges a refresh token,
executes an API-key helper, or changes credential and health files. It does not
borrow a live login, an ambient API key, or a same-named isolated profile. The
command initializes its stores without migrating legacy data or running token
warnings. Each profile has a bounded timeout (default `15s`); provider probes
may impose a shorter bound.

JSON results include `source: "vault"`, `method: "active"`, `outcome`, a safe
`code`, request `attempts`, and `http_status` when available. Outcomes have
separate meanings:

| Outcome | Meaning |
|---------|---------|
| `accepted` | The provider accepted the captured access token or API key. |
| `rejected` | The provider explicitly refused that credential. |
| `inconclusive` | Timeout, network failure, rate limiting, permission restrictions, or another response prevented a verdict. |
| `unsupported` | That provider or selected authentication method has no read-only verification path. |
| `changed` | The saved credential, selector, metadata, or directory changed during the check; the response does not validate the current snapshot. |
| `invalid` | The selected saved source could not be safely read or did not contain a supported credential. |

`valid` is true only for `accepted`. The command emits the complete report and
returns a failing exit status if any inspected profile was not accepted.
OAuth acceptance is marked `access_token_only: true`: it does not prove the
refresh grant works, and an expired access token does not itself prove the
refresh grant was revoked. Active results do not infer launch eligibility or
renewal capability from that response and do not clear saved health evidence.
Acceptance does not establish subscription entitlement or remaining quota;
use `caam limits` for quota.

`caam robot validate` uses the same saved-credential checks and provider probes,
wrapped in the standard robot JSON envelope. In active mode, `summary.valid`
counts accepted credentials, `summary.invalid` counts explicit rejections or
invalid saved sources, and `summary.unconfirmed` counts inconclusive,
unsupported, or changed sources. `summary.outcomes` preserves the individual
outcome counts. Unknown results are therefore distinguishable from rejected
credentials. If any selected profile is not accepted, the envelope returns
`success: false`, error code `VALIDATION_UNCONFIRMED`, and a failing exit status.
Passive failures use `VALIDATION_FAILED`. Cancellation stops further probes
and returns `REQUEST_CANCELED` with any completed diagnostic rows; a timeout
for one profile still allows the remaining profiles to be checked.

Gemini OAuth uses Google's read-only userinfo endpoint, and saved Gemini API
keys use `models.list`. These checks do not generate content. Vertex ADC and
executable credential helpers remain unsupported by this read-only path.

### Smart Rotation Algorithms

When you run `caam activate claude --auto`, the rotation system picks the best profile for you. Three algorithms are available:

**Smart (Default)**: Multi-factor scoring that considers:
- Cooldown state (profiles in cooldown are excluded)
- Health status (prefers healthy profiles)
- Recency (avoids profiles used in the last 30 minutes)
- Plan type (slight preference for higher-tier plans)
- Random jitter (breaks ties unpredictably)

**Round Robin**: Simple sequential rotation through profiles, skipping any in cooldown. Predictable and even distribution.

**Random**: Purely random selection among non-cooldown profiles. Least predictable but may cluster usage.

Configure the algorithm in `~/.caam/config.yaml`:

```yaml
stealth:
  rotation:
    enabled: true
    algorithm: smart  # smart | round_robin | random
```

### Cooldown Tracking

When an account hits a rate limit, you can mark it as "in cooldown" so rotation algorithms skip it:

```bash
# Mark current Claude profile as rate-limited (default: 60 min cooldown)
caam cooldown set claude

# Or specify a profile and duration
caam cooldown set claude/work@company.com --minutes 120

# View active cooldowns
caam cooldown list

# Clear a cooldown early
caam cooldown clear claude/work@company.com
```

When cooldown enforcement is enabled (`stealth.cooldown.enabled: true`), attempting to activate a profile in cooldown will warn you and prompt for confirmation. This prevents accidentally switching back to an account that just hit limits.

### Automatic Failover with `caam run`

`caam run` retries headless commands that fail with a detected rate limit. It
starts with the current native login, marks a rate-limited account as exhausted,
selects an eligible alternative, waits for the configured backoff, and launches
the same command again. Accounts exhausted during the run are not reused, even
when the cooldown database is unavailable.

Interactive `caam run` also uses the native account selected from the vault.
Its account name is independent of the isolated-profile registry: running it
does not create an isolated profile or lock or overwrite a same-named one.
Use `caam exec` for an isolated profile's environment and saved resume state.

Both interactive and headless runs check the actual live credential before
their first attempt. A healthy renewed login remains usable when its older
saved snapshot has expired or was rejected; a healthy backup cannot make an
expired or rejected live login eligible. Account cooldowns and requested quota
checks still apply. The first attempt preserves the captured native files and
checks them again immediately before starting the child. Later headless retries
activate the selected saved account normally.

Every managed headless launch checks the activated native credential, home and
credential-store selection again after command construction. If a native login
or configuration changes before startup, CAAM refuses the launch and preserves
that independent change. An account whose child never started is not charged a
cooldown or counted as a completed retry. This prestart check does not lock a
native client against later credential changes while it is running.

Native Gemini launches pin the selected OAuth login or saved API key and cloud
project context in the child environment, so a project `.env` cannot replace
them. Headless retries rebuild that environment for each selected account.
Project and system authentication policies are checked without changing them;
conflicting policies or a source that changes before launch stop execution.
Managed native execution requires Gemini's canonical `.gemini` home and native
OAuth cache, or a saved API key. External ADC, encrypted-only credentials and
legacy settings-only OAuth require their native setup instead.

A running Gemini process keeps its environment for its lifetime. Interactive
OAuth handoff therefore selects only saved accounts compatible with that
environment and rechecks the chosen credential through installation and native
login confirmation. Switching an API key or cloud project requires restarting
the process; incompatible accounts do not consume a handoff attempt.

```bash
# Native headless forms work from terminals and scripts
caam run claude -- -p "explain this code"
caam run codex -- exec "write tests"
caam run gemini -- -p "summarize this file"

# Each attempt receives the same complete redirected input
git diff | caam run claude -- -p "review this diff"

# Explicit flags override configured retry and cooldown values
caam run claude --max-retries 2 --cooldown 90m -- -p "explain this code"
caam run codex --max-retries 0 -- exec "run once"
```

The default is three retries after the initial launch, with a 30-second initial
delay, a five-minute maximum delay, a multiplier of two, and jitter. Configure
these in the `wrap` section of `~/.config/caam/config.json` (or
`$XDG_CONFIG_HOME/caam/config.json`):

```json
{
  "wrap": {
    "max_retries": 3,
    "initial_delay": "30s",
    "max_delay": "5m",
    "backoff_multiplier": 2,
    "jitter": true,
    "cooldown_duration": "60m",
    "providers": {
      "claude": { "max_retries": 5 },
      "codex": { "max_retries": 0 },
      "gemini": { "initial_delay": "60s", "jitter": false }
    }
  }
}
```

Provider settings inherit omitted values and honor explicit zero and false.
Explicit CLI flags take precedence. A zero cooldown disables the local cooldown.
A rate-limited child’s explicit provider deadline is still recorded when the
database is available, even with zero retries. Accounts remain excluded for
the rest of the run. Invalid effective retry settings fail before precheck or
activation.

When CLI output includes an explicit `Retry-After` header, CAAM waits at least
until that deadline, including when it exceeds `max_delay`. This can only honor
headers the CLI exposes; CAAM does not intercept its network traffic.

Successful commands are never retried. Ordinary failures retain their exit
status, and cancellation stops further launches. A retry reruns the command;
work completed by an earlier attempt remains. Child output stays on its original
stdout/stderr streams, so output from failed attempts remains visible too.

Redirected input is captured privately before execution and replayed on each
attempt, up to 16 MiB. Provide headless input through arguments, a pipe, or file
redirection; headless invocations from a terminal do not collect keystrokes.
Interactive sessions retain their terminal behavior and are never replayed as
commands. Supported Gemini interactive handoffs use the same retry budget and
backoff. Interactive Codex stops at manual recovery before changing credentials;
Claude's native interactive TUI continues to run directly.

Supported interactive handoffs join login diagnostics across terminal reads.
Explicit failures are recognized immediately; success is accepted only when
the diagnostic ends with a carriage return, newline, or final end of output.
This prevents a split success prefix from hiding a failure later in the same
line. A quiet stream does not finish a partial diagnostic: a provider that
leaves success text unterminated can reach the existing login timeout instead
of completing the handoff.

For the native headless options, see the
[Claude CLI documentation](https://code.claude.com/docs/en/headless),
[Codex non-interactive documentation](https://developers.openai.com/codex/noninteractive),
and [Gemini headless documentation](https://geminicli.com/docs/cli/headless/).

### Project-Profile Associations

Link specific profiles to project directories so you don't have to remember which account to use where:

```bash
# In your work project directory
cd ~/projects/work-app
caam project set claude work@company.com

# Now whenever you're in this directory (or subdirectories)
caam activate claude  # Automatically uses work@company.com

# The TUI also shows the project association
caam tui
# Status bar shows: Project: ~/projects/work-app → work@company.com
```

Associations cascade: if you set an association on `/home/user/projects`, it applies to all subdirectories unless a more specific association exists.

In the TUI, press `p` to set the current profile as the default for your current directory.

### Preview Rotation Selection

Before committing to a rotation selection, preview what the algorithm would pick:

```bash
$ caam next claude
Recommended: bob@gmail.com
  + Healthy token (expires in 4h 32m)
  + Not used recently (2h ago)

Alternatives:
  alice@gmail.com - Used recently (15m ago)

In cooldown:
  carol@gmail.com - In cooldown (45m remaining)
```

This is useful for understanding why rotation is making certain choices, or for scripting conditional logic around account selection.

---

## Workflow Examples

### Daily Workflow

```bash
# Morning: Check what's active
caam status
# claude: alice@gmail.com (active)
# codex:  work@company.com (active)
# gemini: personal@gmail.com (active)

# Afternoon: Hit Claude usage limit
caam activate claude bob@gmail.com
# Activated claude profile 'bob@gmail.com'

claude  # Continue working immediately with new account
```

### Initial Multi-Account Setup

```bash
# 1. Login to first account using normal flow
claude
# Inside Claude: /login → authenticate with alice@gmail.com

# 2. Backup the auth using the email as the profile name
caam backup claude alice@gmail.com

# 3. Clear and login to second account
caam clear claude
claude
# Inside Claude: /login → authenticate with bob@gmail.com

# 4. Backup that too
caam backup claude bob@gmail.com

# 5. Now you can switch instantly forever!
caam activate claude alice@gmail.com   # < 100ms
caam activate claude bob@gmail.com     # < 100ms
```

### Parallel Sessions Setup

```bash
# Create isolated profiles
caam profile add codex work@company.com
caam profile add codex personal@gmail.com

# Login to each (one-time, uses browser)
caam login codex work@company.com      # Opens browser for work account
caam login codex personal@gmail.com    # Opens browser for personal account

# Run simultaneously in different terminals
caam exec codex work@company.com -- "implement auth system"
caam exec codex personal@gmail.com -- "review PR #123"
```

### Smart Rotation Workflow

```bash
# Let rotation pick the best profile automatically
caam activate claude --auto
# Using rotation: claude/bob@gmail.com
# Recommended: bob@gmail.com
#   + Healthy token (expires in 4h 32m)
#   + Not used recently (2h ago)

# Hit a rate limit during your session? Mark it
caam cooldown set claude
# Recorded cooldown for claude/bob@gmail.com until 14:30 (58m remaining)

# Next activation automatically picks another profile
caam activate claude --auto
# Using rotation: claude/alice@gmail.com
# Recommended: alice@gmail.com
#   + Healthy status
# In cooldown:
#   bob@gmail.com - In cooldown (57m remaining)
```

### Zero-Friction Mode with `caam run`

```bash
# Add aliases to your .bashrc/.zshrc
alias claude='caam run claude --'
alias codex='caam run codex --'

# Now just use the tool normally
claude "explain this authentication flow"

# If you hit a rate limit mid-session, caam automatically:
# 1. Marks current profile as in cooldown
# 2. Selects next best profile via rotation
# 3. Re-runs your command with the new profile
# All transparent - you just see the output
```

---

## Vault Structure

```
~/.local/share/caam/
├── vault/                          # Saved auth profiles
│   ├── claude/
│   │   ├── alice@gmail.com/
│   │   │   ├── .claude.json        # Backed up auth
│   │   │   ├── auth.json           # From ~/.config/claude-code/
│   │   │   └── meta.json           # Timestamp, original paths
│   │   └── bob@gmail.com/
│   │       └── ...
│   ├── codex/
│   │   └── work@company.com/
│   │       └── auth.json
│   └── gemini/
│       └── personal@gmail.com/
│           └── settings.json
│
└── profiles/                       # Isolated profiles (advanced)
    └── codex/
        └── work@company.com/
            ├── profile.json        # Profile metadata
            ├── codex_home/         # Isolated CODEX_HOME
            │   └── auth.json
            └── home/               # Pseudo-HOME with symlinks
                ├── .ssh -> ~/.ssh
                └── .gitconfig -> ~/.gitconfig
```

---

## Web Dashboard

The local dashboard shows saved accounts, current logins, credential health,
recorded CAAM activity, and distributed coordinator status. It supports Claude,
Codex, Cursor, Gemini, Antigravity, Grok, and OpenCode profiles.

Start the API on the same machine as your browser:

```bash
caam serve
```

In another terminal, print the connection token with `caam serve --show-token`.
From a repository checkout, start the dashboard:

```bash
cd web/dashboard
pnpm install --frozen-lockfile
pnpm dev
```

Open `http://localhost:3000`, connect to `http://127.0.0.1:7892`, and paste the
token. You can also print a connection link:

```bash
caam serve --dashboard-url http://localhost:3000
```

Both services bind to loopback. The link carries the token in its URL fragment,
which the dashboard removes from the address bar. The dashboard keeps the token
in tab memory and clears it on disconnect or reload.

Search and filter accounts, inspect health and cooldowns, and confirm activation
of a named profile. Backup copies the current live login into a new saved
snapshot; replacing an existing snapshot requires a separate opt-in and a
confirmation naming that account. Failed or uncertain actions remain visible,
and successful actions refresh the displayed state.

The **Isolated profiles** section shows Claude, Codex, Gemini, Antigravity, Grok, and Cursor registrations
created by setup, `caam auth import`, or `caam profile add`. Choose a stopped
registration and a new vault name to save that account's login for later
activation. This action reads the selected isolated account and leaves the
current native login unchanged. Existing vault names cannot be overwritten.
Accounts with identical names in the two sections remain separate sources.
The snapshot shares its source credential; keep the isolated OAuth session
stopped while using the vault copy. Unsupported authentication modes are shown
with an explanation. Claude registrations support modern OAuth without legacy
account labels and unambiguous stored API keys. Listing registrations does not
verify their login health. Cursor registrations support explicit sessions and
saved API keys from their file-backed credential store.

Integrations can use `GET /api/v1/isolated-profiles` and
`POST /api/v1/actions/backup-isolated` with `source: "isolated"`, `tool`,
`source_profile`, and the new destination `profile`. A response can report
`published: true` with `success: false` when the complete snapshot was saved
but its durability could not be confirmed. Inspect the refreshed inventory
before retrying. Published snapshots are queued for enabled automatic sync when
the provider's transfer policy supports it. Antigravity, Grok, and Cursor
snapshots can queue guarded credential replication under the default
`replicate` policy. Peers preserve a different existing login as a conflict.

The **Usage → Subscription quota** panel measures Claude, Codex, Grok, Cursor,
and Antigravity quota from selected vault or isolated accounts. Choose a provider, credential
source, and account, then **Refresh quota**. **Saved vault snapshot** is the
default. **Current native login** supports one explicitly selected Claude,
Codex, or Antigravity account, including access renewed by its owning CLI since the snapshot
was saved. **Isolated account** reads the selected stopped registration directly,
including imported accounts with no vault snapshot. It has its own account list;
an identically named vault account or the host login cannot supply its quota.
Locked accounts are excluded from the all-accounts selection. The result labels
which credential source supplied the measurement.
The result includes the provider's general and model-specific windows, reset
times, and the lowest remaining percentage across the reported limits. Each
row shows when it was observed. Unsupported API-key or external-store logins,
unavailable providers, and incomplete measurements show unknown headroom.
Valid windows from an incomplete response remain visible without implying
that the account has usable capacity.

Claude measurements also show **Banked reset credits** when the provider reports
them: available counts by kind, expiry dates, current usability, and whether a
grant restores weekly capacity. An empty inventory and an ineligible account
have separate explanations; an unavailable inventory does not imply zero credits.
The API returns only display-safe `reset_credits` fields. Redemption handles
never reach the dashboard, and CAAM does not redeem resets or count them as
remaining quota. Changed or canceled measurements discard this inventory with
the rest of the result.

Current native reads must prove that the selected saved account owns the native
login. Claude uses verified account and organization evidence. Codex requires
the same selected workspace and either the original token pair or the same
renewal token. Antigravity requires the original token pair or unchanged renewal
token with consistent method, client, and account evidence. A rotated Codex or
Antigravity renewal token requires a fresh explicit backup. An
expired native token, a different or unproven login, a selected API key, an
external credential store, or a custom Codex backend produces no quota reading.

Isolated reads capture the registration, selected credential and authentication
policy together. A session lock, expired access, ambiguous credentials, selected
API key, or unsupported storage policy produces an explicit failure result.
The read creates no vault snapshot and never clears a lock or renews a token.
Changes to the registration, native selector, credential bytes
or session state invalidate the measurement before it is returned.

Quota requests are explicit and can be canceled. They use standard provider
endpoints or private native quota probes without switching accounts, renewing
tokens, writing credentials, or changing credential health. Observed saved,
native or isolated source changes cancel pending reads and invalidate displayed results;
live updates do not trigger provider probes. Changing the provider, account,
source, or connection also discards obsolete results.
Saved and isolated requests accept up to 32 accounts. All sources share a four-probe
concurrency limit across dashboard clients and a 15-second deadline for provider
work, identity checks, and queue waits.
Integrations can use `POST /api/v1/actions/quota` with

```json
{"source":"vault","credential_source":"saved","tool":"codex","profiles":["work"]}
{"source":"vault","credential_source":"live","tool":"codex","profiles":["work"]}
{"source":"isolated","credential_source":"isolated","tool":"codex","profiles":["work"]}
```

Each line is a separate request. Use `"tool":"agy"` with one profile to measure
a matching native Antigravity login. Omitting `credential_source` selects `saved`
for the vault namespace and `isolated` for the isolated namespace. Every response
includes both `source` and `credential_source`; incompatible combinations are
rejected. Isolated inventory and quota remain available when the vault inventory
is unavailable.

Grok requires its native CLI on the API host and one saved native OAuth grant
with more than 15 minutes of remaining validity. Ambiguous grant collections
and API or deployment keys cannot supply subscription quota. Antigravity requires
AGY 1.1.11 or newer on Linux or 1.5.22 or newer on macOS, and a usable selected
access token. Its live source must be file-backed; a keychain-owned mirror is
refused. Both native probes receive only
captured access credentials in a private home; renewal tokens and user settings
are excluded. Cursor uses its saved session directly against the standard
quota endpoint. A selected Cursor API key cannot borrow an ignored cached
session, and Keychain account labels cannot substitute for saved credentials.
Antigravity's Gemini and third-party model pools remain separate reported
windows, with conservative headroom across all measured pools.

Recorded activity reports logged activations, errors, and completed-session
duration for the last hour, day, week, or month. A session counts in full when
its completion is recorded. Provider quota and API-call totals are separate
from this local activity history. Unavailable history and stale data are marked
explicitly. Read-only sections refresh after live change notifications and on
demand. Periodic checks continue every 60–75 seconds while the stream is healthy,
and every 15 seconds while it reconnects. The header shows the live-update state.
The recent activity page also lists switches, logins, refreshes, errors, and
active cooldowns.

Integrations can subscribe to `GET /api/v1/events` with the same Bearer token.
The stream sends an initial `resync`, mutation notifications, and keep-alive
pings. A `resync` also follows queue overflow so a slow client can recover.
Treat all change events as notifications to refetch authoritative REST resources;
the payloads provide operation context, not replacement state. Events have no
replay cursor or snapshot-order guarantee, so clients should coalesce refreshes
or cancel stale requests. The dashboard shares one authenticated stream per tab,
coalesces notifications, rejects stale REST replies, and refetches current state
on reconnect. Rejected credentials clear the connection; reconnects never retry
mutations.

The API observes local changes to saved profiles, isolated registrations and
session locks, native credential files and Claude identity sidecars, health metadata, recorded activity, and the auth-agent
configuration. It coalesces filesystem notifications into `resync` events without
reading credentials into the stream or polling providers. Missing directories and
atomic replacements are tracked, and observation stops with the server. Native
keychains, elapsed-time changes, remote coordinator health, and filesystems without
notifications still require periodic refresh.

See [web/dashboard/README.md](web/dashboard/README.md) for production startup,
connection behavior, and validation commands.

---

## Distributed Auth Recovery

When Claude Code sessions run on remote machines (WezTerm SSH domains or tmux)
and hit their limit, caam can log them back in without you touching them: a
**coordinator** on each remote host watches the panes, sends `/login`, and
publishes the OAuth URL; the **auth agent** on your local machine completes
the login in its own Chrome profile and sends the code back over SSH; the
coordinator pastes it and resumes the session.

Organization-specific Claude recovery is refused when the browser agent has
only email-based account configuration. It cannot choose between Personal and
Team organizations sharing an email; use a verified vault profile as described
under [account and organization identity](#account-and-organization-identity).

The coordinator reports an account only when verified evidence belongs to the
grant held by that particular running pane. Current host credential files do
not prove this: another session can switch those files while the pane keeps its
older grant in memory. The built-in pane backends therefore leave account and
organization fields unknown. Integrations can provide a pane identity resolver
with the required process and grant provenance; its result is retained through
retries of the same rate-limit episode and reconsidered for the next episode.

```bash
# One time, on the machine with the browser:
caam setup distributed            # deploy coordinators to your WezTerm SSH domains
caam setup distributed --host ubuntu@build1 --host gpu   # or name hosts (tmux, ~/.ssh/config aliases)
caam auth-agent signin            # sign in to the Google accounts to rotate through
caam auth-agent accounts add a@gmail.com b@gmail.com     # and put them in the rotation
caam auth-agent service install   # run the agent at login (launchd / systemd --user)

# Day to day:
caam doctor                               # agent config, Chrome, sign-ins, accounts at their limit, service, every coordinator
caam robot status --include-coordinators  # coordinator health and panes (JSON)
caam auth-coordinator status              # one coordinator, run on its host
caam update --remotes                     # keep coordinators on this version
```

The coordinator API listens on loopback with a per-host token and is reached
only through the agent's SSH connection; codes are delivered until the
coordinator acknowledges them and are pasted exactly once. For manual control
of panes, see `caam wezterm recover` and `caam wezterm login-all`. Design,
configuration keys, API, and troubleshooting:
[docs/DISTRIBUTED_AUTH_RECOVERY.md](docs/DISTRIBUTED_AUTH_RECOVERY.md).

---

## Alerts

caam alerts you when `caam run` switches accounts after a rate limit, and when
the daemon cannot refresh a credential, a provider rejects a login (re-login
required), or a saved session without renewal credentials is about to expire.
The daemon also reports already-expired sessions and previously rejected
logins at startup, including in credential-pool mode. Claude, Codex, Gemini,
and Grok sessions use the configured refresh threshold for advance notice;
Cursor retains its seven-day warning. Native-renewable access tokens and API
keys do not produce expiry-based login warnings. Known provider rejections
remain actionable even when an opaque token has no readable expiry.

Repeats of the same daemon alert are suppressed for an hour. For the passive
Claude, Codex, Gemini, and Grok checks, replacing or recovering a login re-arms
its alerts, and a failed notification is retried on the next check. Channels
live in `~/.caam/config.yaml`:

```yaml
alerts:
  enabled: true            # master switch for desktop and webhook alerts
  notifications:
    terminal: true         # print alerts in the running command (caam run)
    desktop: true          # notify-send on Linux, Notification Center on macOS
    webhook: ""            # POST JSON here; includes "text"/"content" for Slack and Discord
```

```bash
caam config set alerts.notifications.webhook https://hooks.slack.com/services/...
caam notify test                    # send a test alert through each enabled channel
caam notify test --channel desktop  # test one channel
```

The daemon can also announce new caam releases (opt-in; it never installs
anything). Each release is announced once:

```bash
caam config set daemon.update_check.enabled true
caam config set daemon.update_check.interval 24h   # minimum 1h
caam config set daemon.update_check.channel stable # or beta
```

Then `caam update` updates this machine and `caam update --remotes` brings
distributed-recovery coordinators to the same version (see
[docs/DISTRIBUTED_AUTH_RECOVERY.md](docs/DISTRIBUTED_AUTH_RECOVERY.md)).

---

## TUI Configuration

Customize the TUI appearance and behavior through `~/.caam/config.yaml`:

```yaml
tui:
  theme: auto          # auto | dark | light
  high_contrast: false # Enable high-contrast colors for accessibility
  reduced_motion: false # Disable animated UI effects (spinners)
  toasts: true         # Show transient notification messages
  mouse: true          # Enable mouse support
  show_key_hints: true # Show keyboard shortcuts in status bar
  density: cozy        # cozy | compact
  no_tui: false        # Disable TUI, use CLI-only mode
```

### Environment Variable Overrides

Environment variables take precedence over config file settings:

| Variable | Values | Description |
|----------|--------|-------------|
| `CAAM_TUI_THEME` | `auto`, `dark`, `light` | Color scheme |
| `CAAM_TUI_CONTRAST` | `high`, `hc`, `1`, `true` | High contrast mode |
| `CAAM_TUI_REDUCED_MOTION` | `true`, `false` | Disable animations |
| `REDUCED_MOTION` | `1` | Standard accessibility env var |
| `CAAM_TUI_TOASTS` | `true`, `false` | Toast notifications |
| `CAAM_TUI_MOUSE` | `true`, `false` | Mouse support |
| `CAAM_TUI_KEY_HINTS` | `true`, `false` | Keyboard hints |
| `CAAM_TUI_DENSITY` | `cozy`, `compact` | UI spacing |
| `CAAM_NO_TUI` or `NO_TUI` | `true`, `1` | Disable TUI entirely |

### Managing TUI Config via CLI

```bash
# View all TUI settings
caam config tui

# View a specific setting
caam config tui theme
caam config tui density

# Change settings
caam config tui theme dark
caam config tui density compact
caam config tui high_contrast true
```

---

## FAQ

**Q: Does this work with API keys / pay-per-token plans?**

No. This tool is specifically designed for **fixed-cost subscription plans** like Claude Max ($200/month), GPT Pro ($200/month), and Gemini Ultra ($275/month). These plans authenticate via OAuth browser flows and store tokens locally. If you're using API keys with usage-based billing, you don't need account switching—you'd just use different API keys.

**Q: Is this against terms of service?**

No. You're using your own legitimately-purchased subscriptions. `caam` just manages local auth files—it doesn't share accounts, bypass rate limits, or modify API traffic. Each account still respects its individual usage limits.

**Q: What if the tool updates and changes auth file locations?**

Run `caam paths` to see current locations. If they change in a tool update, we'll update `caam`. File an issue if you notice a discrepancy.

**Q: Can I sync the vault across machines?**

With care — and `caam sync` is now provider-aware about what is safe to move. Claude and Codex subscription OAuth uses a **rotating refresh-token family**: every refresh consumes the current refresh token, and replaying a stale copy from another machine can trip the provider's reuse detection and revoke the whole family (this bricked a real account — see issue #19). So by default those providers are **host-local**: `caam sync` can seed a missing logical profile with its description and tags, without copying credentials or identity proof. Each machine keeps its own independent grant via `caam add`; existing profiles are preserved. Gemini defaults to guarded bidirectional replication with selected-grant ownership and expiry checks. Cursor also defaults to guarded replication, which seeds missing profiles and preserves different existing keys or sessions as conflicts. OpenCode retains its existing explicit `replicate` behavior. You can override per provider or per profile in `~/.config/caam/config.json`:

```json
{
  "sync_policy": {
    "providers": { "codex": "replicate" },
    "profiles":  { "claude/build-host": "replicate" }
  }
}
```

Forcing `replicate` for a rotating provider prints a loud warning whenever both machines already hold diverged copies, because converging them is exactly the revocation hazard. `caam sync status` shows the resolved policy per provider.

Claude, Codex, Gemini, Cursor, Grok, and Antigravity replication and metadata-only transfers require the guarded protocol on
both hosts. See [Synchronizing Profiles over SSH](#synchronizing-profiles-over-ssh)
for compatibility, account ownership checks and recovery reporting.

**Q: What's the difference between vault profiles and isolated profiles?**

- **Vault profiles** (`backup`/`activate`): Swap auth files in place. Simple, instant, one account active at a time per tool.
- **Isolated profiles** (`profile add`/`exec`): Full directory isolation with pseudo-HOME. Run multiple accounts simultaneously in parallel terminals.

**Q: Will this break my existing sessions?**

Switching profiles while a CLI is running may cause auth errors in the running session. Best practice: switch accounts before starting a new session, not during.

**Q: How do I know which account I'm currently using?**

Run `caam status`. It shows the active profile (email) for each tool based on content hash matching.

---

## Installation

### Recommended: Homebrew (macOS/Linux)

```bash
brew install dicklesworthstone/tap/caam
```

This method provides:
- Automatic updates via `brew upgrade`
- Dependency management
- Easy uninstall via `brew uninstall`

### Windows: Scoop

```powershell
scoop bucket add dicklesworthstone https://github.com/Dicklesworthstone/scoop-bucket
scoop install dicklesworthstone/caam
```

### Alternative: Direct Download

Releases ship as versioned archives (one `.tar.gz` per Unix platform, a `.zip` for
Windows) on the [releases page](https://github.com/Dicklesworthstone/coding_agent_account_manager/releases/latest).
Download the archive matching your platform, extract it, and put the `caam`
binary on your `PATH`:

| Platform | Asset |
|----------|-------|
| Linux x86_64 | `caam_<version>_linux_amd64.tar.gz` |
| Linux ARM64 | `caam_<version>_linux_arm64.tar.gz` |
| macOS Intel | `caam_<version>_darwin_amd64.tar.gz` |
| macOS ARM | `caam_<version>_darwin_arm64.tar.gz` |
| Windows x86_64 | `caam_<version>_windows_amd64.zip` |

For example, on Linux x86_64:

```bash
(
  set -euo pipefail
  ver=$(curl -fsSL https://api.github.com/repos/Dicklesworthstone/coding_agent_account_manager/releases/latest | grep -oP '"tag_name":\s*"v\K[^"]+')
  asset="caam_${ver}_linux_amd64.tar.gz"
  base="https://github.com/Dicklesworthstone/coding_agent_account_manager/releases/download/v${ver}"
  curl -fsSL -o "$asset" "$base/$asset"
  curl -fsSL -o SHA256SUMS "$base/SHA256SUMS"
  curl -fsSL -o SHA256SUMS.minisig "$base/SHA256SUMS.minisig"
  minisign -Vm SHA256SUMS -P RWTQGPeLsnm9G7VFdFWkkcRi3wJK/PqsYxWC+oLNN74W9IjBxRU1Xu70
  awk -v asset="$asset" '$2 == asset { print }' SHA256SUMS | sha256sum -c -
  tar -xzf "$asset"
  sudo install caam /usr/local/bin/
)
```

If you don't want to pick an asset by hand, the install script above downloads,
verifies, and installs the right archive for your platform automatically.

### Verify Release Artifacts

Each release ships a `SHA256SUMS` file signed with
[minisign](https://jedisct1.github.io/minisign/) (releases v0.1.18 and later).
The signing key is held by the maintainer:

```
untrusted comment: caam release signing key (minisign key 1BBD79B28BF718D0)
RWTQGPeLsnm9G7VFdFWkkcRi3wJK/PqsYxWC+oLNN74W9IjBxRU1Xu70
```

To verify a release by hand, download `SHA256SUMS`, `SHA256SUMS.minisig`, and
your platform archive from the release page, then:

```bash
# 1. Verify the signature on the checksums file
minisign -Vm SHA256SUMS -P RWTQGPeLsnm9G7VFdFWkkcRi3wJK/PqsYxWC+oLNN74W9IjBxRU1Xu70

# 2. Verify the archive against the signed checksums
sha256sum -c SHA256SUMS --ignore-missing
# macOS fallback:
# shasum -a 256 -c SHA256SUMS --ignore-missing
```

The same public key is embedded in the `caam` binary itself, so `caam update`
performs this verification in pure Go — fail-closed, with no external tools
required for releases v0.1.18 and later. The shell installer uses an existing
`minisign` command when available. On Linux x86-64 and ARM64, if it is missing,
the installer downloads a temporary copy of upstream Minisign 0.12. It checks
the archive against a SHA-256 pinned in `install.sh` **before extracting or
executing it**, then uses that verifier with CAAM's public key above. No sudo,
package-manager changes, or permanent Minisign installation are needed.

This acquisition path works on **Ubuntu 22.04**, which has no `minisign` apt
package, and on minimal newer Ubuntu and Debian installations. If you prefer
a system package, Ubuntu 24.04+ provides `minisign` in `universe` and Debian
12+ provides it through `sudo apt install minisign`. On macOS, install it with
`brew install minisign` before running the installer. See the
[Ubuntu package](https://packages.ubuntu.com/noble/minisign) and
[Debian package](https://packages.debian.org/bookworm/minisign) details.

The bootstrap archive is
[`minisign-0.12-linux.tar.gz`](https://github.com/jedisct1/minisign/releases/tag/0.12),
with SHA-256:

```text
9a599b48ba6eb7b1e80f12f36b94ceca7c00b7a5173c95c3efc88d9822957e73
```

That pin was checked against upstream's release signature using the public key
published in [Minisign's documentation](https://jedisct1.github.io/minisign/):
`RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3`.
The installer authenticates the bootstrap with its embedded pin, rather than
running an unauthenticated verifier to authenticate itself. Updating the pin
requires authenticating the new upstream archive first; neither release
metadata nor environment variables can replace it.

For a manual installation on Ubuntu 22.04, download that exact archive,
compare its SHA-256 with the pin above using `sha256sum`, and only after it
matches extract `minisign-linux/x86_64/minisign` or
`minisign-linux/aarch64/minisign` onto your PATH. An already trusted Minisign
on another machine can also verify the archive's `.minisig` with upstream's
key. Re-run the ordinary CAAM installer after placing the authenticated
verifier on PATH. If the bootstrap cannot be authenticated, installation
stops without executing it or falling back to a source build.

Release authentication is mandatory, including in CI and noninteractive
sessions. `--verify` adds an executable self-test after installation; it does
not enable or disable signature verification. The former `CAAM_SKIP_VERIFY`
setting is rejected with a verification error and must be unset.
The previous binary's backup is retained until this self-test passes, so a
failed binary or source-build self-test can restore the working installation.

The installer and updater bind the selected archive and its signed checksum
entry to the release version. An explicit `--version` also requires matching
release metadata. A missing modern signature cannot fall back to the legacy
signing policy, and invalid release names are rejected. Verification failures
leave the installed binary untouched; the installer does not turn them into
a source-build fallback.

Download, verifier, source-build, and Go-bootstrap directories are registered
in the installer's parent shell. Normal exits, failures, and HUP/INT/TERM
remove only its registered directories. Cleanup checks directory identities,
preserves replaced paths and unrelated files in `TMPDIR`, and reports removal
failures without hiding the original installation error. As with any process,
an uncatchable SIGKILL or host crash cannot run its exit handler.

Installer regressions live in `internal/installscript`. The ordinary suite uses
local archives and checks both CPU mappings, authentication failures, source
builds, interruptions, and temporary-directory ownership. With `minisign` on
PATH it also exercises the real maintainer-signed fixtures. For the live
distribution matrix, configure a DSR check to run
`CAAM_INSTALLER_DISTRIBUTION_TESTS=1 go test ./internal/installscript -run TestInstallerLinuxDistributionMatrix -v -timeout 45m`.
It requires Docker or Podman with amd64 and arm64 execution support and network
access. The matrix installs the signed v0.1.25 release on Ubuntu 22.04/24.04 and
Debian 12/13, tests automatic verifier acquisition, reuses distro Minisign
packages where available, and checks verification refusal and cleanup. An
explicitly enabled matrix fails if its execution prerequisites are unavailable.

**Trust model.** Releases up to v0.1.17 were built by GitHub Actions and
signed keylessly with cosign, pinned to the release workflow's OIDC identity
(`.github/workflows/release.yml@refs/tags/<tag>`, issuer
`token.actions.githubusercontent.com`). Releases moved off GitHub Actions
permanently, and that identity is unattainable outside Actions — no non-CI
release could ever verify (see issue #77). From v0.1.18, releases are built on
maintainer-controlled hosts and signed with the maintainer-held minisign key
above; what you trust is that key (and this README/binary pinning it) rather
than GitHub's CI identity chain. Verification is strictly fail-closed in both
the updater and the install script. For old releases (≤ v0.1.17)
the legacy cosign verification still applies and requires `cosign` to be
installed:

```bash
cosign verify-blob \
  --bundle SHA256SUMS.sig \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity "https://github.com/Dicklesworthstone/coding_agent_account_manager/.github/workflows/release.yml@refs/tags/vX.Y.Z" \
  SHA256SUMS
```

### Alternative: Install Script

```bash
curl -fsSL "https://raw.githubusercontent.com/Dicklesworthstone/coding_agent_account_manager/main/install.sh?$(date +%s)" | bash
```

### From Source

```bash
git clone https://github.com/Dicklesworthstone/coding_agent_account_manager
cd coding_agent_account_manager
go build -o caam ./cmd/caam
sudo mv caam /usr/local/bin/
```

### Go Install

```bash
go install github.com/Dicklesworthstone/coding_agent_account_manager/cmd/caam@latest
```

---

## Tips

1. **Use the actual email address as the profile name** — it's self-documenting and you'll never forget which account is which
2. **Backup before clearing:** `caam backup claude current@email.com && caam clear claude`
3. **Check status often:** `caam status` shows what's active across all tools
4. **Use --backup-current flag:** `caam activate claude new@email.com --backup-current` auto-saves current state before switching

---

## Acknowledgments

Special thanks to **[@darvell](https://github.com/darvell)** for inspiring this project and for the feature ideas behind Smart Profile Management. His work on **[codex-pool](https://github.com/darvell/codex-pool)**—a sophisticated proxy that load-balances requests across multiple AI accounts with automatic failover—demonstrated how much intelligence can be added to account management.

While codex-pool answers "which account should handle THIS request?" (real-time proxy), caam answers "which account should I USE for my work session?" (profile manager). The Smart Profile Management features adapt codex-pool's intelligence to caam's architecture:

- **Proactive Token Refresh** — Automatically refreshes OAuth tokens before they expire, preventing mid-session auth failures *(not available for Claude—use `/login` to re-authenticate)*
- **Profile Health Scoring** — Visual indicators (🟢🟡🔴) showing token status, error history, penalty decay, and plan type *(Claude profiles may show limited identity info)*
- **Smart Rotation** — Multi-factor algorithm picks the best available profile based on health, cooldown, recency, and usage patterns
- **Cooldown Tracking** — Database-backed tracking of rate limit hits with configurable cooldown windows
- **Automatic Failover** — The `caam run` wrapper detects rate limits and seamlessly switches to another account
- **Usage Analytics** — Track activation patterns and session durations across profiles
- **Hot Reload** — TUI auto-refreshes when profiles are added/modified in another terminal
- **Project-Profile Associations** — Remember which profile to use for each project directory

See [`docs/SMART_PROFILE_MANAGEMENT.md`](docs/SMART_PROFILE_MANAGEMENT.md) for the full design document.

---

## Contributions

> *About Contributions:* Please don't take this the wrong way, but I do not accept outside contributions for any of my projects. I simply don't have the mental bandwidth to review anything, and it's my name on the thing, so I'm responsible for any problems it causes; thus, the risk-reward is highly asymmetric from my perspective. I'd also have to worry about other "stakeholders," which seems unwise for tools I mostly make for myself for free. Feel free to submit issues, and even PRs if you want to illustrate a proposed fix, but know I won't merge them directly. Instead, I'll have Claude or Codex review submissions via `gh` and independently decide whether and how to address them. Bug reports in particular are welcome. Sorry if this offends, but I want to avoid wasted time and hurt feelings. I understand this isn't in sync with the prevailing open-source ethos that seeks community contributions, but it's the only way I can move at this velocity and keep my sanity.

---

## License

MIT License (with OpenAI/Anthropic Rider). See [LICENSE](LICENSE).
