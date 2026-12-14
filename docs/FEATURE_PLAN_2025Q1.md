# CAAM Feature Plan: Q1 2025 "No-Brainer" Features

## Executive Summary

This document outlines essential missing features identified through comprehensive code review. These features are "no-brainers" in the sense that their absence creates friction for users, and their implementation provides clear value with reasonable effort.

The features are organized into five EPICs representing distinct user-facing improvements:

1. **Profile Metadata & Organization** - Help users manage many profiles
2. **First-Run & Import Experience** - Reduce onboarding friction
3. **Resilience Configuration** - Make rate limit handling customizable
4. **Proactive User Communication** - Keep users informed without active checking
5. **Token Reliability** - Ensure auth actually works, not just files exist

---

## EPIC 1: Profile Metadata & Organization

### Problem Statement

Users with multiple profiles (common for consultants, team leads, or anyone with work/personal separation) struggle to remember what each profile is for. The current `AccountLabel` field is intended for email addresses, not purpose descriptions.

Additionally, as profile counts grow, users need ways to categorize and filter profiles beyond simple listing.

### Features

#### 1.1 Profile Description Field

**What:** Add a `Description` field to the Profile struct for free-form notes.

**Why:**
- `AccountLabel` is semantic for email/account ID
- Users need a place for notes like "Client X project", "Free tier for testing", "Team shared account"
- Description appears in all listing contexts, making profile selection easier

**Design Decisions:**
- Single `Description` string (not separate short/long fields - keep it simple)
- Optional field (omitempty) - no migration needed for existing profiles
- Max ~200 chars recommended but not enforced (user responsibility)
- Displayed in: `caam ls`, `caam status`, `caam profile show`, TUI profile list

**Implementation:**
1. Add `Description string` to Profile struct
2. Add `--description/-d` flag to `caam add` and `caam profile add`
3. Create `caam profile describe <tool> <profile> [description]` command
4. Update `caam ls` to show description (truncated if long)
5. Update TUI profile list to show description
6. Update `caam profile show` to include description

**Testing:**
- Unit tests for Profile serialization with description
- Integration test for describe command
- TUI test for description display

#### 1.2 Profile Tags

**What:** Add tagging system for categorizing profiles.

**Why:**
- Favorites are ordered priority lists - tags are unordered categories
- Users can filter by tag: `caam ls --tag project:acme`
- Tags enable organizational views: by project, team, environment, etc.

**Design Decisions:**
- Simple string tags (not key:value - too complex)
- Stored as `Tags []string` in Profile struct
- Tag names: lowercase, alphanumeric + hyphens, max 32 chars
- Special tags could influence rotation (future enhancement)

**Implementation:**
1. Add `Tags []string` to Profile struct
2. Create `caam tag` command group:
   - `caam tag add <tool>/<profile> <tags...>`
   - `caam tag remove <tool>/<profile> <tags...>`
   - `caam tag list` - show all used tags
3. Add `--tag` filter to `caam ls`
4. Display tags in TUI profile list

**Dependency:** None (can be done in parallel with Description)

#### 1.3 Profile Cloning

**What:** Clone an existing profile to create a new one with similar configuration.

**Why:**
- Setting up profiles with similar config (browser settings, auth mode) is tedious
- Cloning enables quick duplication for new accounts
- Common pattern: clone work profile for new client

**Design Decisions:**
- Default: Copy structure and settings, NOT auth files (new account scenario)
- `--with-auth`: Also copy auth files (same account, different profile scenario)
- Cloned profile starts with description: "Cloned from <source>"
- Browser settings are copied
- Passthrough symlinks are recreated fresh

**Implementation:**
1. Create `caam profile clone <tool> <source> <target>` command
2. Copy profile.yaml with new name and timestamps
3. Create new directory structure (home, xdg_config, provider-specific)
4. Set up passthrough symlinks for new profile
5. Optionally copy auth files with `--with-auth`
6. Add `--description` flag to set custom description

**Dependency:** Profile Description (should exist to set on cloned profile)

---

## EPIC 2: First-Run & Import Experience

### Problem Statement

Every new caam user already has existing auth credentials from using CLI tools directly. The current `caam init` wizard helps with setup but doesn't detect or import these existing credentials. Users must either:
1. Log in again through caam
2. Manually copy auth files

This creates unnecessary friction in the critical first-use experience.

### Features

#### 2.1 Auth Detection

**What:** Detect existing auth files in standard locations for each provider.

**Why:**
- Claude: `~/.claude.json`, `~/.config/claude-code/auth.json`, `~/.claude/settings.json` (apiKeyHelper)
- Codex: `~/.codex/auth.json` (file store enforced)
- Gemini: `~/.gemini/settings.json`, `~/.gemini/oauth_creds.json`, `~/.gemini/.env` (API key)
- Detection enables import and status reporting

**Design Decisions:**
- Add `DetectExistingAuth()` method to each Provider interface
- Return metadata: location, last modified, file size
- Non-destructive: never modify original files
- Handle missing files gracefully

**Implementation:**
1. Add `DetectExistingAuth() (*AuthDetection, error)` to Provider interface
2. Implement for Claude, Codex, Gemini providers
3. Create `caam auth detect` command to show detected auth
4. Return structured data for use by import features

#### 2.2 Auth Import Command

**What:** Import existing auth into a new caam profile.

**Why:**
- Avoids re-authentication for existing credentials
- Creates proper isolated profile from detected auth
- Standalone command for users who skip init wizard

**Design Decisions:**
- `caam auth import <tool> [--name <profile-name>]`
- Default profile name: "imported" or "default"
- Copies auth files into new profile's isolated directories
- Creates proper profile.yaml with metadata
- Warns if profile name already exists

**Implementation:**
1. Create `caam auth import <tool>` command
2. Call provider's DetectExistingAuth()
3. Create new profile with specified or default name
4. Copy auth files to profile's directories
5. Set up passthrough symlinks
6. Add `--force` flag to overwrite existing profile

**Dependency:** Auth Detection (needs detection to know what to import)

**Implemented import publication safeguards:** source credentials are captured
and validated before changing the registered profile. A forced replacement is
prepared in a private staging directory, including provider setup and local
credential checks, then published with recovery of the previous profile if
publication fails. Locked profiles cannot be replaced. Successful replacement
retains the complete previous profile outside the routable profile layout and
reports its backup path; imported credentials and helper paths belong to the
selected account.

Claude imports recognize direct API keys in settings, `auth.json`, and legacy
state and register the selected source with the appropriate authentication
mode. Stored keys then select the account for execution, shell exports, and
active verification, even when the parent shell contains another key.
Secondary documents cannot relabel an authoritative OAuth source. Helpers and
unenrolled API-key profiles retain their supported ambient key inputs.

Claude detection reads the selected native authority without materializing a
keychain mirror. An explicit config directory remains isolated from the default
keychain. Both import entrypoints can capture a keychain-only login directly
into the unpublished profile, preserving native files and surfacing denied
keychain reads instead of importing a stale account.

The isolated Claude snapshot bridge accepts modern OAuth credentials without
requiring legacy account labels or a `.claude.json` file. Account and organization
ownership still comes from the existing grant-bound proof or provider verifier;
missing labels never become a fabricated identity. Explicit stored API-key
profiles use the same captured key selection and routing checks as execution and
verification. External key helpers remain unsupported. Source registration,
both possible config layouts, settings, credentials and session locks stay
guarded through publication, and existing vault names are never replaced.

Imported Claude, Codex, Gemini, Antigravity, Grok, and Cursor registrations are now visible in the local
dashboard's separate isolated-account inventory. A source-specific snapshot
action bridges a stopped registration into a new vault account through the
same guarded publication used by `caam profile backup`. It preserves native
credentials and existing vault accounts, distinguishes identical names across
stores, and reports incomplete publication acknowledgement without claiming
success or retrying automatically. Published snapshots enter the durable sync
queue when the configured provider transfer policy permits it; unsupported
automatic credential replication is reported without undoing the local snapshot.
Registration and session-lock notifications refresh this inventory
without recursively watching isolated tool caches or reading their credentials.

The Antigravity bridge captures only the managed profile's authoritative
`home/.gemini/antigravity-cli/antigravity-oauth-token`, using the same stopped
registration and guarded new-name publication as the other providers. It
requires an explicit OAuth registration and rejects malformed or conflicting
credential aliases, linked sources, and changes through publication. Shared
Gemini credentials and machine settings cannot supplement or relabel the grant.
Both CLI snapshot commands and the dashboard use this bridge without native
keychain reads, activation, renewal, or source modification. Antigravity can
queue metadata under explicit host-local sync policy; automatic credential
replication remains unavailable pending guarded-transfer support.

#### 2.3 Init Wizard Enhancement

**What:** Integrate auth detection and import into the init wizard.

**Why:**
- First-run experience should be seamless
- Wizard already exists (`caam init`) - enhance rather than replace
- Users should see: "We detected existing Claude auth. Import it?"

**Design Decisions:**
- Add detection step after provider selection
- Show what was detected with modification times
- Offer to import with suggested profile name
- Allow skipping import
- Multiple providers can be imported

**Implementation:**
1. Add auth detection step to init wizard flow
2. Display detected auth with timestamps
3. Prompt for import confirmation
4. Allow custom profile naming
5. Continue with normal wizard flow after import

**Dependency:** Auth Import Command (uses same underlying logic)

#### 2.4 Continuous account capture in the background daemon

`caam daemon auto-discover` configures opt-in native credential discovery in the
existing daemon. Enabling it captures existing logins at startup and later
credential changes through the same watcher used by `caam watch`. Provider
selection, polling, and write settling are persisted under `daemon.discovery`;
the defaults are disabled, all supported providers, two-second polling, and a
500 ms debounce. Filesystem notifications have periodic reconciliation as a
fallback, including replaced directories and native keychain changes.

The command reads settings without initializing a vault, supports structured
JSON results, normalizes provider aliases, and validates the proposed
configuration before saving. Invalid configuration stops daemon startup before
PID or native-store work. Settings apply on restart; status output describes
saved configuration and does not claim that a running daemon has loaded it.
This completes background capture alongside token monitoring and scheduled
backups without requiring a separate long-lived foreground watcher.

Continuous discovery uses the same per-artifact bounds as capture: Claude's
mixed settings and legacy state may reach 256 MiB, while token files and other
providers retain the 16 MiB limit. Authentication changes remain observable
even when a native rewrite preserves the file's size and timestamp; unrelated
shared settings changes do not create or replace saved accounts.

---

## EPIC 3: Resilience Configuration

### Problem Statement

Rate limit handling in `caam wrap` uses hardcoded retry logic. Different providers have different rate limit behaviors, and users may want to customize retry behavior for their specific use cases.

Additionally, there's no automated backup mechanism - users must remember to run `caam backup` manually.

### Features

#### 3.1 Retry/Backoff Configuration

**What:** Make rate limit retry behavior configurable.

**Why:**
- Different providers have different rate limit windows
- Power users need control over retry behavior
- Some users want aggressive retries, others prefer fail-fast

**Design Decisions:**
- Config schema with sensible defaults:
  ```yaml
  wrap:
    max_retries: 3           # Maximum retry attempts (0 = no retry)
    initial_delay: 30s       # First retry delay
    max_delay: 5m            # Cap on delay growth
    backoff_multiplier: 2.0  # Exponential backoff factor
    jitter: true             # Add randomization to delays
  ```
- Per-provider overrides:
  ```yaml
  wrap:
    providers:
      claude:
        max_retries: 5       # Claude is more lenient
      codex:
        initial_delay: 60s   # OpenAI needs longer waits
  ```
- Respect `Retry-After` header when present (always)

**Implementation:**
1. Add WrapConfig struct to config package
2. Add per-provider WrapConfig overrides
3. Update wrap package to read config
4. Implement exponential backoff with jitter
5. Parse and respect Retry-After headers
6. Document configuration in README

**Testing:**
- Unit tests for backoff calculation
- Integration tests for config loading
- Test Retry-After header handling

#### 3.2 Auto-Backup Scheduling

**What:** Automatic periodic backups of the vault.

**Why:**
- Data protection without manual intervention
- Backup command exists but users forget to run it
- Recovery from accidental deletion or corruption

**Design Decisions:**
- Config schema:
  ```yaml
  backup:
    enabled: false           # Opt-in (don't surprise users)
    interval: 7d             # How often to backup
    keep_last: 5             # Number of backups to retain
    location: ~/.caam-backups  # Where to store backups
  ```
- Implemented in daemon (runs in background)
- Uses existing backup logic
- Rotates old backups automatically

**Implementation:**
1. Add BackupConfig struct to config package
2. Add backup scheduling to daemon
3. Implement backup rotation (delete oldest when over limit)
4. Add backup status to `caam daemon status`
5. Add `caam backup --auto-status` to show schedule

**Dependency:** Daemon must be running (already exists)

---

## EPIC 4: Proactive User Communication

### Problem Statement

The daemon runs in background doing token refresh and health checks, but has no way to alert users when something needs attention. Users must actively run `caam status` or `caam doctor` to discover issues.

### Features

#### 4.1 Desktop Notifications

**What:** System notifications for important events.

**Why:**
- Token expiring soon → user can refresh before it's critical
- Token expired → user knows to re-authenticate
- Rate limit hit → user knows why wrap paused
- Background operations → user knows system is working

**Design Decisions:**
- Use `beeep` library for cross-platform support (macOS, Linux, Windows)
- Config for notification control:
  ```yaml
  notifications:
    enabled: true
    levels:
      critical: true    # Token expired, auth failure
      warning: true     # Token expiring soon, high penalty
      info: false       # Sync complete, backup complete
  ```
- Respect system DND/Focus modes where possible
- Rate limit notifications themselves (no spam)

**Implementation:**
1. Add notifications package using beeep
2. Add NotificationConfig to config package
3. Integrate with daemon for token expiry checks
4. Integrate with wrap for rate limit events
5. Integrate with sync for completion events
6. Add `caam notify test` command for testing
7. Add notification throttling (no more than 1/minute per type)

**Platform Considerations:**
- macOS: Uses Notification Center
- Linux: Uses libnotify (notify-send)
- Windows: Uses toast notifications

---

## EPIC 5: Token Reliability

### Problem Statement

`caam doctor` checks if auth files exist, but doesn't verify tokens actually work. A user could have:
- Expired OAuth tokens
- Revoked API keys
- Corrupted auth files

And doctor would report "pass" because files exist.

### Features

#### 5.1 Token Validation

**What:** Actually test if tokens work.

**Why:**
- "Files exist" ≠ "Auth works"
- False confidence is worse than no confidence
- Early detection of auth problems saves debugging time

**Design Decisions:**
- Two levels of validation:
  1. **Passive:** Check token expiry timestamps (no network)
  2. **Active:** Make minimal API call (requires network, opt-in)
- Provider-specific validation:
  - API keys: Make minimal API call
  - OAuth: Check refresh token expiry, optionally attempt refresh
- `caam doctor --validate` for active validation
- `caam validate <tool> [profile]` for explicit validation

**Implementation:**
1. Add `ValidateToken(passive bool) (*ValidationResult, error)` to Provider
2. Implement passive validation (check expiry times)
3. Implement active validation (API call) for each provider
4. Add `--validate` flag to doctor
5. Create `caam validate` command
6. Display validation status in TUI health panel
7. Handle validation errors gracefully (network issues, etc.)

**API Call Strategy:**
- Claude: List models endpoint (minimal)
- Codex/OpenAI: List models endpoint
- Gemini: List models endpoint

**Testing:**
- Mock API responses for validation tests
- Test expiry checking logic
- Test error handling for network failures

Saved-credential active validation is available through both `caam validate`
and `caam robot validate`, using the same bounded, read-only Claude, Codex, and
Gemini probes. The robot surface preserves per-profile evidence and separates
explicit rejection from unavailable, unsupported, or changed sources. Neither
entrypoint migrates storage, activates a profile, refreshes credentials, or
rewrites health evidence. Synthetic tests cover selected vault credentials,
source replacement, mixed outcomes, timeout, cancellation, and unchanged stores.

For the isolated account used by `caam exec`, use
`caam profile verify <tool> <profile> [--timeout 15s] [--json]`.
It verifies the credential in the named registration even when a vault
snapshot has the same name. Claude, Codex, and Gemini support read-only
verification. A zero exit status means the provider accepted the credential.
The JSON result includes the source, outcome, and provider request status.

#### 5.2 Native keepalive for idle live grants

**Implemented for issue #119:** `caam keepalive` invokes Claude and Grok in
the homes that own their native OAuth credentials. It closes the idle
expiry cycle in which failed quota queries prevent an account from receiving
the work that would otherwise cause its CLI to renew.

- Discover host and isolated logins plus Claude shallow homes without
  migrating files or reading a vault snapshot as an executable grant.
- Resolve competing owners before selection; prefer a known Claude shallow
  owner over its matching host copy and fail closed on ambiguous identities.
- Apply a two-hour TTL threshold and a 25-minute minimum interval, with
  expired credentials bypassing the interval.
- Use bounded, minimal native calls with credential overrides scrubbed,
  then verify the same live account has an unexpired credential.
- Copy strictly newer credentials only to matching existing user snapshots
  under the native credential lock, preserving settings and system backups.
- Provide JSON outcomes, read-only dry runs, and generated systemd user
  units using a persistent half-hour calendar timer.

Claude's default macOS host login can now use a captured login-keychain
authority without creating or refreshing a disk mirror. The selected source
is explicit in JSON results and cannot fall back to stale disk credentials
after denial, removal, or namespace changes. Renewal requires exact cached
ownership or provider verification of the still-valid captured grant; expired
unbound keychain grants require native sign-in. Renewed grants must retain
verified account and organization ownership before acceptance and publication.

Focused tests use synthetic credentials, fake CLIs, and a fake `security`
backend, including exit-zero credential deletion, competing owners, concurrent
runs, cancellation, same-account vault synchronization, keychain authority
changes, and read-only command paths. Real macOS native CLI/keychain behavior
still needs platform qualification. Configured, shallow, and isolated Claude
keychain namespaces and Cursor session renewal remain outside this path.

#### 5.3 Credential ownership across refresh and execution

CAAM-managed Codex and Gemini refreshes now bind requests, provider verdicts,
and publication to a captured credential generation. Same-source refreshes
serialize across processes; replaced sources produce a skipped result. Live
and isolated destinations receive a renewed grant only when their captured
credentials match and their files remain unchanged. Partial delivery is
reported without discarding a successful vault renewal or poisoning pool
eligibility. The default daemon can recover expired renewable access tokens.

Copied Codex and Gemini grants now share a cross-process renewal lock within
their vault, including different profile names and supported native token
aliases. A successful exchange delivers its complete generation to captured,
unchanged matching vault accounts and differently named isolated OAuth
registrations. Managed isolated registrations are reserved through exchange
and publication, preserving existing session locks and refusing new managed
launches or logins until renewal finishes. Settings and unrelated credentials
remain local to each destination.

Validated responses that replace the renewal token leave a durable, nonsecret
consumed-token receipt. Later CAAM refresh attempts refuse that predecessor,
including copies left behind by independent edits or failed delivery. Stable
Gemini refresh tokens remain reusable. Only successfully published vault
accounts receive accepted health evidence and automatic-sync work; accepted
but unpublished renewal is reported separately and never marks a replacement
login ready. Unmanaged native clients, other vault roots, and transport/crash
ambiguity before a successful response is recorded remain outside this
coordination guarantee.

Consumed-token admission now also covers automatic selection, native activation
and restore, managed native or isolated launch, and Gemini's in-session handoff.
Checks follow the actual selected credential and run again before publication
or process startup. They retain a demonstrably fresher unconsumed native login,
preserve outgoing evidence, and leave selected API-key/external modes independent
of unused OAuth caches. The receipt reader shares renewal's exact digest and
format, creates no files, refuses malformed or unsafe existing evidence, and
never turns local consumption into a provider rejection or cooldown. Gemini
native caches without a client ID remain outside ADC receipt matching.

Codex renewal publishes the complete native token generation, including a
returned ID token and one shared `last_refresh` timestamp across the vault,
live store, and matching isolated home. Omitted ID tokens retain their prior
value, supported token aliases stay consistent, and an unexpected account or
subject in a returned ID token stops publication. Rejection evidence remains
bound to the selected renewal grant, including alias-based credentials.

Gemini renewal also publishes the complete returned token generation and
updates existing native/camelCase aliases together. Optional tokens omitted
or returned as null retain their captured values; all matching deliveries
share one expiry deadline. Source preflight and successor validation preserve
refresh-only ADC support without publishing malformed retained metadata.
Malformed responses and inconsistent identity subjects leave credentials and
provider verdicts unchanged. Health evidence binds to the selected flat ADC
grant, even when unrelated nested tokens remain in the document.

Switch ownership, discovery and Codex restore also honor the selected native
authentication method. API-key profiles use the selected key as their identity;
unused OAuth tokens and timestamps cannot skip activation or authorize an
overwrite of that saved key. Health and mutation paths share the same selectors.

Profile runners, native login commands, shallow launches and shell exports
use a shared provider environment policy. Conflicting ambient credentials
are removed for file-backed logins, known credential directories are pinned,
and explicit API-key modes keep their supported key inputs. Rate-limit
handoff records the current account's cooldown before selecting a different
eligible account, including when the usage database is unavailable.

Saved Codex API keys also own their execution route: inherited interactive and
exec keys and `OPENAI_BASE_URL` are removed before the saved key is applied.
Unenrolled API-key profiles retain ambient enrollment inputs, while explicit
caller overrides keep their final priority. Environment exports and isolated
shell launches apply the same policy without rewriting the saved or native login.

Interactive vault execution also keeps vault and isolated account namespaces
independent. `caam run` uses an in-memory vault identity without loading,
locking, registering, or saving a same-named isolated profile. Both basic and
PTY execution retain normal locking and resume metadata for isolated launches;
vault session accounting and handoff remain attached to the vault account.

Both native run modes now select the already active login using its live expiry,
grant-bound provider verdict, account cooldown and requested measured quota.
The first headless attempt preserves that login instead of restoring an older
saved grant. Its complete captured source is checked after input preparation
and immediately before process start; later retries use normal saved-account
activation. Interactive launch carries the same capture through process start.

Managed launches also capture the selected native authority after activation
and require the exact installed credential through command construction. The
final startup check includes credential bytes, native home paths and storage
selection. A changed login, removed file or changed credential store refuses
the launch without overwriting the independent native change, attributing a
cooldown to the unstarted account or consuming an actual retry. This binds
grant-specific eligibility through the prestart check; native clients do not
share CAAM's mutation lock after process startup.

Gemini native launch captures one selected grant, pins its canonical home and
credential environment, and blocks project dotenv from substituting another
account or cloud project. It validates captured project and system policies
with and without the workspace layer, preserving native trust behavior. Native
OAuth caches and saved API keys are supported; uncaptured ADC, encrypted stores,
legacy-only OAuth caches and noncanonical home aliases are refused. Explicit
caller authentication overrides retain priority and disable managed attribution
and handoff. Headless retries resolve a new environment for each selected grant.
Interactive OAuth handoff filters incompatible fixed environments before quota
selection, binds the chosen saved generation under the switch lock, and checks
the prepared and installed authentication policy before accepting native login.

Shallow `--print-env` exports the complete policy as quoted unset/export
commands or a JSON set/unset object. Export validates existing Claude settings
and state without repairing or refreshing them, and skips startup migration
and token-health checks. Invalid exports fail before emitting environment
changes; shell-mode failures propagate through eval with a failing command.

`caam claude refresh-settings <profile>` previews shared policy changes in an
existing vault snapshot, and `--apply` publishes them without activating the
account. Both mixed settings documents use the existing policy: account fields,
private environment and configured profile keys stay with the snapshot, while
shared preferences and their deletions follow the native configuration. Output
contains changed field names only. The operation does not read raw credentials,
rewrite identity metadata, contact a provider or touch the native keychain.
Captured source, policy and directory generations guard publication under the
managed vault lock, using the existing batch's returned-error recovery.
Previews and semantic no-ops preserve the saved documents. System recovery
snapshots, internal transactions and source/destination aliases are refused.

Profile onboarding also uses the same artifact limits as credential discovery:
Claude settings and legacy state may be up to 256 MiB, while token files,
executable helpers, and other providers retain their 16 MiB limit. Source and
staged checks agree, and rejected imports never publish partial profiles.

Synthetic regressions exercise in-flight source replacement, changed
destinations, cancellation and cross-process refresh exclusion, invalid token
responses, real child environments, Windows environment aliases, and every
rotation algorithm and policy used for rate-limit handoff.

**Claude account and organization ownership (issue #132):** OAuth ownership is
the pair of account UUID and organization UUID. Email, organization name and
an independently mutable `.claude.json` do not prove which grant is active.
Provider identity results are bound to the complete access/refresh token pair,
persisted with vault metadata or a private native cache, and reused offline
only while the credential pair matches. Initial or rotated credentials may
need a bounded `/api/oauth/profile` lookup at a mutation boundary; profile
listing stays offline.

Backup and activation use verified ownership to correct stale account labels.
An unavailable endpoint or expired access token leaves an unverified grant
preservable, with unverified labels omitted and a warning. A changed token in
an already bound profile must be verified for the same account and organization
before activation. Exact credential matches remain available without online
identity lookup; matching different generations, updating a named outgoing
profile, and keepalive synchronization require verified ownership. `caam ls`
shows organization names and UUIDs, with unverified legacy labels marked.
The first-use `_original` and automatic recovery snapshots retain captured
credential bytes while correcting or omitting unsupported account metadata.

Automatic account inventories share one eligibility rule: hidden names,
system snapshots, invalid names, and names that normalize to a different path
cannot enter selection, quota probing, renewal, or bulk transfer. Pool loading
and refresh dispatch recheck this rule so saved state cannot reintroduce an
internal entry. Explicit renewal refuses system recovery snapshots before
reading credentials or recording health. Ordinary hidden user profiles remain
usable through exact selection and transfer; known current and historical
transaction prefixes are rejected by the vault and transfer boundaries even
when named explicitly. Administrative recovery inventories remain separate
from automatic account candidates.

Cursor saved-source validation treats `refreshToken` as a session alias, not
an OAuth renewal grant. A stored API key remains usable when no cached access
token exists beside that alias, consistently across discovery, passive
validation, robot advice, precheck and every rotation algorithm and policy.
Malformed or conflicting aliases remain invalid, an alias alone is not a login,
and a present invalid credential file cannot fall back to native metadata.
Provider rejection and expired non-renewable session checks remain in force.

Coordinator reports carry stable account and organization IDs only when the
identity is proven for the grant held by that specific running pane. Current
host files, pane titles, working directories and unqualified process IDs cannot
establish that relationship. Built-in backends leave ownership unknown; an
explicit pane resolver can supply verified evidence, captured once per episode
and retained through its retries. A new episode clears evidence that is no
longer available. Authentication-pool reconciliation also checks saved Claude
proof offline: mismatched or malformed ownership is unavailable for selection,
including after restart; exact-bound expired grants and unverified legacy
profiles retain their existing native-renewal behavior.
The browser agent declines organization-specific requests because its email
configuration cannot select the intended organization. Participating CAAM
processes serialize managed vault mutations with a private per-vault process
lock; native Claude clients do not acquire it. Captured source and destination
changes stop unsafe publication, but a file switch does not change
credentials already held in a running Claude process. The existing publication
path provides recovery for returned errors; this is not a claim of crash-atomic
transactions across files and the native keychain.

Synthetic regressions cover shared-email Personal and Team organizations,
stale metadata, concurrent source replacement, substituted access tokens,
automatic backups, activation, offline/expired verification, restart persistence,
keepalive synchronization, and organization-aware browser refusal. Cached
ownership is distinct from token liveness and does not independently verify
the opaque refresh token.

Vault ZIP bundles carry and validate this token-bound proof offline. Smart
import requires the same verified account and organization, or the exact
credential pair, before considering freshness from the selected primary file.
Unknown or conflicting ownership is reported and preserved. Profile generation
checks and the managed vault lock cover export and import; replacement retains
the complete previous snapshot in a private, non-routable recovery directory.
Tests cover modern/legacy source precedence, shared-email organization conflicts,
stale bindings, expired cached proof, concurrent copy/publication changes,
recovery retention, and read-only previews.

The shared `vaulttransfer` module supplies captured profile inspection,
normalization and guarded publication to the ZIP bundle path. It streams
captured files, checks native size bounds before decoding, rejects ambiguous
native filename casing and pins parent-directory identities. Publication
retains the complete previous profile; rollback and temporary-stage cleanup
preserve independently replaced directories. These checks remain offline and
do not turn expired credentials into evidence of a different owner.
Credential-bearing settings precede secondary legacy OAuth state; unsupported
helper/key ownership stays unknown. ZIP import prepares every actionable
profile before publication or preview success, while continuing to check the
original extracted sources through publication.

The separate tar commands, `caam export` and `caam import`, now use the same
captured inspection and publication boundary. Import checks the complete archive
and privately prepares all incoming profiles before publication; destination
conflicts are checked together after waiting for the managed vault lock.
`--as provider/name` renames a single-profile archive within its original provider.
`--force` explicitly replaces existing profiles while retaining and reporting
each complete previous snapshot. Export assembles the archive privately;
`--output` requires an existing parent directory outside the vault and publishes
through a private temporary file and final rename. An existing output survives
returned preparation or write errors. Publication and recovery remain per
profile: a later failure can leave earlier profiles imported, with the completed
count and recovery paths reported. There is no archive-wide transaction or
crash-recovery promise.

SSH Claude, Codex, Gemini, Cursor, Grok, and Antigravity transfers and all metadata-only seeds require guarded sync protocol 1
on both hosts and stop with an update error if the peer is unavailable or too old;
there is no unguarded file-copy fallback. Claude replication compares exact token
pairs or verified account and organization UUIDs before comparing selected-token
expiry. Unknown or conflicting ownership preserves existing profiles, and all
identity checks stay offline. Complete profile exchanges hold both managed vault
locks and recheck source and destination generations through publication.
Replacing a profile retains its full predecessor, while recovery preserves an
independently changed login.

Explicit Codex replication now uses that complete guarded exchange for both
manual and automatic sync. Inspection binds the selected native `auth.json` to
its saved file-store policy; external keychain, automatic and ephemeral stores
are rejected. Replacement requires the same selected grant or an unchanged
refresh token scoped to the same workspace, no conflicting user claims, and a
strictly later known selected access-token expiry. Unsigned token claims can
reject conflicting ownership but cannot authorize a new refresh-token family.
Equal or unknown expiry preserves existing profiles. Selected API keys can seed
missing profiles, while different keys or methods are conflicts. Both peers
repeat these checks without inspecting remote paths as local files or falling
back to per-file copying. Codex retains its host-local default.

Gemini replication now uses that complete guarded exchange on both hosts. Its
captured settings and dotenv select the credential before native and legacy
OAuth caches are inspected. Same-grant or stable-refresh-token continuity,
matching OAuth client credentials and the absence of conflicting subjects are
required before a strictly later selected-token expiry can replace an existing
profile. Remote paths are never inspected as local files, and modification
timestamps do not decide which grant wins. API keys can seed missing profiles;
different existing keys are conflicts. Equal or unknown expiry and external
Vertex ADC preserve existing profiles. The receiving peer repeats ownership
and freshness checks, and older peers cannot fall back to per-file copying.

Host-local policy creates only missing logical profiles from provider/name,
operator descriptions and tags. Metadata seeds carry no credentials, account or
organization IDs, cached proof or arbitrary metadata, and never replace an
existing profile. Text and JSON sync results report profile and machine errors
and any retained recovery location: remote for push, local for pull. Errors
produce a failing exit status. `caam sync add --remote-path` names the remote data
root; discovery and transfer both use its `vault` subdirectory. These operations
provide per-profile returned-error recovery, not a transaction across machines
or a guarantee after a crash.

Explicit replication can populate a previously created host-local logical seed.
The guarded handshake recognizes only the exact metadata-only seed shape, with
the expected provider/name/type and writer-supported description/tags; extra
artifacts, unknown metadata and partial credentials remain invalid. Planning
can use a seed as an empty destination or a candidate for pulling a real login,
while actual credential publication still requires a valid selected source.
Two seeds do not create a login. Existing source/destination generation checks
and predecessor retention apply, and automatic work digests detect the policy
change even when the source credential itself did not change.

Automatic sync now connects accepted credential publication to the existing
daemon. Successful native/isolated backups, accepted refreshes (including
incomplete live delivery), and discovery durably enqueue work with its canonical
vault namespace. Startup and periodic reconciliation recover complete saved
profiles whose publication hook was missed. The daemon owns and joins its worker;
SSH setup, peer operations and vault-lock waits honor cancellation. Each attempt
rechecks enablement, destination and transfer policy, binds to the captured
source, and acknowledges only its queued generation. Newer publications survive
older completions. Pending work survives restarts and failures with persisted
backoff and no age eviction; full or malformed state is reported. Legacy retries
without a vault namespace require explicit manual resolution. Automatic
credential transfer uses the guarded exchange for Claude, Codex, Gemini,
Cursor, Grok, and Antigravity. Other providers require host-local metadata
policy or an explicit direct manual sync.

Configuration, queue and history saves merge against current state under a
separate directory lease, preventing stale workers from undoing edits or
resurrecting acknowledged work. Each state file is published atomically; this
does not promise a transaction across all state files.

#### 5.4 Explicit setup tokens for a single shallow launch

For issue #131, `shallow-spawn --claude-oauth-token-fd N` reads a deliberately
supplied Claude setup token from a dedicated inherited Unix descriptor. The
CLI requires both a Claude profile and a direct Claude executable, rejects
environment export, bounds input size and pipe read time, and closes the
descriptor before replacing the process. The existing explicit environment
merge supplies the token only to that launch; no token is written to a
profile, settings, or the vault. Native Windows is refused rather than
interpreting descriptor numbers as handles.

Ordinary shallow profiles reject ambient OAuth tokens and remove an
outer Claude launch's OAuth token and descriptor variable, so the exception
cannot silently flow into a nested Codex or agy session. Synthetic tests
exercise actual process replacement, exact token delivery, stdin and exit
status preservation, subsequent-launch isolation, unchanged stored profiles,
invalid inputs, cancellation, descriptor lifetime, and secret-free errors.

For issue #138, Claude profiles can explicitly record `host_keychain` through
creation or `shallow-profile keychain`. On macOS these setup-token seats permit
the host Library/Preferences layout and Keychain paths. Every launch requires
an environment setup token or the direct-Claude token descriptor before any
preparation. The captured policy is immutable through preparation and execution;
settings cannot override the token or reenable Agent View. Shell exports guard
and export the current token by name, while JSON exposes a required-environment
contract without secret values. Listing and policy inspection show the choice.
Disabling changes metadata only. Ordinary profiles retain their isolation
checks, and native macOS qualification remains open.

#### 5.5 Measured subscription quota in the dashboard

The Usage page can explicitly measure selected Claude, Codex, Grok, Cursor and
Antigravity vault or isolated accounts through `POST /api/v1/actions/quota`. Each observation
is bound to the complete selected account generation and its subscription
credential, with fixed provider endpoints or private access-only native probes
and unchanged-source checks before and after the request.
Native and isolated same-named accounts cannot substitute for a saved-source
request. The explicit `credential_source:"live"` mode supports one named Claude,
Codex, or Antigravity vault account, verifies its ownership of the native login, and reads
the current access credential without renewing or copying it. This makes a
native CLI's completed renewal usable without silently changing sources.
Claude requires verified account and organization evidence; Codex requires the
same selected workspace and original token pair or unchanged renewal token.
Antigravity requires the original token pair or unchanged renewal token with
consistent method, client, and account evidence, using its selected native file.
Every response states `credential_source`, with omitted request mode defaulting
to `saved` in the vault namespace. Native policy and credential changes invalidate the capture.

The explicit `source:"isolated"` namespace reads a stopped registration directly,
without making a vault copy or borrowing a same-named saved/native account.
Its credential mode defaults to `isolated`; mixing namespaces and credential
modes is rejected. Registration, selected native layout, authentication policy,
session-lock absence and captured credential bytes stay bound through batch
publication. Known expired access is unavailable even when a renewal token is
present. No profile lock is created or cleared. The dashboard uses independent
isolated inventory and excludes locked accounts from batch selection, so a
missing or unavailable vault does not block imported-account quota.

Grok and Antigravity readers receive immutable captured credential bytes,
never a saved-name locator that can resolve to a replacement login. Grok requires
one unambiguous native OAuth grant and removes inherited endpoint overrides.
The shared grant validator also serves isolated-to-vault snapshots. The native
processes retain their existing expiry, version, browser, and renewal guards;
AGY also rechecks the source after credential-free version discovery. Cursor's
selected API key blocks an ignored cached session, and the API quota path needs
no native Cursor process or ambient endpoint configuration. Grok requires its
installed CLI and fresh access. Antigravity's private probe supports Linux with
AGY 1.1.11 or newer and macOS with AGY 1.5.22 or newer and forced private
file-backed storage. Native keychain-owned file mirrors cannot supply its live
source, and Windows quota probes remain unavailable.

The dashboard shows reported general and model limits, reset times, observation
timestamps, and conservative remaining headroom. Unsupported, unavailable,
changed, and degraded results remain distinct; valid windows in a degraded
response are retained without a headroom claim. Requests are cancelable, accept
up to 32 explicit saved or isolated names, share four concurrent provider slots, and use a
15-second deadline for queue waits and network work. Existing synchronous local
snapshot inspection is bounded by artifact limits, not by that deadline.
Source notifications invalidate displayed measurements without automatically
contacting providers. Isolated notifications cover a finite allowlist of
registration, session-lock, credential and selector paths; they do not read
credential contents or recursively watch private caches and history.
Changing source, provider, account, or connection cancels
obsolete work; source invalidations also cancel pending reads and reject replies
before the UI's coalesced update. Measurements do not activate or renew
credentials, mutate health, or persist a quota cache.

Claude's normalized banked reset inventory also reaches the API and Usage page.
Counts, grant kinds, expiration, optional usability and weekly-reset behavior
are display-only, with bounded projection and strict client validation. Grant
redemption handles and arbitrary provider metadata are excluded. Missing,
empty and ineligible inventories remain distinguishable, and source changes or
cancellation remove the inventory together with the quota measurement. Credits
never change measured headroom, account selection or rotation eligibility.

#### 5.6 Antigravity quota after native token renewal

`limits agy --profile <saved-name> --source live` follows the file-backed native
login selected by `GEMINI_HOME` on Linux or supported macOS. It binds that login
to an immutable
capture of the saved vault grant: the token pair must match exactly, or the
renewal token must remain the same with consistent method, client and account
evidence. Email labels and unsigned token claims can reject conflicts but never
authorize a different grant. Ambiguous aliases and changed source files fail
the read. The existing bounded, version-gated native quota process receives
only the selected access credential in a private home, and both sources are
checked again after it exits. No renewal, backup, activation, or mutation occurs.
Linux requires a recognized AGY version >= 1.1.11; macOS requires >= 1.5.22
before staging access with forced file storage. Native Windows quota probes
remain unavailable, and macOS live reads refuse a file mirror owned by the
native login keychain.

The same captured native-grant reader now serves explicit dashboard and monitor
requests. `monitor --provider agy --profile <saved-name> --source live` recaptures
the current matching native generation on every refresh, so native access-token
renewal no longer requires replacing a saved snapshot. Each API request and
monitor selection requires one named saved account, retains full saved-profile
and native-source guards, and never falls back to expired saved access.
Quota subprocesses receive only captured access in their private homes; shared
Google caches cannot select an account. Changed, expired, mismatched and canceled
sources lose numeric quota and alerts. Synthetic process-backed tests cover
HTTP provenance, repeated native renewal, source changes during version discovery
and quota execution, read-only storage, and absence of renewal secrets in staging.

The Linux `run --precheck` path now uses the same strict live-grant reader for
the current Antigravity account, so an expired saved access token does not hide
usable quota after native renewal. Its quota identity belongs to the measured
native generation. The original native capture and saved-source guard survive
alternative probes and advisory fallback; changing either source stops the run.
Alternatives keep their own saved credentials, and a successful switch still
uses the existing guarded activation transaction.

#### 5.7 Grok isolated accounts in the vault

`profile backup grok` and `backup grok --from-profile` now connect a stopped,
explicitly registered OAuth profile to a new vault snapshot. The API and
dashboard expose the same source-specific action. Capture retains only exact
`home/.grok/auth.json` bytes, with one flat or keyed native OAuth grant; config,
community stores, and inherited deployment credentials cannot select the login.
The shared validator rejects ambiguous grants, duplicate keys, unsupported
methods, and API/deployment-key declarations. Expired access remains preservable
offline without exchanging any renewal token.

The source reservation, session-lock check, immutable registration and directory
guards, source-byte rechecks, and atomic no-replace publication are shared with
the other isolated snapshot providers. Published Grok snapshots participate
in guarded peer synchronization. Host-local metadata policy can queue the
logical account without its grant.

#### 5.8 Cursor saved-key execution

Isolated Cursor API-key profiles now bind ordinary runs, smart runs, profile
shells and environment exports to the saved `apiKey`. Canonical credentials
take precedence, with a legacy source used only when the canonical file is
absent. Ambiguous, malformed, redirected or session-only saved authority stops
execution; only an unenrolled profile may inherit its enrollment key.

The shared environment capture keeps the selected registration, directory and
credential generation unchanged until child startup or export. Caller-supplied
runner overrides remain explicit, and inherited `CURSOR_AUTH_TOKEN` is cleared.
Cleanup can restore paths after credentials are removed or damaged, and its
recovery context stores key variable names without key values. Exported saved
keys remain credentials, just as they do for the other API-key providers.

#### 5.9 Cursor isolated accounts in the vault

`profile backup cursor` and `backup cursor --from-profile` now publish a stopped
isolated session or stored API-key account under a new vault name. The dashboard
and HTTP API expose the same source-specific action. Capture requires explicit
`oauth` or `api-key` registration and the corresponding selected credential in
`auth.json`; an API key retains precedence over cached session fields. Canonical
platform paths take precedence, with the legacy isolated path used only while
canonical authority remains absent. Machine settings and authentication labels
cannot select or supplement the source.

The bridge retains exact credential bytes, including an expired offline session,
without keychain reads, renewal or native activation. It reserves the source,
rejects running sessions, conflicting aliases, duplicate keys and redirected
files, and rechecks registration, paths and contents through atomic no-replace
publication. CLI, HTTP and dashboard tests cover both selected credential modes;
backend tests cover all platform layouts, imported accounts, source changes,
and activation without replacing machine preferences. Published accounts can
enter the durable queue for guarded credential replication, as described below.

#### 5.10 Cursor guarded peer synchronization

Cursor snapshots now use the guarded peer exchange for explicit sync and
automatic daemon delivery. Both sender and receiver inspect the captured native
`auth.json`, reject ambiguous fields and malformed selections, and select the
saved API key before any cached session. Ownership is the exact selected key or
access/refresh session pair; labels, unsigned identity claims, file timestamps
and JWT expiry cannot authorize a different login.

Transfers can seed a missing profile or promote the exact metadata-only layout
created by host-local sync. Existing identical credentials are acknowledged
without replacement, even if cached session fields or unrelated settings differ.
Different selected credentials remain conflicts, including forced transfer
requests. Both peers retain generation checks, no-replace publication and
predecessor recovery. No browser-session renewal or native-keychain transfer is
claimed. Durable queue tests cover publication, delivery, restart deduplication
and conflict retention; CLI and HTTP tests verify the actual snapshot destination
is queued with its configured vault namespace.

#### 5.11 Guarded Grok and Antigravity synchronization

Explicit sync and automatic daemon delivery can seed missing profiles and
promote strict metadata-only profiles. Both hosts check the native Grok OAuth
grant or Antigravity token before publication. Only the selected credential
file and vault metadata travel. Grok configuration, Gemini credentials and
other machine state remain local and covered by source generation checks.
Existing credentials must match byte-for-byte for a successful no-op.
Different files, including independently renewed grants, remain conflicts.

#### 5.12 Scoped credential leases for embedded hosts

The public `credentiallease` package adds the opt-in embedding route requested
in [issue #149](https://github.com/Dicklesworthstone/coding_agent_account_manager/issues/149).
A trusted host constructs an immutable sharing scope, account allowlist, and
purpose allowlist. Requests receive opaque, expiring references; acquisition
and rotation replay are bound to the original request, and stale generations
cannot restore an earlier account. Cooldown and automatic failover remain
inside the authorized pool. Revocation, expiry, rotation and shutdown cancel
pending uses, and shutdown joins admitted source work as well as callbacks.

The read-only vault adapter captures Claude OAuth/API keys, Codex OAuth/API keys,
Gemini saved OAuth/API keys, Cursor sessions/API keys, Grok OAuth grants and
Antigravity native tokens. It shares saved-auth
selection, captured file generation checks, Claude ownership validation,
consumed-renewal evidence, and credential expiry/fingerprints with the existing
subsystems. Optional explicit health evidence rejects a grant already refused
by its provider. Ambiguous credential and evidence fields fail closed.
Only selected access material reaches trusted host callbacks; refresh tokens,
ID tokens, settings, labels and default diagnostic rendering stay private.
Grok and Antigravity use the same single-grant validators as isolated snapshots
and guarded synchronization. Lease expiry is bounded by every known selected
access deadline, including access-token JWT expiry, and relative lifetimes need
a captured issuance time. Machine configuration and shared Google caches cannot
choose another account. These providers participate in the same scoped replay,
cooldown, failover and source-generation checks as the other saved accounts.

The direct isolated source connects imported and registered accounts to that
same lease lifecycle without first copying a rotating grant into the vault.
An explicit profile-store root and copied host account map identify stopped
registrations for all six supported providers. Registration, native selection,
Claude ownership, file generations, alternate layouts and session-lock absence
are checked around use; hard-linked sources are refused. Selected files are
projected only in memory and share the vault adapter's access-only normalization.
Optional explicit Codex/Gemini renewal receipts can block a consumed grant.
Same-named vault health rows do not cross the isolated account namespace.

This route does not activate or renew accounts, read ambient credentials or
keychains, or mutate shared native state. Existing CLI profile modes retain
their established paths. Hosts remain responsible for authenticating callers,
authorizing upstream destinations and limiting their own input queues. The
[embedding guide](scoped-credential-leases.md) documents supported formats,
bounded replay state, shutdown limits and synthetic regression coverage.

---

## Dependency Graph

```
                    ┌─────────────────┐
                    │ Profile Struct  │
                    │   Enhancement   │
                    └────────┬────────┘
                             │
              ┌──────────────┼──────────────┐
              ▼              ▼              ▼
     ┌────────────┐  ┌────────────┐  ┌────────────┐
     │ Description│  │    Tags    │  │   Clone    │
     │   Field    │  │            │  │  (needs    │
     │            │  │            │  │description)│
     └────────────┘  └────────────┘  └─────┬──────┘
                                           │
                                           ▼
                                    ┌────────────┐
                                    │ Clone uses │
                                    │ Description│
                                    └────────────┘

     ┌────────────┐
     │   Auth     │
     │ Detection  │
     └─────┬──────┘
           │
           ▼
     ┌────────────┐
     │   Auth     │
     │  Import    │
     └─────┬──────┘
           │
           ▼
     ┌────────────┐
     │   Init     │
     │  Wizard    │
     │Enhancement │
     └────────────┘

     ┌────────────┐     ┌────────────┐
     │  Retry     │     │   Auto     │
     │  Config    │     │  Backup    │
     └────────────┘     └────────────┘
     (independent)      (needs daemon)

     ┌────────────┐
     │  Desktop   │
     │Notifications│
     └────────────┘
     (needs daemon)

     ┌────────────┐
     │   Token    │
     │ Validation │
     └────────────┘
     (independent, integrates with doctor)
```

## Implementation Order Recommendation

### Phase 1: Foundation (Week 1-2)
- Profile Description Field - enables better UX for all other features
- Auth Detection - required for import features
- Retry Config - improves wrap immediately

### Phase 2: Quick Wins (Week 2-3)
- Profile Tags - organizational improvement
- Auth Import Command - standalone value
- Token Validation (passive) - no network required

### Phase 3: Integration (Week 3-4)
- Profile Cloning - uses description
- Init Wizard Enhancement - uses auth import
- Token Validation (active) - opt-in API calls

### Phase 4: Background Features (Week 4-5)
- Desktop Notifications - requires daemon integration
- Auto-Backup - requires daemon integration

---

## Success Metrics

1. **Profile Description:** Users can identify profiles without checking AccountLabel
2. **Import:** New users have working profiles in <2 minutes from first run
3. **Retry Config:** Zero hardcoded retry values in wrap package
4. **Notifications:** Users receive alerts for token expiry before it impacts work
5. **Validation:** Doctor catches invalid tokens, not just missing files

---

## Open Questions

1. **Notification library choice:** beeep vs go-toast vs native calls?
   - Recommendation: beeep (most portable, actively maintained)

2. **Auto-backup encryption:** Should auto-backups be encrypted by default?
   - Recommendation: Yes, using same encryption as manual backups

3. **Tag limits:** Maximum tags per profile?
   - Recommendation: 10 tags, enforced at add time

4. **Validation API costs:** Document that active validation may incur minimal API costs?
   - Recommendation: Yes, warn in help text for --validate flag
