# Scoped credential leases for embedded hosts

The public Go package `github.com/Dicklesworthstone/coding_agent_account_manager/credentiallease`
lets a trusted host use saved accounts without switching native login files.
It implements the opt-in embedding route requested in [issue #149](https://github.com/Dicklesworthstone/coding_agent_account_manager/issues/149).
The existing sequential and isolated CLI modes continue to use their existing paths.

## Authorization boundary

A host first authorizes a sharing scope, a pool, an explicit set of accounts,
and allowed purposes. It constructs one `Provider` for that authorization and
keeps construction, source mappings, and the credential callback inside its
trusted code. Callers receive only the scoped interface. They cannot supply a
new vault root, expand the account set, or change the pool through a lease
request.

Account IDs are opaque names chosen by the host. Email addresses, unsigned
token claims, native active-profile labels, and profile names are not
authorization evidence. A source mapping is a host assertion that the selected
saved account belongs to the authorized sharing scope. A host must not assign
one physical provider account to confidentiality scopes that require independent
quotas or caches.

This package provides scoped credential selection and lifecycle management.
The embedding host remains responsible for authenticating callers, authorizing
purposes, binding requests to approved upstream destinations, controlling
response disclosure, and limiting its incoming requests. `Use` is a trusted
credential-handler API, not an endpoint to expose to untrusted plugins.

## Construct a scoped provider

```go
import (
    "context"
    "time"

    "github.com/Dicklesworthstone/coding_agent_account_manager/credentiallease"
)

// vaultRoot is an explicit, absolute path authorized by the host.
// Each public ID is mapped to one saved profile by trusted configuration.
source, err := credentiallease.NewVaultSource(vaultRoot,
    map[string]credentiallease.VaultAccount{
        "account-a": {Provider: "codex", Profile: "tenant17-primary"},
        "account-b": {Provider: "codex", Profile: "tenant17-backup"},
    }, "")
if err != nil {
    return err
}
pool, err := credentiallease.New(credentiallease.Config{
    Scope:    "tenant-17",
    Pool:     "coding",
    Accounts: []string{"account-a", "account-b"},
    Purposes: []string{"code-generation"},
    MaxTTL:   5 * time.Minute,
}, source)
if err != nil {
    return err
}

grant, err := pool.Acquire(ctx, credentiallease.Request{
    RequestID: "request-42",
    AccountID: "account-a",
    Purpose:   "code-generation",
    Deadline:  time.Now().Add(time.Minute),
})
if err != nil {
    return err
}

err = pool.Use(ctx, grant, func(callCtx context.Context, material credentiallease.Credential) error {
    // Trusted host code validates Provider()/Method(), decodes Bytes(),
    // and sends one request over its already authorized upstream channel.
    // Do not return or log these bytes to the requesting caller.
    return sendAuthorizedRequest(callCtx, material)
})
```

The optional third argument of `NewVaultSource` is an explicit absolute CAAM
health-file path. When supplied, current grant-bound provider rejections are
checked again before and after use. An empty path disables that optional
evidence source; it does not fall back to the user's global health store.

## Use a registered isolated account directly

Accounts imported with `caam auth import` or created with `caam profile add`
can supply the same scoped pool without an intermediate vault snapshot:

```go
// profileStoreRoot is the explicit absolute directory containing
// provider/profile/profile.json registrations, authorized by the host.
source, err := credentiallease.NewIsolatedSource(profileStoreRoot,
    map[string]credentiallease.IsolatedAccount{
        "account-a": {Provider: "codex", Profile: "tenant17-primary"},
        "account-b": {Provider: "codex", Profile: "tenant17-backup"},
    }, "")
if err != nil {
    return err
}
// Pass source to credentiallease.New with the same scope, account allowlist,
// purposes, and lifecycle limits shown above.
```

This source supports the same six file-backed providers and access payloads
listed below. The account map is copied at construction. Each selected
registration must name its exact provider and profile, declare a supported
authentication mode, and belong to the configured root. Native provider
selection still decides which saved access material is active. A same-named
vault account or another isolated root cannot substitute for this registration.

Stop the managed account session first. Any session lock, even one that looks
stale, refuses capture; the source neither creates nor clears locks. Starting
a session, replacing credentials or registration, changing an authority selector,
or introducing a hard link invalidates the captured generation. The source
uses the existing isolated layout selection, guards optional and alternate
locations, and validates Claude ownership proofs. Selected files remain in
memory; it does not create a temporary credential directory or a second copy
in the vault.

The source validates Gemini's original authentication selectors before its
in-memory projection removes unrelated settings or environment values. An
external-credential selector cannot become eligible merely through that
projection.

The third argument of `NewIsolatedSource` is an optional explicit absolute
**renewal vault root**, used only to check Codex/Gemini consumed-token receipts.
Pass the vault that coordinates renewal of these grants when that evidence
should participate in admission. An empty argument disables receipt checks
without discovering a default vault. The selected OAuth receipt-provider
directory must be a direct entry; its replacement or creation invalidates an
earlier capture, including one that observed the directory's absence. A selected
API key does not inspect a cached OAuth grant's receipt route. This differs from `NewVaultSource`'s
third argument, which is a health-file path. Isolated accounts do not inherit
a vault health record merely because their names match; report upstream
rate limits and rejection through the pool's cooldown and revocation APIs.

Known expired access is unavailable even when a native CLI could renew it.
Renewal, login and isolated execution remain separate operations. Source
checks detect changes around use but do not lock out independent native writers
or undo an upstream request already sent by the trusted callback.

A custom `Source` can implement another trusted storage backend. Its snapshots
must capture one immutable credential generation, enforce their own access
selection, provide the known access expiry, reject changed or unavailable
sources in `Check`, and honor context cancellation. Sources and snapshot checks
may be called concurrently.

## Rotation and cooldowns

`Cooldown(ctx, grant, resetAt)` records the account's rate limit inside this
provider only. It extends an existing cooldown but cannot shorten it. It
cancels pending operations using that scoped account. It does not update other
pools, the CLI database, saved credentials, or native login state.

Then request a replacement:

```go
if err := pool.Cooldown(ctx, grant, providerResetAt); err != nil {
    return err
}
replacement, err := pool.Rotate(ctx, grant, credentiallease.RotationRequest{
    RequestID: "request-42-failover-1",
    // Omit AccountID to choose another available authorized account.
})
```

Automatic rotation considers only this pool's allowlist, in sorted account-ID
order, and excludes the current account. A requested replacement must be in the
same allowlist. An explicit same-account rotation can capture a newer saved
generation without changing the authorization. Exhaustion returns
`ErrUnavailable`; it cannot borrow from another pool.

Successful rotation preserves the reference and purpose, increments its
generation, and never extends its expiry. It cancels operations using the old
generation. Failed selection preserves the current lease and any recorded
cooldown. The package does not retry an upstream operation; the host decides
whether its particular operation is safe to retry.

## Replay, deadlines, and revocation

A request must have a nonempty ID and a future deadline no further away than
`MaxTTL`. Access expiry can shorten the resulting lease. Known expired OAuth
access is rejected even when a refresh token exists: this route never renews.

An exact acquisition replay returns the same lifecycle, including its current
generation after rotation. Changing the original account, purpose, or deadline
under that request ID returns `ErrConflict`. A revoked or expired lifecycle
cannot be revived by replay.

A rotation retry must repeat its original handle, request ID, and replacement
selection. It returns the same successor only while that generation remains
current. It cannot undo a later rotation. Forged or outdated handle fields
return `ErrStale`.

Replay records and expired/revoked lifecycle tombstones remain until the
original request deadline. This prevents a short-lived credential from being
silently reacquired under its earlier successful request. The maps are bounded;
capacity exhaustion fails explicitly rather than evicting live replay evidence.

`Revoke` cancels operations for that lease. `Shutdown` closes admission,
cancels all admitted operations, including queued source reads, and waits for
source work and callbacks to return. Give shutdown its own bounded context.
If trusted code ignores cancellation, shutdown reports its timeout; it does
not claim that the work drained. Neither cancellation nor an error result can
retract material already delivered or undo an upstream effect.

State and cooldowns are in memory. Restarting creates a new provider and makes
old references unknown. The host should keep a pool alive for its intended
scope lifetime and preserve any durable rate-limit policy it needs.

## Saved-source support

The built-in vault and isolated sources emit a small access-only JSON document through
`Credential.Bytes()`:

| Saved authority | Method | Private payload |
| --- | --- | --- |
| Claude modern `.credentials.json` OAuth | `oauth` | `access_token` |
| Claude unambiguous directly stored API key | `api-key` | `api_key` |
| Codex file-backed OAuth | `oauth` | `access_token`, optional `account_id` |
| Codex selected API key | `api-key` | `api_key` |
| Gemini saved personal OAuth | `oauth` | `access_token` |
| Gemini selected saved API key | `api-key` | `api_key` |
| Cursor saved session | `session` | `access_token` |
| Cursor selected saved API key | `api-key` | `api_key` |
| Grok single native OAuth grant in `auth.json` | `oauth` | `access_token` |
| Antigravity file-backed `antigravity-oauth-token` | `oauth` | `access_token` |

Renewal tokens, ID tokens, cached credentials for an unselected method, settings,
helper commands, and account labels are omitted. The source uses existing
saved-credential selection, captured file/directory checks, Claude ownership
proof validation, consumed-renewal receipts, and known access expiry. It never
consults native keychains or inherited credential variables.

Claude settings are part of authentication selection even when a modern OAuth
file exists. Helper commands, stored-key overrides, alternate cloud modes,
custom endpoints, and conflicting declarations cannot borrow that OAuth grant.
Direct keys in `auth.json`, `settings.json` (including `env.ANTHROPIC_API_KEY`),
or `.claude.json` are supported only when the captured documents select one
consistent key and the supported direct-key route. A primary OAuth file beside
a selected key is ambiguous and is refused. Key leases use the same persisted
verification fingerprint as CAAM's active Claude verifier: changing unrelated
settings cannot clear a rejection, while replacing the key starts a new grant.

Grok supports one flat or keyed native OAuth grant. Antigravity supports its
flat, nested and opaque native token formats. Their machine configuration and
shared Google caches cannot select or supplement a credential. Ambiguous
grants, conflicting aliases, duplicate fields and noncanonical field casing
are refused. Each known selected access deadline, including an access JWT's
expiry, can shorten the lease; ID-token expiry is not an access deadline.
Relative lifetimes require a captured issuance timestamp and never start at
inspection time. A saved renewal token does not make expired access usable.
Provider rejection checks retain the existing health fingerprint semantics;
an opaque Antigravity grant with an unknown fingerprint cannot clear a stored
rejection merely because it cannot be fingerprinted.

Unsupported selections fail closed. These sources do not serve
legacy-format Claude OAuth sources or helpers, external Vertex ADC, native keychain-only accounts,
Grok API/deployment keys, or OpenCode's database. Those providers' existing CLI
features remain available through their established routes.

The source detects changes before delivery and after callback completion.
Independent native processes do not share its read boundary, so this is not a
filesystem transaction with an upstream request. A change after delivery can
be reported as stale but cannot undo already sent work. Local snapshot reads
use existing artifact bounds; synchronous filesystem I/O itself cannot promise
a hard cancellation deadline.

## Public status and diagnostics

`Availability(ctx, purpose)` reads only the authorized account IDs and returns
`ready`, `unavailable`, or `cooldown`. It is advisory; acquisition and use
recheck eligibility. Unavailable results do not reveal whether a private source
is missing, malformed, rejected, consumed, or outside the supported set.

Credential formatting and JSON are redacted. Lease formatting and JSON omit
the bearer reference; an authenticated host transport must encode
`Lease.Reference` deliberately. Keep the reference private to its authorized
caller. Pool/source errors are normalized, and callback failures return
`ErrOperation` without propagating potentially secret-bearing error text.
The trusted host can retain its own diagnostics within the appropriate scope.

Default limits are 15 minutes, 128 lease lifecycles, 1,024 replay records, and
64 concurrent callbacks/source reads. `MaxInFlight` limits active work, not the
number of caller goroutines waiting for admission; the host controls its input
queue. No diagnostics history or credential material is written by this package.

## Verification

The package regressions use synthetic credentials and isolated stores. They
cover two-scope exhaustion and rotation, unchanged native files, selected-method
delivery, source replacement, expiry, consumed tokens, provider rejection,
replay conflicts, pending-operation cancellation, shutdown, bounded state, and
secret-marker redaction. They do not contact a provider or claim live OAuth
qualification.

Run through the project's DSR check configuration:

```text
go test -count=1 -timeout 3m ./credentiallease
go test -race -count=1 -timeout 3m ./credentiallease
```

These commands are suitable as DSR quality checks; GitHub Actions are not used.

