# CAAM local dashboard

A local web UI for CAAM, built with Next.js. Each page uses the real loopback API:

- **Dashboard:** current tool logins, saved profiles, health needing attention, and coordinator reachability.
- **Profiles:** search saved names, descriptions, tags, and account details. Filter by provider and exact tag. Inspect health and Claude organization ownership before activating a vault snapshot, save the current login, or save a stopped isolated account into a new vault snapshot.
- **Coordinators:** configured endpoints, transport, observed status, and connection guidance.
- **Activity:** recent recorded switches, logins, refreshes, errors, and cooldowns.
- **Usage:** recorded activations, errors, and completed-session time for the last hour, 24 hours, 7 days, or 30 days.
- **Settings:** the current API address, CAAM version, and Disconnect.

Provider controls derive from the API registry. The dashboard does not invent account counts, provider API-call totals, or quota consumption.

## Run locally

Use the Node and pnpm versions specified in `package.json`. Start the API in one terminal:

```bash
caam serve
```

Start the dashboard in another:

```bash
cd web/dashboard
pnpm install --frozen-lockfile
pnpm dev
```

The development and production scripts bind to `127.0.0.1` only. Open
[http://localhost:3000](http://localhost:3000). The default API address is
`http://127.0.0.1:7892`.

In another terminal, print a connection link:

```bash
caam serve --dashboard-url http://localhost:3000
```

The CLI link carries the API address and token in its URL fragment. The browser
does not send that fragment to a server. The dashboard removes it from the address
bar before validating the destination or sending an API request, including when
a new link is opened in an already loaded tab.

Alternatively, paste the token from `caam serve --show-token` into the connection
form. The token stays only in the current tab's memory, shared across the
dashboard's pages. It is never written to cookies or browser storage. Disconnecting
or reloading clears it; an old `caam.connection` local-storage entry is removed
rather than reused.

Only HTTP(S) API origins at `localhost`, `127.0.0.1`, or `[::1]` are accepted.
Requests use an Authorization header, omit cookies, refuse redirects, and disable
caching. The browser and `caam serve` must run on the same machine.

## Actions and recorded data

Activation requires confirmation naming the provider and profile. The dashboard
does not override cooldowns. A rejected action, including `success: false` in an
HTTP 200 response, remains an error; successful actions show any warnings and
refresh the affected data.

Saving a snapshot copies the selected provider's **current live login** into the
named saved profile. A new name is the default. Replacing an existing snapshot
requires a separate checkbox and a confirmation naming the snapshot and explaining
that its saved credentials will be replaced. Recovery snapshots are hidden by
default and cannot be activated or replaced from the dashboard. The API also
protects names created after the latest read.

### Manage OpenCode V2 accounts

On **Profiles**, choose **Native only** or add a stopped isolated profile
under **OpenCode V2 accounts**. The picker reads registration names and locks.
Choose **Load OpenCode accounts** to run the installed CLI in standalone mode.
Review the integration and exact credential ID before confirming an action.

- **Switch** selects a stored account in the indicated database.
- **Capture in profile** copies the active native login to the isolated profile
  and selects it there.
- **Activate on host** copies the active isolated login to the native database
  and selects it there.

Stop both sessions before copying a login. Both copies share one grant, and
renewing either OAuth copy can invalidate the other. A conflicting credential
with the same ID is preserved. If an action cannot be confirmed, load accounts
again and inspect both selections before retrying. Opening or refreshing the
page never starts the OpenCode CLI. OpenCode vault snapshots cover the legacy
`auth.json` file only.

### Save an isolated account to the vault

`caam setup` and `caam auth import` create isolated registrations. The Profiles
page lists their Claude, Codex, and Gemini accounts in a separate **Isolated
profiles** section. An isolated registration and a vault snapshot can have the
same name while containing different logins; their actions remain separate.

1. Finish login and stop the isolated session.
2. Choose **Save snapshot** on that isolated account.
3. Enter a new vault snapshot name and confirm the selected source and destination.
4. After saving, the snapshot appears in the vault table. Activate it when you
   intend to switch the native login.

Saving reads the selected isolated account. It preserves the native login and
the isolated registration, does not refresh tokens, and never overwrites an
existing vault name. Both copies share the credential: refreshing one OAuth copy
can invalidate the other, so keep the isolated session stopped while using its
vault copy. Existing session locks must be resolved through the CLI.

The supported snapshot sources are Claude OAuth, Codex file-backed credentials,
and Gemini OAuth or stored API keys. Claude API-key registrations and Gemini
external ADC registrations remain visible with an explanation that snapshotting
is unavailable. Other providers remain CLI workflows. The inventory reads
registration metadata and session locks only; it does not contact a provider or
claim that the login works. Saving validates the credential through the same
guarded operation as `caam profile backup`.

These authenticated endpoints expose the workflow:

- `GET /api/v1/isolated-profiles` returns `available`, `supported_tools`, and
  registrations with `source: "isolated"`, `snapshot_available`, and an optional
  `snapshot_reason`. An optional `tool=claude|codex|gemini` filters the inventory.
- `POST /api/v1/actions/backup-isolated` accepts only the explicit source,
  provider, source name, and new destination name:

```json
{
  "source": "isolated",
  "tool": "codex",
  "source_profile": "work",
  "profile": "work-snapshot"
}
```

The response echoes that selection and includes `success`, `published`,
`message`, and any `warnings`. `published: true` with `success: false` means the
complete snapshot exists but its final durability check failed. Inspect the
saved entry before retrying. Published snapshots are queued for configured
automatic sync; a queue failure is reported separately and does not undo the
snapshot. The dashboard refreshes the vault inventory after a reported
publication and never retries an uncertain mutation automatically.

The Usage page also offers explicit subscription measurements. Choose **Saved
vault snapshot** for one or more Claude, Codex, Grok, Cursor, or Antigravity
accounts, or **Current native login** for one explicitly selected Claude, Codex,
or Antigravity account. Current native reads verify ownership against that saved account and
can use access renewed by the owning CLI. They never activate accounts, renew
tokens, or copy native credentials into the vault. A rotated Codex or Antigravity renewal
token requires a fresh explicit snapshot. Results identify their credential
source; unsupported or unproven logins show unknown headroom.

Antigravity live reads use the same token pair or unchanged renewal token with
consistent method, client, and account evidence. The API host needs AGY >= 1.1.11
on Linux or >= 1.5.22 on macOS, with file-backed native credentials and usable
access. A native keychain-owned file mirror cannot supply the live source.
The private quota process receives captured access without renewal tokens or
shared Google caches, and source changes during discovery or execution discard
the measurement.

Quota reads happen only after **Refresh quota**. Selecting a different source or
account cancels outstanding work, as do observed source changes. The client
rejects responses for a different source or selection, including delayed replies
after invalidation. Live notifications do not automatically query providers.

Activity totals come from CAAM's recorded activity. A completed session is counted in
full when its completion is recorded, so it may have begun before the selected
interval. These are not provider API-call counts or quota percentages. Both Usage
and Activity distinguish an unavailable database from an available but empty
history.

Read-only data refreshes after live change notifications and on demand. One
authenticated stream is shared across the current tab's pages; its token stays in
the Authorization header. Notifications invalidate affected resources, and the
dashboard reads their current state from the API. A burst of notifications becomes
one refresh per affected resource hook. Reconnecting also refetches current state,
so it does not depend on replaying missed events.

Periodic checks continue roughly once a minute (60–75 seconds after the last
refresh) while live updates are healthy, covering coordinator reachability and
time-based expiry. If streaming is unavailable, checks fall back to every
15 seconds while reconnect attempts back off. The header shows whether live
updates are connected. A rejected token clears the connection and asks for a new
one.

A failed read keeps any previous result explicitly marked as potentially out of
date. Period changes, page changes, disconnects, and new sessions cancel obsolete
requests and reject late responses. Mutations are never retried automatically.
After a lost acknowledgement, inspect refreshed state before trying again.

## Validation

```bash
pnpm test
pnpm typecheck
pnpm lint
pnpm build
pnpm test:e2e
```

Vitest covers API destination and credential boundaries, CLI fragment handoff,
memory-only sessions, malformed responses, partial failures, stale reads and
actions, polling, activity availability, and explicit mutation outcomes. Live
update coverage includes fragmented UTF-8/SSE framing, bounded parsing, shared
stream ownership, reconnect/backoff, rejected tokens, reader cancellation,
coalesced invalidations, and stale REST replies arriving during a refresh.

Playwright preserves the route-mocked connection/action/error scenarios and
navigation checks. `e2e/live.spec.ts` also runs against a real `caam serve` with
synthetic credentials in an isolated temporary home. It builds CAAM from this
repository or uses `CAAM_BIN`, then verifies actual snapshot creation and
explicitly confirmed replacement without accessing the user's vault. It also
checks that a snapshot saved by another API client appears through live updates,
before the polling interval, without pressing Refresh.

Build the dashboard before running Playwright. Install Chromium as needed with
`pnpm exec playwright install chromium`. Set `PLAYWRIGHT_CHROMIUM_EXECUTABLE`
only when intentionally using a preinstalled browser instead of Playwright's
pinned build.

For a production run, use `pnpm build` followed by `pnpm start`. Token refresh,
remote synchronization, bulk export, and account deletion remain CLI workflows.
