# Native account quota reads

`caam limits` and the usage monitor can read Grok and Cursor quota data for
saved profiles. `caam next --usage-aware` can use those reads when selecting
an account. This integration adapts the native readers from PR #107 while
retaining main's newer Cursor path resolver and canonical vault layout.

```sh
caam limits grok --profile work --source vault
caam limits cursor --profile work --source isolated --format json
caam limits grok --profile work --source live --format json
caam limits cursor --profile work --source live --format json
caam limits cursor --rank earliest-reset-headroom --format json
caam next cursor --usage-aware --dry-run
caam run grok --precheck -- "review this diff"
caam monitor
```

Omit `--dry-run` from `next` to activate the selected account. The quota reads
themselves do not activate an account, send model prompts, or overwrite the
selected credential. Grok billing uses a temporary private copy of auth.json
and the native ACP billing method; the copy is removed after the read.
Cursor uses authenticated read RPCs on its dashboard service. Neither reader
implements token refresh or interactive login.

## Credential isolation

Vault credentials use `<vault>/<provider>/<profile>/auth.json`. A stale
`xdg-auth.json` is not an alternate account source. For an isolated Cursor
profile, quota lookup uses the same platform resolver and private HOME layout
as the provider on main, not the caller's ambient XDG or APPDATA settings.
An invalid selected credential does not cause a search in a different tree.
Usage-aware activation reads the same vault and candidate set it will restore.

For Grok or Cursor running under the host's own HOME, use `--source live` with
`--profile` to keep quota polling on its current login as tokens rotate. This
source supports Grok and Cursor and requires one explicit provider and a saved
account profile. Grok honors `GROK_HOME`; Cursor uses the same platform and
environment path resolver as backup and activation. On macOS this reads the
file-backed credential, not the login keychain.

The live credential must match the saved account: Grok `user_id` or Cursor's
JWT `sub` is authoritative when both copies provide it. A matching email
carried by the credentials is accepted only when one side lacks an account
ID. Cursor's separate `cli-config.json` email is a display label and cannot
establish this match. Missing, malformed, conflicting, or different identities
fail before a quota request. The identity check runs again on the exact bytes
used by the fetcher, so a simultaneous account switch cannot attribute another
login's quota to the requested profile. A same-account token rotation is allowed.

JSON rows report `credential_source.namespace: "live"` and the actual path.
Neither source selection nor quota fetching writes the live file or the vault.
The default source remains the vault, and `next --usage-aware` continues to
measure the saved credentials it would activate. `--source live` requires
`--profile`; it does not infer a profile name from an active marker.

Grok receives the selected credential with renewal secrets removed in its
staging home. Refresh tokens and client secrets are stripped from flat and
nested credential entries, preventing a billing read from consuming a
single-use refresh token that belongs to a running native CLI. Expired access
credentials therefore fail the read; only the owning native CLI can renew
them. No arbitrary client configuration, hooks, or MCP servers are copied.
Ambient API keys and configuration roots are removed or replaced.
Cancellation closes inherited protocol pipes
as well as terminating the direct child. Provider error text is not repeated,
because even an opaque error can contain a credential.
Direct Grok auth overrides (`GROK_AUTH`, `GROK_AUTH_PATH`) and API key variables
are scrubbed so they cannot replace the selected credential. Explicit native
authentication rejections and Cursor 401/403 usage responses report
`unauthorized: token expired or invalid`; protocol and transport failures
remain separate errors.

Cursor's production endpoint is fixed rather than read from an ambient
endpoint override. Credential-bearing redirects are not followed. Requests
have deadlines and bounded response bodies, including with injected clients.

## Claude and Codex after native renewal

Claude and Codex also support explicit live quota reads. A native session can
renew its access without updating CAAM's saved credential; this source measures
the current native grant while keeping it bound to the named saved account.

```sh
caam limits claude --profile work --source live
caam limits codex --profile work --source live --format json
```

Claude follows `CLAUDE_CONFIG_DIR`, the legacy native paths and the selected
macOS keychain authority. Keychain reads report `credential_source.path` as
`keychain:claude`; they do not create or update an on-disk credential mirror.
An exact saved token pair can be matched locally. A renewed pair requires
proof of the same account UUID **and** organization UUID, bound to each exact
pair. When the saved profile already has that proof, CAAM can make one bounded,
read-only Claude identity request to verify the current native pair. It does
not save the new proof or credential. Email labels, `.claude.json` account
labels and the active-profile marker cannot establish ownership.

If a saved Claude profile has no bound ownership evidence, inspect it with
`caam verify identity claude work`. The separate `--repair` operation can
verify and persist proof for that saved grant while it is still usable. A
live quota request does not repair the profile or guess an expired grant's
owner from matching labels.

Codex follows `CODEX_HOME` and pairs the selected access token with its
ChatGPT workspace. It accepts an exact token pair or an unchanged nonempty
refresh token for the same workspace; conflicting subject evidence is refused.
Matching unsigned JWT claims cannot admit an unrelated grant. If the native
client has rotated the refresh token too, CAAM cannot prove continuity through
this source and asks for a new explicit backup after the account is confirmed.
API-key modes, external credential stores, custom ChatGPT backends and Claude
settings that select a helper or another authentication method are refused.

The entire saved profile and the captured native credential authority remain
pinned through identity verification and quota fetching. A credential, proof
or storage-policy change discards the measurement; retry after the native
login or renewal has finished. Quota requests use fixed provider endpoints,
reject redirects and never refresh tokens, activate a profile, migrate stores
or update saved health from a live rejection. `--cached` is unavailable with
`--source live`. Known-expired access is refused even when a refresh token is
present; only the owning native CLI can renew it. The normal default remains
`--source vault`.

## Measured quota versus metadata

`quota_status` is `ok`, `degraded`, or `unavailable`. Native rows require a
valid measured primary window and valid reported additional windows before
they can be used for routing. A genuine measured 0% remains usable.

Grok's proto3 billing response can omit zero-valued usage scalars after a
period resets. CAAM infers a measured 0% only when `creditUsagePercent`,
`credit_usage_percent`, `used`, `monthlyLimit`, and `monthly_limit` are all
absent and a complete, valid billing period contains the fetch time. The
start is inclusive and the end is exclusive. Every supplied period bound
must parse and agree, including alternate field names; fallback dates cannot
repair an incomplete or malformed current period. The measured window retains
the period's reset time and duration for usage-aware selection.

Present usage fields, including nulls and incomplete used/limit pairs, cannot
trigger this zero inference. Missing, malformed, conflicting, future,
inverted, or expired period bounds also leave omitted usage unmeasured.
Existing valid explicit percentages and used/limit ratios remain measured.

Cursor grant amounts, model restrictions, and expiry times are retained as
metadata, not summed into an account-wide utilization percentage. A reported
limit stage prevents automatic usage-aware selection. A failed period read
is not replaced by an apparently generous grant balance.

The monitor renders unknown native usage as unknown rather than 0%. Batch
fetching also gives incomplete native rows an explicit error for older
recommendation and forecast consumers while retaining the detailed status.
Drain and availability ranking both check row eligibility before considering
headroom. Reset-based ranking still requires a future reset time.

`next --usage-aware` rejects accounts with missing, invalid, failed,
or exhausted quota before any selection algorithm runs. This applies to a
sole candidate and to the forced round-robin retry. When every quota read
fails, selection fails before activation instead of falling back to an
unmeasured account. The same eligibility rule applies to Claude and Codex,
including weekly-only accounts with no applicable session limit. Selection
without `--usage-aware` retains its existing behavior.

`caam run <provider> --precheck` reads the active account's quota from the
same vault it would switch within. A reported limit stage, or a measured
window at the threshold, counts as near the limit. The switch target must be
another account that passes the same measured-and-unspent eligibility check
that `next --usage-aware` uses and is itself below the threshold. If no other
account qualifies, the run proceeds on the current account with a stderr
notice. When the current account's quota cannot be measured, the
precheck prints a notice and does not switch. It never treats unknown quota as
capacity. Grok and Cursor report restriction stages independently of numeric
percentages; those stages also trigger the precheck.

The `caam precheck` session planner still fetches live usage for Claude and
Codex only. This integration does not replace main's Cursor login, expiry,
refresh, or path handling.

## Validation

Regression coverage includes numeric parsing, transport isolation, private
Grok staging, cancellation, credential source selection, batch failure
propagation, monitor output, ranking, and usage-aware eligibility.

Grok reset-zero regressions exercise the ACP reader, batch fetching, ranking,
the `next --usage-aware` rotation adapter, and an actual precheck switch from
an exhausted profile to a freshly reset one. Synthetic CLI responses keep
these tests independent of live provider accounts. Malformed usage and ACP
errors remain ineligible for quota-based selection.

Run these checks with the repository's pinned Go 1.26.11 toolchain:

```sh
go test ./internal/usage ./internal/rotation ./internal/monitor ./cmd/caam/cmd
go test -race ./internal/usage ./internal/rotation ./internal/monitor ./cmd/caam/cmd
go test ./internal/authfile ./internal/profile ./internal/provider/cursor
go vet ./internal/usage ./internal/rotation ./internal/monitor ./cmd/caam/cmd
```
