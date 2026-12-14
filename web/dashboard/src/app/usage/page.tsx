"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { DashboardLayout } from "@/components";
import { EmptyState, ErrorBanner, Loading, PageHeader, Panel, RefreshButton, timeAgo } from "@/components/ui";
import { api, ApiError, type Connection, type Period, type QuotaCredentialSource, type QuotaResponse, type QuotaTool, type ResetCreditInfo, type ResetCreditKind } from "@/lib/api";
import { isCurrentConnection, rejectConnection, resourceVersion, useApi, useConnection, useResourceVersion } from "@/lib/connection";

function activeTime(seconds: number): string {
  if (seconds > 0 && seconds < 60) return "<1m";
  const minutes = Math.floor(seconds / 60);
  return minutes >= 60 ? `${Math.floor(minutes / 60)}h ${minutes % 60}m` : `${minutes}m`;
}

const resetKindLabels: Record<ResetCreditKind, string> = { full: "Full", fable: "Fable", session: "Session", other: "Other" };

function ResetCredits({ credits }: { credits?: ResetCreditInfo }) {
  if (!credits) return <p className="text-xs text-muted">Reset inventory not reported.</p>;
  if (!credits.eligible) return <div className="max-w-xs space-y-1 text-xs text-muted">
    <p>Not eligible for banked resets.</p>
    {credits.ineligible_reason === "cli_version" && <p>The provider requires a newer Claude Code version.</p>}
  </div>;
  if (credits.available_count === 0) return <p className="text-xs text-muted">No banked resets reported.</p>;
  return <details className="max-w-xs text-xs">
    <summary className="cursor-pointer font-medium">{credits.available_count} banked {credits.available_count === 1 ? "reset" : "resets"}</summary>
    <p className="mt-1 text-muted">{(Object.keys(resetKindLabels) as ResetCreditKind[])
      .filter((kind) => credits.by_kind[kind] !== undefined)
      .map((kind) => `${credits.by_kind[kind]} ${resetKindLabels[kind]}`).join(" · ")}</p>
    <ul className="mt-3 space-y-3">{credits.grants.map((grant, index) => <li key={index}>
      <p>{grant.resets_left} {resetKindLabels[grant.kind]} {grant.resets_left === 1 ? "reset" : "resets"}</p>
      <p className="text-muted">{grant.ends_at ? `Expires ${new Date(grant.ends_at).toLocaleString()}` : "No expiry reported"}</p>
      <p className="text-muted">{grant.usable_now === true ? "Usable at observation time" : grant.usable_now === false ? "Not usable at observation time" : "Usability not reported"}</p>
      {grant.gives_back_weekly !== undefined && <p className="text-muted">{grant.gives_back_weekly ? "Restores weekly allowance" : "Does not restore weekly allowance"}</p>}
    </li>)}</ul>
    <p className="mt-3 text-muted">Inventory only. CAAM does not redeem resets or add them to measured headroom.</p>
  </details>;
}

function QuotaMeasurements({ tool, names, credentialSource, available }: {
  tool: QuotaTool; names: string[]; credentialSource: QuotaCredentialSource; available: boolean;
}) {
  const { conn } = useConnection();
  const sourceLabel = credentialSource === "isolated" ? "isolated" : "vault";
  const revision = useResourceVersion("profiles");
  const [result, setResult] = useState<QuotaResponse>();
  const [requestRevision, setRequestRevision] = useState<number>();
  const [error, setError] = useState<ApiError>();
  const [busy, setBusy] = useState(false);
  const [canceled, setCanceled] = useState(false);
  const controller = useRef<AbortController | null>(null);
  const generation = useRef(0);
  useEffect(() => () => { generation.current += 1; controller.current?.abort(); }, []);
  useEffect(() => {
    if (requestRevision !== undefined && requestRevision !== resourceVersion("profiles")) controller.current?.abort();
  }, [requestRevision, revision]);

  async function refresh() {
    if (!conn || !available || busy || names.length === 0 || names.length > 32) return;
    const request = new AbortController();
    const currentGeneration = ++generation.current;
    const requestedRevision = resourceVersion("profiles");
    controller.current = request;
    setBusy(true);
    setCanceled(false);
    setError(undefined);
    setResult(undefined);
    setRequestRevision(requestedRevision);
    let timedOut = false;
    const timeout = setTimeout(() => { timedOut = true; request.abort(); }, 20_000);
    try {
      const data = await api.quota(conn, tool, names, credentialSource, request.signal);
      if (generation.current !== currentGeneration || !isCurrentConnection(conn)) return;
      if (requestedRevision !== resourceVersion("profiles")) return;
      if (request.signal.aborted) throw new Error("Quota request ended before acknowledgement.");
      setResult(data);
    } catch (cause) {
      if (generation.current !== currentGeneration || !isCurrentConnection(conn)) return;
      if (cause instanceof ApiError && cause.unauthorized) {
        rejectConnection(conn);
      } else if (requestedRevision !== resourceVersion("profiles")) {
        // A source event invalidates this read even before the coalesced UI update.
        return;
      } else if (request.signal.aborted && !timedOut) {
        setCanceled(true);
      } else {
        setError(cause instanceof ApiError ? cause : new ApiError(0, timedOut
          ? "Quota refresh timed out. Retry when the local API and provider are available."
          : "Quota could not be measured. Refresh to try again."));
      }
    } finally {
      clearTimeout(timeout);
      if (generation.current === currentGeneration) { controller.current = null; setBusy(false); }
    }
  }

  const stale = requestRevision !== undefined && requestRevision !== revision;
  const rows = !stale ? result?.results : undefined;
  return <div className="space-y-4 p-6">
    <div className="flex flex-wrap items-center gap-3">
      <button type="button" onClick={() => void refresh()} disabled={!available || busy || names.length === 0 || names.length > 32}
        className="rounded-lg bg-accent px-4 py-2 text-sm font-medium text-accent-foreground disabled:opacity-50">
        {busy ? "Measuring quota…" : "Refresh quota"}
      </button>
      {busy && <button type="button" onClick={() => controller.current?.abort()}
        className="rounded-lg border border-border px-4 py-2 text-sm">Cancel quota refresh</button>}
      <span className="text-xs text-muted">{names.length} {sourceLabel} account(s) selected · {credentialSource === "live" ? "one matching native login" : "up to 32 per request"}</span>
    </div>
    {names.length > 32 && <p role="status" className="text-sm text-muted">Choose one {sourceLabel} account to measure quota; this selection has more than 32 accounts.</p>}
    {available && names.length === 0 && <p className="text-sm text-muted">{credentialSource === "isolated"
      ? `Choose a stopped ${tool} isolated account. If none is listed, register an isolated account or finish its active session.`
      : credentialSource === "live"
      ? `Choose one saved ${tool} account to match against the current native login. Save a vault snapshot from Profiles if the account is missing.`
      : `No saved ${tool} accounts are available. Save a vault snapshot from Profiles to measure its subscription quota.`}</p>}
    <ErrorBanner error={error} />
    {canceled && <p role="status" className="text-sm text-muted">Quota refresh canceled. {credentialSource === "isolated" ? "Isolated" : "Saved"} logins are unchanged.</p>}
    {stale && <p role="status" className="rounded-lg bg-warning/10 px-4 py-3 text-sm">{credentialSource === "isolated" ? "Isolated account state" : credentialSource === "live" ? "Saved or native account state" : "Saved-account state"} changed after this request began. Refresh quota to measure the current credentials.</p>}
    {!rows && !busy && !stale && !error && names.length > 0 && !canceled && <p className="text-sm text-muted">Quota has not been measured. Refresh makes a read-only provider request for the selected {sourceLabel} accounts.</p>}
    {rows && <div className="overflow-x-auto"><table className="w-full text-left text-sm">
      <caption className="sr-only">Measured {sourceLabel} subscription quota</caption>
      <thead className="text-xs uppercase text-muted"><tr>
        <th scope="col" className="py-3 pr-4 font-medium">{credentialSource === "isolated" ? "Isolated account" : "Vault account"}</th>
        <th scope="col" className="py-3 pr-4 font-medium">Headroom</th>
        <th scope="col" className="py-3 pr-4 font-medium">Reported windows</th>
        {tool === "claude" && <th scope="col" className="py-3 pr-4 font-medium">Banked resets</th>}
        <th scope="col" className="py-3 font-medium">Observation</th>
      </tr></thead>
      <tbody className="divide-y divide-border">{rows.map((row) => <tr key={`${sourceLabel}/${tool}/${row.profile}`}>
        <th scope="row" className="py-4 pr-4 align-top font-medium">{tool}/{row.profile}<span className="block text-xs font-normal text-muted">{result?.credential_source === "isolated" ? "Registered isolated account" : result?.credential_source === "live" ? "Matching current native login" : "Saved vault snapshot"}</span></th>
        <td className="py-4 pr-4 align-top tabular-nums">{row.headroom_percent === undefined ? "Unknown" : `${row.headroom_percent}% remaining`}</td>
        <td className="py-4 pr-4 align-top">{row.windows.length === 0 ? "No measured windows" : <ul className="space-y-2">{row.windows.map((window, index) => <li key={index}>
          <p>{window.label}{window.model && window.model !== window.label ? ` (${window.model})` : ""}: {window.used_percent === undefined ? "Utilization unmeasured" : `${window.used_percent}% used`}</p>
          {window.resets_at && <p className="text-xs text-muted">Resets {new Date(window.resets_at).toLocaleString()}</p>}
        </li>)}</ul>}</td>
        {tool === "claude" && <td className="py-4 pr-4 align-top"><ResetCredits credits={row.reset_credits} /></td>}
        <td className="max-w-sm py-4 align-top"><p className="font-medium">{row.status === "ok" ? "Measured" : row.status === "degraded" ? "Incomplete measurement" : row.status === "changed" ? "Credential changed" : row.status === "unsupported" ? "Unsupported login" : "Unavailable"}</p>
          <p className="mt-1 text-xs text-muted">{row.message}</p><p className="mt-1 text-xs text-muted">Observed {new Date(row.checked_at).toLocaleString()}</p></td>
      </tr>)}</tbody>
    </table></div>}
  </div>;
}

function SubscriptionQuota() {
  const profiles = useApi("profiles", api.profiles);
  const isolated = useApi("profiles", api.isolatedProfiles);
  const [tool, setTool] = useState<QuotaTool>("claude");
  const [profile, setProfile] = useState("");
  const [credentialSource, setCredentialSource] = useState<QuotaCredentialSource>("saved");
  const isIsolated = credentialSource === "isolated";
  const isolatedRows = (isolated.data?.profiles ?? []).filter((row) => row.tool === tool && !row.name.startsWith("."))
    .sort((left, right) => left.name.localeCompare(right.name));
  const names = isIsolated ? isolatedRows.filter((row) => !row.locked).map((row) => row.name)
    : (profiles.data?.profiles ?? []).filter((row) => row.tool === tool && !row.system && !row.name.startsWith("."))
      .map((row) => row.name).sort();
  const selected = profile ? names.filter((name) => name === profile) : credentialSource !== "live" ? names : [];
  const inventory = isIsolated ? isolated : profiles;
  const available = isIsolated ? !!isolated.data?.available && !isolated.error : !!profiles.data && !profiles.error;
  const lockedCount = isolatedRows.filter((row) => row.locked).length;
  return <Panel title="Subscription quota">
    <div className="space-y-4 px-6 pt-6">
      <p className="text-sm text-muted">Measure Claude, Codex, Grok, Cursor, and Antigravity subscription limits from saved vault credentials or registered isolated accounts. For Claude, Codex, and Antigravity, you can also read a matching current native login after its owning CLI renews access. API-key and external-store quota are unavailable here.</p>
      <p className="text-xs text-muted">Headroom is the lowest remaining percentage across reported general and model limits. Results describe the observation time; quota can change as you work. Provider requests never activate or renew a login.</p>
      {isIsolated && <p className="text-xs text-muted">Read the current credential in a stopped isolated account without creating a vault snapshot. Vault accounts with the same name are separate logins. Finish the account&apos;s active session before measuring quota.</p>}
      {credentialSource === "live" && <p className="text-xs text-muted">The current login on the API host must match the selected saved account. If ownership cannot be proven, quota stays unavailable. A rotated Codex or Antigravity renewal token requires a fresh vault snapshot. This read never copies native credentials into the vault.</p>}
      {tool === "grok" && <p className="text-xs text-muted">Grok must be installed on the API host. The selected account must contain one native OAuth grant with more than 15 minutes of access-token validity. The quota probe cannot renew a login.</p>}
      {tool === "agy" && <p className="text-xs text-muted">Antigravity quota requires AGY 1.1.11 or newer on Linux, or 1.5.22 or newer on macOS, and a usable selected access token. Current native reads require a file-backed login; a keychain-owned file mirror is unavailable. Gemini and third-party model pools appear as separate windows.</p>}
      <div className="flex flex-wrap gap-4">
        <label className="text-sm">Quota provider<select aria-label="Quota provider" value={tool} onChange={(event) => {
          const nextTool = event.target.value as QuotaTool;
          setTool(nextTool); setProfile("");
          if (credentialSource === "live" && nextTool !== "claude" && nextTool !== "codex" && nextTool !== "agy") setCredentialSource("saved");
        }}
          className="mt-1 block h-10 rounded-lg border border-border bg-background px-3"><option value="claude">Claude</option><option value="codex">Codex</option>
          <option value="grok">Grok</option><option value="cursor">Cursor</option><option value="agy">Antigravity</option></select></label>
        <label className="text-sm">Credential source<select aria-label="Credential source" value={credentialSource}
          onChange={(event) => {
            const nextSource = event.target.value as QuotaCredentialSource;
            if ((nextSource === "isolated") !== isIsolated) setProfile("");
            setCredentialSource(nextSource);
          }}
          className="mt-1 block h-10 rounded-lg border border-border bg-background px-3">
          <option value="saved">Saved vault snapshot</option>
          <option value="isolated">Isolated account</option>
          <option value="live" disabled={tool !== "claude" && tool !== "codex" && tool !== "agy"}>Current native login (Claude / Codex / Antigravity)</option>
        </select></label>
        <label className="text-sm">{isIsolated ? "Isolated account" : "Vault account"}<select aria-label={isIsolated ? "Isolated account" : "Vault account"} value={profile} onChange={(event) => setProfile(event.target.value)}
          className="mt-1 block h-10 rounded-lg border border-border bg-background px-3"><option value="">{isIsolated ? `All stopped ${tool} accounts` : credentialSource === "live" ? "Choose one saved account" : `All saved ${tool} accounts`}</option>
          {isIsolated ? isolatedRows.map((row) => <option key={row.name} value={row.name} disabled={row.locked}>{row.name}{row.locked ? " (in use)" : ""}</option>)
            : names.map((name) => <option key={name} value={name}>{name}</option>)}
          {profile && !(isIsolated ? isolatedRows.some((row) => row.name === profile) : names.includes(profile)) && <option value={profile}>{profile} (unavailable)</option>}
        </select></label>
      </div>
      {isIsolated && lockedCount > 0 && <p className="text-xs text-muted">{lockedCount} isolated account(s) are in use and excluded from quota requests.</p>}
      <ErrorBanner error={inventory.error} stale={!!inventory.data} />
      {!inventory.data && inventory.loading && <Loading />}
      {isIsolated && isolated.data && !isolated.data.available && <p role="status" className="text-sm text-muted">The isolated account store is unavailable on the API host.</p>}
    </div>
    <QuotaMeasurements key={JSON.stringify([tool, credentialSource, selected])} tool={tool} names={selected}
      credentialSource={credentialSource} available={available} />
  </Panel>;
}

function Usage() {
  const [period, setPeriod] = useState<Period>("24h");
  const [provider, setProvider] = useState("");
  const fetchUsage = useCallback((conn: Connection, signal: AbortSignal) => api.usage(conn, period, signal), [period]);
  const usage = useApi("usage", fetchUsage);
  const entries = usage.data?.usage ?? [];
  const providers = Array.from(new Set(entries.map((entry) => entry.tool))).sort();
  const shown = entries.filter((entry) => !provider || entry.tool === provider);

  return <div className="space-y-6">
    <PageHeader title="Usage" subtitle="Subscription quota and recorded CAAM activity"
      action={<RefreshButton loading={usage.loading} reload={usage.reload} />} />
    <SubscriptionQuota />
    <p className="text-sm text-muted">The activity history below counts full session duration when completion is recorded, so a session may have begun before the selected interval. It does not track provider API calls or quota consumption; the explicit subscription measurements above show the provider&apos;s current limits.</p>
    <div className="flex flex-wrap gap-4">
      <label className="text-sm">Activity period
        <select aria-label="Activity period" value={period} onChange={(event) => setPeriod(event.target.value as Period)}
          className="mt-1 block h-10 rounded-lg border border-border bg-background px-3">
          <option value="1h">Last hour</option><option value="24h">Last 24 hours</option>
          <option value="7d">Last 7 days</option><option value="30d">Last 30 days</option>
        </select>
      </label>
      <label className="text-sm">Provider filter
        <select aria-label="Provider filter" value={provider} onChange={(event) => setProvider(event.target.value)}
          className="mt-1 block h-10 rounded-lg border border-border bg-background px-3">
          <option value="">All providers</option>{providers.map((entry) => <option key={entry} value={entry}>{entry}</option>)}
          {provider && !providers.includes(provider) && <option value={provider}>{provider}</option>}
        </select>
      </label>
    </div>
    <ErrorBanner error={usage.error} stale={!!usage.data} />
    {usage.data?.available && <p className="text-xs text-muted">{new Date(usage.data.since).toLocaleString()} – {new Date(usage.data.until).toLocaleString()}</p>}
    <Panel title="Recorded activity totals">
      {!usage.data ? (usage.loading ? <Loading /> : <EmptyState>Recorded activity could not be loaded.</EmptyState>)
        : !usage.data.available ? <EmptyState>Activity database unavailable. Recorded usage cannot be measured right now.</EmptyState>
        : shown.length === 0 ? <EmptyState>No CAAM activity recorded in this period{provider ? ` for ${provider}` : ""}.</EmptyState>
        : <div className="overflow-x-auto"><table className="w-full text-left text-sm">
          <caption className="sr-only">Recorded CAAM activity</caption>
          <thead className="text-xs uppercase text-muted"><tr>
            <th scope="col" className="px-6 py-3 font-medium">Profile</th><th scope="col" className="px-6 py-3 font-medium">Activations</th>
            <th scope="col" className="px-6 py-3 font-medium">Errors</th><th scope="col" className="px-6 py-3 font-medium">Completed session time</th>
            <th scope="col" className="px-6 py-3 font-medium">Last activity</th>
          </tr></thead>
          <tbody className="divide-y divide-border">{shown.map((entry) => <tr key={`${entry.tool}/${entry.profile}`}>
            <th scope="row" className="px-6 py-3 font-medium">{entry.tool}/{entry.profile}</th>
            <td className="px-6 py-3 tabular-nums">{entry.activations}</td><td className="px-6 py-3 tabular-nums">{entry.error_count}</td>
            <td className="px-6 py-3 tabular-nums">{activeTime(entry.active_seconds)}</td>
            <td className="px-6 py-3 text-muted">{timeAgo(entry.last_activity) || "Not recorded"}</td>
          </tr>)}</tbody>
        </table></div>}
    </Panel>
  </div>;
}

export default function UsagePage() {
  return <DashboardLayout><Usage /></DashboardLayout>;
}
