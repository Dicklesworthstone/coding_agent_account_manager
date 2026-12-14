"use client";

import { Save } from "lucide-react";
import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useRef, useState } from "react";
import { DashboardLayout } from "@/components";
import { EmptyState, ErrorBanner, Loading, PageHeader, Panel, RefreshButton, StatusChip } from "@/components/ui";
import { ApiError, api, claudeOwnership, type IsolatedProfileInfo, type ProfileInfo } from "@/lib/api";
import { isCurrentConnection, rejectConnection, useApi, useConnection } from "@/lib/connection";
import { OpenCodePanel } from "./opencode";

interface Notice {
  tone: "good" | "bad";
  text: string;
  details?: string[];
}

function matches(profile: Pick<ProfileInfo, "tool" | "name" | "description" | "tags" | "identity">, query: string): boolean {
  const needle = query.trim().toLowerCase();
  return [profile.tool, profile.name, profile.description, ...(profile.tags ?? []), profile.identity?.email, profile.identity?.account_id,
    profile.identity?.organization, profile.identity?.organization_id, profile.identity?.plan_type]
    .filter(Boolean).some((field) => field!.toLowerCase().includes(needle));
}

type ProfileAction =
  | { kind: "activate"; tool: string; name: string }
  | { kind: "backup"; tool: string; name: string; overwrite: boolean }
  | { kind: "isolated"; source: IsolatedProfileInfo; name: string };

function isolatedKey(profile: IsolatedProfileInfo): string {
  return `${profile.source}/${profile.tool}/${profile.name}`;
}

function Profiles() {
  const { conn } = useConnection();
  const profiles = useApi("profiles", api.profiles);
  // Both inventories change with the profiles resource, but retain distinct
  // responses and actions. A same-named vault login is never an isolated source.
  const isolated = useApi("profiles", api.isolatedProfiles);
  const openCode = useApi("profiles", api.openCodeProfiles);
  const status = useApi("status", api.status);
  const params = useSearchParams();
  const fromSearch = params.get("q") ?? "";
  const [filter, setFilter] = useState({ fromSearch, text: fromSearch });
  const query = filter.fromSearch === fromSearch ? filter.text : fromSearch;
  const [provider, setProvider] = useState("");
  const [tag, setTag] = useState("");
  const [showSystem, setShowSystem] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [notice, setNotice] = useState<Notice | null>(null);
  const [backupTool, setBackupTool] = useState("");
  const [backupName, setBackupName] = useState("");
  const [replaceBackup, setReplaceBackup] = useState(false);
  const [snapshotKey, setSnapshotKey] = useState("");
  const [snapshotName, setSnapshotName] = useState("");
  const actionController = useRef<AbortController | null>(null);
  const actionGeneration = useRef(0);

  useEffect(() => () => {
    actionGeneration.current += 1;
    actionController.current?.abort();
  }, []);

  const saved = profiles.data?.profiles ?? [];
  const isolatedProfiles = isolated.data?.profiles ?? [];
  const all = saved.filter((profile) => showSystem || !profile.system);
  const providerProfiles = all.filter((profile) => !provider || profile.tool === provider);
  const tags = Array.from(new Set([...providerProfiles, ...isolatedProfiles.filter((profile) => !provider || profile.tool === provider)]
    .flatMap((profile) => profile.tags ?? []))).sort();
  const shown = providerProfiles.filter((profile) => (!tag || profile.tags?.includes(tag)) && matches(profile, query));
  const shownIsolated = isolatedProfiles.filter((profile) => (!provider || profile.tool === provider) &&
    (!tag || profile.tags?.includes(tag)) && matches(profile, query));
  const snapshotSource = isolatedProfiles.find((profile) => isolatedKey(profile) === snapshotKey);
  const snapshotExists = snapshotSource && saved.some((profile) => profile.tool === snapshotSource.tool && profile.name === snapshotName.trim());
  const providers = Array.from(new Set([...(status.data?.tools.map((entry) => entry.tool) ?? []), ...saved.map((profile) => profile.tool),
    ...isolatedProfiles.map((profile) => profile.tool)])).sort();
  const loggedInTools = (status.data?.tools ?? []).filter((entry) => entry.logged_in).map((entry) => entry.tool);
  const tool = loggedInTools.includes(backupTool) ? backupTool : loggedInTools[0] || "";
  const existing = saved.find((profile) => profile.tool === tool && profile.name === backupName.trim());
  const actionsAvailable = !!conn && !!profiles.data && !profiles.error && !busy;
  const backupAvailable = actionsAvailable && !!status.data && !status.error && !!tool && !!backupName.trim() &&
    !existing?.system && (!existing || replaceBackup);
  const isolatedAvailable = actionsAvailable && !!isolated.data?.available && !isolated.error;
  const snapshotAvailable = isolatedAvailable && !!snapshotSource?.snapshot_available && !!snapshotName.trim() && !snapshotExists;

  async function perform(action: ProfileAction) {
    if (!conn || actionController.current) return;
    const { kind, name } = action;
    const targetTool = kind === "isolated" ? action.source.tool : action.tool;
    const generation = ++actionGeneration.current;
    const controller = new AbortController();
    actionController.current = controller;
    const timeout = setTimeout(() => controller.abort(), 10_000);
    setBusy(kind === "backup" ? "backup" : kind === "isolated" ? isolatedKey(action.source) : `vault/${targetTool}/${name}`);
    setNotice(null);
    try {
      const result = kind === "activate"
        ? await api.activate(conn, targetTool, name, controller.signal)
        : kind === "backup"
          ? await api.backup(conn, targetTool, name, action.overwrite, controller.signal)
          : await api.backupIsolated(conn, action.source, name, controller.signal);
      if (generation !== actionGeneration.current || !isCurrentConnection(conn)) return;
      if (controller.signal.aborted) throw new Error("Acknowledgement arrived after the request timed out.");
      if (!result.success) {
        setNotice({ tone: "bad", text: result.message || "CAAM did not complete the operation. No success was reported.", details: result.warnings });
        if ("published" in result && result.published) { profiles.reload(); isolated.reload(); }
        return;
      }
      const previous = "auto_backup" in result && typeof result.auto_backup === "string"
        ? [`The previous login was saved as ${result.auto_backup}.`] : [];
      setNotice({
        tone: "good",
        text: result.message || (kind === "activate" ? `${targetTool} now uses ${name}`
          : kind === "backup" ? `Saved the current ${targetTool} login as ${name}`
            : `Saved isolated ${targetTool}/${action.source.name} to vault ${targetTool}/${name}`),
        details: [...previous, ...(result.warnings ?? [])],
      });
      if (kind === "backup") { setBackupName(""); setReplaceBackup(false); }
      if (kind === "isolated") { setSnapshotKey(""); setSnapshotName(""); isolated.reload(); }
      profiles.reload();
      status.reload();
    } catch (error) {
      if (generation !== actionGeneration.current || !isCurrentConnection(conn)) return;
      if (error instanceof ApiError && error.unauthorized) {
        rejectConnection(conn);
      } else {
        setNotice({ tone: "bad", text: error instanceof ApiError && error.status >= 400
          ? error.message
          : "No confirmed result was received. The operation may have completed; refresh to check before trying again." });
      }
    } finally {
      clearTimeout(timeout);
      if (generation === actionGeneration.current) {
        actionController.current = null;
        setBusy(null);
      }
    }
  }

  function activate(profile: ProfileInfo) {
    if (!actionsAvailable || profile.active || profile.system) return;
    const owner = profile.tool === "claude" ? `\n${claudeOwnership(profile.identity)}\n` : "";
    const target = profile.tool === "opencode" ? "the legacy OpenCode auth.json file" : profile.tool;
    if (!window.confirm(`Switch ${target} to profile "${profile.name}" on this machine? ${owner}CAAM will preserve the previous live credentials according to your safety settings.`)) return;
    void perform({ kind: "activate", tool: profile.tool, name: profile.name });
  }

  function backup(event: React.FormEvent) {
    event.preventDefault();
    if (!backupAvailable) return;
    const name = backupName.trim();
    const overwrite = !!existing && replaceBackup;
    const replacement = overwrite ? " This replaces the credentials already saved under that name." : "";
    const login = tool === "opencode" ? "the legacy OpenCode auth.json file" : `the current live ${tool} login`;
    if (!window.confirm(`Copy ${login} into the saved snapshot ${tool}/${name}?${replacement}`)) return;
    void perform({ kind: "backup", tool, name, overwrite });
  }

  function saveIsolated(event: React.FormEvent) {
    event.preventDefault();
    if (!snapshotAvailable || !snapshotSource) return;
    const name = snapshotName.trim();
    if (!window.confirm(`Save the stopped isolated ${snapshotSource.tool}/${snapshotSource.name} login to a new vault snapshot ${snapshotSource.tool}/${name}? The live login will not change. Keep the isolated session stopped while using its vault copy: refreshing either OAuth copy can invalidate the other.`)) return;
    void perform({ kind: "isolated", source: snapshotSource, name });
  }

  return <div className="space-y-6">
    <PageHeader title="Profiles" subtitle="Vault snapshots and isolated accounts"
      action={<RefreshButton loading={profiles.loading || status.loading || isolated.loading || openCode.loading}
        reload={() => { profiles.reload(); status.reload(); isolated.reload(); openCode.reload(); }} />} />
    <ErrorBanner error={profiles.error} stale={!!profiles.data} />
    <ErrorBanner error={status.error} stale={!!status.data} />
    {notice && <div role={notice.tone === "good" ? "status" : "alert"}
      className={`rounded-lg px-4 py-3 text-sm ${notice.tone === "good" ? "bg-success/10 text-success" : "bg-danger/10 text-danger"}`}>
      <p>{notice.text}</p>
      {notice.details?.map((detail, index) => <p key={index} className="mt-1 opacity-80">{detail}</p>)}
    </div>}
    <div className="flex flex-wrap items-end gap-4">
      <label className="min-w-48 flex-1 text-sm">Filter profiles
        <input type="search" value={query} onChange={(event) => setFilter({ fromSearch, text: event.target.value })}
          placeholder="Search names, account details, tags, or descriptions" aria-label="Filter profiles"
          className="mt-1 h-10 w-full rounded-lg border border-border bg-background px-3 text-sm" />
      </label>
      <label className="text-sm">Provider filter
        <select aria-label="Provider filter" value={provider} onChange={(event) => { setProvider(event.target.value); setTag(""); }}
          className="mt-1 block h-10 rounded-lg border border-border bg-background px-3">
          <option value="">All providers</option>{providers.map((entry) => <option key={entry} value={entry}>{entry}</option>)}
        </select>
      </label>
      {(tags.length > 0 || tag) && <label className="text-sm">Tag filter
        <select aria-label="Tag filter" value={tag} onChange={(event) => setTag(event.target.value)}
          className="mt-1 block h-10 rounded-lg border border-border bg-background px-3 text-sm">
          <option value="">All tags</option>{tags.map((name) => <option key={name} value={name}>{name}</option>)}
          {tag && !tags.includes(tag) && <option value={tag}>{tag}</option>}
        </select>
      </label>}
      <label className="flex items-center gap-2 py-2 text-sm"><input type="checkbox" checked={showSystem}
        onChange={(event) => setShowSystem(event.target.checked)} />Show recovery snapshots</label>
    </div>
    <Panel title={profiles.data ? `${shown.length} of ${all.length} profiles` : "Profiles"}>
      {!profiles.data ? (profiles.loading ? <Loading /> : <EmptyState>Saved profiles are unavailable. Refresh to try again.</EmptyState>)
        : shown.length === 0 ? <EmptyState>{all.length === 0
          ? <>No saved profiles yet. Log in to a tool, then save the login below or with <code className="font-mono">caam backup &lt;tool&gt; &lt;name&gt;</code>.</>
          : "No profiles match the filter."}</EmptyState>
        : <div className="overflow-x-auto"><table className="w-full text-left text-sm">
          <caption className="sr-only">Saved profiles</caption>
          <thead className="text-xs uppercase text-muted"><tr>
            <th scope="col" className="px-6 py-3 font-medium">Tool</th><th scope="col" className="px-6 py-3 font-medium">Profile</th>
            <th scope="col" className="px-6 py-3 font-medium">Account</th><th scope="col" className="px-6 py-3 font-medium">Health</th>
            <th scope="col" className="px-6 py-3">Action</th>
          </tr></thead>
          <tbody className="divide-y divide-border">{shown.map((profile) => {
            const key = `vault/${profile.tool}/${profile.name}`;
            return <tr key={key}>
              <td className="px-6 py-3 capitalize">{profile.tool}
                {profile.tool === "opencode" && <p className="text-xs normal-case text-muted">Legacy auth.json</p>}
              </td>
              <td className="px-6 py-3 font-medium">{profile.name}{profile.system && <p className="text-xs text-muted">Recovery snapshot</p>}
                {profile.description && <p className="mt-1 max-w-sm break-words text-xs font-normal text-muted">{profile.description}</p>}
                {!!profile.tags?.length && <ul aria-label="Tags" className="mt-1 flex flex-wrap gap-1 text-xs font-normal text-muted">
                  {Array.from(new Set(profile.tags)).map((name) => <li key={name} className="rounded bg-surface-muted px-1.5 py-0.5">{name}</li>)}
                </ul>}
              </td>
              <td className="px-6 py-3 text-muted">{profile.tool === "claude" ? <>
                {[profile.identity?.email, profile.identity?.plan_type].filter(Boolean).join(" · ")}
                <p className="break-words text-xs">{claudeOwnership(profile.identity)}</p>
              </> : [profile.identity?.email || profile.identity?.account_id, profile.identity?.organization, profile.identity?.plan_type].filter(Boolean).join(" · ") || "Identity unavailable"}</td>
              <td className="px-6 py-3"><StatusChip status={profile.health?.status} />
                {profile.health?.cooldown_remaining && <p className="mt-1 text-xs text-warning">Cooldown: {profile.health.cooldown_remaining}</p>}
                {profile.health?.expires_at && <p className="mt-1 text-xs text-muted">Expires {new Date(profile.health.expires_at).toLocaleString()}</p>}
                {profile.health?.recommendation && <p className="mt-1 text-xs text-muted">{profile.health.recommendation}</p>}
              </td>
              <td className="px-6 py-3 text-right">{profile.active ? <span className="text-xs font-medium text-accent">active</span>
                : <button type="button" onClick={() => activate(profile)} disabled={!actionsAvailable || profile.system}
                  aria-label={`Activate ${profile.tool} profile ${profile.name}`}
                  className="rounded-lg border border-border px-3 py-1 text-xs font-medium hover:border-accent hover:text-accent disabled:opacity-50">
                  {profile.system ? "Recovery only" : busy === key ? "Activating…" : "Activate"}
                </button>}
              </td>
            </tr>;
          })}</tbody>
        </table></div>}
    </Panel>
    <Panel title="Isolated profiles">
      <div className="space-y-3 px-6 py-4">
        <p className="text-sm text-muted">Claude, Codex, Gemini, Antigravity, Grok, and Cursor accounts created by setup, auth import, or profile add appear here. These registrations run in their own directories. Saving a snapshot copies the selected isolated login into a new vault entry so you can activate it later.</p>
        <p className="text-xs text-muted">This inventory shows registrations; saving checks the selected credentials. Stop the isolated session first and choose a new vault name. Cursor snapshots require file-backed credentials; native keychain logins are not copied. Other providers remain CLI workflows.</p>
        <ErrorBanner error={isolated.error} stale={!!isolated.data} />
      </div>
      {!isolated.data ? (isolated.loading ? <Loading /> : <EmptyState>Isolated profiles are unavailable. Refresh to try again.</EmptyState>)
        : !isolated.data.available ? <EmptyState>The isolated profile store is unavailable.</EmptyState>
        : shownIsolated.length === 0 ? <EmptyState>{isolatedProfiles.length === 0
          ? "No isolated Claude, Codex, Gemini, Antigravity, Grok, or Cursor profiles are registered. Use caam setup or caam auth import to add one."
          : "No isolated profiles match the filter."}</EmptyState>
        : <div className="overflow-x-auto"><table className="w-full text-left text-sm">
          <caption className="sr-only">Isolated profiles</caption>
          <thead className="text-xs uppercase text-muted"><tr>
            <th scope="col" className="px-6 py-3 font-medium">Tool</th><th scope="col" className="px-6 py-3 font-medium">Isolated profile</th>
            <th scope="col" className="px-6 py-3 font-medium">Snapshot availability</th><th scope="col" className="px-6 py-3">Action</th>
          </tr></thead>
          <tbody className="divide-y divide-border">{shownIsolated.map((profile) => <tr key={isolatedKey(profile)}>
            <td className="px-6 py-3 capitalize">{profile.tool}</td>
            <th scope="row" className="px-6 py-3 font-medium">{profile.name}
              {profile.description && <p className="mt-1 max-w-sm break-words text-xs font-normal text-muted">{profile.description}</p>}
              {!!profile.tags?.length && <p className="mt-1 text-xs font-normal text-muted">{profile.tags.join(" · ")}</p>}
            </th>
            <td className="max-w-md px-6 py-3 text-muted">{profile.snapshot_reason || "No session lock observed. The saved credential will be checked before publication."}</td>
            <td className="px-6 py-3 text-right"><button type="button"
              disabled={!isolatedAvailable || !profile.snapshot_available}
              aria-label={`Prepare snapshot of isolated ${profile.tool} profile ${profile.name}`}
              onClick={() => { setSnapshotKey(isolatedKey(profile)); setSnapshotName(profile.name); }}
              className="rounded-lg border border-border px-3 py-1 text-xs font-medium hover:border-accent hover:text-accent disabled:opacity-50">
              {busy === isolatedKey(profile) ? "Saving…" : "Save snapshot"}
            </button></td>
          </tr>)}</tbody>
        </table></div>}
      {snapshotSource && <form onSubmit={saveIsolated} className="space-y-3 border-t border-border px-6 py-4">
        <p className="text-sm">Source: <strong>isolated {snapshotSource.tool}/{snapshotSource.name}</strong></p>
        <div className="flex flex-wrap items-end gap-3">
          <label className="text-sm font-medium">New vault snapshot name
            <input value={snapshotName} maxLength={128} required disabled={!isolatedAvailable}
              onChange={(event) => setSnapshotName(event.target.value)}
              className="mt-1 block h-10 rounded-lg border border-border bg-background px-3 text-sm" />
          </label>
          <button type="submit" disabled={!snapshotAvailable}
            className="h-10 rounded-lg bg-accent px-4 text-sm font-medium text-accent-foreground disabled:opacity-50">
            {busy === isolatedKey(snapshotSource) ? "Saving…" : "Save isolated snapshot"}
          </button>
          <button type="button" disabled={!!busy} onClick={() => { setSnapshotKey(""); setSnapshotName(""); }}
            className="h-10 rounded-lg border border-border px-4 text-sm disabled:opacity-50">Cancel snapshot</button>
        </div>
        {snapshotExists && <p className="text-sm text-warning">Vault snapshot {snapshotSource.tool}/{snapshotName.trim()} already exists. Choose a new name; isolated snapshots never overwrite saved logins.</p>}
        {!snapshotSource.snapshot_available && <p className="text-sm text-warning">{snapshotSource.snapshot_reason || "This source is unavailable."}</p>}
      </form>}
    </Panel>
    <OpenCodePanel registrations={openCode} />
    <Panel title="Save the current login">
      <p className="px-6 pt-4 text-sm text-muted">Copy the selected tool&apos;s current live login into a named saved snapshot. Use a new name unless you intend to replace its saved credentials.</p>
      <form onSubmit={backup} className="space-y-4 px-6 py-4">
        <div className="flex flex-wrap items-end gap-4">
          <label className="text-sm font-medium">Tool
            <select value={tool} onChange={(event) => { setBackupTool(event.target.value); setReplaceBackup(false); }}
              disabled={!actionsAvailable || !!status.error} className="mt-1 block h-10 rounded-lg border border-border bg-background px-3 text-sm">
              {loggedInTools.length === 0 && <option value="">no tool logged in</option>}
              {loggedInTools.map((entry) => <option key={entry} value={entry}>{entry === "opencode" ? "OpenCode (legacy auth.json)" : entry}</option>)}
            </select>
          </label>
          <label className="text-sm font-medium">Profile name
            <input value={backupName} maxLength={128} disabled={!actionsAvailable} required
              onChange={(event) => { setBackupName(event.target.value); setReplaceBackup(false); }}
              placeholder="work" className="mt-1 block h-10 rounded-lg border border-border bg-background px-3 text-sm" />
          </label>
          <button type="submit" disabled={!backupAvailable}
            className="flex h-10 items-center gap-2 rounded-lg bg-accent px-4 text-sm font-medium text-accent-foreground disabled:opacity-50">
            <Save className="h-4 w-4" aria-hidden="true" />{busy === "backup" ? "Saving…" : existing ? "Replace snapshot" : "Save"}
          </button>
        </div>
        {existing?.system ? <p className="text-sm text-warning">Choose a new name. Recovery snapshots cannot be replaced here.</p>
          : existing && <label className="flex items-start gap-2 text-sm text-warning">
            <input type="checkbox" className="mt-1" checked={replaceBackup} onChange={(event) => setReplaceBackup(event.target.checked)} />
            Replace the existing snapshot {tool}/{backupName.trim()} with the current live login.
          </label>}
      </form>
    </Panel>
  </div>;
}

export default function ProfilesPage() {
  return <DashboardLayout><Suspense fallback={<Loading />}><Profiles /></Suspense></DashboardLayout>;
}
