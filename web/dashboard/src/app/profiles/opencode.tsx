"use client";

import { useEffect, useRef, useState } from "react";
import { EmptyState, Panel, StatusChip } from "@/components/ui";
import { ApiError, api, type OpenCodeAccount, type OpenCodeChange, type OpenCodeInventory, type OpenCodeProfile } from "@/lib/api";
import { isCurrentConnection, rejectConnection, useConnection, type ApiState } from "@/lib/connection";

const methods = { key: "API key", oauth: "OAuth", env: "Environment", external: "External" };
type Source = OpenCodeChange["source"];
const location = (source: Source, name?: string) => source === "native" ? "Native database" : `Isolated profile ${name}`;

// Registration reads are passive. Only the button below may start OpenCode,
// including after reconnects, profile changes, failures and live updates.
export function OpenCodePanel({ registrations }: { registrations: ApiState<OpenCodeProfile[]> }) {
  const [name, setName] = useState("");
  const scopes = registrations.data ?? [];
  const current = scopes.find((profile) => profile.name === name);
  const blocked = !!name && (!current || current.locked || !!registrations.error);
  const [writing, setWriting] = useState(false);

  return <Panel title="OpenCode V2 accounts">
    <div className="space-y-3 px-6 py-4 text-sm">
      <p className="text-muted">Manage each integration in the native database. Choose a stopped isolated profile to compare or copy its login. OpenCode vault snapshots cover legacy auth.json files only.</p>
      <label className="block font-medium">OpenCode account sources
        <select className="mt-1 block h-10 max-w-full rounded-lg border border-border bg-background px-3"
          disabled={writing} value={name} onChange={(event) => setName(event.target.value)}>
          <option value="">Native only</option>
          {scopes.map((profile) => <option key={profile.name} value={profile.name} disabled={profile.locked || !!registrations.error}>
            Native + {profile.name}{profile.locked ? " (locked)" : ""}
          </option>)}
          {name && !current && <option value={name} disabled>{name} (unavailable)</option>}
        </select>
      </label>
      {registrations.error ? <p className="text-warning">Isolated OpenCode profiles are unavailable. Refresh the Profiles page to check again.</p>
        : !registrations.loading && !scopes.length && <p className="text-muted">Register an isolated OpenCode profile to enable transfers.</p>}
      {blocked && !writing && <p role="alert" className="text-warning">The selected profile is unavailable or locked. Stop its session and refresh before loading accounts.</p>}
    </div>
    <AccountSession key={name} profile={name || undefined} blocked={blocked} setWriting={setWriting} refresh={registrations.reload} />
  </Panel>;
}

function AccountSession({ profile, blocked, setWriting, refresh }: {
  profile?: string;
  blocked: boolean;
  setWriting: (writing: boolean) => void;
  refresh: () => void;
}) {
  const { conn } = useConnection();
  const [inventory, setInventory] = useState<OpenCodeInventory>();
  const [pending, setPending] = useState<"list" | "change">();
  const [notice, setNotice] = useState<{ error: boolean; text: string }>();
  const active = useRef<AbortController | null>(null);
  useEffect(() => () => {
    active.current?.abort();
    active.current = null;
  }, []);

  async function execute(change?: OpenCodeChange) {
    if (!conn || !isCurrentConnection(conn) || blocked || active.current) return;
    const controller = new AbortController();
    active.current = controller;
    // The server allows two minutes for a multi-step standalone transfer.
    const timeout = setTimeout(() => controller.abort(), 130_000);
    const current = () => active.current === controller && isCurrentConnection(conn);
    setPending(change ? "change" : "list");
    setWriting(!!change);
    setNotice(undefined);
    // A lost acknowledgement can still mean a completed mutation. Consume the
    // revision before dispatch and always require a new read before retrying.
    setInventory(undefined);
    try {
      if (change) {
        await api.openCodeChange(conn, change, controller.signal);
        if (!current()) return;
        controller.signal.throwIfAborted();
        const destination = change.action === "switch" ? change.source : change.action === "capture" ? "isolated" : "native";
        setNotice({ error: false, text: `${location(destination, profile)} now uses ${change.id} for ${change.integration}. Load accounts to check the latest selections.` });
      } else {
        const result = await api.openCodeList(conn, profile, controller.signal);
        if (!current()) return;
        controller.signal.throwIfAborted();
        setInventory(result);
      }
    } catch (error) {
      if (!current()) return;
      if (error instanceof ApiError && error.unauthorized) {
        rejectConnection(conn);
        return;
      }
      setNotice({ error: true, text: change
        ? "OpenCode could not confirm this change. The destination may have changed. Load accounts and check both selections before retrying."
        : "Could not load OpenCode accounts. Check that OpenCode V2 is installed and the selected sessions are stopped." });
    } finally {
      clearTimeout(timeout);
      if (current()) {
        active.current = null;
        setPending(undefined);
        setWriting(false);
        // A passive refresh may have observed our own short-lived lease.
        if (profile) refresh();
      }
    }
  }

  function confirmChange(change: OpenCodeChange) {
    const source = location(change.source, profile);
    const target = location(change.source === "native" ? "isolated" : "native", profile);
    const prompt = change.action === "switch"
      ? `Switch ${change.integration} to ${change.id} in ${source}?`
      : `Copy ${change.id} for ${change.integration} from ${source} to ${target} and make it active there? Stop both sessions first. The two copies share one login. Renewing either OAuth copy can invalidate the other.`;
    if (window.confirm(prompt)) void execute(change);
  }

  return <>
    <div className="space-y-3 px-6 pb-4 text-sm">
      <div className="flex flex-wrap items-center gap-3">
        <button type="button" disabled={blocked || !!pending} onClick={() => void execute()}
          className="rounded-lg bg-accent px-4 py-2 font-medium text-accent-foreground disabled:opacity-50">
          {pending === "list" ? "Loading accounts…" : pending ? "Applying change…" : "Load OpenCode accounts"}
        </button>
        <span className="text-xs text-muted">Loading runs the installed OpenCode CLI in standalone mode.</span>
      </div>
      {notice && <p role={notice.error ? "alert" : "status"} className={notice.error ? "text-danger" : "text-success"}>{notice.text}</p>}
    </div>
    {inventory && !blocked && <>
      <Accounts source="native" inventory={inventory} change={confirmChange} />
      {profile && <Accounts source="isolated" inventory={inventory} change={confirmChange} />}
    </>}
  </>;
}

function Accounts({ source, inventory, change }: {
  source: Source;
  inventory: OpenCodeInventory;
  change: (change: OpenCodeChange) => void;
}) {
  const { profile, revision } = inventory;
  const accounts = inventory[source];
  const title = location(source, profile);
  const shared = new Set(accounts.filter((row) => row.shared).map((row) => row.integration));
  const other = source === "native" ? inventory.isolated : inventory.native;
  const unavailable = new Set(other.filter((row) => row.shared || (row.active && row.needs_auth)).map((row) => row.integration));

  function actionFor(row: OpenCodeAccount) {
    const { integration, id, method } = row;
    if (shared.has(integration)) return "Shared sign-in";
    if (row.needs_auth) return "Login required";
    if (!id) return "Environment managed";
    if (row.active && method === "external") return "Externally managed";
    if (row.active && !profile) return "Selected";
    if (row.active && unavailable.has(integration)) return "Destination unavailable";
    const action = !row.active ? "switch" : source === "native" ? "capture" : "activate";
    const label = action === "switch" ? "Switch" : action === "capture" ? "Capture in profile" : "Activate on host";
    return <button type="button" onClick={() => change({ action, profile, source, integration, id, revision })}
      aria-label={`${label} · ${title} · ${integration} · ${id}`}
      className="rounded-lg border border-border px-3 py-1 font-medium text-foreground hover:border-accent hover:text-accent">{label}</button>;
  }

  return <div className="overflow-x-auto border-t border-border">
    <h3 className="px-6 pt-4 text-sm font-semibold">{title}</h3>
    {accounts.length === 0 ? <EmptyState>No connected integrations in this database.</EmptyState>
      : <table className="w-full text-left text-sm" aria-label={`OpenCode · ${title}`}>
        <thead className="text-xs uppercase text-muted"><tr>
          {["Integration", "Credential ID", "Method", "Selection", "Action"].map((heading) =>
            <th key={heading} scope="col" className="px-6 py-3 font-medium">{heading}</th>)}
        </tr></thead>
        <tbody className="divide-y divide-border">{accounts.map((row, index) => <tr key={`${row.integration}/${row.id ?? index}`}>
          <th scope="row" className="max-w-56 break-all px-6 py-3 font-medium">{row.integration}</th>
          <td className="max-w-72 break-all px-6 py-3 font-mono text-xs">{row.id ?? "—"}</td>
          <td className="px-6 py-3 text-muted">{methods[row.method]}</td>
          <td className="px-6 py-3"><StatusChip status={row.needs_auth ? "warning" : row.active ? "healthy" : undefined}
            label={row.active ? "Active" : "Inactive"} /></td>
          <td className="px-6 py-3 text-xs text-muted">{actionFor(row)}</td>
        </tr>)}</tbody>
      </table>}
  </div>;
}
