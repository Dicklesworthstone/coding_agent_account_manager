// The dashboard only talks to the CAAM instance on the browser's own machine.
// Tokens belong to a connection in memory; callers must never persist them.
export const DEFAULT_API_BASE = "http://127.0.0.1:7892";

export interface Connection {
  baseUrl: string;
  token: string;
}

export const API_RESOURCES = ["status", "profiles", "usage", "activity", "coordinators"] as const;
export type ApiResource = typeof API_RESOURCES[number];

interface EventStreamCallbacks {
  onOpen: () => void;
  onActivity: () => void;
  onInvalidate: (resources: readonly ApiResource[]) => void;
}

export interface Identity {
  email?: string;
  organization?: string;
  organization_id?: string;
  identity_verified?: boolean;
  plan_type?: string;
  account_id?: string;
  expires_at?: string;
  provider?: string;
}

/** Claude binds a grant to both an account and an organization. Older API
 * responses may contain descriptive labels without this proof. */
export function claudeOwnership(identity?: Identity): string {
  if (!identity?.account_id && !identity?.organization && !identity?.organization_id && !identity?.email) {
    return "Account ownership unavailable";
  }
  const verified = identity.identity_verified === true && identity.account_id && identity.organization_id;
  const organization = [identity.organization, identity.organization_id].filter(Boolean).join(" · ");
  return [
    verified ? "Verified ownership" : "Unverified ownership",
    identity.account_id && `Account ${identity.account_id}`,
    organization && `Organization ${organization}`,
  ].filter(Boolean).join(" · ");
}

export interface HealthStatus {
  status: "healthy" | "warning" | "critical" | "unknown" | string;
  expires_at?: string;
  error_count?: number;
  cooldown_remaining?: string;
  renewable?: boolean;
  recommendation?: string;
  refresh_due?: boolean | null;
  launch_usable?: boolean | null;
  login_required?: boolean | null;
}

export interface ToolStatus {
  tool: string;
  logged_in: boolean;
  active_profile?: string;
  health?: HealthStatus;
  identity?: Identity;
}

export interface StatusResponse {
  version: string;
  timestamp: string;
  tools: ToolStatus[];
}

export interface ProfileInfo {
  tool: string;
  name: string;
  active: boolean;
  system: boolean;
  description?: string;
  tags?: string[];
  health?: HealthStatus;
  identity?: Identity;
}

export interface ProfilesResponse {
  profiles: ProfileInfo[];
  count: number;
}

export interface IsolatedProfileInfo {
  source: "isolated";
  tool: "claude" | "codex" | "gemini" | "agy" | "grok" | "cursor";
  name: string;
  description?: string;
  tags?: string[];
  locked: boolean;
  snapshot_available: boolean;
  snapshot_reason?: string;
}

export interface IsolatedProfilesResponse {
  available: boolean;
  supported_tools: string[];
  profiles: IsolatedProfileInfo[];
  count: number;
}

export interface OpenCodeProfile {
  name: string;
  locked: boolean;
}

export interface OpenCodeAccount {
  integration: string;
  id?: string;
  method: "key" | "oauth" | "external" | "env";
  active: boolean;
  shared?: boolean;
  needs_auth?: boolean;
}

export interface OpenCodeInventory {
  profile?: string;
  revision: string;
  native: OpenCodeAccount[];
  isolated: OpenCodeAccount[];
}

export interface OpenCodeChange {
  action: "switch" | "capture" | "activate";
  profile?: string;
  source: "native" | "isolated";
  integration: string;
  id: string;
  revision: string;
}

export type Period = "1h" | "24h" | "7d" | "30d";

export interface UsageEntry {
  tool: string;
  profile: string;
  activations: number;
  error_count: number;
  active_seconds: number;
  last_activity?: string;
}

export interface UsageResponse {
  tool?: string;
  period: Period;
  since: string;
  until: string;
  available: boolean;
  usage: UsageEntry[];
}

export interface QuotaWindow {
  label: string;
  model?: string;
  used_percent?: number;
  resets_at?: string;
}

export type ResetCreditKind = "full" | "fable" | "session" | "other";

export interface ResetCreditGrant {
  kind: ResetCreditKind;
  resets_left: number;
  ends_at?: string;
  usable_now?: boolean;
  gives_back_weekly?: boolean;
}

export interface ResetCreditInfo {
  eligible: boolean;
  ineligible_reason?: "cli_version" | "provider_ineligible";
  available_count: number;
  by_kind: Partial<Record<ResetCreditKind, number>>;
  grants: ResetCreditGrant[];
}

export interface QuotaResult {
  profile: string;
  status: "ok" | "degraded" | "unavailable" | "unsupported" | "changed";
  code: string;
  message: string;
  checked_at: string;
  headroom_percent?: number;
  windows: QuotaWindow[];
  reset_credits?: ResetCreditInfo;
}

export type QuotaTool = "claude" | "codex" | "grok" | "cursor" | "agy";
export type QuotaCredentialSource = "saved" | "live" | "isolated";

export interface QuotaResponse {
  source: "vault" | "isolated";
  credential_source: QuotaCredentialSource;
  tool: QuotaTool;
  checked_at: string;
  results: QuotaResult[];
}

export interface ActivityEvent {
  timestamp: string;
  type: "activate" | "login" | "refresh" | "error" | "switch" | "deactivate" | string;
  tool: string;
  profile: string;
  details?: Record<string, unknown>;
  duration_seconds?: number;
}

export interface CooldownInfo {
  tool: string;
  profile: string;
  hit_at: string;
  until: string;
  notes?: string;
}

export interface ActivityResponse {
  available: boolean;
  events: ActivityEvent[];
  cooldowns: CooldownInfo[];
}

export interface CoordinatorStatus {
  id: string;
  display_name?: string;
  endpoint: string;
  transport: string;
  status: string;
  backend?: string;
  last_seen?: string;
  last_checked?: string;
  error?: string;
}

export interface CoordinatorsResponse {
  coordinators: CoordinatorStatus[];
}

export interface ActionResponse {
  success: boolean;
  message?: string;
  warnings?: string[];
}

export interface ActivateResponse extends ActionResponse {
  tool?: string;
  profile?: string;
  kept_live?: boolean;
  previous_profile?: string;
  auto_backup?: string;
  resnapshotted_profile?: string;
}

export interface BackupResponse extends ActionResponse {
  tool?: string;
  profile?: string;
  path?: string;
}

export interface IsolatedBackupResponse extends ActionResponse {
  source: "isolated";
  tool: string;
  source_profile: string;
  profile: string;
  published: boolean;
}

export class ApiError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
    this.name = "ApiError";
  }

  get unauthorized(): boolean {
    return this.status === 401 || this.status === 403;
  }
}

export function normalizeBaseUrl(value: string): string {
  let url: URL;
  try {
    url = new URL(value.trim() || DEFAULT_API_BASE);
  } catch {
    throw new Error("Enter a loopback API address, such as http://127.0.0.1:7892.");
  }
  if (
    !["http:", "https:"].includes(url.protocol) ||
    !["localhost", "127.0.0.1", "[::1]"].includes(url.hostname) ||
    url.username || url.password || url.search || url.hash || url.pathname !== "/"
  ) {
    throw new Error("The API address must be a loopback HTTP(S) origin: localhost, 127.0.0.1, or [::1], with no path, credentials, query, or fragment.");
  }
  return url.origin;
}

export function validateConnection(conn: Connection): Connection {
  const baseUrl = normalizeBaseUrl(conn.baseUrl);
  const token = conn.token.trim();
  if (!token || /[\r\n]/.test(token)) throw new Error("Paste the API token printed by caam serve --show-token.");
  return { baseUrl, token };
}

/** Reads the CLI's fragment handoff; the connection store scrubs it before use. */
export function connectionFromFragment(hash: string): Connection | null {
  const params = new URLSearchParams(hash.replace(/^#/, ""));
  const token = params.get("token")?.trim();
  if (!token) return null;
  return validateConnection({ baseUrl: params.get("api") ?? DEFAULT_API_BASE, token });
}

async function request<T>(
  connection: Connection,
  path: string,
  signal: AbortSignal | undefined,
  parse: (value: unknown) => T,
  body?: object,
): Promise<T> {
  // Recheck at the boundary so no caller can accidentally send a token elsewhere.
  const conn = validateConnection(connection);
  if (!path.startsWith("/api/v1/") || path.includes("\\")) {
    throw new ApiError(0, "Invalid API route.");
  }
  let response: Response;
  try {
    response = await fetch(conn.baseUrl + path, {
    method: body === undefined ? "GET" : "POST",
    headers: {
      Authorization: `Bearer ${conn.token}`,
      Accept: "application/json",
      ...(body === undefined ? {} : { "Content-Type": "application/json" }),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal,
    credentials: "omit",
    redirect: "error",
    cache: "no-store",
    referrerPolicy: "no-referrer",
    });
  } catch {
    throw new ApiError(0, "Cannot reach the local API; is `caam serve` running?");
  }
  if (response.status === 401 || response.status === 403) {
    throw new ApiError(response.status, "caam rejected the token. Paste the current one.");
  }
  let value: unknown;
  try {
    value = await response.json();
  } catch {
    throw new ApiError(response.status, "The API returned an unreadable response.");
  }
  if (!response.ok) {
    const message = record(value) && typeof value.error === "string"
      ? value.error
      : `The API request failed (${response.status}).`;
    throw new ApiError(response.status, message);
  }
  return parse(value);
}

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function eventResources(type: string, data: string): readonly ApiResource[] {
  if (type === "profile_activated" || type === "profile_backed_up") {
    return ["status", "profiles", "usage", "activity"];
  }
  if (type !== "resync") return [];

  let value: unknown;
  try {
    value = JSON.parse(data);
  } catch {
    throw new ApiError(0, "The API returned an unreadable live update.");
  }
  if (!record(value) || !record(value.data) || !Array.isArray(value.data.resources) ||
    !value.data.resources.every((resource) => typeof resource === "string")) {
    throw new ApiError(0, "The API returned an invalid live update.");
  }
  // Resource names are the only event data used by the UI. Events never replace
  // authoritative REST results, and unknown resources remain forward compatible.
  const resources = value.data.resources;
  return API_RESOURCES.filter((resource) => resources.includes(resource));
}

/**
 * Reads one authenticated SSE connection. The store owns reconnect/backoff.
 * Fetch allows a Bearer header without putting credentials in an EventSource URL.
 * There are no replay cursors: every new connection must refetch current state.
 */
export async function streamEvents(
  connection: Connection,
  signal: AbortSignal,
  callbacks: EventStreamCallbacks,
): Promise<void> {
  const conn = validateConnection(connection);
  let response: Response;
  try {
    response = await fetch(conn.baseUrl + "/api/v1/events", {
      headers: { Authorization: "Bearer " + conn.token, Accept: "text/event-stream" },
      signal,
      credentials: "omit",
      redirect: "error",
      cache: "no-store",
      referrerPolicy: "no-referrer",
    });
  } catch {
    signal.throwIfAborted();
    throw new ApiError(0, "Live updates cannot reach the local API.");
  }
  if (response.status === 401 || response.status === 403) {
    void response.body?.cancel().catch(() => {});
    throw new ApiError(response.status, "caam rejected the token. Paste the current one.");
  }
  if (response.status !== 200 || response.headers.get("Content-Type")?.split(";", 1)[0].trim().toLowerCase() !== "text/event-stream" || !response.body) {
    void response.body?.cancel().catch(() => {});
    throw new ApiError(response.status, "Live updates are unavailable; periodic refresh will continue.");
  }

  const reader = response.body.getReader();
  const cancel = () => { void reader.cancel().catch(() => {}); };
  signal.addEventListener("abort", cancel, { once: true });
  const decoder = new TextDecoder();
  let line = "";
  let eventType = "";
  let data: string[] = [];
  let skipLF = false;
  let frameSize = 0;
  const acceptLine = () => {
    if (line === "") {
      if (data.length > 0) {
        const resources = eventResources(eventType, data.join("\n"));
        if (resources.length > 0) callbacks.onInvalidate(resources);
      }
      eventType = "";
      data = [];
      frameSize = 0;
    } else if (!line.startsWith(":")) {
      const colon = line.indexOf(":");
      const field = colon < 0 ? line : line.slice(0, colon);
      let value = colon < 0 ? "" : line.slice(colon + 1);
      if (value.startsWith(" ")) value = value.slice(1);
      if (field === "event") eventType = value;
      if (field === "data") data.push(value);
      // id/retry fields cannot change this client's replay or retry policy.
    }
    line = "";
  };
  const acceptText = (text: string) => {
    for (const char of text) {
      if (skipLF) {
        skipLF = false;
        if (char === "\n") continue;
      }
      // Bound each frame to 64K UTF-16 code units, including comments, ignored
      // fields, and unterminated lines. Decode network bytes in bounded pieces.
      frameSize += char.length;
      if (frameSize > 64 * 1024) throw new ApiError(0, "The API returned an oversized live update.");
      if (char === "\r" || char === "\n") {
        acceptLine();
        skipLF = char === "\r";
      } else {
        line += char;
      }
    }
  };

  try {
    signal.throwIfAborted();
    callbacks.onOpen();
    while (true) {
      const { done, value } = await reader.read();
      signal.throwIfAborted();
      if (done) {
        acceptText(decoder.decode());
        // SSE requires a blank line to dispatch. Discard incomplete EOF data;
        // the reconnect resync covers any notification lost with this stream.
        return;
      }
      if (value.length > 0) callbacks.onActivity();
      for (let offset = 0; offset < value.length; offset += 4096) {
        acceptText(decoder.decode(value.subarray(offset, offset + 4096), { stream: true }));
      }
    }
  } finally {
    signal.removeEventListener("abort", cancel);
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

function optionalStrings(value: Record<string, unknown>, keys: string[]) {
  return keys.every((key) => value[key] === undefined || typeof value[key] === "string");
}

function accountDetails(value: Record<string, unknown>) {
  return (
    (value.health === undefined || value.health === null ||
      (record(value.health) && typeof value.health.status === "string" &&
        optionalStrings(value.health, ["expires_at", "cooldown_remaining", "recommendation"]))) &&
    (value.identity === undefined || value.identity === null ||
      (record(value.identity) && optionalStrings(value.identity, ["email", "organization", "organization_id", "account_id", "plan_type"]) &&
        (value.identity.identity_verified === undefined || typeof value.identity.identity_verified === "boolean")))
  );
}

function invalid(section: string): never {
  throw new ApiError(0, `The API returned invalid ${section} data.`);
}

export function parseStatus(value: unknown): StatusResponse {
  if (!record(value) || typeof value.version !== "string" || typeof value.timestamp !== "string" ||
    !Array.isArray(value.tools) || !value.tools.every((tool) => record(tool) &&
      typeof tool.tool === "string" && typeof tool.logged_in === "boolean" &&
      optionalStrings(tool, ["active_profile"]) && accountDetails(tool))) invalid("status");
  return value as unknown as StatusResponse;
}

export function parseProfiles(value: unknown): ProfilesResponse {
  if (!record(value) || !Array.isArray(value.profiles) || !value.profiles.every((profile) =>
    record(profile) && typeof profile.tool === "string" && typeof profile.name === "string" &&
    typeof profile.active === "boolean" && typeof profile.system === "boolean" &&
    optionalStrings(profile, ["description"]) &&
    (profile.tags === undefined || (Array.isArray(profile.tags) && profile.tags.every((tag) => typeof tag === "string"))) &&
    accountDetails(profile))) invalid("profile");
  return { profiles: value.profiles as unknown as ProfileInfo[], count: value.profiles.length };
}

export function parseIsolatedProfiles(value: unknown): IsolatedProfilesResponse {
  if (!record(value) || typeof value.available !== "boolean" ||
    !Array.isArray(value.supported_tools) || !value.supported_tools.every((tool) =>
      typeof tool === "string" && ["claude", "codex", "gemini", "agy", "grok", "cursor"].includes(tool)) ||
    !Array.isArray(value.profiles) || (!value.available && value.profiles.length > 0) ||
    !value.profiles.every((profile) => record(profile) && profile.source === "isolated" &&
      typeof profile.tool === "string" && ["claude", "codex", "gemini", "agy", "grok", "cursor"].includes(profile.tool) &&
      typeof profile.name === "string" && profile.name.length > 0 &&
      typeof profile.locked === "boolean" && typeof profile.snapshot_available === "boolean" &&
      !(profile.locked && profile.snapshot_available) &&
      optionalStrings(profile, ["description", "snapshot_reason"]) &&
      (profile.tags === undefined || (Array.isArray(profile.tags) && profile.tags.every((tag) => typeof tag === "string"))))) invalid("isolated profile");
  return { ...value, count: value.profiles.length } as unknown as IsolatedProfilesResponse;
}

export function parseIsolatedBackup(value: unknown): IsolatedBackupResponse {
  const result = parseAction(value);
  if (!record(value) || value.source !== "isolated" || typeof value.published !== "boolean" ||
    typeof value.tool !== "string" || typeof value.source_profile !== "string" || typeof value.profile !== "string" ||
    (result.success && !value.published)) invalid("isolated snapshot result");
  return value as unknown as IsolatedBackupResponse;
}

// Only copy public selectors into dashboard state. Native labels, account
// values, diagnostic fields and provider messages never reach a confirmation.
function parseOpenCodeProfiles(value: unknown): OpenCodeProfile[] {
  if (!record(value) || !Array.isArray(value.profiles)) invalid("OpenCode profile");
  const names = new Set<string>();
  return value.profiles.map((row: unknown) => {
    if (!record(row) || typeof row.name !== "string" || !/^[a-zA-Z0-9_@+-][a-zA-Z0-9_.@+-]*$/.test(row.name) ||
      names.has(row.name) || typeof row.locked !== "boolean") invalid("OpenCode profile");
    names.add(row.name);
    return { name: row.name, locked: row.locked };
  });
}

function parseOpenCodeAccounts(value: unknown): OpenCodeAccount[] {
  if (!Array.isArray(value)) invalid("OpenCode account");
  const selector = /^[a-zA-Z0-9_][a-zA-Z0-9._:-]{0,255}$/;
  const ids = new Set<string>();
  const integrations = new Set<string>();
  const selected = new Set<string>();
  const accounts = value.map((row: unknown): OpenCodeAccount => {
    if (!record(row) || typeof row.integration !== "string" || !selector.test(row.integration) ||
      typeof row.active !== "boolean" || (row.shared !== undefined && typeof row.shared !== "boolean") ||
      (row.needs_auth !== undefined && typeof row.needs_auth !== "boolean")) invalid("OpenCode account");
    const { integration, active, id, method, shared, needs_auth } = row;
    integrations.add(integration);
    if (active) {
      if (selected.has(integration)) invalid("OpenCode selection");
      selected.add(integration);
    }
    if (method === "env" && id === undefined && !shared && !needs_auth) return { integration, active, method };
    if ((method !== "key" && method !== "oauth" && method !== "external") ||
      typeof id !== "string" || !selector.test(id) || ids.has(`${integration}/${id}`)) invalid("OpenCode account");
    ids.add(`${integration}/${id}`);
    return { integration, active, method, id, shared, needs_auth };
  });
  if (integrations.size !== selected.size) invalid("OpenCode selection");
  return accounts;
}

function parseOpenCodeInventory(value: unknown, profile?: string): OpenCodeInventory {
  if (!record(value) || value.action !== "list" || value.profile !== profile ||
    typeof value.revision !== "string" || !/^[a-f0-9]{64}$/i.test(value.revision)) invalid("OpenCode inventory");
  const native = parseOpenCodeAccounts(value.native);
  const isolated = parseOpenCodeAccounts(value.isolated);
  if (!profile && isolated.length) invalid("OpenCode inventory");
  return { profile, revision: value.revision, native, isolated };
}

export function parseUsage(value: unknown): UsageResponse {
  if (!record(value) || typeof value.available !== "boolean" ||
    !["1h", "24h", "7d", "30d"].includes(String(value.period)) ||
    typeof value.since !== "string" || typeof value.until !== "string" ||
    !Array.isArray(value.usage) || !value.usage.every((entry) => record(entry) &&
      typeof entry.tool === "string" && typeof entry.profile === "string" &&
      ["activations", "error_count", "active_seconds"].every((key) =>
        typeof entry[key] === "number" && Number.isFinite(entry[key]) && Number(entry[key]) >= 0) &&
      optionalStrings(entry, ["last_activity"]))) invalid("activity");
  return value as unknown as UsageResponse;
}

export function parseCoordinators(value: unknown): CoordinatorsResponse {
  if (!record(value) || !Array.isArray(value.coordinators) || !value.coordinators.every((coordinator) =>
    record(coordinator) && ["id", "endpoint", "transport", "status"].every((key) => typeof coordinator[key] === "string") &&
    optionalStrings(coordinator, ["display_name", "backend", "last_seen", "last_checked", "error"]))) invalid("coordinator");
  return value as unknown as CoordinatorsResponse;
}

// This optional inventory is informational. Keep ordinary quota measurements
// when it is malformed, and copy only display fields into browser state: native
// redemption handles, event properties and labels never belong in this view.
function parseResetCredits(value: unknown): ResetCreditInfo | undefined {
  const kinds: ResetCreditKind[] = ["full", "fable", "session", "other"];
  const count = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
  const timestamp = (value: unknown): value is string => typeof value === "string" &&
    /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/.test(value) && Number.isFinite(Date.parse(value));
  if (!record(value) || typeof value.eligible !== "boolean" || !count(value.available_count) ||
    !record(value.by_kind) || !Array.isArray(value.grants) || value.grants.length > 128 ||
    (value.ineligible_reason !== undefined && value.ineligible_reason !== "cli_version" && value.ineligible_reason !== "provider_ineligible")) return;
  if (value.eligible && value.ineligible_reason !== undefined) return;
  const byKind: Partial<Record<ResetCreditKind, number>> = {};
  for (const [kind, amount] of Object.entries(value.by_kind)) {
    if (!kinds.includes(kind as ResetCreditKind) || !count(amount) || amount === 0) return;
    byKind[kind as ResetCreditKind] = amount;
  }
  const grants: ResetCreditGrant[] = [];
  const sums: Partial<Record<ResetCreditKind, number>> = {};
  let total = 0;
  for (const grant of value.grants) {
    if (!record(grant) || !kinds.includes(grant.kind as ResetCreditKind) || !count(grant.resets_left) || grant.resets_left === 0 ||
      (grant.ends_at !== undefined && !timestamp(grant.ends_at)) ||
      (grant.usable_now !== undefined && typeof grant.usable_now !== "boolean") ||
      (grant.gives_back_weekly !== undefined && typeof grant.gives_back_weekly !== "boolean")) return;
    total += grant.resets_left;
    if (!Number.isSafeInteger(total)) return;
    const kind = grant.kind as ResetCreditKind;
    sums[kind] = (sums[kind] ?? 0) + grant.resets_left;
    grants.push({
      kind, resets_left: grant.resets_left,
      ...(grant.ends_at !== undefined ? { ends_at: grant.ends_at } : {}),
      ...(grant.usable_now !== undefined ? { usable_now: grant.usable_now } : {}),
      ...(grant.gives_back_weekly !== undefined ? { gives_back_weekly: grant.gives_back_weekly } : {}),
    });
  }
  if (total !== value.available_count || kinds.some((kind) => sums[kind] !== byKind[kind]) ||
    (!value.eligible && (total !== 0 || grants.length !== 0))) return;
  return {
    eligible: value.eligible, available_count: total, by_kind: byKind, grants,
    ...(value.ineligible_reason !== undefined ? { ineligible_reason: value.ineligible_reason } : {}),
  };
}

export function parseQuota(value: unknown): QuotaResponse {
  const percent = (value: unknown) => typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= 100;
  const timestamp = (value: unknown) => typeof value === "string" && Number.isFinite(Date.parse(value));
  if (!record(value) || !["vault", "isolated"].includes(String(value.source)) || !["saved", "live", "isolated"].includes(String(value.credential_source)) ||
    !["claude", "codex", "grok", "cursor", "agy"].includes(String(value.tool)) ||
    !timestamp(value.checked_at) || !Array.isArray(value.results) || value.results.length > 32 || !value.results.every((row) =>
      record(row) && typeof row.profile === "string" && row.profile.length > 0 &&
      ["ok", "degraded", "unavailable", "unsupported", "changed"].includes(String(row.status)) &&
      typeof row.code === "string" && typeof row.message === "string" && timestamp(row.checked_at) &&
      (row.status === "ok" ? percent(row.headroom_percent) : row.headroom_percent === undefined) &&
      Array.isArray(row.windows) && row.windows.length <= 64 &&
      (["ok", "degraded"].includes(String(row.status)) || row.windows.length === 0) && row.windows.every((window) =>
        record(window) && typeof window.label === "string" && optionalStrings(window, ["model"]) &&
        (window.used_percent === undefined || percent(window.used_percent)) &&
        (window.resets_at === undefined || timestamp(window.resets_at))))) invalid("quota");
  if (value.credential_source === "live" && (!["claude", "codex", "agy"].includes(String(value.tool)) || value.results.length !== 1)) invalid("quota");
  if ((value.source === "isolated") !== (value.credential_source === "isolated")) invalid("quota");
  const result = value as unknown as QuotaResponse;
  return { ...result, results: result.results.map((row) => ({
    ...row,
    reset_credits: result.tool === "claude" && (row.status === "ok" || row.status === "degraded")
      ? parseResetCredits(row.reset_credits) : undefined,
  })) };
}

export function parseAction(value: unknown): ActionResponse {
  if (!record(value) || typeof value.success !== "boolean" ||
    !optionalStrings(value, ["tool", "profile", "message", "path", "previous_profile", "auto_backup", "resnapshotted_profile"]) ||
    (value.warnings !== undefined && (!Array.isArray(value.warnings) || !value.warnings.every((warning) => typeof warning === "string")))) invalid("action result");
  return value as unknown as ActionResponse;
}
export function parseActivity(value: unknown): ActivityResponse {
  if (!record(value) || typeof value.available !== "boolean" || !Array.isArray(value.events) || !Array.isArray(value.cooldowns) ||
    !value.events.every((event) => record(event) &&
      ["timestamp", "type", "tool", "profile"].every((key) => typeof event[key] === "string") &&
      (event.details === undefined || record(event.details)) &&
      (event.duration_seconds === undefined || (typeof event.duration_seconds === "number" && Number.isFinite(event.duration_seconds)))) ||
    !value.cooldowns.every((cooldown) => record(cooldown) &&
      ["tool", "profile", "hit_at", "until"].every((key) => typeof cooldown[key] === "string") &&
      optionalStrings(cooldown, ["notes"]))) invalid("recent activity");
  return value as unknown as ActivityResponse;
}

export const api = {
  status: (conn: Connection, signal?: AbortSignal) => request(conn, "/api/v1/status", signal, parseStatus),
  profiles: (conn: Connection, signal?: AbortSignal) => request(conn, "/api/v1/profiles", signal, parseProfiles),
  isolatedProfiles: (conn: Connection, signal?: AbortSignal) => request(conn, "/api/v1/isolated-profiles", signal, parseIsolatedProfiles),
  openCodeProfiles: (conn: Connection, signal?: AbortSignal) => request(conn, "/api/v1/opencode/profiles", signal, parseOpenCodeProfiles),
  openCodeList: (conn: Connection, profile?: string, signal?: AbortSignal) =>
    request(conn, "/api/v1/actions/opencode", signal, (value) => parseOpenCodeInventory(value, profile), { action: "list", profile }),
  openCodeChange: (conn: Connection, change: OpenCodeChange, signal?: AbortSignal) => {
    const { action, profile, source, integration, id, revision } = change;
    return request(conn, "/api/v1/actions/opencode", signal, (value) => {
      if (!record(value) || value.success !== true || value.action !== action || value.profile !== profile ||
        value.source !== source || value.integration !== integration || value.id !== id) invalid("OpenCode acknowledgement");
    }, { action, profile, source, integration, id, revision });
  },
  usage: (conn: Connection, period: Period = "24h", signal?: AbortSignal) =>
    request(conn, `/api/v1/usage?period=${period}`, signal, (value) => {
      const result = parseUsage(value);
      if (result.period !== period) throw new ApiError(0, "The API returned activity for a different period.");
      return result;
    }),
  quota: async (conn: Connection, tool: QuotaTool, profiles: string[], credentialSource: QuotaCredentialSource = "saved", signal?: AbortSignal) => {
    if (!["saved", "live", "isolated"].includes(credentialSource)) {
      throw new ApiError(0, "Select a supported quota credential source.");
    }
    if (credentialSource === "live" && (!["claude", "codex", "agy"].includes(tool) || profiles.length !== 1)) {
      throw new ApiError(0, "Current native quota requires one selected Claude, Codex, or Antigravity vault account.");
    }
    const source = credentialSource === "isolated" ? "isolated" : "vault";
    return request(conn, "/api/v1/actions/quota", signal, (value) => {
      const result = parseQuota(value);
      const names = result.results.map((row) => row.profile);
      if (result.source !== source || result.tool !== tool || result.credential_source !== credentialSource ||
        names.length !== profiles.length || new Set(names).size !== names.length ||
        names.some((name) => !profiles.includes(name))) {
        throw new ApiError(0, "The API returned quota for a different credential source or account selection.");
      }
      return result;
    }, { source, credential_source: credentialSource, tool, profiles });
  },
  activity: (conn: Connection, signal?: AbortSignal) => request(conn, "/api/v1/activity?limit=50", signal, parseActivity),
  coordinators: (conn: Connection, signal?: AbortSignal) => request(conn, "/api/v1/coordinators", signal, parseCoordinators),
  activate: (conn: Connection, tool: string, profile: string, signal?: AbortSignal) =>
    request<ActivateResponse>(conn, "/api/v1/actions/activate", signal, parseAction, { tool, profile }),
  backup: (conn: Connection, tool: string, profile: string, overwrite = false, signal?: AbortSignal) =>
    request<BackupResponse>(conn, "/api/v1/actions/backup", signal, parseAction, {
      tool, profile, ...(overwrite ? { overwrite: true } : {}),
    }),
  backupIsolated: (conn: Connection, source: IsolatedProfileInfo, profile: string, signal?: AbortSignal) =>
    request(conn, "/api/v1/actions/backup-isolated", signal, (value) => {
      const result = parseIsolatedBackup(value);
      if (result.tool !== source.tool || result.source_profile !== source.name || result.profile !== profile) {
        throw new ApiError(0, "The API returned a result for a different isolated snapshot.");
      }
      return result;
    }, { source: source.source, tool: source.tool, source_profile: source.name, profile }),
};
