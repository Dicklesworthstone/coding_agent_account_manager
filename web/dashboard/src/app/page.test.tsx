import { act, cleanup, fireEvent, render, renderHook, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { connect, disconnect, resetConnectionForTests, useApi, useConnection } from "@/lib/connection";
import { api, type ActivityResponse, type ApiResource, type IsolatedProfileInfo, type ProfileInfo } from "@/lib/api";
import DashboardPage from "./page";
import SettingsPage from "./settings/page";
import UsagePage from "./usage/page";
import ActivityPage from "./activity/page";

vi.mock("next/navigation", () => ({
  usePathname: () => "/",
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), prefetch: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
}));
vi.mock("framer-motion", () => ({
  motion: { div: ({ children }: React.PropsWithChildren) => <div>{children}</div> },
  AnimatePresence: ({ children }: React.PropsWithChildren) => <>{children}</>,
}));

const token = "local-test-token-do-not-persist";
const conn = { baseUrl: "http://127.0.0.1:7892", token };
const now = "2026-10-07T18:00:00Z";

function ConnectionObserver() {
  useConnection();
  return null;
}

function json(value: unknown, status = 200) {
  return new Response(JSON.stringify(value), { status, headers: { "Content-Type": "application/json" } });
}

function fixtures() {
  return {
    status: { version: "1.2.3", timestamp: now, tools: ["claude", "codex", "cursor", "gemini", "grok", "opencode", "agy"].map((tool) => ({
      tool, logged_in: tool === "claude" || tool === "grok",
      active_profile: tool === "claude" ? "work" : "",
      identity: tool === "claude" ? { email: "work@example.test" } : undefined,
    })) },
    profiles: { count: 3, profiles: [
      { tool: "claude", name: "work", active: true, system: false, health: { status: "healthy" } },
      { tool: "grok", name: "fresh", active: false, system: false, health: { status: "warning", cooldown_remaining: "4m" } },
      { tool: "claude", name: "_backup_1", active: false, system: true },
    ] as ProfileInfo[] },
    isolated: { available: true, supported_tools: ["claude", "codex", "gemini", "grok", "cursor", "agy"], profiles: [
      { source: "isolated", tool: "claude", name: "work", locked: false, snapshot_available: true },
    ] as IsolatedProfileInfo[] },
    usage: { period: "24h", since: "2026-10-06T18:00:00Z", until: now, available: true, usage: [
      { tool: "grok", profile: "fresh", activations: 3, error_count: 1, active_seconds: 5400, last_activity: now },
    ] },
    activity: { available: true, events: [{ timestamp: now, type: "switch", tool: "grok", profile: "fresh", details: { from: "old", reason: "rate_limit" } }],
      cooldowns: [{ tool: "claude", profile: "work", hit_at: now, until: "2026-10-07T19:00:00Z" }] } as ActivityResponse,
    coordinators: { coordinators: [
      { id: "build", display_name: "Build host", endpoint: "http://127.0.0.1:7890 via ssh build", transport: "ssh", status: "healthy" },
      { id: "gpu", endpoint: "http://127.0.0.1:7890 via ssh gpu", transport: "ssh", status: "unreachable", error: "Coordinator connection unavailable" },
    ] },
  };
}
type Intercept = (url: URL, init: RequestInit) => Promise<Response> | Response | undefined;
function mockAPI(data = fixtures(), intercept?: Intercept) {
  const fetcher = vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const url = new URL(String(input));
    const override = intercept?.(url, init);
    if (override !== undefined) return override;
    switch (url.pathname) {
      case "/api/v1/status": return json(data.status);
      case "/api/v1/profiles": return json(data.profiles);
      case "/api/v1/isolated-profiles": return json(data.isolated);
      case "/api/v1/usage": return json({ ...data.usage, period: url.searchParams.get("period") });
      case "/api/v1/activity": return json(data.activity);
      case "/api/v1/coordinators": return json(data.coordinators);
      default: return json({ error: "unexpected route" }, 404);
    }
  });
  vi.stubGlobal("fetch", fetcher);
  return fetcher;
}
function submitConnection(value = token) {
  fireEvent.change(screen.getByLabelText("API token"), { target: { value } });
  fireEvent.click(screen.getByRole("button", { name: "Connect" }));
}
function pendingResponse() {
  let resolve!: (response: Response) => void;
  const promise = new Promise<Response>((complete) => { resolve = complete; });
  return { promise, resolve };
}
beforeEach(() => {
  window.history.replaceState(null, "", "/");
  window.localStorage.clear();
  resetConnectionForTests();
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("Dashboard connection and overview", () => {
  it("starts disconnected, preserves routes, and makes no invented requests", async () => {
    const fetcher = mockAPI();
    render(<DashboardPage />);
    expect(await screen.findByRole("heading", { name: "Connect to caam" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Connect" })).toBeDisabled();
    expect(screen.queryByText("API Calls Today")).not.toBeInTheDocument();
    expect(screen.queryByText("Admin")).not.toBeInTheDocument();
    for (const [name, href] of [["Dashboard", "/"], ["Profiles", "/profiles"], ["Coordinators", "/coordinators"], ["Activity", "/activity"], ["Usage", "/usage"], ["Settings", "/settings"]]) {
      expect(screen.getByRole("link", { name })).toHaveAttribute("href", href);
    }
    expect(fetcher).not.toHaveBeenCalled();
  });

  it("connects to actual data without persisting credentials", async () => {
    const storage = vi.spyOn(Storage.prototype, "setItem");
    const fetcher = mockAPI();
    render(<DashboardPage />);
    submitConnection();
    expect(await screen.findByText("work · work@example.test")).toBeInTheDocument();
    expect(screen.getByText("warning or critical health")).toBeInTheDocument();
    expect(screen.getByText("Build host")).toBeInTheDocument();
    expect(screen.getByText("Coordinator connection unavailable")).toBeInTheDocument();
    expect(screen.getByText("2/7")).toBeInTheDocument();
    expect(screen.getByText("1/2")).toBeInTheDocument();
    expect(screen.getByText("agy")).toBeInTheDocument();
    expect(screen.getByText("Saved profiles").parentElement).toHaveTextContent("2");
    expect(storage).not.toHaveBeenCalled();
    for (const [url, init] of fetcher.mock.calls) {
      expect(String(url)).not.toContain(token);
      expect(init).toMatchObject({ credentials: "omit", redirect: "error", cache: "no-store", referrerPolicy: "no-referrer", headers: { Authorization: `Bearer ${token}` } });
    }
  });

  it("consumes and scrubs the CLI fragment before any request, without storage", async () => {
    const storage = vi.spyOn(Storage.prototype, "setItem");
    window.history.replaceState(null, "", "/#api=http%3A%2F%2F127.0.0.1%3A7892&token=fragment-fixture");
    mockAPI(undefined, () => { expect(window.location.hash).toBe(""); return undefined; });
    render(<DashboardPage />);
    expect(await screen.findByText("work · work@example.test")).toBeInTheDocument();
    expect(storage).not.toHaveBeenCalled();
    cleanup();
    resetConnectionForTests();
    render(<DashboardPage />);
    expect(await screen.findByRole("heading", { name: "Connect to caam" })).toBeInTheDocument();
  });

  it("scrubs a rejected remote fragment and never sends its token", async () => {
    const fetcher = mockAPI();
    window.history.replaceState(null, "", "/#api=https%3A%2F%2Fevil.example&token=fixture");
    render(<DashboardPage />);
    expect(await screen.findByRole("alert")).toHaveTextContent("loopback");
    expect(window.location.hash).toBe("");
    expect(fetcher).not.toHaveBeenCalled();
  });

  it("consumes later same-document handoffs and scrubs rejected destinations", async () => {
    const fetcher = mockAPI(undefined, () => { expect(window.location.hash).toBe(""); return undefined; });
    connect(conn);
    const view = render(<><DashboardPage /><ConnectionObserver /></>);
    await screen.findByText("work · work@example.test");
    view.rerender(<><DashboardPage /></>);
    await act(async () => {
      window.history.replaceState(null, "", "/#token=new-fragment-fixture");
      window.dispatchEvent(new HashChangeEvent("hashchange"));
    });
    await screen.findByText("work · work@example.test");
    expect(fetcher.mock.calls.some(([, init]) => new Headers(init?.headers).get("Authorization") === "Bearer new-fragment-fixture")).toBe(true);
    const beforeInvalid = fetcher.mock.calls.length;
    await act(async () => {
      window.history.replaceState(null, "", "/#api=https%3A%2F%2Fevil.example&token=remote-fixture");
      window.dispatchEvent(new HashChangeEvent("hashchange"));
    });
    expect(await screen.findByRole("alert")).toHaveTextContent("loopback");
    expect(window.location.hash).toBe("");
    expect(fetcher).toHaveBeenCalledTimes(beforeInvalid);
  });

  it("forgets legacy persisted credentials instead of loading them", async () => {
    window.localStorage.setItem("caam.connection", JSON.stringify(conn));
    const fetcher = mockAPI();
    render(<DashboardPage />);
    expect(await screen.findByRole("heading", { name: "Connect to caam" })).toBeInTheDocument();
    expect(window.localStorage.getItem("caam.connection")).toBeNull();
    expect(fetcher).not.toHaveBeenCalled();
  });

  it("rejects a remote pasted origin before sending a credential", async () => {
    const fetcher = mockAPI();
    render(<DashboardPage />);
    fireEvent.change(await screen.findByLabelText("API address"), { target: { value: "https://evil.example" } });
    submitConnection();
    expect(screen.getByRole("alert")).toHaveTextContent("loopback");
    expect(fetcher).not.toHaveBeenCalled();
  });

  it.each([401, 403])("clears the session and private data after HTTP %s", async (status) => {
    mockAPI(undefined, () => json({ error: "invalid token" }, status));
    connect(conn);
    render(<DashboardPage />);
    expect(await screen.findByText("caam rejected the token. Paste the current one.")).toBeInTheDocument();
    expect(screen.getByLabelText("API token")).toHaveValue("");
    expect(screen.queryByText("work · work@example.test")).not.toBeInTheDocument();
  });

  it("shows independent data and actionable errors for partial failures", async () => {
    mockAPI(undefined, (url) => url.pathname.endsWith("/profiles") ? json({ error: "vault unavailable" }, 503) : undefined);
    connect(conn);
    render(<DashboardPage />);
    expect(await screen.findByRole("alert")).toHaveTextContent("vault unavailable");
    expect(await screen.findByText("Build host")).toBeInTheDocument();
    expect(screen.getByText("Saved profiles").parentElement).toHaveTextContent("—");
  });

  it("keeps failed reads explicitly stale after a successful response", async () => {
    let failed = false;
    mockAPI(undefined, (url) => failed && url.pathname.endsWith("/coordinators") ? json({ error: "agent unavailable" }, 503) : undefined);
    connect(conn);
    render(<DashboardPage />);
    await screen.findByText("Build host");
    failed = true;
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Showing the last successful result");
    expect(screen.getByText("Build host")).toBeInTheDocument();
  });

  it("disconnects from Settings and clears the header search before reconnecting", async () => {
    mockAPI();
    connect(conn);
    render(<SettingsPage />);
    await screen.findByText("held only in this tab's memory; cleared on disconnect or reload");
    fireEvent.change(screen.getByLabelText("Search profiles"), { target: { value: "private search" } });
    fireEvent.click(screen.getByRole("button", { name: "Disconnect" }));
    expect(await screen.findByLabelText("API token")).toHaveValue("");
    expect(screen.getByLabelText("Search profiles")).toHaveValue("");
    submitConnection();
    expect(await screen.findByRole("heading", { name: "Settings" })).toBeInTheDocument();
  });

  it("ignores a disconnected session even when reconnected with the same endpoint and token", async () => {
    const old = pendingResponse();
    const data = fixtures();
    let first = true;
    const fetcher = mockAPI(data, (url) => first && url.pathname.endsWith("/status") ? old.promise : undefined);
    connect(conn);
    render(<DashboardPage />);
    const oldSignal = fetcher.mock.calls.find(([url]) => String(url).endsWith("/status"))?.[1]?.signal;
    first = false;
    data.status.tools[0].active_profile = "new-session";
    await act(async () => { disconnect(); connect(conn); });
    expect(await screen.findByText("new-session · work@example.test")).toBeInTheDocument();
    expect(oldSignal?.aborted).toBe(true);
    await act(async () => { old.resolve(json(fixtures().status)); });
    expect(screen.queryByText("work · work@example.test")).not.toBeInTheDocument();
    expect(screen.getByText("new-session · work@example.test")).toBeInTheDocument();
  });

  it("falls back to polling when the event route is unavailable and stops after disconnect", async () => {
    vi.useFakeTimers();
    const data = fixtures();
    const fetcher = mockAPI(data);
    connect(conn);
    render(<DashboardPage />);
    await act(async () => {});
    data.status.tools[0].active_profile = "external-change";
    await act(async () => { await vi.advanceTimersByTimeAsync(15_000); });
    expect(screen.getByText("external-change · work@example.test")).toBeInTheDocument();
    act(() => disconnect());
    const stoppedAt = fetcher.mock.calls.length;
    await act(async () => { await vi.advanceTimersByTimeAsync(30_000); });
    expect(fetcher).toHaveBeenCalledTimes(stoppedAt);
  });
});

describe("Recorded usage and recent activity", () => {
  it("shows measured aggregates and distinguishes an unavailable DB from empty history", async () => {
    const data = fixtures();
    mockAPI(data);
    connect(conn);
    render(<UsagePage />);
    expect(await screen.findByRole("table", { name: "Recorded CAAM activity" })).toBeInTheDocument();
    expect(screen.getByText("1h 30m")).toBeInTheDocument();
    data.usage.available = false;
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByText(/Activity database unavailable/)).toBeInTheDocument();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
    data.usage.available = true;
    data.usage.usage = [];
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByText("No CAAM activity recorded in this period.")).toBeInTheDocument();
  });

  it("aborts and ignores a late previous-period result", async () => {
    const old = pendingResponse();
    const data = fixtures();
    const fetcher = mockAPI(data, (url) => {
      if (!url.pathname.endsWith("/usage")) return undefined;
      if (url.searchParams.get("period") === "24h") return old.promise;
      return json({ ...data.usage, period: "7d", usage: [{ ...data.usage.usage[0], profile: "current-period" }] });
    });
    connect(conn);
    render(<UsagePage />);
    fireEvent.change(await screen.findByRole("combobox", { name: "Activity period" }), { target: { value: "7d" } });
    expect(await screen.findByText("grok/current-period")).toBeInTheDocument();
    const signal = fetcher.mock.calls.find(([url]) => String(url).endsWith("usage?period=24h"))?.[1]?.signal;
    expect(signal?.aborted).toBe(true);
    await act(async () => { old.resolve(json({ ...data.usage, usage: [{ ...data.usage.usage[0], profile: "stale-period" }] })); });
    expect(screen.queryByText("grok/stale-period")).not.toBeInTheDocument();
  });

  it("preserves recent switches and cooldowns with a distinct unavailable state", async () => {
    const data = fixtures();
    mockAPI(data);
    connect(conn);
    render(<ActivityPage />);
    expect(await screen.findByText("Switched grok from old to fresh (rate limit)")).toBeInTheDocument();
    expect(screen.getByText("Cooling down")).toBeInTheDocument();
    data.activity.available = false;
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByText(/Activity database unavailable/)).toBeInTheDocument();
    expect(screen.queryByText("Cooling down")).not.toBeInTheDocument();
    data.activity.available = true;
    data.activity.events = [];
    data.activity.cooldowns = [];
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByText("Nothing recorded yet.")).toBeInTheDocument();
  });

  it("filters recorded usage by the selected provider", async () => {
    mockAPI();
    connect(conn);
    render(<UsagePage />);
    const table = await screen.findByRole("table", { name: "Recorded CAAM activity" });
    fireEvent.change(screen.getByRole("combobox", { name: "Provider filter" }), { target: { value: "grok" } });
    expect(within(table).getByText("grok/fresh")).toBeInTheDocument();
  });
});


function liveFeed() {
  let writer!: ReadableStreamDefaultController<Uint8Array>;
  const cancelled = vi.fn();
  const response = new Response(new ReadableStream<Uint8Array>({
    start(controller) { writer = controller; },
    cancel: cancelled,
  }), { headers: { "Content-Type": "text/event-stream" } });
  return {
    response,
    cancelled,
    send(text: string) { writer.enqueue(new TextEncoder().encode(text)); },
    close() { writer.close(); },
  };
}

function resyncFrame(...resources: ApiResource[]) {
  return "event: resync\ndata: " + JSON.stringify({ type: "resync", data: { resources } }) + "\n\n";
}

function requestCount(fetcher: ReturnType<typeof mockAPI>, path: string) {
  return fetcher.mock.calls.filter(([input]) => new URL(String(input)).pathname === path).length;
}

function quotaFixture(status = "ok") {
  return { source: "vault", credential_source: "saved", tool: "claude", checked_at: now, results: [{ profile: "work", status,
    code: status === "ok" ? "quota_measured" : "quota_unmeasured", message: "Fixture provider observation", checked_at: now,
    ...(status === "ok" ? { headroom_percent: 5 } : {}),
    windows: status === "ok" ? [{ label: "Primary window", used_percent: 25 }, { label: "Opus", used_percent: 95, resets_at: "2026-10-08T18:00:00Z" }]
      : status === "degraded" ? [{ label: "Primary window", used_percent: 25 }, { label: "Opus" }] : [],
  }] };
}

describe("explicit subscription quota", () => {
  it.each(["claude", "codex", "grok", "cursor", "agy"] as const)("measures registered %s accounts without a matching vault entry", async (tool) => {
    const data = fixtures();
    data.profiles.profiles = [];
    data.isolated.profiles = [
      { source: "isolated", tool, name: "work", locked: false, snapshot_available: true },
      { source: "isolated", tool, name: "running", locked: true, snapshot_available: false },
      { source: "isolated", tool, name: ".hidden", locked: false, snapshot_available: true },
    ];
    const fetcher = mockAPI(data, (url) => url.pathname === "/api/v1/actions/quota"
      ? json({ ...quotaFixture(), source: "isolated", credential_source: "isolated", tool }) : undefined);
    connect(conn);
    render(<UsagePage />);
    fireEvent.change(await screen.findByLabelText("Credential source"), { target: { value: "isolated" } });
    fireEvent.change(screen.getByLabelText("Quota provider"), { target: { value: tool } });
    await screen.findByRole("option", { name: "work" });
    expect(screen.getByLabelText("Credential source")).toHaveValue("isolated");
    expect(screen.getByRole("option", { name: "running (in use)" })).toBeDisabled();
    expect(screen.queryByRole("option", { name: ".hidden" })).not.toBeInTheDocument();
    expect(screen.getByRole("option", { name: `All stopped ${tool} accounts` })).toBeInTheDocument();
    expect(requestCount(fetcher, "/api/v1/actions/quota")).toBe(0);
    fireEvent.click(screen.getByRole("button", { name: "Refresh quota" }));
    const table = await screen.findByRole("table", { name: "Measured isolated subscription quota" });
    expect(within(table).getByText(`${tool}/work`)).toBeInTheDocument();
    expect(within(table).getByText("Registered isolated account")).toBeInTheDocument();
    expect(within(table).getByText("5% remaining")).toBeInTheDocument();
    const call = fetcher.mock.calls.find(([url]) => String(url).endsWith("/actions/quota"));
    expect(JSON.parse(String(call?.[1]?.body))).toEqual({ source: "isolated", credential_source: "isolated", tool, profiles: ["work"] });
    expect(fetcher.mock.calls.filter(([, init]) => init?.method === "POST")).toHaveLength(1);
  });

  it("keeps same-named vault and isolated accounts separate through source changes", async () => {
    const quota = quotaFixture();
    const fetcher = mockAPI(undefined, (url, init) => {
      if (url.pathname !== "/api/v1/actions/quota") return;
      const request = JSON.parse(String(init.body));
      return json({ ...quota, source: request.source, credential_source: request.credential_source,
        results: [{ ...quota.results[0], headroom_percent: request.source === "isolated" ? 80 : 5,
          windows: [{ label: "Primary window", used_percent: request.source === "isolated" ? 20 : 95 }] }] });
    });
    connect(conn);
    render(<UsagePage />);
    await screen.findByRole("option", { name: "work" });
    fireEvent.change(screen.getByLabelText("Vault account"), { target: { value: "work" } });
    fireEvent.click(screen.getByRole("button", { name: "Refresh quota" }));
    await screen.findByText("5% remaining");
    fireEvent.change(screen.getByLabelText("Credential source"), { target: { value: "isolated" } });
    expect(screen.queryByText("5% remaining")).not.toBeInTheDocument();
    expect(screen.getByLabelText("Isolated account")).toHaveValue("");
    expect(requestCount(fetcher, "/api/v1/actions/quota")).toBe(1);
    fireEvent.change(screen.getByLabelText("Isolated account"), { target: { value: "work" } });
    fireEvent.click(screen.getByRole("button", { name: "Refresh quota" }));
    await screen.findByText("80% remaining");
    fireEvent.change(screen.getByLabelText("Credential source"), { target: { value: "saved" } });
    expect(screen.queryByText("80% remaining")).not.toBeInTheDocument();
    expect(screen.getByLabelText("Vault account")).toHaveValue("");
    expect(requestCount(fetcher, "/api/v1/actions/quota")).toBe(2);
  });

  it.each(["fails", "is loading"])("can measure an isolated account when the separate vault inventory %s", async (state) => {
    const pending = pendingResponse();
    mockAPI(undefined, (url) => url.pathname === "/api/v1/profiles" ? state === "fails" ? json({ error: "vault unavailable" }, 503) : pending.promise
      : url.pathname === "/api/v1/actions/quota" ? json({ ...quotaFixture(), source: "isolated", credential_source: "isolated" }) : undefined);
    connect(conn);
    render(<UsagePage />);
    if (state === "fails") await screen.findByText(/vault unavailable/);
    fireEvent.change(screen.getByLabelText("Credential source"), { target: { value: "isolated" } });
    await screen.findByRole("option", { name: "work" });
    expect(screen.getByRole("button", { name: "Refresh quota" })).toBeEnabled();
    fireEvent.click(screen.getByRole("button", { name: "Refresh quota" }));
    expect(await screen.findByText("5% remaining")).toBeInTheDocument();
    if (state === "is loading") await act(async () => { pending.resolve(json(fixtures().profiles)); });
    expect(screen.getByText("Registered isolated account")).toBeInTheDocument();
  });

  it("reports unavailable registrations without reusing vault accounts", async () => {
    const data = fixtures();
    data.isolated = { ...data.isolated, available: false, profiles: [] };
    const fetcher = mockAPI(data);
    connect(conn);
    render(<UsagePage />);
    await screen.findByRole("option", { name: "work" });
    fireEvent.change(screen.getByLabelText("Credential source"), { target: { value: "isolated" } });
    expect(await screen.findByText("The isolated account store is unavailable on the API host.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Refresh quota" })).toBeDisabled();
    expect(screen.queryByRole("option", { name: "work" })).not.toBeInTheDocument();
    expect(requestCount(fetcher, "/api/v1/actions/quota")).toBe(0);
    fireEvent.change(screen.getByLabelText("Credential source"), { target: { value: "saved" } });
    expect(screen.getByRole("button", { name: "Refresh quota" })).toBeEnabled();
  });

  it.each(["source", "account"])("cancels an isolated request when its %s selection changes", async (selection) => {
    const data = fixtures();
    data.isolated.profiles.push({ source: "isolated", tool: "claude", name: "personal", locked: false, snapshot_available: true });
    const pending = pendingResponse();
    const fetcher = mockAPI(data, (url) => url.pathname === "/api/v1/actions/quota" ? pending.promise : undefined);
    connect(conn);
    render(<UsagePage />);
    await screen.findByRole("option", { name: "work" });
    fireEvent.change(screen.getByLabelText("Credential source"), { target: { value: "isolated" } });
    fireEvent.change(screen.getByLabelText("Isolated account"), { target: { value: "work" } });
    fireEvent.click(screen.getByRole("button", { name: "Refresh quota" }));
    await screen.findByRole("button", { name: "Cancel quota refresh" });
    fireEvent.change(screen.getByLabelText(selection === "source" ? "Credential source" : "Isolated account"), {
      target: { value: selection === "source" ? "saved" : "personal" },
    });
    const signal = fetcher.mock.calls.find(([url]) => String(url).endsWith("/actions/quota"))?.[1]?.signal;
    expect(signal?.aborted).toBe(true);
    await act(async () => { pending.resolve(json({ ...quotaFixture(), source: "isolated", credential_source: "isolated" })); });
    expect(screen.queryByText("5% remaining")).not.toBeInTheDocument();
    expect(screen.getByText(/Quota has not been measured/)).toBeInTheDocument();
    expect(requestCount(fetcher, "/api/v1/actions/quota")).toBe(1);
  });

  it("refuses a late isolated measurement after a session-lock notification", async () => {
    vi.useFakeTimers();
    const data = fixtures();
    const feed = liveFeed();
    const pending = pendingResponse();
    const fetcher = mockAPI(data, (url) => url.pathname === "/api/v1/events" ? feed.response
      : url.pathname === "/api/v1/actions/quota" ? pending.promise : undefined);
    connect(conn);
    render(<UsagePage />);
    await act(async () => { await vi.advanceTimersByTimeAsync(100); });
    fireEvent.change(screen.getByLabelText("Credential source"), { target: { value: "isolated" } });
    fireEvent.change(screen.getByLabelText("Isolated account"), { target: { value: "work" } });
    fireEvent.click(screen.getByRole("button", { name: "Refresh quota" }));
    data.isolated.profiles[0].locked = true;
    data.isolated.profiles[0].snapshot_available = false;
    await act(async () => { feed.send(resyncFrame("profiles")); });
    await act(async () => { pending.resolve(json({ ...quotaFixture(), source: "isolated", credential_source: "isolated" })); });
    expect(screen.queryByText("5% remaining")).not.toBeInTheDocument();
    await act(async () => { await vi.advanceTimersByTimeAsync(100); });
    expect(screen.getByRole("option", { name: "work (in use)" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Refresh quota" })).toBeDisabled();
    expect(requestCount(fetcher, "/api/v1/actions/quota")).toBe(1);
  });

  it.each(["claude", "codex", "agy"])("requires an explicit saved account before reading the current %s login", async (tool) => {
    const data = fixtures();
    if (tool !== "claude") data.profiles.profiles.push({ tool, name: "work", active: false, system: false });
    const fetcher = mockAPI(data, (url) => url.pathname === "/api/v1/actions/quota"
      ? json({ ...quotaFixture(), tool, credential_source: "live" }) : undefined);
    connect(conn);
    render(<UsagePage />);
    await screen.findByRole("option", { name: "work" });
    fireEvent.change(screen.getByLabelText("Credential source"), { target: { value: "live" } });
    fireEvent.change(screen.getByLabelText("Quota provider"), { target: { value: tool } });
    expect(screen.getByRole("button", { name: "Refresh quota" })).toBeDisabled();
    expect(screen.getByRole("option", { name: "Choose one saved account" })).toBeInTheDocument();
    expect(requestCount(fetcher, "/api/v1/actions/quota")).toBe(0);
    fireEvent.change(screen.getByLabelText("Vault account"), { target: { value: "work" } });
    fireEvent.click(screen.getByRole("button", { name: "Refresh quota" }));
    const table = await screen.findByRole("table", { name: "Measured vault subscription quota" });
    expect(within(table).getByText(`${tool}/work`)).toBeInTheDocument();
    expect(within(table).getByText("Matching current native login")).toBeInTheDocument();
    expect(within(table).getByText("5% remaining")).toBeInTheDocument();
    const call = fetcher.mock.calls.find(([url]) => String(url).endsWith("/actions/quota"));
    expect(JSON.parse(String(call?.[1]?.body))).toEqual({ source: "vault", credential_source: "live", tool, profiles: ["work"] });
    fireEvent.change(screen.getByLabelText("Credential source"), { target: { value: "saved" } });
    expect(table).not.toBeInTheDocument();
    expect(requestCount(fetcher, "/api/v1/actions/quota")).toBe(1);
    expect(screen.getByLabelText("Vault account")).toHaveValue("work");
  });

  it.each(["source", "account"])("cancels a native request when its %s selection changes", async (selection) => {
    const data = fixtures();
    data.profiles.profiles.push({ tool: "claude", name: "personal", active: false, system: false });
    const pending = pendingResponse();
    const fetcher = mockAPI(data, (url) => url.pathname === "/api/v1/actions/quota" ? pending.promise : undefined);
    connect(conn);
    render(<UsagePage />);
    await screen.findByRole("option", { name: "work" });
    fireEvent.change(screen.getByLabelText("Credential source"), { target: { value: "live" } });
    fireEvent.change(screen.getByLabelText("Vault account"), { target: { value: "work" } });
    fireEvent.click(screen.getByRole("button", { name: "Refresh quota" }));
    await screen.findByRole("button", { name: "Cancel quota refresh" });
    fireEvent.change(screen.getByLabelText(selection === "source" ? "Credential source" : "Vault account"), {
      target: { value: selection === "source" ? "saved" : "personal" },
    });
    const signal = fetcher.mock.calls.find(([url]) => String(url).endsWith("/actions/quota"))?.[1]?.signal;
    expect(signal?.aborted).toBe(true);
    await act(async () => { pending.resolve(json({ ...quotaFixture(), credential_source: "live" })); });
    expect(screen.queryByText("5% remaining")).not.toBeInTheDocument();
    expect(screen.getByText(/Quota has not been measured/)).toBeInTheDocument();
    expect(requestCount(fetcher, "/api/v1/actions/quota")).toBe(1);
  });

  it("returns to saved credentials when switching to a provider without native reads", async () => {
    const fetcher = mockAPI();
    connect(conn);
    render(<UsagePage />);
    await screen.findByRole("option", { name: "work" });
    fireEvent.change(screen.getByLabelText("Credential source"), { target: { value: "live" } });
    fireEvent.change(screen.getByLabelText("Quota provider"), { target: { value: "grok" } });
    expect(screen.getByLabelText("Credential source")).toHaveValue("saved");
    expect(screen.getByRole("option", { name: "Current native login (Claude / Codex / Antigravity)" })).toBeDisabled();
    expect(screen.getByRole("option", { name: "All saved grok accounts" })).toBeInTheDocument();
    expect(requestCount(fetcher, "/api/v1/actions/quota")).toBe(0);
  });

  it.each(["grok", "cursor", "agy"])("selects and measures saved %s accounts on demand", async (tool) => {
    const data = fixtures();
    data.profiles.profiles.push({ tool, name: "work", active: false, system: false });
    data.profiles.profiles.push({ tool, name: "_original", active: false, system: true });
    data.profiles.profiles.push({ tool, name: ".hidden", active: false, system: false });
    const fetcher = mockAPI(data, (url) => url.pathname === "/api/v1/actions/quota" ? json({ ...quotaFixture(), tool }) : undefined);
    connect(conn);
    render(<UsagePage />);
    await screen.findByRole("option", { name: "work" });
    fireEvent.change(screen.getByRole("combobox", { name: "Quota provider" }), { target: { value: tool } });
    fireEvent.change(screen.getByRole("combobox", { name: "Vault account" }), { target: { value: "work" } });
    expect(requestCount(fetcher, "/api/v1/actions/quota")).toBe(0);
    expect(screen.queryByRole("option", { name: "_original" })).not.toBeInTheDocument();
    expect(screen.queryByRole("option", { name: ".hidden" })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Refresh quota" }));
    const table = await screen.findByRole("table", { name: "Measured vault subscription quota" });
    expect(within(table).getByText(`${tool}/work`)).toBeInTheDocument();
    expect(within(table).getByText("5% remaining")).toBeInTheDocument();
    const call = fetcher.mock.calls.find(([url]) => String(url).endsWith("/actions/quota"));
    expect(JSON.parse(String(call?.[1]?.body))).toEqual({ source: "vault", credential_source: "saved", tool, profiles: ["work"] });
  });

  it("cancels a native quota probe when the selected provider changes", async () => {
    const data = fixtures();
    data.profiles.profiles.push({ tool: "agy", name: "work", active: false, system: false });
    const pending = pendingResponse();
    const fetcher = mockAPI(data, (url) => url.pathname === "/api/v1/actions/quota" ? pending.promise : undefined);
    connect(conn);
    render(<UsagePage />);
    await screen.findByRole("option", { name: "work" });
    fireEvent.change(screen.getByRole("combobox", { name: "Quota provider" }), { target: { value: "agy" } });
    fireEvent.click(screen.getByRole("button", { name: "Refresh quota" }));
    await screen.findByRole("button", { name: "Cancel quota refresh" });
    fireEvent.change(screen.getByRole("combobox", { name: "Quota provider" }), { target: { value: "claude" } });
    const signal = fetcher.mock.calls.find(([url]) => String(url).endsWith("/actions/quota"))?.[1]?.signal;
    expect(signal?.aborted).toBe(true);
    await act(async () => { pending.resolve(json({ ...quotaFixture(), tool: "agy" })); });
    expect(screen.queryByText("5% remaining")).not.toBeInTheDocument();
    expect(await screen.findByText(/Quota has not been measured/)).toBeInTheDocument();
    expect(requestCount(fetcher, "/api/v1/actions/quota")).toBe(1);
  });

  it("measures only selected vault accounts after a click and shows the binding model window", async () => {
    const data = fixtures();
    data.profiles.profiles.push({ tool: "claude", name: ".hidden", system: false, active: false });
    const fetcher = mockAPI(data, (url) => url.pathname === "/api/v1/actions/quota" ? json(quotaFixture()) : undefined);
    connect(conn);
    render(<UsagePage />);
    await screen.findByRole("option", { name: "work" });
    // Loading the inventory remounts the quota controls for its exact account
    // selection. Interact with the current enabled button, not the initial
    // detached control for an empty inventory.
    const refresh = screen.getByRole("button", { name: "Refresh quota" });
    expect(refresh).toBeEnabled();
    expect(requestCount(fetcher, "/api/v1/actions/quota")).toBe(0);
    fireEvent.click(refresh);
    const table = await screen.findByRole("table", { name: "Measured vault subscription quota" });
    expect(within(table).getByText("5% remaining")).toBeInTheDocument();
    expect(within(table).getByText("Opus: 95% used")).toBeInTheDocument();
    expect(within(table).getByText(/Resets/)).toBeInTheDocument();
    const call = fetcher.mock.calls.find(([url]) => String(url).endsWith("/actions/quota"));
    expect(JSON.parse(String(call?.[1]?.body))).toEqual({ source: "vault", credential_source: "saved", tool: "claude", profiles: ["work"] });
    expect(screen.queryByRole("option", { name: ".hidden" })).not.toBeInTheDocument();
  });

  it("shows banked reset kinds and expiry beside exhausted quota without offering redemption", async () => {
    const quota = quotaFixture();
    const expires = "2026-12-20T18:00:00Z";
    const observed = { ...quota, results: [{ ...quota.results[0], headroom_percent: 0,
      windows: [{ label: "Weekly window", used_percent: 100 }],
      reset_credits: {
        eligible: true, available_count: 4, by_kind: { full: 1, fable: 2, session: 1 },
        grants: [
          { kind: "full", resets_left: 1, ends_at: expires, usable_now: true, gives_back_weekly: true },
          { kind: "fable", resets_left: 2, usable_now: false, gives_back_weekly: false },
          { kind: "session", resets_left: 1 },
        ],
      },
    }] };
    const fetcher = mockAPI(undefined, (url) => url.pathname === "/api/v1/actions/quota" ? json(observed) : undefined);
    connect(conn);
    render(<UsagePage />);
    await screen.findByRole("option", { name: "work" });
    fireEvent.click(screen.getByRole("button", { name: "Refresh quota" }));
    const table = await screen.findByRole("table", { name: "Measured vault subscription quota" });
    expect(within(table).getByText("0% remaining")).toBeInTheDocument();
    expect(within(table).getByText("Weekly window: 100% used")).toBeInTheDocument();
    fireEvent.click(within(table).getByText("4 banked resets"));
    expect(within(table).getByText("1 Full · 2 Fable · 1 Session")).toBeInTheDocument();
    expect(within(table).getByText(`Expires ${new Date(expires).toLocaleString()}`)).toBeInTheDocument();
    expect(within(table).getByText("Usable at observation time")).toBeInTheDocument();
    expect(within(table).getByText("Not usable at observation time")).toBeInTheDocument();
    expect(within(table).getByText("Usability not reported")).toBeInTheDocument();
    expect(within(table).getByText("Restores weekly allowance")).toBeInTheDocument();
    expect(within(table).getByText("Does not restore weekly allowance")).toBeInTheDocument();
    expect(within(table).getByText(/CAAM does not redeem resets/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /redeem|spend|use reset/i })).not.toBeInTheDocument();
    expect(requestCount(fetcher, "/api/v1/actions/quota")).toBe(1);
    expect(fetcher.mock.calls.filter(([, init]) => init?.method === "POST")).toHaveLength(1);
  });

  it.each([
    { credits: undefined, message: "Reset inventory not reported." },
    { credits: { eligible: true, available_count: 0, by_kind: {}, grants: [] }, message: "No banked resets reported." },
    { credits: { eligible: false, ineligible_reason: "cli_version", available_count: 0, by_kind: {}, grants: [] }, message: "Not eligible for banked resets." },
  ])("keeps reset inventory state explicit: $message", async ({ credits, message }) => {
    const quota = quotaFixture();
    mockAPI(undefined, (url) => url.pathname === "/api/v1/actions/quota"
      ? json({ ...quota, results: [{ ...quota.results[0], reset_credits: credits }] }) : undefined);
    connect(conn);
    render(<UsagePage />);
    await screen.findByRole("option", { name: "work" });
    fireEvent.click(screen.getByRole("button", { name: "Refresh quota" }));
    const table = await screen.findByRole("table", { name: "Measured vault subscription quota" });
    expect(within(table).getByText(message)).toBeInTheDocument();
    expect(within(table).getByText("5% remaining")).toBeInTheDocument();
    if (credits?.ineligible_reason === "cli_version") {
      expect(within(table).getByText("The provider requires a newer Claude Code version.")).toBeInTheDocument();
    }
  });

  it("invalidates reset inventory with its source without probing or redeeming it", async () => {
    vi.useFakeTimers();
    const feed = liveFeed();
    const quota = quotaFixture("degraded");
    const fetcher = mockAPI(undefined, (url) => url.pathname === "/api/v1/events" ? feed.response
      : url.pathname === "/api/v1/actions/quota" ? json({ ...quota, results: [{ ...quota.results[0], reset_credits: {
        eligible: true, available_count: 1, by_kind: { full: 1 }, grants: [{ kind: "full", resets_left: 1 }],
      } }] }) : undefined);
    connect(conn);
    render(<UsagePage />);
    await act(async () => { await vi.advanceTimersByTimeAsync(100); });
    fireEvent.click(screen.getByRole("button", { name: "Refresh quota" }));
    await act(async () => {});
    expect(screen.getByText("1 banked reset")).toBeInTheDocument();
    expect(screen.queryByText(/% remaining/)).not.toBeInTheDocument();
    await act(async () => { feed.send(resyncFrame("profiles")); await vi.advanceTimersByTimeAsync(100); });
    expect(screen.queryByText("1 banked reset")).not.toBeInTheDocument();
    expect(screen.getByText(/Saved-account state changed/)).toBeInTheDocument();
    expect(requestCount(fetcher, "/api/v1/actions/quota")).toBe(1);
  });

  it.each(["degraded", "unavailable", "unsupported", "changed"])("never treats %s quota as spare capacity", async (status) => {
    mockAPI(undefined, (url) => url.pathname === "/api/v1/actions/quota" ? json(quotaFixture(status)) : undefined);
    connect(conn);
    render(<UsagePage />);
    await screen.findByRole("option", { name: "work" });
    fireEvent.click(screen.getByRole("button", { name: "Refresh quota" }));
    const table = await screen.findByRole("table", { name: "Measured vault subscription quota" });
    expect(within(table).getByText("Unknown")).toBeInTheDocument();
    expect(within(table).queryByText(/% remaining/)).not.toBeInTheDocument();
    if (status === "degraded") expect(within(table).getByText("Opus: Utilization unmeasured")).toBeInTheDocument();
  });

  it("cancels an explicit request and ignores its late measurement", async () => {
    const pending = pendingResponse();
    const fetcher = mockAPI(undefined, (url) => url.pathname === "/api/v1/actions/quota" ? pending.promise : undefined);
    connect(conn);
    render(<UsagePage />);
    await screen.findByRole("option", { name: "work" });
    fireEvent.click(screen.getByRole("button", { name: "Refresh quota" }));
    fireEvent.click(await screen.findByRole("button", { name: "Cancel quota refresh" }));
    const signal = fetcher.mock.calls.find(([url]) => String(url).endsWith("/actions/quota"))?.[1]?.signal;
    expect(signal?.aborted).toBe(true);
    await act(async () => { pending.resolve(json(quotaFixture())); });
    expect(await screen.findByText("Quota refresh canceled. Saved logins are unchanged.")).toBeInTheDocument();
    expect(screen.queryByText("5% remaining")).not.toBeInTheDocument();
  });

  it("invalidates measurements on source events without automatically probing the provider", async () => {
    vi.useFakeTimers();
    const feed = liveFeed();
    const fetcher = mockAPI(undefined, (url) => url.pathname === "/api/v1/events" ? feed.response
      : url.pathname === "/api/v1/actions/quota" ? json(quotaFixture()) : undefined);
    connect(conn);
    render(<UsagePage />);
    await act(async () => { await vi.advanceTimersByTimeAsync(100); });
    fireEvent.click(screen.getByRole("button", { name: "Refresh quota" }));
    await act(async () => {});
    expect(screen.getByText("5% remaining")).toBeInTheDocument();
    await act(async () => { feed.send(resyncFrame("profiles")); await vi.advanceTimersByTimeAsync(100); });
    expect(screen.queryByText("5% remaining")).not.toBeInTheDocument();
    expect(screen.getByText(/Saved-account state changed/)).toBeInTheDocument();
    await act(async () => { await vi.advanceTimersByTimeAsync(60_000); });
    expect(requestCount(fetcher, "/api/v1/actions/quota")).toBe(1);
  });

  it.each(["saved", "live"])("cancels pending %s reads after source invalidation and refuses late measurements", async (credentialSource) => {
    vi.useFakeTimers();
    const feed = liveFeed();
    const pending = pendingResponse();
    const fetcher = mockAPI(undefined, (url) => url.pathname === "/api/v1/events" ? feed.response
      : url.pathname === "/api/v1/actions/quota" ? pending.promise : undefined);
    connect(conn);
    render(<UsagePage />);
    await act(async () => { await vi.advanceTimersByTimeAsync(100); });
    fireEvent.change(screen.getByLabelText("Credential source"), { target: { value: credentialSource } });
    fireEvent.change(screen.getByLabelText("Vault account"), { target: { value: "work" } });
    fireEvent.click(screen.getByRole("button", { name: "Refresh quota" }));
    await act(async () => { feed.send(resyncFrame("profiles")); await vi.advanceTimersByTimeAsync(100); });
    const signal = fetcher.mock.calls.find(([url]) => String(url).endsWith("/actions/quota"))?.[1]?.signal;
    expect(signal?.aborted).toBe(true);
    await act(async () => { pending.resolve(json({ ...quotaFixture(), credential_source: credentialSource })); });
    expect(screen.queryByText("5% remaining")).not.toBeInTheDocument();
    expect(screen.getByText(/state changed after this request began/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Refresh quota" })).toBeEnabled();
    expect(requestCount(fetcher, "/api/v1/actions/quota")).toBe(1);
  });

  it("rejects a native reply invalidated before the coalesced source update", async () => {
    vi.useFakeTimers();
    const feed = liveFeed();
    const pending = pendingResponse();
    const fetcher = mockAPI(undefined, (url) => url.pathname === "/api/v1/events" ? feed.response
      : url.pathname === "/api/v1/actions/quota" ? pending.promise : undefined);
    connect(conn);
    render(<UsagePage />);
    await act(async () => { await vi.advanceTimersByTimeAsync(100); });
    fireEvent.change(screen.getByLabelText("Credential source"), { target: { value: "live" } });
    fireEvent.change(screen.getByLabelText("Vault account"), { target: { value: "work" } });
    fireEvent.click(screen.getByRole("button", { name: "Refresh quota" }));
    await act(async () => { feed.send(resyncFrame("profiles")); });
    await act(async () => { pending.resolve(json({ ...quotaFixture(), credential_source: "live" })); });
    expect(screen.queryByText("5% remaining")).not.toBeInTheDocument();
    await act(async () => { await vi.advanceTimersByTimeAsync(100); });
    expect(screen.getByText(/Saved or native account state changed/)).toBeInTheDocument();
    expect(requestCount(fetcher, "/api/v1/actions/quota")).toBe(1);
  });

  it("drops a pending previous-connection response", async () => {
    const pending = pendingResponse();
    const fetcher = mockAPI(undefined, (url) => url.pathname === "/api/v1/actions/quota" ? pending.promise : undefined);
    connect(conn);
    render(<UsagePage />);
    await screen.findByRole("option", { name: "work" });
    fireEvent.click(screen.getByRole("button", { name: "Refresh quota" }));
    await act(async () => { disconnect(); connect({ ...conn, token: "new-quota-connection" }); });
    const signal = fetcher.mock.calls.find(([url]) => String(url).endsWith("/actions/quota"))?.[1]?.signal;
    expect(signal?.aborted).toBe(true);
    await act(async () => { pending.resolve(json(quotaFixture())); });
    expect(screen.queryByText("5% remaining")).not.toBeInTheDocument();
    expect(await screen.findByText(/Quota has not been measured/)).toBeInTheDocument();
  });
});

describe("shared live connection and authoritative refresh", () => {
  it("shares one stream, replaces its token, and aborts when the last subscriber leaves", async () => {
    vi.useFakeTimers();
    const first = liveFeed();
    const second = liveFeed();
    let feed = first;
    const fetcher = mockAPI(undefined, (url) => url.pathname === "/api/v1/events" ? feed.response : undefined);
    connect(conn);
    const view = render(<><ConnectionObserver /><ConnectionObserver /></>);
    await act(async () => {});
    expect(requestCount(fetcher, "/api/v1/events")).toBe(1);
    const firstSignal = fetcher.mock.calls[0][1]?.signal;
    view.rerender(<ConnectionObserver />);
    expect(first.cancelled).not.toHaveBeenCalled();
    expect(requestCount(fetcher, "/api/v1/events")).toBe(1);

    feed = second;
    await act(async () => { connect({ ...conn, token: "replacement-stream-token" }); });
    expect(firstSignal?.aborted).toBe(true);
    expect(first.cancelled).toHaveBeenCalledTimes(1);
    expect(requestCount(fetcher, "/api/v1/events")).toBe(2);
    const [url, init] = fetcher.mock.calls[1];
    expect(String(url)).not.toContain("replacement-stream-token");
    expect(new Headers(init?.headers).get("Authorization")).toBe("Bearer replacement-stream-token");
    view.unmount();
    await act(async () => {});
    expect(init?.signal?.aborted).toBe(true);
    expect(second.cancelled).toHaveBeenCalledTimes(1);
    await act(async () => { await vi.advanceTimersByTimeAsync(60_000); });
    expect(requestCount(fetcher, "/api/v1/events")).toBe(2);
  });

  it("coalesces mutations and resource resyncs and uses only authoritative REST data", async () => {
    vi.useFakeTimers();
    const feed = liveFeed();
    const data = fixtures();
    const fetcher = mockAPI(data, (url) => url.pathname === "/api/v1/events" ? feed.response : undefined);
    connect(conn);
    const view = renderHook(() => ({
      profiles: useApi("profiles", api.profiles),
      coordinators: useApi("coordinators", api.coordinators),
    }));
    await act(async () => { await vi.advanceTimersByTimeAsync(100); });
    expect(view.result.current.profiles.data?.profiles[0].name).toBe("work");
    const profilesBefore = requestCount(fetcher, "/api/v1/profiles");
    const coordinatorsBefore = requestCount(fetcher, "/api/v1/coordinators");
    data.profiles.profiles[0].name = "authoritative-profile";
    await act(async () => {
      feed.send("event: profile_backed_up\ndata: {\"profile\":\"do-not-render-event-data\"}\n\n" +
        resyncFrame("profiles").repeat(20));
    });
    expect(requestCount(fetcher, "/api/v1/profiles")).toBe(profilesBefore);
    await act(async () => { await vi.advanceTimersByTimeAsync(100); });
    expect(requestCount(fetcher, "/api/v1/profiles")).toBe(profilesBefore + 1);
    expect(requestCount(fetcher, "/api/v1/coordinators")).toBe(coordinatorsBefore);
    expect(view.result.current.profiles.data?.profiles[0].name).toBe("authoritative-profile");
  });

  it("rejects a stale REST reply even before the coalesced replacement request starts", async () => {
    vi.useFakeTimers();
    const feed = liveFeed();
    const data = fixtures();
    const pending = pendingResponse();
    let hold = false;
    let oldSignal: AbortSignal | null | undefined;
    const fetcher = mockAPI(data, (url, init) => {
      if (url.pathname === "/api/v1/events") return feed.response;
      if (hold && url.pathname === "/api/v1/profiles") {
        oldSignal = init.signal;
        return pending.promise;
      }
      return undefined;
    });
    connect(conn);
    const view = renderHook(() => useApi("profiles", api.profiles));
    await act(async () => { await vi.advanceTimersByTimeAsync(100); });
    expect(view.result.current.data?.profiles[0].name).toBe("work");
    hold = true;
    act(() => view.result.current.reload());
    await act(async () => {});
    const beforeInvalidation = requestCount(fetcher, "/api/v1/profiles");
    await act(async () => { feed.send(resyncFrame("profiles")); });
    const stale = fixtures().profiles;
    stale.profiles[0].name = "stale-reply";
    await act(async () => { pending.resolve(json(stale)); });
    expect(requestCount(fetcher, "/api/v1/profiles")).toBe(beforeInvalidation);
    expect(view.result.current.data?.profiles[0].name).toBe("work");
    hold = false;
    data.profiles.profiles[0].name = "fresh-after-invalidation";
    await act(async () => { await vi.advanceTimersByTimeAsync(100); });
    expect(oldSignal?.aborted).toBe(true);
    expect(view.result.current.data?.profiles[0].name).toBe("fresh-after-invalidation");
  });

  it("resyncs after reconnect even when notifications were lost while disconnected", async () => {
    vi.useFakeTimers();
    const first = liveFeed();
    const second = liveFeed();
    let feed = first;
    const data = fixtures();
    const fetcher = mockAPI(data, (url) => url.pathname === "/api/v1/events" ? feed.response : undefined);
    connect(conn);
    const view = renderHook(() => ({ status: useApi("status", api.status), connection: useConnection() }));
    await act(async () => { await vi.advanceTimersByTimeAsync(100); });
    const generation = view.result.current.connection.generation;
    expect(view.result.current.status.data?.tools[0].active_profile).toBe("work");
    data.status.tools[0].active_profile = "changed-offline";
    feed = second;
    await act(async () => { first.close(); });
    expect(view.result.current.connection.updates).toBe("reconnecting");
    await act(async () => { await vi.advanceTimersByTimeAsync(999); });
    expect(requestCount(fetcher, "/api/v1/events")).toBe(1);
    await act(async () => { await vi.advanceTimersByTimeAsync(101); });
    expect(requestCount(fetcher, "/api/v1/events")).toBe(2);
    expect(view.result.current.connection.updates).toBe("live");
    expect(view.result.current.connection.generation).toBe(generation);
    expect(view.result.current.status.data?.tools[0].active_profile).toBe("changed-offline");
  });

  it("backs off repeated immediate EOFs without resetting forms or retrying after disconnect", async () => {
    vi.useFakeTimers();
    const fetcher = mockAPI(undefined, (url) => url.pathname === "/api/v1/events"
      ? new Response("", { headers: { "Content-Type": "text/event-stream" } }) : undefined);
    connect(conn);
    const view = renderHook(() => useConnection());
    await act(async () => {});
    const generation = view.result.current.generation;
    let attempts = 1;
    for (const delay of [1_000, 2_000, 4_000, 8_000, 16_000, 30_000, 30_000]) {
      await act(async () => { await vi.advanceTimersByTimeAsync(delay - 1); });
      expect(requestCount(fetcher, "/api/v1/events")).toBe(attempts);
      await act(async () => { await vi.advanceTimersByTimeAsync(1); });
      expect(requestCount(fetcher, "/api/v1/events")).toBe(++attempts);
      expect(view.result.current.generation).toBe(generation);
    }
    act(() => disconnect());
    await act(async () => { await vi.advanceTimersByTimeAsync(60_000); });
    expect(requestCount(fetcher, "/api/v1/events")).toBe(attempts);
  });

  it("reconnects a silent stream and cancels its blocked reader", async () => {
    vi.useFakeTimers();
    const first = liveFeed();
    const second = liveFeed();
    let feed = first;
    const fetcher = mockAPI(undefined, (url) => url.pathname === "/api/v1/events" ? feed.response : undefined);
    connect(conn);
    const view = renderHook(() => useConnection());
    await act(async () => {});
    await act(async () => { await vi.advanceTimersByTimeAsync(44_999); });
    expect(view.result.current.updates).toBe("live");
    feed = second;
    await act(async () => { await vi.advanceTimersByTimeAsync(1); });
    expect(first.cancelled).toHaveBeenCalledTimes(1);
    expect(view.result.current.updates).toBe("reconnecting");
    await act(async () => { await vi.advanceTimersByTimeAsync(1_000); });
    expect(requestCount(fetcher, "/api/v1/events")).toBe(2);
    expect(view.result.current.updates).toBe("live");
  });

  it.each([401, 403])("clears data and requires reconnect when only the stream returns HTTP %s", async (status) => {
    vi.useFakeTimers();
    const fetcher = mockAPI(undefined, (url) => url.pathname === "/api/v1/events" ? json({ error: "invalid token" }, status) : undefined);
    connect(conn);
    render(<DashboardPage />);
    await act(async () => {});
    expect(screen.getByText("caam rejected the token. Paste the current one.")).toBeInTheDocument();
    expect(screen.getByLabelText("API token")).toHaveValue("");
    expect(screen.queryByText("work · work@example.test")).not.toBeInTheDocument();
    const stoppedAt = fetcher.mock.calls.length;
    await act(async () => { await vi.advanceTimersByTimeAsync(60_000); });
    expect(fetcher).toHaveBeenCalledTimes(stoppedAt);
  });

  it("ignores a rejected old stream after the user changes the token", async () => {
    vi.useFakeTimers();
    const old = pendingResponse();
    const feed = liveFeed();
    let attempts = 0;
    const fetcher = mockAPI(undefined, (url) => {
      if (url.pathname !== "/api/v1/events") return undefined;
      return ++attempts === 1 ? old.promise : feed.response;
    });
    connect(conn);
    const view = renderHook(() => useConnection());
    await act(async () => {});
    const oldSignal = fetcher.mock.calls[0][1]?.signal;
    await act(async () => { connect({ ...conn, token: "current-token" }); });
    expect(oldSignal?.aborted).toBe(true);
    await act(async () => { old.resolve(json({ error: "old token" }, 401)); });
    expect(view.result.current.conn?.token).toBe("current-token");
    expect(view.result.current.rejected).toBe(false);
    expect(view.result.current.updates).toBe("live");
  });

  it("keeps the 15-second fallback tick after an off-tick live refresh", async () => {
    vi.useFakeTimers();
    const feed = liveFeed();
    const data = fixtures();
    let unavailable = false;
    mockAPI(data, (url) => {
      if (url.pathname !== "/api/v1/events") return undefined;
      return unavailable ? json({ error: "stream unavailable" }, 503) : feed.response;
    });
    connect(conn);
    const view = renderHook(() => useApi("status", api.status));
    await act(async () => { await vi.advanceTimersByTimeAsync(100); });
    expect(view.result.current.data?.tools[0].active_profile).toBe("work");
    unavailable = true;
    data.status.tools[0].active_profile = "changed-without-stream";
    await act(async () => { feed.close(); });
    await act(async () => { await vi.advanceTimersByTimeAsync(14_899); });
    expect(view.result.current.data?.tools[0].active_profile).toBe("work");
    await act(async () => { await vi.advanceTimersByTimeAsync(1); });
    expect(view.result.current.data?.tools[0].active_profile).toBe("changed-without-stream");
  });

  it("retains a slower healthy-stream refresh for time-based and coordinator changes", async () => {
    vi.useFakeTimers();
    const feed = liveFeed();
    const data = fixtures();
    const fetcher = mockAPI(data, (url) => url.pathname === "/api/v1/events" ? feed.response : undefined);
    connect(conn);
    const view = renderHook(() => useApi("coordinators", api.coordinators));
    await act(async () => { await vi.advanceTimersByTimeAsync(100); });
    const before = requestCount(fetcher, "/api/v1/coordinators");
    data.coordinators.coordinators[0].status = "unreachable";
    for (let tick = 0; tick < 3; tick++) {
      await act(async () => {
        feed.send("event: ping\ndata: {}\n\n");
        await vi.advanceTimersByTimeAsync(15_000);
      });
    }
    expect(requestCount(fetcher, "/api/v1/coordinators")).toBe(before);
    // The fallback timer checks the minute cadence every 15 seconds. A recent
    // invalidation may place the next refresh between 60 and 75 seconds later.
    for (let tick = 0; tick < 2; tick++) {
      await act(async () => {
        feed.send("event: ping\ndata: {}\n\n");
        await vi.advanceTimersByTimeAsync(15_000);
      });
    }
    expect(requestCount(fetcher, "/api/v1/coordinators")).toBe(before + 1);
    expect(view.result.current.data?.coordinators[0].status).toBe("unreachable");
  });
});
