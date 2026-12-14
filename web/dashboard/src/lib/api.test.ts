import { afterEach, describe, expect, it, vi } from "vitest";
import { describeEvent } from "./activity";
import {
  ApiError,
  api,
  claudeOwnership,
  connectionFromFragment,
  DEFAULT_API_BASE,
  normalizeBaseUrl,
  parseIsolatedProfiles,
  parseQuota,
  streamEvents,
} from "./api";

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("OpenCode V2 selector contract", () => {
  const conn = { baseUrl: DEFAULT_API_BASE, token: "opencode-fixture-token" };
  const account = { integration: "provider", id: "cred_active", method: "oauth", active: true };
  const inventory = { action: "list", revision: "de".repeat(32), native: [account], isolated: [] };

  it("projects public selectors and never retains provider values from replies", async () => {
    const fetcher = vi.fn()
      .mockResolvedValueOnce(new Response(JSON.stringify({ profiles: [{ name: "work", locked: false, secrets: "opaque" }] })))
      .mockResolvedValueOnce(new Response(JSON.stringify({ ...inventory, profile: "work", native: [
        { ...account, label: "opaque", value: { access: "opaque" } },
      ] })));
    vi.stubGlobal("fetch", fetcher);
    const profiles = await api.openCodeProfiles(conn);
    const result = await api.openCodeList(conn, "work");
    expect(profiles).toEqual([{ name: "work", locked: false }]);
    expect(result.native).toEqual([account]);
    expect(JSON.stringify(result)).not.toContain("opaque");
    expect(fetcher.mock.calls[0][1]).toMatchObject({ method: "GET" });
    expect(fetcher.mock.calls[1][1]).toMatchObject({ method: "POST", cache: "no-store", redirect: "error" });
    expect(JSON.parse(fetcher.mock.calls[1][1].body)).toEqual({ action: "list", profile: "work" });
  });

  it.each([
    { action: "switch" }, { profile: "another" }, { isolated: [account] }, { revision: "stale" },
    { native: [{ ...account, id: undefined }] }, { native: [{ ...account, method: "env" }] },
    { native: [{ ...account, active: false }] }, { native: [{ ...account, shared: "false" }] },
    { native: [account, { ...account, id: "another" }] }, { native: [account, { ...account, active: false }] },
  ])("rejects mismatched, malformed or ambiguous inventory %j", async (change) => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ ...inventory, ...change }))));
    await expect(api.openCodeList(conn)).rejects.toBeInstanceOf(ApiError);
  });
});

describe("explicit quota credential sources", () => {
  const conn = { baseUrl: "http://127.0.0.1:7892", token: "quota-fixture-token" };
  const result = { source: "vault", credential_source: "saved", tool: "codex", checked_at: "2026-12-08T18:00:00Z", results: [
    { profile: "work", status: "ok", code: "quota_measured", message: "Measured quota", checked_at: "2026-12-08T18:00:00Z", headroom_percent: 40,
      windows: [{ label: "Primary window", used_percent: 60 }] },
  ] };

  it("posts an explicit vault-only selection and checks the exact returned accounts", async () => {
    const fetcher = vi.fn(async () => new Response(JSON.stringify(result)));
    vi.stubGlobal("fetch", fetcher);
    expect((await api.quota(conn, "codex", ["work"])).results[0].headroom_percent).toBe(40);
    const [url, init] = fetcher.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("http://127.0.0.1:7892/api/v1/actions/quota");
    expect(JSON.parse(String(init.body))).toEqual({ source: "vault", credential_source: "saved", tool: "codex", profiles: ["work"] });
    expect(init).toMatchObject({ method: "POST", cache: "no-store", redirect: "error" });
    expect(url).not.toContain(conn.token);
  });

  it.each(["grok", "cursor", "agy"] as const)("measures the selected %s vault account without changing namespaces", async (tool) => {
    const fetcher = vi.fn(async () => new Response(JSON.stringify({ ...result, tool })));
    vi.stubGlobal("fetch", fetcher);
    expect(await api.quota(conn, tool, ["work"])).toMatchObject({ source: "vault", tool, results: [{ profile: "work", headroom_percent: 40 }] });
    const [, init] = fetcher.mock.calls[0] as unknown as [string, RequestInit];
    expect(JSON.parse(String(init.body))).toEqual({ source: "vault", credential_source: "saved", tool, profiles: ["work"] });
    expect(init).toMatchObject({ method: "POST", cache: "no-store", redirect: "error" });
  });

  it.each(["claude", "codex", "agy"] as const)("binds current native %s credentials to one explicit saved account", async (tool) => {
    const fetcher = vi.fn(async () => new Response(JSON.stringify({ ...result, tool, credential_source: "live" })));
    vi.stubGlobal("fetch", fetcher);
    const controller = new AbortController();
    expect(await api.quota(conn, tool, ["work"], "live", controller.signal))
      .toMatchObject({ source: "vault", credential_source: "live", tool, results: [{ profile: "work", headroom_percent: 40 }] });
    const [, init] = fetcher.mock.calls[0] as unknown as [string, RequestInit];
    expect(JSON.parse(String(init.body))).toEqual({ source: "vault", credential_source: "live", tool, profiles: ["work"] });
    expect(init.signal).toBe(controller.signal);
  });

  it.each(["claude", "codex", "grok", "cursor", "agy"] as const)("measures the exact registered %s account without a vault snapshot", async (tool) => {
    const fetcher = vi.fn(async () => new Response(JSON.stringify({ ...result, source: "isolated", credential_source: "isolated", tool })));
    vi.stubGlobal("fetch", fetcher);
    const controller = new AbortController();
    expect(await api.quota(conn, tool, ["work"], "isolated", controller.signal))
      .toMatchObject({ source: "isolated", credential_source: "isolated", tool, results: [{ profile: "work", headroom_percent: 40 }] });
    const [, init] = fetcher.mock.calls[0] as unknown as [string, RequestInit];
    expect(JSON.parse(String(init.body))).toEqual({ source: "isolated", credential_source: "isolated", tool, profiles: ["work"] });
    expect(init.signal).toBe(controller.signal);
  });

  it.each([
    { source: "vault", credential_source: "saved" }, { source: "vault", credential_source: "live" },
    { source: "vault", credential_source: "isolated" }, { source: "isolated", credential_source: "saved" },
    { source: "isolated", credential_source: "live" }, { source: "isolated", credential_source: undefined },
  ])("refuses a same-named isolated response from the wrong source %j", async (change) => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ ...result, ...change }))));
    await expect(api.quota(conn, "codex", ["work"], "isolated")).rejects.toBeInstanceOf(ApiError);
  });

  it("does not accept an isolated account as a saved or current native measurement", async () => {
    const fetcher = vi.fn(async () => new Response(JSON.stringify({ ...result, source: "isolated", credential_source: "isolated" })));
    vi.stubGlobal("fetch", fetcher);
    await expect(api.quota(conn, "codex", ["work"], "saved")).rejects.toThrow(/different credential source/);
    await expect(api.quota(conn, "codex", ["work"], "live")).rejects.toThrow(/different credential source/);
  });

  it.each([
    { tool: "grok", profiles: ["work"] }, { tool: "cursor", profiles: ["work"] },
    { tool: "claude", profiles: [] }, { tool: "codex", profiles: ["work", "personal"] },
    { tool: "agy", profiles: [] }, { tool: "agy", profiles: ["work", "personal"] },
  ] as const)("refuses an unsupported native selection before making requests: %j", async ({ tool, profiles }) => {
    const fetcher = vi.fn();
    vi.stubGlobal("fetch", fetcher);
    await expect(api.quota(conn, tool, [...profiles], "live")).rejects.toBeInstanceOf(ApiError);
    expect(fetcher).not.toHaveBeenCalled();
  });

  it.each(["saved", "live"] as const)("rejects a reply from a different credential source than %s", async (credentialSource) => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ ...result,
      credential_source: credentialSource === "saved" ? "live" : "saved",
    }))));
    await expect(api.quota(conn, "codex", ["work"], credentialSource)).rejects.toThrow(/different credential source/);
  });

  it.each([
    { credential_source: undefined }, { credential_source: "isolated" },
    { credential_source: "live", tool: "grok" }, { credential_source: "live", results: [] },
    { credential_source: "live", results: [result.results[0], { ...result.results[0], profile: "personal" }] },
  ])("rejects missing or impossible source provenance %j", (change) => {
    expect(() => parseQuota({ ...result, ...change })).toThrow(/invalid quota/);
  });

  it.each(["gemini", "opencode", "unknown"])("rejects quota for unsupported provider %s", (tool) => {
    expect(() => parseQuota({ ...result, tool })).toThrow(/invalid quota/);
  });

  it.each([
    { source: "isolated" }, { tool: "claude" }, { results: [] },
    { results: [{ ...result.results[0], profile: "other" }] },
    { results: [result.results[0], result.results[0]] },
  ])("rejects another source or incomplete account set %j", async (change) => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ ...result, ...change }))));
    await expect(api.quota(conn, "codex", ["work"])).rejects.toBeInstanceOf(ApiError);
  });

  it.each([
    { status: "unavailable" }, { headroom_percent: 101 }, { headroom_percent: -1 }, { headroom_percent: undefined },
    { windows: [{ label: "Primary", used_percent: -5 }] }, { checked_at: "not a date" },
  ])("rejects fabricated capacity or malformed measurement %j", (change) => {
    expect(() => parseQuota({ ...result, results: [{ ...result.results[0], ...change }] })).toThrow(/invalid quota/);
  });

  it("keeps missing utilization distinct from an explicit measured zero", () => {
    const parsed = parseQuota({ ...result, results: [{ ...result.results[0], status: "degraded", headroom_percent: undefined,
      windows: [{ label: "General", used_percent: 0 }, { label: "Opus" }] }] });
    expect(parsed.results[0].headroom_percent).toBeUndefined();
    expect(parsed.results[0].windows.map((window) => window.used_percent)).toEqual([0, undefined]);
  });

  const credits = {
    eligible: true, available_count: 3, by_kind: { full: 1, fable: 2 },
    grants: [
      { kind: "full", resets_left: 1, ends_at: "2026-12-20T18:00:00Z", usable_now: true, gives_back_weekly: true },
      { kind: "fable", resets_left: 2, usable_now: false, gives_back_weekly: false },
    ],
  };
  const withCredits = (inventory: unknown) => ({ ...result, tool: "claude", results: [{ ...result.results[0], reset_credits: inventory }] });

  it("projects only display-safe reset fields without changing quota headroom", () => {
    const privateFields = { id: "private-redemption-marker", next_grant_id: "private-next-marker", event_props: { value: "private-event-marker" } };
    const input = { ...credits, ...privateFields,
      grants: credits.grants.map((grant) => ({ ...grant, ...privateFields, label: "private-label-marker" })),
    };
    const parsed = parseQuota(withCredits(input));
    expect(parsed.results[0].reset_credits).toEqual(credits);
    expect(parsed.results[0].headroom_percent).toBe(40);
    expect(parsed.results[0].windows).toEqual(result.results[0].windows);
    expect(JSON.stringify(parsed)).not.toContain("private-");
    input.grants[0].resets_left = 9;
    expect(parsed.results[0].reset_credits?.grants[0].resets_left).toBe(1);
  });

  it.each([
    undefined, null, [], {},
    { ...credits, eligible: "true" }, { ...credits, available_count: 4 }, { ...credits, available_count: -1 },
    { ...credits, by_kind: { full: 3 } }, { ...credits, by_kind: { full: 1, fable: 2, unexpected: 0 } },
    { ...credits, ineligible_reason: "private-provider-message" },
    { ...credits, grants: [{ kind: "full", resets_left: 1, ends_at: "invalid" }] },
    { ...credits, grants: [{ kind: "full", resets_left: 1, ends_at: "12" }] },
    { ...credits, available_count: 1, by_kind: { full: 1 }, grants: [{ kind: "full", resets_left: 1, usable_now: "false" }] },
    { ...credits, available_count: 1, by_kind: { full: 1 }, grants: [{ kind: "full", resets_left: 1, gives_back_weekly: null }] },
    { ...credits, available_count: 1, by_kind: { full: 1 }, grants: [{ kind: "full", resets_left: 1.5 }] },
    { ...credits, available_count: 1, by_kind: { full: 1 }, grants: [{ kind: "full", resets_left: 0 }] },
    { ...credits, available_count: 1, by_kind: { full: 1 }, grants: [{ kind: "unknown", resets_left: 1 }] },
    { ...credits, available_count: Number.MAX_SAFE_INTEGER + 1 },
    { ...credits, available_count: Number.MAX_SAFE_INTEGER, by_kind: { full: Number.MAX_SAFE_INTEGER },
      grants: [{ kind: "full", resets_left: Number.MAX_SAFE_INTEGER }, { kind: "full", resets_left: 1 }] },
    { eligible: true, available_count: 129, by_kind: { full: 129 }, grants: Array.from({ length: 129 }, () => ({ kind: "full", resets_left: 1 })) },
    { ...credits, eligible: false },
  ])("discards malformed optional reset inventory while retaining measured quota %#", (inventory) => {
    const parsed = parseQuota(withCredits(inventory));
    expect(parsed.results[0].reset_credits).toBeUndefined();
    expect(parsed.results[0].headroom_percent).toBe(40);
    expect(parsed.results[0].windows).toEqual(result.results[0].windows);
  });

  it("distinguishes absent, empty, ineligible and unknown-usability reset inventory", () => {
    expect(parseQuota(withCredits(undefined)).results[0].reset_credits).toBeUndefined();
    const empty = { eligible: true, available_count: 0, by_kind: {}, grants: [] };
    expect(parseQuota(withCredits(empty)).results[0].reset_credits).toEqual(empty);
    const ineligible = { ...empty, eligible: false, ineligible_reason: "cli_version" };
    expect(parseQuota(withCredits(ineligible)).results[0].reset_credits).toEqual(ineligible);
    const unknown = { eligible: true, available_count: 1, by_kind: { session: 1 }, grants: [{ kind: "session", resets_left: 1 }] };
    const parsed = parseQuota(withCredits(unknown));
    expect(parsed.results[0].reset_credits).toEqual(unknown);
    expect(parsed.results[0].reset_credits?.grants[0].usable_now).toBeUndefined();
  });

  it.each(["unavailable", "unsupported", "changed"])("drops reset inventory from a %s observation", (status) => {
    const parsed = parseQuota({ ...result, tool: "claude", results: [{ ...result.results[0], status,
      headroom_percent: undefined, windows: [], reset_credits: credits }] });
    expect(parsed.results[0].reset_credits).toBeUndefined();
  });

  it("does not allow reset inventory to invent capacity or migrate to another provider", () => {
    const body = withCredits(credits);
    const degraded = parseQuota({ ...body, results: [{ ...body.results[0], status: "degraded", headroom_percent: undefined }] });
    expect(degraded.results[0].reset_credits).toEqual(credits);
    expect(degraded.results[0].headroom_percent).toBeUndefined();
    expect(parseQuota({ ...body, tool: "codex" }).results[0].reset_credits).toBeUndefined();
  });
});

describe("Claude account ownership", () => {
  it("requires the verification flag and both stable IDs before claiming ownership", () => {
    expect(claudeOwnership()).toBe("Account ownership unavailable");
    expect(claudeOwnership({ email: "operator@example.test", identity_verified: true })).toBe("Unverified ownership");
    expect(claudeOwnership({ account_id: "a", organization_id: "b" })).toContain("Unverified ownership");
  });
});

describe("isolated source contract", () => {
  const conn = { baseUrl: "http://127.0.0.1:7892", token: "isolated-fixture-token" };
  const source = { source: "isolated" as const, tool: "codex" as const, name: "work", locked: false, snapshot_available: true };

  it("keeps empty, unavailable, and available registrations distinct", () => {
    for (const available of [true, false]) {
      expect(parseIsolatedProfiles({ available, supported_tools: ["claude", "codex", "gemini", "agy", "grok", "cursor"], profiles: [] }))
        .toMatchObject({ available, count: 0, profiles: [] });
    }
    expect(parseIsolatedProfiles({ available: true, supported_tools: ["codex"], profiles: [source] }).profiles[0].source).toBe("isolated");
    expect(parseIsolatedProfiles({ available: true, supported_tools: ["agy"], profiles: [{ ...source, tool: "agy" }] }))
      .toMatchObject({ count: 1, profiles: [{ source: "isolated", tool: "agy", name: "work" }] });
    expect(parseIsolatedProfiles({ available: true, supported_tools: ["grok"], profiles: [{ ...source, tool: "grok" }] }))
      .toMatchObject({ count: 1, profiles: [{ source: "isolated", tool: "grok", name: "work" }] });
    expect(parseIsolatedProfiles({ available: true, supported_tools: ["cursor"], profiles: [{ ...source, tool: "cursor" }] }))
      .toMatchObject({ count: 1, profiles: [{ source: "isolated", tool: "cursor", name: "work" }] });
  });

  it.each([
    { ...source, source: "vault" }, { ...source, tool: "unsupported" }, { ...source, locked: true },
    { ...source, snapshot_available: "true" }, { ...source, name: "" },
  ])("rejects ambiguous or inconsistent isolated profile data %j", (profile) => {
    expect(() => parseIsolatedProfiles({ available: true, supported_tools: ["codex"], profiles: [profile] })).toThrow(/invalid isolated profile/);
  });

  it("sends the source namespace and exact source/destination to a distinct endpoint", async () => {
    const fetcher = vi.fn(async () => new Response(JSON.stringify({ success: true, published: true,
      source: "isolated", tool: "codex", source_profile: "work", profile: "saved" })));
    vi.stubGlobal("fetch", fetcher);
    await expect(api.backupIsolated(conn, source, "saved")).resolves.toMatchObject({ source: "isolated", published: true });
    const [url, init] = fetcher.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("http://127.0.0.1:7892/api/v1/actions/backup-isolated");
    expect(JSON.parse(String(init.body))).toEqual({ source: "isolated", tool: "codex", source_profile: "work", profile: "saved" });
    expect(init).toMatchObject({ method: "POST", credentials: "omit", redirect: "error", cache: "no-store" });
    expect(url).not.toContain(conn.token);
  });

  it.each([
    { source: "vault" }, { tool: "claude" }, { source_profile: "other" }, { profile: "other" }, { published: false },
  ])("rejects mismatched snapshot acknowledgements %j", async (change) => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ success: true, published: true,
      source: "isolated", tool: "codex", source_profile: "work", profile: "saved", ...change }))));
    await expect(api.backupIsolated(conn, source, "saved")).rejects.toBeInstanceOf(ApiError);
  });
});

describe("connectionFromFragment", () => {
  it("reads the token and API address caam serve --dashboard-url prints", () => {
    expect(connectionFromFragment("#api=http%3A%2F%2F127.0.0.1%3A9000%2F&token=tok%2B%2F%3D")).toEqual({
      baseUrl: "http://127.0.0.1:9000",
      token: "tok+/=",
    });
  });

  it("defaults the API address", () => {
    expect(connectionFromFragment("#token=abc")).toEqual({ baseUrl: DEFAULT_API_BASE, token: "abc" });
  });

  it("ignores fragments without a token", () => {
    expect(connectionFromFragment("")).toBeNull();
    expect(connectionFromFragment("#section")).toBeNull();
    expect(connectionFromFragment("#token=")).toBeNull();
  });
});

describe("loopback request boundary", () => {
  it.each([
    "https://example.com:7892", "http://localhost.evil.test:7892", "http://localhost:7892@evil.test",
    "http://127.0.0.1:7892/api/v1", "http://[::1]:7892/?token=secret", "file:///tmp/api",
    "http://user:token@127.0.0.1:7892", "http://127.0.0.1:7892#token", "http://127.0.0.2:7892",
  ])("never sends a credential to invalid origin %s", async (baseUrl) => {
    const fetcher = vi.fn();
    vi.stubGlobal("fetch", fetcher);
    await expect(api.status({ baseUrl, token: "fixture" })).rejects.toThrow(/loopback/);
    expect(fetcher).not.toHaveBeenCalled();
  });

  it("accepts IPv6 loopback and normalizes valid local origins", () => {
    expect(normalizeBaseUrl("http://[::1]:7892/")).toBe("http://[::1]:7892");
    expect(normalizeBaseUrl("https://localhost:7892/")).toBe("https://localhost:7892");
    expect(() => connectionFromFragment("#api=https://example.com&token=fixture")).toThrow(/loopback/);
  });
});

describe("api requests", () => {
  const conn = { baseUrl: "http://127.0.0.1:7892/", token: "secret" };

  it("sends the bearer token", async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ coordinators: [] }), { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);

    await expect(api.coordinators(conn)).resolves.toEqual({ coordinators: [] });
    const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("http://127.0.0.1:7892/api/v1/coordinators");
    expect((init.headers as Record<string, string>).Authorization).toBe("Bearer secret");
    expect(init).toMatchObject({ credentials: "omit", redirect: "error", cache: "no-store", referrerPolicy: "no-referrer" });
    expect(url).not.toContain(conn.token);
  });

  it("posts actions as JSON", async () => {
    const fetchMock = vi.fn(
      async () => new Response(JSON.stringify({ success: true, tool: "claude", profile: "work" })),
    );
    vi.stubGlobal("fetch", fetchMock);

    await api.activate(conn, "claude", "work");
    const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("http://127.0.0.1:7892/api/v1/actions/activate");
    expect(init.method).toBe("POST");
    expect(JSON.parse(init.body as string)).toEqual({ tool: "claude", profile: "work" });
    expect((init.headers as Record<string, string>)["Content-Type"]).toBe("application/json");
  });

  it("surfaces the API's error message and a rejected token", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(JSON.stringify({ error: "invalid token" }), { status: 401 })),
    );
    const err = await api.status(conn).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).message).toBe("caam rejected the token. Paste the current one.");
    expect((err as ApiError).unauthorized).toBe(true);
  });

  it("explains an unreachable server", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new TypeError("Failed to fetch");
      }),
    );
    const err = (await api.status(conn).catch((e: unknown) => e)) as ApiError;
    expect(err.status).toBe(0);
    expect(err.message).toContain("caam serve");
  });

  it.each([null, {}, { profiles: [{}] }, { profiles: "not-an-array" }])("rejects malformed profile data %j", async (body) => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(body))));
    await expect(api.profiles(conn)).rejects.toThrow("invalid profile data");
  });

  it.each([{ identity_verified: "true" }, { organization_id: ["org"] }])("rejects malformed ownership data %j", async (identity) => {
    const profile = { tool: "claude", name: "work", active: false, system: false, identity };
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ profiles: [profile] }))));
    await expect(api.profiles(conn)).rejects.toThrow("invalid profile data");
  });

  it.each([{ tags: [42] }, { tags: "work" }, { description: {} }])("rejects malformed operator labels %j", async (labels) => {
    const profile = { tool: "codex", name: "work", active: false, system: false, ...labels };
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ profiles: [profile] }))));
    await expect(api.profiles(conn)).rejects.toThrow("invalid profile data");
  });

  it("rejects unreadable JSON and malformed action acknowledgements", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response("not json")));
    await expect(api.status(conn)).rejects.toThrow("unreadable response");
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ success: "true" }))));
    await expect(api.activate(conn, "grok", "fresh")).rejects.toThrow("invalid action result");
  });

  it("rejects a mismatched usage period instead of labeling it as current", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({
      available: true, period: "24h", since: "2026-10-07T10:00:00Z", until: "2026-10-07T11:00:00Z", usage: [],
    }))));
    await expect(api.usage(conn, "7d")).rejects.toThrow("different period");
  });
});

describe("describeEvent", () => {
  it("describes switches with their reason", () => {
    expect(
      describeEvent({
        timestamp: "2026-10-07T10:00:00Z",
        type: "switch",
        tool: "claude",
        profile: "home",
        details: { from: "work", reason: "rate_limit" },
      }),
    ).toBe("Switched claude from work to home (rate limit)");
  });

  it("describes errors", () => {
    expect(
      describeEvent({
        timestamp: "2026-10-07T10:00:00Z",
        type: "error",
        tool: "codex",
        profile: "a",
        details: { error: "refresh failed" },
      }),
    ).toBe("Error on codex a: refresh failed");
  });
});


function streamCallbacks() {
  return { onOpen: vi.fn(), onActivity: vi.fn(), onInvalidate: vi.fn() };
}

function streamResponse(chunks: Uint8Array[], close = true, cancel = vi.fn()) {
  return new Response(new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) controller.enqueue(chunk);
      if (close) controller.close();
    },
    cancel,
  }), { headers: { "Content-Type": "text/event-stream; charset=utf-8" } });
}

describe("authenticated live updates", () => {
  const conn = { baseUrl: "http://127.0.0.1:7892/", token: "stream-secret" };
  const frame = "event: resync\ndata: {\"type\":\"resync\",\"data\":{\"resources\":[\"profiles\",\"usage\"]}}\n\n";

  it("sends credentials only in the header and confines the stream to loopback", async () => {
    const fetcher = vi.fn(async () => streamResponse([]));
    vi.stubGlobal("fetch", fetcher);
    await streamEvents(conn, new AbortController().signal, streamCallbacks());
    const [url, init] = fetcher.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("http://127.0.0.1:7892/api/v1/events");
    expect(url).not.toContain(conn.token);
    expect(init).toMatchObject({
      headers: { Authorization: "Bearer stream-secret", Accept: "text/event-stream" },
      credentials: "omit", redirect: "error", cache: "no-store", referrerPolicy: "no-referrer",
    });
    await expect(streamEvents({ ...conn, baseUrl: "https://example.test" }, new AbortController().signal, streamCallbacks()))
      .rejects.toThrow(/loopback/);
    expect(fetcher).toHaveBeenCalledTimes(1);
  });

  it("handles UTF-8, CR/LF/CRLF, comments and multiline data split at every byte", async () => {
    const transcript = "\uFEFF: héartbeat\r\n\r\n" +
      "event: ping\rdata: {\"time\":\"now\"}\r\r" +
      "event: resync\r\ndata: {\"type\":\"resync\",\"data\":{\r\n" +
      "data: \"resources\":[\"profiles\",\"usage\",\"未来\",\"profiles\"]}}\r\n\r\n" +
      "event: profile_activated\ndata: {\"data\":{\"profile\":\"málaga\"}}\n\n" +
      "event: future_event\ndata: ignored\n\n";
    const bytes = new TextEncoder().encode(transcript);
    const callbacks = streamCallbacks();
    vi.stubGlobal("fetch", vi.fn(async () => streamResponse(Array.from(bytes, (byte) => Uint8Array.of(byte)))));
    await streamEvents(conn, new AbortController().signal, callbacks);
    expect(callbacks.onOpen).toHaveBeenCalledTimes(1);
    expect(callbacks.onInvalidate.mock.calls).toEqual([
      [["profiles", "usage"]],
      [["status", "profiles", "usage", "activity"]],
    ]);
  });

  it("accepts a resync frame at every two-chunk split and never needs a replay ID", async () => {
    const bytes = new TextEncoder().encode("id: ignored\nretry: 1\n" + frame);
    for (let split = 0; split <= bytes.length; split++) {
      const callbacks = streamCallbacks();
      vi.stubGlobal("fetch", vi.fn(async () => streamResponse([bytes.slice(0, split), bytes.slice(split)])));
      await streamEvents(conn, new AbortController().signal, callbacks);
      expect(callbacks.onInvalidate.mock.calls, "split " + split).toEqual([[["profiles", "usage"]]]);
    }
  });

  it("discards a truncated final event and treats backups only as invalidations", async () => {
    const callbacks = streamCallbacks();
    const text = "event: profile_backed_up\ndata: {\"data\":{\"profile\":\"untrusted-payload\"}}\n\n" +
      frame.slice(0, -1);
    vi.stubGlobal("fetch", vi.fn(async () => streamResponse([new TextEncoder().encode(text)])));
    await streamEvents(conn, new AbortController().signal, callbacks);
    expect(callbacks.onInvalidate.mock.calls).toEqual([[["status", "profiles", "usage", "activity"]]]);
  });

  it.each([
    { name: "unterminated line", text: "data: " + "x".repeat(65_537) },
    { name: "many ignored lines", text: ": ignored field\n".repeat(5_000) },
  ])("bounds a frame with $name and releases its reader", async ({ text }) => {
    const cancelled = vi.fn();
    const callbacks = streamCallbacks();
    vi.stubGlobal("fetch", vi.fn(async () => streamResponse([new TextEncoder().encode(text)], false, cancelled)));
    await expect(streamEvents(conn, new AbortController().signal, callbacks)).rejects.toThrow("oversized live update");
    expect(callbacks.onInvalidate).not.toHaveBeenCalled();
    expect(cancelled).toHaveBeenCalledTimes(1);
  });

  it("bounds each frame rather than the lifetime of a valid connection", async () => {
    const callbacks = streamCallbacks();
    vi.stubGlobal("fetch", vi.fn(async () => streamResponse([new TextEncoder().encode(frame.repeat(1_000))])));
    await streamEvents(conn, new AbortController().signal, callbacks);
    expect(callbacks.onInvalidate).toHaveBeenCalledTimes(1_000);
  });

  it.each(["not JSON", "{\"data\":{\"resources\":\"profiles\"}}"])("rejects malformed resync data %s", async (data) => {
    const callbacks = streamCallbacks();
    vi.stubGlobal("fetch", vi.fn(async () => streamResponse([new TextEncoder().encode("event: resync\ndata: " + data + "\n\n")])));
    await expect(streamEvents(conn, new AbortController().signal, callbacks)).rejects.toBeInstanceOf(ApiError);
    expect(callbacks.onInvalidate).not.toHaveBeenCalled();
  });

  it.each([401, 403])("reports a rejected token on HTTP %s", async (status) => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response("private server response", { status })));
    const error = await streamEvents(conn, new AbortController().signal, streamCallbacks()).catch((error: unknown) => error);
    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).unauthorized).toBe(true);
    expect((error as ApiError).message).not.toContain("private server response");
  });

  it("rejects an ordinary response instead of treating it as a live stream", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response("{}", { headers: { "Content-Type": "application/json" } })));
    await expect(streamEvents(conn, new AbortController().signal, streamCallbacks())).rejects.toThrow("periodic refresh");
  });

  it("aborts a pending read and releases the body without another event", async () => {
    const cancelled = vi.fn();
    const controller = new AbortController();
    const callbacks = streamCallbacks();
    let opened!: () => void;
    const ready = new Promise<void>((resolve) => { opened = resolve; });
    callbacks.onOpen.mockImplementation(opened);
    vi.stubGlobal("fetch", vi.fn(async () => streamResponse([], false, cancelled)));
    const reading = streamEvents(conn, controller.signal, callbacks);
    await ready;
    controller.abort();
    await expect(reading).rejects.toMatchObject({ name: "AbortError" });
    expect(cancelled).toHaveBeenCalledTimes(1);
    expect(callbacks.onInvalidate).not.toHaveBeenCalled();
  });
});
