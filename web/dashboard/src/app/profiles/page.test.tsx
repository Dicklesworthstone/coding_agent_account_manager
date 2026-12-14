import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { connect, disconnect, resetConnectionForTests } from "@/lib/connection";
import type { IsolatedProfileInfo, ProfileInfo } from "@/lib/api";
import ProfilesPage from "./page";

vi.mock("next/navigation", () => ({
  usePathname: () => "/profiles",
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), prefetch: vi.fn() }),
  useSearchParams: () => new URLSearchParams("q=claude"),
}));
vi.mock("framer-motion", () => ({
  motion: { div: ({ children }: React.PropsWithChildren) => <div>{children}</div> },
  AnimatePresence: ({ children }: React.PropsWithChildren) => <>{children}</>,
}));

const conn = { baseUrl: "http://127.0.0.1:7892", token: "profile-fixture-token" };
function json(value: unknown, status = 200) {
  return new Response(JSON.stringify(value), { status });
}
type Body = { tool: string; profile: string; overwrite?: boolean; source?: string; source_profile?: string };
let saved: ProfileInfo[];
let isolatedSaved: IsolatedProfileInfo[];
let isolatedFailure: boolean;
let posts: { path: string; body: Body; signal?: AbortSignal | null }[];
let postReply: (path: string, body: Body) => Response | Promise<Response>;
let profileFailure: boolean;
let profileReads: number;

beforeEach(() => {
  window.localStorage.clear();
  window.history.replaceState(null, "", "/profiles");
  resetConnectionForTests();
  saved = [
    { tool: "claude", name: "work", active: true, system: false, identity: { email: "a@example.test" } },
    { tool: "claude", name: "home", active: false, system: false, identity: { email: "b@example.test" }, health: { status: "warning", cooldown_remaining: "4m" } },
    { tool: "codex", name: "main", active: true, system: false },
    { tool: "claude", name: "_backup_1", active: false, system: true },
  ];
  posts = [];
  isolatedSaved = [];
  isolatedFailure = false;
  profileFailure = false;
  profileReads = 0;
  postReply = (path, body) => {
    if (path.endsWith("/activate")) {
      saved.forEach((profile) => { if (profile.tool === body.tool) profile.active = profile.name === body.profile; });
      return json({ success: true, tool: body.tool, profile: body.profile, auto_backup: "_auto_1", warnings: ["Previous live login preserved"] });
    }
    if (!saved.some((profile) => profile.tool === body.tool && profile.name === body.profile)) {
      saved.push({ tool: body.tool, name: body.profile, active: false, system: false });
    }
    if (path.endsWith("/backup-isolated")) {
      return json({ success: true, published: true, source: "isolated", tool: body.tool,
        source_profile: body.source_profile, profile: body.profile, warnings: ["The two copies share one OAuth grant."] });
    }
    return json({ success: true, tool: body.tool, profile: body.profile });
  };
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const path = new URL(String(input)).pathname;
    if (init?.method === "POST") {
      const body = JSON.parse(String(init.body)) as Body;
      posts.push({ path, body, signal: init.signal });
      return postReply(path, body);
    }
    if (path === "/api/v1/status") return json({ version: "1", timestamp: "2026-10-07T18:00:00Z",
      tools: ["claude", "codex", "cursor", "gemini", "grok", "opencode", "agy"].map((tool) => ({ tool, logged_in: tool === "claude" })) });
    if (path === "/api/v1/isolated-profiles") return isolatedFailure ? json({ error: "isolated store unavailable" }, 503)
      : json({ available: true, supported_tools: ["claude", "codex", "gemini", "agy", "grok", "cursor"], count: isolatedSaved.length, profiles: isolatedSaved });
    if (path === "/api/v1/opencode/profiles") return json({ profiles: [{ name: "work", locked: false }, { name: "running", locked: true }] });
    profileReads += 1;
    return profileFailure ? json({ error: "vault unavailable" }, 503) : json({ count: saved.length, profiles: saved });
  }));
  connect(conn);
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

async function loaded() {
  render(<ProfilesPage />);
  return screen.findByRole("table", { name: "Saved profiles" });
}

describe("OpenCode V2 accounts", () => {
  const path = "/api/v1/actions/opencode";
  const revision = "49".repeat(32);
  const native = [
    { integration: "provider", id: "cred_primary", active: true, method: "key" },
    { integration: "provider", id: "cred_spare", active: false, method: "oauth" },
    { integration: "provider", id: "cred_expired", active: false, method: "oauth", needs_auth: true },
    { integration: "shared", id: "cred_shared", active: true, method: "oauth", shared: true },
    { integration: "shared", id: "cred_local", active: false, method: "key" },
    { integration: "external", id: "cred_external", active: true, method: "external" },
    { integration: "ambient", active: true, method: "env" },
  ];
  const isolated = [
    { integration: "provider", id: "cred_personal", active: true, method: "oauth" },
    { integration: "provider", id: "cred_second", active: false, method: "key" },
  ];
  const inventory = { action: "list", revision, native, isolated, profile: "work" };

  async function loadBoth() {
    postReply = () => json(inventory);
    await loaded();
    expect(await screen.findByRole("option", { name: "Native + running (locked)" })).toBeDisabled();
    fireEvent.change(screen.getByLabelText("OpenCode account sources"), { target: { value: "work" } });
    expect(posts).toHaveLength(0);
    fireEvent.click(screen.getByRole("button", { name: "Load OpenCode accounts" }));
    await screen.findByRole("table", { name: "OpenCode · Isolated profile work" });
    expect(posts[0]).toMatchObject({ path, body: { action: "list", profile: "work" } });
  }

  it("loads only on request and keeps shared, environment and unavailable accounts out of transfer actions", async () => {
    await loadBoth();
    const host = screen.getByRole("table", { name: "OpenCode · Native database" });
    expect(within(host).getByText("Login required")).toBeVisible();
    expect(within(host).getByText("Environment managed")).toBeVisible();
    expect(within(host).getByText("Externally managed")).toBeVisible();
    expect(within(host).getAllByText("Shared sign-in")).toHaveLength(2);
    expect(within(host).getAllByRole("button")).toHaveLength(2);
    fireEvent.change(screen.getByLabelText("OpenCode account sources"), { target: { value: "" } });
    expect(host).not.toBeInTheDocument();
    postReply = () => json({ action: "list", revision, native, isolated: [] });
    fireEvent.click(screen.getByRole("button", { name: "Load OpenCode accounts" }));
    const only = await screen.findByRole("table", { name: "OpenCode · Native database" });
    expect(within(only).getAllByRole("button")).toHaveLength(1);
    expect(posts[1].body).toEqual({ action: "list" });
  });

  it.each([
    ["switch", "native", "cred_spare", "Switch", "Native database"],
    ["switch", "isolated", "cred_second", "Switch", "Isolated profile work"],
    ["capture", "native", "cred_primary", "Capture in profile", "Isolated profile work"],
    ["activate", "isolated", "cred_personal", "Activate on host", "Native database"],
  ])("confirms %s and binds the requested credential to the loaded inventory", async (action, source, id, label, destination) => {
    const confirm = vi.spyOn(window, "confirm").mockReturnValueOnce(false).mockReturnValueOnce(true);
    await loadBoth();
    const selection = { action, source, integration: "provider", id, profile: "work" };
    postReply = () => json({ ...selection, success: true, message: "private server diagnostic" });
    const button = screen.getByRole("button", { name: new RegExp(`^${label} .* ${id}$`) });
    fireEvent.click(button);
    expect(posts).toHaveLength(1);
    expect(confirm).toHaveBeenLastCalledWith(expect.stringContaining(id));
    expect(confirm).toHaveBeenLastCalledWith(expect.stringContaining(destination));
    if (action !== "switch") expect(confirm).toHaveBeenLastCalledWith(expect.stringContaining("share one login"));
    fireEvent.click(button);
    await screen.findByText(new RegExp(`${destination} now uses ${id}`));
    expect(posts).toHaveLength(2);
    expect(posts[1].path).toBe(path);
    expect(posts[1].body).toEqual({ ...selection, revision });
    expect(screen.queryByText(/private server diagnostic/)).not.toBeInTheDocument();
    expect(button).not.toBeInTheDocument();
  });

  it.each([200, 409, 503])("does not replay an unconfirmed change or display server text (%s)", async (status) => {
    vi.spyOn(window, "confirm").mockReturnValue(true);
    await loadBoth();
    postReply = (_path, body) => json({ ...body, id: "wrong", success: true, error: "sensitive reply" }, status);
    fireEvent.click(screen.getByRole("button", { name: /^Capture in profile/ }));
    expect(await screen.findByRole("alert")).toHaveTextContent("destination may have changed");
    expect(screen.queryByText(/sensitive reply|now uses/)).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /^Capture in profile/ })).not.toBeInTheDocument();
    expect(posts).toHaveLength(2);
  });

  it("discards an in-flight native list when the requested profile changes", async () => {
    let resolve!: (response: Response) => void;
    postReply = () => new Promise<Response>((complete) => { resolve = complete; });
    await loaded();
    await screen.findByRole("option", { name: "Native + work" });
    fireEvent.click(screen.getByRole("button", { name: "Load OpenCode accounts" }));
    fireEvent.change(screen.getByLabelText("OpenCode account sources"), { target: { value: "work" } });
    expect(posts[0].signal?.aborted).toBe(true);
    await act(async () => { resolve(json({ action: "list", revision, native, isolated: [] })); });
    expect(screen.queryByText("cred_primary")).not.toBeInTheDocument();
    expect(posts).toHaveLength(1);
  });

  it("discards a pending transfer on reconnection, even if the same endpoint acknowledges it later", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(true);
    await loadBoth();
    let resolve!: (response: Response) => void;
    postReply = () => new Promise<Response>((complete) => { resolve = complete; });
    fireEvent.click(screen.getByRole("button", { name: /^Activate on host/ }));
    expect(screen.getByLabelText("OpenCode account sources")).toBeDisabled();
    await act(async () => { disconnect(); connect(conn); });
    await screen.findByRole("option", { name: "Native + work" });
    expect(posts[1].signal?.aborted).toBe(true);
    await act(async () => { resolve(json({ ...posts[1].body, success: true })); });
    expect(screen.queryByText(/now uses cred_personal/)).not.toBeInTheDocument();
    expect(screen.getByLabelText("OpenCode account sources")).toHaveValue("");
    expect(posts).toHaveLength(2);
  });
});

describe("ProfilesPage", () => {
  it("finds labeled profiles by purpose or exact tag and combines filters", async () => {
    saved[0].description = "Monthly client reporting";
    saved[0].tags = ["finance", "work"];
    saved[1].tags = ["finance-team"];
    const table = await loaded();
    const filter = screen.getByLabelText("Filter profiles");
    fireEvent.change(filter, { target: { value: "CLIENT REPORT" } });
    expect(within(table).getByText("Monthly client reporting")).toBeInTheDocument();
    expect(within(table).queryByText("home")).not.toBeInTheDocument();
    fireEvent.change(filter, { target: { value: "finance" } });
    expect(within(table).getByText("home")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Tag filter"), { target: { value: "finance" } });
    expect(within(table).getByRole("list", { name: "Tags" })).toHaveTextContent("finance");
    expect(within(table).queryByText("home")).not.toBeInTheDocument();
    fireEvent.change(filter, { target: { value: "home" } });
    expect(screen.getByText("No profiles match the filter.")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Tag filter"), { target: { value: "" } });
    expect(within(screen.getByRole("table")).getByText("home")).toBeInTheDocument();
  });

  it("distinguishes Claude organizations with identical names and emails before switching", async () => {
    const owner = { email: "same@example.test", account_id: "account-1", organization: "Team" };
    saved[0].identity = { ...owner, organization_id: "org-legacy" };
    saved[1].identity = { ...owner, organization_id: "org-verified", identity_verified: true };
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);
    const table = await loaded();
    expect(within(table).getByText(/Unverified ownership/)).toHaveTextContent("org-legacy");
    expect(within(table).getByText(/Verified ownership/)).toHaveTextContent("org-verified");
    fireEvent.change(screen.getByLabelText("Filter profiles"), { target: { value: "ORG-VERIFIED" } });
    expect(within(table).queryByText("work")).not.toBeInTheDocument();
    fireEvent.click(within(table).getByRole("button", { name: "Activate claude profile home" }));
    expect(confirm).toHaveBeenCalledWith(expect.stringContaining("Verified ownership · Account account-1 · Organization Team · org-verified"));
    expect(posts).toHaveLength(0);
  });

  it("preserves header search and adds provider/recovery filters with actual health", async () => {
    const table = await loaded();
    expect(screen.getByText("2 of 3 profiles")).toBeInTheDocument();
    expect(within(table).queryByText("main")).not.toBeInTheDocument();
    expect(screen.getByText("Cooldown: 4m")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Filter profiles"), { target: { value: "b@example" } });
    expect(screen.getByText("1 of 3 profiles")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Filter profiles"), { target: { value: "" } });
    fireEvent.change(screen.getByRole("combobox", { name: "Provider filter" }), { target: { value: "codex" } });
    expect(within(table).getByText("main")).toBeInTheDocument();
    expect(within(table).queryByText("home")).not.toBeInTheDocument();
    fireEvent.change(screen.getByRole("combobox", { name: "Provider filter" }), { target: { value: "" } });
    expect(screen.getByRole("option", { name: "agy" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("checkbox", { name: "Show recovery snapshots" }));
    expect(screen.getByRole("button", { name: "Activate claude profile _backup_1" })).toBeDisabled();
  });

  it("activates only after confirmation, displays warnings, and refetches active state", async () => {
    const confirm = vi.spyOn(window, "confirm").mockReturnValueOnce(false).mockReturnValueOnce(true);
    const table = await loaded();
    const button = within(table).getByRole("button", { name: "Activate claude profile home" });
    const beforeReads = profileReads;
    fireEvent.click(button);
    expect(posts).toHaveLength(0);
    fireEvent.click(button);
    expect(await screen.findByText("The previous login was saved as _auto_1.")).toBeInTheDocument();
    expect(screen.getByText("Previous live login preserved")).toBeInTheDocument();
    expect(confirm).toHaveBeenCalledTimes(2);
    expect(posts.map(({ path, body }) => ({ path, body }))).toEqual([{ path: "/api/v1/actions/activate", body: { tool: "claude", profile: "home" } }]);
    await waitFor(() => expect(screen.queryByRole("button", { name: "Activate claude profile home" })).not.toBeInTheDocument());
    expect(profileReads).toBeGreaterThan(beforeReads);
  });

  it("keeps HTTP 200 success:false visibly unsuccessful without a fabricated success fallback", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(true);
    postReply = () => json({ success: false });
    await loaded();
    fireEvent.click(screen.getByRole("button", { name: "Activate claude profile home" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("No success was reported");
    expect(screen.queryByText("claude now uses home")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Activate claude profile home" })).toBeEnabled();
  });

  it("backs up the current live login only after exact new-name confirmation", async () => {
    const confirm = vi.spyOn(window, "confirm").mockReturnValueOnce(false).mockReturnValueOnce(true);
    await loaded();
    fireEvent.change(screen.getByLabelText("Profile name"), { target: { value: "spare" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(posts).toHaveLength(0);
    expect(confirm).toHaveBeenLastCalledWith("Copy the current live claude login into the saved snapshot claude/spare?");
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText("Saved the current claude login as spare")).toBeInTheDocument();
    expect(posts[0].body).toEqual({ tool: "claude", profile: "spare" });
    expect(screen.getByLabelText("Profile name")).toHaveValue("");
    expect(await within(screen.getByRole("table", { name: "Saved profiles" })).findByText("spare")).toBeInTheDocument();
  });

  it("requires replacement opt-in plus a specific confirmation and preserves a failed name", async () => {
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(true);
    postReply = () => json({ success: false, message: "No current live login to back up" });
    await loaded();
    fireEvent.change(screen.getByLabelText("Profile name"), { target: { value: "home" } });
    expect(screen.getByRole("button", { name: "Replace snapshot" })).toBeDisabled();
    fireEvent.click(screen.getByRole("checkbox", { name: "Replace the existing snapshot claude/home with the current live login." }));
    fireEvent.click(screen.getByRole("button", { name: "Replace snapshot" }));
    expect(confirm).toHaveBeenCalledWith("Copy the current live claude login into the saved snapshot claude/home? This replaces the credentials already saved under that name.");
    expect(await screen.findByRole("alert")).toHaveTextContent("No current live login to back up");
    expect(posts[0].body).toEqual({ tool: "claude", profile: "home", overwrite: true });
    expect(screen.getByLabelText("Profile name")).toHaveValue("home");
  });

  it("never permits replacement of a known recovery snapshot", async () => {
    const confirm = vi.spyOn(window, "confirm");
    await loaded();
    fireEvent.change(screen.getByLabelText("Profile name"), { target: { value: "_backup_1" } });
    expect(screen.getByText("Choose a new name. Recovery snapshots cannot be replaced here.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Replace snapshot" })).toBeDisabled();
    expect(confirm).not.toHaveBeenCalled();
    expect(posts).toHaveLength(0);
  });

  it("disables mutations when the profile snapshot cannot be refreshed", async () => {
    await loaded();
    profileFailure = true;
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Showing the last successful result");
    expect(screen.getByRole("button", { name: "Activate claude profile home" })).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Profile name"), { target: { value: "new-name" } });
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  });

  it("does not replay an unacknowledged action", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(true);
    postReply = () => { throw new TypeError("connection lost"); };
    await loaded();
    fireEvent.click(screen.getByRole("button", { name: "Activate claude profile home" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("The operation may have completed");
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Refresh" })).toBeEnabled());
    expect(posts).toHaveLength(1);
  });

  it("aborts an old action and ignores its acknowledgement after an identical reconnection", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(true);
    let resolve!: (response: Response) => void;
    postReply = () => new Promise<Response>((complete) => { resolve = complete; });
    await loaded();
    fireEvent.click(screen.getByRole("button", { name: "Activate claude profile home" }));
    await act(async () => { disconnect(); connect(conn); });
    await screen.findByRole("table", { name: "Saved profiles" });
    expect(posts[0].signal?.aborted).toBe(true);
    expect(screen.getByRole("button", { name: "Activate claude profile home" })).toBeEnabled();
    await act(async () => { resolve(json({ success: true, message: "stale success" })); });
    expect(screen.queryByText("stale success")).not.toBeInTheDocument();
  });

  it("keeps same-named isolated and vault accounts separate and snapshots only the explicit source", async () => {
    isolatedSaved = [{ source: "isolated", tool: "claude", name: "home", description: "Isolated account B", locked: false, snapshot_available: true }];
    const confirm = vi.spyOn(window, "confirm").mockReturnValueOnce(false).mockReturnValueOnce(true);
    await loaded();
    const table = await screen.findByRole("table", { name: "Isolated profiles" });
    expect(within(table).getByText("Isolated account B")).toBeInTheDocument();
    expect(within(table).queryByText("Cooldown: 4m")).not.toBeInTheDocument();
    expect(within(table).queryByText("b@example.test")).not.toBeInTheDocument();
    expect(within(table).queryByRole("button", { name: /Activate/ })).not.toBeInTheDocument();
    fireEvent.click(within(table).getByRole("button", { name: "Prepare snapshot of isolated claude profile home" }));
    expect(screen.getByLabelText("New vault snapshot name")).toHaveValue("home");
    expect(screen.getByRole("button", { name: "Save isolated snapshot" })).toBeDisabled();
    expect(screen.getByText(/Vault snapshot claude\/home already exists/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("New vault snapshot name"), { target: { value: "isolated-copy" } });
    fireEvent.click(screen.getByRole("button", { name: "Save isolated snapshot" }));
    expect(posts).toHaveLength(0);
    expect(confirm).toHaveBeenLastCalledWith(expect.stringContaining("stopped isolated claude/home login to a new vault snapshot claude/isolated-copy"));
    fireEvent.click(screen.getByRole("button", { name: "Save isolated snapshot" }));
    expect(await screen.findByText("Saved isolated claude/home to vault claude/isolated-copy")).toBeInTheDocument();
    expect(screen.getByText("The two copies share one OAuth grant.")).toBeInTheDocument();
    expect(posts.map(({ path, body }) => ({ path, body }))).toEqual([{
      path: "/api/v1/actions/backup-isolated",
      body: { source: "isolated", tool: "claude", source_profile: "home", profile: "isolated-copy" },
    }]);
    expect(screen.queryByLabelText("New vault snapshot name")).not.toBeInTheDocument();
    expect(await within(screen.getByRole("table", { name: "Saved profiles" })).findByText("isolated-copy")).toBeInTheDocument();
  });

  it.each(["agy", "grok", "cursor"] as const)("saves a selected isolated %s account into a new vault entry", async (tool) => {
    isolatedSaved = [{ source: "isolated", tool, name: "work", locked: false, snapshot_available: true }];
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(true);
    await loaded();
    fireEvent.change(screen.getByRole("searchbox", { name: "Filter profiles" }), { target: { value: "" } });
    fireEvent.click(await screen.findByRole("button", { name: `Prepare snapshot of isolated ${tool} profile work` }));
    fireEvent.change(screen.getByLabelText("New vault snapshot name"), { target: { value: `${tool}-saved` } });
    fireEvent.click(screen.getByRole("button", { name: "Save isolated snapshot" }));
    expect(await screen.findByText(`Saved isolated ${tool}/work to vault ${tool}/${tool}-saved`)).toBeInTheDocument();
    expect(confirm).toHaveBeenCalledWith(expect.stringContaining(`stopped isolated ${tool}/work`));
    expect(posts.map(({ path, body }) => ({ path, body }))).toEqual([{
      path: "/api/v1/actions/backup-isolated",
      body: { source: "isolated", tool, source_profile: "work", profile: `${tool}-saved` },
    }]);
    expect(await within(screen.getByRole("table", { name: "Saved profiles" })).findByText(`${tool}-saved`)).toBeInTheDocument();
  });

  it("keeps locked and unsupported isolated accounts visible with unavailable actions", async () => {
    isolatedSaved = [
      { source: "isolated", tool: "claude", name: "running", locked: true, snapshot_available: false, snapshot_reason: "Stop the isolated session first." },
      { source: "isolated", tool: "claude", name: "key", locked: false, snapshot_available: false, snapshot_reason: "Only isolated OAuth snapshots are supported." },
    ];
    await loaded();
    const table = await screen.findByRole("table", { name: "Isolated profiles" });
    expect(within(table).getByText("Stop the isolated session first.")).toBeInTheDocument();
    expect(within(table).getByText("Only isolated OAuth snapshots are supported.")).toBeInTheDocument();
    expect(within(table).getByRole("button", { name: "Prepare snapshot of isolated claude profile running" })).toBeDisabled();
    expect(within(table).getByRole("button", { name: "Prepare snapshot of isolated claude profile key" })).toBeDisabled();
    expect(posts).toHaveLength(0);
  });

  it("disables isolated snapshotting after a failed isolated refresh without disabling vault activation", async () => {
    isolatedSaved = [{ source: "isolated", tool: "claude", name: "isolated", locked: false, snapshot_available: true }];
    await loaded();
    await screen.findByRole("table", { name: "Isolated profiles" });
    isolatedFailure = true;
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("isolated store unavailable");
    expect(screen.getByRole("button", { name: "Prepare snapshot of isolated claude profile isolated" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Activate claude profile home" })).toBeEnabled();
  });

  it("reports partial publication as unconfirmed and refreshes the destination without replaying", async () => {
    isolatedSaved = [{ source: "isolated", tool: "claude", name: "isolated", locked: false, snapshot_available: true }];
    vi.spyOn(window, "confirm").mockReturnValue(true);
    postReply = (_path, body) => {
      saved.push({ tool: body.tool, name: body.profile, active: false, system: false });
      return json({ success: false, published: true, source: "isolated", tool: body.tool,
        source_profile: body.source_profile, profile: body.profile, message: "Snapshot published, but durability could not be confirmed.",
        warnings: ["Inspect the saved entry before retrying."] });
    };
    await loaded();
    fireEvent.click(await screen.findByRole("button", { name: "Prepare snapshot of isolated claude profile isolated" }));
    fireEvent.click(screen.getByRole("button", { name: "Save isolated snapshot" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("durability could not be confirmed");
    expect(screen.getByText("Inspect the saved entry before retrying.")).toBeInTheDocument();
    expect(await within(screen.getByRole("table", { name: "Saved profiles" })).findByText("isolated")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save isolated snapshot" })).toBeDisabled();
    expect(posts).toHaveLength(1);
  });

  it("aborts an isolated snapshot on reconnection and ignores a stale acknowledgement", async () => {
    isolatedSaved = [{ source: "isolated", tool: "claude", name: "isolated", locked: false, snapshot_available: true }];
    vi.spyOn(window, "confirm").mockReturnValue(true);
    let resolve!: (response: Response) => void;
    postReply = () => new Promise<Response>((complete) => { resolve = complete; });
    await loaded();
    fireEvent.click(await screen.findByRole("button", { name: "Prepare snapshot of isolated claude profile isolated" }));
    fireEvent.click(screen.getByRole("button", { name: "Save isolated snapshot" }));
    await act(async () => { disconnect(); connect(conn); });
    await screen.findByRole("table", { name: "Isolated profiles" });
    expect(posts[0].signal?.aborted).toBe(true);
    expect(screen.queryByLabelText("New vault snapshot name")).not.toBeInTheDocument();
    await act(async () => { resolve(json({ success: true, published: true, source: "isolated", tool: "claude",
      source_profile: "isolated", profile: "isolated", message: "stale isolated success" })); });
    expect(screen.queryByText("stale isolated success")).not.toBeInTheDocument();
    expect(posts).toHaveLength(1);
  });
});
