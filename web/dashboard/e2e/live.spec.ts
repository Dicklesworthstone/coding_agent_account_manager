import { type ChildProcess, execFileSync, spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { expect, test, type Page, type Request } from "@playwright/test";

// The dashboard against a real `caam serve`, run under a throwaway HOME that
// holds a made-up Claude login. Builds caam from this repository unless
// CAAM_BIN names a binary.

const repoRoot = path.resolve(__dirname, "../../..");

function isolatedEnvironment(home: string): NodeJS.ProcessEnv {
  // Match internal/testutil/isolate.go: a private home, no ambient provider
  // credentials, no real agent CLIs or browser openers, and no OS keychain.
  // An allowlist also excludes newer provider/tool-home environment variables.
  const env: NodeJS.ProcessEnv = { NODE_ENV: "test" };
  for (const key of ["SystemRoot", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "LANG", "LC_ALL", "TZ", "GOMAXPROCS", "GOMEMLIMIT", "GOGC"]) {
    if (process.env[key] !== undefined) {
      env[key] = process.env[key];
    }
  }
  const stubDir = path.join(home, "stub-bin");
  const tempDir = path.join(home, "tmp");
  mkdirSync(stubDir, { mode: 0o700 });
  mkdirSync(tempDir, { mode: 0o700 });
  for (const name of ["claude", "codex", "gemini", "agy", "grok", "opencode", "cursor", "npx", "gcloud", "open", "xdg-open", "sensible-browser", "x-www-browser", "notify-send", "osascript"]) {
    const windows = process.platform === "win32";
    writeFileSync(
      path.join(stubDir, name + (windows ? ".cmd" : "")),
      windows ? "@exit /b 0\r\n" : "#!/bin/sh\nexit 0\n",
      { mode: 0o755 },
    );
  }
  return {
    ...env,
    HOME: home,
    USERPROFILE: home,
    APPDATA: path.join(home, "AppData", "Roaming"),
    LOCALAPPDATA: path.join(home, "AppData", "Local"),
    XDG_CONFIG_HOME: path.join(home, ".config"),
    XDG_DATA_HOME: path.join(home, ".local", "share"),
    XDG_STATE_HOME: path.join(home, ".local", "state"),
    XDG_CACHE_HOME: path.join(home, ".cache"),
    TMPDIR: tempDir,
    TMP: tempDir,
    TEMP: tempDir,
    PATH: stubDir,
    BROWSER: path.join(stubDir, process.platform === "win32" ? "open.cmd" : "open"),
    CAAM_KEYCHAIN: "0",
    CAAM_TEST_ISOLATED: "1",
  };
}

function writeClaudeLogin(home: string, accessToken: string, email: string) {
  mkdirSync(path.join(home, ".claude"), { recursive: true, mode: 0o700 });
  writeFileSync(
    path.join(home, ".claude", ".credentials.json"),
    JSON.stringify({
      claudeAiOauth: {
        accessToken,
        refreshToken: "sk-ant-ort01-e2e-not-a-real-token",
        expiresAt: Date.now() + 24 * 3600 * 1000,
        scopes: ["user:inference"],
        subscriptionType: "max",
      },
    }),
    { mode: 0o600 },
  );
  writeFileSync(
    path.join(home, ".claude.json"),
    JSON.stringify({ oauthAccount: { emailAddress: email, accountUuid: "e2e-" + email } }),
    { mode: 0o600 },
  );
}

async function answerConfirmation(page: Page, click: () => Promise<void>, accept: boolean) {
  const opened = page.waitForEvent("dialog");
  const clicked = click();
  const dialog = await opened;
  const kind = dialog.type();
  const message = dialog.message();
  if (accept) {
    await dialog.accept();
  } else {
    await dialog.dismiss();
  }
  await clicked;
  expect(kind).toBe("confirm");
  return message;
}

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address() as net.AddressInfo;
      srv.close(() => resolve(port));
    });
    srv.on("error", reject);
  });
}

async function waitForHealth(url: string) {
  const deadline = Date.now() + 20_000;
  while (Date.now() < deadline) {
    try {
      if ((await fetch(url)).ok) {
        return;
      }
    } catch {
      // not up yet
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`caam serve did not come up at ${url}`);
}

test.describe("with a running caam serve", () => {
  test.describe.configure({ mode: "serial" });

  let serve: ChildProcess | undefined;
  let home = "";
  let apiBase = "";
  let token = "";
  let dashboardLink = "";

  test.beforeAll(async () => {
    test.setTimeout(240_000);
    home = mkdtempSync(path.join(tmpdir(), "caam-dashboard-e2e-"));
    const bin = process.env.CAAM_BIN ? path.resolve(process.env.CAAM_BIN) : path.join(home, "caam");
    if (!process.env.CAAM_BIN) {
      execFileSync("go", ["build", "-o", bin, "./cmd/caam"], { cwd: repoRoot, stdio: "inherit" });
    }

    writeClaudeLogin(home, "sk-ant-oat01-e2e-not-a-real-token", "e2e@example.com");
    const env = isolatedEnvironment(home);

    const port = await freePort();
    apiBase = `http://127.0.0.1:${port}`;
    token = execFileSync(bin, ["serve", "--port", String(port), "--show-token"], { env }).toString().trim();
    dashboardLink = execFileSync(bin, ["serve", "--port", String(port), "--dashboard-url", "http://localhost:3000"], { env }).toString().trim();
    serve = spawn(bin, ["serve", "--port", String(port)], { env, stdio: "ignore" });
    await waitForHealth(`${apiBase}/health`);
    const response = await fetch(`${apiBase}/api/v1/status`, { headers: { Authorization: `Bearer ${token}` } });
    expect(response.ok).toBe(true);
    const status = await response.json() as { tools: { tool: string; logged_in: boolean }[] };
    expect(status.tools.filter((tool) => tool.logged_in).map((tool) => tool.tool)).toEqual(["claude"]);
  });

  test.afterAll(() => {
    serve?.kill();
  });

  test("connects through the dashboard link and saves and replaces the current login", async ({ page }) => {
    const mutations: { tool: string; profile: string; overwrite?: boolean }[] = [];
    page.on("request", (request) => {
      if (request.method() === "POST" && request.url() === `${apiBase}/api/v1/actions/backup`) {
        mutations.push(request.postDataJSON());
      }
    });
    await page.goto(dashboardLink);

    await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
    // The CLI handoff is scrubbed, and the token lives only in this tab's memory.
    await expect(page).toHaveURL(/\/$/);
    expect(await page.evaluate((value) => Object.values(localStorage).concat(Object.values(sessionStorage)).some((entry) => String(entry).includes(value)), token)).toBe(false);
    // caam sees the made-up Claude login, not yet saved as a profile.
    await expect(page.getByText("logged in (unsaved login)")).toBeVisible();
    await expect(page.getByText("No coordinators.", { exact: false })).toBeVisible();

    await page.getByRole("link", { name: "Profiles", exact: true }).click();
    await expect(page.getByText("No saved profiles yet.", { exact: false })).toBeVisible();
    await page.getByLabel("Profile name").fill("e2e");
    const save = page.getByRole("button", { name: "Save", exact: true });
    const cancelled = await answerConfirmation(page, () => save.click(), false);
    expect(cancelled).toContain("current live claude login");
    expect(cancelled).toContain("claude/e2e");
    expect(mutations).toHaveLength(0);
    const savedCredentials = path.join(home, ".local", "share", "caam", "vault", "claude", "e2e", ".credentials.json");
    expect(existsSync(savedCredentials)).toBe(false);
    await answerConfirmation(page, () => save.click(), true);

    await expect(page.getByRole("cell", { name: "e2e", exact: true })).toBeVisible();
    await expect(page.getByRole("cell", { name: /e2e@example\.com/ })).toBeVisible();
    expect(mutations).toHaveLength(1);
    expect(mutations[0]).toMatchObject({ tool: "claude", profile: "e2e" });
    expect(mutations[0].overwrite ?? false).toBe(false);
    const original = readFileSync(savedCredentials);
    expect(JSON.parse(original.toString()).claudeAiOauth.accessToken).toBe("sk-ant-oat01-e2e-not-a-real-token");

    writeClaudeLogin(home, "sk-ant-oat01-e2e-replacement-not-real", "replacement@example.com");
    await page.getByLabel("Profile name").fill("e2e");
    const replace = page.getByRole("button", { name: "Replace snapshot", exact: true });
    await expect(replace).toBeDisabled();
    await page.getByRole("checkbox", { name: /Replace the existing snapshot claude\/e2e/ }).check();
    const cancelledReplacement = await answerConfirmation(page, () => replace.click(), false);
    expect(cancelledReplacement).toContain("replaces the credentials already saved");
    expect(cancelledReplacement).toContain("claude/e2e");
    expect(mutations).toHaveLength(1);
    expect(readFileSync(savedCredentials)).toEqual(original);
    await answerConfirmation(page, () => replace.click(), true);
    await expect(page.getByRole("cell", { name: /replacement@example\.com/ })).toBeVisible();
    expect(mutations).toHaveLength(2);
    expect(mutations[1]).toEqual({ tool: "claude", profile: "e2e", overwrite: true });
    expect(JSON.parse(readFileSync(savedCredentials, "utf8")).claudeAiOauth.accessToken).toBe("sk-ant-oat01-e2e-replacement-not-real");

    await page.reload();
    await expect(page.getByRole("heading", { name: "Connect to caam" })).toBeVisible();
    await expect(page.getByLabel("API token")).toHaveValue("");
    await expect(page.getByRole("table")).toHaveCount(0);
  });

  test("shows a snapshot saved by another client before the polling interval", async ({ page }) => {
    const pendingProfiles = new Set<Request>();
    let lastProfileActivity = Date.now();
    page.on("request", (request) => {
      if (request.url() === apiBase + "/api/v1/profiles") {
        pendingProfiles.add(request);
        lastProfileActivity = Date.now();
      }
    });
    const settled = (request: Request) => {
      if (pendingProfiles.delete(request)) lastProfileActivity = Date.now();
    };
    page.on("requestfinished", settled);
    page.on("requestfailed", settled);
    const link = new URL(dashboardLink);
    link.pathname = "/profiles";
    await page.goto(link.href);
    await expect(page.getByText("Live updates", { exact: true })).toBeVisible();
    await expect(page.getByRole("cell", { name: "e2e", exact: true })).toBeVisible();
    // Wait beyond the 100ms coalescing window and for all profile reads to
    // settle, including aborted initial reads. A late initial load must not
    // masquerade as a mutation notification.
    await expect.poll(() => pendingProfiles.size === 0 && Date.now() - lastProfileActivity >= 250).toBe(true);
    const saved = page.getByRole("cell", { name: "e2e-external-live", exact: true });
    await expect(saved).toHaveCount(0);

    const response = await fetch(apiBase + "/api/v1/actions/backup", {
      method: "POST",
      headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
      body: JSON.stringify({ tool: "claude", profile: "e2e-external-live" }),
    });
    expect(response.ok).toBe(true);
    expect((await response.json()).success).toBe(true);
    await expect(saved).toBeVisible({ timeout: 5_000 });
  });

  test("saves the selected isolated account without reading the same-named vault or live login", async ({ page }) => {
    const name = "e2e-isolated-work";
    const target = "e2e-isolated-snapshot";
    const dataRoot = path.join(home, ".local", "share", "caam");
    const profileRoot = path.join(dataRoot, "profiles", "codex", name);
    const sourcePath = path.join(profileRoot, "codex_home", "auth.json");
    const nativePath = path.join(home, ".codex", "auth.json");
    const savedPath = path.join(dataRoot, "vault", "codex", name, "auth.json");
    const credential = (account: string) => JSON.stringify({ auth_mode: "apikey", OPENAI_API_KEY: `synthetic-browser-${account}` });
    const live = credential("host-A"), isolated = credential("isolated-B"), existing = credential("vault-C");
    for (const [file, contents] of [[nativePath, live], [savedPath, existing], [sourcePath, isolated]]) {
      mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
      writeFileSync(file, contents, { mode: 0o600 });
    }
    const metadata = JSON.stringify({ name, provider: "codex", auth_mode: "api-key", base_path: profileRoot, description: "Isolated browser fixture B" });
    writeFileSync(path.join(profileRoot, "profile.json"), metadata, { mode: 0o600 });
    const mutations: { url: string; body: unknown }[] = [];
    page.on("request", (request) => {
      if (request.method() === "POST" && request.url().startsWith(apiBase + "/api/v1/actions/")) {
        mutations.push({ url: request.url(), body: request.postDataJSON() });
      }
    });
    const link = new URL(dashboardLink);
    link.pathname = "/profiles";
    await page.goto(link.href);
    const table = page.getByRole("table", { name: "Isolated profiles", exact: true });
    await expect(table).toContainText("Isolated browser fixture B");
    await expect(table.getByRole("button", { name: /Activate/ })).toHaveCount(0);
    await table.getByRole("button", { name: `Prepare snapshot of isolated codex profile ${name}` }).click();
    const save = page.getByRole("button", { name: "Save isolated snapshot", exact: true });
    await expect(save).toBeDisabled();
    await expect(page.getByText(`Vault snapshot codex/${name} already exists.`, { exact: false })).toBeVisible();
    await page.getByLabel("New vault snapshot name", { exact: true }).fill(target);
    const confirmation = await answerConfirmation(page, () => save.click(), true);
    expect(confirmation).toContain(`stopped isolated codex/${name} login to a new vault snapshot codex/${target}`);
    await expect(page.getByText(`Saved isolated codex/${name} to vault codex/${target}. The live login was not changed.`, { exact: true })).toBeVisible();
    expect(mutations).toEqual([{ url: apiBase + "/api/v1/actions/backup-isolated",
      body: { source: "isolated", tool: "codex", source_profile: name, profile: target } }]);
    expect(readFileSync(path.join(dataRoot, "vault", "codex", target, "auth.json"), "utf8")).toBe(isolated);
    expect(readFileSync(sourcePath, "utf8")).toBe(isolated);
    expect(readFileSync(nativePath, "utf8")).toBe(live);
    expect(readFileSync(savedPath, "utf8")).toBe(existing);
    expect(readFileSync(path.join(profileRoot, "profile.json"), "utf8")).toBe(metadata);
  });

  test("measures the selected vault quota without claiming capacity from isolated or API-key logins", async ({ page }) => {
    const name = "e2e-quota-work";
    const dataRoot = path.join(home, ".local", "share", "caam");
    const savedPath = path.join(dataRoot, "vault", "codex", name, "auth.json");
    const profileRoot = path.join(dataRoot, "profiles", "codex", name);
    const isolatedPath = path.join(profileRoot, "codex_home", "auth.json");
    const nativePath = path.join(home, ".codex", "auth.json");
    const saved = JSON.stringify({ auth_mode: "apikey", OPENAI_API_KEY: "synthetic-quota-vault-key",
      tokens: { access_token: "synthetic-unused-vault-oauth" } });
    const isolated = JSON.stringify({ tokens: { access_token: "synthetic-quota-isolated-oauth", refresh_token: "synthetic-quota-isolated-renewal" } });
    const native = JSON.stringify({ tokens: { access_token: "synthetic-quota-native-oauth" } });
    for (const [file, body] of [[savedPath, saved], [isolatedPath, isolated], [nativePath, native]]) {
      mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
      writeFileSync(file, body, { mode: 0o600 });
    }
    const registration = JSON.stringify({ name, provider: "codex", auth_mode: "oauth", base_path: profileRoot });
    writeFileSync(path.join(profileRoot, "profile.json"), registration, { mode: 0o600 });
    const quotaRequests: unknown[] = [];
    const pendingProfiles = new Set<Request>();
    let lastProfileActivity = Date.now();
    page.on("request", (request) => {
      if (request.url() === apiBase + "/api/v1/actions/quota") quotaRequests.push(request.postDataJSON());
      if (request.url() === apiBase + "/api/v1/profiles") { pendingProfiles.add(request); lastProfileActivity = Date.now(); }
    });
    const settled = (request: Request) => { if (pendingProfiles.delete(request)) lastProfileActivity = Date.now(); };
    page.on("requestfinished", settled);
    page.on("requestfailed", settled);
    const link = new URL(dashboardLink);
    link.pathname = "/usage";
    await page.goto(link.href);
    await expect(page.getByText("Live updates", { exact: true })).toBeVisible();
    await page.getByLabel("Quota provider", { exact: true }).selectOption("codex");
    await page.getByLabel("Vault account", { exact: true }).selectOption(name);
    await expect.poll(() => pendingProfiles.size === 0 && Date.now() - lastProfileActivity >= 500).toBe(true);
    expect(quotaRequests).toEqual([]);
    const responsePromise = page.waitForResponse(apiBase + "/api/v1/actions/quota");
    await page.getByRole("button", { name: "Refresh quota", exact: true }).click();
    const response = await responsePromise;
    expect(response.status()).toBe(200);
    const result = await response.json();
    expect(result).toMatchObject({ source: "vault", credential_source: "saved", tool: "codex", results: [{ profile: name, status: "unsupported", windows: [] }] });
    expect(result.results[0].headroom_percent).toBeUndefined();
    expect(JSON.stringify(result)).not.toContain("synthetic-");
    const table = page.getByRole("table", { name: "Measured vault subscription quota" });
    await expect(table).toContainText(`codex/${name}`);
    await expect(table).toContainText("Unknown");
    await expect(table).toContainText("Unsupported login");
    expect(quotaRequests).toEqual([{ source: "vault", credential_source: "saved", tool: "codex", profiles: [name] }]);
    expect(readFileSync(savedPath, "utf8")).toBe(saved);
    expect(readFileSync(isolatedPath, "utf8")).toBe(isolated);
    expect(readFileSync(nativePath, "utf8")).toBe(native);
    expect(readFileSync(path.join(profileRoot, "profile.json"), "utf8")).toBe(registration);
    writeFileSync(savedPath, JSON.stringify({ OPENAI_API_KEY: "synthetic-quota-replacement-key" }), { mode: 0o600 });
    await expect(page.getByText(/Saved-account state changed after this request began/)).toBeVisible({ timeout: 5_000 });
    await expect(table).toHaveCount(0);
    expect(quotaRequests).toHaveLength(1);
  });

  test("asks for a new token after it is rejected", async ({ page }) => {
    await page.goto(`/#${new URLSearchParams({ token: "wrong", api: apiBase })}`);
    await expect(page.getByText("caam rejected the token. Paste the current one.")).toBeVisible();
    await expect(page).toHaveURL(/\/$/);
    await expect(page.getByLabel("API token")).toHaveValue("");
  });
});
