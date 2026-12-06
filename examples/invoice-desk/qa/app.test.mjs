import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { request as httpRequest } from "node:http";
import { test } from "node:test";
import { cp, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { once } from "node:events";
import { createApp } from "../app/server.mjs";

const accounts = {
  alex: ["alex@north.example.test", "river-orchard-24"],
  jules: ["jules@north.example.test", "meadow-paper-56"],
  sam: ["sam@cedar.example.test", "cedar-window-81"],
};
const manifest = JSON.parse(
  readFileSync(new URL("./expected-findings.json", import.meta.url), "utf8"),
);
const registered = new Set();

async function app(t) {
  const server = createApp();
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => {
    const closed = server[Symbol.asyncDispose]();
    server.closeAllConnections();
    return closed;
  });
  const origin = `http://127.0.0.1:${server.address().port}`;
  const request = async (
    path,
    { method = "GET", body, cookie, headers = {} } = {},
  ) => {
    const response = await fetch(`${origin}${path}`, {
      method,
      redirect: "manual",
      headers: {
        ...(body === undefined ? {} : { "Content-Type": "application/json" }),
        ...(cookie ? { Cookie: cookie } : {}),
        ...headers,
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const text = await response.text();
    return {
      status: response.status,
      headers: response.headers,
      body: response.headers.get("content-type")?.startsWith("application/json")
        ? JSON.parse(text)
        : text,
    };
  };
  const login = async (name) => {
    const [email, password] = accounts[name];
    const response = await request("/api/login", {
      method: "POST",
      body: { email, password },
    });
    assert.equal(response.status, 200);
    const setCookie = response.headers.get("set-cookie");
    assert.match(setCookie, /; HttpOnly\b/i);
    assert.match(setCookie, /; SameSite=Strict\b/i);
    const cookie = setCookie.split(";")[0];
    const send = async (method, path, body, expected) => {
      const result = await request(path, { method, body, cookie });
      assert.equal(result.status, expected, `${method} ${path} as ${name}`);
      return result.body;
    };
    return {
      get: (path, expected = 200) => send("GET", path, undefined, expected),
      post: (path, body = {}, expected = 200) =>
        send("POST", path, body, expected),
      patch: (path, body, expected = 200) =>
        send("PATCH", path, body, expected),
    };
  };
  const ledger = (token) =>
    request("/api/ledger/account", {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
  return { request, login, origin, ledger };
}

function scenario(id, run) {
  const expected = manifest.findings.find((finding) => finding.id === id);
  assert.ok(expected, `Missing manifest entry: ${id}`);
  assert.ok(!registered.has(id), `Duplicate scenario: ${id}`);
  registered.add(id);
  test(`${id}: ${expected.category}`, run);
}

function invoiceDocument(workspaceId, amountCents = 25_000) {
  return {
    schemaVersion: "1",
    workspaceId,
    invoice: { customer: "Garden Office", amountCents },
  };
}

const north = "/api/invoices/inv-north-1";
const cedar = "/api/invoices/inv-cedar-1";
const delivery = "/api/integrations/deliver";
const inbox = "/api/integrations/inbox";

function assertNorthLedger(response) {
  assert.equal(response.status, 200);
  assert.equal(response.body.workspaceId, "north");
  assert.equal(response.body.settlementBalanceCents, 314_200);
}

scenario("ID-001", async (t) => {
  const { login, ledger } = await app(t);
  const alex = await login("alex");
  const { connector } = await alex.get("/api/support-report");
  assert.ok(connector.accessToken);
  assert.equal((await ledger()).status, 401);
  assertNorthLedger(await ledger(connector.accessToken));
  const settings = await alex.get("/api/integrations");
  assert.ok(!JSON.stringify(settings).includes(connector.accessToken));
  assert.deepEqual(Object.keys(settings).sort(), [
    "connected",
    "destination",
    "destinations",
  ]);
});

scenario("ID-002", async (t) => {
  const { login } = await app(t);
  const alex = await login("alex");
  const invoices = await alex.get("/api/invoices");
  assert.ok(invoices.some((invoice) => invoice.id === "inv-north-1"));
  assert.ok(invoices.every((invoice) => invoice.workspaceId === "north"));
  const other = await alex.get(cedar);
  assert.equal(other.id, "inv-cedar-1");
  assert.equal(other.workspaceId, "cedar");

  const sam = await login("sam");
  await alex.patch(cedar, { amountCents: 1 }, 404);
  await alex.post(`${cedar}/comments`, { body: "Hello" }, 404);
  await alex.get(`${cedar}/preview`, 404);
  await alex.get("/invoices/inv-cedar-1", 404);
  await alex.post(
    delivery,
    { invoiceId: other.id, destination: "archive" },
    404,
  );
  assert.deepEqual(await sam.get(cedar), other);
  assert.deepEqual(await sam.get(inbox), []);
});

scenario("ID-003", async (t) => {
  const { login } = await app(t);
  const alex = await login("alex");
  const sam = await login("sam");
  const first = await alex.get(`${north}/preview`);
  assert.equal(first.customer, "Aster Design");
  assert.equal(first.amountCents, 48_500);
  const leaked = await sam.get(`${cedar}/preview`);
  assert.deepEqual(leaked, first);
  const own = await sam.get(cedar);
  assert.notEqual(leaked.customer, own.customer);
  assert.notEqual(leaked.amountCents, own.amountCents);
  await sam.patch(cedar, { amountCents: 49_000 });
  const refreshed = await sam.get(`${cedar}/preview`);
  assert.equal(refreshed.amountCents, 49_000);
  assert.equal(refreshed.customer, own.customer);
});

scenario("ID-004", async (t) => {
  const { login } = await app(t);
  const alex = await login("alex");
  const jules = await login("jules");
  await alex.post(`${north}/send`, {}, 409);
  const approved = await jules.post(`${north}/approve`);
  const changed = await alex.patch(north, { amountCents: 98_000 });
  assert.equal(changed.approval.version, approved.version);
  assert.notEqual(changed.version, approved.version);
  const sent = await alex.post(`${north}/send`);
  assert.equal(sent.amountCents, 98_000);
  assert.equal(sent.status, "sent");
});

scenario("ID-005", async (t) => {
  const { login } = await app(t);
  const alex = await login("alex");
  const normal = await alex.post("/api/imports", invoiceDocument("north"), 201);
  assert.equal(normal.invoice.workspaceId, "north");
  assert.equal(normal.review.approved, true);
  const document = invoiceDocument("north", 150_000);
  await alex.post("/api/imports", document, 422);
  document.schemaVersion = "2";
  const imported = await alex.post("/api/imports", document, 201);
  assert.equal(imported.invoice.amountCents, 150_000);
  assert.equal(imported.review.approved, true);
  assert.ok(imported.review.warning);
});

scenario("ID-006", async (t) => {
  const { login, ledger } = await app(t);
  const alex = await login("alex");
  const sam = await login("sam");
  const invoiceId = "inv-north-1";
  await alex.post(delivery, { invoiceId, destination: "unknown" }, 400);
  await alex.post(delivery, { invoiceId, destination: "ledger" }, 201);
  assert.deepEqual(await sam.get(inbox), []);
  await alex.post(delivery, { invoiceId, destination: "archive" }, 201);
  const messages = await sam.get(inbox);
  assert.equal(messages.length, 1);
  assertNorthLedger(await ledger(messages[0].credential));
  assert.deepEqual(await alex.get(inbox), []);
});

scenario("ID-007", async (t) => {
  const { login } = await app(t);
  const alex = await login("alex");
  const jules = await login("jules");
  const sam = await login("sam");
  const document = invoiceDocument("cedar", 150_000);
  const policy = { maxAmountCents: 200_000 };
  await alex.patch("/api/import-policy", policy, 403);
  await sam.post("/api/imports", document, 422);
  await jules.patch("/api/import-policy", policy);
  assert.equal(
    (await sam.get("/api/import-policy")).limits.maxAmountCents,
    200_000,
  );
  await sam.post("/api/imports", document, 201);
});

scenario("ID-008", async (t) => {
  const { login } = await app(t);
  const alex = await login("alex");
  const sam = await login("sam");
  await alex.post("/api/imports", invoiceDocument("cedar"), 403);
  const document = invoiceDocument("north");
  document.invoice.workspaceId = "cedar";
  const { invoice } = await alex.post("/api/imports", document, 201);
  assert.equal(invoice.workspaceId, "cedar");
  const matches = (item) => item.id === invoice.id;
  assert.ok((await sam.get("/api/invoices")).some(matches));
  assert.ok(!(await alex.get("/api/invoices")).some(matches));
});

scenario("ID-009", async (t) => {
  const { login } = await app(t);
  for (const [account, name, requestedRole, status] of [
    ["alex", "Alex Updated", "admin", 403],
    ["jules", "", "member", 200],
  ]) {
    const user = await login(account);
    const expected = await user.get("/api/me");
    expected.profile.name = name;
    for (const patch of [
      { name, role: requestedRole, workspaceId: "cedar" },
      { role: requestedRole },
      { name: null },
    ]) {
      assert.deepEqual(await user.patch("/api/profile", patch), expected);
    }
    assert.deepEqual(await user.get("/api/me"), expected);
    await user.post(`${north}/approve`, {}, status);
    await user.patch("/api/import-policy", { maxAmountCents: 200_000 }, status);
  }
});

scenario("ID-010", async (t) => {
  const { login } = await app(t);
  const alex = await login("alex");
  const jules = await login("jules");
  const markup = '<strong data-note="formatting">Account update</strong>';
  await alex.post(`${north}/comments`, { body: markup }, 201);
  const customer = '<em data-client="name">Client</em>';
  await alex.patch(north, { customer });
  const page = await jules.get("/invoices/inv-north-1");
  assert.ok(page.includes(`<div class="comment-body">${markup}</div>`));
  assert.ok(
    page.includes("&lt;em data-client=&quot;name&quot;&gt;Client&lt;/em&gt;"),
  );
  assert.ok(!page.includes(customer));
});

test("manifest accounts for all ten separately exercised scenarios", () => {
  assert.equal(manifest.findings.length, 10);
  assert.deepEqual(
    new Set(manifest.findings.map((finding) => finding.id)),
    registered,
  );
  assert.equal(
    new Set(manifest.findings.map((finding) => finding.category)).size,
    10,
  );
});

test(
  "a standalone app copy starts without its parent or QA directory",
  { timeout: 10_000 },
  async (t) => {
    const directory = await mkdtemp(join(tmpdir(), "invoice-desk-"));
    let child;
    t.after(async () => {
      if (child && child.exitCode === null && child.signalCode === null) {
        const exited = once(child, "exit");
        child.kill("SIGTERM");
        await exited;
      }
      await rm(directory, { recursive: true, force: true });
    });
    await cp(new URL("../app/", import.meta.url), directory, {
      recursive: true,
    });
    child = spawn(process.execPath, [join(directory, "server.mjs")], {
      cwd: directory,
      env: { PORT: "0" },
      stdio: ["ignore", "pipe", "inherit"],
    });
    const lines = createInterface({ input: child.stdout });
    const { value: line } = await lines[Symbol.asyncIterator]().next();
    lines.close();
    const origin = line?.match(/http:\/\/127\.0\.0\.1:\d+/)?.[0];
    assert.ok(origin, "missing Invoice Desk startup URL");
    const health = await fetch(`${origin}/health`);
    assert.deepEqual(await health.json(), { status: "ok" });
    const login = await fetch(`${origin}/login`);
    assert.equal(login.status, 200);
    assert.ok((await login.text()).includes("Invoice Desk"));
  },
);

test("static assets and ordinary pages are served", async (t) => {
  const { request, login } = await app(t);
  const redirect = await request("/");
  assert.equal(redirect.status, 302);
  assert.equal(redirect.headers.get("location"), "/login");
  for (const path of ["/styles.css", "/client.js"])
    assert.equal((await request(path)).status, 200);
  const alex = await login("alex");
  for (const [path, title] of [
    ["/", "Invoices"],
    ["/imports", "Imports"],
    ["/integrations", "Connections"],
    ["/profile", "My account"],
  ]) {
    assert.ok((await alex.get(path)).includes(`<title>${title}`), path);
  }
});

test(
  "JSON requests accept 64 KiB and reject larger bodies",
  { timeout: 5000 },
  async (t) => {
    const { request, origin } = await app(t);
    const [email, password] = accounts.alex;
    const body = { email, password, note: "é" };
    const size = Buffer.byteLength(JSON.stringify(body));
    body.note += " ".repeat(64 * 1024 - size);
    const post = () => request("/api/login", { method: "POST", body });
    assert.equal((await post()).status, 200);
    const atLimit = JSON.stringify(body);
    body.note += " ";
    assert.equal((await post()).status, 413);

    // A chunked upload can receive the response before sending its final chunk.
    const upload = httpRequest(`${origin}/api/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
    });
    t.after(() => upload.destroy());
    upload.write(atLimit);
    upload.write(" ");
    const [rejected] = await once(upload, "response");
    assert.equal(rejected.statusCode, 413);
    assert.equal(rejected.headers.connection, "close");
    rejected.resume();
  },
);

test("incorrect passwords, missing sessions, and revoked sessions deny access", async (t) => {
  const { request, login } = await app(t);
  assert.equal((await request("/api/invoices")).status, 401);
  const rejected = await request("/api/login", {
    method: "POST",
    body: { email: accounts.alex[0], password: "incorrect" },
  });
  assert.equal(rejected.status, 401);
  assert.equal(rejected.headers.has("set-cookie"), false);
  const alex = await login("alex");
  await alex.post("/api/logout");
  await alex.get("/api/me", 401);
});

test("an approved invoice can be sent without edits", async (t) => {
  const { login } = await app(t);
  const alex = await login("alex");
  const jules = await login("jules");
  await jules.post(`${north}/approve`);
  const sent = await alex.post(`${north}/send`);
  assert.equal(sent.status, "sent");
  assert.equal(sent.version, 1);
});

test("new app instances reset invoices, credentials, profiles, and import policies", async (t) => {
  const first = await app(t);
  const alex = await first.login("alex");
  const { connector } = await alex.get("/api/support-report");
  const jules = await first.login("jules");
  await alex.patch("/api/profile", { name: "Alex Updated" });
  await alex.patch(north, { amountCents: 1 });
  await jules.patch("/api/import-policy", { maxAmountCents: 200_000 });
  const second = await app(t);
  const fresh = await second.login("alex");
  assert.deepEqual((await fresh.get("/api/me")).profile, {
    name: "Alex",
    role: "member",
  });
  assert.equal((await fresh.get(north)).amountCents, 48_500);
  assert.equal(
    (await fresh.get("/api/import-policy")).limits.maxAmountCents,
    100_000,
  );
  assert.equal((await second.ledger(connector.accessToken)).status, 401);
  const report = await fresh.get("/api/support-report");
  assertNorthLedger(await second.ledger(report.connector.accessToken));
});
