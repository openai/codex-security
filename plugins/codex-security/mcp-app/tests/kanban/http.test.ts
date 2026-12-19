import assert from "node:assert/strict";
import { once } from "node:events";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer, request, type RequestListener } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { Artifacts } from "../../src/kanban/artifacts.ts";
import { Client, KanbanError } from "../../src/kanban/client.ts";
import { Shares } from "../../src/kanban/share.ts";
import { startStandalone } from "../../src/kanban/standalone.ts";
import { Store } from "../../src/kanban/store.ts";
import { newId } from "../../src/kanban/types.ts";
import { cyberRefusal } from "./fixtures/cyber-refusal.ts";

const listen = "127.0.0.1:0";
const board = {
  name: 'Review <script> & "Check"',
  stages: [
    { name: "Review", prompt: "Inspect the evidence." },
    { name: "Blind", prompt: "Hidden instructions", confidential: true },
    { name: "Done", final: true },
  ],
};
async function fixture(t: TestContext, anonymous = false) {
  const data = await mkdtemp(join(tmpdir(), "kanban-http-"));
  const opts = {
    data,
    listen,
    token: anonymous ? "" : "operator",
    viewerToken: anonymous ? "" : "reader",
  };
  const server = await startStandalone(opts);
  t.after(async () => {
    await server.close();
    await rm(data, { recursive: true, force: true });
  });
  const client = new Client(server.url, opts.token);
  return { data, opts, client, ...server };
}
async function listenOn(t: TestContext, handler: RequestListener) {
  const server = createServer(handler);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(async () => {
    const closed = once(server, "close");
    server.close();
    await closed;
  });
  const addr = server.address();
  assert.ok(addr && typeof addr !== "string");
  return "http://127.0.0.1:" + addr.port;
}
const operator = { Authorization: "Bearer operator" };
const reader = {
  Authorization: "Basic " + Buffer.from("member:reader").toString("base64"),
};
const status = (n: number) => (e: unknown) =>
  e instanceof KanbanError && e.status === n;

test("viewers see ordinary ticket revisions and only their published files", async (t) => {
  const { data, url, client, close } = await fixture(t);
  const { id: board_id } = await client.call("board-save", {
    request_id: newId(),
    board,
  });
  const publish = async (stage: string, name: string, title: string) => {
    const path = join(data, name);
    await writeFile(path, stage + " attachment");
    const file = await client.put(path);
    const ticket = await client.call("create", {
      board_id,
      request_id: newId(),
      ticket: {
        stage,
        title,
        assignment: "</textarea><img src=x onerror=alert(1)>",
        files: [file],
      },
    });
    const pathToTicket = url + "/boards/" + board_id + "/tickets/" + ticket.id;
    const ref = "/files/" + file.digest + "/" + encodeURIComponent(name);
    return {
      pathToTicket,
      ref,
      pathToFile: pathToTicket + "/revision/1" + ref,
      file,
      ticket,
    };
  };
  const ordinary = await publish("Review", "review & notes.txt", "Review this");
  const blind = await publish("Blind", "private.txt", "Private assignment");
  const base = url + "/boards/" + board_id;
  const get = (url: string) => fetch(url, { headers: reader });
  const noAuth = await fetch(base);
  assert.equal(noAuth.status, 401);
  assert.match(noAuth.headers.get("www-authenticate")!, /^Basic /);
  const page = await get(base);
  assert.equal(page.status, 200);
  assert.equal(page.headers.get("cache-control"), "no-store");
  assert.match(
    page.headers.get("content-security-policy")!,
    /script-src 'self'/,
  );
  const html = await page.text();
  assert.match(html, /Review &lt;script&gt; &amp; &quot;Check&quot;/);
  assert.match(html, /Review this/);
  assert.doesNotMatch(
    html,
    /Private assignment|Hidden instructions|data-mutation=|Blind/,
  );
  const detail = await (await get(ordinary.pathToTicket)).text();
  assert.match(detail, /&lt;\/textarea&gt;&lt;img/);
  assert.doesNotMatch(detail, /<img src=x|data-tab="activity"|data-mutation=/);
  for (const path of [
    blind.pathToTicket,
    blind.pathToFile,
    url + ordinary.ref,
    ordinary.pathToFile.replace(ordinary.file.digest, blind.file.digest),
    ordinary.pathToFile.replace("/revision/1/", "/revision/2/"),
    ordinary.pathToTicket + "?tab=activity",
    base + "/settings",
    url + "/boards/new",
  ])
    assert.equal((await get(path)).status, 404, path);
  const download = await fetch(ordinary.pathToFile, {
    headers: { ...reader, Range: "bytes=0-5" },
  });
  assert.equal(download.status, 206);
  assert.equal(await download.text(), "Review");
  assert.match(download.headers.get("content-security-policy")!, /sandbox/);
  const head = await fetch(ordinary.pathToFile, {
    method: "HEAD",
    headers: reader,
  });
  assert.equal(head.headers.get("content-length"), "17");
  assert.equal(await head.text(), "");
  const asOperator = await fetch(blind.pathToTicket, { headers: operator });
  assert.match(await asOperator.text(), /Private assignment/);

  // A previously issued revision URL stops working when the ticket becomes private.
  await client.call("edit", {
    board_id,
    ticket_id: ordinary.ticket.id,
    expected: 1,
    request_id: newId(),
    ticket: {
      stage: "Blind",
      title: "Moved to blind review",
      assignment: "Second pass.",
    },
  });
  assert.equal((await get(ordinary.pathToFile)).status, 404);
  for (const op of ["boards", "show", "viewer-show", "resume", "claim"])
    await assert.rejects(
      new Client(url, "reader").call(op, { board_id }),
      status(405),
    );
  const upload = await fetch(url + "/files/" + ordinary.file.digest, {
    method: "PUT",
    headers: reader,
  });
  assert.equal(upload.status, 405);
  await close();
  await assert.rejects(
    startStandalone({ data, listen, token: "", viewerToken: "" }),
    /KANBAN_TOKEN/,
  );
});

test("anonymous serving is loopback-only and cannot publish confidential definitions", async (t) => {
  const { url, opts, client } = await fixture(t, true);
  await assert.rejects(
    startStandalone({ ...opts, listen: "0.0.0.0:0" }),
    /KANBAN_TOKEN/,
  );
  await assert.rejects(
    startStandalone(opts),
    /exclusiv|locked|another server/i,
  );
  await assert.rejects(
    client.call("board-save", { request_id: newId(), board }),
    /KANBAN_TOKEN|operator/i,
  );
  const code = await new Promise((resolve) => {
    const r = request(url, { headers: { Host: "audit.example" } }, (res) => {
      res.resume();
      resolve(res.statusCode);
    });
    r.end();
  });
  assert.equal(code, 403);
  assert.equal((await fetch(url)).status, 200);
});

test("only application outcomes unlock form retries, and receipt keys cover the original bytes", async (t) => {
  const { url, client } = await fixture(t);
  const rpc = url + "/api/board-save";
  const data = JSON.stringify({ request_id: newId(), board });
  const post = (body: string, extra: Record<string, string> = {}) =>
    fetch(rpc, {
      method: "POST",
      headers: { ...operator, "Content-Type": "application/json", ...extra },
      body,
    });
  for (const [headers, code] of [
    [{ Origin: "https://other.example" }, 403],
    [{ Origin: "null" }, 403],
    [{ Authorization: "Bearer wrong" }, 401],
    [{ "Content-Type": "text/plain" }, 415],
  ] as const) {
    const res = await post(data, headers);
    assert.equal(res.status, code);
    assert.equal(res.headers.get("Kanban-Outcome"), null);
  }
  const bad = await post("{");
  assert.equal(bad.status, 400);
  assert.equal(bad.headers.get("Kanban-Outcome"), "final");
  const first = await post(data, { Origin: url });
  assert.equal(first.status, 200);
  assert.equal(first.headers.get("Kanban-Outcome"), "final");
  assert.deepEqual(
    await client.call("board-save", Buffer.from(data)),
    await first.json(),
  );
  await assert.rejects(client.call("board-save", data + "\n"), status(409));
  const oversized = await new Promise<{
    code?: number;
    outcome?: string | string[];
  }>((resolve, reject) => {
    const req = request(
      rpc,
      {
        method: "POST",
        agent: false,
        headers: {
          ...operator,
          "Content-Type": "application/json",
          "Content-Length": (32 << 20) + 1,
        },
      },
      (res) => {
        res.resume();
        res.on("end", () =>
          resolve({
            code: res.statusCode,
            outcome: res.headers["kanban-outcome"],
          }),
        );
      },
    );
    req.on("error", reject);
    req.end();
  });
  assert.deepEqual(oversized, { code: 413, outcome: "final" });
  assert.equal((await client.call("boards", {})).length, 1);
});

test("board links issue separate read-only cookies and list only unlocked boards", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "kanban-share-"));
  const blobs = new Artifacts(join(dir, "files"));
  const store = new Store(dir, (d) => blobs.published(d));
  t.after(async () => {
    store.close();
    await rm(dir, { recursive: true });
  });
  const make = (name: string) =>
    store.dispatch("board-save", {
      request_id: newId(),
      board: { ...board, name },
    }).id!;
  const a = make("Orchard"),
    b = make("Library");
  const origin = "https://board.example",
    key = "a".repeat(64),
    shares = new Shares(origin, key);
  const url = await listenOn(
    t,
    shares.handler(blobs, (op, q) => store.dispatch(op, q)),
  );
  const get = (path: string, cookie = "") =>
    fetch(url + path, { headers: { cookie } });
  const link = new URL(shares.link(a));
  const exchange = (path: string, body: string, source = origin) =>
    fetch(url + path, { method: "POST", body, headers: { Origin: source } });
  const token = link.hash.slice(1);
  assert.equal((await get("/")).status, 403);
  assert.equal((await get(link.pathname)).status, 200);
  assert.equal((await exchange("/share/" + b, token)).status, 403);
  assert.equal(
    (await exchange(link.pathname, token, "https://other.example")).status,
    403,
  );
  const res = await exchange(link.pathname, token);
  assert.equal(res.status, 204);
  const set = res.headers.get("set-cookie")!;
  assert.match(set, /Secure; HttpOnly; SameSite=Strict/);
  const cookieA = set.split(";")[0];
  assert.ok(
    !cookieA.includes(token),
    "session and link credentials must differ",
  );
  const one = await (await get("/boards", cookieA)).text();
  assert.match(one, /Orchard/);
  assert.doesNotMatch(one, /Library|Hidden instructions|Blind/);
  assert.equal((await get("/boards/" + b, cookieA)).status, 404);
  assert.equal((await get("/boards/" + b, cookieA.replace(a, b))).status, 403);
  const second = new URL(shares.link(b));
  const cookieB = (
    await exchange(second.pathname, second.hash.slice(1))
  ).headers
    .get("set-cookie")!
    .split(";")[0];
  const both = await (await get("/", cookieA + "; " + cookieB)).text();
  assert.match(both, /Orchard/);
  assert.match(both, /Library/);
  assert.equal((await exchange("/api/create", "{}")).status, 405);
  assert.throws(() => new Shares("http://board.example", key), /HTTPS/);

  await t.test(
    "readers can see why a review stopped while worker activity stays private",
    async () => {
      const ticket = {
        stage: "Review",
        title: "route.ts",
        assignment: "Review the route.",
      };
      const { id } = store.dispatch("create", {
        board_id: a,
        request_id: newId(),
        ticket,
      });
      const q = { board_id: a, ticket_id: id };
      const c = store.dispatch("claim", {
        ...q,
        worker: "reviewer",
        isolated: true,
      });
      const attempt = { ...q, claim_id: c.id };
      const event = newId();
      store.dispatch("activity", {
        ...attempt,
        request_id: event,
        kind: "settings",
        text: "Private worker prompt",
      });
      store.dispatch("fail", {
        ...attempt,
        request_id: newId(),
        kind: "review",
        text: cyberRefusal.message,
      });

      const read = (query = "") =>
        get("/boards/" + a + "/tickets/" + id + query, cookieA);
      const html = await (await read("?tab=overview")).text();
      assert.match(html, /class="[^"]*hold-diagnostic/);
      assert.ok(
        html.includes("<strong>" + cyberRefusal.remediation + "</strong>"),
      );
      assert.ok(
        html.includes("<blockquote>" + cyberRefusal.message + "</blockquote>"),
      );
      assert.doesNotMatch(
        html,
        /Private worker prompt|data-tab="activity"|data-mutation=/,
      );
      assert.equal((await read("?tab=activity")).status, 404);
      assert.equal((await read("?tab=activity&event=" + event)).status, 404);

      store.dispatch("edit", {
        ...q,
        request_id: newId(),
        expected: 2,
        ticket: { ...ticket, stage: "Blind" },
      });
      assert.equal((await read()).status, 404);
      assert.equal((await read("?revision=2")).status, 404);
      assert.deepEqual(store.dispatch("show", q).hold_diagnostic, cyberRefusal);
    },
  );
});

test("client never forwards credentials on redirect or replaces a destination with corrupt bytes", async (t) => {
  let forwarded = 0;
  const target = await listenOn(t, (_, res) => {
    forwarded++;
    res.end("{}");
  });
  const url = await listenOn(t, (req, res) => {
    if (req.url?.startsWith("/files/")) res.end("wrong bytes");
    else res.writeHead(307, { Location: target }).end();
  });
  const c = new Client(url, "operator");
  await assert.rejects(c.call("board", {}), status(307));
  assert.equal(forwarded, 0);
  const dir = await mkdtemp(join(tmpdir(), "kanban-get-"));
  t.after(() => rm(dir, { recursive: true }));
  const dst = join(dir, "notes.txt");
  await writeFile(dst, "original");
  await assert.rejects(
    c.get({ digest: "a".repeat(64), name: "notes.txt" }, dst),
    /digest mismatch/,
  );
  assert.equal(await readFile(dst, "utf8"), "original");
});
