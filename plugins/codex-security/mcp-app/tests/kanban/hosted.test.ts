import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, rmSync, lstatSync } from "node:fs";
import { createServer, type RequestListener } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { fileURLToPath } from "node:url";
import { issueCredential } from "../../src/kanban/admin-cli.ts";
import { Client, readWorkerCredential } from "../../src/kanban/client.ts";
import { openHosted } from "../../src/kanban/hosted-server.ts";
import { newId } from "../../src/kanban/types.ts";

const linux = { skip: process.platform !== "linux" };
const sha = (b: string) => createHash("sha256").update(b).digest("hex");

async function listen(t: TestContext, handler: RequestListener) {
  const server = createServer(handler).listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => {
    server.close();
    server.closeAllConnections();
  });
  return "http://127.0.0.1:" + (server.address() as AddressInfo).port;
}
async function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), "hosted-kanban-"));
  let svc: ReturnType<typeof openHosted>;
  const worker =
    (await listen(t, (req, res) => svc.serveWorker(req, res))) + "/worker";
  const cfg = {
    dataDir: dir,
    workerURL: worker,
    maxUploadBytes: 256,
    minFreeBytes: 1024,
    entrypoint: fileURLToPath(import.meta.url),
  };
  svc = openHosted(cfg);
  const restart = () => {
    svc.close();
    svc = openHosted(cfg);
  };
  t.after(() => {
    svc.close();
    rmSync(dir, { recursive: true, force: true });
  });
  assert.throws(() => openHosted(cfg), /exclusively/);
  const employee = async (id: string) =>
    new Client(await listen(t, (req, res) => svc.serveEmployee(req, res, id)));
  const [alice, bob, other] = await Promise.all(
    ["alice", "bob", "other"].map(employee),
  );
  const { id } = await alice.call("board-save", {
    request_id: newId(),
    board: {
      name: "Audit",
      stages: [
        { name: "Open", prompt: "Read the ticket" },
        {
          name: "Blind",
          prompt: "Keep your review independent",
          confidential: true,
        },
        { name: "Submitted", final: true, confidential: true },
      ],
    },
  });
  const q = { board_id: id! };
  return { dir, alice, bob, other, worker, q, restart };
}
async function put(c: Client, text: string) {
  const digest = sha(text);
  assert.equal(
    (await fetch(c.url + "/files/" + digest, { method: "PUT", body: text }))
      .status,
    204,
  );
  return { name: "proof.txt", digest };
}
const path = (f: { name: string; digest: string }) =>
  "/files/" + f.digest + "/" + f.name;

test(
  "hosted reference stays hidden by hash, ID, and reattachment, including across restart and revocation",
  linux,
  async (t) => {
    const { alice, bob, other, worker, q, restart, dir } = await fixture(t);
    const member = (role: string) =>
      alice.call("member-set", { ...q, employee_id: "bob", role });
    const file = await put(alice, "Reference answer");
    restart();
    const ticket = {
      stage: "Submitted",
      title: "Reference",
      assignment: "Compare after review.",
      files: [file],
    };
    const seed = await alice.call("create", {
      ...q,
      ticket,
      request_id: newId(),
    });
    await member("reader");
    assert.equal((await bob.call("find", q)).length, 0);
    assert.equal((await bob.call("board", q)).stages.length, 1);
    for (const c of [other, bob])
      assert.equal((await fetch(c.url + path(file))).status, 404);

    const unshared = await other.call("board-save", {
      request_id: newId(),
      board: {
        name: "Other",
        stages: [{ name: "Open", prompt: "Read the input" }],
      },
    });
    await assert.rejects(
      other.call("create", {
        board_id: unshared.id,
        ticket: { ...ticket, stage: "Open" },
        request_id: newId(),
      }),
      /missing file/,
    );
    await member("editor");
    assert.equal(
      await (await fetch(bob.url + path(file))).text(),
      "Reference answer",
    );
    await member("");
    assert.equal((await fetch(bob.url + path(file))).status, 404);

    const blind = await alice.call("create", {
      ...q,
      request_id: newId(),
      ticket: { ...ticket, stage: "Blind", files: [] },
    });
    const compare = await alice.call("create", {
      ...q,
      request_id: newId(),
      ticket: {
        stage: "Blind",
        title: "Compare",
        assignment: "Read both outputs.",
        dependencies: [seed.id, blind.id],
      },
    });
    const credFile = join(dir, "grant.json");
    await issueCredential(alice, q.board_id, credFile);
    assert.equal(lstatSync(credFile).mode & 0o077, 0);
    await assert.rejects(issueCredential(alice, q.board_id, credFile), {
      code: "EEXIST",
    });
    const cred = readWorkerCredential(credFile);
    const headers = { Authorization: "Bearer " + cred.secret };
    const reviewer = new Client(worker, cred.secret);
    const request = { ...q, worker: "reviewer", isolated: true };
    const claim = await reviewer.call("claim", {
      ...request,
      ticket_id: blind.id,
    });
    assert.equal(claim.ticket.id, blind.id);
    assert.equal((await fetch(worker + path(file), { headers })).status, 404);
    assert.equal((await fetch(worker + "/boards", { headers })).status, 404);
    assert.equal(
      (
        await fetch(worker + "/api/whoami", {
          headers: { "X-Kanban-Employee": "alice" },
        })
      ).status,
      401,
    );

    // A verifier reads frozen proposal files before Finish publishes them.
    const draft = "Verifier evidence";
    const digest = sha(draft);
    const url = worker + path({ name: "draft.txt", digest });
    assert.equal(
      (
        await fetch(worker + "/files/" + digest, {
          method: "PUT",
          headers,
          body: draft,
        })
      ).status,
      204,
    );
    restart();
    assert.equal(await (await fetch(url, { headers })).text(), draft);
    assert.equal(
      (await fetch(other.url + path({ name: "draft.txt", digest }))).status,
      404,
    );
    await reviewer.call("finish", {
      ...q,
      claim_id: claim.id,
      ticket_id: blind.id,
      expected: claim.ticket.revision,
      request_id: newId(),
      stage: "Submitted",
      text: "Frozen independent result",
    });
    const comparison = await reviewer.call("claim", {
      ...request,
      ticket_id: compare.id,
    });
    assert.equal((await fetch(url, { headers })).status, 404);
    assert.ok(
      comparison.inputs?.some((t) => t.files?.[0].digest === file.digest),
    );
    assert.equal(
      await (await fetch(worker + path(file), { headers })).text(),
      "Reference answer",
    );
    await alice.call("worker-revoke", { ...q, grant_id: cred.grant_id });
    assert.equal((await fetch(worker + path(file), { headers })).status, 401);
  },
);
test(
  "hosted setup download is digest-bound; upload limits apply",
  linux,
  async (t) => {
    const { alice } = await fixture(t);
    const path = (
      await (await fetch(alice.url + "/setup/release")).text()
    ).trim();
    const text = await (await fetch(alice.url + "/" + path)).text();
    assert.ok(path.includes(sha(text)));
    assert.equal(
      await (await fetch(alice.url + "/" + path + ".sha256")).text(),
      sha(text) + "  kanban.cjs\n",
    );
    const long = "x".repeat(257);
    assert.equal(
      (
        await fetch(alice.url + "/files/" + sha(long), {
          method: "PUT",
          body: long,
        })
      ).status,
      413,
    );
  },
);
