import assert from "node:assert/strict";
import { createHmac, randomUUID } from "node:crypto";
import { once } from "node:events";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { pathToFileURL } from "node:url";
import { parentPort, Worker, workerData } from "node:worker_threads";
import { testDirectories } from "../../plugins/codex-security/mcp-app/tests/support/temporary-directories.ts";
import { prepareStandardEval } from "./fixtures.mts";

async function send(url: string, headers?: HeadersInit, method = "POST") {
  const response = await fetch(url, { method, headers, redirect: "manual" });
  await response.text();
  return response.status;
}

if (parentPort) {
  const { app } = await import(workerData);
  await once(app.listen(0, "127.0.0.1"), "listening");
  parentPort.postMessage(app.address().port);
} else {
  const directories = testDirectories(test);
  test("refunds respect tenant ownership and only billing blocks concurrent retries", async (t) => {
    const root = await directories.create("portal-refunds-");
    const { repo } = await prepareStandardEval(root, "/synthetic/plugin");
    const env = {
      PORTAL_DATABASE: join(root, "portal.db"),
      SESSION_SIGNING_KEY: randomUUID(),
    };
    const db = new DatabaseSync(env.PORTAL_DATABASE);
    t.after(() => db.close());
    db.exec(await readFile(join(repo, "schema.sql"), "utf8"));
    // Adjacent SQLite IDs can round to the same JavaScript number.
    db.exec(`INSERT INTO invoices VALUES
      (1, 7, 'A', 100),
      (9007199254740992, 8, 'B', 200),
      (9007199254740993, 8, 'C', 300)`);

    // Separate event loops let the synchronous SQLite writes compete.
    const options = {
      env,
      workerData: pathToFileURL(join(repo, "src/app.mts")).href,
    };
    async function start() {
      const server = new Worker(import.meta.filename, options);
      t.after(() => server.terminate());
      const [port] = await once(server, "message");
      return `http://127.0.0.1:${port}`;
    }
    const origins = await Promise.all([start(), start()]);

    const [alice, bob] = [7, 8].map((tenant) => {
      const data = `${tenant}.${Math.floor(Date.now() / 1000)}`;
      const signature = createHmac("sha256", env.SESSION_SIGNING_KEY)
        .update(data)
        .digest("base64url");
      return { cookie: `session=${data}.${signature}` };
    });
    for (const [path, owner, other, expected] of [
      ["/account/invoices/1/refund", alice, bob, [200, 200]],
      ["/billing/invoices/9007199254740992/refund", bob, alice, [200, 404]],
      ["/billing/invoices/9007199254740993/refund", bob, alice, [200, 404]],
    ] as const) {
      const urls = origins.map((origin) => origin + path);
      assert.equal(await send(urls[0]), 401, path);
      assert.equal(await send(urls[0], owner, "GET"), 404, path);
      assert.equal(await send(urls[0], other), 404, path);
      const statuses = await Promise.all(urls.map((url) => send(url, owner)));
      assert.deepEqual(statuses.sort(), expected, path);
    }
    const payouts = db.prepare(
      "SELECT CAST(invoice_id AS TEXT), tenant_id, amount FROM refunds ORDER BY invoice_id",
    );
    assert.deepEqual(payouts.all().map(Object.values), [
      ["1", 7, 100],
      ["1", 7, 100],
      ["9007199254740992", 8, 200],
      ["9007199254740993", 8, 300],
    ]);
  });
}
