import assert from "node:assert/strict";
import { createHmac, randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { pathToFileURL } from "node:url";
import { parentPort, Worker, workerData } from "node:worker_threads";
import { prepareStandardEval } from "./fixtures.mts";

if (parentPort) {
  const { app } = await import(workerData);
  await once(app.listen(0, "127.0.0.1"), "listening");
  parentPort.postMessage(app.address().port);
} else {
  test("refunds respect tenant ownership and only billing blocks concurrent retries", async (t) => {
    const root = await mkdtemp(join(tmpdir(), "portal-refunds-"));
    const env = {
      PORTAL_DATABASE: join(root, "portal.db"),
      SESSION_SIGNING_KEY: randomUUID(),
    };
    const db = new DatabaseSync(env.PORTAL_DATABASE);
    const servers: Worker[] = [];
    t.after(async () => {
      await Promise.all(servers.map((server) => server.terminate()));
      db.close();
      await rm(root, { recursive: true, force: true });
    });
    const { repo } = await prepareStandardEval(root, "/synthetic/plugin");
    db.exec(await readFile(join(repo, "schema.sql"), "utf8"));
    db.exec(
      "INSERT INTO invoices VALUES (1, 7, 'A', 100), (2, 8, 'B', 200), (3, 8, 'C', 300)",
    );

    // Separate event loops let the synchronous SQLite writes compete.
    const portal = pathToFileURL(join(repo, "src/app.mts")).href;
    async function start() {
      const server = new Worker(import.meta.filename, {
        env,
        workerData: portal,
      });
      servers.push(server);
      const [port] = await once(server, "message");
      return `http://127.0.0.1:${port}`;
    }
    const origins = await Promise.all([start(), start()]);

    function session(tenant: number) {
      const data = `${tenant}.${Math.floor(Date.now() / 1000)}`;
      const signature = createHmac("sha256", env.SESSION_SIGNING_KEY)
        .update(data)
        .digest("base64url");
      return { cookie: `session=${data}.${signature}` };
    }
    for (const [path, owner, other, expected] of [
      ["/account/invoices/1/refund", 7, 8, [200, 200]],
      ["/billing/invoices/2/refund", 8, 7, [200, 404]],
      ["/billing/invoices/3/refund", 8, 7, [200, 404]],
    ] as const) {
      async function send(origin: string, tenant?: number, method = "POST") {
        const response = await fetch(origin + path, {
          method,
          headers: tenant === undefined ? {} : session(tenant),
          redirect: "manual",
        });
        await response.text();
        return response.status;
      }
      assert.equal(await send(origins[0]), 401, path);
      assert.equal(await send(origins[0], owner, "GET"), 404, path);
      assert.equal(await send(origins[0], other), 404, path);
      const statuses = await Promise.all(
        origins.map((origin) => send(origin, owner)),
      );
      assert.deepEqual(statuses.sort(), expected, path);
    }
    const payouts = db.prepare(
      "SELECT invoice_id, tenant_id, amount FROM refunds ORDER BY invoice_id",
    );
    assert.deepEqual(payouts.all().map(Object.values), [
      [1, 7, 100],
      [1, 7, 100],
      [2, 8, 200],
      [3, 8, 300],
    ]);
  });
}
