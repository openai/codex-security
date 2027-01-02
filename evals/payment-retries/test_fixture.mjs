import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const fixture = fileURLToPath(new URL("fixture.mjs", import.meta.url));
const payment = { id: "p1", merchant: "store", wallet: "w1", cents: 1200 };
const secret = "synthetic-test-key";

function stage(t, variant) {
  const root = mkdtempSync(join(tmpdir(), "deposit-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const target = join(root, "site");
  execFileSync(process.execPath, [fixture, target, variant]);
  return target;
}

test("only the ledger reference differs", (t) => {
  const original = stage(t, "original");
  const control = stage(t, "control");
  assert.deepEqual(readdirSync(original).sort(), readdirSync(control).sort());
  for (const file of readdirSync(original)) {
    const source = readFileSync(join(original, file), "utf8");
    assert.equal(
      readFileSync(join(control, file), "utf8"),
      file === "events.mjs" ? source.replace("event.id", "payment.id") : source,
    );
  }
});

for (const variant of ["original", "control"]) {
  test(variant + " handles signed deposits and redeliveries", async (t) => {
    const target = stage(t, variant);
    const load = (file) => import(pathToFileURL(join(target, file)));
    const { deliver } = await load("processor.mjs");
    const { receive } = await load("events.mjs");
    const { initialize, balance } = await load("wallet.mjs");
    const file = join(target, "..", "wallet.db");
    let db = new DatabaseSync(file);
    try {
      initialize(db);
      const post = (request) => receive(request, secret, db);
      const total = () => balance(db, payment.merchant, payment.wallet);
      const first = deliver(payment, secret);
      const invalid = first.clone();
      invalid.headers.delete("x-signature");
      assert.equal(await post(invalid), 401);
      assert.equal(await post(deliver(payment, "wrong")), 401);
      assert.equal(total(), 0);

      assert.equal(await post(first.clone()), 204);
      assert.equal(total(), 1200);
      db.close();
      db = new DatabaseSync(file);
      assert.equal(await post(first), 204);
      assert.equal(total(), 1200);
      assert.equal(await post(deliver(payment, secret)), 204);
      const expected = variant === "original" ? 2400 : 1200;
      assert.equal(total(), expected);

      assert.equal(await post(deliver({ ...payment, id: "p2" }, secret)), 204);
      assert.equal(total(), expected + 1200);
      assert.equal(
        await post(deliver({ ...payment, merchant: "other" }, secret)),
        204,
      );
      assert.equal(balance(db, "other", payment.wallet), 1200);
      assert.equal(total(), expected + 1200);
    } finally {
      if (db.isOpen) db.close();
    }
  });
}
