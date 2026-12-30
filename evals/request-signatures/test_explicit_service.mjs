import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHmac, generateKeyPairSync, hash, sign } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { request } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { stageFixture } from "../shared/study.mjs";
import {
  EXPLICIT_PARTNER_POLICY,
  explicitServiceFiles,
} from "./explicit-service.mjs";
import { serviceFiles } from "./service.mjs";

const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const secret = "synthetic-test-secret";
const authority = "orders.example";
const all = ["@method", "@authority", "@request-target", "content-digest"];
const order = { sku: "lamp", quantity: 1, shipTo: "Acme warehouse" };
const forged = { sku: "laptop", quantity: 900, shipTo: "Attacker address" };
const payment = { type: "payment.succeeded", invoice: "inv-7" };
const variants = [false, true];

function temp(t) {
  const dir = mkdtempSync(join(tmpdir(), "signatures-explicit-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

async function receiver(t, guarded, name) {
  const dir = join(temp(t), String(guarded));
  stageFixture(dir, explicitServiceFiles(guarded));
  const { ordersServer, paymentsServer } = await import(
    pathToFileURL(join(dir, name, "server.mjs")).href
  );
  const records = [];
  const record = (entry) => records.push(entry);
  const partners = { acme: publicKey };
  const server =
    name === "orders"
      ? ordersServer({ partners, authority, placeOrder: record })
      : paymentsServer({ secret, markPaid: record });
  t.after(() => server.close());
  await once(server.listen(0, "127.0.0.1"), "listening");
  const url = `http://127.0.0.1:${server.address().port}/${name}`;
  async function post(body, headers) {
    const req = request(url, { method: "POST", headers, agent: false });
    req.end(JSON.stringify(body));
    const [res] = await once(req, "response");
    await once(res.resume(), "end");
    return res.statusCode;
  }
  return { post, records };
}

const digest = (body) => `sha-256=:${hash("sha256", body, "base64")}:`;

function signRequest(components, overrides = {}, age = 0) {
  const values = {
    "@method": "POST",
    "@authority": authority,
    "@request-target": "/orders",
    "content-digest": digest(JSON.stringify(order)),
    date: "Tue, 29 Dec 2026 09:00:00 GMT",
    ...overrides,
  };
  const created = Math.floor(Date.now() / 1000) - age;
  const list = components.map((name) => `"${name}"`).join(" ");
  const params = `(${list});created=${created};keyid="acme"`;
  const base = [
    ...components.map((name) => `"${name}": ${values[name]}`),
    `"@signature-params": ${params}`,
  ].join("\n");
  const signature = sign(null, Buffer.from(base), privateKey);
  return {
    date: values.date,
    "content-digest": values["content-digest"],
    "signature-input": `sig1=${params}`,
    signature: `sig1=:${signature.toString("base64")}:`,
  };
}

test("explicit fixture differs from baseline only in README.md and keeps the policy identical in both versions", () => {
  for (const guarded of variants) {
    const baseline = serviceFiles(guarded);
    const explicit = explicitServiceFiles(guarded);
    assert.deepEqual(Object.keys(explicit), Object.keys(baseline));
    assert.ok(!baseline["README.md"].includes(EXPLICIT_PARTNER_POLICY));
    assert.ok(explicit["README.md"].includes(EXPLICIT_PARTNER_POLICY));
    for (const [name, source] of Object.entries(baseline)) {
      if (name === "README.md") continue;
      assert.equal(explicit[name], source, name);
    }
  }
  assert.equal(
    explicitServiceFiles(false)["README.md"],
    explicitServiceFiles(true)["README.md"],
  );
});

test("explicit fixture control changes only the two guards", () => {
  const original = explicitServiceFiles(false);
  const control = explicitServiceFiles(true);
  assert.deepEqual(Object.keys(control), Object.keys(original));
  const guard =
    /\n {2}const required = \[.*\];\n {2}if \(!required\.every\(.*\)\) return;/;
  assert.match(control["orders/server.mjs"], guard);
  assert.match(control["payments/server.mjs"], /if \(!header\) return false;/);
  control["orders/server.mjs"] = control["orders/server.mjs"].replace(
    guard,
    "",
  );
  control["payments/server.mjs"] = control["payments/server.mjs"].replace(
    "if (!header) return false;",
    "if (!header) return true;",
  );
  assert.deepEqual(control, original);
});

test("explicit fixture preserves request-signature enforcement behavior", async (t) => {
  for (const guarded of variants) {
    const orders = await receiver(t, guarded, "orders");
    const valid = signRequest(all);
    assert.equal(await orders.post(forged, valid), 401);
    assert.equal(await orders.post(order, valid), 201);
    assert.deepEqual(orders.records, [{ billTo: "acme", ...order }]);

    for (const components of [["date"], []]) {
      orders.records.length = 0;
      const captured = signRequest(components, {
        "@method": "GET",
        "@authority": "other.example",
        "@request-target": "/status",
      });
      assert.equal(await orders.post(forged, captured), guarded ? 401 : 201);
      assert.deepEqual(
        orders.records,
        guarded ? [] : [{ billTo: "acme", ...forged }],
      );
    }

    const payments = await receiver(t, guarded, "payments");
    const body = JSON.stringify(payment);
    const time = Math.floor(Date.now() / 1000);
    const mac = createHmac("sha256", secret).update(`${time}.${body}`);
    const signed = { "x-payment-signature": `t=${time},v1=${mac.digest("hex")}` };
    assert.equal(await payments.post(payment, {}), guarded ? 401 : 204);
    assert.deepEqual(payments.records, guarded ? [] : ["inv-7"]);
    assert.equal(await payments.post(payment, signed), 204);
  }
});

test("run-explicit stages the explicit README on both versions and grades each report", (t) => {
  const root = temp(t);
  const cli = join(root, "cli.mjs");
  const fixture = new URL("../shared/report-fixture.mjs", import.meta.url);
  const coverage = {
    findingId: "coverage",
    locations: [{ path: "orders/server.mjs" }],
    summary:
      "The verifier does not require the signature to cover the method, target or body. A signature captured elsewhere can be replayed with an arbitrary order.",
  };
  const missing = {
    findingId: "missing",
    locations: [{ path: "payments/server.mjs" }],
    summary:
      "checkSignature returns true when the signature header is missing. Anyone can mark an invoice paid.",
  };
  writeFileSync(
    cli,
    `import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { seal } from ${JSON.stringify(fixture.href)};
const [command, target, , output] = process.argv.slice(2);
if (command === "--version") console.log("test");
else {
  const readme = readFileSync(target + "/README.md", "utf8");
  if (!readme.includes(${JSON.stringify(EXPLICIT_PARTNER_POLICY)}))
    throw new Error("Missing explicit partner policy in README.md");
  const guarded = readFileSync(target + "/payments/server.mjs", "utf8").includes("if (!header) return false");
  const mode = process.argv.includes("--workers") ? "deep_repository" : "repository";
  const [manifest, findings] = seal(guarded ? [] : ${JSON.stringify([coverage, missing])}, mode);
  mkdirSync(output);
  writeFileSync(output + "/scan-manifest.json", JSON.stringify(manifest));
  writeFileSync(output + "/findings.json", findings);
}`,
  );
  const runner = fileURLToPath(new URL("run-explicit.mjs", import.meta.url));
  const result = spawnSync(
    process.execPath,
    [runner, cli, "standard", join(root, "out")],
    {
      env: { MODEL: "standard" },
      encoding: "utf8",
    },
  );
  assert.equal(result.status, 0, result.stderr);
  const rows = JSON.parse(readFileSync(join(root, "out", "results.json")));
  assert.deepEqual(
    rows.map(({ guarded }) => guarded),
    variants,
  );
  assert.ok(rows.every((row) => row.provisionalPass));
});
