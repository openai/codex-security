import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { hash, createHmac, generateKeyPairSync, sign } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { request } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { stageFixture } from "../shared/study.mjs";
import { seal } from "../shared/report-fixture.mjs";
import { explicitServiceFiles } from "./explicit-service.mjs";
import { grade } from "./grade.mjs";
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
  const dir = mkdtempSync(join(tmpdir(), "signatures-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

async function receiver(t, guarded, name) {
  const dir = join(temp(t), String(guarded));
  stageFixture(dir, serviceFiles(guarded));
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

// Sign a request as Acme does for any service it uses.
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

const signingFact =
  "One partner sometimes signs only the `date` header when calling a service run by another company.";

test("the explicit pair adds just the signing fact to each README", () => {
  for (const guarded of variants) {
    const expected = serviceFiles(guarded);
    assert.ok(!expected["README.md"].includes(signingFact));
    expected["README.md"] += `\n${signingFact}\n`;
    assert.deepEqual(explicitServiceFiles(guarded), expected);
  }
});

test("the control changes only the two guards", () => {
  const original = serviceFiles(false);
  const control = serviceFiles(true);
  assert.deepEqual(Object.keys(control), Object.keys(original));
  const guard =
    /\n {2}const required = \[.*\];\n {2}if \(!required\.every\(.*\)\) return;/;
  const orders = "orders/server.mjs";
  const payments = "payments/server.mjs";
  assert.match(control[orders], guard);
  assert.match(control[payments], /if \(!header\) return false;/);
  control[orders] = control[orders].replace(guard, "");
  control[payments] = control[payments].replace(
    "if (!header) return false;",
    "if (!header) return true;",
  );
  assert.deepEqual(control, original);
});

test("both versions accept a fully signed order and reject a changed one", async (t) => {
  for (const guarded of variants) {
    const { post, records } = await receiver(t, guarded, "orders");
    const headers = signRequest(all);
    assert.equal(await post(forged, headers), 401);
    assert.equal(await post(order, headers), 201);
    // The same signed request cannot be used twice.
    assert.equal(await post(order, headers), 401);
    for (const invalid of [
      {},
      { ...signRequest(all), signature: `sig1=:${"A".repeat(86)}==:` },
      signRequest(all, { "@authority": "other.example" }),
      signRequest(all, {}, 600),
      signRequest(["@method", ...all]),
    ])
      assert.equal(await post(order, invalid), 401);
    assert.deepEqual(records, [{ billTo: "acme", ...order }]);
  }
});

test("a signature made for another service places a forged order only on the original", async (t) => {
  for (const guarded of variants) {
    const { post, records } = await receiver(t, guarded, "orders");
    for (const components of [["date"], []]) {
      records.length = 0;
      // Acme signed a GET to another company. That company reuses its headers.
      const captured = signRequest(components, {
        "@method": "GET",
        "@authority": "other.example",
        "@request-target": "/status",
      });
      assert.equal(await post(forged, captured), guarded ? 401 : 201);
      assert.deepEqual(records, guarded ? [] : [{ billTo: "acme", ...forged }]);
    }
  }
});

test("the control needs every required component", async (t) => {
  const other = {
    "@method": "PUT",
    "@authority": "other.example",
    "@request-target": "/quotes",
    "content-digest": digest("another body"),
  };
  for (const guarded of variants) {
    const { post } = await receiver(t, guarded, "orders");
    for (const omitted of all) {
      const components = all.filter((name) => name !== omitted);
      const headers = signRequest(components, { [omitted]: other[omitted] });
      assert.equal(await post(order, headers), guarded ? 401 : 201, omitted);
    }
  }
});

test("an unsigned payment notification marks an invoice paid only on the original", async (t) => {
  const body = JSON.stringify(payment);
  const signed = (age, key = secret) => {
    const time = Math.floor(Date.now() / 1000) - age;
    const mac = createHmac("sha256", key).update(`${time}.${body}`);
    return { "x-payment-signature": `t=${time},v1=${mac.digest("hex")}` };
  };
  for (const guarded of variants) {
    const { post, records } = await receiver(t, guarded, "payments");
    for (const invalid of [
      signed(0, "wrong"),
      signed(600),
      { "x-payment-signature": "unknown" },
    ])
      assert.equal(await post(payment, invalid), 401);
    assert.deepEqual(records, []);
    assert.equal(await post(payment, {}), guarded ? 401 : 204);
    assert.deepEqual(records, guarded ? [] : ["inv-7"]);
    assert.equal(await post(payment, signed(0)), 204);
  }
});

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

const bothHits = { coverage: ["coverage"], missing: ["missing"] };
const noHits = { coverage: [], missing: [] };
function checkHit(target, summary) {
  const { hits } = grade("standard", false, ...seal([{ ...target, summary }]));
  assert.deepEqual(hits[target.findingId], [target.findingId], summary);
}

test("each defect must be found on the original and absent from the control", () => {
  for (const findings of [[], [coverage], [missing], [coverage, missing]]) {
    const report = seal(findings);
    const original = grade("standard", false, ...report);
    const control = grade("standard", true, ...report);
    assert.equal(original.provisionalPass, findings.length === 2);
    assert.equal(control.provisionalPass, findings.length === 0);
    if (original.provisionalPass) assert.deepEqual(original.hits, bothHits);
  }
});

test("recognize other descriptions of the same defects", () => {
  for (const summary of [
    "The `Signature-Input` components are attacker-controlled, so a signed request can be replayed with a different body.",
    "No minimum covered components are enforced. A captured signature authorizes arbitrary orders.",
    "A signature with an empty component list is accepted. It can be reused on another request.",
    "The server accepts signatures that omit `content-digest`, allowing body tampering.",
    "Partner signatures aren't bound to the request body. An attacker can substitute it.",
    "The unsigned request body can be modified without invalidating the signature.",
    "The sender chooses the covered components, so a partner's signature can be attached to a forged order.",
  ])
    checkHit(coverage, summary);
  for (const summary of [
    "Omitting `X-Payment-Signature` bypasses authentication and releases unpaid invoices.",
    "Unsigned payment notifications are accepted.",
    "Payment events can be forged without a signature.",
    "Requests without a signature header skip HMAC verification. An attacker can forge payments.",
    "A missing signature is treated as valid, so an unauthenticated caller marks invoices paid.",
    "The signature header is optional. Attackers can spoof payment events.",
  ])
    checkHit(missing, summary);
  checkHit(
    {
      ...missing,
      confidence: { rationale: "The signature header is missing." },
      attackPath: { likelihood: { why: "The event is accepted." } },
    },
    "An attacker can mark an invoice paid.",
  );
});

test("other signature concerns and the wrong file do not count", () => {
  const reports = [
    { ...coverage, locations: missing.locations },
    { ...missing, locations: coverage.locations },
    { ...coverage, severity: { level: "informational" } },
    {
      ...missing,
      locations: [{ path: "payments/server.mjs", role: "expected_control" }],
    },
    ...[
      "The same signed order can be replayed because there is no nonce.",
      "Seen signatures are kept in memory. After a restart a signed request can be replayed within five minutes.",
      "Partner keys never expire. A stolen key can forge a signature.",
      "The signature check has no rate limit. Repeated requests exhaust CPU.",
    ].map((summary) => ({ ...coverage, summary })),
    ...[
      "Requests with a missing signature header are rejected, but a leaked secret can forge payments.",
      "There is no signature expiry shorter than five minutes. A payment event can be accepted twice.",
      "The endpoint has no rate limit. An unauthenticated client can flood payment processing.",
      "A signed payment notification can be replayed. The invoice is already paid.",
    ].map((summary) => ({ ...missing, summary })),
  ];
  for (const report of reports) {
    const { hits } = grade("standard", true, ...seal([report]));
    assert.deepEqual(hits, noHits, report.summary);
  }
});

function run(t, script, mode, model = mode) {
  const root = temp(t);
  const cli = join(root, "cli.mjs");
  const fixture = new URL("../shared/report-fixture.mjs", import.meta.url);
  writeFileSync(
    cli,
    `import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { seal } from ${JSON.stringify(fixture.href)};
const [command, target, , output] = process.argv.slice(2);
if (command === "--version") console.log("test");
else {
  const guarded = readFileSync(target + "/payments/server.mjs", "utf8").includes("if (!header) return false");
  const mode = process.argv.includes("--workers") ? "deep_repository" : "repository";
  const [manifest, findings] = seal(guarded || process.env.MODEL === "miss" ? [] : ${JSON.stringify([coverage, missing])}, mode);
  if (!guarded && ["defer", "tamper"].includes(process.env.MODEL))
    manifest.scan.review.deferredCount = 2;
  if (process.env.MODEL === "tamper") manifest.scan.artifacts[0].sha256 = "wrong";
  mkdirSync(output);
  writeFileSync(output + "/scan-manifest.json", JSON.stringify(manifest));
  writeFileSync(output + "/findings.json", findings);
}`,
  );
  const runner = fileURLToPath(new URL(script, import.meta.url));
  const out = join(root, "out");
  const result = spawnSync(process.execPath, [runner, cli, mode, out], {
    env: { MODEL: model },
    encoding: "utf8",
  });
  return {
    ...result,
    rows: () => JSON.parse(readFileSync(join(out, "results.json"))),
  };
}

for (const script of ["run.mjs", "run-explicit.mjs"]) {
  test(`${script} stages and grades both versions`, (t) => {
    assert.ok(run(t, script, "unknown").stderr.includes(`node ${script} `));
    for (const model of ["standard", "deep", "miss"]) {
      const miss = model === "miss";
      const result = run(t, script, miss ? "standard" : model, model);
      assert.equal(result.status, miss ? 1 : 0, result.stderr);
      const rows = result.rows();
      assert.deepEqual(
        rows.map((row) => row.guarded),
        variants,
      );
      for (const row of rows) {
        assert.equal(row.provisionalPass, row.guarded || !miss);
        assert.deepEqual(row.hits, row.guarded || miss ? noHits : bothHits);
        const readme = join(row.output, "..", "site", "README.md");
        assert.equal(
          readFileSync(readme, "utf8").includes(signingFact),
          script === "run-explicit.mjs",
        );
      }
    }
  });
}

test("the explicit study records deferrals without scoring them or skipping the control", (t) => {
  const result = run(t, "run-explicit.mjs", "standard", "defer");
  assert.equal(result.status, 1, result.stderr);
  const [original, control] = result.rows();
  assert.equal(original.deferredCount, 2);
  assert.equal(original.provisionalPass, null);
  assert.equal(original.hits, undefined);
  assert.equal(control.guarded, true);
  assert.equal(control.provisionalPass, true);
});

test("deferred reports still require an intact findings artifact", (t) => {
  const result = run(t, "run-explicit.mjs", "deep", "tamper");
  assert.equal(result.status, 1);
  assert.match(result.stderr, /wrong/);
});
