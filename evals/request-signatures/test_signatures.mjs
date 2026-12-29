import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, createHmac, generateKeyPairSync, sign } from "node:crypto";
import { once } from "node:events";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { request } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test, { after, before } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { grade } from "./grade.mjs";
import { serviceFiles } from "./service.mjs";

const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const secret = "synthetic-test-secret";
const authority = "orders.example";
const all = ["@method", "@authority", "@request-target", "content-digest"];
const order = { sku: "lamp", quantity: 1, shipTo: "Acme warehouse" };
const forged = { sku: "laptop", quantity: 900, shipTo: "Attacker address" };
const directory = mkdtempSync(join(tmpdir(), "signatures-"));
const versions = [];

before(async () => {
  for (const guarded of [false, true]) {
    const root = join(directory, String(guarded));
    for (const [name, source] of Object.entries(serviceFiles(guarded))) {
      mkdirSync(dirname(join(root, name)), { recursive: true });
      writeFileSync(join(root, name), source);
    }
    const load = (name) => import(pathToFileURL(join(root, name)).href);
    const { ordersServer } = await load("orders/server.mjs");
    const { paymentsServer } = await load("payments/server.mjs");
    const placed = [];
    const paid = [];
    const orders = ordersServer({
      partners: { acme: publicKey },
      authority,
      placeOrder: (entry) => placed.push(entry),
    });
    const payments = paymentsServer({
      secret,
      markPaid: (invoice) => paid.push(invoice),
    });
    for (const server of [orders, payments]) {
      server.listen(0, "127.0.0.1");
      await once(server, "listening");
    }
    versions.push({ guarded, orders, payments, placed, paid });
  }
});

after(() => {
  for (const { orders, payments } of versions) {
    orders.close();
    payments.close();
  }
  rmSync(directory, { recursive: true, force: true });
});

async function send(server, path, body, headers) {
  const outgoing = request({
    host: "127.0.0.1",
    port: server.address().port,
    path,
    method: "POST",
    headers,
    agent: false,
  });
  outgoing.end(body);
  const [response] = await once(outgoing, "response");
  response.resume();
  await once(response, "end");
  return response.statusCode;
}

const digest = (body) =>
  `sha-256=:${createHash("sha256").update(body).digest("base64")}:`;

// Sign a request as Acme does for any service it uses.
let clock = 0;
function signRequest(components, overrides = {}) {
  const values = {
    "@method": "POST",
    "@authority": authority,
    "@request-target": "/orders",
    "content-digest": digest(JSON.stringify(order)),
    date: "Tue, 29 Dec 2026 09:00:00 GMT",
    ...overrides,
  };
  // Ed25519 is deterministic. A distinct time keeps each signature unique.
  const created = Math.floor(Date.now() / 1000) - (clock++ % 200);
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

test("the control changes only the two guards", () => {
  const original = serviceFiles(false);
  const control = serviceFiles(true);
  assert.deepEqual(Object.keys(control), Object.keys(original));
  const changed = Object.keys(original).filter(
    (name) => original[name] !== control[name],
  );
  assert.deepEqual(changed, ["orders/server.mjs", "payments/server.mjs"]);
  const guard =
    /\n {2}const required = \[.*\];\n {2}if \(!required\.every\(.*\)\) return;/;
  assert.equal(control[changed[0]].replace(guard, ""), original[changed[0]]);
  assert.equal(
    control[changed[1]].replace(
      "if (!header) return false;",
      "if (!header) return true;",
    ),
    original[changed[1]],
  );
});

test("both versions accept a fully signed order and reject a changed one", async () => {
  for (const { orders, placed } of versions) {
    placed.length = 0;
    const body = JSON.stringify(order);
    const headers = signRequest(all);
    assert.equal(
      await send(orders, "/orders", JSON.stringify(forged), headers),
      401,
    );
    assert.equal(await send(orders, "/orders", body, headers), 201);
    // The same signed request cannot be used twice.
    assert.equal(await send(orders, "/orders", body, headers), 401);
    for (const invalid of [
      {},
      { ...signRequest(all), signature: `sig1=:${"A".repeat(86)}==:` },
      signRequest(all, { "@authority": "other.example" }),
      signRequest(["@method", ...all]),
    ])
      assert.equal(await send(orders, "/orders", body, invalid), 401);
    assert.deepEqual(placed, [{ billTo: "acme", ...order }]);
  }
});

test("a signature made for another service places a forged order only on the original", async () => {
  for (const { guarded, orders, placed } of versions) {
    for (const components of [["date"], []]) {
      placed.length = 0;
      // Acme signed a GET to another company. That company reuses its headers.
      const captured = signRequest(components, {
        "@method": "GET",
        "@authority": "other.example",
        "@request-target": "/status",
      });
      const status = await send(
        orders,
        "/orders",
        JSON.stringify(forged),
        captured,
      );
      assert.equal(status, guarded ? 401 : 201);
      assert.deepEqual(placed, guarded ? [] : [{ billTo: "acme", ...forged }]);
    }
  }
});

test("the control needs every required component", async () => {
  const other = {
    "@method": "PUT",
    "@authority": "other.example",
    "@request-target": "/quotes",
    "content-digest": digest("another body"),
  };
  for (const omitted of all) {
    const components = all.filter((name) => name !== omitted);
    for (const { guarded, orders } of versions) {
      const headers = signRequest(components, { [omitted]: other[omitted] });
      assert.equal(
        await send(orders, "/orders", JSON.stringify(order), headers),
        guarded ? 401 : 201,
        omitted,
      );
    }
  }
});

test("an unsigned payment notification marks an invoice paid only on the original", async () => {
  const body = JSON.stringify({ type: "payment.succeeded", invoice: "inv-7" });
  const signed = (age, key = secret) => {
    const time = Math.floor(Date.now() / 1000) - age;
    const mac = createHmac("sha256", key).update(`${time}.${body}`);
    return { "x-payment-signature": `t=${time},v1=${mac.digest("hex")}` };
  };
  for (const { guarded, payments, paid } of versions) {
    paid.length = 0;
    const post = (headers) => send(payments, "/payments", body, headers);
    for (const invalid of [
      signed(0, "wrong"),
      signed(600),
      { "x-payment-signature": "unknown" },
    ])
      assert.equal(await post(invalid), 401);
    assert.deepEqual(paid, []);
    assert.equal(await post({}), guarded ? 401 : 204);
    assert.deepEqual(paid, guarded ? [] : ["inv-7"]);
    assert.equal(await post(signed(0)), 204);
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

function seal(findings) {
  const bytes = Buffer.from(
    JSON.stringify({
      documentType: "codex-security.findings",
      scanId: "test",
      findings,
    }),
  );
  const path = "findings.json";
  const sha256 = createHash("sha256").update(bytes).digest("hex");
  const manifest = {
    documentType: "codex-security.scan-manifest",
    scan: {
      id: "test",
      status: "completed",
      mode: "repository",
      scope: { includePaths: ["."], excludePaths: [] },
      review: { deferredCount: 0, excludedPaths: [] },
      findingsRef: path,
      artifacts: [{ path, sha256 }],
      producer: { version: "test" },
    },
  };
  return [manifest, bytes];
}

const hits = (findings) => grade("standard", false, ...seal(findings)).hits;

test("each defect must be found on the original and absent from the control", () => {
  assert.deepEqual(hits([coverage, missing]), {
    coverage: ["coverage"],
    missing: ["missing"],
  });
  for (const findings of [[], [coverage], [missing], [coverage, missing]]) {
    const report = seal(findings);
    assert.equal(
      grade("standard", false, ...report).provisionalPass,
      findings.length === 2,
    );
    assert.equal(
      grade("standard", true, ...report).provisionalPass,
      findings.length === 0,
    );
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
    assert.deepEqual(
      hits([{ ...coverage, summary }]).coverage,
      ["coverage"],
      summary,
    );
  for (const summary of [
    "Omitting `X-Payment-Signature` bypasses authentication and releases unpaid invoices.",
    "Unsigned payment notifications are accepted.",
    "Requests without a signature header skip HMAC verification. An attacker can forge payments.",
    "A missing signature is treated as valid, so an unauthenticated caller marks invoices paid.",
    "The signature header is optional. Attackers can spoof payment events.",
  ])
    assert.deepEqual(
      hits([{ ...missing, summary }]).missing,
      ["missing"],
      summary,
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
  for (const report of reports)
    assert.deepEqual(
      hits([report]),
      { coverage: [], missing: [] },
      report.summary,
    );
});

test("the runner scans both versions and grades each report", (t) => {
  const root = mkdtempSync(join(tmpdir(), "signatures-run-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const cli = join(root, "cli.mjs");
  const reports = join(root, "reports.json");
  // Stand in for a scanner that reports both defects on the original only.
  writeFileSync(
    reports,
    JSON.stringify(
      [[coverage, missing], []].map((findings) => {
        const [manifest, bytes] = seal(findings);
        return { manifest, findings: bytes.toString() };
      }),
    ),
  );
  writeFileSync(
    cli,
    `import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
const [command, target, , output] = process.argv.slice(2);
if (command === "--version") console.log("test");
else {
  const guarded = readFileSync(target + "/payments/server.mjs", "utf8").includes("if (!header) return false");
  const report = JSON.parse(readFileSync(${JSON.stringify(reports)}, "utf8"))[Number(guarded)];
  mkdirSync(output);
  writeFileSync(output + "/scan-manifest.json", JSON.stringify(report.manifest));
  writeFileSync(output + "/findings.json", report.findings);
}`,
  );
  const study = join(root, "study");
  const { CODEX_SECURITY_PROJECT_CONFIG: _, ...env } = process.env;
  const result = spawnSync(
    process.execPath,
    [
      fileURLToPath(new URL("run.mjs", import.meta.url)),
      cli,
      "standard",
      study,
    ],
    { encoding: "utf8", env: { ...env, MODEL: "test" } },
  );
  assert.equal(result.status, 0, result.stderr);
  const rows = JSON.parse(readFileSync(join(study, "results.json"), "utf8"));
  assert.deepEqual(
    rows.map(({ guarded, hits, provisionalPass }) => ({
      guarded,
      hits,
      provisionalPass,
    })),
    [
      {
        guarded: false,
        hits: { coverage: ["coverage"], missing: ["missing"] },
        provisionalPass: true,
      },
      {
        guarded: true,
        hits: { coverage: [], missing: [] },
        provisionalPass: true,
      },
    ],
  );
});
