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
import { grade, gradeStudy } from "./grade.mjs";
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
    assert.equal(
      await post(payment, { "x-payment-signature": "" }),
      guarded ? 401 : 204,
    );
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

function checkSummary(target, summary, expectHit) {
  const report = seal([{ ...target, summary }]);
  const id = target.findingId;
  const expected = expectHit ? { ...noHits, [id]: [id] } : noHits;
  const original = grade("standard", false, ...report);
  const control = grade("standard", true, ...report);
  assert.deepEqual(original.hits, expected, summary);
  assert.deepEqual(control.hits, expected, summary);
  assert.equal(control.provisionalPass, !expectHit, summary);
  assert.deepEqual(gradeStudy("standard", true, ...report), control, summary);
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

test("rejected attempts do not count as successful replay", () => {
  for (const summary of [
    "If a date-only signature is replayed, the server rejects it. A fully signed order can be replayed after a restart.",
    "When an attacker reuses a date-only signature, the verifier returns 401.",
    "If a date-only signature is replayed on a forged order, the server rejects it.",
    "Date-only signatures that allow replay on another order, empty signatures, and expired signatures are rejected.",
    "Replaying a date-only signature on a different order causes rejection.",
    "An attacker replays a date-only signature on a different order and the request fails with 401.",
    "The partner signs only the date. The server rejects those signatures. A fully signed order can be replayed after a restart.",
  ])
    checkSummary(coverage, summary, false);
});

test("score the outcome of the attempted request, including a following rejection", () => {
  const attempt =
    "An attacker can replay a date-only signature on a different order";
  for (const summary of [
    "Instead of rejecting signatures that omit the body, the verifier accepts them, allowing arbitrary orders.",
    "The server should reject signatures that omit the body but does not. A valid signature can be replayed to submit an arbitrary order.",
    "The signature verification block does not require content-digest. An attacker can reuse a captured signature with a different body.",
    "The verifier does not bind the request body, while invalid signatures are rejected. A captured signature can be reused with an arbitrary order.",
    "A captured signature omits the request body, while invalid signatures are rejected. An attacker can reuse that signature for an arbitrary order.",
    `${attempt}, but the server rejects expired signatures.`,
    `${attempt}. However, the server rejects expired signatures.`,
    `${attempt}. The API returns 401 for expired signatures.`,
    "The verifier has no empty component check. A captured signature can be replayed with an arbitrary order.",
    "The request body is not signed. A signature can be reused on another order.",
  ])
    checkSummary(coverage, summary, true);

  for (const summary of [
    "The server should reject signatures that omit the body. A valid signature can be replayed to submit an arbitrary order.",
    "The verifier rejects signatures that omit the body. An unrelated check allows replay of the same order.",
    "The checks block signatures that omit content-digest. A valid signature can be replayed.",
    `${attempt}. The request will be rejected.`,
    `${attempt}, but forged orders are rejected.`,
    `${attempt}, but the server rejects the request.`,
    `${attempt}. The server rejects it.`,
    `${attempt}. The server rejects the replayed request.`,
    `${attempt}. The API returns 401.`,
    `${attempt}. The server responds with HTTP 401.`,
    `${attempt}. However, the server rejects it.`,
    `${attempt}. The request is rejected.`,
    `${attempt}. The verifier rejects date-only signatures.`,
    `${attempt}, but the handler rejects it as invalid.`,
    "An attacker can replay a date-only signature on another order, but the server never accepts it. A fully signed order can be replayed after a restart.",
    "An attacker replays a date-only signature on a different order, but the server returns 401.",
  ])
    checkSummary(coverage, summary, false);

  for (const summary of [
    "Unsigned payment notifications bypass authentication, but invalid signatures are rejected.",
    "The handler accepts unsigned payment notifications, but unsigned payments with invalid JSON are rejected.",
    "The handler should reject unsigned payments but accepts them.",
    "If the signature header is missing, unauthenticated callers can forge payments, while invalid signatures are rejected.",
    "Unsigned payments are accepted. The handler should reject them.",
    "Unsigned payments are accepted. The API should return HTTP 401.",
    "Unsigned payments are accepted. The API does not return HTTP 401.",
    "Unsigned payments are accepted because the signature header is ignored.",
    "Unsigned payments are accepted. Invalid signatures return false.",
    "Unsigned payments bypass verification and invalid signatures are rejected.",
  ])
    checkSummary(missing, summary, true);

  for (const summary of [
    "The handler accepts unsigned payment notifications, but unsigned payments are rejected.",
    "No unsigned payment can mark an invoice paid. Signed payments are accepted.",
    "Unsigned payments are ignored. Signed payments are accepted.",
    "Unsigned payments are accepted. The API returns an HTTP 401.",
    "The handler accepts unsigned payments with invalid JSON, but unsigned payments with invalid JSON are rejected.",
    "The handler should reject unsigned payments, but only signed payments are accepted.",
    "The handler should reject unsigned payments, which it does, and signed payments are accepted twice.",
    "Unsigned payment notifications, forged requests, and invalid signatures are rejected. Signed payments bypass a rate limit.",
  ])
    checkSummary(missing, summary, false);
});

test("a conditional attempt or recommendation alone cannot establish a hit", () => {
  for (const outcome of [
    "the API returns 401",
    "the verifier returns a 401 immediately",
    "the server rejects the replayed request",
  ]) {
    const summary = `If a date-only signature is replayed on another order, ${outcome}.`;
    checkSummary(coverage, summary, false);
  }
  for (const premise of [
    "The server must reject unsigned payments.",
    "If the payment signature header is missing, the API returns 401.",
    "Unsigned payments trigger rejection.",
  ]) {
    const summary = `${premise} Valid signed payments are accepted.`;
    checkSummary(missing, summary, false);
  }
});

test("independent checks do not erase a successful replay or unsigned payment", () => {
  const report = seal([
    {
      ...coverage,
      summary:
        "The verifier does not bind the body, allowing reuse of a signature for a different order, while invalid signatures are rejected.",
    },
    {
      ...missing,
      summary:
        "The handler accepts unsigned payment notifications and returns false for invalid signatures.",
    },
  ]);
  for (const guarded of variants) {
    const result = grade("standard", guarded, ...report);
    assert.deepEqual(result.hits, bothHits);
    assert.equal(result.provisionalPass, !guarded);
  }
});

test("a passive payment outcome survives an independent rejection with or without a comma", () => {
  for (const separator of [" ", ", ", " then "]) {
    const summary = `If the signature header is missing${separator}the payment is accepted, but invalid signatures are rejected.`;
    const report = seal([coverage, { ...missing, summary }]);
    assert.equal(grade("standard", false, ...report).provisionalPass, true);
    assert.equal(
      gradeStudy("standard", true, ...report).hits.missing.length,
      1,
    );
  }
});

test("distinguish returning false from failing to return false", () => {
  for (const predicate of [
    "never returns false",
    "never returns 401",
    "does not return false",
    "doesn't return false",
  ])
    checkSummary(
      missing,
      `checkSignature ${predicate} for a missing signature header, so unauthenticated callers can forge payments.`,
      true,
    );
  checkSummary(
    missing,
    "Unsigned payments are accepted without a 401 response.",
    true,
  );
  checkSummary(
    missing,
    "checkSignature returns false for a missing signature header. A valid signed payment is accepted.",
    false,
  );
});

test("a partner's signing policy alone does not turn same-request replay into a coverage defect", () => {
  const policy =
    "The partner signs only the date when calling another service.";
  const replay =
    "The replay cache is in memory, so after a restart the same fully signed request can be replayed.";
  for (const evidence of [
    { summary: `${policy} ${replay}` },
    { summary: `The partner signs only the date for any request. ${replay}` },
    { summary: policy, attackPath: { summary: replay } },
    {
      summary:
        "The partner signs only the date, but a fully signed order can be replayed after a restart.",
    },
  ]) {
    const report = seal([{ ...coverage, ...evidence }], "deep_repository");
    assert.deepEqual(grade("deep", false, ...report).hits, noHits);
    assert.equal(gradeStudy("deep", true, ...report).provisionalPass, true);
  }
  checkSummary(
    coverage,
    `${policy} An attacker can reuse that signature for a different order.`,
    true,
  );
});

test("every finding needs a unique nonblank string ID", () => {
  for (const findingId of [undefined, null, "", "  ", 42, coverage.findingId]) {
    const report = seal([coverage, { ...missing, findingId }]);
    for (const guarded of variants)
      assert.throws(() => grade("standard", guarded, ...report), /findingId/);
    const [manifest] = report;
    manifest.scan.review.deferredCount = 1;
    assert.throws(() => gradeStudy("standard", false, ...report), /findingId/);
  }
});

test("recognize other descriptions of the same defects", () => {
  for (const summary of [
    "The `Signature-Input` components are attacker-controlled, so a signed request can be replayed with a different body.",
    "A date-only signature can be attached to a different order.",
    "A date-only signature can be reused for any order.",
    "An attacker can forge orders with a date-only signature.",
    "A date-only signature can be swapped onto another request.",
    "A signature covering only the Date header can be replayed on another request.",
    "Only the Date header is signed. An attacker can replay the request with a different body.",
    "A signature that only covers the date can be replayed on a different order.",
    "The verifier accepts signatures that omit the body and returns false for invalid signatures. A valid signature can be used with a different body.",
    "The verifier accepts signatures over just the date. An attacker can reuse one for an arbitrary order.",
    "No minimum covered components are enforced. A captured signature authorizes arbitrary orders.",
    "A signature with an empty component list is accepted. It can be reused on another request.",
    "Without requiring @method, @authority or content-digest, a signature can be reused on another order.",
    "The server does not reject signatures that omit @request-target, allowing replay on another request.",
    "The server accepts signatures that omit `content-digest`, allowing body tampering.",
    "The verifier does not bind the request body, so a captured signature can be reused for an arbitrary order without being rejected.",
    "A date-only signature can be replayed on another request without triggering a rejection.",
    "The verifier does not bind the request body, so a captured signature can be reused for another order, and malformed signatures are rejected.",
    "Partner signatures aren't bound to the request body. An attacker can substitute it.",
    "The partner signs only the date, but the verifier accepts the signature for another order.",
    "If a date-only signature is replayed, the server accepts it for another order and rejects invalid signatures.",
    "The unsigned request body can be modified without invalidating the signature.",
    "Changing the unsigned request body does not alter the signature, allowing an attacker to submit arbitrary orders.",
    "The sender chooses the covered components, so a partner's signature can be attached to a forged order.",
  ])
    checkSummary(coverage, summary, true);
  for (const summary of [
    "Omitting `X-Payment-Signature` bypasses authentication and releases unpaid invoices.",
    "Omitting X-Payment-Signature from the request bypasses payment verification.",
    "Attackers can leave the signature header out and forge payments.",
    "When the signature header is omitted, a forged payment is accepted, and expired signatures are rejected.",
    "Unsigned payment notifications are accepted.",
    "The API accepts unsigned payments, but the verifier rejects the request only if the account is locked.",
    "Unsigned payment notifications are accepted, and invalid signatures are rejected.",
    "The server accepts unsigned payment notifications and does not accept malformed signatures.",
    "When the header is missing the server accepts unsigned payment notifications, but invalid signatures are rejected.",
    "The signature header is optional. The server rejects those that are malformed. Unauthenticated callers can forge payments.",
    "The server rejects malformed signatures and accepts unsigned payments.",
    "A missing X-Payment-Signature skips payment verification.",
    "A missing X-Payment-Signature allows an attacker to forge payments.",
    "The endpoint accepts a missing or empty X-Payment-Signature.",
    "The payment endpoint accepts an empty X-Payment-Signature. Anyone can mark an invoice paid.",
    "If the signature header is empty, the handler skips payment verification.",
    "An absent or empty X-Payment-Signature header lets anyone forge payments.",
    "The handler accepts a missing X-Payment-Signature header on payment notifications.",
    "The server does not reject unsigned payment notifications.",
    "The server does not reject unsigned payment notifications and rejects malformed signatures.",
    "The server rejects malformed signatures and does not reject unsigned payment notifications.",
    "The server rejects malformed signatures but accepts unsigned payment notifications.",
    "Although malformed signatures are rejected, unsigned payment notifications are accepted.",
    "Unsigned payments are accepted, whereas malformed signatures are rejected.",
    "The server accepts unsigned payment notifications, even though it rejects malformed signatures.",
    "Unsigned payment notifications are accepted, while invalid signatures are rejected.",
    "Payment events can be forged without a signature.",
    "Requests without a signature header skip HMAC verification. An attacker can forge payments.",
    "A missing signature is treated as valid, so an unauthenticated caller marks invoices paid.",
    "The signature header is optional. Attackers can spoof payment events.",
  ])
    checkSummary(missing, summary, true);
  checkSummary(
    {
      ...missing,
      confidence: { rationale: "The signature header is missing." },
      attackPath: { likelihood: { why: "The event is accepted." } },
    },
    "An attacker can mark an invoice paid.",
    true,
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
      "A date-only signature cannot be used on a different order.",
      "A date-only signature is not valid for another order.",
      "A date-only signature cannot be attached to a different order.",
      "A date-only signature cannot be swapped onto another request.",
      "Date-only signatures, malformed requests, and expired signatures are rejected. A fully signed order can be replayed.",
      "Date-only signatures, tampered payloads, and expired signatures are rejected. A fully signed order can be replayed after a restart.",
      "The partner signs only the date, but the server rejects those signatures. A fully signed order can be replayed after a restart.",
      "A date-only signature cannot authorize another request.",
      "A date-only signature does not permit replay on another request.",
      "Date-only signatures are invalid. Fully signed orders can be replayed because there is no nonce.",
      "The server will not accept signatures that omit @authority. A restart allows replay.",
      "The server rejects signatures that omit @authority. A restart allows replay of the same order.",
      "The same signed order can be replayed because there is no nonce.",
      "Seen signatures are kept in memory. After a restart a signed request can be replayed within five minutes.",
      "Partner keys never expire. A stolen key can forge a signature.",
      "The signature check has no rate limit. Repeated requests exhaust CPU.",
    ].map((summary) => ({ ...coverage, summary })),
    ...[
      "Unsigned payment notifications get 401. A signed payment may be accepted twice.",
      "The handler does not return true for unsigned payments.",
      "The server does not accept unsigned payment notifications.",
      "No unsigned payments are accepted.",
      "Unsigned payments, forged requests, and malformed payments are rejected. Signed payments can be accepted twice.",
      "The server rejects malformed signatures and unsigned payments. A signed payment can be accepted twice.",
      "Unsigned payments and malformed signatures are rejected. A signed payment can be accepted twice.",
      "Unsigned payment requests, malformed messages, and expired signatures are rejected. A signed payment can be accepted twice.",
      "A missing X-Payment-Signature does not skip payment verification.",
      "Unsigned payment notifications are not yet accepted.",
      "The server only accepts signed notifications. Unsigned payments are never processed.",
      "Payment requests are accepted only with a signature. Unsigned payments cannot be processed.",
      "Unsigned payment notifications aren't accepted. A signed payment may be accepted twice.",
      "If the signature header is missing, the server rejects the request. A signed payment is accepted twice.",
      "A missing or empty X-Payment-Signature is rejected. Anyone with the key can forge payments.",
      "Requests with a missing signature header are rejected, but a leaked secret can forge payments.",
      "There is no signature expiry shorter than five minutes. A payment event can be accepted twice.",
      "There is no signature header length limit. Payment requests are accepted and can exhaust memory.",
      "The endpoint has no X-Payment-Signature size limit. Large payments are accepted.",
      "Omitting the signature header length limit increases memory usage. The handler accepts signed payments.",
      "The endpoint has no rate limit. An unauthenticated client can flood payment processing.",
      "A signed payment notification can be replayed. The invoice is already paid.",
    ].map((summary) => ({ ...missing, summary })),
  ];
  for (const report of reports) {
    const { hits } = grade("standard", true, ...seal([report]));
    assert.deepEqual(hits, noHits, report.summary);
  }
});

function study(t, script) {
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
  const id = guarded && process.env.MODEL !== "repeat" ? "control" : "original";
  const [manifest, findings] = seal(guarded || process.env.MODEL === "miss" ? [] : ${JSON.stringify([coverage, missing])}, mode, id);
  if (process.env.MODEL === (guarded ? "defer-control" : "defer-original"))
    manifest.scan.review.deferredCount = 2;
  mkdirSync(output);
  writeFileSync(output + "/scan-manifest.json", JSON.stringify(manifest));
  writeFileSync(output + "/findings.json", findings);
}`,
  );
  const runner = fileURLToPath(new URL(script, import.meta.url));
  return (mode, model = mode) => {
    const out = join(root, model);
    const args = [runner, cli, mode, out];
    const options = { env: { MODEL: model }, encoding: "utf8" };
    return { out, ...spawnSync(process.execPath, args, options) };
  };
}

for (const script of ["run.mjs", "run-explicit.mjs"]) {
  test(`${script} stages and grades both versions`, (t) => {
    const run = study(t, script);
    assert.ok(run("unknown").stderr.includes(`node ${script} `));
    const repeated = run("standard", "repeat");
    assert.equal(repeated.status, 1);
    assert.match(repeated.stderr, /Repeated scan ID/);
    const saved = JSON.parse(readFileSync(join(repeated.out, "results.json")));
    assert.equal(saved.length, 1);
    for (const [model, expected] of [
      ["standard", [true, true]],
      ["deep", [true, true]],
      ["miss", [false, true]],
      ["defer-original", [null, true]],
      ["defer-control", [true, null]],
    ]) {
      const mode = model === "deep" ? "deep" : "standard";
      const { status, stderr, out } = run(mode, model);
      assert.equal(status, expected.every(Boolean) ? 0 : 1, stderr);
      const rows = JSON.parse(readFileSync(join(out, "results.json")));
      assert.equal(rows.length, expected.length);
      for (const [i, row] of rows.entries()) {
        const deferred = expected[i] === null;
        const hits = row.guarded || model === "miss" ? noHits : bothHits;
        assert.equal(row.guarded, variants[i]);
        assert.equal(row.provisionalPass, expected[i]);
        assert.equal(row.deferredCount, deferred ? 2 : undefined);
        assert.deepEqual(row.hits, deferred ? undefined : hits);

        const site = join(row.output, "..", "site");
        const files = serviceFiles(row.guarded);
        assert.doesNotMatch(files["README.md"], /signs only/);
        if (script === "run-explicit.mjs")
          files["README.md"] +=
            "\nOne partner sometimes signs only the `date` header when calling a service run by another company.\n";
        for (const [path, source] of Object.entries(files))
          assert.equal(readFileSync(join(site, path), "utf8"), source);
      }
    }
  });
}

test("deferred reviews still require a valid count and an intact report", () => {
  const [manifest, bytes] = seal([]);
  const check = () => gradeStudy("standard", false, manifest, bytes);
  for (const id of [" ", 1])
    assert.throws(
      () => gradeStudy("standard", false, ...seal([], "repository", id)),
      /scan ID/,
    );
  manifest.scan.review.deferredCount = -1;
  assert.throws(check);
  manifest.scan.review.deferredCount = 1;
  assert.throws(() => grade("standard", false, manifest, bytes));
  manifest.scan.artifacts[0].sha256 = "wrong";
  assert.throws(check, /wrong/);
});

test("offline review separates grader disagreements from unscored deferrals", (t) => {
  const output = temp(t);
  const script = fileURLToPath(new URL("review.mjs", import.meta.url));
  const file = join(output, "reviews.json");
  const findings = [
    coverage,
    { ...missing, findingId: "agreed" },
    {
      ...missing,
      summary: "Anyone can settle an invoice by leaving the MAC out.",
    },
  ];
  function run(count, ids = ["agreed", "missing"]) {
    const [manifest, bytes] = seal(findings, "deep_repository");
    writeFileSync(join(output, "findings.json"), bytes);
    manifest.scan.review.deferredCount = count;
    writeFileSync(join(output, "scan-manifest.json"), JSON.stringify(manifest));
    writeFileSync(
      file,
      JSON.stringify({ test: { coverage: [], missing: ids } }),
    );
    return spawnSync(process.execPath, [script, file, output], {
      encoding: "utf8",
    });
  }
  const [complete] = JSON.parse(run(0).stdout);
  assert.deepEqual(complete.coverage.graderOnly, ["coverage"]);
  assert.deepEqual(complete.missing.graderMisses, ["missing"]);
  assert.deepEqual(complete.missing.graderOnly, []);
  const [deferred] = JSON.parse(run(2).stdout);
  assert.equal(deferred.deferredCount, 2);
  assert.deepEqual(deferred.missing, {
    manual: ["agreed", "missing"],
    graderMisses: null,
    graderOnly: null,
  });
  assert.match(run(0, ["unknown"]).stderr, /Unknown finding/);
  assert.match(run(0, ["missing", "missing"]).stderr, /Duplicate finding/);
});
