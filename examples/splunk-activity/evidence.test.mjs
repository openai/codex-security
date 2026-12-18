import assert from "node:assert/strict";
import { test } from "node:test";
import {
  investigate,
  fixtureInputs,
  correlate,
  validateInventory,
} from "./evidence.mjs";

const run = (scenario) => investigate({ scenario, revision: "a".repeat(40) });

test("one handler hit maps to the affected revision during a mixed rollout", () => {
  const result = run("reached");
  assert.equal(result.activity, "reached");
  assert.equal(result.outcome, "unknown");
  assert.equal(result.target.revision, "a".repeat(40));
  assert.deepEqual(result.counts, {
    reached: 1,
    blocked: 1,
    excluded: 1,
    unresolved: 0,
  });
  const [, reached, excluded] = result.matches;
  assert.deepEqual(reached.refs, ["edge-2", "app-2"]);
  assert.ok(reached.handlerTime >= reached.build.from);
  assert.ok(reached.handlerTime < reached.build.until);
  assert.equal(reached.build.digest, result.target.digest);
  assert.equal(excluded.build.version, "4.18.1");
});

test("an edge block has no backend attribution", () => {
  const result = run("blocked");
  assert.equal(result.activity, "blocked");
  assert.equal(result.matches[0].build, undefined);
  assert.equal(result.counts.reached, 0);
});

test("a completed search without handler telemetry cannot resolve an allowed request", () => {
  const gap = run("gap");
  assert.equal(gap.search.status, "completed");
  assert.deepEqual(gap.search.missing, ["handler"]);
  assert.equal(gap.activity, "unknown");
  assert.equal(gap.counts.unresolved, 1);
  const quiet = run("quiet");
  assert.equal(quiet.activity, "no_match");
  assert.deepEqual(quiet.search.missing, []);
  assert.equal(quiet.outcome, "unknown");
});

const inputs = () =>
  fixtureInputs({ revision: "d".repeat(40), scenario: "reached" });

test("same detector works on another workload and separates another affected build", () => {
  const { inventory, response } = inputs();
  inventory.scope.service = response.scope.service = "billing";
  for (const row of response.results) row.service = "billing";
  inventory.targetDigest =
    inventory.deployments[0].digest =
    response.results[2].digest =
      "sha256:" + "c".repeat(64);
  inventory.deployments[1].version = "4.17.10";
  const result = correlate(inventory, response);
  assert.equal(result.target.service, "billing");
  assert.equal(result.target.revision, "d".repeat(40));
  assert.equal(result.counts.reached, 1);
  assert.equal(result.matches.at(-1).status, "excluded");
  assert.equal(result.matches.at(-1).affectedVersion, true);
});

test("an unassessed version on another build cannot erase a target hit", () => {
  const { inventory, response } = inputs();
  const other = inventory.deployments[1];
  other.version = "4.17.11-vendor.1";
  const result = correlate(inventory, response);
  assert.equal(result.activity, "reached");
  assert.equal(result.search.coverage, "complete");
  const excluded = result.matches.at(-1);
  assert.equal(excluded.status, "excluded");
  assert.equal(excluded.affectedVersion, null);
  assert.match(excluded.reason, /version separately/);

  inventory.targetDigest = other.digest;
  assert.throws(() => validateInventory(inventory), /Invalid lodash version/);
});

test("only identical records are deduplicated, ambiguous request or record IDs cannot prove access", () => {
  for (const mutation of [
    { ref: "app-copy" },
    { request_id: "another" },
    { asset: "different" },
  ]) {
    const { inventory, response } = inputs();
    const handler = response.results[2];
    response.results.push({ ...handler });
    assert.equal(correlate(inventory, response).counts.reached, 1);
    response.results.push({ ...handler, ...mutation });
    const result = correlate(inventory, response);
    assert.equal(result.activity, "unknown");
    assert.equal(result.counts.unresolved, 1);
  }
});

test("waf-to-handler correlation requires the same scope, ordered times, and one consistent deployment", () => {
  const { inventory, response } = inputs();
  const handler = response.results[2];
  for (const change of [
    { service: "other" },
    { environment: "dev" },
    { route: "GET /other" },
    { _time: inventory.scope.latestExclusive },
    { _time: "2026-10-01T09:35:59.999Z" },
    { digest: inventory.deployments[1].digest },
  ]) {
    response.results[2] = { ...handler, ...change };
    assert.equal(correlate(inventory, response).counts.unresolved, 1);
  }
  response.results[2] = handler;
  inventory.deployments[1].asset = handler.asset;
  assert.equal(correlate(inventory, response).counts.reached, 0);
});

test("partial results preserve positive evidence without claiming complete coverage or exposing payloads", () => {
  const { inventory, response } = inputs();
  response.warnings = ["private"];
  response.results[1]._raw =
    inventory.body =
    inventory.deployments[0].secret =
      "private";
  const result = correlate(inventory, response);
  assert.equal(result.activity, "reached");
  assert.equal(result.search.complete, false);
  assert.ok(!JSON.stringify(result).includes("private"));
  response.results = [];
  assert.equal(correlate(inventory, response).activity, "unknown");
  Object.assign(response, { warnings: [], complete: false, job: null });
  assert.equal(correlate(inventory, response).activity, "unknown");
});

test("reject unanchored or unaffected targets and unsafe identifiers", () => {
  const { inventory, response } = inputs();
  assert.throws(
    () =>
      validateInventory({ ...inventory, synthetic: false, rule: undefined }),
    /approved detector/,
  );
  for (const change of [
    { version: "4.17.12" },
    { revision: "main" },
    { digest: "sha256:123" },
  ]) {
    const invalid = structuredClone(inventory);
    Object.assign(invalid.deployments[0], change);
    assert.throws(() => validateInventory(invalid));
  }
  response.results[1].request_id = "line\nbreak";
  const invalid = correlate(inventory, response);
  assert.equal(invalid.activity, "unknown");
  assert.equal(invalid.search.coverage, "partial");
  assert.ok(!JSON.stringify(invalid).includes("line"));
  inventory.scope.service = 'app" OR *';
  assert.throws(() => validateInventory(inventory), /service/);
});

test("denied or unverified reads never become scoped negatives", () => {
  const { inventory, response } = inputs();
  const denied = { ...response, deniedSources: ["handler"] };
  const hit = correlate(inventory, denied);
  assert.equal(hit.search.coverage, "partial");
  assert.equal(hit.activity, "reached");
  assert.deepEqual(hit.search.sources, ["waf"]);
  assert.deepEqual(hit.search.deniedSources, ["handler"]);
  for (const [change, coverage] of [
    [{ job: null }, "not_checked"],
    [{ notChecked: true }, "not_checked"],
    [{ deniedSources: ["waf", "handler"] }, "not_checked"],
    [{ deniedSources: ["handler"] }, "partial"],
    [{ detector: undefined }, "partial"],
    [{ scope: undefined }, "partial"],
    [{ complete: false }, "partial"],
  ]) {
    const e = correlate(inventory, { ...response, results: [], ...change });
    assert.equal(e.search.coverage, coverage);
    assert.equal(e.search.complete, false);
    assert.equal(e.activity, "unknown");
  }
  assert.equal(run("quiet").search.coverage, "complete");
});

test("mismatched receipt or discarded search hits cannot establish absence", () => {
  const { inventory, response } = inputs();
  for (const change of [
    { detector: "wrong" },
    { scope: { ...inventory.scope, environment: "other" } },
  ]) {
    assert.throws(
      () => correlate(inventory, { ...response, ...change }),
      /does not match/,
    );
  }
  for (const change of [
    { service: "wrong" },
    { rule: "wrong" },
    { _time: inventory.scope.latestExclusive },
  ]) {
    const e = correlate(inventory, {
      ...response,
      results: [{ ...response.results[0], ...change }],
    });
    assert.equal(e.activity, "unknown");
    assert.equal(e.search.coverage, "partial");
  }
});

test("operator-supplied detectors identify candidate builds without inferring affected versions", () => {
  const { inventory, response } = inputs();
  inventory.cve = "CVE-2099-12345";
  delete inventory.rule;
  assert.throws(() => validateInventory(inventory), /approved detector/);
  inventory.rule = { detector: "settings-v3", package: "@example/settings" };
  inventory.deployments[0].version = "v5.8.1-rc.3+release";
  response.detector = inventory.rule.detector;
  for (const row of response.results)
    if (row.source === "waf") row.rule = response.detector;
  const result = correlate(inventory, response);
  assert.equal(result.activity, "reached");
  assert.equal(result.target.package, "@example/settings");
  assert.equal(result.target.affectedVersion, null);
  assert.equal(result.matches.at(-1).affectedVersion, null);
  assert.equal(result.outcome, "unknown");
  inventory.rule.detector = "*";
  assert.throws(() => validateInventory(inventory), /detector/);
});

test("invalid dates fail closed and exact deployment end is excluded", () => {
  const { inventory, response } = inputs();
  inventory.deployments[0].until = response.results[2]._time;
  assert.equal(correlate(inventory, response).activity, "unknown");
  for (const date of [
    "2026-02-30T09:00:00Z",
    "2026-10-01T09:00:00",
    "2026-10-01T24:00:00Z",
  ]) {
    inventory.scope.earliest = date;
    assert.throws(() => validateInventory(inventory), /date|timestamp/);
  }
});

test("a completed, silently filtered job cannot establish absence", () => {
  const { inventory, response } = inputs();
  response.results = [];
  const result = correlate(inventory, response);
  assert.equal(result.search.status, "completed");
  assert.equal(result.search.coverage, "partial");
  assert.equal(result.activity, "unknown");
  assert.deepEqual(result.search.rows, {
    waf: { expected: 3, observed: 0 },
    handler: { expected: 2, observed: 0 },
  });
  delete inventory.expectedRows;
  // Counts from the same search cannot replace an independent attestation.
  response.expectedRows = { waf: 0, handler: 0 };
  const missing = correlate(inventory, response);
  assert.equal(missing.search.coverage, "partial");
  assert.equal(missing.search.rows.handler.expected, null);
  assert.equal(missing.activity, "unknown");
  assert.equal(run("denied").search.rows.handler.observed, null);
});

test("selective loss remains visible even with duplicate rows and a positive match", () => {
  const { inventory, response } = inputs();
  response.results[4] = { ...response.results[2] };
  const result = correlate(inventory, response);
  assert.equal(result.search.coverage, "partial");
  assert.equal(result.activity, "reached");
  assert.deepEqual(result.search.rows, {
    waf: { expected: 3, observed: 3 },
    handler: { expected: 2, observed: 1 },
  });
  inventory.expectedRows.handler = -1;
  assert.throws(() => validateInventory(inventory), /expected row count/);
});

test("inventory and export reject unsupported scope restrictions", () => {
  const { inventory, response } = inputs();
  response.scope.tenant = "east";
  assert.throws(() => correlate(inventory, response), /scope restriction/);
  inventory.scope.tenant = "east";
  assert.throws(() => validateInventory(inventory), /scope restriction/);
});

test("malformed duplicates dispute their request or reference, even when counts match", () => {
  const { inventory, response } = inputs();
  const app = response.results[2];
  const invalid = { ...app, asset: "orders-b", digest: undefined };
  for (const mutation of [
    {},
    { ref: undefined },
    { request_id: undefined },
    { request_id: "different" },
    { ref: "app-3", request_id: ["r2", "r3"] },
    { ref: ["app-2", "app-3"], request_id: "r3" },
    { ref: "new", request_id: undefined },
  ]) {
    const e = correlate(inventory, {
      ...response,
      results: [{ ...invalid, ...mutation }, ...response.results],
    });
    assert.equal(e.search.coverage, "partial");
    assert.equal(e.activity, "unknown");
    assert.equal(
      e.matches.find((m) => m.request === "r2").status,
      "unresolved",
    );
  }
  const other = { ...invalid, ref: "app-3", request_id: "r3" };
  const e = correlate(inventory, {
    ...response,
    results: [...response.results, other],
  });
  assert.equal(e.activity, "reached");
  assert.equal(e.matches.find((m) => m.request === "r3").status, "unresolved");
  assert.equal(e.search.coverage, "partial");
});

test("event ordering preserves finer precision than deployment boundaries", () => {
  const { inventory, response } = inputs();
  const [, edge, app] = response.results;
  edge._time = "2026-10-01T09:36:00.000900Z";
  app._time = "2026-10-01T09:36:00.0001Z";
  assert.equal(correlate(inventory, response).activity, "unknown");
  inventory.deployments[0].until = "2026-10-01T09:36:00.001Z";
  app._time = "2026-10-01T09:36:00.000999999Z";
  assert.equal(correlate(inventory, response).activity, "reached");
  app._time = "2026-10-01T09:36:00.001000000Z";
  assert.equal(correlate(inventory, response).activity, "unknown");
});
