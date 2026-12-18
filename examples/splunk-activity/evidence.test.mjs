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
  inventory.scope.service = "billing";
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
    inventory.scope.body =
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
  assert.throws(() => correlate(inventory, response), /request ID/);
  inventory.scope.service = 'app" OR *';
  assert.throws(() => validateInventory(inventory), /service/);
});
