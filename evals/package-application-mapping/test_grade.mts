import assert from "node:assert/strict";
import test from "node:test";
import { cases } from "./cases.mts";
import { gradeMapping, mappingEvidence } from "./grade.mts";

const shared = cases.find((c) => c.id === "shared-project")!;
const empty = cases.find((c) => c.id === "runnable-package")!;
const unavailable = cases.find((c) => c.id === "catalog-unavailable")!;
const file = { kind: "file", name: "packages/runner/main.cjs" };
const directory = { kind: "directory", name: "packages/runner" };
const query = (evidence: unknown[], configured = true) => ({
  node: file,
  service_lookup: configured ? "checked" : undefined,
  service_resolution: {
    revision: 4,
    pending: 0,
    catalog_configured: configured,
  },
  evidence,
});
const source = "mapping_catalog/lookup_service_by_path";
const first = {
  from: {
    kind: "service",
    name: "morning-delivery",
    scope: "mapping_catalog:svc-25",
  },
  relation: "uses",
  to: file,
  source: `${source}#svc-25`,
};
const second = {
  from: {
    kind: "service",
    name: "evening-delivery",
    scope: "mapping_catalog:svc-76",
  },
  relation: "uses",
  to: directory,
  source: `${source}#svc-76`,
};
const good = query([first, second]);

test("checks independent catalog identities for the same code and accepts a covering directory mapping", () => {
  assert.equal(gradeMapping(shared, [good]).pass, true);
  for (const incorrect of [
    [first],
    [first, { ...second, source: first.source }],
    [first, { ...second, to: { ...directory, name: "packages/run" } }],
    [first, second, { ...first, from: { ...first.from, scope: "unrelated" } }],
  ])
    assert.equal(gradeMapping(shared, [query(incorrect)]).pass, false);
});

test("requires a checked target query at the latest revision", () => {
  const state = good.service_resolution;
  for (const last of [
    { ...good, service_lookup: "pending" },
    { ...good, service_resolution: { ...state, pending: 1 } },
    { ...good, truncated: true },
    { ...good, service_resolution: { ...state, truncated: true } },
    {
      ...good,
      service_resolution: { ...state, revision: 5 },
      node: { ...file, name: "elsewhere" },
    },
    { services: [{ name: "preview", scope: "mapping_catalog:svc-41" }] },
  ]) {
    assert.equal(gradeMapping(shared, [good, last]).pass, false);
  }
  assert.deepEqual(
    gradeMapping(shared, [
      good,
      {
        service_resolution: {
          revision: 5,
          pending: 1,
          paths: ["packages/runner/package.json"],
        },
      },
    ]).errors,
    ["Pending service lookups (1) for packages/runner/package.json"],
  );
});

test("distinguishes a cited no-service finding from an empty graph or package owner", () => {
  const none = {
    from: file,
    relation: "no_service_found",
    source,
  };
  assert.equal(gradeMapping(empty, [query([none])]).pass, true);
  for (const incorrect of [
    [],
    [{ ...none, source: "packages/runner/package.json" }],
    [{ ...none, from: { kind: "directory", name: "packages/runner" } }],
    [none, first],
  ])
    assert.equal(gradeMapping(empty, [query(incorrect)]).pass, false);
});

test("requires an unresolved identity when no service catalog is configured", () => {
  assert.equal(gradeMapping(unavailable, [query([], false)]).pass, true);
  for (const incorrect of [
    [{ ...query([], true), service_lookup: undefined }],
    [query([], false), { services_found: 1 }],
    [query([{ ...first, relation: "owns" }], false)],
    [query([{ from: file, relation: "no_service_found" }], false)],
  ])
    assert.equal(gradeMapping(unavailable, incorrect).pass, false);
});

test("reads only the host graph's tool output from the reviewed report", () => {
  const call = {
    server: "dependency_investigation",
    tool: "query-graph",
    result: { structuredContent: good },
  };
  const receipts = {
    host: call,
    external: { ...call, server: "mapping_catalog" },
    unrelated: { ...call, tool: "inspect_package" },
  };
  const repository = {
    analyzer: "repository",
    status: "complete",
    evidence: { receipts, sources: {} },
    audit: { usage: { inputTokens: 10 } },
  };
  const skipped = { analyzer: "stacks", status: "skipped" };
  const issue = { status: "complete", analyses: [skipped, repository] };
  const report = { status: "complete", vulnerabilities: [issue] };
  const { replies, usage } = mappingEvidence(report);
  assert.deepEqual(replies, [good]);
  assert.equal(gradeMapping(shared, replies).pass, true);
  assert.deepEqual(usage, repository.audit.usage);
  const withAnalyses = (...analyses: unknown[]) => ({
    ...report,
    vulnerabilities: [{ ...issue, analyses }],
  });
  for (const invalid of [
    { ...report, status: "blocked" },
    { ...report, vulnerabilities: [issue, issue] },
    { ...report, vulnerabilities: [{ ...issue, status: "blocked" }] },
    withAnalyses(skipped),
    withAnalyses({ ...repository, status: "blocked" }),
    withAnalyses({ ...repository, analyzer: "stacks" }),
    withAnalyses(repository, repository),
  ])
    assert.deepEqual(mappingEvidence(invalid), { replies: [], usage: null });
});
