import assert from "node:assert/strict";
import { test } from "node:test";
import type {
  ScopeResult,
  TraceRequest,
  TraceScope,
} from "../src/dependency-trace/types.ts";
import {
  processTrace,
  createDependencyTracer,
  traceConcurrency,
} from "../src/dependency-trace/trace.ts";
const request: TraceRequest = {
  package: "sample",
  paths: ["a", "b"],
  time_budget_ms: 3000,
  max_hops: 3,
};
const file = (path: string): TraceScope => ({
  kind: "file",
  package: "sample",
  path,
});
const finished = (...next: TraceScope[]): ScopeResult => ({
  complete: true,
  evidence: [],
  next,
});

function declaration(source: string, name: string) {
  return {
    source,
    line: 1,
    step: {
      from: { kind: "file", name: source },
      relation: "depends_on",
      to: { kind: "package", name, scope: source },
    },
  };
}

test("a fast branch can finish its shared child before the other branch returns", async () => {
  const release = Promise.withResolvers<void>();
  const calls = new Map<string, number>();
  const result = await processTrace(
    request,
    async ({ path }) => {
      calls.set(path!, (calls.get(path!) ?? 0) + 1);
      if (path === "a") await release.promise;
      if (path === "shared") {
        release.resolve();
        return finished();
      }
      return finished(file("shared"));
    },
    2,
  );
  assert.equal(result.complete, true);
  assert.equal(calls.get("shared"), 1);
  assert.deepEqual(
    result.scopes.map(({ scope, hops }) => [scope.path, hops]),
    [
      ["a", 0],
      ["b", 0],
      ["shared", 1],
    ],
  );
  assert.deepEqual(result.frontier, []);
});

test("a shorter path can reopen a hop-limited scope without rerunning the provider", async () => {
  const release = Promise.withResolvers<void>();
  const calls: string[] = [];
  const result = await processTrace(
    { ...request, max_hops: 2 },
    async ({ path }) => {
      calls.push(path!);
      if (path === "a") return finished(file("middle"));
      if (path === "middle") return finished(file("shared"));
      if (path === "shared") {
        // Deliver the shorter branch after the coordinator has processed this completion.
        setImmediate(() => release.resolve());
        return finished(file("leaf"));
      }
      if (path === "b") {
        await release.promise;
        return finished(file("shared"));
      }
      return finished();
    },
    2,
  );
  assert.equal(result.complete, true);
  assert.equal(calls.filter((p) => p === "shared").length, 1);
  assert.ok(calls.includes("leaf"));
  assert.equal(
    result.scopes.find(({ scope }) => scope.path === "shared")?.hops,
    1,
  );
  assert.equal(
    result.scopes.find(({ scope }) => scope.path === "leaf")?.hops,
    2,
  );
  assert.deepEqual(result.frontier, []);
});

test("zero hops returns unresolved candidate scopes and deadline retains completed work", async () => {
  const zero = await processTrace(
    { ...request, paths: ["."], max_hops: 0 },
    async () => finished(file("candidate")),
    1,
  );
  assert.deepEqual(zero.frontier, [file("candidate")]);
  assert.equal(zero.complete, false);
  const result = await processTrace(
    { ...request, time_budget_ms: 80 },
    async ({ path }, stop) => {
      if (path === "a")
        return {
          ...finished(),
          evidence: [declaration("observed", "dependency")],
        };
      await new Promise<void>((resolve) =>
        stop.addEventListener("abort", () => resolve(), { once: true }),
      );
      return finished();
    },
    1,
  );

  assert.deepEqual(result.limits, ["time budget"]);
  assert.deepEqual(result.scopes[0].evidence, [
    declaration("observed", "dependency"),
  ]);
  assert.equal(result.scopes[1].complete, false);
});

test("a cycle at the hop boundary leaves no unexplored scopes", async () => {
  const result = await processTrace(
    { ...request, paths: ["."], max_hops: 1 },
    async (scope) =>
      scope.kind === "search"
        ? finished(file("child"))
        : finished({ kind: "search", package: "sample", path: "." }),
    1,
  );
  assert.deepEqual(
    result.scopes.map(({ scope }) => scope.path),
    [".", "child"],
  );
  assert.equal(result.complete, true);
  assert.deepEqual(result.frontier, []);
  assert.deepEqual(result.limits, []);
});

test("only unchanged file evidence is reused, and only within a single check", async () => {
  let revision = "original";
  let reads = 0;
  const provider = {
    fingerprint: async (scope: TraceScope) =>
      scope.kind === "file" ? revision : undefined,
    async run(scope: TraceScope) {
      if (scope.kind === "search") return finished(file("manifest"));
      reads++;
      return {
        ...finished(),
        fingerprint: revision,
        evidence: [declaration("manifest", revision)],
      };
    },
  };
  async function check(tracer: ReturnType<typeof createDependencyTracer>) {
    const result = await tracer.trace({ ...request, paths: ["."] });
    assert.deepEqual(result.scopes[1].evidence, [
      declaration("manifest", revision),
    ]);
    assert.ok(result.complete);
  }
  const first = createDependencyTracer(".", provider);
  try {
    await check(first);
    await check(first);
    assert.equal(reads, 1);
    revision = "edited";
    await check(first);
    assert.equal(reads, 2);
  } finally {
    await first.close();
  }
  const second = createDependencyTracer(".", provider);
  try {
    await check(second);
    assert.equal(reads, 3);
  } finally {
    await second.close();
  }
});

test("a check shares memory-limited slots across simultaneous traces", async (t) => {
  const GiB = 1024 ** 3;
  assert.equal(traceConcurrency(1, 8 * GiB), 1);
  assert.equal(traceConcurrency(8, 8 * GiB), 8);
  assert.equal(traceConcurrency(8, 0), 1);
  let active = 0,
    peak = 0;
  const tracer = createDependencyTracer(
    ".",
    {
      async run() {
        peak = Math.max(peak, ++active);
        await new Promise((resolve) => setImmediate(resolve));
        active--;
        return finished();
      },
    },
    traceConcurrency(8, GiB),
  );
  t.after(() => tracer.close());
  const reports = await Promise.all([
    tracer.trace(request),
    tracer.trace(request),
  ]);
  assert.equal(peak, 2);
  for (const report of reports)
    assert.deepEqual(
      report.scopes.map(({ scope }) => scope.path),
      ["a", "b"],
    );
});
