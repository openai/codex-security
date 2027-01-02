import assert from "node:assert/strict";
import { test } from "node:test";
import {
  localProvider,
  openTraceCheckout,
} from "../src/dependency-trace/provider.ts";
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
import { importSource } from "./import-module.ts";
import { writeSources } from "./support/dependency-trace.ts";
import { available } from "./support/native-trace-rules.ts";
import { testDirectories } from "./support/temporary-directories.ts";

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

for (const detour of [false, true]) {
  const route = detour ? "a shorter" : "an equal";
  test(`a late branch reaches a completed scope by ${route} path without repeated lookups`, async () => {
    const release = Promise.withResolvers<void>();
    let sharedLookups = 0;
    const result = await processTrace(
      { ...request, max_hops: 2 },
      async ({ path }) => {
        if (path === "a") await release.promise;
        if (path === "b" && detour) return finished(file("middle"));
        if (path === "shared") {
          sharedLookups++;
          // Let the coordinator process this completion before the late branch.
          setImmediate(() => release.resolve());
          return finished(file("leaf"));
        }
        return path === "leaf" ? finished() : finished(file("shared"));
      },
      2,
    );
    assert.equal(result.complete, true);
    assert.deepEqual(result.frontier, []);
    assert.equal(sharedLookups, 1);
    assert.deepEqual(
      result.scopes.map(({ scope, hops }) => [scope.path, hops]),
      [
        ["a", 0],
        ["b", 0],
        ...(detour ? [["middle", 1]] : []),
        ["shared", 1],
        ["leaf", 2],
      ],
    );
  });
}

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

test("a blocked structural lookup leaves a free worker for supplemental discovery", async () => {
  const release = Promise.withResolvers<void>();
  const started: string[] = [];
  const result = await processTrace(
    { ...request, paths: ["a"] },
    async ({ path }, signal, discovery) => {
      if (path === "a") {
        discovery.finish = async () => {
          started.push("text");
          discovery.hits.textMatches = [
            { source: "a/requirements/base.txt", text: "sample" },
          ];
          release.resolve();
          return { complete: true };
        };
        return finished(file("a/demo.py"));
      }
      started.push("structure");
      signal.addEventListener("abort", () => release.resolve(), { once: true });
      await release.promise;
      return finished();
    },
    2,
  );
  assert.deepEqual(started, ["structure", "text"]);
  assert.equal(result.complete, true);
  assert.deepEqual(result.scopes[0].textMatches, [
    { source: "a/requirements/base.txt", text: "sample" },
  ]);
});

test("a slow directory leaves the other worker free for remaining text searches", async () => {
  const release = Promise.withResolvers<void>();
  const started: string[] = [];
  const result = await processTrace(
    { ...request, paths: ["a", "b", "c"] },
    async ({ path }, signal, discovery) => {
      discovery.finish = async () => {
        started.push(path ?? "");
        if (path === "a") {
          signal.addEventListener("abort", () => release.resolve(), {
            once: true,
          });
          await release.promise;
        }
        if (path === "c") release.resolve();
        return finished();
      };
      return finished();
    },
    2,
  );
  assert.equal(result.complete, true);
  assert.deepEqual(started.sort(), ["a", "b", "c"]);
});

test("primary and deferred matches share policy reads only within one search", async (t) => {
  if (!(await available("rg"))) return t.skip("rg required");
  const { createDiscoveryScope } = await importSource(
    "src/dependency-trace/discovery-scope.ts",
  );
  const root = await testDirectories(t).create("trace-policy-");
  const files = [
    "docs/requirements/requirements.txt",
    ...Array.from({ length: 20 }, (_, i) => `docs/requirements/${i}.txt`),
  ].sort();
  await writeSources(root, {
    "SECURITY.md": "root policy",
    ...Object.fromEntries(files.map((file) => [file, "sample==1"])),
  });
  const checkout = openTraceCheckout(root);
  const scope = await createDiscoveryScope(root, checkout.readRoot, [], true);
  const tracer = createDependencyTracer(
    root,
    localProvider(checkout, scope),
    1,
  );
  t.after(() => tracer.close());
  const openFile = checkout.readRoot.openFile.bind(checkout.readRoot);
  let policyReads = 0;
  t.mock.method(checkout.readRoot, "openFile", (name: string) => {
    if (name === "SECURITY.md") policyReads++;
    return openFile(name);
  });
  async function search() {
    const result = await tracer.trace({
      package: "sample",
      max_hops: 0,
      time_budget_ms: 30000,
    });
    assert.equal(result.complete, true);
    return result.scopes[0];
  }
  const first = await search();
  assert.deepEqual(first.omissions?.map(({ path }) => path).sort(), files);
  // One policy lookup for the matching directory and one for the parent of docs.
  assert.ok(policyReads <= 2, `Read SECURITY.md ${policyReads} times`);

  await writeSources(root, { "docs/requirements/SECURITY.md": "local policy" });
  const second = await search();
  assert.deepEqual(
    second.textMatches?.map(({ source }) => source).sort(),
    files,
  );
  assert.deepEqual(second.omissions ?? [], []);
});

test("a waiting exact lookup gets the shared worker before a second discovery pass", async (t) => {
  if (!(await available("rg"))) return t.skip("rg required");
  const root = await testDirectories(t).create("trace-shared-");
  const split = "app/requirements/base.txt";
  await writeSources(root, {
    [split]: "sample==1",
    "package.json": '{"dependencies":{"sample":"1"}}',
  });
  const checkout = openTraceCheckout(root);
  const tracer = createDependencyTracer(root, localProvider(checkout), 1);
  t.after(() => tracer.close());
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const openFile = checkout.readRoot.openFile.bind(checkout.readRoot);
  t.mock.method(checkout.readRoot, "openFile", (name: string) => {
    if (name === split) t.mock.timers.tick(1000);
    return openFile(name);
  });
  const [directory, exact] = await Promise.all([
    tracer.trace({ ...request, paths: ["app"] }),
    tracer.trace({
      package: "sample",
      files: ["package.json"],
      max_hops: 0,
      time_budget_ms: 1000,
    }),
  ]);
  assert.deepEqual(directory.scopes[0].textMatches, [
    { source: split, text: "sample" },
  ]);
  assert.deepEqual(exact.limits, []);
  assert.equal(exact.scopes[0].evidence[0]?.step.relation, "depends_on");
});
