import { available, nativeRules } from "./support/native-trace-rules.ts";
import assert from "node:assert/strict";
import { mkdir, readFile, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import {
  boundTraceResponse,
  traceResponse,
} from "../src/dependency-trace/response.ts";
import { MAX_GRAPH_RESPONSE_BYTES } from "../src/dependency-trace/graph.ts";
import type { TraceEvidence } from "../src/dependency-trace/types.ts";
import { importSource } from "./import-module.ts";
import { trace, writeSources } from "./support/dependency-trace.ts";
import { testDirectories } from "./support/temporary-directories.ts";

const traceTool = "trace-code";
const query = "query-graph";
const resolve = "resolve-services";
const {
  createDependencyGraphSession: open,
}: typeof import("../src/dependency-trace/session.ts") = await importSource(
  "src/dependency-trace/session.ts",
);
type Session = Awaited<ReturnType<typeof open>>;
type Trace = ReturnType<typeof traceResponse>;

async function fixture(t: TestContext, files: Record<string, string> = {}) {
  const checkout = await testDirectories(t).create("trace-checkout-");
  await writeSources(checkout, files);
  const session = async (
    catalog: boolean,
    options?: Parameters<typeof open>[2],
  ) => {
    const instance = await open(checkout, catalog, options);
    t.after(() => instance.close());
    return instance;
  };
  return { checkout, session };
}
async function run(session: Session, request: object) {
  const result = await session.call(traceTool, request);
  return result as typeof result & Trace;
}
const native = {
  skip:
    !((await available("rg")) && (await available("opengrep"))) &&
    "rg and opengrep required",
};
const saveRequest = {
  package: "image-package",
  source_terms: ["image_lib"],
  symbol: "save",
  rules: nativeRules("save"),
  paths: ["."],
  source_only: true,
  max_hops: 0,
  time_budget_ms: 60000,
};
const search = { package: "example", time_budget_ms: 5000, max_hops: 1 };
const hits = (r: Trace) =>
  r.trace.flatMap(({ evidence }) => evidence.map((item) => item.source)).sort();

test("a manifest changed after the initial scope check cannot clear a search", async (t) => {
  const path = "package.json";
  const original = '{"dependencies":{"example":"1.0.0"}}';
  const { checkout, session } = await fixture(t, { [path]: original });
  const file = join(checkout, path);
  const instance = await session(false, {
    async traceScopeChanged() {
      if ((await readFile(file, "utf8")) !== original) return true;
      await writeFile(file, "{}");
      return false;
    },
  });
  const result = await run(instance, { ...search, files: [path], max_hops: 0 });
  assert.equal(result.coverage.complete, false);
  assert.deepEqual(hits(result), []);
});

test("catalog evidence follows edits to the nearest pnpm workspace", async (t) => {
  const path = "apps/ui/package.json";
  const { checkout, session } = await fixture(t, {
    [path]: '{"dependencies":{"example":"catalog:"}}',
    "pnpm-workspace.yaml": "catalog: {example: ^1.0.0}",
  });
  const instance = await session(false);
  async function lookup() {
    const result = await run(instance, { ...search, files: [path] });
    assert.equal(result.coverage.complete, true);
    return hits(result);
  }
  assert.deepEqual(await lookup(), [path]);
  const nested = join(checkout, "apps", "pnpm-workspace.yaml");
  await writeFile(nested, "catalog: {example: 'npm:other@1'}");
  assert.deepEqual(await lookup(), []);
  await writeFile(nested, "catalogs: {legacy: {example: ^2.0.0}}");
  assert.deepEqual(await lookup(), []);
  await writeFile(
    join(checkout, path),
    '{"dependencies":{"example":"catalog:legacy"}}',
  );
  assert.deepEqual(await lookup(), [path]);

  const pinned = await session(false, {
    async traceScopeChanged(paths) {
      if (paths.includes("apps/pnpm-workspace.yaml"))
        await writeFile(nested, "{}");
      return false;
    },
  });
  const result = await run(pinned, { ...search, files: [path] });
  assert.deepEqual(hits(result), [path]);
  assert.equal(result.coverage.complete, false);
});

test(
  "scoped and production discovery preserve nested policy and explicit follow-ups",
  native,
  async (t) => {
    const { checkout, session } = await fixture(t, {
      "SECURITY.md": "root\n",
      "examples/runtime/SECURITY.md": "runtime",
    });
    const retained = ["app.py", "examples/runtime/run.py"];
    if (process.platform !== "win32") {
      for (const [name, target] of [
        ["dangling", "missing.md"],
        ["cycle", "SECURITY.md"],
      ]) {
        const dir = join(checkout, "examples", name);
        await mkdir(dir);
        await symlink(target, join(dir, "SECURITY.md"));
        retained.push("examples/" + name + "/run.py");
      }
    }
    const defaults = ["docs/guide.py", "test_fallback.py", "tests/test_app.py"];
    const examples = ["examples/demo.py", "examples/helper.py"];
    const files = [...retained, ...defaults, ...examples];
    for (const path of files)
      await writeSources(checkout, {
        [path]: "import image_lib\nsave(data)\n",
      });
    for (const path of ["../outside", ".", checkout, "D:/outside"])
      await assert.rejects(
        session(false, { excludedSourcePaths: [path] }),
        /safe scan-relative POSIX path/u,
      );
    const normal = await session(false);
    assert.deepEqual(hits(await run(normal, saveRequest)), files.sort());
    const exact = (s: Session, path: string) =>
      run(s, {
        ...saveRequest,
        files: [path],
        source_terms: undefined,
        paths: undefined,
      });
    const production = await session(false, {
      productionDiscovery: true,
    });
    const initial = await run(production, saveRequest);
    assert.deepEqual(hits(initial), retained.sort());
    assert.deepEqual(
      initial.coverage.discovery_omissions,
      [...defaults, ...examples].sort().map((path) => ({
        path,
        excludedBy: path.split("/")[0],
        basis: "production_default",
      })),
    );
    await exact(production, "tests/test_app.py");
    assert.deepEqual(
      hits(await run(production, saveRequest)),
      [...retained, "tests/test_app.py"].sort(),
    );

    const scoped = await session(false, {
      excludedSourcePaths: ["examples"],
    });
    assert.deepEqual(hits(await exact(scoped, "examples/demo.py")), [
      "examples/demo.py",
    ]);
    const second = await run(scoped, saveRequest);
    assert.equal(second.coverage.complete, true);
    assert.deepEqual(
      hits(second),
      [...retained, ...defaults, "examples/demo.py"].sort(),
    );
    assert.deepEqual(second.coverage.discovery_omissions, [
      { path: "examples/helper.py", excludedBy: "examples" },
    ]);
    assert.equal(
      "discovery_omissions" in boundTraceResponse(second).coverage,
      false,
    );
  },
);

test(
  "native directory batches retain every same-offset hit and proof before projecting the model response",
  native,
  async (t) => {
    const { session, checkout } = await fixture(t, {
      "noise.py": "other.save(1)",
      "import.py": "import image_lib",
    });
    const expected = [];
    for (let i = 0; i < 18; i++) {
      const path = String(i).padStart(2, "0") + "-source".repeat(18) + ".py";
      const calls = ["import image_lib"];
      for (let j = 0; j < 10; j++) {
        calls.push("def render_" + j + "(image):", "    return image.save(1)");
        expected.push([path, "render_" + j, [calls.length]]);
      }
      await writeFile(join(checkout, path), calls.join("\n") + "\n");
    }
    const host = await session(true);
    const raw = await run(host, saveRequest);
    assert.equal(raw.coverage.complete, true);
    assert.deepEqual(raw.coverage.source_batches, {
      scheduled: 2,
      completed: 2,
      files: 18,
    });
    const actual = raw.trace
      .filter(
        ({ relation, calleeText }) =>
          relation === "candidate_call" && calleeText === "save",
      )
      .flatMap(({ from, evidence }) =>
        evidence.map(({ source, lines }) => {
          assert.equal(from.scope, source);
          return [source, from.name, lines];
        }),
      )
      .sort();
    assert.deepEqual(actual, expected.sort());
    assert.deepEqual(raw.ruleExecutions![0].config, {
      rules: saveRequest.rules,
    });
    const traceToolDefinition = host.tools.find(
      (tool) => tool.name === traceTool,
    );
    const model = traceToolDefinition!.bound!(raw);
    assert(!JSON.stringify(model).includes('"patterns"'));
    assert.equal(model.coverage.complete, true);
    assert(model.trace.length < 180);
    assert(Buffer.byteLength(JSON.stringify(model)) <= 32 * 1024);
    const other = await session(true);
    assert.equal((await other.call(query, {})).code_paths_found, 0);
    const graph = await host.call(query, {});
    assert.equal(graph.code_paths_found, 180);
    assert.equal(graph.service_resolution.pending, 0);
    assert(Array.isArray(graph.ruleExecutions));
    assert.deepEqual(
      graph.ruleExecutions[0].ruleIds,
      saveRequest.rules.map((rule) => rule.id),
    );
    assert.equal(graph.ruleExecutions[0].config, undefined);
  },
);

test(
  "an oversized native batch recovers the sparse file and reports partial coverage",
  native,
  async (t) => {
    const dense =
      "from image_lib import Image\n" +
      Array.from(
        { length: 100 },
        (_, i) =>
          "def render_" +
          i +
          "(image: Image):\n    image.save('" +
          "x".repeat(8500) +
          ".png', format='PNG')\n",
      ).join("\n");
    const { session } = await fixture(t, {
      "dense.py": dense,
      "sparse.py":
        "import image_lib\ndef render_one(image):\n    image.save('x')",
    });
    const rules = [1, 2, 3, 4].flatMap((i) =>
      nativeRules("save").map((rule) => ({ ...rule, id: rule.id + "-" + i })),
    );
    const result = await run(await session(true), { ...saveRequest, rules });
    assert.equal(result.coverage.complete, false);
    assert.deepEqual(result.coverage.source_batches, {
      scheduled: 1,
      completed: 0,
      files: 2,
    });
    assert(
      result.coverage.partial.some(({ reason }) =>
        reason.includes("OpenGrep response exceeded the byte limit"),
      ),
    );
    const hit = result.trace.find((r) => r.from.name === "render_one");
    assert.equal(hit?.calleeText, "save");
    assert.equal(hit?.evidence[0].source, "sparse.py");
    assert.deepEqual(hit?.evidence[0].lines, [3]);
  },
);

test("dependency tools preserve whitespace in exact checkout names", async (t) => {
  const project = " app";
  const path = project + "/package.json";
  const { session: create } = await fixture(t, {
    [path]: '{"dependencies":{"example":"1"}}',
    "app/package.json": "{}",
  });
  const session = await create(true);
  const request = { ...search, source_only: true };
  for (const scope of [{ files: [path] }, { paths: [project] }]) {
    const result = await run(session, { ...request, ...scope });
    assert.deepEqual(hits(result), [path]);
  }
  const queued = await session.call(resolve, { paths: [path], project });
  assert.deepEqual(queued.service_resolution.paths, [path]);
  const lookup = await session.call(query, { node: path });
  assert.equal(lookup.service_lookup, "pending");
});

test("dependency graph sessions preserve source evidence with no service catalog", async (t) => {
  const { checkout, session: create } = await fixture(t, {
    "src/uses.js": "example\nother\nexample\n",
  });
  const session = await create(false);
  assert.deepEqual(session.tools.map((tool) => tool.name).sort(), [
    query,
    traceTool,
  ]);
  assert.equal(
    typeof session.tools.find((tool) => tool.name === traceTool)?.bound,
    "function",
  );
  const emptyQueue = {
    catalog_configured: false,
    pending: 0,
    checked: 0,
    unresolved: 0,
    paths: [] as string[],
    unresolved_paths: [],
    revision: 0,
  };
  const emptyGraph = {
    code_paths_found: 0,
    services_found: 0,
    services: [],
    service_resolution: emptyQueue,
  };
  assert.deepEqual(await session.call(query, {}), emptyGraph);
  const search = { package: "example", time_budget_ms: 5000, max_hops: 0 };
  const result = await run(session, { ...search, paths: ["src"] });
  assert.deepEqual(result, {
    trace: [],
    textMatches: [{ source: "src/uses.js", text: "example", lines: [] }],
    service_resolution: emptyQueue,
    coverage: {
      complete: true,
      limits: [],
      searched_paths: ["src"],
      partial: [],
      frontier: [],
    },
  });
  assert.deepEqual(await session.call(query, { node: "src/uses.js" }), {
    matches: [],
    service_resolution: emptyQueue,
  });
  await writeSources(checkout, {
    "src/main.js": "import 'reader-package';\n",
    "src/package.json":
      '{"name":"example-reader","dependencies":{"reader-package":"1.0.0"}}\n',
    "src/catalog-info.yaml":
      "apiVersion: backstage.io/v1alpha1\nkind: Component\nmetadata:\n  name: example-reader\nspec:\n  type: service\n",
  });
  const traced = await run(session, {
    ...search,
    package: "reader-package",
    paths: ["src"],
    max_hops: 2,
  });
  const { trace } = traced;
  assert.deepEqual(traced.service_resolution, emptyQueue);
  assert.ok(
    trace.some(
      ({ to }) =>
        to?.kind === "component" && to.name === "default/example-reader",
    ),
  );
  assert.ok(
    trace.every(
      ({ from, to }) => from.kind !== "service" && to?.kind !== "service",
    ),
  );
  assert.deepEqual(
    await session.call(resolve, { paths: ["src/main.js"], project: "src" }),
    emptyGraph,
  );
  await writeSources(checkout, {
    "config/run.yaml": "application: portal\nproject: src\n",
  });
  assert.deepEqual(await session.call(resolve, { project: "src" }), {
    project: "src",
    references: [{ path: "config/run.yaml", line: 2 }],
    complete: true,
    service_resolution: emptyQueue,
  });
  const noCatalog = await session.call(resolve, {
    paths: ["src/main.js"],
    project: "src",
  });
  assert.deepEqual(noCatalog.service_resolution, emptyQueue);
  for (const arguments_ of [
    { project: "../outside" },
    { project: "." },
    { paths: ["../outside"], project: "src" },
    {
      paths: ["src/main.js"],
      observations: [{ service: "reader", source: "catalog:reader" }],
    },
    {
      paths: ["src/main.js"],
      resolutions: [
        {
          path: "src/main.js",
          services: [{ name: "example-reader" }],
          source: "src/package.json",
        },
      ],
    },
  ]) {
    await assert.rejects(session.call(resolve, arguments_));
  }
  assert.deepEqual(await session.call(query, {}), emptyGraph);

  const component = { node: "default/example-reader" };
  assert.partialDeepStrictEqual(await session.call(query, component), {
    node: { kind: "component", name: component.node },
  });
  const second = await create(false);
  assert.deepEqual(await second.call(query, component), {
    matches: [],
    service_resolution: emptyQueue,
  });
  for (const args of [
    { ...search, paths: ["../outside"] },
    { ...search, paths: [checkout] },
    { ...search, max_hops: -1 },
    { package: "example", max_hops: 1 },
  ]) {
    await assert.rejects(run(session, args));
  }
  const outside = await testDirectories(t).create("dependency-trace-outside-");
  await writeFile(join(outside, "manifest.txt"), "example\n");
  await symlink(outside, join(checkout, "linked"), "junction");
  const denied = await run(session, {
    ...search,
    paths: ["linked"],
    max_hops: 1,
  });
  assert.equal(denied.coverage.complete, false);
  assert.deepEqual(denied.trace, []);
  assert.deepEqual(denied.coverage.searched_paths, []);
  assert.equal(denied.coverage.partial.length, 1);
  assert.equal(denied.coverage.partial[0].path, "linked");
  assert.match(denied.coverage.partial[0].reason, /symlink/u);
});

test("only the host may ingest sampled stacks and their queries stay within its session", async (t) => {
  const { session } = await fixture(t);
  const host = await session(false);
  const observation = {
    id: "host-one",
    kind: "sampled_stack" as const,
    scope: {},
    frames: ["entry", "read"].map((name) => ({ kind: "symbol", name })),
  };
  await assert.rejects(host.call(query, { observations: [observation] }));
  assert(!host.tools.some((tool) => tool.name === "recordObservations"));
  host.recordObservations([observation], "receipt-host");
  const summary = await host.call(query, {});
  const [witness] = summary.witnesses as { id: string }[];
  const reply = await host.call(query, { witness: witness!.id, node: "read" });
  assert.equal((reply.observed_calls as unknown[]).length, 1);
  const other = await session(false);
  assert.equal(
    (await other.call(query, { witness: witness!.id })).witness_found,
    false,
  );
});

test("reopening a journal restores pending file lookups with their project", async (t) => {
  const { session: create } = await fixture(t);
  const project = " app";
  const path = project + "/package.json";
  const answers = [
    { path, services: [] },
    { path, project: "other", services: [], complete: true },
  ];
  const session = await create(true);
  const request = { paths: [path], project };
  await session.call(resolve, request);
  for (const answer of answers) {
    const result = session.recordCatalogResolution(answer);
    assert.deepEqual(result.service_resolution.paths, [path]);
  }

  const entries = [request, ...answers.map((answer) => ({ answer }))];
  const reopened = await create(true, {
    journal(apply, next) {
      for (const entry of entries.splice(0)) apply(entry);
      if (next) return apply(next);
    },
  });
  const lookup = await reopened.call(query, { node: path });
  assert.equal(lookup.service_lookup, "pending");
  const matched = reopened.recordCatalogResolution({
    path,
    project,
    services: [],
  });
  assert.deepEqual(matched.service_resolution.paths, []);
  assert.equal(matched.service_resolution.checked, 1);
});

test("invalid answers cannot create service questions during ingestion or replay", async (t) => {
  const { session: create } = await fixture(t);
  const answer = {
    path: "src/main.js",
    directory: "src",
    services: [{ name: "worker" }],
  };
  const invalid = { path: "src/main.js", status: "unresolved", services: [] };
  const entries = [{ answer }, { answer: invalid }];
  const session = await create(true, {
    journal(apply, next) {
      const entry = next ?? entries.shift();
      if (entry) return apply(entry);
    },
  });
  await assert.rejects(session.call(query, {}), /directory/u);
  await assert.rejects(session.call(query, {}), /Invalid catalog answer/u);
  assert.throws(() => session.recordCatalogResolution(answer), /directory/u);
  assert.throws(
    () => session.recordCatalogResolution(invalid),
    /Invalid catalog answer/u,
  );
  const summary = await session.call(query, {});
  assert.equal(summary.service_resolution.revision, 0);
  assert.equal(summary.services_found, 0);
});

test("only host catalog results settle requested service lookups", async (t) => {
  const { session: create, checkout } = await fixture(t, {
    "package.json": '{"description":"example"}',
    "README.md": "example",
  });
  const session = await create(true);
  const raw = await session.call("trace-code", search);
  assert.deepEqual(raw.trace, []);
  assert.deepEqual(raw.textMatches, [
    { source: "package.json", text: "example", lines: [] },
  ]);
  assert.equal(raw.service_resolution.pending, 0);
  await writeFile(
    join(checkout, "package.json"),
    '{"dependencies":{"example":"1.0.0"}}',
  );
  await session.call(traceTool, {
    ...search,
    files: ["package.json"],
    max_hops: 0,
  });
  const traced = await session.call(query, { node: "package.json" });
  assert.equal(traced.service_lookup, "pending");
  assert.deepEqual(
    (traced.evidence as { relation: string }[]).map((row) => row.relation),
    ["depends_on"],
  );
  await mkdir(join(checkout, "discovery"));
  await writeFile(
    join(checkout, "discovery/package.json"),
    '{"dependencies":{"example":"1.0.0"}}',
  );
  const source = await session.call("trace-code", {
    ...search,
    files: ["discovery/package.json"],
    source_only: true,
    max_hops: 0,
  });
  assert.equal(source.service_resolution.pending, 1);
  assert.deepEqual(source.service_resolution.paths, ["package.json"]);
  assert.equal((source.trace as Trace["trace"])[0]?.relation, "depends_on");
  session.recordCatalogResolution({
    path: "package.json",
    services: [],
    complete: false,
  });
  const unresolved = await session.call(query, { node: "package.json" });
  assert.equal(unresolved.service_lookup, "unresolved");
  assert.deepEqual(unresolved.evidence, traced.evidence);
  assert.deepEqual(unresolved.service_lookup_detail, {
    reason: "Catalog coverage is incomplete.",
    source: "configured service catalog",
  });
  const args = {
    paths: ["src/./main.js", "src/main.js", "lib/standalone.js"],
    project: ".",
  };
  const queued = await session.call(resolve, args);
  assert.deepEqual(queued.service_resolution.paths, [
    "src/main.js",
    "lib/standalone.js",
  ]);
  await assert.rejects(
    session.call(resolve, { ...args, resolutions: [{ path: "src/main.js" }] }),
    /Unrecognized key/u,
  );

  const lookup = {
    path: "lib/standalone.js",
    services: [],
    source: "catalog:lookup/empty",
  };
  const row = { receiptId: "catalog-page", textBlock: 0, record: ["rows", 0] };
  const main = {
    path: "src/main.js",
    project: ".",
    services: [
      {
        name: "portal",
        scope: "production",
        source: "catalog:service/portal",
        receiptSelections: [row],
      },
      {
        name: "preview",
        scope: "staging",
        source: "catalog:service/preview",
      },
    ],
  };
  const empty = { ...lookup, project: "." };
  session.recordCatalogResolution({
    ...main,
    path: "src/./main.js",
    complete: false,
  });
  session.recordCatalogResolution({ ...empty, complete: false });
  const missing = await session.call(query, { node: empty.path });
  assert.equal(missing.service_lookup, "unresolved");
  assert.deepEqual(missing.evidence, []);
  const file = await session.call(query, { node: main.path });
  assert.equal(file.service_lookup, "unresolved");
  const facts = file.evidence as {
    source: string;
    relation: string;
    receiptSelections?: unknown;
  }[];
  assert.deepEqual(
    facts.map((f) => [f.relation, f.source, f.receiptSelections]),
    [
      ["uses", "catalog:service/portal", [row]],
      ["uses", "catalog:service/preview", undefined],
    ],
  );
  // A file-only miss cannot settle a pending question about a specific project.
  const pending = session.recordCatalogResolution(lookup);
  assert.deepEqual(pending.service_resolution.paths, [lookup.path]);
  session.recordCatalogResolution({ ...main, complete: true });
  const resolved = session.recordCatalogResolution(empty);
  assert.equal(resolved.services_found, 2);
  assert.equal(resolved.service_resolution.pending, 0);
  assert.equal(resolved.service_resolution.checked, 2);
});

test("reply grouping merges repeated citations while preserving scoped callers and callee aliases", () => {
  const call = (
    path: string,
    line?: number,
    calleeText = "sink",
  ): TraceEvidence => ({
    source: path,
    line,
    step: {
      from: { kind: "symbol", name: "run", scope: path },
      relation: "candidate_call",
      calleeText,
    },
  });
  const first = trace(call("app.js", 9));
  first.scopes[0]!.textMatches = [{ source: "leads", text: "sink" }];
  const other = trace(
    call("app.js", 3),
    call("app.js", 9),
    call("other.js"),
    call("app.js", 3, "alias"),
  );
  other.scopes[0]!.textMatches = [9, 3, 9].map((line) => ({
    source: "leads",
    text: "sink",
    line,
  }));
  first.scopes.push(...other.scopes);
  const response = traceResponse(first);
  assert.deepEqual(response.coverage.searched_paths, []);
  assert.deepEqual(response.textMatches, [
    { source: "leads", text: "sink", lines: [3, 9] },
  ]);
  assert.deepEqual(
    response.trace.map(({ from, calleeText, evidence }) => [
      from.scope,
      calleeText,
      evidence[0].lines,
    ]),
    [
      ["app.js", "sink", [3, 9]],
      ["other.js", "sink", undefined],
      ["app.js", "alias", [3]],
    ],
  );
});

test("oversized native text keeps its attribution in the bounded response", () => {
  const result = trace();
  const text = "x".repeat(MAX_GRAPH_RESPONSE_BYTES);
  const hit = {
    source: "app.js",
    nativeRuleId: "lead",
    ruleExecutionId: "rule-1",
  };
  result.scopes[0].textMatches = [{ ...hit, line: 9, text }];
  const full = traceResponse(result);
  const view = boundTraceResponse(full);
  assert.deepEqual(view.textMatches, [
    { ...hit, lines: [9], omitted_fields: ["text"] },
  ]);
  assert.equal(view.truncated, true);
  assert.equal(full.textMatches[0].text, text);
});
