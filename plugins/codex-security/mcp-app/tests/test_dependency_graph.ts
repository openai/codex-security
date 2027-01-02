import assert from "node:assert/strict";
import { test } from "node:test";
import { EvidenceGraph } from "../src/dependency-trace/graph.ts";
import type { TraceEvidence } from "../src/dependency-trace/types.ts";

import { trace } from "./support/dependency-trace.ts";
const file = "src/preview.ts";
function callIn(source: string): TraceEvidence {
  return {
    source,
    line: 12,
    step: {
      from: { kind: "symbol", name: "makePreview", scope: source },
      relation: "candidate_call",
      calleeText: "decode",
    },
  };
}
const call = callIn(file);

function summaryFor(graph: EvidenceGraph) {
  const result = graph.query();
  assert("services" in result);
  return result;
}

function detailFor(graph: EvidenceGraph, node: string) {
  const result = graph.query(node);
  assert(
    "node" in result && !("witness" in result) && !("witnesses" in result),
  );
  return result;
}

function matchesFor(graph: EvidenceGraph, node: string) {
  const result = graph.query(node);
  assert("matches" in result);
  return result.matches;
}

function sources(graph: EvidenceGraph, node: string) {
  return detailFor(graph, node).paths.map(({ source }) => source);
}
test("counts distinct call sites and flows without linking unresolved names to a bound target", () => {
  const graph = new EvidenceGraph();
  const target = { kind: "symbol", name: "decode", scope: "lib/codec.ts" };
  const result = trace(
    call,
    { ...call, line: 22 },
    {
      ...call,
      step: { ...call.step, relation: "candidate_flow", sourceText: "request" },
    },
    { ...call, line: 34, step: { ...call.step, to: target } },
  );
  graph.addTrace(result);
  graph.addTrace(result);
  assert.equal(detailFor(graph, file).node.kind, "file");
  assert.deepEqual(summaryFor(graph), {
    code_paths_found: 4,
    services_found: 0,
    services: [],
  });
  const detail = detailFor(graph, file);
  assert.deepEqual(
    detail.paths.map(({ line, relation, calleeText, sourceText, to }) => [
      line,
      relation,
      calleeText,
      sourceText,
      to?.scope,
    ]),
    [
      [12, "candidate_call", "decode", undefined, undefined],
      [22, "candidate_call", "decode", undefined, undefined],
      [12, "candidate_flow", "decode", "request", undefined],
      [34, "candidate_call", "decode", undefined, target.scope],
    ],
  );
  assert.deepEqual(detail.evidence, []);
  assert.deepEqual(
    detailFor(graph, "decode").paths.map(({ line }) => line),
    [34],
  );
});

test("catalog lookup links only the selected file and leaves local homonyms distinct", () => {
  const graph = new EvidenceGraph();
  const other = "tools/preview.ts";
  graph.addTrace(
    trace(call, callIn(other), {
      source: "catalog.yaml",
      step: {
        from: { kind: "service", name: "runner" },
        relation: "part_of",
        to: { kind: "service", name: "media" },
      },
    }),
  );
  assert.equal(summaryFor(graph).services_found, 0);
  for (const name of ["runner", "media"])
    assert.equal(detailFor(graph, name).node.kind, "component");
  assert.deepEqual(sources(graph, "media"), []);
  const answers = [
    { path: file, services: [{ name: "runner", source: "catalog#runner" }] },
    { path: other, services: [{ name: "worker" }], source: "catalog#worker" },
  ];
  graph.resolveServices(answers);
  const initial = graph.serviceResolution();
  graph.resolveServices(answers);
  assert.deepEqual(graph.serviceResolution(), initial);
  assert.deepEqual(
    matchesFor(graph, "runner").map((n) => n.kind),
    ["component", "service"],
  );
  const [runner, worker] = summaryFor(graph).services;
  assert.deepEqual(sources(graph, runner!.id), [file]);
  assert(worker?.name);
  assert.deepEqual(sources(graph, worker.name), [other]);
  assert.deepEqual(
    detailFor(graph, runner!.id).evidence.map(
      ({ from, relation, to, source }) => [
        from.name,
        relation,
        to?.name,
        source,
      ],
    ),
    [["runner", "uses", file, "catalog#runner"]],
  );
  assert.equal(
    detailFor(graph, "worker").evidence[0]?.source,
    "catalog#worker",
  );
  assert.deepEqual(
    matchesFor(graph, "makePreview").map((n) => [
      n.scope,
      sources(graph, n.id),
    ]),
    [
      [file, [file]],
      [other, [other]],
    ],
  );
  assert.deepEqual(graph.query("decode"), { matches: [] });
});

test("a partially dropped catalog answer stays pending and preserves earlier citations", () => {
  const graph = new EvidenceGraph(8192);
  graph.requestServices(["earlier", file]);
  graph.resolveServices([
    { path: "earlier", services: [{ name: "initial" }], source: "catalog" },
  ]);
  const prior = summaryFor(graph).services[0]!;
  const huge = "x".repeat(8192);
  graph.resolveServices([
    {
      path: file,
      services: [
        { name: "accepted", source: "store" },
        { name: "dropped", source: huge },
      ],
    },
  ]);
  const summary = summaryFor(graph);
  assert.deepEqual(
    summary.services.map((n) => n.name),
    ["initial", "accepted"],
  );
  assert.equal(detailFor(graph, prior.id).evidence[0]?.source, "catalog");
  assert.equal(summary.truncated, true);
  assert.deepEqual(matchesFor(graph, "dropped"), []);
  assert.deepEqual(graph.serviceResolution().paths, [file]);
  assert.equal(graph.serviceResolution().truncated, true);
});

test("a summary counts all retained services and marks a shortened list", () => {
  const graph = new EvidenceGraph();
  const answers = Array.from({ length: 130 }, (_, i) => ({
    path: "file-" + i + ".ts",
    services: [{ name: "workload-" + i }],
    source: "registry",
  }));
  graph.requestServices(answers.map(({ path }) => path));
  const last = "file-129.ts";
  assert.ok(!graph.serviceResolution().paths.includes(last));
  assert.equal(detailFor(graph, last).service_lookup, "pending");
  graph.resolveServices(answers);
  assert.equal(detailFor(graph, last).service_lookup, "checked");
  assert.equal(detailFor(graph, "workload-129").service_lookup, undefined);
  const summary = summaryFor(graph);
  assert.equal(summary.services_found, 130);
  assert.equal(summary.services.length, 128);
  assert.equal(summary.truncated, true);
  assert.equal(detailFor(graph, "workload-129").node.name, "workload-129");
});

test("the file, build, package and confirmed service expose a cited build dependency as evidence", () => {
  const graph = new EvidenceGraph();
  const source = "deploy/Dockerfile";
  const stage = `${source}#FROM line 1 AS worker`;
  const build = { kind: "build", name: "stage worker", scope: stage };
  const pkg = { kind: "package", name: "decoder", scope: stage };
  graph.addTrace(
    trace({
      source,
      line: 4,
      step: { from: build, relation: "depends_on", to: pkg },
    }),
  );
  assert.deepEqual(graph.serviceResolution().paths, [source]);
  graph.resolveServices([
    { path: source, services: [{ name: "preview-job" }], source: "catalog" },
  ]);
  assert.equal(summaryFor(graph).code_paths_found, 0);
  const fact = {
    from: detailFor(graph, build.name).node,
    relation: "depends_on",
    to: detailFor(graph, pkg.name).node,
    source,
    line: 4,
  };
  for (const subject of [source, build.name, pkg.name, "preview-job"]) {
    const detail = detailFor(graph, subject);
    assert.deepEqual(detail.paths, []);
    assert.deepEqual(
      detail.evidence.filter((f) => f.relation === "depends_on"),
      [fact],
    );
  }
});

test("text leads stay out of automatic lookup and explicit questions distinguish misses and unresolved answers", () => {
  const graph = new EvidenceGraph();
  const lead = "literal.ts";
  const result = trace(call);
  result.scopes[0]!.textMatches = [{ source: lead, text: "decode" }];
  graph.addTrace(result);
  assert.deepEqual(graph.serviceResolution().paths, [file]);
  assert.deepEqual(graph.query(lead), { matches: [] });
  graph.requestServices([file, lead]);
  assert.equal(detailFor(graph, lead).service_lookup, "pending");
  const miss = { path: file, services: [], source: "catalog#miss" };
  const unresolved = { path: lead, source: "catalog#error" };
  graph.resolveServices([
    miss,
    { ...unresolved, services: [], complete: false },
  ]);
  const queue = graph.serviceResolution();
  graph.resolveServices([miss]);
  assert.deepEqual(graph.serviceResolution(), queue);
  assert.deepEqual(queue.unresolved_paths, [
    { ...unresolved, reason: "Catalog coverage is incomplete." },
  ]);
  assert.equal(queue.pending, 0);
  assert.equal(queue.checked, 1);
  const checked = detailFor(graph, file);
  assert.equal(checked.service_lookup, "checked");
  assert.deepEqual(
    checked.evidence.map((e) => [e.relation, e.source]),
    [["no_service_found", "catalog#miss"]],
  );
  assert.equal(detailFor(graph, lead).service_lookup, "unresolved");
  assert.deepEqual(detailFor(graph, lead).evidence, []);
});

test("project lookups link each scoped service only to its verified file", () => {
  const graph = new EvidenceGraph();
  const project = "src";
  const files = [file, "src/nested/main.ts"];
  const earlier = "src/other.ts";
  const later = "src/nested/new.ts";
  graph.addTrace(trace(...[...files, earlier].map(callIn)));
  graph.requestServices([...files, earlier], project);
  const answers = files.map((path, index) => ({
    path,
    project,
    services: [{ name: "worker", scope: String(index) }],
    source: "catalog#" + index,
  }));
  graph.resolveServices(answers);
  graph.addTrace(trace(callIn(later)));
  graph.requestServices([later], project);
  const resolved = graph.serviceResolution();
  assert.equal(resolved.checked, 2);
  assert.deepEqual(resolved.paths, [earlier, later]);
  for (const sibling of resolved.paths)
    assert.deepEqual(detailFor(graph, sibling).evidence, []);
  assert.deepEqual(
    matchesFor(graph, "worker").map(({ id, scope }) => [
      scope,
      sources(graph, id),
    ]),
    [
      ["0", [file]],
      ["1", ["src/nested/main.ts"]],
    ],
  );
  graph.resolveServices(answers);
  assert.deepEqual(graph.serviceResolution(), resolved);
  graph.requestServices([file], "another-project");
  graph.resolveServices(answers);
  assert.equal(detailFor(graph, file).service_lookup, "pending");
});

test("invalid answers leave the whole batch pending and a truncated graph reports incomplete coverage", () => {
  const graph = new EvidenceGraph();
  graph.requestServices([file, "src/other.ts"]);
  const miss = { path: file, services: [], source: "catalog" };
  const initial = graph.serviceResolution();
  assert.throws(
    () => graph.resolveServices([miss, { ...miss, path: "not-queued.ts" }]),
    /No service question/,
  );
  const directory = {
    path: "src/other.ts",
    directory: "src",
    services: [{ name: "reader" }],
  };
  for (const answer of [
    directory,
    { ...directory, services: [] },
    { ...directory, directory: "sr" },
  ])
    assert.throws(() => graph.resolveServices([miss, answer]), /directory/u);
  const invalid = {
    path: "src/other.ts",
    services: [],
    status: "unresolved",
    reason: " ",
  };
  assert.throws(
    () => graph.resolveServices([miss, invalid]),
    /Invalid catalog answer/u,
  );
  assert.deepEqual(graph.serviceResolution(), initial);
  assert.deepEqual(detailFor(graph, file).evidence, []);
  const tiny = new EvidenceGraph(900);
  tiny.requestServices([file]);
  tiny.resolveServices([{ ...miss, source: "x".repeat(2048) }]);
  assert.equal(tiny.serviceResolution().pending, 1);
  assert.equal(tiny.serviceResolution().truncated, true);
});
