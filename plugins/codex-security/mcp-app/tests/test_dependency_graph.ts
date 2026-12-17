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
  const unresolved = {
    path: lead,
    reason: "unavailable",
    source: "catalog#error",
  };
  graph.resolveServices([miss, { ...unresolved, status: "unresolved" }]);
  const queue = graph.serviceResolution();
  graph.resolveServices([miss]);
  assert.deepEqual(graph.serviceResolution(), queue);
  assert.deepEqual(queue.unresolved_paths, [unresolved]);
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
test("cited directory answers cover past and future files while retaining overlapping applications", () => {
  const graph = new EvidenceGraph();
  const paths = ["src/a.js", "src/nested/b.js", "src2/c.js"];
  graph.addTrace(trace(...paths.map(callIn)));
  const first = {
    path: paths[0],
    directory: "src",
    services: [{ name: "worker", scope: "one" }],
    source: "catalog#one",
  };
  const second = {
    path: paths[1],
    directory: "src/nested",
    services: [{ name: "worker", scope: "two" }],
    source: "catalog#two",
  };
  graph.resolveServices([first, second]);
  graph.requestServices(["src/nested/new.js"]);
  assert.deepEqual(graph.serviceResolution().paths, ["src2/c.js"]);
  assert.equal(graph.serviceResolution().checked, 3);
  assert.deepEqual(
    detailFor(graph, "src/nested/new.js").evidence.map((f) => [
      f.source,
      f.to?.name,
    ]),
    [
      ["catalog#one", "src"],
      ["catalog#two", "src/nested"],
    ],
  );
  const workers = matchesFor(graph, "worker");
  assert.deepEqual(
    workers.map((n) => n.scope),
    ["one", "two"],
  );
  assert.deepEqual(sources(graph, workers[0]!.id), paths.slice(0, 2));
  assert.deepEqual(sources(graph, workers[1]!.id), [paths[1]]);
  const revision = graph.serviceResolution().revision;
  graph.resolveServices([first, second]);
  assert.equal(graph.serviceResolution().revision, revision);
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
  assert.throws(
    () => graph.resolveServices([{ ...miss, directory: "src" }]),
    /directory mapping/,
  );
  assert.throws(
    () =>
      graph.resolveServices([
        { ...miss, directory: "sr", services: [{ name: "reader" }] },
      ]),
    /directory mapping/,
  );
  assert.deepEqual(graph.serviceResolution(), initial);
  const tiny = new EvidenceGraph(900);
  tiny.requestServices([file]);
  tiny.resolveServices([{ ...miss, source: "x".repeat(2048) }]);
  assert.equal(tiny.serviceResolution().pending, 1);
  assert.equal(tiny.serviceResolution().truncated, true);
});
