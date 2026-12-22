import assert from "node:assert/strict";
import test from "node:test";
import {
  boundGraphResponse,
  EvidenceGraph,
  MAX_GRAPH_RESPONSE_BYTES,
} from "../src/dependency-trace/graph.ts";
import type {
  TraceEntity,
  TraceObservation,
} from "../src/dependency-trace/types.ts";
import { trace } from "./support/dependency-trace.ts";

const frame = (
  name: string,
  scope = "image:sha256:example/build:one",
): TraceEntity => ({ kind: "symbol", name, scope });
const observation = (
  id: string,
  frames: TraceEntity[],
  scope = {},
): TraceObservation => ({ id, kind: "sampled_stack", scope, frames });

function witnesses(graph: EvidenceGraph) {
  const summary = graph.query();
  assert("witnesses" in summary && summary.witnesses);
  return summary.witnesses;
}

function stack(graph: EvidenceGraph, witness: string) {
  const reply = graph.query(undefined, { witness });
  assert("frames" in reply);
  return reply;
}
function selectedCalls(graph: EvidenceGraph, node: string, witness: string) {
  const reply = graph.query(node, { witness });
  assert("observed_calls" in reply && reply.observed_calls);
  return reply.observed_calls;
}
function bounded(reply: unknown) {
  assert(Buffer.byteLength(JSON.stringify(reply)) <= 32 * 1024);
}
test("sampled calls are deduplicated but never joined across witnesses", () => {
  const graph = new EvidenceGraph();
  const batch = [
    observation("native-one", [frame("entry"), frame("shared")]),
    observation("native-two", [frame("shared"), frame("sink")]),
  ];
  assert.deepEqual(graph.recordObservations(batch, "receipt-one"), {
    received: 2,
    retained: 2,
    already_recorded: 0,
    omitted: 0,
    witnesses_found: 2,
    observed_calls_found: 2,
  });
  const [first, second] = witnesses(graph);
  assert(first && second);
  const both = graph.query("shared");
  assert("witnesses" in both);
  assert.equal(both.witnesses?.length, 2);
  assert(!("observed_calls" in both));
  for (const [id, expected] of [
    [first.id, ["entry", "shared"]],
    [second.id, ["shared", "sink"]],
  ] as const) {
    const calls = selectedCalls(graph, "shared", id);
    assert.deepEqual(
      calls.map(({ from, to }) => [from.name, to.name]),
      [expected],
    );
  }
  assert.deepEqual(graph.query("sink", { witness: first.id }), { matches: [] });
  const reused = graph.recordObservations(batch, "receipt-one");
  assert.equal(reused.already_recorded, 2);
  assert.equal(reused.retained, 0);
  const otherReceipt = graph.recordObservations([batch[0]!], "receipt-two");
  assert.equal(otherReceipt.witnesses_found, 3);
  assert.equal(otherReceipt.observed_calls_found, 2);
  assert.notEqual(witnesses(graph)[2]!.id, first.id);
});

test("recursion retains frame IDs in root-first order and positions of repeated calls", () => {
  const graph = new EvidenceGraph();
  const names = ["a", "b", "a", "a", "b"];
  graph.recordObservations(
    [
      observation(
        "recursive",
        names.map((name) => frame(name)),
      ),
    ],
    "receipt",
  );
  const witness = witnesses(graph)[0]!;
  const result = stack(graph, witness.id);
  const calls = selectedCalls(graph, "a", witness.id);
  const { from: a, to: b } = calls[0]!;
  assert.equal(result.frame_order, "root_first");
  assert.deepEqual(result.frames, [a.id, b.id, a.id, a.id, b.id]);
  assert.deepEqual(
    calls.map(({ from, to, positions }) => [from.name, to.name, positions]),
    [
      ["a", "b", [0, 3]],
      ["b", "a", [1]],
      ["a", "a", [2]],
    ],
  );
});

test("a witness captures scope and cites its metadata and individual frames at the nested receipt location", () => {
  const graph = new EvidenceGraph();
  const scope = { query: { cluster: "test" }, frame_order: "leaf_first" };
  const batch = [
    observation("earlier", [frame("unused")]),
    observation("native-7", [frame("caller"), frame("callee")], scope),
  ];
  graph.recordObservations(batch, "receipt", ["result", "stacks"], 2);
  scope.query.cluster = "changed";
  const witness = witnesses(graph)[1]!;
  assert.equal(witness.native_id, "native-7");
  assert.notEqual(witness.id, witness.native_id);
  assert.equal(witness.frame_order, "root_first");
  assert.deepEqual(witness.scope, {
    query: { cluster: "test" },
    frame_order: "leaf_first",
  });
  const selection = (...record: (string | number)[]) => ({
    receiptId: "receipt",
    textBlock: 2,
    record: ["result", ...record],
  });
  const metadata = [
    selection("stacks", 1, "id"),
    selection("stacks", 1, "kind"),
    selection("stacks", 1, "scope"),
    selection("frame_order"),
  ];
  const frames = [
    selection("stacks", 1, "frames", 0),
    selection("stacks", 1, "frames", 1),
  ];
  assert.deepEqual(witness.receiptSelections, metadata);
  assert.deepEqual(
    selectedCalls(graph, "caller", witness.id)[0]!.receiptSelections,
    [...metadata, ...frames],
  );
  assert.deepEqual(
    stack(graph, witness.id).frame_receipts.map(
      ({ position, receiptSelections }) => [position, receiptSelections],
    ),
    [
      [0, [frames[0]]],
      [1, [frames[1]]],
    ],
  );
  assert.equal(
    graph.recordObservations(batch, "receipt", ["other"], 2).retained,
    2,
  );
  assert.equal(
    graph.recordObservations(batch, "receipt", ["result", "stacks"], 3)
      .retained,
    2,
  );
});

test("build scopes disambiguate runtime frames and source names remain separate", () => {
  const graph = new EvidenceGraph();
  graph.addTrace(
    trace({
      source: "main.ts",
      step: {
        from: frame("decode"),
        relation: "candidate_call",
        calleeText: "parse",
      },
    }),
    false,
  );
  graph.recordObservations(
    [
      observation("one", [frame("decode")]),
      observation("two", [frame("decode", "image:sha256:other/build:two")]),
      observation("unscoped-one", [{ kind: "symbol", name: "local" }]),
      observation("unscoped-two", [{ kind: "symbol", name: "local" }]),
    ],
    "receipt-builds",
  );
  const matches = graph.query("decode");
  assert("matches" in matches);
  assert.equal(matches.matches.length, 3);
  assert.equal(new Set(matches.matches.map(({ id }) => id)).size, 3);
  const local = graph.query("local");
  assert("matches" in local);
  assert.equal(local.matches.length, 2);
  const search = graph.query(undefined, { search: "dec" });
  assert("matches_found" in search);
  assert("witnesses_found" in search);
  assert.equal(search.matches_found, 3);
  assert.equal(search.witnesses_found, 2);
  const first = witnesses(graph)[0]!;
  const scoped = graph.query("decode", { witness: first.id });
  assert("node" in scoped);
  assert.deepEqual(scoped.paths, []);
  assert.deepEqual(graph.query(undefined, { witness: "missing" }), {
    matches: [],
    witness_found: false,
  });
});

test("long stacks reuse frames and keep room for new observations", () => {
  const graph = new EvidenceGraph(96 * 1024);
  const frames = Array(1500).fill(frame("long-" + "x".repeat(1000)));
  const samples = [
    observation("one", frames),
    observation("two", frames),
    observation("focused", [frame("consumer"), frame("sink")]),
  ];
  const result = graph.recordObservations(samples, "receipt");
  assert.equal(result.retained, 3);
  assert.equal(result.observed_calls_found, 2);
  const call = selectedCalls(
    graph,
    frames[0].name,
    witnesses(graph)[0]!.id,
  )[0]!;
  assert.equal(call.occurrences_found, 1499);
  assert.deepEqual(call.positions.slice(0, 3), [0, 1, 2]);
});

test("oversized metadata and unique frames are dropped without allocating partial nodes", () => {
  const graph = new EvidenceGraph(16 * 1024);
  const frames = [frame("first"), frame("second")];
  graph.recordObservations([observation("first", frames)], "original");
  const before = witnesses(graph);
  const unique = Array.from({ length: 6 }, (_, i) =>
    frame("unique-" + i + "x".repeat(1000)),
  );
  const result = graph.recordObservations(
    [
      observation("metadata", [frame("dropped")], {
        detail: "x".repeat(20_000),
      }),
      observation("huge", [...frames, ...unique]),
    ],
    "receipt",
  );
  assert.equal(result.omitted, 2);
  assert.equal(result.observed_calls_found, 1);
  assert.deepEqual(witnesses(graph), before);
  for (const name of ["dropped", unique[0]!.name])
    assert.deepEqual(graph.query(name), { matches: [], truncated: true });
  assert.equal(
    graph.recordObservations([observation("later", [frame("third")])], "later")
      .retained,
    1,
  );
});
test("successive large collections remain queryable within the response budget", () => {
  const collection = (name: string) => {
    const frames = Array.from({ length: 64 }, (_, index) =>
      frame(`${name}-function-${index}`, `build:${name}`),
    );
    return Array.from({ length: 1000 }, (_, index) =>
      observation(`${name}-sample-${index}`, frames, {
        service: name,
        window: { start: "2026-01-01T00:00:00Z", end: "2026-01-01T00:01:00Z" },
      }),
    );
  };
  const first = collection("first-workload");
  const second = collection("second-workload");
  const graph = new EvidenceGraph();
  for (const [batch, receipt] of [
    [first, "receipt-first"],
    [second, "receipt-second"],
  ] as const) {
    const recorded = graph.recordObservations(batch, receipt);
    assert.equal(recorded.retained, 1000);
  }
  const summary = graph.query();
  assert("witnesses_found" in summary);
  assert.equal(summary.witnesses_found, 2000);
  bounded(summary);

  for (const [name, receipt] of [
    ["first-workload", "receipt-first"],
    ["second-workload", "receipt-second"],
  ] as const) {
    const node = graph.query(`${name}-function-63`);
    assert("node" in node && "witnesses" in node && node.witnesses.length);
    assert.equal(node.witnesses_found, 1000);
    assert.equal(node.witnesses[0]!.native_id, `${name}-sample-0`);
    const calls = graph.query(node.node.id, { witness: node.witnesses[0]!.id });
    assert("observed_calls" in calls && calls.observed_calls?.length);
    assert.equal(calls.observed_calls[0]!.to.name, `${name}-function-63`);
    assert(
      calls.observed_calls[0]!.receiptSelections.some(
        (selection) =>
          selection.receiptId === receipt &&
          JSON.stringify(selection.record) ===
            JSON.stringify(["observations", 0, "frames", 63]),
      ),
    );
    for (const result of [node, calls]) bounded(result);
  }
});

test("large graph replies preserve counts and exact citations within the byte budget", () => {
  const graph = new EvidenceGraph();
  const frames = [frame("hub")];
  for (let i = 0; i < 130; i++)
    frames.push(frame(`callee-${i}-${"x".repeat(300)}`), frame("hub"));
  graph.recordObservations(
    [observation("many-calls", frames)],
    "receipt-large-graph",
  );
  const witness = witnesses(graph)[0]!;
  const result = graph.query("hub", { witness: witness.id });
  assert("observed_calls" in result && result.observed_calls);
  assert.equal(result.observed_calls_found, 260);
  assert.equal(result.truncated, true);
  bounded(result);
  assert(
    result.observed_calls.length > 0 && result.observed_calls.length <= 128,
  );
  for (const call of result.observed_calls) {
    assert.deepEqual(
      call.receiptSelections.slice(0, witness.receiptSelections.length),
      witness.receiptSelections,
    );
    assert.deepEqual(
      call.receiptSelections
        .slice(witness.receiptSelections.length)
        .map(({ record }) => record),
      call.positions.flatMap((position) => [
        ["observations", 0, "frames", position],
        ["observations", 0, "frames", position + 1],
      ]),
    );
  }
  const full = graph.query(undefined, { witness: witness.id });
  assert("frames" in full && full.frames);
  assert.equal(full.witness.frame_count, 261);
  assert(full.frames.length <= 128);
  assert.equal(full.truncated, true);
  bounded(full);
});

test("oversized witness scope is explicitly omitted without clipping its receipt", () => {
  const graph = new EvidenceGraph();
  graph.recordObservations(
    [
      observation("wide", [frame("a")], {
        detail: "例".repeat(20_000),
        receiptSelections: null,
      }),
    ],
    "receipt-wide",
  );
  const result = graph.query();
  assert("witnesses" in result && result.witnesses);
  assert.equal(result.witnesses_found, 1);
  assert.equal(result.truncated, true);
  assert(result.response_omitted_fields);
  bounded(result);
  assert.deepEqual(result.witnesses[0]!.receiptSelections, [
    ...["id", "kind", "scope"].map((field) => ({
      receiptId: "receipt-wide",
      textBlock: 0,
      record: ["observations", 0, field],
    })),
    { receiptId: "receipt-wide", textBlock: 0, record: ["frame_order"] },
  ]);
});

test("a response omits an oversized citation intact and reports the omission", () => {
  const source = "x".repeat(MAX_GRAPH_RESPONSE_BYTES);
  const oversized = { receiptId: "first", textBlock: null, record: [source] };
  const input = { evidence: [{ source, receiptSelections: [oversized] }] };
  const view = boundGraphResponse(input);
  bounded(view);
  assert.equal(view.truncated, true);
  assert.equal(view.response_omitted_items, 1);
  assert.equal(view.response_omitted_fields, 1);
  assert.deepEqual(view.evidence[0].omitted_fields, ["source"]);
  assert.deepEqual(view.evidence[0].receiptSelections, []);
  assert.equal(input.evidence[0].source, source);
  assert.deepEqual(input.evidence[0].receiptSelections, [oversized]);
});
