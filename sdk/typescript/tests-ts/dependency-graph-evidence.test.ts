import { expect, test } from "bun:test";
import {
  createDependencyGraphEvidenceTools,
  graphChangeSchema,
  type DependencyEvidenceGraph,
} from "../src/validation/graph-evidence.js";
import type { DependencyEvidenceRecord } from "../src/validation/evidence-sources.js";

function tools(entries?: DependencyEvidenceRecord[]) {
  const graph: DependencyEvidenceGraph = {
    tools: [],
    call: async (name, input) => ({ name, input }),
    recordCatalogResolution: (answer) => answer,
    recordObservations: (observations, id, path, block) => ({
      observations,
      id,
      path,
      block,
    }),
  };
  return Object.fromEntries(
    createDependencyGraphEvidenceTools(
      graph,
      entries && ((id) => entries.find((r) => r.sha256 === id)),
    ).map((tool) => [tool.name, tool.run]),
  );
}

test("saved rule executions must include replayable configuration", () => {
  const saved = (config?: unknown) => ({
    trace: [
      { scopes: [{ evidence: [], ruleExecution: { id: "run", config } }] },
      false,
    ],
  });
  expect(graphChangeSchema.validate(saved())).toBe(false);
  expect(graphChangeSchema.validate(saved({ rules: [null] }))).toBe(false);
  const change = saved({
    rules: [{ id: "rule", engine: "custom" }],
    extra: true,
  });
  expect(graphChangeSchema.parse(change)).toMatchObject(change);
});

const resolve = "resolve-services";

test("without external sources the investigator can still search local project references", async () => {
  const local = tools();
  expect(local["ingest-graph-evidence"]).toBeUndefined();
  const input = { project: "jobs" };
  expect(await local[resolve]!(input)).toEqual({ name: resolve, input });
});

test("only a cited declaration can settle a catalog lookup; observed rows survive uncertainty", async () => {
  const row = { id: 93, name: "mailer", full: true };
  const make = (data: object): DependencyEvidenceRecord => ({
    sha256: "receipt",
    server: "service-registry",
    tool: "list",
    arguments: { project: "jobs", token: "do-not-forward" },
    result: { structuredContent: { data } },
  });
  const input = {
    path: "jobs/send.js",
    project: "jobs",
    lookups: [
      {
        receiptId: "receipt",
        textBlock: null,
        target: ["project"],
        records: ["data", "services"],
        id: ["id"],
        name: ["name"],
      },
    ],
  };
  const lookup = (data: object, page = {}, envelope = {}) =>
    tools([
      {
        ...make(data),
        result: { ...envelope, structuredContent: { data, ...page } },
      },
    ])[resolve]!(input);
  const complete = { coverage: { complete: true } };
  const empty = { services: [] };
  const match = { services: [row] };
  expect(await lookup(empty, complete)).toMatchObject({
    complete: true,
    services: [],
    receiptSelections: [
      { record: ["data", "services"] },
      { record: ["coverage", "complete"] },
    ],
  });
  for await (const result of [
    lookup(match, { coverage: { complete: false } }),
    lookup({ ...match, hasMore: true }, complete),
    lookup(match, complete, { nextCursor: "page-2" }),
  ]) {
    expect(result).toMatchObject({
      complete: false,
      services: [
        {
          scope: "service-registry:93",
          name: "mailer",
          receiptSelections: [{ record: ["data", "services", 0] }],
        },
      ],
    });
  }
  for (const page of [
    {},
    { coverage: { complete: false } },
    { coverage: { complete: true, truncated: true } },
    { ...complete, truncated: true },
    { ...complete, hasMore: true },
    { ...complete, nextCursor: "page-2" },
  ])
    expect(await lookup(empty, page)).toMatchObject({
      complete: false,
      services: [],
    });
  expect(
    await lookup(empty, { ...complete, nextCursor: null, hasMore: false }),
  ).toMatchObject({ complete: true });
  const linked = {
    ...make({ services: [], everyPageRead: true }),
    tool: "read_mcp_resource",
  };
  expect(await tools([linked])[resolve]!(input)).toMatchObject({
    complete: false,
  });
  const wrong = { ...make({ services: [] }), arguments: { project: "other" } };
  await expect(tools([wrong])[resolve]!(input)).rejects.toThrow(
    /file or its project/,
  );
  const imported = tools([
    {
      ...make({ services: [row] }),
      arguments: {
        arguments: { project: "jobs", file: "unrelated.js" },
        provenance: "caller_imported",
        verification: "unverified",
      },
    },
  ])[resolve]!;
  const select = (target: string[]) =>
    imported({ ...input, lookups: [{ ...input.lookups[0], target }] });
  expect(await select(["project"])).toMatchObject({
    services: [{ name: "mailer" }],
  });
  expect(await select(["arguments", "project"])).toEqual(await imported(input));
  await expect(select(["file"])).rejects.toThrow(/file or its project/);
});

test("keeps the exact text block and offset path of the original sampled resource", () => {
  const witness = {
    kind: "sampled_stack",
    id: "request",
    scope: { build: "v1" },
    frames: [
      { kind: "symbol", name: "entry" },
      { kind: "symbol", name: "decode" },
    ],
  };
  const packet = {
    format: "codex-security-graph-evidence/v1",
    frame_order: "root_first",
    observations: [witness],
  };
  const sample = (value: unknown) =>
    tools([
      {
        sha256: "capture",
        server: "sampler",
        tool: "read_mcp_resource",
        arguments: { uri: "example://sample" },
        result: {
          contents: [
            { text: "unrelated" },
            { text: JSON.stringify({ sample: value }) },
          ],
        },
      },
    ]);
  const args = { receiptId: "capture", textBlock: 1, document: ["sample"] };
  const ingest = (value: unknown) =>
    sample(value)["ingest-graph-evidence"]!(args);
  expect(ingest(packet)).toEqual({
    id: "capture",
    path: ["sample", "observations"],
    block: 1,
    observations: [witness],
  });
  for (const metadata of [
    { join_basis: "inferred_creator_code" },
    { instance_correlation_verified: false },
    { scope: { query: { kind: "async_parent" } } },
  ])
    expect(() => ingest({ ...packet, metadata })).toThrow(
      /inferred graph join/i,
    );
  expect(() => ingest({ ...packet, frame_order: "leaf_first" })).toThrow();
});
