import { expect, test } from "bun:test";
import { hash } from "node:crypto";
import { dependencyRecordHash } from "../src/validation/attempt-store.js";
import {
  createDependencyLinkedResourceCapture,
  type LinkedDependencyEvidence,
  type ResourceInvocation,
} from "../src/validation/linked-resources.js";

const primary = "sample://capture/first";
const next = "sample://capture/second";
const json = "application/json";
const plain = "text/plain";
const link = (uri: string, mimeType?: string) => ({
  type: "resource_link",
  name: "sample",
  uri,
  mimeType,
});
const lookup = { content: [link(primary)] };
const digest = (data: string | Buffer) => hash("sha256", data);

function receipt(
  result: Record<string, unknown>,
  server = "readings",
  tool = "lookup",
) {
  const record = { server, tool, arguments: {}, result };
  return { ...record, sha256: dependencyRecordHash(record) };
}

function capture() {
  const records: LinkedDependencyEvidence[] = [];
  const diagnostics: string[] = [];
  const linked = createDependencyLinkedResourceCapture({
    servers: {
      readings: {
        enabled_tools: ["lookup", "blocked", "read_mcp_resource"],
        disabled_tools: ["blocked"],
      },
      disabled: { enabled: false },
      noResources: { disabled_tools: ["read_mcp_resource"] },
    },
    onEvidence: (receipt) => {
      const { sha256, ...record } = receipt;
      expect(sha256).toBe(dependencyRecordHash(record));
      records.push(receipt);
    },
    onDiagnostic: (m) => diagnostics.push(m),
  });
  const follow = (
    origin: ReturnType<typeof receipt>,
    read: ResourceInvocation["read"],
  ) => linked(origin, { threadId: "root", callId: "lookup", read });
  return { records, diagnostics, follow, linked };
}

test("a JSON page links a binary receipt on the same server and a cycle closes after two reads", async () => {
  const { follow, records, diagnostics } = capture();
  const binaryDigest = digest(Buffer.from([255, 0, 127]));
  const text = JSON.stringify({
    label: "é",
    content: [
      link(primary),
      { ...link(next), _meta: { sha256: binaryDigest } },
    ],
    nextCursor: "opaque",
  });
  const first = receipt({
    content: [
      { type: "text", text: "See attached samples." },
      {
        ...link(primary),
        mimeType: "application/json",
        size: Buffer.byteLength(text),
      },
    ],
  });
  const calls: string[][] = [];
  await follow(first, async (server, uri) => {
    calls.push([server, uri]);
    return {
      contents: [uri === primary ? { uri, text } : { uri, blob: "/wB/" }],
    };
  });
  expect(calls).toEqual([
    ["readings", primary],
    ["readings", next],
  ]);
  expect(records).toMatchObject([
    { linkedFrom: first.sha256, contentSha256: [digest(text)] },
    {
      tool: "read_mcp_resource",
      arguments: { server: "readings", uri: next },
      result: { contents: [{ blob: "/wB/" }] },
      linkedFrom: records[0]!.sha256,
      contentSha256: [binaryDigest],
    },
  ]);
  expect(diagnostics).toEqual([]);
});

const format = "codex-security-graph-evidence/v1";
const graph = JSON.stringify({
  format,
  frame_order: "root_first",
  observations: [],
});
const descriptor = (uri: string, text = graph) => ({
  graph_evidence: { format, uri, sha256: digest(text) },
});
const asText = (data: unknown) => ({
  type: "text",
  text: JSON.stringify(data),
});

test("only the selected tool's authentic, typed advertisements authorize a read", async () => {
  const { follow, records, diagnostics } = capture();
  const calls: string[] = [];
  const ref = descriptor(next);
  const read = async (_server: string, uri: string) => {
    calls.push(uri);
    const text = JSON.stringify({
      nextCursor: "sensitive",
      entries: [link(next)],
      url: next,
    });
    return { contents: [{ uri, mimeType: "application/json", text }] };
  };
  for (const source of [
    receipt(lookup, "other"),
    receipt(lookup, "disabled"),
    receipt(lookup, "noResources"),
    receipt(lookup, "readings", "ignored"),
    receipt(lookup, "readings", "blocked"),
    receipt(lookup, "readings", "read_mcp_resource"),
    receipt({ ...lookup, isError: true }),
    receipt({ structuredContent: null, structured_content: ref }),
    { ...receipt(lookup), sha256: "edited" },
    receipt({
      ...ref,
      structuredContent: { nested: ref },
      content: [asText(link(next)), { ...asText(ref), type: "image" }],
    }),
  ])
    await follow(source, read);
  expect(calls).toEqual([]);
  await follow(receipt(lookup), read);
  expect(calls).toEqual([primary]);
  expect(records).toHaveLength(1);
  expect(diagnostics).toEqual([]);
});

test("denies mismatched identities, forged integrity metadata and malformed encoding", async () => {
  const part = { uri: primary, text: "ok" };
  const valid = { contents: [part] };
  for (const response of [
    { ...valid, server: "other" },
    { ...valid, originCallId: "other" },
    { contents: [part, { uri: next, text: "" }] },
    { contents: [{ ...part, size: 1 }] },
    { contents: [{ ...part, _meta: { sha256: digest("no") } }] },
    { contents: [{ uri: primary, blob: "b2s=?" }] },
  ]) {
    const { follow, records, diagnostics } = capture();
    await follow(receipt(lookup), async () => response);
    expect(records, JSON.stringify(response)).toEqual([]);
    expect(diagnostics).toEqual([
      expect.stringContaining("Coverage is incomplete"),
    ]);
  }
});

test("a failed read can retry and the warning excludes private server text", async () => {
  const { follow, records, diagnostics } = capture();
  const source = receipt({
    content: [{ ...link(primary), _meta: { sha256: digest("original") } }],
  });
  await follow(source, async () => {
    throw new Error("confidential");
  });
  await follow(source, async () => ({
    contents: [{ uri: primary, text: "confidential" }],
  }));
  await follow(source, async () => ({
    contents: [{ uri: primary, text: "original" }],
  }));
  expect(diagnostics).toHaveLength(2);
  expect(diagnostics.join()).not.toContain("confidential");
  expect(records).toMatchObject([
    { result: { contents: [{ text: "original" }] } },
  ]);
});

test("the host caps automatic links and skips reads larger than its byte budget", async () => {
  const { follow, records, diagnostics } = capture();
  const links = Array.from({ length: 33 }, (_, i) => link("sample://" + i));
  const content = [{ ...link(primary), size: 2 ** 32 }, ...links];
  const calls: string[] = [];
  await follow(receipt({ content }), async (_server, uri) => {
    calls.push(uri);
    return { contents: [{ uri, text: "ok" }] };
  });
  expect(calls).toEqual(links.slice(0, 31).map((l) => l.uri));
  expect(records).toHaveLength(31);
  expect(diagnostics).toEqual([expect.stringMatching(/budget.*incomplete/i)]);
});

test("rejected native metadata consumes the remaining budget and preserves earlier pages", async () => {
  const { follow, records, diagnostics } = capture();
  const calls: string[] = [];
  const content = [link(primary), link(next), link("sample://unread")];
  await follow(receipt({ content }), async (_server, uri) => {
    calls.push(uri);
    return uri === primary
      ? { contents: [{ uri, text: "x".repeat(1024) }] }
      : {
          server: "other",
          _meta: { padding: "x".repeat(32 * 1024 * 1024 - 512) },
        };
  });
  expect(calls).toEqual([primary, next]);
  expect(records).toMatchObject([{ arguments: { uri: primary } }]);
  expect(diagnostics).toEqual([expect.stringMatching(/budget.*incomplete/i)]);
});

test("three advertisements for one large graph produce one complete receipt", async () => {
  const { follow, records, diagnostics } = capture();
  const text = JSON.stringify({
    format,
    frame_order: "root_first",
    observations: [
      {
        kind: "sampled_stack",
        id: "sample",
        scope: {},
        frames: [{ kind: "function", name: "x".repeat(1_000_000) }],
      },
    ],
  });
  const ref = descriptor(primary, text);
  const source = receipt({
    structuredContent: ref,
    content: [link(primary), asText(ref)],
  });
  let reads = 0;
  const read = async () => {
    reads++;
    return { contents: [{ uri: primary, text }] };
  };
  await Promise.all([follow(source, read), follow(source, read)]);
  await follow(source, read);
  expect(reads).toBe(1);
  expect(records).toMatchObject([
    { contentSha256: [digest(text)], result: { contents: [{ text }] } },
  ]);
  expect(diagnostics).toEqual([]);
});

test("a snake-case descriptor on a page and a JSON text descriptor both select the pinned graph", async () => {
  for (const page of [
    { structured_content: descriptor(next) },
    { content: [asText(descriptor(next))] },
  ]) {
    const { follow, records, diagnostics } = capture();
    await follow(receipt(lookup), async (_server, uri) => ({
      contents: [
        {
          uri,
          mimeType: "application/json",
          text:
            uri === primary
              ? JSON.stringify({ ...page, nextCursor: "opaque" })
              : graph,
        },
      ],
    }));
    expect(records).toMatchObject([
      { arguments: { uri: primary } },
      { arguments: { uri: next } },
    ]);
    expect(records[1]!.linkedFrom).toBe(records[0]!.sha256);
    expect(diagnostics).toEqual([]);
  }
});

test("malformed or conflicting graph references fail before reading", async () => {
  const ref = descriptor(primary);
  const { follow, records, diagnostics } = capture();
  const invalid = [
    { format: "old" },
    { sha256: "oops" },
    { sha256: undefined },
    { uri: "" },
  ].map((change) => ({
    structuredContent: { graph_evidence: { ...ref.graph_evidence, ...change } },
  }));
  const conflict = {
    structuredContent: ref,
    content: [{ ...link(primary), _meta: { sha256: digest("other") } }],
  };
  let reads = 0;
  for (const result of [...invalid, conflict])
    await follow(receipt(result), async () => {
      reads++;
    });
  expect(reads).toBe(0);
  expect(records).toEqual([]);
  expect(diagnostics).toHaveLength(5);
});

test("a graph pin restricts an earlier plain link to one exact, complete graph text", async () => {
  const part = { uri: primary, text: graph };
  for (const [advertised, contents] of [
    [graph, [{ ...part, text: graph + " " }]],
    [graph, [{ ...part, _meta: { truncated: true } }]],
    [graph, [part, { ...part, text: "" }]],
    [graph, [{ uri: primary, blob: Buffer.from(graph).toString("base64") }]],
    ["{}", [{ ...part, text: "{}" }]],
  ] as const) {
    const { follow, records, diagnostics } = capture();
    const source = receipt({
      content: [link(primary), asText(descriptor(primary, advertised))],
    });
    await follow(source, async () => ({ contents }));
    expect(records, JSON.stringify(contents)).toEqual([]);
    expect(diagnostics).toEqual([
      expect.stringContaining("Coverage is incomplete"),
    ]);
  }
});

test("repeated delivery shares a read only within the same thread and call", async () => {
  const { linked, records } = capture();
  const calls: string[] = [];
  const attempt = (threadId: string, callId: string) =>
    linked(receipt(lookup), {
      threadId,
      callId,
      async read() {
        calls.push(threadId + "/" + callId);
        return { contents: [{ uri: primary, text: threadId }] };
      },
    });
  await Promise.all([
    attempt("a", "1"),
    attempt("a", "1"),
    attempt("b", "1"),
    attempt("a", "2"),
  ]);
  await attempt("b", "1");
  expect(calls.sort()).toEqual(["a/1", "a/2", "b/1"]);
  expect(new Set(records.map((r) => r.sha256)).size).toBe(3);
  for (const row of records)
    expect(row.result["contents"]).toEqual([
      { uri: primary, text: row.originThreadId },
    ]);
  expect(
    records.map((r) => r.originThreadId + "/" + r.originCallId).sort(),
  ).toEqual(calls);
});

test("a late graph pin withholds invalid snapshots and their descendants until a valid retry", async () => {
  const { follow, records, diagnostics } = capture();
  const child = "sample://capture/child";
  const first = receipt({
    content: [link(primary, json), link(next, json)],
  });
  const reads: string[] = [];
  const load = (snapshot: string, pin = snapshot) =>
    follow(first, async (_server, uri) => {
      reads.push(uri);
      const text =
        uri === next ? JSON.stringify(descriptor(primary, pin)) : snapshot;
      return { contents: [{ uri, text }] };
    });
  const published = () => records.map((row) => row.arguments);
  const main = { server: "readings", uri: primary };
  const page = { server: "readings", uri: next };

  await load(graph + " ", graph);
  await load(JSON.stringify({ content: [link(child)] }));
  expect(published()).toEqual([page, page]);
  await load(graph);
  await load("already captured");
  expect(published()).toEqual([page, page, main, page]);
  expect(reads.filter((uri) => uri === primary)).toHaveLength(3);
  expect(diagnostics).toEqual([
    expect.stringContaining("Coverage is incomplete"),
    expect.stringContaining("Coverage is incomplete"),
  ]);
  expect(records[2]!.result).toEqual({
    contents: [{ uri: primary, text: graph }],
  });
});

function expectChain(
  origin: string,
  records: LinkedDependencyEvidence[],
  path: string[],
) {
  expect(records.map((r) => r.arguments)).toEqual(
    path.map((uri) => ({ server: "readings", uri })),
  );
  expect(records.map((r) => r.linkedFrom)).toEqual([
    origin,
    ...records.slice(0, -1).map((r) => r.sha256),
  ]);
}

const leaf = "sample://capture/leaf";
function page(
  mimeType: string | undefined,
  target: ReturnType<typeof link>,
  metadata = {},
) {
  return { mimeType, text: JSON.stringify({ ...metadata, content: [target] }) };
}

async function capturePages(
  content: ReturnType<typeof link>[],
  pages: Record<string, { text: string }[]>,
) {
  const { follow, records, diagnostics } = capture();
  const origin = receipt({ content });
  const reads: string[] = [];
  await follow(origin, async (_server, uri) => {
    reads.push(uri);
    return { contents: pages[uri]!.map((part) => ({ uri, ...part })) };
  });
  return { origin, records, diagnostics, reads };
}

test("a disqualified page cannot send a new read that invalidates a surviving sibling", async () => {
  const { origin, records, reads, diagnostics } = await capturePages(
    [link(primary, json), link(next, json)],
    {
      [primary]: [page(json, link(leaf))],
      [next]: [asText(descriptor(primary))],
      [leaf]: [page(json, link(next), descriptor(next))],
    },
  );
  expect(reads).toEqual([primary, next]);
  expect(diagnostics).toHaveLength(1);
  expectChain(origin.sha256, records, [next]);
});

test("conflicting checksums from two surviving parents reject just the shared link", async () => {
  const { origin, records, reads, diagnostics } = await capturePages(
    [link(primary, json), link(next, json)],
    {
      [primary]: [asText(descriptor(leaf))],
      [next]: [asText(descriptor(leaf, graph + " "))],
      [leaf]: [{ text: graph }],
    },
  );
  expect(reads).toEqual([primary, next]);
  expect(diagnostics).toHaveLength(1);
  expect(records.map((r) => r.linkedFrom)).toEqual([
    origin.sha256,
    origin.sha256,
  ]);
});

test("a later independent parent can authorize a skipped read", async () => {
  const parent = "sample://capture/parent";
  const { origin, records, reads, diagnostics } = await capturePages(
    [link(primary, json), link(next, json)],
    {
      [primary]: [page(json, link(leaf))],
      [next]: [page(json, link(parent), descriptor(primary))],
      [parent]: [page(json, link(leaf))],
      [leaf]: [{ text: "evidence" }],
    },
  );
  expect(reads).toEqual([primary, next, parent, leaf]);
  expect(diagnostics).toHaveLength(1);
  expectChain(origin.sha256, records, [next, parent, leaf]);
});

test.each([
  [json, plain, undefined, false],
  [plain, json, undefined, true],
  [json, plain, json, true],
  [plain, json, plain, false],
] as const)(
  "rebinds a shared page from %s to %s with part MIME %p",
  async (rejected, surviving, mimeType, publishesLeaf) => {
    const parent = "sample://capture/parent";
    const shared = "sample://capture/shared";
    const { origin, records, diagnostics, reads } = await capturePages(
      [link(primary), link(next)],
      {
        [primary]: [page(json, link(shared, rejected))],
        [next]: [page(json, link(parent))],
        [shared]: [page(mimeType, link(leaf))],
        [parent]: [page(json, link(shared, surviving), descriptor(primary))],
        [leaf]: [page(json, link(shared))],
      },
    );
    const expectedReads = [primary, next, shared, parent];
    if (publishesLeaf) expectedReads.push(leaf);
    expect(reads).toEqual(expectedReads);
    expect(diagnostics).toHaveLength(1);
    const expected = [next, parent, shared];
    if (publishesLeaf) expected.push(leaf);
    expectChain(origin.sha256, records, expected);
  },
);

test.each([false, true])(
  "binds an untyped page's descendants through its JSON advertisement (cycle: %p)",
  async (cycle) => {
    const sibling = "sample://capture/sibling";
    const roots = [link(primary, plain)];
    if (!cycle) roots.push(link(next, json));
    const { origin, records, diagnostics, reads } = await capturePages(roots, {
      [primary]: [
        page(undefined, link(leaf)),
        page(json, cycle ? link(next, json) : link(sibling)),
      ],
      [next]: [page(undefined, link(primary, json))],
      [leaf]: [{ text: "evidence" }],
      [sibling]: [{ text: "sibling" }],
    });
    expect(reads).toEqual(
      cycle ? [primary, next, leaf] : [primary, next, sibling, leaf],
    );
    expect(diagnostics).toEqual([]);
    const path = [next, primary, leaf];
    if (cycle) path.unshift(primary);
    else
      expect(records.pop()).toMatchObject({
        arguments: { uri: sibling },
        linkedFrom: records[1]!.sha256,
      });
    expectChain(origin.sha256, records, path);
  },
);
