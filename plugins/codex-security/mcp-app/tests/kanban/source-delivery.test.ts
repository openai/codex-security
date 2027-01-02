import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { z } from "zod";
import type * as Policy from "../../src/deep-scan/review-policy.ts";
import { Evidence } from "../../src/kanban/thorough/evidence.ts";
import { importSource } from "../import-module.ts";
import { connect, serveSnapshot } from "./fixtures/snapshot-client.ts";
import { thoroughRepo } from "./fixtures/thorough-repo.ts";

const { SourceObservations }: typeof Policy = await importSource(
  "src/deep-scan/review-policy.ts",
);
const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const next = z.object({
  nextOffset: z.number().nullable(),
  sha256: z.string(),
  rangeSha256: z.string(),
});

test("copying a complete file’s hash from page one earns no coverage credit", async (t) => {
  // Every quote needed for the report is visible on page one.
  const quote = "return 1";
  const source = "export function one(){" + quote + "} // " + "📷".repeat(6000);
  const repo = await thoroughRepo(t, { "one.js": source, "empty.js": "" });
  const snapshot = await repo.snapshot({ withReader: true });
  const evidence = new Evidence(snapshot),
    entry = evidence.paths.get("one.js")!;
  const endpoint = await serveSnapshot(snapshot.workingDirectory);
  let reader;
  try {
    reader = await connect(endpoint);
    const { client } = reader;
    // Reproduce the SDK completion event around the reader's exact MCP content.
    async function completion(path: string, offset = 0) {
      const args = { path, offset },
        reply = await client.callTool({ name: "read_source", arguments: args });
      assert.ok(!reply.isError);
      const content = z
        .tuple([z.object({ type: z.literal("text"), text: z.string() })])
        .parse(reply.content);
      const event = {
        type: "item.completed",
        item: {
          type: "mcp_tool_call",
          id: "read-" + offset,
          server: "cs_source",
          tool: "read_source",
          status: "completed",
          arguments: args,
          result: { content, structured_content: null },
        },
      } as const;
      return { event, page: next.parse(JSON.parse(content[0].text)) };
    }

    const reads = new SourceObservations(entry.path);
    const first = await completion(entry.path);
    reads.observe(first.event);
    assert.ok(first.event.item.result.content[0].text.includes(quote));
    assert.ok(first.page.nextOffset);
    assert.equal(first.page.rangeSha256, sha(source));
    const assessment = "Returns a constant.";
    const report = {
      path: entry.path,
      blob: entry.oid,
      sha256: first.page.sha256,
      ranges: [
        { start: 1, end: 1, assessment, sha256: first.page.rangeSha256 },
      ],
      functions: [{ id: entry.functions[0].id, quote, assessment }],
      assessment,
      assumptions: [],
      suspicions: [],
      deferred: [],
    };
    const check = () =>
      evidence.review(entry, { ...report, delivery: reads.delivery });
    await assert.rejects(check(), /read all pages/);

    // Repeat the first page, skip the second, then read through EOF.
    reads.observe(first.event);
    const second = await completion(entry.path, first.page.nextOffset);
    let nextOffset = second.page.nextOffset;
    assert.ok(nextOffset);
    while (nextOffset !== null) {
      const result = await completion(entry.path, nextOffset);
      reads.observe(result.event);
      nextOffset = result.page.nextOffset;
    }
    await assert.rejects(check(), /read all pages/);

    // Only a successful read from the designated server fills the gap.
    reads.observe({
      ...second.event,
      item: { ...second.event.item, server: "elsewhere" },
    });
    reads.observe({
      ...second.event,
      item: { ...second.event.item, status: "failed" },
    });
    await assert.rejects(check(), /read all pages/);
    reads.observe(second.event);
    await check();

    const empty = evidence.paths.get("empty.js")!,
      emptyReads = new SourceObservations(empty.path);
    emptyReads.observe(first.event);
    const checkEmpty = () =>
      evidence.review(empty, {
        path: empty.path,
        blob: empty.oid,
        sha256: sha(""),
        assessment: "Empty file.",
        ranges: [],
        functions: [],
        assumptions: [],
        suspicions: [],
        deferred: [],
        delivery: emptyReads.delivery,
      });
    await assert.rejects(checkEmpty(), /read all pages/);
    emptyReads.observe((await completion(empty.path)).event);
    await checkEmpty();
  } finally {
    try {
      await reader?.client.close();
    } finally {
      await endpoint.close();
    }
  }
});
