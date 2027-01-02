// Opt-in scale acceptance. This uses the real Git snapshotter, board,
// snapshot MCP tools, Codex adapter and evidence checks with a deterministic executor.
import { equal, ok } from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { CallToolResultSchema } from "@modelcontextprotocol/sdk/types.js";
import {
  openLocalBoard,
  runCodexTicket,
  type StructuredReviewExecutor,
} from "../../src/kanban/index.ts";
import { startStandalone } from "../../src/kanban/standalone.ts";
import {
  inventory,
  reconcile,
  stages,
  start,
  type Inventory,
} from "../../src/kanban/thorough/engine.ts";
import { discovery, threat } from "../../src/kanban/thorough/schemas.ts";
import { openSnapshot } from "../../src/kanban/thorough/snapshot-reader.ts";

// Exercise the final partial seed batch as well as full batches.
const total = 160_001;
const fileReviews = 23;
function path(i: number) {
  return (
    "src/" + String(Math.floor(i / 1000)).padStart(3, "0") + "/p" + i + ".ts"
  );
}
function line(i: number) {
  return "export function port" + i + "() { return " + (i % 65536) + "; }\n";
}
const dir = await mkdtemp(join(tmpdir(), "thorough-scale-"));
const repo = join(dir, "target"),
  dataDir = join(dir, "state"),
  reader = new Client({ name: "scale", version: "1" });
let connection = openLocalBoard({ dataDir }),
  snapshot: Awaited<ReturnType<typeof openSnapshot>> | undefined,
  cleanup: Inventory | undefined;
try {
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  let input =
    "commit refs/heads/main\ncommitter Scale <scale@example.invalid> 1 +0000\ndata 4\nTest\n";
  for (let i = 0; i < total; i++)
    input +=
      "M 100644 inline " +
      path(i) +
      "\ndata " +
      line(i).length +
      "\n" +
      line(i);
  execFileSync("git", ["-C", repo, "fast-import", "--quiet"], {
    input: input + "\n",
  });
  input = "";
  console.time("inventory");
  const inv = (cleanup = await inventory({
    repo,
    commit: "HEAD",
    withReader: true,
  }));
  equal(inv.files.length, total);
  console.timeEnd("inventory");
  console.time("seed");
  const { boardId } = await start(connection, inv, { runId: "scale" });
  console.timeEnd("seed");
  const [clientEnd, serverEnd] = InMemoryTransport.createLinkedPair();
  snapshot = await openSnapshot(inv.workingDirectory);
  await snapshot.server().connect(serverEnd);
  await reader.connect(clientEnd);
  const prepare = stages(inv, {
    pluginRoot: resolve(import.meta.dirname, "../../.."),
  });
  const executor: StructuredReviewExecutor = {
    async review({ prompt, sourcePath }) {
      const { file } = JSON.parse(prompt.split("\n\n").at(-1)!);
      if (!file)
        return {
          finalResponse: JSON.stringify({
            markdown: "Each export returns a fixed port number.",
            evidence: [
              { path: path(0), start: 1, end: 1, quote: line(0).trim() },
            ],
          }),
        };
      const n = Number(file.path.match(/p(\d+)\.ts$/)[1]);
      const assessment =
        "Returns a constant. Accepts no input and performs no I/O.";
      ok(sourcePath);
      equal(sourcePath, path(n));
      const reply = await reader.callTool({
        name: "read_source",
        arguments: { path: sourcePath },
      });
      const [item] = CallToolResultSchema.parse(reply).content;
      ok(!reply.isError && item.type === "text");
      const { text, startByte, endByte, nextOffset } = JSON.parse(item.text);
      equal(nextOffset, null);
      equal(text, line(n));
      const sha256 = createHash("sha256").update(text).digest("hex");
      return {
        delivery: [{ startByte, endByte, sha256 }],
        finalResponse: JSON.stringify({
          path: file.path,
          blob: file.oid,
          sha256,
          assessment,
          functions: [
            {
              id: file.functions[0].id,
              quote: "return " + (n % 65536),
              assessment,
            },
          ],
          ranges: [{ start: 1, end: 1, sha256, assessment }],
          assumptions: [],
          suspicions: [],
          deferred: [],
        }),
      };
    },
  };
  console.time("budgeted reviews");
  for (const stage of [threat, ...Array<string>(fileReviews).fill(discovery)])
    ok(
      await runCodexTicket({
        stage,
        boardId,
        connection,
        executor,
        prepare: prepare[stage],
        signal: AbortSignal.timeout(60_000),
        worker: "scale",
        workingDirectory: inv.workingDirectory,
      }),
    );
  console.timeEnd("budgeted reviews");
  connection.close();
  connection = openLocalBoard({ dataDir });
  console.time("restart and replay");
  equal((await start(connection, inv, { runId: "scale" })).boardId, boardId);
  console.timeEnd("restart and replay");
  console.time("reconcile");
  const { complete, totals, issues } = await reconcile(
    connection,
    inv,
    boardId,
  );
  console.timeEnd("reconcile");
  console.log({ complete, totals, issues: issues.length });
  equal(issues.length, 0);
  equal(totals.files, total);
  equal(totals.functions, total);
  equal(totals.reviewed, fileReviews);
  equal(totals.reviewedFunctions, fileReviews);
  equal(totals.pending, total - fileReviews);
  equal(complete, false);

  connection.close();
  const token = randomUUID();
  const viewer = await startStandalone({
    data: dataDir,
    token,
    listen: "127.0.0.1:0",
    viewerToken: "",
  });
  try {
    const Authorization =
      "Basic " + Buffer.from("operator:" + token).toString("base64");
    console.time("authenticated board GET");
    const page = await fetch(viewer.url + "/boards/" + boardId, {
      headers: { Authorization },
    });
    const html = await page.text();
    console.timeEnd("authenticated board GET");
    console.log("Board HTML (bytes)", Buffer.byteLength(html));
    equal(page.status, 200);
    const column = html
      .split('data-stage="Source review"')[1]
      ?.split("</section>", 1)[0];
    ok(column);
    ok(column.includes(totals.pending.toLocaleString("en-US")));
    equal(column.match(/<article\b/g)?.length, 40);
  } finally {
    await viewer.close();
  }
  console.log(
    "Peak coordinator RSS (MiB)",
    process.resourceUsage().maxRSS / 1024,
  );
} finally {
  await reader.close();
  await snapshot?.close();
  connection.close();
  await cleanup?.dispose();
  await rm(dir, { recursive: true, force: true });
}
