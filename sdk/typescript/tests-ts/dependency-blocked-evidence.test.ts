import { expect, test } from "bun:test";
import {
  createDependencyBlockEvidence,
  dependencyAbortTool,
} from "../src/exploitability/analyzers/repository/blocked-evidence.js";
import { createDependencyCoordinatorSession } from "../src/exploitability/analyzers/repository/coordinator.js";
import { runReviewedDependencyCheck } from "../src/exploitability/analyzers/repository/check.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { execFileSync } from "node:child_process";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";

const startupRequest = (receiptId: string) => ({
  affectedScope: "Two selected releases",
  reason: "Both required release records are unavailable",
  unblockCondition: "Restore build inventory.",
  evidenceReferences: [receiptId],
});

test("aborting requires a failed receipt and all cited IDs must be known", () => {
  const block = createDependencyBlockEvidence(new Set(["builds"]), new Map());
  const id = block.failed(
    { server: "builds", tool: "lookup", arguments: {} },
    { error: "Unavailable" },
  )!;
  expect(block.verify(startupRequest(id), "root", [])).toMatchObject({
    evidenceReferences: [id],
    nativeThreadId: "root",
  });
  expect(() =>
    block.verify(
      { ...startupRequest(id), evidenceReferences: [id, "invented"] },
      "root",
      [],
    ),
  ).toThrow("Unknown saved evidence");
  expect(() =>
    block.verify({ ...startupRequest(id), evidenceReferences: [] }, "root", []),
  ).toThrow();
});

test("only the active root turn can block on a current required startup failure", () => {
  const block = createDependencyBlockEvidence(new Set(["builds"]), new Map());
  const optional = block.startup("builds", "failed", false, "Optional source")!;
  expect(() => block.verify(startupRequest(optional), "root", [])).toThrow(
    "failed lookup or required server startup",
  );
  const sent: Record<string, unknown>[] = [];
  let selected: string | undefined;
  const session = createDependencyCoordinatorSession(
    {
      async item() {},
      startup(name, status, error) {
        selected = block.startup(name, status, name === "builds", error);
      },
      abort: {
        ...dependencyAbortTool,
        call: (input, id) => block.verify(input, id, []),
      },
    },
    (r) => sent.push(r),
  );
  session.register("root");
  expect(session.abortTool).toMatchObject({
    type: "namespace",
    name: "codex_security_reports",
    tools: [{ name: "abort_codex_security_investigation" }],
  });
  const status = (name: string, s: string, threadId: string | null) =>
    session.receive({
      method: "mcpServer/startupStatus/updated",
      params: {
        name,
        status: s,
        threadId,
        error: "fixture service is offline",
      },
    });
  status("builds", "failed", "child");
  expect(selected).toBeUndefined();
  status("optional", "failed", "root");
  expect(selected).toBeUndefined();
  status("builds", "failed", "root");
  const original = selected!;
  const call = (threadId: string, turnId: string, receiptId: string) => {
    session.abortCall(
      {
        id: "rpc",
        method: "item/tool/call",
        params: {
          threadId,
          turnId,
          namespace: "codex_security_reports",
          tool: dependencyAbortTool.name,
          arguments: startupRequest(receiptId),
        },
      },
      "now",
    );
    return sent.at(-1)!["result"];
  };
  expect(call("child", "now", original)).toMatchObject({ success: false });
  expect(call("root", "old", original)).toMatchObject({ success: false });
  expect(call("root", "now", original)).toMatchObject({
    success: true,
    contentItems: [
      {
        type: "inputText",
        text: expect.stringContaining('"nativeThreadId":"root"'),
      },
    ],
  });
  session.receive({
    method: "turn/completed",
    params: { threadId: "root", turn: { id: "now", status: "failed" } },
  });
  expect(call("root", "now", selected!)).toMatchObject({ success: false });
  session.close();
});

test("a validated block stops the advisory even when the investigator returns a final answer", async () => {
  await using dir = await scopedTemporaryDirectory("dependency-blocked-");
  const git = (...args: string[]) =>
    execFileSync("git", args, { cwd: dir.path });
  git("init", "-q");
  await writeFile(
    join(dir.path, "package.json"),
    '{"name":"app","dependencies":{"codec":"1.0.0"}}',
  );
  git("add", ".");
  git(
    "-c",
    "user.name=Test",
    "-c",
    "user.email=t@example.invalid",
    "commit",
    "-qm",
    "fixture",
  );
  let calls = 0;
  const execution = runReviewedDependencyCheck(
    {
      directory: dir.path,
      subject: "CVE-2099-1000",
      signal: new AbortController().signal,
      evidenceSources: [
        { server: "builds", instructions: "Identify both releases." },
      ],
    },
    {
      lookupCve: async () => ({ cve: "CVE-2099-1000", advisories: [] }),
      runAgent: async (req) => {
        calls++;
        req.onEvidenceStartup!("builds", "failed", true, "Unreachable");
        const tools = await req.investigationTools!();
        const page = (await tools.call("read-evidence", {
          server: "builds",
        })) as { receipts: { id: string }[] };
        const id = page.receipts[0]!.id;
        const archive = (await tools.call("read-evidence", {
          id,
        })) as { text: string };
        expect(archive.text).toContain("Unreachable");
        expect(() =>
          req.abortInvestigation!(startupRequest("forged"), "root"),
        ).toThrow();
        expect(req.signal.aborted).toBe(false);
        req.abortInvestigation!(startupRequest(id), "root");
        expect(req.signal.aborted).toBe(true);
        return JSON.stringify({ uses: [], limitations: [] });
      },
    },
  );
  const result = await execution;
  expect(result.vulnerabilities[0]).toMatchObject({
    id: "CVE-2099-1000",
    status: "blocked",
    analyses: [
      {
        analyzer: "repository",
        audit: {
          block: {
            nativeThreadId: "root",
            retainedEvidence: { inventoryReceiptIds: [expect.any(String)] },
          },
        },
      },
    ],
  });
  expect(calls).toBe(1);
});
