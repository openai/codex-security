import { mkdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, test } from "bun:test";
import {
  isMissingWorkerResult,
  standardScanCompletionContinuation,
} from "../../../plugins/codex-security/mcp-app/src/deep-scan/worker-recovery.js";
import { startRpc } from "../scripts/fixtures/package-rpc.mjs";
import { createTemporaryDirectories } from "./support/temporary-directories.js";
import { PLUGIN_ROOT } from "./plugin-root.js";

const directories = createTemporaryDirectories(true);
afterEach(directories.cleanup);

test("advertises the packaged Standard worker tool contract", async () => {
  const root = await directories.create("codex-security-deep-tools-");
  const artifacts = join(root, "worker");
  await mkdir(artifacts);
  const client = await startRpc(
    Bun.which("node")!,
    [join(PLUGIN_ROOT, "mcp", "server.mjs"), "--artifact-writer", "--stdio"],
    {
      env: {
        ...process.env,
        CODEX_SECURITY_PLUGIN_ROOT: PLUGIN_ROOT,
        CODEX_SECURITY_SCAN_ID: "test-scan",
        CODEX_SECURITY_REPO_ROOT: root,
        CODEX_SECURITY_ARTIFACT_ROOT: artifacts,
        CODEX_SECURITY_ARTIFACT_LAYOUT: "worker",
      },
    },
  );
  try {
    const { tools } = (await client.request("tools/list")) as {
      tools: Array<{
        name: string;
        inputSchema: { properties: Record<string, unknown> };
      }>;
    };
    expect(tools.map((tool) => tool.name)).toEqual([
      "record_codex_security_scan_draft",
    ]);
    for (const tool of tools)
      expect(`mcp__cs_artifacts__${tool.name}`.length).toBeLessThanOrEqual(64);
    const [record] = tools;
    expect(record?.inputSchema.properties).toHaveProperty("findings");
    expect(record?.inputSchema.properties).toHaveProperty("scope");
    expect(record?.inputSchema.properties).toHaveProperty("reviewState");
  } finally {
    await client.close();
  }
  expect(client.child.exitCode).toBe(0);
});

test("resumes only when the exact Standard worker result is missing", () => {
  const artifactDirectory = join(tmpdir(), "codex-security-worker-artifacts");
  const missingResult = Object.assign(new Error("result missing"), {
    code: "ENOENT",
    path: join(artifactDirectory, "result.json"),
  });
  const diagnosedMissingResult = Object.assign(
    new Error("artifact tool failed", { cause: missingResult }),
    { code: "artifact_tool_failed" },
  );

  expect(isMissingWorkerResult(missingResult, artifactDirectory)).toBe(true);
  expect(isMissingWorkerResult(diagnosedMissingResult, artifactDirectory)).toBe(
    true,
  );
  expect(
    isMissingWorkerResult(
      Object.assign(new Error("different artifact missing"), {
        code: "ENOENT",
        path: join(artifactDirectory, "candidates.jsonl"),
      }),
      artifactDirectory,
    ),
  ).toBe(false);
  expect(
    isMissingWorkerResult(
      Object.assign(new Error("result cannot be read"), {
        code: "EACCES",
        path: join(artifactDirectory, "result.json"),
      }),
      artifactDirectory,
    ),
  ).toBe(false);

  expect(standardScanCompletionContinuation(1)).toContain(
    "record_codex_security_scan_draft",
  );
  expect(standardScanCompletionContinuation(1)).toMatch(
    /retry.*until it succeeds/iu,
  );
  expect(standardScanCompletionContinuation(1)).toContain("complete:false");
});
