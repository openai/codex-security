import { test } from "bun:test";
import { runMcpTests } from "./support/mcp-tests.js";

// Always keep this file in the same shard for local replay and JUnit reporting.
const it = test.skipIf(
  process.platform === "linux" &&
    process.env["CODEX_SECURITY_TEST_MCP_WORKERS_SEPARATE"] === "true",
);

for (const boundary of [
  "lifecycle",
  "runtime settings",
  "executable selection",
  "diagnostics",
]) {
  it(`Deep worker ${boundary} at the child-process boundary`, async () => {
    // Keep each portable boundary in the SDK's macOS and Windows test shards.
    await runMcpTests(
      "test_deep_scan_executor.ts",
      110_000,
      "Deep worker " + boundary,
    );
  }, 120_000);
}

it("preserves worker error classification, parent sandbox denials and workbench subprocess deadlines", async () => {
  for (const file of [
    "test_deep_scan_errors.ts",
    "test_deep_scan_parent_sandbox.ts",
    "test_workbench_timeouts.ts",
  ]) {
    await runMcpTests(file, 30_000);
  }
}, 30_000);
