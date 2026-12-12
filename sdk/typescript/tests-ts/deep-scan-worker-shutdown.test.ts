import { execFile } from "node:child_process";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { expect, test } from "bun:test";

const exec = promisify(execFile);
const suite = (name: string) =>
  fileURLToPath(
    new URL(
      "../../../plugins/codex-security/mcp-app/tests/" + name,
      import.meta.url,
    ),
  );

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
    const group = "Deep worker " + boundary;
    const { stdout, stderr } = await exec(
      "node",
      [
        "--experimental-strip-types",
        "--test-reporter=tap",
        "--test-name-pattern",
        "^" + group,
        suite("test_deep_scan_executor.ts"),
      ],
      { timeout: 110_000 },
    );
    expect(stdout, stderr).toMatch(
      new RegExp("^ok [0-9]+ - " + group + "\\r?$", "m"),
    );
    // The named parent can pass even when every child was skipped.
    const passes = stdout.match(/^# pass (\d+)/m);
    expect(Number(passes?.[1]), stdout + stderr).toBeGreaterThan(1);
  }, 120_000);
}

it("preserves worker error classification, parent sandbox denials and workbench subprocess deadlines", async () => {
  await exec("node", [
    "--experimental-strip-types",
    "--test",
    suite("test_deep_scan_errors.ts"),
    suite("test_deep_scan_parent_sandbox.ts"),
    suite("test_workbench_timeouts.ts"),
  ]);
}, 30_000);
