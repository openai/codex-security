import assert from "node:assert/strict";
import childProcess from "node:child_process";
import { syncBuiltinESMExports } from "node:module";
import { PassThrough } from "node:stream";
import { test } from "node:test";
import { promisify } from "node:util";
import type { WorkbenchFields } from "../src/workbench-arguments.ts";
import { importSource } from "./import-module.ts";

test("workbench timeouts account for target snapshots and retain helper diagnostics", async (t) => {
  let failure: Error = Object.assign(new Error("helper diagnostic"), {
    killed: true,
    signal: "SIGTERM",
    stderr: "",
  });
  let timeout: number | undefined;
  const launch = Object.assign(() => {}, {
    [promisify.custom]: (
      _node: string,
      _args: string[],
      options: { timeout?: number },
    ) => {
      timeout = options.timeout;
      return Object.assign(Promise.reject(failure), {
        child: { stdin: new PassThrough() },
      });
    },
  });
  const original = childProcess.execFile;
  childProcess.execFile = launch as unknown as typeof original;
  t.after(() => {
    childProcess.execFile = original;
    syncBuiltinESMExports();
  });
  syncBuiltinESMExports();
  const { runWorkbench, savedScanCommand } = await importSource(
    "src/workbench-client.ts",
    {
      define: { __dirname: JSON.stringify(import.meta.dirname) },
    },
  );

  async function check(
    seconds: number,
    command: string,
    args: string[] | WorkbenchFields = [],
  ) {
    const result = Array.isArray(args)
      ? runWorkbench([command, ...args])
      : savedScanCommand(command, args);
    await assert.rejects(result, {
      message: `Codex Security workbench ${command} timed out after ${seconds} seconds: helper diagnostic`,
      cause: failure,
    });
    assert.equal(timeout, seconds * 1000, command);
  }

  const begin = "begin-deep-scan";
  await check(3600, begin, { targetPath: "project" });
  await check(3600, begin, ["--target-path", "project"]);
  await check(3600, begin, ["--target-path=-project"]);
  await check(300, begin, { scanId: "existing", targetPath: undefined });
  await check(300, begin, ["--scan-id", "existing"]);
  await check(300, "mark-handoff-delivered", { returnContext: true });
  await check(300, "mark-handoff-delivered", ["--return-context"]);
  for (const command of [
    "cancel-scan",
    "fail-scan",
    "preserve-scan-results",
    "complete-scan",
    "finding-issues",
    "start-prompt-only-scan",
    "start-scan",
    "get-scan",
  ])
    await check(300, command);
  await check(30, "inspect-target");
  await check(30, "mark-handoff-delivered");

  failure = Object.assign(new Error("buffer too large"), {
    killed: true,
    code: "ERR_CHILD_PROCESS_STDIO_MAXBUFFER",
  });
  await assert.rejects(
    runWorkbench(["cancel-scan"]),
    (error: unknown) => error === failure,
  );
});
