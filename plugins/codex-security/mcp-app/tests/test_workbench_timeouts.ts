import assert from "node:assert/strict";
import childProcess from "node:child_process";
import { syncBuiltinESMExports } from "node:module";
import { PassThrough } from "node:stream";
import { test } from "node:test";
import { promisify } from "node:util";
import { importSource } from "./import-module.ts";

test("workbench publication gets five minutes and timeout errors retain the helper diagnostic", async (t) => {
  let failure: Error = Object.assign(new Error("helper diagnostic"), {
    killed: true,
    signal: "SIGTERM",
    stderr: "",
  });
  let timeout: number | undefined;
  let spawned = true;
  const launch = Object.assign(() => {}, {
    [promisify.custom]: (
      _node: string,
      _args: string[],
      options: { timeout?: number },
    ) => {
      timeout = options.timeout;
      return Object.assign(Promise.reject(failure), {
        child: { stdin: spawned ? new PassThrough() : undefined },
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
  const { runWorkbench } = await importSource("src/workbench-client.ts", {
    define: { __dirname: JSON.stringify(import.meta.dirname) },
  });

  const publication = [
    ["cancel-scan"],
    ["fail-scan"],
    ["preserve-scan-results"],
    ["complete-scan"],
    ["finding-issues"],
    ["start-prompt-only-scan"],
    ["start-scan"],
    ["get-scan"],
    ["mark-handoff-delivered", "--return-context"],
  ];
  for (const args of publication) {
    await assert.rejects(runWorkbench(args), {
      message: new RegExp(`${args[0]}.*timed out.*300.*helper diagnostic`),
      cause: failure,
    });
    assert.equal(timeout, 300_000, args.join(" "));
  }
  for (const name of ["inspect-target", "mark-handoff-delivered"]) {
    await assert.rejects(runWorkbench([name]), /timed out.*30 /);
    assert.equal(timeout, 30_000);
  }
  await t.test(
    "spawn failure without stdin preserves the helper error",
    async () => {
      spawned = false;
      failure = Object.assign(new Error("spawn EMFILE"), { code: "EMFILE" });
      await assert.rejects(
        runWorkbench(["get-scan"]),
        (error: unknown) => error === failure,
      );
      spawned = true;
    },
  );
  failure = Object.assign(new Error("buffer too large"), {
    killed: true,
    code: "ERR_CHILD_PROCESS_STDIO_MAXBUFFER",
  });
  await assert.rejects(
    runWorkbench(["cancel-scan"]),
    (error: unknown) => error === failure,
  );
});
