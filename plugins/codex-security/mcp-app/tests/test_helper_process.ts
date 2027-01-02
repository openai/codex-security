import assert from "node:assert/strict";
import { test } from "node:test";
import { runHelperWithInput } from "../src/run-helper.ts";

function run(code: string, input: string | Buffer = "", signal?: AbortSignal) {
  return runHelperWithInput(
    process.execPath,
    ["-e", code],
    input,
    "Fixture",
    signal,
    {},
  );
}

test("helper streams split UTF-8 and embedded NULs with no runtime on PATH", async () => {
  const input = "λ\0😀\n".repeat(120000);
  assert.equal(
    await run("process.stdin.pipe(process.stdout)", Buffer.from(input)),
    input,
  );
});

test("a helper error retains its diagnostic even if stdin breaks", async () => {
  await assert.rejects(
    run(
      'process.stderr.write("café error\\n"); process.exitCode = 23;',
      Buffer.alloc(8 * 1024 * 1024),
    ),
    { message: "café error" },
  );
  await assert.rejects(run("process.exit(23)"), {
    message: "Fixture exited with 23.",
  });
  await assert.rejects(
    runHelperWithInput("missing-codex-security-helper", [], "", "Fixture"),
    { code: "ENOENT" },
  );
});

test("aborting a blocked helper releases a pending write", async () => {
  const controller = new AbortController();
  const task = run(
    "setInterval(()=>{},60000)",
    Buffer.alloc(8 * 1024 * 1024),
    controller.signal,
  );
  controller.abort();
  await assert.rejects(task, { name: "AbortError" });
});
