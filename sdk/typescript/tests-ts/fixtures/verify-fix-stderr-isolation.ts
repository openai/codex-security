import assert from "node:assert/strict";
import { once } from "node:events";
import { closeSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { main, runCodexSkillCommand } from "../../src/cli.js";
import { dependencies, fakeResult, type OnCodex } from "../cli-fixtures.js";
import type { JsonObject } from "../../src/index.js";

const mode = process.argv[1];
const reader = Number(process.argv[2]);
readFileSync(0); // Parent closed its own reader.
assert.equal(!!process.stderr.isTTY, mode !== "pipe");
const result = fakeResult(["high", "high"]);
for (const [i, finding] of result.findings.findings.entries()) {
  finding.occurrenceId = `occ_${i}`;
  finding.findingId = `csf_${i}`;
  finding.title = "x".repeat(i === 0 ? 1 << 20 : 30);
}
const scan = {
  scanId: "scan",
  targetPath: process.cwd(),
  findings: result.findings.findings as unknown as JsonObject[],
};
let firstSelection = true;
let checkedUpdate = false;

async function resize() {
  const resized = once(process, "SIGWINCH");
  process.kill(process.pid, "SIGWINCH");
  await resized;
}

function answer(id: string, evidence: string): OnCodex {
  return (_args, output) => {
    output!.stdout.write(
      JSON.stringify({ results: [{ id, status: "fixed", evidence }] }),
    );
    return 0;
  };
}

async function verify(second: OnCodex, flags: string[] = []) {
  const workers = [answer("occ_0", "Verified first."), second];
  const deps = dependencies({
    result,
    onUpdateCheck: async () => {
      checkedUpdate = true;
      return {
        currentVersion: "1.0.0",
        latestVersion: "2.0.0",
        command: "update",
      };
    },
    onWorkbench: async () => {
      if (firstSelection && mode !== "full") {
        firstSelection = false;
        closeSync(reader);
        if (mode === "resize") {
          // Older Node versions can abort restoring a disconnected terminal.
          process.once("exit", () => closeSync(2));
          await resize();
        }
      }
      return { scan };
    },
    onCodex: (...args) => {
      args[1]?.appServer?.onEvent?.({
        method: "item/started",
        params: {
          item: {
            id: "command-1",
            type: "commandExecution",
            command: "rg authorization",
          },
        },
      });
      return workers.shift()!(...args);
    },
  });
  const status = await main(
    ["verify-fix", "--scan", "scan", ...flags],
    process.stdout,
    process.stderr,
    {
      ...deps,
      addSignalListener: (signal, listener) => {
        process.on(signal, listener);
      },
      removeSignalListener: (signal, listener) => {
        process.off(signal, listener);
      },
    },
  );
  assert.equal(workers.length, 0);
  assert.equal(process.listenerCount("SIGINT"), 0);
  assert.equal(process.listenerCount("SIGTERM"), 0);
  assert.equal(process.stderr.listenerCount("error"), 0);
  assert.equal(process.stderr.bytesWritten, 0);
  return status;
}

async function cancel(first: string, second: string, status: number) {
  const pidPath = fileURLToPath(new URL(`./${first}.pid`, import.meta.url));
  const worker = `
require("node:fs").writeFileSync(process.argv[1], String(process.pid));
process.once("${first}", () => process.kill(process.ppid, "${second}"));
process.on("${second}", () => {});
process.kill(process.ppid, "${first}");
setInterval(() => {}, 1000);
`;
  const exit = await verify(
    (_args, output) =>
      runCodexSkillCommand(
        ["-e", worker, "--", pidPath],
        { ...output!, auth: undefined },
        { command: process.execPath },
        { CODEX_SECURITY_STATE_DIR: pidPath + ".state" },
      ),
    ["--json"],
  );
  assert.equal(exit, status);
  const pid = Number(readFileSync(pidPath, "utf8"));
  assert.throws(() => process.kill(pid, 0), { code: "ESRCH" });
}

// Keep Node alive while awaiting a resize notification, which is an unref'ed signal.
const pending = setInterval(() => {}, 30_000);
try {
  assert.equal(await verify(answer("occ_1", "Verified second.")), 0);
  if (mode !== "pipe") assert(checkedUpdate);
  assert.equal(
    await verify(
      (_args, output) => {
        output!.stderr.write("Second worker original diagnostic.\n");
        return 7;
      },
      ["--format=jsonl"],
    ),
    2,
  );
  if (mode === "resize") {
    await resize();
    const unrelated = Object.assign(new Error("write failed"), {
      code: "EIO",
      syscall: "write",
    });
    assert.throws(
      () => process.stderr.emit("error", unrelated),
      (error) => error === unrelated,
    );
  }
  if (mode === "full") {
    await cancel("SIGINT", "SIGTERM", 143);
    await cancel("SIGTERM", "SIGINT", 130);
  }
} catch (error) {
  console.log(error);
  process.exitCode = 1;
} finally {
  clearInterval(pending);
}
