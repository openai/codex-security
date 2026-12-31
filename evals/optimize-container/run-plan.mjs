import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { open, readFile, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";

const cli = resolve(
  import.meta.dirname,
  "../../sdk/typescript/bin/codex-security.mjs",
);

// Run the shipping CLI against a snapshot of the reviewed inputs. A valid
// comparison can decline all candidates and exit with status 1.
export async function runPlan(dir, label, plan, env) {
  const input = join(dir, label + "-plan.json");
  await writeFile(input, JSON.stringify(plan, null, 2) + "\n", { flag: "wx" });
  const path = join(dir, label + "-report.json");
  const file = await open(path, "wx");
  try {
    const child = spawn(
      process.execPath,
      [cli, "optimize-container", "--plan", input],
      { env, stdio: ["ignore", file.fd, "inherit"] },
    );
    let interrupted = false;
    const interrupt = (signal) => {
      interrupted = true;
      // Windows console Ctrl+C already reaches the child. kill() would
      // terminate it before it could clean up its containers and volumes.
      if (process.platform !== "win32" || signal !== "SIGINT")
        child.kill(signal);
    };
    process.on("SIGINT", interrupt);
    process.on("SIGTERM", interrupt);
    const [code] = await once(child, "close").finally(() => {
      process.off("SIGINT", interrupt);
      process.off("SIGTERM", interrupt);
    });
    if (interrupted) throw new Error("Container evaluation interrupted");
    assert(code === 0 || code === 1, "CLI failed with status " + code);
    const report = JSON.parse(await readFile(path, "utf8"));
    assert.equal(code, report.selected ? 0 : 1);
    return report;
  } finally {
    await file.close();
  }
}
