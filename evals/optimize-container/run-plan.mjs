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
export async function runPlan(dir, label, plan, cwd = dir) {
  const input = join(dir, label + "-plan.json");
  await writeFile(input, JSON.stringify(plan, null, 2) + "\n", { flag: "wx" });
  const path = join(dir, label + "-report.json");
  const file = await open(path, "wx");
  try {
    const child = spawn(
      process.execPath,
      [cli, "optimize-container", "--plan", input],
      { cwd, stdio: ["ignore", file.fd, "inherit"] },
    );
    const [code] = await once(child, "close");
    assert(code === 0 || code === 1, "CLI failed with status " + code);
    const report = JSON.parse(await readFile(path, "utf8"));
    assert.equal(code, report.selected ? 0 : 1);
    return report;
  } finally {
    await file.close();
  }
}
