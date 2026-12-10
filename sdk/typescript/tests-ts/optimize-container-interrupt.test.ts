import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { text } from "node:stream/consumers";
import { cp, mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test } from "bun:test";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

test("Docker diagnostics survive and interrupted comparisons remove owned resources", async () => {
  await using temp = await scopedTemporaryDirectory("comparison-");
  const root = temp.path;
  const fixture = (name: string, contents: string) =>
    writeFile(join(root, name), contents);
  await cp(join(import.meta.dir, "../bin"), join(root, "bin"), {
    recursive: true,
  });
  await mkdir(join(root, "dist"));
  await fixture("package.json", '{"type":"module"}');
  await fixture(
    "dist/targets.js",
    "export function gitProtectionRoots() { return []; }",
  );

  // Run each Docker subcommand as a local Node script. No daemon is involved.
  await fixture(
    "dist/trusted-executable.js",
    `export function resolveTrustedExecutable() {
      return { executable: process.execPath, environment: { ...process.env, CLI_PID: String(process.pid) } };
    }`,
  );
  const id = "sha256:" + "1".repeat(64);
  await fixture(
    "plan.json",
    JSON.stringify({
      checks: ["ok"],
      state: ["/data"],
      source: id,
      probe: id,
      candidates: [{ app: id, dev: id }],
    }),
  );
  const args = [
    "bin/codex-security.mjs",
    "optimize-container",
    "--experimental",
    "--plan",
    "plan.json",
  ];
  async function run(inspect: string) {
    await fixture("image", inspect);
    const child = spawn("node", args, {
      cwd: root,
      detached: process.platform !== "win32",
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 15000,
      killSignal: "SIGKILL",
      env: { PATH: process.env["PATH"] },
    });

    const [[status], stdout, stderr] = await Promise.all([
      once(child, "close"),
      text(child.stdout),
      text(child.stderr),
    ]);
    assert.equal(status, 2, stderr);
    assert.equal(stdout, "");
    return stderr;
  }
  const denied = await run(
    'console.error("test context unavailable"); process.exitCode = 1;',
  );
  assert.match(denied, /Docker image failed \(1\).*test context unavailable/);

  // Windows process termination doesn't deliver a catchable SIGTERM.
  if (process.platform === "win32") return;
  const remove = `import { appendFileSync } from "node:fs";
    if (process.argv[2] === "create") console.log("data-volume");
    else appendFileSync("removed", process.argv[3] + "\\n");`;
  await fixture("rm", remove);
  await fixture("volume", remove);
  await fixture("create", 'console.log("service-id");');
  await fixture(
    "start",
    `const cli = Number(process.env.CLI_PID); if (process.ppid === cli) process.kill(cli, "SIGTERM");`,
  );
  const inspect =
    'console.log(JSON.stringify([{Id: process.argv[3], Os: "linux", Size: 1, Config: {}}]));';
  assert.match(await run(inspect), /interrupted/);
  assert.equal(
    await readFile(join(root, "removed"), "utf8"),
    "service-id\ndata-volume\n",
  );

  // Ctrl-C reaches the whole foreground group, including Docker unless isolated.
  const interruptGroup =
    'process.kill(-Number(process.env.CLI_PID), "SIGINT");';
  await fixture("create", interruptGroup + 'console.log("pending-id");');
  await fixture("rm", interruptGroup + remove);
  await fixture("removed", "");
  assert.match(await run(inspect), /interrupted/);
  assert.equal(
    await readFile(join(root, "removed"), "utf8"),
    "pending-id\ndata-volume\n",
  );
});
