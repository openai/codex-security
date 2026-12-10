import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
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
  const run = () =>
    spawnSync("node", args, {
      cwd: root,
      encoding: "utf8",
      timeout: 15000,
      killSignal: "SIGKILL",
      env: { PATH: process.env["PATH"] },
    });

  await fixture(
    "image",
    'console.error("test context unavailable"); process.exitCode = 1;',
  );
  const denied = run();
  assert.equal(denied.status, 2, denied.stderr);
  assert.equal(denied.stdout, "");
  assert.match(
    denied.stderr,
    /Docker image failed \(1\).*test context unavailable/,
  );

  // Windows process termination doesn't deliver a catchable SIGTERM.
  if (process.platform === "win32") return;
  await fixture(
    "image",
    'console.log(JSON.stringify([{Id: process.argv[3], Os: "linux", Size: 1, Config: {}}]));',
  );
  await fixture(
    "volume",
    `import { appendFileSync } from "node:fs";
     if (process.argv[2] === "create") console.log("data-volume");
     else appendFileSync("removed", process.argv[3] + "\\n");`,
  );
  await fixture("create", 'console.log("service-id");');
  await fixture(
    "start",
    `const cli = Number(process.env.CLI_PID); if (process.ppid === cli) process.kill(cli, "SIGTERM");`,
  );
  await fixture(
    "rm",
    `import { appendFileSync } from "node:fs";
    appendFileSync("removed", process.argv[3] + "\\n");`,
  );
  const stopped = run();
  assert.equal(stopped.status, 2, stopped.stderr);
  assert.equal(stopped.stdout, "");
  assert.match(stopped.stderr, /interrupted/);
  assert.equal(
    await readFile(join(root, "removed"), "utf8"),
    "service-id\ndata-volume\n",
  );
});
