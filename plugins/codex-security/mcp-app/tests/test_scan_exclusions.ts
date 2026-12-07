import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { bundledMcpUrl } from "./import-module.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";

test("installed inventories exclude exact files and directory trees, preserving similar names", async (t) => {
  const root = await temporaryDirectory("scan-exclusions-");
  t.after(() => rm(root, { recursive: true, force: true }));
  const repo = join(root, "repo");
  const out = join(root, "out");
  const scopes = join(root, "scopes.json");
  await writeFile(scopes, '["."]');
  for (const name of [
    "src/café.py",
    "src/internal.py",
    "examples/nested/app.py",
    "examples-other/app.py",
  ]) {
    const file = join(repo, name);
    await mkdir(dirname(file), { recursive: true });
    await writeFile(file, "");
  }
  const run = (args: string[], excluded = '["examples","src/internal.py"]') =>
    execFileSync(
      process.execPath,
      [
        fileURLToPath(bundledMcpUrl("helpers")),
        ...args,
        "--repo",
        repo,
        "--out",
        out,
      ],
      {
        env: { ...process.env, CODEX_SECURITY_EXCLUDE_PATHS: excluded },
        encoding: "utf8",
        stdio: "pipe",
      },
    ).trim();
  const inventory = ["generate-in-scope-files", "--scope", "."];
  assert.equal(run(inventory), "Recorded 2 in-scope files.");
  const text = "./examples-other/app.py\n./src/café.py\n";
  assert.equal(await readFile(out, "utf8"), text);
  assert.throws(
    () => run(inventory, '["examples",false]'),
    /Invalid host-supplied scan exclusions/,
  );
  assert.equal(await readFile(out, "utf8"), text);
  const scoped = ["make-repo-scope-input", "--scopes-file", scopes];
  assert.match(run(scoped), /^Wrote 2 scoped paths/);
  const eol = process.platform === "win32" ? "\r\n" : "\n";
  assert.equal(
    await readFile(out, "utf8"),
    '{"path":"examples-other/app.py"}' +
      eol +
      '{"path":"src/caf\\u00e9.py"}' +
      eol,
  );
  assert.match(run(scoped, '["."]'), /^Wrote 0 scoped paths/);
  assert.equal(await readFile(out, "utf8"), "");
});
