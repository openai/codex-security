import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdir, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { test, type TestContext } from "node:test";
import { bundledMcpUrl } from "./import-module.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";

const helper = fileURLToPath(bundledMcpUrl("helpers"));

async function fixture(t: TestContext) {
  const root = await temporaryDirectory("scan-exclusions-");
  t.after(() => rm(root, { recursive: true, force: true }));
  const repo = join(root, "repo");
  const out = join(root, "out");
  const scopes = join(root, "scopes.json");
  await writeFile(scopes, '["."]');
  const scoped = ["make-repo-scope-input", "--scopes-file", scopes];
  const run = (args: string[], exclusions: readonly unknown[], base = repo) =>
    execFileSync(
      process.execPath,
      [helper, ...args, "--repo", base, "--out", out],
      {
        env: {
          ...process.env,
          CODEX_SECURITY_EXCLUDE_PATHS: JSON.stringify(exclusions),
        },
        encoding: "utf8",
        stdio: "pipe",
      },
    ).trim();
  return { root, repo, out, run, scoped };
}

test("installed inventories exclude exact files and directory trees, preserving similar names", async (t) => {
  const { repo, out, run, scoped } = await fixture(t);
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
  const inventory = ["generate-in-scope-files", "--scope", "."];
  const excluded = ["examples", "src/internal.py"];
  assert.equal(run(inventory, []), "Recorded 4 in-scope files.");
  assert.equal(run(inventory, excluded), "Recorded 2 in-scope files.");
  const text = "./examples-other/app.py\n./src/café.py\n";
  assert.equal(await readFile(out, "utf8"), text);
  assert.throws(
    () => run(inventory, ["examples", false]),
    /Invalid host-supplied scan exclusions/,
  );
  assert.equal(await readFile(out, "utf8"), text);
  assert.match(run(scoped, excluded), /^Wrote 2 scoped paths/);
  const eol = process.platform === "win32" ? "\r\n" : "\n";
  assert.equal(
    await readFile(out, "utf8"),
    '{"path":"examples-other/app.py"}' +
      eol +
      '{"path":"src/caf\\u00e9.py"}' +
      eol,
  );
  assert.match(run(scoped, ["."]), /^Wrote 0 scoped paths/);
  assert.equal(await readFile(out, "utf8"), "");
});

test("inventory excludes directories through alternate scope spellings", async (t) => {
  const { root, repo, out, run, scoped } = await fixture(t);
  for (const dir of ["src/skip", "src/skip-other"]) {
    await mkdir(join(repo, dir), { recursive: true });
    await writeFile(join(repo, dir, "app.py"), "print('fixture')\n");
  }
  assert.match(run(scoped, ["src/skip"]), /1 scoped path/);
  assert.match(await readFile(out, "utf8"), /src\/skip-other\/app.py/);

  async function inventory(scope: string, exclude = "src/skip", base = repo) {
    run(["generate-in-scope-files", "--scope", scope], [exclude], base);
    return readFile(out, "utf8");
  }
  assert.equal(await inventory("."), "./src/skip-other/app.py\n");
  await symlink(join(repo, "src"), join(repo, "alias"), "junction");
  for (const scope of ["src/./skip", "src//skip", "alias/skip"])
    assert.equal(await inventory(scope), "", scope);
  assert.equal(await inventory("alias"), "alias/skip-other/app.py\n");
  const linkedRepo = join(root, "linked-repo");
  await symlink(repo, linkedRepo, "junction");
  for (const base of [repo, linkedRepo])
    assert.equal(
      await inventory(join(base, "alias"), "alias/skip", base),
      "src/skip-other/app.py\n",
    );
  assert.equal(await inventory("alias/skip-other/../skip", "alias/skip"), "");

  if (process.platform === "win32") return;
  await symlink("src/skip-other", join(repo, "deep"));
  await writeFile(join(repo, ".gitignore"), "ignored.py\n");
  await writeFile(join(repo, "src/skip/ignored.py"), "pass\n");
  execFileSync("git", ["init", "-q", repo]);
  await symlink(".git", join(repo, "linked-metadata"));
  assert.equal(await inventory("linked-metadata"), "");
  execFileSync("git", ["-C", repo, "add", "-f", "src/skip/ignored.py"]);
  assert.equal(
    await inventory("deep/../skip", "skip"),
    "deep/../skip/app.py\nsrc/skip/ignored.py\n",
  );
  assert.equal(await inventory("deep/../skip"), "");
});
