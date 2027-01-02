import { fixtureGit } from "./support/git-fixture.mjs";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  mkdir,
  mkdtemp,
  readFile,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

const helper = join(
  import.meta.dirname,
  "../../../../sdk/typescript/_bundled_plugin/mcp/helpers.mjs",
);

test("inventory excludes directories through alternate scope spellings", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "scan-exclusions-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const repo = join(root, "repo");
  const out = join(root, "inventory.txt");
  for (const dir of ["src/skip", "src/skip-other"]) {
    await mkdir(join(repo, dir), { recursive: true });
    await writeFile(join(repo, dir, "app.py"), "console.log('fixture');\n");
  }
  function run(args: string[], exclude = "src/skip", base = repo) {
    return execFileSync(
      process.execPath,
      [helper, ...args, "--repo", base, "--out", out],
      {
        encoding: "utf8",
        env: {
          ...process.env,
          CODEX_SECURITY_EXCLUDE_PATHS: JSON.stringify([exclude]),
        },
      },
    );
  }
  const scopes = join(root, "scopes.json");
  await writeFile(scopes, '["."]');
  assert.match(
    run(["make-repo-scope-input", "--scopes-file", scopes]),
    /1 scoped path/,
  );
  assert.match(await readFile(out, "utf8"), /src\/skip-other\/app.py/);

  async function inventory(scope: string, exclude?: string, base?: string) {
    run(["generate-in-scope-files", "--scope", scope], exclude, base);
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
  await writeFile(join(repo, "src/skip/ignored.py"), "export {};\n");
  fixtureGit(repo, ["init", "-q"]);
  await symlink(".git", join(repo, "linked-metadata"));
  assert.equal(await inventory("linked-metadata"), "");
  fixtureGit(repo, ["add", "-f", "src/skip/ignored.py"]);
  assert.equal(
    await inventory("deep/../skip", "skip"),
    "deep/../skip/app.py\nsrc/skip/ignored.py\n",
  );
  assert.equal(await inventory("deep/../skip"), "");
});
