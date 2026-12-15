import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, statSync } from "node:fs";
import { hash } from "node:crypto";
import {
  appendFile,
  chmod,
  mkdir,
  rename,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { importSource } from "./import-module.ts";
import { createDeepScan } from "./workbench-command-fixture.ts";
import { createRepositoryHistory } from "./workbench-repository-fixture.ts";

const {
  remediationCheckoutSnapshot: snapshot,
  requireMatchingPatchDigest: verify,
} = (await importSource(
  "src/workbench/remediation-checkout.ts",
)) as typeof import("../src/workbench/remediation-checkout.ts");
const { appliedDigest, validateNewPatch } = await importSource(
  "src/workbench/reviewed-patch.ts",
);
const { prepareTargetCheck } = await importSource(
  "src/workbench/checked-target.ts",
);

// Snapshot v1 hashes for these exact bytes and permissions, independent of umask.
function checkout(revision: string, digest: string) {
  return { revision, digest: "codex-security-snapshot/v1:sha256:" + digest };
}

test(
  "remediation compares the registered revision and stable and historical Git snapshots",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { start, targetPath, openDatabase, git } =
      await createRepositoryHistory(t);
    const scanId = await start(targetPath);
    const db = openDatabase();
    const clean = checkout(
      execFileSync("git", ["-C", targetPath, "rev-parse", "HEAD"], {
        encoding: "utf8",
      }).trim(),
      "1d74df0bc5da366ec7aad16a4841552de3d91d1cb5319d4e849096130ccb54eb",
    );
    assert.deepEqual(await snapshot(db, scanId), clean);
    await writeFile(join(targetPath, "fixture.py"), Buffer.from([255, 10]));
    git("config", "diff.noprefix", "true");
    const dirty = checkout(
      clean.revision,
      "a8b58458474a1fc4ec766ff9d347153328df881f5ab5aef9ce1953cbbdaae93e",
    );
    assert.deepEqual(await snapshot(db, scanId), dirty);
    const legacy = checkout(
      clean.revision,
      "29d0d6b285a6be941ba799b22766995cacafcf3addc3a0cb7f8fe201bedfc141",
    );
    assert.notEqual(legacy.digest, dirty.digest);
    assert.deepEqual(
      await snapshot(db, scanId, legacy.revision, legacy.digest),
      legacy,
    );
    await assert.rejects(
      snapshot(db, scanId, clean.revision, clean.digest),
      /Working-tree contents changed/,
    );
    await assert.rejects(snapshot(db, scanId, "bad-revision"), /HEAD changed/);
    await writeFile(join(targetPath, "untracked"), "new", { mode: 0o600 });
    assert.deepEqual(
      await snapshot(db, scanId),
      checkout(
        clean.revision,
        "0f9f2dd522dc310b601a443935b4bd175abfd714330c3bd5d232ab879b31958c",
      ),
    );
    await rm(join(targetPath, "untracked"));
    git(
      "update-index",
      "--add",
      "--cacheinfo",
      "160000",
      clean.revision,
      "sub",
    );
    // An uninitialized gitlink contributes no local files. Once populated,
    // the submodule has to be a clean checkout of the recorded commit.
    assert.deepEqual(await snapshot(db, scanId), dirty);
    git("clone", "--quiet", "--local", "--no-hardlinks", ".", "sub");
    assert.equal((await snapshot(db, scanId))?.revision, clean.revision);
    await writeFile(join(targetPath, "sub", "fixture.py"), "dirty\n");
    await assert.rejects(snapshot(db, scanId), /Dirty Git submodules/);
  },
);

// The current v1 order visits a/x first. Earlier Git inventories sorted a.txt first.
for (const [nested, current, saved] of [
  [
    false,
    "4df038724fb04322ce9718457cce682d5dfc3fd0b7249d7fbbfaaaa12b63a341",
    "cfb7fe15950bd10114889f9521ad52473d47d46a4209d915fc3d8a292df2579b",
  ],
  [
    true,
    "8233072d94f84378157ec653b8ef504064919168b86dd5310997aa067457a73d",
    "7488afbb3a916b84fd80c8745a3f14b218d3a382054da62f21c7ce624cbd394d",
  ],
] as const)
  test(
    `saved full-path snapshots still verify for ${nested ? "nested" : "unborn"} Git repositories`,
    { skip: process.platform !== "linux" },
    async (t) => {
      const { targetPath, git, start, openDatabase } =
        await createRepositoryHistory(t);
      const repo = join(targetPath, "nested");
      git("init", "-q", repo);
      await chmod(repo, 0o700);
      await mkdir(join(repo, "a"));
      const file = join(repo, "a/x");
      const sibling = join(repo, "a.txt");
      await writeFile(file, "before\n", { mode: 0o600 });
      await writeFile(sibling, "sibling\n", { mode: 0o600 });
      await writeFile(join(repo, ".git/info/exclude"), "ignored-*\n");
      await writeFile(
        Buffer.concat([
          Buffer.from(join(repo, "ignored-")),
          Buffer.from([255]),
        ]),
        "",
      );
      const scanId = await start(nested ? targetPath : repo);
      const db = openDatabase();
      const path = nested ? "nested/a/x" : "a/x";
      const attempt = await review(
        db,
        scanId,
        `--- a/${path}\n+++ b/${path}\n@@ -1 +1 @@\n-before\n+after\n`,
      );
      const prefix = "codex-security-snapshot/v1:sha256:";
      assert.equal(attempt.base_content_digest, prefix + current);
      attempt.base_content_digest = prefix + saved;
      db.prepare("UPDATE scans SET target_snapshot_digest=? WHERE id=?").run(
        attempt.base_content_digest,
        scanId,
      );
      assert.equal(await prepareTargetCheck(db, scanId)?.(), true);
      await writeFile(file, "after\n");
      assert.equal(
        await appliedDigest(db, scanId, attempt),
        (await snapshot(db, scanId))?.digest,
      );
      await writeFile(sibling, "unrelated\n");
      await assert.rejects(
        appliedDigest(db, scanId, attempt),
        /outside the reviewed patch/,
      );
    },
  );

test(
  "ordinary directory snapshots preserve component order, links, permissions and scan exclusion",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { scanId, db, targetPath } = await createDeepScan(t);
    const excluded = join(targetPath, "nested-output");
    db.prepare("UPDATE scans SET scan_dir=? WHERE id=?").run(excluded, scanId);
    await mkdir(excluded);
    await mkdir(join(targetPath, "a"), { mode: 0o700 });
    await writeFile(join(targetPath, "a", "🗝"), Buffer.alloc(80000, 0xff), {
      mode: 0o600,
    });
    await writeFile(join(targetPath, "a.file"), "text", { mode: 0o600 });
    await symlink("missing", join(targetPath, "link"));
    const captured = checkout(
      "unversioned",
      "9695b063a4cb35432fe3e0b8bc6a6c647bebf24b7e47d77cff9a7601005435fc",
    );
    assert.equal(captured.revision, "unversioned");
    await writeFile(join(excluded, "private"), "scan output");
    assert.deepEqual(await snapshot(db, scanId), captured);
    await chmod(join(targetPath, "a.file"), 0o700);
    await assert.rejects(
      snapshot(db, scanId, undefined, captured.digest),
      /contents changed/,
    );
    await rename(targetPath, targetPath + "-old");
    await mkdir(targetPath);
    await assert.rejects(snapshot(db, scanId), /path was replaced/);
  },
);

test(
  "patch integrity requires the original bytes under a trusted scan-local path",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { scanId, scanDir, db, scanRoot } = await createDeepScan(t);
    const path = join(scanDir, "saved.diff");
    const patch = Buffer.alloc(100000, 255);
    const digest = "sha256:" + hash("sha256", patch);
    await writeFile(path, patch);
    await assert.doesNotReject(verify(db, scanId, "./saved.diff", digest));
    await symlink(path, join(scanDir, "linked.diff"));
    for (const name of ["linked.diff", "a/../saved.diff", "missing"])
      await assert.rejects(
        verify(db, scanId, name, digest),
        /scan-local regular file/,
      );
    await assert.rejects(
      verify(db, scanId, null, digest),
      /patch path and digest/,
    );
    await writeFile(path, "altered");
    await assert.rejects(
      verify(db, scanId, "saved.diff", digest),
      /Patch digest does not match/,
    );
    await chmod(scanRoot, 0o777);
    try {
      await assert.rejects(
        verify(db, scanId, "saved.diff", digest),
        /sticky bit/,
      );
    } finally {
      await chmod(scanRoot, 0o700);
    }
  },
);

test(
  "directory snapshots retain POSIX names before and after git init",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { directoryContentDigest } = await importSource(
      "src/workbench/checkout-digest.ts",
    );
    const { targetPath, git, start, openDatabase } =
      await createRepositoryHistory(t);
    const scanId = await start(targetPath);
    const db = openDatabase();
    const repo = join(targetPath, "nested");
    await mkdir(repo);
    const name = Buffer.concat([Buffer.from("/a"), Buffer.of(0xff)]);
    await writeFile(Buffer.concat([Buffer.from(repo), name]), "x", {
      mode: 0o600,
    });
    const expected =
      "codex-security-snapshot/v1:sha256:59dda1f7f0b319d2c890a1794a1c9a6fa8f45180f31813bd0f765789a2ebdc59";
    assert.equal(await directoryContentDigest(repo), expected);
    git("init", "-q", repo);
    assert.equal(
      await directoryContentDigest(repo, [], "checkout", "/usr/bin/git"),
      expected,
    );
    // Git also needs the original spelling when the nested repository
    // itself has a non-UTF-8 directory name.
    const nested = Buffer.concat([
      Buffer.from(targetPath + "/n"),
      Buffer.of(0xfe),
    ]);
    await rename(repo, nested);
    const sibling = Buffer.concat([Buffer.from(targetPath), name]);
    await writeFile(sibling, "before");
    const attempt = await review(
      db,
      scanId,
      "--- /dev/null\n+++ b/added\n@@ -0,0 +1 @@\n+new\n",
    );
    await writeFile(join(targetPath, "added"), "new\n");
    assert.equal(
      await appliedDigest(db, scanId, attempt),
      (await snapshot(db, scanId))?.digest,
    );
    for (const file of [sibling, Buffer.concat([nested, name])]) {
      await writeFile(file, "y");
      await assert.rejects(
        appliedDigest(db, scanId, attempt),
        /outside the reviewed patch/,
      );
      await writeFile(sibling, "before");
    }
  },
);

test(
  "a non-UTF-8 gitlink still requires a clean initialized submodule",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { worktreeContentDigest } = await importSource(
      "src/workbench/checkout-digest.ts",
    );
    const { targetPath, git } = await createRepositoryHistory(t);
    const revision = git("rev-parse", "HEAD").trim();
    git("clone", "--quiet", "--local", "--no-hardlinks", ".", "sub");
    const name = Buffer.from("sub\xff", "latin1");
    const child = Buffer.concat([Buffer.from(targetPath + "/"), name]);
    await rename(join(targetPath, "sub"), child);
    execFileSync(
      "/usr/bin/git",
      ["update-index", "--add", "-z", "--index-info"],
      {
        cwd: targetPath,
        input: Buffer.concat([
          Buffer.from("160000 " + revision + "\t"),
          name,
          Buffer.of(0),
        ]),
      },
    );
    const digest = () => worktreeContentDigest("/usr/bin/git", targetPath, ".");
    assert.ok(await digest());
    await writeFile(
      Buffer.concat([child, Buffer.from("/fixture.py")]),
      "dirty\n",
    );
    await assert.rejects(digest(), /Dirty Git submodules/);
  },
);

test(
  "an undecodable filter name cannot bypass command isolation in a UTF-8 locale",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { checkoutGit } = await importSource(
      "src/workbench/checkout-digest.ts",
    );
    const { targetPath } = await createRepositoryHistory(t);
    await appendFile(
      join(targetPath, ".git/config"),
      Buffer.from(
        '\n[filter "driver\xff"]\n  clean = echo called > filter.result\n',
        "latin1",
      ),
    );
    await writeFile(
      join(targetPath, ".git/info/attributes"),
      Buffer.from("*.py filter=driver\xff\n", "latin1"),
    );
    await writeFile(join(targetPath, "fixture.py"), "changed\n");
    assert.throws(
      () =>
        checkoutGit("/usr/bin/git", targetPath, ["diff", "HEAD"], {
          LC_ALL: "C.UTF-8",
        }),
      /Cannot override the configured Git filter/,
    );
    assert.equal(existsSync(join(targetPath, "filter.result")), false);
  },
);

test(
  "checkout comparison only fails when a configured filter would run",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { start, targetPath, openDatabase, git } =
      await createRepositoryHistory(t);
    const scanId = await start(targetPath);
    const db = openDatabase();
    await writeFile(join(targetPath, "fixture.py"), "changed\n");
    const expected = checkout(
      execFileSync("git", ["-C", targetPath, "rev-parse", "HEAD"], {
        encoding: "utf8",
      }).trim(),
      "62aa7f5edc63ca21d1d7e424aec4b78310bd65c845c1800cc4a4864e4bc5f56d",
    );
    const attributes = join(targetPath, ".git", "info", "attributes");
    for (const setting of ["clean", "process"]) {
      const key = "filter.Compare.Fixture." + setting;
      git("config", key, "echo called > filter.result");
      await writeFile(attributes, "*.other filter=Compare.Fixture\n");
      assert.deepEqual(await snapshot(db, scanId), expected);
      await writeFile(attributes, "*.py filter=Compare.Fixture\n");
      assert.equal(await snapshot(db, scanId), undefined);
      assert.equal(existsSync(join(targetPath, "filter.result")), false);
      git("config", "--unset", key);
    }
    git(
      "config",
      "filter.Compare.Fixture.smudge",
      "echo called > filter.result",
    );
    git("config", "filter.Compare.Fixture.clean", "");
    assert.deepEqual(await snapshot(db, scanId), expected);
    git("config", "filter.Compare.Fixture.required", "true");
    assert.equal(await snapshot(db, scanId), undefined);
    assert.equal(existsSync(join(targetPath, "filter.result")), false);
  },
);

async function review(db: DatabaseSync, scanId: string, patch: string) {
  const scan = String(
    db.prepare("SELECT scan_dir FROM scans WHERE id=?").get(scanId)!.scan_dir,
  );
  const base = await snapshot(db, scanId);
  assert.ok(base);
  await writeFile(join(scan, "change.patch"), patch);
  return {
    base_revision: base.revision,
    base_content_digest: base.digest,
    replay_paths_json: validateNewPatch(db, scanId, Buffer.from(patch)),
    patch_path: "change.patch",
    patch_digest: "sha256:" + hash("sha256", patch),
  };
}

test(
  "reverse verification keeps a dirty base and untracked additions isolated from the checkout",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { start, targetPath, openDatabase, git } =
      await createRepositoryHistory(t);
    const scanId = await start(targetPath);
    const db = openDatabase();
    const slot = join(targetPath, "slot");
    await writeFile(slot, "staged");
    git("add", "slot");
    await rm(slot);
    const preexisting = join(targetPath, "local.txt");
    await writeFile(preexisting, "present before the review\n");
    const privateFile = join(targetPath, "private.txt");
    await writeFile(privateFile, "before\n", { mode: 0o600 });
    await writeFile(join(targetPath, "fixture.py"), "already changed\n");
    const attempt = await review(
      db,
      scanId,
      "--- /dev/null\n+++ b/added.txt\n@@ -0,0 +1 @@\n+new\n" +
        "--- a/private.txt\n+++ b/private.txt\n@@ -1 +1 @@\n-before\n+after\n",
    );
    await assert.rejects(
      appliedDigest(db, scanId, attempt),
      /checkout is unchanged/,
    );
    const added = join(targetPath, "added.txt");
    await writeFile(added, "new\n");
    await writeFile(privateFile, "after\n");
    const observed = await snapshot(db, scanId);
    assert.ok(observed);
    assert.equal(await appliedDigest(db, scanId, attempt), observed.digest);
    assert.deepEqual(await snapshot(db, scanId), observed);
    await mkdir(slot);
    await writeFile(join(slot, "extra"), "unrelated edit");
    await assert.rejects(
      appliedDigest(db, scanId, attempt),
      /outside the reviewed patch/,
    );
    await rm(slot, { recursive: true });
    await chmod(privateFile, 0o640);
    await assert.rejects(
      appliedDigest(db, scanId, attempt),
      /outside the reviewed patch/,
    );
    await chmod(privateFile, 0o600);
    await writeFile(preexisting, "unrelated edit\n");
    await assert.rejects(
      appliedDigest(db, scanId, attempt),
      /outside the reviewed patch/,
    );
    assert.ok(existsSync(added));
  },
);

for (const nested of [false, true])
  test(
    "reverse verification respects the Git index and ignores in " +
      (nested
        ? "an untracked repository"
        : "an unborn repository subdirectory"),
    { skip: process.platform !== "linux" },
    async (t) => {
      const { targetPath, start, openDatabase, git } =
        await createRepositoryHistory(t);
      const root = join(targetPath, "nested");
      const scope = join(root, "scope");
      const src = join(scope, "src");
      git("init", "-q", root);
      await mkdir(src, { recursive: true });
      const tracked = join(src, "tracked.md");
      await writeFile(tracked, "before\n");
      git("-C", root, "add", "scope/src/tracked.md");
      await writeFile(join(root, ".git/info/exclude"), "*.md\n");
      const scanId = await start(nested ? targetPath : scope);
      const db = openDatabase();
      await symlink(Buffer.from([255]), join(src, "link"));
      await writeFile(join(src, "removed.ts"), "old\n");
      const prefix = nested ? "nested/scope/src" : "src";
      await chmod(root, 0o555);
      try {
        const attempt = await review(
          db,
          scanId,
          `--- a/${prefix}/tracked.md\n+++ b/${prefix}/tracked.md\n@@ -1 +1 @@\n-before\n+after\n` +
            `--- /dev/null\n+++ b/${prefix}/added.ts\n@@ -0,0 +1 @@\n+new\n` +
            `--- a/${prefix}/removed.ts\n+++ /dev/null\n@@ -1 +0,0 @@\n-old\n`,
        );
        await writeFile(tracked, "after\n");
        await writeFile(join(src, "added.ts"), "new\n");
        await rm(join(src, "removed.ts"));
        await writeFile(join(src, "ignored.md"), "ignored\n");
        const indexTime = () =>
          statSync(join(root, ".git/index"), { bigint: true }).ctimeNs;
        const original = indexTime();
        const observed = await snapshot(db, scanId);
        assert.ok(observed);
        assert.equal(await appliedDigest(db, scanId, attempt), observed.digest);
        assert.deepEqual(await snapshot(db, scanId), observed);
        await writeFile(join(src, "unrelated.ts"), "drift\n");
        await assert.rejects(
          appliedDigest(db, scanId, attempt),
          /outside the reviewed patch/,
        );
        assert.equal(indexTime(), original);
      } finally {
        await chmod(root, 0o755);
      }
    },
  );

for (const unborn of [true, false]) {
  test(
    `reverse verification uses the ${unborn ? "unborn" : "nested"} Git inventory`,
    { skip: process.platform !== "linux" },
    async (t) => {
      const { targetPath, command, request, openDatabase, git } =
        await createRepositoryHistory(t);
      if (unborn) git("checkout", "--quiet", "--orphan", "fresh");
      const {
        deepScan: { scanId, scanDir },
      } = await command("begin-deep-scan", request);
      const db = openDatabase();
      await mkdir(join(targetPath, "src"));
      const file = join(targetPath, "src/file");
      await writeFile(file, "before\n");
      git("add", "src/file");
      const repo = unborn ? targetPath : join(targetPath, "nested", "child");
      if (!unborn) {
        git("init", "-q", "nested");
        git("init", "-q", repo);
      }
      await mkdir(join(repo, "lib"));
      const local = join(repo, "lib/local");
      git("-C", repo, "config", "core.ignorecase", "true");
      await writeFile(join(repo, "lib/Local"), "present\n");
      git("-C", repo, "add", "lib/Local");
      await rename(join(repo, "lib/Local"), local);
      await writeFile(join(repo, ".gitignore"), "ignored\nlib/\n");
      const ignored = join(repo, "ignored");
      await writeFile(ignored, "cache\n");
      const base = await snapshot(db, scanId);
      assert.ok(base);
      const patch = Buffer.from(
        "--- a/src/file\n+++ b/src/file\n@@ -1 +1 @@\n-before\n+after\n",
      );
      await writeFile(join(scanDir, "change.patch"), patch);
      const attempt = {
        base_revision: base.revision,
        base_content_digest: base.digest,
        patch_path: "change.patch",
        patch_digest: "sha256:" + hash("sha256", patch),
      };
      await writeFile(file, "after\n");
      await writeFile(ignored, "changed cache\n");
      assert.equal(
        await appliedDigest(db, scanId, attempt),
        (await snapshot(db, scanId))?.digest,
      );
      await writeFile(local, "unrelated edit\n");
      await assert.rejects(
        appliedDigest(db, scanId, attempt),
        /outside the reviewed patch/,
      );
    },
  );
}

test("reversal preserves only pre-existing parents of added files", async (t) => {
  const { db, scanId, targetPath } = await createDeepScan(t);
  const lib = join(targetPath, "lib");
  await mkdir(lib, { mode: 0o700 });
  const attempt = await review(
    db,
    scanId,
    "--- /dev/null\n+++ b/lib/new/added\n@@ -0,0 +1 @@\n+new\n",
  );
  await mkdir(join(lib, "new"));
  await writeFile(join(lib, "new/added"), "new\n");
  assert.equal(
    await appliedDigest(db, scanId, attempt),
    (await snapshot(db, scanId))?.digest,
  );
  await writeFile(join(lib, "extra"), "drift");
  await assert.rejects(
    appliedDigest(db, scanId, attempt),
    /outside the reviewed patch/,
  );
});

test(
  "scoped replay binds files hidden by new ignore rules and skips siblings",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { targetPath, start, openDatabase } =
      await createRepositoryHistory(t);
    const src = join(targetPath, "src");
    await mkdir(src);
    await writeFile(join(targetPath, ".gitignore"), "ignored\n");
    const file = join(src, "local.tmp");
    await writeFile(file, "original");
    const scanId = await start(src);
    const db = openDatabase();
    const attempt = await review(
      db,
      scanId,
      "--- /dev/null\n+++ b/.gitignore\n@@ -0,0 +1 @@\n+*.tmp\n",
    );
    await writeFile(join(targetPath, "sibling"), "", { mode: 0 });
    await writeFile(join(src, ".gitignore"), "*.tmp\n");
    assert.equal(
      await appliedDigest(db, scanId, attempt),
      (await snapshot(db, scanId))?.digest,
    );
    await writeFile(file, "unrelated");
    await assert.rejects(
      appliedDigest(db, scanId, attempt),
      /outside the reviewed patch/,
    );
  },
);
