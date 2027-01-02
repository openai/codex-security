import { fixtureGit, gitFixtureEnv } from "./support/git-fixture.mjs";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, statSync } from "node:fs";
import { hash, randomUUID } from "node:crypto";
import {
  appendFile,
  chmod,
  mkdir,
  rename,
  rm,
  symlink,
  utimes,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { test, type TestContext } from "node:test";
import { importSource } from "./import-module.ts";
import { replaceEnvironment } from "./support/environment.ts";
import { createDeepScan } from "./workbench-command-fixture.ts";
import {
  createRepositoryHistory,
  createRemediationHistory,
  gitPath,
  legacyCheckout,
} from "./workbench-repository-fixture.ts";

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

const { directoryContentDigest, worktreeContentDigest, checkoutGit } =
  await importSource("src/workbench/checkout-digest.ts");

const linuxTest = process.platform === "linux" ? test : test.skip;

async function scannedRepo(t: TestContext) {
  const fixture = await createRepositoryHistory(t);
  const scanId = await fixture.start(fixture.targetPath);
  return { ...fixture, scanId, db: fixture.openDatabase() };
}

// Preserve the temporary directory's UTF-8 spelling and the fixture's raw bytes.
function rawPath(root: string | Buffer, name: string) {
  return Buffer.concat([
    typeof root === "string" ? Buffer.from(root) : root,
    Buffer.from("/" + name, "latin1"),
  ]);
}

// Snapshot v1 hashes for these exact bytes and permissions, independent of umask.
function checkout(revision: string, digest: string) {
  return { revision, digest: "codex-security-snapshot/v1:sha256:" + digest };
}

linuxTest(
  "remediation verifies a legacy scan without a generation and rejects a conflicting one",
  async (t) => {
    const {
      scanId,
      cliDb: db,
      command,
    } = await createRemediationHistory(t, "f", "cause");
    db.exec("UPDATE scans SET repository_generation='wrong'");
    const read = async () => (await command("get-scan", { scanId })).scan;
    const request = () =>
      command("request-finding-remediation", {
        occurrenceId: "f",
        requestId: randomUUID(),
        actionToken: randomUUID(),
      });
    const conflict = await read();
    assert.equal(conflict.remediationAvailable, false);
    assert.match(conflict.remediationUnavailableReason, /Start a new scan/);
    await assert.rejects(request(), /verify the remediation checkout/);
    db.exec("UPDATE scans SET repository_generation=NULL");
    assert.equal((await read()).remediationAvailable, true);
    // A database from before migration 67 lacks both target columns too.
    db.exec(
      "UPDATE security_targets SET repository_identity=NULL, git_checkout_root=NULL",
    );
    delete process.env.CODEX_SECURITY_GIT;
    assert.equal((await read()).remediationAvailable, true);
    await request();
  },
);

linuxTest(
  "revision-only validation rejects a replacement Git store with the same HEAD",
  async (t) => {
    const { scanId, db, git, targetPath, state } = await scannedRepo(t);
    db.exec(`UPDATE scans SET status='complete', completed_at=updated_at,
      target_snapshot_digest=NULL, repository_generation=NULL;
      UPDATE security_targets SET repository_identity=NULL, git_checkout_root=NULL`);
    delete process.env.CODEX_SECURITY_GIT;
    const { getScan } = await importSource("src/workbench/scan-context.ts");
    const read = (checkTarget = false) =>
      getScan(join(state, "workbench.sqlite3"), { scanId, checkTarget });
    assert.equal((await read(true)).scan.remediationAvailable, true);
    const revision = git("rev-parse", "HEAD");
    const clone = targetPath + "-clone";
    git("clone", "--quiet", "--no-local", targetPath, clone);
    const metadata = join(targetPath, ".git");
    await rename(metadata, targetPath + "-original");
    await rename(join(clone, ".git"), metadata);
    assert.equal(git("rev-parse", "HEAD"), revision);
    assert.equal((await read()).scan.remediationAvailable, false);
    await assert.rejects(read(true), /Could not verify the saved scan target/);
  },
);

linuxTest(
  "remediation compares the registered revision and stable and historical Git snapshots",
  async (t) => {
    const { git, targetPath, scanId, db } = await scannedRepo(t);
    const clean = checkout(
      git("rev-parse", "HEAD").trim(),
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

for (const [folder, pattern] of [
  ["", "source.ts"],
  ["cache/", "*"],
  ["nested/", "*.tmp"],
] as const)
  linuxTest(
    `unborn replay retains files hidden by ${folder}.gitignore without selecting private files`,
    async (t) => {
      const { targetPath, start, git, openDatabase } =
        await createRepositoryHistory(t);
      git("checkout", "--quiet", "--orphan", "fresh");
      const dir = join(targetPath, folder);
      if (folder) await mkdir(dir);
      const nested = folder === "nested/";
      if (nested) git("init", "-q", dir);
      const rule = folder + ".gitignore";
      const rules = join(targetPath, rule);
      if (!folder) await writeFile(rules, "");
      const name = folder ? folder + "free.tmp" : "source.ts";
      const file = join(targetPath, name);
      await writeFile(file, "original");
      await writeFile(
        join(nested ? dir : targetPath, ".git/info/exclude"),
        "private\n",
      );
      await writeFile(join(dir, "private"), "", { mode: 0 });
      const scanId = await start(targetPath);
      const db = openDatabase();
      const attempt = await review(
        db,
        scanId,
        `--- ${folder ? "/dev/null" : "a/" + rule}\n+++ b/${rule}\n@@ -0,0 +1 @@\n+${pattern}\n`,
      );
      assert.deepEqual(
        new Set(JSON.parse(attempt.replay_paths_json!)),
        new Set(nested ? [rule, folder, name] : [rule, name]),
      );
      await writeFile(rules, pattern + "\n");
      await attempt.check();
      await writeFile(file, "unrelated");
      await attempt.rejectDrift();
    },
  );

// Python listed a.txt before a/x. Earlier Node snapshots visited a/x first.
for (const nested of [false, true])
  linuxTest(
    `Python scans rejoin and component-ordered patches still verify for ${nested ? "nested" : "unborn"} Git repositories`,
    async (t) => {
      const { file, sibling, repo, command, request, openDatabase, legacy } =
        await legacyCheckout(t, nested);
      const python = nested
        ? "7488afbb3a916b84fd80c8745a3f14b218d3a382054da62f21c7ce624cbd394d"
        : "cfb7fe15950bd10114889f9521ad52473d47d46a4209d915fc3d8a292df2579b";
      await writeFile(join(repo, ".git/info/exclude"), "ignored-*\n");
      await writeFile(rawPath(repo, "ignored-\xff"), "");
      const prompt = () =>
        command("start-prompt-only-scan", { ...request, mode: "standard" });
      const { scanId } = (await prompt()).scan;
      const db = openDatabase();
      const setDigest = db.prepare(
        "UPDATE scans SET target_snapshot_digest=? WHERE id=?",
      );
      const prefix = "codex-security-snapshot/v1:sha256:";
      setDigest.run(prefix + python, scanId);
      assert.equal((await prompt()).scan.scanId, scanId);

      const retained = nested ? "nested/ignored-saved" : "ignored-saved";
      const hidden = join(repo, "ignored-saved");
      await writeFile(hidden, "original", { mode: 0o600 });
      const reviewed = await directoryContentDigest(
        request.targetPath,
        [],
        "checkout",
        "/usr/bin/git",
        { retained: [retained] },
      );
      const applied = prefix + hash("sha256", legacy + "\0" + reviewed);
      const verifyApplied = () =>
        snapshot(db, scanId, undefined, applied, JSON.stringify([retained]));
      assert.equal((await verifyApplied())?.digest, applied);
      await writeFile(hidden, "changed");
      await assert.rejects(verifyApplied(), /Working-tree contents changed/);

      const path = nested ? "nested/a/x" : "a/x";
      const attempt = await review(db, scanId, editedFile(path));
      assert.equal(attempt.base_content_digest, prefix + python);
      attempt.base_content_digest = legacy;
      setDigest.run(attempt.base_content_digest, scanId);
      assert.equal(await prepareTargetCheck(db, scanId)?.(), true);
      await writeFile(file, "after\n");
      await attempt.check();
      await writeFile(sibling, "unrelated\n");
      await attempt.rejectDrift();
    },
  );

linuxTest(
  "ordinary directory snapshots preserve component order, links, permissions and scan exclusion",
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

linuxTest(
  "patch integrity requires the original bytes under a trusted scan-local path",
  async (t) => {
    const { scanId, scanDir, db, scanRoot } = await createDeepScan(t);
    const path = join(scanDir, "saved.diff");
    const patch = Buffer.alloc(100000, 255);
    const digest = "sha256:" + hash("sha256", patch);
    await writeFile(path, patch);
    assert.equal(await verify(db, scanId, "./saved.diff", digest), undefined);
    assert.deepEqual(
      await verify(db, scanId, "./saved.diff", digest, {}),
      patch,
    );
    await symlink(path, join(scanDir, "linked.diff"));
    const reject = (name: string | null, error: RegExp) =>
      assert.rejects(verify(db, scanId, name, digest), error);
    for (const name of ["linked.diff", "a/../saved.diff", "missing"])
      await reject(name, /scan-local regular file/);
    await reject(null, /patch path and digest/);
    await writeFile(path, "altered");
    await reject("saved.diff", /Patch digest does not match/);
    await chmod(scanRoot, 0o777);
    try {
      await reject("saved.diff", /sticky bit/);
    } finally {
      await chmod(scanRoot, 0o700);
    }
  },
);

linuxTest(
  "directory snapshots retain POSIX names before and after git init",
  async (t) => {
    const { git, targetPath, scanId, db } = await scannedRepo(t);
    const repo = join(targetPath, "nested");
    await mkdir(repo);
    const name = "a\xff";
    await writeFile(rawPath(repo, name), "x", { mode: 0o600 });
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
    const nested = rawPath(targetPath, "n\xfe");
    await rename(repo, nested);
    const sibling = rawPath(targetPath, name);
    await writeFile(sibling, "before");
    const attempt = await review(db, scanId, addedFile("added"));
    await writeFile(join(targetPath, "added"), "new\n");
    await attempt.check();
    for (const file of [sibling, rawPath(nested, name)]) {
      await writeFile(file, "y");
      await attempt.rejectDrift();
      await writeFile(sibling, "before");
    }
  },
);

linuxTest(
  "a non-UTF-8 gitlink still requires a clean initialized submodule",
  async (t) => {
    const { targetPath, git } = await createRepositoryHistory(t);
    const revision = git("rev-parse", "HEAD").trim();
    git("clone", "--quiet", "--local", "--no-hardlinks", ".", "sub");
    const name = "sub\xff";
    const child = rawPath(targetPath, name);
    await rename(join(targetPath, "sub"), child);
    execFileSync(
      "/usr/bin/git",
      ["update-index", "--add", "-z", "--index-info"],
      {
        cwd: targetPath,
        env: gitFixtureEnv(),
        input: Buffer.from(`160000 ${revision}\t${name}\0`, "latin1"),
      },
    );
    const digest = () => worktreeContentDigest("/usr/bin/git", targetPath, ".");
    assert.ok(await digest());
    await writeFile(rawPath(child, "fixture.py"), "dirty\n");
    await assert.rejects(digest(), /Dirty Git submodules/);
  },
);

linuxTest(
  "an undecodable filter name cannot bypass command isolation in a UTF-8 locale",
  async (t) => {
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

linuxTest(
  "checkout comparison only fails when a configured filter would run",
  async (t) => {
    const { git, targetPath, scanId, db } = await scannedRepo(t);
    await writeFile(join(targetPath, "fixture.py"), "changed\n");
    const expected = checkout(
      git("rev-parse", "HEAD").trim(),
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

linuxTest("snapshots include stale and modified Git LFS files", async (t) => {
  const { git, targetPath, commit } = await createRepositoryHistory(t);
  const file = join(targetPath, "asset.bin");
  const data = Buffer.from([0, 1, 2]);
  await writeFile(
    file,
    `version https://git-lfs.github.com/spec/v1\noid sha256:${hash("sha256", data)}\nsize 3\n`,
  );
  await writeFile(join(targetPath, "empty.bin"), "");
  git("add", "asset.bin", "empty.bin");
  commit("-qm", "pointer");
  const revision = git("rev-parse", "HEAD").trim();
  const blob = git("rev-parse", "HEAD:asset.bin").trim();
  await writeFile(
    join(targetPath, ".git/info/attributes"),
    "*.bin filter=lfs -text\n",
  );
  git("config", "filter.lfs.clean", "git-lfs clean -- %f");
  git("config", "filter.lfs.process", "git-lfs filter-process");
  git("config", "filter.lfs.required", "true");
  const digest = () => worktreeContentDigest("/usr/bin/git", targetPath, ".");
  const before = await digest();
  assert.ok(before);
  await writeFile(file, data);
  git("update-index", "--cacheinfo", "100644", blob, "asset.bin");
  await utimes(file, 1, 1);
  await utimes(join(targetPath, "empty.bin"), 1, 1);
  assert.equal(await digest(), before);
  const refresh = checkoutGit(
    "/usr/bin/git",
    targetPath,
    ["status", "--porcelain"],
    { GIT_OPTIONAL_LOCKS: "1", NODE_OPTIONS: "--require=./must-not-load" },
  );
  assert.equal(refresh.status, 0);
  assert.equal(refresh.stdout.length, 0);
  assert.equal(await digest(), before);
  await writeFile(file, Buffer.from([0, 1, 3]));
  const after = await digest();
  assert.ok(after);
  assert.notEqual(after, before);

  git("config", "filter.lfs.process", "echo called > filter.result");
  assert.equal(await digest(), undefined);
  assert.equal(existsSync(join(targetPath, "filter.result")), false);
  git("config", "filter.lfs.process", "git-lfs filter-process");

  const parent = join(targetPath, "..", "parent");
  await mkdir(parent);
  const parentGit = (...args: string[]) => git("-C", parent, ...args);
  parentGit("init", "-q");
  parentGit("config", "user.name", "Test");
  parentGit("config", "user.email", "test@example.com");
  parentGit("update-index", "--add", "--cacheinfo", "160000", revision, "sub");
  parentGit("commit", "--no-gpg-sign", "-qm", "submodule");
  await rename(targetPath, join(parent, "sub"));
  const nested = () => worktreeContentDigest("/usr/bin/git", parent, ".");
  await assert.rejects(nested(), /Dirty Git submodules/);
  await writeFile(join(parent, "sub/asset.bin"), data);
  await utimes(join(parent, "sub/asset.bin"), 2, 2);
  assert.equal(await nested(), before);
});

function addedFile(name: string, line = "new") {
  return `--- /dev/null\n+++ b/${name}\n@@ -0,0 +1 @@\n+${line}\n`;
}

function editedFile(name: string) {
  return `--- a/${name}\n+++ b/${name}\n@@ -1 +1 @@\n-before\n+after\n`;
}

async function review(db: DatabaseSync, scanId: string, patch: string) {
  const scan = String(
    db.prepare("SELECT scan_dir FROM scans WHERE id=?").get(scanId)!.scan_dir,
  );
  const base = await snapshot(db, scanId);
  assert.ok(base);
  await writeFile(join(scan, "change.patch"), patch);
  const attempt = {
    base_revision: base.revision,
    base_content_digest: base.digest,
    replay_paths_json: validateNewPatch(db, scanId, Buffer.from(patch)),
    patch_path: "change.patch",
    patch_digest: "sha256:" + hash("sha256", patch),
    async check() {
      const capture = () =>
        snapshot(
          db,
          scanId,
          base.revision,
          undefined,
          attempt.replay_paths_json,
        );
      const observed = await capture();
      assert.ok(observed);
      assert.equal(await appliedDigest(db, scanId, attempt), observed.digest);
      assert.deepEqual(await capture(), observed);
    },
    rejectDrift: () =>
      assert.rejects(
        appliedDigest(db, scanId, attempt),
        /outside the reviewed patch/,
      ),
  };
  return attempt;
}

linuxTest(
  "reverse verification keeps a dirty base and untracked additions isolated from the checkout",
  async (t) => {
    const { git, targetPath, scanId, db } = await scannedRepo(t);
    const slot = join(targetPath, "slot");
    await assert.rejects(
      snapshot(db, scanId, undefined, undefined, '"slot"'),
      /Invalid saved remediation replay paths/u,
    );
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
      addedFile("added.txt") + editedFile("private.txt"),
    );
    await assert.rejects(
      appliedDigest(db, scanId, attempt),
      /checkout is unchanged/,
    );
    const added = join(targetPath, "added.txt");
    await writeFile(added, "new\n");
    await writeFile(privateFile, "after\n");
    await attempt.check();
    await mkdir(slot);
    await writeFile(join(slot, "extra"), "unrelated edit");
    await attempt.rejectDrift();
    await rm(slot, { recursive: true });
    await chmod(privateFile, 0o640);
    await attempt.rejectDrift();
    await chmod(privateFile, 0o600);
    await writeFile(preexisting, "unrelated edit\n");
    await attempt.rejectDrift();
    assert.ok(existsSync(added));
  },
);

for (const nested of [false, true])
  linuxTest(
    "reverse verification respects the Git index and ignores in " +
      (nested
        ? "an untracked repository"
        : "an unborn repository subdirectory"),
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
          editedFile(`${prefix}/tracked.md`) +
            addedFile(`${prefix}/added.ts`) +
            `--- a/${prefix}/removed.ts\n+++ /dev/null\n@@ -1 +0,0 @@\n-old\n`,
        );
        await writeFile(tracked, "after\n");
        await writeFile(join(src, "added.ts"), "new\n");
        await rm(join(src, "removed.ts"));
        await writeFile(join(src, "ignored.md"), "ignored\n");
        const indexTime = () =>
          statSync(join(root, ".git/index"), { bigint: true }).ctimeNs;
        const original = indexTime();
        await attempt.check();
        await writeFile(join(src, "unrelated.ts"), "drift\n");
        await attempt.rejectDrift();
        assert.equal(indexTime(), original);
      } finally {
        await chmod(root, 0o755);
      }
    },
  );

for (const unborn of [true, false]) {
  linuxTest(
    `reverse verification uses the ${unborn ? "unborn" : "nested"} Git inventory`,
    async (t) => {
      const { targetPath, start, openDatabase, git } =
        await createRepositoryHistory(t);
      if (unborn) git("checkout", "--quiet", "--orphan", "fresh");
      const scanId = await start(targetPath);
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
      const attempt = await review(db, scanId, editedFile("src/file"));
      await writeFile(file, "after\n");
      await writeFile(ignored, "changed cache\n");
      await attempt.check();
      await writeFile(local, "unrelated edit\n");
      await attempt.rejectDrift();
    },
  );
}

for (const scope of ["dep", "dep/src"]) {
  test(
    `replay binds unrelated additions inside an unborn gitlink at ${scope}`,
    { skip: process.platform === "win32" },
    async (t) => {
      const { targetPath, git, start, openDatabase } =
        await createRepositoryHistory(t);
      const ref = git("rev-parse", "HEAD").trim();
      git("checkout", "--quiet", "--orphan", "fresh");
      git("config", "core.ignorecase", "true");
      git("update-index", "--add", "--cacheinfo", `160000,${ref},dep`);
      const path = join(targetPath, scope);
      await mkdir(path, { recursive: true });
      await writeFile(join(path, "file"), "before\n");
      const direct = scope === "dep";
      if (direct) {
        await mkdir(join(path, "empty/.git"), { recursive: true });
        await writeFile(join(targetPath, ".git/info/exclude"), "dep/\n");
        const nested = join(path, "nested");
        git("init", "-q", nested);
        git("init", "-q", join(nested, "sub"));
        git(
          "-C",
          nested,
          "update-index",
          "--add",
          "--cacheinfo",
          `160000,${ref},sub`,
        );
        await writeFile(join(path, "nested/.git/info/exclude"), "ignored\n");
        await writeFile(join(path, "nested/sub/local.tmp"), "before");
      }
      const scanId = await start(path);
      const db = openDatabase();
      const attempt = await review(
        db,
        scanId,
        direct
          ? editedFile("file") +
              addedFile("empty/new") +
              addedFile("nested/sub/.gitignore", "*.tmp")
          : addedFile(".gitignore", "*.tmp"),
      );
      if (direct) {
        await writeFile(join(path, "file"), "after\n");
        await writeFile(join(path, "empty/new"), "new\n");
        await writeFile(join(path, "nested/sub/.gitignore"), "*.tmp\n");
        await writeFile(join(path, "nested/ignored"), "cache");
      } else await writeFile(join(path, ".gitignore"), "*.tmp\n");
      await attempt.check();
      if (direct) {
        await writeFile(join(path, "nested/sub/local.tmp"), "drift");
        await attempt.rejectDrift();
        await writeFile(join(path, "nested/sub/local.tmp"), "before");
      }
      await writeFile(join(path, "extra"), "drift");
      await attempt.rejectDrift();
    },
  );
}

test("reversal preserves only pre-existing parents of added files", async (t) => {
  const { db, scanId, targetPath } = await createDeepScan(t);
  const lib = join(targetPath, "lib");
  await mkdir(lib, { mode: 0o700 });
  const attempt = await review(db, scanId, addedFile("lib/new/added"));
  await mkdir(join(lib, "new"));
  await writeFile(join(lib, "new/added"), "new\n");
  await attempt.check();
  await writeFile(join(lib, "extra"), "drift");
  await attempt.rejectDrift();
});

test(
  "folder snapshots and patch replay omit unreadable subdirectory contents",
  { skip: process.platform === "win32" || process.getuid?.() === 0 },
  async (t) => {
    const { db, scanId, targetPath } = await createDeepScan(t);
    const locked = join(targetPath, "data", "locked");
    await mkdir(locked, { recursive: true });
    const file = join(locked, "private");
    await writeFile(file, "before");
    const digest = (mode?: "source" | "evidence") =>
      directoryContentDigest(targetPath, [], mode, gitPath);
    const readable = await digest();
    await chmod(locked, 0);
    try {
      const before = await digest();
      assert.ok(before);
      assert.notEqual(before, readable);
      const attempt = await review(db, scanId, addedFile("data/added"));
      await writeFile(join(targetPath, "data", "added"), "new\n");
      await attempt.check();
      await assert.rejects(digest("source"), /EACCES/);
      await assert.rejects(digest("evidence"), /EACCES/);

      // Permission changes count even if we still cannot list the directory.
      await chmod(locked, 0o100);
      await attempt.rejectDrift();
      const searchable = await digest();
      await writeFile(file, "changed");
      assert.equal(await digest(), searchable);
      await writeFile(join(targetPath, "fixture.py"), "changed");
      assert.notEqual(await digest(), searchable);

      await chmod(targetPath, 0);
      await assert.rejects(digest(), /EACCES/);
      await chmod(targetPath, 0o700);
      await chmod(locked, 0o700);
      fixtureGit(targetPath, ["init", "-q"]);
      fixtureGit(targetPath, ["config", "core.ignorecase", "false"]);
      fixtureGit(targetPath, ["add", "data"]);
      fixtureGit(targetPath, ["commit", "--no-gpg-sign", "-qm", "track data"]);
      await chmod(locked, 0);
      await assert.rejects(digest(), /EACCES/);
    } finally {
      await chmod(targetPath, 0o700);
      await chmod(locked, 0o700);
    }
  },
);

test("reverse verification accepts a linked temporary directory", async (t) => {
  const { db, scanId, targetPath } = await createDeepScan(t);
  // macOS reports TMPDIR below /var, a link to /private/var.
  const alias = join(targetPath, "..", "linked-tmp");
  await symlink(tmpdir(), alias, "junction");
  t.after(replaceEnvironment({ TMPDIR: alias, TEMP: alias }));
  assert.equal(tmpdir(), alias);
  const attempt = await review(db, scanId, addedFile("added"));
  await writeFile(join(targetPath, "added"), "new\n");
  await attempt.check();
});

linuxTest(
  "scoped replay binds files hidden by new ignore rules and skips siblings",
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
    const attempt = await review(db, scanId, addedFile(".gitignore", "*.tmp"));
    await writeFile(join(targetPath, "sibling"), "", { mode: 0 });
    await writeFile(join(src, ".gitignore"), "*.tmp\n");
    await attempt.check();
    await writeFile(file, "unrelated");
    await attempt.rejectDrift();
  },
);

linuxTest(
  "changing ignore rules preserves the existing digest for visible files",
  async (t) => {
    const { db, scanId, targetPath } = await scannedRepo(t);
    await writeFile(join(targetPath, "local.conf"), "present\n");
    const attempt = await review(db, scanId, addedFile(".gitignore", "*.tmp"));
    await writeFile(join(targetPath, ".gitignore"), "*.tmp\n");
    assert.equal(
      await appliedDigest(db, scanId, attempt),
      (await snapshot(db, scanId))?.digest,
    );
  },
);
