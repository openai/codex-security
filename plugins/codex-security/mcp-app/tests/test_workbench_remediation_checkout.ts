import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { hash } from "node:crypto";
import { chmod, mkdir, rename, rm, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { importSource } from "./import-module.ts";
import { createWorkbenchFixture } from "./workbench-command-fixture.ts";
import { createRepositoryHistory } from "./workbench-repository-fixture.ts";

const {
  remediationCheckoutSnapshot: snapshot,
  requireMatchingPatchDigest: verify,
} = (await importSource(
  "src/workbench/remediation-checkout.ts",
)) as typeof import("../src/workbench/remediation-checkout.ts");

// Snapshot v1 hashes from the original implementation for these exact changes.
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
      "cb1a26bcd08e3a0d162e94ad4f1fdfc4868b80189e98061c469dee1f6a1cd4f8",
    );
    assert.deepEqual(await snapshot(db, scanId), dirty);
    const legacy = checkout(
      clean.revision,
      "e6071664b4ef2af500f4359b9844bd7a9ef5947e45ad2a43bbdfaa32b3ebcde7",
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
    await writeFile(join(targetPath, "untracked"), "new");
    assert.deepEqual(
      await snapshot(db, scanId),
      checkout(
        clean.revision,
        "636981afbd7d460bfbdd6678bba594885b209ab64c8bda62ce5fbd2377cc3470",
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
    assert.equal(await snapshot(db, scanId), undefined);
  },
);

test(
  "ordinary directory snapshots preserve component order, links, permissions and scan exclusion",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { command, request, targetPath, openDatabase } =
      await createWorkbenchFixture(t);
    const {
      deepScan: { scanId },
    } = await command("begin-deep-scan", request);
    const db = openDatabase();
    const excluded = join(targetPath, "nested-output");
    db.prepare("UPDATE scans SET scan_dir=? WHERE id=?").run(excluded, scanId);
    await mkdir(excluded);
    await mkdir(join(targetPath, "a"));
    await writeFile(join(targetPath, "a", "🗝"), Buffer.alloc(80000, 0xff), {
      mode: 0o600,
    });
    await writeFile(join(targetPath, "a.file"), "text", { mode: 0o600 });
    await symlink("missing", join(targetPath, "link"));
    const captured = checkout(
      "unversioned",
      "c00a10862d8da50170fc28c9ca5b8395d37dae83a171bce8b84da79f3770b15a",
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
    const { command, request, openDatabase, scanRoot } =
      await createWorkbenchFixture(t);
    const {
      deepScan: { scanId, scanDir },
    } = await command("begin-deep-scan", request);
    const db = openDatabase();
    const path = join(scanDir, "saved.diff");
    const patch = Buffer.alloc(100000, 255);
    const digest = "sha256:" + hash("sha256", patch);
    await writeFile(path, patch);
    assert.equal(await verify(db, scanId, "./saved.diff", digest), true);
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
      "8f8955de2d1105fdd0bf70d049a3104b6f7ab881923da11dbffbee35a4f4e033",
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
  },
);

test(
  "reverse verification keeps a dirty base and untracked additions isolated from the checkout",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { appliedDigest } = await importSource(
      "src/workbench/reviewed-patch.ts",
    );
    const { start, targetPath, openDatabase } =
      await createRepositoryHistory(t);
    const scanId = await start(targetPath);
    const db = openDatabase();
    const scan = String(
      db.prepare("SELECT scan_dir FROM scans WHERE id=?").get(scanId)!.scan_dir,
    );
    const preexisting = join(targetPath, "local.txt");
    await writeFile(preexisting, "present before the review\n");
    await writeFile(join(targetPath, "fixture.py"), "already changed\n");
    const base = await snapshot(db, scanId);
    assert.ok(base);
    const patch = Buffer.from(
      "--- /dev/null\n+++ b/added.txt\n@@ -0,0 +1 @@\n+new\n",
    );
    const attempt = {
      base_revision: base.revision,
      base_content_digest: base.digest,
      patch_path: "change.patch",
      patch_digest: "sha256:" + hash("sha256", patch),
    };
    await writeFile(join(scan, attempt.patch_path), patch);
    await assert.rejects(
      appliedDigest(db, scanId, attempt),
      /checkout is unchanged/,
    );
    const added = join(targetPath, "added.txt");
    await writeFile(added, "new\n");
    const observed = await snapshot(db, scanId);
    assert.ok(observed);
    assert.equal(await appliedDigest(db, scanId, attempt), observed.digest);
    assert.deepEqual(await snapshot(db, scanId), observed);
    await writeFile(preexisting, "unrelated edit\n");
    await assert.rejects(
      appliedDigest(db, scanId, attempt),
      /outside the reviewed patch/,
    );
    assert.ok(existsSync(added));
  },
);
