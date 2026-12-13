import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { hash } from "node:crypto";
import { chmod, mkdir, rename, rm, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { importSource } from "./import-module.ts";
import {
  createWorkbenchFixture,
  isolatedScript,
} from "./workbench-command-fixture.ts";
import { createRepositoryHistory } from "./workbench-repository-fixture.ts";

const {
  remediationCheckoutSnapshot: snapshot,
  requireMatchingPatchDigest: verify,
} = (await importSource(
  "src/workbench/remediation-checkout.ts",
)) as typeof import("../src/workbench/remediation-checkout.ts");

async function reference(state: string, scanId: string, legacy = false) {
  const { stdout } = await isolatedScript(
    "-c",
    `
import os, json, sqlite3, sys
sys.path.insert(0, os.getcwd())
import workbench_target as target
from pathlib import Path
db = sqlite3.connect(sys.argv[1])
db.row_factory = sqlite3.Row
scan = db.execute('SELECT * FROM scans WHERE id=?', (sys.argv[2],)).fetchone()
revision, digest = target.remediation_checkout_snapshot(scan)
if sys.argv[3] == "true":
    digest = target._git_content_digest(Path(scan["target_path"]), ".", None, None, False)
print(json.dumps(dict(revision=revision, digest=digest)))
`,
    join(state, "workbench.sqlite3"),
    scanId,
    String(legacy),
  );
  return JSON.parse(stdout);
}

test(
  "remediation compares the registered revision and Python's stable and historical Git snapshots",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { start, targetPath, state, openDatabase, git } =
      await createRepositoryHistory(t);
    const scanId = await start(targetPath);
    const db = openDatabase();
    const clean = await reference(state, scanId);
    assert.deepEqual(await snapshot(db, scanId), clean);
    await writeFile(join(targetPath, "fixture.py"), Buffer.from([255, 10]));
    git("config", "diff.noprefix", "true");
    const dirty = await reference(state, scanId);
    assert.deepEqual(await snapshot(db, scanId), dirty);
    const legacy = await reference(state, scanId, true);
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
      await reference(state, scanId),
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
    const { command, request, targetPath, state, openDatabase } =
      await createWorkbenchFixture(t);
    const {
      deepScan: { scanId },
    } = await command("begin-deep-scan", request);
    const db = openDatabase();
    const excluded = join(targetPath, "nested-output");
    db.prepare("UPDATE scans SET scan_dir=? WHERE id=?").run(excluded, scanId);
    await mkdir(excluded);
    await mkdir(join(targetPath, "a"));
    await writeFile(join(targetPath, "a", "🗝"), Buffer.alloc(80000, 0xff));
    await writeFile(join(targetPath, "a.file"), "text");
    await symlink("missing", join(targetPath, "link"));
    const captured = await reference(state, scanId);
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
    const { start, targetPath, state, openDatabase, git } =
      await createRepositoryHistory(t);
    const scanId = await start(targetPath);
    const db = openDatabase();
    await writeFile(join(targetPath, "fixture.py"), "changed\n");
    const expected = await reference(state, scanId);
    const attributes = join(targetPath, ".git", "info", "attributes");
    for (const setting of ["clean", "process"]) {
      const key = "filter.Compare.Fixture." + setting;
      git("config", key, "echo called > filter.result");
      await writeFile(attributes, "*.other filter=Compare.Fixture\n");
      assert.deepEqual(await snapshot(db, scanId), expected);
      assert.deepEqual(await reference(state, scanId), expected);
      await writeFile(attributes, "*.py filter=Compare.Fixture\n");
      assert.equal(await snapshot(db, scanId), undefined);
      await assert.rejects(reference(state, scanId), /clean filter/u);
      assert.equal(existsSync(join(targetPath, "filter.result")), false);
      git("config", "--unset", key);
    }
  },
);
