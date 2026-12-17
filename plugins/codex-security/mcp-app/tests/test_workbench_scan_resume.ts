import assert from "node:assert/strict";
import { unlinkSync, writeFileSync } from "node:fs";
import {
  mkdir,
  readFile,
  readdir,
  rename,
  symlink,
  unlink,
  writeFile,
} from "node:fs/promises";
import { join, sep } from "node:path";
import { test } from "node:test";
import { bundledMcpDefine, importSource } from "./import-module.ts";
import { apiSurface } from "./scan-draft-fixture.ts";
import {
  createWorkbenchFixture,
  pluginRoot,
  writePrivateFile,
} from "./workbench-command-fixture.ts";
import { createRepositoryHistory } from "./workbench-repository-fixture.ts";

const { registerCliScan } = await importSource(
  "src/workbench/scan-registration.ts",
);
const { resumeCliScan } = await importSource("src/workbench/scan-resume.ts", {
  define: bundledMcpDefine("helpers"),
});
const { restoreArchive } = await importSource("src/workbench/scan-archive.ts");
const linux = { skip: process.platform !== "linux" };

test("registration and resume use native worktree roots and POSIX Git prefixes", async () => {
  const { worktreeLocation } = await importSource(
    "src/workbench/registration-target.ts",
  );
  const root = join(import.meta.dirname, "checkout");
  const location = (targetPath: string) =>
    worktreeLocation({
      target: { targetPath },
      git: () => root.replaceAll(sep, "/"),
    });
  assert.deepEqual(location(root), { root, prefix: "." });
  assert.deepEqual(location(join(root, "apps", "web")), {
    root,
    prefix: "apps/web",
  });
  assert.equal(location(join(root, "..", "other")), undefined);
});

test(
  "resume checks the session, Git contents, and original checkout",
  linux,
  async (t) => {
    const {
      command,
      git,
      state,
      openDatabase,
      scanRoot,
      targetPath: repository,
    } = await createRepositoryHistory(t);
    const scanDir = join(scanRoot, "output");
    await mkdir(scanDir, { recursive: true, mode: 0o700 });
    await writeFile(join(repository, "log.txt"), "untracked");
    const recipe = {
      repository,
      mode: "standard",
      config: {},
      target: { kind: "paths", paths: ["fixture.py"] },
    };
    const registration = JSON.stringify({
      recipe,
      userContext: "scan\0context",
      hosted: true,
    });
    const { scanId } = await registerCliScan(
      join(state, "workbench.sqlite3"),
      { repository, scanDir, registration },
      pluginRoot,
    );
    const db = openDatabase();
    const compare = async () => {
      const actual = await resumeCliScan(db, scanId.slice(0, 8), true);
      const expected = await command("get-cli-scan-resume", {
        scanId,
        allowUnavailable: true,
      });
      assert.deepEqual(actual, expected);
      return actual;
    };
    assert.match((await compare()).unavailable, /original owning/);
    db.prepare(
      "UPDATE scans SET continuation_thread_id='owner' WHERE id=?",
    ).run(scanId);
    assert.equal((await compare()).recipe._codexSecurityHostedScanId, scanId);
    // The SDK inspects again before starting a resumed turn. An edit during
    // that inspection cannot be detected at completion if it is restored.
    for (const name of ["fixture.py", "late.txt"]) {
      const inspection = resumeCliScan(db, scanId, true);
      writeFileSync(join(repository, name), "edited during digest");
      const result = await inspection;
      if (name === "fixture.py") git("checkout", "--", name);
      else unlinkSync(join(repository, name));
      assert.equal(result.recipe, undefined);
      assert.equal((await compare()).recipe._codexSecurityHostedScanId, scanId);
    }
    // The digest is the same across empty commits. Resume must check HEAD
    // again after the asynchronous digest calculation.
    const pending = resumeCliScan(db, scanId, true);
    git(
      "-c",
      "user.name=Fixture",
      "-c",
      "user.email=fixture@example.invalid",
      "commit",
      "--allow-empty",
      "--no-gpg-sign",
      "-qm",
      "new head",
    );
    assert.match((await pending).unavailable, /revision or contents changed/);
    git("checkout", "--quiet", "--detach", "HEAD~1");
    const extra = join(repository, "new.ts");
    await writeFile(extra, "export {};");
    assert.match((await compare()).unavailable, /contents changed/);
    await unlink(extra);
    await writeFile(join(repository, "fixture.py"), "edited");
    assert.match((await compare()).unavailable, /contents changed/);
    await rename(repository, repository + "-moved");
    await symlink(repository + "-moved", repository);
    assert.match((await compare()).unavailable, /replaced/);
    db.prepare("UPDATE scans SET status='failed' WHERE id=?").run(scanId);
    await assert.rejects(resumeCliScan(db, scanId), /requires a running scan/);
  },
);

for (const inline of [false, true])
  test(
    `finished Deep resume verifies the original ${inline ? "inline" : "external"} seal without republishing`,
    linux,
    async (t) => {
      const {
        command,
        openDatabase,
        request,
        targetPath: repository,
      } = await createWorkbenchFixture(t);
      const {
        deepScan: { scanId, scanDir },
      } = await command("begin-deep-scan", request);
      const db = openDatabase();
      const compare = async () => {
        const actual = await resumeCliScan(db, scanId, true);
        const expected = await command("get-cli-scan-resume", {
          scanId,
          allowUnavailable: true,
        });
        assert.deepEqual(actual, expected);
        return actual;
      };
      db.prepare(
        `UPDATE scans SET recipe_json=?, continuation_thread_id='owner',
         handoff_status='delivered',handoff_claim_token=NULL WHERE id=?`,
      ).run(
        JSON.stringify({
          repository,
          mode: "deep",
          config: {},
          target: { kind: "repository", paths: [] },
        }),
        scanId,
      );
      const manifest = join(scanDir, "scan-manifest.json");
      await writePrivateFile(manifest, "{");
      const { contract } = await compare();
      db.prepare(
        `UPDATE deep_scan_runs SET status='succeeded',terminal_reason='saturated',
         manifest_path=? WHERE scan_id=?`,
      ).run(manifest, scanId);
      assert.match(
        (await resumeCliScan(db, scanId, true)).unavailable,
        /Cannot resume sealed scan/,
      );
      await unlink(manifest);
      assert.ok(!("sealedProducerVersion" in (await compare())));
      const receipt = "artifacts/review.md";
      await writePrivateFile(join(scanDir, receipt), "review");
      await writePrivateFile(
        join(scanDir, "findings.json"),
        JSON.stringify({ findings: [] }),
      );
      const reviewState = {
        surfaces: [apiSurface("no_issue_found", [receipt])],
        deferred: [],
        explicitExclusions: [],
      };
      if (!inline)
        await writePrivateFile(
          join(scanDir, "coverage.json"),
          JSON.stringify(reviewState),
        );
      await writePrivateFile(
        manifest,
        JSON.stringify({
          scan: {
            target: { kind: contract.target.allowedKinds[0] },
            scope: { includePaths: ["."], excludePaths: [] },
            mode: "deep_repository",
            artifacts: [],
            ...(inline ? { reviewState } : { coverageRef: "coverage.json" }),
          },
        }),
      );
      assert.ok(!("sealedProducerVersion" in (await compare())));
      const draft = await readFile(manifest);
      if (inline) {
        db.exec(`CREATE TRIGGER interrupt_seal BEFORE UPDATE OF finalized_review_json ON scans
          WHEN OLD.finalized_review_json IS NOT NULL
          BEGIN SELECT RAISE(ABORT, 'interrupted seal'); END;`);
        await assert.rejects(
          command("prepare-scan-completion", { scanId }),
          /interrupted seal/,
        );
        db.exec("DROP TRIGGER interrupt_seal");
        // Recreate a stop between recording the selection and publishing the seal.
        await writeFile(manifest, draft);
        const findings = join(scanDir, "findings.json");
        const savedFindings = await readFile(findings);
        assert.ok((await compare()).recipe);
        await writeFile(findings, '{"findings":[]}');
        assert.match(
          (await compare()).unavailable,
          /Cannot resume sealed scan/,
        );
        await writeFile(findings, savedFindings);
        await unlink(manifest);
        assert.match(
          (await compare()).unavailable,
          /Cannot resume sealed scan/,
        );
        await writePrivateFile(manifest, draft.toString() + " ");
        assert.match(
          (await compare()).unavailable,
          /Cannot resume sealed scan/,
        );
        await writeFile(manifest, draft);
      }
      await command("prepare-scan-completion", { scanId });
      const published = await readFile(manifest, "utf8");
      const saved = JSON.parse(published);
      assert.equal(
        (await compare()).sealedProducerVersion,
        saved.scan.producer.version,
      );
      assert.equal(await readFile(manifest, "utf8"), published);
      if (inline) {
        await writeFile(manifest, draft);
        assert.match(
          (await compare()).unavailable,
          /Cannot resume sealed scan/,
        );
      }
      saved.scan.producer.version = "0.0.8";
      await writeFile(manifest, JSON.stringify(saved));
      if (inline) {
        // The saved review still describes the exact prepared manifest.
        assert.match(
          (await resumeCliScan(db, scanId, true)).unavailable,
          /Cannot resume sealed scan/,
        );
        return;
      }
      assert.equal((await compare()).sealedProducerVersion, "0.0.8");
      // An interrupted stopped-scan publication needs its own recovery logic.
      const freeze = db.prepare(
        `UPDATE scans SET seal_manifest_digest=?, retained_source_digests_json=? WHERE id=?`,
      );
      freeze.run("sha256:" + "0".repeat(64), null, scanId);
      assert.match(
        (await resumeCliScan(db, scanId, true)).unavailable,
        /Cannot resume sealed scan/,
      );
      freeze.run(null, "{}", scanId);
      assert.match(
        (await resumeCliScan(db, scanId, true)).unavailable,
        /Cannot resume sealed scan/,
      );
      freeze.run(null, null, scanId);
      await writeFile(
        manifest,
        JSON.stringify({ ...saved, scan: { ...saved.scan, id: "different" } }),
      );
      assert.match((await compare()).unavailable, /manifest.scan.id/);
      await writeFile(
        manifest,
        JSON.stringify({
          ...saved,
          scan: {
            ...saved.scan,
            producer: { name: "different", version: "0.0.8" },
          },
        }),
      );
      assert.match((await compare()).unavailable, /workbench producer/);
      await writeFile(manifest, JSON.stringify(saved));
      await writeFile(join(scanDir, receipt), "changed");
      assert.match((await compare()).unavailable, /sealed artifact changed/);
      await assert.rejects(
        resumeCliScan(db, scanId),
        /Cannot resume sealed scan:/,
      );
      db.prepare(
        "UPDATE scans SET continuation_thread_id='other' WHERE id=?",
      ).run(scanId);
      assert.match((await compare()).unavailable, /original owning/);
      db.prepare(
        "UPDATE scans SET continuation_thread_id='owner' WHERE id=?",
      ).run(scanId);
      await unlink(join(scanDir, receipt));
      assert.match((await compare()).unavailable, /expected a file/);
      await writeFile(join(scanDir, receipt), "review");
      saved.scan.artifacts = saved.scan.artifacts.filter(
        (entry: { path: string }) => entry.path !== receipt,
      );
      await writeFile(manifest, JSON.stringify(saved));
      assert.match(
        (await compare()).unavailable,
        /coverage receipt is missing/,
      );
    },
  );

test(
  "archive registration moves the artifact index and rolls back failed replacement",
  linux,
  async (t) => {
    const {
      state,
      openDatabase,
      scanRoot,
      targetPath: repository,
    } = await createWorkbenchFixture(t);
    const scanDir = join(scanRoot, "output");
    await mkdir(scanDir, { recursive: true, mode: 0o700 });
    const registration = JSON.stringify({
      recipe: {
        repository,
        mode: "deep",
        config: {},
        target: { kind: "repository", paths: [] },
      },
    });
    const register = (flags: object = {}) =>
      registerCliScan(
        join(state, "workbench.sqlite3"),
        { repository, scanDir, registration, ...flags },
        pluginRoot,
      );
    const { scanId } = await register();
    const db = openDatabase(),
      artifact = join(scanDir, "report.md");
    const flags = { archiveExisting: true, parentScanId: scanId };
    await writeFile(artifact, "private report");
    await assert.rejects(register(flags), /running scan/);
    db.prepare("UPDATE scans SET status='failed' WHERE id=?").run(scanId);
    db.prepare(
      "INSERT INTO scan_artifacts(scan_id,kind,path,created_at) VALUES (?,'markdownReport',?,'now')",
    ).run(scanId, artifact);
    const path = () =>
      db.prepare("SELECT path FROM scan_artifacts WHERE scan_id=?").get(scanId)!
        .path;
    db.exec("UPDATE workspaces SET rejected_checkout_roots_json='[]'");
    await assert.rejects(register(flags), /saved checkout boundaries/);
    db.exec("UPDATE workspaces SET rejected_checkout_roots_json=NULL");
    assert.equal(path(), artifact);
    assert.equal(await readFile(artifact, "utf8"), "private report");
    db.exec(
      "CREATE TRIGGER fail_insert BEFORE INSERT ON scans BEGIN SELECT RAISE(ABORT,'stop'); END",
    );
    await assert.rejects(register(flags), /stop/);
    assert.equal(path(), artifact);
    assert.equal(await readFile(artifact, "utf8"), "private report");
    assert.deepEqual(await readdir(scanRoot), ["output"]);
    db.exec("DROP TRIGGER fail_insert");
    const next = await register(flags);
    assert.equal(path(), join(next.archivedScanDir, "report.md"));
    assert.equal(await readFile(String(path()), "utf8"), "private report");
    assert.deepEqual(await readdir(scanDir), []);
    assert.equal(
      db
        .prepare("SELECT parent_scan_id FROM scans WHERE id=?")
        .get(next.scanId)!.parent_scan_id,
      scanId,
    );
    assert.equal(
      restoreArchive(db, { scanDir, archivedScanDir: next.archivedScanDir })
        .disposition,
      "already-recorded",
    );
    await assert.rejects(
      register({ ...flags, scanDir: state }),
      /workbench state/,
    );
  },
);

test(
  "archive and restore preserve nested scans and completion locks",
  linux,
  async (t) => {
    const {
      state,
      openDatabase,
      scanRoot,
      targetPath: repository,
    } = await createWorkbenchFixture(t);
    const scanDir = join(scanRoot, "output");
    const archivedScanDir = scanDir + ".previous-client";
    const child = join(archivedScanDir, "child");
    const registration = JSON.stringify({
      recipe: {
        repository,
        mode: "standard",
        config: {},
        target: { kind: "repository", paths: [] },
      },
    });
    const register = (dir: string, sibling?: string) =>
      registerCliScan(
        join(state, "workbench.sqlite3"),
        {
          repository,
          scanDir: dir,
          registration,
          archiveExisting: true,
          archivedScanDir: sibling,
        },
        pluginRoot,
      );
    await mkdir(child, { recursive: true, mode: 0o700 });
    await mkdir(scanDir, { mode: 0o700 });
    const { scanId } = await register(child);
    const db = openDatabase();
    await writeFile(join(child, "marker"), "saved");
    const nested = /another registered scan/;
    await assert.rejects(register(archivedScanDir), nested);
    await assert.rejects(register(scanDir, archivedScanDir), nested);
    assert.throws(
      () => restoreArchive(db, { scanDir, archivedScanDir }),
      nested,
    );

    const locks = join(state, "completion-locks");
    await mkdir(locks, { recursive: true, mode: 0o700 });
    await writeFile(join(locks, "marker"), "saved");
    await assert.rejects(register(locks), /workbench state/);
    assert.equal(await readFile(join(locks, "marker"), "utf8"), "saved");
    assert.deepEqual(await readdir(scanDir), []);
    assert.equal(await readFile(join(child, "marker"), "utf8"), "saved");
    assert.equal(
      db.prepare("SELECT scan_dir FROM scans WHERE id=?").get(scanId)!.scan_dir,
      child,
    );

    // A sibling sharing only the name prefix does not prevent reuse.
    await writeFile(join(scanDir, "other"), "unrelated");
    assert.ok((await register(scanDir)).archivedScanDir);
  },
);

test(
  "direct and CLI restore agree at the archive name byte boundary",
  linux,
  async (t) => {
    const {
      state,
      openDatabase,
      scanRoot,
      targetPath: repository,
      runWorkbench,
    } = await createWorkbenchFixture(t);
    for (const name of ["a".repeat(237), "a".repeat(238), "é".repeat(119)]) {
      const scanDir = join(scanRoot, name);
      await mkdir(scanDir, { recursive: true, mode: 0o700 });
      await writeFile(join(scanDir, "marker"), "saved");
      const registration = JSON.stringify({
        recipe: {
          repository,
          mode: "standard",
          config: {},
          target: { kind: "repository", paths: [] },
        },
      });
      const { scanId, archivedScanDir } = await registerCliScan(
        join(state, "workbench.sqlite3"),
        { repository, scanDir, registration, archiveExisting: true },
        pluginRoot,
      );
      const expected = await runWorkbench([
        "restore-cli-scan-archive",
        "--scan-dir",
        scanDir,
        "--archived-scan-dir",
        archivedScanDir,
        "--previous-scan-id",
        scanId,
      ]);
      assert.equal(expected.disposition, "restored");
      await rename(scanDir, archivedScanDir);
      const db = openDatabase();
      assert.throws(
        () => restoreArchive(db, { scanDir: scanDir + "x", archivedScanDir }),
        /previous sibling/,
      );
      assert.deepEqual(
        restoreArchive(db, {
          scanDir,
          archivedScanDir,
          previousScanId: scanId,
        }),
        expected,
      );
      assert.equal(await readFile(join(scanDir, "marker"), "utf8"), "saved");
    }
  },
);

test(
  "restore only touches a matching unrecorded previous sibling",
  linux,
  async (t) => {
    const {
      state,
      openDatabase,
      scanRoot,
      targetPath: repository,
    } = await createWorkbenchFixture(t);
    const scanDir = join(scanRoot, "output"),
      archivedScanDir = scanDir + ".previous-one";
    await mkdir(scanDir, { recursive: true, mode: 0o700 });
    const registration = JSON.stringify({
      recipe: {
        repository,
        mode: "standard",
        config: {},
        target: { kind: "repository", paths: [] },
      },
    });
    const { scanId } = await registerCliScan(
      join(state, "workbench.sqlite3"),
      { repository, scanDir, registration },
      pluginRoot,
    );
    const db = openDatabase();
    await mkdir(archivedScanDir, { mode: 0o700 });
    await writeFile(join(archivedScanDir, "file"), "old");
    assert.equal(
      restoreArchive(db, { scanDir, archivedScanDir }).disposition,
      "ownership-changed",
    );
    assert.throws(
      () =>
        restoreArchive(db, {
          scanDir,
          archivedScanDir: repository,
          previousScanId: scanId,
        }),
      /previous sibling/,
    );
    const roots = db.prepare(
      "UPDATE workspaces SET rejected_checkout_roots_json=?",
    );
    for (const invalid of ["[]", "null", "{", '["relative"]']) {
      roots.run(invalid);
      assert.throws(
        () =>
          restoreArchive(db, {
            scanDir,
            archivedScanDir,
            previousScanId: scanId,
          }),
        /saved checkout boundaries/,
      );
    }
    roots.run(JSON.stringify([join(archivedScanDir, "checkout")]));
    assert.throws(
      () =>
        restoreArchive(db, {
          scanDir,
          archivedScanDir,
          previousScanId: scanId,
        }),
      /containing a saved checkout/,
    );
    assert.equal(await readFile(join(archivedScanDir, "file"), "utf8"), "old");
    roots.run(JSON.stringify([repository]));
    assert.equal(
      restoreArchive(db, { scanDir, archivedScanDir, previousScanId: scanId })
        .disposition,
      "restored",
    );
    assert.equal(await readFile(join(scanDir, "file"), "utf8"), "old");
  },
);

test(
  "resume and completion use the registered file set before the first commit",
  linux,
  async (t) => {
    const { targetWarning } = await importSource(
      "src/workbench/completion-target.ts",
    );
    const {
      targetPath: repository,
      git,
      state,
      scanRoot,
      openDatabase,
    } = await createRepositoryHistory(t);
    git("checkout", "--quiet", "--orphan", "fresh");
    await writeFile(join(repository, ".gitignore"), "ignored\n");
    const raw = Buffer.concat([
      Buffer.from(repository + "/source-"),
      Buffer.of(255),
      Buffer.from(".ts"),
    ]);
    await writeFile(raw, "x");
    const scanDir = join(scanRoot, "first");
    await mkdir(scanDir, { recursive: true, mode: 0o700 });
    const recipe = {
      repository,
      mode: "standard",
      config: {},
      target: { kind: "repository", paths: [] },
    };
    const { scanId } = await registerCliScan(
      join(state, "workbench.sqlite3"),
      { repository, scanDir, registration: JSON.stringify({ recipe }) },
      pluginRoot,
    );
    const db = openDatabase();
    db.prepare(
      "UPDATE scans SET continuation_thread_id='owner' WHERE id=?",
    ).run(scanId);
    const query = db.prepare("SELECT * FROM scans WHERE id=?");
    query.setReadBigInts(true);
    const scan = query.get(scanId)!;
    await writeFile(join(repository, "ignored"), "transient");
    assert.equal((await resumeCliScan(db, scanId, true)).scanId, scanId);
    assert.equal(await targetWarning(db, scan), null);
    const replacement = join(repository, "source-\ufffd.ts");
    await rename(raw, replacement);
    await assert.rejects(resumeCliScan(db, scanId), /contents changed/);
    await rename(replacement, raw);
    await writeFile(join(repository, "fixture.py"), "modified");
    assert.match(
      (await resumeCliScan(db, scanId, true)).unavailable,
      /contents changed/,
    );
    assert.match(await targetWarning(db, scan), /Directory contents changed/);
  },
);

test(
  "budget recovery without a draft manifest verifies the pending head and findings on resume",
  linux,
  async (t) => {
    const {
      targetPath: repository,
      request,
      command,
      openDatabase,
    } = await createWorkbenchFixture(t);
    const {
      deepScan: { scanId, scanDir },
    } = await command("begin-deep-scan", request);
    const db = openDatabase();
    db.prepare(
      `UPDATE scans SET recipe_json=?, continuation_thread_id='owner',
       handoff_status='delivered',handoff_claim_token=NULL WHERE id=?`,
    ).run(
      JSON.stringify({
        repository,
        mode: "deep",
        config: {},
        target: { kind: "repository", paths: [] },
        maxCostUsd: 1,
      }),
      scanId,
    );
    const discovery = join(scanDir, "artifacts", "02_discovery");
    db.prepare(
      `UPDATE deep_scan_runs SET status='succeeded',terminal_reason='saturated',
       manifest_path=? WHERE scan_id=?`,
    ).run(join(discovery, "discovery.json"), scanId);
    await writePrivateFile(
      join(discovery, "in_scope_files.txt"),
      "fixture.py\n",
    );
    await writePrivateFile(join(discovery, "candidate_ledger.jsonl"), "");
    const costJson = JSON.stringify({
      model: "test",
      inputTokens: 1,
      cacheWriteInputTokens: 0,
      cachedInputTokens: 0,
      outputTokens: 1,
      estimatedUsd: 2,
    });
    db.exec(`CREATE TRIGGER interrupt_seal BEFORE UPDATE OF finalized_review_json ON scans
      WHEN OLD.finalized_review_json IS NOT NULL
      BEGIN SELECT RAISE(ABORT, 'interrupted seal'); END;`);
    await assert.rejects(
      command("complete-budget-exhausted-scan", { scanId, costJson }),
      /interrupted seal/,
    );
    db.exec("DROP TRIGGER interrupt_seal");
    // Recreate the instant before the first manifest was written.
    const manifest = join(scanDir, "scan-manifest.json");
    await unlink(manifest);
    const resume = () => resumeCliScan(db, scanId, true);
    assert.ok((await resume()).recipe);
    for (const name of ["checkpoint-head.json", "findings.json"]) {
      const path = join(scanDir, name);
      const saved = await readFile(path);
      await writeFile(path, Buffer.concat([saved, Buffer.from(" ")]));
      assert.match((await resume()).unavailable, /Cannot resume sealed scan/);
      await writeFile(path, saved);
    }
    await writePrivateFile(manifest, '{"scan":{}}');
    assert.match((await resume()).unavailable, /Cannot resume sealed scan/);
  },
);
