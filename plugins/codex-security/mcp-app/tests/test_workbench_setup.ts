import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdir, rename, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { replaceEnvironment } from "./support/environment.ts";
import { importSource } from "./import-module.ts";
import {
  createLinkedHistory,
  createRepositoryHistory,
} from "./workbench-repository-fixture.ts";

const { inspectSetup, inspectTarget } = await importSource(
  "src/workbench/setup-inspection.ts",
);
const { workspaceCommand, inspectionCommand, targetBinding } =
  await importSource("src/workbench/workspace-setup.ts");
const linux = { skip: process.platform !== "linux" };

test(
  "concurrent setup saves conflict only on the same workspace",
  linux,
  async (t) => {
    const { state, targetPath } = await createRepositoryHistory(t);
    const path = join(state, "workbench.sqlite3");
    const drafts = [randomUUID(), randomUUID()].map((workspaceId) => ({
      workspaceId,
      targetPath,
    }));
    await Promise.all(
      drafts.map((args) => workspaceCommand(path, "create-workspace", args)),
    );
    const save = (draft: (typeof drafts)[number], targetSummary: string) =>
      workspaceCommand(path, "save-workspace", { ...draft, targetSummary });
    await Promise.all(drafts.map((draft) => save(draft, "Initial")));
    const writes = await Promise.allSettled([
      save(drafts[0], "First"),
      save(drafts[0], "Second"),
    ]);
    assert.deepEqual(writes.map((write) => write.status).sort(), [
      "fulfilled",
      "rejected",
    ]);
    const conflict = writes.find((write) => write.status === "rejected");
    assert.match(conflict!.reason.message, /setup changed/);
  },
);

test(
  "setup resolves only in-target directories and local commit changes",
  linux,
  async (t) => {
    const { targetPath, linked, git, commit, command } =
      await createLinkedHistory(t);
    const subdir = join(targetPath, "part");
    await mkdir(subdir);
    await symlink(linked, join(targetPath, "escape"));
    const bare = targetPath + "-bare";
    git("init", "-q", "--bare", bare);
    const plain = targetPath + "-plain";
    await mkdir(plain);
    const unborn = targetPath + "-unborn";
    git("init", "-q", unborn);
    const metadata = (path: string) =>
      inspectTarget(path).target.targetMetadata;
    assert.equal(metadata(plain).reviewChangesSupported, false);
    const empty = metadata(unborn);
    assert.equal(empty.isWorktree, true);
    assert.equal(empty.hasHead, false);
    assert.equal(metadata(bare).isWorktree, false);
    assert.equal(metadata(bare).reviewChangesSupported, false);
    assert.equal(empty.reviewChangesSupported, false);
    for (const path of [linked, unborn])
      assert.deepEqual(
        inspectTarget(path).target,
        await command("inspect-target", { targetPath: path }),
      );
    assert.equal(metadata(targetPath).reviewChangesSupported, true);
    assert.equal(metadata(subdir).reviewChangesSupported, false);

    const first = {
      targetPath,
      scope: ".",
      mode: "diff",
      diffTargetKind: "commit",
      diffHeadRevision: "HEAD",
    };
    const baseRevision = git("rev-parse", "HEAD").trim();
    assert.deepEqual((await inspectSetup(first)).setup.diffTarget, {
      kind: "commit",
      baseRevision: git("hash-object", "-t", "tree", "--stdin").trim(),
      headRevision: baseRevision,
    });
    commit("--allow-empty", "-qm", "next");
    const headRevision = git("rev-parse", "HEAD").trim();
    const scoped = await inspectSetup({
      targetPath,
      scope: subdir,
      mode: "standard",
    });
    assert.equal(scoped.setup.scope, "part");
    const root = scoped.setup.target.targetMetadata;
    assert.equal(root.revision, headRevision);
    assert.equal(root.branch, git("symbolic-ref", "--short", "HEAD").trim());
    assert.equal(root.commitSubject, "next");
    const { targetMetadata: detached } = await command("inspect-target", {
      targetPath: linked,
    });
    assert.equal(detached.reviewChangesSupported, true);
    assert.equal(detached.detachedHead, true);
    assert.equal(detached.revision, baseRevision);
    assert.equal(detached.commitSubject, "fixture");
    for (const kind of ["commit", "range"]) {
      const { diffTarget } = await command("inspect-setup", {
        ...first,
        diffTargetKind: kind,
        diffBaseRevision: "HEAD~",
      });
      assert.deepEqual(diffTarget, { kind, baseRevision, headRevision });
    }
    for (const [selection, error] of [
      [{ targetPath: bare }, /bare Git/],
      [{ scope: "escape" }, /stay inside/],
      [{ scope: "part\/.." }, /stay inside/],
      [{ scope: "part\\child" }, /POSIX/],
      [{ scope: "fixture.py" }, /existing directory/],
      [{ ...first, targetPath: subdir }, /repository root/],
      [{ ...first, diffBaseRevision: "HEAD" }, /commit's parent/],
      [
        { ...first, diffTargetKind: "range", diffBaseRevision: "HEAD" },
        /different commits/,
      ],
    ] as const) {
      const setup = { targetPath, mode: "standard", scope: ".", ...selection };
      await assert.rejects(inspectSetup(setup), error);
      await assert.rejects(command("inspect-setup", setup), error);
    }
    // Even an explicitly selected executable inside an enclosing checkout cannot run.
    const trap = join(targetPath, "git");
    await writeFile(trap, "#!/bin/sh\nexit 99\n", { mode: 0o700 });
    process.env.CODEX_SECURITY_GIT = trap;
    assert.throws(
      () => inspectTarget(subdir),
      /outside the protected repository/,
    );
  },
);

test(
  "commit review reads the raw first parent even for a large shallow commit",
  linux,
  async (t) => {
    const { targetPath, git, commit, command } =
      await createRepositoryHistory(t);
    const revision = () => git("rev-parse", "HEAD").trim();
    const parent = revision();
    const message = join(targetPath, "message");
    await writeFile(message, "next\n\n" + "x".repeat(16 * 1024 * 1024));
    commit("--allow-empty", "-qF", message);
    await writeFile(join(targetPath, ".git", "shallow"), revision() + "\n");
    const args = {
      targetPath,
      scope: ".",
      mode: "diff",
      diffTargetKind: "commit",
      diffHeadRevision: "HEAD",
    };
    const setup = await command("inspect-setup", args);
    assert.equal(setup.diffTarget.baseRevision, parent);
    assert.equal(setup.diffTarget.headRevision, revision());
  },
);

test(
  "workspace setup follows the selected checkout and rolls back rejected saves",
  linux,
  async (t) => {
    const { command, git, openDatabase, state, targetPath, linked } =
      await createLinkedHistory(t);
    const workspaceId = randomUUID();
    const path = join(state, "workbench.sqlite3");
    const save = (fields: Record<string, string>) =>
      workspaceCommand(path, "save-workspace", { workspaceId, ...fields });
    const reopen = (threadId = "owner") =>
      workspaceCommand(path, "get-workspace", { workspaceId, threadId });
    const basic = { mode: "standard", scope: ".", targetPath };
    await command("create-workspace", {
      ...basic,
      workspaceId: "urn:uuid:" + workspaceId,
      threadId: "owner",
      targetTitle: "Mine",
      targetSummary: "Summary",
    });
    const initial = await save({ ...basic, userContext: "User context" });
    assert.equal(initial.targetTitle, "Mine");
    assert.equal(initial.targetSummary, "Summary");
    assert.equal(initial.userContext, "User context");
    const working = {
      targetPath: linked,
      scope: ".",
      mode: "diff",
      diffTargetKind: "working_tree",
    };
    await writeFile(join(linked, "untracked"), "A");
    const workingSetup = await save(working);
    await writeFile(join(linked, "untracked"), "B");
    await assert.rejects(
      command("save-workspace", {
        ...working,
        workspaceId,
        diffContentDigest: workingSetup.diffTarget.contentDigest,
      }),
      /contents changed/,
    );
    const stale = await reopen();
    assert.equal(stale.setupValidation.valid, false);
    assert.match(stale.setupValidation.error, /contents changed/);
    assert.deepEqual(stale.diffTarget, workingSetup.diffTarget);
    const setup = await save({
      ...working,
      diffTargetKind: "commit",
      diffHeadRevision: "HEAD",
      targetSummary: "",
    });
    assert.equal(setup.targetPath, linked);
    const revision = git("rev-parse", "HEAD").trim();
    assert.equal(setup.targetSummary, "Commit " + revision.slice(0, 7));
    await assert.rejects(reopen("other"), /not found in this thread/);
    const db = openDatabase();
    const targets = db.prepare(
      "SELECT id,current_path,git_checkout_root,repository_identity FROM security_targets ORDER BY current_path",
    );
    const before = targets.all();
    assert.deepEqual(
      before.map((row) => row.current_path),
      [targetPath, linked],
    );
    assert.ok(before[0].repository_identity);
    assert.equal(before[0].repository_identity, before[1].repository_identity);

    const plain = targetPath + "-plain";
    await mkdir(plain);
    db.exec(
      "CREATE TRIGGER reject_setup BEFORE UPDATE ON workspaces BEGIN SELECT RAISE(ABORT, 'stop setup'); END",
    );
    await assert.rejects(save({ ...basic, targetPath: plain }), /stop setup/);
    assert.deepEqual(targets.all(), before);
    assert.deepEqual(await reopen(), setup);
    db.exec("DROP TRIGGER reject_setup");
    const rebound = await save({ ...basic, targetPath: plain });
    assert.equal(rebound.targetPath, plain);
    // A plain sibling shares any enclosing checkout that contains TMPDIR.
    const outer = targets.all().find((row) => row.current_path === plain)!;
    const root = outer.git_checkout_root;
    assert.ok(root);
    for (const row of before) {
      assert.equal(
        row.git_checkout_root,
        root === plain ? row.current_path : root,
      );
    }
    const config = join(state, "config.toml");
    t.after(
      replaceEnvironment({ CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: config }),
    );
    const deep = {
      ...basic,
      mode: "deep",
      deepScanProjectJson: JSON.stringify({
        path: join(targetPath, "chosen.yaml"),
        settings: { workers: 2, subagents: 0 },
        validation: {
          provider: "continuum",
          continuum: {
            environment_id: "selected",
            include_local_validation: true,
          },
        },
      }),
    };
    const saved = await save(deep);
    assert.equal(saved.validationProvider, "continuum");
    assert.match(saved.validationNotice, /selected/);
    for (const invalid of [{ settings: {} }, { path: "project" }])
      await assert.rejects(
        save({ ...deep, deepScanProjectJson: JSON.stringify(invalid) }),
        /requires a path and settings object/,
      );
    await writeFile(
      config,
      '[deep_scan]\nworkers = "auto"\nmax_time_hours = 1.5\n',
    );
    const selected = await command("inspect-setup", deep);
    assert.equal(selected.deepScanConfig.settings.workers, 2);
    assert.equal(selected.deepScanConfig.settings.maxTimeHours, 1.5);
    assert.equal(selected.deepScanConfig.sources.maxTimeHours, "legacy");
    assert.equal(selected.deepScanConfig.legacyConfigPath, config);
    await writeFile(config, "[deep_scan]\nunknown = 1\n");
    const unknown = /Unknown Codex Security Deep Scan configuration unknown/;
    await assert.rejects(inspectionCommand("inspect-setup", deep), unknown);
    await assert.rejects(save(deep), unknown);
    assert.deepEqual(await reopen(), saved);

    await rename(join(targetPath, ".git"), join(targetPath, "old.git"));
    // An unscanned checkout can be rebound when its Git metadata is removed.
    assert.equal(
      (await save(basic)).targetMetadata.isGit,
      rebound.targetMetadata.isGit,
    );
    const [main, sibling] = targets.all();
    assert.equal(main.id, before[0].id);
    assert.notEqual(main.repository_identity, before[0].repository_identity);
    if (rebound.targetMetadata.isGit) assert.ok(main.repository_identity);
    else assert.equal(main.repository_identity, null);
    assert.deepEqual(sibling, before[1]);
  },
);

test(
  "only the owning thread can reopen an active workspace",
  linux,
  async (t) => {
    const { command, request, state } = await createRepositoryHistory(t);
    const { workspace } = await command(
      "start-headless-standard-scan",
      request,
    );
    const path = join(state, "workbench.sqlite3");
    const args = { workspaceId: workspace.id, threadId: request.threadId };
    const context = join(workspace.results.scanDir, "artifacts", "01_context");
    await mkdir(context, { recursive: true });
    const feedback = join(context, "false_positive_feedback.json");
    await writeFile(feedback, "[]", { mode: 0o600 });
    const { scanId } = workspace.results;
    assert.equal(
      (await command("get-scan", { scanId })).reviewerFeedbackPath,
      feedback,
    );
    const saved = await command("get-workspace", args);
    assert.equal(saved.results.reviewerFeedbackPath, undefined);
    assert.equal(saved.results.scanId, scanId);
    await assert.rejects(
      workspaceCommand(path, "get-workspace", {
        ...args,
        threadId: "stranger",
      }),
      /not found in this thread/,
    );
    await assert.rejects(
      workspaceCommand(path, "save-workspace", {
        ...args,
        targetPath: request.targetPath,
      }),
      /already has a scan/,
    );
  },
);

test(
  "invalid drafts preserve their scope and can be corrected without binding a rejected path",
  linux,
  async (t) => {
    const { command, targetPath, openDatabase } =
      await createRepositoryHistory(t);
    const workspaceId = randomUUID();
    const missing = join(targetPath, "missing");
    const invalid = await command("create-workspace", {
      workspaceId,
      mode: "standard",
      targetPath: missing,
      scope: "src",
    });
    assert.equal(invalid.setupValidation.valid, false);
    assert.match(
      invalid.setupValidation.error,
      /not a readable local directory/,
    );
    assert.equal(invalid.targetPath, missing);
    assert.equal(invalid.scope, "src");
    const db = openDatabase();
    const binding = db.prepare(
      "SELECT target_id, target_path_unvalidated,rejected_checkout_roots_json FROM workspaces WHERE id=?",
    );
    const rejected = binding.get(workspaceId)!;
    assert.equal(rejected.target_id, null);
    assert.equal(rejected.target_path_unvalidated, 1);
    const roots = JSON.parse(String(rejected.rejected_checkout_roots_json));
    assert.ok(roots.includes(targetPath));
    assert.ok(roots.includes(missing));
    assert.deepEqual(await command("get-workspace", { workspaceId }), invalid);
    const options = { workspaceId, targetPath, scope: ".", mode: "standard" };
    const project = {
      validation: {
        provider: "continuum",
        continuum: {
          environment_id: "example",
          include_local_validation: true,
        },
      },
    };
    const saved = await command("save-workspace", {
      ...options,
      validationProjectJson: JSON.stringify(project),
    });
    assert.equal(saved.setupValidation.valid, true);
    assert.equal(saved.validationProvider, "continuum");
    assert.match(saved.validationNotice, /example/);
    assert.equal(binding.get(workspaceId)?.target_path_unvalidated, 0);
    assert.ok(binding.get(workspaceId)?.target_id);
    assert.equal(
      binding.get(workspaceId)?.rejected_checkout_roots_json,
      rejected.rejected_checkout_roots_json,
    );
    const second = await command("create-workspace", {
      ...options,
      workspaceId: randomUUID(),
      scope: "absent",
    });
    assert.match(
      second.setupValidation.error,
      /scope must reference an existing directory/,
    );
    assert.ok(second.targetMetadata.isGit);
    assert.ok(binding.get(second.id)?.target_id);
  },
);

test(
  "registration repairs only unscanned legacy draft spellings",
  linux,
  async (t) => {
    const { state, targetPath, openDatabase } =
      await createRepositoryHistory(t);
    const path = join(state, "workbench.sqlite3");
    const workspaceId = randomUUID();
    const setup = { workspaceId, targetPath, scope: ".", mode: "standard" };
    await workspaceCommand(path, "create-workspace", {
      ...setup,
      scope: "missing",
    });
    await workspaceCommand(path, "create-workspace", {
      workspaceId: randomUUID(),
      targetPath,
    });
    const db = openDatabase();
    const query = db.prepare(
      `SELECT id,current_path,repository_identity FROM security_targets`,
    );
    const original = query.get();
    assert.ok(original?.repository_identity);
    // Python kept the original spelling for an invalid scope, but its Path
    // conversion dropped the slash when computing the stable target ID.
    const stage = (
      spelling: string,
      identity = original.repository_identity,
    ) => {
      db.prepare(
        "UPDATE security_targets SET current_path=?,repository_identity=?,git_checkout_root=NULL",
      ).run(spelling, identity);
      db.prepare("UPDATE workspaces SET target_path=?").run(spelling);
    };
    const save = () => workspaceCommand(path, "save-workspace", setup);
    const moved = targetPath + "-moved";
    await mkdir(moved);
    const link = join(targetPath, "link");
    await symlink(moved, link);
    for (const [spelling, identity] of [
      [moved, original.repository_identity],
      [link + "/../", original.repository_identity],
      [targetPath + "/", "foreign"],
      [targetPath + "/", null],
    ] as const) {
      stage(spelling, identity);
      const before = query.get();
      await assert.rejects(
        save(),
        /already owns this target|refusing to reuse/,
      );
      assert.deepEqual(query.get(), before);
    }
    stage(targetPath + "/./");
    db.prepare(
      `INSERT INTO scans (id,workspace_id,target_id,target_path,target_revision,scope,mode,
       scan_dir,status,phase,started_at,created_at,updated_at)
       VALUES ('legacy',?,?,?,'unversioned','.','standard','old','complete','reporting','t','t','t')`,
    ).run(workspaceId, original.id, targetPath);
    await assert.rejects(save(), /refusing to reuse/);
    assert.equal(query.get()?.current_path, targetPath + "/./");
    db.exec("DELETE FROM scans WHERE id='legacy'");

    const other = new DatabaseSync(path);
    t.after(() => other.close());
    for (const writer of [db, other]) {
      const { target, tools } = inspectTarget(targetPath, db);
      const pending = targetBinding(db, target, tools);
      writer.exec("UPDATE workspaces SET submitted=1");
      assert.throws(
        () => pending.register(new Date().toISOString()),
        /target changed/,
      );
      assert.equal(query.get()?.current_path, targetPath + "/./");
      writer.exec("UPDATE workspaces SET submitted=0");
    }

    delete process.env.CODEX_SECURITY_GIT;
    assert.equal((await save()).targetMetadata.isGit, true);
    assert.deepEqual(query.all(), [original]);
    const drafts = db
      .prepare("SELECT target_id,target_path FROM workspaces")
      .all();
    assert.equal(drafts.length, 2);
    for (const draft of drafts) {
      assert.equal(draft.target_id, original.id);
      assert.equal(draft.target_path, targetPath);
    }
  },
);
