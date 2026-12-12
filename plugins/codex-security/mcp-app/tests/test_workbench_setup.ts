import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdir, rename, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { importSource } from "./import-module.ts";
import { createRepositoryHistory } from "./workbench-repository-fixture.ts";

const linux = { skip: process.platform !== "linux" };

test(
  "setup resolves only in-target directories and local commit changes",
  linux,
  async (t) => {
    const { inspectSetup, inspectTarget } = await importSource(
      "src/workbench/setup-inspection.ts",
    );
    const { targetPath, linked, git, command } =
      await createRepositoryHistory(t);
    const subdir = join(targetPath, "part");
    await mkdir(subdir);
    await symlink(linked, join(targetPath, "escape"));
    const bare = targetPath + "-bare";
    git("init", "-q", "--bare", bare);
    const plain = targetPath + "-plain";
    await mkdir(plain);
    const unborn = targetPath + "-unborn";
    git("init", "-q", unborn);
    for (const path of [plain, unborn, targetPath, subdir, linked, bare])
      assert.deepEqual(
        inspectTarget(path).target,
        await command("inspect-target", { targetPath: path }),
      );

    const first = {
      targetPath,
      scope: ".",
      mode: "diff",
      diffTargetKind: "commit",
      diffHeadRevision: "HEAD",
    };
    assert.deepEqual(
      (await inspectSetup(first)).setup,
      await command("inspect-setup", first),
    );
    git(
      "-c",
      "user.name=Fixture",
      "-c",
      "user.email=fixture@example.invalid",
      "commit",
      "--no-gpg-sign",
      "--allow-empty",
      "-qm",
      "next",
    );
    for (const setup of [
      first,
      { ...first, diffTargetKind: "range", diffBaseRevision: "HEAD~" },
      { targetPath, scope: subdir, mode: "standard" },
    ])
      assert.deepEqual(
        (await inspectSetup(setup)).setup,
        await command("inspect-setup", setup),
      );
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
    assert.equal(inspectTarget(subdir), undefined);
  },
);

test(
  "commit review reads the raw first parent even for a large shallow commit",
  linux,
  async (t) => {
    const { inspectSetup, inspectTarget } = await importSource(
      "src/workbench/setup-inspection.ts",
    );
    const { targetPath, git, command } = await createRepositoryHistory(t);
    const revision = () =>
      inspectTarget(targetPath).target.targetMetadata.revision;
    const parent = revision();
    const message = join(targetPath, "message");
    await writeFile(message, "next\n\n" + "x".repeat(16 * 1024 * 1024));
    git(
      "-c",
      "user.name=Fixture",
      "-c",
      "user.email=fixture@example.invalid",
      "commit",
      "--no-gpg-sign",
      "--allow-empty",
      "-qF",
      message,
    );
    await writeFile(join(targetPath, ".git", "shallow"), revision() + "\n");
    const args = {
      targetPath,
      scope: ".",
      mode: "diff",
      diffTargetKind: "commit",
      diffHeadRevision: "HEAD",
    };
    const { setup } = await inspectSetup(args);
    assert.equal(setup.diffTarget.baseRevision, parent);
    assert.deepEqual(setup, await command("inspect-setup", args));
  },
);

test(
  "workspace setup writes match Python and never rebind unresolved checkout history",
  linux,
  async (t) => {
    const { workspaceCommand, inspectionCommand } = await importSource(
      "src/workbench/workspace-setup.ts",
    );
    const { command, openDatabase, state, targetPath, linked } =
      await createRepositoryHistory(t);
    const workspaceId = randomUUID();
    const path = join(state, "native.sqlite3");
    const compare = async (name: string, fields: Record<string, string>) => {
      const args = { workspaceId, ...fields };
      const expected = await command(name, args);
      const native = await workspaceCommand(path, name, args);
      assert.deepEqual({ ...native, updatedAt: expected.updatedAt }, expected);
      return native;
    };
    const basic = { mode: "standard", scope: ".", targetPath };
    await compare("create-workspace", {
      ...basic,
      workspaceId: "urn:uuid:" + workspaceId,
      threadId: "owner",
      targetTitle: "Mine",
      targetSummary: "Summary",
    });
    await compare("save-workspace", { ...basic, userContext: "User context" });
    const diff = {
      targetPath: linked,
      scope: ".",
      mode: "diff",
      diffTargetKind: "commit",
      diffHeadRevision: "HEAD",
    };
    const working = {
      targetPath: linked,
      scope: ".",
      mode: "diff",
      diffTargetKind: "working_tree",
    };
    await writeFile(join(linked, "untracked"), "A");
    const workingSetup = await compare("save-workspace", working);
    await compare("get-workspace", { threadId: "owner" });
    await writeFile(join(linked, "untracked"), "B");
    const stale = {
      ...working,
      workspaceId,
      diffContentDigest: workingSetup.diffTarget.contentDigest,
    };
    await assert.rejects(
      workspaceCommand(path, "save-workspace", stale),
      /contents changed/,
    );
    await assert.rejects(command("save-workspace", stale), /contents changed/);
    const setup = await compare("save-workspace", {
      ...diff,
      targetSummary: "",
    });
    assert.match(setup.targetSummary, /^Commit [0-9a-f]{7}$/u);
    await compare("get-workspace", { threadId: "owner" });
    await assert.rejects(
      workspaceCommand(path, "get-workspace", {
        workspaceId,
        threadId: "other",
      }),
      /not found in this thread/,
    );
    const db = new DatabaseSync(path);
    t.after(() => db.close());
    const rows = (db: DatabaseSync) =>
      db
        .prepare(
          "SELECT id,current_path,git_checkout_root,repository_identity FROM security_targets ORDER BY id",
        )
        .all();
    assert.deepEqual(rows(db), rows(openDatabase()));

    const plain = targetPath + "-plain";
    await mkdir(plain);
    db.exec(
      "CREATE TRIGGER reject_setup BEFORE UPDATE ON workspaces BEGIN SELECT RAISE(ABORT, 'stop setup'); END",
    );
    await assert.rejects(
      workspaceCommand(path, "save-workspace", {
        ...basic,
        workspaceId,
        targetPath: plain,
      }),
      /stop setup/,
    );
    assert.deepEqual(rows(db), rows(openDatabase()));
    db.exec("DROP TRIGGER reject_setup");
    await compare("save-workspace", { ...basic, targetPath: plain });
    const prior = process.env.CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH;
    const config = join(state, "config.toml");
    process.env.CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH = config;
    t.after(() => {
      if (prior === undefined)
        delete process.env.CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH;
      else process.env.CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH = prior;
    });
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
    assert.deepEqual(
      await inspectionCommand("inspect-setup", deep),
      await command("inspect-setup", deep),
    );
    const saved = await compare("save-workspace", deep);
    for (const invalid of [{ settings: {} }, { path: "project" }])
      assert.deepEqual(
        await workspaceCommand(path, "save-workspace", {
          ...deep,
          workspaceId,
          deepScanProjectJson: JSON.stringify(invalid),
        }),
        { requiresPython: true },
      );
    await writeFile(
      config,
      '[deep_scan]\nworkers = "auto"\nmax_time_hours = 1.5\n',
    );
    const selected = await inspectionCommand("inspect-setup", deep);
    assert.deepEqual(selected, await command("inspect-setup", deep));
    assert.equal(selected.deepScanConfig.settings.workers, 2);
    assert.equal(selected.deepScanConfig.settings.maxTimeHours, 1.5);
    assert.equal(selected.deepScanConfig.sources.maxTimeHours, "legacy");
    assert.equal(selected.deepScanConfig.legacyConfigPath, config);
    await writeFile(config, "[deep_scan]\nunknown = 1\n");
    assert.deepEqual(await inspectionCommand("inspect-setup", deep), {
      requiresPython: true,
    });
    assert.deepEqual(
      await workspaceCommand(path, "save-workspace", { ...deep, workspaceId }),
      { requiresPython: true },
    );
    assert.deepEqual(
      await workspaceCommand(path, "get-workspace", {
        workspaceId,
        threadId: "owner",
      }),
      saved,
    );

    await rename(join(targetPath, ".git"), join(targetPath, "old.git"));
    assert.deepEqual(
      await workspaceCommand(path, "save-workspace", { workspaceId, ...basic }),
      { requiresPython: true },
    );
    assert.deepEqual(rows(db), rows(openDatabase()));
  },
);

test(
  "only the owning thread can reopen an active workspace",
  linux,
  async (t) => {
    const { workspaceCommand } = await importSource(
      "src/workbench/workspace-setup.ts",
    );
    const { command, request, state } = await createRepositoryHistory(t);
    const { workspace } = await command(
      "start-headless-standard-scan",
      request,
    );
    const path = join(state, "workbench.sqlite3");
    const args = { workspaceId: workspace.id, threadId: request.threadId };
    assert.deepEqual(
      await workspaceCommand(path, "get-workspace", args),
      await command("get-workspace", args),
    );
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
