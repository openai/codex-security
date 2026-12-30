import assert from "node:assert/strict";
import { test } from "node:test";
import { join } from "node:path";
import { hash } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { execFileSync } from "node:child_process";
import { createWorkbenchFixture } from "./workbench-command-fixture.ts";
import { open } from "./workbench-database-fixture.ts";
import { chmod, mkdir, rm, symlink, writeFile } from "node:fs/promises";
import { importSource } from "./import-module.ts";
import { createRepositoryHistory } from "./workbench-repository-fixture.ts";

const { findingWorkflow } = (await importSource(
  "src/workbench/finding-workflow.ts",
)) as typeof import("../src/workbench/finding-workflow.ts");

test(
  "workflow stages, pending writes and source snapshots agree between the CLI and direct reads",
  { skip: process.platform !== "linux" },
  async (t) => {
    const {
      command,
      state,
      targetPath: repository,
      openDatabase,
      start,
    } = await createRepositoryHistory(t);
    const id = "mixed-runtime";
    const scanId = await start(repository);
    const db = openDatabase();
    const cli = (args: object) =>
      command("finding-workflow", {}, JSON.stringify({ id, ...args }));
    const direct = (args: object) => findingWorkflow(db, { id, ...args });
    const scanDir = db
      .prepare("SELECT scan_dir FROM scans WHERE id=?")
      .get(scanId)!.scan_dir;
    const update = db.prepare(
      "UPDATE scans SET status='complete',cost_json=? WHERE id=?",
    );
    update.run(JSON.stringify({ usage: { coverage: "partial" } }), scanId);
    await cli({
      action: "bind",
      binding: { repositoryPath: repository, scanDir, scanId },
    });
    for (const stage of [undefined, "toString", ["scan"]])
      await assert.rejects(
        direct({ action: "begin", stage }),
        /Unknown workflow stage/,
      );
    const replay = { action: "get", replay: true, binding: { scanId } };
    assert.deepEqual(await direct(replay), await cli(replay));
    const writer = new DatabaseSync(join(state, "workbench.sqlite3"));
    t.after(() => writer.close());
    const complete = () =>
      direct({
        ...replay,
        action: "complete",
        stage: "scan",
        result: { scanId },
      });
    const pending = complete();
    await findingWorkflow(writer, { id, action: "begin", stage: "publish" });
    assert.partialDeepStrictEqual(await pending, {
      workflow: {
        stages: {
          scan: { status: "completed", result: { scanId } },
          publish: { status: "running" },
        },
      },
    });
    const stale = complete();
    writer.prepare("UPDATE scans SET status='running' WHERE id=?").run(scanId);
    await assert.rejects(stale, /saved scan changed/);
    writer.prepare("UPDATE scans SET status='complete' WHERE id=?").run(scanId);
    const recorded = async (json: string) => {
      update.run(json, scanId);
      const result = await direct({ action: "get" });
      assert.ok("workflow" in result);
      return result.workflow?.recordedCost;
    };
    const price = (input: string) => `{
      "model":"x","inputTokens":${input},"outputTokens":2,"estimatedUsd":1,
      "cachedInputTokens":0,"cacheWriteInputTokens":0,
      "metadata":{"rawCount":1.0},"pricing":{"bad":1e500}
    }`;
    assert.partialDeepStrictEqual(await recorded(price("1")), {
      estimatedUsd: 1,
    });
    assert.equal(await recorded(price("1.0")), undefined);
    assert.equal(
      await recorded('{"usage":{"coverage":"partial","threadCount":1.0}}'),
      null,
    );
    const extra = join(repository, "extra");
    await writeFile(extra, "edit");
    await assert.rejects(
      direct(replay),
      /contents changed.*Use a new workflow ID/,
    );
    await assert.rejects(
      cli(replay),
      /contents changed.*Use a new workflow ID/,
    );
    await rm(extra);
    const stage = "dedupe";
    const scope = { allRepositories: true };
    const result = { duplicateGroups: [["a", "b"]] };
    const pendingWrite = { groups: result.duplicateGroups };
    const error = "retry\0here";
    await direct({ action: "bind", binding: { scope } });
    await direct({ action: "begin", stage });
    await direct({ action: "prepare-dedupe", stage, pendingWrite, result });
    await direct({ action: "fail", stage, error });
    assert.partialDeepStrictEqual(await cli({ action: "get" }), {
      workflow: {
        scanId,
        scope,
        recordedCost: null,
        stages: { dedupe: { status: "failed", pendingWrite, result, error } },
      },
    });
    const { workflow } = await cli({ action: "begin", stage });
    assert.deepEqual(workflow.scope, scope);
    assert.deepEqual(workflow.stages.dedupe, {
      status: "running",
      previousError: error,
      pendingWrite,
      result,
    });
    await cli({ action: "complete", stage, result });
    const completed = await direct({ action: "get" });
    assert.ok("workflow" in completed);
    assert.deepEqual(completed.workflow?.stages.dedupe, {
      status: "completed",
      result,
    });
    await direct({ action: "fail", stage, error: "ignored" });
    await assert.rejects(
      direct({ action: "bind", binding: { scanId: "other" } }),
      /different scanId/,
    );
    assert.deepEqual(await cli({ action: "get" }), completed);
    const optionalEvidence = {
      action: "source",
      repository: extra,
      evidence: true,
      optional: true,
    };
    assert.deepEqual(await cli(optionalEvidence), { source: null });
    await symlink(repository, extra);
    assert.deepEqual(await cli(optionalEvidence), { source: null });
    await rm(extra);
    const ignored = join(repository, "private");
    await writeFile(ignored, "private");
    for (const evidence of [true, false]) {
      const query = {
        action: "source",
        repository,
        privateStatePaths: [ignored],
        evidence,
      };
      const snapshot = await cli(query);
      if (evidence)
        assert.partialDeepStrictEqual(snapshot, {
          source: { revision: "unversioned", privateStatePaths: [ignored] },
        });
      assert.deepEqual(await direct(query), snapshot);
    }
  },
);

test("workflow binding keys round-trip through SQLite or fail before writing", async (t) => {
  const db = open(t);
  const id = "test-\ufffd";
  await assert.rejects(
    findingWorkflow(db, { id: "test-\ud800", action: "bind" }),
    /valid Unicode/,
  );
  for (const binding of [
    { scope: { repositoryId: "x", allRepositories: true } },
    { scanId: 123 },
    { scanId: "a\ud800" },
  ])
    await assert.rejects(findingWorkflow(db, { id, action: "bind", binding }));
  assert.deepEqual(await findingWorkflow(db, { id, action: "get" }), {
    workflow: null,
  });
  const binding = { scope: { repositoryId: "test" } };
  const result = await findingWorkflow(db, { id, action: "bind", binding });
  assert.deepEqual(
    await findingWorkflow(db, { id, action: "bind", binding }),
    result,
  );
});

test("stage replay preserves completed results, pending writes and workflow ownership", async (t) => {
  const db = open(t);
  const id = "workflow";
  const apply = async (action: string, fields = {}) => {
    const result = await findingWorkflow(db, { id, action, ...fields });
    if (!("workflow" in result)) throw new Error("Expected a saved workflow");
    return result.workflow;
  };
  assert.equal(await apply("get"), null);
  const binding = {
    scanId: "scan",
    scanDir: "output",
    destination: "tracker",
    scope: { repositoryId: "source" },
  };
  await apply("bind", { binding });
  const original = await apply("complete", {
    stage: "scan",
    result: { scanId: "scan" },
  });
  for (const field of Object.keys(binding)) {
    await assert.rejects(
      apply("bind", {
        binding: {
          [field]: field === "scope" ? { allRepositories: true } : "different",
        },
      }),
      new RegExp("different " + field),
    );
  }
  for (const args of [
    { action: "begin", stage: "unknown" },
    { action: "bind", binding: { extra: true } },
    { action: "invalid", stage: "publish" },
    {
      action: "prepare-dedupe",
      stage: "publish",
      result: {},
      pendingWrite: { groups: [] },
    },
  ]) {
    await assert.rejects(apply(args.action, args), /Unknown workflow/);
    // BEGIN rejects a nested transaction, including on Node 22.13.
    db.exec("BEGIN; ROLLBACK");
  }
  assert.deepEqual(await apply("get"), original);
  const stages = (await apply("fail", {
    stage: "publish",
    error: "Unavailable",
  }))!.stages;
  assert.deepEqual(stages, {
    scan: { status: "completed", result: { scanId: "scan" } },
    publish: { status: "failed", error: "Unavailable" },
    dedupe: { status: "pending" },
  });
  const published = await apply("complete", {
    stage: "publish",
    result: { findingIds: ["first"] },
  });
  for (const action of ["begin", "fail", "complete"])
    assert.deepEqual(
      await apply(action, {
        stage: "publish",
        error: "late",
        result: { findingIds: ["later"] },
      }),
      published,
    );
  const stage = "dedupe",
    pendingWrite = { groups: [["a", "b"]] },
    result = { duplicateGroups: pendingWrite.groups };
  await apply("prepare-dedupe", { stage, result, pendingWrite });
  await apply("fail", { stage, error: "Lost acknowledgement" });
  const resumed = (await apply("begin", { stage }))!.stages.dedupe;
  assert.deepEqual(resumed, {
    status: "running",
    previousError: "Lost acknowledgement",
    pendingWrite,
    result,
  });
  assert.deepEqual((await apply("get"))!.stages.dedupe, resumed);
  assert.deepEqual((await apply("begin", { stage }))!.stages.dedupe, resumed);
  assert.deepEqual(
    (await apply("fail", { stage, error: "Retry failed" }))!.stages.dedupe,
    { status: "failed", error: "Retry failed", pendingWrite, result },
  );
  assert.deepEqual(
    (await apply("complete", { stage, result }))!.stages.dedupe,
    { status: "completed", result },
  );
});

test("workflow review checkpoints belong to one workflow and require explicit validation-stage replacement", async (t) => {
  const db = open(t);
  const { workflowReview } = await importSource(
    "src/workbench/workflow-review.ts",
  );
  const id = "registered",
    key = "review";
  const get = (owner = id) =>
    workflowReview(db, { id: owner, key, action: "get-review" }).review;
  const binding = {
    version: 1,
    codexVersion: "fixture",
    source: {
      repository: "/repo",
      revision: "head",
      refsDigest: "refs",
      content: "tree",
    },
    scope: { repositoryId: "repo" },
    model: "fixture",
    effort: "high",
    settingsDigest: "settings",
    promptDigest: "prompt",
    contractDigest: "contract",
  };
  const save = (decision: string, replace = false, stage?: string) =>
    workflowReview(db, {
      id,
      key,
      action: "save-review",
      binding: { ...binding, stage },
      result: { decision },
      replace,
    });
  assert.throws(() => save("DISTINCT"), /foreign key/i);
  await findingWorkflow(db, { id, action: "bind" });
  assert.equal(get(), null);
  save("DISTINCT");
  save("DUPLICATE");
  assert.deepEqual(get(), { decision: "DISTINCT" });
  assert.equal(get("other"), null);
  save("DUPLICATE", true);
  assert.deepEqual(get(), { decision: "DISTINCT" });
  save("DUPLICATE", true, "scan-validation");
  assert.deepEqual(get(), { decision: "DUPLICATE" });
  for (const invalid of [
    { version: "1" },
    { source: { repository: "/repo" } },
    { scope: { repositoryId: "repo", allRepositories: true } },
  ]) {
    assert.throws(
      () =>
        workflowReview(db, {
          id,
          key,
          action: "save-review",
          replace: true,
          binding: { ...binding, stage: "scan-validation", ...invalid },
          result: {},
        }),
      /Invalid workflow review binding/,
    );
    assert.deepEqual(get(), { decision: "DUPLICATE" });
  }
});

test("concurrent scan registrations cannot replace the workflow severity rubric", async (t) => {
  const {
    command,
    scanRoot,
    targetPath: repository,
    openDatabase,
  } = await createWorkbenchFixture(t);
  const id = "registrations";
  const workflow = async (action: string) =>
    (
      await command(
        "finding-workflow",
        {},
        JSON.stringify({
          id,
          action,
          stage: "scan",
          binding: { repositoryPath: repository },
        }),
      )
    ).workflow;
  await workflow("begin");
  async function register(name: string, revision = 1, workflowId = id) {
    const scanDir = join(scanRoot, name);
    await mkdir(scanDir, { recursive: true, mode: 0o700 });
    const markdown = "Policy";
    const recipe = {
      repository,
      target: { kind: "repository", paths: [] },
      mode: "standard",
      config: {},
      severityRubric: { markdown, revision, sha256: hash("sha256", markdown) },
    };
    return command(
      "register-cli-scan",
      { repository, scanDir, registrationJsonStdin: true },
      JSON.stringify({ workflowId, recipe }),
    );
  }
  const first = await register("first");
  await assert.rejects(register("stale", 2), /different severity rubric/);
  await assert.rejects(register("missing", 1, "missing"), /must be started/);
  assert.deepEqual(
    openDatabase()
      .prepare("SELECT id FROM scans")
      .all()
      .map((row) => row.id),
    [first.scanId],
  );
  assert.equal((await workflow("get")).scanId, first.scanId);
  const retry = await register("retry");
  assert.notEqual(retry.scanId, first.scanId);
  assert.equal((await workflow("get")).scanId, retry.scanId);
});

test(
  "optional snapshots reject special files and replaced evidence without following links",
  { skip: process.platform === "win32" },
  async (t) => {
    const db = open(t);
    const { targetPath: repository, state } = await createWorkbenchFixture(t);
    const source = async (fields = {}) => {
      const result = await findingWorkflow(db, {
        id: "snapshot",
        action: "source",
        repository,
        gitDisabled: true,
        ...fields,
      });
      if (!("source" in result)) throw new Error("Expected a source snapshot");
      return result.source;
    };
    const privatePath = join(repository, "private");
    await mkdir(privatePath);
    const options = { privateStatePaths: [privatePath] };
    const before = await source(options);
    assert.deepEqual(before?.privateStatePaths, [privatePath]);
    await writeFile(join(privatePath, "db.sqlite"), "state");
    assert.deepEqual(await source(options), before);
    await writeFile(join(repository, "real.ts"), "changed");
    assert.notDeepEqual(await source(options), before);
    await assert.rejects(
      source({ privateStatePaths: [repository] }),
      /repository root/,
    );
    await assert.rejects(
      source({ optional: true, privateStatePaths: ["relative"] }),
      /absolute paths/,
    );
    execFileSync("mkfifo", [join(privatePath, "pipe")]);
    await assert.rejects(source(), /Unsupported local file type/);
    assert.equal(await source({ optional: true }), null);
    assert.ok(await source(options));
    await rm(privatePath, { recursive: true });
    await mkdir(state);
    await symlink(state, join(repository, "external"));
    const evidence = { optional: true, evidence: true };
    const baseline = await source(evidence);
    await writeFile(join(state, "ignored"), "changed");
    assert.deepEqual(await source(evidence), baseline);
    for (const metadata of [".git", ".svn"]) {
      const ordinary = await source();
      const original = await source(evidence);
      await mkdir(join(repository, metadata));
      await writeFile(join(repository, metadata, "private"), "metadata");
      assert.deepEqual(await source(), ordinary);
      assert.notDeepEqual(await source(evidence), original);
      execFileSync("mkfifo", [join(repository, metadata, "pipe")]);
      assert.equal(await source(evidence), null);
      assert.ok(await source({ optional: true }));
      await rm(join(repository, metadata), { recursive: true });
    }
    for (const path of ["missing", "external", "real.ts"]) {
      assert.equal(
        await source({ ...evidence, repository: join(repository, path) }),
        null,
      );
    }
    if (process.getuid?.() !== 0) {
      const ignored = join(repository, "ignored");
      await mkdir(ignored);
      await chmod(ignored, 0);
      try {
        await assert.rejects(source());
        assert.equal(await source({ optional: true }), null);
        assert.ok(await source({ privateStatePaths: [ignored] }));
      } finally {
        await chmod(ignored, 0o700);
      }
    }
  },
);

test("a prepared review survives competing cancellation and mismatched completion", async (t) => {
  const db = open(t);
  const action = async (options: object) =>
    findingWorkflow(db, { id: "contested", stage: "dedupe", ...options });
  const result = { duplicateGroups: [["a", "b"]] };
  const pendingWrite = { groups: result.duplicateGroups };
  await action({ action: "begin" });
  const saved = await action({
    action: "prepare-dedupe",
    pendingWrite,
    result,
  });
  await action({
    action: "fail",
    error: "Aborted before prepare",
    expectedDedupe: null,
  });
  assert.deepEqual(await action({ action: "get" }), saved);
  await assert.rejects(
    action({ action: "complete", result: { duplicateGroups: [] } }),
    /another review/i,
  );
  assert.deepEqual(await action({ action: "get" }), saved);
  const complete = { action: "complete", result };
  const committed = await action(complete);
  await action({
    action: "fail",
    error: "Lost completion reply",
    expectedDedupe: { result, pendingWrite },
  });
  await assert.rejects(
    action({
      action: "prepare-dedupe",
      result: { duplicateGroups: [] },
      pendingWrite: { groups: [] },
    }),
    /another review/i,
  );
  assert.deepEqual(await action({ action: "begin" }), committed);
});
