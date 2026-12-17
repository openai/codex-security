import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { hash, randomUUID } from "node:crypto";
import {
  mkdir,
  readFile,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import {
  workbenchArgs,
  type WorkbenchFields,
} from "../src/workbench-arguments.ts";
import { bundledMcpDefine, importSource } from "./import-module.ts";
import { finding } from "./scan-draft-fixture.ts";
import { workbenchPath } from "./support/commands.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";
import { createWorkbenchFixture } from "./workbench-command-fixture.ts";

const { workbenchCli } = await importSource("src/workbench/cli.ts", {
  define: bundledMcpDefine("helpers"),
});

test("workbench commands only require SQLite when using a database", async (t) => {
  const root = await temporaryDirectory("workbench-no-sqlite-", true);
  t.after(() => rm(root, { recursive: true, force: true }));
  const state = join(root, "state");
  const run = (command: string) =>
    spawnSync(
      process.execPath,
      ["--no-experimental-sqlite", workbenchPath, command],
      {
        encoding: "utf8",
        env: { ...process.env, CODEX_SECURITY_STATE_DIR: state },
      },
    );
  const help = run("--help");
  assert.equal(help.status, 0, help.stderr);
  assert.match(help.stdout, /usage:/i);
  const paths = run("resolve-scan-root");
  assert.equal(paths.status, 0, paths.stderr);
  assert.equal(JSON.parse(paths.stdout).scanRoot, join(state, "scans"));
  const info = run("database-info");
  assert.equal(info.status, 1);
  assert.match(info.stderr, /node:sqlite/);
  await assert.rejects(stat(state), { code: "ENOENT" });
});

test(
  "standalone history filters follow links before parent segments",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { state, targetPath, scanRoot, registerDraft, command } =
      await createWorkbenchFixture(t);
    const { scanId, scanDir } = await registerDraft("scan");
    await command("complete-scan", { scanId });
    const subdir = join(targetPath, "src");
    await mkdir(subdir);
    await symlink(subdir, join(scanRoot, "link"));
    await symlink(scanDir, join(targetPath, "out"));
    const env = {
      ...process.env,
      HOME: scanRoot,
      CODEX_SECURITY_STATE_DIR: state,
    };
    const run = (...args: string[]) =>
      JSON.parse(
        execFileSync(process.execPath, [workbenchPath, ...args], {
          cwd: targetPath,
          env,
          encoding: "utf8",
        }),
      );
    for (const name of [
      "list-scans",
      "list-global-findings",
      "list-unmatched-scan-pairs",
    ]) {
      await t.test(name, async () => {
        const expected = await command(name, { repository: targetPath });
        assert.deepEqual(run(name, "--repository", "."), expected);
        assert.deepEqual(run(name, "--repository", "~/link/.."), expected);
      });
    }
    for (const root of ["./out/..", "~/scan"])
      assert.equal(run("list-scans", "--scan-r", root).scans[0].scanId, scanId);
    assert.equal(run("list-scans", "--repo", ".").scans[0].scanId, scanId);
    assert.throws(() => run("list-scans", "--s", "."), { status: 2 });
    assert.deepEqual(run("list-scans", "--repository", "missing/..").scans, []);
  },
);

test("context flags consume UTF-8 stdin once and reject conflicting options before reading", async (t) => {
  const { state } = await createWorkbenchFixture(t);
  const workspaceId = randomUUID();
  for (const text of ["", "  first\r\nsecond\rcafé  "]) {
    let reads = 0;
    const created = await workbenchCli(
      {
        stateDirectory: state,
        args: [
          "create-workspace",
          "--workspace-id",
          randomUUID(),
          "--user-context-stdin",
        ],
      },
      () => {
        reads++;
        return Buffer.from(text);
      },
    );
    assert.equal(reads, 1);
    assert.equal(created.userContext, text.trim() || null);
  }
  let read = false;
  await assert.rejects(
    workbenchCli(
      {
        stateDirectory: state,
        args: [
          "update-scan-context",
          "--workspace-id",
          workspaceId,
          "--scan-id",
          randomUUID(),
          "--user-context=inline",
          "--user-context-stdin",
        ],
      },
      () => {
        read = true;
        return Buffer.from("unchanged");
      },
    ),
    { exitCode: 2 },
  );
  assert.equal(read, false);
});

test("blank workspace paths use defaults before length checks, while literal spaces count", async (t) => {
  const { state, targetPath, openDatabase } = await createWorkbenchFixture(t);
  const command = (name: string, fields: WorkbenchFields) =>
    workbenchCli({ stateDirectory: state, args: workbenchArgs(name, fields) });
  const workspaceId = randomUUID();
  const scope = " ".repeat(4093) + "src";
  for (const fields of [
    { targetPath: "src" + " ".repeat(4094) },
    { scope: " " + scope },
  ])
    await assert.rejects(
      command("create-workspace", { workspaceId, ...fields }),
      /no longer than 4096/,
    );
  assert.equal(
    openDatabase().prepare("SELECT id FROM workspaces").get(),
    undefined,
  );
  const blank = " \t\n".repeat(1400);
  const empty = await command("create-workspace", {
    workspaceId,
    targetPath: blank,
    scope: blank,
  });
  assert.equal(empty.targetPath, null);
  assert.equal(empty.scope, ".");
  const saved = await command("save-workspace", {
    workspaceId,
    targetPath,
    mode: "standard",
    scope: blank,
  });
  assert.equal(saved.scope, ".");
  const literal = await command("create-workspace", {
    workspaceId: randomUUID(),
    scope,
  });
  assert.equal(literal.scope, scope);
});

test("a standalone recipe cannot append scan registration fields", async (t) => {
  const {
    state,
    targetPath: repository,
    scanRoot: scanDir,
  } = await createWorkbenchFixture(t);
  const recipe =
    JSON.stringify({
      repository,
      config: {},
      mode: "standard",
      target: { kind: "paths", paths: ["fixture.py"] },
    }) + ',"surface":"sdk"';
  for (const stdin of [true, false]) {
    await assert.rejects(
      workbenchCli({
        stateDirectory: state,
        args: workbenchArgs("register-cli-scan", {
          repository,
          scanDir,
          ...(stdin ? { recipeJsonStdin: true } : { recipeJson: recipe }),
        }),
        input: stdin ? recipe : undefined,
      }),
      /recipe must be a valid JSON object/,
    );
  }
});

test("invalid or ambiguous binary framing is rejected before writing an artifact", async (t) => {
  const { state, targetPath: artifactRoot } = await createWorkbenchFixture(t);
  const args = workbenchArgs("save-artifact", {
    artifactRoot,
    artifactPath: "extra.bin",
  });
  for (const fields of [
    { inputBase64: "!invalid!" },
    { inputBase64: "dGVzdA==", input: "text" },
  ]) {
    await assert.rejects(
      workbenchCli({ args, stateDirectory: state, ...fields }),
      /base64|only one of input/i,
    );
  }
  await assert.rejects(readFile(join(artifactRoot, "extra.bin")), {
    code: "ENOENT",
  });
});

test("long context survives workspace transitions and is mutable only by the running owner", async (t) => {
  const { command, targetPath, scanRoot, openDatabase } =
    await createWorkbenchFixture(t);
  const workspaceId = randomUUID();
  const original =
    "Repository: https://github.com/example/security-review\n" +
    "x".repeat(10_000);
  const created = await command("create-workspace", {
    workspaceId,
    targetPath,
    userContext: original,
  });
  assert.equal(created.userContext, original);
  assert.equal(
    (await command("get-workspace", { workspaceId })).userContext,
    original,
  );
  const saved = "Updated guidance " + "y".repeat(10_000);
  await command("save-workspace", {
    workspaceId,
    targetPath,
    scope: ".",
    mode: "standard",
    userContext: saved,
  });
  const { results } = await command("start-scan", { workspaceId, scanRoot });
  const { scanId } = results;
  assert.equal(results.userContext, saved);
  openDatabase()
    .prepare("UPDATE scans SET handoff_status='delivered' WHERE id=?")
    .run(scanId);
  const userContext =
    "OAuth issuer: https://accounts.example.test/oauth/authorize";
  const update = (owner: string) =>
    command("update-scan-context", { workspaceId: owner, scanId, userContext });
  const updated = await update(workspaceId);
  assert.equal(updated.workspace.userContext, userContext);
  assert.equal(updated.scan.userContext, userContext);
  await assert.rejects(update(randomUUID()), /selected workspace/);
  const diagnostic =
    "Saved diagnostic. ".repeat(100) +
    "\n...[truncated; sha256:" +
    "0".repeat(64) +
    "]";
  await command("fail-scan", { scanId, message: diagnostic });
  await assert.rejects(update(workspaceId), /Only a running scan/);
  const replayed = await command("fail-scan", {
    scanId,
    message: "Different later error",
  });
  assert.equal(replayed.scan.failureMessage, diagnostic);
  assert.equal(
    (await command("get-scan", { scanId })).scan.userContext,
    userContext,
  );
});

test("workspace details stay with the selected repository", async (t) => {
  const { state, targetPath } = await createWorkbenchFixture(t);
  const workspaceId = randomUUID();
  const command = (name: string, fields: WorkbenchFields) =>
    workbenchCli({
      stateDirectory: state,
      args: workbenchArgs(name, { workspaceId, ...fields }),
    });
  await command("create-workspace", {
    targetPath,
    targetTitle: "Friendly title",
    targetSummary: "Original repository context.",
  });
  const save = (targetPath: string) =>
    command("save-workspace", { targetPath, scope: ".", mode: "standard" });
  const unchanged = await save(targetPath);
  assert.equal(unchanged.targetTitle, "Friendly title");
  assert.equal(unchanged.targetSummary, "Original repository context.");
  const replacement = join(targetPath, "..", "replacement");
  await mkdir(replacement);
  const changed = await save(replacement);
  assert.equal(changed.targetTitle, "replacement");
  assert.equal(changed.targetSummary, null);
});

test("concurrent completion seals one snapshot and orders its findings by severity", async (t) => {
  const {
    command,
    targetPath: repository,
    registerStandard,
    openDatabase,
  } = await createWorkbenchFixture(t);
  const { scanId, scanDir, contract } = await registerStandard("output");
  const findings = ["informational", "low", "high", "critical", "low"].map(
    (level, i) => ({
      ...finding("case" + i, "fixture.py"),
      title: level + i,
      severity: { level },
    }),
  );
  await writeFile(join(scanDir, "findings.json"), JSON.stringify({ findings }));
  const manifest = join(scanDir, "scan-manifest.json");
  await writeFile(
    manifest,
    JSON.stringify({
      scan: {
        target: { kind: contract.target.allowedKinds[0] },
        mode: "scoped_path",
        scope: { includePaths: ["fixture.py"], excludePaths: [] },
        reviewState: { surfaces: [], deferred: [] },
      },
    }),
  );
  await writeFile(join(repository, "fixture.py"), "changed\n");
  const complete = () => command("complete-scan", { scanId });
  const [first, second] = await Promise.all([complete(), complete()]);
  assert.deepEqual(second, first);
  assert.match(first.targetWarnings.join(" "), /Directory contents changed/);
  assert.equal(first.scan.progress.status, "complete");
  assert.deepEqual(first.scan.severityCounts, {
    critical: 1,
    high: 1,
    low: 2,
    informational: 1,
  });
  const titles = first.scan.findings.map(
    ({ title }: { title: string }) => title,
  );
  assert.deepEqual(titles.slice(0, 2), ["critical3", "high2"]);
  assert.deepEqual(titles.slice(2, 4).sort(), ["low1", "low4"]);
  assert.equal(titles[4], "informational0");
  const contents = await readFile(manifest, "utf8");
  assert.equal(
    JSON.parse(contents).scan.target.snapshotDigest,
    contract.target.requiredSnapshotDigest,
  );
  const db = openDatabase();
  assert.equal(
    db.prepare("SELECT seal_manifest_digest FROM scans WHERE id=?").get(scanId)
      ?.seal_manifest_digest,
    "sha256:" + hash("sha256", contents),
  );
  assert.equal(
    db
      .prepare("SELECT count(*) AS n FROM finding_occurrences WHERE scan_id=?")
      .get(scanId)?.n,
    findings.length,
  );
});
