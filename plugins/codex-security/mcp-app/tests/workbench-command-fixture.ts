import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { hash, randomUUID } from "node:crypto";
import { mkdir, rm, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { TestContext } from "node:test";
import { promisify } from "node:util";
import type { WorkbenchDeepScanStore } from "../src/deep-scan/store.ts";
import type { DeepScanWorkerKind } from "../src/deep-scan/types.ts";
import {
  workbenchArgs,
  type WorkbenchFields,
} from "../src/workbench-arguments.ts";
import { bundledMcpDefine, importSource } from "./import-module.ts";
import { finding } from "./scan-draft-fixture.ts";
import { workbenchPath } from "./support/commands.ts";
import { readJson, writeJson } from "./support/json.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";

const exec = promisify(execFile);
export const pluginRoot = join(import.meta.dirname, "../..");
export function createWorkbenchRunner(
  root: string,
  interruptFinalization = false,
  signal?: AbortSignal,
) {
  return async (
    args: string[],
    input?: string | Buffer,
    format: "json" | "text" = "json",
  ) => {
    const command = [workbenchPath, ...args];
    if (interruptFinalization && args[0] === "fail-scan")
      command.unshift(
        "--import",
        new URL("./support/workbench-hooks.mjs", import.meta.url).href,
      );
    const execution = exec(process.execPath, command, {
      maxBuffer: Infinity,
      signal,
      env: {
        ...process.env,
        TEST_INTERRUPT_FINALIZATION: interruptFinalization ? "1" : undefined,
        CODEX_HOME: join(root, "codex-home"),
        CODEX_SECURITY_STATE_DIR: join(root, "state"),
      },
    });
    execution.child.stdin!.end(input);
    const { stdout } = await execution;
    return format === "text" ? stdout : JSON.parse(stdout);
  };
}

export async function createWorkbenchFixture(t: TestContext) {
  const root = await temporaryDirectory("deep-store-", true);
  let database: DatabaseSync | undefined;
  t.after(async () => {
    database?.close();
    await rm(root, { recursive: true, force: true, maxRetries: 10 });
  });
  const targetPath = join(root, "target");
  await writePrivateFile(
    join(targetPath, "fixture.py"),
    "console.log('fixture');\n",
  );
  const scanRoot = join(root, "scans");
  const config = join(root, "codex-home/codex-security/config.toml");
  const runWorkbench = createWorkbenchRunner(root);
  const state = join(root, "state");
  const dbPath = join(state, "workbench.sqlite3");
  const command = (
    name: string,
    fields: WorkbenchFields,
    input?: string | Buffer,
  ) => runWorkbench(workbenchArgs(name, fields), input);

  let cli: ReturnType<typeof importSource> | undefined;
  async function inProcess(name: string, fields: WorkbenchFields) {
    cli ??= importSource("src/workbench/cli.ts", {
      define: bundledMcpDefine("helpers"),
    });
    const args = workbenchArgs(name, fields);
    return (await cli).workbenchCli({ args, stateDirectory: state });
  }

  type Launch = { recipe?: object; [field: string]: unknown };

  async function prepareRegistration(
    name: string,
    { recipe, ...fields }: Launch = {},
  ) {
    const scanDir = join(scanRoot, name);
    await mkdir(scanDir, { recursive: true, mode: 0o700 });
    const registration = JSON.stringify({
      recipe: {
        repository: targetPath,
        mode: "standard",
        config: {},
        target: { kind: "repository", paths: [] },
        ...recipe,
      },
      ...fields,
    });
    return { repository: targetPath, scanDir, registration };
  }

  async function registerScan(name: string, launch: Launch) {
    const { repository, scanDir, registration } = await prepareRegistration(
      name,
      launch,
    );
    const { scanId, contract } = await command(
      "register-cli-scan",
      { repository, scanDir, registrationJsonStdin: true },
      registration,
    );
    return { scanDir, scanId, contract };
  }

  function registerStandard(
    name: string,
    target: object = { kind: "paths", paths: ["fixture.py"] },
  ) {
    return registerScan(name, { recipe: { target }, surface: "sdk" });
  }

  return {
    state,
    targetPath,
    scanRoot,
    request: { targetPath, scanRoot, scope: ".", threadId: "owner" },
    openDatabase() {
      return (database ??= new DatabaseSync(dbPath));
    },
    runWorkbench,
    command,
    inProcess,
    async compareScanList(fields: WorkbenchFields, ids: string[]) {
      const { scans } = await inProcess("list-scans", fields);
      assert.deepEqual(
        scans.map((scan: { scanId: string }) => scan.scanId),
        ids,
      );
      return scans;
    },
    async createSavedWorkspace(
      { threadId, ...selection }: WorkbenchFields = {},
      setup: WorkbenchFields = {},
    ) {
      const fields = {
        workspaceId: randomUUID(),
        targetPath,
        scope: ".",
        mode: "standard",
        ...selection,
      };
      await command("create-workspace", { ...fields, threadId });
      await command("save-workspace", { ...fields, ...setup });
      return fields;
    },
    dbPath,
    prepareRegistration,
    registerScan,
    registerStandard,
    async registerTypedDraft(
      name: string,
      {
        scope,
        complete,
        diff = false,
      }: { scope: "." | "fixture.py"; complete: boolean; diff?: boolean },
    ) {
      const { recordCodexSecurityScanDraftViaWorkbench } = await importSource(
        "src/artifact-scan-draft.ts",
      );
      const { scanDir, scanId, contract } = await registerStandard(
        name,
        diff
          ? { kind: "refs", paths: [], base: "HEAD~1", head: "HEAD" }
          : scope === "."
            ? { kind: "repository", paths: [] }
            : undefined,
      );
      const save = (complete: boolean, details = {}) =>
        recordCodexSecurityScanDraftViaWorkbench(
          {
            root: scanDir,
            repoRoot: targetPath,
            scanId,
            layout: "scan",
            mode: diff ? "diff" : "standard",
            scope,
            status: "running",
            ...(scope === "." && !diff
              ? { targetRevision: "unversioned" }
              : {}),
            targetContract: contract,
            pluginRoot,
          },
          {
            scanId,
            complete,
            findings: [{ ...finding("typed", "fixture.py"), ...details }],
            reviewState: { surfaces: [], explicitExclusions: [], deferred: [] },
          },
          runWorkbench,
        );
      await save(complete);
      return { scanDir, scanId, save };
    },
    async registerDraft(name: string, diff?: "working_tree" | "refs") {
      const scan = await registerStandard(
        name,
        diff
          ? {
              kind: diff,
              paths: [],
              base: diff === "refs" ? "HEAD~1" : "HEAD",
              head: "HEAD",
            }
          : undefined,
      );
      const { findings } = await readJson(
        pluginRoot,
        "examples/completed-scan/findings.json",
      );
      findings[0].locations[0].path = "fixture.py";
      const manifest = join(scan.scanDir, "scan-manifest.json");
      await writeJson(join(scan.scanDir, "findings.json"), { findings });
      await writeJson(manifest, {
        scan: {
          target: { kind: scan.contract.target.allowedKinds[0] },
          scope: {
            includePaths: diff ? ["."] : ["fixture.py"],
            excludePaths: [],
          },
          mode: diff === "refs" ? "branch_diff" : (diff ?? "scoped_path"),
          reviewState: { surfaces: [], deferred: [] },
        },
      });
      return { ...scan, findings, manifest };
    },
    writeConfig: (text: string) => writePrivateFile(config, text),
    async beginAndClaim(
      store: WorkbenchDeepScanStore,
      options: { threadId: string; scope?: string },
    ) {
      const run = await store.begin({ targetPath, ...options, scanRoot });
      const claim = await store.claimCoordinator({
        scanId: run.scanId,
        threadId: options.threadId,
      });
      return { run, claim };
    },
  };
}

// Hand off the writer lock exactly when launch first asks for it.
export function holdWriterUntilLaunch(
  t: TestContext,
  db: DatabaseSync,
  edit: () => void,
) {
  db.exec("BEGIN IMMEDIATE");
  let locked = true;
  const { exec } = DatabaseSync.prototype;
  t.mock.method(
    DatabaseSync.prototype,
    "exec",
    function (this: DatabaseSync, sql: string) {
      if (sql === "BEGIN IMMEDIATE" && locked) {
        edit();
        exec.call(db, "COMMIT");
        locked = false;
      }
      return exec.call(this, sql);
    },
  );
}

type ScanLocation = { scanId: string; scanDir: string };

export async function createDeepScan(t: TestContext) {
  const fixture = await createWorkbenchFixture(t);
  const { deepScan } = await fixture.command(
    "begin-deep-scan",
    fixture.request,
  );
  const { scanId, scanDir }: ScanLocation = deepScan;
  return { ...fixture, scanId, scanDir, db: fixture.openDatabase() };
}

export async function createWorkerFixture(
  run: ScanLocation,
  label: string,
  kind: DeepScanWorkerKind,
) {
  const root = join(run.scanDir, "artifacts", "deep_discovery", label);
  const artifactDir = join(root, "output");
  const promptPath = join(root, "prompt.md");
  await mkdir(artifactDir, { recursive: true });
  await writeFile(promptPath, "fixture prompt\n");
  return {
    id: randomUUID(),
    scanId: run.scanId,
    kind,
    artifactDir,
    promptPath,
    resultPath: join(artifactDir, "result.json"),
    attempt: 1,
  };
}

export async function createRunningWorker(t: TestContext, label: string) {
  const fixture = await createWorkbenchFixture(t);
  const { deepScan } = await fixture.command(
    "begin-deep-scan",
    fixture.request,
  );
  const worker = await createWorkerFixture(deepScan, label, "discovery");
  await fixture.command("upsert-deep-scan-worker", {
    scanId: worker.scanId,
    workerId: worker.id,
    artifactDir: worker.artifactDir,
    promptPath: worker.promptPath,
    kind: worker.kind,
    status: "running",
  });
  return { ...fixture, deepScan, worker };
}

export async function writeWorkerCheckpoint(dir: string, bytes: string) {
  const checkpoint = hash("sha256", bytes) + ".json";
  await writePrivateFile(join(dir, "checkpoints", checkpoint), bytes);
  await writePrivateFile(
    join(dir, "checkpoint-head.json"),
    JSON.stringify({ checkpoint }),
  );
  return checkpoint;
}

// Seed an attempt at the run timestamp, without a recorded result.
export function insertWorker(
  db: DatabaseSync,
  worker: Awaited<ReturnType<typeof createWorkerFixture>>,
  status: "succeeded" | "running" | "canceled",
  attempt = worker.attempt,
) {
  db.prepare(
    `INSERT INTO deep_scan_workers(id,scan_id,kind,status,prompt_path,artifact_dir,attempt,created_at,updated_at)
     SELECT ?,scan_id,?,?,?,?,?,updated_at,updated_at FROM deep_scan_runs WHERE scan_id=?`,
  ).run(
    worker.id,
    worker.kind,
    status,
    worker.promptPath,
    worker.artifactDir,
    attempt,
    worker.scanId,
  );
}

export async function writePrivateFile(filePath: string, content: string) {
  await mkdir(dirname(filePath), { recursive: true });
  await writeFile(filePath, content, { mode: 0o600 });
}
