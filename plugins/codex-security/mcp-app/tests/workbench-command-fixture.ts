import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdir, rm, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { TestContext } from "node:test";
import { promisify } from "node:util";
import type { WorkbenchDeepScanStore } from "../src/deep-scan/store.ts";
import {
  workbenchArgs,
  type WorkbenchFields,
} from "../src/workbench-arguments.ts";
import { workbenchPath } from "./support/commands.ts";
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
  return {
    state,
    targetPath,
    scanRoot,
    request: { targetPath, scanRoot, scope: ".", threadId: "owner" },
    openDatabase() {
      return (database ??= new DatabaseSync(join(state, "workbench.sqlite3")));
    },
    runWorkbench,
    command: (name: string, fields: WorkbenchFields, input?: string | Buffer) =>
      runWorkbench(workbenchArgs(name, fields), input),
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

export async function createDeepScan(t: TestContext) {
  const fixture = await createWorkbenchFixture(t);
  const { deepScan } = await fixture.command(
    "begin-deep-scan",
    fixture.request,
  );
  const { scanId, scanDir }: { scanId: string; scanDir: string } = deepScan;
  return { ...fixture, scanId, scanDir, db: fixture.openDatabase() };
}

export async function createWorkerFixture(
  run: import("../src/deep-scan/types.js").DeepScanRunState,
  label: string,
  kind: "discovery" | "dedup",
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

export async function writePrivateFile(filePath: string, content: string) {
  await mkdir(dirname(filePath), { recursive: true });
  await writeFile(filePath, content, { mode: 0o600 });
}
