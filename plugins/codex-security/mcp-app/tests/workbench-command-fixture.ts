import type { WorkbenchOptions } from "../src/workbench-client.js";
import { WORKBENCH_PYTHON } from "../src/server/workbench-process.ts";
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
import { fixturePython } from "./support/python.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";

const exec = promisify(execFile);
export const pluginRoot = join(import.meta.dirname, "../..");
const scripts = join(pluginRoot, "scripts");
const workbenchPath = join(scripts, "workbench_db.py");
const interruptPublication = `
import os, runpy, sys
sys.path.insert(0, os.path.dirname(sys.argv[1]))
import workbench_saved_results

def interrupt_publication(*args, **kwargs):
    raise OSError("Synthetic publication interruption.")

workbench_saved_results._write_prepared_scan_finalization = interrupt_publication
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
`;

export function isolatedScript(...args: string[]) {
  return exec(fixturePython, ["-I", "-X", "utf8", ...args], { cwd: scripts });
}

export function createWorkbenchRunner(
  root: string,
  interruptFinalization = false,
  signal?: AbortSignal,
) {
  return async (
    args: string[],
    input?: string | Buffer,
    options: WorkbenchOptions & { format?: "text" } = {},
  ) => {
    const interrupt = interruptFinalization && args[0] === "fail-scan";
    const command = interrupt
      ? ["-c", interruptPublication, workbenchPath, ...args]
      : [
          "-c",
          WORKBENCH_PYTHON,
          workbenchPath,
          ...(options.operation ? [options.operation] : []),
        ];
    const execution = exec(fixturePython, command, {
      signal: options.signal ?? signal,
      env: {
        ...process.env,
        CODEX_HOME: join(root, "codex-home"),
        CODEX_SECURITY_STATE_DIR: join(root, "state"),
      },
    });
    if (!interrupt) execution.child.stdin!.write(JSON.stringify(args) + "\n");
    execution.child.stdin!.end(input);
    const { stdout } = await execution;
    return options.format === "text" ? stdout : JSON.parse(stdout);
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
  await writePrivateFile(join(targetPath, "fixture.py"), "print('fixture')\n");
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
      const { fixtureExecutionSettings } =
        await import("./deep_scan_coverage_fixture.ts");
      const run = await store.begin({
        targetPath,
        ...options,
        scanRoot,
        executionSettings: await fixtureExecutionSettings(root),
      });
      const claim = await store.claimCoordinator({
        scanId: run.scanId,
        threadId: options.threadId,
      });
      return { run, claim };
    },
  };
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
