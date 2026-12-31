import { scanLookup, workbenchArgs } from "./workbench-arguments.js";
import { isNonEmptyString } from "./value.js";
import { chmod, lstat, rm, writeFile } from "node:fs/promises";
import { isAbsolute, join, resolve } from "node:path";
import type { JsonObject } from "./config.js";
import { CodexSecurityError } from "./errors.js";
import { isRecord as isJsonObject } from "./record.js";
import { configuredCodexHome } from "./auth.js";
import {
  bundledPluginRoot,
  codexSecurityCredentialHome,
  codexSecurityStateDirectory,
  createPrivateExportDirectory,
  expandHome,
} from "./runtime.js";
import {
  readSavedScanLogs,
  scanLogSource,
  type ScanSession,
} from "./scan-logs.js";
import { savedScanWorkbench } from "./saved-scan-bootstrap.js";

export type SavedScan = JsonObject & { scanId: string; scanDir: string };

type SessionOptions = { environment?: NodeJS.ProcessEnv; signal?: AbortSignal };

async function sessionSource(scanId: string, options: SessionOptions) {
  const workbench = await savedScanWorkbench(scanId, {
    environment: options.environment ?? process.env,
    pluginRoot: await bundledPluginRoot(),
    currentDirectory: process.cwd(),
    signal: options.signal,
  });
  const { scan } = await workbench(workbenchArgs("get-scan", { scanId }));
  return scanLogSource.parse(scan);
}

/** Read the saved thread associations for a scan ID reported by onLifecycle. */
export async function readScanSessions(
  scanId: string,
  options: SessionOptions = {},
): Promise<ScanSession[]> {
  return (await sessionSource(scanId, options)).rolloutSessions ?? [];
}

/** Export selected local rollout records. A null path means the log is unavailable. */
export async function exportScanSessions(
  scanId: string,
  options: SessionOptions & { threadIds: readonly string[] },
): Promise<{ threadId: string; path: string | null }[]> {
  const { environment = process.env, signal } = options;
  const rollouts = new Map<string, string[]>();
  for (const id of options.threadIds) rollouts.set(id, []);
  if (!rollouts.size) return [];

  const scan = await sessionSource(scanId, options);
  const indexed = new Set(
    scan.rolloutSessions?.map(({ threadId }) => threadId),
  );
  for (const id of rollouts.keys()) {
    if (!indexed.has(id))
      throw new CodexSecurityError(
        `Session ${id} is not indexed for scan ${scanId}.`,
      );
  }
  // A shared thread can contain later work. Preserve only the original lines
  // selected by the log reader, never copy the underlying file wholesale.
  await readSavedScanLogs(
    scan,
    [
      codexSecurityCredentialHome(environment),
      configuredCodexHome(environment),
    ],
    { allowMissingRoot: true, includeSavedSessions: true, rollouts },
  );
  signal?.throwIfAborted();

  const result = [];
  let directory: string | undefined;
  try {
    for (const [threadId, lines] of rollouts) {
      if (!lines.length) {
        result.push({ threadId, path: null });
        continue;
      }
      directory ??= await createPrivateExportDirectory(
        codexSecurityStateDirectory(environment),
        "session-logs-",
      );
      // Keep session IDs out of paths, even for imported or legacy IDs.
      const path = join(directory, `session-${result.length + 1}.jsonl`);
      signal?.throwIfAborted();
      await writeFile(
        path,
        lines.values().map((line) => line + "\n"),
        {
          mode: 0o600,
          flag: "wx",
          signal,
        },
      );
      if (process.platform !== "win32" && (process.umask() & 0o600) !== 0)
        await chmod(path, 0o600);
      result.push({ threadId, path });
    }
    return result;
  } catch (error) {
    if (directory)
      await rm(directory, { recursive: true, force: true }).catch(() => {});
    throw error;
  }
}

export interface SavedScanDependencies {
  currentDirectory(): string;
  runWorkbench(
    args: readonly string[],
    input?: string,
    signal?: AbortSignal,
  ): Promise<JsonObject>;
}

export async function resolveWorkflowScan(
  workflowId: string,
  dependencies: SavedScanDependencies,
): Promise<{ scanId: string; scanDir: string }> {
  const context = await dependencies.runWorkbench(
    ["finding-workflow"],
    JSON.stringify({ id: workflowId, action: "get" }),
  );
  const workflow = context["workflow"];
  if (
    !isJsonObject(workflow) ||
    typeof workflow["scanId"] !== "string" ||
    typeof workflow["scanDir"] !== "string"
  ) {
    throw new CodexSecurityError(
      `Workflow ${workflowId} has no saved scan. Start it with scan --workflow-id ${workflowId}.`,
    );
  }
  return { scanId: workflow["scanId"], scanDir: workflow["scanDir"] };
}

type LatestScope = "repository" | "worktree";

export async function latestCompletedScanId(
  dependencies: SavedScanDependencies,
  scope: LatestScope,
  missingMessage = "No completed saved scan was found for this repository.",
): Promise<string> {
  const { scans } = await dependencies.runWorkbench(
    workbenchArgs("list-scans", {
      repository: resolve(dependencies.currentDirectory()),
      preferWorktree: scope === "worktree",
      status: "complete",
      limit: 1,
    }),
  );
  const latest = Array.isArray(scans) ? scans[0] : undefined;
  if (!isJsonObject(latest) || typeof latest["scanId"] !== "string")
    throw new CodexSecurityError(missingMessage);
  if (scope === "worktree" && latest["inCurrentWorktree"] !== true)
    throw new CodexSecurityError(
      `No completed scan in this worktree. To use the saved checkout, pass --scan ${latest["scanId"]}.`,
    );
  return latest["scanId"];
}

// Only user selectors may be prefixes. IDs returned by a previous lookup are exact.
export function requireSelectedScan(
  requested: string,
  returned: string,
  allowLookup: boolean,
) {
  if (requested && requested === returned) return;
  if (allowLookup) {
    const lookup = scanLookup(requested);
    if (
      lookup &&
      (lookup.uuid !== undefined
        ? returned === lookup.uuid
        : returned.startsWith(lookup.prefix))
    )
      return;
  }
  throw new CodexSecurityError(
    "The workbench returned a different scan than requested.",
  );
}

export async function resolveCompletedScan(
  scanId: string,
  dependencies: SavedScanDependencies,
  scope: LatestScope = "repository",
): Promise<SavedScan> {
  const lookup = scanId !== "latest";
  if (!lookup) scanId = await latestCompletedScanId(dependencies, scope);
  const context = await dependencies.runWorkbench(
    workbenchArgs("get-scan", { scanId }),
  );
  const scan = context["scan"];
  if (!isJsonObject(scan) || typeof scan["scanId"] !== "string") {
    throw new CodexSecurityError(`Could not read saved scan ${scanId}.`);
  }
  requireSelectedScan(scanId, scan["scanId"], lookup);
  scanId = scan["scanId"];
  const progress = scan["progress"];
  if (!isJsonObject(progress) || progress["status"] !== "complete") {
    throw new CodexSecurityError(`Scan ${scanId} is not complete.`);
  }
  const storedDirectory = scan["scanDir"];
  const scanDir = isNonEmptyString(storedDirectory)
    ? resolve(dependencies.currentDirectory(), expandHome(storedDirectory))
    : undefined;
  if (
    scanDir === undefined ||
    (await lstat(scanDir).catch(() => undefined))?.isDirectory() !== true
  ) {
    throw new CodexSecurityError(
      `Artifacts for scan ${scanId} are unavailable. Restore the saved scan artifacts or run a new scan.`,
    );
  }
  return { ...scan, scanId, scanDir };
}

export function requireResumeContext(
  saved: JsonObject,
  requested: string,
  directory?: string,
) {
  const { scanId, scanDir } = saved;
  if (
    typeof scanId !== "string" ||
    typeof scanDir !== "string" ||
    !isAbsolute(scanDir)
  )
    throw new CodexSecurityError(
      "The workbench returned invalid scan resume context.",
    );
  requireSelectedScan(requested, scanId, directory === undefined);
  if (directory !== undefined && resolve(scanDir) !== directory)
    throw new CodexSecurityError(
      "The workbench returned a different scan directory than requested.",
    );
  return { scanId, scanDir };
}
