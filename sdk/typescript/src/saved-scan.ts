import { scanUuid, workbenchArgs } from "./workbench-arguments.js";
import { isNonEmptyString } from "./value.js";
import { lstat } from "node:fs/promises";
import { isAbsolute, resolve } from "node:path";
import type { JsonObject } from "./config.js";
import { CodexSecurityError } from "./errors.js";
import { isRecord as isJsonObject } from "./record.js";
import { bundledPluginRoot, expandHome } from "./runtime.js";
import { scanLogSource, type ScanSession } from "./scan-logs.js";
import { savedScanWorkbench } from "./saved-scan-bootstrap.js";

export type SavedScan = JsonObject & { scanId: string; scanDir: string };

/** Read the saved thread associations for a scan ID reported by onLifecycle. */
export async function readScanSessions(
  scanId: string,
  options: { environment?: NodeJS.ProcessEnv; signal?: AbortSignal } = {},
): Promise<ScanSession[]> {
  const workbench = await savedScanWorkbench(scanId, {
    environment: options.environment ?? process.env,
    pluginRoot: await bundledPluginRoot(),
    currentDirectory: process.cwd(),
    signal: options.signal,
  });
  const { scan } = await workbench(workbenchArgs("get-scan", { scanId }));
  return scanLogSource.parse(scan).rolloutSessions ?? [];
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
    const uuid = scanUuid(requested, "lookup");
    if (
      uuid
        ? returned === uuid
        : [...requested].length >= 8 &&
          returned.startsWith(requested.toLowerCase())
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
