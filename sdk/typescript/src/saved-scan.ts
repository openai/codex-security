import { workbenchArgs } from "./workbench-arguments.js";
import { isNonEmptyString } from "./value.js";
import { lstat } from "node:fs/promises";
import { resolve } from "node:path";
import type { JsonObject } from "./config.js";
import { CodexSecurityError } from "./errors.js";
import { isRecord as isJsonObject } from "./record.js";
import { bundledPluginRoot, expandHome } from "./runtime.js";
import { savedScanWorkbench } from "./saved-scan-bootstrap.js";

export type SavedScan = JsonObject & { scanId: string; scanDir: string };

export type ScanSession = {
  threadId: string;
  parentThreadId: string | null;
  attribution: "recorded" | "inferred";
};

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
  return (scan as { rolloutSessions: ScanSession[] }).rolloutSessions;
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

export async function latestCompletedScanId(
  dependencies: SavedScanDependencies,
  missingMessage = "No completed saved scan was found for this repository.",
): Promise<string> {
  const { scans } = await dependencies.runWorkbench(
    workbenchArgs("list-scans", {
      repository: resolve(dependencies.currentDirectory()),
      status: "complete",
      limit: 1,
    }),
  );
  const latest = Array.isArray(scans) ? scans[0] : undefined;
  if (!isJsonObject(latest) || typeof latest["scanId"] !== "string")
    throw new CodexSecurityError(missingMessage);
  return latest["scanId"];
}

export async function resolveCompletedScan(
  scanId: string,
  dependencies: SavedScanDependencies,
): Promise<SavedScan> {
  if (scanId === "latest") scanId = await latestCompletedScanId(dependencies);
  const context = await dependencies.runWorkbench(
    workbenchArgs("get-scan", { scanId }),
  );
  const scan = context["scan"];
  if (!isJsonObject(scan) || typeof scan["scanId"] !== "string") {
    throw new CodexSecurityError(`Could not read saved scan ${scanId}.`);
  }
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
