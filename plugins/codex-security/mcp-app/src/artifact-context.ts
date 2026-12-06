import { workbenchArgs } from "./workbench-arguments.js";
import type { DiffSelection } from "./helpers/inventory-git";
import { asRecord } from "./record.js";
import { promises as fs } from "node:fs";
import { isAbsolute, resolve } from "node:path";
import type { ArtifactContext } from "./artifact-io.js";

export type { ArtifactContext } from "./artifact-io.js";

export function artifactDiffSelection(
  context: ArtifactContext,
  label: string,
): DiffSelection | undefined {
  if (context.mode !== "diff") return;
  const target = asRecord(context.targetContract?.diffTarget);
  if (!target)
    throw new Error(`${label}: the diff scan has no authoritative change set.`);
  const { kind, baseRevision: base, headRevision: head } = target;
  if (
    (kind !== "working_tree" && kind !== "commit" && kind !== "range") ||
    typeof base !== "string" ||
    !base ||
    typeof head !== "string" ||
    !head
  )
    throw new Error(
      `${label}: the diff scan has an invalid authoritative change set.`,
    );
  return {
    base,
    head,
    mode: kind === "working_tree" ? "local-patch" : "revisions",
  };
}

export type RunArtifactWorkbench = (
  arguments_: string[],
  input?: string | Buffer,
) => Promise<Record<string, unknown>>;

export interface ScanArtifactContextOptions {
  requireRunning?: boolean;
  command?: "get-scan" | "prepare-scan-draft";
  requireClaim?: boolean;
  modelThreadId?: string;
  handoffClaimToken?: string;
  pluginRoot?: string;
  pythonCommand?: string;
}

/**
 * Resolve parent artifacts from their authoritative, persisted workbench scan.
 */
export async function createScanArtifactContext(
  scanId: string,
  runWorkbench: RunArtifactWorkbench,
  options: ScanArtifactContextOptions = {},
): Promise<ArtifactContext> {
  if (!scanId.trim()) {
    throw new Error(
      "Codex Security artifact context requires a scan identity.",
    );
  }

  const result = await runWorkbench(
    workbenchArgs(options.command ?? "get-scan", {
      scanId,
      modelThreadId: options.modelThreadId,
    }),
  );
  const scan = scanRecord(result, scanId);
  const progress = asRecord(scan.progress);
  const status =
    optionalString(progress?.status) ?? optionalString(scan.status);
  if (options.requireRunning && status !== "running") {
    throw new Error(
      "Codex Security scan " +
        scanId +
        " is not running; its artifacts cannot be modified.",
    );
  }

  const expectedClaim = optionalString(scan.handoffClaimToken);
  const suppliedClaim = options.handoffClaimToken;
  if (suppliedClaim && expectedClaim && suppliedClaim !== expectedClaim) {
    throw new Error(
      "Codex Security scan " +
        scanId +
        " is owned by a different continuation.",
    );
  }
  if (
    options.requireClaim &&
    expectedClaim &&
    suppliedClaim !== expectedClaim
  ) {
    throw new Error(
      "Codex Security scan " +
        scanId +
        " requires its current continuation claim.",
    );
  }

  const rawRoot = requireString(
    scan.scanDir,
    "Codex Security scan " + scanId + " has no bound artifact context.",
  );
  const rawRepoRoot = requireString(
    scan.targetPath,
    "Codex Security scan " + scanId + " has no bound target context.",
  );
  const targetContract = asRecord(scan.contract);
  return {
    root: await canonicalDirectory(
      rawRoot,
      "Codex Security scan artifact root",
    ),
    repoRoot: await canonicalDirectory(
      rawRepoRoot,
      "Codex Security scan target root",
      options.requireRunning === false && status === "complete",
    ),
    layout: "scan",
    scanId,
    ...defined("scope", optionalString(scan.scope)),
    ...defined("pluginRoot", options.pluginRoot),
    ...defined("modelThreadId", options.modelThreadId),
    ...defined("pythonCommand", options.pythonCommand),
    ...defined("targetContract", targetContract),
    ...defined("targetRevision", optionalString(scan.targetRevision)),
    ...defined("handoffClaimToken", suppliedClaim ?? expectedClaim),
    ...defined("status", status),
    ...defined("mode", optionalString(scan.mode)),
  };
}

function scanRecord(
  result: Record<string, unknown>,
  scanId: string,
): Record<string, unknown> {
  const nested = asRecord(result.scan);
  const direct = result.scanId === scanId ? result : undefined;
  const scan = nested ?? direct;
  if (!scan || scan.scanId !== scanId) {
    throw new Error(
      "Codex Security workbench did not return the requested scan identity.",
    );
  }
  return scan;
}

export async function canonicalDirectory(
  value: string,
  label: string,
  allowMissing = false,
): Promise<string> {
  if (!value || !isAbsolute(value)) {
    throw new Error(label + " must be an absolute directory.");
  }
  const requested = resolve(value);
  let entry;
  try {
    entry = await fs.lstat(requested);
  } catch (error) {
    // Completed artifact reads use the scan directory after a checkout is removed.
    if (allowMissing && (error as NodeJS.ErrnoException).code === "ENOENT") {
      return requested;
    }
  }
  if (!entry?.isDirectory()) {
    throw new Error(label + " is not a safe regular directory.");
  }
  try {
    return await fs.realpath(requested);
  } catch {
    throw new Error(label + " cannot be resolved.");
  }
}

function requireString(value: unknown, message: string): string {
  const result = optionalString(value);
  if (!result) throw new Error(message);
  return result;
}

function optionalString(value: unknown): string | undefined {
  return typeof value === "string" && value.trim() ? value : undefined;
}

export function defined<Key extends string, Value>(
  key: Key,
  value: Value | undefined,
): Partial<Record<Key, Value>> {
  return value === undefined ? {} : ({ [key]: value } as Record<Key, Value>);
}
