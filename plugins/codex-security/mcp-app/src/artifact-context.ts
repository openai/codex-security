import { workbenchArgs } from "./workbench-arguments.js";
import { asRecord } from "./record.js";
import { promises as fs } from "node:fs";
import { isAbsolute, resolve } from "node:path";
import type { ParentArtifactContext } from "./artifact-io.js";

export type {
  ArtifactContext,
  ParentArtifactContext,
  WorkerArtifactContext,
} from "./artifact-io.js";

export type RunArtifactWorkbench = (
  arguments_: string[],
  input?: string | Buffer,
) => Promise<Record<string, unknown>>;

interface ScanArtifactContextOptions {
  requireRunning?: boolean;
  command?: "get-scan" | "prepare-scan-draft";
  modelThreadId?: string;
  handoffClaimToken?: string;
  pluginRoot?: string;
}

/**
 * Resolve parent artifacts from their authoritative, persisted workbench scan.
 */
export async function createScanArtifactContext(
  scanId: string,
  runWorkbench: RunArtifactWorkbench,
  options: ScanArtifactContextOptions = {},
): Promise<ParentArtifactContext> {
  if (!scanId.trim()) {
    throw new Error(
      "Codex Security artifact context requires a scan identity.",
    );
  }

  const { command = "get-scan", modelThreadId } = options;
  const result = await runWorkbench(
    workbenchArgs(command, { scanId, modelThreadId }),
  );
  const scan = asRecord(result.scan);
  if (scan?.scanId !== scanId) {
    throw new Error(
      "Codex Security workbench did not return the requested scan identity.",
    );
  }
  const status = optionalString(asRecord(scan.progress)?.status);
  if (options.requireRunning && status !== "running") {
    throw new Error(
      "Codex Security scan " +
        scanId +
        " is not running; its artifacts cannot be modified.",
    );
  }

  const expectedClaim = optionalString(scan.handoffClaimToken);
  const suppliedClaim = options.handoffClaimToken;
  if (expectedClaim && suppliedClaim !== expectedClaim) {
    throw new Error(
      suppliedClaim
        ? `Codex Security scan ${scanId} is owned by a different continuation.`
        : `Codex Security scan ${scanId} requires its current continuation claim.`,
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
    ...(scan.includeDependencies === true && { includeDependencies: true }),
    scope: optionalString(scan.scope),
    pluginRoot: options.pluginRoot,
    modelThreadId,
    targetContract: asRecord(scan.contract),
    targetRevision: optionalString(scan.targetRevision),
    sealManifestDigest: optionalString(scan.sealManifestDigest),
    handoffClaimToken: suppliedClaim,
    status,
    mode: optionalString(scan.mode),
  };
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
