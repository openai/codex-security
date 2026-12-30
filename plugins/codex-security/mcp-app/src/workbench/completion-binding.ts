import { findingsWithinScope } from "../artifact-scan-draft";
import { hash } from "node:crypto";
import { workerDigests } from "./instruction-digest";
import { loadedPluginVersion } from "./running-scan";
import { join, resolve } from "node:path";
import type { DatabaseSync, SQLOutputValue } from "node:sqlite";
import { asRecord, isRecord } from "../record";
import { parseJson } from "../helpers/json";
import { canonicalManifestBytes } from "../contract-json";
import type { ScanManifest } from "../models";
import { openScanReadRoot, sameVersion } from "../scan-read-root";
import { portableRelativePath, SealedContractError } from "../contract-values";
import type {
  CompletionBinding,
  FindingScope,
  PreparedScanFinalization,
} from "../scan-finalization";
import { indexFindings } from "./findings";
import { scanLocalRegularFile, trustedRoot } from "./finding-artifacts";
import {
  registeredDiffPaths,
  registeredPathSelection,
  scanContract,
  scanRecipe,
} from "./scan-contract";
import { manifestBound } from "./scan-manifest";
import { selectRow } from "./sqlite-rows";

// History and completion read different projections of the same scan.
// Keep the keys tied to the SELECT and treat migrated values as nullable.
const scanFields = [
  "id",
  "workspace_id",
  "status",
  "started_at",
  "completed_at",
  "canceled_at",
  "mode",
  "scope",
  "include_dependencies",
  "diff_target_kind",
  "diff_base_revision",
  "diff_head_revision",
  "diff_content_digest",
  "recipe_json",
  "target_id",
  "target_path",
  "target_snapshot_digest",
  "target_device",
  "target_inode",
  "target_volume_uuid",
  "target_revision",
  "repository_generation",
  "scan_dir",
  "handoff_claim_token",
  "handoff_status",
  "cost_json",
  "completion_warnings_json",
  "seal_manifest_digest",
  "failure_message",
  "finalized_review_json",
  "retained_source_digests_json",
  "retained_checkpoint_heads_json",
] as const;
type ScanRow = Record<(typeof scanFields)[number], SQLOutputValue>;

export function scanReader<K extends string>(extra: readonly K[]) {
  const fields = selectRow([...scanFields, ...extra].join(" "));
  return (database: DatabaseSync, id: string) => {
    const row = database
      .prepare(`SELECT ${fields} FROM scans WHERE id=?`)
      .get(id);
    if (!row) throw new Error("Codex Security scan not found.");
    return parseJson(String(row.data)) as ScanRow & Record<K, SQLOutputValue>;
  };
}

const readCompletion = scanReader([
  "launch_kind",
  "source_scopes_json",
  "instruction_digest",
]);
type CompletionRow = ReturnType<typeof readCompletion> & {
  worker_digests?: SQLOutputValue;
};
export type CompletionScan = ScanRow & Partial<CompletionRow>;

export function expectedCoverageMode(
  scan: CompletionScan,
  recipe?: ReturnType<typeof scanRecipe>,
) {
  if (scan.mode === "diff") {
    switch (scan.diff_target_kind) {
      case "commit":
        return "commit";
      case "range":
        return "branch_diff";
      case "working_tree":
        return "working_tree";
      default:
        throw new Error(
          "This migrated diff scan does not have a validated change set.",
        );
    }
  }
  const target = (recipe ?? scanRecipe(scan))?.target;
  if (scan.scope !== "." || (isRecord(target) && target.kind === "paths"))
    return "scoped_path";
  return scan.mode === "deep" ? "deep_repository" : "repository";
}

function diffOrMockScope(
  scan: CompletionScan,
  recipe: ReturnType<typeof scanRecipe>,
) {
  if (recipe?.mock === true) return { includePaths: ["mock"] };
  if (scan.mode === "diff") {
    const paths = registeredDiffPaths(scan.source_scopes_json ?? null);
    if (paths === null)
      throw new Error(
        "Diff inventory was unavailable at registration. Start a new scan with the required Git objects available locally.",
      );
    return paths;
  }
}

export function requestedFindingScope(scan: CompletionScan): FindingScope {
  const recipe = scanRecipe(scan);
  return (
    diffOrMockScope(scan, recipe) ??
    registeredPathSelection(scanContract(scan, recipe).scope)
  );
}

function bindingText(value: unknown, field: string) {
  if (typeof value !== "string")
    throw new SealedContractError(`manifest.scan.${field}: expected a string.`);
  return value;
}

export function completionTarget(
  scan: CompletionScan,
  {
    targetId,
    displayName,
    requiredSnapshotDigest,
  }: ReturnType<typeof scanContract>["target"],
  sealed?: Record<string, unknown>,
) {
  const target: CompletionBinding["target"] = {
    targetId: bindingText(targetId, "target.targetId"),
    displayName,
  };
  if (scan.mode === "diff") {
    const kind = scan.diff_target_kind,
      base = scan.diff_base_revision,
      head = scan.diff_head_revision;
    target.baseRevision = bindingText(base, "target.baseRevision");
    target.headRevision = bindingText(head, "target.headRevision");
    const snapshot =
      kind === "working_tree"
        ? scan.diff_content_digest
        : sealed
          ? asRecord(sealed.target)?.snapshotDigest
          : "codex-security-snapshot/v1:sha256:" +
            hash(
              "sha256",
              ["codex-security-diff/v1", kind, base, head].join("\0"),
            );
    if (snapshot)
      target.snapshotDigest = bindingText(snapshot, "target.snapshotDigest");
  } else {
    if (scan.target_revision !== "unversioned")
      target.revision = bindingText(scan.target_revision, "target.revision");
    if (requiredSnapshotDigest)
      target.snapshotDigest = bindingText(
        requiredSnapshotDigest,
        "target.snapshotDigest",
      );
  }
  return target;
}

export type { CompletionBinding } from "../scan-finalization";

export function workbenchCompletionBinding(
  scan: CompletionScan,
  completedAt: string,
  manifest?: unknown,
): CompletionBinding {
  const recipe = scanRecipe(scan);
  const contract = scanContract(scan, recipe);
  const { requiredIncludePaths, requiredExcludePaths } = contract.scope;
  const saved = asRecord(asRecord(manifest)?.scan);
  const sealed =
    Array.isArray(saved?.artifacts) && saved.artifacts.length > 0
      ? saved
      : undefined;
  const coverageMode = expectedCoverageMode(scan, recipe);
  const target = completionTarget(scan, contract.target, sealed);
  const version = loadedPluginVersion();
  // A pre-existing seal without measurements must remain byte-for-byte intact.
  // A supplied list is checked against these measurements by verifyBinding.
  const digest = scan.instruction_digest;
  const producer = asRecord(sealed?.producer);
  let instructionDigests: string[] | undefined;
  if (
    typeof digest === "string" &&
    (!sealed || (producer && "instructionDigests" in producer))
  ) {
    const workers: unknown = JSON.parse(String(scan.worker_digests ?? "[]"));
    if (
      !Array.isArray(workers) ||
      !workers.every((value) => typeof value === "string")
    )
      throw new SealedContractError(
        "Expected an array of worker instruction digests.",
      );
    instructionDigests = [...new Set([digest, ...workers])];
  }
  if (!version)
    throw new Error(
      "plugin.json: expected a nonempty Codex Security plugin version.",
    );
  return {
    scanId: bindingText(scan.id, "id"),
    startedAt: bindingText(
      sealed ? sealed.startedAt : scan.started_at,
      "startedAt",
    ),
    completedAt: sealed
      ? bindingText(sealed.completedAt, "completedAt")
      : completedAt,
    producer: {
      name: "codex-security-plugin",
      ...(instructionDigests && { instructionDigests }),
      version: producer
        ? bindingText(producer.version, "producer.version")
        : version,
    },
    target,
    allowedTargetKinds: contract.target.allowedKinds,
    scope: {
      includePaths: requiredIncludePaths ?? [
        bindingText(scan.scope, "scope.includePaths[0]"),
      ],
      excludePaths: requiredExcludePaths,
    },
    coverageMode,
  };
}

export function registeredFindings<
  T extends { locations: readonly { path: string }[] },
>(scan: CompletionScan, findings: T[]) {
  const recipe = scanRecipe(scan);
  const selection = diffOrMockScope(scan, recipe);
  const registered = scanContract(scan, recipe).scope;
  const scope = selection ?? registeredPathSelection(registered);
  return findingsWithinScope(findings, {
    ...("has" in scope ? { includePaths: scope } : scope),
    excludePaths: registered.requiredExcludePaths,
  });
}

export function verifyManifestBinding(scan: CompletionScan, manifest: unknown) {
  if (
    !isRecord(manifest) ||
    !isRecord(manifest.scan) ||
    !manifestBound(scan, manifest.scan)
  )
    throw new Error(
      "scan-manifest.json must match the registered workbench scan, target and scope.",
    );
}

/** Read through the same held directory used for path and owner checks. */
export function readCompletionFile(
  dir: string,
  name: string,
  maximum = Infinity,
) {
  return readCompletionArtifact(dir, name, maximum)?.data ?? null;
}

export function readCompletionArtifact(
  dir: string,
  name: string,
  maximum = Infinity,
) {
  if (!dir.isWellFormed() || resolve(dir) !== dir)
    throw new Error("Expected a canonical scan directory.");
  const root = openScanReadRoot(dir, true);
  try {
    if (!trustedRoot(dir, root))
      throw new Error("Scan directory and parents must have trusted owners.");
    let file;
    try {
      file = root.openFile(portableRelativePath(name, "scan artifact"));
    } catch (error) {
      if (
        error instanceof Error &&
        error.message === "Expected a regular non-symlink scan file"
      )
        throw new Error(
          name + ": expected a regular file inside the scan directory",
          { cause: error },
        );
      throw error;
    }
    if (!file) return null;
    try {
      const before = file.stat();
      if (before.size > maximum) throw new Error("Oversized scan artifact.");
      const data = Buffer.alloc(Number(before.size));
      let offset = 0;
      while (offset < data.length) {
        const chunk = file.read(data.subarray(offset));
        if (!chunk.length)
          throw new Error("Scan artifact changed during completion.");
        offset += chunk.length;
      }
      if (!sameVersion(before, file.stat()) || !trustedRoot(dir, root))
        throw new Error("Scan artifact changed during completion.");
      return { data, modified: before.mtimeNs, stat: before };
    } finally {
      file.close();
    }
  } finally {
    root.close();
  }
}

export function publishedManifestDigest(
  scanDir: string,
  manifest: ScanManifest,
) {
  const published = readCompletionFile(scanDir, "scan-manifest.json");
  if (!published?.equals(canonicalManifestBytes(manifest)))
    throw new Error(
      "The sealed scan manifest changed while it was being published.",
    );
  return "sha256:" + hash("sha256", published);
}

export function completionScan(database: DatabaseSync, id: string) {
  const scan: CompletionRow = readCompletion(database, id);
  if (scan.mode === "deep" && scan.instruction_digest)
    scan.worker_digests = workerDigests(database, id);
  return scan;
}

const artifacts = {
  findings: "findings.json",
  manifest: "scan-manifest.json",
  markdownReport: "report.md",
};

export function indexScan(
  database: DatabaseSync,
  id: string,
  dir: string,
  prepared: PreparedScanFinalization,
  timestamp: string,
  retain = false,
) {
  if (!retain)
    database.prepare("DELETE FROM scan_artifacts WHERE scan_id=?").run(id);
  const insert = database.prepare(
    "INSERT OR REPLACE INTO scan_artifacts(scan_id,kind,path,created_at) VALUES(?,?,?,?)",
  );
  for (const [kind, file] of Object.entries(artifacts)) {
    if (!scanLocalRegularFile(dir, file, true))
      throw new Error("Expected a scan-local artifact: " + file);
    insert.run(id, kind, join(dir, file), timestamp);
  }
  // Stable occurrence IDs retain their triage and remediation on recovery.
  const preserved = retain
    ? prepared.findings.findings.map((row) => row.occurrenceId)
    : [];
  database
    .prepare(
      "DELETE FROM finding_occurrences WHERE scan_id=? AND id NOT IN (SELECT value FROM json_each(?))",
    )
    .run(id, JSON.stringify(preserved));
  indexFindings(database, id, prepared.findings, timestamp);
  return Object.keys(artifacts).length;
}
