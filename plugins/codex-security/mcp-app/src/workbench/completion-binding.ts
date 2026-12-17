import { hash } from "node:crypto";
import { loadedPluginVersion } from "./running-scan";
import { join, resolve } from "node:path";
import type { DatabaseSync, SQLOutputValue } from "node:sqlite";
import { asRecord, isRecord } from "../record";
import { parseJson } from "../helpers/json";
import { canonicalManifestBytes } from "../contract-json";
import type { ScanManifest } from "../models";
import { openScanReadRoot } from "../scan-read-root";
import { portableRelativePath } from "../contract-values";
import type { PreparedScanFinalization } from "../scan-finalization";
import { indexFindings } from "./findings";
import { scanLocalRegularFile, trustedRoot } from "./finding-artifacts";
import { scanContract } from "./scan-contract";
import { manifestBound } from "./scan-manifest";
import { publicRecipe } from "./scan-metadata";

export type CompletionScan = Record<string, SQLOutputValue>;
export function completionRecipe(scan: CompletionScan) {
  return scan.recipe_json === null
    ? undefined
    : publicRecipe(String(scan.recipe_json));
}

export function expectedCoverageMode(scan: CompletionScan) {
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
  const target = completionRecipe(scan)?.target;
  if (scan.scope !== "." || (isRecord(target) && target.kind === "paths"))
    return "scoped_path";
  return scan.mode === "deep" ? "deep_repository" : "repository";
}

export function requestedFindingScope(
  scan: CompletionScan,
): readonly (readonly [string, boolean])[] | ReadonlySet<string> {
  const recipe = completionRecipe(scan);
  if (recipe?.mock === true) return [["mock", false]];
  if (scan.mode === "diff" && scan.source_scopes_json) {
    const saved = parseJson(String(scan.source_scopes_json));
    if (isRecord(saved) && "diffPaths" in saved) {
      if (
        !Array.isArray(saved.diffPaths) ||
        !saved.diffPaths.every((p) => typeof p === "string")
      )
        throw new Error(
          "Diff inventory was unavailable at registration. Start a new scan with the required Git objects available locally.",
        );
      return new Set(saved.diffPaths);
    }
  }
  const { scope } = scanContract(scan, recipe);
  const paths = scope.requiredIncludePaths ?? [String(scan.scope)];
  const files = scope.filePaths;
  if (!Array.isArray(files) || !Array.isArray(paths))
    throw new Error("Invalid registered scan paths.");
  const normalize = (path: string) =>
    path
      .split("/")
      .filter((name) => name && name !== ".")
      .join("/");
  const exact = new Set(files.map(normalize));
  return paths.map((path) => [path, exact.has(normalize(path))] as const);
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
  const target: Record<string, unknown> = { targetId, displayName };
  if (scan.mode === "diff") {
    const kind = scan.diff_target_kind,
      base = scan.diff_base_revision,
      head = scan.diff_head_revision;
    target.baseRevision = base;
    target.headRevision = head;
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
    if (snapshot) target.snapshotDigest = snapshot;
  } else {
    if (scan.target_revision !== "unversioned")
      target.revision = scan.target_revision;
    if (requiredSnapshotDigest) target.snapshotDigest = requiredSnapshotDigest;
  }
  return target;
}

export function workbenchCompletionBinding(
  scan: CompletionScan,
  completedAt: string,
  manifest?: unknown,
  pluginRoot?: string,
) {
  const contract = scanContract(scan);
  const { requiredIncludePaths, requiredExcludePaths } = contract.scope;
  const saved = asRecord(asRecord(manifest)?.scan);
  const sealed =
    Array.isArray(saved?.artifacts) && saved.artifacts.length > 0
      ? saved
      : undefined;
  const target = completionTarget(scan, contract.target, sealed);
  const version = loadedPluginVersion(pluginRoot);
  if (!version)
    throw new Error(
      "plugin.json: expected a nonempty Codex Security plugin version.",
    );
  return {
    scanId: scan.id,
    startedAt: sealed ? sealed.startedAt : scan.started_at,
    completedAt: sealed ? sealed.completedAt : completedAt,
    producer: {
      name: "codex-security-plugin",
      version: isRecord(sealed?.producer) ? sealed.producer.version : version,
    },
    target,
    allowedTargetKinds: contract.target.allowedKinds,
    scope: {
      includePaths: requiredIncludePaths ?? [scan.scope],
      excludePaths: requiredExcludePaths,
    },
    coverageMode: expectedCoverageMode(scan),
  };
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
  return withCompletionFile(dir, name, (file) => {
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
    if (before.ctimeNs !== file.stat().ctimeNs)
      throw new Error("Scan artifact changed during completion.");
    return { data, modified: before.mtimeNs };
  });
}

export function hasCompletionFile(dir: string, name: string) {
  return withCompletionFile(dir, name, () => true) === true;
}

type ScanRoot = ReturnType<typeof openScanReadRoot>;
function withCompletionFile<T>(
  dir: string,
  name: string,
  read: (file: NonNullable<ReturnType<ScanRoot["openFile"]>>) => T,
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
      const result = read(file);
      if (!trustedRoot(dir, root))
        throw new Error("Scan artifact changed during completion.");
      return result;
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

const fields =
  `id workspace_id status started_at completed_at mode launch_kind scope
  diff_target_kind diff_base_revision diff_head_revision diff_content_digest recipe_json
  target_id target_path target_snapshot_digest target_device target_inode target_revision
  repository_generation scan_dir source_scopes_json handoff_claim_token handoff_status
  cost_json completion_warnings_json seal_manifest_digest failure_message finalized_review_json
  retained_source_digests_json retained_checkpoint_heads_json`
    .split(/\s+/u)
    .map((name) => `'${name}',${name}`)
    .join(",");

export function completionScan(
  database: DatabaseSync,
  id: string,
): CompletionScan {
  const row = database
    .prepare(`SELECT json_object(${fields}) AS data FROM scans WHERE id=?`)
    .get(id);
  if (!row) throw new Error("Codex Security scan not found.");
  return parseJson(String(row.data)) as CompletionScan;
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
