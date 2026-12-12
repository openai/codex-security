import { hash } from "node:crypto";
import { join, posix } from "node:path";
import type { SQLOutputValue } from "node:sqlite";
import { isDeepStrictEqual } from "node:util";
import { parseJson } from "../helpers/json";
import { isRecord } from "../record";
import { openScanReadRoot } from "../scan-read-root";
import { loadSealedContract, trackingReviewState } from "../sealed-contract";
import {
  renderThreatModel,
  type ThreatModelRenderInput,
} from "../threat-model-render";
import { scanLocalRegularFile } from "./finding-artifacts";
import { scanContract } from "./scan-contract";

type Row = Record<string, SQLOutputValue>;
type ObjectValue = Record<string, unknown>;
type Reader = ReturnType<typeof openScanReadRoot>;

async function readDocument(reader: Reader, name: string) {
  const file = reader.openFile(name);
  if (!file) return;
  const bytes = await file.readAndClose();
  const value = parseJson(
    new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes),
  );
  if (isRecord(value)) return { value, digest: hash("sha256", bytes) };
}

function paths(value: unknown): value is string[] {
  return (
    Array.isArray(value) && value.every((path) => typeof path === "string")
  );
}

export function manifestBound(scan: Row, saved: ObjectValue) {
  const { target, scope } = saved;
  if (saved.id !== scan.id || !isRecord(target) || !isRecord(scope))
    return false;
  const expected = scanContract(scan);
  if (
    target.targetId !== expected.target.targetId ||
    target.displayName !== expected.target.displayName ||
    !expected.target.allowedKinds.includes(target.kind as string)
  )
    return false;
  if (scan.mode === "diff") {
    if (
      !scan.diff_target_kind ||
      target.baseRevision !== scan.diff_base_revision ||
      target.headRevision !== scan.diff_head_revision ||
      (scan.diff_target_kind === "working_tree" &&
        target.snapshotDigest !== scan.diff_content_digest)
    )
      return false;
  } else {
    if (
      scan.target_revision !== "unversioned" &&
      target.revision !== scan.target_revision
    )
      return false;
    if (
      scan.target_snapshot_digest !== null &&
      target.kind !== "git_revision" &&
      target.snapshotDigest !== scan.target_snapshot_digest
    )
      return false;
    if (
      !isDeepStrictEqual(
        scope.includePaths,
        expected.scope.requiredIncludePaths,
      )
    )
      return false;
  }
  if (
    !isDeepStrictEqual(
      scope.excludePaths,
      expected.scope.requiredExcludePaths,
    ) ||
    !paths(scope.includePaths)
  )
    return false;
  const parts = (path: string) =>
    path.split("/").filter((part) => part && part !== ".");
  const prefix = parts(String(scan.scope));
  return (
    !String(scan.scope).startsWith("/") &&
    scope.includePaths.every((path) => {
      const names = parts(path);
      return (
        !path.startsWith("/") &&
        !names.includes("..") &&
        prefix.every((part, i) => part === names[i])
      );
    })
  );
}

export function finalizedReview(scan: Row) {
  if (scan.seal_manifest_digest === null) return;
  try {
    const state = parseJson(String(scan.finalized_review_json));
    if (isRecord(state) && state.manifestDigest === scan.seal_manifest_digest)
      return state;
  } catch {
    // Invalid or stale finalized state has no authority over sealed metadata.
  }
}

function deferredFields(state: unknown, count: unknown) {
  const deferred = isRecord(state) && state.deferred;
  if (
    Array.isArray(deferred) &&
    deferred.every(
      (entry) =>
        isRecord(entry) &&
        typeof entry.reason === "string" &&
        (entry.paths === undefined || paths(entry.paths)),
    )
  )
    return {
      deferredReview: deferred.map(({ reason, paths = [] }) => ({
        reason,
        paths,
      })),
    };
  if (typeof count === "number" && Number.isSafeInteger(count) && count >= 0)
    return { deferredCount: count };
  return {};
}

async function coverageFields(
  reader: Reader,
  scan: Row,
  saved: ObjectValue,
  includeDetails: boolean,
) {
  // A pinned digest allows coverage to survive removal of findings or receipts.
  // Older rows without it need the full legacy validation path.
  if (!scan.seal_manifest_digest) return;
  const trusted = scanLocalRegularFile(
    String(scan.scan_dir),
    "scan-manifest.json",
    true,
  );
  if (trusted === undefined) return;
  if (!trusted) return {};
  let coverage: ObjectValue;
  let deferred: ObjectValue | undefined;
  if ("coverageRef" in saved) {
    if (saved.coverageRef !== "coverage.json") return {};
    const file = await readDocument(reader, saved.coverageRef);
    const expected = (saved.artifacts as ObjectValue[]).find(
      (item) => item.path === saved.coverageRef,
    );
    if (
      !file ||
      file.digest !== expected?.sha256 ||
      file.value.scanId !== scan.id
    )
      return {};
    coverage = file.value;
    if (includeDetails) deferred = deferredFields(file.value, undefined);
  } else {
    coverage = trackingReviewState(
      saved as Parameters<typeof trackingReviewState>[0],
    );
    if (includeDetails)
      deferred = deferredFields(
        finalizedReview(scan) ?? saved.reviewState,
        isRecord(saved.review) ? saved.review.deferredCount : undefined,
      );
  }
  const { mode, includePaths, excludePaths, explicitExclusions } = coverage;
  if (
    typeof mode !== "string" ||
    !paths(includePaths) ||
    !paths(excludePaths) ||
    !Array.isArray(explicitExclusions)
  )
    return;
  return {
    coverage: {
      mode,
      includePaths,
      excludePaths,
      explicitExclusions,
      ...deferred,
    },
  };
}

const unavailable = { threatModelAvailable: false };
const legacyPaths = [
  "threatmodel.md",
  "THREAT_MODEL.md",
  "artifacts/01_context/threat_model.md",
  "threat_model.md",
];

async function modelFields(
  reader: Reader,
  scan: Row,
  saved: ObjectValue,
  sealed: boolean,
  digest: string,
  pluginRoot?: string,
) {
  if (!manifestBound(scan, saved)) return unavailable;
  if (!("threatModel" in saved)) {
    if (sealed) {
      if (
        (saved.artifacts as ObjectValue[]).some((row) =>
          legacyPaths.includes(posix.normalize(String(row.path))),
        )
      )
        return;
    } else {
      for (const path of legacyPaths) {
        const file = reader.openFile(path);
        if (file) {
          file.close();
          return;
        }
      }
    }
    return unavailable;
  }
  const target = saved.target as ObjectValue;
  const status =
    saved.status === "completed" && !sealed ? "draft" : (saved.status ?? null);
  const base = target.kind === "git_diff" && target.baseRevision;
  const provenance = {
    source: "scan",
    scanId: saved.id,
    target: target.displayName,
    ...(base ? { baseRevision: base } : {}),
    revision:
      (base
        ? target.headRevision || target.revision
        : target.revision || target.headRevision) ?? null,
    snapshotDigest: target.snapshotDigest ?? null,
    scanScope: saved.scope,
    status,
    provisional: status !== "completed",
  };
  let path: string | null = null;
  if (sealed) {
    // The sealed export matcher renders a completed, non-provisional model.
    if (provenance.provisional) return;
    // The saved-model reader verifies every sealed artifact and matches only
    // recognized Markdown projections. Bind its second read to these bytes.
    const verified = await loadSealedContract(String(scan.scan_dir), {
      expectedScanId: String(scan.id),
      expectedManifestDigest: digest,
      profile: "threat-model",
      pluginRoot,
    });
    path = verified.threatModelPath;
  } else {
    const text = renderThreatModel({
      threatModel: saved.threatModel,
      provenance: provenance as ThreatModelRenderInput["provenance"],
    });
    const file = reader.openFile("threatmodel.md");
    if (file) {
      file.close();
      // Defer older projection spellings to the provisional-model reader.
      if (!(await reader.matches("threatmodel.md", Buffer.from(text)))) return;
      path = join(String(scan.scan_dir), "threatmodel.md");
    }
  }
  return {
    threatModelAvailable: true,
    threatModelProvenance: provenance,
    ...(path ? { threatModelPath: path } : {}),
  };
}

type ManifestFields = {
  coverage?: ObjectValue;
  threatModelAvailable: boolean;
  threatModelProvenance?: ObjectValue;
  threatModelPath?: string;
};

export async function manifestFields(
  scan: Row,
  includeDetails?: boolean,
  pluginRoot?: string,
): Promise<ManifestFields | undefined> {
  let reader: Reader | undefined;
  try {
    reader = openScanReadRoot(String(scan.scan_dir), true);
    const manifest = await readDocument(reader, "scan-manifest.json");
    if (!manifest) return unavailable;
    const digest = "sha256:" + manifest.digest;
    const saved = manifest.value.scan;
    if (
      (scan.seal_manifest_digest !== null &&
        scan.seal_manifest_digest !== digest) ||
      !isRecord(saved) ||
      saved.id !== scan.id
    )
      return unavailable;
    if (
      manifest.value.documentType === "codex-security.policy-draft" ||
      (saved.artifacts != null && !Array.isArray(saved.artifacts))
    )
      return;
    const sealed =
      Array.isArray(saved.artifacts) && saved.artifacts.length !== 0;
    const coverage =
      sealed && includeDetails !== undefined && scan.status !== "running"
        ? await coverageFields(
            reader,
            scan,
            saved,
            includeDetails && scan.status === "complete",
          )
        : {};
    const model = await modelFields(
      reader,
      scan,
      saved,
      sealed,
      digest,
      pluginRoot,
    );
    reader.verify();
    if (coverage && model) return { ...coverage, ...model };
  } catch (error) {
    if (!reader && (error as NodeJS.ErrnoException).code === "ENOENT")
      return unavailable;
    // Defer layouts, schema versions or file bindings the native readers
    // cannot verify; never downgrade a sealed model to a provisional one.
  } finally {
    reader?.close();
  }
}
