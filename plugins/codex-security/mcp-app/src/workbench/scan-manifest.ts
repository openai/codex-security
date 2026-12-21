import type { CoverageDocument } from "../models";
import { hash } from "node:crypto";
import { posix, resolve } from "node:path";
import { expectedCoverageMode } from "./completion-binding";
import type { SQLOutputValue } from "node:sqlite";
import { isDeepStrictEqual } from "node:util";
import { SealedContractError } from "../contract-values";
import { parseJson } from "../helpers/json";
import { isRecord } from "../record";
import { openScanReadRoot } from "../scan-read-root";
import {
  comparisonReader,
  legacyModelPaths,
  loadSealedContract,
  readThreatModelExport,
  trackingReviewState,
} from "../sealed-contract";
import { scanLocalRegularFile } from "./finding-artifacts";
import { isPathList, registeredPathParts, scanContract } from "./scan-contract";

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

export function manifestBound(scan: Row, saved: ObjectValue) {
  const { target, scope } = saved;
  if (saved.id !== scan.id || !isRecord(target) || !isRecord(scope))
    return false;
  const expected = scanContract(scan);
  if (
    target.targetId !== expected.target.targetId ||
    target.displayName !== expected.target.displayName ||
    !expected.target.allowedKinds.some((kind) => kind === target.kind)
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
    !isPathList(scope.includePaths)
  )
    return false;
  const prefix = registeredPathParts(String(scan.scope));
  return (
    !String(scan.scope).startsWith("/") &&
    scope.includePaths.every((path) => {
      const names = registeredPathParts(path);
      return (
        !path.startsWith("/") &&
        !names.includes("..") &&
        prefix.every((part, i) => part === names[i])
      );
    })
  );
}

// A lost report can be reproduced from an intact seal without a new draft.
// Comparison verifies the same inputs and linked files without rendering.
export async function recoverableReport(scan: Row) {
  try {
    const { contract } = await comparisonReader()(
      String(scan.scan_dir),
      String(scan.id),
      String(scan.seal_manifest_digest),
    );
    return (
      contract.mode === expectedCoverageMode(scan) &&
      manifestBound(scan, contract.manifest.scan)
    );
  } catch {
    // Damaged evidence must not prevent reading or triaging saved findings.
    return false;
  }
}

export function finalizedReview(scan: Row, digest = scan.seal_manifest_digest) {
  if (digest === null) return;
  try {
    const state = parseJson(String(scan.finalized_review_json));
    if (isRecord(state) && state.manifestDigest === digest) return state;
  } catch {
    // Invalid or stale finalized state has no authority over sealed metadata.
  }
}

// The seal can reach disk just before the last database transaction fails.
// Commit this update only once the caller has verified the sealed artifacts.
export function verifiedReviewUpdate(scan: Row, digest: string) {
  if (scan.finalized_review_json === null) return;
  const saved = finalizedReview(scan, digest);
  if (!saved)
    throw new SealedContractError("The prepared Deep Scan manifest changed.");
  if (!saved.pendingDraft) return;
  delete saved.pendingDraft;
  return saved;
}

// A surface can remain open without a deferred task. In that case no
// task paths bound the unfinished review to a particular part of the tree.
export function unlinkedFollowUp(coverage: CoverageDocument) {
  const pending = new Set(
    coverage.surfaces
      .filter((row) => row.disposition === "needs_follow_up")
      .map((row) => row.id),
  );
  if (!pending.size) return false;
  for (const task of coverage.deferred)
    for (const id of task.surfaceIds ?? []) pending.delete(id);
  return pending.size > 0;
}

export function deferredFields(state: unknown, count: unknown) {
  const deferred = isRecord(state) && state.deferred;
  if (
    Array.isArray(deferred) &&
    deferred.every(
      (entry) =>
        isRecord(entry) &&
        typeof entry.reason === "string" &&
        (entry.paths === undefined || isPathList(entry.paths)),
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
  digest: string,
) {
  // A pinned digest allows coverage to survive removal of findings or receipts.
  // Older rows without it need the full legacy validation path.
  if (!scan.seal_manifest_digest) {
    if (!manifestBound(scan, saved)) return {};
    const { contract } = await loadSealedContract(String(scan.scan_dir), {
      expectedScanId: String(scan.id),
      expectedManifestDigest: digest,
      profile: "findings-export",
    });
    if (contract.mode !== expectedCoverageMode(scan)) return {};
  }
  const trusted = scanLocalRegularFile(
    String(scan.scan_dir),
    "scan-manifest.json",
    true,
  );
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
    if (includeDetails && scan.seal_manifest_digest)
      deferred = deferredFields(
        finalizedReview(scan) ?? saved.reviewState,
        isRecord(saved.review) ? saved.review.deferredCount : undefined,
      );
  }
  const { mode, includePaths, excludePaths, explicitExclusions } = coverage;
  if (
    typeof mode !== "string" ||
    !isPathList(includePaths) ||
    !isPathList(excludePaths) ||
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

async function modelFields(
  reader: Reader,
  scan: Row,
  saved: ObjectValue,
  sealed: boolean,
  digest: string,
) {
  if (!manifestBound(scan, saved)) return unavailable;
  // An unsealed Markdown projection can only represent a legacy model on
  // an unsealed scan. Sealed results require an explicit artifact receipt.
  if (!("threatModel" in saved)) {
    if (sealed) {
      if (
        !(saved.artifacts as ObjectValue[]).some((row) =>
          legacyModelPaths.includes(posix.normalize(String(row.path))),
        )
      )
        return unavailable;
    } else {
      if (!legacyModelPaths.some((path) => reader.hasFile(path)))
        return unavailable;
    }
  }
  const model = await readThreatModelExport(
    String(scan.scan_dir),
    undefined,
    digest,
  );
  return {
    threatModelAvailable: true,
    threatModelProvenance: model.provenance,
    ...(model.path ? { threatModelPath: model.path } : {}),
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
): Promise<ManifestFields> {
  if (resolve(String(scan.scan_dir)) !== scan.scan_dir) return unavailable;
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
      return unavailable;
    const sealed =
      Array.isArray(saved.artifacts) && saved.artifacts.length !== 0;
    const coverage =
      sealed && includeDetails !== undefined && scan.status !== "running"
        ? await coverageFields(
            reader,
            scan,
            saved,
            includeDetails && scan.status === "complete",
            digest,
          ).catch(() => undefined)
        : {};
    const model = await modelFields(reader, scan, saved, sealed, digest).catch(
      () => unavailable,
    );
    reader.verify();
    return { ...coverage, ...model };
  } catch {
    // History remains available when a manifest was removed or replaced.
    // Never downgrade a failed seal to a provisional model.
    return unavailable;
  } finally {
    reader?.close();
  }
}
