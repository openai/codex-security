import { hash } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { isDeepStrictEqual } from "node:util";
import { isRecord } from "../record";
import { contractJson } from "../contract-json";
import {
  checkpointReviewState,
  prepareScanFinalization,
} from "../scan-finalization";
import {
  completionScan,
  expectedCoverageMode,
  readCompletionFile,
  requestedFindingScope,
  verifyManifestBinding,
  workbenchCompletionBinding,
} from "./completion-binding";
import { completionDocument } from "./completion-parent";
import { captureWorkers } from "./retained-workers";
import { publishStoppedOutputs } from "./stopped-outputs";

const reduced = {
  id: "scan-deadline",
  reason:
    "The configured discovery time limit elapsed. Saved findings and pending work from unfinished source reviews were preserved.",
};
const stopped = {
  id: "scan-stopped",
  reason:
    "The configured discovery time limit elapsed before any source review completed. Saved findings and pending review were preserved without a completed reduction.",
};

function markDeadline(
  review: Record<string, unknown>,
  preserveReduction: boolean,
) {
  const deferred = Array.isArray(review.deferred) ? review.deferred : [];
  if (preserveReduction) {
    const resolved = Array.isArray(review.resolvedDeferred)
      ? review.resolvedDeferred
      : [];
    if (
      [...deferred, ...resolved].some(
        (row) => row?.id === reduced.id || row?.candidateId === reduced.id,
      )
    )
      return;
  } else if (deferred.some((row) => isDeepStrictEqual(row, stopped))) return;
  review.deferred = [...deferred, preserveReduction ? reduced : stopped];
}

export async function prepareDeepDeadline(
  db: DatabaseSync,
  id: string,
  now: string,
  preserveReduction: boolean,
  pluginRoot?: string,
) {
  const scan = completionScan(db, id);
  const dir = String(scan.scan_dir);
  const bytes = readCompletionFile(dir, "scan-manifest.json");
  const manifest = bytes && completionDocument(bytes);
  if (!manifest || !isRecord(manifest.scan)) return;
  const binding = workbenchCompletionBinding(scan, now, undefined, pluginRoot);
  const options = {
    completionBinding: binding,
    expectedCoverageMode: expectedCoverageMode(scan),
    allowMissingWriteups: preserveReduction,
    pluginRoot,
  };
  if (preserveReduction && !(await prepareScanFinalization(dir, options)))
    return;
  const plan = captureWorkers(db, scan, binding, manifest, {
    preserveReduction,
  });
  if (!plan) return;
  const [document, , review] = plan.documents;
  if (!isRecord(document.scan)) return;
  delete document.scan.complete;
  markDeadline(review, preserveReduction);
  if (!preserveReduction && options.expectedCoverageMode === "scoped_path")
    review.inventoryStrategy = "scoped_path";
  if (!preserveReduction && options.expectedCoverageMode === "deep_repository")
    review.inventoryStrategy = "repository";
  const prepared = await prepareScanFinalization(dir, {
    ...options,
    recoverUnsealed: !preserveReduction,
    draftDocuments: plan.documents,
    findingScope: requestedFindingScope(scan),
  });
  if (!prepared || prepared.wasSealed) return;
  verifyManifestBinding(scan, prepared.manifest);
  const findings = prepared.findings,
    coverage = prepared.coverage;
  const body: Record<string, unknown> = {
    ...prepared.manifest.scan,
    reviewState: checkpointReviewState(coverage),
  };
  delete body.sealedAt;
  delete body.artifacts;
  const encode = (value: unknown) => Buffer.from(contractJson(value));
  const checkpoint = encode({
    scanId: id,
    findings: findings.findings,
    reviewState: coverage,
    scope: body.scope,
    threatModel: body.threatModel,
    complete: body.complete,
  });
  const name = hash("sha256", checkpoint) + ".json";
  const outputs = new Map([
    ["checkpoints/" + name, checkpoint],
    ["checkpoint-head.json", encode({ checkpoint: name })],
    ["findings.json", encode(findings)],
  ]);
  if (body.coverageRef) outputs.set("coverage.json", encode(coverage));
  outputs.set(
    "scan-manifest.json",
    encode({ ...prepared.manifest, scan: body }),
  );
  const warnings = JSON.parse(
    String(scan.completion_warnings_json),
  ) as string[];
  warnings.push(...prepared.warnings);
  return async (commit: () => void) => {
    try {
      await publishStoppedOutputs(
        prepared,
        () => plan.publishCheckpoint(),
        async (root) => {
          for (const [path, value] of outputs)
            root.publishFile(path, value, true);
          root.verify();
          db.prepare(
            "UPDATE scans SET completion_warnings_json=? WHERE id=?",
          ).run(JSON.stringify([...new Set(warnings)]), id);
          commit();
        },
        [...outputs.keys()],
      );
    } catch (error) {
      plan.rollbackCheckpoint();
      throw error;
    }
  };
}
