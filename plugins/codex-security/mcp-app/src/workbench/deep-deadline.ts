import { hash } from "node:crypto";
import { join } from "node:path";
import type { FindingsDocument, ScanManifest } from "../models";
import { recoverUnsealedFindings } from "./retained-findings";
import type { DatabaseSync } from "node:sqlite";
import { isDeepStrictEqual } from "node:util";
import { recoverSavedDraft } from "../artifact-scan-draft";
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
import { observeWorkers } from "./worker-observation";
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
  allowEmpty = false,
) {
  const scan = completionScan(db, id);
  const dir = String(scan.scan_dir);
  const bytes = readCompletionFile(dir, "scan-manifest.json");
  const manifest = bytes ? completionDocument(bytes) : undefined;
  if (manifest ? !isRecord(manifest.scan) : !allowEmpty || bytes) return;
  if (
    !manifest &&
    !readCompletionFile(dir, "findings.json") &&
    !readCompletionFile(dir, "checkpoint-head.json")
  ) {
    const workers = observeWorkers(db, scan);
    if (workers && workers.drafts.length === 0)
      return async (commit: () => void) => commit();
  }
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
  const [document, draft, review] = plan.documents;
  if (!isRecord(document.scan)) return;
  if (plan.pendingProgress) {
    // Replay later partial inputs without letting an unselected checkpoint
    // replace the accepted aggregate's scope or threat model.
    const recovered = await recoverSavedDraft(
      {
        root: dir,
        repoRoot: String(scan.target_path),
        scanId: id,
        mode: "deep",
        layout: "scan",
        includePaths: binding.scope.includePaths as string[],
        excludePaths: binding.scope.excludePaths as string[],
      },
      plan.warnings,
    );
    if (!recovered) return;
    draft.findings = recovered.input.findings;
    Object.assign(review, recovered.input.reviewState);
  }
  // The completed reduction has already passed strict validation. Salvage
  // each unfinished worker finding independently before combining it with
  // that authoritative parent, keeping all valid siblings.
  if (
    Array.isArray(draft.findings) &&
    draft.findings.length > plan.workerStart
  ) {
    const worker: FindingsDocument = {
      documentType: "codex-security.findings",
      schemaVersion: "1.0",
      scanId: id,
      findings: draft.findings.splice(plan.workerStart),
    };
    const owners: (string | undefined)[] = [];
    const workerId = (value: unknown) => {
      if (!isRecord(value)) return;
      const id = isRecord(value.provenance)
        ? value.provenance.workerId
        : value.workerId;
      return typeof id === "string" ? id : undefined;
    };
    const discarded = await recoverUnsealedFindings(
      { id, target: binding.target } as ScanManifest["scan"],
      worker,
      dir,
      plan.warnings,
      pluginRoot ? join(pluginRoot, "schemas") : undefined,
      (value) => owners.push(workerId(value)),
    );
    draft.findings.push(...worker.findings);
    if (discarded.length) {
      const deferred = Array.isArray(review.deferred) ? review.deferred : [];
      review.deferred = [
        ...deferred,
        ...discarded.map((reason, index) => ({
          id:
            (owners[index] ? owners[index] + "/" : "") +
            "discarded-finding-" +
            (index + 1),
          ...(owners[index] ? { workerId: owners[index] } : {}),
          reason,
        })),
      ];
      if (Array.isArray(review.surfaces))
        for (const row of review.surfaces) {
          const id = workerId(row);
          if (id && owners.includes(id) && row.disposition === "reported")
            row.disposition = "needs_follow_up";
        }
    }
  }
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
  warnings.push(...plan.warnings, ...prepared.warnings);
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
