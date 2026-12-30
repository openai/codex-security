import { storedCompletionWarnings } from "./scan-summary";
import { hash } from "node:crypto";

import {
  deferDiscardedFindings,
  deferScanStop,
  discardedOwner,
} from "./retained-coverage";
import {
  recoverUnsealedFindings,
  type UnsealedFindingsDocument,
} from "./retained-findings";
import type { DatabaseSync } from "node:sqlite";
import { recoverSavedDraft } from "../artifact-scan-draft";
import { isArray, isRecord } from "../record";
import { contractJson } from "../contract-json";
import {
  checkpointReviewState,
  prepareScanFinalization,
} from "../scan-finalization";
import {
  type CompletionScan,
  requestedFindingScope,
  verifyManifestBinding,
  workbenchCompletionBinding,
} from "./completion-binding";
import { readCompletionDraft } from "./completion-parent";
import { observeWorkers } from "./worker-observation";
import { captureWorkers } from "./retained-workers";
import { publishStoppedOutputs } from "./stopped-outputs";

export async function prepareDeepDeadline(
  db: DatabaseSync,
  scan: CompletionScan,
  now: string,
  preserveReduction: boolean,
  allowEmpty = false,
) {
  const id = String(scan.id);
  const dir = String(scan.scan_dir);
  const draftInput = readCompletionDraft(scan);
  const { bytes, manifest } = draftInput;
  if (manifest ? !isRecord(manifest.scan) : !allowEmpty || bytes) return;
  if (
    !manifest &&
    !draftInput.versions.get("findings.json") &&
    !draftInput.versions.get("checkpoint-head.json")
  ) {
    const workers = observeWorkers(db, scan);
    if (workers && workers.drafts.length === 0) {
      return async (commit: (verify: () => void) => void) =>
        commit(draftInput.verify);
    }
  }
  const binding = workbenchCompletionBinding(scan, now);
  const options = {
    completionBinding: binding,
    expectedCoverageMode: binding.coverageMode,
    allowMissingWriteups: preserveReduction,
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
        includePaths: binding.scope.includePaths,
        excludePaths: binding.scope.excludePaths,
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
  if (isArray(draft.findings) && draft.findings.length > plan.workerStart) {
    const worker: UnsealedFindingsDocument = {
      documentType: "codex-security.findings",
      schemaVersion: "1.0",
      scanId: id,
      findings: draft.findings.splice(plan.workerStart),
    };
    const owners: (string | undefined)[] = [];
    const discarded = await recoverUnsealedFindings(
      { id, target: binding.target, scope: binding.scope },
      { document: worker },
      dir,
      plan.warnings,
      undefined,
      (value) => owners.push(discardedOwner(value)),
    );
    draft.findings.push(...worker.findings);
    deferDiscardedFindings(review, discarded, owners);
  }
  delete document.scan.complete;
  deferScanStop(
    review,
    preserveReduction
      ? "The configured discovery time limit elapsed. Saved findings and pending work from unfinished source reviews were preserved."
      : "The configured discovery time limit elapsed before any source review completed. Saved findings and pending review were preserved without a completed reduction.",
    preserveReduction,
  );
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
  const warnings = new Set<string>(
    storedCompletionWarnings(scan.completion_warnings_json),
  );
  for (const warning of plan.warnings) warnings.add(warning);
  for (const warning of prepared.warnings) warnings.add(warning);
  return async (commit: (verify: () => void) => void) => {
    await publishStoppedOutputs(
      prepared,
      draftInput.verify,
      plan.publishCheckpoint,
      async (root) => {
        for (const [path, value] of outputs)
          root.publishFile(path, value, true);
        root.verify();
        db.prepare(
          "UPDATE scans SET completion_warnings_json=? WHERE id=?",
        ).run(JSON.stringify([...warnings]), id);
        commit(root.verifyOutputs.bind(root));
      },
      [...outputs.keys()],
    );
  };
}
