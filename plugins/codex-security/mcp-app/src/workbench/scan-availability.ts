import { lstatSync } from "node:fs";
import { join } from "node:path";
import type { DatabaseSync, SQLOutputValue } from "node:sqlite";
import { resolvedPathText } from "../helpers/helper-files";
import { checkoutGit } from "./checkout-digest";
import { isRecord } from "../record";
import type { ScanManifest } from "../models";
import { trackingReviewState } from "../sealed-contract";
import { manifestIsSealed } from "../scan-finalization";
import { readCompletionFile } from "./completion-binding";
import { completionDocument } from "./completion-parent";
import { requireEmptyDrafts } from "./deep-coordinator";
import { unchangedSelection } from "./retained-workers";
import { observeWorkers, savedWorkers } from "./worker-observation";
import { publicationWarning, retainedEvidence } from "./frozen-parent";
import { scanCheckoutScope, setupTools } from "./repository-scope";
import { recoverableReport } from "./scan-manifest";
import { checkoutFailure } from "./scan-target";

type Row = Record<string, SQLOutputValue>;

// Saved findings remain readable after the checkout moves, loses its Git
// metadata, or changes revision. Fail closed for remediation in each case.
function currentRevision(database: DatabaseSync, scan: Row) {
  const path = String(scan.target_path);
  const git =
    scan.target_revision === "unversioned"
      ? setupTools(path, database)?.git
      : scanCheckoutScope(
          database,
          path,
          scan.target_id,
          scan.repository_generation,
        )?.checkout?.git;
  if (!git)
    return scan.target_revision === "unversioned" ? "unversioned" : undefined;
  const head = checkoutGit(git, path, ["rev-parse", "--verify", "HEAD"]);
  return head.status === 0 ? head.stdout.toString().trimEnd() : "unversioned";
}

export const remediationStatusError =
  "Remediation is available only for successfully completed scans.";

export function remediationReason(database: DatabaseSync, scan: Row) {
  if (scan.status !== "complete") return remediationStatusError;
  const path = String(scan.target_path);
  const failure = checkoutFailure(path, scan.target_inode, scan.target_device);
  if (failure !== null) return failure;
  const revision = currentRevision(database, scan);
  if (revision === undefined)
    return "Remediation is unavailable because the saved Git checkout could not be verified. Start a new scan.";
  return revision === scan.target_revision
    ? null
    : "Remediation is unavailable because the selected checkout is not at the revision that was scanned. Check out the scanned revision or start a new scan.";
}

// A lone unsealed parent manifest has no review to publish. Never apply
// this shortcut to a checkpoint, saved worker, pinned seal or unreadable file.
export function missingParentFindings(
  database: DatabaseSync,
  id: string,
  dir: string,
) {
  try {
    if (
      database
        .prepare("SELECT 1 FROM deep_scan_workers WHERE scan_id=?")
        .get(id)
    )
      return false;
    requireEmptyDrafts(database, id, dir, [], true);
    const bytes = readCompletionFile(dir, "scan-manifest.json");
    const scan = bytes && completionDocument(bytes)?.scan;
    return (
      isRecord(scan) &&
      !manifestIsSealed(scan) &&
      !("preservedSources" in scan) &&
      !("preservedCheckpointHeads" in scan)
    );
  } catch {
    return false;
  }
}

// A failed import can leave a complete, unpublished parent draft. Read the
// retained documents without writing checkpoints or re-running finalization.
function recoverableParent(dir: string, id: string) {
  const read = (name: string) => {
    const bytes = readCompletionFile(dir, name);
    return bytes ? completionDocument(bytes) : undefined;
  };
  try {
    const scan = read("scan-manifest.json")?.scan;
    const findings = read("findings.json");
    if (!isRecord(scan) || !Array.isArray(findings?.findings)) return false;
    const coverage =
      "coverageRef" in scan || (!("review" in scan) && !("reviewState" in scan))
        ? read("coverage.json")
        : trackingReviewState(scan as unknown as ScanManifest["scan"]);
    if (!coverage) return false;
    return (
      !manifestIsSealed(scan) ||
      [scan.id, findings?.scanId, coverage.scanId].every(
        (value) => value === undefined || value === id,
      )
    );
  } catch {
    return false;
  }
}

export function recoveryNeeded(database: DatabaseSync, scan: Row) {
  if (scan.status !== "failed" || scan.canceled_at !== null) return false;
  const warnings = JSON.parse(
    String(scan.completion_warnings_json),
  ) as unknown[];
  if (
    warnings.some(
      (warning) =>
        typeof warning === "string" && warning.startsWith(publicationWarning),
    )
  )
    return true;
  if (
    database
      .prepare(
        "SELECT 1 FROM deep_scan_runs WHERE scan_id=? AND publication_error_message != ''",
      )
      .get(scan.id)
  )
    return true;

  // Only established, unchanged source sets can skip recovery.
  const dir = String(scan.scan_dir);
  if (
    !lstatSync(dir, { throwIfNoEntry: false })?.isDirectory() ||
    resolvedPathText(dir) !== dir
  )
    return false;
  if (
    scan.seal_manifest_digest === null &&
    recoverableParent(dir, String(scan.id))
  )
    return true;
  if (
    scan.seal_manifest_digest !== null &&
    !lstatSync(join(dir, "report.md"), { throwIfNoEntry: false })
  ) {
    if (unchangedSelection(database, scan, true))
      return recoverableReport(scan);
    try {
      return retainedEvidence(scan)?.replayingRecovery ?? false;
    } catch {
      return false;
    }
  }
  if (scan.retained_source_digests_json !== null)
    return !unchangedSelection(database, scan);
  const workers = savedWorkers(database, String(scan.id));
  if (workers.length && observeWorkers(database, scan)?.drafts.length)
    return true;
  // A live checkpoint head may survive an interrupted publication.
  return ["checkpoint-head.json", "checkpoint-heads", "checkpoints"].some(
    (name) => lstatSync(join(dir, name), { throwIfNoEntry: false }),
  );
}
