import type { DatabaseSync } from "node:sqlite";
import { parseJson } from "../helpers/json";
import { asRecord } from "../record";
import { sourceReferenceWarnings } from "../finding-source";
import type {
  FindingScope,
  PreparedScanFinalization,
} from "../scan-finalization";
import { savedVolume } from "./scan-target";
import { prepareCheckoutSnapshot } from "./remediation-checkout";
import type { CompletionScan } from "./completion-binding";
import { databaseDecoder } from "./database";
import { scanRecipe } from "./scan-contract";

const drift = {
  directory:
    "Directory contents changed while the scan was running; results were saved for the original snapshot.",
  missing:
    "The scanned Git repository became unavailable while the scan was running; results were saved for the original revision.",
  head: "Repository HEAD changed while the scan was running; results were saved for the original revision.",
  worktree:
    "Working-tree contents changed while the scan was running; results were saved for the original snapshot.",
};
const prefix = "Could not verify the scan target after scanning: ";
const unverifiable = (problem: string) =>
  prefix +
  problem +
  "; results were saved for the original revision or snapshot.";
export function targetWarnings(warnings: string[]) {
  return warnings.filter(
    (w) => Object.values(drift).includes(w) || w.startsWith(prefix),
  );
}

// A diff can cite deleted files. Imports and old seals can refer to a different checkout.
export async function findingSourceWarnings(
  scan: CompletionScan,
  scope: FindingScope | undefined,
  prepared: PreparedScanFinalization,
) {
  if (
    !scope ||
    "has" in scope ||
    prepared.wasSealed ||
    !scan.target_snapshot_digest ||
    scan.mode === "diff" ||
    scan.launch_kind === "import" ||
    scanRecipe(scan)?.mock === true
  )
    return [];
  return sourceReferenceWarnings(
    String(scan.target_path),
    prepared.findings.findings,
    { ...scope, excludePaths: prepared.manifest.scan.scope.excludePaths },
  );
}

export async function targetWarning(
  db: DatabaseSync,
  scan: CompletionScan,
  resuming = false,
) {
  const working = scan.diff_target_kind === "working_tree";
  if (!working && !scan.target_snapshot_digest) return null;
  const revision = String(
    working ? scan.diff_head_revision : scan.target_revision,
  );
  try {
    const scopes =
      scan.mode === "deep" && scan.source_scopes_json
        ? asRecord(parseJson(String(scan.source_scopes_json)))
        : undefined;
    const resume = resuming || !!scopes?.quotaPausedAt;
    const expected =
      resume && revision !== "unversioned"
        ? scopes?.resumeDigest
        : String(
            working ? scan.diff_content_digest : scan.target_snapshot_digest,
          );
    if (typeof expected !== "string" || !expected)
      return unverifiable("Missing saved checkout digest.");
    // Verify the original binding again after hashing. Completion, validation
    // and remediation must agree on the file selection and HEAD.
    const capture = prepareCheckoutSnapshot(
      db,
      {
        path: String(scan.target_path),
        revision,
        directory: String(scan.scan_dir),
        targetId: scan.target_id as string | null,
        generation: scan.repository_generation as string | null,
        decoder: databaseDecoder(db),
        inode: scan.target_inode,
        device: scan.target_device,
        volume: savedVolume(
          db,
          String(scan.target_path),
          scan.target_volume_uuid,
          revision,
        ),
      },
      revision,
      expected,
      { headChanged: drift.head, resume },
    );
    if (!capture)
      return revision === "unversioned"
        ? unverifiable("Could not inspect the selected checkout.")
        : drift.missing;
    const actual = await capture();
    if (!actual)
      return unverifiable("The selected checkout changed during verification.");
    if (actual.digest === expected) return null;
    return revision === "unversioned" ? drift.directory : drift.worktree;
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return message === drift.head ? drift.head : unverifiable(message);
  }
}
