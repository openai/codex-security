import { hash } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { isDeepStrictEqual } from "node:util";
import { dataVersion, transaction } from "./transaction";
import { parseJson } from "../helpers/json";
import { SealedContractError } from "../contract-values";
import { isRecord } from "../record";
import { prepareScanFinalization } from "../scan-finalization";
import { manifestIsSealed } from "../sealed-contract";
import {
  type CompletionScan,
  readCompletionFile,
  workbenchCompletionBinding,
} from "./completion-binding";
import { completionDocument } from "./completion-parent";
import { finalizedReview } from "./scan-manifest";
import { resolveScanId } from "./scan-thread";
import { scanContract } from "./scan-contract";
import { inspectTarget } from "./setup-inspection";
import { setupTools } from "./repository-scope";
import { checkoutFailure } from "./scan-target";
import { checkoutSnapshot } from "./registration-target";
import { validateRecipe } from "./scan-registration";
import { verifyResumeIdentity } from "./scan-resume-identity";
import { requireScanDirectory } from "./scan-archive";

const retry = "The saved scan changed during lookup. Retry the command.";
const replaced =
  "Cannot resume: the original checkout is missing or was replaced.";
const changed =
  "Cannot resume: the original checkout revision or contents changed.";

// A successful coordinator can outlive its parent turn. A prepared seal pins
// the original producer only after its binding and all receipts verify again.
async function resumePublication(scan: CompletionScan) {
  if (
    scan.mode !== "deep" ||
    scan.retained_source_digests_json !== null ||
    scan.retained_checkpoint_heads_json !== null
  )
    return;
  const dir = String(scan.scan_dir);
  const path = "scan-manifest.json";
  const bytes = readCompletionFile(dir, path);
  function resumeDraft() {
    if (scan.seal_manifest_digest !== null) return;
    if (scan.finalized_review_json === null) return {};
    // The checkpoint selection may have committed just before the seal write.
    // Budget recovery can create the first manifest, so a missing draft
    // digest must match an absent file. Both projected files are required.
    const review = parseJson(String(scan.finalized_review_json));
    if (!isRecord(review) || !isRecord(review.pendingDraft)) return;
    const pending = review.pendingDraft;
    const head = readCompletionFile(dir, "checkpoint-head.json");
    const findings = readCompletionFile(dir, "findings.json");
    if (
      pending.manifest === (bytes ? hash("sha256", bytes) : undefined) &&
      head &&
      pending.head === hash("sha256", head) &&
      findings &&
      pending.findings === hash("sha256", findings)
    )
      return {};
  }
  if (!bytes) return resumeDraft();
  const manifest = completionDocument(bytes);
  if (!isRecord(manifest?.scan)) return;
  if (!manifestIsSealed(manifest.scan)) return resumeDraft();
  const binding = workbenchCompletionBinding(
    scan,
    String(scan.started_at),
    manifest,
  );
  const digest = hash("sha256", bytes);
  const expected = "sha256:" + digest;
  if (
    (scan.seal_manifest_digest !== null &&
      scan.seal_manifest_digest !== expected) ||
    (scan.finalized_review_json !== null &&
      !finalizedReview({ ...scan, seal_manifest_digest: expected }))
  )
    return;
  const prepared = await prepareScanFinalization(dir, {
    completionBinding: binding,
    expectedCoverageMode: binding.coverageMode,
  });
  if (
    !prepared?.wasSealed ||
    prepared.inputDigests.get(path) !== digest ||
    !readCompletionFile(dir, path)?.equals(bytes)
  )
    return;
  return { sealedProducerVersion: prepared.manifest.scan.producer.version };
}

// Preserve existing sealed-scan diagnostics when returning an unavailable reason.
function resumeSealProblem(error: unknown) {
  if (!(error instanceof SealedContractError))
    return error instanceof Error
      ? error.message
      : "Could not verify the scan manifest.";
  const { message, rejection } = error;
  if (rejection?.reason === "artifact_digest_mismatch")
    return message.replace(/\.$/u, "");
  if (rejection?.reason === "missing_artifact") return message.split(". ")[0];
  if (message.startsWith("Coverage receipt is missing from sealed artifacts: "))
    return message.replace(/^Coverage/u, "coverage");
  if (message === "manifest.scan.producer: must match the workbench scan")
    return "manifest.scan.producer: must match the workbench producer";
  return message;
}

export async function resumeCliScan(
  db: DatabaseSync,
  requested: string,
  allowUnavailable = false,
) {
  const before = dataVersion(db);
  const id = resolveScanId(db, requested);
  // JSON strings preserve text after embedded NULs on Node 22.
  const query = db.prepare(`SELECT s.*, l.snapshot,p.scope_file_count,
      json_array(s.continuation_thread_id,s.deep_scan_owner_thread_id,w.thread_id,s.user_context) AS context,
      r.status AS run_status, r.cancel_requested
    FROM scans s LEFT JOIN workspaces w ON w.id=s.workspace_id
    LEFT JOIN scan_progress p ON p.scan_id=s.id
    LEFT JOIN scan_lifecycles l ON l.scan_id=s.id
    LEFT JOIN deep_scan_runs r ON r.scan_id=s.id
    WHERE s.id=?`);
  query.setReadBigInts(true);
  const scan = query.get(id);
  if (!scan) throw new Error("Codex Security scan not found.");
  const unavailable = (message: string) => {
    if (allowUnavailable) return { unavailable: message };
    throw new Error(message);
  };
  if (
    scan.recipe_json === null ||
    (scan.mode !== "standard" && scan.mode !== "deep")
  )
    return unavailable(
      "Resume requires a Standard or Deep Scan with a saved CLI launch recipe.",
    );
  if (scan.status !== "running" || scan.canceled_at !== null)
    return unavailable(
      "Resume requires a running scan; completed, failed, and canceled scans cannot resume.",
    );
  const [threadId, deep, workspace, userContext] = JSON.parse(
    String(scan.context),
  ) as (string | null)[];
  const owner = deep || workspace;
  if (
    !threadId ||
    (owner !== null && owner !== threadId) ||
    scan.handoff_status !== "delivered" ||
    scan.handoff_claim_token !== null
  )
    return unavailable("Resume requires the original owning CLI session.");
  if (
    scan.run_status !== null &&
    (scan.cancel_requested ||
      !["running", "succeeded"].includes(String(scan.run_status)))
  )
    return unavailable("This Deep Scan has stopped and cannot resume.");
  if (!scan.snapshot)
    return unavailable("Scan lifecycle details are unavailable.");
  const path = String(scan.target_path);
  // Recheck both parts of the original directory identity after each asynchronous read.
  const alive = () =>
    checkoutFailure(
      path,
      scan.target_inode,
      scan.target_device,
      process.platform !== "win32" ||
        scan.windows_resume_target_identity == null,
    ) === null;
  if (!alive()) return unavailable(replaced);
  const inspected = inspectTarget(path, db);
  const checkout = checkoutSnapshot(inspected);
  if (!checkout || checkout.revision !== scan.target_revision)
    return unavailable(changed);
  // Other workers share this database. Recheck our inputs in one snapshot
  // and throw on conflict: "unavailable" lets bulk recovery start a new scan.
  const checkSavedScan = () => {
    if (dataVersion(db) === before) return;
    transaction(db, "BEGIN", () => {
      if (
        resolveScanId(db, requested) !== id ||
        !isDeepStrictEqual(query.get(id), scan) ||
        !isDeepStrictEqual(setupTools(path, db), inspected.tools)
      )
        throw new Error(retry);
    });
  };
  const digest = await checkout.digest(String(scan.target_snapshot_digest));
  checkSavedScan();
  if (!alive()) return unavailable(replaced);
  if (!digest || digest !== scan.target_snapshot_digest || !checkout.current())
    return unavailable(changed);
  let recipe: unknown;
  try {
    recipe = parseJson(String(scan.recipe_json));
  } catch {
    return unavailable("Scan launch recipe must be a valid JSON object.");
  }
  const scanDir = String(scan.scan_dir);
  try {
    validateRecipe(path, recipe);
    requireScanDirectory(scanDir);
    if (process.platform === "win32") verifyResumeIdentity(scan, path, scanDir);
  } catch (error) {
    if (!(error instanceof Error) || "code" in error) throw error;
    return unavailable(error.message);
  }
  let publication;
  // Active coordinators can still be partway through a draft write.
  if (scan.run_status === "succeeded") {
    try {
      publication = await resumePublication(scan);
    } catch (error) {
      return unavailable(
        "Cannot resume sealed scan: " + resumeSealProblem(error),
      );
    } finally {
      checkSavedScan();
    }
    if (!alive()) return unavailable(replaced);
    if (process.platform === "win32") verifyResumeIdentity(scan, path, scanDir);
    if (!publication)
      return unavailable(
        "Cannot resume sealed scan: the original publication or retained checkpoint could not be verified.",
      );
    if (!checkout.current()) return unavailable(changed);
  }
  return {
    ...publication,
    contract: scanContract(scan),
    lifecycle: parseJson(String(scan.snapshot)),
    recipe,
    scanDir,
    scanId: id,
    scopeFileCount:
      scan.scope_file_count === null ? null : Number(scan.scope_file_count),
    startedAt: scan.started_at,
    targetId: scan.target_id,
    targetRevision: checkout.revision,
    threadId,
    userContext,
  };
}
