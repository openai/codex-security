import { workerDigests } from "./instruction-digest";
import { pendingBudgetStop } from "./completion-stop";
import { hash } from "node:crypto";
import { join } from "node:path";
import type { DatabaseSync, SQLOutputValue } from "node:sqlite";
import { isDeepStrictEqual } from "node:util";
import { dataVersion, transaction } from "./transaction";
import { parseJson } from "../helpers/json";
import { isRecord } from "../record";
import { prepareScanFinalization } from "../scan-finalization";
import { manifestIsSealed } from "../sealed-contract";
import {
  type CompletionScan,
  readCompletionFile,
  workbenchCompletionBinding,
} from "./completion-binding";
import {
  completionDocument,
  matchesPendingDraft,
  verifyLegacySurfaceCount,
} from "./completion-parent";
import { canonicalManifestBytes } from "../contract-json";
import { verifiedReviewUpdate } from "./scan-manifest";
import { resolveScanId } from "./scan-thread";
import { scanContract } from "./scan-contract";
import { inspectTarget } from "./setup-inspection";
import { setupTools, scanCheckoutScope } from "./repository-scope";
import { checkoutFailure } from "./scan-target";
import { checkoutSnapshot } from "./registration-target";
import { validateRecipe } from "./scan-registration";
import { verifyResumeIdentity } from "./scan-resume-identity";
import { requireScanDirectory } from "./scan-archive";

type ResumeScan = CompletionScan &
  Record<
    | "snapshot"
    | "scope_file_count"
    | "context"
    | "run_status"
    | "cancel_requested"
    | "terminal_reviewed_surface_count"
    | "run_manifest"
    | "windows_resume_target_identity",
    SQLOutputValue
  >;
const retry = "The saved scan changed during lookup. Retry the command.";
const replaced =
  "Cannot resume: the original checkout is missing or was replaced.";
const changed =
  "Cannot resume: the original checkout revision or contents changed.";

// A successful coordinator can outlive its parent turn. A prepared seal pins
// the original producer only after its binding and all receipts verify again.
async function resumePublication(scan: ResumeScan): Promise<
  | {
      sealedProducerVersion?: string;
      review?: Record<string, unknown>;
      pendingBudgetStop?: boolean;
      budgetStopLimitUsd?: number;
    }
  | undefined
> {
  if (
    scan.mode !== "deep" ||
    scan.retained_source_digests_json !== null ||
    scan.retained_checkpoint_heads_json !== null
  )
    return;
  const dir = String(scan.scan_dir);
  const stop = pendingBudgetStop(scan);
  const stopping = stop && {
    pendingBudgetStop: true,
    budgetStopLimitUsd: stop.maxCostUsd,
  };
  if (stop?.documents) return stopping;
  const path = "scan-manifest.json";
  const bytes = readCompletionFile(dir, path);
  const resumeDraft = () => (matchesPendingDraft(scan, bytes) ? {} : undefined);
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
    scan.seal_manifest_digest !== null &&
    scan.seal_manifest_digest !== expected
  )
    return;
  let review = stop ? undefined : verifiedReviewUpdate(scan, expected);
  const prepared = await prepareScanFinalization(dir, {
    completionBinding: stop ? { ...binding, status: "failed" } : binding,
    expectedCoverageMode: binding.coverageMode,
  });
  if (
    !prepared?.wasSealed ||
    prepared.inputDigests.get(path) !== digest ||
    !readCompletionFile(dir, path)?.equals(bytes)
  )
    return;
  // Remember the first verified legacy seal so a later stop cannot select
  // a replacement with new, self-consistent artifact digests.
  if (
    scan.finalized_review_json === null &&
    prepared.manifest.scan.coverageRef
  ) {
    verifyLegacySurfaceCount(
      scan.terminal_reviewed_surface_count,
      prepared.coverage.surfaces.length,
    );
    if (
      scan.terminal_reviewed_surface_count !== null &&
      JSON.parse(String(scan.run_manifest)) === join(dir, path) &&
      bytes.equals(canonicalManifestBytes(prepared.manifest))
    )
      review = { manifestDigest: expected };
  }
  return {
    sealedProducerVersion: prepared.manifest.scan.producer.version,
    ...stopping,
    review,
  };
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
      r.status AS run_status, r.cancel_requested,r.terminal_reviewed_surface_count,json_quote(r.manifest_path) AS run_manifest
    FROM scans s LEFT JOIN workspaces w ON w.id=s.workspace_id
    LEFT JOIN scan_progress p ON p.scan_id=s.id
    LEFT JOIN scan_lifecycles l ON l.scan_id=s.id
    LEFT JOIN deep_scan_runs r ON r.scan_id=s.id
    WHERE s.id=?`);
  query.setReadBigInts(true);
  const scan = query.get(id) as ResumeScan | undefined;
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
  let volume = scan.target_volume_uuid;
  if (process.platform === "darwin" && scan.target_revision !== "unversioned") {
    const scope = scanCheckoutScope(
      db,
      path,
      scan.target_id,
      scan.repository_generation,
    );
    if (!scope || (volume !== null && volume !== scope.volume))
      return unavailable(replaced);
    volume = scope.volume ?? null;
  }
  // Recheck both parts of the original directory identity after each asynchronous read.
  const alive = () =>
    checkoutFailure(
      path,
      scan.target_inode,
      scan.target_device,
      volume,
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
      publication = await resumePublication({
        ...scan,
        worker_digests: workerDigests(db, id),
      });
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      return unavailable("Cannot resume sealed scan: " + detail);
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
    if (publication.review) {
      const encoded = JSON.stringify(publication.review);
      transaction(db, "BEGIN IMMEDIATE", () => {
        if (!isDeepStrictEqual(query.get(id), scan)) throw new Error(retry);
        db.prepare("UPDATE scans SET finalized_review_json=? WHERE id=?").run(
          encoded,
          id,
        );
      });
    }
  }
  return {
    ...(publication?.pendingBudgetStop && {
      pendingBudgetStop: true,
      ...(publication.budgetStopLimitUsd !== undefined && {
        budgetStopLimitUsd: publication.budgetStopLimitUsd,
      }),
    }),
    ...(publication?.sealedProducerVersion && {
      sealedProducerVersion: publication.sealedProducerVersion,
    }),
    ...(scan.mode === "deep" && { supportsBudgetStopLimit: true }),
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
