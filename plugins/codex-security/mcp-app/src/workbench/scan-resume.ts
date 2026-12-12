import { hash } from "node:crypto";
import { lstatSync, readdirSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { parseJson } from "../helpers/json";
import { SealedContractError } from "../contract-values";
import { isRecord } from "../record";
import {
  manifestIsSealed,
  prepareScanFinalization,
} from "../scan-finalization";
import {
  type CompletionScan,
  readCompletionFile,
  workbenchCompletionBinding,
} from "./completion-binding";
import { completionDocument } from "./completion-parent";
import { finalizedReview } from "./scan-manifest";
import { resolveScanId } from "./scan-thread";
import { resolvedPathText } from "../helpers/helper-files";
import { scanContract } from "./scan-contract";
import { inspectTarget } from "./setup-inspection";
import {
  directoryContentDigest,
  worktreeContentDigest,
} from "./checkout-digest";
import { filesystemId } from "./running-scan";
import { validateRecipe } from "./scan-registration";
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
  const draft =
    scan.seal_manifest_digest === null && scan.finalized_review_json === null
      ? {}
      : undefined;
  if (!bytes) return draft;
  const manifest = completionDocument(bytes);
  if (!isRecord(manifest?.scan)) return;
  if (!manifestIsSealed(manifest.scan)) return draft;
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

// Legacy Windows registrations store native directory IDs as JSON integers.
// Preserve the decimal spelling so large IDs never pass through a JS number.
function verifyResumeIdentity(
  scan: CompletionScan,
  repository: string,
  dir: string,
) {
  function identity(path: string) {
    const info = lstatSync(path, { bigint: true });
    if (!info.isDirectory() || resolvedPathText(path) !== path)
      throw new Error(replaced);
    return [info.dev, info.ino].map((id) => BigInt.asUintN(64, id).toString());
  }
  function matches(saved: unknown, actual: string[]) {
    const ids = typeof saved === "string" ? parseJson(saved) : null;
    return (
      Array.isArray(ids) &&
      ids.length === actual.length &&
      ids.every(
        (id, index) =>
          (typeof id === "bigint" || Number.isSafeInteger(id)) &&
          String(id) === actual[index],
      )
    );
  }
  if (
    scan.windows_resume_target_identity != null &&
    !matches(scan.windows_resume_target_identity, identity(repository))
  )
    throw new Error(replaced);
  const retained = ".codex-security-resume";
  if (scan.windows_resume_output_identity != null) {
    if (
      !matches(scan.windows_resume_output_identity, [
        ...identity(dir),
        ...identity(join(dir, retained)),
      ])
    )
      throw new Error(
        "Cannot resume: the original Windows output directory was replaced.",
      );
  } else if (!readdirSync(dir).some((name) => name !== retained)) {
    throw new Error(
      "Cannot resume this empty Windows output because its original directory identity was not saved. Start a new scan with 'codex-security scans rerun " +
        scan.id +
        "'.",
    );
  }
}

export async function resumeCliScan(
  db: DatabaseSync,
  requested: string,
  allowUnavailable = false,
) {
  const version = () => db.prepare("PRAGMA data_version").get()!.data_version;
  const before = version();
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
  const alive = () => {
    try {
      const info = lstatSync(path, { bigint: true });
      return (
        info.isDirectory() &&
        resolve(path) === path &&
        resolvedPathText(path) === path &&
        filesystemId(info.ino) === scan.target_inode &&
        filesystemId(info.dev) === scan.target_device
      );
    } catch {
      return false;
    }
  };
  if (!alive()) return unavailable(replaced);
  const inspected = inspectTarget(path, db);
  if (!inspected) return unavailable(replaced);
  const { targetMetadata: metadata } = inspected.target;
  const revision = (metadata.isGit && metadata.revision) || "unversioned";
  if (revision !== scan.target_revision) return unavailable(changed);
  let digest: string | undefined;
  if (revision === "unversioned") digest = await directoryContentDigest(path);
  else {
    const root = inspected.git("rev-parse", "--show-toplevel");
    if (!root) return unavailable(changed);
    digest = await worktreeContentDigest(
      inspected.tools.git,
      root,
      relative(root, path) || ".",
      String(scan.target_snapshot_digest),
    );
  }
  if (version() !== before) return unavailable(retry);
  if (!alive()) return unavailable(replaced);
  if (!digest) return unavailable(changed);
  const currentRevision = () =>
    inspected.git("rev-parse", "--verify", "HEAD") ?? "unversioned";
  if (digest !== scan.target_snapshot_digest || currentRevision() !== revision)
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
      const problem = resumeSealProblem(error);
      if (version() !== before) return unavailable(retry);
      return unavailable("Cannot resume sealed scan: " + problem);
    }
    if (version() !== before) return unavailable(retry);
    if (!alive()) return unavailable(replaced);
    if (!publication)
      return unavailable(
        "Cannot resume sealed scan: the original publication or retained checkpoint could not be verified.",
      );
    if (currentRevision() !== revision) return unavailable(changed);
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
    targetRevision: revision,
    threadId,
    userContext,
  };
}
