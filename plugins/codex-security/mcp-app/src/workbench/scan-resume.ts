import { statSync } from "node:fs";
import { relative } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { parseJson } from "../helpers/json";
import { resolveScanId } from "./scan-thread";
import { checkoutFailure } from "./scan-target";
import { scanContract } from "./scan-contract";
import { inspectTarget } from "./setup-inspection";
import {
  directoryContentDigest,
  worktreeContentDigest,
} from "./checkout-digest";
import { filesystemId } from "./running-scan";
import { validateRecipe } from "./scan-registration";
import { requireScanDirectory } from "./scan-archive";

const defer = { requiresPython: true } as const;
const replaced =
  "Cannot resume: the original checkout is missing or was replaced.";
const changed =
  "Cannot resume: the original checkout revision or contents changed.";

export async function resumeCliScan(
  db: DatabaseSync,
  requested: string,
  allowUnavailable = false,
) {
  if (process.platform !== "linux") return defer;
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
  // A finished coordinator may already have sealed output. Reuse Python's
  // complete seal and binding validation before returning producer metadata.
  if (scan.run_status === "succeeded" || !scan.snapshot) return defer;
  const path = String(scan.target_path);
  const alive = () => checkoutFailure(path, scan.target_inode);
  const checkout = alive();
  if (checkout === undefined) return defer;
  if (checkout) return unavailable(replaced);
  const inspected = inspectTarget(path, db);
  if (!inspected) return defer;
  const { targetMetadata: metadata } = inspected.target;
  const revision = (metadata.isGit && metadata.revision) || "unversioned";
  if (
    revision !== scan.target_revision ||
    filesystemId(statSync(path, { bigint: true }).dev) !== scan.target_device
  )
    return unavailable(changed);
  let digest: string | undefined;
  if (revision === "unversioned") digest = await directoryContentDigest(path);
  else {
    const root = inspected.git("rev-parse", "--show-toplevel");
    if (!root) return defer;
    digest = await worktreeContentDigest(
      inspected.tools.git,
      root,
      relative(root, path) || ".",
      String(scan.target_snapshot_digest),
    );
  }
  if (!digest || alive() !== null || version() !== before) return defer;
  if (
    digest !== scan.target_snapshot_digest ||
    (inspected.git("rev-parse", "--verify", "HEAD") ?? "unversioned") !==
      revision
  )
    return unavailable(changed);
  let recipe: unknown;
  try {
    recipe = parseJson(String(scan.recipe_json));
  } catch {
    return unavailable("Scan launch recipe must be a valid JSON object.");
  }
  const scanDir = String(scan.scan_dir);
  try {
    if (!validateRecipe(path, recipe)) return defer;
    requireScanDirectory(scanDir);
  } catch (error) {
    if (!(error instanceof Error) || "code" in error) throw error;
    return unavailable(error.message);
  }
  return {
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
