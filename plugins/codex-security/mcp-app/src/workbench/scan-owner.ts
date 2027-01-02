import type { DatabaseSync } from "node:sqlite";
import { scanUuid } from "../workbench-arguments";

export function requireUuid(value: string, label: string) {
  const id = scanUuid(value);
  if (!id) throw new Error(`${label} must be a UUID.`);
  return id;
}

export function claimToken(value: string) {
  const prefix = value.startsWith("recovery_") ? "recovery_" : "";
  return prefix + requireUuid(value.slice(prefix.length), "claim-token");
}

export function scanOwner(database: DatabaseSync, id: string) {
  // JSON quoting preserves embedded NULs in opaque IDs on Node 22.
  const row = database
    .prepare(
      `
    SELECT s.status,s.phase,s.launch_kind,s.workspace_id,s.mode,s.handoff_status,
      s.canceled_at IS NOT NULL AS canceled,s.recipe_json IS NOT NULL AS cli,
      s.investigation_policy IS NOT NULL AS timed,
      json_object('token',s.handoff_claim_token,'continuation',s.continuation_thread_id,
        'deep',s.deep_scan_owner_thread_id,'workspace',w.thread_id,'active',w.active_scan_id) AS owners
    FROM scans s JOIN workspaces w ON w.id=s.workspace_id WHERE s.id=?`,
    )
    .get(id);
  if (!row) throw new Error("Codex Security scan not found.");
  const { token, continuation, deep, workspace, active } = JSON.parse(
    String(row.owners),
  ) as Record<
    "token" | "continuation" | "deep" | "workspace" | "active",
    string | null
  >;
  return {
    row,
    token,
    continuation,
    owner: continuation || (deep ?? workspace),
    deliveryThread: continuation || workspace,
    active,
  };
}

type Owner = ReturnType<typeof scanOwner>;

export function requireModelOwner(scan: Owner, modelThreadId?: string) {
  if (modelThreadId === undefined || scan.token !== null) return;
  if (scan.row.handoff_status === "pending")
    throw new Error(
      "This Codex Security scan handoff has not been delivered. Claim the pending Codex Security scan handoff before continuing.",
    );
  if (scan.owner === null) {
    if (!(scan.row.launch_kind === "import" && scan.row.status === "complete"))
      throw new Error("This scan is awaiting its owning Codex thread.");
  } else if (scan.owner !== modelThreadId)
    throw new Error("This scan requires its owning Codex thread.");
}

export function requireClaim(
  scan: Pick<Owner, "token" | "row">,
  token: string | undefined,
  message: string,
) {
  if (
    token === undefined
      ? scan.token === null && scan.row.handoff_status === "delivered"
      : claimToken(token) === scan.token
  )
    return;
  throw new Error(message);
}

export function authorizeContext(
  database: DatabaseSync,
  id: string,
  request: {
    modelThreadId?: string;
    contextClaimToken?: string;
    occurrenceId?: string;
  },
) {
  const { modelThreadId, contextClaimToken, occurrenceId } = request;
  if (modelThreadId === undefined && contextClaimToken === undefined) return;
  const scan = scanOwner(database, id);
  requireModelOwner(scan, modelThreadId);
  if (contextClaimToken === undefined) return;
  if (scan.row.handoff_status === "pending") {
    const detail = scan.token
      ? "Pass the handoffClaimToken returned by the Codex Security scan launcher."
      : "Claim the pending Codex Security scan handoff before loading its context.";
    throw new Error(
      "This Codex Security scan handoff has not been delivered. " + detail,
    );
  }
  const token = contextClaimToken && claimToken(contextClaimToken);
  if (scan.token && token !== scan.token) {
    if (!modelThreadId)
      throw new Error("Scan context requires its current continuation claim.");
    if (modelThreadId !== scan.deliveryThread)
      throw new Error("Scan context is owned by another continuation.");
  }
  if (
    occurrenceId !== undefined &&
    !database
      .prepare("SELECT 1 FROM finding_occurrences WHERE scan_id=? AND id=?")
      .get(id, occurrenceId)
  )
    throw new Error("This finding was not found in the selected scan.");
}
