import * as z from "zod/v4";
import { stripScanText } from "./scan-text";
import type { DatabaseSync } from "node:sqlite";
import { parseJson } from "../helpers/json";
import {
  remediationCheckoutSnapshot,
  requireMatchingPatchDigest,
} from "./remediation-checkout";
import {
  remediationAction,
  type remediationState,
} from "./remediation-options";
import { selectRow } from "./sqlite-rows";
import { timestamp } from "./usage-values";

export const credential = z.strictObject({
  occurrenceId: z.string().transform(stripScanText),
  requestId: z.guid().toLowerCase(),
  actionToken: z.guid().toLowerCase(),
});
export const versionedCredential = credential.extend({
  expectedVersion: z.int().positive(),
});
export const action = versionedCredential.extend({ action: remediationAction });
type Credential = z.infer<typeof credential>;
export type Attempt = {
  request_id: string;
  occurrence_id: string;
  version: number | bigint;
  state:
    z.output<typeof remediationState> | "idle" | "requested" | "superseded";
  base_revision: string;
  base_content_digest: string | null;
  applied_content_digest: string | null;
  patch_path: string | null;
  patch_digest: string | null;
  replay_paths_json: string | null;
  pending_action: z.output<typeof remediationAction> | "generate" | null;
  pending_action_claimed_at: string | null;
  pending_action_delivered_at: string | null;
  pending_action_claim_token: string | null;
};

const columns = selectRow(`
  request_id occurrence_id version state base_revision base_content_digest applied_content_digest
  patch_path patch_digest replay_paths_json pending_action pending_action_claimed_at pending_action_delivered_at pending_action_claim_token
`);

export const changed =
  "This remediation request changed. Refresh it before recording an update.";

function attempt(database: DatabaseSync, where: string, key: string) {
  const row = database
    .prepare(
      `SELECT ${columns} FROM finding_remediation_attempts WHERE ${where}`,
    )
    .get(key);
  return row ? (parseJson(String(row.data)) as Attempt) : undefined;
}

export function latestAttempt(database: DatabaseSync, id: string) {
  return attempt(
    database,
    "occurrence_id=? ORDER BY created_at DESC,rowid DESC LIMIT 1",
    id,
  );
}

function existingRequest(
  database: DatabaseSync,
  { occurrenceId, requestId }: Credential,
) {
  const current = attempt(database, "request_id=?", requestId);
  if (current && current.occurrence_id !== occurrenceId)
    throw new Error("This remediation request belongs to a different finding.");
  return current;
}

export function requireRequest(
  database: DatabaseSync,
  { requestId, occurrenceId }: Credential,
) {
  const current = attempt(database, "request_id=?", requestId);
  if (!current || current.occurrence_id !== occurrenceId)
    throw new Error("Codex Security finding remediation request not found.");
  return current;
}

export function requireOpen(database: DatabaseSync, occurrenceId: string) {
  const row = database
    .prepare("SELECT status FROM finding_triage WHERE occurrence_id=?")
    .get(occurrenceId);
  if (row?.status === "closed")
    throw new Error("Reopen this finding before requesting remediation.");
}

export function activeClaim(row: Attempt) {
  if (row.pending_action_claim_token === null) return false;
  const delivered = row.pending_action_delivered_at;
  const when = timestamp(
    (delivered || row.pending_action_claimed_at)?.replace(/z$/u, "Z"),
  );
  // A claim without an interpretable expiry remains active.
  if (when === undefined) return true;
  const seconds = delivered ? 900 : 120;
  return when > BigInt(Date.now() - seconds * 1000) * 1000n;
}

const ownedClaim = `WHERE request_id=:requestId AND occurrence_id=:occurrenceId
  AND pending_action IS NOT NULL AND pending_action_claim_token=:actionToken`;

function release(database: DatabaseSync, request: Credential, time: string) {
  database
    .prepare(
      `
    UPDATE finding_remediation_attempts SET pending_action_claimed_at=NULL,
      pending_action_claim_token=NULL,pending_action_delivered_at=NULL,updated_at=:time
    ${ownedClaim}
  `,
    )
    .run({ ...request, time });
}

function generate(
  database: DatabaseSync,
  request: Credential,
  time: string,
  base: { revision: string; digest: string },
) {
  const { occurrenceId } = request;
  if (existingRequest(database, request)) return;
  const latest = latestAttempt(database, occurrenceId);
  if (latest) {
    if (latest.state === "failed" && !activeClaim(latest)) {
      // Cancellation can restore this failed attempt, including its retry action.
      if (latest.pending_action_claim_token)
        release(
          database,
          {
            occurrenceId,
            requestId: latest.request_id,
            actionToken: latest.pending_action_claim_token,
          },
          time,
        );
    } else if (
      latest.pending_action !== null ||
      latest.state === "requested" ||
      latest.state === "verifying"
    )
      throw new Error(
        "Finish or retry the active remediation operation before regenerating.",
      );
    else if (latest.state === "generated" || latest.state === "applied")
      database
        .prepare(
          `UPDATE finding_remediation_attempts SET state='superseded',
         version=version+1,updated_at=? WHERE request_id=?`,
        )
        .run(time, latest.request_id);
  }
  database
    .prepare(
      `
    INSERT INTO finding_remediation_attempts(request_id,occurrence_id,state,version,base_revision,
      base_content_digest,pending_action,pending_action_claimed_at,pending_action_claim_token,created_at,updated_at)
    VALUES (:requestId,:occurrenceId,'requested',1,:revision,:digest,'generate',:time,:actionToken,:time,:time)
  `,
    )
    .run({ ...request, ...base, time });
}

// Only verification binds the edited checkout, including reviewed files
// that the edit itself may have hidden from Git.
export function attemptCheckout(
  database: DatabaseSync,
  scanId: string,
  current: Attempt,
  action: NonNullable<Attempt["pending_action"]>,
) {
  const verify = action === "verify";
  return remediationCheckoutSnapshot(
    database,
    scanId,
    current.base_revision,
    verify ? current.applied_content_digest : current.base_content_digest,
    verify ? current.replay_paths_json : null,
  );
}

type Action = z.infer<typeof action>;

// Compute the checkout proof before acquiring the writer lock. The caller
// rechecks the occurrence and its triage; the update compares the version.
export async function prepareRequest(
  database: DatabaseSync,
  scanId: string,
  request: Credential | Action,
) {
  const { occurrenceId, actionToken } = request;
  requireOpen(database, occurrenceId);
  if (!("action" in request)) {
    if (existingRequest(database, request)) return () => {};
    const base = await remediationCheckoutSnapshot(database, scanId);
    if (!base) return;
    return (time: string) => generate(database, request, time, base);
  }
  const current = requireRequest(database, request);
  if (current.pending_action !== null) {
    if (
      current.pending_action === request.action &&
      current.pending_action_claim_token === actionToken
    )
      return () => {};
    throw new Error("Another remediation operation is already pending.");
  }
  if (current.version !== request.expectedVersion) throw new Error(changed);
  const verify = request.action === "verify";
  if (current.state !== (verify ? "applied" : "generated"))
    throw new Error(
      `Finding remediation cannot request ${request.action} from ${current.state}.`,
    );
  await requireMatchingPatchDigest(
    database,
    scanId,
    current.patch_path,
    current.patch_digest,
  );
  if (!(await attemptCheckout(database, scanId, current, request.action)))
    return;
  return (time: string) => {
    const { changes } = database
      .prepare(
        `
      UPDATE finding_remediation_attempts SET pending_action=:action,pending_action_claimed_at=:time,
        pending_action_claim_token=:actionToken,pending_action_delivered_at=NULL,version=version+1,updated_at=:time
      WHERE request_id=:requestId AND occurrence_id=:occurrenceId AND version=:expectedVersion AND pending_action IS NULL
    `,
      )
      .run({ ...request, time });
    if (changes !== 1) throw new Error(changed);
  };
}

function cancel(
  database: DatabaseSync,
  scanId: string,
  request: Credential,
  time: string,
) {
  const current = existingRequest(database, request);
  if (!current || current.pending_action === null) return;
  if (current.state === "failed" && current.pending_action_claim_token === null)
    return;
  const { requestId, occurrenceId, actionToken } = request;
  if (current.pending_action_claim_token !== actionToken)
    throw new Error(
      "This remediation host request is owned by a different action token.",
    );
  if (current.state === "failed") {
    release(database, request, time);
  } else if (current.pending_action === "generate") {
    if (current.state !== "requested")
      throw new Error("Only a requested patch generation can be canceled.");
    database
      .prepare("DELETE FROM finding_remediation_attempts WHERE request_id=?")
      .run(requestId);
    const previous = latestAttempt(database, occurrenceId);
    if (previous?.state === "superseded") {
      const state =
        previous.applied_content_digest === null ? "generated" : "applied";
      database
        .prepare(
          `UPDATE finding_remediation_attempts SET state=?,version=version+1,updated_at=?
        WHERE request_id=?`,
        )
        .run(state, time, previous.request_id);
    }
    database
      .prepare("UPDATE scans SET updated_at=? WHERE id=?")
      .run(time, scanId);
  } else {
    database
      .prepare(
        `
      UPDATE finding_remediation_attempts
      SET state=CASE WHEN pending_action='verify' AND state='verifying' THEN 'applied' ELSE state END,
        pending_action=NULL,pending_action_claimed_at=NULL,pending_action_claim_token=NULL,
        pending_action_delivered_at=NULL,version=version+1,updated_at=?
      WHERE request_id=? AND pending_action_claim_token=?
    `,
      )
      .run(time, requestId, actionToken);
  }
}

function resend(database: DatabaseSync, request: Credential, time: string) {
  const { occurrenceId, requestId, actionToken } = request;
  requireOpen(database, occurrenceId);
  const current = latestAttempt(database, occurrenceId);
  if (current?.request_id !== requestId)
    throw new Error("Only the latest remediation attempt can be retried.");
  if (current.pending_action === null)
    throw new Error(
      "This remediation attempt does not have a pending host request.",
    );
  if (current.pending_action_claim_token === actionToken) return;
  const active = activeClaim(current);
  if (current.pending_action_delivered_at !== null) {
    if (current.pending_action_claim_token === null || active)
      throw new Error(
        "This remediation worker is still within its execution lease. Retry later.",
      );
  } else if (current.pending_action_claimed_at !== null && active) {
    throw new Error(
      "This remediation host request is still owned by another panel. Retry after its lease expires.",
    );
  }
  database
    .prepare(
      `
    UPDATE finding_remediation_attempts SET pending_action_claimed_at=?,pending_action_claim_token=?,
      pending_action_delivered_at=NULL,updated_at=? WHERE request_id=?
  `,
    )
    .run(time, actionToken, time, requestId);
}

export function updateClaim(
  database: DatabaseSync,
  scanId: string,
  command: string,
  request: Credential,
  time: string,
) {
  switch (command) {
    case "cancel-finding-remediation-request":
      return cancel(database, scanId, request, time);
    case "release-finding-remediation-claim":
      return release(database, request, time);
    case "claim-finding-remediation-resend":
      return resend(database, request, time);
    case "mark-finding-remediation-delivered": {
      const { changes } = database
        .prepare(
          `
        UPDATE finding_remediation_attempts SET pending_action_delivered_at=:time,updated_at=:time
        ${ownedClaim}
      `,
        )
        .run({ ...request, time });
      if (changes !== 1)
        throw new Error(
          "This remediation host request is no longer owned by this action token.",
        );
      return;
    }
  }
  throw new Error("Unknown remediation claim action.");
}
