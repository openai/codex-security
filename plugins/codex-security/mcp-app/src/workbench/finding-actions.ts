import * as lists from "./collection-filters";
import { backfillLegacyDetails } from "./legacy-findings";
import { prepareWorker, workerUpdate } from "./remediation-update";
import { patchPreview } from "./finding-artifacts";
import { isFindingAction, type FindingActionCommand } from "./cli-options";
import { randomUUID } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import * as z from "zod/v4";
import { occurrenceColumns, type FindingOccurrence } from "./finding-page";
import { renderFindings } from "./finding-result";
import { requireFiniteNumbers } from "../helpers/json";
import {
  withWorkbenchDatabase,
  readHistory,
  requireSqliteText,
} from "./database";
import { remediationCheckoutSnapshot } from "./remediation-checkout";
import {
  action,
  activeClaim,
  credential,
  latestAttempt,
  prepareRequest,
  requireOpen,
  updateClaim,
} from "./remediation-requests";
import { remediationStatusError } from "./scan-availability";
import { scanContext } from "./scan-context";
import { optionalText, stripScanText } from "./scan-text";

const triage = z.strictObject({
  occurrenceId: credential.shape.occurrenceId,
  status: lists.findingStatus,
  closeReason: lists.findingCloseReason.optional(),
  fixedRevision: z
    .string()
    .trim()
    .toLowerCase()
    .regex(
      /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/u,
      "The fixed revision must be a full Git commit ID (40 or 64 hex digits).",
    )
    .optional(),
  note: z.string().optional(),
});
type Triage = z.infer<typeof triage>;

function closeNote({ status, closeReason, fixedRevision, note }: Triage) {
  if (status === "open" && closeReason)
    throw new Error("An open finding cannot keep a close reason.");
  if (status === "closed" && !closeReason)
    throw new Error("Choose why this finding is being closed.");
  const value = optionalText(note, 2400);
  if (fixedRevision && closeReason !== "already_fixed")
    throw new Error(
      "A fixed revision requires the already_fixed close reason.",
    );
  if (fixedRevision && !value)
    throw new Error("Explain how the fix was verified at this revision.");
  if (!value && closeReason === "false_positive")
    throw new Error("Explain why this finding is a false positive.");
  if (!value && closeReason === "wont_fix")
    throw new Error("Explain why this finding will not be fixed.");
  return value;
}

async function setTriage(
  database: DatabaseSync,
  scanId: string,
  request: Triage,
  note: string | null,
  time: string,
) {
  const { occurrenceId: id, status } = request;
  const reason = request.closeReason ?? null;
  const revision = request.fixedRevision ?? null;
  if (status === "closed") {
    const current = latestAttempt(database, id);
    if (current && current.pending_action !== null) {
      const active = current.state === "failed" ? activeClaim(current) : true;
      if (active)
        throw new Error(
          "Wait for the pending remediation operation to finish before closing this finding.",
        );
    }
    // Older callers retry a closure without the revision or its note.
    // Keep the verification until the decision actually changes.
    if (reason === "already_fixed" && !revision) {
      const retry = database
        .prepare(
          `SELECT 1 FROM finding_triage WHERE occurrence_id=? AND status='closed'
          AND close_reason='already_fixed' AND fixed_revision IS NOT NULL AND (? IS NULL OR note=?)`,
        )
        .get(id, note, note);
      if (retry) return;
      if (current?.state === "verified") {
        const proof = await remediationCheckoutSnapshot(
          database,
          scanId,
          current.base_revision,
          current.applied_content_digest,
          current.replay_paths_json,
        );
        if (!proof)
          throw new Error("Could not verify the remediation checkout.");
      }
    }
  }
  const decision = { id, status, reason, note, revision, time };
  const recorded = database
    .prepare(
      `
    INSERT INTO finding_decisions(id,occurrence_id,status,close_reason,note,fixed_revision,created_at)
    SELECT :decisionId,:id,:status,:reason,:note,:revision,:time WHERE NOT EXISTS (
      SELECT 1 FROM finding_triage WHERE occurrence_id=:id AND status=:status
        AND close_reason IS :reason AND note IS :note AND fixed_revision IS :revision
    )
  `,
    )
    .run({ ...decision, decisionId: randomUUID() });
  // Changing the effective decision time could override a later rediscovery.
  if (!recorded.changes) return;
  database
    .prepare(
      `
    INSERT INTO finding_triage(occurrence_id,status,close_reason,note,fixed_revision,updated_at)
    VALUES (:id,:status,:reason,:note,:revision,:time) ON CONFLICT(occurrence_id) DO UPDATE SET status=excluded.status,
      close_reason=excluded.close_reason,note=excluded.note,fixed_revision=excluded.fixed_revision,updated_at=excluded.updated_at
  `,
    )
    .run(decision);
}

const actionSchemas = {
  "set-finding-triage": triage,
  "request-finding-remediation": credential,
  "request-finding-remediation-action": action,
  "claim-finding-remediation-resend": credential,
  "mark-finding-remediation-delivered": credential,
  "release-finding-remediation-claim": credential,
  "cancel-finding-remediation-request": credential,
  "set-finding-remediation": workerUpdate,
} satisfies Record<FindingActionCommand, z.ZodType>;

export async function findingAction(
  path: string,
  command: string,
  payload: unknown,
) {
  if (!isFindingAction(command)) throw new Error("Unknown finding action.");
  const request = z.parse(actionSchemas[command], payload);
  const note = "status" in request ? closeNote(request) : null;
  const id = request.occurrenceId;
  requireSqliteText([id, note]);
  return withWorkbenchDatabase(path, {}, async (database) => {
    if (!id) throw new Error("occurrence-id is required.");
    if ([...id].length > 256)
      throw new Error("Text value must be no longer than 256 characters.");
    const occurrence = database.prepare(`
      SELECT json_quote(o.scan_id) AS owner, s.status='complete' AS complete
      FROM finding_occurrences o JOIN scans s ON s.id=o.scan_id WHERE o.id=?
    `);
    function scanForOccurrence(expected?: string) {
      const row = occurrence.get(id);
      if (!row) throw new Error("Codex Security finding occurrence not found.");
      const owner = JSON.parse(String(row.owner)) as string;
      if (expected !== undefined && owner !== expected)
        throw new Error("The finding occurrence changed during this action.");
      if (command !== "set-finding-triage" && !row.complete)
        throw new Error(remediationStatusError);
      return owner;
    }
    const scanId = scanForOccurrence();
    const worker =
      "state" in request
        ? await prepareWorker(database, scanId, request)
        : undefined;
    if ("state" in request && !worker)
      throw new Error("Could not verify the remediation patch or checkout.");
    let prepared;
    if (
      "requestId" in request &&
      (command === "request-finding-remediation" ||
        command === "request-finding-remediation-action")
    ) {
      prepared = await prepareRequest(database, scanId, request);
      if (!prepared)
        throw new Error("Could not verify the remediation checkout.");
    }
    let active = false;
    try {
      database.exec("BEGIN IMMEDIATE");
      active = true;
      scanForOccurrence(scanId);
      const time = new Date().toISOString();
      if ("status" in request) {
        await setTriage(database, scanId, request, note, time);
      } else if (worker) worker.record(time);
      else if (prepared) {
        requireOpen(database, id);
        prepared(time);
      } else updateClaim(database, scanId, command, request, time);

      // Render before commit. A context failure must leave no partial decision.
      const selected = "status" in request || worker ? id : undefined;
      const context =
        "state" in request && request.assignedFinding
          ? renderAssigned(
              database,
              { scanId, ...request },
              request.expectedVersion + 1,
            )
          : await scanContext(database, scanId, selected)?.();
      if (!context) throw new Error("Could not render the updated finding.");
      // Prove we can return the complete response before publishing bytes.
      // Only the patch preview depends on the new file. Workspace and scan
      // share the finding object, so both get the verified preview.
      if (worker?.publication) {
        await worker.publication.publish();
        if ("scan" in context && context.scan) {
          const state = context.scan.findings.find(
            (f) => f.occurrenceId === id,
          )?.remediationState;
          if (state) {
            const preview = patchPreview(
              String(context.scan.scanDir),
              state.patchPath as string,
              state.patchDigest as string,
            );
            if (!preview || preview.patch === null)
              throw new Error(
                "The scan-local patch changed during generation.",
              );
            Object.assign(state, preview);
          }
        }
      }
      const result =
        command === "claim-finding-remediation-resend" &&
        "actionToken" in request
          ? { ...context, actionToken: request.actionToken }
          : context;
      worker?.verifyPatch();
      database.exec("COMMIT");
      active = false;
      return result;
    } finally {
      try {
        if (active) database.exec("ROLLBACK");
      } finally {
        worker?.publication?.close();
      }
    }
  });
}

const assigned = credential.extend({
  // Authorization compares the exact occurrence ID and a full scan UUID.
  occurrenceId: z.string(),
  scanId: z.guid().toLowerCase(),
});
const notOwned =
  "This remediation action is no longer owned by the supplied request and action token.";

export async function assignedRemediation(path: string, payload: unknown) {
  const parsed = assigned.safeParse(payload);
  if (!parsed.success) throw new Error(notOwned);
  return readHistory(
    path,
    (database) => {
      const context = renderAssigned(database, parsed.data);
      if (!context) throw new Error("Could not render the assigned finding.");
      return context;
    },
    (db) =>
      backfillLegacyDetails(db, parsed.data.scanId, {
        assignedOccurrence: parsed.data.occurrenceId,
        authorize: () => assignedRow(db, parsed.data),
      }),
  );
}

function assignedRow(
  database: DatabaseSync,
  request: z.infer<typeof assigned>,
  writtenVersion?: number,
) {
  const { scanId, occurrenceId, requestId, actionToken } = request;
  const row = database
    .prepare(
      `
      SELECT json_object(${occurrenceColumns}) AS occurrence, a.pending_action AS action, s.seal_manifest_digest,
        json_object('scanId',s.id,'targetPath',s.target_path,'targetRevision',s.target_revision,
                    'scanDir',s.scan_dir) AS scan
      FROM finding_remediation_attempts a
      JOIN finding_occurrences o ON o.id=a.occurrence_id
      JOIN scans s ON s.id=o.scan_id
      WHERE o.scan_id=? AND o.id=? AND a.request_id=?
        AND (? OR (a.pending_action_claim_token=? AND a.pending_action IS NOT NULL))
    `,
    )
    .get(
      scanId,
      occurrenceId,
      requestId,
      Number(writtenVersion !== undefined),
      actionToken,
    );
  if (!row || (!row.action && writtenVersion === undefined))
    throw new Error(notOwned);
  return row;
}

function renderAssigned(
  database: DatabaseSync,
  request: z.infer<typeof assigned>,
  writtenVersion?: number,
) {
  const { scanId, occurrenceId, requestId, actionToken } = request;
  const row = assignedRow(database, request, writtenVersion);
  const occurrence = JSON.parse(String(row.occurrence)) as FindingOccurrence;
  if (
    !occurrenceId ||
    stripScanText(occurrenceId) !== occurrenceId ||
    [...occurrenceId].length > 256
  )
    return;
  // Never include the workspace, other occurrences or cross-scan links.
  const findings = renderFindings(
    database,
    scanId,
    [occurrence],
    row.action === null ? null : String(row.action),
  );
  if (!findings) return;
  const state = findings[0].remediationState;
  if (writtenVersion !== undefined) {
    if (
      state.requestId !== requestId ||
      state.version !== writtenVersion ||
      (state.actionClaimToken !== null &&
        state.actionClaimToken !== actionToken)
    )
      return { occurrenceId, requestId, version: writtenVersion };
  } else if (
    state.requestId !== requestId ||
    state.actionClaimToken !== actionToken ||
    !state.pendingAction
  )
    throw new Error(notOwned);
  requireFiniteNumbers(findings);
  const scan = JSON.parse(String(row.scan)) as {
    scanId: string;
    scanDir: string;
    targetPath: string;
    targetRevision: string;
  };
  return {
    ...(writtenVersion === undefined
      ? { sealManifestDigest: row.seal_manifest_digest }
      : {}),
    scan: { ...scan, findings },
  };
}
