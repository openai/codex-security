import { backfillLegacyDetails } from "./legacy-findings";
import { prepareWorker, workerUpdate } from "./remediation-update";
import { patchPreview } from "./finding-artifacts";
import { isFindingAction } from "./cli-options";
import { randomUUID } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import * as z from "zod/v4";
import { occurrenceColumns, type FindingOccurrence } from "./finding-page";
import { renderFindings } from "./finding-result";
import { requireFiniteNumbers } from "../helpers/json";
import {
  openWorkbenchDatabase,
  readHistory,
  requireSqliteText,
} from "./database";
import { remediationCheckoutSnapshot } from "./remediation-checkout";
import {
  activeClaim,
  latestAttempt,
  prepareRequest,
  requireOpen,
  updateClaim,
} from "./remediation-requests";
import { remediationStatusError } from "./scan-availability";
import { scanContext } from "./scan-context";
import { stripScanText } from "./scan-text";

const occurrenceId = z.string().transform(stripScanText);
const triage = z.strictObject({
  occurrenceId,
  status: z.enum(["open", "closed"]),
  closeReason: z
    .enum(["already_fixed", "wont_fix", "false_positive"])
    .optional(),
  note: z.string().optional(),
});
const credential = z.strictObject({
  occurrenceId,
  requestId: z.guid().toLowerCase(),
  actionToken: z.guid().toLowerCase(),
});
const action = credential.extend({
  expectedVersion: z.int().positive(),
  action: z.enum(["apply", "verify"]),
});
type Triage = z.infer<typeof triage>;

function closeNote({ status, closeReason, note }: Triage) {
  if (status === "open" && closeReason)
    throw new Error("An open finding cannot keep a close reason.");
  if (status === "closed" && !closeReason)
    throw new Error("Choose why this finding is being closed.");
  const value = stripScanText(note ?? "");
  if ([...value].length > 2400)
    throw new Error("Text value must be no longer than 2400 characters.");
  if (!value && closeReason === "false_positive")
    throw new Error("Explain why this finding is a false positive.");
  if (!value && closeReason === "wont_fix")
    throw new Error("Explain why this finding will not be fixed.");
  return value || null;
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
  if (status === "closed") {
    const current = latestAttempt(database, id);
    if (current && current.pending_action !== null) {
      const active = current.state === "failed" ? activeClaim(current) : true;
      if (active)
        throw new Error(
          "Wait for the pending remediation operation to finish before closing this finding.",
        );
    }
    if (reason === "already_fixed" && current?.state === "verified") {
      const proof = await remediationCheckoutSnapshot(
        database,
        scanId,
        current.base_revision,
        current.applied_content_digest,
      );
      if (!proof) throw new Error("Could not verify the remediation checkout.");
    }
  }
  const decision = { id, status, reason, note, time };
  database
    .prepare(
      `
    INSERT INTO finding_decisions(id,occurrence_id,status,close_reason,note,created_at)
    SELECT :decisionId,:id,:status,:reason,:note,:time WHERE NOT EXISTS (
      SELECT 1 FROM finding_triage WHERE occurrence_id=:id AND status=:status AND close_reason IS :reason AND note IS :note
    )
  `,
    )
    .run({ ...decision, decisionId: randomUUID() });
  database
    .prepare(
      `
    INSERT INTO finding_triage(occurrence_id,status,close_reason,note,updated_at)
    VALUES (:id,:status,:reason,:note,:time) ON CONFLICT(occurrence_id) DO UPDATE SET status=excluded.status,
      close_reason=excluded.close_reason,note=excluded.note,updated_at=excluded.updated_at
  `,
    )
    .run(decision);
}

export async function findingAction(
  path: string,
  command: string,
  payload: unknown,
  pluginRoot?: string,
) {
  if (!isFindingAction(command)) throw new Error("Unknown finding action.");
  const schema =
    command === "set-finding-remediation"
      ? workerUpdate
      : command === "set-finding-triage"
        ? triage
        : command === "request-finding-remediation-action"
          ? action
          : credential;
  const request = schema.parse(payload) as z.infer<
    typeof triage | typeof credential | typeof action | typeof workerUpdate
  >;
  const note = "status" in request ? closeNote(request) : null;
  const id = request.occurrenceId;
  requireSqliteText([id, note]);
  const database = await openWorkbenchDatabase(path);
  try {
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
      } else if (!updateClaim(database, scanId, command, request, time)) {
        throw new Error("Unknown remediation claim action.");
      }

      // Render before commit. A context failure must leave no partial decision.
      const selected = "status" in request || worker ? id : undefined;
      const context =
        "state" in request && request.assignedFinding
          ? renderAssigned(
              database,
              { scanId, ...request },
              request.expectedVersion + 1,
            )
          : await scanContext(database, scanId, selected, pluginRoot)?.();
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
  } finally {
    database.close();
  }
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
      SELECT json_object(${occurrenceColumns}) AS occurrence, a.pending_action AS action,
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
  return { scan: { ...scan, findings } };
}
