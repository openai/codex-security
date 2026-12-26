import type { DatabaseSync } from "node:sqlite";
import { parseJson } from "../helpers/json";
import { truncateUtf8 } from "../helpers/source-preview";
import {
  locationLimit,
  previewPath,
  previewSummary,
  previewTitle,
} from "./finding-text";
import { isRecord } from "../record";
import { artifactPaths, noPatch, patchPreview } from "./finding-artifacts";
import type { FindingOccurrence } from "./finding-page";
import { boundedFindingDetails } from "./finding-preview";
import { findingRelations } from "./finding-relations";
import { sourceForScan, type Location } from "./scan-source";

function level(details: unknown, value: string) {
  return {
    ...(isRecord(details) ? details : {}),
    level: truncateUtf8(value, 128),
  };
}

export { locationLimit };

export function previewLocations(
  source: NonNullable<ReturnType<typeof sourceForScan>>,
  sites: Location[],
) {
  const locations = [];
  const citations: Location[] = [];
  for (const location of sites) {
    const path = previewPath(location.path);
    if (path === location.path) citations.push(location);
    const absolute = source.absolutePath(location.path);
    locations.push({
      ...location,
      path,
      role: location.role === null ? null : truncateUtf8(location.role, 128),
      ...(absolute === undefined
        ? {}
        : { absolutePath: truncateUtf8(absolute, 4096) }),
    });
  }
  return { locations, sourceExcerpt: source.excerpt(citations) };
}

export function renderFindings(
  database: DatabaseSync,
  scanId: string,
  rows: FindingOccurrence[],
  assignedAction?: string | null,
) {
  if (!rows.length) return [];
  const scan = database
    .prepare(
      "SELECT json_array(started_at,scan_dir) AS data FROM scans WHERE id=?",
    )
    .get(scanId)!;
  const [startedAt, scanDir] = JSON.parse(String(scan.data)) as [
    string,
    string,
  ];
  const occurrenceIds = rows.map((row) => row.id);
  const related =
    assignedAction !== undefined
      ? undefined
      : findingRelations(database, scanId, startedAt, occurrenceIds);
  if (!related && assignedAction === undefined) return;
  const source = sourceForScan(database, scanId);
  if (!source) return;

  // Each subquery returns one value per page entry. Joining locations to
  // remediation history would duplicate rows before applying the limits.
  const page = database
    .prepare(
      `
    SELECT
      (SELECT json_group_array(json_object('path',relative_path,'role',role,'startLine',start_line,'endLine',end_line))
       FROM (SELECT relative_path,role,start_line,end_line
             FROM finding_locations WHERE occurrence_id=page.value
             ORDER BY CASE WHEN role='root_control' THEN 0 ELSE 1 END, sort_order LIMIT ${locationLimit})) AS sites,
      (SELECT json_patch(json_object('status',status,'closeReason',close_reason,'note',note,'updatedAt',updated_at),
                          json_object('fixedRevision',fixed_revision))
       FROM finding_triage WHERE occurrence_id=page.value) AS decision,
      (SELECT json_object('requestId',request_id,'state',state,'version',version,
         'baseRevision',base_revision,'pendingAction',pending_action,
         'actionClaimedAt',pending_action_claimed_at,'actionClaimToken',pending_action_claim_token,
         'actionDeliveredAt',pending_action_delivered_at,'patchPath',patch_path,
         'patchDigest',patch_digest,'summary',summary,'verificationSummary',verification_summary,
         'updatedAt',updated_at)
       FROM finding_remediation_attempts WHERE occurrence_id=page.value
       ORDER BY created_at DESC, rowid DESC LIMIT 1) AS attempt
    FROM json_each(?) page ORDER BY page.key`,
    )
    .all(JSON.stringify(occurrenceIds));

  const findings = [];
  for (const [index, row] of rows.entries()) {
    const { sites, decision, attempt } = page[index];
    const details = boundedFindingDetails(
      row.details_json,
      assignedAction === "generate" || assignedAction === "verify",
    );
    const { locations, sourceExcerpt } = previewLocations(
      source,
      parseJson(String(sites)) as Location[],
    );
    let remediationState: Record<string, unknown> = { state: "idle" };
    if (attempt) {
      const saved = parseJson(String(attempt)) as {
        patchPath: string | null;
        patchDigest: string | null;
      };
      const preview = patchPreview(scanDir, saved.patchPath, saved.patchDigest);
      remediationState = { ...saved, ...(preview ?? noPatch) };
    }
    findings.push({
      ...details,
      confidence: level(details.confidence, row.confidence),
      createdAt: row.created_at,
      findingId: row.finding_id,
      locations,
      occurrenceId: row.id,
      remediationState,
      remediation: truncateUtf8(row.remediation, 2000),
      severity: level(details.severity, row.severity),
      summary: previewSummary(row.summary),
      title: previewTitle(row.title),
      triage: decision ? parseJson(String(decision)) : { status: "open" },
      ...related?.get(row.id),
      ...(sourceExcerpt ? { sourceExcerpt } : {}),
      artifactPaths: artifactPaths(scanDir, details) ?? [],
    });
  }
  return findings;
}
