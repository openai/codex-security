import type { DatabaseSync } from "node:sqlite";
import { parseJson } from "../helpers/json";
import { truncateUtf8 } from "../helpers/source-preview";
import { isRecord } from "../record";
import { artifactPaths, patchPreview } from "./finding-artifacts";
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

export const locationLimit = 8;

export function previewLocations(
  source: NonNullable<ReturnType<typeof sourceForScan>>,
  sites: Location[],
) {
  const locations = [];
  const citations: Location[] = [];
  for (const location of sites) {
    const path = truncateUtf8(location.path, 2048);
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
  const sourceExcerpt = source.excerpt(citations);
  if (sourceExcerpt === undefined) return;
  return { locations, sourceExcerpt };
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
  const related =
    assignedAction !== undefined
      ? undefined
      : findingRelations(
          database,
          scanId,
          startedAt,
          rows.map((row) => row.id),
        );
  if (!related && assignedAction === undefined) return;
  const source = sourceForScan(database, scanId);
  if (!source) return;

  const sites = database.prepare(`
    SELECT json_object('path',relative_path,'role',role,'startLine',start_line,'endLine',end_line) AS location
    FROM finding_locations WHERE occurrence_id=?
    ORDER BY CASE WHEN role='root_control' THEN 0 ELSE 1 END, sort_order LIMIT ${locationLimit}`);
  const triage = database.prepare(`
    SELECT json_object('status',status,'closeReason',close_reason,'note',note,'updatedAt',updated_at) AS decision
    FROM finding_triage WHERE occurrence_id=?`);
  const remediation = database.prepare(`
    SELECT json_object('requestId',request_id,'state',state,'version',version,
      'baseRevision',base_revision,'pendingAction',pending_action,
      'actionClaimedAt',pending_action_claimed_at,'actionClaimToken',pending_action_claim_token,
      'actionDeliveredAt',pending_action_delivered_at,'patchPath',patch_path,
      'patchDigest',patch_digest,'summary',summary,'verificationSummary',verification_summary,
      'updatedAt',updated_at) AS attempt
    FROM finding_remediation_attempts WHERE occurrence_id=?
    ORDER BY created_at DESC, rowid DESC LIMIT 1`);

  const findings = [];
  for (const row of rows) {
    const details = boundedFindingDetails(
      row.details_json,
      assignedAction === "generate" || assignedAction === "verify",
    );
    const preview = previewLocations(
      source,
      sites
        .all(row.id)
        .map((site) => parseJson(String(site.location)) as Location),
    );
    if (!preview) return;
    const { locations, sourceExcerpt } = preview;
    const paths = artifactPaths(scanDir, details);
    if (!paths) return;
    const decision = triage.get(row.id);
    const attempt = remediation.get(row.id);
    let remediationState: Record<string, unknown> = { state: "idle" };
    if (attempt) {
      const saved = parseJson(String(attempt.attempt)) as {
        patchPath: string | null;
        patchDigest: string | null;
      };
      const preview = patchPreview(scanDir, saved.patchPath, saved.patchDigest);
      if (!preview) return;
      remediationState = { ...saved, ...preview };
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
      summary: truncateUtf8(row.summary, 2000),
      title: truncateUtf8(row.title, 512),
      triage: decision
        ? parseJson(String(decision.decision))
        : { status: "open" },
      ...related?.get(row.id),
      ...(sourceExcerpt ? { sourceExcerpt } : {}),
      artifactPaths: paths,
    });
  }
  return findings;
}
