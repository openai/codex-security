import type { DatabaseSync } from "node:sqlite";
import { hasRequiredFindingText } from "../contract-values";
import { parseJson } from "../helpers/json";
import { truncateUtf8 } from "../helpers/source-preview";
import { iterateRows } from "./sqlite-rows";
import {
  databaseDecoder,
  readHistory,
  requireSupportedHistory,
} from "./database";
import {
  matchesGeneration,
  repositoryScope,
  scanFilter,
} from "./repository-scope";
import { decisionGroups, indexedScans } from "./finding-groups";
import { resolveScanId } from "./scan-thread";

// Rank every eligible occurrence before filtering. A newer, unreviewed
// occurrence can displace an older dismissal of the same finding.
const sources = (scans: string) => `
  ${scans}, ranked AS (
    SELECT o.id, o.finding_id, s.id AS scan_id, l.id AS location_id,
      feedback_time(COALESCE(t.updated_at, s.completed_at)) AS updated,
      feedback_time(s.completed_at) AS completed,
      ROW_NUMBER() OVER (
        PARTITION BY o.finding_id, feedback_group(json_quote(o.id))
        ORDER BY feedback_time(COALESCE(t.updated_at, s.completed_at)) DESC,
          feedback_time(s.completed_at) DESC, s.id DESC, o.id DESC
      ) AS rank
    FROM finding_occurrences o
    JOIN selected s ON s.id = o.scan_id
    LEFT JOIN finding_triage t ON t.occurrence_id = o.id
    JOIN finding_locations l ON l.id = (
      SELECT id FROM finding_locations WHERE occurrence_id = o.id
      ORDER BY CASE WHEN role = 'root_control' THEN 0 ELSE 1 END, sort_order
      LIMIT 1
    )
    WHERE s.id != ? AND s.status = 'complete'
  )
  SELECT json_object('occurrenceId',r.id,
    'findingId', f.id, 'fingerprint', f.fingerprint, 'ruleId', f.rule_id,
    'anchor', f.identity_anchor, 'instance', f.identity_instance,
    'title', o.title, 'summary', o.summary, 'reason', t.note,
    'sourceScanId', r.scan_id, 'updatedAt', t.updated_at,
    'path', l.relative_path, 'startLine', l.start_line, 'endLine', l.end_line, 'role', l.role
  ) AS preview
  FROM ranked r
  JOIN finding_occurrences o ON o.id = r.id
  JOIN findings f ON f.id = r.finding_id
  JOIN finding_triage t ON t.occurrence_id = r.id
  JOIN finding_locations l ON l.id = r.location_id
  WHERE r.rank = 1 AND t.status = 'closed' AND t.close_reason = 'false_positive'
  ORDER BY r.updated DESC, r.completed DESC, r.scan_id DESC, r.finding_id DESC`;

type Preview = {
  occurrenceId: string;
  findingId: string;
  fingerprint: string;
  ruleId: string;
  anchor: string;
  instance: string | null;
  title: string;
  summary: string;
  reason: string;
  sourceScanId: string;
  updatedAt: string;
  path: string;
  startLine: number | bigint;
  endLine: number | bigint;
  role: string | null;
};

export function reviewedFeedback(
  database: DatabaseSync,
  generation: string | null,
  scanId: string,
  targetId: string,
  aliases?: Set<string>,
) {
  const scope = { ...scanFilter(generation, targetId, aliases), targetId };
  const dismissal = database.prepare(`
    SELECT 1 FROM finding_triage t
    JOIN finding_occurrences o ON o.id=t.occurrence_id
    JOIN scans ON scans.id=o.scan_id
    WHERE t.close_reason='false_positive' AND ${scope.clause} LIMIT 1`);
  const empty = { scanId, targetId, falsePositives: [] };
  if (!dismissal.get(...scope.values)) return empty;
  const { root, groups, times } = decisionGroups(database, scope);
  if (
    ![...groups.values()].some(
      (group) => group.decision?.reason === "false_positive",
    )
  )
    return empty;
  database.function(
    "feedback_time",
    { deterministic: true },
    (value) => times.get(String(value)) ?? null,
  );
  database.function("feedback_group", { deterministic: true }, (id) =>
    root(JSON.parse(String(id))),
  );
  const falsePositives = [];
  const scans = indexedScans(scope);
  for (const row of iterateRows(database.prepare(sources(scans.sql)), [
    ...scans.values,
    scanId,
  ])) {
    // SQLite JSON quoting preserves text after embedded NULs on Node 22.
    const {
      occurrenceId,
      anchor,
      instance,
      title,
      summary,
      path,
      role,
      startLine,
      endLine,
      ...source
    } = parseJson(String(row.preview)) as Preview;
    if (!hasRequiredFindingText(source.reason)) continue;
    const group = root(occurrenceId);
    const decision = groups.get(group)?.decision;
    if (decision?.status !== "closed" || decision.reason !== "false_positive")
      continue;
    groups.delete(group);
    falsePositives.push({
      ...source,
      identity: { anchor, ...(instance === null ? {} : { instance }) },
      title: truncateUtf8(title, 512),
      summary: truncateUtf8(summary, 2000),
      locations: [
        {
          path: truncateUtf8(path, 2048),
          startLine,
          endLine,
          ...(role === null ? {} : { role }),
        },
      ],
    });
  }
  return { scanId, targetId, falsePositives };
}

export function scanFeedback(path: string, requested: string) {
  return readHistory(path, (database) => {
    requireSupportedHistory(database);
    const scanId = resolveScanId(database, requested);
    const row = database
      .prepare(
        `
      SELECT json_array(s.target_id, s.target_path, s.repository_generation) AS scan,
        s.target_path = t.current_path AS current
      FROM scans s LEFT JOIN security_targets t ON t.id = s.target_id
      WHERE s.id = ?`,
      )
      .get(scanId);
    if (!row) throw new Error("Codex Security scan not found.");
    const [targetId, targetPath, generation] = JSON.parse(String(row.scan)) as [
      string,
      string,
      string | null,
    ];
    const empty = { scanId, targetId, falsePositives: [] };
    if (
      !row.current ||
      !database.prepare("SELECT 1 FROM finding_triage LIMIT 1").get()
    )
      return empty;
    const scope = repositoryScope(
      database,
      targetPath,
      databaseDecoder(database),
    );
    if (
      !scope ||
      (generation
        ? !matchesGeneration(scope, generation)
        : scope.targetId !== targetId)
    )
      return empty;
    return reviewedFeedback(
      database,
      generation ? (scope.generation ?? generation) : null,
      scanId,
      targetId,
      scope.aliases,
    );
  });
}
