import { iterateRows } from "./sqlite-rows";
import type { DatabaseSync } from "node:sqlite";
import { parseJson } from "../helpers/json";
import { truncateUtf8 } from "../helpers/source-preview";
import { databaseEncoding, readHistory } from "./database";
import { repositoryScope } from "./repository-scope";
import { findingGroups } from "./finding-groups";
import { resolveScanId } from "./scan-thread";

// Rank every eligible occurrence before filtering. A newer, unreviewed
// occurrence can displace an older dismissal of the same finding.
const sources = `
  WITH ranked AS (
    SELECT o.id, o.finding_id, s.id AS scan_id, l.id AS location_id,
      feedback_time(COALESCE(t.updated_at, s.completed_at)) AS updated,
      feedback_time(s.completed_at) AS completed,
      ROW_NUMBER() OVER (
        PARTITION BY o.finding_id
        ORDER BY feedback_time(COALESCE(t.updated_at, s.completed_at)) DESC,
          feedback_time(s.completed_at) DESC, s.id DESC, o.id DESC
      ) AS rank
    FROM finding_occurrences o
    JOIN scans s ON s.id = o.scan_id
    LEFT JOIN finding_triage t ON t.occurrence_id = o.id
    JOIN finding_locations l ON l.id = (
      SELECT id FROM finding_locations WHERE occurrence_id = o.id
      ORDER BY CASE WHEN role = 'root_control' THEN 0 ELSE 1 END, sort_order
      LIMIT 1
    )
    WHERE s.repository_generation = ? AND s.id != ? AND s.status = 'complete'
  )
  SELECT json_object(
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
    AND trim(t.note) != ''
  ORDER BY r.updated DESC, r.completed DESC, r.scan_id DESC, r.finding_id DESC`;

type Preview = {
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

function reviewedFeedback(
  database: DatabaseSync,
  generation: string,
  scanId: string,
  targetId: string,
) {
  const index = findingGroups(database, generation);
  if (!index) return { requiresPython: true };
  const { root, groups, times } = index;
  if (
    ![...groups.values()].some(
      (group) => group.decision?.reason === "false_positive",
    )
  )
    return { scanId, targetId, falsePositives: [] };
  database.function(
    "feedback_time",
    { deterministic: true },
    (value) => times.get(String(value)) ?? null,
  );
  const falsePositives = [];
  for (const row of iterateRows(database.prepare(sources), [
    generation,
    scanId,
  ])) {
    // SQLite JSON quoting preserves text after embedded NULs on Node 22.
    const {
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
    const group = root(generation, source.findingId);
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
  if (process.platform !== "linux") return { requiresPython: true };
  return readHistory(path, true, (database) => {
    // Admission-based histories use a different decision order.
    if (
      database
        .prepare("SELECT 1 FROM sqlite_schema WHERE name = 'scan_admissions'")
        .get()
    )
      return { requiresPython: true };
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
    // With no saved decisions, no target or linked worktree can contribute
    // an example. This also covers the first scan of a non-Git directory.
    if (
      row.current &&
      !database.prepare("SELECT 1 FROM finding_triage LIMIT 1").get()
    )
      return { scanId, targetId, falsePositives: [] };
    if (!row.current || !generation) return { requiresPython: true };
    const decoder = new TextDecoder(databaseEncoding(database), {
      fatal: true,
      ignoreBOM: true,
    });
    const scope = repositoryScope(database, targetPath, decoder);
    if (scope?.generation !== generation) return { requiresPython: true };
    return reviewedFeedback(database, generation, scanId, targetId);
  });
}
