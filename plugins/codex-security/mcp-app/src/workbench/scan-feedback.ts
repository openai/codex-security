import type { DatabaseSync } from "node:sqlite";
import { compareCodePoints, parseJson } from "../helpers/json";
import { truncateUtf8 } from "../helpers/source-preview";
import { databaseEncoding, readHistory } from "./database";
import { repositoryScope } from "./repository-scope";
import { scanStartKey } from "./scan-summary";
import { resolveScanId } from "./scan-thread";

// A comparison may connect different finding IDs through several scans.
// Both endpoints must be in the verified repository generation.
function matchedFindings(database: DatabaseSync, generation: string) {
  const parents = new Map<string, string>();
  function root(id: string): string {
    while (parents.has(id)) {
      const parent = parents.get(id)!;
      const next = parents.get(parent) ?? parent;
      parents.set(id, next);
      id = next;
    }
    return id;
  }
  const matches = database.prepare(`
    SELECT json_array(a.finding_id, b.finding_id) AS pair
    FROM scan_comparison_matches m
    JOIN finding_occurrences a ON a.id = m.before_occurrence_id
    JOIN finding_occurrences b ON b.id = m.after_occurrence_id
    JOIN scans sa ON sa.id = a.scan_id
    JOIN scans sb ON sb.id = b.scan_id
    WHERE sa.repository_generation = ? AND sb.repository_generation = ?`);
  for (const row of matches.iterate(generation, generation)) {
    const [a, b] = JSON.parse(String(row.pair)) as [string, string];
    const left = root(a),
      right = root(b);
    if (left !== right) parents.set(right, left);
  }
  return root;
}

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

type Decision = { time: string; id: string; dismissed: boolean };

function reviewedFeedback(
  database: DatabaseSync,
  generation: string,
  scanId: string,
  targetId: string,
) {
  const root = matchedFindings(database, generation);
  const decisions = new Map<string, Decision>();
  const times = new Map<string, string>();
  // Like Python's finding index, include explicit decisions from the current
  // scan and unfinished scans. A reopen on any linked ID vetoes the preview.
  const rows = database.prepare(`
    SELECT json_array(o.id, o.finding_id, t.updated_at, s.completed_at,
      o.created_at, s.started_at, s.updated_at) AS history,
      t.status = 'closed' AND t.close_reason = 'false_positive' AS dismissed
    FROM finding_occurrences o JOIN scans s ON s.id = o.scan_id
    LEFT JOIN finding_triage t ON t.occurrence_id = o.id
    WHERE s.repository_generation = ?`);
  for (const row of rows.iterate(generation)) {
    const [id, finding, updated, ...timestamps] = JSON.parse(
      String(row.history),
    ) as [string, string, string | null, ...(string | null)[]];
    // The index also parses occurrence and scan timestamps. Let Python handle
    // invalid or legacy values even when the row cannot supply a preview.
    for (const timestamp of [updated, ...timestamps]) {
      if (timestamp === null || times.has(timestamp)) continue;
      const key = scanStartKey(timestamp);
      if (!key || key === "legacy") return { requiresPython: true };
      times.set(timestamp, key);
    }
    if (updated === null) continue;
    const group = root(finding);
    // Python datetime compares decisions to microseconds. Source ordering
    // below uses the entire fraction, including sub-nanosecond digits.
    const [seconds, fraction] = times.get(updated)!.split(".");
    const time = seconds + fraction.slice(0, 6).padEnd(6, "0");
    const previous = decisions.get(group);
    if (
      !previous ||
      time > previous.time ||
      (time === previous.time && compareCodePoints(id, previous.id) > 0)
    )
      decisions.set(group, { time, id, dismissed: Boolean(row.dismissed) });
  }

  if (!decisions.size) return { scanId, targetId, falsePositives: [] };
  database.function(
    "feedback_time",
    { deterministic: true },
    (value) => times.get(String(value)) ?? null,
  );
  const falsePositives = [];
  for (const row of database.prepare(sources).iterate(generation, scanId)) {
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
    const group = root(source.findingId);
    if (!decisions.get(group)?.dismissed) continue;
    decisions.delete(group);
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
