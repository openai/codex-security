import type { DatabaseSync } from "node:sqlite";
import { compareCodePoints } from "../helpers/json";
import { iterateRows } from "./sqlite-rows";
import { scanStartKey } from "./scan-summary";

// A comparison may connect different finding IDs through several scans.
// Both endpoints must be in the verified repository generation.
function matchedFindings(database: DatabaseSync, generation?: string) {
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
  const key = (scope: string, id: string) => root(JSON.stringify([scope, id]));
  const matches = database.prepare(`
    SELECT json_array(sa.repository_generation, a.finding_id, b.finding_id) AS pair
    FROM scan_comparison_matches m
    JOIN finding_occurrences a ON a.id = m.before_occurrence_id
    JOIN finding_occurrences b ON b.id = m.after_occurrence_id
    JOIN scans sa ON sa.id = a.scan_id
    JOIN scans sb ON sb.id = b.scan_id
    WHERE sa.repository_generation = sb.repository_generation
    ${generation ? "AND sa.repository_generation = ?" : ""}`);
  for (const row of iterateRows(matches, generation ? [generation] : [])) {
    const [scope, a, b] = JSON.parse(String(row.pair)) as [
      string,
      string,
      string,
    ];
    const left = key(scope, a),
      right = key(scope, b);
    if (left !== right) parents.set(right, left);
  }
  return key;
}

type Occurrence = {
  id: string;
  finding: string;
  severity: string;
  generation: string;
  scanId: string;
  created: string;
  started: string;
  updated: string;
  completed: string | null;
  decided: string | null;
  reason: string | null;
  status: string | null;
};

type Group = {
  latest: Occurrence;
  decision?: Occurrence;
  count: number;
  findingIds: Set<string>;
  scans: Map<string, string>;
};

// The index compares datetime values at microsecond precision. Feedback
// source ranking uses the original timestamps, including finer fractions.
export function microsecondKey(key: string) {
  const [seconds, fraction] = key.split(".");
  return seconds + fraction.slice(0, 6).padEnd(6, "0");
}

export function findingGroups(database: DatabaseSync, generation?: string) {
  const times = new Map<string, string>();
  const micros = new Map<string, string>();
  const compare = (a: string, b: string) => {
    const left = micros.get(a)!;
    const right = micros.get(b)!;
    return left === right ? 0 : left < right ? -1 : 1;
  };
  const root = matchedFindings(database, generation);
  const groups = new Map<string, Group>();
  const rows = database.prepare(`
    SELECT json_object('id',o.id,'finding',o.finding_id,'severity',o.severity,'generation',s.repository_generation,
      'scanId',s.id,'created',o.created_at,'started',s.started_at,'updated',s.updated_at,
      'completed',s.completed_at,'decided',t.updated_at,'reason',t.close_reason,'status',t.status
    ) AS history,
    CASE WHEN json_valid(s.recipe_json) THEN
      CASE WHEN json_array_length(s.recipe_json, '$.leadSources') AND json_valid(o.details_json)
        THEN json_type(o.details_json, '$.provenance.lead') = 'object'
      END
    END AS is_lead
    FROM finding_occurrences o JOIN scans s ON s.id = o.scan_id
    LEFT JOIN finding_triage t ON t.occurrence_id = o.id
    ${generation ? "WHERE s.repository_generation = ?" : ""}`);
  for (const row of iterateRows(rows, generation ? [generation] : [])) {
    // Python splits reused lead IDs by caller before applying comparisons.
    if (row.is_lead) return;
    const entry = JSON.parse(String(row.history)) as Occurrence;
    for (const time of [
      entry.created,
      entry.started,
      entry.updated,
      entry.completed,
      entry.decided,
    ]) {
      if (time === null || times.has(time)) continue;
      const key = scanStartKey(time);
      if (!key || key === "legacy") return;
      times.set(time, key);
      micros.set(time, microsecondKey(key));
    }
    const key = root(entry.generation, entry.finding);
    let group = groups.get(key);
    if (!group) {
      group = {
        latest: entry,
        count: 0,
        findingIds: new Set(),
        scans: new Map(),
      };
      groups.set(key, group);
    }
    group.count++;
    group.findingIds.add(entry.finding);
    group.scans.set(entry.scanId, entry.started);
    const { latest, decision } = group;
    if (
      (compare(entry.created, latest.created) ||
        compareCodePoints(entry.id, latest.id)) > 0
    )
      group.latest = entry;
    // Explicit decisions in unfinished scans apply to the whole component.
    if (
      entry.decided !== null &&
      (!decision ||
        (compare(entry.decided, decision.decided!) ||
          compareCodePoints(entry.id, decision.id)) > 0)
    )
      group.decision = entry;
  }
  function status({ decision, latest }: Group) {
    if (
      decision?.reason === "already_fixed" &&
      compare(latest.created, decision.decided!) > 0
    )
      return "open";
    return decision?.status ?? "open";
  }
  return { root, groups, times, compare, status };
}
