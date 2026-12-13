import type { DatabaseSync } from "node:sqlite";
import { compareCodePoints } from "../helpers/json";
import { iterateRows } from "./sqlite-rows";
import { scanStartKey } from "./scan-summary";

// Only children have a parent, so matching an ID to itself never creates a group.
export class FindingAliases {
  private parents = new Map<string, string>();
  root(id: string) {
    while (this.parents.has(id)) {
      const parent = this.parents.get(id)!;
      const next = this.parents.get(parent) ?? parent;
      this.parents.set(id, next);
      id = next;
    }
    return id;
  }
  link(a: string, b: string) {
    const left = this.root(a),
      right = this.root(b);
    if (left !== right) this.parents.set(right, left);
  }
  groups() {
    const groups = Map.groupBy(this.parents.keys(), (id) => this.root(id));
    for (const [root, group] of groups) {
      group.push(root);
      group.sort(compareCodePoints);
    }
    return [...groups.values()].sort((a, b) => compareCodePoints(a[0], b[0]));
  }
}

export type ScanFilter = { clause: string; values: string[] };

// Infer a legacy scan's group only when every saved generation for its
// target agrees. Filter the original rows first, before inferring aliases.
export function indexedScans(scope?: ScanFilter) {
  return `WITH generations AS (
    SELECT target_id, min(repository_generation) AS generation FROM scans
    WHERE repository_generation IS NOT NULL GROUP BY target_id
    HAVING count(DISTINCT repository_generation) = 1
  ), selected AS (
    SELECT scans.*, coalesce(scans.repository_generation, generations.generation,
      'target:' || scans.target_id) AS group_key
    FROM scans LEFT JOIN generations USING(target_id)
    WHERE ${scope?.clause ?? "1"}
  )`;
}

export const matchedOccurrences = `FROM scan_comparison_matches m
    JOIN finding_occurrences a ON a.id=m.before_occurrence_id AND a.scan_id=m.before_scan_id
    JOIN finding_occurrences b ON b.id=m.after_occurrence_id AND b.scan_id=m.after_scan_id`;

// A comparison may connect different finding IDs through several scans.
// Both endpoints must be in the verified repository generation.
function matchedFindings(database: DatabaseSync, scope?: ScanFilter) {
  const aliases = new FindingAliases();
  const key = (scope: string, id: string) => JSON.stringify([scope, id]);
  const matches = database.prepare(`
    ${indexedScans(scope)} SELECT json_array(sa.group_key, a.finding_id, sb.group_key, b.finding_id) AS pair
    ${matchedOccurrences}
    JOIN selected sa ON sa.id = a.scan_id
    JOIN selected sb ON sb.id = b.scan_id
    WHERE coalesce(sa.repository_generation = sb.repository_generation,sa.target_id = sb.target_id)`);
  for (const row of iterateRows(matches, scope?.values ?? [])) {
    const [before, a, after, b] = JSON.parse(String(row.pair)) as string[];
    aliases.link(key(before, a), key(after, b));
  }
  return (scope: string, id: string) => aliases.root(key(scope, id));
}

type Occurrence = {
  id: string;
  finding: string;
  generation: string;
  recorded: string | null;
  targetId: string;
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
  generations: Set<string>;
};

// The index compares datetime values at microsecond precision. Feedback
// source ranking uses the original timestamps, including finer fractions.
export function microsecondKey(key: string) {
  const [seconds, fraction] = key.split(".");
  return seconds + fraction.slice(0, 6).padEnd(6, "0");
}

export function findingGroups(database: DatabaseSync, scope?: ScanFilter) {
  const times = new Map<string, string>();
  const micros = new Map<string, string>();
  const compare = (a: string, b: string) => {
    const left = micros.get(a)!;
    const right = micros.get(b)!;
    return left === right ? 0 : left < right ? -1 : 1;
  };
  const root = matchedFindings(database, scope);
  const groups = new Map<string, Group>();
  const rows = database.prepare(`
    ${indexedScans(scope)} SELECT json_object('id',o.id,'finding',o.finding_id,'generation',s.group_key,'recorded',s.repository_generation,'targetId',s.target_id,
      'scanId',s.id,'created',o.created_at,'started',s.started_at,'updated',s.updated_at,
      'completed',s.completed_at,'decided',t.updated_at,'reason',t.close_reason,'status',t.status
    ) AS history
    FROM finding_occurrences o JOIN selected s ON s.id = o.scan_id
    LEFT JOIN finding_triage t ON t.occurrence_id = o.id`);
  const entries: Occurrence[] = [];
  const owners = new Map<string, Occurrence>();
  const linked = new Set<string>();
  for (const row of iterateRows(rows, scope?.values ?? [])) {
    const entry = JSON.parse(String(row.history)) as Occurrence;
    entries.push(entry);
    if (scope || entry.recorded === null) continue;
    const key = root(entry.generation, entry.finding);
    const previous = owners.get(key);
    if (
      previous &&
      (previous.targetId !== entry.targetId ||
        previous.recorded !== entry.recorded)
    )
      linked.add(key);
    owners.set(key, entry);
  }
  for (const entry of entries) {
    for (const time of [
      entry.created,
      entry.started,
      entry.updated,
      entry.completed,
      entry.decided,
    ]) {
      if (time === null || times.has(time)) continue;
      const key = scanStartKey(time);
      if (!key) return;
      times.set(time, key);
      micros.set(time, microsecondKey(key));
    }
    // A legacy link cannot carry a decision between different checkouts.
    // A recorded generation can still link worktrees of that checkout.
    const component = root(entry.generation, entry.finding);
    const key = linked.has(component)
      ? JSON.stringify([
          component,
          entry.recorded ?? "target:" + entry.targetId,
        ])
      : component;
    let group = groups.get(key);
    if (!group) {
      group = {
        latest: entry,
        count: 0,
        findingIds: new Set(),
        scans: new Map(),
        generations: new Set(),
      };
      groups.set(key, group);
    }
    group.count++;
    group.generations.add(entry.generation);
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
