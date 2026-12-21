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

type ScanFilter = {
  clause: string;
  values: string[];
  targetId?: string;
  generation?: string;
  aliases?: Set<string>;
};

// A linked checkout can still have pre-migration fingerprints while offline.
// Normalize only aliases verified by the live scope, before testing whether
// the history of a target identifies a single generation for its unbound rows.
export function indexedScans(scope?: ScanFilter) {
  const aliases =
    scope?.generation && scope.aliases?.size
      ? [JSON.stringify([...scope.aliases]), scope.generation]
      : [];
  const generation = aliases.length
    ? "CASE WHEN repository_generation IN (SELECT value FROM json_each(?)) THEN ? ELSE repository_generation END"
    : "repository_generation";
  // Only the requested target can contribute unbound scans. Check all of
  // its generations for uniqueness, even those outside the selected scope.
  const target = scope?.targetId === undefined ? [] : [scope.targetId];
  const sql = `WITH recorded AS NOT MATERIALIZED (
    SELECT scans.*, ${generation} AS bound_generation FROM scans
  ), generations AS (
    SELECT target_id, min(bound_generation) AS generation FROM recorded
    WHERE bound_generation IS NOT NULL ${target.length ? "AND target_id = ?" : ""}
    GROUP BY target_id
    HAVING count(DISTINCT bound_generation) = 1
  ), selected AS (
    SELECT scans.*, coalesce(scans.bound_generation,
      (SELECT generation FROM generations WHERE target_id = scans.target_id),
      'target:' || scans.target_id) AS group_key
    FROM recorded scans
    WHERE ${scope?.clause ?? "1"}
  )`;
  return { sql, values: [...aliases, ...target, ...(scope?.values ?? [])] };
}

export const matchedOccurrences = `FROM scan_comparison_matches m
    JOIN finding_occurrences a ON a.id=m.before_occurrence_id AND a.scan_id=m.before_scan_id
    JOIN finding_occurrences b ON b.id=m.after_occurrence_id AND b.scan_id=m.after_scan_id`;

// A comparison may connect different finding IDs through several scans.
// Require the same resolved group even on one target. A legacy scan has
// no reliable generation when that target has been replaced. Cross-target
// links also require explicit generations on both sides.
function matchedFindings(
  database: DatabaseSync,
  entries: Map<string, Occurrence>,
  index: ReturnType<typeof indexedScans>,
) {
  const aliases = new FindingAliases();
  const identity = (entry: Occurrence) =>
    JSON.stringify([entry.generation, entry.finding]);
  const siteSensitive = new Set<string>();
  for (const entry of entries.values())
    if (entry.lead) siteSensitive.add(identity(entry));
  const matches = database.prepare(`
    ${index.sql} SELECT json_array(a.id, b.id) AS pair
    ${matchedOccurrences}
    JOIN selected sa ON sa.id = a.scan_id
    JOIN selected sb ON sb.id = b.scan_id
    WHERE sa.group_key = sb.group_key
      AND (sa.target_id = sb.target_id OR sa.bound_generation = sb.bound_generation)`);
  for (const row of iterateRows(matches, index.values)) {
    const [a, b] = JSON.parse(String(row.pair)) as string[];
    const before = entries.get(a)!;
    const after = entries.get(b)!;
    if (before.lead || after.lead) {
      siteSensitive.add(identity(before));
      siteSensitive.add(identity(after));
    }
    aliases.link(a, b);
  }
  // A lead and a Standard finding can reuse an ID for different callers.
  // Only infer links by ID across those scans when the primary sites agree.
  const location = database.prepare(`
    SELECT json_array(relative_path, start_line) AS site FROM finding_locations
    WHERE occurrence_id=? ORDER BY CASE WHEN role='root_control' THEN 0 ELSE 1 END, sort_order LIMIT 1`);
  const first = new Map<string, string>();
  for (const entry of entries.values()) {
    const id = identity(entry);
    const key = siteSensitive.has(id)
      ? JSON.stringify([
          entry.generation,
          entry.finding,
          location.get(entry.id)?.site,
        ])
      : id;
    const prior = first.get(key);
    if (prior === undefined) first.set(key, entry.id);
    else aliases.link(prior, entry.id);
  }
  return (id: string) => JSON.stringify(aliases.root(id));
}

type Occurrence = {
  id: string;
  finding: string;
  lead: number | null;
  severity: string;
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
};

export function findingGroups(database: DatabaseSync, scope?: ScanFilter) {
  return collectGroups(
    database,
    scope,
    (latest) => ({
      latest,
      count: 0,
      findingIds: new Set<string>(),
      scans: new Map<string, string>(),
    }),
    (group, entry) => {
      group.count++;
      group.findingIds.add(entry.finding);
      group.scans.set(entry.scanId, entry.started);
    },
  );
}

export function openFindingCount(database: DatabaseSync, scope: ScanFilter) {
  const index = collectGroups(database, scope, (latest) => ({ latest }));
  let count = 0;
  for (const group of index.groups.values())
    if (index.status(group) === "open") count++;
  return count;
}

function collectGroups<T extends Group>(
  database: DatabaseSync,
  scope: ScanFilter | undefined,
  create: (latest: Occurrence) => T,
  include?: (group: T, entry: Occurrence) => void,
) {
  const index = indexedScans(scope);
  const times = new Map<string, string>();
  const compare = (a: string, b: string) => {
    const left = times.get(a)!;
    const right = times.get(b)!;
    return left === right ? 0 : left < right ? -1 : 1;
  };
  const groups = new Map<string, T & Group>();
  const rows = database.prepare(`
    ${index.sql} SELECT json_object('id',o.id,'finding',o.finding_id,'severity',o.severity,'generation',s.group_key,'recorded',s.bound_generation,'targetId',s.target_id,
      'scanId',s.id,'created',o.created_at,'started',s.started_at,'updated',s.updated_at,
      'completed',s.completed_at,'decided',t.updated_at,'reason',t.close_reason,'status',t.status,
      'lead',CASE WHEN json_valid(s.recipe_json) THEN
        CASE WHEN json_array_length(s.recipe_json, '$.leadSources') AND json_valid(o.details_json)
          THEN json_type(o.details_json, '$.provenance.lead') = 'object'
        END
      END
    ) AS history
    FROM finding_occurrences o JOIN selected s ON s.id = o.scan_id
    LEFT JOIN finding_triage t ON t.occurrence_id = o.id`);
  const entries = new Map<string, Occurrence>();
  for (const row of iterateRows(rows, index.values)) {
    const entry = JSON.parse(String(row.history)) as Occurrence;
    entries.set(entry.id, entry);
  }
  const root = matchedFindings(database, entries, index);
  const targets = new Map<string, string>();
  const linked = new Set<string>();
  for (const entry of entries.values()) {
    if (scope || entry.recorded === null) continue;
    const key = root(entry.id);
    if (targets.has(key) && targets.get(key) !== entry.targetId)
      linked.add(key);
    targets.set(key, entry.targetId);
  }
  for (const entry of entries.values()) {
    for (const time of [
      entry.created,
      entry.started,
      entry.updated,
      entry.completed,
      entry.decided,
    ]) {
      if (time === null || times.has(time)) continue;
      const key = scanStartKey(time);
      if (!key) throw new Error("Could not order saved finding decisions.");
      times.set(time, key);
    }
    // A legacy link cannot carry a decision between different checkouts.
    // A recorded generation can still link worktrees of that checkout.
    const component = root(entry.id);
    const key = linked.has(component)
      ? JSON.stringify([
          component,
          entry.recorded ?? "target:" + entry.targetId,
        ])
      : component;
    let group = groups.get(key);
    if (!group) {
      group = create(entry);
      groups.set(key, group);
    }
    include?.(group, entry);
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
