import type { FindingIdentity } from "../models";
import type { DatabaseSync } from "node:sqlite";
import { deriveFindingIdentity } from "../contract-values";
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

// A selection of approved scans can span multiple checkouts.
export type FindingScope = ScanFilter | { allowedScanIds: string[] };

// A linked checkout can still have pre-migration fingerprints while offline.
// Normalize only aliases verified by the live scope, before testing whether
// the history of a target identifies a single generation for its unbound rows.
export function indexedScans(filter?: FindingScope) {
  const scope = filter && "clause" in filter ? filter : undefined;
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
  // Restrict the input before inferring a generation for unbound scans.
  // A filter on selected alone would still let excluded history affect it.
  const allowed =
    filter && "allowedScanIds" in filter
      ? [JSON.stringify(filter.allowedScanIds)]
      : [];
  const sql = `WITH recorded AS NOT MATERIALIZED (
    SELECT scans.*, ${generation} AS bound_generation FROM scans
    ${allowed.length ? "WHERE scans.id IN (SELECT value FROM json_each(?))" : ""}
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
  return {
    sql,
    values: [...aliases, ...allowed, ...target, ...(scope?.values ?? [])],
  };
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
  const matches = database.prepare(`
    ${index.sql} SELECT json_array(a.id, b.id) AS pair
    ${matchedOccurrences}
    JOIN selected sa ON sa.id = a.scan_id
    JOIN selected sb ON sb.id = b.scan_id
    WHERE sa.group_key = sb.group_key
      AND (sa.target_id = sb.target_id OR sa.bound_generation = sb.bound_generation)`);
  function* pairs() {
    for (const row of iterateRows(matches, index.values))
      yield JSON.parse(String(row.pair)) as [string, string];
  }
  const generations = new Map<string, string>();
  for (const entry of entries.values())
    if (entry.lead) generations.set(entry.scanId, entry.generation);
  const originals = preservedLeadIds(database, [...generations.keys()]).map(
    (row) => ({ ...row, generation: generations.get(row.scanId)! }),
  );
  const aliases = occurrenceAliases(database, entries, pairs(), originals);
  return (id: string) => JSON.stringify(aliases.root(id));
}

export type SiteIdentity = Pick<
  Occurrence,
  "id" | "scanId" | "finding" | "lead"
> & {
  generation?: string;
};

export function occurrenceAliases(
  database: DatabaseSync,
  entries: ReadonlyMap<string, SiteIdentity>,
  pairs: Iterable<[string, string]>,
  originals: Pick<SiteIdentity, "generation" | "finding">[] = [],
) {
  const aliases = new FindingAliases();
  const identity = (entry: Pick<SiteIdentity, "generation" | "finding">) =>
    JSON.stringify([entry.generation, entry.finding]);
  const identities = new FindingAliases();
  for (const [a, b] of pairs) {
    identities.link(identity(entries.get(a)!), identity(entries.get(b)!));
    aliases.link(a, b);
  }
  // Follow saved identities transitively. A later Standard reviewer may
  // reuse an ID several aliases removed from the original lead.
  const leads = new Set(originals.map((row) => identities.root(identity(row))));
  for (const entry of entries.values())
    if (entry.lead) leads.add(identities.root(identity(entry)));
  const first = new Map<string, string>();
  const callers = new Map<SiteIdentity, string>();
  for (const entry of entries.values()) {
    const id = identity(entry);
    if (leads.has(identities.root(id)))
      callers.set(entry, aliases.root(entry.id));
    else if (first.has(id)) aliases.link(first.get(id)!, entry.id);
    else first.set(id, entry.id);
  }
  if (!callers.size) return aliases;

  // Compare all root controls, ignoring differences in supporting evidence.
  const ids = Array.from(callers.keys(), ({ id }) => id);
  const locations = database.prepare(`
    SELECT json_quote(occurrence_id) AS id,
      json_array(relative_path,start_line,coalesce(end_line,start_line),role) AS site,
      role='root_control' AS control
    FROM finding_locations WHERE occurrence_id IN (SELECT value FROM json_each(?))
    ORDER BY site`);
  const sites = Map.groupBy(
    iterateRows(locations, [JSON.stringify(ids)]),
    (row) => JSON.parse(String(row.id)) as string,
  );
  const inferred = new FindingAliases();
  const bySite = new Map<string, string>();
  for (const [entry, caller] of callers) {
    const rows = sites.get(entry.id) ?? [];
    const controls = rows.filter((row) => row.control);
    const key = JSON.stringify([
      identity(entry),
      (controls.length ? controls : rows).map((row) => row.site),
    ]);
    const prior = bySite.get(key);
    if (prior === undefined) bySite.set(key, caller);
    else inferred.link(prior, caller);
  }
  // Callers can trade lines. Never infer a link that would collapse
  // independent observations in a single scan into one lead history.
  const seen = new Map<string, string>();
  const ambiguous = new Set<string>();
  for (const [entry, caller] of callers) {
    const group = inferred.root(caller);
    const key = JSON.stringify([group, entry.scanId]);
    const prior = seen.get(key);
    if (prior !== undefined && prior !== caller) ambiguous.add(group);
    seen.set(key, caller);
  }
  for (const caller of callers.values()) {
    const group = inferred.root(caller);
    if (!ambiguous.has(group)) aliases.link(group, caller);
  }
  return aliases;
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

export const leadFlag = `CASE WHEN json_valid(s.recipe_json) THEN
        CASE WHEN json_array_length(s.recipe_json, '$.leadSources') AND json_valid(o.details_json)
          THEN json_type(o.details_json, '$.provenance.lead') = 'object'
            OR json_array_length(o.details_json, '$.provenance.corroboratingLeads') > 0
        END
      END`;

// A lead gets a site-specific instance. Standard can still reuse the
// original ID before any comparison connects it to the lead.
export const leadSources = `CASE WHEN json_valid(recipe_json)
  THEN json_array_length(recipe_json, '$.leadSources') END`;

export function preservedLeadIds(
  database: DatabaseSync,
  scanIds: string[],
  peerIds?: Set<string>,
) {
  const originals: { scanId: string; finding: string }[] = [];
  if (!scanIds.length) return originals;
  const selected = "id IN (SELECT value FROM json_each(?))";
  // A preview or pair can omit the lead scan. Only examine peer anchors
  // on these targets. A site-specific instance preserves the anchor.
  const scope = peerIds
    ? `s.target_id IN (SELECT target_id FROM scans WHERE ${selected})
       AND (f.rule_id, f.identity_anchor) IN
         (SELECT rule_id,identity_anchor FROM findings WHERE ${selected})`
    : `s.${selected}`;
  const rows = database.prepare(`
    SELECT json_array(s.id,s.target_id,f.rule_id,f.id,
      json_extract(o.details_json,'$.provenance.preservedIdentity')) AS item
    FROM scans s CROSS JOIN finding_occurrences o ON o.scan_id=s.id
    JOIN findings f ON f.id=o.finding_id
    WHERE ${scope} AND (${leadSources}) AND (${leadFlag})`);
  const values = [JSON.stringify(scanIds)];
  if (peerIds) values.push(JSON.stringify([...peerIds]));
  for (const row of iterateRows(rows, values)) {
    const [scanId, targetId, ruleId, finding, original] = JSON.parse(
      String(row.item),
    ) as [string, string, string, string, FindingIdentity | null];
    // A corroborated Standard finding keeps its ID without a separate lead.
    if (!original?.anchor) {
      originals.push({ scanId, finding });
      continue;
    }
    if (!targetId || !ruleId) continue;
    const { findingId } = deriveFindingIdentity(
      scanId,
      targetId,
      ruleId,
      original,
    );
    originals.push({ scanId, finding: findingId });
  }
  return originals;
}

export function findingGroups(database: DatabaseSync, scope?: FindingScope) {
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

export function openFindingCount(database: DatabaseSync, scope: FindingScope) {
  const index = collectGroups(database, scope, (latest) => ({ latest }));
  let count = 0;
  for (const group of index.groups.values())
    if (index.status(group) === "open") count++;
  return count;
}

function collectGroups<T extends Group>(
  database: DatabaseSync,
  scope: FindingScope | undefined,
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
      'lead',${leadFlag}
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
    if ((scope && "clause" in scope) || entry.recorded === null) continue;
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
