import { confirmedOccurrences } from "./comparison-history";
import { leadFlag, preservedLeadIds } from "./finding-groups";
import { iterateRows } from "./sqlite-rows";
import type { DatabaseSync } from "node:sqlite";
import { compareCodePoints } from "../helpers/json";
import { scanStartKey } from "./scan-summary";

type Link = {
  scanId: string;
  occurrenceId: string;
  findingId: string;
  title: string;
  reason: string;
};

type Relations = {
  matches?: Link[];
  knownSince?: string;
  knownScanIds?: string[];
  related?: Link[];
};

// SQLite JSON quoting also preserves text after NULs on Node 22.
const linkFields =
  "'scanId', o.scan_id, 'occurrenceId', o.id, 'findingId', o.finding_id, 'title', o.title";

// Stable IDs already encode target identity. Follow only the selected
// components, including recurrences that supplied links in other scans.
// UNION visits each (selected occurrence, finding ID) once, even in cycles.
const indexedPage = `
  SELECT o.id, o.finding_id FROM json_each(?) page
  CROSS JOIN finding_occurrences o ON o.id = page.value AND o.scan_id = ?`;
const proposedPage = `
  SELECT page.key, page.value FROM json_each(?) page
  WHERE EXISTS (SELECT 1 FROM finding_occurrences o WHERE o.finding_id=page.value)`;
const linked = (seed: string) => `
  WITH RECURSIVE component(selected, finding) AS (
    ${seed}
    UNION
    SELECT c.selected,
      CASE WHEN (m.before_occurrence_id = src.id AND m.before_scan_id = src.scan_id AND m.after_scan_id = dst.scan_id)
             OR (m.after_occurrence_id = src.id AND m.after_scan_id = src.scan_id AND m.before_scan_id = dst.scan_id)
           THEN dst.finding_id END
    FROM component c
    CROSS JOIN finding_occurrences src ON src.finding_id = c.finding
    CROSS JOIN scan_comparison_matches m ON m.before_occurrence_id = src.id OR m.after_occurrence_id = src.id
    CROSS JOIN finding_occurrences dst ON dst.id =
      CASE WHEN m.before_occurrence_id = src.id THEN m.after_occurrence_id ELSE m.before_occurrence_id END
  )
  SELECT json_array(c.selected, s.started_at, json_object(${linkFields}, 'reason', COALESCE(direct.reason, ?)), ${leadFlag}) AS item
  FROM component c
  LEFT JOIN finding_occurrences o ON o.finding_id = c.finding
  LEFT JOIN scans s ON s.id = o.scan_id
  LEFT JOIN scan_comparison_matches direct ON
    (direct.before_occurrence_id = c.selected AND direct.after_occurrence_id = o.id) OR
    (direct.after_occurrence_id = c.selected AND direct.before_occurrence_id = o.id)`;

// Orient suggestions towards the requested scan. Validate the other
// occurrence's owner before returning its title, and retain saved pair order.
const related = `
  WITH pairs AS (
    SELECT c.before_scan_id, c.after_scan_id, p.key,
      CASE WHEN c.before_scan_id = $scan THEN c.after_scan_id ELSE c.before_scan_id END AS other_scan,
      json_extract(p.value, CASE WHEN c.before_scan_id = $scan THEN '$.beforeOccurrenceId' ELSE '$.afterOccurrenceId' END) AS selected,
      json_extract(p.value, CASE WHEN c.before_scan_id = $scan THEN '$.afterOccurrenceId' ELSE '$.beforeOccurrenceId' END) AS other,
      json_extract(p.value, '$.reason') AS reason
    FROM scan_comparisons c CROSS JOIN json_each(c.result_json, '$.related') p
    WHERE c.before_scan_id = $scan OR c.after_scan_id = $scan
  )
  SELECT json_array(selected, json_object(${linkFields}, 'reason', reason)) AS item
  FROM pairs CROSS JOIN finding_occurrences o ON o.id = other AND o.scan_id = other_scan
  WHERE selected IN (SELECT value FROM json_each($ids))
  ORDER BY before_scan_id, after_scan_id, key`;

export const sharedReason =
  "The findings share a stable identity or a previously confirmed link.";

export function findingRelations(
  database: DatabaseSync,
  scanId: string,
  startedAt: string,
  page: string[] | Record<string, string>,
): Map<string, Relations> | undefined {
  const proposed = !Array.isArray(page);
  const occurrenceIds = proposed ? Object.keys(page) : page;
  const result = new Map<string, Relations>();
  if (!occurrenceIds.length) return result;
  const ids = JSON.stringify(occurrenceIds);
  const groups = new Map(
    occurrenceIds.map((id) => [id, new Map<string, Link>()]),
  );
  const starts = new Map<string, { timestamp: string; key: string }>();
  // Before indexing there is no occurrence to seed the traversal. Walk
  // the same confirmed links from each prospective stable finding ID.
  const start = scanStartKey(startedAt);
  if (!start) return;
  starts.set(scanId, { timestamp: startedAt, key: start });
  const rows = proposed
    ? iterateRows(database.prepare(linked(proposedPage)), [
        JSON.stringify(page),
        sharedReason,
      ])
    : iterateRows(database.prepare(linked(indexedPage)), [
        ids,
        scanId,
        sharedReason,
      ]);
  const peers = new Set<string>();
  let lead = false;
  for (const row of rows) {
    const [selected, timestamp, link, isLead] = JSON.parse(
      String(row.item),
    ) as [string, string | null, Link, number | null];
    if (isLead) lead = true;
    peers.add(link.findingId);
    const owner = link.scanId;
    // A NULL timestamp also signals a link with inconsistent scan ownership.
    if (timestamp === null || (owner === scanId && timestamp !== startedAt))
      return;
    if (!starts.has(owner)) {
      const key = scanStartKey(timestamp);
      if (!key) return;
      starts.set(owner, { timestamp, key });
    }
    const group = groups.get(selected)!;
    const previous = group.get(link.occurrenceId);
    if (previous && previous.reason !== link.reason) return;
    group.set(link.occurrenceId, link);
  }

  // A stable ID can bridge distinct callers. Restrict the displayed
  // relations to the same occurrence component as the comparison.
  const originals =
    !proposed && starts.size > 1
      ? preservedLeadIds(database, [...starts.keys()], peers)
      : [];
  const aliases =
    !proposed && (lead || originals.length)
      ? confirmedOccurrences(database, occurrenceIds, originals)
      : undefined;
  for (const [id, group] of groups) {
    if (aliases) {
      for (const other of group.keys())
        if (aliases.root(id) !== aliases.root(other)) group.delete(other);
    }
    if (!group.has(id) && !proposed) return;
    const matches = [...group.values()].filter(
      (link) => link.occurrenceId !== id,
    );
    const entry: Relations = {};
    result.set(id, entry);
    if (!matches.length) continue;
    entry.matches = matches.sort(
      (a, b) =>
        compareCodePoints(a.scanId, b.scanId) ||
        compareCodePoints(a.occurrenceId, b.occurrenceId),
    );
    const order = (a: string, b: string) =>
      compareCodePoints(starts.get(a)!.key, starts.get(b)!.key) ||
      compareCodePoints(a, b);
    let first = scanId,
      last = scanId;
    for (const { scanId: owner } of matches) {
      if (order(owner, first) < 0) first = owner;
      else if (order(owner, last) > 0) last = owner;
    }
    entry.knownSince = starts.get(first)!.timestamp;
    entry.knownScanIds = first === last ? [first] : [first, last];
  }

  for (const row of iterateRows(database.prepare(related), {
    $scan: scanId,
    $ids: ids,
  })) {
    const [selected, link] = JSON.parse(String(row.item)) as [string, Link];
    if (typeof link.reason !== "string") return;
    if (groups.get(selected)!.has(link.occurrenceId)) continue;
    (result.get(selected)!.related ??= []).push(link);
  }
  return result;
}
