import type { DatabaseSync } from "node:sqlite";
import {
  compareCodePoints,
  parseJson,
  requireFiniteNumbers,
} from "../helpers/json";
import { isRecord } from "../record";
import { iterateRows } from "./sqlite-rows";
import { ComparisonUnsupported } from "./comparison-save";
import { databaseEncoding } from "./database";
import { microsecondKey } from "./finding-groups";
import { scanStartKey } from "./scan-summary";
import { resolveScanId } from "./scan-thread";

export type Scan = {
  id: string;
  target: string;
  path: string;
  generation: string | null;
  mode: string;
  revision: string;
  snapshot: string | null;
  dir: string;
  digest: string | null;
  status: string;
  started: string;
  completed: string | null;
  sequence: number | bigint | null;
};

function decoder(database: DatabaseSync) {
  return new TextDecoder(databaseEncoding(database), {
    fatal: true,
    ignoreBOM: true,
  });
}

export function scans(
  database: DatabaseSync,
  clause: string,
  values: string[],
) {
  const text = decoder(database);
  return database
    .prepare(
      `
    SELECT CAST(json_object('id',id,'target',target_id,'path',target_path,
      'generation',repository_generation,'mode',mode,'revision',target_revision,
      'snapshot',target_snapshot_digest,'dir',scan_dir,'digest',seal_manifest_digest,
      'status',status,'started',started_at,'completed',completed_at,
      'sequence',completion_sequence) AS BLOB) AS item
    FROM scans WHERE ${clause}`,
    )
    .all(...values)
    .map((row) => parseJson(text.decode(row.item as Uint8Array)) as Scan);
}

export function selectedScan(database: DatabaseSync, id: string) {
  const [scan] = scans(database, "id=?", [resolveScanId(database, id)]);
  if (!scan) throw new Error("Codex Security scan not found.");
  return scan;
}

export function sameRepository(a: Scan, b: Scan) {
  if (a.generation !== null && a.generation === b.generation) return true;
  if (a.target && a.target === b.target)
    return a.generation === null || b.generation === null;
  // Distinct checkouts may share an origin. Python resolves and verifies each
  // owner's live identity before allowing this less common comparison.
  throw new ComparisonUnsupported();
}

export function requirePair(a: Scan, b: Scan) {
  if (a.id === b.id) throw new Error("Select two different scans to compare.");
  if (a.status !== "complete" || b.status !== "complete")
    throw new Error("Only completed scans can be compared.");
  if (!sameRepository(a, b))
    throw new Error(
      "Semantic scan comparisons require the same repository target.",
    );
}

export function scanOrder(a: Scan, b: Scan, byCompletion = false) {
  if (byCompletion && (a.sequence !== null || b.sequence !== null)) {
    if (a.sequence === null) return -1;
    if (b.sequence === null) return 1;
    return a.sequence < b.sequence
      ? -1
      : a.sequence > b.sequence
        ? 1
        : compareCodePoints(a.id, b.id);
  }
  const key = (scan: Scan) => {
    const timestamp = byCompletion
      ? (scan.completed ?? scan.started)
      : scan.started;
    const time = scanStartKey(timestamp);
    if (!time || time === "legacy") throw new ComparisonUnsupported();
    return time;
  };
  const left = key(a),
    right = key(b);
  const tie = compareCodePoints(a.id, b.id);
  const precise = compareCodePoints(left, right) || tie;
  if (!byCompletion) {
    // Older matching readers discard submicroseconds before breaking ties.
    const legacy =
      compareCodePoints(microsecondKey(left), microsecondKey(right)) || tie;
    if (Math.sign(precise) !== Math.sign(legacy))
      throw new ComparisonUnsupported();
  }
  return precise;
}

export type Occurrence = {
  id: string;
  findingId: string;
  title: string;
  severity: string;
  status: string;
  reason: string | null;
  path: string | null;
  details?: string;
  summary?: string;
  remediation?: string;
};
export function occurrences(
  database: DatabaseSync,
  scanId: string,
  evidence = false,
) {
  const text = decoder(database);
  const rows = iterateRows(
    database.prepare(
      `
    SELECT CAST(json_object('id',o.id,'findingId',o.finding_id,'title',o.title,'severity',o.severity,
      ${evidence ? "'details',o.details_json,'summary',o.summary,'remediation',o.remediation," : ""}
      'status',COALESCE(t.status,'open'),'reason',t.close_reason,'path',
      (SELECT relative_path FROM finding_locations WHERE occurrence_id=o.id
       ORDER BY CASE WHEN role='root_control' THEN 0 ELSE 1 END, sort_order LIMIT 1)) AS BLOB) AS item
    FROM finding_occurrences o LEFT JOIN finding_triage t ON t.occurrence_id=o.id
    WHERE o.scan_id=?`,
    ),
    [scanId],
  );
  const result = new Map<string, Occurrence>();
  for (const row of rows) {
    const finding = JSON.parse(
      text.decode(row.item as Uint8Array),
    ) as Occurrence;
    result.set(finding.id, finding);
  }
  return result;
}

export function matchingInput(row: Occurrence): Record<string, unknown> {
  // Empty legacy details can trigger a write-back after seal validation.
  if (!row.details || row.details === "{}") throw new ComparisonUnsupported();
  const finding = parseJson(row.details);
  if (
    !isRecord(finding) ||
    (finding.severity !== undefined && !isRecord(finding.severity))
  )
    throw new ComparisonUnsupported();
  requireFiniteNumbers(finding);
  return {
    ...finding,
    findingId: row.findingId,
    occurrenceId: row.id,
    remediation: row.remediation,
    severity: { level: row.severity, ...finding.severity },
    summary: row.summary,
    title: row.title,
  };
}

export class FindingAliases {
  private parents = new Map<string, string>();
  root(id: string) {
    while (this.parents.has(id)) {
      const next = this.parents.get(id)!;
      if (id === next) break;
      const parent = this.parents.get(next)!;
      this.parents.set(id, parent);
      id = parent;
    }
    return id;
  }
  link(a: string, b: string) {
    const left = this.root(a),
      right = this.root(b);
    this.parents.set(left, left);
    this.parents.set(right, left);
  }
  groups() {
    const groups = new Map<string, string[]>();
    for (const id of this.parents.keys()) {
      const key = this.root(id);
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key)!.push(id);
    }
    return [...groups.values()]
      .filter((group) => group.length > 1)
      .map((group) => group.sort(compareCodePoints))
      .sort((a, b) => compareCodePoints(a[0], b[0]));
  }
}

// Traverse only reachable stable finding IDs. UNION terminates cycles and
// follows links supplied by other occurrences of the same stable finding.
export function confirmedAliases(database: DatabaseSync, ids: string[]) {
  const edges = `
    FROM linked
    CROSS JOIN finding_occurrences a ON a.finding_id=linked.id
    CROSS JOIN scan_comparison_matches m ON m.before_occurrence_id=a.id OR m.after_occurrence_id=a.id
    CROSS JOIN finding_occurrences b ON b.id=CASE WHEN m.before_occurrence_id=a.id
      THEN m.after_occurrence_id ELSE m.before_occurrence_id END`;
  const aliases = new FindingAliases();
  for (const row of iterateRows(
    database.prepare(
      `
    WITH RECURSIVE linked(id) AS (
      SELECT finding_id FROM finding_occurrences WHERE id IN (SELECT value FROM json_each(?))
      UNION SELECT b.finding_id ${edges}
    ) SELECT DISTINCT json_array(a.finding_id,b.finding_id) AS item ${edges}`,
    ),
    [JSON.stringify(ids)],
  )) {
    const [a, b] = JSON.parse(String(row.item));
    aliases.link(a, b);
  }
  return aliases;
}
