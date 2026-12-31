import { repositoryOrigin } from "../repository-origin";
import { relative } from "node:path";
import { isUtf8 } from "node:buffer";
import type { DatabaseSync } from "node:sqlite";
import {
  compareCodePoints,
  parseJson,
  requireFiniteNumbers,
} from "../helpers/json";
import { isRecord } from "../record";
import { hasRequiredFindingText } from "../contract-values";
import { iterateRows } from "./sqlite-rows";
import { checkoutGit } from "./checkout-digest";
import {
  matchesGeneration,
  repositoryScopeReader,
  type RepositoryScope,
} from "./repository-scope";
import { databaseDecoder } from "./database";
import {
  leadFlag,
  occurrenceAliases,
  preservedLeadIds,
  type SiteIdentity,
} from "./finding-groups";
import { completionKey, scanStartKey } from "./scan-summary";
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

export function scans(
  database: DatabaseSync,
  clause: string,
  values: string[],
) {
  const text = databaseDecoder(database);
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

// Explicit comparisons can span clones. Resolve each owner only once within
// this database snapshot, and never run Git in a missing or replaced target.
export function repositoryMatcher(database: DatabaseSync) {
  let reader: ReturnType<typeof repositoryScopeReader> | undefined;
  const scopes = new Map<string, RepositoryScope | undefined>();
  const origins = new Map<string, string | undefined>();
  function live(scan: Scan) {
    if (!scopes.has(scan.path)) {
      reader ??= repositoryScopeReader(database, databaseDecoder(database));
      scopes.set(scan.path, reader(scan.path));
    }
    const scope = scopes.get(scan.path);
    if (
      !scope?.checkout ||
      scope.targetId !== scan.target ||
      (scan.generation && !matchesGeneration(scope, scan.generation))
    )
      return;
    return scope;
  }
  function origin(scope: RepositoryScope) {
    if (!origins.has(scope.path)) {
      const result = checkoutGit(scope.checkout!.git, scope.path, [
        "remote",
        "get-url",
        "origin",
      ]);
      origins.set(
        scope.path,
        result.status === 0 && isUtf8(result.stdout)
          ? repositoryOrigin(result.stdout.toString().replace(/\n$/u, ""))
          : undefined,
      );
    }
    return origins.get(scope.path);
  }
  return (a: Scan, b: Scan) => {
    if (a.generation !== null && a.generation === b.generation) return true;
    if (
      a.target &&
      a.target === b.target &&
      (a.generation === null || b.generation === null)
    )
      return true;
    const left = live(a),
      right = live(b);
    if (!left || !right) return false;
    if (left.generation === right.generation) return true;
    if (
      relative(left.checkout!.root, left.path) !==
      relative(right.checkout!.root, right.path)
    )
      return false;
    const remote = origin(left);
    return !!remote && remote === origin(right);
  };
}

export function requirePair(
  a: Scan,
  b: Scan,
  sameRepository: ReturnType<typeof repositoryMatcher>,
) {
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
    if (byCompletion) return completionKey(scan.completed, scan.started);
    const time = scanStartKey(scan.started);
    if (!time)
      throw new Error("Cannot order scans with an invalid start time.");
    return time;
  };
  return compareCodePoints(key(a), key(b)) || compareCodePoints(a.id, b.id);
}

export type Occurrence = {
  id: string;
  findingId: string;
  title: string;
  severity: string;
  status: string;
  reason: string | null;
  fixedRevision: string | null;
  paths: string[];
  details?: string;
  summary?: string;
  remediation?: string;
};
export function occurrences(
  database: DatabaseSync,
  scanId: string,
  evidence = false,
) {
  const text = databaseDecoder(database);
  const rows = iterateRows(
    database.prepare(
      `
    SELECT CAST(json_object('id',o.id,'findingId',o.finding_id,'title',o.title,'severity',o.severity,
      ${evidence ? "'details',o.details_json,'summary',o.summary,'remediation',o.remediation," : ""}
      'status',COALESCE(t.status,'open'),'reason',t.close_reason,
      'fixedRevision',t.fixed_revision,
      'paths',json((SELECT json_group_array(relative_path) FROM
        (SELECT relative_path FROM finding_locations WHERE occurrence_id=o.id
         ORDER BY CASE WHEN role='root_control' THEN 0 ELSE 1 END, sort_order)))) AS BLOB) AS item,
      CASE WHEN t.fixed_revision IS NOT NULL THEN CAST(t.note AS BLOB) END AS note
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
    if (
      finding.fixedRevision !== null &&
      !hasRequiredFindingText(row.note && text.decode(row.note as Uint8Array))
    )
      finding.fixedRevision = null;
    result.set(finding.id, finding);
  }
  return result;
}

export function matchingInput(row: Occurrence): Record<string, unknown> {
  // Empty legacy details can trigger a write-back after seal validation.
  if (!row.details || row.details === "{}")
    throw new Error("Saved finding details are missing.");
  const finding = parseJson(row.details);
  if (
    !isRecord(finding) ||
    (finding.severity !== undefined && !isRecord(finding.severity))
  )
    throw new Error("Saved finding details are invalid.");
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

// Traverse only reachable stable finding IDs. UNION terminates cycles and
// follows links supplied by other occurrences of the same stable finding.
export function confirmedOccurrences(
  database: DatabaseSync,
  ids: string[],
  originals?: ReturnType<typeof preservedLeadIds>,
) {
  // Check scan ownership after locating the edge. Looking up by scan ID
  // here would visit every match of a large scan once per occurrence.
  const edges = `
    FROM linked
    CROSS JOIN finding_occurrences a ON a.finding_id=linked.id
    CROSS JOIN scan_comparison_matches m ON m.before_occurrence_id=a.id OR m.after_occurrence_id=a.id
    CROSS JOIN finding_occurrences b ON b.id=CASE WHEN m.before_occurrence_id=a.id
      THEN m.after_occurrence_id ELSE m.before_occurrence_id END
    WHERE CASE WHEN m.before_occurrence_id=a.id
      THEN m.before_scan_id=a.scan_id AND m.after_scan_id=b.scan_id
      ELSE m.after_scan_id=a.scan_id AND m.before_scan_id=b.scan_id END`;
  const entries = new Map<string, SiteIdentity>();
  const pairs: [string, string][] = [];
  for (const row of iterateRows(
    database.prepare(
      `
    WITH RECURSIVE linked(id) AS (
      SELECT finding_id FROM finding_occurrences WHERE id IN (SELECT value FROM json_each(?))
      UNION SELECT b.finding_id ${edges}
    ) SELECT json_array(o.id,o.scan_id,o.finding_id,${leadFlag},json((
      SELECT json_group_array(b.id) FILTER (WHERE m.before_scan_id=o.scan_id) FROM scan_comparison_matches m
      JOIN finding_occurrences b ON b.id=m.after_occurrence_id AND b.scan_id=m.after_scan_id
      WHERE m.before_occurrence_id=o.id))) AS item
      FROM linked CROSS JOIN finding_occurrences o ON o.finding_id=linked.id
      JOIN scans s ON s.id=o.scan_id`,
    ),
    [JSON.stringify(ids)],
  )) {
    const [id, scanId, finding, lead, links] = JSON.parse(String(row.item)) as [
      string,
      string,
      string,
      SiteIdentity["lead"],
      string[],
    ];
    entries.set(id, { id, scanId, finding, lead });
    for (const other of links) pairs.push([id, other]);
  }
  if (!originals)
    originals = preservedLeadIds(
      database,
      [...new Set(entries.values().map(({ scanId }) => scanId))],
      new Set(entries.values().map(({ finding }) => finding)),
    );
  return occurrenceAliases(database, entries, pairs, originals);
}
