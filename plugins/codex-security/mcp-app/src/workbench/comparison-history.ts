import { relative } from "node:path";
import { isUtf8 } from "node:buffer";
import type { DatabaseSync } from "node:sqlite";
import {
  compareCodePoints,
  parseJson,
  requireFiniteNumbers,
} from "../helpers/json";
import { isRecord } from "../record";
import { iterateRows } from "./sqlite-rows";
import { checkoutGit } from "./checkout-digest";
import {
  repositoryScopeReader,
  type RepositoryScope,
} from "./repository-scope";
import { databaseDecoder } from "./database";
import { FindingAliases } from "./finding-groups";
import { completionKey, microsecondKey, scanStartKey } from "./scan-summary";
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

// Compare repository paths without retaining user names or credentials. Keep
// project names case-sensitive, including the portion after the host.
export function repositoryOrigin(remote: string) {
  const scp = !remote.includes("://");
  const match = scp
    ? /^([^:/?#]+):([^?#]+)$/u.exec(remote)
    : /^(?:https|ssh):\/\/([^/?#]+)(\/[^?#]*)$/iu.exec(remote);
  if (!match) return;
  const [, authority, rawPath] = match;
  if (
    /[\/\\?#@:\s\p{Cc}]/u.test(
      authority.replace(/[@:]/gu, "").normalize("NFKC"),
    )
  )
    return;
  // Validate the port and authority with URL, but compare the literal host.
  // URL.hostname encodes Unicode differently for HTTPS and SSH.
  const url = URL.parse(scp ? "ssh://" + authority : remote);
  if (!url?.hostname || authority.endsWith(":")) return;
  let host = authority
    .slice(authority.lastIndexOf("@") + 1)
    .replace(/:\d+$/u, "");
  if (url.port && url.port !== (url.protocol === "ssh:" ? "22" : "443"))
    host += ":" + url.port;
  const path = rawPath.replace(/^\/+|\/+$/gu, "").replace(/\.git$/u, "");
  if (path) return JSON.stringify([host.toLowerCase(), path]);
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
      (scan.generation && scope.generation !== scan.generation)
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
    if (a.target && a.target === b.target)
      return a.generation === null || b.generation === null;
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
    // Saved comparison membership follows the original microsecond
    // timestamps. Completion repair retains every fractional digit.
    if (byCompletion) return completionKey(scan.completed, scan.started);
    const time = scanStartKey(scan.started);
    if (!time)
      throw new Error("Cannot order scans with an invalid start time.");
    return microsecondKey(time);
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
  const text = databaseDecoder(database);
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
export function confirmedAliases(database: DatabaseSync, ids: string[]) {
  const edges = `
    FROM linked
    CROSS JOIN finding_occurrences a ON a.finding_id=linked.id
    CROSS JOIN scan_comparison_matches m ON m.before_occurrence_id=a.id OR m.after_occurrence_id=a.id
    CROSS JOIN finding_occurrences b ON b.id=CASE WHEN m.before_occurrence_id=a.id
      THEN m.after_occurrence_id ELSE m.before_occurrence_id END
    WHERE (m.before_occurrence_id=a.id AND m.before_scan_id=a.scan_id AND m.after_scan_id=b.scan_id)
       OR (m.after_occurrence_id=a.id AND m.after_scan_id=a.scan_id AND m.before_scan_id=b.scan_id)`;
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
