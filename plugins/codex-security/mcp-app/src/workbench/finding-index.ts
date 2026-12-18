import { lstatSync, statSync } from "node:fs";
import { isAbsolute, resolve } from "node:path";
import { expandHome } from "../helpers/resolve-security-md";
import type { DatabaseSync } from "node:sqlite";
import { compareCodePoints } from "../helpers/json";
import { truncateUtf8 } from "../helpers/source-preview";
import { decodedRows, iterateRows } from "./sqlite-rows";
import {
  databaseDecoder,
  readHistory,
  requireSupportedHistory,
} from "./database";
import { findingGroups, indexedScans } from "./finding-groups";
import { repositoryScope, repositoryScopeReader } from "./repository-scope";
import {
  registerScanTime,
  scanStartKey,
  scanSummary,
  scanSummaryColumns,
} from "./scan-summary";
import { caseFold, folderName, stripScanText } from "./scan-text";

type Filters = {
  limit?: number;
  offset?: number;
  query?: string;
  status?: string;
  targetId?: string;
};
export type GlobalFindings = Filters & {
  identifiers?: string[];
  severity?: string;
  repository?: string;
};
export type RepositoryList = Filters & { sort?: string };

export const severityOrder = [
  "critical",
  "high",
  "medium",
  "low",
  "informational",
];
const rank = (level: string) =>
  severityOrder.includes(level) ? severityOrder.indexOf(level) : 5;

function readIndex<T>(
  path: string,
  read: (database: DatabaseSync, decoder: TextDecoder) => T,
) {
  return readHistory(path, (database) => {
    requireSupportedHistory(database);
    return read(database, databaseDecoder(database));
  });
}

export function validPage({ limit = 20, offset = 0 }: Filters) {
  return (
    Number.isSafeInteger(limit) &&
    limit > 0 &&
    Number.isSafeInteger(offset) &&
    offset >= 0
  );
}

function matches(query: string, ...fields: (string | null)[]) {
  return (
    !query ||
    fields.some((field) => field !== null && caseFold(field).includes(query))
  );
}

// Search every location, even when a different path is preferred for display.
export function findingSearch(
  database: DatabaseSync,
  decoder: TextDecoder,
  query: string,
) {
  database.function("finding_matches", { deterministic: true }, (value) => {
    const folded = caseFold(decoder.decode(value as Uint8Array));
    return Number(folded.includes(query));
  });
  return `(finding_matches(CAST(o.title AS BLOB)) OR finding_matches(CAST(o.summary AS BLOB))
        OR EXISTS (SELECT 1 FROM finding_locations l WHERE l.occurrence_id = o.id
          AND finding_matches(CAST(l.relative_path AS BLOB))))`;
}

type Description = {
  title: string;
  summary: string;
  severity: string;
  scope: string;
  targetId: string;
  targetPath: string;
  locationPath: string | null;
};

export async function listGlobalFindings(
  path: string,
  request: GlobalFindings,
  emitPage?: (page: unknown) => void,
) {
  if (
    !validPage(request) ||
    (request.severity !== undefined &&
      !severityOrder.includes(request.severity)) ||
    (request.status !== undefined &&
      !["closed", "open"].includes(request.status)) ||
    (request.repository !== undefined &&
      (request.targetId !== undefined || !isAbsolute(request.repository)))
  )
    throw new Error("Invalid finding filters or pagination.");
  const limit = Math.min(20, request.limit ?? 20);
  const offset = request.offset ?? 0;
  const empty = {
    findings: [],
    limit,
    nextOffset: null,
    offset,
    projectionAvailable: true,
  };
  if (!lstatSync(path, { throwIfNoEntry: false })) return empty;
  const query = caseFold(stripScanText(request.query ?? ""));
  return readIndex(path, (database, decoder) => {
    let repository = request.repository;
    if (request.targetId !== undefined) {
      const row = database
        .prepare(
          "SELECT CAST(current_path AS BLOB) AS path FROM security_targets WHERE id=?",
        )
        .get(request.targetId);
      if (!row) return empty;
      repository = decoder.decode(row.path as Uint8Array);
    }
    const scope =
      repository === undefined
        ? undefined
        : repositoryScope(database, repository, decoder);
    if (repository !== undefined && !scope)
      throw new Error(
        "Repository findings are unavailable because the checkout no longer matches its saved scan history.",
      );
    const index = findingGroups(database, scope);
    // Include empty scans. A scoped checkout has one latest scan across generations.
    const latestScan = new Map<string, string>();
    registerScanTime(database, decoder);
    const scans = indexedScans(scope);
    for (const row of iterateRows(
      database.prepare(
        `${scans.sql}
        SELECT json_array(group_key,id) AS identity FROM selected WHERE status='complete'
        ORDER BY completion_sequence,
          CASE WHEN completion_sequence IS NULL THEN coalesce(scan_time(CAST(completed_at AS BLOB)),scan_time(CAST(started_at AS BLOB))) END,
          id`,
      ),
      scans.values,
    )) {
      const [generation, id] = JSON.parse(String(row.identity)) as [
        string,
        string,
      ];
      latestScan.set(scope ? "" : generation, id);
    }

    // Load display fields only for the selected occurrence of each component.
    // Queries match the original text before applying preview byte limits.
    const filter = query
      ? ` AND (${findingSearch(database, decoder, query)} OR finding_matches(CAST(t.current_path AS BLOB)))`
      : "";
    const description = database.prepare(`
      SELECT json_object('title',o.title,'summary',o.summary,'severity',o.severity,
        'scope',s.scope,'targetId',s.target_id,'targetPath',t.current_path,
        'locationPath',(SELECT relative_path FROM finding_locations WHERE occurrence_id=o.id
          ORDER BY CASE WHEN role='root_control' THEN 0 ELSE 1 END,sort_order LIMIT 1)
      ) AS details FROM finding_occurrences o JOIN scans s ON s.id=o.scan_id
      JOIN security_targets t ON t.id=s.target_id WHERE o.id=?${filter}`);
    const details = (id: string): Description | undefined => {
      const row = description.get(id);
      return row && JSON.parse(String(row.details));
    };
    const selected = [];
    const ids = new Set(request.identifiers);
    for (const group of index.groups.values()) {
      // Match the visible occurrence only after grouping. Triage on an
      // earlier occurrence can still close the entire group.
      if (
        ids.size &&
        !ids.has(group.latest.id) &&
        !ids.has(group.latest.finding)
      )
        continue;
      const status = index.status(group);
      if (request.status && request.status !== status) continue;
      if (request.severity && request.severity !== group.latest.severity)
        continue;
      const item = query ? details(group.latest.id) : undefined;
      if (query && !item) continue;
      selected.push({ group, item, status });
    }
    const ordered = selected.sort(
      (a, b) =>
        Number(b.status === "open") - Number(a.status === "open") ||
        rank(a.group.latest.severity) - rank(b.group.latest.severity) ||
        index.compare(b.group.latest.created, a.group.latest.created) ||
        compareCodePoints(a.group.latest.id, b.group.latest.id),
    );
    // Reuse the sorted index inside readHistory's transaction. The caller
    // prints the final page (including an empty result) as the normal response.
    function page(offset: number) {
      const findings = ordered
        .slice(offset, offset + limit)
        .map(({ group, item = details(group.latest.id)!, status }) => {
          const { latest, decision } = group;
          const last = latestScan.get(scope ? "" : latest.generation);
          const scans = [...group.scans].sort(
            ([idA, a], [idB, b]) =>
              index.compare(a, b) || compareCodePoints(idA, idB),
          );
          const decided = decision?.decided;
          const updatedAt =
            decided &&
            (index.compare(decided, latest.updated) ||
              compareCodePoints(decided, latest.updated)) > 0
              ? decided
              : latest.updated;
          return {
            ...item,
            title: truncateUtf8(item.title, 512),
            summary: truncateUtf8(item.summary, 2000),
            severity: { level: item.severity },
            confirmedInLatestScan: last !== undefined && group.scans.has(last),
            createdAt: latest.created,
            findingId: latest.finding,
            knownSince: scans[0][1],
            knownScanIds: scans.map(([id]) => id),
            matchedFindingIds: [...group.findingIds].sort(compareCodePoints),
            occurrenceCount: group.count,
            occurrenceId: latest.id,
            scanId: latest.scanId,
            status,
            updatedAt,
          };
        });
      return {
        ...empty,
        offset,
        findings,
        nextOffset: offset + limit < ordered.length ? offset + limit : null,
      };
    }
    let result = page(offset);
    while (emitPage && result.nextOffset !== null) {
      emitPage(result);
      result = page(result.nextOffset);
    }
    return result;
  });
}

type Repository = {
  targetId: string;
  targetPath: string;
  displayName: string;
  scanCount: number;
  latestScan: ReturnType<typeof scanSummary> | null;
  openFindingsCount: number;
  checkoutAvailable?: boolean;
  countsAvailable?: boolean;
  duplicateName?: boolean;
};

function repositorySummaries(database: DatabaseSync, decoder: TextDecoder) {
  registerScanTime(database, decoder);
  const rows = database.prepare(`
    SELECT CAST(targets.id AS BLOB) AS repository_id,
      CAST(targets.display_name AS BLOB) AS display_name,
      CAST(targets.current_path AS BLOB) AS current_path,
      scans.completion_sequence, ${scanSummaryColumns}
    FROM security_targets targets
    LEFT JOIN scans ON scans.target_id=targets.id AND scans.id IN (SELECT scan_id FROM scan_progress)
    LEFT JOIN scan_progress progress ON progress.scan_id=scans.id
    LEFT JOIN scan_lifecycles lifecycle ON lifecycle.scan_id=scans.id
    ORDER BY scan_time(CAST(scans.started_at AS BLOB)) DESC NULLS LAST, scans.id DESC, targets.id`);
  rows.setReadBigInts(true);
  const repositories = new Map<string, Repository>();
  const sequence = new Map<string, bigint>();
  const activity = new Map<string, string>();
  const names = new Map<string, number>();
  for (const row of decodedRows(rows, decoder)) {
    const id = String(row.repository_id);
    let repository = repositories.get(id);
    if (!repository) {
      repository = {
        targetId: id,
        targetPath: String(row.current_path),
        displayName: String(row.display_name),
        scanCount: 0,
        latestScan: null,
        openFindingsCount: 0,
      };
      repositories.set(id, repository);
      const name = folderName(repository.targetPath);
      names.set(name, (names.get(name) ?? 0) + 1);
    }
    if (row.id === null) continue;
    // Validate stored metadata even when this scan will not be displayed.
    const summary = scanSummary(row);
    const updated = scanStartKey(summary.updatedAt) ?? "";
    if (updated > (activity.get(id) ?? "")) activity.set(id, updated);
    repository.scanCount++;
    const previous = sequence.get(id);
    // The newest start wins unless it completed. Then prefer the last
    // completion among completed scans, independent of subsequent edits.
    if (
      repository.latestScan === null ||
      (previous !== undefined &&
        row.status === "complete" &&
        (row.completion_sequence as bigint) > previous)
    ) {
      if (row.status === "complete")
        sequence.set(id, row.completion_sequence as bigint);
      repository.latestScan = summary;
    }
  }
  return { repositories, activity, names };
}

export async function listRepositories(path: string, request: RepositoryList) {
  const { sort, offset = 0, limit = offset ? 20 : undefined, status } = request;
  if (
    !validPage(request) ||
    (sort !== undefined &&
      !["updated_asc", "updated_desc", "name_asc", "name_desc"].includes(
        sort,
      )) ||
    (status !== undefined &&
      !["scanned", "not_scanned", "open_findings"].includes(status))
  )
    throw new Error("Invalid repository filters or pagination.");
  function page(all: Repository[]) {
    if (limit === undefined) return { repositories: all };
    const end = offset + limit;
    return {
      repositories: all.slice(offset, end),
      limit,
      offset,
      total: all.length,
      nextOffset: end < all.length ? end : null,
    };
  }
  if (!lstatSync(path, { throwIfNoEntry: false })) return page([]);
  const query = caseFold(stripScanText(request.query ?? ""));
  return readIndex(path, (database, decoder) => {
    const rows = repositorySummaries(database, decoder);
    const counts = new Map<string, number>();
    const scopeFor = repositoryScopeReader(database, decoder);
    function inspect(repository: Repository) {
      if (repository.checkoutAvailable !== undefined) return;
      const path = repository.targetPath;
      try {
        const expanded = expandHome(path, process.env.HOME);
        repository.checkoutAvailable =
          isAbsolute(expanded) &&
          !!statSync(resolve(expanded), {
            throwIfNoEntry: false,
          })?.isDirectory();
      } catch {
        repository.checkoutAvailable = false;
      }
      if (!repository.scanCount && !sort) return;
      const scope = scopeFor(path);
      if (sort) repository.countsAvailable = !!scope;
      if (!repository.scanCount || !scope) return;
      const generation = JSON.stringify(scope.values);
      let count = counts.get(generation);
      if (count === undefined) {
        const index = findingGroups(database, scope);
        count = 0;
        for (const group of index.groups.values())
          if (index.status(group) === "open") count++;
        counts.set(generation, count);
      }
      repository.openFindingsCount = count;
    }
    const selected = [];
    const keys = new Map<string, string>();
    for (const repository of rows.repositories.values()) {
      if (
        (request.targetId !== undefined &&
          request.targetId !== repository.targetId) ||
        (status === "scanned" && !repository.scanCount) ||
        (status === "not_scanned" && repository.scanCount)
      )
        continue;
      const found = matches(
        query,
        repository.displayName,
        repository.targetPath,
      );
      if (!found) continue;
      if (status === "open_findings") {
        if (!repository.scanCount) continue;
        inspect(repository);
        if (!repository.openFindingsCount) continue;
      }
      if (sort) {
        const name = folderName(repository.targetPath);
        repository.duplicateName = rows.names.get(name)! > 1;
        const key = sort.startsWith("name_")
          ? caseFold(name)
          : (rows.activity.get(repository.targetId) ?? "");
        keys.set(repository.targetId, key);
      }
      selected.push(repository);
    }
    if (sort) {
      const direction = sort.endsWith("_desc") ? -1 : 1;
      selected.sort(
        (a, b) =>
          direction *
            compareCodePoints(keys.get(a.targetId)!, keys.get(b.targetId)!) ||
          compareCodePoints(a.targetId, b.targetId),
      );
    }
    const result = page(selected);
    for (const repository of result.repositories) inspect(repository);
    return result;
  });
}
