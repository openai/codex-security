import { lstatSync, statSync } from "node:fs";
import { isAbsolute, resolve } from "node:path";
import { expandHome } from "../helpers/resolve-security-md";
import type { DatabaseSync } from "node:sqlite";
import { compareCodePoints } from "../helpers/json";
import { truncateUtf8 } from "../helpers/source-preview";
import { iterateRows } from "./sqlite-rows";
import { databaseDecoder, readHistory, usesScanAdmissions } from "./database";
import { findingGroups, indexedScans } from "./finding-groups";
import { repositoryScope, repositoryScopeReader } from "./repository-scope";
import { scanStartKey, scanSummary, scanSummaryColumns } from "./scan-summary";
import { caseFold, folderName, stripScanText } from "./scan-text";

type Filters = {
  limit?: number;
  offset?: number;
  query?: string;
  status?: string;
  targetId?: string;
};
export type GlobalFindings = Filters & {
  severity?: string;
  repository?: string;
};
export type RepositoryList = Filters & { sort?: string };

const defer = { requiresCompatibility: true };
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
    if (usesScanAdmissions(database)) return defer;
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
  if (!query) return true;
  for (const text of fields) {
    if (text === null) continue;
    const folded = caseFold(text);
    if (folded.includes(query)) return true;
  }
  return false;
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
    return defer;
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
    if (!index) return defer;
    // A newer, empty scan counts too. Rank all complete scans once, in
    // completion order, before checking each connected set of findings.
    const latestScan = new Map<string, number>();
    const completed: string[] = [];
    database.function("completion_time", { deterministic: true }, (value) =>
      scanStartKey(String(value)),
    );
    for (const row of iterateRows(
      database.prepare(
        `${indexedScans(scope)}
        SELECT group_key,id FROM selected WHERE status='complete'
        ORDER BY completion_sequence,
          CASE WHEN completion_sequence IS NULL THEN coalesce(completion_time(completed_at),completion_time(started_at)) END,
          id`,
      ),
      scope?.values ?? [],
    )) {
      latestScan.set(String(row.group_key), completed.length);
      completed.push(String(row.id));
    }

    // Load display fields only for the selected occurrence of each component.
    // Queries match the original text before applying preview byte limits.
    const description = database.prepare(`
      SELECT json_object('title',o.title,'summary',o.summary,'severity',o.severity,
        'scope',s.scope,'targetId',s.target_id,'targetPath',t.current_path,
        'locationPath',(SELECT relative_path FROM finding_locations WHERE occurrence_id=o.id
          ORDER BY CASE WHEN role='root_control' THEN 0 ELSE 1 END,sort_order LIMIT 1)
      ) AS details FROM finding_occurrences o JOIN scans s ON s.id=o.scan_id
      JOIN security_targets t ON t.id=s.target_id WHERE o.id=?`);
    const selected = [];
    for (const group of index.groups.values()) {
      const status = index.status(group);
      if (request.status && request.status !== status) continue;
      const item = JSON.parse(
        String(description.get(group.latest.id)!.details),
      ) as Description;
      if (request.severity && request.severity !== item.severity) continue;
      const found = matches(
        query,
        item.title,
        item.summary,
        item.targetPath,
        item.locationPath,
      );
      if (found) selected.push({ group, item, status });
    }
    selected.sort(
      (a, b) =>
        Number(b.status === "open") - Number(a.status === "open") ||
        rank(a.item.severity) - rank(b.item.severity) ||
        index.compare(b.group.latest.created, a.group.latest.created) ||
        compareCodePoints(a.group.latest.id, b.group.latest.id),
    );
    const findings = selected
      .slice(offset, offset + limit)
      .map(({ group, item, status }) => {
        const { latest, decision } = group;
        let latestRank = scope ? completed.length - 1 : -1;
        if (!scope)
          for (const key of group.generations)
            latestRank = Math.max(latestRank, latestScan.get(key) ?? -1);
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
          confirmedInLatestScan: group.scans.has(completed[latestRank]),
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
      findings,
      nextOffset: offset + limit < selected.length ? offset + limit : null,
    };
  });
}

type Repository = {
  targetId: string;
  targetPath: string;
  displayName: string;
  scanCount: number;
  latestScan: NonNullable<ReturnType<typeof scanSummary>> | null;
  openFindingsCount: number;
  checkoutAvailable?: boolean;
  countsAvailable?: boolean;
  duplicateName?: boolean;
};

function repositorySummaries(database: DatabaseSync, decoder: TextDecoder) {
  database.function("repository_start", { deterministic: true }, (value) =>
    value === null ? null : scanStartKey(decoder.decode(value as Uint8Array)),
  );
  const rows = database.prepare(`
    SELECT CAST(targets.id AS BLOB) AS repository_id,
      CAST(targets.display_name AS BLOB) AS display_name,
      CAST(targets.current_path AS BLOB) AS current_path,
      scans.completion_sequence, ${scanSummaryColumns}
    FROM security_targets targets
    LEFT JOIN scans ON scans.target_id=targets.id AND scans.id IN (SELECT scan_id FROM scan_progress)
    LEFT JOIN scan_progress progress ON progress.scan_id=scans.id
    LEFT JOIN scan_lifecycles lifecycle ON lifecycle.scan_id=scans.id
    ORDER BY repository_start(CAST(scans.started_at AS BLOB)) DESC NULLS LAST, scans.id DESC, targets.id`);
  rows.setReadBigInts(true);
  const repositories = new Map<string, Repository>();
  const sequence = new Map<string, bigint>();
  const activity = new Map<string, string>();
  const names = new Map<string, number>();
  for (const row of iterateRows(rows)) {
    for (const [column, value] of Object.entries(row))
      if (value instanceof Uint8Array) row[column] = decoder.decode(value);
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
    if (!summary) return;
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
    return defer;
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
    if (!rows) return defer;
    const counts = new Map<string, number>();
    const scopeFor = repositoryScopeReader(database, decoder);
    function inspect(repository: Repository) {
      if (repository.checkoutAvailable !== undefined) return true;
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
      if (!repository.scanCount && !sort) return true;
      const scope = scopeFor(path);
      if (sort) repository.countsAvailable = !!scope;
      if (!repository.scanCount || !scope) return true;
      const generation = JSON.stringify(scope.values);
      let count = counts.get(generation);
      if (count === undefined) {
        const index = findingGroups(database, scope);
        if (!index) return false;
        count = 0;
        for (const group of index.groups.values())
          if (index.status(group) === "open") count++;
        counts.set(generation, count);
      }
      repository.openFindingsCount = count;
      return true;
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
        if (!inspect(repository)) return defer;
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
    for (const repository of result.repositories)
      if (!inspect(repository)) return defer;
    return result;
  });
}
