import { normalizePosixPath } from "../helpers/posix-path";
import type { DatabaseSync } from "node:sqlite";
import { isRecord } from "../record";
import { findingPathMatcher } from "../finding-scope";
import {
  isPathList,
  registeredDiffPaths,
  registeredPathSelection,
  scanRecipe,
} from "./scan-contract";
import { compareCodePoints } from "../helpers/json";
import { sharedReason } from "./finding-relations";
import { severityOrder } from "./finding-index";
import {
  confirmedAliases,
  type Occurrence,
  type Scan,
} from "./comparison-history";
import type { Comparison } from "./comparison-save";

export type Scope = {
  includePaths: string[];
  excludePaths: string[];
  patterns: string[];
};

// Wildcards span path separators. Parse bracket classes once so retries
// after '*' never compile user-provided regular expressions.
export function glob(name: string, pattern: string) {
  const target = Array.from(name),
    source = Array.from(pattern);
  const tokens: ("*" | ((value: string) => boolean))[] = [];
  const last = source.lastIndexOf("]");
  for (let i = 0; i < source.length; i++) {
    const token = source[i];
    if (token === "*") {
      tokens.push("*");
      continue;
    }
    if (token === "[") {
      const negate = source[i + 1] === "!";
      const start = i + 1 + Number(negate);
      // A closing bracket as the first member is a literal.
      const from = start + Number(source[start] === "]");
      if (from <= last) {
        const end = source.indexOf("]", from);
        const ranges: [number, number][] = [];
        for (let j = start; j < end; j++) {
          const low = source[j].codePointAt(0)!;
          if (j + 2 < end && source[j + 1] === "-") j += 2;
          ranges.push([low, source[j].codePointAt(0)!]);
        }
        tokens.push((value) => {
          const point = value.codePointAt(0)!;
          return (
            ranges.some(([left, right]) => left <= point && point <= right) !==
            negate
          );
        });
        i = end;
        continue;
      }
    }
    tokens.push((value) => token === "?" || token === value);
  }
  let i = 0,
    j = 0,
    star = -1,
    retry = 0;
  while (i < target.length) {
    const token = tokens[j];
    if (token === "*") {
      star = j++;
      retry = i;
    } else if (token?.(target[i])) {
      i++;
      j++;
    } else if (star >= 0) {
      j = star + 1;
      i = ++retry;
    } else return false;
  }
  return tokens.slice(j).every((token) => token === "*");
}

function registeredSelection(database: DatabaseSync, scan: Scan) {
  const row = database
    .prepare("SELECT source_scopes_json,recipe_json FROM scans WHERE id=?")
    .get(scan.id)!;
  const recipe = scanRecipe(row);
  const excludePaths = recipe?.excludePaths ?? [];
  if (!isPathList(excludePaths))
    throw new Error("Invalid registered scan paths.");
  const target = recipe?.target;
  if (scan.mode === "diff") {
    const inventory = registeredDiffPaths(row.source_scopes_json);
    if (inventory !== undefined)
      return findingPathMatcher({
        includePaths: inventory ?? new Set<string>(),
        excludePaths,
      });
  } else if (isRecord(target) && target.kind === "paths") {
    return findingPathMatcher({
      ...registeredPathSelection(target.paths, recipe?.scopeFilePaths ?? []),
      excludePaths,
    });
  }
  return findingPathMatcher({ includePaths: ["."], excludePaths });
}

function covers(
  scope: Scope,
  path: string | null,
  selected?: (path: string) => boolean,
) {
  if (!path) return false;
  const name = normalizePosixPath(path);
  function within(value: string) {
    const parent = normalizePosixPath(value);
    return parent === "." || name === parent || name.startsWith(parent + "/");
  }
  return (
    (!selected || selected(name)) &&
    scope.includePaths.some(within) &&
    !scope.excludePaths.some(within) &&
    !scope.patterns.some(
      (pattern) => within(pattern) || glob(name, normalizePosixPath(pattern)),
    )
  );
}

type Group = {
  before: Occurrence[];
  after: Occurrence[];
  reasons: Set<string>;
};
const fixed = (row: Occurrence) =>
  row.status === "closed" && row.reason === "already_fixed";

export function comparisonResult(
  database: DatabaseSync,
  before: Scan,
  after: Scan,
  previous: Map<string, Occurrence>,
  current: Map<string, Occurrence>,
  cached: Comparison | undefined,
  scope: Scope,
) {
  const registered = registeredSelection(database, after);
  const aliases = confirmedAliases(database, [
    ...previous.keys(),
    ...current.keys(),
  ]);
  const groups = new Map<string, Group>();
  const key = (row: Occurrence) => aliases.root(row.findingId);
  function group(row: Occurrence) {
    const id = key(row);
    if (!groups.has(id))
      groups.set(id, { before: [], after: [], reasons: new Set() });
    return groups.get(id)!;
  }
  const uncertain = new Map<string, string>();
  for (const side of ["before", "after"] as const) {
    const rows = side === "before" ? previous : current;
    // Matched rows lead each group in saved order, followed by other occurrences.
    const order = new Set<string>();
    for (const match of cached?.matches ?? []) {
      const ids = match[`${side}OccurrenceIds`];
      if (side === "before") group(rows.get(ids[0])!).reasons.add(match.reason);
      for (const id of ids) order.add(id);
    }
    for (const id of rows.keys()) order.add(id);
    for (const id of order) {
      const row = rows.get(id)!;
      group(row)[side].push(row);
    }
    for (const pair of cached?.uncertain ?? [])
      uncertain.set(pair[`${side}OccurrenceId`], pair.reason);
  }
  const first = (group: Group) => group.after[0] ?? group.before[0];
  const ordered = [...groups.values()].sort(
    (a, b) =>
      compareCodePoints(first(a).findingId, first(b).findingId) ||
      compareCodePoints(first(a).id, first(b).id),
  );
  const summary = {
    new: 0,
    persisting: 0,
    resolved: 0,
    not_observed: 0,
    reopened: 0,
    unknown: 0,
  };
  const findings = ordered.map(({ before, after, reasons }) => {
    const rows = after.length ? after : before;
    const selected = rows.reduce((a, b) =>
      severityOrder.indexOf(a.severity) <= severityOrder.indexOf(b.severity)
        ? a
        : b,
    );
    const { findingId, path, severity, title } = selected;
    const item: Record<string, unknown> = { findingId, path, severity, title };
    const ambiguous = rows.find((row) => uncertain.has(row.id));
    let status: keyof typeof summary;
    if (before.length && after.length) {
      status =
        before.some(fixed) && after.some((row) => row.status === "open")
          ? "reopened"
          : "persisting";
      item.matchReason = reasons.size ? [...reasons].join(" ") : sharedReason;
    } else if (ambiguous) {
      status = "unknown";
      item.reason = uncertain.get(ambiguous.id);
    } else if (after.length) status = "new";
    else if (!before.every((row) => covers(scope, row.path, registered))) {
      status = "unknown";
      item.reason =
        "The affected path was excluded or outside the later scope.";
    } else if (before.every(fixed)) status = "resolved";
    else {
      status = "not_observed";
      item.reason =
        "Not observed in the later scan; remediation has not been verified.";
    }
    for (const [side, entries] of Object.entries({ before, after })) {
      if (entries.length === 1) item[side + "OccurrenceId"] = entries[0].id;
      else if (entries.length)
        item[side + "OccurrenceIds"] = entries.map((row) => row.id);
    }
    if (after.length)
      item.triage = { closeReason: selected.reason, status: selected.status };
    summary[status]++;
    return { ...item, status };
  });
  const related = (cached?.related ?? []).flatMap((pair) => {
    const a = previous.get(pair.beforeOccurrenceId)!,
      b = current.get(pair.afterOccurrenceId)!;
    return key(a) === key(b)
      ? []
      : [{ ...pair, beforeTitle: a.title, afterTitle: b.title }];
  });
  return {
    beforeScanId: before.id,
    afterScanId: after.id,
    repository: before.path,
    findings,
    summary,
    ...(related.length ? { related } : {}),
  };
}
