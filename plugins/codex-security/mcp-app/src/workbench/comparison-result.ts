import { normalizePosixPath } from "../helpers/posix-path";
import type { DatabaseSync } from "node:sqlite";
import type { CoverageDocument, ScanRecord } from "../models";
import { completionScan, expectedCoverageMode } from "./completion-binding";
import {
  deferredFields,
  finalizedReview,
  manifestBound,
  unlinkedFollowUp,
} from "./scan-manifest";
import { leadsOnly, parseRecipe } from "./scan-metadata";
import { cleanWorktreeDigest, sourceForScan } from "./scan-source";
import { findingPathMatcher } from "../finding-scope";
import {
  registeredDiffPaths,
  registeredPathSelection,
  registeredScope,
} from "./scan-contract";
import { compareCodePoints } from "../helpers/json";
import { sharedReason } from "./finding-relations";
import { severityOrder } from "./collection-filters";
import {
  confirmedOccurrences,
  type Occurrence,
  type Scan,
} from "./comparison-history";
import type { Comparison } from "./comparison-save";

export type Scope = {
  includePaths: string[];
  excludePaths: string[];
  patterns: string[];
  sealed?: { scan: ScanRecord; mode: string; coverage?: CoverageDocument };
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
    .prepare(
      "SELECT mode,scope,source_scopes_json,recipe_json FROM scans WHERE id=?",
    )
    .get(scan.id)!;
  const scope = registeredScope(row);
  const excludePaths = scope.requiredExcludePaths;
  if (scan.mode === "diff") {
    const inventory = registeredDiffPaths(row.source_scopes_json);
    if (inventory !== undefined)
      return findingPathMatcher({
        includePaths: inventory ?? new Set<string>(),
        excludePaths,
      });
  }
  return findingPathMatcher({
    ...registeredPathSelection(scope),
    excludePaths,
  });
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

// A compact manifest summarizes deferred work but does not identify its
// paths. Use only the final review tied to the seal, never a draft checkpoint.
function verifiedPaths(database: DatabaseSync, after: Scan, scope: Scope) {
  const seal = scope.sealed;
  if (!seal || seal.scan.status !== "completed") return;
  const row = completionScan(database, after.id);
  if (
    row.launch_kind !== "scan" ||
    seal.scan.scope.validationMode === "custom_pending" ||
    (row.recipe_json && leadsOnly(parseRecipe(String(row.recipe_json))))
  )
    return;
  if (after.mode === "diff") {
    if (
      (row.diff_target_kind !== "commit" && row.diff_target_kind !== "range") ||
      row.diff_head_revision !== after.revision ||
      !registeredDiffPaths(row.source_scopes_json)
    )
      return;
  } else if (after.snapshot !== cleanWorktreeDigest) return;
  if (!manifestBound(row, seal.scan) || seal.mode !== expectedCoverageMode(row))
    return;
  const count = seal.scan.review?.deferredCount;
  const saved = finalizedReview(row);
  if (
    seal.coverage
      ? unlinkedFollowUp(seal.coverage)
      : saved?.unlinkedFollowUp !== false
  )
    return;
  const { deferredReview } = deferredFields(seal.coverage ?? saved, count);
  if (
    !deferredReview ||
    (count !== undefined && count !== deferredReview.length)
  )
    return;
  const source = sourceForScan(database, after.id)?.committedSelection();
  if (!source) return;
  const deferred = new Set<string>();
  for (const task of deferredReview) {
    if (!task.paths.length) return;
    for (const path of task.paths)
      deferred.add(
        source.canonical(path)?.canonicalPath ?? normalizePosixPath(path),
      );
  }
  return (path: string) => {
    const canonical = source.file(normalizePosixPath(path));
    if (!canonical || !covers(scope, canonical)) return false;
    for (const prefix of deferred)
      if (
        prefix === "." ||
        canonical === prefix ||
        canonical.startsWith(prefix + "/")
      )
        return false;
    return true;
  };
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
  const aliases = confirmedOccurrences(database, [
    ...previous.keys(),
    ...current.keys(),
  ]);
  const groups = new Map<string, Group>();
  const key = (row: Occurrence) => aliases.root(row.id);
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
  let verification: ReturnType<typeof verifiedPaths> | null = null;
  function resolved(rows: Occurrence[]) {
    if (
      !rows.every((row) => fixed(row) && row.fixedRevision === after.revision)
    )
      return false;
    try {
      if (verification === null)
        verification = verifiedPaths(database, after, scope);
      const verify = verification;
      return !!verify && rows.every((row) => row.paths.every(verify));
    } catch {
      // An unavailable checkout or missing Git object cannot prove a fix.
      return false;
    }
  }
  const findings = ordered.map(({ before, after, reasons }) => {
    const rows = after.length ? after : before;
    const selected = rows.reduce((a, b) =>
      severityOrder.indexOf(a.severity) <= severityOrder.indexOf(b.severity)
        ? a
        : b,
    );
    const { findingId, severity, title } = selected;
    const path = selected.paths[0] ?? null;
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
    else if (
      !before.every(
        (row) =>
          row.paths.length &&
          row.paths.every((p) => covers(scope, p, registered)),
      )
    ) {
      status = "unknown";
      item.reason =
        "The affected path was excluded or outside the later scope.";
    } else if (resolved(before)) status = "resolved";
    else {
      status = "not_observed";
      item.reason =
        "The later scan did not report this finding. Resolution requires a verified fix and sealed coverage at the scanned commit.";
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
