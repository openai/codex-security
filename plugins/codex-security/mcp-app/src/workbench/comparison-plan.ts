import type { DatabaseSync } from "node:sqlite";
import { stringifyJson } from "../helpers/json";
import { isRecord } from "../record";
import { iterateRows } from "./sqlite-rows";
import {
  FindingAliases,
  leadFlag,
  leadSources,
  matchedOccurrences,
  preservedLeadIds,
} from "./finding-groups";
import {
  matchingInput,
  occurrences,
  repositoryMatcher,
  scanOrder,
  scans,
  type Scan,
} from "./comparison-history";
import { normalizePosixPath } from "../helpers/posix-path";

type Input = Record<string, unknown>;
type Site = { anchor: unknown; id: unknown };
function sites(findings: Input[]) {
  const result = new Map<string, Site | null>();
  const rank = (role: unknown) =>
    role === "root_control"
      ? 0
      : role === "expected_control" || role === "concrete_implementation"
        ? 1
        : 2;
  for (const finding of findings) {
    const { identity, locations } = finding;
    if (!Array.isArray(locations) || locations.length === 0)
      return new Map<string, Site | null>();
    if (!isRecord(identity) || !locations.every(isRecord))
      throw new Error(
        "Matching requires valid finding identities and locations.",
      );
    const location = locations.reduce((a, b) =>
      rank(a.role) <= rank(b.role) ? a : b,
    );
    const { path, startLine, endLine = startLine } = location;
    if (
      typeof path !== "string" ||
      !finding.ruleId ||
      !identity.anchor ||
      !startLine
    )
      throw new Error(
        "Matching requires valid finding identities and locations.",
      );
    const key = stringifyJson(
      [
        finding.ruleId,
        identity.instance ?? null,
        normalizePosixPath(path),
        startLine,
        endLine,
      ],
      0,
    );
    result.set(
      key,
      result.has(key)
        ? null
        : { anchor: identity.anchor, id: finding.occurrenceId },
    );
  }
  return result;
}

function crossMode(
  before: Scan,
  after: Scan,
  previous: Input[],
  current: Input[],
  cache = new Map<string, ReturnType<typeof sites>>(),
) {
  if (
    (before.target !== after.target &&
      (before.generation === null || before.generation !== after.generation)) ||
    before.mode === after.mode ||
    ![before, after].every((scan) =>
      ["deep", "standard"].includes(scan.mode),
    ) ||
    before.revision !== after.revision ||
    before.snapshot === null ||
    before.snapshot !== after.snapshot ||
    !previous.length ||
    !current.length
  )
    return {};
  if (!cache.has(before.id)) cache.set(before.id, sites(previous));
  if (!cache.has(after.id)) cache.set(after.id, sites(current));
  const ids = [];
  for (const [site, old] of cache.get(before.id)!) {
    const now = cache.get(after.id)!.get(site);
    if (old && now && old.anchor !== now.anchor) ids.push(old.id, now.id);
  }
  return ids.length ? { crossModeOccurrenceIds: ids } : {};
}

// Keep unavailable scans in the timeline: their saved links still apply as
// soon as both endpoints precede or coincide with the batch being matched.
function matchingHistory(
  database: DatabaseSync,
  selected: Scan[],
  { exclude, force }: { exclude?: Set<string>; force?: boolean },
) {
  const order = new Map(selected.map((scan, index) => [scan.id, index]));
  const timeline: [string, string, number | null][][] = [];
  const leadIds = new Set<string>();
  for (const { scanId, finding } of preservedLeadIds(database, [
    ...order.keys(),
  ]))
    (timeline[order.get(scanId)!] ??= []).push([finding, finding, 1]);
  const rows = iterateRows(
    database.prepare(
      `
    SELECT json_array(a.scan_id,b.scan_id,a.finding_id,b.finding_id,
      EXISTS(SELECT 1 FROM finding_occurrences o JOIN scans s ON s.id=o.scan_id
        WHERE o.id IN (a.id,b.id) AND (${leadFlag}))) AS item
    ${matchedOccurrences}
    WHERE m.before_scan_id IN (SELECT value FROM json_each(?))`,
    ),
    [JSON.stringify(force ? [] : [...order.keys()])],
  );
  for (const row of rows) {
    const [a, b, first, last, lead] = JSON.parse(String(row.item)) as [
      string,
      string,
      string,
      string,
      number,
    ];
    if (!order.has(a) || !order.has(b) || (exclude?.has(a) && exclude.has(b)))
      continue;
    const index = Math.max(order.get(a)!, order.get(b)!);
    (timeline[index] ??= []).push([first, last, lead]);
  }
  const aliases = new FindingAliases();
  let next = 0;
  let groups: string[][] | undefined;
  return (through = selected.length - 1) => {
    for (; next <= through; next++) {
      const links = timeline[next];
      if (!links) continue;
      for (const [first, last, lead] of links) {
        aliases.link(first, last);
        if (lead) leadIds.add(first);
      }
      groups = undefined;
    }
    groups ??= aliases.groups();
    return {
      ...(groups.length ? { knownFindingGroups: groups } : {}),
      ...(leadIds.size ? { knownLeadIds: [...leadIds] } : {}),
    };
  };
}

export function matchingInputs(
  database: DatabaseSync,
  before: Scan,
  after: Scan,
  previous: Input[],
  current: Input[],
) {
  const sameRepository = repositoryMatcher(database);
  const history = scans(
    database,
    `status='complete' AND (
    (${leadSources}) OR EXISTS (SELECT 1 FROM scan_comparison_matches WHERE before_scan_id=scans.id)
    OR EXISTS (SELECT 1 FROM scan_comparisons c JOIN scan_comparison_matches USING (before_scan_id,after_scan_id)
      WHERE c.after_scan_id=scans.id))`,
    [],
  ).filter(
    (scan) => scanOrder(scan, after) <= 0 && sameRepository(scan, after),
  );
  const known = matchingHistory(database, history, {
    exclude: new Set([before.id, after.id]),
  });
  return {
    before: previous,
    after: current,
    ...crossMode(before, after, previous, current),
    ...known(),
  };
}

export type MatchingPlan = {
  repository: string;
  afterScanId?: string;
  force?: boolean;
  compact?: boolean;
};

export function matchingPlan(
  database: DatabaseSync,
  request: MatchingPlan,
  repository: string,
  selected: Scan[],
  available: Set<string>,
) {
  const compact =
    request.compact ??
    process.env.CODEX_SECURITY_MATCHING_PLAN_FORMAT === "compact";
  const sameRepository = repositoryMatcher(database);
  const force = request.force === true;
  const saved = new Set<string>();
  const pair = (a: string, b: string) => JSON.stringify([a, b].sort());
  if (!force && available.size > 1) {
    for (const row of iterateRows(
      database.prepare(
        `
      SELECT before_scan_id,after_scan_id FROM scan_comparisons
      WHERE before_scan_id IN (SELECT value FROM json_each(?))`,
      ),
      [JSON.stringify([...available])],
    ))
      saved.add(pair(String(row.before_scan_id), String(row.after_scan_id)));
  }
  const inputs = new Map<string, Input[]>();
  const requiresDetails = new Set<string>();
  const cache = new Map<string, ReturnType<typeof sites>>();
  const batches = [];
  let skippedPairs = 0;
  let known: ReturnType<typeof matchingHistory> | undefined;
  for (const [index, after] of selected.entries()) {
    if (
      !available.has(after.id) ||
      (request.afterScanId !== undefined && request.afterScanId !== after.id)
    )
      continue;
    const previous = selected.slice(0, index).filter((before) => {
      if (!available.has(before.id) || !sameRepository(before, after))
        return false;
      if (!saved.has(pair(before.id, after.id))) return true;
      skippedPairs++;
      return false;
    });
    if (!previous.length) continue;
    known ??= matchingHistory(database, selected, { force });
    for (const scan of [...previous, after]) {
      if (inputs.has(scan.id) || requiresDetails.has(scan.id)) continue;
      const rows = [...occurrences(database, scan.id, true).values()];
      if (rows.some((row) => row.details === "{}"))
        requiresDetails.add(scan.id);
      else inputs.set(scan.id, rows.map(matchingInput));
    }
    if (requiresDetails.size) continue;
    const current = inputs.get(after.id)!;
    batches.push({
      afterScanId: after.id,
      supportsBatchSave: true,
      saveIfMissing: !force,
      ...(compact ? {} : { afterFindings: current }),
      ...known(index),
      beforeScans: previous.map((before) => {
        const findings = inputs.get(before.id)!;
        return {
          scanId: before.id,
          ...(compact ? {} : { findings }),
          ...crossMode(before, after, findings, current, cache),
        };
      }),
    });
  }
  if (requiresDetails.size) return { requiresDetails };
  return {
    ...(compact ? { findingsByScanId: Object.fromEntries(inputs) } : {}),
    batches,
    repository,
    scanCount: selected.length,
    skippedPairs,
    unavailableScans: selected.length - available.size,
  };
}
