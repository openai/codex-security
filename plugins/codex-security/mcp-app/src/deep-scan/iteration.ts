import { isDeepStrictEqual } from "node:util";
import {
  scanDraftInputSchema,
  type ScanDraftInput,
} from "../artifact-scan-draft.js";
import { z } from "zod";
import { asRecord, canonicalJson } from "../record.js";
import { addScanCoverage, type ScanUnion } from "./artifact-validation.js";
import type { AcceptedDiscovery } from "./worker-runner.js";
import { errorMessage, exceedsContext } from "./errors.js";
import {
  checkSameFix,
  compareRecords,
  compareWithinContext,
  equalRepairs,
  type PairVerdicts,
} from "./same-fix.js";

const findingSchema = scanDraftInputSchema.shape.findings.element;
type Finding = ScanDraftInput["findings"][number];
export type ComparisonReport = ReturnType<typeof report>;
export type CompareReports = <T>(
  prompt: string,
  schema: { properties: object },
  read: (response: string) => T,
) => Promise<T>;

function report(finding: Finding, retained: boolean) {
  // The union collects every citation. Compare the original report's own locations.
  const first = retained
    ? finding.provenance.sourceFindings?.[0]?.finding
    : undefined;
  const locations =
    first?.title === finding.title
      ? findingSchema.shape.locations.safeParse(first.locations).data
      : undefined;
  const cause =
    typeof finding.rootCause === "string"
      ? finding.rootCause
      : finding.rootCause?.summary;
  return {
    rule: finding.ruleId,
    identity: finding.identity,
    title: finding.title,
    fix: finding.remediation,
    validation: finding.validation,
    attackPath: finding.attackPath,
    rootCause: finding.rootCause,
    codeEvidenceIds: finding.codeEvidence?.map(({ id }) => id),
    locations: (locations ?? finding.locations).map(
      ({ path, startLine, endLine, role }) =>
        [path, startLine, endLine, role] as const,
    ),
    evidence: [
      ...[finding.title, finding.summary, cause].flatMap((text) =>
        (text?.split(/(?<=[.!?])\s+/u) ?? []).map(
          (sentence) => [null, sentence] as const,
        ),
      ),
      ...(finding.codeEvidence ?? []).map(
        ({ path, code }) => [path, code] as const,
      ),
    ],
  };
}

function hasAdditionalSink(
  finding: ComparisonReport,
  other: ComparisonReport,
  differentWeakness: boolean,
) {
  const files = new Set(
    [...other.locations, ...other.evidence].map(([path]) => path),
  );
  const sinks = finding.locations.filter(([, , , role]) =>
    /(?:^|[^a-z])sink(?:$|[^a-z])/i.test(role ?? ""),
  );
  if (!sinks.some(([path]) => !files.has(path))) return false;
  const shared = new Set(
    sinks.map(([path]) => path).filter((path) => files.has(path)),
  );
  // If both name several affected endpoints, preserve a report that also names another.
  return shared.size > 1 || (differentWeakness && shared.size > 0);
}

function separateSinks(
  a: Finding,
  b: Finding,
  left = report(a, false),
  right = report(b, false),
) {
  const weaknesses = a.taxonomy.cwe;
  const other = b.taxonomy.cwe;
  const differentWeakness =
    weaknesses.length > 0 &&
    other.length > 0 &&
    !weaknesses.some((cwe) => other.includes(cwe));
  return (
    hasAdditionalSink(left, right, differentWeakness) ||
    hasAdditionalSink(right, left, differentWeakness)
  );
}

// CJK prose can touch an ASCII slug. Keep other letters and all numbers in words.
const cjkLetter =
  /(?=\p{L})[\p{scx=Han}\p{scx=Hiragana}\p{scx=Katakana}\p{scx=Hangul}]/gu;

function namesInstance(finding: Record<string, unknown>, instance: string) {
  const cause =
    typeof finding.rootCause === "string"
      ? finding.rootCause
      : asRecord(finding.rootCause)?.summary;
  const slug = instance.toLowerCase();
  return [finding.title, finding.summary, cause].some((value) => {
    if (typeof value !== "string") return false;
    const text = value.toLowerCase();
    if (!text.includes(slug)) return false;
    const words = text.replace(cjkLetter, " ");
    for (const { index } of words.matchAll(/[\p{L}\p{N}_]+/gu)) {
      if (
        words.startsWith(slug, index) &&
        !/^[\p{L}\p{N}_]/u.test(words.slice(index + slug.length))
      )
        return true;
    }
    return false;
  });
}

// A source can identify a second missing control in a different file, such as
// an authorization check beyond the login check shared by both reports.
function hasAdditionalControl(a: Finding, b: Finding) {
  if (
    !b.taxonomy.cwe.length ||
    !a.taxonomy.cwe.some((cwe) => !b.taxonomy.cwe.includes(cwe))
  )
    return false;
  return a.locations.some(
    ({ role, path }) =>
      (role === "control" || role === "root_control") &&
      !b.locations.some((l) => l.path === path) &&
      !b.codeEvidence?.some((e) => e.path === path),
  );
}

function separateControls(a: Finding, b: Finding) {
  return hasAdditionalControl(a, b) || hasAdditionalControl(b, a);
}

function sourcesNeedSeparateReports(a: Finding, b: Finding) {
  return a.provenance.sourceFindings?.some((left, i) => {
    const worker = left.id.slice(0, left.id.lastIndexOf(":") + 1);
    const source = left.finding as Finding;
    return b.provenance.sourceFindings?.some((right, j) => {
      const other = right.finding as Finding;
      if (distinctIdentity(source, other, right.id.startsWith(worker)))
        return true;
      return (
        separateControls(source, other) ||
        ((i > 0 || j > 0) && separateSinks(source, other))
      );
    });
  });
}

function distinctIdentity(
  source: Finding,
  member: Record<string, unknown>,
  sameScan: boolean,
) {
  const identity = asRecord(member.identity);
  if (!source.identity?.anchor || !identity?.anchor) return false;
  // One Standard scan deliberately assigned different identities. Other scans can name the same bug differently.
  if (sameScan && source.identity.anchor !== identity.anchor) return true;
  const sourceInstance = source.identity.instance;
  const otherInstance = identity.instance;
  if (
    !sourceInstance ||
    typeof otherInstance !== "string" ||
    sourceInstance === otherInstance
  )
    return false;
  return (
    (source.ruleId === member.ruleId &&
      source.identity.anchor === identity.anchor) ||
    (namesInstance(source, sourceInstance) &&
      !namesInstance(member, sourceInstance)) ||
    (namesInstance(member, otherInstance) &&
      !namesInstance(source, otherInstance))
  );
}

// JSON object field order has no meaning, including inside extension fields.
function findingContent({ provenance, ...fields }: Record<string, unknown>) {
  return canonicalJson(fields);
}

function addLocations(finding: Finding, source: Pick<Finding, "locations">) {
  for (const location of source.locations) {
    const sameRange = finding.locations.filter(
      (l) =>
        l.path === location.path &&
        l.startLine === location.startLine &&
        (l.endLine ?? l.startLine) === (location.endLine ?? location.startLine),
    );
    if (sameRange.some((l) => !location.role || l.role === location.role))
      continue;
    const unclassified = sameRange.find((l) => !l.role);
    if (unclassified) unclassified.role = location.role;
    else finding.locations.push(structuredClone(location));
  }
}

// Keep the original repair groups as comparison inputs even after two reports
// are published as one. A later batch must see the same reports after a resume.
const repairGroupSchema = z.strictObject({
  order: z.int().nonnegative(),
  sources: z.array(z.string()),
  representative: findingSchema.optional(),
});
const repairGroupsSchema = z.array(repairGroupSchema);
type RepairGroup = z.infer<typeof repairGroupSchema>;

function sourceIds(finding: Finding) {
  return (
    finding.provenance.sourceFindingIds ??
    finding.provenance.sourceFindings?.map(({ id }) => id) ??
    []
  );
}

// The persisted schema accepts partial original records from older reducers.
// Only groups with all their original reports can enter semantic comparisons.
function hasCompleteSources(finding: Finding) {
  const ids = sourceIds(finding);
  const sources = finding.provenance.sourceFindings ?? [];
  const known = new Set(sources.map(({ id }) => id));
  return (
    ids.length > 0 &&
    ids.length === sources.length &&
    known.size === ids.length &&
    ids.every((id) => known.has(id)) &&
    sources.every(({ finding }) => findingSchema.safeParse(finding).success)
  );
}

function withoutSourceHistory(finding: Finding): Finding {
  const {
    sourceFindingIds,
    sourceFindings,
    deepScanRepairGroups,
    deepScanPublicationIdentity,
    ...provenance
  } = finding.provenance;
  return { ...finding, provenance };
}

function restoreRepresentative(
  [first, ...rest]: NonNullable<Finding["provenance"]["sourceFindings"]>,
  representative?: Finding,
) {
  // A saved representative has already passed repairGroupSchema. Keep its
  // original citations separate from the merged locations.
  const finding = representative
    ? structuredClone(representative)
    : findingSchema.safeParse(first?.finding).data;
  if (!finding) return;
  for (const member of rest) {
    const locations = findingSchema.shape.locations.safeParse(
      member.finding.locations,
    ).data;
    if (!locations) return;
    addLocations(finding, { locations });
  }
  return finding;
}

// The previous reducer could synthesize an accepted finding. Most modern
// groups can be rebuilt directly from their first source and citations.
function savedRepresentative(finding: Finding) {
  const members = finding.provenance.sourceFindings;
  if (!members?.length) return;
  const accepted = withoutSourceHistory(finding);
  const primary = restoreRepresentative(members);
  if (!primary || !isDeepStrictEqual(withoutSourceHistory(primary), accepted))
    return accepted;
}

type RestoredGroup = {
  finding: Finding;
  target: number;
  representative?: Finding;
  restoredWithoutGroups?: boolean;
};
function restoreRepairGroups(findings: Finding[]): RestoredGroup[] {
  function visibleGroups() {
    // Pre-rewrite reducers could write arbitrary fields in provenance.
    return findings.map((finding, target) => {
      delete finding.provenance.deepScanRepairGroups;
      return { finding, target, restoredWithoutGroups: true };
    });
  }
  if (findings[0]?.provenance.deepScanRepairGroups === undefined)
    return visibleGroups();

  const groups = new Map<number, RestoredGroup>();
  let previousTarget = -1;
  for (const visible of findings) {
    const parts = repairGroupsSchema.safeParse(
      visible.provenance.deepScanRepairGroups,
    ).data;
    if (!parts?.[0] || parts[0].order <= previousTarget) return visibleGroups();
    const { order: target, sources, representative } = parts[0];
    previousTarget = target;
    if (parts.length === 1) {
      // Singletons already carry the visible report, even if a legacy source
      // has only a title or a reference with no archived finding.
      const ids = sourceIds(visible);
      if (
        groups.has(target) ||
        ids.length !== sources.length ||
        !ids.every((id, i) => id === sources[i])
      )
        return visibleGroups();
      delete visible.provenance.deepScanRepairGroups;
      groups.set(target, {
        finding: visible,
        target,
        representative,
      });
      continue;
    }
    const originals = new Map(
      visible.provenance.sourceFindings?.map((source) => [source.id, source]),
    );
    for (const { order, sources, representative } of parts) {
      if (!sources.length || order < target || groups.has(order))
        return visibleGroups();
      const members = [];
      for (const id of sources) {
        const source = originals.get(id);
        if (!source) return visibleGroups();
        originals.delete(id);
        members.push(source);
      }
      const original = restoreRepresentative(members, representative);
      if (!original) return visibleGroups();
      const finding = withoutSourceHistory(original);
      // On a split only the original primary group keeps the published ID.
      if (order === target && visible.provenance.deepScanPublicationIdentity)
        finding.provenance.deepScanPublicationIdentity =
          visible.provenance.deepScanPublicationIdentity;
      finding.provenance.sourceFindingIds = sources;
      finding.provenance.sourceFindings = members;

      groups.set(order, { finding, target, representative });
    }
    if (originals.size) return visibleGroups();
  }
  // Validate the dense sequence before assigning any array indexes.
  const ordered = [];
  for (let order = 0; order < groups.size; order++) {
    const group = groups.get(order);
    if (!group) return visibleGroups();
    ordered.push(group);
  }
  return ordered;
}

export async function mergeBatch(
  aggregate: ScanUnion,
  workers: AcceptedDiscovery[],
  scanDir: string,
  compare: CompareReports,
  onError: (error: unknown) => void,
): Promise<number[]> {
  const retained = restoreRepairGroups(aggregate.findings).map((group, id) => ({
    ...group,
    id,
    worker: -1,
    members: [id],
  }));
  const priorTargets = retained.map(({ target }) => target);
  const previous = retained.length;
  const originals = [
    ...retained.map(({ finding }) => finding),
    ...workers.flatMap((worker) => worker.result.findings),
  ];
  const exact = originals.map(findingContent);
  const copies = new Map<string, (typeof retained)[number]>();
  const incomplete = new Set<number>();
  for (const group of retained) {
    copies.set(exact[group.id]!, group);
    if (!hasCompleteSources(group.finding)) {
      incomplete.add(group.target);
      continue;
    }
    // A legacy checkpoint can include all originals without the separate ID array.
    group.finding.provenance.sourceFindingIds ??= sourceIds(group.finding);
    for (const source of group.finding.provenance.sourceFindings ?? [])
      copies.set(findingContent(source.finding), group);
  }
  let repairs: Map<number, number[] | undefined> | undefined;
  const fallback = new Map<number, PairVerdicts>();
  let records: ComparisonReport[] = [];
  let limitation: string | undefined;
  const incoming = exact.slice(previous);
  const needsComparison = previous
    ? incoming.some((key) => !copies.has(key))
    : incoming.some((key) => key !== incoming[0]);
  if (needsComparison) {
    // Send each distinct report once, even when we must retry in smaller groups.
    // Every occurrence keeps its original index for provenance and counts.
    const idsByReport = [
      ...Map.groupBy(exact.keys(), (id) => exact[id]!).values(),
    ];
    try {
      records = originals.map((finding, id) => report(finding, id < previous));
      const keys = await compareRecords(
        idsByReport.map(([first]) => records[first]!),
        compare,
      );
      repairs = new Map();
      for (const [index, ids] of idsByReport.entries()) {
        if (!keys.has(index)) continue;
        for (const id of ids) repairs.set(id, keys.get(index));
      }

      if (repairs.size < records.length)
        limitation = `Deep Scan comparison omitted ${records.length - repairs.size} of ${records.length} reports from its repair assignments.`;
    } catch (error) {
      onError(error);
      limitation = `Deep Scan could not compare this batch for duplicates: ${errorMessage(error)}`;
      if (exceedsContext(error) && records.length > 2) {
        limitation +=
          " Retried reports with shared files in smaller comparisons. Pairs that could not fit were kept separate.";
        try {
          await compareWithinContext(
            records,
            idsByReport,
            previous,
            compare,
            fallback,
          );
        } catch (retryError) {
          onError(retryError);
          limitation += ` Smaller comparisons stopped: ${errorMessage(retryError)}`;
        }
      }
    }
  }
  const lastChange = new Map<number, number>();
  let id = previous;
  for (const [workerIndex, worker] of workers.entries()) {
    for (const [index, source] of worker.result.findings.entries()) {
      const copy = copies.get(exact[id]!);
      const key = repairs?.get(id);
      const earlier = fallback.get(id);
      let group =
        copy ??
        retained.find((prior) => {
          if (incomplete.has(prior.target)) return false;
          // Pairwise matches need not be transitive. Check every distinct member.
          const sameRepair =
            equalRepairs(key, repairs?.get(prior.id)) ||
            (earlier &&
              prior.members.every((member) => earlier.get(member) === "match"));
          if (!sameRepair) return false;
          if (
            separateSinks(
              source,
              prior.finding,
              records[id]!,
              records[prior.id]!,
            )
          )
            return false;
          return (
            !distinctIdentity(source, prior.finding, false) &&
            !(prior.finding.provenance.sourceFindings ?? []).some(
              ({ id, finding }) =>
                distinctIdentity(
                  source,
                  finding,
                  id.startsWith(worker.id + ":"),
                ) || separateControls(source, finding as Finding),
            )
          );
        });
      if (!group) {
        const finding = structuredClone(withoutSourceHistory(source));
        group = { id, finding, worker: workerIndex, target: id, members: [id] };
        retained.push(group);
      } else {
        if (!repairs && !copy) group.members.push(id);
        addLocations(group.finding, source);
        if (!copy && group.id < previous) {
          // Workers arrive in dispatch order. Remember the last change to each
          // published group and the worker responsible for each separate path.
          lastChange.set(group.target, workerIndex);
          if (group.target !== group.id) group.worker = workerIndex;
        }
      }
      const sourceId = `${worker.id}:${index}`;
      copies.set(exact[id]!, group);
      const { finding } = group;
      (finding.provenance.sourceFindingIds ??= sourceIds(finding)).push(
        sourceId,
      );
      (finding.provenance.sourceFindings ??= []).push({
        id: sourceId,
        finding: structuredClone(source),
      });
      id++;
    }
    addScanCoverage(aggregate, worker, scanDir);
    const scope = worker.result.scope;
    if (scope) {
      const merged = { ...scope, ...aggregate.scope };
      for (const field of ["artifactsReviewed", "limitations"] as const) {
        if (scope[field]) {
          merged[field] = [
            ...new Set([...(aggregate.scope?.[field] ?? []), ...scope[field]]),
          ];
        }
      }
      aggregate.scope = merged;
    }
  }
  // A later worker can add a separately fixable path to a previously merged group.
  for (const group of retained.slice(0, previous)) {
    const worker = lastChange.get(group.target);
    if (worker === undefined || group.target === group.id) continue;
    group.target = group.id;
    if (group.worker < 0) group.worker = worker;
  }
  if (
    (repairs || fallback.size) &&
    retained.some((group) => group.worker >= 0)
  ) {
    const sources = new Map<number, Record<string, unknown>[]>();
    for (const group of retained) {
      if (incomplete.has(group.target)) continue;
      const members = sources.get(group.target) ?? [];
      members.push(
        ...group.finding.provenance.sourceFindings!.map((s) => s.finding),
      );
      sources.set(group.target, members);
    }
    const reviewFailures = new Set<string>();
    const matches = await checkSameFix(
      retained.filter(
        (group) => group.target === group.id && !incomplete.has(group.target),
      ),
      priorTargets,
      records,
      repairs ?? new Map<number, number[] | undefined>(),
      sources,
      compare,
      (error) => {
        onError(error);
        reviewFailures.add(errorMessage(error));
      },
      repairs
        ? undefined
        : (left, right) => fallback.get(right)?.has(left) ?? false,
    );
    if (reviewFailures.size) {
      limitation = [
        limitation,
        `Deep Scan could not check disputed duplicates: ${[...reviewFailures].join(" / ")}`,
      ]
        .filter(Boolean)
        .join(" ");
    }
    if (matches.size) {
      const kept = new Map<number, typeof retained>();
      for (const group of retained) {
        const earlier = matches.get(group.id);
        if (earlier) {
          for (const [id, members] of kept) {
            if (
              earlier.has(id) &&
              members.every(
                (member) =>
                  (member.worker < 0 || earlier.has(member.id)) &&
                  !sourcesNeedSeparateReports(member.finding, group.finding),
              )
            ) {
              group.target = id;
              break;
            }
          }
        }
        const members = kept.get(group.target) ?? [];
        members.push(group);
        kept.set(group.target, members);
      }
    }
  }
  if (retained.every((group) => group.target === group.id)) {
    aggregate.findings = retained.map(({ finding }) => finding);
  } else {
    const visible = new Map<number, Finding>();
    for (const [order, group] of retained.entries()) {
      let target = visible.get(group.target);
      if (!target) {
        target = structuredClone(group.finding);
        target.provenance.deepScanRepairGroups = [];
        visible.set(group.target, target);
      } else {
        addLocations(target, group.finding);
        target.provenance.sourceFindingIds!.push(
          ...group.finding.provenance.sourceFindingIds!,
        );
        target.provenance.sourceFindings!.push(
          ...group.finding.provenance.sourceFindings!,
        );
      }
      const representative = group.restoredWithoutGroups
        ? savedRepresentative(group.finding)
        : group.representative;
      (target.provenance.deepScanRepairGroups as RepairGroup[]).push({
        order,
        sources: sourceIds(group.finding),
        ...(representative && { representative }),
      });
    }
    aggregate.findings = [...visible.values()];
  }
  if (limitation) {
    aggregate.scope = {
      ...aggregate.scope,
      limitations: [
        ...new Set([...(aggregate.scope?.limitations ?? []), limitation]),
      ],
    };
  }
  const newCounts = workers.map(() => 0);
  for (const { id, target, worker } of retained)
    if (worker >= 0 && id === target) newCounts[worker]!++;
  return newCounts;
}
