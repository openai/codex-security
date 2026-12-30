import { z } from "zod";
import { affectedSymbols, type FrozenDependencyAdvisory } from "../advisory.js";
import type {
  DependencySearch,
  DependencyReviewReference,
  DependencyUse,
  DependencyVerdict,
  ReviewedDependencyUse,
} from "../reachability.js";
import * as packet from "../analyzers/stacks/packet.js";
import {
  premiseKey,
  type PremiseRef,
} from "../analyzers/repository/review-queue.js";
import {
  checkReportSchema,
  type ExploitabilityAnalysis,
  type ExploitabilityResult,
} from "./schema.js";
import { compareTimestamps } from "../../timestamps.js";
import { canonicalJson, isRecord } from "../../record.js";
import { dependencyRecordHash } from "../record-hash.js";
import { dependencyVerdictLabels } from "../reachability.js";

export type { DependencyReviewReference };
type DependencyCoverageDisposition = NonNullable<
  ExploitabilityAnalysis["coverage"]
>["dispositions"][number];

// Coverage carries IDs and counts. The inspector reads only the original
// frame selections published in the evidence ledger.
const match = z.object({ sinkId: z.string(), rawIndex: z.int().nonnegative() });
const captureSummary = z.object({
  id: z.string(),
  receiptId: z.string(),
  status: z.enum(["observed", "no_match", "no_coverage"]),
  origin: packet.stackCaptureSchema.shape.origin,
  query: packet.stackCaptureSchema.shape.query,
  labels: packet.stackObservationSchema.shape.labels,
  observedAt: packet.stackObservationSchema.shape.observedAt,
  capturedFrameCount: z.int().nonnegative().optional(),
  sinkMatches: z.array(match),
  leads: z.array(match),
});
export type ReportObservation = z.infer<typeof captureSummary> & {
  frames: {
    rawIndex: number;
    frame: z.infer<typeof packet.stackFrameSchema>;
  }[];
};

function capturedObservations(analysis: ExploitabilityAnalysis) {
  const ids = new Set(analysis.coverage?.observations?.ids);
  const captures = new Map<string, ReportObservation>();
  if (!ids.size) return captures;
  const receipts = analysis.evidence?.receipts ?? {};
  for (const [key, value] of Object.entries(receipts)) {
    if (
      !isRecord(value) ||
      value["server"] !== "stack-packet" ||
      value["tool"] !== "capture" ||
      value["receiptId"] !== key ||
      !ids.has(String(value["id"]))
    )
      continue;
    const summary = captureSummary.parse(value);
    const item: ReportObservation = { ...summary, frames: [] };
    captures.set(item.id, item);
  }
  return captures;
}
export type { ExploitabilityAnalysis };
export type Advisory = FrozenDependencyAdvisory & { overview?: string };
type Source = DependencyUse["evidence"][number];
export type Excerpt = Source & { text: string; citationIndex: number };
export type Citation = Excerpt | (Source & { text?: never });
type WithExcerpts<T> = Omit<T, "evidence"> & { evidence: Citation[] };
type DependencyReportProof = NonNullable<ReviewedDependencyUse["proof"]>;
export type Site = NonNullable<DependencyReportProof["sink"]>["callSite"];
export type StepKind = "source" | "handoff" | "sink";
type Anchor = {
  path: string;
  line: number;
  kind: "call" | "reference";
};
type SourceRef = Extract<DependencyReviewReference, { kind: "source" }>;
type ReceiptRef = Extract<DependencyReviewReference, { kind: "receipt" }>;
type ReceiptDetails = { server?: string; tool?: string; outcome?: string };
type Entry = {
  id: string;
  analyzer: ExploitabilityAnalysis["analyzer"];
  capture?: ReportObservation;
  reviewReason?: string;
  anchor?: Anchor;
  label: string;
  claimDecisions?: { ref: PremiseRef; reason?: string }[];
  unconfirmedServices: boolean;
  receipts: (ReceiptRef & ReceiptDetails)[];
};
type PreparedCheck = {
  findings: Finding[];
  dismissed: Finding[];
};
export type Finding = Entry &
  (
    | {
        kind: "use";
        item: WithExcerpts<ReviewedDependencyUse>;
      }
    | { kind: "coverage"; item: WithExcerpts<DependencyCoverageDisposition> }
  );
export type Report = ReturnType<typeof prepareDependencyReport>;
export type Section = Report["sections"][number];

export const conditionLabels = {
  met: "Met",
  unknown: "Unknown",
  ruled_out: "Ruled out",
};
export const findingLabels = {
  ...dependencyVerdictLabels,
  unresolved: "Unresolved candidate",
};
export const findingState = (f: Finding) =>
  f.kind === "coverage" ? "unresolved" : f.item.verdict;

const findingOrder = [
  "exploitable",
  "potentially_exploitable",
  "unknown",
  "unresolved",
  "ruled_out",
] as const;
export const verdictOrder: DependencyVerdict[] = findingOrder.filter(
  (state) => state !== "unresolved",
);

export function prepareDependencyReport(value: unknown, view?: "summary") {
  const report = checkReportSchema.parse(value);
  const reason = "reason" in report ? report.reason : undefined;
  const title =
    report.subject.kind === "advisory"
      ? report.subject.id
      : report.subject.kind === "package"
        ? `${report.subject.ecosystem}:${report.subject.name}`
        : "First-party findings";
  const sections = report.vulnerabilities.map((vulnerability, index) => {
    const result: ExploitabilityResult | null = vulnerability.result;
    if (vulnerability.kind === "finding")
      return {
        title: `${vulnerability.id} · ${vulnerability.title}`,
        firstParty: vulnerability,
        result,
        analyses: [],
        observations: [],
      };
    const { analyses, findings } = vulnerability;
    const ids = findings.map((_, i) => "use-" + (index + 1) + "-" + (i + 1));
    const prepared: PreparedCheck = { findings: [], dismissed: [] };
    const observations: ReportObservation[] = [];
    let dispositionIndex = 0;
    for (const analysis of analyses) {
      const { analyzer, coverage, audit } = analysis;
      const reviews = new Map(
        audit?.reviews?.map((r) => [r.assessmentId, r.reason]),
      );
      const rows: Finding[] = [];
      for (const [i, item] of findings.entries()) {
        if (item.analyzer === analyzer)
          rows.push({
            ...prepareEntry(item, item.proof),
            id: ids[i]!,
            kind: "use",
            analyzer,
            item,
          });
      }
      for (const item of coverage?.dispositions ?? []) {
        rows.push({
          ...prepareEntry(item),
          id: "coverage-" + (index + 1) + "-" + ++dispositionIndex,
          kind: "coverage",
          analyzer,
          item,
        });
      }
      const captures = capturedObservations(analysis);
      for (const observation of captures.values())
        observations.push(observation);
      for (const finding of rows) {
        const id = finding.item.conclusionClaim?.id;
        if (id) finding.reviewReason = reviews.get(id);
        const capture =
          finding.item.observationId &&
          captures.get(finding.item.observationId);
        if (capture) finding.capture = { ...capture, frames: [] };
        if (finding.kind === "coverage" && finding.item.kind === "dismissed")
          prepared.dismissed.push(finding);
        else prepared.findings.push(finding);
      }
      if (view !== "summary") {
        prepareEvidence(analysis, rows);
        attachReceiptDetails(analysis, rows);
      }
    }
    // Stable sorting keeps findings with the same verdict in input order.
    const rank = (f: Finding) => findingOrder.indexOf(findingState(f));
    prepared.findings.sort((a, b) => rank(a) - rank(b));
    // Synthesis can remain pending after an analyzer has already finished.
    const status =
      vulnerability.status === "pending" &&
      analyses.some((a) => a.status === "complete")
        ? "blocked"
        : vulnerability.status;
    return {
      title:
        vulnerability.kind === "advisory"
          ? vulnerability.id
          : "Supplied advisory",
      result,
      analyses,
      observations,
      target: report.target,
      resultFindingIds: vulnerability.result?.findingRefs
        .map((ref) => ids[ref])
        .filter((id): id is string => !!id),
      prepared,
      incomplete:
        status !== "complete"
          ? {
              status,
              heading:
                status === "pending" ? "Not started" : "Investigation blocked",
              reason:
                analyses.find((a) => a.status === status && a.reason)?.reason ??
                reason ??
                "Investigation did not complete.",
            }
          : undefined,
    };
  });
  return {
    status: report.status,
    reason,
    target: report.target,
    title,
    subjectKind: report.subject.kind,
    description: report.vulnerabilities.find((v) => v.kind === "hypothesis")
      ?.description,
    sections,
  };
}

export function containsSource(range: Omit<SourceRef, "kind">, ref: SourceRef) {
  return (
    range.path === ref.path &&
    range.commit === ref.commit &&
    range.startLine <= ref.startLine &&
    ref.endLine <= range.endLine
  );
}

function receiptKey(id: string, digest: string, selection?: unknown) {
  return canonicalJson([id, digest, selection ?? null]);
}

export function receiptReferenceKey(ref: ReceiptRef) {
  return receiptKey(ref.receiptId, ref.originalPayloadSha256, ref.selection);
}

// Whole tool replies are stored by record hash. Selected rows carry a pointer
// to that reply and its original payload digest. Never copy tool arguments or
// results into the display metadata.
function attachReceiptDetails(
  repo: ExploitabilityAnalysis,
  findings: Finding[],
) {
  if (!repo.evidence) return;
  const refs = findings.flatMap(({ receipts, capture }) =>
    receipts.map((ref) => ({ ref, capture })),
  );
  if (!refs.length) return;
  const requested = new Set(refs.map(({ ref }) => ref.receiptId));
  const byKey = Map.groupBy(refs, ({ ref }) => receiptReferenceKey(ref));
  const text = (value: unknown) =>
    typeof value === "string" ? value : undefined;
  for (const [id, raw] of Object.entries(repo.evidence.receipts)) {
    if (!isRecord(raw)) continue;
    const server = text(raw["server"]);
    const outcome = text(raw["outcome"]);
    if (raw["sha256"] === id && requested.has(id) && isRecord(raw["result"])) {
      const { sha256: _sha, ...record } = raw;
      if (dependencyRecordHash(record) !== id) continue;
      const key = receiptKey(id, dependencyRecordHash(raw["result"]));
      for (const { ref } of byKey.get(key) ?? [])
        Object.assign(ref, { server, tool: text(raw["tool"]), outcome });
      continue;
    }
    const receiptId = text(raw["receiptId"]);
    const digest = text(raw["originalPayloadSha256"]);
    if (!receiptId || !digest || !requested.has(receiptId)) continue;
    const selection = raw["selection"];
    const matches = byKey.get(receiptKey(receiptId, digest, selection));
    if (!matches) continue;
    const origin = raw["origin"];
    const tool = isRecord(origin) ? origin["tool"] : raw["tool"];
    const details = {
      server,
      tool: text(isRecord(tool) ? tool["name"] : tool),
      outcome,
    };
    for (const { ref } of matches) Object.assign(ref, details);

    // Older summaries omit the digest. In either format the finding must
    // select this exact frame from its own observation's receipt.
    if (
      server !== "stack-packet" ||
      raw["tool"] !== "capture" ||
      !isRecord(selection)
    )
      continue;
    const summary = repo.evidence.receipts[receiptId];
    if (
      !isRecord(summary) ||
      (summary["originalPayloadSha256"] !== undefined &&
        summary["originalPayloadSha256"] !== digest)
    )
      continue;
    const rawIndex = packet.selectedFrameIndex(selection["record"]);
    if (rawIndex === undefined) continue;
    for (const { capture } of matches) {
      if (capture?.receiptId !== receiptId) continue;
      capture.frames.push({
        rawIndex,
        frame: packet.stackFrameSchema.parse(raw["result"]),
      });
    }
  }
}

function reviewedSource(item: Finding["item"], ref: SourceRef) {
  return (
    ref.startLine <= ref.endLine &&
    item.decidingEvidence?.some(
      (r) => r.kind === "source" && containsSource(r, ref),
    )
  );
}

export function tagsFor(finding: Finding) {
  const p = finding.item.place;
  const names = [
    p?.environment && `env:${p.environment}`,
    p?.variant && `variant:${p.variant}`,
    p?.role && `role:${p.role}`,
    p?.platform && `platform:${p.platform}`,
    p && p.kind !== "unknown" && `kind:${p.kind}`,
  ].filter((name): name is string => !!name);
  return [...new Set(names)];
}
// Values stay unformatted until the chosen output escapes them.
export function captureFields(
  a: ReportObservation,
): [string, string | undefined][] {
  const query = a.query;
  return [
    ["Receipt", a.receiptId],
    ["Capture", a.id],
    ["Origin", a.origin],
    ["Result", a.status.replaceAll("_", " ")],
    ["Observed at", a.observedAt],
    ["Assessed frame indices", a.frames.map((f) => f.rawIndex).join(", ")],
    ["Search coverage", packet.searchCoverage(query)],
    [
      "Search window",
      query?.window && query.window.start + " to " + query.window.end,
    ],
  ];
}

export function blockMetadata(
  analysis: ExploitabilityAnalysis,
): [string, string][] {
  const block = analysis.audit?.block;
  if (analysis.status !== "blocked" || !block) return [];
  // Older reports can contain just the reason. Other block fields are optional.
  const { affectedScope, evidenceReferences } = block;
  const fields: [string, string][] = [];
  if (typeof affectedScope === "string" && affectedScope)
    fields.push(["Affected scope", affectedScope]);
  if (Array.isArray(evidenceReferences)) {
    const references = evidenceReferences.filter(
      (id) => typeof id === "string",
    );
    if (references.length)
      fields.push(["Evidence references", references.join(" · ")]);
  }
  return fields;
}

export function searchMetadata(s: DependencySearch): [string, string | null][] {
  return [
    ["Started", s.startedAt],
    ["Finished", s.finishedAt],
    ["Result", s.result.replaceAll("_", " ")],
    ["Completeness", s.completeness],
  ];
}

export function searchSelectors(a: ReportObservation): [string, string][] {
  return Object.entries(a.query?.selectors ?? {}).map(([key, value]) => [
    key,
    typeof value === "string" ? value : JSON.stringify(value),
  ]);
}

export function placeScope(f: Finding) {
  const p = f.item.place;
  return [p?.workload, p?.environment, p?.variant, p?.platform];
}

export function captureContext(a: ReportObservation) {
  const window = a.query?.window;
  return [
    a.origin,
    ...Object.entries(a.labels ?? {}).map(([key, value]) => `${key}=${value}`),
    ...searchSelectors(a).map(([key, value]) => `selector ${key}=${value}`),
    window && `${window.start} to ${window.end}`,
  ]
    .filter(Boolean)
    .join(" · ");
}

function isSourceEvent(
  analysis: ExploitabilityAnalysis,
  search: DependencySearch,
) {
  if (search.result === "not_run")
    return (
      search.completeness === "unavailable" || search.completeness === "skipped"
    );
  if (search.result === "unknown") return false;
  return search.evidenceReferences.some((id) => {
    const receipt = analysis.evidence?.receipts[id];
    return (
      isRecord(receipt) &&
      receipt["server"] === search.source &&
      receipt["tool"] === search.tool &&
      receipt["hostStatus"] === undefined
    );
  });
}

export function outstandingSources(analyses: Section["analyses"]) {
  const events = analyses.flatMap((analysis) =>
    analysis.analyzer === "repository"
      ? (analysis.coverage?.searches ?? []).filter((search) =>
          isSourceEvent(analysis, search),
        )
      : [],
  );
  // Analyzer order can differ from lookup order. Sort a copy, keeping ties stable.
  events.sort((a, b) => compareTimestamps(a.finishedAt, b.finishedAt));
  const missed = new Map<string, DependencySearch>();
  for (const event of events) {
    const { source } = event;
    if (event.result !== "not_run") missed.delete(source);
    // Skipping a later inventory cannot establish recovery from a failed startup.
    else if (
      event.completeness !== "skipped" ||
      missed.get(source)?.completeness !== "unavailable"
    )
      missed.set(source, event);
  }
  return [...missed.values()];
}

export function captureCounts(observations: ReportObservation[]) {
  const totals = { observed: 0, no_match: 0, no_coverage: 0, partial: 0 };
  for (const { status, query } of observations) {
    totals[status]++;
    if (query && packet.searchCoverage(query) !== "complete") totals.partial++;
  }
  const limits = [
    ["No matching stack", totals.no_match],
    ["Empty search with insufficient coverage", totals.no_coverage],
    ["Partial or unknown search coverage", totals.partial],
  ] as const;
  return {
    observed: quantity(totals.observed, "observed stack"),
    limits: limits.flatMap(([label, n]) => (n ? [label + ": " + n] : [])),
  };
}

export const quantity = (count: number, label: string) =>
  `${count} ${label}${count === 1 ? "" : "s"}`;

export function counts(findings: readonly Finding[]) {
  const breakdown = new Map<ReturnType<typeof findingState>, number>();
  for (const finding of findings) {
    const state = findingState(finding);
    breakdown.set(state, (breakdown.get(state) ?? 0) + 1);
  }
  const unresolved = breakdown.get("unresolved") ?? 0;
  const outcomes = verdictOrder.flatMap((verdict) => {
    const count = breakdown.get(verdict);
    if (!count) return [];
    return [`${findingLabels[verdict]}: ${count}`];
  });
  return {
    reviewed: quantity(findings.length - unresolved, "reviewed use"),
    unresolved: unresolved
      ? quantity(unresolved, "unresolved coverage item")
      : undefined,
    outcomes,
  };
}

function prepareEntry(
  item: Finding["item"],
  proof?: DependencyReportProof,
): Omit<Entry, "id" | "analyzer"> {
  const site = proof?.sink?.callSite;
  const cite =
    item.evidence.find((c) => c.supports.includes("affected_use")) ??
    item.evidence[0];
  const candidate =
    "locations" in item ? item.locations?.find((c) => c.line) : undefined;
  let anchor: Anchor | undefined;
  if (site) anchor = { kind: "call", path: site.path, line: site.line };
  else if (candidate?.line)
    anchor = { kind: "reference", path: candidate.path, line: candidate.line };
  else if (cite)
    anchor = { kind: "reference", path: cite.path, line: cite.startLine };
  const label =
    item.location ?? proof?.sink?.function ?? anchor?.path ?? item.reason;
  const receipts = new Map<string, ReceiptRef>();
  for (const ref of item.decidingEvidence ?? [])
    if (ref.kind === "receipt")
      receipts.set(receiptReferenceKey(ref), { ...ref });
  const proposed = item.services;
  if (proposed?.length)
    item.services = proposed.filter(({ evidence }) =>
      evidence.every((ref) =>
        ref.kind === "source"
          ? reviewedSource(item, ref)
          : receipts.has(receiptReferenceKey(ref)),
      ),
    );
  return {
    anchor,
    label,
    receipts: [...receipts.values()],
    unconfirmedServices: !!proposed?.length && !item.services?.length,
  };
}
export const rangeLabel = ({
  path,
  startLine,
  endLine,
}: Pick<Citation, "path" | "startLine" | "endLine">) =>
  `${path}:${startLine}${endLine === startLine ? "" : `–${endLine}`}`;
const citationKey = ({
  path,
  commit,
  startLine,
  endLine,
}: Pick<Citation, "path" | "commit" | "startLine" | "endLine">) =>
  JSON.stringify([path, commit, startLine, endLine]);

function attachExcerpts(findings: Finding[], sources: unknown[]) {
  if (!sources.length) return;
  const excerpts = new Map<string, string>();
  for (const source of sources) {
    if (!isRecord(source)) continue;
    const { path, commit, startLine, endLine } = source;
    const text = source["excerpt"] ?? source["text"];
    if (
      typeof text === "string" &&
      typeof path === "string" &&
      (commit === undefined || typeof commit === "string") &&
      typeof startLine === "number" &&
      typeof endLine === "number"
    ) {
      const key = citationKey({ path, commit, startLine, endLine });
      excerpts.set(key, text.replace(/\n$/u, ""));
    }
  }
  for (const finding of findings) {
    const evidence = finding.item.evidence.map((cite, citationIndex) => {
      const text = excerpts.get(citationKey(cite));
      return text === undefined ? cite : { ...cite, text, citationIndex };
    });
    finding.item = { ...finding.item, evidence };
  }
}

function prepareEvidence(
  analysis: ExploitabilityAnalysis,
  findings: Finding[],
) {
  if (!findings.length) return;
  const sources = analysis.evidence?.sources ?? {};
  // Hosted reports cite source ranges directly without a review ledger.
  if (!analysis.claims) return attachExcerpts(findings, Object.values(sources));
  const claims = new Map(analysis.claims.map((c) => [premiseKey(c), c]));
  for (const finding of findings) {
    const sourceIds = new Set<string>();
    const refs = new Map<string, PremiseRef>();
    function add(ref: PremiseRef) {
      const key = premiseKey(ref);
      if (!refs.has(key)) refs.set(key, ref);
    }
    if (finding.item.conclusionClaim) add(finding.item.conclusionClaim);
    finding.item.supportingClaims?.forEach(add);
    for (const [key, ref] of refs) {
      const claim = claims.get(key);
      (finding.claimDecisions ??= []).push({
        ref,
        reason: claim?.decision.reason,
      });
      if (!claim) continue;
      claim.dependencies.forEach(add);
      for (const id of claim.evidence.sourceIds) sourceIds.add(id);
    }
    attachExcerpts(
      [finding],
      Array.from(sourceIds, (id) => sources[id]),
    );
  }
}

// Bind a sink without a revision only when its cited revision is unique.
// An explicit trace also needs a deciding reference for each step.
export function matchTraceFrame(
  finding: Finding,
  kind: StepKind,
  site: Site,
): Citation | { gap: string } {
  const { item } = finding;
  const matches = item.evidence.filter(
    (c) =>
      c.path === site.path &&
      c.startLine <= site.line &&
      site.line <= c.endLine &&
      (c.commit === site.commit ||
        (kind === "sink" && site.commit === undefined)),
  );
  if (matches.some((c) => c.commit !== matches[0]?.commit))
    return { gap: "Sink revision is ambiguous across the cited copies." };
  const cite = matches.find((c) => c.text !== undefined) ?? matches[0];
  if (cite) {
    const ref = {
      kind: "source" as const,
      path: site.path,
      startLine: site.line,
      endLine: site.line,
      commit: cite.commit,
    };
    if ((kind === "sink" && !item.trace?.length) || reviewedSource(item, ref))
      return cite;
  }
  return { gap: "No matching reviewed citation for this step." };
}

export function sectionAdvisories({ analyses }: Section) {
  const details = new Map(
    analyses
      .flatMap((a) => a.audit?.advisoryDetails ?? [])
      .map((a) => [a.url, a]),
  );
  return Array.from(details.values(), (data): Advisory => {
    const paragraph = data.body
      ?.trim()
      .replace(/^#{1,6}\s+[^\n]+\n+\s*/u, "")
      .split(/\r?\n\s*\r?\n/u)[0];
    return !paragraph ||
      paragraph === data.summary ||
      /^[{<#]|^`{3}|^~{3}/u.test(paragraph)
      ? data
      : { ...data, overview: paragraph };
  });
}

export function advisoryFunctions(details: Advisory[]) {
  return [
    ...new Set(
      details.flatMap((advisory) => [
        ...(advisory.vulnerabilities ?? []).flatMap(
          (v) => v.vulnerable_functions ?? [],
        ),
        ...advisory.affected.flatMap(affectedSymbols),
      ]),
    ),
  ];
}
