import type { DependencySearch } from "./reachability.js";
import {
  type EndpointScope,
  endpointFunctions,
  endpointScope,
  scopeAssumptions,
} from "./caller-scope.js";
import {
  investigationMetadataSchema,
  type investigationSchemas,
} from "./investigation-schemas.js";
import { text, fail } from "./schemas.js";
import { z } from "zod";
import { canonicalJson, isRecord } from "../record.js";
import { normalizeRepository } from "../targets.js";
import {
  resolveCveAdvisories,
  triggerAnalysisSchema,
  validateTriggerAnalysis,
} from "./advisory.js";
import {
  claimInputs,
  assessmentItems,
  premiseEvidence,
  reportedDisposition,
  reportedUse,
  verifyAssessment,
  type Claim,
} from "./analyzers/repository/claims.js";
import {
  claimDependencies,
  claimFinding,
  preparePremises,
  reference,
  sameRevision,
  submitPremisesSchema,
  type PremiseRef,
} from "./analyzers/repository/review-queue.js";
import type { LedgerEntry } from "./analyzers/repository/claim-schemas.js";
import { issueScopes } from "./analyzers/repository/scopes.js";
import {
  indexStackPacket,
  selectedFrameIndex,
  captureEntries,
  searchCoverage,
  prepareStackInput,
  stackInputDigest,
  stacksSchema,
  type Capture,
  type StackSubject,
  type StackPacket,
} from "./analyzers/stacks/packet.js";
import {
  captureGraph,
  captureRecord,
  summarizeObservation,
} from "./analyzers/stacks/observations.js";
import {
  structuredRuntimeResult,
  prepareRuntimeEvidence,
  readRuntimeStackCaptures,
  runtimeEvidenceInputSchema,
} from "./analyzers/stacks/runtime-receipts.js";
import {
  DependencyAttemptStore,
  dependencyRecordHash,
} from "./attempt-store.js";
import {
  assembleExploitabilityReport,
  completedVulnerability,
} from "./check-output.js";
import {
  evidencePageSize,
  type DependencyEvidenceRecord,
} from "./evidence-sources.js";
import {
  receiptBindings,
  selectedReceiptKey,
  selectedReceiptValue,
} from "./evidence.js";
import { createInvestigationWorkspace } from "./investigation-workspace.js";
import { planSchema } from "./record-schemas.js";
import {
  matchesPackage,
  parseDependencyPackage,
  parseSubject,
} from "./package.js";
import { hostedReportSchema, hostedVerdict } from "./report/schema.js";
import { readDependencyTarget } from "./source-identity.js";
import { versionTools } from "./version-tools.js";

const readEvidenceInputSchema = z.strictObject({ id: text });
const recordObservationsInputSchema = z.union([
  stacksSchema,
  z.strictObject({ receiptId: text }),
]);
export const hostedInitSchema = investigationMetadataSchema.extend({
  plan: planSchema.shape.plan.optional(),
  explanation: planSchema.shape.explanation,
});
type Context = z.infer<typeof investigationSchemas.context>;
type Options = EndpointScope & {
  state: string;
  repo?: string;
  input?: unknown;
  signal?: AbortSignal;
  packet?: StackPacket;
  reviewedDraft?: HostedReport["report"];
  stackInput?: string;
  subject?: StackSubject;
};
const assessments = z.strictObject({
  items: assessmentItems({
    id: text,
    expectedRevision: z.int().nonnegative().optional(),
    observationId: text.optional(),
  }),
});
const triggers = z.strictObject({ triggerAnalysis: triggerAnalysisSchema });
const claimsQuery = z.strictObject({ ids: z.array(text).optional() });
export const investigationCommands = [
  {
    name: "init",
    description: "Start or reopen an investigation pinned to a checkout.",
    schema: hostedInitSchema,
  },
  {
    name: "next",
    description: "Show the advisory, package scopes, plan, and coverage.",
  },
  {
    name: "tools",
    description: "List investigation commands and their inputs.",
  },
  {
    name: "record-trigger-analysis",
    description: "Record advisory conditions for the supplied sinks.",
    schema: triggers,
  },
  {
    name: "record-evidence",
    description: "Import the actual result of a tool or artifact lookup.",
    schema: runtimeEvidenceInputSchema,
  },
  {
    name: "record-observations",
    description:
      "Append a v2 stack document or captures from a recorded evidence receipt.",
    schema: recordObservationsInputSchema,
  },
  {
    name: "read-evidence",
    description: "Read an original receipt by ID.",
    schema: readEvidenceInputSchema,
  },
  {
    name: "record-claims",
    description:
      "Record reusable premises and their source or receipt evidence.",
    schema: submitPremisesSchema,
  },
  {
    name: "query-claims",
    description: "Read current claim revisions.",
    schema: claimsQuery,
  },
  {
    name: "record-assessments",
    description:
      "Record uses or dispositions, citing each observation they cover.",
    schema: assessments,
  },
  {
    name: "draft",
    description:
      "Verify coverage and export a report for review without finalizing the investigation.",
  },
  {
    name: "finalize",
    description:
      "Verify coverage and export the report with the observation ID on each assessment.",
  },
  ...versionTools,
  ...Object.entries({
    "update-plan": "Replace the investigation plan and step statuses.",
    "update-graph":
      "Share a source note, append a search page, assign a partition or record examined paths.",
    "query-graph":
      "Inspect accumulated trace results, source notes, search rosters or partition progress.",
    "trace-code":
      "Trace calls and search the current working tree, including local edits.",
    "resolve-services": "Link a source path to the services that use it.",
    "ingest-graph-evidence":
      "Add sampled observations from an evidence receipt.",
  }).map(([name, description]) => ({ name, description, workspace: true })),
];

async function initialize(
  store: DependencyAttemptStore,
  options: Options,
  previous?: Context,
) {
  const { signal } = options;
  if (!options.repo) fail("run init requires --repo.");
  const repo = await normalizeRepository(options.repo, signal);
  const { plan, explanation, ...incoming } = hostedInitSchema.parse(
    options.input ?? {},
  );
  const { subject } = options;
  if (!subject) fail("Specify a CVE or a package hypothesis.");
  const { callerScope, sources, sinks, advisory } = incoming;
  if (options.stackInput && (sources || sinks || advisory))
    fail("Supply catalogs alongside the stack captures.");
  if (previous) {
    if (repo !== previous.repo)
      fail("The investigation already belongs to a different checkout.");
    if (
      subject.cve !== previous.metadata.cve ||
      subject.hypothesis?.package !== previous.metadata.hypothesis?.package ||
      subject.hypothesis?.description !==
        previous.metadata.hypothesis?.description
    )
      fail("The investigation already has a different subject.");
    return previous;
  }
  const packet =
    options.packet ??
    (await prepareStackInput({
      ...subject,
      repository: repo,
      signal,
      input: options.stackInput,
      sources,
      sinks,
      advisory,
      endpointScope: endpointScope(options),
    }));
  const { target, endpointScope: endpoints } = packet;
  const metadata: Context["metadata"] = {
    ...subject,
    callerScope,
    sinks: packet.sinks.sinks?.filter(
      (s) => !endpoints?.sinks || endpoints.sinks.includes(s.function),
    ),
    sources: packet.sources.sources.filter(
      (s) => !endpoints?.sources || endpoints.sources.includes(s.function),
    ),
    advisory: packet.sinks.advisory,
  };
  const advisoryDetails = metadata.cve
    ? await resolveCveAdvisories(
        {
          cve: metadata.cve,
          advisoryDetails: packet.sinks.advisoryDetails,
        },
        signal,
      )
    : [];
  if (
    metadata.cve &&
    !advisoryDetails.some((r) => r.summary?.trim() || r.body?.trim())
  )
    fail("No advisory text was found for " + metadata.cve + ".");
  const scopes = issueScopes(
    advisoryDetails,
    target.sha,
    metadata.hypothesis && parseDependencyPackage(metadata.hypothesis.package),
  );
  for (const sink of metadata.sinks ?? []) {
    const ecosystem =
      typeof sink["ecosystem"] === "string" ? sink["ecosystem"] : undefined;
    if (
      !scopes.some((s) =>
        matchesPackage(
          { name: s.component, ecosystem: s.ecosystem },
          { name: sink.package, ecosystem },
        ),
      )
    )
      scopes.push({
        id: scopes.length + 1 + ".1",
        component: sink.package,
        ecosystem: ecosystem ?? "unknown",
        revision: target.sha,
      });
  }
  const context: Context = {
    repo,
    target,
    metadata,
    scopes,
    advisoryDetails,
    triggerAnalysis: packet.sinks.triggerAnalysis,
  };
  signal?.throwIfAborted();
  return store.transaction(() => {
    store.bindIdentity({ repo, sha: target.sha });
    if (store.has("investigation", "context"))
      fail(
        "An investigation was initialized concurrently. Run next to resume.",
      );
    store.set("investigation", "context", context);
    store.set("investigation", "packet", packet);
    if (packet.stacks.captures.length)
      store.set("observation-batch", "document:" + packet.inputDigest, {
        observationIds: packet.stacks.captures.flatMap((capture, index) =>
          captureEntries(capture, index).map(({ id }) => id),
        ),
      });
    if (plan) store.set("plan", "active", { plan, explanation });
    return context;
  });
}

function currentPremises(
  lookup: (id: string) => LedgerEntry | undefined,
  refs: PremiseRef[],
) {
  const rows = new Map<string, Claim>();
  const pending = [...refs];
  while (pending.length) {
    const ref = pending.pop()!;
    const row = lookup(ref.id);
    if (!row || row.value.kind !== "premise" || !sameRevision(ref, row))
      fail("Missing or stale supporting premise " + ref.id);
    if (rows.has(row.id)) continue;
    rows.set(row.id, { ...row, value: row.value });
    pending.push(...row.value.dependencies);
  }
  return [...rows.values()];
}

type HostedClaim = Claim & {
  value: Extract<Claim["value"], { kind: "use" | "disposition" }>;
};
// Publish cited ranges and bounded projections. Full receipts stay local.
function citedEvidence(
  claims: Claim[],
  records: Map<string, DependencyEvidenceRecord>,
) {
  const sources = new Map<string, unknown>();
  const receipts = new Map<string, unknown>();
  const { bind, payloadDigest } = receiptBindings();
  const read = (id: string) =>
    records.get(id) ?? fail("Missing cited receipt " + id);
  for (const claim of claims) {
    // A receipt ID can identify an import before wrapping. Compare the actual
    // payload and origin with the evidence saved when verifying the claim.
    for (const ref of claimFinding(claim.value)?.observations ?? []) {
      const record = read(ref.sha256);
      if (
        record.server !== ref.server ||
        record.tool !== ref.tool ||
        payloadDigest(record) !== ref.originalPayloadSha256
      )
        fail("Changed cited receipt " + ref.sha256);
    }
    const inputs = claimInputs(claim);
    for (const { id, source } of inputs.sources) sources.set(id, source);
    for (const id of inputs.wholeReceiptIds) {
      const record = read(id);
      if (
        claim.value.kind === "premise" &&
        claim.value.receiptHashes &&
        claim.value.receiptHashes[id] !== dependencyRecordHash(record)
      )
        fail("Changed cited receipt " + id);
      receipts.set(id, {
        server: record.server,
        tool: record.tool,
        sha256: record.sha256,
      });
    }
    for (const row of inputs.selected) {
      const record = read(row.receiptId);
      if (canonicalJson(bind(record, row.selection)) !== canonicalJson(row))
        fail("Changed cited receipt " + row.receiptId);
      const value = selectedReceiptValue(record, row.selection);
      const frame =
        record.server === "stack-packet" &&
        selectedFrameIndex(row.selection.record) !== undefined;
      receipts.set(selectedReceiptKey(row), {
        receiptId: row.receiptId,
        server: record.server,
        tool: record.tool,
        selection: row.selection,
        originalPayloadSha256: row.originalPayloadSha256,
        ...((frame || JSON.stringify(value).length <= evidencePageSize) && {
          result: value,
        }),
      });
    }
  }
  return {
    sources: Object.fromEntries(sources),
    receipts: Object.fromEntries(receipts),
  };
}

function finalize(
  context: Context,
  claims: HostedClaim[],
  packet: StackPacket,
  observations: ReturnType<typeof summarizeObservation>[],
  claimEvidence: ReturnType<typeof citedEvidence>,
  limitations: string[],
  searches: DependencySearch[],
  selected: (refs: PremiseRef[]) => ReturnType<typeof premiseEvidence>,
) {
  const { metadata, advisoryDetails, target } = context;
  const uses = [];
  const dispositions = [];
  for (const { query, ...summary } of observations) {
    // Keep the original provider query on the receipt. Reports describe scope.
    const { selectors, ...scope } = query ?? {};
    const labels = selectors?.labels;
    claimEvidence.receipts[summary.receiptId] = {
      server: "stack-packet",
      tool: "capture",
      ...(query && {
        query: labels ? { ...scope, selectors: { labels } } : scope,
      }),
      ...Object.fromEntries(
        Object.entries(summary).filter(([, value]) => value !== undefined),
      ),
    };
  }
  for (const claim of claims) {
    const { value } = claim;
    const supporting = selected(claimDependencies(claim));
    const { keys } = claimInputs(claim);
    const origin = value.observationId
      ? { observationId: value.observationId }
      : {};
    if (value.kind === "use")
      uses.push({
        ...reportedUse(value.use, claim, [...keys], supporting),
        ...origin,
      });
    if (value.kind === "disposition") {
      const row = reportedDisposition(
        value.disposition,
        claim,
        keys,
        supporting,
      );
      dispositions.push({ ...row, ...origin });
      if (row.kind === "unresolved" || !row.evidence.length)
        limitations.push(row.reason);
    }
  }
  const captured = {
    ids: observations.map((o) => o.id),
    observed: 0,
    noMatch: 0,
    noCoverage: 0,
  };
  for (const { id, status, query } of observations) {
    if (status === "observed") captured.observed++;
    else if (status === "no_match") captured.noMatch++;
    else captured.noCoverage++;
    const coverage = searchCoverage(query);
    if (status === "no_coverage" || (coverage && coverage !== "complete"))
      limitations.push("Incomplete capture coverage for " + id + ".");
  }
  if (!uses.length) limitations.push("No dependency use was established.");
  const vulnerability = completedVulnerability(
    metadata.cve !== undefined
      ? { kind: "advisory", id: metadata.cve }
      : { kind: "hypothesis", description: metadata.hypothesis.description },
    {
      analyzer: observations.length ? "stacks" : "repository",
      status: "complete",
      coverage: {
        searches,
        dispositions,
        limitations,
        assumptions: scopeAssumptions(
          metadata.callerScope,
          endpointFunctions(packet.endpointScope),
        ),
        ...(observations.length && { observations: captured }),
      },
      evidence: claimEvidence,
      audit: {
        advisoryDetails,
        usage: null,
        // The initial digest still identifies original receipts. Audit all captures at export.
        ...(observations.length && {
          inputDigest: stackInputDigest(packet),
        }),
      },
    },
    uses,
  );
  vulnerability.result = {
    verdict: hostedVerdict(uses, limitations),
    reason: [...new Set([...uses.map((u) => u.reason), ...limitations])].join(
      "\n",
    ),
    questions: [
      ...new Set([
        ...uses.flatMap((u) => u.place.unresolvedQuestions),
        ...limitations,
      ]),
    ],
    findingRefs: uses.map((_, i) => i),
    review: { status: "not_reviewed" },
  };
  const draft = assembleExploitabilityReport(
    metadata.cve ?? metadata.hypothesis.package,
    [{ target, status: "complete", vulnerabilities: [vulnerability] }],
  );
  return { report: hostedReportSchema.parse(draft) };
}

type ReportCommand = "draft" | "finalize";
type HostedReport = z.output<typeof investigationSchemas.final>;

async function executeHosted(
  command: string,
  options: Options,
  store: DependencyAttemptStore,
  context: Context,
): Promise<unknown> {
  const { repo, target, advisoryDetails, metadata, scopes } = context;
  const signal = options.signal ?? new AbortController().signal;
  const input = options.input;
  const finalized = ["init", "next", "draft", "finalize"].includes(command)
    ? store.get("investigation", "final")
    : undefined;
  if (finalized) {
    const { report } = finalized;
    const [issue] = report.vulnerabilities;
    const subject = hostedReportSchema.shape.subject.parse(
      parseSubject(metadata.cve ?? metadata.hypothesis.package),
    );
    if (
      canonicalJson(report.target) !== canonicalJson(target) ||
      canonicalJson(report.subject) !== canonicalJson(subject) ||
      (issue.kind === "advisory"
        ? issue.id !== metadata.cve
        : issue.description !== metadata.hypothesis?.description.trim())
    )
      fail("Saved report does not match the pinned investigation.");
  }
  if ((await readDependencyTarget(repo, signal))?.sha !== target.sha)
    fail("The pinned investigation checkout changed.");
  function readPacket() {
    return (
      store.get("investigation", "packet") ??
      fail("The saved investigation is missing its stack packet.")
    );
  }
  const { packet, batchCount, captureSources } = store.read(() => {
    const packet = readPacket();
    return {
      packet,
      batchCount: store.size("observation-batch"),
      captureSources: packet.stacks.captures.map((_, index) =>
        store.get("capture-source", String(index)),
      ),
    };
  });
  const triggerAnalysis =
    context.triggerAnalysis ?? store.get("investigation", "triggers");
  const indexed = indexStackPacket({
    ...packet,
    sinks: { ...packet.sinks, advisoryDetails, triggerAnalysis },
  });
  const records = new Map(store.values("evidence").map((r) => [r.sha256, r]));
  const captures = new Map<string, Capture>();
  const observations = indexed.items.map((item) => {
    const source = captureSources[item.captureIndex];
    const receiptId = dependencyRecordHash([
      source?.key ?? packet.inputDigest,
      item.id,
    ]);
    const capture = { index: indexed, item, receiptId };
    captures.set(item.id, capture);
    records.set(receiptId, captureRecord(capture, source?.receiptId));
    return summarizeObservation(
      capture,
      command === "next" ? target.sha : undefined,
    );
  });
  const graph = captureGraph(captures);
  const workspace = createInvestigationWorkspace({
    store,
    repository: repo,
    revision: target.sha,
    signal,
    assertWritable,
    getRecord: (id) => records.get(id),
    ...(observations.length && { seedGraph: graph.seedGraph }),
  });
  const pending = metadata.cve &&
    metadata.sinks &&
    !triggerAnalysis && {
      cve: metadata.cve,
      sinks: metadata.sinks,
      advisoryDetails,
    };
  const liveClaim = (id: string) => store.claim(id);
  const evidenceFor = (rows: Claim[]) =>
    premiseEvidence(rows, records, (row) => claimInputs(row).keys);
  function findings(ledger = store.claims()) {
    return ledger.filter(
      (c): c is HostedClaim =>
        c.value.kind === "use" || c.value.kind === "disposition",
    );
  }
  function coverage(claims: HostedClaim[]) {
    const remaining = new Set(captures.keys());
    const scopesLeft = new Set(scopes.map((s) => s.id));
    for (const c of claims) {
      const v = c.value;
      if (v.kind === "use") scopesLeft.delete(v.use.scope);
      if (v.kind === "disposition") scopesLeft.delete(v.disposition.scope);
      if (v.observationId && !remaining.delete(v.observationId))
        fail("Duplicate or unexpected observation " + v.observationId);
    }
    return {
      ...workspace.coverage(),
      remainingScopes: [...scopesLeft],
      remainingObservations: [...remaining],
    };
  }
  function assertWritable() {
    signal.throwIfAborted();
    if (store.has("investigation", "final"))
      fail("This investigation is finalized.");
  }
  function write<T>(fn: () => T) {
    assertWritable();
    return fn();
  }
  async function next() {
    const claims = findings();
    const state = coverage(claims);
    return {
      stage: finalized
        ? "complete"
        : pending
          ? "advisory_analysis"
          : "investigation",
      ...metadata,
      target,
      scopes,
      advisoryDetails,
      triggerAnalysis,
      endpointScope: indexed.packet.endpointScope,
      sinks: [...indexed.sinks.values()].map((s) => s.definition),
      observations,
      graph: await workspace.graphSummary(),
      assessments: claims.map((claim) => ({
        ...reference(claim),
        observationId: claim.value.observationId,
        ...(claim.value.kind === "use" && { use: claim.value.use }),
        ...(claim.value.kind === "disposition" && {
          disposition: claim.value.disposition,
        }),
      })),
      coverage: state,
    };
  }
  function exportReport() {
    if (command === "finalize" && finalized && !options.reviewedDraft)
      return finalized;
    requireInvestigation();
    return store.transaction(() => {
      assertWritable();
      if (batchCount !== store.size("observation-batch"))
        fail("Observations changed during export. Review next and retry.");
      const ledger = store.claims();
      const claims = findings(ledger);
      const state = coverage(claims);
      if (state.remainingObservations.length)
        fail("Missing observations: " + state.remainingObservations.join(", "));
      const gaps = [
        ...state.limitations,
        ...(state.plan?.plan ?? [])
          .filter((s) => s.status !== "completed")
          .map((s) => "Pending: " + s.step),
        ...state.remainingScopes.map(
          (id) => "Unassessed: " + scopes.find((s) => s.id === id)!.component,
        ),
      ];
      // Resolve every reference against the same validated revisions for this export.
      const latest = new Map(ledger.map((row) => [row.id, row]));
      const lookup = (id: string) => latest.get(id);
      const premises = currentPremises(
        lookup,
        claims.flatMap(claimDependencies),
      );
      const selected = (refs: PremiseRef[]) =>
        evidenceFor(currentPremises(lookup, refs));
      const report = finalize(
        context,
        claims,
        packet,
        observations,
        citedEvidence([...claims, ...premises], records),
        gaps,
        store.values("search"),
        selected,
      );
      if (
        options.reviewedDraft &&
        canonicalJson(options.reviewedDraft) !== canonicalJson(report.report)
      )
        fail("The investigation changed during independent review.");
      if (command === "finalize") store.set("investigation", "final", report);
      return report;
    });
  }
  function requireInvestigation() {
    assertWritable();
    if (pending)
      fail(
        "Record the advisory conditions with record-trigger-analysis first.",
      );
  }
  const handlers: Record<ReportCommand, () => HostedReport> &
    Record<string, () => unknown> = {
    init: next,
    next,
    draft: exportReport,
    finalize: exportReport,
    async tools() {
      const { definitions } = await workspace.tools();
      return {
        commands: [
          ...investigationCommands
            .filter((c) => !("workspace" in c))
            .map((c) => ({
              name: c.name,
              description: c.description,
              inputSchema:
                "schema" in c && c.schema
                  ? z.toJSONSchema(c.schema, { io: "input" })
                  : undefined,
            })),
          ...definitions,
        ],
      };
    },
    "read-evidence"() {
      const { id } = readEvidenceInputSchema.parse(input);
      return records.get(id) ?? graph.view(id) ?? fail("Unknown receipt " + id);
    },
    "query-claims"() {
      const { ids } = claimsQuery.parse(input);
      return {
        claims: store.claims().filter((c) => !ids || ids.includes(c.id)),
      };
    },
    "record-observations"() {
      const parsed = recordObservationsInputSchema.parse(input);
      return store.transaction(() =>
        write(() => {
          const packet = readPacket();
          const key =
            "receiptId" in parsed
              ? "receipt:" + parsed.receiptId
              : "document:" +
                dependencyRecordHash({
                  sources: packet.sources,
                  sinks: packet.sinks,
                  stacks: parsed,
                });
          const previous = store.get("observation-batch", key);
          if (previous) return previous;
          const incoming =
            "captures" in parsed
              ? parsed.captures
              : readRuntimeStackCaptures(store, parsed.receiptId);
          const observationIds: string[] = [];
          for (const capture of incoming) {
            const index = packet.stacks.captures.push(capture) - 1;
            store.set("capture-source", String(index), {
              key,
              ...("receiptId" in parsed && { receiptId: parsed.receiptId }),
            });
            for (const item of captureEntries(capture, index))
              observationIds.push(item.id);
          }
          store.set("investigation", "packet", packet);
          store.set("observation-batch", key, { observationIds });
          return { observationIds };
        }),
      );
    },
    "record-trigger-analysis"() {
      if (!pending) fail("No advisory trigger analysis is pending.");
      const result = validateTriggerAnalysis(
        pending,
        triggers.parse(input).triggerAnalysis,
      );
      store.transaction(() =>
        write(() => {
          if (store.has("investigation", "triggers"))
            fail("The advisory conditions are already recorded.");
          store.set("investigation", "triggers", result);
        }),
      );
      return { stage: "investigation" };
    },
    async "record-evidence"() {
      const { sha256, record } = await prepareRuntimeEvidence(
        input,
        repo,
        signal,
      );
      const result = structuredRuntimeResult(record.result);
      const receipt = {
        sha256,
        server: record.server,
        tool: record.tool,
        arguments: {
          scope: record.scope,
          arguments: record.arguments,
          provenance: "caller_imported",
          verification: "unverified",
        },
        result,
      };
      store.transaction(() =>
        write(() => store.set("evidence", sha256, receipt)),
      );
      return { receiptId: sha256 };
    },
    async "record-claims"() {
      const prepared = await preparePremises(
        submitPremisesSchema.parse(input).claims,
        repo,
        target.sha,
        signal,
        records,
      );
      return store.transaction(() =>
        write(() => {
          const claims = prepared.map((c) =>
            store.recordClaim(c.id, c.value, c.expectedRevision),
          );
          currentPremises(liveClaim, claims);
          return { claims: claims.map(reference) };
        }),
      );
    },
    async "record-assessments"() {
      requireInvestigation();
      const prepared = await Promise.all(
        assessments.parse(input).items.map(async (item) => {
          const proposed = "use" in item ? item.use : item.disposition;
          const scope =
            scopes.find((s) => s.id === proposed.scope) ??
            fail("Unknown package scope " + proposed.scope);
          const premise = (ref: PremiseRef) =>
            evidenceFor(currentPremises(liveClaim, [ref])).evidence;
          const context = {
            directory: repo,
            scope,
            indexed,
            advisoryDetails,
            signal,
            records,
            callerScope: metadata.callerScope,
            decidingPremiseEvidence: premise,
            capture: item.observationId
              ? (captures.get(item.observationId) ??
                fail("Unknown observation " + item.observationId))
              : undefined,
          };
          const value = await verifyAssessment(context, item);
          return { item, value };
        }),
      );
      return store.transaction(() =>
        write(() => {
          const claims = prepared.map(({ item, value }) => {
            if (/^(premise|note):/u.test(item.id))
              fail("Use a distinct assessment ID.");
            const record = store.recordClaim(
              item.id,
              { ...value, observationId: item.observationId },
              item.expectedRevision,
            );
            currentPremises(liveClaim, claimDependencies(record));
            return reference(record);
          });
          return { claims, coverage: coverage(findings()) };
        }),
      );
    },
  };
  try {
    if (Object.hasOwn(handlers, command)) return await handlers[command]!();
    const version = versionTools.find((t) => t.name === command);
    if (version) return version.run(input, advisoryDetails, indexed);
    return await (await workspace.tools()).call(command, input);
  } finally {
    await workspace.close();
  }
}

export function executeInvestigationRun(
  command: ReportCommand,
  options: Options,
): Promise<HostedReport>;
export function executeInvestigationRun(
  command: string,
  options: Options,
): Promise<unknown>;
export async function executeInvestigationRun(
  command: string,
  options: Options,
): Promise<unknown> {
  if ((options.sources || options.sinks) && !options.stackInput)
    fail("--sources and --sinks require --analyzer-input stacks=PATH.");
  let store: DependencyAttemptStore;
  try {
    store = new DependencyAttemptStore(options.state, {
      create: command === "init",
    });
  } catch (error) {
    if (command !== "init" && isRecord(error) && error["code"] === "ENOENT")
      fail("Run init first to create the investigation.");
    throw error;
  }
  try {
    const previous = store.get("investigation", "context");
    if (!previous && command !== "init")
      fail("Run init first to create the investigation.");
    const context =
      command === "init"
        ? await initialize(store, options, previous)
        : previous!;
    return await executeHosted(command, options, store, context);
  } finally {
    store.close();
  }
}
