import type { DependencySearch } from "./reachability.js";
import { text, fail } from "./schemas.js";
import { realpath } from "node:fs/promises";
import { z } from "zod";
import { canonicalJson, isRecord } from "../record.js";
import {
  affectedByFrozenVersion,
  anyAffected,
  resolveCveAdvisories,
  sinkCatalogSchema,
  sourceCatalogSchema,
  triggerAnalysisSchema,
  validateTriggerAnalysis,
  type FrozenDependencyAdvisory,
  type TriggerAnalysis,
} from "./advisory.js";
import {
  claimInputs,
  investigationSchema,
  premiseEvidence,
  proposedDisposition,
  reportedDisposition,
  reportedUse,
  validateDraftFinding,
  verifyProposedDisposition,
  type Claim,
  type Scope,
} from "./analyzers/repository/claims.js";
import {
  claimDependencies,
  preparePremises,
  reference,
  sameRevision,
  submitPremisesSchema,
  type PremiseRef,
} from "./analyzers/repository/review-queue.js";
import { issueScopes } from "./analyzers/repository/scopes.js";
import {
  indexStackPacket,
  selectedFrameIndex,
  captureEntries,
  endpointScope,
  prepareStackInput,
  stackInputDigest,
  stacksSchema,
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
import { affectedSinkVersion, matchesSink } from "./analyzers/stacks/sinks.js";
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
import { selectedReceiptKey, selectedReceiptValue } from "./evidence.js";
import {
  createInvestigationWorkspace,
  planSchema,
} from "./investigation-workspace.js";
import { matchesPackage, parseDependencyPackage } from "./package.js";
import { exploitabilityReportSchema } from "./report/schema.js";
import {
  readDependencyTarget,
  type DependencyTarget,
} from "./source-identity.js";
import { versionTools } from "./version-tools.js";

const readEvidenceInputSchema = z.strictObject({ id: text });
const recordObservationsInputSchema = z.union([
  stacksSchema,
  z.strictObject({ receiptId: text }),
]);
export const hostedInitSchema = z.strictObject({
  advisory: sinkCatalogSchema.shape.advisory,
  callerScope: text.optional(),
  sources: sourceCatalogSchema.shape.sources.optional(),
  sinks: sinkCatalogSchema.shape.sinks,
  plan: planSchema.shape.plan.optional(),
  explanation: planSchema.shape.explanation,
});
type Metadata = Omit<z.infer<typeof hostedInitSchema>, "plan" | "explanation"> &
  StackSubject;
type Options = {
  state: string;
  repo?: string;
  input?: unknown;
  signal?: AbortSignal;
  packet?: StackPacket;
  reviewedDraft?: z.infer<typeof exploitabilityReportSchema>;
  stackInput?: string;
  subject?: StackSubject;
  sources?: string[];
  sinks?: string[];
};
type Context = {
  repo: string;
  target: DependencyTarget;
  metadata: Metadata;
  scopes: Scope[];
  advisoryDetails: FrozenDependencyAdvisory[];
  triggerAnalysis?: TriggerAnalysis;
};

const identity = {
  id: text,
  expectedRevision: z.number().int().nonnegative().optional(),
  observationId: text.optional(),
};
const assessments = z.strictObject({
  items: z
    .array(
      z.union([
        z.strictObject({
          ...identity,
          use: investigationSchema.shape.uses.element,
        }),
        z.strictObject({ ...identity, disposition: proposedDisposition }),
      ]),
    )
    .min(1),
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
  const repo = await realpath(options.repo);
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
  const metadata: Metadata = {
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
    if (store.get("investigation", "context"))
      fail(
        "An investigation was initialized concurrently. Run next to resume.",
      );
    store.set("investigation", "context", context);
    store.set("investigation", "packet", packet);
    if (packet.stacks.captures.length)
      store.set("observation-batch", "document:" + packet.inputDigest, {
        observationIds: packet.stacks.captures.flatMap(({ stacks }, index) =>
          captureEntries(stacks, index).map(({ id }) => id),
        ),
      });
    if (plan) store.set("plan", "active", { plan, explanation });
    return context;
  });
}

function currentPremises(store: DependencyAttemptStore, refs: PremiseRef[]) {
  const rows = new Map<string, Claim>();
  const pending = [...refs];
  while (pending.length) {
    const ref = pending.pop()!;
    const row = store.claim<Claim["value"]>(ref.id);
    if (!row || row.value.kind !== "premise" || !sameRevision(ref, row))
      fail("Missing or stale supporting premise " + ref.id);
    if (rows.has(row.id)) continue;
    rows.set(row.id, row);
    pending.push(...row.value.dependencies);
  }
  return [...rows.values()];
}

type HostedClaim = Claim & { value: { observationId?: string } };
// Publish cited ranges and bounded projections. Full receipts stay local.
function citedEvidence(
  claims: Claim[],
  records: Map<string, DependencyEvidenceRecord>,
) {
  const sources = new Map<string, unknown>();
  const receipts = new Map<string, unknown>();
  for (const claim of claims) {
    const inputs = claimInputs(claim);
    for (const { id, source } of inputs.sources) sources.set(id, source);
    for (const id of inputs.wholeReceiptIds) {
      const record = records.get(id)!;
      receipts.set(id, {
        server: record.server,
        tool: record.tool,
        sha256: record.sha256,
      });
    }
    for (const row of inputs.selected) {
      const record = records.get(row.receiptId)!;
      const value = selectedReceiptValue(record, row.selection);
      receipts.set(selectedReceiptKey(row), {
        receiptId: row.receiptId,
        server: record.server,
        tool: record.tool,
        selection: row.selection,
        originalPayloadSha256: row.originalPayloadSha256,
        ...(value !== undefined &&
          ((record.server === "stack-packet" &&
            selectedFrameIndex(row.selection.record) !== undefined) ||
            JSON.stringify(value).length <= evidencePageSize) && {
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
    if (
      status === "no_coverage" ||
      query?.coverage === "partial" ||
      query?.coverage === "unknown"
    )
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
        assumptions: metadata.callerScope ? [metadata.callerScope] : [],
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
  const draft = assembleExploitabilityReport(
    metadata.cve ?? metadata.hypothesis.package,
    [{ target, status: "complete", vulnerabilities: [vulnerability] }],
  );
  const verdict = uses.some((u) => u.verdict === "exploitable")
    ? "exploitable"
    : uses.some((u) => u.verdict === "potentially_exploitable")
      ? "potentially_exploitable"
      : uses.some((u) => u.verdict === "unknown") || limitations.length
        ? "unknown"
        : "ruled_out";
  draft.vulnerabilities[0]!.result = {
    verdict,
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
  return { report: exploitabilityReportSchema.parse(draft) };
}

export function isHostedReport(
  value: unknown,
): value is ReturnType<typeof finalize> {
  return isRecord(value) && "report" in value;
}

async function executeHosted(
  command: string,
  options: Options,
  store: DependencyAttemptStore,
  context: Context,
): Promise<unknown> {
  const { repo, target, advisoryDetails, metadata, scopes } = context;
  const signal = options.signal ?? new AbortController().signal;
  const input = options.input;
  const finalized = store.get<ReturnType<typeof finalize>>(
    "investigation",
    "final",
  );
  if (
    finalized &&
    finalized.report.schemaVersion !==
      exploitabilityReportSchema.shape.schemaVersion.value &&
    ["init", "next", "draft", "finalize"].includes(command)
  )
    fail(
      `This saved report uses unsupported schema version ${finalized.report.schemaVersion}. Export it with the original CLI version or start a new investigation with a new --state file.`,
    );
  if ((await readDependencyTarget(repo, signal))?.sha !== target.sha)
    fail("The pinned investigation checkout changed.");
  const { packet, batchCount } = store.read(() => ({
    packet: store.get<StackPacket>("investigation", "packet")!,
    batchCount: store.size("observation-batch"),
  }));
  const triggerAnalysis =
    context.triggerAnalysis ??
    store.get<TriggerAnalysis>("investigation", "triggers");
  const indexed = indexStackPacket({
    ...packet,
    sinks: { ...packet.sinks, advisoryDetails, triggerAnalysis },
  });
  const records = new Map(
    store
      .values<DependencyEvidenceRecord>("evidence")
      .map((r) => [r.sha256, r]),
  );
  const observations = indexed.items.map((item) => {
    const source = store.get<{ key: string; receiptId?: string }>(
      "capture-source",
      String(item.captureIndex),
    );
    const receiptId = dependencyRecordHash([
      source?.key ?? packet.inputDigest,
      item.id,
    ]);
    records.set(receiptId, captureRecord(item, receiptId, source?.receiptId));
    return summarizeObservation(
      item,
      receiptId,
      command === "next" ? target.sha : undefined,
    );
  });
  const captures = captureGraph(
    indexed.items,
    (_, i) => observations[i]!.receiptId,
  );
  const workspace = createInvestigationWorkspace({
    store,
    repository: repo,
    revision: target.sha,
    signal,
    assertWritable,
    getRecord: (id) => records.get(id),
    ...(observations.length && { seedGraph: captures.seedGraph }),
  });
  const pending = metadata.cve &&
    metadata.sinks &&
    !triggerAnalysis && {
      cve: metadata.cve,
      sinks: metadata.sinks,
      advisoryDetails,
    };
  const selected = (refs: PremiseRef[]) =>
    premiseEvidence(
      currentPremises(store, refs),
      records,
      (row) => claimInputs(row).keys,
    );
  function findings() {
    return store
      .claims<HostedClaim["value"]>()
      .filter((c) => c.value.kind === "use" || c.value.kind === "disposition");
  }
  function coverage(claims: HostedClaim[]) {
    const remaining = new Set(observations.map((o) => o.id));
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
    if (store.get("investigation", "final"))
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
      const claims = findings();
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
      const premises = currentPremises(
        store,
        claims.flatMap(claimDependencies),
      );
      const report = finalize(
        context,
        claims,
        packet,
        observations,
        citedEvidence([...claims, ...premises], records),
        gaps,
        store.values<DependencySearch>("search"),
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
  const handlers: Record<string, () => unknown> = {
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
      return (
        records.get(id) ?? captures.view(id) ?? fail("Unknown receipt " + id)
      );
    },
    "query-claims"() {
      const { ids } = claimsQuery.parse(input);
      return {
        claims: store
          .claims<HostedClaim["value"]>()
          .filter((c) => !ids || ids.includes(c.id)),
      };
    },
    "record-observations"() {
      const parsed = recordObservationsInputSchema.parse(input);
      return store.transaction(() =>
        write(() => {
          const packet = store.get<StackPacket>("investigation", "packet")!;
          const key =
            "receiptId" in parsed
              ? "receipt:" + parsed.receiptId
              : "document:" +
                dependencyRecordHash({
                  sources: packet.sources,
                  sinks: packet.sinks,
                  stacks: parsed,
                });
          const previous = store.get<{ observationIds: string[] }>(
            "observation-batch",
            key,
          );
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
            for (const item of captureEntries(capture.stacks, index))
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
          if (store.get("investigation", "triggers"))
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
          currentPremises(store, claims);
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
          const premise = (ref: PremiseRef) => selected([ref]).evidence;
          const position = observations.findIndex(
            (o) => o.id === item.observationId,
          );
          if (item.observationId && position < 0)
            fail("Unknown observation " + item.observationId);
          const context = {
            directory: repo,
            scope,
            signal,
            records,
            callerScope: metadata.callerScope,
            decidingPremiseEvidence: premise,
            capture:
              position < 0
                ? undefined
                : {
                    index: indexed,
                    item: indexed.items[position]!,
                    receiptId: observations[position]!.receiptId,
                  },
          };
          let value: Claim["value"];
          if ("use" in item) {
            const { use } = item;
            const version = use.version;
            const pkg = { name: scope.component, ecosystem: scope.ecosystem };
            let affected =
              version && !use.embeddedComponent
                ? affectedByFrozenVersion(pkg, version, advisoryDetails)
                : undefined;
            if (version && affected === undefined) {
              const ranges = [...indexed.sinks.values()].filter((s) =>
                matchesSink(
                  s,
                  use.embeddedComponent ?? scope.component,
                  use.proof.sink?.function,
                ),
              );
              if (ranges.length)
                affected = anyAffected(
                  ranges.map((s) =>
                    affectedSinkVersion(s, version, indexed.packet.sinks),
                  ),
                );
            }
            if (
              new Set(use.proof.conditions.map((c) => c.label)).size !==
              use.proof.conditions.length
            )
              fail("Each advisory condition must have one disposition.");
            value = {
              kind: "use",
              use: await validateDraftFinding({
                ...context,
                use,
                affectedVersion: affected,
              }),
            };
          } else {
            value = {
              kind: "disposition",
              disposition: await verifyProposedDisposition({
                ...context,
                input: item.disposition,
              }),
            };
          }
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
            currentPremises(store, claimDependencies(record));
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
    if (
      command !== "init" &&
      (error as NodeJS.ErrnoException).code === "ENOENT"
    )
      fail("Run init first to create the investigation.");
    throw error;
  }
  try {
    const previous = store.get<Context>("investigation", "context");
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
