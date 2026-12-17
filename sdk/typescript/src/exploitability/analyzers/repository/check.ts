import { parseModelJson, byteBudget } from "../../schemas.js";
import { investigationSkill, repositorySkill } from "../../instructions.js";
import { issueScopes } from "./scopes.js";
import { dependencyReceiptSelectionSchema } from "../../evidence.js";
import { createDependencyBlockEvidence } from "./blocked-evidence.js";
import {
  createInvestigationSession,
  dependencyAgentPrompt,
  investigationServer,
} from "../../investigation-session.js";
import {
  createPremiseQueue,
  claimDependencies,
  premiseProblem,
  type RejectClaim,
  currentApproval,
  dependencyPremiseRefSchema,
  reference,
  assertReviewedPremises,
} from "./review-queue.js";
import {
  dependencyUseSchema,
  type DependencySearch,
} from "../../reachability.js";
import {
  DependencyInvestigationBlockedError,
  type BlockedCheck,
  type DependencyProgressSink,
  type AnalyzerBatch,
  type VulnerabilityIdentity,
  completedVulnerability,
  blockedVulnerability,
  emitReviewed,
} from "../../check-output.js";
export { DependencyInvestigationBlockedError } from "../../check-output.js";
import { addTokenUsage } from "../../../cost.js";
import type { DependencyAgentRequest } from "../../cli.js";
import type { ScanTokenUsage } from "../../../cost-model.js";
import { readDependencyTarget } from "../../source-identity.js";
import { z } from "zod";
import {
  defaultDependencyCallerScope,
  dependencyExclusions,
} from "../../caller-scope.js";
import {
  DependencyAttemptStore,
  dependencyRecordHash,
} from "../../attempt-store.js";
import {
  advisoryTriggerInstructions,
  affectedByFrozenVersion,
  type lookupDependencyAdvisory,
  resolveCveAdvisories,
  lookupPackageAdvisories,
} from "../../advisory.js";
import { parseSubject, type DependencyPackage } from "../../package.js";
import {
  approveDependencyClaims,
  publishApprovedClaims,
  prepareClaimReview,
  previousApprovedUse,
  selectedPremises,
  DependencyReviewRejection,
  type Scope,
  investigationSchema,
  proposedDisposition,
  verifyProposedDisposition,
  type VerifiedDisposition,
  reviewSchema,
  validateDraftFinding,
  type Claim,
  type Decision,
  type VerifiedUse,
} from "./claims.js";
import {
  dependencyLookupScope,
  dependencyLookupSearch,
  type DependencyEvidenceRecord,
  type DependencyEvidenceSource,
} from "../../evidence-sources.js";
import { CodexSecurityError, errorMessage } from "../../../errors.js";

type Advisory = Awaited<
  ReturnType<typeof lookupDependencyAdvisory>
>["advisories"][number];
type AgentSettings = {
  model?: string;
  effort?: string;
  codex?: string[];
  cyberAccessProgram?: DependencyAgentRequest["cyberAccessProgram"];
};
export type ReviewedAgent = (
  request: DependencyAgentRequest & { readOnly: true },
) => Promise<string>;
type Dependencies = {
  runAgent: ReviewedAgent;
  lookupCve?: typeof lookupDependencyAdvisory;
  lookupPackage?: typeof lookupPackageAdvisories;
};

export type ReviewedCheckOptions = AgentSettings & {
  directory: string;
  subject: string;
  vulnDescription?: string;
  scope?: string;
  sources?: { function: string }[];
  sinks?: { function: string }[];
  excludePaths?: readonly string[];
  evidenceSources?: readonly DependencyEvidenceSource[];
  signal: AbortSignal;
  onProgress?: DependencyProgressSink;
};
type Issue = {
  id: string | null;
  advisories: Advisory[];
  description?: string;
};
type ProposedUse = z.infer<typeof investigationSchema>["uses"][number];

function requireScope(scopes: Scope[], id: string) {
  const scope = scopes.find((s) => s.id === id);
  if (!scope) throw new CodexSecurityError("Unknown dependency scope: " + id);
  return scope;
}

async function prepareDraft({
  raw,
  signal,
  scopes,
  boundary,
  submitted,
  dispositions,
  verify,
}: {
  raw: string;
  signal: AbortSignal;
  scopes: Scope[];
  boundary: Pick<ReviewedCheckOptions, "sources">;
  submitted: readonly VerifiedUse[];
  dispositions: readonly VerifiedDisposition[];
  verify: (use: ProposedUse) => Promise<VerifiedUse>;
}) {
  const proposal = parseModelJson(raw, investigationSchema);
  const candidates = [...submitted, ...proposal.uses];
  if (
    boundary.sources?.length === 0 &&
    candidates.some(
      (use) =>
        use.verdict === "exploitable" ||
        use.verdict === "potentially_exploitable",
    )
  )
    throw new CodexSecurityError(
      "A positive use cannot satisfy an explicitly empty source boundary.",
    );

  const scopeIds = new Set(candidates.map((u) => u.scope));
  const callerKey = (scope: string, path: string, line: number) =>
    JSON.stringify([scope, path, line]);
  const accounted = new Set<string>();
  for (const disposition of dispositions) {
    if (disposition.locations.length) scopeIds.add(disposition.scope);
    for (const loc of disposition.locations) {
      const key = callerKey(disposition.scope, loc.path, loc.line);
      if (accounted.has(key))
        throw new CodexSecurityError(
          "Conflicting dispositions for " + loc.path + ":" + loc.line,
        );
      accounted.add(key);
    }
  }
  const omitted = scopes.filter((s) => !scopeIds.has(s.id));
  const explanations = new Map<string, string>();
  for (const { scope, reason } of proposal.outOfScope ?? []) {
    if (explanations.has(scope))
      throw new CodexSecurityError("Duplicate scope explanation: " + scope);
    requireScope(scopes, scope);
    if (scopeIds.has(scope))
      throw new CodexSecurityError(
        "Cannot exclude an assessed dependency scope: " + scope,
      );
    explanations.set(scope, reason);
  }
  const limitations = [...proposal.limitations];
  for (const scope of omitted) {
    const reason = explanations.get(scope.id);
    if (reason)
      limitations.push(
        `Unassessed package (${scope.component}, scope ${scope.id}): ${reason}`,
      );
    else if (scopes.length !== 1 || !limitations.length)
      throw new CodexSecurityError(
        `Investigation omitted ${scope.component}. Explain scope ${scope.id} in outOfScope.`,
      );
  }
  const inline = await Promise.all(
    proposal.uses.map(async (use, index) => {
      try {
        return await verify(use);
      } catch (error) {
        signal.throwIfAborted();
        throw new CodexSecurityError(
          `Final uses[${index}] in scope ${use.scope}: ${errorMessage(error)}`,
          { cause: error },
        );
      }
    }),
  );
  // The ledger identifies approved assessments by ID. Use content equality only
  // to recognize an inline finding that the coordinator has already supplied.
  const seen = new Set(submitted.map(dependencyRecordHash));
  const additionalUses = inline.filter((use) => {
    const hash = dependencyRecordHash(use);
    if (seen.has(hash)) return false;
    seen.add(hash);
    return true;
  });
  const uses = [...submitted, ...additionalUses];
  if (!uses.length)
    limitations.push(
      "No repository dependency use was established for this advisory.",
    );

  for (const disposition of dispositions)
    if (disposition.kind === "unresolved") limitations.push(disposition.reason);
  return { additionalUses, limitations };
}
// Startup failures and untouched servers both describe a lookup that never ran.
function unattemptedSearch(
  source: string,
  startupFailure?: string,
): DependencySearch {
  return {
    source,
    tool: startupFailure ? "MCP startup" : "MCP inventory",
    scope: [],
    startedAt: null,
    finishedAt: new Date().toISOString(),
    result: "not_run",
    completeness: startupFailure ? "unavailable" : "skipped",
    details: [
      startupFailure
        ? "The configured server could not start."
        : "No lookup from this source was recorded.",
    ],
    evidenceReferences: startupFailure ? [startupFailure] : [],
  };
}

function createReviewer(options: {
  store: DependencyAttemptStore;
  input: Record<string, unknown>;
  records: ReadonlyMap<string, DependencyEvidenceRecord>;
  evidenceLimitations: ReadonlySet<string>;
  signal: AbortSignal;
  run(prompt: ReturnType<typeof dependencyAgentPrompt>): Promise<string>;
  onReview(): void;
  onReviewed(use: VerifiedUse, reason: string): void;
}) {
  const { store, input, records, evidenceLimitations, signal } = options;
  const instructions = [
    repositorySkill("Repository review"),
    repositorySkill("Shared evidence"),
    dependencyUseSchema.shape.verdict.description!,
    dependencyUseSchema.shape.version.description!,
    JSON.stringify(z.toJSONSchema(reviewSchema)),
  ];
  return async function review(claims: Claim[], rejectQueued?: RejectClaim) {
    const pending = claims.filter((claim) => {
      if (claim.value.kind === "coverage") return true;
      if (currentApproval(store, claim)) return false;
      const reason = premiseProblem(store, claimDependencies(claim));
      if (!reason) return true;
      if (!rejectQueued) throw new DependencyReviewRejection(reason);
      rejectQueued(claim, reason);
      return false;
    });
    if (!pending.length) return;
    const request = prepareClaimReview(store, records, pending);
    options.onReview();
    let problem: string | undefined;
    for (let attempt = 0; ; attempt++) {
      const raw = await options.run(
        dependencyAgentPrompt(instructions, {
          ...input,
          ...request,
          ...(problem && {
            reviewCorrection: { problem, expected: pending.map(reference) },
          }),
          ...(evidenceLimitations.size && {
            evidenceLimitations: [...evidenceLimitations],
          }),
        }),
      );
      signal.throwIfAborted();
      try {
        const { decisions } = parseModelJson(raw, reviewSchema);
        approveDependencyClaims(store, pending, decisions, rejectQueued);
      } catch (error) {
        if (error instanceof DependencyReviewRejection) throw error;
        problem = errorMessage(error);
        if (!attempt) continue;
        throw new CodexSecurityError(
          "Independent review must decide every claim exactly once. " + problem,
        );
      }
      for (const claim of pending) {
        if (claim.value.kind !== "use") continue;
        const decision = currentApproval(store, claim);
        if (decision) options.onReviewed(claim.value.use, decision.reason);
      }
      return;
    }
  };
}

function assessmentTool({
  store,
  queue,
  assertWritable,
  verifyUse,
  findingContext,
}: {
  store: DependencyAttemptStore;
  queue: ReturnType<typeof createPremiseQueue>;
  assertWritable: () => void;
  verifyUse: (use: ProposedUse) => Promise<VerifiedUse>;
  findingContext: (
    id: string,
  ) => Omit<Parameters<typeof verifyProposedDisposition>[0], "input">;
}) {
  const identity = {
    id: z.string().trim().min(1),
    expectedRevision: z.number().int().nonnegative(),
  };
  const use = investigationSchema.shape.uses.element;
  const assessmentInput = z.strictObject({
    assessments: z
      .array(
        z.union([
          z.strictObject({ ...identity, use }),
          z.strictObject({
            ...identity,
            disposition: proposedDisposition,
          }),
        ]),
      )
      .min(1),
  });
  return {
    name: "record-assessments",
    description:
      "Queue uses and candidate dispositions for independent review. Use an existing assessment ID and its current expectedRevision to correct it, or 0 for a new ID.",
    // Reuse citation definitions across uses and dispositions.
    inputSchema: z.toJSONSchema(assessmentInput, {
      metadata: z
        .registry<{ id: string }>()
        .add(use.shape.evidence.element, { id: "source" })
        .add(use.shape.observations.element, { id: "observation" })
        .add(dependencyPremiseRefSchema, { id: "claim" })
        .add(dependencyReceiptSelectionSchema, { id: "selection" }),
    }),
    async run(args: unknown) {
      const { assessments } = assessmentInput.parse(args);
      const prepared = await Promise.all(
        assessments.map(async (a) => {
          const value: Claim["value"] =
            "use" in a
              ? {
                  kind: "use",
                  use: await verifyUse(a.use),
                }
              : {
                  kind: "disposition",
                  disposition: await verifyProposedDisposition({
                    ...findingContext(a.disposition.scope),
                    input: a.disposition,
                  }),
                };
          const id = "assessment:" + a.id.replace(/^assessment:/u, "");
          return { id, expectedRevision: a.expectedRevision, value };
        }),
      );
      assertWritable();
      const claims = store.transaction(() =>
        prepared.map(({ id, expectedRevision, value }) => {
          const finding = value.kind === "use" ? value.use : value.disposition;
          assertReviewedPremises(store, finding.premises ?? []);
          if (value.kind === "disposition" && expectedRevision > 0) {
            const previous = previousApprovedUse(store, id)?.payload.use;
            const site = previous?.proof?.sink?.callSite;
            const { locations, scope } = value.disposition;
            const missingCaller =
              site &&
              !locations.some(
                ({ path, line }) => path === site.path && line === site.line,
              );
            if (previous && (previous.scope !== scope || missingCaller))
              throw new CodexSecurityError(
                "A disposition replacing an approved use must address the same scope and caller. Use a new assessment ID for a different candidate.",
              );
          }
          return store.recordClaim(id, value, expectedRevision);
        }),
      );
      return queue.enqueue(claims);
    },
  };
}

function queuedFindings(store: DependencyAttemptStore) {
  const uses = [],
    dispositions = [];
  for (const claim of store.claims<Claim["value"]>()) {
    if (!claim.id.startsWith("assessment:")) continue;
    const { value } = claim;
    // Keep uses before dispositions in the final review, in ledger order within each group.
    if (value.kind === "use") uses.push({ ...claim, value });
    if (value.kind === "disposition") dispositions.push({ ...claim, value });
  }
  return { uses, dispositions };
}
function approvedAssessmentSummary(store: DependencyAttemptStore) {
  const items = [];
  let total = 0;
  const fits = byteBudget(8000);
  const approvals = new Map<string, Decision | undefined>();
  for (const c of queuedFindings(store).uses) {
    if (!currentApproval(store, c, approvals)) continue;
    total++;
    const { scope, location, component, version, proof, place } = c.value.use;
    const summary = {
      id: c.id,
      revision: c.revision,
      scope,
      location,
      component,
      version,
      ...(proof.sink && { sink: proof.sink }),
      ...(place?.workload && { workload: place.workload }),
      ...(place?.environment && { environment: place.environment }),
    };
    if (!fits(summary)) continue;
    items.push(summary);
  }
  return { total, items, truncated: items.length < total };
}
function feedback(store: DependencyAttemptStore, reason: string) {
  return {
    reason,
    approvedAssessments: approvedAssessmentSummary(store),
    recovery:
      "The host already includes all current approved assessments. Omit an unchanged submitted use from final uses. Inspect a queued assessment with query-claims({ids:[id]}) and revise it through record-assessments if needed. For a genuinely new use, correct the cited evidence and include it or submit it separately. If every intended use is already approved, return uses: [] with the final limitations and exclusions.",
  };
}

async function investigateIssue(
  issue: Issue,
  pkg: DependencyPackage | undefined,
  options: ReviewedCheckOptions,
  dependencies: Dependencies,
  revision: string,
) {
  const controller = new AbortController();
  const signal = AbortSignal.any([options.signal, controller.signal]);
  const { directory, evidenceSources = [] } = options;
  const subject = issue.id ?? pkg!.name;
  const stage = (stage: string) =>
    options.onProgress?.("stage", subject, { stage });
  const excludedSourcePaths = dependencyExclusions(options.excludePaths);
  const scopes = issueScopes(issue.advisories, revision, pkg);
  const input = {
    issue,
    callerScope: options.scope ?? defaultDependencyCallerScope,
    ...(options.sources !== undefined && { sources: options.sources }),
    ...(options.sinks !== undefined && { sinks: options.sinks }),
    ...(excludedSourcePaths.length && { excludedSourcePaths }),
    ...(evidenceSources.length && { evidenceSources }),
    scopes,
  };
  const assumptions = [input.callerScope];
  for (const [label, value] of [
    ["Operator-supplied complete source boundary", input.sources],
    ["Operator-supplied complete sink boundary", input.sinks],
    ["Paths excluded from broad source searches", input.excludedSourcePaths],
  ] as const)
    if (value !== undefined)
      assumptions.push(label + ": " + JSON.stringify(value));
  const store = new DependencyAttemptStore(":memory:");
  let session: ReturnType<typeof createInvestigationSession> | undefined;
  let queue: ReturnType<typeof createPremiseQueue> | undefined;
  try {
    store.bindIdentity({ repo: directory, sha: revision });
    // Each advisory has its own evidence ledger. Corrections can cite earlier calls
    // in this investigation; separate package checks cannot borrow their records.
    const records = new Map<string, DependencyEvidenceRecord>();
    const block = createDependencyBlockEvidence(
      new Set(evidenceSources.map((s) => s.server)),
      records,
    );
    let submitting = false;
    const evidenceLimitations = new Set<string>();
    const searches: DependencySearch[] = [];
    function assertWritable() {
      signal.throwIfAborted();
      if (submitting)
        throw new CodexSecurityError(
          "Final review is in progress. Investigation writes are closed.",
        );
    }
    const findingContext = (id: string) => ({
      directory,
      scope: requireScope(scopes, id),
      signal,
      records,
      callerScope: options.scope,
      decidingPremiseEvidence: (
        ref: Parameters<typeof selectedPremises>[2][number],
      ) => selectedPremises(store, records, [ref]).evidence,
    });
    function verifyUse(use: ProposedUse) {
      const context = findingContext(use.scope);
      const { scope } = context;
      return validateDraftFinding({
        ...context,
        use,
        affectedVersion:
          use.version && use.embeddedComponent === undefined
            ? affectedByFrozenVersion(
                { ecosystem: scope.ecosystem, name: scope.component },
                use.version,
                issue.advisories,
              )
            : undefined,
      });
    }

    const recordEvidence = (record: DependencyEvidenceRecord) => {
      assertWritable();
      block.observe(record);
      records.set(record.sha256, record);
      if (record.server === investigationServer) return;
      searches.push(dependencyLookupSearch(record));
    };
    let usage: ScanTokenUsage | null = null;
    const run = (
      { prompt, packet }: ReturnType<typeof dependencyAgentPrompt>,
      onCoordinatorAnswer?: DependencyAgentRequest["onCoordinatorAnswer"],
    ) =>
      dependencies.runAgent({
        directory,
        signal,
        prompt,
        readOnly: true,
        coordinator: !!onCoordinatorAnswer,
        onCoordinatorAnswer,
        investigationTools: () => session!.tools(!onCoordinatorAnswer, packet),
        onUsage(value) {
          usage = addTokenUsage(usage, value);
        },
        ...(onCoordinatorAnswer && { onEvidence: recordEvidence }),
        ...(onCoordinatorAnswer &&
          evidenceSources.length && {
            abortInvestigation(args, thread) {
              assertWritable();
              const revisions = queuedFindings(store).uses.map((c) => ({
                id: c.id,
                revision: c.revision,
                status: queue!.status(c).state,
              }));
              const details = block.verify(args, thread, revisions);
              const error = new DependencyInvestigationBlockedError(
                {
                  ...details,
                  status: "blocked",
                  code: "INVESTIGATION_BLOCKED",
                },
                undefined,
              );
              controller.abort(error);
              return error.outcome;
            },
            onEvidenceStartup: (server, status, required, err) => {
              if (signal.aborted || submitting) return;
              const receiptId = block.startup(server, status, required, err);
              if (receiptId)
                searches.push(unattemptedSearch(server, receiptId));
            },
            onEvidenceFailure({ server, tool, arguments: args }, response) {
              if (signal.aborted || submitting) return;
              const receiptId = block.failed(
                { server, tool, arguments: args },
                response ?? { structuredContent: { status: "failed" } },
              );
              const reason = `The configured evidence tool ${server}/${tool} returned an error.`;
              evidenceLimitations.add(reason);
              searches.push({
                source: server,
                tool,
                scope: dependencyLookupScope(args),
                startedAt: null,
                finishedAt: new Date().toISOString(),
                result: "unknown",
                completeness: "error",
                details: [reason],
                evidenceReferences: receiptId ? [receiptId] : [],
              });
            },
            onEvidenceDiagnostic: (message: string) => {
              if (!submitting) evidenceLimitations.add(message);
            },
          }),
        model: options.model,
        effort: options.effort,
        codex: options.codex,
        cyberAccessProgram: options.cyberAccessProgram,
      });
    const review = createReviewer({
      store,
      input,
      evidenceLimitations,
      signal,
      run,
      records,
      onReview: () => stage("review"),
      onReviewed: (use, reason) =>
        emitReviewed(options.onProgress, subject, use, reason),
    });
    queue = createPremiseQueue({
      store,
      directory,
      revision,
      signal,
      records,
      assertWritable,
      review,
    });
    session = createInvestigationSession({
      advisoryDetails: issue.advisories,
      store,
      revision,
      submitAssessments: assessmentTool({
        store,
        queue,
        assertWritable,
        verifyUse,
        findingContext,
      }),
      repository: directory,
      signal,
      productionDiscovery: options.scope === undefined,
      excludedSourcePaths,
      evidenceSources: Boolean(evidenceSources.length),
      records,
      failureRecords: block.failures,
      record: recordEvidence,
      queue,
      onSearch: (search) => searches.push(search),
      assertWritable,
    });

    async function submit(raw: string, canCorrect: boolean) {
      signal.throwIfAborted();
      await queue!.drain();
      signal.throwIfAborted();
      let draft;
      const { uses: submitted, dispositions } = queuedFindings(store);
      try {
        for (const c of [...submitted, ...dispositions])
          if (!currentApproval(store, c))
            throw new DependencyReviewRejection(
              `Resolve the independent review for ${c.id} before finalizing.`,
            );
        draft = await prepareDraft({
          raw,
          signal,
          scopes,
          boundary: options,
          submitted: submitted.map((c) => c.value.use),
          dispositions: dispositions.map((c) => c.value.disposition),
          verify: verifyUse,
        });
        for (const use of draft.additionalUses)
          assertReviewedPremises(store, use.premises ?? []);
      } catch (error) {
        signal.throwIfAborted();
        if (!canCorrect) throw error;
        return { feedback: feedback(store, errorMessage(error)) };
      }
      const { additionalUses, limitations } = draft;
      for (const gap of [
        ...evidenceLimitations,
        ...session!.sourceWorkCoverage.limitations(),
      ])
        if (!limitations.includes(gap)) limitations.push(gap);
      if (
        evidenceSources.length &&
        ![...records.values()].some((r) => r.server !== investigationServer)
      ) {
        limitations.push(
          "The investigation obtained no evidence from the configured MCP sources.",
        );
      }
      const record = (id: string, value: Claim["value"]) =>
        store.recordClaim(id, value, store.claim(id)?.revision ?? 0);
      const claims: Claim[] = store.transaction(() => [
        ...submitted,
        ...dispositions,
        ...additionalUses.map((use, i) =>
          record(`use-${submitted.length + i + 1}`, { kind: "use", use }),
        ),
        record("coverage", { kind: "coverage", limitations }),
      ]);
      try {
        await review(claims);
        signal.throwIfAborted();
        const {
          findings,
          dispositions: reviewed,
          ...publication
        } = publishApprovedClaims(store, claims, {
          records,
          failures: block.failures,
        });
        return {
          report: completedVulnerability(
            issue.id === null
              ? { kind: "hypothesis", description: issue.description! }
              : { kind: "advisory", id: issue.id },
            {
              analyzer: "repository",
              status: "complete",
              ...publication,
              coverage: {
                dispositions: reviewed,
                assumptions: [assumptions.join("\n")],
                limitations,
                searches: [
                  ...searches,
                  ...evidenceSources
                    .filter(
                      ({ server }) =>
                        !searches.some((s) => s.source === server),
                    )
                    .map(({ server }) => unattemptedSearch(server)),
                ],
              },
              audit: { advisoryDetails: issue.advisories, usage },
            },
            findings,
          ),
        };
      } catch (error) {
        if (!(error instanceof DependencyReviewRejection) || !canCorrect)
          throw error;
        return { feedback: feedback(store, error.message) };
      }
    }
    const prompt = dependencyAgentPrompt(
      [
        repositorySkill("Repository scope"),
        investigationSkill("Investigate"),
        investigationSkill("Verdicts"),
        repositorySkill("Shared evidence"),
        ...advisoryTriggerInstructions,
        dependencyUseSchema.shape.verdict.description!,
        repositorySkill("Investigation evidence"),
        repositorySkill("Split work"),
        ...(evidenceSources.length
          ? [repositorySkill("External evidence")]
          : []),
        JSON.stringify(z.toJSONSchema(investigationSchema)),
      ],
      input,
    );
    let attempts = 0;
    let finalReport: Awaited<ReturnType<typeof submit>>["report"];
    stage("investigate");
    await run(prompt, async (answer) => {
      assertWritable();
      submitting = true;
      const result = await submit(answer, ++attempts < 10);
      if (result.report) {
        finalReport = result.report;
        return;
      }
      submitting = false;
      stage("review_follow_up");
      return JSON.stringify({ feedback: result.feedback });
    });
    if (!finalReport)
      throw new CodexSecurityError(
        "The coordinator exited before completing its final submission.",
      );
    return finalReport;
  } catch (error) {
    if (controller.signal.aborted) throw controller.signal.reason;
    throw error;
  } finally {
    try {
      await queue?.drain();
      await session?.close();
    } finally {
      store.close();
    }
  }
}

export async function runReviewedDependencyCheck(
  options: ReviewedCheckOptions,
  dependencies: Dependencies,
): Promise<AnalyzerBatch> {
  const { signal } = options;
  signal.throwIfAborted();
  if (options.sinks?.length === 0)
    throw new CodexSecurityError(
      "Supply at least one sink endpoint or omit sinks to discover them.",
    );
  const subject = options.subject.trim();
  const parsed = parseSubject(subject);
  const cve = parsed.kind === "advisory" ? parsed.id : undefined;
  const pkg =
    parsed.kind === "package"
      ? { ecosystem: parsed.ecosystem, name: parsed.name }
      : undefined;
  if (cve && options.vulnDescription !== undefined)
    throw new CodexSecurityError(
      "--vuln-description requires an ecosystem-qualified package.",
    );
  const target = await readDependencyTarget(options.directory, signal);
  if (!target)
    throw new CodexSecurityError(
      "Repository analysis requires a pinned Git checkout.",
    );
  options.onProgress?.("stage", cve ?? subject, {
    stage:
      options.vulnDescription !== undefined
        ? "supplied_advisory"
        : "advisory_lookup",
  });
  let issues: Issue[];
  if (cve) {
    const advisories = await resolveCveAdvisories(
      { cve },
      signal,
      dependencies.lookupCve,
    );
    issues = [{ id: cve, advisories }];
  } else if (options.vulnDescription !== undefined) {
    issues = [
      { id: null, description: options.vulnDescription, advisories: [] },
    ];
  } else {
    issues = await (dependencies.lookupPackage ?? lookupPackageAdvisories)(
      pkg!,
      signal,
    );
  }
  const batch: AnalyzerBatch = {
    status: "complete",
    target,
    vulnerabilities: [],
  };
  const identity = (issue: Issue): VulnerabilityIdentity =>
    issue.id === null
      ? { kind: "hypothesis", description: issue.description! }
      : { kind: "advisory", id: issue.id };
  for (const [index, issue] of issues.entries()) {
    signal.throwIfAborted();
    try {
      const report = await investigateIssue(
        issue,
        pkg,
        options,
        dependencies,
        target.sha,
      );
      batch.vulnerabilities.push(report);
    } catch (error) {
      signal.throwIfAborted();
      const blocked: BlockedCheck =
        error instanceof DependencyInvestigationBlockedError
          ? error.outcome
          : {
              status: "blocked",
              code: "INVESTIGATION_BLOCKED",
              reason: errorMessage(error),
            };
      batch.status = "blocked";
      batch.reason = batch.reason
        ? `${batch.reason}\n${blocked.reason}`
        : blocked.reason;
      batch.vulnerabilities.push(
        blockedVulnerability(identity(issue), "repository", blocked),
      );
      if (
        (!(error instanceof DependencyInvestigationBlockedError) ||
          error.halt) &&
        !(error instanceof DependencyReviewRejection)
      ) {
        batch.halt = true;
        for (const pending of issues.slice(index + 1))
          batch.vulnerabilities.push(
            blockedVulnerability(
              identity(pending),
              "repository",
              {
                status: "blocked",
                code: "INVESTIGATION_BLOCKED",
                reason: "An earlier advisory stopped the investigation.",
              },
              "pending",
            ),
          );
        break;
      }
    }
  }
  return batch;
}
