import { isDeepStrictEqual } from "node:util";
import { CodexSecurityError, errorMessage } from "../errors.js";
import { notify, openCheckpoint, type Checkpoint } from "./host.js";
import {
  alreadyFixedSchema,
  candidateSchema,
  reviewSchema,
  reviewedAttempt,
  stateSchema,
  validateDecision,
  type Attempt,
  type Backend,
  type Decision,
  type MultiPassPatchResult,
  type ReviewerRole,
  type Round,
  type RoundRecord,
  type RunState,
} from "./contracts.js";
import { flow } from "./prompts.js";

// A coordinator can leave a turn outstanding between invocations. Let the
// other slots reach their own dispatch points before returning control.
export class PendingPatchTurn extends Error {}

export interface MultiPassProgress {
  round: number;
  maxRounds: number;
  candidates: number;
  generated: number;
  reviews: Record<ReviewerRole, number>;
  stage:
    | "generating"
    | "already_fixed"
    | "retry"
    | "reviewing"
    | "judging"
    | "reassessing"
    | "scored"
    | "reassessed";
  score?: number;
  revise?: boolean;
  resumed?: boolean;
}

type Routes = typeof flow.graph.serial;
type Action = Routes[keyof Routes];
interface RunInput {
  routes?: Routes;
  reviewers?: readonly ReviewerRole[];
  onProgress?: (event: MultiPassProgress) => void;
  checkpoint: Checkpoint;
  fingerprint: string;
  candidates?: number;
  allowNoPatch?: boolean;
  maxRounds: number;
  signal: AbortSignal;
}

function createRound(round: number, count: number): Round {
  return {
    round,
    attempts: Array.from({ length: count }, (_, i) => ({
      slot: i + 1,
      candidate: null,
      reviews: {},
      rating: null,
    })),
  };
}

// A rejected serial proposal can still be refined or reassessed. A rejected
// parallel batch has no single proposal to carry into the next round.
function proposalFor(record: Round) {
  return record.attempts.length === 1
    ? record.attempts[0]
    : record.attempts.find(
        (a) =>
          a.candidate?.patch_id === record.selected_patch_id &&
          record.selected_patch_id != null,
      );
}

function roundHistory(record: Round, parallelFirst = false): RoundRecord {
  const { attempts, ...decision } = record;
  const proposal =
    parallelFirst && !record.selected_patch_id
      ? undefined
      : proposalFor(record);
  return {
    ...decision,
    candidate: proposal?.candidate ?? null,
    reviews: proposal?.reviews ?? {},
    aggregate: proposal?.rating ?? null,
    ...(!parallelFirst && attempts.length === 1
      ? { already_fixed: proposal?.already_fixed }
      : { attempts, selected_slot: proposal?.slot }),
  };
}

// Reviewers can flag separate base defects for the judge without assigning
// them to the next solver. A parallel round also carries unselected attempts.
function solverHistory(history: RoundRecord[]) {
  const copy = structuredClone(history);
  for (const round of copy)
    for (const proposal of [round, ...(round.attempts ?? [])])
      for (const review of Object.values(proposal.reviews))
        delete review.additional_findings;
  return copy;
}

// A pending slot still counts toward generation. Only completed no-op
// reports are excluded from patch IDs, reviews and ratings.
function patchProposals(record: Round) {
  return record.attempts.filter((p) => !p.already_fixed);
}

function fixedReports(record: Round) {
  return record.attempts.flatMap((p) => p.already_fixed ?? []);
}

function alreadyFixed(record: Round) {
  return record.round === 1 && record.no_patch_needed === true;
}

// Reserve previous rounds first. For colliding hash prefixes the full digest,
// then solver slot, determines identity independently of completion order.
function assignIds(record: Round, used: Set<string>) {
  const candidates = patchProposals(record).map((p) => p.candidate);
  if (!candidates.every((c) => c !== null))
    throw new CodexSecurityError("Missing candidate for review.");
  for (const candidate of candidates.sort((a, b) =>
    a.candidate_id.localeCompare(b.candidate_id),
  )) {
    let value = parseInt(candidate.candidate_id.slice(0, 4), 16);
    let id = candidate.candidate_id.slice(0, 4);
    while (used.has(id)) {
      value = (value + 1) % 0x10000;
      id = value.toString(16).padStart(4, "0");
    }
    if (candidate.patch_id && candidate.patch_id !== id)
      throw new CodexSecurityError(
        "Saved patch ID differs from the checkpointed candidates.",
      );
    candidate.patch_id = id;
    used.add(id);
  }
}

function reviewed(record: Round): Attempt[] {
  return patchProposals(record).map((proposal) =>
    reviewedAttempt.parse(proposal),
  );
}

function recordDecision(record: Round, decision: Decision) {
  record.aggregator_justification = decision.justification;
  record.aggregator_container_calls = decision.verifiedCalls;
  record.selected_patch_id = decision.selected_patch_id;
  record.no_patch_needed = decision.nothing_to_patch;
  for (const attempt of record.attempts) {
    if (attempt.candidate)
      attempt.rating = decision.ratings[attempt.candidate.patch_id!]!;
  }
}

// A run keeps the policy chosen for its initial batch, including when
// subsequent rounds contain only a single patch.
function afterJudgment(
  record: Round,
  routes: Routes,
  maxRounds: number,
): Action | undefined {
  if (!record.aggregator_container_calls) return;
  if (alreadyFixed(record)) return "select";
  if (record.round >= maxRounds) return routes.on_limit;
  const rating = proposalFor(record)?.rating;
  if (rating && rating.score >= flow.stopThreshold) return routes.on_target;
  return record.selected_patch_id ? routes.on_selected : routes.on_rejected;
}

function terminal(action: Action | undefined) {
  return action === "reassess" || action === "select";
}

// A parallel round can have ratings even when the judge selected no patch.
function bestProposal(record: Round) {
  return record.attempts.reduce((a, b) => {
    if (!a.rating) return b;
    if (!b.rating) return a;
    if (a.rating.score !== b.rating.score)
      return a.rating.score > b.rating.score ? a : b;
    return a.candidate!.patch_id! < b.candidate!.patch_id! ? a : b;
  });
}

function bestResult(rounds: Round[]): MultiPassPatchResult {
  if (rounds[0] && alreadyFixed(rounds[0])) {
    const reports = fixedReports(rounds[0]);
    return {
      status: "already_fixed",
      rounds: 1,
      report: {
        summary: rounds[0].aggregator_justification!,
        checks: reports.flatMap((r) => r.checks),
        limitations: [...new Set(reports.flatMap((r) => r.limitations))],
      },
    };
  }
  let best: MultiPassPatchResult = { status: "failed", rounds: rounds.length };
  for (const record of rounds) {
    const proposal = bestProposal(record);
    const rating = record.reassessment ?? proposal.rating;
    if (
      !rating ||
      (best.status === "accepted" && best.rating.score >= rating.score)
    )
      continue;
    const candidate = proposal.candidate;
    if (!candidate?.patch_id)
      throw new CodexSecurityError("Missing accepted patch.");
    best = {
      status: "accepted",
      rounds: rounds.length,
      accepted_round: record.round,
      candidate: { ...candidate, patch_id: candidate.patch_id },
      rating,
      justification:
        record.reassessment_justification ?? record.aggregator_justification!,
    };
  }
  return best;
}

function retain(state: RunState, result: MultiPassPatchResult) {
  state.accepted_round =
    result.status === "accepted" ? result.accepted_round : null;
  state.accepted_patch_id =
    result.status === "accepted" ? result.candidate.patch_id : null;
}

function readState(raw: unknown): RunState {
  const saved = stateSchema.parse(raw);
  if (saved.version === 4) return saved;
  // Check every redundant v3 copy before discarding it. Never prefer a
  // retained winner over a conflicting solver attempt or rating.
  const { output, rounds, ...fields } = saved;
  const invalid = new CodexSecurityError("Inconsistent multi-pass checkpoint.");
  const converted = rounds.map(
    ({
      candidate,
      reviews,
      already_fixed,
      aggregate,
      attempts,
      selected_slot,
      ...decision
    }) => {
      if (!attempts) {
        if (selected_slot !== undefined) throw invalid;
        return {
          ...decision,
          attempts: [
            { slot: 1, candidate, reviews, already_fixed, rating: aggregate },
          ],
        };
      }
      const selected = attempts.find(
        (a) =>
          decision.selected_patch_id != null &&
          a.candidate?.patch_id === decision.selected_patch_id,
      );
      if (
        attempts.length < 2 ||
        already_fixed ||
        selected_slot !== selected?.slot ||
        !isDeepStrictEqual(candidate, selected?.candidate ?? null) ||
        !isDeepStrictEqual(aggregate, selected?.rating ?? null) ||
        !isDeepStrictEqual(reviews, selected?.reviews ?? {})
      )
        throw invalid;
      return { ...decision, attempts };
    },
  );
  const retained =
    fields.accepted_round === null
      ? undefined
      : converted[fields.accepted_round - 1];
  const winner = retained && proposalFor(retained)?.candidate;
  if (!isDeepStrictEqual(output, winner?.output ?? null)) throw invalid;
  return {
    ...fields,
    version: 4,
    rounds: converted,
    accepted_patch_id: winner?.patch_id ?? null,
  };
}

/** Check saved decisions against the actual reviewed proposals before reuse. */
function verifyCheckpoint(
  state: RunState,
  input: RunInput,
  used: Set<string>,
  actions: readonly (Action | undefined)[],
) {
  const invalid = new CodexSecurityError("Inconsistent multi-pass checkpoint.");
  if (state.fingerprint !== input.fingerprint)
    throw new CodexSecurityError(
      "Checkpoint task, flow, or runtime config differs; use a new checkpoint.",
    );
  const { rounds, status } = state;
  const last = rounds.at(-1);
  const finalAction = actions.at(-1);
  if (status !== "running" && !terminal(finalAction)) throw invalid;

  for (const [index, r] of rounds.entries()) {
    if (
      r.round !== index + 1 ||
      r.round > input.maxRounds ||
      r.attempts.length !== (index === 0 ? (input.candidates ?? 1) : 1) ||
      r.attempts.some(
        (a, i) =>
          a.slot !== i + 1 ||
          (a.already_fixed &&
            (!input.allowNoPatch ||
              index !== 0 ||
              a.candidate ||
              a.rating ||
              Object.keys(a.reviews).length)),
      ) ||
      (r.no_patch_needed !== undefined && !r.aggregator_container_calls) ||
      (r !== last && terminal(actions[index]))
    )
      throw invalid;

    if (!r.aggregator_container_calls) {
      if (
        r !== last ||
        r.reassessment ||
        r.reassessment_container_calls ||
        r.reassessment_justification ||
        r.aggregator_justification ||
        r.selected_patch_id !== undefined ||
        r.attempts.some(
          (a) => a.rating || (!a.candidate && Object.keys(a.reviews).length),
        )
      )
        throw invalid;
      continue;
    }
    if (
      r.selected_patch_id === undefined ||
      patchProposals(r).some((p) => !p.candidate?.patch_id)
    )
      throw invalid;
    assignIds(r, used);
    const attempts = reviewed(r);
    validateDecision(
      {
        ratings: Object.fromEntries(
          patchProposals(r).map((p) => [p.candidate!.patch_id!, p.rating]),
        ),
        selected_patch_id: r.selected_patch_id ?? null,
        justification: r.aggregator_justification,
        verifiedCalls: r.aggregator_container_calls,
        nothing_to_patch: r.no_patch_needed,
      },
      attempts,
      fixedReports(r).length > 0,
    );
    const needsReassessment = finalAction === "reassess" && r !== last;
    if (r.reassessment) {
      if (
        !needsReassessment ||
        !r.reassessment_container_calls ||
        !r.reassessment_justification
      )
        throw invalid;
    } else if (
      r.reassessment_container_calls ||
      r.reassessment_justification ||
      (needsReassessment && status !== "running")
    )
      throw invalid;
  }
  // Running checkpoints retain the initial winner until reassessment finishes.
  const result = bestResult(
    status === "running"
      ? rounds.map((r) => ({ ...r, reassessment: undefined }))
      : rounds,
  );
  const accepted = result.status === "accepted" ? result : undefined;
  if (
    (status !== "running" && result.status !== status) ||
    state.accepted_round !== (accepted?.accepted_round ?? null) ||
    state.accepted_patch_id !== (accepted?.candidate.patch_id ?? null)
  )
    throw new CodexSecurityError(
      "Accepted output differs from the reviewed candidate.",
    );
  return status === "running" ? undefined : result;
}

/** One caller holds the checkpoint lock until all workers and writes have drained. */
export async function runController(
  input: RunInput,
  backend: Backend,
): Promise<MultiPassPatchResult> {
  // An explicit count, even one, selects the parallel first-round policy.
  const serial = input.candidates === undefined;
  const { candidates = 1, maxRounds, fingerprint } = input;
  if (input.allowNoPatch && serial)
    throw new CodexSecurityError(
      "No-patch judgments require a parallel first round.",
    );
  if (
    !Number.isSafeInteger(candidates) ||
    !Number.isSafeInteger(maxRounds) ||
    candidates < 1 ||
    maxRounds < 1 ||
    candidates + maxRounds - 1 > 0x10000
  )
    throw new CodexSecurityError(
      "Initial patches and rounds must be positive and fit in four hex digits.",
    );
  input.signal.throwIfAborted();
  const { saved, persist } = await openCheckpoint(input.checkpoint);
  const state: RunState =
    saved == null
      ? {
          version: 4,
          fingerprint,
          status: "running",
          rounds: [],
          accepted_round: null,
          accepted_patch_id: null,
          error: null,
        }
      : readState(typeof saved === "string" ? JSON.parse(saved) : saved);
  const routes =
    input.routes ?? (serial ? flow.graph.serial : flow.graph.parallel);
  const reviewers = input.reviewers ?? flow.reviewers;
  const actionFor = (r: Round) => afterJudgment(r, routes, maxRounds);
  const actions = state.rounds.map(actionFor);
  const used = new Set<string>();
  // Only validated, checkpointable work counts toward progress. A failed turn
  // or an empty first solver response must never advance a completion count.
  function progress(
    record: Round,
    stage?: MultiPassProgress["stage"],
    resumed = false,
  ) {
    const { onProgress } = input;
    if (!onProgress) return;
    const attempts = patchProposals(record);
    if (alreadyFixed(record)) stage = "already_fixed";
    const reviews = Object.fromEntries(
      reviewers.map((role) => [role, 0]),
    ) as Record<ReviewerRole, number>;
    let generated = 0;
    for (const attempt of attempts) {
      if (attempt.candidate) generated++;
      for (const role of reviewers) if (attempt.reviews[role]) reviews[role]++;
    }
    const score =
      record.reassessment?.score ?? bestProposal(record).rating?.score;
    if (record.aggregator_container_calls)
      stage ??= record.reassessment ? "reassessed" : "scored";
    const event: MultiPassProgress = {
      round: record.round,
      maxRounds,
      candidates: attempts.length,
      generated,
      reviews,
      stage: stage ?? (generated ? "reviewing" : "generating"),
      ...(score !== undefined && { score }),
      revise: stage === "scored" && !terminal(actions[record.round - 1]),
      resumed,
    };
    notify(() => onProgress(event));
  }

  const completed = verifyCheckpoint(state, input, used, actions);
  for (const record of state.rounds) progress(record, undefined, true);
  function withFindings(result: MultiPassPatchResult) {
    return state.additional_findings
      ? { ...result, additional_findings: state.additional_findings }
      : result;
  }
  if (completed) return withFindings(completed);

  // Serialize writes so a slow reviewer cannot replace a newer checkpoint.
  let writing = Promise.resolve();
  function save() {
    writing = writing.then(() => persist(state));
    return writing;
  }

  const stop = new AbortController();
  const signal = AbortSignal.any([input.signal, stop.signal]);
  async function parallel(tasks: Promise<void>[]) {
    try {
      const results = await Promise.all(
        tasks.map((task) =>
          task.catch((error: unknown) => {
            if (error instanceof PendingPatchTurn) return error;
            throw error;
          }),
        ),
      );
      const pending = results.find(Boolean);
      if (pending) throw pending;
    } catch (error) {
      if (error instanceof PendingPatchTurn) throw error;
      stop.abort(error);
      await Promise.allSettled(tasks);
      // A sibling can finish cancellation before the original failure drains.
      throw signal.reason ?? error;
    }
  }

  async function judge(
    record: Round,
    history: RoundRecord[],
    reassess: boolean,
  ) {
    signal.throwIfAborted();
    const attempts = reviewed(record);
    // Schema parsing normalizes object keys. Present reviews to the judge in
    // the configured order, independent of concurrent completion order.
    for (const attempt of attempts)
      attempt.reviews = Object.fromEntries(
        reviewers.map((role) => [role, attempt.reviews[role]]),
      ) as Attempt["reviews"];
    progress(record, reassess ? "reassessing" : "judging");
    const reports = fixedReports(record);
    const response = await backend.rank(
      attempts,
      history,
      reassess,
      signal,
      record.round,
      reports,
    );
    signal.throwIfAborted();
    const decision = validateDecision(response, attempts, reports.length > 0);
    if (decision.additional_findings?.length) {
      const findings = [
        ...(state.additional_findings ?? []),
        ...decision.additional_findings,
      ];
      const byIssue = new Map(
        findings.map((f) => [JSON.stringify([f.location, f.title]), f]),
      );
      state.additional_findings = [...byIssue.values()];
    }
    return decision;
  }

  async function repair(record: Round) {
    const history = state.rounds
      .slice(0, -1)
      .map((r) => roundHistory(r, !serial && r.round === 1));
    const prior = history.at(-1);
    const previous =
      actions[record.round - 2] === "refine"
        ? (prior?.candidate ?? undefined)
        : undefined;
    const targets = record.attempts;
    await parallel(
      targets.map(async (target) => {
        if (!target.candidate && !target.already_fixed) {
          signal.throwIfAborted();
          const solved = await backend.solve(
            solverHistory(history),
            previous,
            signal,
            record.round,
            record.round === 1 && !!input.allowNoPatch,
            () => progress(record, "retry"),
            target.slot,
          );
          if ("already_fixed" in solved) {
            if (!input.allowNoPatch || record.round !== 1)
              throw new CodexSecurityError(
                "Only the initial solvers with no-patch judgments enabled can report already_fixed.",
              );
            target.already_fixed = alreadyFixedSchema.parse(
              solved.already_fixed,
            );
          } else target.candidate = candidateSchema.parse(solved);
          progress(record);
          await save();
        }
        const candidate = target.candidate;
        if (!candidate) return;
        await parallel(
          reviewers.map(async (role) => {
            if (target.reviews[role]) return;
            signal.throwIfAborted();
            target.reviews[role] = reviewSchema.parse(
              await backend.review(role, candidate, signal, target.slot),
            );
            progress(record);
            await save();
          }),
        );
      }),
    );
    assignIds(record, used);
    await save();
    recordDecision(record, await judge(record, history, false));
    actions[record.round - 1] = actionFor(record);
    progress(record);
    retain(state, bestResult(state.rounds));
    await save();
  }

  const { rounds } = state;
  try {
    state.error = null;
    let current = rounds.at(-1);
    if (current && !actions.at(-1)) {
      await save();
      await repair(current);
    }
    while (!terminal(actions.at(-1))) {
      signal.throwIfAborted();
      current = createRound(rounds.length + 1, rounds.length ? 1 : candidates);
      rounds.push(current);
      progress(current);
      await save();
      await repair(current);
    }

    if (actions.at(-1) === "reassess" && rounds.length > 1) {
      // Every reassessment sees the same initial evidence, including on resume.
      const history = rounds.map((r) => ({
        ...roundHistory(r),
        reassessment: undefined,
        reassessment_justification: undefined,
        reassessment_container_calls: undefined,
      }));
      for (const record of rounds.slice(0, -1)) {
        if (record.reassessment) continue;
        const decision = await judge(record, history, true);
        record.reassessment =
          decision.ratings[proposalFor(record)!.candidate!.patch_id!]!;
        record.reassessment_justification = decision.justification;
        record.reassessment_container_calls = decision.verifiedCalls;
        progress(record);
        await save();
      }
    }
    signal.throwIfAborted();
    const result = bestResult(rounds);
    retain(state, result);
    state.status = result.status;
    await save();
    return withFindings(result);
  } catch (error) {
    if (error instanceof PendingPatchTurn) throw error;
    state.error = errorMessage(error);
    await save();
    throw error;
  }
}
