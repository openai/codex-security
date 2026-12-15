import { join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { CodexSecurityError, errorMessage } from "../errors.js";
import { readRegularInputFile } from "../prompt-files.js";
import { writeAtomicJson } from "../publication-state.js";
import { nullIfMissingFile } from "../targets.js";
import { notify } from "../value.js";
import {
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
  type RoundRecord,
  type RunState,
} from "./contracts.js";
import { flow, reviewerRole } from "./prompts.js";

export interface MultiPassProgress {
  round: number;
  maxRounds: number;
  candidates: number;
  generated: number;
  reviews: Record<ReviewerRole, number>;
  stage:
    | "generating"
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

interface RunInput {
  onProgress?: (event: MultiPassProgress) => void;
  checkpoint: string;
  fingerprint: string;
  candidates: number;
  maxRounds: number;
  signal: AbortSignal;
}

function createRound(round: number, count: number): RoundRecord {
  return {
    round,
    candidate: null,
    reviews: {},
    aggregate: null,
    attempts:
      count > 1
        ? Array.from({ length: count }, (_, index) => ({
            slot: index + 1,
            candidate: null,
            reviews: {},
            rating: null,
          }))
        : undefined,
  };
}

// Reserve previous rounds first. For colliding hash prefixes the full digest,
// then solver slot, determines identity independently of completion order.
function assignIds(record: RoundRecord, used: Set<string>) {
  const proposals = record.attempts ?? [record];
  const candidates = proposals.map((p) => p.candidate);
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

function reviewed(record: RoundRecord): Attempt[] {
  return (record.attempts ?? [record]).map((proposal) =>
    reviewedAttempt.parse(proposal),
  );
}

function recordDecision(record: RoundRecord, decision: Decision) {
  record.aggregator_justification = decision.justification;
  record.aggregator_container_calls = decision.verifiedCalls;
  record.selected_patch_id = decision.selected_patch_id;
  if (!record.attempts) {
    record.aggregate = decision.ratings[record.candidate!.patch_id!]!;
    return;
  }
  for (const attempt of record.attempts) {
    const id = attempt.candidate!.patch_id!;
    attempt.rating = decision.ratings[id]!;
    if (id === decision.selected_patch_id) {
      record.selected_slot = attempt.slot;
      record.candidate = attempt.candidate;
      record.reviews = attempt.reviews;
      record.aggregate = attempt.rating;
    }
  }
}

function canStop(record: RoundRecord, maxRounds: number) {
  return (
    record.round === maxRounds ||
    (record.aggregate?.score ?? 0) >= flow.stopThreshold
  );
}

function bestResult(rounds: RoundRecord[]): MultiPassPatchResult {
  let best: MultiPassPatchResult = { status: "failed", rounds: rounds.length };
  for (const record of rounds) {
    const rating = record.reassessment ?? record.aggregate;
    if (
      !rating ||
      rating.score < flow.acceptThreshold ||
      (best.status === "accepted" && best.rating.score >= rating.score)
    )
      continue;
    const candidate = record.candidate;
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
  state.output = result.status === "accepted" ? result.candidate.output : null;
}

/** Check saved decisions against the actual reviewed proposals before reuse. */
function verifyCheckpoint(state: RunState, input: RunInput, used: Set<string>) {
  const invalid = new CodexSecurityError("Inconsistent multi-pass checkpoint.");
  if (state.fingerprint !== input.fingerprint)
    throw new CodexSecurityError(
      "Checkpoint task, flow, or runtime config differs; use a new checkpoint.",
    );
  const { rounds, status } = state;
  const last = rounds.at(-1);
  const finished =
    last?.aggregator_container_calls && canStop(last, input.maxRounds);
  if (status !== "running" && !finished) throw invalid;

  for (const [index, r] of rounds.entries()) {
    if (
      r.round !== index + 1 ||
      r.round > input.maxRounds ||
      r.attempts?.length !==
        (index === 0 && input.candidates > 1 ? input.candidates : undefined) ||
      r.attempts?.some((a, i) => a.slot !== i + 1) ||
      (r !== last && canStop(r, input.maxRounds))
    )
      throw invalid;

    if (!r.aggregator_container_calls) {
      if (
        r !== last ||
        r.aggregate ||
        (r.attempts && (r.candidate || r.attempts.some((a) => a.rating))) ||
        r.reassessment ||
        r.aggregator_justification ||
        r.selected_patch_id ||
        r.selected_slot ||
        (r.attempts ?? [r]).some(
          (p) => !p.candidate && Object.keys(p.reviews).length,
        )
      )
        throw invalid;
      continue;
    }
    assignIds(r, used);
    const attempts = reviewed(r);
    validateDecision(
      {
        ratings: Object.fromEntries(
          attempts.map((a, i) => [
            a.candidate.patch_id,
            r.attempts ? r.attempts[i]!.rating : r.aggregate,
          ]),
        ),
        selected_patch_id: r.selected_patch_id ?? null,
        justification: r.aggregator_justification,
        verifiedCalls: r.aggregator_container_calls,
      },
      attempts,
    );
    if (r.attempts) {
      const selected = r.attempts.find(
        (a) => a.candidate?.patch_id === r.selected_patch_id,
      );
      if (
        r.selected_slot !== selected?.slot ||
        !isDeepStrictEqual(r.candidate, selected?.candidate ?? null) ||
        !isDeepStrictEqual(r.aggregate, selected?.rating ?? null) ||
        !isDeepStrictEqual(r.reviews, selected?.reviews ?? {})
      )
        throw invalid;
    }
    const needsReassessment = input.candidates === 1 && finished && r !== last;
    if (r.reassessment) {
      if (
        !needsReassessment ||
        !r.reassessment_container_calls ||
        !r.reassessment_justification
      )
        throw invalid;
    } else if (needsReassessment && status !== "running") throw invalid;
  }
  if (status === "running") return;
  const result = bestResult(rounds);
  if (
    result.status !== status ||
    state.accepted_round !==
      (result.status === "accepted" ? result.accepted_round : null) ||
    !isDeepStrictEqual(
      state.output,
      result.status === "accepted" ? result.candidate.output : null,
    )
  )
    throw new CodexSecurityError(
      "Accepted output differs from the reviewed candidate.",
    );
  return result;
}

/** One caller holds the checkpoint lock until all workers and writes have drained. */
export async function runController(
  input: RunInput,
  backend: Backend | ((key: string, workspace: string) => Backend),
): Promise<MultiPassPatchResult> {
  const task = (key: string, workspace = key) =>
    typeof backend === "function" ? backend(key, workspace) : backend;
  const { candidates, maxRounds, fingerprint } = input;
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
  const path = join(input.checkpoint, "state.json");
  const saved = await readRegularInputFile(path, null).catch(nullIfMissingFile);
  const state: RunState =
    saved === null
      ? {
          version: 3,
          fingerprint,
          status: "running",
          rounds: [],
          accepted_round: null,
          output: null,
          error: null,
        }
      : stateSchema.parse(JSON.parse(saved));
  const used = new Set<string>();
  // Only validated, checkpointable work counts toward progress. A failed turn
  // or an empty first solver response must never advance a completion count.
  function progress(
    record: RoundRecord,
    stage?: MultiPassProgress["stage"],
    resumed = false,
  ) {
    const { onProgress } = input;
    if (!onProgress) return;
    const attempts = record.attempts ?? [record];
    const reviews = { completeness: 0, behavior: 0, maintainability: 0 };
    let generated = 0;
    for (const attempt of attempts) {
      if (attempt.candidate) generated++;
      for (const role of reviewerRole.options)
        if (attempt.reviews[role]) reviews[role]++;
    }
    let score = record.reassessment?.score ?? record.aggregate?.score;
    if (record.aggregator_container_calls) {
      // A parallel round with no qualifying candidate has no aggregate.
      score ??= record.attempts?.reduce(
        (best, attempt) => Math.max(best, attempt.rating!.score),
        0,
      );
      stage ??= record.reassessment ? "reassessed" : "scored";
    }
    const event: MultiPassProgress = {
      round: record.round,
      maxRounds,
      candidates: attempts.length,
      generated,
      reviews,
      stage: stage ?? (generated ? "reviewing" : "generating"),
      score,
      revise: stage === "scored" && !canStop(record, maxRounds),
      resumed,
    };
    notify(() => onProgress(event));
  }

  const completed = verifyCheckpoint(state, input, used);
  for (const record of state.rounds) progress(record, undefined, true);
  if (completed) return completed;

  // Serialize writes so a slow reviewer cannot replace a newer checkpoint.
  let writing = Promise.resolve();
  function save() {
    writing = writing.then(() => writeAtomicJson(path, state));
    return writing;
  }

  const stop = new AbortController();
  const signal = AbortSignal.any([input.signal, stop.signal]);
  async function parallel(tasks: Promise<void>[]) {
    try {
      await Promise.all(tasks);
    } catch (error) {
      stop.abort(error);
      await Promise.allSettled(tasks);
      // A sibling can finish cancellation before the original failure drains.
      throw signal.reason ?? error;
    }
  }

  async function judge(
    record: RoundRecord,
    history: RoundRecord[],
    reassess: boolean,
  ) {
    signal.throwIfAborted();
    const attempts = reviewed(record);
    progress(record, reassess ? "reassessing" : "judging");
    const response = await task(
      `${record.round}-${reassess ? "reassess" : "judge"}`,
    ).rank(attempts, history, reassess, signal, record.round);
    signal.throwIfAborted();
    return validateDecision(response, attempts);
  }

  async function repair(record: RoundRecord) {
    const history = state.rounds.slice(0, -1);
    const prior = history.at(-1);
    const previous =
      candidates === 1 || prior?.selected_patch_id
        ? (prior?.candidate ?? undefined)
        : undefined;
    const targets = record.attempts ?? [record];
    await parallel(
      targets.map(async (target, slot) => {
        const key = `${record.round}-${slot}`;
        if (!target.candidate) {
          signal.throwIfAborted();
          target.candidate = candidateSchema.parse(
            await task(`${key}-solver`).solve(
              history,
              previous,
              signal,
              record.round,
              () => progress(record, "retry"),
            ),
          );
          progress(record);
          await save();
        }
        const candidate = target.candidate;
        await parallel(
          reviewerRole.options.map(async (role) => {
            if (target.reviews[role]) return;
            signal.throwIfAborted();
            target.reviews[role] = reviewSchema.parse(
              await task(`${key}-${role}`, `${key}-reviews`).review(
                role,
                candidate,
                signal,
                record.round,
              ),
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
    progress(record);
    retain(state, bestResult(state.rounds));
    await save();
  }

  const { rounds } = state;
  try {
    state.error = null;
    let current = rounds.at(-1);
    if (current && !current.aggregator_container_calls) {
      await save();
      await repair(current);
    }
    while (!current || !canStop(current, maxRounds)) {
      signal.throwIfAborted();
      current = createRound(rounds.length + 1, rounds.length ? 1 : candidates);
      rounds.push(current);
      progress(current);
      await save();
      await repair(current);
    }

    if (candidates === 1 && rounds.length > 1) {
      // Every reassessment sees the same initial evidence, including on resume.
      const history = rounds.map((r) => ({
        ...r,
        reassessment: undefined,
        reassessment_justification: undefined,
        reassessment_container_calls: undefined,
      }));
      for (const record of rounds.slice(0, -1)) {
        if (record.reassessment) continue;
        const decision = await judge(record, history, true);
        record.reassessment = decision.ratings[record.candidate!.patch_id!]!;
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
    return result;
  } catch (error) {
    state.error = errorMessage(error);
    await save();
    throw error;
  }
}
