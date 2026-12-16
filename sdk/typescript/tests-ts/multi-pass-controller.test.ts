import { afterEach, expect, test } from "bun:test";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { sha256Text } from "../src/contract-values.js";
import {
  judgmentSchema,
  validateDecision,
  type Attempt,
  type Backend,
  type Candidate,
  type Decision,
  type RunState,
} from "../src/multi-pass/contracts.js";
import {
  runController,
  type MultiPassProgress,
} from "../src/multi-pass/controller.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const fixtures = createApiTestFixtures("patch controller ");
afterEach(fixtures.cleanup);

function proposal(patch: string): Candidate {
  return {
    candidate_id: sha256Text(patch),
    output: { patch, pr_desc_md: "Fix the issue." },
    report: { summary: "Repaired", checks: [], limitations: [] },
  };
}

function scoreAll(attempts: Attempt[], score: number): Decision {
  const ids = attempts.map((a) => a.candidate.patch_id).sort();
  return {
    ratings: Object.fromEntries(
      ids.map((id) => [id, { score, feedback: "Checked " + id }]),
    ),
    selected_patch_id: score >= 7 ? ids[0]! : null,
    justification: "Reviewed the proposed changes.",
    verifiedCalls: 1,
  };
}

async function fixture(candidates = 1, maxRounds = 3) {
  const checkpoint = await fixtures.temporaryDirectory();
  const path = join(checkpoint, "state.json");
  const events: MultiPassProgress[] = [];
  const input = {
    onProgress: (event: MultiPassProgress) => events.push(event),
    checkpoint,
    candidates,
    maxRounds,
    fingerprint: "run",
    signal: new AbortController().signal,
  };
  const calls = { solves: 0, reviews: 0, judges: 0 };
  const backend: Backend = {
    async solve(history) {
      return proposal(`round ${history.length + 1} proposal ${++calls.solves}`);
    },
    async review(role, candidate) {
      calls.reviews++;
      return { assessment_md: role + ": " + candidate.output.patch };
    },
    async rank(attempts) {
      calls.judges++;
      return scoreAll(attempts, 9);
    },
  };
  return {
    input,
    events,
    backend,
    calls,
    run: () => runController(input, backend),
    read: async (): Promise<RunState> =>
      JSON.parse(await readFile(path, "utf8")),
    write: (state: unknown) => writeFile(path, JSON.stringify(state)),
  };
}

const existingFix = {
  summary: "The parser already enforces the limit.",
  checks: [{ command: "cat parser", result: "Limit enforced" }],
  limitations: [],
  verifiedCalls: 1,
};

test.each([6, 9])(
  "a mixed round scores only the real patch (%i/10) and preserves the dissenting report",
  async (score) => {
    const f = await fixture(2, 1);
    f.backend.solve = async () =>
      ++f.calls.solves === 1
        ? { already_fixed: existingFix }
        : proposal("fix second path");
    f.backend.rank = async (
      attempts,
      _history,
      _reassess,
      _signal,
      _round,
      reports,
    ) => {
      f.calls.judges++;
      expect(reports).toEqual([existingFix]);
      expect(attempts).toHaveLength(1);
      return scoreAll(attempts, score);
    };
    const result = await f.run();
    expect(result).toMatchObject(
      score === 6
        ? { status: "failed" }
        : {
            status: "accepted",
            candidate: { output: { patch: "fix second path" } },
          },
    );
    expect(await f.run()).toEqual(result);
    expect(f.calls).toEqual({ solves: 2, reviews: 3, judges: 1 });
    const round = (await f.read()).rounds[0]!;
    expect(round.selected_patch_id).toBe(
      score === 6 ? null : round.attempts[1]!.candidate!.patch_id!,
    );
    expect(round).toMatchObject({
      attempts: [
        { candidate: null, rating: null, reviews: {} },
        { rating: { score } },
      ],
    });
  },
);

test("a refinement cannot count the previous candidate as an existing fix", async () => {
  const f = await fixture();
  f.backend.rank = async (attempts) => scoreAll(attempts, 8);
  f.backend.solve = async (_history, previous) =>
    previous ? { already_fixed: existingFix } : proposal("new limit");
  await expect(f.run()).rejects.toThrow(/initial solvers/);
  expect((await f.read()).status).toBe("running");
});

test("a resumed already_fixed round requires every solver's evidence and no competing patch", async () => {
  const f = await fixture(2);
  const second = {
    summary: "The limit is already checked.",
    checks: [{ command: "test-parser", result: "Passed" }],
    limitations: ["Tested locally."],
    verifiedCalls: 2,
  };
  f.backend.solve = async () => {
    return { already_fixed: ++f.calls.solves === 1 ? existingFix : second };
  };
  const result = await f.run();
  expect(result).toMatchObject({
    status: "already_fixed",
    report: {
      summary: existingFix.summary,
      checks: [...existingFix.checks, ...second.checks],
      limitations: second.limitations,
    },
  });
  const state = await f.read();
  const attempt = state.rounds[0]!.attempts![1]!;
  expect(attempt.already_fixed).toEqual(second);
  delete attempt.already_fixed;
  await f.write(state);
  await expect(f.run()).rejects.toThrow(/checkpoint/);
  state.status = "running";
  await f.write(state);
  expect(await f.run()).toEqual(result);
  expect(f.calls).toEqual({ solves: 3, reviews: 0, judges: 0 });
  attempt.already_fixed = second;
  attempt.candidate = proposal("conflicting patch");
  await f.write(state);
  await expect(f.run()).rejects.toThrow(/checkpoint/);
});

test("parallel proposals break hash collisions and ties deterministically, including on resume", async () => {
  const f = await fixture(2);
  const barrier = Promise.withResolvers<void>();
  f.backend.solve = async () => {
    if (++f.calls.solves === 1) {
      await barrier.promise;
      return proposal("fixture patch 249");
    }
    barrier.resolve();
    return proposal("fixture patch 418");
  };
  f.backend.rank = async (attempts) => {
    f.calls.judges++;
    for (const { candidate, reviews } of attempts)
      expect(reviews.behavior.assessment_md).toContain(candidate.output.patch);
    const decision = scoreAll(attempts, 9);
    if (f.calls.judges === 1) decision.selected_patch_id = "20e5";
    return decision;
  };
  await expect(f.run()).rejects.toThrow(/lowest patch ID/);
  const partial = await f.read();
  expect(partial.status).toBe("running");
  expect(partial.accepted_patch_id).toBeNull();
  expect(
    partial.rounds[0]?.attempts?.map((a) => a.candidate?.patch_id).sort(),
  ).toEqual(["20e4", "20e5"]);
  const result = await f.run();
  expect(result).toMatchObject({
    status: "accepted",
    rounds: 1,
    candidate: { patch_id: "20e4" },
  });
  expect(await f.run()).toEqual(result);
  expect(f.calls).toEqual({ solves: 2, reviews: 6, judges: 2 });
});

test("only a selected parallel repair carries forward and earlier winners survive weaker refinements", async () => {
  const f = await fixture(2);
  const solve = f.backend.solve;
  f.backend.solve = async (history, previous, signal, round) => {
    if (round === 2) {
      expect(previous).toBeUndefined();
      expect(history[0]?.attempts?.map((a) => a.rating?.score)).toEqual([6, 6]);
    }
    if (round === 3)
      expect(previous).toEqual(history[1]?.candidate ?? undefined);
    return solve(history, previous, signal, round);
  };
  f.backend.rank = async (attempts, history, reassess) => {
    expect(reassess).toBe(false);
    return scoreAll(attempts, history.length === 1 ? 7 : 6);
  };
  expect(await f.run()).toMatchObject({
    status: "accepted",
    rounds: 3,
    accepted_round: 2,
    rating: { score: 7 },
  });
  expect(f.events.filter((event) => event.stage === "scored")).toMatchObject([
    {
      round: 1,
      score: 6,
      revise: true,
      generated: 2,
      reviews: { completeness: 2, behavior: 2, maintainability: 2 },
    },
    { round: 2, score: 7, revise: true },
    { round: 3, score: 6, revise: false },
  ]);
  expect(f.calls.solves).toBe(4);
  expect(f.calls.reviews).toBe(12);
});

test("resumes a failed reassessment with the same evidence and discards a provisional winner", async () => {
  const f = await fixture();
  const judgments: number[] = [];
  f.backend.rank = async (attempts, history, reassess, _signal, round) => {
    judgments.push(round);
    if (!reassess) return scoreAll(attempts, round === 1 ? 8 : 6);
    expect(history).toHaveLength(3);
    expect(history.every((r) => r.reassessment === undefined)).toBeTrue();
    expect(history[2]?.reviews.behavior?.assessment_md).toContain("round 3");
    const decision = scoreAll(attempts, 6);
    if (judgments.length === 5) decision.verifiedCalls = 0;
    return decision;
  };
  await expect(f.run()).rejects.toThrow(/verifiedCalls/);
  expect(f.events.at(-1)).toMatchObject({ round: 2, stage: "reassessing" });
  expect(await f.read()).toMatchObject({
    status: "running",
    accepted_round: 1,
    accepted_patch_id: expect.any(String),
  });
  const result = await f.run();
  expect(result).toEqual({ status: "failed", rounds: 3 });
  expect(f.events.at(-1)).toMatchObject({
    round: 2,
    stage: "reassessed",
    score: 6,
  });
  expect(await f.read()).toMatchObject({
    accepted_round: null,
    accepted_patch_id: null,
    error: null,
  });
  expect(await f.run()).toEqual(result);
  expect(judgments).toEqual([1, 2, 3, 1, 2, 2]);
  expect(f.calls.solves).toBe(3);
  expect(f.calls.reviews).toBe(9);
});

test("a failed reviewer cancels and drains siblings, then resumes only missing reviews", async () => {
  const f = await fixture();
  const started = Promise.withResolvers<void>();
  let drained = false;
  f.backend.review = async (role, _candidate, signal) => {
    if (role === "completeness") return { assessment_md: "Already done" };
    if (role === "behavior") {
      await started.promise;
      throw new Error("Interrupted review");
    }
    const stopped = Promise.withResolvers<void>();
    signal.addEventListener("abort", () => stopped.resolve(), { once: true });
    started.resolve();
    await stopped.promise;
    await f.read();
    drained = true;
    signal.throwIfAborted();
    throw new Error("Expected cancellation");
  };
  await expect(f.run()).rejects.toThrow("Interrupted review");
  expect(drained).toBeTrue();
  const partial = {
    stage: "reviewing",
    generated: 1,
    reviews: { completeness: 1, behavior: 0, maintainability: 0 },
  };
  expect(f.events.at(-1)).toMatchObject(partial);
  f.events.length = 0;
  const resumed: string[] = [];
  f.backend.review = async (role) => {
    resumed.push(role);
    return { assessment_md: "Reviewed" };
  };
  expect(await f.run()).toMatchObject({ status: "accepted", rounds: 1 });
  expect(f.events[0]).toMatchObject({ ...partial, resumed: true });
  expect(resumed.sort()).toEqual(["behavior", "maintainability"]);
  expect(f.calls.solves).toBe(1);
});

test("replaying a checkpoint verifies identity, patch content, retained output and judge evidence", async () => {
  const f = await fixture();
  await f.run();
  const original = await f.read();
  f.input.fingerprint = "different";
  await expect(f.run()).rejects.toThrow(/runtime config differs/);
  f.input.fingerprint = original.fingerprint;
  for (const corrupt of [
    (s: RunState) => {
      s.accepted_patch_id = s.accepted_patch_id === "0000" ? "ffff" : "0000";
    },
    (s: RunState) => {
      s.rounds[0]!.attempts[0]!.candidate!.output.patch = "changed";
    },
    (s: RunState) => {
      delete s.rounds[0]!.aggregator_container_calls;
    },
    (s: RunState) => {
      delete s.rounds[0]!.attempts[0]!.reviews.behavior;
    },
    (s: RunState) => {
      s.rounds[0]!.attempts[0]!.rating!.score = 6;
    },
  ]) {
    const state = structuredClone(original);
    corrupt(state);
    await f.write(state);
    await expect(f.run()).rejects.toThrow();
    expect(await f.read()).toEqual(state);
  }
  expect(f.calls).toEqual({ solves: 1, reviews: 3, judges: 1 });
});

test("the judge cannot skip a candidate, supply its own evidence or decline a qualifying score", async () => {
  const f = await fixture(2, 1);
  f.backend.rank = async (attempts) => {
    const decision = scoreAll(attempts, 7);
    expect(judgmentSchema.safeParse(decision).success).toBeFalse();
    expect(() =>
      validateDecision({ ...decision, selected_patch_id: null }, attempts),
    ).toThrow(/qualifying/);
    expect(() =>
      validateDecision(scoreAll(attempts.slice(1), 7), attempts),
    ).toThrow(/exactly/);
    return decision;
  };
  expect(await f.run()).toMatchObject({
    status: "accepted",
    rating: { score: 7 },
  });
});

test.each([1, 2])(
  "legacy v3 replay checks retained copies before upgrading %i candidates",
  async (candidates) => {
    const f = await fixture(candidates, 1);
    const result = await f.run();
    if (result.status !== "accepted") throw new Error("expected winner");
    const saved = await f.read();
    const { attempts, ...decision } = saved.rounds[0]!;
    const selected = attempts.find(
      (a) => a.candidate?.patch_id === result.candidate.patch_id,
    )!;
    const legacy = {
      version: 3,
      fingerprint: saved.fingerprint,
      status: saved.status,
      accepted_round: 1,
      error: null,
      output: structuredClone(result.candidate.output),
      rounds: [
        {
          ...decision,
          candidate: structuredClone(selected.candidate),
          reviews: structuredClone(selected.reviews),
          aggregate: structuredClone(selected.rating),
          ...(candidates === 1
            ? {}
            : { attempts, selected_slot: selected.slot }),
        },
      ],
    };
    await f.write(legacy);
    expect(await f.run()).toEqual(result);
    expect(f.calls.judges).toBe(1);
    for (const corrupt of [
      () => {
        legacy.output.pr_desc_md = "tampered";
      },
      () => {
        legacy.rounds[0]!.candidate!.output.patch = "tampered";
      },
      () => {
        legacy.rounds[0]!.aggregate!.score = 5;
      },
      () => {
        legacy.rounds[0]!.reviews.behavior!.assessment_md = "tampered";
      },
    ].slice(0, candidates === 1 ? 3 : 4)) {
      const original = structuredClone(legacy);
      corrupt();
      await f.write(legacy);
      await expect(f.run()).rejects.toThrow();
      Object.assign(legacy, original);
    }
    await f.write({ ...legacy, status: "running" });
    expect(await f.run()).toEqual(result);
    expect((await f.read()).version).toBe(4);
    expect(f.calls.judges).toBe(1);
  },
);
