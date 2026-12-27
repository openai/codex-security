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
import { flow } from "../src/multi-pass/prompts.js";
import { useTestDirectory } from "./support/temporary-directories.js";

const temporaryDirectory = useTestDirectory(afterEach, "patch controller ");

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
    selected_patch_id: score >= 7 ? (ids[0] ?? null) : null,
    justification: "Reviewed the proposed changes.",
    verifiedCalls: 1,
  };
}

async function fixture(
  candidates?: number,
  maxRounds = 3,
  policy: Pick<
    Parameters<typeof runController>[0],
    "routes" | "reviewers" | "allowNoPatch"
  > = {},
) {
  const checkpoint = await temporaryDirectory();
  const path = join(checkpoint, "state.json");
  const events: MultiPassProgress[] = [];
  const input = {
    ...policy,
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

test.each([undefined, 2])(
  "separate findings survive refinement and resume without reaching the solver (%s candidates)",
  async (count) => {
    const f = await fixture(count, 2);
    const lead = {
      location: "a.c:write",
      title: "Header overflow",
      evidence: "Present on base",
    };
    const later = { ...lead, title: "Checksum overflow" };
    f.backend.review = async () => ({
      assessment_md: "Checked the original defect.",
      additional_findings: [lead],
    });
    const solve = f.backend.solve;
    f.backend.solve = async (history, ...args) => {
      expect(JSON.stringify(history)).not.toContain(lead.title);
      if (history.length)
        expect(JSON.stringify(history)).toContain(
          "Checked the original defect.",
        );
      return solve(history, ...args);
    };
    f.backend.rank = async (attempts, history, reassess, _signal, round) => {
      for (const attempt of attempts)
        expect(attempt.reviews.behavior.additional_findings).toEqual([lead]);
      if (history.length) expect(JSON.stringify(history)).toContain(lead.title);
      const latest = { ...lead, evidence: "Reproduced on base" };
      return {
        ...scoreAll(attempts, count && round === 2 ? 9 : 6),
        additional_findings: reassess
          ? [later]
          : round === 1
            ? [lead]
            : [latest],
      };
    };
    const result = await f.run();
    expect(result.status).toBe("accepted");
    expect(result.additional_findings).toEqual([
      { ...lead, evidence: "Reproduced on base" },
      ...(count ? [] : [later]),
    ]);
    expect(await f.run()).toEqual(result);
  },
);

const existingFix = {
  summary: "The parser already enforces the limit.",
  checks: [{ command: "cat parser", result: "Limit enforced" }],
  limitations: [],
  verifiedCalls: 1,
};

test.each([6, 9])(
  "a mixed round scores only the real patch (%i/10) and preserves the dissenting report",
  async (score) => {
    const f = await fixture(2, 1, { allowNoPatch: true });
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
      return { ...scoreAll(attempts, score), nothing_to_patch: false };
    };
    const result = await f.run();
    expect(result).toMatchObject({
      status: "accepted",
      rating: { score },
      candidate: { output: { patch: "fix second path" } },
    });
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
  const f = await fixture(1, 3, { allowNoPatch: true });
  f.backend.rank = async (attempts) => scoreAll(attempts, 8);
  f.backend.solve = async (_history, previous) =>
    previous ? { already_fixed: existingFix } : proposal("new limit");
  await expect(f.run()).rejects.toThrow(/initial solvers/);
  expect((await f.read()).status).toBe("running");
});

test("an existing fix needs an explicit parallel run and opt-in", async () => {
  await expect(
    (await fixture(undefined, 1, { allowNoPatch: true })).run(),
  ).rejects.toThrow(/parallel first round/);
  for (const n of [undefined, 1, 2]) {
    const f = await fixture(n);
    f.backend.solve = async () => ({ already_fixed: existingFix });
    await expect(f.run()).rejects.toThrow(/initial solvers/);
    expect(f.calls.judges).toBe(0);
  }
});

test("one explicit solver restarts from base on rejection without reassessment", async () => {
  const f = await fixture(1, 2);
  f.backend.solve = async (history, previous) => {
    expect(previous).toBeUndefined();
    if (history.length) {
      expect(history[0]?.candidate).toBeNull();
      expect(history[0]?.attempts).toHaveLength(1);
    }
    return proposal("fix " + history.length);
  };
  f.backend.rank = async (attempts, _history, reassess, _signal, round) => {
    expect(reassess).toBe(false);
    return scoreAll(attempts, round === 1 ? 6 : 8);
  };
  expect(await f.run()).toMatchObject({
    status: "accepted",
    accepted_round: 2,
  });
});

test("no-patch judgments require reports and a verdict on exactly the submitted patches", () => {
  const empty = scoreAll([], 0);
  const confirmed = { ...empty, nothing_to_patch: true };
  expect(() => validateDecision(empty, [], true)).toThrow(/judge verdict/);
  expect(() => validateDecision(confirmed, [])).toThrow(/judge verdict/);
  expect(() =>
    validateDecision({ ...confirmed, selected_patch_id: "abcd" }, [], true),
  ).toThrow();
  expect(() =>
    validateDecision({ ...confirmed, verifiedCalls: 0 }, [], true),
  ).toThrow();
  expect(() =>
    validateDecision(
      { ...confirmed, ratings: { abcd: { score: 1, feedback: "invalid" } } },
      [],
      true,
    ),
  ).toThrow(/exactly/);
});

test("the judge can decline unanimous reports and restart without allowing another abstention", async () => {
  const f = await fixture(2, 2, { allowNoPatch: true });
  f.backend.solve = async (history, previous, _signal, round, allowNoPatch) => {
    expect(previous).toBeUndefined();
    expect(allowNoPatch).toBe(round === 1);
    if (!history.length) return { already_fixed: existingFix };
    expect(history[0]).toMatchObject({
      no_patch_needed: false,
      candidate: null,
      aggregate: null,
      aggregator_justification: "Check the other entry point.",
    });
    return proposal("other entry point");
  };
  f.backend.rank = async (
    attempts,
    _history,
    _reassess,
    _signal,
    round,
    reports,
  ) => {
    if (round === 1) {
      expect(attempts).toEqual([]);
      expect(reports).toHaveLength(2);
      return {
        ...scoreAll(attempts, 0),
        nothing_to_patch: false,
        justification: "Check the other entry point.",
      };
    }
    expect(reports).toEqual([]);
    return scoreAll(attempts, 9);
  };
  const result = await f.run();
  expect(result).toMatchObject({ status: "accepted", accepted_round: 2 });
  expect(await f.run()).toEqual(result);
});

test("the judge may confirm dissenting evidence only if no submitted patch qualifies", async () => {
  const f = await fixture(2, 3, { allowNoPatch: true });
  f.backend.solve = async () =>
    ++f.calls.solves === 1
      ? { already_fixed: existingFix }
      : proposal("unnecessary");
  let score = 9;
  f.backend.rank = async (attempts) => ({
    ...scoreAll(attempts, score),
    nothing_to_patch: true,
  });
  await expect(f.run()).rejects.toThrow(/selected patch/);
  score = 5;
  const result = await f.run();
  expect(result.status).toBe("already_fixed");
  expect(await f.run()).toEqual(result);
  expect(f.calls).toMatchObject({ solves: 2, reviews: 3 });
});

test("a resumed already_fixed round requires complete evidence and independent judgment", async () => {
  const f = await fixture(2, 3, { allowNoPatch: true });
  f.backend.rank = async (attempts) => {
    f.calls.judges++;
    return { ...scoreAll(attempts, 0), nothing_to_patch: true };
  };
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
      summary: "Reviewed the proposed changes.",
      checks: [...existingFix.checks, ...second.checks],
      limitations: second.limitations,
    },
  });
  const state = await f.read();
  expect(await f.run()).toEqual(result);
  const round = state.rounds[0]!;
  expect(round.no_patch_needed).toBe(true);
  for (const change of [
    { no_patch_needed: undefined },
    { no_patch_needed: false },
    { aggregator_container_calls: undefined },
    { selected_patch_id: "cafe" },
  ]) {
    await f.write({ ...state, rounds: [{ ...round, ...change }] });
    await expect(f.run()).rejects.toThrow();
  }
  const attempt = round.attempts[1]!;
  expect(attempt.already_fixed).toEqual(second);
  delete attempt.already_fixed;
  await f.write(state);
  await expect(f.run()).rejects.toThrow(/checkpoint/);
  state.status = "running";
  delete round.aggregator_container_calls;
  delete round.aggregator_justification;
  delete round.no_patch_needed;
  delete round.selected_patch_id;
  await f.write(state);
  expect(await f.run()).toEqual(result);
  expect(f.calls).toEqual({ solves: 3, reviews: 0, judges: 2 });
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
    return solve(history, previous, signal, round, false);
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

test("selection includes rejected patches and breaks ties by round then ID", async () => {
  const f = await fixture(3, 2);
  f.backend.rank = async (attempts) => {
    const decision = scoreAll(attempts, 6);
    if (attempts.length > 1)
      decision.ratings[attempts[0]!.candidate.patch_id]!.score = 5;
    return decision;
  };
  const result = await f.run();
  const [first] = (await f.read()).rounds;
  const ids = first!.attempts
    .slice(1)
    .map((a) => a.candidate!.patch_id)
    .sort();
  expect(result).toMatchObject({
    status: "accepted",
    accepted_round: 1,
    candidate: { patch_id: ids[0] },
  });
});

test("concurrent runs keep distinct rejection routes for progress and replay", async () => {
  const stop = await fixture(1, 3, {
    routes: { ...flow.graph.serial, on_rejected: "select" },
  });
  const refine = await fixture();
  for (const f of [stop, refine])
    f.backend.rank = async (attempts) => scoreAll(attempts, 6);
  const results = await Promise.all([stop.run(), refine.run()]);
  expect(results).toMatchObject([
    { status: "accepted", rounds: 1, rating: { score: 6 } },
    { status: "accepted", rounds: 3, rating: { score: 6 } },
  ]);
  expect(stop.events.at(-1)).toMatchObject({ stage: "scored", revise: false });
  expect(refine.events.find((e) => e.stage === "scored")?.revise).toBe(true);
  expect(await Promise.all([stop.run(), refine.run()])).toEqual(results);
  expect([stop.calls.solves, refine.calls.solves]).toEqual([1, 3]);
});

test("reviewer order controls dispatch, progress and judge input regardless of completion order", async () => {
  const reviewers = [...flow.reviewers].reverse();
  const f = await fixture(1, 1, { reviewers });
  const started: string[] = [];
  const finished: string[] = [];
  const barrier = Promise.withResolvers<void>();
  f.backend.review = async (role) => {
    started.push(role);
    if (role === reviewers[0]) await barrier.promise;
    if (role === reviewers.at(-1)) barrier.resolve();
    finished.push(role);
    return { assessment_md: role };
  };
  f.backend.rank = async (attempts) => {
    expect(Object.keys(attempts[0]!.reviews)).toEqual(reviewers);
    return scoreAll(attempts, 9);
  };
  const result = await f.run();
  expect(await f.run()).toEqual(result);
  expect(started).toEqual(reviewers);
  expect(finished).not.toEqual(started);
  expect(f.events.some((e) => e.resumed)).toBe(true);
  for (const event of f.events)
    expect(Object.keys(event.reviews)).toEqual(reviewers);
});

test("a mixed parallel rejection restarts and retains the parallel policy after interruption", async () => {
  const f = await fixture(2, 3, { allowNoPatch: true });
  const prior: string[] = [];
  let solves = 0,
    judgments = 0;
  f.backend.solve = async (_history, previous) => {
    if (previous) prior.push(previous.output.patch);
    return ++solves === 1
      ? { already_fixed: existingFix }
      : proposal("patch " + solves);
  };
  f.backend.rank = async (attempts, _history, reassess, _signal, round) => {
    expect(reassess).toBe(false);
    if (++judgments === 2) throw new Error("interrupt second judgment");
    return {
      ...scoreAll(attempts, round === 2 ? 7 : 6),
      ...(round === 1 ? { nothing_to_patch: false } : {}),
    };
  };
  await expect(f.run()).rejects.toThrow("interrupt second judgment");
  const result = await f.run();
  expect(result).toMatchObject({
    status: "accepted",
    accepted_round: 2,
    rounds: 3,
  });
  expect(await f.run()).toEqual(result);
  expect(prior).toEqual(["patch 3"]);
  expect({ solves, judgments }).toEqual({ solves: 4, judgments: 4 });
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
    const decision = scoreAll(attempts, round === 1 ? 5 : 6);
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
  expect(result).toMatchObject({
    status: "accepted",
    rounds: 3,
    accepted_round: 2,
    rating: { score: 6 },
  });
  expect(f.events.at(-1)).toMatchObject({
    round: 2,
    stage: "reassessed",
    score: 6,
  });
  expect(await f.read()).toMatchObject({
    accepted_round: 2,
    accepted_patch_id: expect.any(String),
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
