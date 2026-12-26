import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, test, mock, onTestFinished } from "bun:test";
import Ajv2020 from "ajv/dist/2020.js";
import type { Finding } from "../src/models.js";
import type {
  FindingNeighborhood,
  FindingSourceSnapshot,
} from "../src/finding-store.js";
import type { CodexReview } from "../src/deduplication/codex-review.js";
import {
  contradictionFreeSubgroups,
  FindingDeduplicator,
} from "../src/deduplication/deduplication.js";
import {
  CodexDeduplicationReviewer,
  CodexGroupingReviewer,
} from "../src/deduplication/deduplication-reviewer.js";
import { DeduplicationReviewError } from "../src/errors.js";
import { deduplicateScanDirectory } from "../src/index.js";
import {
  deduplicateScanDirectoryInternal,
  deduplicateScanInternal,
} from "../src/deduplication/scan.js";
import { legacyFindings } from "./plugin-root.js";
import { workflowFixture } from "./support/workflow-fixture.js";
import { rejecting } from "./support/errors.js";
import { writePublicationFindings } from "./support/sealed-scan.js";

const document = await legacyFindings();
function entry(index: number): Finding {
  return {
    ...structuredClone(document.findings[0]!),
    findingId: `csf_${index.toString(16).padStart(24, "0")}`,
    occurrenceId: `occ_${index.toString(16).padStart(24, "0")}`,
    title: `Synthetic finding ${index}`,
    extensions: {
      originalEvidence: {
        text: `Complete report ${index}`,
        repository: `synthetic-${index}`,
      },
    },
  };
}
function candidates(findings: Finding[], neighbors = findings) {
  return {
    potentialDuplicates: async (id: string) => ({
      finding: findings.find((finding) => finding.findingId === id)!,
      potentialDuplicates: neighbors.filter(
        (finding) => finding.findingId !== id,
      ),
    }),
  };
}

const recommend = {
  decision: "SAME",
  rationale: "One correction covers both paths.",
} as const;
const distinct = {
  decision: "DISTINCT",
  rationale: "Independent controls.",
} as const;
function merge(finding: Finding) {
  return {
    ...recommend,
    canonicalFindingId: finding.findingId,
    mergedFinding: finding,
  };
}

function ids(findings: readonly Pick<Finding, "findingId">[]) {
  return findings.map((finding) => finding.findingId);
}
function screening(
  findings: readonly Pick<Finding, "findingId">[],
  nominate: (a: string, b: string) => boolean = () => true,
) {
  const [anchor, ...neighbors] = ids(findings);
  const decisions = neighbors.map((neighbor, index) => [
    `pair-${index + 1}`,
    nominate(anchor!, neighbor) ? recommend : distinct,
  ]);
  // Slot names bind decisions to neighbors even when a model reverses the keys.
  return { decisions: Object.fromEntries(decisions.reverse()) };
}
function named(id: string, level: Finding["severity"]["level"] = "high") {
  const finding = entry(1);
  finding.findingId = id;
  finding.severity.level = level;
  return finding;
}
function refusal(stage: "screening" | "pair-review") {
  return new DeduplicationReviewError({
    stage,
    model: "synthetic-model",
    category: "refusal",
    attempts: 1,
    reason: "Review refused.",
  });
}

const tick = () => new Promise<void>((resolve) => setImmediate(resolve));

function scheduledReviews() {
  const anchors = [named("a"), named("b"), named("c")];
  const neighbors = [named("x"), named("y")];
  const active = new Map<string, PromiseWithResolvers<void>>();
  const starts: string[] = [];
  let draining = false;
  async function hold(key: string) {
    starts.push(key);
    if (draining) return;
    const gate = Promise.withResolvers<void>();
    active.set(key, gate);
    try {
      await gate.promise;
    } finally {
      active.delete(key);
    }
  }
  const controller = new AbortController();
  const done = new FindingDeduplicator(
    candidates(anchors, neighbors),
    {
      async screen(findings) {
        await hold(`screen:${findings[0]!.findingId}`);
        return screening(findings);
      },
      async reviewPair(findings) {
        await hold(`pair:${ids(findings).join("")}`);
        return recommend;
      },
    },
    controller.signal,
    2,
  ).run(ids(anchors));
  function drain() {
    draining = true;
    for (const gate of active.values()) gate.resolve();
  }
  onTestFinished(async () => {
    drain();
    await done.catch(() => undefined);
  });
  return { active, starts, controller, done, drain };
}

test("screening and verification share two slots and give ready pairs priority", async () => {
  const { active, starts, done, drain } = scheduledReviews();
  await tick();
  expect(starts).toEqual(["screen:a", "screen:b"]);
  active.get("screen:b")!.resolve();
  await tick();
  expect([...active.keys()]).toEqual(["screen:a", "pair:bx"]);
  active.get("screen:a")!.resolve();
  await tick();
  expect([...active.keys()]).toEqual(["pair:bx", "pair:by"]);
  active.get("pair:by")!.resolve();
  await tick();
  expect([...active.keys()]).toEqual(["pair:bx", "pair:ax"]);
  drain();
  expect((await done).duplicateGroups).toEqual([["a", "b", "c", "x", "y"]]);
  expect(starts).toHaveLength(9);
});

test.each(["screen:a", "pair:bx", "cancel"])(
  "%s drains active reviews without starting either pending queue",
  async (fault) => {
    const { active, starts, controller, done, drain } = scheduledReviews();
    const failure = new Error("Synthetic mixed-stage failure");
    const rejected = mock((error: unknown) => error);
    const settled = done.catch(rejected);
    await tick();
    active.get("screen:b")!.resolve();
    await tick();
    expect([...active.keys()]).toEqual(["screen:a", "pair:bx"]);
    if (fault === "cancel") controller.abort(failure);
    else active.get(fault)!.reject(failure);
    await tick();
    expect(rejected).not.toHaveBeenCalled();
    drain();
    expect(await settled).toBe(failure);
    expect(starts).toEqual(["screen:a", "screen:b", "pair:bx"]);
  },
);

for (const [first, last] of [
  ["a", "b"],
  ["b", "a"],
] as const) {
  test.each(["none", "a", "b", "pair review"])(
    `reciprocal screenings finish ${first} then ${last} with veto from %s`,
    async (veto) => {
      const release = Promise.withResolvers<void>();
      const calls: string[] = [];
      const done = new FindingDeduplicator(
        candidates([named("a"), named("b")]),
        {
          async screen(findings) {
            const anchor = findings[0]!.findingId;
            if (anchor === last) await release.promise;
            calls.push(`screen:${anchor}`);
            return screening(findings, () => anchor !== veto);
          },
          async reviewPair(findings) {
            calls.push(`pair:${ids(findings).join(",")}`);
            return veto === "pair review" ? distinct : recommend;
          },
        },
      ).run(["a", "b"]);
      await tick();
      release.resolve();
      const result = await done;
      const screenings = [`screen:${first}`, `screen:${last}`];
      expect(calls).toEqual(
        veto === "a" || veto === "b" ? screenings : [...screenings, "pair:b,a"],
      );
      expect(result).toEqual({
        deduplicationStatus: "completed",
        uniqueFindingIds: veto === "none" ? ["a"] : ["a", "b"],
        duplicateGroups: veto === "none" ? [["a", "b"]] : [],
      });
    },
  );
}

const findingsUrl = "http://synthetic.test/api/";
test("cancellation and invalid concurrency stop before artifact or history lookup", async () => {
  const signal = AbortSignal.abort("synthetic cancellation");
  const runWorkbench = mock(rejecting("Unexpected history lookup"));
  await expect(
    deduplicateScanInternal(
      "scan-id",
      { findingsUrl, signal },
      { runWorkbench },
    ),
  ).rejects.toBe(signal.reason);
  expect(runWorkbench).not.toHaveBeenCalled();
  const message = "concurrency must be a positive safe integer";
  for (const concurrency of [0, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
    await expect(
      deduplicateScanInternal("unknown", { findingsUrl, concurrency }),
    ).rejects.toThrow(message);
  }
  await expect(
    deduplicateScanDirectory("unused", {
      findingsUrl,
      repository: "unused",
      concurrency: 0,
    }),
  ).rejects.toThrow(message);
});

test("only selected anchors are screened, including one selected twice and an isolated finding", async () => {
  const connected = [named("a"), named("b"), named("c", "critical")];
  const alone = named("d");
  const screen = mock(async (values: readonly Finding[]) => screening(values));
  const service = new FindingDeduplicator(
    {
      // A service can include the requested finding in its search results.
      potentialDuplicates: async (id: string) => ({
        finding: id === "d" ? alone : connected[1]!,
        potentialDuplicates: id === "d" ? [alone] : connected,
      }),
    },
    { screen, reviewPair: async () => recommend },
  );
  expect(await service.run(["b", "b", "d"])).toEqual({
    uniqueFindingIds: ["c", "d"],
    duplicateGroups: [["c", "a", "b"]],
    deduplicationStatus: "completed",
  });
  expect(screen.mock.calls.map(([values]) => ids(values))).toEqual([
    ["b", "a", "c"],
  ]);
});

function pairName(a: string, b: string) {
  return [a, b].sort().join("");
}

test("repeated IDs retain their last index for grouping ties", () => {
  expect(
    contradictionFreeSubgroups(
      ["a", "b", "a", "c", "d"],
      [
        ["a", "d"],
        ["b", "c"],
        ["b", "d"],
      ],
      [["a", "c"]],
    ),
  ).toEqual([["b", "c", "d"]]);
});

test("checks every tied neighbor of the earliest winning group", () => {
  expect(
    contradictionFreeSubgroups(
      ["a", "b", "c", "d"],
      [
        ["a", "c"],
        ["a", "b"],
        ["c", "d"],
      ],
      [["b", "d"]],
    ),
  ).toEqual([["a", "b", "c"]]);
});

test("prefers a well-supported triangle over a conflicting single edge", () => {
  expect(
    contradictionFreeSubgroups(
      ["a", "b", "c", "d"],
      [
        ["a", "b"],
        ["a", "c"],
        ["a", "d"],
        ["c", "d"],
      ],
      [
        ["b", "c"],
        ["b", "d"],
      ],
    ),
  ).toEqual([["a", "c", "d"]]);
});

test("screening and pair review veto conflicting links in independent groups, breaking ties by discovery order", async () => {
  // x and b both match z. The screening veto for b-x leaves z with x, discovered first.
  // a and e both match d. The pair verdict for a-e leaves d with a.
  const values = [
    named("z"),
    named("x", "critical"),
    named("b", "critical"),
    named("d"),
    named("a"),
    named("e"),
  ];
  const nominated = ["xz", "bz", "ad", "de", "ae"];
  const reviews: string[] = [];
  const result = await new FindingDeduplicator(candidates(values), {
    screen: async (values) =>
      screening(values, (a, b) => nominated.includes(pairName(a, b))),
    reviewPair: async (values) => {
      const pair = ids(values).sort().join("");
      reviews.push(pair);
      return pair === "ae" ? distinct : recommend;
    },
  }).run(["z", "d", "b", "a"]);
  expect(reviews.sort()).toEqual(nominated.toSorted());
  expect(result).toMatchObject({
    uniqueFindingIds: ["x", "a", "b"],
    duplicateGroups: [
      ["x", "z"],
      ["a", "d"],
    ],
  });
});

test("sparse support bounds neighbor checks when most pairs conflict", () => {
  const ids = Array.from({ length: 32 }, (_, i) => String(i));
  const same: [string, string][] = [];
  const distinct: [string, string][] = [];
  for (const [i, left] of ids.entries()) {
    for (let j = i + 1; j < ids.length; j++) {
      (j === i + 1 ? same : distinct).push([left, ids[j]!]);
    }
  }
  const metrics = { candidateEvaluations: 0, conflictNeighborChecks: 0 };
  const groups = contradictionFreeSubgroups(
    ids,
    same,
    distinct,
    undefined,
    metrics,
  );
  // Adjacent links form a chain. Each endpoint has at most two supporters.
  expect(groups).toEqual(
    Array.from({ length: ids.length / 2 }, (_, i) =>
      ids.slice(i * 2, i * 2 + 2),
    ),
  );
  expect(metrics.conflictNeighborChecks).toBeLessThanOrEqual(
    4 * metrics.candidateEvaluations,
  );
});

test("scales contradiction grouping with conflict neighbors instead of all clusters", () => {
  const count = 200;
  const ids = Array.from(
    { length: count },
    (_value, index) => `finding-${index}`,
  );
  const samePairs: [string, string][] = [];
  for (let left = 0; left < count; left++) {
    for (let right = left + 1; right < Math.min(count, left + 51); right++)
      samePairs.push([ids[left]!, ids[right]!]);
  }
  const metrics = { candidateEvaluations: 0, conflictNeighborChecks: 0 };
  const groups = contradictionFreeSubgroups(
    ids,
    samePairs,
    [[ids[0]!, ids[count - 1]!]],
    undefined,
    metrics,
  );
  expect(groups).toEqual([ids.slice(0, -1)]);
  expect(metrics.candidateEvaluations).toBeLessThan(5 * samePairs.length);
  expect(metrics.conflictNeighborChecks).toBeLessThan(
    metrics.candidateEvaluations * 3,
  );
});

test.each(["screening", "pair-review"] as const)(
  "a %s refusal separates the refused findings while other reviews continue",
  async (stage) => {
    const values = [named("a"), named("b"), named("c")];
    const pairs: string[] = [];
    const screened = stage === "screening";
    const result = await new FindingDeduplicator(candidates(values), {
      async screen(findings) {
        if (screened && findings[0]!.findingId === "a") throw refusal(stage);
        return screening(findings);
      },
      async reviewPair(findings) {
        const pair = ids(findings).sort().join("");
        pairs.push(pair);
        if (pair === "ac") throw refusal(stage);
        return recommend;
      },
    }).run(ids(values));
    expect(result).toEqual({
      deduplicationStatus: "completed_with_refusals",
      uniqueFindingIds: screened ? ["a", "b"] : ["a", "c"],
      duplicateGroups: screened ? [["b", "c"]] : [["a", "b"]],
      refusals: [
        {
          decision: "NO_DECISION",
          stage,
          model: "synthetic-model",
          reason: "Review refused.",
          findingIds: screened ? ["a", "b", "c"] : ["c", "a"],
        },
      ],
    });
    expect(pairs.sort()).toEqual(screened ? ["bc"] : ["ab", "ac", "bc"]);
  },
);

const ajv = new Ajv2020({ strict: false });
function assertContract<T>(
  review: CodexReview<T>,
  valid: unknown,
  invalid: unknown[],
) {
  const schema = ajv.compile(review.schema as object);
  for (const value of invalid) {
    expect(schema(value)).toBe(false);
    expect(() => review.validate(value)).toThrow();
  }
  expect(schema(valid)).toBe(true);
  return review.validate(valid);
}

function promptPayload(prompt: string, firstKey: string) {
  const line = prompt
    .split("\n")
    .find((line) => line.startsWith(`{"${firstKey}":`));
  if (!line) throw new Error(`Missing ${firstKey} in prompt`);
  return JSON.parse(line);
}

test.each(["records", "saved scan"])(
  "%s grouping keeps the more severe original finding",
  async (format) => {
    const low = entry(1);
    const critical = entry(2);
    low.severity.level = "low";
    critical.severity.level = "critical";
    const findings = [low, critical];
    const runner = {
      async run<T>(review: CodexReview<T>) {
        if (review.stage === "screening")
          return review.validate(screening(findings));
        return review.validate(format === "records" ? merge(low) : recommend);
      },
    };
    const reviewer =
      format === "records"
        ? new CodexDeduplicationReviewer(runner)
        : new CodexGroupingReviewer(runner);
    const result = await new FindingDeduplicator(
      candidates(findings),
      reviewer,
    ).run(ids(findings));
    expect(result.uniqueFindingIds).toEqual(ids([critical]));
    expect(result.duplicateGroups).toEqual([ids([critical, low])]);
  },
);

test("saved-scan grouping uses the configured model and accepts recommendations only", async () => {
  const findings = [entry(1), entry(2)];
  const reviewer = new CodexGroupingReviewer(
    {
      async run<T>(review: CodexReview<T>) {
        expect(review).toMatchObject({
          stage: "pair-review",
          model: "synthetic-model",
          effort: "medium",
        });
        expect(promptPayload(review.prompt, "findings").findings).toEqual(
          findings,
        );
        return assertContract(review, recommend, [merge(findings[0]!)]);
      },
    },
    { model: "synthetic-model", model_reasoning_effort: "medium" },
  );
  expect(await reviewer.reviewPair(findings)).toEqual(recommend);
});

test("screening binds recommendations to exact host slots in both the tool schema and submission validator", async () => {
  const findings = [entry(1), entry(2), entry(3)];
  const decisions = { "pair-2": distinct, "pair-1": recommend };
  const reviewer = new CodexDeduplicationReviewer({
    async run<T>(review: CodexReview<T>) {
      expect(review).toMatchObject({
        stage: "screening",
        model: "gpt-5.6-luna",
        effort: "xhigh",
      });
      expect(promptPayload(review.prompt, "findings").findings).toEqual(
        findings,
      );
      expect(() =>
        review.validate({
          decisions: {
            ...decisions,
            "pair-1": { ...recommend, rationale: " " },
          },
        }),
      ).toThrow();
      return assertContract(review, { decisions }, [
        { decisions: { "pair-1": recommend } },
        { decisions: { ...decisions, "pair-3": recommend } },
        {
          decisions: {
            ...decisions,
            "pair-1": { ...recommend, findingIds: ids(findings) },
          },
        },
        { decisions: { ...decisions, "pair-1": merge(findings[0]!) } },
      ]);
    },
  });
  expect(await reviewer.screen(findings)).toEqual({ decisions });
});

test("records pair reviews require a complete merged finding belonging to this pair", async () => {
  const [a, b, linked] = [entry(1), entry(2), entry(3)] as const;
  a.extensions = {
    duplicateOf: {
      id: linked.findingId,
      url: "https://issues.example/duplicate",
    },
  };
  const result = merge(b);
  const reviewer = new CodexDeduplicationReviewer({
    async run<T>(review: CodexReview<T>) {
      expect(review).toMatchObject({
        stage: "pair-review",
        model: "gpt-5.6-sol",
        effort: "high",
      });
      expect(promptPayload(review.prompt, "findings").findings).toEqual([a, b]);
      expect(review.prompt).toContain(
        "Do not fetch those records or expand the pair",
      );
      expect(() => review.validate(merge(linked))).toThrow(
        "must belong to the assigned findings",
      );
      expect(() => review.validate({ ...result, mergedFinding: a })).toThrow(
        "canonical finding's identity",
      );
      expect(() =>
        review.validate({
          ...result,
          mergedFinding: { findingId: b.findingId },
        }),
      ).toThrow("Finding schema");
      for (const valid of [
        distinct,
        { ...distinct, canonicalFindingId: null, mergedFinding: null },
      ]) {
        expect(review.validate(valid) as unknown).toEqual(valid);
      }
      return assertContract(review, result, [
        { ...recommend, mergedFinding: b },
        { ...recommend, canonicalFindingId: b.findingId },
        { ...result, canonicalFindingId: null },
        { ...result, mergedFinding: null },
        { ...result, decision: "DISTINCT" },
      ]);
    },
  });
  expect(await reviewer.reviewPair([a, b])).toEqual(result);
});

type DirectoryArgs = Parameters<typeof deduplicateScanDirectoryInternal>;
function dedupe(
  f: Awaited<ReturnType<typeof workflowFixture>>,
  options: Partial<DirectoryArgs[1]>,
  deps: DirectoryArgs[2],
) {
  return deduplicateScanDirectoryInternal(
    f.scanDir,
    { repository: f.repository, findingsUrl, ...options },
    { environment: { ...f.environment, OPENAI_API_KEY: "synthetic" }, ...deps },
  );
}

test("out-of-order lookups bind each review to the provenance of its own retrieved records", async () => {
  await using fixture = await workflowFixture();
  const scanId = fixture.document.scanId;
  const findings = await writePublicationFindings(fixture.scanDir, scanId, 3);
  const [a, b, c] = findings as [Finding, Finding, Finding];
  const artifacts = () =>
    Promise.all(
      ["findings.json", "scan-manifest.json"].map((name) =>
        readFile(join(fixture.scanDir, name), "utf8"),
      ),
    );
  const before = await artifacts();
  const approved = "target_sha256_example";
  const old = {
    repositoryId: "old",
    revision: "a".repeat(40),
    snapshotDigest: null,
  };
  const current = {
    repositoryId: "new",
    revision: "b".repeat(40),
    snapshotDigest: `codex-security-snapshot/v1:sha256:${"c".repeat(64)}`,
  };
  const latest = {
    ...a,
    title: "Later observation",
    severity: { ...a.severity, level: "critical" as const },
  };
  // B has identical bytes in both results. Its second occurrence has no snapshot or repository.
  const neighborhoods = new Map<string, FindingNeighborhood>([
    [
      a.findingId,
      {
        finding: a,
        potentialDuplicates: [b],
        repositoryIds: { [a.findingId]: ["old"], [b.findingId]: ["old"] },
        sourceSnapshots: { [a.findingId]: old, [b.findingId]: old },
      },
    ],
    [
      b.findingId,
      {
        finding: b,
        potentialDuplicates: [a],
        repositoryIds: { [b.findingId]: [] },
      },
    ],
    [
      c.findingId,
      {
        finding: c,
        potentialDuplicates: [latest],
        repositoryIds: { [a.findingId]: ["new"] },
        sourceSnapshots: { [a.findingId]: current },
      },
    ],
  ]);
  const releaseFirst = Promise.withResolvers<void>();
  const reviews: Record<string, unknown> = {};
  const writes: unknown[] = [];
  const result = await dedupe(
    fixture,
    { allRepositories: true, concurrency: 3 },
    {
      fetch: async (url, options) => {
        if (options.method === "POST") {
          writes.push(JSON.parse(String(options.body)));
          return Response.json({});
        }
        const id = url.pathname.split("/").at(-2)!;
        if (id === a.findingId) await releaseFirst.promise;
        if (id === c.findingId) setImmediate(() => releaseFirst.resolve());
        return Response.json(neighborhoods.get(id));
      },
      reviewRunner: {
        async run<T>(review: CodexReview<T>) {
          const { findings: assigned } = promptPayload(
            review.prompt,
            "findings",
          );
          const context = promptPayload(review.prompt, "approvedRepositoryId");
          expect(context.approvedRepositoryId).toBe(approved);
          const anchor = assigned[0].findingId;
          reviews[`${review.stage}:${anchor}`] = {
            assigned,
            sources: context.findings,
          };
          return review.validate(
            review.stage === "screening"
              ? {
                  decisions: {
                    "pair-1": anchor === c.findingId ? distinct : recommend,
                  },
                }
              : recommend,
          );
        },
      },
    },
  );
  const source = (
    finding: Finding,
    repositoryIds: string[],
    sourceSnapshot?: FindingSourceSnapshot,
  ) => ({
    findingId: finding.findingId,
    repositoryIds,
    ...(sourceSnapshot ? { sourceSnapshot } : {}),
  });
  const latestSource = source(a, ["new"], current);
  expect(reviews).toEqual({
    [`screening:${a.findingId}`]: {
      assigned: [a, b],
      sources: [source(a, ["old"], old), source(b, ["old"], old)],
    },
    [`screening:${b.findingId}`]: {
      assigned: [b, a],
      sources: [source(b, []), source(a, [approved])],
    },
    [`screening:${c.findingId}`]: {
      assigned: [c, latest],
      sources: [source(c, [approved]), latestSource],
    },
    // Last nominating orientation, last input-order body for each ID.
    [`pair-review:${b.findingId}`]: {
      assigned: [b, latest],
      sources: [source(b, []), latestSource],
    },
  });
  const group = [a.findingId, b.findingId];
  expect(result).toEqual({
    scanId,
    deduplicationStatus: "completed",
    duplicateGroups: [group],
    scanRepresentativeFindingIds: [a.findingId, c.findingId],
    uniqueFindingIds: [a.findingId, c.findingId],
  });
  expect(writes).toEqual([{ groups: [group] }]);
  expect(await artifacts()).toEqual(before);
});

test.each([true, false])(
  "missing provenance follows the selected repository scope (allRepositories %j)",
  async (allRepositories) => {
    await using fixture = await workflowFixture();
    const selected = fixture.document.findings[0]!;
    const neighbor = entry(2);
    const targetId = "target_sha256_example";
    const queries: string[] = [];
    const contexts: unknown[] = [];
    const result = await dedupe(
      fixture,
      { allRepositories },
      {
        fetch: async (url, options) => {
          queries.push(
            `${options.method ?? "GET"} ${url.pathname}${url.search}`,
          );
          return Response.json({
            finding: selected,
            potentialDuplicates: [neighbor],
          });
        },
        reviewRunner: {
          async run<T>(review: CodexReview<T>) {
            contexts.push(promptPayload(review.prompt, "approvedRepositoryId"));
            return review.validate({ decisions: { "pair-1": distinct } });
          },
        },
      },
    );
    const scope = allRepositories
      ? "allRepositories=true"
      : "repositoryId=target_sha256_example";
    expect(queries).toEqual([
      `GET /api/v1/finding/${selected.findingId}/potential-duplicates?${scope}`,
    ]);
    expect(contexts).toEqual([
      {
        approvedRepositoryId: targetId,
        findings: [
          { findingId: selected.findingId, repositoryIds: [targetId] },
          {
            findingId: neighbor.findingId,
            repositoryIds: allRepositories ? [] : [targetId],
          },
        ],
      },
    ]);
    expect(result.duplicateGroups).toEqual([]);
  },
);

test("a directory rejects a foreign seal before lookup and surfaces errors for the selected scan", async () => {
  await using f = await workflowFixture();
  const fetch = mock(async () => new Response(null, { status: 404 }));
  const select = (expectedScanId: string) =>
    dedupe(f, { expectedScanId }, { fetch });
  await expect(select("scan_other")).rejects.toThrow(
    "do not match selected scan",
  );
  expect(fetch).not.toHaveBeenCalled();
  await expect(select(f.document.scanId)).rejects.toThrow("HTTP 404");
});

test("a failed pair review writes nothing, and retry writes only accepted groups after a refusal", async () => {
  await using f = await workflowFixture();
  const first = f.document.findings[0]!;
  const second = entry(2);
  const third = entry(3);
  const group = ids([first, second]).sort();
  const signal = new AbortController().signal;
  const writes: unknown[] = [];
  let failure: Error = new Error("Missing source revision");
  let status = 409;
  const run = () =>
    dedupe(
      f,
      { signal, concurrency: 1 },
      {
        fetch: async (url, options) => {
          expect(options.signal).toBe(signal);
          if (options.method === "POST") {
            expect(url.pathname).toBe("/api/v1/dedupe-groups");
            writes.push(JSON.parse(String(options.body)));
            return Response.json({}, { status });
          }
          return Response.json({
            finding: first,
            potentialDuplicates: [second, third],
          });
        },
        reviewer: {
          screen: async (values) => screening(values),
          reviewPair: async (values) => {
            if (values[1]!.findingId === third.findingId) throw failure;
            return recommend;
          },
        },
      },
    );
  await expect(run()).rejects.toBe(failure);
  expect(writes).toEqual([]);
  failure = refusal("pair-review");
  await expect(run()).rejects.toThrow(
    "POST /v1/dedupe-groups failed (HTTP 409)",
  );
  status = 201;
  expect(await run()).toMatchObject({
    deduplicationStatus: "completed_with_refusals",
    duplicateGroups: [group],
    refusals: [{ findingIds: ids([first, third]) }],
  });
  expect(writes).toEqual([{ groups: [group] }, { groups: [group] }]);
});
