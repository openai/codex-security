import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { join } from "node:path";
import { after, test } from "node:test";
import type { ScanDraftInput } from "../src/artifact-scan-draft.js";
import type { ScanUnion } from "../src/deep-scan/artifact-validation.js";
import type { CodexWorkerExecutor } from "../src/deep-scan/types.js";
import {
  captureDrafts,
  coordinatorFixture,
  fakeComparison,
  promptContext,
  runCoordinator,
  standardScanDraft,
  temporaryDirectories,
} from "./deep_scan_coordinator_fixture.ts";
import { importSource } from "./import-module.ts";
import {
  workerReceipts,
  workerUsage,
} from "./deep_scan_worker_usage_assertions.ts";

const { recordCodexSecurityWorkerScanDraft } = await importSource(
  "src/artifact-scan-draft.ts",
);
const {
  allocatePublicationIdentities,
  parseScanUnion,
  persistedScanUnion,
  scanUnionToDraft,
} = await importSource("src/deep-scan/artifact-validation.ts");
const { mergeBatch } = await importSource("src/deep-scan/iteration.ts");
after(() => temporaryDirectories.cleanup());

type Finding = ScanDraftInput["findings"][number];
const base = standardScanDraft("fixture", "one", "worker").findings[0]!;
const lookup = {
  ...base,
  codeEvidence: [
    {
      id: "lookup",
      label: "Lookup",
      explanation: "Lookup site",
      path: "fixture.py",
      startLine: 1,
      code: "lookup(id)",
    },
  ],
};
const [read, alias, broad] = [
  "Unchecked lookup",
  "Another caller reaches the lookup",
  "Lookup also lacks a deadline",
].map((title) => ({ ...lookup, title }));

type Report = {
  id: number;
  title: string;
  locations: [string, ...unknown[]][];
  evidence: unknown[];
  validation?: unknown;
  attackPath?: unknown;
};
type Pair = { id: number; left: number; right: number };
type Model = {
  grade?: (rows: Report[]) => unknown;
  review?: (pairs: Pair[]) => unknown[] | Promise<unknown[]>;
  confirm?: (a: string, b: string) => boolean;
};
const same = ({ id }: Pair) => ({
  pair: id,
  decision: "same",
  reason: "One fix",
  leftEvidence: 0,
  rightEvidence: 0,
});
function assignments(...defects: number[][]) {
  return (rows: Report[]) => ({
    uncertain: [],
    defects: defects.map((group, index) => ({
      operation: String(index),
      failure: "missing check",
      path: rows[group[0]].locations[0][0],
      reports: group.map((id) => ({ id, evidence: 0 })),
    })),
  });
}
const all = (rows: Report[]) => assignments(rows.map((r) => r.id))(rows);
const uncertain = (rows: Report[]) => ({
  uncertain: rows.map((r) => r.id),
  defects: [],
});

function compare({
  grade = all,
  review = (pairs) => pairs.map(same),
  confirm = () => true,
}: Model) {
  return async (prompt: string, schema: { properties: object }) => {
    const input = JSON.parse(prompt.split("\n").at(-1)!);
    if ("reviews" in schema.properties)
      return JSON.stringify({ reviews: await review(input.pairs) });
    if ("sources" in schema.properties) {
      type Claim = { id: number; A: Report; B: Report };
      return JSON.stringify({
        sources: input.map(({ id, A, B }: Claim) => ({
          id,
          same: confirm(A.title, B.title),
          survivingPaths: [],
        })),
      });
    }
    return JSON.stringify(grade(input));
  };
}

function empty(): ScanUnion {
  return { scanId: randomUUID(), findings: [] };
}
function restore(checkpoint: unknown): ScanUnion {
  return parseScanUnion(
    JSON.parse(JSON.stringify(persistedScanUnion(checkpoint))),
  );
}
function sourceTitles(result: Pick<ScanUnion, "findings">) {
  return result.findings.map((f) =>
    f.provenance.sourceFindings?.map((s) => s.finding.title),
  );
}

const tooLarge = new Error(
  "Codex ran out of room in the model's context window.",
);
const unavailable = new Error("comparison unavailable");

async function merge(
  result: ScanUnion,
  workers: Record<string, Finding[]>,
  model: Model = {},
): Promise<number[]> {
  const inputs = Object.entries(workers).map(([id, findings]) => ({
    id,
    attempt: 1,
    resultPath: join("/tmp", id, "result.json"),
    result: {
      ...standardScanDraft(result.scanId, undefined, id),
      findings,
      scope: {
        summary: `Review by ${id}`,
        artifactsReviewed: ["common.py", `${id}.py`],
        limitations: ["Static review only", `${id} dependency unavailable`],
      },
    },
  }));
  return mergeBatch(
    result,
    inputs,
    "/tmp",
    fakeComparison(compare(model)),
    (error: unknown) => {
      if (error !== tooLarge && error !== unavailable) throw error;
    },
  );
}

test("the next batch sees committed root locations, and reordered copies of a merged source saturate without another model call", async () => {
  const first = {
    ...base,
    locations: [
      { path: "entry.py", startLine: 2, role: "entrypoint" },
      { path: "fixture.py", startLine: 35, role: "root_control" },
    ],
  };
  const second = {
    ...first,
    title: "Another description of the same query",
    severity: { level: "critical" as const },
    extensions: { observed: { input: "request", operation: "lookup" } },
  };
  const repeat = {
    ...second,
    extensions: { observed: { operation: "lookup", input: "request" } },
  };
  const findings = [first, second, repeat];
  const { fixture, store } = await coordinatorFixture({
    workers: 2,
    maxDiscoveryRuns: 3,
    stopAfterNoNew: 2,
  });
  const { drafts, onComplete } = captureDrafts();
  const prompts: string[][] = [];
  let comparisons = 0;
  const secondWritten = Promise.withResolvers<void>();
  const terminal = await runCoordinator(
    fixture,
    store,
    {
      async run(request) {
        const { workerLabel, previousFindings } = await promptContext(
          request.promptPath,
        );
        const index = Number(workerLabel.split("-")[1]) - 1;
        prompts[index] = previousFindings ?? [];
        if (index === 0) await secondWritten.promise;
        await recordCodexSecurityWorkerScanDraft(
          {
            root: request.workingDirectory,
            repoRoot: fixture.run.targetPath,
            layout: "worker",
            scanId: fixture.run.scanId,
          },
          {
            ...standardScanDraft(fixture.run.scanId, undefined, workerLabel),
            findings: [findings[index]],
          },
        );
        if (index === 1) secondWritten.resolve();
        return {};
      },
      async compareFindings(prompt) {
        comparisons++;
        return JSON.stringify(all(JSON.parse(prompt.split("\n").at(-1)!)));
      },
    },
    { onComplete },
  );
  assert.equal(terminal?.terminalReason, "saturated", terminal?.error);
  assert.deepEqual(prompts, [[], [], [`fixture.py:35 ${first.title}`]]);
  assert.equal(comparisons, 1);
  assert.deepEqual(
    drafts[0].findings.map((f) => f.severity),
    [first.severity],
  );
  assert.deepEqual(
    drafts[0].findings[0].provenance.sourceFindings?.map((s) => [
      s.finding.title,
      s.finding.severity,
    ]),
    findings.map((f) => [f.title, f.severity]),
  );
  assert.ok(Array.isArray(drafts[0].reviewState.reviews));
  assert.equal(drafts[0].reviewState.reviews.length, 3);
});

async function compareBatches(
  batches: Finding[][],
  compareFindings: CodexWorkerExecutor["compareFindings"],
) {
  const { fixture, store } = await coordinatorFixture({
    maxDiscoveryRuns: batches.length,
  });
  const { drafts, onComplete } = captureDrafts();
  let batch = 0;
  const terminal = await runCoordinator(
    fixture,
    store,
    {
      compareFindings,
      async run(request) {
        const { workerLabel } = await promptContext(request.promptPath);
        await recordCodexSecurityWorkerScanDraft(
          {
            root: request.workingDirectory,
            repoRoot: fixture.run.targetPath,
            layout: "worker",
            scanId: fixture.run.scanId,
          },
          {
            ...standardScanDraft(fixture.run.scanId, undefined, workerLabel),
            findings: batches[batch++],
          },
        );
        return {};
      },
    },
    { onComplete },
  );
  assert.equal(terminal?.status, "succeeded", terminal?.error);
  const receipts = await workerReceipts(terminal.workerUsageDirectory!);
  const comparisons = receipts.filter((r) => r.kind === "compare");
  assert.equal(receipts.length, batches.length + comparisons.length);
  return { draft: drafts[0], comparisons, terminal };
}

test("comparison dispatch counts Unicode characters in the full prompt", async () => {
  const limit = 1 << 20;
  async function run(padding: number) {
    const reports = [
      { ...base, remediation: "🌍" + "x".repeat(padding) },
      alias,
    ];
    const sizes: number[] = [];
    const { draft, comparisons } = await compareBatches(
      [reports],
      async (prompt) => {
        sizes.push([...prompt].length);
        return JSON.stringify(all(JSON.parse(prompt.split("\n").at(-1)!)));
      },
    );
    assert.equal(comparisons.length, sizes.length);
    assert.equal(draft.findings.length, sizes.length ? 1 : 2);
    assert.deepEqual(
      draft.findings.flatMap((f) =>
        f.provenance.sourceFindings?.map((s) => s.finding),
      ),
      reports,
    );
    return { sizes, draft };
  }

  // Measure the rendered instructions and JSON so wording changes don't move the boundary.
  const padding = limit - (await run(0)).sizes[0];
  assert.deepEqual((await run(padding - 1)).sizes, [limit - 1]);
  assert.deepEqual((await run(padding)).sizes, [limit]);
  const above = await run(padding + 1);
  assert.deepEqual(above.sizes, []);
  assert.match(above.draft.scope?.limitations?.join(" ") ?? "", /1048576/);
});

test("an oversized retained report still lets a later duplicate end the scan", async () => {
  const large = { ...base, title: "Large", summary: "x".repeat(1 << 20) };
  const sent: string[][] = [];
  const { draft, terminal, comparisons } = await compareBatches(
    [
      [large, read],
      [alias, alias],
    ],
    async (prompt) => {
      const rows: Report[] = JSON.parse(prompt.split("\n").at(-1)!);
      sent.push(rows.map(({ title }) => title));
      return JSON.stringify(all(rows));
    },
  );
  assert.equal(terminal.terminalReason, "saturated");
  assert.deepEqual(sent, [[alias.title, read.title]]);
  assert.equal(comparisons.length, 1);
  assert.deepEqual(sourceTitles(draft), [
    [large.title],
    [read.title, alias.title, alias.title],
  ]);
  const { sourceFindingIds, sourceFindings } = draft.findings[1].provenance;
  assert.deepEqual(
    sourceFindingIds,
    sourceFindings?.map((s) => s.id),
  );
  assert.equal(new Set(sourceFindingIds).size, 3);
});

test("only dispatched comparisons create receipts and rejected reports retain usage", async () => {
  // Three reports exceed the native input limit. Any pair fits in Unicode characters.
  const reports = ["A", "B", "C"].map((title) => ({
    ...base,
    title,
    remediation: (title === "A" ? "🔧" : "x").repeat(350_000),
  }));
  const pairs: string[][] = [];
  const { draft, comparisons } = await compareBatches(
    [reports],
    async (prompt, _cwd, _signal, _schema, telemetry) => {
      const rows: Report[] = JSON.parse(prompt.split("\n").at(-1)!);
      pairs.push(rows.map(({ title }) => title).sort());
      await telemetry?.onUsage?.(workerUsage(1));
      if (pairs.length === 3)
        return JSON.stringify({ uncertain: [77], defects: [] });
      return JSON.stringify(uncertain(rows));
    },
  );
  assert.deepEqual(pairs.sort(), [
    ["A", "B"],
    ["A", "C"],
    ["B", "C"],
  ]);
  assert.equal(draft.findings.length, 3);
  assert.deepEqual(comparisons.map((r) => r.outcome).sort(), [
    "failed",
    "succeeded",
    "succeeded",
  ]);
  assert.ok(comparisons.every((r) => r.usage?.total_tokens === 12));
  assert.match(
    draft.scope?.limitations?.join(" ") ?? "",
    /Invalid Deep Scan report ID/,
  );
});

test("anchors distinguish findings from one worker while allowing other workers to use different names for the same issue", async () => {
  const anchored = (anchor: string) => ({
    ...lookup,
    ruleId: anchor,
    identity: { anchor },
  });
  const result = empty();
  assert.deepEqual(
    await merge(result, {
      first: [anchored("extract.destination"), anchored("delete.plugin")],
      second: [anchored("archive.destination")],
    }),
    [2, 0],
  );
  assert.deepEqual(
    result.findings.map((f) => f.provenance.sourceFindingIds),
    [["first:0", "second:0"], ["first:1"]],
  );
});

test("an unnamed representative cannot absorb distinct named instances", async () => {
  const named = (instance: string) => ({
    ...base,
    identity: { anchor: "query", instance },
  });
  const result = empty();
  assert.deepEqual(
    await merge(result, {
      first: [base],
      second: [named("tenant")],
      third: [named("account")],
    }),
    [1, 0, 1],
  );
});

test("an instance named only in one description distinguishes reports with different anchors", async () => {
  const entries = {
    ...base,
    title: "Iterator entries skipped",
    identity: { anchor: "walk", instance: "non-enumerated-entries" },
  };
  for (const [instance, title, added] of [
    ["packet", "Packet bytes pass through unchanged", 1],
    ["raw-packet", "Raw-packet bytes pass through unchanged", 1],
    ["raw.packet/id", "Leaks raw.packet/id.", 1],
    ["raw-packet", "Input is raw. Packet leaks", 0],
    ["raw-packet", "Draw-packet or raw-packets", 0],
    ["raw.packet/id", "draw.packet/idの後にRAW.PACKET/IDが続く", 1],
    ["raw-packet", "ヘッダーraw-packetがそのまま転送される", 1],
    ["raw-packet", "未经验证的raw-packet被直接转发", 1],
    ["raw-packet", "검증되지 않은 raw-packet이 전달된다", 1],
    ["raw-packet", "未検証のdraw-packetsが転送される", 0],
    ["server", "serverα and βserver share a socket", 0],
    ["s", "Delayed by 500µs", 0],
    ["raw-packet", "raw-packet〇", 0],
  ] as const) {
    const packet = {
      ...base,
      title,
      identity: { anchor: "dispatch", instance },
    };
    assert.deepEqual(
      await merge(empty(), { one: [entries], two: [packet] }),
      [1, added],
      title,
    );
  }
});

const site = (path: string, role = "sink") => ({ path, startLine: 1, role });
const cwes = (...cwe: string[]) => ({ category: "authorization", cwe });
const one = { ...lookup, locations: [site("fixture.py")] };
const two = {
  ...one,
  title: "Also affects export",
  locations: [...one.locations, site("export.py", "impact_sink")],
};
const three = {
  ...two,
  title: "Also affects delete",
  locations: [...two.locations, site("delete.py")],
};
const policy = {
  ...one,
  title: "Additional missing action policy",
  locations: [...one.locations, site("policy.py", "control")],
  taxonomy: cwes("CWE-89", "CWE-862"),
};

for (const [name, left, right] of [
  [
    "a disjoint weakness covering an additional endpoint",
    one,
    { ...two, taxonomy: cwes("CWE-200") },
  ],
  ["an extra sink beyond two common endpoints", two, three],
  ["a separately cited control with an additional weakness", one, policy],
] as const) {
  test(`a shared assignment cannot hide ${name}`, async () => {
    const result = empty();
    await merge(result, { left: [left], right: [right] }, { review: () => [] });
    assert.deepEqual(sourceTitles(result), [[left.title], [right.title]]);
  });
}

test("an attached report with an additional sink vetoes same-fix confirmation", async () => {
  const result = empty();
  await merge(
    result,
    { worker: [one, three, two] },
    { grade: assignments([0, 1, 2], [2]) },
  );
  assert.deepEqual(sourceTitles(result), [
    [one.title, three.title],
    [two.title],
  ]);
});

test("a separately cited control survives a positive same-fix confirmation", async () => {
  const result = empty();
  await merge(
    result,
    { worker: [one, policy] },
    { grade: assignments([0, 1], [1]) },
  );
  assert.deepEqual(sourceTitles(result), [[one.title], [policy.title]]);
});

test("two independent repairs stay distinct from a report needing both, while a disputed alias merges on its own evidence", async () => {
  const right = { ...lookup, title: "Delete requires ownership" };
  const caller = {
    ...alias,
    locations: [...alias.locations, { path: "caller.py", startLine: 18 }],
  };
  const result = empty();
  await merge(
    result,
    { worker: [read, broad, right, caller] },
    {
      grade: assignments([0, 1, 3], [1, 2], [3]),
      review: (pairs) =>
        pairs.filter((p) => p.left === 0 && p.right === 3).map(same),
    },
  );
  assert.deepEqual(sourceTitles(result), [
    [read.title, alias.title],
    [broad.title],
    [right.title],
  ]);
  assert.deepEqual(
    result.findings[0].locations.map((l) => l.path),
    ["fixture.py", "caller.py"],
  );
});

test("missing assignments and a subsequent failed comparison preserve findings and both explanations", async () => {
  const result = empty();
  await merge(
    result,
    { worker: [read, alias, broad] },
    { grade: assignments([0, 1]), review: () => [] },
  );
  const later = { ...base, title: "Separate issue" };
  await merge(
    result,
    { next: [later] },
    {
      grade: () => {
        throw unavailable;
      },
    },
  );
  assert.deepEqual(sourceTitles(result), [
    [read.title, alias.title],
    [broad.title],
    [later.title],
  ]);
  const notes = result.scope?.limitations?.join(" ") ?? "";
  assert.match(notes, /omitted 1 of 3 reports/);
  assert.match(notes, /comparison unavailable/);
});

test("a repair needs its own evidence index and a cited file in each report", async () => {
  const caller = { ...alias, locations: [site("caller.py")] }; // Cites fixture.py through code evidence.
  const independent = {
    ...base,
    title: "Separate caller",
    locations: caller.locations,
  };
  const missing = { ...base, title: "Missing evidence" };
  const result = empty();
  await merge(
    result,
    { worker: [read, caller, independent, missing] },
    {
      grade(rows) {
        const answer = all(rows);
        const citations = answer.defects[0].reports;
        citations[1].evidence = rows[1].evidence.length - 1;
        citations[3].evidence = rows[3].evidence.length;
        return answer;
      },
      review: () => [],
    },
  );
  assert.deepEqual(sourceTitles(result), [
    [read.title, caller.title],
    [independent.title],
    [missing.title],
  ]);
});

test("a retained report cannot borrow a citation from a merged alias", async () => {
  const caller = {
    ...alias,
    locations: [...alias.locations, site("caller.py")],
  };
  const other = {
    ...base,
    title: "Caller needs its own check",
    locations: [site("caller.py")],
  };
  const result = empty();
  await merge(result, { first: [read, caller] });
  await merge(
    result,
    { second: [other] },
    { grade: assignments([1, 0]), review: () => [] },
  );
  assert.deepEqual(sourceTitles(result), [
    [read.title, caller.title],
    [other.title],
  ]);
});

test("the model sees validated attack paths, excludes suggested fixes as evidence, and merging retains both range roles", async () => {
  const first = {
    ...read,
    rootCause: "Lookup skips the tenant check.",
    locations: [
      site("fixture.py", "entrypoint"),
      { path: "db.py", startLine: 1 },
    ],
  };
  const second = {
    ...alias,
    locations: [site("fixture.py", "root_control"), site("db.py", "sink")],
    validation: { summary: "Verified dispatch." },
    attackPath: { steps: ["Dispatch calls the helper."] },
  };
  const result = empty();
  await merge(
    result,
    { worker: [first, second] },
    {
      grade(rows) {
        assert.ok(
          rows[0].evidence.some(
            (row) => Array.isArray(row) && row[1] === first.rootCause,
          ),
        );
        assert.deepEqual(rows[1].validation, second.validation);
        assert.deepEqual(rows[1].attackPath, second.attackPath);
        assert.ok(
          !JSON.stringify(rows[1].evidence).includes(
            String(second.remediation),
          ),
        );
        return all(rows);
      },
    },
  );
  assert.deepEqual(
    result.findings.map((f) => f.locations.map((l) => l.role)),
    [["entrypoint", "sink", "root_control"]],
  );
});

test("an unsupported review cannot link two valid pairs into a transitive merge", async () => {
  const result = empty();
  await merge(
    result,
    { worker: [read, alias, broad] },
    {
      grade: uncertain,
      review: (pairs) =>
        pairs.map((p) => ({
          ...same(p),
          leftEvidence: p.left === 0 && p.right === 2 ? 99 : 0,
        })),
    },
  );
  assert.deepEqual(sourceTitles(result), [
    [read.title, alias.title],
    [broad.title],
  ]);
});

test("repeated observations share comparison inputs but retain every source record", async () => {
  let checks = 0;
  const result = empty();
  await merge(
    result,
    { worker: [read, read, alias] },
    {
      grade(rows) {
        assert.deepEqual(
          rows.map((r) => r.title),
          [read.title, alias.title],
        );
        return uncertain(rows);
      },
      confirm() {
        checks++;
        return true;
      },
    },
  );
  assert.equal(checks, 1);
  assert.deepEqual(sourceTitles(result), [
    [read.title, read.title, alias.title],
  ]);
});

test("a failed review waits for its sibling before rejecting the merge", async () => {
  const failure = new Error("review failed");
  const release = Promise.withResolvers<void>();
  let started = 0;
  let settled = false;
  const batch = merge(
    empty(),
    { first: [read], second: [alias], third: [broad] },
    {
      grade: uncertain,
      async review() {
        if (++started === 1) throw failure;
        await release.promise;
        return [];
      },
    },
  ).finally(() => {
    settled = true;
  });
  const rejected = assert.rejects(batch, (error) => error === failure);
  try {
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal(started, 2);
    assert.equal(settled, false);
  } finally {
    release.resolve();
    await rejected;
  }
});

test("a stale decision from a failed review cannot merge unrelated reports in later batches", async () => {
  const result = empty();
  const reports = Array.from({ length: 9 }, (_, id) => ({
    ...read,
    title: String(id),
  }));
  const sizes: number[] = [];
  let stale: Pair | undefined;
  await merge(
    result,
    { worker: reports },
    {
      grade: uncertain,
      review(pairs) {
        sizes.push(pairs.length);
        if (!stale) {
          stale = pairs[0];
          throw unavailable;
        }
        const valid = pairs.filter(
          ({ left, right }) =>
            (left === 5 && right === 6) || (left === 7 && right === 8),
        );
        return [stale, ...valid].map(same);
      },
    },
  );
  assert.deepEqual(sizes, [16, 16, 4]);
  assert.deepEqual(sourceTitles(result), [
    ["0"],
    ["1"],
    ["2"],
    ["3"],
    ["4"],
    ["5", "6"],
    ["7", "8"],
  ]);
  assert.match(
    result.scope?.limitations?.join(" ") ?? "",
    /comparison unavailable/,
  );
});

test("a report too large for even pairwise comparison cannot block later merges", async () => {
  const result = empty();
  await merge(
    result,
    { worker: [broad, read, alias] },
    {
      grade(rows) {
        if (rows.some((r) => r.title === broad.title)) throw tooLarge;
        return all(rows);
      },
      review: () => [],
    },
  );
  assert.deepEqual(sourceTitles(result), [
    [broad.title],
    [read.title, alias.title],
  ]);
  assert.match(result.scope?.limitations?.join(" ") ?? "", /context window/);
});

test("a failed smaller assignment keeps earlier matches and explains the interrupted retry", async () => {
  const result = empty();
  await merge(
    result,
    { worker: [read, alias, broad] },
    {
      grade(rows) {
        if (rows.length === 3 && rows[0].title === read.title) throw tooLarge;
        if (rows[0].title === broad.title) throw unavailable;
        return all(rows);
      },
      review: () => [],
    },
  );
  assert.deepEqual(sourceTitles(result), [
    [read.title, alias.title],
    [broad.title],
  ]);
  assert.match(
    result.scope?.limitations?.join(" ") ?? "",
    /Smaller comparisons stopped: comparison unavailable/,
  );
});

async function mergedCheckpoint() {
  const result = empty();
  assert.deepEqual(
    await merge(
      result,
      { w1: [read], w2: [alias] },
      { grade: assignments([0, 1], [1]) },
    ),
    [1, 0],
  );
  return restore(result);
}

test("resume compares the original repairs and preserves merged coverage while stripping internal groups on publication", async () => {
  const result = await mergedCheckpoint();
  assert.deepEqual(
    await merge(
      result,
      { w3: [broad] },
      {
        grade(rows) {
          assert.deepEqual(
            rows.map((r) => r.title),
            [read.title, alias.title, broad.title],
          );
          return assignments([0], [1], [2])(rows);
        },
      },
    ),
    [1],
  );
  const draft = scanUnionToDraft(result);
  assert.deepEqual(draft.scope, {
    summary: "Review by w1",
    artifactsReviewed: ["common.py", "w1.py", "w2.py", "w3.py"],
    limitations: [
      "Static review only",
      "w1 dependency unavailable",
      "w2 dependency unavailable",
      "w3 dependency unavailable",
    ],
  });
  assert.deepEqual(sourceTitles(draft), [
    [read.title, alias.title],
    [broad.title],
  ]);
  assert.equal(draft.findings[0].provenance.deepScanRepairGroups, undefined);
});

test("a newly attached source with a surviving path reopens a persisted merge and credits its worker", async () => {
  const result = await mergedCheckpoint();
  const clarification = { ...read, title: "Lookup clarification" };
  const counts = await merge(
    result,
    { w3: [clarification], w4: [broad] },
    {
      grade: assignments([0, 2], [1, 3]),
      confirm: (a, b) => ![a, b].includes(broad.title),
    },
  );
  assert.deepEqual(counts, [0, 1]);
  assert.deepEqual(sourceTitles(result), [
    [read.title, clarification.title],
    [alias.title, broad.title],
  ]);
});

test("changing only the primary repair can reopen the secondary group after a source veto", async () => {
  const result = await mergedCheckpoint();
  const counts = await merge(
    result,
    { w3: [broad] },
    {
      grade: assignments([0, 2], [1]),
      confirm: (a, b) => ![a, b].includes(broad.title),
    },
  );
  assert.deepEqual(counts, [1]);
  assert.deepEqual(sourceTitles(result), [
    [read.title, broad.title],
    [alias.title],
  ]);
});

test("context fallback rechecks a prior consolidation before counting it as new", async () => {
  const result = await mergedCheckpoint();
  const counts = await merge(
    result,
    { w3: [broad] },
    {
      grade(rows) {
        if (rows[0].title === read.title) throw tooLarge;
        return assignments([0, 1], [2])(rows);
      },
    },
  );
  assert.deepEqual(counts, [0]);
  assert.deepEqual(sourceTitles(result), [
    [read.title, broad.title, alias.title],
  ]);
});

test("a legacy combined representative retains its explanation and citations across another merge and reload", async () => {
  const representative = {
    ...read,
    title: "Accepted combined report",
    summary: "Combined explanation",
    locations: [...read.locations, site("combined.py")],
  };
  const result = empty();
  result.findings.push({
    ...representative,
    provenance: {
      ...read.provenance,
      sourceFindingIds: ["old:0"],
      sourceFindings: [{ id: "old:0", finding: read }],
      deepScanRepairGroups: [{ order: 0, sources: ["old:0"], representative }],
    },
  });
  await merge(result, { next: [alias] }, { grade: assignments([0, 1], [1]) });
  const saved = restore(result);
  await merge(saved, { last: [broad] }, { grade: assignments([0], [1], [2]) });
  assert.equal(saved.findings[0].title, representative.title);
  assert.equal(saved.findings[0].summary, representative.summary);
  assert.deepEqual(saved.findings[0].locations, representative.locations);
});

test("invalid legacy repair groups cannot overwrite visible findings", async () => {
  for (const metadata of [
    "old annotation",
    [],
    [{ order: 0, sources: ["missing:0"] }],
    [{ order: 2147483647, sources: ["w:0"] }],
    [{ order: 0, sources: ["w:0"] }],
  ]) {
    const result = empty();
    result.findings = [read, alias].map((finding, index) => ({
      ...finding,
      provenance: {
        ...finding.provenance,
        sourceFindingIds: [`w:${index}`],
        sourceFindings: [{ id: `w:${index}`, finding }],
        deepScanRepairGroups: index
          ? [{ order: 0, sources: ["w:1"] }]
          : metadata,
      },
    }));
    const saved = parseScanUnion(result) as ScanUnion;
    await merge(saved, {});
    assert.deepEqual(sourceTitles(saved), [[read.title], [alias.title]]);
    assert.ok(saved.findings.every((f) => !f.provenance.deepScanRepairGroups));
  }
});

test("incomplete historical ancestry is isolated while current observations merge and deduplicate across a reload", async () => {
  for (const ancestry of [
    {
      sourceFindings: [{ id: "w:0", finding: { title: "old" } }],
      sourceFindingIds: ["w:0"],
    },
    {
      sourceFindings: [
        { id: "w:0", finding: { title: "old", locations: lookup.locations } },
      ],
    },
    { sourceFindingIds: ["w:0"] },
    {},
  ]) {
    const old = { ...broad, provenance: { ...broad.provenance, ...ancestry } };
    const result = parseScanUnion({ ...empty(), findings: [old] }) as ScanUnion;
    await merge(
      result,
      { second: [read, alias] },
      {
        grade: assignments([0, 1, 2], [2]),
        review(pairs) {
          assert.deepEqual(
            pairs.map((p) => [p.left, p.right]),
            [[1, 2]],
          );
          return pairs.map(same);
        },
      },
    );
    const saved = restore(result);
    await merge(
      saved,
      { third: [alias] },
      { grade: () => assert.fail("repeat was compared") },
    );
    assert.deepEqual(
      saved.findings.map((f) => f.title),
      [old.title, read.title],
    );
    assert.deepEqual(
      scanUnionToDraft(saved).findings[0].provenance,
      old.provenance,
    );
    assert.deepEqual(saved.findings[1].provenance.sourceFindingIds, [
      "second:0",
      "second:1",
      "third:0",
    ]);
  }
});

for (const partial of [0, 1]) {
  test(`a repeat after reloading a truncated source at index ${partial} retains the original records`, async () => {
    const sources = [0, 1].map((i) => ({
      id: `old:${i}`,
      finding: i === partial ? { title: read.title } : read,
    }));
    const saved = restore({
      ...empty(),
      findings: [
        {
          ...read,
          provenance: { ...read.provenance, sourceFindings: sources },
        },
      ],
    });
    assert.deepEqual(
      await merge(
        saved,
        { new: [read] },
        { grade: () => assert.fail("repeat was compared") },
      ),
      [0],
    );
    const published = scanUnionToDraft(saved).findings;
    assert.equal(published.length, 1);
    assert.equal(published[0].title, read.title);
    assert.deepEqual(published[0].provenance.sourceFindingIds, [
      "old:0",
      "old:1",
      "new:0",
    ]);
    assert.deepEqual(
      published[0].provenance.sourceFindings.slice(0, 2),
      sources,
    );
  });
}

test("a legacy finding keeps its published identity after adoption and a collision", async () => {
  const first = {
    ...lookup,
    title: "First",
    identity: undefined,
    provenance: { ...lookup.provenance, candidateId: "shared" },
  };
  const result = parseScanUnion({ scanId: randomUUID(), findings: [first] });
  allocatePublicationIdentities(result.findings);
  await merge(
    result,
    { w2: [first, { ...first, title: "Second" }] },
    { grade: uncertain },
  );
  allocatePublicationIdentities(result.findings);
  const restored = restore(result);
  assert.ok(restored.findings.every((f: Finding) => !f.identity));
  allocatePublicationIdentities(restored.findings);
  assert.deepEqual(
    scanUnionToDraft(restored).findings.map((f: Finding) => f.identity),
    [{ anchor: "shared" }, { anchor: "shared", instance: "second" }],
  );
});
