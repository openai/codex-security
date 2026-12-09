import type { HostDiagnosticBatch } from "../src/host-protocol.js";
import * as severityDiagnostics from "../src/classify-severity-diagnostics.js";
import { runCommand } from "./support/shell.js";
import { defaultSeverityRubric } from "../src/default-severity-rubric.js";
import { expect, spyOn, test } from "bun:test";
import { createHash } from "node:crypto";
import { PassThrough, Writable } from "node:stream";
import {
  classifySeverityRecords,
  type ClassifySeverityRecordsInput,
  type ClassifySeverityRecordsOptions,
  type SeverityClassificationReviewRequest,
} from "../src/classify-severity-records.js";
import { main } from "../src/cli.js";
import { capture, dependencies } from "./cli-fixtures.js";

const hash = (value: string) =>
  createHash("sha256").update(value, "utf8").digest("hex");
function classify(
  input: ClassifySeverityRecordsInput,
  run: ClassifySeverityRecordsOptions["reviewRunner"]["run"],
) {
  return classifySeverityRecords(input, { reviewRunner: { run } });
}

function canonicalRecord(id: "canonical-one" | "canonical-two", revision = 7) {
  const findingJson = `{"findingId":"${id}","title":"Accès non autorisé","summary":"A missing authorization check exposes a private record.","severity":{"level":"low"},"evidence":{"number":9007199254740993}}`;
  return { id, revision, findingJson, inputSha256: hash(findingJson) };
}

function input(effort = "high"): ClassifySeverityRecordsInput & {
  rubric: NonNullable<ClassifySeverityRecordsInput["rubric"]>;
} {
  const markdown =
    "# Severity\nHigh: unauthorized access to private records.\n";
  return {
    version: 1,
    rubric: { revision: 4, markdown, sha256: hash(markdown) },
    model: "synthetic-model",
    effort,
    records: [canonicalRecord("canonical-one")],
  };
}
function answer(request: SeverityClassificationReviewRequest) {
  return {
    findingId: JSON.parse(request.prompt).finding.findingId,
    decision: "assessed",
    level: "high",
    rubricLabel: "High",
    rationale: "Unauthorized access is evidenced in the supplied report.",
    confidence: "high",
    reviewTrigger: null,
  };
}

const efforts = ["", " synthetic-effort "];
test.each(efforts)("preserves UTF-8 records and effort %p", async (effort) => {
  const original = input(effort);
  const before = structuredClone(original);
  const requests: SeverityClassificationReviewRequest[] = [];
  const result = await classify(original, async (request) => {
    requests.push(request);
    expect(request.model).toBe(original.model);
    expect(request.effort).toBe(original.effort);
    expect(JSON.parse(request.prompt).rubric).toEqual([
      original.rubric.markdown,
    ]);
    expect(request.trustedInstructions).toContain("Do not use tools");
    expect(request.schema).toHaveProperty("required");
    expect(request.prompt).toContain(original.records[0]!.findingJson);
    expect(JSON.parse(request.prompt).finding.severity.level).toBe("low");
    return answer(request);
  });
  expect(result).toMatchObject({
    version: 1,
    status: "completed",
    rubric: { revision: 4, sha256: original.rubric.sha256 },
    assessments: [
      {
        id: "canonical-one",
        revision: 7,
        inputSha256: original.records[0]!.inputSha256,
        decision: "assessed",
        level: "high",
      },
    ],
  });
  expect(original).toEqual(before);
  expect(requests).toHaveLength(3);
  expect(new Set(requests.map(({ requestId }) => requestId)).size).toBe(3);
  expect(new Set(requests.map(({ prompt }) => prompt)).size).toBe(1);
  expect(result.assessments[0]).not.toHaveProperty("findingId");
});

test.each([
  "missing-effort",
  "numeric-effort",
  "rubric-hash",
  "finding-hash",
  "duplicate",
  "identity",
  "missing-title",
  "null-summary",
  "version",
  "unsafe-revision",
])("rejects %s before any host work", async (scenario) => {
  const data = input();
  if (scenario === "missing-effort") Reflect.deleteProperty(data, "effort");
  if (scenario === "numeric-effort") Reflect.set(data, "effort", 1);
  if (scenario === "rubric-hash") data.rubric.markdown += " ";
  if (scenario === "finding-hash") data.records[0]!.findingJson += " ";
  if (scenario === "duplicate") data.records.push(data.records[0]!);
  if (scenario === "version") (data as { version: number }).version = 2;
  if (scenario === "unsafe-revision")
    data.records[0]!.revision = Number.MAX_SAFE_INTEGER + 1;
  if (["identity", "missing-title", "null-summary"].includes(scenario)) {
    const report = JSON.parse(data.records[0]!.findingJson);
    if (scenario === "identity") report.findingId = "another-record";
    if (scenario === "missing-title") delete report.title;
    if (scenario === "null-summary") report.summary = null;
    data.records[0]!.findingJson = JSON.stringify(report);
    data.records[0]!.inputSha256 = hash(data.records[0]!.findingJson);
  }
  let calls = 0;
  await expect(
    classify(data, async () => {
      calls++;
      return {};
    }),
  ).rejects.toThrow();
  expect(calls).toBe(0);
});

test.each([
  "wrong-id",
  "missing",
  "extra",
  "assessed-null",
  "excluded-level",
  "host-failure",
])("does not return persistable partial results after %s", async (scenario) => {
  const data = input();
  data.records.push(canonicalRecord("canonical-two", 8));
  let calls = 0;
  const result = await classify(data, async (request) => {
    calls++;
    const result: Record<string, unknown> = answer(request);
    if (calls <= 5) return result;
    if (scenario === "host-failure")
      throw new Error("Host could not complete review");
    if (scenario === "wrong-id") result["findingId"] = "canonical-one";
    if (scenario === "missing") delete result["rationale"];
    if (scenario === "extra") result["extra"] = true;
    if (scenario === "assessed-null") result["level"] = null;
    if (scenario === "excluded-level") result["decision"] = "excluded";
    return result;
  });
  expect(result).toMatchObject({
    status: "unresolved",
    assessments: [],
    error: {
      recordId: "canonical-two",
      code:
        scenario === "host-failure" ? "review_failed" : "invalid_assessment",
    },
  });
  expect(calls).toBe(6);
});

test("exclusion is distinct from low severity", async () => {
  const result = await classify(input(), async (request) => {
    return {
      ...answer(request),
      decision: "excluded",
      level: null,
      rubricLabel: null,
    };
  });
  expect(result.assessments[0]).toMatchObject({
    decision: "excluded",
    level: null,
    rubricLabel: null,
  });
});

test("a tenth review breaks the majority and returns the first matching rationale for each record", async () => {
  const data = input();
  const record = data.records[0]!;
  const second = canonicalRecord("canonical-two");
  data.records.push(second);
  let turn = 0;
  const result = await classifySeverityRecords(data, {
    classificationRuns: 10,
    reviewRunner: {
      async run(request) {
        const assessment = answer(request);
        // The first record ties at five votes each. The second has four high and six low.
        const level = turn < 5 || turn >= 14 ? "low" : "high";
        return {
          ...assessment,
          level,
          rubricLabel: level,
          rationale: "Review " + ++turn,
        };
      },
    },
  });
  expect(turn).toBe(20);
  expect(result).toMatchObject({
    classificationRuns: 10,
    status: "completed",
    assessments: [
      {
        id: record.id,
        inputSha256: record.inputSha256,
        level: "high",
        rationale: "Review 6",
      },
      {
        id: second.id,
        inputSha256: second.inputSha256,
        level: "low",
        rationale: "Review 15",
      },
    ],
  });
});

test("snapshots mutable caller input before the first host request", async () => {
  const data = input();
  const first = data.records[0]!;
  const digest = data.rubric.sha256;
  const { model, effort } = data;
  const markdown = data.rubric.markdown;
  const second = canonicalRecord("canonical-two");
  const { findingJson } = second;
  data.records.push(second);
  const result = await classify(data, async (request) => {
    const next = answer(request);
    if (next.findingId === "canonical-one") {
      data.model = data.effort = data.rubric.markdown = "changed";
      data.rubric.revision = first.revision = 99;
      second.findingJson = "{}";
      data.records.push(first);
    } else {
      expect(request.model).toBe(model);
      expect(request.effort).toBe(effort);
      expect(JSON.parse(request.prompt).rubric).toEqual([markdown]);
      expect(request.prompt).toContain(findingJson);
    }
    return next;
  });
  expect(result).toMatchObject({
    rubric: { revision: 4, sha256: digest },
    assessments: [
      { id: first.id, revision: 7 },
      { id: second.id, inputSha256: second.inputSha256 },
    ],
  });
});

test("cancels an unresponsive final review after two successful votes", async () => {
  let calls = 0;
  const controller = new AbortController();
  const result = classifySeverityRecords(input(), {
    signal: controller.signal,
    reviewRunner: {
      async run(request) {
        if (++calls < 3) return answer(request);
        controller.abort(new Error("Stopped"));
        return new Promise(() => {});
      },
    },
  });
  await expect(result).rejects.toThrow("Stopped");
  expect(calls).toBe(3);
});

const timestamp = 1_700_000_000_000;
const original = (code: string, ordinal?: number) =>
  JSON.stringify({
    schema: "codex-security.classify-severity.v1",
    at: "2023-11-14T22:13:20.000Z",
    code,
    ordinal,
  });

type Frame = {
  id: string;
  method?: string;
  params?: SeverityClassificationReviewRequest;
  result?: unknown;
  error?: { code: number };
  cliDiagnostics?: HostDiagnosticBatch;
};

async function protocol(
  reply: (frame: Frame) => object | null,
  args: string[] = [],
) {
  const stream = new PassThrough();
  const frames: Frame[] = [];
  const send = (message: object) =>
    stream.write(JSON.stringify({ jsonrpc: "2.0", ...message }) + "\n");
  const output = new Writable({
    write(chunk, _encoding, callback) {
      const frame = JSON.parse(String(chunk));
      frames.push(frame);
      if (frame.method === "review.run")
        queueMicrotask(() => {
          const response = reply(frame);
          if (response === null) stream.end();
          else send(response);
        });
      callback();
    },
  });
  const status = main(
    ["classify-severity", "--records", ...args],
    output,
    capture().stream,
    {
      ...dependencies(),
      recordsInput: stream,
      now: () => timestamp,
    },
  );
  const params: ClassifySeverityRecordsInput = input();
  delete params.rubric;
  send({ id: "run-one", method: "run", params });
  const code = await status;
  stream.destroy();
  return { code, frames };
}

test.each([
  [[], 3],
  [["--runs", "1"], 1],
  [["--runs=10"], 10],
] as const)(
  "dispatches the requested number of host reviews (%j)",
  async (args, runs) => {
    const { code, frames } = await protocol(
      (frame) => ({ id: frame.id, result: answer(frame.params!) }),
      [...args],
    );
    expect(code).toBe(0);
    const reviews = frames.slice(0, -1);
    expect(reviews).toHaveLength(runs);
    expect(new Set(reviews.map((frame) => frame.id)).size).toBe(runs);
    for (const frame of reviews) {
      expect(frame.method).toBe("review.run");
      expect(JSON.parse(frame.params!.prompt).rubric).toEqual([
        defaultSeverityRubric,
      ]);
      expect(frame.cliDiagnostics).toBeUndefined();
    }
    expect(frames.at(-1)).toMatchObject({
      id: "run-one",
      result: {
        status: "completed",
        classificationRuns: runs,
        rubric: { revision: 1, sha256: hash(defaultSeverityRubric) },
        assessments: [{ id: "canonical-one", level: "high" }],
      },
    });
    expect(frames.at(-1)?.cliDiagnostics).toBeUndefined();
  },
);

test.each([
  ["disconnect", null, -32000],
  ["mismatched reply", { id: "wrong", result: {} }, -32600],
  ["cancellation", { method: "cancel", params: { id: "run-one" } }, -32800],
] as const)(
  "terminates a pending review on %s",
  async (_, response, errorCode) => {
    const { frames, code } = await protocol(() => response);
    expect(code).toBe(2);
    expect(frames.map((frame) => frame.method)).toEqual([
      "review.run",
      undefined,
    ]);
    expect(frames[1]).toMatchObject({
      id: "run-one",
      error: { code: errorCode },
    });
  },
);

test("adds diagnostic batches to the existing review and terminal frames when enabled", async () => {
  using _enabled = spyOn(
    severityDiagnostics,
    "severityDiagnosticsEnabled",
  ).mockReturnValue(true);
  const { frames, code } = await protocol((frame) => ({
    id: frame.id,
    error: { code: -32001, message: "private-sentinel" },
  }));
  expect(code).toBe(1);
  expect(frames.map((frame) => frame.method)).toEqual([
    "review.run",
    undefined,
  ]);
  expect(frames[1]).toMatchObject({
    id: "run-one",
    result: { status: "unresolved", assessments: [] },
  });
  expect(frames.map((frame) => frame.cliDiagnostics)).toEqual([
    {
      records: [
        original("invocation_started"),
        original("input_validated"),
        original("review_requested", 1),
      ],
      dropped: 0,
    },
    {
      records: [original("review_failed", 1), original("exit_unresolved")],
      dropped: 0,
    },
  ]);
});

test.each([
  ["exit_cancelled", { error: { code: -32800, message: "private-sentinel" } }],
  [
    "exit_completed",
    {
      result: {
        status: "completed",
        assessments: [{ findingId: "private-sentinel" }],
      },
    },
  ],
] as const)(
  "records %s without including private host data",
  (code, message) => {
    const diagnostics = severityDiagnostics.createSeverityDiagnostics(
      () => timestamp,
    );
    expect(diagnostics.take(message)).toEqual({
      records: [original("invocation_started"), original(code)],
      dropped: 0,
    });
  },
);

test("diagnostic clock failures only affect the reported drop count", () => {
  const diagnostics = severityDiagnostics.createSeverityDiagnostics(
    () => Number.NaN,
  );
  expect(
    diagnostics.take({ error: { code: -32602, message: "private-sentinel" } }),
  ).toEqual({ records: [], dropped: 2 });
});

test.each([
  ["environment", [], "--conditions=codex-security-records-logs-v1", true],
  ["unrelated", ["--conditions=another-feature"], "", false],
] as const)(
  "resolves the %s Node condition",
  async (_name, flags, options, enabled) => {
    const source = new URL(
      "../src/classify-severity-diagnostics.ts",
      import.meta.url,
    ).href;
    const js = `import { severityDiagnosticsEnabled } from ${JSON.stringify(source)}; console.log(severityDiagnosticsEnabled());`;
    const { status, stdout } = await runCommand(
      "node",
      [
        "--no-warnings",
        "--experimental-strip-types",
        ...flags,
        "--input-type=module",
        "-e",
        js,
      ],
      {
        env: { ...process.env, NODE_OPTIONS: options },
      },
    );
    expect(status).toBe(0);
    expect(stdout.trim()).toBe(String(enabled));
  },
);

test("records mode is discoverable and rejects saved-scan flags", async () => {
  const output = capture();
  expect(
    await main(
      ["classify-severity", "--help"],
      output.stream,
      capture().stream,
      dependencies(),
    ),
  ).toBe(0);
  expect(output.text()).toContain("--records");
  expect(output.text()).toContain("codex-security-records-logs-v1");
  expect(
    await main(
      ["classify-severity", "--records", "--scan", "latest"],
      capture().stream,
      capture().stream,
      dependencies(),
    ),
  ).toBe(2);
});

test("empty records probe version 1 without host execution", async () => {
  const data = input();
  data.records = [];
  let calls = 0;
  expect(
    await classify(data, async () => {
      calls++;
      return {};
    }),
  ).toEqual({
    version: 1,
    classificationRuns: 3,
    status: "completed",
    rubric: { revision: data.rubric.revision, sha256: data.rubric.sha256 },
    assessments: [],
  });
  expect(calls).toBe(0);
});

test("immediate SDK cancellation never starts a queued host review", async () => {
  const controller = new AbortController();
  let calls = 0;
  const result = classifySeverityRecords(input(), {
    signal: controller.signal,
    reviewRunner: {
      async run(request) {
        calls++;
        return answer(request);
      },
    },
  });
  controller.abort(new Error("Stopped before review"));
  await expect(result).rejects.toThrow("Stopped before review");
  expect(calls).toBe(0);
});

test("reports agreement for each validated pair without skipping votes", async () => {
  const data = input();
  data.records.push(canonicalRecord("canonical-two"));
  const agreements: boolean[] = [];
  let calls = 0;
  const result = await classifySeverityRecords(data, {
    onFirstPairAgreement(agree) {
      agreements.push(agree);
      throw new Error("observer failed");
    },
    reviewRunner: {
      async run(request) {
        calls++;
        const vote = answer(request);
        return [1, 2, 5].includes(calls)
          ? { ...vote, decision: "excluded", level: null, rubricLabel: null }
          : vote;
      },
    },
  });
  expect(calls).toBe(6);
  expect(agreements).toEqual([true, false]);
  expect(result.status).toBe("completed");
  expect(result.assessments.map((a) => a.level)).toEqual([null, "high"]);
});

test.each([1, 2, 3])(
  "observes only validated pairs when review %i fails",
  async (failure) => {
    const agreements: boolean[] = [];
    let calls = 0;
    const result = await classifySeverityRecords(input(), {
      onFirstPairAgreement(agree) {
        agreements.push(agree);
      },
      reviewRunner: {
        async run(request) {
          return ++calls === failure ? {} : answer(request);
        },
      },
    });
    expect(result.status).toBe("unresolved");
    expect(calls).toBe(failure);
    expect(agreements).toEqual(failure === 3 ? [true] : []);
  },
);

test("cancellation from the agreement observer stops the next review", async () => {
  const controller = new AbortController();
  let calls = 0;
  const result = classifySeverityRecords(input(), {
    signal: controller.signal,
    onFirstPairAgreement: () => controller.abort(new Error("Stopped at two")),
    reviewRunner: {
      async run(request) {
        calls++;
        return answer(request);
      },
    },
  });
  await expect(result).rejects.toThrow("Stopped at two");
  expect(calls).toBe(2);
});

test("canonical records use majority voting and highest severity for a three-way tie", async () => {
  for (const [levels, expected] of [
    [["low", "high", "low"], "low"],
    [["medium", "critical", "high"], "critical"],
  ] as const) {
    let calls = 0;
    const result = await classify(input(), async (request) => {
      return { ...answer(request), level: levels[calls++] };
    });
    expect(calls).toBe(3);
    expect(result.assessments[0]?.level).toBe(expected);
  }
});

test.each([0, 11, 1.5, NaN])(
  "rejects invalid canonical run count %p before host work",
  async (classificationRuns) => {
    let calls = 0;
    await expect(
      classifySeverityRecords(input(), {
        classificationRuns,
        reviewRunner: {
          async run(request) {
            calls++;
            return answer(request);
          },
        },
      }),
    ).rejects.toThrow();
    expect(calls).toBe(0);
  },
);

test("SDK cancellation from the final diagnostic callback wins", async () => {
  const controller = new AbortController();
  const result = classifySeverityRecords(input(), {
    classificationRuns: 1,
    signal: controller.signal,
    onDiagnostic: (code) => {
      if (code === "vote_resolved")
        controller.abort(new Error("Final callback canceled"));
    },
    reviewRunner: {
      async run(request) {
        return answer(request);
      },
    },
  });
  await expect(result).rejects.toThrow("Final callback canceled");
});

test("a diagnostic observer canceling before dispatch cannot start a host review", async () => {
  const controller = new AbortController();
  let calls = 0;
  const result = classifySeverityRecords(input(), {
    signal: controller.signal,
    onDiagnostic(code) {
      if (code === "review_requested") controller.abort();
    },
    reviewRunner: {
      async run() {
        calls++;
        throw new Error("unreachable");
      },
    },
  });
  await expect(result).rejects.toThrow();
  expect(calls).toBe(0);
});

test("the SDK reports a failed review and isolates callback exceptions", async () => {
  const events: [string, number | undefined][] = [];
  const result = await classifySeverityRecords(input(), {
    classificationRuns: 1,
    onDiagnostic: (code, ordinal) => {
      events.push([code, ordinal]);
      throw new Error("observer unavailable");
    },
    reviewRunner: {
      async run() {
        throw new Error("synthetic host failure");
      },
    },
  });
  expect(result.status).toBe("unresolved");
  expect(events).toContainEqual(["review_requested", 1]);
  expect(events).toContainEqual(["review_failed", 1]);
  expect(events.some(([code]) => code === "review_accepted")).toBe(false);
});
