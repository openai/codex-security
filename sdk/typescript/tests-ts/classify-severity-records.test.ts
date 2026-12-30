import type { HostDiagnosticBatch } from "../src/host-protocol.js";
import * as severityDiagnostics from "../src/classify-severity-diagnostics.js";
import { runCommand } from "./support/shell.js";
import { defaultSeverityRubric } from "../src/default-severity-rubric.js";
import { bundledSeverityRubric } from "../src/severity-rubric.js";
import { expect, spyOn, test } from "bun:test";
import { sha256 as hash } from "./support/finding-identity.js";
import { expectCliExit } from "./support/cli-expect.js";
import { PassThrough, Writable } from "node:stream";
import {
  classifySeverityRecords,
  classifySeverityRecordsInputSchema,
  type ClassifySeverityRecordsInput,
  type ClassifySeverityRecordsOptions,
  type SeverityClassificationReviewRequest,
} from "../src/classify-severity-records.js";
import { main } from "../src/cli.js";
import { capture, dependencies } from "./cli-fixtures.js";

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

test("the records input schema checks the exact UTF-8 rubric bytes", () => {
  const data = input();
  data.rubric.markdown = "Sévérité\r\n";
  data.rubric.sha256 = hash(data.rubric.markdown);
  expect(classifySeverityRecordsInputSchema.parse(data)).toEqual(data);
  data.rubric.markdown = "Sévérité\n";
  expect(classifySeverityRecordsInputSchema.safeParse(data).success).toBe(
    false,
  );
});

test.each([
  ["", ["low", "high", "low"], "low"],
  [" synthetic-effort ", ["medium", "critical", "high"], "critical"],
] as const)(
  "preserves UTF-8 records and effort %p while voting on %j",
  async (effort, votes, expected) => {
    const original = input(effort);
    const before = structuredClone(original);
    const requests: SeverityClassificationReviewRequest[] = [];
    const result = await classify(original, async (request) => {
      requests.push(request);
      expect(request.model).toBe(original.model);
      expect(request.effort).toBe(original.effort);
      expect(request.trustedInstructions).toContain("Do not use tools");
      expect(request.schema).toHaveProperty("required");
      return { ...answer(request), level: votes[requests.length - 1] };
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
          level: expected,
        },
      ],
    });
    expect(original).toEqual(before);
    expect(requests).toHaveLength(3);
    expect(new Set(requests.map(({ requestId }) => requestId)).size).toBe(3);
    expect(new Set(requests.map(({ prompt }) => prompt)).size).toBe(1);
    const prompt = requests[0]!.prompt;
    const { rubric, finding } = JSON.parse(prompt);
    expect(rubric).toEqual([original.rubric.markdown]);
    expect(finding.severity.level).toBe("low");
    expect(prompt).toContain(original.records[0]!.findingJson);
    expect(result.assessments[0]).not.toHaveProperty("findingId");
  },
);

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
  const second = canonicalRecord("canonical-two", 8);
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
        revision: 7,
        inputSha256: record.inputSha256,
        level: "high",
        rationale: "Review 6",
      },
      {
        id: second.id,
        revision: 8,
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
  let hostSignal: AbortSignal | undefined;
  const stop = new Error("Stopped");
  const controller = new AbortController();
  const result = classifySeverityRecords(input(), {
    signal: controller.signal,
    reviewRunner: {
      async run(request, options) {
        if (++calls < 3) return answer(request);
        hostSignal = options?.signal;
        controller.abort(stop);
        return new Promise(() => {});
      },
    },
  });
  await expect(result).rejects.toBe(stop);
  expect(hostSignal?.reason).toBe(stop);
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
      expect(frame.params?.stage).toBe("severity-classification");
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
        rubric: {
          revision: bundledSeverityRubric.revision,
          sha256: hash(defaultSeverityRubric),
        },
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
  const help = await expectCliExit(
    0,
    ["classify-severity", "--help"],
    dependencies(),
  );
  expect(help.stdout).toContain("--records");
  expect(help.stdout).toContain("codex-security-records-logs-v1");
  const invalid = await expectCliExit(
    2,
    ["classify-severity", "--records", "--scan", "latest"],
    dependencies(),
  );
  expect(invalid.stderr).toContain("Use --records with only --runs");
  expect(invalid.stdout).toBe("");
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

test.each(["queued", "review_requested", "vote_resolved"])(
  "propagates SDK cancellation at %s",
  async (phase) => {
    const controller = new AbortController();
    const stop = new Error("Canceled");
    let calls = 0;
    const result = classifySeverityRecords(input(), {
      classificationRuns: 1,
      signal: controller.signal,
      onDiagnostic(code) {
        if (code === phase) controller.abort(stop);
      },
      reviewRunner: {
        async run(request) {
          calls++;
          return answer(request);
        },
      },
    });
    if (phase === "queued") controller.abort(stop);
    await expect(result).rejects.toBe(stop);
    expect(calls).toBe(phase === "vote_resolved" ? 1 : 0);
  },
);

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
