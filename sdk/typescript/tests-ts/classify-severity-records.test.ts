import { expect, mock, test } from "bun:test";
import { hash } from "node:crypto";
import { defaultSeverityRubric } from "../src/default-severity-rubric.js";
import {
  classifySeverityRecords,
  type ClassifySeverityRecordsInput,
  type ClassifySeverityRecordsOptions,
  type SeverityClassificationReviewRequest as Review,
} from "../src/classify-severity-records.js";
import { main } from "../src/cli.js";
import { capture, dependencies } from "./cli-fixtures.js";
import { createCliTest } from "./support/cli-run.js";
import { protocolHost } from "./support/protocol-host.js";
import { rejecting } from "./support/errors.js";

function classify(
  input: ClassifySeverityRecordsInput,
  run: ClassifySeverityRecordsOptions["reviewRunner"]["run"],
  options: Omit<ClassifySeverityRecordsOptions, "reviewRunner"> = {},
) {
  return classifySeverityRecords(input, { ...options, reviewRunner: { run } });
}

const findingJson =
  '{"findingId":"canonical-one","title":"Accès non autorisé","summary":"A missing authorization check exposes a private record.","severity":{"level":"low"},"evidence":{"number":9007199254740993}}';
const markdown = "# Severity\nHigh: unauthorized access to private records.\n";
const binding = { revision: 4, sha256: hash("sha256", markdown) };
const bundled = { revision: 1, sha256: hash("sha256", defaultSeverityRubric) };
function record(json = findingJson, id = "canonical-one", revision = 7) {
  return { id, revision, findingJson: json, inputSha256: hash("sha256", json) };
}
const first = record();
const second = record(
  findingJson.replace(first.id, "canonical-two"),
  "canonical-two",
  8,
);
function input(effort = "high") {
  return {
    version: 1 as const,
    rubric: { markdown, ...binding },
    model: "synthetic-model",
    effort,
    records: [record()],
  };
}
const decision = {
  decision: "assessed",
  level: "high",
  rubricLabel: "High",
  rationale: "Unauthorized access is evidenced in the supplied report.",
  confidence: "high",
  reviewTrigger: null,
} as const;
const assessment = {
  id: first.id,
  revision: first.revision,
  inputSha256: first.inputSha256,
  ...decision,
};
function answer(request: Review) {
  return {
    findingId: JSON.parse(request.prompt).finding.findingId,
    ...decision,
  };
}

test.each(["", "\t", " synthetic-effort "])(
  "sends exact UTF-8 record bytes and effort %p",
  async (effort) => {
    const data = input(effort);
    const review = mock(async (request: Review) => answer(request));
    const result = await classify(data, review);
    expect(result).toEqual({
      status: "completed",
      version: 1,
      classificationRuns: 3,
      rubric: binding,
      assessments: [assessment],
    });
    expect(data).toEqual(input(effort));
    expect(review).toHaveBeenCalledTimes(3);
    const requests = review.mock.calls.map(([request]) => request);
    expect(new Set(requests.map((request) => request.requestId)).size).toBe(3);
    for (const request of requests) {
      expect(request).toMatchObject({
        stage: "severity-classification",
        model: "synthetic-model",
        effort,
        trustedInstructions: expect.stringContaining("Do not use tools"),
        schema: {
          required: expect.arrayContaining([
            "findingId",
            ...Object.keys(decision),
          ]),
        },
      });
      expect(request.prompt).toContain(findingJson);
      expect(JSON.parse(request.prompt)).toMatchObject({
        rubric: [markdown],
        knowledgeBase: null,
      });
    }
  },
);

test("snapshots report bytes, rubric and model across host requests", async () => {
  const data = input();
  data.records.push({ ...second });
  const review = mock(async (request: Review) => {
    data.model = data.effort = data.rubric.markdown = "changed";
    data.rubric.revision = data.records[0]!.revision = 99;
    data.records[1]!.findingJson = "{}";
    data.records.push(record());
    return answer(request);
  });
  const result = await classify(data, review, { classificationRuns: 1 });
  expect(result).toMatchObject({
    status: "completed",
    rubric: binding,
    assessments: [
      assessment,
      {
        ...decision,
        id: second.id,
        revision: second.revision,
        inputSha256: second.inputSha256,
      },
    ],
  });
  expect(
    review.mock.calls.map(([r]) => JSON.parse(r.prompt).finding.findingId),
  ).toEqual([first.id, second.id]);
  const request = review.mock.calls[1]![0];
  expect(request).toMatchObject({ model: "synthetic-model", effort: "high" });
  expect(JSON.parse(request.prompt).rubric).toEqual([markdown]);
  expect(request.prompt).toContain(second.findingJson);
});

const badReport = (fields: object) => ({
  records: [record(JSON.stringify({ ...JSON.parse(findingJson), ...fields }))],
});
test.each([
  ["absent effort", { effort: undefined }, "effort"],
  ["numeric effort", { effort: 1 }, "effort"],
  [
    "rubric hash",
    { rubric: { ...binding, markdown: markdown + " " } },
    "Rubric SHA-256",
  ],
  [
    "finding hash",
    { records: [{ ...first, findingJson: findingJson + " " }] },
    "Finding SHA-256",
  ],
  ["duplicate ID", { records: [first, first] }, "IDs must be unique"],
  ["wrong ID", badReport({ findingId: second.id }), "canonical record ID"],
  ["missing title", badReport({ title: undefined }), "title"],
  ["null summary", badReport({ summary: null }), "summary"],
  ["version", { version: 2 }, "version"],
  [
    "unsafe revision",
    { records: [{ ...first, revision: Number.MAX_SAFE_INTEGER + 1 }] },
    "revision",
  ],
] as const)("rejects %s before host work", async (name, fields, message) => {
  const run = mock(rejecting("Unexpected host review"));
  const data = Object.assign(input(), fields);
  if (name === "absent effort") Reflect.deleteProperty(data, "effort");
  const diagnostic = mock();
  await expect(
    classify(data, run, { onDiagnostic: diagnostic }),
  ).rejects.toThrow(message);
  expect(diagnostic.mock.calls).toEqual([["input_rejected", undefined]]);
  expect(run).not.toHaveBeenCalled();
});

test.each([0, -1, 11, 1.5, NaN, Infinity])(
  "rejects invalid review count %p before host work",
  async (classificationRuns) => {
    const run = mock(rejecting("Unexpected host review"));
    await expect(
      classify(input(), run, { classificationRuns }),
    ).rejects.toThrow();
    expect(run).not.toHaveBeenCalled();
  },
);

test("empty records probe the protocol version without host work", async () => {
  const run = mock(rejecting("Unexpected host review"));
  expect(await classify({ ...input(), records: [] }, run)).toEqual({
    status: "completed",
    version: 1,
    classificationRuns: 3,
    rubric: binding,
    assessments: [],
  });
  expect(run).not.toHaveBeenCalled();
});

// Each winning index distinguishes a vote count, severity order or position of the first answer.
test.each([
  [["low"], 0],
  [[null, "informational"], 1],
  [["low", "informational", "low", "informational"], 0],
  [["low", "medium", null], 1],
  [["high", "low", "medium"], 0],
  [["medium", "critical", "high"], 1],
  [["low", "critical", "low"], 0],
  [["critical", null, null], 1],
  [[null, null, "low", "low"], 2],
  [["critical", "low", "low", "high", "high", "informational"], 3],
  [
    ["low", "low", "low", "low", "low", "high", "high", "high", "high", "high"],
    5,
  ],
] as const)(
  "keeps the first complete winning assessment for %j",
  async (votes, winner) => {
    const decisions = votes.map((level, index) => ({
      findingId: first.id,
      level,
      decision: level === null ? "excluded" : "assessed",
      rubricLabel: level === null ? null : "Label " + index,
      rationale: "Answer " + index,
      confidence: index % 2 === 0 ? "low" : "high",
      reviewTrigger: "Recheck " + index,
    }));
    const { findingId, ...chosen } = decisions[winner]!;
    const { rubric: _rubric, ...data } = input();
    let calls = 0;
    const result = await classify(data, async () => decisions[calls++], {
      classificationRuns: votes.length,
    });
    expect(data).not.toHaveProperty("rubric");
    expect(result).toMatchObject({
      rubric: bundled,
      status: "completed",
      classificationRuns: votes.length,
      assessments: [{ id: findingId, ...chosen }],
    });
    expect(calls).toBe(votes.length);
  },
);

const last = { ...decision, findingId: second.id };
const { rationale: _rationale, ...missing } = last;
test.each([
  ["wrong identity", { ...last, findingId: first.id }, 10],
  ["missing rationale", missing, 1],
  ["extra field", { ...last, extra: true }, 2],
  ["assessed without level", { ...last, level: null }, 3],
  ["assessed without label", { ...last, rubricLabel: null }, 2],
  [
    "excluded with level",
    { ...last, decision: "excluded", rubricLabel: null },
    2,
  ],
  ["excluded with label", { ...last, decision: "excluded", level: null }, 2],
  ["review failure", new Error("Host unavailable"), 10],
  ["non-Error failure", "unavailable", 2],
] as const)(
  "discards completed records and partial votes after %s",
  async (_, invalid, ordinal) => {
    const { rubric: _rubric, ...data } = input();
    data.records.push({ ...second });
    const classificationRuns = Math.max(3, ordinal);
    const rejected = invalid instanceof Error || typeof invalid === "string";
    let calls = 0;
    const result = await classify(
      data,
      async (request) => {
        if (++calls !== classificationRuns + ordinal) return answer(request);
        if (rejected) throw invalid;
        return invalid;
      },
      { classificationRuns },
    );
    expect(result).toEqual({
      status: "unresolved",
      version: 1,
      classificationRuns,
      rubric: bundled,
      assessments: [],
      error: {
        recordId: second.id,
        code: rejected ? "review_failed" : "invalid_assessment",
        message:
          invalid instanceof Error
            ? invalid.message
            : rejected
              ? "Host review failed."
              : "Severity classification returned an invalid assessment.",
      },
    });
    expect(calls).toBe(classificationRuns + ordinal);
  },
);

test("cancellation interrupts a stuck review and reaches the host signal", async () => {
  const controller = new AbortController();
  const stopped = new Error("Stopped");
  const pending = classify(
    input(),
    async (_, options) => {
      expect(options?.signal).toBe(controller.signal);
      controller.abort(stopped);
      return new Promise(() => {});
    },
    { signal: controller.signal },
  );
  await expect(pending).rejects.toBe(stopped);
});

test.each([0, 2, 3])(
  "cancellation after %i reviews stops further dispatch",
  async (ordinal) => {
    const controller = new AbortController();
    const stopped = new Error("Stopped");
    let calls = 0;
    const pending = classify(
      input(),
      async (request) => {
        if (++calls === ordinal) controller.abort(stopped);
        return answer(request);
      },
      { signal: controller.signal },
    );
    if (ordinal === 0) controller.abort(stopped);
    await expect(pending).rejects.toBe(stopped);
    expect(calls).toBe(ordinal);
  },
);

test.each([
  ["review_requested", 0],
  ["vote_resolved", 1],
] as const)(
  "stops when a diagnostic observer cancels at %s",
  async (stage, calls) => {
    const controller = new AbortController();
    const stopped = new Error("Observer stopped the operation");
    const run = mock(async (request: Review) => answer(request));
    const pending = classify(input(), run, {
      classificationRuns: 1,
      signal: controller.signal,
      onDiagnostic(code) {
        if (code === stage) controller.abort(stopped);
      },
    });
    await expect(pending).rejects.toBe(stopped);
    expect(run).toHaveBeenCalledTimes(calls);
  },
);

test("observer exceptions preserve the primary host diagnostic and result", async () => {
  const diagnostic = mock(() => {
    throw new Error("Observer unavailable");
  });
  const result = await classify(input(), rejecting("Host failed"), {
    onDiagnostic: diagnostic,
  });
  expect(result).toMatchObject({
    status: "unresolved",
    error: { message: "Host failed" },
  });
  expect(diagnostic.mock.calls as unknown).toEqual([
    ["input_validated", undefined],
    ["review_requested", 1],
    ["review_failed", 1],
  ]);
});

type Reply = Parameters<typeof protocolHost<Review>>[0];
async function exchange(
  reply: Reply,
  args: readonly string[] = [],
  params: ClassifySeverityRecordsInput = input("none"),
) {
  using host = protocolHost<Review>(reply);
  const deps = dependencies();
  deps.recordsInput = host.stream;
  deps.classifyScanSeverity = mock(
    rejecting("Unexpected local classification"),
  );
  const error = capture();
  const pending = main(
    ["classify-severity", "--records", ...args],
    host.output,
    error.stream,
    deps,
  );
  host.send({ jsonrpc: "2.0", id: "run-one", method: "run", params });
  const code = await pending;
  expect(error.text()).toBe("");
  expect(deps.classifyScanSeverity).not.toHaveBeenCalled();
  const final = host.messages.pop();
  expect(final).toMatchObject({ jsonrpc: "2.0", id: "run-one" });
  expect(host.messages).toHaveLength(host.requests.length);
  const requests = host.requests.map((frame) => {
    expect(frame).toMatchObject({
      jsonrpc: "2.0",
      method: "review.run",
      id: frame.params.requestId,
    });
    return frame.params;
  });
  return { code, final, requests };
}

test.each([
  [3, [], true],
  [1, ["--runs", "1"], false],
  [10, ["--runs=10"], false],
] as const)(
  "CLI requests %i independent reviews with the selected rubric",
  async (runs, args, defaultPolicy) => {
    const data: ClassifySeverityRecordsInput = input("none");
    if (defaultPolicy) delete data.rubric;
    const { code, final, requests } = await exchange(
      ({ id, params }, send) =>
        send({ jsonrpc: "2.0", id, result: answer(params) }),
      args,
      data,
    );
    expect(code).toBe(0);
    expect(requests).toHaveLength(runs);
    expect(new Set(requests.map((request) => request.requestId)).size).toBe(
      runs,
    );
    for (const request of requests) {
      expect(request.effort).toBe("none");
      expect(JSON.parse(request.prompt).rubric).toEqual([
        defaultPolicy ? defaultSeverityRubric : markdown,
      ]);
    }
    expect(final?.result).toEqual({
      version: 1,
      status: "completed",
      classificationRuns: runs,
      rubric: defaultPolicy ? bundled : binding,
      assessments: [assessment],
    });
  },
);

const failures: [string, Reply, number, object][] = [
  [
    "host error",
    ({ id }, send) =>
      send({
        jsonrpc: "2.0",
        id,
        error: { code: -32001, message: "Host unavailable" },
      }),
    1,
    {
      result: {
        status: "unresolved",
        assessments: [],
        error: {
          recordId: first.id,
          code: "review_failed",
          message: "Host unavailable",
        },
      },
    },
  ],
  [
    "wrong response ID",
    ({ params }, send) =>
      send({ jsonrpc: "2.0", id: "wrong", result: answer(params) }),
    2,
    {
      error: {
        code: -32600,
        message: expect.stringContaining("mismatched review response"),
      },
    },
  ],
  [
    "disconnect",
    (_frame, _send, stream) => stream.end(),
    2,
    {
      error: { code: -32000, message: expect.stringContaining("disconnected") },
    },
  ],
  [
    "cancellation",
    (_, send) =>
      send({ jsonrpc: "2.0", method: "cancel", params: { id: "run-one" } }),
    2,
    { error: { code: -32800, message: "Records processing canceled." } },
  ],
];
test.each(failures)(
  "CLI reports %s without dispatching another review",
  async (_, reply, code, expected) => {
    const response = await exchange(reply);
    expect(response.requests).toHaveLength(1);
    expect(response.code).toBe(code);
    expect(response.final).toMatchObject(expected);
  },
);

test("records mode documents diagnostics and rejects saved-scan flags", async () => {
  const { runCli, stdout, stderr } = createCliTest(main);
  const run = (...args: string[]) =>
    runCli(["classify-severity", ...args], dependencies());
  expect(await run("--help")).toBe(0);
  expect(stdout.text()).toContain("--records");
  expect(stdout.text()).toContain("codex-security-records-logs-v1");
  expect(await run("--records", "--scan", "latest")).toBe(2);
  expect(stderr.text()).toContain("--records");
});
