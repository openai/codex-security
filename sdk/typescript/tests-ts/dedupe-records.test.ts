import { expect, test, mock, onTestFinished } from "bun:test";
import { runRecords } from "../src/deduplication/records.js";
import { runHostProtocol } from "../src/host-protocol.js";
import { ReviewFeedback } from "../src/review-feedback.js";
import Ajv2020 from "ajv/dist/2020.js";
import { DeduplicationReviewError } from "../src/errors.js";
import { readdir } from "node:fs/promises";
import { runHostCli } from "./support/host-cli.mjs";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import {
  recordsHost,
  type Respond,
  type HostFrame,
} from "./support/records-host.js";
import type { Finding } from "../src/models.js";
import {
  deduplicateRecords,
  recordsReviewAttribution,
  type DeduplicateRecordsInput,
  type DeduplicateRecordsOptions,
} from "../src/deduplication/records.js";
import type { DeduplicationReviewRequest } from "../src/deduplication/review.js";
import { runHostRecordsProtocol } from "../src/host-records-protocol.js";
import { main } from "../src/cli.js";
import { capture, dependencies, FakeSignals } from "./cli-fixtures.js";
import { legacyFindings } from "./plugin-root.js";

import { rejecting } from "./support/errors.js";

test("attribution reports sorted unique observation IDs only for the assigned participants", () => {
  const references = new Map([
    ["id-1", "c"],
    ["id-2", "d"],
    ["id-3", "b"],
    ["id-4", "a"],
  ]);
  const anchors = new Map([
    ["a", []],
    ["c", []],
    ["unused", []],
  ]);
  const attribute = (ids?: string[]) =>
    recordsReviewAttribution(ids, references, anchors);
  expect(attribute(["id-1", "id-2", "id-3", "id-4", "id-1", "id-2"])).toEqual({
    version: 1,
    beneficiaryObservationIds: ["a", "c"],
    contextObservationIds: ["b", "d"],
  });
  expect(() => attribute()).toThrow("missing its comparison participants");
  expect(() => attribute([])).toThrow("missing its comparison participants");
  expect(() => attribute(["id-1", "unknown"])).toThrow(
    "Unknown records review finding ID",
  );
  expect(() => attribute(["id-3"])).toThrow("no incoming observation");
});

const document = await legacyFindings();
function record(id: string, title = id) {
  const finding = structuredClone(document.findings[0]!);
  finding.title = title;
  finding.provenance = {
    source: `synthetic/${id}`,
    revision: "synthetic-revision",
  };
  return { id, finding };
}
function deduplicate(
  input: DeduplicateRecordsInput,
  run: DeduplicateRecordsOptions["reviewRunner"]["run"],
) {
  return deduplicateRecords(input, { reviewRunner: { run } });
}

function relationship(
  observationId: string,
  ...candidateObservationIds: string[]
) {
  return { observationId, candidateObservationIds };
}

function input(): DeduplicateRecordsInput {
  const neighbor = record("neighbor", "existing");
  neighbor.finding.severity.level = "critical";
  const b = record("b", "shared");
  b.finding.severity.level = "low";
  return {
    version: 1,
    observations: [
      record("a", "shared"),
      b,
      record("c", "existing"),
      importedRecord("d"),
      neighbor,
      record("unused", "shared"),
    ],
    candidateRelationships: [
      relationship("a", "neighbor", "b"),
      relationship("b"),
      relationship("c", "neighbor"),
      relationship("d"),
    ],
  };
}

function pair(): DeduplicateRecordsInput {
  return {
    version: 1,
    observations: [record("a", "shared"), record("b", "shared")],
    candidateRelationships: [relationship("a", "b")],
  };
}
function assigned(review: DeduplicationReviewRequest): Finding[] {
  return JSON.parse(
    review.prompt.slice(review.prompt.lastIndexOf('\n{"findings":')),
  ).findings;
}
function decision(findings: Finding[]) {
  return findings[0]!.title === findings[1]!.title
    ? {
        decision: "SAME",
        rationale: "PRIVATE DECISION",
        canonicalFindingId: findings[0]!.findingId,
        mergedFinding: { ...findings[0]!, title: "PRIVATE MERGE" },
      }
    : { decision: "DISTINCT", rationale: "Synthetic independent corrections." };
}
function answer(review: DeduplicationReviewRequest): unknown {
  const findings = assigned(review);
  return review.stage === "pair-review"
    ? decision(findings)
    : {
        decisions: Object.fromEntries(
          findings.slice(1).map((finding, index) => [
            `pair-${index + 1}`,
            {
              decision: decision([findings[0]!, finding]).decision,
              rationale: "PRIVATE SCREENING",
            },
          ]),
        ),
      };
}

function importedRecord(id: string) {
  const { finding } = record(id, "shared");
  const { ruleId, taxonomy, identity, remediation, ...evidence } = finding;
  return {
    id,
    kind: "imported" as const,
    finding: {
      ...evidence,
      locations: [],
      originalSource: { advisory: "example-advisory" },
    },
  };
}

const ajv = new Ajv2020({ strict: false });
test("only imported members of a review may omit scanner fields and locations", async () => {
  const request: DeduplicateRecordsInput = {
    version: 1,
    observations: [
      importedRecord("a"),
      importedRecord("b"),
      record("native", "shared"),
    ],
    candidateRelationships: [relationship("a", "b", "native")],
  };
  const participants: string[][] = [];
  const result = await deduplicate(request, async (review) => {
    expect(review.prompt).not.toContain("PRIVATE ");
    expect(review.prompt).toMatch(/incomplete or insufficient.*DISTINCT/);
    expect(review.prompt).toMatch(
      /failure prevents a required check.*submit_error/,
    );
    expect(review.prompt).toMatch(/failed optional lookup.*continue/);
    const validate = ajv.compile(review.findingSchema as object);
    const findings = assigned(review);
    for (const finding of findings) {
      expect(validate(finding)).toBe(true);
      if (finding.provenance?.["source"] === "synthetic/native") {
        expect(validate({ ...finding, locations: [] })).toBe(false);
        const { taxonomy, ...incomplete } = finding;
        expect(validate(incomplete)).toBe(false);
      } else
        expect(finding["originalSource"]).toEqual({
          advisory: "example-advisory",
        });
    }
    participants.push(
      findings.map((finding) => finding.provenance!["source"]!),
    );
    return answer(review);
  });
  expect(result.status, JSON.stringify(result.unresolved)).toBe("completed");
  expect(participants).toEqual([
    ["synthetic/a", "synthetic/b", "synthetic/native"],
    ["synthetic/a", "synthetic/b"],
    ["synthetic/a", "synthetic/native"],
  ]);
  expect(result.groups[0]!.observationIds.sort()).toEqual(["a", "b", "native"]);
});

test("distinct JSON observation IDs retain their own groups across UTF-8 replacement", async () => {
  const ids = ["\ud800", "\ud801", "\ufffd"];
  const result = await deduplicate(
    {
      version: 1,
      observations: ids.map((id) => record(id, "shared")),
      candidateRelationships: ids.map((id) => relationship(id)),
    },
    rejecting("Unexpected review"),
  );
  expect(result.groups).toEqual(
    ids.map((id) => ({
      representativeObservationId: id,
      observationIds: [id],
    })),
  );
});

test("an empty anchor list ignores unselected observations", async () => {
  const result = await deduplicate(
    { ...pair(), candidateRelationships: [] },
    rejecting("Unexpected review"),
  );
  expect(result).toMatchObject({
    status: "completed",
    groups: [],
    unresolved: [],
  });
});

test("a restarted review keeps its attribution and isolates schemas and evidence from its host", async () => {
  const requests: DeduplicationReviewRequest[] = [];
  const annotations: unknown[] = [];
  const data = pair();
  const run = async (review: DeduplicationReviewRequest) => {
    requests.push(review);
    const { title } = (
      review.findingSchema as { properties: { title: { annotation?: string } } }
    ).properties;
    annotations.push(title.annotation);
    title.annotation = "host-only";
    onTestFinished(() => {
      delete title.annotation;
    });
    if (requests.length === 1) throw new Error("Acceptance unknown");
    return answer(review);
  };
  const failed = await deduplicate(data, run);
  expect(failed).toMatchObject({
    status: "unresolved",
    groups: [],
    unresolved: [{ observationId: "a", message: "Acceptance unknown" }],
  });
  expect(data).toEqual(pair());
  const retry = deduplicate(data, run);
  data.observations[0]!.finding.provenance!["revision"] = "later revision";
  expect((await retry).status).toBe("completed");
  expect(annotations).toEqual([undefined, undefined, undefined]);
  expect(requests.map((r) => r.stage)).toEqual([
    "screening",
    "screening",
    "pair-review",
  ]);
  expect(new Set(requests.map((r) => r.requestId)).size).toBe(3);
  for (const review of requests) {
    expect(assigned(review)[0]!.provenance?.["revision"]).toBe(
      "synthetic-revision",
    );
    expect(review.requestId).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    );
    expect(review.attribution).toEqual({
      version: 1,
      beneficiaryObservationIds: ["a"],
      contextObservationIds: ["b"],
    });
  }
});

test.each([
  ["screening", "wrong slot"],
  ["pair-review", "foreign canonical"],
  ["screening", "refusal"],
  ["pair-review", "refusal"],
] as const)(
  "%s %s leaves all anchors unresolved and stops further reviews",
  async (stage, fault) => {
    let failed = false;
    let extraCalls = 0;
    const result = await deduplicate(input(), async (review) => {
      if (failed) extraCalls++;
      if (review.stage !== stage) return answer(review);
      failed = true;
      if (fault === "wrong slot")
        return {
          decisions: {
            "pair-3": { decision: "DISTINCT", rationale: "Different." },
          },
        };
      if (fault === "foreign canonical") {
        const mergedFinding = {
          ...assigned(review)[0],
          findingId: "csf_000000000000000000000000",
        };
        return {
          decision: "SAME",
          rationale: "Same issue.",
          canonicalFindingId: mergedFinding.findingId,
          mergedFinding,
        };
      }
      throw new DeduplicationReviewError({
        stage,
        model: review.model,
        category: "refusal",
        attempts: 1,
        reason: "Review refused.",
      });
    });
    expect(failed).toBe(true);
    expect(extraCalls).toBe(0);
    expect(result.status).toBe("unresolved");
    expect(result.groups).toEqual([]);
    expect(result.unresolved.map((r) => r.observationId)).toEqual([
      "a",
      "b",
      "c",
      "d",
    ]);
    for (const { reason, message } of result.unresolved) {
      expect(reason).toBe("review_failed");
      if (fault === "foreign canonical")
        expect(message).toContain("must belong to the assigned findings");
      if (fault === "wrong slot")
        expect(message).toContain("assigned screening pair slots");
    }
  },
);

test("rejects invalid identities, evidence and neighborhoods before dispatch", async () => {
  const review = mock(rejecting("Unexpected review"));
  const data = pair();
  for (const patch of [
    { version: 2 },
    { canonicals: [] },
    { observations: [...data.observations, record("a")] },
    {
      observations: [
        record("a"),
        { id: "b", finding: importedRecord("b").finding },
      ],
    },
    { candidateRelationships: [{ observationId: "a", canonicalIds: [] }] },
    { candidateRelationships: [relationship("a"), relationship("a", "b")] },
    { candidateRelationships: [relationship("missing", "b")] },
    { candidateRelationships: [relationship("a", "missing")] },
    { candidateRelationships: [relationship("a", "a")] },
    { candidateRelationships: [relationship("a", "b", "b")] },
  ])
    await expect(
      deduplicate({ ...data, ...patch } as DeduplicateRecordsInput, review),
    ).rejects.toThrow();
  expect(review).not.toHaveBeenCalled();
});

test("SDK aborts even while a host runner is stuck", async () => {
  const controller = new AbortController();
  await expect(
    deduplicateRecords(input(), {
      signal: controller.signal,
      reviewRunner: {
        async run(_review, options) {
          expect(options?.signal).toBe(controller.signal);
          controller.abort(new Error("Canceled by host"));
          return await new Promise(() => {});
        },
      },
    }),
  ).rejects.toThrow("Canceled by host");
});

const fakeHost = recordsHost<DeduplicationReviewRequest>;
const run = { id: "run-1", method: "run", params: input() };

const cancel = { method: "cancel", params: { id: run.id } };
async function conversation(
  respond: Respond<DeduplicationReviewRequest>,
  command: "dedupe" | "validate" = "dedupe",
  params: unknown = pair(),
) {
  const host = fakeHost(respond);
  const done = runHostRecordsProtocol(command, host.input, host.output);
  host.send({ ...run, params });
  const code = await done;
  const final = host.messages.pop()!;
  expect(final.id).toBe(run.id);
  return {
    code,
    methods: host.messages.map((m) => m.method),
    requests: host.messages,
    final,
  };
}

const distinct = { decision: "DISTINCT", rationale: "Separate." };
const wrongSlot = { decisions: { "pair-2": distinct } };
const separate = { decisions: { "pair-1": distinct } };
const missing = { status: "missing_submission" };

const slotHint = "assigned screening pair slots: pair-1.";
const toolHint = "review_validator.submit_decisions";
const invalidSlot = { reviewPending: true, result: wrongSlot };
const pending = { reviewPending: true, result: separate };

test.each([
  [
    "corrects a missing submission",
    { result: missing },
    separate,
    toolHint,
    null,
  ],
  [
    "stops after a second missing submission",
    { result: missing },
    missing,
    toolHint,
    "after correction",
  ],
  ["corrects an invalid slot", invalidSlot, separate, slotHint, null],
  [
    "stops after a second invalid slot",
    invalidSlot,
    wrongSlot,
    slotHint,
    "assigned screening pair slots",
  ],
  ["releases a valid submission", pending, { status: "released" }, null, null],
  [
    "rejects an unknown release receipt",
    pending,
    { status: "unknown" },
    null,
    "released",
  ],
] as const)(
  "the original review %s",
  async (_, first, second, correction, error) => {
    const replies = [first, { result: second }];
    const { code, methods, requests, final } = await conversation(
      ({ id }, send) => send({ id, ...replies.shift() }),
    );
    expect(methods).toEqual([
      "review.run",
      correction ? "review.continue" : "review.release",
    ]);
    const original = requests[0]!;
    const followup = requests[1]!;
    expect(original.params).toMatchObject({
      supportsContinuation: true,
      supportsSubmissionValidation: true,
    });
    expect(followup.id).not.toBe(original.id);
    expect(followup.params!.requestId).toBe(original.params!.requestId);
    if (correction) expect(followup.params!.prompt).toContain(correction);
    expect(code).toBe(error ? 1 : 0);
    expect(final.result).toMatchObject(
      error
        ? {
            groups: [],
            unresolved: [
              { observationId: "a", message: expect.stringContaining(error) },
            ],
          }
        : { groups: [{ observationIds: ["a"] }], unresolved: [] },
    );
  },
);

test("a review that did not advertise pending submissions rejects the envelope flag", async () => {
  expect(
    await conversation(
      ({ id }, send) => send({ id, reviewPending: true, result: {} }),
      "validate",
      {
        version: 1,
        findings: [{ id: "example", finding: { title: "Example" } }],
        context: "Synthetic context.",
        outputSchema: { type: "object" },
      },
    ),
  ).toMatchObject({
    code: 2,
    methods: ["review.run"],
    final: { error: { code: -32600 } },
  });
});

test("raw tool arguments cannot reopen a legacy host's finished review", async () => {
  expect(
    await conversation(({ id }, send) =>
      send({
        id,
        result: { status: "pending_submission", submission: separate },
      }),
    ),
  ).toMatchObject({
    code: 1,
    methods: ["review.run"],
    final: { result: { status: "unresolved", groups: [] } },
  });
});

const rpcError = {
  code: -32001,
  message: "Inconclusive",
  data: { executionMayHaveBeenAccepted: true },
};
test("a host review error reports unresolved without replaying", async () => {
  expect(
    await conversation(({ id }, send) => send({ id, error: rpcError })),
  ).toMatchObject({
    code: 1,
    methods: ["review.run"],
    final: {
      result: {
        status: "unresolved",
        groups: [],
        unresolved: [{ observationId: "a", message: "Inconclusive" }],
      },
    },
  });
});

const failures: [string, number, Respond<DeduplicationReviewRequest>][] = [
  ["wrong id", -32600, (_, send) => send({ id: "wrong", result: separate })],
  [
    "duplicate response",
    -32600,
    ({ id }, send) => {
      const reply = { id, result: separate };
      send(reply);
      send(reply);
    },
  ],
  ["malformed JSON", -32700, (_, __, stream) => stream.write("not-json\n")],
  [
    "both result and error",
    -32600,
    ({ id }, send) => send({ id, result: separate, error: rpcError }),
  ],
  ["missing result", -32600, ({ id }, send) => send({ id })],
  ["second run", -32600, (_, send) => send(run)],
  [
    "unknown cancel",
    -32600,
    (_, send) => send({ ...cancel, params: { id: "unknown" } }),
  ],
  ["EOF", -32000, (_, __, stream) => stream.end()],
  [
    "stream error",
    -32000,
    (_, __, stream) => stream.destroy(new Error("Host read failed")),
  ],
  ["cancellation", -32800, (_, send) => send(cancel)],
];
test.each(failures)(
  "protocol rejects %s without further reviews",
  async (_, code, respond) => {
    expect(await conversation(respond)).toMatchObject({
      code: 2,
      methods: ["review.run"],
      final: { error: { code } },
    });
  },
);

test.each(["SIGINT", "SIGTERM"] as const)(
  "records mode handles %s and removes handlers",
  async (signal) => {
    const signals = new FakeSignals();
    const host = fakeHost(() => signals.emit(signal));
    const deps = dependencies();
    deps.recordsInput = host.input;
    deps.addSignalListener = (name, listener) => signals.add(name, listener);
    deps.removeSignalListener = (name, listener) =>
      signals.remove(name, listener);
    const done = main(
      ["dedupe", "--records"],
      host.output,
      capture().stream,
      deps,
    );
    host.send(run);
    expect(await done).toBe(signal === "SIGINT" ? 130 : 143);
    expect(host.messages.at(-1)?.error?.code).toBe(-32800);
    expect(signals.listeners.get(signal)?.size).toBe(0);
  },
);

test("real CLI pipes exit after a fake-host run without local Codex or state writes", async () => {
  await using temp = await scopedTemporaryDirectory("records-cli-");
  const directory = temp.path;
  const reviews: { review: string; attribution: unknown }[] = [];
  const { messages, code, stderr } = await runHostCli(
    process.execPath,
    [
      fileURLToPath(new URL("../src/cli.ts", import.meta.url)),
      "dedupe",
      "--records",
    ],
    run,
    (message: HostFrame<DeduplicationReviewRequest>, send) => {
      if (message.method !== "review.run") return;
      const review = message.params!;
      expect(review.trustedInstructions).toContain("approved repository");
      expect(review).not.toHaveProperty("findingIds");
      const validate = ajv.compile(review.findingSchema as object);
      const findings = assigned(review);
      expect(validate(findings[0])).toBe(true);
      expect(validate({ ...findings[0], title: "" })).toBe(false);
      expect(findings[0]?.provenance?.["revision"]).toBe("synthetic-revision");
      expect(message.jsonrpc).toBe("2.0");
      expect(message.id).toBe(review.requestId);
      const participants = findings.map((finding) =>
        finding.provenance!["source"]!.slice("synthetic/".length),
      );
      reviews.push({
        review: [review.stage, ...participants].join(":"),
        attribution: review.attribution,
      });
      send({ id: message.id, result: answer(review) });
    },
    {
      cwd: directory,
      env: {
        ...process.env,
        CODEX_CLI_PATH: join(directory, "no-local-codex"),
        CODEX_SECURITY_STATE_DIR: join(directory, "state"),
        CODEX_HOME: join(directory, "home"),
      },
    },
  );
  const attribution = (
    beneficiaryObservationIds: string[],
    contextObservationIds: string[] = [],
  ) => ({ version: 1, beneficiaryObservationIds, contextObservationIds });
  expect(reviews.sort((a, b) => a.review.localeCompare(b.review))).toEqual([
    { review: "pair-review:a:b", attribution: attribution(["a", "b"]) },
    {
      review: "pair-review:c:neighbor",
      attribution: attribution(["c"], ["neighbor"]),
    },
    {
      review: "screening:a:neighbor:b",
      attribution: attribution(["a", "b"], ["neighbor"]),
    },
    {
      review: "screening:c:neighbor",
      attribution: attribution(["c"], ["neighbor"]),
    },
  ]);
  expect(code, stderr).toBe(0);
  expect(stderr).toBe("");
  expect(messages.at(-1)).toEqual({
    jsonrpc: "2.0",
    id: "run-1",
    result: {
      version: 1,
      status: "completed",
      groups: [
        { representativeObservationId: "a", observationIds: ["a", "b"] },
        {
          representativeObservationId: "neighbor",
          observationIds: ["neighbor", "c"],
        },
        { representativeObservationId: "d", observationIds: ["d"] },
      ],
      unresolved: [],
    },
  });
  expect(await readdir(directory)).toEqual([]);
});
test("disconnect before run reports an error without an ID", async () => {
  const host = fakeHost(() => {});
  const done = runHostRecordsProtocol("dedupe", host.input, host.output);
  host.input.end();
  expect(await done).toBe(2);
  expect(host.messages).toMatchObject([{ id: null, error: { code: -32000 } }]);
});

const emptyRecords = {
  version: 1,
  observations: [],
  candidateRelationships: [],
};

test("cancellation settles both a blocked review and its dedupe run", async () => {
  const { input, output, send, messages, writing } = fakeHost();
  let review!: Promise<unknown>, result!: Promise<unknown>;
  const done = runHostProtocol(input, output, {
    label: "Deduplication",
    requestMethod: "review.run",
    run(params, execute, signal) {
      const operation = runRecords(
        params as DeduplicateRecordsInput,
        (request) => (review = execute(request.requestId, request)),
        signal,
      );
      result = operation;
      return operation;
    },
  });
  send(run);
  await writing;
  send(cancel);
  expect(await done).toBe(2);
  await expect(review).rejects.toThrow("Deduplication canceled.");
  await expect(result).rejects.toThrow("Deduplication canceled.");
  expect(output.destroyed).toBe(true);
  expect(messages).toMatchObject([{ method: "review.run" }]);
});

test.each([
  "signal during result",
  "notification during error",
  "result flushed after cancel",
])("cancellation interrupts terminal output (%s)", async (scenario) => {
  const { input, output, send, writing, messages } = fakeHost();
  const controller = new AbortController();
  const done = runHostRecordsProtocol("dedupe", input, output, {
    signal: controller.signal,
  });
  const invalid = scenario === "notification during error";
  send({ ...run, params: invalid ? {} : emptyRecords });
  const flush = await writing;
  if (scenario === "signal during result") controller.abort("SIGTERM");
  else send(cancel);
  if (scenario === "result flushed after cancel") flush();
  expect(await done).toBe(2);
  expect(output.destroyed).toBe(true);
  expect(messages).toMatchObject([
    invalid ? { error: { code: -32602 } } : { result: { status: "completed" } },
  ]);
});

async function openReview(lineFeedOnly: boolean) {
  const first = Promise.withResolvers<HostFrame<DeduplicationReviewRequest>>();
  const host = fakeHost((message) => first.resolve(message));
  const done = runHostRecordsProtocol("dedupe", host.input, host.output, {
    lineFeedOnly,
  });
  host.send({ ...run, params: pair() });
  const request = await first.promise;
  if (lineFeedOnly)
    expect(request).toHaveProperty("capabilities.reviewValidation", 1);
  else expect(request).not.toHaveProperty("capabilities");
  const answer = { jsonrpc: "2.0", id: request.id, result: separate };
  const check = (id: string, result: unknown = separate) => ({
    jsonrpc: "2.0",
    id,
    method: "review.validate",
    params: { requestId: request.id, result },
  });
  return { ...host, done, answer, check };
}

for (const lf of [false, true]) {
  test.each([false, true])(
    `validation respects the advertised framing (lf=${lf}, split CRLF=%p)`,
    async (split) => {
      const { input, messages, done, check } = await openReview(lf);
      const frame = JSON.stringify(check("check"));
      if (split) {
        input.write(frame + "\r");
        if (lf) expect(messages).toHaveLength(1);
        input.write("\n");
      } else input.write(frame + "\r\n");
      expect(messages[1]).toMatchObject(
        lf
          ? { id: "check", result: { valid: true } }
          : { id: "check", error: { code: -32601 } },
      );
      input.write(JSON.stringify({ jsonrpc: "2.0", ...cancel }) + "\r");
      if (lf) {
        expect(messages).toHaveLength(2);
        input.write("\n");
      }
      expect(await done).toBe(2);
      expect(messages[2]).toMatchObject({
        id: run.id,
        error: { code: -32800 },
      });
      if (lf)
        expect(messages[2]).toHaveProperty("error.data.kind", "cancelled");
      else expect(messages[2]).not.toHaveProperty("error.data");
    },
  );

  test.each(["late", "malformed", "stale"])(
    `%s validation is correlated to both requests (lf=${lf})`,
    async (scenario) => {
      const { input, messages, done, check, answer } = await openReview(lf);
      const request = check("check");
      if (scenario === "stale") request.params.requestId = "stale";
      if (scenario === "malformed") request.jsonrpc = "3.0";
      const prefix = scenario === "late" ? JSON.stringify(answer) + "\n" : "";
      input.write(prefix + JSON.stringify(request) + "\r");
      input.write("\n");
      expect(await done).toBe(2);
      expect(
        messages.slice(1).map(({ id, error }) => [id, error?.code]),
      ).toEqual([
        ["check", -32600],
        [run.id, -32600],
      ]);
      for (const message of messages.slice(1)) {
        if (lf)
          expect(message).toHaveProperty(
            "error.data.kind",
            scenario === "late" ? "internal_failure" : "uncertain_acceptance",
          );
        else expect(message).not.toHaveProperty("error.data");
      }
    },
  );
}

test.each(["invalid", "valid", "eof", "duplicate"])(
  "preflight validates the assignment before the final response (%s)",
  async (scenario) => {
    const { input, send, answer, done, messages, check } =
      await openReview(true);
    send(check("first", wrongSlot));
    expect(messages[1]).toMatchObject({
      id: "first",
      result: {
        valid: false,
        failure: {
          kind: "invalid_decisions",
          message: expect.stringContaining(slotHint),
        },
      },
    });
    send(check("second"));
    await new Promise<void>((resolve) => setImmediate(resolve));
    expect(messages[2]).toMatchObject({
      id: "second",
      result: { valid: true },
    });
    if (scenario === "eof") input.end(JSON.stringify(answer) + "\r");
    else if (scenario === "duplicate") send(check("first"));
    else send(scenario === "valid" ? answer : { ...answer, result: wrongSlot });
    expect(await done).toBe(scenario === "valid" ? 0 : 2);
    const final = messages.at(-1)!;
    expect(final.id).toBe(run.id);
    if (scenario === "valid")
      expect(final.result).toMatchObject({
        status: "completed",
        groups: [{ observationIds: ["a"] }],
      });
    else
      expect(final.error).toMatchObject({
        code:
          scenario === "invalid"
            ? -32602
            : scenario === "eof"
              ? -32000
              : -32600,
        data: {
          kind:
            scenario === "invalid"
              ? "invalid_decisions"
              : "uncertain_acceptance",
        },
      });
    expect(messages.filter((message) => message.method)).toHaveLength(1);
  },
);

test.each(["transient_rejection", "permanent_rejection", "future_kind"])(
  "typed %s preserves the host receipt when cancellation follows",
  async (kind) => {
    const { input, answer, done, messages } = await openReview(false);
    const data = { feedbackVersion: 1, kind, detail: "synthetic" };
    const error = { code: -32009, message: "Host rejected review", data };
    input.write(
      JSON.stringify({ jsonrpc: "2.0", id: answer.id, error }) +
        "\r\n" +
        JSON.stringify({ jsonrpc: "2.0", ...cancel }) +
        "\r",
    );
    expect(await done).toBe(2);
    expect(messages.slice(1)).toMatchObject([
      {
        id: run.id,
        error: {
          code: error.code,
          data: {
            kind: kind === "future_kind" ? "uncertain_acceptance" : kind,
            host: { code: error.code, data },
          },
        },
      },
    ]);
  },
);

test("the CLI advertises preflight while retaining review.release for pending submissions", async () => {
  let requestId = "";
  const { code, messages, stderr } = await runHostCli(
    process.execPath,
    [
      fileURLToPath(new URL("../src/cli.ts", import.meta.url)),
      "dedupe",
      "--records",
    ],
    { ...run, params: pair() },
    (message: HostFrame<DeduplicationReviewRequest>, send) => {
      if (message.method === "review.run") {
        requestId = message.params!.requestId;
        expect(message).toHaveProperty("capabilities.reviewValidation", 1);
        send({
          method: "review.validate",
          id: "check",
          params: { requestId, result: separate },
        });
      } else if (message.id === "check") {
        expect(message.result).toEqual({ valid: true });
        send({ id: requestId, ...pending });
      } else if (message.method === "review.release") {
        expect(message.params!.requestId).toBe(requestId);
        expect(message).not.toHaveProperty("capabilities");
        send({ id: message.id, result: { status: "released" } });
      }
    },
    { env: { ...process.env, CODEX_SECURITY_RECORDS_FRAMING: "lf" } },
  );
  expect(code, stderr).toBe(0);
  expect(messages).toHaveLength(4);
  expect(messages.at(-1)).toMatchObject({
    id: run.id,
    result: { status: "completed" },
  });
});

test("malformed UTF-8 cannot change a decision after successful preflight", async () => {
  const { send, check, answer, messages, done, input } = await openReview(true);
  send(check("check"));
  const [prefix, suffix] = JSON.stringify(answer).split("Separate.");
  input.write(
    Buffer.concat([
      Buffer.from(prefix!),
      Buffer.of(0xff),
      Buffer.from(suffix! + "\n"),
    ]),
  );
  expect(await done).toBe(2);
  expect(messages.slice(1)).toMatchObject([
    { id: "check", result: { valid: true } },
    {
      id: run.id,
      error: { code: -32700, data: { kind: "uncertain_acceptance" } },
    },
  ]);
});

test.each(["check", "final"])(
  "contradictory slots cannot pass a %s frame",
  async (stage) => {
    const { input, check, answer, messages, done } = await openReview(true);
    const frame = stage === "check" ? check("check") : answer;
    const raw = JSON.stringify(frame).replace(
      '"pair-1":',
      '"pair-1":{"decision":"SAME","rationale":"same"},"pair-\\u0031":',
    );
    input.end(raw + "\n");
    expect(await done).toBe(2);
    expect(messages[1]).toMatchObject({
      id: stage === "check" ? "check" : run.id,
      error: { code: -32600 },
    });
  },
);

test("validation IDs remain unique when screening advances to pair review", async () => {
  const host = fakeHost((message, send) => {
    const result = answer(message.params!);
    send({
      method: "review.validate",
      id: "check",
      params: { requestId: message.id, result },
    });
    setImmediate(() => send({ id: message.id, result }));
  });
  const done = runHostRecordsProtocol("dedupe", host.input, host.output, {
    lineFeedOnly: true,
  });
  host.send({ ...run, params: pair() });
  expect(await done).toBe(2);
  expect(host.messages.slice(-2)).toMatchObject([
    { id: "check", error: { code: -32600 } },
    { id: run.id, error: { code: -32600 } },
  ]);
});

test("a queued validation is answered before the run is canceled", async () => {
  const { send, check, messages, done } = await openReview(true);
  send(check("first"));
  send(check("queued"));
  send(cancel);
  expect(await done).toBe(2);
  expect(messages.slice(1)).toMatchObject([
    { id: "first", result: { valid: true } },
    { id: "queued", error: { code: -32800, data: { kind: "cancelled" } } },
    { id: run.id, error: { code: -32800, data: { kind: "cancelled" } } },
  ]);
});

test("validator faults terminate both requests without suggesting a correction", async () => {
  const host = fakeHost((message, send) =>
    send({
      jsonrpc: "2.0",
      id: "check",
      method: "review.validate",
      params: { requestId: message.id, result: separate },
    }),
  );
  const done = runHostProtocol(host.input, host.output, {
    label: "Deduplication",
    requestMethod: "review.run",
    feedback: new ReviewFeedback(true),
    async run(_params, execute) {
      await execute("review", {}, undefined, {
        validate() {
          throw new Error("Validator unavailable");
        },
      });
      return { status: "completed" };
    },
  });
  host.send(run);
  expect(await done).toBe(2);
  const error = {
    code: -32603,
    message: "Validator unavailable",
    data: { kind: "internal_failure" },
  };
  expect(host.messages.slice(1)).toMatchObject([
    { id: "check", error },
    { id: run.id, error },
  ]);
});

test.each([false, true])(
  "validation before any run returns only a null-ID error (lf=%p)",
  async (lineFeedOnly) => {
    const host = fakeHost(() => {});
    const done = runHostRecordsProtocol("dedupe", host.input, host.output, {
      lineFeedOnly,
    });
    host.send({
      jsonrpc: "2.0",
      id: "early",
      method: "review.validate",
      params: { requestId: "unknown", result: separate },
    });
    expect(await done).toBe(2);
    expect(host.messages).toMatchObject([
      { id: null, error: { code: -32600 } },
    ]);
    expect(host.messages).toHaveLength(1);
  },
);

test.each([false, true])(
  "invalid merged findings name the failing field in both receipts (imported=%p)",
  async (imported) => {
    const params = pair();
    if (imported)
      params.observations = [importedRecord("a"), importedRecord("b")];
    const host = fakeHost((message, send) => {
      const { id, jsonrpc } = message;
      if (message.params!.stage === "screening")
        return send({ id, jsonrpc, result: answer(message.params!) });
      const finding = assigned(message.params!)[0]!;
      const result = {
        decision: "SAME",
        rationale: "Synthetic",
        canonicalFindingId: finding.findingId,
        mergedFinding: { ...finding, title: 1 },
      };
      send({
        jsonrpc,
        id: "check",
        method: "review.validate",
        params: { requestId: id, result },
      });
      send({ jsonrpc, id, result });
    });
    const done = runHostRecordsProtocol("dedupe", host.input, host.output, {
      lineFeedOnly: true,
    });
    host.send({ ...run, params });
    expect(await done).toBe(2);
    const failure = {
      kind: "invalid_decisions",
      message: expect.stringContaining("/title"),
    };
    expect(host.messages.slice(-2)).toMatchObject([
      { id: "check", result: { valid: false, failure } },
      { id: run.id, error: { code: -32602, data: failure } },
    ]);
  },
);
