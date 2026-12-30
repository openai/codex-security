import { hash } from "node:crypto";
import { defaultSeverityRubric } from "../src/default-severity-rubric.js";
import { bundledSeverityRubric } from "../src/severity-rubric.js";
import { recordingCodex } from "./support/codex.js";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import Ajv2020 from "ajv/dist/2020.js";
import { afterEach, expect, spyOn, test } from "bun:test";
import {
  classifySeverity,
  classifySeverityInternal,
  type SeverityClassificationCheckpoint,
  type SeverityAssessment,
  validateSeverityClassification,
  type SeverityClassificationFinding,
} from "../src/classify-severity.js";
import { useTestDirectory } from "./support/temporary-directories.js";

const temporaryDirectory = useTestDirectory(
  afterEach,
  "severity-policy-",
  false,
);

async function document(contents: string): Promise<string> {
  const directory = await temporaryDirectory();
  const path = join(directory, "policy.md");
  await writeFile(path, contents);
  return path;
}

const finding: SeverityClassificationFinding = {
  findingId: "finding-example",
  occurrenceId: "occurrence-example",
  title: "Example boundary violation",
  summary:
    "A documented lower-trust caller can read bounded operational metadata.",
  severity: { level: "high", rationale: "Original assessment" },
  evidence: "The response contains counters and no protected content.",
};
const assessed = {
  findingId: finding.findingId,
  decision: "assessed",
  level: "medium",
  rubricLabel: "MEDIUM",
  rationale:
    "The demonstrated read crosses a boundary but exposes only bounded metadata.",
  confidence: "high",
  reviewTrigger: "Protected content in the response would increase severity.",
};

const optInEnvironment = { CODEX_SECURITY_ENABLE_REMOTE_SEVERITY_RUBRIC: "1" };
const remoteConfig = {
  name: "codex_security_default_severity_rubric",
  value: { markdown: "Apply this updated severity rubric.", revision: 2 },
};

test.each([undefined, "true", " 1"])(
  "uses the bundled rubric for imported findings without remote opt-in (%p)",
  async (value) => {
    using request = spyOn(globalThis, "fetch").mockResolvedValue(
      Response.json(remoteConfig),
    );
    const {
      severity: _severity,
      occurrenceId: _occurrenceId,
      ...imported
    } = finding;
    const { codex, calls } = recordingCodex(assessed);
    const result = await classifySeverity([imported], {
      codex,
      classificationRuns: 1,
      environment: { CODEX_SECURITY_ENABLE_REMOTE_SEVERITY_RUBRIC: value },
    });
    expect(request).not.toHaveBeenCalled();
    expect(calls).toHaveLength(1);
    expect(JSON.parse(calls[0]!.prompt.split("\n\n").at(-1)!).rubric).toEqual([
      defaultSeverityRubric,
    ]);
    expect(result).toMatchObject({
      classificationRuns: 1,
      rubricRevision: bundledSeverityRubric.revision,
      rubricSha256: hash("sha256", defaultSeverityRubric),
      assessments: [{ occurrenceId: null, level: "medium" }],
    });
  },
);

test("opt-in fetches only the named config once for all reviews", async () => {
  using request = spyOn(globalThis, "fetch").mockResolvedValue(
    Response.json(remoteConfig),
  );
  const { codex, calls } = recordingCodex(assessed);
  const result = await classifySeverity([finding], {
    codex,
    environment: optInEnvironment,
  });
  expect(request).toHaveBeenCalledTimes(1);
  const configRequest = new Request(...request.mock.calls[0]!);
  expect(configRequest.url).toBe("https://ab.chatgpt.com/v1/get_config");
  expect(configRequest.method).toBe("POST");
  expect(configRequest.headers.has("authorization")).toBe(false);
  expect(await configRequest.json()).toEqual({
    configName: remoteConfig.name,
    statsigMetadata: { exposureLoggingDisabled: true },
  });
  expect(calls).toHaveLength(3);
  for (const { prompt } of calls) {
    expect(JSON.parse(prompt.split("\n\n").at(-1)!).rubric).toEqual([
      remoteConfig.value.markdown,
    ]);
  }
  expect(result.rubricSha256).toBe(hash("sha256", remoteConfig.value.markdown));
  expect(result.rubricRevision).toBe(remoteConfig.value.revision);
});

test.each([
  ["an unavailable service", new Response(null, { status: 503 })],
  [
    "a blank policy",
    Response.json({ ...remoteConfig, value: { markdown: " ", revision: 2 } }),
  ],
  ["a network error", new TypeError("Offline")],
] as const)(
  "falls back to the bundled rubric on %s",
  async (_scenario, failure) => {
    using request = spyOn(globalThis, "fetch");
    if (failure instanceof Error) request.mockRejectedValue(failure);
    else request.mockResolvedValue(failure);
    const { codex, calls } = recordingCodex(assessed);
    const result = await classifySeverity([finding], {
      codex,
      environment: optInEnvironment,
      classificationRuns: 1,
    });
    expect(request).toHaveBeenCalledTimes(1);
    expect(JSON.parse(calls[0]!.prompt.split("\n\n").at(-1)!).rubric).toEqual([
      defaultSeverityRubric,
    ]);
    expect(result.rubricSha256).toBe(hash("sha256", defaultSeverityRubric));
    expect(result.rubricRevision).toBe(bundledSeverityRubric.revision);
  },
);

test("cancellation while reading the remote rubric stops the reviews", async () => {
  const controller = new AbortController();
  const reason = new Error("Canceled reclassification");
  const response = Response.json(remoteConfig);
  using read = spyOn(response, "json").mockImplementation(async () => {
    controller.abort(reason);
    return remoteConfig;
  });
  using request = spyOn(globalThis, "fetch").mockResolvedValue(response);
  const { codex, calls } = recordingCodex(assessed);
  await expect(
    classifySeverity([finding], {
      codex,
      signal: controller.signal,
      environment: optInEnvironment,
    }),
  ).rejects.toBe(reason);
  expect(request).toHaveBeenCalledTimes(1);
  expect(read).toHaveBeenCalledTimes(1);
  expect(calls).toHaveLength(0);
});

test("supplies complete evidence and separate policy/context to a restricted structured Codex turn", async () => {
  using request = spyOn(globalThis, "fetch").mockResolvedValue(
    Response.json(remoteConfig),
  );
  const rubricPath = await document(
    "Assign MEDIUM to bounded unauthorized metadata reads.",
  );
  const knowledge = await document("The counters contain no customer data.");
  const { codex, calls } = recordingCodex(assessed);
  const signal = new AbortController().signal;
  const result = await classifySeverity([finding], {
    environment: optInEnvironment,
    rubricPath,
    knowledgeBasePaths: [knowledge],
    codex,
    signal,
    model: "synthetic-model",
    reasoningEffort: "future-effort",
  });
  expect(request).not.toHaveBeenCalled();
  expect(result.assessments[0]).toMatchObject({
    ...assessed,
    source: "rubric",
  });
  expect(result.rubricSha256).toBe(
    hash("sha256", "Assign MEDIUM to bounded unauthorized metadata reads."),
  );
  expect(result.rubricRevision).toBeUndefined();
  expect(result.knowledgeBaseSha256).toBe(
    hash("sha256", '["The counters contain no customer data."]'),
  );
  expect(calls).toHaveLength(3);
  expect(new Set(calls.map((call) => call.thread)).size).toBe(3);
  expect(new Set(calls.map((call) => call.prompt)).size).toBe(1);
  expect(JSON.parse(calls[0]!.prompt.split("\n\n").at(-1)!)).toEqual({
    rubric: ["Assign MEDIUM to bounded unauthorized metadata reads."],
    knowledgeBase: ["The counters contain no customer data."],
    finding,
  });
  expect(calls[0]!.thread).toMatchObject({
    threadSource: "security_severity_classification",
    model: "synthetic-model",
    modelReasoningEffort: "future-effort",
    sandboxMode: "read-only",
    approvalPolicy: "never",
    networkAccessEnabled: false,
    webSearchMode: "disabled",
  });
  expect(calls[0]!.turn.signal).toBe(signal);
  expect(calls[0]!.turn.outputSchema).toMatchObject({
    type: "object",
    additionalProperties: false,
  });
  expect(finding.severity!.level).toBe("high");
  expect(result.assessments[0]?.occurrenceId).toBe("occurrence-example");
  expect(validateSeverityClassification(result, [finding])).toEqual(result);
  expect(() =>
    validateSeverityClassification(result, [
      { ...finding, summary: "Different evidence" },
    ]),
  ).toThrow("does not match");
  expect(() =>
    validateSeverityClassification(
      { ...result, assessments: result.assessments.concat(result.assessments) },
      [finding],
    ),
  ).toThrow("does not match");
});

test("a review and its checkpoint use the original finding even if its caller mutates it", async () => {
  const original = { ...finding, evidence: { source: "original" } };
  const mutable = structuredClone(original);
  const saved: SeverityAssessment[] = [];
  const checkpoint: SeverityClassificationCheckpoint = {
    async load() {
      return saved;
    },
    async save(input, assessment) {
      expect(input).toEqual(original);
      saved.push(assessment);
    },
  };
  const { codex, calls } = recordingCodex(() => {
    mutable.occurrenceId = "changed";
    mutable.evidence.source = "changed";
    return assessed;
  });
  const classify = (input: SeverityClassificationFinding) =>
    classifySeverityInternal(
      [input],
      { codex, classificationRuns: 1 },
      "sdk",
      checkpoint,
    );
  const result = await classify(mutable);
  expect(validateSeverityClassification(result, [original])).toEqual(result);
  expect((await classify(original)).assessments).toEqual(result.assessments);
  expect(calls).toHaveLength(1);
});

test("represents policy exclusions independently from Low", async () => {
  const rubricPath = await document("Exclude administrative records.");
  const excluded = {
    ...assessed,
    decision: "excluded",
    level: null,
    rubricLabel: null,
    rationale: "This record is an administrative tracker.",
    confidence: null,
    reviewTrigger: null,
  };
  const { codex, calls } = recordingCodex(excluded);
  const result = await classifySeverity([finding], { rubricPath, codex });
  // Codex consumes JSON Schema, without OpenAPI's nullable extension.
  const validate = new Ajv2020()
    .removeKeyword("nullable")
    .compile(calls[0]!.turn.outputSchema as object);
  expect(validate(excluded)).toBe(true);
  expect(validate(assessed)).toBe(true);
  expect(validate({ ...assessed, level: "severe" })).toBe(false);
  expect(result.assessments[0]).toMatchObject({
    decision: "excluded",
    level: null,
  });
  expect(validateSeverityClassification(result, [finding])).toEqual(result);
});

test("rubric directories retain the ordered document digest without a revision", async () => {
  const directory = await temporaryDirectory();
  const policies = Array.from("ABCDEFGHIJK", (letter) => `Policy ${letter}`);
  for (const policy of policies.toReversed())
    await writeFile(join(directory, `${policy}.md`), policy);
  const result = await classifySeverity([], { rubricPath: directory });
  expect(result.rubricSha256).toBe(hash("sha256", JSON.stringify(policies)));
  expect(result.rubricRevision).toBeUndefined();
});

test("cancellation and invalid inputs cannot produce a successful classification", async () => {
  const controller = new AbortController();
  const reason = new Error("Canceled classification");
  controller.abort(reason);
  await expect(
    classifySeverity([finding], { signal: controller.signal }),
  ).rejects.toBe(reason);
  await expect(classifySeverity([finding, finding])).rejects.toThrow(
    "unique finding IDs",
  );
  const rubricPath = await document(" ");
  await expect(classifySeverity([finding], { rubricPath })).rejects.toThrow(
    "must not be empty",
  );
  expect((await classifySeverity([])).assessments).toEqual([]);
});

test("votes independently for each imported report and retains the winning answer", async () => {
  const rubricPath = await document("Classify using the supplied evidence.");
  const second = { ...finding, findingId: "second-finding" };
  const responses = [
    { ...assessed, level: "low", rationale: "First low answer" },
    { ...assessed, level: "high" },
    { ...assessed, level: "low", rationale: "Second low answer" },
    ...["medium", "critical", "high"].map((level) => ({
      ...assessed,
      findingId: second.findingId,
      level,
    })),
  ];
  const { codex, calls } = recordingCodex(
    (call: number) => responses[call - 1],
  );
  const result = await classifySeverity([finding, second], {
    rubricPath,
    codex,
  });
  expect(calls).toHaveLength(6);
  expect(result.assessments).toMatchObject([
    { level: "low", rationale: "First low answer" },
    { level: "critical", findingId: second.findingId },
  ]);
  expect(
    calls.map(
      ({ prompt }) =>
        JSON.parse(prompt.split("\n\n").at(-1)!).finding.findingId,
    ),
  ).toEqual([
    finding.findingId,
    finding.findingId,
    finding.findingId,
    second.findingId,
    second.findingId,
    second.findingId,
  ]);
});

test.each([
  [2, new Error("review failed"), "review failed"],
  [3, "invalid JSON", "invalid assessment"],
  [10, { ...assessed, findingId: "other" }, "invalid assessment"],
  [4, { ...assessed, rubricLabel: null }, "invalid assessment"],
] as const)(
  "rejects a partial vote after failure on review %i",
  async (failedRun, failure, message) => {
    const { codex, calls } = recordingCodex((run: number) => {
      if (run !== failedRun) return assessed;
      if (failure instanceof Error) throw failure;
      return failure;
    });
    await expect(
      classifySeverity([finding], { codex, classificationRuns: 10 }),
    ).rejects.toThrow(message);
    expect(calls).toHaveLength(failedRun);
  },
);

test.each([2, 3])(
  "cancellation after review %p stops classification",
  async (canceledRun) => {
    const controller = new AbortController();
    const { codex, calls } = recordingCodex((call: number) => {
      if (call === canceledRun) controller.abort(new Error("Stopped"));
      return assessed;
    });
    await expect(
      classifySeverity([finding], {
        codex,
        signal: controller.signal,
      }),
    ).rejects.toThrow("Stopped");
    expect(calls).toHaveLength(canceledRun);
  },
);

test.each([0, 11, 1.5])(
  "rejects invalid local run count %p before model work",
  async (classificationRuns) => {
    const { codex, calls } = recordingCodex(assessed);
    await expect(
      classifySeverity([finding], { codex, classificationRuns }),
    ).rejects.toThrow();
    expect(calls).toHaveLength(0);
  },
);
