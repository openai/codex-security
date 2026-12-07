import { hash } from "node:crypto";
import { defaultSeverityRubric } from "../src/default-severity-rubric.js";
import { severityModel, severityInput } from "./support/severity-model.js";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import Ajv2020 from "ajv/dist/2020.js";
import { afterEach, expect, spyOn, test } from "bun:test";
import {
  classifySeverity,
  validateSeverityClassification,
  type SeverityClassificationFinding,
} from "../src/classify-severity.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures(
  "severity-policy-",
  false,
);
afterEach(cleanup);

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

test.each([undefined, "0", "true", " 1"])(
  "uses the bundled rubric without contacting Statsig when the flag is %j",
  async (value) => {
    using request = spyOn(globalThis, "fetch").mockResolvedValue(
      Response.json(remoteConfig),
    );
    const { codex, calls } = severityModel(assessed);
    const original = structuredClone(finding);
    const result = await classifySeverity([finding], {
      codex,
      environment: { CODEX_SECURITY_ENABLE_REMOTE_SEVERITY_RUBRIC: value },
    });
    expect(request).not.toHaveBeenCalled();
    expect(calls.map((call) => severityInput(call).rubric)).toEqual(
      Array(3).fill([defaultSeverityRubric]),
    );
    expect(result).toMatchObject({
      rubricSha256: hash("sha256", defaultSeverityRubric),
      rubricRevision: 1,
      assessments: [
        { ...assessed, occurrenceId: finding.occurrenceId, source: "rubric" },
      ],
    });
    expect(finding).toEqual(original);
    expect(
      validateSeverityClassification(JSON.parse(JSON.stringify(result)), [
        finding,
      ]),
    ).toEqual(result);
  },
);

test("opt-in fetches only the named config once for all reviews", async () => {
  using request = spyOn(globalThis, "fetch").mockResolvedValue(
    Response.json(remoteConfig),
  );
  const { codex, calls } = severityModel(assessed);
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
  for (const input of calls.map(severityInput)) {
    expect(input.rubric).toEqual([remoteConfig.value.markdown]);
  }
  expect(result.rubricSha256).toBe(hash("sha256", remoteConfig.value.markdown));
  expect(result.rubricRevision).toBe(remoteConfig.value.revision);
});

const limit = "é".repeat(98_304);
const policyResponse = (markdown: string) =>
  Response.json({ ...remoteConfig, value: { markdown, revision: 2 } });
test.each([
  ["HTTP 503", new Response(null, { status: 503 }), false],
  ["blank policy", policyResponse(" "), false],
  ["network error", new TypeError("Offline"), false],
  ["196608 UTF-8 bytes", policyResponse(limit), true],
  ["one extra byte", policyResponse(limit + "x"), false],
  ["unpaired surrogate", policyResponse("invalid\uD800"), false],
  ["embedded NUL", policyResponse("binary\u0000"), false],
] as const)(
  "applies the eligible rubric after %s",
  async (_, response, accepted) => {
    using request = spyOn(globalThis, "fetch");
    if (response instanceof Error) request.mockRejectedValue(response);
    else request.mockResolvedValue(response);
    const { codex, calls } = severityModel(assessed);
    const result = await classifySeverity([finding], {
      codex,
      environment: optInEnvironment,
      classificationRuns: 1,
    });
    const markdown = accepted ? limit : defaultSeverityRubric;
    expect(request).toHaveBeenCalledTimes(1);
    expect(calls.map((call) => severityInput(call).rubric)).toEqual([
      [markdown],
    ]);
    expect(result).toMatchObject({
      rubricSha256: hash("sha256", markdown),
      rubricRevision: accepted ? 2 : 1,
    });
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
  const { codex, calls } = severityModel(assessed);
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
  const { codex, calls } = severityModel(assessed);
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
  expect(severityInput(calls[0]!)).toEqual({
    rubric: ["Assign MEDIUM to bounded unauthorized metadata reads."],
    knowledgeBase: ["The counters contain no customer data."],
    finding,
  });
  expect(calls[0]!.prompt).not.toContain(defaultSeverityRubric);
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
  const { codex, calls } = severityModel(excluded);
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
  await writeFile(join(directory, "01.md"), "First policy");
  await writeFile(join(directory, "02.md"), "Second policy");
  const result = await classifySeverity([], { rubricPath: directory });
  expect(result.rubricSha256).toBe(
    hash("sha256", '["First policy","Second policy"]'),
  );
  expect(result.rubricRevision).toBeUndefined();
});

test("persisted assessments require matching finding evidence and consistent dispositions", async () => {
  const { codex } = severityModel(assessed);
  const result = await classifySeverity([finding], { codex });
  const saved = result.assessments[0]!;
  const verify = (assessments: typeof result.assessments, report = finding) =>
    validateSeverityClassification({ ...result, assessments }, [report]);
  expect(() =>
    verify([saved], { ...finding, summary: "Different evidence" }),
  ).toThrow("does not match");
  expect(() => verify([saved, saved])).toThrow("does not match");
  for (const change of [
    { occurrenceId: "wrong" },
    { level: null },
    { rubricLabel: null },
    { decision: "excluded", level: null },
    { decision: "excluded", rubricLabel: null },
    { source: "existing-severity", level: "high" },
  ] as const) {
    expect(() => verify([{ ...saved, ...change }])).toThrow("does not match");
  }
  const inherited = {
    ...saved,
    source: "existing-severity",
    level: "high",
    rubricLabel: null,
  } as const;
  const legacy = { ...result, rubricSha256: null, assessments: [inherited] };
  expect(validateSeverityClassification(legacy, [finding])).toEqual(legacy);
  for (const change of [
    { level: "low" },
    { decision: "excluded", level: null },
  ] as const)
    expect(() =>
      validateSeverityClassification(
        { ...legacy, assessments: [{ ...inherited, ...change }] },
        [finding],
      ),
    ).toThrow("does not match");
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
  const {
    severity: _severity,
    occurrenceId: _occurrence,
    ...imported
  } = finding;
  const second = { ...imported, findingId: "second-finding" };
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
  const { codex, calls } = severityModel((call: number) => responses[call - 1]);
  const result = await classifySeverity([finding, second], { codex });
  expect(calls).toHaveLength(6);
  expect(result.assessments).toMatchObject([
    { level: "low", rationale: "First low answer" },
    { level: "critical", findingId: second.findingId, occurrenceId: null },
  ]);
  expect(calls.map((call) => severityInput(call).finding.findingId)).toEqual([
    finding.findingId,
    finding.findingId,
    finding.findingId,
    second.findingId,
    second.findingId,
    second.findingId,
  ]);
});

test.each([
  ["unparseable response", 2, "not json"],
  ["invalid severity", 1, { ...assessed, level: "severe" }],
  ["wrong finding", 10, { ...assessed, findingId: "wrong" }],
  ["review failure", 3, new Error("Review failed")],
] as const)(
  "discards earlier votes after %s at review %i",
  async (_, failedRun, response) => {
    const { codex, calls } = severityModel((ordinal) => {
      if (ordinal !== failedRun) return assessed;
      if (response instanceof Error) throw response;
      return response;
    });
    const operation = classifySeverity([finding], {
      codex,
      classificationRuns: Math.max(3, failedRun),
    });
    if (response instanceof Error)
      await expect(operation).rejects.toBe(response);
    else await expect(operation).rejects.toThrow("invalid assessment");
    expect(calls).toHaveLength(failedRun);
  },
);

test.each([1, 2, 3])(
  "cancellation after review %p stops classification",
  async (canceledRun) => {
    const controller = new AbortController();
    const { codex, calls } = severityModel((call: number) => {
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
    const { codex, calls } = severityModel(assessed);
    await expect(
      classifySeverity([finding], { codex, classificationRuns }),
    ).rejects.toThrow();
    expect(calls).toHaveLength(0);
  },
);
