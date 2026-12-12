import { expect, test } from "bun:test";
import {
  normalizeSemgrepFindings as normalizeJson,
  normalizeSemgrepSarif as normalizeSarif,
} from "../src/index.js";
import {
  semgrepJson,
  semgrepPercentPathReports,
  semgrepSarif,
} from "./support/semgrep-import-fixtures.js";

test("Semgrep JSON preserves source severity, findings, source assertions and report metadata", () => {
  const input = semgrepJson();
  const original = structuredClone(input);
  const output = normalizeSemgrepFindings(input);
  expect(input).toEqual(original);
  expect(output.excluded).toEqual([]);
  expect(output.findings[0]!.evidence).toMatchObject({
    title: "example.synthetic-rule",
    severity: "critical",
    locations: [{ path: "src/example.ts", line: 3 }],
    source_data: {
      result: original.results[0],
      report: { version: original.version, errors: [] },
    },
  });
  expect(output.findings[0]!.evidence).not.toHaveProperty("assessment");
});

test.each([
  ["ERROR", "high"],
  ["WARNING", "medium"],
  ["INFO", "low"],
  ["CRITICAL", "critical"],
  ["HIGH", "high"],
  ["MEDIUM", "medium"],
  ["LOW", "low"],
  ["EXPERIMENT", "unknown"],
  ["constructor", "unknown"],
  ["__proto__", "unknown"],
] as const)("maps severity %s to %s", (inputLevel, expected) => {
  const input = semgrepJson();
  input.results[0]!.extra.severity = inputLevel!;
  expect(normalizeSemgrepFindings(input).findings[0]!.evidence.severity).toBe(
    expected,
  );
});

test("the Semgrep SARIF adapter requires self-contained results", () => {
  const report = semgrepSarif();
  Object.assign(report.runs[0]!, {
    externalPropertyFileReferences: {
      results: [{ location: { uri: "more.sarif" } }],
    },
  });
  expect(() => normalizeSemgrepSarif(report)).toThrow("self-contained");
});

test("SARIF retains complete selected rule, suppressions and dataflow", () => {
  const input = semgrepSarif();
  Object.assign(input.runs[0]!, {
    artifacts: [
      {
        location: { uri: "unused", uriBaseId: "%SRCROOT%" },
        contents: { text: "x".repeat(270_000) },
      },
    ],
  });
  const output = normalizeSemgrepFindings(input);
  expect(
    output.findings[0]!.evidence.source_data?.["runContext"],
  ).not.toHaveProperty("artifacts");
  expect(output.findings[0]!.evidence).toMatchObject({
    severity: "high",
    source_data: {
      result: input.runs[0]!.results[0],
      rule: input.runs[0]!.tool.driver.rules[0],
    },
  });
});

test.each([
  [[], null],
  [[undefined], "suppressed"],
  [["rejected", "underReview"], null],
  [["rejected", "accepted"], "suppressed"],
] as const)(
  "SARIF suppression statuses %p preserve the source decision",
  (statuses, expected) => {
    const input: any = semgrepSarif();
    input.runs[0].results[0].suppressions = statuses.map((status) => ({
      kind: "inSource",
      ...(status === undefined ? {} : { status }),
    }));
    const [row] = normalizeSemgrepFindings(input).findings;
    expect(row?.evidence.details?.source_status).toBe(expected);
  },
);

test("a zero-result Semgrep report must retain its errors array", () => {
  const { errors, ...input } = semgrepJson();
  expect(normalizeSemgrepFindings(input).findings).toHaveLength(1);
  expect(() => normalizeSemgrepFindings({ ...input, results: [] })).toThrow(
    "errors array",
  );
  expect(normalizeSemgrepFindings({ ...input, results: [], errors }).read).toBe(
    0,
  );
});

test("failed scans and unrelated SARIF producers fail before publishing partial results", () => {
  const input: any = semgrepJson();
  input.errors = [{ message: "Scan incomplete" }];
  expect(() => normalizeSemgrepFindings(input)).toThrow("scan errors");
  const sarif = semgrepSarif();
  sarif.runs[0]!.invocations[0]!.executionSuccessful = false;
  expect(() => normalizeSemgrepFindings(sarif)).toThrow("unsuccessful");
  Object.assign(sarif.runs[0]!.invocations[0]!, {
    executionSuccessful: true,
    toolExecutionNotifications: [
      {
        level: "warning",
        message: { text: "A source file could not be analyzed" },
      },
    ],
  });
  expect(() => normalizeSemgrepFindings(sarif)).toThrow(
    "scan error notifications",
  );
  sarif.runs[0]!.tool.driver.name = "other";
  expect(() => normalizeSemgrepFindings(sarif)).toThrow(
    "Semgrep SARIF producer",
  );
});

test("lazy SDK metadata retains the artifact named by the Semgrep document", () => {
  const input = semgrepSarif();
  const run = input.runs[0]!;
  const artifacts = [
    { location: { uri: "src/generated.ts", uriBaseId: "%SRCROOT%" } },
  ];
  Object.assign(run, { artifacts });
  let driverReady = false;
  const description = {
    get text() {
      driverReady = true;
      return "Loaded";
    },
  };
  const invocation = {
    executionSuccessful: true,
    get workingDirectory() {
      return driverReady ? { index: 0 } : {};
    },
  };
  Object.assign(run.tool.driver, { shortDescription: description });
  Object.assign(input, {
    inlineExternalProperties: [{ invocations: [invocation] }],
  });
  const output = normalizeSemgrepSarif(input);
  expect(output.excluded).toEqual([]);
  expect(output.findings[0]!.evidence.source_data).toMatchObject({
    documentContext: {
      inlineExternalProperties: [
        { invocations: [{ workingDirectory: { index: 0 } }] },
      ],
    },
    runContext: { artifacts },
  });
});

test("Semgrep keeps inventory referenced by a driver location", () => {
  const input = semgrepSarif();
  const run = input.runs[0]!;
  const artifacts = [{ location: { uri: "driver.ts" } }];
  Object.assign(run, { artifacts });
  Object.assign(run.tool.driver, { locations: [{ index: 0 }] });
  expect(
    normalizeSemgrepSarif(input).findings[0]?.evidence.source_data,
  ).toMatchObject({ runContext: { artifacts } });
});

test("all duplicate fingerprints are excluded even when one result is invalid", () => {
  const input = semgrepJson();
  input.results.push(structuredClone(input.results[0]!));
  input.results[1]!.extra.message = "x".repeat(65537);
  const output = normalizeSemgrepFindings(input);
  expect(output.findings).toEqual([]);
  expect(output.excluded).toHaveLength(2);
  const sarif: any = semgrepSarif();
  sarif.runs[0].results.push(structuredClone(sarif.runs[0].results[0]));
  delete sarif.runs[0].results[1].message;
  expect(normalizeSemgrepFindings(sarif).findings).toEqual([]);
});

test("unknown paths stay raw and invalid ranges are excluded", () => {
  const input = semgrepJson();
  input.results[0]!.path = "../outside.ts";
  expect(
    normalizeSemgrepFindings(input).findings[0]!.evidence.locations,
  ).toEqual([]);
  input.results[0]!.start.line = 0;
  expect(normalizeSemgrepFindings(input).findings).toEqual([]);
});

const options = { sourceRepositoryUrl: "https://github.com/example/project" };
const normalizeSemgrepFindings = (input: unknown) =>
  normalizeJson(input, options);
const normalizeSemgrepSarif = (input: unknown) =>
  normalizeSarif(input, options);

test("requires source identity and rejects conflicting SARIF repository provenance", () => {
  expect(() =>
    normalizeJson(semgrepJson(), { sourceRepositoryUrl: "" }),
  ).toThrow("sourceRepositoryUrl");
  const input: any = semgrepSarif();
  input.runs[0].versionControlProvenance = [
    { repositoryUri: "https://github.com/other/project" },
  ];
  expect(() => normalizeSemgrepFindings(input)).toThrow("does not match");
});

test("native paths and encoded direct URIs keep the same distinct CE identities as JSON", () => {
  const paths = [
    "src/my file.ts",
    "src/my%20file.ts",
    "src/100%.ts",
    "src/%2Ffile.ts",
    "src/literal%2e%2e.ts",
    "src/caf%C3%A9.ts",
    "src/café.ts",
    "src/example:variant.ts",
    "src\\example.ts",
    "src/example.ts",
  ];
  const { json, sarif } = semgrepPercentPathReports(paths);
  const identify = (report: unknown) => {
    const { findings } = normalizeSemgrepFindings(report);
    return Object.fromEntries(
      findings.map((row) => [
        row.evidence.locations![0]!.path,
        row.source_finding_id,
      ]),
    );
  };
  const expected = identify(json);
  expect(Object.keys(expected)).toEqual(paths);
  expect(new Set(Object.values(expected)).size).toBe(paths.length);
  const run = sarif.runs[0]!;
  Object.assign(run, {
    originalUriBaseIds: { OTHER: { uri: "file:///outside/" } },
  });
  run.results.reverse();
  expect(identify(sarif)).toEqual(expected);
  for (const row of run.results) {
    const artifact = row.locations[0]!.physicalLocation.artifactLocation;
    Reflect.deleteProperty(artifact, "uriBaseId");
    artifact.uri = artifact.uri.split("/").map(encodeURIComponent).join("/");
  }
  expect(identify(sarif)).toEqual(expected);
});

test("native paths reject a drive hidden behind a dot and backslash", () => {
  const { json, sarif } = semgrepPercentPathReports([".\\C:\\outside.ts"]);
  for (const report of [json, sarif])
    expect(
      normalizeSemgrepFindings(report).findings[0]?.evidence.locations,
    ).toEqual([]);
});

test.each([
  "file:/outside/example.ts",
  "https://example.test/source.ts",
  "%2e%2e/outside.ts",
  "%2Foutside.ts",
  "C%3A%5Coutside.ts",
  "src/%00.ts",
])(
  "SARIF retains encoded unsafe URI %s without a repository location",
  (uri) => {
    const input: any = semgrepSarif();
    const artifact =
      input.runs[0].results[0].locations[0].physicalLocation.artifactLocation;
    delete artifact.uriBaseId;
    delete input.runs[0].results[0].fingerprints;
    artifact.uri = uri;
    const output = normalizeSemgrepSarif(input);
    expect(output.excluded).toEqual([]);
    expect(output.findings[0]!.evidence.locations).toEqual([]);
    expect(output.findings[0]!.evidence.details?.code?.end_line).toBeNull();
    expect(output.findings[0]!.evidence.source_data).toMatchObject({
      result: input.runs[0]!.results[0],
    });
  },
);

test("SARIF matches custom GitHub Enterprise repository casing without merging ports or schemes", () => {
  const input: any = semgrepSarif();
  input.runs[0].versionControlProvenance = [
    { repositoryUri: "https://git.example.test/Example/Project.git" },
  ];
  expect(
    normalizeSarif(input, {
      sourceRepositoryUrl: "https://GIT.EXAMPLE.TEST/example/project/",
    }).findings,
  ).toHaveLength(1);
  for (const sourceRepositoryUrl of [
    "http://git.example.test/example/project",
    "https://git.example.test:443/example/project",
    "https://git.example.test/other/project",
  ]) {
    expect(() => normalizeSarif(input, { sourceRepositoryUrl })).toThrow(
      "does not match",
    );
  }
});

test("SARIF repository binding preserves query, fragment and malformed suffixes", () => {
  const input: any = semgrepSarif();
  const repositoryUri = "HTTPS://GITHUB.COM/Example/Project?ref=Main#Finding";
  input.runs[0].versionControlProvenance = [{ repositoryUri }];
  const sourceRepositoryUrl =
    "https://github.com/example/project?ref=Main#Finding";
  const output = normalizeSarif(input, { sourceRepositoryUrl });
  expect(output.findings).toHaveLength(1);
  expect(output.findings[0]!.evidence.details?.repository?.url).toBe(
    sourceRepositoryUrl,
  );
  expect(output.findings[0]!.evidence.source_data).toMatchObject({
    runContext: { versionControlProvenance: [{ repositoryUri }] },
  });
  for (const suffix of [
    "",
    "?ref=Other#Finding",
    "?ref=Main#Other",
    ...["\n", "\r", "\u2028", "\u2029"].map(
      (newline) => `?ref=${newline}Main#Finding`,
    ),
  ]) {
    input.runs[0].versionControlProvenance[0].repositoryUri = `https://github.com/example/project${suffix}`;
    expect(() => normalizeSarif(input, { sourceRepositoryUrl })).toThrow(
      "does not match",
    );
  }
});

test.each([
  [
    "external base",
    { uri: "src/example.ts", uriBaseId: "ROOT" },
    { ROOT: { uri: "file:///outside/" } },
  ],
  [
    "redefined source root",
    { uri: "src/example.ts", uriBaseId: "%SRCROOT%" },
    { "%SRCROOT%": { uri: "project-a/", uriBaseId: "ROOT" } },
  ],
  ["indexed URI", { uri: "src/example.ts", index: 0 }, {}],
  ["index only", { index: 0 }, {}],
] as const)(
  "SARIF retains unsupported %s without inventing a path or CE identity",
  (_label, artifact, bases) => {
    const input: any = semgrepSarif();
    const expectedId =
      normalizeSemgrepSarif(input).findings[0]!.source_finding_id;
    const run = input.runs[0];
    run.originalUriBaseIds = structuredClone(bases);
    run.artifacts = [{ location: { uri: "nested/actual.ts" } }];
    run.results[0].locations[0].physicalLocation.artifactLocation =
      structuredClone(artifact);
    const original = structuredClone(input);
    const output = normalizeSemgrepSarif(input);
    expect(output.excluded).toEqual([]);
    expect(output.findings).toHaveLength(1);
    expect(output.findings[0]!.source_finding_id).toBe(expectedId);
    expect(output.findings[0]!.evidence.locations).toEqual([]);
    expect(output.findings[0]!.evidence.details?.code?.end_line).toBeNull();
    expect(output.findings[0]!.evidence.source_data).toMatchObject({
      result: original.runs[0].results[0],
      runContext: {
        originalUriBaseIds: bases,
        artifacts: original.runs[0].artifacts,
      },
    });
    expect(input).toEqual(original);

    delete run.results[0].fingerprints;
    const ce = normalizeSemgrepSarif(input);
    expect(ce.findings).toEqual([]);
    expect(ce.excluded).toHaveLength(1);
    expect(ce.excluded[0]!.source_finding_id).toBeNull();
    expect(ce.excluded[0]!.reason).toContain("indexed or unresolved");
  },
);

test("an unresolved CE result cannot collide with the same path under the source root", () => {
  const { sarif } = semgrepPercentPathReports(["src/app.ts", "src/app.ts"]);
  const run = sarif.runs[0]!;
  run.results[0]!.locations[0]!.physicalLocation.artifactLocation.uriBaseId =
    "PACKAGE";
  Object.assign(run, {
    originalUriBaseIds: { PACKAGE: { uri: "nested/", uriBaseId: "%SRCROOT%" } },
  });
  expect(normalizeSemgrepSarif(sarif)).toMatchObject({
    findings: [{ evidence: { locations: [{ path: "src/app.ts", line: 3 }] } }],
    excluded: [
      {
        position: 1,
        source_finding_id: null,
        reason: expect.stringContaining("unresolved"),
      },
    ],
  });
});

test("only SAST accepts a NO_VALIDATOR state without separate product qualification", () => {
  const input = semgrepJson();
  const first = input.results[0]!;
  const noValidator = { validation_state: "NO_VALIDATOR" };
  const variants = [
    { metadata: {}, ...noValidator, historical_info: null },
    { metadata: { product: "sast" }, ...noValidator },
    { ...noValidator, historical_info: { git_commit: "abc" } },
    { validation_state: "CONFIRMED_VALID" },
    { sca_info: { reachable: true } },
    { metadata: { product: "secrets" }, ...noValidator },
    { metadata: { product: "sca" } },
  ];
  const rows = variants.map((variant, i) => ({
    ...first,
    extra: { ...first.extra, ...variant, fingerprint: String(i) },
  }));
  const result = normalizeSemgrepFindings({ ...input, results: rows });
  expect(
    result.findings.map((row) => row.evidence.source_data?.["result"]),
  ).toEqual(rows.slice(0, 2));
  expect(result.excluded.map((x) => x.position)).toEqual([3, 4, 5, 6, 7]);
});

test.each(["Semgrep PRO", "semgrep"])(
  "accepts the native %s SARIF producer name",
  (producer) => {
    const input = semgrepSarif();
    input.runs[0]!.tool.driver.name = producer;
    const output = normalizeSemgrepSarif(input);
    expect(output.findings).toHaveLength(1);
    expect(output.excluded).toEqual([]);
  },
);

test.each(["omitted", "empty"])(
  "accepts CE results with %s rule descriptors",
  (descriptors) => {
    const input: any = semgrepSarif();
    const run = input.runs[0];
    if (descriptors === "omitted") delete run.tool.driver.rules;
    else run.tool.driver.rules = [];
    run.results[0].fingerprints["matchBasedId/v1"] = "requires login";
    run.results[0].level = "warning";
    const known = normalizeSemgrepSarif(input);
    expect(known.excluded).toEqual([]);
    expect(known.findings).toHaveLength(1);
    expect(known.findings[0]!.evidence.severity).toBe("medium");
    expect(known.findings[0]!.evidence.source_data).not.toHaveProperty("rule");
    delete run.results[0].level;
    const unknown = normalizeSemgrepSarif(input);
    expect(unknown.excluded).toEqual([]);
    expect(unknown.findings[0]!.evidence.severity).toBe("unknown");
    expect(unknown.findings[0]!.source_finding_id).toBe(
      known.findings[0]!.source_finding_id,
    );
  },
);

test("SARIF selects the exact rule ID and preserves its original index and GUID", () => {
  const input: any = semgrepSarif();
  const run = input.runs[0];
  const rule = {
    ...run.tool.driver.rules[0],
    id: " example.synthetic-rule ",
    guid: "synthetic-rule-guid",
  };
  run.tool.driver.rules.push(rule);
  Object.assign(run.results[0], {
    ruleId: rule.id,
    ruleIndex: 1,
    rule: { id: rule.id, index: 1, guid: rule.guid },
  });
  const output = normalizeSemgrepSarif(input);
  expect(output.excluded).toEqual([]);
  expect(output.findings).toHaveLength(1);
  expect(output.findings[0]!.evidence.details?.rule?.id).toBe(rule.id);
  expect(output.findings[0]!.evidence.source_data?.["rule"]).toEqual(rule);
});

test.each(["missing", "duplicate", "wrong index", "wrong GUID"])(
  "SARIF excludes a result with a %s rule reference",
  (kind) => {
    const input: any = semgrepSarif();
    const run = input.runs[0];
    const rule = run.tool.driver.rules[0];
    if (kind === "missing") rule.id = "another-rule";
    else if (kind === "duplicate")
      run.tool.driver.rules.push(structuredClone(rule));
    else if (kind === "wrong index") run.results[0].ruleIndex = 1;
    else {
      rule.guid = "synthetic-rule-guid";
      run.results[0].rule = { guid: "another-rule-guid" };
    }
    const output = normalizeSemgrepSarif(input);
    expect(output.findings).toEqual([]);
    expect(output.excluded).toHaveLength(1);
  },
);

test.each([
  { ruleIndex: 0 },
  { ruleIndex: -1 },
  { rule: { index: 0 } },
  { rule: { guid: "synthetic-rule-guid" } },
])(
  "rejects unresolved references when CE descriptors are absent (%p)",
  (reference) => {
    const input: any = semgrepSarif();
    delete input.runs[0].tool.driver.rules;
    Object.assign(input.runs[0].results[0], reference);
    const output = normalizeSemgrepSarif(input);
    expect(output.findings).toEqual([]);
    expect(output.excluded).toHaveLength(1);
  },
);

test("large run inventories and explanations for other files stay outside the finding", () => {
  const input = semgrepJson();
  const marker = "private-unrelated";
  const path = marker + "x".repeat(270_000);
  const output = normalizeSemgrepFindings({
    ...input,
    paths: { scanned: [path] },
    time: { targets: [{ path }] },
    explanations: [{ matches: [{ path: marker }] }],
  });
  const source = output.findings[0]?.evidence.source_data;
  expect(source?.["result"]).toEqual(input.results[0]);
  expect(JSON.stringify(source)).not.toContain(marker);
});

test("native JSON and SARIF retain empty messages and identify malformed ones by position", () => {
  const messages = ["", undefined, null, 42];
  const { json, sarif } = semgrepPercentPathReports(
    messages.map((_, index) => `item${index}.ts`),
  );
  const results = sarif.runs[0]!.results;
  for (const [i, message] of messages.entries()) {
    Object.assign(json.results[i]!, {
      extra: { ...json.results[i]!.extra, message },
    });
    Object.assign(results[i]!.message, { text: message });
  }
  for (const [report, row] of [
    [json, json.results[0]],
    [sarif, results[0]],
  ] as const) {
    const { findings, excluded } = normalizeSemgrepFindings(report);
    expect(excluded.map(({ position, reason }) => [position, reason])).toEqual(
      [2, 3, 4].map((position) => [
        position,
        "Expected a Semgrep message string.",
      ]),
    );
    expect(findings).toHaveLength(1);
    expect(findings[0]!.evidence.description).toBeNull();
    expect(findings[0]!.evidence.source_data?.["result"]).toEqual(row);
  }
});

test("native scalar, list and SARIF tags normalize to distinct CWE IDs", () => {
  const json = semgrepJson();
  const label = "CWE-79: Improper Neutralization of Input";
  const ids = (report: unknown) =>
    normalizeSemgrepFindings(report).findings[0]?.evidence.details
      ?.weakness_ids;
  Object.assign(json.results[0]!.extra.metadata, { cwe: label });
  expect(ids(json)).toEqual(["CWE-79"]);
  const tags = [label, "security", "OWASP-A03:2021", "CWE-89", label];
  Object.assign(json.results[0]!.extra.metadata, {
    cwe: [label, "CWE-89", label],
  });
  const sarif = semgrepSarif();
  Object.assign(sarif.runs[0]!.tool.driver.rules[0]!, { properties: { tags } });
  for (const report of [json, sarif])
    expect(ids(report)).toEqual(["CWE-79", "CWE-89"]);
});
