import { expect, test } from "bun:test";
import { writeFile } from "node:fs/promises";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import {
  normalizeOpenGrepFindings as normalize,
  projectStoredOpenGrepFinding,
  readOpenGrepFindings,
} from "../src/opengrep-findings.js";
import {
  opengrepJson,
  opengrepTraceJson,
} from "./support/opengrep-import-fixtures.js";

const options = { sourceRepositoryUrl: "https://github.com/example/project" };

function expectTraces(
  selection: ReturnType<typeof normalize>,
  traces: unknown[],
) {
  expect(selection.findings).toHaveLength(1);
  const stored = selection.findings[0]!.evidence.source_data!["results"];
  expect(stored).toHaveLength(traces.length);
  expect(stored).toEqual(expect.arrayContaining(traces));
}
test("OpenGrep keeps native evidence and incomplete-run metadata without an assessment", () => {
  const input = {
    ...opengrepJson(),
    explanations: [{ op: "pattern", pattern: "x".repeat(300_000) }],
  };
  input.errors = Array.from({ length: 2000 }, () => input.errors[0]!);
  input.results[0]!.extra.severity = "MEDIUM";
  const original = structuredClone(input);
  const output = normalize(input, options);
  expect(output.read).toBe(1);
  expect(output.excluded).toEqual([]);
  expect(output.findings).toHaveLength(1);
  expect(output.findings[0]!.evidence).toMatchObject({
    title: "example.synthetic-rule",
    severity: "unknown",
    locations: [{ path: "src/example.ts", line: 3 }],
    details: {
      kind: "sast",
      scanner_origin: "OpenGrep",
      source_status: "open",
      repository: { url: options.sourceRepositoryUrl },
      code: { end_line: 3, snippet: "example()" },
      weakness_ids: ["CWE-000"],
    },
    source_data: {
      report: {
        version: input.version,
      },
      scan_error_count: 2000,
      results: input.results,
    },
  });
  expect(output.findings[0]!.evidence).not.toHaveProperty("assessment");
  expect(output.findings[0]!.evidence.source_data!["report"]).toEqual({
    version: input.version,
  });
  const { results: _results, ...report } = original;
  expect(output.report).toEqual(report);
  expect(input).toEqual(original);
});

test("anchors identity to the rule and source location across reordering, fresh fingerprints and offset changes", () => {
  const input = opengrepJson();
  const result = input.results[0]!;
  const original = normalize(input, options).findings[0]!;
  const moved = structuredClone(result);
  moved.start.line = moved.end.line = 92;
  const rule = { ...result, check_id: "other-rule" };
  const literal = { ...result, path: "src\\example.ts" };
  result.path = "./src/./example.ts";
  result.start.offset = 500;
  result.end.offset = 508;
  result.extra.message = "Changed rule message";
  result.extra.fingerprint = "synthetic-fingerprint_2";
  const literalId = normalize({ ...input, results: [literal] }, options)
    .findings[0]!.source_finding_id;
  input.results = [moved, rule, literal, result];
  const output = normalize(input, options);
  expect(
    new Set(output.findings.map((row) => row.source_finding_id)).size,
  ).toBe(4);
  const trace = (id: string) =>
    output.findings.find((row) => row.source_finding_id === id)!.evidence;
  expect(trace(original.source_finding_id)).toMatchObject({
    locations: [{ path: "src/example.ts", line: 3 }],
    source_data: { results: [result] },
  });
  expect(trace(literalId).locations).toEqual([{ path: literal.path, line: 3 }]);
  input.results.reverse();
  expect(normalize(input, options)).toEqual(output);
});

test("stored groups project eligible traces and locate rejected rows in the retained order", () => {
  const input = opengrepTraceJson();
  const [first, second] = input.results;
  const invalid = structuredClone(first!);
  Object.assign(invalid.extra.metadata, { count: 2 ** 53 });
  const deep = structuredClone(first!);
  let nested: unknown = "leaf";
  for (let i = 0; i < 20; i++) nested = { child: nested };
  Object.assign(deep.extra.metadata, { nested });
  input.results = [deep, first!, invalid, second!];
  const local = normalize(input, options, "local");
  expectTraces(local, [deep, first, second]);
  const stored = local.findings[0]!;
  const numeric = {
    position: 3,
    source_finding_id: stored.source_finding_id,
    reason: expect.stringContaining("safe integer range"),
  };
  const depth = {
    position: 1,
    source_finding_id: stored.source_finding_id,
    reason: expect.stringContaining("depth limit"),
  };
  expect(local.excluded).toEqual([numeric]);
  const cloud = normalize(input, options);
  expectTraces(cloud, [first, second]);
  expect(cloud.excluded).toEqual([depth, numeric]);
  const traces = stored.evidence.source_data![
    "results"
  ] as typeof input.results;
  const deepIndex = traces.findIndex((row) => "nested" in row.extra.metadata);
  const published = projectStoredOpenGrepFinding(stored)!;
  expect(published).toMatchObject({
    read: 3,
    findings: cloud.findings,
    excluded: [{ ...depth, position: deepIndex + 1 }],
  });
  expect(published.findings[0]!.evidence.source_data!["scan_error_count"]).toBe(
    1,
  );
  expect(
    projectStoredOpenGrepFinding({ ...stored, source_finding_id: "custom-id" }),
  ).toBeUndefined();
  stored.evidence.title = "Reviewed";
  expect(projectStoredOpenGrepFinding(stored)).toBeUndefined();
});

test("an invalid observation does not hide a valid sibling at the same source range", () => {
  const input: any = opengrepJson();
  const valid = structuredClone(input.results[0]);
  const invalid = structuredClone(valid);
  invalid.extra.message = { text: "Invalid native message" };
  const backwards = structuredClone(valid);
  backwards.end.line = 1;
  input.results = [invalid, valid, null, backwards];
  const output = normalize(input, options);
  expect(output.read).toBe(4);
  expect(output.findings).toHaveLength(1);
  expect(output.findings[0]!.evidence.source_data!["results"]).toEqual([valid]);
  expect(output.excluded.map((item) => item.position)).toEqual([1, 3, 4]);
  expect(output.excluded[0]!.source_finding_id).toBe(
    output.findings[0]!.source_finding_id,
  );
  expect(output.excluded[0]!.reason).toContain("message string");
  expect(output.excluded[2]!.reason).toContain("ends before");
});

test("an oversized trace leaves the publishable traces at its source occurrence", () => {
  const input = opengrepJson();
  const valid = input.results[0]!;
  const oversized = structuredClone(valid);
  Object.assign(oversized.extra.metadata, { padding: "" });
  const singleton = normalize({ ...input, results: [oversized] }, options);
  const bytes = Buffer.byteLength(
    JSON.stringify(singleton.findings[0]!.evidence),
  );
  Object.assign(oversized.extra.metadata, {
    padding: "x".repeat(256 * 1024 - bytes + 1),
  });
  const rawOnly = structuredClone(valid);
  rawOnly.extra.message = "x".repeat(66_000);
  const report = { ...input, results: [valid, oversized, rawOnly] };
  const output = normalize(report, options);
  expectTraces(output, [valid, rawOnly]);
  expect(output.excluded).toEqual([
    {
      position: 2,
      source_finding_id: output.findings[0]!.source_finding_id,
      reason: expect.stringContaining("256 KiB"),
    },
  ]);
  const local = normalize(report, options, "local");
  expect(local.excluded).toEqual([]);
  expectTraces(local, report.results);
});

test("the projected snippet and the retained OpenGrep trace use the same snapshot", () => {
  const input = opengrepJson();
  let reads = 0;
  Object.defineProperty(input.results[0]!.extra, "lines", {
    get: () => `snippet ${++reads}`,
  });
  const { findings } = normalize(input, options);
  expect(findings[0]!.evidence).toMatchObject({
    details: { code: { snippet: "snippet 1" } },
    source_data: { results: [{ extra: { lines: "snippet 1" } }] },
  });
});

test("raw-only traces consume the space left by all independently publishable siblings", () => {
  const input = opengrepJson();
  const result = input.results[0]!;
  const padded = (tag: string) => {
    const trace = structuredClone(result);
    Object.assign(trace.extra.metadata, { padding: tag.repeat(70_000) });
    return trace;
  };
  const first = padded("a");
  // Its standalone projection fits, but its description overflows once the
  // other retained traces are attached. The second must represent the group.
  first.extra.message = "A".repeat(30_000);
  const second = padded("b");
  const fits = structuredClone(result);
  fits.extra.message = "x".repeat(66_000);
  const tooLarge = structuredClone(result);
  tooLarge.extra.message = "y".repeat(130_000);
  const results = [tooLarge, first, fits, second];
  for (const position of [1, results.length]) {
    const output = normalize({ ...input, results }, options);
    expectTraces(output, [first, second, fits]);
    expect(output.findings[0]!.evidence.description).toBe(second.extra.message);
    expect(output.excluded).toEqual([
      {
        position,
        source_finding_id: output.findings[0]!.source_finding_id,
        reason: expect.stringContaining("256 KiB"),
      },
    ]);
    expect(output.excluded[0]!.reason).toContain("description");
    results.reverse();
  }
});

test.each([
  ["cloud", "x".repeat(66_000)],
  ["local", "a\0b"],
] as const)(
  "a %s group without a representative reports each trace's own rejected field",
  (target, invalidField) => {
    const input = opengrepJson();
    const message = structuredClone(input.results[0]!);
    message.extra.message = invalidField;
    const snippet = structuredClone(input.results[0]!);
    snippet.extra.lines = invalidField;
    const results = [message, snippet];
    const output = normalize({ ...input, results }, options, target);
    expect(output.findings).toEqual([]);
    expect(output.excluded).toMatchObject([
      { position: 1, reason: expect.stringContaining("description") },
      { position: 2, reason: expect.stringContaining("snippet") },
    ]);
  },
);

test.each([
  ["typed description", 66_000, 0, 1],
  ["combined evidence", 60_000, 80_000, 0],
] as const)(
  "a representative that fits the Cloud %s limit retains every raw trace",
  (_, size, padding, singletonExclusions) => {
    const input = opengrepJson();
    const valid = input.results[0]!;
    Object.assign(valid.extra.metadata, { padding: "x".repeat(padding) });
    const trace = structuredClone(valid);
    trace.extra.message = "A".repeat(size);
    expect(
      normalize({ ...input, results: [trace] }, options).excluded,
    ).toHaveLength(singletonExclusions);
    input.results.push(trace);
    const output = normalize(input, options);
    expect(output.excluded).toEqual([]);
    expect(output.findings).toHaveLength(1);
    expect(output.findings[0]!.evidence.description).toBe(valid.extra.message);
    expect(output.findings[0]!.evidence.source_data!["results"]).toEqual([
      trace,
      valid,
    ]);
    input.results.reverse();
    expect(normalize(input, options)).toEqual(output);
  },
);

test("keeps a directory observation distinct from a same-named source file", () => {
  const input = opengrepJson();
  const file = input.results[0]!;
  const directory = { ...file, path: file.path + "/." };
  input.results.push(directory);
  const output = normalize(input, options);
  expect(output.excluded).toEqual([]);
  expect(output.findings).toHaveLength(2);
  expect(output.findings.map(({ evidence }) => evidence)).toEqual(
    expect.arrayContaining([
      expect.objectContaining({ locations: [{ path: file.path, line: 3 }] }),
      expect.objectContaining({
        locations: [],
        source_data: expect.objectContaining({ results: [directory] }),
      }),
    ]),
  );
});

test.each([
  ".",
  "src/",
  "/tmp/example.ts",
  "C:\\repo\\example.ts",
  "./C:file.ts",
  ".\\D:\\other\\file.ts",
  ".\\C:file.ts",
  "./\\example.ts",
  "../example.ts",
])(
  "unattributed path %s stays raw and cannot become a repository location",
  (path) => {
    const input = opengrepJson();
    input.results[0]!.path = path;
    const output = normalize(input, options);
    expect(output.excluded).toEqual([]);
    expect(output.findings[0]!.evidence.locations).toEqual([]);
    expect(output.findings[0]!.evidence.details!.code!.end_line).toBeNull();
    expect(output.findings[0]!.evidence.source_data!["results"]).toEqual(
      input.results,
    );
  },
);

test("retains ignored SAST observations, literal lines and custom product metadata", () => {
  const input = opengrepJson();
  const extra = input.results[0]!.extra;
  extra.lines = "requires login";
  extra.is_ignored = true;
  extra.severity = "ERROR";
  Object.assign(extra.metadata, { product: "website" });
  const output = normalize(input, options);
  expectTraces(output, input.results);
  expect(output.findings[0]!.evidence).toMatchObject({
    severity: "unknown",
    details: { source_status: "ignored", code: { snippet: "requires login" } },
  });
  expect(output.findings[0]!.evidence).not.toHaveProperty("assessment");
  Object.assign(extra.metadata, { product: "secrets" });
  expect(normalize(input, options).excluded[0]?.reason).toContain("SAST");
  Object.assign(extra, { metadata: ["audit"], lines: "  " });
  const rule = normalize(input, options);
  expectTraces(rule, input.results);
  expect(rule.findings[0]!.evidence.details?.code?.snippet).toBe("  ");
});
test("zero-result reports retain partial parsing, skipped paths and unknown run metadata", () => {
  const input: any = opengrepJson();
  input.results = [];
  input.errors.push({
    type: ["PartialParsing", [{ path: "src/skipped.ts", start: { line: 3 } }]],
    message: "Synthetic unsupported syntax",
  });
  const output = normalize(input, options);
  expect(output).toMatchObject({ read: 0, findings: [], excluded: [] });
  const { results: _results, ...report } = input;
  expect(output.report).toEqual(report);
});

test("missing result arrays and SARIF are not treated as empty native reports", () => {
  for (const errors of [undefined, null]) {
    expect(() =>
      normalize({ version: "1.32.0", results: [], errors }, options),
    ).toThrow("OpenGrep errors must be an array");
  }
  expect(() => normalize({ version: "1.32.0" }, options)).toThrow(
    "OpenGrep results must be an array",
  );
  expect(() => normalize({ version: "2.1.0", runs: [] }, options)).toThrow(
    "OpenGrep results must be an array",
  );
  expect(() => normalize(opengrepJson(), { sourceRepositoryUrl: "" })).toThrow(
    "OpenGrep sourceRepositoryUrl",
  );
});

test("rejects imprecise raw integer tokens in compressed report metadata", async () => {
  await using temp = await scopedTemporaryDirectory("opengrep-report-");
  const file = join(temp.path, "input");
  await writeFile(
    file,
    gzipSync(
      '\uFEFF{"version":"1.32.0","results":[],"errors":[],"ruleMetadata":{"id":9007199254740993}}',
    ),
  );
  await expect(readOpenGrepFindings(file, options)).rejects.toThrow(
    "safe integer range",
  );
});
