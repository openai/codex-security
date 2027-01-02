import { expect, test } from "bun:test";
import {
  normalizeEndorFindings,
  normalizeEndorObjects,
  normalizeEndorSarif,
} from "../src/endor-findings.js";
import { endorFinding, endorSarif } from "./support/endor-import-fixtures.js";

function project(input: unknown) {
  const { findings, excluded } = normalizeEndorFindings(input);
  expect(excluded).toEqual([]);
  expect(findings).toHaveLength(1);
  return findings[0]!;
}

test("Endor SARIF cannot return a partial batch when reading an ID exhausts the stack", () => {
  const input = endorSarif();
  const results = input.runs[0]!.results;
  const other = structuredClone(results[0]!);
  results.push(other);
  const overflow = new RangeError("Maximum call stack size exceeded");
  Object.defineProperty(other.properties, "finding-uuid", {
    get() {
      throw overflow;
    },
  });
  expect(() => normalizeEndorSarif(input, "local")).toThrow(overflow);
});

test("Endor JSON preserves the complete source, UUID, severity, aliases and repository manifests", () => {
  const input = endorFinding();
  input.meta.update_time = "2026-01-01T00:00:00.123456789Z";
  const original = structuredClone(input);
  const output = normalizeEndorFindings({
    list: { objects: [input], response: { next_page_token: 0 } },
  });
  expect(input).toEqual(original);
  expect(output.excluded).toEqual([]);
  expect(output.findings[0]).toMatchObject({
    source_finding_id: input.uuid,
    evidence: {
      title: input.meta.name,
      severity: "critical",
      branch: "main",
      source_updated_at: 1767225600,
      advisory_ids: ["CVE-2099-0001", "GHSA-2222-3333-4444"],
      locations: [
        { path: "package.json", line: null },
        { path: "package-lock.json", line: null },
      ],
      source_data: original,
    },
  });
  expect(output.findings[0]!.evidence.packages).toHaveLength(2);
  expect(output.findings[0]!.evidence.packages![0]).toMatchObject({
    name: "@example/package",
    ecosystem: "npm",
    manifest_path: "package.json",
    installed_version: "1.0.0",
    fixed_versions: [],
  });
});

test("projects the fallback package and distinct malware IDs when they both fit", () => {
  const finding = endorFinding();
  const spec = {
    ...finding.spec,
    target_dependency_name: null,
    target_dependency_package_name: "npm://example@1",
    finding_metadata: {
      ...finding.spec.finding_metadata,
      malware: {
        meta: { name: "malware" },
        spec: { aliases: ["CVE-2099-0001", "alias"] },
      },
    },
  };
  const output = normalizeEndorFindings({ ...finding, spec });
  expect(output.findings[0]!.evidence).toMatchObject({
    advisory_ids: ["CVE-2099-0001", "GHSA-2222-3333-4444", "malware", "alias"],
    packages: [{ name: "npm://example@1" }, { name: "npm://example@1" }],
  });
  const nativeUpload = () =>
    normalizeEndorObjects([{ ...finding, spec }], "native-upload");
  expect(nativeUpload()).toEqual(output);
  spec.target_dependency_package_name = "x".repeat(513);
  spec.finding_metadata.malware.spec.aliases = Array.from(
    { length: 100 },
    (_, i) => "alias" + i,
  );
  const reduced = normalizeEndorFindings({ ...finding, spec });
  expect(reduced.findings[0]!.evidence).toMatchObject({
    advisory_ids: ["CVE-2099-0001", "GHSA-2222-3333-4444"],
    packages: [],
    source_data: { spec },
  });
  expect(nativeUpload().findings).toEqual([]);
});
test("Endor keeps its original projection for duplicate or malformed malware metadata", () => {
  const base = endorFinding();
  const { vulnerability } = base.spec.finding_metadata;
  for (const finding_metadata of [
    { vulnerability, malware: vulnerability },
    { malware: { meta: [], spec: "unknown" } },
  ]) {
    const input = {
      ...base,
      spec: {
        ...base.spec,
        target_dependency_package_name: "npm://another-package@2.0.0",
        finding_metadata,
      },
    };
    const current = normalizeEndorFindings(input);
    expect(current.findings[0]!.evidence).toMatchObject({
      advisory_ids: finding_metadata.vulnerability
        ? [vulnerability.meta.name, ...vulnerability.spec.aliases]
        : [],
      source_data: input,
    });
    expect(current.findings[0]!.evidence.packages![0]!.name).toBe(
      base.spec.target_dependency_name,
    );
  }
});

test("recognizes complete empty Endor responses including omitted protobuf objects", () => {
  const empty = { read: 0, findings: [], excluded: [] };
  for (const list of [
    {},
    { objects: [], response: null },
    { objects: null, response: { total_size: 0 } },
    { response: { total_size: "0" } },
  ])
    expect(
      normalizeEndorFindings({
        list,
        count_response: { count: "0" },
        group_response: { groups: {} },
      }),
    ).toEqual(empty);
  for (const token of [null, "0", ""]) {
    const item = endorFinding();
    expect(
      project({
        list: {
          objects: [item],
          response: { next_page_token: token, next_page_id: "" },
        },
      }).source_finding_id,
    ).toBe(item.uuid);
  }
});

test("checks both Endor counts when the response has no page cursor", () => {
  const objects = [endorFinding()];
  const report = (total_size: number, count: string) => ({
    list: { objects, response: { total_size } },
    count_response: { count },
  });
  expect(() => normalizeEndorFindings(report(2, "1"))).toThrow(
    "complete export",
  );
  expect(() => normalizeEndorFindings(report(1, "2"))).toThrow(
    "complete export",
  );
  expect(project(report(1, "1"))).toEqual(project(objects));
});

test.each([
  [{ list: { response: { next_page_id: 2 } } }, "next_page_id"],
  [{ list: { items: [endorFinding()] } }, "Endor list.objects"],
  [{ list: { response: { total_size: 13 } } }, "Endor list.objects"],
  [
    { list: { objects: [], response: { total_size: "13" } } },
    "Endor list.objects",
  ],
  [{ list: {}, count_response: { count: "13" } }, "summary"],
  [
    { list: { objects: [] }, group_response: { groups: { example: {} } } },
    "summary",
  ],
])("rejects a response that conceals findings %p", (input, reason) => {
  expect(() => normalizeEndorFindings(input)).toThrow(reason);
});

test.each([
  { next_page_id: "cursor" },
  { next_page_token: 1 },
  { next_page_token: "opaque" },
  { next_page_token: -1 },
  { next_page_token: true },
])("requires the remaining objects for %p", (response) => {
  expect(() =>
    normalizeEndorFindings({ list: { objects: [endorFinding()], response } }),
  ).toThrow("another page");
});

test("prefers reported SAST lines over manifest paths and deduplicates locations across both analysis types", () => {
  const finding = endorFinding();
  const path = "src/schema:prod.ts";
  const location = (start_line: unknown) => ({
    location: { relative_path: path, start_line },
  });
  const spec = {
    ...finding.spec,
    dependency_file_paths: [
      path,
      "package.json",
      "../outside",
      "/absolute",
      "C:\\private\\manifest",
    ],
    finding_metadata: { sast_data: location(12), ai_sast_data: location(24) },
  };
  const first = [
    { path: "package.json", line: null },
    { path, line: 12 },
  ];
  const inspect = () => project({ ...finding, spec }).evidence.locations;
  expect(inspect()).toEqual([...first, { path, line: 24 }]);
  spec.finding_metadata.ai_sast_data = location(12);
  expect(inspect()).toEqual(first);
  for (const line of [0, 1.5, "12"]) {
    spec.finding_metadata.ai_sast_data = location(line);
    expect(inspect()).toEqual([...first, { path, line: null }]);
  }
  spec.finding_metadata.sast_data.location.relative_path = "../escape";
  spec.finding_metadata.ai_sast_data.location.relative_path = "C:\\outside";
  const { evidence } = project({ ...finding, spec });
  expect(evidence.locations).toEqual([
    { path, line: null },
    { path: "package.json", line: null },
  ]);
  expect(evidence.source_data).toEqual({ ...finding, spec });
});

test("the source UUID survives reorder, changed diagnosis and commit without mutating earlier evidence", () => {
  const base = endorFinding();
  const finding = {
    ...base,
    spec: { ...base.spec, source_code_version: { sha: "a".repeat(40) } },
  };
  const sparse = {
    uuid: "sparse",
    meta: { name: "Sparse" },
    context: { type: "CONTEXT_TYPE_MAIN", id: "default" },
    spec: {
      project_uuid: "project",
      level: "FINDING_LEVEL_UNSPECIFIED",
      source_code_version: { ref: "release" },
    },
  };
  const first = normalizeEndorFindings([finding, sparse]);
  Object.assign(finding.spec, {
    level: "FINDING_LEVEL_LOW",
    dismiss: true,
    reachable_paths: [],
    target_dependency_version: "1.1.0",
  });
  finding.spec.source_code_version.sha = "b".repeat(40);
  expect(first.findings).toMatchObject([
    {
      source_finding_id: finding.uuid,
      evidence: {
        code_revision: "a".repeat(40),
        source_data: { spec: { dismiss: false } },
      },
    },
    {
      source_finding_id: "sparse",
      evidence: {
        severity: "unknown",
        branch: null,
        code_revision: null,
        description: null,
        locations: [],
        packages: [],
        source_data: sparse,
      },
    },
  ]);
  expect(first.findings[1]!.evidence).not.toHaveProperty("remediation");
  expect(first.findings[1]!.evidence).not.toHaveProperty("confidence");
  expect(normalizeEndorFindings([sparse, finding]).findings).toMatchObject([
    { source_finding_id: "sparse" },
    {
      source_finding_id: finding.uuid,
      evidence: {
        severity: "low",
        code_revision: "b".repeat(40),
        source_data: finding,
      },
    },
  ]);
});

test("Endor checks the reported day before applying the UTC offset", () => {
  const rows = [
    { name: "invalid", update_time: "2026-02-29T00:30:00+02:00" },
    { name: "leap", update_time: "2024-02-29T23:30:00.123456789-02:00" },
    { name: "undated" },
  ].map((meta) => ({ ...endorFinding(), uuid: meta.name, meta }));

  for (const mode of ["local", "cloud", "native-upload"] as const) {
    const { findings, excluded } = normalizeEndorObjects(rows, mode);
    expect(excluded).toMatchObject([
      { position: 1, source_finding_id: "invalid" },
    ]);
    expect(findings.map(({ evidence }) => evidence.source_updated_at)).toEqual([
      Date.UTC(2024, 2, 1, 1, 30) / 1000,
      null,
    ]);
  }
});

test("returns a valid row among duplicates, masked fields and malformed timestamps", () => {
  const item = endorFinding();
  const report = normalizeEndorFindings([
    item,
    { ...item, uuid: "" },
    { ...item, uuid: "usable" },
    { uuid: "masked" },
    item,
    {
      ...item,
      uuid: "invalid-date",
      meta: { ...item.meta, update_time: "invalid" },
    },
    {
      ...item,
      uuid: "overflow",
      spec: { ...item.spec, summary: "é".repeat(65536) },
    },
  ]);
  expect(report.findings.map((row) => row.source_finding_id)).toEqual([
    "usable",
  ]);
  expect(
    report.excluded.map((row) => [row.position, row.source_finding_id]),
  ).toEqual([
    [1, item.uuid],
    [2, null],
    [4, "masked"],
    [5, item.uuid],
    [6, "invalid-date"],
    [7, "overflow"],
  ]);
});

test("retains a referenced SARIF artifact inventory and omits unrelated inventory larger than the Cloud evidence budget", () => {
  const sarif = endorSarif();
  const run = sarif.runs[0]!;
  const result = run.results[0]!;
  const provenance = [{ repositoryUri: "https://github.com/example/project" }];
  const artifacts = [
    {
      location: { uri: "other.ts" },
      contents: { text: "x".repeat(300 * 1024) },
    },
  ];
  const empty = {
    properties: { producer: "synthetic" },
    results: [],
    artifacts: [],
  };
  Object.assign(run, {
    artifacts,
    versionControlProvenance: provenance,
    externalPropertyFileReferences: empty,
  });
  const { evidence, source_finding_id } = project(sarif);
  expect(source_finding_id).toBe("finding-example-1");
  expect(evidence).toMatchObject({
    severity: "unknown",
    url: result.properties["finding-url"],
    locations: [{ path: "package.json", line: null }],
    source_data: {
      result,
      rule: run.tool.driver.rules[0],
      runContext: {
        versionControlProvenance: provenance,
        externalPropertyFileReferences: empty,
      },
    },
  });
  expect(evidence.source_data!["runContext"]).not.toHaveProperty("artifacts");
  artifacts[0]!.contents.text = "other";
  artifacts.push({
    location: { uri: "package.json" },
    contents: { text: "selected" },
  });
  expect(project(sarif).evidence.source_data).toMatchObject({
    runContext: { artifacts },
  });
  Object.assign(run, {
    externalPropertyFileReferences: {
      artifacts: [{ location: { uri: "sidecar" } }],
    },
  });
  expect(() => normalizeEndorFindings(sarif)).toThrow("self-contained");
});

test.each(["SAST", "SECRETS"])(
  "maps direct %s locations, decodes once and omits external or indexed URIs",
  (category) => {
    const sarif = endorSarif();
    const run = sarif.runs[0]!;
    const result = run.results[0]!;
    const uri = "src/%E6%97%A5%E6%9C%AC%20%3A%23%2520.ts";
    const path = "src/日本 :#%20.ts";
    const code = (artifactLocation: unknown, startLine: unknown = 1) => ({
      physicalLocation: { artifactLocation, region: { startLine } },
    });
    const artifacts = [{ location: { uri: "actual.ts" } }];
    const originalUriBaseIds = { ROOT: { uri: "subproject/" } };
    Object.assign(run, { artifacts, originalUriBaseIds });
    result.properties.categories = [category];
    Object.assign(result, {
      locations: [
        ...[1, 42, 42, 0, 1.5, "12"].map((line) => code({ uri }, line)),
        ...[
          "%2e%2e/outside",
          "%2Fabsolute",
          "C%3A%5Csecret",
          "file:src/x",
          "bad%ZZ",
        ].map((uri) => code({ uri })),
        code({ uri: "file.ts", uriBaseId: "ROOT" }),
        code({ uri: "file.ts", index: 0 }),
        code({ index: 0 }),
      ],
    });
    const original = structuredClone(result);
    const { evidence } = project(sarif);
    expect(evidence.locations).toEqual([
      { path, line: 1 },
      { path, line: 42 },
      { path, line: null },
    ]);
    expect(evidence.source_data).toMatchObject({
      result: original,
      runContext: { artifacts, originalUriBaseIds },
    });
    expect(result).toEqual(original);
  },
);

test("requires the vendor producer and excludes inconsistent rule and vendor identities individually", () => {
  const sarif = endorSarif();
  const run = sarif.runs[0]!;
  const result = run.results[0]!;
  const results = [
    { ...result, properties: { "project-uuid": "project" } },
    { ...result, properties: { "finding-uuid": "missing-project" } },
    ...[
      { ruleIndex: 1 },
      { rule: { id: "other" } },
      { rule: { index: 1 } },
      { rule: { guid: "other" } },
      { ruleId: "absent" },
      { locations: [null] },
    ].map((fields, i) => ({
      ...result,
      ...fields,
      properties: { ...result.properties, "finding-uuid": "invalid-" + i },
    })),
    result,
  ];
  const output = normalizeEndorSarif({ ...sarif, runs: [{ ...run, results }] });
  expect(output.findings.map((row) => row.source_finding_id)).toEqual([
    "finding-example-1",
  ]);
  expect(output.excluded.map((row) => row.position)).toEqual([
    1, 2, 3, 4, 5, 6, 7, 8,
  ]);
  expect(output.excluded.map((row) => row.source_finding_id)).toEqual([
    null,
    "missing-project",
    ...Array.from({ length: 6 }, (_, i) => "invalid-" + i),
  ]);
  run.tool.driver.rules.push(run.tool.driver.rules[0]!);
  expect(normalizeEndorSarif(sarif).excluded[0]!.reason).toContain(
    "exactly one rule",
  );
  run.tool.driver.name = "other";
  expect(() => normalizeEndorSarif(sarif)).toThrow("endorctl");
});

test("Endor excludes a SARIF row if a caller-provided location list fails during projection", () => {
  class Locations<T> extends Array<T> {
    override map(): never {
      throw new Error("location projection failed");
    }
  }
  const input = endorSarif();
  const result = input.runs[0]!.results[0]!;
  result.locations = new Locations(...result.locations);

  const { findings, excluded } = normalizeEndorSarif(input);
  expect(findings).toEqual([]);
  expect(excluded).toEqual([
    {
      position: 1,
      source_finding_id: result.properties["finding-uuid"],
      reason: "location projection failed",
    },
  ]);
});

test("Endor SARIF selects exact rule IDs and original indexes within each run", () => {
  const input = endorSarif();
  const originalRun = input.runs[0]!;
  const originalRule = originalRun.tool.driver.rules[0]!;
  const originalResult = originalRun.results[0]!;
  const runs = [0, 1].map((index) => {
    const rule = {
      ...originalRule,
      guid: `rule-guid-${index}`,
      shortDescription: { text: `Finding from run ${index}` },
    };
    const otherRule = { ...originalRule, id: ` ${originalRule.id} ` };
    return {
      ...originalRun,
      tool: {
        driver: {
          ...originalRun.tool.driver,
          rules: index === 0 ? [rule, otherRule] : [otherRule, rule],
        },
      },
      results: [
        {
          ...originalResult,
          ruleIndex: index,
          rule: { id: rule.id, index, guid: rule.guid },
          properties: {
            ...originalResult.properties,
            "finding-uuid": `finding-from-run-${index}`,
          },
        },
      ],
    };
  });
  const output = normalizeEndorSarif({ ...input, runs });
  expect(output.excluded).toEqual([]);
  expect(output.findings).toHaveLength(2);
  for (const [index, finding] of output.findings.entries()) {
    expect(finding.source_finding_id).toBe(`finding-from-run-${index}`);
    expect(finding.evidence.title).toBe(`Finding from run ${index}`);
    expect(finding.evidence.source_data!["rule"]).toEqual(
      runs[index]!.tool.driver.rules[index],
    );
  }
});
