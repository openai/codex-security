import { expect, test } from "bun:test";
import { writeFile } from "node:fs/promises";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import {
  normalizeSnykFindingsExport,
  normalizeSnykJson,
  normalizeSnykSarif,
  readSnykFindings,
} from "../src/snyk-findings.js";
import {
  snykJson,
  snykPluginExport,
  snykSarif,
} from "./support/snyk-import-fixtures.js";

test("Snyk readers keep the primary ID first and deduplicate repeated aliases", () => {
  const json = snykJson();
  const exported = snykPluginExport();
  const sarif = snykSarif();
  const primary = "SNYK-EXAMPLE-1";
  const cve = "CVE-2099-0001";
  json.vulnerabilities[0]!.identifiers.CVE.push(primary, cve);
  exported.findings[0]!.rule.aliases.cve.push(cve, primary);
  sarif.runs[0]!.tool.driver.rules[0]!.fullDescription.text += " " + cve;
  for (const report of [
    normalizeSnykJson(json),
    normalizeSnykFindingsExport(exported),
    normalizeSnykSarif(sarif),
  ]) {
    expect(report.findings[0]!.evidence.advisory_ids).toEqual([primary, cve]);
  }
});

test("native JSON imports GHSA IDs after CVE IDs", () => {
  const json = snykJson();
  const row = json.vulnerabilities[0]!;
  const ghsas = ["GHSA-2345-6789-cfgh", "GHSA-jmpq-rvwx-2345"];
  for (const CVE of [row.identifiers.CVE, []]) {
    Object.assign(row.identifiers, { CVE, GHSA: [...ghsas, ...ghsas] });
    const [finding] = normalizeSnykJson(json).findings;
    expect(finding!.evidence.advisory_ids).toEqual([row.id, ...CVE, ...ghsas]);
  }
});

async function read(input: unknown) {
  await using root = await scopedTemporaryDirectory("snyk-report-");
  const path = join(root.path, "report");
  await writeFile(path, gzipSync("\uFEFF" + JSON.stringify(input)));
  return await readSnykFindings(path);
}

const ids = (output: ReturnType<typeof normalizeSnykJson>) =>
  output.findings.map((row) => row.source_finding_id);
const sarif = (...runs: unknown[]) =>
  normalizeSnykSarif({ version: "2.1.0", runs });

test("SARIF identity follows the project across exports and reordered runs", () => {
  const run = (id: string) => {
    const entry = snykSarif().runs[0]!;
    entry.automationDetails.id = "Snyk/Open Source/" + id;
    return entry;
  };
  const original = ids(
    sarif(run("workspace/api/0/first"), run("workspace/web/1/first")),
  );
  expect(new Set(original).size).toBe(2);
  const api = run("workspace/api/1/new");
  api.tool.driver.rules[0]!.shortDescription.text = "Updated (CVSS 9.8)";
  const report = sarif(run("workspace/web/0/new"), {
    ...api,
    properties: { path: "/another/checkout" },
  });
  expect(ids(report)).toEqual(original.toReversed());
  expect(report.findings[1]!.evidence).toMatchObject({
    severity: "unknown",
    locations: [],
    packages: [{ manifest_path: null }],
    source_data: { run: { properties: { path: "/another/checkout" } } },
  });
  const duplicate = sarif(run("0/first"), run("1/new"));
  expect(duplicate.findings).toEqual([]);
  expect(duplicate.excluded.map(({ position }) => position)).toEqual([1, 2]);
});

test("retains literal manifest bytes in SARIF identity and evidence", () => {
  const run = snykSarif().runs[0]!;
  const template = run.results[0]!;
  const paths = [
    "packages/my%20app/package.json",
    "packages/my app/package.json",
    "x/%2e%2e/package.json",
    "x/../package.json",
    "café/%ZZ/name:variant",
    "C:\\repo\\package.json",
    "https://example.test/file",
  ];
  run.results = paths.map((uri) => {
    const item = structuredClone(template);
    item.locations[0]!.physicalLocation.artifactLocation.uri = uri;
    return item;
  });
  const originalResults = structuredClone(run.results);
  const output = sarif(run);
  expect(new Set(ids(output)).size).toBe(paths.length);
  expect(
    output.findings.map(({ evidence }) => evidence.source_data?.["result"]),
  ).toEqual(originalResults);

  const locations = run.results.flatMap((row) => row.locations);
  const grouped = (locations: typeof template.locations) =>
    ids(sarif({ ...run, results: [{ ...template, locations }] }));
  const original = grouped(locations);
  expect(original).toHaveLength(1);
  expect(grouped([...locations.toReversed(), locations[0]!])).toEqual(original);
});

test("a manifest URI with an index or a base cannot define an occurrence", () => {
  const run = snykSarif().runs[0]!;
  for (const extra of [{ index: 0 }, { uriBaseId: "ROOT" }]) {
    const locations = [
      {
        physicalLocation: {
          artifactLocation: { uri: "package.json", ...extra },
        },
      },
    ];
    const result = sarif({
      ...run,
      artifacts: [{ location: { uri: "different" } }],
      results: [{ ...run.results[0], locations }],
    });
    expect(result.excluded[0]?.reason).toContain("artifact references");
  }
});

test("rejects other Snyk products and externalized SARIF", () => {
  const run = snykSarif().runs[0]!;
  expect(() => normalizeSnykSarif({ version: "2.0.0", runs: [run] })).toThrow(
    "2.1.0",
  );
  expect(() =>
    sarif({
      ...run,
      externalPropertyFileReferences: { results: [{ guid: "external" }] },
    }),
  ).toThrow("self-contained");
  run.tool.driver.name = "Snyk Code";
  expect(() => sarif(run)).toThrow("Only Snyk Open Source");
});

test("rejects missing, duplicate, or inconsistent SARIF rule references", () => {
  const run = snykSarif().runs[0]!;
  const result = run.results[0]!;
  for (const ref of [
    { ruleIndex: 1 },
    { rule: { id: "other" } },
    { rule: { index: true } },
    { rule: { toolComponent: { index: 0 } } },
    { rule: { guid: "different" } },
    { ruleId: "missing" },
  ]) {
    const report = sarif({ ...run, results: [{ ...result, ...ref }] });
    expect(report.findings).toEqual([]);
    expect(report.excluded[0]?.reason).toMatch(/rule/i);
  }
  const rule = run.tool.driver.rules[0]!;
  rule.help.markdown = "* Package Manager: npm\n* Module: example";
  expect(sarif(run).excluded[0]?.reason).toContain("license");
  run.tool.driver.rules.push(rule);
  expect(sarif(run).excluded[0]?.reason).toContain("exactly one rule");
});

test("resolves adjacent advisories by their original descriptor indexes, including sparse slots", () => {
  const run = snykSarif().runs[0]!;
  const rule = { ...run.tool.driver.rules[0]!, guid: "synthetic-guid" };
  const other = {
    ...rule,
    id: "SNYK-EXAMPLE-2",
    shortDescription: { text: "Low severity - another finding" },
  };
  const rules = [{}, { id: "unrelated" }, other, rule, { id: "unrelated" }, {}];
  delete rules[0];
  const result = run.results[0]!;
  const input = {
    ...run,
    tool: { driver: { ...run.tool.driver, rules } },
    results: [
      {
        ...result,
        ruleIndex: 3,
        rule: { id: rule.id, index: 3, guid: rule.guid },
      },
      { ...result, ruleId: other.id, ruleIndex: 2 },
    ],
  };
  const original = structuredClone(input);
  const output = sarif(input);
  expect(new Set(ids(output)).size).toBe(2);
  expect(output.findings.map((f) => f.evidence.severity)).toEqual([
    "critical",
    "low",
  ]);
  expect(output.findings[0]!.evidence.source_data?.["rule"]).toEqual(rule);
  expect(input).toEqual(original);
});

test("a malformed second copy still makes the original occurrence ambiguous", () => {
  const run = snykSarif().runs[0]!;
  const malformed = {
    ...run,
    automationDetails: { id: "Snyk/Open Source/example/1/later" },
    results: [{ ...run.results[0], ruleIndex: 99 }],
  };
  const result = sarif(run, malformed);
  expect(result.findings).toEqual([]);
  expect(result.excluded.map((item) => item.reason)).toEqual([
    expect.stringContaining("duplicate"),
    expect.stringContaining("duplicate"),
  ]);
});

test("malformed UTF-8 cannot silently change the Snyk manifest identity", async () => {
  await using root = await scopedTemporaryDirectory("snyk-bytes-");
  const path = join(root.path, "report");
  const contents = Buffer.from(JSON.stringify(snykSarif()));
  contents[contents.indexOf("package.json")] = 0xff;
  await writeFile(path, contents);
  await expect(readSnykFindings(path)).rejects.toThrow("UTF-8");
});

test("a dirty plugin rescan retains identity and omits its exact revision", () => {
  const input = snykPluginExport();
  const first = ids(normalizeSnykFindingsExport(input))[0]!;
  input.collection.finishedAt = "2026-01-02T00:01:00Z";
  input.collection.target.revision = "unknown";
  expect(
    normalizeSnykFindingsExport(input).findings[0]!.evidence.code_revision,
  ).toBeNull();
  input.collection.target.revision = "new-revision";
  input.collection.target.workingTreeDirty = true;
  input.collection.target.changedPaths = ["package.json"];
  const row = input.findings[0]!;
  row.severity.value = "urgent";
  row.asset.manifest = "../package.json";
  input.findings.push({ ...row, id: { ...row.id, value: "different" } });
  const output = normalizeSnykFindingsExport(input);
  expect(new Set(ids(output)).size).toBe(2);
  expect(output.findings[0]).toMatchObject({
    source_finding_id: first,
    evidence: {
      code_revision: null,
      severity: "unknown",
      locations: [],
      packages: [{ manifest_path: null }],
      source_data: { collection: input.collection, finding: row },
    },
  });
});

test("empty plugin reports require a successful zero-issue SCA scan", () => {
  const input = snykPluginExport();
  const bundle = (...scans: object[]) =>
    normalizeSnykFindingsExport({
      ...input,
      findings: [],
      collection: {
        ...input.collection,
        scans,
        completeness: { collection: "partial" },
      },
    });
  const sca = { category: "sca", outcome: "succeeded", issueCount: 0 };
  expect(bundle(sca)).toMatchObject({
    read: 0,
    findings: [],
    excluded: [],
    report: { collection: { completeness: { collection: "partial" } } },
  });
  expect(() => bundle({ ...sca, category: "code" })).toThrow(
    "successful SCA scan",
  );
  expect(() => bundle({ ...sca, outcome: "denied" })).toThrow(
    "did not succeed",
  );
  expect(() => bundle({ ...sca, issueCount: "0" })).toThrow("integer");
  expect(() =>
    bundle(sca, { ...sca, category: "code", issueCount: 2 }),
  ).toThrow("reported issues");
  expect(() =>
    normalizeSnykFindingsExport({ ...input, provider: "other" }),
  ).toThrow("from Snyk");
  expect(() =>
    normalizeSnykFindingsExport({
      ...input,
      format: "snyk-findings-export/v2",
    }),
  ).toThrow("v1");
});

test("mixed plugin bundles explicitly exclude other products and licenses", () => {
  const input = snykPluginExport();
  for (const [scanner, category, scan] of [
    ["snyk-code", "dependency_vulnerability", "sca"],
    ["snyk-open-source", "license", "sca"],
    ["snyk-open-source", "dependency_vulnerability", "sbom"],
  ]) {
    const unsupported = structuredClone(input.findings[0]!);
    unsupported.id.value = `${scanner}/${category}/${scan}`;
    unsupported.originatingScanner = scanner!;
    unsupported.category = category!;
    unsupported.observation.scan = scan!;
    input.findings.push(unsupported);
  }
  const result = normalizeSnykFindingsExport(input);
  expect(result.findings).toHaveLength(1);
  expect(result.excluded.map((item) => item.position)).toEqual([2, 3, 4]);
  expect(
    result.excluded.every((item) =>
      item.reason.includes("Only Snyk Open Source SCA"),
    ),
  ).toBe(true);
});

test("native identities preserve dependency occurrences and projects across report ordering and machine paths", async () => {
  const first = snykJson();
  const originalId = normalizeSnykJson(first).findings[0]!.source_finding_id;
  first.path = "/another/checkout";
  first.summary = "Updated summary";
  first.vulnerabilities[0]!.description = "Updated advisory";
  first.vulnerabilities.push(structuredClone(first.vulnerabilities[0]!));
  first.vulnerabilities[1]!.from.splice(1, 0, "another-parent@1.0.0");
  const legacy = {
    ...first,
    displayTargetFile: undefined,
    vulnerabilities: first.vulnerabilities.map((row) => ({
      ...row,
      name: undefined,
    })),
  };
  expect(ids(normalizeSnykJson(legacy))).toEqual(ids(normalizeSnykJson(first)));

  const third = { ...first.vulnerabilities[0]!, id: "SNYK-EXAMPLE-2" };
  const before = normalizeSnykJson({
    ...first,
    uniqueCount: 2,
    vulnerabilities: [...first.vulnerabilities, third],
  });
  const after = normalizeSnykJson({ ...first, uniqueCount: 1 });
  expect(new Set(ids(before)).size).toBe(3);
  expect(ids(after)).toEqual(ids(before).slice(0, 2));
  const { vulnerabilities, ...context } = first;
  for (const [selection, uniqueCount] of [
    [before, 2],
    [after, 1],
  ] as const)
    for (const [index, vulnerability] of vulnerabilities.entries())
      expect(selection.findings[index]!.evidence.source_data).toEqual({
        project: { ...context, uniqueCount },
        vulnerability,
      });

  const second = {
    ...first,
    displayTargetFile: "services/worker/package.json",
  };
  const result = ids(normalizeSnykJson([first, second]));
  expect(new Set(result).size).toBe(4);
  expect(result[0]).toBe(originalId);
  expect(ids(await read([second, first]))).toEqual([
    ...result.slice(2),
    ...result.slice(0, 2),
  ]);
});

test("findings shared by .NET target frameworks are imported once", () => {
  const project = {
    ...snykJson(),
    packageManager: "nuget",
    displayTargetFile: "obj/project.assets.json",
  };
  const [shared] = project.vulnerabilities;
  const specific = { ...shared!, id: "SNYK-EXAMPLE-2" };
  const license = { ...shared!, id: "snyk:lic:nuget:example", type: "license" };
  const other = { ...license, id: "snyk:lic:nuget:other" };
  const scan = (dependencyCount: number, ...vulnerabilities: object[]) => ({
    ...project,
    dependencyCount,
    vulnerabilities,
  });
  const result = normalizeSnykJson([
    scan(1, shared!, license, other),
    scan(2, license, specific, shared!),
  ]);
  expect(result.read).toBe(6);
  expect(ids(result)).toEqual(
    ids(normalizeSnykJson(scan(1, shared!, specific))),
  );
  expect(result.findings.map((f) => f.evidence.source_data)).toMatchObject([
    { project: { dependencyCount: 1 } },
    { project: { dependencyCount: 2 } },
  ]);
  expect(result.excluded).toEqual(
    [2, 3, 4].map((position) => ({
      position,
      source_finding_id: expect.any(String),
      reason: expect.stringContaining("license findings are unsupported"),
    })),
  );

  const changed = scan(2, { ...shared!, fixedIn: ["2.0.0"] });
  for (const last of [changed, { ...project, path: "/work/another" }]) {
    const conflict = normalizeSnykJson([project, project, last]);
    expect(conflict.findings).toEqual([]);
    expect(conflict.excluded.map(({ position }) => position)).toEqual([
      1, 2, 3,
    ]);
  }
});

test("a nonfinite number cannot match null in a repeated Snyk record", () => {
  const project = snykJson();
  const row = project.vulnerabilities[0]!;
  const unscored = { ...row, score: null };
  const overflow = { ...row, score: JSON.parse("1e400") };
  for (const vulnerabilities of [
    [unscored, overflow],
    [overflow, unscored],
  ]) {
    const result = normalizeSnykJson({ ...project, vulnerabilities });
    expect(result.findings).toEqual([]);
    expect(result.excluded.map((item) => item.position)).toEqual([1, 2]);
  }
});

test("native SCA JSON excludes license records and preserves the clean empty-result distinction", () => {
  const license = {
    ...snykJson().vulnerabilities[0]!,
    id: "snyk:lic:npm:example:license",
    type: "license",
  };
  const mixed = snykJson();
  mixed.vulnerabilities.push(license);
  const result = normalizeSnykJson(mixed);
  expect(result.findings).toHaveLength(1);
  expect(result.excluded).toHaveLength(1);
  expect(result.excluded[0]!.reason).toContain(
    "license findings are unsupported",
  );
  expect(
    normalizeSnykJson({ ...snykJson(), ok: true, vulnerabilities: [] }),
  ).toEqual({ read: 0, findings: [], excluded: [] });
});

test("native project errors stop import, including partial all-projects output", () => {
  const failed = {
    ok: false,
    error: "Synthetic dependency resolution failed",
    path: "/work/example/worker",
  };
  const empty = {
    ...snykJson(),
    ok: false,
    vulnerabilities: [],
    uniqueCount: 0,
  };
  expect(() => normalizeSnykJson(empty)).toThrow("reported issues");
  expect(() =>
    normalizeSnykJson({ ...empty, ok: true, uniqueCount: 1 }),
  ).toThrow("reported issues");
  expect(() => normalizeSnykJson([snykJson(), failed])).toThrow(failed.error);
  for (const indicator of [{ docker: {} }, { applications: [] }])
    expect(() => normalizeSnykJson({ ...snykJson(), ...indicator })).toThrow(
      "Container",
    );
  expect(() => normalizeSnykJson({ ...snykJson(), ok: undefined })).toThrow(
    "completed",
  );
  expect(() => normalizeSnykJson([])).toThrow("no scanned projects");
});

test("native Snyk errors display the message without unrelated fields", () => {
  const message = "No manifest found.\nCheck the selected project.";
  const failed = {
    ok: false,
    error: { message, request: { id: "synthetic-request" } },
  };
  expect(() => normalizeSnykJson([snykJson(), failed])).toThrow(
    new Error(`Snyk scan failed: ${message}`),
  );
  expect(() =>
    normalizeSnykJson({ ok: false, error: { message: {} } }),
  ).toThrow(new Error("Snyk scan failed without an error message."));
});

test("native grouped JSON cannot silently collapse package occurrences", () => {
  const input = snykJson();
  const row = input.vulnerabilities[0]!;
  const result = normalizeSnykJson({
    ...input,
    vulnerabilities: [
      { ...row, from: [row.from] },
      { ...row, name: [row.name] },
    ],
  });
  expect(result.findings).toEqual([]);
  expect(result.excluded.map((e) => e.position)).toEqual([1, 2]);
});

test("SARIF discards oversized unrelated inventory and retains a referenced artifact", () => {
  const run = snykSarif().runs[0]!;
  const externalPropertyFileReferences = { artifacts: [], results: [] };
  const unrelated = {
    location: { uri: "other" },
    contents: { text: "x".repeat(270_000) },
  };
  const result = sarif({
    ...run,
    externalPropertyFileReferences,
    artifacts: [unrelated],
  });
  const context = result.findings[0]!.evidence.source_data?.["run"];
  expect(context).toMatchObject({ externalPropertyFileReferences });
  expect(context).not.toHaveProperty("artifacts");
  const artifact = {
    location: { uri: "package.json" },
    contents: { text: "package bytes" },
  };
  expect(
    sarif({ ...run, artifacts: [artifact] }).findings[0]?.evidence.source_data,
  ).toMatchObject({ run: { artifacts: [artifact] } });
  const inventory = [
    { location: { uri: "parent" } },
    { location: { uri: "child" }, parentIndex: 0 },
  ];
  const fixes = [{ artifactChanges: [{ artifactLocation: { index: 1 } }] }];
  const indexed = sarif({
    ...run,
    artifacts: inventory,
    results: [{ ...run.results[0], fixes }],
  });
  expect(indexed.findings[0]?.evidence.source_data).toMatchObject({
    run: { artifacts: inventory },
    result: { fixes },
  });
});

test("failed SCA scans reject valid rows and retain diagnostics for excluded rows", () => {
  const input = snykPluginExport();
  Object.assign(input.collection.scans[0]!, {
    outcome: "failed",
    error: "SCA timed out",
  });
  expect(() => normalizeSnykFindingsExport(input)).toThrow("SCA timed out");
  input.findings[0]!.originatingScanner = "snyk-code";
  expect(normalizeSnykFindingsExport(input)).toMatchObject({
    read: 1,
    findings: [],
    excluded: [{ position: 1 }],
    report: { errors: [expect.stringContaining("SCA timed out")] },
  });
});
