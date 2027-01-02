import {
  normalizeSnykFindingsExport,
  normalizeSnykSarif,
  readSnykFindings,
} from "../src/snyk-findings.js";
import { expect, test } from "bun:test";
import {
  azure,
  localReportFixture,
  withSarifRepositories,
} from "./external-findings-local-helpers.js";
import {
  snykJson,
  snykPluginExport,
  snykSarif,
} from "./support/snyk-import-fixtures.js";

const project = "https://github.com/example/project";
const other = "https://github.com/example/other";
const checkout = (remote: string) =>
  localReportFixture(
    "snyk.json",
    { provider: "snyk", sourceKey: "snyk-sca" },
    { remote },
  );

async function save(
  fixture: Awaited<ReturnType<typeof checkout>>,
  input: unknown,
) {
  await fixture.writeJson(input);
  return (await (await fixture.prepare()).import()).counts;
}

test("plugin imports version collection evidence without changing occurrence identities", async () => {
  const bundle = snykPluginExport();
  const first = bundle.findings[0]!;
  for (const advisory of ["SNYK-EXAMPLE-2", "SNYK-EXAMPLE-3"]) {
    const other = structuredClone(first);
    other.id.value = other.id.value.replace(other.rule.id, advisory);
    other.rule.id = advisory;
    other.nativeRecord.id = advisory;
    bundle.findings.push(other);
  }
  const scan = bundle.collection.scans[0]!;
  scan.issueCount = 3;
  await using fixture = await checkout(bundle.collection.target.repository);
  expect((await save(fixture, bundle)).created).toBe(3);
  const { findings, ...context } = bundle;
  const omitted = structuredClone({ ...context, finding: findings.pop()! });
  first.nativeRecord.unknownField = "Revised vendor detail";
  expect(await save(fixture, bundle)).toEqual({
    created: 0,
    updated: 1,
    unchanged: 1,
  });
  scan.issueCount = 2;
  expect((await save(fixture, bundle)).updated).toBe(2);
  const rows = [...(await fixture.read())].sort(
    (left, right) => right.version - left.version,
  );
  expect(rows.map((row) => [row.version, row.evidence.source_data])).toEqual([
    [3, { ...context, finding: first }],
    [2, { ...context, finding: findings[1] }],
    [1, omitted],
  ]);
});

test("three Snyk exports of one advisory keep their stored identities in a shared namespace", async () => {
  await using fixture = await checkout(project);
  const plugin = snykPluginExport();
  const json = snykJson();
  const sarif = snykSarif();
  json.path = "/work/example/services/api";
  plugin.collection.target.path = json.path;
  plugin.findings[0]!.nativeRecord.filePath =
    "/work/example/services/api/package.json";
  for (const report of [plugin, json, sarif])
    expect((await save(fixture, report)).created).toBe(1);
  expect((await save(fixture, sarif)).unchanged).toBe(1);
  const finding = plugin.findings[0]!;
  finding.nativeRecord.isIgnored = false;
  finding.severity.value = "medium";
  const vulnerability = json.vulnerabilities[0]!;
  vulnerability.description = "Updated dependency evidence";
  vulnerability.severity = "critical";
  const rule = sarif.runs[0]!.tool.driver.rules[0]!;
  rule.shortDescription.text = "Low severity - remaining alert";
  for (const report of [json, sarif, plugin]) {
    await fixture.writeJson(report);
    const normalized = await readSnykFindings(fixture.file, "local");
    const input = {
      ...normalized,
      snykRestContext: normalized.snykRestContext,
    };
    const prepared = await fixture.prepareNormalized(input);
    expect((await prepared.import()).counts.updated).toBe(1);
  }
  const records = await fixture.read();
  expect(records).toHaveLength(3);
  const stored = (id: string) => {
    const record = records.find((row) => row.sourceFindingId === id)!;
    expect(record).toMatchObject({
      provider: "snyk",
      version: 2,
      assessment: { state: "not_assessed" },
      evidence: {
        advisory_ids: ["SNYK-EXAMPLE-1", "CVE-2099-0001"],
        packages: [
          {
            name: "@example/package",
            ecosystem: "npm",
            installed_version: "1.0.0",
            manifest_path: null,
          },
        ],
        locations: [],
        source_updated_at: null,
      },
    });
    return record.evidence;
  };
  expect(
    stored(
      "snyk-plugin:af3849faabb2a69b8a0de1c34fd22bc930d3480724967391bc4915215c54cfc5",
    ),
  ).toMatchObject({
    title: "Synthetic vulnerability",
    description: "Partial scanner description",
    severity: "medium",
    code_revision: "synthetic-revision",
    packages: [{ fixed_versions: ["1.0.1"] }],
    source_data: {
      format: plugin.format,
      collection: plugin.collection,
      finding,
    },
  });
  const { vulnerabilities: _rows, ...context } = json;
  expect(
    stored(
      "snyk-json:1c8768bda0ae02bec7076a5062619f38a0d67d080ec78dddfb473804515a7113",
    ),
  ).toMatchObject({
    title: "Synthetic vulnerability",
    description: "Updated dependency evidence",
    severity: "critical",
    code_revision: null,
    packages: [{ fixed_versions: ["1.0.1"] }],
    source_data: { project: context, vulnerability },
  });
  const run = sarif.runs[0]!;
  expect(
    stored(
      "snyk-sarif:7d12850848c312631808859df807665c02b11b97e22536ca30f369aa80701f11",
    ),
  ).toMatchObject({
    title: rule.shortDescription.text,
    description: `${run.results[0]!.message.text}\n\n${rule.help.markdown}`,
    severity: "low",
    packages: [{ fixed_versions: [] }],
    source_data: {
      rule,
      result: run.results[0],
      run: { automationDetails: run.automationDetails },
      driver: { name: "Snyk Open Source", semanticVersion: "1.0.0" },
    },
  });
});

test("Snyk checks clean reports and every project against the local checkout", async () => {
  await using fixture = await checkout(project);
  const vulnerable = { ...snykJson(), path: project };
  const clean = { ...vulnerable, ok: true, vulnerabilities: [] };
  const plugin = snykPluginExport();
  plugin.collection.target.repository = other;
  plugin.collection.scans[0]!.issueCount = 0;
  plugin.findings = [];
  const report = snykSarif();
  const foreign = {
    ...report.runs[0],
    versionControlProvenance: [{ repositoryUri: other }],
  };
  for (const input of [
    { ...vulnerable, path: other + "#release" },
    [vulnerable, { ...clean, path: other + "#release" }],
    plugin,
    { ...report, runs: [{ ...foreign, results: [] }] },
  ]) {
    await fixture.writeJson(input);
    await expect(fixture.prepare()).rejects.toThrow(/repository/i);
  }
  const selected = normalizeSnykSarif({ ...report, runs: [foreign] });
  const prepare = (sourceRepositoryUrl: string) =>
    fixture.prepareNormalized(selected, { sourceRepositoryUrl });
  fixture.git("remote", "add", "upstream", other);
  expect((await prepare(other)).matchesRepositoryRemote).toBe(true);
  await expect(prepare(project)).rejects.toThrow(
    "does not match the normalized finding source",
  );
  expect(await fixture.read()).toEqual([]);
  await fixture.writeJson([
    vulnerable,
    { ...clean, path: project + "#release" },
  ]);
  expect((await fixture.prepare()).preview.findings).toHaveLength(1);
});

test("Snyk checks Azure repositories in SARIF and plugin exports against each remote", async () => {
  const { url, remote } = azure;
  await using fixture = await checkout(remote);
  const { prepareNormalized: replay } = fixture;
  const report = (...urls: string[]) =>
    withSarifRepositories(snykSarif(), urls);
  const mapping = { sourceRepositories: [{ url }] };
  const prepare = (...urls: string[]) =>
    replay(normalizeSnykSarif(report(...urls)), mapping);
  await expect(prepare(url + ".git")).rejects.toThrow(
    "does not match the normalized finding source",
  );
  for (const claim of [
    other,
    "https://dev.azure.com:8443/example/project/_git/repo",
  ])
    await expect(prepare(claim)).rejects.toThrow("does not match");

  const plugin = snykPluginExport();
  plugin.collection.target.repository = remote;
  await fixture.writeJson(plugin);
  expect(
    (await fixture.prepare({ sourceRepositoryUrl: url }))
      .matchesRepositoryRemote,
  ).toBe(true);
  const readerPlugin = {
    ...normalizeSnykFindingsExport(plugin),
    sourceRepositoryUrl: url,
  };
  const projection = {
    kind: "sast" as const,
    repository: {
      url: "https://ssh.dev.azure.com:0443/v3/example/project/repo",
    },
  };
  readerPlugin.findings[0]!.evidence.details = projection;
  expect((await replay(readerPlugin)).matchesRepositoryRemote).toBe(true);
  const preparePlugin = () =>
    replay(normalizeSnykFindingsExport(plugin), mapping);
  for (const claim of [
    "ssh://git@ssh.dev.azure.com/v3/example/project/repo.git",
    remote + ".git",
  ]) {
    plugin.collection.target.repository = claim;
    await fixture.writeJson(plugin);
    await expect(fixture.prepare()).rejects.toThrow("does not match");
    await expect(preparePlugin()).rejects.toThrow("does not match");
  }
  const projected = normalizeSnykFindingsExport(plugin);
  projected.findings[0]!.evidence.details = projection;
  await expect(replay(projected)).rejects.toThrow("does not match");
  plugin.findings = [];
  plugin.collection.scans[0]!.issueCount = 0;
  await expect(preparePlugin()).rejects.toThrow("does not match");
  const empty = normalizeSnykFindingsExport(plugin);
  empty.report = { collection: { scanner: "custom" } };
  expect((await replay(empty, mapping)).preview.report).toEqual(empty.report);
  await fixture.writeJson(report(url, remote + ".git"));
  await expect(fixture.prepare()).rejects.toThrow("does not match");
  fixture.git("remote", "add", "second", remote + "-second");
  expect((await prepare(url, url + "-second")).matchesRepositoryRemote).toBe(
    true,
  );
  fixture.git("remote", "set-url", "second", remote + ".git");
  expect((await prepare(url, url + ".git")).matchesRepositoryRemote).toBe(true);
  const mixed = normalizeSnykSarif(report(url + ".git", url));
  for (const row of [projected, mixed])
    row.findings[0]!.evidence.details = { kind: "sast", repository: { url } };
  expect((await replay(mixed)).matchesRepositoryRemote).toBe(true);
  await expect(replay(projected)).rejects.toThrow("does not match");
  const reader = {
    ...normalizeSnykSarif(report(url + ".git")),
    sourceRepositoryUrl: url,
  };
  await expect(replay(reader)).rejects.toThrow(
    "does not match the normalized finding source",
  );
  fixture.git("remote", "set-url", "second", project);
  expect(
    (await prepare(url, "git@github.com:example/project.git"))
      .matchesRepositoryRemote,
  ).toBe(true);
});

test("a Snyk plugin export requires its original SSH port", async () => {
  const remote = (port: number) =>
    `ssh://git@github.example.test:${port}/example/project.git`;
  await using fixture = await checkout(remote(2223));
  const input = snykPluginExport();
  input.collection.target.repository = remote(2222);
  await fixture.writeJson(input);
  await expect(fixture.prepare()).rejects.toThrow(/repository/i);
  fixture.git("remote", "set-url", "origin", remote(2222));
  const { preview } = await fixture.prepare();
  expect(preview.findings[0]?.evidence.source_data).toMatchObject({
    collection: { target: { repository: remote(2222) } },
  });
});
