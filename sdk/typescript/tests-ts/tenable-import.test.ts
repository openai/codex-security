import { expect, mock, test } from "bun:test";
import { main } from "../src/cli.js";
import { createCliTest } from "./support/cli-run.js";
import {
  createPublicationFixture,
  options,
} from "./support/publication-fixture.js";
import { prepareLocalExternalImport } from "../src/external-findings-import.js";
import {
  prepareExternalPublication,
  prepareNormalizedExternalPublication,
} from "../src/external-findings-publish.js";
import { readTenableFindings } from "../src/tenable-findings.js";
import { asset, repositoryUrl, row, selection } from "./support/tenable.js";
import { localReportFixture } from "./external-findings-local-helpers.js";
import { fileReader, localPreview } from "./support/local-only-import.js";

const report = {
  ...selection,
  findings: [{ ...row, code_file_path: "src/app.ts", code_line_number: "7" }],
};
const source = {
  provider: "tenable",
  sourceKey: "example/tenable/code-repository",
  sourceRepositoryUrl: repositoryUrl,
} as const;

function checkout() {
  return localReportFixture("tenable.json", source, {
    remote: repositoryUrl + ".git",
  });
}

const read = fileReader(readTenableFindings, source);

test("the reader preserves vendor state and optional severity and locations", async () => {
  const { findings } = await read({
    ...report,
    findings: [
      {
        ...row,
        severity: "INFO",
        state: "FIXED",
        description: "Outdated dependency",
        solution: "Update the dependency",
      },
      {
        ...row,
        finding_id: "00018",
        severity: "unrated",
        code_file_path: "src/app.ts",
      },
    ],
  });
  expect(findings[0]!.evidence).toMatchObject({
    severity: "informational",
    description: "Outdated dependency",
    locations: [],
    source_data: {
      finding: { state: "FIXED", solution: "Update the dependency" },
    },
  });
  expect(findings[1]!.evidence).toMatchObject({
    severity: "unknown",
    locations: [{ path: "src/app.ts", line: null }],
  });
});

test("the reader rejects ambiguous assets, findings and locations", async () => {
  for (const [override, message] of [
    [{ asset: { ...asset, asset_class: "DEVICE" } }, "CODE_REPOSITORY"],
    [{ findings: [row, row] }, "Duplicate Tenable finding ID"],
    [
      {
        findings: [
          { ...row, asset_id: "20000000-0000-4000-8000-000000000002" },
        ],
      },
      "selected Code Repository asset",
    ],
    [
      { findings: [{ ...row, code_file_path: "../unrelated" }] },
      "repository-relative",
    ],
    [
      {
        findings: [
          { ...report.findings[0], code_line_number: "9007199254740993" },
        ],
      },
      "positive integer",
    ],
  ] as const)
    await expect(read({ ...report, ...override })).rejects.toThrow(message);
});

test("Local Tenable imports update by the literal vendor ID", async () => {
  await using fixture = await checkout();
  await fixture.writeJson(report);
  const preview = await localPreview(fixture, source);
  const prepared = await fixture.prepareNormalized(preview);
  expect((await prepared.import()).counts.created).toBe(1);
  expect(preview.findings[0]).toMatchObject({
    source_finding_id: "00017",
    evidence: {
      title: row.finding_name,
      severity: "high",
      locations: [{ path: "src/app.ts", line: 7 }],
    },
  });
  await fixture.writeJson({
    ...report,
    findings: [{ ...row, finding_name: "Revised finding" }],
  });
  expect((await (await fixture.prepare()).import()).counts.updated).toBe(1);
  expect(await fixture.read()).toMatchObject([
    {
      sourceFindingId: "00017",
      provider: "tenable",
      sourceKey: source.sourceKey,
      version: 2,
      evidence: { title: "Revised finding", locations: [] },
      assessment: { state: "not_assessed" },
    },
  ]);
});

test("file and normalized imports verify repository and finding identity, even for empty selections", async () => {
  await using fixture = await checkout();
  await fixture.writeJson(report);
  await expect(
    fixture.prepare({ sourceRepositoryUrl: undefined }),
  ).rejects.toThrow(/repository/i);
  const otherUrl = "https://github.com/example/other";
  const { preview } = await fixture.prepare();
  const wrongReport = structuredClone(preview);
  wrongReport.report!["repositoryUrl"] = otherUrl;
  await expect(fixture.prepareNormalized(wrongReport)).rejects.toThrow(
    /repository/i,
  );
  const wrongRow = structuredClone(preview);
  wrongRow.findings[0]!.evidence.source_data!["repository_url"] = otherUrl;
  await expect(fixture.prepareNormalized(wrongRow)).rejects.toThrow(
    /repository/i,
  );
  const wrongId = structuredClone(preview);
  wrongId.findings[0]!.source_finding_id = "17";
  await expect(fixture.prepareNormalized(wrongId)).rejects.toThrow(
    /finding ID|identity/i,
  );
  fixture.git("remote", "set-url", "origin", otherUrl);
  await fixture.writeJson({ ...report, findings: [] });
  await expect(fixture.prepare()).rejects.toThrow(/fetch remote/);
  fixture.git("remote", "set-url", "origin", repositoryUrl);
  const runWorkbench = mock(async () => {
    throw new Error("Unexpected workbench call");
  });
  const empty = await prepareLocalExternalImport(
    fixture.file,
    { ...source, repository: fixture.repository },
    { environment: fixture.environment, runWorkbench },
  );
  expect((await empty.import()).counts).toEqual({
    created: 0,
    updated: 0,
    unchanged: 0,
  });
  expect(runWorkbench).not.toHaveBeenCalled();
});

const cloudFixture = createPublicationFixture();
const readCloudReport = (file: string) =>
  readTenableFindings(file, repositoryUrl, [], "cloud");
async function destination() {
  const cloud = await cloudFixture(report, repositoryUrl);
  cloud.state.mediaType =
    "application/vnd.openai.codex-security.scanner-imports.v1+json";
  cloud.state.catalogHeaders = { "Codex-Security-Import-Scope": "personal" };
  return cloud;
}

test("Cloud folds custom GitHub path case but respects explicit GitLab mappings", async () => {
  await using fixture = await checkout();
  const original = "https://git.example.com/Org/Repo";
  const declared = original.toLowerCase();
  await fixture.writeJson({ ...report, repository_url: original });
  await expect(readTenableFindings(fixture.file, declared)).rejects.toThrow(
    /different repository/,
  );
  await expect(
    readTenableFindings(
      fixture.file,
      declared,
      [{ url: declared, platform: "gitlab" }],
      "cloud",
    ),
  ).rejects.toThrow(/repository/);
  const result = await readTenableFindings(fixture.file, declared, [], "cloud");
  expect(result.findings[0]!.evidence.source_data).toMatchObject({
    repository_url: original,
  });
});

test("Cloud excludes oversized Tenable fields and IDs while retaining eligible findings", async () => {
  await using fixture = await checkout();
  await fixture.writeJson({
    ...report,
    findings: [
      { ...row, description: "x".repeat(65_537) },
      { ...row, finding_id: "00018", description: "  " },
      { ...row, finding_id: "x".repeat(513) },
    ],
  });
  const result = await readCloudReport(fixture.file);
  expect(result.read).toBe(3);
  expect(result.findings.map((item) => item.source_finding_id)).toEqual([
    "00018",
  ]);
  expect(result.findings[0]!.evidence.source_data).toMatchObject({
    finding: { description: "  " },
  });
  expect(result.excluded).toMatchObject([
    { position: 1, source_finding_id: row.finding_id },
    { position: 3, source_finding_id: null },
  ]);
});

test("the CLI publishes a Tenable finding with its literal ID, source and evidence", async () => {
  const cloud = await destination();
  const cli = createCliTest(main);
  const code = await cli.runCli(
    [
      ...cloud.commandFor("tenable"),
      `--source-repository-url=${repositoryUrl}`,
      "--yes",
    ],
    cloud.cliDeps,
  );
  expect(code, cli.stderr.text()).toBe(0);
  expect(cloud.reports.get(row.finding_id)).toMatchObject({
    source: { provider: "tenable", source_key: options.sourceKey },
    source_finding_id: "00017",
    evidence: {
      locations: [{ path: "src/app.ts", line: 7 }],
      source_data: {
        asset,
        finding: report.findings[0],
        repository_url: repositoryUrl,
      },
    },
  });
});

test("Cloud requires a verified Tenable repository independent of the report and rows", async () => {
  const cloud = await destination();
  const parsed = await readCloudReport(cloud.file);
  const settings = { ...options, provider: source.provider };
  const deps = { ...cloud.deps, sourceRepositories: [{ url: repositoryUrl }] };
  await expect(
    prepareExternalPublication(cloud.file, settings, deps),
  ).rejects.toThrow(/source-repository-url/);
  const rows = { ...parsed, report: undefined };
  for (const input of [parsed, rows])
    await expect(cloud.prepareNormalized(input, settings)).rejects.toThrow(
      /source-repository-url/,
    );
  expect(cloud.state.catalogReads).toBe(0);
  const prepared = await prepareNormalizedExternalPublication(
    rows,
    settings,
    deps,
  );
  expect(prepared.preview.findings[0]?.source_finding_id).toBe(row.finding_id);
});

test("normalized Tenable publication rejects changed identities and mislabeled native rows before upload", async () => {
  const cloud = await destination();
  const parsed = await readCloudReport(cloud.file);
  const settings = { ...options, ...source };
  const otherId = structuredClone(parsed);
  otherId.findings[0]!.source_finding_id = "17";
  await expect(cloud.prepareNormalized(otherId, settings)).rejects.toThrow(
    /finding ID/i,
  );
  const otherAsset = structuredClone(parsed);
  otherAsset.report!["asset"] = {
    ...asset,
    asset_id: "20000000-0000-4000-8000-000000000002",
  };
  await expect(cloud.prepareNormalized(otherAsset, settings)).rejects.toThrow(
    /asset/i,
  );
  const otherRepository = structuredClone(parsed);
  otherRepository.findings[0]!.evidence.source_data!["repository_url"] =
    "https://github.com/example/other";
  await expect(
    cloud.prepareNormalized(otherRepository, settings),
  ).rejects.toThrow(/repository/i);
  await expect(
    cloud.prepareNormalized({ ...parsed, report: undefined }, options),
  ).rejects.toThrow(/tenable/i);
  expect(cloud.state.catalogReads).toBe(0);
  expect(cloud.posts).toHaveLength(0);
});

test("normalized Tenable imports reject malformed retained fields before Cloud discovery", async () => {
  const cloud = await destination();
  const parsed = await readCloudReport(cloud.file);
  const settings = { ...options, ...source };
  await using local = await checkout();
  for (const invalid of [
    { finding: { ...row, state: { active: true } } },
    { finding: { ...row, code_line_number: false } },
    { finding: { ...row, code_file_path: "../unrelated" } },
    { finding: { ...row, code_line_number: "7" } },
    { finding: { ...report.findings[0], code_line_number: "0" } },
    {
      finding: { ...report.findings[0], code_line_number: "9007199254740993" },
    },
    { asset: { ...asset, asset_name: 42 } },
  ]) {
    const input = structuredClone(parsed);
    Object.assign(input.findings[0]!.evidence.source_data!, invalid);
    await expect(local.prepareNormalized(input)).rejects.toThrow(/Tenable/);
    await expect(
      cloud.prepareNormalized({ ...input, report: undefined }, settings),
    ).rejects.toThrow(/Tenable/);
  }
  expect(cloud.state.catalogReads).toBe(0);
  expect(cloud.posts).toHaveLength(0);
});

test("retained Tenable rows preserve sparse display fields, extensions and literal identities", async () => {
  const cloud = await destination();
  const parsed = await readCloudReport(cloud.file);
  const settings = { ...options, ...source };
  const asset_id = "ABCDEF00-0000-4000-8000-000000000001";
  const retained = {
    ...selection,
    asset: { asset_id, asset_class: asset.asset_class },
    finding: { asset_id, finding_id: row.finding_id, extra: { checked: true } },
  };
  parsed.findings[0]!.evidence.source_data = retained;
  const prepared = await cloud.prepareNormalized(
    { ...parsed, report: undefined },
    settings,
  );
  expect(prepared.preview.findings[0]!.evidence.source_data).toEqual(retained);

  await using local = await checkout();
  retained.asset.asset_id = retained.finding.asset_id = "legacy-local-id";
  parsed.report!["asset"] = retained.asset;
  expect(
    (await local.prepareNormalized(parsed)).preview.findings[0]!.evidence
      .source_data,
  ).toEqual(retained);
  await expect(cloud.prepareNormalized(parsed, settings)).rejects.toThrow(
    /asset/i,
  );
});

test("Tenable keeps distinct Git paths on an unknown host", async () => {
  await using fixture = await checkout();
  const url = "https://git.example.test/team/repo";
  fixture.git("remote", "set-url", "origin", url);
  await fixture.writeJson({ ...report, repository_url: url + ".git" });
  await expect(fixture.prepare({ sourceRepositoryUrl: url })).rejects.toThrow(
    /repository/u,
  );
  const mapped = {
    sourceRepositoryUrl: url,
    sourceRepositories: [{ url, platform: "gitlab" as const }],
  };
  const { preview, matchesRepositoryRemote } = await fixture.prepare(mapped);
  expect(matchesRepositoryRemote).toBe(true);
  expect(
    (await fixture.prepareNormalized(preview, mapped)).matchesRepositoryRemote,
  ).toBe(true);
  await fixture.writeJson({ ...report, repository_url: url });
  expect(
    (await fixture.prepare({ sourceRepositoryUrl: url }))
      .matchesRepositoryRemote,
  ).toBe(true);
});
