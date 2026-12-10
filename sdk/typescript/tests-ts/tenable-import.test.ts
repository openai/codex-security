import { expect, mock, test } from "bun:test";
import { prepareLocalExternalImport } from "../src/external-findings-import.js";
import { readTenableFindings } from "../src/tenable-findings.js";
import { asset, repositoryUrl, row, selection } from "./support/tenable.js";
import { localReportFixture } from "./external-findings-local-helpers.js";
import { fileReader, localOnlyPreview } from "./support/local-only-import.js";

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

test("Tenable previews are local-only and update by the literal vendor ID", async () => {
  await using fixture = await checkout();
  await fixture.writeJson(report);
  const preview = await localOnlyPreview(fixture, source);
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
