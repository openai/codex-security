import { expect, test } from "bun:test";
import { rm } from "node:fs/promises";
import exampleFindings from "../../../examples/tenzai/findings.json";
import { prepareNormalizedLocalImport } from "../src/external-findings-local.js";
import { prepareStoredFindingsPublication } from "../src/stored-findings-publication.js";
import { readTenzaiFindings } from "../src/tenzai-findings.js";
import { localReportFixture } from "./external-findings-local-helpers.js";
import {
  createPublicationFixture,
  options,
} from "./support/publication-fixture.js";
import { fileReader, localPreview } from "./support/scanner-import.js";

const repositoryUrl = "https://github.com/example/project";
const source = {
  provider: "tenzai",
  sourceKey: "example/application/test",
  sourceRepositoryUrl: repositoryUrl,
} as const;
const finding = exampleFindings[0]!;

function checkout() {
  return localReportFixture("tenzai.json", source, { remote: repositoryUrl });
}

const read = fileReader(readTenzaiFindings, source);
const publication = createPublicationFixture();
const cloudOptions = { ...options, ...source };

async function cloudFixture(records: unknown = [finding]) {
  const cloud = await publication(records, repositoryUrl);
  cloud.state.mediaType =
    "application/vnd.openai.codex-security.scanner-imports.v1+json";
  cloud.state.catalogHeaders["Codex-Security-Import-Scope"] = "personal";
  return cloud;
}

test("Tenzai accepts a complete items page and rejects missing or inconsistent pagination", async () => {
  const page = { items: [finding], page: 1, pages: 1, total: 1, size: 50 };
  expect((await read(page)).findings[0]?.source_finding_id).toBe(finding.id);
  for (const field of ["page", "pages", "total"] as const) {
    const { [field]: _, ...incomplete } = page;
    await expect(read(incomplete)).rejects.toThrow("--paginate");
    await expect(read({ ...page, [field]: 2 })).rejects.toThrow("--paginate");
  }
  await expect(read({ items: [finding] })).rejects.toThrow("--paginate");
  await expect(read({ error: "HTTP 403" })).rejects.toThrow(
    "Expected Tenzai Test findings",
  );
});

test("Tenzai requires one Test and application, and excludes ambiguous finding identities", async () => {
  for (const other of [
    { ...finding, testId: "another-test" },
    { ...finding, appId: "another-application" },
    { ...finding, testId: undefined, state: "OPEN" },
  ]) {
    await expect(
      read([finding, { ...other, id: "another-finding" }]),
    ).rejects.toThrow(/Test|application/u);
  }
  const result = await read([
    finding,
    finding,
    { ...finding, id: "unique", name: "" },
  ]);
  expect(result.findings).toEqual([]);
  expect(result.excluded.map(({ position }) => position)).toEqual([1, 2, 3]);
});

test("Tenzai keeps informational and unknown severities and does not substitute CVSS for severity", async () => {
  const { findings } = await read([
    {
      ...finding,
      severity: "INFORMATIONAL",
      status: "FIXED",
      cve: "CVE-2026-12345",
    },
    { ...finding, id: "unknown", severity: "UNRATED", cvss: { score: 9.8 } },
  ]);
  expect(findings[0]!.evidence).toMatchObject({
    severity: "informational",
    advisory_ids: ["CVE-2026-12345"],
    source_data: { finding: { status: "FIXED" } },
  });
  expect(findings[1]!.evidence.severity).toBe("unknown");
});

test("a local Tenzai preview retains runtime evidence and accepts a single updated finding", async () => {
  await using fixture = await checkout();
  await fixture.writeJson([finding]);
  const preview = await localPreview(fixture, source);
  const prepared = await fixture.prepareNormalized(preview);
  expect((await prepared.import()).counts.created).toBe(1);
  const { evidence } = preview.findings[0]!;
  expect(evidence).toMatchObject({
    title: finding.name,
    severity: "high",
    source_scan_id: finding.testId,
    locations: [],
    source_data: { finding },
  });
  expect(evidence.description).toContain(finding.impact);
  expect(evidence.description).toContain("Check ownership.");
  await fixture.writeJson({
    ...finding,
    name: "Revised finding",
    severity: "MEDIUM",
  });
  expect((await (await fixture.prepare()).import()).counts.updated).toBe(1);
  expect(await fixture.read()).toMatchObject([
    {
      sourceFindingId: finding.id,
      provider: "tenzai",
      sourceKey: source.sourceKey,
      version: 2,
      evidence: { title: "Revised finding", severity: "medium" },
      assessment: { state: "not_assessed" },
    },
  ]);
});

test("Tenzai Cloud imports retain native evidence and report rows that exceed Cloud limits", async () => {
  const cloud = await cloudFixture([
    finding,
    { ...finding, id: "x".repeat(513) },
  ]);
  const raw = await cloud.prepareFile(cloudOptions);
  expect(raw.preview.excluded).toMatchObject([{ position: 2 }]);
  expect(cloud.posts).toHaveLength(0);
  expect((await raw.publish()).verified).toBe(1);
  expect(cloud.reports.get(finding.id)?.evidence).toMatchObject({
    source_scan_id: finding.testId,
    locations: [],
    source_data: { finding },
  });
  const replay = await cloud.prepareNormalized(
    await read(finding),
    cloudOptions,
  );
  expect((await replay.publish()).counts.unchanged).toBe(1);
});

test("Tenzai Cloud verifies the retained Test and repository before sending evidence", async () => {
  const cloud = await cloudFixture();
  const input = await read(finding);
  await expect(
    cloud.prepareNormalized(input, { ...cloudOptions, provider: "wiz" }),
  ).rejects.toThrow(/tenzai provider/i);
  const changed = structuredClone(input);
  changed.findings[0]!.evidence.source_scan_id = "different-test";
  await expect(cloud.prepareNormalized(changed, cloudOptions)).rejects.toThrow(
    /native identity/,
  );
  await expect(
    cloud.prepareNormalized({ ...input, report: undefined }, cloudOptions),
  ).rejects.toThrow(/require a report/);
  await expect(
    cloud.prepareNormalized(input, {
      ...cloudOptions,
      sourceRepositoryUrl: "https://github.com/example/other",
    }),
  ).rejects.toThrow(/does not match/);
  expect(cloud.state.catalogReads).toBe(0);
  cloud.state.repositoryUrl = "https://github.com/example/other";
  await expect(cloud.prepareFile(cloudOptions)).rejects.toThrow(
    /selected Cloud repository/,
  );
  expect(cloud.posts).toHaveLength(0);
});

test("stored Tenzai findings publish using their verified Git remote after the export is removed", async () => {
  const cloud = await cloudFixture();
  await using local = await checkout();
  await local.writeJson([finding]);
  await (await local.prepare()).import();
  const [row] = await local.read();
  await rm(local.file);
  const prepare = () =>
    prepareStoredFindingsPublication(
      {
        repository: local.repository,
        findings: [{ id: row!.id, version: row!.version }],
      },
      options,
      {
        fetch: cloud.deps.fetch,
        environment: {
          ...local.environment,
          CODEX_HOME: cloud.environment.CODEX_HOME,
        },
      },
    );
  cloud.state.repositoryUrl = "https://github.com/example/other";
  await expect(prepare()).rejects.toThrow(/selected Cloud repository/);
  cloud.state.repositoryUrl = repositoryUrl;
  const { groups, excluded } = await prepare();
  expect(excluded).toEqual([]);
  expect(cloud.posts).toHaveLength(0);
  const [group] = groups;
  expect((await group!.publish(group!.reviewId)).verified).toBe(1);
  expect(cloud.reports.get(finding.id)?.evidence.source_data).toEqual(
    row!.evidence.source_data,
  );
});

test("Tenzai verifies the declared checkout even for empty reports and normalized replay", async () => {
  await using fixture = await checkout();
  await fixture.writeJson([finding]);
  await expect(
    fixture.prepare({ sourceRepositoryUrl: undefined }),
  ).rejects.toThrow(/source-repository-url/u);
  const { preview } = await fixture.prepare();
  const wrongId = structuredClone(preview);
  wrongId.findings[0]!.source_finding_id = "different-id";
  await expect(fixture.prepareNormalized(wrongId)).rejects.toThrow(/identity/u);
  for (const field of ["testId", "appId"]) {
    const other = structuredClone(preview);
    other.report![field] = "foreign";
    await expect(fixture.prepareNormalized(other)).rejects.toThrow(
      "Test and application",
    );
  }
  const wrongRepository = structuredClone(preview);
  wrongRepository.report!["repositoryUrl"] = "https://github.com/example/other";
  await expect(fixture.prepareNormalized(wrongRepository)).rejects.toThrow(
    /repository/u,
  );
  fixture.git(
    "remote",
    "set-url",
    "origin",
    "https://github.com/example/other",
  );
  await fixture.writeJson([]);
  await expect(fixture.prepare()).rejects.toThrow(/fetch remote/u);
  fixture.git("remote", "set-url", "origin", repositoryUrl);
  expect((await (await fixture.prepare()).import()).counts).toEqual({
    created: 0,
    updated: 0,
    unchanged: 0,
  });
  await expect(
    prepareNormalizedLocalImport(
      preview,
      { ...source, provider: "wiz", repository: fixture.repository },
      { environment: fixture.environment },
    ),
  ).rejects.toThrow(/tenzai provider/u);
});
