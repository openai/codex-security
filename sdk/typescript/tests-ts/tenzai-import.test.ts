import { expect, test } from "bun:test";
import exampleFindings from "../../../examples/tenzai/findings.json";
import { prepareNormalizedLocalImport } from "../src/external-findings-local.js";
import { wireJson } from "../src/record.js";
import { readTenzaiFindings } from "../src/tenzai-findings.js";
import { localReportFixture } from "./external-findings-local-helpers.js";
import { fileReader, localOnlyPreview } from "./support/local-only-import.js";

const repositoryUrl = "https://github.com/example/project";
const source = {
  provider: "tenzai",
  sourceKey: "example/application/test",
  sourceRepositoryUrl: repositoryUrl,
} as const;
const finding = exampleFindings[0]!;
const anotherId = "a0000000-0000-4000-8000-000000000002";

function checkout() {
  return localReportFixture("tenzai.json", source, { remote: repositoryUrl });
}

const read = fileReader(readTenzaiFindings, source);

test("only the Tenzai finding with a lossy score is excluded", async () => {
  const raw = wireJson.rawJSON;
  const result = await read({
    page: 1,
    pages: 1,
    total: 2,
    timing: raw("0.10000000000000001"),
    items: [
      { ...finding, cvssV4Score: raw("6.9000000000000001") },
      { ...finding, id: anotherId, cvssV4Score: raw("69e-1") },
    ],
  });
  expect(result.excluded).toMatchObject([
    { position: 1, reason: expect.stringContaining("loses precision") },
  ]);
  expect(result.findings).toMatchObject([
    {
      source_finding_id: anotherId,
      evidence: { source_data: { finding: { cvssV4Score: 6.9 } } },
    },
  ]);
});

test("Tenzai accepts a complete items page and rejects missing or inconsistent pagination", async () => {
  const page = { items: [finding], page: 1, pages: 1, total: 1, size: 50 };
  expect((await read(page)).findings[0]?.source_finding_id).toBe(finding.id);
  for (const field of ["page", "pages", "total"] as const) {
    const { [field]: _, ...incomplete } = page;
    await expect(read(incomplete)).rejects.toThrow("--paginate");
    await expect(read({ ...page, [field]: 2 })).rejects.toThrow("--paginate");
  }
  await expect(read({ ...page, pages: 0 })).rejects.toThrow("--paginate");
  expect((await read({ ...page, pages: 0, items: [], total: 0 })).read).toBe(0);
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
    await expect(read([finding, { ...other, id: anotherId }])).rejects.toThrow(
      /Test|application/u,
    );
  }
  const result = await read([
    finding,
    finding,
    { ...finding, id: anotherId, name: "" },
  ]);
  expect(result.findings).toEqual([]);
  expect(result.excluded.map(({ position }) => position)).toEqual([1, 2, 3]);
});

test("Tenzai replays mixed-case Test and application UUIDs without changing the native records", async () => {
  const testId = "bbbbbbbb-1111-4111-8111-111111111111";
  const appId = "cccccccc-2222-4222-8222-222222222222";
  const second = {
    ...finding,
    id: anotherId,
    testId: testId.toUpperCase(),
    appId: appId.toUpperCase(),
  };
  const preview = await read([{ ...finding, testId, appId }, second]);
  expect(preview.findings[1]!.evidence.source_data!["finding"]).toEqual(second);
  await using fixture = await checkout();
  expect(
    (await (await fixture.prepareNormalized(preview)).import()).counts.created,
  ).toBe(2);
});

test("Tenzai uses the canonical finding UUID and keeps the original record on replay", async () => {
  const upper = { ...finding, id: anotherId.toUpperCase() };
  const lower = { ...finding, id: anotherId };
  const ambiguous = await read([upper, lower, { ...finding, id: "FIND-1" }]);
  expect(ambiguous.findings).toEqual([]);
  expect(ambiguous.excluded.map((row) => row.source_finding_id)).toEqual([
    anotherId,
    anotherId,
    null,
  ]);
  expect(ambiguous.excluded[2]!.reason).toContain("UUID");

  await using fixture = await checkout();
  await fixture.writeJson(upper);
  const { preview } = await fixture.prepare();
  expect(preview.findings[0]!.source_finding_id).toBe(anotherId);
  expect(preview.findings[0]!.evidence.source_data!["finding"]).toEqual(upper);
  expect(
    (await (await fixture.prepareNormalized(preview)).import()).counts.created,
  ).toBe(1);
  await fixture.writeJson(lower);
  expect((await (await fixture.prepare()).import()).counts.updated).toBe(1);
});

test("Tenzai replays older uppercase UUIDs without changing stored keys", async () => {
  await using fixture = await checkout();
  const id = anotherId.toUpperCase();
  const prior = await read({ ...finding, id });
  prior.findings[0]!.source_finding_id = id;
  const replay = () => fixture.prepareNormalized(prior);
  expect((await (await replay()).import()).counts.created).toBe(1);
  expect((await (await replay()).import()).counts.unchanged).toBe(1);
  const [stored] = await fixture.read();
  expect(stored!.sourceFindingId).toBe(id);
  await fixture.writeJson({ ...finding, id });
  expect((await (await fixture.prepare()).import()).counts.unchanged).toBe(1);
  await fixture.writeJson({ ...finding, id: anotherId, name: "Revised" });
  expect((await (await fixture.prepare()).import()).counts.updated).toBe(1);
  expect(await fixture.read()).toMatchObject([
    {
      id: stored!.id,
      sourceFindingId: id,
      version: 2,
      evidence: { title: "Revised" },
    },
  ]);

  prior.read++;
  prior.findings.push({
    ...prior.findings[0]!,
    source_finding_id: id.toLowerCase(),
  });
  await expect(replay()).rejects.toThrow(/duplicate source finding id/iu);
});

test("Tenzai keeps informational and unknown severities and does not substitute CVSS for severity", async () => {
  const { findings } = await read([
    {
      ...finding,
      severity: "INFORMATIONAL",
      status: "FIXED",
      cve: "CVE-2026-12345",
    },
    { ...finding, id: anotherId, severity: "UNRATED", cvss: { score: 9.8 } },
  ]);
  expect(findings[0]!.evidence).toMatchObject({
    severity: "informational",
    advisory_ids: ["CVE-2026-12345"],
    source_data: { finding: { status: "FIXED" } },
  });
  expect(findings[1]!.evidence.severity).toBe("unknown");
});

test("a local-only Tenzai preview retains runtime evidence and accepts a single updated finding", async () => {
  await using fixture = await checkout();
  await fixture.writeJson([finding]);
  const preview = await localOnlyPreview(fixture, source);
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
  const wrongTest = structuredClone(preview);
  wrongTest.findings[0]!.evidence.source_scan_id = "another-test";
  await expect(fixture.prepareNormalized(wrongTest)).rejects.toThrow(
    "Test and application",
  );
  for (const provider of ["wiz", "custom"])
    await expect(
      prepareNormalizedLocalImport(
        preview,
        { ...source, provider, repository: fixture.repository },
        { environment: fixture.environment },
      ),
    ).rejects.toThrow(/tenzai provider/u);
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
});

test("Tenzai keeps the SCM mapping and checks every retained repository", async () => {
  const url = "https://git.example.test/team/project";
  await using fixture = await localReportFixture(
    "tenzai.json",
    { ...source, sourceRepositoryUrl: url },
    { remote: url },
  );
  await fixture.writeJson([finding]);
  const { preview } = await fixture.prepare();
  await expect(
    fixture.prepareNormalized(preview, {
      sourceRepositories: [{ url: url + ".git" }],
    }),
  ).rejects.toThrow(/repository/u);
  const conflicting = structuredClone(preview);
  conflicting.findings[0]!.evidence.details = {
    kind: "sast",
    repository: { url: url + "/other" },
  };
  await expect(fixture.prepareNormalized(conflicting)).rejects.toThrow(
    /repository/u,
  );
  fixture.git(
    "remote",
    "set-url",
    "origin",
    "git@git.example.test:team/project.git",
  );
  await expect(fixture.prepareNormalized(preview)).rejects.toThrow(
    /fetch remote/u,
  );
  const plan = await fixture.prepareNormalized(preview, {
    sourceRepositories: [{ url, platform: "github" }],
  });
  expect(plan.matchesRepositoryRemote).toBe(true);
});
