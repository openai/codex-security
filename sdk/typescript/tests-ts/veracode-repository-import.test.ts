import { expect, test } from "bun:test";
import { writeFile } from "node:fs/promises";
import { gzipSync } from "node:zlib";
import { localReportFixture } from "./external-findings-local-helpers.js";
import {
  veracodePolicyPage,
  veracodePolicyRow,
} from "./support/veracode-import-fixtures.js";

test("replaying a Veracode policy flaw tracks evidence without assessing another build or repository", async () => {
  const url = "https://github.com/example/project";
  await using fixture = await localReportFixture(
    "veracode.json.gz",
    {
      provider: "veracode",
      sourceRepositoryUrl: url,
      sourceKey: "veracode/example/static",
    },
    { remote: url },
  );
  const prepare = async (rows: ReturnType<typeof veracodePolicyRow>[]) => {
    await fixture.writeJson(veracodePolicyPage(rows), "gzip");
    return fixture.prepare();
  };
  const row = veracodePolicyRow(1);
  const first = await prepare([row, veracodePolicyRow(2)]);
  expect((await first.import()).counts.created).toBe(2);
  expect((await (await prepare([row])).import()).counts.unchanged).toBe(1);
  expect(
    (
      await (
        await prepare([
          {
            ...row,
            build_id: 13,
            finding_status: { ...row.finding_status, status: "CLOSED" },
          },
        ])
      ).import()
    ).counts.updated,
  ).toBe(1);
  expect((await (await prepare([])).import()).counts).toEqual({
    created: 0,
    updated: 0,
    unchanged: 0,
  });
  const records = await fixture.read();
  expect(records.map(({ version }) => version).sort()).toEqual([1, 2]);
  expect(
    records.every(({ assessment }) => assessment.state === "not_assessed"),
  ).toBe(true);
  await expect(
    fixture.prepare({
      sourceRepositoryUrl: "https://github.com/example/other",
    }),
  ).rejects.toThrow(/remote|repository/i);
  const mixed = structuredClone(first.preview);
  const typed = mixed.findings[1]!;
  typed.source_finding_id = "sdk-id";
  delete typed.evidence.source_data;
  typed.evidence.details!.repository!.url = "git@github.com:example/mirror.git";
  const prepareMixed = () =>
    fixture.prepareNormalized(mixed, { sourceRepositoryUrl: undefined });
  await expect(prepareMixed()).rejects.toThrow(/configured remote/);
  fixture.git("remote", "add", "mirror", "https://github.com/example/mirror");
  expect((await prepareMixed()).preview.findings).toHaveLength(2);
  const wrong = structuredClone(first.preview);
  wrong.findings[0]!.evidence.details!.repository!.url =
    "https://github.com/example/other";
  await expect(fixture.prepareNormalized(wrong)).rejects.toThrow(
    /retained scanner repository/i,
  );
  const relabeled = structuredClone(first.preview);
  relabeled.findings.splice(1);
  relabeled.findings[0]!.source_finding_id =
    first.preview.findings[1]!.source_finding_id;
  await expect(fixture.prepareNormalized(relabeled)).rejects.toThrow(
    /source finding ID|occurrence/i,
  );
  const otherApplication = JSON.stringify(veracodePolicyPage([row])).replaceAll(
    row.context_guid,
    "00000000-0000-4000-8000-000000000002",
  );
  await writeFile(fixture.file, gzipSync(otherApplication));
  const other = await fixture.prepare();
  const findings = [...first.preview.findings, ...other.preview.findings];
  await expect(
    fixture.prepareNormalized({
      ...first.preview,
      findings,
      read: findings.length,
    }),
  ).rejects.toThrow(/same application/i);
  fixture.git(
    "remote",
    "set-url",
    "origin",
    "ssh://git@github.com/example/project?other",
  );
  await expect(prepareMixed()).rejects.toThrow(/configured remote/);
});

test("a mixed SDK batch recognizes the repository retained by each Veracode row", async () => {
  await using fixture = await localReportFixture("veracode.json", {
    provider: "veracode",
    sourceKey: "example",
  });
  const projected = "https://github.com/example/project";
  const typed = "https://github.com/example/other";
  const findings = (
    [
      [`blackduck-bom:${"a".repeat(64)}`, projected],
      ["sdk-id", typed],
    ] as const
  ).map(([source_finding_id, sourceRepositoryUrl]) => ({
    source_finding_id,
    evidence: {
      title: "Example",
      severity: "unknown" as const,
      source_data: { sourceRepositoryUrl },
    },
  }));
  const prepare = (url: string) =>
    fixture.prepareNormalized(
      { findings, read: 2, excluded: [] },
      { sourceRepositories: [{ url: projected }, { url }] },
    );
  expect((await prepare(typed)).preview.findings).toHaveLength(2);
  await expect(prepare("https://github.com/example/third")).rejects.toThrow(
    /Reader repository does not match/,
  );
});
