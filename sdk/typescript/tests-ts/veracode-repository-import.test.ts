import { expect, test } from "bun:test";
import { writeFile } from "node:fs/promises";
import { gzipSync } from "node:zlib";
import { prepareNormalizedLocalImport } from "../src/external-findings-local.js";
import {
  localFindingsFixture,
  localReportFixture,
} from "./external-findings-local-helpers.js";
import {
  veracodePolicyPage,
  veracodePolicyRow,
} from "./support/veracode-import-fixtures.js";

const source = {
  provider: "veracode",
  sourceKey: "veracode/example/static",
  sourceRepositoryUrl: "https://github.com/example/project",
} as const;
function checkout() {
  return localReportFixture("veracode.json.gz", source, {
    remote: source.sourceRepositoryUrl,
  });
}

test("resized and empty exports preserve omitted issues and update the same occurrence across builds", async () => {
  await using fixture = await checkout();
  const save = async (input: unknown) => {
    await writeFile(fixture.file, gzipSync(JSON.stringify(input)));
    return (await (await fixture.prepare()).import()).counts;
  };
  const row = veracodePolicyRow();
  const other = veracodePolicyRow(2);
  const pages = [row, other].map((item, number) =>
    veracodePolicyPage([item], { number, size: 1, total: 2 }),
  );
  expect((await save(pages)).created).toBe(2);
  expect((await save(veracodePolicyPage([row]))).unchanged).toBe(1);
  const changed = {
    ...row,
    build_id: 13,
    finding_details: { ...row.finding_details, file_line_number: 42 },
    finding_status: { ...row.finding_status, status: "CLOSED" },
  };
  expect((await save(veracodePolicyPage([changed]))).updated).toBe(1);
  await save(veracodePolicyPage([]));
  const stored = (await fixture.read()).sort((a, b) => b.version - a.version);
  expect(stored).toMatchObject([
    {
      version: 2,
      sourceFindingId:
        "veracode-static-policy:b22139618eaf8cfca434ed975934cf4fd5c3e147333de30bdd4bfee8d6b78fb2",
      evidence: {
        source_data: { row: changed },
        details: { source_status: "CLOSED" },
      },
      assessment: { state: "not_assessed" },
    },
    {
      version: 1,
      evidence: { source_data: { row: other } },
      assessment: { state: "not_assessed" },
    },
  ]);
  await expect(
    fixture.prepare({
      sourceRepositoryUrl: "https://github.com/example/other",
    }),
  ).rejects.toThrow(/remote|repository/i);
});

test("mixed normalized exports bind each native issue to its application and checkout", async () => {
  await using fixture = await checkout();
  const row = veracodePolicyRow();
  await fixture.writeJson(veracodePolicyPage([row, veracodePolicyRow(2)]));
  const { preview } = await fixture.prepare();
  const [first, second] = preview.findings;
  const relabeled = { ...first!, source_finding_id: second!.source_finding_id };
  await expect(
    fixture.prepareNormalized({ ...preview, read: 1, findings: [relabeled] }),
  ).rejects.toThrow("source finding ID");
  const wrong = structuredClone(preview);
  wrong.findings[0]!.evidence.details!.repository!.url =
    "https://github.com/example/other";
  await expect(fixture.prepareNormalized(wrong)).rejects.toThrow(
    /retained scanner repository/i,
  );
  await fixture.writeJson(
    JSON.parse(
      JSON.stringify(veracodePolicyPage([row])).replaceAll(
        row.context_guid,
        "00000000-0000-4000-8000-000000000002",
      ),
    ),
  );
  const other = (await fixture.prepare()).preview.findings[0]!;
  await expect(
    fixture.prepareNormalized({ ...preview, findings: [first!, other] }),
  ).rejects.toThrow("same application");

  const typed = second!;
  typed.source_finding_id = "sdk-id";
  delete typed.evidence.source_data;
  typed.evidence.details!.repository!.url = "git@github.com:example/mirror.git";
  const mixed = () =>
    prepareNormalizedLocalImport(
      preview,
      {
        ...source,
        repository: fixture.repository,
        sourceRepositoryUrl: undefined,
      },
      { environment: fixture.environment },
    );
  await expect(mixed()).rejects.toThrow(/configured remote/);
  fixture.git("remote", "add", "mirror", "https://github.com/example/mirror");
  expect((await mixed()).preview.findings).toEqual(preview.findings);
  fixture.git(
    "remote",
    "set-url",
    "origin",
    "ssh://git@github.com/example/project?other",
  );
  await expect(mixed()).rejects.toThrow(/configured remote/);
});

test("a mixed SDK batch recognizes the repository retained by each Veracode row", async () => {
  await using fixture = await localFindingsFixture();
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
    prepareNormalizedLocalImport(
      { findings, read: 2, excluded: [] },
      {
        provider: "veracode",
        sourceKey: "example",
        repository: fixture.repository,
      },
      {
        environment: fixture.environment,
        sourceRepositories: [{ url: projected }, { url }],
      },
    );
  expect((await prepare(typed)).preview.findings).toHaveLength(2);
  await expect(prepare("https://github.com/example/third")).rejects.toThrow(
    /Reader repository does not match/,
  );
});
