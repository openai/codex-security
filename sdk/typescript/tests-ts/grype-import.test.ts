import { expect, test } from "bun:test";
import report from "../../../examples/normalized-import/grype-report.json";
import { normalizeGrypeFindings } from "../src/grype-findings.js";
import { localReportFixture } from "./external-findings-local-helpers.js";
import { localOnlyPreview } from "./support/local-only-import.js";

const source = {
  provider: "grype",
  sourceKey: "example/project/main",
} as const;

test("the CLI previews Grype findings exclusively locally without a source URL", async () => {
  await using fixture = await localReportFixture("grype-report.json", source);
  await fixture.writeJson(report);
  const preview = await localOnlyPreview(
    fixture,
    source,
    report.matches.length,
  );
  expect(preview.findings).toEqual(normalizeGrypeFindings(report).findings);
});

test("imports repeated installations once and replays reordered native matches unchanged", async () => {
  await using fixture = await localReportFixture("grype-report.json", source);
  const first = report.matches[0]!;
  const bundled = structuredClone(first);
  bundled.artifact.id = "bundled-install";
  const matches = [first, bundled];
  const prepare = async (matches: unknown[]) => {
    await fixture.writeJson({ ...report, matches });
    return fixture.prepare();
  };
  const prepared = await prepare(matches);
  expect(prepared.preview.excluded).toEqual([]);
  expect(prepared.preview.findings).toHaveLength(1);
  const finding = prepared.preview.findings[0]!;
  expect(finding.evidence.packages).toHaveLength(1);
  expect(finding.evidence.source_data).toMatchObject({
    match: first,
    additional_matches: [bundled],
  });
  expect((await prepared.import()).counts.created).toBe(1);
  const replay = await prepare(matches.toReversed());
  expect((await replay.import()).counts.unchanged).toBe(1);
  const single = await prepare([first]);
  expect((await single.import()).counts.updated).toBe(1);
  expect(await fixture.read()).toMatchObject([
    {
      provider: "grype",
      version: 2,
      evidence: single.preview.findings[0]!.evidence,
    },
  ]);
});

test("the reader rejects a source repository URL grype cannot corroborate", async () => {
  await using fixture = await localReportFixture("grype-report.json", source);
  await fixture.writeJson(report);
  await expect(
    fixture.prepare({
      sourceRepositoryUrl: "https://github.com/example/project",
    }),
  ).rejects.toThrow(/source repository/i);
});

test("normalized Grype findings retain validation and repository matching", async () => {
  const remote = "https://github.com/example/project.git";
  await using fixture = await localReportFixture("grype.json", source, {
    remote,
  });
  const input = normalizeGrypeFindings(report);
  await expect(
    fixture.prepareNormalized({ ...input, read: 0 }),
  ).rejects.toThrow(/accounted for/);
  const prepare = (sourceRepositoryUrl: string) =>
    fixture.prepareNormalized(input, { sourceRepositoryUrl });
  expect((await prepare(remote)).matchesRepositoryRemote).toBe(true);
  await expect(prepare("https://github.com/example/other.git")).rejects.toThrow(
    /does not match/,
  );
});
