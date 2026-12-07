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

test("replays a reordered multi-version report and updates only the changed occurrence", async () => {
  await using fixture = await localReportFixture("grype-report.json", source);
  const extra = structuredClone(report.matches[0]!);
  extra.artifact.version = "2.0.0";
  extra.artifact.purl = "pkg:npm/%40example/parser@2.0.0";
  const matches = [...report.matches, extra];
  await fixture.writeJson({ ...report, matches });
  const prepared = await fixture.prepare();
  expect(prepared.preview.excluded).toEqual([]);
  expect(prepared.preview.findings[0]!.evidence.packages).toHaveLength(2);
  expect(prepared.matchesRepositoryRemote).toBe(false);
  expect(await fixture.read()).toEqual([]);
  expect((await prepared.import()).counts).toEqual({
    created: 2,
    updated: 0,
    unchanged: 0,
  });
  const stored = await fixture.read();
  expect(stored).toHaveLength(2);
  expect(stored.every((finding) => finding.provider === "grype")).toBe(true);
  expect(stored.every((finding) => finding.version === 1)).toBe(true);
  await fixture.writeJson({ ...report, matches: matches.toReversed() });
  expect((await (await fixture.prepare()).import()).counts).toEqual({
    created: 0,
    updated: 0,
    unchanged: 2,
  });
  expect(await fixture.read()).toEqual(stored);

  // Removing the extra version updates the stored occurrence in place.
  await fixture.writeJson(report);
  expect((await (await fixture.prepare()).import()).counts).toEqual({
    created: 0,
    updated: 1,
    unchanged: 1,
  });
  const rows = await fixture.read();
  const [updated, sibling] = normalizeGrypeFindings(report).findings;
  expect(rows).toHaveLength(2);
  expect(rows).toContainEqual(
    expect.objectContaining({ version: 2, evidence: updated!.evidence }),
  );
  expect(rows).toContainEqual(
    expect.objectContaining({ version: 1, evidence: sibling!.evidence }),
  );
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
