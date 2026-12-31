import { expect, test } from "bun:test";
import { normalizeBlackDuckFindings } from "../src/blackduck-findings.js";
import { normalizeEndorFindings } from "../src/endor-findings.js";
import type { ExternalFindings } from "../src/external-findings.js";
import { normalizeInspectorFindings } from "../src/inspector-findings.js";
import { projectStoredFinding } from "../src/stored-finding-projection.js";
import { normalizeTrivyFindings } from "../src/trivy-findings.js";
import {
  blackDuckBomReport,
  blackDuckBomRow,
} from "./support/blackduck-import-fixtures.js";
import { continuumRepository } from "./support/continuum-import-fixtures.js";
import { endorFinding } from "./support/endor-import-fixtures.js";
import {
  inspectorCodeFinding,
  inspectorRepositoryUrl,
} from "./support/inspector-import-fixtures.js";
import { trivyReportWithTwoVersions } from "./support/trivy-import-fixtures.js";

function stored(provider: string, input: ExternalFindings) {
  const { source_finding_id: sourceFindingId, evidence } = input.findings[0]!;
  return { provider, sourceFindingId, evidence };
}

function project(row: ReturnType<typeof stored>) {
  const { findings } = projectStoredFinding(row, []);
  expect(findings).toMatchObject([{ source_finding_id: row.sourceFindingId }]);
  const evidence = findings[0]!.evidence;
  expect(evidence.source_data).toEqual(row.evidence.source_data);
  return evidence;
}

const oversized = "x".repeat(513);

test("stored Black Duck reverts to Maven coordinates when the package URL exceeds the Cloud limit", () => {
  const item = {
    ...blackDuckBomRow(),
    packageUrl: `pkg:github/example/${oversized}@1.2.3`,
  };
  const local = normalizeBlackDuckFindings(
    blackDuckBomReport([item]),
    continuumRepository,
    "local",
  );
  const row = stored("blackduck", local);
  expect(row.evidence.packages?.[0]?.ecosystem).toBe("github");
  expect(project(row).packages).toMatchObject([
    { name: "example:library", ecosystem: "maven", installed_version: "1.0" },
  ]);
});

test("stored Inspector omits typed details when the detector ID exceeds the Cloud limit", () => {
  const finding = inspectorCodeFinding();
  finding.codeVulnerabilityDetails.detectorId = oversized;
  const row = stored(
    "inspector",
    normalizeInspectorFindings(
      { findings: [finding] },
      inspectorRepositoryUrl,
      "local",
    ),
  );
  expect(row.evidence.details?.rule?.id).toBe(oversized);
  expect(project(row).details).toBeUndefined();
});

test("stored Endor omits oversized packages only for the exact reviewed evidence", () => {
  const base = endorFinding();
  const { target_dependency_name: _, ...spec } = base.spec;
  const input = {
    ...base,
    spec: { ...spec, target_dependency_package_name: oversized },
  };
  const row = stored("endor", normalizeEndorFindings(input, "local"));
  expect(row.evidence.packages?.[0]?.name).toBe(oversized);
  expect(project(row).packages).toEqual([]);
  row.evidence.description = "Operator reviewed and edited this finding.";
  const edited = projectStoredFinding(row, []);
  expect(edited.findings).toEqual([]);
  expect(edited.excluded).toMatchObject([
    { source_finding_id: base.uuid, reason: expect.stringContaining("512") },
  ]);
});

test("stored Trivy keeps every affected version when Cloud limits the locations", () => {
  const report = trivyReportWithTwoVersions();
  report.Results[0]!.Packages[1]!.Locations = Array.from(
    { length: 101 },
    (_, i) => ({ StartLine: i * 5 + 40, EndLine: i * 5 + 44 }),
  );
  const row = stored("trivy", normalizeTrivyFindings(report, "local", "."));
  expect(row.evidence.locations).toHaveLength(102);
  const evidence = project(row);
  expect(evidence.locations).toEqual(row.evidence.locations!.slice(0, 100));
  expect(evidence.packages).toEqual(row.evidence.packages);
});
