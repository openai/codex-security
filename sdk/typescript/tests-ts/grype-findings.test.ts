import { expect, test } from "bun:test";
import example from "../../../examples/normalized-import/grype-report.json";
import { normalizeGrypeFindings } from "../src/grype-findings.js";
import {
  localReportFixture,
  createAndReplayFinding,
  updateStoredFinding,
} from "./external-findings-local-helpers.js";
import { localOnlyPreview } from "./support/local-only-import.js";

const first = example.matches[0]!;
const source = {
  provider: "grype",
  sourceKey: "example/project/main",
} as const;
const remote = "https://github.com/example/project.git";
const checkout = () => localReportFixture("grype.json", source, { remote });
const report = (...matches: unknown[]) => ({ ...example, matches });
function project(artifact: object) {
  const input = report({
    ...first,
    artifact: { ...first.artifact, ...artifact },
  });
  return normalizeGrypeFindings(input).findings[0]!;
}

test("imports every installation of one vulnerable package, updates it in place and keeps it local", async () => {
  await using fixture = await checkout();
  const bundled = { ...first, artifact: { ...first.artifact, id: "bundled" } };
  const upgraded = structuredClone(first);
  upgraded.artifact.version = "2.0.0";
  upgraded.artifact.purl = "pkg:npm/%40example/parser@2.0.0";
  upgraded.vulnerability.severity = "Critical";
  upgraded.vulnerability.fix.versions = ["2.0.1"];
  await fixture.writeJson(report(first, bundled, upgraded));
  const preview = await localOnlyPreview(fixture, source);
  expect(preview.report?.["native_match_count"]).toBe(3);
  expect(preview.findings[0]?.evidence).toMatchObject({
    severity: "critical",
    advisory_ids: [first.vulnerability.id, first.relatedVulnerabilities[0]!.id],
    packages: [
      {
        name: "@example/parser",
        ecosystem: "npm",
        installed_version: "2.0.0",
        fixed_versions: ["2.0.1"],
        manifest_path: "package-lock.json",
      },
      { installed_version: "1.0.0", fixed_versions: ["1.0.1"] },
    ],
    source_data: { match: upgraded, additional_matches: [first, bundled] },
  });
  // Save the CLI preview and replay the reversed file through the SDK.
  await fixture.writeJson(report(upgraded, bundled, first));
  const saved = await createAndReplayFinding(fixture, preview);
  await fixture.writeJson(report(first));
  await updateStoredFinding(fixture, saved);
});

test("normalized SDK imports check declared repositories even though native Grype reports lack a Git URL", async () => {
  await using fixture = await checkout();
  await fixture.writeJson(example);
  await expect(
    fixture.prepare({ sourceRepositoryUrl: remote }),
  ).rejects.toThrow(/source repository/i);
  const input = normalizeGrypeFindings(example);
  const prepare = (sourceRepositoryUrl: string) =>
    fixture.prepareNormalized(input, { sourceRepositoryUrl });
  expect((await prepare(remote)).matchesRepositoryRemote).toBe(true);
  await expect(prepare("https://github.com/example/other.git")).rejects.toThrow(
    /does not match/,
  );
});

test("a malformed match reports its index in the original file after installations are grouped", () => {
  const result = normalizeGrypeFindings(report(first, first, null));
  expect(result.findings).toHaveLength(1);
  expect(result.read).toBe(2);
  expect(result.excluded[0]).toMatchObject({
    position: 2,
    reason: expect.stringContaining("matches[2]"),
  });
  expect(() => normalizeGrypeFindings({ SchemaVersion: 2 })).toThrow(/matches/);
});

test("directory locations resolve relative to the scan root and identify the lockfile across reordering", () => {
  const path = "nested/package-lock.json";
  const bin = { path: "bin/tool" };
  const locations = [bin, { path }];
  const initial = project({ locations });
  const rooted = project({
    locations: [{ path: "/checkout/" + path, accessPath: "/" + path }, bin],
  });
  expect(rooted.source_finding_id).toBe(initial.source_finding_id);
  expect(rooted.evidence.locations?.map((l) => l.path)).toEqual([
    bin.path,
    path,
  ]);
  expect(rooted.evidence.packages![0]!.manifest_path).toBe(path);
  const multiple = project({
    locations: [...locations, { path: "package-lock.json" }],
  });
  expect(multiple.source_finding_id).not.toBe(initial.source_finding_id);
  expect(multiple.evidence.packages![0]!.manifest_path).toBeNull();
  for (const accessPath of [undefined, "//host/file", "/../outside"]) {
    expect(
      project({ locations: [{ path: "/absolute/file", accessPath }] }).evidence
        .locations,
    ).toEqual([]);
  }
});

test("image packages retain their native paths and store the full image metadata once", () => {
  const source = {
    type: "image",
    target: {
      imageID: "example",
      config: "config",
      manifest: "manifest",
      layers: [],
    },
  };
  const result = normalizeGrypeFindings({ ...report(first), source });
  expect(result.report?.["source"]).toEqual(source);
  const evidence = result.findings[0]!.evidence;
  expect(evidence.locations).toEqual([]);
  expect(evidence.packages![0]!.manifest_path).toBeNull();
  expect(evidence.source_data?.["source"]).toEqual({
    type: "image",
    target: { imageID: "example" },
  });
});

test("a Debian package keeps its architecture-specific identity across metadata and PURL formats", () => {
  const id = (fields: object) =>
    project({ name: "parser", type: "deb", language: "", purl: "", ...fields })
      .source_finding_id;
  const amd64 = id({ architecture: "amd64" });
  expect(id({ architecture: "i386" })).not.toBe(amd64);
  expect(id({ metadata: { architecture: "amd64" } })).toBe(amd64);
  expect(id({ purl: "pkg:deb/debian/parser@2?arch=amd64" })).toBe(amd64);
});

test("nested Java members keep their identity across Syft path formats and point to the outer archive", () => {
  const path = "dist/app.war";
  const legacy = path + ":lib/a.jar:b.jar";
  const fullPath = path + "!/lib/a.jar!/b.jar";
  const jar = (location: object, virtualPath?: string, purl?: string) =>
    project({
      type: "java-archive",
      name: "parser",
      purl,
      locations: [location],
      metadata: {
        virtualPath,
        pomGroupID: "org.example",
        pomArtifactID: "parser",
      },
    });
  const modern = jar(
    { path, fullPath },
    "",
    "pkg:maven/org.example/parser@1.0",
  );
  expect(modern.evidence.packages![0]).toMatchObject({
    name: "org.example:parser",
    ecosystem: "maven",
  });
  for (const variant of [
    jar({ path }, legacy + ":parser"),
    jar({ path }, legacy + ":org.example:parser"),
    jar({ path, fullPath: path, accessPath: "/" + path }, legacy),
    jar({ path: "/build/" + path, accessPath: "/" + legacy }),
    jar({ path: "/build/" + path, accessPath: "/" + fullPath }),
    jar({
      path: "C:\\build\\dist\\app.war",
      accessPath: "\\dist\\app.war",
      fullPath,
    }),
  ]) {
    expect(variant.source_finding_id).toBe(modern.source_finding_id);
    expect(variant.evidence.locations).toEqual([{ path, line: null }]);
  }
  expect(jar({ path }, path + ":other.jar").source_finding_id).not.toBe(
    modern.source_finding_id,
  );
  expect(
    jar({ path, fullPath }, "", "pkg:maven/org.other/parser@1.0")
      .source_finding_id,
  ).not.toBe(modern.source_finding_id);
});

test("a negligible advisory links to its first web reference", () => {
  const url = first.vulnerability.dataSource;
  const vulnerability = {
    id: first.vulnerability.id,
    severity: "Negligible",
    dataSource: "nvd:cpe",
    urls: [url],
  };
  const result = normalizeGrypeFindings(report({ ...first, vulnerability }));
  expect(result.findings[0]!.evidence).toMatchObject({
    url,
    severity: "informational",
  });
});
