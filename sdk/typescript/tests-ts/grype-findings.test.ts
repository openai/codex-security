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
const source = { provider: "grype", sourceKey: "example/main" } as const;
const remote = "https://github.com/example/project.git";

const report = (...matches: unknown[]) => ({ ...example, matches });
function project(fields: object) {
  const artifact = { ...first.artifact, ...fields };
  return normalizeGrypeFindings(report({ ...first, artifact })).findings[0]!;
}

test("imports every installation of one vulnerable package, updates it in place and keeps it local", async () => {
  await using fixture = await localReportFixture("grype.json", source, {
    remote,
  });
  const bundled = { ...first, artifact: { ...first.artifact, id: "bundled" } };
  const upgraded = structuredClone(first);
  upgraded.artifact.version = "2.0.0";
  upgraded.artifact.purl = "pkg:npm/%40example/parser@2.0.0";
  upgraded.vulnerability.severity = "Critical";
  upgraded.vulnerability.fix!.versions = ["2.0.1"];
  await fixture.writeJson(report(first, bundled, upgraded));
  const preview = await localOnlyPreview(fixture, source, 3);
  expect(preview.report?.["native_match_count"]).toBe(3);
  expect(preview.findings[0]?.evidence).toMatchObject({
    severity: "critical",
    advisory_ids: ["CVE-2099-0001", "GHSA-2345-6789-cfgh"],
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
  await fixture.writeJson(report(upgraded, bundled, first));
  const saved = await createAndReplayFinding(fixture, preview);
  await fixture.writeJson(report(first));
  await updateStoredFinding(fixture, saved);

  for (const read of [1, 4])
    await expect(
      fixture.prepareNormalized({ ...preview, read }),
    ).rejects.toThrow("native match count");
  // Only the normalized SDK path accepts a declared Git URL.
  await expect(
    fixture.prepare({ sourceRepositoryUrl: remote }),
  ).rejects.toThrow(/source repository/i);
  const relabeled = {
    ...preview,
    report: { format: "tenzai-test-findings/v1" },
  };
  await expect(fixture.prepareNormalized(relabeled)).rejects.toThrow(
    "requires the tenzai provider",
  );
  const prepare = (sourceRepositoryUrl: string) =>
    fixture.prepareNormalized(preview, { sourceRepositoryUrl });
  expect((await prepare(remote)).matchesRepositoryRemote).toBe(true);
  await expect(prepare("https://github.com/example/other.git")).rejects.toThrow(
    /does not match/,
  );
});

test("separate image keys keep upgrades and replays local to each image", async () => {
  await using fixture = await localReportFixture("grype.json", source);
  async function save(image: string, version: string) {
    const target = { userInput: image, imageID: image + "-" + version };
    const artifact = {
      ...first.artifact,
      version,
      purl: "pkg:npm/%40example/parser@" + version,
    };
    await fixture.writeJson({
      source: { type: "image", target },
      matches: [{ ...first, artifact }],
    });
    const prepared = await fixture.prepare({
      sourceKey: source.sourceKey + "/" + image,
    });
    return (await prepared.import()).counts;
  }
  expect((await save("api", "1.0.0")).created).toBe(1);
  expect((await save("worker", "1.0.0")).created).toBe(1);
  expect((await save("worker", "1.0.0")).unchanged).toBe(1);
  expect((await save("api", "1.1.0")).updated).toBe(1);
  const rows = (await fixture.read()).map(
    ({ sourceKey, version, evidence }) => [
      sourceKey,
      version,
      evidence.packages?.[0]?.installed_version,
    ],
  );
  expect(rows.sort()).toEqual([
    ["example/main/api", 2, "1.1.0"],
    ["example/main/worker", 1, "1.0.0"],
  ]);
});

test("grouped matches keep their original row positions and exclude suppressed results from the input count", async () => {
  await using fixture = await localReportFixture("grype.json", source);
  await fixture.writeJson({
    ...report(first, first, first, null),
    ignoredMatches: [example.matches[1]],
  });
  const { preview } = await fixture.prepare();
  expect(preview.read).toBe(4);
  expect(preview.findings).toHaveLength(1);
  expect(preview.excluded).toMatchObject([{ position: 4 }]);
  expect(preview.excluded[0]?.reason).toContain("Grype match");
  expect((await fixture.prepareNormalized(preview)).preview.excluded).toEqual(
    preview.excluded,
  );
  await expect(
    fixture.prepareNormalized({
      ...preview,
      read: 5,
      report: { ...preview.report, native_match_count: 5 },
    }),
  ).rejects.toThrow("Every source record");
  const custom = structuredClone(preview);
  delete custom.report;
  delete custom.findings[0]!.evidence.source_data?.["format"];
  await expect(fixture.prepareNormalized(custom)).rejects.toThrow(
    "Every source record",
  );
  await expect(
    fixture.prepareNormalized({
      ...preview,
      excluded: [{ position: 4, reason: " ", source_finding_id: null }],
    }),
  ).rejects.toThrow("Exclusion reason");
  expect(() => normalizeGrypeFindings({ SchemaVersion: 2 })).toThrow(/matches/);
});

test("a Grype format tag alone cannot turn unrelated records into grouped matches", async () => {
  await using fixture = await localReportFixture("grype.json", source);
  const preview = normalizeGrypeFindings(report(first, first));
  const data = preview.findings[0]!.evidence.source_data!;
  const row = preview.findings[0]!;
  const wrongId = { ...row, source_finding_id: "different" };
  await expect(
    fixture.prepareNormalized({ ...preview, findings: [wrongId] }),
  ).rejects.toThrow("same finding");
  for (const extra of [{}, example.matches[1]]) {
    data["additional_matches"] = [extra];
    await expect(fixture.prepareNormalized(preview)).rejects.toThrow(
      "same finding",
    );
  }
  delete preview.report;
  delete data["match"];
  data["additional_matches"] = [{}];
  await expect(fixture.prepareNormalized(preview)).rejects.toThrow(
    "Every source record",
  );
});

test.each([
  ["dist/x:one.jar", "/checkout/dist/x:one.jar"],
  ["dist!/app.jar", "C:\\checkout\\dist!\\app.jar"],
] as const)(
  "Syft separators in the outer filename %s stay literal",
  (path, resolved) => {
    const jar = (location: object) =>
      project({ type: "java-archive", locations: [location] });
    const plain = jar({ path });
    const accessPath = "/" + path;
    const literal = jar({ path, accessPath, fullPath: path });
    expect(literal.source_finding_id).toBe(plain.source_finding_id);
    expect(literal.evidence.locations).toEqual([{ path, line: null }]);
    const nested = {
      accessPath: accessPath + "!/lib/a.jar",
      fullPath: path + "!/lib/a.jar",
    };
    const member = jar({ path, ...nested });
    expect(member.source_finding_id).not.toBe(plain.source_finding_id);
    expect(member.evidence.locations).toEqual(plain.evidence.locations);
    const absolute = jar({ path: resolved, ...nested });
    expect(absolute.source_finding_id).toBe(member.source_finding_id);
    expect(absolute.evidence.locations).toEqual(member.evidence.locations);
  },
);

test("directory locations resolve relative to the scan root and identify the lockfile across reordering", () => {
  const path = "nested/package-lock.json";
  const files = (...locations: object[]) => project({ locations });
  const bin = { path: "bin/tool" };
  const initial = files(bin, { path });
  const accessPath = "/" + path;
  const rooted = files({ path: "/checkout" + accessPath, accessPath }, bin);
  expect(rooted.source_finding_id).toBe(initial.source_finding_id);
  expect(rooted.evidence.packages![0]!.manifest_path).toBe(path);
  const literal = files({ path: "nested\\package-lock.json" });
  expect(literal.source_finding_id).not.toBe(files({ path }).source_finding_id);
  expect(literal.evidence.locations).toEqual([]);
  const multiple = files({ path }, { path: "package-lock.json" });
  expect(multiple.evidence.packages![0]!.manifest_path).toBeNull();
  for (const accessPath of [undefined, "//host/file", "/../outside"])
    expect(files({ path: "/file", accessPath }).evidence.locations).toEqual([]);
});

test("image packages retain their native paths and store the full image metadata once", () => {
  const target = { imageID: "example", manifest: "m", config: "c", layers: [] };
  const source = { type: "image", target };
  const url = "https://example.org/vuln";
  const vulnerability = {
    id: "CVE-1",
    severity: "Negligible",
    dataSource: "https://",
    urls: ["https:///missing-host", url],
  };
  const result = normalizeGrypeFindings({
    ...report({ ...first, vulnerability }),
    source,
  });
  expect(result.report?.["source"]).toEqual(source);
  const { evidence } = result.findings[0]!;
  expect(evidence).toMatchObject({
    locations: [],
    severity: "informational",
    url,
  });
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
  expect(id({ type: "", purl: "pkg:deb/debian/parser@2?arch=amd64" })).toBe(
    amd64,
  );
});

test("nested Java members keep their identity across Syft path formats and point to the outer archive", () => {
  const path = "dist/app.war";
  const legacy = path + ":lib/a.jar:b.jar";
  const fullPath = path + "!/lib/a.jar!/b.jar";
  const pom = { pomGroupID: "org.example", pomArtifactID: "parser" };
  const jar = (location: object, virtualPath?: string, purl?: string) =>
    project({
      type: "java-archive",
      purl,
      locations: [location],
      metadata: { ...pom, virtualPath },
    });
  const modern = jar({ path, fullPath }, "", "pkg:maven/org.example/parser@1");
  for (const variant of [
    jar({ path }, legacy + ":parser"),
    jar({ path }, legacy + ":org.example:parser"),
    jar({ path, fullPath: path, accessPath: "/" + path }, legacy),
    jar({ path: "/build/" + path, accessPath: "/" + legacy }),
    jar({ path: "/build/" + path, accessPath: "/" + fullPath }),
    jar({ path: "/build/actual.war", accessPath: "/" + fullPath }),
    jar({ path: "actual.war", accessPath: "/" + fullPath }),
    jar({ path: "/build/actual.war", accessPath: "/" + legacy }),
    jar({ path: "/build/actual.war", accessPath: "/" + path, fullPath }),
    jar({
      path: "C:\\build\\dist\\app.war",
      accessPath: "\\dist\\app.war",
      fullPath,
    }),
  ]) {
    expect(variant.source_finding_id).toBe(modern.source_finding_id);
    expect(variant.evidence.locations).toEqual([{ path, line: null }]);
  }
  for (const other of [
    jar({ path }, path + ":other.jar"),
    jar({ path, fullPath }, "", "pkg:maven/org.other/parser@1"),
  ])
    expect(other.source_finding_id).not.toBe(modern.source_finding_id);
});
