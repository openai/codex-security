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
  const url = "https://example.org/vuln";
  const vulnerability = {
    id: "CVE-1",
    severity: "Negligible",
    dataSource: "https://",
    urls: ["https:///bad", "https://user@host", "https://host\\@other", url],
  };
  async function save(image: string, version: string) {
    const imageID = image + "-" + version;
    const target = { imageID, manifest: "m", config: "c", layers: [] };
    const imageSource = { type: "image", target };
    const purl = "pkg:npm/%40example/parser@" + version;
    const artifact = { ...first.artifact, version, purl };
    const matches = [{ artifact, vulnerability }];
    await fixture.writeJson({ source: imageSource, matches });
    const sourceKey = source.sourceKey + "/" + image;
    const prepared = await fixture.prepare({ sourceKey });
    expect(prepared.preview.report?.["source"]).toEqual(imageSource);
    const { evidence } = prepared.preview.findings[0]!;
    expect(evidence).toMatchObject({
      locations: [],
      severity: "informational",
      url,
    });
    expect(evidence.source_data?.["source"]).toEqual({
      type: "image",
      target: { imageID },
    });
    return (await prepared.import()).counts;
  }
  expect((await save("api", "1.0.0")).created).toBe(1);
  expect((await save("worker", "1.0.0")).created).toBe(1);
  expect((await save("worker", "1.0.0")).unchanged).toBe(1);
  expect((await save("api", "1.1.0")).updated).toBe(1);
  const rows = (await fixture.read()).map((row) => [
    row.sourceKey,
    row.version,
    row.evidence.packages?.[0]?.installed_version,
  ]);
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
  const reject = (reason: string, changes: Partial<typeof preview> = {}) =>
    expect(
      fixture.prepareNormalized({ ...preview, ...changes }),
    ).rejects.toThrow(reason);
  for (const read of [1, 5]) await reject("native match count", { read });
  await reject("Every source record", {
    read: 5,
    report: { ...preview.report, native_match_count: 5 },
  });
  await reject("Exclusion reason", {
    excluded: [{ position: 4, reason: " ", source_finding_id: null }],
  });
  const row = preview.findings[0]!;
  await reject("same finding", {
    findings: [{ ...row, source_finding_id: "different" }],
  });
  const data = row.evidence.source_data!;
  data["additional_matches"] = [first, example.matches[1]];
  await reject("same finding");
  data["additional_matches"] = [{}, {}];
  await reject("Grype vulnerability");
  // A custom parser cannot claim grouped rows using a format tag alone.
  await reject("Every source record", { report: undefined });
  delete data["format"];
  await reject("Every source record");
  expect(() => normalizeGrypeFindings({ SchemaVersion: 2 })).toThrow(/matches/);
});

function jar(location: object, virtualPath?: string, purl?: string) {
  const pom = { pomGroupID: "org.example", pomArtifactID: "parser" };
  const metadata = { ...pom, virtualPath };
  const locations = [location];
  return project({ type: "java-archive", purl, locations, metadata });
}

test.each([
  ["dist/x:one.jar", "/checkout/dist/x:one.jar"],
  ["dist!/app.jar", "C:\\checkout\\dist!\\app.jar"],
] as const)(
  "Syft separators in the outer filename %s stay literal",
  (path, resolved) => {
    const plain = jar({ path });
    const accessPath = "/" + path;
    const literal = jar({ path, accessPath, fullPath: path });
    expect(literal.source_finding_id).toBe(plain.source_finding_id);
    expect(literal.evidence.locations).toEqual([{ path, line: null }]);
    const suffix = "!/lib/a.jar";
    const fullPath = path + suffix;
    const member = jar({ path, fullPath });
    expect(member.source_finding_id).not.toBe(plain.source_finding_id);
    const nested = accessPath + suffix;
    for (const other of [
      jar({ path, accessPath: nested, fullPath }),
      jar({ path: resolved, accessPath: nested, fullPath }),
      jar({ path, accessPath, fullPath: resolved + suffix }),
      jar({ path: "/a.jar", accessPath: nested, fullPath: "/a.jar" + suffix }),
    ]) {
      expect(other.source_finding_id).toBe(member.source_finding_id);
      expect(other.evidence.locations).toEqual(plain.evidence.locations);
    }
  },
);

test("Java archive paths keep drive prefixes and members out of checkout locations", () => {
  const path = "C:\\checkout\\app.jar";
  const drives = ["D:app.jar", "/D:app.jar", "D:\\app.jar", "D:/app.jar"];
  for (const accessPath of drives) {
    expect(jar({ path, accessPath }).evidence.locations).toEqual([]);
    expect(jar({ accessPath }).evidence.locations).toEqual([]);
    const fullPath = path + ":app.jar";
    expect(jar({ path, accessPath, fullPath }).evidence.locations).toEqual([]);
  }
  const a = jar({ fullPath: "a.jar!/lib/a.jar" });
  const b = jar({ fullPath: "b.jar!/lib/a.jar" });
  expect(a.evidence.locations).toEqual([]);
  expect(a.source_finding_id).not.toBe(b.source_finding_id);
});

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
  const modern = jar({ path, fullPath }, "", "pkg:maven/org.example/parser@1");
  for (const variant of [
    jar({ path }, legacy + ":parser"),
    jar({ path }, legacy + ":org.example:parser"),
    jar({ path, fullPath: path, accessPath: "/" + path }, legacy),
    jar({ path: "/build/" + path, accessPath: "/" + legacy }),
    jar({ path: "/build/" + path, accessPath: "/" + fullPath }),
    jar({ path: "/build/actual.war", accessPath: "/" + fullPath }),
    jar({ path: "actual.war", accessPath: "/" + fullPath }),
    jar({ path: "b.jar", accessPath: "/" + fullPath }),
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
