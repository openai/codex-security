import { expect, test } from "bun:test";
import { writeFile } from "node:fs/promises";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import example from "../../../examples/normalized-import/grype-report.json";
import {
  grypeReportFormat,
  normalizeGrypeFindings,
  readGrypeFindings,
} from "../src/grype-findings.js";

function match() {
  return structuredClone(example.matches[0]!);
}

function report(...matches: unknown[]) {
  return { ...example, matches };
}

function findingFor(value: unknown) {
  return normalizeGrypeFindings(report(value)).findings[0]!;
}

function occurrenceIds(...matches: unknown[]) {
  const { findings, excluded } = normalizeGrypeFindings(report(...matches));
  expect(excluded).toEqual([]);
  return findings.map((row) => row.source_finding_id);
}

function atLocation(location: Record<string, string | undefined>) {
  const native = match();
  return { ...native, artifact: { ...native.artifact, locations: [location] } };
}

test("normalizes a grype match into an SCA dependency finding", () => {
  const output = normalizeGrypeFindings(report(match()));
  expect(output).toMatchObject({ read: 1, excluded: [] });
  const finding = output.findings[0]!;
  expect(finding.evidence).toMatchObject({
    title: "CVE-2099-0001 in @example/parser",
    severity: "high",
    description: example.matches[0]!.vulnerability.description,
    url: "https://nvd.nist.gov/vuln/detail/CVE-2099-0001",
    advisory_ids: ["CVE-2099-0001", "GHSA-2345-6789-cfgh"],
    packages: [
      {
        name: "@example/parser",
        ecosystem: "npm",
        installed_version: "1.0.0",
        fixed_versions: ["1.0.1"],
        manifest_path: "package-lock.json",
      },
    ],
    locations: [{ path: "package-lock.json", line: null }],
    source_data: { format: grypeReportFormat, grype_version: "0.80.1" },
  });
  expect(finding.evidence.source_data?.["match"]).toEqual(example.matches[0]);
  expect(finding.evidence.details).toBeUndefined();
});

test("maps negligible severity to informational and unknown severity to unknown", () => {
  const native = match();
  native.vulnerability.severity = "Negligible";
  expect(findingFor(native).evidence.severity).toBe("informational");
  native.vulnerability.severity = "Unknown";
  expect(findingFor(native).evidence.severity).toBe("unknown");
});

test("identity is stable and ignores severity, version and fix changes", () => {
  const first = findingFor(match());
  const changed = match();
  changed.vulnerability.severity = "Critical";
  changed.artifact.version = "1.0.2";
  changed.vulnerability.fix = { versions: ["1.0.3"], state: "fixed" };
  const next = findingFor(changed);
  expect(next.source_finding_id).toBe(first.source_finding_id);
  expect(next.evidence.severity).toBe("critical");
});

test("a different advisory, package or manifest is a separate occurrence", () => {
  const base = match();
  const otherAdvisory = match();
  otherAdvisory.vulnerability.id = "CVE-2099-9999";
  const otherPackage = match();
  otherPackage.artifact.name = "@example/other";
  otherPackage.artifact.purl = "pkg:npm/%40example/other@1.0.0";
  const otherManifest = match();
  otherManifest.artifact.locations = [{ path: "nested/package-lock.json" }];
  const ids = occurrenceIds(base, otherAdvisory, otherPackage, otherManifest);
  expect(ids).toHaveLength(4);
});

test("separates architectures sharing a package database across upgrades", () => {
  const deb = (
    arch: string,
    version: string,
    field: "architecture" | "metadata" | "purl" = "purl",
  ) => ({
    vulnerability: { id: "CVE-2099-0001" },
    artifact: {
      name: "parser",
      version,
      type: "deb",
      architecture: field === "architecture" ? arch : undefined,
      metadata: field === "metadata" ? { architecture: arch } : undefined,
      purl:
        field === "purl"
          ? `pkg:deb/debian/parser@${version}?arch=${arch}`
          : undefined,
      locations: [{ path: "/var/lib/dpkg/status" }],
    },
  });
  const original = occurrenceIds(
    deb("amd64", "1", "architecture"),
    deb("i386", "1", "architecture"),
  );
  expect(original).toHaveLength(2);
  expect(occurrenceIds(deb("amd64", "2"), deb("i386", "2"))).toEqual(original);
  expect(
    occurrenceIds(deb("amd64", "3", "metadata"), deb("i386", "3", "metadata")),
  ).toEqual(original);
});

test("location order preserves identity and different location sets stay distinct", () => {
  const a = match();
  a.artifact.locations.push({ path: "a/lock.json" });
  const b = match();
  b.artifact.locations.push({ path: "b/lock.json" });
  const before = occurrenceIds(a, b);
  a.artifact.locations.reverse();
  expect(occurrenceIds(a, b)).toEqual(before);
});

test("excludes a malformed match and retains valid siblings", () => {
  const output = normalizeGrypeFindings(report(null, match()));
  expect(output.read).toBe(2);
  expect(output.findings).toHaveLength(1);
  expect(output.excluded).toEqual([
    {
      position: 1,
      source_finding_id: null,
      reason: "matches[0]: Grype match must be an object.",
    },
  ]);
});

test("keeps co-located versions on one stable occurrence with deterministic evidence", () => {
  const a = match(),
    b = match();
  b.artifact.version = "2.0.0";
  b.artifact.purl = "pkg:npm/%40example/parser@2.0.0";
  b.vulnerability.severity = "Critical";
  b.vulnerability.fix.versions = ["2.0.1"];
  const both = normalizeGrypeFindings(report(a, b, null));
  expect(both).toMatchObject({
    report: { native_match_count: 3 },
    read: 2,
    excluded: [
      { position: 2, reason: "matches[2]: Grype match must be an object." },
    ],
    findings: [
      {
        source_finding_id: findingFor(a).source_finding_id,
        evidence: {
          severity: "critical",
          packages: [
            { installed_version: "2.0.0", fixed_versions: ["2.0.1"] },
            { installed_version: "1.0.0", fixed_versions: ["1.0.1"] },
          ],
          source_data: { match: b, additional_matches: [a] },
        },
      },
    ],
  });
  expect(normalizeGrypeFindings(report(b, a, null))).toEqual(both);
  expect(findingFor(b).source_finding_id).toBe(findingFor(a).source_finding_id);
});

test("accounts for every ambiguous version at its position regardless of match order", () => {
  const a = match();
  const b = match();
  b.artifact.version = "2.0.0";
  const sibling = match();
  sibling.vulnerability.id = "CVE-2099-0002";
  for (const matches of [
    [a, b, sibling, a, b],
    [a, a, sibling, b, b],
    [a, b, sibling, { ...a, artifact: { ...a.artifact, version: null } }],
  ]) {
    const result = normalizeGrypeFindings(report(...matches));
    expect(result.read).toBe(matches.length);
    expect(result.findings).toEqual([findingFor(sibling)]);
    const positions = matches.flatMap((match, index) =>
      match === sibling ? [] : [index + 1],
    );
    expect(result.excluded.map(({ position }) => position)).toEqual(positions);
    expect(result.excluded[0]!.reason).toMatch(/ambiguous duplicate/i);
  }
});

test("directory access paths resolve from the scan root and retain occurrence identity", () => {
  const path = "nested/package-lock.json";
  const row = (location: Record<string, string | undefined>) =>
    findingFor(atLocation(location));
  const id = row({ path }).source_finding_id;
  for (const location of [
    { path: `/${path}`, accessPath: `/${path}` },
    { path: `/checkout/${path}`, accessPath: `./${path}` },
  ]) {
    const finding = row(location);
    expect(finding.source_finding_id).toBe(id);
    expect(finding.evidence.locations).toEqual([{ path, line: null }]);
    expect(finding.evidence.packages![0]!.manifest_path).toBe(path);
  }
  for (const accessPath of [undefined, "//host/file", "/../outside"]) {
    expect(
      row({ path: "/absolute/file", accessPath }).evidence.locations,
    ).toEqual([]);
  }
});

test("archive members keep separate identities and point to the outer checkout file", () => {
  const first = atLocation({
    path: "/checkout/app.war",
    fullPath: "/checkout/app.war!/a.jar!/pom.xml",
    accessPath: "/app.war!/a.jar!/pom.xml",
  });
  const second = atLocation({
    path: "app.war",
    fullPath: "app.war!/b.jar!/pom.xml",
  });
  const { findings, excluded } = normalizeGrypeFindings(report(first, second));
  expect(excluded).toEqual([]);
  for (const { evidence } of findings) {
    expect(evidence.locations).toEqual([{ path: "app.war", line: null }]);
    expect(evidence.packages![0]!.manifest_path).toBeNull();
  }
  const legacy = atLocation({
    path: "/app.war",
    accessPath: "/app.war!/a.jar!/pom.xml",
  });
  expect(findingFor(legacy).source_finding_id).toBe(
    findings[0]!.source_finding_id,
  );
  const literal = atLocation({ path: "a!/pom.xml", accessPath: "/a!/pom.xml" });
  expect(findingFor(literal).evidence.packages![0]!.manifest_path).toBe(
    "a!/pom.xml",
  );
});

test("Grype Java archive coordinates survive changes in report format", () => {
  const java = (location: Record<string, string>, virtualPath?: string) =>
    findingFor({
      vulnerability: { id: "CVE-2099-0001" },
      artifact: {
        type: "java-archive",
        name: "parser",
        locations: [location],
        metadata: {
          virtualPath,
          pomGroupID: "org.example",
          pomArtifactID: "parser",
        },
      },
    });
  const path = "dist/app.war";
  const legacy = "dist/app.war:lib/a.jar:b.jar";
  const fullPath = "dist/app.war!/lib/a.jar!/b.jar";
  const modern = java({ path, fullPath });
  expect(modern.evidence.packages![0]).toMatchObject({
    ecosystem: "maven",
    name: "org.example:parser",
  });
  for (const copy of [
    java({ path }, legacy + ":parser"),
    java({ path }, legacy + ":org.example:parser"),
    java({ path, accessPath: "/" + path, fullPath: path }, legacy),
    java({ path: "/build/" + path, fullPath, accessPath: "/" + legacy }),
    java({
      path: String.raw`C:\build\dist\app.war`,
      accessPath: String.raw`\dist\app.war`,
      fullPath,
    }),
    java({ path: "/build/" + path, accessPath: "/" + legacy }),
    java({ path: "/build/" + path, accessPath: "/" + fullPath }),
  ]) {
    expect(copy.source_finding_id).toBe(modern.source_finding_id);
    expect(copy.evidence.locations).toEqual([{ path, line: null }]);
  }
  expect(
    java({ path }, "dist/app.war:lib/other.jar").source_finding_id,
  ).not.toBe(modern.source_finding_id);
  expect(
    java({ path }, "dist/app.war:org.example:parser").source_finding_id,
  ).toBe(java({ path }).source_finding_id);
});

test("keeps distinct Maven groups for the same short artifact name and advisory", () => {
  const native = match();
  const rows = ["org.first", "org.second"].map((group) => ({
    ...native,
    artifact: {
      ...native.artifact,
      name: "parser",
      purl: `pkg:maven/${group}/parser@1.0`,
    },
  }));
  const { findings } = normalizeGrypeFindings(report(...rows));
  expect(findings.map((f) => f.evidence.packages![0]!.name)).toEqual([
    "org.first:parser",
    "org.second:parser",
  ]);
});

test("keeps relative and absolute image paths out of repository locations", () => {
  const image = match();
  const path = "/app/package-lock.json";
  const rooted = { path, accessPath: path };
  image.artifact.locations = [rooted, { path: "app/package-lock.json" }];
  const source = {
    type: "image",
    target: {
      imageID: "example",
      config: "config",
      manifest: "manifest",
      layers: [],
    },
  };
  const result = normalizeGrypeFindings({ ...report(image), source });
  const finding = result.findings[0]!;
  expect(result.report?.["source"]).toEqual(source);
  expect(finding.evidence.source_data?.["source"]).toEqual({
    type: "image",
    target: { imageID: "example" },
  });
  expect(finding.evidence.locations).toEqual([]);
  expect(finding.evidence.packages![0]!.manifest_path).toBeNull();
  expect(finding.source_finding_id).toBeTruthy();
});

test("keeps an installed file as a location and selects only an unambiguous manifest", () => {
  const input = match();
  input.artifact.locations = [{ path: "bin/tool" }];
  const evidence = () => findingFor(input).evidence;
  expect(evidence().locations).toEqual([{ path: "bin/tool", line: null }]);
  expect(evidence().packages![0]!.manifest_path).toBeNull();
  input.artifact.locations.push({ path: "package-lock.json" });
  expect(evidence().packages![0]!.manifest_path).toBe("package-lock.json");
  input.artifact.locations.push({ path: "other/package-lock.json" });
  expect(evidence().packages![0]!.manifest_path).toBeNull();
});

test("falls back to a plain advisory id and drops a non-HTTP data source", () => {
  const sparse = {
    artifact: match().artifact,
    vulnerability: {
      id: "GHSA-aaaa-bbbb-cccc",
      severity: "Medium",
      dataSource: "nvd:cpe",
      urls: ["nvd:cpe", "https://example.org/advisory"],
    },
  };
  const finding = findingFor(sparse);
  expect(finding.evidence).toMatchObject({
    severity: "medium",
    advisory_ids: ["GHSA-aaaa-bbbb-cccc"],
    url: "https://example.org/advisory",
  });
  sparse.vulnerability.urls.pop();
  expect(findingFor(sparse).evidence.url).toBeNull();
  expect(finding.evidence.packages![0]!.fixed_versions).toEqual([]);
});

test("rejects a report that is not native grype JSON", () => {
  expect(() => normalizeGrypeFindings({ runs: [] })).toThrow(/matches/);
  expect(() => normalizeGrypeFindings({ SchemaVersion: 2 })).toThrow(/matches/);
});

test("reads native grype JSON and gzip from disk", async () => {
  await using directory = await scopedTemporaryDirectory("grype-import-");
  const fromExample = normalizeGrypeFindings(example);
  expect(fromExample.read).toBe(2);
  expect(fromExample.excluded).toEqual([]);
  expect(
    fromExample.findings.map((finding) => finding.evidence.severity),
  ).toEqual(["high", "critical"]);
  const path = join(directory.path, "grype.json");
  const json = JSON.stringify(example);
  for (const contents of [json, gzipSync(json)]) {
    await writeFile(path, contents);
    expect(await readGrypeFindings(path)).toEqual(fromExample);
  }
});
