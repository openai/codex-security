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
const local = (url?: string) =>
  localReportFixture("grype.json", source, { remote: url });

const report = (...matches: unknown[]) => ({ ...example, matches });
const match = <T>(artifact: T) => ({ ...first, artifact });
function project(fields: object, target = ".") {
  const artifact = { ...first.artifact, ...fields };
  const source = { type: "directory", target };
  return normalizeGrypeFindings({ source, matches: [match(artifact)] })
    .findings[0]!;
}

test("imports every installation of one vulnerable package, updates it in place and keeps it local", async () => {
  await using fixture = await local(remote);
  const bundled = match({ ...first.artifact, id: "bundled" });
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
  await using fixture = await local();
  const url = "https://example.org/vuln";
  const vulnerability = {
    id: "CVE-1",
    severity: "Negligible",
    dataSource: "https://",
    urls: ["https:///bad", "https://user@host", "https://host\\@other", url],
  };
  async function save(image: string, version: string) {
    const imageID = image + "-" + version;
    const target = { imageID, layers: [], extra: 1 };
    const imageSource = { type: "image", target, extra: 2 };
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

test("large report metadata stays outside individual matches", () => {
  const metadata = "a".repeat(65_536);
  const source = { type: "image", target: { imageID: metadata } };
  const result = normalizeGrypeFindings({
    matches: example.matches,
    descriptor: { version: metadata },
    source,
  });
  expect(result.report).toMatchObject({ source, grype_version: metadata });
  expect(result.findings).toHaveLength(2);
  for (const { evidence } of result.findings)
    expect(JSON.stringify(evidence)).not.toContain(metadata);
});

test("binary versions with embedded NUL stay in native evidence only", async () => {
  await using fixture = await local();
  const version = "17.0.10+7\0-J-ms8m";
  const purl = "pkg:generic/java@" + version;
  const artifact = { name: "java", type: "binary", version, purl };
  const matches = ["/opt/jdk/bin/java", "/usr/bin/java"].map((path) =>
    match({ ...artifact, locations: [{ path }] }),
  );
  await fixture.writeJson({ matches, source: { type: "image" } });
  expect((await (await fixture.prepare()).import()).counts.created).toBe(2);
  for (const { evidence } of await fixture.read())
    expect(evidence).toMatchObject({
      packages: [{ name: "java", installed_version: null }],
      source_data: { match: { artifact: { version } } },
    });
});

test("separate manifests in a versioned source directory survive grouped and separate imports", async () => {
  await using fixture = await local();
  const paths = ["x-1.0.0.src/package-lock.json", "x-1.0.0.src/yarn.lock"];
  const matches = paths.map((path) =>
    match({
      name: "x",
      version: "1.0.0",
      purl: "pkg:npm/x@1.0.0",
      locations: [{ path }],
    }),
  );
  expect(normalizeGrypeFindings(report(...matches)).findings).toHaveLength(2);
  for (const match of matches) {
    await fixture.writeJson(report(match));
    expect((await (await fixture.prepare()).import()).counts.created).toBe(1);
  }
  const saved = await fixture.read();
  expect(
    saved.map((row) => row.evidence.packages?.[0]?.manifest_path).sort(),
  ).toEqual(paths);
});

test("grouped matches keep their original row positions and exclude suppressed results from the input count", async () => {
  await using fixture = await local();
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
  await reject("Missing retained Grype");
  expect(() => normalizeGrypeFindings({ SchemaVersion: 2 })).toThrow(/matches/);
});

test("a native preview cannot reassign a single match to another finding", async () => {
  await using fixture = await local();
  const preview = normalizeGrypeFindings(report(first));
  const data = preview.findings[0]!.evidence.source_data!;
  const prepare = () => fixture.prepareNormalized(preview);
  data["additional_matches"] = null;
  await expect(prepare()).rejects.toThrow("Grype additional matches");
  delete data["additional_matches"];
  data["match"] = example.matches[1];
  await expect(prepare()).rejects.toThrow("same finding");
  delete data["match"];
  await expect(prepare()).rejects.toThrow("Grype match");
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
  ["app.jar-backup!/app.jar", "/checkout/app.jar-backup!/app.jar"],
  ["app.jar!/app.jar!/app.jar", "/app.jar!/root/app.jar!/app.jar!/app.jar"],
  ["dist/app.jar", "/build!/dist/app.jar"],
] as const)(
  "Syft separators in the outer filename %s stay literal",
  (path, resolved) => {
    const plain = jar({ path });
    const accessPath = "/" + path;
    const literal = jar({ path, accessPath, fullPath: path });
    expect(literal.source_finding_id).toBe(plain.source_finding_id);
    expect(literal.evidence.locations).toEqual([{ path, line: null }]);
    for (const suffix of ["!/lib/a.jar", "!/app.jar"]) {
      const fullPath = path + suffix;
      const member = jar({ path, fullPath });
      expect(member.source_finding_id).not.toBe(plain.source_finding_id);
      const nested = accessPath + suffix;
      const absolute = resolved + suffix;
      const alias = "/a.jar";
      for (const other of [
        jar({ path, accessPath, fullPath }),
        jar({ path: resolved, accessPath, fullPath }),
        jar({ path, accessPath: nested, fullPath }),
        jar({ path: resolved, accessPath: nested, fullPath }),
        jar({ path: resolved, accessPath: nested, fullPath: absolute }),
        jar({ path, accessPath, fullPath: absolute }),
        jar({ path: alias, accessPath: nested, fullPath: alias + suffix }),
      ]) {
        expect(other.source_finding_id).toBe(member.source_finding_id);
        expect(other.evidence.locations).toEqual(plain.evidence.locations);
      }
    }
  },
);

test("the declared checkout disambiguates an archive named like its member", () => {
  const target = "/app.jar!";
  const path = "app.jar!/app.jar";
  const accessPath = "/" + path + "!/app.jar";
  const locations = [{ path: target + "/" + path, accessPath }];
  const row = project({ locations }, target);
  expect(row.evidence.locations).toEqual([{ path, line: null }]);
  expect(row.source_finding_id).toBe(
    project({ locations: [{ path, accessPath }] }).source_finding_id,
  );
});

test("aliased paths retain nested members beyond the known parent", () => {
  const path = "/checkout/real/app.war";
  for (const [outer, parent, member, nested] of [
    ["dist/app.war", "dist/app.war", "!/a.jar", "!/a.jar"],
    ["dist/app.war", path, "!/a.jar", "!/a.jar"],
    ["dist!/app.war", path, "!/a.jar", "!/b.jar"],
    ["dist/app.war", path, ":lib/a.jar", "!/b.jar"],
  ] as const) {
    const accessPath = "/" + outer + member + nested;
    const at = (path: string, fullPath: string) =>
      project(
        { type: "java-archive", locations: [{ path, accessPath, fullPath }] },
        "/checkout",
      );
    const complete = at(outer, accessPath);
    const row = at(path, parent + member);
    expect(row.evidence.locations?.[0]?.path).toBe(outer);
    expect(row.source_finding_id).toBe(complete.source_finding_id);
  }
});

test("Java archive paths keep drive prefixes and members out of checkout locations", () => {
  const path = "C:\\checkout\\app.jar";
  const drives = ["D:app.jar", "/D:app.jar", "D:\\app.jar", "D:/app.jar"];
  for (const accessPath of [...drives, "file:relative", "git@host:path"]) {
    expect(jar({ path, accessPath }).evidence.locations).toEqual([]);
    expect(jar({ accessPath }).evidence.locations).toEqual([]);
    const fullPath = path + ":app.jar";
    expect(jar({ path, accessPath, fullPath }).evidence.locations).toEqual([]);
  }
  const outer = "xx:y:z/outer.war";
  const nested = jar({ path: outer, fullPath: outer + "!/a.jar" });
  expect(nested.evidence.locations).toEqual([]);
  expect(nested.source_finding_id).not.toBe(
    jar({ path: outer }).source_finding_id,
  );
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
  for (const [target, root] of [
    ["/checkout", "/checkout"],
    ["C:\\Checkout", "c:\\checkout"],
    ["\\\\Host\\Share\\Project", "//host/share/PROJECT"],
    ["//host/share/project", "\\\\HOST\\Share\\Project"],
  ] as const) {
    const at = (path: string) =>
      project({ locations: [bin, { path }] }, target);
    const row = at(root + accessPath);
    expect(row.source_finding_id).toBe(initial.source_finding_id);
    expect(row.evidence.packages![0]!.manifest_path).toBe(path);
    if (target === "/checkout")
      expect(at("/CHECKOUT" + accessPath).evidence.locations).toHaveLength(1);
    for (const outside of ["-old", "/.."])
      expect(at(target + outside + accessPath).evidence.locations).toHaveLength(
        1,
      );
  }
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
  const mixed = path + ":lib/a.jar!/b.jar";
  const literal = "!/lib/x:one.jar";
  expect(jar({ path, fullPath: mixed + literal }).source_finding_id).toBe(
    jar({ path, fullPath: fullPath + literal }).source_finding_id,
  );
  for (const variant of [
    jar({ path, fullPath: mixed }),
    jar({ path, fullPath: "/checkout/" + mixed }),
    jar({ path, fullPath: "/build!/" + fullPath }),
    jar({ path: "app.war", accessPath: "/" + path, fullPath: mixed }),
    jar({ path, fullPath: path + "!/lib/a.jar" }, path + "!/lib/a.jar:b.jar"),
    jar({ path, fullPath: path + "!/lib/a.jar", accessPath: "/" + fullPath }),
    jar({ path }, legacy + ":parser"),
    jar({ path }, legacy + ":org.example:parser"),
    jar({ path, fullPath: path, accessPath: "/" + path }, legacy),
    jar({ path: "/build/" + path, accessPath: "/" + legacy }),
    jar({ path: "/build/" + path, accessPath: "/" + fullPath }),
    jar({ path: "/build/actual.war", accessPath: "/" + fullPath }),
    jar({ path: "actual.war", accessPath: "/" + fullPath }),
    jar({ path: "b.jar", accessPath: "/" + fullPath }),
    jar({ path: "lib/a.jar", accessPath: "/" + fullPath, fullPath }),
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
    jar({ path, fullPath, accessPath: fullPath + "!/lib/a.jar!/b.jar" }),
    jar({ path }, path + ":other.jar"),
    jar({ path, fullPath }, "", "pkg:maven/org.other/parser@1"),
  ])
    expect(other.source_finding_id).not.toBe(modern.source_finding_id);
});

function file(path: string) {
  return { path, accessPath: path };
}

function installedJar(version: string, root = "") {
  const name = "jackson-databind";
  const path = `${root}/lib/${name}-${version}.jar`;
  return { name, version, type: "java-archive", locations: [file(path)] };
}

test("Windows file scans track upgrades without inventing checkout paths", () => {
  const scan = (target: string, root: string, version: string) => {
    const artifact = installedJar(version);
    const path = root + artifact.name + "-" + version + ".jar";
    const matches = [match({ ...artifact, locations: [{ path }] })];
    const source = { type: "file", target };
    const [row] = normalizeGrypeFindings({ source, matches }).findings;
    expect(row!.evidence.locations).toEqual([]);
    return row!.source_finding_id;
  };
  expect(scan(".", "C:\\lib\\", "1")).toBe(scan(".", "C:/lib/", "2"));
  expect(scan("C:\\x", "lib\\", "1")).toBe(scan("C:/x", "lib/", "2"));
});

function memberJar(version: string, root = "") {
  const name = "netty-codec-http";
  const path = root + "/app.war";
  const accessPath = `${path}:WEB-INF/lib/${name}-${version}.jar`;
  return {
    name,
    version,
    type: "java-archive",
    locations: [{ path, accessPath }],
    metadata: { virtualPath: accessPath },
  };
}

const pythonFiles = ["METADATA", "RECORD", "top_level.txt"];
function python(
  name: string,
  version: string,
  dir: string,
  files = pythonFiles,
) {
  const locations = files.map((f) => file(dir + "/" + f));
  const purl = `pkg:pypi/${name}@${version}`;
  return { name, version, type: "python", purl, locations };
}

function wheel(version: string, root = "") {
  const dir = `${root}/site-packages/Flask_Cors-${version}.dist-info`;
  return python("flask-cors", version, dir);
}

function archivedWheel(bundle?: string) {
  return (version: string, root = "") => {
    const wheel = `dist/parser-${version}-py3-none-any.whl`;
    const path = `${root}/${bundle ?? wheel}`;
    const archive = bundle ? path + "!/" + wheel : path;
    const fullPath = `${archive}!/parser-${version}.dist-info/METADATA`;
    const locations = [{ ...file(path), fullPath }];
    return { name: "parser", version, type: "python", locations };
  };
}

function gem(version: string, root = "") {
  const path = `${root}/specifications/nokogiri-${version}-aarch64-linux.gemspec`;
  return { name: "nokogiri", version, type: "gem", locations: [file(path)] };
}

function binary(version: string, root = "") {
  const path = root + "/bin/tool-" + version;
  return { name: "tool", version, type: "binary", locations: [file(path)] };
}

function nuget(version: string, root = "") {
  const name = "Example.Parser";
  const path = `${root}/dist/${name}.${version}.nupkg`;
  const fullPath = path + "!/lib/net8.0/Example.Parser.dll";
  const locations = [{ ...file(path), fullPath }];
  return { name, version, type: "dotnet", locations };
}

const upgrades = [
  [nuget, "1.0.0", "1.0.1"],
  [binary, "1.0.0", "1.0.1"],
  [installedJar, "2.9.7", "2.9.10"],
  [memberJar, "4.1.42.Final", "4.1.86.Final"],
  [wheel, "3.0.8", "3.0.9"],
  [archivedWheel(), "1.0.0", "1.0.1"],
  [archivedWheel("bundle.zip"), "1.0.0", "1.0.1"],
  [gem, "1.13.6", "1.13.9"],
] as const;

test("an invalid path cannot impersonate a versioned installation", () => {
  const tool = binary("1");
  const invalid = { ...tool, locations: [{ path: "bin/tool\0" }] };
  const result = normalizeGrypeFindings(report(match(tool), match(invalid)));
  expect(result.findings).toHaveLength(1);
  expect(result.excluded).toMatchObject([{ position: 2 }]);
});

test("upgrades update versioned installations and replays leave them unchanged", async () => {
  await using fixture = await local();
  const previous = upgrades.map(([install, before]) => match(install(before)));
  const latest = upgrades.map(([install, , after]) => match(install(after)));
  await fixture.writeJson(report(...previous));
  const save = async () => (await (await fixture.prepare()).import()).counts;
  expect((await save()).created).toBe(upgrades.length);
  expect((await save()).unchanged).toBe(upgrades.length);
  await fixture.writeJson(report(...latest));
  expect((await save()).updated).toBe(upgrades.length);
  const saved = await fixture.read();
  expect(saved).toHaveLength(upgrades.length);
  for (const { evidence } of normalizeGrypeFindings(report(...latest)).findings)
    expect(saved).toContainEqual(expect.objectContaining({ evidence }));
});

test("side-by-side versions share a finding only in the same installation", async () => {
  await using fixture = await local();
  for (const [install, before, after] of upgrades) {
    const a = match(install(before));
    const b = match(install(after));
    const preview = normalizeGrypeFindings(report(a, b));
    expect(preview.findings).toHaveLength(1);
    expect(normalizeGrypeFindings(report(b, a))).toEqual(preview);
    const { evidence } = preview.findings[0]!;
    const versions = evidence.packages!.map((pkg) => pkg.installed_version);
    expect(versions.sort()).toEqual([before, after].sort());
    const paths = [a, b].flatMap(({ artifact }) =>
      artifact.locations.map(({ path }) => path.slice(1)),
    );
    expect(evidence.locations!.map(({ path }) => path)).toEqual(
      [...new Set(paths)].sort(),
    );
    const other = match(install(after, "/other"));
    expect(normalizeGrypeFindings(report(a, other)).findings).toHaveLength(2);
    await fixture.prepareNormalized(preview);
    evidence.source_data!["additional_matches"] = [other];
    await expect(fixture.prepareNormalized(preview)).rejects.toThrow(
      "same finding",
    );
  }
});

test("versions outside the package's own file or metadata directory keep the full path", () => {
  const id = (fields: object) => project(fields).source_finding_id;
  const jar = (path: string, version: string) =>
    id({ name: "x", version, type: "java-archive", locations: [{ path }] });
  const go = (parent: string) =>
    id({
      name: "golang.org/x/sys",
      version: "v0.0.1",
      type: "go-module",
      locations: [{ path: "pkg/mod/example.net/parent@" + parent + "/go.mod" }],
    });
  expect(go("v0.0.12")).not.toBe(go("v0.0.14"));
  for (const [a, b] of [
    [jar("lib/x-1.0.jar", "2.0"), jar("lib/x-2.0.jar", "2.0")],
    [jar("lib/x-1.0.jar", "1.0"), jar("lib/x.jar", "1.0")],
    [jar("lib/x-1.0.jar", "1.0"), jar("lib/X-1.0.jar", "1.0")],
    [jar("lib/x-1.2.3.jar", "1.2"), jar("lib/x-1.3.3.jar", "1.3")],
    [jar("lib/y-1.0.jar", "1.0"), jar("lib/y-2.0.jar", "2.0")],
    [jar("x-1.0/x.jar", "1.0"), jar("x-2.0/x.jar", "2.0")],
    [jar("x-1.0/lib/x.jar", "1.0"), jar("x-2.0/lib/x.jar", "2.0")],
  ])
    expect(a).not.toBe(b);
  const pkg = (v: string, ext: string) =>
    id({ ...nuget(v), locations: [{ path: `Example.Parser.${v}${ext}` }] });
  for (const ext of [".2.nupkg", "-rc.nupkg", ".dll"])
    expect(pkg("1.0", ext)).not.toBe(pkg("1.1", ext));
  const older = python("Jinja2", "2.11.3", "Jinja2-2.11.3.dist-info");
  const fewer = pythonFiles.slice(0, 2);
  const newer = python("jinja2", "3.1.4", "jinja2-3.1.4.dist-info", fewer);
  const both = normalizeGrypeFindings(report(match(older), match(newer)));
  expect(both.findings).toHaveLength(1);
  const { locations, packages } = both.findings[0]!.evidence;
  expect(locations).toHaveLength(5);
  expect(packages!.map(({ name }) => name)).toEqual(["Jinja2", "jinja2"]);
  const single = ["METADATA"];
  const egg = (v: string) =>
    id(python("flask-cors", v, `Flask_Cors-${v}-py3.8.egg-info`, single));
  expect(egg("3.0.8")).toBe(egg("3.0.9"));
  const partial = (v: string) =>
    id(python("x", v, `x-${v}.3.dist-info`, single));
  expect(partial("1.2")).not.toBe(partial("1.3"));
  const root = (entry: string) => {
    const path = "/lib/x-1.0.jar";
    const locations = [{ path, accessPath: path + ":" + entry }];
    return id({ name: "x", version: "1.0", type: "java-archive", locations });
  };
  expect(root("a.jar")).not.toBe(root("b.jar"));
});
