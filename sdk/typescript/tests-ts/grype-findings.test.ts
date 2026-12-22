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
    const target = {
      imageID,
      manifest: "m",
      config: "c",
      layers: [],
      extra: "future target metadata",
    };
    const imageSource = {
      type: "image",
      target,
      extra: "future source metadata",
    };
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

test("separate manifests in a versioned source directory survive grouped and separate imports", async () => {
  await using fixture = await localReportFixture("grype.json", source);
  const paths = ["x-1.0.0.src/package-lock.json", "x-1.0.0.src/yarn.lock"];
  const matches = paths.map((path) => ({
    ...first,
    artifact: {
      name: "x",
      version: "1.0.0",
      purl: "pkg:npm/x@1.0.0",
      locations: [{ path }],
    },
  }));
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

const installs = {
  jar: (version: string, root = "") => {
    const path = `${root}/lib/jackson-databind-${version}.jar`;
    const pom = "com.fasterxml.jackson.core";
    return {
      name: "jackson-databind",
      version,
      type: "java-archive",
      purl: `pkg:maven/${pom}/jackson-databind@${version}`,
      locations: [{ path, accessPath: path }],
      metadata: {
        virtualPath: path,
        pomArtifactID: "jackson-databind",
        pomGroupID: pom,
      },
    };
  },
  member: (version: string, root = "") => {
    const accessPath = `${root}/app.war:WEB-INF/lib/netty-codec-http-${version}.jar`;
    return {
      name: "netty-codec-http",
      version,
      type: "java-archive",
      purl: `pkg:maven/io.netty/netty-codec-http@${version}`,
      locations: [{ path: root + "/app.war", accessPath }],
      metadata: { virtualPath: accessPath },
    };
  },
  wheel: (version: string, root = "") => ({
    name: "flask-cors",
    version,
    type: "python",
    purl: "pkg:pypi/flask-cors@" + version,
    locations: ["METADATA", "RECORD", "top_level.txt"].map((file) => {
      const path = `${root}/site-packages/Flask_Cors-${version}.dist-info/${file}`;
      return { path, accessPath: path };
    }),
  }),
  gem: (version: string, root = "") => {
    const path = `${root}/specifications/nokogiri-${version}-aarch64-linux.gemspec`;
    return {
      name: "nokogiri",
      version,
      type: "gem",
      purl: "pkg:gem/nokogiri@" + version,
      locations: [{ path, accessPath: path }],
    };
  },
};
const upgrades = {
  jar: ["2.9.7", "2.9.10"],
  member: ["4.1.42.Final", "4.1.86.Final"],
  wheel: ["3.0.8", "3.0.9"],
  gem: ["1.13.6", "1.13.9"],
} as const;
const match = (artifact: object) => ({ ...first, artifact });

test.each(Object.keys(installs) as (keyof typeof installs)[])(
  "a %s upgrade updates the finding that a replay leaves unchanged",
  async (kind) => {
    await using fixture = await localReportFixture("grype.json", source);
    const [before, after] = upgrades[kind];
    const counts = [];
    for (const version of [before, before, after]) {
      await fixture.writeJson(report(match(installs[kind](version))));
      counts.push((await (await fixture.prepare()).import()).counts);
    }
    expect(
      counts.map(({ created, updated, unchanged }) => [
        created,
        updated,
        unchanged,
      ]),
    ).toEqual([
      [1, 0, 0],
      [0, 0, 1],
      [0, 1, 0],
    ]);
    const [row] = await fixture.read();
    expect(row!.evidence.packages![0]!.installed_version).toBe(after);
    const { locations } = normalizeGrypeFindings(
      report(match(installs[kind](after))),
    ).findings[0]!.evidence;
    expect(row!.evidence.locations).toEqual(locations);
  },
);

test("side-by-side versions of one installation share a finding with every location", async () => {
  await using fixture = await localReportFixture("grype.json", source);
  for (const [kind, [before, after]] of Object.entries(upgrades)) {
    const install = installs[kind as keyof typeof installs];
    const pair = [match(install(before)), match(install(after))];
    const [merged, ...rest] = normalizeGrypeFindings(report(...pair)).findings;
    expect(rest).toEqual([]);
    const swapped = normalizeGrypeFindings(report(...pair.reverse()));
    expect(swapped.findings).toEqual([merged!]);
    const { evidence } = merged!;
    const versions = evidence.packages!.map((pkg) => pkg.installed_version);
    expect(versions.sort()).toEqual([before, after].sort());
    const singles = [before, after].flatMap((version) =>
      normalizeGrypeFindings(
        report(match(install(version))),
      ).findings[0]!.evidence.locations!.map(({ path }) => path),
    );
    expect(evidence.locations!.map(({ path }) => path)).toEqual(
      [...new Set(singles)].sort(),
    );
    const parents = [match(install(before, "/a")), match(install(after, "/b"))];
    expect(normalizeGrypeFindings(report(...parents)).findings).toHaveLength(2);
    const preview = normalizeGrypeFindings(report(...pair));
    await fixture.prepareNormalized(preview);
    preview.findings[0]!.evidence.source_data!["additional_matches"] = [
      parents[1],
    ];
    await expect(fixture.prepareNormalized(preview)).rejects.toThrow(
      "same finding",
    );
  }
});

test("versions outside the package's own file or metadata directory keep the full path", () => {
  const id = (fields: object) => project(fields).source_finding_id;
  const jar = (path: string, version: string, name = "jackson-databind") =>
    id({ name, version, type: "java-archive", locations: [{ path }] });
  for (const [a, b] of [
    [
      jar("lib/jackson-databind-2.9.7.jar", "2.9.10"),
      jar("lib/jackson-databind-2.9.10.jar", "2.9.10"),
    ],
    [jar("lib/x-1.0.jar", "2.0", "x"), jar("lib/x-2.0.jar", "2.0", "x")],
    [jar("lib/x-1.0.jar", "1.0", "x"), jar("lib/x.jar", "1.0", "x")],
    [jar("lib/x-1.2.3.jar", "1.2", "x"), jar("lib/x-1.3.3.jar", "1.3", "x")],
    [
      jar("lib/jackson-databind-2.9.7.jar", "2.9.7", "jackson-core"),
      jar("lib/jackson-databind-2.9.10.jar", "2.9.10", "jackson-core"),
    ],
    [
      jar("opt/jython-2.7.2/jython.jar", "2.7.2", "jython"),
      jar("opt/jython-2.7.3/jython.jar", "2.7.3", "jython"),
    ],
    [
      jar("app-1.0/lib/x.jar", "1.0", "app"),
      jar("app-2.0/lib/x.jar", "2.0", "app"),
    ],
    [
      id({
        name: "golang.org/x/sys",
        version: "v0.0.1",
        type: "go-module",
        locations: [
          { path: "pkg/mod/github.com/mattn/go-isatty@v0.0.12/go.mod" },
        ],
      }),
      id({
        name: "golang.org/x/sys",
        version: "v0.0.1",
        type: "go-module",
        locations: [
          { path: "pkg/mod/github.com/mattn/go-isatty@v0.0.14/go.mod" },
        ],
      }),
    ],
  ])
    expect(a).not.toBe(b);
  const jars = normalizeGrypeFindings(
    report(match(installs.jar("2.9.10")), match(installs.jar("2.9.7"))),
  ).findings[0]!.evidence.locations!.map(({ path }) => path);
  expect(jars).toEqual([
    "lib/jackson-databind-2.9.10.jar",
    "lib/jackson-databind-2.9.7.jar",
  ]);
  const python = (
    name: string,
    version: string,
    dir: string,
    files = ["METADATA"],
  ) =>
    project({
      name,
      version,
      type: "python",
      locations: files.map((file) => ({
        path: `site-packages/${dir}/${file}`,
      })),
    });
  const jinja = [
    python("jinja2", "2.11.3", "Jinja2-2.11.3.dist-info", [
      "METADATA",
      "RECORD",
      "top_level.txt",
    ]),
    python("jinja2", "3.1.4", "jinja2-3.1.4.dist-info", ["METADATA", "RECORD"]),
  ];
  expect(jinja[0]!.source_finding_id).toBe(jinja[1]!.source_finding_id);
  const both = normalizeGrypeFindings(
    report(...jinja.map(({ evidence }) => evidence.source_data!["match"])),
  ).findings;
  expect(both).toHaveLength(1);
  expect(both[0]!.evidence.locations).toHaveLength(5);
  expect(
    python("flask-cors", "3.0.8", "Flask_Cors-3.0.8-py3.8.egg-info")
      .source_finding_id,
  ).toBe(
    python("flask-cors", "3.0.9", "Flask_Cors-3.0.9-py3.8.egg-info")
      .source_finding_id,
  );
  expect(python("x", "1.2", "x-1.2.3.dist-info").source_finding_id).not.toBe(
    python("x", "1.3", "x-1.3.3.dist-info").source_finding_id,
  );
  const member = (root: string, version: string) =>
    id(installs.member(version, root));
  expect(member("/a", "4.1.42.Final")).not.toBe(member("/b", "4.1.86.Final"));
  expect(member("/a", "4.1.42.Final")).toBe(member("/a", "4.1.86.Final"));
  const root = (entry: string) =>
    id({
      name: "x",
      version: "1.0",
      type: "java-archive",
      locations: [
        { path: "/lib/x-1.0.jar", accessPath: "/lib/x-1.0.jar:" + entry },
      ],
    });
  expect(root("a.jar")).not.toBe(root("b.jar"));
});
