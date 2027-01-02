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
  const native = { type: "npm", language: "javascript", purl: "" };
  const bundled = match({ ...first.artifact, ...native, id: "bundled" });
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
    const imageSource = { type: "image", target: { imageID, layers: [] } };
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
  expect((await save("api", "1.1.0")).updated).toBe(1);
  expect((await save("worker", "1.0.0")).unchanged).toBe(1);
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
  const reportTag = { format: "tenzai-test-findings/v1" };
  await reject("requires the tenzai provider", { report: reportTag });
  await reject("native match count", { read: 1 });
  await reject("Every source record", {
    read: 5,
    report: { ...preview.report, native_match_count: 5 },
  });
  await reject("Exclusion reason", {
    excluded: [{ position: 4, reason: " ", source_finding_id: null }],
  });
  const { evidence } = preview.findings[0]!;
  evidence.severity = "low";
  await reject("evidence must match");
  evidence.severity = "high";
  const data = evidence.source_data!;
  data["additional_matches"] = [first, example.matches[1]];
  await reject("same finding");
  delete data["format"];
  await reject("Missing retained Grype");
  expect(() => normalizeGrypeFindings({ SchemaVersion: 2 })).toThrow(/matches/);
});

test("a native preview cannot reassign a single match to another finding", async () => {
  await using fixture = await local();
  const preview = normalizeGrypeFindings(report(first));
  const data = preview.findings[0]!.evidence.source_data!;
  const prepare = () => fixture.prepareNormalized(preview);
  const { evidence } = preview.findings[0]!;
  evidence.packages![0]!.installed_version = "9.0.0";
  await expect(prepare()).rejects.toThrow("evidence must match");
  data["additional_matches"] = null;
  await expect(prepare()).rejects.toThrow("Grype additional matches");
  delete data["additional_matches"];
  delete data["match"];
  await expect(prepare()).rejects.toThrow("Grype match");
  data["match"] = example.matches[1];
  await expect(prepare()).rejects.toThrow("same finding");
  delete preview.report;
  await expect(prepare()).rejects.toThrow("Grype report header");
  // Custom parsers without a native format tag can still supply their own IDs.
  delete preview.findings[0]!.evidence.source_data;
  preview.findings[0]!.source_finding_id = "custom";
  await prepare();
});

function jar(location: object, virtualPath?: string, purl?: string) {
  const pom = { pomGroupID: "org.example", pomArtifactID: "parser" };
  const metadata = { ...pom, virtualPath };
  const locations = [location];
  return project({ type: "java-archive", purl, locations, metadata });
}

// Conflicting or incomplete paths must neither adopt a known installation's
// ID nor collapse two different members into a single finding.
function expectSeparate(actual: string[], known: string[]) {
  expect(actual).toHaveLength(known.length);
  for (const id of actual) expect(known).not.toContain(id);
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

test("a proven archive alias retains the legacy parent of a modern member", () => {
  for (const [path, accessPath, outer] of [
    ["/cache/app.war", "/dist/app.war", "/dist/app.war"],
    ["//host/share/app.war", "", "//HOST/SHARE/app.war"],
  ] as const) {
    const ids = ["a.jar", "b.jar"].map((parent) => {
      const tail = "lib/" + parent + "!/same.jar";
      const fullPath = outer + ":" + tail;
      const modern = jar({ path, accessPath, fullPath: outer + "!/" + tail });
      for (const virtual of [undefined, fullPath])
        expect(
          jar({ path, accessPath, fullPath }, virtual).source_finding_id,
        ).toBe(modern.source_finding_id);
      return modern.source_finding_id;
    });
    expect(ids[0]).not.toBe(ids[1]);
  }
});

test("a full checkout alias keeps its identity when accessPath is added", () => {
  const path = "/checkout/real.war";
  const fullPath = "/checkout/dist/app.war!/lib/parent.jar";
  const at = (accessPath?: string) =>
    project({ locations: [{ path, fullPath, accessPath }] }, "/checkout");
  const row = at();
  expect(row.evidence.locations).toEqual([
    { path: "dist/app.war", line: null },
  ]);
  expect(row.source_finding_id).toBe(at("/dist/app.war").source_finding_id);
});

test("a shared virtual member extends only its own archive", () => {
  const path = "dist!/app.war";
  const fullPath = path + "!/lib/a.jar";
  const other = { path: "dist" };
  const id = (locations: object[], virtualPath?: string) =>
    project({ type: "java-archive", locations, metadata: { virtualPath } })
      .source_finding_id;
  const expected = id([{ path, fullPath }, other]);
  expect(id([other, { path }, { path }], fullPath)).toBe(expected);
  expect(id([{ path }, other], "other.war!/lib/b.jar")).not.toBe(
    id([other, { path }]),
  );
  const ambiguous = [{ path: "app.war" }, { path: "dist/app.war" }];
  expect(id(ambiguous, "/checkout/dist/app.war!/lib/a.jar")).not.toBe(
    id(ambiguous),
  );
});

test("symlink aliases of one resolved archive retain their paths and share one member", () => {
  const path = "C:/cache/app.war";
  const root = "C:/checkout";
  const locations = ["a.war", "b.war"].map((name) => ({
    path,
    fullPath: path,
    accessPath: root + "/" + name,
  }));
  const ids = ["one.jar", "two.jar"].map((child) => {
    const metadata = { virtualPath: path + "!/lib/" + child };
    const at = (rows: object[]) => project({ locations: rows, metadata }, root);
    const row = at(locations);
    expect(row.evidence.locations).toEqual([
      { path: "a.war", line: null },
      { path: "b.war", line: null },
    ]);
    expect(
      at([...locations.toReversed(), ...locations]).source_finding_id,
    ).toBe(row.source_finding_id);
    expect(
      project(
        {
          locations: locations.map((location) => ({
            ...location,
            fullPath: metadata.virtualPath,
          })),
        },
        root,
      ).source_finding_id,
    ).toBe(row.source_finding_id);
    return row.source_finding_id;
  });
  expect(ids[0]).not.toBe(ids[1]);
});

test.each(["C:/checkout", "/checkout", "//host/share/checkout"])(
  "known outer filenames under %s normalize across literal archive markers",
  (root) => {
    const outer = "dist!/app.war";
    const path = root + "/" + outer;
    const dirty = root + "/dist!/.//app.war";
    const id = (location: object, virtualPath?: string) =>
      project(
        {
          locations: [location],
          type: "java-archive",
          metadata: { virtualPath },
        },
        root,
      ).source_finding_id;
    const ids = ["one.jar", "two.jar", "./one.jar", "/one.jar"].map((child) => {
      const tail = "!/lib/" + child;
      const expected = id({ path }, path + tail);
      expect(id({ path }, dirty + tail)).toBe(expected);
      expect(id({ path, fullPath: dirty + tail })).toBe(expected);
      expect(id({ path, accessPath: dirty + tail })).toBe(expected);
      expect(id({ path: dirty }, "dist!/./app.war" + tail)).toBe(expected);
      expect(jar({ path }, "dist!/./app.war" + tail).source_finding_id).toBe(
        jar({ path }, path + tail).source_finding_id,
      );
      expect(jar({ path: outer }, dirty + tail).source_finding_id).toBe(
        jar({ path: outer }, outer + tail).source_finding_id,
      );
      return expected;
    });
    expect(new Set(ids).size).toBe(4);
  },
);

test("absolute Java metadata keeps nested JARs distinct in a relative checkout", () => {
  const path = "dist/app.war";
  const ids = (prefix: string, location = path) =>
    ["a", "b"].map(
      (member) =>
        jar({ path: location }, prefix + path + "!/lib/" + member + ".jar")
          .source_finding_id,
    );
  const expected = ids("");
  expect(expected[0]).not.toBe(expected[1]);
  expect(ids("/checkout/")).toEqual(expected);
  expect(
    jar({ path: "dist\\app.war" }, "C:\\checkout\\dist\\app.war:lib/a.jar")
      .source_finding_id,
  ).toBe(expected[0]!);
  for (const prefix of [
    "//host/share/checkout/",
    "\\\\host\\share\\checkout\\",
  ])
    expect(ids(prefix, "dist\\app.war")).toEqual(expected);
  for (const prefix of ["/checkout/other", "/other.war!/", "other/"])
    expectSeparate(ids(prefix), expected);
});

test.each([
  ["C:/checkout/", "dist/app.war"],
  ["//host/share/checkout/", "dist!/app.war"],
  ["/checkout/", "dist/app.war"],
  ["/checkout/", "app.war!/app.war!/app.war"],
] as const)(
  "relative Java metadata identifies %s%s without guessing a checkout",
  (root, outer) => {
    const path = root + outer;
    const rows = [{ path }, { path, fullPath: path + "!/lib/parent.jar" }];
    const at = (locations: object[], virtualPath?: string, target = ".") =>
      project(
        { type: "java-archive", locations, metadata: { virtualPath } },
        target,
      );
    const ids = ["a.jar", "b.jar"].map((child) => {
      const tail = "!/lib/parent.jar!/" + child;
      const expected = at([{ path }], path + tail).source_finding_id;
      for (const locations of [[{ path }], rows, rows.toReversed()]) {
        const row = at(locations, outer + tail);
        expect(row.source_finding_id).toBe(expected);
        expect(row.evidence.locations).toEqual([]);
      }
      return expected;
    });
    expect(ids[0]).not.toBe(ids[1]);
    const virtual = outer + "!/lib/parent.jar!/a.jar";
    const competing = [...rows, { path: root + "other/" + outer }];
    const unresolved = at(competing, virtual);
    expect(unresolved.evidence.locations).toEqual([]);
    expect(unresolved.source_finding_id).not.toBe(
      at(competing).source_finding_id,
    );
    expect(at(competing.toReversed(), virtual).source_finding_id).toBe(
      unresolved.source_finding_id,
    );
    const only = [{ path }];
    // An explicit relative location takes precedence over an inferred suffix.
    const mixed = [...only, { path: outer }];
    const precise = [...only, { path: outer, fullPath: virtual }];
    expect(at(mixed, virtual).source_finding_id).toBe(
      at(precise).source_finding_id,
    );
    expect(at(mixed.toReversed(), virtual).source_finding_id).toBe(
      at(precise).source_finding_id,
    );
    for (const wrong of ["other/" + virtual, "../" + virtual, "x" + virtual])
      expect(at(only, wrong).source_finding_id).not.toBe(
        at(only, virtual).source_finding_id,
      );
    expect(at(only, virtual, "/elsewhere").source_finding_id).not.toBe(
      at(only, virtual).source_finding_id,
    );
  },
);

test("an outer location and its known member prefixes identify one virtual member", () => {
  const path = "app.war";
  const parent = { path, fullPath: path + "!/lib/parent.jar" };
  const sibling = { path, fullPath: path + "!/lib/parent.jar.backup" };
  const other = { path: "other.war" };
  const id = (locations: object[], virtualPath?: string) =>
    project({ type: "java-archive", locations, metadata: { virtualPath } })
      .source_finding_id;
  const ids = ["a.jar", "b.jar"].map((member) => {
    const fullPath = parent.fullPath + "!/" + member;
    const expected = id([{ path, fullPath }, sibling, other]);
    for (const virtual of [
      fullPath,
      "/checkout/" + fullPath,
      parent.fullPath + ":" + member,
    ]) {
      const rows = [{ path }, parent, sibling, other];
      expect(id(rows, virtual)).toBe(expected);
      expect(id(rows.toReversed(), virtual)).toBe(expected);
    }
    return expected;
  });
  expect(ids[0]).not.toBe(ids[1]);
});

function archiveReport(
  target: string,
  locations: object[],
  prefix: string,
  members = ["a.jar", "b.jar"],
  artifact: object = { type: "java-archive", name: "parser" },
) {
  return {
    source: { type: "file", target },
    matches: members.map((member) =>
      match({
        ...artifact,
        locations,
        metadata: { virtualPath: prefix + member },
      }),
    ),
  };
}

function archiveIds(report: ReturnType<typeof archiveReport>) {
  return normalizeGrypeFindings(report).findings.map(
    (row) => row.source_finding_id,
  );
}

test("absolute Java metadata identifies the complete relative file without inventing checkout paths", () => {
  const path = "dist/app.war";
  const ids = (prefix: string, paths = [path], target = path) => {
    const { findings } = normalizeGrypeFindings(
      archiveReport(
        target,
        paths.map((path) => ({ path })),
        prefix + path + "!/lib/",
      ),
    );
    for (const row of findings) expect(row.evidence.locations).toEqual([]);
    return findings.map((row) => row.source_finding_id);
  };
  const expected = ids("");
  expect(expected).toHaveLength(2);
  expect(ids("/checkout/")).toEqual(expected);
  expect(ids("//host/share/checkout/", ["dist\\app.war"])).toEqual(expected);
  const target = "C:/checkout/" + path;
  expect(ids("c:/checkout/", [path], target)).toEqual(
    ids("C:/checkout/", [target], target),
  );
  expectSeparate(ids("/checkout/", ["app.war", path]), expected);
  expectSeparate(ids("/other.war!/"), expected);
  expectSeparate(ids("/checkout/other"), expected);
  expectSeparate(ids("D:/checkout/", [path], "C:/checkout/" + path), expected);
  expectSeparate(
    ids("//other/share/", [path], "//host/share/" + path),
    expected,
  );
});

test.each([
  ["dist/app.war", "/checkout/dist/app.war"],
  ["dist!/app.war", "/checkout/dist!/app.war"],
  ["dist\\app.war", "C:\\checkout\\dist\\app.war"],
  ["dist\\app.war", "\\\\host\\share\\dist\\app.war"],
] as const)(
  "relative Java metadata for %s identifies the absolute file %s",
  (target, path) => {
    const ids = (outer: string, paths: string[] = [path]) =>
      archiveIds(
        archiveReport(
          target,
          paths.map((path) => ({ path })),
          outer + "!/lib/",
          ["a.jar", "A.jar"],
        ),
      );
    const expected = ids(path);
    expect(expected).toHaveLength(2);
    const relative = target.replaceAll("\\", "/");
    expect(ids(relative, [relative])).toEqual(expected);
    for (const outer of [path, target]) {
      expect(ids(outer, [target, path])).toEqual(expected);
      expect(ids(outer, [path, target, path])).toEqual(expected);
    }
    expectSeparate(ids(path.replace("dist", "other/dist")), expected);
    expect(ids(target, [path, path])).toEqual(expected);
    expectSeparate(ids("app.war"), expected);
    expectSeparate(
      ids(target, [path, path.replace("dist", "other/dist")]),
      expected,
    );
    expectSeparate(ids(target, [path.replace("dist", "otherdist")]), expected);
  },
);

test.each([
  ["/checkout/", "dist/app.war"],
  ["c:/checkout/", "dist/app.war"],
  ["//host/share/checkout/", "dist/app.war"],
  ["/checkout/", "dist!/app.war"],
] as const)(
  "file aliases for %s%s preserve each archive member on save and reordered replay",
  async (root, path) => {
    const target = root + path;
    const scan = (locations: object[], outer = target) =>
      archiveReport(target, locations, outer + "!/lib/", ["A.jar", "a.jar"]);
    const absolute = [{ path: target }];
    const original = scan(absolute);
    const expected = archiveIds(original);
    expect(expected).toHaveLength(2);
    expect(
      archiveIds(scan([{ path }, ...absolute, { path: "./" + path }])),
    ).toEqual(expected);
    const aliases = scan([{ path }]);
    const resolved = root.replace("checkout", "cache") + "linked.war";
    const link = { path: resolved, accessPath: target };
    const copies = [link, { path: resolved }, ...absolute];
    expect(archiveIds(scan(copies))).toEqual(expected);
    expect(archiveIds(scan(copies.toReversed(), resolved))).toEqual(expected);
    expect(
      archiveIds(scan([{ ...link, fullPath: target }, { path: resolved }])),
    ).toEqual(expected);
    const conflicts = [
      link,
      { path: resolved, accessPath: root + "other.war" },
    ];
    expect(archiveIds(scan(conflicts))).not.toEqual(expected);
    expect(archiveIds(scan(conflicts.toReversed()))).toEqual(
      archiveIds(scan(conflicts)),
    );
    const competing = [link, { path: root + "other.war", accessPath: target }];
    expectSeparate(archiveIds(scan(competing)), expected);
    expect(archiveIds(scan(competing.toReversed()))).toEqual(
      archiveIds(scan(competing)),
    );
    expect(archiveIds(scan([{ path: resolved }]))).not.toEqual(expected);
    expect(
      archiveIds({
        ...aliases,
        matches: [...aliases.matches, ...original.matches],
      }),
    ).toEqual(expected);
    const relativeLink = scan([{ path: resolved, accessPath: path }]);
    for (const report of [
      aliases,
      relativeLink,
      scan([]),
      scan([link]),
      scan([{ path, accessPath: target }]),
      scan([{ path: "./" + path, accessPath: target }]),
      scan([{ path }, { path, accessPath: target }], path),
      scan(
        [
          { path, accessPath: target },
          { path, accessPath: path },
        ],
        path,
      ),
      scan(absolute, path),
    ])
      expect(archiveIds(report)).toEqual(expected);

    relativeLink.matches.reverse();
    const stored = await expectMemberReplay(original, relativeLink);
    for (const [i, record] of relativeLink.matches.entries()) {
      const row = stored.find((r) => r.sourceFindingId === expected[1 - i])!;
      expect(row.evidence.locations).toEqual([]);
      expect(row.evidence.source_data?.["match"]).toEqual(record);
    }

    const conflict = { path, accessPath: "/other/" + path };
    expect(archiveIds(scan([conflict]))).not.toEqual(expected);
    const disputed = [conflict, { path, accessPath: target }];
    expect(archiveIds(scan(disputed))).not.toEqual(expected);
    expect(archiveIds(scan(disputed.toReversed()))).toEqual(
      archiveIds(scan(disputed)),
    );
    expectSeparate(archiveIds(scan([{ path }, { path: "app.war" }])), expected);
    for (const outer of [
      "other/" + path,
      "dist/App.war",
      "other.war!/" + path,
      "\\dist\\app.war",
    ])
      expectSeparate(archiveIds(scan(absolute, outer)), expected);
    expectSeparate(
      archiveIds(scan([...absolute, { path: "/other/" + path }], path)),
      expected,
    );
  },
);

test.each([
  ["/checkout/dist/app.war", "/checkout/dist/app.war"],
  ["dist/app.war", "/checkout/dist/app.war"],
  ["dist!/app.war", "dist!/app.war"],
  ["dist!/app.war", "/checkout/dist!/app.war"],
  ["c:\\checkout\\app.war", "C:/checkout/app.war"],
  ["//host/share/dist!/app.war", "//HOST/SHARE/dist!/app.war"],
] as const)("full paths bind nested members of %s", (target, outer) => {
  const fullPath = outer + "!/lib/parent.jar";
  const linked = { path: "/cache/linked.war", fullPath };
  const ids = (...locations: object[]) =>
    archiveIds(
      archiveReport(target, locations, fullPath + "!/", ["a.jar", "A.jar"], {
        name: "parser",
      }),
    );
  const expected = ids({ path: outer, fullPath });
  expect(expected).toHaveLength(2);
  expect(ids(linked)).toEqual(expected);
  expect(ids({ path: linked.path }, linked, { path: outer })).toEqual(expected);
  const sibling = { path: linked.path, fullPath: outer + "!/sibling.jar" };
  expect(ids(sibling, linked)).toEqual(ids(linked, sibling));
  expect(ids(sibling, linked)).not.toEqual(expected);
  expect(ids({ ...linked, accessPath: "/elsewhere/other.war" })).not.toEqual(
    expected,
  );
  const competing = { path: "/cache/other.war", fullPath };
  expectSeparate(ids(competing, linked), expected);
  expect(ids(linked, competing)).toEqual(ids(competing, linked));
});

test("directory scans can locate a symlink via fullPath without exposing outside paths", () => {
  const path = "/cache/linked.war";
  const at = (fullPath: string, accessPath?: string) =>
    project(
      {
        locations: [{ path, fullPath, accessPath }],
        metadata: { virtualPath: fullPath + "!/inner.jar" },
      },
      "/checkout",
    );
  const full = "/checkout/dist/app.war!/lib/parent.jar";
  expect(at(full).source_finding_id).toBe(
    at(full, "/dist/app.war").source_finding_id,
  );
  expect(at(full).evidence.locations).toEqual([
    { path: "dist/app.war", line: null },
  ]);
  expect(at(full, "/other.war").evidence.locations).toEqual([
    { path: "other.war", line: null },
  ]);
  expect(at("/elsewhere/app.war!/lib/a.jar").evidence.locations).toEqual([]);
});

test("relative file targets bind absolute aliases only when access paths agree", () => {
  const target = "dist/app.war";
  const path = "/checkout/" + target;
  const locations = [{ path }, { path: target }];
  const id = (locations: object[], virtualPath?: string) =>
    normalizeGrypeFindings({
      source: { type: "file", target },
      matches: [
        match({ name: "parser", locations, metadata: { virtualPath } }),
      ],
    }).findings[0]!.source_finding_id;
  const plain = id([{ path: target }]);
  expect(id([{ path }])).toBe(plain);
  expect(id(locations)).toBe(plain);
  const member = "!/lib/nested.jar!/a.jar";
  const nested = id([{ path: target }], target + member);
  expect(nested).not.toBe(plain);
  const linked = { path: "/cache/other.war", accessPath: path };
  expect(id([linked, ...locations], path + member)).toBe(nested);
  expect(id([...locations, { fullPath: path + member }], target + member)).toBe(
    nested,
  );
  expect(id(locations, "/other/" + target + member)).not.toBe(nested);
  const conflict = [...locations, { path, accessPath: "/elsewhere/other.war" }];
  expect(id(conflict)).not.toBe(plain);
  expect(id(conflict.toReversed())).toBe(id(conflict));
  expect(id([{ path: "/other/../" + target }])).not.toBe(plain);
});

test("the relative file target can name a literal directory before a symlink's archive member", () => {
  const target = "dir!/app.war";
  const id = (path: string) =>
    normalizeGrypeFindings({
      source: { type: "file", target },
      matches: [
        match({
          name: "parser",
          locations: [{ path, accessPath: target + "!/a.jar" }],
        }),
      ],
    }).findings[0]!.source_finding_id;
  expect(id("/cache/other.war")).toBe(id(target));
});

test.each(["/checkout/", "C:/checkout/", "//host/share/checkout/", "C:/dir!/"])(
  "file scans normalize filesystem spellings under %s but preserve member names",
  (root) => {
    const target = root + "app.war";
    const redundant = root + ".//./app.war";
    const ids = (file: string, location: object, outer: string) =>
      archiveIds(
        archiveReport(file, [location], outer + "!/lib/", [
          "a.jar",
          "b.jar",
          "./a.jar",
          "/a.jar",
        ]),
      );
    const expected = ids(target, { path: target }, target);
    expect(expected).toHaveLength(4);
    expect(ids(redundant, { path: "app.war" }, target)).toEqual(expected);
    expect(
      ids(target, { path: redundant, fullPath: target }, redundant),
    ).toEqual(expected);
    expect(
      ids(target, { path: "symlink", accessPath: redundant }, target),
    ).toEqual(expected);
    expectSeparate(
      ids(target, { path: target }, root + "other/../app.war"),
      expected,
    );
  },
);

test.each(["C:/checkout", "//host/share/checkout"])(
  "Windows directory scans relativize absolute symlink access paths under %s",
  (root) => {
    const path = root.replace("checkout", "cache") + "/linked.war";
    const file = "/dist/app.war";
    const at = (accessPath: string, fullPath = path) =>
      project({ locations: [{ path, fullPath, accessPath }] }, root);
    const expected = at(file);
    expect(expected.evidence.locations).toEqual([
      { path: "dist/app.war", line: null },
    ]);
    for (const access of [
      root + file,
      (root + "/./dist//app.war").replaceAll("/", "\\"),
    ]) {
      expect(at(access).source_finding_id).toBe(expected.source_finding_id);
      expect(at(access).evidence.locations).toEqual(
        expected.evidence.locations,
      );
      const member = "!/lib//./a.jar";
      const metadata = { virtualPath: root + "/dist/./app.war" + member };
      expect(
        project({ locations: [{ path, accessPath: access }], metadata }, root)
          .source_finding_id,
      ).toBe(at(access + member).source_finding_id);
      expect(at(access + member).source_finding_id).toBe(
        at(file, path + member).source_finding_id,
      );
      expect(at(access + member).source_finding_id).not.toBe(
        at(file, path + "!/lib/a.jar").source_finding_id,
      );

      // Java metadata proves that a renamed symlink contains a repeated member.
      const fullPath = path + member;
      const locations = [
        { path, fullPath, accessPath: access + member + member },
      ];
      const nested = {
        virtualPath:
          fullPath.replace("C:", "c:").replace("//host/share", "//HOST/SHARE") +
          member,
      };
      expect(
        project({ locations, metadata: nested }, root).source_finding_id,
      ).toBe(at(file, fullPath + member).source_finding_id);
    }
    for (const outside of [root + "-other", root + "/.."])
      expect(at(outside + file).evidence.locations).toEqual([]);
  },
);

test.each([
  ["C:/checkout/app.war", "\\\\?\\c:\\checkout\\app.war"],
  [
    "//host/share/checkout/app.war",
    "\\\\?\\UNC\\HOST\\SHARE\\checkout\\app.war",
  ],
] as const)(
  "extended Windows names identify the same members of %s",
  async (target, extended) => {
    const scan = (path: string, outer: string = target) =>
      archiveReport(outer, [{ path }], outer + "!/lib/");
    const original = scan(target);
    const expected = archiveIds(original);
    expect(expected).toHaveLength(2);
    expect(archiveIds(scan(target, extended))).toEqual(expected);
    expectSeparate(
      archiveIds(scan(extended.replace("app.war", "App.war"))),
      expected,
    );
    await expectMemberReplay(original, scan(extended));
  },
);

async function expectMemberReplay(
  original: ReturnType<typeof archiveReport>,
  equivalent: ReturnType<typeof archiveReport>,
) {
  await using fixture = await local();
  await fixture.writeJson(original);
  const first = await fixture.prepare();
  expect(first.preview.excluded).toEqual([]);
  expect((await first.import()).counts.created).toBe(2);
  const saved = await fixture.read();
  expect(saved).toHaveLength(2);
  expect(new Set(saved.map((row) => row.sourceFindingId)).size).toBe(2);
  await fixture.writeJson(equivalent);
  const next = await fixture.prepare();
  expect((await next.import()).counts.updated).toBe(2);
  const stored = await fixture.read();
  expect(stored).toHaveLength(2);
  const replay = await fixture.prepareNormalized(next.preview);
  expect((await replay.import()).counts.unchanged).toBe(2);
  expect(await fixture.read()).toHaveLength(2);
  return stored;
}

test("a Windows archive preserves literal backslashes in its members", async () => {
  const path = "C:/checkout/app.war";
  const scan = (outer: string) =>
    archiveReport(path, [{ path }], outer + "!/lib/", ["a\\b.jar", "a/b.jar"]);
  await expectMemberReplay(scan(path), scan("\\\\?\\C:\\checkout\\app.war"));
});

test("case folding a UNC share preserves literal Java members on first save and replay", async () => {
  const path = "//host/İstanbul/app.war";
  const scan = (separator: string) =>
    archiveReport(path, [{ path }], path + separator + "lib/", [
      "a.jar",
      "./a.jar",
    ]);
  await expectMemberReplay(scan(":"), scan("!/"));
});

test.each(["dist!/app.war", "dir:foo!/app.war"])(
  "a shortened full path keeps %s outside the checkout",
  (name) => {
    const path = "/cache/" + name;
    const id = (outer: string) =>
      project(
        {
          type: "java-archive",
          locations: [{ path, fullPath: outer + "!/lib/a.jar" }],
        },
        "/checkout",
      ).source_finding_id;
    expect(id(name)).toBe(id(path));
    expect(id("/" + name)).toBe(id(path));
  },
);

test("a virtual path naming only the outer file preserves its known member", () => {
  const path = "app.war";
  const location = { path, fullPath: path + "!/lib/parser.jar" };
  expect(jar(location, path).source_finding_id).toBe(
    jar(location).source_finding_id,
  );
});

test("a colon in a non-Java checkout alias stays in the filename", () => {
  const path = "dist/package";
  const accessPath = "/dist/package:copy";
  expect(
    project({ type: "npm", locations: [{ path, accessPath }] }, "/checkout")
      .evidence.locations,
  ).toEqual([{ path: "dist/package:copy", line: null }]);
});

test("an unresolved virtual path distinguishes members without claiming a checkout path", async () => {
  await using fixture = await local();
  const competing = [{ path: "/one/app.war" }, { path: "/two/app.war" }];
  const matches = [competing, []].flatMap(
    (locations) =>
      archiveReport("app.war", locations, "app.war!/lib/", ["A.jar", "a.jar"])
        .matches,
  );
  await fixture.writeJson(report(...matches));
  const prepared = await fixture.prepare();
  expect((await prepared.import()).counts.created).toBe(4);
  const saved = await fixture.read();
  expect(saved).toHaveLength(4);
  for (const { evidence } of saved) expect(evidence.locations).toEqual([]);
  const replay = await fixture.prepareNormalized(prepared.preview);
  expect((await replay.import()).counts.unchanged).toBe(4);
  const data = prepared.preview.findings[0]!.evidence.source_data!;
  data["match"] = matches[1];
  await expect(fixture.prepareNormalized(prepared.preview)).rejects.toThrow(
    "same finding",
  );
});

const windowsArchives = [
  [
    "c:\\checkout\\app.war",
    "C:/checkout/app.war",
    ["D:/checkout/app.war", "C:/checkout/App.war"],
  ],
  [
    "//host/share/dir/app.war",
    "\\\\HOST\\SHARE\\dir\\app.war",
    [
      "//other/share/dir/app.war",
      "//host/other/dir/app.war",
      "//host/share/Dir/app.war",
      "//host/share/dir/App.war",
    ],
  ],
] as const;

test.each(windowsArchives)(
  "Windows file scans match the root of %s without folding member names",
  (path, equivalent, others) => {
    const ids = (outer: string) =>
      archiveIds(
        archiveReport(path, [{ path }], outer + "!/lib/", ["A.jar", "a.jar"], {
          ...first.artifact,
          type: "java-archive",
        }),
      );
    const expected = ids(path);
    expect(expected).toHaveLength(2);
    expect(ids(equivalent)).toEqual(expected);
    for (const other of others) expectSeparate(ids(other), expected);
  },
);

test.each(windowsArchives)(
  "replaying %s updates root spelling without duplicating the finding",
  async (original, equivalent, others) => {
    await using fixture = await local();
    const scan = (path: string) =>
      archiveReport(path, [{ path }], path + "!/lib/", ["Parser.jar"]);
    const before = scan(original);
    await fixture.writeJson(before);
    const saved = await createAndReplayFinding(fixture);
    expect(saved.evidence.source_data?.["match"]).toEqual(before.matches[0]);

    const after = scan(equivalent);
    await fixture.writeJson(after);
    const updated = await updateStoredFinding(fixture, saved);
    expect(updated.evidence.source_data?.["match"]).toEqual(after.matches[0]);
    for (const path of others)
      expect(archiveIds(scan(path))[0]).not.toBe(saved.sourceFindingId);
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
    ["dist!/a.jar.bak!/alias.war", path, "!/a.jar", "!/b.jar"],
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
  const outer = "dist!/a.jar!/alias.war";
  const chain = "!/a.jar!/b.jar";
  const accessPath = "/" + outer + chain;
  const locations = [{ path, accessPath, fullPath: path + "!/a.jar" }];
  const metadata = { virtualPath: path + chain };
  expect(
    project({ locations, metadata }, "/checkout").evidence.locations,
  ).toEqual([{ path: outer, line: null }]);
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

test("absolute and scan-relative access paths preserve the checkout file and its members", () => {
  const root = "/checkout";
  for (const path of ["package-lock.json", "checkout/package-lock.json"]) {
    const absolute = root + "/" + path;
    const expected = project({ locations: [{ path: absolute }] }, root);
    for (const location of [
      { path: absolute, accessPath: absolute },
      { path: absolute, accessPath: "/" + path },
      { path: absolute, fullPath: "/" + path },
      { path: "/cache/linked", fullPath: absolute, accessPath: absolute },
      { path: "/cache/linked", fullPath: absolute, accessPath: "/" + path },
      { path: "./" + path, accessPath: absolute },
    ]) {
      const row = project({ locations: [location] }, root);
      expect(row.source_finding_id).toBe(expected.source_finding_id);
      expect(row.evidence.locations).toEqual([{ path, line: null }]);
      expect(row.evidence.packages![0]!.manifest_path).toBe(path);
    }
  }
  const id = (accessPath: string) =>
    project({ locations: [{ path: "/checkout/app.war", accessPath }] }, root)
      .source_finding_id;
  expect(id("/checkout/app.war!/a.jar")).toBe(id("/app.war!/a.jar"));
  expect(id("/checkout/app.war!/a.jar")).not.toBe(
    id("/checkout/app.war!/b.jar"),
  );
});

test("an absolute symlink full path confirms the Unix checkout even with deeper access members", () => {
  const root = "/checkout";
  const path = "/cache/app.war";
  const fullPath = root + "/dist/app.war!/lib/parent.jar";
  const id = (accessPath: string) =>
    project({ locations: [{ path, fullPath, accessPath }] }, root)
      .source_finding_id;
  expect(id(fullPath + "!/a.jar")).toBe(
    id("/dist/app.war!/lib/parent.jar!/a.jar"),
  );
  expect(id(fullPath + "!/b.jar")).not.toBe(id(fullPath + "!/a.jar"));
  expect(id(root + "/other.war")).not.toBe(id("/other.war"));
});

test("rooted Java metadata confirms a Unix symlink access path without fullPath", () => {
  const path = "/cache/linked.war";
  const root = "/repo";
  const at = (accessPath: string, member: string) =>
    project(
      {
        locations: [{ path, accessPath }],
        metadata: { virtualPath: root + "/dist/app.war!/" + member },
      },
      root,
    );
  const one = at(root + "/dist/app.war", "one.jar");
  expect(one.evidence.locations).toEqual([
    { path: "dist/app.war", line: null },
  ]);
  expect(one.source_finding_id).toBe(
    at("/dist/app.war", "one.jar").source_finding_id,
  );
  expect(one.source_finding_id).not.toBe(
    at(root + "/dist/app.war", "two.jar").source_finding_id,
  );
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
    ["C:/İstanbul", "C:/İstanbul"],
    ["C:/İstanbul", "c:/i\u0307stanbul"],
    ["//host/share/i\u0307stanbul", "//HOST/SHARE/İstanbul"],
    ["\\\\Host\\Share\\Project", "//host/share/PROJECT"],
    ["//host/share/project", "\\\\HOST\\Share\\Project"],
  ] as const) {
    const at = (path: string) =>
      project({ locations: [bin, { path }] }, target);
    const row = at(root + accessPath);
    expect(row.source_finding_id).toBe(initial.source_finding_id);
    expect(row.evidence.packages![0]!.manifest_path).toBe(path);
    const sep = target.includes("\\") ? "\\" : "/";
    for (const suffix of [sep + ".", sep + sep]) {
      const spelling = target + suffix;
      for (const prefix of [root, spelling]) {
        const normalized = project(
          { locations: [bin, { path: prefix + accessPath }] },
          spelling,
        );
        expect(normalized.source_finding_id).toBe(row.source_finding_id);
        expect(normalized.evidence.locations).toEqual(row.evidence.locations);
        expect(normalized.evidence.packages![0]!.manifest_path).toBe(path);
      }
    }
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

test("Windows syntax applies to sibling locations only within the same artifact", () => {
  const path = "nested/package-lock.json";
  const lock = { path: path.replace("/", "\\") };
  for (const signal of [
    { path: "C:\\checkout\\bin\\parser" },
    { fullPath: "\\\\host\\share\\bin\\parser" },
    { accessPath: "C:/checkout/bin/parser" },
  ]) {
    const expected = project({ locations: [{ path }, signal] });
    for (const locations of [
      [signal, lock],
      [lock, signal],
    ]) {
      const row = project({ locations });
      expect(row.source_finding_id).toBe(expected.source_finding_id);
      expect(row.evidence.packages![0]!.manifest_path).toBe(path);
      expect(row.evidence.locations).toEqual([{ path, line: null }]);
      expect(project({ locations }, "/checkout").evidence.locations).toEqual(
        [],
      );
    }
    const rows = normalizeGrypeFindings({
      source: { type: "directory", target: "." },
      matches: [lock, signal].map((location) =>
        match({ ...first.artifact, locations: [location] }),
      ),
    }).findings;
    expect(rows[0]!.evidence.locations).toEqual([]);
  }
});

test("a Debian package keeps its architecture-specific identity across metadata and PURL formats", () => {
  const id = (fields: object) =>
    project({ name: "parser", type: "deb", language: "", purl: "", ...fields })
      .source_finding_id;
  const amd64 = id({ architecture: "amd64" });
  expect(id({ architecture: "i386" })).not.toBe(amd64);
  const metadata = { architecture: "amd64" };
  const purl = "pkg:deb/debian/parser@2?arch=all";
  expect(id({ metadata })).toBe(amd64);
  expect(id({ metadata, purl })).toBe(amd64);
  expect(id({ architecture: "i386", metadata, purl })).toBe(
    id({ architecture: "i386" }),
  );
  for (const purl of [
    "pkg:deb/debian/parser@2?arch=",
    "other:parser?arch=i386",
  ])
    expect(id({ purl })).toBe(id({}));
  expect(id({ type: "", purl: "pkg:deb/debian/parser@2?arch=amd64" })).toBe(
    amd64,
  );
});

test("known Java members retain literal colons when access or metadata uses legacy separators", () => {
  const path = "dist/app.war";
  const modern = path + "!/lib/a:b.jar";
  const legacy = path + ":lib/a:b.jar";
  const ids = ["one.jar", "two.jar"].map((child) => {
    const fullPath = modern + "!/" + child;
    const expected = jar({ path, fullPath }).source_finding_id;
    expect(
      jar(
        { path, fullPath: legacy, accessPath: legacy + ":" + child },
        fullPath,
      ).source_finding_id,
    ).toBe(expected);
    for (const [parent, longer] of [
      [modern, legacy + ":" + child],
      [modern, legacy + "!/" + child],
      [legacy, fullPath],
    ] as const) {
      expect(jar({ path, fullPath: parent }, longer).source_finding_id).toBe(
        expected,
      );
      expect(
        jar({ path, fullPath: parent, accessPath: longer }).source_finding_id,
      ).toBe(expected);
      expect(
        jar({ path, fullPath: parent, accessPath: parent }, longer)
          .source_finding_id,
      ).toBe(expected);
      expect(
        jar({ path: "/cache/alias", fullPath: parent, accessPath: longer })
          .source_finding_id,
      ).toBe(expected);
    }
    return expected;
  });
  expect(ids[0]).not.toBe(ids[1]);
  const parents = [modern, path + "!/lib/a!/b.jar"].map((fullPath) => ({
    path,
    fullPath,
  }));
  const id = (locations: object[], virtualPath?: string) =>
    project({ type: "java-archive", locations, metadata: { virtualPath } })
      .source_finding_id;
  const one = id(parents, legacy + ":one.jar");
  expect(one).not.toBe(id(parents, legacy + ":two.jar"));
  expect(id(parents.toReversed(), legacy + ":one.jar")).toBe(one);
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

function install(template: string, version: string, root = "") {
  const fullPath = root + template.replaceAll("{v}", version);
  const path = fullPath.split("!/")[0]!;
  const locations = [{ path, fullPath }];
  return match({ name: "parser", version, locations });
}

test("Windows file scans track upgrades without inventing checkout paths", () => {
  const scan = (target: string, root: string, version: string) => {
    const matches = [install("parser-{v}.jar", version, root)];
    const source = { type: "file", target };
    const [row] = normalizeGrypeFindings({ source, matches }).findings;
    expect(row!.evidence.locations).toEqual([]);
    return row!.source_finding_id;
  };
  expect(scan(".", "C:\\lib\\", "1")).toBe(scan(".", "C:/lib/", "2"));
  expect(scan("C:\\x", "lib\\", "1")).toBe(scan("C:/x", "lib/", "2"));
});

test("a drive or UNC access path identifies relative Windows filenames across upgrades", () => {
  const id = (root: string, sep: string, version: string) => {
    const path = "lib" + sep + "parser-" + version + ".jar";
    const locations = [{ path, accessPath: root + path }];
    const { findings } = normalizeGrypeFindings({
      source: { type: "file", target: path },
      matches: [match({ name: "parser", version, locations })],
    });
    return findings[0]!.source_finding_id;
  };
  for (const root of ["C:\\checkout\\", "\\\\host\\share\\checkout\\"]) {
    const expected = id(root.replaceAll("\\", "/"), "/", "1.0.0");
    expect(id(root, "\\", "1.0.0")).toBe(expected);
    expect(id(root, "\\", "1.0.1")).toBe(expected);
  }
});

test("a NUL in a literal path cannot impersonate a versioned installation", () => {
  const invalid = install("bin/parser\0", "1");
  expect(normalizeGrypeFindings(report(invalid)).excluded).toHaveLength(1);
});

const wheel = "dist/parser-{v}-py3-none-any.whl!/parser-{v}.dist-info/METADATA";
const upgrades = [
  "dist/Parser.{v}.nupkg!/lib/net8.0/Parser.dll",
  "bin/parser-{v}",
  "lib/parser-{v}.jar",
  "app.war!/WEB-INF/lib/parser-{v}.jar",
  "site-packages/parser-{v}.dist-info/METADATA",
  "parser-{v}-py3.8.egg-info/licenses/LICENSE",
  wheel,
  "bundle.zip!/" + wheel,
  "specifications/parser-{v}-aarch64-linux.gemspec",
];

test("versioned installations update in place and group only within one parent", async () => {
  await using fixture = await local();
  const before = upgrades.map((t) => install(t, "1.0.0"));
  const after = upgrades.map((t) => install(t, "1.0.1"));
  const save = async () => (await (await fixture.prepare()).import()).counts;
  await fixture.writeJson(report(...before));
  expect((await save()).created).toBe(upgrades.length);
  await fixture.writeJson(report(...after));
  expect((await save()).updated).toBe(upgrades.length);
  expect((await save()).unchanged).toBe(upgrades.length);

  for (const [i, template] of upgrades.entries()) {
    const a = before[i]!;
    const b = after[i]!;
    const other = install(template, "1.0.1", "other/");
    const { findings } = normalizeGrypeFindings(report(a, b, other));
    expect(findings).toHaveLength(2);
    const { packages, locations } = findings[0]!.evidence;
    expect(packages!.map((p) => p.installed_version)).toEqual([
      "1.0.0",
      "1.0.1",
    ]);
    const paths = [a, b].map((row) => row.artifact.locations[0]!.path);
    expect(locations!.map((p) => p.path)).toEqual([...new Set(paths)]);
  }
});

test("only an exact version in the package's own filename is ignored", () => {
  const id = (template: string, v = "1.0") =>
    normalizeGrypeFindings(report(install(template, v))).findings[0]!
      .source_finding_id;
  for (const template of [
    "parser-{v}.3.jar",
    "parser-{v}.3.dist-info/licenses/LICENSE",
    "other-{v}.dist-info/licenses/LICENSE",
    "other-{v}.jar",
    "parser-{v}/lib/parser.jar",
    "pkg/mod/example.net/parent@v{v}/go.mod",
    "parser.{v}.2.nupkg",
    "parser.{v}-rc.nupkg",
    "parser.{v}.dll",
  ])
    expect(id(template)).not.toBe(id(template, "1.1"));
  for (const other of ["Parser-{v}.jar", "parser.jar", "parser-2.0.jar"])
    expect(id("parser-{v}.jar")).not.toBe(id(other));
  expect(id("parser-{v}.jar!/a.jar")).not.toBe(id("parser-{v}.jar!/b.jar"));
  expect(id("parser-{v}.src/package-lock.json")).not.toBe(
    id("parser-{v}.src/yarn.lock"),
  );
});

test("npm lockfiles inside a same-named Python package stay distinct", () => {
  const matches = ["package-lock.json", "yarn.lock"].map((file) => {
    const { artifact } = install(
      "parser-{v}.dist-info/examples/" + file,
      "1.0",
    );
    return match({ ...artifact, purl: "pkg:npm/parser@1.0" });
  });
  expect(normalizeGrypeFindings(report(...matches)).findings).toHaveLength(2);
});

test("Python metadata can change distribution spelling and drop files across versions", () => {
  const python = (name: string, version: string, ...files: string[]) =>
    match({
      name,
      version,
      purl: `pkg:pypi/${name}@${version}`,
      locations: files.map((file) => ({
        path: `${name}-${version}.dist-info/${file}`,
      })),
    });
  const older = python("Flask_Cors", "3.0.8", "METADATA", "top_level.txt");
  const newer = python(
    "flask-cors",
    "3.0.9",
    "METADATA",
    "licenses/LICENSE",
    "licenses/flask-cors-3.0.9.txt",
  );
  const { findings } = normalizeGrypeFindings(report(older, newer));
  expect(findings).toHaveLength(1);
  expect(findings[0]!.evidence.locations).toHaveLength(5);
  expect(findings[0]!.evidence.packages!.map((p) => p.name)).toEqual([
    "Flask_Cors",
    "flask-cors",
  ]);
});

test("a Go module with an optional package URL keeps one package in the preview", () => {
  const pkg = { type: "go-module", name: "example.org/sdk", version: "1.0.0" };
  const { findings } = normalizeGrypeFindings(
    report(
      match(pkg),
      match({ ...pkg, purl: "pkg:golang/example.org/sdk@1.0.0" }),
    ),
  );
  expect(findings).toHaveLength(1);
  expect(findings[0]!.evidence.packages).toHaveLength(1);
});

test("native Python and NuGet IDs survive adding a package URL", () => {
  for (const [type, registry, path] of [
    ["python", "pypi", "lib/parser.egg-info/PKG-INFO"],
    ["dotnet", "nuget", "lib/Parser.dll"],
  ] as const) {
    const file = (path: string) => ({ path });
    const base = { type, name: "Parser", purl: "", locations: [file(path)] };
    const id = (fields: Partial<typeof base> = {}) =>
      project({ ...base, ...fields }).source_finding_id;
    const first = id();
    expect(id({ name: "parser" })).toBe(first);
    expect(id({ purl: `pkg:${registry}/parser@1.0.0` })).toBe(first);
    const other = file(path.replace("lib/", "Lib/"));
    expect(id({ locations: [other] })).not.toBe(first);
    if (type === "python") {
      base.locations.push(file("lib/parser.egg-info/requires.txt"));
      expect(id()).toBe(first);
    }
  }
});

test("a generic package URL keeps the native binary occurrence", () => {
  const artifact = {
    type: "binary",
    name: "java",
    version: "17",
    locations: [{ path: "bin/java" }],
  };
  const { findings } = normalizeGrypeFindings(
    report(
      match(artifact),
      match({ ...artifact, purl: "pkg:generic/java@17" }),
      match({ ...artifact, purl: "pkg:generic/vendor/java@17" }),
    ),
  );
  expect(findings).toHaveLength(1);
  expect(findings[0]!.evidence.packages).toHaveLength(1);
});
