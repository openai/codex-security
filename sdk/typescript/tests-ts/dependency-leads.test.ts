import { expect, test } from "bun:test";
import { mkdir, readdir, rm, symlink, writeFile } from "node:fs/promises";
import { dirname, join, posix } from "node:path";
import {
  matchDependencies,
  type InstalledPackage,
} from "../src/dependency-leads.js";
import {
  ownsSource,
  resolveDependencies,
  type DependencyResolution,
} from "../src/dependency-tools.js";
import { installedPackages } from "../src/installed-packages.js";
import { readJson, writeJson } from "./support/json.js";
import { osvArchive, toolServer } from "./support/lead-tools.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

test("matches active OSV advisories at every severity for affected releases only", async () => {
  const pin: InstalledPackage = {
    ecosystem: "Go",
    name: "example.org/codec",
    version: "v1.2.0",
    locations: ["vendor/modules.txt"],
  };
  const advisory = {
    id: "GO-2099-1234",
    aliases: ["CVE-2099-1234"],
    affected: [
      {
        package: pin,
        ecosystem_specific: {
          imports: [{ path: pin.name, symbols: ["Server.Decode"] }],
        },
        ranges: [
          {
            type: "SEMVER",
            events: [{ introduced: "1.0.0" }, { fixed: "2.0.0" }],
          },
        ],
      },
    ],
  };
  const { matches, alerts } = await matchDependencies(
    [pin, { ...pin, version: "v2.0.0" }],
    new AbortController().signal,
    async () =>
      osvArchive(
        advisory,
        { ...advisory, id: "withdrawn", withdrawn: "2024-01-01" },
        ...["MODERATE", "LOW", "UNRATED"].map((severity) => ({
          id: severity,
          database_specific: severity === "UNRATED" ? {} : { severity },
          affected: [{ package: pin, versions: [pin.version] }],
        })),
      ),
  );

  expect(matches).toEqual([pin]);
  const source = "vendor/example.org/codec/codec.go";
  const results = alerts(new Map([[pin, source]]));
  expect(results.map((r) => r.ruleId).sort()).toEqual([
    "CVE-2099-1234",
    "LOW",
    "MODERATE",
    "UNRATED",
  ]);
  expect(results[0]!.ruleId).toBe("CVE-2099-1234");
  expect(results[0]!.properties.advisories).toEqual([
    {
      ...advisory,
      affected: [
        {
          severity: "UNRATED",
          matches: [{ version: pin.version, source, locations: pin.locations }],
          symbols: ["Server.Decode"],
        },
      ],
    },
  ]);
});

test("an explicit OSV match wins even when Maven range comparisons are inconclusive", async () => {
  const pkg = { ecosystem: "Maven", name: "org.example:codec" } as const;
  const pins = ["15.10.12", "15.10.13", "15.10.14"].map((version) => ({
    ...pkg,
    version,
    locations: [`vendor/codec-${version}.pom`],
  }));
  const { matches, inconclusive, inconclusiveExample } =
    await matchDependencies(pins, new AbortController().signal, async () =>
      osvArchive({
        id: "GHSA-example",
        affected: [
          {
            package: pkg,
            versions: ["15.10.12"],
            ranges: [
              {
                type: "ECOSYSTEM",
                events: [{ introduced: "1.9M1" }, { fixed: "15.10.14" }],
              },
            ],
          },
        ],
      }),
    );
  expect(matches).toEqual([pins[0]!]);
  expect(inconclusive).toBe(2);
  expect(inconclusiveExample).toContain("org.example:codec@15.10.13");
  expect(inconclusiveExample).toContain("1.9M1");
});

test("groups aliases only for the same resolved versions", async () => {
  const old: InstalledPackage = {
    ecosystem: "PyPI",
    name: "Test_Dep",
    version: "1.0",
    locations: ["site/test_dep-1.0.dist-info/METADATA"],
  };
  const next = {
    ...old,
    version: "2.0",
    locations: ["site/test_dep-2.0.dist-info/METADATA"],
  };
  const advisory = (id: string, versions: string[]) => ({
    id,
    aliases: ["CVE-2099-1234"],
    database_specific: { severity: "HIGH" },
    affected: [{ package: { ecosystem: "PyPI", name: "test-dep" }, versions }],
  });
  const records = [
    { ...advisory("PYSEC-1", ["1.0", "2.0"]), aliases: ["GHSA-1"] },
    { ...advisory("GHSA-1", ["1.0"]), summary: "Requires legacy mode" },
    advisory("PYSEC-2", ["2.0"]),
  ];
  const match = (input: typeof records) =>
    matchDependencies([old, next], new AbortController().signal, async () =>
      osvArchive(...input),
    );
  const { matches, alerts } = await match(records);

  expect(matches).toEqual([old, next]);
  const sources = new Map([[old, "vendor/test_dep/main.py"]]);
  const resolved = alerts(sources);
  expect(resolved).toHaveLength(1);
  expect(resolved[0]!.ruleId).toBe("CVE-2099-1234");
  expect((await match(records.toReversed())).alerts(sources)).toEqual(resolved);
  expect(resolved[0]!.properties).toMatchObject({
    package: "PyPI:test-dep",
    advisories: [
      { id: "GHSA-1", summary: "Requires legacy mode" },
      { id: "PYSEC-1" },
    ],
  });
  sources.set(next, "vendor/v2/test_dep/main.py");
  const versions = alerts(sources).map((alert) => alert.versions);
  expect(versions.sort()).toEqual([["1.0"], ["1.0", "2.0"], ["2.0"]]);
});

test("matches only installed copies and preserves every location for source review", async () => {
  await using tmp = await scopedTemporaryDirectory("codex-security-pins-");
  const scanDir = join(tmp.path, "work");
  const repository = join(tmp.path, "repo");
  await mkdir(scanDir);
  await mkdir(repository);
  const name = "codec";
  const metadata = "node_modules/codec/package.json";
  const nested = ".hidden/node_modules/tool/" + metadata;
  const second = "frontend/" + metadata;
  const install = async (path: string, version: string) => {
    const location = join(repository, path);
    await mkdir(dirname(location), { recursive: true });
    await writeJson(location, { name, version });
  };
  await install(metadata, "2.0.0");
  await install("broken/" + metadata, "1.0.0");
  await writeFile(join(repository, "broken", metadata), "{");
  await install(nested, "1.0.0");
  await install(second, "1.0.0");
  await writeFile(
    join(repository, second),
    "\uFEFF" + JSON.stringify({ name, version: "1.0.0" }),
  );
  await install("ignored/" + metadata, "1.0.1");
  await install("../outside/" + metadata, "1.0.2");
  await symlink(
    join(tmp.path, "outside"),
    join(repository, "linked"),
    "junction",
  );
  await writeJson(join(repository, "package-lock.json"), {
    packages: { "node_modules/codec": { name, version: "1.0.3" } },
  });
  let source = posix.dirname(nested) + "/index.js";
  await writeFile(join(repository, source), "module.exports = {}");
  const requests: string[] = [];
  const options: DependencyResolution = {
    scanDir,
    repository,
    scope: "repository",
    excludePaths: ["ignored"],
    signal: new AbortController().signal,
    onSources() {},
    async request(url) {
      requests.push(url);
      return osvArchive({
        id: "GHSA-test",
        database_specific: { severity: "HIGH" },
        affected: [
          {
            package: { ecosystem: "npm", name },
            versions: ["1.0.0", "1.0.1", "1.0.2", "1.0.3"],
          },
        ],
      });
    },
    async run(_, overrides) {
      const file = join(scanDir, (await readdir(scanDir))[0]!, "matches.json");
      const rows =
        await readJson<(InstalledPackage & { source: string | null })[]>(file);
      expect(rows).toEqual([
        {
          ecosystem: "npm",
          name,
          version: "1.0.0",
          locations: expect.arrayContaining([nested, second]),
          source: null,
        },
      ]);
      await writeJson(file, [{ ...rows[0], locations: ["invented"], source }]);
      expect(await toolServer(overrides)!("check_sources")).toBe(true);
    },
  };
  const result = await resolveDependencies({
    ...options,
    onSources(counts) {
      expect(counts).toEqual({ installed: 2, matched: 1, resolved: 1 });
    },
  });
  expect(requests).toEqual([
    "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip",
  ]);
  expect(result[0]?.properties.advisories).toMatchObject([
    {
      affected: [
        {
          matches: [
            {
              version: "1.0.0",
              source,
              locations: expect.arrayContaining([nested, second]),
            },
          ],
        },
      ],
    },
  ]);

  await writeFile(join(repository, source), Buffer.from([0xff, 0xfe, 0xff]));
  await expect(resolveDependencies(options)).rejects.toThrow("npm:codec@1.0.0");
  // A readable implementation from the fixed top-level copy is not evidence
  // for the vulnerable nested copy.
  source = "node_modules/codec/index.js";
  await writeFile(join(repository, source), "module.exports = {}");
  await expect(resolveDependencies(options)).rejects.toThrow("npm:codec@1.0.0");
});

test("ties implementations to installed releases across vendor trees", async () => {
  await using tmp = await scopedTemporaryDirectory("source-ownership-");
  const repository = tmp.path;
  const add = async (name: string, contents: string) => {
    const path = join(repository, name);
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, contents);
  };
  for (const [copy, v] of [
    ["old", "1.0.0"],
    ["fixed", "2.0.0"],
  ] as const) {
    const dist = copy + "/site/codec-" + v + ".dist-info/";
    await add(dist + "METADATA", "Name: codec\nVersion: " + v);
    await add(dist + "RECORD", '"shared/lib,codec.py",,\n');
    await add(
      "mixed/codec-" + v + ".dist-info/METADATA",
      "Name: codec\nVersion: " + v,
    );
    await add(
      copy + "/vendor/codec/Cargo.toml",
      '[package]\nname = "codec"\nversion = "' + v + '"',
    );
    await add(
      copy + "/vendor/modules.txt",
      "# demo.test/mod v1.0.0 => demo.test/fork v" +
        v +
        "\ndemo.test/mod/sub\n",
    );
  }
  const packages = await installedPackages({
    repository,
    excludePaths: [],
    signal: new AbortController().signal,
  });
  expect(packages).toHaveLength(6);
  for (const [ecosystem, file] of [
    ["Go", "vendor/demo.test/mod/sub/lib.go"],
    ["PyPI", "site/shared/lib,codec.py"],
    ["crates.io", "vendor/codec/src/lib.rs"],
  ]) {
    const pin = packages.find(
      (pkg) => pkg.ecosystem === ecosystem && pkg.version.endsWith("1.0.0"),
    )!;
    expect(await ownsSource(pin, "old/" + file, repository)).toBe(true);
    expect(await ownsSource(pin, "fixed/" + file, repository)).toBe(false);
    expect(await ownsSource(pin, "mixed/codec/lib.py", repository)).toBe(false);
    expect(
      await ownsSource(pin, "old/site/codec/unlisted.py", repository),
    ).toBe(false);
  }
});

test.skipIf(process.platform !== "linux")(
  "an invalid UTF-8 directory cannot redirect inventory through a symlink",
  async () => {
    await using tmp = await scopedTemporaryDirectory("codex-security-pins-");
    const metadata = "node_modules/codec/package.json";
    const pin = { name: "codec", version: "1.0.0" };
    for (const directory of ["excluded", "real-\uFFFD"]) {
      const path = join(tmp.path, directory, metadata);
      await mkdir(dirname(path), { recursive: true });
      await writeJson(path, pin);
    }
    await symlink("excluded", join(tmp.path, "alias-\uFFFD"));
    const raw = Buffer.concat([
      Buffer.from(join(tmp.path, "alias-")),
      Buffer.from([0xff]),
    ]);
    await mkdir(raw);
    try {
      const packages = await installedPackages({
        repository: tmp.path,
        excludePaths: ["excluded"],
        signal: new AbortController().signal,
      });
      expect(packages).toEqual([
        { ecosystem: "npm", ...pin, locations: ["real-\uFFFD/" + metadata] },
      ]);
    } finally {
      await rm(raw, { recursive: true });
    }
  },
);

test("a lockfile without local packages costs no OSV request or model turn", async () => {
  await using tmp = await scopedTemporaryDirectory("codex-security-lock-");
  await writeJson(join(tmp.path, "package-lock.json"), {
    packages: { "node_modules/codec": { version: "1.0.0" } },
  });
  const unexpected = async (): Promise<never> => {
    throw new Error("Unexpected request");
  };
  const alerts = await resolveDependencies({
    scanDir: tmp.path,
    repository: tmp.path,
    scope: "repository",
    excludePaths: [],
    signal: new AbortController().signal,
    onSources(counts) {
      expect(counts).toEqual({ installed: 0, matched: 0, resolved: 0 });
    },
    request: unexpected,
    run: unexpected,
  });
  expect(alerts).toEqual([]);
});
