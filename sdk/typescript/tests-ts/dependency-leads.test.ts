import { expect, mock, test } from "bun:test";
import { zipSync } from "fflate";
import {
  mkdir,
  readFile,
  readdir,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { dirname, join, posix } from "node:path";
import {
  matchDependencies,
  type LeadRequest,
} from "../src/dependency-leads.js";
import type { InstalledPackage } from "../src/validation/package.js";
import {
  ownsSource,
  readSource,
  resolveDependencies,
  type DependencyResolution,
} from "../src/dependency-tools.js";
import { prepareDependencyReview } from "../src/native-dependency-review.js";
import { installedPackages } from "../src/installed-packages.js";
import { affectedByFrozenVersion } from "../src/validation/advisory.js";
import { readJson, writeJson } from "./support/json.js";
import { osvArchive, toolServer } from "./support/lead-tools.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

async function writeFixture(root: string, path: string, text: string) {
  const file = join(root, path);
  await mkdir(dirname(file), { recursive: true });
  await writeFile(file, text);
}

test("matches active OSV advisories at every severity for affected releases only", async () => {
  const pin: InstalledPackage = {
    ecosystem: "Go",
    name: "example.org/codec",
    version: "v1.2.0",
    locations: ["vendor/modules.txt"],
  };
  const severities = ["HIGH", "LOW", "MODERATE", "UNRATED"];
  const advisory = {
    id: "GO-2099-1234",
    aliases: ["CVE-2099-1234"],
    affected: [
      {
        package: pin,
        database_specific: { severity: "critical" },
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
  const { matches, alerts, advisories } = await matchDependencies(
    [pin, { ...pin, version: "v2.0.0" }],
    new AbortController().signal,
    async (_, { headers }) => {
      expect(new Headers(headers).has("range")).toBe(false);
      return osvArchive(
        { ...advisory, database_specific: { severity: "LOW" } },
        { ...advisory, id: "withdrawn", withdrawn: "2024-01-01" },
        ...severities.map((severity) => ({
          id: severity,
          database_specific: severity === "UNRATED" ? {} : { severity },
          affected: [{ package: pin, versions: [pin.version] }],
        })),
      );
    },
  );

  expect(matches).toEqual([pin]);
  expect(advisories.map(({ record }) => record.id).sort()).toEqual([
    advisory.id,
    ...severities,
  ]);
  for (const { record, entries } of advisories) {
    expect(entries.flatMap((entry) => entry.pins)).toEqual([pin]);
    expect(entries[0]?.severity).toBe(
      record.id === advisory.id ? "CRITICAL" : record.id,
    );
  }
  const source = "vendor/example.org/codec/codec.go";
  const results = alerts(new Map([[pin, source]]));
  expect(results.map((r) => r.ruleId).sort()).toEqual([
    "CVE-2099-1234",
    ...severities,
  ]);
  expect(results[0]!.properties.advisories).toEqual([
    {
      ...advisory,
      affected: [
        {
          severity: "CRITICAL",
          matches: [{ version: pin.version, source, locations: pin.locations }],
          symbols: ["Server.Decode"],
        },
      ],
    },
  ]);
});

test("matches declared PyPI releases in advisories with both Git and release ranges", async () => {
  const pkg = { ecosystem: "PyPI", name: "example" } as const;
  const git = {
    type: "GIT",
    repo: "https://example.invalid/repo",
    events: [{ introduced: "0" }, { fixed: "a".repeat(40) }],
  };
  const release = {
    type: "ECOSYSTEM",
    events: [{ introduced: "1" }, { fixed: "2" }],
  };
  const pins = ["1", "2", "3", "2+private"].map((version) => ({
    ...pkg,
    version,
    locations: [version],
  }));
  const mixed = { package: pkg, versions: ["3"], ranges: [git, release] };
  for (const [entry, matches, inconclusive] of [
    [mixed, [pins[0], pins[2]], 1],
    [{ ...mixed, versions: ["3", "0.1-git"] }, [pins[0], pins[2]], 1],
    [{ ...mixed, versions: [] }, [pins[0]], 3],
    [{ ...mixed, versions: ["unparseable"] }, [pins[0]], 3],
    [{ ...mixed, versions: ["trunk"], ranges: [release] }, [pins[0]], 3],
    [{ ...mixed, ranges: [git] }, [pins[2]], 3],
  ] as const) {
    const result = await matchDependencies(
      pins,
      new AbortController().signal,
      async () => osvArchive({ id: "EXAMPLE", affected: [entry] }),
    );
    expect(result).toMatchObject({ matches, inconclusive });
  }
  // A source verdict still requires evaluating the Git range.
  const frozen = [
    { id: "EXAMPLE", url: "https://example.invalid", affected: [mixed] },
  ];
  expect(affectedByFrozenVersion(pkg, "2", frozen)).toBeUndefined();
});

test("an explicit OSV match wins even when Maven range comparisons are inconclusive", async () => {
  const pkg = { ecosystem: "Maven", name: "org.example:codec" } as const;
  const pins = ["15.10.12", "15.10.13", "15.10.14"].map((version) => ({
    ...pkg,
    version,
    locations: [`vendor/codec-${version}.pom`],
  }));
  const explicit = { package: pkg, versions: ["15.10.12"] };
  const unknown = {
    package: pkg,
    ranges: [
      {
        type: "ECOSYSTEM",
        events: [{ introduced: "r9-vendor-2" }, { fixed: "15.10.14" }],
      },
    ],
  };
  for (const affected of [
    [{ ...explicit, ...unknown }],
    [explicit, unknown],
    [unknown, explicit],
  ]) {
    const gaps: string[] = [];
    const { matches, inconclusive, inconclusiveExample } =
      await matchDependencies(
        pins,
        new AbortController().signal,
        async () => osvArchive({ id: "GHSA-example", affected }),
        (gap) => gaps.push(gap.version),
      );
    expect(matches).toEqual([pins[0]!]);
    expect(gaps).toEqual(["15.10.13", "15.10.14"]);
    expect(inconclusive).toBe(2);
    expect(inconclusiveExample).toContain("org.example:codec@15.10.13");
    expect(inconclusiveExample).toContain("r9-vendor-2");
  }
});

test("matches a crate whose advisory uses another spelling of its name", async () => {
  const pin: InstalledPackage = {
    ecosystem: "crates.io",
    name: "Sample-codec",
    version: "0.12.0",
    locations: [],
    lockfiles: ["Cargo.lock"],
  };
  const alias = {
    ...pin,
    name: "sample_codec",
    locations: ["vendor/Cargo.toml"],
    lockfiles: [],
  };
  const fixed = { ...pin, name: "sample-codec", version: "0.12.1" };
  const { matches, versionAlerts } = await matchDependencies(
    [fixed, pin, alias, { ...pin, name: "sample-codec-core" }],
    new AbortController().signal,
    async () =>
      osvArchive({
        id: "GHSA-1",
        affected: [
          {
            package: { ecosystem: "crates.io", name: "sample_codec" },
            versions: [pin.version],
          },
        ],
      }),
  );
  expect(matches).toEqual([pin, alias]);
  expect(versionAlerts()).toMatchObject([
    { copies: [pin], properties: { package: "crates.io:Sample-codec" } },
    { copies: [alias], properties: { package: "crates.io:sample_codec" } },
  ]);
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

test("reports all 18 Nx releases under CVE-2025-10894 after the GHSA was withdrawn", async () => {
  const cve = "CVE-2025-10894";
  const ghsa = "GHSA-cxm3-wv7p-598c";
  const both = ["20.9.0", "21.5.0"];
  const releases = [
    ["MAL-2025-41436", "@nx/devkit", both],
    ["MAL-2025-41437", "@nx/enterprise-cloud", ["3.2.0"]],
    ["MAL-2025-41438", "@nx/eslint", ["21.5.0"]],
    ["MAL-2025-41439", "@nx/js", both],
    ["MAL-2025-41441", "@nx/node", both],
    ["MAL-2025-41442", "@nx/workspace", both],
    [
      "MAL-2025-41443",
      "nx",
      [
        ...[9, 10, 11, 12].map((minor) => `20.${minor}.0`),
        ...[5, 6, 7, 8].map((minor) => `21.${minor}.0`),
      ],
    ],
  ] as const;
  const ids = [cve, ghsa, ...releases.map(([id]) => id)];
  const records = releases.map(([id, name, versions]) => ({
    id,
    aliases: ids.filter((alias) => alias !== id),
    affected: [{ package: { ecosystem: "npm", name }, versions }],
  }));
  const withdrawn = {
    id: ghsa,
    aliases: [cve],
    withdrawn: "2026-07-28T00:00:00Z",
    affected: records.flatMap((record) => record.affected),
  };
  // Even an adjacent MAL ID with the CVE alias is outside the exception.
  const adjacent = { ...records[0], id: "MAL-2025-41440" };
  const pins = releases.flatMap(([, name, versions]) =>
    [...versions, "21.5.1"].map((version) => ({
      ecosystem: "npm" as const,
      name,
      version,
      locations: [],
    })),
  );
  const { matches, versionAlerts } = await matchDependencies(
    pins,
    new AbortController().signal,
    async () => osvArchive(...records, withdrawn, adjacent),
  );
  expect(matches).toHaveLength(18);
  expect(versionAlerts()).toMatchObject(
    releases.map(([id, name, versions]) => ({
      ruleId: cve,
      versions: [...versions].sort(),
      properties: { package: "npm:" + name, advisories: [{ id }] },
    })),
  );
});

// Archives with more than 65,535 records, such as npm's, end with ZIP64 records.
function zip64(archive: Buffer) {
  const end = archive.length - 22;
  const records = Buffer.alloc(76);
  records.write("PK\x06\x06");
  records.writeUInt32LE(archive.readUInt16LE(end + 10), 32);
  records.writeUInt32LE(archive.readUInt32LE(end + 16), 48);
  records.write("PK\x06\x07", 56);
  records.writeUInt32LE(end, 64);
  const last = archive.subarray(end).fill(0xff, 8, 20);
  return Buffer.concat([archive.subarray(0, end), records, last]);
}

test.each([
  ["skips malware records when it downloads an OSV archive", "regular"],
  ["skips malware records when it downloads a ZIP64 OSV archive", "ZIP64"],
  [
    "downloads the missing ZIP64 directory before both advisory runs",
    "large directory",
  ],
  ["reads the whole OSV archive if it is replaced midway", "replaced"],
  ["reads the whole OSV archive if a smaller one replaces it", "smaller"],
  ["reads the whole OSV archive if a proxy ignores a later range", "ignored"],
  ["reads the whole OSV archive if a later range starts elsewhere", "shifted"],
  ["reads the whole OSV archive if a later range is cut off", "cut off"],
  ["reads the whole OSV archive if a proxy rejects ranges", "rejected"],
  ["reads the whole OSV archive for an unordered directory", "unordered"],
  ["does not combine ranges with no ETag", "untagged"],
  ["does not combine ranges with a weak ETag", "weak"],
])("%s", async (_, kind) => {
  const name = "codec";
  const nx = "MAL-2025-41436";
  const build = (...ids: string[]) => {
    const files = ids.map((entry) => {
      const id = entry === "MAL-2025-41438" ? "MAL-other" : entry;
      const affected = [
        { package: { ecosystem: "npm", name }, versions: ["1.0.0"] },
      ];
      // Only MAL-large leaves a gap worth another request.
      const size = id === "MAL-large" ? 2_000_000 : 0;
      const aliases = id === "MAL-2025-41437" ? [] : ["CVE-2025-10894"];
      const record = JSON.stringify({ id, aliases, affected }).padEnd(size);
      return [entry + ".json", Buffer.from(record)];
    });
    return Buffer.from(zipSync(Object.fromEntries(files), { level: 0 }));
  };
  // Require the listed ID and CVE alias even if the filename matches.
  const invalid = ["MAL-small", "MAL-2025-41437", "MAL-2025-41438"];
  const ids = ["GHSA-1", ...invalid, nx, "MAL-large"];
  if (kind === "large directory") {
    // Each directory entry adds a 46-byte header and the file name.
    for (let i = 0; i < 1200; i++) ids.push(`MAL-${i}`);
  }
  let archive = build(...ids, "PYSEC-1");
  if (kind === "ZIP64" || kind === "large directory") archive = zip64(archive);
  if (kind === "unordered") {
    // Exchange the first two directory entries without moving their data.
    const start = archive.readUInt32LE(archive.length - 6);
    const second = start + 46 + "GHSA-1.json".length;
    const third = second + 46 + "MAL-small.json".length;
    Buffer.concat([
      archive.subarray(second, third),
      archive.subarray(start, second),
    ]).copy(archive, start);
  }
  if (kind === "smaller") archive = build("GHSA-1", nx, "PYSEC-1");
  const replaced = kind === "replaced" || kind === "smaller";
  const earlier = replaced ? build(...ids, "PYSEC-0") : archive;
  const sent: number[] = [];
  const request: LeadRequest = async (_, { headers }) => {
    const turn = sent.length;
    const current = turn === 0 ? earlier : archive;
    const etag = current === archive ? '"new"' : '"old"';
    const range = new Headers(headers).get("range");
    if (!range || (kind === "ignored" && turn === 1)) {
      sent.push(current.length);
      return new Response(current, { headers: { etag } });
    }
    const [, from, to] = /^bytes=(\d*)-(\d+)$/.exec(range)!;
    const shift = kind === "shifted" && turn === 1 ? 10 : 0;
    const start = (from ? Number(from) : current.length - Number(to)) + shift;
    const end = (from ? Number(to) + 1 : current.length) + shift;
    sent.push(end - start);
    if (kind === "rejected" || start >= current.length)
      return new Response(null, { status: 416 });
    const missing = kind === "cut off" && turn === 1 ? 100 : 0;
    return new Response(current.subarray(start, end - missing), {
      status: 206,
      headers: {
        ...(kind !== "untagged" && {
          etag: kind === "weak" ? "W/" + etag : etag,
        }),
        "content-range": `bytes ${start}-${end - 1}/${current.length}`,
      },
    });
  };
  const { advisories } = await matchDependencies(
    [{ ecosystem: "npm", name, version: "1.0.0", locations: [] }],
    new AbortController().signal,
    request,
  );
  expect(advisories.map((row) => row.record.id)).toEqual([
    "GHSA-1",
    nx,
    "PYSEC-1",
  ]);
  if (kind === "regular" || kind === "ZIP64") {
    // The suffix already includes the directory and the last advisory.
    expect(sent).toHaveLength(2);
    expect(sent[0]! + sent[1]!).toBeLessThan(70_000);
  } else if (kind === "large directory") {
    // Suffix, remaining directory, then one request on each side of MAL-large.
    expect(sent).toHaveLength(4);
    expect(sent.reduce((sum, size) => sum + size, 0)).toBeLessThan(80_000);
  } else expect(sent.at(-1)).toBe(archive.length);
  if (["untagged", "weak", "ignored"].includes(kind))
    expect(sent).toHaveLength(2);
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
  const install = (path: string, version: string) =>
    writeFixture(repository, path, JSON.stringify({ name, version }));
  await install(metadata, "2.0.0");
  await writeFixture(repository, "broken/" + metadata, "{");
  await install(nested, "1.0.0");
  await writeFixture(
    repository,
    second,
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
    packages: { "node_modules/codec": { name, version: "v1.0.0" } },
  });
  let source = posix.dirname(nested) + "/index.js";
  await writeFile(join(repository, source), "module.exports = {}");
  const requests: string[] = [];
  const onSources = mock<DependencyResolution["onSources"]>();
  const options: DependencyResolution = {
    scanDir,
    repository,
    scope: "repository",
    excludePaths: ["ignored"],
    signal: new AbortController().signal,
    onSources,
    async request(url) {
      requests.push(url);
      return osvArchive({
        id: "GHSA-test",
        database_specific: { severity: "HIGH" },
        affected: [
          {
            package: { ecosystem: "npm", name },
            versions: ["1.0.0", "1.0.1", "1.0.2"],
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
      await toolServer(overrides)!("check_sources");
    },
  };
  const result = await resolveDependencies(options);
  expect(onSources).toHaveBeenCalledWith({
    installed: 2,
    matched: 1,
    resolved: 1,
  });
  expect(requests).toEqual([
    "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip",
  ]);
  expect(result[0]?.copies).toMatchObject([
    {
      version: "1.0.0",
      source,
      locations: expect.arrayContaining([nested, second]),
      lockfiles: ["package-lock.json"],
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

test("keeps duplicate installations in stable order across directory and metadata reads", async () => {
  await using tmp = await scopedTemporaryDirectory("inventory-");
  const manifest = "node_modules/codec/package.json";
  const pin = { name: "codec", version: "1.0.0" };
  const nested = "z/node_modules/codec";
  const copies = ["z", nested, "ab", "a/sub", "a", "9", "8", "7", "6", "5"];
  for (const dir of [...copies, "ignored", "also-ignored"])
    await writeFixture(tmp.path, join(dir, manifest), JSON.stringify(pin));

  const inventory = await installedPackages({
    repository: tmp.path,
    excludePaths: ["ignored", "also-ignored/" + manifest],
    signal: new AbortController().signal,
  });
  expect(inventory).toEqual([
    {
      ecosystem: "npm",
      ...pin,
      locations: copies.map((dir) => dir + "/" + manifest),
    },
  ]);
});

test("warns once about unsupported lockfiles that belong to the checkout", async () => {
  await using tmp = await scopedTemporaryDirectory("unsupported-lockfiles-");
  for (const path of [
    "api/poetry.lock",
    "excluded/Gemfile.lock",
    "node_modules/codec/yarn.lock",
    "web/yarn.lock",
  ])
    await writeFixture(tmp.path, path, "");
  const warnings: string[] = [];
  const options = {
    repository: tmp.path,
    excludePaths: ["excluded"],
    signal: new AbortController().signal,
    warn: (message: string) => void warnings.push(message),
  };
  expect(await installedPackages(options)).toEqual([]);
  expect(warnings).toEqual([
    expect.stringContaining("api/poetry.lock, web/yarn.lock"),
  ]);

  // External directories supply source, never additional versions.
  await installedPackages({ ...options, external: true });
  expect(warnings).toHaveLength(1);
  // Strict mode allows a checkout with no identified versions.
  const { warn: _, ...strict } = options;
  expect(await installedPackages(strict)).toEqual([]);
});

test("resolves an installed wheel from its own file list before delegating", async () => {
  await using tmp = await scopedTemporaryDirectory("codex-security-wheel-");
  const repository = join(tmp.path, "repo");
  const scanDir = join(tmp.path, "work");
  await mkdir(scanDir);
  const dist = ".venv/lib/test_dep-1.0.dist-info/";
  const source = ".venv/lib/test_dep/__init__.py";
  await writeFixture(
    repository,
    dist + "METADATA",
    "Name: Test-Dep\nVersion: 1.0",
  );
  await writeFixture(repository, dist + "RECORD", "test_dep/__init__.py,,\n");
  await writeFixture(repository, dist + "WHEEL", "Root-Is-Purelib: true\n");
  await writeFixture(repository, source, "def decode(): pass");
  const options: DependencyResolution = {
    repository,
    scanDir,
    scope: ".",
    excludePaths: [],
    signal: new AbortController().signal,
    onSources() {},
    async request() {
      return osvArchive({
        id: "PYSEC-2099-1",
        affected: [
          {
            package: { ecosystem: "PyPI", name: "test-dep" },
            versions: ["1.0"],
          },
        ],
      });
    },
    async run() {
      throw new Error("needs resolver");
    },
  };
  const alerts = await resolveDependencies(options);
  expect(alerts[0]?.copies[0]?.source).toBe(source);
  await writeFixture(repository, dist + "RECORD", "other.py,,\n");
  await expect(resolveDependencies(options)).rejects.toThrow("needs resolver");
  await writeFixture(repository, dist + "RECORD", "test_dep/__init__.py,,\n");
  await writeFixture(repository, dist + "WHEEL", "Root-Is-Purelib: false\n");
  await writeFixture(repository, source, "from ._native import *");
  await expect(resolveDependencies(options)).rejects.toThrow("needs resolver");
});

const gitOrigin = {
  url: "https://example.org/codec.git",
  vcs_info: { vcs: "git", commit_id: "abc123" },
};

function pythonInventory(repository: string) {
  const options = {
    repository,
    excludePaths: [],
    signal: new AbortController().signal,
  };
  async function install(site: string, origin?: object, version = "1.0") {
    const dir = `${site}/codec-${version}.dist-info`;
    await writeFixture(
      repository,
      dir + "/METADATA",
      `Name: codec\nVersion: ${version}`,
    );
    if (origin !== undefined)
      await writeJson(join(repository, dir, "direct_url.json"), origin);
    return dir;
  }
  function lock(source: string) {
    return writeFixture(
      repository,
      "uv.lock",
      `[[package]]
name = "codec"
version = "1.0"
source = { ${source} }
`,
    );
  }
  return { install, lock, options };
}

test("a Git install cannot cover Git or private-index uv.lock entries", async () => {
  await using tmp = await scopedTemporaryDirectory("uv-origin-");
  const { install, lock, options } = pythonInventory(tmp.path);
  await install(".venv/site-packages", gitOrigin);
  const warnings: string[] = [];
  const warn = (message: string) => warnings.push(message);
  await lock('git = "https://example.org/codec.git"');
  expect(await installedPackages({ ...options, warn })).toEqual([]);
  expect(warnings.join("\n")).toContain("VCS checkout");
  await lock('registry = "https://mirror.example/simple"');
  expect(await installedPackages({ ...options, warn })).toEqual([]);
  expect(warnings.join("\n")).toContain("mirror.example");
  await expect(installedPackages(options)).rejects.toThrow("uv.lock");
});

test("only the index install supplies source for the same locked Python release", async () => {
  await using tmp = await scopedTemporaryDirectory("python-copies-");
  const { install, lock, options } = pythonInventory(tmp.path);
  await lock('registry = "https://pypi.org/simple"');
  const git = await install("fork", gitOrigin);
  const index = await install("index");
  const packages = await installedPackages(options);
  expect(packages).toMatchObject([
    {
      name: "codec",
      version: "1.0",
      locations: [index + "/METADATA"],
      lockfiles: ["uv.lock"],
    },
  ]);
  const owns = (path: string) =>
    ownsSource(packages[0]!, { repository: tmp.path, path });
  expect(await owns("index/codec.py")).toBe(true);
  expect(await owns("fork/codec.py")).toBe(false);
  expect(
    await installedPackages({
      ...options,
      repository: join(tmp.path, git),
      external: true,
    }),
  ).toEqual([]);
});

test("release wheels and non-editable build directories still count", async () => {
  await using tmp = await scopedTemporaryDirectory("python-archives-");
  const { install, options } = pythonInventory(tmp.path);
  const origins = [
    { archive_info: {}, vcs_info: null },
    { url: "https://example.org/codec-1.0-py3-none-any.whl", archive_info: {} },
    { url: "file:///wheels/codec-1.0-py3-none-any.whl", archive_info: {} },
    { url: "file:///opt/conda/conda-bld/codec/work/codec", dir_info: {} },
  ];
  for (const [index, origin] of origins.entries())
    await install(String(index), origin);
  const packages = await installedPackages(options);
  expect(packages).toHaveLength(1);
  expect(packages[0]!.locations).toHaveLength(origins.length);
});

test("a skipped Python copy still makes a shared installation ambiguous", async () => {
  await using tmp = await scopedTemporaryDirectory("python-stale-");
  const { install, options } = pythonInventory(tmp.path);
  await install("site");
  await install("site", gitOrigin, "2.0");
  const packages = await installedPackages(options);
  expect(packages).toMatchObject([{ version: "1.0" }]);
  const file = { repository: tmp.path, path: "site/codec.py" };
  expect(await ownsSource(packages[0]!, file)).toBe(false);
});

test("excluded and malformed origins do not establish an index release", async () => {
  await using tmp = await scopedTemporaryDirectory("python-excluded-");
  const { install, options } = pythonInventory(tmp.path);
  const path = (await install("site", gitOrigin)) + "/direct_url.json";
  async function unknownOrigin(excludePaths: string[]) {
    const input = { ...options, excludePaths };
    const warnings: string[] = [];
    const warn = (message: string) => warnings.push(message);
    expect(await installedPackages({ ...input, warn })).toEqual([]);
    expect(warnings.join("\n")).toContain("could not identify");
    await expect(installedPackages(input)).rejects.toThrow("direct_url.json");
  }
  await unknownOrigin([path]);
  for (const text of [
    "{malformed",
    "null",
    '{"url":"file:///codec","archive_info":{},"dir_info":{}}',
  ]) {
    await writeFile(join(tmp.path, path), text);
    await unknownOrigin([]);
  }
});

test("ties implementations to installed releases across vendor trees", async () => {
  await using tmp = await scopedTemporaryDirectory("source-ownership-");
  const repository = tmp.path;
  const add = (name: string, contents: string) =>
    writeFixture(repository, name, contents);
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
    const owned = (path: string) => ownsSource(pin, { path, repository });
    expect(await owned("old/" + file)).toBe(true);
    expect(await owned("fixed/" + file)).toBe(false);
    expect(await owned("mixed/codec/lib.py")).toBe(false);
    expect(await owned("old/site/codec/unlisted.py")).toBe(false);
  }
});

test.skipIf(process.platform !== "linux")(
  "an invalid UTF-8 directory cannot redirect inventory through a symlink",
  async () => {
    await using tmp = await scopedTemporaryDirectory("codex-security-pins-");
    const metadata = "node_modules/codec/package.json";
    const pin = { name: "codec", version: "1.0.0" };
    for (const directory of ["excluded", "real-\uFFFD"])
      await writeFixture(
        tmp.path,
        join(directory, metadata),
        JSON.stringify(pin),
      );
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

test("warns once for affected missing releases and fails before model work in strict mode", async () => {
  await using tmp = await scopedTemporaryDirectory("codex-security-lock-");
  const names = ["a", "b", "c", "d", "unaffected"];
  await writeJson(join(tmp.path, "package-lock.json"), {
    packages: Object.fromEntries(
      names.map((name) => ["node_modules/" + name, { version: "1.0.0" }]),
    ),
  });
  const onSources = mock<DependencyResolution["onSources"]>();
  const run = mock<DependencyResolution["run"]>();
  const options: DependencyResolution = {
    scanDir: tmp.path,
    repository: tmp.path,
    scope: "repository",
    excludePaths: [],
    signal: new AbortController().signal,
    onSources,
    async request() {
      return osvArchive({
        id: "GHSA-test",
        affected: names.slice(0, 4).map((name) => ({
          package: { ecosystem: "npm", name },
          versions: ["1.0.0"],
        })),
      });
    },
    run,
  };
  await expect(resolveDependencies(options)).rejects.toThrow(
    "--on-lead-resolution-failure=warn",
  );
  expect(onSources).not.toHaveBeenCalled();
  const warnings: string[] = [];
  const alerts = await resolveDependencies({
    ...options,
    warn: (message) => warnings.push(message),
  });
  expect(run).not.toHaveBeenCalled();
  expect(onSources.mock.calls).toEqual([
    [{ installed: 0, locked: 5, external: 0, matched: 4, resolved: 0 }],
  ]);
  expect(alerts).toEqual([]);
  expect(warnings).toHaveLength(1);
  expect(warnings[0]).toContain("4 matched dependency versions");
  expect(warnings[0]).toContain("npm:a@1.0.0");
  expect(warnings[0]).not.toContain("npm:d@");
  expect(warnings[0]).toContain("--dependency-source");
});

test("an external wheel supplies source only for a matching lockfile release", async () => {
  await using tmp = await scopedTemporaryDirectory("external-wheel-");
  const repository = join(tmp.path, "repo");
  const scanDir = join(tmp.path, "work");
  const site = join(tmp.path, "venv");
  for (const path of [repository, scanDir, site]) await mkdir(path);
  const lock = (version: string) => `[[package]]
name = "test-dep"
version = "${version}"
source = { registry = "https://pypi.org/simple" }
`;
  await writeFile(join(repository, "uv.lock"), lock("1.0") + lock("2.0"));
  const dist = join(site, "test_dep-1.0.dist-info");
  await mkdir(dist);
  await writeFile(join(dist, "METADATA"), "Name: Test_Dep\nVersion: 1.0\n");
  await writeFile(join(dist, "RECORD"), "decoder.py,,\nescape.py,,\n");
  await writeFile(join(site, "decoder.py"), "def decode(): pass");
  await symlink(join(repository, "uv.lock"), join(site, "escape.py"));
  const extra = join(site, "unrelated-1.0.dist-info");
  await mkdir(extra);
  await writeFile(join(extra, "METADATA"), "Name: unrelated\nVersion: 1.0\n");
  const prefix = "__dependency_sources__/1/";
  const warnings: string[] = [];
  const onSources = mock<DependencyResolution["onSources"]>();
  const options: DependencyResolution = {
    repository,
    scanDir,
    scope: ".",
    excludePaths: [],
    dependencySources: [site],
    signal: new AbortController().signal,
    warn: (message) => warnings.push(message),
    onSources,
    async request() {
      return osvArchive({
        id: "GHSA-test",
        affected: ["test-dep", "unrelated"].map((name) => ({
          package: { ecosystem: "PyPI", name },
          versions: ["1.0", "2.0"],
        })),
      });
    },
    async run(prompt, overrides) {
      expect(prompt).toContain(prefix);
      expect(prompt).toContain(JSON.stringify(site));
      const file = join(scanDir, (await readdir(scanDir))[0]!, "matches.json");
      const rows = await readJson<InstalledPackage[]>(file);
      expect(rows).toHaveLength(1);
      expect(rows[0]).toMatchObject({
        version: "1.0",
        locations: [prefix + "test_dep-1.0.dist-info/METADATA"],
      });
      const call = toolServer(overrides)!;
      await writeJson(file, [{ ...rows[0], source: prefix + "decoder.py" }]);
      expect(await call("check_sources")).toMatchObject({
        resolved: 1,
        unresolved: 0,
        invalidRows: [],
      });
    },
  };
  const run = mock(options.run);
  await expect(
    resolveDependencies({ ...options, warn: undefined, run }),
  ).rejects.toThrow("test-dep@2.0");
  expect(run).not.toHaveBeenCalled();
  expect(onSources).not.toHaveBeenCalled();
  const result = await resolveDependencies(options);
  expect(onSources.mock.calls).toEqual([
    [{ installed: 0, locked: 2, external: 1, matched: 2, resolved: 1 }],
  ]);
  expect(warnings).toHaveLength(1);
  expect(warnings[0]).toContain("test-dep@2.0");
  expect(result[0]?.copies[0]?.source).toBe(prefix + "decoder.py");
  expect(result[0]?.properties.advisories).toMatchObject([
    { affected: [{ matches: [{ lockfiles: ["uv.lock"] }] }] },
  ]);
  expect(JSON.stringify(result)).not.toContain(site);
  expect(await readSource(options, prefix + "escape.py")).toBeUndefined();
  expect(await readSource(options, prefix + "../repo/uv.lock")).toBeUndefined();
  expect(
    await readSource(options, "__dependency_sources__/2/decoder.py"),
  ).toBeUndefined();
});

test("reads exact module cache releases, ignoring external projects and their lockfiles", async () => {
  await using tmp = await scopedTemporaryDirectory("external-cache-");
  const files = {
    "node_modules/codec/package.json": '{"name":"codec","version":"1.2.0"}',
    "node_modules/codec/uv.lock": "invalid",
    "registry/src/index/codec-1.2.0/Cargo.toml":
      '[package]\nname="codec"\nversion="1.2.0"',
    "pkg/mod/example.org/!codec@v1.2.0/go.mod": "module example.org/Codec",
    "pkg/mod/example.org/!codec@v2.0.0/go.mod": "module example.org/other",
    "pkg/mod/project/go.mod":
      "module example.org/project\nrequire example.org/Codec v2.0.0",
  };
  for (const [path, data] of Object.entries(files))
    await writeFixture(tmp.path, path, data);
  for (const [root, ecosystem, version] of [
    ["node_modules", "npm", "1.2.0"],
    ["registry/src", "crates.io", "1.2.0"],
    ["pkg/mod", "Go", "v1.2.0"],
  ] as const) {
    const repository = join(tmp.path, root);
    const packages = await installedPackages({
      repository,
      external: true,
      excludePaths: [],
      signal: new AbortController().signal,
    });
    expect(packages).toMatchObject([{ ecosystem, version }]);
    if (ecosystem === "Go") {
      const owned = (path: string) =>
        ownsSource(packages[0]!, { path, repository });
      expect(await owned("example.org/!codec@v1.2.0/lib/main.go")).toBeTrue();
      expect(await owned("example.org/!codec@v2.0.0/lib/main.go")).toBeFalse();
    }
  }
});

async function nativeReview(root: string) {
  const targetPath = join(root, "checkout");
  const scanDir = join(root, "scan");
  await writeFixture(
    targetPath,
    "node_modules/codec/package.json",
    JSON.stringify({ name: "codec", version: "1.0.0" }),
  );
  const scan = {
    includeDependencies: true,
    mode: "standard",
    scope: ".",
    progress: { status: "running" },
    scanDir,
    targetPath,
    contract: {
      scope: {
        requiredIncludePaths: ["."],
        requiredExcludePaths: ["excluded"],
        filePaths: [],
      },
    },
  };
  const dir = join(scanDir, "dependency-review");
  const index = join(dir, "index.json");
  const signal = new AbortController().signal;
  return { scan, dir, index, signal };
}

function codecArchive(ecosystem: string) {
  return osvArchive({
    id: "CVE-2099-1234",
    affected: [{ package: { ecosystem, name: "codec" }, versions: ["1.0.0"] }],
  });
}

test("native Standard reviews use the saved checkout, honor exclusions, and reuse evidence", async () => {
  await using root = await scopedTemporaryDirectory("native-review-");
  const { scan, dir, index, signal } = await nativeReview(root.path);
  await writeFixture(
    scan.targetPath,
    "excluded/node_modules/other/package.json",
    JSON.stringify({ name: "other", version: "1.0.0" }),
  );
  await writeJson(join(scan.targetPath, "package-lock.json"), {
    packages: { "node_modules/missing": { version: "1.0.0" } },
  });
  const request = mock(async () =>
    osvArchive(
      {
        id: "GHSA-example",
        affected: ["codec", "other", "missing"].map((name) => ({
          package: { ecosystem: "npm", name },
          versions: ["1.0.0"],
        })),
      },
      {
        id: "GHSA-no-range",
        affected: [{ package: { ecosystem: "npm", name: "codec" } }],
      },
      {
        id: "GHSA-stream",
        aliases: ["CVE-2099-12001"],
        summary: "Buffer overrun in stream decoder",
        details: "Only affects streams decoded with allowPartial enabled.",
        affected: [
          {
            package: { ecosystem: "npm", name: "codec" },
            versions: ["1.0.0"],
          },
        ],
      },
    ),
  );
  for (const patch of [
    { mode: "deep" },
    { scope: "subdir" },
    { includeDependencies: false },
  ]) {
    await expect(
      prepareDependencyReview({ ...scan, ...patch }, signal, request),
    ).rejects.toThrow();
  }
  expect(request).not.toHaveBeenCalled();
  async function start() {
    await prepareDependencyReview(scan, signal, request);
    return readFile(index, "utf8");
  }
  const [first, joined] = await Promise.all([start(), start()]);
  expect(joined).toBe(first);
  expect(await start()).toBe(first);
  expect(request).toHaveBeenCalledTimes(1);
  const saved = JSON.parse(first);
  expect(saved).toMatchObject({
    versions: 2,
    matched: 2,
    missing: [expect.objectContaining({ name: "missing" })],
    index: [{ key: "npm:codec", records: 2 }],
    inconclusive: 1,
  });
  const rows = async (file: string) =>
    (await readFile(join(dir, file), "utf8"))
      .trimEnd()
      .split("\n")
      .map((line) => JSON.parse(line));
  expect(await rows(saved.inconclusiveFile)).toMatchObject([
    { key: "npm:codec", version: "1.0.0", id: "GHSA-no-range" },
  ]);
  const { file, catalog } = saved.index[0]!;
  const match = (await rows(catalog)).find((entry) =>
    entry.summary?.includes("stream decoder"),
  );
  expect(match.aliases).toContain("CVE-2099-12001");
  const row = (await rows(file))[match.line - 1];
  expect(row.record).toMatchObject({
    id: match.id,
    details: expect.stringContaining("allowPartial"),
  });
  expect(row.entries[0].pins[0].locations).toEqual([
    "node_modules/codec/package.json",
  ]);
  const failed = { ...scan, scanDir: join(root.path, "failed") };
  await prepareDependencyReview(
    failed,
    signal,
    async () => new Response(null, { status: 503 }),
  );
  await prepareDependencyReview(failed, signal, request);
  expect(request).toHaveBeenCalledTimes(1);
  expect(
    await readJson(join(failed.scanDir, "dependency-review", "index.json")),
  ).toMatchObject({ error: expect.stringContaining("503") });
});

test("canceling native dependency preparation leaves the scan ready to retry", async () => {
  await using root = await scopedTemporaryDirectory("native-review-");
  const { scan, signal, index } = await nativeReview(root.path);
  const abort = new AbortController();
  const request = mock(async () => {
    abort.abort();
    return new Response(null, { status: 503 });
  });
  await expect(
    prepareDependencyReview(scan, abort.signal, request),
  ).rejects.toThrow();
  expect(request).toHaveBeenCalledTimes(1);
  expect(await readdir(scan.scanDir)).not.toContain("dependency-review");
  await prepareDependencyReview(scan, signal, async () => codecArchive("npm"));
  expect(await readJson(index)).toMatchObject({ matched: 1 });
});

test("a native rejoin refuses an incomplete existing review without replacing it", async () => {
  await using root = await scopedTemporaryDirectory("native-review-");
  const { scan, index, signal } = await nativeReview(root.path);
  await writeFixture(scan.scanDir, "dependency-review/index.json", "{");
  const request = mock(async () => codecArchive("npm"));
  await expect(prepareDependencyReview(scan, signal, request)).rejects.toThrow(
    SyntaxError,
  );
  expect(request).not.toHaveBeenCalled();
  expect(await readFile(index, "utf8")).toBe("{");
});

test.each(["PyPI", "npm"])(
  "a failed %s lookup keeps Desktop evidence for other ecosystems",
  async (failed) => {
    await using root = await scopedTemporaryDirectory("native-review-");
    const { scan, dir, index, signal } = await nativeReview(root.path);
    await writeFixture(
      scan.targetPath,
      "site-packages/codec-1.0.0.dist-info/METADATA",
      "Name: codec\nVersion: 1.0.0\n",
    );
    const ecosystem = failed === "npm" ? "PyPI" : "npm";
    await prepareDependencyReview(scan, signal, async (url) =>
      url.includes(`/${failed}/`)
        ? new Response(null, { status: 503 })
        : codecArchive(ecosystem),
    );
    const saved = await readJson<{ index: { file: string }[] }>(index);
    expect(saved).toMatchObject({
      versions: 2,
      matched: 1,
      index: [{ key: ecosystem + ":codec", records: 1 }],
      warnings: [expect.stringContaining(failed)],
    });
    expect(await readFile(join(dir, saved.index[0]!.file), "utf8")).toContain(
      "CVE-2099-1234",
    );
  },
);
