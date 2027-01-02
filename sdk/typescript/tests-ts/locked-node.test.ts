import { expect, test } from "bun:test";
import type { PackagePin } from "../src/validation/package.js";
import { pnpmPackages, pnpmVersions } from "../src/locked-node.js";
import { lockfileParser, nodeLockVersions } from "../src/locked-packages.js";

test.each([2, 3])("npm v%i reads aliases and nested bundles", (version) => {
  const lock = JSON.stringify({
    lockfileVersion: version,
    packages: {
      "": { name: "app", version: "1.0.0" },
      "packages/local": { name: "local", version: "1.0.0" },
      "node_modules/local": { link: true, resolved: "packages/local" },
      "node_modules/alias": {
        name: "codec",
        version: "1.2.3",
        resolved: "https://registry.npmjs.org/codec/-/codec-1.2.3.tgz",
        bundleDependencies: ["packed"],
      },
      // The parent ships these bytes. The declared version is still an advisory lead.
      "node_modules/alias/node_modules/packed": {
        version: "1.0.0",
        inBundle: true,
      },
      "node_modules/a/node_modules/codec": { version: "1.2.3" },
      "packages/app/node_modules/@lib/codec": { version: "2.0.0-beta.1" },
      // cnpm registries, such as npmmirror, have their own tarball path.
      "node_modules/mirror-alias": {
        name: "decoder",
        version: "3.0.0",
        resolved:
          "https://registry.example.org/decoder/download/decoder-3.0.0.tgz?cache=0",
      },
      "node_modules/@lib/decoder": {
        version: "3.1.0",
        resolved:
          "https://registry.example.org/%40lib/decoder/download/@lib/decoder-3.1.0.tgz",
      },
      "node_modules/fork": {
        version: "1.2.3",
        resolved: "git+https://example.org/pkg",
      },
      "node_modules/archive": { version: "1.2.3", resolved: "file:pkg.tgz" },
      "node_modules/forked": {
        version: "1.2.3",
        resolved: "https://example.org/build/download/build-1.2.3.tgz",
      },
      "node_modules/release": {
        version: "1.2.3",
        resolved:
          "https://example.org/owner/release/releases/download/v1.2.3/release-1.2.3.tgz",
      },
      "node_modules/range": { version: "^1.2.3" },
    },
    dependencies: version === 2 ? { alias: { version: "1.2.3" } } : undefined,
  });
  expect(lockfileParser("web/package-lock.json")!(lock)).toEqual([
    { ecosystem: "npm", name: "codec", version: "1.2.3" },
    { ecosystem: "npm", name: "packed", version: "1.0.0" },
    { ecosystem: "npm", name: "@lib/codec", version: "2.0.0-beta.1" },
    { ecosystem: "npm", name: "decoder", version: "3.0.0" },
    { ecosystem: "npm", name: "@lib/decoder", version: "3.1.0" },
  ]);
});

test("npm and pnpm require the npmmirror CDN host and the locked release", () => {
  const cdn = "https://cdn.npmmirror.com/packages";
  const version = "1.0.0";
  const tarball = "codec/1.0.0/codec-1.0.0.tgz";
  for (const [name, resolved, matches] of [
    ["codec", `${cdn}/${tarball}`, true],
    ["@lib/codec", `${cdn}/@lib/${tarball}?cache=1`, true],
    ["@lib/codec", `${cdn}/%40lib/${tarball}`, true],
    ["codec", `${cdn}/codec/1.0.0/codec%2D1.0.0.tgz`, true],
    ["fork", `${cdn}/${tarball}`, false],
    ["codec", `${cdn}/codec/2.0.0/codec-2.0.0.tgz`, false],
    ["codec", `https://example.org/packages/${tarball}`, false],
    ["codec", `https://cdn.npmmirror.com:8443/packages/${tarball}`, false],
    ["codec", `https://cdn.npmmirror.com\\fork/packages/${tarball}`, false],
  ] as const) {
    const expected: PackagePin[] = matches
      ? [{ ecosystem: "npm", name, version }]
      : [];
    const npm = JSON.stringify({
      packages: { [`node_modules/${name}`]: { version, resolved } },
    });
    const pnpm = `packages:\n  '${name}@${version}': {resolution: {tarball: ${resolved}}}`;
    expect(lockfileParser("package-lock.json")!(npm)).toEqual(expected);
    expect(pnpmPackages(pnpm)).toEqual(expected);
    expect(pnpmVersions(name, pnpm)).toEqual(matches ? [version] : []);
  }
});

test("pnpm direct CDN installs need a matching URL key, version and tarball", () => {
  const name = "@lib/codec";
  const url =
    "https://cdn.npmmirror.com/packages/%40lib/codec/1.0.0/codec-1.0.0.tgz";
  const entry = `  '${name}@${url}':
    resolution: {tarball: ${url}}
    version: 1.0.0`;
  const refs = `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      '${name}':
        specifier: ${url}
        version: ${url}(peer@2.0.0)
snapshots:
  '${name}@${url}(peer@2.0.0)': {}
`;
  const lock = refs + "packages:\n" + entry;
  expect(pnpmPackages(lock)).toEqual([
    { ecosystem: "npm", name, version: "1.0.0" },
  ]);
  expect(pnpmVersions(name, lock)).toEqual(["1.0.0"]);
  expect(pnpmVersions(name, entry)).toEqual(["1.0.0"]);
  expect(pnpmVersions(name, refs)).toEqual([]);
  const wrongVersion = entry.replace("version: 1.0.0", "version: 2.0.0");
  for (const invalid of [
    wrongVersion,
    entry.replace("version: 1.0.0", ""),
    entry.replace("tarball:", "other:"),
    entry.replace(url, url + "?different"),
    entry.replaceAll("%40lib", "%40fork"),
    entry + "\n    name: fork",
    entry.replaceAll("cdn.npmmirror.com", "example.org"),
    entry.replaceAll(url, "https://example.org/codec/-/codec-1.0.0.tgz"),
    entry + "\n" + wrongVersion,
    wrongVersion + "\n" + entry,
  ]) {
    const rejected = refs + "packages:\n" + invalid;
    expect(pnpmPackages(rejected, false, () => {})).toEqual([]);
    expect(pnpmVersions(name, rejected)).toEqual([]);
  }
});

test("npm v1 shrinkwrap includes nested bundles but ignores requirements", () => {
  const lock = JSON.stringify({
    lockfileVersion: 1,
    dependencies: {
      app: {
        version: "2.0.0",
        resolved: "",
        requires: { other: "3.0.0" },
        dependencies: {
          alias: { version: "npm:@lib/codec@2.0.0" },
          packed: { version: "1.0.0", bundled: true },
          nested: { version: "4.4.8", resolved: false },
          fork: { version: "1.0.0", resolved: "git+https://example.org/fork" },
        },
      },
    },
  });
  expect(lockfileParser("npm-shrinkwrap.json")!(lock)).toEqual([
    { ecosystem: "npm", name: "app", version: "2.0.0" },
    { ecosystem: "npm", name: "@lib/codec", version: "2.0.0" },
    { ecosystem: "npm", name: "packed", version: "1.0.0" },
    { ecosystem: "npm", name: "nested", version: "4.4.8" },
  ]);
});

test("npm citations must belong to the installed package map", () => {
  const entry = '"node_modules/codec":{"version":"3.0.0"}';
  const file = Buffer.from(`{"extra":{
${entry}
},"packages":{
${entry}
}}`);
  const cite = (line: number) =>
    nodeLockVersions("package-lock.json", "codec", entry, file, line);
  expect(cite(2)).toEqual([]);
  expect(cite(4)).toEqual(["3.0.0"]);
});

test("a cited npm entry cannot hide a conflicting key in the lockfile", () => {
  const entry = '"node_modules/codec":{"version":"1.0.0"}';
  const cite = (other: string) =>
    nodeLockVersions(
      "package-lock.json",
      "codec",
      entry,
      Buffer.from(`{"packages":{
${entry},
"node_modules/${other}":{"version":"2.0.0"}}}`),
      2,
    );
  expect(cite("codec")).toEqual([]);
  expect(cite("helper")).toEqual(["1.0.0"]);
});

test("pnpm importer aliases identify the resolved release with or without a section header", () => {
  const name = "@lib/codec";
  for (const id of [
    "@lib/codec@1.2.3(peer@2.0.0)",
    "/@lib/codec@1.2.3(peer@2.0.0)",
    "/@lib/codec/1.2.3_peer@2.0.0",
    "registry.example.org/@lib/codec/1.2.3",
  ]) {
    const entry = `  alias:\n    specifier: npm:@lib/codec@^1.2.0\n    version: '${id}'`;
    expect(pnpmVersions(name, entry)).toEqual(["1.2.3"]);
    expect(pnpmVersions(name, "dependencies:\n" + entry)).toEqual(["1.2.3"]);
    expect(pnpmVersions(name, `dependencies: {alias: '${id}'}`)).toEqual([
      "1.2.3",
    ]);
    expect(pnpmVersions("alias", entry)).toEqual([]);
  }
  expect(
    pnpmVersions(name, "workspace: {version: '@lib/codec@1.2.3'}"),
  ).toEqual([]);
  expect(
    pnpmVersions(
      name,
      "alias: {specifier: npm:@lib/codec@1.2.3, version: 'link:../codec'}",
    ),
  ).toEqual([]);
});

test("conflicting peer resolutions cannot prove a release through an importer alias", () => {
  const alias =
    "  alias: {specifier: npm:codec@1.2.3, version: codec@1.2.3(peer@1.0.0)}";
  const lock = `dependencies:
${alias}
packages:
  codec@1.2.3(peer@1.0.0): {resolution: {integrity: first}}
  codec@1.2.3(peer@2.0.0): {resolution: {integrity: second}}
`;
  expect(pnpmPackages(lock, false, () => {})).toEqual([]);
  expect(pnpmVersions("codec", lock)).toEqual([]);
  const cite = (text: string) =>
    nodeLockVersions("pnpm-lock.yaml", "codec", alias, Buffer.from(text));
  expect(cite(lock)).toEqual([]);
  expect(cite(lock.replace("second", "first"))).toEqual(["1.2.3"]);
});

test("a narrow pnpm citation cannot borrow a resolution from another registry or version", () => {
  const alias =
    "  alias: {specifier: npm:codec@1, version: example.org/codec/1.0.0}";
  const valid = "  codec@1.0.0: {resolution: {integrity: first}}";
  const rows = `${valid}
  example.org/codec/1.0.0: {resolution: {directory: ../local}}
  example.org/codec/1.0.1: {}`;
  const lock = Buffer.from(`dependencies:\n${alias}\npackages:\n${rows}`);
  expect(nodeLockVersions("pnpm-lock.yaml", "codec", alias, lock)).toEqual([]);
  expect(nodeLockVersions("pnpm-lock.yaml", "codec", valid, lock)).toEqual([
    "1.0.0",
  ]);
});

test("identical pnpm alias citations use their own lockfile document", () => {
  const alias = "  alias: {specifier: npm:codec@1, version: codec@1.0.0}";
  const document = (source: string) =>
    `---\ndependencies:\n${alias}\npackages:\n  codec@1.0.0: {resolution: {${source}}}\n`;
  const lock = Buffer.from(
    document("integrity: valid") + document("directory: ../local"),
  );
  const cite = (line: number) =>
    nodeLockVersions("pnpm-lock.yaml", "codec", alias, lock, line);
  expect(cite(3)).toEqual(["1.0.0"]);
  expect(cite(8)).toEqual([]);
});

test.each(["packages", "snapshots"])(
  "pnpm %s shard citations check uncited peer variants",
  (section) => {
    const path = `pnpm-lock/shards/${section}/c.yaml`;
    const row = "codec@1.0.0(peer@1): {resolution: {integrity: first}}";
    const lock =
      row + "\ncodec@1.0.0(peer@2): {resolution: {integrity: second}}";
    const packages =
      section === "snapshots" ? Buffer.from("codec@1.0.0: {}") : undefined;
    const cite = (text: string) =>
      nodeLockVersions(path, "codec", row, Buffer.from(text), 1, packages);
    expect(cite(lock)).toEqual([]);
    expect(cite(lock.replace("second", "first"))).toEqual(["1.0.0"]);
  },
);

test("a narrow pnpm snapshot needs its own package and consistent peer sources", () => {
  const row = "  codec@1.0.0(peer@1): {}";
  const snapshots = `snapshots:\n${row}\n`;
  const cite = (packages: string) =>
    nodeLockVersions(
      "pnpm-lock.yaml",
      "codec",
      row,
      Buffer.from(snapshots + packages),
      2,
    );
  expect(cite("packages:\n  codec@1.0.0: {}")).toEqual(["1.0.0"]);
  expect(cite("")).toEqual([]);
  expect(cite("dependencies:\n  codec: 1.0.0")).toEqual([]);
  expect(cite("packages:\n  codec@1.0.0: invalid")).toEqual([]);
  const nested =
    "snapshots:\n  app@1.0.0:\n    dependencies:\n      codec: 1.0.0\n";
  expect(pnpmVersions("codec", nested)).toEqual([]);
  expect(
    pnpmVersions("codec", nested + "packages:\n  codec@1.0.0: {}"),
  ).toEqual(["1.0.0"]);
  const path = "pnpm-lock/shards/snapshots/c.yaml";
  const shard = Buffer.from(row);
  expect(nodeLockVersions(path, "codec", row, shard)).toEqual([]);
  const peers = `codec@1.0.0(peer@1): {resolution: {integrity: first}}
codec@1.0.0(peer@2): {resolution: {integrity: second}}`;
  const fromShard = (text: string) =>
    nodeLockVersions(path, "codec", row, shard, 1, Buffer.from(text));
  expect(fromShard(peers)).toEqual([]);
  expect(fromShard(peers.replace("second", "first"))).toEqual(["1.0.0"]);
  expect(fromShard("codec@1.0.0: *alias")).toEqual([]);
});

test("pnpm reads package releases once across peers, excluding local and Git sources", () => {
  const packages = `'@lib/codec@1.2.3': {resolution: {integrity: sha512-test}}
decoder@2.0.0: {resolution: {tarball: 'https://registry.example.org/decoder/download/decoder-3.0.0.tgz'}}
decoder@3.0.0: {resolution: {tarball: 'https://registry.example.org/decoder/download/decoder-3.0.0.tgz'}}
/codec@2.0.0(peer@3): {}
/codec/2.0.0_peer@4: {}
codec/2.0.1_peer@4.0.0: {}
registry.example.org/codec/2.1.0_peer@4: {}
registry.example.org/1.2.3-parser@2.1.1: {}
localhost+4873/@lib/codec@2.2.0(peer@3): {}
local@link:../local: {}
archive@1.0.0: {resolution: {tarball: 'file:../local.tgz'}}
example.org/archive/1.0.0: {resolution: {tarball: 'https://example.org/archive/1.0.0'}}
fork@1.0.0: {resolution: {type: git, repo: 'https://example.org/pkg'}}
workspace@1.0.0: {resolution: {directory: ../workspace}}`;
  const lock = `lockfileVersion: '9.0'
importers:
  app: {dependencies: {foo: {version: 1.0.0}}}
packages:
  ${packages.replaceAll("\n", "\n  ")}
snapshots:
  ignored@1.0.0: {}`;
  const expected: PackagePin[] = [
    { ecosystem: "npm", name: "@lib/codec", version: "1.2.3" },
    { ecosystem: "npm", name: "decoder", version: "3.0.0" },
    { ecosystem: "npm", name: "codec", version: "2.0.0" },
    { ecosystem: "npm", name: "codec", version: "2.0.1" },
    { ecosystem: "npm", name: "codec", version: "2.1.0" },
    { ecosystem: "npm", name: "1.2.3-parser", version: "2.1.1" },
    { ecosystem: "npm", name: "@lib/codec", version: "2.2.0" },
  ];
  expect(lockfileParser("pnpm-lock.yaml")!(lock)).toEqual(expected);
  expect(
    lockfileParser("web/pnpm-lock/shards/packages/c.yaml")!(packages),
  ).toEqual(expected);
  expect(
    lockfileParser("web/pnpm-lock/shards/snapshots/c.yaml"),
  ).toBeUndefined();
});

function checkPnpmReleases(
  lock: string,
  name: string,
  versions: string[],
  registry: { unverifiedPnpmRegistry?: true } = {},
) {
  expect(pnpmPackages(lock)).toEqual(
    versions.map((version) => ({
      ecosystem: "npm",
      name,
      version,
      ...registry,
    })),
  );
  expect(pnpmVersions(name, lock)).toEqual(versions);
}

test("pnpm inventory and evidence agree on registry-prefixed cnpm tarballs", () => {
  const entries = `  example.org/codec/1.0.0:
    resolution: {tarball: https://example.org/codec/download/codec-1.0.0.tgz}
  example.org/codec/2.0.0:
    resolution: {tarball: https://example.org/codec/download/codec-1.0.0.tgz}`;
  checkPnpmReleases("packages:\n" + entries, "codec", ["1.0.0"]);
  expect(pnpmVersions("codec", entries)).toEqual(["1.0.0"]);
});

test("a non-registry ID does not hide a separate registry copy", () => {
  const valid = "  /codec/1.0.0: {resolution: {integrity: abc}}";
  const custom =
    "  example.org/codec/1.0.0: {resolution: {tarball: https://example.org/fork.tgz}}";
  const refs = `dependencies:
  codec: example.org/codec/1.0.0
snapshots:
  example.org/codec/1.0.0(peer@2): {}
packages:
`;
  checkPnpmReleases(refs + custom, "codec", []);
  for (const rows of [
    [valid, custom],
    [custom, valid],
  ])
    checkPnpmReleases(refs + rows.join("\n"), "codec", ["1.0.0"]);
});

test.each(["codec", "@lib/codec"])(
  "pnpm accepts only matching registry-relative tarballs for %s",
  (name) => {
    const encoded = name.replace("@", "%40");
    const lock = `packages:
  '${name}@1.0.0': {resolution: {tarball: '${name}/-/codec-1.0.0.tgz'}}
  '${name}@2.0.0': {resolution: {tarball: '${name}/-/codec-1.0.0.tgz'}}
  '${name}@3.0.0': {resolution: {tarball: '../${name}/-/codec-3.0.0.tgz'}}
  '${name}@4.0.0+build': {resolution: {tarball: '${name}/-/${name}-4.0.0.tgz?cache=0'}}
  '${name}@5.0.0': {resolution: {tarball: '${name}/download/${name}-5.0.0.tgz'}}
  '${name}@6.0.0': {resolution: {tarball: '${encoded}/download/${encoded}-6.0.0.tgz?cache=0'}}
  '${name}@7.0.0': {resolution: {tarball: '${name}/download/${name}-6.0.0.tgz'}}
  '${name}@8.0.0': {resolution: {tarball: '${name}/%2D/codec-8.0.0.tgz'}}
`;
    checkPnpmReleases(
      lock,
      name,
      ["1.0.0", "4.0.0+build", "5.0.0", "6.0.0", "8.0.0"],
      {
        unverifiedPnpmRegistry: true,
      },
    );
  },
);

test("pnpm retains unambiguous releases when IDs repeat in a package map or shard", () => {
  const rows = [
    "other@2.0.0: {}",
    "other@2.0.0: {resolution: {tarball: https://example.org/other/download/other-2.0.0.tgz}}",
    "mismatch@2.0.0: {}",
    "mismatch@2.0.0: {resolution: {tarball: https://example.org/mismatch/download/mismatch-1.0.0.tgz}}",
    "codec@1.0.0: {resolution: {integrity: sha512-test}, dev: true}",
    "'codec@1.0.0': {resolution: {integrity: sha512-test, tarball: https://registry.npmjs.org/codec/-/codec-1.0.0.tgz}}",
    "fork@3.0.0: {}",
    "fork@3.0.0: {resolution: {directory: ../local}}",
    "changed@4.0.0: {resolution: {integrity: sha512-one}}",
    "changed@4.0.0: {}",
    "changed@4.0.0: {resolution: {integrity: sha512-two}}",
    "invalid@5.0.0: {resolution: 'file:../archive.tgz'}",
    "invalid@5.0.0: {}",
  ];
  for (const lines of [rows, rows.toReversed()]) {
    for (const [path, text] of [
      ["pnpm-lock.yaml", "packages:\n  " + lines.join("\n  ")],
      ["pnpm-lock/shards/packages/c.yaml", lines.join("\n")],
    ] as const) {
      expect(() => lockfileParser(path)!(text)).toThrow(/duplicate/i);
      const warnings: string[] = [];
      const parse = lockfileParser(path, (message) => warnings.push(message))!;
      expect(
        parse(text)
          .map((pin) => pin.name)
          .sort(),
      ).toEqual(["codec", "other"]);
      expect(warnings).toHaveLength(1);
      expect(warnings[0]).toContain(path);
      expect(warnings[0]).toMatch(/6 duplicate.*4 skipped/i);
    }
  }
});

test("pnpm compares registry origins while preserving distinct tarball paths", () => {
  const parse = lockfileParser("pnpm-lock.yaml", () => {})!;
  const text = `packages:
  codec@1.0.0: {resolution: {registry: https://example.org, tarball: https://EXAMPLE.org:443/codec/-/codec-1.0.0.tgz}}
  codec@1.0.0: {resolution: {registry: https://example.org/, tarball: https://example.org/codec/-/codec-1.0.0.tgz}}`;
  expect(parse(text).map((pin) => pin.name)).toEqual(["codec"]);
  for (const different of [
    "mirror.example.org:443",
    "example.org:8443",
    "example.org/mirror",
  ])
    expect(parse(text.replace("EXAMPLE.org:443", different))).toEqual([]);
  expect(parse(text.replace("codec-1.0.0.tgz", "Codec-1.0.0.tgz"))).toEqual([]);
});

test("pnpm refuses to mix records from multiple package maps", () => {
  const parse = lockfileParser("pnpm-lock.yaml", () => {})!;
  const strict = lockfileParser("pnpm-lock.yaml")!;
  const escaped = '"packag\\u0065s"';
  const local = "packages:\n  codec@1.0.0: {resolution: {directory: ../local}}";
  const ambiguous = /multiple pnpm package maps/i;
  for (const key of [
    "packages",
    "'packages'",
    '"packages"',
    "\uFEFFpackages",
    escaped,
  ]) {
    const single = `${key}:\n  codec@1.0.0: {}`;
    expect(parse(single)).toHaveLength(1);
    const repeated = `${single}\n  codec@1.0.0: {}\n${local}`;
    expect(() => parse(repeated)).toThrow(ambiguous);
    expect(() => strict(`${single}\n${local}`)).toThrow(ambiguous);
  }
  expect(() => parse(`${local}\n${escaped}: {}`)).toThrow(ambiguous);
  const lastHasDuplicates = `{packages: {codec@1.0.0: {}}, packages: {codec@1.0.0: {resolution: {directory: ../local}}, codec@1.0.0: {}}}`;
  expect(() => strict(lastHasDuplicates)).toThrow(ambiguous);
});

test("pnpm ignores package text inside a YAML block scalar", () => {
  const parse = lockfileParser("pnpm-lock.yaml")!;
  expect(
    parse("description: |\n  note\u2028packages:\n  fake@1.0.0: {}"),
  ).toEqual([]);
});

test("pnpm environment and project documents contribute distinct releases", () => {
  const lock = `---
lockfileVersion: '9.0'
packages:
  config@1.0.0: {}
snapshots:
  config@1.0.0: {}
---
lockfileVersion: '9.0'
packages:
  config@1.0.0: {}
  codec@2.0.0: {}
snapshots:
  codec@2.0.0: {}
`;
  const parse = lockfileParser("pnpm-lock.yaml")!;
  for (const text of [lock, lock.replaceAll("\n", "\r\n")])
    expect(parse(text)).toEqual([
      { ecosystem: "npm", name: "config", version: "1.0.0" },
      { ecosystem: "npm", name: "codec", version: "2.0.0" },
    ]);
  const extra = "---\npackages:\n  extra@9.9.9: {}\n";
  expect(() => parse(lock + extra)).toThrow();
  const environment = "---\npackages:\n  config@1.0.0: {}\n---\n";
  expect(parse(environment)).toHaveLength(1);
  expect(() => parse(environment + extra)).toThrow();
});

test("absolute registry tarballs must name the locked release", () => {
  for (const [name, path, matches] of [
    ["codec", "codec/-/codec-1.0.0.tgz", true],
    ["codec", "codec/%2D/codec-1.0.0.tgz", true],
    ["codec", "%63odec/-/codec-1.0.0.tgz", true],
    ["@lib/codec", "%%34%30lib/codec/-/codec-1.0.0.tgz", false],
    ["@lib/codec", "@lib%%32fcodec/-/codec-1.0.0.tgz", false],
    ["codec", "codec%2F-%2Fcodec-1.0.0.tgz", false],
    ["codec", "codec/%252D/codec-1.0.0.tgz", false],
    ["codec", "repository/npm-all/codec/-/codec-1.0.0.tgz", true],
    ["@lib/codec", "mirror/@lib/codec/-/codec-1.0.0.tgz", true],
    ["@lib/codec", "%40lib/codec/-/@lib/codec-1.0.0.tgz", true],
    ["@lib/codec", "@lib/codec/-/codec-1.0.0.tgz", true],
    ["codec", "repository//codec/-/codec-1.0.0.tgz", true],
    ["codec", "@fork//codec/-/codec-1.0.0.tgz", false],
    ["codec", "@fork/./codec/-/codec-1.0.0.tgz", false],
    ["codec", "@fork/%2e/codec/-/codec-1.0.0.tgz", false],
    ["codec", "@fork/m/../codec/-/codec-1.0.0.tgz", false],
    ["codec", "%40fork/codec/-/codec-1.0.0.tgz", false],
    ["codec", "@lib/codec/-/codec-1.0.0.tgz", false],
    ["codec", "mirror/%40lib/codec/-/codec-1.0.0.tgz", false],
    ["@lib/codec", "@fork/codec/-/codec-1.0.0.tgz", false],
    ["codec", "fork/-/fork-2.0.0.tgz", false],
    ["codec", "codec/-/codec-2.0.0.tgz", false],
    ["codec", "codec/-/codec-1.0.0.tgz/extra", false],
    ["codec", "x/-/anything", false],
  ] as const) {
    const resolved = `https://registry.example.org/${path}`;
    const expected = matches
      ? [{ ecosystem: "npm" as const, name, version: "1.0.0" }]
      : [];
    const lock = JSON.stringify({
      lockfileVersion: 3,
      packages: {
        [`node_modules/${name}`]: { version: "1.0.0", resolved },
      },
    });
    expect(lockfileParser("package-lock.json")!(lock)).toEqual(expected);
    const pnpm = `packages:\n  '${name}@1.0.0': {resolution: {tarball: '${resolved}'}}`;
    expect(pnpmPackages(pnpm)).toEqual(expected);
    expect(pnpmVersions(name, pnpm)).toEqual(matches ? ["1.0.0"] : []);
  }
});
