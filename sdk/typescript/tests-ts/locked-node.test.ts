import { expect, test } from "bun:test";
import type { PackagePin } from "../src/dependency-leads.js";
import { lockfileParser } from "../src/locked-packages.js";

test("npm uses resolved packages, including nested installs and aliases", () => {
  const lock = JSON.stringify({
    lockfileVersion: 2,
    packages: {
      "": { name: "app", version: "1.0.0" },
      "packages/local": { name: "local", version: "1.0.0" },
      "node_modules/local": { link: true, resolved: "packages/local" },
      "node_modules/alias": {
        name: "codec",
        version: "1.2.3",
        resolved: "https://registry.npmjs.org/codec/-/codec-1.2.3.tgz",
      },
      "node_modules/a/node_modules/codec": { version: "1.2.3" },
      "packages/app/node_modules/@lib/codec": { version: "2.0.0-beta.1" },
      "node_modules/fork": {
        version: "1.2.3",
        resolved: "git+https://example.org/pkg",
      },
      "node_modules/archive": { version: "1.2.3", resolved: "file:pkg.tgz" },
      "node_modules/range": { version: "^1.2.3" },
    },
    dependencies: { alias: { version: "1.2.3" } },
  });
  expect(lockfileParser("web/package-lock.json")!(lock)).toEqual([
    { ecosystem: "npm", name: "codec", version: "1.2.3" },
    { ecosystem: "npm", name: "@lib/codec", version: "2.0.0-beta.1" },
  ]);
});

test("npm v1 shrinkwrap follows nested dependencies but ignores requirements", () => {
  const lock = JSON.stringify({
    lockfileVersion: 1,
    dependencies: {
      app: {
        version: "1.0.0",
        requires: { other: "3.0.0" },
        dependencies: { alias: { version: "npm:@lib/codec@2.0.0" } },
      },
    },
  });
  expect(lockfileParser("npm-shrinkwrap.json")!(lock)).toEqual([
    { ecosystem: "npm", name: "app", version: "1.0.0" },
    { ecosystem: "npm", name: "@lib/codec", version: "2.0.0" },
  ]);
});

test("pnpm reads package releases once across peers, excluding local and Git sources", () => {
  const packages = `'@lib/codec@1.2.3': {resolution: {integrity: sha512-test}}
/codec@2.0.0(peer@3): {}
/codec/2.0.0_peer@4: {}
local@link:../local: {}
archive@1.0.0: {resolution: {tarball: 'file:../local.tgz'}}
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
    { ecosystem: "npm", name: "codec", version: "2.0.0" },
  ];
  expect(lockfileParser("pnpm-lock.yaml")!(lock)).toEqual(expected);
  expect(
    lockfileParser("web/pnpm-lock/shards/packages/c.yaml")!(packages),
  ).toEqual(expected);
  expect(
    lockfileParser("web/pnpm-lock/shards/snapshots/c.yaml"),
  ).toBeUndefined();
});

test("pnpm warns for identical duplicates and skips conflicting IDs only", () => {
  const rows = `codec@1.0.0: {}
'codec@1.0.0': {}
fork@2.0.0: {}
fork@2.0.0: {resolution: {directory: ../local}}
fork@2.0.0: {}`;
  for (const [path, text] of [
    ["pnpm-lock.yaml", "packages:\n  " + rows.replaceAll("\n", "\n  ")],
    ["pnpm-lock/shards/packages/c.yaml", rows],
  ] as const) {
    expect(() => lockfileParser(path)!(text)).toThrow(/duplicate/i);
    const warnings: string[] = [];
    const parse = lockfileParser(path, (message) => warnings.push(message))!;
    expect(parse(text)).toEqual([
      { ecosystem: "npm", name: "codec", version: "1.0.0" },
    ]);
    expect(warnings).toHaveLength(2);
    expect(warnings[1]).toMatch(/fork@2\.0\.0.*skipped/i);
  }
});

test("malformed npm and pnpm lockfiles throw instead of silently dropping pins", () => {
  for (const [path, text] of [
    ["package-lock.json", "{invalid"],
    ["package-lock.json", '{"packages":[]}'],
    ["pnpm-lock.yaml", "packages:\n  foo@1.0.0: {"],
    ["pnpm-lock/shards/packages/c.yaml", "foo@1.0.0: *anchor"],
  ] as const) {
    const parse = lockfileParser(path);
    expect(parse).toBeDefined();
    expect(() => parse!(text)).toThrow();
  }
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
