import { expect, test } from "bun:test";
import {
  directUrlOrigin,
  installedMetadata,
} from "../src/installed-metadata.js";

test("reads a package's own release even when npm installs it under an alias", () => {
  const manifest = JSON.stringify({
    name: "@demo/codec",
    version: " 1.2.3-rc.1+build.2 ",
    dependencies: { transitive: "2.0.0" },
  });
  for (const path of [
    "node_modules/alias/package.json",
    "web/node_modules/parent/node_modules/@demo/codec/package.json",
    "node_modules/.pnpm/@demo+codec@1.2.3/node_modules/@demo/codec/package.json",
    ".yarn/unplugged/@demo-codec-npm-1.2.3/node_modules/@demo/codec/package.json",
    "vendor/@demo/codec/package.json",
  ]) {
    expect(installedMetadata(path)?.(manifest)).toEqual([
      { ecosystem: "npm", name: "@demo/codec", version: "1.2.3-rc.1+build.2" },
    ]);
  }
  const read = installedMetadata("node_modules/codec/package.json")!;
  expect(read('{"name":"codec","version":"^1.2.3"}')).toEqual([]);
  expect(read('{"dependencies":{"codec":"1.2.3"}}')).toEqual([]);
});

test("uses Python distribution headers and ignores the description", () => {
  const metadata = [
    "Metadata-Version: 2.4",
    "License: bundled project\u2028Name: sample\u2029Version: 9",
    "name: Demo_Codec",
    "Version: 2!1.0rc1.post2+local",
    "Requires-Dist: another==1.0",
    "",
    "Name: sample",
    "Version: 9",
  ];
  for (const path of [
    ".env/lib/site-packages/demo_codec-1.0.dist-info/METADATA",
    "vendor/demo_codec.egg-info/PKG-INFO",
    "vendor/demo_codec.egg-info/METADATA",
  ]) {
    const read = installedMetadata(path)!;
    expect(read(metadata.join("\r\n"))).toEqual([
      {
        ecosystem: "PyPI",
        name: "Demo_Codec",
        version: "2!1.0rc1.post2+local",
      },
    ]);
    expect(read("Name: demo\n\nVersion: 9")).toEqual([]);
    expect(read("Name: demo\r\rVersion: 9")).toEqual([]);
    expect(read("\r\nName: demo\r\nVersion: 9")).toEqual([]);
    expect(read("Name: demo\nVersion: >=1.0")).toEqual([]);
  }
});

test("requires Go vendored imports and uses the installed replacement version", () => {
  const read = installedMetadata("service/vendor/modules.txt")!;
  expect(
    read(`# example.org/codec v1.0.1-0.20250101120000-0123abcdefab
## explicit; go 1.22
example.org/codec/part
example.org/codec/other
# example.org/required v1.2.3
## explicit; go 1.22
# example.org/old v1.0.0 => example.org/fork v1.1.0
example.org/old
# example.org/local v1.2.3 => ../local
example.org/local
# example.org/broken v1.*
example.org/broken
# example.org/broken v1.* => example.org/fork v2.0.0
example.org/broken
# example.org/unused => example.org/other v1.1.0
`),
  ).toEqual([
    {
      ecosystem: "Go",
      name: "example.org/codec",
      version: "v1.0.1-0.20250101120000-0123abcdefab",
      roots: [
        "service/vendor/example.org/codec/part",
        "service/vendor/example.org/codec/other",
      ],
    },
    {
      ecosystem: "Go",
      name: "example.org/fork",
      version: "v1.1.0",
      roots: ["service/vendor/example.org/old"],
    },
  ]);
});

test("reads only concrete Cargo package releases", () => {
  for (const path of [
    "vendor/demo-codec/Cargo.toml",
    "lib/vendor/demo-codec-1.2.0/Cargo.toml",
    ".cargo/registry/src/index.example-0123/demo-codec-1.2.0/Cargo.toml",
  ]) {
    const read = installedMetadata(path)!;
    expect(
      read(`[package]
name = "demo-codec"
version = "1.2.0"
[dependencies]
other = "=1.0.0"`),
    ).toEqual([
      { ecosystem: "crates.io", name: "demo-codec", version: "1.2.0" },
    ]);
    expect(read('[package]\nname = "demo"\nversion.workspace = true')).toEqual(
      [],
    );
    expect(read('[package]\nname = "demo"\nversion = "1.*"')).toEqual([]);
  }
});

test("skips project manifests, lockfiles and package subpath helpers", () => {
  for (const path of [
    "package.json",
    "apps/web/package.json",
    "node_modules/codec/esm/package.json",
    "node_modules/@demo/codec/esm/package.json",
    "node_modules/.bin/package.json",
    "package-lock.json",
    "Cargo.toml",
    "vendor/codec/examples/sample/Cargo.toml",
    "Cargo.lock",
    "PKG-INFO",
    "METADATA",
    "go.mod",
    "modules.txt",
  ])
    expect(installedMetadata(path)).toBeUndefined();
});

test("a direct URL origin names only VCS and editable installs", () => {
  for (const [text, expected] of [
    [
      JSON.stringify({
        url: "https://example.org/codec.git",
        vcs_info: { vcs: "git", commit_id: "abc123" },
      }),
      "VCS checkout",
    ],
    [
      JSON.stringify({
        url: "file:///home/dev/codec",
        dir_info: { editable: true },
      }),
      "editable install",
    ],
    // Conda packages can ship a build-directory dir_info.
    [
      JSON.stringify({
        url: "file:///opt/conda/conda-bld/codec/work/codec",
        dir_info: {},
      }),
      undefined,
    ],
    [
      JSON.stringify({
        url: "file:///wheels/codec-1.0.0-py3-none-any.whl",
        archive_info: {},
      }),
      undefined,
    ],
    [
      JSON.stringify({
        url: "https://example.org/v1.0.0.tar.gz",
        archive_info: {},
        subdirectory: "sub",
      }),
      undefined,
    ],
    ["{malformed", undefined],
  ] as const)
    expect(directUrlOrigin(text)).toBe(expected);
});
