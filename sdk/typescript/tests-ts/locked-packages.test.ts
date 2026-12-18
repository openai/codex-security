import { expect, test } from "bun:test";
import { lockfileParser } from "../src/locked-packages.js";

test("uv pins come from PyPI package records, including versions selected by different markers", () => {
  const lock = `
[[package]]
name = "app"
version = "1.0.0"
source = { editable = "." }
dependencies = [{name = "codec"}]
[[package]]
name = "codec"
version = "1.0rc1"
source = { registry = "https://pypi.org/simple" }
resolution-markers = ["python_full_version < '3.13'"]
[[package]]
name = "codec"
version = "2.0"
source = { registry = "https://pypi.org/simple/" }
[[package]]
name = "codec"
version = "3.0"
source = { registry = "https://packages.example/simple" }
`;
  expect(lockfileParser("tools/uv.lock")!(lock)).toEqual([
    { ecosystem: "PyPI", name: "codec", version: "1.0rc1" },
    { ecosystem: "PyPI", name: "codec", version: "2.0" },
  ]);
});

test("Cargo pins exclude workspace and Git sources with the same name", () => {
  const lock = `
[[package]]
name = "codec"
version = "1.0.0"
[[package]]
name = "codec"
version = "2.0.0"
source = "git+https://example.org/codec"
[[package]]
name = "codec"
version = "3.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
`;
  expect(lockfileParser("Cargo.lock")!(lock)).toEqual([
    { ecosystem: "crates.io", name: "codec", version: "3.0.0" },
  ]);
});

test("go.mod honors excludes, local forks and version-specific replacements", () => {
  const mod = `
module example.org/app
require example.org/unmodified v1.0.1
require (
  example.org/codec v1.2.3 // indirect
  example.org/skip v1.0.0
  example.org/a v0.0.0
  example.org/b v1.0.0
)
exclude example.org/skip v1.0.0
replace example.org/codec => example.org/wildcard v1.0.1
replace (
  example.org/codec v1.2.3 => example.org/fork v1.2.4
  example.org/a => ../local
  example.org/b v1.0.0 => "C:/my packages/other"
)`;
  expect(lockfileParser("server/go.mod")!(mod)).toEqual([
    { ecosystem: "Go", name: "example.org/unmodified", version: "v1.0.1" },
    { ecosystem: "Go", name: "example.org/fork", version: "v1.2.4" },
  ]);
});

test("keeps go.mod separators inside quoted local replacements", () => {
  const mod = [
    "module example.org/app",
    "require example.org/codec v1.2.3",
    'require "example.org/other" v1.0.0 // ignore unmatched " in comment',
    "require example.org/second v1.0.0",
    'replace example.org/second => "../copy \\" // mirror"// checkout',
    'replace "example.org/codec" => "C:\\\\copy => mirror" // local checkout',
  ].join("\n");
  expect(lockfileParser("go.mod")!(mod)).toEqual([
    { ecosystem: "Go", name: "example.org/other", version: "v1.0.0" },
  ]);
});

test("broken lockfiles report parse failures instead of partial inventories", () => {
  for (const [path, text] of [
    ["uv.lock", "[[package"],
    [
      "uv.lock",
      `[[package]]
name = "codec"
version = ">=2.0"
source = {registry = "https://pypi.org/simple"}`,
    ],
    ["Cargo.lock", "package = 1"],
    ["go.mod", "require (\nexample.org/lib v1.0.0"],
    ["go.mod", "require example.org/lib latest"],
    ["go.mod", 'replace example.org/lib => "../copy ' + '\\"'.repeat(1000)],
  ] as const) {
    const parse = lockfileParser(path);
    expect(parse).toBeDefined();
    expect(() => parse!(text)).toThrow();
  }
});
