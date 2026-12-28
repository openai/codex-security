import { expect, test } from "bun:test";
import { lockfileParser, pythonPackages } from "../src/locked-packages.js";

test.each(["pypi.org", "pypi.python.org"])("uv reads pins from %s", (host) => {
  const lock = `
[[package]]
name = "app"
version = "1.0.0"
source = { editable = "." }
dependencies = [{name = "codec"}]
[[package]]
name = "codec"
version = "1.0rc1"
source = { registry = "https://${host}/simple" }
resolution-markers = ["python_full_version < '3.13'"]
[[package]]
name = "codec"
version = "2.0"
source = { registry = "https://${host}/simple/" }
[[package]]
name = "codec"
version = "3.0"
source = { registry = "https://${host}.example/simple" }
`;
  expect(lockfileParser("tools/uv.lock")!(lock)).toEqual([
    { ecosystem: "PyPI", name: "codec", version: "1.0rc1" },
    { ecosystem: "PyPI", name: "codec", version: "2.0" },
  ]);
});

test.each([
  [
    "poetry.lock",
    ["private"],
    `
[[package]]
name = "codec"
version = "1.0"
[[package]]
name = "private"
version = "2.0"
source = { type = "legacy", url = "https://pypi.example.org/simple" }
[[package]]
name = "fork"
version = "3.0"
source = { type = "git", url = "https://example.org/fork.git" }
`,
  ],
  [
    "pdm.lock",
    [],
    `
[[package]]
name = "codec"
version = "1.0"
[[package]]
name = "fork"
version = "3.0"
git = "https://example.org/fork.git"
[[package]]
name = "local"
version = "4.0"
path = "./local"
`,
  ],
  [
    "pylock.toml",
    ["private"],
    `
[[packages]]
name = "codec"
version = "1.0"
[[packages]]
name = "private"
version = "2.0"
index = "https://pypi.example.org/simple"
[[packages]]
name = "fork"
version = "3.0"
vcs = { type = "git", url = "https://example.org/fork.git" }
[[packages]]
name = "local"
directory = { path = "./local" }
`,
  ],
  [
    "Pipfile.lock",
    ["private"],
    JSON.stringify({
      _meta: {
        sources: [
          { name: "pypi", url: "https://pypi.org/simple" },
          { name: "internal", url: "https://pypi.example.org/simple" },
        ],
      },
      default: { codec: { version: "==1.0" } },
      develop: {
        private: { index: "internal", version: "==2.0" },
        fork: { git: "https://example.org/fork.git", ref: "abc" },
        local: { path: "./local" },
      },
    }),
  ],
])(
  "%s lists PyPI releases and reports private ones",
  (path, reported, lock) => {
    const skipped: string[] = [];
    expect(lockfileParser(path)).toBe(pythonPackages);
    expect(pythonPackages(lock, (pin) => skipped.push(pin.name))).toEqual([
      { ecosystem: "PyPI", name: "codec", version: "1.0" },
    ]);
    expect(skipped).toEqual(reported);
  },
);

test("Gradle lists the releases locked for any configuration", () => {
  const lock = `# This is a Gradle generated file for dependency locking.
com.example:codec_2.13:1.2.3-jre=compileClasspath,runtimeClasspath
empty=annotationProcessor
`;
  expect(lockfileParser("gradle.lockfile")!(lock)).toEqual([
    {
      ecosystem: "Maven",
      name: "com.example:codec_2.13",
      version: "1.2.3-jre",
    },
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
  "example.org/shared" "v1.0.0"
  example.org/copy v1.0.0
  example.org/windows v1.0.0
)
exclude example.org/skip v1.0.0
replace example.org/codec => example.org/wildcard v1.0.1
replace (
  example.org/codec v1.2.3 => example.org/fork v1.2.4
  example.org/a => ../local
  example.org/b v1.0.0 => "C:/my packages/other"
  example.org/windows => "C:\\\\local packages\\\\lib"
  example.org/shared => "//server/share/lib[abc,def]/{fork}" // comment with a stray "
  "example.org/copy" => "../copy \\" => mirror"
)`;
  expect(lockfileParser("server/go.mod")!(mod)).toEqual([
    { ecosystem: "Go", name: "example.org/unmodified", version: "v1.0.1" },
    { ecosystem: "Go", name: "example.org/fork", version: "v1.2.4" },
  ]);
});

test("go.mod skips workspace modules that have no download path", () => {
  const mod = `module example.org/api
require (
  example.org/lib v1.0.0
  shared v0.0.0
  tools/gen.v2 v0.0.0
  fork v0.0.0
)
replace fork => example.org/fork v1.2.0`;
  const warnings: string[] = [];
  const parse = lockfileParser("api/go.mod", (message) =>
    warnings.push(message),
  )!;
  expect(parse(mod)).toEqual([
    { ecosystem: "Go", name: "example.org/lib", version: "v1.0.0" },
    { ecosystem: "Go", name: "example.org/fork", version: "v1.2.0" },
  ]);
  expect(warnings).toHaveLength(1);
  expect(warnings[0]).toContain("api/go.mod");
  expect(warnings[0]).toContain("2 requirements");
  expect(warnings[0]).toContain("go.work");
  warnings.length = 0;
  parse(mod + "\nexclude shared v0.0.0\nreplace tools/gen.v2 => ../gen");
  expect(warnings).toEqual([]);
});

test("go.mod matches escaped names and versions before applying replacements", () => {
  const mod = String.raw`module example.org/app
require(
  example.org/lib v1.0.0
  example.org/other v1.0.0
)
replace "example.org/l\x69b" "v1.\060.0" => "example.org/f\u006frk" v1.2.0
replace "example.org/other v1.0.0" => ../local`;
  expect(lockfileParser("go.mod")!(mod)).toEqual([
    { ecosystem: "Go", name: "example.org/fork", version: "v1.2.0" },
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
    [
      "uv.lock",
      '[[package]]\nname = "private"\nsource = { registry = "https://private.example" }',
    ],
    ["Cargo.lock", "package = 1"],
    ["yarn.lock", "<<<<<<< HEAD"],
    ["yarn.lock", "__metadata:\n  version: 8\n<<<<<<< HEAD"],
    ["bun.lock", '{ "packages": {'],
    ["poetry.lock", ""],
    ["Pipfile.lock", "{}"],
    ["gradle.lockfile", "<<<<<<< HEAD"],
    ["go.mod", "require (\nexample.org/lib v1.0.0"],
    ["go.mod", "require example.org/lib latest"],
    ["go.mod", "require shared latest"],
    ["go.mod", 'replace example.org/lib => "../unclosed'],
    ["go.mod", 'replace example.org/lib => "../bad\\q"'],
    ["go.mod", 'replace example.org/lib => "../local" v1.0.0'],
    ["go.mod", 'replace example.org/lib => "example.org/fork v1.0.0"'],
    ["go.mod", 'require example.org/lib"v1.0.0"'],
    ["go.mod", 'require "example.org/lib v1.0.0"'],
    ["go.mod", 'replace example.org/lib =>"../local"'],
    ["go.mod", 'replace example.org/lib "=>" "../local"'],
    ["go.mod", 'require (\nexample.org/lib v1.0.0\n")"'],
  ] as const) {
    const parse = lockfileParser(path);
    expect(parse).toBeDefined();
    expect(() => parse!(text)).toThrow();
  }
});

test("quoted retract intervals do not invalidate requirements", () => {
  for (const directive of [
    'retract ["v1.0.0","v1.0.1"]',
    'retract (\n[v1.0.0,"v1.0.1"]\n)',
  ]) {
    const mod = `module example.org/app
require example.org/lib v1.0.0
${directive}`;
    expect(lockfileParser("go.mod")!(mod)).toEqual([
      { ecosystem: "Go", name: "example.org/lib", version: "v1.0.0" },
    ]);
  }
});
