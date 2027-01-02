import { expect, test } from "bun:test";
import { versionTools } from "../src/validation/version-tools.js";

const tool = (name: string) => versionTools.find((t) => t.name === name)!.run;

const queries = [
  {
    ecosystem: "PyPI",
    name: "Some_Codec",
    query: "some-codec",
    introduced: "1.0rc1",
    fixed: "1.0",
    vulnerable: "1.0rc2",
    patched: "1.0.0",
    other: ["npm"],
  },
  {
    ecosystem: "Packagist:https://repo.example/8",
    name: "sample/module",
    introduced: "0",
    fixed: "1.3.0",
    vulnerable: "1.3.0-RC1",
    patched: "v1.3.0.0",
    other: ["Packagist", "Packagist:https://other.example"],
  },
  {
    ecosystem: "Maven:HTTPS://repo.example:8443/maven2",
    name: "org.example:widget",
    introduced: "0",
    fixed: "1.3.0",
    vulnerable: "1.3.0-alpha1",
    patched: "1.3.0.Final",
    // A named Maven release must not obscure a fix in the range.
    versions: ["r09"],
    other: ["Maven", "Maven:https://other.example"],
  },
];

test.each(queries)("frozen $ecosystem release ordering and scope", (row) => {
  const { ecosystem, name, query = name, introduced, fixed, versions } = row;
  const ranges = [{ type: "ECOSYSTEM", events: [{ introduced }, { fixed }] }];
  const advisories = [
    {
      id: "example",
      url: "https://example.invalid/advisory",
      affected: [{ package: { ecosystem, name }, ranges, versions }],
    },
  ];
  const check = (version: string, pkg = ecosystem + ":" + query) =>
    tool("is-version-affected")({ package: pkg, version }, advisories);
  expect(check(row.vulnerable)).toMatchObject({
    affected: true,
    advisories: [{ id: "example", ranges }],
  });
  expect(check(row.patched)).toMatchObject({ affected: false });
  expect(check("invalid")).toMatchObject({ affected: null });
  for (const other of row.other)
    expect(check(row.vulnerable, other + ":" + query)).toEqual({
      affected: null,
      advisories: [],
    });
});

test("range and ordering queries distinguish an unsupported comparison from exclusion", () => {
  const inRange = tool("version-in-range");
  expect(
    inRange({ scheme: "pep440", version: "1.1+cpu", range: ">=1.0,!=1.1" }),
  ).toEqual({ inRange: false });
  expect(inRange({ scheme: "pep440", version: "1.1", range: "~=1.0" })).toEqual(
    { inRange: null },
  );
  const compare = tool("compare-versions");
  expect(
    compare({ scheme: "semver", left: "1.0.0+cpu", right: "1.0.0" }),
  ).toEqual({ order: 0 });
  expect(compare({ scheme: "rpm", left: "1", right: "2" })).toEqual({
    order: null,
  });
});

test("a version query needs exactly one package or sink selector", () => {
  const affected = tool("is-version-affected");
  for (const selection of [{}, { package: "npm:example", sinkId: "s" }])
    expect(() => affected({ version: "1.0.0", ...selection })).toThrow(
      "Supply either package or sinkId",
    );
  expect(affected({ version: "1.0.0", sinkId: "s" })).toMatchObject({
    affected: null,
    reason: "Unknown sinkId in this investigation.",
  });
});
