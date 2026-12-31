import { expect, test } from "bun:test";
import { versionTools } from "../src/validation/version-tools.js";

const tool = (name: string) => versionTools.find((t) => t.name === name)!.run;

test("frozen Python intervals use release ordering and normalized package names", () => {
  const ranges = [
    { type: "ECOSYSTEM", events: [{ introduced: "1.0rc1" }, { fixed: "1.0" }] },
  ];
  const advisories = [
    {
      id: "example",
      url: "https://example.invalid/advisory",
      sha256: "a".repeat(64),
      affected: [
        { package: { ecosystem: "PyPI", name: "Some_Codec" }, ranges },
      ],
    },
  ];
  const check = (version: string, pkg = "PyPI:some-codec") =>
    tool("is-version-affected")({ package: pkg, version }, advisories);
  expect(check("1.0rc2")).toMatchObject({
    affected: true,
    advisories: [{ id: "example", ranges }],
  });
  expect(check("1.0.0")).toMatchObject({ affected: false });
  expect(check("1.0rc2", "npm:some-codec")).toMatchObject({ affected: null });
  expect(check("invalid")).toMatchObject({ affected: null });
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

test.each([
  [
    "Packagist",
    "https://repo.example/8",
    "sample/module",
    "1.3.0-RC1",
    "v1.3.0.0",
  ],
  [
    "Maven",
    "HTTPS://repo.example:8443/maven2",
    "org.example:widget",
    "1.3.0-alpha1",
    "1.3.0.Final",
  ],
] as const)(
  "%s version queries stay scoped to the OSV repository",
  (base, repository, name, vulnerable, fixed) => {
    const ecosystem = `${base}:${repository}`;
    const ranges = [
      { type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "1.3.0" }] },
    ];
    const advisories = [
      {
        id: "SAMPLE",
        url: "https://example.invalid/advisory",
        affected: [
          {
            package: { ecosystem, name },
            ranges,
            // A named Maven release must not obscure a fix in the range.
            versions: base === "Maven" ? ["r09"] : [],
          },
        ],
      },
    ];
    const check = (version: string, registry = ecosystem) =>
      tool("is-version-affected")(
        { package: `${registry}:${name}`, version },
        advisories,
      );
    expect(check(vulnerable)).toMatchObject({
      affected: true,
      advisories: [{ id: "SAMPLE", ranges }],
    });
    expect(check(fixed)).toMatchObject({ affected: false });
    for (const other of [base, `${base}:https://other.example`])
      expect(check(vulnerable, other)).toEqual({
        affected: null,
        advisories: [],
      });
  },
);
