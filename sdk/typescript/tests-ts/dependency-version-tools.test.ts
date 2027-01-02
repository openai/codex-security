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
  expect(compare({ scheme: "semver", left: "v1", right: "v1" })).toEqual({
    order: null,
  });
  expect(
    compare({ scheme: "semver", left: "v1.0.0", right: "v1.0.0" }),
  ).toEqual({ order: 0 });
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
