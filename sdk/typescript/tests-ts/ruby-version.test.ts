import { expect, test } from "bun:test";
import { affectedByFrozenVersion } from "../src/validation/advisory.js";

const pkg = { ecosystem: "RubyGems", name: "example" };
const advisory = {
  id: "test-github",
  url: "https://example.invalid/advisory",
  affected: [],
  vulnerabilities: [
    {
      package: { ecosystem: "rubygems", name: pkg.name },
      vulnerable_version_range: ">= 1.2.4, < 1.2.5",
    },
  ],
};

test.each([
  ["1.2.4-arm64-java", true],
  ["1.2.5-arm64-java", false],
  ["1.2.4-x86_64-java-1.8", true],
  ["1.2.4-java", true],
  ["1.2.4-universal-java-1.8", true],
  ["1.2.4-rc1-java", false],
  ["1.2.4-rc1-arm64-java", false],
  ["1.2.4-arm64-javascript", false],
] as const)(
  "checks RubyGems %s against the GitHub range",
  (version, affected) => {
    expect(affectedByFrozenVersion(pkg, version, [advisory])).toBe(affected);
  },
);
