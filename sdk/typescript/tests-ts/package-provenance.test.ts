import { expect, test } from "bun:test";
import { assertExpectedGitHead } from "../scripts/package-provenance.mjs";

test("only release packages must declare the expected commit", () => {
  const commit = "a".repeat(40);
  assertExpectedGitHead({}, undefined);
  assertExpectedGitHead({ gitHead: commit }, commit);
  expect(() => assertExpectedGitHead({}, commit)).toThrow(/gitHead/);
  expect(() =>
    assertExpectedGitHead({ gitHead: "b".repeat(40) }, commit),
  ).toThrow(/gitHead/);
  expect(() => assertExpectedGitHead({ gitHead: "main" }, "main")).toThrow(
    /commit SHA/,
  );
});
