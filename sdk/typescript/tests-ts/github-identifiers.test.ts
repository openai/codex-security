import { expect, test } from "bun:test";
import { GHSA_ID, githubRepositoryParts } from "../src/github-identifiers.js";

test("accepts mixed ASCII case in repository and advisory identifiers", () => {
  expect(githubRepositoryParts("Example/Kit.ts")).toEqual([
    "Example",
    "Kit.ts",
  ]);
  expect(GHSA_ID.test("GhSa-aBcD-1234-kS56")).toBe(true);
});

test("rejects non-ASCII case equivalents in GitHub identifiers", () => {
  expect(githubRepositoryParts("Example/Kit")).toBeUndefined();
  expect(githubRepositoryParts("ſample/project")).toBeUndefined();
  expect(GHSA_ID.test("GHſA-abcd-1234-5678")).toBe(false);
  expect(GHSA_ID.test("GHSA-abcd-1234-K567")).toBe(false);
});
