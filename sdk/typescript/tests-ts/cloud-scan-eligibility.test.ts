import { describe, expect, test } from "bun:test";
import { join } from "node:path";
import { readFile } from "node:fs/promises";
import type { LoadedContract } from "../src/contract.js";
import {
  cloudRepositoryIdentity,
  requireCloudScanEligibility,
} from "../src/cloud-scan-eligibility.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
async function contract(): Promise<LoadedContract> {
  const root = join(PLUGIN_ROOT, "examples", "completed-scan");
  const manifest = JSON.parse(
    await readFile(join(root, "scan-manifest.json"), "utf8"),
  );
  const findings = JSON.parse(
    await readFile(join(root, "findings.json"), "utf8"),
  );
  manifest.scan.target.repositoryPath = ".";
  return {
    manifest,
    findings,
    mode: manifest.scan.mode,
    review: manifest.scan.review,
  };
}
describe("native Cloud repository identity", () => {
  test("preserves path case on hosts with case-sensitive repositories", () => {
    expect(cloudRepositoryIdentity("ssh://Git.Example.org/Team/Repo.git")).toBe(
      "git.example.org/Team/Repo",
    );
    expect(cloudRepositoryIdentity("ssh://git.example.org/team/repo.git")).toBe(
      "git.example.org/team/repo",
    );
  });
  test.each([
    "team/%2e%2e/team/repo",
    "team/../team/repo",
    "%2e/repo",
    "team/%2E%2e",
    "team/repo%2fsubpath",
    "team/repo?branch=main",
  ])("rejects ambiguous raw path %s", (path) => {
    expect(() =>
      cloudRepositoryIdentity("ssh://git.example.org/" + path),
    ).toThrow();
  });
});
describe("native Cloud scope eligibility", () => {
  test.each([
    "https://github.com/example/repo.git/",
    "https://github.com/example/repo/",
    "ssh://github.com/example/repo.git/",
  ])("matches saved trailing-slash repository identity %s", async (remote) => {
    const input = await contract();
    input.manifest.scan.target.remote = remote;
    expect(requireCloudScanEligibility(input)).toBe("github.com/example/repo");
  });
  test.each(["git_diff", "directory_snapshot"] as const)(
    "rejects %s imports",
    async (kind) => {
      const input = await contract();
      input.manifest.scan.target.kind = kind;
      expect(() => requireCloudScanEligibility(input)).toThrow(
        "full-repository SCM",
      );
    },
  );
  test("permits a tracked dirty snapshot without pretending it is committed bytes", async () => {
    const input = await contract();
    input.manifest.scan.target.kind = "git_worktree";
    expect(requireCloudScanEligibility(input)).toBe("github.com/example/repo");
    delete input.manifest.scan.target.snapshotDigest;
    expect(() => requireCloudScanEligibility(input)).toThrow(
      "snapshot identity",
    );
  });
  test("checks both review exclusions and manifest scope", async () => {
    const input = await contract();
    input.review.excludedPaths = ["src"];
    expect(() => requireCloudScanEligibility(input)).toThrow("scoped");
    input.review.excludedPaths = [];
    input.manifest.scan.scope.includePaths = ["src"];
    expect(() => requireCloudScanEligibility(input)).toThrow("scoped");
  });
  test("accepts full deep repository coverage and SSH provenance", async () => {
    const input = await contract();
    input.mode = "deep_repository";
    input.manifest.scan.target.remote = "ssh://github.com/Example/Repo.git";
    expect(requireCloudScanEligibility(input)).toBe("github.com/example/repo");
  });
});
