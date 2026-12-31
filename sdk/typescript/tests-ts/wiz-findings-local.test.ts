import { writeFile } from "node:fs/promises";
import { gzipSync } from "node:zlib";
import { expect, test } from "bun:test";
import { readWizSelection } from "../src/wiz-findings.js";
import { prepareNormalizedLocalImport } from "../src/external-findings-local.js";
import {
  createAndReplayFinding,
  localReportFixture,
  updateStoredFinding,
} from "./external-findings-local-helpers.js";

import { csvReport, csvRow as row } from "./support/wiz-csv-fixture.js";

test("mixed reports bind the local package by cloudPlatform while skipping unusable SAST inventory", async () => {
  await using fixture = await localReportFixture(
    "wiz.json",
    { provider: "wiz", sourceKey: "example-project" },
    { remote: "git@git.example.test:example/project.git" },
  );
  const asset = {
    id: "branch",
    type: "REPOSITORY_BRANCH",
    cloudPlatform: "GitHub",
    cloudProviderURL:
      "https://git.example.test/Example/Project/tree/feature/ref",
  };
  const finding = {
    id: "package-occurrence",
    name: "CVE-2099-0001",
    detailedName: "example-package",
    severity: "HIGH",
    vulnerableAsset: asset,
  };
  const foreign = {
    id: "other",
    name: "bad\0name",
    url: "https://git.example.test/example/other",
  };
  const sast = {
    id: "sast",
    name: "SAST",
    severity: "HIGH",
    repository: { id: foreign.id },
  };
  await fixture.writeJson({
    vulnerabilityFindings: { nodes: [finding] },
    sastFindings: { nodes: [sast, sast] },
    versionControlResources: {
      nodes: [{ repository: foreign, platform: "GITHUB" }],
    },
  });
  const prepared = await fixture.prepare();
  expect(prepared.preview.excluded.map((row) => row.position)).toEqual([2, 3]);
  await prepared.import();
  expect(await fixture.read()).toMatchObject([
    {
      sourceFindingId: "package-occurrence",
      evidence: { source_data: finding },
    },
  ]);
  asset.cloudProviderURL = "https://git.example.test/example/other/tree/main";
  await fixture.writeJson(finding);
  await expect(fixture.prepare()).rejects.toThrow("does not match");
  const replay = () =>
    prepareNormalizedLocalImport(
      prepared.preview,
      {
        repository: fixture.repository,
        provider: "wiz",
        sourceKey: "example-project",
      },
      { environment: fixture.environment },
    );
  expect((await replay()).matchesRepositoryRemote).toBe(true);
  fixture.git(
    "remote",
    "set-url",
    "origin",
    "git@git.example.test:example/other.git",
  );
  await expect(replay()).rejects.toThrow("does not match");
});

test("CSV and its normalized replay bind to the original GitHub Enterprise repository", async () => {
  await using fixture = await localReportFixture(
    "wiz.csv",
    { provider: "wiz", sourceKey: "example-project:main" },
    { remote: "git@git.example.test:example/project.git" },
  );
  const source = {
    ...row,
    CloudProviderURL:
      "https://Git.Example.test/Example/Project/tree/feature/imports",
  };
  const write = (data: Record<string, string>) =>
    writeFile(fixture.file, csvReport([data]));
  const project = async () => {
    const { findings: parsed } = await readWizSelection(fixture.file, "cloud");
    await writeFile(fixture.file, gzipSync(JSON.stringify(parsed.findings[0])));
  };
  await write({
    ...source,
    CloudProviderURL: "https://other.example.test/Example/Project/tree/main",
  });
  await expect(fixture.prepare()).rejects.toThrow("does not match");
  await write(source);
  const stored = await createAndReplayFinding(fixture);
  expect(stored.sourceFindingId).toBe(row["ID"]!);
  expect(stored.evidence).toMatchObject({
    locations: [{ path: "package-lock.json", line: null }],
    branch: null,
    code_revision: null,
    source_data: { format: "wiz-code-vulnerability-csv", row: source },
  });
  await write({
    ...source,
    CloudProviderURL: "https://Git.Example.test/Example/Other/tree/main",
  });
  await project();
  await expect(fixture.prepare()).rejects.toThrow("does not match");
  expect(await fixture.read()).toEqual([stored]);
  const sparse = {
    ...source,
    Severity: "UNKNOWN",
    Description: "",
    LocationPath: "",
    Version: "",
    FixedVersion: "",
  };
  await write(sparse);
  await project();
  const updated = await updateStoredFinding(fixture, stored);
  expect(updated.evidence).toMatchObject({
    description: null,
    severity: "unknown",
    locations: [],
    packages: [
      {
        name: "example-package",
        installed_version: null,
        manifest_path: null,
        fixed_versions: [],
      },
    ],
    source_data: { format: "wiz-code-vulnerability-csv", row: sparse },
  });
  expect(updated.evidence).not.toHaveProperty("remediation");
});
