import { endorSarif } from "./support/endor-import-fixtures.js";
import { snykJson } from "./support/snyk-import-fixtures.js";
import { gzipSync } from "node:zlib";
import { access, symlink, unlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, spyOn, test } from "bun:test";
import { prepareLocalExternalImport } from "../src/external-findings-import.js";
import { readExternalFindings } from "../src/external-findings-read.js";
import { readWizSelection } from "../src/wiz-findings.js";
import {
  expectLookupCancellation,
  localFindingsFixture,
  localReportFixture,
  withSarifRepositories,
} from "./external-findings-local-helpers.js";

const selection = {
  provider: "wiz",
  sourceKey: "example-project/main",
} as const;
const packageRecord = {
  id: "package-occurrence",
  name: "CVE-2026-0001",
  detailedName: "example-package",
  severity: "UNKNOWN",
  vulnerableAsset: { id: "source-branch", type: "REPOSITORY_BRANCH" },
};
const absent = (path: string) =>
  expect(access(path)).rejects.toMatchObject({ code: "ENOENT" });
const report = (remote = "git@git.example.test:example/project.git") =>
  localReportFixture("report", selection, { remote });

test("resolves the repository using the caller's environment and stores the selected package", async () => {
  await using f = await report();
  await f.writeJson([packageRecord]);
  class Workbench {
    get environment() {
      return { ...f.environment, HOME: f.root, USERPROFILE: f.root };
    }
  }
  const prepared = await prepareLocalExternalImport(
    f.file,
    { ...selection, repository: "~/repository" },
    new Workbench(),
  );
  expect(prepared.preview.repository).toBe(f.repository);
  await absent(f.stateDirectory);
  const first = await prepared.import();
  expect(first.counts.created).toBe(1);
  const [stored] = await f.read();
  expect(stored).toMatchObject({
    provider: "wiz",
    sourceKey: selection.sourceKey,
    sourceFindingId: "package-occurrence",
    version: 1,
    assessment: { state: "not_assessed" },
    evidence: {
      severity: "unknown",
      locations: [],
      code_revision: null,
      source_data: packageRecord,
    },
  });
  await f.writeJson([{ ...packageRecord, fixedVersion: "1.0.1" }]);
  expect((await (await f.prepare()).import()).counts.updated).toBe(1);
  expect(await f.read()).toMatchObject([
    {
      id: stored!.id,
      version: 2,
      evidence: { source_data: { fixedVersion: "1.0.1" } },
    },
  ]);
});

test("cancels preparation while the source file read is pending", async () => {
  await using f = await report();
  await f.writeJson([packageRecord]);
  const controller = new AbortController();
  await expectLookupCancellation("readFile", f.file, controller, () =>
    f.prepare({ signal: controller.signal }),
  );
  await absent(f.stateDirectory);
});

test("rejects a repository link that changes after the scanner findings are read", async () => {
  await using fixture = await localFindingsFixture();
  const link = join(fixture.root, "selected");
  const other = join(fixture.root, "other");
  const linkType = process.platform === "win32" ? "junction" : "dir";
  fixture.git("init", "--quiet", other);
  await symlink(fixture.repository, link, linkType);
  const file = join(link, "wiz.json");
  await writeFile(file, JSON.stringify([packageRecord]));

  const reader = await import("../src/external-findings-read.js");
  const read = reader.readExternalFindings;
  using _read = spyOn(reader, "readExternalFindings").mockImplementation(
    async (...args) => {
      const parsed = await read(...args);
      await unlink(link);
      await symlink(other, link, linkType);
      return parsed;
    },
  );
  await expect(
    prepareLocalExternalImport(
      file,
      { repository: link, provider: "wiz", sourceKey: "example/main" },
      { environment: fixture.environment },
    ),
  ).rejects.toThrow("Repository path changed while reading external findings");
  await absent(fixture.stateDirectory);
});

test.each([
  ["named gzip", "github.com", { type: "REPOSITORY_BRANCH" }],
  ["JSON", "git.example.test", { nativeType: "github#repositoryBranch" }],
  [
    "normalized gzip",
    "git.example.test",
    { nativeType: "github#repositoryBranch" },
  ],
] as const)(
  "binds %s package branch URLs to the selected checkout on %s",
  async (format, host, type) => {
    await using f = await report(`git@${host}:example/project.git`);
    const record = {
      ...packageRecord,
      vulnerableAsset: {
        id: "source-branch",
        ...type,
        cloudProviderURL: `https://${host}/Example/Project/tree/feature/imports`,
      },
    };
    if (format === "named gzip")
      await writeFile(
        f.file,
        gzipSync(
          JSON.stringify({
            data: { vulnerabilityFindings: { nodes: [record] } },
          }),
        ),
      );
    else {
      await f.writeJson([record]);
      if (format === "normalized gzip") {
        const { findings: parsed } = await readWizSelection(f.file, "local");
        await writeFile(f.file, gzipSync(JSON.stringify(parsed.findings[0])));
      }
    }
    const prepared = await f.prepare();
    expect(prepared.preview.findings).toMatchObject([
      { evidence: { source_data: record, code_revision: null } },
    ]);
    f.git("remote", "set-url", "origin", `git@${host}:example/other.git`);
    await expect(f.prepare()).rejects.toThrow("does not match");
    await absent(f.stateDirectory);
  },
);

test("retains exact generic repository URLs including group paths and case", async () => {
  await using f = await report(
    "git@git.example.test:example/group/project.git",
  );
  const record = {
    ...packageRecord,
    vulnerableAsset: {
      ...packageRecord.vulnerableAsset,
      cloudProviderURL: "https://git.example.test/example/group/project",
    },
  };
  await f.writeJson([record]);
  const prepared = await f.prepare();
  expect(prepared.preview.findings).toMatchObject([
    { evidence: { source_data: record } },
  ]);
  for (const path of [
    "example/group/other",
    "Example/Group/Project",
    "example/group/project/tree/main",
  ]) {
    f.git("remote", "set-url", "origin", `git@git.example.test:${path}.git`);
    await expect(f.prepare()).rejects.toThrow("does not match");
  }
});

test("inventory provenance survives named and normalized findings, while JSONL needs an explicit platform hint", async () => {
  await using f = await report();
  const repository = {
    id: "source-repository",
    url: "https://git.example.test/Example/Project",
  };
  const inventory = {
    nodes: [
      {
        repository: {
          ...repository,
          url: "https://git.example.test/EXAMPLE/PROJECT",
        },
      },
      { platform: "GITHUB", repository },
      {
        platform: "GITHUB",
        repository: {
          id: "unselected",
          url: "https://other.example.test/example/other",
        },
      },
    ],
  };
  const file = {
    name: "Example finding",
    severity: "HIGH",
    repository,
    filePath: "src/example.ts",
    startLine: 4,
  };
  const sast = { ...file, id: "sast" };
  const iac = { ...file, id: "iac", repository: { id: repository.id } };
  const secret = {
    id: "secret",
    name: "Disclosed token",
    severity: "HIGH",
    resource: {
      type: "REPOSITORY_BRANCH",
      typedProperties: { repository: { id: repository.id } },
      name: "feature/imports",
    },
  };
  const data = {
    versionControlResources: inventory,
    sastFindings: { nodes: [sast, { ...sast, id: "" }] },
    iacFindings: { nodes: [iac] },
    secretInstances: { nodes: [secret] },
  };
  await writeFile(f.file, gzipSync(JSON.stringify({ data })));
  const prepared = await f.prepare();
  const { findings, excluded } = prepared.preview;
  expect(excluded).toHaveLength(1);
  await absent(f.stateDirectory);
  expect((await prepared.import()).counts.created).toBe(3);
  const initial = await f.read();
  for (const source of [sast, iac, secret]) {
    const finding = initial.find(
      (record) => record.sourceFindingId === `${source.id}:${source.id}`,
    )!;
    expect(finding.evidence.source_data).toEqual(source);
    expect(finding.evidence.details!.repository!.url).toBe(
      source === sast
        ? repository.url
        : "https://git.example.test/EXAMPLE/PROJECT",
    );
  }

  await f.writeJson({
    data: {
      versionControlResources: inventory,
      sastFindings: { nodes: findings },
    },
  });
  expect((await (await f.prepare()).import()).counts.unchanged).toBe(3);
  for (const remote of [
    "git@git.example.test:example/other.git",
    "git@other.example.test:example/project.git",
  ]) {
    f.git("remote", "set-url", "origin", remote);
    await expect(f.prepare()).rejects.toThrow("does not match");
  }
  f.git(
    "remote",
    "set-url",
    "origin",
    "git@git.example.test:example/project.git",
  );
  await writeFile(
    f.file,
    findings.map((item) => JSON.stringify(item)).join("\n"),
  );
  await expect(f.prepare()).rejects.toThrow("does not match");
  const hints = await prepareLocalExternalImport(
    f.file,
    { ...selection, repository: f.repository },
    {
      environment: f.environment,
      sourceRepositories: [
        { url: repository.url, platform: "github" },
        { url: "https://git.example.test/EXAMPLE/PROJECT", platform: "github" },
      ],
    },
  );
  expect((await hints.import()).counts.unchanged).toBe(3);
  expect(await f.read()).toEqual(initial);
});

test.each(["endor", "wiz"] as const)(
  "%s retains every Azure repository claim across file and normalized imports",
  async (provider) => {
    const remote = "git@ssh.dev.azure.com:v3/example/project/repo";
    const url = "https://dev.azure.com/example/project/_git/repo";
    const source = { ...selection, provider };
    await using f = await localReportFixture("report.json", source, { remote });
    const enterprise = "https://git.example.test/Example/Project";
    const write = (...urls: string[]) =>
      f.writeJson(
        provider === "endor"
          ? withSarifRepositories(endorSarif(), urls)
          : urls.map((cloudProviderURL, i) => ({
              ...packageRecord,
              id: packageRecord.id + i,
              vulnerableAsset: {
                ...packageRecord.vulnerableAsset,
                cloudProviderURL,
                cloudPlatform:
                  cloudProviderURL === enterprise ? "GITHUB" : undefined,
              },
            })),
      );
    const replay = async () => {
      const { findings } = await readExternalFindings(f.file, source, "local");
      return f.prepareNormalized(findings, { sourceRepositories: [{ url }] });
    };
    await write(url + "2");
    await expect(replay()).rejects.toThrow("does not match");
    const ssh = "ssh://git@ssh.dev.azure.com/v3/example/project/repo";
    await write(url, ssh);
    expect((await f.prepare()).matchesRepositoryRemote).toBe(true);
    await write(url, ssh + ".git");
    await expect(f.prepare()).rejects.toThrow("does not match");

    f.git("remote", "add", "sibling", remote + ".git");
    await write(url + ".git");
    const { findings } = await readExternalFindings(f.file, source, "local");
    findings.findings[0]!.evidence.details = {
      kind: "sast",
      repository: { url },
    };
    await expect(f.prepareNormalized(findings)).rejects.toThrow(
      "does not match",
    );
    if (provider === "wiz") {
      await f.writeJson(findings.findings);
      await expect(f.prepare()).rejects.toThrow("does not match");
      await write(url, enterprise);
      const github = "git@git.example.test:example/";
      f.git("remote", "add", "github", github + "project.git");
      expect((await f.prepare()).matchesRepositoryRemote).toBe(true);
      expect((await replay()).matchesRepositoryRemote).toBe(true);
      f.git("remote", "set-url", "github", github + "other.git");
      await expect(f.prepare()).rejects.toThrow("does not match");
      await expect(replay()).rejects.toThrow("does not match");
    }
  },
);

test("Wiz inventory and replay keep the literal Azure repository name", async () => {
  const url = "https://dev.azure.com/example/project/_git/repo";
  const remote = "git@ssh.dev.azure.com:v3/example/project/repo";
  await using f = await report(remote);
  const id = "repository";
  const finding = { id: "sast", name: "Example", severity: "HIGH" };
  for (const platform of ["AZURE_DEVOPS", "GITHUB"]) {
    const nodes = [url, url + ".git"].map((url) => ({
      platform,
      repository: { id, url },
    }));
    await f.writeJson({
      sastFindings: { nodes: [{ ...finding, repository: { id } }] },
      versionControlResources: { nodes },
    });
    await expect(f.prepare()).rejects.toThrow("conflicting URLs");
  }

  const repository = { id, url: url + ".git" };
  await f.writeJson({
    sastFindings: { nodes: [{ ...finding, repository }] },
  });
  const { findings } = await readWizSelection(f.file, "local");
  const row = findings.findings[0]!;
  row.evidence.details!.repository!.url = url;
  await f.writeJson(row);
  await expect(f.prepare()).rejects.toThrow("does not match");
  delete row.evidence.details;
  await expect(
    f.prepareNormalized(findings, { sourceRepositories: [{ url }] }),
  ).rejects.toThrow("does not match");
});

test("unbound vendor files honor the declared source checkout", async () => {
  await using f = await report("https://github.com/example/project.git");
  for (const [provider, data] of [
    ["endor", endorSarif()],
    ["snyk", snykJson()],
  ] as const) {
    await f.writeJson(data);
    const prepare = (repo: string) =>
      prepareLocalExternalImport(
        f.file,
        {
          ...selection,
          provider,
          repository: f.repository,
          sourceRepositoryUrl: "https://github.com/example/" + repo,
        },
        { environment: f.environment },
      );
    expect((await prepare("project")).preview.findings).toHaveLength(1);
    await expect(prepare("other")).rejects.toThrow(/match/u);
  }
});
