import { endorSarif } from "./support/endor-import-fixtures.js";
import { snykJson } from "./support/snyk-import-fixtures.js";
import { gzipSync } from "node:zlib";
import * as fs from "node:fs/promises";
import { access, rename, symlink, unlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { expect, spyOn, test } from "bun:test";
import { prepareLocalExternalImport } from "../src/external-findings-import.js";
import {
  listLocalExternalImports,
  prepareNormalizedLocalImport,
} from "../src/external-findings-local.js";
import { readExternalFindings } from "../src/external-findings-read.js";
import { runWorkbench } from "../src/runtime.js";
import { readWizSelection } from "../src/wiz-findings.js";
import {
  expectLookupCancellation,
  localFindingsFixture,
  localReportFixture,
  withSarifRepositories,
} from "./external-findings-local-helpers.js";
import { importedAlert } from "./support/github-import-fixtures.js";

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

test("a deferred import rechecks the previewed checkout before storing findings", async () => {
  await using f = await report();
  await using other = await report();
  await f.writeJson([packageRecord]);
  const prepared = await f.prepare();
  const normalized = await prepareNormalizedLocalImport(
    { read: 1, findings: prepared.preview.findings, excluded: [] },
    { ...selection, repository: f.repository },
    { environment: f.environment },
  );
  const original = join(f.root, "original");
  await rename(f.repository, original);
  await expect(prepared.import()).rejects.toThrow("Repository path changed");
  await rename(other.repository, f.repository);
  for (const pending of [prepared, normalized])
    await expect(pending.import()).rejects.toThrow("Repository path changed");
  await absent(f.stateDirectory);
  await rename(f.repository, other.repository);
  await rename(original, f.repository);
  expect((await prepared.import()).counts.created).toBe(1);
});

test("a deferred GitHub import rechecks effective remotes and Git metadata", async () => {
  const remote = "https://github.com/example/project";
  await using f = await localReportFixture(
    "alerts.json",
    { provider: "github", sourceKey: "example/project" },
    { remote },
  );
  await using other = await localFindingsFixture({ remote });
  await f.writeJson([importedAlert()]);
  const prepared = await f.prepare();
  const normalized = await f.prepareNormalized(prepared.preview);
  const redirected = "https://other.example.test/example/project";
  for (const pending of [prepared, normalized])
    pending.preview.findings[0]!.evidence.details!.repository!.url = redirected;

  f.git("remote", "set-url", "origin", redirected);
  for (const pending of [prepared, normalized])
    await expect(pending.import()).rejects.toThrow(
      "does not match a configured remote",
    );
  f.git("remote", "remove", "origin");
  await expect(prepared.import()).rejects.toThrow("remotes changed");
  f.git("remote", "add", "origin", remote);
  const marker = join(f.repository, ".git");
  const original = join(f.root, "original.git");
  await rename(marker, original);
  await rename(join(other.repository, ".git"), marker);
  await expect(prepared.import()).rejects.toThrow("Repository path changed");
  await absent(f.stateDirectory);
  await rename(marker, join(other.repository, ".git"));
  await rename(original, marker);
  expect((await prepared.import()).counts.created).toBe(1);
  expect((await f.read())[0]?.evidence.details?.repository?.url).toBe(remote);
});

test.each(["directory", "metadata", "origin", "late origin"] as const)(
  "a checkout %s change after workbench dispatch leaves no findings or import history",
  async (change) => {
    const remote = "https://github.com/example/project";
    const source = {
      provider: "github",
      sourceKey: "example/project",
    } as const;
    await using f = await localReportFixture("alerts.json", source, { remote });
    await using other = await localFindingsFixture({ remote });
    const alert = importedAlert();
    await f.writeJson([alert]);
    const { repository, environment } = f;
    const setOrigin = (url: string) =>
      f.git("remote", "set-url", "origin", url);
    async function swapCheckout() {
      async function swap(first: string, second: string) {
        const temporary = join(f.root, "swap");
        await rename(first, temporary);
        await rename(second, first);
        await rename(temporary, second);
      }
      // When changing just the directory, put each .git back at its original path.
      if (change === "directory") await swap(repository, other.repository);
      await swap(join(repository, ".git"), join(other.repository, ".git"));
    }
    let switched = false;
    const prepared = await prepareLocalExternalImport(
      f.file,
      { ...source, repository },
      {
        environment,
        runWorkbench: async (options, args, payload) => {
          if (!switched && change !== "metadata") {
            // The helper has written the rows and is waiting for commit approval.
            const verify = options.verifyImport!;
            options.verifyImport = async () => {
              using writer = new DatabaseSync(
                join(f.stateDirectory, "workbench.sqlite3"),
              );
              expect(() => writer.exec("BEGIN IMMEDIATE")).toThrow(/locked/i);
              if (change === "origin")
                setOrigin("https://other.example.test/example/project");
              switched = true;
              await verify();
              // Change the directory while the helper waits for the reply,
              // even after the parent finished its last check.
              if (change === "directory") await swapCheckout();
              if (change === "late origin")
                setOrigin("https://other.example.test/example/project");
            };
          } else if (!switched) {
            await swapCheckout();
            switched = true;
          }
          return runWorkbench(options, args, payload);
        },
      },
    );
    await expect(prepared.import()).rejects.toThrow(
      /Repository path changed|does not match a configured remote|checkout changed/i,
    );
    expect(switched).toBe(true);
    expect(await f.read()).toEqual([]);
    expect(
      await listLocalExternalImports({ repository }, { environment }),
    ).toEqual([]);

    if (change === "origin" || change === "late origin") setOrigin(remote);
    else await swapCheckout();
    const saved = await prepared.import();
    expect(saved.counts.created).toBe(1);
    expect(saved.findings[0]).toMatchObject({
      repository,
      evidence: { url: alert.url },
    });
    expect((await prepared.import()).counts.unchanged).toBe(1);
    expect(await f.read()).toEqual(saved.findings);
  },
);

test("a recreated directory cannot reuse the previewed checkout's inode", async () => {
  await using f = await report();
  await f.writeJson([packageRecord]);
  const prepared = await f.prepare();
  const before = await fs.stat(f.repository, { bigint: true });
  const original = join(f.root, "previous");
  await rename(f.repository, original);
  await fs.mkdir(f.repository);
  await rename(join(original, ".git"), join(f.repository, ".git"));
  // Model immediate inode reuse without depending on the filesystem allocator.
  const stat = fs.stat;
  using _stat = spyOn(fs, "stat").mockImplementation((async (
    ...args: Parameters<typeof stat>
  ) => {
    const result = await stat(...args);
    if (args[0] === f.repository && args[1]?.bigint)
      Object.defineProperties(result, {
        ino: { value: before.ino },
        birthtimeNs: { value: before.birthtimeNs + 1n },
      });
    return result;
  }) as typeof stat);
  await expect(prepared.import()).rejects.toThrow("Repository path changed");
  await absent(f.stateDirectory);
});

test("local file preparation captures the state directory before reading", async () => {
  await using f = await report();
  await f.writeJson([packageRecord]);
  const environment = { ...f.environment };
  const pending = prepareLocalExternalImport(
    f.file,
    { ...selection, repository: f.repository },
    { environment },
  );
  environment.CODEX_SECURITY_STATE_DIR = join(f.root, "other-state");
  expect((await (await pending).import()).counts.created).toBe(1);
  expect(await f.read()).toHaveLength(1);
  await absent(environment.CODEX_SECURITY_STATE_DIR);
});

test("a deferred import refuses a redirected state directory link", async () => {
  await using f = await report();
  await f.writeJson([packageRecord]);
  const other = join(f.root, "other");
  const link = join(f.root, "selected-state");
  const type = process.platform === "win32" ? "junction" : "dir";
  for (const path of [f.stateDirectory, other])
    await fs.mkdir(path, { mode: 0o700 });
  await symlink(f.stateDirectory, link, type);
  const prepared = await prepareLocalExternalImport(
    f.file,
    { ...selection, repository: f.repository },
    { environment: { ...f.environment, CODEX_SECURITY_STATE_DIR: link } },
  );
  await unlink(link);
  await symlink(other, link, type);
  await expect(prepared.import()).rejects.toThrow("state directory changed");
  expect(await fs.readdir(other)).toEqual([]);
  expect(await fs.readdir(f.stateDirectory)).toEqual([]);
  await unlink(link);
  await symlink(f.stateDirectory, link, type);
  expect((await prepared.import()).counts.created).toBe(1);
});

test.skipIf(process.platform !== "linux")(
  "state aliases preserve distinct POSIX paths that display as U+FFFD",
  async () => {
    await using f = await report();
    await f.writeJson([packageRecord]);
    const raw = (byte: number) =>
      Buffer.concat([Buffer.from(f.root + "/"), Buffer.from([byte])]);
    const sibling = join(f.root, "\ufffd");
    for (const directory of [raw(0xfe), raw(0xff), sibling])
      await fs.mkdir(directory, { mode: 0o700 });
    await symlink(raw(0xfe), f.stateDirectory);
    const prepared = await f.prepare();
    await unlink(f.stateDirectory);
    await symlink(raw(0xff), f.stateDirectory);
    await expect(prepared.import()).rejects.toThrow("state directory changed");
    await unlink(f.stateDirectory);
    await symlink(raw(0xfe), f.stateDirectory);
    expect((await prepared.import()).counts.created).toBe(1);
    expect(await f.read()).toHaveLength(1);
    expect(await fs.readdir(raw(0xff))).toEqual([]);
    expect(await fs.readdir(sibling)).toEqual([]);
  },
);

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
  const replay = () =>
    f.prepareNormalized(findings, { sourceRepositories: [{ url }] });
  delete row.evidence.details;
  await expect(replay()).rejects.toThrow("does not match");

  f.git("remote", "add", "sibling", remote + ".git");
  const asset = { type: "REPOSITORY_BRANCH", cloudProviderURL: url };
  row.evidence.source_data!["vulnerableAsset"] = asset;
  row.evidence.details = { kind: "sast", repository: { url } };
  await expect(f.prepareNormalized(findings)).rejects.toThrow("does not match");
  row.evidence.details.scanner_origin = "CxSAST";
  await expect(f.prepareNormalized(findings)).rejects.toThrow("does not match");
  delete row.evidence.details;
  await expect(replay()).rejects.toThrow("does not match");
  asset.cloudProviderURL = repository.url;
  expect((await replay()).matchesRepositoryRemote).toBe(true);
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
