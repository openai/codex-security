import { expect } from "bun:test";
import type { ExternalFindings } from "../src/external-findings.js";
import {
  prepareLocalExternalImport,
  type LocalExternalImportOptions,
} from "../src/external-findings-import.js";
import {
  type LocalExternalImportDependencies,
  listLocalExternalFindings,
  prepareNormalizedLocalImport,
  type StoredExternalFinding,
} from "../src/external-findings-local.js";
import { execFileSync } from "node:child_process";
import { mkdir, mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import { gzipSync } from "node:zlib";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { sonarGitTestEnvironment } from "./support/sonar-import-fixtures.js";

/** Real Git checkout and separate state, shared by normalized and vendor import tests. */
type Checkout = {
  remote?: string;
  environment?: NodeJS.ProcessEnv;
  isolatedGit?: boolean;
};

type ImportOverrides = Partial<LocalExternalImportOptions> &
  Pick<LocalExternalImportDependencies, "sourceRepositories">;

export async function localFindingsFixture(options: Checkout = {}) {
  const root = await mkdtemp(
    join(await realpath(tmpdir()), "codex-security-external-local-"),
  );
  const repository = join(root, "repository");
  const env = sonarGitTestEnvironment(options.environment);
  if (options.isolatedGit) {
    env.GIT_CONFIG_GLOBAL = join(root, "global.gitconfig");
    await writeFile(env.GIT_CONFIG_GLOBAL, "");
  }
  const dispose = () => rm(root, { recursive: true, force: true });
  const git = (...args: string[]) =>
    execFileSync("git", ["-C", repository, ...args], { env, encoding: "utf8" });
  try {
    await mkdir(repository);
    git("init", "--quiet");
    if (options.remote !== undefined)
      git("remote", "add", "origin", options.remote);
  } catch (error) {
    await dispose();
    throw error;
  }
  const stateDirectory = join(root, "state");
  return {
    root,
    repository,
    stateDirectory,
    git,
    environment: {
      ...env,
      CODEX_SECURITY_STATE_DIR: stateDirectory,
    },
    dispose,
    [Symbol.asyncDispose]: dispose,
  };
}

export async function localReportFixture(
  filename: string,
  source: Omit<LocalExternalImportOptions, "repository">,
  checkout: Checkout = {},
) {
  const fixture = await localFindingsFixture(checkout);
  const file = join(fixture.root, filename);
  const options = { ...source, repository: fixture.repository };
  const dependencies = { environment: fixture.environment };
  return {
    ...fixture,
    file,
    sourceKey: source.sourceKey,
    writeJson(report: unknown, compression?: "gzip") {
      const contents = JSON.stringify(report);
      return writeFile(
        file,
        compression === "gzip" ? gzipSync(contents) : contents,
      );
    },
    prepare: ({ sourceRepositories, ...overrides }: ImportOverrides = {}) =>
      prepareLocalExternalImport(
        file,
        { ...options, ...overrides },
        { ...dependencies, sourceRepositories },
      ),
    prepareNormalized: (
      input: ExternalFindings,
      { sourceRepositories, ...overrides }: ImportOverrides = {},
    ) =>
      prepareNormalizedLocalImport(
        input,
        { ...options, ...overrides },
        { ...dependencies, sourceRepositories },
      ),
    read: () => listLocalExternalFindings(options, dependencies),
  };
}

export function isolatedGitReportFixture(
  filename: string,
  source: Omit<LocalExternalImportOptions, "repository">,
  checkout: Checkout = {},
) {
  return localReportFixture(filename, source, {
    ...checkout,
    isolatedGit: true,
  });
}

type LocalReportFixture = Awaited<ReturnType<typeof localReportFixture>>;

export async function createAndReplayFinding(
  fixture: LocalReportFixture,
  normalized?: ExternalFindings,
) {
  const prepared = normalized
    ? await fixture.prepareNormalized(normalized)
    : await fixture.prepare();
  expect(prepared.preview.excluded).toEqual([]);
  expect(prepared.preview.findings).toHaveLength(1);
  expect(await fixture.read()).toEqual([]);
  expect((await prepared.import()).counts).toEqual({
    created: 1,
    updated: 0,
    unchanged: 0,
  });
  const records = await fixture.read();
  expect(records).toHaveLength(1);
  const stored = records[0]!;
  expect(stored).toMatchObject({
    repository: fixture.repository,
    sourceKey: fixture.sourceKey,
    sourceFindingId: prepared.preview.findings[0]!.source_finding_id,
    version: 1,
  });
  expect(stored.evidence).toEqual(prepared.preview.findings[0]!.evidence);
  expect(stored.assessment).toEqual({ state: "not_assessed" });
  expect(stored.evidence).not.toHaveProperty("confidence");
  expect((await (await fixture.prepare()).import()).counts).toEqual({
    created: 0,
    updated: 0,
    unchanged: 1,
  });
  expect(await fixture.read()).toEqual(records);
  return stored;
}

export async function updateStoredFinding(
  fixture: LocalReportFixture,
  previous: StoredExternalFinding,
) {
  const prepared = await fixture.prepare();
  expect((await prepared.import()).counts).toEqual({
    created: 0,
    updated: 1,
    unchanged: 0,
  });
  const records = await fixture.read();
  expect(records).toHaveLength(1);
  const updated = records[0]!;
  expect(updated).toMatchObject({
    id: previous.id,
    sourceFindingId: previous.sourceFindingId,
    createdAt: previous.createdAt,
    version: 2,
  });
  expect(updated.assessment).toEqual({ state: "not_assessed" });
  expect(updated.evidence).toEqual(prepared.preview.findings[0]!.evidence);
  return updated;
}
