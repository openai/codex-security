import * as fs from "node:fs/promises";
import { setImmediate } from "node:timers/promises";
import { expect, spyOn } from "bun:test";
import type {
  ExternalFindings,
  ExternalSourceRepository,
} from "../src/external-findings.js";
import { EXTERNAL_FINDINGS_PROVIDERS } from "../src/external-findings-read.js";
import {
  prepareLocalExternalImport,
  type LocalExternalImportOptions,
} from "../src/external-findings-import.js";
import {
  listLocalExternalFindings,
  prepareNormalizedLocalImport,
  type StoredExternalFinding,
} from "../src/external-findings-local.js";
import { execFileSync } from "node:child_process";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { join } from "node:path";

export const azure = {
  url: "https://dev.azure.com/example/project/_git/repo",
  remote: "git@ssh.dev.azure.com:v3/example/project/repo",
};

/** Real Git checkout and separate state, shared by normalized and vendor import tests. */
type Checkout = {
  repositoryName?: string;
  remote?: string;
  environment?: NodeJS.ProcessEnv;
};

export async function localFindingsFixture(options: Checkout = {}) {
  const { path: root, [Symbol.asyncDispose]: dispose } =
    await scopedTemporaryDirectory("codex-security-external-local-");
  const repository = join(root, options.repositoryName ?? "repository");
  const env = {
    ...Object.fromEntries(
      Object.entries(options.environment ?? process.env).filter(
        ([name]) => !name.toUpperCase().startsWith("GIT_"),
      ),
    ),
    GIT_CONFIG_GLOBAL: join(root, "global.gitconfig"),
    GIT_CONFIG_NOSYSTEM: "1",
  };
  const git = (...args: string[]) =>
    execFileSync("git", ["-C", repository, ...args], { env, encoding: "utf8" });
  try {
    await fs.writeFile(env.GIT_CONFIG_GLOBAL, "");
    await fs.mkdir(repository);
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

type Overrides = {
  signal?: AbortSignal;
  repository?: string;
  sourceRepositoryUrl?: string;
  sourceRepositories?: readonly ExternalSourceRepository[];
};

/** Add repository provenance to a single-run scanner fixture. */
export function withSarifRepositories(
  input: { version: string; runs: object[] },
  urls: string[],
) {
  const versionControlProvenance = urls.map((repositoryUri, index) => ({
    repositoryUri,
    branch: index === 0 ? "main" : "release",
  }));
  return { ...input, runs: [{ ...input.runs[0], versionControlProvenance }] };
}

export async function localReportFixture(
  filename: string,
  source: Omit<LocalExternalImportOptions, "repository">,
  checkout: Checkout = {},
) {
  const fixture = await localFindingsFixture(checkout);
  const file = join(fixture.root, filename);
  const options = { ...source, repository: fixture.repository };
  const normalizedOptions = {
    ...options,
    provider: EXTERNAL_FINDINGS_PROVIDERS[source.provider],
  };
  const dependencies = { environment: fixture.environment };
  return {
    ...fixture,
    file,
    sourceKey: source.sourceKey,
    writeJson: (report: unknown) => fs.writeFile(file, JSON.stringify(report)),
    prepare: ({ sourceRepositories, signal, ...rest }: Overrides = {}) =>
      prepareLocalExternalImport(
        file,
        { ...options, ...rest },
        { ...dependencies, sourceRepositories, signal },
      ),
    prepareNormalized: (
      input: ExternalFindings,
      { sourceRepositories, signal, ...rest }: Overrides = {},
    ) =>
      prepareNormalizedLocalImport(
        input,
        { ...normalizedOptions, ...rest },
        { ...dependencies, sourceRepositories, signal },
      ),
    read: () => listLocalExternalFindings(options, dependencies),
  };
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

/** Hold a real filesystem result until the caller has received its abort reason. */
export async function expectLookupCancellation(
  method: "realpath" | "lstat" | "stat" | "readFile",
  path: string,
  controller: AbortController,
  operation: () => Promise<unknown>,
  lateFailure?: Error,
) {
  const reached = Promise.withResolvers<string>();
  const released = Promise.withResolvers<void>();
  const original = fs[method];
  using _lookup = spyOn(fs, method).mockImplementation(((
    ...args: unknown[]
  ) => {
    const lookup: Promise<unknown> = Reflect.apply(original, fs, args);
    if (args[0] !== path) return lookup;
    return lookup.finally(async () => {
      reached.resolve(path);
      await released.promise;
      if (lateFailure) throw lateFailure;
    });
  }) as typeof original);
  const pending = operation().then(
    () => "completed",
    (error: unknown) => error,
  );
  try {
    expect(await Promise.race([reached.promise, pending])).toBe(path);
    const reason = new Error(`Cancelled during ${method}(${path})`);
    controller.abort(reason);
    expect(await Promise.race([pending, setImmediate("still pending")])).toBe(
      reason,
    );
  } finally {
    released.resolve();
    await pending;
    await setImmediate();
  }
}
