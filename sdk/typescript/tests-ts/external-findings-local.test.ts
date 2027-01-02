import { workbenchJsonInProcess } from "./support/workbench-fixtures.js";
import * as fs from "node:fs/promises";
import {
  buildNodeModule,
  runTestInSubprocess,
} from "./support/test-subprocess.js";
import { existsSync } from "node:fs";
import { execFileSync, spawnSync } from "node:child_process";
import { appendFile, mkdir, rm, symlink, writeFile } from "node:fs/promises";
import { delimiter, dirname, join, sep } from "node:path";
import { pathToFileURL, fileURLToPath } from "node:url";
import { describe, expect, mock, onTestFinished, spyOn, test } from "bun:test";
import type {
  ExternalFindings,
  ExternalSourceRepository,
} from "../src/external-findings.js";
import type { JsonObject } from "../src/config.js";
import { resolveTrustedExecutable } from "../src/trusted-executable.js";
import { normalizeSnykIssues } from "../src/snyk-rest-findings.js";
import { snykRestFixture } from "./support/snyk-rest-fixtures.js";
import {
  listLocalExternalFindings,
  listLocalExternalImports,
  listLocalFindingPublications,
  selectLocalExternalFindings,
  prepareNormalizedLocalImport,
  requireMatchingRepository,
  type LocalExternalImportDependencies,
  type StoredExternalFinding,
  type NormalizedLocalImportOptions,
} from "../src/external-findings-local.js";
import {
  expectLookupCancellation,
  localFindingsFixture,
} from "./external-findings-local-helpers.js";

async function fixture(
  options: Parameters<typeof localFindingsFixture>[0] = {},
) {
  const result = await localFindingsFixture(options);
  onTestFinished(result.dispose);
  const { repository, environment } = result;
  return {
    ...result,
    prepare: (
      data: ExternalFindings,
      deps: LocalExternalImportDependencies = { environment },
    ) => prepareNormalizedLocalImport(data, { repository, ...source }, deps),
    prepareSonar: (
      sourceRepository: ExternalSourceRepository,
      mapping?: Pick<NormalizedLocalImportOptions, "sourceRepositoryUrl">,
    ) =>
      prepareNormalizedLocalImport(
        input(),
        { repository, ...source, provider: "sonar", ...mapping },
        { environment, sourceRepositories: [sourceRepository] },
      ),
    read: (id?: string) =>
      listLocalExternalFindings({ repository, id }, { environment }),
    match: (...urls: string[]) => prepareAt(repository, environment, urls),
  };
}

function input(): ExternalFindings {
  return {
    read: 3,
    findings: [
      {
        source_finding_id: "scanner-finding-1",
        evidence: {
          title: "Dependency vulnerability",
          severity: "unknown",
          source_data: {
            id: "scanner-finding-1",
            metadata: { nullable: null, list: [1, "two"] },
          },
        },
      },
      {
        source_finding_id: "scanner-finding-2",
        evidence: {
          title: "Reported source issue",
          severity: "high",
          branch: "release",
          code_revision: "scanner-revision",
          locations: [{ path: "src/main.ts" }],
          source_data: { finding: 2 },
        },
      },
    ],
    excluded: [
      {
        position: 2,
        source_finding_id: null,
        reason: "No supported finding evidence",
      },
    ],
  };
}

const source = { provider: "snyk" as const, sourceKey: "example-project/main" };

const githubUrl = "https://github.com/example/project";
const mismatch = "does not match a configured remote";
const outside = "must be outside the protected scan root";
const linkType = process.platform === "win32" ? "junction" : "dir";
const prepareAt = (
  repository: string,
  environment: NodeJS.ProcessEnv,
  urls: string[] = [],
) =>
  prepareNormalizedLocalImport(
    input(),
    { repository, ...source },
    { environment, sourceRepositories: urls.map((url) => ({ url })) },
  );

const unrelatedRemote = "https://github.com/example/other";

async function expectGitDiagnostic(
  repository: string,
  environment: NodeJS.ProcessEnv,
  message?: string,
) {
  const git = spawnSync(
    "git",
    ["-c", "core.fsmonitor=false", "-C", repository, "remote"],
    {
      encoding: "utf8",
      env: { ...environment, LC_ALL: "C" },
    },
  );
  expect(git.status).toBe(128);
  if (message) expect(git.stderr).toContain(message);
  await expect(
    prepareAt(repository, environment, [unrelatedRemote]),
  ).rejects.toMatchObject({ code: git.status, stderr: git.stderr });
}

function withPath(
  env: NodeJS.ProcessEnv,
  directories: string[],
  inherit = true,
) {
  const fields = Object.entries(env);
  const prior = fields.find(([key]) => key.toUpperCase() === "PATH")?.[1];
  return {
    ...Object.fromEntries(
      fields.filter(([key]) => key.toUpperCase() !== "PATH"),
    ),
    PATH: [...directories, ...(inherit && prior ? [prior] : [])].join(
      delimiter,
    ),
  };
}

async function untrustedPath(
  directories: string[],
  environment: NodeJS.ProcessEnv,
  marker: string,
) {
  for (const directory of directories) {
    await mkdir(directory, { recursive: true });
    for (const tool of ["git", "node"]) {
      const path = join(
        directory,
        process.platform === "win32" ? tool + ".exe" : tool,
      );
      const script =
        process.platform === "win32"
          ? "Untrusted executable\n"
          : '#!/bin/sh\nprintf executed > "$TEST_TOOL_EXECUTED"\nexit 61\n';
      await writeFile(path, script, { mode: 0o700 });
    }
  }
  return { ...withPath(environment, directories), TEST_TOOL_EXECUTED: marker };
}

type CallerKind =
  | "checkout"
  | "plain-with-head-directory"
  | "bare"
  | "linked-metadata"
  | "linked-worktree";

async function checkoutFixture(kind: CallerKind) {
  const f = await fixture({ remote: githubUrl });
  const caller = join(f.root, "caller");
  const common = join(f.root, "common.git");
  if (kind === "checkout")
    return { caller: f.repository, metadata: [], pointers: [] };
  if (kind === "plain-with-head-directory")
    return { caller, metadata: [], pointers: [] };
  if (kind === "bare") {
    f.git("init", "--quiet", "--bare", caller);
    return { caller, metadata: [caller], pointers: [] };
  }
  f.git("init", "--quiet", "--bare", common);
  let metadata = caller;
  const pointers = [];
  if (kind === "linked-metadata") {
    await mkdir(caller);
    await writeFile(join(caller, "HEAD"), "ref: refs/heads/main\n");
    await writeFile(join(caller, "commondir"), common + "\n");
  } else {
    f.git(
      "-c",
      "user.name=Fixture",
      "-c",
      "user.email=fixture@example.test",
      "commit",
      "--allow-empty",
      "--no-gpg-sign",
      "-qm",
      "fixture",
    );
    f.git("push", "--quiet", common, "HEAD:refs/heads/main");
    f.git(
      "--git-dir",
      common,
      "worktree",
      "add",
      "--quiet",
      "--detach",
      caller,
      "main",
    );
    metadata = f.git("-C", caller, "rev-parse", "--absolute-git-dir").trim();
    pointers.push(join(caller, ".git"));
  }
  await rm(join(common, "HEAD"));
  return {
    caller,
    metadata: [metadata, common],
    pointers: [...pointers, join(metadata, "commondir")],
  };
}

function fromCaller(
  name: string,
  kind: CallerKind,
  body: (caller: Awaited<ReturnType<typeof checkoutFixture>>) => Promise<void>,
) {
  test(name, async () => {
    const paths = process.env["TEST_EXTERNAL_IMPORT_CALLER"];
    if (paths) return body(JSON.parse(paths));
    const checkout = await checkoutFixture(kind);
    const cwd = join(checkout.caller, "src");
    await mkdir(cwd, { recursive: true });
    runTestInSubprocess(
      import.meta.path,
      name,
      {
        TEST_EXTERNAL_IMPORT_CALLER: JSON.stringify(checkout),
      },
      cwd,
    );
  });
}

async function prepareFrom(
  initialCaller: string,
  repository: string,
  environment: NodeJS.ProcessEnv,
) {
  // The deferred closure must see the child's actual caller only at import time.
  using _cwd = spyOn(process, "cwd").mockReturnValue(initialCaller);
  return await prepareAt(repository, environment);
}

describe("local normalized scanner findings", () => {
  test("reports empty and excluded selections without storage and preserves failed scanner diagnostics", async () => {
    const { prepare, stateDirectory } = await fixture();
    const empty = { read: 0, findings: [], excluded: [] };
    const failed = {
      ...empty,
      report: { errors: [{ message: "Scanner timed out" }] },
    };
    const excluded = {
      ...empty,
      read: 1,
      excluded: [
        {
          position: 1,
          source_finding_id: null,
          reason: "Unsupported severity",
        },
      ],
    };
    for (const [selection, shouldFail] of [
      [empty, false],
      [excluded, false],
      [failed, true],
      [{ ...excluded, report: failed.report }, true],
      [{ ...empty, read: 1 }, true],
    ] as const) {
      const prepared = await prepare(selection);
      expect(prepared.preview).toMatchObject(selection);
      if (shouldFail)
        await expect(prepared.import()).rejects.toMatchObject({ selection });
      else
        expect(await prepared.import()).toStrictEqual({
          repository: prepared.preview.repository,
          ...selection,
          ready: 0,
          counts: { created: 0, updated: 0, unchanged: 0 },
        });
      expect(existsSync(stateDirectory)).toBe(false);
    }
  });

  test("freezes sparse evidence across caller, preview and result mutations and reads it after checkout removal", async () => {
    const { repository, stateDirectory, prepare, read } = await fixture();
    const normalized = input();
    normalized.report = { errors: normalized.excluded };
    const prepared = await prepare(normalized);
    expect(prepared.preview).toEqual({
      ...normalized,
      repository,
      source: { provider: source.provider, source_key: source.sourceKey },
    });
    expect(existsSync(stateDirectory)).toBe(false);
    normalized.findings[0]!.evidence.title = "Later caller edit";
    prepared.preview.findings[0]!.evidence.title = "Later preview edit";
    const result = await prepared.import();
    expect(result).toMatchObject({
      repository,
      read: 3,
      ready: 2,
      excluded: input().excluded,
      counts: { created: 2, updated: 0, unchanged: 0 },
    });
    (result.report!["errors"] as typeof normalized.excluded).pop();
    Object.assign(result.excluded[0]!, { onSelect: () => undefined });
    expect(await prepared.import()).toMatchObject({
      excluded: normalized.excluded,
      report: normalized.report,
      counts: { created: 0, updated: 0, unchanged: 2 },
    });
    expect(existsSync(join(stateDirectory, "workbench.sqlite3"))).toBe(true);
    expect(result.findings.map((row) => row.evidence)).toEqual(
      input().findings.map((row) => row.evidence),
    );
    for (const row of result.findings) {
      expect(row).toMatchObject({
        repository,
        ...source,
        version: 1,
        assessment: { state: "not_assessed" },
      });
      expect(row.createdAt).toBe(row.updatedAt);
    }
    await rm(repository, { recursive: true });
    const reloaded = await read();
    expect(new Map(reloaded.map((row) => [row.id, row]))).toEqual(
      new Map(result.findings.map((row) => [row.id, row])),
    );
    expect(await read(result.findings[0]!.id)).toEqual([result.findings[0]!]);
    await expect(prepare(input())).rejects.toThrow(
      "Repository is not a directory",
    );
  });

  test("upserts reordered and changed exports without deleting omitted records or mixing namespaces", async () => {
    const { repository, root, environment } = await fixture();
    // The preceding test covers the packaged helper. Use its SQLite dispatcher for the upsert matrix.
    const dependencies: LocalExternalImportDependencies = {
      environment,
      runWorkbench: workbenchJsonInProcess,
    };
    const read = (path = repository, id?: string) =>
      listLocalExternalFindings({ repository: path, id }, dependencies);
    async function save(
      data: ExternalFindings,
      options: Partial<NormalizedLocalImportOptions> = {},
    ) {
      const prepared = await prepareNormalizedLocalImport(
        data,
        { repository, ...source, ...options },
        dependencies,
      );
      return prepared.import();
    }
    const initial = await save(input());
    const reordered = input();
    reordered.findings.reverse();
    reordered.findings[1]!.evidence.source_data = {
      metadata: { list: [1, "two"], nullable: null },
      id: "scanner-finding-1",
    };
    const repeated = await save(reordered);
    expect(repeated.counts).toEqual({ created: 0, updated: 0, unchanged: 2 });
    expect(repeated.findings).toEqual([...initial.findings].reverse());
    const changed = input();
    changed.findings = [changed.findings[0]!];
    changed.findings[0]!.evidence.severity = "critical";
    const updated = await save(changed);
    expect(updated.counts).toEqual({ created: 0, updated: 1, unchanged: 0 });
    expect(updated.findings[0]).toEqual({
      ...initial.findings[0]!,
      evidence: changed.findings[0]!.evidence,
      version: 2,
      updatedAt: expect.any(String),
    });
    const omitted = initial.findings[1]!;
    expect(await read(repository, omitted.id)).toEqual([omitted]);
    const other = join(root, "other-repository");
    await mkdir(other);
    const primary = [
      omitted,
      ...updated.findings,
      ...(await save(changed, { sourceKey: "other-project/main" })).findings,
      ...(await save(changed, { provider: "endor" })).findings,
    ];
    const secondary = (await save(changed, { repository: other })).findings;
    expect(new Set([...primary, ...secondary].map(({ id }) => id)).size).toBe(
      5,
    );
    expect(await read(other)).toEqual(secondary);
    const rows = await read();
    expect(rows).toHaveLength(4);
    expect(new Set(rows)).toEqual(new Set(primary));
  });

  test("preparation and cancellation leave the database untouched", async () => {
    const { stateDirectory, environment, prepare } = await fixture();
    const controller = new AbortController();
    const prepared = await prepare(input(), {
      environment,
      signal: controller.signal,
    });
    expect(existsSync(stateDirectory)).toBe(false);
    const reason = new Error("Caller canceled");
    controller.abort(reason);
    await expect(prepared.import()).rejects.toBe(reason);
    await expect(
      prepare(input(), { environment, signal: controller.signal }),
    ).rejects.toBe(reason);
    expect(existsSync(stateDirectory)).toBe(false);
  });

  fromCaller(
    "refreshes caller protections before a deferred import while preserving the prepared destination",
    "checkout",
    async ({ caller }) => {
      const f = await fixture();
      const first = await fixture();
      const marker = join(f.root, "tool-executed");
      const env = await untrustedPath(
        [join(caller, "tools"), join(first.repository, "tools")],
        f.environment,
        marker,
      );
      const unsafeState = join(caller, "state");
      const mutable = { ...env, CODEX_SECURITY_STATE_DIR: unsafeState };
      const safe = await prepareFrom(first.repository, f.repository, env);
      const unsafe = await prepareFrom(first.repository, f.repository, mutable);
      mutable.CODEX_SECURITY_STATE_DIR = f.stateDirectory;
      await expect(unsafe.import()).rejects.toThrow(outside);
      expect((await safe.import()).counts.created).toBe(2);
      expect(existsSync(marker)).toBe(false);
      expect(existsSync(unsafeState)).toBe(false);
      expect(await f.read()).toHaveLength(2);
    },
  );

  for (const kind of ["bare", "linked-metadata", "linked-worktree"] as const)
    fromCaller(
      `protects ${kind} caller metadata across prepare, read and deferred import`,
      kind,
      async ({ metadata, pointers }) => {
        const f = await fixture({ remote: githubUrl });
        const snapshot = () =>
          Promise.all(pointers.map((p) => fs.readFile(p, "utf8")));
        const before = await snapshot();
        const marker = join(f.root, "tool-executed");
        const env = await untrustedPath(
          metadata.map((m) => join(m, "tools")),
          f.environment,
          marker,
        );
        for (const directory of metadata) {
          const state = join(directory, "security-state");
          const environment = { ...env, CODEX_SECURITY_STATE_DIR: state };
          const prepared = await prepareFrom(
            f.repository,
            f.repository,
            environment,
          );
          await expect(prepareAt(f.repository, environment)).rejects.toThrow(
            outside,
          );
          await expect(
            listLocalExternalFindings(
              { repository: f.repository },
              { environment },
            ),
          ).rejects.toThrow(outside);
          await expect(prepared.import()).rejects.toThrow(outside);
          expect(existsSync(state)).toBe(false);
        }
        const safe = await prepareAt(f.repository, env, [githubUrl]);
        expect((await safe.import()).counts.created).toBe(2);
        expect(existsSync(marker)).toBe(false);
        expect(await snapshot()).toEqual(before);
      },
    );

  test("cancels hosted remote verification while resolving the caller directory", async () => {
    const { repository, environment } = await fixture({ remote: githubUrl });
    const controller = new AbortController();
    await expectLookupCancellation("realpath", process.cwd(), controller, () =>
      requireMatchingRepository(repository, "wiz", {
        environment,
        protectedRoot: [repository],
        sources: [],
        hosted: [{ url: githubUrl }],
        signal: controller.signal,
      }),
    );
  });

  for (const [site, operation, method] of [
    ["repository", "read", "realpath"],
    ["state", "prepare", "realpath"],
    ["state", "import", "realpath"],
    ["metadata", "prepare", "lstat"],
    ["snyk-remotes", "prepare", "lstat"],
    ["selected-roots", "prepare", "lstat"],
    ["caller-roots", "read", "lstat"],
    ["caller-roots", "import", "lstat"],
    ["plugin-manifest", "prepare", "lstat"],
    ["git-executable", "prepare", "stat"],
    ["workbench-path", "read", "realpath"],
    ["workbench-path", "import", "realpath"],
  ] as const) {
    test(`cancels ${operation} before a pending ${site} lookup settles`, async () => {
      const { repository, stateDirectory, environment } = await fixture({
        remote: site === "snyk-remotes" ? undefined : githubUrl,
      });
      if (site === "metadata")
        await rm(join(repository, ".git"), { recursive: true });
      const controller = new AbortController();
      const runWorkbench = mock(async () => {
        throw new Error("Unexpected workbench call");
      });
      const executable = async (name: "git" | "node") =>
        (await resolveTrustedExecutable(name, environment, [repository]))!
          .executable;
      const directory =
        site === "workbench-path"
          ? dirname(await executable("node"))
          : undefined;
      const dependencies = directory
        ? {
            environment: withPath(environment, [directory], false),
            signal: controller.signal,
          }
        : {
            environment,
            signal: controller.signal,
            sourceRepositories: [{ url: githubUrl }],
            runWorkbench,
          };
      const paths = {
        repository,
        state: stateDirectory,
        metadata: join(repository, "HEAD"),
        "snyk-remotes": join(repository, ".git", "remotes"),
        "selected-roots": join(repository, ".git"),
        "workbench-path": directory!,
        "caller-roots": join(await fs.realpath(process.cwd()), ".git"),
        "plugin-manifest": fileURLToPath(
          new URL(
            "../_bundled_plugin/.codex-plugin/plugin.json",
            import.meta.url,
          ),
        ),
      };
      const path =
        site === "git-executable"
          ? await fs.realpath(await executable("git"))
          : paths[site];
      const snyk = site === "snyk-remotes";
      const prepare = () =>
        prepareNormalizedLocalImport(
          snyk
            ? normalizeSnykIssues(
                snykRestFixture("open-source", {
                  sourceRepositoryUrl: githubUrl,
                }),
              )
            : input(),
          { repository, ...source },
          dependencies,
        );
      const prepared = operation === "import" ? await prepare() : undefined;
      await expectLookupCancellation(
        method,
        path,
        controller,
        () => {
          if (prepared) return prepared.import();
          if (operation === "prepare") return prepare();
          return listLocalExternalFindings({ repository }, dependencies);
        },
        site === "state" || directory
          ? new Error("Late lookup failure")
          : undefined,
      );
      expect(runWorkbench).not.toHaveBeenCalled();
      expect(existsSync(stateDirectory)).toBe(false);
    });
  }

  test("rejects duplicate IDs and numbers the JSON wire cannot preserve before any writes", async () => {
    const { prepare, stateDirectory } = await fixture();
    const duplicate = input();
    duplicate.findings.push(duplicate.findings[0]!);
    await expect(prepare(duplicate)).rejects.toThrow(
      "Duplicate source finding id",
    );
    await expect(
      prepare({ ...input(), report: { elapsedNs: 1n } }),
    ).rejects.toThrow(/bigint/i);
    for (const [score, error] of [
      [Infinity, "non-finite numbers"],
      [2 ** 53, "safe integer"],
      [new Number(2 ** 53), "safe integer"],
    ] as const) {
      const data = input();
      data.findings[0]!.evidence.source_data = { score };
      await expect(prepare(data)).rejects.toThrow(error);
    }
    expect(existsSync(stateDirectory)).toBe(false);
  });
  test("local previews and storage capture the same numeric source data", async () => {
    const { prepare, read } = await fixture();
    const data = input();
    let reads = 0;
    class Metrics {
      score = new Number(3);
    }
    const metrics = new Metrics();
    Object.defineProperty(metrics, "getterScore", {
      enumerable: true,
      get() {
        metrics.score = new Number(7);
        return Object.assign(new Number(1), { toJSON: () => 5 });
      },
    });
    Object.assign(data.findings[0]!, {
      vendorCursor: 2 ** 53,
      previousCursor: new Number(2 ** 53),
    });
    const sourceData = {
      metrics,

      scores: Object.assign([3], {
        note: Object.assign(new Number(4), {
          toJSON() {
            throw new Error("JSON ignores named array properties");
          },
        }),
      }),
      get section() {
        const n = ++reads;
        return [new Number(n), new Number(n)];
      },
      value: Object.assign(new Number(9), {
        toJSON: (key: string) => (key === "value" ? 0 : 9),
      }),
    };
    data.findings[0]!.evidence.source_data = sourceData;
    data.report = { value: sourceData.value, alias: sourceData.value };
    const prepared = await prepare(data);
    const expected = {
      metrics: { score: 3, getterScore: 5 },
      scores: [3],
      section: [1, 1],
      value: 0,
    };
    expect(reads).toBe(1);
    const preview = prepared.preview.findings[0]!.evidence.source_data!;
    expect(JSON.parse(JSON.stringify(preview))).toEqual(expected);
    expect(prepared.preview.report).toEqual({ value: 0, alias: 9 });
    expect((await prepared.import()).report).toEqual(prepared.preview.report);
    const rows = await read();
    expect(
      rows.find((item) => item.sourceFindingId === "scanner-finding-1")
        ?.evidence.source_data,
    ).toEqual(expected);
  });

  test("protects imported findings readback through parent traversal", async () => {
    const { root, repository, environment } = await fixture();
    const owner = join(root, "owner");
    await mkdir(owner);
    await mkdir(join(repository, "child"));
    const link = join(owner, "link");
    await symlink(join(repository, "child"), link, linkType);
    const direct = join(owner, "direct");
    await symlink(repository, direct, linkType);
    const state = join(owner, "state");
    const dependencies = {
      environment: { ...environment, CODEX_SECURITY_STATE_DIR: state },
    };
    await expect(
      listLocalExternalFindings(
        { repository: `${link}${sep}..` },
        dependencies,
      ),
    ).rejects.toThrow("must be outside the protected scan root");
    expect(existsSync(state)).toBe(false);
    expect(
      await listLocalExternalFindings({ repository: direct }, dependencies),
    ).toEqual([]);
  });

  test.each(["bare", "linked", "ordinary"] as const)(
    "protects selected %s roots through nested paths and aliases",
    async (kind) => {
      const { root, repository, environment, git } = await fixture();
      const owner = join(root, "owner");
      const common = join(root, "common.git");
      if (kind === "linked") {
        git("init", "--bare", "--quiet", common);
        await mkdir(owner);
        await writeFile(join(owner, "HEAD"), "ref: refs/heads/main\n");
        await writeFile(join(owner, "commondir"), "../common.git\n");
      } else {
        git("init", "--quiet", ...(kind === "bare" ? ["--bare"] : []), owner);
      }
      const nested = join(owner, "nested", "selected");
      await mkdir(nested, { recursive: true });
      await symlink(repository, join(owner, "to-selected"), linkType);
      const alias = join(root, "owner-alias");
      await symlink(owner, alias, linkType);
      const nestedAlias = join(root, "nested-alias");
      await symlink(join(owner, "nested"), nestedAlias, linkType);
      await mkdir(join(repository, "child"));
      await mkdir(join(repository, "selected"));
      await symlink(
        join(repository, "child"),
        join(owner, "nested", "link"),
        linkType,
      );
      const selections = [
        owner,
        nested,
        join(owner, "to-selected"),
        join(alias, "to-selected"),
        `${join(nestedAlias, "link")}${sep}..${sep}selected`,
      ];
      if (kind === "bare") {
        const inner = join(owner, "inner-worktree");
        git("init", "--quiet", inner);
        selections.push(inner);
      }
      for (const protectedDirectory of kind === "linked"
        ? [owner, common]
        : [owner]) {
        const state = join(protectedDirectory, "runtime-state");
        const runWorkbench = mock(async () => {
          throw new Error("Unexpected helper");
        });
        const dependencies = {
          environment: { ...environment, CODEX_SECURITY_STATE_DIR: state },
          runWorkbench,
        };
        for (const selected of selections) {
          await expect(
            prepareNormalizedLocalImport(
              input(),
              { repository: selected, ...source },
              dependencies,
            ),
          ).rejects.toThrow(outside);
          await expect(
            listLocalExternalFindings({ repository: selected }, dependencies),
          ).rejects.toThrow("must be outside the protected scan root");
          expect(runWorkbench).not.toHaveBeenCalled();
          expect(existsSync(state)).toBe(false);
        }
      }
    },
  );

  test.each(["directory", "link"])(
    "local import allows ordinary source with a commondir %s",
    async (kind) => {
      const { repository, prepare, read } = await fixture();
      const header = join(repository, "HEAD");
      await writeFile(header, "ordinary source header");
      const common = join(repository, "commondir");
      if (kind === "directory") await mkdir(common);
      else await symlink(header, common, "file");
      expect((await prepare(input())).preview.repository).toBe(repository);
      expect(await read()).toEqual([]);
    },
  );

  test("local import refuses a linked common directory pointer", async () => {
    const { environment, stateDirectory } = await fixture();
    const { caller: selected } = await checkoutFixture("linked-metadata");
    const pointer = join(selected, "commondir");
    const original = join(selected, "original");
    await fs.rename(pointer, original);
    await symlink(original, pointer, "file");
    await expect(prepareAt(selected, environment)).rejects.toThrow(
      "Unexpected symbolic link in Git metadata",
    );
    expect(existsSync(stateDirectory)).toBe(false);
  });

  test.each([
    ["gitdir", "spaces"],
    ["gitdir", "nul-suffix"],
    ["commondir", "spaces"],
    ["commondir", "nul-suffix"],
    ["gitdir", "self-nul"],
    ["commondir", "self-nul"],
    ["commondir", "self-newline"],
    ...(process.platform === "win32"
      ? []
      : [
          ["gitdir", "newline-before-nul"],
          ["commondir", "newline-before-nul"],
        ]),
  ])("preserves Git %s pointer format %s", async (kind, format) => {
    const { root, stateDirectory, environment, git } = await fixture();
    const common = join(
      root,
      format === "spaces"
        ? process.platform === "win32"
          ? "metadata with spaces"
          : " metadata with spaces "
        : format === "newline-before-nul"
          ? "metadata.git\n"
          : "metadata.git",
    );
    git("init", "--quiet", "--bare", common);
    git(
      "-C",
      common,
      "remote",
      "add",
      "origin",
      "https://github.com/example/project",
    );
    let repository = join(root, "pointer-source");
    await mkdir(repository);
    if (format.startsWith("self-")) {
      if (kind === "gitdir") {
        repository = common;
        await writeFile(join(common, ".git"), "gitdir: \0ignored\r\n");
      } else {
        await writeFile(join(repository, ".git"), `gitdir: ${common}\n`);
        await writeFile(
          join(common, "commondir"),
          format === "self-nul" ? "\0ignored\r\n" : "\r\n",
        );
      }
    } else {
      const pointer = `${common}${format === "spaces" ? "" : "\0ignored"}\r\n`;
      if (kind === "gitdir")
        await writeFile(join(repository, ".git"), `gitdir: ${pointer}`);
      else {
        await writeFile(join(repository, "HEAD"), "ref: refs/heads/main\n");
        await writeFile(join(repository, "commondir"), pointer);
      }
    }
    // Git accepts the exact bytes, including a path newline immediately before NUL.
    expect(git("-C", repository, "remote").trim()).toBe("origin");

    const marker = join(root, "pointer-git-executed");
    const env = await untrustedPath(
      [join(common, "tools")],
      environment,
      marker,
    );
    expect(
      (await prepareAt(repository, env, [githubUrl])).matchesRepositoryRemote,
    ).toBe(true);
    expect(existsSync(marker)).toBe(false);
    expect(existsSync(stateDirectory)).toBe(false);
  });

  // Verify Node's platform-specific metadata resolution in a native process.
  async function requireProtectedMetadata(
    root: string,
    environment: NodeJS.ProcessEnv,
    setup: string,
    count: number,
  ) {
    const file = await buildNodeModule("src/external-findings-local.ts");
    const script = `
     import assert from "node:assert/strict";
     import { existsSync } from "node:fs";
     import { listLocalExternalFindings,prepareNormalizedLocalImport } from ${JSON.stringify(pathToFileURL(file).href)};
     ${setup}
     for(const {repository,state} of targets) {
       const deps={environment:{...process.env,CODEX_SECURITY_STATE_DIR:state}};
       await assert.rejects(prepareNormalizedLocalImport(${JSON.stringify(input())},{repository,...${JSON.stringify(source)}},deps), /must be outside the protected scan root/);
       await assert.rejects(listLocalExternalFindings({repository},deps), /must be outside the protected scan root/);
       assert.ok(!existsSync(state),state);
     }
     console.log(targets.length);
   `;
    expect(
      execFileSync("node", ["--input-type=module"], {
        input: script,
        cwd: root,
        env: environment,
        encoding: "utf8",
      }).trim(),
    ).toBe(String(count));
  }
  test.skipIf(process.platform === "win32")(
    "Node protects associated metadata through POSIX path syntax",
    async () => {
      const { root, environment, git } = await fixture();
      const storage = join(root, "storage");
      await mkdir(join(storage, "child"), { recursive: true });
      await symlink(join(storage, "child"), join(root, "pointer-link"), "dir");
      const cases: { repository: string; state: string }[] = [];
      for (const syntax of ["parent-traversal", "literal-backslash"]) {
        const name =
          syntax === "parent-traversal" ? "common.git" : "common\\data.git";
        const common = join(storage, name);
        git("init", "--quiet", "--bare", common);
        const pointer =
          syntax === "parent-traversal"
            ? "../pointer-link/../common.git"
            : `../storage/${name}`;
        for (const kind of ["gitdir", "commondir"]) {
          const repository = join(root, `${syntax}-${kind}`);
          await mkdir(repository);
          if (kind === "gitdir") {
            await writeFile(join(repository, ".git"), `gitdir: ${pointer}\n`);
          } else {
            await writeFile(join(repository, "HEAD"), "ref: refs/heads/main\n");
            await writeFile(join(repository, "commondir"), `${pointer}\n`);
          }
          // Git must accept the pointer before testing the SDK's state boundary.
          git("-C", repository, "rev-parse", "--git-common-dir");
          cases.push({ repository, state: join(common, "runtime-state") });
        }
      }

      await requireProtectedMetadata(
        root,
        environment,
        `const targets=${JSON.stringify(cases)};`,
        4,
      );
    },
  );
  test.skipIf(process.platform !== "win32")(
    "Node protects drive-relative Git metadata at discovery and final resolution",
    async () => {
      const { root, environment } = await fixture();
      const caller = join(root, "caller");
      await mkdir(caller);
      const setup = String.raw`
    import {execFileSync} from "node:child_process";
    import {mkdir,realpath,writeFile} from "node:fs/promises";
    import {join,parse} from "node:path";
    const root=${JSON.stringify(root)};
          const drive = parse(root).root.slice(0, 2);
          const git = (args) => execFileSync("git", args, {
            encoding: "utf8", stdio: ["ignore", "pipe", "pipe"],
          }).trim();
          const createStore = (path) => {
            git(["init", "--quiet", "--bare", path]);
            // These stores back worktrees, so Git changes to the discovered checkout.
            git(["config", "--file", join(path, "config"), "core.bare", "false"]);
          };
          const cases = [];
          {
            const checkout = join(root, "drive-relative-checkout");
            const selected = join(checkout, "src");
            const common = join(root, "drive-relative-common.git");
            await mkdir(selected, { recursive: true });
            createStore(common);
            await writeFile(join(checkout, ".git"),
              "gitdir: " + drive + "..\\..\\drive-relative-common.git\n");
            cases.push({ selected, common, protectedRoots: [common] });
          }
          {
            const checkout = join(root, "commondir-checkout");
            const selected = join(checkout, "src");
            const metadata = join(root, "linked-metadata");
            const discoveryCommon = join(checkout, "common.git");
            const configuredCommon = join(root, "common.git");
            await mkdir(selected, { recursive: true });
            await mkdir(metadata);
            createStore(discoveryCommon);
            createStore(configuredCommon);
            await writeFile(join(checkout, ".git"), "gitdir: " + metadata + "\n");
            await writeFile(join(metadata, "HEAD"), "ref: refs/heads/main\n");
            await writeFile(join(metadata, "commondir"), drive + "..\\common.git\n");
            cases.push({
              selected,
              common: configuredCommon,
              protectedRoots: [discoveryCommon, configuredCommon],
            });
          }
          const targets=[];
          for (const { selected, common, protectedRoots } of cases) {
            assert.notEqual(await realpath(process.cwd()), await realpath(selected));
            // Check Git's final metadata resolution before relying on the fixture.
            const actual = git(["-C", selected, "rev-parse", "--path-format=absolute", "--git-common-dir"]);
            assert.equal(await realpath(actual), await realpath(common));

     for(const dir of protectedRoots) targets.push({repository:selected,state:join(dir,"runtime-state")});
   }
  `;
      await requireProtectedMetadata(caller, environment, setup, 3);
    },
  );
  test("propagates Git diagnostics for invalid pointers and ignores directories impersonating metadata", async () => {
    const { root, environment, stateDirectory } = await fixture();
    const repository = join(root, "linked");
    await mkdir(repository);
    const marker = join(repository, ".git");
    await writeFile(marker, "gitdir: \0invalid\n");
    await expectGitDiagnostic(repository, environment);
    const unrelated = join(root, "unrelated");
    for (const name of ["HEAD", "objects", "refs"])
      await mkdir(join(unrelated, name), { recursive: true });
    await writeFile(marker, `gitdir: ${unrelated}\n`);
    let helperCalls = 0;
    await listLocalExternalFindings(
      { repository },
      {
        environment: {
          ...environment,
          CODEX_SECURITY_STATE_DIR: join(unrelated, "state"),
        },
        runWorkbench: async () => {
          helperCalls++;
          return { findings: [] };
        },
      },
    );
    expect(helperCalls).toBe(1);
    expect(existsSync(stateDirectory)).toBe(false);
    expect(existsSync(join(unrelated, "state"))).toBe(false);
  });

  test("preserves the repository containing a symlink while targeting the linked checkout", async () => {
    const { root, repository, environment } = await fixture({
      remote: githubUrl,
    });
    const outer = await fixture();
    const link = join(outer.repository, "link");
    await symlink(repository, link, linkType);
    const state = join(outer.repository, "state");
    await expect(
      prepareAt(link, { ...environment, CODEX_SECURITY_STATE_DIR: state }),
    ).rejects.toThrow(outside);
    const marker = join(root, "linked-git-executed");
    const env = await untrustedPath(
      [join(outer.repository, "tools")],
      environment,
      marker,
    );
    const prepared = await prepareAt(link, env, [githubUrl]);
    expect(prepared.matchesRepositoryRemote).toBe(true);
    expect(prepared.preview.repository).toBe(repository);
    await expect(prepareAt(link, env, [githubUrl + "-other"])).rejects.toThrow(
      mismatch,
    );
    expect(existsSync(marker)).toBe(false);
    expect(existsSync(state)).toBe(false);
  });
  test("matches source repository context against SSH remotes and reader metadata", async () => {
    const { stateDirectory, environment, git, prepare } = await fixture({
      remote: "git@github.com:Example/Project.git",
    });
    const data = input();
    data.findings[0]!.evidence.details = {
      kind: "sast",
      repository: { url: "https://github.com/example/project" },
    };
    expect((await prepare(data)).matchesRepositoryRemote).toBe(true);
    await expect(
      prepare(data, {
        environment,
        sourceRepositories: [{ url: "https://github.com/example/other" }],
      }),
    ).rejects.toThrow("does not match a configured remote");
    data.findings[0]!.evidence.details.repository!.url =
      "https://github.com/example/other";
    await expect(prepare(data)).rejects.toThrow(
      "does not match a configured remote",
    );
    git("remote", "add", "upstream", "https://github.com/example/other.git");
    expect((await prepare(data)).matchesRepositoryRemote).toBe(true);
    expect(existsSync(stateDirectory)).toBe(false);
  });

  test.each([
    ["git://git.example.test:9418", ""],
    ["ftp://git.example.test:21", ""],
    ["ftps://git.example.test:990", ""],
    ["git+ssh://git.example.test:22", ""],
    ["ssh+git://git.example.test:22", ""],
    ["git://git.example.test:19418", ":19418"],
  ])(
    "matches the repository via %s without conflating other ports or paths",
    async (remote, port) => {
      const { match } = await fixture({
        remote: remote + "/Example/Project.git",
      });
      const url = "https://git.example.test" + port + "/Example/Project";
      expect((await match(url)).matchesRepositoryRemote).toBe(true);
      if (port) {
        await expect(
          match("https://git.example.test/Example/Project"),
        ).rejects.toThrow(mismatch);
        await expect(match(url.toLowerCase())).rejects.toThrow(mismatch);
      }
    },
  );

  test.each(["ssh", "git+ssh", "ssh+git"])(
    "matches GitHub %s over port 443 only",
    async (protocol) => {
      const remote = (port: number) =>
        `${protocol}://git@SSH.GITHUB.COM:${port}/example/project.git`;
      const { git, match } = await fixture({ remote: remote(443) });
      expect((await match(githubUrl)).matchesRepositoryRemote).toBe(true);
      git("remote", "set-url", "origin", remote(2222));
      await expect(match(githubUrl)).rejects.toThrow(mismatch);
    },
  );

  test.each(["\nhttps://github.com/other/repo", "\r"])(
    "a line break in the primary Git URL cannot establish a repository match: %j",
    async (suffix) => {
      const url = "https://github.com/example/project";
      const { repository, prepareSonar, git } = await fixture();
      // A quoted value preserves a trailing carriage return on older Git.
      const quotedSuffix = suffix.replaceAll("\n", "\\n");
      await appendFile(
        join(repository, ".git", "config"),
        `\n[remote "origin"]\n\turl = "${url}${quotedSuffix}"\n`,
      );
      expect(git("config", "--null", "--get", "remote.origin.url")).toBe(
        `${url}${suffix}\0`,
      );
      await expect(prepareSonar({ url })).rejects.toThrow(
        "remote URL contains a line break",
      );
    },
  );

  test("Sonar requires a matching manual mapping for a custom SSH upstream with an HTTPS fork", async () => {
    const { git, prepareSonar } = await fixture({
      remote: "https://fork.example.invalid/example/project.git",
    });
    git(
      "remote",
      "add",
      "upstream",
      "ssh://git@github-work/example/project.git",
    );
    const mapping = (url: string, sourceRepositoryUrl?: string) =>
      prepareSonar({ url }, { sourceRepositoryUrl });
    const other = githubUrl + "-other";
    await expect(mapping(githubUrl)).rejects.toThrow(mismatch);
    await expect(mapping(githubUrl, other)).rejects.toThrow(
      "does not match the declared source repository",
    );
    expect((await mapping(githubUrl, githubUrl)).matchesRepositoryRemote).toBe(
      false,
    );
    await expect(mapping(other, other)).rejects.toThrow(mismatch);
  });

  test.each([
    [
      "git@gitlab.com.:team/project.git",
      "https://gitlab.com/team/project",
      undefined,
      false,
    ],
    [
      "git@work:team/project.git",
      "https://gitlab.com./team/project",
      undefined,
      false,
    ],
    [
      "ssh://git@ssh.github.com.:443/team/project.git",
      "https://github.com./team/project",
      "github",
      false,
    ],
    [
      "git@ssh.dev.azure.com.:v3/team/project/repo",
      "https://dev.azure.com/team/project/_git/repo",
      undefined,
      false,
    ],
    [
      "git@github.com.:team/project.git",
      "https://github.com/team/project",
      "github",
      false,
    ],
    [
      "git@github.com:team/project.git",
      "https://github.com./team/project",
      "github",
      true,
    ],
  ] as const)(
    "Sonar mapping from %s to %s (hint=%p) has verified binding %p",
    async (remote, url, platform, expected) => {
      const { prepareSonar } = await fixture({ remote });
      const prepared = await prepareSonar(
        { url, platform },
        { sourceRepositoryUrl: url },
      );
      expect(prepared.matchesRepositoryRemote).toBe(expected);
    },
  );

  test.each([
    ["git@gitlab.com:team/project.git", undefined],
    ["ssh://gitlab.com/team/project.git", "github"],
    ["git@gitlab.com.:team/project.git", "github"],
    ["git@ssh.dev.azure.com.:team/project.git", undefined],
  ] as const)(
    "Sonar cannot manually remap recognized host %s to GitHub (hint=%p)",
    async (remote, platform) => {
      const { prepareSonar } = await fixture({ remote });
      const url = "https://github.com/team/project";
      await expect(
        prepareSonar({ url, platform }, { sourceRepositoryUrl: url }),
      ).rejects.toThrow(mismatch);
    },
  );

  test("the normalized Sonar repository selection must agree with retained and reader sources, even outside Git", async () => {
    const url = "https://github.com/example/project";
    const { repository, root, environment } = await fixture({ remote: url });
    const directory = join(root, "plain");
    await mkdir(directory);
    const retained = {
      ...input(),
      report: { format: "sonar-issues/v1", repositoryUrl: url },
    };
    for (const checkout of [repository, directory]) {
      const options = {
        repository: checkout,
        ...source,
        provider: "sonar" as const,
        sourceRepositoryUrl: url + "-other",
      };
      await expect(
        prepareNormalizedLocalImport(retained, options, { environment }),
      ).rejects.toThrow("does not match the declared source repository");
      await expect(
        prepareNormalizedLocalImport(input(), options, {
          environment,
          sourceRepositories: [{ url }],
        }),
      ).rejects.toThrow("does not match the declared source repository");
    }
  });

  test("an explicit HTTPS mapping accepts an equivalent SCP reader claim for a checkout SSH alias", async () => {
    const { prepareSonar } = await fixture({
      remote: "git@work:team/project.git",
    });
    const prepared = await prepareSonar(
      { url: "git@github.com:team/project.git" },
      { sourceRepositoryUrl: "https://github.com/team/project" },
    );
    expect(prepared.matchesRepositoryRemote).toBe(false);
  });

  test.each([
    "https://git.example.invalid/team/project",
    "git@git.example.invalid:team/project.git",
  ])("a custom SSH remote must match the claimed project: %s", async (url) => {
    const { prepareSonar, git } = await fixture({
      remote: "git@git.example.invalid:team/other.git",
    });
    await expect(prepareSonar({ url })).rejects.toThrow(
      "does not match a configured remote",
    );
    git(
      "remote",
      "set-url",
      "origin",
      "git@git.example.invalid:team/project.git",
    );
    expect((await prepareSonar({ url })).matchesRepositoryRemote).toBe(false);
  });

  test.each([
    [
      "ftp://example.invalid/team/project",
      "https://example.invalid/team/project",
      false,
    ],
    [
      "https://example.invalid/team/pro\tject",
      "https://example.invalid/team/project",
      false,
    ],
    [
      "git@ssh.dev.azure.com:v3/example/My%20Project/repo",
      "https://dev.azure.com/example/My%20Project/_git/repo",
      true,
    ],
  ] as const)(
    "checks the same Sonar binding for replay of %s as for discovery",
    async (remote, url, matches) => {
      const { prepareSonar } = await fixture({ remote });
      const prepared = await prepareSonar({ url });
      expect(prepared.matchesRepositoryRemote).toBe(matches);
    },
  );

  test.each([
    ["git@ssh.dev.azure.com:", "repo", "repo.git"],
    ["ssh://git@ssh.dev.azure.com/", "repo.git", "repo"],
  ] as const)(
    "matches Azure Repos remote %s with exact repository name %s",
    async (prefix, name, other) => {
      const sshPath = "v3/example/My%20Project/" + name;
      const { match } = await fixture({ remote: prefix + sshPath });
      const path = "/example/My%20Project/_git/";
      const url = "https://dev.azure.com" + path;
      const result = await match(
        url + name,
        "https://dev.azure.com:443" + path + name,
        "https://dev.azure.com:0443" + path + name,
        "https://ssh.dev.azure.com/" + sshPath,
      );
      expect(result.matchesRepositoryRemote).toBe(true);
      await expect(match(url + other)).rejects.toThrow(mismatch);
      await expect(
        match(url + name, prefix + "v3/example/My%20Project/" + other),
      ).rejects.toThrow("does not match");
      await expect(match(url + name + "-other")).rejects.toThrow(mismatch);
      await expect(
        match("https://dev.azure.com:8443" + path + name),
      ).rejects.toThrow(mismatch);
    },
  );

  test.each([
    "https://ssh.dev.azure.com/v3/example/project/repo",
    "ftp://ssh.dev.azure.com/v3/example/project/repo",
    "git://ssh.dev.azure.com/v3/example/project/repo",
    "other@ssh.dev.azure.com:v3/example/project/repo",
    "ssh://git@ssh.dev.azure.com:2222/v3/example/project/repo",
    "ssh://git@ssh.dev.azure.com/v3/example/project/other/../repo",
    "ssh://git@ssh.dev.azure.com/v3/example/project/repo?other",
    "git@ssh.dev.azure.com:v3/example/project/repo#other",
  ])("rejects %s as an Azure Repos SSH alias", async (remote) => {
    await expect(
      requireMatchingRepository(".", source.provider, {
        environment: {},
        protectedRoot: [],
        sources: [{ url: "https://dev.azure.com/example/project/_git/repo" }],
        fetchRemotes: [{ name: "origin", url: remote }],
      }),
    ).rejects.toThrow(mismatch);
  });

  test("matches all fetch URLs after local and global Git rewrites", async () => {
    const { git, match } = await fixture({
      remote: "gh:example/project.git",
    });
    git("config", "--global", "url.https://github.com/.insteadOf", "gh:");
    git(
      "config",
      "--local",
      "url.https://github.com/example/.insteadOf",
      "project:",
    );
    git("config", "--add", "remote.origin.url", "project:secondary.git");
    git("remote", "add", "upstream", "gh:example/library.git");
    const urls = ["project", "secondary", "library"].map(
      (name) => "https://github.com/example/" + name,
    );
    expect((await match(...urls)).matchesRepositoryRemote).toBe(true);
    await expect(match(githubUrl + "-other")).rejects.toThrow(mismatch);
  });

  test.each(["HOME", "GIT_CONFIG_GLOBAL"])(
    "isolates concurrent injected %s configurations without redirecting the selected repository",
    async (setting) => {
      const { root, stateDirectory, environment, prepare } = await fixture({
        remote: "gh:project.git",
      });
      const other = await fixture({
        remote: "https://github.com/redirected/project",
      });
      const configurations = await Promise.all(
        ["first", "second"].map(async (name) => {
          const home = join(root, name);
          await mkdir(home);
          const config = join(home, ".gitconfig");
          await writeFile(
            config,
            `[url "https://github.com/${name}/"]\n\tinsteadOf = gh:\n`,
          );
          return {
            url: `https://github.com/${name}/project`,
            environment: {
              ...environment,
              ...(setting === "HOME" ? { HOME: home, USERPROFILE: home } : {}),
              GIT_CONFIG_GLOBAL:
                setting === "GIT_CONFIG_GLOBAL" ? config : undefined,
              XDG_CONFIG_HOME: join(home, "config"),
              GIT_CONFIG_NOSYSTEM: "1",
              GIT_DIR: join(other.repository, ".git"),
              GIT_WORK_TREE: other.repository,
            },
          };
        }),
      );
      const originalEnvironments = configurations.map((configuration) => ({
        ...configuration.environment,
      }));
      await Promise.all(
        configurations.map((configuration) =>
          prepare(input(), {
            environment: configuration.environment,
            sourceRepositories: [{ url: configuration.url }],
          }),
        ),
      );
      await Promise.all(
        configurations.map((configuration, index) =>
          expect(
            prepare(input(), {
              environment: configuration.environment,
              sourceRepositories: [{ url: configurations[1 - index]!.url }],
            }),
          ).rejects.toThrow("does not match a configured remote"),
        ),
      );
      expect(
        configurations.map((configuration) => configuration.environment),
      ).toEqual(originalEnvironments);
      expect(existsSync(stateDirectory)).toBe(false);
      expect(existsSync(other.stateDirectory)).toBe(false);
    },
  );

  test("ignores local remotes until a network remote can establish a match", async () => {
    const { git, match } = await fixture();
    expect((await match(githubUrl)).matchesRepositoryRemote).toBe(false);
    const remotes = [
      "C:\\repos\\source",
      "C:/repos/source",
      "/synthetic/repos/source",
      "file:///C:/repos/source",
    ];
    remotes.forEach((remote, index) =>
      git("remote", "add", "local" + index, remote),
    );
    expect((await match(githubUrl)).matchesRepositoryRemote).toBe(false);
    git("remote", "add", "upstream", githubUrl);
    expect((await match(githubUrl)).matchesRepositoryRemote).toBe(true);
    await expect(match(githubUrl + "-other")).rejects.toThrow(mismatch);
  });
  test("preserves Git configuration errors during repository matching", async () => {
    const { repository, stateDirectory, environment } = await fixture({
      remote: githubUrl,
    });
    await appendFile(join(repository, ".git", "config"), "[invalid\n");
    await expectGitDiagnostic(
      repository,
      environment,
      "fatal: bad config line",
    );
    expect(existsSync(stateDirectory)).toBe(false);
  });

  test("requires Git for bare and linked metadata but permits plain directories without it", async () => {
    const {
      root,
      repository,
      stateDirectory,
      environment,
      git: runGit,
    } = await fixture({
      remote: githubUrl,
    });
    const plain = join(root, "plain");
    const bare = join(root, "bare");
    const nested = join(bare, "objects", "nested");
    const linked = join(root, "linked");
    const invalid = join(root, "invalid");
    await Promise.all([mkdir(plain), mkdir(linked), mkdir(invalid)]);
    runGit("init", "--bare", "--quiet", bare);
    runGit("-C", bare, "remote", "add", "origin", githubUrl);
    await mkdir(nested);
    await Promise.all([
      writeFile(join(linked, "HEAD"), "ref: refs/heads/main\n"),
      writeFile(join(linked, "commondir"), `${bare}\n`),
      writeFile(join(invalid, ".git"), "not a Git file\n"),
    ]);
    const withoutGit = withPath(environment, [], false);
    const prepared = await prepareAt(plain, withoutGit, [unrelatedRemote]);
    expect(prepared.preview.repository).toBe(plain);
    for (const selected of [repository, bare, nested, linked]) {
      await expect(
        prepareAt(selected, environment, [unrelatedRemote]),
      ).rejects.toThrow(mismatch);
      await expect(
        prepareAt(selected, withoutGit, [unrelatedRemote]),
      ).rejects.toThrow("Git is not available on a trusted PATH");
    }
    await expectGitDiagnostic(
      invalid,
      environment,
      "fatal: invalid gitfile format",
    );
    expect(existsSync(stateDirectory)).toBe(false);
  });

  for (const kind of ["checkout", "plain-with-head-directory"] as const)
    fromCaller(
      `ignores Git on an untrusted PATH in a ${kind} caller`,
      kind,
      async ({ caller }) => {
        const { root, repository, environment, stateDirectory } = await fixture(
          { remote: githubUrl },
        );
        const cwd = process.cwd();
        if (kind === "plain-with-head-directory")
          for (const name of ["HEAD", "objects", "refs"])
            await mkdir(join(cwd, name));
        const marker = join(root, "tool-executed");
        const bin =
          kind === "checkout"
            ? join(caller, "tools")
            : join(cwd, "node_modules", ".bin");
        const env: NodeJS.ProcessEnv = await untrustedPath(
          [bin],
          environment,
          marker,
        );
        if (kind !== "checkout") {
          env["HOME"] = cwd;
          env["USERPROFILE"] = cwd;
          env["CODEX_HOME"] = join(cwd, ".codex");
          delete env["CODEX_SECURITY_STATE_DIR"];
        }
        expect(
          (await prepareAt(repository, env, [githubUrl]))
            .matchesRepositoryRemote,
        ).toBe(true);
        await expect(
          prepareAt(repository, env, [githubUrl + "-other"]),
        ).rejects.toThrow(mismatch);
        expect(existsSync(marker)).toBe(false);
        expect(existsSync(stateDirectory)).toBe(false);
        expect(existsSync(join(cwd, ".codex", "state"))).toBe(false);
      },
    );
  const differentRepositories = [
    "https://git.example.test/example/other",
    "https://other.example.test/example/project",
    "http://git.example.test/example/project",
    "https://git.example.test:8443/example/project",
  ];

  test("matches custom GitHub Enterprise names without changing other VCS identities", async () => {
    const { repository, stateDirectory, environment } = await fixture({
      remote: "git@git.example.test:example/project.git",
    });
    const data = input();
    data.findings[0]!.evidence.details = {
      kind: "sast",
      repository: { url: "https://git.example.test/Example/Project" },
    };
    const options = { repository, ...source, provider: "github" as const };
    const dependencies = {
      environment,
      sourceRepositories: [{ url: "https://git.example.test/EXAMPLE/PROJECT" }],
    };
    const prepared = await prepareNormalizedLocalImport(
      data,
      options,
      dependencies,
    );
    expect(prepared.matchesRepositoryRemote).toBe(true);
    expect(prepared.preview.findings).toEqual(data.findings);
    await expect(
      prepareNormalizedLocalImport(
        data,
        { ...options, provider: "semgrep" },
        dependencies,
      ),
    ).rejects.toThrow(mismatch);
    for (const url of differentRepositories) {
      data.findings[0]!.evidence.details.repository!.url = url;
      await expect(
        prepareNormalizedLocalImport(data, options, dependencies),
      ).rejects.toThrow(mismatch);
    }
    expect(existsSync(stateDirectory)).toBe(false);
  });

  const equivalent = [
    "https://git.example.test/Example/Project",
    "https://git.example.test/example/project",
    "https://git.example.test/example/project.git/",
    "HTTPS://GIT.EXAMPLE.TEST/example/project",
    "https://%67it.example.test/example/project",
    "https://git.example.test/other/../example/project",
    "https://git.example.test:443/example/project",
    "git@git.example.test:example/project.git",
    "ssh://git@git.example.test:22/example/project.git",
    "git://git.example.test:9418/example/project.git",
  ];
  test("accepts GitHub reader hints only for equivalent repository URLs", async () => {
    const { repository, stateDirectory, environment } = await fixture({
      remote: "git@git.example.test:example/project.git",
    });
    const data = input();
    const url = "https://git.example.test/Example/Project";
    data.findings[0]!.evidence.details = { kind: "sast", repository: { url } };
    const options = { repository, ...source, provider: "wiz" as const };
    await expect(
      prepareNormalizedLocalImport(data, options, { environment }),
    ).rejects.toThrow(mismatch);
    for (const metadataUrl of equivalent) {
      const dependencies = {
        environment,
        sourceRepositories: [
          {
            url: metadataUrl,
            platform: "github" as const,
            extra: { retained: true },
          },
          { url },
        ],
      };
      const originalSources = structuredClone(dependencies.sourceRepositories);
      const prepared = await prepareNormalizedLocalImport(
        data,
        options,
        dependencies,
      );
      expect(prepared.matchesRepositoryRemote).toBe(true);
      expect(prepared.preview.findings).toEqual(data.findings);
      expect(dependencies.sourceRepositories).toEqual(originalSources);
    }
    for (const different of differentRepositories) {
      await expect(
        prepareNormalizedLocalImport(data, options, {
          environment,
          sourceRepositories: [
            { url, platform: "github" },
            { url: different, platform: "github" },
          ],
        }),
      ).rejects.toThrow(mismatch);
    }
    expect(existsSync(stateDirectory)).toBe(false);
  });
});

test("decodes local finding replies and binds the requested repository and versions", async () => {
  const { repository, environment } = await fixture();
  const pin = { id: "one", version: 1 };
  const row = {
    ...pin,
    repository,
    ...source,
    sourceFindingId: "native",
    createdAt: "2026-01-01",
    updatedAt: "2026-01-01",
    assessment: { state: "not_assessed" },
    evidence: { title: "Issue", severity: "high" },
  } satisfies StoredExternalFinding;
  const valid = { read: 1, excluded: [], findings: [row] };
  function reply(value: JsonObject) {
    return { environment, runWorkbench: async () => value };
  }
  const selection = { repository, findings: [pin] };
  expect(await selectLocalExternalFindings(selection, reply(valid))).toEqual(
    valid,
  );
  expect(Object.keys(row.evidence)).toEqual(["title", "severity"]);
  const invalidReplies: JsonObject[] = [
    { ...valid, read: "bad" },
    { ...valid, report: "bad" },
    {
      ...valid,
      read: 2,
      excluded: [
        { position: 3, source_finding_id: null, reason: "unsupported" },
      ],
    },
    { ...valid, findings: [{ ...row, version: 2 }] },
    { ...valid, findings: [{ ...row, id: "other" }] },
    { ...valid, findings: [{ ...row, repository: "other" }] },
    {
      ...valid,
      findings: [{ ...row, evidence: { title: 42, severity: "high" } }],
    },
    {
      ...valid,
      findings: [{ ...row, provenance: { inspectorProjectMap: [["key"]] } }],
    },
  ];
  for (const invalid of invalidReplies)
    await expect(
      selectLocalExternalFindings(selection, reply(invalid)),
    ).rejects.toThrow();

  const empty = { read: 0, excluded: [], findings: [] };
  expect(
    await selectLocalExternalFindings(
      { repository, importId: "stale", ifCurrent: true },
      reply(empty),
    ),
  ).toEqual(empty);
  await expect(
    listLocalExternalFindings({ repository, id: "other" }, reply(valid)),
  ).rejects.toThrow(/selection/);
  const imports = [
    { ...source, createdAt: row.createdAt, importId: "batch", count: "many" },
  ];
  await expect(
    listLocalExternalImports({ repository }, reply({ imports })),
  ).rejects.toThrow(/count/);
  const publications = [
    {
      ...pin,
      receiptId: "receipt",
      outcome: "invalid",
      accountId: "account",
      destinationId: "destination",
      cloudApiUrl: "https://example.org",
      createdAt: row.createdAt,
    },
  ];
  await expect(
    listLocalFindingPublications({ repository }, reply({ publications })),
  ).rejects.toThrow(/outcome/);
});

test("rejects an inconsistent local import acknowledgment", async () => {
  const { environment, prepare } = await fixture();
  const prepared = await prepare(input(), {
    environment,
    runWorkbench: async () => ({
      importId: "batch",
      findings: [],
      counts: { created: 2, updated: 0, unchanged: 0 },
    }),
  });
  await expect(prepared.import()).rejects.toThrow(/acknowledge/);
});
