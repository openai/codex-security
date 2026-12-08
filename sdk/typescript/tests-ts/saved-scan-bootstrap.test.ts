import type { JsonObject } from "../src/config.js";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { Database } from "bun:sqlite";
import { once } from "node:events";
import { existsSync } from "node:fs";
import {
  chmod,
  mkdir,
  realpath,
  rename,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { delimiter, dirname, join, toNamespacedPath } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, expect, mock, test } from "bun:test";
import {
  deduplicateScanDirectoryInternal,
  deduplicateScanInternal,
} from "../src/deduplication/scan.js";
import {
  savedCheckoutBoundaries,
  savedDiscoveryRoots,
  readSavedScanLifecycle,
  savedScanWorkbench,
} from "../src/saved-scan-bootstrap.js";
import { inspectTrustedExecutable } from "../src/trusted-executable.js";
import { resolveCompletedScan } from "../src/saved-scan.js";
import { resolvePluginPython, runWorkbench } from "../src/runtime.js";
import { SqliteFindingsStore } from "../src/server/sqlite-store.js";
import {
  LocalDeduplication,
  type FindingEmbeddingBinding,
} from "../src/deduplication/local.js";
import { EMBEDDING_MODEL } from "../src/server/embeddings.js";
import { mockEmbeddingApi } from "./support/deduplication.js";
import { readJson } from "./support/json.js";
import { createPythonVenv } from "./support/python-probe.js";
import type { FindingsDocument, Finding } from "../src/models.js";
import type { CodexReview } from "../src/deduplication/codex-review.js";
import { screeningPairSlot } from "../src/deduplication/deduplication-reviewer.js";
import { git } from "./git-fixture.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { rejecting } from "./support/errors.js";
import { runTestInSubprocess } from "./support/test-subprocess.js";
import {
  copyRegisteredDraft,
  registerFixtureScans,
  completeFixtureScans,
} from "./support/workbench-fixtures.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures(
  "saved-scan-bootstrap-résumé-",
);
afterEach(cleanup);

function seedSavedLifecycle(filename: string): void {
  const database = new Database(filename, { create: true });
  try {
    database.exec("CREATE TABLE scan_lifecycles (scan_id TEXT, snapshot TEXT)");
    database
      .query("INSERT INTO scan_lifecycles VALUES (?, ?)")
      .run("synthetic", JSON.stringify({ completed: true }));
  } finally {
    database.close();
  }
}

function recordSavedDatabaseOpens(rejectedFilename?: string): unknown[] {
  const opened: unknown[] = [];
  class RecordedDatabase extends Database {
    constructor(...args: ConstructorParameters<typeof Database>) {
      opened.push(args[0]);
      if (rejectedFilename !== undefined && args[0] === rejectedFilename)
        throw new Error("Ordinary long SQLite filename unavailable");
      super(...args);
    }
  }
  mock.module("bun:sqlite", () => ({ Database: RecordedDatabase }));
  return opened;
}

const legacyPathTest =
  "reads saved history when ordinary long Windows filenames are unavailable";
test.skipIf(process.platform !== "win32")(legacyPathTest, async () => {
  if (runTestInSubprocess(import.meta.path, legacyPathTest)) return;
  const root = await temporaryDirectory();
  const filename = "workbench.sqlite3";
  const padding = Math.max(0, 260 - join(root, filename).length);
  const state = join(root, "x".repeat(padding));
  const ordinary = join(state, filename);
  const namespaced = toNamespacedPath(ordinary);
  if (ordinary === namespaced || Buffer.byteLength(namespaced) > 1032) return;
  await mkdir(state, { recursive: true });
  seedSavedLifecycle(namespaced);
  const opened = recordSavedDatabaseOpens(ordinary);
  expect(
    readSavedScanLifecycle({ CODEX_SECURITY_STATE_DIR: state }, "synthetic"),
  ).toEqual({ completed: true });
  expect(opened).toEqual([namespaced]);
});

const byteLimitTest =
  "Bun reads saved history near the Win32 SQLite filename limit";
test.skipIf(process.platform !== "win32")(byteLimitTest, async () => {
  if (runTestInSubprocess(import.meta.path, byteLimitTest)) return;
  const filename = "workbench.sqlite3";
  // A 1,030-byte filename fits the default VFS until a drive namespace is added.
  const targetBytes = 1030;
  let state = await temporaryDirectory();
  if (Buffer.byteLength(join(state, filename)) > targetBytes) return;
  while (targetBytes - Buffer.byteLength(join(state, filename)) > 128)
    state = join(state, "a".repeat(64));
  const padding = targetBytes - Buffer.byteLength(join(state, filename)) - 1;
  if (padding > 0) state = join(state, "b".repeat(padding));
  await mkdir(state, { recursive: true });
  const ordinary = join(state, filename);
  try {
    seedSavedLifecycle(ordinary);
  } catch (error) {
    // Exercise the compatibility boundary only where Bun itself can open this filename.
    if (
      error instanceof Error &&
      "code" in error &&
      error.code === "SQLITE_CANTOPEN"
    )
      return;
    throw error;
  }
  const opened = recordSavedDatabaseOpens();
  expect(
    readSavedScanLifecycle({ CODEX_SECURITY_STATE_DIR: state }, "synthetic"),
  ).toEqual({ completed: true });
  expect(opened).toEqual([ordinary]);
});

const posix = test.skipIf(process.platform === "win32");
const cli = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
const unusablePython = "PYTHON interpreter is unavailable or unusable";
const explicitScan = "codex-security dedupe --scan SCAN_ID";

async function probe(executable: string, forward?: string) {
  const marker = executable + ".ran";
  const quote = (path: string) => "'" + path.replaceAll("'", "'\\''") + "'";
  const command = forward ? "exec " + quote(forward) + ' "$@"' : "exit 1";
  await writeFile(
    executable,
    "#!/bin/sh\n: > " + quote(marker) + "\n" + command + "\n",
    { mode: 0o700 },
  );
  return marker;
}

test.each([
  { recorded: true, corrected: false },
  { recorded: false, corrected: false },
  { recorded: true, corrected: true },
  { recorded: false, corrected: true },
])(
  "a rejected workspace excludes its former checkout from Python discovery: %j",
  async ({ recorded, corrected }) => {
    const root = await temporaryDirectory();
    const checkout = join(root, "untrusted");
    const candidate = join(checkout, "requested");
    await mkdir(checkout);
    const database = new Database(join(root, "workbench.sqlite3"), {
      create: true,
    });
    try {
      database.exec(
        "CREATE TABLE workspaces (target_path, target_path_unvalidated, target_id)",
      );
      database
        .query("INSERT INTO workspaces VALUES (?, 1, NULL)")
        .run(candidate);
      if (recorded || corrected) {
        database.exec(
          "ALTER TABLE workspaces ADD COLUMN rejected_checkout_roots_json TEXT",
        );
        database
          .query("UPDATE workspaces SET rejected_checkout_roots_json = ?")
          .run(JSON.stringify(recorded ? [checkout, candidate] : null));
      }
      if (corrected) {
        const target = join(root, "corrected");
        database.exec(
          "CREATE TABLE security_targets (current_path, git_checkout_root)",
        );
        database
          .query("INSERT INTO security_targets VALUES (?, ?)")
          .run(target, target);
        database
          .query(
            "UPDATE workspaces SET target_path = ?, target_path_unvalidated = 0, target_id = 1",
          )
          .run(target);
      }
    } finally {
      database.close();
    }
    const boundaries = await savedCheckoutBoundaries({
      CODEX_SECURITY_STATE_DIR: root,
    });
    expect(boundaries?.complete).toBe(recorded);
    const roots = await savedDiscoveryRoots(boundaries, []);
    if (recorded) expect(roots).toContain(checkout);

    if (process.platform !== "win32") {
      const marker = await probe(join(checkout, "python3"));
      await expect(
        resolvePluginPython({
          configuredPath: "python3",
          environment: { PATH: checkout },
          discoveryProtectedRoots: roots,
          allowPathLookup: boundaries?.complete,
          managedRuntimeRoots: [],
        }),
      ).rejects.toThrow();
      expect(existsSync(marker)).toBe(false);
    }
  },
);

function insertSavedTarget(
  db: Database,
  id: string,
  target: string,
  checkoutRoot = target,
) {
  db.query(
    "INSERT INTO security_targets (id, current_path, git_checkout_root, display_name, created_at, updated_at) VALUES (?, ?, ?, 'Synthetic target', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
  ).run(id, target, checkoutRoot);
}

function addDetachedWorktree(repository: string, linked: string) {
  git(repository, "worktree", "add", "--quiet", "--detach", linked);
}

const origin = "https://example.test/team/components.git";
function setOrigin(repository: string, url: string) {
  git(repository, "remote", "set-url", "origin", url);
}
function cloneWithOrigins(repo: string, sourceUrl: string, cloneUrl: string) {
  const clone = join(dirname(repo), "clone");
  git(repo, "remote", "add", "origin", sourceUrl);
  git(repo, "clone", "--quiet", repo, clone);
  setOrigin(clone, cloneUrl);
  return clone;
}
async function commitComponents(repository: string, ...dirs: string[]) {
  for (const dir of dirs) {
    const src = join(dir, "src");
    await mkdir(src, { recursive: true });
    await writeFile(join(src, "extract.py"), "# Synthetic component\n");
  }

  git(repository, "add", ".");
  git(repository, "commit", "-qm", "Add components");
}
async function workspace(versioned = false) {
  const root = await temporaryDirectory();
  const repository = join(root, "repository");
  await mkdir(join(repository, "src"), { recursive: true });
  await writeFile(
    join(repository, "src", "extract.py"),
    "# Synthetic fixture\n",
  );
  if (versioned) {
    git(repository, "init", "-q");
    git(repository, "config", "--local", "core.autocrlf", "false");
    git(repository, "add", ".");
    git(repository, "commit", "-qm", "Synthetic fixture");
  }
  const environment = {
    PATH: process.env["PATH"],
    SystemRoot: process.env["SystemRoot"],
    CODEX_HOME: join(root, "codex"),
    CODEX_SECURITY_STATE_DIR: join(root, "state"),
  };
  const python = await resolvePluginPython({ environment });

  const databasePath = join(
    environment.CODEX_SECURITY_STATE_DIR,
    "workbench.sqlite3",
  );
  function open(filename = databasePath) {
    return new Database(filename, { readwrite: true, create: false });
  }
  function workbench(
    request: string | { workflowId: string },
    currentDirectory = repository,
    overrides: NodeJS.ProcessEnv = {},
  ) {
    return savedScanWorkbench(request, {
      currentDirectory,
      pluginRoot: PLUGIN_ROOT,
      environment: { ...environment, ...overrides },
    });
  }
  async function select(
    request: string,
    directory = repository,
    overrides: NodeJS.ProcessEnv = { PYTHON: python },
  ) {
    const scan = await resolveCompletedScan(request, {
      currentDirectory: () => directory,
      runWorkbench: await workbench(request, directory, overrides),
    });
    return scan.scanId;
  }

  let sequence = 0;
  function register(...targets: string[]) {
    return registerFixtureScans(
      python,
      environment,
      targets.map((target) => ({
        target,
        scanDir: join(root, "scan-" + sequence++),
      })),
    );
  }

  async function complete(targets: string[], timestamps?: string[]) {
    const scans = await register(...targets);
    for (const [
      index,
      { scanDir, scanId, target, registered },
    ] of scans.entries()) {
      const timestamp = timestamps?.[index];

      const { target: contract } = registered["contract"] as {
        target: {
          targetId: string;
          displayName: string;
          requiredSnapshotDigest: string;
        };
      };
      const identity: JsonObject = versioned
        ? { kind: "git_revision", revision: git(target, "rev-parse", "HEAD") }
        : {
            kind: "directory_snapshot",
            snapshotDigest: contract.requiredSnapshotDigest,
          };
      await copyRegisteredDraft(
        scanDir,
        scanId,
        {
          targetId: contract.targetId,
          displayName: contract.displayName,
          ...identity,
        },
        timestamp,
      );
      if (timestamp !== undefined)
        execFileSync(
          python,
          [
            "-I",
            "-B",
            join(PLUGIN_ROOT, "scripts", "finalize_scan_contract.py"),
            "--scan-dir",
            scanDir,
            "--source-root",
            target,
          ],
          { env: environment },
        );
    }
    await completeFixtureScans(python, environment, scans);
    return scans;
  }
  const scan = async (target = repository) =>
    (await complete([target]))[0]!.scanId;
  return {
    root,
    repository,
    python,
    environment,
    databasePath,
    open,
    workbench,
    select,
    register,
    complete,
    scan,
  };
}

function models() {
  const embed = mock(async (findings: readonly Finding[]) =>
    findings.map(() => ({ model: "synthetic", vector: [1, 0, 0] })),
  );
  const embedding: FindingEmbeddingBinding = {
    embedder: { embed },
    model: "synthetic",
    dimensions: 3,
    cacheNamespace: "bootstrap-test-v1",
  };
  const reviewer = {
    screen: mock(async (findings: readonly Finding[]) => ({
      decisions: Object.fromEntries(
        findings
          .slice(1)
          .map((_, i) => [
            screeningPairSlot(i),
            { decision: "SAME" as const, rationale: "Same control" },
          ]),
      ),
    })),
    reviewPair: mock(async (findings: readonly Finding[]) => ({
      decision: "SAME" as const,
      rationale: "Same control",
      canonicalFindingId: findings[0]!.findingId,
      mergedFinding: findings[0]!,
    })),
  };

  return { embedding, embed, reviewer };
}

async function pair(versioned = false) {
  const f = await workspace(versioned);
  const scans = await f.complete([f.repository, f.repository]);
  return {
    ...f,
    first: scans[0]!.scanId,
    second: scans[1]!.scanId,
    ...models(),
  };
}

test("reviews carry each occurrence's historical revision", async () => {
  const f = await workspace(true);
  const revision = () => git(f.repository, "rev-parse", "HEAD");
  const commit = async (source: string) => {
    await writeFile(join(f.repository, "src/extract.py"), source);
    git(f.repository, "commit", "-am", "Update source");
  };
  const before = revision();
  const first = await f.scan();
  await commit("# Second fixture\n");
  const after = revision();
  await f.scan();
  await commit("# Current checkout\n");
  let calls = 0;
  await deduplicateScanInternal(
    first,
    { embedding: models().embedding },
    {
      environment: f.environment,
      reviewRunner: {
        async run<T>(review: CodexReview<T>): Promise<T> {
          calls++;
          const context = JSON.parse(
            review.prompt
              .split("\n")
              .find((line) => line.startsWith('{"approvedRepositoryId":'))!,
          );

          expect(
            context.findings
              .map(
                (finding: { sourceSnapshot: { revision: string } }) =>
                  finding.sourceSnapshot.revision,
              )
              .sort(),
          ).toEqual([before, after].sort());
          for (const finding of context.findings)
            expect(finding.sourceSnapshot.repositoryId).toBe(
              context.approvedRepositoryId,
            );
          return review.validate({
            decisions: {
              "pair-1": {
                decision: "DISTINCT",
                rationale: "Different synthetic source controls",
              },
            },
          });
        },
      },
    },
  );
  expect(calls).toBe(1);
});

test("dedupe can resume by uppercase prefix without another review or group write", async () => {
  const f = await pair();
  const options = { embedding: f.embedding, workflowId: "saved-scan" };
  const dependencies = {
    environment: f.environment,
    reviewer: f.reviewer,
    fetch: rejecting("Unexpected HTTP request"),
  };
  const first = await deduplicateScanInternal(f.first, options, dependencies);
  expect(first.duplicateGroups).toHaveLength(1);
  const again = await deduplicateScanInternal(
    f.first.slice(0, 8).toUpperCase(),
    options,
    dependencies,
  );
  expect(again.duplicateGroups).toEqual(first.duplicateGroups);
  expect(f.embed).toHaveBeenCalledTimes(1);
  expect(f.reviewer.reviewPair).toHaveBeenCalledTimes(1);
  const store = new SqliteFindingsStore(f.environment);
  expect(
    await store.listDedupeGroups(first.duplicateGroups[0]![0]!),
  ).toHaveLength(1);
  expect(
    await f.select(
      "urn:uuid:{{" + f.first.replaceAll("-", "").toUpperCase() + "}}",
    ),
  ).toBe(f.first);
});

posix(
  "fresh and resumed dedupe exclude the saved repository from Python discovery",
  async () => {
    const f = await pair();
    const python = join(f.repository, "python3");
    const marker = await probe(python, f.python);
    const alias = join(f.root, "python");
    await symlink(python, alias);
    const workflowId = "bootstrap-workflow";
    const dedupe = (overrides: NodeJS.ProcessEnv) =>
      deduplicateScanInternal(
        f.first,
        { workflowId, embedding: f.embedding },
        {
          environment: { ...f.environment, ...overrides },
          reviewer: f.reviewer,
        },
      );
    const completed = await dedupe({
      PATH: f.repository + delimiter + f.environment.PATH,
    });
    expect(completed.duplicateGroups).toHaveLength(1);
    await expect(dedupe({ PYTHON: alias })).rejects.toThrow(unusablePython);
    for (const args of [
      ["--scan", f.first.slice(0, 8)],
      ["--workflow-id", workflowId],
    ]) {
      const result = spawnSync(process.execPath, [cli, "dedupe", ...args], {
        cwd: f.root,
        env: { ...f.environment, PYTHON: python },
        encoding: "utf8",
      });
      expect(result.status).toBe(2);
      expect(result.stderr).toContain(unusablePython);
    }
    expect(existsSync(marker)).toBe(false);
  },
);

posix(
  "native helpers protect the saved checkout across replacement, and refuse discovery after losing its boundary",
  async () => {
    const f = await workspace(true);
    const component = join(f.repository, "component");
    await commitComponents(f.repository, component);
    const scanId = await f.scan(component);
    await rename(join(f.repository, ".git"), join(f.root, "previous-metadata"));
    git(component, "init", "-q");
    const marker = await probe(join(f.repository, "node"));
    const { embedding, reviewer } = models();
    const environment = {
      ...f.environment,
      PYTHON: f.python,
      PATH: f.repository + delimiter + f.environment.PATH,
    };
    const dedupe = () =>
      deduplicateScanInternal(scanId, { embedding }, { environment, reviewer });
    expect((await dedupe()).deduplicationStatus).toBe("completed");
    using db = f.open();
    db.query(
      "UPDATE security_targets SET git_checkout_root=NULL WHERE current_path=?",
    ).run(component);
    await expect(dedupe()).rejects.toThrow(
      "Run local deduplication with Node.js",
    );
    expect(existsSync(marker)).toBe(false);
  },
);

const nativeCaller =
  "native helpers protect a different caller and its enclosing checkout";
posix(nativeCaller, async () => {
  const input = process.env["CODEX_SECURITY_NATIVE_CALLER_FIXTURE"];
  if (input !== undefined) {
    const { environment, repository, finding } = JSON.parse(input);
    const local = new LocalDeduplication(
      environment,
      { allRepositories: true },
      repository,
    );
    await local.potentialDuplicates(finding);
    return;
  }
  const f = await pair();
  const seeded = await deduplicateScanInternal(
    f.first,
    { embedding: f.embedding },
    { environment: f.environment, reviewer: f.reviewer },
  );
  const caller = join(f.root, "caller");
  const nested = join(caller, "nested");
  await mkdir(nested, { recursive: true });
  const marker = await probe(join(caller, "node"));
  const fixture = {
    CODEX_SECURITY_NATIVE_CALLER_FIXTURE: JSON.stringify({
      environment: {
        ...f.environment,
        PYTHON: f.python,
        PATH: caller + delimiter + f.environment.PATH,
      },
      repository: f.repository,
      finding: seeded.duplicateGroups[0]![0]!,
    }),
  };
  runTestInSubprocess(import.meta.path, nativeCaller, fixture, caller);
  await mkdir(join(caller, ".git"));
  runTestInSubprocess(import.meta.path, nativeCaller, fixture, nested);
  expect(existsSync(marker)).toBe(false);
});

test("history that excludes the host Git requires an explicit scan, including a lost group acknowledgement", async () => {
  const f = await pair(true);
  const linked = join(f.root, "linked");
  addDetachedWorktree(f.repository, linked);
  const hostGit = (await inspectTrustedExecutable("git", f.environment, []))
    .executable!;
  using db = f.open();
  insertSavedTarget(db, "unrelated-target", dirname(await realpath(hostGit)));
  const environment = {
    ...f.environment,
    PYTHON: f.python,
    CODEX_SECURITY_GIT: hostGit,
  };
  await expect(f.select("latest", linked, environment)).rejects.toThrow(
    explicitScan,
  );
  await expect(f.select("latest", f.repository, environment)).rejects.toThrow(
    explicitScan,
  );
  const explicit = await f.workbench(f.second, linked, environment);
  const options = { embedding: f.embedding, workflowId: "no-git-replay" };
  await expect(
    deduplicateScanInternal(f.second, options, {
      environment: explicit.environment,
      currentDirectory: () => linked,
      reviewer: f.reviewer,
      runWorkbench: async (args, input) => {
        const result = await explicit(args, input);
        if (args[0] === "store-dedupe-groups")
          throw new Error("Lost group acknowledgement");
        return result;
      },
    }),
  ).rejects.toThrow("Lost group acknowledgement");

  const resumed = await deduplicateScanInternal(f.second, options, {
    environment,
    reviewer: f.reviewer,
  });
  expect(resumed.deduplicationStatus).toBe("completed");
  expect(resumed.duplicateGroups).toHaveLength(1);
  expect(f.reviewer.reviewPair).toHaveBeenCalledTimes(1);
  expect(f.embed).toHaveBeenCalledTimes(1);
});

test("bootstrap fails before Python for ambiguous, absent, malformed and changed targets and never creates a database", async () => {
  const f = await workspace();
  const scans = await f.register(f.repository, f.repository);
  const first = scans[0]!.scanId;
  const second = scans[1]!.scanId;
  const options = {
    environment: {
      ...f.environment,
      PYTHON: join(f.repository, "must-not-run"),
    },
    pluginRoot: PLUGIN_ROOT,
    currentDirectory: f.root,
  };
  await expect(savedScanWorkbench("short", options)).rejects.toThrow(
    "at least eight",
  );
  await expect(savedScanWorkbench("ffffffff", options)).rejects.toThrow(
    "not found",
  );
  await expect(
    savedScanWorkbench(first + "}".repeat(100_000) + "x", options),
  ).rejects.toThrow("not found");
  for (const [kind, detail] of [
    ["missing", "unable to open database file"],
    ["corrupt", "file is not a database"],
    ["schema", "no such table: scans"],
  ] as const) {
    const state = join(f.root, `${kind}-state`);
    if (kind !== "missing") {
      await mkdir(state);
      const file = join(state, "workbench.sqlite3");
      if (kind === "corrupt") await writeFile(file, "not a SQLite database");
      else new Database(file).close();
    }
    await expect(
      savedScanWorkbench(first, {
        ...options,
        environment: {
          ...options.environment,
          CODEX_SECURITY_STATE_DIR: state,
        },
      }),
    ).rejects.toMatchObject({
      message: expect.stringContaining(detail),
      cause: expect.objectContaining({
        message: expect.stringContaining(detail),
      }),
    });
    if (kind === "missing") expect(existsSync(state)).toBe(false);
  }
  const pinned = await savedScanWorkbench(first, {
    ...options,
    environment: { ...f.environment, PYTHON: f.python },
  });

  using db = f.open();
  db.query("UPDATE scans SET id = ? WHERE id = ?").run(
    `${first.slice(0, 8)}-1111-4111-8111-111111111111`,
    second,
  );
  await expect(savedScanWorkbench(first.slice(0, 8), options)).rejects.toThrow(
    "multiple scans",
  );
  db.query("UPDATE scans SET target_path = ? WHERE id = ?").run(f.root, first);
  await expect(pinned(["get-scan", "--scan-id", first])).rejects.toThrow(
    "history changed",
  );
  db.query("UPDATE scans SET target_path = 'relative' WHERE id = ?").run(first);
  await expect(savedScanWorkbench(first, options)).rejects.toThrow(
    "absolute repository",
  );
});

posix(
  "replacing a nested checkout keeps its former parent outside Git and Python discovery",
  async () => {
    const f = await workspace(true);
    const main = await f.scan();
    const outer = join(f.root, "former-checkout");
    const component = join(outer, "src");
    git(f.root, "clone", "--quiet", f.repository, outer);

    const scanId = (await f.register(component))[0]!.scanId;
    const caller = join(f.root, "caller");
    git(f.repository, "worktree", "add", "--quiet", "--detach", caller);
    await rename(join(outer, ".git"), join(f.root, "former-git-metadata"));
    git(component, "init", "--quiet");
    const hostGit = (await inspectTrustedExecutable("git", f.environment, []))
      .executable!;

    const gitProbe = await probe(join(outer, "git"), hostGit);
    const pythonProbe = await probe(join(outer, "python3"), f.python);
    const PATH = outer + delimiter + f.environment.PATH;
    const latest = (configured?: string) =>
      f.select("latest", caller, {
        PATH,
        PYTHON: f.python,
        CODEX_SECURITY_GIT: configured,
      });
    const getById = async () => {
      const workbench = await f.workbench(scanId, caller, {
        PATH,
        PYTHON: "python3",
      });
      return workbench(["get-scan", "--scan-id", scanId]);
    };
    expect(await latest()).toBe(main);
    expect((await getById())["scan"]).toMatchObject({ scanId });
    using db = f.open();
    db.query(
      "UPDATE security_targets SET git_checkout_root = NULL WHERE current_path = ?",
    ).run(component);
    for (const configured of [undefined, "git"])
      await expect(latest(configured)).rejects.toThrow(
        "codex-security dedupe --scan SCAN_ID",
      );
    await expect(getById()).rejects.toThrow("absolute trusted interpreter");
    expect(await latest(hostGit)).toBe(main);
    expect(existsSync(gitProbe)).toBe(false);
    expect(existsSync(pythonProbe)).toBe(false);
  },
);

for (const history of ["scan", "workspace"] as const) {
  test.skipIf(process.platform === "win32")(
    `scans list avoids ambient Python from a former unborn checkout with a legacy ${history}`,
    async () => {
      const f = await workspace();
      const former = join(f.root, "former");
      const target = join(former, "component");
      await mkdir(target, { recursive: true });
      git(former, "init", "-q");
      const scanDir = join(f.root, "scan-0");
      let expected: string[] = [];
      if (history === "scan") {
        expected = [(await f.register(target))[0]!.scanId];
      } else {
        await runWorkbench({ ...f, pluginRoot: PLUGIN_ROOT }, [
          "create-workspace",
          "--workspace-id",
          "00000000-0000-4000-8000-000000000001",
          "--target-path",
          target,
        ]);
      }
      const state = await copyLegacyWorkbench(f, 60);
      await rename(join(former, ".git"), join(f.root, "previous-metadata"));
      const executable = join(former, "python3");

      const marker = await probe(executable, f.python);
      const cache = join(f.root, "cache");
      const command = ["scans", "list", "--scan-root", scanDir, "--json"];
      function list(python?: string) {
        return spawnSync(process.execPath, [cli, ...command], {
          cwd: f.repository,
          env: {
            ...f.environment,
            CODEX_SECURITY_STATE_DIR: state,
            XDG_CACHE_HOME: cache,
            PYTHON: python,
            PATH: former + delimiter + f.environment.PATH,
          },
          encoding: "utf8",
        });
      }
      for (const python of [undefined, "python3"]) {
        const result = list(python);
        expect(existsSync(marker)).toBe(false);
        expect(result.status).toBe(2);
        expect(result.stderr).toContain("absolute trusted interpreter");
      }
      const managed = join(
        cache,
        "codex-runtimes",
        "codex-primary-runtime/dependencies/python/bin/python3",
      );
      await mkdir(dirname(managed), { recursive: true });
      await symlink(f.python, managed);
      for (const python of [f.python, undefined]) {
        const result = list(python);
        expect(result.status, result.stderr).toBe(0);
        expect(
          JSON.parse(result.stdout).scans.map(
            (scan: { scanId: string }) => scan.scanId,
          ),
        ).toEqual(expected);
        expect(existsSync(marker)).toBe(false);
      }
    },
  );
}

const pythonCaller =
  "Python discovery protects nested and aliased binaries in the caller's PATH";
posix(pythonCaller, async () => {
  const input = process.env["CODEX_SECURITY_PYTHON_CALLER_FIXTURE"];
  if (input !== undefined) {
    const { environment, repository, python, scanId } = JSON.parse(input);
    if (environment.PYTHON) {
      await expect(
        resolvePluginPython({ protectedRoot: repository, environment }),
      ).rejects.toThrow(unusablePython);
      return;
    }
    const command = ["get-scan", "--scan-id", scanId];
    const options = {
      environment,
      protectedRoot: repository,
      pluginRoot: PLUGIN_ROOT,
      managedRuntimeRoots: [],
    };
    for (const settings of [
      {},
      { environment: { ...environment, PYTHON: ".python" } },
      { configuredPath: ".python" },
    ]) {
      const selected = await resolvePluginPython({ ...options, ...settings });
      expect(await realpath(selected)).toBe(await realpath(python));
    }
    expect((await runWorkbench(options, command))["scan"]).toMatchObject({
      scanId,
    });
    return;
  }
  const f = await workspace();
  const scanId = (await f.register(f.repository))[0]!.scanId;
  const caller = join(f.root, "caller");
  const nested = join(caller, "bin");
  const linked = join(f.root, "linked");
  const trusted = join(f.root, "trusted");
  await mkdir(nested, { recursive: true });
  await mkdir(linked);
  await mkdir(trusted);
  const markers = [];
  for (const name of ["python3", ".python"]) {
    await symlink(f.python, join(trusted, name));
    markers.push(
      await probe(join(caller, name), f.python),
      await probe(join(nested, name), f.python),
    );
    await symlink(join(nested, name), join(linked, name));
  }
  const environment = {
    ...f.environment,
    XDG_CACHE_HOME: join(f.root, "empty-cache"),
    PATH: [caller, nested, linked, trusted].join(delimiter),
  };
  const command = ["get-scan", "--scan-id", scanId];
  // The bootstrap receives a caller independently of the process cwd.
  const workbench = await f.workbench(scanId, caller, environment);
  expect((await workbench(command))["scan"]).toMatchObject({ scanId });
  const check = (cwd: string, environment: NodeJS.ProcessEnv) =>
    runTestInSubprocess(
      import.meta.path,
      pythonCaller,
      {
        CODEX_SECURITY_PYTHON_CALLER_FIXTURE: JSON.stringify({
          environment,
          repository: f.repository,
          python: f.python,
          scanId,
        }),
      },
      cwd,
    );
  check(caller, environment);
  await mkdir(join(caller, ".git"));
  const explicit = { ...environment, PYTHON: join(caller, "python3") };
  check(nested, explicit);
  await expect(
    resolvePluginPython({ protectedRoot: nested, environment: explicit }),
  ).rejects.toThrow(unusablePython);
  for (const marker of markers) expect(existsSync(marker)).toBe(false);
});

test("latest and workflow accept a configured interpreter inside unrelated saved history", async () => {
  const f = await pair(true);
  const workflowId = "scoped-bootstrap";
  await deduplicateScanInternal(
    f.first,
    { workflowId, embedding: f.embedding },
    { environment: f.environment, reviewer: f.reviewer },
  );
  const unrelated = join(f.root, "other");
  git(f.root, "clone", "-q", f.repository, unrelated);
  const target = join(unrelated, "component");
  await commitComponents(unrelated, target);
  await f.scan(target);
  async function workflow(python: string) {
    const workbench = await f.workbench({ workflowId }, f.repository, {
      PYTHON: python,
    });
    const result = await workbench(
      ["finding-workflow"],
      JSON.stringify({ id: workflowId, action: "get" }),
    );
    return result["workflow"];
  }
  const configured = createPythonVenv(f.python, join(target, "venv"));
  expect(await f.select("latest", f.repository, { PYTHON: configured })).toBe(
    f.second,
  );
  expect(await workflow(configured)).toMatchObject({ scanId: f.first });

  if (process.platform === "win32") return;
  await rm(target, { recursive: true });
  const python = join(unrelated, "python3");
  const marker = await probe(python, f.python);
  const discover = {
    PATH: unrelated + delimiter + f.environment.PATH,
    XDG_CACHE_HOME: join(f.root, "empty-cache"),
  };
  for (const PYTHON of [undefined, "python3"])
    expect(
      await f.select("latest", f.repository, { ...discover, PYTHON }),
    ).toBe(f.second);
  expect(existsSync(marker)).toBe(false);
  expect(await f.select("latest", f.repository, { PYTHON: python })).toBe(
    f.second,
  );
  expect(existsSync(marker)).toBe(true);
  await rm(marker);
  const blocked = join(f.root, "private");
  await mkdir(blocked);
  using db = f.open();
  db.query(
    "UPDATE scans SET status='failed',target_path=?,target_id=NULL WHERE id=?",
  ).run(join(blocked, "target"), f.second);
  await chmod(blocked, 0);
  try {
    expect(await workflow(python)).toMatchObject({ scanId: f.first });
    expect(existsSync(marker)).toBe(true);
  } finally {
    await chmod(blocked, 0o700);
  }
});

posix(
  "legacy workflow state protects its bound target before Python discovery",
  async () => {
    const f = await workspace();
    const scanId = "11111111-1111-4111-8111-111111111111";
    const workflowId = "legacy-workflow";
    await mkdir(dirname(f.databasePath));
    using db = new Database(f.databasePath);
    db.exec(
      "CREATE TABLE scans (id TEXT PRIMARY KEY, target_path TEXT NOT NULL); CREATE TABLE finding_workflows (id TEXT PRIMARY KEY, state_json TEXT NOT NULL)",
    );
    db.query("INSERT INTO scans VALUES (?, ?)").run(scanId, f.repository);
    db.query("INSERT INTO finding_workflows VALUES (?, ?)").run(
      "legacy-workflow",
      JSON.stringify({ scanId }),
    );

    const python = join(f.repository, "python3");
    const marker = await probe(python);
    const workbench = await f.workbench({ workflowId }, f.root, {
      PYTHON: python,
    });
    await expect(
      workbench(
        ["finding-workflow"],
        JSON.stringify({ id: workflowId, action: "get" }),
      ),
    ).rejects.toThrow(unusablePython);
    expect(existsSync(marker)).toBe(false);
  },
);
async function copyLegacyWorkbench(
  f: Awaited<ReturnType<typeof workspace>>,
  version: number,
) {
  const state = join(f.root, `legacy-${version}`);
  await mkdir(state);
  const script = `
import sqlite3, sys
sys.path.insert(0, sys.argv[1])
from workbench_schema import MIGRATIONS
connection = sqlite3.connect(sys.argv[2])
connection.execute("CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)")
for version, name, sql in MIGRATIONS:
    if version > int(sys.argv[4]): break
    connection.executescript(sql)
    connection.execute("INSERT INTO schema_migrations VALUES (?, ?, ?)", (version, name, "2026-01-01T00:00:00Z"))
connection.execute("ATTACH DATABASE ? AS source", (sys.argv[3],))
for table in ["security_targets", "workspaces", "scans", "scan_progress"]:
    columns = ",".join(row[1] for row in connection.execute(f"PRAGMA main.table_info({table})"))
    if not columns: continue
    connection.execute(f"INSERT INTO main.{table} ({columns}) SELECT {columns} FROM source.{table}")
connection.commit()
connection.close()
`;
  execFileSync(f.python, [
    "-I",
    "-B",
    "-c",
    script,
    join(PLUGIN_ROOT, "scripts"),
    join(state, "workbench.sqlite3"),
    join(f.environment.CODEX_SECURITY_STATE_DIR, "workbench.sqlite3"),
    String(version),
  ]);
  return state;
}

test("latest reads and upgrades pre-registry history with and without progress", async () => {
  const f = await pair();
  for (const version of [1, 15]) {
    const state = await copyLegacyWorkbench(f, version);
    expect(
      await f.select("latest", f.repository, {
        PYTHON: f.python,
        CODEX_SECURITY_STATE_DIR: state,
      }),
    ).toBe(f.second);
    using db = f.open(join(state, "workbench.sqlite3"));
    expect(db.query("SELECT current_path FROM security_targets").all()).toEqual(
      [{ current_path: f.repository }],
    );
  }
});

test("latest orders updates from scan and progress by exact instant, then start time and ID", async () => {
  const f = await pair();
  const [a, b] = f.first < f.second ? [f.first, f.second] : [f.second, f.first];
  using db = f.open();
  const older = "2099-01-01t02:00:00.0001+02:00";
  const newer = "2099-01-01t00:00:00.0002z";
  const huge = "2099-01-01T00:00:00." + "0".repeat(100_000);
  function update(id: string, scan: string, progress = scan, start = older) {
    db.query("UPDATE scans SET updated_at=?,started_at=? WHERE id=?").run(
      scan,
      start,
      id,
    );
    db.query("UPDATE scan_progress SET updated_at=? WHERE scan_id=?").run(
      progress,
      id,
    );
  }
  async function latest() {
    const workbench = await f.workbench("latest", f.repository, {
      PYTHON: f.python,
    });
    const history = await workbench([
      "list-scans",
      "--repository",
      f.repository,
      "--status",
      "complete",
    ]);
    return (history["scans"] as { scanId: string }[])[0]!.scanId;
  }
  update(a, older, older, newer);
  update(b, older, newer);
  expect(await latest()).toBe(b);
  update(b, newer, older);
  expect(await latest()).toBe(b);
  for (const [before, after] of [
    ["0001-01-01T00:00:00Z", "0001-01-01T00:00:00.1Z"],
    ["9999-12-31T23:30:00Z", "9999-12-31T23:30:00-01:00"],
    ["2099-01-01T00:00:00", "2099-01-01T01:00:00"],
    [huge + "1Z", huge + "2Z"],
  ] as const) {
    update(a, before);
    update(b, after);
    expect(await latest(), before.slice(0, 40)).toBe(b);
  }
  update(a, huge + "Z");
  update(b, "2099-01-01T02:00:00+02:00");
  expect(await latest()).toBe(a);
  update(a, "2099-01-01T02:00:00.100+02:00");
  update(b, "2099-01-01T00:00:00.1Z", undefined, newer);
  expect(await latest()).toBe(b);
  db.query("UPDATE scans SET canceled_at=? WHERE id=?").run(newer, b);
  expect(await latest()).toBe(a);
});

test("latest deduplication reuses directory embeddings from an earlier registration with a later seal", async () => {
  const f = await workspace();
  const [first, other] = await f.complete(
    [f.repository, f.repository],
    ["2099-01-01T00:00:00.5Z", "2099-01-01T02:00:00+02:00"],
  );
  const findingsPath = join(first!.scanDir, "findings.json");
  const original = await readJson<FindingsDocument>(findingsPath);
  const request = mockEmbeddingApi(2);
  const onEmbeddingUsage = mock();
  const deps = {
    environment: {
      ...f.environment,
      OPENAI_API_KEY: " \t",
      CODEX_API_KEY: "secondary",
    },
    reviewer: models().reviewer,
    fetch: rejecting("Unexpected publication"),
    currentDirectory: () => f.repository,
  };
  const direct = await deduplicateScanDirectoryInternal(
    first!.scanDir,
    { repository: f.repository, onEmbeddingUsage },
    deps,
  );
  expect(direct).toMatchObject({
    scanId: first!.scanId,
    deduplicationStatus: "completed",
    duplicateGroups: [
      expect.arrayContaining([original.findings[0]!.findingId]),
    ],
  });
  const dedupe = () =>
    deduplicateScanInternal("latest", { onEmbeddingUsage }, deps);
  expect(await dedupe()).toEqual(direct);
  expect(request).toHaveBeenCalledTimes(1);
  expect(request.mock.calls[0]![1]?.headers).toMatchObject({
    Authorization: "Bearer secondary",
  });
  expect(onEmbeddingUsage.mock.calls).toEqual([
    [
      {
        model: EMBEDDING_MODEL,
        inputCount: 2,
        inputTokens: 41,
        outcome: "completed",
        durationMs: expect.any(Number),
      },
    ],
  ]);
  expect(await readJson(findingsPath)).toEqual(original);
  await rename(first!.scanDir, join(f.root, "backup"));
  await rename(other!.scanDir, first!.scanDir);
  await expect(dedupe()).rejects.toThrow("do not match selected scan");
});

posix(
  "latest excludes Git in inaccessible, symlinked and non-Git history",
  async () => {
    const f = await pair(true);
    const markers = [];
    const paths = [];
    using db = f.open();
    for (const state of ["inaccessible", "symlinked", "plain"]) {
      const checkout = join(f.root, state);
      paths.push(checkout);
      await mkdir(checkout);
      markers.push(await probe(join(checkout, "git")));
      let target = checkout;
      if (state !== "plain") {
        await mkdir(join(checkout, ".git"));
        target = join(checkout, "component");
        if (state === "symlinked") {
          const destination = join(f.root, "external");
          await mkdir(destination);
          await symlink(destination, target);
        } else {
          await mkdir(target, { mode: 0 });
          target = join(target, "child");
        }
      }
      insertSavedTarget(db, state, target, checkout);
    }
    db.query(
      "UPDATE scans SET target_path=?,target_id='inaccessible',repository_generation=NULL,target_revision='unversioned',updated_at='invalid' WHERE id=?",
    ).run(join(f.root, "inaccessible/component/child"), f.second);
    try {
      expect(
        await f.select("latest", f.repository, {
          PATH: [...paths, f.environment.PATH].join(delimiter),
          PYTHON: f.python,
        }),
      ).toBe(f.first);
      for (const marker of markers) expect(existsSync(marker)).toBe(false);
    } finally {
      await chmod(join(f.root, "inaccessible/component"), 0o700);
    }
  },
);

posix(
  "bootstrap protects a target committed only to the live WAL",
  async () => {
    const f = await workspace();
    const id = (await f.register(f.repository))[0]!.scanId;
    const target = join(f.root, "wal-target");
    await mkdir(target);
    const python = join(target, "python3");
    const marker = await probe(python);
    using db = f.open();
    db.exec("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0");
    db.query("UPDATE scans SET target_path=? WHERE id=?").run(target, id);
    await expect(
      f.select(id, f.repository, { PYTHON: python }),
    ).rejects.toThrow(unusablePython);
    expect(existsSync(marker)).toBe(false);
  },
);

test("saved-scan bootstrap waits for a concurrent database writer", async () => {
  const f = await workspace();
  const scanId = (await f.register(f.repository))[0]!.scanId;
  const writer = spawn(
    process.execPath,
    [
      "-e",
      `
    const { Database } = require("bun:sqlite");
    const database = new Database(${JSON.stringify(join(f.environment.CODEX_SECURITY_STATE_DIR, "workbench.sqlite3"))});
    database.exec("PRAGMA journal_mode = DELETE; BEGIN EXCLUSIVE");
    process.stdout.write("locked");
    setTimeout(() => {
      database.exec("COMMIT");
      database.close();
    }, 200);
  `,
    ],
    { stdio: ["ignore", "pipe", "pipe"] },
  );
  const closed = once(writer, "close");
  try {
    await Promise.race([
      once(writer.stdout!, "data"),
      closed.then(() => {
        throw new Error("Writer exited before acquiring its lock");
      }),
    ]);
    const workbench = await savedScanWorkbench(scanId, {
      environment: f.environment,
      currentDirectory: f.repository,
      pluginRoot: PLUGIN_ROOT,
    });
    const result = await workbench(["get-scan", "--scan-id", scanId]);
    expect((result["scan"] as { scanId: string }).scanId).toBe(scanId);
    expect((await closed)[0]).toBe(0);
  } finally {
    writer.kill();
    await closed;
  }
});

posix(
  "a linked worktree protects the original checkout before and after component removal",
  async () => {
    const f = await workspace(true);
    const component = join(f.repository, "component");
    await commitComponents(f.repository, component);
    const id = await f.scan(component);
    const linked = join(f.root, "linked");
    addDetachedWorktree(f.repository, linked);
    const caller = join(linked, "component");
    const python = join(f.repository, "python3");
    const marker = await probe(python, f.python);
    const explicit = () => f.select("latest", caller, { PYTHON: python });
    expect(await f.select("latest", caller)).toBe(id);
    await expect(explicit()).rejects.toThrow(unusablePython);
    await rm(component, { recursive: true });
    await expect(explicit()).rejects.toThrow(unusablePython);
    await expect(f.select(id, linked, { PYTHON: python })).rejects.toThrow(
      unusablePython,
    );
    await symlink(caller, component);
    expect(
      await f.select(id, linked, {
        PATH: f.repository + delimiter + f.environment.PATH,
        PYTHON: "python3",
      }),
    ).toBe(id);
    expect(existsSync(marker)).toBe(false);
  },
);

test("latest matches bracketed IPv6 clone origins and distinguishes ports", async () => {
  const f = await workspace(true);
  const clone = cloneWithOrigins(
    f.repository,
    "https://[2001:db8::1:444]/project.git",
    "git@[2001:0db8:0:0:0:0:1:444]:project",
  );
  const [local, other] = await f.complete([f.repository, clone]);
  expect(await f.select("latest")).toBe(other!.scanId);
  for (const remote of [
    "https://[2001:db8::1]:444/project.git",
    "https://[2001:db8::1:444]\\@elsewhere.test/project.git",
    "ssh://[2001:db8::1:444]/project.git?",
    "ssh://[2001:db8::1:444]/project.git#",
  ]) {
    setOrigin(clone, remote);
    expect(await f.select("latest")).toBe(local!.scanId);
  }
});

test("latest distinguishes local paths and follows Git's SSH URL escaping", async () => {
  const f = await workspace(true);
  const clone = cloneWithOrigins(
    f.repository,
    "git@host.test:project",
    "./local@host.test:project",
  );
  const [local, other] = await f.complete([f.repository, clone]);
  expect(await f.select("latest")).toBe(local!.scanId);
  for (const remote of [
    "ssh://other.test%2F@host.test/project",
    "SSH://host.test/project",
    "https://%68ost.test/project",
  ]) {
    setOrigin(clone, remote);
    expect(await f.select("latest")).toBe(local!.scanId);
  }
  setOrigin(f.repository, "ssh://ext/:project");
  setOrigin(clone, "ext::project");
  expect(await f.select("latest")).toBe(local!.scanId);
  setOrigin(f.repository, "https://host.test/team@[::1]/project");
  setOrigin(clone, "ssh://host.test/team@[::1]/project");
  expect(await f.select("latest")).toBe(local!.scanId);
  setOrigin(f.repository, "ssh://[::1]/team%2Fproject");
  setOrigin(clone, "git@[::1]:team%2Fproject");
  expect(await f.select("latest")).toBe(local!.scanId);
  setOrigin(clone, "git@[::1]:team/project");
  expect(await f.select("latest")).toBe(other!.scanId);
});

test("latest preserves literal host aliases across HTTPS and SCP", async () => {
  const f = await workspace(true);
  const clone = cloneWithOrigins(
    f.repository,
    "https://127.1/team/project",
    "git@127.1:team/project.git",
  );
  const [local, other] = await f.complete([f.repository, clone]);
  expect(await f.select("latest")).toBe(other!.scanId);
  setOrigin(clone, "git@127.0.0.1:team/project.git");
  expect(await f.select("latest")).toBe(local!.scanId);
});

test("latest enforces component scope across linked worktrees and same-origin clones", async () => {
  const f = await workspace(true);
  const a = join(f.repository, "a");
  await commitComponents(f.repository, a, join(f.repository, "b"));
  const linked = join(f.root, "linked");
  addDetachedWorktree(f.repository, linked);
  const clone = cloneWithOrigins(
    f.repository,
    origin,
    "git@example.test:team/components.git",
  );
  const [local, remote] = await f.complete([
    a,
    join(clone, "a"),
    ...[f.repository, linked, clone].map((root) => join(root, "b")),
  ]);
  const marker =
    process.platform === "win32" ? null : await probe(join(clone, "git"));
  expect(
    await f.select("latest", a, {
      PYTHON: f.python,
      PATH: clone + delimiter + f.environment.PATH,
    }),
  ).toBe(remote!.scanId);
  if (marker) expect(existsSync(marker)).toBe(false);
  await rename(join(clone, ".git"), join(f.root, "old-metadata"));
  git(clone, "init", "-q");
  git(clone, "remote", "add", "origin", origin);
  expect(await f.select("latest", a)).toBe(local!.scanId);
});

test.each(["checkout", "metadata"])(
  "latest excludes the former owner after replacing %s",
  async (kind) => {
    const f = await workspace(true);
    await f.scan();
    const path =
      kind === "checkout" ? f.repository : join(f.repository, ".git");
    await rename(path, join(f.root, "previous"));
    git(f.root, "init", "--quiet", f.repository);
    await expect(f.select("latest")).rejects.toThrow("No completed saved scan");
  },
);

test("generation-bound history survives removal and replacement of a linked worktree", async () => {
  const f = await workspace(true);
  const linked = join(f.root, "linked");
  addDetachedWorktree(f.repository, linked);
  const [own, other] = await f.complete([f.repository, linked]);
  git(f.repository, "worktree", "remove", "--force", linked);
  using db = f.open();
  db.query(
    "UPDATE security_targets SET repository_identity=NULL WHERE id=(SELECT target_id FROM scans WHERE id=?)",
  ).run(other!.scanId);
  db.query("UPDATE scans SET status='failed' WHERE id=?").run(own!.scanId);
  expect(await f.select("latest")).toBe(other!.scanId);
  await mkdir(linked);
  expect(await f.select("latest")).toBe(other!.scanId);
  git(linked, "init", "-q");
  expect(await f.select("latest")).toBe(other!.scanId);
});
