import { createPythonVenv } from "./support/python-probe.js";
import { withProtectedExecutableRoots } from "../src/trusted-executable.js";
import {
  basicUsage,
  legacyUsageRecord,
  appendRecord,
} from "./support/usage-rollout.js";
import { createCliTest } from "./support/cli-run.js";
import { workbenchCommand } from "./support/workbench-command.js";
import {
  copyRegisteredDraft,
  runWorkbenchFixtureCommands,
} from "./support/workbench-fixtures.js";
import { git } from "./git-fixture.js";
import { readFileSync, existsSync } from "node:fs";
import { Database } from "bun:sqlite";
import {
  jsonLines,
  readJson,
  readJsonLines,
  writeJson,
} from "./support/json.js";
import { hash, randomUUID } from "node:crypto";
import { stripVTControlCharacters } from "node:util";
import {
  appendFile,
  chmod,
  cp,
  mkdir,
  readFile,
  readdir,
  rename,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { basename, relative, delimiter, dirname, join } from "node:path";
import { afterEach, expect, mock, spyOn, test } from "bun:test";
import { parse as parseToml } from "smol-toml";
import { strToU8, zipSync } from "fflate";
import { main } from "../src/cli.js";
import { scanPreflightCodexConfig, type ScanOptions } from "../src/api.js";
import { writeCodexConfig, type JsonObject } from "../src/config.js";
import {
  probeCodexSandbox,
  resolvePluginSource,
  runWorkbench,
} from "../src/runtime.js";
import { readKnowledgeBaseSnapshot } from "../src/knowledge-base.js";
import { saveScanKnowledge, scanInputIdentity } from "../src/scan-inputs.js";
import { workflowDigest } from "../src/finding-workflow.js";
import {
  OperationTelemetry,
  readOperationTelemetry,
} from "../src/operation-telemetry.js";
import { dependencies } from "./cli-fixtures.js";
import { useTestPython } from "./support/python.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { TestClient } from "./support/api-client.js";
import {
  completedEvents,
  failedEvents,
  preparedRuntime,
} from "./support/api-events.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { fail } from "./support/errors.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures();
const pythonOnPath =
  process.platform === "win32"
    ? useTestPython(false)
    : () => Bun.which("python3") ?? Bun.which("python");
afterEach(cleanup);

type ResumeOptions = {
  mode?: "deep" | "standard";
  bulk?: boolean;
  settings?: Pick<
    ScanOptions,
    | "excludePaths"
    | "safetyIdentifier"
    | "maxCostUsd"
    | "maxTimeMinutes"
    | "ownerSuggestions"
    | "postScanPrompt"
    | "auth"
    | "knowledgeBasePaths"
    | "cyberAccessProgram"
    | "severityRubric"
  > & {
    config?: JsonObject;
    providerProfile?: JsonObject;
    recipeRepositoryAlias?: boolean;
    registrationFiles?: Pick<
      ScanOptions,
      "scanPromptFile" | "postScanPromptFile" | "rubricPath"
    > & { codexOverrides?: JsonObject };
    sqliteHome?: string;
    executableSourcePaths?: string[];
    executableSourceRoots?: string[];
    pythonDiscoveryRoots?: string[];
    target?: { kind: "paths"; paths: string[] };
    sealedPricing?: JsonObject;
    knowledgeBaseProtectedRoots?: string[];
    scanInputs?: JsonObject;
    requestedCyberAccessProgram?: ScanOptions["cyberAccessProgram"];
  };
  resolvedDeep?: boolean;
  legacyKnowledge?: boolean;
  beforeCheckpoint?: boolean;
};

async function workspace(bulk = false) {
  const root = await temporaryDirectory();
  const repository = bulk
    ? join(root, "checkouts", "repo")
    : join(root, "repository");
  const scanDir = bulk
    ? join(root, "artifacts", "repo", "attempt-1")
    : join(root, "scan");
  const codexHome = join(root, "state", "codex-home");
  await mkdir(repository, { recursive: true });
  await mkdir(scanDir, { recursive: true, mode: 0o700 });
  await mkdir(join(codexHome, "sessions"), { recursive: true, mode: 0o700 });
  await writeFile(join(repository, "source.py"), "# synthetic source\n");
  const input = join(root, "repositories.csv");
  const python = pythonOnPath();
  if (python === null) throw new Error("Python is required for this test.");
  const environment: NodeJS.ProcessEnv & {
    CODEX_SECURITY_STATE_DIR: string;
    CODEX_HOME: string;
  } = {
    PATH: process.env["PATH"],
    SystemRoot: process.env["SystemRoot"],
    TEMP: process.env["TEMP"],
    TMP: process.env["TMP"],
    CODEX_HOME: codexHome,
    CODEX_SECURITY_STATE_DIR: join(root, "state"),
  };
  const command = workbenchCommand(python, () => environment);
  const threadId = randomUUID();
  const sessionPath = join(codexHome, "sessions", `rollout-${threadId}.jsonl`);

  return {
    root,
    input,
    repository,
    scanDir,
    codexHome,
    environment,
    python,
    command,
    threadId,
    sessionPath,
  };
}

const context = "Keep the original scan instructions.";
async function interruptedScan({
  mode = "deep",
  bulk = false,
  settings: {
    recipeRepositoryAlias,
    registrationFiles,
    sqliteHome,
    ...settings
  } = {},
  resolvedDeep = false,
  legacyKnowledge = false,
  beforeCheckpoint = false,
}: ResumeOptions = {}) {
  const base = await workspace(bulk);
  const {
    root,
    input,
    repository,
    scanDir,
    environment,
    python,
    command,
    threadId,
    sessionPath,
  } = base;
  const knowledge =
    !legacyKnowledge && settings.knowledgeBasePaths?.length
      ? await readKnowledgeBaseSnapshot(settings.knowledgeBasePaths)
      : undefined;
  if (bulk) {
    git(repository, "init", "-q");
    git(repository, "config", "--local", "core.autocrlf", "false");
    git(repository, "add", ".");
    git(repository, "commit", "-qm", "fixture");
    const source = join(root, "source");
    git(repository, "clone", "--quiet", "--no-hardlinks", repository, source);
    const task = {
      id: "repo",
      repository: source,
      revision: git(repository, "rev-parse", "HEAD"),
      mode,
    };
    await writeFile(
      input,
      `id,repository,revision,mode\nrepo,${source},${task.revision},${mode}\n`,
    );

    await writeJson(join(root, "manifest.json"), {
      version: 2,
      tasks: [task],
      knowledgeBaseDigests: knowledge
        ? { [mode]: workflowDigest(knowledge.documents) }
        : undefined,
    });
    await appendRecord(join(root, "results.jsonl"), {
      ...task,
      status: "failed",
      attempt: 1,
      outputDir: scanDir,
      error: "Occupied attempt",
    });
  }
  const knowledgeSnapshot = bulk ? undefined : knowledge;
  if (sqliteHome) environment["CODEX_SQLITE_HOME"] = sqliteHome;
  const codexHome = base.codexHome;
  const savedRepository = recipeRepositoryAlias
    ? join(root, "saved-repository-alias")
    : repository;
  if (recipeRepositoryAlias)
    await symlink(repository, savedRepository, "junction");
  const recipe = {
    repository: savedRepository,

    target: { kind: "repository", paths: [] },
    mode,
    config: {
      model: "gpt-5.6-sol",
      approval_policy: "never",
    },
    pluginVersion: "0.1.0",
    requiresScanPrompt: true,
    pythonDiscoveryRoots: [],
    ...settings,
    ...(sqliteHome
      ? {
          sealedUsagePaths: {
            CODEX_HOME: codexHome,
            CODEX_SQLITE_HOME: sqliteHome,
          },
        }
      : {}),
    ...(knowledgeSnapshot === undefined
      ? {}
      : {
          scanInputs: scanInputIdentity(context, knowledgeSnapshot),
        }),
    ...(mode === "deep"
      ? {
          deepScan: {
            workers: 2,
            maxDiscoveryRuns: 5,
            ...(resolvedDeep
              ? {
                  subagents: 0,
                  stopAfterNoNew: 6,
                  stopAfterConsecutiveErrors: 2,
                  maxTimeHours: 1.5,
                }
              : {}),
          },
          ...(resolvedDeep ? { deepScanResolved: true } : {}),
        }
      : {}),
  };
  let registration: JsonObject | undefined;
  if (registrationFiles) {
    const stop = "Captured SDK registration";
    let register: (() => Promise<JsonObject>) | undefined;
    const { codexOverrides, ...files } = registrationFiles;
    await using client = new TestClient(
      { pythonPath: python, ...(codexOverrides && { codexOverrides }) },
      {
        environment,
        prepareRuntime: async () => preparedRuntime(codexHome),
        runWorkbench: async (options, args, input) => {
          if (args[0] === "register-cli-scan") {
            register = () => command(args, input);
            throw new Error(stop);
          }
          return runWorkbench(options, args, input);
        },
      },
    );
    await expect(
      client.run(repository, {
        mode,
        outputDir: scanDir,
        ...files,
      }),
    ).rejects.toThrow(stop);
    // Save the actual SDK request after cleanup so the fixture models a crash
    // with a running scan. A rejected registration is recovered and failed.
    registration = await register!();
  }
  registration ??= await command(
    [
      "register-cli-scan",
      "--repository",
      repository,
      "--scan-dir",
      scanDir,
      "--registration-json-stdin",
    ],
    JSON.stringify({
      recipe,
      userContext: context,
    }),
  );
  const scanId = registration["scanId"] as string;
  if (knowledgeSnapshot !== undefined)
    await saveScanKnowledge(scanDir, knowledgeSnapshot);
  const setupCommands = [
    ["set-scan-thread", "--scan-id", scanId, "--thread-id", threadId],
  ];

  await appendRecord(sessionPath, {
    type: "session_meta",
    payload: { id: threadId, cwd: scanDir },
  });
  if (mode === "deep" && !beforeCheckpoint) {
    setupCommands.push([
      "begin-deep-scan",
      "--scan-id",
      scanId,
      "--thread-id",
      threadId,
      "--workflow-version",
      "deep-scan-mcp/v1",
    ]);
    const workerId = randomUUID();
    const prompt = join(scanDir, "setup-prompt.md");
    await writeFile(prompt, "Saved setup prompt.\n");
    for (const status of ["running", "succeeded"]) {
      setupCommands.push([
        "upsert-deep-scan-worker",
        "--scan-id",
        scanId,
        "--worker-id",
        workerId,
        "--kind",
        "setup",
        "--status",
        status,
        "--prompt-path",
        prompt,
        "--artifact-dir",
        scanDir,
      ]);
    }
  }
  await runWorkbenchFixtureCommands(python, environment, setupCommands);

  const args = bulk
    ? ["bulk-scan", input, "--output-dir", root, "--recover", "--json"]
    : ["scans", "resume", scanId, "--json"];
  async function resume(deps: Parameters<typeof main>[3], ...flags: string[]) {
    const cli = createCliTest(main);
    const code = await cli.runCli([...args, ...flags], deps);
    return { code, output: cli.stdout.text(), error: cli.stderr.text() };
  }
  return {
    ...base,
    recipe,
    registration,
    resumeOptions: { mode, outputDir: scanDir, resumeScanId: scanId },
    scanId,
    args,
    resume,
    scanCommand: (name: string, ...args: string[]) =>
      command([name, "--scan-id", scanId, ...args]),
  };
}
type Scan = Awaited<ReturnType<typeof interruptedScan>>;
type CreateCodex = NonNullable<
  ConstructorParameters<typeof TestClient>[1]["createCodex"]
>;
type TestThread = ReturnType<Awaited<ReturnType<CreateCodex>>["startThread"]>;

function resumingCodex(
  expectedId: string,
  runStreamed: TestThread["runStreamed"],
) {
  return {
    startThread: () => fail("Unexpected new session"),
    resumeThread(id: string) {
      expect(id).toBe(expectedId);
      return { id, runStreamed };
    },
  };
}

function resumeDependencies(
  f: Awaited<ReturnType<typeof workspace>>,
  createCodex: CreateCodex = () => fail("Unexpected Codex launch"),
  runtimeOverrides: Partial<ReturnType<typeof preparedRuntime>> = {},
  overrides: ConstructorParameters<typeof TestClient>[1] = {},
) {
  return {
    ...dependencies({ environment: f.environment, currentDirectory: f.root }),
    runWorkbench: f.command,
    createSecurity: (config: ConstructorParameters<typeof TestClient>[0]) =>
      new TestClient(config, {
        environment: f.environment,
        prepareRuntime: async () => {
          const runtime = {
            ...preparedRuntime(f.codexHome),
            ...runtimeOverrides,
          };
          runtime.configPath = join(f.root, "resumed-runtime.toml");
          runtime.environment = Object.fromEntries(
            Object.entries(f.environment).filter(
              (entry): entry is [string, string] => entry[1] !== undefined,
            ),
          );
          runtime.plugin.version = JSON.parse(
            await readFile(
              join(PLUGIN_ROOT, ".codex-plugin", "plugin.json"),
              "utf8",
            ),
          ).version;
          return runtime;
        },
        resolvePluginPython: async () => f.python,
        runWorkbench,
        createCodex,
        ...overrides,
      }),
  };
}

async function finishDiscovery(f: Scan) {
  // Expire the persisted coordinator so the time cap admits partial results.
  using db = new Database(
    join(f.environment.CODEX_SECURITY_STATE_DIR, "workbench.sqlite3"),
  );
  db.query(
    "UPDATE deep_scan_runs SET created_at='2000-01-01T00:00:00+00:00' WHERE scan_id=?",
  ).run(f.scanId);
  const { target } = f.registration["contract"] as {
    target: { allowedKinds: string[] };
  };
  await copyRegisteredDraft(f.scanDir, f.scanId, {
    kind: target.allowedKinds[0]!,
  });
  const findings = join(f.scanDir, "findings.json");
  await writeJson(findings, {
    ...(await readJson<JsonObject>(findings)),
    findings: [],
  });
  const coverage = join(f.scanDir, "coverage.json");
  await writeJson(coverage, {
    ...(await readJson<JsonObject>(coverage)),
    mode: f.recipe.target.kind === "paths" ? "scoped_path" : "deep_repository",
    completeness: "partial",
    surfaces: [],
    deferred: [{ id: "time_cap", reason: "Synthetic time cap" }],
  });
  await f.scanCommand(
    "finish-deep-scan",
    "--terminal-reason",
    "capped",
    "--manifest-path",
    join(f.scanDir, "scan-manifest.json"),
  );
}

const disconnected = "Connection failed: error sending request";
const completed = (f: Scan) => ({ events: completedEvents(f.threadId) });
const resumeTurn = (f: Scan, run: TestThread["runStreamed"]) =>
  resumeDependencies(f, () => resumingCodex(f.threadId, run));
const noLaunch = (f: Scan) => resumeDependencies(f);

test.skipIf(process.platform !== "win32").each(["deep", "standard"] as const)(
  "CLI resumes the original Windows %s session before its first output checkpoint",
  async (mode) => {
    const f = await interruptedScan({ mode, beforeCheckpoint: true });
    const grant = Bun.spawnSync([
      join(process.env["SystemRoot"]!, "System32", "icacls.exe"),
      f.scanDir,
      "/grant",
      "*S-1-5-11:(OI)(CI)M",
    ]);
    expect(grant.exitCode, grant.stderr.toString()).toBe(0);

    const { error } = await f.resume(
      resumeTurn(f, async () => ({ events: failedEvents(disconnected) })),
    );
    expect(error).toContain(disconnected);
    expect((await f.scanCommand("get-scan"))["scan"]).toMatchObject({
      continuationThreadId: f.threadId,
      progress: { status: "running" },
    });
  },
);

test("Deep resume revalidates contents, directory identity and session ownership", async () => {
  const f = await interruptedScan();
  const source = join(f.repository, "source.py");
  const previous = join(f.root, "previous-checkout");
  async function rejects(reason: string) {
    const before = await f.scanCommand("get-scan");
    const { code, error } = await f.resume(noLaunch(f));
    expect(code).toBe(2);
    expect(error).toContain(reason);
    expect(await f.scanCommand("get-scan")).toEqual(before);
  }
  const original = await readFile(source);
  await writeFile(source, "changed");
  await rejects("revision or contents changed");
  await writeFile(source, original);
  await rename(f.repository, previous);
  await cp(previous, f.repository, { recursive: true });
  await rejects("checkout is missing or was replaced");
  await rm(f.repository, { recursive: true });
  await rename(previous, f.repository);
  await f.scanCommand("set-scan-thread", "--thread-id", randomUUID());
  await rejects("original owning CLI session");
});

const resumePlugins =
  process.platform === "win32" ? ["bundled", "zip"] : ["bundled"];
test.each(resumePlugins)(
  "CLI resumes through native execution with current permissions and preserves interrupted state and output permissions (%s)",
  resumeWithPlugin,
);

async function resumeWithPlugin(source: string) {
  const markdown = "Keep the grading policy chosen when this scan started.";
  const severityRubric = {
    markdown,
    revision: 12,
    sha256: hash("sha256", markdown),
  };
  const f = await interruptedScan({ settings: { severityRubric } });
  const bootstrapWorkspace = join(f.root, "resumed-bootstrap");
  await mkdir(bootstrapWorkspace);
  const archive = join(f.root, "selected.zip");
  if (source === "zip") {
    await writeFile(
      archive,
      zipSync({
        ".codex-plugin/plugin.json": strToU8(
          JSON.stringify({ name: "codex-security", version: "0.1.0" }),
        ),
        "skills/deep-security-scan/SKILL.md": strToU8(
          "# Custom resumed workflow",
        ),
      }),
    );
  }
  const selected =
    source === "zip"
      ? await resolvePluginSource(archive, bootstrapWorkspace, undefined, true)
      : undefined;
  Object.assign(f.environment, {
    CODEX_SECURITY_ENABLE_REMOTE_SEVERITY_RUBRIC: "1",
  });
  using request = spyOn(globalThis, "fetch").mockRejectedValue(
    new Error("Unexpected rubric lookup"),
  );
  await f.scanCommand(
    "update-scan-context",
    "--thread-id",
    f.threadId,
    "--user-context",
    "Review the revised scan scope.",
  );
  if (process.platform !== "win32") await chmod(f.scanDir, 0o755);
  const feedbackPath = join(
    f.scanDir,
    "artifacts",
    "01_context",
    "false_positive_feedback.json",
  );
  const originalFeedback =
    JSON.stringify([{ reason: "Original reviewer rationale." }]) + "\n";
  await mkdir(join(f.scanDir, "artifacts", "01_context"), {
    recursive: true,
  });
  await writeFile(feedbackPath, originalFeedback, { mode: 0o600 });
  const originalHome = join(f.root, "original-codex-home");
  await appendRecord(f.sessionPath, {
    type: "turn_context",
    payload: {
      permission_profile: {
        type: "managed",
        file_system: {
          type: "restricted",
          entries: [
            { path: { type: "path", path: originalHome }, access: "deny" },
          ],
        },
      },
    },
  });
  const before = await f.scanCommand(
    "get-deep-scan",
    "--thread-id",
    f.threadId,
  );

  const deps = resumeDependencies(
    f,
    (options) => ({
      startThread: () => fail("Unexpected new session"),
      resumeThread(threadId, threadOptions) {
        expect(threadId).toBe(f.threadId);
        expect(threadOptions.workingDirectory).toBe(f.scanDir);
        expect(threadOptions.approvalPolicy).toBe("never");
        expect(options.config).toMatchObject({
          model: f.recipe.config["model"],
          default_permissions: "codex_security_scan",
        });
        const permissions = parseToml(options.configOverrides!.join("\n")) as {
          permissions: {
            codex_security_scan: {
              filesystem: Record<string, unknown>;
            };
          };
        };
        const filesystem =
          permissions.permissions.codex_security_scan.filesystem;
        expect(filesystem[f.codexHome]).toEqual({ ".": "deny" });
        expect(filesystem[originalHome]).toBeUndefined();
        if (process.platform === "win32") {
          const currentPlugin = options.env!["CODEX_SECURITY_PLUGIN_ROOT"]!;
          if (selected) {
            // The fixture root and its process temp parent can both host the ZIP.
            expect([f.root, dirname(f.root)]).toContain(
              dirname(dirname(currentPlugin)),
            );
            expect(currentPlugin).not.toBe(selected.root);
          } else expect(dirname(currentPlugin)).toBe(bootstrapWorkspace);
          expect(filesystem[currentPlugin]).toEqual({ ".": "read" });
        }
        expect(options.env).toMatchObject({
          CODEX_SECURITY_SCAN_ID: f.scanId,
          CODEX_SECURITY_SCAN_DIR: f.scanDir,
        });
        return {
          id: threadId,
          async runStreamed(prompt) {
            if (selected)
              expect(
                await readFile(
                  join(
                    options.env!["CODEX_SECURITY_PLUGIN_ROOT"]!,
                    "skills/deep-security-scan/SKILL.md",
                  ),
                  "utf8",
                ),
              ).toBe("# Custom resumed workflow");
            if (process.platform !== "win32")
              expect((await stat(f.scanDir)).mode & 0o777).toBe(0o755);
            expect(await readFile(feedbackPath, "utf8")).toBe(originalFeedback);
            expect(prompt).toContain(f.scanId);
            expect(prompt).toContain("false_positive_feedback.json");
            expect(prompt).toContain("Review the revised scan scope.");
            expect(prompt).toContain(JSON.stringify({ severityRubric }));
            const joined = await f.scanCommand(
              "begin-deep-scan",
              "--thread-id",
              threadId,
            );
            expect(joined["deepScan"]).toMatchObject({
              scanId: f.scanId,
            });
            throw new Error("Synthetic transport disconnected");
          },
        };
      },
    }),
    { bootstrapWorkspace, pluginZipSource: selected?.zip },
  );
  const { code, error } = await f.resume(
    {
      ...deps,
      createSecurity: (config) =>
        deps.createSecurity(
          selected ? { ...config, pluginPath: archive } : config,
        ),
    },
    "--verbose",
  );
  expect(error).toContain("Synthetic transport disconnected");
  expect(error).not.toContain("debug: scan.lifecycle ");
  expect(error).toContain(`scans show ${f.scanId}`);
  expect(error).toContain(`scans logs ${f.scanId}`);
  expect(code).not.toBe(0);
  expect(request).not.toHaveBeenCalled();
  expect(
    await f.scanCommand("get-deep-scan", "--thread-id", f.threadId),
  ).toEqual(before);
  expect((await f.scanCommand("get-scan"))["scan"]).toMatchObject({
    progress: { status: "running" },
  });
  expect(await readFile(feedbackPath, "utf8")).toBe(originalFeedback);
  if (process.platform !== "win32")
    expect((await stat(f.scanDir)).mode & 0o777).toBe(0o755);
}

test.each([false, true])(
  "resume restores private provider refinements (bulk: %p)",
  async (bulk) => {
    const name = `codex_security_${randomUUID()}`;
    const f = await interruptedScan({
      bulk,
      settings: {
        config: {
          profile: "review",
          model_provider: "openrouter",
          model: "synthetic-model",
          approval_policy: "never",
        },
        providerProfile: { name, home: "managed" },
      },
    });
    await chmod(f.codexHome, 0o700);
    const savedProvider = {
      base_url: "https://saved.example.invalid/custom",
      env_key: "SYNTHETIC_REPLAY_KEY",
      http_headers: { "X-Synthetic-Token": "synthetic-private-replay-value" },
    };
    const savedPath = join(f.codexHome, `${name}.config.toml`);
    await writeCodexConfig(savedPath, {
      model_providers: { openrouter: savedProvider },
    });
    const original = await readFile(savedPath, "utf8");
    const ambient = join(f.root, "ambient-home");
    await mkdir(ambient);
    await writeFile(
      join(ambient, "review.config.toml"),
      'model_provider="openrouter"\n[model_providers.openrouter]\nname="Synthetic"\nwire_api="responses"\nbase_url="https://old.example.invalid/"\nrequest_max_retries=4\n',
    );
    f.environment.CODEX_HOME = ambient;
    Object.assign(f.environment, {
      SYNTHETIC_REPLAY_KEY: "synthetic-replay-key",
    });

    const { error } = await f.resume(
      resumeDependencies(f, async (options) => {
        const providerProfile = parseToml(
          await readFile(
            join(f.codexHome, `${options.nativeProfile}.config.toml`),
            "utf8",
          ),
        );
        expect(providerProfile).toMatchObject({
          model_providers: {
            openrouter: { ...savedProvider, request_max_retries: 4 },
          },
        });
        expect(options.env?.["SYNTHETIC_REPLAY_KEY"]).toBe(
          "synthetic-replay-key",
        );
        const worker = parseToml(
          await readFile(
            options.env!["CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH"]!,
            "utf8",
          ),
        ) as { worker_runtime: Record<string, unknown> };
        expect(worker.worker_runtime["native_profile"]).toBe(
          options.nativeProfile,
        );
        expect(worker.worker_runtime["environment"]).toEqual({
          SYNTHETIC_REPLAY_KEY: "synthetic-replay-key",
        });
        return resumingCodex(f.threadId, async () => {
          throw new Error("Synthetic private resume checked");
        });
      }),
    );
    expect(error).toContain("Synthetic private resume checked");
    expect(await readFile(savedPath, "utf8")).toBe(original);
    expect(
      (await readdir(f.codexHome)).filter((path) =>
        path.endsWith(".config.toml"),
      ),
    ).toEqual([`${name}.config.toml`]);
    const saved = await f.scanCommand("get-scan-recipe");
    expect(saved["recipe"]).toEqual(f.recipe);
    expect(JSON.stringify(saved)).not.toContain(savedProvider.base_url);
    expect(JSON.stringify(saved)).not.toContain(
      "synthetic-private-replay-value",
    );
  },
);

test("Standard resume preserves checkpoints through another disconnect and completes the same scan", async () => {
  const f = await interruptedScan({
    mode: "standard",
    settings: {
      maxTimeMinutes: 5,
      ownerSuggestions: false,
    },
  });
  const feedbackPath = join(
    f.scanDir,
    "artifacts/01_context/false_positive_feedback.json",
  );
  const feedback = [{ reason: "Original reviewer rationale." }];
  await mkdir(dirname(feedbackPath), { recursive: true });
  await writeJson(feedbackPath, feedback);
  const draftPath = join(f.scanDir, "drafts", `${f.scanId}.json`);
  await mkdir(dirname(draftPath), { recursive: true });
  async function saveDraft(complete: boolean) {
    await writeJson(draftPath, {
      manifest: {
        scan: { complete, scope: { includePaths: ["."], excludePaths: [] } },
      },
      findings: { findings: [] },
      reviewState: {
        inventoryStrategy: "directory",
        surfaces: [
          {
            id: "source",
            label: "Source review",
            disposition: "no_issue_found",
            receiptRefs: [],
          },
        ],
        deferred: [],
        explicitExclusions: [],
      },
    });
    await f.scanCommand("write-scan-draft", "--draft-path", draftPath);
  }
  await saveDraft(false);
  const head = await readJson<{ checkpoint: string }>(
    join(f.scanDir, "checkpoint-head.json"),
  );
  const checkpoint = join(f.scanDir, "checkpoints", head.checkpoint);
  const readDraft = () =>
    Promise.all(
      ["scan-manifest.json", "findings.json", "checkpoint-head.json"].map(
        (name) => readFile(join(f.scanDir, name), "utf8"),
      ),
    );
  const original = await readDraft();
  let attempts = 0;
  const initial = await f.scanCommand("get-cli-scan-resume");
  const deps = resumeDependencies(f, () => ({
    startThread: () => fail("Resume must not start a new session"),
    resumeThread(id, options) {
      expect(id).toBe(f.threadId);
      expect(options.workingDirectory).toBe(f.scanDir);
      return {
        id,
        async runStreamed(prompt) {
          expect(prompt).toContain(
            new Date(initial["startedAt"] as string).toISOString(),
          );
          expect(prompt).toContain("false_positive_feedback.json");
          expect(await readJson(feedbackPath)).toEqual(feedback);
          expect(await readDraft()).toEqual(original);
          attempts++;
          await appendRecord(
            f.sessionPath,
            legacyUsageRecord({
              input_tokens: 10000 + attempts * 100,
              output_tokens: 2000 + attempts * 20,
            }),
          );
          if (attempts === 1)
            return {
              events: failedEvents(
                "stream disconnected before completion: stream closed before response.completed",
              ),
            };
          await saveDraft(true);
          return { events: completedEvents(id) };
        },
      };
    },
  }));
  const interrupted = createCliTest(main);
  expect(
    await interrupted.runCli(["scans", "resume", f.scanId, "--json"], deps),
  ).toBe(2);
  expect(interrupted.stderr.text()).toContain(
    `codex-security scans resume ${f.scanId}`,
  );
  expect(await f.scanCommand("get-cli-scan-resume")).toEqual(initial);
  const completed = createCliTest(main);
  expect(
    await completed.runCli(["scans", "resume", f.scanId, "--json"], deps),
    completed.stderr.text(),
  ).toBe(0);
  expect(attempts).toBe(2);
  expect((await f.scanCommand("get-scan"))["scan"]).toMatchObject({
    scanId: f.scanId,
    continuationThreadId: f.threadId,
    progress: { status: "complete" },
    usage: { totalTokens: 12240 },
  });
  expect(hash("sha256", await readFile(checkpoint)) + ".json").toBe(
    head.checkpoint,
  );
  await expect(f.scanCommand("get-cli-scan-resume")).rejects.toThrow(
    "running scan",
  );
});

test("a new default Standard scan remains resumable after a network failure", async () => {
  const f = await workspace();
  const scanDir = join(f.root, "new-scan");
  let scanId = "";
  let initialPrompt = "";
  const outcomes: string[] = [];
  const deps = resumeDependencies(
    f,
    ({ env }) => ({
      startThread: () => ({
        id: f.threadId,
        async runStreamed(prompt) {
          initialPrompt = prompt;
          scanId = env!["CODEX_SECURITY_SCAN_ID"]!;

          await appendRecord(f.sessionPath, {
            type: "session_meta",
            payload: { id: f.threadId, cwd: scanDir },
          });
          async function* disconnected() {
            yield { type: "thread.started" as const, thread_id: f.threadId };
            yield {
              type: "error" as const,
              message:
                "Reconnecting... waiting for network (Connection failed: error sending request)",
            };
          }
          return { events: disconnected() };
        },
      }),
    }),
    {},
    { createOperationTelemetry: (options) => new OperationTelemetry(options) },
  );
  await using client = deps.createSecurity({});
  await expect(
    client.run(f.repository, {
      maxTimeMinutes: 5,
      onTelemetry: (event) => {
        if (event.outcome) outcomes.push(event.outcome);
      },
      outputDir: scanDir,
      target: ["source.py"],
      ownerSuggestions: false,
    }),
  ).rejects.toThrow("codex-security scans resume");
  expect(outcomes).toEqual(["failed"]);
  const saved = await f.command(["get-cli-scan-resume", "--scan-id", scanId]);
  const start = (saved["recipe"] as { timeBudgetStartedAt: string })
    .timeBudgetStartedAt;
  expect(typeof start).toBe("string");
  expect(initialPrompt).toContain(start);
  expect(saved).toMatchObject({
    scanId,
    scanDir,
    threadId: f.threadId,
    recipe: {
      mode: "standard",
      target: { kind: "paths", paths: ["source.py"] },
    },
  });
});

test.each(["access", "local"])(
  "a Standard resume %s failure stops the scan",
  async (kind) => {
    const f = await interruptedScan({ mode: "standard" });
    const cli = createCliTest(main);
    const code = await cli.runCli(
      ["scans", "resume", f.scanId, "--json"],
      resumeDependencies(f, () =>
        resumingCodex(f.threadId, async () => {
          if (kind === "local")
            throw new Error("Invalid network configuration in saved settings");
          return { events: failedEvents("403 forbidden: access denied") };
        }),
      ),
    );
    expect(code).toBe(2);
    expect(cli.stderr.text()).toContain(
      kind === "local" ? "Invalid network configuration" : "403 forbidden",
    );
    expect((await f.scanCommand("get-scan"))["scan"]).toMatchObject({
      progress: { status: "failed" },
    });
    expect(cli.stderr.text()).not.toContain(
      `codex-security scans resume ${f.scanId}`,
    );
  },
);

test.each([
  [{ requestedCyberAccessProgram: "daybreak_blue" }, "daybreak_blue"],
  [{ cyberAccessProgram: "daybreak_red" }, "daybreak_red"],
  [{}, undefined],
] as const)(
  "restores the saved Cyber access program %p",
  async (settings, expected) => {
    const f = await interruptedScan({ settings });
    const discover = mock(async () => "standard" as const);
    const turn = mock<TestThread["runStreamed"]>(async () => ({
      events: failedEvents("403 forbidden: access denied"),
    }));
    const deps = resumeDependencies(
      f,
      () => resumingCodex(f.threadId, turn),
      {},
      { resolveScanCyberAccessProgram: discover },
    );
    await using client = deps.createSecurity({});
    const resume = {
      mode: "deep",
      resumeScanId: f.scanId,
      outputDir: f.scanDir,
    } as const;
    await expect(
      client.run(f.repository, { ...resume, cyberAccessProgram: "standard" }),
    ).rejects.toThrow("Cyber access program cannot change");
    expect(turn).not.toHaveBeenCalled();
    await expect(client.run(f.repository, resume)).rejects.toThrow(
      "403 forbidden",
    );
    expect(turn).toHaveBeenCalledTimes(1);
    expect(turn.mock.calls[0]![1]?.cyberAccessProgram).toBe(expected);
    expect(discover).not.toHaveBeenCalled();
    expect(
      parseToml(await readFile(join(f.root, "resumed-runtime.toml"), "utf8"))[
        "codex_security"
      ],
    ).toEqual(
      expected === undefined ? undefined : { cyber_access_program: expected },
    );
  },
);

test("canceling Standard resume keeps the scan canceled", async () => {
  const f = await interruptedScan({ mode: "standard" });
  const abort = new AbortController();
  const deps = resumeDependencies(f, () =>
    resumingCodex(f.threadId, async () => {
      async function* canceled() {
        yield { type: "thread.started" as const, thread_id: f.threadId };
        abort.abort();
        abort.signal.throwIfAborted();
      }
      return { events: canceled() };
    }),
  );
  await using client = deps.createSecurity({});
  await expect(
    client.run(f.repository, {
      mode: "standard",
      resumeScanId: f.scanId,
      outputDir: f.scanDir,
      signal: abort.signal,
    }),
  ).rejects.toThrow("interrupted");
  expect((await f.scanCommand("get-scan"))["scan"]).toMatchObject({
    canceledAt: expect.any(String),
    failureMessage: null,
    progress: { status: "canceled" },
  });
  await expect(f.scanCommand("get-cli-scan-resume")).rejects.toThrow(
    "running scan",
  );
});

test.each(["completed", "failed"])(
  "bulk recovery records warnings from a %s resumed scan",
  async (status) => {
    const f = await interruptedScan({ bulk: true });
    const warning = "Could not update repository findings.";
    const deps = dependencies({
      environment: f.environment,
      currentDirectory: f.root,
      onTurn: (_repo, options) => {
        options.onWarning?.(warning);
        if (status === "failed") throw new Error("Resume failed");
      },
    });
    const { code, error, output } = await f.resume({
      ...deps,
      runWorkbench: f.command,
    });
    expect(code, error).toBe(status === "completed" ? 0 : 2);
    expect(error).toContain(warning);
    const summary = JSON.parse(output);
    const receipts = await readJsonLines(summary.resultsPath);
    expect(receipts.at(-1)).toMatchObject({
      attempt: 1,
      status,
      warnings: [warning],
    });
    expect(summary.warnings).toEqual(
      status === "completed"
        ? [{ repository: "repo", warnings: [warning] }]
        : undefined,
    );
  },
);

test.each([
  [3, 2],
  [1, 1],
])(
  "limits recovery of a $%p scan to its share of the invocation budget",
  async (savedLimit, expected) => {
    const f = await interruptedScan({
      bulk: true,
      settings: { maxCostUsd: savedLimit, ownerSuggestions: true },
    });
    const seen: ScanOptions[] = [];
    const deps = dependencies({
      environment: f.environment,
      currentDirectory: f.root,
      onTurn: (_repo, options) => seen.push(options),
    });
    const { error } = await f.resume(
      { ...deps, runWorkbench: f.command },
      "--max-attempts",
      "2",
      "--max-total-cost",
      "4",
    );
    expect(
      error.split("\n").filter((line) => line.includes("repo started")),
    ).toEqual([
      expect.stringContaining(`$${expected}.00 per repository attempt`),
    ]);
    expect(error.match(/Model-based finding matching/g)).toHaveLength(1);
    expect(seen).toMatchObject([
      {
        resumeScanId: f.scanId,
        maxCostUsd: expected,
        skipFindingMatching: true,
        ownerSuggestions: false,
      },
    ]);
  },
);

test("resuming reports a committed cancellation once", async () => {
  const f = await interruptedScan();
  const { code, error } = await f.resume(
    resumeTurn(f, async () => {
      await f.scanCommand("cancel-scan", "--thread-id", f.threadId);
      throw new Error(disconnected);
    }),
    "--verbose",
  );
  expect(code).toBe(2);
  const lifecycle = error
    .split("\n")
    .filter((line) => line.includes("debug: scan.lifecycle "));
  expect(lifecycle).toHaveLength(1);
  expect(lifecycle[0]).toContain(`scan_id=${JSON.stringify(f.scanId)}`);
  expect(lifecycle[0]).toContain('status="canceled"');
});

test("Bedrock resume retains provider context for the account advisory", async () => {
  const f = await interruptedScan({
    settings: {
      config: {
        model_provider: "amazon-bedrock",
        model: "gpt-5.6-sol",
        approval_policy: "never",
      },
    },
  });
  f.environment["AWS_PROFILE"] = "synthetic-bedrock";
  const { error } = await f.resume(
    resumeDependencies(f, (options) => {
      expect(options.env?.["AWS_PROFILE"]).toBe("synthetic-bedrock");
      expect(options.apiKey).toBeUndefined();
      return resumingCodex(f.threadId, async (prompt) => {
        expect(prompt).toContain("Amazon Bedrock with AWS authentication");
        expect(prompt).toContain(
          "Skip the ChatGPT account Daybreak access advisory",
        );
        throw new Error(disconnected);
      });
    }),
  );
  expect(error).toContain(disconnected);
});
test.each(["completed", "failed"] as const)(
  "bulk recovery retains original correlation and unpriced usage after %s without a ledger",
  async (outcome) => {
    const f = await interruptedScan({
      bulk: true,
      settings: {
        config: { model: "synthetic-unpriced-model", approval_policy: "never" },
      },
    });
    await rm(join(f.root, "results.jsonl"));
    const original = new OperationTelemetry({
      directory: f.environment.CODEX_SECURITY_STATE_DIR,
      protectedRepository: f.repository,
      protectedOutput: f.scanDir,
      command: "scan",
      surface: "cli",
      mode: "deep",
    });
    await original.start();
    await original.bindScan(f.scanId);

    let resumed = 0;
    const { code, error, output } = await f.resume(
      resumeDependencies(
        f,
        () =>
          resumingCodex(f.threadId, async () => {
            resumed++;
            await appendRecord(
              f.sessionPath,
              legacyUsageRecord(basicUsage(10000, 2000)),
            );
            if (outcome === "failed")
              throw new Error("Synthetic resumed failure");
            await finishDiscovery(f);
            return completed(f);
          }),
        {},
        {
          createOperationTelemetry: (options) =>
            new OperationTelemetry(options),
        },
      ),
    );
    expect(code, error).toBe(outcome === "completed" ? 0 : 2);
    expect(resumed).toBe(1);
    const result = JSON.parse(output);
    const receipts = await readJsonLines(result.resultsPath);
    expect(receipts).toHaveLength(1);
    const { events } = await readOperationTelemetry(
      f.environment.CODEX_SECURITY_STATE_DIR,
    );
    const starts = events.filter((event) => event.type === "attempt_started");
    expect(starts).toHaveLength(2);
    expect(new Set(starts.map((event) => event.attemptId)).size).toBe(2);
    expect(
      starts.every((event) => event.operationId === original.operationId),
    ).toBe(true);
    const terminal = events.find((event) => event.type === "attempt_finished");
    expect(terminal).toMatchObject({
      operationId: original.operationId,
      outcome,
      resumed: true,
      measurement: {
        cost: null,
        usage: {
          input_tokens: 10000,
          output_tokens: 2000,
          total_tokens: 12000,
        },
      },
    });
    expect(receipts[0]).toMatchObject({
      attempt: 1,
      status: outcome,
      operationId: original.operationId,
      measurement: terminal!.measurement,
    });
    expect(receipts[0]).not.toHaveProperty("cost");
    if (outcome === "completed") {
      const saved = (await f.scanCommand("get-scan"))["scan"] as JsonObject;
      expect(saved["usage"]).toMatchObject({
        coverage: "complete",
        totalTokens: 12000,
      });
      expect(saved).not.toHaveProperty("cost");
      await rm(result.resultsPath);

      const recovered = await f.resume(noLaunch(f));
      expect(recovered.code, recovered.error).toBe(0);
      const restored = await readJsonLines(result.resultsPath);
      expect(restored).toHaveLength(1);
      expect(restored[0]!["usage"]).toEqual(saved["usage"]);
      for (const key of ["cost", "measurement", "operationId"])
        expect(restored[0]).not.toHaveProperty(key);
      expect(
        (await readOperationTelemetry(f.environment.CODEX_SECURITY_STATE_DIR))
          .events,
      ).toEqual(events);
    }
  },
);

async function clearContext(f: Scan) {
  await f.command(
    [
      "update-scan-context",
      "--scan-id",
      f.scanId,
      "--thread-id",
      f.threadId,
      "--user-context-stdin",
    ],
    "",
  );
}

test("an already finished coordinator resumes with terminal progress and cleared instructions", async () => {
  const f = await interruptedScan();
  await clearContext(f);
  await finishDiscovery(f);
  await appendRecord(f.sessionPath, legacyUsageRecord(basicUsage(10000, 2000)));
  const cli = createCliTest(main, { stderr: true });
  const code = await cli.runCli(
    f.args,
    resumeTurn(f, async (prompt) => {
      expect(prompt).not.toContain(context);
      expect(prompt).not.toContain("false_positive_feedback.json");
      return completed(f);
    }),
  );
  expect(code, cli.stderr.text()).toBe(0);
  const text = stripVTControlCharacters(cli.stderr.text()).replace(
    /\s+/gu,
    " ",
  );
  expect(text).toContain("consolidating results");
  expect(text).toContain("Reviews: 0 completed, 0 active, cap 40");
  expect(text).not.toContain("Scan phase: discovery");
  const result = JSON.parse(cli.stdout.text());
  expect(result.manifest.scan.id).toBe(f.scanId);
  expect(result.manifest.scan.artifacts.length).toBeGreaterThan(0);
  expect(result.manifest.scan).not.toHaveProperty("sealedAt");
  expect(result.cost).toMatchObject({ inputTokens: 10000, outputTokens: 2000 });
});

test("bulk resume restores a lost completion receipt for the original attempt and skips it thereafter", async () => {
  const f = await interruptedScan({ bulk: true });
  await clearContext(f);
  await appendRecord(f.sessionPath, legacyUsageRecord(basicUsage(10000, 2000)));
  const { code, error, output } = await f.resume(
    resumeTurn(f, async (prompt) => {
      expect(prompt).not.toContain(context);
      await finishDiscovery(f);
      return completed(f);
    }),
  );
  expect(code, error).toBe(0);
  const { resultsPath } = JSON.parse(output);
  const receipt = {
    attempt: 1,
    outputDir: f.scanDir,
    status: "completed",
    cost: { inputTokens: 10000, outputTokens: 2000 },
  };
  const receipts = await readJsonLines(resultsPath);
  expect(receipts).toHaveLength(2);
  expect(receipts[1]).toMatchObject(receipt);
  await writeFile(resultsPath, JSON.stringify(receipts[0]) + "\n");
  const restored = await f.resume(noLaunch(f), "--max-total-cost", "6");
  expect(restored.code, restored.error).toBe(0);
  expect(restored.error).not.toContain("repo started");
  expect(restored.error).not.toContain("Model-based finding matching");
  expect(JSON.parse(restored.output)).toMatchObject({
    completed: 1,
    failed: 0,
  });
  const saved = await readJsonLines(resultsPath);
  expect(saved[1]).toMatchObject(receipt);
  expect(saved[1]).not.toHaveProperty("operationId");
  const next = await f.resume(noLaunch(f), "--max-total-cost", "6");
  expect(next.code, next.error).toBe(0);
  expect(next.error).not.toContain("Model-based finding matching");
  expect(JSON.parse(next.output)).toMatchObject({
    skipped: 1,
    completed: 1,
    failed: 0,
  });
  expect(await readJsonLines(resultsPath)).toEqual(saved);
  expect(
    (await f.command(["list-scans", "--repository", f.repository]))["scans"],
  ).toHaveLength(1);
});

test("an upgraded plugin validates historical sealed artifacts before either resume path launches", async () => {
  const f = await interruptedScan({ bulk: true });
  await sealWithOriginalPlugin(f);
  const manifestPath = join(f.scanDir, "scan-manifest.json");
  const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
  expect(manifest.scan.producer.version).toBe(f.recipe.pluginVersion);
  expect(JSON.stringify(manifest)).not.toContain(".codex-security-resume");

  const names = ["scan-manifest.json", "findings.json", "report.md"];
  const artifacts = () =>
    Promise.all(names.map((name) => readFile(join(f.scanDir, name), "utf8")));
  const original = await artifacts();
  const before = await f.scanCommand("get-scan");
  const wrong = structuredClone(manifest);
  wrong.scan.producer.name = "different";
  for (const [index, invalid] of [
    [0, JSON.stringify({ ...manifest, schemaVersion: "999.0" })],
    [0, JSON.stringify(wrong)],
    [1, original[1] + "\n"],
  ] as const) {
    const path = join(f.scanDir, names[index]!);
    await writeFile(path, invalid);
    const fixture = await artifacts();
    const cli = createCliTest(main);
    expect(await cli.runCli(["scans", "resume", f.scanId], noLaunch(f))).toBe(
      2,
    );
    expect(cli.stderr.text()).toContain("Cannot resume sealed scan");
    expect(await artifacts()).toEqual(fixture);
    expect(await f.scanCommand("get-scan")).toEqual(before);
    await writeFile(path, original[index]!);
  }
  const { code, error, output } = await f.resume(
    resumeTurn(f, async () => completed(f)),
  );
  expect(code, error).toBe(0);
  const { resultsPath } = JSON.parse(output);
  expect((await readJsonLines(resultsPath))[1]).toMatchObject({
    outputDir: f.scanDir,
    status: "completed",
    attempt: 1,
  });
  expect(await artifacts()).toEqual(original);
  expect((await f.scanCommand("get-scan"))["scan"]).toMatchObject({
    progress: { status: "complete" },
    continuationThreadId: f.threadId,
  });
});

test.each(["chatgpt", "api-key"] as const)(
  "CLI saves %s authentication and launch settings before execution",
  async (auth) => {
    const safetyIdentifier =
      auth === "chatgpt" ? undefined : "synthetic-original-user";

    const f = await workspace();
    const { root, repository, command, environment } = f;
    environment["OPENAI_API_KEY"] = "synthetic-launch-key";
    const promptFile = join(root, "post-scan.md");
    const postScanPrompt = "Keep these original post-scan instructions.\n";
    await writeFile(promptFile, postScanPrompt);
    const { stderr, runCli } = createCliTest(main);

    const code = await runCli(
      [
        "scan",
        repository,
        "--mode",
        "deep",
        "--output-dir",
        join(root, "scan"),
        "--auth",
        auth,
        ...(safetyIdentifier === undefined
          ? []
          : ["--safety-identifier", safetyIdentifier]),
        "--post-scan-prompt-file",
        promptFile,
        "--json",
      ],

      resumeDependencies(f, () => fail("Synthetic stop after registration")),
    );
    expect(code).toBe(2);
    expect(stderr.text()).toContain("Synthetic stop after registration");
    await rm(promptFile);
    const scans = (await command(["list-scans", "--repository", repository]))[
      "scans"
    ] as Array<{ scanId: string }>;
    expect(scans).toHaveLength(1);
    const saved = await command([
      "get-scan-recipe",
      "--scan-id",
      scans[0]!.scanId,
    ]);
    expect(saved["recipe"]).toMatchObject({
      auth,
      ...(safetyIdentifier === undefined ? {} : { safetyIdentifier }),
      postScanPrompt,
    });
    expect(JSON.stringify(saved)).not.toContain("synthetic-launch-key");
    expect(JSON.stringify(saved)).not.toContain(promptFile);
  },
);

test.each([
  ["chatgpt", false, "review.v2"],
  ["api-key", true, "review mode"],
  [undefined, false, "分析"],
] as const)(
  "resume restores saved launch settings with %s auth (bulk: %p, profile: %s)",
  async (auth, bulk, profile) => {
    const selected = {
      model: `synthetic-${auth ?? "auto"}-model`,
      model_reasoning_effort: "high",
      daybreak: auth === "api-key",
      features: { goals: false },
    };
    const settings = {
      config: scanPreflightCodexConfig({
        model: "synthetic-root-model",
        model_reasoning_effort: "low",
        profile,
        profiles: { [profile]: selected },
      }),
      auth,
      cyberAccessProgram: "daybreak_blue" as const,
      safetyIdentifier:
        auth === "chatgpt" ? undefined : "synthetic-original-user",
      postScanPrompt: "Run these exact saved post-scan instructions.\n",
    };
    const f = await interruptedScan({ bulk, settings, resolvedDeep: true });
    const sourceTools = join(f.root, "source", "bin");
    const operatorTools = await temporaryDirectory();
    await mkdir(sourceTools, { recursive: true });
    const gitMarker = join(f.root, "git-ran");
    const searchPaths = [sourceTools, operatorTools];
    if (bulk && process.platform !== "win32") {
      const sourceGit = join(sourceTools, "git");
      await writeFile(
        sourceGit,
        `#!/bin/sh\nprintf called > "${gitMarker}"\nexit 72\n`,
        { mode: 0o700 },
      );
      const aliases = await temporaryDirectory();
      await symlink(sourceGit, join(aliases, "git"));
      searchPaths.unshift(aliases);
    }
    f.environment["PATH"] = [...searchPaths, f.environment["PATH"]].join(
      delimiter,
    );
    f.environment["OPENAI_API_KEY"] = "synthetic-resume-key";
    const ambientHome = join(f.root, "ambient-codex-home");
    f.environment.CODEX_HOME = ambientHome;
    const ambientDeepConfig = join(
      ambientHome,
      "codex-security",
      "config.toml",
    );
    await mkdir(join(ambientHome, "codex-security"), { recursive: true });
    await writeFile(ambientDeepConfig, "invalid ambient TOML [");
    const prompts: string[] = [];

    const { code, error } = await f.resume(
      resumeDependencies(f, (options) => {
        expect(options.config).toMatchObject(selected);
        const workerPath = options.env?.["PATH"]?.split(delimiter);
        expect(workerPath).toContain(operatorTools);
        expect(workerPath?.includes(sourceTools)).toBe(!bulk);
        expect(options.env?.["CODEX_SAFETY_IDENTIFIER"]).toBe(
          settings.safetyIdentifier,
        );
        expect(options.apiKey).toBe(
          auth === "chatgpt" ? undefined : "synthetic-resume-key",
        );
        expect(options.env?.["OPENAI_API_KEY"]).toBeUndefined();
        expect(options.env?.["CODEX_API_KEY"]).toBeUndefined();
        expect(options.config?.["features"]).toMatchObject({
          api_key_cyber_access_programs: true,
        });
        return resumingCodex(f.threadId, async (prompt, turnOptions) => {
          expect(turnOptions?.cyberAccessProgram).toBe(
            settings.cyberAccessProgram,
          );
          prompts.push(prompt as string);
          if (prompts.length === 1) {
            expect(prompt).toContain("Keep the original scan instructions.");
            const deepConfigPath =
              options.env?.["CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH"];
            expect(deepConfigPath).toBe(
              preparedRuntime(f.codexHome).deepScanConfigPath,
            );
            const deep = parseToml(await readFile(deepConfigPath!, "utf8"));
            expect(deep).toMatchObject({
              deep_scan: {
                workers: 2,
                subagents: 0,
                stop_after_no_new: 6,
                stop_after_consecutive_errors: 2,
                max_discovery_runs: 5,
                max_time_hours: 1.5,
              },
              worker_runtime: {
                daybreak: selected.daybreak,
                features: { goals: false },
              },
            });
            const workerConfigPath =
              options.env?.["CODEX_SECURITY_CONFIG_PATH"];
            expect(workerConfigPath).toBe(join(f.root, "resumed-runtime.toml"));
            const workerConfig = parseToml(
              await readFile(workerConfigPath!, "utf8"),
            );
            expect(workerConfig).toMatchObject({
              daybreak: selected.daybreak,
              codex_security: {
                cyber_access_program: settings.cyberAccessProgram,
              },
              features: {
                api_key_cyber_access_programs: true,
              },
            });
            await finishDiscovery(f);
          }
          return { events: completedEvents(f.threadId) };
        });
      }),
    );
    expect(await Bun.file(gitMarker).exists()).toBe(false);
    expect(code, error).toBe(0);
    expect(prompts, error).toHaveLength(2);
    expect(prompts[1]).toBe(settings.postScanPrompt);
    expect(f.environment["OPENAI_API_KEY"]).toBe("synthetic-resume-key");
    expect((await f.scanCommand("get-scan"))["scan"]).toMatchObject({
      progress: { status: "complete" },
      continuationThreadId: f.threadId,
    });
  },
);

test("Deep resume stages original knowledge after edits and deletion, and rejects a tampered or absent snapshot", async () => {
  const dir = await temporaryDirectory();
  const docs = [join(dir, "a.md"), join(dir, "b.md")];
  await writeFile(docs[0]!, "Original A");
  await writeFile(docs[1]!, "Original B");
  const f = await interruptedScan({ settings: { knowledgeBasePaths: docs } });
  const saved = join(f.scanDir, ".scan-knowledge.json");
  const original = await readFile(saved, "utf8");
  const state = () => f.scanCommand("get-deep-scan", "--thread-id", f.threadId);
  const before = await state();
  const tampered = JSON.parse(original);
  tampered.documents["0-a.md.txt"] = "Tampered";
  async function refused() {
    const { code, error } = await f.resume(noLaunch(f));
    expect(code).toBe(2);
    expect(error).toMatch(/new scan/i);
  }
  await writeJson(saved, tampered);
  await refused();
  await rm(saved);
  await refused();
  await writeFile(saved, original);
  await writeFile(docs[0]!, "Changed");
  await rm(docs[1]!);
  let staged = "";
  const { error } = await f.resume(
    resumeDependencies(f, (codex) =>
      resumingCodex(f.threadId, async () => {
        staged = codex.env!["CODEX_SECURITY_KNOWLEDGE_BASE"]!;
        expect(await readFile(join(staged, "0-a.md.txt"), "utf8")).toBe(
          "Original A",
        );
        expect(await readFile(join(staged, "1-b.md.txt"), "utf8")).toBe(
          "Original B",
        );
        throw new Error(disconnected);
      }),
    ),
  );
  expect(error).toContain(disconnected);
  expect(await readFile(saved, "utf8")).toBe(original);
  expect(await readdir(staged).catch(() => null)).toBeNull();
  expect(await state()).toEqual(before);
  expect((await f.scanCommand("get-cli-scan-resume"))["recipe"]).toEqual(
    f.recipe,
  );
});

test("legacy knowledge paths cannot substitute for an original snapshot", async () => {
  const doc = join(await temporaryDirectory(), "architecture.md");
  await writeFile(doc, "Current");
  const f = await interruptedScan({
    legacyKnowledge: true,
    settings: { knowledgeBasePaths: [doc] },
  });
  const { error } = await f.resume(noLaunch(f));
  expect(error).toMatch(/new scan/i);
  expect((await f.scanCommand("get-cli-scan-resume"))["recipe"]).toEqual(
    f.recipe,
  );
});

test("bulk Deep resume stages campaign knowledge after its source is removed", async () => {
  const doc = join(await temporaryDirectory(), "architecture.md");
  await writeFile(doc, "Original");
  const f = await interruptedScan({
    bulk: true,
    settings: { knowledgeBasePaths: [doc] },
  });
  const result = await f.resume(
    {
      ...resumeDependencies(f, (codex) =>
        resumingCodex(f.threadId, async () => {
          const staged = codex.env!["CODEX_SECURITY_KNOWLEDGE_BASE"]!;
          expect(
            await readFile(join(staged, "0-architecture.md.txt"), "utf8"),
          ).toBe("Original");
          await finishDiscovery(f);
          return completed(f);
        }),
      ),
      runWorkbench: async (args, input) => {
        if (args[0] === "get-cli-scan-resume") await rm(doc);
        return f.command(args, input);
      },
    },
    "--knowledge-base",
    doc,
  );
  expect(result.code, result.error).toBe(0);
  expect(await Bun.file(doc).exists()).toBe(false);
  expect((await f.scanCommand("get-scan"))["scan"]).toMatchObject({
    progress: { status: "complete" },
  });
});

test("missing session logs leave the scan running without exposing the output directory", async () => {
  const f = await interruptedScan();
  await rm(f.sessionPath);
  const deps = noLaunch(f);
  await using client = deps.createSecurity({});
  let ready = false;
  await expect(
    client.run(f.repository, {
      mode: "deep",
      outputDir: f.scanDir,
      resumeScanId: f.scanId,
      onOutputDirReady: () => {
        ready = true;
      },
    }),
  ).rejects.toThrow("original Codex session");
  expect(ready).toBe(false);
  expect((await f.scanCommand("get-cli-scan-resume"))["threadId"]).toBe(
    f.threadId,
  );
});

test.each(["failed", "missing-checkout", "missing-session", "standard"])(
  "bulk recovery retries an unavailable %s scan without overwriting its attempt",
  async (scenario) => {
    const f = await interruptedScan({
      bulk: true,
      mode: scenario === "standard" ? "standard" : "deep",
    });
    if (scenario === "failed")
      await f.scanCommand("fail-scan", "--message", "Synthetic failure");
    if (scenario === "missing-checkout")
      await rm(f.repository, { recursive: true });
    if (scenario === "missing-session") await rm(f.sessionPath);
    const before = await f.scanCommand("get-scan");

    const attempts: { repo: string; options: ScanOptions }[] = [];
    const deps = dependencies({
      environment: f.environment,
      currentDirectory: f.root,
      onTurn: (repo, options) => {
        expect(readFileSync(join(repo, "source.py"), "utf8").trim()).toBe(
          "# synthetic source",
        );
        attempts.push({ repo, options });
      },
    });
    const { code, error, output } = await f.resume({
      ...deps,
      runWorkbench: f.command,
    });
    expect(code, error).toBe(0);
    const checkout = join(f.root, "recovery-checkouts", "repo", "attempt-2");
    expect(attempts).toMatchObject([
      {
        repo: checkout,
        options: {
          mode: f.recipe.mode,
          outputDir: join(f.root, "artifacts", "repo", "attempt-2"),
        },
      },
    ]);
    expect(attempts[0]!.options.resumeScanId).toBeUndefined();
    expect(await Bun.file(join(checkout, "source.py")).exists()).toBe(false);
    expect(JSON.parse(output)).toMatchObject({ completed: 1, failed: 0 });
    expect(await f.scanCommand("get-scan")).toEqual(before);
  },
);

test("unsealed drafts use the current plugin after an upgrade", async () => {
  const f = await interruptedScan();
  await finishDiscovery(f);
  const path = join(f.scanDir, "scan-manifest.json");
  const manifest = JSON.parse(await readFile(path, "utf8"));
  manifest.scan.producer.version = f.recipe.pluginVersion;
  for (const artifacts of [undefined, []]) {
    manifest.scan.artifacts = artifacts;
    await writeJson(path, manifest);
    expect(await f.scanCommand("get-cli-scan-resume")).not.toHaveProperty(
      "sealedProducerVersion",
    );
  }
  const { code, error } = await f.resume(
    resumeTurn(f, async () => completed(f)),
  );
  expect(code, error).toBe(0);
  const sealed = JSON.parse(await readFile(path, "utf8"));
  const plugin = await readJson<{ version: string }>(
    join(PLUGIN_ROOT, ".codex-plugin", "plugin.json"),
  );
  expect(sealed.scan.producer.version).toBe(plugin.version);
  expect(sealed.scan.artifacts.length).toBeGreaterThan(0);
});

test("bulk recovery passes saved executable source paths to SDK startup", async () => {
  const projectPath = join(await temporaryDirectory(), "codex-security.yaml");
  await writeFile(projectPath, "version: 1\n");
  const f = await interruptedScan({
    bulk: true,
    settings: {
      executableSourcePaths: [projectPath],
    },
  });
  await rm(join(f.root, "results.jsonl"));
  const deps = resumeDependencies(f);
  const { runCli, stderr, stdout } = createCliTest(main);
  const startupPaths: Array<readonly string[] | undefined> = [];
  await runCli(
    ["bulk-scan", f.input, "--output-dir", f.root, "--recover", "--json"],
    {
      ...deps,
      createSecurity(config) {
        const security = deps.createSecurity(config);
        security.run = async () => {
          startupPaths.push(config.executableSourcePaths);
          throw new Error("Stopped before model launch");
        };
        return security;
      },
    },
  );
  expect(startupPaths, stderr.text() + stdout.text()).toEqual([[projectPath]]);
});

test.skipIf(process.platform === "win32")(
  "Deep Scan sandbox preflight excludes interpreters from current and saved config checkouts",
  async () => {
    const { checkout, source } = await modelInputCheckout();
    const f = await interruptedScan({
      settings: {
        registrationFiles: {
          codexOverrides: { model_instructions_file: source },
        },
      },
    });
    await rm(join(checkout, ".git"), { recursive: true });
    const state = await f.scanCommand(
      "get-deep-scan",
      "--thread-id",
      f.threadId,
    );
    expect((state["deepScan"] as JsonObject)["configSourcePaths"]).toContain(
      checkout,
    );
    const command = join(f.root, "codex.cjs");
    const mode = { mode: 0o700 };
    const current = await modelInputCheckout();
    for (const dir of [checkout, current.checkout])
      await writeFile(
        join(dir, "node"),
        "#!/bin/sh\necho 'unexpected checkout interpreter' >&2\nexit 23\n",
        mode,
      );
    await writeFile(
      command,
      "#!/usr/bin/env node\nconsole.error('external launcher', process.argv[2]); process.exit(24);\n",
      mode,
    );
    const environment = {
      ...f.environment,
      codex_cli_path: command,
      PATH: [current.checkout, f.environment["PATH"]].join(delimiter),
    };
    await using client = new TestClient(
      { executableSourcePaths: [current.source] },
      { environment, probeCodexSandbox },
    );
    await expect(client.run(f.repository, { mode: "deep" })).rejects.toThrow(
      "external launcher sandbox",
    );
    environment.PATH = [checkout, environment.PATH].join(delimiter);
    await expect(client.run(f.repository, f.resumeOptions)).rejects.toThrow(
      "external launcher sandbox",
    );
  },
);

async function sealWithOriginalPlugin(
  f: Awaited<ReturnType<typeof interruptedScan>>,
) {
  await finishDiscovery(f);
  const oldPlugin = join(f.root, "old-plugin");
  for (const path of ["scripts", "schemas", "shared", ".codex-plugin"]) {
    await cp(join(PLUGIN_ROOT, path), join(oldPlugin, path), {
      recursive: true,
    });
  }
  const pluginManifest = join(oldPlugin, ".codex-plugin", "plugin.json");
  const plugin = JSON.parse(await readFile(pluginManifest, "utf8"));
  plugin.version = f.recipe.pluginVersion;
  await writeFile(pluginManifest, JSON.stringify(plugin));
  await runWorkbench(
    { python: f.python, pluginRoot: oldPlugin, environment: f.environment },
    ["prepare-scan-completion", "--scan-id", f.scanId],
  );
}

test.each([false, true])(
  "CLI external-provider recovery skips model authentication only for sealed results (sealed: %p)",
  async (sealed) => {
    const f = await interruptedScan({
      settings: {
        auth: "api-key",
        config: { model_provider: "openrouter" },
      },
    });
    if (sealed) await sealWithOriginalPlugin(f);
    const { stderr, runCli } = createCliTest(main);
    const deps = resumeDependencies(f);
    deps.environment = {
      ...deps.environment,
      OPENROUTER_API_KEY: sealed ? "synthetic-provider-key" : undefined,
      OPENAI_API_KEY: undefined,
      CODEX_API_KEY: undefined,
    };
    const code = await runCli(["scans", "resume", f.scanId, "--json"], deps);
    expect(code, stderr.text()).toBe(sealed ? 0 : 2);
    if (!sealed) expect(stderr.text()).toContain("Set OPENROUTER_API_KEY");
    const saved = await f.command(["get-scan", "--scan-id", f.scanId]);
    expect((saved["scan"] as JsonObject)["progress"]).toMatchObject({
      status: sealed ? "complete" : "running",
    });
  },
);

test.each(["complete", "configured SQLite", "partial", "unpriced"] as const)(
  "sealed SDK resume reconciles %s usage and cost before the completion receipt",
  async (scenario) => {
    const model =
      scenario === "unpriced" ? "synthetic-unpriced-model" : "gpt-5.6-sol";
    const sqliteHome =
      scenario === "configured SQLite" ? await temporaryDirectory() : undefined;
    const f = await interruptedScan({
      settings:
        scenario === "complete"
          ? {
              config: { profile: "review" },
              sealedPricing: { model },
              executableSourceRoots: [],
              scanInputs: {
                ...scanInputIdentity("Keep the original scan instructions."),
                modelFileInputs: { model_instructions_file: null },
              },
            }
          : { config: { model }, sqliteHome },
    });
    const worker = randomUUID();
    const timestamp = new Date().toISOString();
    const counters = {
      input_tokens: 1000,
      cached_input_tokens: 0,
      cache_write_input_tokens: 0,
      output_tokens: 0,
      reasoning_output_tokens: 0,
      total_tokens: 1000,
    };
    const event = (payload: JsonObject) => ({
      timestamp,
      type: "event_msg",
      payload,
    });
    const counter = event({
      type: "token_count",
      info: { total_token_usage: counters },
    });
    const workerPath = join(f.codexHome, "sessions", `rollout-${worker}.jsonl`);
    await writeFile(
      workerPath,
      jsonLines([
        {
          type: "session_meta",
          payload: {
            id: worker,
            source: {
              subagent: { thread_spawn: { parent_thread_id: f.threadId } },
            },
          },
        },
        event({ type: "task_started", turn_id: "worker-turn" }),
        counter,
        event({ type: "task_complete" }),
      ]) + "\n",
    );
    if (scenario !== "partial")
      await appendFile(f.sessionPath, JSON.stringify(counter) + "\n");
    const database = new Database(
      join(sqliteHome ?? f.codexHome, "state_5.sqlite"),
    );
    try {
      database.exec(
        "CREATE TABLE threads (id TEXT PRIMARY KEY, rollout_path TEXT NOT NULL, cwd TEXT, created_at INTEGER)",
      );
      database.exec(
        "CREATE TABLE thread_spawn_edges (parent_thread_id TEXT, child_thread_id TEXT)",
      );
      const insert = database.query(
        "INSERT INTO threads (id, rollout_path) VALUES (?, ?)",
      );
      insert.run(f.threadId, f.sessionPath);
      insert.run(worker, workerPath);
      database
        .query("INSERT INTO thread_spawn_edges VALUES (?, ?)")
        .run(f.threadId, worker);
    } finally {
      database.close();
    }
    await sealWithOriginalPlugin(f);
    const ambient = join(f.root, "ambient-home");
    const environment = {
      ...f.environment,
      CODEX_HOME: ambient,
      ...(sqliteHome
        ? {
            CODEX_SQLITE_HOME: ambient,
            CODEX_STATE_DB: join(ambient, "state_5.sqlite"),
          }
        : {}),
    };
    const deps = resumeDependencies({ ...f, environment });
    await using client = deps.createSecurity({});
    const options = f.resumeOptions;
    const total = scenario === "partial" ? 1000 : 2000;
    const coverage = scenario === "partial" ? "partial" : "complete";
    expect(
      await f.command([
        "read-scan-usage",
        "--scan-id",
        f.scanId,
        "--thread-id",
        f.threadId,
      ]),
    ).toMatchObject({ coverage, totalTokens: total });
    if (scenario === "partial")
      await expect(
        client.run(f.repository, { ...options, maxCostUsd: 1 }),
      ).rejects.toThrow("usage is incomplete");
    if (scenario === "complete" || scenario === "configured SQLite")
      await expect(
        client.run(f.repository, { ...options, maxCostUsd: 0.001 }),
      ).rejects.toMatchObject({ name: "ScanCostLimitExceededError" });
    const result = await client.run(f.repository, options);
    expect(result.turnResult.usage).toMatchObject({ total_tokens: total });
    const saved = (await f.command(["get-scan", "--scan-id", f.scanId]))[
      "scan"
    ] as JsonObject;
    expect(saved["usage"]).toMatchObject({ coverage, totalTokens: total });
    if (scenario === "unpriced") {
      expect(result.cost).toBeNull();
      expect(saved["cost"]).toBeUndefined();
    } else {
      expect(result.cost).toMatchObject({
        model,
        inputTokens: total,
        estimatedUsd: total * 0.000005,
      });
      expect(saved["cost"]).toEqual(result.cost);
    }
  },
);

async function expectUnprobed(executable: string) {
  await expect(readFile(executable + ".ran", "utf8")).rejects.toMatchObject({
    code: "ENOENT",
  });
}

async function modelInputCheckout(filename = "instructions.md") {
  const checkout = await temporaryDirectory();
  git(checkout, "init", "-q");
  const source = join(checkout, "settings", filename);
  const bin = join(checkout, "tools");
  await mkdir(dirname(source));
  await mkdir(bin);
  await writeFile(source, "# synthetic model settings\n");
  const python = join(bin, "python3");
  await writeFile(python, '#!/bin/sh\nprintf probed > "$0.ran"\nexit 23\n', {
    mode: 0o700,
  });
  return { checkout, source, bin, python };
}

test
  .skipIf(process.platform === "win32")
  .each([
    "config",
    "resupplied",
    "knowledge",
    "legacy-knowledge",
    "legacy-model-instructions",
    "legacy-agent",
    "legacy-telemetry",
    "legacy-skill",
    "legacy-profile-skill",
    "legacy-home-skill",
    "skill-without-marker",
  ] as const)(
  "sealed SDK recovery excludes the %s checkout before Python discovery",
  async (sourceKind) => {
    const { checkout, source, bin, python } = await modelInputCheckout(
      sourceKind.includes("skill") ? "SKILL.md" : undefined,
    );
    const configuredSources = {
      executableSourcePaths: [source],
      executableSourceRoots: [checkout],
    };
    const skills = { config: [{ path: source, enabled: true }] };
    const recipes = {
      config: configuredSources,
      resupplied: configuredSources,
      knowledge: {
        knowledgeBasePaths: [source],
        knowledgeBaseProtectedRoots: [checkout],
      },
      "legacy-knowledge": { knowledgeBasePaths: [source] },
      "legacy-skill": { config: { skills } },
      "legacy-agent": {
        config: { agents: { reviewer: { config_file: source } } },
      },
      "legacy-telemetry": { config: telemetryOverrides(source) },
      "legacy-home-skill": {
        config: {
          skills: {
            config: [
              {
                path: join("~", basename(checkout), "settings", "SKILL.md"),
                enabled: true,
              },
            ],
          },
        },
      },
      "legacy-profile-skill": {
        config: { profile: "selected", profiles: { selected: { skills } } },
      },
      "skill-without-marker": {
        executableSourcePaths: [source],
        executableSourceRoots: [checkout],
      },
      "legacy-model-instructions": {
        config: { model_instructions_file: source },
      },
    };
    const f = await interruptedScan({ settings: recipes[sourceKind] });
    await sealWithOriginalPlugin(f);
    await rm(f.repository, { recursive: true });
    const legacy = sourceKind.startsWith("legacy-");
    if (
      legacy ||
      sourceKind === "skill-without-marker" ||
      sourceKind === "knowledge"
    )
      await rm(join(checkout, ".git"), { recursive: true });
    const environment = {
      ...f.environment,
      HOME: dirname(checkout),
      PATH: bin,
    };
    const deps = resumeDependencies({ ...f, environment });
    await using client = deps.createSecurity({
      pythonPath: "python3",
      ...(sourceKind === "resupplied"
        ? { executableSourcePaths: [source] }
        : {}),
    });
    await expect(
      client.run(f.repository, {
        ...f.resumeOptions,
        requireSealedResume: true,
      }),
    ).rejects.toThrow(
      legacy
        ? "absolute trusted interpreter"
        : "interpreter is unavailable or unusable",
    );
    await expectUnprobed(python);
  },
);

function telemetryOverrides(certificate: string): JsonObject {
  return {
    otel: {
      trace_exporter: {
        "otlp-grpc": {
          endpoint: "https://example.test",
          tls: { "ca-certificate": certificate },
        },
      },
    },
  };
}

test.skipIf(process.platform === "win32").each([
  ["scanPromptFile", "before sealing"],
  ["scanPromptFile", "after sealing"],
  ["rubricPath", "after sealing"],
  ["telemetry certificate", "after sealing"],
  ["postScanPromptFile", "with post-scan work"],
] as const)(
  "SDK recovery excludes the original %s checkout %s",
  async (file, stage) => {
    const { checkout, source, bin, python } = await modelInputCheckout();
    const f = await interruptedScan({
      settings: {
        registrationFiles:
          file === "telemetry certificate"
            ? { codexOverrides: telemetryOverrides(source) }
            : { [file]: source },
      },
    });
    if (stage !== "before sealing") await sealWithOriginalPlugin(f);
    if (stage === "after sealing") await rm(f.repository, { recursive: true });
    await rm(join(checkout, ".git"), { recursive: true });
    const launcher = join(bin, "example-scan-python");
    await rename(python, launcher);
    await using client = new TestClient(
      { pythonPath: basename(launcher) },
      {
        environment: {
          ...f.environment,
          PATH: [bin, f.environment["PATH"]].join(delimiter),
        },
        prepareRuntime: async () => preparedRuntime(f.codexHome),
        runWorkbench,
      },
    );
    await expect(
      client.run(f.repository, {
        ...f.resumeOptions,
        requireSealedResume: stage === "after sealing",
        ...(stage === "with post-scan work"
          ? { postScanPrompt: await readFile(source, "utf8") }
          : {}),
      }),
    ).rejects.toThrow("interpreter is unavailable or unusable");
    await expectUnprobed(launcher);
  },
);

async function trustedRecoveryPython(python: string): Promise<string> {
  // The host interpreter may itself be installed in a checkout (e.g. Homebrew).
  return createPythonVenv(python, await temporaryDirectory());
}

test.skipIf(process.platform === "win32")(
  "sealed SDK recovery skips the original campaign checkout and finds Python beside standalone model instructions, a prompt and a certificate",
  async () => {
    const { checkout, bin, python } = await modelInputCheckout();
    const trusted = await trustedRecoveryPython(pythonOnPath()!);
    const scanPromptFile = join(dirname(dirname(trusted)), "instructions.md");
    const certificate = join(dirname(scanPromptFile), "ca.pem");
    await writeFile(scanPromptFile, "Review input handling.");
    await writeFile(certificate, "synthetic fixture");
    const f = await withProtectedExecutableRoots([checkout], () =>
      interruptedScan({
        settings: {
          registrationFiles: {
            scanPromptFile,
            codexOverrides: {
              ...telemetryOverrides(certificate),
              model_instructions_file: scanPromptFile,
            },
          },
        },
      }),
    );
    await sealWithOriginalPlugin(f);
    await rm(join(checkout, ".git"), { recursive: true });
    f.environment["PATH"] = [bin, dirname(trusted)].join(delimiter);
    await using client = resumeDependencies(f).createSecurity({
      pythonPath: "python3",
    });
    const result = await client.run(f.repository, {
      ...f.resumeOptions,
      requireSealedResume: true,
    });
    expect(result.manifest.scan.id).toBe(f.scanId);
    await expectUnprobed(python);
  },
);

function legacyNativeProfileRecipe(): {
  config: JsonObject;
  scanInputs: JsonObject;
  executableSourceRoots?: string[];
} {
  return {
    config: { profile: "review", approval_policy: "never" },
    scanInputs: {
      ...scanInputIdentity("Keep the original scan instructions."),
      modelFileInputs: { model_instructions_file: null },
    },
  };
}

test
  .skipIf(process.platform === "win32")
  .each(["legacy native", "recorded native", "selected inline"] as const)(
  "sealed SDK recovery chooses Python for a %s profile",
  async (kind) => {
    const { bin, python } = await modelInputCheckout();
    const recipe = legacyNativeProfileRecipe();
    if (kind === "recorded native") recipe.executableSourceRoots = [];
    if (kind === "selected inline")
      recipe.config["profiles"] = { review: { model: "gpt-5.6-sol" } };
    const f = await interruptedScan({ settings: recipe });
    await sealWithOriginalPlugin(f);
    await rm(f.repository, { recursive: true });
    const clients = resumeDependencies(f);
    const options = {
      ...f.resumeOptions,
      requireSealedResume: true,
    };
    if (kind === "legacy native") {
      // A model-only receipt omits skills inherited from the missing profile.
      f.environment["PATH"] = [bin, f.environment["PATH"]].join(delimiter);
      await using named = clients.createSecurity({ pythonPath: "python3" });
      await expect(named.run(f.repository, options)).rejects.toThrow(
        /absolute trusted interpreter/i,
      );
      await expectUnprobed(python);
    }
    await using client = clients.createSecurity({
      pythonPath:
        kind === "legacy native"
          ? await trustedRecoveryPython(f.python)
          : "python3",
    });
    const result = await client.run(f.repository, options);
    expect(result.manifest.scan.id).toBe(f.scanId);
  },
);

test.skipIf(process.platform === "win32").each([
  ["single", "config", "named"],
  ["single", "skill", "named"],
  ["bulk", "config", "named"],
  ["bulk", "config", "absolute"],
  ["single", "legacy prompt", "named"],
  ["bulk", "legacy prompt", "ambient"],
  ["single", "legacy native profile", "named"],
  ["single", "legacy native profile", "trusted absolute"],
  ["bulk", "legacy native profile", "ambient"],
  ["bulk", "legacy native profile", "checkout symlink"],
] as const)(
  "CLI %s sealed recovery with %s and %s Python excludes the instruction checkout",
  async (command, source, selection) => {
    const {
      source: instructions,
      checkout,
      bin,
      python,
    } = await modelInputCheckout(source === "skill" ? "SKILL.md" : undefined);
    const bulk = command === "bulk";
    const legacyProfile = source === "legacy native profile";
    const recipes = {
      "legacy prompt": { pythonDiscoveryRoots: undefined },
      "legacy native profile": legacyNativeProfileRecipe(),
      config: {
        executableSourceRoots: [checkout],
        config: { model_instructions_file: instructions },
      },
      skill: {
        executableSourceRoots: [checkout],
        config: { skills: { config: [{ path: instructions, enabled: true }] } },
      },
    };
    const f = await interruptedScan({ bulk, settings: recipes[source] });
    await sealWithOriginalPlugin(f);
    if (bulk) await rm(join(f.root, "results.jsonl"));
    else await rm(f.repository, { recursive: true });
    const args = bulk
      ? ["bulk-scan", f.input, "--output-dir", f.root, "--recover"]
      : ["scans", "resume", f.scanId];
    const alias = join(f.root, "linked-tools");
    if (selection === "checkout symlink") await symlink(bin, alias, "dir");
    const configuredPython =
      selection === "trusted absolute"
        ? await trustedRecoveryPython(f.python)
        : {
            named: "python3",
            absolute: python,
            ambient: undefined,
            "checkout symlink": join(alias, "python3"),
          }[selection];
    const cli = join(import.meta.dirname, "../src/cli.ts");
    const fallback =
      source === "legacy prompt"
        ? [dirname(await trustedRecoveryPython(f.python))]
        : [];
    const result = Bun.spawnSync([process.execPath, cli, ...args, "--json"], {
      cwd: f.root,
      env: {
        ...f.environment,
        HOME: f.root,
        TMPDIR: f.root,
        XDG_CACHE_HOME: join(f.root, "cache"),
        PATH: [bin, ...fallback, f.environment["PATH"]].join(delimiter),
        PYTHON: configuredPython,
        CODEX_CLI_PATH: join(f.root, "absent-codex"),
      },
    });
    await expectUnprobed(python);
    const refused =
      selection === "absolute" ||
      (legacyProfile && selection !== "trusted absolute");
    expect(result.exitCode, result.stderr.toString()).toBe(refused ? 2 : 0);
    expect(
      (await f.command(["get-scan", "--scan-id", f.scanId]))["scan"],
    ).toMatchObject({
      progress: { status: refused ? "running" : "complete" },
    });
  },
);

test("sealed SDK resumes the registered path scope after the checkout is removed", async () => {
  const f = await interruptedScan({
    settings: {
      target: { kind: "paths", paths: ["source.py"] },
      excludePaths: ["generated"],
      requestedCyberAccessProgram: "daybreak_blue",
    },
  });
  await sealWithOriginalPlugin(f);
  await rm(f.repository, { recursive: true });
  const other = await temporaryDirectory();
  Object.assign(f.environment, { HOME: other });
  await using client = resumeDependencies(f).createSecurity({});
  const options = f.resumeOptions;
  await expect(
    client.run(f.repository, { ...options, target: ["other"] }),
  ).rejects.toThrow("requested target differs");
  await expect(
    client.run(f.repository, { ...options, excludePaths: [] }),
  ).rejects.toThrow("requested exclusions differ");
  if (process.platform !== "win32") {
    const name = basename(f.scanDir);
    const foreignOutput = join(other, name);
    await mkdir(foreignOutput, { mode: 0o700 });
    const foreignManifest = join(foreignOutput, "scan-manifest.json");
    await cp(join(f.scanDir, "scan-manifest.json"), foreignManifest);
    const foreignLink = join(f.root, "foreign-output");
    await symlink(foreignOutput, foreignLink);
    const foreign = `${relative(process.cwd(), foreignLink)}/../${name}`;
    await expect(
      client.run(f.repository, { ...options, outputDir: foreign }),
    ).rejects.toThrow("mismatched scan resume context");
    await rm(foreignLink);
    await expect(
      client.run(f.repository, { ...options, outputDir: foreign }),
    ).rejects.toThrow();

    const savedLink = join(other, "saved-output");
    await symlink(f.scanDir, savedLink);
    await expect(
      client.run(f.repository, { ...options, outputDir: savedLink }),
    ).rejects.toThrow("non-symlink directory");
    options.outputDir = `~/saved-output/../${name}`;
  }
  const result = await client.run(f.repository, {
    ...options,
    target: ["./source.py"],
  });
  expect(result.requestedCyberAccessProgram).toBe("daybreak_blue");
  expect(result.manifest.scan.id).toBe(f.scanId);
  expect(result.manifest.scan).not.toHaveProperty("sealedAt");
  expect(result.manifest.scan.scope.excludePaths).toEqual(["generated"]);
});

test("sealed SDK resume accepts the canonical target of a saved repository alias", async () => {
  const f = await interruptedScan({
    settings: {
      recipeRepositoryAlias: true,
    },
  });
  await sealWithOriginalPlugin(f);
  await using client = resumeDependencies(f).createSecurity({});
  const upperOutput = join(f.root, basename(f.scanDir).toUpperCase());
  const caseInsensitive = existsSync(upperOutput);
  let outputDir = caseInsensitive ? upperOutput : f.scanDir;
  if (process.platform !== "win32") {
    const parentAlias = join(
      await temporaryDirectory(),
      "original-output-parent",
    );
    await symlink(f.root, parentAlias);
    outputDir = join(parentAlias, basename(outputDir));
  }
  const options = { ...f.resumeOptions, outputDir };
  const unrelatedOutput = caseInsensitive
    ? join(f.root, "unrelated-output")
    : upperOutput;
  await mkdir(unrelatedOutput, { mode: 0o700 });
  await cp(
    join(f.scanDir, "scan-manifest.json"),
    join(unrelatedOutput, "scan-manifest.json"),
  );
  await expect(
    client.run(f.repository, { ...options, outputDir: unrelatedOutput }),
  ).rejects.toThrow("mismatched scan resume context");
  await expect(client.run(f.root, options)).rejects.toThrow(
    "mismatched scan resume context",
  );
  let repository = f.repository;
  if (process.platform !== "win32") {
    const other = await temporaryDirectory();
    const otherRepository = join(other, basename(f.repository));
    await mkdir(otherRepository);
    const foreignLink = join(f.root, "foreign-link");
    await symlink(otherRepository, foreignLink);
    const foreign = `${foreignLink}/../${basename(f.repository)}`;
    await expect(client.run(foreign, options)).rejects.toThrow(
      "mismatched scan resume context",
    );
    await rm(foreignLink);
    await expect(client.run(foreign, options)).rejects.toThrow(
      "mismatched scan resume context",
    );

    const savedLink = join(other, "saved-link");
    await symlink(f.scanDir, savedLink);
    repository = `${savedLink}/../${basename(f.repository)}`;
  }
  const result = await client.run(repository, options);
  expect(result.manifest.scan.id).toBe(f.scanId);
  expect(result.threadId).toBe(f.threadId);
});

test.skipIf(process.platform === "win32").each(["replacement", "loop"])(
  "sealed CLI resume survives a checkout symlink %s",
  async (change) => {
    const f = await interruptedScan();
    await sealWithOriginalPlugin(f);
    const manifest = join(f.scanDir, "scan-manifest.json");
    const bytes = await readFile(manifest);
    await rm(f.repository, { recursive: true });
    await symlink(
      change === "loop" ? f.repository : await temporaryDirectory(),
      f.repository,
    );
    const { code, error } = await f.resume(noLaunch(f));
    expect(code, error).toBe(0);
    expect(await readFile(manifest)).toEqual(bytes);
  },
);
