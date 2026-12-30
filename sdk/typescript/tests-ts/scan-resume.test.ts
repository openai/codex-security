import {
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
import {
  basicUsage,
  legacyUsageRecord,
  appendRecord,
} from "./support/usage-rollout.js";
import { icacls } from "./support/windows-acl.js";
import { createCliTest } from "./support/cli-run.js";
import { workbenchCommand } from "./support/workbench-command.js";
import { copyRegisteredDraft } from "./support/workbench-fixtures.js";
import { git } from "./git-fixture.js";
import { readFileSync } from "node:fs";
import { Database } from "bun:sqlite";
import { readJson, readJsonLines, writeJson } from "./support/json.js";
import { hash, randomUUID } from "node:crypto";
import { stripVTControlCharacters } from "node:util";
import { delimiter, dirname, join } from "node:path";
import { afterEach, expect, mock, spyOn, test } from "bun:test";
import { parse as parseToml } from "smol-toml";
import { strToU8, zipSync } from "fflate";
import { main } from "../src/cli.js";
import { estimateScanCost } from "../src/cost.js";
import { ScanCostLimitExceededError } from "../src/errors.js";
import { scanPreflightCodexConfig, type ScanOptions } from "../src/api.js";
import { writeCodexConfig, type JsonObject } from "../src/config.js";
import { resolvePluginSource, runWorkbench } from "../src/runtime.js";
import { readKnowledgeBaseSnapshot } from "../src/knowledge-base.js";
import { saveScanKnowledge, scanInputIdentity } from "../src/scan-inputs.js";
import { scanRequestDigest, workflowDigest } from "../src/finding-workflow.js";
import {
  OperationTelemetry,
  readOperationTelemetry,
} from "../src/operation-telemetry.js";
import { expectCliExit } from "./support/cli-expect.js";
import { dependencies } from "./cli-fixtures.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { measuredScanUsage, TestClient } from "./support/api-client.js";
import {
  completedEvents,
  failedEvents,
  preparedRuntime,
} from "./support/api-events.js";
import { useTestDirectory } from "./support/temporary-directories.js";
import { fail } from "./support/errors.js";

const temporaryDirectory = useTestDirectory(afterEach);

type ResumeOptions = {
  mode?: "deep" | "standard";
  bulk?: boolean;
  overrun?: boolean;
  batchOptions?: ScanOptions;
  settings?: Pick<
    ScanOptions,
    | "safetyIdentifier"
    | "maxCostUsd"
    | "maxTimeMinutes"
    | "ownerSuggestions"
    | "postScanPrompt"
    | "auth"
    | "knowledgeBasePaths"
    | "excludePaths"
    | "cyberAccessProgram"
    | "severityRubric"
  > & {
    config?: JsonObject;
    providerProfile?: JsonObject;
    requestedCyberAccessProgram?: ScanOptions["cyberAccessProgram"];
    scanRequestMaxCostUsd?: number;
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
  await mkdir(join(codexHome, "sessions"), { recursive: true });
  await writeFile(join(repository, "source.py"), "# synthetic source\n");
  const input = join(root, "repositories.csv");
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
  const command = workbenchCommand(environment);
  const threadId = randomUUID();
  const sessionPath = join(codexHome, "sessions", `rollout-${threadId}.jsonl`);

  return {
    root,
    input,
    repository,
    scanDir,
    codexHome,
    environment,
    command,
    threadId,
    sessionPath,
  };
}

const context = "Keep the original scan instructions.";
async function interruptedScan({
  mode = "deep",
  bulk = false,
  overrun = false,
  settings = {},
  batchOptions,
  resolvedDeep = false,
  legacyKnowledge = false,
  beforeCheckpoint = false,
}: ResumeOptions = {}) {
  const base = await workspace(bulk);
  const { root, input, repository, scanDir, command, threadId, sessionPath } =
    base;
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
    const tasks = overrun ? [{ ...task, id: "overrun" }, task] : [task];
    await writeFile(
      input,
      [
        "id,repository,revision,mode",
        ...tasks.map(({ id }) => `${id},${source},${task.revision},${mode}`),
      ].join("\n"),
    );

    await writeJson(join(root, "manifest.json"), {
      version: 2,
      tasks,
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
  const recipe = {
    repository,
    target: { kind: "repository", paths: [] },
    mode,
    config: {
      model: "gpt-5.6-sol",
      approval_policy: "never",
    },
    pluginVersion: "0.1.0",
    requiresScanPrompt: true,
    ...(bulk && {
      scanRequestDigest: scanRequestDigest(
        { codexOverrides: {} },
        {
          mode,
          outputDir: scanDir,
          knowledgeBaseSnapshot: knowledge,
          ...batchOptions,
        },
      ),
    }),
    ...settings,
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
  const registration = await command(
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
  for (const args of setupCommands) await command(args);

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
  createCodex: CreateCodex,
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
        runWorkbench,
        createCodex,
        ...overrides,
      }),
  };
}

async function finishDiscovery(f: Scan, keepFinding = false) {
  // Expire the persisted coordinator so the time cap admits partial results.
  using db = new Database(
    join(f.environment.CODEX_SECURITY_STATE_DIR, "workbench.sqlite3"),
  );
  // The CLI can still be writing scan state when discovery finishes.
  db.exec("PRAGMA busy_timeout = 5000");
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
  if (!keepFinding)
    await writeJson(findings, {
      ...(await readJson<JsonObject>(findings)),
      findings: [],
    });
  const coverage = join(f.scanDir, "coverage.json");
  await writeJson(coverage, {
    ...(await readJson<JsonObject>(coverage)),
    mode: "deep_repository",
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
const noLaunch = (f: Scan) =>
  resumeDependencies(f, () => fail("Unexpected Codex launch"));

test.skipIf(process.platform !== "win32").each(["deep", "standard"] as const)(
  "CLI resumes the original Windows %s session before its first output checkpoint",
  async (mode) => {
    const f = await interruptedScan({ mode, beforeCheckpoint: true });
    await icacls(f.scanDir, "/grant", "*S-1-5-11:(OI)(CI)M");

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
  const interrupted = await expectCliExit(
    2,
    ["scans", "resume", f.scanId, "--json"],
    deps,
  );
  expect(interrupted.stderr).toContain(
    `codex-security scans resume ${f.scanId}`,
  );
  expect(await f.scanCommand("get-cli-scan-resume")).toEqual(initial);
  await expectCliExit(0, ["scans", "resume", f.scanId, "--json"], deps);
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

async function scanWithNoncanonicalSeal() {
  const f = await interruptedScan({ mode: "standard" });
  const draft = join(f.scanDir, "drafts", `${f.scanId}.json`);
  await mkdir(dirname(draft), { recursive: true });
  await writeJson(draft, {
    manifest: { scan: { complete: true } },
    findings: { findings: [] },
    reviewState: { surfaces: [], deferred: [], explicitExclusions: [] },
  });
  const saveDraft = () =>
    f.scanCommand("write-scan-draft", "--draft-path", draft);
  await saveDraft();
  const path = join(f.scanDir, "scan-manifest.json");
  const manifest = await readJson<{ scan: JsonObject }>(path);
  manifest.scan["artifacts"] = [
    {
      path: "findings.json",
      sha256: hash("sha256", await readFile(join(f.scanDir, "findings.json"))),
      mediaType: "application/json",
    },
  ];
  const agentBytes = JSON.stringify(manifest, null, 2);
  await writeFile(path, agentBytes);
  return { f, path, agentBytes, saveDraft };
}

test("Standard scan can resume after an agent writes a noncanonical seal", async () => {
  const { f, path, agentBytes, saveDraft } = await scanWithNoncanonicalSeal();
  const rejected = await f.resume(resumeTurn(f, async () => completed(f)));
  expect(rejected.code, rejected.error).toBe(2);
  expect(rejected.error).toContain("canonical manifest");
  expect((await f.scanCommand("get-scan"))["scan"]).toMatchObject({
    progress: { status: "running" },
    sealManifestDigest: null,
  });
  expect(rejected.error).toContain(`codex-security scans resume ${f.scanId}`);
  expect(await readFile(path, "utf8")).toBe(agentBytes);
  expect(await Bun.file(join(f.scanDir, "report.md")).exists()).toBe(false);

  const retried = await f.resume(
    resumeTurn(f, async () => {
      await saveDraft();
      return completed(f);
    }),
  );
  expect(retried.code, retried.error).toBe(0);
  expect((await f.scanCommand("get-scan"))["scan"]).toMatchObject({
    scanId: f.scanId,
    continuationThreadId: f.threadId,
    progress: { status: "complete" },
  });
});

test("a noncanonical seal does not make a changed artifact resumable", async () => {
  const { f, saveDraft } = await scanWithNoncanonicalSeal();
  await writeFile(join(f.scanDir, "findings.json"), "\n", { flag: "a" });
  await expect(saveDraft()).rejects.toThrow("sealed artifact changed");
  const rejected = await f.resume(resumeTurn(f, async () => completed(f)));
  expect(rejected.code, rejected.error).toBe(2);
  expect(rejected.error).toContain("sealed artifact changed");
  expect(rejected.error).not.toContain(
    `codex-security scans resume ${f.scanId}`,
  );
  expect((await f.scanCommand("get-scan"))["scan"]).toMatchObject({
    progress: { status: "failed" },
  });
});

test("a resumable Standard session cannot overwrite a prepared canonical seal", async () => {
  const { f, path, saveDraft } = await scanWithNoncanonicalSeal();
  await saveDraft();
  await f.scanCommand("prepare-scan-completion");
  const bytes = await readFile(path);
  await expect(saveDraft()).rejects.toThrow("scan is sealed");
  expect(await readFile(path)).toEqual(bytes);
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
    const cli = await expectCliExit(
      2,
      ["scans", "resume", f.scanId, "--json"],
      resumeDependencies(f, () =>
        resumingCodex(f.threadId, async () => {
          if (kind === "local")
            throw new Error("Invalid network configuration in saved settings");
          return { events: failedEvents("403 forbidden: access denied") };
        }),
      ),
    );
    expect(cli.stderr).toContain(
      kind === "local" ? "Invalid network configuration" : "403 forbidden",
    );
    expect((await f.scanCommand("get-scan"))["scan"]).toMatchObject({
      progress: { status: "failed" },
    });
    expect(cli.stderr).not.toContain(`codex-security scans resume ${f.scanId}`);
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

test("resume retains the registered literal exclusions on case-insensitive checkouts", async () => {
  const excludePaths = ["SOURCE.PY"];
  const f = await interruptedScan({ settings: { excludePaths } });
  const deps = resumeDependencies(f, ({ env }) => {
    expect(env?.["CODEX_SECURITY_EXCLUDE_PATHS"]).toBe(
      JSON.stringify(excludePaths),
    );
    expect(env?.["CODEX_SECURITY_LITERAL_EXCLUSIONS"]).toBe("1");
    throw new Error("resumed with saved scope");
  });
  await using client = deps.createSecurity({});
  const resume = {
    mode: "deep",
    resumeScanId: f.scanId,
    outputDir: f.scanDir,
  } as const;
  await expect(client.run(f.repository, resume)).rejects.toThrow(
    "mismatched scan resume context",
  );
  await expect(
    client.run(f.repository, { ...resume, excludePaths }),
  ).rejects.toThrow("resumed with saved scope");
});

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
    // The synthetic result is unregistered. The fresh attempt receives
    // its own reservation after recovery verifies the saved result.
    expect(
      error.split("\n").filter((line) => line.includes("repo started")),
    ).toEqual([
      expect.stringContaining(`$${expected}.00 per repository attempt`),
      expect.stringContaining("$2.00 per repository attempt"),
    ]);
    expect(error.match(/Model-based finding matching/g)).toHaveLength(1);
    expect(seen).toMatchObject([
      {
        resumeScanId: f.scanId,
        maxCostUsd: expected,
        skipFindingMatching: true,
        ownerSuggestions: false,
      },
      {
        outputDir: join(f.root, "artifacts", "repo", "attempt-2"),
        maxCostUsd: 2,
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
  "bulk recovery retains warnings, original correlation and unpriced usage after %s without a ledger",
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
    const deps = resumeDependencies(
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
        createOperationTelemetry: (options) => new OperationTelemetry(options),
      },
    );
    const warning = "Could not update repository findings.";
    const { code, error, output } = await f.resume({
      ...deps,
      createSecurity(config) {
        const client = deps.createSecurity(config);
        const run = client.run.bind(client);
        client.run = (repository, options) => {
          options?.onWarning?.(warning);
          return run(repository, options);
        };
        return client;
      },
    });
    expect(code, error).toBe(outcome === "completed" ? 0 : 2);
    expect(resumed).toBe(1);
    const result = JSON.parse(output);
    const receipts = await readJsonLines(result.resultsPath);
    expect(receipts).toHaveLength(1);
    expect(error).toContain(warning);
    expect(receipts[0]!["warnings"]).toContain(warning);
    if (outcome === "completed")
      expect(result.warnings).toMatchObject([
        { repository: "repo", warnings: expect.arrayContaining([warning]) },
      ]);
    else expect(result.warnings).toBeUndefined();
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
  const cli = await expectCliExit(
    0,
    f.args,
    resumeTurn(f, async (prompt) => {
      expect(prompt).not.toContain(context);
      expect(prompt).not.toContain("false_positive_feedback.json");
      return completed(f);
    }),
    { stderr: true },
  );
  const text = stripVTControlCharacters(cli.stderr).replace(/\s+/gu, " ");
  expect(text).toContain("consolidating results");
  expect(text).toContain("Reviews: 0 completed, 0 active, cap 40");
  expect(text).not.toContain("Scan phase: discovery");
  const result = JSON.parse(cli.stdout);
  expect(result.manifest.scan.id).toBe(f.scanId);
  expect(result.manifest.scan.artifacts.length).toBeGreaterThan(0);
  expect(result.manifest.scan).not.toHaveProperty("sealedAt");
  expect(result.cost).toMatchObject({ inputTokens: 10000, outputTokens: 2000 });
});

test("a cost stop exits 2 even when an older plugin seals a completed report", async () => {
  const f = await interruptedScan({ settings: { maxCostUsd: 0.01 } });
  await finishDiscovery(f, true);
  const deps = resumeDependencies(
    f,
    () => resumingCodex(f.threadId, () => fail("Unexpected scan turn")),
    {},
    {
      runWorkbench: async (options, args, input) => {
        if (args[0] === "read-scan-usage")
          return measuredScanUsage(10000, 0, 2000);
        if (args[0] === "complete-budget-exhausted-scan")
          return f.scanCommand("complete-scan");
        return runWorkbench(options, args, input);
      },
    },
  );
  const { code, output, error } = await f.resume(deps, "--full-output");
  expect(code, error).toBe(2);
  expect(JSON.parse(output)).toMatchObject({
    ok: false,
    error: {
      code: "SCAN_FAILED",
      message: expect.stringContaining("exceeded"),
    },
    data: { manifest: { scan: { id: f.scanId, status: "completed" } } },
  });
  expect((await f.scanCommand("get-scan"))["scan"]).toMatchObject({
    progress: { status: "complete" },
    findingCount: 1,
  });
});

test("a failure recording a cost stop leaves the incomplete Deep draft untouched", async () => {
  const f = await interruptedScan({ settings: { maxCostUsd: 0.01 } });
  await finishDiscovery(f, true);
  const manifest = join(f.scanDir, "scan-manifest.json");
  const draft = await readJson<{ scan: JsonObject }>(manifest);
  draft.scan["complete"] = false;
  await writeJson(manifest, draft);
  const paths = [
    manifest,
    join(f.scanDir, "coverage.json"),
    join(f.scanDir, "findings.json"),
  ];
  const snapshot = () => Promise.all(paths.map((path) => readFile(path)));
  const originals = await snapshot();
  using db = new Database(
    join(f.environment.CODEX_SECURITY_STATE_DIR, "workbench.sqlite3"),
  );
  db.exec(`CREATE TRIGGER reject_stop BEFORE UPDATE OF finalized_review_json ON scans
    WHEN NEW.finalized_review_json IS NOT NULL
    BEGIN SELECT RAISE(ABORT, 'synthetic stop write failure'); END`);
  const cost = estimateScanCost("gpt-5.6-sol", basicUsage(10000, 2000))!;
  const stop = () =>
    f.scanCommand(
      "complete-budget-exhausted-scan",
      "--cost-json",
      JSON.stringify(cost),
    );
  await expect(stop()).rejects.toThrow("synthetic stop write failure");
  db.exec("DROP TRIGGER reject_stop");
  expect(await snapshot()).toEqual(originals);
  await expect(f.scanCommand("complete-scan")).rejects.toThrow(
    "draft is incomplete",
  );
  expect((await stop())["scan"]).toMatchObject({
    progress: { status: "failed" },
    findingCount: 1,
    cost,
  });
  const sarif = await readJson<{ runs: { results: unknown[] }[] }>(
    join(f.scanDir, "exports/results.sarif"),
  );
  expect(sarif.runs[0]!.results).toHaveLength(1);
});

test("Deep resume finishes a recorded cost stop without another turn even when usage is lower", async () => {
  const maxCostUsd = 0.01;
  const f = await interruptedScan({ settings: { maxCostUsd } });
  await finishDiscovery(f);
  const cost = estimateScanCost("gpt-5.6-sol", basicUsage(10000, 2000))!;
  const failure = new ScanCostLimitExceededError(maxCostUsd, cost, f.scanDir);
  // Interrupt publication after the workbench has recorded the stop.
  using db = new Database(
    join(f.environment.CODEX_SECURITY_STATE_DIR, "workbench.sqlite3"),
  );
  db.exec(`CREATE TRIGGER reject_terminal_write BEFORE UPDATE OF status ON scans
    WHEN NEW.status = 'failed'
    BEGIN SELECT RAISE(ABORT, 'synthetic terminal write failure'); END`);
  await expect(
    f.scanCommand(
      "complete-budget-exhausted-scan",
      "--cost-json",
      JSON.stringify(cost),
      "--message",
      failure.message,
    ),
  ).rejects.toThrow("synthetic terminal write failure");
  db.exec("DROP TRIGGER reject_terminal_write");
  await appendRecord(f.sessionPath, legacyUsageRecord(basicUsage(10, 2)));
  const { code, error, output } = await f.resume(noLaunch(f), "--full-output");
  expect(code, error).toBe(2);
  expect(JSON.parse(output)).toMatchObject({
    ok: false,
    error: {
      code: "SCAN_FAILED",
      message: new ScanCostLimitExceededError(
        maxCostUsd,
        cost,
        f.scanDir,
        false,
      ).message,
    },
    data: { manifest: { scan: { id: f.scanId, status: "failed" } } },
  });
  expect((await f.scanCommand("get-scan"))["scan"]).toMatchObject({
    progress: { status: "failed" },
    failureMessage: failure.message,
    cost,
  });
});

async function interruptedBulkAfterIncrease() {
  const budget = { maxCostUsd: 0.01, ownerSuggestions: false };
  const f = await interruptedScan({
    bulk: true,
    batchOptions: { ...budget, skipFindingMatching: true },
    settings: { ...budget, scanRequestMaxCostUsd: 0.01 },
  });
  const manifest = join(f.root, "manifest.json");
  await writeJson(manifest, {
    ...(await readJson<JsonObject>(manifest)),
    maxCostUsd: budget.maxCostUsd,
  });
  await f.scanCommand("set-scan-cost-limit", "--max-cost-usd", "0.4");
  await finishDiscovery(f, true);
  return f;
}

test.each(["sealed", "changed seal", "older helper"] as const)(
  "a lower bulk limit preserves discovery on resume (%s)",
  async (scenario) => {
    const f = await interruptedBulkAfterIncrease();
    const sealed = scenario !== "older helper";
    if (sealed) await f.scanCommand("prepare-scan-completion");
    const manifest = join(f.scanDir, "scan-manifest.json");
    const bytes = await readFile(manifest);
    const turn = mock(() => fail("Unexpected turn"));
    const deps = resumeDependencies(
      f,
      () => resumingCodex(f.threadId, turn),
      {},
      {
        runWorkbench: async (options, args, input) => {
          if (args[0] === "read-scan-usage")
            return measuredScanUsage(10000, 0, 2000);
          const reply = await runWorkbench(options, args, input);
          if (args[0] === "get-cli-scan-resume") {
            if (!sealed) delete reply["supportsBudgetStopLimit"];
            if (scenario === "changed seal")
              await writeFile(manifest, "\n", { flag: "a" });
          }
          return reply;
        },
      },
    );
    const { code, error } = await f.resume(deps, "--max-cost", "0.01");
    expect(code, error).toBe(2);
    expect(error).toContain("$0.01 limit");
    expect(turn).not.toHaveBeenCalled();
    const scan = (await f.scanCommand("get-scan"))["scan"];
    if (scenario === "changed seal") {
      expect(scan).toMatchObject({
        progress: { status: "running" },
        findingCount: 0,
      });
      expect(error).toContain("confirm publication");
    } else {
      expect(scan).toMatchObject({
        progress: { status: sealed ? "complete" : "failed" },
        cost: { estimatedUsd: 0.11 },
        findingCount: 1,
      });
      if (sealed) expect(await readFile(manifest)).toEqual(bytes);
    }
    expect(await f.scanCommand("get-scan-recipe")).toMatchObject({
      recipe: { maxCostUsd: 0.4, scanRequestMaxCostUsd: 0.01 },
    });
  },
);

test("an interrupted bulk stop retains this invocation's lower limit and publishes discovery on resume", async () => {
  const f = await interruptedBulkAfterIncrease();
  const saved = await f.scanCommand("get-scan-recipe");
  await expect(
    f.scanCommand(
      "complete-budget-exhausted-scan",
      "--max-cost-usd",
      "0.41",
      "--cost-json",
      JSON.stringify(
        estimateScanCost("gpt-5.6-sol", basicUsage(100000, 20000)),
      ),
    ),
  ).rejects.toThrow("cannot increase");
  using db = new Database(
    join(f.environment.CODEX_SECURITY_STATE_DIR, "workbench.sqlite3"),
  );
  db.exec(`CREATE TRIGGER reject_terminal_write BEFORE UPDATE OF status ON scans
    WHEN NEW.status = 'failed'
    BEGIN SELECT RAISE(ABORT, 'synthetic terminal write failure'); END`);
  const turn = mock(() => fail("Unexpected turn"));
  const deps = resumeDependencies(
    f,
    () => resumingCodex(f.threadId, turn),
    {},
    {
      runWorkbench: async (options, args, input) =>
        args[0] === "read-scan-usage"
          ? measuredScanUsage(10000, 0, 2000)
          : runWorkbench(options, args, input),
    },
  );
  const { code, error } = await f.resume(
    deps,
    "--max-cost",
    "0.01",
    "--max-attempts",
    "2",
  );
  expect(code, error).toBe(2);
  expect(error).toContain("synthetic terminal write failure");
  expect(turn).not.toHaveBeenCalled();
  db.exec("DROP TRIGGER reject_terminal_write");
  // The second invocation knows only the saved approval. It must finish
  // publication under the limit that stopped the first invocation.
  const cli = createCliTest(main);
  expect(
    await cli.runCli(
      ["scans", "resume", f.scanId, "--json", "--full-output"],
      noLaunch(f),
    ),
  ).toBe(2);
  expect(JSON.parse(cli.stdout.text()).error.message).toContain("$0.01 limit");
  expect(await readdir(dirname(f.scanDir))).toEqual(["attempt-1"]);
  expect((await f.scanCommand("get-scan"))["scan"]).toMatchObject({
    progress: { status: "failed" },
    failureMessage: expect.stringContaining("$0.01 limit"),
    cost: { estimatedUsd: 0.11 },
    findingCount: 1,
  });
  expect(await f.scanCommand("get-scan-recipe")).toEqual(saved);
});

test("bulk recovery registers a completed scan after exhausting the budget", async () => {
  const f = await interruptedScan({ bulk: true, overrun: true });
  await mkdir(join(f.root, "artifacts", "overrun", "attempt-1"), {
    recursive: true,
    mode: 0o700,
  });
  const cost = estimateScanCost("gpt-5.6-sol", basicUsage(10000, 2000))!;
  const launches: string[] = [];
  const deps = dependencies({
    environment: f.environment,
    onWorkbench: f.command,
    onTurn: (_repo, { outputDir, maxCostUsd }) => {
      launches.push(outputDir!);
      throw new ScanCostLimitExceededError(maxCostUsd!, cost, outputDir!);
    },
  });
  const recover = async () => {
    const { output } = await f.resume(
      deps,
      "--workers=1",
      `--max-total-cost=${cost.estimatedUsd}`,
    );
    return JSON.parse(output);
  };
  expect(await recover()).toMatchObject({ failed: 1, deferred: 1 });
  await finishDiscovery(f);
  await f.scanCommand("complete-scan");
  expect(await recover()).toMatchObject({ failed: 1, completed: 1 });
  expect(launches.map((dir) => dirname(dir))).toEqual(
    Array(2).fill(join(f.root, "artifacts", "overrun")),
  );
  expect(
    (await readJsonLines(join(f.root, "results.jsonl"))).at(-1),
  ).toMatchObject({
    id: "repo",
    attempt: 1,
    outputDir: f.scanDir,
    status: "completed",
  });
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
  await finishDiscovery(f);
  const oldPlugin = join(f.root, "old-plugin");
  for (const path of ["mcp", "scripts", "schemas", ".codex-plugin"]) {
    await cp(join(PLUGIN_ROOT, path), join(oldPlugin, path), {
      recursive: true,
    });
  }
  const pluginManifest = join(oldPlugin, ".codex-plugin", "plugin.json");
  const plugin = JSON.parse(await readFile(pluginManifest, "utf8"));
  plugin.version = f.recipe.pluginVersion;
  await writeFile(pluginManifest, JSON.stringify(plugin));
  await runWorkbench({ pluginRoot: oldPlugin, environment: f.environment }, [
    "prepare-scan-completion",
    "--scan-id",
    f.scanId,
  ]);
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
    const cli = await expectCliExit(
      2,
      ["scans", "resume", f.scanId],
      noLaunch(f),
    );
    expect(cli.stderr).toContain("Cannot resume sealed scan");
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

    const { stderr } = await expectCliExit(
      2,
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
    expect(stderr).toContain("Synthetic stop after registration");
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

test.each([
  "failed",
  "missing-checkout",
  "missing-session",
  "standard",
  "replaced-registration",
])(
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
      runWorkbench: async (args, input) => {
        const result = await f.command(args, input);
        if (
          scenario === "replaced-registration" &&
          args[0] === "list-scans" &&
          args.includes("--scan-root")
        ) {
          const scans = result["scans"] as JsonObject[];
          expect(scans).toHaveLength(1);
          return { ...result, scans: [{ ...scans[0], scanId: randomUUID() }] };
        }
        return result;
      },
    });
    expect(code, error).toBe(0);
    const checkout = join(
      f.root,
      "recovery-checkouts",
      "repo",
      "attempt-2",
      "repo",
    );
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

test.each([false, true])(
  "bulk recovery resumes a saved budgeted Deep session without an invocation cap (approved increases: %s)",
  async (increaseLimit) => {
    const budget = { maxCostUsd: 6, ownerSuggestions: false };
    const f = await interruptedScan({
      bulk: true,
      batchOptions: { ...budget, skipFindingMatching: true },
      // Older registrations saved the digest but only one copy of the limit.
      settings: budget,
    });
    {
      using sessions = new Database(join(f.codexHome, "state_5.sqlite"));
      sessions.run(
        "CREATE TABLE threads (id TEXT PRIMARY KEY, rollout_path TEXT, cwd TEXT, created_at INTEGER)",
      );
      sessions.run(
        "CREATE TABLE thread_spawn_edges (parent_thread_id TEXT, child_thread_id TEXT)",
      );
      sessions.run("INSERT INTO threads VALUES (?, ?, ?, ?)", [
        f.threadId,
        f.sessionPath,
        f.scanDir,
        Math.floor(Date.now() / 1000),
      ]);
    }
    if (increaseLimit) {
      for (const limit of [12, 18])
        await f.scanCommand(
          "set-scan-cost-limit",
          "--max-cost-usd",
          String(limit),
        );
      expect(await f.scanCommand("get-scan-recipe")).toMatchObject({
        recipe: {
          maxCostUsd: 18,
          scanRequestMaxCostUsd: 6,
          scanRequestDigest: f.recipe.scanRequestDigest,
        },
      });
    }
    let resumed = 0;
    const { code, error, output } = await f.resume(
      resumeTurn(f, async () => {
        resumed++;
        await appendRecord(f.sessionPath, {
          ...legacyUsageRecord({
            ...basicUsage(10000, 2000),
            cached_input_tokens: 0,
            cache_write_input_tokens: 0,
            reasoning_output_tokens: 0,
            total_tokens: 12000,
          }),
          timestamp: new Date().toISOString(),
        });
        await finishDiscovery(f);
        expect(
          await f.scanCommand("read-scan-usage", "--thread-id", f.threadId),
        ).toMatchObject({ coverage: "complete" });
        return completed(f);
      }),
    );
    expect(code, error).toBe(0);
    expect(resumed).toBe(1);
    const result = JSON.parse(output);
    expect(result).toMatchObject({ completed: 1, failed: 0 });
    const receipts = await readJsonLines(result.resultsPath);
    expect(receipts).toHaveLength(2);
    expect(receipts[1]).toMatchObject({
      attempt: 1,
      outputDir: f.scanDir,
      status: "completed",
      scanId: f.scanId,
    });
    expect(await readdir(join(f.root, "artifacts", "repo"))).toEqual([
      "attempt-1",
    ]);
    const repeated = await f.resume(noLaunch(f));
    expect(repeated.code, repeated.error).toBe(0);
    expect(JSON.parse(repeated.output)).toMatchObject({
      completed: 1,
      failed: 0,
    });
    expect(await readJsonLines(result.resultsPath)).toEqual(receipts);
  },
);
test.each([false, true])(
  "bulk recovery with original per-attempt cap (pool=%p)",
  async (pool) => {
    const original = { maxCostUsd: 6, ownerSuggestions: false };
    const f = await interruptedScan({
      bulk: true,
      batchOptions: { ...original, skipFindingMatching: true },
      settings: { ...original, scanRequestMaxCostUsd: 6 },
    });
    const manifestPath = join(f.root, "manifest.json");
    const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
    // Recreate the manifest originally written by --max-cost 6 --max-total-cost 6.
    await writeJson(manifestPath, { ...manifest, maxCostUsd: 6 });
    await f.scanCommand("set-scan-cost-limit", "--max-cost-usd", "18");
    const seen: ScanOptions[] = [];
    const { error } = await f.resume(
      {
        ...dependencies({
          environment: f.environment,
          currentDirectory: f.root,
          onTurn: (_repo, o) => seen.push(o),
        }),
        runWorkbench: f.command,
      },
      "--max-cost",
      "6",
      ...(pool ? ["--max-total-cost", "10"] : []),
    );
    expect(seen[0]?.resumeScanId, error).toBe(f.scanId);
    expect(seen[0]?.maxCostUsd).toBe(6);
  },
);
