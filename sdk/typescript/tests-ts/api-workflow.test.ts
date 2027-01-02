import { mkdir, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { dirname, join, relative } from "node:path";
import { Database } from "bun:sqlite";
import { afterEach, expect, mock, spyOn, test } from "bun:test";
import type { ScanOptions } from "../src/index.js";
import {
  OperationTelemetry,
  readOperationTelemetry,
  summarizeOperationTelemetry,
} from "../src/operation-telemetry.js";
import { runWorkbench } from "../src/runtime.js";
import * as ownerArtifacts from "../src/scan-owner-suggestions.js";
import { copyCompletedScan, PLUGIN_ROOT } from "./plugin-root.js";
import { TestClient } from "./support/api-client.js";
import { BUNDLED_PLUGIN_VERSION } from "../src/version.js";
import { readJson, writeJson } from "./support/json.js";
import {
  codexFactory,
  completedEvents,
  preparedRuntime,
} from "./support/api-events.js";
import { useTestDirectory } from "./support/temporary-directories.js";
import { reseal, writePublicationFindings } from "./support/sealed-scan.js";
import { scanRegistrationArguments } from "./support/workbench-command.js";
import { workbenchInProcess } from "./support/workbench-fixtures.js";
import {
  FindingWorkflow,
  workflowDigest,
  type WorkflowState,
} from "../src/finding-workflow.js";
import { readKnowledgeBaseSnapshot } from "../src/knowledge-base.js";
import { DEFAULT_DEEP_SCAN_SETTINGS } from "../src/deep-scan-defaults.js";

const temporaryDirectory = useTestDirectory(afterEach);

async function writeScanDraft(root: string, scanId: string) {
  const example = join(PLUGIN_ROOT, "examples", "legacy-completed-scan");
  const manifest = join(root, "scan", "scan-manifest.json");
  for (const name of ["findings.json", "coverage.json"]) {
    const draft = await readJson<object>(join(example, name));
    await writeJson(join(dirname(manifest), name), { ...draft, scanId });
  }
  await writeJson(manifest, {
    scan: {
      id: scanId,
      scope: { includePaths: ["."], excludePaths: [] },
      coverageRef: "coverage.json",
    },
  });
  return manifest;
}

test.each(["model interruption", "lost receipt"] as const)(
  "recovers a workflow across clients after %s",
  async (scenario) => {
    const lostReceipt = scenario === "lost receipt";
    const program = lostReceipt ? undefined : "daybreak_blue";
    const resolveProgram = mock(async () => program);
    const root = await temporaryDirectory();
    const repository = join(root, "repository");
    const home = join(root, "codex-home");
    const scanDir = join(root, "scan");
    await mkdir(repository);
    await mkdir(home, { mode: 0o700 });
    await mkdir(scanDir, { mode: 0o700 });
    const environment = {
      PATH: process.env["PATH"],
      SystemRoot: process.env["SystemRoot"],
      TEMP: process.env["TEMP"],
      TMP: process.env["TMP"],
      CODEX_SECURITY_STATE_DIR: join(root, "state"),
    };
    const config = lostReceipt ? { pythonPath: join(root, "unavailable") } : {};
    const workflowId = "durable-scan";
    const scanPrompt = "Review synthetic authentication boundaries.";
    const document = join(root, "guidance.md");
    await writeFile(document, "Synthetic guidance");
    const options: ScanOptions = {
      workflowId,
      ownerSuggestions: true,
      knowledgeBasePaths: [document],
    };
    const snapshot = () => readKnowledgeBaseSnapshot([document]);
    if (!lostReceipt) options.knowledgeBaseSnapshot = await snapshot();

    const ownerPath = join(scanDir, "owner-suggestions.json");
    const ownerError = "Synthetic owner failure";
    using owner = spyOn(ownerArtifacts, "writeScanOwnerSuggestions");
    if (lostReceipt) owner.mockRejectedValue(new Error(ownerError));
    else owner.mockResolvedValue(ownerPath);
    const lostReply = new Error("Receipt unavailable");
    const modelFailure = new Error("Scan stopped before writing findings");
    const registrations: string[] = [];
    let modelCalls = 0;
    const prepared = preparedRuntime(home);
    prepared.plugin.version = BUNDLED_PLUGIN_VERSION;
    async function run(
      phase: "interrupt" | "scan" | "reload",
      overrides: ScanOptions = {},
    ) {
      const promptFile = join(root, phase + ".md");
      await writeFile(promptFile, scanPrompt);
      await using client = new TestClient(phase === "reload" ? {} : config, {
        environment,
        prepareRuntime: async () => prepared,
        resolveScanCyberAccessProgram: resolveProgram,
        prepareOutputDir: async () =>
          phase === "interrupt" ? temporaryDirectory() : scanDir,
        createOperationTelemetry: (config) => new OperationTelemetry(config),
        runWorkbench: async (options, args, input) => {
          if (args[0] === "finding-workflow") {
            const { action, stage } = JSON.parse(input!);
            if (action === "begin") await rm(promptFile);
            if (
              action === "complete" &&
              stage === "scan" &&
              phase === "scan" &&
              lostReceipt
            )
              throw lostReply;
          }
          if (args[0] === "get-scan" && phase === "reload" && !lostReceipt)
            throw new Error("Scan history unavailable");
          const result = await runWorkbench(options, args, input);
          if (args[0] === "register-cli-scan") {
            expect(JSON.parse(input!)).toMatchObject({
              workflowId,
              recipe: { ownerSuggestions: true },
            });
            registrations.push(result["scanId"] as string);
          }
          return result;
        },
        createCodex: codexFactory(async (prompt: string) => {
          modelCalls++;
          expect(prompt).toContain(scanPrompt);
          if (phase === "interrupt") throw modelFailure;
          await writeScanDraft(root, registrations.at(-1)!);
          return { events: completedEvents() };
        }, "thread-1"),
      });
      return await client.run(repository, {
        ...options,
        scanPromptFile: promptFile,
        ...overrides,
      });
    }

    const telemetryContext = { operationId: "customer-batch:42" };
    const saved = () => new FindingWorkflow(workflowId, environment).get();
    let original;
    if (lostReceipt) {
      await expect(run("scan", { telemetryContext })).rejects.toBe(lostReply);
      const interrupted = await saved();
      expect(interrupted?.scanId).toBe(registrations[0]);
      expect(interrupted?.artifactDigest).toBeUndefined();
    } else {
      await expect(run("interrupt")).rejects.toThrow(modelFailure.message);
      original = (await run("scan")).toJSON();
      options.knowledgeBaseSnapshot = await snapshot();
    }
    const result = await run("reload");
    expect(resolveProgram).toHaveBeenCalledTimes(1);
    expect(result.requestedCyberAccessProgram).toBe(program);
    expect(result.threatModelPath).toBeNull();
    const scanId = registrations.at(-1)!;
    expect(result.manifest.scan.id).toBe(scanId);
    if (original) expect(result.toJSON()).toEqual(original);
    expect(result.ownerSuggestionsPath).toBe(
      lostReceipt ? undefined : ownerPath,
    );
    expect(result.ownerSuggestionsError).toBe(
      lostReceipt ? ownerError : undefined,
    );
    expect(owner).toHaveBeenCalledTimes(1);
    expect(await saved()).toMatchObject({
      scanId,
      stages: { scan: { status: "completed" } },
    });

    const { events } = await readOperationTelemetry(
      environment.CODEX_SECURITY_STATE_DIR,
    );
    const started = events.filter((e) => e.type === "attempt_started");
    const finished = events.filter((e) => e.type === "attempt_finished");
    expect(
      finished.map(({ operationId, attemptId }) => [operationId, attemptId]),
    ).toEqual(
      started.map(({ operationId, attemptId }) => [operationId, attemptId]),
    );
    const fresh = finished.filter((event) => event.reusedResult === false);
    expect(fresh.map((event) => event.outcome).sort()).toEqual(
      lostReceipt ? ["failed"] : ["completed", "failed"],
    );
    const reused = finished.find((event) => event.reusedResult);
    expect(reused).toMatchObject({ outcome: "completed", findingCount: 1 });
    expect(reused?.measurement).toBeUndefined();
    if (lostReceipt)
      expect(reused?.operationId).toBe(telemetryContext.operationId);
    expect(new Set(started.map((event) => event.operationId)).size).toBe(1);
    const attempts = lostReceipt ? 2 : 3;
    expect(summarizeOperationTelemetry(events)).toMatchObject({
      operations: 1,
      // A cached reload cannot turn the failed receipt write into a fresh success.
      successfulOperations: lostReceipt ? 0 : 1,
      attempts,
      reusedAttempts: 1,
    });
    // A workflow retry starts fresh work. Only native resume is cumulative.
    expect(new Set(started.map((event) => event.usageScopeId)).size).toBe(
      attempts,
    );

    if (!lostReceipt) {
      await expect(run("reload", { mode: "deep" })).rejects.toThrow(
        "already bound to a different",
      );
      await writeFile(document, "Changed synthetic project guidance.");
    }
    await expect(
      run("reload", { knowledgeBaseSnapshot: await snapshot() }),
    ).rejects.toThrow("Use another --workflow-id.");
    if (!lostReceipt) {
      await writeFile(
        join(repository, "changed.ts"),
        "changed after completion",
      );
      await expect(run("reload")).rejects.toThrow(
        /contents changed since the scan.*new workflow ID/s,
      );
      await rm(join(repository, "changed.ts"));
      // Restoring the tree does not clear drift recorded during the scan.
      using database = new Database(
        join(environment.CODEX_SECURITY_STATE_DIR, "workbench.sqlite3"),
      );
      database.run("UPDATE scans SET completion_warnings_json=? WHERE id=?", [
        JSON.stringify([
          "Directory contents changed while the scan was running; results were saved for the original snapshot.",
        ]),
        scanId,
      ]);
      await expect(run("reload")).rejects.toThrow(
        /changed while the scan was running.*new workflow ID/s,
      );
    }
    expect(modelCalls).toBe(lostReceipt ? 1 : 2);
    expect(new Set(registrations).size).toBe(modelCalls);
  },
);

test("only uses an exact legacy workflow binding and protects inputs before tool discovery", async () => {
  const root = await temporaryDirectory();
  const repository = join(root, "repository");
  const knowledge = join(root, "knowledge");
  const outputDir = join(root, "output");
  await mkdir(repository);
  await mkdir(knowledge);
  const config = { pythonPath: "legacy" };
  const options = {
    target: "repository",
    mode: "standard",
    outputDir,
    knowledgeBasePaths: [knowledge],
  } as const;
  const previous = workflowDigest({ config, options });
  const stop = new Error("Stop after binding");
  for (const pythonPath of ["legacy", "other"]) {
    await using client = new TestClient(
      { pythonPath },
      {
        environment: { CODEX_SECURITY_STATE_DIR: join(root, "state") },
        runWorkbench: async ({ protectedRoot }, _, input) => {
          expect(protectedRoot).toEqual(
            expect.arrayContaining([repository, knowledge, outputDir]),
          );
          const request = JSON.parse(input!);
          if (request.action === "get")
            return {
              workflow: {
                id: "legacy",
                scanRequestDigest: previous,
                stages: {
                  scan: { status: "pending" },
                  publish: { status: "pending" },
                  dedupe: { status: "pending" },
                },
              } satisfies WorkflowState,
            };
          expect(request.binding.scanRequestDigest).toBe(
            pythonPath === "legacy"
              ? previous
              : workflowDigest({ config: {}, options }),
          );
          throw stop;
        },
      },
    );
    await expect(
      client.run(repository, {
        workflowId: "legacy",
        telemetryContext: { operationId: "new-retry" },
        outputDir,
        knowledgeBasePaths: [knowledge],
      }),
    ).rejects.toBe(stop);
  }
});

async function registeredWorkflow(
  execute: typeof runWorkbench,
  options?: {
    excludePaths?: string[];
    linked?: boolean;
    differentDirectory?: boolean;
  },
) {
  const root = await temporaryDirectory();
  const repository = join(root, "repository");
  await mkdir(repository);
  if (options?.linked)
    await symlink(repository, join(repository, "self"), "junction");
  const scanDir = join(root, "scan");
  const localDir = options?.differentDirectory ? join(root, "local") : scanDir;
  await mkdir(localDir, { mode: 0o700 });
  const environment = {
    PATH: process.env["PATH"],
    SystemRoot: process.env["SystemRoot"],
    CODEX_SECURITY_STATE_DIR: join(root, "state"),
  };
  const workbench = (args: readonly string[]) =>
    execute({ pluginRoot: PLUGIN_ROOT, environment }, args);
  const registration = await workbench(
    scanRegistrationArguments(
      repository,
      localDir,
      "standard",
      options?.linked ? ["."] : [],
      options?.excludePaths,
    ),
  );
  const scanId = registration["scanId"] as string;

  const workflow = new FindingWorkflow("workflow", environment, execute);
  await workflow.bind({ repositoryPath: repository, scanId, scanDir });
  await workflow.begin("scan");
  return {
    root,
    repository,
    scanDir,
    scanId,
    environment,
    workflow,
    workbench,
  };
}

test("workflow retry and replay reject a repository spelling that drops projected exclusions", async () => {
  const excludePaths = ["self/private"];
  const registered = [...excludePaths, "private"];
  const { root, repository, scanId, environment, workflow, workbench } =
    await registeredWorkflow(runWorkbench, {
      excludePaths: registered,
      linked: true,
    });
  const self = join(repository, "self");
  const options = { workflowId: workflow.id, target: [self], excludePaths };
  await using client = TestClient.withDependencies({
    environment,
    runWorkbench,
  });
  await expect(client.run(self, options)).rejects.toThrow("new workflow ID");
  await writeScanDraft(root, scanId);
  await workbench(["complete-scan", "--scan-id", scanId]);
  expect(
    (await client.run(repository, options)).manifest.scan.scope.excludePaths,
  ).toEqual(registered);
  await expect(client.run(self, options)).rejects.toThrow("new workflow ID");
});

test("a repository workflow cannot drop a previously registered case alias", async () => {
  const { repository, environment, workflow } = await registeredWorkflow(
    runWorkbench,
    {
      excludePaths: ["generated", "Generated"],
    },
  );
  await using client = TestClient.withDependencies({
    environment,
    runWorkbench,
  });
  await expect(
    client.run(repository, {
      workflowId: workflow.id,
      excludePaths: ["generated"],
    }),
  ).rejects.toThrow("new workflow ID");
});

test("reuses the stored workflow digest for prepared documents and relative output", async () => {
  const { root, repository, scanDir, workflow } =
    await registeredWorkflow(workbenchInProcess);
  const source = join(root, "guidance.md");
  await writeFile(source, "Review authentication.");
  const snapshot = await readKnowledgeBaseSnapshot([source]);
  const digest = workflowDigest({
    config: {},
    options: {
      mode: "standard",
      target: "repository",
      outputDir: scanDir,
      knowledgeBaseSnapshot: { documents: snapshot.documents },
    },
  });
  await workflow.bind({ scanRequestDigest: digest });
  const state = await workflow.bindScan(
    repository,
    {},
    {
      outputDir: relative(process.cwd(), scanDir),
      telemetryContext: { operationId: "new-retry" },
      knowledgeBasePaths: [source],
      knowledgeBaseSnapshot: snapshot,
    },
  );
  expect(state.scanRequestDigest).toBe(digest);
});

test("lost artifact binding cannot admit a re-sealed scan with fewer findings", async () => {
  const {
    root,
    repository,
    scanDir,
    scanId,
    environment,
    workflow,
    workbench,
  } = await registeredWorkflow(runWorkbench);
  const manifest = await writeScanDraft(root, scanId);
  await workbench(["complete-scan", "--scan-id", scanId]);
  expect((await workflow.get())?.artifactDigest).toBeUndefined();

  const findings = join(scanDir, "findings.json");
  const original = await readFile(findings);
  const seal = await readFile(manifest);
  await writeJson(findings, {
    ...JSON.parse(original.toString()),
    findings: [],
  });
  await reseal(scanDir);
  await using client = TestClient.withDependencies({
    environment,
    runWorkbench: async (options, args, input) => {
      if (args[0] === "finding-workflow")
        expect(options.protectedRoot).toContain(join(root, "state", "scans"));
      if (args[0] === "get-scan")
        expect(options.protectedRoot).toContain(scanDir);
      return runWorkbench(options, args, input);
    },
  });
  const retry = () => client.run(repository, { workflowId: workflow.id });
  await expect(retry()).rejects.toThrow("manifest changed");
  expect((await workflow.get())?.artifactDigest).toBeUndefined();
  await writeFile(findings, original);
  await writeFile(manifest, seal);
  expect((await retry()).findings.findings).toHaveLength(1);
});

const historicalRange = { min: 0.001, max: 0.002, context: "unknown" } as const;
const historicalCost = {
  model: "retired-test-model",
  inputTokens: 10,
  cachedInputTokens: 2,
  cacheWriteInputTokens: 0,
  outputTokens: 3,
  estimatedUsd: 0.001,
};
const historicalPricing = {
  source: "https://example.test/pricing",
  asOf: "2026-01-01",
  serviceTier: "standard",
  context: "short",
  usdPerMillionTokens: { input: 4, cacheRead: 0.4, cacheWrite: 5, output: 20 },
} as const;
const fullCost = {
  ...historicalCost,
  cacheWriteInputTokensReported: false,
  estimatedUsdRange: historicalRange,
  pricing: {
    ...historicalPricing,
    longContextUsdPerMillionTokens: {
      input: 8,
      cacheRead: 0.8,
      cacheWrite: 10,
      output: 30,
    },
  },
};
const openRangeCost = {
  ...historicalCost,
  estimatedUsdRange: { ...historicalRange, max: null },
  pricing: historicalPricing,
};
const measuredUsage = {
  source: "codex_runtime",
  coverage: "complete",
  threadCount: 1,
  inputTokens: 10,
  cachedInputTokens: 2,
  cacheWriteInputTokens: 0,
  outputTokens: 3,
  reasoningOutputTokens: 0,
  totalTokens: 13,
};
const fallbackModel = "gpt-5.6-sol";
const turnUsage = {
  input_tokens: 10,
  cached_input_tokens: 2,
  output_tokens: 3,
};
test.each([
  ["completed receipt", fullCost, fullCost],
  [
    "unknown upper bound",
    {
      ...openRangeCost,
      pricing: { ...historicalPricing, longContextUsdPerMillionTokens: {} },
    },
    openRangeCost,
  ],
  [
    "lost receipt",
    { ...historicalCost, estimatedUsdRange: null },
    historicalCost,
  ],
  [
    "malformed optional fields",
    {
      ...historicalCost,
      estimatedUsdRange: { min: 0.001, context: "unknown" },
      pricing: {},
      cacheWriteInputTokensReported: "false",
    },
    historicalCost,
  ],
  [
    "partial worker usage",
    {
      usage: { ...measuredUsage, coverage: "partial", missingThreadCount: 1 },
      cost: fullCost,
    },
    null,
  ],
  [
    "earlier cost estimate",
    {
      usage: {
        ...measuredUsage,
        inputTokens: 23,
        warnings: ["cost_estimate_covers_earlier_usage"],
        totalTokens: 26,
      },
      cost: fullCost,
    },
    null,
  ],
  [
    "complete measured usage",
    { usage: measuredUsage, cost: fullCost },
    fullCost,
  ],
  ["different scan directory", fullCost, null],
  [
    "unreadable cost",
    "{",
    expect.objectContaining({ model: fallbackModel, estimatedUsd: 0.000131 }),
  ],
] as const)(
  "replays historical cost only for the bound scan: %s",
  async (scenario, saved, expected) => {
    const { root, repository, scanDir, scanId, environment, workflow } =
      await registeredWorkflow(workbenchInProcess, {
        differentDirectory: scenario === "different scan directory",
      });
    await copyCompletedScan(root);
    await writePublicationFindings(scanDir, scanId, 1);
    const storedCost =
      scenario === "lost receipt"
        ? {
            usage: {
              coverage: "unavailable",
              source: "codex_rollout",
              threadCount: 0,
            },
            cost: saved,
          }
        : saved;
    using database = new Database(
      join(environment.CODEX_SECURITY_STATE_DIR, "workbench.sqlite3"),
    );
    database.run("UPDATE scans SET status='complete', cost_json=? WHERE id=?", [
      typeof storedCost === "string" ? storedCost : JSON.stringify(storedCost),
      scanId,
    ]);
    if (scenario !== "lost receipt") {
      await workflow.complete("scan", {
        threadId: "thread-1",
        turnResult: {
          status: "completed",
          model:
            scenario === "unreadable cost" ||
            (typeof saved === "object" && "usage" in saved)
              ? fallbackModel
              : historicalCost.model,
          usage: turnUsage,
        },
      });
    }
    await using client = TestClient.withDependencies({
      environment,
      runWorkbench: async (options, args, input) => {
        if (args[0] === "get-scan") expect(scenario).toBe("lost receipt");
        return workbenchInProcess(options, args, input);
      },
    });
    const onLifecycle = mock<NonNullable<ScanOptions["onLifecycle"]>>();
    const options = { workflowId: workflow.id, onLifecycle };
    const result = await client.run(repository, options);
    expect(result.cost).toEqual(expected);
    expect(result.toJSON()["cost"]).toEqual(expected);
    if (scenario === "lost receipt") {
      expect(onLifecycle).toHaveBeenCalledWith(
        expect.objectContaining({ scanId, status: "completed" }),
      );
      const replay = await client.run(repository, options);
      expect(replay.toJSON()["cost"]).toEqual(expected);
    }
    expect(onLifecycle).toHaveBeenCalledTimes(
      scenario === "lost receipt" ? 1 : 0,
    );
  },
);

test.each(["failed", "canceled", "running"] as const)(
  "workflow recovery observes the previous %s scan before retry",
  async (status) => {
    const { repository, scanId, environment, workflow, workbench } =
      await registeredWorkflow(workbenchInProcess);
    if (status === "failed")
      await workbench([
        "fail-scan",
        "--scan-id",
        scanId,
        "--message",
        "Synthetic failure",
      ]);
    if (status === "canceled")
      await workbench(["cancel-scan", "--scan-id", scanId]);
    const onLifecycle = mock<NonNullable<ScanOptions["onLifecycle"]>>();
    await using client = TestClient.withDependencies({
      environment,
      runWorkbench: async (options, args, input) => {
        if (
          args[0] === "finding-workflow" &&
          JSON.parse(input!).action === "begin"
        ) {
          expect(
            onLifecycle.mock.calls.map(([snapshot]) => [
              snapshot.scanId,
              snapshot.status,
            ]),
          ).toEqual(status === "running" ? [] : [[scanId, status]]);
          throw new Error("Synthetic stop before retry");
        }
        return workbenchInProcess(options, args, input);
      },
    });
    await expect(
      client.run(repository, { workflowId: workflow.id, onLifecycle }),
    ).rejects.toThrow("Synthetic stop before retry");
  },
);

test("a deep workflow ignores ambient and shipped default changes when checking the requested settings", async () => {
  const root = await temporaryDirectory();
  const repository = join(root, "repository");
  const codexHome = join(root, "codex-home");
  const source = join(codexHome, "codex-security", "config.toml");
  await mkdir(repository);
  await mkdir(dirname(source), { recursive: true });
  await writeFile(source, "[deep_scan]\nsubagents = 1\n");
  const environment = {
    PATH: process.env["PATH"],
    SystemRoot: process.env["SystemRoot"],
    CODEX_HOME: codexHome,
    CODEX_SECURITY_STATE_DIR: join(root, "state"),
  };
  const client = TestClient.withDependencies({
    environment,
    runWorkbench: async (options, args, input) => {
      if (
        args[0] === "finding-workflow" &&
        JSON.parse(input!).action === "begin"
      ) {
        throw new Error("Synthetic stop before scan");
      }
      return workbenchInProcess(options, args, input);
    },
  });
  const defaults = DEFAULT_DEEP_SCAN_SETTINGS as { workers: number };
  const originalWorkers = defaults.workers;
  const request = { workflowId: "deep-resume", mode: "deep" } as const;
  try {
    await expect(client.run(repository, request)).rejects.toThrow(
      "Synthetic stop before scan",
    );
    await writeFile(source, "[deep_scan]\nsubagents = 2\n");
    defaults.workers = originalWorkers + 1;
    await expect(client.run(repository, request)).rejects.toThrow(
      "Synthetic stop before scan",
    );
    await expect(
      client.run(repository, { ...request, workers: 2 }),
    ).rejects.toThrow("already bound to a different");
  } finally {
    defaults.workers = originalWorkers;
    await client.close();
  }
});
