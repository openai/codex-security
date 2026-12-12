import { git, initGitFixture } from "./git-fixture.js";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { Database } from "bun:sqlite";
import { afterEach, expect, mock, spyOn, test } from "bun:test";
import { CodexSecurity, DiffTarget, type ScanOptions } from "../src/index.js";
import {
  OperationTelemetry,
  readOperationTelemetry,
  summarizeOperationTelemetry,
} from "../src/operation-telemetry.js";
import { runWorkbench } from "../src/runtime.js";
import * as runtime from "../src/runtime.js";
import * as ownerArtifacts from "../src/scan-owner-suggestions.js";
import { copyCompletedScan } from "./plugin-root.js";
import { TestClient } from "./support/api-client.js";
import { BUNDLED_PLUGIN_VERSION } from "../src/version.js";
import { readJson, writeJson } from "./support/json.js";
import {
  codexFactory,
  completedEvents,
  preparedRuntime,
} from "./support/api-events.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { reseal, writePublicationFindings } from "./support/sealed-scan.js";
import {
  scanRegistrationArguments,
  workbenchCommand,
} from "./support/workbench-command.js";
import { FindingWorkflow } from "../src/finding-workflow.js";
import { readKnowledgeBaseSnapshot } from "../src/knowledge-base.js";
import { DEFAULT_DEEP_SCAN_SETTINGS } from "../src/deep-scan-defaults.js";

const { cleanup, temporaryDirectory } = createApiTestFixtures();
afterEach(cleanup);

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
    const config = lostReceipt
      ? { pythonPath: await runtime.resolvePluginPython({ environment }) }
      : {};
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
    using owner = spyOn(
      ownerArtifacts,
      "writeScanOwnerSuggestions",
    ).mockImplementation(async () => {
      if (lostReceipt) throw new Error(ownerError);
      return ownerPath;
    });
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
      await using client = new TestClient(config, {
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
          await copyCompletedScan(root);
          const path = join(scanDir, "scan-manifest.json");
          const { scan } = await readJson<{
            scan: { scope: unknown; coverageRef: string };
          }>(path);
          await writeJson(path, {
            scan: { scope: scan.scope, coverageRef: scan.coverageRef },
          });
          return { events: completedEvents() };
        }, "thread-1"),
      });
      return await client.run(repository, {
        ...options,
        scanPromptFile: promptFile,
        ...overrides,
      });
    }

    let original;
    if (lostReceipt) {
      await expect(run("scan")).rejects.toBe(lostReply);
      const interrupted = await new FindingWorkflow(
        workflowId,
        environment,
      ).get();
      expect(interrupted?.artifactDigest).toBeUndefined();
    } else {
      await expect(run("interrupt")).rejects.toThrow(modelFailure.message);
      original = (await run("scan")).toJSON();
      options.knowledgeBaseSnapshot = await snapshot();
    }
    using python = spyOn(runtime, "resolvePluginPython");
    const result = await run("reload");
    expect(resolveProgram).toHaveBeenCalledTimes(1);
    expect(result.requestedCyberAccessProgram).toBe(program);
    expect(result.threatModelPath).toBeNull();
    const lookup = expect.objectContaining({ protectedRoot: repository });
    if (config.pythonPath) expect(python).toHaveBeenCalledWith(lookup);
    else expect(python).not.toHaveBeenCalledWith(lookup);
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
    expect(
      await new FindingWorkflow(workflowId, environment).get(),
    ).toMatchObject({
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
    expect(summarizeOperationTelemetry(events).reusedAttempts).toBe(1);

    if (!lostReceipt) {
      await writeFile(ownerPath, "synthetic owner report");
      await using replacement = TestClient.withDependencies({
        environment,
        runWorkbench,
      });
      await replacement.run(repository, {
        mock: true,
        outputDir: scanDir,
        archiveExisting: true,
      });
      const archived = await run("reload");
      expect(archived.scanDir).not.toBe(scanDir);
      const state = await new FindingWorkflow(workflowId, environment).get();
      expect(state?.stages.scan.result).toMatchObject({
        ownerSuggestionsPath: archived.ownerSuggestionsPath,
      });
      expect(await readFile(archived.ownerSuggestionsPath!, "utf8")).toBe(
        "synthetic owner report",
      );
      await expect(run("reload", { mode: "deep" })).rejects.toThrow(
        "already bound to a different",
      );
      await writeFile(document, "Changed synthetic project guidance.");
    }
    await expect(
      run("reload", { knowledgeBaseSnapshot: await snapshot() }),
    ).rejects.toThrow("Use another --workflow-id.");
    expect(modelCalls).toBe(lostReceipt ? 1 : 2);
    expect(new Set(registrations).size).toBe(modelCalls);
    await writeFile(join(repository, "changed.ts"), "changed after completion");
    await expect(run("reload")).rejects.toThrow("new workflow ID");
    await rm(join(repository, "changed.ts"));
    // A checkout restored after a drift failure still cannot vouch for the
    // source used while the original run was in progress.
    using database = new Database(
      join(environment.CODEX_SECURITY_STATE_DIR, "workbench.sqlite3"),
    );
    database.run("UPDATE scans SET completion_warnings_json=? WHERE id=?", [
      JSON.stringify([
        "Directory contents changed while the scan was running; results were saved for the original snapshot.",
      ]),
      scanId,
    ]);
    await expect(run("reload")).rejects.toThrow("new workflow ID");
  },
);

async function registeredWorkflow(differentDirectory = false) {
  const root = await temporaryDirectory();
  const repository = join(root, "repository");
  await mkdir(repository);
  const scanDir = join(root, "scan");
  const localDir = differentDirectory ? join(root, "local") : scanDir;
  await mkdir(localDir, { mode: 0o700 });
  const environment = {
    PATH: process.env["PATH"],
    SystemRoot: process.env["SystemRoot"],
    CODEX_SECURITY_STATE_DIR: join(root, "state"),
  };
  const workbench = workbenchCommand(
    await runtime.resolvePluginPython({ environment }),
    () => environment,
  );
  const registration = await workbench(
    scanRegistrationArguments(repository, localDir),
  );
  const scanId = registration["scanId"] as string;

  const workflow = new FindingWorkflow("workflow", environment);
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

test("lost artifact binding cannot admit a re-sealed scan with fewer findings", async () => {
  const {
    root,
    repository,
    scanDir,
    scanId,
    environment,
    workflow,
    workbench,
  } = await registeredWorkflow();
  await copyCompletedScan(root);
  const manifest = join(scanDir, "scan-manifest.json");
  const { scan } = await readJson<{
    scan: { scope: unknown; coverageRef: string };
  }>(manifest);
  await writeJson(manifest, {
    scan: { scope: scan.scope, coverageRef: scan.coverageRef },
  });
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
    runWorkbench,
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
      await registeredWorkflow(scenario === "different scan directory");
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
    const client = TestClient.withDependencies({
      environment,
      runWorkbench: async (options, args, input) => {
        if (args[0] === "get-scan") expect(scenario).toBe("lost receipt");
        return runWorkbench(options, args, input);
      },
    });
    try {
      const onLifecycle = mock<NonNullable<ScanOptions["onLifecycle"]>>();
      const options = { workflowId: workflow.id, onLifecycle };
      const result = await client.run(repository, options);
      expect(result.cost).toEqual(expected);
      expect(result.toJSON()["cost"]).toEqual(expected);
      if (scenario === "lost receipt") {
        expect(onLifecycle).toHaveBeenCalledWith(
          expect.objectContaining({ scanId, status: "completed" }),
        );
        await client.run(repository, options);
      }
      expect(onLifecycle).toHaveBeenCalledTimes(
        scenario === "lost receipt" ? 1 : 0,
      );
    } finally {
      await client.close();
    }
  },
);

test.each(["failed", "canceled", "running"] as const)(
  "workflow recovery observes the previous %s scan before retry",
  async (status) => {
    const { repository, scanId, environment, workflow, workbench } =
      await registeredWorkflow();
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
    const client = TestClient.withDependencies({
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
        return runWorkbench(options, args, input);
      },
    });
    try {
      await expect(
        client.run(repository, { workflowId: workflow.id, onLifecycle }),
      ).rejects.toThrow("Synthetic stop before retry");
    } finally {
      await client.close();
    }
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
      return runWorkbench(options, args, input);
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

test("a scan owns its workflow through dispatch and CLI output through follow-up", async () => {
  const root = await temporaryDirectory();
  const repository = join(root, "repo");
  await mkdir(repository);
  const environment = {
    PATH: process.env["PATH"],
    SystemRoot: process.env["SystemRoot"],
    CODEX_HOME: join(root, "codex"),
    CODEX_SECURITY_STATE_DIR: join(root, "state"),
  };
  const options = { mock: true, workflowId: "one-scan" };
  await using rival = TestClient.withDependencies({
    environment,
    runWorkbench,
  });
  let attempted = false;
  await using first = new CodexSecurity(
    {},
    {
      environment,
      createCodex: () => {
        throw new Error("Unexpected worker");
      },
      runWorkbench: async (context, args, input) => {
        if (args[0] === "register-cli-scan") {
          attempted = true;
          await expect(rival.run(repository, options)).rejects.toThrow(
            "already running",
          );
        }
        return runWorkbench(context, args, input);
      },
    },
    { surface: "cli" },
  );
  const saved = await first.run(repository, options);
  expect(attempted).toBe(true);
  await expect(
    rival.run(repository, {
      mock: true,
      outputDir: saved.scanDir,
      archiveExisting: true,
    }),
  ).rejects.toThrow("already running");
  await first.close();
  expect((await rival.run(repository, options)).manifest.scan.id).toBe(
    saved.manifest.scan.id,
  );
  await writeFile(join(repository, "changed"), "changed");
  await expect(rival.run(repository, options)).rejects.toThrow(
    "contents changed",
  );
});

test("workflow replay checks resolved diff revisions and current knowledge documents", async () => {
  const root = await temporaryDirectory();
  const repository = join(root, "repo");
  await mkdir(repository);
  initGitFixture(repository, { file: "first" });
  git(repository, "branch", "base");
  await writeFile(join(repository, "file"), "second");
  git(repository, "commit", "-qam", "second");
  const document = join(root, "guide.md");
  await writeFile(document, "guidance");
  const environment = {
    PATH: process.env["PATH"],
    SystemRoot: process.env["SystemRoot"],
    CODEX_HOME: join(root, "codex"),
    CODEX_SECURITY_STATE_DIR: join(root, "state"),
  };
  await using client = TestClient.withDependencies({
    environment,
    runWorkbench,
  });
  const request = {
    mock: true,
    workflowId: "diff",
    target: DiffTarget.refs({ base: "base" }),
    knowledgeBasePaths: [document],
  };
  const saved = await client.run(repository, request);
  expect((await client.run(repository, request)).manifest.scan.id).toBe(
    saved.manifest.scan.id,
  );
  await writeFile(document, "changed");
  await expect(client.run(repository, request)).rejects.toThrow(
    "knowledge base changed",
  );
  await writeFile(document, "guidance");
  git(repository, "branch", "-f", "base", "HEAD");
  await expect(client.run(repository, request)).rejects.toThrow(
    "diff revisions changed",
  );
});
