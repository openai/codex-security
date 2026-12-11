import { OperationTelemetry } from "../../src/operation-telemetry.js";
import { mkdir } from "node:fs/promises";
import * as fsPromises from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import type { ThreadEvent } from "@openai/codex-sdk";
import { captureCodexTurn } from "./codex.js";
import { afterEach, beforeEach, mock, spyOn } from "bun:test";
import type { JsonObject } from "../../src/config.js";
import { resolvePluginPython, runWorkbench } from "../../src/runtime.js";

import { PLUGIN_ROOT } from "../plugin-root.js";
import { TestClient } from "./api-client.js";
import { completedMessage } from "./usage-rollout.js";
import { preparedRuntime, completedTurn } from "./api-events.js";
import { createApiTestFixtures } from "./temporary-directories.js";
import { FindingWorkflow } from "../../src/finding-workflow.js";

export function createValidationFixtures() {
  const { cleanup, temporaryDirectory } = createApiTestFixtures();

  async function repositoryDirectories() {
    const root = await temporaryDirectory();
    const repository = join(root, "repository");
    await mkdir(repository);
    return { root, repository };
  }

  async function runtimeDirectories() {
    const { root, repository } = await repositoryDirectories();
    const codexHome = join(root, "codex-home");
    await mkdir(codexHome);
    return { root, repository, codexHome };
  }

  function runtimePreparer(
    codexHome: string,
    overrides: () => Partial<ReturnType<typeof preparedRuntime>>,
  ) {
    return async () => ({
      ...preparedRuntime(codexHome),
      ...overrides(),
    });
  }
  const actualLstat = fsPromises.lstat;
  let systemConfig: string | undefined;
  let guidanceLookup: ReturnType<typeof spyOn<typeof fsPromises, "lstat">>;
  beforeEach(async () => {
    systemConfig = undefined;
    const ambientGuidance = new Set([
      process.platform === "win32"
        ? join("C:\\ProgramData", "OpenAI", "Codex", "config.toml")
        : "/etc/codex/config.toml",
    ]);
    guidanceLookup = spyOn(fsPromises, "lstat").mockImplementation((async (
      ...args: Parameters<typeof actualLstat>
    ) => {
      if (systemConfig && args[0] === "/etc/codex/config.toml")
        return await actualLstat(systemConfig, args[1]);
      if (typeof args[0] === "string" && ambientGuidance.has(args[0]))
        throw Object.assign(new Error("Synthetic absent native guidance"), {
          code: "ENOENT",
        });
      return await actualLstat(...args);
    }) as typeof actualLstat);
    // Guidance below the temporary directory belongs to the fixtures and stays visible.
    let directory = await fsPromises.realpath(tmpdir());
    for (;;) {
      for (const name of [
        ".codex/config.toml",
        "AGENTS.override.md",
        "AGENTS.md",
        "REVIEW.md",
      ])
        ambientGuidance.add(join(directory, name));
      const parent = dirname(directory);
      if (parent === directory) break;
      directory = parent;
    }
  });
  afterEach(async () => {
    guidanceLookup.mockRestore();
    await cleanup();
  });

  const assessment = {
    disposition: "reportable",
    report: "Static trace reaches the SQL sink; runtime proof is still needed.",
  } as const;

  async function* validationEvents(
    response = JSON.stringify(assessment),
    complete = true,
  ): AsyncGenerator<ThreadEvent> {
    yield { type: "thread.started", thread_id: "validation-thread" };
    yield completedMessage("result", response);
    if (complete) yield completedTurn({ input_tokens: 10, output_tokens: 3 });
  }

  let fixturePython: Promise<string> | undefined;

  async function validationClient(
    events: (signal: AbortSignal) => AsyncGenerator<ThreadEvent> = () =>
      validationEvents(),
    pluginRoot = PLUGIN_ROOT,
    pythonPath = "/managed/python",
    fixtureRoot?: string,
    environmentOverrides: Record<string, string> = {},
    model = "test-model",
  ) {
    const root = fixtureRoot ?? (await temporaryDirectory());
    const repository = join(root, "repository");
    const codexHome = await temporaryDirectory();
    let telemetryEnabled = false;
    const stateDirectory =
      environmentOverrides["CODEX_SECURITY_STATE_DIR"] ?? join(root, "state");
    await mkdir(repository, { recursive: true });
    const { captured, createCodex } = captureCodexTurn(events);
    const workbench = mock(
      async (
        _options: Parameters<typeof runWorkbench>[0],
        _args: readonly string[],
        _input?: string,
      ): Promise<JsonObject> => ({
        scan: { targetPath: repository },
      }),
    );
    const environment = {
      ...Object.fromEntries(
        ["PATH", "SystemRoot", "TEMP", "TMP"].flatMap((name) =>
          process.env[name] === undefined ? [] : [[name, process.env[name]!]],
        ),
      ),
      CODEX_SECURITY_STATE_DIR: stateDirectory,
      OPENAI_API_KEY: "synthetic-validation-key",
      ...environmentOverrides,
    };
    const runtime = preparedRuntime(codexHome);
    runtime.plugin.pluginRoot = pluginRoot;
    runtime.environment = environment;
    const client = new TestClient(
      {
        pluginPath: pluginRoot === PLUGIN_ROOT ? undefined : pluginRoot,
        pythonPath,
        codexOverrides: {
          model,
          model_reasoning_effort: "high",
          approval_policy: "never",
          analytics: { enabled: false },
        },
      },
      {
        environment,
        createOperationTelemetry: (options) =>
          telemetryEnabled ? new OperationTelemetry(options) : null,
        prepareRuntime: async () => runtime,
        resolvePluginPython: async ({ configuredPath } = {}) => configuredPath!,
        runWorkbench: workbench,
        createCodex,
      },
    );
    const options = {
      repositoryPath: repository,
      finding: "Candidate finding",
      outputDir: join(root, "validation"),
    };
    return {
      client,
      runtime,
      options,
      stateDirectory,
      captured,
      workbench,
      root,
      codexHome,
      enableTelemetry() {
        telemetryEnabled = true;
      },
    };
  }

  async function persistedValidationClient(
    events?: Parameters<typeof validationClient>[0],
    pluginRoot = PLUGIN_ROOT,
    fixtureRoot?: string,
    environmentOverrides?: Record<string, string>,
  ) {
    const python = await (fixturePython ??= resolvePluginPython());
    const model = mock(events ?? (() => validationEvents()));
    const fixture = await validationClient(
      model,
      pluginRoot,
      python,
      fixtureRoot,
      environmentOverrides,
    );
    fixture.workbench.mockImplementation(runWorkbench);
    async function workflowRequest(
      environment: NodeJS.ProcessEnv = {
        CODEX_SECURITY_STATE_DIR: fixture.stateDirectory,
      },
    ) {
      const workflowId = "validation-workflow";
      const workflow = new FindingWorkflow(
        workflowId,
        environment,
        runWorkbench,
        python,
        {
          workbenchOptions: { python, pluginRoot: PLUGIN_ROOT, environment },
        },
      );
      await workflow.bind({ repositoryPath: fixture.options.repositoryPath });
      const { repositoryPath, finding } = fixture.options;
      return { repositoryPath, finding, workflowId };
    }
    return { ...fixture, python, model, workflowRequest };
  }

  return {
    setSystemConfig(path: string) {
      systemConfig = path;
    },
    assessment,
    validationEvents,
    validationClient,
    persistedValidationClient,
    temporaryDirectory,
    repositoryDirectories,
    runtimeDirectories,
    runtimePreparer,
  };
}
