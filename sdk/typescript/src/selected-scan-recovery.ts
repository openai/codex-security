import { mkdtemp, realpath } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, relative, resolve, sep } from "node:path";
import type { ScanOptions } from "./api.js";
import type { CodexSecurityConfig, JsonObject } from "./config.js";
import {
  DEFAULT_CODEX_CONFIG,
  scanModelConfiguration,
  scanPricingContext,
} from "./config.js";
import type { ScanExpectation } from "./contract.js";
import { ScanCostTracker, type ScanCost } from "./cost.js";
import { measuredScanCost } from "./scan-measurement.js";
import { resumeSelectedDeepScan } from "./deep-scan-finalization.js";
import {
  CodexSecurityError,
  ScanCostLimitExceededError,
  errorMessage,
} from "./errors.js";
import { isRecord } from "./record.js";
import {
  expandHome,
  cleanupSdkDirectory,
  canonicalConfigPath,
  codexSecurityCredentialHome,
  codexSecurityStateDirectory,
  pluginMetadata,
  requireOutputOutsideRepository,
  resolvePluginPath,
  resolvePluginPython,
  runWorkbench,
  validateOutputDir,
  type ProcessEnvironment,
  type WorkbenchCommandOptions,
} from "./runtime.js";
import { type ScanExecutionAttribution } from "./scan-sessions.js";
import {
  DiffTarget,
  enclosingGitWorktreeRoot,
  normalizeExcludedPaths,
  resolveRepositoryPath,
  type NormalizedTarget,
} from "./targets.js";
import type { TurnResultMetadata } from "./result.js";

export async function deepWorkerReceipts(
  stateDirectory: string,
  scanId: string,
) {
  const home = await canonicalConfigPath(join(stateDirectory, "codex-home"));
  return { directory: join(home, "worker-usage", scanId), scanId };
}

/** A lost reply can follow a durable seal. Validate it with ordinary completion,
 * even when the original request was a one-time budget stop. */
export async function completeScan(
  workbench: typeof runWorkbench,
  command: WorkbenchCommandOptions,
  scanId: string,
  cost: Readonly<ScanCost> | ReturnType<typeof measuredScanCost>,
  budget?: { message: string; lowerBound?: Readonly<ScanCost> },
): Promise<JsonObject> {
  const normal = [
    "complete-scan",
    "--scan-id",
    scanId,
    ...(cost === null ? [] : ["--cost-json", JSON.stringify(cost)]),
  ];
  const args =
    budget === undefined
      ? normal
      : [
          "complete-budget-exhausted-scan",
          "--scan-id",
          scanId,
          "--cost-json",
          JSON.stringify(
            budget.lowerBound ? { lowerBound: budget.lowerBound } : cost,
          ),
          `--message=${budget.message}`,
        ];
  try {
    return await workbench(command, args);
  } catch (error) {
    const saved = await workbench(command, [
      "get-scan",
      "--scan-id",
      scanId,
    ]).catch(() => null);
    const scan = saved?.["scan"];
    const progress = isRecord(scan) ? scan["progress"] : undefined;
    if (!isRecord(progress) || progress["status"] !== "complete") throw error;
    return workbench(command, normal);
  }
}

/** Recover publication only when a saved selection outlived its startup inputs. */
export async function recoverSelectedScanStartup<T>(input: {
  repository: string;
  normalizedTarget?: NormalizedTarget;
  options: ScanOptions;
  config: CodexSecurityConfig;
  environment: ProcessEnvironment;
  signal: AbortSignal;
  startupError: unknown;
  workbench: typeof runWorkbench;
  python: typeof resolvePluginPython;
  warn: (message: string, details?: { kind: "target_changed" }) => void;
  registered: (
    scan: {
      scanId: string;
      scanDir: string;
      startedAt?: string;
    },
    command: WorkbenchCommandOptions,
    threadId: string,
    recipe: Record<string, unknown>,
  ) => void;
  cost: (cost: Readonly<ScanCost>) => void;
  usageObservers: Pick<
    ScanOptions,
    "onMeasurement" | "onUsage" | "onUsageObservation"
  >;
  completed: (
    completion: JsonObject,
    targetWarnings: unknown,
    fallback?: string,
  ) => void;
  collect: (context: {
    scanDir: string;
    threadId: string;
    command: WorkbenchCommandOptions;
    modelConfiguration: ReturnType<typeof scanModelConfiguration>;
    expectation: ScanExpectation;
    turnResult: TurnResultMetadata;
  }) => Promise<T>;
}): Promise<T | null> {
  const { options, signal } = input;
  if (
    options.resumeScanId === undefined ||
    options.mode !== "deep" ||
    !options.outputDir ||
    options.archiveExisting ||
    options.parentScanId !== undefined ||
    options.workflowId !== undefined ||
    options.mock
  )
    return null;
  signal.throwIfAborted();
  if (
    options.validationPrompt !== undefined ||
    options.validationPromptFile !== undefined
  )
    throw new CodexSecurityError(
      "Custom validation is not supported for Deep scans.",
    );
  const repository = resolveRepositoryPath(input.repository);
  const boundRepository = await realpath(repository).catch(
    (error: NodeJS.ErrnoException) => {
      if (error.code === "ENOENT") return repository;
      throw error;
    },
  );
  const protectedRoot =
    (await enclosingGitWorktreeRoot(boundRepository, signal)) ??
    boundRepository;
  const scanDir = await validateOutputDir(options.outputDir, true);
  if (scanDir === null) return null;
  requireOutputOutsideRepository(protectedRoot, scanDir);
  const temporaryRoot = await realpath(tmpdir());
  requireOutputOutsideRepository(protectedRoot, temporaryRoot, "temporary");
  const workspace = await mkdtemp(
    join(temporaryRoot, "codex-security-recovery-"),
  );
  try {
    const pluginRoot = await resolvePluginPath(
      input.config.pluginPath,
      workspace,
      signal,
    );
    const plugin = await pluginMetadata(pluginRoot);
    const python = await input.python({
      configuredPath: input.config.pythonPath,
      environment: input.environment,
      protectedRoot,
      signal,
    });
    const stateDirectory = codexSecurityStateDirectory(input.environment);
    requireOutputOutsideRepository(
      protectedRoot,
      await canonicalConfigPath(stateDirectory),
    );
    const command: WorkbenchCommandOptions = {
      python,
      pluginRoot,
      protectedRoot,
      signal,
      environment: {
        ...input.environment,
        CODEX_SECURITY_STATE_DIR: stateDirectory,
      },
    };
    const saved = await input.workbench(command, [
      "get-cli-scan-resume",
      "--scan-id",
      options.resumeScanId,
    ]);
    if (saved["selectedFinalization"] !== true) return null;
    const recipe = saved["recipe"];
    const target = isRecord(recipe) ? recipe["target"] : null;
    const threadId = saved["threadId"];
    if (
      saved["scanId"] !== options.resumeScanId ||
      saved["scanDir"] !== scanDir ||
      !isRecord(recipe) ||
      recipe["repository"] !== boundRepository ||
      !isRecord(target) ||
      typeof threadId !== "string" ||
      !threadId ||
      typeof saved["targetRevision"] !== "string"
    ) {
      throw new CodexSecurityError(
        "The workbench returned mismatched scan resume context.",
      );
    }
    // Match the caller's saved scope without consulting files that publication no longer reads.
    const requested = options.target ?? "repository";
    const paths = Array.isArray(requested)
      ? [
          ...new Set(
            requested.map(
              (path) =>
                relative(
                  boundRepository,
                  resolve(boundRepository, expandHome(path)),
                )
                  .split(sep)
                  .join("/") || ".",
            ),
          ),
        ]
      : [];
    const matches =
      input.normalizedTarget !== undefined
        ? JSON.stringify(input.normalizedTarget) === JSON.stringify(target)
        : requested === "repository"
          ? target["kind"] === "repository"
          : requested instanceof DiffTarget
            ? target["kind"] === requested.kind &&
              [target["base"], target["baseRef"]].includes(requested.base) &&
              (requested.kind === "working_tree" ||
                target["head"] === requested.head ||
                target["headRef"] === requested.head)
            : Array.isArray(requested) &&
              target["kind"] === "paths" &&
              JSON.stringify(paths) === JSON.stringify(target["paths"]);
    const excludePaths = normalizeExcludedPaths(options.excludePaths);
    if (
      !matches ||
      JSON.stringify(recipe["excludePaths"] ?? []) !==
        JSON.stringify(excludePaths)
    )
      throw new CodexSecurityError(
        "The workbench returned mismatched scan resume context.",
      );
    if (
      options.expectedPluginVersion !== undefined &&
      options.expectedPluginVersion !== plugin.version
    )
      throw new CodexSecurityError(
        "The selected plugin version does not match the expected plugin version.",
      );
    const deep = await input.workbench(command, [
      "get-deep-scan",
      "--scan-id",
      options.resumeScanId,
      "--thread-id",
      threadId,
    ]);
    const run = deep["deepScan"];
    if (
      !isRecord(run) ||
      !isRecord(run["finalizationInput"]) ||
      !["running", "succeeded"].includes(String(run["status"]))
    )
      throw new CodexSecurityError(
        "The saved Deep Scan selection is unavailable.",
      );
    const savedConfig = {
      ...DEFAULT_CODEX_CONFIG,
      ...(isRecord(recipe["config"]) ? (recipe["config"] as JsonObject) : {}),
    };
    const modelConfiguration = scanModelConfiguration(savedConfig);
    const { model } = modelConfiguration;
    const pricingContext = scanPricingContext(savedConfig, input.environment);
    input.registered(
      {
        scanId: options.resumeScanId,
        scanDir,
        ...(typeof saved["startedAt"] === "string"
          ? { startedAt: saved["startedAt"] }
          : {}),
      },
      command,
      threadId,
      recipe,
    );
    let lowerBound: Readonly<ScanCost> | null = null;
    const tracker = new ScanCostTracker({
      codexHome: codexSecurityCredentialHome(input.environment),
      model,
      pricingContext,
      scanDirectory: scanDir,
      workerReceipts: await deepWorkerReceipts(
        stateDirectory,
        options.resumeScanId,
      ),
      ...input.usageObservers,
      ...(options.maxCostUsd === undefined
        ? {}
        : {
            onCostLowerBound: (cost: Readonly<ScanCost>) => {
              lowerBound = cost;
            },
          }),
    });
    tracker.setAttributionReader(async () => {
      const context = await input.workbench(command, [
        "get-scan",
        "--scan-id",
        options.resumeScanId!,
      ]);
      const scan = context["scan"];
      return isRecord(scan) && isRecord(scan["executionAttribution"])
        ? (scan["executionAttribution"] as unknown as ScanExecutionAttribution)
        : undefined;
    });
    tracker.start(threadId);
    const snapshot = await tracker.stop().catch((error: unknown) => {
      if (options.maxCostUsd !== undefined) throw error;
      input.warn(`Could not track scan cost: ${errorMessage(error)}`);
      return { usage: null, cost: null, measurement: null };
    });
    signal.throwIfAborted();
    if (snapshot.cost !== null) input.cost(snapshot.cost);
    await resumeSelectedDeepScan({
      scanId: options.resumeScanId,
      threadId,
      pluginRoot,
      signal,
      runWorkbench: (args, payload) => input.workbench(command, args, payload),
    });
    const budgetCost = snapshot.cost ?? lowerBound;
    const completeCost =
      snapshot.cost !== null && snapshot.cost.coverage !== "partial";
    const budgetError =
      options.maxCostUsd !== undefined &&
      budgetCost !== null &&
      budgetCost.estimatedUsd > options.maxCostUsd
        ? new ScanCostLimitExceededError(
            options.maxCostUsd,
            budgetCost,
            scanDir,
            completeCost,
          )
        : null;
    const completionCost =
      measuredScanCost(snapshot.measurement) ?? snapshot.cost;
    const preparation =
      budgetError === null
        ? await input.workbench(command, [
            "prepare-scan-completion",
            "--scan-id",
            options.resumeScanId,
          ])
        : undefined;
    const completion = await completeScan(
      input.workbench,
      command,
      options.resumeScanId,
      completionCost,
      budgetError
        ? {
            message: budgetError.message,
            lowerBound: completeCost ? undefined : budgetError.cost,
          }
        : undefined,
    );
    input.completed(
      completion,
      preparation?.["targetWarnings"],
      budgetError?.message,
    );
    if (!budgetError && options.maxCostUsd !== undefined && !completeCost)
      input.warn(
        "Scan completed, but its cost limit could not be verified because model pricing or token usage is unavailable.",
      );
    if (options.postScanPrompt?.trim() || options.postScanPromptFile)
      input.warn(
        `Could not run post-scan instructions: ${errorMessage(input.startupError)}`,
      );
    return await input.collect({
      scanDir,
      threadId,
      command,
      modelConfiguration,
      expectation: {
        repository: recipe["repository"] as string,
        repositoryRevision:
          saved["targetRevision"] === "unversioned"
            ? null
            : saved["targetRevision"],
        target: target as unknown as NormalizedTarget,
        excludePaths,
        mode: "deep",
        pluginVersion:
          typeof saved["sealedProducerVersion"] === "string"
            ? saved["sealedProducerVersion"]
            : plugin.version,
      },
      turnResult: {
        status: "completed",
        model,
        pricingContext,
        usage: snapshot.usage,
      },
    });
  } finally {
    await cleanupSdkDirectory(workspace).catch((error: unknown) =>
      input.warn(
        `Could not clean up scan recovery files: ${errorMessage(error)}`,
      ),
    );
  }
}
