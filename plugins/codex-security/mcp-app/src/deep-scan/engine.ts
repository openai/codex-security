import { dirname, join } from "node:path";
import {
  createScanArtifactContext,
  type ScanArtifactContextOptions,
} from "../artifact-context.js";
import { recordCodexSecurityScanDraftViaWorkbench } from "../artifact-scan-draft.js";
import { runHelperWithInput, runPythonWithInput } from "../python_command.js";
import { CodexSdkWorkerExecutor } from "./executor.js";
import type { DeepWorkerParentSandbox } from "./parent-sandbox.js";
import type { DeepScanParentTurn } from "./permission-profile-preflight.js";
import {
  DeepScanCoordinatorRegistry,
  startOrJoinDeepScanCoordinator,
} from "./registry.js";
import type { WorkbenchDeepScanStore } from "./store.js";
import type { DeepScanLogger, DeepScanRunState } from "./types.js";
import type { CoordinatorOptions } from "./coordinator.js";

/** Shared execution behind the SDK engine and the plugin's MCP adapter. */
export function startDeepScanEngine(options: {
  run: DeepScanRunState;
  store: WorkbenchDeepScanStore;
  registry: DeepScanCoordinatorRegistry;
  runWorkbench: Parameters<typeof createScanArtifactContext>[1];
  savedScanCommand?: ScanArtifactContextOptions["savedScanCommand"];
  pluginRoot: string;
  pythonCommand: string;
  parentSandbox: DeepWorkerParentSandbox;
  parentTurn?: DeepScanParentTurn;
  threadId: string;
  handoffClaimToken?: string;
  model?: string;
  reasoningEffort?: string;
  log?: DeepScanLogger;
  onStart?: CoordinatorOptions["onStart"];
}) {
  const { run, runWorkbench, pluginRoot, threadId, handoffClaimToken } =
    options;
  return startOrJoinDeepScanCoordinator({
    run,
    registry: options.registry,
    options: {
      store: options.store,
      executor: new CodexSdkWorkerExecutor({
        model: options.model,
        reasoningEffort: options.reasoningEffort,
        serviceTier: run.serviceTier,
        deepScanConfig: run.config,
        parentSandbox: options.parentSandbox,
        parentTurn: options.parentTurn,
        artifactContext: {
          pluginRoot,
          repoRoot: run.targetPath,
          scanId: run.scanId,
          scope: run.scope,
          includePaths: run.includePaths,
          excludePaths: run.excludePaths,
          filePaths: run.filePaths,
          pythonCommand: options.pythonCommand,
        },
      }),
      pluginRoot,
      log: options.log,
      onStart: options.onStart,
      handoffClaimToken,
      threadId,
      checkFreshTarget: (state, signal) =>
        checkFreshTarget(state, signal, options.pythonCommand, pluginRoot),
      onComplete: async (draft, signal, publication) => {
        const context = await createScanArtifactContext(
          run.scanId,
          runWorkbench,
          {
            savedScanCommand: options.savedScanCommand,
            requireRunning: true,
            requireClaim: true,
            handoffClaimToken,
            pluginRoot,
          },
        );
        await recordCodexSecurityScanDraftViaWorkbench(
          context,
          {
            ...draft,
            ...(handoffClaimToken === undefined ? {} : { handoffClaimToken }),
          },
          runWorkbench,
          signal,
          publication,
        );
      },
      onStopped: async (stopped) => {
        await options.store.preserveResults({
          scanId: stopped.scanId,
          threadId,
          claimToken: handoffClaimToken,
          coordinatorGeneration: stopped.coordinatorGeneration,
        });
      },
    },
  });
}

export async function checkFreshTarget(
  run: DeepScanRunState,
  signal: AbortSignal,
  pythonCommand: string,
  pluginRoot: string,
): Promise<void> {
  if (signal.aborted) return;
  const input = JSON.stringify({
    targetPath: run.targetPath,
    includePaths: run.includePaths ?? [run.scope],
    filePaths: run.filePaths ?? [],
  });
  const label = "Deep Scan target check";
  let diagnostic = false;
  try {
    // Re-enter the running bundle in a killable child. Alternate plugins
    // retain their own Python entry point, including older releases.
    if (
      process.platform === "linux" &&
      typeof __filename === "string" &&
      pluginRoot === dirname(dirname(__filename))
    ) {
      const result = await runHelperWithInput(
        process.execPath,
        [__filename, "--check-deep-scan-target"],
        input,
        label,
        signal,
        {},
      );
      if (result === "ok" || signal.aborted) return;
      diagnostic = result === "diagnostic";
      if (!diagnostic && result !== "python")
        throw new Error("Missing Deep Scan target check result.");
    }
    await runPythonWithInput(
      pythonCommand,
      [
        "-I",
        "-X",
        "utf8",
        join(pluginRoot, "scripts", "check_deep_scan_target.py"),
      ],
      input,
      label,
      signal,
    );
    // A failed lookup needs Python's original errno and path diagnostic.
    // A replacement appearing before that retry cannot pass admission.
    if (diagnostic)
      throw new Error("Deep Scan target changed during validation.");
  } catch (error) {
    // Cancellation and elapsed discovery budgets are finalized by the coordinator.
    if (!signal.aborted) throw error;
  }
}
