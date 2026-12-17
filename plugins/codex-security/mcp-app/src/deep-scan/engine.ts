import {
  createScanArtifactContext,
  type RunArtifactWorkbench,
} from "../artifact-context.js";
import { recordCodexSecurityScanDraftViaWorkbench } from "../artifact-scan-draft.js";
import { runHelperWithInput } from "../run-helper.js";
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
  runWorkbench: RunArtifactWorkbench;
  pluginRoot: string;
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
        },
      }),
      pluginRoot,
      log: options.log,
      onStart: options.onStart,
      handoffClaimToken,
      threadId,
      checkFreshTarget,
      onComplete: async (draft, signal, publication) => {
        const context = await createScanArtifactContext(
          run.scanId,
          runWorkbench,
          {
            requireRunning: true,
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
  workbenchDatabasePath?: string,
): Promise<void> {
  if (signal.aborted) return;
  const input = JSON.stringify({
    targetPath: run.targetPath,
    includePaths: run.includePaths ?? [run.scope],
    filePaths: run.filePaths ?? [],
    excludePaths: run.excludePaths,
    workbenchDatabasePath,
  });
  const label = "Deep Scan target check";
  try {
    // A filesystem call can stall on an unavailable mount. Keep the check killable.
    const result = await runHelperWithInput(
      process.execPath,
      [__filename, "--check-deep-scan-target"],
      input,
      label,
      signal,
      // Keep Node startup overrides out of the helper. Only inherit host Git
      // discovery and configuration paths needed for the checkout's ignore rules.
      {
        PATH: process.env.PATH,
        HOME: process.env.HOME,
        USERPROFILE: process.env.USERPROFILE,
        SystemRoot: process.env.SystemRoot,
        ProgramFiles: process.env.ProgramFiles,
        XDG_CONFIG_HOME: process.env.XDG_CONFIG_HOME,
        GIT_CONFIG_SYSTEM: process.env.GIT_CONFIG_SYSTEM,
        GIT_CONFIG_GLOBAL: process.env.GIT_CONFIG_GLOBAL,
        GIT_CONFIG_NOSYSTEM: process.env.GIT_CONFIG_NOSYSTEM,
        CODEX_SECURITY_GIT: process.env.CODEX_SECURITY_GIT,
      },
    );
    if (result !== "ok" && !signal.aborted)
      throw new Error("Missing Deep Scan target check result.");
  } catch (error) {
    // Cancellation and elapsed discovery budgets are finalized by the coordinator.
    if (!signal.aborted) throw error;
  }
}
