import {
  workflowSourceSchema,
  type WorkflowSource,
  type WorkflowReviewBinding,
} from "./finding-store.js";
import { sha256Text } from "./contract-values.js";
import {
  workflowReceipt,
  type WorkflowBinding,
  type WorkflowState,
  type WorkflowStages,
  type WorkflowReceipts,
  type DedupePendingWrite,
  type ScanMetadata,
} from "./workflow-receipts.js";
import { isWithin } from "./trusted-executable.js";
import type { CodexSecurityConfig, JsonObject } from "./config.js";
import { resolve } from "node:path";
import { resolveTargetPath } from "./targets.js";
import type { ScanOptions } from "./api.js";
import { DEFAULT_SCAN_MODE } from "./scan-settings.js";
import type { LoadedContract } from "./contract.js";
import { CodexSecurityError, errorMessage } from "./errors.js";
import { findingsBaseUrl } from "./findings-client.js";
import { savedScanSource, scanLogSource } from "./scan-logs.js";
import { requireSelectedScan } from "./saved-scan.js";
import { canonicalJson, isRecord } from "./record.js";
import {
  bundledPluginRoot,
  expandHome,
  canonicalizeModelSafePath,
  codexSecurityStateDirectory,
  workbenchEnvironment,
  runWorkbench,
  type WorkbenchCommandOptions,
} from "./runtime.js";

export type { DedupePendingWrite } from "./workflow-receipts.js";
export type WorkflowStage = keyof WorkflowReceipts;
export type { WorkflowState, WorkflowBinding } from "./workflow-receipts.js";

const registeredScanSource = savedScanSource.extend({
  continuationThreadId: scanLogSource.shape.continuationThreadId,
});

interface SourceSnapshotOptions {
  optional?: boolean;
  gitDisabled?: boolean;
  privateStatePaths?: readonly string[];
  evidence?: boolean;
}

export function workflowDigest(value: unknown): string {
  return sha256Text(canonicalJson(value));
}

type ScanArtifacts = Pick<LoadedContract, "manifest" | "findings" | "review">;

export function scanArtifactDigest({
  manifest,
  findings,
  review,
}: ScanArtifacts): string {
  return workflowDigest({ manifest, findings, review });
}

// Workflow bindings hash the caller's prepared options, including its resolved output path.
function workflowOptions(options: ScanOptions) {
  return {
    ...options,
    target: options.target ?? "repository",
    mode: options.mode ?? DEFAULT_SCAN_MODE,
    repositorySpelling: undefined,
    workflowId: undefined,
    severityRubric: undefined,
    rubricPath: undefined,
    signal: undefined,
    auth: undefined,
    archiveExisting: undefined,
  };
}

/** Registered scans identify prepared knowledge by staged names and text. */
export function scanRequestDigest(
  config: CodexSecurityConfig,
  options: ScanOptions,
  repository?: string,
  legacyTelemetryContext?: ScanOptions["telemetryContext"],
): string {
  // The retired interpreter no longer selects a runtime or changes the scan.
  const { pythonPath: _, ...current } = config;
  const { target, outputDir, knowledgeBaseSnapshot } = options;
  return workflowDigest({
    config: current,
    options: {
      ...workflowOptions(options),
      telemetryContext: legacyTelemetryContext,
      ...(repository !== undefined &&
        Array.isArray(target) && {
          target: {
            paths: target.map((path) =>
              resolveTargetPath(expandHome(path), repository),
            ),
          },
        }),
      ...(knowledgeBaseSnapshot && {
        knowledgeBasePaths: undefined,
        knowledgeBaseSnapshot: { documents: knowledgeBaseSnapshot.documents },
      }),
      outputDir:
        outputDir === undefined ? undefined : resolve(expandHome(outputDir)),
    },
  });
}

export function workflowDestination(url: string): string {
  const destination = findingsBaseUrl(url);
  destination.username = "";
  destination.password = "";
  return destination.href;
}

/** State lives in the workbench database, never in sealed scan artifacts. */
export class FindingWorkflow {
  private options?: Promise<WorkbenchCommandOptions>;
  private expectedDedupe: {
    result: WorkflowReceipts["dedupe"];
    pendingWrite: DedupePendingWrite;
  } | null = null;

  constructor(
    readonly id: string,
    private readonly environment: NodeJS.ProcessEnv = process.env,
    private readonly workbench: typeof runWorkbench = runWorkbench,
    private readonly selection: {
      protectedRoot?: WorkbenchCommandOptions["protectedRoot"];
      workbenchOptions?: WorkbenchCommandOptions;
    } = {},
  ) {
    if (!id.trim())
      throw new CodexSecurityError("workflowId must be a nonempty string.");
    if (selection.workbenchOptions !== undefined)
      this.options = Promise.resolve(selection.workbenchOptions);
  }

  async protectArtifacts(scanDir: string): Promise<void> {
    if (
      isWithin(
        await canonicalizeModelSafePath(scanDir),
        await canonicalizeModelSafePath(
          codexSecurityStateDirectory(this.environment),
        ),
      )
    ) {
      throw new CodexSecurityError(
        "Workflow state must be outside the sealed scan artifacts.",
      );
    }
  }

  async get(): Promise<WorkflowState | null> {
    const { workflow } = await this.request("get");
    return workflow === null ? null : this.decode(workflow);
  }

  bind(binding: WorkflowBinding): Promise<WorkflowState> {
    return this.command("bind", { binding });
  }

  async bindScan(
    repositoryPath: string,
    config: CodexSecurityConfig,
    options: ScanOptions,
  ): Promise<WorkflowState> {
    // Only reuse an older binding when this request reproduces its original digest.
    const { pythonPath, ...current } = config;
    const request = workflowOptions(options);
    const { telemetryContext, ...inputs } = request;
    const saved =
      (pythonPath !== undefined ||
        options.knowledgeBaseSnapshot ||
        telemetryContext) &&
      (await this.get())?.scanRequestDigest;
    const matchesLegacy = (options: ScanOptions) => {
      const context = options.telemetryContext;
      return (
        (pythonPath !== undefined &&
          saved === workflowDigest({ config, options })) ||
        (context && saved === workflowDigest({ config: current, options })) ||
        (options.knowledgeBaseSnapshot &&
          saved === scanRequestDigest(config, options, undefined, context))
      );
    };
    // A retry can add telemetry to a request that originally had none.
    if (
      saved &&
      (matchesLegacy(inputs) || (telemetryContext && matchesLegacy(request)))
    )
      return this.bind({ repositoryPath, scanRequestDigest: saved });
    return this.bind({
      repositoryPath,
      scanRequestDigest: workflowDigest({ config: current, options: inputs }),
    });
  }

  begin(stage: WorkflowStage): Promise<WorkflowState> {
    return this.command("begin", { stage });
  }

  complete<S extends WorkflowStage>(
    stage: S,
    result: WorkflowReceipts[S],
  ): Promise<WorkflowState> {
    return this.command("complete", { stage, result });
  }

  async fail<S extends WorkflowStage>(
    stage: S,
    error: unknown,
    result?: WorkflowReceipts[S],
  ): Promise<void> {
    await this.command("fail", {
      stage,
      error: errorMessage(error),
      expectedDedupe: stage === "dedupe" ? this.expectedDedupe : undefined,
      result,
    }).catch(() => undefined);
  }

  async run<S extends "publish" | "dedupe">(
    stage: S,
    operation: (receipt: WorkflowStages[S]) => Promise<WorkflowReceipts[S]>,
  ): Promise<WorkflowReceipts[S]> {
    const state = await this.begin(stage);
    const saved: {
      [K in WorkflowStage]:
        | { status: "completed"; result: WorkflowReceipts[K] }
        | { status: "pending" | "running" | "failed" };
    } = state.stages;
    const receipt = saved[stage];
    if (receipt.status === "completed") return receipt.result;
    if (stage === "dedupe") {
      const { result, pendingWrite } = state.stages.dedupe;
      this.expectedDedupe =
        result && pendingWrite ? { result, pendingWrite } : null;
    }
    try {
      const result = await operation(state.stages[stage]);
      const saved = await this.complete(stage, result);
      if (
        stage === "dedupe" &&
        (saved.stages.dedupe.status !== "completed" ||
          canonicalJson(saved.stages.dedupe.result) !== canonicalJson(result))
      )
        throw new CodexSecurityError(
          "Deduplication completion changed. Retry the workflow.",
        );
      return result;
    } catch (error) {
      await this.fail(stage, error);
      throw error;
    }
  }

  completeScan(
    artifacts: ScanArtifacts,
    scanDir: string,
    result: ScanMetadata,
    mode: "replay" | "fresh",
  ): Promise<WorkflowState> {
    return this.command("complete", {
      stage: "scan",
      result,
      binding: {
        scanId: artifacts.manifest.scan.id,
        scanDir,
        artifactDigest: scanArtifactDigest(artifacts),
      },
      replay: mode === "replay",
    });
  }

  async registeredScan(scanId: string) {
    const { scan, recipe } = await this.call(["get-scan", "--scan-id", scanId]);
    if (
      !registeredScanSource.validate(scan) ||
      (recipe != null && !isRecord(recipe))
    )
      throw new CodexSecurityError("Invalid registered workflow scan.");
    requireSelectedScan(scanId, scan.scanId, false);
    return { scan, recipe };
  }

  async sourceSnapshot(
    repository: string,
    options?: SourceSnapshotOptions & { optional?: false },
  ): Promise<WorkflowSource>;
  async sourceSnapshot(
    repository: string,
    options: SourceSnapshotOptions & { optional: true },
  ): Promise<WorkflowSource | null>;
  async sourceSnapshot(
    repository: string,
    options: SourceSnapshotOptions = {},
  ): Promise<WorkflowSource | null> {
    const { source } = await this.request("source", { ...options, repository });
    if (source === null && options.optional) return null;
    if (!workflowSourceSchema.validate(source))
      throw new CodexSecurityError("Invalid workflow source snapshot.");
    return source;
  }

  async getReview(key: string): Promise<unknown> {
    return (await this.request("get-review", { key }))["review"];
  }

  async saveReview(
    key: string,
    binding: WorkflowReviewBinding,
    result: unknown,
    { replace }: { replace?: boolean } = {},
  ): Promise<void> {
    await this.request("save-review", { key, binding, result, replace });
  }

  async prepareDedupe(
    result: WorkflowReceipts["dedupe"],
    pendingWrite: DedupePendingWrite,
  ): Promise<void> {
    // Even if the reply is lost, failure applies only to this decision.
    this.expectedDedupe = { result, pendingWrite };
    const prepared = await this.command("prepare-dedupe", {
      stage: "dedupe",
      result,
      pendingWrite,
    });
    const saved = prepared.stages.dedupe;
    if (
      !saved.pendingWrite ||
      canonicalJson(saved.result) !== canonicalJson(result) ||
      canonicalJson(saved.pendingWrite) !== canonicalJson(pendingWrite)
    )
      throw new CodexSecurityError(
        "Deduplication preparation changed. Retry the workflow.",
      );
  }

  private async command(action: string, payload: object) {
    const { workflow } = await this.request(action, payload);
    return this.decode(workflow);
  }

  private decode(value: unknown): WorkflowState {
    const saved = workflowReceipt.safeParse(value);
    if (!saved.success || saved.data.id !== this.id)
      throw new CodexSecurityError("Invalid saved findings workflow receipt.");
    return saved.data;
  }

  private request(action: string, payload?: object): Promise<JsonObject> {
    return this.call(
      ["finding-workflow"],
      JSON.stringify({ ...payload, action, id: this.id }),
    );
  }

  private async call(
    args: readonly string[],
    input?: string,
  ): Promise<JsonObject> {
    this.options ??= (async () => ({
      pluginRoot: await bundledPluginRoot(),
      protectedRoot: this.selection.protectedRoot,
      environment: workbenchEnvironment(this.environment),
      failureMessage: "Could not save or resume the findings workflow",
    }))();
    return await this.workbench(await this.options, args, input);
  }
}
