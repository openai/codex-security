import { sha256Text } from "./contract-values.js";
import {
  workflowStages,
  type WorkflowStages,
  type WorkflowReceipts,
  type DedupePendingWrite,
  type ScanMetadata,
} from "./workflow-receipts.js";
import { isWithin } from "./trusted-executable.js";
import type { JsonObject } from "./config.js";
import type { LoadedContract } from "./contract.js";
import type { ScanCost } from "./cost-model.js";
import { CodexSecurityError, errorMessage } from "./errors.js";
import { findingsBaseUrl } from "./findings-client.js";
import type { FindingSearchScope } from "./finding-retrieval.js";
import { canonicalJson, isRecord } from "./record.js";
import {
  bundledPluginRoot,
  canonicalizeModelSafePath,
  codexSecurityStateDirectory,
  workbenchEnvironment,
  runWorkbench,
  type WorkbenchCommandOptions,
} from "./runtime.js";

export type { DedupePendingWrite } from "./workflow-receipts.js";
export type WorkflowStage = keyof WorkflowReceipts;
export interface WorkflowBinding {
  repositoryPath?: string;
  scanRequestDigest?: string;
  scanId?: string;
  scanDir?: string;
  artifactDigest?: string;
  destination?: string;
  scope?: FindingSearchScope;
}
export interface WorkflowState extends WorkflowBinding {
  id: string;
  recordedCost?: ScanCost | null;
  stages: WorkflowStages;
}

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

export function workflowDestination(url: string): string {
  const destination = findingsBaseUrl(url);
  destination.username = "";
  destination.password = "";
  return destination.href;
}

/** State lives in the workbench database, never in sealed scan artifacts. */
export class FindingWorkflow {
  private options?: Promise<WorkbenchCommandOptions>;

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
    return this.command({ action: "get" });
  }

  async bind(binding: WorkflowBinding): Promise<WorkflowState> {
    return (await this.command({ action: "bind", binding }))!;
  }

  async begin(stage: WorkflowStage): Promise<WorkflowState> {
    return (await this.command({ action: "begin", stage }))!;
  }

  async complete<S extends WorkflowStage>(
    stage: S,
    result: WorkflowReceipts[S],
  ): Promise<WorkflowState> {
    return (await this.command({ action: "complete", stage, result }))!;
  }

  async fail<S extends WorkflowStage>(
    stage: S,
    error: unknown,
    result?: WorkflowReceipts[S],
  ): Promise<void> {
    await this.command({
      action: "fail",
      stage,
      error: errorMessage(error),
      ...(result === undefined ? {} : { result }),
    }).catch(() => undefined);
  }

  async run<S extends "publish" | "dedupe">(
    stage: S,
    operation: () => Promise<WorkflowReceipts[S]>,
  ): Promise<WorkflowReceipts[S]> {
    const state = await this.begin(stage);
    const saved: {
      [K in WorkflowStage]:
        | { status: "completed"; result: WorkflowReceipts[K] }
        | { status: "pending" | "running" | "failed" };
    } = state.stages;
    const receipt = saved[stage];
    if (receipt.status === "completed") return receipt.result;
    try {
      const result = await operation();
      await this.complete(stage, result);
      return result;
    } catch (error) {
      await this.fail(stage, error);
      throw error;
    }
  }

  async completeScan(
    artifacts: ScanArtifacts,
    scanDir: string,
    result: ScanMetadata,
    mode: "replay" | "fresh",
  ): Promise<WorkflowState> {
    return (await this.command({
      action: "complete",
      stage: "scan",
      result,
      binding: {
        scanId: artifacts.manifest.scan.id,
        scanDir,
        artifactDigest: scanArtifactDigest(artifacts),
      },
      replay: mode === "replay",
    }))!;
  }

  async registeredScan(scanId: string) {
    const { scan, recipe } = await this.call(["get-scan", "--scan-id", scanId]);
    if (!isRecord(scan))
      throw new CodexSecurityError("Invalid registered workflow scan.");
    return { scan, recipe };
  }

  async sourceSnapshot(
    repository: string,
    options?: SourceSnapshotOptions & { optional?: false },
  ): Promise<JsonObject>;
  async sourceSnapshot(
    repository: string,
    options: SourceSnapshotOptions & { optional: true },
  ): Promise<JsonObject | null>;
  async sourceSnapshot(
    repository: string,
    options: SourceSnapshotOptions = {},
  ): Promise<JsonObject | null> {
    const { source } = await this.request({
      ...options,
      action: "source",
      repository,
    });
    if (source === null && options.optional) return null;
    if (!isRecord(source))
      throw new CodexSecurityError("Invalid workflow source snapshot.");
    return source;
  }

  async getReview(key: string): Promise<unknown> {
    return (await this.request({ action: "get-review", key }))["review"];
  }

  async saveReview(
    key: string,
    binding: object,
    result: unknown,
    options: { replace?: boolean } = {},
  ): Promise<void> {
    await this.request({
      action: "save-review",
      key,
      binding,
      result,
      ...(options.replace ? { replace: true } : {}),
    });
  }

  async prepareDedupe(
    result: WorkflowReceipts["dedupe"],
    pendingWrite: DedupePendingWrite,
  ): Promise<void> {
    await this.command({
      action: "prepare-dedupe",
      stage: "dedupe",
      result,
      pendingWrite,
    });
  }

  private async command(payload: object): Promise<WorkflowState | null> {
    const result = await this.request(payload);
    const workflow = result["workflow"] as
      (Omit<WorkflowState, "stages"> & { stages: unknown }) | null;
    if (workflow === null && "action" in payload && payload.action === "get")
      return null;
    const stages = workflowStages.safeParse(workflow?.stages);
    if (
      !workflow ||
      workflow.id !== this.id ||
      !stages.success ||
      (workflow.scanId !== undefined &&
        [stages.data.publish.result, stages.data.dedupe.result].some(
          (receipt) =>
            receipt !== undefined && receipt.scanId !== workflow.scanId,
        ))
    )
      throw new CodexSecurityError("Invalid saved findings workflow receipt.");
    return { ...workflow, stages: stages.data };
  }

  private async request(payload: object): Promise<JsonObject> {
    return await this.call(
      ["finding-workflow"],
      JSON.stringify({ ...payload, id: this.id }),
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
