import {
  workflowSourceSchema,
  type WorkflowSource,
  type WorkflowReviewBinding,
} from "./finding-store.js";
import { sha256Text } from "./contract-values.js";
import {
  workflowReceipt,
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
    const { workflow } = await this.request("get");
    return workflow === null ? null : this.decode(workflow);
  }

  bind(binding: WorkflowBinding): Promise<WorkflowState> {
    return this.command("bind", { binding });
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
    try {
      const result = await operation(state.stages[stage]);
      await this.complete(stage, result);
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
    if (!isRecord(scan))
      throw new CodexSecurityError("Invalid registered workflow scan.");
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
    const parsed = workflowSourceSchema.safeParse(source);
    if (!parsed.success)
      throw new CodexSecurityError("Invalid workflow source snapshot.");
    return parsed.data;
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
    await this.command("prepare-dedupe", {
      stage: "dedupe",
      result,
      pendingWrite,
    });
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
