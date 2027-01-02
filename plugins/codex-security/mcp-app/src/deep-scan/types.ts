import type { DiscoveryBoardContext } from "../artifact-io.js";
import type { WorkbenchDeepScanStore } from "./store.js";
import type { WorkerTokenUsage } from "./usage-receipt.js";
import type { parseDeepScan } from "./response.js";

/** Effective configuration and durable run state returned by the workbench. */
export type DeepScanRunState = ReturnType<typeof parseDeepScan>;
export type DeepScanConfig = DeepScanRunState["config"];
export type DeepScanTerminalReason = NonNullable<
  DeepScanRunState["terminalReason"]
>;
/** The authoritative worker record returned after SQLite commits the change. */
export type PersistedDeepScanWorker = DeepScanRunState["workers"][number];
export type DeepScanWorkerKind = PersistedDeepScanWorker["kind"];

export interface DeepScanCoordinatorClaim {
  run: DeepScanRunState;
  workbenchDatabasePath?: string;
  acquired: boolean;
}

export interface DeepScanCoordinatorLeaseInput {
  scanId: string;
  threadId: string;
  handoffClaimToken?: string;
}

/** Fields supplied when the coordinator changes one worker. */
export type DeepScanWorkerMutation = Omit<
  PersistedDeepScanWorker,
  "completionSequence" | "mergeState"
> & {
  scanId: string;
  terminalFailure?: boolean;
  coordinatorShutdown?: boolean;
  replaceableFailureKind?: DeepScanReplaceableFailureKind;
};

export const replaceableFailureKinds = [
  "policy_refusal",
  "transient_error",
  "invalid_discovery_artifacts",
] as const;
export type DeepScanReplaceableFailureKind =
  (typeof replaceableFailureKinds)[number];

/** Durable coordinator operations implemented by the workbench. */
export type DeepScanStore = Omit<
  WorkbenchDeepScanStore,
  "begin" | "coordinatorGeneration" | "preserveResults"
>;

/** Host-bound worker artifact state; never populate this from model input. */
export interface CodexWorkerArtifactContext {
  root: string;
  layout: "worker";
  discoveryBoard?: DiscoveryBoardContext;
}

/** Transport-neutral contract for one top-level Codex worker. */
export interface CodexWorkerRequest extends WorkerTelemetryOptions {
  kind: "discovery";
  workerId: string;
  promptPath: string;
  workingDirectory: string;
  subagents: number;
  signal: AbortSignal;
  resumeThreadId?: string;
  continuationPrompt?: string;
  artifactContext?: CodexWorkerArtifactContext;
  onNonRetryableError?: (error: Error) => void;
}

export interface WorkerTelemetryOptions {
  attemptId?: string;
  /** Host-bound receipt storage, excluded from model filesystem access. */
  workerUsageDirectory?: string;
  onThreadStarted?: (threadId: string) => Promise<void> | void;
  onAttribution?: (attribution: WorkerAttribution) => void;
  onUsage?: (
    usage: WorkerTokenUsage | null,
    turnId?: string,
  ) => Promise<void> | void;
}

export interface WorkerAttribution {
  operationId?: string;
  attemptId: string;
  parentAttemptId?: string;
}

/** Failure that reached the submission limit. Storage errors use transport backoff. */
export type DraftSubmissionFailure = "rejected" | "transport";

export interface CodexWorkerResult {
  draftSubmissionFailure?: DraftSubmissionFailure;
  threadId?: string;
  turnId?: string;
  usage?: WorkerTokenUsage | null;
  diagnostics?: CodexWorkerDiagnostic[];
  /** Last observed draft tool event for this attempt. The saved file remains authoritative. */
  draftCall?: "unobserved" | "in_progress" | "failed" | "completed";
}

/** SDK failure diagnostics retained alongside artifact-validation failures. */
export interface CodexWorkerDiagnostic {
  code:
    | "sandbox_namespace_exhausted"
    | "file_change_failed"
    | "artifact_tool_failed"
    | "worker_error";
  message: string;
}

export interface CodexWorkerExecutor {
  run(request: CodexWorkerRequest): Promise<CodexWorkerResult>;
  /** Release a hosted session once its worker no longer needs continuations. */
  releaseSession?(threadId: string): Promise<void>;
  watchParentTurn?(threadId: string): void;
  prepareParentTurn?(cwd: string, signal: AbortSignal): Promise<void>;
  readParentRefusal?(): Promise<string | undefined>;
  compareFindings?(
    prompt: string,
    workingDirectory: string,
    signal: AbortSignal,
    schema: Record<string, unknown>,
    telemetry?: WorkerTelemetryOptions,
  ): Promise<string>;
}

export interface DeepScanClock {
  now(): number;
  sleep(delayMs: number, signal: AbortSignal): Promise<void>;
}

export interface DeepScanLogEvent {
  event: string;
  scanId: string;
  workerId?: string;
  kind?: DeepScanWorkerKind;
  attempt?: number;
  threadId?: string;
  count?: number;
  completed?: number;
  newFindings?: number;
  retainedFindings?: number;
  pass?: number;
  reason?: string;
  total?: number;
  timestamp?: string;
  durationMs?: number;
  outcome?: "succeeded" | "failed" | "canceled";
  retry?: boolean;
  resumed?: boolean;
  attemptId?: string;
  operationId?: string;
  parentAttemptId?: string;
}

export type DeepScanLogger = (event: DeepScanLogEvent) => void;
