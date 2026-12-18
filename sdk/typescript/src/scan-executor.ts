import { z } from "zod";
import type { SeverityRubricSnapshot } from "./severity-rubric.js";
import {
  CodexConnectionError,
  CodexSecurityError,
  ScanCostLimitExceededError,
  ScanInterruptedError,
} from "./errors.js";
import { hostedProgressSchema } from "./worker-progress.js";

/** Shared inputs for one frozen checkout and execution attempt. */
export const hostedExecutionSchema = z.strictObject({
  repository: z.string().min(1),
  revision: z.string().regex(/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/),
  model: z.string().min(1),
  reasoningEffort: z.string(),
  identity: z.strictObject({
    runId: z.string().min(1),
    attemptId: z.string().min(1),
    buildId: z.string().min(1),
  }),
});

/** One Standard scan. The host owns execution, persistence and reconciliation. */
export interface ScanExecutionRequest extends z.infer<
  typeof hostedExecutionSchema
> {
  version: 2;
  requestId: string;
  scanId: string;
  /** When set, review committed changes from this commit to revision. */
  baseRevision?: string;
  scope: { paths: string[]; excludePaths?: string[] };
  severityRubric?: SeverityRubricSnapshot;
  prompt: string;
  runtime: {
    pluginRoot: string;
    pluginVersion: string;
    stateDirectory: string;
    outputDirectory: string;
    /** Runtime context only. Credentials belong to the host executor. */
    environment: Record<string, string>;
    /** Per-attempt attribution; IDs are for correlation, not metric labels. */
    requestMetadata?: Readonly<Record<string, string>>;
  };
}

const executionReceipt = z.strictObject({
  requestId: z.string().min(1),
  finalResponse: z.string().optional(),
  /** Host usage is opaque; absence means unknown, not zero. */
  usage: z.unknown().optional(),
  message: z.string().optional(),
  error: z
    .strictObject({
      code: z.number().int(),
      message: z.string(),
      data: z.unknown().optional(),
    })
    .optional(),
});
const sessionId = z
  .string({
    error: (issue) =>
      issue.input === undefined
        ? "Completed execution requires a sessionId."
        : undefined,
  })
  .min(1);
export const ScanExecutionResultSchema = z.discriminatedUnion("status", [
  executionReceipt.extend({ status: z.literal("completed"), sessionId }),
  executionReceipt.extend({
    status: z.enum(["failed", "canceled", "acceptance_unknown"]),
    sessionId: sessionId.optional(),
  }),
]);
export type ScanExecutionResult = z.infer<typeof ScanExecutionResultSchema>;
export type ScanExecutionEvent = z.infer<typeof ScanExecutionEventSchema>;

export const ScanExecutionEventSchema = z.discriminatedUnion("type", [
  z.strictObject({
    type: z.literal("progress"),
    progress: hostedProgressSchema,
  }),
  z.strictObject({
    type: z.literal("activity"),
    activity: z.strictObject({
      id: z.string(),
      kind: z.enum(["command", "tool", "reasoning", "message"]),
      status: z.enum(["running", "completed", "failed"]),
      description: z.string(),
      paths: z.array(z.string()),
      worker: z.number().int().optional(),
    }),
  }),
]);

export interface HostedExecutionOptions<Request, Event, Receipt> {
  executor: {
    /** Submit once. On abort, settle with the host's recorded outcome and usage. */
    run(
      request: Request,
      options: { signal: AbortSignal; onEvent?: (event: Event) => void },
    ): Promise<Receipt>;
  };
  signal?: AbortSignal;
  onEvent?: (event: Event) => void;
}

export type ScanExecutionOptions<Receipt = ScanExecutionResult> =
  HostedExecutionOptions<ScanExecutionRequest, ScanExecutionEvent, Receipt>;
type ScanExecutorContract = ScanExecutionOptions["executor"];
export interface ScanExecutor extends ScanExecutorContract {}

/** Carries the exact execution outcome even when finalization cannot complete. */
export class ScanExecutionError extends CodexSecurityError {
  /** Foreign receipts remain available for reconciliation, not accounting. */
  readonly receiptMatchesRequest: boolean;

  constructor(
    public readonly result: ScanExecutionResult,
    message?: string,
    options: { receiptMatchesRequest?: boolean } = {},
  ) {
    super(
      message ??
        result.message ??
        result.error?.message ??
        `Hosted execution ${result.status}.`,
    );
    this.receiptMatchesRequest = options.receiptMatchesRequest ?? true;
  }
}

export function explicitlyCanceled(signal?: AbortSignal): boolean {
  return (
    signal?.aborted === true &&
    !(signal.reason instanceof ScanCostLimitExceededError) &&
    !(
      signal.reason instanceof DOMException &&
      signal.reason.name === "TimeoutError"
    )
  );
}

/** Classify the scan separately from the executor's retained outcome. */
export function hostedScanFailureStatus(
  error: unknown,
  signal?: AbortSignal,
  execution?: ScanExecutionResult,
): "failed" | "canceled" | "acceptance_unknown" {
  const status = (
    error instanceof ScanExecutionError ? error.result : execution
  )?.status;
  if (status === "acceptance_unknown") return status;
  if (error instanceof ScanCostLimitExceededError) return "failed";
  if (signal?.aborted)
    return explicitlyCanceled(signal) ? "canceled" : "failed";
  return status === "canceled" ||
    (error instanceof ScanInterruptedError &&
      !(error.cause instanceof CodexConnectionError))
    ? "canceled"
    : "failed";
}
