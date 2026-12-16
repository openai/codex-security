import { createInterface } from "node:readline";
import { isErrored, type Readable, Writable } from "node:stream";
import { finished } from "node:stream/promises";
import { z } from "zod";

const rpcId = z.union([z.string(), z.number().int()]);
const envelope = z.strictObject({ jsonrpc: z.literal("2.0") });
const request = envelope.extend({
  id: rpcId,
  method: z.literal("run"),
  params: z.unknown(),
});
const cancellation = envelope.extend({
  method: z.literal("cancel"),
  params: z.strictObject({ id: rpcId }),
});
const progress = envelope.extend({
  method: z.literal("execution.progress"),
  params: z.strictObject({ requestId: z.string(), event: z.unknown() }),
});
const success = envelope.extend({ id: rpcId, result: z.unknown() });
const acceptsPendingReview = z.object({
  supportsSubmissionValidation: z.literal(true),
});
const response = z.union([
  success,
  success.extend({ reviewPending: z.literal(true) }),
  envelope.extend({
    id: rpcId,
    error: z.strictObject({
      code: z.number().int(),
      message: z.string(),
      data: z.unknown().optional(),
    }),
  }),
]);
/** Only the host can mark the RPC envelope. Model-controlled results remain plain JSON. */
export class PendingReviewSubmission {
  constructor(readonly submission: unknown) {}
}
type Output = Pick<NodeJS.WriteStream, "write"> & {
  on?(event: "error", listener: (error: Error) => void): unknown;
  off?(event: "error", listener: (error: Error) => void): unknown;
};
export interface HostDiagnosticBatch {
  records: string[];
  dropped: number;
}
export type TakeHostDiagnostics = (
  message: object,
) => HostDiagnosticBatch | undefined;

export type HostExecute = (
  id: string,
  request: unknown,
  onProgress?: (event: unknown) => void,
  method?: string,
  signal?: AbortSignal,
) => Promise<unknown>;

/** One bidirectional run, shared with dedupe. This transport never replays. */
export async function runHostProtocol(
  input: Readable,
  output: Output,
  operation: {
    label: string;
    requestMethod: string;
    takeDiagnostics?: TakeHostDiagnostics;
    progressMethod?: string;
    /** Permit independently correlated execution requests within the same run. */
    parallelExecutions?: boolean;
    /** Cancellation must retain the host's eventual receipts and usage. */
    awaitCancellationReceipt?: boolean;
    errorData?: (error: unknown) => object | undefined;
    run(
      params: unknown,
      execute: HostExecute,
      signal: AbortSignal,
      onProgress: (event: unknown) => void,
    ): Promise<{ status: string }>;
  },
  signal?: AbortSignal,
): Promise<number> {
  const stream = output instanceof Writable ? output : undefined;
  if (stream && !stream.writable) {
    // destroy(error) records the error before Node emits it, even without close.
    if (stream.errored && !isErrored(stream)) stream.once("error", () => {});
    // Observe the caller's final writes without destroying or waiting on them.
    else if (stream.writableEnded && !stream.writableFinished)
      void finished(stream, { readable: false, cleanup: true }).catch(() => {});
    return 2;
  }
  const controller = new AbortController();
  let runId: string | number | undefined;
  let terminalCode: number | undefined;
  let completed = false;
  const pending = new Map<
    z.infer<typeof rpcId>,
    {
      flushed: boolean;
      acceptsPendingReview: boolean;
      resolve(value: unknown): void;
      reject(error: Error): void;
      onProgress?: (event: unknown) => void;
      cancel(): void;
      detach(): void;
    }
  >();
  const { promise: completion, resolve: resolveCompletion } =
    Promise.withResolvers<number>();
  const complete = (code: number) => {
    if (completed) return;
    completed = true;
    resolveCompletion(code);
  };
  const outputBlocked = () =>
    stream && (stream.writableLength > 0 || stream.writableNeedDrain);
  const stopOutput = () => {
    if (completed) return;
    complete(2);
    stream?.destroy();
  };
  const lines = createInterface({
    input,
    crlfDelay: Infinity,
    terminal: false,
  });
  const send = async (message: object, onFlushed?: () => void) => {
    // Optional metadata rides the required write. It never opens another
    // process or stream and cannot hold the protocol open at exit.
    let diagnostics: HostDiagnosticBatch | undefined;
    try {
      diagnostics = operation.takeDiagnostics?.(message);
    } catch {}
    const frame = diagnostics
      ? { ...message, cliDiagnostics: diagnostics }
      : message;
    const line = `${JSON.stringify(frame)}\n`;
    if (stream) {
      if (!stream.writable) throw new Error("Host output is closed.");
      await new Promise<void>((resolve, reject) => {
        // The run's outputClosed listener handles closure even if a write never drains.
        stream.write(line, (error) => {
          // Node can emit error/close before the rejected Promise is observed.
          // Record the failed write now, so the selected result cannot win.
          if (error) outputError(error);
          else onFlushed?.();
          error ? reject(error) : resolve();
        });
      });
    } else {
      output.write(line);
      onFlushed?.();
    }
  };
  const fail = (
    code: number,
    message: string,
    canWrite = true,
    data?: object,
  ) => {
    if (completed) return;
    if (terminalCode !== undefined) {
      if (!canWrite) stopOutput();
      return;
    }
    terminalCode = 2;
    controller.abort(new Error(message));
    for (const execution of pending.values()) {
      execution.detach();
      execution.reject(new Error(message));
    }
    // A peer that stopped reading cannot receive an error. Unblock both the
    // request write and completion instead of waiting for a write callback.
    if (!canWrite || outputBlocked()) return stopOutput();
    void send({
      jsonrpc: "2.0",
      id: runId ?? null,
      error: { code, message, ...(data === undefined ? {} : { data }) },
    })
      .catch(() => undefined)
      .then(() => complete(2));
  };
  const disconnected = () => {
    // Stdin EOF does not close stdout. If a terminal response is already being
    // written, its callback decides whether delivery succeeded.
    if (terminalCode === undefined)
      fail(-32000, "Host disconnected before the run completed.");
  };
  const inputError = (error: Error) => fail(-32000, error.message);
  const outputError = (error: Error) => fail(-32000, error.message, false);
  const outputClosed = () => outputError(new Error("Host output is closed."));
  const interrupted = () => {
    if (terminalCode !== undefined) stopOutput();
    else fail(-32800, `${operation.label} canceled.`);
  };
  const canceled = () => {
    // A terminal error aborts workers before its write drains. The host must
    // still be able to cancel that write.
    if (controller.signal.aborted && terminalCode === undefined) return;
    // A host can cancel the first request while another prompt is flushing.
    // If no request reached the host, there are no receipts to wait for.
    if (
      !operation.awaitCancellationReceipt ||
      terminalCode !== undefined ||
      (outputBlocked() &&
        (pending.size <= 1 ||
          ![...pending.values()].some((request) => request.flushed)))
    )
      return interrupted();
    controller.abort(new Error(`${operation.label} canceled.`));
    for (const execution of pending.values()) execution.cancel();
  };
  const execute: HostExecute = (
    id,
    params,
    onProgress,
    method = operation.requestMethod,
    requestSignal,
  ) => {
    if (terminalCode !== undefined || controller.signal.aborted)
      return Promise.reject(controller.signal.reason);
    if (requestSignal?.aborted) return Promise.reject(requestSignal.reason);
    if (pending.has(id) || (!operation.parallelExecutions && pending.size))
      return Promise.reject(new Error("Execution is already pending."));

    const { promise, resolve, reject } = Promise.withResolvers<unknown>();
    // A run cancellation can also abort each worker signal. Notify the host
    // once and keep the request pending until its final receipt arrives.
    let cancelSent = false;
    const cancel = () => {
      if (cancelSent || terminalCode !== undefined) return;
      cancelSent = true;
      void send({
        jsonrpc: "2.0",
        method: "execution.cancel",
        params: { requestId: id },
      }).catch(outputError);
    };
    const execution = {
      flushed: false,
      resolve,
      reject,
      onProgress,
      acceptsPendingReview:
        method === "review.run" &&
        acceptsPendingReview.safeParse(params).success,
      cancel,
      detach() {
        pending.delete(id);
        requestSignal?.removeEventListener("abort", cancel);
      },
    };
    pending.set(id, execution);
    requestSignal?.addEventListener("abort", cancel, { once: true });
    void send({ jsonrpc: "2.0", id, method, params }, () => {
      execution.flushed = true;
    }).catch(outputError);
    return promise;
  };
  input.on("error", inputError);
  input.on("close", disconnected);
  // Detach on first delivery because destroying native stdout can emit close again.
  stream?.once("close", outputClosed).once("finish", outputClosed);
  lines.on("close", disconnected);
  lines.on("error", inputError);
  output.on?.("error", outputError);
  signal?.addEventListener("abort", interrupted, { once: true });
  lines.on("line", (line) => {
    let message: unknown;
    try {
      message = JSON.parse(line);
    } catch {
      fail(-32700, "Invalid JSON.");
      return;
    }
    const cancel = cancellation.safeParse(message);
    if (cancel.success) {
      if (runId === undefined || cancel.data.params.id !== runId)
        fail(-32600, "Cancellation does not match the active run.");
      else canceled();
      return;
    }
    if (terminalCode !== undefined) return;
    const run = request.safeParse(message);
    if (run.success) {
      if (runId !== undefined) {
        fail(-32600, "Only one run request is allowed.");
        return;
      }
      runId = run.data.id;
      void operation
        .run(run.data.params, execute, controller.signal, (event) => {
          if (terminalCode === undefined)
            void send({
              jsonrpc: "2.0",
              method: operation.progressMethod ?? "scan.progress",
              params: { id: runId, event },
            }).catch(outputError);
        })
        .then(
          async (result) => {
            if (terminalCode !== undefined) return;
            const code = result.status === "completed" ? 0 : 1;
            terminalCode = code;
            try {
              await send({ jsonrpc: "2.0", id: runId, result }, () =>
                complete(code),
              );
            } catch {
              complete(2);
            }
          },
          (error: unknown) =>
            fail(
              -32602,
              error instanceof Error
                ? error.message
                : "Invalid run parameters.",
              true,
              operation.errorData?.(error),
            ),
        );
      return;
    }
    const event = progress.safeParse(message);
    if (event.success && operation.awaitCancellationReceipt) {
      const execution = pending.get(event.data.params.requestId);
      if (execution) {
        // Observer exceptions cannot interrupt execution. Stale IDs still fail.
        try {
          execution.onProgress?.(event.data.params.event);
        } catch {}
        return;
      }
    }
    const reply = response.safeParse(message);
    const execution = reply.success ? pending.get(reply.data.id) : undefined;
    if (
      !reply.success ||
      !execution ||
      ("reviewPending" in reply.data && !execution.acceptsPendingReview)
    ) {
      fail(
        -32600,
        `Malformed, unexpected, or mismatched ${operation.requestMethod === "review.run" ? "review" : "execution"} response.`,
      );
      return;
    }
    execution.detach();
    if ("error" in reply.data)
      execution.reject(new Error(reply.data.error.message));
    else if ("reviewPending" in reply.data)
      execution.resolve(new PendingReviewSubmission(reply.data.result));
    else execution.resolve(reply.data.result);
  });
  if (signal?.aborted) interrupted();
  if (input.readableEnded || input.destroyed) disconnected();
  try {
    return await completion;
  } finally {
    lines.removeAllListeners("line");
    lines.removeListener("close", disconnected);
    lines.removeListener("error", inputError);
    lines.close();
    input.pause();
    input.removeListener("error", inputError);
    input.removeListener("close", disconnected);
    stream?.off("close", outputClosed).off("finish", outputClosed);
    output.off?.("error", outputError);
    signal?.removeEventListener("abort", interrupted);
  }
}
