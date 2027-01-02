import { createInterface } from "node:readline";
import { isErrored, type Readable, Transform, Writable } from "node:stream";
import { finished } from "node:stream/promises";
import { z } from "zod";

const rpcId = z.union([z.string(), z.int()]);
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
      code: z.int(),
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
    /** Scan cancellation must retain the host's eventual receipt and usage. */
    awaitCancellationReceipt?: boolean;
    /** Deep runs can overlap execution requests and workspace cleanup. */
    allowConcurrentExecutions?: boolean | ((params: unknown) => boolean);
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
  let state: "open" | "responding" | "finished" = "open";
  const pending = new Map<
    string,
    {
      acceptsPendingReview: boolean;
      resolve(value: unknown): void;
      reject(error: Error): void;
      onProgress?: (event: unknown) => void;
      cancel(): void;
      cleanup(): void;
    }
  >();
  const { promise: completion, resolve: resolveCompletion } =
    Promise.withResolvers<number>();
  const complete = (code: number) => {
    if (state === "finished") return;
    state = "finished";
    resolveCompletion(code);
  };
  const outputBlocked = () =>
    stream && (stream.writableLength > 0 || stream.writableNeedDrain);
  const stopOutput = () => {
    if (state === "finished") return;
    complete(2);
    stream?.destroy();
  };
  // readline alone silently substitutes U+FFFD in request IDs and paths.
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  const decode = (chunk?: Buffer) => {
    try {
      return decoder.decode(chunk, { stream: chunk !== undefined });
    } catch {
      fail(-32700, "Invalid UTF-8.");
      return "";
    }
  };
  const decoded = new Transform({
    transform(chunk: Buffer, _encoding, done) {
      // Deliver each complete record before decoding the next. An invalid
      // suffix must not discard a receipt that arrived in the same read.
      let start = 0;
      for (let i = 0; i < chunk.length; i++) {
        if (chunk[i] !== 10 && chunk[i] !== 13) continue;
        this.push(decode(chunk.subarray(start, i + 1)));
        start = i + 1;
      }
      done(null, decode(chunk.subarray(start)));
    },
    flush: (done) => done(null, decode()),
  });
  let activeRun: Promise<void> | undefined;
  const lines = createInterface({
    input: decoded,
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
    if (state !== "open") {
      if (!canWrite) stopOutput();
      return;
    }
    state = "responding";
    const error = new Error(message);
    controller.abort(error);
    for (const execution of pending.values()) {
      execution.cleanup();
      execution.reject(error);
    }
    pending.clear();
    // A peer that stopped reading cannot receive an error. Unblock both the
    // request write and completion instead of waiting for a write callback.
    if (!canWrite || outputBlocked()) return stopOutput();
    const finish = () => complete(2);
    void send({
      jsonrpc: "2.0",
      id: runId ?? null,
      error: { code, message, ...(data === undefined ? {} : { data }) },
    }).then(finish, finish);
  };
  const disconnected = () => {
    // Stdin EOF does not close stdout. If a terminal response is already being
    // written, its callback decides whether delivery succeeded.
    fail(-32000, "Host disconnected before the run completed.");
  };
  const inputError = (error: Error) => fail(-32000, error.message);
  const outputError = (error: Error) => fail(-32000, error.message, false);
  const outputClosed = () => outputError(new Error("Host output is closed."));
  const interrupted = () => {
    if (state !== "open") stopOutput();
    else fail(-32800, `${operation.label} canceled.`);
  };
  const canceled = () => {
    if (
      !operation.awaitCancellationReceipt ||
      state !== "open" ||
      outputBlocked()
    )
      return interrupted();
    if (controller.signal.aborted) return;
    controller.abort(new Error(`${operation.label} canceled.`));
    for (const execution of pending.values()) execution.cancel();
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
    if (state !== "open") return;
    const run = request.safeParse(message);
    if (run.success) {
      if (runId !== undefined) {
        fail(-32600, "Only one run request is allowed.");
        return;
      }
      runId = run.data.id;
      const allowConcurrent =
        typeof operation.allowConcurrentExecutions === "function"
          ? operation.allowConcurrentExecutions(run.data.params)
          : operation.allowConcurrentExecutions === true;
      activeRun = operation
        .run(
          run.data.params,
          (
            id,
            params,
            onProgress,
            method = operation.requestMethod,
            requestSignal,
          ) => {
            if (
              state !== "open" ||
              (controller.signal.aborted && method !== "execution.release")
            )
              return Promise.reject(controller.signal.reason);
            if (requestSignal?.aborted && method !== "execution.release")
              return Promise.reject(requestSignal.reason);
            if (pending.has(id))
              return Promise.reject(
                new Error("Execution request ID is already pending."),
              );
            if (pending.size && !allowConcurrent)
              return Promise.reject(new Error("Execution is already pending."));
            return new Promise((resolve, reject) => {
              let cancellationSent = false;
              const cancel = () => {
                if (
                  cancellationSent ||
                  method !== "execution.run" ||
                  state !== "open"
                )
                  return;
                cancellationSent = true;
                void send({
                  jsonrpc: "2.0",
                  method: "execution.cancel",
                  params: { requestId: id },
                }).catch(outputError);
              };
              pending.set(id, {
                resolve,
                reject,
                onProgress,
                cancel,
                cleanup: () =>
                  requestSignal?.removeEventListener("abort", cancel),
                acceptsPendingReview:
                  method === "review.run" &&
                  acceptsPendingReview.safeParse(params).success,
              });
              requestSignal?.addEventListener("abort", cancel, { once: true });
              void send({
                jsonrpc: "2.0",
                id,
                method,
                params,
              }).catch(outputError);
            });
          },
          controller.signal,
          (event) => {
            if (state === "open")
              void send({
                jsonrpc: "2.0",
                method: operation.progressMethod ?? "scan.progress",
                params: { id: runId, event },
              }).catch(outputError);
          },
        )
        .then(
          (result) => {
            if (state !== "open") return;
            const code = result.status === "completed" ? 0 : 1;
            state = "responding";
            void send({ jsonrpc: "2.0", id: runId, result }, () =>
              complete(code),
            ).catch(() => complete(2));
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
    const progressExecution = event.success
      ? pending.get(event.data.params.requestId)
      : undefined;
    if (
      event.success &&
      operation.awaitCancellationReceipt &&
      progressExecution
    ) {
      // Optional progress must never interrupt execution, including bad events
      // or host observer exceptions. Correlation still rejects stale messages.
      try {
        progressExecution.onProgress?.(event.data.params.event);
      } catch {}
      return;
    }
    const reply = response.safeParse(message);
    const execution =
      reply.success && typeof reply.data.id === "string"
        ? pending.get(reply.data.id)
        : undefined;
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
    pending.delete(String(reply.data.id));
    execution.cleanup();
    if ("error" in reply.data)
      execution.reject(new Error(reply.data.error.message));
    else if ("reviewPending" in reply.data)
      execution.resolve(new PendingReviewSubmission(reply.data.result));
    else execution.resolve(reply.data.result);
  });
  if (signal?.aborted) interrupted();
  else input.pipe(decoded);
  if (input.readableEnded || input.destroyed) disconnected();
  try {
    const code = await completion;
    // A rejected execution can still be saving terminal status and usage.
    // Give it the same grace period as CLI child termination, even if the
    // operation ignores cancellation or the host has stopped reading.
    if (code === 2 && activeRun) {
      const { promise, resolve } = Promise.withResolvers<void>();
      const deadline = setTimeout(resolve, 1_000);
      try {
        await Promise.race([activeRun, promise]);
      } finally {
        clearTimeout(deadline);
      }
    }
    return code;
  } finally {
    for (const execution of pending.values()) execution.cleanup();
    lines.removeAllListeners("line");
    lines.removeListener("close", disconnected);
    lines.removeListener("error", inputError);
    lines.close();
    input.unpipe(decoded);
    decoded.destroy();
    input.pause();
    input.removeListener("error", inputError);
    input.removeListener("close", disconnected);
    stream?.off("close", outputClosed).off("finish", outputClosed);
    output.off?.("error", outputError);
    signal?.removeEventListener("abort", interrupted);
  }
}
