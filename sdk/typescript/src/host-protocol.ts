import { type Readable, Writable } from "node:stream";
import { z } from "zod";
import type { ReviewFeedback } from "./review-feedback.js";
import {
  guardLateDestroyError,
  observeDestroyed,
  hostFrames,
} from "./host-streams.js";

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
const validationEnvelope = z.object({
  id: rpcId,
  method: z.literal("review.validate"),
  params: z.object({ requestId: z.string() }).optional().catch(undefined),
});
const validationRequest = envelope.extend({
  id: rpcId,
  method: z.literal("review.validate"),
  params: z.strictObject({ requestId: z.string(), result: z.unknown() }),
});
const validationRequestEnvelope = validationRequest.extend({
  params: z.unknown().optional(),
});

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
  review?: { method?: string; validate?: (value: unknown) => void },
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
    feedback?: ReviewFeedback;
    /** Scan cancellation must retain the host's eventual receipt and usage. */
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
  const { feedback } = operation;
  const lineFeedOnly = feedback?.lineFeedOnly ?? false;
  const writeStream = output instanceof Writable ? output : undefined;
  const controller = new AbortController();
  let runId: string | number | undefined;
  let terminalCode: number | undefined;
  let terminalWriteStarted = false;
  let preserveTerminalOnEof = false;
  let preserveTerminalOnCancel = false;
  let completed = false;
  let validationAdvertised = false;
  let validationWriting = false;
  const flushFeedback = () => feedback?.enabled || validationWriting;
  const feedbackOutput = () => lineFeedOnly || flushFeedback();
  const validationIds = new Set<string | number>();
  let validationFlush: Promise<void> | undefined;
  let queuedValidation: z.infer<typeof validationRequest> | undefined;
  let inputClosed = false;
  let peerReadReview = false;
  let inputFailure: Error | undefined;
  const pendingOutputWrites = new Set<() => void>();
  let inputEvents: (() => void)[] | undefined;
  const receive = (event: () => void) => {
    if (inputEvents) return void inputEvents.push(event);
    inputEvents = [event];
    try {
      for (const next of inputEvents) next();
    } finally {
      inputEvents = undefined;
    }
  };
  const disconnectMessage = () =>
    inputFailure?.message ??
    input.errored?.message ??
    "Host disconnected before the run completed.";
  let settlingReply = false;
  let disconnectScheduled = false;
  const nonterminalWrites = new Set<Promise<void>>();
  let pending:
    | {
        id: string;
        resolve(value: unknown): void;
        reject(error: Error): void;
        onProgress?: (event: unknown) => void;
        acceptsPendingReview: boolean;
        validate?: (value: unknown) => void;
      }
    | undefined;
  const { promise: completion, resolve: resolveCompletion } =
    Promise.withResolvers<number>();
  const complete = (code: number) => {
    if (completed) return;
    completed = true;
    resolveCompletion(code);
  };
  const hasBackpressure = () =>
    Boolean(writeStream?.writableLength || writeStream?.writableNeedDrain);
  const hasBlockedWrite = () => nonterminalWrites.size > 0 && hasBackpressure();
  const stopOutput = (code: number) => {
    if (completed) return;
    complete(code);
    // Native stdout can emit close again when destroyed from its close listener.
    outputObserver?.();
    writeStream?.destroy();
  };
  const encode = (message: object) => {
    // Optional diagnostics ride the required write and never hold the stream open.
    let diagnostics: HostDiagnosticBatch | undefined;
    try {
      diagnostics = operation.takeDiagnostics?.(message);
    } catch {}
    return (
      JSON.stringify(
        diagnostics ? { ...message, cliDiagnostics: diagnostics } : message,
      ) + "\n"
    );
  };
  const write = async (
    frame: string | object,
    onFlushed?: () => void,
    nonterminal = false,
  ) => {
    if (completed) return;
    const line = typeof frame === "string" ? frame : encode(frame);
    if (!writeStream) {
      output.write(line);
      onFlushed?.();
      return;
    }
    if (writeStream.destroyed) throw new Error("Host output is closed.");
    const { promise, resolve, reject } = Promise.withResolvers<void>();
    const settle = (error?: Error | null) => {
      if (!pendingOutputWrites.delete(closed)) return;
      nonterminalWrites.delete(promise);
      if (error) {
        outputError(error);
        reject(error);
      } else {
        onFlushed?.();
        resolve();
      }
    };
    const closed = () => settle(new Error("Host output closed during write."));
    pendingOutputWrites.add(closed);
    if (nonterminal) nonterminalWrites.add(promise);
    try {
      writeStream.write(line, settle);
    } catch (cause) {
      settle(cause instanceof Error ? cause : new Error(String(cause)));
    }
    return promise;
  };
  const fail = (
    code: number,
    message: string,
    {
      canWrite = true,
      data,
      validationId,
      flushBuffered = flushFeedback(),
    }: {
      canWrite?: boolean;
      data?: object | undefined;
      validationId?: string | number | undefined;
      flushBuffered?: boolean;
    } = {},
  ) => {
    if (completed) return;
    if (writeStream?.destroyed) canWrite = false;
    if (terminalCode !== undefined) {
      if (!canWrite) stopOutput(2);
      return;
    }
    terminalCode = 2;
    const receiptIds = new Set([queuedValidation?.id, validationId]);
    queuedValidation = undefined;
    data ??= feedback?.transportError(code, message, pending !== undefined);
    controller.abort(new Error(message));
    pending?.reject(new Error(message));
    pending = undefined;
    // A peer that stopped reading cannot receive an error. Unblock both the
    // request write and completion instead of waiting for a write callback.
    if (!canWrite || (!flushBuffered && hasBackpressure()))
      return stopOutput(2);
    void (async () => {
      const terminal = (id: string | number | null) => {
        const error = { code, message, data };
        try {
          return encode({ jsonrpc: "2.0", id, error });
        } catch {
          const message = "Host could not serialize error data.";
          const safe = feedback?.withoutDiagnostics(data);
          const fallback = {
            code: -32603,
            message,
            data: safe ?? feedback?.transportError(-32603, message, false),
          };
          const compact = () => encode({ jsonrpc: "2.0", id, error: fallback });
          try {
            return compact();
          } catch {
            // The host message itself may exceed the runtime's string limit.
            if (safe) safe.message = message;
            return compact();
          }
        }
      };
      preserveTerminalOnCancel =
        peerReadReview || validationWriting || settlingReply || code === -32800;
      preserveTerminalOnEof =
        preserveTerminalOnCancel ||
        (flushBuffered && !inputClosed) ||
        !hasBlockedWrite();
      if (feedbackOutput()) await Promise.all(nonterminalWrites);
      for (const id of receiptIds)
        if (id !== undefined && id !== runId) await write(terminal(id));
      terminalWriteStarted = true;
      await write(terminal(runId ?? null));
    })()
      .catch(() => undefined)
      .then(() => complete(2));
  };
  const failDisconnected = (flushBuffered: boolean) =>
    fail(-32000, disconnectMessage(), { flushBuffered });
  const disconnected = async (
    flushBuffered = validationWriting,
    observed = false,
  ) => {
    inputClosed = true;
    if (lineFeedOnly && pending && hasBlockedWrite()) {
      // An unterminated response never counts as accepted. A matching ID
      // still tells us whether the peer read the blocked request.
      try {
        const frame: unknown = JSON.parse(frames.remaining() ?? "");
        const id =
          validationEnvelope.safeParse(frame).data?.params?.requestId ??
          response.safeParse(frame).data?.id;
        peerReadReview ||= id === pending.id;
      } catch {}
    }
    flushBuffered ||= peerReadReview;
    if (!observed && input.destroyed && !input.closed && !input.errored) {
      if (runId !== undefined) return void (await completion);
      await new Promise<void>((resolve) => setImmediate(resolve));
    }
    if (terminalCode === undefined && !settlingReply && !preserveTerminalOnEof)
      return failDisconnected(flushBuffered);
    if (disconnectScheduled) return;
    disconnectScheduled = true;
    // Let selected answers settle; EOF must still interrupt uncorrelated blocked writes.
    setImmediate(() => {
      disconnectScheduled = false;
      if (
        terminalCode !== undefined &&
        nonterminalWrites.size > 0 &&
        (!preserveTerminalOnEof ||
          (!preserveTerminalOnCancel &&
            input.destroyed &&
            !input.readableEnded))
      )
        fail(-32000, disconnectMessage(), { canWrite: false });
      else if (terminalCode === undefined && !preserveTerminalOnEof)
        failDisconnected(settlingReply && flushFeedback());
    });
  };
  const inputError = (error: Error) =>
    receive(() => {
      inputFailure = error;
      void disconnected(validationWriting, true);
    });
  const outputError = (error: Error) =>
    fail(-32000, error.message, { canWrite: false });
  const outputClosed = () => {
    for (const close of pendingOutputWrites) close();
    outputError(new Error("Host output is closed."));
  };
  const cancelMessage = `${operation.label} canceled.`;
  const failCanceled = (flushBuffered: boolean) =>
    fail(-32800, cancelMessage, { flushBuffered });
  const interrupted = () => {
    if (terminalCode !== undefined) stopOutput(2);
    else failCanceled(false);
  };
  const canceled = () => {
    if (terminalCode !== undefined) {
      if (
        !feedbackOutput() ||
        terminalWriteStarted ||
        (!preserveTerminalOnCancel && hasBlockedWrite())
      )
        stopOutput(2);
      return;
    }
    if (!operation.awaitCancellationReceipt || hasBackpressure())
      return failCanceled(validationWriting || settlingReply);
    if (controller.signal.aborted) return;
    controller.abort(new Error(cancelMessage));
    if (pending)
      void write({
        jsonrpc: "2.0",
        method: "execution.cancel",
        params: { requestId: pending.id },
      }).catch(outputError);
  };
  input.prependListener("error", inputError);
  const inputClose = () =>
    receive(() => void disconnected(validationWriting, true));
  const inputObserver = observeDestroyed(input, inputClose);
  const outputObserver =
    writeStream && observeDestroyed(writeStream, outputClosed, true);
  output.on?.("error", outputError);
  signal?.addEventListener("abort", interrupted, { once: true });
  const frames = hostFrames(lineFeedOnly, (line) => {
    let message: unknown;
    try {
      message = JSON.parse(line ?? "");
    } catch {
      return fail(-32700, "Invalid JSON.");
    }
    onMessage(message);
  });
  const onMessage = (message: unknown) => {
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
      if (inputClosed || input.destroyed) return void disconnected();
      if (runId !== undefined) {
        fail(-32600, "Only one run request is allowed.");
        return;
      }
      runId = run.data.id;
      void operation
        .run(
          run.data.params,
          async (id, params, onProgress, review) => {
            const { method = operation.requestMethod, validate } = review ?? {};
            if (validationFlush) await validationFlush;
            if (terminalCode !== undefined || controller.signal.aborted)
              throw controller.signal.reason;
            if (inputClosed || input.destroyed || input.readableEnded) {
              await disconnected();
              failDisconnected(flushFeedback());
              throw controller.signal.reason;
            }
            if (pending) throw new Error("Execution is already pending.");
            return new Promise((resolve, reject) => {
              settlingReply = false;
              peerReadReview = false;
              pending = {
                id,
                resolve,
                reject,
                onProgress,
                validate,
                acceptsPendingReview:
                  method === "review.run" &&
                  acceptsPendingReview.safeParse(params).success,
              };
              validationIds.clear();
              const advertise = lineFeedOnly && validate !== undefined;
              validationAdvertised ||= advertise;
              void write(
                {
                  jsonrpc: "2.0",
                  id,
                  method,
                  params,
                  ...(advertise
                    ? { capabilities: { reviewValidation: 1 } }
                    : {}),
                },
                undefined,
                true,
              ).catch(outputError);
            });
          },
          controller.signal,
          (event) => {
            if (terminalCode === undefined)
              void write({
                jsonrpc: "2.0",
                method: operation.progressMethod ?? "scan.progress",
                params: { id: runId, event },
              }).catch(outputError);
          },
        )
        .then(
          async (result) => {
            if (terminalCode !== undefined) return;
            preserveTerminalOnEof = true;
            preserveTerminalOnCancel = !pending;
            if (validationWriting) {
              await validationFlush;
              if (terminalCode !== undefined) return;
            }
            const code = result.status === "completed" ? 0 : 1;
            terminalCode = code;
            try {
              terminalWriteStarted = true;
              await write({ jsonrpc: "2.0", id: runId, result }, () =>
                complete(code),
              );
            } catch {
              complete(2);
            }
          },
          (error: unknown) => {
            const failure = feedback?.enabled
              ? feedback.failure(error)
              : undefined;
            fail(
              failure?.code ?? -32602,
              failure?.data.message ??
                (error instanceof Error
                  ? error.message
                  : "Invalid run parameters."),
              { data: failure?.data ?? operation.errorData?.(error) },
            );
          },
        );
      return;
    }
    const event = progress.safeParse(message);
    if (
      event.success &&
      operation.awaitCancellationReceipt &&
      pending &&
      event.data.params.requestId === pending.id
    ) {
      // Optional progress must never interrupt execution, including bad events
      // or host observer exceptions. Correlation still rejects stale messages.
      try {
        pending.onProgress?.(event.data.params.event);
      } catch {}
      return;
    }
    const validationHeader =
      runId !== undefined &&
      feedback &&
      validationEnvelope.safeParse(message).data;
    if (validationHeader && feedback) {
      const { id: validationId, params } = validationHeader;
      const reject = (message: string, code = -32600) =>
        fail(code, message, { validationId, flushBuffered: true });
      if (validationAdvertised) feedback.enabled = true;
      if (validationId === runId)
        return reject("Validation ID conflicts with the active run.");
      if (pending && pending.id === params?.requestId) peerReadReview = true;
      const validation = validationRequest.safeParse(message);
      if (!validation.success)
        return validationRequestEnvelope.safeParse(message).success
          ? reject("Invalid validation parameters.", -32602)
          : reject("Malformed validation request.");
      if (!pending?.validate || validation.data.params.requestId !== pending.id)
        return reject("Validation does not match the active review.");
      if (!validationAdvertised) {
        // An unsolicited preflight must not change a legacy session.
        void write({
          jsonrpc: "2.0",
          id: validationId,
          error: {
            code: -32601,
            message: "Review validation was not advertised.",
          },
        }).catch(outputError);
        return;
      }
      if (validationIds.has(validationId))
        return reject("Validation ID was already used.");
      if (validationWriting) {
        if (queuedValidation)
          return reject(
            "Wait for the validation response before sending another request.",
          );
        queuedValidation = validation.data;
        return;
      }
      try {
        const result = feedback.validate(
          pending.validate,
          validation.data.params.result,
        );
        const receipt =
          JSON.stringify({ jsonrpc: "2.0", id: validationId, result }) + "\n";
        validationWriting = true;
        validationIds.add(validationId);
        validationFlush = write(
          receipt,
          () =>
            queueMicrotask(() => {
              if (inputClosed || input.destroyed || input.readableEnded)
                return void disconnected(true);
              validationWriting = false;
              const queued = queuedValidation;
              queuedValidation = undefined;
              if (queued !== undefined) onMessage(queued);
            }),
          true,
        ).catch(outputError);
      } catch (error) {
        const failure =
          error instanceof Error
            ? error
            : new Error("Review validation failed.");
        fail(-32603, failure.message, {
          data: feedback.failure(failure).data,
          validationId,
          flushBuffered: true,
        });
      }
      return;
    }
    const reply = response.safeParse(message);
    if (
      !reply.success ||
      !pending ||
      reply.data.id !== pending.id ||
      ("reviewPending" in reply.data && !pending.acceptsPendingReview)
    ) {
      fail(
        -32600,
        `Malformed, unexpected, or mismatched ${operation.requestMethod === "review.run" ? "review" : "execution"} response.`,
      );
      return;
    }
    if (!("error" in reply.data) && queuedValidation !== undefined)
      return fail(-32600, "Final response overtook pending validation.", {
        flushBuffered: true,
      });
    const execution = pending;
    pending = undefined;
    if ("error" in reply.data) {
      const { error } = reply.data;
      const data = feedback?.rejection(error);
      execution.reject(new Error(error.message));
      if (data) {
        peerReadReview = true;
        fail(error.code, error.message, { data, flushBuffered: true });
      }
      return;
    }
    settlingReply = feedback?.enabled === true;
    if ("reviewPending" in reply.data)
      execution.resolve(new PendingReviewSubmission(reply.data.result));
    else execution.resolve(reply.data.result);
  };
  const onData = (chunk: Buffer | string) =>
    receive(() => {
      if (!inputClosed) frames.push(chunk);
    });
  const onEnd = () =>
    receive(() => {
      if (!inputClosed && !settlingReply) frames.end();
      void disconnected(validationWriting, true);
    });
  input.on("data", onData).on("end", onEnd);
  if (signal?.aborted) interrupted();
  if (input.readableEnded || input.destroyed) disconnected();
  input.resume();
  try {
    return await completion;
  } finally {
    inputObserver();
    outputObserver?.();
    for (const close of pendingOutputWrites) close();
    input.off("data", onData).off("end", onEnd);
    input.pause();
    if (!inputFailure) guardLateDestroyError(input);
    guardLateDestroyError(writeStream);
    input.removeListener("error", inputError);
    output.off?.("error", outputError);
    signal?.removeEventListener("abort", interrupted);
  }
}
