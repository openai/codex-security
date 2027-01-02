import { isErrored, type Readable, Writable } from "node:stream";
import { finished } from "node:stream/promises";
import {
  hostFrames,
  observeDestroyed,
  guardLateDestroyError,
} from "./host-streams.js";
import type { ReviewFeedback } from "./review-feedback.js";
import { z } from "zod";
import { duplicateJsonKey } from "./json-keys.js";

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
const validationHeader = z.object({
  id: rpcId,
  method: z.literal("review.validate"),
});
const validationEnvelope = envelope.extend({
  ...validationHeader.shape,
  params: z.unknown().optional(),
});
const validationParams = z.strictObject({
  requestId: z.string(),
  result: z.unknown(),
});
type Validation = {
  id: z.infer<typeof rpcId>;
  params: z.infer<typeof validationParams>;
};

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
  const stream = output instanceof Writable ? output : undefined;
  if (stream && !stream.writable) {
    // destroy(error) records the error before Node emits it, even without close.
    if (stream.errored && !isErrored(stream)) stream.once("error", () => {});
    // Observe the caller's final writes without destroying or waiting on them.
    else if (stream.writableEnded && !stream.writableFinished)
      void finished(stream, { readable: false, cleanup: true }).catch(() => {});
    return 2;
  }
  const { feedback } = operation;
  let validationIds: Set<string | number> | undefined;
  let writingValidation = false;
  let queuedValidation: Validation | undefined;
  let rejectedByHost = false;
  const controller = new AbortController();
  let runId: string | number | undefined;
  let state: "open" | "responding" | "finished" = "open";
  let pending:
    | {
        id: string;
        validate?: (value: unknown) => void;
        resolve(value: unknown): void;
        reject(error: Error): void;
        onProgress?: (event: unknown) => void;
      }
    | undefined;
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
  let activeRun: Promise<void> | undefined;
  const encode = (message: object) => {
    // Optional metadata rides the required write. It never opens another
    // process or stream and cannot hold the protocol open at exit.
    let diagnostics: HostDiagnosticBatch | undefined;
    try {
      diagnostics = operation.takeDiagnostics?.(message);
    } catch {}
    const frame = diagnostics
      ? { ...message, cliDiagnostics: diagnostics }
      : message;
    return `${JSON.stringify(frame)}\n`;
  };
  const send = async (message: object | string, onFlushed?: () => void) => {
    const line = typeof message === "string" ? message : encode(message);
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
    {
      canWrite = true,
      data,
      validationId,
    }: {
      canWrite?: boolean;
      data?: object;
      validationId?: string | number;
    } = {},
  ) => {
    if (state !== "open") {
      if (!canWrite) stopOutput();
      return;
    }
    state = "responding";
    data ??= feedback?.transportError(code, message, pending !== undefined);
    const error = new Error(message);
    controller.abort(error);
    pending?.reject(error);
    pending = undefined;
    // A peer that stopped reading cannot receive an error. Unblock both the
    // request write and completion instead of waiting for a write callback.
    if (!canWrite || (outputBlocked() && !writingValidation && !rejectedByHost))
      return stopOutput();
    const finish = () => complete(2);
    const reply = (id: string | number | null) => {
      let line: string;
      try {
        line = encode({ jsonrpc: "2.0", id, error: { code, message, data } });
      } catch {
        // JSON.parse can accept deeper diagnostic trees than JSON.stringify.
        line = encode({
          jsonrpc: "2.0",
          id,
          error: {
            code: -32603,
            message: "Host could not serialize error data.",
            data: feedback?.withoutDiagnostics(data),
          },
        });
      }
      return send(line);
    };
    // The writable preserves frame order, including a receipt already in flight.
    void (async () => {
      for (const id of new Set([queuedValidation?.id, validationId]))
        if (id !== undefined && id !== runId) await reply(id);
      await reply(runId ?? null);
    })().then(finish, finish);
  };
  const disconnected = () => {
    // Stdin EOF does not close stdout. If a terminal response is already being
    // written, its callback decides whether delivery succeeded.
    // After a final validation reply the review may still be completing.
    // The next execute call checks for EOF before starting a follow-up.
    if (feedback?.enabled && !pending) return;
    fail(-32000, "Host disconnected before the run completed.");
  };
  const inputError = (error: Error) => fail(-32000, error.message);
  const outputError = (error: Error) =>
    fail(-32000, error.message, { canWrite: false });
  const outputClosed = () => outputError(new Error("Host output is closed."));
  const interrupted = () => {
    if (state !== "open") stopOutput();
    else fail(-32800, `${operation.label} canceled.`);
  };
  const canceled = () => {
    if (rejectedByHost && !outputBlocked()) return;
    if (
      !operation.awaitCancellationReceipt ||
      state !== "open" ||
      outputBlocked()
    )
      return interrupted();
    if (controller.signal.aborted) return;
    controller.abort(new Error(`${operation.label} canceled.`));
    if (pending)
      void send({
        jsonrpc: "2.0",
        method: "execution.cancel",
        params: { requestId: pending.id },
      }).catch(outputError);
  };
  const checkSubmission = ({ id, params }: Validation) => {
    const reject = (message: string) =>
      fail(-32600, message, { validationId: id });
    if (!feedback || !pending?.validate || pending.id !== params.requestId)
      return reject("Validation does not match the active review.");
    if (!validationIds) {
      void send({
        jsonrpc: "2.0",
        id,
        error: {
          code: -32601,
          message: "Review validation was not advertised.",
        },
      }).catch(outputError);
      return;
    }
    if (validationIds.has(id)) return reject("Validation ID was already used.");
    if (writingValidation) {
      if (queuedValidation)
        return reject(
          "Wait for the validation response before sending another request.",
        );
      queuedValidation = { id, params };
      return;
    }
    validationIds.add(id);
    try {
      const result = feedback.validate(pending.validate, params.result);
      const receipt = encode({ jsonrpc: "2.0", id, result });
      writingValidation = true;
      void send(receipt).then(() => {
        writingValidation = false;
        const next = queuedValidation;
        queuedValidation = undefined;
        if (next && state === "open") checkSubmission(next);
      }, outputError);
    } catch (error) {
      const failure = feedback.failure(error);
      fail(failure.code, failure.data.message, {
        data: failure.data,
        validationId: id,
      });
    }
  };
  const frames = hostFrames(feedback?.lineFeedOnly ?? false, (line) => {
    if (line === undefined)
      return fail(-32700, "Invalid UTF-8 or oversized JSON frame.");
    let message: unknown;
    try {
      message = JSON.parse(line);
    } catch {
      fail(-32700, "Invalid JSON.");
      return;
    }
    const header =
      feedback && runId !== undefined
        ? validationHeader.safeParse(message).data
        : undefined;
    if (header && validationIds && feedback) feedback.enabled = true;
    if (feedback && duplicateJsonKey(line) !== undefined)
      return fail(-32600, "Duplicate JSON key in deduplication frame.", {
        validationId: header?.id,
      });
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
      activeRun = operation
        .run(
          run.data.params,
          (id, params, onProgress, review) => {
            const { method = operation.requestMethod, validate } = review ?? {};
            if (input.destroyed || input.readableEnded)
              fail(-32000, "Host disconnected before the run completed.");
            if (state !== "open" || controller.signal.aborted)
              return Promise.reject(controller.signal.reason);
            if (pending)
              return Promise.reject(new Error("Execution is already pending."));
            return new Promise((resolve, reject) => {
              pending = {
                id,
                resolve,
                reject,
                onProgress,
                validate,
              };
              const advertise =
                feedback?.lineFeedOnly === true && validate !== undefined;
              if (advertise) validationIds ??= new Set();
              void send({
                jsonrpc: "2.0",
                id,
                method,
                params,
                ...(advertise ? { capabilities: { reviewValidation: 1 } } : {}),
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
    if (header) {
      if (header.id === runId)
        return fail(-32600, "Validation ID conflicts with the active run.");
      const frame = validationEnvelope.safeParse(message);
      if (!frame.success)
        return fail(-32600, "Malformed validation request.", {
          validationId: header.id,
        });
      const params = validationParams.safeParse(frame.data.params);
      if (!params.success)
        return fail(-32602, "Invalid validation parameters.", {
          validationId: header.id,
        });
      return checkSubmission({ id: header.id, params: params.data });
    }
    const reply = response.safeParse(message);
    if (
      !reply.success ||
      !pending ||
      reply.data.id !== pending.id ||
      ("reviewPending" in reply.data && !pending.validate)
    ) {
      fail(
        -32600,
        `Malformed, unexpected, or mismatched ${operation.requestMethod === "review.run" ? "review" : "execution"} response.`,
      );
      return;
    }
    if (queuedValidation && !("error" in reply.data))
      return fail(-32600, "Final response overtook pending validation.");
    const execution = pending;
    pending = undefined;
    if ("error" in reply.data) {
      const { error } = reply.data;
      execution.reject(new Error(error.message));
      const data = feedback?.rejection(error);
      if (data) {
        rejectedByHost = true;
        fail(error.code, error.message, { data });
      }
    } else if ("reviewPending" in reply.data)
      execution.resolve(new PendingReviewSubmission(reply.data.result));
    else execution.resolve(reply.data.result);
  });
  const onEnd = () => {
    frames.end();
    disconnected();
  };
  input.on("error", inputError);
  const stopInput = observeDestroyed(input, disconnected);
  const stopStream = stream && observeDestroyed(stream, outputClosed, true);
  stream?.once("finish", outputClosed);
  output.on?.("error", outputError);
  signal?.addEventListener("abort", interrupted, { once: true });
  if (signal?.aborted) interrupted();
  else if (input.readableEnded || input.destroyed) disconnected();
  else input.on("end", onEnd).on("data", frames.push);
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
    stopInput();
    stopStream?.();
    input.off("end", onEnd).off("data", frames.push);
    input.pause();
    guardLateDestroyError(input);
    guardLateDestroyError(stream);
    input.off("error", inputError);
    stream?.off("finish", outputClosed);
    output.off?.("error", outputError);
    signal?.removeEventListener("abort", interrupted);
  }
}
