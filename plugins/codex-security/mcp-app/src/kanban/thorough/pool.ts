import { runCodexTicket, type CodexTicketOptions } from "../codex-worker.ts";
import { newId } from "../types.ts";
import { message } from "../worker/files.ts";

export type PoolResult = {
  budget: {
    maxReviews: number;
    attempted: number;
    finished: number;
    failed: number;
    cancelled?: number;
  };
  interruption?: { message: string; ticketId?: string };
};

// A failed write can wrap the provider diagnostic and the storage error.
export function diagnostic(error: unknown): string {
  return error instanceof AggregateError
    ? [error.message, ...error.errors.map(diagnostic)].join("\n")
    : message(error);
}

type PoolOptions = Pick<
  CodexTicketOptions,
  "connection" | "boardId" | "executor" | "signal" | "workingDirectory"
> & {
  /** Probe these stages in priority order whenever a worker becomes available. */
  stages: Record<string, CodexTicketOptions["prepare"]>;
  maxReviews: number;
  concurrency: number;
};

/** The budget counts claims, including attempts rejected during preparation or
 * validation. Each claim runs at most one Codex turn. When other workers own
 * all available work, return so the caller can resume from the board later. */
export async function runPool(options: PoolOptions): Promise<PoolResult> {
  const { maxReviews, concurrency } = options;
  for (const n of [maxReviews, concurrency])
    if (!Number.isSafeInteger(n) || n < 1)
      throw new Error("Expected a positive worker count and review budget.");
  const stop = new AbortController();
  const signal = AbortSignal.any([stop.signal, options.signal]);
  const stages = Object.entries(options.stages);
  const worker = "codex-security-" + newId();
  const active = new Set<Promise<void>>();
  let attempted = 0,
    finished = 0,
    failed = 0,
    cancelled = 0;
  let interruption: PoolResult["interruption"];
  let changed = Promise.withResolvers<void>();

  function launch() {
    const admitted = Promise.withResolvers<boolean>();
    const next = async () => {
      let ticketId: string | undefined;
      let enteredPreparation = false;
      try {
        for (const [stage, prepare] of stages) {
          const result = await runCodexTicket({
            ...options,
            signal,
            worker,
            stage,
            onClaim(id) {
              ticketId = id;
              attempted++;
              admitted.resolve(true);
            },
            prepare(claim, signal) {
              enteredPreparation = true;
              return prepare(claim, signal);
            },
          });
          if (result) {
            finished++;
            return;
          }
        }
      } catch (error) {
        if (ticketId) {
          if (signal.aborted && error === signal.reason) cancelled++;
          else failed++;
        }
        if (signal.aborted) return;
        // An ordinary bad receipt already has its failure recorded on the
        // ticket. Policy refusals and store errors must stop the entire pool.
        if (
          !enteredPreparation ||
          error instanceof AggregateError ||
          options.executor.isNonRetryable?.(error)
        ) {
          interruption = { message: diagnostic(error), ticketId };
          // A released sibling’s Activity should say why it was cancelled
          // without attributing another ticket’s refusal to its own turn.
          stop.abort(
            new Error(
              ticketId
                ? "Scan stopped on ticket " + ticketId + "."
                : "Scan stopped before another ticket could be claimed.",
              { cause: error },
            ),
          );
        }
      }
    };
    const task = next().finally(() => {
      active.delete(task);
      changed.resolve();
      changed = Promise.withResolvers<void>();
      admitted.resolve(false);
    });
    active.add(task);
    return admitted.promise;
  }

  // Admit one claim before starting another slot. An idle board needs one
  // probe even if the requested concurrency is much larger than the queue.
  try {
    while (!signal.aborted && attempted < maxReviews) {
      if (active.size >= concurrency) {
        await changed.promise;
        continue;
      }
      const settled = finished + failed;
      if (await launch()) continue;
      if (signal.aborted) break;
      // A sibling may have unblocked a new stage while this probe ran.
      if (finished + failed !== settled) continue;
      if (!active.size) break;
      await changed.promise;
    }
  } finally {
    // Wait for the last reader before its owner disposes the source snapshot.
    await Promise.all(active);
  }
  // Honor caller cancellation. After an internal stop the caller is still
  // waiting for the checked result of the work it already authorized.
  options.signal.throwIfAborted();
  return {
    budget: {
      maxReviews,
      attempted,
      finished,
      failed,
      ...(cancelled && { cancelled }),
    },
    interruption,
  };
}
