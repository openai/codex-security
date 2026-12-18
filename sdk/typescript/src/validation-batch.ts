import { hash } from "node:crypto";
import { realpath } from "node:fs/promises";
import { join } from "node:path";
import { commandGitProtectionRoots } from "./local-git-metadata.js";
import {
  canonicalConfigPath,
  codexSecurityStateDirectory,
  requireOutputOutsideRepositories,
} from "./runtime.js";
import { withPublicationLock } from "./publication-state.js";
import type { ValidationItemRecord } from "./validation-provider.js";
import { waitForRetry } from "./deduplication/retry.js";

/** Never read or write submission receipts in the scanned checkout or Git metadata. */
export async function submissionState(
  provider: "continuum" | "tenzai",
  path: string,
  signal?: AbortSignal,
  options?: { environment?: NodeJS.ProcessEnv; stateDirectory?: string },
) {
  const environment = options?.environment ?? process.env;
  const base =
    options?.stateDirectory ?? codexSecurityStateDirectory(environment);
  const repository = await realpath(path);
  const roots = [
    repository,
    ...(await commandGitProtectionRoots(repository, environment, signal)),
  ];
  const state = await canonicalConfigPath(
    join(base, `${provider}-submissions`),
  );
  requireOutputOutsideRepositories(roots, state, "state");
  function receiptFor(...identity: unknown[]) {
    const key = hash("sha256", JSON.stringify(identity));
    return {
      key,
      path: join(state, key + ".receipt.json"),
      requestPath: join(state, key + ".request.json"),
      locked: <T>(run: () => Promise<T>) =>
        withPublicationLock(state, key, signal, run),
    };
  }
  return { repository, roots, receiptFor };
}

/** Keep the submitted severity until the provider can verify the exact finding. */
export function validationRecord(
  provider: string,
  itemId: string,
  severity: string,
): ValidationItemRecord {
  return {
    itemId,
    provider,
    severityBefore: severity,
    severityAfter: severity,
    verdict: "UNAVAILABLE",
    claimMatch: "unknown",
    reasons: [],
    freshness: { stale: false, reasons: [] },
  };
}

/** Submission, retries and polling share one deadline for the whole batch. */
export function validationBatch(
  minutes: number,
  caller: AbortSignal | undefined,
  options: {
    now?: () => Date;
    delay?: typeof waitForRetry;
    signal?: AbortSignal;
  },
  concurrency = 1,
) {
  const now = options.now ?? (() => new Date());
  const delay = options.delay ?? waitForRetry;
  const ms = Math.ceil(minutes * 60_000);
  const deadline = now().getTime() + ms;
  const timeout = AbortSignal.timeout(ms);
  const signal = AbortSignal.any(
    [timeout, caller, options.signal].filter((s) => s !== undefined),
  );
  const remaining = () => deadline - now().getTime();
  const timedOut = () =>
    timeout.aborted || !!options.signal?.aborted || remaining() <= 0;

  // Workers consume one shared iterator. Every item gets a turn before a retry.
  async function each<T>(
    jobs: IterableIterator<T>,
    run: (job: T) => Promise<void>,
  ) {
    await Promise.all(
      Array.from({ length: concurrency }, async () => {
        for (const job of jobs) await run(job);
      }),
    );
  }

  /** A successful read removes the job. Retain unfinished jobs at the deadline. */
  async function poll<T>(
    pending: Set<T>,
    interval: number,
    done: (job: T) => Promise<boolean>,
  ) {
    while (pending.size && !timedOut()) {
      await each(pending.values(), async (job) => {
        if (!timedOut() && (await done(job))) pending.delete(job);
      });
      if (!pending.size || timedOut()) return;
      await delay(Math.min(interval, remaining()), signal).catch((error) => {
        if (!timedOut()) throw error;
      });
    }
  }

  return { now, signal, remaining, timedOut, delay, each, poll };
}
